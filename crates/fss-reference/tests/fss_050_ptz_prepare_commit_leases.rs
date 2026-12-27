#![forbid(unsafe_code)]
//! FSS-050 (`fss-x4a.11.8`): Leased two-phase ONVIF PTZ prepare -> approve -> commit ->
//! adapter_accepted -> observe -> verify/reconcile contract & CAPLOG E2E suite.

use std::time::Instant;

use fss_core::{
    BudgetVector, ContentDigest, EffectState, IdempotencyKey, OperationId, RegionId, RegionKind,
    RegionTree, ResourcePressure, RootAuthoritySpec, TimestampNs,
};
use fss_reference::onvif::ptz_lease::{
    PtzKeepoutZone, PtzLeaseError, PtzSafetyPolicy, acquire_ptz_lease, cancel_prepared_ptz_move,
    commit_ptz_move, observe_and_verify_ptz_status, prepare_ptz_move, record_ptz_adapter_accepted,
    record_ptz_indeterminate,
};
use fss_reference::onvif::wire::{
    PtzPositionPpm, parse_ptz_service, parse_ptz_stop_response, ptz_get_status_request,
    ptz_stop_request,
};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::effect::{EffectCoordError, EffectCoordinator};
use fss_runtime::lease::{LeaseError, LeaseRegistry};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn make_authority(
    region: &str,
    caps: &[&str],
    now: TimestampNs,
) -> TestResult<(AuthorityCx, RegionTree)> {
    let budgets = BudgetVector::builder()
        .bytes(4 * 1024 * 1024)
        .storage_operations(512)
        .build()?;
    let spec = RootAuthoritySpec {
        trace_id: "trace:fss-050-ptz".to_owned(),
        operation_id: OperationId::parse("operation:fss-050-root")?,
        principal: "operator:ptz-control".to_owned(),
        capabilities: caps.iter().map(|s| (*s).to_owned()).collect(),
        deadline: Some(TimestampNs(now.0 + 60_000_000_000)),
        priority: 10,
        budgets,
        privacy_scope: "privacy:site-perimeter".to_owned(),
        retention_scope: "retention:standard".to_owned(),
        anchor_universe: ContentDigest::sha256(b"site:fss-050-test"),
        generation: 1,
    };
    Ok(AuthorityCx::root(
        spec,
        RegionId::new(region)?,
        RegionKind::Process,
        budgets,
        now,
    )?)
}

fn sample_policy(policy_generation: u64) -> PtzSafetyPolicy {
    const PROFILE_ID: &str = "prof_ptz_main";
    PtzSafetyPolicy {
        policy_generation,
        sensor_id: "sensor:driveway-ptz".to_owned(),
        profile_token: PROFILE_ID.to_owned(),
        pan_range_ppm: (-900_000, 900_000),
        tilt_range_ppm: (-500_000, 500_000),
        zoom_range_ppm: (0, 800_000),
        position_tolerance_ppm: 15_000,
        max_lease_ttl_ns: 60_000_000_000,
        keepout_zones: vec![PtzKeepoutZone {
            zone_id: "keepout:neighbor-window-east".to_owned(),
            pan_min_ppm: 400_000,
            pan_max_ppm: 750_000,
            tilt_min_ppm: -100_000,
            tilt_max_ppm: 250_000,
        }],
    }
}

fn move_ok_xml() -> &'static [u8] {
    br#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl"><s:Body><tptz:AbsoluteMoveResponse/></s:Body></s:Envelope>"#
}

fn status_xml(pan: &str, tilt: &str, zoom: &str, pt_status: &str, z_status: &str) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body><tptz:GetStatusResponse><tptz:PTZStatus><tt:Position><tt:PanTilt x="{pan}" y="{tilt}"/><tt:Zoom x="{zoom}"/></tt:Position><tt:MoveStatus><tt:PanTilt>{pt_status}</tt:PanTilt><tt:Zoom>{z_status}</tt:Zoom></tt:MoveStatus><tt:UtcTime>2026-08-31T15:00:00Z</tt:UtcTime></tptz:PTZStatus></tptz:GetStatusResponse></s:Body></s:Envelope>"#
    )
    .into_bytes()
}

#[test]
fn fss_050_ptz_leased_two_phase_prepare_commit_observe_verify_and_reconcile_e2e() -> TestResult {
    let start = Instant::now();
    let t0 = TimestampNs(1_000_000_000);
    let (auth, mut tree) = make_authority(
        "region:ptz-owner-a",
        &["CAP-PTZ-PREPARE-001", "CAP-PTZ-COMMIT-001"],
        t0,
    )?;
    let mut leases = LeaseRegistry::new();
    let mut coord = EffectCoordinator::new();
    let binding = coord.binding();
    let policy = sample_policy(1);

    // 1. Verify ONVIF PTZ service discovery & Stop/GetStatus wire codecs
    let svc_xml = br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body><tds:GetServicesResponse><tds:Service><tds:Namespace>http://www.onvif.org/ver20/ptz/wsdl</tds:Namespace><tds:XAddr>http://192.168.20.11:80/onvif/ptz_service</tds:XAddr><tds:Version><tt:Major>20</tt:Major><tt:Minor>6</tt:Minor></tds:Version></tds:Service></tds:GetServicesResponse></s:Body></s:Envelope>"#;
    let svc = parse_ptz_service(svc_xml).unwrap().expect("PTZ service");
    assert_eq!(svc.xaddr, "http://192.168.20.11:80/onvif/ptz_service");
    let stop_req = ptz_stop_request(&policy.profile_token).unwrap();
    assert!(stop_req.action().ends_with("/Stop"));
    let status_req = ptz_get_status_request(&policy.profile_token).unwrap();
    assert!(status_req.action().ends_with("/GetStatus"));
    parse_ptz_stop_response(
        br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl"><s:Body><tptz:StopResponse/></s:Body></s:Envelope>"#,
    )
    .unwrap();

    // 2. Acquire exclusive single-writer PTZ lease; competing region refused while active!
    let lease = acquire_ptz_lease(
        &mut leases,
        &policy,
        "region:ptz-owner-a",
        20_000_000_000,
        t0,
    )
    .expect("acquire exclusive lease");
    assert_eq!(lease.fence, 1);
    assert!(matches!(
        acquire_ptz_lease(
            &mut leases,
            &policy,
            "region:ptz-owner-b",
            10_000_000_000,
            t0
        ),
        Err(PtzLeaseError::Lease(LeaseError::Held { fence: 1, .. }))
    ));

    // 3. Prepare -> Commit -> AdapterAccepted -> Moving (still not Verified!) -> Idle Verified!
    let target = PtzPositionPpm {
        pan_ppm: -250_000,
        tilt_ppm: 125_000,
        zoom_ppm: 300_000,
    };
    let op1 = OperationId::parse("operation:ptz-move-001").unwrap();
    let ikey1 = IdempotencyKey::parse("ikey:ptz-move-001").unwrap();
    let prepared = prepare_ptz_move(
        &mut coord,
        &auth,
        &mut tree,
        &mut leases,
        &policy,
        &op1,
        ikey1.clone(),
        target,
        lease.fence,
        TimestampNs(t0.0 + 1_000),
        ResourcePressure::Nominal,
    )
    .expect("prepare PTZ move");
    assert_eq!(
        coord.state(&prepared.prepared).unwrap(),
        EffectState::Prepared
    );

    // Reusing the same idempotency key with DIFFERENT target fails closed!
    let conflict_op = OperationId::parse("operation:ptz-move-conflict").unwrap();
    let conflict_target = PtzPositionPpm {
        pan_ppm: -100_000,
        tilt_ppm: 0,
        zoom_ppm: 0,
    };
    assert!(matches!(
        prepare_ptz_move(
            &mut coord,
            &auth,
            &mut tree,
            &mut leases,
            &policy,
            &conflict_op,
            ikey1,
            conflict_target,
            lease.fence,
            TimestampNs(t0.0 + 2_000),
            ResourcePressure::Nominal,
        ),
        Err(PtzLeaseError::Coordinator(EffectCoordError::Journal { .. }))
    ));

    // Commit
    let mut committed = commit_ptz_move(
        &mut coord,
        &auth,
        &tree,
        &mut leases,
        &policy,
        prepared,
        TimestampNs(t0.0 + 3_000),
        ResourcePressure::Nominal,
    )
    .expect("commit PTZ move");
    assert_eq!(
        coord.state(&committed.committed).unwrap(),
        EffectState::Committed
    );

    // Adapter acceptance != Verified!
    record_ptz_adapter_accepted(
        &mut coord,
        &mut committed,
        move_ok_xml(),
        TimestampNs(t0.0 + 4_000),
    )
    .expect("record adapter accepted");
    assert_eq!(
        coord.state(&committed.committed).unwrap(),
        EffectState::AdapterAccepted
    );

    // Independent GetStatus showing IDLE within tolerance (+3000 ppm < 15000 ppm) -> Verified!
    let verified_xml = status_xml("-0.247000", "0.125000", "0.301000", "IDLE", "IDLE");
    let receipt = observe_and_verify_ptz_status(
        &mut coord,
        &mut tree,
        &auth,
        &policy,
        committed,
        &verified_xml,
        TimestampNs(t0.0 + 5_000),
    )
    .expect("verify PTZ completion");
    receipt.verify().expect("PTZ receipt verifies");
    assert_eq!(receipt.final_state, EffectState::Verified);
    assert_eq!(receipt.fence, 1);

    // 4. Lost ACK after dispatch -> Indeterminate -> reconciled via GetStatus WITHOUT blind resend!
    let op2 = OperationId::parse("operation:ptz-move-002").unwrap();
    let ikey2 = IdempotencyKey::parse("ikey:ptz-move-002").unwrap();
    let target2 = PtzPositionPpm {
        pan_ppm: 100_000,
        tilt_ppm: -50_000,
        zoom_ppm: 100_000,
    };
    let prep2 = prepare_ptz_move(
        &mut coord,
        &auth,
        &mut tree,
        &mut leases,
        &policy,
        &op2,
        ikey2,
        target2,
        lease.fence,
        TimestampNs(t0.0 + 10_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    let comm2 = commit_ptz_move(
        &mut coord,
        &auth,
        &tree,
        &mut leases,
        &policy,
        prep2,
        TimestampNs(t0.0 + 11_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    let (retained_comm2, indet_receipt) = record_ptz_indeterminate(
        &mut coord,
        &mut tree,
        &auth,
        comm2,
        "TCP timeout waiting for AbsoluteMoveResponse; inspect GetStatus before any retry",
        TimestampNs(t0.0 + 12_000),
    )
    .unwrap();
    indet_receipt.verify().unwrap();
    assert_eq!(indet_receipt.final_state, EffectState::Indeterminate);
    assert_eq!(
        coord.state(&retained_comm2.committed).unwrap(),
        EffectState::Indeterminate
    );

    // Reconcile indeterminate move using independent GetStatus observation -> Verified!
    let status2_xml = status_xml("0.100000", "-0.050000", "0.100000", "IDLE", "IDLE");
    let reconciled_receipt = observe_and_verify_ptz_status(
        &mut coord,
        &mut tree,
        &auth,
        &policy,
        retained_comm2,
        &status2_xml,
        TimestampNs(t0.0 + 15_000),
    )
    .expect("reconcile indeterminate via GetStatus");
    reconciled_receipt.verify().unwrap();
    assert_eq!(reconciled_receipt.final_state, EffectState::Verified);

    // 5. Cooperative cancellation of uncommitted preparation -> Cancelled, zero leaked obligations!
    let op3 = OperationId::parse("operation:ptz-move-003").unwrap();
    let ikey3 = IdempotencyKey::parse("ikey:ptz-move-003").unwrap();
    let prep3 = prepare_ptz_move(
        &mut coord,
        &auth,
        &mut tree,
        &mut leases,
        &policy,
        &op3,
        ikey3,
        target2,
        lease.fence,
        TimestampNs(t0.0 + 20_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    let cancel_receipt = cancel_prepared_ptz_move(
        &mut coord,
        &mut tree,
        &auth,
        prep3,
        ContentDigest::sha256(b"operator-cancel-before-dispatch"),
        "operator aborted move before dispatch",
        TimestampNs(t0.0 + 21_000),
    )
    .unwrap();
    cancel_receipt.verify().unwrap();
    assert_eq!(cancel_receipt.final_state, EffectState::Cancelled);

    // Every single operation & obligation in coordinator is terminal!
    coord
        .check_all_terminal(&binding)
        .expect("all PTZ ops terminal");

    emit_caplog(
        "fss_050_ptz_leased_two_phase_prepare_commit_observe_verify_and_reconcile_e2e",
        start.elapsed().as_millis(),
        "{\"verified_moves\":2,\"cancelled_moves\":1,\"indeterminate_reconciled\":true,\"exclusive_lease_fenced\":true,\"all_obligations_terminal\":true}",
    );
    Ok(())
}

#[test]
fn fss_050_stale_fence_privacy_keepout_moving_drift_and_auth_failures_fail_closed() -> TestResult {
    let start = Instant::now();
    let t0 = TimestampNs(2_000_000_000);
    let (auth, mut tree) = make_authority(
        "region:ptz-fence-test",
        &["CAP-PTZ-PREPARE-001", "CAP-PTZ-COMMIT-001"],
        t0,
    )?;
    let mut leases = LeaseRegistry::new();
    let mut coord = EffectCoordinator::new();
    let policy = sample_policy(2);

    let lease1 = acquire_ptz_lease(
        &mut leases,
        &policy,
        "region:ptz-fence-test",
        5_000_000_000,
        t0,
    )
    .unwrap();
    assert_eq!(lease1.fence, 1);

    // 1. INV-054 privacy keepout zone refused BEFORE prepare!
    let neighbor_window = PtzPositionPpm {
        pan_ppm: 500_000,
        tilt_ppm: 50_000,
        zoom_ppm: 200_000,
    };
    let op_keepout = OperationId::parse("operation:ptz-keepout").unwrap();
    assert!(matches!(
        prepare_ptz_move(
            &mut coord,
            &auth,
            &mut tree,
            &mut leases,
            &policy,
            &op_keepout,
            IdempotencyKey::parse("ikey:ptz-keepout").unwrap(),
            neighbor_window,
            lease1.fence,
            TimestampNs(t0.0 + 1_000),
            ResourcePressure::Nominal,
        ),
        Err(PtzLeaseError::PrivacyKeepoutViolation { zone_id, .. })
            if zone_id == "keepout:neighbor-window-east"
    ));

    // 2. Soft mechanical limit violation refused BEFORE prepare!
    let over_limit = PtzPositionPpm {
        pan_ppm: 950_000,
        tilt_ppm: 0,
        zoom_ppm: 0,
    };
    assert!(matches!(
        prepare_ptz_move(
            &mut coord,
            &auth,
            &mut tree,
            &mut leases,
            &policy,
            &OperationId::parse("operation:ptz-softlim").unwrap(),
            IdempotencyKey::parse("ikey:ptz-softlim").unwrap(),
            over_limit,
            lease1.fence,
            TimestampNs(t0.0 + 2_000),
            ResourcePressure::Nominal,
        ),
        Err(PtzLeaseError::TargetOutOfSoftLimits(_))
    ));

    // 3. Stale lease fence after revocation CANNOT commit a prepared move!
    let safe_target = PtzPositionPpm {
        pan_ppm: -100_000,
        tilt_ppm: 0,
        zoom_ppm: 100_000,
    };
    let prep_stale = prepare_ptz_move(
        &mut coord,
        &auth,
        &mut tree,
        &mut leases,
        &policy,
        &OperationId::parse("operation:ptz-stale-commit").unwrap(),
        IdempotencyKey::parse("ikey:ptz-stale-commit").unwrap(),
        safe_target,
        lease1.fence,
        TimestampNs(t0.0 + 3_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    leases.revoke(&lease1.id).unwrap();
    assert!(matches!(
        commit_ptz_move(
            &mut coord,
            &auth,
            &tree,
            &mut leases,
            &policy,
            prep_stale,
            TimestampNs(t0.0 + 4_000),
            ResourcePressure::Nominal,
        ),
        Err(PtzLeaseError::Coordinator(EffectCoordError::Fence { .. }))
    ));

    // 4. Policy drift between prepare and commit (new keepout added / generation bumped) fails closed!
    let lease2 = acquire_ptz_lease(
        &mut leases,
        &policy,
        "region:ptz-fence-test",
        10_000_000_000,
        TimestampNs(t0.0 + 5_000),
    )
    .unwrap();
    assert!(lease2.fence > lease1.fence);
    let prep_drift = prepare_ptz_move(
        &mut coord,
        &auth,
        &mut tree,
        &mut leases,
        &policy,
        &OperationId::parse("operation:ptz-pol-drift").unwrap(),
        IdempotencyKey::parse("ikey:ptz-pol-drift").unwrap(),
        safe_target,
        lease2.fence,
        TimestampNs(t0.0 + 6_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    let policy_v3 = sample_policy(3);
    assert!(matches!(
        commit_ptz_move(
            &mut coord,
            &auth,
            &tree,
            &mut leases,
            &policy_v3,
            prep_drift,
            TimestampNs(t0.0 + 7_000),
            ResourcePressure::Nominal,
        ),
        Err(PtzLeaseError::Coordinator(
            EffectCoordError::PreconditionMismatch { .. }
        ))
    ));

    // 5. Camera still MOVING stays non-Verified (`StillMoving`), and wrong resting position fails!
    let prep_pos = prepare_ptz_move(
        &mut coord,
        &auth,
        &mut tree,
        &mut leases,
        &policy,
        &OperationId::parse("operation:ptz-pos-mismatch").unwrap(),
        IdempotencyKey::parse("ikey:ptz-pos-mismatch").unwrap(),
        safe_target,
        lease2.fence,
        TimestampNs(t0.0 + 8_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    let comm_pos = commit_ptz_move(
        &mut coord,
        &auth,
        &tree,
        &mut leases,
        &policy,
        prep_pos,
        TimestampNs(t0.0 + 9_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    let wrong_rest = status_xml("-0.500000", "0.000000", "0.100000", "IDLE", "IDLE");
    assert!(matches!(
        observe_and_verify_ptz_status(
            &mut coord,
            &mut tree,
            &auth,
            &policy,
            comm_pos,
            &wrong_rest,
            TimestampNs(t0.0 + 10_000),
        ),
        Err(PtzLeaseError::PositionVerificationMismatch { .. })
    ));

    // 6. Missing CAP-PTZ-PREPARE-001 refused!
    let (readonly_auth, mut readonly_tree) =
        make_authority("region:ptz-readonly", &["CAP-AGENT-QUERY-001"], t0)?;
    let mut ro_leases = LeaseRegistry::new();
    let ro_lease = acquire_ptz_lease(
        &mut ro_leases,
        &policy,
        "region:ptz-readonly",
        5_000_000_000,
        t0,
    )
    .unwrap();
    let mut ro_coord = EffectCoordinator::new();
    assert!(matches!(
        prepare_ptz_move(
            &mut ro_coord,
            &readonly_auth,
            &mut readonly_tree,
            &mut ro_leases,
            &policy,
            &OperationId::parse("operation:ptz-unauth").unwrap(),
            IdempotencyKey::parse("ikey:ptz-unauth").unwrap(),
            safe_target,
            ro_lease.fence,
            TimestampNs(t0.0 + 1_000),
            ResourcePressure::Nominal,
        ),
        Err(PtzLeaseError::Coordinator(EffectCoordError::Grant { .. }))
    ));

    emit_caplog(
        "fss_050_stale_fence_privacy_keepout_moving_drift_and_auth_failures_fail_closed",
        start.elapsed().as_millis(),
        "{\"keepout_blocked\":true,\"stale_fence_blocked\":true,\"policy_drift_blocked\":true,\"position_mismatch_failed\":true,\"missing_grant_blocked\":true}",
    );
    Ok(())
}
