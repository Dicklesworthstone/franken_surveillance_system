#![forbid(unsafe_code)]
//! Deterministic unit, refusal, discontinuity-fencing, vendor-disagreement, hygiene, and
//! real loopback UDP SNTP end-to-end contract suite for `VIT-019` (`fss-vit019-clock-witness-r6d9t`).

use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use fss_core::{ContentDigest, KnowledgeState, ProvenanceClass};
use fss_packet::ntp::SntpRequest;
use fss_reference::site::clock::{ClockCorrelationError, HostClockSample};
use fss_reference::site::clock_evidence::{
    ClockAlignmentDisposition, ClockDiscontinuityKind, ClockEvidenceError, ClockEvidenceTarget,
    HeartbeatOutcome, SITE_CLOCK_DISCONTINUITY_DOMAIN, SITE_CLOCK_EVIDENCE_DOMAIN,
    SiteClockSession, VendorClockClaim, VendorClockOrigin, VendorClockSkewDirection,
    build_probe_clock_evidence, evaluate_vendor_clock_claim, witness_meets_uncertainty_bound,
};
use fss_reference::site::clock_proof::{
    LOCAL_NTP_CLOCK_POLICY, LocalNtpClockProof, LocalNtpExchange,
};
use fss_reference::site::{
    NetworkRoute, ProbeCodec, SiteManifest, SiteProbeReceipt, SiteSource, SiteZone, SourceKind,
    StreamRole,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const EPOCH_NS: u64 = 1_800_000_000_000_000_000;
const MONO_ORIGIN_NS: u64 = 10_000_000_000;

fn emit_caplog(
    step: &str,
    start: Instant,
    digest: ContentDigest,
    expected_json: &str,
    observed_json: &str,
) {
    let hex = digest
        .to_text()
        .strip_prefix("sha256:")
        .unwrap_or("0000000000000000000000000000000000000000000000000000000000000000")
        .to_owned();
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{hex}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis()
    );
}

fn put_ntp_ts(packet: &mut [u8; 48], offset: usize, unix_ns: u64) {
    let secs = (unix_ns / 1_000_000_000 + 2_208_988_800) as u32;
    let frac = ((u128::from(unix_ns % 1_000_000_000) << 32) / 1_000_000_000) as u32;
    packet[offset..offset + 4].copy_from_slice(&secs.to_be_bytes());
    packet[offset + 4..offset + 8].copy_from_slice(&frac.to_be_bytes());
}

fn host_sample(mono_offset_ns: u64, wall_offset_ns: i64, bracket_ns: u64) -> HostClockSample {
    let wall = (i128::from(EPOCH_NS) + i128::from(wall_offset_ns)) as u64;
    HostClockSample {
        monotonic_before_ns: MONO_ORIGIN_NS + mono_offset_ns,
        wall_clock_unix_ns: wall,
        monotonic_after_ns: MONO_ORIGIN_NS + mono_offset_ns + bracket_ns,
    }
}

fn loopback_ntp_exchange(
    ntp_offset_ahead_ns: i64,
) -> Result<LocalNtpExchange, Box<dyn std::error::Error>> {
    let server_sock = UdpSocket::bind("127.0.0.1:0")?;
    let peer = server_sock.local_addr()?;
    server_sock.set_read_timeout(Some(Duration::from_secs(2)))?;

    let srv = thread::spawn(move || {
        let mut req_buf = [0u8; 48];
        if let Ok((48, client)) = server_sock.recv_from(&mut req_buf) {
            let mut reply = [0u8; 48];
            reply[0] = 0x24; // LI=0, VN=4, Mode=4 (Server)
            reply[1] = 2; // Stratum 2
            reply[2] = 6;
            reply[3] = (-20_i8) as u8;
            reply[12..16].copy_from_slice(b"LOCL");
            let server_rx_ns =
                (i128::from(EPOCH_NS) + i128::from(ntp_offset_ahead_ns) + 5_000_000) as u64;
            let server_tx_ns = server_rx_ns + 1_000_000;
            put_ntp_ts(&mut reply, 16, server_rx_ns - 1_000_000_000);
            reply[24..32].copy_from_slice(&req_buf[40..48]);
            put_ntp_ts(&mut reply, 32, server_rx_ns);
            put_ntp_ts(&mut reply, 40, server_tx_ns);
            let _ = server_sock.send_to(&reply, client);
        }
    });

    let client_sock = UdpSocket::bind("127.0.0.1:0")?;
    client_sock.set_read_timeout(Some(Duration::from_secs(2)))?;
    let sent_before = host_sample(0, 0, 1_000);
    let sntp_req = SntpRequest::new(sent_before.wall_clock_unix_ns)?;
    client_sock.send_to(sntp_req.wire_bytes(), peer)?;
    let sent_after = host_sample(2_000, 2_000, 1_000);

    let received_before = host_sample(10_000_000, 10_000_000, 1_000);
    let mut reply_buf = [0u8; 48];
    let (n, _) = client_sock.recv_from(&mut reply_buf)?;
    assert_eq!(n, 48);
    let received_after = host_sample(10_002_000, 10_002_000, 1_000);
    srv.join().map_err(|_| "loopback ntp server panicked")?;

    Ok(LocalNtpExchange {
        peer,
        request: *sntp_req.wire_bytes(),
        reply: reply_buf,
        sent_before,
        sent_after,
        received_before,
        received_after,
        policy: LOCAL_NTP_CLOCK_POLICY,
    })
}

fn fixture_manifest() -> Result<SiteManifest, Box<dyn std::error::Error>> {
    let peer: SocketAddr = "10.44.0.21:554".parse()?;
    let manifest = SiteManifest {
        site_id: "site:rustys-upper-state".to_owned(),
        generation: 3,
        network_route: NetworkRoute::Vpn,
        sources: vec![SiteSource {
            source_id: "cam:register-01".to_owned(),
            generation: 5,
            kind: SourceKind::Rtsp,
            peer,
            authority: peer.to_string(),
            presentation: Some("/h264Preview_01_sub".to_owned()),
            control_root: Some("/h264Preview_01_sub".to_owned()),
            onvif_service_path: None,
            unifi_camera_id: None,
            stream_role: StreamRole::Sub,
            authentication: None,
            retention_class: "site-policy:register-14d".to_owned(),
            rights_verdict_ref: "fldt:verdict:rustys-reg-01".to_owned(),
            zones: vec![SiteZone {
                zone_id: "zone:register".to_owned(),
                kind: "register".to_owned(),
                vertices: vec![[100_000, 100_000], [500_000, 100_000], [500_000, 500_000]],
            }],
            payment_masks: Vec::new(),
            max_connections: 1,
            owner_authorized: true,
            plaintext: true,
            retain_originals: true,
        }],
    };
    manifest.validate()?;
    Ok(manifest)
}

#[test]
fn vit019_loopback_ntp_probe_receipt_and_retained_window_emit_fldt_clock_evidence() -> TestResult {
    let start = Instant::now();
    let manifest = fixture_manifest()?;
    let exchange = loopback_ntp_exchange(50_000_000)?; // server 50ms ahead of uncorrected host wall clock

    // 1. Construct a reconstructible LocalNtpClockProof -> SiteProbeReceipt -> FLDT ClockEvidence.
    let proof = LocalNtpClockProof {
        peer: exchange.peer,
        request: exchange.request,
        reply: exchange.reply,
        sent_before: exchange.sent_before,
        sent_after: exchange.sent_after,
        received_before: exchange.received_before,
        received_after: exchange.received_after,
        observation_start_ns: MONO_ORIGIN_NS + 1_000_000_000,
        observation_end_ns: MONO_ORIGIN_NS + 1_002_000_000,
        terminal: host_sample(2_000_000_000, 2_000_000_000, 1_000),
        policy: LOCAL_NTP_CLOCK_POLICY,
    };
    let witness = proof.reconstruct()?;
    assert!(witness_meets_uncertainty_bound(&witness, 2_000_000_000));

    let receipt = SiteProbeReceipt {
        site_id: manifest.site_id.clone(),
        source_id: "cam:register-01".to_owned(),
        manifest_digest: manifest.digest()?,
        source_generation: 5,
        peer: manifest.sources[0].peer,
        authority: manifest.sources[0].authority.clone(),
        presentation: "/h264Preview_01_sub".to_owned(),
        control_root: "/h264Preview_01_sub".to_owned(),
        media_index: 0,
        rtp_channel: 0,
        rtcp_channel: 1,
        sdp_digest: ContentDigest::sha256(b"sdp-vit019"),
        codec: ProbeCodec::Avc,
        payload_type: 96,
        ssrc: 0x1122_3344,
        frame_duration_ticks: 3000,
        clock_rate_hz: 90_000,
        observed_frames: 31, // 1.0 second span
        first_rtp_timestamp: 90_000,
        last_rtp_timestamp: 180_000,
        parameter_set_digests: vec![
            ContentDigest::sha256(b"sps-vit019"),
            ContentDigest::sha256(b"pps-vit019"),
        ],
        server_identity: "hanwha-arn1610s".to_owned(),
        clock_evidence: Some(witness),
        clock_observation: Some(proof),
    };

    let probe_ev = build_probe_clock_evidence(&manifest, &receipt, &[])?;
    assert_eq!(probe_ev.target, ClockEvidenceTarget::ProbeReceipt);
    assert_eq!(probe_ev.knowledge_state, KnowledgeState::Estimated);
    assert_eq!(probe_ev.node_witness_provenance, ProvenanceClass::Observed);
    assert!(!probe_ev.has_vendor_clock_disagreement);
    assert!(!probe_ev.camera_clock_promoted);
    assert!(!probe_ev.certifies_camera_exposure_time);
    assert!(probe_ev.utc_interval.latest_ns - probe_ev.utc_interval.earliest_ns >= 1_000_000_000);
    assert_eq!(probe_ev.compute_digest(), probe_ev.evidence_digest);
    assert!(
        probe_ev
            .to_jsonl_line()
            .contains(SITE_CLOCK_EVIDENCE_DOMAIN)
    );

    // 2. Long-running SiteClockSession with slewed heartbeats maps a multi-segment retained window!
    let mut session =
        SiteClockSession::from_local_ntp_exchange(&manifest, "cam:register-01", 5, &exchange)?;
    // Heartbeat 1: +5s with mild 100 us slew (well inside 500 ppm = 2.5 ms over 5s).
    let hb1 = session.record_heartbeat(host_sample(5_000_000_000, 5_000_100_000, 1_000))?;
    assert!(matches!(hb1, HeartbeatOutcome::SlewedWithinPolicy(_)));
    // Heartbeat 2: +15s with mild 200 us slew.
    let hb2 = session.record_heartbeat(host_sample(15_000_000_000, 15_000_200_000, 1_000))?;
    assert!(matches!(hb2, HeartbeatOutcome::SlewedWithinPolicy(_)));
    assert_eq!(session.heartbeat_count(), 2);

    let window_root = ContentDigest::sha256(b"retained-window-multi-seg-001");
    let win_ev = session.map_retained_window(
        &manifest,
        5,
        window_root,
        MONO_ORIGIN_NS + 5_000_000_000,
        MONO_ORIGIN_NS + 15_000_000_000,
        &[],
        "win-map-1",
    )?;
    assert_eq!(win_ev.target, ClockEvidenceTarget::RetainedWindow);
    assert_eq!(win_ev.target_digest, window_root);
    assert_eq!(win_ev.heartbeat_count, 2);
    assert!(win_ev.utc_interval.latest_ns - win_ev.utc_interval.earliest_ns > 10_000_000_000);

    // Exact idempotent duplicate request returns identical ClockEvidence!
    let win_ev_dup = session.map_retained_window(
        &manifest,
        5,
        window_root,
        MONO_ORIGIN_NS + 5_000_000_000,
        MONO_ORIGIN_NS + 15_000_000_000,
        &[],
        "win-map-1",
    )?;
    assert_eq!(win_ev_dup, win_ev);

    // Conflicting duplicate under same idempotency_key refuses fail-closed!
    assert_eq!(
        session.map_retained_window(
            &manifest,
            5,
            window_root,
            MONO_ORIGIN_NS + 6_000_000_000,
            MONO_ORIGIN_NS + 15_000_000_000,
            &[],
            "win-map-1",
        ),
        Err(ClockEvidenceError::IdempotencyConflict)
    );

    // Session finishes cleanly on final slewed terminal sample.
    let end_hb = session.finish_session(host_sample(20_000_000_000, 20_000_250_000, 1_000))?;
    assert!(matches!(end_hb, HeartbeatOutcome::SlewedWithinPolicy(_)));
    assert!(!session.is_fenced());

    emit_caplog(
        "vit019_loopback_ntp_probe_receipt_and_retained_window_emit_fldt_clock_evidence",
        start,
        win_ev.evidence_digest,
        "{\"probe_witness\":true,\"retained_window_witness\":true,\"heartbeats\":2,\"idempotent_replay\":true}",
        "{\"probe_witness\":true,\"retained_window_witness\":true,\"heartbeats\":2,\"idempotent_replay\":true}",
    );
    Ok(())
}

#[test]
fn vit019_lying_camera_and_nvr_claims_surface_labeled_disagreement_without_tightening_window()
-> TestResult {
    let start = Instant::now();
    let manifest = fixture_manifest()?;
    let exchange = loopback_ntp_exchange(10_000_000)?;
    let mut session =
        SiteClockSession::from_local_ntp_exchange(&manifest, "cam:register-01", 5, &exchange)?;

    let baseline = session.map_retained_window(
        &manifest,
        5,
        ContentDigest::sha256(b"win-vendor-test"),
        MONO_ORIGIN_NS + 2_000_000_000,
        MONO_ORIGIN_NS + 4_000_000_000,
        &[],
        "baseline-no-vendor",
    )?;

    // Camera lies by +15 seconds ahead; NVR lies by -8 seconds behind.
    let lying_cam = VendorClockClaim {
        origin: VendorClockOrigin::CameraClaim,
        label: "onvif:get_system_date_and_time".to_owned(),
        claimed_utc_ns: baseline.utc_interval.latest_ns + 15_000_000_000,
        raw_claim_digest: Some(ContentDigest::sha256(b"cam-soap-body")),
    };
    let lying_nvr = VendorClockClaim {
        origin: VendorClockOrigin::NvrClaim,
        label: "nvr:profile_g_segment_utc".to_owned(),
        claimed_utc_ns: baseline.utc_interval.earliest_ns - 8_000_000_000,
        raw_claim_digest: Some(ContentDigest::sha256(b"nvr-meta-body")),
    };

    let with_claims = session.map_retained_window(
        &manifest,
        5,
        ContentDigest::sha256(b"win-vendor-test"),
        MONO_ORIGIN_NS + 2_000_000_000,
        MONO_ORIGIN_NS + 4_000_000_000,
        &[lying_cam.clone(), lying_nvr.clone()],
        "with-lying-claims",
    )?;

    // CRITICAL INVARIANT: node witness UTC interval is IDENTICAL (never tightened or shifted!).
    assert_eq!(with_claims.utc_interval, baseline.utc_interval);
    assert!(with_claims.has_vendor_clock_disagreement);
    assert_eq!(with_claims.knowledge_state, KnowledgeState::Conflicted);
    assert!(!with_claims.camera_clock_promoted);
    assert_eq!(with_claims.vendor_clock_comparisons.len(), 2);

    let cam_cmp = &with_claims.vendor_clock_comparisons[0];
    assert_eq!(cam_cmp.vendor_provenance, ProvenanceClass::VendorClaimed);
    assert_eq!(
        cam_cmp.disposition,
        ClockAlignmentDisposition::VendorClockDisagreement
    );
    assert_eq!(
        cam_cmp.skew_direction,
        VendorClockSkewDirection::AheadOfNodeWindow
    );
    assert_eq!(cam_cmp.offset_outside_witness_ns, 15_000_000_000);
    assert!(!cam_cmp.narrowed_node_window);
    assert!(!cam_cmp.promoted_to_node_witness);

    let nvr_cmp = &with_claims.vendor_clock_comparisons[1];
    assert_eq!(
        nvr_cmp.skew_direction,
        VendorClockSkewDirection::BehindNodeWindow
    );
    assert_eq!(nvr_cmp.offset_outside_witness_ns, 8_000_000_000);

    // A consistent vendor claim stays labeled VendorClaimed and still never narrows the window!
    let consistent_claim = VendorClockClaim {
        origin: VendorClockOrigin::CameraClaim,
        label: "rtcp:sr_within_window".to_owned(),
        claimed_utc_ns: baseline.utc_interval.earliest_ns + 500_000_000,
        raw_claim_digest: None,
    };
    let ok_cmp = evaluate_vendor_clock_claim(baseline.utc_interval, consistent_claim)?;
    assert_eq!(
        ok_cmp.disposition,
        ClockAlignmentDisposition::ConsistentWithinWitness
    );
    assert_eq!(ok_cmp.offset_outside_witness_ns, 0);
    assert!(!ok_cmp.promoted_to_node_witness);

    emit_caplog(
        "vit019_lying_camera_and_nvr_claims_surface_labeled_disagreement_without_tightening_window",
        start,
        with_claims.evidence_digest,
        "{\"window_unchanged\":true,\"disagreements_labeled\":2,\"vendor_promoted\":false}",
        "{\"window_unchanged\":true,\"disagreements_labeled\":2,\"vendor_promoted\":false}",
    );
    Ok(())
}

#[test]
fn vit019_simulated_clock_step_and_monotonic_regression_reported_as_discontinuity_and_fenced()
-> TestResult {
    let start = Instant::now();
    let manifest = fixture_manifest()?;
    let exchange = loopback_ntp_exchange(5_000_000)?;

    // 1. Simulated +3.5 second wall-clock step at heartbeat 2 -> MUST emit ClockDiscontinuityReport
    //    and permanently invalidate session so FLDT leases fence cleanly!
    let mut sess_step =
        SiteClockSession::from_local_ntp_exchange(&manifest, "cam:register-01", 5, &exchange)?;
    assert!(matches!(
        sess_step.record_heartbeat(host_sample(2_000_000_000, 2_000_000_000, 1_000))?,
        HeartbeatOutcome::SlewedWithinPolicy(_)
    ));

    // Inject sudden +3.5 s wall jump over 2.0 s of monotonic time!
    let step_outcome =
        sess_step.record_heartbeat(host_sample(4_000_000_000, 7_500_000_000, 1_000))?;
    let report = match step_outcome {
        HeartbeatOutcome::DiscontinuityDetected(r) => r,
        other => return Err(format!("expected DiscontinuityDetected, got {other:?}").into()),
    };
    assert_eq!(report.kind, ClockDiscontinuityKind::WallClockStep);
    assert_eq!(report.compute_digest(), report.report_digest);
    assert!(report.lease_fencing_required);
    assert!(report.session_permanently_invalidated);
    assert_eq!(report.knowledge_state, KnowledgeState::Stale);
    assert_eq!(report.heartbeats_before_discontinuity, 1);
    assert!(sess_step.is_fenced());
    assert!(
        report
            .to_jsonl_line()
            .contains(SITE_CLOCK_DISCONTINUITY_DOMAIN)
    );

    // Any subsequent window mapping on the fenced session MUST fail closed!
    assert_eq!(
        sess_step.map_retained_window(
            &manifest,
            5,
            ContentDigest::sha256(b"post-step-window"),
            MONO_ORIGIN_NS + 1_000_000_000,
            MONO_ORIGIN_NS + 2_000_000_000,
            &[],
            "after-step-1",
        ),
        Err(ClockEvidenceError::Correlation(
            ClockCorrelationError::Invalidated
        ))
    );

    // 2. Simulated monotonic regression also emits DiscontinuityDetected(MonotonicRegression) and fences!
    let mut sess_mono =
        SiteClockSession::from_local_ntp_exchange(&manifest, "cam:register-01", 5, &exchange)?;
    assert!(matches!(
        sess_mono.record_heartbeat(host_sample(5_000_000_000, 5_000_000_000, 1_000))?,
        HeartbeatOutcome::SlewedWithinPolicy(_)
    ));
    let reg_outcome =
        sess_mono.record_heartbeat(host_sample(4_000_000_000, 4_000_000_000, 1_000))?;
    assert!(matches!(
        reg_outcome,
        HeartbeatOutcome::DiscontinuityDetected(r)
            if r.kind == ClockDiscontinuityKind::MonotonicRegression && r.lease_fencing_required
    ));
    assert!(sess_mono.is_fenced());

    emit_caplog(
        "vit019_simulated_clock_step_and_monotonic_regression_reported_as_discontinuity_and_fenced",
        start,
        report.report_digest,
        "{\"wall_step_reported\":true,\"mono_regression_reported\":true,\"post_step_fenced\":true}",
        "{\"wall_step_reported\":true,\"mono_regression_reported\":true,\"post_step_fenced\":true}",
    );
    Ok(())
}

#[test]
fn vit019_stale_generation_malformed_bounds_and_hygiene_fail_closed() -> TestResult {
    let start = Instant::now();
    let manifest = fixture_manifest()?;
    let exchange = loopback_ntp_exchange(5_000_000)?;

    // 1. Stale source generation refused at session open.
    assert!(matches!(
        SiteClockSession::from_local_ntp_exchange(&manifest, "cam:register-01", 4, &exchange),
        Err(ClockEvidenceError::StaleGeneration)
    ));

    // 2. Unknown source refused at session open.
    assert!(matches!(
        SiteClockSession::from_local_ntp_exchange(&manifest, "cam:unknown", 5, &exchange),
        Err(ClockEvidenceError::UnknownSource)
    ));

    // 3. Stale manifest digest refused on window mapping.
    let mut sess =
        SiteClockSession::from_local_ntp_exchange(&manifest, "cam:register-01", 5, &exchange)?;
    let mut bumped_manifest = manifest.clone();
    bumped_manifest.generation = 99;
    assert_eq!(
        sess.map_retained_window(
            &bumped_manifest,
            5,
            ContentDigest::sha256(b"win-stale"),
            MONO_ORIGIN_NS + 1_000_000_000,
            MONO_ORIGIN_NS + 2_000_000_000,
            &[],
            "stale-man-1",
        ),
        Err(ClockEvidenceError::StaleManifest)
    );

    // 4. Reversed monotonic window refused.
    assert_eq!(
        sess.map_retained_window(
            &manifest,
            5,
            ContentDigest::sha256(b"win-rev"),
            MONO_ORIGIN_NS + 3_000_000_000,
            MONO_ORIGIN_NS + 2_000_000_000,
            &[],
            "rev-win-1",
        ),
        Err(ClockEvidenceError::InvalidInput("window_monotonic_order"))
    );

    // 5. Credential-in-URI / sensitive data rejected fail-closed and NEVER echoed in error text!
    let bad_claim = VendorClockClaim {
        origin: VendorClockOrigin::CameraClaim,
        label: "rtsp://admin:TopSecret99@10.0.0.1/stream".to_owned(),
        claimed_utc_ns: EPOCH_NS,
        raw_claim_digest: None,
    };
    let Err(err) = sess.map_retained_window(
        &manifest,
        5,
        ContentDigest::sha256(b"win-hygiene"),
        MONO_ORIGIN_NS + 1_000_000_000,
        MONO_ORIGIN_NS + 2_000_000_000,
        &[bad_claim],
        "hygiene-1",
    ) else {
        return Err("expected sensitive data refusal".into());
    };
    assert_eq!(err, ClockEvidenceError::SensitiveDataRejected);
    let diag = format!("{err:?} | {err}");
    assert!(!diag.contains("TopSecret99"));
    assert!(!diag.contains("admin:"));

    // 6. Idempotency conflict when raw_claim_digest differs on same idempotency_key.
    let claim_a = VendorClockClaim {
        origin: VendorClockOrigin::CameraClaim,
        label: "rtcp:sr".to_owned(),
        claimed_utc_ns: EPOCH_NS,
        raw_claim_digest: Some(ContentDigest::sha256(b"sr-packet-a")),
    };
    let claim_b = VendorClockClaim {
        raw_claim_digest: Some(ContentDigest::sha256(b"sr-packet-b")),
        ..claim_a.clone()
    };
    let _first = sess.map_retained_window(
        &manifest,
        5,
        ContentDigest::sha256(b"win-idem-claim"),
        MONO_ORIGIN_NS + 1_000_000_000,
        MONO_ORIGIN_NS + 2_000_000_000,
        &[claim_a],
        "idem-claim-digest-1",
    )?;
    assert_eq!(
        sess.map_retained_window(
            &manifest,
            5,
            ContentDigest::sha256(b"win-idem-claim"),
            MONO_ORIGIN_NS + 1_000_000_000,
            MONO_ORIGIN_NS + 2_000_000_000,
            &[claim_b],
            "idem-claim-digest-1",
        ),
        Err(ClockEvidenceError::IdempotencyConflict)
    );

    emit_caplog(
        "vit019_stale_generation_malformed_bounds_and_hygiene_fail_closed",
        start,
        manifest.digest()?,
        "{\"refusals_verified\":6,\"hygiene_violations\":0}",
        "{\"refusals_verified\":6,\"hygiene_violations\":0}",
    );
    Ok(())
}
