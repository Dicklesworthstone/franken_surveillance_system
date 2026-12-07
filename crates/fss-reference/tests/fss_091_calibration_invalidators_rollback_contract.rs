#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live contract, multi-cause invalidators, cascading cross-camera extrinsics withdrawal,
//! two-phase `EffectCoordinator` activation & safe rollback, permanent tombstone enforcement,
//! hardware/crop/validity compatibility gates, cold snapshot crash/restart + 1-byte tamper
//! refusal, pressure shedding, cancellation drain, idempotency, and fail-closed audit tests
//! for `FSS-091` (`fss-x4a.17.4`).

use std::error::Error;

use fss_core::{
    BudgetVector, CalibrationGeneration, CaptureInterval, ClockBasis, ContentDigest,
    DeviceGeneration, DeviceId, FirmwareGeneration, IdempotencyKey, KnowledgeState, OperationId,
    RegionId, RegionKind, RegionTree, ResourcePressure, RootAuthoritySpec, RuntimeGrant,
    TimestampNs,
};
use fss_reference::calibration_lifecycle::{
    CalibrationAuthority, CalibrationAuthoritySnapshot, CalibrationInvalidator,
    CalibrationLifecycleOp, CameraPairKey, ERR_CAL_AUDIT_FAIL_CLOSED_001, ERR_CAL_CANCELLED_001,
    ERR_CAL_EFFECT_CONFLICT_001, ERR_CAL_IDEMPOTENCY_CONFLICT_001, ERR_CAL_INVALID_INPUT_001,
    ERR_CAL_INVALIDATED_001, ERR_CAL_PRESSURE_SHED_001, ERR_CAL_ROLLBACK_INCOMPATIBLE_001,
    ERR_CAL_ROLLBACK_TOMBSTONED_001, ERR_CAL_STALE_GENERATION_001, ERR_CAL_STATE_TAMPERED_001,
    ERR_CAL_UNAUTHORIZED_001, InvalidationEvaluation, ObservedCameraState, intrinsics_resource,
};
use fss_reference::ingest::calibration_invalidation::InvalidationReason;
use fss_reference::{
    CalibrationSample, CameraIntrinsics, ClockSyncEstimate, DistortionModel, ExtrinsicsCertificate,
    ExtrinsicsCorrespondence, ExtrinsicsSolveRequest, Fixed64, IntrinsicsCertificate,
    IntrinsicsCertificateBuilder, IntrinsicsCovariance, IntrinsicsResidual, RigidTransform3D,
    SyncFitResidual, TimeSyncSample, solve_extrinsics,
};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::effect::EffectCoordinator;
use fss_runtime::lease::LeaseRegistry;
use fss_runtime::observability::{AuditActionKind, AuditSinkFault, CorrelationContext};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const T_START: i128 = 1_700_000_000_000_000_000;
const T_END: i128 = 1_700_010_000_000_000_000;

fn open_region(region: &str, grants: &[RuntimeGrant]) -> TestResult<(AuthorityCx, RegionTree)> {
    let budget = BudgetVector::builder()
        .bytes(8 * 1024 * 1024)
        .cpu_millis(120_000)
        .storage_operations(50_000)
        .build()?;
    let spec = RootAuthoritySpec {
        trace_id: format!("trace:fss091:{region}"),
        operation_id: OperationId::parse(format!("op:fss091:{region}"))?,
        principal: "principal:owner-alice".to_string(),
        capabilities: grants.iter().map(|g| g.as_str().to_string()).collect(),
        deadline: Some(TimestampNs(T_END + 10_000_000_000_000)),
        priority: 10,
        budgets: budget,
        privacy_scope: "privacy:site-local".to_string(),
        retention_scope: "retention:audit-90d".to_string(),
        anchor_universe: ContentDigest::sha256(b"site:fss091"),
        generation: 1,
    };
    let (cx, tree) = AuthorityCx::root(
        spec,
        RegionId::new(region)?,
        RegionKind::Process,
        budget,
        TimestampNs(T_START),
    )?;
    Ok((cx, tree))
}

fn corr(req: &str, region: &RegionId) -> TestResult<CorrelationContext> {
    Ok(CorrelationContext::new(
        format!("trace:{req}"),
        region.clone(),
        ClockBasis::HostMonotonic,
        1,
    )?)
}

fn build_intrinsics(
    cam: &str,
    cal_gen: &str,
    fw_gen: &str,
    fx_px: i64,
    width_px: u32,
    height_px: u32,
    validity_end: i128,
) -> TestResult<IntrinsicsCertificate> {
    let intrinsics = CameraIntrinsics {
        width_px,
        height_px,
        fx: Fixed64::from_integer(fx_px),
        fy: Fixed64::from_integer(fx_px),
        cx: Fixed64::from_integer(i64::from(width_px / 2)),
        cy: Fixed64::from_integer(i64::from(height_px / 2)),
        skew: Fixed64::ZERO,
        distortion: DistortionModel::None,
    };
    let mut samples = Vec::new();
    for i in 0_i32..16 {
        let x_mm = if i % 2 == 0 { 200 } else { -200 };
        let y_mm = if (i / 2) % 2 == 0 { 150 } else { -150 };
        let z_mm = 1500 + i * 50;
        let proj =
            intrinsics.project_point_f64([f64::from(x_mm), f64::from(y_mm), f64::from(z_mm)])?;
        let u_upx = (proj[0] * 1_000_000.0).round() as i64;
        let v_upx = (proj[1] * 1_000_000.0).round() as i64;
        samples.push(CalibrationSample::new(
            (i + 1) as u64,
            [x_mm, y_mm, z_mm],
            (u_upx, v_upx),
            0,
            TimestampNs(T_START + i128::from(i) * 10_000_000),
        )?);
    }
    let residual = IntrinsicsResidual {
        mean_reprojection_error_upx: 40_000,
        max_reprojection_error_upx: 100_000,
        rmse_upx: 55_000,
        covariance: IntrinsicsCovariance {
            fx_variance_upx2: 1000,
            fy_variance_upx2: 1000,
            cx_variance_upx2: 500,
            cy_variance_upx2: 500,
            skew_variance_u2: 10,
        },
        observation_count: samples.len(),
        frame_count: 1,
    };
    let cert = IntrinsicsCertificateBuilder::new(&format!("cert:intr:{cam}:{cal_gen}"))?
        .device(
            DeviceId::parse(format!("dev:camera:{cam}"))?,
            DeviceGeneration::parse("dev:gen:rev-1")?,
            FirmwareGeneration::parse(fw_gen)?,
        )
        .calibration_generation(CalibrationGeneration::parse(cal_gen)?)
        .intrinsics(intrinsics)
        .residual(residual)
        .validity(CaptureInterval::new(
            TimestampNs(T_START),
            TimestampNs(validity_end),
        )?)
        .evidence(samples)?
        .build()?;
    Ok(cert)
}

fn build_extrinsics(
    src: &IntrinsicsCertificate,
    dst: &IntrinsicsCertificate,
    cal_gen: &str,
    yaw_deg: f64,
) -> TestResult<ExtrinsicsCertificate> {
    let theta = yaw_deg.to_radians();
    let (c, s) = (theta.cos(), theta.sin());
    let gt = RigidTransform3D::from_f64_parts(
        [[c, 0.0, s], [0.0, 1.0, 0.0], [-s, 0.0, c]],
        [350.0, -120.0, 180.0],
    )?;
    let mut prng: u64 = 0x51a7_9b1d_4433_c0de;
    let mut next_u64 = || {
        prng ^= prng >> 12;
        prng ^= prng << 25;
        prng ^= prng >> 27;
        prng.wrapping_mul(0x2545_f491_4f6c_dd1d_u64)
    };
    let mut corrs = Vec::with_capacity(24);
    for i in 0..24_usize {
        let (sx, sy) = match i % 4 {
            0 => (1.0, 1.0),
            1 => (-1.0, 1.0),
            2 => (-1.0, -1.0),
            _ => (1.0, -1.0),
        };
        let x_mm = (sx * (((next_u64() % 1000) as f64) / 5.0 + 100.0)).round() as i32;
        let y_mm = (sy * (((next_u64() % 1000) as f64) / 5.0 + 100.0)).round() as i32;
        let z_mm = (2000.0 + ((next_u64() % 1200) as f64)).round() as i32;
        let p_src = [f64::from(x_mm), f64::from(y_mm), f64::from(z_mm)];
        let p_tgt = gt.transform_point_f64(p_src);
        let tgt_i32 = [
            p_tgt[0].round() as i32,
            p_tgt[1].round() as i32,
            p_tgt[2].round() as i32,
        ];
        let ps = src.intrinsics.project_point_f64(p_src)?;
        let pt = dst.intrinsics.project_point_f64(p_tgt)?;
        corrs.push(ExtrinsicsCorrespondence::new(
            (i + 1) as u64,
            (1000 + i) as u64,
            [x_mm, y_mm, z_mm],
            tgt_i32,
            (
                (ps[0] * 1_000_000.0).round() as i64,
                (ps[1] * 1_000_000.0).round() as i64,
            ),
            (
                (pt[0] * 1_000_000.0).round() as i64,
                (pt[1] * 1_000_000.0).round() as i64,
            ),
            TimestampNs(T_START + (i as i128) * 10_000_000),
        )?);
    }
    let cert = solve_extrinsics(&ExtrinsicsSolveRequest {
        certificate_id: format!("ext:cert:{cal_gen}"),
        source_certificate: src,
        target_certificate: dst,
        correspondences: corrs,
        validity: CaptureInterval::new(TimestampNs(T_START), TimestampNs(T_END))?,
        calibration_generation: CalibrationGeneration::parse(cal_gen)?,
        max_reprojection_tolerance_upx: 500_000,
    })?;
    Ok(cert)
}

#[allow(clippy::too_many_arguments)]
fn activate_intrinsics_two_phase(
    cal: &mut CalibrationAuthority,
    auth: &AuthorityCx,
    tree: &mut RegionTree,
    leases: &mut LeaseRegistry,
    coord: &mut EffectCoordinator,
    cert: IntrinsicsCertificate,
    op_tag: &str,
    now: TimestampNs,
) -> TestResult<fss_reference::calibration_lifecycle::CalibrationLifecycleReceipt> {
    let resource = intrinsics_resource(&cert.device_id);
    let lease = leases.acquire(&resource, auth.region().as_str(), Some(60_000_000_000), now)?;
    let op = OperationId::parse(format!("op:cal:{op_tag}"))?;
    let idem = IdempotencyKey::parse(format!("idem:cal:{op_tag}"))?;
    let prepared = cal.prepare_intrinsics_activation(
        auth,
        tree,
        leases,
        coord,
        cert,
        &op,
        idem,
        lease.fence,
        ResourcePressure::Nominal,
        now,
    )?;
    let prep_digest = prepared.effect.digest();
    let rec = cal.commit_intrinsics_activation(
        auth,
        tree,
        leases,
        coord,
        prepared,
        prep_digest,
        corr(op_tag, auth.region())?,
        ResourcePressure::Nominal,
        TimestampNs(now.0 + 1_000),
    )?;
    leases.release(&lease.id)?;
    Ok(rec)
}

#[allow(clippy::too_many_arguments)]
fn activate_extrinsics_two_phase(
    cal: &mut CalibrationAuthority,
    auth: &AuthorityCx,
    tree: &mut RegionTree,
    leases: &mut LeaseRegistry,
    coord: &mut EffectCoordinator,
    cert: ExtrinsicsCertificate,
    op_tag: &str,
    now: TimestampNs,
) -> TestResult<fss_reference::calibration_lifecycle::CalibrationLifecycleReceipt> {
    let pair = CameraPairKey::new(cert.source_camera.clone(), cert.target_camera.clone())?;
    let resource = pair.resource_name();
    let lease = leases.acquire(&resource, auth.region().as_str(), Some(60_000_000_000), now)?;
    let op = OperationId::parse(format!("op:ext:{op_tag}"))?;
    let idem = IdempotencyKey::parse(format!("idem:ext:{op_tag}"))?;
    let prepared = cal.prepare_extrinsics_activation(
        auth,
        tree,
        leases,
        coord,
        cert,
        &op,
        idem,
        lease.fence,
        ResourcePressure::Nominal,
        now,
    )?;
    let prep_digest = prepared.effect.digest();
    let rec = cal.commit_extrinsics_activation(
        auth,
        tree,
        leases,
        coord,
        prepared,
        prep_digest,
        corr(op_tag, auth.region())?,
        ResourcePressure::Nominal,
        TimestampNs(now.0 + 1_000),
    )?;
    leases.release(&lease.id)?;
    Ok(rec)
}

/// Proves two-phase activation + cancellation, consistent observations, clock-sync drift cascade
/// (preserving static intrinsics + unrelated pairs), intrinsics reprojection contradiction +
/// cascading extrinsics withdrawal, automatic `observe_camera_state` crop/firmware invalidation,
/// physical movement, optics change, and validity window expiry.
#[test]
fn fss_091_two_phase_activation_invalidators_cascade_and_partial_evidence_preservation()
-> TestResult {
    let (auth, mut tree) = open_region(
        "region:fss091-main",
        &[
            RuntimeGrant::Calibrate,
            RuntimeGrant::RepairPrepare,
            RuntimeGrant::RepairCommit,
            RuntimeGrant::ObserveStatus,
        ],
    )?;
    let mut leases = LeaseRegistry::new();
    let mut coord = EffectCoordinator::new();
    let coord_binding = coord.binding();
    let mut cal = CalibrationAuthority::open("site:fss091-main", "audit:fss091-main", 512)?;

    let cam1 = DeviceId::parse("dev:camera:cam-1")?;
    let cam2 = DeviceId::parse("dev:camera:cam-2")?;
    let cam3 = DeviceId::parse("dev:camera:cam-3")?;
    let cam4 = DeviceId::parse("dev:camera:cam-4")?;
    let pair12 = CameraPairKey::new(cam1.clone(), cam2.clone())?;
    let pair34 = CameraPairKey::new(cam3.clone(), cam4.clone())?;

    // 1. Uncalibrated -> KnowledgeState::Unknown; require_valid_intrinsics fails closed.
    let v_uncal = cal.query_camera_validity(&auth, &tree, &cam1, TimestampNs(T_START + 100))?;
    assert_eq!(v_uncal.knowledge_state, KnowledgeState::Unknown);
    assert_eq!(
        cal.require_valid_intrinsics(&cam1, TimestampNs(T_START + 100))
            .err()
            .map(|e| e.error_id()),
        Some(ERR_CAL_INVALIDATED_001)
    );

    // 2. Prepare -> Staged (Provisional, NOT active!) -> Cancel cleanly -> back to Uncalibrated!
    let c1_v1 = build_intrinsics(
        "cam-1",
        "cal:cam1:v1",
        "fw:gen:v1.0.0",
        1200,
        1920,
        1080,
        T_END,
    )?;
    let res1 = intrinsics_resource(&cam1);
    let l_cancel = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 1_000),
    )?;
    let prep_cancel = cal.prepare_intrinsics_activation(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_v1.clone(),
        &OperationId::parse("op:cal:cancel-1")?,
        IdempotencyKey::parse("idem:cal:cancel-1")?,
        l_cancel.fence,
        ResourcePressure::Nominal,
        TimestampNs(T_START + 1_000),
    )?;
    let v_staged = cal.query_camera_validity(&auth, &tree, &cam1, TimestampNs(T_START + 1_500))?;
    assert_eq!(v_staged.knowledge_state, KnowledgeState::Estimated);
    assert_eq!(
        cal.require_valid_intrinsics(&cam1, TimestampNs(T_START + 1_500))
            .err()
            .map(|e| e.error_id()),
        Some(ERR_CAL_INVALIDATED_001)
    );
    cal.cancel_prepared_intrinsics_activation(
        &auth,
        &mut tree,
        &mut coord,
        prep_cancel,
        ContentDigest::sha256(b"operator-aborted-staging"),
        TimestampNs(T_START + 2_000),
    )?;
    leases.release(&l_cancel.id)?;
    assert_eq!(
        cal.query_camera_validity(&auth, &tree, &cam1, TimestampNs(T_START + 2_100))?
            .knowledge_state,
        KnowledgeState::Unknown
    );
    assert!(coord.check_all_terminal(&coord_binding).is_ok());

    // 3. Activate all 4 cameras + both extrinsics pairs via two-phase EffectCoordinator!
    let c2_v1 = build_intrinsics(
        "cam-2",
        "cal:cam2:v1",
        "fw:gen:v1.0.0",
        1200,
        1920,
        1080,
        T_END,
    )?;
    let c3_v1 = build_intrinsics(
        "cam-3",
        "cal:cam3:v1",
        "fw:gen:v1.0.0",
        1200,
        1920,
        1080,
        T_END,
    )?;
    let c4_v1 = build_intrinsics(
        "cam-4",
        "cal:cam4:v1",
        "fw:gen:v1.0.0",
        1200,
        1920,
        1080,
        T_END,
    )?;
    let ext12_v1 = build_extrinsics(&c1_v1, &c2_v1, "cal:ext12:v1", 15.0)?;
    let ext34_v1 = build_extrinsics(&c3_v1, &c4_v1, "cal:ext34:v1", 20.0)?;

    let r1 = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_v1.clone(),
        "act-c1",
        TimestampNs(T_START + 10_000),
    )?;
    assert!(!r1.contains_secret_bytes);
    assert!(!r1.grants_ambient_authority);
    assert_eq!(r1.knowledge_state, KnowledgeState::Known);
    let _ = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c2_v1.clone(),
        "act-c2",
        TimestampNs(T_START + 20_000),
    )?;
    let _ = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c3_v1.clone(),
        "act-c3",
        TimestampNs(T_START + 30_000),
    )?;
    let _ = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c4_v1.clone(),
        "act-c4",
        TimestampNs(T_START + 40_000),
    )?;
    let _ = activate_extrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        ext12_v1.clone(),
        "act-e12",
        TimestampNs(T_START + 50_000),
    )?;
    let _ = activate_extrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        ext34_v1.clone(),
        "act-e34",
        TimestampNs(T_START + 60_000),
    )?;
    assert!(coord.check_all_terminal(&coord_binding).is_ok());

    // 4. Consistent observations MUST NOT spuriously invalidate!
    let good_sample = c1_v1.evidence[0].clone();
    assert!(matches!(
        cal.apply_invalidator(
            &auth,
            &tree,
            CalibrationInvalidator::IntrinsicsContradiction {
                device_id: cam1.clone(),
                sample: Box::new(good_sample),
                tolerance_upx: 500_000,
            },
            corr("good-intr", auth.region())?,
            None,
            TimestampNs(T_START + 70_000),
        )?,
        InvalidationEvaluation::Consistent { .. }
    ));
    let good_corr = ext12_v1.evidence[0].clone();
    assert!(matches!(
        cal.apply_invalidator(
            &auth,
            &tree,
            CalibrationInvalidator::ExtrinsicsContradiction {
                source_camera: cam1.clone(),
                target_camera: cam2.clone(),
                correspondence: Box::new(good_corr),
                tolerance_upx: 500_000,
            },
            corr("good-ext", auth.region())?,
            None,
            TimestampNs(T_START + 75_000),
        )?,
        InvalidationEvaluation::Consistent { .. }
    ));

    // 5. Clock-sync drift on cam-1 invalidates (cam-1, cam-2) extrinsics ONLY while preserving
    //    cam-1's static intrinsics AND (cam-3, cam-4) extrinsics intact!
    let clock_sample_base =
        TimeSyncSample::new(1, TimestampNs(T_START), TimestampNs(T_START + 1_000), 500)?;
    let clock_est = ClockSyncEstimate {
        reference_anchor: TimestampNs(T_START),
        offset_ns: 1_000,
        skew_ppm: 0,
        residual: SyncFitResidual {
            max_residual_ns: 100,
            mean_squared_error_ns2: 0,
            offset_variance_ns2: 0,
            skew_variance_ppm2: 0,
            sample_count: 1,
        },
        validity: CaptureInterval::new(TimestampNs(T_START), TimestampNs(T_END))?,
        sample_evidence: vec![clock_sample_base],
        evidence_root: ContentDigest::sha256(b"clock-est-cam1"),
        generation: 1,
    };
    let drifted_clock = TimeSyncSample::new(
        2,
        TimestampNs(T_START + 1_000_000_000),
        TimestampNs(T_START + 1_000_000_000 + 50_000_000), // 50ms jump!
        500,
    )?;
    let clk_eval = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::ClockSyncDrift {
            device_id: cam1.clone(),
            estimate: Box::new(clock_est),
            sample: drifted_clock,
            max_deviation_ns: 1_000_000,
        },
        corr("clock-drift-cam1", auth.region())?,
        None,
        TimestampNs(T_START + 80_000),
    )?;
    match clk_eval {
        InvalidationEvaluation::Invalidated(rec) => {
            assert_eq!(
                rec.operation,
                CalibrationLifecycleOp::InvalidateClockSyncCascade
            );
            assert_eq!(rec.cascaded_pairs, vec![pair12.clone()]);
        }
        InvalidationEvaluation::Consistent { .. } => {
            return Err("expected clock drift cascade".into());
        }
    }
    // cam-1 static intrinsics & pair34 remain valid Known! pair12 is Conflicted!
    assert!(
        cal.require_valid_intrinsics(&cam1, TimestampNs(T_START + 81_000))
            .is_ok()
    );
    assert!(
        cal.require_valid_extrinsics(&pair34, TimestampNs(T_START + 81_000))
            .is_ok()
    );
    assert_eq!(
        cal.query_extrinsics_validity(&auth, &tree, &pair12, TimestampNs(T_START + 81_000))?
            .knowledge_state,
        KnowledgeState::Conflicted
    );

    // 6. Re-activate ext12 v2, then trigger IntrinsicsContradiction on cam-1 -> tombstones cam-1
    //    AND cascades invalidation to pair12, while pair34 stays healthy!
    let ext12_v2 = build_extrinsics(&c1_v1, &c2_v1, "cal:ext12:v2", 15.0)?;
    let _ = activate_extrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        ext12_v2,
        "act-e12-v2",
        TimestampNs(T_START + 90_000),
    )?;
    let mut bad_sample = c1_v1.evidence[0].clone();
    bad_sample.observed_pixel_upx.0 += 25_000_000; // 25 pixel shift!
    let contra_eval = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::IntrinsicsContradiction {
            device_id: cam1.clone(),
            sample: Box::new(bad_sample),
            tolerance_upx: 500_000,
        },
        corr("intr-contra-cam1", auth.region())?,
        None,
        TimestampNs(T_START + 100_000),
    )?;
    match contra_eval {
        InvalidationEvaluation::Invalidated(rec) => {
            assert_eq!(
                rec.invalidation_reason,
                Some(InvalidationReason::ResidualDrift)
            );
            assert!(rec.tombstoned);
            assert_eq!(rec.cascaded_pairs, vec![pair12.clone()]);
        }
        InvalidationEvaluation::Consistent { .. } => {
            return Err("expected intrinsics contradiction".into());
        }
    }
    assert!(cal.is_tombstoned(c1_v1.certificate_digest));
    assert!(
        cal.require_valid_extrinsics(&pair34, TimestampNs(T_START + 101_000))
            .is_ok()
    );

    // 7. Automatic observe_camera_state crop drift (1920x1080 -> 1280x720) on cam-3 invalidates
    //    & tombstones cam-3 AND cascades to pair34!
    let crop_obs = ObservedCameraState {
        device_id: cam3.clone(),
        device_generation: DeviceGeneration::parse("dev:gen:rev-1")?,
        firmware_generation: FirmwareGeneration::parse("fw:gen:v1.0.0")?,
        width_px: 1280,
        height_px: 720,
        observed_at: TimestampNs(T_START + 110_000),
    };
    let crop_rec = cal
        .observe_camera_state(
            &auth,
            &tree,
            crop_obs,
            corr("obs-crop-cam3", auth.region())?,
        )?
        .ok_or("expected crop drift invalidation")?;
    assert_eq!(
        crop_rec.invalidation_reason,
        Some(InvalidationReason::CropChanged)
    );
    assert!(crop_rec.tombstoned);
    assert_eq!(crop_rec.cascaded_pairs, vec![pair34.clone()]);
    assert_eq!(
        cal.query_extrinsics_validity(&auth, &tree, &pair34, TimestampNs(T_START + 111_000))?
            .knowledge_state,
        KnowledgeState::Conflicted
    );

    // 8. Firmware drift on cam-4 & ValidityWindowCheck expiry on cam-2!
    let fw_eval = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::FirmwareOrDeviceDrift {
            device_id: cam4.clone(),
            observed_device_generation: DeviceGeneration::parse("dev:gen:rev-1")?,
            observed_firmware_generation: FirmwareGeneration::parse("fw:gen:v2.0.0")?,
            evidence_digest: None,
        },
        corr("fw-drift-cam4", auth.region())?,
        None,
        TimestampNs(T_START + 120_000),
    )?;
    assert!(matches!(
        fw_eval,
        InvalidationEvaluation::Invalidated(r) if r.invalidation_reason == Some(InvalidationReason::FirmwareChanged) && r.tombstoned
    ));
    let exp_eval = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::ValidityWindowCheck {
            device_id: cam2.clone(),
            now: TimestampNs(T_END + 1),
        },
        corr("exp-cam2", auth.region())?,
        None,
        TimestampNs(T_START + 130_000),
    )?;
    assert!(matches!(exp_eval, InvalidationEvaluation::Invalidated(r) if r.tombstoned));

    assert!(coord.check_all_terminal(&coord_binding).is_ok());
    assert!(cal.verify_audit_chain()?.chain_verified);
    Ok(())
}

/// Proves safe two-phase atomic rollback of bad candidates (even under `ResourcePressure::Critical`),
/// automatic cascade on rollback, permanent tombstone refusal (`ERR-CAL-ROLLBACK-TOMBSTONED-001`),
/// hardware/firmware/validity incompatibility refusal (`ERR-CAL-ROLLBACK-INCOMPATIBLE-001`), and
/// stale two-phase precondition refusal (`ERR-CAL-EFFECT-CONFLICT-001`)!
#[test]
fn fss_091_safe_two_phase_rollback_tombstone_refusal_and_hardware_compatibility() -> TestResult {
    let (auth, mut tree) = open_region(
        "region:fss091-rb",
        &[
            RuntimeGrant::Calibrate,
            RuntimeGrant::RepairPrepare,
            RuntimeGrant::RepairCommit,
            RuntimeGrant::ObserveStatus,
        ],
    )?;
    let mut leases = LeaseRegistry::new();
    let mut coord = EffectCoordinator::new();
    let coord_binding = coord.binding();
    let mut cal = CalibrationAuthority::open("site:fss091-rb", "audit:fss091-rb", 512)?;

    let cam1 = DeviceId::parse("dev:camera:cam-1")?;
    let cam2 = DeviceId::parse("dev:camera:cam-2")?;
    let pair12 = CameraPairKey::new(cam1.clone(), cam2.clone())?;

    let c1_v1 = build_intrinsics(
        "cam-1",
        "cal:cam1:v1",
        "fw:gen:v1.0.0",
        1200,
        1920,
        1080,
        T_END,
    )?;
    let c1_v2 = build_intrinsics(
        "cam-1",
        "cal:cam1:v2",
        "fw:gen:v1.0.0",
        1210,
        1920,
        1080,
        T_END,
    )?;
    let c2_v1 = build_intrinsics(
        "cam-2",
        "cal:cam2:v1",
        "fw:gen:v1.0.0",
        1200,
        1920,
        1080,
        T_END,
    )?;
    let c2_v2 = build_intrinsics(
        "cam-2",
        "cal:cam2:v2",
        "fw:gen:v2.0.0",
        1200,
        1920,
        1080,
        T_END,
    )?;
    let ext12_v1 = build_extrinsics(&c1_v1, &c2_v1, "cal:ext12:v1", 15.0)?;

    // Activate v1 on both cameras + extrinsics ext12_v1.
    let _ = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_v1.clone(),
        "rb-c1-v1",
        TimestampNs(T_START + 1_000),
    )?;
    let _ = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c2_v1.clone(),
        "rb-c2-v1",
        TimestampNs(T_START + 2_000),
    )?;
    let _ = activate_extrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        ext12_v1.clone(),
        "rb-e12-v1",
        TimestampNs(T_START + 3_000),
    )?;

    // Activate bad candidate c1_v2 -> cascades invalidation to ext12_v1 (preserving ext12_v1 in non-tombstoned history!).
    let r_v2 = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_v2.clone(),
        "rb-c1-v2",
        TimestampNs(T_START + 10_000),
    )?;
    assert_eq!(r_v2.cascaded_pairs, vec![pair12.clone()]);
    assert!(!cal.is_tombstoned(ext12_v1.certificate_digest));

    // Owner revokes bad candidate c1_v2 (non-tombstoned) and rolls cam-1 back to c1_v1!
    let _ = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::OwnerRevocation {
            device_id: cam1.clone(),
            reason_note: "candidate v2 regressed edge accuracy".to_string(),
            evidence_digest: None,
            tombstone_permanently: false,
        },
        corr("revoke-c1-v2", auth.region())?,
        None,
        TimestampNs(T_START + 20_000),
    )?;
    let view_before_rb =
        cal.query_camera_validity(&auth, &tree, &cam1, TimestampNs(T_START + 21_000))?;
    assert_eq!(view_before_rb.knowledge_state, KnowledgeState::Conflicted);
    assert!(view_before_rb.rollback_available);
    assert_eq!(
        view_before_rb.rollback_candidate_generation,
        Some(c1_v1.calibration_generation.clone())
    );

    // Two-phase rollback of cam-1 to c1_v1!
    let res1 = intrinsics_resource(&cam1);
    let l1 = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 22_000),
    )?;
    let prep_rb1 = cal.prepare_intrinsics_rollback(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &cam1,
        Some(&c1_v1.calibration_generation),
        &OperationId::parse("op:rb:c1-v1")?,
        IdempotencyKey::parse("idem:rb:c1-v1")?,
        l1.fence,
        TimestampNs(T_START + 22_000),
    )?;
    let prep_rb1_digest = prep_rb1.effect.digest();
    let r_rb1 = cal.commit_intrinsics_rollback(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        prep_rb1,
        prep_rb1_digest,
        corr("commit-rb-c1-v1", auth.region())?,
        TimestampNs(T_START + 23_000),
    )?;
    leases.release(&l1.id)?;
    assert_eq!(r_rb1.operation, CalibrationLifecycleOp::RollbackIntrinsics);
    assert_eq!(r_rb1.certificate_digest, c1_v1.certificate_digest);
    assert_eq!(
        cal.require_valid_intrinsics(&cam1, TimestampNs(T_START + 24_000))?
            .certificate_digest,
        c1_v1.certificate_digest
    );

    // Now roll back pair12 extrinsics to ext12_v1 (succeeds because cam-1 is back on v1!).
    let res12 = pair12.resource_name();
    let l12 = leases.acquire(
        &res12,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 25_000),
    )?;
    let prep_rbe = cal.prepare_extrinsics_rollback(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &pair12,
        None,
        &OperationId::parse("op:rb:e12-v1")?,
        IdempotencyKey::parse("idem:rb:e12-v1")?,
        l12.fence,
        TimestampNs(T_START + 25_000),
    )?;
    let prep_rbe_digest = prep_rbe.effect.digest();
    let r_rbe = cal.commit_extrinsics_rollback(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        prep_rbe,
        prep_rbe_digest,
        corr("commit-rb-e12-v1", auth.region())?,
        TimestampNs(T_START + 26_000),
    )?;
    leases.release(&l12.id)?;
    assert_eq!(r_rbe.operation, CalibrationLifecycleOp::RollbackExtrinsics);
    assert_eq!(r_rbe.certificate_digest, ext12_v1.certificate_digest);

    // Safety gate 1: Tombstone cam-1 v1 via PhysicalMovement -> activate v3 -> rollback to v1 REFUSED!
    let _ = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::PhysicalMovement {
            device_id: cam1.clone(),
            shift_magnitude_milli: 45_000,
            reason_note: "camera bumped on ladder".to_string(),
            evidence_digest: None,
        },
        corr("move-c1-v1", auth.region())?,
        None,
        TimestampNs(T_START + 30_000),
    )?;
    let c1_v3 = build_intrinsics(
        "cam-1",
        "cal:cam1:v3",
        "fw:gen:v1.0.0",
        1220,
        1920,
        1080,
        T_END,
    )?;
    let _ = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_v3,
        "rb-c1-v3",
        TimestampNs(T_START + 35_000),
    )?;
    // Trying to re-activate tombstoned c1_v1 MUST fail with ERR-CAL-ROLLBACK-TOMBSTONED-001!
    let l_tomb = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 40_000),
    )?;
    assert_eq!(
        cal.prepare_intrinsics_activation(
            &auth,
            &mut tree,
            &mut leases,
            &mut coord,
            c1_v1.clone(),
            &OperationId::parse("op:act:tomb-v1")?,
            IdempotencyKey::parse("idem:act:tomb-v1")?,
            l_tomb.fence,
            ResourcePressure::Nominal,
            TimestampNs(T_START + 40_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CAL_ROLLBACK_TOMBSTONED_001)
    );
    leases.release(&l_tomb.id)?;

    // Safety gate 2: Firmware upgrade on cam-2 (v1 fw:v1 -> v2 fw:v2) blocks rollback to fw:v1!
    let _ = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c2_v2,
        "rb-c2-v2",
        TimestampNs(T_START + 45_000),
    )?;
    let _ = cal.observe_camera_state(
        &auth,
        &tree,
        ObservedCameraState {
            device_id: cam2.clone(),
            device_generation: DeviceGeneration::parse("dev:gen:rev-1")?,
            firmware_generation: FirmwareGeneration::parse("fw:gen:v2.0.0")?,
            width_px: 1920,
            height_px: 1080,
            observed_at: TimestampNs(T_START + 46_000),
        },
        corr("obs-c2-fw2", auth.region())?,
    )?;
    let res2 = intrinsics_resource(&cam2);
    let l2 = leases.acquire(
        &res2,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 47_000),
    )?;
    assert_eq!(
        cal.prepare_intrinsics_rollback(
            &auth,
            &mut tree,
            &mut leases,
            &mut coord,
            &cam2,
            Some(&c2_v1.calibration_generation),
            &OperationId::parse("op:rb:c2-fw-incompat")?,
            IdempotencyKey::parse("idem:rb:c2-fw-incompat")?,
            l2.fence,
            TimestampNs(T_START + 47_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CAL_ROLLBACK_INCOMPATIBLE_001)
    );

    // Safety gate 3: Stale two-phase precondition refused by EffectCoordinator if camera invalidated between prepare & commit!
    let c2_v3 = build_intrinsics(
        "cam-2",
        "cal:cam2:v3",
        "fw:gen:v2.0.0",
        1205,
        1920,
        1080,
        T_END,
    )?;
    let prep_stale = cal.prepare_intrinsics_activation(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c2_v3,
        &OperationId::parse("op:act:c2-stale")?,
        IdempotencyKey::parse("idem:act:c2-stale")?,
        l2.fence,
        ResourcePressure::Nominal,
        TimestampNs(T_START + 50_000),
    )?;
    let prep_stale_digest = prep_stale.effect.digest();
    // Concurrent optics invalidation changes cam-2's live precondition digest!
    let _ = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::OpticsChange {
            device_id: cam2.clone(),
            optics_note: "focus ring shifted mid-prepare".to_string(),
            evidence_digest: None,
        },
        corr("optics-mid-prepare", auth.region())?,
        None,
        TimestampNs(T_START + 51_000),
    )?;
    assert_eq!(
        cal.commit_intrinsics_activation(
            &auth,
            &mut tree,
            &mut leases,
            &mut coord,
            prep_stale,
            prep_stale_digest,
            corr("commit-stale-precond", auth.region())?,
            ResourcePressure::Nominal,
            TimestampNs(T_START + 52_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CAL_EFFECT_CONFLICT_001)
    );
    // Reconcile the aborted effect cleanly as Cancelled so 0 unsettled obligations remain!
    if let Some(aborted) = coord.prepared(&OperationId::parse("op:act:c2-stale")?) {
        coord
            .cancel_prepared(
                &mut tree,
                &auth,
                aborted,
                ContentDigest::sha256(b"aborted-on-precondition-drift"),
                TimestampNs(T_START + 53_000),
            )
            .map_err(|e| e.error().to_string())?;
    }
    leases.release(&l2.id)?;

    assert!(coord.check_all_terminal(&coord_binding).is_ok());
    assert!(cal.verify_audit_chain()?.chain_verified);
    Ok(())
}

/// Proves unauthorized refusal, `ResourcePressure::Critical` shedding, idempotency replay &
/// conflict, fail-closed `AuditSinkFault`, cancellation drain behavior, durable `FSSCAL01`
/// snapshot crash/restart survival + 1-byte tamper refusal, and zero canary leaks!
#[test]
fn fss_091_crash_restart_tamper_pressure_cancellation_idempotency_and_audit_fail_closed()
-> TestResult {
    let (auth_ro, mut tree_ro) = open_region("region:fss091-ro", &[RuntimeGrant::ObserveStatus])?;
    let (auth, mut tree) = open_region(
        "region:fss091-faults",
        &[
            RuntimeGrant::Calibrate,
            RuntimeGrant::RepairPrepare,
            RuntimeGrant::RepairCommit,
            RuntimeGrant::ObserveStatus,
        ],
    )?;
    let mut leases = LeaseRegistry::new();
    let mut coord = EffectCoordinator::new();
    let coord_binding = coord.binding();
    let mut cal = CalibrationAuthority::open("site:fss091-faults", "audit:fss091-faults", 256)?;
    cal.redaction_gate_mut()
        .register_canary("cal-secret-canary", b"CANARY-CAL-SECRET-9988")?;

    let cam1 = DeviceId::parse("dev:camera:cam-1")?;
    let c1_v1 = build_intrinsics(
        "cam-1",
        "cal:cam1:v1",
        "fw:gen:v1.0.0",
        1200,
        1920,
        1080,
        T_END,
    )?;
    let res1 = intrinsics_resource(&cam1);
    let l1 = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 1_000),
    )?;

    // 1. Unauthorized prepare fails closed!
    assert_eq!(
        cal.prepare_intrinsics_activation(
            &auth_ro,
            &mut tree_ro,
            &mut leases,
            &mut coord,
            c1_v1.clone(),
            &OperationId::parse("op:unauth")?,
            IdempotencyKey::parse("idem:unauth")?,
            l1.fence,
            ResourcePressure::Nominal,
            TimestampNs(T_START + 1_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CAL_UNAUTHORIZED_001)
    );

    // 2. ResourcePressure::Critical sheds new activation!
    assert_eq!(
        cal.prepare_intrinsics_activation(
            &auth,
            &mut tree,
            &mut leases,
            &mut coord,
            c1_v1.clone(),
            &OperationId::parse("op:shed")?,
            IdempotencyKey::parse("idem:shed")?,
            l1.fence,
            ResourcePressure::Critical,
            TimestampNs(T_START + 1_100),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CAL_PRESSURE_SHED_001)
    );
    leases.release(&l1.id)?;

    // 3. Activate v1 cleanly under Nominal pressure.
    let _ = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_v1.clone(),
        "flt-c1-v1",
        TimestampNs(T_START + 2_000),
    )?;

    // 4. Audit sink fault blocks invalidation fail-closed WITHOUT mutating active calibration!
    cal.set_audit_sink_fault(Some(AuditSinkFault::IoWriteError));
    assert_eq!(
        cal.apply_invalidator(
            &auth,
            &tree,
            CalibrationInvalidator::PhysicalMovement {
                device_id: cam1.clone(),
                shift_magnitude_milli: 12_000,
                reason_note: "canary CANARY-CAL-SECRET-9988 check".to_string(),
                evidence_digest: None,
            },
            corr("inv-audit-fault", auth.region())?,
            None,
            TimestampNs(T_START + 5_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CAL_AUDIT_FAIL_CLOSED_001)
    );
    cal.set_audit_sink_fault(None);
    assert!(
        cal.require_valid_intrinsics(&cam1, TimestampNs(T_START + 5_100))
            .is_ok()
    );

    // 5. Idempotent invalidation replay + conflicting idempotency key!
    let idem_inv = IdempotencyKey::parse("idem:inv:cam1")?;
    let inv_req = CalibrationInvalidator::PhysicalMovement {
        device_id: cam1.clone(),
        shift_magnitude_milli: 15_000,
        reason_note: "bump CANARY-CAL-SECRET-9988 redacted".to_string(),
        evidence_digest: None,
    };
    let r_inv1 = match cal.apply_invalidator(
        &auth,
        &tree,
        inv_req.clone(),
        corr("inv-ok-1", auth.region())?,
        Some(&idem_inv),
        TimestampNs(T_START + 6_000),
    )? {
        InvalidationEvaluation::Invalidated(r) => *r,
        InvalidationEvaluation::Consistent { .. } => return Err("expected invalidation".into()),
    };
    assert!(!r_inv1.deduplicated);
    let r_inv_dup = match cal.apply_invalidator(
        &auth,
        &tree,
        inv_req,
        corr("inv-ok-dup", auth.region())?,
        Some(&idem_inv),
        TimestampNs(T_START + 6_500),
    )? {
        InvalidationEvaluation::Invalidated(r) => *r,
        InvalidationEvaluation::Consistent { .. } => {
            return Err("expected dedup invalidation".into());
        }
    };
    assert!(r_inv_dup.deduplicated);
    assert_eq!(r_inv_dup.receipt_digest, r_inv1.receipt_digest);

    // Same idempotency key with DIFFERENT shift magnitude -> IdempotencyConflict!
    assert_eq!(
        cal.apply_invalidator(
            &auth,
            &tree,
            CalibrationInvalidator::PhysicalMovement {
                device_id: cam1.clone(),
                shift_magnitude_milli: 99_999,
                reason_note: "different".to_string(),
                evidence_digest: None,
            },
            corr("inv-conflict", auth.region())?,
            Some(&idem_inv),
            TimestampNs(T_START + 6_600),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CAL_IDEMPOTENCY_CONFLICT_001)
    );

    // 6. Durable canonical snapshot FSSCAL01 -> 1-byte tamper refused -> cold restore preserves
    //    invalidated state, permanent tombstone, and seen generations!
    let snap_bytes = cal
        .snapshot(TimestampNs(T_START + 7_000))
        .to_canonical_bytes()?;
    let mut tampered = snap_bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert_eq!(
        CalibrationAuthoritySnapshot::from_canonical_bytes(&tampered)
            .err()
            .map(|e| e.error_id()),
        Some(ERR_CAL_STATE_TAMPERED_001)
    );

    let mut restored = CalibrationAuthority::restore_from_snapshot_bytes(
        &snap_bytes,
        std::slice::from_ref(&c1_v1),
        &[],
        "audit:fss091-restored",
        128,
    )?;
    assert!(restored.is_tombstoned(c1_v1.certificate_digest));
    assert_eq!(
        restored
            .query_camera_validity(&auth, &tree, &cam1, TimestampNs(T_START + 7_500))?
            .knowledge_state,
        KnowledgeState::Conflicted
    );
    // Replaying seen generation `cal:cam1:v1` with a different cert on restored authority MUST fail!
    let c1_v1_fake = build_intrinsics(
        "cam-1",
        "cal:cam1:v1",
        "fw:gen:v1.0.0",
        1250,
        1920,
        1080,
        T_END,
    )?;
    let l_rep = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 8_000),
    )?;
    assert_eq!(
        restored
            .prepare_intrinsics_activation(
                &auth,
                &mut tree,
                &mut leases,
                &mut coord,
                c1_v1_fake,
                &OperationId::parse("op:replay-v1")?,
                IdempotencyKey::parse("idem:replay-v1")?,
                l_rep.fence,
                ResourcePressure::Nominal,
                TimestampNs(T_START + 8_000),
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_CAL_STALE_GENERATION_001)
    );

    // 7. Region cancellation refuses new prepare while still permitting read-only validity query!
    auth.request_cancellation(&mut tree, TimestampNs(T_START + 9_000))?;
    let c1_v2 = build_intrinsics(
        "cam-1",
        "cal:cam1:v2",
        "fw:gen:v1.0.0",
        1210,
        1920,
        1080,
        T_END,
    )?;
    assert_eq!(
        restored
            .prepare_intrinsics_activation(
                &auth,
                &mut tree,
                &mut leases,
                &mut coord,
                c1_v2,
                &OperationId::parse("op:canc-prep")?,
                IdempotencyKey::parse("idem:canc-prep")?,
                l_rep.fence,
                ResourcePressure::Nominal,
                TimestampNs(T_START + 9_100),
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_CAL_CANCELLED_001)
    );
    leases.release(&l_rep.id)?;
    let _ = restored.query_camera_validity(&auth, &tree, &cam1, TimestampNs(T_START + 9_200))?;

    // 8. Verify unbroken audit chain, zero canary leaks on serialized audit log, and zero unsettled effects!
    assert!(cal.verify_audit_chain()?.chain_verified);
    let audit_wire = cal.audit_log().to_canonical_bytes()?;
    cal.redaction_gate_mut()
        .assert_binary_surface_clean("fss091_audit_wire", &audit_wire)?;
    assert!(coord.check_all_terminal(&coord_binding).is_ok());
    Ok(())
}

/// Fresh-eyes hardening regressions for `FSS-091`:
/// 1. `CropOrResolutionDrift` & `FirmwareOrDeviceDrift` update `observed_baselines` so rollback to
///    incompatible history fails closed (`ERR-CAL-ROLLBACK-INCOMPATIBLE-001`).
/// 2. `PhysicalMovement` / `OpticsChange` tombstones ALL historical intrinsics & referencing
///    extrinsics so pre-bump calibrations can NEVER be resurrected (`ERR-CAL-ROLLBACK-TOMBSTONED-001`).
/// 3. Cancel + re-prepare cleanly re-enters `Staged` (`KnowledgeState::Estimated`) for both
///    intrinsics and extrinsics, and rollback cancel helpers settle cleanly.
/// 4. `commit_extrinsics_rollback` records the true `previous_generation` in the audit trail.
/// 5. `ClockSyncDrift` with an expired `estimate.validity` triggers `InvalidateClockSyncCascade`.
/// 6. `restore_from_snapshot_bytes` refuses a tampered certificate whose digest mismatches canonical bytes.
/// 7. `commit_intrinsics_activation` rejects near-`i128::MAX` timestamps before committing.
#[test]
fn fss_091_fresh_eyes_hardening_regressions() -> TestResult {
    let (auth, mut tree) = open_region(
        "region:fss091-hard",
        &[
            RuntimeGrant::Calibrate,
            RuntimeGrant::RepairPrepare,
            RuntimeGrant::RepairCommit,
            RuntimeGrant::ObserveStatus,
        ],
    )?;
    let mut leases = LeaseRegistry::new();
    let mut coord = EffectCoordinator::new();
    let coord_binding = coord.binding();
    let mut cal = CalibrationAuthority::open("site:fss091-hard", "audit:fss091-hard", 512)?;

    let cam1 = DeviceId::parse("dev:camera:cam-1")?;
    let cam2 = DeviceId::parse("dev:camera:cam-2")?;
    let cam3 = DeviceId::parse("dev:camera:cam-3")?;
    let pair12 = CameraPairKey::new(cam1.clone(), cam2.clone())?;

    let c1_v1 = build_intrinsics(
        "cam-1",
        "cal:hard:c1:v1",
        "fw:gen:v1.0.0",
        1200,
        1920,
        1080,
        T_END,
    )?;
    let c1_v2 = build_intrinsics(
        "cam-1",
        "cal:hard:c1:v2",
        "fw:gen:v1.0.0",
        1210,
        1920,
        1080,
        T_END,
    )?;
    let c2_v1 = build_intrinsics(
        "cam-2",
        "cal:hard:c2:v1",
        "fw:gen:v1.0.0",
        1200,
        1920,
        1080,
        T_END,
    )?;
    let c3_v1 = build_intrinsics(
        "cam-3",
        "cal:hard:c3:v1",
        "fw:gen:v1.0.0",
        1200,
        1920,
        1080,
        T_END,
    )?;
    let c3_v2 = build_intrinsics(
        "cam-3",
        "cal:hard:c3:v2",
        "fw:gen:v1.0.0",
        1205,
        1920,
        1080,
        T_END,
    )?;

    // 1. Cancel + re-prepare cleanly transitions Uncalibrated -> Staged on second prepare!
    let res1 = intrinsics_resource(&cam1);
    let l1 = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 1_000),
    )?;
    let p_a = cal.prepare_intrinsics_activation(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_v1.clone(),
        &OperationId::parse("op:hard:reprep-1")?,
        IdempotencyKey::parse("idem:hard:reprep-1")?,
        l1.fence,
        ResourcePressure::Nominal,
        TimestampNs(T_START + 1_000),
    )?;
    cal.cancel_prepared_intrinsics_activation(
        &auth,
        &mut tree,
        &mut coord,
        p_a,
        ContentDigest::sha256(b"cancel-1"),
        TimestampNs(T_START + 1_500),
    )?;
    assert_eq!(
        cal.query_camera_validity(&auth, &tree, &cam1, TimestampNs(T_START + 1_600))?
            .knowledge_state,
        KnowledgeState::Unknown
    );
    let p_b = cal.prepare_intrinsics_activation(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_v1.clone(),
        &OperationId::parse("op:hard:reprep-2")?,
        IdempotencyKey::parse("idem:hard:reprep-2")?,
        l1.fence,
        ResourcePressure::Nominal,
        TimestampNs(T_START + 2_000),
    )?;
    assert_eq!(
        cal.query_camera_validity(&auth, &tree, &cam1, TimestampNs(T_START + 2_100))?
            .knowledge_state,
        KnowledgeState::Estimated
    );
    // Reject near-i128::MAX commit timestamp cleanly before committing!
    let p_b_digest = p_b.effect.digest();
    assert_eq!(
        cal.commit_intrinsics_activation(
            &auth,
            &mut tree,
            &mut leases,
            &mut coord,
            p_b,
            p_b_digest,
            corr("hard-overflow", auth.region())?,
            ResourcePressure::Nominal,
            TimestampNs(i128::MAX - 2),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CAL_INVALID_INPUT_001)
    );
    // Reconcile p_b via cancel_prepared on coordinator so 0 unsettled obligations remain!
    if let Some(aborted) = coord.prepared(&OperationId::parse("op:hard:reprep-2")?) {
        coord
            .cancel_prepared(
                &mut tree,
                &auth,
                aborted,
                ContentDigest::sha256(b"cancel-after-overflow-guard"),
                TimestampNs(T_START + 2_500),
            )
            .map_err(|e| e.error().to_string())?;
    }
    leases.release(&l1.id)?;

    // Activate cam1 v1, cam2 v1, and test extrinsics cancel + re-prepare + rollback audit previous_generation!
    let _ = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_v1.clone(),
        "hard-c1-v1",
        TimestampNs(T_START + 5_000),
    )?;
    let _ = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c2_v1.clone(),
        "hard-c2-v1",
        TimestampNs(T_START + 6_000),
    )?;
    let ext12_v1 = build_extrinsics(&c1_v1, &c2_v1, "cal:hard:ext12:v1", 12.0)?;
    let ext12_v2 = build_extrinsics(&c1_v1, &c2_v1, "cal:hard:ext12:v2", 14.0)?;

    let res12 = pair12.resource_name();
    let l12 = leases.acquire(
        &res12,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 7_000),
    )?;
    let pe_cancel = cal.prepare_extrinsics_activation(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        ext12_v1.clone(),
        &OperationId::parse("op:hard:ext-canc-1")?,
        IdempotencyKey::parse("idem:hard:ext-canc-1")?,
        l12.fence,
        ResourcePressure::Nominal,
        TimestampNs(T_START + 7_000),
    )?;
    cal.cancel_prepared_extrinsics_activation(
        &auth,
        &mut tree,
        &mut coord,
        pe_cancel,
        ContentDigest::sha256(b"cancel-ext-1"),
        TimestampNs(T_START + 7_500),
    )?;
    assert_eq!(
        cal.query_extrinsics_validity(&auth, &tree, &pair12, TimestampNs(T_START + 7_600))?
            .knowledge_state,
        KnowledgeState::Unknown
    );
    let pe_reprep = cal.prepare_extrinsics_activation(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        ext12_v1.clone(),
        &OperationId::parse("op:hard:ext-reprep")?,
        IdempotencyKey::parse("idem:hard:ext-reprep")?,
        l12.fence,
        ResourcePressure::Nominal,
        TimestampNs(T_START + 8_000),
    )?;
    assert_eq!(
        cal.query_extrinsics_validity(&auth, &tree, &pair12, TimestampNs(T_START + 8_100))?
            .knowledge_state,
        KnowledgeState::Estimated
    );
    let pe_reprep_digest = pe_reprep.effect.digest();
    let _ = cal.commit_extrinsics_activation(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        pe_reprep,
        pe_reprep_digest,
        corr("hard-ext-v1", auth.region())?,
        ResourcePressure::Nominal,
        TimestampNs(T_START + 8_500),
    )?;
    leases.release(&l12.id)?;

    // Activate ext12_v2, prepare+cancel an extrinsics rollback, then commit rollback -> verify audit records previous_generation == Some("cal:hard:ext12:v2")!
    let _ = activate_extrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        ext12_v2.clone(),
        "hard-ext-v2",
        TimestampNs(T_START + 10_000),
    )?;
    let l12_rb = leases.acquire(
        &res12,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 12_000),
    )?;
    let prep_rbe_cancel = cal.prepare_extrinsics_rollback(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &pair12,
        Some(&ext12_v1.calibration_generation),
        &OperationId::parse("op:hard:rbe-canc")?,
        IdempotencyKey::parse("idem:hard:rbe-canc")?,
        l12_rb.fence,
        TimestampNs(T_START + 12_000),
    )?;
    cal.cancel_prepared_extrinsics_rollback(
        &auth,
        &mut tree,
        &mut coord,
        prep_rbe_cancel,
        ContentDigest::sha256(b"cancel-rbe"),
        TimestampNs(T_START + 12_500),
    )?;
    let prep_rbe_ok = cal.prepare_extrinsics_rollback(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &pair12,
        Some(&ext12_v1.calibration_generation),
        &OperationId::parse("op:hard:rbe-ok")?,
        IdempotencyKey::parse("idem:hard:rbe-ok")?,
        l12_rb.fence,
        TimestampNs(T_START + 13_000),
    )?;
    let prep_rbe_ok_digest = prep_rbe_ok.effect.digest();
    let _ = cal.commit_extrinsics_rollback(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        prep_rbe_ok,
        prep_rbe_ok_digest,
        corr("hard-rbe-ok", auth.region())?,
        TimestampNs(T_START + 13_500),
    )?;
    leases.release(&l12_rb.id)?;
    let last_audit = cal
        .audit_log()
        .entries()
        .last()
        .ok_or("expected rollback audit entry")?;
    match &last_audit.action {
        AuditActionKind::GenerationActivation {
            previous_generation,
            activated_generation,
            ..
        } => {
            assert_eq!(previous_generation.as_deref(), Some("cal:hard:ext12:v2"));
            assert_eq!(activated_generation, "cal:hard:ext12:v1");
        }
        other => return Err(format!("unexpected audit action {other:?}").into()),
    }

    // 2. ClockSyncDrift with expired estimate.validity MUST cascade even if residual is 0!
    let clock_sample_base =
        TimeSyncSample::new(1, TimestampNs(T_START), TimestampNs(T_START + 100), 50)?;
    let expired_clock_est = ClockSyncEstimate {
        reference_anchor: TimestampNs(T_START),
        offset_ns: 100,
        skew_ppm: 0,
        residual: SyncFitResidual {
            max_residual_ns: 0,
            mean_squared_error_ns2: 0,
            offset_variance_ns2: 0,
            skew_variance_ppm2: 0,
            sample_count: 1,
        },
        validity: CaptureInterval::new(TimestampNs(T_START), TimestampNs(T_START + 5_000))?,
        sample_evidence: vec![clock_sample_base],
        evidence_root: ContentDigest::sha256(b"clock-expired"),
        generation: 1,
    };
    let post_validity_sample = TimeSyncSample::new(
        2,
        TimestampNs(T_START + 20_000),
        TimestampNs(T_START + 20_100),
        50,
    )?;
    let clk_exp_eval = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::ClockSyncDrift {
            device_id: cam1.clone(),
            estimate: Box::new(expired_clock_est),
            sample: post_validity_sample,
            max_deviation_ns: 1_000_000,
        },
        corr("hard-clk-expired", auth.region())?,
        None,
        TimestampNs(T_START + 20_500),
    )?;
    assert!(matches!(
        clk_exp_eval,
        InvalidationEvaluation::Invalidated(r)
            if r.operation == CalibrationLifecycleOp::InvalidateClockSyncCascade
                && r.cascaded_pairs == vec![pair12.clone()]
    ));

    // 3. PhysicalMovement after v1 -> v2 MUST tombstone historical v1 AND historical ext12_v1/ext12_v2 too!
    let _ = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_v2.clone(),
        "hard-c1-v2",
        TimestampNs(T_START + 25_000),
    )?;
    let _ = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::PhysicalMovement {
            device_id: cam1.clone(),
            shift_magnitude_milli: 20_000,
            reason_note: "tripod knocked".to_string(),
            evidence_digest: None,
        },
        corr("hard-move-c1", auth.region())?,
        None,
        TimestampNs(T_START + 30_000),
    )?;
    assert!(cal.is_tombstoned(c1_v2.certificate_digest));
    assert!(cal.is_tombstoned(c1_v1.certificate_digest));
    assert!(cal.is_tombstoned(ext12_v1.certificate_digest));
    assert!(cal.is_tombstoned(ext12_v2.certificate_digest));
    let view_c1_moved =
        cal.query_camera_validity(&auth, &tree, &cam1, TimestampNs(T_START + 31_000))?;
    assert!(!view_c1_moved.rollback_available);
    let l1_tomb = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 32_000),
    )?;
    assert_eq!(
        cal.prepare_intrinsics_rollback(
            &auth,
            &mut tree,
            &mut leases,
            &mut coord,
            &cam1,
            Some(&c1_v1.calibration_generation),
            &OperationId::parse("op:hard:rb-moved")?,
            IdempotencyKey::parse("idem:hard:rb-moved")?,
            l1_tomb.fence,
            TimestampNs(T_START + 32_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CAL_ROLLBACK_TOMBSTONED_001)
    );
    leases.release(&l1_tomb.id)?;

    // 4. CropOrResolutionDrift via apply_invalidator updates observed_baselines so rolling back to
    //    non-tombstoned 1920x1080 c3_v1 fails closed with ERR-CAL-ROLLBACK-INCOMPATIBLE-001!
    let _ = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c3_v1.clone(),
        "hard-c3-v1",
        TimestampNs(T_START + 35_000),
    )?;
    let _ = activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c3_v2,
        "hard-c3-v2",
        TimestampNs(T_START + 36_000),
    )?;
    let _ = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::CropOrResolutionDrift {
            device_id: cam3.clone(),
            observed_width_px: 1280,
            observed_height_px: 720,
            evidence_digest: None,
        },
        corr("hard-crop-c3", auth.region())?,
        None,
        TimestampNs(T_START + 40_000),
    )?;
    let res3 = intrinsics_resource(&cam3);
    let l3 = leases.acquire(
        &res3,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 41_000),
    )?;
    assert_eq!(
        cal.prepare_intrinsics_rollback(
            &auth,
            &mut tree,
            &mut leases,
            &mut coord,
            &cam3,
            Some(&c3_v1.calibration_generation),
            &OperationId::parse("op:hard:rb-crop")?,
            IdempotencyKey::parse("idem:hard:rb-crop")?,
            l3.fence,
            TimestampNs(T_START + 41_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CAL_ROLLBACK_INCOMPATIBLE_001)
    );
    leases.release(&l3.id)?;

    // 5. restore_from_snapshot_bytes refuses a tampered certificate whose contents disagree with certificate_digest!
    let snap_bytes = cal
        .snapshot(TimestampNs(T_START + 45_000))
        .to_canonical_bytes()?;
    let mut tampered_c2 = c2_v1.clone();
    tampered_c2.intrinsics.fx = Fixed64::from_integer(9999);
    assert_eq!(
        CalibrationAuthority::restore_from_snapshot_bytes(
            &snap_bytes,
            &[tampered_c2],
            &[],
            "audit:hard-tampered",
            64,
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CAL_STATE_TAMPERED_001)
    );

    assert!(coord.check_all_terminal(&coord_binding).is_ok());
    assert!(cal.verify_audit_chain()?.chain_verified);
    Ok(())
}

#[test]
fn fss_091_exports_canonical_calibration_certificate_v1_and_enforces_invalidation_transitions()
-> TestResult {
    use std::collections::BTreeMap;

    use fss_core::{
        CalibrationCertificateCodecError, CalibrationCertificateV1, CalibrationCoverageV1,
        CalibrationTransitionKind,
    };
    use fss_reference::calibration_lifecycle::CalibrationCertificateExportRequest;

    let (auth, mut tree) = open_region(
        "region:export-cert",
        &[
            RuntimeGrant::Calibrate,
            RuntimeGrant::RepairPrepare,
            RuntimeGrant::RepairCommit,
            RuntimeGrant::ObserveStatus,
        ],
    )?;
    let mut leases = LeaseRegistry::new();
    let mut coord = EffectCoordinator::new();
    let coord_binding = coord.binding();
    let mut cal = CalibrationAuthority::open("site:export-cert", "audit:export-cert", 128)?;

    let cam1 = DeviceId::parse("dev:camera:front")?;
    let cam2 = DeviceId::parse("dev:camera:yard")?;

    let c1_v1 = build_intrinsics(
        "front",
        "cal:front:v1",
        "fw:gen:v1.0.0",
        920,
        1920,
        1080,
        T_END,
    )?;
    let c2_v1 = build_intrinsics(
        "yard",
        "cal:yard:v1",
        "fw:gen:v1.0.0",
        900,
        1920,
        1080,
        T_END,
    )?;
    let ext_v1 = build_extrinsics(&c2_v1, &c1_v1, "cal:ext:y2f:v1", 18.0)?;

    activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_v1.clone(),
        "exp-c1-v1",
        TimestampNs(T_START + 1_000),
    )?;
    activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c2_v1.clone(),
        "exp-c2-v1",
        TimestampNs(T_START + 2_000),
    )?;
    activate_extrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        ext_v1,
        "exp-ext-v1",
        TimestampNs(T_START + 3_000),
    )?;

    let clock_cam2 = ClockSyncEstimate {
        reference_anchor: TimestampNs(T_START),
        offset_ns: -42_000,
        skew_ppm: 3,
        residual: SyncFitResidual {
            max_residual_ns: 250_000,
            mean_squared_error_ns2: 12_000_000_000,
            offset_variance_ns2: 5_000_000,
            skew_variance_ppm2: 1,
            sample_count: 8,
        },
        validity: CaptureInterval::new(TimestampNs(T_START), TimestampNs(T_END))?,
        sample_evidence: vec![TimeSyncSample::new(
            1,
            TimestampNs(T_START),
            TimestampNs(T_START - 42_000),
            50_000,
        )?],
        evidence_root: ContentDigest::sha256(b"clock:yard:v1"),
        generation: 1,
    };

    let coverage = CalibrationCoverageV1::new(
        ContentDigest::sha256(b"protected:site:export"),
        0.91,
        ContentDigest::sha256(b"blindspot:site:export"),
    )?;

    // 1. Missing ClockSyncEstimate for non-reference camera fails closed.
    let missing_clock =
        cal.export_calibration_certificate_v1(&CalibrationCertificateExportRequest {
            certificate_id: "cert:site-export:g1".to_owned(),
            generation: 1,
            world_frame: "site:export:cam-front-m".to_owned(),
            reference_camera: cam1.clone(),
            cameras: vec![cam1.clone(), cam2.clone()],
            clock_estimates: BTreeMap::new(),
            coverage: coverage.clone(),
            invalidators: vec![],
            now: TimestampNs(T_START + 5_000),
        });
    assert_eq!(
        missing_clock.err().map(|e| e.error_id()),
        Some(ERR_CAL_INVALIDATED_001)
    );

    // 2. Full valid multi-camera export produces a canonical SCHEMA-CALIBRATION-CERT-001 record.
    let mut clocks = BTreeMap::new();
    clocks.insert(cam2.clone(), clock_cam2);
    let cert_g1 = cal.export_calibration_certificate_v1(&CalibrationCertificateExportRequest {
        certificate_id: "cert:site-export:g1".to_owned(),
        generation: 1,
        world_frame: "site:export:cam-front-m".to_owned(),
        reference_camera: cam1.clone(),
        cameras: vec![cam2.clone(), cam1.clone()],
        clock_estimates: clocks.clone(),
        coverage: coverage.clone(),
        invalidators: vec![],
        now: TimestampNs(T_START + 5_000),
    })?;
    assert_eq!(cert_g1.generation(), 1);
    assert!(!cert_g1.grants_effect_authority());
    assert_eq!(cert_g1.sensors().len(), 2);
    assert_eq!(
        cert_g1.sensor(cam1.as_str()).map(|s| s.intrinsics_digest()),
        Some(c1_v1.certificate_digest)
    );
    assert_eq!(
        cert_g1.sensor(cam2.as_str()).map(|s| s.intrinsics_digest()),
        Some(c2_v1.certificate_digest)
    );
    assert!(
        cert_g1
            .sensor(cam2.as_str())
            .is_some_and(|s| (s.time_offset_ns() - (-41_999.985)).abs() < 1e-9),
        "expected skew-propagated offset -41999.985 ns (dt=5000ns * 3ppm = +0.015ns)"
    );

    // Canonical binary wire and JSON round-trip identically across producer -> consumer boundary.
    let wire_g1 = cert_g1.to_canonical_bytes()?;
    let json_g1 = cert_g1.to_canonical_json();
    assert_eq!(
        CalibrationCertificateV1::from_canonical_bytes(&wire_g1)?,
        cert_g1
    );
    assert_eq!(CalibrationCertificateV1::from_json(&json_g1)?, cert_g1);

    // 3. Physical movement invalidation cascades withdrawal -> export MUST immediately fail closed.
    let _ = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::PhysicalMovement {
            device_id: cam2.clone(),
            shift_magnitude_milli: 45,
            reason_note: "wind-gust-bump".to_owned(),
            evidence_digest: Some(ContentDigest::sha256(b"bump:yard")),
        },
        corr("exp-inv-cam2", auth.region())?,
        None,
        TimestampNs(T_START + 10_000),
    )?;
    let post_inv_export =
        cal.export_calibration_certificate_v1(&CalibrationCertificateExportRequest {
            certificate_id: "cert:site-export:g2-blocked".to_owned(),
            generation: 2,
            world_frame: "site:export:cam-front-m".to_owned(),
            reference_camera: cam1.clone(),
            cameras: vec![cam1.clone(), cam2.clone()],
            clock_estimates: clocks.clone(),
            coverage: coverage.clone(),
            invalidators: vec![],
            now: TimestampNs(T_START + 12_000),
        });
    assert_eq!(
        post_inv_export.err().map(|e| e.error_id()),
        Some(ERR_CAL_INVALIDATED_001)
    );

    // 4. Recalibrate cam2 + re-activate intrinsics & extrinsics -> generation 2 supersedes g1.
    let c2_v2 = build_intrinsics(
        "yard",
        "cal:yard:v2",
        "fw:gen:v1.0.0",
        902,
        1920,
        1080,
        T_END,
    )?;
    let ext_v2 = build_extrinsics(&c2_v2, &c1_v1, "cal:ext:y2f:v2", 19.5)?;
    activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c2_v2.clone(),
        "exp-c2-v2",
        TimestampNs(T_START + 20_000),
    )?;
    activate_extrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        ext_v2,
        "exp-ext-v2",
        TimestampNs(T_START + 22_000),
    )?;

    // Reusing generation 1 for the recalibrated state violates generation immutability!
    let illegal_same_gen =
        cal.export_calibration_certificate_v1(&CalibrationCertificateExportRequest {
            certificate_id: "cert:site-export:g1".to_owned(),
            generation: 1,
            world_frame: "site:export:cam-front-m".to_owned(),
            reference_camera: cam1.clone(),
            cameras: vec![cam1.clone(), cam2.clone()],
            clock_estimates: clocks.clone(),
            coverage: coverage.clone(),
            invalidators: vec![],
            now: TimestampNs(T_START + 25_000),
        })?;
    assert!(matches!(
        illegal_same_gen.verify_generation_transition(&cert_g1),
        Err(CalibrationCertificateCodecError::CompatibilityViolation(_))
    ));

    // Minting generation 2 with a new certificateId satisfies the compatibility contract!
    let cert_g2 = cal.export_calibration_certificate_v1(&CalibrationCertificateExportRequest {
        certificate_id: "cert:site-export:g2".to_owned(),
        generation: 2,
        world_frame: "site:export:cam-front-m".to_owned(),
        reference_camera: cam1,
        cameras: vec![
            DeviceId::parse("dev:camera:front")?,
            DeviceId::parse("dev:camera:yard")?,
        ],
        clock_estimates: clocks,
        coverage,
        invalidators: vec![],
        now: TimestampNs(T_START + 25_000),
    })?;
    assert_eq!(
        cert_g2.verify_generation_transition(&cert_g1)?,
        CalibrationTransitionKind::SupersededNewState {
            prior_generation: 1,
            new_generation: 2,
            prior_digest: cert_g1.digest(),
            new_digest: cert_g2.digest(),
        }
    );
    assert_eq!(
        cert_g2.sensor(cam2.as_str()).map(|s| s.intrinsics_digest()),
        Some(c2_v2.certificate_digest)
    );

    assert!(coord.check_all_terminal(&coord_binding).is_ok());
    assert!(cal.verify_audit_chain()?.chain_verified);
    Ok(())
}

#[test]
fn fss_091_export_fresh_eyes_clock_skew_inverse_cov_and_asymmetric_invalidation() -> TestResult {
    use std::collections::BTreeMap;

    use fss_core::CalibrationCoverageV1;
    use fss_reference::calibration_lifecycle::CalibrationCertificateExportRequest;

    let (auth, mut tree) = open_region(
        "region:export-fresh",
        &[
            RuntimeGrant::Calibrate,
            RuntimeGrant::RepairPrepare,
            RuntimeGrant::RepairCommit,
            RuntimeGrant::ObserveStatus,
        ],
    )?;
    let mut leases = LeaseRegistry::new();
    let mut coord = EffectCoordinator::new();
    let coord_binding = coord.binding();
    let mut cal = CalibrationAuthority::open("site:export-fresh", "audit:export-fresh", 128)?;

    let cam1 = DeviceId::parse("dev:camera:ref")?;
    let cam2 = DeviceId::parse("dev:camera:side")?;

    let c1 = build_intrinsics("ref", "cal:ref:v1", "fw:gen:v1.0.0", 920, 1920, 1080, T_END)?;
    let c2 = build_intrinsics(
        "side",
        "cal:side:v1",
        "fw:gen:v1.0.0",
        900,
        1920,
        1080,
        T_END,
    )?;
    // Activate ONLY the reverse pair (ref -> side) so export must invert it and propagate lever-arm covariance!
    let ext_rev = build_extrinsics(&c1, &c2, "cal:ext:ref2side:v1", 25.0)?;

    activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1.clone(),
        "fresh-c1",
        TimestampNs(T_START + 1_000),
    )?;
    activate_intrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c2.clone(),
        "fresh-c2",
        TimestampNs(T_START + 2_000),
    )?;
    activate_extrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        ext_rev.clone(),
        "fresh-ext-rev",
        TimestampNs(T_START + 3_000),
    )?;

    // Clock sync with +50 ppm skew and 100 ppm^2 skew variance evaluated at +10 seconds!
    let clock_side = ClockSyncEstimate {
        reference_anchor: TimestampNs(T_START),
        offset_ns: 10_000,
        skew_ppm: 50,
        residual: SyncFitResidual {
            max_residual_ns: 100_000, // 0.1 ms baseline
            mean_squared_error_ns2: 5_000_000_000,
            offset_variance_ns2: 2_000_000,
            skew_variance_ppm2: 100, // sigma = 10 ppm -> over 10s, 2-sigma = 0.2 ms
            sample_count: 8,
        },
        validity: CaptureInterval::new(TimestampNs(T_START), TimestampNs(T_END))?,
        sample_evidence: vec![TimeSyncSample::new(
            1,
            TimestampNs(T_START),
            TimestampNs(T_START + 10_000),
            50_000,
        )?],
        evidence_root: ContentDigest::sha256(b"clock:side:v1"),
        generation: 1,
    };
    let mut clocks = BTreeMap::new();
    clocks.insert(cam2.clone(), clock_side);
    let coverage = CalibrationCoverageV1::new(
        ContentDigest::sha256(b"pv:fresh"),
        0.88,
        ContentDigest::sha256(b"bs:fresh"),
    )?;

    let query_t = TimestampNs(T_START + 10_000_000_000); // +10s after reference_anchor
    let cert_inv = cal.export_calibration_certificate_v1(&CalibrationCertificateExportRequest {
        certificate_id: "cert:fresh:rev:g1".to_owned(),
        generation: 1,
        world_frame: "site:fresh:ref-m".to_owned(),
        reference_camera: cam1.clone(),
        cameras: vec![cam1.clone(), cam2.clone()],
        clock_estimates: clocks.clone(),
        coverage: coverage.clone(),
        invalidators: vec![],
        now: query_t,
    })?;

    let side_entry = cert_inv
        .sensor(cam2.as_str())
        .ok_or("missing inverted side sensor")?;
    // 1. Linear clock skew propagation: 10_000 + (10s * 50 ppm) = 10_000 + 500_000 = 510_000 ns!
    assert!(
        (side_entry.time_offset_ns() - 510_000.0).abs() < 1e-6,
        "expected skew-propagated offset 510000 ns, got {}",
        side_entry.time_offset_ns()
    );
    // 2. Time alignment p95 includes 0.1 ms baseline + 0.2 ms 2-sigma skew drift = 0.3 ms!
    assert!(
        (cert_inv.residuals().time_alignment_p95_ms() - 0.3).abs() < 1e-6,
        "expected timeAlignmentP95Ms 0.3, got {}",
        cert_inv.residuals().time_alignment_p95_ms()
    );
    // 3. Lever-arm translation variance propagation on inverted extrinsics:
    //    sum of inverted translation variances MUST strictly exceed sum of raw translation variances
    //    because rotation variance couples through non-zero translation lever arm (~0.4 m)!
    let raw_t_sum: f64 = ext_rev
        .residual
        .covariance
        .translation_variance_umm2
        .iter()
        .map(|&v| v as f64 * 1e-18)
        .sum();
    let inv_t_sum: f64 = side_entry.uncertainty()[3..6].iter().sum();
    let raw_r_sum: f64 = ext_rev
        .residual
        .covariance
        .rotation_variance_urad2
        .iter()
        .map(|&v| v as f64 * 1e-12)
        .sum();
    if raw_r_sum > 0.0 {
        assert!(
            inv_t_sum > raw_t_sum,
            "inverted translation variance sum ({inv_t_sum}) must exceed raw ({raw_t_sum}) due to lever-arm coupling"
        );
    }

    // 4. Asymmetric invalidation: activate forward pair (side -> ref), then contradict
    //    ONLY reverse pair (ref -> side) -> export MUST still fail closed!
    let ext_fwd = build_extrinsics(&c2, &c1, "cal:ext:side2ref:v1", -25.0)?;
    activate_extrinsics_two_phase(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        ext_fwd,
        "fresh-ext-fwd",
        TimestampNs(T_START + 11_000_000_000),
    )?;
    let bad_corr = ExtrinsicsCorrespondence::new(
        999,
        9999,
        [200, 100, 2000],
        [-500, -500, 3500],
        (1_000_000_000, 540_000_000),
        (50_000_000, 50_000_000),
        TimestampNs(T_START + 12_000_000_000),
    )?;
    let _ = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::ExtrinsicsContradiction {
            source_camera: cam1.clone(),
            target_camera: cam2.clone(),
            correspondence: Box::new(bad_corr),
            tolerance_upx: 500_000,
        },
        corr("fresh-asym-inv", auth.region())?,
        None,
        TimestampNs(T_START + 12_000_000_000),
    )?;
    let asym_res = cal.export_calibration_certificate_v1(&CalibrationCertificateExportRequest {
        certificate_id: "cert:fresh:asym:g2".to_owned(),
        generation: 2,
        world_frame: "site:fresh:ref-m".to_owned(),
        reference_camera: cam1,
        cameras: vec![
            DeviceId::parse("dev:camera:ref")?,
            DeviceId::parse("dev:camera:side")?,
        ],
        clock_estimates: clocks,
        coverage,
        invalidators: vec![],
        now: TimestampNs(T_START + 13_000_000_000),
    });
    assert_eq!(
        asym_res.err().map(|e| e.error_id()),
        Some(ERR_CAL_INVALIDATED_001)
    );

    assert!(coord.check_all_terminal(&coord_binding).is_ok());
    assert!(cal.verify_audit_chain()?.chain_verified);
    Ok(())
}
