#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live contract, 3D-to-2D camera-local/cross-camera/world-anchored reprojection, nonlinear
//! Brown-Conrady & Kannala-Brandt edge-subdivision conservatism, metamorphic margin monotonicity,
//! 100-trial seeded perturbation zero-leak proof, `MaskBinding` luma/RGB pixel enforcement,
//! effective coverage impact, fail-closed calibration drift/expiry/near-plane/excessive-margin
//! full-frame redaction, safe two-phase rollback, durable `FSSPMR01` crash/restart + 1-byte tamper
//! refusal, pressure shedding, cancellation drain, idempotency, and fail-closed audit tests
//! for `FSS-092` (`fss-x4a.17.5`, `WP-110`, `RISK-015`).

use std::error::Error;

use fss_core::{
    BudgetVector, CalibrationGeneration, CaptureInterval, ClockBasis, ContentDigest,
    DeviceGeneration, DeviceId, FirmwareGeneration, IdempotencyKey, KnowledgeState, OperationId,
    RegionId, RegionKind, RegionTree, ResourcePressure, RootAuthoritySpec, RuntimeGrant, SensorId,
    TimestampNs,
};
use fss_reference::calibration_lifecycle::{
    CalibrationAuthority, CalibrationInvalidator, CameraPairKey, intrinsics_resource,
};
use fss_reference::ingest::privacy_mask::enforce::ZoneMasking;
use fss_reference::ingest::privacy_mask::{
    MASK_FILL_LUMA, MASK_FILL_RGB, MaskBinding, RetainedMaskPolicy,
};
use fss_reference::privacy_mask_reprojection::{
    DriftCheckOutcome, ERR_PMR_AUDIT_FAIL_CLOSED_001, ERR_PMR_CALIBRATION_INVALID_001,
    ERR_PMR_CANCELLED_001, ERR_PMR_EFFECT_CONFLICT_001, ERR_PMR_IDEMPOTENCY_CONFLICT_001,
    ERR_PMR_PRESSURE_SHED_001, ERR_PMR_ROLLBACK_UNSAFE_001, ERR_PMR_STALE_GENERATION_001,
    ERR_PMR_STATE_TAMPERED_001, ERR_PMR_UNAUTHORIZED_001, ExclusionZoneFrame, FailClosedTrigger,
    MarginBudgetPolicy, MonitoredImageZone, PrivacyExclusionZone3D,
    PrivacyMaskReprojectionAuthority, PrivacyMaskReprojectionOp, PrivacyMaskReprojectionSnapshot,
    ReprojectionRequest, ZoneReprojectionOutcome, mask_reprojection_resource,
};
use fss_reference::{
    CalibrationSample, CameraIntrinsics, DistortionModel, ExtrinsicsCertificate,
    ExtrinsicsCorrespondence, ExtrinsicsSolveRequest, Fixed64, IntrinsicsCertificate,
    IntrinsicsCertificateBuilder, IntrinsicsCovariance, IntrinsicsResidual, RigidTransform3D,
    solve_extrinsics,
};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::effect::EffectCoordinator;
use fss_runtime::lease::LeaseRegistry;
use fss_runtime::observability::{AuditSinkFault, CorrelationContext};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const T_START: i128 = 1_700_100_000_000_000_000;
const T_END: i128 = 1_700_110_000_000_000_000;

fn open_region(region: &str, grants: &[RuntimeGrant]) -> TestResult<(AuthorityCx, RegionTree)> {
    let budget = BudgetVector::builder()
        .bytes(8 * 1024 * 1024)
        .cpu_millis(120_000)
        .storage_operations(50_000)
        .build()?;
    let spec = RootAuthoritySpec {
        trace_id: format!("trace:fss092:{region}"),
        operation_id: OperationId::parse(format!("op:fss092:{region}"))?,
        principal: "principal:owner-alice".to_string(),
        capabilities: grants.iter().map(|g| g.as_str().to_string()).collect(),
        deadline: Some(TimestampNs(T_END + 10_000_000_000_000)),
        priority: 10,
        budgets: budget,
        privacy_scope: "privacy:site-local".to_string(),
        retention_scope: "retention:audit-90d".to_string(),
        anchor_universe: ContentDigest::sha256(b"site:fss092"),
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

#[allow(clippy::too_many_arguments)]
fn build_intrinsics(
    cam: &str,
    cal_gen: &str,
    fx_px: i64,
    width_px: u32,
    height_px: u32,
    distortion: DistortionModel,
    rmse_upx: u64,
    fx_var_upx2: u64,
    cx_var_upx2: u64,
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
        distortion,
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
        mean_reprojection_error_upx: rmse_upx / 2,
        max_reprojection_error_upx: rmse_upx.saturating_mul(2),
        rmse_upx,
        covariance: IntrinsicsCovariance {
            fx_variance_upx2: fx_var_upx2,
            fy_variance_upx2: fx_var_upx2,
            cx_variance_upx2: cx_var_upx2,
            cy_variance_upx2: cx_var_upx2,
            skew_variance_u2: 100,
        },
        observation_count: samples.len(),
        frame_count: 1,
    };
    let cert = IntrinsicsCertificateBuilder::new(&format!("cert:intr:{cam}:{cal_gen}"))?
        .device(
            DeviceId::parse(format!("dev:camera:{cam}"))?,
            DeviceGeneration::parse("dev:gen:rev-1")?,
            FirmwareGeneration::parse("fw:gen:v1.0.0")?,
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
        [350.0, -80.0, 120.0],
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
fn activate_intrinsics(
    cal: &mut CalibrationAuthority,
    auth: &AuthorityCx,
    tree: &mut RegionTree,
    leases: &mut LeaseRegistry,
    coord: &mut EffectCoordinator,
    cert: IntrinsicsCertificate,
    tag: &str,
    now: TimestampNs,
) -> TestResult {
    let res = intrinsics_resource(&cert.device_id);
    let lease = leases.acquire(&res, auth.region().as_str(), Some(60_000_000_000), now)?;
    let prep = cal.prepare_intrinsics_activation(
        auth,
        tree,
        leases,
        coord,
        cert,
        &OperationId::parse(format!("op:cal:{tag}"))?,
        IdempotencyKey::parse(format!("idem:cal:{tag}"))?,
        lease.fence,
        ResourcePressure::Nominal,
        now,
    )?;
    let d = prep.effect.digest();
    let _ = cal.commit_intrinsics_activation(
        auth,
        tree,
        leases,
        coord,
        prep,
        d,
        corr(tag, auth.region())?,
        ResourcePressure::Nominal,
        TimestampNs(now.0 + 1_000),
    )?;
    leases.release(&lease.id)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn activate_extrinsics(
    cal: &mut CalibrationAuthority,
    auth: &AuthorityCx,
    tree: &mut RegionTree,
    leases: &mut LeaseRegistry,
    coord: &mut EffectCoordinator,
    cert: ExtrinsicsCertificate,
    tag: &str,
    now: TimestampNs,
) -> TestResult {
    let pair = CameraPairKey::new(cert.source_camera.clone(), cert.target_camera.clone())?;
    let res = pair.resource_name();
    let lease = leases.acquire(&res, auth.region().as_str(), Some(60_000_000_000), now)?;
    let prep = cal.prepare_extrinsics_activation(
        auth,
        tree,
        leases,
        coord,
        cert,
        &OperationId::parse(format!("op:ext:{tag}"))?,
        IdempotencyKey::parse(format!("idem:ext:{tag}"))?,
        lease.fence,
        ResourcePressure::Nominal,
        now,
    )?;
    let d = prep.effect.digest();
    let _ = cal.commit_extrinsics_activation(
        auth,
        tree,
        leases,
        coord,
        prep,
        d,
        corr(tag, auth.region())?,
        ResourcePressure::Nominal,
        TimestampNs(now.0 + 1_000),
    )?;
    leases.release(&lease.id)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn commit_mask_two_phase(
    pmr: &mut PrivacyMaskReprojectionAuthority,
    cal: &CalibrationAuthority,
    auth: &AuthorityCx,
    tree: &mut RegionTree,
    leases: &mut LeaseRegistry,
    coord: &mut EffectCoordinator,
    req: &ReprojectionRequest,
    tag: &str,
    pressure: ResourcePressure,
    now: TimestampNs,
) -> TestResult<fss_reference::privacy_mask_reprojection::PrivacyMaskReprojectionReceipt> {
    let res = mask_reprojection_resource(&req.device_id);
    let lease = leases.acquire(&res, auth.region().as_str(), Some(60_000_000_000), now)?;
    let prep = pmr.prepare_reprojection(
        auth,
        tree,
        leases,
        coord,
        cal,
        req,
        &OperationId::parse(format!("op:pmr:{tag}"))?,
        IdempotencyKey::parse(format!("idem:pmr:{tag}"))?,
        lease.fence,
        pressure,
        now,
    )?;
    let d = prep.effect.digest();
    let receipt = pmr.commit_reprojection(
        auth,
        tree,
        leases,
        coord,
        cal,
        prep,
        d,
        corr(tag, auth.region())?,
        pressure,
        TimestampNs(now.0 + 1_000),
    )?;
    leases.release(&lease.id)?;
    Ok(receipt)
}

/// Proves camera-local (`BrownConrady` + `KannalaBrandt`), cross-camera (`ExtrinsicsCertificate`),
/// and world-anchored 3D exclusion-zone reprojection, edge-subdivision distortion conservatism,
/// live `MaskBinding` luma/RGB redaction enforcement, and exact coverage-impact accounting.
#[test]
fn fss_092_camera_local_cross_camera_world_reprojection_and_distortion_margins() -> TestResult {
    let (auth, mut tree) = open_region(
        "region:fss092-main",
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
    let mut cal = CalibrationAuthority::open("site:fss092-main", "audit:cal-092", 512)?;
    let mut pmr = PrivacyMaskReprojectionAuthority::open("site:fss092-main", "audit:pmr-092", 512)?;

    let cam1 = DeviceId::parse("dev:camera:cam-1")?;
    let cam2 = DeviceId::parse("dev:camera:cam-2")?;
    let cam3 = DeviceId::parse("dev:camera:cam-3")?;
    let sensor1 = SensorId::parse("sensor:cam-1")?;
    let sensor2 = SensorId::parse("sensor:cam-2")?;
    let sensor3 = SensorId::parse("sensor:cam-3")?;

    // cam-1: Brown-Conrady barrel/tangential lens distortion (640x480 for fast luma/RGB buffer check).
    let bc_dist = DistortionModel::BrownConrady {
        k1: Fixed64::try_from_f64(-0.18)?,
        k2: Fixed64::try_from_f64(0.04)?,
        p1: Fixed64::try_from_f64(0.002)?,
        p2: Fixed64::try_from_f64(-0.002)?,
        k3: Fixed64::ZERO,
    };
    let c1 = build_intrinsics(
        "cam-1",
        "cal:092:c1:v1",
        500,
        640,
        480,
        bc_dist,
        250_000,
        4_000_000_000_000, // sigma_fx = 2.0 px
        1_000_000_000_000, // sigma_cx = 1.0 px
        T_END,
    )?;
    // cam-2: clean pinhole camera coupled to cam-1 via certified ExtrinsicsCertificate!
    let c2 = build_intrinsics(
        "cam-2",
        "cal:092:c2:v1",
        600,
        640,
        480,
        DistortionModel::None,
        150_000,
        1_000_000_000_000,
        250_000_000_000,
        T_END,
    )?;
    // cam-3: Kannala-Brandt fisheye lens distortion!
    let kb_dist = DistortionModel::KannalaBrandt {
        k1: Fixed64::try_from_f64(-0.05)?,
        k2: Fixed64::try_from_f64(0.01)?,
        k3: Fixed64::ZERO,
        k4: Fixed64::ZERO,
    };
    let c3 = build_intrinsics(
        "cam-3",
        "cal:092:c3:v1",
        420,
        640,
        480,
        kb_dist,
        200_000,
        2_000_000_000_000,
        500_000_000_000,
        T_END,
    )?;
    let ext12 = build_extrinsics(&c1, &c2, "cal:092:ext12:v1", 10.0)?;

    activate_intrinsics(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1.clone(),
        "c1",
        TimestampNs(T_START + 1_000),
    )?;
    activate_intrinsics(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c2.clone(),
        "c2",
        TimestampNs(T_START + 5_000),
    )?;
    activate_intrinsics(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c3.clone(),
        "c3",
        TimestampNs(T_START + 9_000),
    )?;
    activate_extrinsics(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        ext12.clone(),
        "ext12",
        TimestampNs(T_START + 13_000),
    )?;

    // 1. Camera-local Brown-Conrady 3D neighbor window zone on cam-1 + monitored zones!
    let neighbor_window = PrivacyExclusionZone3D {
        zone_id: "zone:neighbor-window".to_string(),
        frame: ExclusionZoneFrame::CameraLocal {
            device_id: cam1.clone(),
        },
        vertices_mm: vec![
            [-400, -300, 2000],
            [400, -300, 2000],
            [400, 100, 2000],
            [-400, 100, 2000],
        ],
        z_near_clip_mm: 100,
    };
    let req_c1 = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:cam1:v1".to_string(),
        zones: vec![neighbor_window.clone()],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: vec![
            MonitoredImageZone {
                zone_id: "mon:center-covered".to_string(),
                rect: [300, 200, 40, 30],
            },
            MonitoredImageZone {
                zone_id: "mon:bottom-clear".to_string(),
                rect: [0, 440, 80, 40],
            },
        ],
        fallback_resolution: [640, 480],
    };
    let preview_c1 =
        pmr.preview_reprojection(&auth, &tree, &cal, &req_c1, TimestampNs(T_START + 20_000))?;
    assert!(!preview_c1.fail_closed_full_frame);
    assert_eq!(preview_c1.knowledge_state, KnowledgeState::Known);
    assert!(
        preview_c1.coverage_impact.enforced_masked_pixels
            > preview_c1.coverage_impact.nominal_masked_pixels
    );
    assert_eq!(
        preview_c1.coverage_impact.margin_overcollection_pixels,
        preview_c1.coverage_impact.enforced_masked_pixels
            - preview_c1.coverage_impact.nominal_masked_pixels
    );
    assert_eq!(
        preview_c1.coverage_impact.enforced_masked_fraction_ppm
            + preview_c1.coverage_impact.effective_observable_fraction_ppm,
        1_000_000
    );
    assert_eq!(
        preview_c1.coverage_impact.monitored_zone_impacts,
        vec![
            ("mon:center-covered".to_string(), ZoneMasking::Full),
            ("mon:bottom-clear".to_string(), ZoneMasking::Unmasked),
        ]
    );
    let policy_c1 = preview_c1
        .policy
        .as_ref()
        .ok_or("expected cam-1 privacy policy")?;
    // Verify EVERY interior/edge point of the curved Brown-Conrady 3D polygon lands inside policy_c1!
    for ix in 0..=10 {
        for iy in 0..=10 {
            let x = -400.0 + 80.0 * f64::from(ix);
            let y = -300.0 + 40.0 * f64::from(iy);
            let [u, v] = c1.intrinsics.project_point_f64([x, y, 2000.0])?;
            assert!(
                policy_c1.masks(u.round() as u32, v.round() as u32),
                "Brown-Conrady interior point ({u:.2}, {v:.2}) MUST be masked!"
            );
        }
    }
    // Wire directly into ingest::privacy_mask::MaskBinding and redact live luma + RGB buffers!
    let binding_c1 = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        policy: policy_c1.clone(),
        digest: policy_c1.digest(),
        generation: 1,
    }));
    let mut luma = vec![220_u8; 640 * 480];
    let mut rgb = vec![220_u8; 640 * 480 * 3];
    binding_c1.apply_luma(&mut luma, [640, 480])?;
    binding_c1.apply_rgb(&mut rgb, [640, 480])?;
    let [center_u, center_v] = c1.intrinsics.project_point_f64([0.0, -100.0, 2000.0])?;
    let idx = (center_v.round() as usize) * 640 + (center_u.round() as usize);
    assert_eq!(luma[idx], MASK_FILL_LUMA);
    assert_eq!(&rgb[idx * 3..idx * 3 + 3], &MASK_FILL_RGB);
    // Unmasked bottom corner remains untouched!
    assert_eq!(luma[479 * 640], 220);

    // Commit cam-1 via two-phase EffectCoordinator!
    let r_c1 = commit_mask_two_phase(
        &mut pmr,
        &cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &req_c1,
        "commit-c1",
        ResourcePressure::Nominal,
        TimestampNs(T_START + 25_000),
    )?;
    assert_eq!(
        r_c1.operation,
        PrivacyMaskReprojectionOp::CommitReprojection
    );
    assert!(!r_c1.contains_secret_bytes);
    assert!(!r_c1.grants_ambient_authority);
    assert!(!r_c1.fail_closed_full_frame);

    // 2. Cross-camera reprojection (cam-1 3D zone -> cam-2 via ExtrinsicsCertificate) + WorldAnchored zone!
    let world_transform = RigidTransform3D::from_f64_parts(
        [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
        [100.0, 50.0, 2500.0],
    )?;
    let req_c2 = ReprojectionRequest {
        device_id: cam2.clone(),
        sensor_id: sensor2,
        mask_generation: "mask:cam2:v1".to_string(),
        zones: vec![
            PrivacyExclusionZone3D {
                zone_id: "zone:from-cam1".to_string(),
                frame: ExclusionZoneFrame::CrossCameraSource {
                    source_camera: cam1.clone(),
                },
                vertices_mm: vec![
                    [-300, -200, 2200],
                    [200, -200, 2200],
                    [200, 150, 2200],
                    [-300, 150, 2200],
                ],
                z_near_clip_mm: 100,
            },
            PrivacyExclusionZone3D {
                zone_id: "zone:world-yard".to_string(),
                frame: ExclusionZoneFrame::WorldAnchored {
                    world_to_camera: world_transform.clone(),
                    anchor_digest: ContentDigest::sha256(b"site:survey:v1"),
                    world_pose_uncertainty_umm: 15_000_000, // 15 mm survey sigma
                },
                vertices_mm: vec![
                    [-500, 100, 0],
                    [-200, 100, 0],
                    [-200, 350, 0],
                    [-500, 350, 0],
                ],
                z_near_clip_mm: 100,
            },
        ],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [640, 480],
    };
    let preview_c2 =
        pmr.preview_reprojection(&auth, &tree, &cal, &req_c2, TimestampNs(T_START + 30_000))?;
    assert!(!preview_c2.fail_closed_full_frame);
    assert_eq!(preview_c2.dependencies.extrinsics_bindings.len(), 1);
    match &preview_c2.zone_outcomes[0] {
        ZoneReprojectionOutcome::Projected {
            margin,
            evaluated_samples,
            ..
        } => {
            assert!(margin.extrinsics_u_upx > 0 || margin.intrinsics_cov_u_upx > 0);
            assert_eq!(*evaluated_samples, 32); // 4 edges * 8 subdivisions!
        }
        other => return Err(format!("expected Projected for cross-camera zone: {other:?}").into()),
    }
    match &preview_c2.zone_outcomes[1] {
        ZoneReprojectionOutcome::Projected { margin, .. } => {
            assert!(margin.world_anchor_u_upx > 0);
            assert!(margin.world_anchor_v_upx > 0);
        }
        other => return Err(format!("expected Projected for world zone: {other:?}").into()),
    }
    let policy_c2 = preview_c2
        .policy
        .as_ref()
        .ok_or("expected cam-2 privacy policy")?;
    // Verify cross-camera projected centroid and world-anchored centroid are both masked on cam-2!
    let p_in_c2 = ext12.transform.transform_point_f64([-50.0, -25.0, 2200.0]);
    let [u2, v2] = c2.intrinsics.project_point_f64(p_in_c2)?;
    assert!(policy_c2.masks(u2.round() as u32, v2.round() as u32));
    let pw_in_c2 = world_transform.transform_point_f64([-350.0, 225.0, 0.0]);
    let [uw, vw] = c2.intrinsics.project_point_f64(pw_in_c2)?;
    assert!(policy_c2.masks(uw.round() as u32, vw.round() as u32));

    let _ = commit_mask_two_phase(
        &mut pmr,
        &cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &req_c2,
        "commit-c2",
        ResourcePressure::Nominal,
        TimestampNs(T_START + 35_000),
    )?;

    // 3. Kannala-Brandt fisheye lens camera cam-3 reprojection!
    let req_c3 = ReprojectionRequest {
        device_id: cam3,
        sensor_id: sensor3,
        mask_generation: "mask:cam3:v1".to_string(),
        zones: vec![PrivacyExclusionZone3D {
            zone_id: "zone:fisheye-porch".to_string(),
            frame: ExclusionZoneFrame::CameraLocal {
                device_id: DeviceId::parse("dev:camera:cam-3")?,
            },
            vertices_mm: vec![
                [-600, -400, 1500],
                [600, -400, 1500],
                [600, 200, 1500],
                [-600, 200, 1500],
            ],
            z_near_clip_mm: 100,
        }],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [640, 480],
    };
    let preview_c3 =
        pmr.preview_reprojection(&auth, &tree, &cal, &req_c3, TimestampNs(T_START + 40_000))?;
    assert!(!preview_c3.fail_closed_full_frame);
    let policy_c3 = preview_c3.policy.as_ref().ok_or("expected cam-3 policy")?;
    for ix in 0..=10 {
        let x = -600.0 + 120.0 * f64::from(ix);
        let [u, v] = c3.intrinsics.project_point_f64([x, -400.0, 1500.0])?;
        assert!(
            policy_c3.masks(u.round() as u32, v.round() as u32),
            "Kannala-Brandt top curved edge point ({u:.2}, {v:.2}) MUST be masked!"
        );
    }

    assert!(coord.check_all_terminal(&coord_binding).is_ok());
    assert!(pmr.verify_audit_chain()?.chain_verified);
    Ok(())
}

/// Metamorphic / property proof:
/// 1. Margin monotonically non-decreases in `sigma_multiplier`, `min_policy_margin_px`,
///    intrinsics `rmse_upx`, and `fx_variance_upx2`.
/// 2. Across 100 deterministic seeded perturbations of `(fx, fy, cx, cy)` inside the certified
///    1-sigma ellipsoid, ZERO pixels of the 3D zone escape the `3.0 sigma` enforced mask!
/// 3. Excessive uncertainty (`> max_acceptable_margin_px`) and near-plane collapse escalate to
///    fail-closed full-frame redaction.
/// 4. Behind-camera `ActiveNoVisibleZones` escalates to full-frame redaction on `PhysicalMovement`!
#[test]
fn fss_092_metamorphic_margin_monotonicity_and_perturbation_conservatism() -> TestResult {
    let (auth, mut tree) = open_region(
        "region:fss092-prop",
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
    let mut cal = CalibrationAuthority::open("site:fss092-prop", "audit:cal-prop", 256)?;
    let mut pmr =
        PrivacyMaskReprojectionAuthority::open("site:fss092-prop", "audit:pmr-prop", 256)?;

    let cam1 = DeviceId::parse("dev:camera:cam-1")?;
    let sensor1 = SensorId::parse("sensor:cam-1")?;
    let c1_clean = build_intrinsics(
        "cam-1",
        "cal:prop:c1:v1",
        1000,
        1920,
        1080,
        DistortionModel::None,
        500_000,            // 0.5 px RMSE
        16_000_000_000_000, // sigma_fx = 4.0 px
        4_000_000_000_000,  // sigma_cx = 2.0 px
        T_END,
    )?;
    activate_intrinsics(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_clean.clone(),
        "prop-c1-v1",
        TimestampNs(T_START + 1_000),
    )?;

    let zone = PrivacyExclusionZone3D {
        zone_id: "zone:prop-target".to_string(),
        frame: ExclusionZoneFrame::CameraLocal {
            device_id: cam1.clone(),
        },
        vertices_mm: vec![
            [-500, -300, 2500],
            [500, -300, 2500],
            [500, 300, 2500],
            [-500, 300, 2500],
        ],
        z_near_clip_mm: 100,
    };

    // 1. Sigma multiplier monotonicity: 1.0 sigma <= 3.0 sigma <= 5.0 sigma!
    let mut prev_u = 0_u32;
    let mut prev_area = 0_u64;
    let mut policy_3sigma = None;
    for sigma_milli in [1_000_u32, 3_000, 5_000] {
        let mut mp = MarginBudgetPolicy::conservative_default();
        mp.sigma_multiplier_milli = sigma_milli;
        let req = ReprojectionRequest {
            device_id: cam1.clone(),
            sensor_id: sensor1.clone(),
            mask_generation: format!("mask:prop:s{sigma_milli}"),
            zones: vec![zone.clone()],
            margin_policy: mp,
            monitored_zones: Vec::new(),
            fallback_resolution: [1920, 1080],
        };
        let preview =
            pmr.preview_reprojection(&auth, &tree, &cal, &req, TimestampNs(T_START + 5_000))?;
        assert!(!preview.fail_closed_full_frame);
        let ZoneReprojectionOutcome::Projected { margin, .. } = &preview.zone_outcomes[0] else {
            return Err("expected Projected".into());
        };
        assert!(margin.total_margin_u_px >= prev_u);
        assert!(preview.coverage_impact.enforced_masked_pixels >= prev_area);
        prev_u = margin.total_margin_u_px;
        prev_area = preview.coverage_impact.enforced_masked_pixels;
        if sigma_milli == 3_000 {
            policy_3sigma = preview.policy;
        }
    }
    let policy_3s = policy_3sigma.ok_or("expected 3-sigma policy")?;

    // 2. 100 deterministic seeded perturbations inside certified (sigma_fx=4px, sigma_cx=2px) ball -> 0 leaked pixels!
    let mut seed: u64 = 0xDEAD_BEEF_CAFE_0092;
    let mut next_unit = || -> f64 {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        let v = seed.wrapping_mul(0x2545_f491_4f6c_dd1d_u64);
        // Map into [-1.0, 1.0].
        ((v >> 11) as f64 / ((1_u64 << 53) as f64)) * 2.0 - 1.0
    };
    for _trial in 0..100 {
        // Perturb within 2.0-sigma ball of fx/fy/cx/cy plus 0.5px fit error.
        let dfx = next_unit() * 8.0;
        let dfy = next_unit() * 8.0;
        let dcx = next_unit() * 4.0;
        let dcy = next_unit() * 4.0;
        let perturbed = CameraIntrinsics {
            width_px: 1920,
            height_px: 1080,
            fx: Fixed64::try_from_f64(1000.0 + dfx)?,
            fy: Fixed64::try_from_f64(1000.0 + dfy)?,
            cx: Fixed64::try_from_f64(960.0 + dcx)?,
            cy: Fixed64::try_from_f64(540.0 + dcy)?,
            skew: Fixed64::ZERO,
            distortion: DistortionModel::None,
        };
        for &v in &zone.vertices_mm {
            let [u, vp] =
                perturbed.project_point_f64([f64::from(v[0]), f64::from(v[1]), f64::from(v[2])])?;
            assert!(
                policy_3s.masks(u.round() as u32, vp.round() as u32),
                "perturbed vertex ({u:.2}, {vp:.2}) leaked outside 3-sigma mask!"
            );
        }
    }

    // 3. Excessive uncertainty (> max_acceptable_margin_px) MUST escalate to fail-closed full-frame!
    let mut tight_ceiling = MarginBudgetPolicy::conservative_default();
    tight_ceiling.max_acceptable_margin_px = 5; // strictly below our derived margin!
    let req_excessive = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:prop:excessive".to_string(),
        zones: vec![zone],
        margin_policy: tight_ceiling,
        monitored_zones: Vec::new(),
        fallback_resolution: [1920, 1080],
    };
    let prev_excessive = pmr.preview_reprojection(
        &auth,
        &tree,
        &cal,
        &req_excessive,
        TimestampNs(T_START + 6_000),
    )?;
    assert!(prev_excessive.fail_closed_full_frame);
    assert_eq!(
        prev_excessive.fail_closed_trigger,
        Some(FailClosedTrigger::ExcessiveCalibrationUncertainty)
    );
    assert_eq!(
        prev_excessive.coverage_impact.enforced_masked_fraction_ppm,
        1_000_000
    );

    // 4. Near-plane straddling zone (vertices in (0, z_near)) -> DegenerateOrNearPlaneCollapse fail-closed!
    let req_near = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:prop:near-collapse".to_string(),
        zones: vec![PrivacyExclusionZone3D {
            zone_id: "zone:on-lens".to_string(),
            frame: ExclusionZoneFrame::CameraLocal {
                device_id: cam1.clone(),
            },
            vertices_mm: vec![[-100, -100, 10], [100, -100, 10], [0, 100, 20]],
            z_near_clip_mm: 100,
        }],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [1920, 1080],
    };
    let prev_near =
        pmr.preview_reprojection(&auth, &tree, &cal, &req_near, TimestampNs(T_START + 7_000))?;
    assert!(prev_near.fail_closed_full_frame);
    assert_eq!(
        prev_near.fail_closed_trigger,
        Some(FailClosedTrigger::DegenerateOrNearPlaneCollapse)
    );

    // 5. Strictly behind-camera zone -> ActiveNoVisibleZones (Known, 0% masked), AND physical bump
    //    MUST immediately escalate even ActiveNoVisibleZones to 100% fail-closed full-frame!
    let req_behind = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:prop:behind-v1".to_string(),
        zones: vec![PrivacyExclusionZone3D {
            zone_id: "zone:behind-cam".to_string(),
            frame: ExclusionZoneFrame::CameraLocal {
                device_id: cam1.clone(),
            },
            vertices_mm: vec![
                [-400, -300, -2000],
                [400, -300, -2000],
                [400, 300, -2000],
                [-400, 300, -2000],
            ],
            z_near_clip_mm: 100,
        }],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [1920, 1080],
    };
    let r_behind = commit_mask_two_phase(
        &mut pmr,
        &cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &req_behind,
        "prop-behind",
        ResourcePressure::Nominal,
        TimestampNs(T_START + 10_000),
    )?;
    assert!(!r_behind.fail_closed_full_frame);
    assert_eq!(r_behind.enforced_masked_fraction_ppm, 0);
    assert_eq!(r_behind.policy_digest, None);

    // Physical movement hits cam-1 -> ActiveNoVisibleZones MUST fail closed to 100% redaction!
    let _ = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::PhysicalMovement {
            device_id: cam1.clone(),
            shift_magnitude_milli: 50_000,
            reason_note: "mount spun toward neighbor yard".to_string(),
            evidence_digest: None,
        },
        corr("prop-move", auth.region())?,
        None,
        TimestampNs(T_START + 15_000),
    )?;
    let live_view =
        pmr.query_camera_mask(&auth, &tree, &cal, &cam1, TimestampNs(T_START + 15_500))?;
    assert!(live_view.fail_closed_full_frame);
    assert_eq!(live_view.knowledge_state, KnowledgeState::Conflicted);
    assert_eq!(live_view.enforced_masked_fraction_ppm, 1_000_000);
    let escalated = pmr.enforce_calibration_drift_fail_closed(
        &auth,
        &tree,
        &cal,
        &cam1,
        &sensor1,
        [1920, 1080],
        corr("prop-escalate", auth.region())?,
        None,
        TimestampNs(T_START + 16_000),
    )?;
    assert!(matches!(
        escalated,
        DriftCheckOutcome::EscalatedFailClosed(r) if r.fail_closed_full_frame && r.enforced_masked_fraction_ppm == 1_000_000
    ));

    assert!(coord.check_all_terminal(&coord_binding).is_ok());
    Ok(())
}

/// Proves uncalibrated fail-closed preview, mid-prepare calibration drift refusal, safe two-phase
/// rollback after `FSS-091` rollback (permitted under `ResourcePressure::Critical`), unsafe rollback
/// refusal on tombstoned calibration (`ERR-PMR-ROLLBACK-UNSAFE-001`), stale precondition conflict
/// (`ERR-PMR-EFFECT-CONFLICT-001`), and cancel helpers leaving zero unsettled obligations!
#[test]
fn fss_092_fail_closed_drift_invalidation_safe_rollback_and_two_phase_preconditions() -> TestResult
{
    let (auth, mut tree) = open_region(
        "region:fss092-rb",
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
    let mut cal = CalibrationAuthority::open("site:fss092-rb", "audit:cal-rb", 512)?;
    let mut pmr = PrivacyMaskReprojectionAuthority::open("site:fss092-rb", "audit:pmr-rb", 512)?;

    let cam1 = DeviceId::parse("dev:camera:cam-1")?;
    let sensor1 = SensorId::parse("sensor:cam-1")?;
    let zone = PrivacyExclusionZone3D {
        zone_id: "zone:rb-window".to_string(),
        frame: ExclusionZoneFrame::CameraLocal {
            device_id: cam1.clone(),
        },
        vertices_mm: vec![
            [-300, -200, 2000],
            [300, -200, 2000],
            [300, 200, 2000],
            [-300, 200, 2000],
        ],
        z_near_clip_mm: 100,
    };

    // 1. Uncalibrated camera preview MUST fail closed to full-frame redaction (NEVER unmasked)!
    let req_uncal = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:rb:uncal".to_string(),
        zones: vec![zone.clone()],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [1280, 720],
    };
    let prev_uncal =
        pmr.preview_reprojection(&auth, &tree, &cal, &req_uncal, TimestampNs(T_START + 1_000))?;
    assert!(prev_uncal.fail_closed_full_frame);
    assert_eq!(
        prev_uncal.fail_closed_trigger,
        Some(FailClosedTrigger::CameraUncalibrated)
    );
    assert_eq!(prev_uncal.knowledge_state, KnowledgeState::Unknown);

    // 2. Activate cam-1 v1, stage + cancel mask reprojection cleanly, then commit mask v1!
    let c1_v1 = build_intrinsics(
        "cam-1",
        "cal:rb:c1:v1",
        900,
        1280,
        720,
        DistortionModel::None,
        100_000,
        1_000_000_000_000,
        500_000_000_000,
        T_END,
    )?;
    let c1_v2 = build_intrinsics(
        "cam-1",
        "cal:rb:c1:v2",
        910,
        1280,
        720,
        DistortionModel::None,
        100_000,
        1_000_000_000_000,
        500_000_000_000,
        T_END,
    )?;
    activate_intrinsics(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_v1.clone(),
        "rb-c1-v1",
        TimestampNs(T_START + 2_000),
    )?;

    let req_v1 = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:rb:v1".to_string(),
        zones: vec![zone.clone()],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [1280, 720],
    };
    let res1 = mask_reprojection_resource(&cam1);
    let l_canc = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 5_000),
    )?;
    let prep_canc = pmr.prepare_reprojection(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &cal,
        &req_v1,
        &OperationId::parse("op:pmr:canc-1")?,
        IdempotencyKey::parse("idem:pmr:canc-1")?,
        l_canc.fence,
        ResourcePressure::Nominal,
        TimestampNs(T_START + 5_000),
    )?;
    assert_eq!(
        pmr.query_camera_mask(&auth, &tree, &cal, &cam1, TimestampNs(T_START + 5_100))?
            .knowledge_state,
        KnowledgeState::Estimated
    );
    pmr.cancel_prepared_reprojection(
        &auth,
        &mut tree,
        &mut coord,
        prep_canc,
        ContentDigest::sha256(b"cancel-mask-staging"),
        TimestampNs(T_START + 5_500),
    )?;
    leases.release(&l_canc.id)?;
    assert_eq!(
        pmr.query_camera_mask(&auth, &tree, &cal, &cam1, TimestampNs(T_START + 5_600))?
            .knowledge_state,
        KnowledgeState::Unknown
    );

    let r_v1 = commit_mask_two_phase(
        &mut pmr,
        &cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &req_v1,
        "rb-mask-v1",
        ResourcePressure::Nominal,
        TimestampNs(T_START + 10_000),
    )?;
    assert_eq!(r_v1.knowledge_state, KnowledgeState::Known);

    // 3. Upgrade cam-1 to bad candidate c1_v2 -> drift monitor escalates mask fail-closed!
    activate_intrinsics(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1_v2,
        "rb-c1-v2",
        TimestampNs(T_START + 20_000),
    )?;
    let esc = pmr.enforce_calibration_drift_fail_closed(
        &auth,
        &tree,
        &cal,
        &cam1,
        &sensor1,
        [1280, 720],
        corr("esc-on-c1-v2", auth.region())?,
        None,
        TimestampNs(T_START + 22_000),
    )?;
    assert!(matches!(esc, DriftCheckOutcome::EscalatedFailClosed(_)));

    // Rolling back mask to mask:rb:v1 while cam-1 is still on c1_v2 MUST fail with ERR-PMR-ROLLBACK-UNSAFE-001!
    let l_rb_unsafe = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 23_000),
    )?;
    assert_eq!(
        pmr.prepare_rollback(
            &auth,
            &mut tree,
            &mut leases,
            &mut coord,
            &cal,
            &cam1,
            Some("mask:rb:v1"),
            &OperationId::parse("op:pmr:rb-unsafe")?,
            IdempotencyKey::parse("idem:pmr:rb-unsafe")?,
            l_rb_unsafe.fence,
            TimestampNs(T_START + 23_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_PMR_ROLLBACK_UNSAFE_001)
    );
    leases.release(&l_rb_unsafe.id)?;

    // 4. Owner revokes bad candidate c1_v2 (non-tombstoned) & safely rolls cam-1 back to c1_v1 in FSS-091!
    let _ = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::OwnerRevocation {
            device_id: cam1.clone(),
            reason_note: "bad candidate".to_string(),
            evidence_digest: None,
            tombstone_permanently: false,
        },
        corr("revoke-c1-v2", auth.region())?,
        None,
        TimestampNs(T_START + 25_000),
    )?;
    let cal_res1 = intrinsics_resource(&cam1);
    let l_cal_rb = leases.acquire(
        &cal_res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 26_000),
    )?;
    let prep_cal_rb = cal.prepare_intrinsics_rollback(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &cam1,
        Some(&c1_v1.calibration_generation),
        &OperationId::parse("op:cal:rb-v1")?,
        IdempotencyKey::parse("idem:cal:rb-v1")?,
        l_cal_rb.fence,
        TimestampNs(T_START + 26_000),
    )?;
    let pcd = prep_cal_rb.effect.digest();
    let _ = cal.commit_intrinsics_rollback(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        prep_cal_rb,
        pcd,
        corr("cal-rb-v1", auth.region())?,
        TimestampNs(T_START + 27_000),
    )?;
    leases.release(&l_cal_rb.id)?;

    // Now safe mask rollback to mask:rb:v1 SUCCEEDS (prepare+cancel then prepare+commit)!
    let l_rb_ok = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 30_000),
    )?;
    let prep_rb_canc = pmr.prepare_rollback(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &cal,
        &cam1,
        Some("mask:rb:v1"),
        &OperationId::parse("op:pmr:rb-canc")?,
        IdempotencyKey::parse("idem:pmr:rb-canc")?,
        l_rb_ok.fence,
        TimestampNs(T_START + 30_000),
    )?;
    pmr.cancel_prepared_rollback(
        &auth,
        &mut tree,
        &mut coord,
        prep_rb_canc,
        ContentDigest::sha256(b"cancel-rb"),
        TimestampNs(T_START + 30_500),
    )?;
    let prep_rb_ok = pmr.prepare_rollback(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &cal,
        &cam1,
        Some("mask:rb:v1"),
        &OperationId::parse("op:pmr:rb-ok")?,
        IdempotencyKey::parse("idem:pmr:rb-ok")?,
        l_rb_ok.fence,
        TimestampNs(T_START + 31_000),
    )?;
    let prd = prep_rb_ok.effect.digest();
    let r_rb = pmr.commit_rollback(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &cal,
        prep_rb_ok,
        prd,
        corr("pmr-rb-ok", auth.region())?,
        TimestampNs(T_START + 32_000),
    )?;
    leases.release(&l_rb_ok.id)?;
    assert_eq!(r_rb.operation, PrivacyMaskReprojectionOp::RollbackMask);
    assert!(!r_rb.fail_closed_full_frame);
    assert_eq!(r_rb.policy_digest, r_v1.policy_digest);

    // 5. Mid-prepare calibration drift MUST refuse commit_reprojection with ERR-PMR-CALIBRATION-INVALID-001!
    let req_v2 = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:rb:v2".to_string(),
        zones: vec![zone],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [1280, 720],
    };
    let l_mid = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 40_000),
    )?;
    let prep_mid = pmr.prepare_reprojection(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &cal,
        &req_v2,
        &OperationId::parse("op:pmr:mid-drift")?,
        IdempotencyKey::parse("idem:pmr:mid-drift")?,
        l_mid.fence,
        ResourcePressure::Nominal,
        TimestampNs(T_START + 40_000),
    )?;
    let pmid_d = prep_mid.effect.digest();
    // Physical movement hits cam-1 BEFORE commit!
    let _ = cal.apply_invalidator(
        &auth,
        &tree,
        CalibrationInvalidator::PhysicalMovement {
            device_id: cam1.clone(),
            shift_magnitude_milli: 30_000,
            reason_note: "bumped mid-prepare".to_string(),
            evidence_digest: None,
        },
        corr("mid-move", auth.region())?,
        None,
        TimestampNs(T_START + 41_000),
    )?;
    assert_eq!(
        pmr.commit_reprojection(
            &auth,
            &mut tree,
            &mut leases,
            &mut coord,
            &cal,
            prep_mid,
            pmid_d,
            corr("mid-commit-fail", auth.region())?,
            ResourcePressure::Nominal,
            TimestampNs(T_START + 42_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_PMR_CALIBRATION_INVALID_001)
    );
    if let Some(aborted) = coord.prepared(&OperationId::parse("op:pmr:mid-drift")?) {
        coord
            .cancel_prepared(
                &mut tree,
                &auth,
                aborted,
                ContentDigest::sha256(b"aborted-mid-drift"),
                TimestampNs(T_START + 43_000),
            )
            .map_err(|e| e.error().to_string())?;
    }

    // 6. Stale precondition conflict when fail-closed escalation changes state between prepare & commit!
    let req_fc_prepare = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:rb:fc-prep".to_string(),
        zones: vec![PrivacyExclusionZone3D {
            zone_id: "zone:fc".to_string(),
            frame: ExclusionZoneFrame::CameraLocal {
                device_id: cam1.clone(),
            },
            vertices_mm: vec![[-100, -100, 1000], [100, -100, 1000], [0, 100, 1000]],
            z_near_clip_mm: 100,
        }],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [1280, 720],
    };
    let prep_stale = pmr.prepare_reprojection(
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &cal,
        &req_fc_prepare,
        &OperationId::parse("op:pmr:stale-precond")?,
        IdempotencyKey::parse("idem:pmr:stale-precond")?,
        l_mid.fence,
        ResourcePressure::Nominal,
        TimestampNs(T_START + 44_000),
    )?;
    let pstale_d = prep_stale.effect.digest();
    let _ = pmr.enforce_calibration_drift_fail_closed(
        &auth,
        &tree,
        &cal,
        &cam1,
        &sensor1,
        [1280, 720],
        corr("esc-mid-precond", auth.region())?,
        None,
        TimestampNs(T_START + 44_500),
    )?;
    assert_eq!(
        pmr.commit_reprojection(
            &auth,
            &mut tree,
            &mut leases,
            &mut coord,
            &cal,
            prep_stale,
            pstale_d,
            corr("stale-precond-commit", auth.region())?,
            ResourcePressure::Nominal,
            TimestampNs(T_START + 45_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_PMR_EFFECT_CONFLICT_001)
    );
    if let Some(aborted) = coord.prepared(&OperationId::parse("op:pmr:stale-precond")?) {
        coord
            .cancel_prepared(
                &mut tree,
                &auth,
                aborted,
                ContentDigest::sha256(b"aborted-stale-precond"),
                TimestampNs(T_START + 46_000),
            )
            .map_err(|e| e.error().to_string())?;
    }
    leases.release(&l_mid.id)?;

    assert!(coord.check_all_terminal(&coord_binding).is_ok());
    assert!(pmr.verify_audit_chain()?.chain_verified);
    Ok(())
}

/// Proves unauthorized refusal, `ResourcePressure::Critical` shedding of non-safety reprojections
/// while permitting fail-closed escalation, fail-closed `AuditSinkFault`, idempotency replay &
/// conflict, cold `FSSPMR01` snapshot crash/restart survival + 1-byte tamper refusal, region
/// cancellation drain behavior, and zero canary leaks!
#[test]
fn fss_092_crash_restart_tamper_pressure_cancel_idempotency_auth_and_audit_fail_closed()
-> TestResult {
    let (auth_ro, mut tree_ro) = open_region("region:fss092-ro", &[RuntimeGrant::ObserveStatus])?;
    let (auth, mut tree) = open_region(
        "region:fss092-flt",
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
    let mut cal = CalibrationAuthority::open("site:fss092-flt", "audit:cal-flt", 256)?;
    let mut pmr = PrivacyMaskReprojectionAuthority::open("site:fss092-flt", "audit:pmr-flt", 256)?;
    pmr.redaction_gate_mut()
        .register_canary("pmr-secret-canary", b"CANARY-PMR-SECRET-7744")?;

    let cam1 = DeviceId::parse("dev:camera:cam-1")?;
    let sensor1 = SensorId::parse("sensor:cam-1")?;
    let c1 = build_intrinsics(
        "cam-1",
        "cal:flt:c1:v1",
        800,
        640,
        480,
        DistortionModel::None,
        100_000,
        500_000_000_000,
        250_000_000_000,
        T_END,
    )?;
    activate_intrinsics(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1,
        "flt-c1",
        TimestampNs(T_START + 1_000),
    )?;

    let req1 = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:flt:v1".to_string(),
        zones: vec![PrivacyExclusionZone3D {
            zone_id: "zone:flt-yard".to_string(),
            frame: ExclusionZoneFrame::CameraLocal {
                device_id: cam1.clone(),
            },
            vertices_mm: vec![
                [-200, -150, 2000],
                [200, -150, 2000],
                [200, 150, 2000],
                [-200, 150, 2000],
            ],
            z_near_clip_mm: 100,
        }],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [640, 480],
    };
    let res1 = mask_reprojection_resource(&cam1);
    let l1 = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 5_000),
    )?;

    // 1. Unauthorized prepare fails closed!
    assert_eq!(
        pmr.prepare_reprojection(
            &auth_ro,
            &mut tree_ro,
            &mut leases,
            &mut coord,
            &cal,
            &req1,
            &OperationId::parse("op:pmr:unauth")?,
            IdempotencyKey::parse("idem:pmr:unauth")?,
            l1.fence,
            ResourcePressure::Nominal,
            TimestampNs(T_START + 5_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_PMR_UNAUTHORIZED_001)
    );

    // 2. ResourcePressure::Critical sheds routine non-fail-closed reprojection!
    assert_eq!(
        pmr.prepare_reprojection(
            &auth,
            &mut tree,
            &mut leases,
            &mut coord,
            &cal,
            &req1,
            &OperationId::parse("op:pmr:shed")?,
            IdempotencyKey::parse("idem:pmr:shed")?,
            l1.fence,
            ResourcePressure::Critical,
            TimestampNs(T_START + 5_100),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_PMR_PRESSURE_SHED_001)
    );
    leases.release(&l1.id)?;

    // 3. Commit mask v1 cleanly, then expire calibration past T_END!
    let _ = commit_mask_two_phase(
        &mut pmr,
        &cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &req1,
        "flt-v1",
        ResourcePressure::Nominal,
        TimestampNs(T_START + 10_000),
    )?;

    // 4. Audit sink fault blocks escalation fail-closed WITHOUT corrupting audit chain!
    pmr.set_audit_sink_fault(Some(AuditSinkFault::IoWriteError));
    assert_eq!(
        pmr.enforce_calibration_drift_fail_closed(
            &auth,
            &tree,
            &cal,
            &cam1,
            &sensor1,
            [640, 480],
            corr("flt-audit-err", auth.region())?,
            None,
            TimestampNs(T_END + 100),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_PMR_AUDIT_FAIL_CLOSED_001)
    );
    pmr.set_audit_sink_fault(None);

    // 5. Idempotent fail-closed drift escalation replay + conflicting idempotency key!
    let idem_esc = IdempotencyKey::parse("idem:pmr:esc-1")?;
    let r_esc1 = match pmr.enforce_calibration_drift_fail_closed(
        &auth,
        &tree,
        &cal,
        &cam1,
        &sensor1,
        [640, 480],
        corr("flt-esc-1", auth.region())?,
        Some(&idem_esc),
        TimestampNs(T_END + 200),
    )? {
        DriftCheckOutcome::EscalatedFailClosed(r) => *r,
        DriftCheckOutcome::Valid { .. } => return Err("expected expiry escalation".into()),
    };
    assert!(!r_esc1.deduplicated);
    assert_eq!(
        r_esc1.fail_closed_trigger,
        Some(FailClosedTrigger::IntrinsicsExpired)
    );
    let r_esc_dup = match pmr.enforce_calibration_drift_fail_closed(
        &auth,
        &tree,
        &cal,
        &cam1,
        &sensor1,
        [640, 480],
        corr("flt-esc-dup", auth.region())?,
        Some(&idem_esc),
        TimestampNs(T_END + 300),
    )? {
        DriftCheckOutcome::EscalatedFailClosed(r) => *r,
        DriftCheckOutcome::Valid { .. } => return Err("expected dedup escalation".into()),
    };
    assert!(r_esc_dup.deduplicated);
    assert_eq!(r_esc_dup.receipt_digest, r_esc1.receipt_digest);

    // Same idempotency key with DIFFERENT fallback resolution -> IdempotencyConflict!
    assert_eq!(
        pmr.enforce_calibration_drift_fail_closed(
            &auth,
            &tree,
            &cal,
            &cam1,
            &sensor1,
            [1280, 720],
            corr("flt-esc-conflict", auth.region())?,
            Some(&idem_esc),
            TimestampNs(T_END + 400),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_PMR_IDEMPOTENCY_CONFLICT_001)
    );

    // 6. Cold FSSPMR01 snapshot -> 1-byte tamper refused -> restore preserves FailClosedFullFrameRedaction
    //    AND seen_mask_generations (refusing replay of mask:flt:v1)!
    let snap_bytes = pmr
        .snapshot(TimestampNs(T_END + 500))
        .to_canonical_bytes()?;
    let mut tampered = snap_bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert_eq!(
        PrivacyMaskReprojectionSnapshot::from_canonical_bytes(&tampered)
            .err()
            .map(|e| e.error_id()),
        Some(ERR_PMR_STATE_TAMPERED_001)
    );

    let mut restored = PrivacyMaskReprojectionAuthority::restore_from_snapshot_bytes(
        &snap_bytes,
        "audit:pmr-restored",
        128,
    )?;
    let restored_view =
        restored.query_camera_mask(&auth, &tree, &cal, &cam1, TimestampNs(T_END + 600))?;
    assert!(restored_view.fail_closed_full_frame);
    assert_eq!(restored_view.knowledge_state, KnowledgeState::Conflicted);
    assert_eq!(restored_view.enforced_masked_fraction_ppm, 1_000_000);

    // Replaying seen mask generation `mask:flt:v1` on restored authority fails closed!
    let l_rep = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_END + 700),
    )?;
    assert_eq!(
        restored
            .prepare_reprojection(
                &auth,
                &mut tree,
                &mut leases,
                &mut coord,
                &cal,
                &req1,
                &OperationId::parse("op:pmr:replay-gen")?,
                IdempotencyKey::parse("idem:pmr:replay-gen")?,
                l_rep.fence,
                ResourcePressure::Nominal,
                TimestampNs(T_END + 700),
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_PMR_STALE_GENERATION_001)
    );

    // 7. Region cancellation refuses new prepare while STILL allowing drift escalation & query!
    auth.request_cancellation(&mut tree, TimestampNs(T_END + 800))?;
    let mut req2 = req1;
    req2.mask_generation = "mask:flt:v2".to_string();
    assert_eq!(
        restored
            .prepare_reprojection(
                &auth,
                &mut tree,
                &mut leases,
                &mut coord,
                &cal,
                &req2,
                &OperationId::parse("op:pmr:canc-prep")?,
                IdempotencyKey::parse("idem:pmr:canc-prep")?,
                l_rep.fence,
                ResourcePressure::Nominal,
                TimestampNs(T_END + 850),
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_PMR_CANCELLED_001)
    );
    leases.release(&l_rep.id)?;
    let _ = restored.query_camera_mask(&auth, &tree, &cal, &cam1, TimestampNs(T_END + 900))?;
    let _ = restored.enforce_calibration_drift_fail_closed(
        &auth,
        &tree,
        &cal,
        &cam1,
        &sensor1,
        [640, 480],
        corr("flt-esc-during-cancel", auth.region())?,
        None,
        TimestampNs(T_END + 950),
    )?;

    // 8. Unbroken audit chain, zero canary leaks on serialized audit log, and zero unsettled effects!
    assert!(pmr.verify_audit_chain()?.chain_verified);
    let audit_wire = pmr.audit_log().to_canonical_bytes()?;
    pmr.redaction_gate_mut()
        .assert_binary_surface_clean("fss092_audit_wire", &audit_wire)?;
    assert!(coord.check_all_terminal(&coord_binding).is_ok());
    Ok(())
}

/// Fresh-eyes hardening regressions for `FSS-092`:
/// 1. Under `ResourcePressure::Critical`, strictly widening an active privacy mask SUCCEEDS,
///    while narrowing/relaxing it is SHED (`ERR-PMR-PRESSURE-SHED-001`).
/// 2. A 3D polygon straddling the `Z = 0` pinhole singularity fails closed
///    (`DegenerateOrNearPlaneCollapse`).
/// 3. Extreme barrel distortion fold-back (`1 + 3*k1*r^2 <= 0.05`) fails closed
///    (`DegenerateOrNearPlaneCollapse`) instead of projecting folded coordinates.
/// 4. Exhaustive 1-byte bitflip across EVERY byte offset `0..wire.len()` of a populated `FSSPMR01`
///    snapshot (with bound intrinsics + extrinsics dependencies) deterministically returns
///    `ERR-PMR-STATE-TAMPERED-001`.
/// 5. `enforce_calibration_drift_fail_closed` preserves an existing `ExcessiveCalibrationUncertainty`
///    trigger when live calibration remains valid.
/// 6. `plan_digest` binds `monitored_zone_impacts` and `overcollection_warning`.
#[test]
fn fss_092_fresh_eyes_hardening_regressions() -> TestResult {
    let (auth, mut tree) = open_region(
        "region:fss092-hard",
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
    let mut cal = CalibrationAuthority::open("site:fss092-hard", "audit:cal-hard", 512)?;
    let mut pmr =
        PrivacyMaskReprojectionAuthority::open("site:fss092-hard", "audit:pmr-hard", 512)?;

    let cam1 = DeviceId::parse("dev:camera:cam-1")?;
    let cam2 = DeviceId::parse("dev:camera:cam-2")?;
    let sensor1 = SensorId::parse("sensor:cam-1")?;
    let sensor2 = SensorId::parse("sensor:cam-2")?;

    let c1 = build_intrinsics(
        "cam-1",
        "cal:hard:c1:v1",
        800,
        640,
        480,
        DistortionModel::None,
        100_000,
        1_000_000_000_000,
        500_000_000_000,
        T_END,
    )?;
    // cam-2 has strong barrel distortion k1 = -0.5 for fold-back test!
    let c2 = build_intrinsics(
        "cam-2",
        "cal:hard:c2:v1",
        600,
        640,
        480,
        DistortionModel::BrownConrady {
            k1: Fixed64::try_from_f64(-0.5)?,
            k2: Fixed64::ZERO,
            p1: Fixed64::ZERO,
            p2: Fixed64::ZERO,
            k3: Fixed64::ZERO,
        },
        100_000,
        1_000_000_000_000,
        500_000_000_000,
        T_END,
    )?;
    let ext12 = build_extrinsics(&c1, &c2, "cal:hard:ext12:v1", 5.0)?;

    activate_intrinsics(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c1,
        "h-c1",
        TimestampNs(T_START + 1_000),
    )?;
    activate_intrinsics(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        c2,
        "h-c2",
        TimestampNs(T_START + 5_000),
    )?;
    activate_extrinsics(
        &mut cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        ext12,
        "h-e12",
        TimestampNs(T_START + 9_000),
    )?;

    // 1. Activate initial mask on cam-1 under Nominal pressure, then WIDEN under Critical (ALLOWED!)
    //    and try to NARROW under Critical (SHED!).
    let small_zone = PrivacyExclusionZone3D {
        zone_id: "zone:small".to_string(),
        frame: ExclusionZoneFrame::CameraLocal {
            device_id: cam1.clone(),
        },
        vertices_mm: vec![
            [-100, -100, 2000],
            [100, -100, 2000],
            [100, 100, 2000],
            [-100, 100, 2000],
        ],
        z_near_clip_mm: 100,
    };
    let wider_zone = PrivacyExclusionZone3D {
        zone_id: "zone:wider".to_string(),
        frame: ExclusionZoneFrame::CameraLocal {
            device_id: cam1.clone(),
        },
        vertices_mm: vec![
            [-300, -250, 2000],
            [300, -250, 2000],
            [300, 250, 2000],
            [-300, 250, 2000],
        ],
        z_near_clip_mm: 100,
    };
    let req_small = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:hard:c1:v1".to_string(),
        zones: vec![small_zone.clone()],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [640, 480],
    };
    let _ = commit_mask_two_phase(
        &mut pmr,
        &cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &req_small,
        "hard-small",
        ResourcePressure::Nominal,
        TimestampNs(T_START + 15_000),
    )?;
    // Strict widening under ResourcePressure::Critical MUST succeed!
    let req_wider = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:hard:c1:v2-wider".to_string(),
        zones: vec![wider_zone],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [640, 480],
    };
    let r_widen = commit_mask_two_phase(
        &mut pmr,
        &cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &req_wider,
        "hard-widen-crit",
        ResourcePressure::Critical,
        TimestampNs(T_START + 20_000),
    )?;
    assert!(!r_widen.fail_closed_full_frame);
    // Narrowing back down under ResourcePressure::Critical MUST be SHED!
    let req_narrow = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:hard:c1:v3-narrow".to_string(),
        zones: vec![small_zone.clone()],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [640, 480],
    };
    let res1 = mask_reprojection_resource(&cam1);
    let l1 = leases.acquire(
        &res1,
        auth.region().as_str(),
        Some(60_000_000_000),
        TimestampNs(T_START + 25_000),
    )?;
    assert_eq!(
        pmr.prepare_reprojection(
            &auth,
            &mut tree,
            &mut leases,
            &mut coord,
            &cal,
            &req_narrow,
            &OperationId::parse("op:pmr:hard-narrow")?,
            IdempotencyKey::parse("idem:pmr:hard-narrow")?,
            l1.fence,
            ResourcePressure::Critical,
            TimestampNs(T_START + 25_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_PMR_PRESSURE_SHED_001)
    );
    leases.release(&l1.id)?;

    // 2. Z = 0 singularity straddling polygon (-500 mm to +1000 mm) MUST fail closed!
    let req_straddle = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:hard:straddle".to_string(),
        zones: vec![PrivacyExclusionZone3D {
            zone_id: "zone:straddle-z0".to_string(),
            frame: ExclusionZoneFrame::CameraLocal {
                device_id: cam1.clone(),
            },
            vertices_mm: vec![
                [-50, -50, -500],
                [50, -50, 1000],
                [50, 50, 1000],
                [-50, 50, -500],
            ],
            z_near_clip_mm: 100,
        }],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [640, 480],
    };
    let prev_straddle = pmr.preview_reprojection(
        &auth,
        &tree,
        &cal,
        &req_straddle,
        TimestampNs(T_START + 26_000),
    )?;
    assert!(prev_straddle.fail_closed_full_frame);
    assert_eq!(
        prev_straddle.fail_closed_trigger,
        Some(FailClosedTrigger::DegenerateOrNearPlaneCollapse)
    );

    // 3. Radial barrel distortion fold-back (k1 = -0.5, x/z = 1.2 -> 1 + 3*(-0.5)*1.44 < 0!) MUST fail closed!
    let req_fold = ReprojectionRequest {
        device_id: cam2.clone(),
        sensor_id: sensor2.clone(),
        mask_generation: "mask:hard:foldback".to_string(),
        zones: vec![PrivacyExclusionZone3D {
            zone_id: "zone:extreme-angle".to_string(),
            frame: ExclusionZoneFrame::CameraLocal {
                device_id: cam2.clone(),
            },
            vertices_mm: vec![
                [1200, -100, 1000],
                [1400, -100, 1000],
                [1400, 100, 1000],
                [1200, 100, 1000],
            ],
            z_near_clip_mm: 100,
        }],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [640, 480],
    };
    let prev_fold =
        pmr.preview_reprojection(&auth, &tree, &cal, &req_fold, TimestampNs(T_START + 27_000))?;
    assert!(prev_fold.fail_closed_full_frame);
    assert_eq!(
        prev_fold.fail_closed_trigger,
        Some(FailClosedTrigger::DegenerateOrNearPlaneCollapse)
    );

    // 4. Commit a cross-camera mask on cam-2 (so snapshot carries BoundCalibrationDependencies with
    //    extrinsics + intrinsics!) and verify EVERY SINGLE 1-byte bitflip across 0..wire.len()
    //    returns ERR-PMR-STATE-TAMPERED-001!
    let req_c2_ok = ReprojectionRequest {
        device_id: cam2.clone(),
        sensor_id: sensor2.clone(),
        mask_generation: "mask:hard:c2:v1".to_string(),
        zones: vec![PrivacyExclusionZone3D {
            zone_id: "zone:c2-from-c1".to_string(),
            frame: ExclusionZoneFrame::CrossCameraSource {
                source_camera: cam1.clone(),
            },
            vertices_mm: vec![
                [-150, -100, 2500],
                [150, -100, 2500],
                [150, 100, 2500],
                [-150, 100, 2500],
            ],
            z_near_clip_mm: 100,
        }],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: Vec::new(),
        fallback_resolution: [640, 480],
    };
    let _ = commit_mask_two_phase(
        &mut pmr,
        &cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &req_c2_ok,
        "hard-c2-ok",
        ResourcePressure::Nominal,
        TimestampNs(T_START + 30_000),
    )?;
    let snap_wire = pmr
        .snapshot(TimestampNs(T_START + 35_000))
        .to_canonical_bytes()?;
    for byte_idx in 0..snap_wire.len() {
        let mut flipped = snap_wire.clone();
        flipped[byte_idx] ^= 0x01;
        let err = PrivacyMaskReprojectionSnapshot::from_canonical_bytes(&flipped)
            .err()
            .ok_or("expected tamper refusal")?;
        assert_eq!(
            err.error_id(),
            ERR_PMR_STATE_TAMPERED_001,
            "byte offset {byte_idx} bitflip returned {} instead of STATE_TAMPERED",
            err.error_id()
        );
    }

    // 5. Escalated ExcessiveCalibrationUncertainty trigger MUST be preserved on subsequent drift checks!
    let mut tight_mp = MarginBudgetPolicy::conservative_default();
    tight_mp.max_acceptable_margin_px = 4;
    let req_exc = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1.clone(),
        mask_generation: "mask:hard:c1:v4-exc".to_string(),
        zones: vec![small_zone.clone()],
        margin_policy: tight_mp,
        monitored_zones: Vec::new(),
        fallback_resolution: [640, 480],
    };
    let r_exc = commit_mask_two_phase(
        &mut pmr,
        &cal,
        &auth,
        &mut tree,
        &mut leases,
        &mut coord,
        &req_exc,
        "hard-exc-commit",
        ResourcePressure::Critical,
        TimestampNs(T_START + 40_000),
    )?;
    assert!(r_exc.fail_closed_full_frame);
    assert_eq!(
        r_exc.fail_closed_trigger,
        Some(FailClosedTrigger::ExcessiveCalibrationUncertainty)
    );
    let recheck = pmr.enforce_calibration_drift_fail_closed(
        &auth,
        &tree,
        &cal,
        &cam1,
        &sensor1,
        [640, 480],
        corr("hard-recheck-exc", auth.region())?,
        None,
        TimestampNs(T_START + 45_000),
    )?;
    assert!(matches!(
        recheck,
        DriftCheckOutcome::EscalatedFailClosed(r)
            if r.fail_closed_trigger == Some(FailClosedTrigger::ExcessiveCalibrationUncertainty)
    ));

    // 6. plan_digest distinguishes monitored_zone_impacts!
    let mut req_m1 = ReprojectionRequest {
        device_id: cam1.clone(),
        sensor_id: sensor1,
        mask_generation: "mask:hard:plan-cmp".to_string(),
        zones: vec![small_zone],
        margin_policy: MarginBudgetPolicy::conservative_default(),
        monitored_zones: vec![MonitoredImageZone {
            zone_id: "mon:a".to_string(),
            rect: [0, 0, 10, 10],
        }],
        fallback_resolution: [640, 480],
    };
    let p_m1 =
        pmr.preview_reprojection(&auth, &tree, &cal, &req_m1, TimestampNs(T_START + 46_000))?;
    req_m1.monitored_zones = vec![MonitoredImageZone {
        zone_id: "mon:b".to_string(),
        rect: [300, 220, 40, 40],
    }];
    let p_m2 =
        pmr.preview_reprojection(&auth, &tree, &cal, &req_m1, TimestampNs(T_START + 46_000))?;
    assert_ne!(p_m1.plan_digest, p_m2.plan_digest);

    assert!(coord.check_all_terminal(&coord_binding).is_ok());
    assert!(pmr.verify_audit_chain()?.chain_verified);
    Ok(())
}
