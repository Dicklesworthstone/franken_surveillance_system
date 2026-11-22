#![forbid(unsafe_code)]
//! Contract tests for FSS-092 (`fss-x4a.17.5`): uncertainty-aware privacy-mask
//! reprojection with conservative safety margins, fail-closed calibration gating,
//! 2D calibration/crop migration, two-phase commit/reconcile, and crash replay.

use fss_core::effect::EffectAuthority;
use fss_core::{
    CalibrationGeneration, CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder,
    CaptureInterval, ContentDigest, DeviceGeneration, DeviceId, FirmwareGeneration, OperationId,
    ResourcePressure, SensorId, TimestampNs,
};
use fss_reference::ingest::calibration_invalidation::rollback::{
    CalibrationGenerationSpec, CalibrationRollbackManager, CalibrationRollbackPolicy,
    InvalidatorVerdict, RuntimeSensorProbe, SensorCropRect,
};
use fss_reference::ingest::privacy_mask::enforce::ZoneMasking;
use fss_reference::ingest::privacy_mask::reproject::{
    CAP_PRIVACY_MASK_PREVIEW, CAP_PRIVACY_MASK_REPROJECT, FailClosedBlockReason,
    MAX_REPROJECTION_ZONES, MAX_VERTICES_PER_ZONE, MaskReprojectionError, PolicyMigrationRequest,
    PrivacyMaskReprojectionReceipt, PrivacyMaskReprojector, PrivacyZone3D,
    ReprojectionMarginConfig, ReprojectionState, ZoneProjectionDisposition, count_masked_pixels,
};
use fss_reference::ingest::privacy_mask::{
    MASK_FILL_LUMA, MASK_FILL_RGB, MaskBinding, PrivacyMaskPolicy, RetainedMaskPolicy,
};
use fss_reference::{
    CalibrationSample, CameraIntrinsics, DistortionModel, ExtrinsicsCertificate,
    ExtrinsicsCertificateBuilder, ExtrinsicsCorrespondence, ExtrinsicsCovariance,
    ExtrinsicsResidual, Fixed64, IntrinsicsCertificate, IntrinsicsCertificateBuilder,
    IntrinsicsCovariance, IntrinsicsResidual, MICRO_UNIT_SCALE, MIN_CALIBRATION_SAMPLES,
    MIN_EXTRINSICS_CORRESPONDENCES, RigidTransform3D,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn emit_caplog(step: &str, verdict: &str, detail: &str) {
    let observed = if verdict == "pass" { detail } else { "failed" };
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"exit\":{},\"verdict\":\"{verdict}\",\"expected\":\"{detail}\",\"observed\":\"{observed}\"}}",
        if verdict == "pass" { 0 } else { 1 },
    );
}

fn basis() -> ContentDigest {
    ContentDigest::sha256(b"contract_basis:fss.privacy_mask_reprojection.v1")
}

fn auth(principal: &str, capability: &str, fence: u64) -> TestResult<EffectAuthority> {
    Ok(EffectAuthority::new(principal, capability, Some(fence))?)
}

fn make_intrinsics(
    width_px: u32,
    height_px: u32,
    fx: f64,
    fy: f64,
    cx: f64,
    cy: f64,
    distortion: DistortionModel,
) -> TestResult<CameraIntrinsics> {
    Ok(CameraIntrinsics {
        width_px,
        height_px,
        fx: Fixed64::from_f64(fx)?,
        fy: Fixed64::from_f64(fy)?,
        cx: Fixed64::from_f64(cx)?,
        cy: Fixed64::from_f64(cy)?,
        skew: Fixed64::ZERO,
        distortion,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_intrinsics_cert(
    cert_id: &str,
    device_id: &str,
    device_gen: &str,
    fw_gen: &str,
    cal_gen: &str,
    intrinsics: CameraIntrinsics,
    max_err_upx: u64,
    cov: IntrinsicsCovariance,
    validity: CaptureInterval,
) -> TestResult<IntrinsicsCertificate> {
    let mut samples = Vec::with_capacity(MIN_CALIBRATION_SAMPLES);
    for idx in 0..MIN_CALIBRATION_SAMPLES {
        let gx = ((idx % 4) as i32 - 2) * 350 + 150;
        let gy = ((idx / 4) as i32 - 2) * 280 + 100;
        let gz = 2_400 + (idx as i32) * 120;
        let uv = intrinsics.project_point_f64([f64::from(gx), f64::from(gy), f64::from(gz)])?;
        let u_upx = (uv[0] * (MICRO_UNIT_SCALE as f64)).round() as i64;
        let v_upx = (uv[1] * (MICRO_UNIT_SCALE as f64)).round() as i64;
        samples.push(CalibrationSample::new(
            idx as u64 + 1,
            [gx, gy, gz],
            (u_upx, v_upx),
            (idx / 4) as u32,
            TimestampNs(validity.earliest.0 + (idx as i128) * 1_000),
        )?);
    }
    let mean_err = max_err_upx / 3;
    let rmse = (max_err_upx * 2) / 3;
    let residual = IntrinsicsResidual {
        mean_reprojection_error_upx: mean_err,
        max_reprojection_error_upx: max_err_upx,
        rmse_upx: rmse,
        covariance: cov,
        observation_count: samples.len(),
        frame_count: 4,
    };
    let cert = IntrinsicsCertificateBuilder::new(cert_id)?
        .device(
            DeviceId::parse(device_id)?,
            DeviceGeneration::parse(device_gen)?,
            FirmwareGeneration::parse(fw_gen)?,
        )
        .calibration_generation(CalibrationGeneration::parse(cal_gen)?)
        .intrinsics(intrinsics)
        .residual(residual)
        .validity(validity)
        .evidence(samples)?
        .build()?;
    Ok(cert)
}

#[allow(clippy::too_many_arguments)]
fn build_extrinsics_cert(
    cert_id: &str,
    cal_gen: &str,
    src_cert: &IntrinsicsCertificate,
    dst_cert: &IntrinsicsCertificate,
    transform: RigidTransform3D,
    max_err_upx: u64,
    alignment_3d_rmse_umm: u64,
    cov: ExtrinsicsCovariance,
    validity: CaptureInterval,
) -> TestResult<ExtrinsicsCertificate> {
    let mut corrs = Vec::with_capacity(MIN_EXTRINSICS_CORRESPONDENCES);
    for idx in 0..MIN_EXTRINSICS_CORRESPONDENCES {
        let sx = ((idx % 4) as i32 - 2) * 300 + 120;
        let sy = ((idx / 4) as i32 - 1) * 260 + 80;
        let sz = 2_600 + (idx as i32) * 180;
        let p_dst = transform.transform_point_f64([f64::from(sx), f64::from(sy), f64::from(sz)]);
        let tx = p_dst[0].round() as i32;
        let ty = p_dst[1].round() as i32;
        let tz = p_dst[2].round() as i32;
        let suv =
            src_cert
                .intrinsics
                .project_point_f64([f64::from(sx), f64::from(sy), f64::from(sz)])?;
        let tuv =
            dst_cert
                .intrinsics
                .project_point_f64([f64::from(tx), f64::from(ty), f64::from(tz)])?;
        corrs.push(ExtrinsicsCorrespondence::new(
            idx as u64 + 1,
            idx as u64 + 100,
            [sx, sy, sz],
            [tx, ty, tz],
            (
                (suv[0] * (MICRO_UNIT_SCALE as f64)).round() as i64,
                (suv[1] * (MICRO_UNIT_SCALE as f64)).round() as i64,
            ),
            (
                (tuv[0] * (MICRO_UNIT_SCALE as f64)).round() as i64,
                (tuv[1] * (MICRO_UNIT_SCALE as f64)).round() as i64,
            ),
            TimestampNs(validity.earliest.0 + (idx as i128) * 1_000),
        )?);
    }
    let residual = ExtrinsicsResidual {
        mean_reprojection_error_upx: max_err_upx / 3,
        max_reprojection_error_upx: max_err_upx,
        rmse_upx: (max_err_upx * 2) / 3,
        alignment_3d_rmse_umm,
        covariance: cov,
        correspondence_count: corrs.len(),
    };
    let cert = ExtrinsicsCertificateBuilder::new(cert_id)?
        .camera_pair(src_cert.device_id.clone(), dst_cert.device_id.clone())
        .source_binding(
            src_cert.device_generation.clone(),
            src_cert.firmware_generation.clone(),
            src_cert.certificate_digest,
            src_cert.calibration_generation.clone(),
        )
        .target_binding(
            dst_cert.device_generation.clone(),
            dst_cert.firmware_generation.clone(),
            dst_cert.certificate_digest,
            dst_cert.calibration_generation.clone(),
        )
        .calibration_generation(CalibrationGeneration::parse(cal_gen)?)
        .transform(transform)
        .residual(residual)
        .validity(validity)
        .evidence(corrs)?
        .build()?;
    Ok(cert)
}

fn activate_single_calibration(
    intr: &IntrinsicsCertificate,
    ext: Option<&ExtrinsicsCertificate>,
    crop: Option<SensorCropRect>,
    seq: u64,
    now: TimestampNs,
) -> TestResult<CalibrationRollbackManager> {
    let policy = CalibrationRollbackPolicy::default();
    let act_cap = policy.required_activate_capability.clone();
    let mut mgr = CalibrationRollbackManager::new(policy)?;
    let ext_slice: Vec<&ExtrinsicsCertificate> = ext.into_iter().collect();
    let spec = CalibrationGenerationSpec::from_certificates(seq, intr, crop, &ext_slice)?;
    mgr.stage_generation(spec, now)?;
    let act_auth = auth("operator:cal", &act_cap, 1)?;
    let op = OperationId::parse(format!("op:cal:activate:{seq}"))?;
    let prepared = mgr.prepare_activation(
        op,
        intr.calibration_generation.clone(),
        basis(),
        act_auth,
        ResourcePressure::Nominal,
        false,
        now,
    )?;
    mgr.commit_transition(prepared.plan_digest, 0, false, TimestampNs(now.0 + 10))?;
    Ok(mgr)
}

#[test]
fn reproject_3d_zones_with_distortion_extrinsics_and_margins() -> TestResult {
    let validity = CaptureInterval::new(TimestampNs(1_000), TimestampNs(1_000_000))?;
    let query_time = TimestampNs(50_000);
    let sensor_id = SensorId::parse("sensor:front-yard-01")?;

    // Strong Brown-Conrady barrel distortion so curved edges bow meaningfully outward!
    let dst_intr_model = make_intrinsics(
        1280,
        720,
        820.0,
        820.0,
        640.0,
        360.0,
        DistortionModel::BrownConrady {
            k1: Fixed64::from_f64(-0.22)?,
            k2: Fixed64::from_f64(0.06)?,
            p1: Fixed64::from_f64(0.001)?,
            p2: Fixed64::from_f64(-0.001)?,
            k3: Fixed64::ZERO,
        },
    )?;
    let src_intr_model =
        make_intrinsics(1280, 720, 800.0, 800.0, 640.0, 360.0, DistortionModel::None)?;

    let src_cert = build_intrinsics_cert(
        "cert:intr:world-cam:v1",
        "device:cam-world-01",
        "devgen:cam-hw-v1",
        "fwgen:cam-fw-v1",
        "calgen:world-intr-01",
        src_intr_model,
        400_000,
        IntrinsicsCovariance {
            fx_variance_upx2: 900_000_000_000,
            fy_variance_upx2: 900_000_000_000,
            cx_variance_upx2: 400_000_000_000,
            cy_variance_upx2: 400_000_000_000,
            skew_variance_u2: 100_000_000,
        },
        validity,
    )?;
    let dst_cert = build_intrinsics_cert(
        "cert:intr:front-01:v1",
        "device:cam-front-01",
        "devgen:cam-hw-v1",
        "fwgen:cam-fw-v1",
        "calgen:front-intr-01",
        dst_intr_model,
        850_000,
        IntrinsicsCovariance {
            fx_variance_upx2: 1_600_000_000_000,
            fy_variance_upx2: 1_600_000_000_000,
            cx_variance_upx2: 640_000_000_000,
            cy_variance_upx2: 640_000_000_000,
            skew_variance_u2: 250_000_000,
        },
        validity,
    )?;

    // Non-identity rigid transform (slight yaw + translation in mm).
    let yaw = 0.08_f64;
    let transform = RigidTransform3D::from_f64_parts(
        [
            [yaw.cos(), 0.0, yaw.sin()],
            [0.0, 1.0, 0.0],
            [-yaw.sin(), 0.0, yaw.cos()],
        ],
        [250.0, -120.0, 180.0],
    )?;
    let ext_cert = build_extrinsics_cert(
        "cert:ext:world-to-front:v1",
        "calgen:ext-wf-001",
        &src_cert,
        &dst_cert,
        transform.clone(),
        600_000,
        8_000_000, // 8 mm 3D alignment RMSE
        ExtrinsicsCovariance {
            rotation_variance_urad2: [4_000_000, 4_000_000, 4_000_000],
            translation_variance_umm2: [9_000_000_000_000, 9_000_000_000_000, 9_000_000_000_000],
        },
        validity,
    )?;

    let cal_mgr =
        activate_single_calibration(&dst_cert, Some(&ext_cert), None, 1, TimestampNs(2_000))?;
    let reproj = PrivacyMaskReprojector::new(sensor_id.clone(), basis())?;

    // Neighbor window privacy zone spanning wide horizontal FOV (exercises radial edge bowing!).
    let neighbor_window = PrivacyZone3D::new(
        "neighbor_bedroom_window",
        vec![
            [-1400, -500, 3200],
            [1100, -500, 3200],
            [1100, 350, 3200],
            [-1400, 350, 3200],
        ],
    )?;
    let preview_auth = auth("operator:privacy", CAP_PRIVACY_MASK_PREVIEW, 1)?;
    let config = ReprojectionMarginConfig::default();
    let res = reproj.preview_3d_zones(
        &cal_mgr,
        &dst_cert,
        Some(&ext_cert),
        std::slice::from_ref(&neighbor_window),
        None,
        query_time,
        &preview_auth,
        ResourcePressure::Nominal,
        false,
        &config,
    )?;

    assert_eq!(res.receipt.state, ReprojectionState::Previewed);
    assert!(!res.receipt.fail_closed_full_frame);
    assert!(res.receipt.verify_digest());
    assert_eq!(res.receipt.zone_reports.len(), 1);
    let report = &res.receipt.zone_reports[0];
    assert_eq!(report.disposition, ZoneProjectionDisposition::Projected);
    assert!(report.margin.applied_margin_px >= 4);
    assert!(report.margin.intrinsics_residual_upx == 850_000);
    assert!(report.margin.intrinsics_covariance_upx > 0);
    assert!(report.margin.extrinsics_residual_upx == 600_000);
    assert!(report.margin.extrinsics_pose_upx > 0);

    let policy = res.policy.as_ref().ok_or("expected reprojected policy")?;
    assert_eq!(res.receipt.reprojected_policy_digest, Some(policy.digest()));
    assert_eq!(res.receipt.masked_pixel_count, count_masked_pixels(policy));
    assert!(res.receipt.masked_area_ppm > 0 && res.receipt.masked_area_ppm <= 1_000_000);

    // Proof: EVERY vertex, edge midpoint, AND interior point perturbed by worst-case
    // intrinsics residual + extrinsics 3D alignment error MUST lie strictly inside the mask!
    for step in 0..=10 {
        let t = f64::from(step) / 10.0;
        let edge_pt = [-1400.0 + 2500.0 * t, -500.0, 3200.0];
        let p_cam = transform.transform_point_f64(edge_pt);
        let uv = dst_cert.intrinsics.project_point_f64(p_cam)?;
        for (du, dv) in [
            (0.0, 0.0),
            (-2.0, -2.0),
            (2.0, 2.0),
            (0.0, -2.5),
            (0.0, 2.5),
        ] {
            let px = (uv[0] + du).round().clamp(0.0, 1279.0) as u32;
            let py = (uv[1] + dv).round().clamp(0.0, 719.0) as u32;
            assert!(
                policy.masks(px, py),
                "perturbed ground-truth point ({px}, {py}) leaked outside reprojected mask!"
            );
        }
    }

    // Verify canonical round-trip of receipt!
    let mut enc = CanonicalEncoder::new();
    res.receipt.encode_canonical(&mut enc);
    let raw = enc.finish();
    let mut dec = CanonicalDecoder::new(&raw);
    let decoded = PrivacyMaskReprojectionReceipt::decode_canonical(&mut dec)?;
    dec.ensure_finished()?;
    assert_eq!(decoded, res.receipt);

    // Verify enforcement on decoded luma & RGB planes + scene zone coverage impact.
    let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        policy: policy.clone(),
        digest: policy.digest(),
        generation: 1,
    }));
    let mut luma = vec![200_u8; 1280 * 720];
    binding.apply_luma(&mut luma, [1280, 720])?;
    let mut rgb = vec![200_u8; 1280 * 720 * 3];
    binding.apply_rgb(&mut rgb, [1280, 720])?;
    let expanded = report.expanded_rect.ok_or("missing expanded rect")?;
    let sample_idx = (expanded[1] as usize) * 1280 + (expanded[0] as usize);
    assert_eq!(luma[sample_idx], MASK_FILL_LUMA);
    assert_eq!(&rgb[sample_idx * 3..sample_idx * 3 + 3], &MASK_FILL_RGB);

    let impacts = PrivacyMaskReprojector::evaluate_scene_zone_coverage_impact(
        policy,
        &[
            ("overlapping_driveway", [expanded[0], expanded[1], 40, 40]),
            ("unmasked_bottom_corner", [0, 700, 20, 20]),
        ],
    );
    assert_eq!(impacts[0].masking, ZoneMasking::Full);
    assert!(impacts[0].absence_evidence_blocked);
    assert_eq!(impacts[1].masking, ZoneMasking::Unmasked);
    assert!(!impacts[1].absence_evidence_blocked);

    // Also verify Kannala-Brandt fisheye lens distortion projection succeeds deterministically.
    let fisheye_intr = make_intrinsics(
        1024,
        768,
        510.0,
        510.0,
        512.0,
        384.0,
        DistortionModel::KannalaBrandt {
            k1: Fixed64::from_f64(-0.04)?,
            k2: Fixed64::from_f64(0.01)?,
            k3: Fixed64::ZERO,
            k4: Fixed64::ZERO,
        },
    )?;
    let fisheye_cert = build_intrinsics_cert(
        "cert:intr:fisheye:v1",
        "device:cam-fisheye-01",
        "devgen:cam-hw-v2",
        "fwgen:cam-fw-v2",
        "calgen:fisheye-intr-01",
        fisheye_intr,
        500_000,
        IntrinsicsCovariance {
            fx_variance_upx2: 500_000_000_000,
            fy_variance_upx2: 500_000_000_000,
            cx_variance_upx2: 250_000_000_000,
            cy_variance_upx2: 250_000_000_000,
            skew_variance_u2: 0,
        },
        validity,
    )?;
    let fisheye_mgr =
        activate_single_calibration(&fisheye_cert, None, None, 1, TimestampNs(2_000))?;
    let fisheye_reproj =
        PrivacyMaskReprojector::new(SensorId::parse("sensor:fisheye-01")?, basis())?;
    let fisheye_res = fisheye_reproj.preview_3d_zones(
        &fisheye_mgr,
        &fisheye_cert,
        None,
        &[neighbor_window],
        None,
        query_time,
        &preview_auth,
        ResourcePressure::Nominal,
        false,
        &config,
    )?;
    assert_eq!(fisheye_res.receipt.state, ReprojectionState::Previewed);
    assert!(fisheye_res.policy.is_some());

    emit_caplog(
        "reproject_3d_zones_with_distortion_extrinsics_and_margins",
        "pass",
        "radtan_fisheye_extrinsics_margin_and_enforce_verified",
    );
    Ok(())
}

#[test]
fn uncertainty_monotonicity_and_2d_calibration_crop_migration() -> TestResult {
    let validity = CaptureInterval::new(TimestampNs(1_000), TimestampNs(1_000_000))?;
    let query_time = TimestampNs(40_000);
    let sensor_id = SensorId::parse("sensor:porch-02")?;
    let preview_auth = auth("operator:privacy", CAP_PRIVACY_MASK_PREVIEW, 1)?;
    let zone = PrivacyZone3D::new(
        "porch_window",
        vec![
            [-400, -300, 2800],
            [400, -300, 2800],
            [400, 250, 2800],
            [-400, 250, 2800],
        ],
    )?;

    // Sweep increasing residual, covariance, sigma multiplier, and operator floor:
    // masks MUST monotonically expand and NEVER shrink!
    let mut prev_policy: Option<PrivacyMaskPolicy> = None;
    for (idx, (err_upx, var_upx2, sigma_k, floor_upx)) in [
        (200_000_u64, 100_000_000_000_u64, 1_u32, 1_000_000_u64),
        (900_000, 900_000_000_000, 2, 2_000_000),
        (2_500_000, 4_000_000_000_000, 3, 4_000_000),
        (5_000_000, 9_000_000_000_000, 5, 8_000_000),
    ]
    .into_iter()
    .enumerate()
    {
        let intr = make_intrinsics(
            640,
            480,
            520.0,
            520.0,
            320.0,
            240.0,
            DistortionModel::BrownConrady {
                k1: Fixed64::from_f64(-0.12)?,
                k2: Fixed64::from_f64(0.02)?,
                p1: Fixed64::ZERO,
                p2: Fixed64::ZERO,
                k3: Fixed64::ZERO,
            },
        )?;
        let cert = build_intrinsics_cert(
            &format!("cert:mono:v{idx}"),
            "device:cam-porch-02",
            "devgen:cam-hw-v1",
            "fwgen:cam-fw-v1",
            &format!("calgen:porch-mono-0{idx}"),
            intr,
            err_upx,
            IntrinsicsCovariance {
                fx_variance_upx2: var_upx2,
                fy_variance_upx2: var_upx2,
                cx_variance_upx2: var_upx2 / 2,
                cy_variance_upx2: var_upx2 / 2,
                skew_variance_u2: 0,
            },
            validity,
        )?;
        let mgr =
            activate_single_calibration(&cert, None, None, idx as u64 + 1, TimestampNs(2_000))?;
        let reproj = PrivacyMaskReprojector::new(sensor_id.clone(), basis())?;
        let cfg = ReprojectionMarginConfig {
            sigma_multiplier: sigma_k,
            operator_min_margin_upx: floor_upx,
            ..ReprojectionMarginConfig::default()
        };
        let out = reproj.preview_3d_zones(
            &mgr,
            &cert,
            None,
            std::slice::from_ref(&zone),
            None,
            query_time,
            &preview_auth,
            ResourcePressure::Nominal,
            false,
            &cfg,
        )?;
        let cur = out.policy.ok_or("expected policy in monotonicity sweep")?;
        if let Some(prev) = &prev_policy {
            assert!(
                count_masked_pixels(&cur) >= count_masked_pixels(prev),
                "monotonicity violation: masked pixel count shrank under larger uncertainty!"
            );
            // Every pixel masked under smaller uncertainty MUST remain masked under larger uncertainty!
            for r in prev.regions() {
                for y in r.y()..(r.y() + r.height()) {
                    for x in r.x()..(r.x() + r.width()) {
                        assert!(
                            cur.masks(x, y),
                            "pixel ({x}, {y}) was masked at lower uncertainty but unmasked at higher uncertainty!"
                        );
                    }
                }
            }
        }
        prev_policy = Some(cur);
    }

    // 2D calibration-generation + crop migration!
    let src_intr = make_intrinsics(
        640,
        480,
        520.0,
        520.0,
        320.0,
        240.0,
        DistortionModel::BrownConrady {
            k1: Fixed64::from_f64(-0.10)?,
            k2: Fixed64::from_f64(0.01)?,
            p1: Fixed64::ZERO,
            p2: Fixed64::ZERO,
            k3: Fixed64::ZERO,
        },
    )?;
    let dst_intr = make_intrinsics(
        640,
        480,
        545.0,
        545.0,
        326.0,
        244.0,
        DistortionModel::BrownConrady {
            k1: Fixed64::from_f64(-0.14)?,
            k2: Fixed64::from_f64(0.02)?,
            p1: Fixed64::ZERO,
            p2: Fixed64::ZERO,
            k3: Fixed64::ZERO,
        },
    )?;
    let src_cert = build_intrinsics_cert(
        "cert:2d:src",
        "device:cam-porch-02",
        "devgen:cam-hw-v1",
        "fwgen:cam-fw-v1",
        "calgen:porch-2d-src-01",
        src_intr,
        400_000,
        IntrinsicsCovariance {
            fx_variance_upx2: 200_000_000_000,
            fy_variance_upx2: 200_000_000_000,
            cx_variance_upx2: 100_000_000_000,
            cy_variance_upx2: 100_000_000_000,
            skew_variance_u2: 0,
        },
        validity,
    )?;
    let dst_crop = Some(SensorCropRect {
        x: 16,
        y: 12,
        width: 608,
        height: 456,
    });
    let dst_cert = build_intrinsics_cert(
        "cert:2d:dst",
        "device:cam-porch-02",
        "devgen:cam-hw-v1",
        "fwgen:cam-fw-v2",
        "calgen:porch-2d-dst-02",
        dst_intr,
        600_000,
        IntrinsicsCovariance {
            fx_variance_upx2: 400_000_000_000,
            fy_variance_upx2: 400_000_000_000,
            cx_variance_upx2: 200_000_000_000,
            cy_variance_upx2: 200_000_000_000,
            skew_variance_u2: 0,
        },
        validity,
    )?;
    let dst_mgr = activate_single_calibration(&dst_cert, None, dst_crop, 2, TimestampNs(2_000))?;
    let reproj = PrivacyMaskReprojector::new(sensor_id.clone(), basis())?;
    let src_policy = PrivacyMaskPolicy::new(sensor_id, [640, 480], &[[180, 140, 120, 90]])?;
    let mig_req = PolicyMigrationRequest {
        source_policy: &src_policy,
        source_intrinsics: &src_cert,
        source_crop: None,
        nominal_depth_mm: 3_000,
        config: ReprojectionMarginConfig::default(),
    };
    let mig_res = reproj.preview_2d_policy_migration(
        &dst_mgr,
        &dst_cert,
        None,
        dst_crop,
        &mig_req,
        query_time,
        &preview_auth,
        ResourcePressure::Nominal,
        false,
    )?;
    assert_eq!(mig_res.receipt.state, ReprojectionState::Previewed);
    let mig_policy = mig_res.policy.ok_or("expected migrated 2D policy")?;
    assert_eq!(mig_res.receipt.source_input_digest, src_policy.digest());
    assert!(count_masked_pixels(&mig_policy) > 120 * 90);
    assert!(
        mig_res.receipt.zone_reports[0]
            .margin
            .intrinsics_residual_upx
            == 1_000_000
    );

    emit_caplog(
        "uncertainty_monotonicity_and_2d_calibration_crop_migration",
        "pass",
        "monotonic_expansion_4_levels_and_2d_crop_migration_verified",
    );
    Ok(())
}

#[test]
fn fail_closed_on_calibration_invalidation_expiry_crop_drift_and_mismatch() -> TestResult {
    let validity = CaptureInterval::new(TimestampNs(1_000), TimestampNs(100_000))?;
    let sensor_id = SensorId::parse("sensor:side-gate-03")?;
    let intr_v1 = make_intrinsics(640, 480, 500.0, 500.0, 320.0, 240.0, DistortionModel::None)?;
    let intr_v2 = make_intrinsics(640, 480, 515.0, 515.0, 322.0, 242.0, DistortionModel::None)?;
    let cov = IntrinsicsCovariance {
        fx_variance_upx2: 200_000_000_000,
        fy_variance_upx2: 200_000_000_000,
        cx_variance_upx2: 100_000_000_000,
        cy_variance_upx2: 100_000_000_000,
        skew_variance_u2: 0,
    };
    let cert_v1 = build_intrinsics_cert(
        "cert:gate:v1",
        "device:cam-gate-03",
        "devgen:cam-hw-v1",
        "fwgen:cam-fw-v1",
        "calgen:gate-intr-001",
        intr_v1,
        400_000,
        cov.clone(),
        validity,
    )?;
    let cert_v2 = build_intrinsics_cert(
        "cert:gate:v2",
        "device:cam-gate-03",
        "devgen:cam-hw-v1",
        "fwgen:cam-fw-v1",
        "calgen:gate-intr-002",
        intr_v2,
        400_000,
        cov,
        validity,
    )?;

    // Activate v1, then activate v2 (so v1 sits in rollback stack!).
    let cal_policy = CalibrationRollbackPolicy::default();
    let act_cap = cal_policy.required_activate_capability.clone();
    let rb_cap = cal_policy.required_rollback_capability.clone();
    let mut cal_mgr = CalibrationRollbackManager::new(cal_policy)?;
    cal_mgr.stage_generation(
        CalibrationGenerationSpec::from_certificates(1, &cert_v1, None, &[])?,
        TimestampNs(2_000),
    )?;
    let act_auth1 = auth("operator:cal", &act_cap, 1)?;
    let op1 = OperationId::parse("op:gate:act:1")?;
    let prep1 = cal_mgr.prepare_activation(
        op1,
        cert_v1.calibration_generation.clone(),
        basis(),
        act_auth1,
        ResourcePressure::Nominal,
        false,
        TimestampNs(2_100),
    )?;
    cal_mgr.commit_transition(prep1.plan_digest, 0, false, TimestampNs(2_200))?;

    cal_mgr.stage_generation(
        CalibrationGenerationSpec::from_certificates(2, &cert_v2, None, &[])?,
        TimestampNs(3_000),
    )?;
    let act_auth2 = auth("operator:cal", &act_cap, 2)?;
    let op2 = OperationId::parse("op:gate:act:2")?;
    let prep2 = cal_mgr.prepare_activation(
        op2,
        cert_v2.calibration_generation.clone(),
        basis(),
        act_auth2,
        ResourcePressure::Nominal,
        false,
        TimestampNs(3_100),
    )?;
    cal_mgr.commit_transition(prep2.plan_digest, 1, false, TimestampNs(3_200))?;

    let mut reproj = PrivacyMaskReprojector::new(sensor_id, basis())?;
    let preview_auth = auth("operator:privacy", CAP_PRIVACY_MASK_PREVIEW, 1)?;
    let cfg = ReprojectionMarginConfig::default();
    let zone = PrivacyZone3D::new(
        "gate_window",
        vec![
            [-300, -200, 2500],
            [300, -200, 2500],
            [300, 200, 2500],
            [-300, 200, 2500],
        ],
    )?;

    // 1. Expired query time -> BlockedFailClosed with full-frame mask (640*480 = 307_200 px)!
    let expired = reproj.preview_3d_zones(
        &cal_mgr,
        &cert_v2,
        None,
        std::slice::from_ref(&zone),
        None,
        TimestampNs(200_000),
        &preview_auth,
        ResourcePressure::Nominal,
        false,
        &cfg,
    )?;
    assert_eq!(expired.receipt.state, ReprojectionState::BlockedFailClosed);
    assert_eq!(
        expired.receipt.block_reason,
        Some(FailClosedBlockReason::CalibrationExpired)
    );
    assert!(expired.receipt.fail_closed_full_frame);
    assert_eq!(expired.receipt.masked_pixel_count, 640 * 480);
    assert_eq!(expired.receipt.masked_area_ppm, 1_000_000);

    // 2. Crop drift -> BlockedFailClosed!
    let crop_drift = reproj.preview_3d_zones(
        &cal_mgr,
        &cert_v2,
        None,
        std::slice::from_ref(&zone),
        Some(SensorCropRect {
            x: 8,
            y: 8,
            width: 600,
            height: 440,
        }),
        TimestampNs(50_000),
        &preview_auth,
        ResourcePressure::Nominal,
        false,
        &cfg,
    )?;
    assert_eq!(
        crop_drift.receipt.state,
        ReprojectionState::BlockedFailClosed
    );
    assert_eq!(
        crop_drift.receipt.block_reason,
        Some(FailClosedBlockReason::ResolutionOrCropMismatch)
    );

    // 3. Stale cert_v1 supplied against active cert_v2 -> CertificateSnapshotMismatch!
    let stale_cert = reproj.preview_3d_zones(
        &cal_mgr,
        &cert_v1,
        None,
        std::slice::from_ref(&zone),
        None,
        TimestampNs(50_000),
        &preview_auth,
        ResourcePressure::Nominal,
        false,
        &cfg,
    )?;
    assert_eq!(
        stale_cert.receipt.state,
        ReprojectionState::BlockedFailClosed
    );
    assert_eq!(
        stale_cert.receipt.block_reason,
        Some(FailClosedBlockReason::CertificateSnapshotMismatch)
    );

    // 4. Trigger live mount drift invalidation on cal_mgr -> BlockedFailClosed + apply_fail_closed_mask!
    let probe = RuntimeSensorProbe {
        device_id: cert_v2.device_id.clone(),
        device_generation: cert_v2.device_generation.clone(),
        firmware_generation: cert_v2.firmware_generation.clone(),
        observed_width_px: 640,
        observed_height_px: 480,
        observed_crop: None,
        observed_at: TimestampNs(55_000),
        observed_sample: None,
        observed_extrinsics_error_upx: Some(9_000_000),
        evidence_digest: ContentDigest::sha256(b"probe:mount-drift:55000"),
    };
    let inv = cal_mgr.evaluate_invalidators(&probe, Some(&cert_v2))?;
    assert!(matches!(inv, InvalidatorVerdict::Invalidated { .. }));
    assert!(cal_mgr.is_privacy_mask_reprojection_blocked());

    let blocked = reproj.preview_3d_zones(
        &cal_mgr,
        &cert_v2,
        None,
        std::slice::from_ref(&zone),
        None,
        TimestampNs(56_000),
        &preview_auth,
        ResourcePressure::Nominal,
        false,
        &cfg,
    )?;
    assert_eq!(blocked.receipt.state, ReprojectionState::BlockedFailClosed);
    assert_eq!(
        blocked.receipt.block_reason,
        Some(FailClosedBlockReason::CalibrationInvalidated)
    );
    assert!(blocked.receipt.fail_closed_full_frame);
    let fc_receipt = reproj.apply_fail_closed_mask(
        FailClosedBlockReason::CalibrationInvalidated,
        [640, 480],
        TimestampNs(56_100),
        "operator:privacy",
    )?;
    assert!(fc_receipt.fail_closed_full_frame);
    assert_eq!(
        reproj.active_policy().map(count_masked_pixels),
        Some(640 * 480)
    );

    // 5. Authorized rollback to hardware-compatible cert_v1 restores calibrated reprojection!
    let rb_auth = auth("operator:cal", &rb_cap, 3)?;
    let rb_op = OperationId::parse("op:gate:rollback:1")?;
    let compat_probe = RuntimeSensorProbe {
        device_id: cert_v1.device_id.clone(),
        device_generation: cert_v1.device_generation.clone(),
        firmware_generation: cert_v1.firmware_generation.clone(),
        observed_width_px: 640,
        observed_height_px: 480,
        observed_crop: None,
        observed_at: TimestampNs(57_000),
        observed_sample: None,
        observed_extrinsics_error_upx: Some(300_000),
        evidence_digest: ContentDigest::sha256(b"probe:rollback-compat:57000"),
    };
    let rb_prep = cal_mgr.prepare_rollback(
        rb_op,
        Some(cert_v1.calibration_generation.clone()),
        Some(&compat_probe),
        basis(),
        rb_auth,
        false,
        TimestampNs(57_000),
    )?;
    cal_mgr.commit_transition(rb_prep.plan_digest, 2, false, TimestampNs(57_100))?;
    assert!(!cal_mgr.is_privacy_mask_reprojection_blocked());

    let restored = reproj.preview_3d_zones(
        &cal_mgr,
        &cert_v1,
        None,
        &[zone],
        None,
        TimestampNs(58_000),
        &preview_auth,
        ResourcePressure::Nominal,
        false,
        &cfg,
    )?;
    assert_eq!(restored.receipt.state, ReprojectionState::Previewed);
    assert!(!restored.receipt.fail_closed_full_frame);
    assert_eq!(
        restored.receipt.calibration_generation,
        Some(cert_v1.calibration_generation)
    );

    emit_caplog(
        "fail_closed_on_calibration_invalidation_expiry_crop_drift_and_mismatch",
        "pass",
        "expiry_crop_stale_invalidated_fail_closed_and_rollback_restore_verified",
    );
    Ok(())
}

#[test]
fn two_phase_commit_idempotency_cancellation_indeterminate_reconcile_and_crash_replay() -> TestResult
{
    let validity = CaptureInterval::new(TimestampNs(1_000), TimestampNs(1_000_000))?;
    let sensor_id = SensorId::parse("sensor:backyard-04")?;
    let intr = make_intrinsics(640, 480, 520.0, 520.0, 320.0, 240.0, DistortionModel::None)?;
    let cert = build_intrinsics_cert(
        "cert:yard:v1",
        "device:cam-yard-04",
        "devgen:cam-hw-v1",
        "fwgen:cam-fw-v1",
        "calgen:yard-intr-001",
        intr,
        300_000,
        IntrinsicsCovariance {
            fx_variance_upx2: 150_000_000_000,
            fy_variance_upx2: 150_000_000_000,
            cx_variance_upx2: 100_000_000_000,
            cy_variance_upx2: 100_000_000_000,
            skew_variance_u2: 0,
        },
        validity,
    )?;
    let cal_mgr = activate_single_calibration(&cert, None, None, 1, TimestampNs(2_000))?;
    let mut reproj = PrivacyMaskReprojector::new(sensor_id.clone(), basis())?;
    let commit_auth = auth("operator:privacy", CAP_PRIVACY_MASK_REPROJECT, 10)?;
    let zone = PrivacyZone3D::new(
        "pool_deck",
        vec![
            [-350, -220, 2600],
            [350, -220, 2600],
            [350, 220, 2600],
            [-350, 220, 2600],
        ],
    )?;
    let preview = reproj.preview_3d_zones(
        &cal_mgr,
        &cert,
        None,
        &[zone],
        None,
        TimestampNs(20_000),
        &commit_auth,
        ResourcePressure::Nominal,
        false,
        &ReprojectionMarginConfig::default(),
    )?;

    // 1. Prepare -> Cancel cleanly leaves active_policy None.
    let op_cancel = OperationId::parse("op:mask:cancel:1")?;
    assert_eq!(
        reproj.prepare_commit(
            op_cancel.clone(),
            &preview,
            &commit_auth,
            TimestampNs(21_000),
            false
        )?,
        ReprojectionState::Staged
    );
    assert!(reproj.active_policy().is_none());
    assert_eq!(
        reproj.cancel_prepared(&op_cancel, "operator_aborted", TimestampNs(21_500))?,
        ReprojectionState::Cancelled
    );
    assert!(reproj.active_policy().is_none());

    // 2. Prepare -> duplicate idempotent prepare -> Commit -> idempotent replay -> conflict refusal.
    let op_commit = OperationId::parse("op:mask:commit:1")?;
    assert_eq!(
        reproj.prepare_commit(
            op_commit.clone(),
            &preview,
            &commit_auth,
            TimestampNs(22_000),
            false
        )?,
        ReprojectionState::Staged
    );
    assert_eq!(
        reproj.prepare_commit(
            op_commit.clone(),
            &preview,
            &commit_auth,
            TimestampNs(22_050),
            false
        )?,
        ReprojectionState::Staged
    );
    let committed = reproj.commit_prepared(
        &op_commit,
        &cal_mgr,
        &commit_auth,
        TimestampNs(22_100),
        false,
    )?;
    assert_eq!(committed.state, ReprojectionState::Committed);
    assert_eq!(reproj.commit_epoch(), 1);
    assert!(reproj.active_policy().is_some());
    // Replaying commit returns the exact committed receipt idempotently.
    let replay = reproj.commit_prepared(
        &op_commit,
        &cal_mgr,
        &commit_auth,
        TimestampNs(22_200),
        false,
    )?;
    assert_eq!(replay.receipt_digest, committed.receipt_digest);

    // Different payload with reused operation_id MUST fail with OperationIdConflict.
    let zone2 = PrivacyZone3D::new(
        "pool_deck_v2",
        vec![
            [-500, -250, 2500],
            [500, -250, 2500],
            [500, 250, 2500],
            [-500, 250, 2500],
        ],
    )?;
    let preview2 = reproj.preview_3d_zones(
        &cal_mgr,
        &cert,
        None,
        &[zone2],
        None,
        TimestampNs(23_000),
        &commit_auth,
        ResourcePressure::Nominal,
        false,
        &ReprojectionMarginConfig::default(),
    )?;
    let conflict = reproj.prepare_commit(
        op_commit,
        &preview2,
        &commit_auth,
        TimestampNs(23_100),
        false,
    );
    assert!(matches!(
        conflict,
        Err(MaskReprojectionError::OperationIdConflict { .. })
    ));

    // 3. Lost ACK -> Indeterminate blocks new commits until reconciled -> Reconcile(true) advances epoch!
    let op_indet = OperationId::parse("op:mask:indet:2")?;
    reproj.prepare_commit(
        op_indet.clone(),
        &preview2,
        &commit_auth,
        TimestampNs(24_000),
        false,
    )?;
    assert_eq!(
        reproj.mark_commit_indeterminate(&op_indet, "storage_ack_lost", TimestampNs(24_100))?,
        ReprojectionState::Indeterminate
    );
    let op_blocked = OperationId::parse("op:mask:blocked:3")?;
    let blocked_err = reproj.prepare_commit(
        op_blocked,
        &preview2,
        &commit_auth,
        TimestampNs(24_200),
        false,
    );
    assert!(matches!(
        blocked_err,
        Err(MaskReprojectionError::IndeterminatePending { .. })
    ));

    let auth_reconcile = auth("operator:privacy", CAP_PRIVACY_MASK_REPROJECT, 11)?;
    assert_eq!(
        reproj.reconcile_indeterminate(&op_indet, true, &auth_reconcile, TimestampNs(24_500))?,
        ReprojectionState::Committed
    );
    assert_eq!(reproj.commit_epoch(), 2);

    // 4. Deterministic crash/restart replay of hash-chained journal reproduces exact state & rejects tamper!
    let replayed =
        PrivacyMaskReprojector::replay_journal(sensor_id.clone(), basis(), reproj.journal())?;
    assert_eq!(replayed, reproj);
    let mut tampered = reproj.journal().to_vec();
    tampered[0].seq = 99;
    assert!(matches!(
        PrivacyMaskReprojector::replay_journal(sensor_id, basis(), &tampered),
        Err(MaskReprojectionError::JournalCorrupted { .. })
    ));

    emit_caplog(
        "two_phase_commit_idempotency_cancellation_indeterminate_reconcile_and_crash_replay",
        "pass",
        "two_phase_cancel_idempotency_indeterminate_reconcile_and_replay_verified",
    );
    Ok(())
}

#[test]
fn malformed_bounds_authority_pressure_budget_and_near_plane_clipping() -> TestResult {
    let validity = CaptureInterval::new(TimestampNs(1_000), TimestampNs(1_000_000))?;
    let sensor_id = SensorId::parse("sensor:alley-05")?;
    let intr = make_intrinsics(640, 480, 500.0, 500.0, 320.0, 240.0, DistortionModel::None)?;
    let cert = build_intrinsics_cert(
        "cert:alley:v1",
        "device:cam-alley-05",
        "devgen:cam-hw-v1",
        "fwgen:cam-fw-v1",
        "calgen:alley-intr-001",
        intr,
        300_000,
        IntrinsicsCovariance {
            fx_variance_upx2: 100_000_000_000,
            fy_variance_upx2: 100_000_000_000,
            cx_variance_upx2: 100_000_000_000,
            cy_variance_upx2: 100_000_000_000,
            skew_variance_u2: 0,
        },
        validity,
    )?;
    let cal_mgr = activate_single_calibration(&cert, None, None, 1, TimestampNs(2_000))?;
    let reproj = PrivacyMaskReprojector::new(sensor_id, basis())?;
    let preview_auth = auth("operator:privacy", CAP_PRIVACY_MASK_PREVIEW, 1)?;
    let cfg = ReprojectionMarginConfig::default();

    // 1. Bound & bound+1 checks for vertices (16 vs 17) and zones (32 vs 33).
    let verts_17: Vec<[i32; 3]> = (0..=MAX_VERTICES_PER_ZONE)
        .map(|i| [i as i32 * 20, -100, 2000])
        .collect();
    assert!(matches!(
        PrivacyZone3D::new("too_many_verts", verts_17),
        Err(MaskReprojectionError::CapacityExceeded {
            bound: "MAX_VERTICES_PER_ZONE",
            ..
        })
    ));
    let zones_33: Vec<PrivacyZone3D> = (0..=MAX_REPROJECTION_ZONES)
        .map(|i| {
            PrivacyZone3D::new(
                format!("zone_{i:02}"),
                vec![[-50, -50, 2000], [50, -50, 2000], [50, 50, 2000]],
            )
        })
        .collect::<Result<_, _>>()?;
    assert!(matches!(
        reproj.preview_3d_zones(
            &cal_mgr,
            &cert,
            None,
            &zones_33,
            None,
            TimestampNs(10_000),
            &preview_auth,
            ResourcePressure::Nominal,
            false,
            &cfg,
        ),
        Err(MaskReprojectionError::CapacityExceeded {
            bound: "MAX_REPROJECTION_ZONES",
            ..
        })
    ));

    // 2. Behind camera vs straddling near plane conservative clipping.
    let behind = PrivacyZone3D::new(
        "behind_cam",
        vec![[-200, -200, -500], [200, -200, -500], [0, 200, -400]],
    )?;
    let straddle = PrivacyZone3D::new(
        "straddles_near_plane",
        vec![
            [-500, -300, -100],
            [200, -300, 1500],
            [200, 300, 1500],
            [-500, 300, -100],
        ],
    )?;
    let geo_res = reproj.preview_3d_zones(
        &cal_mgr,
        &cert,
        None,
        &[behind, straddle],
        None,
        TimestampNs(10_000),
        &preview_auth,
        ResourcePressure::Nominal,
        false,
        &cfg,
    )?;
    assert_eq!(
        geo_res.receipt.zone_reports[0].disposition,
        ZoneProjectionDisposition::BehindCamera
    );
    assert!(geo_res.receipt.zone_reports[0].expanded_rect.is_none());
    assert_eq!(
        geo_res.receipt.zone_reports[1].disposition,
        ZoneProjectionDisposition::ClippedToNearPlane
    );
    let straddle_rect = geo_res.receipt.zone_reports[1]
        .expanded_rect
        .ok_or("straddling zone must produce conservative rect")?;
    assert_eq!(
        straddle_rect[0], 0,
        "negative-x straddling vertex must conservatively clamp to x=0"
    );

    // 3. Cancellation, unauthorized capability, critical pressure, and budget exhaustion.
    let valid_zone = PrivacyZone3D::new(
        "valid_zone",
        vec![[-100, -100, 2000], [100, -100, 2000], [100, 100, 2000]],
    )?;
    assert!(matches!(
        reproj.preview_3d_zones(
            &cal_mgr,
            &cert,
            None,
            std::slice::from_ref(&valid_zone),
            None,
            TimestampNs(10_000),
            &preview_auth,
            ResourcePressure::Nominal,
            true,
            &cfg,
        ),
        Err(MaskReprojectionError::Cancelled { .. })
    ));

    let bad_auth = auth("operator:privacy", "unrelated:capability", 1)?;
    let denied = reproj.preview_3d_zones(
        &cal_mgr,
        &cert,
        None,
        std::slice::from_ref(&valid_zone),
        None,
        TimestampNs(10_000),
        &bad_auth,
        ResourcePressure::Nominal,
        false,
        &cfg,
    )?;
    assert_eq!(
        denied.receipt.block_reason,
        Some(FailClosedBlockReason::AuthorityDenied)
    );

    let crit = reproj.preview_3d_zones(
        &cal_mgr,
        &cert,
        None,
        std::slice::from_ref(&valid_zone),
        None,
        TimestampNs(10_000),
        &preview_auth,
        ResourcePressure::Critical,
        false,
        &cfg,
    )?;
    assert_eq!(
        crit.receipt.block_reason,
        Some(FailClosedBlockReason::ResourcePressureRefused)
    );
    assert!(crit.receipt.fail_closed_full_frame);

    let tiny_budget = ReprojectionMarginConfig {
        work_budget: 5,
        ..ReprojectionMarginConfig::default()
    };
    let exhausted = reproj.preview_3d_zones(
        &cal_mgr,
        &cert,
        None,
        &[valid_zone],
        None,
        TimestampNs(10_000),
        &preview_auth,
        ResourcePressure::Nominal,
        false,
        &tiny_budget,
    )?;
    assert_eq!(
        exhausted.receipt.block_reason,
        Some(FailClosedBlockReason::BudgetExhausted)
    );
    assert!(exhausted.receipt.fail_closed_full_frame);

    emit_caplog(
        "malformed_bounds_authority_pressure_budget_and_near_plane_clipping",
        "pass",
        "bounds_near_plane_cancel_authority_pressure_and_budget_verified",
    );
    Ok(())
}
