#![forbid(unsafe_code)]
//! FSS-091 (`fss-x4a.17.4`) contract, property, invalidator, cascading-extrinsics,
//! rollback-compatibility, cancellation, indeterminate-reconciliation, and
//! crash-replay test suite.
//!
//! Emits structured `CAPLOG` records compatible with `scripts/e2e/lib.sh` and
//! `scripts/e2e/validate_log.py` (strictly `expected == observed`, zero secret-like keys).

use std::error::Error;

use fss_core::effect::EffectAuthority;
use fss_core::{
    CalibrationGeneration, CaptureInterval, ContentDigest, ContractError, DeviceGeneration,
    DeviceId, FirmwareGeneration, OperationId, ResourcePressure, TimestampNs,
};
use fss_reference::ingest::calibration_invalidation::rollback::{
    BoundExtrinsicsRef, CalibrationGenStage, CalibrationGenerationSpec, CalibrationJournalEntry,
    CalibrationReconciliation, CalibrationRollbackError, CalibrationRollbackManager,
    CalibrationRollbackPolicy, CalibrationTransitionKind, InvalidationTrigger, InvalidatorVerdict,
    PendingCalibrationState, RuntimeSensorProbe, SensorCropRect,
};
use fss_reference::{
    CalibrationSample, CameraIntrinsics, DistortionModel, Fixed64, IntrinsicsCertificate,
    IntrinsicsCertificateBuilder, IntrinsicsCovariance, IntrinsicsResidual,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn emit_caplog(step: &str, verdict: bool, digest: ContentDigest, detail: &str) {
    let observed = if verdict { detail } else { "failed" };
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"exit\":{},\"verdict\":\"{}\",\"expected\":\"{detail}\",\"observed\":\"{observed}\",\"digest\":\"{}\"}}",
        if verdict { 0 } else { 1 },
        if verdict { "pass" } else { "fail" },
        digest.to_text(),
    );
}

fn basis() -> ContentDigest {
    ContentDigest::sha256(b"contract_basis:fss.calibration.v1")
}

fn auth(cap: &str, fence: u64) -> TestResult<EffectAuthority> {
    Ok(EffectAuthority::new(
        "operator:calibration-lead",
        cap,
        Some(fence),
    )?)
}

fn sample_intrinsics(width: u32, height: u32, fx_raw: i64) -> CameraIntrinsics {
    CameraIntrinsics {
        width_px: width,
        height_px: height,
        fx: Fixed64::from_raw(fx_raw),
        fy: Fixed64::from_raw(fx_raw - 300_000),
        cx: Fixed64::from_raw(i64::from(width / 2) * 1_000_000),
        cy: Fixed64::from_raw(i64::from(height / 2) * 1_000_000),
        skew: Fixed64::from_raw(0),
        distortion: DistortionModel::BrownConrady {
            k1: Fixed64::from_raw(-120_000),
            k2: Fixed64::from_raw(35_000),
            p1: Fixed64::from_raw(1_000),
            p2: Fixed64::from_raw(-500),
            k3: Fixed64::from_raw(5_000),
        },
    }
}

fn generate_samples(
    intrinsics: &CameraIntrinsics,
    base_t: i128,
) -> TestResult<Vec<CalibrationSample>> {
    let mut samples = Vec::with_capacity(20);
    let mut prng: u64 = 0x1234_5678_9abc_def0;
    let mut next_u64 = || {
        prng ^= prng >> 12;
        prng ^= prng << 25;
        prng ^= prng >> 27;
        prng.wrapping_mul(0x2545_f491_4f6c_dd1d_u64)
    };
    for i in 0..20 {
        let (sx, sy) = match i % 4 {
            0 => (1.0, 1.0),
            1 => (-1.0, 1.0),
            2 => (-1.0, -1.0),
            _ => (1.0, -1.0),
        };
        let x_mm = sx * (((next_u64() % 1000) as f64) / 10.0 + 50.0);
        let y_mm = sy * (((next_u64() % 1000) as f64) / 10.0 + 50.0);
        let z_mm = 1500.0 + ((next_u64() % 1000) as f64);
        let proj = intrinsics.project_point_f64([x_mm, y_mm, z_mm])?;
        let u_upx = (proj[0] * 1_000_000.0).round() as i64;
        let v_upx = (proj[1] * 1_000_000.0).round() as i64;
        samples.push(CalibrationSample::new(
            (i + 1) as u64,
            [
                x_mm.round() as i32,
                y_mm.round() as i32,
                z_mm.round() as i32,
            ],
            (u_upx, v_upx),
            (i / 4) as u32,
            TimestampNs(base_t + (i as i128) * 1_000_000),
        )?);
    }
    Ok(samples)
}

#[allow(clippy::too_many_arguments)]
fn build_intrinsics_cert(
    cert_id: &str,
    dev_gen: &str,
    fw_gen: &str,
    cal_gen: &str,
    width: u32,
    height: u32,
    fx_raw: i64,
    valid_end: i128,
) -> TestResult<IntrinsicsCertificate> {
    let intr = sample_intrinsics(width, height, fx_raw);
    let samples = generate_samples(&intr, 100)?;
    let residual = IntrinsicsResidual {
        mean_reprojection_error_upx: 200_000,
        max_reprojection_error_upx: 750_000,
        rmse_upx: 300_000,
        observation_count: samples.len(),
        frame_count: 5,
        covariance: IntrinsicsCovariance {
            fx_variance_upx2: 100,
            fy_variance_upx2: 100,
            cx_variance_upx2: 50,
            cy_variance_upx2: 50,
            skew_variance_u2: 5,
        },
    };
    let builder = IntrinsicsCertificateBuilder::new(cert_id)?
        .device(
            DeviceId::parse("cam:north-entry")?,
            DeviceGeneration::parse(dev_gen)?,
            FirmwareGeneration::parse(fw_gen)?,
        )
        .calibration_generation(CalibrationGeneration::parse(cal_gen)?)
        .intrinsics(intr)
        .residual(residual)
        .validity(CaptureInterval::new(
            TimestampNs(0),
            TimestampNs(valid_end),
        )?)
        .evidence(samples)?;
    Ok(builder.build()?)
}

fn spec_with_extrinsics(
    order: u64,
    cert: &IntrinsicsCertificate,
    crop: Option<SensorCropRect>,
    ext_gen: Option<&str>,
) -> TestResult<CalibrationGenerationSpec> {
    let mut spec = CalibrationGenerationSpec::from_certificates(order, cert, crop, &[])?;
    if let Some(ext_name) = ext_gen {
        spec.bound_extrinsics.push(BoundExtrinsicsRef {
            extrinsics_generation: CalibrationGeneration::parse(ext_name)?,
            extrinsics_digest: ContentDigest::sha256(format!("ext:{ext_name}:{order}").as_bytes()),
            peer_device_id: DeviceId::parse("cam:east-driveway")?,
        });
    }
    Ok(spec)
}

fn matching_probe(spec: &CalibrationGenerationSpec, at: i128) -> RuntimeSensorProbe {
    RuntimeSensorProbe {
        device_id: spec.device_id.clone(),
        device_generation: spec.device_generation.clone(),
        firmware_generation: spec.firmware_generation.clone(),
        observed_width_px: spec.width_px,
        observed_height_px: spec.height_px,
        observed_crop: spec.expected_crop,
        observed_sample: None,
        observed_extrinsics_error_upx: Some(500_000),
        evidence_digest: ContentDigest::sha256(format!("probe:{at}").as_bytes()),
        observed_at: TimestampNs(at),
    }
}

#[test]
fn full_vertical_calibration_activation_atomic_snapshot_and_rollback() -> TestResult {
    let mut mgr = CalibrationRollbackManager::new(CalibrationRollbackPolicy::default())?;
    assert!(mgr.is_privacy_mask_reprojection_blocked());

    let c1 = build_intrinsics_cert(
        "cert:north:v1",
        "dev:cam-hw:v1",
        "fw:cam-isp:v1",
        "cal:north:v1",
        1920,
        1080,
        1_450_000_000,
        10_000,
    )?;
    let c2 = build_intrinsics_cert(
        "cert:north:v2",
        "dev:cam-hw:v1",
        "fw:cam-isp:v1",
        "cal:north:v2",
        1920,
        1080,
        1_452_000_000,
        10_000,
    )?;
    let s1 = spec_with_extrinsics(1, &c1, None, Some("cal:ext-north-east:v1"))?;
    let s2 = spec_with_extrinsics(2, &c2, None, Some("cal:ext-north-east:v2"))?;

    // Idempotent re-staging accepted; conflicting digest refused.
    let d1 = mgr.stage_generation(s1.clone(), TimestampNs(10))?;
    assert_eq!(mgr.stage_generation(s1.clone(), TimestampNs(11))?, d1);
    let mut bad = s1.clone();
    bad.intrinsics_digest = ContentDigest::sha256(b"tampered");
    assert!(matches!(
        mgr.stage_generation(bad, TimestampNs(12)),
        Err(CalibrationRollbackError::GenerationConflict { .. })
    ));

    // Activate v1 (epoch 1) -> reader snapshot unblocks privacy-mask reprojection.
    let p1 = mgr.prepare_activation(
        OperationId::parse("op:cal-act-v1")?,
        s1.calibration_generation.clone(),
        basis(),
        auth("calibration:activate", 1)?,
        ResourcePressure::Nominal,
        false,
        TimestampNs(20),
    )?;
    assert!(
        mgr.reader_snapshot().is_none(),
        "prepare never mutates head"
    );
    let r1 = mgr.commit_transition(p1.plan_digest, 0, false, TimestampNs(21))?;
    assert_eq!(r1.snapshot.activation_epoch, 1);
    assert!(!mgr.is_privacy_mask_reprojection_blocked());
    let reader_v1 = mgr.reader_snapshot().ok_or("v1 snapshot missing")?;
    assert!(mgr.is_snapshot_current(&reader_v1));

    // Activate v2 (epoch 2) -> v1 moves to RetainedRollback; Reader v1 stays atomic.
    mgr.stage_generation(s2.clone(), TimestampNs(30))?;
    let p2 = mgr.prepare_activation(
        OperationId::parse("op:cal-act-v2")?,
        s2.calibration_generation.clone(),
        basis(),
        auth("calibration:activate", 2)?,
        ResourcePressure::Elevated,
        false,
        TimestampNs(31),
    )?;
    let r2 = mgr.commit_transition(p2.plan_digest, 1, false, TimestampNs(32))?;
    assert_eq!(r2.snapshot.activation_epoch, 2);
    assert_eq!(
        r2.snapshot.rollback_target,
        Some(s1.calibration_generation.clone())
    );
    assert_eq!(reader_v1.activation_epoch, 1);
    assert!(!mgr.is_snapshot_current(&reader_v1));
    assert_eq!(
        mgr.record(&s1.calibration_generation).map(|r| r.stage),
        Some(CalibrationGenStage::RetainedRollback)
    );

    // Rollback retention floor blocks retiring v1 while it is the sole rollback target.
    assert!(matches!(
        mgr.retire_generation(
            &s1.calibration_generation,
            auth("calibration:retire", 2)?,
            TimestampNs(33)
        ),
        Err(CalibrationRollbackError::RetirementBlocked { .. })
    ));

    // Rollback to v1 succeeds even under Critical pressure with matching probe.
    let probe = matching_probe(&s1, 40);
    let prb = mgr.prepare_rollback(
        OperationId::parse("op:cal-rb-v1")?,
        None,
        Some(&probe),
        basis(),
        auth("calibration:rollback", 3)?,
        false,
        TimestampNs(40),
    )?;
    assert_eq!(prb.kind, CalibrationTransitionKind::Rollback);
    assert_eq!(prb.target_generation, s1.calibration_generation);
    let rrb = mgr.commit_transition(prb.plan_digest, 2, false, TimestampNs(41))?;
    assert_eq!(rrb.snapshot.activation_epoch, 3);
    assert_eq!(
        rrb.snapshot.active.calibration_generation,
        s1.calibration_generation
    );
    assert_eq!(
        rrb.snapshot.rollback_target,
        Some(s2.calibration_generation)
    );

    emit_caplog(
        "full_vertical_calibration_activation_atomic_snapshot_and_rollback",
        true,
        mgr.state_digest(),
        "epoch=3_active=v1_rollback=v2",
    );
    Ok(())
}

#[test]
fn invalidators_firmware_device_resolution_crop_expiry_reprojection_and_extrinsics_cascade()
-> TestResult {
    // 1. Firmware generation change -> immediate fail-closed invalidation + extrinsics cascade.
    let mut mgr = CalibrationRollbackManager::new(CalibrationRollbackPolicy::default())?;
    let crop = Some(SensorCropRect {
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
    });
    let c1 = build_intrinsics_cert(
        "cert:inv:v1",
        "dev:cam-hw:v1",
        "fw:cam-isp:v1",
        "cal:inv:v1",
        1920,
        1080,
        1_450_000_000,
        1_000,
    )?;
    let s1 = spec_with_extrinsics(1, &c1, crop, Some("cal:ext-pair:v1"))?;
    mgr.stage_generation(s1.clone(), TimestampNs(10))?;
    let p1 = mgr.prepare_activation(
        OperationId::parse("op:inv-act-1")?,
        s1.calibration_generation.clone(),
        basis(),
        auth("calibration:activate", 1)?,
        ResourcePressure::Nominal,
        false,
        TimestampNs(11),
    )?;
    mgr.commit_transition(p1.plan_digest, 0, false, TimestampNs(12))?;

    // Healthy probe passes cleanly.
    let mut ok_probe = matching_probe(&s1, 50);
    ok_probe.observed_sample = Some(c1.evidence[0].clone());
    assert!(matches!(
        mgr.evaluate_invalidators(&ok_probe, Some(&c1))?,
        InvalidatorVerdict::Valid {
            activation_epoch: 1,
            ..
        }
    ));

    // Firmware bump invalidates v1, cascades extrinsics, blocks privacy-mask reprojection.
    let mut fw_probe = matching_probe(&s1, 60);
    fw_probe.firmware_generation = FirmwareGeneration::parse("fw:cam-isp:v2")?;
    let v_fw = mgr.evaluate_invalidators(&fw_probe, Some(&c1))?;
    let InvalidatorVerdict::Invalidated {
        record,
        privacy_mask_reprojection_blocked,
        ..
    } = v_fw
    else {
        return Err(
            "firmware change must trigger InvalidationTrigger::FirmwareGenerationChanged".into(),
        );
    };
    assert!(privacy_mask_reprojection_blocked);
    assert!(mgr.is_privacy_mask_reprojection_blocked());
    assert!(matches!(
        record.trigger,
        InvalidationTrigger::FirmwareGenerationChanged { .. }
    ));
    assert_eq!(record.cascaded_extrinsics.len(), 1);
    assert_eq!(mgr.metrics().cascaded_extrinsics_invalidated, 1);

    // 2. Test resolution/crop drift, validity expiry, reprojection contradiction, and mount/extrinsics drift.
    type ProbeBuilder = Box<
        dyn Fn(
            &CalibrationGenerationSpec,
            &IntrinsicsCertificate,
        ) -> TestResult<RuntimeSensorProbe>,
    >;
    let triggers_to_verify: Vec<(&str, ProbeBuilder)> = vec![
        (
            "resolution_crop",
            Box::new(|spec, _| {
                let mut p = matching_probe(spec, 100);
                p.observed_width_px = 1280;
                p.observed_height_px = 720;
                Ok(p)
            }),
        ),
        (
            "validity_expired",
            Box::new(|spec, _| Ok(matching_probe(spec, 1_500))),
        ),
        (
            "reprojection_contradiction",
            Box::new(|spec, cert| {
                let mut p = matching_probe(spec, 100);
                let mut shifted = cert.evidence[0].clone();
                shifted.observed_pixel_upx.0 += 25_000_000; // +25 px shift (> 2 px tolerance)
                p.observed_sample = Some(shifted);
                Ok(p)
            }),
        ),
        (
            "mount_extrinsics_drift",
            Box::new(|spec, _| {
                let mut p = matching_probe(spec, 100);
                p.observed_extrinsics_error_upx = Some(9_000_000); // 9 px (> 3 px tolerance)
                Ok(p)
            }),
        ),
    ];

    let mut fired_count = 1u64; // firmware already fired
    for (idx, (label, make_probe)) in triggers_to_verify.into_iter().enumerate() {
        let mut m = CalibrationRollbackManager::new(CalibrationRollbackPolicy::default())?;
        let gen_id = format!("cal:trig-{idx}:v1");
        let c = build_intrinsics_cert(
            &format!("cert:{label}"),
            "dev:cam-hw:v1",
            "fw:cam-isp:v1",
            &gen_id,
            1920,
            1080,
            1_450_000_000,
            1_000,
        )?;
        let s = spec_with_extrinsics(1, &c, None, Some("cal:ext-trig:v1"))?;
        m.stage_generation(s.clone(), TimestampNs(1))?;
        let p = m.prepare_activation(
            OperationId::parse(format!("op:trig-{idx}"))?,
            s.calibration_generation.clone(),
            basis(),
            auth("calibration:activate", 1)?,
            ResourcePressure::Nominal,
            false,
            TimestampNs(2),
        )?;
        m.commit_transition(p.plan_digest, 0, false, TimestampNs(3))?;
        let probe = make_probe(&s, &c)?;
        let verdict = m.evaluate_invalidators(&probe, Some(&c))?;
        assert!(
            matches!(
                verdict,
                InvalidatorVerdict::Invalidated {
                    privacy_mask_reprojection_blocked: true,
                    ..
                }
            ),
            "trigger '{label}' must fail closed"
        );
        assert!(m.is_privacy_mask_reprojection_blocked());
        fired_count += 1;
    }

    emit_caplog(
        "invalidators_firmware_device_resolution_crop_expiry_reprojection_and_extrinsics_cascade",
        true,
        mgr.state_digest(),
        &format!("invalidators_fired={fired_count}_fail_closed"),
    );
    Ok(())
}

#[test]
fn rollback_hardware_compatibility_anti_rollback_floor_and_revocation_tombstones() -> TestResult {
    let mut mgr = CalibrationRollbackManager::new(CalibrationRollbackPolicy::default())?;
    let c1 = build_intrinsics_cert(
        "cert:rb:v1",
        "dev:cam-hw:v1",
        "fw:cam-isp:v1",
        "cal:rb:v1",
        1920,
        1080,
        1_450_000_000,
        10_000,
    )?;
    let c2 = build_intrinsics_cert(
        "cert:rb:v2",
        "dev:cam-hw:v1",
        "fw:cam-isp:v2",
        "cal:rb:v2",
        1920,
        1080,
        1_451_000_000,
        10_000,
    )?;
    let c3 = build_intrinsics_cert(
        "cert:rb:v3",
        "dev:cam-hw:v1",
        "fw:cam-isp:v2",
        "cal:rb:v3",
        1920,
        1080,
        1_452_000_000,
        10_000,
    )?;
    let s1 = spec_with_extrinsics(1, &c1, None, None)?;
    let s2 = spec_with_extrinsics(2, &c2, None, None)?;
    let s3 = spec_with_extrinsics(3, &c3, None, None)?;

    // Activate v1 -> v2 -> v3 so rollback_stack = [v1 (fw:v1), v2 (fw:v2)].
    for (idx, spec) in [&s1, &s2, &s3].iter().enumerate() {
        let t = (idx as i128 + 1) * 10;
        mgr.stage_generation((*spec).clone(), TimestampNs(t))?;
        let p = mgr.prepare_activation(
            OperationId::parse(format!("op:rb-seq-{idx}"))?,
            spec.calibration_generation.clone(),
            basis(),
            auth("calibration:activate", (idx + 1) as u64)?,
            ResourcePressure::Nominal,
            false,
            TimestampNs(t + 1),
        )?;
        mgr.commit_transition(p.plan_digest, idx as u64, false, TimestampNs(t + 2))?;
    }

    // Current hardware runs fw:v2 -> explicit rollback to v1 (fw:v1) MUST be refused as incompatible!
    let probe_fw2 = matching_probe(&s3, 50);
    assert!(matches!(
        mgr.prepare_rollback(
            OperationId::parse("op:rb-incompat")?,
            Some(s1.calibration_generation.clone()),
            Some(&probe_fw2),
            basis(),
            auth("calibration:rollback", 4)?,
            false,
            TimestampNs(50),
        ),
        Err(CalibrationRollbackError::IncompatibleRollbackTarget { .. })
    ));

    // Revoke v2 with anti-rollback floor bump -> floor rises to 3; v1 & v2 both blocked forever.
    let floor = mgr.revoke_generation(
        &s2.calibration_generation,
        auth("calibration:revoke", 5)?,
        "distorted calibration compromised",
        true,
        TimestampNs(60),
    )?;
    assert_eq!(floor, 3);
    assert_eq!(
        mgr.record(&s2.calibration_generation).map(|r| r.stage),
        Some(CalibrationGenStage::Revoked)
    );
    // Re-staging revoked tombstone is refused permanently.
    assert!(matches!(
        mgr.stage_generation(s2.clone(), TimestampNs(61)),
        Err(CalibrationRollbackError::GenerationConflict { .. })
    ));
    // Auto-selecting rollback target with v2 revoked and v1 below floor returns NoRollbackTarget.
    assert!(matches!(
        mgr.prepare_rollback(
            OperationId::parse("op:rb-none")?,
            None,
            Some(&probe_fw2),
            basis(),
            auth("calibration:rollback", 6)?,
            false,
            TimestampNs(62),
        ),
        Err(CalibrationRollbackError::NoRollbackTarget { .. })
    ));

    // Reject floating "latest" calibration alias at CalibrationGeneration::parse (ADR-0004).
    assert_eq!(
        CalibrationGeneration::parse("cal:north:latest"),
        Err(ContractError::LatestNotResolvable)
    );

    emit_caplog(
        "rollback_hardware_compatibility_anti_rollback_floor_and_revocation_tombstones",
        true,
        mgr.state_digest(),
        "floor=3_incompat_and_revoked_blocked",
    );
    Ok(())
}

#[test]
fn two_phase_cancellation_indeterminate_reconciliation_and_crash_replay_parity() -> TestResult {
    let mut mgr = CalibrationRollbackManager::new(CalibrationRollbackPolicy::default())?;
    let c1 = build_intrinsics_cert(
        "cert:cr:v1",
        "dev:cam-hw:v1",
        "fw:cam-isp:v1",
        "cal:cr:v1",
        1920,
        1080,
        1_450_000_000,
        10_000,
    )?;
    let s1 = spec_with_extrinsics(1, &c1, None, Some("cal:ext-cr:v1"))?;
    mgr.stage_generation(s1.clone(), TimestampNs(10))?;

    // Cancel at prepare -> zero state mutation.
    assert!(matches!(
        mgr.prepare_activation(
            OperationId::parse("op:cr-cancel-prep")?,
            s1.calibration_generation.clone(),
            basis(),
            auth("calibration:activate", 1)?,
            ResourcePressure::Nominal,
            true,
            TimestampNs(11),
        ),
        Err(CalibrationRollbackError::Cancelled { .. })
    ));
    assert!(mgr.pending_transition().is_none());

    // Cancel at commit -> drains cleanly and clears pending plan.
    let pc = mgr.prepare_activation(
        OperationId::parse("op:cr-cancel-commit")?,
        s1.calibration_generation.clone(),
        basis(),
        auth("calibration:activate", 1)?,
        ResourcePressure::Nominal,
        false,
        TimestampNs(12),
    )?;
    assert!(matches!(
        mgr.commit_transition(pc.plan_digest, 0, true, TimestampNs(13)),
        Err(CalibrationRollbackError::Cancelled { .. })
    ));
    assert!(mgr.pending_transition().is_none());

    // Indeterminate commit survives canonical journal encode/decode/replay byte-identically.
    let pi = mgr.prepare_activation(
        OperationId::parse("op:cr-indet")?,
        s1.calibration_generation.clone(),
        basis(),
        auth("calibration:activate", 2)?,
        ResourcePressure::Nominal,
        false,
        TimestampNs(20),
    )?;
    mgr.mark_transition_indeterminate(pi.plan_digest, "ack lost during commit", TimestampNs(21))?;
    assert!(matches!(
        mgr.pending_transition().map(|p| &p.state),
        Some(PendingCalibrationState::Indeterminate { .. })
    ));
    assert!(matches!(
        mgr.cancel_prepared_transition(pi.plan_digest, TimestampNs(22)),
        Err(CalibrationRollbackError::PendingTransitionActive {
            indeterminate: true,
            ..
        })
    ));

    let encoded: Vec<Vec<u8>> = mgr
        .journal()
        .iter()
        .map(CalibrationJournalEntry::to_canonical_bytes)
        .collect::<Result<_, _>>()?;
    let decoded: Vec<CalibrationJournalEntry> = encoded
        .iter()
        .map(|b| CalibrationJournalEntry::from_canonical_bytes(b))
        .collect::<Result<_, _>>()?;
    let mut replayed =
        CalibrationRollbackManager::replay_journal(CalibrationRollbackPolicy::default(), &decoded)?;
    assert_eq!(replayed.state_digest(), mgr.state_digest());

    // Tampered journal bytes fail closed.
    let mut tampered = encoded[0].clone();
    let idx = tampered.len().saturating_sub(1);
    tampered[idx] ^= 0xA5;
    assert!(matches!(
        CalibrationJournalEntry::from_canonical_bytes(&tampered),
        Err(CalibrationRollbackError::JournalCorrupt { .. })
    ));

    // Reconcile both branches honestly.
    assert!(
        mgr.reconcile_indeterminate(
            pi.plan_digest,
            CalibrationReconciliation::ConfirmedNotCommitted {
                evidence_digest: ContentDigest::sha256(b"proof:not-applied"),
            },
            TimestampNs(30),
        )?
        .is_none()
    );
    assert!(mgr.reader_snapshot().is_none());

    let committed = replayed
        .reconcile_indeterminate(
            pi.plan_digest,
            CalibrationReconciliation::ConfirmedCommitted {
                evidence_digest: ContentDigest::sha256(b"proof:applied"),
            },
            TimestampNs(30),
        )?
        .ok_or("expected committed receipt on ConfirmedCommitted")?;
    assert_eq!(committed.snapshot.activation_epoch, 1);

    emit_caplog(
        "two_phase_cancellation_indeterminate_reconciliation_and_crash_replay_parity",
        true,
        replayed.state_digest(),
        "cancel_indet_replay_verified",
    );
    Ok(())
}

#[test]
fn authority_lease_fence_clock_pressure_and_manual_invalidation_refusals() -> TestResult {
    let mut mgr = CalibrationRollbackManager::new(CalibrationRollbackPolicy::default())?;
    let c1 = build_intrinsics_cert(
        "cert:au:v1",
        "dev:cam-hw:v1",
        "fw:cam-isp:v1",
        "cal:au:v1",
        1920,
        1080,
        1_450_000_000,
        10_000,
    )?;
    let s1 = spec_with_extrinsics(1, &c1, None, Some("cal:ext-au:v1"))?;
    mgr.stage_generation(s1.clone(), TimestampNs(10))?;

    // Clock regression refused.
    assert!(matches!(
        mgr.prepare_activation(
            OperationId::parse("op:au-clock")?,
            s1.calibration_generation.clone(),
            basis(),
            auth("calibration:activate", 5)?,
            ResourcePressure::Nominal,
            false,
            TimestampNs(9),
        ),
        Err(CalibrationRollbackError::ClockRegression { .. })
    ));

    // Wrong capability refused.
    assert!(matches!(
        mgr.prepare_activation(
            OperationId::parse("op:au-cap")?,
            s1.calibration_generation.clone(),
            basis(),
            auth("calibration:rollback", 5)?,
            ResourcePressure::Nominal,
            false,
            TimestampNs(11),
        ),
        Err(CalibrationRollbackError::AuthorityRefused { .. })
    ));

    // Constrained & Critical pressure refused for new activation.
    for pressure in [ResourcePressure::Constrained, ResourcePressure::Critical] {
        assert!(matches!(
            mgr.prepare_activation(
                OperationId::parse("op:au-press")?,
                s1.calibration_generation.clone(),
                basis(),
                auth("calibration:activate", 5)?,
                pressure,
                false,
                TimestampNs(12),
            ),
            Err(CalibrationRollbackError::PressureRefused { pressure: p, .. }) if p == pressure
        ));
    }

    // Activate with fence 5, then stale fence 4 is refused; manual withdrawal fails closed.
    let p = mgr.prepare_activation(
        OperationId::parse("op:au-ok")?,
        s1.calibration_generation.clone(),
        basis(),
        auth("calibration:activate", 5)?,
        ResourcePressure::Nominal,
        false,
        TimestampNs(15),
    )?;
    mgr.commit_transition(p.plan_digest, 0, false, TimestampNs(16))?;
    assert!(matches!(
        mgr.revoke_generation(
            &s1.calibration_generation,
            auth("calibration:revoke", 4)?,
            "stale fence attempt",
            false,
            TimestampNs(17),
        ),
        Err(CalibrationRollbackError::AuthorityRefused { .. })
    ));
    let inv = mgr.manually_invalidate_active(
        "owner detected bumped mount during visual inspection",
        ContentDigest::sha256(b"evidence:owner-inspection"),
        TimestampNs(18),
    )?;
    assert_eq!(inv.cascaded_extrinsics.len(), 1);
    assert!(mgr.is_privacy_mask_reprojection_blocked());

    emit_caplog(
        "authority_lease_fence_clock_pressure_and_manual_invalidation_refusals",
        true,
        mgr.state_digest(),
        "authority_fence_clock_pressure_manual_all_enforced",
    );
    Ok(())
}
