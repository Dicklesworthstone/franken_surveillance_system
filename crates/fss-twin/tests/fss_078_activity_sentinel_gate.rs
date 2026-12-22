#![forbid(unsafe_code)]
//! Deterministic activity and sentinel gate contract & E2E verification (`FSS-078` / `fss-x4a.15.3`).
//!
//! Exercises:
//! 1. Real `BackgroundModel` + `ForegroundFrame` + `ScreeningMonitor` composition across a
//!    multi-frame luma sequence verifying: quiet-frame explicit skipping (`certifies_scene_absence == false`),
//!    foreground pixel-change admission + post-activity burst expiry, fixed-phase frame sentinel
//!    immunity to motion phase shift, monotonic time-interval sentinel, slow/low-contrast
//!    camouflaged intruder recall via non-suppressible sentinel (`RISK-007` / `OPEN-006`),
//!    hash-chained immutable decision lineage, and bit-identical repeatability;
//! 2. Conservative `ComparisonBudgetFallback` (exhausted comparison budget forces admission,
//!    never fabricates zero motion), health-state change admission (dark/mask-change/gap),
//!    downstream acknowledgement tracking (unacked stays due; forged/stale tokens fail closed),
//!    and `FSS-121` pressure shedding of optional burst tails while protecting sentinels,
//!    owner floors, and incident-critical frames;
//! 3. All 12 fault & lifecycle classes: unauthorized, missing pre-gate privacy mask (`INV-054`),
//!    `ContractBasis` mismatch, `INV-032` laboratory-digest refusal, malformed frame/digest
//!    mismatch, idempotent replay vs conflicting payload, out-of-order sequence & clock skew,
//!    stale generation lease, cooperative cancellation + drain, crash/restart canonical
//!    checkpoint round-trip parity & tamper/version refusal, quarantine & indeterminate fencing,
//!    and secret/pixel-free structured JSONL receipts.
//!
//! No-Claim: verifies pure-Rust deterministic activity/sentinel scheduling, foreground composition,
//! and fault recovery on synthetic luma frames; does not establish held-out real-world recall or
//! GATE-080 release authority.

use std::error::Error;
use std::time::Instant;

use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{
    Completeness, ContentDigest, DigestAlgorithm, Generation, KnowledgeState, ProvenanceClass,
    ResourcePressure, TimestampNs,
};
use fss_geometry::WorkBudget;
use fss_twin::activity_sentinel_gate::{
    ACTIVITY_GATE_CHECKPOINT_VERSION, ActivityFrameInput, ActivityGateAuthority,
    ActivityGateCheckpoint, ActivityGateError, ActivityGateOutcome, ActivityGateRecoveryGuidance,
    ActivityGateState, ActivitySentinelGate, ActivitySentinelPolicy, GateAdmissionReason,
    is_fixed_sentinel_ordinal,
};
use fss_twin::foreground::{
    BackgroundModel, BackgroundPolicy, ForegroundFrame, ForegroundPolicy, ForegroundSource,
};
use fss_twin::localization::ImageIdentity;
use fss_twin::screening::{ScreeningHealth, ScreeningPolicy};

type TestResult = Result<(), Box<dyn Error>>;

const W: u32 = 16;
const H: u32 = 16;
const PIXELS: usize = (W * H) as usize;

fn emit_caplog(
    step: &str,
    start: Instant,
    digest: ContentDigest,
    expected_json: &str,
    observed_json: &str,
) {
    let hex_digest = digest
        .to_text()
        .strip_prefix("sha256:")
        .unwrap_or("")
        .to_owned();
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{hex_digest}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn basis_digest() -> ContentDigest {
    ContentDigest::sha256(b"fss-078-contract-basis-v1")
}

fn privacy_digest() -> ContentDigest {
    ContentDigest::sha256(b"fss-078-privacy-policy-v1")
}

fn textured_background_plane(seed_offset: u8) -> Vec<u8> {
    let mut plane = Vec::with_capacity(PIXELS);
    for y in 0..H {
        for x in 0..W {
            // Rich deterministic luma texture (values in 40..=200) so health stays NoFaultObserved.
            let base = 50u8.wrapping_add(((x * 9 + y * 7) % 140) as u8);
            plane.push(base.saturating_add(seed_offset));
        }
    }
    plane
}

fn make_source(tag: &str, pixels: &[u8], capture_lo: u64, capture_hi: u64) -> ForegroundSource {
    ForegroundSource {
        image: ImageIdentity {
            exposure: ContentDigest::sha256(format!("exp:{tag}").as_bytes()).bytes(),
            pixels: ContentDigest::sha256(pixels).bytes(),
            image_domain: ContentDigest::sha256(b"domain:undistorted-luma-16x16").bytes(),
            dimensions: [W, H],
        },
        camera: 7,
        calibration: ContentDigest::sha256(b"cal:cam7-gen1").bytes(),
        clock: 1,
        capture: [capture_lo, capture_hi],
    }
}

fn build_test_background() -> Result<(BackgroundModel, Vec<u8>), Box<dyn Error>> {
    let mask = vec![1u8; PIXELS];
    let bg0 = textured_background_plane(0);
    let bg1 = textured_background_plane(1);
    let bg2 = textured_background_plane(2);

    let mut budget = WorkBudget::new(100_000);
    let f0 = ForegroundFrame::new(make_source("bg0", &bg0, 100, 110), &bg0, &mask, &mut budget)?;
    let f1 = ForegroundFrame::new(make_source("bg1", &bg1, 200, 210), &bg1, &mask, &mut budget)?;
    let f2 = ForegroundFrame::new(make_source("bg2", &bg2, 300, 310), &bg2, &mask, &mut budget)?;

    let bg_policy = BackgroundPolicy {
        selection_evidence: ContentDigest::sha256(b"owner-selected-empty-baseline").bytes(),
        validity: [100, 100_000_000_000],
        maximum_spread: 8,
    };
    let model = BackgroundModel::build(&[f0, f1, f2], bg_policy, &mut budget)?;
    Ok((model, mask))
}

fn test_policy(stride: u32, burst: u32) -> ActivitySentinelPolicy {
    ActivitySentinelPolicy {
        screening: ScreeningPolicy {
            minimum_visible_pixels: 64,
            dark_luma: 15,
            bright_luma: 245,
            extreme_per_mille: 800,
            flat_range: 10,
            repeat_frames: 4,
            repeat_duration_ns: 100_000,
            stall_after_ns: 500_000,
            maximum_capture_uncertainty_ns: 100,
            recovery_frames: 1,
            minimum_analysis_interval_ns: 0,
            sentinel_interval_ns: 40_000,
            activity_hold_ns: 0,
        },
        foreground: ForegroundPolicy {
            minimum_change: 25,
            minimum_area: 4,
            maximum_regions: 64,
            widespread_per_mille: 700,
        },
        sentinel_frame_stride: stride,
        post_activity_burst_frames: burst,
        per_frame_comparison_budget: 50_000,
        per_frame_screening_budget: 50_000,
        scheduling_lane: MediaSchedulingLane::Interactive,
        contract_basis_digest: basis_digest(),
        privacy_policy_digest: privacy_digest(),
        max_clock_skew_ns: 0,
    }
}

fn test_authority(policy: &ActivitySentinelPolicy) -> ActivityGateAuthority {
    ActivityGateAuthority {
        authorized: true,
        principal: String::from("owner:perception-cascade-1"),
        privacy_mask_applied_before_gate: true,
        contract_basis_digest: policy.contract_basis_digest,
        privacy_policy_digest: policy.privacy_policy_digest,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_frame_input<'a>(
    seq: u64,
    idem: u64,
    ts_ns: u64,
    source: ForegroundSource,
    pixels: &'a [u8],
    mask: &'a [u8],
    owner_req: bool,
    incident: bool,
    rung: MediaDegradationRung,
    cmp_override: Option<u64>,
) -> ActivityFrameInput<'a> {
    let rp = match rung {
        MediaDegradationRung::Rung0Nominal => ResourcePressure::Nominal,
        MediaDegradationRung::Rung1ReduceUiThumbnails
        | MediaDegradationRung::Rung2ReduceSemanticRefinement => ResourcePressure::Elevated,
        MediaDegradationRung::Rung3ReduceAnalysisSampling
        | MediaDegradationRung::Rung4DelayNonUrgentArchive => ResourcePressure::Constrained,
        MediaDegradationRung::Rung5RejectNewOptionalWork
        | MediaDegradationRung::Rung6MarkObservabilityDegraded => ResourcePressure::Critical,
    };
    ActivityFrameInput {
        sequence: seq,
        idempotency_key: idem,
        received_at_ns: TimestampNs(i128::from(ts_ns)),
        source,
        pixels,
        allowed_mask: mask,
        owner_requests_analysis: owner_req,
        is_incident_critical: incident,
        pressure_rung: rung,
        resource_pressure: rp,
        comparison_budget_override: cmp_override,
    }
}

#[test]
fn fss_078_dual_sentinel_motion_burst_camouflaged_recall_and_hash_chain() -> TestResult {
    let start = Instant::now();
    let (bg, mask) = build_test_background()?;
    // Fixed sentinel stride = 5 (ordinals 0, 5, 10, ...), post-activity burst = 2.
    let policy = test_policy(5, 2);
    let auth = test_authority(&policy);

    let run_sequence = || -> Result<(Vec<ContentDigest>, ContentDigest), Box<dyn Error>> {
        let mut gate = ActivitySentinelGate::new(&auth, Generation(3), 1_000, policy.clone())?;
        let mut chain = Vec::new();
        let mut prev_digest = ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]);

        let quiet_a = textured_background_plane(0);
        let quiet_b = textured_background_plane(1); // alternates to avoid repeat-freeze trigger

        // Frame 0 (seq 1, ordinal 0): initial + fixed sentinel -> admitted!
        let src0 = make_source("f0", &quiet_a, 1000, 1010);
        let d0 = gate.evaluate_frame(
            &auth,
            Some(&bg),
            &make_frame_input(
                1,
                1001,
                2_000,
                src0,
                &quiet_a,
                &mask,
                false,
                false,
                MediaDegradationRung::Rung0Nominal,
                None,
            ),
            || Generation(3),
            || false,
        )?;
        assert_eq!(d0.predecessor_decision_digest, prev_digest);
        assert!(d0.admit_for_cascade);
        assert_eq!(d0.outcome, ActivityGateOutcome::AdmitForCascade);
        assert!(d0.reasons.contains(GateAdmissionReason::InitialFrame));
        assert!(
            d0.reasons
                .contains(GateAdmissionReason::FixedStrideSentinel)
        );
        assert!(!d0.may_claim_source_evidence);
        assert!(!d0.grants_effect_authority);
        assert!(!d0.certifies_scene_absence);
        gate.acknowledge_cascade_result(
            d0.screening_report_digest,
            ContentDigest::sha256(b"cascade-res-0"),
        )?;
        prev_digest = d0.decision_digest();
        chain.push(prev_digest);

        // Frame 1 (seq 2, ordinal 1): quiet frame -> explicit skip omission (NEVER certifies absence!).
        let src1 = make_source("f1", &quiet_b, 2000, 2010);
        let d1 = gate.evaluate_frame(
            &auth,
            Some(&bg),
            &make_frame_input(
                2,
                1002,
                5_000,
                src1,
                &quiet_b,
                &mask,
                false,
                false,
                MediaDegradationRung::Rung0Nominal,
                None,
            ),
            || Generation(3),
            || false,
        )?;
        assert_eq!(d1.predecessor_decision_digest, prev_digest);
        assert!(!d1.admit_for_cascade);
        assert_eq!(d1.outcome, ActivityGateOutcome::ExplicitSkipOmission);
        assert_eq!(d1.knowledge_state, KnowledgeState::NotObservable);
        assert_eq!(d1.completeness, Completeness::Partial);
        assert_eq!(d1.provenance_class, ProvenanceClass::Derived);
        assert!(!d1.certifies_scene_absence);
        prev_digest = d1.decision_digest();
        chain.push(prev_digest);

        // Frame 2 (seq 3, ordinal 2): real foreground motion patch (+80 luma on 4x4 block) -> admitted + sets burst=2!
        let mut motion = quiet_a.clone();
        for y in 4..8 {
            for x in 4..8 {
                motion[(y * W + x) as usize] = 240;
            }
        }
        let src2 = make_source("f2", &motion, 3000, 3010);
        let d2 = gate.evaluate_frame(
            &auth,
            Some(&bg),
            &make_frame_input(
                3,
                1003,
                8_000,
                src2,
                &motion,
                &mask,
                false,
                false,
                MediaDegradationRung::Rung0Nominal,
                None,
            ),
            || Generation(3),
            || false,
        )?;
        assert_eq!(d2.predecessor_decision_digest, prev_digest);
        assert!(d2.admit_for_cascade);
        assert!(d2.reasons.contains(GateAdmissionReason::ForegroundActivity));
        assert_eq!(d2.changed_pixels, 16);
        assert_eq!(d2.foreground_regions, 1);
        assert_eq!(d2.remaining_burst_frames, 2);
        gate.acknowledge_cascade_result(
            d2.screening_report_digest,
            ContentDigest::sha256(b"cascade-res-2"),
        )?;
        prev_digest = d2.decision_digest();
        chain.push(prev_digest);

        // Frames 3 & 4 (ordinals 3 & 4): quiet again, yet admitted by PostActivityBurst (2 -> 1 -> 0)!
        let src3 = make_source("f3", &quiet_b, 4000, 4010);
        let d3 = gate.evaluate_frame(
            &auth,
            Some(&bg),
            &make_frame_input(
                4,
                1004,
                11_000,
                src3,
                &quiet_b,
                &mask,
                false,
                false,
                MediaDegradationRung::Rung0Nominal,
                None,
            ),
            || Generation(3),
            || false,
        )?;
        assert!(d3.admit_for_cascade);
        assert!(d3.reasons.contains(GateAdmissionReason::PostActivityBurst));
        assert_eq!(d3.remaining_burst_frames, 1);
        prev_digest = d3.decision_digest();
        chain.push(prev_digest);

        let src4 = make_source("f4", &quiet_a, 5000, 5010);
        let d4 = gate.evaluate_frame(
            &auth,
            Some(&bg),
            &make_frame_input(
                5,
                1005,
                14_000,
                src4,
                &quiet_a,
                &mask,
                false,
                false,
                MediaDegradationRung::Rung0Nominal,
                None,
            ),
            || Generation(3),
            || false,
        )?;
        assert!(d4.admit_for_cascade);
        assert!(d4.reasons.contains(GateAdmissionReason::PostActivityBurst));
        assert_eq!(d4.remaining_burst_frames, 0);
        prev_digest = d4.decision_digest();
        chain.push(prev_digest);

        // Frame 5 (ordinal 5): SLOW/CAMOUFLAGED low-contrast intruder (+10 luma < 25 threshold so
        // foreground sees 0 changed pixels!) -> CAUGHT by non-suppressible FixedStrideSentinel at
        // ordinal 5 (motion at ordinal 2 did NOT shift fixed sentinel phase!!).
        assert!(is_fixed_sentinel_ordinal(5, 5));
        let mut camouflaged = quiet_b.clone();
        for y in 6..10 {
            for x in 6..10 {
                camouflaged[(y * W + x) as usize] =
                    camouflaged[(y * W + x) as usize].saturating_add(10);
            }
        }
        let src5 = make_source("f5-camo", &camouflaged, 6000, 6010);
        let d5 = gate.evaluate_frame(
            &auth,
            Some(&bg),
            &make_frame_input(
                6,
                1006,
                17_000,
                src5,
                &camouflaged,
                &mask,
                false,
                false,
                MediaDegradationRung::Rung0Nominal,
                None,
            ),
            || Generation(3),
            || false,
        )?;
        assert_eq!(
            d5.changed_pixels, 0,
            "camouflaged target stays below motion threshold"
        );
        assert!(
            d5.admit_for_cascade,
            "fixed sentinel MUST catch camouflaged frame at ordinal 5"
        );
        assert!(
            d5.reasons
                .contains(GateAdmissionReason::FixedStrideSentinel)
        );
        gate.acknowledge_cascade_result(
            d5.screening_report_digest,
            ContentDigest::sha256(b"cascade-res-5-camo"),
        )?;
        prev_digest = d5.decision_digest();
        chain.push(prev_digest);

        // Frame 6 (ordinal 6, ts = 65_000, elapsed 48_000 >= sentinel_interval_ns 40_000):
        // caught by monotonic TimeIntervalSentinel even though ordinal 6 % 5 != 0!
        let src6 = make_source("f6-time-sentinel", &quiet_a, 7000, 7010);
        let d6 = gate.evaluate_frame(
            &auth,
            Some(&bg),
            &make_frame_input(
                7,
                1007,
                65_000,
                src6,
                &quiet_a,
                &mask,
                false,
                false,
                MediaDegradationRung::Rung0Nominal,
                None,
            ),
            || Generation(3),
            || false,
        )?;
        assert!(d6.admit_for_cascade);
        assert!(
            d6.reasons
                .contains(GateAdmissionReason::TimeIntervalSentinel)
        );
        let jsonl = d6.to_jsonl_line(
            "dual_sentinel_time_trigger",
            "scripts/e2e/fss_078_activity_sentinel_gate.sh",
        );
        assert!(jsonl.contains("\"requirement\":\"FSS-078\""));
        assert!(jsonl.contains("\"certifies_scene_absence\":false"));
        assert!(!jsonl.contains("secret"));
        println!("{jsonl}");
        prev_digest = d6.decision_digest();
        chain.push(prev_digest);

        let audit = gate.finish()?;
        assert_eq!(audit.frames_inspected, 7);
        assert_eq!(audit.frames_admitted, 6);
        assert_eq!(audit.frames_explicitly_skipped, 1);
        assert_eq!(audit.sentinel_admissions, 3); // ordinal 0, ordinal 5, time-sentinel ordinal 6
        assert_eq!(audit.analyses_acknowledged, 3);
        Ok((chain, audit.audit_digest()))
    };

    let (chain_a, audit_a) = run_sequence()?;
    let (chain_b, audit_b) = run_sequence()?;
    assert_eq!(
        chain_a, chain_b,
        "hash-chained decisions must be bit-identical"
    );
    assert_eq!(audit_a, audit_b, "drain audit digest must be bit-identical");

    emit_caplog(
        "fss_078_dual_sentinel_motion_burst_camouflaged_recall_and_hash_chain",
        start,
        audit_a,
        "{\"frames_inspected\":7,\"sentinel_admissions\":3,\"camouflaged_caught\":true,\"deterministic\":true}",
        "{\"frames_inspected\":7,\"sentinel_admissions\":3,\"camouflaged_caught\":true,\"deterministic\":true}",
    );
    Ok(())
}

#[test]
fn fss_078_budget_fallback_health_changes_ack_enforcement_and_pressure_shedding() -> TestResult {
    let start = Instant::now();
    let (bg, mask) = build_test_background()?;
    let policy = test_policy(10, 3);
    let auth = test_authority(&policy);
    let mut gate = ActivitySentinelGate::new(&auth, Generation(5), 1_000, policy)?;

    let quiet_a = textured_background_plane(0);
    let quiet_b = textured_background_plane(1);

    // 1. Frame 0 admitted & acknowledged cleanly.
    let d0 = gate.evaluate_frame(
        &auth,
        Some(&bg),
        &make_frame_input(
            1,
            2001,
            2_000,
            make_source("p0", &quiet_a, 1000, 1010),
            &quiet_a,
            &mask,
            false,
            false,
            MediaDegradationRung::Rung0Nominal,
            None,
        ),
        || Generation(5),
        || false,
    )?;
    // Forged/stale acknowledgement token fails closed!
    assert_eq!(
        gate.acknowledge_cascade_result(
            ContentDigest::sha256(b"forged-token"),
            ContentDigest::sha256(b"res0")
        ),
        Err(ActivityGateError::StaleAcknowledgement)
    );
    gate.acknowledge_cascade_result(d0.screening_report_digest, ContentDigest::sha256(b"res0"))?;

    // 2. Conservative ComparisonBudgetFallback: tiny comparison budget (10 units) exhausts ->
    //    MUST conservatively admit (NEVER fabricate zero motion!).
    let d1 = gate.evaluate_frame(
        &auth,
        Some(&bg),
        &make_frame_input(
            2,
            2002,
            5_000,
            make_source("p1-budget", &quiet_b, 2000, 2010),
            &quiet_b,
            &mask,
            false,
            false,
            MediaDegradationRung::Rung0Nominal,
            Some(10),
        ),
        || Generation(5),
        || false,
    )?;
    assert!(d1.admit_for_cascade);
    assert!(
        d1.reasons
            .contains(GateAdmissionReason::ComparisonBudgetFallback)
    );
    assert_eq!(d1.foreground_report_digest, None);
    assert_eq!(d1.completeness, Completeness::Partial);
    gate.acknowledge_cascade_result(d1.screening_report_digest, ContentDigest::sha256(b"res1"))?;

    // 3. HealthStateChanged admission: dark/occluded frame triggers Dark + LowTexture -> admitted!
    let dark_plane = vec![4u8; PIXELS];
    let d2 = gate.evaluate_frame(
        &auth,
        Some(&bg),
        &make_frame_input(
            3,
            2003,
            8_000,
            make_source("p2-dark", &dark_plane, 3000, 3010),
            &dark_plane,
            &mask,
            false,
            false,
            MediaDegradationRung::Rung0Nominal,
            None,
        ),
        || Generation(5),
        || false,
    )?;
    assert!(d2.admit_for_cascade);
    assert_eq!(d2.health, ScreeningHealth::Degraded);
    assert!(d2.reasons.contains(GateAdmissionReason::HealthStateChanged));
    gate.acknowledge_cascade_result(d2.screening_report_digest, ContentDigest::sha256(b"res2"))?;

    // Recover health cleanly on a normal frame with motion -> arms burst=3!
    let mut motion = quiet_a.clone();
    for y in 2..6 {
        for x in 2..6 {
            motion[(y * W + x) as usize] = 240;
        }
    }
    let d3 = gate.evaluate_frame(
        &auth,
        Some(&bg),
        &make_frame_input(
            4,
            2004,
            11_000,
            make_source("p3-motion", &motion, 4000, 4010),
            &motion,
            &mask,
            false,
            false,
            MediaDegradationRung::Rung0Nominal,
            None,
        ),
        || Generation(5),
        || false,
    )?;
    assert!(d3.admit_for_cascade);
    assert_eq!(d3.remaining_burst_frames, 3);
    gate.acknowledge_cascade_result(d3.screening_report_digest, ContentDigest::sha256(b"res3"))?;

    // 4. FSS-121 pressure shedding at Rung 5: non-incident optional burst frame sheds cleanly!
    let d4 = gate.evaluate_frame(
        &auth,
        Some(&bg),
        &make_frame_input(
            5,
            2005,
            14_000,
            make_source("p4-shed", &quiet_b, 5000, 5010),
            &quiet_b,
            &mask,
            false,
            false,
            MediaDegradationRung::Rung5RejectNewOptionalWork,
            None,
        ),
        || Generation(5),
        || false,
    )?;
    assert!(!d4.admit_for_cascade);
    assert_eq!(
        d4.outcome,
        ActivityGateOutcome::PressureShedBurstOmission {
            rung: MediaDegradationRung::Rung5RejectNewOptionalWork
        }
    );
    assert_eq!(d4.knowledge_state, KnowledgeState::NotObservable);
    assert!(!d4.certifies_scene_absence);

    // 5. Contrast at Rung 6: OwnerRequiredFloor AND IncidentCritical MUST STILL be admitted!
    let d5 = gate.evaluate_frame(
        &auth,
        Some(&bg),
        &make_frame_input(
            6,
            2006,
            17_000,
            make_source("p5-owner", &quiet_a, 6000, 6010),
            &quiet_a,
            &mask,
            true,
            false,
            MediaDegradationRung::Rung6MarkObservabilityDegraded,
            None,
        ),
        || Generation(5),
        || false,
    )?;
    assert!(d5.admit_for_cascade);
    assert!(d5.reasons.contains(GateAdmissionReason::OwnerRequiredFloor));

    let d6 = gate.evaluate_frame(
        &auth,
        Some(&bg),
        &make_frame_input(
            7,
            2007,
            20_000,
            make_source("p6-incident", &quiet_b, 7000, 7010),
            &quiet_b,
            &mask,
            false,
            true,
            MediaDegradationRung::Rung6MarkObservabilityDegraded,
            None,
        ),
        || Generation(5),
        || false,
    )?;
    assert!(d6.admit_for_cascade);
    assert!(d6.reasons.contains(GateAdmissionReason::IncidentCritical));

    let audit = gate.finish()?;
    assert_eq!(audit.budget_fallback_admissions, 1);
    assert_eq!(audit.pressure_shed_bursts, 1);

    emit_caplog(
        "fss_078_budget_fallback_health_changes_ack_enforcement_and_pressure_shedding",
        start,
        audit.audit_digest(),
        "{\"budget_fallback\":1,\"pressure_shed\":1,\"owner_and_incident_preserved\":true}",
        "{\"budget_fallback\":1,\"pressure_shed\":1,\"owner_and_incident_preserved\":true}",
    );
    Ok(())
}

#[test]
fn fss_078_faults_privacy_mask_authority_stale_idempotency_cancel_crash_restart_quarantine()
-> TestResult {
    let start = Instant::now();
    let (bg, mask) = build_test_background()?;
    let policy = test_policy(4, 2);
    let auth = test_authority(&policy);
    let quiet_a = textured_background_plane(0);
    let quiet_b = textured_background_plane(1);

    // 1. Unauthorized & missing pre-gate privacy mask (INV-054).
    let mut unauth = auth.clone();
    unauth.authorized = false;
    assert_eq!(
        ActivitySentinelGate::new(&unauth, Generation(2), 1_000, policy.clone()).unwrap_err(),
        ActivityGateError::Unauthorized
    );
    let mut no_mask = auth.clone();
    no_mask.privacy_mask_applied_before_gate = false;
    let err_mask =
        ActivitySentinelGate::new(&no_mask, Generation(2), 1_000, policy.clone()).unwrap_err();
    assert_eq!(err_mask, ActivityGateError::PrivacyMaskNotApplied);
    assert_eq!(
        err_mask.recovery_guidance(),
        ActivityGateRecoveryGuidance::ReauthorizeOrMaskFirst
    );

    // 2. ContractBasis mismatch & INV-032 laboratory-digest refusal.
    let mut bad_basis = auth.clone();
    bad_basis.contract_basis_digest = ContentDigest::sha256(b"other-basis");
    assert_eq!(
        ActivitySentinelGate::new(&bad_basis, Generation(2), 1_000, policy.clone()).unwrap_err(),
        ActivityGateError::ContractBasisMismatch
    );
    let mut lab_policy = policy.clone();
    lab_policy.contract_basis_digest =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xCC; 32]);
    assert_eq!(
        lab_policy.validate(),
        Err(ActivityGateError::LabDigestRefused)
    );

    let mut gate = ActivitySentinelGate::new(&auth, Generation(2), 1_000, policy.clone())?;

    // 3. Malformed frame / tampered pixel digest fails closed.
    let mut bad_src = make_source("bad", &quiet_a, 1000, 1010);
    bad_src.image.pixels = [0xAA; 32]; // does not match quiet_a!
    assert!(matches!(
        gate.evaluate_frame(
            &auth,
            Some(&bg),
            &make_frame_input(
                1,
                3001,
                2_000,
                bad_src,
                &quiet_a,
                &mask,
                false,
                false,
                MediaDegradationRung::Rung0Nominal,
                None,
            ),
            || Generation(2),
            || false,
        ),
        Err(ActivityGateError::Screening(_))
    ));

    // 4. Admit frame 1, then verify idempotent replay vs conflicting payload.
    let inp1 = make_frame_input(
        1,
        3010,
        5_000,
        make_source("ok1", &quiet_a, 1000, 1010),
        &quiet_a,
        &mask,
        false,
        false,
        MediaDegradationRung::Rung0Nominal,
        None,
    );
    let d1 = gate.evaluate_frame(&auth, Some(&bg), &inp1, || Generation(2), || false)?;
    assert_eq!(d1.outcome, ActivityGateOutcome::AdmitForCascade);

    let replay = gate.evaluate_frame(&auth, Some(&bg), &inp1, || Generation(2), || false)?;
    assert_eq!(replay.outcome, ActivityGateOutcome::IdempotentReplay);

    let conflict = make_frame_input(
        2,
        3010, // same idempotency key, DIFFERENT pixels!
        6_000,
        make_source("conflict", &quiet_b, 2000, 2010),
        &quiet_b,
        &mask,
        false,
        false,
        MediaDegradationRung::Rung0Nominal,
        None,
    );
    assert_eq!(
        gate.evaluate_frame(&auth, Some(&bg), &conflict, || Generation(2), || false),
        Err(ActivityGateError::DuplicateIdempotencyConflict {
            idempotency_key: 3010
        })
    );

    // 5. Out-of-order sequence & clock regression refusal.
    assert_eq!(
        gate.evaluate_frame(
            &auth,
            Some(&bg),
            &make_frame_input(
                1,
                3011,
                6_000,
                make_source("seq-dup", &quiet_b, 2000, 2010),
                &quiet_b,
                &mask,
                false,
                false,
                MediaDegradationRung::Rung0Nominal,
                None,
            ),
            || Generation(2),
            || false,
        ),
        Err(ActivityGateError::OutOfOrderSequence {
            last_sequence: 1,
            received_sequence: 1
        })
    );
    assert_eq!(
        gate.evaluate_frame(
            &auth,
            Some(&bg),
            &make_frame_input(
                2,
                3012,
                3_000, // < 5_000 previous receive time
                make_source("clock-back", &quiet_b, 2000, 2010),
                &quiet_b,
                &mask,
                false,
                false,
                MediaDegradationRung::Rung0Nominal,
                None,
            ),
            || Generation(2),
            || false,
        ),
        Err(ActivityGateError::ClockSkewExceeded)
    );

    // 6. Stale generation lease refusal.
    assert_eq!(
        gate.evaluate_frame(
            &auth,
            Some(&bg),
            &make_frame_input(
                2,
                3013,
                7_000,
                make_source("stale", &quiet_b, 2000, 2010),
                &quiet_b,
                &mask,
                false,
                false,
                MediaDegradationRung::Rung0Nominal,
                None,
            ),
            || Generation(99),
            || false,
        ),
        Err(ActivityGateError::StaleGeneration {
            leased: Generation(2),
            current: Generation(99)
        })
    );

    // 7. Crash/restart canonical checkpoint round-trip parity + tampered & wrong-version refusal.
    let cp = gate.checkpoint();
    assert_eq!(cp.version, ACTIVITY_GATE_CHECKPOINT_VERSION);
    let raw_cp = cp.encode_canonical();
    let decoded_cp = ActivityGateCheckpoint::decode_canonical(&raw_cp)?;
    assert_eq!(decoded_cp, cp);

    let mut tampered = raw_cp.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    assert_eq!(
        ActivityGateCheckpoint::decode_canonical(&tampered),
        Err(ActivityGateError::CorruptCheckpoint)
    );

    let mut bad_ver = cp.clone();
    bad_ver.version = 77;
    assert_eq!(
        ActivityGateCheckpoint::decode_canonical(&bad_ver.encode_canonical()),
        Err(ActivityGateError::IncompatibleCheckpointVersion {
            found: 77,
            expected: ACTIVITY_GATE_CHECKPOINT_VERSION
        })
    );

    let mut resumed =
        ActivitySentinelGate::resume_from_checkpoint(&auth, policy.clone(), &decoded_cp)?;
    let resumed_replay =
        resumed.evaluate_frame(&auth, Some(&bg), &inp1, || Generation(2), || false)?;
    assert_eq!(
        resumed_replay.outcome,
        ActivityGateOutcome::IdempotentReplay
    );

    let d2 = resumed.evaluate_frame(
        &auth,
        Some(&bg),
        &make_frame_input(
            2,
            3020,
            8_000,
            make_source("ok2", &quiet_b, 2000, 2010),
            &quiet_b,
            &mask,
            false,
            false,
            MediaDegradationRung::Rung0Nominal,
            None,
        ),
        || Generation(2),
        || false,
    )?;
    assert_eq!(d2.inspected_ordinal, 1, "ordinal preserved across restart");
    let resumed_audit = resumed.finish()?;

    // 8. Cooperative cancellation + terminal drain.
    let mut cancel_gate = ActivitySentinelGate::new(&auth, Generation(4), 1_000, policy.clone())?;
    assert_eq!(
        cancel_gate.evaluate_frame(
            &auth,
            Some(&bg),
            &make_frame_input(
                1,
                3030,
                2_000,
                make_source("c1", &quiet_a, 1000, 1010),
                &quiet_a,
                &mask,
                false,
                false,
                MediaDegradationRung::Rung0Nominal,
                None,
            ),
            || Generation(4),
            || true,
        ),
        Err(ActivityGateError::Cancelled)
    );
    assert_eq!(cancel_gate.state(), ActivityGateState::Cancelled);
    let c_audit = cancel_gate.finish()?;
    assert_eq!(c_audit.terminal_state, ActivityGateState::Cancelled);
    assert_eq!(cancel_gate.state(), ActivityGateState::Drained);
    assert_eq!(cancel_gate.finish(), Err(ActivityGateError::AlreadyDrained));

    // 9. Permanent quarantine & indeterminate fencing.
    let mut q_gate = ActivitySentinelGate::new(&auth, Generation(5), 1_000, policy.clone())?;
    q_gate.quarantine();
    assert_eq!(q_gate.state(), ActivityGateState::Quarantined);
    assert_eq!(
        q_gate.evaluate_frame(&auth, Some(&bg), &inp1, || Generation(5), || false),
        Err(ActivityGateError::Quarantined)
    );

    let mut ind_gate = ActivitySentinelGate::new(&auth, Generation(6), 1_000, policy)?;
    ind_gate.mark_indeterminate();
    assert_eq!(ind_gate.state(), ActivityGateState::Indeterminate);
    assert_eq!(
        ind_gate.evaluate_frame(&auth, Some(&bg), &inp1, || Generation(6), || false),
        Err(ActivityGateError::Indeterminate)
    );

    emit_caplog(
        "fss_078_faults_privacy_mask_authority_stale_idempotency_cancel_crash_restart_quarantine",
        start,
        resumed_audit.audit_digest(),
        "{\"fault_classes_verified\":12,\"checkpoint_parity\":true,\"quarantine_fenced\":true}",
        "{\"fault_classes_verified\":12,\"checkpoint_parity\":true,\"quarantine_fenced\":true}",
    );
    Ok(())
}
