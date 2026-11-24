#![forbid(unsafe_code)]
//! Integration, differential/oracle, fault-injection, pressure, cancellation, and crash/restart
//! contract tests for `FSS-077` (`fss-x4a.15.2` — Integrate first tracker candidate).

use std::time::Instant;

use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{
    Completeness, ContentDigest, Generation, KnowledgeState, ProvenanceClass, ResourcePressure,
    TimestampNs,
};
use fss_model_ir::detector_segmenter::{
    CandidateCapabilityKind, DETECTOR_CANDIDATE_RECEIPT_DOMAIN, DetectorCandidateBox,
    DetectorCandidatePolicy, DetectorCandidateReceipt, DetectorExecutionOutcome,
    DetectorSegmenterCandidate, InstanceMaskSummary, SCORE_PPM_SCALE,
};
use fss_model_ir::tracker_candidate::{
    TRACKER_CHECKPOINT_VERSION, TrackBoundingBox, TrackLifecycleState, TrackerAuthority,
    TrackerCandidateCheckpoint, TrackerCandidateDescriptor, TrackerCandidatePolicy,
    TrackerCandidateRunner, TrackerError, TrackerFrameInput, TrackerRunnerState,
    TrackerStepOutcome, box_iou_ppm, exact_bipartite_oracle_match, greedy_canonical_match,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn emit_caplog(
    step: &str,
    start: Instant,
    digest: ContentDigest,
    expected_json: &str,
    observed_json: &str,
) {
    let text = digest.to_text();
    let hex = text.strip_prefix("sha256:").unwrap_or(&text);
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{hex}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn fixture_contract_basis() -> ContentDigest {
    ContentDigest::sha256(b"fss.fss077.contract_basis.v1")
}

fn fixture_privacy_policy() -> ContentDigest {
    ContentDigest::sha256(b"fss.fss077.privacy_policy.v1")
}

fn fixture_detector_policy() -> DetectorCandidatePolicy {
    DetectorCandidatePolicy {
        candidate: DetectorSegmenterCandidate {
            model_id: "MOD-YOLOXNANO-001".to_owned(),
            model_generation: "yolox-nano-det-v1.0.0".to_owned(),
            capability: CandidateCapabilityKind::BoxDetector,
            package_root: ContentDigest::sha256(b"fmpk:yolox-nano:v1"),
            ir_digest: ContentDigest::sha256(b"ir:yolox-nano:v1"),
            preprocess_generation: "prep:rgb-letterbox-640-v1".to_owned(),
            numeric_generation: "f32-scalar-ref-v1".to_owned(),
            kernel_generation: "fss-scalar-ref:v1".to_owned(),
            memory_plan_digest: ContentDigest::sha256(b"memplan:yolox-nano:v1"),
            calibration_generation: Some("cal:yolox-nano-site-a:v1".to_owned()),
            license_id: "Apache-2.0".to_owned(),
            offline_only_verified: true,
            license_approved: true,
            production_pure_rust_only: true,
            class_labels: vec!["person".to_owned(), "vehicle".to_owned()],
        },
        score_threshold_ppm: 150_000,
        nms_iou_threshold_ppm: 450_000,
        mask_threshold_ppm: 500_000,
        max_detections_per_frame: 64,
        allow_explicit_bounded_truncation: true,
        per_frame_work_budget: 1_000_000,
        scheduling_lane: MediaSchedulingLane::Interactive,
        contract_basis_digest: fixture_contract_basis(),
        privacy_policy_digest: fixture_privacy_policy(),
        max_clock_skew_ns: 5_000_000,
    }
}

fn fixture_tracker_policy(det_policy: &DetectorCandidatePolicy) -> TrackerCandidatePolicy {
    TrackerCandidatePolicy {
        candidate: TrackerCandidateDescriptor {
            tracker_id: "MOD-BYTETRACK-REF-001".to_owned(),
            tracker_generation: "bytetrack-qpixel-ref-v1.0.0".to_owned(),
            bound_detector_policy_digest: det_policy.policy_digest(),
            bound_score_space_digest: det_policy.candidate.score_space_digest(),
            preprocess_generation: "prep:rgb-letterbox-640-v1".to_owned(),
            numeric_generation: "i64-qpixel-u128-iou-v1".to_owned(),
            kernel_generation: "fss-tracker-ref:v1".to_owned(),
            calibration_generation: Some("cal:tracker-site-a:v1".to_owned()),
            license_id: "MIT".to_owned(),
            offline_only_verified: true,
            license_approved: true,
            production_pure_rust_only: true,
        },
        high_score_threshold_ppm: 500_000,
        low_score_threshold_ppm: 150_000,
        first_stage_min_iou_ppm: 250_000,
        second_stage_min_iou_ppm: 150_000,
        new_track_min_score_ppm: 500_000,
        confirm_hits: 2,
        max_missed_frames: 2,
        require_same_class_match: true,
        max_active_tracks: 16,
        per_frame_work_budget: 50_000,
        scheduling_lane: MediaSchedulingLane::Interactive,
        contract_basis_digest: fixture_contract_basis(),
        privacy_policy_digest: fixture_privacy_policy(),
        max_clock_skew_ns: 5_000_000,
    }
}

fn fixture_authority() -> TrackerAuthority {
    TrackerAuthority {
        authorized: true,
        principal: "principal:tracker-agent-v1".to_owned(),
        privacy_projection_verified: true,
        contract_basis_digest: fixture_contract_basis(),
        privacy_policy_digest: fixture_privacy_policy(),
    }
}

fn make_det_box(
    class_id: u32,
    x1: u32,
    y1: u32,
    x2: u32,
    y2: u32,
    score_ppm: u32,
    proposal_index: u32,
    with_mask: bool,
) -> DetectorCandidateBox {
    DetectorCandidateBox {
        class_id,
        x1,
        y1,
        x2,
        y2,
        score_ppm,
        proposal_index,
        mask_summary: if with_mask {
            Some(InstanceMaskSummary {
                mask_width: 32,
                mask_height: 32,
                foreground_cells: 120,
                binary_mask_digest: ContentDigest::sha256(
                    format!("mask:{class_id}:{x1}:{y1}:{proposal_index}").as_bytes(),
                ),
            })
        } else {
            None
        },
    }
}

fn make_det_receipt(
    det_policy: &DetectorCandidatePolicy,
    seq: u64,
    ts_ns: i128,
    outcome: DetectorExecutionOutcome,
    detections: Vec<DetectorCandidateBox>,
    ks: KnowledgeState,
) -> DetectorCandidateReceipt {
    let _ = DETECTOR_CANDIDATE_RECEIPT_DOMAIN;
    DetectorCandidateReceipt {
        sequence: seq,
        idempotency_key: 10_000 + seq,
        stream_id: 77,
        leased_generation: Generation(1),
        principal: "principal:detector-v1".to_owned(),
        contract_basis_digest: det_policy.contract_basis_digest,
        policy_digest: det_policy.policy_digest(),
        privacy_policy_digest: det_policy.privacy_policy_digest,
        score_space_digest: det_policy.candidate.score_space_digest(),
        source_custody_root: ContentDigest::sha256(format!("source:frame:{seq}").as_bytes()),
        input_tensor_digest: ContentDigest::sha256(format!("tensor:frame:{seq}").as_bytes()),
        privacy_mask_digest: ContentDigest::sha256(b"privacy-mask:640x480"),
        observed_at_ns: TimestampNs(ts_ns),
        outcome,
        detections,
        privacy_suppressed_candidates: 0,
        overflow_truncated_count: 0,
        work_units_charged: 100,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        resource_pressure: ResourcePressure::Nominal,
        is_calibrated: det_policy.candidate.calibration_generation.is_some(),
        knowledge_state: ks,
        provenance_class: ProvenanceClass::Derived,
        completeness: Completeness::Complete,
        may_claim_source_evidence: false,
        grants_effect_authority: false,
        certifies_object_absence: false,
        establishes_person_identity: false,
        production_pure_rust_only: true,
    }
}

#[test]
fn fss_077_two_stage_tracking_lifecycle_reassociation_and_deterministic_replay() -> TestResult {
    let start = Instant::now();
    let det_pol = fixture_detector_policy();
    let trk_pol = fixture_tracker_policy(&det_pol);
    let auth = fixture_authority();

    let mut r1 = TrackerCandidateRunner::new(77, Generation(1), trk_pol.clone(), &auth)?;
    let mut r2 = TrackerCandidateRunner::new(77, Generation(1), trk_pol, &auth)?;

    // Frame 1: person born Tentative at [100..160, 100..220], vehicle born Tentative at [300..420, 200..280].
    let f1 = make_det_receipt(
        &det_pol,
        1,
        1_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![
            make_det_box(0, 100, 100, 160, 220, 880_000, 0, true),
            make_det_box(1, 300, 200, 420, 280, 910_000, 1, false),
        ],
        KnowledgeState::Known,
    );
    // Frame 2: both move smoothly (+10 px X) -> both promote Tentative -> Confirmed!
    let f2 = make_det_receipt(
        &det_pol,
        2,
        2_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![
            make_det_box(0, 110, 100, 170, 220, 860_000, 0, true),
            make_det_box(1, 310, 200, 430, 280, 900_000, 1, false),
        ],
        KnowledgeState::Known,
    );
    // Frame 3: person drops to low-confidence (280_000 ppm, partial occlusion) -> Stage-2 ByteTrack recovers it!
    // Vehicle disappears completely -> moves to OccludedOrLost (missed_frames = 1).
    let f3 = make_det_receipt(
        &det_pol,
        3,
        3_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![make_det_box(0, 120, 100, 180, 220, 280_000, 0, false)],
        KnowledgeState::Known,
    );
    // Frame 4: Upstream detector abstains (coverage gap / pressure shed) -> MUST preserve vehicle without retiring!
    let f4 = make_det_receipt(
        &det_pol,
        4,
        4_000_000_000,
        DetectorExecutionOutcome::PressureShedAbstained {
            rung: MediaDegradationRung::Rung5RejectNewOptionalWork,
        },
        vec![],
        KnowledgeState::NotObservable,
    );
    // Frame 5 & 6: observable frames with only person present -> vehicle ages (missed=2 -> missed=3 > max=2 -> Retired!).
    let f5 = make_det_receipt(
        &det_pol,
        5,
        5_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![make_det_box(0, 130, 100, 190, 220, 890_000, 0, true)],
        KnowledgeState::Known,
    );
    let f6 = make_det_receipt(
        &det_pol,
        6,
        6_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![make_det_box(0, 140, 100, 200, 220, 905_000, 0, true)],
        KnowledgeState::Known,
    );

    let frames = [f1, f2, f3, f4, f5, f6];
    let mut receipts1 = Vec::new();
    let mut receipts2 = Vec::new();
    for f in &frames {
        let inp = TrackerFrameInput {
            detector_receipt: f,
            image_width: 640,
            image_height: 480,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        };
        let rc1 = r1.step_frame(&inp, &auth)?;
        let rc2 = r2.step_frame(&inp, &auth)?;
        // Bit-identical replay across independent runner instances!
        assert_eq!(rc1, rc2);
        assert_eq!(rc1.receipt_digest(), rc2.receipt_digest());
        // Strict plane-separation & identity non-overclaiming locks on EVERY receipt.
        assert!(!rc1.may_claim_source_evidence);
        assert!(!rc1.grants_effect_authority);
        assert!(!rc1.certifies_object_absence);
        assert!(!rc1.establishes_person_identity);
        assert!(rc1.production_pure_rust_only);
        assert_eq!(rc1.provenance_class, ProvenanceClass::Derived);
        receipts1.push(rc1);
        receipts2.push(rc2);
    }

    // Check exact transitions:
    // F1: 2 Tentative tracks born.
    assert_eq!(receipts1[0].tracks_born, 2);
    assert!(
        receipts1[0]
            .active_tracks
            .iter()
            .all(|t| t.state == TrackLifecycleState::Tentative)
    );
    // F2: 2 Stage-1 matches -> both Confirmed!
    assert_eq!(receipts1[1].stage1_matches, 2);
    assert!(
        receipts1[1]
            .active_tracks
            .iter()
            .all(|t| t.state == TrackLifecycleState::Confirmed)
    );
    // F3: person recovered via Stage-2 low-confidence match; vehicle OccludedOrLost (NotObservable).
    assert_eq!(receipts1[2].stage1_matches, 0);
    assert_eq!(receipts1[2].stage2_matches, 1);
    assert_eq!(
        receipts1[2].active_tracks[0].state,
        TrackLifecycleState::Confirmed
    );
    assert_eq!(
        receipts1[2].active_tracks[1].state,
        TrackLifecycleState::OccludedOrLost
    );
    assert_eq!(
        receipts1[2].active_tracks[1].knowledge_state,
        KnowledgeState::NotObservable
    );
    // F4: Upstream detector gap preserved BOTH tracks without retiring vehicle (missed_frames stays 1!).
    assert_eq!(
        receipts1[3].outcome,
        TrackerStepOutcome::DetectorGapPreservedNotObservable
    );
    assert_eq!(receipts1[3].knowledge_state, KnowledgeState::NotObservable);
    assert!(receipts1[3].retired_tracks.is_empty());
    assert_eq!(receipts1[3].active_tracks[1].missed_frames, 1);
    // F5: vehicle missed_frames increments to 2 (still OccludedOrLost).
    assert!(receipts1[4].retired_tracks.is_empty());
    assert_eq!(receipts1[4].active_tracks[1].missed_frames, 2);
    // F6: vehicle missed_frames hits 3 (> max=2) -> Retired cleanly; person remains track_id=1 Confirmed!
    assert_eq!(receipts1[5].retired_tracks.len(), 1);
    assert_eq!(receipts1[5].retired_tracks[0].track_id, 2);
    assert_eq!(
        receipts1[5].retired_tracks[0].state,
        TrackLifecycleState::Retired
    );
    assert_eq!(receipts1[5].active_tracks.len(), 1);
    assert_eq!(receipts1[5].active_tracks[0].track_id, 1);

    let audit1 = r1.drain(&auth)?;
    let audit2 = r2.drain(&auth)?;
    assert_eq!(audit1, audit2);
    assert_eq!(audit1.audit_digest(), audit2.audit_digest());
    assert_eq!(audit1.terminal_state, TrackerRunnerState::Drained);
    assert_eq!(audit1.frames_completed, 5);
    assert_eq!(audit1.frames_detector_gap_preserved, 1);
    assert_eq!(audit1.total_tracks_created, 2);
    assert_eq!(audit1.total_tracks_retired, 1);

    emit_caplog(
        "fss_077_two_stage_tracking_lifecycle_reassociation_and_deterministic_replay",
        start,
        audit1.audit_digest(),
        "{\"frames\":6,\"stage2_recovery\":1,\"gap_preserved\":1,\"retired\":1,\"deterministic\":true}",
        "{\"frames\":6,\"stage2_recovery\":1,\"gap_preserved\":1,\"retired\":1,\"deterministic\":true}",
    );
    Ok(())
}

#[test]
fn fss_077_rejects_score_space_mixing_latest_alias_faults_and_preserves_incident_under_pressure()
-> TestResult {
    let start = Instant::now();
    let det_pol = fixture_detector_policy();
    let trk_pol = fixture_tracker_policy(&det_pol);
    let auth = fixture_authority();

    // 1. Floating 'latest' tracker generation refused fail-closed.
    let mut bad_latest = trk_pol.clone();
    bad_latest.candidate.tracker_generation = "bytetrack:latest".to_owned();
    assert!(matches!(
        TrackerCandidateRunner::new(77, Generation(1), bad_latest, &auth),
        Err(TrackerError::InvalidCandidate(_))
    ));

    // 2. Unauthorized / missing privacy projection refused.
    let mut bad_auth = auth.clone();
    bad_auth.privacy_projection_verified = false;
    assert_eq!(
        TrackerCandidateRunner::new(77, Generation(1), trk_pol.clone(), &bad_auth).unwrap_err(),
        TrackerError::PrivacyProjectionMissing
    );

    let mut runner = TrackerCandidateRunner::new(77, Generation(1), trk_pol.clone(), &auth)?;

    // 3. Cross-generation score-space mismatch refused (MODEL-INV-006!).
    let mut other_det = det_pol.clone();
    other_det.candidate.model_generation = "yolox-nano-det-v2.0.0".to_owned();
    let mut wrong_space = make_det_receipt(
        &det_pol,
        1,
        1_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![],
        KnowledgeState::Known,
    );
    wrong_space.score_space_digest = other_det.candidate.score_space_digest();
    assert_eq!(
        runner
            .step_frame(
                &TrackerFrameInput {
                    detector_receipt: &wrong_space,
                    image_width: 640,
                    image_height: 480,
                    pressure_rung: MediaDegradationRung::Rung0Nominal,
                    resource_pressure: ResourcePressure::Nominal,
                    is_incident_critical: false,
                },
                &auth,
            )
            .unwrap_err(),
        TrackerError::ScoreSpaceMismatch
    );

    // 4. Stale generation lease refused.
    let mut stale_gen = make_det_receipt(
        &det_pol,
        1,
        1_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![],
        KnowledgeState::Known,
    );
    stale_gen.leased_generation = Generation(99);
    assert_eq!(
        runner
            .step_frame(
                &TrackerFrameInput {
                    detector_receipt: &stale_gen,
                    image_width: 640,
                    image_height: 480,
                    pressure_rung: MediaDegradationRung::Rung0Nominal,
                    resource_pressure: ResourcePressure::Nominal,
                    is_incident_critical: false,
                },
                &auth,
            )
            .unwrap_err(),
        TrackerError::StaleGeneration
    );

    // 5. Valid Frame 1 + exact idempotent replay + conflicting idempotency key refusal!
    let f1 = make_det_receipt(
        &det_pol,
        1,
        2_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![make_det_box(0, 50, 50, 120, 180, 820_000, 0, false)],
        KnowledgeState::Known,
    );
    let r1 = runner.step_frame(
        &TrackerFrameInput {
            detector_receipt: &f1,
            image_width: 640,
            image_height: 480,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(r1.outcome, TrackerStepOutcome::Completed);

    let replay = runner.step_frame(
        &TrackerFrameInput {
            detector_receipt: &f1,
            image_width: 640,
            image_height: 480,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(replay.outcome, TrackerStepOutcome::IdempotentReplay);

    let mut conflict = f1.clone();
    conflict.detections.clear(); // same idempotency_key, different upstream receipt!
    assert!(matches!(
        runner.step_frame(
            &TrackerFrameInput {
                detector_receipt: &conflict,
                image_width: 640,
                image_height: 480,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            &auth,
        ),
        Err(TrackerError::IdempotencyConflict { .. })
    ));

    // 6. Clock regression refused fail-closed.
    let f2_regressed = make_det_receipt(
        &det_pol,
        2,
        1_000_000_000, // regressed 1 s (> 5 ms skew)
        DetectorExecutionOutcome::Completed,
        vec![],
        KnowledgeState::Known,
    );
    assert!(matches!(
        runner.step_frame(
            &TrackerFrameInput {
                detector_receipt: &f2_regressed,
                image_width: 640,
                image_height: 480,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            &auth,
        ),
        Err(TrackerError::ClockRegression { .. })
    ));

    // 7. FSS-121 Rung 3 sheds Stage-2 for non-incident; Rung 5 abstains non-incident but PRESERVES incident-critical!
    let f2 = make_det_receipt(
        &det_pol,
        2,
        3_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![make_det_box(0, 55, 50, 125, 180, 810_000, 0, false)],
        KnowledgeState::Known,
    );
    let r2 = runner.step_frame(
        &TrackerFrameInput {
            detector_receipt: &f2,
            image_width: 640,
            image_height: 480,
            pressure_rung: MediaDegradationRung::Rung3ReduceAnalysisSampling,
            resource_pressure: ResourcePressure::Elevated,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(
        r2.outcome,
        TrackerStepOutcome::DegradedPrimaryStageOnly {
            rung: MediaDegradationRung::Rung3ReduceAnalysisSampling
        }
    );

    let f3 = make_det_receipt(
        &det_pol,
        3,
        4_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![make_det_box(0, 60, 50, 130, 180, 840_000, 0, false)],
        KnowledgeState::Known,
    );
    let r3 = runner.step_frame(
        &TrackerFrameInput {
            detector_receipt: &f3,
            image_width: 640,
            image_height: 480,
            pressure_rung: MediaDegradationRung::Rung5RejectNewOptionalWork,
            resource_pressure: ResourcePressure::Critical,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(
        r3.outcome,
        TrackerStepOutcome::PressureShedNotObservable {
            rung: MediaDegradationRung::Rung5RejectNewOptionalWork
        }
    );
    assert_eq!(r3.knowledge_state, KnowledgeState::NotObservable);

    let f4 = make_det_receipt(
        &det_pol,
        4,
        5_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![make_det_box(0, 65, 50, 135, 180, 850_000, 0, false)],
        KnowledgeState::Known,
    );
    let r4 = runner.step_frame(
        &TrackerFrameInput {
            detector_receipt: &f4,
            image_width: 640,
            image_height: 480,
            pressure_rung: MediaDegradationRung::Rung5RejectNewOptionalWork,
            resource_pressure: ResourcePressure::Critical,
            is_incident_critical: true,
        },
        &auth,
    )?;
    assert_eq!(r4.outcome, TrackerStepOutcome::Completed);

    // 8. Cooperative cancel + quarantine refusal check.
    runner.request_cancel(&auth)?;
    assert_eq!(runner.state(), TrackerRunnerState::Cancelled);
    let f5 = make_det_receipt(
        &det_pol,
        5,
        6_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![],
        KnowledgeState::Known,
    );
    assert_eq!(
        runner
            .step_frame(
                &TrackerFrameInput {
                    detector_receipt: &f5,
                    image_width: 640,
                    image_height: 480,
                    pressure_rung: MediaDegradationRung::Rung0Nominal,
                    resource_pressure: ResourcePressure::Nominal,
                    is_incident_critical: false,
                },
                &auth,
            )
            .unwrap_err(),
        TrackerError::InvalidLifecycleState(TrackerRunnerState::Cancelled)
    );
    let audit = runner.drain(&auth)?;
    assert_eq!(audit.frames_replayed, 1);

    emit_caplog(
        "fss_077_rejects_score_space_mixing_latest_alias_faults_and_preserves_incident_under_pressure",
        start,
        audit.audit_digest(),
        "{\"fault_gates_verified\":8,\"incident_preserved_rung5\":true,\"cancel_quiescent\":true}",
        "{\"fault_gates_verified\":8,\"incident_preserved_rung5\":true,\"cancel_quiescent\":true}",
    );
    Ok(())
}

#[test]
fn fss_077_checkpoint_crash_restart_and_oracle_differential_parity() -> TestResult {
    let start = Instant::now();
    let det_pol = fixture_detector_policy();
    let trk_pol = fixture_tracker_policy(&det_pol);
    let auth = fixture_authority();

    let mut runner = TrackerCandidateRunner::new(77, Generation(1), trk_pol.clone(), &auth)?;
    let f1 = make_det_receipt(
        &det_pol,
        1,
        1_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![make_det_box(0, 100, 100, 160, 200, 900_000, 0, true)],
        KnowledgeState::Known,
    );
    let _ = runner.step_frame(
        &TrackerFrameInput {
            detector_receipt: &f1,
            image_width: 640,
            image_height: 480,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;

    // Export canonical checkpoint, verify tamper rejection & version rejection, then restore cleanly.
    let cp = runner.export_checkpoint();
    assert_eq!(cp.version, TRACKER_CHECKPOINT_VERSION);
    let encoded = cp.encode_canonical();
    let decoded = TrackerCandidateCheckpoint::decode_canonical(&encoded)?;
    assert_eq!(decoded, cp);

    let mut tampered = encoded.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xFF;
    assert_eq!(
        TrackerCandidateCheckpoint::decode_canonical(&tampered).unwrap_err(),
        TrackerError::CorruptCheckpoint
    );

    let mut restored = TrackerCandidateRunner::restore_from_checkpoint(
        77,
        Generation(1),
        trk_pol,
        &auth,
        &decoded,
    )?;
    // Frame 2 after crash/restart must continue exact track_id=1 -> Confirmed!
    let f2 = make_det_receipt(
        &det_pol,
        2,
        2_000_000_000,
        DetectorExecutionOutcome::Completed,
        vec![make_det_box(0, 108, 102, 168, 202, 870_000, 0, true)],
        KnowledgeState::Known,
    );
    let rc2_orig = runner.step_frame(
        &TrackerFrameInput {
            detector_receipt: &f2,
            image_width: 640,
            image_height: 480,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    let rc2_restored = restored.step_frame(
        &TrackerFrameInput {
            detector_receipt: &f2,
            image_width: 640,
            image_height: 480,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(rc2_orig, rc2_restored);
    assert_eq!(rc2_restored.active_tracks[0].track_id, 1);
    assert_eq!(
        rc2_restored.active_tracks[0].state,
        TrackLifecycleState::Confirmed
    );

    // Differential check: verify IoU symmetry + greedy vs exact bipartite oracle across diagonal/near-diagonal cases.
    let a = TrackBoundingBox {
        x1: 10,
        y1: 20,
        x2: 90,
        y2: 140,
    };
    let b = TrackBoundingBox {
        x1: 20,
        y1: 25,
        x2: 100,
        y2: 145,
    };
    assert_eq!(box_iou_ppm(a, b), box_iou_ppm(b, a));
    assert!(box_iou_ppm(a, b) > 600_000 && box_iou_ppm(a, b) < SCORE_PPM_SCALE);

    let tids = vec![1, 2, 3, 4];
    let mat = vec![
        vec![880_000, 10_000, 0, 0],
        vec![20_000, 920_000, 5_000, 0],
        vec![0, 15_000, 760_000, 40_000],
        vec![0, 0, 30_000, 810_000],
    ];
    let greedy = greedy_canonical_match(&tids, &mat, 200_000);
    let (oracle_sum, oracle_pairs) = exact_bipartite_oracle_match(&mat, 200_000);
    let greedy_sum: u64 = greedy.iter().map(|&(_, _, iou)| u64::from(iou)).sum();
    assert_eq!(greedy_sum, oracle_sum);
    assert_eq!(greedy.len(), oracle_pairs.len());

    // Verify quarantine permanently blocks further frames.
    let q_audit = restored.quarantine(&auth)?;
    assert_eq!(q_audit.terminal_state, TrackerRunnerState::Quarantined);
    assert_eq!(
        restored.drain(&auth).unwrap_err(),
        TrackerError::InvalidLifecycleState(TrackerRunnerState::Quarantined)
    );

    emit_caplog(
        "fss_077_checkpoint_crash_restart_and_oracle_differential_parity",
        start,
        rc2_restored.receipt_digest(),
        "{\"checkpoint_parity\":true,\"tamper_rejected\":true,\"oracle_parity\":true,\"quarantine_closed\":true}",
        "{\"checkpoint_parity\":true,\"tamper_rejected\":true,\"oracle_parity\":true,\"quarantine_closed\":true}",
    );
    Ok(())
}
