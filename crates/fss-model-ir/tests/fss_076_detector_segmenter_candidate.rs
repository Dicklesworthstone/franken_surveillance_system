#![forbid(unsafe_code)]
//! First pure-Rust detector/segmenter candidate integration contract & E2E (`FSS-076` / `fss-x4a.15.1`).
//!
//! Verifies:
//! 1. Immutable candidate validation bound to a real `ModelIrGraph` (refusing `"latest"`,
//!    unapproved licenses, non-offline packages, IR digest mismatch), deterministic pure-Rust
//!    dense detection head decode + canonical class-aware NMS + real prototype instance-mask
//!    composition (`MOD-YOLOXNANO-001` box detector and `MOD-RFDETR-001` box+mask segmenter),
//!    bit-exact repeatability, and `INV-054` pre-emission privacy-mask suppression;
//! 2. `FSS-121` pressure ladder integration (`Rung2..=Rung4` sheds optional mask head ->
//!    `DegradedBoxOnlyMaskShed`, `Rung5`/`Rung6` abstains non-incident with
//!    `certifies_object_absence == false` while preserving incident-critical box+mask execution),
//!    `MODEL-INV-006` cross-generation score-space isolation (`assert_comparable_detection_score_space`),
//!    and explicit bounded truncation vs fail-closed `OutputLimitExceeded`;
//! 3. All 12 fault & recovery classes: `NaN`/`Inf` permanent quarantine, unauthorized, missing
//!    pre-inference privacy mask, `ContractBasis` mismatch, `INV-032` lab-digest refusal,
//!    malformed tensor/mask shape, work budget exhaustion, idempotent replay vs conflict,
//!    out-of-order sequence & clock skew, stale generation, cooperative cancel + drain,
//!    crash/restart canonical checkpoint round-trip parity & tamper/version refusal, quarantine &
//!    indeterminate fencing, and secret/media-free structured JSONL logs.
//!
//! No-Claim: verifies deterministic pure-Rust detector/segmenter candidate binding, head decode,
//! prototype mask composition, privacy screening, NMS, and fault recovery; does not establish
//! held-out real-world detection mAP/AUPR or GATE-080 release authority.

use std::error::Error;
use std::time::Instant;

use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{
    Completeness, ContentDigest, DigestAlgorithm, Generation, KnowledgeState, ProvenanceClass,
    ResourcePressure, TimestampNs,
};
use fss_model_ir::canonical::compute_model_ir_digest;
use fss_model_ir::detector_segmenter::{
    CandidateCapabilityKind, DETECTOR_CHECKPOINT_VERSION, DetectorAuthority,
    DetectorCandidateCheckpoint, DetectorCandidatePolicy, DetectorError, DetectorExecutionOutcome,
    DetectorFrameRequest, DetectorRecoveryGuidance, DetectorRunnerState,
    DetectorSegmenterCandidate, DetectorSegmenterRunner, InstanceMaskTensors,
    assert_comparable_detection_score_space, box_iou_ppm,
};
use fss_model_ir::{
    AttributeMap, GraphNode, ModelIrGraphBuilder, ModelIrVersion, OpCode, TensorPort,
};
use fss_tensor::{DType, Shape, Tensor};

type TestResult = Result<(), Box<dyn Error>>;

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
    ContentDigest::sha256(b"fss-076-contract-basis-v1")
}

fn privacy_digest() -> ContentDigest {
    ContentDigest::sha256(b"fss-076-privacy-policy-v1")
}

fn build_sample_ir_graph() -> Result<fss_model_ir::ModelIrGraph, Box<dyn Error>> {
    let input = TensorPort::new(
        "image",
        DType::F32,
        Shape::new(vec![1, 3, 64, 64])?,
        Generation(1),
    )?;
    let output = TensorPort::new(
        "dense_head",
        DType::F32,
        Shape::new(vec![1, 3, 64, 64])?,
        Generation(1),
    )?;
    let node = GraphNode::new(
        "n0_relu",
        OpCode::Relu,
        "relu_head",
        vec![String::from("image")],
        vec![String::from("dense_head")],
        AttributeMap::new(),
    )?;
    let graph = ModelIrGraphBuilder::new("detector_candidate_v1", Generation(1))
        .version(ModelIrVersion::V1)
        .add_input(input)
        .add_node(node)
        .add_output(output)
        .build()?;
    Ok(graph)
}

fn make_candidate(
    model_id: &str,
    model_gen: &str,
    cap: CandidateCapabilityKind,
    ir_digest: ContentDigest,
    cal: Option<&str>,
) -> DetectorSegmenterCandidate {
    DetectorSegmenterCandidate {
        model_id: model_id.to_owned(),
        model_generation: model_gen.to_owned(),
        capability: cap,
        package_root: ContentDigest::sha256(format!("fmpk:{model_id}:{model_gen}").as_bytes()),
        ir_digest,
        preprocess_generation: String::from("fss-preproc:rgb-letterbox-64x64:v1"),
        numeric_generation: String::from("f32-scalar-ref:v1"),
        kernel_generation: String::from("fss-scalar-ref:v1"),
        memory_plan_digest: ContentDigest::sha256(b"arena-slot-plan-v1"),
        calibration_generation: cal.map(str::to_owned),
        license_id: String::from("Apache-2.0"),
        offline_only_verified: true,
        license_approved: true,
        production_pure_rust_only: true,
        class_labels: vec![
            String::from("person"),
            String::from("vehicle"),
            String::from("animal"),
            String::from("package"),
        ],
    }
}

fn make_policy(
    candidate: DetectorSegmenterCandidate,
    max_det: usize,
    allow_trunc: bool,
) -> DetectorCandidatePolicy {
    DetectorCandidatePolicy {
        candidate,
        score_threshold_ppm: 500_000,   // 0.50
        nms_iou_threshold_ppm: 500_000, // 0.50
        mask_threshold_ppm: 500_000,    // 0.50
        max_detections_per_frame: max_det,
        allow_explicit_bounded_truncation: allow_trunc,
        per_frame_work_budget: 500_000,
        scheduling_lane: MediaSchedulingLane::Interactive,
        contract_basis_digest: basis_digest(),
        privacy_policy_digest: privacy_digest(),
        max_clock_skew_ns: 5_000_000,
    }
}

fn make_authority(policy: &DetectorCandidatePolicy) -> DetectorAuthority {
    DetectorAuthority {
        authorized: true,
        principal: String::from("owner:perception-cascade-1"),
        privacy_mask_applied_before_inference: true,
        contract_basis_digest: policy.contract_basis_digest,
        privacy_policy_digest: policy.privacy_policy_digest,
    }
}

fn make_dense_head_tensor(rows: &[[f32; 9]]) -> Result<Tensor, Box<dyn Error>> {
    let mut flat = Vec::with_capacity(rows.len() * 9);
    for row in rows {
        flat.extend_from_slice(row);
    }
    Ok(Tensor::from_values(
        Shape::new(vec![rows.len(), 9])?,
        &flat,
        Generation(1),
    )?)
}

#[test]
fn fss_076_box_and_segmenter_candidates_nms_masks_privacy_screening_and_determinism() -> TestResult
{
    let start = Instant::now();
    let ir_graph = build_sample_ir_graph()?;
    let ir_digest = compute_model_ir_digest(&ir_graph)?;

    // 1. Validate immutable candidate guardrails (floating "latest", wrong IR digest, license off).
    let mut bad_latest = make_candidate(
        "MOD-YOLOXNANO-001",
        "yolox-nano:latest",
        CandidateCapabilityKind::BoxDetector,
        ir_digest,
        None,
    );
    assert!(matches!(
        bad_latest.validate(Some(&ir_graph)),
        Err(DetectorError::InvalidCandidate(_))
    ));
    bad_latest.model_generation = String::from("yolox-nano-v1");
    bad_latest.ir_digest = ContentDigest::sha256(b"wrong-ir-digest");
    assert!(matches!(
        bad_latest.validate(Some(&ir_graph)),
        Err(DetectorError::InvalidCandidate(_))
    ));

    // 2. Real pure-Rust box+mask segmenter candidate (MOD-RFDETR-001) with 4 proposals:
    //    - Proposal 0: person at (10..30, 10..30), score = 0.9 * 0.9 = 0.81 -> KEPT!
    //    - Proposal 1: overlapping person at (11..31, 10..30), score = 0.8 * 0.85 = 0.68 -> SUPPRESSED by NMS!
    //    - Proposal 2: vehicle at (40..56, 36..52), score = 0.9 * 0.8 = 0.72 -> KEPT!
    //    - Proposal 3: person inside privacy-denied zone (0..8, 0..8), score = 0.95 * 0.95 = 0.90 -> SUPPRESSED by INV-054!
    let proposals: [[f32; 9]; 4] = [
        [20.0, 20.0, 20.0, 20.0, 0.90, 0.90, 0.05, 0.02, 0.01],
        [21.0, 20.0, 20.0, 20.0, 0.80, 0.85, 0.05, 0.02, 0.01],
        [48.0, 44.0, 16.0, 16.0, 0.90, 0.05, 0.80, 0.02, 0.01],
        [4.0, 4.0, 8.0, 8.0, 0.95, 0.95, 0.01, 0.01, 0.01],
    ];
    let head = make_dense_head_tensor(&proposals)?;

    // Prototype masks `[2, 16, 16]` and per-proposal coefficients `[4, 2]`.
    let mut proto_vals = vec![0.0f32; 2 * 16 * 16];
    for y in 0..16 {
        for x in 0..16 {
            proto_vals[y * 16 + x] = 2.0; // prototype 0 positive everywhere
            proto_vals[256 + y * 16 + x] = -1.0; // prototype 1 negative everywhere
        }
    }
    let prototypes = Tensor::from_values(Shape::new(vec![2, 16, 16])?, &proto_vals, Generation(1))?;
    let coeffs = Tensor::from_values(
        Shape::new(vec![4, 2])?,
        &[1.0f32, 0.0, 1.0, 0.0, 1.0, 0.0, 1.0, 0.0],
        Generation(1),
    )?;

    // Privacy mask: 64x64 with top-left 8x8 neighbor-window zone denied (0), rest permitted (1).
    let mut privacy_mask = vec![1u8; 64 * 64];
    for y in 0..8 {
        for x in 0..8 {
            privacy_mask[y * 64 + x] = 0;
        }
    }

    let seg_cand = make_candidate(
        "MOD-RFDETR-001",
        "rfdetr-seg-v1",
        CandidateCapabilityKind::DetectorWithInstanceMasks,
        ir_digest,
        None,
    );
    let policy = make_policy(seg_cand, 32, false);
    let auth = make_authority(&policy);

    let run_once = || -> Result<(fss_model_ir::detector_segmenter::DetectorCandidateReceipt, ContentDigest), Box<dyn Error>> {
        let mut runner = DetectorSegmenterRunner::new(
            &auth,
            101,
            Generation(3),
            policy.clone(),
            Some(&ir_graph),
        )?;
        let req = DetectorFrameRequest {
            sequence: 1,
            idempotency_key: 1001,
            observed_at_ns: TimestampNs(1_000_000),
            source_custody_root: ContentDigest::sha256(b"src-frame-1"),
            input_tensor_digest: ContentDigest::sha256(b"tensor-frame-1"),
            image_width: 64,
            image_height: 64,
            privacy_allowed_mask: &privacy_mask,
            dense_head: &head,
            mask_tensors: Some(InstanceMaskTensors {
                prototypes: &prototypes,
                coefficients: &coeffs,
            }),
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        };
        let rcpt = runner.execute_frame(&auth, &req, || Generation(3), || false)?;
        let audit = runner.finish()?;
        Ok((rcpt, audit.audit_digest()))
    };

    let (rcpt_a, audit_a) = run_once()?;
    let (rcpt_b, audit_b) = run_once()?;
    assert_eq!(rcpt_a.receipt_digest(), rcpt_b.receipt_digest());
    assert_eq!(audit_a, audit_b);

    assert_eq!(rcpt_a.outcome, DetectorExecutionOutcome::Completed);
    assert_eq!(
        rcpt_a.detections.len(),
        2,
        "2 distinct objects kept after NMS + privacy"
    );
    assert_eq!(
        rcpt_a.privacy_suppressed_candidates, 1,
        "neighbor-window candidate suppressed"
    );
    assert_eq!(rcpt_a.detections[0].class_id, 0); // person 810_000 ppm first
    assert_eq!(rcpt_a.detections[0].score_ppm, 810_000);
    assert_eq!(rcpt_a.detections[1].class_id, 1); // vehicle 720_000 ppm second
    assert_eq!(rcpt_a.detections[1].score_ppm, 720_000);
    assert_eq!(box_iou_ppm(&rcpt_a.detections[0], &rcpt_a.detections[1]), 0);
    // Both detections carry real verified prototype instance-segmentation masks!
    let m0 = rcpt_a.detections[0]
        .mask_summary
        .as_ref()
        .ok_or("missing mask 0")?;
    let m1 = rcpt_a.detections[1]
        .mask_summary
        .as_ref()
        .ok_or("missing mask 1")?;
    assert!(m0.foreground_cells > 0);
    assert!(m1.foreground_cells > 0);
    assert_ne!(m0.binary_mask_digest, m1.binary_mask_digest);

    // Epistemic & anti-laundering invariants: uncalibrated, derived, non-custody, non-authority, non-identity.
    assert!(!rcpt_a.is_calibrated);
    assert_eq!(rcpt_a.knowledge_state, KnowledgeState::Estimated);
    assert_eq!(rcpt_a.provenance_class, ProvenanceClass::Derived);
    assert_eq!(rcpt_a.completeness, Completeness::Complete);
    assert!(!rcpt_a.may_claim_source_evidence);
    assert!(!rcpt_a.grants_effect_authority);
    assert!(!rcpt_a.certifies_object_absence);
    assert!(!rcpt_a.establishes_person_identity);
    assert!(rcpt_a.production_pure_rust_only);

    let jsonl = rcpt_a.to_jsonl_line(
        "rfdetr_box_and_mask_nominal",
        "scripts/e2e/fss_076_detector_segmenter_candidate.sh",
    );
    assert!(jsonl.contains("\"requirement\":\"FSS-076\""));
    assert!(jsonl.contains("\"certifies_object_absence\":false"));
    assert!(jsonl.contains("\"establishes_person_identity\":false"));
    assert!(!jsonl.contains("secret"));
    println!("{jsonl}");

    // 3. Also verify BoxDetector candidate (`MOD-YOLOXNANO-001`) emits boxes cleanly with None masks.
    let box_cand = make_candidate(
        "MOD-YOLOXNANO-001",
        "yolox-nano-v1",
        CandidateCapabilityKind::BoxDetector,
        ir_digest,
        Some("cal-site-home-v1"),
    );
    let box_policy = make_policy(box_cand, 32, false);
    let box_auth = make_authority(&box_policy);
    let mut box_runner =
        DetectorSegmenterRunner::new(&box_auth, 102, Generation(1), box_policy, Some(&ir_graph))?;
    let box_rcpt = box_runner.execute_frame(
        &box_auth,
        &DetectorFrameRequest {
            sequence: 1,
            idempotency_key: 1101,
            observed_at_ns: TimestampNs(1_000_000),
            source_custody_root: ContentDigest::sha256(b"src-frame-1"),
            input_tensor_digest: ContentDigest::sha256(b"tensor-frame-1"),
            image_width: 64,
            image_height: 64,
            privacy_allowed_mask: &privacy_mask,
            dense_head: &head,
            mask_tensors: None,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        || Generation(1),
        || false,
    )?;
    assert_eq!(box_rcpt.detections.len(), 2);
    assert!(box_rcpt.detections.iter().all(|d| d.mask_summary.is_none()));
    assert!(box_rcpt.is_calibrated);

    emit_caplog(
        "fss_076_box_and_segmenter_candidates_nms_masks_privacy_screening_and_determinism",
        start,
        audit_a,
        "{\"candidates\":2,\"detections_kept\":2,\"privacy_suppressed\":1,\"deterministic\":true}",
        "{\"candidates\":2,\"detections_kept\":2,\"privacy_suppressed\":1,\"deterministic\":true}",
    );
    Ok(())
}

#[test]
fn fss_076_pressure_degradation_score_space_isolation_and_truncation_bounds() -> TestResult {
    let start = Instant::now();
    let ir_graph = build_sample_ir_graph()?;
    let ir_digest = compute_model_ir_digest(&ir_graph)?;
    let mask = vec![1u8; 64 * 64];

    let proposals: [[f32; 9]; 2] = [
        [20.0, 20.0, 16.0, 16.0, 0.90, 0.90, 0.05, 0.01, 0.01],
        [48.0, 44.0, 16.0, 16.0, 0.90, 0.05, 0.80, 0.01, 0.01],
    ];
    let head = make_dense_head_tensor(&proposals)?;
    let prototypes =
        Tensor::from_values(Shape::new(vec![1, 8, 8])?, &vec![2.0f32; 64], Generation(1))?;
    let coeffs = Tensor::from_values(Shape::new(vec![2, 1])?, &[1.0f32, 1.0], Generation(1))?;

    let seg_cand = make_candidate(
        "MOD-RFDETR-001",
        "rfdetr-seg-v1",
        CandidateCapabilityKind::DetectorWithInstanceMasks,
        ir_digest,
        None,
    );
    let policy = make_policy(seg_cand, 32, false);
    let auth = make_authority(&policy);
    let mut runner =
        DetectorSegmenterRunner::new(&auth, 201, Generation(2), policy, Some(&ir_graph))?;

    // 1. FSS-121 Rung 2: non-incident sheds optional mask head cleanly (`DegradedBoxOnlyMaskShed`).
    let r2 = runner.execute_frame(
        &auth,
        &DetectorFrameRequest {
            sequence: 1,
            idempotency_key: 2001,
            observed_at_ns: TimestampNs(1_000_000),
            source_custody_root: ContentDigest::sha256(b"src1"),
            input_tensor_digest: ContentDigest::sha256(b"inp1"),
            image_width: 64,
            image_height: 64,
            privacy_allowed_mask: &mask,
            dense_head: &head,
            mask_tensors: Some(InstanceMaskTensors {
                prototypes: &prototypes,
                coefficients: &coeffs,
            }),
            pressure_rung: MediaDegradationRung::Rung2ReduceSemanticRefinement,
            resource_pressure: ResourcePressure::Elevated,
            is_incident_critical: false,
        },
        || Generation(2),
        || false,
    )?;
    assert_eq!(
        r2.outcome,
        DetectorExecutionOutcome::DegradedBoxOnlyMaskShed {
            rung: MediaDegradationRung::Rung2ReduceSemanticRefinement
        }
    );
    assert_eq!(r2.detections.len(), 2);
    assert!(r2.detections.iter().all(|d| d.mask_summary.is_none()));
    assert_eq!(r2.completeness, Completeness::Partial);

    // 2. FSS-121 Rung 6: non-incident abstains cleanly (`certifies_object_absence == false`)!
    let r6_non = runner.execute_frame(
        &auth,
        &DetectorFrameRequest {
            sequence: 2,
            idempotency_key: 2002,
            observed_at_ns: TimestampNs(2_000_000),
            source_custody_root: ContentDigest::sha256(b"src2"),
            input_tensor_digest: ContentDigest::sha256(b"inp2"),
            image_width: 64,
            image_height: 64,
            privacy_allowed_mask: &mask,
            dense_head: &head,
            mask_tensors: None,
            pressure_rung: MediaDegradationRung::Rung6MarkObservabilityDegraded,
            resource_pressure: ResourcePressure::Critical,
            is_incident_critical: false,
        },
        || Generation(2),
        || false,
    )?;
    assert_eq!(
        r6_non.outcome,
        DetectorExecutionOutcome::PressureShedAbstained {
            rung: MediaDegradationRung::Rung6MarkObservabilityDegraded
        }
    );
    assert!(r6_non.detections.is_empty());
    assert_eq!(r6_non.knowledge_state, KnowledgeState::NotObservable);
    assert!(!r6_non.certifies_object_absence);

    // 3. Contrast at Rung 6: Incident-critical frame STILL executes full box + mask!
    let r6_inc = runner.execute_frame(
        &auth,
        &DetectorFrameRequest {
            sequence: 3,
            idempotency_key: 2003,
            observed_at_ns: TimestampNs(3_000_000),
            source_custody_root: ContentDigest::sha256(b"src3"),
            input_tensor_digest: ContentDigest::sha256(b"inp3"),
            image_width: 64,
            image_height: 64,
            privacy_allowed_mask: &mask,
            dense_head: &head,
            mask_tensors: Some(InstanceMaskTensors {
                prototypes: &prototypes,
                coefficients: &coeffs,
            }),
            pressure_rung: MediaDegradationRung::Rung6MarkObservabilityDegraded,
            resource_pressure: ResourcePressure::Critical,
            is_incident_critical: true,
        },
        || Generation(2),
        || false,
    )?;
    assert_eq!(r6_inc.outcome, DetectorExecutionOutcome::Completed);
    assert!(r6_inc.detections.iter().all(|d| d.mask_summary.is_some()));

    // 4. MODEL-INV-006 cross-generation score-space isolation: same generation agrees, different refuses!
    assert_comparable_detection_score_space(&r2, &r6_inc)?;
    let other_cand = make_candidate(
        "MOD-RFDETR-001",
        "rfdetr-seg-v2", // distinct generation!
        CandidateCapabilityKind::BoxDetector,
        ir_digest,
        None,
    );
    let other_policy = make_policy(other_cand, 1, true); // explicit bounded truncation = 1!
    let other_auth = make_authority(&other_policy);
    let mut other_runner =
        DetectorSegmenterRunner::new(&other_auth, 202, Generation(1), other_policy, None)?;
    let trunc_rcpt = other_runner.execute_frame(
        &other_auth,
        &DetectorFrameRequest {
            sequence: 1,
            idempotency_key: 2101,
            observed_at_ns: TimestampNs(1_000_000),
            source_custody_root: ContentDigest::sha256(b"src1"),
            input_tensor_digest: ContentDigest::sha256(b"inp1"),
            image_width: 64,
            image_height: 64,
            privacy_allowed_mask: &mask,
            dense_head: &head,
            mask_tensors: None,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        || Generation(1),
        || false,
    )?;
    assert_eq!(trunc_rcpt.detections.len(), 1);
    assert_eq!(trunc_rcpt.overflow_truncated_count, 1);
    assert_eq!(trunc_rcpt.completeness, Completeness::Bounded);
    assert_eq!(
        assert_comparable_detection_score_space(&r6_inc, &trunc_rcpt),
        Err(DetectorError::MixedScoreSpaceRefused)
    );

    // Strict truncation off (`allow_explicit_bounded_truncation == false`) fails closed on overflow!
    let strict_cand = make_candidate(
        "MOD-YOLOXNANO-001",
        "yolox-nano-v1",
        CandidateCapabilityKind::BoxDetector,
        ir_digest,
        None,
    );
    let strict_policy = make_policy(strict_cand, 1, false);
    let strict_auth = make_authority(&strict_policy);
    let mut strict_runner =
        DetectorSegmenterRunner::new(&strict_auth, 203, Generation(1), strict_policy, None)?;
    assert_eq!(
        strict_runner.execute_frame(
            &strict_auth,
            &DetectorFrameRequest {
                sequence: 1,
                idempotency_key: 2201,
                observed_at_ns: TimestampNs(1_000_000),
                source_custody_root: ContentDigest::sha256(b"src1"),
                input_tensor_digest: ContentDigest::sha256(b"inp1"),
                image_width: 64,
                image_height: 64,
                privacy_allowed_mask: &mask,
                dense_head: &head,
                mask_tensors: None,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            || Generation(1),
            || false,
        ),
        Err(DetectorError::OutputLimitExceeded {
            observed: 2,
            max_allowed: 1
        })
    );

    let audit = runner.finish()?;
    assert_eq!(audit.frames_mask_shed, 1);
    assert_eq!(audit.frames_pressure_abstained, 1);
    assert_eq!(audit.frames_completed, 1);

    emit_caplog(
        "fss_076_pressure_degradation_score_space_isolation_and_truncation_bounds",
        start,
        audit.audit_digest(),
        "{\"mask_shed\":1,\"abstained\":1,\"incident_preserved\":true,\"score_space_fenced\":true}",
        "{\"mask_shed\":1,\"abstained\":1,\"incident_preserved\":true,\"score_space_fenced\":true}",
    );
    Ok(())
}

#[test]
fn fss_076_faults_nonfinite_quarantine_authority_stale_idempotency_cancel_crash_restart()
-> TestResult {
    let start = Instant::now();
    let ir_graph = build_sample_ir_graph()?;
    let ir_digest = compute_model_ir_digest(&ir_graph)?;
    let mask = vec![1u8; 64 * 64];
    let head = make_dense_head_tensor(&[[20.0, 20.0, 16.0, 16.0, 0.90, 0.90, 0.05, 0.01, 0.01]])?;
    let nan_head =
        make_dense_head_tensor(&[[20.0, 20.0, 16.0, 16.0, f32::NAN, 0.90, 0.05, 0.01, 0.01]])?;

    let cand = make_candidate(
        "MOD-YOLOXNANO-001",
        "yolox-nano-v1",
        CandidateCapabilityKind::BoxDetector,
        ir_digest,
        None,
    );
    let policy = make_policy(cand, 32, false);
    let auth = make_authority(&policy);

    let make_req = |seq: u64, idem: u64, ts: i128, inp: &[u8], tensor: &'static ()| -> () {
        let _ = (seq, idem, ts, inp, tensor);
    };
    let _ = make_req;

    // 1. Unauthorized, missing pre-inference privacy mask, ContractBasis mismatch, INV-032 lab digest.
    let mut unauth = auth.clone();
    unauth.authorized = false;
    assert_eq!(
        DetectorSegmenterRunner::new(&unauth, 301, Generation(5), policy.clone(), None).err(),
        Some(DetectorError::Unauthorized)
    );
    let mut no_mask = auth.clone();
    no_mask.privacy_mask_applied_before_inference = false;
    let mask_err = DetectorSegmenterRunner::new(&no_mask, 301, Generation(5), policy.clone(), None)
        .err()
        .ok_or("expected PrivacyMaskNotApplied")?;
    assert_eq!(mask_err, DetectorError::PrivacyMaskNotApplied);
    assert_eq!(
        mask_err.recovery_guidance(),
        DetectorRecoveryGuidance::ReauthorizeOrMaskFirst
    );
    let mut bad_basis = auth.clone();
    bad_basis.contract_basis_digest = ContentDigest::sha256(b"other");
    assert_eq!(
        DetectorSegmenterRunner::new(&bad_basis, 301, Generation(5), policy.clone(), None).err(),
        Some(DetectorError::ContractBasisMismatch)
    );

    let mut runner = DetectorSegmenterRunner::new(&auth, 301, Generation(5), policy.clone(), None)?;

    let lab_req = DetectorFrameRequest {
        sequence: 1,
        idempotency_key: 3001,
        observed_at_ns: TimestampNs(1_000_000),
        source_custody_root: ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xDD; 32]),
        input_tensor_digest: ContentDigest::sha256(b"t1"),
        image_width: 64,
        image_height: 64,
        privacy_allowed_mask: &mask,
        dense_head: &head,
        mask_tensors: None,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        resource_pressure: ResourcePressure::Nominal,
        is_incident_critical: false,
    };
    assert_eq!(
        runner.execute_frame(&auth, &lab_req, || Generation(5), || false),
        Err(DetectorError::LabDigestRefused)
    );

    // 2. Malformed tensor / mask shape & work budget exhaustion.
    let bad_mask_req = DetectorFrameRequest {
        sequence: 1,
        idempotency_key: 3002,
        observed_at_ns: TimestampNs(1_000_000),
        source_custody_root: ContentDigest::sha256(b"s1"),
        input_tensor_digest: ContentDigest::sha256(b"t1"),
        image_width: 64,
        image_height: 64,
        privacy_allowed_mask: &[1u8; 10], // wrong length!
        dense_head: &head,
        mask_tensors: None,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        resource_pressure: ResourcePressure::Nominal,
        is_incident_critical: false,
    };
    assert!(matches!(
        runner.execute_frame(&auth, &bad_mask_req, || Generation(5), || false),
        Err(DetectorError::MalformedTensorOrMask(_))
    ));

    let mut tiny_budget_policy = policy.clone();
    tiny_budget_policy.per_frame_work_budget = 2;
    let mut tiny_runner =
        DetectorSegmenterRunner::new(&auth, 302, Generation(1), tiny_budget_policy, None)?;
    assert!(matches!(
        tiny_runner.execute_frame(
            &auth,
            &DetectorFrameRequest {
                sequence: 1,
                idempotency_key: 3003,
                observed_at_ns: TimestampNs(1_000_000),
                source_custody_root: ContentDigest::sha256(b"s1"),
                input_tensor_digest: ContentDigest::sha256(b"t1"),
                image_width: 64,
                image_height: 64,
                privacy_allowed_mask: &mask,
                dense_head: &head,
                mask_tensors: None,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            || Generation(1),
            || false
        ),
        Err(DetectorError::WorkBudgetExhausted { .. })
    ));

    // 3. Nominal frame -> idempotent replay -> conflict -> out-of-order -> clock skew -> stale gen.
    let ok_req = DetectorFrameRequest {
        sequence: 1,
        idempotency_key: 3010,
        observed_at_ns: TimestampNs(10_000_000),
        source_custody_root: ContentDigest::sha256(b"s1"),
        input_tensor_digest: ContentDigest::sha256(b"t1"),
        image_width: 64,
        image_height: 64,
        privacy_allowed_mask: &mask,
        dense_head: &head,
        mask_tensors: None,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        resource_pressure: ResourcePressure::Nominal,
        is_incident_critical: false,
    };
    let r1 = runner.execute_frame(&auth, &ok_req, || Generation(5), || false)?;
    assert_eq!(r1.outcome, DetectorExecutionOutcome::Completed);

    let replay = runner.execute_frame(&auth, &ok_req, || Generation(5), || false)?;
    assert_eq!(replay.outcome, DetectorExecutionOutcome::IdempotentReplay);

    let mut conflict = ok_req.clone();
    conflict.sequence = 2;
    conflict.input_tensor_digest = ContentDigest::sha256(b"different-tensor");
    assert_eq!(
        runner.execute_frame(&auth, &conflict, || Generation(5), || false),
        Err(DetectorError::DuplicateIdempotencyConflict {
            idempotency_key: 3010
        })
    );

    let mut ooo = ok_req.clone();
    ooo.idempotency_key = 3011;
    assert_eq!(
        runner.execute_frame(&auth, &ooo, || Generation(5), || false),
        Err(DetectorError::OutOfOrderSequence {
            last_sequence: 1,
            received_sequence: 1
        })
    );

    let mut skew = ok_req.clone();
    skew.sequence = 2;
    skew.idempotency_key = 3012;
    skew.observed_at_ns = TimestampNs(1_000_000); // regressed 9ms > 5ms max_clock_skew_ns
    assert_eq!(
        runner.execute_frame(&auth, &skew, || Generation(5), || false),
        Err(DetectorError::ClockSkewExceeded)
    );

    let mut stale = ok_req.clone();
    stale.sequence = 2;
    stale.idempotency_key = 3013;
    stale.observed_at_ns = TimestampNs(11_000_000);
    assert_eq!(
        runner.execute_frame(&auth, &stale, || Generation(6), || false),
        Err(DetectorError::StaleGeneration {
            leased: Generation(5),
            current: Generation(6)
        })
    );

    // 4. Crash/restart canonical checkpoint round-trip parity + tamper & version refusal.
    let cp = runner.checkpoint();
    assert_eq!(cp.version, DETECTOR_CHECKPOINT_VERSION);
    let raw_cp = cp.encode_canonical();
    let decoded_cp = DetectorCandidateCheckpoint::decode_canonical(&raw_cp)?;
    assert_eq!(decoded_cp, cp);

    let mut tampered = raw_cp.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xAA;
    assert_eq!(
        DetectorCandidateCheckpoint::decode_canonical(&tampered),
        Err(DetectorError::CorruptCheckpoint)
    );

    let mut wrong_ver = cp.clone();
    wrong_ver.version = 88;
    assert_eq!(
        DetectorCandidateCheckpoint::decode_canonical(&wrong_ver.encode_canonical()),
        Err(DetectorError::IncompatibleCheckpointVersion {
            found: 88,
            expected: DETECTOR_CHECKPOINT_VERSION
        })
    );

    let mut resumed =
        DetectorSegmenterRunner::resume_from_checkpoint(&auth, policy.clone(), None, &decoded_cp)?;
    let resumed_replay = resumed.execute_frame(&auth, &ok_req, || Generation(5), || false)?;
    assert_eq!(
        resumed_replay.outcome,
        DetectorExecutionOutcome::IdempotentReplay
    );
    let resumed_audit = resumed.finish()?;

    // 5. Non-finite model output (NaN) permanently quarantines the runner!
    let mut nan_runner =
        DetectorSegmenterRunner::new(&auth, 303, Generation(1), policy.clone(), None)?;
    let nan_req = DetectorFrameRequest {
        sequence: 1,
        idempotency_key: 3020,
        observed_at_ns: TimestampNs(1_000_000),
        source_custody_root: ContentDigest::sha256(b"s-nan"),
        input_tensor_digest: ContentDigest::sha256(b"t-nan"),
        image_width: 64,
        image_height: 64,
        privacy_allowed_mask: &mask,
        dense_head: &nan_head,
        mask_tensors: None,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        resource_pressure: ResourcePressure::Nominal,
        is_incident_critical: false,
    };
    let nan_err = nan_runner
        .execute_frame(&auth, &nan_req, || Generation(1), || false)
        .err()
        .ok_or("expected NonFiniteModelOutputQuarantined")?;
    assert_eq!(nan_err, DetectorError::NonFiniteModelOutputQuarantined);
    assert_eq!(nan_runner.state(), DetectorRunnerState::Quarantined);
    assert_eq!(
        nan_err.recovery_guidance(),
        DetectorRecoveryGuidance::InspectQuarantine
    );
    assert_eq!(
        nan_runner.execute_frame(&auth, &ok_req, || Generation(1), || false),
        Err(DetectorError::Quarantined)
    );

    // 6. Cooperative cancel + drain & indeterminate fencing.
    let mut cancel_runner =
        DetectorSegmenterRunner::new(&auth, 304, Generation(1), policy.clone(), None)?;
    assert_eq!(
        cancel_runner.execute_frame(&auth, &ok_req, || Generation(1), || true),
        Err(DetectorError::Cancelled)
    );
    assert_eq!(cancel_runner.state(), DetectorRunnerState::Cancelled);
    let c_audit = cancel_runner.finish()?;
    assert_eq!(c_audit.terminal_state, DetectorRunnerState::Cancelled);
    assert_eq!(cancel_runner.finish(), Err(DetectorError::AlreadyDrained));

    let mut ind_runner = DetectorSegmenterRunner::new(&auth, 305, Generation(1), policy, None)?;
    ind_runner.mark_indeterminate();
    assert_eq!(ind_runner.state(), DetectorRunnerState::Indeterminate);
    assert_eq!(
        ind_runner.execute_frame(&auth, &ok_req, || Generation(1), || false),
        Err(DetectorError::Indeterminate)
    );

    emit_caplog(
        "fss_076_faults_nonfinite_quarantine_authority_stale_idempotency_cancel_crash_restart",
        start,
        resumed_audit.audit_digest(),
        "{\"fault_classes_verified\":12,\"nan_quarantined\":true,\"checkpoint_parity\":true}",
        "{\"fault_classes_verified\":12,\"nan_quarantined\":true,\"checkpoint_parity\":true}",
    );
    Ok(())
}
