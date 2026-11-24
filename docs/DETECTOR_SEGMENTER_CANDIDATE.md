# First Detector/Segmenter Candidate Integration (`FSS-076`)

This document specifies the executable contract, multi-axis immutable generation binding, pure-Rust dense-head & instance-mask post-processing, privacy-mask screening, `FSS-121` pressure integration, and verification evidence for **`FSS-076` (`fss-x4a.15.1`, `WP-090`)**.

## Owning implementation

- Crate: `crates/fss-model-ir` (`#![forbid(unsafe_code)]`, Rust 2024, pure Rust, zero foreign production runtimes, zero ambient I/O).
- Module: [`crates/fss-model-ir/src/detector_segmenter.rs`](../crates/fss-model-ir/src/detector_segmenter.rs) — `DetectorSegmenterCandidate`, `DetectorCandidatePolicy`, `DetectorAuthority`, `DetectorSegmenterRunner`, `DetectorCandidateBox`, `InstanceMaskSummary`, `DetectorCandidateReceipt`, `DetectorCandidateCheckpoint`, `DetectorCandidateDrainAudit`, `canonical_class_aware_nms`, `box_iou_ppm`, and `assert_comparable_detection_score_space`.
- Test & E2E suite:
  - [`crates/fss-model-ir/tests/fss_076_detector_segmenter_candidate.rs`](../crates/fss-model-ir/tests/fss_076_detector_segmenter_candidate.rs)
  - [`scripts/e2e/fss_076_detector_segmenter_candidate.sh`](../scripts/e2e/fss_076_detector_segmenter_candidate.sh)

## Contract highlights

- **Immutable multi-axis generation binding (`INV-044`, `INV-045`, `MODEL-INV-006`, `MODEL-INV-007`):** pins `model_id`, non-`"latest"` `model_generation`, `package_root`, validated `ModelIrGraph` canonical digest, `preprocess_generation`, `numeric_generation`, `kernel_generation`, `memory_plan_digest`, optional `calibration_generation`, approved license, `offline_only_verified == true`, and `production_pure_rust_only == true`.
- **Canonical pure-Rust head decode, prototype mask composition, and class-aware NMS:** validates `F32` `[N, 5 + C]` dense heads and `[P, MH, MW]` + `[N, P]` prototype mask tensors; quarantines permanently on any `NaN`/`Inf` output; screens every box and mask cell against the pre-inference `privacy_allowed_mask` (`INV-054`); applies canonical deterministic class-aware NMS with exact integer IoU in parts-per-million (`box_iou_ppm`) and hard `max_detections_per_frame` ceilings.
- **Anti-laundering & plane separation (`INV-002`, `INV-010`, `INV-013`, `INV-016`):** every receipt records `is_calibrated = calibration_generation.is_some()`, `ProvenanceClass::Derived`, `may_claim_source_evidence == false`, `grants_effect_authority == false`, `certifies_object_absence == false`, and `establishes_person_identity == false`.
- **`FSS-121` pressure integration (`INV-040`):** under `Rung2..=Rung4`, non-incident box+mask candidates shed the optional mask head cleanly (`DegradedBoxOnlyMaskShed`); under `Rung5`/`Rung6`, non-incident candidates emit `PressureShedAbstained` (`KnowledgeState::NotObservable`) while incident-critical frames continue running box+mask inference.

## Registered canonical digest domains

Registered in [`registries/DIGEST_DOMAINS.md`](../registries/DIGEST_DOMAINS.md):

1. `SCHEMA-DOMAIN-DETECTOR-CANDIDATE-POLICY-001` — `fss.detector_segmenter_candidate_policy.v1`
2. `SCHEMA-DOMAIN-DETECTOR-CANDIDATE-RECEIPT-001` — `fss.detector_segmenter_candidate_receipt.v1`
3. `SCHEMA-DOMAIN-DETECTOR-CANDIDATE-AUDIT-001` — `fss.detector_segmenter_candidate_audit.v1`
4. `SCHEMA-DOMAIN-DETECTOR-SCORE-SPACE-001` — `fss.detector_score_space.v1`

## Verification

```sh
scripts/e2e/run.sh scripts/e2e/fss_076_detector_segmenter_candidate.sh
```

## Explicit claim boundary (No-Claim)

This contract verifies deterministic pure-Rust detector/segmenter candidate binding, dense-head decoding, prototype instance-mask composition, privacy screening, canonical NMS, pressure degradation, and fault/quarantine recovery. It does not claim held-out real-world mAP/AUPR/recall (covered by `FSS-080` / `TEST-MODEL-QUALITY-001`) or `GATE-080` release authority.
