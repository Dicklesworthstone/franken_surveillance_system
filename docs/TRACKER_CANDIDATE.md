# Pure-Rust Multi-Object Tracker Candidate (`fss-x4a.15.2`)

## Contract Summary

`crates/fss-model-ir/src/tracker_candidate.rs` integrates the first pure-Rust within-camera multi-object tracker candidate directly on top of `DetectorCandidateReceipt` (`crates/fss-model-ir/src/detector_segmenter.rs`) under `#![forbid(unsafe_code)]` with zero foreign-runtime fallback.

## Realized Capabilities

1. **Exact Multi-Axis Generation & Score-Space Pinning (`INV-044`, `INV-045`, `MODEL-INV-006`):**
   - `TrackerCandidateDescriptor` binds immutable non-`"latest"` `tracker_generation`, upstream `DetectorCandidatePolicy` digest, exact `MODEL-INV-006` `score_space_digest`, `preprocess_generation`, `numeric_generation`, `kernel_generation`, optional `calibration_generation`, approved license, and `offline_only_verified == true`.
   - Any upstream receipt whose `policy_digest` or `score_space_digest` drifts fails closed (`DetectorPolicyMismatch`, `ScoreSpaceMismatch`).
2. **Deterministic Two-Stage Motion-Predicted IoU Association (`COST-TRACK-001`):**
   - Implements `predict`, `gate`, `assign`, `update`, `retire`, and `publish_delta` in exact quarter-pixel integer velocity and overflow-safe `u128` IoU parts-per-million (`0..=1_000_000`).
   - Stage 1 matches high-confidence detections (`score_ppm >= high_score_threshold_ppm`) to `Confirmed`/`OccludedOrLost` tracks and then `Tentative` tracks; Stage 2 recovers partially occluded `Confirmed` tracks using low-confidence detections without spawning noise tracks.
   - `exact_bipartite_oracle_match` validates differential optimality on small association graphs.
3. **Coverage-Gap & `FSS-121` Pressure Honesty (`INV-002`, `INV-005`, `INV-016`, `INV-040`):**
   - Upstream `PressureShedAbstained` / `KnowledgeState::NotObservable` frames hold active tracks in `OccludedOrLost` (`KnowledgeState::NotObservable`) without advancing `missed_frames` or prematurely retiring them.
   - Non-incident streams shed Stage 2 at `Rung3..=Rung4` and abstain cleanly at `Rung5..=Rung6`, while `is_incident_critical == true` streams continue full tracking.
4. **Strict Plane Separation, Crash/Restart, and Quarantine (`INV-010`, `INV-013`, `INV-028`, `INV-029`):**
   - Every receipt and drain audit locks `may_claim_source_evidence = false`, `grants_effect_authority = false`, `certifies_object_absence = false`, `establishes_person_identity = false`, and `production_pure_rust_only = true`.
   - `TrackerCandidateCheckpoint` (`TRKC` magic, version-checked, SHA-256 integrity seal) restores exact active track state and non-renumbered `next_track_id` across restarts while rejecting tampered bytes fail-closed.

## Honest Non-Claims

Local within-camera track IDs are derived continuity hypotheses bound to one camera stream and one pinned detector score space; they do **not** establish person identity, cross-camera association (`FSS-099`), physical object absence, or deployment recall (`GATE-080` / `TEST-MODEL-QUALITY-001`).

## Reproduction

```bash
FSS_E2E_CARGO_JOBS=1 scripts/e2e/run.sh scripts/e2e/fss_077_tracker_candidate.sh
```
