# `TEST-MODEL-QUALITY-001` — Held-Out Event Quality, Slices, Calibration & Raw Results (`fss-x4a.28.11`)

- **Registered test family:** `TEST-MODEL-QUALITY-001` (`registries/TESTS.md`)
- **Mandatory before gate:** `GATE-080` (`registries/GATES.md`, threat gauntlet)
- **Owning qualification lane:** `scripts/lanes/threat.sh` (composed by `scripts/qualify.sh --lane threat`)
- **Direct local E2E entrypoint:** `bash scripts/e2e/test_model_quality_001.sh`
- **Direct cargo entrypoint:** `cargo test --locked --offline -p fss-model-ir --test test_model_quality_001_proof_family`
- **Implementation:** `crates/fss-model-ir/src/model_quality_proof.rs`
- **Proof suite:** `crates/fss-model-ir/tests/test_model_quality_001_proof_family.rs`

## Scope & Normative Proof Coverage

`TEST-MODEL-QUALITY-001` composes the pure-Rust `WP-090` perception cascade (`FSS-076`, `FSS-077`,
`OPENSET-NOVELTY-001`, `FSS-079`, `FSS-080`) together with the three `GATE-080` perception SLO
campaigns (`SLO-QUALITY-001`, `SLO-RECALL-001`, `SLO-FALSE-ALERT-001`) into one deterministic,
content-addressed proof manifest (`ModelQualityProofManifest`) verified fail-closed by
`Gate080ModelQualityProofVerifier`:

1. **`mq001_held_out_9_slice_auprc_and_raw_results`** — Runs `SLO-QUALITY-001` + direct 9-slice
   `PerceptionEvalHarness` and retains verbatim `RawSliceMetricSnapshot` entries for every canonical
   slice in `EvalScenarioSlice::ALL` plus priced, redacted `QualityHydrationHandle`s.
2. **`mq001_stratified_recall_and_cheap_stage_miss`** — Runs the 5-stage `WP-090` cascade via
   `SLO-RECALL-001` (60 observable threats across 4 threat slices, exact Clopper-Pearson & Wilson
   95% LCB) and explicitly verifies `RISK-007` cheap-stage miss accounting.
3. **`mq001_benign_exposure_false_alert_and_non_degeneracy`** — Runs `SLO-FALSE-ALERT-001` over
   60.0 benign property-days (wildlife, spider-web IR lens, foliage/wind, adversarial display/print
   replay) with exact Garwood/Poisson 95% UCB and non-degeneracy threat-recall guard.
4. **`mq001_calibration_ece_brier_and_monotonicity`** — Verifies 10-bin ECE, Brier score, pinned
   `calibration_generation` (`KnowledgeState::Known`) vs unpinned/overconfident control
   (`KnowledgeState::Estimated`, elevated ECE & Brier), and `compute_ece_and_brier` boundary checks.
5. **`mq001_split_leakage_and_preregistered_threshold_isolation`** — Verifies fail-closed refusal of
   unfrozen thresholds, `DatasetSplit::Dev` ingestion, Dev `clip_id` overlap, Calibration
   `session_id` overlap, and near-duplicate `scene_signature_digest` overlap.
6. **`mq001_cross_gen_score_space_and_lab_digest_refusal`** — Verifies `MODEL-INV-006` score-space
   and multimodal-space refusals, floating `"latest"` refusal, `INV-032` laboratory digest refusal,
   and `INV-013` same-generation self-check refusal.
7. **`mq001_degraded_camera_not_observable_and_absence_honesty`** — Verifies `NotObservable`
   preservation on occluded/dazzled frames, `certifies_object_absence == false`, explicit counting
   of degraded false certainty, and missing-slice finalization refusal.
8. **`mq001_privacy_noninterference_prompt_injection_and_redaction`** — Verifies `PRIV-004`
   (`establishes_person_identity == false`), `INV-054` spatial privacy mask denial and missing
   projection refusal, prompt-injection quarantine, and secret/raw-media/biometric log scanning.
9. **`mq001_cancellation_drain_checkpoint_and_replay_idempotency`** — Verifies exact duplicate
   idempotency, conflicting duplicate refusal, cooperative `request_cancel` -> refusal ->
   `drain_and_finalize` with zero orphan work, canonical binary checkpoint bit-identical crash/restart
   parity, and corrupt checkpoint refusal.
10. **`mq001_pressure_bounded_resources_and_deterministic_rerun`** — Verifies `FSS-121`
    `Rung2ReduceSemanticRefinement` shedding of non-incident queries while protecting
    incident-critical verification, `Rung6MarkObservabilityDegraded` + `Critical` honest
    degradation to `NotObservable`, hard per-query work-budget refusal, and bit-identical reruns.

## Fail-Closed `GATE-080` Consumption

`Gate080ModelQualityProofVerifier::verify` rejects all 14 invalid classes:
1. Expired or pre-creation timestamp (`Expired`);
2. Missing/partial required case (`MissingRequiredCase`);
3. Duplicate case ID (`DuplicateCaseId`);
4. Any non-pass outcome (`Skipped`, `Degraded`, `Unknown`, `NotObservable`, `Indeterminate`, `Fail`);
5. Tampered case or manifest digest (`DigestTampered`);
6. Orphan work remaining (`OrphanWorkDetected`);
7. Missing or unredacted hydration handles (`MissingOrUnredactedHydrationHandles`);
8. Laboratory or all-zero digests (`LaboratoryDigestPresent`, `INV-032`);
9. Toolchain / registry / `ContractBasis` drift (`ToolchainOrRegistryMismatch`);
10. Plane, `PRIV-004`, `NONGOAL-005`, or `NONGOAL-011` lock breaches (`PlaneOrNongoalLockViolated`);
11. Incomplete raw 9-slice snapshots or degraded false certainty (`IncompleteOrInvalidSliceCoverage`);
12. Calibration regression / `NaN` ECE / monotonicity failure (`CalibrationRegressionDetected`);
13. Non-reproducible rerun divergence (`NonReproducible`);
14. Secret, credential, biometric template, or raw-media leak in JSONL logs (`SecretOrMediaLeakDetected`).

## Registered Canonical Digest Domains

- `fss.test_model_quality_001_manifest.v1` (`ModelQualityProofManifest`)
- `fss.test_model_quality_001_case.v1` (`ModelQualityProofCaseRecord`)
- `fss.gate_080_model_quality_verdict.v1` (`Gate080ModelQualityVerdict`)

## Honest Non-Claims

- Certifies deterministic pure-Rust held-out evaluation, 9-slice raw reporting, calibration
  verification, and `GATE-080` consumption strictly over the declared sealed reference corpora.
- Makes **no** claim of universal open-world generalization, "never miss", or "zero false alarm"
  on unmeasured physical customer sites (`NONGOAL-005`), and does **not** grant effect authority or
  deployment promotion approval. `registries/SLOS.md` remains `target`.
