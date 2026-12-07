# `WPQ-090` Integrated Perception Cascade Qualification & Retained Proof Bundle

- **Work package:** `WP-090` (`fss-x4a.15`) — Perception cascade and open-set threat analysis
- **Qualification bead:** `fss-x4a.15.6` (`WPQ-090`)
- **Child requirements traced:** `fss-x4a.15.1` (detector/segmenter), `fss-x4a.15.2` (tracker),
  `fss-x4a.15.3` (activity/sentinel gate), `fss-x4a.15.7` (open-set novelty), `fss-x4a.15.4`
  (open-vocabulary verifier), `fss-x4a.15.5` (held-out perception evaluation harness)
- **Integrated test suite:** `crates/fss-reference/tests/wpq_090_integrated_cascade.rs`
- **E2E entrypoint:** `scripts/e2e/wpq_090_integrated_qualification.sh`

## Vertical integration scope

Proves that all six pure-Rust `WP-090` subsystems compose cleanly end-to-end across authority,
privacy, generation pinning, non-corroboration, pressure, cancellation, checkpointing, and
held-out evaluation boundaries:

- **Stage 1 (`ActivitySentinelGate`):** Real `BackgroundModel` + `ForegroundFrame` +
  `ScreeningMonitor` dual-sentinel admission, explicit quiet-frame skip omissions
  (`certifies_scene_absence == false`), foreground motion admission, conservative
  `ComparisonBudgetFallback`, and downstream cascade acknowledgement.
- **Stage 2 (`DetectorSegmenterRunner`):** `ModelIrGraph`-pinned dense head decode, class-aware
  NMS, `INV-054` pre-emission privacy-zone suppression, and adversarial `NaN` quarantine.
- **Stage 3 (`TrackerCandidateRunner`):** Quarter-pixel motion-predicted tracking bound to
  `MODEL-INV-006` score space, zero biometric identity, and `Rung5` upstream detector gap
  preservation (`NotObservable`).
- **Stage 4 (`OpenSetNoveltyEngine`):** Privacy-TTL- and baseline-pinned novelty routing with
  `threat_classification_permitted == false` and zero effect authority.
- **Stage 5 (`OpenVocabVerifierRunner`):** Cross-family verifier independence (`INV-013`),
  same-generation self-check refusal, prompt-injection quarantine, and ROI privacy enforcement.
- **Stage 6 (`PerceptionEvalHarness`) + `EventHypothesis`:** Sealed 9-slice held-out AUPRC /
  recall Wilson 95% LCB / FAR / ECE / Brier reporting with zero dev/cal split leakage, frozen
  pre-registered thresholds, and single-sensor `EventState::Hypothesized` genesis.
- **Six-stage cancel/drain & checkpoint parity:** Canonical `ACTV`, `DETC`, `TRKC`, `NOVC`,
  `OVVC`, and `PEVC` checkpoint round-trips and cooperative `request_cancel -> drain_and_finalize`
  parity across all six runners.

## Honest claim boundary

Certifies deterministic pure-Rust end-to-end composition of the `WP-090` perception cascade over
sealed synthetic reference frames, tensors, embeddings, and 9-slice held-out records. Physical
edge-GPU timing, live camera feeds, and site-scale `TEST-MODEL-QUALITY-001` / `GATE-080`
qualification remain governed by their own downstream gates.
