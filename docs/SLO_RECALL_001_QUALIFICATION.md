# `SLO-RECALL-001` Observable Staged-Threat Recall Qualification (`GATE-080`)

- **SLO ID:** `SLO-RECALL-001` (`registries/SLOS.md`)
- **Tracking bead:** `fss-x4a.30.69`
- **Owning gates:** `GATE-080` (`fss-x4a.2.9`), `QL-RELEASE-001` (`fss-x4a.29.15`)
- **Primary operation-cost row:** `COST-ANALYZE-001` (`architecture/operation_cost_registry.toml`)
- **Implementation:** `crates/fss-model-ir/src/slo_recall_001.rs`
- **Contract tests:** `crates/fss-model-ir/tests/slo_recall_001_qualification_contract.rs`
- **E2E qualification script:** `scripts/e2e/slo_recall_001_qualification.sh`

## Normative contract & honesty boundary

Per `registries/SLOS.md`, `SLO-RECALL-001` intentionally defers universal numeric release
thresholds until the sealed physical corpus and exposure denominator exist; inventing a universal
percentage beforehand would be theater.

Therefore this qualification harness:

- Requires a pre-registered, corpus-bound, immutable `RecallReleaseBoundContract` whose operating
  threshold is frozen prior to held-out execution (`threshold_frozen_before_eval == true`,
  non-`"latest"` generations);
- Executes the pure-Rust perception cascade end-to-end (`DetectorSegmenterRunner`,
  `TrackerCandidateRunner`, `OpenSetNoveltyEngine`, `OpenVocabVerifierRunner`, and
  `PerceptionEvalHarness`) across all 9 canonical slices (`>= 60` observable staged threats
  stratified across daylight, night/IR, adverse weather, and tiny/covert slices, plus benign
  specificity and degraded `NotObservable` slices);
- Computes both exact **Clopper-Pearson one-sided 95% LCB** and **Wilson 95% LCB**, enforces
  `RISK-007` cheap-stage miss bounds, enforces an anti-trivial-always-alert specificity and AUPRC
  guard, and verifies all 12 mandatory fault regimes;
- Certifies strictly `qualified_sealed_reference_corpus_only` on the deterministic reference corpus
  and refuses global `Achieved`, open-world generalization, or physical site-corpus release claims
  on synthetic reference data.

## Registered canonical digest domains

- `SCHEMA-DOMAIN-SLO-RECALL-001-MANIFEST-001` (`fss.slo_recall_001_manifest.v1`)
- `SCHEMA-DOMAIN-GATE-080-SLO-RECALL-001-VERDICT-001` (`fss.gate_080_slo_recall_001_verdict.v1`)
