# `SLO-QUALITY-001` Sealed-Corpus Event AUPRC Qualification (`GATE-080`)

- **SLO ID:** `SLO-QUALITY-001` (`registries/SLOS.md`)
- **Tracking bead:** `fss-x4a.30.68`
- **Owning gates:** `GATE-080` (`fss-x4a.2.9`), `QL-RELEASE-001` (`fss-x4a.29.15`)
- **Primary operation-cost row:** `COST-ANALYZE-001` (`architecture/operation_cost_registry.toml`)
- **Implementation:** `crates/fss-model-ir/src/slo_quality_001.rs`
- **Contract tests:** `crates/fss-model-ir/tests/slo_quality_001_qualification_contract.rs`
- **E2E qualification script:** `scripts/e2e/slo_quality_001_qualification.sh`

## Normative contract & honesty boundary

Per `registries/SLOS.md`, `SLO-QUALITY-001` specifies `"maximize event AUPRC subject to registered recall/false-alert floor"` strictly on `"sealed security corpus; no universal claim"`. Quality SLOs defer universal numeric thresholds until the sealed physical corpus and exposure denominator exist.

Accordingly, this pure-Rust qualification harness:

- Executes `FSS-080` `PerceptionEvalHarness` across 12 nominal 9-slice sealed-corpus campaigns (`EvalScenarioSlice::ALL`) comparing the candidate cascade against an immutable baseline generation on identical held-out clip streams;
- Enforces AUPRC improvement over baseline (`candidate_auprc > baseline_auprc`) and release minimum AUPRC strictly **subject to** pre-registered recall Wilson 95% LCB floor, false-alerts/property-day ceiling, 10-bin calibration ECE bound, zero split leakage, and zero degraded camera false certainty (`KnowledgeState::NotObservable`);
- Verifies all 10 mandatory fault/leakage/threshold/floor/parity regimes (dev-split clip leakage, unfrozen post-hoc threshold tuning, `MODEL-INV-006` cross-generation score-space mismatch, `INV-032` laboratory digest, recall floor breach despite high AUPRC, false-alert ceiling breach despite high AUPRC, degraded camera false certainty, uncorroborated/unbounded clip cap, baseline regression, and cooperative cancel/drain + checkpoint crash/restart bit-identical parity);
- Certifies strictly `qualified_scoped_sealed_corpus_fixture` on the deterministic sealed fixture corpus and refuses global `achieved` or universal open-world generalization claims. `registries/SLOS.md` retains `SLO-QUALITY-001` as `target` until physical site-corpus `GATE-080` evidence is retained.

## Registered canonical digest domains

- `SCHEMA-DOMAIN-SLO-QUALITY-001-MANIFEST-001` (`fss.slo_quality_001_manifest.v1`)
- `SCHEMA-DOMAIN-GATE-080-SLO-QUALITY-001-VERDICT-001` (`fss.gate_080_slo_quality_001_verdict.v1`)
