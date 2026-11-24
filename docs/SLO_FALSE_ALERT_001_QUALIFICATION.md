# `SLO-FALSE-ALERT-001` Benign-Exposure False-Alert Qualification (`GATE-080`)

- **SLO ID:** `SLO-FALSE-ALERT-001` (`registries/SLOS.md`)
- **Tracking bead:** `fss-x4a.30.70`
- **Owning gates:** `GATE-080` (`fss-x4a.2.9`), `QL-RELEASE-001` (`fss-x4a.29.15`)
- **Owning operation-cost rows:** `COST-ANALYZE-001` & `COST-ALERT-001` (`architecture/operation_cost_registry.toml`)
- **Implementation:** `crates/fss-model-ir/src/slo_false_alert_001.rs`
- **Contract tests:** `crates/fss-model-ir/tests/slo_false_alert_001_qualification_contract.rs`
- **E2E qualification script:** `scripts/e2e/slo_false_alert_001_qualification.sh`

## Normative contract & honesty boundary

Per `registries/SLOS.md`, `SLO-FALSE-ALERT-001` specifies `"release-specific upper bound on false alerts/property-day"` measured strictly on a ``defined benign exposure distribution; value set at `GATE-080` ``. Universal numeric release thresholds are deferred until the sealed physical benign exposure denominator exists.

Accordingly, this pure-Rust qualification harness:

- Executes `FSS-080` `PerceptionEvalHarness` across 12 nominal benign-exposure campaigns totaling **60.0 property-days** spanning all 4 benign/hard-negative/spoof slices (`BenignWildlifeRaccoonDeer`, `BenignSpiderWebNearIrLens`, `BenignFoliageShadowWind`, `AdversarialDisplayPrintReplay`), paired with all 4 staged-threat slices and the degraded camera slice (`EvalScenarioSlice::ALL`);
- Computes the exact **Garwood / Poisson one-sided 95% upper confidence bound** on false alerts per property-day (`P(Poisson(lambda_ucb) <= k) = 0.05` divided by exact `benign_exposure_property_days`), per-clip Wilson 95% UCB, worst single benign-slice FAR cap, and operator alert-triage burden (`COST-ALERT-001`);
- Enforces a **non-degeneracy threat-recall floor** (`>= 0.80`) so a trivial never-alert classifier achieving zero false alerts by dropping all threats is rejected fail-closed;
- Verifies all 10 mandatory fault/spike/leakage/degeneracy/parity regimes (zero exposure denominator, unfrozen post-hoc threshold, wildlife spike, spider-web near-IR spike, adversarial display-replay spike, dev-split clip leakage, `MODEL-INV-006` cross-generation score-space mismatch, `INV-032` laboratory digest, trivial never-alert classifier, and cooperative cancel/drain + canonical checkpoint crash/restart parity);
- Certifies strictly `qualified_scoped_benign_exposure_corpus` on the declared sealed benign exposure fixture and refuses global `achieved` or unmeasured customer-fleet overclaims. `registries/SLOS.md` retains `SLO-FALSE-ALERT-001` as `target` until physical site exposure evidence is retained.

## Registered canonical digest domains

- `SCHEMA-DOMAIN-SLO-FALSE-ALERT-001-MANIFEST-001` (`fss.slo_false_alert_001_manifest.v1`)
- `SCHEMA-DOMAIN-GATE-080-SLO-FALSE-ALERT-001-VERDICT-001` (`fss.gate_080_slo_false_alert_001_verdict.v1`)
