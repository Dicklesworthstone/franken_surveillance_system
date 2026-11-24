# SLO-AGENT-ROBUSTNESS-001 Qualification (`fss-x4a.30.80`)

## Normative Target and Scope

- **SLO ID:** `SLO-AGENT-ROBUSTNESS-001` (`registries/SLOS.md`)
- **Target:** zero protected high-consequence residual world removed without a named witness, explicit scope/policy decision, or authorized adjudication; every consequential affordance names its robustness class and adverse worlds (`registries/SLOS.md`).
- **Measurement Surface:** `sealed possible-world and adversarial-coverage corpus`
- **Owning Gates:** `GATE-115` (`fss-x4a.2.13`), `QL-RELEASE-001` (`fss-x4a.29.15`)
- **Owning Cost Row:** `COST-AFFORDANCE-001` (`architecture/operation_cost_registry.toml`)

## Measurement Contract

1. **Protected Residual Worlds & Consequential Affordances:**
   - Every nominal trial (`20` cold + `40` warm = `60`) builds a real `WorldEnvelope` containing nominal alternatives and protected high-consequence adversarial residuals (`protected = true`, `consequence_severity = 9..=10`), validates it via `WorldEnvelope::envelope_digest()`, and validates every `ActionAffordance` (`Robust`, `Conditional` with `branch_predicate`, `Probe`) via `ActionAffordance::validate_against(&envelope)`.
2. **12 Mandatory Fault-Conditioned & Adversarial Regimes:**
   - Rank-only protected-world drop without witness refused, unprotected adversarial residual refused, zero-severity residual refused, duplicate world ID refused, empty world evidence refused, `Robust` affordance with adverse world refused, `Robust` affordance missing a retained protected world refused, overlapping supported/adverse worlds refused, phantom world reference refused, `Conditional` affordance missing predicate refused, authorized witnessed pruning verified cleanly, and unsealed ad-hoc scenarios explicitly excluded from the sealed-corpus denominator.
3. **Standalone Fail-Closed Verifier (`verify_gate_115_slo_agent_robustness_001`):**
   - Independently recomputes canonical digests (`fss.slo_agent_robustness_001_manifest.v1`, `fss.gate_115_slo_agent_robustness_001_verdict.v1`), statistics, Wilson 95% LCB, and `COST-AFFORDANCE-001` vector and rejects all 14 breach, unauthorized-drop, misclassification, tamper, expiry, drift, conflation, and overclaim classes.

## Honest Non-Claims

Certifies `QualifiedSealedPossibleWorldCorpusOnly` strictly over the sealed deterministic possible-world and adversarial-coverage reference corpus. Does not claim open-world threat-modeling completeness or physical camera threat-gauntlet recall (`GATE-080`).

## Reproduction

```bash
FSS_E2E_CARGO_JOBS=1 scripts/e2e/run.sh scripts/e2e/slo_agent_robustness_001_qualification.sh
```
