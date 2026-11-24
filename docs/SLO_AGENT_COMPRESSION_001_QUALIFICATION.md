# SLO-AGENT-COMPRESSION-001 Qualification (`fss-x4a.30.75`)

## Normative Target and Scope

- **SLO ID:** `SLO-AGENT-COMPRESSION-001` (`registries/SLOS.md`)
- **Target:** `zero task-critical contradiction, not-observable domain, hard clamp, effect indeterminacy, or urgent obligation omitted in qualified context packs`
- **Measurement Surface:** `sealed agent scenario corpus and declared view/token budget`
- **Owning Gates:** `GATE-115` (`fss-x4a.2.13`), `QL-RELEASE-001` (`fss-x4a.29.15`)
- **Owning Cost Row:** `COST-CONTEXT-001` (`architecture/operation_cost_registry.toml`)

## Measurement Contract

1. **Five Protected Task-Critical Classes (Zero Omission Tolerance):**
   - `contradiction` (`KnowledgeState::Conflicted`)
   - `not_observable_domain` (`KnowledgeState::NotObservable`)
   - `hard_clamp` (`KnowledgeState::Known`, privacy/audio/safety clamps)
   - `effect_indeterminacy` (`KnowledgeState::Indeterminate`)
   - `urgent_obligation` (`KnowledgeState::Known`, pending terminal obligations)
   - Every nominal `SemanticContextPack` admits all 5 classes losslessly first, compresses only optional background history (`optional_history`) with priced `ExpansionHandle`s (`BudgetVector`), and verifies integrity via `SemanticCompressionReceipt::validate_for(&pack)`.
2. **Population & Denominator:**
   - `20` cold-start + `40` warm steady-state = `60` sealed-corpus trials across declared views (`AVIEW-001`..`AVIEW-004`) and declared token budgets (`320..=960`).
   - Failed trials remain in the denominator; unsealed ad-hoc prompts are explicitly segregated under `UnsealedAdHocCorpusExcluded`.
3. **12 Mandatory Fault-Conditioned Regimes:**
   - Separate refusal proofs for omitting each of the 5 critical classes, omitting optional items without priced `ExpansionHandle`s, token budget overflow, `Complete` stop with omissions, `Completeness::Stale`, tampered pack digest, tight critical-budget refusal without silent truncation, and unsealed ad-hoc corpus exclusion.
4. **Standalone Fail-Closed Verifier (`verify_gate_115_slo_agent_compression_001`):**
   - Recomputes all digests (`fss.slo_agent_compression_001_manifest.v1`, `fss.gate_115_slo_agent_compression_001_verdict.v1`), statistics, Wilson 95% LCB, and `COST-CONTEXT-001` vector independently from raw trials and rejects all 14 breach, omission, tamper, expiry, drift, conflation, and overclaim classes.

## Honest Non-Claims

Certifies `QualifiedSealedReferenceCorpusOnly` over the sealed deterministic reference scenario corpus and declared reference token estimator. Does not certify unconstrained open-world LLM prompts or downstream agent decision quality (`SLO-AGENT-DECISION-001`).

## Reproduction

```bash
FSS_E2E_CARGO_JOBS=1 scripts/e2e/run.sh scripts/e2e/slo_agent_compression_001_qualification.sh
```
