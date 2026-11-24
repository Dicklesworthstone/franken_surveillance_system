# Open-Set Novelty Escalation (`fss-x4a.15.7` / `OPENSET-NOVELTY-001`)

## Contract Summary

`crates/fss-model-ir/src/openset_novelty.rs` implements property-, mode-, environment-, and model-generation-specific open-set/embedding novelty as a **candidate and investigation signal only** under `#![forbid(unsafe_code)]`.

## Non-Collapsed Signal Taxonomy (6 Distinct Classes)

1. `UnusualObject` — high integer cosine distance from nominal property baseline under healthy observability -> `RaiseInspectionPriority`, `RequestVerifier`, `CreateUnknownObjectHypothesis` (never threat!).
2. `UnusualBehavior` — familiar object embedding with high trajectory/posture novelty -> `RaiseInspectionPriority`, `RequestVerifier`.
3. `OutOfDistributionInput` — darkness, IR switchover, weather, foliage, display/replay OOD score -> `RequestVerifier`.
4. `LowObservability` — severe darkness/blur/occlusion or critical `FSS-121` pressure -> `KnowledgeState::NotObservable`, `AbstainLowObservability`.
5. `ModelDisagreement` — competing model disagreement -> `KnowledgeState::Conflicted`, `RequestVerifier`.
6. `RareButBenign` — close match to a privacy-scoped property hard-negative memory handle (e.g., `"usually a raccoon"`) -> `RetrieveHardNegatives` + `RequestVerifier` with `memory_overrides_current_truth = false` and `may_suppress_effect = false`.

## Security, Privacy, and Invalidation Guarantees

- **Exact `MODEL-INV-006` embedding-space binding:** Refuses cross-generation embedding comparison (`EmbeddingGenerationMismatch`), floating `"latest"` aliases, and cross-property/privacy-domain access (`PrivacyDomainMismatch`).
- **Drift, Deployment, and Privacy-TTL Invalidation:** Automatically invalidates and refuses baseline reuse upon excessive rolling drift (`DriftInvalidated`), deployment/mode/environment mutation (`DeploymentChanged`), or privacy TTL expiry (`BaselineExpired`).
- **Zero Raw Embeddings in Logs:** `OpenSetNoveltyReceipt::to_jsonl_line` retains component distances, drift status, signal classes, and routing actions with `raw_embedding_logged: false` and zero identity-bearing embedding vectors.
- **Anti-Threat-Laundering Locks:** Every receipt and drain audit seals `threat_classification_permitted = false`, `grants_effect_authority = false`, `may_suppress_effect = false`, `can_mutate_canonical_evidence = false`, `establishes_person_identity = false`, `certifies_object_absence = false`, and `production_pure_rust_only = true`.

## Reproduction

```bash
FSS_E2E_CARGO_JOBS=1 scripts/e2e/run.sh scripts/e2e/openset_novelty_001.sh
```
