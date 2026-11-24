# Open-Vocabulary Verification Lane (`fss-x4a.15.4`)

## Overview

`crates/fss-model-ir/src/open_vocab_verifier.rs` implements the pure-Rust (`#![forbid(unsafe_code)]`, zero foreign runtime) bounded, evidence-localized open-vocabulary verification lane in `WP-090`. It composes directly with detector/segmenter receipts (`crates/fss-model-ir/src/detector_segmenter.rs`) and open-set novelty receipts (`crates/fss-model-ir/src/openset_novelty.rs`) to answer narrow concept/attribute verification questions localized to an exact ROI without laundering novelty into threats or allowing vision-language outputs to trigger effects.

## Key Invariants Enforced

1. **Verifier Independence & Shared Failure Domains (`INV-013`):** `evaluate_verifier_independence` inspects `model_generation`, `model_family`, `backbone_family`, and `training_lineage`. Identical-generation self-checks fail closed (`SameGenerationSelfCheckRefused`). Any shared model family, backbone family, or training lineage is classified as `CorrelatedSharedFailureDomain` with `counts_as_independent_corroboration == false`.
2. **Bounded Localized Queries & Prompt-Injection Quarantine:** `validate_bounded_concept_query` restricts concept queries to a bounded safe alphabet and permanently quarantines the runner fail-closed on control characters, URLs, markup/tool syntax, or instruction-override patterns (`ignore previous`, `trigger alert`, `override policy`, etc.).
3. **`INV-054` Spatial Privacy ROI Clearance:** Every pixel inside the verified ROI must be permitted (`1`) in `privacy_allowed_mask`; any overlap with a denied zone (`0`) fails closed with `RoiPrivacyDenied`.
4. **Non-Collapsed Epistemic Preservation:** Preserves `ConceptSupported`, `ConceptContradicted`, `InconclusiveAmbiguous`, `AbstainedLowObservability` (`NotObservable`), `AbstainedOutOfDistribution` (`Unknown`), `AbstainedPressureShed` (`NotObservable`), and `IdempotentReplay`, while retaining all upstream novelty signal classes verbatim and emitting zero raw identity-bearing embeddings in receipts or logs.
5. **Plane & Authority Locks:** Every receipt and drain audit locks `may_trigger_effect_directly == false`, `grants_effect_authority == false`, `may_claim_source_evidence == false`, `may_override_canonical_evidence == false`, `establishes_person_identity == false`, `certifies_object_absence == false`, and `production_pure_rust_only == true`.

## Registered Digest Domains

- `SCHEMA-DOMAIN-OPEN-VOCAB-VERIFIER-POLICY-001` (`fss.open_vocab_verifier_policy.v1`)
- `SCHEMA-DOMAIN-OPEN-VOCAB-VERIFIER-RECEIPT-001` (`fss.open_vocab_verifier_receipt.v1`)
- `SCHEMA-DOMAIN-OPEN-VOCAB-VERIFIER-AUDIT-001` (`fss.open_vocab_verifier_audit.v1`)

## Honest Scope Boundary

This module proves deterministic localized cross-modal verification contracts, lineage independence accounting, privacy ROI screening, prompt-injection quarantine, `FSS-121` pressure shedding, and checkpoint recovery. It does not claim held-out real-world zero-shot precision/recall or `GATE-080` release qualification.

## Reproducible E2E Command

```bash
FSS_E2E_CARGO_JOBS=1 scripts/e2e/run.sh scripts/e2e/fss_079_open_vocab_verifier.sh
```
