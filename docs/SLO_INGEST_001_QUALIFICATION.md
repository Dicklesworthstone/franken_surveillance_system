# SLO-INGEST-001 Qualification & GATE-040 Verifier (`fss-x4a.30.57`)

## Normative contract

- **SLO ID:** `SLO-INGEST-001` (`registries/SLOS.md`)
- **Target:** `no acknowledged source segment lost after canonical publish`
- **Measurement surface:** `qualified local storage profile and declared crash model`
- **Owning gates:** `GATE-040` (`fss-x4a.2.5`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
- **Owning cost rows:** `COST-ACQUIRE-001`, `COST-SPOOL-INGEST-001`, `COST-SPOOL-VERIFY-001` (`architecture/operation_cost_registry.toml`)

## Pure-Rust implementation

- Module: [`crates/fss-qual-sim/src/slo_ingest_001.rs`](../crates/fss-qual-sim/src/slo_ingest_001.rs) (`#![forbid(unsafe_code)]`)
- Contract test suite: [`crates/fss-qual-sim/tests/slo_ingest_001_qualification_contract.rs`](../crates/fss-qual-sim/tests/slo_ingest_001_qualification_contract.rs)
- E2E script: [`scripts/e2e/slo_ingest_001_qualification.sh`](../scripts/e2e/slo_ingest_001_qualification.sh)

### Real durable storage & declared crash-model trials (23 trials, zero discarded)

1. **10 nominal local-storage canonical publish + close + reopen + `verify_storage` + `verify_durable_head` parity trials** (cold empty journals and warm multi-session reopened journals, 1–8 segments per trial).
2. **13 mandatory crash-model / repair / corruption / idempotency / cancellation / pressure trials:**
   - Two-phase crash injection at `AppendPhase::BodyWrite`, `BodySync`, `CommitWrite`, and `CommitSync` with `reconcile_pending` and restart verification.
   - Torn writer record-header suffix (`IncompleteTailPolicy::Reject` refuses; `Truncate` recovers 100% of acknowledged segments).
   - Foreign unproduced trailing bytes (`doctor_path` -> `plan` -> `apply` quarantine sidecar -> exact `committed_len` recovery).
   - In-place bit-flip corruption and same-length external overwrite detected fail-closed (`Corrupt` / `ExternalMutation`).
   - Duplicate idempotent resubmission (`ContractError::StaleAnchor`) and `BatchId` reuse with divergent content (`ERR-LEDGER-DURABLE-BATCH-ID-CONFLICT-001`).
   - Unprivileged write into sealed publication-lineage namespace (`ERR-LEDGER-SEALED-NAMESPACE-001`).
   - Cooperative pre-publish cancellation leaving zero partial bytes on disk.
   - Bounded inspection pressure (`DurableLedgerLimits::max_journal_bytes` -> `OverBudget` fail-closed).

### Statistical method & standalone `GATE-040` verifier

- **Zero-tolerance invariant:** `total_lost_acknowledged_segments == 0` and `total_unreconciled_indeterminate == 0`.
- **Denominator integrity:** failures/cancellations in nominal trials are never dropped from `nominal_total_trials`; Wilson 95% lower confidence bound is independently recomputed.
- **Standalone `verify_gate_040`:** independently recomputes every trial digest, `fixture_digest`, `raw_trials_digest`, `statistics_digest`, `manifest_digest`, and summary statistic, rejecting 13 classes of loss, unreconciled indeterminacy, tampering, insufficient samples, missing crash regimes, expired proof, closure/generation drift, and scope overclaims.

## Honest claim boundary (No-Claim)

- Passing this qualification certifies `SLO-INGEST-001` strictly as `qualified_scoped_local_profile` under the declared POSIX local-filesystem `DurableReferenceLedger` + software crash-phase injection model.
- It does **not** certify physical NVMe firmware power-loss capacitors or remote archive durability. `registries/SLOS.md` intentionally retains `SLO-INGEST-001` as `target` until hardware power-loss evidence is retained.
