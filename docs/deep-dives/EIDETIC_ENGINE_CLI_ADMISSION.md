# Eidetic Engine (`eidetic_engine_cli`) admission status (`IMP-EE-CURATION-001`, bead `fss-x4a.27.30`)

Companion to `EIDETIC_ENGINE_CLI.md`: the mechanism-by-mechanism admission record for
first-party pure-Rust operational memory and immutable curation (`gate: INT-EE-002`,
`mode: design transplant in first-party fss memory`, `owner: fss-memory`).

- **Pinned sibling source:** `local-sibling://eidetic_engine_cli` (`SRC-SIB-EIDETIC-ENGINE-001`,
  `revisionPin: sibling-audit:2026-08-31`, local commit `23d36d7d2199e1613de7a21af53e28336bcf2903`,
  license `MIT-OR-Apache-2.0`, `LICENSE` SHA-256 `32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509`).
- **Production posture:** zero external `eidetic_engine_cli` or `ee-*` crate in `Cargo.toml` /
  `Cargo.lock`; `#![forbid(unsafe_code)]` across every `fss-search` memory module.

| Deep-dive mechanism (`EIDETIC_ENGINE_CLI.md`) | First-party FSS landing site | Retained proof / tests | Status |
|---|---|---|---|
| §3–§4 typed memory rows, evidence edges, applicability epochs | `crates/fss-search/src/memory.rs` (`OperationalMemoryStore`, `FSSMEMS1` v1) | `fss_171_operational_memory_contract.rs`, `scripts/e2e/fss_171_operational_memory_rows.sh` | admitted (`FSS-171`) |
| §5 confidence decay, trauma guard, anti-pattern inversion | `crates/fss-search/src/memory_guard.rs` (`TraumaGuardLedger`, `FSSINV01` v1), `crates/fss-reference/src/deployment_session/trauma_guard.rs` | `fss_172_memory_decay_trauma_guard_contract.rs`, `scripts/e2e/fss_172_memory_decay_trauma_guard.sh` | admitted (`FSS-172`) |
| §4, §8–§9 immutable propose→review→apply curation, revival predicates, read-only hygiene audit | `crates/fss-search/src/memory_curation.rs` (`CurationLedger`, `FSSCUR01` v1) | `fss_173_memory_curation_contract.rs`, `scripts/e2e/fss_173_memory_curation.sh` | admitted (`FSS-173`) |
| §6 deterministic context packs, score ledger, pack hash, hard budgets | `crates/fss-search/src/context_pack.rs` (`DeterministicContextPack`, `FSSPCK01` v1), `crates/fss-cli/src/search_memory_cmd.rs` | `fss_174_deterministic_context_pack_contract.rs`, `scripts/e2e/fss_174_deterministic_context_pack.sh` | admitted (`FSS-174`) |
| §11–§12 capability & policy non-interference, prompt-injection taint defense | `crates/fss-search/src/memory_non_authority.rs` (`MemoryNonInterferenceCertificate`, `FSSNAU01` v1) | `fss_175_memory_non_authority_proof_contract.rs`, `scripts/e2e/fss_175_memory_non_authority_proof.sh` | admitted (`FSS-175`) |
| §12 held-out replay efficiency, activation/incompatibility/rollback/deactivation lifecycle, production-absence witness | `crates/fss-search/tests/imp_ee_admission_contract.rs` | `scripts/e2e/imp_ee_curation_001_admission.sh` | admitted (`IMP-EE-CURATION-001`) |

## Activation, incompatibility, rollback, and deactivation

- **Activation:** candidates enter `Staged` and only become `Accepted` via distinct two-party
  `propose` → `review_proposal` → `apply_proposal` with verified independent evidence edges and
  trauma-guard clearance.
- **Incompatibility:** `FSSMEMS1`/`FSSCUR01`/`FSSINV01`/`FSSPCK01`/`FSSNAU01` wire decoders fail
  closed (`DurableError::UnknownVersion` / `ChecksumMismatch`) on unknown versions or tampered logs.
- **Rollback & deactivation:** retiring or quarantining a curated row through `CurationLedger`
  immediately excludes it from subsequent `DeterministicContextPack` outputs while preserving the
  full immutable row and hash-chained `CurationAuditEntry` history (zero silent deletion).
- **Remaining open sibling rows:** `IMP-EE-MEMORY-001` (`fss-x4a.27.31`, gated on `FSS-230`
  `ExecutionEpisode`) and `IMP-EE-SESSION-001` (`GATE-115`) remain open until their prerequisites
  and clean-snapshot DSR closures complete.
