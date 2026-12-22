# ADR-0018: Sibling-Import Architectural Disposition (`architecture/franken_imports.json`)

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Franken Surveillance System Architecture
- **Related:** `ADR-0005`, `ADR-0012`, `ADR-0015`, `RC-98`, `RC-T91`, `GOAL-013`, `GATE-040`

## Context

`architecture/franken_imports.json` and `registries/IMPORTS.md` catalog 48 mechanisms across the
FrankenSuite ecosystem. Prior to `RC-98`, only 5 entries (all `asupersync`) were marked
`production-admitted`, 6 were marked `adapter-implemented`, 9 were `planned`, and **28 entries
remained ambiguously marked `censused`**.

During the 2026-12-18 reality-check audit, this left a truth-hierarchy ambiguity: FSS already ships
complete, pure-Rust `#![forbid(unsafe_code)]` implementations of MVCC/WAL/packfile storage
(`fss-projection-store`, `fss-pack`, `fss-ledger`), root-last publication + RaptorQ/LRC repair
(`fss-publication`, `fss-object`), pure-Rust tensor/model execution (`fss-tensor`, `fss-model-ir`,
`fss-fusion`), 36 certified graph algorithms + Leapfrog Triejoin + DBSP Z-sets
(`fss-graph-algorithms`, `fss-search`), bounded CLI/MCP cognitive operations (`fss-cli`,
`fss-daemon`), and clean-tree local qualification/packaging (`scripts/qualify.sh`,
`scripts/tree_admission_check.py`, `scripts/package_cli.py`), yet the registry left those 28 rows
in the indeterminate `censused` state without declaring whether FSS's in-tree implementations are
permanent pure-Rust design transplants or temporary placeholders awaiting external crate linkage.

## Decision

1. **`asupersync` remains the sole direct sibling crate dependency (`production-admitted`, 5 rows):**
   `IMP-AS-ATP-001`, `IMP-AS-CANCEL-001`, `IMP-AS-LAB-001`, `IMP-AS-REGION-001`, and
   `IMP-AS-SUBJECT-001` are linked directly via `asupersync = "=0.7.0"` per `ADR-0015`.

2. **All 28 previously `censused` sibling mechanisms are permanently resolved as first-party
   pure-Rust design transplants (`adapter-implemented`) owned inside FSS workspace crates:**
   - **`frankensqlite` (3 rows: `IMP-FSQL-MVCC-001`, `IMP-FSQL-BOCPD-001`, `IMP-FSQL-COMBINE-001`):**
     FSS's permanent production storage and regime-detection architecture is the zero-`unsafe`,
     witness-native in-tree stack (`fss-ledger`, `fss-projection-store`, `fss-pack`,
     `fss-runtime::bocpd_regime`, `fss-fusion::betting_eprocess`, `fss-publication`). External
     `frankensqlite` crate linkage is NOT required; the design contracts are transplanted natively
     under `#![forbid(unsafe_code)]`.
   - **`frankenfs` (3 rows: `IMP-FFS-PUBLISH-001`, `IMP-FFS-REPAIR-001`, `IMP-FFS-RQ-001`):**
     Permanently realized in `fss-publication`, `fss-object` (including GF(256) RaptorQ +
     `(k, r, p)` LRC local-repair tiers in `fss-object::lrc_tier`), and `fss doctor`.
   - **`frankentorch` (4 rows: `IMP-FTORCH-001`, `IMP-FTORCH-KERNEL-001`, `IMP-FTORCH-PLAN-001`,
     `IMP-FTORCH-RECEIPT-001`):**
     Permanently realized in `fss-tensor` (including zero-`unsafe` `SlabFramePool` + `SpscFrameRing`),
     `fss-model-ir` (`.fmpk` packages `MOD-YOLOX-NANO-001` + `MOD-SQUEEZENET11-001`), and
     `fss-fusion`.
   - **`frankengraphdb` (5 rows: `IMP-FGDB-BRANCH-001`, `IMP-FGDB-LOOM-001`, `IMP-FGDB-RIPPLE-001`,
     `IMP-FGDB-STRATA-001`, `IMP-FGDB-VERSION-001`):**
     Permanently realized in `fss-graph-algorithms` (Leapfrog Triejoin + `RoaringMask` + AGM
     witnesses), `fss-projection-store`, and `fss-search::dbsp_provenance` (DBSP Z-set incremental
     maintenance + bounded $\mathbb{Z}[X]$ provenance polynomials).
   - **`franken_networkx` (3 rows: `IMP-FNX-ALG-001`, `IMP-FNX-CGSE-001`, `IMP-FNX-WITNESS-001`):**
     Permanently realized in `fss-graph-algorithms` (36/36 registered algorithms with CGSE
     tie-breaks and `ComplexityWitness` / `OutputWitness`).
   - **`frankensearch` (2 rows: `IMP-FSEARCH-GAUNTLET-001`, `IMP-FSEARCH-QUILL-001`):**
     Permanently realized in `fss-search` + `fss-daemon::live_search` + `fss-reference::live_search_memory`.
   - **`dwarf_fortress_mcp` (2 rows: `IMP-DFMCP-ANCHOR-001`, `IMP-DFMCP-EFFECT-001`):**
     Permanently realized in `fss-reference`, `fss-runtime::affine_escrow`, and `fss-cli`.
   - **`fastmcp_rust` (3 rows: `IMP-FMCP-BOUNDARY-001`, `IMP-FMCP-REQUEST-001`, `IMP-FMCP-SCHEMA-001`):**
     Permanently realized in `fss-cli` (`fss-mcp` stdio + compile-time `PlanIntentId`/`CommitIntentId`
     bijection) and `fss-daemon::remote_agent` (pure-Rust RFC 8446 mTLS OCap transport).
   - **`doodlestein_self_releaser` (3 rows: `IMP-DSR-001`, `IMP-DSR-CUSTODY-001`, `IMP-DSR-MATRIX-001`):**
     Permanently realized via `scripts/qualify.sh`, `scripts/tree_admission_check.py`,
     `scripts/package_cli.py`, and `fss-core::build_provenance` (zero-`build.rs` compile-time
     Merkle provenance).

3. **Remaining `planned` rows (9 rows):**
   The 9 `GATE-115` cognitive-integration rows remain honestly marked `planned` until full
   multi-session qualification receipts are retained on clean `HEAD`.

## Consequences

- Zero ambiguous `censused` entries remain in `architecture/franken_imports.json` or
  `registries/IMPORTS.md`.
- Every row preserves its stable `IMP-*` identifier (zero renumbering, zero silent deletion).
- `scripts/architecture_registry_consistency.py` and `scripts/sheaf_audit.py` verify 1:1 parity
  between `architecture/franken_imports.json`, `registries/IMPORTS.md`, and the owning workspace
  crates.
- Qualification status remains `reference_implementation_unqualified` until clean-tree
  `scripts/qualify.sh` proof bundles are retained; design-transplant implementation is never
  conflated with release qualification.
