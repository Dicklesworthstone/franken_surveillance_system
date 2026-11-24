# `IMP-FMCP-REQUEST-001` Admission Qualification (`fss-x4a.27.28`)

This document specifies the admission contract, root-last proof bundle, fault matrix, lifecycle transitions, and explicit claim boundary for **`IMP-FMCP-REQUEST-001`** (`fastmcp_rust`: one request-owned region with bounded cancellation, progress, output commitment, and cleanup semantics; owner `fss-mcp`; gate `INT-FMCP-001`).

## Owning artifacts

- Qualification synthesizer & standalone verifier: [`scripts/imp_fmcp_request_001_qualification.py`](../scripts/imp_fmcp_request_001_qualification.py)
- Unit, tamper, expiry, unavailable-sibling, and fault-mode tests: [`tests/test_imp_fmcp_request_001_qualification.py`](../tests/test_imp_fmcp_request_001_qualification.py)
- End-to-end qualification entrypoint: [`scripts/e2e/imp_fmcp_request_001_qualification.sh`](../scripts/e2e/imp_fmcp_request_001_qualification.sh)

## First-party ownership & verified boundaries

- **Pinned upstream revision:** `fastmcp_rust` at `7f6c8302bd90cdc4f7610726c6ae49017d5b02f0` (absent sibling reports typed `unavailable` and refuses pass).
- **Production crate absence:** verifies zero unadmitted `fastmcp` entries in workspace `Cargo.toml` manifests; all production behavior is owned by first-party pure-Rust `#![forbid(unsafe_code)]` modules (`crates/fss-cli/src/mcp_region.rs`, `crates/fss-runtime/src/mcp_task.rs`, `crates/fss-cli/src/envelope_dispatch.rs`, `crates/fss-cli/src/protocol_taint.rs`, `crates/fss-cli/src/bin/fss-mcp.rs`, `crates/fss-cli/src/bin/fss_mcp/server.rs`).
- **Traced first-party suites:** request-owned MCP regions (`fss-x4a.25.2`, `scripts/e2e/fss_177_mcp_request_regions.sh`), durable MCP task projection (`fss-x4a.25.3`, `scripts/e2e/fss_178_durable_mcp_task_projection.sh`), universal envelope dispatch (`fss-x4a.24.42`, `scripts/e2e/fss_242_universal_envelope_dispatch.sh`), and Lean 4 `FORMAL-008` (`Formal008CancellationNoUncommittedPublish.lean`).
- **Forbidden substitutes & failure boundary:** rejects detached handler work, timeout-as-drop, transport ACK treated as application completion, mid-object output truncation, stale generations, and enabling transport profiles with weaker live cancellation without explicit degradation/disable.
- **Lifecycle:** documents and verifies activation (gated on `INT-FMCP-001`), incompatibility (`ERR-AGENT-PROTOCOL-001`), atomic rollback to prior first-party stdio generation, and clean deactivation preserving CLI parity.

## Replay

```sh
scripts/e2e/run.sh scripts/e2e/imp_fmcp_request_001_qualification.sh
```

## Explicit claim boundary (No-Claim)

This admission proof verifies the `IMP-FMCP-REQUEST-001` mechanism boundary and first-party request-region surface. It does **not** activate unqualified network transports, add an unadmitted `fastmcp_rust` Cargo dependency, or claim full `INT-FMCP-001` completion prior to `IMP-FMCP-001` (`fss-x4a.27.27`) qualification.
