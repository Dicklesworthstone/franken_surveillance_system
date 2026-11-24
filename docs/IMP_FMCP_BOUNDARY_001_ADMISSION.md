# `IMP-FMCP-BOUNDARY-001` Admission Qualification (`fss-x4a.27.27`)

This document specifies the admission contract, root-last proof bundle, fault matrix, lifecycle transitions, and explicit claim boundary for **`IMP-FMCP-BOUNDARY-001`** (`fastmcp_rust`: bounded capability-scoped MCP presentation with request-owned child work; owner `fss-mcp`; gate `INT-FMCP-001`).

## Owning artifacts

- Qualification synthesizer & standalone verifier: [`scripts/imp_fmcp_boundary_001_qualification.py`](../scripts/imp_fmcp_boundary_001_qualification.py)
- Unit, tamper, expiry, unavailable-sibling, and fault-mode tests: [`tests/test_imp_fmcp_boundary_001_qualification.py`](../tests/test_imp_fmcp_boundary_001_qualification.py)
- End-to-end qualification entrypoint: [`scripts/e2e/imp_fmcp_boundary_001_qualification.sh`](../scripts/e2e/imp_fmcp_boundary_001_qualification.sh)

## First-party ownership & verified boundaries

- **Pinned upstream revision:** `fastmcp_rust` at `7f6c8302bd90cdc4f7610726c6ae49017d5b02f0` (absent sibling reports typed `unavailable` and refuses pass).
- **Production crate absence:** verifies zero unadmitted `fastmcp` entries in workspace `Cargo.toml` manifests; all production behavior is owned by first-party pure-Rust `#![forbid(unsafe_code)]` modules (`crates/fss-runtime/src/mcp_escape_guard.rs`, `crates/fss-cli/src/mcp_region.rs`, `crates/fss-runtime/src/mcp_task.rs`, `crates/fss-cli/src/protocol_taint.rs`, `crates/fss-cli/src/crosswalk.rs`, `crates/fss-cli/src/bin/fss-mcp.rs`, `crates/fss-cli/src/bin/fss_mcp/server.rs`).
- **Closed-world capability boundary:** enforces the exact 14 registered `fss/1` AOP operations, all 3 registered escape-guard digest domains (`SCHEMA-DOMAIN-MCP-ESCAPE-{POLICY,DECISION,AUDIT}-001`), and zero generic shell/SQL/vendor-method/codec/model/drone/filesystem escape tools.
- **Transport cancellation boundary:** remote transports with narrower live-cancellation guarantees remain explicitly disabled/degraded until separately qualified.

## Replay

```sh
scripts/e2e/run.sh scripts/e2e/imp_fmcp_boundary_001_qualification.sh
```

## Explicit claim boundary (No-Claim)

This admission proof verifies the `IMP-FMCP-BOUNDARY-001` mechanism boundary and first-party closed-world MCP surface. It does **not** activate unqualified network transports, add an unadmitted `fastmcp_rust` Cargo dependency, or substitute for the aggregate `INT-FMCP-001` gate synthesis (`fss-x4a.27.56.10`).
