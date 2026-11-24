# `INT-FMCP-001` Complete `fastmcp_rust` Integration Admission Gate (`fss-x4a.27.56.10`)

This document specifies the aggregate integration admission gate, frozen-fence composition check, production-closure verification, root-last proof bundle, and explicit claim boundary for **`INT-FMCP-001`** (`fss-x4a.27.56.10`).

## Exact registered member set (`architecture/franken_imports.json`)

| Member ID | Bead ID | Owner | Mode |
| :--- | :--- | :--- | :--- |
| `IMP-FMCP-BOUNDARY-001` | `fss-x4a.27.27` | `fss-mcp` | direct dependency after transport qualification |
| `IMP-FMCP-REQUEST-001` | `fss-x4a.27.28` | `fss-mcp` | direct dependency after transport qualification |

## Owning artifacts

- Aggregate gate synthesizer & standalone bundle verifier: [`scripts/int_fmcp_001_qualification.py`](../scripts/int_fmcp_001_qualification.py)
- Membership, composition, partial-member, tamper, expiry, and fault-matrix suite: [`tests/test_int_fmcp_001_qualification.py`](../tests/test_int_fmcp_001_qualification.py)
- End-to-end qualification entrypoint: [`scripts/e2e/int_fmcp_001_qualification.sh`](../scripts/e2e/int_fmcp_001_qualification.sh)

## Composition & closure guarantees

- **Single immutable fence:** pins FSS HEAD, `rust-toolchain.toml`, `Cargo.lock`, `architecture/franken_imports.json`, `registries/{AGENT_OPERATIONS,SCHEMAS,OPERATION_COSTS}.md`, and pinned upstream `fastmcp_rust` revision `7f6c8302bd90cdc4f7610726c6ae49017d5b02f0`.
- **Live member composition:** executes both `imp_fmcp_boundary_001_qualification.py` and `imp_fmcp_request_001_qualification.py` at the identical frozen fence and verifies first-party symbol composition across `mcp_escape_guard.rs`, `mcp_region.rs`, `mcp_task.rs`, and `envelope_dispatch.rs`.
- **Production release closure:** verifies Rust 2024, Asupersync-only (zero `tokio`), `#![forbid(unsafe_code)]`, zero unadmitted `fastmcp` Cargo dependencies, plus live `architecture_registry_consistency.py`, `lab_oracle_absence.py`, and `foreign_model_runtime_absence.py`.
- **13 adversarial & partial-member fault modes:** rejects dirty closure, missing/duplicate/wrong-owner members, partial-member failure, fence drift, unavailable sibling (typed `unavailable`), sibling commit drift, unsafe/tokio leaks, cross-member escape/detached bypass, resource pressure, cooperative cancel (no pass root), and corrupt receipts.

## Replay

```sh
scripts/e2e/run.sh scripts/e2e/int_fmcp_001_qualification.sh
```

## Explicit claim boundary (No-Claim)

Passing `INT-FMCP-001` admits only `IMP-FMCP-BOUNDARY-001` and `IMP-FMCP-REQUEST-001` for `fss-mcp` at the pinned closure and validity window. It does **not** admit all of `fastmcp_rust`, activate unqualified remote network transports, or grant deployment/release authority.
