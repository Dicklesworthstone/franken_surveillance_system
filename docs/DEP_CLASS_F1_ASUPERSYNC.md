# `DEP-CLASS-F1` — Asupersync Dependency Class Verification

- **Bead:** `fss-x4a.30.88.17` (`DEP-CLASS-F1`)
- **Machine Row:** `DEP-CLASS-F1` · name `asupersync` · admission `INT-AS-001`
- **Verifier & Bundle Publisher:** `scripts/dep_class_f1_verifier.py`
- **Unit & Adversarial Suite:** `tests/test_dep_class_f1_asupersync.py`
- **E2E Runner:** `scripts/e2e/dep_class_f1_asupersync.sh`

## Verified Boundaries

| Check Family | Enforced Contract |
| --- | --- |
| Constitution, Registry & Import Crosswalk | Exact `DEP-CLASS-F1` JSON row + §2.2 machine row + `asupersync-only` policy + `DEP-OWNED-001` binding + all 5 `IMP-AS-*` rows gated on `INT-AS-001` |
| Exact Pin & Default Features Off | `crates/fss-runtime/Cargo.toml` pins `asupersync` to `=0.7.0` with `default-features = false`. The [Rust admission tests](../crates/fss-runtime/tests/asupersync_admission_contract.rs) check the checksum on that exact package and the owner, gate and status of each cancellation, laboratory and region import. |
| Zero Rival Async Runtimes | Zero `tokio`/`async-std`/`smol`/`glommio`/`monoio`/`actix-rt`/`futures-executor`/`rayon`/`embassy-executor` in `cargo metadata` or production Rust sources |
| Explicit Non-Ambient Runtime Surfaces | `fss-runtime` enforces `#![forbid(unsafe_code)]`, `AuthorityCx`, `CancelOutcome`, `ObligationTerminal`, and zero `Cx::current()` ambient lookups |
| Active Negative Controls | 6 synthetic adversarial violations (`tokio` metadata, `rayon` metadata, `default-features = true`, `use tokio::`, `Cx::current()`, wrong gate) |

## Replay

```bash
scripts/e2e/run.sh scripts/e2e/dep_class_f1_asupersync.sh
```
