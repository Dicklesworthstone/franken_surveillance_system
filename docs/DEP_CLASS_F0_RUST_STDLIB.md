# `DEP-CLASS-F0` — Rust Language and Standard Library Verification

- **Bead:** `fss-x4a.30.88.16` (`DEP-CLASS-F0`)
- **Machine Row:** `DEP-CLASS-F0` · name `rust-language-and-stdlib` · admission `constitutional`
- **Verifier & Bundle Publisher:** `scripts/dep_class_f0_verifier.py`
- **Unit & Adversarial Suite:** `tests/test_dep_class_f0_rust_stdlib.py`
- **E2E Runner:** `scripts/e2e/dep_class_f0_rust_stdlib.sh`

## Verified Boundaries

| Check Family | Enforced Contract |
| --- | --- |
| Constitution & Mirror Row | Exact `DEP-CLASS-F0` JSON row + byte-identical `DEPENDENCY_CONSTITUTION.md` §2.1 machine row |
| Single-Sourced Nightly Pin | `rust-toolchain.toml` vs `architecture/local_qualification.toml` `[toolchain]` vs live `rustc -Vv` release/commit/date/host-triple + zero legacy `rust-toolchain` |
| Rust 2024 & Unsafe Prohibition | Workspace & all 22 member crates enforce Rust 2024 edition and `#![forbid(unsafe_code)]` |
| Unstable Feature Accounting | Every `#![feature(...)]` under `crates/` must be registered per-file in `architecture/unstable_features.toml`; zero `-Z` flags in `.cargo/config*` |
| Active Negative Controls | 6 synthetic adversarial violations (`stable` channel, legacy override, rustc drift, edition 2021, unrecorded feature, `-Z` flag) |

## Replay

```bash
scripts/e2e/run.sh scripts/e2e/dep_class_f0_rust_stdlib.sh
```
