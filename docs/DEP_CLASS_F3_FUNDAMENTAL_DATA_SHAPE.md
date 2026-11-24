# `DEP-CLASS-F3` — Fundamental Rust Data-Shape Dependency Class Verification

- **Bead:** `fss-x4a.30.88.19` (`DEP-CLASS-F3`)
- **Machine Row:** `DEP-CLASS-F3` · name `fundamental-rust-data-shape` · admission `DEP-record-and-transitive-audit`
- **Verifier & Bundle Publisher:** `scripts/dep_class_f3_verifier.py`
- **Unit & Adversarial Suite:** `tests/test_dep_class_f3_fundamental_data_shape.py`
- **E2E Runner:** `scripts/e2e/dep_class_f3_fundamental_data_shape.sh`

## Verified Boundaries

| Check Family | Enforced Contract |
| --- | --- |
| Constitution, Registry & Mirror Row | Exact `DEP-CLASS-F3` JSON row + byte-identical §2.4 machine row + `DEP-FUND-001`/`DEP-EXCEPTION-001`/`DEP-CLOSURE-001` binding |
| Serde Non-Durable Boundary | `serdeDurableFormatAuthority == false`, `serde_may_not_define_durable_bytes == true`, zero `#[derive(Serialize/Deserialize)]` in `fss-ledger`/`fss-object`/`fss-publication` |
| Pending Owner Decision Honesty | Preserves `[pending_owner_decisions.fss-ndxis]` (`serde`/`serde_json`/`zmij`) explicitly without silent resolution |
| Zero Convenience/Framework Crates | Refuses `clap`/`axum`/`actix-web`/`sqlx`/`rusqlite`/`diesel`/`image`/`petgraph`/`candle-core`/`nom`/`reqwest` etc. and unadmitted direct `[exception_candidates]` |
| Active Negative Controls | 6 synthetic adversarial violations (`clap`, `axum`, direct `blake3`, durable `Serialize` derive, policy weakening, dropped `fss-ndxis`) |

## Replay

```bash
scripts/e2e/run.sh scripts/e2e/dep_class_f3_fundamental_data_shape.sh
```
