# `DEP-CLASS-F2` — Franken-Suite Dependency Class Verification

- **Bead:** `fss-x4a.30.88.18` (`DEP-CLASS-F2`)
- **Machine Row:** `DEP-CLASS-F2` · name `franken-suite` · admission `per-mechanism-import-gate`
- **Verifier & Bundle Publisher:** `scripts/dep_class_f2_verifier.py`
- **Unit & Adversarial Suite:** `tests/test_dep_class_f2_franken_suite.py`
- **E2E Runner:** `scripts/e2e/dep_class_f2_franken_suite.sh`

## Verified Boundaries

| Check Family | Enforced Contract |
| --- | --- |
| Constitution & Mirror Row | Exact `DEP-CLASS-F2` JSON row + byte-identical §2.3 machine row + `DEP-OWNED-001` binding |
| Bijective Allowlist Families | `[in_house].allowed_families` == union of `[in_house.projects]` across all 10 Franken-suite families |
| Per-Mechanism Import Gates | Every `IMP-*` row carries unique ID, `INT-*` gate, owner, substitute prohibition, reference model, and failure boundary |
| Zero Unadmitted Direct Crates & Zero PyO3 | Refuses any direct workspace Cargo dependency on a non-production-admitted Franken-suite crate and refuses `pyo3`/`cpython` bridges |
| Active Negative Controls | 6 synthetic adversarial violations (duplicate ID, missing gate, hollow record, allowlist mismatch, `pyo3` leak, unadmitted direct `fsqlite-core`) |

## Replay

```bash
scripts/e2e/run.sh scripts/e2e/dep_class_f2_franken_suite.sh
```
