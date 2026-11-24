# `DEP-INV-006` — Exact Sibling Closure Verification

- **Bead:** `fss-x4a.30.88.11` (`DEP-INV-006`)
- **Authoritative Sources:** `DEPENDENCY_CONSTITUTION.md` and `docs/DEPENDENCY_CONSTITUTION.md`, `architecture/dependency_constitution.json`, `architecture/dependency_allowlist.toml`, `architecture/franken_imports.json`, `scripts/sibling_closure.py`
- **Verifier & Bundle Publisher:** `scripts/dep_inv_006_exact_sibling_closure_verifier.py`
- **Unit & Adversarial Suite:** `tests/test_dep_inv_006_exact_sibling_closure.py`
- **E2E Runner:** `scripts/e2e/dep_inv_006_exact_sibling_closure.sh`

## Normative Invariant

> Every release receipt names the exact clean revisions of Asupersync and each Franken-suite
> sibling incorporated into the build. A binary attributed to one FSS commit cannot silently
> contain mutable-path dependencies from another checkout.

## Verified Enforcement Boundaries

| Check Family | Verifier Coverage | Fail-Closed Codes |
| --- | --- | --- |
| Constitution & Mirror Parity | Byte-identical `DEPENDENCY_CONSTITUTION.md` mirrors, exact `DEP-INV-006` clauses, `lockedOfflineReleaseResolution`, `closedUniverse`, `in_house` family-to-project parity | `ERR-DEP-INV-006-MIRROR-DRIFT-001`, `ERR-DEP-INV-006-POLICY-001`, `ERR-DEP-INV-006-FAMILY-MISMATCH-001` |
| Deterministic Sibling Digest | Order-fixed `sibling_closure.compute_sibling_digest` wired into `scripts/qualify.sh` + `FSS_DSR_SIBLING_CLOSURE_DIGEST` + unique `architecture/franken_imports.json` records | `ERR-DEP-INV-006-DIGEST-NONDETERMINISTIC-001`, `ERR-DEP-INV-006-QUALIFY-UNWIRED-001`, `ERR-DEP-INV-006-DUPLICATE-IMPORT-001` |
| Mutable-Path & Patch Audit | Workspace root `Cargo.toml`, all `crates/*/Cargo.toml`, `Cargo.lock`, and live `cargo metadata --format-version 1 --locked --offline --all-features` | `ERR-DEP-INV-006-MUTABLE-PATH-001`, `ERR-DEP-INV-006-PATCH-ESCAPE-001`, `ERR-DEP-INV-006-FLOATING-GIT-001`, `ERR-DEP-INV-006-LOCK-FLOATING-GIT-001` |
| Active Negative Controls | 5 synthetic adversarial manifests/lockfiles proving every detector fires | `ERR-DEP-INV-006-NEG-CONTROL-BLIND-001` |
| Root-Last Bundle & Offline Verify | 6 secret-redacted files written atomically with `manifest.json` last, tamper & expiry detection | `verify-bundle` non-zero exit |

## Replay

```bash
scripts/e2e/run.sh scripts/e2e/dep_inv_006_exact_sibling_closure.sh
```
