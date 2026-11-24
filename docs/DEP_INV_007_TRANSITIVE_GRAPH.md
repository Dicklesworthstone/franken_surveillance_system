# `DEP-INV-007` — Transitive Dependency Graph Closure Verification

- **Bead:** `fss-x4a.30.88.12` (`DEP-INV-007`)
- **Authoritative Sources:** `DEPENDENCY_CONSTITUTION.md` and `docs/DEPENDENCY_CONSTITUTION.md`, `architecture/dependency_constitution.json`, `architecture/dependency_allowlist.toml`, `Cargo.lock`, live `cargo metadata --format-version 1 --locked --offline --all-features`
- **Verifier & Bundle Publisher:** `scripts/dep_inv_007_transitive_graph_verifier.py`
- **Unit & Adversarial Suite:** `tests/test_dep_inv_007_transitive_graph.py`
- **E2E Runner:** `scripts/e2e/dep_inv_007_transitive_graph.sh`

## Normative Invariant

> Direct-dependency approval is insufficient. `cargo metadata --locked --offline` is converted
> into a canonical dependency closure. New packages, default-feature changes, license changes,
> build scripts, proc macros, native links, runtime implementations, and unsafe-code surfaces
> fail the dependency gate until reviewed.

## Verified Enforcement Boundaries

| Check Family | Verifier Coverage | Fail-Closed Codes |
| --- | --- | --- |
| Constitution & Mirror Parity | Byte-identical `DEPENDENCY_CONSTITUTION.md` mirrors, exact `DEP-INV-007` wording, `closedUniverse`, `transitive_closure_must_be_censused` | `ERR-DEP-INV-007-MIRROR-DRIFT-001`, `ERR-DEP-INV-007-ALLOWLIST-POLICY-001` |
| Canonical Transitive Closure Census | Exact `Cargo.lock` == `cargo metadata --locked --offline --all-features` package parity, enabled features, licenses (zero `NOASSERTION`), build scripts, proc macros, native links, forbidden runtimes | `ERR-DEP-INV-007-LOCK-METADATA-MISMATCH-001`, `ERR-DEP-INV-007-FORBIDDEN-TRANSITIVE-001`, `ERR-DEP-INV-007-LICENSE-MISSING-001`, `ERR-DEP-INV-007-FORBIDDEN-NATIVE-LINK-001` |
| Workspace Unsafe-Code Surface | Every workspace crate root (`crates/*/src/lib.rs`) carries `#![forbid(unsafe_code)]` | `ERR-DEP-INV-007-WORKSPACE-UNSAFE-SURFACE-001` |
| 4-Leg Provenance Cross-Check | Synthesizes SPDX-2.3 SBOM + `fss.license_inventory.v1` and verifies agreement via `scripts/sbom_crosscheck.py`, plus live `dependency_closure_scanner.py`, `dependency_constitution_checker.py`, `dependency_registry_checker.py` | `ERR-DEP-INV-007-SBOM-CROSSCHECK-001`, `ERR-DEP-INV-007-SUBGATE-FAILED-001` |
| Active Negative Controls | 7 adversarial mutations (hidden `tokio`, `NOASSERTION` license, `links="ffmpeg"`, default-feature expansion, unreviewed `build.rs`, unreviewed `proc-macro`, lock/metadata mismatch) | `ERR-DEP-INV-007-NEG-CONTROL-BLIND-001` |

## Replay

```bash
scripts/e2e/run.sh scripts/e2e/dep_inv_007_transitive_graph.sh
```
