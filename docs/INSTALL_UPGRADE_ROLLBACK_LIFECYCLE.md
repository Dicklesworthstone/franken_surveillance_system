# Install, Upgrade, Rollback, Uninstall, and Canary Lifecycle Qualification (`DOC-020`)

Build artifacts alone are not a release; lifecycle transitions are part of the user contract
(`DOC-020` / `fss-x4a.5.20`). This contract is executably qualified by
`scripts/install_lifecycle_qualify.py`, `tests/test_doc_020_install_lifecycle.py`, and
`scripts/e2e/doc_020_install_lifecycle.sh`.

## Covered Lifecycle Transitions

1. **Clean Install** — Verified 2-of-3 separated minisign (Ed25519) manifest, root-last activation, genesis custody creation (`schemaVersion=1`).
2. **Idempotent Same-Version Reinstall** — Exact manifest digest replay preserves root and custody digest; conflicting digest under the same generation fails closed (`ERR-REINSTALL-DIGEST-CONFLICT-001`).
3. **Non-Destructive Schema Upgrade (`v1 -> v2`)** — Appends custody migration record atomically after root activation; rejects schema downgrades without explicit compatibility floor.
4. **Interrupted Upgrade** — Mid-download, mid-stage, mid-migration, and pre-root-swap interruptions preserve the prior active generation and custody store intact.
5. **Canary Auto-Rollback** — Any SLO error-rate regression, privacy-mask violation, or coverage-witness loss triggers automatic rollback to the prior qualified generation and quarantines the regressed canary manifest digest.
6. **Compatible Rollback** — Requires explicit emergency authorization below the anti-rollback floor AND checks schema compatibility floor (`ERR-ROLLBACK-INCOMPATIBLE-SCHEMA-001` on violation).
7. **Uninstall (`preserve_data` vs `delete_data`)** — `preserve_data` removes runtime state while preserving `custody_data/ledger_custody.json`; `delete_data` requires an explicit dual-custody confirmation digest (`ERR-DELETE-CONFIRMATION-REQUIRED-001`) before removing custody bytes.

## Honest Platform Claim Boundary

Manifest/Ed25519 signature verification is exercised across all three claimed release tuples
(`linux-x86_64`, `darwin-arm64`, `windows-x86_64`). Live host lifecycle execution is verified on
the active Linux `linux-x86_64` host; live native execution on `darwin-arm64` and `windows-x86_64`
is explicitly reported as `native_host_unconfigured` until controlled DSR macOS/Windows hosts are
provisioned (`INT-DSR-001` / `INT-DSR-003`).

## Verification Entrypoint

```bash
bash scripts/e2e/doc_020_install_lifecycle.sh --working-tree
```
