# Secure Signed Updates, Anti-Rollback, Provenance, Staged Activation, and Revocation (`DOC-045`)

This contract governs offline and online update verification, threshold signing, monotonic
anti-rollback, revocation/quarantine, generation fencing, and root-last activation (`DOC-045` /
`fss-x4a.5.45`), implemented and verified executably by `scripts/signed_updates_lifecycle.py` and
`scripts/e2e/doc_045_signed_updates.sh`.

## Trust Roots and Threshold Signing Policy

- Every update manifest commits content-addressed SHA-256 digests for binaries, `Cargo.lock`,
  SPDX SBOM, license inventory, immutable model packages, calibration, device compatibility,
  schemas/registries, and qualification receipts.
- Detached signatures use real **minisign (Ed25519)** verified against a threshold of distinct
  trusted signers (`>= 2`) **strictly separated from `builderIdentity`** (`FSS-191`).
- Mutable `"latest"` tags/versions are refused unconditionally (`ERR-MUTABLE-LATEST-FORBIDDEN-001`).
- Trusted-time validation enforces `notBeforeEpochS` and `expiresEpochS` with explicit clock
  uncertainty margins.

## Distinct Seven-State Root-Last Lifecycle

`downloaded` -> `staged` -> `visible` -> `durable` -> `active` -> `protected` -> `retrievable`
(plus `quarantined` and `uninstalled`).

Interrupting download, staging, migration, or power before the atomic `active_root.json` swap
leaves the previously active generation untouched.

## Anti-Rollback, Revocation, Generation Fencing, and Isolation

- A monotonic anti-rollback counter blocks replay of older generations unless an explicit emergency
  authorization digest is supplied—and **never** allows rolling back to a revoked/quarantined
  generation or revoked signing key.
- In-flight work pinned to generation `G` either drains on `G` or fails closed with
  `ERR-GENERATION-FENCED-001` / `ERR-GENERATION-QUARANTINED-001`.
- Update/migration/lab hooks fail closed if ambient production secrets are present in the process
  environment (`ERR-AMBIENT-PRODUCTION-SECRET-FORBIDDEN-001`).

## Verification Entrypoint

```bash
bash scripts/e2e/doc_045_signed_updates.sh --working-tree
```
