# Controlled Archive and Disaster-Recovery Rehearsals (`DOC-030`)

Retrievability and `protected` publication states require repeated executable proof, not one
successful upload (`DOC-030` / `fss-x4a.5.30`). This rehearsal is implemented and verified by
`scripts/archive_dr_rehearsal.py`, `tests/test_doc_030_archive_dr.py`, and
`scripts/e2e/doc_030_archive_dr_rehearsal.sh`.

## Rehearsed Disaster-Recovery & Fault Matrix

1. **Root-Last Publication & Retrievability Challenge** — Distinguishes `staged`, `visible`, `durable`, `replicated`, `protected`, and `retrievable`; promotes to `retrievable` only after exact readback challenge passes.
2. **Partial Replication Boundary** — Dropping even one replicated chunk prevents promotion past `durable`.
3. **Single-Object Loss -> Parity Reconstruction** — Recovers missing object from XOR parity and verifies exact SHA-256 digest equality (`restoredStateRoot == expectedStateRoot`).
4. **Primary Provider / Site Loss -> Fresh-Host Cold Restore** — Restores full custody graph onto an empty host from secondary replica with measured RPO (`0s`), RTO, and dated egress/GET cost (`price:archive-dr:2026-12`).
5. **Unrecoverable Multi-Object Loss** — Fails closed with `ERR-ARCHIVE-UNRECOVERABLE-RESIDUAL-LOSS-001` and exact `residualLossFraction` + lost chunk list (never claims silent recovery).
6. **Corrupt Manifest Refusal & v1 -> v2 Migration** — Corrupt or tampered manifests fail closed (`ERR-MANIFEST-CORRUPT-001`); legacy v1 manifests migrate deterministically to v2.
7. **Expired Credentials** — Fails closed (`ERR-ARCHIVE-CREDENTIAL-EXPIRED-001`) with zero secret bytes in diagnostics.
8. **Backlog Saturation** — Fails closed (`ERR-BACKLOG-SATURATED-001`) while preserving local custody and legal holds.
9. **Legal Hold Enforcement** — Blocks deletion closure targeting held digests (`ERR-LEGAL-HOLD-ACTIVE-001`).
10. **Cooperative Cancellation Drain** — Exits cleanly without partial root publication (`ERR-CANCELLED-DRAINED-001`).

## Operator Procedure

```bash
bash scripts/e2e/doc_030_archive_dr_rehearsal.sh --working-tree
```
