# Graph-Complete Deletion, Cryptographic Erasure vs Expiry/Unknown Copies & Backup Non-Resurrection (`DOC-046`)

`DOC-046` (`fss-x4a.5.46`) proves that `"deleted"` is never collapsed into one boolean:
local unlink, remote confirmed deletion, scheduled vs observed provider expiry, witnessed
cryptographic erasure, replica lag, legal hold, offline/unreachable archive, and unknown
third-party copies remain orthogonal per-node outcomes, executed and verified by
`scripts/doc_046_erasure_proof.py`, `tests/test_doc_046_erasure_proof.py`, and
`scripts/e2e/doc_046_erasure_proof.sh`.

## Verified Invariants

1. **All 12 Registered Edge Classes + Cycle Termination** — Traverses `source_to_derivative`, `derivative_to_index`, `derivative_to_embedding`, `derivative_to_model_cache`, `derivative_to_context_cache`, `derivative_to_report`, `report_to_bundle`, `source_to_atp_replica`, `source_to_archive`, `archive_to_backup`, `ciphertext_to_key`, and `node_to_audit_metadata` with deterministic cycle detection.
2. **Graph-Root Revalidation Against Concurrent Derivatives** — Any concurrent derivative added between `prepare` and `execute` fails closed (`ERR-GRAPH-ROOT-DRIFT-NEW-DERIVATIVE-001`).
3. **Shared-Key Protection & Rotation** — Refuses destroying keys shared by uninvolved nodes until those nodes are rotated onto a fresh key generation.
4. **Crash at Every Transition Stage + Idempotent Resume** — Injects crashes across all 6 stages (`prepared`, `tombstoned`, `unlinked`, `key_destroyed`, `index_rebuilt`, `closure_root_published`) with zero premature closure-root publication.
5. **Derived Index Rebuild & Restored-Backup Non-Resurrection** — Rebuilding derived indexes excludes all tombstoned digests; restoring a pre-deletion backup suppresses resurrection (`resurrectedCount == 0`).
6. **Cross-Profile Parity** — Export-then-delete + offline archive + delayed provider expiry produce identical closure roots across all 5 deployment profiles (`edge-lite`, `edge-gpu`, `split-gpu`, `archive-only`, `lab`).

## Verification Entrypoint

```bash
bash scripts/e2e/doc_046_erasure_proof.sh --working-tree
```
