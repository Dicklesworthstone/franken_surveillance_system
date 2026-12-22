# Retention Lattice Across Data Class, Subject, Purpose, Holds, Replicas & Derived State (`DOC-060`)

Retention in Franken Surveillance System is an ordered **retention lattice**, never a flat duration
table (`DOC-060` / `fss-x4a.5.60`), implemented and verified by `scripts/retention_lattice.py`,
`tests/test_doc_060_retention_lattice.py`, and `scripts/e2e/doc_060_retention_lattice.sh`.

## Algebraic Lattice Laws

1. **Meet (`⊓`) on Restrictive Bounds:** Data class (`P0`–`P5`), subject role (`owner`, `resident`, `guest`, `bystander`, `child`), consent revocation, and jurisdiction caps compose by meet (minimum TTL cap, intersection of allowed readers/purposes, highest privacy sensitivity class). Composition is commutative, associative, and idempotent.
2. **Hold Preservation Floor (Non-Expanding):** Legal and insurance holds apply a preservation floor on expiration time while **never** expanding readers, purposes, or export permissions.
3. **Derived-Data Ceiling:** Derived objects, caches, embeddings, model state, and reports cannot outlive or expand reader exposure beyond their source unless an explicit authorized minimal-audit contract applies.
4. **Prospective Policy Migration:** New policy generations apply prospectively without mutating historical `RetentionDecision` digests.
5. **Privacy Qualification Auditor:** Explicitly catches over-retention, under-retention violating a hold, access expansion, and post-tombstone resurrection while distinguishing scheduled provider expiration obligations honestly.

## Verification Entrypoint

```bash
bash scripts/e2e/doc_060_retention_lattice.sh --working-tree
```
