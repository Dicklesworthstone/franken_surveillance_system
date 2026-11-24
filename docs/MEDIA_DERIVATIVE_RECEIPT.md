# MediaDerivativeReceipt Lineage & Store (`DOC-041`)

`crates/fss-core/src/media_derivative.rs` implements the canonical `MediaDerivativeReceipt` and root-last `MediaDerivativeStore` defined by `DATA_FORMATS.md` §18 and `DOC-041` (`fss-x4a.5.41`).

## Core Guarantees

- **Source vs. Derivative Distinction (`INV-003`, `INV-010`):** Every receipt requires `ProvenanceClass::Derived` and reports `may_claim_source_evidence() == false`, `grants_effect_authority() == false`, and `certifies_physical_absence() == false`.
- **Distinct Artifact Roles:** Thumbnails, live proxies, VLM frame sequences, model tensor inputs, operator clips, and redacted exports yield distinct canonical receipt digests even on identical payload bytes.
- **Retained Source or Policy-Authorized Ephemeral Omission:** Every receipt binds either exact retained source anchors/capsules/packet-AU maps/byte spans/frame ranges (`SourceCustodyLink::RetainedSource`) or an explicit `SourceCustodyLink::IntentionalOmission` with policy digest and authorizing principal.
- **Acyclic Composable Transformation DAG:** Multi-hop derivatives (`verify_composition_from`) retain parent intermediate digests, never erase redaction boundaries or lossy/concealment/nondeterminism flags, and inherit legal holds.
- **Root-Last Publication & Crash Containment:** `stage_derivative_bytes` keeps raw bytes strictly invisible until `publish_receipt_root` verifies digest equality and seals the root. Orphaned staged bytes from a crash between byte write and root seal are never exposed and are purged via `recover_purge_orphaned_staged_bytes`.
- **Mask-Before-Egress (`INV-054`):** `verify_mask_before_egress` rejects unredacted owner-local derivatives (`UnredactedEgressRefused`) and older mask generations (`StalePrivacyMask`).
- **Atomic Graph-Complete Deletion:** `delete_scope_graph_complete` walks the full transitive descendant closure, refuses atomically if any node has `legal_hold_active == true`, and otherwise purges bytes while preserving tombstones.

## Registered Digest Domains

- `SCHEMA-DOMAIN-MEDIA-DERIVATIVE-RECEIPT-001` (`fss.media_derivative_receipt.v1`)
- `SCHEMA-DOMAIN-MEDIA-DERIVATIVE-AUDIT-001` (`fss.media_derivative_store_audit.v1`)

## Qualification & Reproduction

```bash
scripts/e2e/run.sh scripts/e2e/doc_041_media_derivative_receipt.sh
```
