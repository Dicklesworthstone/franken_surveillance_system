# Graph-Complete Export, Deletion, Legal Hold, Cryptographic Erasure & Transparency (`DOC-012`)

Deletion and export are semantic graph operations spanning all nine artifact classes—`source`,
`rendition`, `model_artifact`, `graph_node`, `archive_chunk`, `report`, `cache`, `handoff`, and
`support_bundle` (`DOC-012` / `fss-x4a.5.12`).

## First-Party Rust & Executable Proof Bindings

- Local graph-complete deletion closure, holds, retention, and review expiry:
  `crates/fss-reference/src/deletion.rs` (`plan.rs`, `walk.rs`, `holds.rs`, `retention.rs`, `commit.rs`, `scope.rs`),
  `crates/fss-reference/tests/source_deletion_closure_contract.rs`,
  `crates/fss-reference/tests/deletion_audit_role_contract.rs`,
  `crates/fss-cli/tests/deletion_scope_cli_contract.rs`,
  `crates/fss-cli/tests/raw_export_privacy_cli_contract.rs`.
- Complete 9-class cryptographic-erasure key-reachability, honest-irreversibility, and transparency-query verifier:
  `scripts/graph_complete_erasure_transparency.py`,
  `tests/test_doc_012_graph_erasure.py`,
  `scripts/e2e/doc_012_graph_complete_erasure.sh`.

## Cryptographic-Erasure & Honest-Irreversibility Contract

Every reachable node carries an explicit orthogonal outcome:
`local_logical_physical_deleted`, `remote_confirmed_deleted`, `provider_expiration_scheduled`,
`provider_expiration_observed`, `cryptographic_erasure_verified`, `replica_lag_pending`,
`legal_hold_blocked`, `unreachable_replica_unknown`, or `unknown_third_party_copy`.

- Shared keys covering any uninvolved node outside the deletion closure fail closed
  (`ERR-SHARED-KEY-REENCRYPTION-REQUIRED-001`) until re-encrypted onto a fresh key generation.
- Any plaintext residual, unencrypted copy, lagging/unreachable replica, unconfirmed provider
  expiry, active legal hold, or unknown third-party copy disqualifies a cryptographic-erasure
  claim (`ERR-CRYPTOGRAPHIC-ERASURE-UNPROVEN-001`).

## Verification Entrypoint

```bash
bash scripts/e2e/doc_012_graph_complete_erasure.sh --working-tree
```
