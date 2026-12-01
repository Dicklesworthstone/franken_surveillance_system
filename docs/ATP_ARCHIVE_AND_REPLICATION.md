# ATP archive, replication, repair, and retrievability plane

**Document class:** normative transfer architecture
**Revision:** 1
**Date:** 2026-08-31
**Schema:** [`../schemas/transfer_receipt.v1.json`](../schemas/transfer_receipt.v1.json)

## 1. ATP's role

Asupersync Transfer Protocol (ATP) is FSS's bulk immutable object-graph movement plane. It transports:

- source media and derivatives;
- evidence/event/export bundles;
- authority checkpoints and delta ranges;
- graph/search/model/calibration/twin generations;
- replay corpora and crashpacks;
- model packages and repair symbols;
- release/proof artifacts.

ATP is **not** the effect transport for PTZ, alerts, deletion authorization, model activation, or any non-idempotent mutation. Those use semantic effect protocols with fencing and reconciliation.

## 2. Object graph

A transfer root names a manifest. The manifest names child objects, which may name chunks and repair symbols. Identities are domain-separated content digests over canonical bytes and metadata. The receiver verifies:

- manifest schema/version/limits;
- every object digest;
- parent-child closure;
- encryption/authentication metadata;
- expected source and destination policy;
- post-repair reconstructed digest;
- root identity.

Publication occurs only after complete verification.

## 3. Chunking and layouts

Chunking policy depends on object family and workload, not one global constant. The policy considers:

- camera segment/keyframe boundaries;
- object-store operation cost;
- local filesystem alignment and cache behavior;
- resume granularity;
- RaptorQ symbol size and loss model;
- deduplication value and privacy leakage;
- retrieval pattern;
- maximum verification memory.

Content-defined chunking is not automatically superior; stable media/container boundaries can preserve streaming semantics and reduce metadata.

## 4. Transfer lifecycle

```text
Planned
→ Reserved
→ ManifestVerified
→ Fetching
→ Staged
→ ObjectVerified
→ GraphClosed
→ RootPublished
→ RetrievabilityVerified
→ Complete
```

Cancellation drains in-flight paths and leaves a resumable journal. A transfer can also terminate `Failed`, `Cancelled`, or `Indeterminate` with exact obligations.

## 5. Multipath and hedging

Path candidates can include local disk, LAN peer, cloud providers, and repair sources. A transfer brain may race/hedge paths based on measured latency, throughput, cost, failure, and pressure. Losing paths are cancelled and drained; they cannot leak sockets, temporary objects, or billing work.

Adaptive choice is clamped by integrity, privacy, residency, and cost policies. It cannot choose an unauthorized replica because it is faster.

## 6. RaptorQ and repair

Repair symbols are immutable children tied to an exact object generation. Adaptive repair overhead uses a safe baseline plus shadow-measured policy; it never claims recovered data until the reconstructed canonical digest matches.

Repair lifecycle:

1. detect missing/corrupt symbols;
2. plan immutable repair against a sealed root;
3. acquire repair lease/fence;
4. stage reconstruction;
5. verify reconstructed canonical digest;
6. publish repaired replica/object root;
7. refresh repair symbols only after source object durability;
8. record decode and custody evidence.

Stale repair symbols or changed source generations fail closed.

## 7. Provider adapters

FSS owns narrow object protocols rather than linking broad cloud SDKs. An adapter provides bounded operations such as:

- create/abort multipart upload;
- put/get ranged object;
- list exact manifest prefix with continuation;
- head/verify metadata;
- conditional publish/copy;
- delete exact object generation.

Credentials are capability-scoped and never enter manifests or transfer receipts. Provider-specific behavior is isolated below common object semantics.

## 8. Archive states

An archive object progresses through distinct states:

```text
local_staged
local_durable
remote_staged
remote_children_verified
remote_root_published
replication_policy_satisfied
retrievability_sample_passed
```

“Uploaded” is not synonymous with archived. Policy can require multiple independent providers/failure domains.

## 9. Proof of retrievability

FSS periodically samples retained object graphs using deterministic or unpredictable policy as appropriate. A proof records:

- object/root and replica generation;
- challenge/sample identity;
- requested byte/symbol ranges;
- expected and observed digests;
- latency/cost;
- provider/path;
- result and repair action.

A failed sample schedules repair/re-replication and changes readiness. It is never silently ignored.

## 10. Deletion closure

Deletion is graph-complete. A deletion plan enumerates:

- source/derivative chunks and manifests;
- repair symbols;
- local/remote replicas;
- indexes, embeddings, graph relations, caches;
- transfer journals and staging objects;
- exported bundles under FSS custody;
- retained tombstone/audit records allowed by policy.

Apply revalidates the basis root and authorization, deletes children according to provider semantics, publishes a tombstone root, and verifies unreachability. Unknown external copies are reported rather than falsely claimed deleted.

## 11. Cost-aware planning

The planner estimates storage, Class A/B operations, retrieval, egress, repair overhead, and minimum retention. Pricing is an input manifest with date/source, not code constants. A plan can choose object size, provider, replication, and scrub cadence, but hard durability/privacy constraints dominate cost.

## 12. Admission tests

- corruption, truncation, duplicate, reorder, and symbol-loss campaigns;
- process death at every lifecycle transition;
- resume with stale journal and changed destination generation;
- multipath winner/loser drain;
- provider eventual-consistency and partial-list fixtures;
- multipart orphan cleanup;
- post-repair digest mismatch refusal;
- local/remote root-last visibility;
- retrievability failure and repair loop;
- graph-complete deletion with hidden-reference adversarial corpus;
- credential/tenant capability noninterference;
- same-binary chunk/repair policy experiments;
- full reconstruction from manifests on an independent implementation.

## 13. Reconciled lifecycle registry and reference implementation (`fss-x4a.13.31`)

The three ATP lifecycle layers (semantic transfer `atp.semantic.*`, archive publication
`atp.archive.*` plus archive-object custody `atp.archive_object.*`, and multipath transport path
`atp.path.*`) and the exhaustive crosswalk for cross-document/legacy spellings (`ManifestVerified`,
`ManifestValidated`, `PathsDiscovered`, `ChildrenScheduled`, `ChildVerified`, `ObjectVerified`,
`GraphClosureVerified`, `ExposureReady`, `RootPublished`, `ReplicaQualified`,
`RetrievabilityVerified`) are registered in [`../architecture/atp_lifecycles.json`](../architecture/atp_lifecycles.json)
and [`../registries/ATP_LIFECYCLES.md`](../registries/ATP_LIFECYCLES.md).

The deterministic safe-Rust reference reducers, crosswalk resolver, and append-only checksummed
resumable journal live in `crates/fss-object/src/atp_lifecycle/` with contract and
`RemoteProviderSimulator`-integrated fault tests in `crates/fss-object/tests/atp_lifecycle_contract.rs`
and E2E runner script `scripts/e2e/fss_atp_lifecycles.sh`. This reference contract proves
in-process state transitions, refusals, crash-cut resume equivalence, path draining, and simulated
remote-provider fault behavior; it does not claim live network transport, physical RaptorQ coding,
or full `GATE-040` / `WP-070` closure.

## 14. Offline pack replication and disaster recovery

Two separately retained pins support different recovery operations.

| Pin | Where to obtain it | What it binds |
| --- | --- | --- |
| `root_record_digest` | Run `fss archive pin-root` against the trusted source pack store. | The exact live catalog descriptor, including generation, root and attached metadata. |
| `manifest_digest` | Retain the cold archive publication receipt independently of the mirror. | The cold manifest and its declared ciphertext, pack and key identities. |

### Check a catalog root after losing the source

```sh
fss archive pin-root --root "$SOURCE_STORE" --root-id "$ROOT_ID" --json
fss archive verify-replica --root "$REPLICA_STORE" --root-id "$ROOT_ID" \
  --expected-record "$ROOT_RECORD_PIN" --json
```

The second command uses only the replica and the saved pin. It acquires a shared lock and checks the catalog, deletion history, pack inventory and selected bytes with read-only file handles. The reported object and payload counts cover the selected closure. A larger store may require an explicit `--max-read-bytes` allowance for the inventory. Both commands refuse a concurrent writer or incomplete history.

A storage owner with authority over both locations can use `PackStore::replicate_root_to` to copy one pinned root. It stages children, re-reads the closure from the destination and publishes the descriptor last. Repeating a successful transfer verifies the existing copy. Embedded media frame deletions apply in both stores.

### Recover an encrypted pack offline

Start with an encrypted FSEP pack and its cold manifest. Supply an existing private mirror directory. Keep the manifest pin and recovery keys independently.

```sh
fss-archive mirror-sealed --manifest "$COLD_MANIFEST" \
  --expected-manifest "$MANIFEST_PIN" --ciphertext "$ENCRYPTED_PACK" --to-dir "$MIRROR"
```

The report names the ciphertext and manifest files in the mirror. The mirror can be created without decryption keys. To recover the plaintext after losing the source, use those filenames, the saved pin, the matching wrapped-key catalog and the vault holding the key-encryption key.

```sh
fss archive restore --manifest-file "$MIRROR/$MANIFEST_FILE" \
  --expected-manifest "$MANIFEST_PIN" --enc-file "$MIRROR/$CIPHERTEXT_FILE" \
  --packs-dir "$PRIVATE_RECOVERY_DIR" --key-catalog "$KEY_CATALOG" \
  --vault-dir "$VAULT" --passphrase-file "$PASSPHRASE_FILE" \
  --kek-secret-id "$KEK_SECRET_ID" --site "$SITE" --kek-epoch "$KEY_EPOCH" --json
```

Use a standalone private recovery directory. Successful recovery authenticates the encrypted frames, verifies the plaintext pack and its records, and reads back the durable file. A conflicting destination file causes a refusal. The result establishes custody of this pack at the time of recovery. Failure-domain independence, provider policy and ongoing retrievability require their own observations.
