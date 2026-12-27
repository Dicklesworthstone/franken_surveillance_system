# Current-format deployment backup and historical agent recovery

`fss-backup` makes a verified directory bundle of an existing deployment and restores
its exact historical snapshot to a new local root. The library owner is
`fss_reference::deployment_backup`; the planned work is FSS-035 (`fss-x4a.9.5`).
The original `reference-core-local-v1` profile remains byte compatible. A populated native
agent store selects `reference-local-with-agent-v1`, preserving sessions, workspace history,
cases, claims, missions, handoffs, plans, episodes, findings and feedback. Restored agent
state remains historical and read-only. Copied grants and leases are never activated.

### Check the layout before relying on a backup

A fresh native V2 quickstart uses `reference-native-v2`. With historical agent state
the corresponding profile is `reference-native-with-agent-v2`. Both use the
`fss.deployment_backup_manifest.v3` commitment. Layout and manifest version numbers
describe different things. Version 2 of the **manifest** below describes a V1 site
with agent history.

After a daemon run the native profiles are `reference-native-with-daemon-v2`
and `reference-native-with-daemon-and-agent-v2`. They use
`fss.deployment_backup_manifest.v4`. The extra data in the manifest includes
private command and notification history. Give it the same protection as the
original evidence. A V2 plan without this history still uses version 3.

Compare the `profile`, `source_anchor` and `agent_state` from `agent-inspect`
with the plan for **that same site at the same head**. Each restore advances
the authority anchor. The historical sessions, workspace revisions and
publication roots must still match the source. A native restore also saves
the pack index with the manifest and fence records before activation. The
index is derived. Check the bundle against the independently retained pin
even if that index opens successfully.

On a restored V2 source, `plan`, `create` and `agent-inspect` check the
latest restore at its original ledger position. Keep
`objects/index/pack-boundary.fssb` with the source. It records the
committed end of the last pack, including any footer. The reader compares
the record on both inventory passes and checks the pack identity, length,
entry count, seal state and prefix digest. A missing boundary or unfinished
append requires recovery. A damaged record or mismatched prefix fails
verification. Do not open a writer to make these checks pass.

The reader can still use a site with a missing or stale
`objects/index/pack-index.fssi`. A fresh empty site has no append to prove.
The inert bundle excludes both files. The independently pinned manifest
binds its exact pack bytes, and the restore writer publishes a new boundary
and index when adding the next fence. The bundle format and pin are unchanged.

Use `agent-inspect` for historical sessions. An ordinary `session orient`
can return `ERR-AGENT-SESSION-STORE-INVALID-001` for several reasons.
Read the reason before proceeding. A verified restore with agent history
reports `historical read-only` on either a writable or a read-only mount.
If custody is invalid, stop and compare a separate copy with the pinned
bundle. A locked store means another owner may still be active. Preserve
the original in all three cases. None authorizes a resume.

### A lookup before the first session

Only an explicit `session open` may initialize a deployment's session
journal. On a new site, a case, claim or finding list for an unknown
session should return `ERR-AGENT-SESSION-NOT-FOUND-001`. A subscription
follow also requires an existing session. Neither command should create
`agent/sessions`. Check the backup plan again at the same head. It should
still have the same profile and manifest digest. With original-read
permission, compare `fss backup plan --json` and `fss-backup plan` using
the same `--root` and `--allow-originals`.

When clients open the first session together, one may observe a new
journal or a publication in progress. On `ERR-AGENT-SESSION-STORE-LOCKED-001`
with `safeRetry=yes_same_request`, wait for the other command to finish
and retry the same request. At the same head, an exact retry can return
the original session with its original lease and remaining budget.
An invalid store calls for inspection. Do not retry it as a lock conflict.

Earlier builds could leave a sessions journal and pin without the
corresponding publications after refusing such a request. If a later
plan reports `ERR-BACKUP-RECOVERY-001` with `missing_required_file`,
preserve the entire site and check an independently pinned copy before
attempting recovery. The message by itself does not establish the cause.
Do not remove the session files, create a replacement lock or start a
session as a repair. The new check does not repair an existing store.

On a site with live sessions, even a list request can require a writable
lock and record time. A read-only lock failure on those routes does not
establish journal damage. Use historical inspection where authorized.

### A fresh live session on a read-only mount

A site restored without agent history can admit a new session on writable
storage. If the site is then mounted read-only, `session orient`, a live
session-bound mask query and the first step of `cancel` (preview only)
can verify the prefix and still fail when opening the journal to record
the live clock. The CLI and
MCP report `ERR-OP-EXECUTION-FAILED-001` with
`the live session clock cannot be recorded on read-only storage`.
Check the reason as well as the ID. Keep the site unchanged. With
original-read permission, use [historical inspection](#inspecting-recovered-agent-history).
Only a separately authorized session on writable storage can resume live
reads. Do not retry the request unchanged, transfer a grant or repair a
pack on the strength of this message.

This uses an existing error with recovery class `operator_action_required`.
Earlier builds of `AOP-003` and `AOP-010` reported an invalid store.
The operational `AOP-005` mask route previously reported a missing capability
even with the required grant. Its separate payload and retry profile still
need registration and compatibility verification under RC-156.
The distinction applies only to the read-only filesystem error on the
clock writer open. A bad root, incomplete tail or uncertain append still
requires the existing custody and recovery checks. The separate writer
for an approved cancellation retains its original error handling.
Restoring agent history grants no live authority.

For a mask inventory, use the same clock and custody checks on `fss privacy list`
and `fss query --target privacy-masks`. The stateless inventory needs the query
grant and a verified current head. It opens no session clock writer.
For a session-bound request, check the refusal guidance in `warnings`.
Verified historical state points to `fss-backup agent-inspect` with the
original-read requirement. Unverified fence custody and incomplete recovery
direct the operator to keep the site offline and check `fss doctor`.
These messages grant no access and do not include storage paths or session
record details. A generic store refusal cannot establish historical status.

For `COST-ORIENT-001`, include the fence and session-prefix reads,
the attempted journal open and the refusal in the measurement. A live
success must also account for durable clock admission and the subsequent
verification. The read-only refusal returns no payload and adds no retry,
repair or extra inspection. The cost target and stored formats are unchanged.

### When the deployment position is unavailable

If the deployment position itself cannot be verified, the CLI can
only return an execution diagnostic. For example, malformed migration
metadata prevents the independent read needed for a session response.
Check `detail` and run `fss doctor --json --root <DIR>` on the
affected site. A valid migration receipt from a different installation
also fails the fence check if the pinned source manifest omits it.
Keep each receipt with its own source.

For a V2 site with a restore record, session admission reads the latest
fence at its position in the epoch history. It checks the site lineage,
deployment limits, prior ledger root, exact source manifest and optional
migration receipt. It checks the packed records against the published
boundary, catalog, tombstones and deletion history. It uses shared locks
on the existing storage files or the locks already held for cancellation.
It never opens the pack writer or repairs the index to decide whether
historical sessions can run. An absent or stale derived index cannot
override a valid fence.

The authority scan has a 64 MiB limit per pass. Rechecking after lock
acquisition and reading the pack inventory count against the same
metadata allowance. The default is 256 MiB and 65,536 read attempts.
These limits apply to one verification. A caller may share a smaller
allowance across several checks. Independent admission and pin checks
can each receive a new allowance, so measure the entire command before
claiming any bound on its total I/O. Large restores may therefore
refuse ordinary session access even when offline inspection succeeds.
Keep the inspection result and the admission failure separately.

### V2 recovery files

Retain recovery files separately with the site's private evidence.
The native profiles rebuild `ledger/checkpoints` and `projections/mvcc`.
Their quarantine contents are outside the bundle, even after a successful
restore. A separate `ledger/quarantine` directory, including one created by
[interrupted epoch recovery](epoch_append_recovery.md#a-writer-stopped-during-publication),
is outside the admitted V2 directory set. The planner refuses it with
`populated_subtree`. Keep that refusal with the last known anchor and
the recovered paths. Never delete the originals to obtain a passing plan.

### Recover a site after its first daemon run

**Plan again after a complete drain and stop.** Even a disconnected daemon
creates four stores. Earlier builds refused them as a populated subtree, as
recorded in [the stopped-site trial](REALITY_CHECK_BRIDGE_PLAN.md#what-changes-after-the-first-daemon-run).
A healthy status or a plan from before launch cannot establish recoverability.

A raw directory copy can report a healthy ledger even when the daemon cannot reopen
either journal. With the daemon stopped, inspect the original site's two histories
using its actual root and site ID. These example commands acquire exclusive locks.
They do not replay commands or send notifications.

```sh
fss-daemon control-history --root /srv/fss/site-a --site-id site:a --json
fss-daemon notification-outbox --root /srv/fss/site-a --site-id site:a --json
```

Retain both head sequences and roots with your recovery evidence. If either reader
reports `ERR-OP-RECONCILIATION-REQUIRED-001`, preserve the original directories,
lock files and pins for reconciliation. A changed physical namespace prevents a copy
from silently taking over the original writer's history. Do not start a second daemon
to try to clear this refusal.

Use `fss-backup plan` on the original root. Check `daemon_history.journals`
against the retained control and outbox heads. The entries for
`control-history-pins` and `notification-outbox-pins` each have their own
namespace, sequence, head and source byte count. Planning takes all four
writer locks, verifies the original physical bindings, follows each pin
through its predecessor chain and replays the commands and incidents.
Refused or incomplete history needs reconciliation on the source. A library
caller must supply a `DaemonHistoryReader` to handle this scope. The CLI
uses the same codecs as the daemon.

Compare the whole `daemon_history` report at create, inspect, restore and
the first offline plan on the destination. Record the independent manifest
pin before copying. The restore preserves the history in the fenced manifest
and does not install old writer locks or send any notifications.
`dispatch_authorized` stays false. Review `controls_without_outcome` and
`review_required` with the original receipts and an independent delivery
record. Never retry an effect from those counts.

If separately authorized to start the restored daemon, expect a new set
of physical journals. Offline daemon commands then describe the new writers.
After another complete stop, verify that `generations` advanced by one and
`previous_digest` matches the pre-launch `history_digest`. Counts and
journal heads describe the latest generation. The history digest covers
all of them. Keep each earlier manifest pin and its report for comparison.

For sites using live search, the reader reconstructs the index from committed
event revisions and deletion evidence. It verifies the checkpoint and the
retained delta frames under the source locks. A stale, damaged or
unreproducible projection can prevent backup. Restore rebuilds the derived
checkpoint at the new fenced head. No search cache can grant access to media.

Before depending on this workflow, stop the writers, rerun the plan on the actual
site and prove an isolated restore. If the inventory refuses an unfamiliar root, keep
the entire deployment intact. Do not remove, rename or omit the offending directories
to make a bundle pass. Their records may be needed to establish what was already sent.
The V2 inventory reports the vault separately. Arrange independent recovery of that
store. Derived indexes, MVCC state and checkpoints have different recovery rules from
canonical journals and sealed packs.

### Confirm the destination before launch

First inspect the restored copy offline with `fss doctor --root /srv/fss/site-a-restored --json`
and `fss status --root /srv/fss/site-a-restored --json`. On a restored
V2 site look for `restore_fence_verified` in `objects.packs`. The
doctor reads the latest restore record at its committed position, even
when its pack is still active. Compare `evidence.restore_fence_digest`
with the receipt from restore. A missing check, `restore_incomplete`,
`restore_fence_unverified` or `over_budget` leaves recovery unverified.
Keep the site offline and retain the result. The doctor never takes
a writer lock. Repeat a stale observation after the writer stops.

This additional read admits at most `max_journal_bytes` bytes across
the restore inputs and `max_sidecar_entries` attempts, including
directory probes. The defaults are 64 MiB and 4,096 attempts. Count
the bytes admitted separately from the actual device traffic.
The result covers the latest fence. It cannot certify every payload,
replace `agent-inspect`, or authorize a restart.

Compare site lineage,
sequence, authority root and retained receipts with the reviewed snapshot. Check
the manifest and service arguments separately. A copied absolute `deployment_root`
may still name the original site. Older relative roots resolve against the
daemon's working directory, which may differ from the directory of `site.json`.
The manifest's location alone cannot establish where the writer will open storage.

For an independently authorized live start, provide both the absolute path to the
reviewed manifest and an explicit `--root` naming the intended deployment. For
example, `fss-daemon run --manifest /srv/fss/site-a/site.json --root /srv/fss/site-a`
starts a writer. Keep historical restores offline. Review service definitions,
vault locations and possible alert delivery before authorizing a launch.

If a previous run created two sites, stop both writers and retain both directories.
Compare their histories and any delivery receipts independently. Neither an
identical site name nor a larger sequence proves continuity. Do not combine
journals, replay alerts, replace a manifest or force a retry to reconcile them.

## Moving a V1 session history to V2

Stop all writers. Retain the V1 original and choose a new, private directory
outside it. If you have permission to read and copy unredacted originals, run

```sh
fss backup plan --root /srv/fss/v1 --allow-originals --json
fss backup agent-inspect --root /srv/fss/v1 --allow-originals --json
```

For `reference-local-with-agent-v1`, check the site, source anchor, session
and publication inventory, and save the exact `manifest_digest` independently.
Supply that value as `PIN` after checking the destination and ownership.

```sh
fss migrate --from /srv/fss/v1 --to /srv/fss/converted \
  --allow-originals --agent-history "$PIN" --json
fss doctor --root /srv/fss/converted --json
fss backup agent-inspect --root /srv/fss/converted --allow-originals --json
fss backup plan --root /srv/fss/converted --allow-originals --json
```

Compare the original and converted session records, claims, cases, workspace
revisions and publications. The new backup profile is
`reference-native-with-agent-v2`. Retain a **new** manifest pin for that
backup. The V1 pin, migration receipt digest and V2 backup pin have distinct
purposes. The migration keeps the V1 receipt encoding and counts the copied
data files. The source approval is checked at transfer time. Retain that
approval alongside the receipt for later independent comparison.

**Copied sessions remain historical.** The original V1 leases cannot be
renewed here. The transfer creates a new empty `agent/sessions/HISTORY_LOCK`
and two new publication locks. It never installs a live session lock.
Doctor checks owner shape. Only the private inspector replays the complete
agent history. A subsequent restore uses the canonical restore fence.
Use a separately commissioned site for new work. A V1 site with no agent
store can still use ordinary `fss migrate --from ... --to ...` and open
fresh sessions. The ordinary command refuses session and publication trees.

Older migrations could copy a journal without its owner or empty directories.
Preserve such copies offline. Do not add locks or turn a historical lock into
a writer. If the original verifies, repeat the approved transfer into a fresh
directory. A receipt with a nonzero count of unclassified agent files, such
as standalone notes, cannot identify the original writer. These files can
still be preserved and compared by ordinary migration. They do not establish
a supported session or backup profile.

The private path takes the eight existing V1 owners without waiting. It
checks the approved source snapshot before copying, verifies each copied
file, and compares both inventories and the physical owners again before
activation. A late change or cancellation leaves the incomplete marker.
Never boot that destination. A stale pin, missing owner, or busy writer
refuses before reservation. The default snapshot limits include 131,584
files and 1 GiB of data. Comparison passes share the backup read allowance
of 16 times the data limit plus four 32 MiB manifest allowances. The
ordinary migration and destination comparison have separate bounds,
including 64 MiB per agent file and directory depth 32.

## Recordings with holds and deletions

An approved hold, policy change or completed deletion can refer to the
original V1 storage state. The first backup of a migration verifies the
complete prefix named by `migration_receipt.json`. It reconstructs the
original state at each relevant decision and checks it against the
corresponding V2 batch. A matching sequence number alone is insufficient.
The check also runs on the restored history before a later backup. The
ordinary approval rules apply to subsequent transactions. If deletion
replay fails, restoration stops before activation.

The migration receipt counts the larger of the logical and physical
deletion totals. When there are deletions, migration now preserves the
inspected `objects/tombstones` directory even if it was empty. Backup
includes this directory in its existing list of supported roots. A
positive count and a missing directory can also indicate a damaged copy.
Keep that copy offline. Preserve the original and any newer history.
If the stopped original is still authoritative, verify it and repeat
the transfer into a fresh directory. Never create an empty directory to
make an uncertain copy appear complete. An older executable may refuse
the new scope. Use a matching reader to inspect or restore the bundle.

The [recorded migration tests](../crates/fss-reference/tests/migration_v1_to_v2_contract/recorded.rs)
exercise a held JPEG, a deleted peer, permission refusal, absent proof,
damaged payload and a second backup. The [retention tests](../crates/fss-reference/tests/retention_cohort_contract/inspection.rs)
compare active and released holds and two adopted policy generations
with the original records. A successful read grants no publication or
deletion authority.

## Reviewing a plan with the unified CLI

Quiesce the site. Choose a private, new bundle directory outside the source tree.

```sh
fss backup plan --root /srv/fss/site-a --allow-originals \
  --bundle /backups/site-a-001 --json
```

Planning reads the source. It never opens, reserves or writes the proposed destination.
Without `--bundle`, the report includes `"approve_command": null` and
`"approval_requires": ["--bundle"]`. You can still retain the source `manifest_digest`
and run the plan again with a destination. The same snapshot yields the same digest.

Review the source, the destination and the permission to copy unredacted originals
separately. The `approval_digest` pins the manifest alone. When you supply a destination,
`approve_command` proposes a quoted `fss backup create` command with that path, the
explicit `--allow-originals` grant and `--approve` set to the reviewed digest. Execute
it only after checking those arguments. Keep the same working directory for relative
paths. Creation rechecks the snapshot and destination and refuses a changed manifest or
an existing bundle. Retain the reviewed digest independently for inspection and restore.

The direct `fss-backup` companion below takes the destination at create time and spells
the manifest pin `--expect`. Its read-only plan accepts no destination.

## Operator workflow

Quiesce the source first. Backup takes the existing deployment, spool and journal locks,
including the separate native session and agent-publication writers when populated,
without opening the source for mutation or reconciling effects. A held writer or unresolved
source recovery state produces a refusal.

```sh
fss-backup plan --root /srv/fss/site-a --allow-originals
```

Retain the reported `manifest_digest` independently. Replace `HEX` below with the 64
hexadecimal digits of that reviewed SHA-256; a digest obtained only from an untrusted copy
does not independently identify the expected snapshot.

```sh
fss-backup create --root /srv/fss/site-a --bundle /backups/site-a-001 \
  --expect sha256:HEX --allow-originals

fss-backup inspect --bundle /backups/site-a-001 \
  --expect sha256:HEX --allow-originals

fss-backup restore --bundle /backups/site-a-001 --root /srv/fss/site-a-restored \
  --expect sha256:HEX --allow-originals
```

Both output paths must be new, with existing regular parents. Existing destinations are
refused, including exact retries. Inspect retained work and choose a fresh destination
after any explicit cleanup. Source and destination trees cannot overlap. Plan, create,
inspect and restore emit bounded metadata-only JSON reports; `--json` is accepted but is
already the default. Reports contain the source anchor, core journal roots, capacities,
file and byte counts, and exact agent state metadata when present. They contain no original
media or complete file inventory.

Creation and restoration currently support Linux on x86_64 and aarch64. Their writers
hold the admitted destination directories open for the full transfer and activation.
Replacing a destination path cannot redirect original evidence into another directory;
the operation refuses when the admitted directory identity changes.

`--allow-originals` explicitly grants this local invocation original reads and the selected
copy destination. The library separately requires a `BackupAuthority` whose live checks
distinguish deployment reads, pinned bundle reads, exact bundle creation and exact restore.
These checks repeat during bounded I/O. A `ReplayCx`, content hash or path alone grants
none of those accesses. The CLI constructs its context at the existing working directory
so malformed or missing source paths cannot accidentally initialize a deployment.

Bundles contain unredacted originals and private cognition, stored in private new files
and directories. These profiles supply no encryption, remote transfer, key-store backup
or redaction.

### Missing canonical history

Ordinary deployment opening refuses a missing authority or effect journal when any
durable state survives. It checks before initialization and again under the deployment
lock, so retained evidence, effect idempotency and unresolved obligations cannot be
silently paired with newly empty history. An interrupted first initialization remains
resumable only when the root is a strict empty skeleton: no journal records, retained
objects, publication roots, session state or unknown directory entries.

Preserve the damaged deployment and recover the original history from a verified source.
Creating an empty `ledger/journal.fssj` or `effects/journal.fssj` is not recovery. The
backup workflow above restores a complete verified snapshot to a fresh destination;
ordinary open does not reconstruct a lost journal or authorize resending an effect.

Read-only diagnostics preserve the uncertainty. A missing authority journal makes
publication linkage and import completeness unknown, and agent orientation refuses to
invent a genesis history. If only the effect journal is missing, orientation marks
effect history unknown and cannot certify that no effects or obligations existed.
Doctor reports unavailable obligations without suggesting reconciliation of an invented
empty operation list.

## Committed scope and verification

The canonical `fss.deployment_backup_manifest.v1` encoding commits version 1, the exact
profile and source site, all nine original `DeploymentLimits`, the full source authority
anchor, both journal roots and lengths, total bytes, and a sorted inventory of whitelisted
relative paths, raw lengths and SHA-256 digests. The CLI JSON is a convenience projection,
not this commitment. Unknown versions and profiles are refused without migration.

The inventory contains `LAYOUT`, both complete journals, every admitted spool object
envelope, empty verification markers, publication roots and tombstones. Valid unreferenced
objects are retained because ledger-owned hold and deletion records can be outside the
current root graph. Existing native owners validate journal replay, object payloads, root
linkage, hold history and deletion records. Inventories are compared again after validation.

Incomplete deletion transactions refuse. Bytes denied by a committed deletion plan or
local publication tombstone must already be absent; backup cannot create another copy
of them. Partial journals, unresolved staging, corruption, foreign entries, unsafe links
and mismatched exact capacity policies also refuse without repairing the source.

A populated native `agent/` selects the additive canonical
`fss.deployment_backup_manifest.v2` encoding. It keeps the core commitment fields and adds
`AgentBackupSummary` before the complete inventory. The summary binds:

| Field | Preserved identity or count |
|---|---|
| `journal_root`, `journal_bytes`, `journal_records` | Exact committed agent journal prefix |
| `session_checkpoint` | All session state, aliases, disclosure charges and replay protection |
| `workspace_checkpoint` | Exact immutable workspace store, including every retained revision |
| `session_count`, `closed_session_count` | Retained sessions and closure/expiry tombstones |
| `workspace_revision_count`, `claim_count`, `case_count` | All workspace revisions and historical claim/case heads |
| `publication_count`, `publication_digest` | Ordered native publication slots, roots and metadata identities |

The inventory copies `agent/sessions/journal.fssj`, its exact `ROOT` pin, and every admitted
file of `agent/publications/`, including unreferenced originals and tombstones. Native
replay re-executes session, disclosure, workspace, claim and case verifiers. Publication
closure and each known native metadata format are verified through their existing owners.
Plan metadata must retain its exact control-plan child. A stale root pin, torn append,
unknown record kind, missing native directory or unfinished staging causes refusal; backup
never advances a source pin or initializes missing state.

All independent native agent locks are held throughout source inspection/copy, including
the session journal itself. Agent presence is checked against the acquired lock set, so a
newly populated directory cannot enter an unlocked snapshot. Lock files are excluded from
the bundle and recreated empty at restore; the native session journal and cryptographic
pin are copied exactly. Empty unused `agent/` remains compatible with the core profile.
External archives, caches, secrets and unknown subtrees require a separately specified profile.

`BUNDLE/MANIFEST` is published last after the copied payload has been reverified. A fixed,
required `RESTORE_INCOMPLETE` marker keeps `BUNDLE/payload` permanently inert. Removing
that marker invalidates bundle inspection. Ordinary deployment opening and explicit
journal repair both refuse the payload before changing its journals.

## Capacities and bounded work

Plan, create and agent-inspect use standard deployment limits unless overridden. Pass every changed
value if the source uses a custom policy; the supplied values must reproduce its original
`LAYOUT` limits digest. Inspect and restore use the full retained policy and refuse overrides.

| Source capacity | Source command option | Standard value |
|---|---|---:|
| Object payload bytes | `--spool-object-max-bytes` | 67,108,864 |
| Total spool payload bytes | `--spool-total-max-bytes` | 536,870,912 |
| Manifest children | `--manifest-children-max` | 16,384 |
| Authority batch entries | `--batch-entries-max` | 16,384 |
| Journal record bytes | `--journal-record-max-bytes` | 16,777,216 |
| Publication roots | `--max-roots` | 128 |
| Tombstones | `--max-tombstones` | 128 |
| Spool objects | `--spool-max-objects` | 65,536 |
| Directory scan entries | `--scan-max-objects` | 131,072 |

Each command also admits independent backup ceilings:

| Backup ceiling | Option | Default | Hard maximum |
|---|---|---:|---:|
| Inventory files | `--max-files` | 131,584 | 262,144 |
| File bytes, including spool header | `--max-file-bytes` | 67,108,916 | 268,435,508 |
| Total inventory bytes | `--max-total-bytes` | 1 GiB | 4 GiB |
| Canonical manifest bytes | `--max-manifest-bytes` | 32 MiB | 64 MiB |
| Bytes in each complete journal | `--max-journal-bytes` | 64 MiB | 256 MiB |

Each library operation shares one semantic-read allowance across inventory, read-only
snapshot validation, copy checks and revalidation: at most `128 × max_files + 10,000` calls and
`16 × max_total_bytes + 4 × max_manifest_bytes` bytes. Chunk loops recheck authority and
cancellation, with a fixed interrupted-syscall retry ceiling. Synchronous host syscalls
cannot be preempted. CLI create and restore first perform a separately bounded read-only
report preflight, then run the respective transfer against the same independent pin;
their execution context declares both metered allowances. Reports must fit 16 KiB before publication.
Agent histories additionally retain their native ceilings: at most 64 MiB and 4,096 journal
records, with the existing session, workspace, claim, case and agent-publication limits.
Increasing a backup read ceiling does not widen a native state-machine limit.

Restore's separate native fence-publication phase opens and stages through the existing
storage owners under the retained deployment capacities and admitted journal ceiling.
Those owner reads do not consume the semantic-read meter above, so the formulas are not
an aggregate bound on every host read performed during restoration. Authority and
cancellation are rechecked before and after these bounded owner operations.

Restore also needs capacity for the retained manifest, fence and new authority batch.
If those cannot fit the original deployment policy, it refuses instead of enlarging it.

## Restoration and external effects

Restore verifies the complete bundle before reserving a destination. It writes and syncs
an incomplete marker before copying historical bytes into new regular files. Failure
before marker creation can leave an empty reserved directory, with no copied authority;
a later interruption leaves a marked, inactive tree.

After copying and revalidating the bundle, restore preserves the source authority journal's
exact prefix and effect journal bytes, retains the manifest and restore provenance, and
appends `object:deployment:restore-fence` in reserved family `deployment_restore_fence`.
It holds the destination storage owners through activation. `LAYOUT` is written last,
the incomplete marker is removed, and directory durability is drained. A failure after
activation may be visible produces **indeterminate**, requiring inspection before retry.

Fresh files have fresh physical store identities; source pins are never forged. Historical
site, ledger epoch, event roots and source anchors remain historical. The new fence advances
the destination head. This is not a schema migration or a fabricated ledger universe.

A snapshot containing a `Prepared` alert cannot prove the original stayed unsent:

1. The original prepares the alert and backup captures that state.
2. The original sends the alert after capture.
3. The copied journal still says `Prepared`.

All supported alert preparation and dispatch paths therefore refuse restored deployments:
saved and rehydrated plans, in-memory and durable provider dispatch, and webhook commitment,
connection and writes. Cooperative cancellation drains its context without falsely changing
the copied operation to `Cancelled`; explicit owner cancellation also refuses. Pending
obligations remain pending. Generic appends cannot counterfeit, shadow or remove the fence,
and later unrelated evidence does not weaken it.

There is no unfence or automatic failover operation in either profile. Retained evidence can
be inspected and replayed; activating external effects needs a future explicit recovery
contract that can resolve source-side effects. Ordinary reopening may apply its existing
`Committed` to `Indeterminate` restart rule. Backup itself performs no effect reconciliation.

## Inspecting recovered agent history

Use the dedicated read-only command against an original deployment or a restored copy:

```sh
fss-backup agent-inspect --root /srv/fss/site-a-restored --allow-originals
```

It reports the canonical restore fence, exact checkpoint identities, historical sessions,
every immutable workspace revision, claim/case heads and all admitted native publications.
The session output retains spent-token and clock watermarks and closure tombstones. Cases
retain questions, alternative hypotheses, knowledge states, counterevidence and stop rules.
Claims retain recorded owners, revision and predecessor digests, privacy class, fencing
incarnations, expiry, progress and results, explicitly with `lease_admitted: false`.
Handoffs retain exact basis, closure identities, budgets, unknowns, invalidations,
pending obligations and unresolved effects. Plans remain historical records.

Inspection does not open a mutable session store, advance a clock, expire or renew a claim,
resume a handoff, or update a workspace. It requires explicit original-custody permission
because these records include private operator text. All returned content is historical,
including when the source itself has not been restored. Agent inspection has a separate
1 MiB JSON output ceiling so multiple sessions and workspace histories remain usable through
the CLI. Larger reports refuse without truncating text or omitting records. The plan, create,
bundle inspection and restore metadata reports retain their 16 KiB ceiling.

For larger histories, the bounded library `inspect_agent_state` API takes the same source,
limits, `BackupAuthority` and `ReplayCx` arguments as `prepare_backup` and returns the complete
`AgentRecoveryState`. Its `SessionRecoveryState` includes exact canonical checkpoint bytes,
every retained session and workspace revision, and claim/case heads. Publications contain
typed `AgentRecoveryRecord` values plus exact slot/root/metadata/child identities. Claim and
case predecessor records remain in the byte-identical journal.

The canonical restore fence is custody-verified and parsed before both deployment-facing
agent writers: the session journal opener and the common publication owner. For a
with-agent restore, session open/resume, workspace or case commands, claim mutation and
new plan/handoff/finding/feedback/episode publication refuse without modifying history.
Existing pure plan and episode readers continue to inspect published history. Core-only
v1 restores contain no copied agent state and retain their existing ability to create fresh
sessions. Their permanent alert fence remains active. Unknown or damaged fence policies
refuse agent writes, and no copied approval becomes effect authority.

Writer admission refuses symlinked directory ancestors and shared hardlinked session
journals or pins, so an unfenced deployment cannot write a restored agent subtree through
an alias. The guard runs before mutable opens, after writer-lock acquisition and before
session pin updates. These checks retain the existing trusted, exclusively owned directory
boundary; they do not introduce a general hostile-filesystem provider. The generic
low-level session store still requires a trusted, exclusively owned path and independently
admitted root. This feature adds no unfence, lease recovery or new trust-admission path.

## Errors and qualification boundary

The owning errors distinguish authority refusal, cancellation, locks, exhausted bounds,
unsupported state, corrupt custody, required source recovery, changed pins, existing
destinations, unsafe paths, I/O failure and uncertain activation. CLI errors use registered
`ERR-BACKUP-*` identities; effect gating reports `ERR-RESTORE-EFFECT-FENCED-001` through
existing owner wrappers. A refusal never authorizes overwriting, re-pinning damaged bytes,
resending copied work or silently repairing the source.

Focused regression targets cover the original core profile and the additive native agent
profile:

```sh
cargo test --locked --offline -p fss-reference --test deployment_backup_contract
cargo test --locked --offline -p fss-cli --test deployment_backup_cli
cargo test --locked --offline -p fss-reference deployment_session::
cargo test --locked --offline -p fss-reference alert_recovery_tests::
```

The populated-agent tests use native journal and publication owners, perform a cold restore,
compare complete checkpoint/workspace/claim/case/publication state, retain closed identities
and unknown alternatives, and verify that restored reads and refused writers leave all
bytes unchanged. They also exercise independent agent writer locks, stale pins, incomplete
journals, correctly framed but semantically foreign records, transient staging, unknown
subtrees and tampered payloads. Real-process tests exercise plan/create/inspect/restore and
the historical agent inspector under explicit custody permission, including a complete
multi-session report larger than the metadata-only report ceiling.

The existing core cases exercise retained media/events, custom limits, holds, completed and
incomplete deletions, unreferenced objects, exact history, fresh physical pins, live
revocation, cancellation, invalid hold history, CLI refusals and effect fencing. Alert
fixtures send on the original after the snapshot and verify that restored preparation
cannot dispatch or falsely cancel. Destination substitution tests check that no original
bytes reach a replaced destination directory.

These reference/process checks do not qualify power-loss durability, storage devices,
schema migration, new active agent recovery, encryption/offsite backup, high availability
or the broad FSS-035 release contract. Supplementary hosted Rust tests are regression
evidence; the repository's canonical local qualification remains release authority.
