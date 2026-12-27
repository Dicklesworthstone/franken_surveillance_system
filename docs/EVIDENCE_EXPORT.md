# Redacted event evidence export

Status: implemented reference behavior; not production-qualified.

`fss-export event` implements the registered P5 export prepare/commit contract for one exact
current event revision. It publishes a new export root and authority record; it never exposes the
live archive namespace and performs no network delivery.

For playable footage, use the separately approved [`fss-export media` whole-source profile](ORIGINAL_MEDIA_EXPORT.md).
The redacted event profile and its existing wire format remain unchanged.

## Offline reports

**Keep old `fss-court-evidence-bundle/v1` directories private.** A successful
`fss export-evidence --root` or an old `--verify` result could refer to a nonexistent
event and a directory containing unmasked recordings. Restrict access to the whole
directory, including copies. Preserve it under the applicable retention policy.
Review any prior distribution with the deployment owner. Treat the old mask, coverage
and event claims as unverified. There is no safe conversion of that directory.
If the original evidence is unavailable, report that limitation.

To rebuild, select the exact event revision and recipient on the deployment. Confirm
current permissions, privacy, expiry and purpose. Use the preview and commit steps
below, then [pack the approved metadata](portable_export_packages.md). Use the root
from the approved export over an independent trusted channel. A root copied out of
a received report cannot establish its own provenance.

On the authorized owner's Linux x86-64 or aarch64 host with `/proc`, choose a
new output name in an existing private directory outside the deployment. The
report command only sees its input and destination. It cannot check the location
of a deployment that was never supplied.

```sh
# Set INPUT to the approved .fssp, REPORT to a fresh name and NOW to EARLIEST:LATEST in ns.
fss export-evidence --input "$INPUT" --out "$REPORT" \
  --export-root "$EXPORT_ROOT" --recipient "$RECIPIENT" --attested-now-ns "$NOW" \
  --event-id "$EVENT" --json
```

Confirm the profile, event revision, raw-media flag, byte count and destination.
A preview has `verified:false` and writes nothing. Repeat the exact command with
`--approve "$APPROVAL"` using the returned `approvalDigest`. This approves only
the new local copy. Optional `--principal` is an audit label. Changing the destination,
parent identity, principal, scope, clock bounds, explicit event selection or report
bytes invalidates that approval. No transport or delivery receipt is created.

An offline recipient with an independent root can move the directory and check it.

```sh
fss export-evidence --verify "$REPORT" --export-root "$EXPORT_ROOT" \
  --recipient "$RECIPIENT" --attested-now-ns "$RECIPIENT_NOW" --event-id "$EVENT" --json
```

The latest attested time must precede exclusive expiry. The caller supplies the
clock bounds. The event ID is an optional equality check against the one record.
This verifies a historical disclosure. It cannot establish current policy, absence of
later revisions, deletion, authority revocation, recipient identity or delivery.
If current authorization matters, check the deployment again before making a copy.

**Whole recording.** Use a separately approved [original media export](ORIGINAL_MEDIA_EXPORT.md)
as the input directory and its own export root. Include `--whole-source yes` on preview,
write and verify. This copies the **entire original** including possible material outside
the event, without a new mask or trim. The original export owner refuses masked sources.
There is no switch that adds footage to the metadata profile.

**What is checked.** `fss-evidence-report/v2` preserves the original approved bytes
and includes Markdown, HTML, PDF, the display record, block tree, scope and timeline.
The metadata profile retains approved free text. Review it before sharing.
`privacy_mask_proof.json` explicitly declares whether raw bytes are present and that
no mask application was verified. Gaps remain unknown. A recording interval cannot
certify absence. The verifier reconstructs all expected files from fixed names,
checks canonical custody, renders again and compares every byte. Unexpected files,
ambiguous media, changed or truncated payloads, wrong scope and missing completion
are refused. The Ed25519 consistency signature over the manifest uses the public
export root as a reproducible seed. **Anyone can reproduce it.** It establishes no
signer identity. Trust rests on the independently supplied root and exact comparison.
Keep the matching renderer version for verification.

**Cost and recovery.** One metadata package is at most 65,616 bytes. One original
recording is at most 64 MiB. The renderer uses 256 KiB Merkle blocks, up to 14
payload files and a 512 KiB per-document limit. The publisher rereads input at the
final checkpoint, holds up to two source copies and verifies staged files in
64 KiB chunks. Report sizes count the required files once. Completion is a create-only
hard link to `COMPLETE.json.pending`. A transferred directory may omit that staging
name. If present its bytes must match. New directories use mode 0700 and files 0600.
An exact retry rechecks existing files. Exit 1 with `effect_started:true` requires
reconciliation. Preserve the private files, verify with trusted pins and choose a
fresh name and approval for any incomplete result. Exit 5 on verification with
`verified:false` means withhold the report. Neither failed nor successful verification
deletes files. Retired unpinned commands refuse without opening the old bundle.

## Preview and commit

First read the event's current revision digest with the existing event/review tooling. Preview:

```sh
fss-export event --root "$ROOT" --site "$SITE" --event-id "$EVENT" \
  --expected-revision "$REVISION" --recipient 'recipient:insurer-case-7' \
  --purpose 'Owner-authorized incident review' --expires-at-ns "$EXPIRY_NS"
```

Preview publishes no new export. Review the returned `package`, `export_root`, and
`approval_digest`. Repeat the exact command with `--approve "$APPROVAL"` to commit. This
preview uses one immutable retained owner and can run while capture holds the writer. It
does not initialize a deployment, acquire its writer lock, repair journals or reconcile effects.
It verifies the complete canonical event lineage, including revision-witness custody, without
opening original media or model payloads. Missing or incomplete authority/effect journals refuse
the preview; they are never reconstructed by this read path.

The complete response, including the approval digest, remains buffered until the opening snapshot,
selected payloads, publications and deletion state have been revalidated. A concurrent authority
advance or custody change refuses the result; retry against a stable committed snapshot. Approved
publication retains the existing exclusive writer, restart reconciliation and exact-approval checks.

The fixed profile `event-summary-redacted-v1` includes event lifecycle state/class, conservative
capture interval and uncertainty text, probability bounds, evidence/model digests, hashed failure
domains, decision fingerprints, and zone/track counts. It deliberately excludes raw media,
source/device identities, zone names, track identities, model tensors, and failure-domain plaintext.
There is no `--raw`, `--include-all`, or override mode.

The manifest's only child is the redacted export record. Event/source roots named inside the record
are metadata references, not manifest children, so the export root cannot be used as a capability
to traverse the live archive namespace.

## Verified readback

After commit or process restart, verify the exact committed export from retained authority rather
than trusting previously emitted terminal output:

```sh
fss-export show --root "$ROOT" --site "$SITE" --export-root "$EXPORT_ROOT"
```

Readback requires prepare/read authority only. It verifies the reserved `evidence_export` delta,
its generation and object namespace, the root manifest's one-child redaction closure, the canonical
record bytes, and the record-derived root/object identities. It opens an immutable retained owner
without taking the writer lock, repairing journals, or creating deployment files. An active writer
can remain open. Missing roots, incomplete journals, deleted custody, and missing, duplicated,
altered or noncanonical records are refused without partial output. Raw evidence and model
payloads remain unopened; their unavailability does not prevent redacted export inspection.

The optional read bounds apply to `show` and unapproved `event` previews:

| Option | Default | Maximum |
|---|---:|---:|
| `--max-read-bytes` | `67108864` (64 MiB) | `1073741824` (1 GiB) |
| `--max-read-objects` | `65536` | `1000000` |
| `--timeout-ms` | `30000` | `600000` |

Values must be positive decimal integers without signs or leading zeros. One nonrenewing
allowance covers deployment metadata, canonical event lineage or redacted export payloads,
publication records and all final rereads. Object counts measure payload read attempts, not
filesystem syscalls. The cooperative deadline is checked at native read boundaries.

Before releasing the complete JSON report, `show` rehashes the selected objects, checks publication
and deletion state again, and verifies that the layout and both journal roots still match the
opening authority. A concurrent authority change or exhausted allowance refuses the result. The
report is at most 1 MiB and includes `deployment_mutated: false`, `payload_read_bytes`, and
`payload_read_attempts`; the usage includes final revalidation. The export root, record digest,
redaction profile and canonical package bytes are unchanged.

Approved `event` requests reject these preview-only flags. Both paths keep the same canonical
record, export root and approval identity. [`fss-export-package pack`](portable_export_packages.md)
has its own immutable preview controls; its approved file copy keeps the exclusive publication path.

## Authority and recovery

`CAP-EXPORT-PREPARE-001` is read-only. `CAP-EXPORT-COMMIT-001` commits only the exact approved
record. The `evidence_export` ledger family is reserved to the guarded export writer, preventing
generic authority appends from fabricating an export.

Commit publishes the redacted root first and its reserved authority delta second. If execution is
interrupted after root publication but before the authority append, the exact approved request can
be retried; an already committed exact request is idempotent. A changed current event revision
requires a new preview and approval.

`--expires-at-ns` is retained export-policy metadata. This reference path does not claim a trusted
wall clock, automatic expiry deletion, recipient authentication, or provider delivery. No external
transport is performed.

## Verification

```sh
cargo test -p fss-reference --lib evidence_export
cargo test -p fss-reference --test evidence_export_contract
cargo test -p fss-cli --bin fss legacy_bins::fss_export
cargo test -p fss-cli --lib export_evidence_cmd
cargo test -p fss-cli --test search_and_memory_tests --test rtsp_event_media_export_cli
cargo test -p fss-cli --test export_package_cli show::
```

Fresh-preview regressions cover exact native approval/report parity beside a held writer,
prepare-only authority, unavailable source/model payloads, complete cumulative budgets,
late metadata/witness/custody changes, cancellation and refusal without journal repair.
Reviewed whole-source exports also reserve every canonical lineage and witness reread
before returning their export pins.

These are reference contracts over synthetic event evidence. They do not establish detection
quality, production chain-of-custody controls, legal sufficiency, or remote-recipient security.
