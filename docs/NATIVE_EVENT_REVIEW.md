# Reviewing native daemon events

`fss-daemon event-review` provides an explicit operator lifecycle decision for events stored by the native daemon. Its `show`, `preview`, and `commit` commands operate on the same native event revisions used by camera capture, incident evidence holds, and native alerts.

Stop the daemon before opening this offline command. Existing pack, canonical ledger, and effect-journal ownership locks prevent concurrent writers. A preview opens existing custody and defers unrelated footage-retirement recovery.

## Read, preview, approve

Read the current revision and the transitions permitted by the core event state machine:

```sh
fss-daemon event-review show \
  --manifest site.json --root /srv/fss \
  --event-id event:example --json
```

Write a reason into an owner-controlled UTF-8 file with mode `0600`. The reason must contain 1–512 bytes without control characters. One final newline or CRLF is accepted and removed. Preview requires the exact `event_digest` returned by `show`:

```sh
fss-daemon event-review preview \
  --manifest site.json --root /srv/fss \
  --event-id event:example \
  --expected-revision sha256:<reviewed-revision> \
  --disposition reject --reason-file review-reason.txt --json
```

The supported dispositions are `investigate`, `resolve`, and `reject`; the core transition table decides which are available from the current state. A review cannot manufacture an adjudication, alert delivery, identity finding, or urgent transition exception. Terminal events cannot be reopened through this interface.

Review the proposed state, exact reason, principal, predecessor revision, and approval digest. Commit the same request with that approval:

```sh
fss-daemon event-review commit \
  --manifest site.json --root /srv/fss \
  --event-id event:example \
  --expected-revision sha256:<reviewed-revision> \
  --disposition reject --reason-file review-reason.txt \
  --approve sha256:<preview-approval> --json
```

The native approval binds the exact statement and successor, canonical head, site manifest, contract basis, local operator principal, deployment path, and physical canonical/effect owners. A different head or statement requires another preview. The principal is a local audit attribution; it is not a remote authentication claim.

## What the decision means

The successor preserves the event identity, complete lineage, original observations, probability, kind, capture interval and uncertainty, zones, tracks, model receipts, and sensor-tamper concerns. The only added evidence is labelled `operator_asserted`. It is an assertion with `supports: false`, using a neutral explanation for investigate/resolve or a contradiction for reject. It does not become sensor corroboration, model output, or verified ground truth.

The native authority record and cognition successor publish in one canonical batch. Historical event objects remain immutable. The command neither sends an alert nor changes the effect journal. A new review is refused while any deployment effect is outside Verified, Failed, or Cancelled; unresolved effects must be handled through their owning workflow first.

Reviews preserve incident evidence holds. Once the event is Resolved or Rejected, the existing separate `event-holds preview` and approved `event-holds release` commands can release its complete native pin closure. Releasing protection still does not delete source bytes; ordinary retention maintenance owns reclamation.

## Retries and recovery

An identical retry against the exact current successor verifies the original statement, event, canonical publication, and current storage owners, then returns the original receipt without appending. Unrelated later canonical commits or effect-journal appends do not invalidate this readback. Effect-journal ancestry must still contain every prefix sealed by prior native reviews; same-inode rollback and replacement are refused.

A conflicting reason, different principal, stale event revision, changed manifest, missing provenance, corrupt object, replaced owner, or missing effect journal cannot be repaired by replaying the command. `show` can explain retained historical reviews even when current effect ancestry no longer authorizes mutation. Restored history can be inspected, but restore-fenced deployments do not receive mutation authority from historical approvals.

If canonical publication succeeds but projection or postcommit maintenance fails, output preserves the durable receipt and sets `recovery_required`. Reopen and inspect storage before retrying. Cleanup failures likewise do not erase a completed publication.

All reads are bounded: at most 256 lineage revisions, 65,536 canonical batches within the proof allowance, 262,144 scanned deltas, 32 MiB of event/provenance metadata, a 64 MiB effect journal, and 4,096 effect operations. The CLI creates a 120-second authority scope and rechecks cancellation and elapsed authority before publication and successful duplicate readback. Exceeding a bound refuses; history is never silently truncated into a successful review.
