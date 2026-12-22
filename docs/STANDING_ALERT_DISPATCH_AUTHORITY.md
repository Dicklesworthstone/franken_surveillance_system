# Current authority for standing-alert dispatch

The daemon revalidates retained event/source custody and current privacy authority immediately before each standing-alert send, including a scheduled retry. The existing storage publication/retention gate remains held while the bounded attempt runs. A queued intent or an earlier successful check cannot authorize a later send by itself.

## Corroborated events

Admission replays the retained fusion proof and binds it to the current published event revision. An epoch may commit several revisions of one incident; superseded revisions must be rejected before they consume cooldown, rate tokens, or deduplication state.

### Inspect a live admission decision

When standing rules are configured, a local delta subscriber with
`CAP-OBSERVE-STATUS-001` receives a summary on the original hypothesis event.
Other subscribers retain the ordinary event and priority. Both projections use
the same commit cursor and decision digest. No extra event is published.

* `standing_queued` counts intents admitted to the bounded queue. Delivery still
  needs a separate journal outcome. Suppression counts such as `cooldown`,
  `rate_limited`, `circuit_open` and `queue_full` describe that event revision.
* A critical priority requests prompt review of an admission problem. It makes
  no assertion about incident severity. `standing_unknown` indicates an
  unavailable lookup. `standing_superseded_by_rev` points to a newer revision.
* `retained_review` identifies an inert outbox candidate only when the latest
  retained observation matches that revision, decision and commit roots. Check
  the current outbox before acting. `unconfirmed` supplies no such proof.
  A review link never authorizes a send or a retry.

These counters live on the bounded daemon stream for committed perception
events. They exclude single-camera preflight decisions. A restart or an evicted
cursor requires a fresh snapshot. For retained candidates, the
[standing admission record](DAEMON_NOTIFICATION_OUTBOX.md#standing-admission-record)
preserves the original per-rule disposition through restart. To check
[historical counts](DAEMON_NOTIFICATION_OUTBOX.md#live-admission-counts)
without interrupting capture, use
`fss-daemon notification-outbox --live --admissions --root "$ROOT" --json`.
Inspect the per-rule commitments with
`fss-daemon notification-outbox --root "$ROOT" --site-id "$SITE" --json` while
the daemon is stopped. A missing evaluation remains unknown. Restart never
requeues a historical intent or re-evaluates it under the new manifest.

At dispatch, storage rebuilds the existing native notification authority proof: exact current event and decision, canonical history, retained supporting sources, deletion/retention state, privacy lineage, migration compatibility, and restore fences. The queued revision and revision digest must still match.

An unrelated recording commit may advance the deployment head without invalidating an unchanged event. The guard compares the event's current identity instead of demanding that the entire deployment retain its old head.

## Explicit single-sensor rules

The opt-in single-sensor route keeps its existing witnessed/uncorroborated label and explicit standing-rule authority. It does not manufacture a corroborated event or numeric confidence.

Before source preparation, a nonmutating eligibility check uses the same admission predicates as the actual evaluator. Detections blocked by filtering, cooldown, rate limits, deduplication, queue capacity, or circuit state skip source-proof I/O and GOP publication. The check reserves no tokens or probe slots, and suppression telemetry remains recorded.

For potentially eligible witnesses, storage publishes the buffered source GOP when needed and constructs a private source descriptor binding the witness, sensor, stream and generation, frame sequence, receive time, encoded source digest, retained root, media/import metadata, and privacy binding.

Retries reread that exact root and frame. They verify the current canonical import, live physical custody record, deletion/tombstone state, verified media bytes, and unchanged privacy policy digest/generation. Discovery has explicit scan, matching-root, metadata, and source-byte bounds; retry lookup does not repeat deployment-wide root discovery.

A missing projection row cannot prove that no privacy policy exists. Both source admission and dispatch reconstruct policy authority from canonical history, including rejection of hidden, rebound, or unavailable policy objects. Screened-frame dimensions and channels must agree with the source and declared mask.

## Retry and cancellation behavior

Current-authority refusal stops that queued witness before the bounded effect callback runs. It produces a separate authority-skip diagnostic and does not become a transport failure or schedule another transport retry. A single-witness admission refusal is reported without discarding otherwise valid perception results.

Visual attachments are resolved inside the guard on each attempt. The retry queue does not retain a previous attachment as permission to resend it. Such callbacks must not reenter storage publication APIs while the shared gate is held.

Existing bounded backoff and retry limits still apply to confirmed pre-send transport failures. An indeterminate delivery remains permanently non-replayable. Cooperative cancellation preserves untouched queued work rather than misclassifying it as revoked source authority.

The production supervisor uses the guarded entry point. The lower-level dispatcher compatibility API remains available to callers that already own equivalent current-authority validation and fencing; it supplies no storage proof on its own.

## Qualification scope

The included storage regressions cover source deletion or corruption, privacy drift, unrelated head advancement, superseded event revisions, exact single-sensor witness binding, buffered source publication, missing current projections, and restore fences. Seven additional dispatcher/admission regressions exercise real vault, journal, and DNS-failure retries; verify no effect work after authority refusal; check fresh visual resolution, revocation, cancellation and half-open ownership; and test latest-revision admission and preflight state preservation. These tests are included as source; execution results must be checked separately. These source changes do not establish throughput or field-accuracy results. The reused native proof has bounded but nonzero history and source-read cost, and the network attempt remains bounded by the existing configured timeout.

Run the repository-owned daemon contracts on the pinned toolchain:

```sh
bash scripts/check_daemon_contracts.sh
```

That script includes the reference model-pool tests before the daemon targets. Hosted checks are supplementary; native qualification remains the release authority described in AGENTS.md.
