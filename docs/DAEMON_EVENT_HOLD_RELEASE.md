# Release footage holds for a terminal incident

The native daemon pins source footage when an incident becomes corroborated. Those
pins survive restart and later event revisions. An operator can now preview and
explicitly release the complete native hold set for a **Resolved** or **Rejected**
incident. This removes a permanent-retention gap that could eventually leave the
recording ring full of protected footage.

## Commands

Stop the daemon cleanly before using these commands. The command acquires the normal
exclusive storage locks and refuses a concurrent daemon or other storage writer.
The deployment must already exist and its site identity must match the manifest.

```sh
fss-daemon event-holds preview \
  --manifest site.json --root /srv/fss/site \
  --event-id event:gate --json
```

Review the selected event revision, terminal state, current canonical head and every
hold in the returned list. Copy its `approval_digest` into the release command:

```sh
fss-daemon event-holds release \
  --manifest site.json --root /srv/fss/site \
  --event-id event:gate --approve sha256:<digest-from-preview> --json
```

Omit `--json` for human-readable output. `--root` defaults to the deployment root in
the manifest. Release requires an approval; preview refuses an approval argument.
Duplicate or unknown options and malformed approvals fail before storage opens.

## What the approval covers

The preview verifies the retained terminal revision and its complete canonical event
lineage. It derives native pin identities from the event's original committed batches,
then matches every pin to its current canonical hold object and retained payload.
Missing, invented, retargeted or inconsistent projection rows refuse the operation;
they cannot turn an unknown hold set into an apparently empty one. A native pin that
inherited a pre-existing hold identity is also refused.

The approval digest binds the deployment and physical root, contract basis, operator
principal, event identity and revision, canonical state/history head, and the complete
sorted hold set including targets, generations and original validity intervals. The
writer repeats that verification under the retention/publication gate and publishes
all selected releases in one canonical batch. Any intervening canonical commit,
including an unrelated commit, invalidates the old approval.

The operation requires the existing explicit retention prepare/commit and publication
capabilities. An approval digest alone grants no authority. Active, indeterminate and
other nonterminal incidents remain protected. At most 256 incident pin identities are
accepted, with bounded inventory, history and metadata verification; exceeding a
bound refuses the complete operation rather than releasing a partial selection.

## Results and recovery

JSON output uses `fss.daemon_event_hold_release.v1`. A successful release includes the
exact approved preview, number of holds released, and canonical commit receipt. A
fresh preview after successful release returns an empty active hold set. Approving
that empty set is a no-op with `released_holds: 0` and `release_receipt: null`; it does
not append another batch. Reusing the previous nonempty approval is stale and fails.

A failure after canonical commitment does not mean the release was undone. If the
projection failed after the ledger committed, the command exits nonzero and reports
`status: "committed_projection_recovery_required"`, `canonical_committed: true`, the
exact receipt, and `recovery_required: true`. The projected released count is `null`.
Checkpoint, projection, retention-refresh and cleanup problems remain separate from
the authoritative receipt. Reopen storage and inspect a fresh preview to reconcile
before attempting any further release.

Both commands use a verified storage opening path that defers existing footage
retirements. Opening and closing can rebuild derived indexes or checkpoints, but
neither command deletes footage. `bytes_deleted` is therefore zero. Other incidents'
pins, operator holds, repair obligations and catalog references remain in force.
After the daemon restarts, ordinary retention maintenance determines whether and
when the newly unheld footage is eligible for retirement and physical reclamation.
A released hold is not a claim that storage capacity has already been reclaimed.

Native event pin creation also refuses a deterministic hold-ID collision with another
scope or target, including an inactive hold. Exact native repeats and same-identity
reactivation remain supported; event publication cannot take ownership of a manually
created hold just because its ID collides.

## Verification boundary

Real-storage regressions cover atomic release, restart, terminal-state eligibility,
stale approval, scope/cancellation, retained metadata and projection integrity,
independent holds, pin provenance and pending retirement isolation. CLI cases cover
strict argument parsing, escaped output and preservation of a committed receipt when
projection recovery is required. Source/API review and whitespace checks were
performed. These new tests have not been executed natively in the current environment;
the host killed bounded core compilation attempts and its Rust tool cache was lost.
Earlier component passes do not qualify this feature.
