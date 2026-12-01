# Durable daemon notification review

The notification outbox retains references to committed incidents for operator review.
It is an inert backlog: an entry supplies no recipient, route, secret, capability,
prepared effect, or permission to send a notification. Provider acceptance, verified
delivery, and operator acknowledgement remain separate effect states.

## Retained contract

The first observation must be a corroborated event whose exact committed reference
policy requested `PrepareAlert`. A candidate is identified by deployment, deployment
root, contract basis, and stable event ID. New revisions update that same candidate.
Both the first qualifying observation and the latest observed revision remain visible.
Later withholding, rejection, resolution, and delivery-related event states are
recorded without inventing a new notification or proving an external delivery.

Every observation binds the event revision number, full event digest, decision
fingerprint, lifecycle state, reference-policy result, and the original event commit's
sequence, history root, and state root. These are reference commitments; the event
bytes remain in canonical storage. Before any delivery, a consumer must revalidate
the exact current event and policy and obtain approval for the exact route.

The outbox uses the existing file effect-journal envelope and trusted root-pin retainer.
Its versioned canonical record domain is `fss.daemon.notification_outbox.v1`;
candidate identities use `fss.daemon.notification_candidate.v1`. Canonical fields
are written explicitly, including the scope digest and record tag. Control JSON does
not define durable bytes.

## Recovery and bounds

Exact historical retries append nothing and cannot regress the latest observation.
A changed payload for an existing revision, an unseen older revision, or a regressing
commit sequence is refused. The complete journal retains revision commitments so
that replay after restart deduplicates without discarding history.

The owner holds exclusive journal and pin-custody locks. Missing one side of custody,
an unpinned journal suffix, corrupt bytes, or a different deployment/root/contract
basis refuses opening. An ambiguous append poisons the live owner until explicit
cold recovery; it does not authorize retry or delivery. The trusted local pin files
are part of the existing local-storage trust boundary, not independent protection
against an adversary replacing the complete deployment.

Hard limits are 4,096 incident identities, 16,384 history records including bootstrap,
2 KiB per observation, and 256 entries per inspection. No candidate or deduplication
identity is evicted to make space. Capacity refusal leaves the candidate unrecorded
and requires visible backpressure from the caller. Storage I/O work is also bounded;
exhaustion can require a cold reopen before the record-count limit.

## Operator inspection

With the daemon stopped:

```sh
fss-daemon notification-outbox --root /path/to/deployment --site-id site:example --json
```

The command opens existing custody without creating a missing backlog or appending
records. Opening acquires the existing exclusive locks and synchronizes recovered
names. A live owner therefore prevents offline inspection. The response schema is
`fss.daemon_notification_outbox.v1`; it reports total and omitted entries, retained
review-required counts, first/latest references, and explicit absence of dispatch
authority. Review-required counts describe retained observations and are not a
fresh policy or delivery guarantee.

## Verification boundary

Focused tests cover canonical round-trip and malformed input, exact replay and
immutable conflicts, later withholding, capacity, scope binding, poisoned append,
and file-journal reopening/custody failures. Test source is retained with the module.
The execution host became unavailable before compilation in this session, so these
new tests have not been executed and no native or release qualification is claimed.
The broader FSS-085/FSS-086 requirements remain open.
