# Explicit native event notifications

`fss-daemon alert preview|dispatch` connects an eligible native v2 event to an
explicitly approved, signed HTTPS webhook attempt. This is an **offline operator
command**: stop the recorder before opening canonical storage and effect custody.
It uses the first-party HTTPS transport, an exact leaf SPKI pin, and a vault-held
HMAC secret. `status` inspects the retained result; `reconcile-preview|reconcile`
records an explicitly approved operator attestation about a historical attempt.
Only `dispatch` and `outbox-dispatch` can send external notifications.

`cancel-preview|cancel` closes an unsent `Prepared` operation and its pending
obligation with a retained canonical cancellation request and exact approval.
Interrupted cancellation exposes the retained request in both JSON and human
status output so the same approval can finish the operation. A committed or
possibly dispatched attempt requires reconciliation. See
[Native alert cancellation](NATIVE_ALERT_CANCELLATION.md) for commands, custody
requirements, terminal proof checks and recovery behavior.

This implements the native operator delivery portion of FSS-085/FSS-086. The
supervisor notification outbox remains a durable review queue. `outbox-preview` and
`outbox-dispatch` connect a bounded page of that queue to the same delivery engine.
Queue discovery does not authorize either command; there is no automatic dispatch worker.

## Preview and approve one event

Use an existing deployment and encrypted vault. Provision the HMAC secret for the
exact webhook endpoint through the existing vault workflow. The secret ID is an
opaque handle; neither key bytes nor a passphrase belong in command arguments.
The passphrase file must be an owner-only regular file; symlinks and hard links are
refused. Keep the receiver's trusted leaf SubjectPublicKeyInfo SHA-256 pin available.

```sh
fss-daemon alert preview \
  --manifest /srv/fss/site.json \
  --root /srv/fss/site \
  --event-id event:incident-17 \
  --target-id target:owner-relay \
  --url https://relay.example/fss \
  --secret-id secret:notifications:owner-relay-hmac \
  --pin-spki sha256:REPLACE_WITH_VERIFIED_SPKI_DIGEST \
  --timeout-ms 5000 \
  --json
```

Replace the illustrative IDs and digest with actual deployment values. The preview
contains the exact normalized URL, target, secret handle, TLS pin, timeout, event
revision, canonical head, authority digest, operation ID, obligation ID, and
`approval_digest`. Review that concrete result. A preview conveys no dispatch permit.

Repeat the same route and event options with the returned approval digest:

```sh
fss-daemon alert dispatch \
  --manifest /srv/fss/site.json \
  --root /srv/fss/site \
  --event-id event:incident-17 \
  --target-id target:owner-relay \
  --url https://relay.example/fss \
  --secret-id secret:notifications:owner-relay-hmac \
  --pin-spki sha256:REPLACE_WITH_VERIFIED_SPKI_DIGEST \
  --timeout-ms 5000 \
  --approve sha256:REPLACE_WITH_EXACT_PREVIEW_APPROVAL \
  --vault-dir /srv/fss/vault \
  --passphrase-file /run/user/1000/fss-vault-passphrase \
  --json
```

An incorrect or stale approval refuses before any credential is read or the vault
is unlocked. Dispatch recomputes native authority again while holding the existing
publication/retention gate, then durably prepares and commits before entering the
transport. Ordinary daemon regions receive no new alert or network grants from
these commands. Operator alert grants are scoped to the exact event, and transport
grants to the exact route secret scope.

URLs must use HTTPS without embedded credentials, query parameters, fragments, or
ambiguous paths. The disclosure profile is fixed to `references-v1`: opaque event
revision, operation, idempotency, and channel references. Event metadata, images,
and raw source bytes are not sent. Redirects and caller-selected DNS overrides are
not admitted by this command.

## Review and dispatch a fixed outbox page

Stop the recorder, then preview up to sixteen retained incidents for one destination:

```sh
fss-daemon alert outbox-preview \
  --manifest /srv/fss/site.json \
  --root /srv/fss/site \
  --target-id target:owner-relay \
  --url https://relay.example/fss \
  --secret-id secret:notifications:owner-relay-hmac \
  --pin-spki sha256:REPLACE_WITH_VERIFIED_SPKI_DIGEST \
  --timeout-ms 5000 \
  --max-entries 8 \
  --json
```

The result includes `plan.approval_digest`, the exact outbox head, the current
canonical head, every selected candidate, eligible current-event plans, explicit
candidate refusals, and any retained effect status. The batch uses event-ID order,
starting at the beginning of the inventory. `--max-entries` bounds **examined**
incidents, including withdrawn and already attempted ones. It never fills their
positions with unreviewed replacements. No new outbox or effect history is initialized.

Use `outbox-dispatch` with the identical route/page options and add:

```sh
--approve sha256:REPLACE_WITH_EXACT_BATCH_APPROVAL \
--vault-dir /srv/fss/vault \
--passphrase-file /run/user/1000/fss-vault-passphrase
```

One approval binds the fixed page, all candidate revisions and refusals, route,
principal, contract, current canonical head and physical effect owner. Each eligible
incident still gets its own original native operation and obligation. The executor
uses the existing fixed journal, with no parallel batch queue or batch progress file.
Fresh source, policy and privacy verification runs again before each commitment.
If the retained event revision is stale, the batch reports that candidate; it never
silently substitutes a newer event revision.

After interruption, repeat the **identical approved page**. The approval excludes
mutable effect progress and the outbox's process-local recovery flag. Operations
already committed, accepted, indeterminate, observed, verified, failed or cancelled
are reported and skipped. Only untouched operations and exactly matching Prepared
operations can proceed. A changed canonical head, outbox head, route, membership,
principal or physical owner requires a fresh preview; renewed approval never resets
an attempted operation's identity. A stale Prepared proof is refused without rewrite.
A canonical cancellation request is also refused before credential access, including
an interrupted cancellation whose journal still reports Prepared/Pending.

Wrong approvals refuse before credential access. A page containing only refused or
previously attempted operations does not read the passphrase or unlock the vault.
Candidate-local refusals remain visible while other approved members can proceed.
Shared custody loss, journal poisoning, cancellation or deadline expiry stops remaining
work and preserves all earlier results. Mixed refused/uncertain/failed outcomes return
a nonzero exit; relay acceptance still does not prove delivery or acknowledgement.

To review the next page, repeat the preview route options with the returned cursor
and **both** coordinates of its outbox head:

```sh
--after-event-id event:LAST_EXAMINED_INCIDENT \
--head-sequence RETAINED_OUTBOX_SEQUENCE \
--head-root sha256:RETAINED_OUTBOX_ROOT
```

The cursor must name an existing member of that exact inventory. Each new page needs
its own approval. The offline newest-N `notification-outbox` inspection command is
not used to choose delivery membership, so newer entries cannot continually displace
the beginning of the reviewed inventory.

Each attempt retains its route timeout (1–30,000 ms). A sixteen-entry page has at most
eight minutes of configured transport budget; preparation/status work has a separate
two-minute allowance. The operator scope uses one monotonic elapsed clock throughout
the batch. These are cooperative checks; synchronous filesystem and resolver calls
are not advertised as hard-interruptible. This command remains offline because the
current native delivery API holds the storage retention gate during each attempt.

## Eligibility comes from retained native evidence

The storage proof requires the current native event to be `Corroborated` with its
committed `PrepareAlert` decision. It checks the canonical event lineage, complete
genesis-to-head history, failure-domain tamper across incidents, current health
conflicts and historical health conflicts overlapping the event. It verifies the
actual retained source frames, sensor identities, stream generations, and active
event-owned retention pins.

For live fusion, a support edge names a cluster. Preview and commit each replay
the recorded explanation at its producing revision to recover the original
camera, power and network domains in that cluster. A later manifest edit
cannot clear a historical match. A matching open report blocks a fresh
preview until a valid later restoration for the same identity. An unrelated
report changes the ledger head, so obtain a new preview before acting.
Missing, changed or ambiguous explanation data blocks clustered support.
The check uses the existing metadata budget and reads at most eight proof
objects totaling 512 KiB for the live explanation.

Current privacy authority comes from the complete canonical object inventory.
When a mask applies, both model and cascade derivatives must refer to the same
retained frame receipt and the current policy generation. Missing proofs, policy
removal/rebinding, corrupt source bytes, released source pins, a terminal event,
or a restored-deployment authority fence refuse dispatch. A normal recorder stop
does not by itself invalidate otherwise valid historical source evidence.

An exactly verified v1-to-v2 migration can precede the new native event. Notification
authority interprets only the receipt-admitted historical deltas through the existing
migration and deletion owners. Original event revisions still contribute lineage and
tamper checks, and original raw privacy policies remain active. The target itself must
meet all native event, source, pin and derivative requirements above. Legacy events
do not acquire dispatch eligibility through this compatibility path.

The original canonical migration receipt must remain present and match its verified
prefix at preview and commit. A missing or altered receipt, an incomplete-migration
sentinel, corrupt policy metadata or a deleted dependency refuses before transport.
Warm projections cannot replace those retained witnesses. This compatibility change
has source/API review and regression coverage authored; full native execution remains
subject to the verification boundary in `IMPLEMENTATION_STATUS.md`.

The exact approval binds deployment, canonical root path digest, principal,
contract basis, current canonical head, event revision, source closure, current
privacy proof, destination, HMAC secret handle, SPKI pin, timeout and disclosure.
Changing any bound value requires a fresh preview. The journal's operation identity
remains stable for the same event revision and canonical endpoint across approval
refreshes, route-label changes, operator changes, and secret/TLS/timeout rotation.
Those changes cannot create an automatic second send.

Storage opens defer existing source retirements. The effect journal must already
exist at `effects/journal.fssj`, pass complete bounded replay, and have an exclusive
physical owner. The native storage opener also uses existing-only journal admission,
so a journal removed after preflight cannot be initialized by an intermediate open.
There is no command option for selecting a fresh journal path.

## Keep dispatch bound to its original deployment

Operation identities include the canonical deployment path. Before the first native
preparation, dispatch durably appends an immutable custody record to the **existing
effect journal itself**, binding that path digest to the journal's physical owner.
It then publishes the matching `effects/native-notification-location.fssl` sidecar.
Both are required for dispatch; the sidecar alone conveys no authority.

Checks run before vault access and within fresh authority validation. Moving or
hard-linking the same journal between deployments, even returning it to an old root
with an old sidecar, cannot establish another location binding. Replacing it with
identical bytes cannot reuse its original physical pin. Published operation and
idempotency IDs keep their original encoding. The custody record is metadata and
creates no effect, operation or obligation.

Missing custody may bootstrap only when native operation history is empty or
Prepared-only. A deployment with any non-Prepared native history and no binding
requires a future retained migration before further dispatch. This also applies to
legacy attempts made before the binding existed. A sidecar without its journal
binding, or a missing sidecar after native commitment, refuses dispatch. Corrupt or
conflicting custody is never repaired by erasing or rewriting history.

An interruption after the journal binding but before sidecar publication can resume
the exact binding at its original location while native history remains empty or
Prepared-only. A fully written staging record can finish publication; a partial
stage is preserved and refused. A journal append with an ambiguous result requires
reopening and inspecting retained custody before continuation.

This adds effect-journal record kind `5`, with a fixed native dispatch purpose and
a maximum 512-byte payload. Updated readers preserve old effect receipts and reject
duplicate bindings, unknown records and subsequent transition-version downgrade.
**Older binaries refuse journals containing the new record kind.** Retained legacy
webhook observations remain verifiable with updated readers, including when custody
metadata is interposed in their history.

Historical status and reconciliation do not use dispatch-location admission. Their
own journal and canonical evidence checks still apply. Moving a deployment does not
itself grant reconciliation mutation authority or migrate previously approved
physical owners. Deployment relocation and legacy dispatch migration are not yet
implemented.

## Inspect the retained result after restart

Keep the preview's operation ID. Status needs no vault credential or current event
eligibility, and it never sends or retries:

```sh
fss-daemon alert status \
  --manifest /srv/fss/site.json \
  --root /srv/fss/site \
  --operation-id op:native-alert:REPLACE_WITH_OPERATION_SUFFIX \
  --json
```

| Retained state | Meaning and continuation |
| --- | --- |
| `prepared` | No dispatch commitment is retained. A later attempt must match the complete original prepared intent and have freshly revalidated authority. |
| `committed` | Commitment is durable, but its outcome is unresolved. A process may have stopped before or after sending. Redispatch is refused. |
| `adapter_accepted` | The pinned HTTPS peer accepted the request. The complete secret-free transport observation is retained and verified on status reads. The delivery obligation remains pending. |
| `failed` | A transport failure proven to precede sending was retained. This command still does not automatically retry a terminal operation. |
| `indeterminate` | The request may have escaped, including a lost acknowledgement. The unresolved obligation survives restart; redispatch is refused. |
| `observed` | A canonical delivered attestation is retained and its exact journal continuation has started. Repeat the same approved reconciliation to finish; do not dispatch again. |
| `verified` | The delivery obligation is terminal against its retained canonical operator attestation. Provenance is `operator_asserted`; this is not an independently verified provider receipt. |

An approved `not_delivered` attestation also produces `failed`, with the exact
canonical attestation digest attached to both the operation and its failed obligation.

The transport observation includes DNS resolution, verified TLS peer certificates
and SPKI, the signed request digest, protocol status, operation and idempotency
identity. The journal binds its retained content digest. Missing, altered, or
unverifiable observations cause a custody refusal. Raw responses and secret material
are not retained in that observation.

Adapter acceptance, delivery attestation, read status and operator acknowledgement
remain different facts. A relay response does not establish recipient delivery.
Acknowledgement is a separate immutable record and leaves the delivery operation
and obligation unchanged. There is no automatic provider-receipt or read-receipt
verification. A crash after commitment, or a journal failure while recording an
outcome, requires inspection and reconciliation of the existing operation; removing
history is not recovery.

Status checks both delivery and acknowledgement slots against one complete canonical
history. If that proof is unavailable, it may still return a readable journal-only
diagnostic with `canonical_status_checked:false`, unknown (`null`) delivery and
acknowledgement fields, `canonical_refusal`, and a nonzero exit. That fallback cannot
establish that an attestation is absent. A missing or corrupt proof for a terminal
delivery claim is refused rather than reported as verified.

JSON dispatch refusals retain the operation ID and, when readable, its current
durable status. Storage or region cleanup failures do not erase a retained outcome.
Exit zero means the requested preview/status/reconciliation command succeeded, or
dispatch reached adapter acceptance. Successful `not_delivered` reconciliation exits
zero because it successfully records the terminal failure. Command success does not
certify human delivery. Missing operations, failed dispatches, unresolved dispatch
outcomes, refusals, incomplete canonical status and cleanup failures produce a
nonzero exit.

## Reconcile delivery or record operator acknowledgement

Use the retained operation ID and an external evidence digest supporting the
operator's statement. This path reads no vault secret, grants no network authority,
and never sends or retries. It remains available when the event has since been
corrected or resolved, or its source footage, health or privacy eligibility has
changed. Retained canonical and effect custody must still verify.

Write the statement into an owner-only regular file, mode `0600`. It must contain
1–1,024 UTF-8 bytes, meaningful text, and no control characters. A single final LF or
CRLF is removed before approval; symlinks and hard links are refused. The evidence
digest is a commitment supplied by the operator, not a command to fetch or verify an
external artifact. The statement and digest are retained as `operator_asserted`
provenance and remain visible in the canonical record and command output.

```sh
fss-daemon alert reconcile-preview \
  --manifest /srv/fss/site.json \
  --root /srv/fss/site \
  --operation-id op:native-alert:REPLACE_WITH_OPERATION_SUFFIX \
  --outcome delivered \
  --evidence-digest sha256:REPLACE_WITH_OWNER_EVIDENCE_DIGEST \
  --statement-file /run/user/1000/fss-alert-attestation \
  --json
```

Review the exact statement, principal, original prepared effect, observed operation,
canonical basis, held effect-journal and native publication-owner pins, record digest
and approval digest. Then repeat the same attestation inputs with that approval:

```sh
fss-daemon alert reconcile \
  --manifest /srv/fss/site.json \
  --root /srv/fss/site \
  --operation-id op:native-alert:REPLACE_WITH_OPERATION_SUFFIX \
  --outcome delivered \
  --evidence-digest sha256:REPLACE_WITH_OWNER_EVIDENCE_DIGEST \
  --statement-file /run/user/1000/fss-alert-attestation \
  --approve sha256:REPLACE_WITH_EXACT_RECONCILIATION_APPROVAL \
  --json
```

| Outcome | Durable behavior |
| --- | --- |
| `delivered` | Records the approved delivery assertion, advances the unresolved committed attempt through observation to `verified`, and verifies its obligation against that exact canonical record. `provider_delivery_verified` remains false. |
| `not_delivered` | Records the approved nondelivery assertion, marks the operation and obligation `failed`, and retains the assertion as terminal proof. |
| `acknowledged` | Records that the operator acknowledged the attempt. It does not change the effect state, establish delivery, or discharge its obligation. |

Delivery reconciliation accepts unresolved `committed`, `adapter_accepted`, and
`indeterminate` attempts. A `committed` receipt cannot reveal whether the process
stopped before or after sending; a delivered attestation is therefore an explicit
operator assertion. Its approved canonical record is published before the journal
records a reconciliation-specific uncertainty marker, observation, and terminal
result. No network inference or resend occurs.

Delivery and nondelivery share one immutable per-operation slot, so contradictory
outcomes cannot overwrite each other. Acknowledgement has its own slot and may
precede or follow delivery reconciliation. The original relay acceptance observation
remains verifiable even after the journal's terminal digest points to the operator
attestation. A raw generic journal `verified` state without the native canonical
record is not accepted as native delivery proof.

The immutable record and its manifest become durable before their canonical root is
published; only then can the journal change. If execution stops after publication
or between journal transitions, repeat the **same** statement, evidence, outcome and
approval. Re-preview recovers the original retained record, preserving its original
head and receipt; exact retries add no duplicate canonical attestation. A different
statement, principal, physical owner or outcome refuses. Before publication, head
changes require a fresh preview and approval. The current clock is checked for live
authority but is not included in approval bytes, so separate CLI invocations can
reproduce the reviewed plan. Elapsed time since entry is checked again after history
reads, immediately before canonical submission, and before journal continuation;
expired authority refuses even an exact retained retry.

Reconciliation mutation requires operation-scoped prepare/commit, ledger append,
object stage and object publish grants. Historical read-only inspection can use a
different authorized principal or deployment location; it conveys no mutation right.
A restored-deployment fence refuses new reconciliation mutations. Physical-owner or
contract changes require a retained migration rather than rewriting an old approval.

## Bounds and verification scope

The timeout defaults to 5 seconds and accepts 1–30,000 milliseconds. Fresh authority
revalidation consumes the attempt budget before commitment. Socket, TLS and HTTP
stages share the remaining deadline and check cancellation. The host's synchronous
DNS resolver cannot be forcibly interrupted; a late resolution is refused before a
connection is opened. Individual TLS handshake reads also lack a hard wall-clock
interrupt; a slow resolver or peer can hold this offline call beyond the nominal
timeout. A late successful handshake is checked before application write. DNS
observations admit at most 64 returned addresses.

The current authority proof is limited to 1,024 epochs, 262,144 canonical records,
256 MiB of ledger proof bytes, 64 MiB of authority metadata, and 256 source GOPs
within 256 MiB of source reads. Each metadata object is limited to 1 MiB. The fixed
effect journal is limited to 64 MiB and each request, response and retained observation
to 16 KiB. Exhausted limits refuse the operation without treating a partial proof
as complete. Pruned canonical history cannot authorize this native dispatch path.
Reconciliation uses the same complete-history ceiling; each attestation record is
limited to 16 KiB and its manifest to 1 KiB.

See the dated native alert section in `IMPLEMENTATION_STATUS.md` for the exact
executed and unexecuted validation boundary. The tests use retained synthetic native
source data and a loopback TLS receiver; they do not send real external notifications.
Full deployment, hardware, independent provider-receipt verification and multi-target
qualification remain separate requirements.
