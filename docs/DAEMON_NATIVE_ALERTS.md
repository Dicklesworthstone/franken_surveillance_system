# Explicit native event notifications

`fss-daemon alert preview|dispatch|status` connects an eligible native v2 event to an
explicitly approved, signed HTTPS webhook attempt. This is an **offline operator
command**: stop the recorder before opening canonical storage and effect custody.
It uses the first-party HTTPS transport, an exact leaf SPKI pin, and a vault-held
HMAC secret. No external notification is sent by preview or status.

This implements the native operator delivery portion of FSS-085/FSS-086. The
supervisor notification outbox remains a durable review queue. Queue discovery does
not authorize this command, and there is no automatic outbox dispatch worker.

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

## Eligibility comes from retained native evidence

The storage proof requires the current native event to be `Corroborated` with its
committed `PrepareAlert` decision. It checks the canonical event lineage, complete
genesis-to-head history, failure-domain tamper across incidents, current health
conflicts and historical health conflicts overlapping the event. It verifies the
actual retained source frames, sensor identities, stream generations, and active
event-owned retention pins.

Current privacy authority comes from the complete canonical object inventory.
When a mask applies, both model and cascade derivatives must refer to the same
retained frame receipt and the current policy generation. Missing proofs, policy
removal/rebinding, corrupt source bytes, released source pins, a terminal event,
or a restored-deployment authority fence refuse dispatch. A normal recorder stop
does not by itself invalidate otherwise valid historical source evidence.

The exact approval binds deployment, physical root path identity, principal,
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

The transport observation includes DNS resolution, verified TLS peer certificates
and SPKI, the signed request digest, protocol status, operation and idempotency
identity. The journal binds its retained content digest. Missing, altered, or
unverifiable observations cause a custody refusal. Raw responses and secret material
are not retained in that observation.

Adapter acceptance, verified delivery, read status and human acknowledgement remain
different facts. These commands do not turn a relay response into verified delivery
and do not provide a human acknowledgement or independent delivery-reconciliation
command. A crash after commitment, or a journal failure while recording an outcome,
requires inspection of the existing operation; removing history is not recovery.

JSON dispatch refusals retain the operation ID and, when readable, its current
durable status. Storage or region cleanup failures do not erase a retained outcome.
Exit zero means the requested preview/status operation succeeded, or dispatch reached
adapter acceptance. It does not certify human delivery. Missing operations, dispatch
failures, uncertainty, refusals and cleanup failures produce a nonzero exit.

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

See the dated native alert section in `IMPLEMENTATION_STATUS.md` for the exact
executed and unexecuted validation boundary. The tests use retained synthetic native
source data and a loopback TLS receiver; they do not send real external notifications.
Full deployment, hardware, independent reconciliation and multi-target qualification
remain separate requirements.
