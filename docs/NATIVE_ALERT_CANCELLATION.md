# Cancel an unsent native alert

The native alert lifecycle now includes `cancel-preview` and `cancel`. They finish a
retained `Prepared` attempt and its pending delivery obligation when dispatch never
reached commitment. A preparation can survive a crash or an expired dispatch budget,
even after its original event is no longer eligible.

This is an offline operator command. Stop the recorder before opening canonical
storage and the exclusive effect journal, as for the existing native alert commands.

## Review and cancel

Inspect the retained operation first:

```sh
fss-daemon alert status \
  --manifest /srv/fss/site.json \
  --root /srv/fss/site \
  --operation-id op:native-alert:REPLACE_WITH_OPERATION_SUFFIX \
  --json
```

Prepare the exact cancellation:

```sh
fss-daemon alert cancel-preview \
  --manifest /srv/fss/site.json \
  --root /srv/fss/site \
  --operation-id op:native-alert:REPLACE_WITH_OPERATION_SUFFIX \
  --json
```

Review the returned operation, principal, original preparation, canonical request,
cancellation proof, physical owner pins and `approval_digest`. Commit that exact
approval with the same manifest, root and operation:

```sh
fss-daemon alert cancel \
  --manifest /srv/fss/site.json \
  --root /srv/fss/site \
  --operation-id op:native-alert:REPLACE_WITH_OPERATION_SUFFIX \
  --approve sha256:REPLACE_WITH_CANCELLATION_APPROVAL \
  --json
```

The command requires operation-scoped cancellation authority. Committing also
requires the existing canonical object/publication grants. It accepts no route,
vault, secret, delivery-attestation or provider options and performs no network
request.

## Durable behavior

The approval binds the complete immutable prepared effect, original effect
authority, cancelling principal, deployment identity, contract basis and both
physical store owners. The native dispatch-location binding must also be valid.
A copied or relocated prepared journal cannot establish a new cancellation owner.

The cancellation request is published through the canonical root-last object path
before the effect journal records cancellation. The journal's existing V3
cancellation record binds that request to the complete preparation and installs the
same terminal proof on the operation and obligation.

| Retained state | Result |
| --- | --- |
| Prepared, no cancellation request | An approved request can be published, then cancellation committed. |
| Prepared, exact cancellation request already published | Repeat the same approved cancellation to finish the journal transition. |
| Cancelled with the exact canonical request and V3 proof | Returns `already_cancelled` without another canonical or journal append. |
| Committed, accepted, observed, indeterminate, failed or verified | Cancellation refuses. Inspect the existing attempt and use reconciliation where appropriate. |
| Cancelled without its matching canonical request or proof | Status and cancellation refuse the terminal claim as incomplete custody. |

An interruption after request publication is recoverable by repeating the exact
command. The request alone is not proof of cancellation. An ambiguous journal
write requires reopening and inspecting retained history; removing that history
is not a recovery step.

Unrelated canonical-head changes and elapsed wall time do not change approval
bytes. Current capability, deadline, cancellation, restore-fence and physical-owner
checks still run immediately before publication and journal continuation. Current
event eligibility and retained source footage are not prerequisites for cancelling
an unsent historical preparation.

Cancellation settles the unsent attempt, not recipient delivery. Its operation
identity remains terminal; it cannot be reused to dispatch another notification.
Existing event evidence holds remain governed by the separate hold-release workflow.

## Compatibility and validation

This path uses the existing proof-bound V3 effect cancellation record and a new
canonical metadata request. It does not reinterpret historical delivery receipts or
change published operation/idempotency identities.

Regression coverage is in
`crates/fss-daemon/src/notification_delivery/cancel/tests.rs`. It exercises
restart and exact retry, publication interruption, changed event/head state,
postcommit refusal, canonical proof corruption, copied journals, capability scopes,
expiry, and binding to the complete preparation and both store owners. CLI tests
cover required approval, rejected credential/attestation options, and cancellation
grant scope.

The focused native command is:

```sh
cargo test --locked --offline -p fss-daemon --lib notification_delivery::cancel
```

See `docs/DAEMON_NATIVE_ALERTS.md` for the existing dispatch, status and
delivery-attestation contracts. Native deployment qualification remains separate
from these synthetic regressions.
