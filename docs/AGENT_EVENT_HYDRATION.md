# Hydrate one exact retained event

`fss query --target evidence-hydration` expands a selected retained event into a
native H0 identity or a complete H1 semantic synopsis. The same selector is
available through the MCP `query` tool. The operation uses an existing durable
session, verifies current metadata custody and commits the disclosure's token
charge and cursor transition before returning the artifact.

This durable query path is a reference implementation. It does not hydrate
original media or provide H2, H3 or H4. Retained uncertainty, contradictory evidence, pending
obligations and protected possible worlds remain visible.

## Select and open a session

Use the existing event query or explanation to select the exact event ID and
revision digest. Open a session at the current deployment head with enough
cumulative tokens for the intended deliveries:

```sh
fss query --target events --json --root /absolute/deployment

fss session open --json --root /absolute/deployment \
  --mission-text 'Inspect the selected retained event evidence' \
  --objective 'Preserve uncertainty and counterevidence' \
  --principal principal:operator --budget-tokens 100000
```

Keep the returned session ID, symbol-table generation and full current anchor
token. New sessions include the existing `CAP-AGENT-QUERY-001` and
`CAP-AGENT-EVIDENCE-HYDRATE-001` metadata grants. Older or narrowed sessions that
lack either grant remain refused; a transport request cannot upgrade them.
The local principal is an audit identity, not remote authentication.

## H0 identity and H1 synopsis

Set these shell variables from the actual retained selections and session:
`SESSION`, `GENERATION`, `EVENT`, `REVISION` and `ANCHOR`. They are exact
preconditions, not discovery hints.

```sh
fss query --target evidence-hydration --json --root /absolute/deployment \
  --principal principal:operator --session "$SESSION" \
  --generation "$GENERATION" --event-id "$EVENT" \
  --revision-digest "$REVISION" --anchor "$ANCHOR" --level H0
```

The outer response selects the explicit hydration presentation contract profile,
which declares durable charging and unsafe repetition. Existing sessions and
nested evidence objects keep their original reference basis and identities.

The response payload includes `descriptor`, `request`, `receipt`, `artifact`,
`cognition` and `admission`. Preserve `descriptor.descriptorDigest` and the
**complete JSON object** at `receipt.continuation`. Check the H0 response's
`recoveryClass` before using that cursor.

* `resume_from_continuation` means the H1 price fit the session balance when
  H0 committed. The cursor reserves no tokens. A concurrent debit, expiry or
  change in custody can still prevent the next read.
* `operator_action_required` on a successful H0 means the balance fell short.
  Keep the receipt and stop. A new request requires sufficient authorized
  credit. Repeating H0 spends tokens again if admitted.

Readers of older replies should also compare `payload.admission.remainingTokens`
with `payload.descriptor.estimatedCosts.H1.tokens`. Earlier builds could
recommend using an unfunded cursor. For an affordable H1, set `DESCRIPTOR` and
`CURSOR_JSON` to the preserved values and issue the following command.

```sh
fss query --target evidence-hydration --json --root /absolute/deployment \
  --principal principal:operator --session "$SESSION" \
  --generation "$GENERATION" --event-id "$EVENT" \
  --revision-digest "$REVISION" --anchor "$ANCHOR" --level H1 \
  --descriptor-digest "$DESCRIPTOR" --continuation "$CURSOR_JSON"
```

The outer response's continuation string identifies the cursor. It does not
contain enough information to resume. Pass the complete native object from the
receipt, serialized as a JSON string argument. Parsing preserves exact integers,
including privacy epochs, and rejects unknown fields, altered identities and
noncanonical numbers. Use a JSON implementation that preserves 64-bit integers.

The H0 quote is **5,000 tokens** and the H1 quote is **16,000 tokens**. These are
fixed descriptor prices, not measured tokenizer counts. The default
per-request ceiling equals that level's quote. `--budget-tokens` can set a
positive ceiling up to 16,000, but a ceiling below the level's quote refuses.
Both the requested ceiling and actual debit must fit the remaining lifetime
session budget. H1 never silently downgrades to H0.

Use `payload.admission.remainingTokens` for the lifetime balance observed at
disclosure. The outer `budgets.remaining.tokens` applies to this request only.
For example, an H0 request with a ceiling of 5,000 and a fresh grant of
21,000 leaves zero in the request and 16,000 in the session. A grant of
20,999 leaves 15,999 in the session. Both H0 replies can carry a continuation,
but only the first balance covers H1. Admission rechecks the current grant
and cursor when the next request arrives.

Four refusal cases call for different responses.

* `ERR-AGENT-SESSION-STORE-LOCKED-001` means another command holds the
  session journal. Wait for it to finish and inspect the current state.
* `ERR-AGENT-SESSION-STORE-INVALID-001` means the reader cannot verify the
  session store. Before a verified anchor exists, both transports return a
  diagnostic without a payload. Preserve the journal and root pin, then
  reconcile the committed history before retrying. A damaged history leaves
  prior spending unknown. A valid extension of an earlier pin retains its
  charges and consumed cursors. Even a complete, checksum-valid checkpoint
  is refused if it forgets a debit or session, rolls back a clock, reopens
  a closed identity or widens a grant. Preserve both files in that case.
  Do not move the pin or repeat the paid request to test for a refund.
* `ERR-BUDGET-EXHAUSTED-001` with `never_unchanged` means the requested
  level fit at admission but the explicit ceiling was too high. Omit
  `--budget-tokens` (`budget_tokens` in MCP) or set it to the quoted price.
  For example, with 5,000 tokens available, H0 can fit at its 5,000-token
  price even when a 16,000-token ceiling was refused. This refusal binds
  no handle and spends no tokens. If the price itself exceeds the balance,
  the response requires operator action. Do not retry unchanged.
  A live session can record a newer clock watermark in its journal and root
  pin before refusing the request. Compare the retained token debit and
  admission receipt to determine spend. A changed journal digest alone
  cannot establish a charge.
* A metadata limit in the execution boundary of
  `ERR-AGENT-CONTEXT-INCOMPLETE-001` means the full H0/H1 catalog could
  not be built, even for an H0 request. More tokens cannot raise the catalog
  limits. Use `fss explain --json --root "$ROOT" --event-id "$EVENT" --view forensic`
  for review. That explanation cannot serve as a hydration receipt.

For either session budget refusal or the catalog limit, check
`executionBoundary.notStarted`. The request stopped before handle binding,
token charge and cursor consumption. The clock watermark can still advance.
This settles only the current attempt. A previous lost reply may have followed
a debit. If the boundary instead reports an uncertain append, inspect the
retained journal before trying again, even when confirmed consumption is zero.

A caller already holding the exact current descriptor may request H1 directly
without a continuation. Every successful direct request incurs another charge.
A progressive cursor can be consumed once, including across process restarts.

Recovery checks each plain session checkpoint against its predecessor,
including changes from intervening disclosure and cancellation records.
Within a generation, old symbol slots keep their original bindings. Rotation
and authorized refresh clear the slots. Closing a session retains its identity
and spend. The writer checks the same rules before appending a plain checkpoint.
These checks use the bounded session maps already in memory, with one lookup
per prior identity and comparisons of its retained grants and symbol prefix.
They add no storage reads, journal fields, token charge or migration.
Protect the root pin independently. Replacing the whole history and its
trusted pin lies outside the protection of a local consistency check.

## MCP

Launch the existing stdio server with the deployment and principal fixed by the
operator. No media verification switch is required for this metadata profile:

```sh
fss-mcp --root /absolute/deployment --principal principal:operator
```

After the normal MCP initialization, call `query` with the actual selected IDs:

```json
{
  "target": "evidence-hydration",
  "session": "session:returned-by-open",
  "generation": "0",
  "event_id": "event:selected",
  "revision_digest": "sha256:replace-with-exact-revision-digest",
  "anchor": "replace-with-exact-current-anchor-token",
  "level": "H0",
  "budget_tokens": 5000
}
```

`generation` is a canonical nonnegative decimal string; newly opened sessions
start at `"0"`. Read it from the retained session rather than incrementing it. `budget_tokens` is a JSON integer.
For H1 add `descriptor_digest` and, when resuming, `continuation` as a string
containing the complete receipt cursor JSON. Root, principal, capability grants,
privacy overrides and source-verification fields are not accepted from clients.
The shared `query` tool advertises non-idempotent agent-state writes because this
target retains charges and cursor transitions.

## Evidence and failure behavior

The descriptor identifies the existing event revision URI and exact revision
digest. `artifact.payloadBase64` carries the complete native canonical H0 or H1
bytes, with their native payload and artifact digests. H0 uses the core identity
factory; H1 includes the event publication root in its proof set. Every nested
hydration anchor carries `privacyEpoch`, so a client can reproduce the exact
native identity without guessing a missing epoch.

H1 contains semantic assertions about the retained record. A known statement
that a record contains an unknown claim does not make the physical claim known.
The readable cognitive envelope retains the original claim states and names
counterevidence roots separately from supporting evidence. Metadata can remain
available after original media is missing; this does not certify source
availability, physical identity, continuous coverage or absence.

### Long recordings with repeated evidence metadata

The catalog builder first tries the original H1 encoding. Every synopsis that
already fit keeps its canonical bytes. If the 1,024-fact or 64 KiB limit
would be exceeded, the builder can make one more pass over the same verified
metadata. It groups only consecutive evidence edges with identical class,
relation, support flag, sensor identity digest and failure domain. The extra
pass uses no additional storage reads. It keeps the same H0 and H1 prices,
capabilities, limits, and session and cursor formats.

Read the facts in order. An `evidence-run` fact declares the shared fields
and count. Its `evidence-pairs` facts carry up to two ordered
`digest/capsule` pairs apiece under the same group number. A missing capsule
or identity is written as `none`. Single edges keep their individual
`evidence-edge` statements. Repeated digests remain separate references.
A group says nothing about whether the observations are independent.
Claim states, contradictions, warnings and protected worlds keep their
original representations. If the complete catalog still exceeds either
limit, both levels refuse before charging the session.

Only the existing agent session journal and its pin are written. Authority,
effect and retained object stores remain read-only. The same exclusive journal
owner records session aliases and atomically commits the token debit plus exact
cursor issuance/consumption. Workspace and other durable session state remain
in that journal; a separate cursor store is not introduced.

The supplied session generation, current anchor, revision and descriptor must
still agree. Changed authority or effect history requires fresh orientation and
explicit session rebasing; a cursor never silently follows the new head. Current
deletion and privacy restrictions apply during metadata reconstruction and final
revalidation.

One cumulative allowance of **256 MiB and 65,536 metadata payload-read attempts**
covers initial metadata admission, snapshot construction, retained event lineage
and final revalidation. Existing restore-fence, session journal and pin checks
retain their own independent bounds. No original media reader is opened. H0
canonical bytes are limited to 8 KiB, H1 to 64 KiB, and the complete protected
transport response to 256 KiB. Exceeding a bound refuses the whole payload.
The 60-second frontend deadline is cooperative; these observations do not create
an atomic filesystem lease or measure every filesystem syscall or CPU cycle.

A cancellation, changed object or rendering failure **after durable
admission** withholds the artifact and preserves the known charge and consumed
cursor. A failed append or lost reply can leave the caller uncertain about
payment. Inspect the retained session journal and root pin before another
direct request.
Failure rendering uses only an anchor already observed during the attempted
admission; it performs no additional metadata or media read. If no verified
anchor was obtained, it returns the ordinary unanchored CLI diagnostic.
No refusal implies a refund, an empty evidence result or permission to replay an
external effect.

If the unified `fss query` process cannot finish writing or flushing an H0
or H1 reply, discard any partial output. A successful read then exits 1.
A failed command keeps its original nonzero exit. When stderr is available
the CLI emits a payload-free `fss.cli_diagnostic.v1` with phase
`reply_delivery`, `retryable: false` and recovery class
`reconciliation_required`. Here `effect_started: false` describes external
effects only. The session may already have paid for the read and consumed
the H1 cursor. Neither a missing diagnostic nor a completed write proves
what the recipient received. Do not automatically repeat the query.

## Standalone H2 graph inspection

The separate local `fss-event graph hydrate-h2` command constructs an H2 graph
summary for an exact retained event revision. Its radius is two topological hops
in the active-support incidence graph: one support relation has an object node,
a support-incidence node and a revision node. Distance ignores arc direction;
the selected graph retains the original directed arcs and weights. Two events
sharing one external reference are four incidence hops apart.

The synthetic unexpanded-reference frontier is excluded from selection. Adding
an event outside the radius cannot change the selected node/edge counts or
subgraph digest. Historical revision references stay unexpanded and never bind
to a current successor. Contradiction and other non-supporting relations remain
bound by their complete event revision digests; they do not become support arcs.

The proof set includes every current event publication represented by a revision
or support-incidence node. Each contributor's witnessed revision must agree with
its retained record, and deletion of any contributing publication or revision
refuses the whole artifact. Unexpanded references do not gain source custody or
independence claims. The existing canonical payload shape, H2 envelope and H0/H1
descriptor identities are preserved.

The complete source projection remains bounded to 128 current events, 8,192
evidence edges and 8 MiB of canonical event metadata. Exceeding a bound refuses
the request before returning a neighborhood. The H2 payload ceiling remains
64 KiB. These are structural reference bounds, not a measured performance claim.

Typed H2 artifacts convert into a verified universal `HydrationArtifact` through
the universal publisher. The payload, provenance roots and redaction transform
are preserved. The typed H2 canonical bytes and digest stay unchanged; the
universal envelope has its own digest over its own canonical body. A matching
native catalog can therefore register the converted artifact and pass it to the
existing durable disclosure transaction. Repeated direct disclosures incur
separate charges; consumed progressive cursors remain consumed after recovery.

The command records the operator-supplied grant identifier. The deployment H2
profile still needs authorized descriptor discovery, contributing-lineage custody
and frontend integration. The deployed session query catalog and MCP continue to
publish only H0 and H1.
