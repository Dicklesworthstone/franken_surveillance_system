# Native MCP reference adapter

`fss-mcp` connects a local MCP client to existing deployment reads and durable agent
sessions, investigations, advisory feedback and approved native alert controls. It is an
owner-launched stdio process. Tool names come from the same crosswalk as the CLI, and each
call executes the canonical CLI library in-process.

## Run

```sh
cargo build --locked -p fss-cli --bin fss-mcp
./target/debug/fss-mcp --root /absolute/path/to/deployment --principal principal:local-operator
```

`--root` is required and must already exist. The root is resolved at startup;
tool arguments cannot override it or the launcher's principal. The principal is
the native CLI's audit label, not remote authentication. The launching OS account
provides local access. Session lifecycle calls, investigation revisions, work claims,
findings, feedback proposals and explicit durable follow subscriptions write under `agent/`.
Live session-bound orientation, learning inspection, operational reads, probes and previews
can persist host-clock admission or expiry in the session journal. Ordinary deployment orientation and
event-only explanation remain immutable. Each tool call samples fresh Unix nanoseconds.
Clients cannot supply the authoritative time.
[Session persistence](reference_session_persistence.md#live-admission-time-and-deterministic-replay)
describes the clock, recovery and replay boundaries.
Alert control calls use the existing native effect journal and require the exact
approvals described in [Native alert control through MCP](MCP_CONTROL_REFERENCE.md).

Typical client configuration:

```json
{
  "mcpServers": {
    "fss": {
      "command": "/absolute/path/to/fss-mcp",
      "args": [
        "--root", "/absolute/path/to/deployment",
        "--principal", "principal:local-operator"
      ]
    }
  }
}
```

## Implemented tools

| Registered tool | Native operation | Arguments |
| --- | --- | --- |
| `session_open` (AOP-001) | `fss session open` | Required literal `mission` and `objective`; optional `view` and cumulative `budget_tokens` |
| `session_resume` (AOP-002) | `fss session resume` | Required published `handoff` ID |
| `session_orient` (AOP-003) | `fss session orient` | Optional `session`, `view` (`pulse`, `brief`, `epistemic_map`) and response `budget_tokens` (1..4096, subject to the view limit) |
| `session_follow` (AOP-004) | `fss session follow` | Required `since`; optional `view`, `max_entries`, `continuation` or `wait_ms`; durable mode adds `session`, `subscription`, and optional exact `acknowledge` receipt |
| `query` (AOP-005) | `fss query` | Exact event, evidence sensor, kind, state, zone and time filters with bounded pages and optional anchor and continuation |
| `investigate` (AOP-006) | `fss investigate` | Required `session`; eleven case, twelve work-claim and three finding transitions; native revision, lease and publication-retry fences |
| `plan` (AOP-007) | `fss plan` | `intent: alert` publishes a witnessed plan and optionally prepares it under exact approval; `intent: close` records its terminal episode |
| `commit` (AOP-008) | `fss commit` | `intent: dispatch` requires the exact prepared approval; `intent: reconcile` previews or records an approved owner attestation |
| `cancel` (AOP-010) | `fss cancel` | Required `operation_id`; exact approval records cancellation while still prepared |
| `wait` (AOP-009) | `fss wait` | Required `operation_id` and `deadline_ms`: 1..10000; reads existing effect state |
| `explain` (AOP-011) | `fss explain` | Either `event_id`, or exact `session` + `learning_root`; optional `view` and `budget_tokens` |
| `handoff` (AOP-012) | `fss handoff` | Required `session` ID; optional literal `note` |
| `feedback` (AOP-013) | `fss feedback` | Required `session`, literal native `target`, `kind`, `statement` and 1..256 supporting/contradicting evidence handles; optional advisory `disposition` |
| `doctor` (AOP-014) | `fss doctor --json --root <dir> --agent` | Optional boolean `envelope`. Set it to `true` for the registered diagnostic projection |

MCP text content preserves the **unchanged serialized `AgentResponseEnvelope`**.
For compatibility, doctor with omitted or false `envelope` returns the raw
`fss.doctor.v1` report, which may include the deployment path. Use
`{"envelope":true}` for read-only findings under the launcher's principal and
root. This returns a forensic `fss.agent_cognitive_envelope.v1` payload without
repair authority, raw paths or shell commands. A missing or unstable anchor
limits what can be concluded. The CLI's older `--envelope` option wraps the
legacy report and is distinct from `--agent`. A nonzero
native CLI exit sets MCP `isError: true` while preserving the native error,
partial results, proof handles, recovery guidance and uncertainty.

To filter the latest committed event revisions by source, send
`{"target":"events","evidence_sensor":"sensor:front"}` or run
`fss query --json --root <dir> --evidence-sensor sensor:front`.
The same evidence edge must contain a capsule digest and the digest
of the exact sensor ID. The owner checks recorded metadata only.
Failure domains and track names cannot supply a missing identity.
An empty page leaves activity without that link unresolved. The
filter combines with zone, event and time predicates. Changing or
removing it invalidates the cursor. Footage keeps its own `sensor` filter.

The `query` tool publishes a Draft 2020-12 input schema. Its `$defs` contains the
nine registered query selector documents and the ONVIF zone policy. Resolve
references against this bundle locally. Each selected mode supplies its own
required fields, limits and defaults. For example, retained source and localization
inventories default to 1,024 entries in the complete index, and the reports index
defaults to 4,096.

**Known discovery limit (RC-203).** The published
[`evidence-hydration` selector](../schemas/agent_event_hydration_query.v1.json)
describes H0, H1 and the native-event form of H2. It does not describe the
session-bound H2 or H3 requests exercised by the
[installed transport tests](../crates/fss-cli/tests/hydration_h2_h3_contract.rs).
The compact list includes the H3 level but omits options such as
`max_h3_frames`, `max_dimension`, `crop_box` and `segment_indices`.
Switching to the expanded listing returns the same selector as the query
resource. A client that relies on schema validation should report these
forms as unavailable until it can negotiate a compatible selector. Preserve
the original request, pins and bounds. A different hydration level can
change the disclosure. H3 still requires both a visual grant from the
launcher and `--allow-visual-hydration`.

Unknown fields are refused before execution. Discovery annotations describe the
tools; enforcement comes from explicit argument allowlists, the canonical CLI
parser, pure native intent decoders and an exact typed command allowlist. The
native alert workflow covers planning, preparation, dispatch, inspection,
cancellation, reconciliation and closure. It preserves existing operation
identities, approval digests, receipts and uncertainty about delivery.

Work claims and immutable findings share the existing `investigate` operation.
See [MCP work claims and immutable findings](MCP_COORDINATION_REFERENCE.md) for
exclusive work acquisition, dependencies, progress, lease transfer/reclaim,
disagreement, supersession, withdrawal and verified recovery after a lost response.
These actions write the native mission board and grant no effect authority.

## Operational selectors

For an existing local site, launch the reader with the exact grant you intend to use.
For example, this process can inspect the mask inventory.

```sh
fss-mcp --root /absolute/path/to/deployment --principal principal:local-operator \
  --grant-capability CAP-AGENT-QUERY-001
```

Call `query` with `{"target":"privacy-masks"}`. Read the sensor bindings and
coverage limits. A missing sensor is unknown. A mask never establishes absence
or grants access to the original image. Check the entire response, including
`outcome`, before using the payload. Repeat `--grant-capability` only for the
other operations the launcher intends to allow.

| Tool | Selector | Launcher grants |
|---|---|---|
| `query` | `target` of `graph`, `fusion` or `privacy-masks` | `CAP-AGENT-QUERY-001` |
| `query` | `cameras` or `holds` | Query grant plus `CAP-OBSERVE-STATUS-001` for cameras or `CAP-RETENTION-PREPARE-001` for holds |
| `investigate` | `transition` of `probe-detect` or `probe-corroborate` | `CAP-AGENT-INVESTIGATE-001` and a current session with that grant |
| `plan` | `intent` of `privacy-mask`, `evidence-hold`, `retention-policy` or `camera-supervision` | `CAP-AGENT-PLAN-PREPARE-001` plus the applicable grant below |
| `commit` | Same four intents with exact approval | `CAP-AGENT-PLAN-COMMIT-001` plus the applicable grant below |

Holds and retention policies add `CAP-RETENTION-PREPARE-001` for a quote or
`CAP-RETENTION-COMMIT-001` for a commit. Camera supervision adds
`CAP-OBSERVE-STATUS-001` for both. A supplied session constrains the operation
through the final check. [Session admission](reference_session_persistence.md#live-admission-time-and-deterministic-replay)
explains the clock and workspace checks. Do not discard a session to retry a refusal.

The [operational profile](../architecture/agent_operational_profile.v1.json)
pins the [inputs](../schemas/agent_operational_request.v1.json),
[result shapes](../schemas/agent_operational_payload.v1.json), recovery choices,
disclosed domains and proof requirements for these selectors. It adds a
separate `gen:fss1:operational-v1` basis. Previously recorded reference,
hydration and probe receipts keep their original bases. A client that only
understands older bases must report an unsupported profile. A dispatcher
refusal before the selected owner runs can carry the reference basis and a
null payload. Inspect the execution boundary before interpreting it.

The operational owner limits the response to 256 KiB. The cost vector
prices the canonical payload bytes, with one estimated token per four
bytes rounded up. It excludes capture, model execution, storage replay and
physical effects. On success the proof pointers refer to the input state and relevant
records or approval and key. Inventory results can be read back independently
after restart. [Operational approvals](MCP_CONTROL_REFERENCE.md#operational-previews-and-approvals)
describes when the native owner can accept a change.

### Run operational probes from the CLI

Use the same root, principal and current session as the MCP caller. The
explicit grant and the session's own allowance must both cover the operation.
For a generated import, the following read evaluates at most two frames.

```bash
fss investigate --json --root "$root" --principal "$principal" \
  --session "$session" --capability CAP-AGENT-INVESTIGATE-001 \
  --transition probe-detect --case-id case:lab --hypothesis-id hypothesis:lab \
  --import-id "$import_digest" --max-frames 2
```

Supply an event with `--event-id` or an import with `--import-id`. The frame
limit is 1 through 16. These proposals carry no authority to commit an action.
For corroboration pass two to eight camera records and two to sixteen
observation records. The example below uses synthetic inputs.

```bash
cameras='[{"sensor_id":"cam-a","zones":["driveway"],"failure_domains":["poe:a"]},{"sensor_id":"cam-b","zones":["driveway"],"failure_domains":["poe:b"]}]'
observations='[{"sensor_id":"cam-a","zone_id":"driveway","track_id":1,"class_label":"person","score_ppm":930000,"earliest_ns":1000000000,"latest_ns":1050000000},{"sensor_id":"cam-b","zone_id":"driveway","track_id":2,"class_label":"person","score_ppm":940000,"earliest_ns":1010000000,"latest_ns":1060000000}]'
fss investigate --json --root "$root" --principal "$principal" \
  --session "$session" --capability CAP-AGENT-INVESTIGATE-001 \
  --transition probe-corroborate --cameras "$cameras" --observations "$observations"
```

`--corridors` accepts up to eight records. Use positive integers for
`--max-clock-uncertainty-ns` and `--shared-zone-max-separation-ns`.
`--use-probe-calibration` accepts `true` or `false`. A shared failure domain
can withhold corroboration even with two detections.

To compare supplied evidence with an event-backed fusion query, make two
separate reads. For the event-backed read replace the evidence option with
`--event-id "$event"`. A nonempty evidence array supplies the inputs even
if an event identifier is present. Up to 32 records fit the logical request.

```bash
evidence='[{"id":"e1","sensor":"sensor:cam-a","failure_domains":["poe:a"],"llr_lo":1300,"llr_hi":1500,"calibration_generation":"cal:v1"},{"id":"e2","sensor":"sensor:cam-b","failure_domains":["poe:b"],"llr_lo":1300,"llr_hi":1500,"calibration_generation":"cal:v1"}]'
fss query --json --root "$root" --principal "$principal" --target fusion \
  --capability CAP-AGENT-QUERY-001 --evidence "$evidence"
```

Each CLI argument must fit 4,096 bytes, including the option name if passed
with `=`. Keep private or large inputs off the command line. The stdio tool
accepts the registered JSON arrays directly under the same grants and
record limits. Neither route sends an alert.

### Verify an operational installation

Use the same clean source and build identity for the installed owners and
the Cargo test executable `operational_mcp_targets_contract`. Supply its
independently retained SHA-256 as 64 hex digits. Use a fresh report path.

```bash
python3 -B scripts/e2e/rc_t151_operational.py \
  --installed "$installed" --suite "$test_binary" --suite-sha256 "$test_sha256" \
  --report "$output/operational.json"
```

The executable uses temporary generated sites and a local synthetic daemon.
The CLI and MCP server run from the installation. The Rust API, cancellation
and universal requests run inside the test executable. The independent
reader checks the original bytes, a reordered copy, the profile, charges,
dispatch receipts and reopened session and mask state. It must reject
changes to otherwise valid envelopes.

The preview checks keep one synthetic effect committed with its reply
outstanding. They compare the files and obligation after each mask, hold
and retention preview and refused approval. On a separate site a normal
writer reclassifies the same pending state as indeterminate. The reader
must see that change. Session checks include the final clock observation,
expiry, an advancing workspace, a damaged journal pin, and an uncertain
clock. The clock tests run in process with an explicit time source.

The report keeps digests, grant IDs,
budgets and results. Child streams stay in memory. A queued scrub proves
admission only. This local check does not qualify a release.

## Open, hand off and resume a mission

After MCP initialization, open a session with literal mission and objective text:

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "session_open",
    "arguments": {
      "mission": "Review retained activity around the front entrance.",
      "objective": "Preserve coverage gaps and investigate meaningful changes.",
      "view": "brief",
      "budget_tokens": 100000
    }
  }
}
```

The returned native envelope carries `sessionId`, `missionId`, the exact
anchor, workspace revision and publication proof handles. The mission is limited
to 8192 UTF-8 bytes and the objective to 4096 bytes; both must be nonempty.
`mission` is always literal, including when its contents name an existing file.
MCP maps it to the canonical `--mission-text` option, which performs no
mission-file inspection or read. The CLI's older `--mission` text-or-file option
remains available to direct CLI users. Those two CLI options are mutually exclusive.

The session's view defaults to `brief`. Its optional `budget_tokens` is a
**cumulative native session budget** in 1..1,000,000, separate from the response
budget of `session_orient`. If omitted, it defaults to the selected view's
registered maximum: 300 for pulse, 1600 for brief, or 3000 for epistemic_map. A
larger session budget does not widen per-response views or native evidence limits.

Open, exact open retry, handoff and resume use the smaller of the view ceiling
and the remaining grant. The compiler admits mandatory facts first, then fits
optional items. If the mandatory set cannot fit, the response has a null payload
and `ERR-AGENT-CONTEXT-INCOMPLETE-001`. A fresh refused opening publishes
neither a mission nor a workspace. Pulse lists lapsed claim recovery and names
the protected world classes on its priced Brief expansion.

The response counter prices the context pack. Read-only projections do not
debit the durable ledger. Metered work such as metadata hydration commits its
charge before disclosure. Reopening a session does not restore those tokens.
For an existing session use `fss session orient --session ID` or pass `session`
to MCP `session_orient`. An unbound orientation has no session ledger.
If the requested allowance fits the view but exceeds a positive balance, the
response carries `ERR-BUDGET-EXHAUSTED-001` and `never_unchanged`. Reduce the
allowance or omit it to cap the default at the balance. Mandatory context must
still fit. At zero the same error carries `operator_action_required` even for
an exact open retry, handoff or resume. Obtain an authorized grant before
continuing. Neither budget refusal calls for a resnapshot or an unchanged retry.

For bound orientation and selected learning, a grant refusal preserves the
deployment anchor observed during admission. An explicit limit appears in
`budgets.requested.tokens` even if the request was refused. A refused default
has no admitted allowance. Both report zero consumed tokens. The request
balance does not tell you how much remains in the session. An intervening debit
can change the recovery advice and decision fingerprint for the same request.

To retain a continuation graph, call `handoff` with the envelope's session ID
and, optionally, a nonempty note of at most 4096 UTF-8 bytes. The returned
`payload.handoffId` identifies the root-last publication. Start another
`fss-mcp` process for the same deployment and principal, initialize it, then
call `session_resume` with that handoff ID.

Resume uses native publication verification, recipient scope, current host-clock
expiry, historical-anchor and workspace checks. It reports assumptions invalidated
by current world state before publishing any required workspace rebase. It does
not interpret stale context as current truth.

An identical open at the same full authority/effect-history head returns the
existing session and first workspace revision. An advanced full head can produce
a new session even if mission text is unchanged. Handoff identity also binds the
workspace and semantic state; resume can publish a rebase after world drift.
Lifecycle discovery therefore does not promise unconditional idempotency. Use
native session/handoff IDs, response receipts and recovery guidance after an
interrupted call.

## Investigate with durable competing hypotheses

The `investigate` tool acts within an existing session. Every call requires its
`session` ID and a `transition`. Case changes return the unchanged native
`fss.investigation_state.v1` payload in an `AgentResponseEnvelope`; the
`decisionFingerprint` is the exact revision digest required by the next change.
The `list` transition returns the native cognitive-envelope summary.

Native case inspection records a command witness in the session journal. Repeated
inspections can therefore return the same case revision and decision fingerprint with
successive journal-root proofs. Use the fingerprint to compare case revisions and verify
each returned proof against its associated journal root.

| Transition | Additional arguments |
| --- | --- |
| `open` | `draft`: the literal case object |
| `inspect` | `case`; optional exact historical `revision` digest |
| `list` | None |
| `activate` | `case`, `expected` |
| `cite` | `case`, `expected`, `hypothesis`, `evidence`, `side`: support or contradiction |
| `assess` | `case`, `expected`, `hypothesis`, `evidence`, `disposition`: supported, disfavored or refuted |
| `set-state` | `case`, `expected`, `state`, `reason` digest |
| `conclude` | `case`, `expected`, `conclusion`: resolved or refuted, `stop_rule`, `assessment` digest, `residual_unknowns`: an array of IDs |
| `rebase` | `case`, `expected` |
| `readmit` | `case`, `expected`, `hypothesis`, `evidence`, `side`, `witness` |
| `expand` | `case`, `expected`, `expansion`: the literal expansion object |

`expected`, `revision`, `evidence`, `reason`, `assessment` and `witness` use native
`sha256:<64 hex>` digests. The state transition accepts `awaiting_evidence`,
`awaiting_approval`, `blocked`, `indeterminate`, `cancelled` or `closed`;
resolution/refutation uses `conclude` and the native stop-rule checks.
Use an empty `residual_unknowns` array only when no unknown remains. An ID
literally named `none` remains an ID, and duplicate residual IDs are refused.

For example, after opening a session:

~~~json
{
  "name": "investigate",
  "arguments": {
    "session": "session:returned-by-open",
    "transition": "open",
    "draft": {
      "caseId": "case:front-entrance",
      "question": "What explains the retained activity?",
      "decisionInformed": "Whether another observation is needed",
      "hypotheses": [
        {
          "hypothesisId": "h:person",
          "description": "A person crossed the entrance",
          "predictions": ["An independent view contains compatible motion"]
        },
        {
          "hypothesisId": "h:animal",
          "description": "An animal crossed the entrance"
        }
      ],
      "unknowns": [
        {
          "statementId": "u:identity",
          "text": "The source does not establish identity"
        }
      ],
      "discriminators": [
        {
          "discriminatorId": "d:side-view",
          "description": "Inspect retained independent-view evidence",
          "separates": ["h:person", "h:animal"],
          "expectedOutcomes": ["Human-compatible shape", "Animal-compatible shape"]
        }
      ],
      "probes": ["probe:side-view"],
      "stopRules": ["Retained evidence distinguishes the explanations"],
      "decisionWindowNs": "60000000000"
    }
  }
}
~~~

The `draft` uses the same native document grammar as CLI `--case-file`:
`caseId`, `question`, `decisionInformed`, `hypotheses`, optional `knowns`,
`unknowns`, `discriminators`, `probes`, `stopRules`, and exactly one of
`decisionDeadlineNs` or `decisionWindowNs`. The latter is relative to committed
evidence time. Decimal strings preserve full signed 128-bit nanosecond precision.
An `expansion` contains `hypothesis`, `discriminator` and `probe` in that same
grammar. These objects are decoded entirely from the bounded MCP frame.
Text that names a path remains literal data; file and stdin input are unavailable.

Native admission still checks the session's principal, mission, privacy domain,
lease, contract basis, case revision and evidence applicability. A case predating
a session rebase refuses changes until `rebase`; inherited citations need their
native applicability witness through `readmit`. Changing hypotheses or recording
a conclusion never executes a probe, dispatches an alert or verifies physical truth.

Cases and their immutable history survive MCP process shutdown. After an
interrupted call, inspect the case/revision and follow native retry guidance;
the tool does not promise unconditional idempotency. Handoff and resume retain
the native case references and expose stale applicability. An established case can
be included in a new durable-follow baseline at the current deployment head. A
later case mutation invalidates that subscription and requires explicit resnapshot;
it cannot be silently omitted from delivery or an acknowledgment.

## Follow delivery and acknowledgment

Ordinary follow performs one bounded read. Obtain `since` from an orientation
or session-open response. Keep it, the view and page size unchanged while using
the exact native continuation. Empty query matches and missing coverage never
certify physical absence.

For durable delivery, add both the opened `session` ID and a stable
`subscription` label. Native follow retains one pending page in the agent
journal. Repeating the request after disconnect returns that page until the
caller explicitly supplies its exact `acknowledge` digest. Each adjacent
history transition and every page must be acknowledged before progress advances.
The response's `continuation:follow-ack:` handle carries the acknowledgment
digest after its prefix.

Durable mode excludes manual continuations and bounded waits. It preserves a
frozen replay horizon and refuses a missing total order when both native journals
advanced. It also refuses changed authority, custody or pinned session semantics.
Handoff publication or workspace rebasing can invalidate an older subscription;
resume does not implicitly acknowledge or migrate its pending delivery.

Established missions, cases, work claims, plans, findings, captured learning,
advisory context and supervision can now form a **pinned semantic baseline**. Open that subscription
using the exact current head from an explicit orientation and a new label. A
historical `since` is refused for a new populated baseline: current agent metadata
does not prove when it existed in earlier authority/effect history. Rebased
workspaces are supported under the same current-head rule.

Evidence-only advancement uses the unchanged pinned metadata and projects each
exact adjacent snapshot independently, preserving case applicability, claim expiry,
mission progress, plan freshness and effect uncertainty. Pending deliveries remain
identical across process restart and CLI/MCP retries even after the evidence clock
advances. Live authentication uses the current admitted clock; historical projection
does not move the session clock backwards.

Any retained semantic command or publication drift, including supervision changes
or a case created and closed between polls, requires `ERR-AGENT-RESNAPSHOT-001`
before consuming a pending acknowledgment. Re-orient explicitly, then use a fresh
subscription label and current head. The older pending delivery remains intact.
This profile does not synthesize a total history of agent-semantic mutations.
Existing empty-facet subscriptions keep their original sealed bytes and receipt
identity; no cursor or registration wire format changes.

Optional ordinary `wait_ms`: 1..10000 enables the
[bounded synchronous wait](AGENT_FOLLOW_WAIT.md) on a validated certified-quiet
head. Protected context returns immediately. An authority/effect anchor advance
requires resnapshot, including a harmless advance. A deadline does not extend
coverage or renew a lease, and an already admitted bounded read may finish after
that deadline.

## Evidence-linked advisory feedback

The `feedback` tool records a native immutable correction, adjudication or learning proposal
against an existing event, visible case, committed operation or published plan. It preserves
both evidence sides, author/session provenance and the exact session anchor. Requested
dispositions are recorded for review; submitting feedback does not activate a policy or effect.
See [MCP advisory feedback](MCP_FEEDBACK_REFERENCE.md) for the complete request, native
normalization, exact retry and publication-custody behavior.

## Wire behavior and limits

The negotiated version is **MCP 2025-06-18**. The server accepts `initialize`,
then `notifications/initialized`, `ping`, `tools/list` and
`tools/call`. Unix stdio also handles `notifications/cancelled` while a native
request is running. The complete fourteen-tool list is returned in one response. Native
durable follow state is accessed by explicit calls; there is no asynchronous MCP
subscription or task channel.

The default `tools/list` reply has a 12,288-byte limit including the echoed JSON-RPC
ID. A 128-byte string ID can occupy 770 bytes including quotes and escapes. The
compact catalog keeps each tool's schema URI and both `destructiveHint` and
`openWorldHint`. Missing `readOnlyHint` and `idempotentHint` values mean false
under [MCP 2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/schema#toolannotations).
These hints grant no authority. A compact property list guides discovery. Read
the published input constraints with `resources/read` at
`fss://schemas/tools/<name>.json` or launch with `--inline-schemas` for the
expanded catalog. The server checks calls independently of the selected listing.
Both listings bound an integer `session_follow.wait_ms` to 1 through 10,000.

UTF-8 JSON-RPC objects are newline-delimited; batches are refused. Stdout contains
only protocol messages, and each response is flushed. Notifications never execute
a tool or mutate session state. Diagnostics go to stderr. EOF stops admission and
drains already admitted requests in FIFO order before exit; a partial final line
is rejected. Request cancellation does not acknowledge a durable follow page.

Input is limited to 64 KiB including the newline, 32 nesting levels, 4096 values,
and 16 KiB per decoded string. Duplicate keys, malformed Unicode, invalid JSON
numbers and unrecognized fields are refused. Integer request IDs preserve their
exact spelling and must fit signed 64-bit range; string IDs are at most 128 bytes.
In live Unix stdio, request IDs remain reserved for the entire transport session,
including after native completion and complete output/flush. A duplicate is refused
before protocol-state changes or native execution with JSON-RPC `-32600` and
`id: null`, so it cannot masquerade as the original completion. A late cancellation
therefore cannot target replacement work under a retired ID. Numeric and string IDs
remain distinct; numeric `-0` and `0` identify the same request. There is no
floating-point ID conversion.

The live session retains at most 4096 distinct request identities. This includes
initialization, protocol queries and native calls; valid IDs are consumed even when
parameters, initialization state or command admission are refused. Notifications do
not consume identities. A request with a new ID after that ceiling receives
JSON-RPC `-32000` under its own ID, and input admission closes. Already accepted
native commands and queued replies drain in FIFO order as at ordinary EOF; the
refused command never executes. Start a new transport session before further work.

### Request ownership and cancellation on Unix

One Asupersync runtime owns one native blocking-pool worker. Up to sixteen further
native requests can wait in its bounded FIFO. This preserves serial native mutation
ordering while `ping`, `tools/list` and cancellation notifications remain responsive.
A full native queue returns JSON-RPC `-32003` without invoking the new command;
duplicate session IDs return `-32600` with `id: null`. The transport never runs a refused
command inline. Before starting a native worker, it reserves one reply slot and
enough bytes for the largest permitted escaped native result. Protocol/control
replies cannot consume that reservation. Earlier output must drain before another
native command starts if the complete reservation is unavailable.

Cancel the exact JSON-RPC request ID, preserving its string or integer type:

```json
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":42,"reason":"No longer needed"}}
```

Each accepted native request receives a 60-second cooperative deadline at queue
admission. Time spent waiting for the worker or its reserved reply space consumes
that same allowance. Expired queued work receives `-32003` without execution.
Execution opens a distinct child region with that original deadline; explicit
cancellation or expiry cancels only that region. The native worker is joined
before the region closes, and the next request receives a new region.

Queued cancellation removes work without native execution and returns `-32800`.
A running request remains owned until its native closure returns. The deadline
requests cooperative cancellation; it does not promise termination of a running
filesystem syscall or an already admitted native effect within 60 seconds. Native ordinary and
durable follow waits, effect-receipt waits, footage/recording metadata queries,
QSR/track source verification, archive/retained recording replay queries and event
hydration check cancellation at their existing admission boundaries. Other commands
finish their ordinary bounded native path. No operation is preemptively terminated,
and cancellation never supplies a new grant, renews a deadline, acknowledges a page
or issues the application-level `cancel` tool.

For `wait`, the request owner also controls the first deployment read. If
interrupted before verification finishes, the native tool returns
`ERR-CLI-READ-CANCELLED-001` with exit 5 and MCP sets `isError`. There is no
receipt or verified site anchor to show. The universal dispatcher records
that receipt polling never started. A fresh read needs a new request owner.
Once a receipt has been verified, an interrupted poll preserves the last
verified receipt in the cancelled response. In either case, check the
original operation by ID. Never resend an effect on the strength of an
interrupted wait. On older builds a cancellation during admission may instead
be reported as incomplete context or a transport mismatch.

Ordinary and durable follow parks request sleeps in slices of at most 25 ms,
checking the same request owner between slices. This preserves the 250 ms interval
between native read admissions and the original wait deadline. A cancellation
returns a native denial rather than a successful shortened park; already admitted
bounded filesystem work still finishes cooperatively.

At session-time admission, cancellation is checked before the underlying clock is
sampled, so it cannot advance that clock's watermark. When a real deployment head
is available, interruption returns the existing native `cancelled` envelope with
no clock-uncertainty error and no claim that earlier durable work was rolled back.
A bounded refusal read supplies the response anchor. If no authentic head can be
read, the existing unanchored diagnostic remains. Durable follow also preserves
any acknowledgement already committed before the interrupted checkpoint.

The actual native response survives a cancellation race: a completed session write,
charged hydration result or effect result is returned unchanged, including its exit
identity. Cancellation is not rollback. An unknown or already retired request ID
has no effect. A native panic or an indeterminate worker outcome seals intake and
discards queued successors before constructing the error directing the client to
inspect retained state. A failed request-region admission or unconfirmed closure
also seals intake. Available actual native results remain authoritative even when
scope closure fails; the connection then exits with a failure after output drains.

The Unix launcher temporarily sets nonblocking mode on owned duplicates of stdin
and stdout. A shared descriptor lease samples both original flag sets before either
is changed and restores them only after both endpoint owners retire, including
aliased descriptors and failed setup. Safe `nix` fd operations use
the existing pinned dependency with its `fs` feature; no detached reader thread or
additional runtime is introduced. The scheduler retains partial frames across
nonblocking reads and limits work per turn. Replies have a maximum backlog of
sixty-four frames and `6 × 4 MiB + 256 KiB` retained allocated bytes. The control
allowance accommodates the complete tool catalog with a maximally escaped ID
while a native result remains reserved. Each frame's
complete allocation remains charged until its newline is written; appending that
newline never triggers an unchecked allocation. One output turn performs at most
64 write attempts and 64 KiB of writes, keeping small writes and interruptions
from monopolizing input handling. IDs and frame accounting remain reserved through
a pending flush. Each reply has an absolute 30-second delivery allowance starting
at enqueue, including time waiting behind older replies and pending flush. Partial
writes, interrupted writes, new metadata traffic and becoming the front frame do
not renew that allowance. The original deadline is checked before every write,
including the final newline, and before flush. Expiry, exceeded output backlog,
framing failure or an I/O error stops admission, discards unstarted work and
requests cancellation of the running worker. The process joins the worker and
closes its request region before returning. Filesystem and native
execution cancellation remains cooperative; no hard preemption or rollback claim
is made. Other platforms retain the previous synchronous stdio implementation and
do not support in-flight cancellation.

Semantic output is limited to 4 MiB before JSON escaping. Oversized output produces
an explicit error, never a truncated envelope. Agent state may already have been
committed before this output check or before a broken pipe. An alert operation
may already have been committed or sent even if no MCP response arrived. Inspect
its retained operation with `wait`, then use native reconciliation and retry
guidance. Process shutdown does not implicitly acknowledge a follow page.

Rust clients can use `fss_core::json_input::parse_mcp_reply` for the outer JSON-RPC
reply. It accounts for the full tool output and JSON escaping. Decode the text
inside the tool result using the applicable native response contract.

## Scope and qualification

This local reference adapter projects the implemented native CLI
operations. It does not implement full universal `AgentRequestEnvelope` ingress,
capability negotiation, arbitrary privacy projections, remote authentication,
asynchronous subscription notifications, durable MCP task projection or FastMCP
integration. Unix request-owned execution is a bounded implementation slice of
FSS-177, not completion of production request ownership or its qualification gate.
The registered session implementations retain their existing
reference limitations. No transport field silently changes those semantics.

The adapter does not qualify the surveillance pipeline or a release gate. Full
request-envelope admission and request-owned production transport remain open
under comprehensive-plan sections 20.6.1, 20.15 and 20.17.

## Contract checks

```sh
cargo test --locked -p fss-cli --bin fss-mcp
cargo test --locked -p fss-cli --test operational_mcp_targets_contract
cargo test --locked -p fss-cli --test mcp_cli_contract
cargo test --locked -p fss-cli --test follow_cli_contract mcp_cancellation
cargo test --locked -p fss-cli --test qsr_query_cli_contract native_cancellation
cargo test --locked -p fss-cli --test tracks_query_cli_contract native_cancellation
cargo test --locked -p fss-cli --test follow_subscription_cli_contract
cargo test --locked -p fss-cli --test mcp_session_lifecycle_contract
cargo test --locked -p fss-cli --test mcp_investigation_contract
cargo test --locked -p fss-cli --test mcp_coordination_contract
cargo test --locked -p fss-cli --test finding_cli_contract
cargo test --locked -p fss-cli --test mcp_control_contract
cargo test --locked -p fss-cli --test agent_effect_cli_contract
cargo test --locked -p fss-cli --test mcp_feedback_contract
```

Unit contracts cover exact dispatch, literal mission text, bounded cumulative
budgets, all twenty-six typed investigation, claim and finding transitions, literal nested intent data,
command and principal clamps, notification nonexecution, unchanged
semantic payloads, framing and output ceilings. Request-owner contracts cover queued
cancellation and pressure, exact IDs, responsive ping, preserving a completed native
result after cancellation, EOF drain, and draining a started worker on malformed input.
Eight session-identity contracts cover permanent retention, exact integer/string IDs,
phase and parameter refusals, the 4096-ID ceiling, closed notifications and native
scope clamps. A controller contract proves exhaustion seals input while accepted
native work drains. Five request-lifetime contracts cover original queue deadlines,
child-region/deadline isolation, actual-result preservation after expiry, quarantine
after panic, output-pressure admission and absolute delivery age through partial
writes and pending flush. The seven exact-production Outbox contracts passed with
the pinned compiler in an isolated standard-library harness. The exact production
response-delivery policy also passed its partial-write/new-metadata/pending-flush
contract in isolation. These results do not establish integrated controller execution. Output-pressure contracts retain IDs across partial writes and
flush, then prove session-level refusal persists after output ownership retires.
Unix process contracts use retained certified-quiet coverage to exercise native follow
cancellation, cancellation of an unstarted session write, live and retired duplicate IDs, late
cancellation, broken output with stdin still open, framing failure and ordinary EOF.
The prepared-effect process contract cancels a native receipt wait and verifies that
the returned prepared receipt and proof pointers survive while all three journals
and the underlying operation remain unchanged, with no relay connection.
Process contracts use real
reference deployments to check cross-surface identity, durable follow retries
and acknowledgments, session lifecycle, case history, world-drift invalidation,
claim lease and ownership fences, immutable finding retry receipts, exact native
plan/dispatch/cancel approvals, lost MCP and relay acknowledgments, retained
receipts without resend, native advisory feedback parity and publication custody, and authority
refusals. Native effect contracts also
hold a complete loopback request to prove that session and case mutation cannot
race an admitted dispatch. Native source-query contracts cancel before dispatch, during verification and at final delivery,
withholding rows and continuations while preserving every source byte and the existing source-read
grants. Included tests are not themselves test-pass or release qualification receipts.

Protocol reference: `modelcontextprotocol/modelcontextprotocol`, specification
`2025-06-18`, `basic/lifecycle`, `basic/transports`, and `server/tools`.


## Read one captured learning proposal

After feedback captures an experience, its learning publication root is also retained in
session orientation and handoff. Recover the complete selected candidate with its exact
root and a currently admitted session of the same principal and immutable mission. The
source session may be cancelled or expired; its complete historical custody must still
verify. The original feedback statement and request are unnecessary. Automatic orientation
and handoff discovery remain session-scoped; see [historical learning](historical_learning.md)
for replacement-session admission and provenance:

```sh
fss explain --json --root DEPLOYMENT --session SESSION \
  --learning-root sha256:PUBLICATION_HEX --view forensic --budget-tokens 8000
```

MCP uses the same native operation and returns the same response bytes:

```json
{
  "name": "explain",
  "arguments": {
    "session": "SESSION",
    "learning_root": "sha256:PUBLICATION_HEX",
    "view": "forensic",
    "budget_tokens": 8000
  }
}
```

The exact proposal statement, applicability JSON, supporting and contradicting citations,
counterexamples, validation and revival requirements, original review/expiry times, experience
fields, and original episode resource-use metadata are carried in the registered cognitive
envelope. Historical assertions remain attributed and uncertain. Review and expiry flags use
the current runtime admission clock; the separately reported evidence time remains unchanged.
Reading never resets a deadline or promotes a candidate.
The response anchor is current authority, while the cognitive basis anchor identifies the
original experience.

Only the selected publication and its retained source closure are hydrated. The reader does
not render or enumerate the full learning inventory, so an inventory that exceeds orientation's
context allowance does not prevent an adequately budgeted selected read. Every required field
must fit the complete response budget; otherwise the entire answer is refused without silently
dropping conditions or uncertainty. The explicit allowance must fit the selected view and the
session's remaining token grant. Forensic defaults to the smaller of 8000 tokens
and the remaining grant. An explicit allowance can reach 16000 within that grant.
The same budget refusals and recovery guidance apply as for bound orientation.
The reference estimate counts the complete wire response at four UTF-8 bytes per token.

Current session ownership, private scope, workspace/journal pins, and the registered explain
grant must all admit the read. Newly opened sessions negotiate that read grant. Existing grants
are never widened implicitly; older sessions lacking it are refused. A stored hash is not
permission. Missing, foreign, corrupt, deleted, indeterminate, or orphaned selected custody
fails closed, even if some immutable bytes remain on disk.

Proposal and experience metadata are returned at H2; source manifest handles remain H0.
No source media is disclosed. Existing locks protect the read; live clock/expiry admission may
append and pin a session record, while the workspace, lease and durable token spend stay
unchanged. The learning selector cannot be combined with event-only `event_id`, `at`, or `custody`;
the CLI also refuses event score-calibration and fusion-policy options. The MCP launcher still
fixes the deployment and principal.
