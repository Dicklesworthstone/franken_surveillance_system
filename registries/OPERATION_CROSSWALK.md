# Operation crosswalk registry

Machine source: `architecture/operation_crosswalk.json`. Semantic protocol: `fss/1`.

Crosswalk establishing the exact bijective mapping between registered `fss/1` operations and their presentation and interface surfaces across the CLI, library entry points, and MCP tools, together with stable error and exit identities.

Under AGENTS.md, machine output uses the registered `AgentResponseEnvelope` with stable exit and error identities; no transport may invent a parallel vocabulary.

## CLI surfaces outside the operation bijection

These CLI commands print their own registered schema, never `fss.agent_response_envelope.v1`, so
they are not `fss/1` agent operations: they have no operation ID, library entry point, or MCP tool
and are not part of the operation bijection below. Their schema, execution error identities, and exit
identities are registered all the same (`registries/SCHEMAS.md`, `registries/ERRORS.md`) and are
machine-checked against `REGISTERED_NON_OPERATION_CLI_SURFACES` in `crates/fss-cli/src/crosswalk.rs`.
Argument-grammar failures use the shared `ERR-CLI-*` / `EXIT-CLI-*-002` identities and are not
repeated here.

| CLI Command | Output Schema | Schema Registry ID | Error Identities | Exit Identities |
|---|---|---|---|---|
| `fss status` | `fss.status.v1` | `SCHEMA-STATUS-001` | `ERR-DOCTOR-NOT-A-DEPLOYMENT-001`, `ERR-STATUS-UNREADABLE-001`, `ERR-STATUS-CORRUPT-001`, `ERR-STATUS-OVER-BUDGET-001`, `ERR-STATUS-CHANGED-001`, `ERR-STATUS-CANCELLED-001` | `EXIT-OK-000`, `EXIT-DOCTOR-NOT-A-DEPLOYMENT-004`, `EXIT-STATUS-REFUSED-007` |

## Registered operations

The table names the primary error and the success exit for each operation.
For a live reply use the full `error_identities` and `exit_identities` in
`architecture/operation_crosswalk.json` and the recovery vocabulary of
`architecture/agent_operations.json` for the selected basis. The shared
`dispatch_refusal` row applies only before execution starts, with the dispatch
refusal trace and a null payload. Paid hydration retains its separate recovery
rules. A recovery label alone grants no permission to replay an effect.

For an operation that can change state, reserve enough space for the complete
answer before starting the native owner. The universal ceiling is 4 MiB.
The operational plan and commit owners enforce a 256 KiB reply limit.
A smaller caller budget or authority ceiling refuses the operation up front.
A zero request budget leaves the authority limit in force.

After a native reply arrives, a byte overrun, a mismatched decision fingerprint
or a contract mismatch yields `dispatch_withheld`. The baseline dispatch
envelope has a null payload and records `native_dispatch` in
`executionBoundary.completed`. It preserves the input anchor when supplied,
and the request's idempotency key. The dispatch receipt pins the negotiated
owner basis. The ordered proof pointers identify that basis, the request,
the withheld bytes by digest, the byte count and the effective ceiling.
The budget reports measured reply bytes. Other owner costs remain unknown.
An operation that could change state lands in `possiblyOccurred` with
outcome and task state `indeterminate`. Inspect saved state and reconcile
the original request. A read with a withheld answer is refused. Neither
path grants permission to replay.

For `wait`, an unavailable receipt gives `ERR-OP-RECEIPT-UNAVAILABLE-001`,
`operator_action_required` and `safeRetry=no`. A timeout gives
`ERR-OP-TIMEOUT-001` with a partial observation and permits another read.
That bounded wait exits successfully. A stopped follow, a partially recorded
probe or a saved feedback proposal whose requested follow-up failed can
return evidence with a refusal exit. Preserve the evidence and address the
reported error before taking the next action. A changed supporting case can
invalidate an affordance at preparation or commit. Obtain a new plan in
either case.
Neither result authorizes resending the original effect. Validate each raw
response, its selected operation, basis and exit before comparing surfaces.
Matching retired errors fail the live check even when all transports agree.

Historical receipts retain their stored `ContractBasis`, including the
original error registry digest and operation encoding. The live registry
and recovery additions are checked against their own source revisions.
They do not change the encoding of a persisted request or reinterpret a
retired identity as an active one.

| Operation ID | Operation Name | Owner | CLI Command | Library Entry Point | MCP Tool Name | Primary Error Code | Exit Identity | Status |
|---|---|---|---|---|---|---|---|---|
| `AOP-001` | `session.open` | `fss-agent-session` | `fss session open` | `fss_agent_session::session_open` | `session_open` | `ERR-AUTH-DENIED-001` | `EXIT-OK-000` | `specified` |
| `AOP-002` | `session.resume` | `fss-agent-session` | `fss session resume` | `fss_agent_session::session_resume` | `session_resume` | `ERR-AGENT-HANDOFF-INVALID-001` | `EXIT-OK-000` | `specified` |
| `AOP-003` | `session.orient` | `fss-situation` | `fss session orient` | `fss_situation::session_orient` | `session_orient` | `ERR-AGENT-CONTEXT-INCOMPLETE-001` | `EXIT-OK-000` | `specified` |
| `AOP-004` | `session.follow` | `fss-context-pack` | `fss session follow` | `fss_context_pack::session_follow` | `session_follow` | `ERR-AGENT-RESNAPSHOT-001` | `EXIT-OK-000` | `specified` |
| `AOP-005` | `query` | `fss-query-plan` | `fss query` | `fss_query_plan::query` | `query` | `ERR-AGENT-AMBIGUOUS-001` | `EXIT-OK-000` | `specified` |
| `AOP-006` | `investigate` | `fss-investigation` | `fss investigate` | `fss_investigation::investigate` | `investigate` | `ERR-AGENT-CASE-BUDGET-001` | `EXIT-OK-000` | `specified` |
| `AOP-007` | `plan` | `fss-agent-plan` | `fss plan` | `fss_agent_plan::plan` | `plan` | `ERR-PRECONDITION-STALE-001` | `EXIT-OK-000` | `specified` |
| `AOP-008` | `commit` | `fss-effect` | `fss commit` | `fss_effect::commit` | `commit` | `ERR-EFFECT-INDETERMINATE-001` | `EXIT-OK-000` | `specified` |
| `AOP-009` | `wait` | `fss-obligation` | `fss wait` | `fss_obligation::wait` | `wait` | `ERR-OP-TIMEOUT-001` | `EXIT-OK-000` | `specified` |
| `AOP-010` | `cancel` | `fss-obligation` | `fss cancel` | `fss_obligation::cancel` | `cancel` | `ERR-QUIESCENCE-001` | `EXIT-OK-000` | `specified` |
| `AOP-011` | `explain` | `fss-explain` | `fss explain` | `fss_explain::explain` | `explain` | `ERR-REPLAY-DIVERGED-001` | `EXIT-OK-000` | `specified` |
| `AOP-012` | `handoff` | `fss-handoff` | `fss handoff` | `fss_handoff::handoff` | `handoff` | `ERR-AGENT-HANDOFF-INVALID-001` | `EXIT-OK-000` | `specified` |
| `AOP-013` | `feedback` | `fss-learning` | `fss feedback` | `fss_learning::feedback` | `feedback` | `ERR-AGENT-LEARNING-UNSUPPORTED-001` | `EXIT-OK-000` | `specified` |
| `AOP-014` | `doctor` | `fss-doctor` | `fss doctor` | `fss_doctor::doctor` | `doctor` | `ERR-CLI-RUNTIME-FAILURE-001` | `EXIT-OK-000` | `specified` |

## Presentation and Interface Principles

1. **Total Bijection:** Every registered `fss/1` operation maps to exactly one canonical CLI command, one library entry point, and one MCP tool name. No surface may invent a synonym or unmapped verb.
2. **Unified Envelope:** Every surface returns machine output wrapped in `fss.agent_response_envelope.v1` carrying exact `ContractBasis`, task/obligation state, and stable error/exit identities.
3. **Structured Diagnostics:** Errors produced during parsing or execution map directly to stable machine identifiers registered in `registries/ERRORS.md`.
