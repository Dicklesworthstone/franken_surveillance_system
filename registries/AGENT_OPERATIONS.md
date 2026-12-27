# Agent operation registry

Machine source: `architecture/agent_operations.json`. Semantic protocol: `fss/1`.

Every operation accepts `fss.agent_request_envelope.v1` and returns `fss.agent_response_envelope.v1`. The table names the operation-specific typed request payload; response payloads are an allowlisted set in the machine registry.

The current public snapshot is `gen:fss1:public-v2` in
`architecture/fss1_public_registry.json`. Its only operation-contract addition is
`fss.agent_cognitive_envelope.v2` in the `AOP-006` response allowlist, carrying the
actual context pack and compression receipt for an admitted native probe. Stable
operation/resource IDs, requests, defaults and all existing payloads are unchanged.

`architecture/fss1_public_registry.v1.json` preserves the exact public-v1 bytes and
freeze digest. Existing durable sessions, cases, workspaces and follow pages keep
`reference_contract_basis()` and the original native row encoding. The new payload
requires the explicit `probe_contract_basis()` presentation profile: public-v2 plus
`fss.agent_probe_schema_catalog.v1`, which binds the frozen reference schema catalog
and exact V2 cognitive schema bytes. Basis-aware native selectors refuse mixed or
unknown profiles; the default row codec and V1 schema stay frozen. Both generations
have independent immutable pins checked by the registry validators.

The `retryClasses` in `architecture/agent_operations.json` describe the recovery
labels a response can carry. Use `response_recovery_classes_for_basis` to read
that list. AOP-001 through AOP-013 include additional labels beyond the
original persisted rows. The paid hydration profile keeps its own exact list.
An unavailable operation receipt requires operator action. A plan with
uncertain delivery needs reconciliation before another close attempt.
The checker verifies both
the frozen retry bytes and the complete ordered response list. A label alone
never permits replay. Consult the actual safe-retry guidance, execution
boundary, idempotency identity and outstanding obligations.

Reference admission checks the protocol, ontology and all six registry pins.
Each pin must use SHA-256. A changed, added or removed accepted nightly
invalidates a resume even when the registries match. Refresh and rebase also
require nondecreasing schema, policy, privacy and adapter epochs relative to
the preceding anchor. A handoff must bind the exact negotiated basis, have a
positive lifetime and contain its situation root. Publication accepts at most
4,096 input handles and at most 4,096 distinct children including that root.

The explicit `query --target evidence-hydration` target selects the separate
`gen:fss1:event-hydration-v2` presentation basis. Its exact operation snapshot is
`architecture/agent_hydration_profile.v2.json`, under operation generation
`gen:fss1:hydration-operations-v1`. That target uses `AOP-005` in `cognition_write`
mode, with `durable=true`, `effectful=false`, and both `CAP-AGENT-QUERY-001` and
`CAP-AGENT-EVIDENCE-HYDRATE-001`. It synchronizes session token charges and cursor
state before disclosure; non-continuation retries may incur another charge and
are never advertised as safe read retries. No public verb or resource is added.

This profile adds `fss.agent_evidence_hydration.v1` to its Query response allowlist
and binds the exact composite schema bytes. The default table below, public-v1,
public-v2, probe presentation and their binary fixtures remain unchanged. The
native session, semantic descriptor, hydration request, receipt, artifact and
continuation retain their existing reference-v4 basis; only the explicitly
selected outer presentation uses the new profile. The standalone
`scripts/agent_hydration_profile_checker.py` verifies its exact operation row,
schema bytes, native pins and independent binary fixture without rewriting any
baseline.

The initial `gen:fss1:event-hydration-v1` profile is superseded: its exact wrapper
schema incorrectly excluded generation-zero native sessions. The corrected
wrapper retains `fss.agent_evidence_hydration.v1` and unchanged operation semantics,
but its new exact schema bytes receive a distinct v2 presentation basis. The
initial profile manifest and binary fixture remain byte-for-byte unchanged;
`tests/fixtures/agent_evidence_hydration_profile_v1.schema.json` preserves their
original schema bytes. Neither profile changes native session generation or
upgrades an existing session's grants.

| ID | Name | Owner | Mode | Default view | Typed request payload | Effectful | Durable | Gate | Status |
|---|---|---|---|---|---|---:|---:|---|---|
| `AOP-001` | `session.open` | `fss-agent-session` | `session_control` | `AVIEW-002` | `fss.agent_mission.v1` | no | yes | `QL-AGENT-001` | `specified` |
| `AOP-002` | `session.resume` | `fss-agent-session` | `session_control` | `AVIEW-006` | `fss.agent_handoff_capsule.v1` | no | yes | `QL-AGENT-001` | `specified` |
| `AOP-003` | `session.orient` | `fss-situation` | `read` | `AVIEW-002` | `fss.agent_query_plan.v1` | no | no | `QL-AGENT-001` | `specified` |
| `AOP-004` | `session.follow` | `fss-context-pack` | `read_wait` | `AVIEW-001` | `fss.agent_query_plan.v1` | no | yes | `QL-AGENT-001` | `specified` |
| `AOP-005` | `query` | `fss-query-plan` | `read_compile` | `AVIEW-003` | `fss.agent_query_plan.v1` | no | no | `QL-AGENT-001` | `specified` |
| `AOP-006` | `investigate` | `fss-investigation` | `cognition_write` | `AVIEW-003` | `fss.investigation_state.v1` | no | yes | `QL-AGENT-001` | `specified` |
| `AOP-007` | `plan` | `fss-agent-plan` | `plan_prepare` | `AVIEW-007` | `fss.agent_objective_contract.v1` | no | yes | `QL-AGENT-001` | `specified` |
| `AOP-008` | `commit` | `fss-effect` | `effect_commit` | `AVIEW-005` | `fss.agent_control_plan.v1` | yes | yes | `QL-AGENT-001` | `specified` |
| `AOP-009` | `wait` | `fss-obligation` | `read_wait` | `AVIEW-005` | `fss.agent_query_plan.v1` | no | yes | `QL-AGENT-001` | `specified` |
| `AOP-010` | `cancel` | `fss-obligation` | `lifecycle_effect` | `AVIEW-005` | `fss.agent_query_plan.v1` | yes | yes | `QL-AGENT-001` | `specified` |
| `AOP-011` | `explain` | `fss-explain` | `read_compute` | `AVIEW-007` | `fss.agent_query_plan.v1` | no | no | `QL-AGENT-001` | `specified` |
| `AOP-012` | `handoff` | `fss-handoff` | `continuity_publish` | `AVIEW-006` | `fss.agent_session_capsule.v1` | no | yes | `QL-AGENT-001` | `specified` |
| `AOP-013` | `feedback` | `fss-learning` | `advisory_write` | `AVIEW-007` | `fss.agent_feedback_proposal.v1` | no | yes | `QL-AGENT-001` | `specified` |
| `AOP-014` | `doctor` | `fss-doctor` | `diagnostic_prepare` | `AVIEW-004` | `fss.agent_query_plan.v1` | no | yes | `QL-AGENT-001` | `specified` |

Suboperations such as counterfactual comparison, evidence hydration, work claiming, repair planning, reconciliation, resolution, and adjudication are typed targets or intent families under these operations. They do not create a second public verb universe. An effectful operation still requires its domain capability and ordinary prepare/revalidate/idempotency/fencing semantics.

## Operation lifecycle statuses

`specified` · `active` · `preview` · `deprecated` · `superseded` · `tombstone` · `tombstoned`

## Compatibility classes

`backward_compatible`
