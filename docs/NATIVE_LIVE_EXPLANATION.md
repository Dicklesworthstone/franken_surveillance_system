# Native live incident explanations

Native live incidents retain the inputs that explain why a matched pair produced an event. H2 can reopen those inputs after restart and return the actual fusion result, including held and uncalibrated outcomes. The explicit native-event mode reads an existing deployment under an operator-granted capability; it does not open a session, change an event, dispatch an alert, or disclose media.

## Read one exact native event

First obtain the current event revision and complete anchor from the deployment's event query:

```sh
fss query \
  --root=/srv/franken/site \
  --principal=principal:operator \
  --target=events
```

Set `FSS_EVENT_ID`, `FSS_EVENT_REVISION`, and `FSS_EVENT_ANCHOR` to the exact returned strings. Then request the explanation:

```sh
fss query \
  --root=/srv/franken/site \
  --principal=principal:operator \
  --target=evidence-hydration \
  --level=H2 \
  --native-event=yes \
  --event-id="$FSS_EVENT_ID" \
  --revision-digest="$FSS_EVENT_REVISION" \
  --anchor="$FSS_EVENT_ANCHOR" \
  --capability=CAP-AGENT-HYDRATE-H2-001 \
  --budget-tokens=1000000
```

The anchor has **all five components**:

```text
anchor:<16-lowercase-hex-site-label>:<commit-sequence>:<none-or-eN>:<64-lowercase-hex-binding>
```

For example, this is a syntactically complete token, not a usable pin for your deployment:

```text
anchor:0123456789abcdef:17:e3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

The site label is derived from the site lineage. The binding commits the complete authority and effect-history position; `none` means no effect journal existed, whereas `e0` names an existing journal with zero committed records. Numbers use canonical decimal spelling. Copy the full token rather than constructing one from an event hash or commit count. A changed head requires a fresh event query and an explicit choice of the new revision and anchor. See [the anchor implementation](../crates/fss-reference/src/agent_follow.rs).

This mode requires H2, an event ID, its exact current revision, and the exact current anchor. It rejects session, generation, descriptor, import, continuation, and visual options. Missing `CAP-AGENT-HYDRATE-H2-001` refuses before the deployment is opened. The principal is an audit label; the operator controls the command's grants.

The existing descriptor-bound H0/H1/H2/H3 routes retain their own admission rules. Native-event H2 is a separate source mode and never substitutes an event digest for an H0 descriptor or falls back to file-import provenance. A native event written before complete explanation retention was introduced can therefore refuse H2 even though its event summary remains queryable. See [CLI admission](../crates/fss-cli/src/event_hydration_query_cmd.rs) and [native H2 execution](../crates/fss-cli/src/query_cmd/hydration/h2.rs).

## Use the same mode through MCP

The operator fixes the deployment, principal, and capability at server launch:

```sh
fss-mcp \
  --root /srv/franken/site \
  --principal principal:operator \
  --grant-capability CAP-AGENT-HYDRATE-H2-001
```

After normal MCP initialization, call the existing `query` tool. Replace the three example identity values below with the exact event-query result:

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "query",
    "arguments": {
      "target": "evidence-hydration",
      "level": "H2",
      "native_event": true,
      "event_id": "event:live:0123456789abcdef0123456789abcdef",
      "revision_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
      "anchor": "anchor:0123456789abcdef:17:e3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "budget_tokens": 1000000
    }
  }
}
```

The wire flag is the JSON Boolean `true`, not a string or number. Clients cannot supply capabilities, root, principal, or privacy overrides. No visual-hydration grant is needed for H2. The adapter uses the same parser and native H2 executor as the CLI. The closed request contract is [agent_event_hydration_query.v1.json](../schemas/agent_event_hydration_query.v1.json).

## Read the result correctly

Successful responses use payload schema `fss.agent_hydration_h2.v2` and receipt domain `fss.hydration.native_h2_receipt.v1`. The `nativeExplanation` object separates:

| Fields | Meaning |
|---|---|
| `currentRevisionDigest`, `currentEventState` | The exact current lifecycle revision requested by the operator. |
| `producingRevisionDigest`, `producingEventId`, `producingEventRevision`, `producingSupersedes` | The immutable event revision whose matched observations produced this explanation. |
| `observations`, `matchMechanism`, `matchingPolicy`, `clockReceipts` | The selected camera-local observations, bounded matching inputs, and available estimator state. |
| `fusionQuery`, `fusionOutcome` | Replayed numerical inputs and policy, actual common-cause clusters, supporting count, exclusions, uncalibrated reasons, margins, and retained counterfactual decisions. |
| `currentPrivacyBindings` | The current sensor policy and generation admitted for disclosure. |
| `explanationDigest`, `projectionDigest`, receipt and proof pointers | The immutable input proof and the current admitted projection. |

An operator review can change current state while preserving the original explanation. The reader follows the exact native supersedes history to the declared producer and verifies that producer strictly; it does not reinterpret an adjudication as the model's original result. Corroboration satisfaction reflects the producer's actual independent-support policy and alert outcome.

The proof stores both selected observations, complete historical topology, available clock receipts, the fusion query, the full fusion outcome, and the actual historical score-count tables used. Each table is reconstructed and its applied score calibration must reproduce the query. The event binds the proof through a non-supporting derived edge, so explanation metadata does not create another independent source. See [proof replay](../crates/fss-reference/src/ingest/live_corroborate/proof/verify.rs) and [producer history admission](../crates/fss-reference/src/retained_source/native/h2/history.rs).

## Privacy, deletion, and custody

The native reader admits the exact current event declaration and reads the complete proof through one immutable metadata owner. It checks current policy bindings and masked model/cascade receipt lineage before releasing image or ground coordinates. Missing, corrupt, deleted, mismatched, or spatially masked inputs refuse the complete explanation. Removing a later policy declaration cannot silently reinterpret an originally masked producer as having no policy. Final revalidation detects changes before release.

H2 does not reopen raw GOP media or create source-retention holds. It retains and checks metadata and referenced identities; deletion of a logical source, model, cascade, or privacy reference can still veto disclosure. Ordinary source expiry does not establish current raw-source custody.

These explicit output boundaries matter:

- Track IDs are scoped to the camera and stream. No global person or physical identity is established.
- Historical count-table replay does not certify empirical calibration quality, current calibration activation, or current camera geometry.
- Clock receipts describe the latest sensor estimator state at match time. `observationClockReplayCertified` is false; they do not certify replay of each observation's original clock sample.
- `rawSourceCustodyVerified` is false. Native H3 has separate source, decode, and visual privacy admission.

See [native explanation admission](../crates/fss-reference/src/retained_source/native/h2.rs) and [the v2 projection](../crates/fss-cli/src/query_cmd/hydration/h2_native/render.rs).

### Mixed reference deletion history

The daemon's native proof publisher cannot certify the separate reference deletion-plan journal merely by checking native pack tombstones. If committed history contains reference deletion-record/completion authority, or a reserved reference deletion batch is forwarded, it blocks publication of new explanation-bearing live events with an unverified-deletion-history refusal. The barrier is reconstructed from history on restart and is not cleared by replacing a deletion object's current alias. It does not turn ordinary metadata events into live-proof events.

This is an explicit unsupported authority combination, not a missing proof file to regenerate. There is no bypass flag. The reference deletion owner must be integrated before that history can safely authorize new native live explanations. Existing read paths still enforce their current deletion restrictions. See [the publication fence](../crates/fss-daemon/src/storage/live_evidence.rs) and [forwarded deletion detection](../crates/fss-daemon/src/storage_types.rs).

## Bounds and refusal handling

| Bound | Limit |
|---|---:|
| Complete retained proof for one matched decision | 8 metadata objects, 512 KiB aggregate |
| Retained proof bytes accumulated per ingest/perception batch | 16 MiB; repeated inputs are charged before deduplication |
| Native producer-history walk | 64 revisions including current and producer |
| CLI/MCP native H2 requested token ceiling | 1 through 1,000,000 tokens |
| Complete H2 payload and final response envelope | 256 KiB each |
| Shared retained-read allowance | 128 MiB and 65,536 read attempts |

A large token ceiling does not enlarge the proof, history, read, or output bounds. H2 returns a complete projection or a refusal with a null payload; it has no H1 continuation cursor. Refresh stale pins after `ERR-AGENT-RESNAPSHOT-001`. Supply the operator's grant for `ERR-CAPABILITY-DENIED-001`. `ERR-HYDRATION-BOUNDS-001` means the complete request exceeded an admitted bound; increasing token budget helps only when tokens were the limiting resource. Privacy, deletion, or missing-proof refusals cannot be repaired by raising a budget or substituting identities.
