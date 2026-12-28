# Reading an H2 or H3 hydration quote

H2 returns structured evidence. [Native H2](NATIVE_LIVE_EXPLANATION.md) replays the inputs to a retained decision at an exact event revision and anchor. H3 returns JPEG derivatives after checking the active privacy policy. Reading these answers confers no permission to change a policy, identify anyone, or act on a device.

**Check each H3 frame before sharing.** A frame marked `no_policy_declared` and `none:no_policy_at_anchor` can show the entire scene. The field `unmaskedAccess: refused` means the reader cannot bypass a mask. It makes no promise that anyone declared one. With a policy, the reader applies it before crop, resize and encoding and verifies its generation again before delivery.

## Select a read

Use `fss capabilities --json --schema-bundle` and keep its digest with the installed program identity. The original reference, probe and paid H0/H1 bases still occupy the first three positions. The three additional bases each select one read-only AOP-005 operation in the forensic view. Compare the **entire** basis. A schema tag, descriptor or session is insufficient to establish a grant.

| Route | Selector for `query` with target `evidence-hydration` | Grant | Payload |
|---|---|---|---|
| Recorded H2 | `level=H2` and an import or descriptor-bound event | `CAP-AGENT-HYDRATE-H2-001` | `fss.agent_hydration_h2.v1` |
| Native H2 | `level=H2`, `native_event=true`, `event_id`, `revision_digest`, exact `anchor` | `CAP-AGENT-HYDRATE-H2-001` | `fss.agent_hydration_h2.v2` |
| Visual H3 | `level=H3` and an import or descriptor-bound event, with explicit visual consent | `CAP-AGENT-HYDRATE-H3-001` | `fss.agent_hydration_h3.v1` |

An import selector supplies `import_id`. A descriptor-bound event supplies `session`, `event_id`, `revision_digest` and `descriptor_digest`. Preserve any anchor and session generation constraints. Native H2 requires its own revision and anchor without a session or a descriptor. See the [closed request shapes](../schemas/agent_media_hydration_request.v1.json), [response branches](../schemas/agent_media_hydration_payload.v1.json), [operation rows](../architecture/agent_media_hydration_profile.v1.json) and [grants](../architecture/media_hydration_capabilities.v1.json).

For a local operator who already has the analytic grant, supply the directory, principal and digest from the import receipt.

```sh
fss query --root "$ROOT" --principal "$PRINCIPAL" --json \
  --target evidence-hydration --level H2 --import-id "$IMPORT_ID" \
  --capability CAP-AGENT-HYDRATE-H2-001
```

* The local CLI trusts its launcher to supply authorized flags. For H3, replace the level and capability and add `--allow-visual-hydration` only after granting visual access. For native H2 the CLI spelling is `--native-event yes`.
* For MCP set `--grant-capability` on the server and, for H3, `--allow-visual-hydration` on that same launcher. Never accept those flags from tool arguments. The result's text block carries the full envelope. Check its verified receipt and JPEG digests against the image blocks.
* For universal Rust dispatch use `RequestEnvelopeSpec::for_operation` with the exact selector. Set the current `privacy-epoch:N` from an authorized read, replacing the initial epoch when needed. Bind the current principal, session, mission, workspace revision and anchor where applicable. The authority supplies the grant. Only a launcher that explicitly consents to H3 should use `dispatch_envelope_json_with_visual_hydration`. Use `outbound_json()` for transport.

Stop on denial or cancellation. A refusal carries no payload or image. Preserve any charged reads. For stale context obtain a fresh authorized view, check the current mask and lease, and rebuild the exact selector. Recheck rights after revocation. Missing custody, a deleted source or missing coverage cannot be repaired by increasing the budget or changing to another level. A missing observation leaves the event unresolved.

## Offline evidence

[The offline reader](../scripts/verify_agent_reply.py) accepts the original three-basis bundle or a complete six-basis bundle. Update an old reader before using the larger export. The reader checks the selected schema, operation, grant, outcome, anchor position and disclosure domains. It recomputes the payload digest, checks the price arithmetic and matches each JPEG to its size, digest, proof pointers and mask notice. It also recomputes refusal identities.

These checks establish consistency within the reply. They cannot authenticate its sender, verify current rights, infer the truth of a model claim or prove that a camera supplied the pixels. Keep trusted file and bundle digests separately. Recheck the original recording and the active policy with their owners before relying on the derivative.

For a successful historical reference-v4 H2 or H3 receipt, keep the exact file bytes, including any transport newline, and an independently retained SHA-256 pin. Pass both to `fss_cli::crosswalk::response::read_historical_media_receipt`. It checks the original ordered payload bytes and receipt domain. It returns the receipt identity only. A parsed and reserialized file can have a different digest. The live reader refuses that historical basis for new media results.

## What the caller pays for

The live pricing profile is `payload_and_retained_bytes_v3`. To check a delivered answer, serialize its entire `payload` object as compact UTF-8 JSON with the original number spellings. Include `budget` itself. Exclude the outer envelope, any trailing newline, JSON-RPC framing and escaping of the envelope in a tool result.

| Quantity | How to check it |
|---|---|
| `serializedBytes` | Count the bytes of the complete payload. The renderer recomputes the size of the nested budget until the byte and token fields stop changing. |
| `payloadTokens` | Divide that byte count by four and round up. The exact ceiling succeeds. One token less withholds the entire payload. |
| `retainedReadBytes` | The immutable source owner debits payload reads from open through final custody and session verification. This includes metadata, rereads and prepaid checks. Filesystem metadata operations are outside this counter. |
| `mediaBytesRead` | The recorded decoder counts chunks it actually loads, including any reopened prediction ranges. A cache hit adds zero. The native owner also counts discovery and final media rehashes. This detail is already included in the retained debit. |
| `storageOperations` | Attempted retained payload reads and reserved checks, including final validation. |
| `budgetVector.bytes` | Add `serializedBytes` and `retainedReadBytes` once. This vector must equal the envelope's consumed vector. |
| `privacyExposure` | A delivered H2 costs 0.25 and H3 costs 0.5. The requested and remaining vectors account for the same disclosure. |

The shared read limits remain 128 MiB and 65,536 attempts. The complete envelope must fit 256 KiB for H2 or 1 MiB for H3. The byte allowance in the summary adds the read ceiling and the response ceiling for reporting. Neither can borrow capacity from the other. H3 separately enforces the caller's cumulative `max_h3_bytes` over the encoded JPEGs before base64, capped at 512 KiB over at most four frames.

A nonzero universal `budget.bytes` also limits each wire message and the sum of retained reads and delivered payload bytes. To admit the same successful read, allow at least the maximum of the serialized request size, the complete response size and `budgetVector.bytes`. The wire messages share no extra credit with that sum. Zero leaves the built-in bounds in place. A smaller response ceiling on the launcher can still withhold the envelope.

On a refusal no payload is delivered, so output tokens and disclosure are zero. The envelope keeps the retained reads already debited. The read-only projection does not debit a durable H0/H1 session token ledger. Those profiles keep their existing charges and cursor rules. Historical `payload_proportional_v2` quotes used a preliminary size and only the media part of the read cost. Preserve the original quote when replaying old evidence.

## Codec work and identity

The unit counters are separate from tokens and bytes. They do not measure wall time, processor instructions or energy.

* Recorded MJPEG charges both decoder attempts when a grayscale image follows an unsupported color interpretation.
* Recorded AVC and HEVC share one allowance across all requested ranges at the recorded activity owner's default work bound. The model `encoded_bytes_plus_coded_luma_capacity.v1` reserves parameter bytes and coded picture capacity before decoding, including reference pictures and reordered output.
* The native decoder reports its own metered JPEG work or admitted video source bytes and output pixels. The JPEG encoder supplies its work count for each completed derivative.

An interrupted decode can consume work even though there is no completed codec report. Refusals label that limitation. A delivery budget cannot authorize an extra frame or suppress a privacy check. Reducing the number or dimensions of derivatives can lower the returned size. Changing a token ceiling alone cannot restore a revoked grant or missing custody.

The H2 explanation and H3 frame and aggregate receipts identify their existing evidence and transformation inputs. Changing only the token ceiling preserves those identities. The envelope payload digest binds the delivered cost report as well. Recompute that digest when comparing payloads.

## Reproduction

The synthetic fixtures in `crates/fss-cli/tests/hydration_h2_h3_contract.rs` compare requested, consumed and remaining costs against the wire payload. The CLI library tests cover native events, decimal transitions, large derivatives, prediction dependencies, grayscale fallback and the independent JPEG ceiling.

```sh
rch exec -- cargo test --locked --offline -p fss-cli --test hydration_h2_h3_contract
rch exec -- cargo test --locked --offline -p fss-cli --lib query_cmd::hydration
rch exec -- cargo test --locked --offline -p fss-cli --test event_hydration_query_cli_contract
```

Run the installed proof from the repository root with `FSS_BIN` set to the absolute path of the installed `fss`. The package must also contain `fss-file`, `fss-event` and `fss-mcp`. The standalone reader uses Python's `jsonschema` and `referencing` packages.

```sh
python3 -B -m unittest -v tests.test_rc_t202_hydration
```

The test imports three synthetic recordings into temporary sites. It exercises exact prices, one-unit shortfalls, denied reads and a previewed full-frame mask. It checks altered replies even after recalculating their payload hashes. On Linux, set `FSS_TRACE_HYDRATION=1` to compare CLI retained-read charges with `/usr/bin/strace` counts. The trace omits buffer contents. The comparison deducts the 52-byte framing header of each immutable spool object from physical reads. The MCP comparison uses the same priced payload and checks the derivative bytes on both channels.
