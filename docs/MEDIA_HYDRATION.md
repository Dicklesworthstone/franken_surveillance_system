# Reading an H2 or H3 hydration quote

H2 returns structured evidence. [Native H2](NATIVE_LIVE_EXPLANATION.md) replays the inputs to a retained decision at an exact event revision and anchor. H3 returns privacy-masked JPEG derivatives. Reading these answers confers no permission to change a policy, identify anyone, or act on a device.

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
