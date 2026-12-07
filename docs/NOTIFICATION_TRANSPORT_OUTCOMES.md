# Notification transport outcomes

The signed HTTPS webhook, ntfy and Pushover adapters share the same HTTP outcome
classifier. A response is evidence that the request crossed the network boundary;
an HTTP 4xx response cannot establish that nothing was sent or that the external
effect did not happen. Such rejections now return
`ERR-NOTIFY-INDETERMINATE-001` with the retained DNS witness. The original
operation and delivery obligation remain indeterminate, including after journal
reopen. Automatic redispatch is refused, and a policy permitting only proven-failure
escalation cannot use the rejection as its trigger.

A complete response can also race cancellation or expire during the last blocking
read. The transport rechecks its deadline and cancellation before accepting that
response. Any TLS error after the application-write boundary is classified as
post-send uncertainty, including an error whose underlying category concerns
certificate validation. Certificate and credential refusals established before
the application write retain their existing failure classification.

A 2xx response still records only adapter acceptance. It does not prove human
delivery, acknowledgement or a verified terminal obligation. Uncertain outcomes
require the existing independent reconciliation path.

## Bounded response completion

The HTTPS reader now shares the existing strict HTTP/1.0 and HTTP/1.1 head parser.
It accepts at most eight informational heads before the final response and exposes
only final headers as receipt metadata. Heads have a combined 16 KiB limit and
at most 64 fields each. Invalid status lines, malformed fields, duplicate framing
headers, conflicting Content-Length/Transfer-Encoding and unsupported transfer
encodings refuse as indeterminate.

A declared body must finish. A chunked body must reach its zero chunk and complete
bounded trailer section; chunk sizes, extensions, quoted escapes and delimiters are
checked. The configured response allowance covers all consumed heads, body bytes,
chunk framing and trailers together. Trailers are validated and discarded, so they
cannot replace the final relay request/message identifier or change framing.

Unframed responses retain the existing head-only acceptance contract. That path does
not wait for a close-delimited body or claim that such a body completed. The separate
plaintext webhook wrapper retains its original head-only behavior and total-prefix
16 KiB limit. No response body is interpreted as proof of provider delivery.

## Escalation preserves the parent request

The generic `prepare_escalation` API now requires the original primary-route digest
immediately after `parent_payload`. It recomputes the parent's existing request digest
and checks operation identity, idempotency, notification effect class and the policy's
primary channel before preparing a child. Reusing a failed operation with another
event, revision, optional metadata, visual receipt or primary route is refused.
A present visual attachment also passes its existing receipt verifier, preventing
changed JPEG bytes from borrowing an unchanged visual receipt digest.

This generic API prepares children through the legacy system-default effect owner.
It therefore refuses a parent with a different principal, capability or lease fence,
instead of discarding those explicit constraints. Valid default-authority parents
retain the existing distinct-child identity, approved fallback policy and idempotent
retry behavior. There is no weaker compatibility entry point for the old seven-argument
signature; all existing repository callers pass the original primary-route digest.

Three new source-reviewed regression tests cover 15 payload substitutions, route,
policy, class and authority mismatches, full valid payload inheritance, unchanged
in-memory state, unchanged durable journal bytes after reopening, and an exact child
retry without another append. Their Cargo execution remains pending. Run them with:

```sh
cargo test --locked --offline -p fss-reference --lib escalation_binding
```

## Verification boundary — 2026-12-06

The existing loopback contract now covers complete HTTP 400, 401, 403, 404, 409
and 429 responses as well as redirect, truncated response and timeout. Every case
checks a durable indeterminate operation and obligation, journal reopen, refusal
to resend, refusal of failed-only escalation, and unchanged journal bytes after
those refused continuations. The cancellation fixture returns a complete 202
response after requesting cancellation.

These full-TLS regressions were authored and source-reviewed; their native execution
is pending. The development build stopped in unchanged `virtue-next` with ENOSPC,
and the shared execution host repeatedly disconnected and lost temporary build caches.
The complete-response cancellation fixture can detect cancellation at either read
checkpoint; it does not deterministically isolate the newly added final checkpoint.

All 12 new pure parser tests passed with pinned `nightly-2026-08-31` in an isolated
harness: the exact shared head functions plus byte-identical production decoder/test
files, with only `NotifyError` stubbed. They cover fragmentation widths, every truncated
prefix of framed responses, interim/final header separation, aggregate limits, larger
bodies, malformed framing, chunk extensions, binary data, trailers and empty-body
status rules. Pinned formatting, whitespace checks and independent source/API review
also completed. This is not full Cargo linkage, TLS integration, hardware, provider
delivery or release qualification.

Run the affected contract with the repository's pinned toolchain:

```sh
cargo test --locked --offline -p fss-reference --test notify_tls_relays_contract
cargo test --locked --offline -p fss-reference --lib notify::webhook::response
cargo test --locked --offline -p fss-reference --lib alert::webhook
```

This change does not establish a hard wall-clock bound for host DNS or the current
TLS record loops. Those transport limits remain separate work.
