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

## Verification boundary — 2026-12-06

The existing loopback contract now covers complete HTTP 400, 401, 403, 404, 409
and 429 responses as well as redirect, truncated response and timeout. Every case
checks a durable indeterminate operation and obligation, journal reopen, refusal
to resend, refusal of failed-only escalation, and unchanged journal bytes after
those refused continuations. The cancellation fixture returns a complete 202
response after requesting cancellation.

These Rust regressions were authored and source-reviewed. Native execution is
pending: the development build stopped in unchanged `virtue-next` with ENOSPC,
and the shared execution host subsequently disconnected. No changed-code test
pass, hardware qualification, provider delivery or release qualification is
claimed.

Run the affected contract with the repository's pinned toolchain:

```sh
cargo test --locked --offline -p fss-reference --test notify_tls_relays_contract
```

This change does not establish a hard wall-clock bound for host DNS or the current
TLS record loops. Those transport limits remain separate work.
