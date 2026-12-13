# Session admission and descriptor pins for H2/H3

The existing bounded H2 analytic and H3 visual projection paths now enforce their
session and descriptor preconditions. A request cannot obtain capabilities by
inspecting an old session entry or treat a supplied descriptor digest as an ignored
label. These checks run before selected provenance or media is read and again before
the answer is released.

## Request behavior

| Request scope | Admission rule |
| --- | --- |
| Import with explicit operator grants and no session | Existing bounded projection remains available; H3 also requires the visual launcher grant. |
| Any supplied session, with or without a descriptor pin | Native read-only admission must verify the principal, live workspace, current grants, lifetime, journal and independent ROOT pin. |
| Supplied session generation | It must match the admitted symbol-table generation; a generation without a session is invalid. |
| Event descriptor pin | Reconstruct the actual H0 descriptor from the retained event revision, complete current anchor and admitted session expiry, then compare its exact digest. |
| Import descriptor pin | Refuse: there is no native H0 import descriptor contract. An import or chunk digest is not a substitute. |
| Native live event H2 with explicit operator capability | Pin the exact revision and anchor. This selector rejects a session, descriptor or import and requires the retained live explanation. |

An explicit hydration capability cannot resurrect a revoked, expired or otherwise
inadmissible supplied session. The session's current workspace anchor must match the
immutable source owner. An advanced deployment requires an explicit session rebase;
the hydrator does not silently move the session or select another revision.

Descriptor reconstruction uses `build_event_hydration_catalog`, the same pure
compiler used for H0. It does not manufacture an expiry, weaken the original
descriptor, publish a replacement, or follow an event revision that differs from
the request. The descriptor module is a registered authority boundary: it compares
retained grants and descriptor identities without giving a cognitive projection
permission to mutate authority or perform an effect.

## Final observation and bounded reads

The source owner completes its existing source, privacy and canonical custody checks
before the final session observation. That observation checks retained context
cancellation only; it invokes no arbitrary caller callback after source closure.
It re-admits the session and compares the full session value, workspace revision,
current journal tip and independently pinned ROOT value. A valid change between two
ancestor ROOT pins is observable even when the current journal tip is unchanged.
Fresh incomplete authority or effect tails also withhold the answer.

Canonical metadata, session-journal and ROOT payload reads use the same cumulative
byte/object allowance as the immutable source owner. Allowance is checked before
I/O, each successful payload is charged once, and an unsuccessful read invalidates
the owner so its remaining allowance cannot be reused. H2/H3 pricing reads the
owner's aggregate usage; the journal portion is not added a second time. Existing
general native session readers retain their original accounting.

## Compatibility and remaining integration

This composition admits sessions using the native evidence clock through a read-only
path. A runtime session that cannot be reconstructed in that clock domain is
explicitly refused. The hydrator does not fabricate runtime clock authority or
invoke a runtime admission path that writes a watermark. Explicitly granted import
hydration without a session remains available.

For an event published directly as a native revision, its publication root and
subject digest coincide. H2 therefore includes the committed event-ledger prefix
that covers that revision. An absent, circular or deleted publication proof
withholds the artifact. Legacy events keep their distinct manifest roots.

These are preconditions for the existing bounded H2/H3 projection profile. They do
not add H2/H3 to the native H0/H1 descriptor expansion policy, issue native aliases
or cursors, retain native durable disclosure receipts, or debit lifetime session
tokens. Request-local pricing and output ceilings remain separate from H0/H1's
durable charging. Native runtime-session integration, native import descriptors,
and complete H0–H4 qualification remain open. Native event footage selection
requires the cited frame and active holds for the complete prediction chain.
Earlier decoder dependencies do not become additional output choices.

## Verification boundary

Seventeen focused regressions are authored for actual H0-to-H2 use, wrong pins,
missing/foreign/stale sessions, missing grants, unsupported import pins, journal and
ROOT integrity, revocation, expiry, read-grant narrowing, runtime-clock refusal,
shared allowance exhaustion, callback ordering, journal drift, fresh incomplete
tails and valid ancestor ROOT-pin drift. The CLI/MCP end-to-end contract now obtains
its descriptor from a real evidence-clock session and actual H0 delivery. A second
end-to-end case checks that a real CLI runtime session refuses H2/H3 without payloads,
images or file mutations.

The lifecycle contract obtains its evidence-clock H0 before runtime H0/H1
advance the shared disclosure catalog. It checks the refusal for the runtime
session, then reopens the evidence-clock session at the same revision and anchor.
The transport contract compares CLI, library and MCP responses on a cold site.
Run these regressions with the repository's pinned toolchain. The final stage
uses the release profile and retains the 10 ms warm orientation p99 limit.

```sh
scripts/e2e/rc_t24_contract.sh HEAD
```
