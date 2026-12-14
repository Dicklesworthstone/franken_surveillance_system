# Native observer frame production

This slice connects ordinary daemon ticks to optional semantic observer sessions (RC-25).
Observer input is derived from the same privacy-masked pixels consumed by the existing perception
cascade, and admission requires a verified retained source. Primary capture and source publication
keep their existing ownership.

## Admission and handoff

The supervisor resolves privacy bindings and camera health before selecting at most one candidate
per camera. Perception moves the selected input it already masked and consumed into a zeroizing
handoff. It does not decode a second source. Only a successful, published perception pass can
supply a candidate; forced model probes cannot produce observer input.

One earlier candidate per camera can wait for its GOP to be published by the ordinary source
owner. New frames do not replace that candidate indefinitely. Idle ticks retry it with shared,
bounded pack and receipt-proof work. Immediately before worker admission, native storage checks
source membership, committed publication, current deletion authority and the exact retained
privacy receipt. Failure erases the candidate or leaves an explicitly pending source.

Admission also requires an enabled nonrevoked watch, an explicit unexpired footage-rights lease,
a supported ready provider with an explicit price bound, an exact privacy binding, a streaming
source without a gap or hold, and current source generation and health. The canonical observer
region must grant ReadMedia for that sensor and ModelInfer for the exact pinned local model or
canonical owner-hosted endpoint. Startup defines the immutable upper bound of that authority.

Default LocalOnly watches have no network endpoint authority. Local inference reuses the verified
RGB detector already resident in perception, with the exact configured package digest and the
existing license checks. Unsupported activity-only models and mismatched packages remain
unavailable without stopping source recording. The observer does not reload model weights.

Owner-hosted LAN providers need an explicit admitted rate card; startup does not assume they are
free. Cloud and investigation-on-demand background observation remain unavailable through this
producer. Existing endpoint and egress-firewall checks remain in force.

## Queue ownership and cancellation

After source proof succeeds, the manager reserves worker capacity before any luma-to-RGB
allocation. A private, noncloneable ticket pins the source identity, selected provider, watch,
complete privacy policy, current epochs, absolute expiry and canonical cancellation signal.
The reservation stays attached through command admission, pre-roll, pending flush and inference.
Automatic fallback cannot reuse a ticket for another provider.

The pending source stage has a 16 MiB allowance that includes pinned source residency, the masked
derivative and conversion work. The worker stage has a separate 16 MiB allowance, a maximum of
32 outstanding frames, and at most two frames per camera. Each frame is limited to 6 MiB of RGB;
luma conversion reserves the input and output together. These stage allowances total 32 MiB,
excluding separately bounded primary capture, model state and encoded transport buffers.
Idle pre-roll retains at most one ticket per camera and uses at most half the worker byte
allowance, leaving room for a wake frame. Quiet-to-wake delivery preserves the earlier admitted
pre-roll before the new frame. Dropped or expired buffers release their reservations.

Source freshness is bounded by the watch's memory gap and a ten-second maximum. The ticket's
expiry is also bounded by footage and credential leases and the admission time plus the provider
request deadline. Waiting for GOP publication does not consume a newly admitted request's entire
provider deadline, and the source timestamp remains unchanged so that delay is still visible.

Workers check current time before each camera, provider selection, encoding and submission.
Privacy barriers, watch/provider reload, rights or schedule expiry, and canonical cancellation
invalidate queued work. Supported stateless drivers also receive a cancellation callback that
checks the ticket during inference. Empty expired cameras become idle after their terminal reset;
they do not repeatedly create reset events or keep worker stepping alive.

## Evidence and status

The source digest always names the original CameraFrame bytes. The masked-pixel digest is a
separate field in the exact perception privacy receipt. Admission proves retained source custody
at that storage snapshot. The ticket does not reread the source store during inference and cannot
promise future retention or replace consumption-time source revalidation in a later reader.

ObserverProducerStatus exposes process-local considered, submitted, refused, pending, expired and
peak-byte counts. Submission means ownership passed to the bounded queue; it does not establish
provider delivery, accepted inference or a durable observer result. Genuine refusals use the
existing coalesced retained-observer event path. Routine sampling decisions do not manufacture
source-coverage gaps. Observer cognition grants no effect authority and is not evidence of
physical absence.

## Validation boundary

The Rust contracts use ordinary supervisor ticks, synthetic sources, native stored privacy policy
and the real redaction gate. Deterministic backend witnesses observe the final handoff without
external endpoints. They cover source and derivative identity, source-publication delay, missing
or invalid policy, exact scope refusal, expiry, sampling, queue pressure, cancellation and another
camera's progress. Storage proof tests separately cover retained source and privacy mismatches.

Rust compilation and execution require the exact pinned nightly and dependency closure. Syntax
parsing and semantic registry checks do not substitute for those runs. The authored tests have
not been executed in this session. RC-25 and RC-T18 remain open pending native execution and the
full independent qualification matrix.

The named bounded fixture runner is `scripts/e2e/rc_t18_contract.sh <commit>`. It uses an
immutable git archive, offline locked dependencies, and requires every listed Rust assertion
to report success. Its presence is not a passing qualification result.
