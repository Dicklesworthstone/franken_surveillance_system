# Live Preview Bounded Fan-Out (`FSS-057`)

`crates/fss-reference/src/live_preview_fanout.rs` implements the pure-Rust (`#![forbid(unsafe_code)]`), generation-pinned, pressure-aware multi-client live preview fan-out hub specified by `docs/STREAMING_AND_MEDIA_KERNEL.md` §9 and `FSS-057` (`fss-x4a.12.6`).

## Core Architectural Contracts

- **Source Custody Independence (`INV-003`):** Live preview is a strictly disposable derived view. Staging, shedding, evicting, disconnecting, or closing preview subscribers never blocks or mutates retained source bytes.
- **Root-Last Visibility:** `stage_fragment` places at most one verified keyframe-led fragment into an unpublished staging slot invisible to viewers until `publish_durable` receives matching source-root acknowledgement.
- **Generation-Pinned UI Surface (`INV-041`):** `subscribe` returns an immutable `SurfaceLeaseRef` bound to `(subscriber_id, stream_id, leased_generation, policy_digest, contract_basis_digest, lane, expires_at_ns)`. Stale generations or mismatched surface leases fail closed so stale frames can never be mislabeled live.
- **Shared Bounded Ring & Slow-Consumer Isolation:** All subscribers borrow zero-copy slices (`&[u8]`) directly from one fixed-capacity `VecDeque` ring. Evicting whole unread fragments advances slow viewers with an explicit `FanoutPoll::DiscontinuityGap`; evicting a fragment mid-read fails closed with `FanoutError::PartialFragmentEvicted` (never splicing partial fragments). Unacknowledged byte offers remain charged across disconnect, eviction, or `mark_subscriber_indeterminate`.
- **Pressure Integration (`FSS-121` / `INV-040`):** Integrates `fss_core::media_pressure::evaluate_work_admission`:
  - `Rung1..=Rung4`: deterministically thins optional preview refresh within policy floor (`FanoutStageOutcome::ShedUnderPressure`) without impacting source custody.
  - `Rung5..=Rung6`: rejects new optional `Interactive` subscriptions (`FanoutError::RejectedUnderPressure`), preserves `Incident` lane inspection, and sets `observability_degraded = true` on delivery receipts at `Rung6`.
- **Audio Hard-Off (`INV-008`):** `allow_audio == false` by default; fragments with `audio_present == true` fail closed with `FanoutError::AudioProhibited`.
- **Plane Separation (`INV-010`):** Every `PreviewDeliveryReceipt` and `LivePreviewDrainAudit` reports `may_claim_source_evidence() == false`, `grants_effect_authority() == false`, and `certifies_physical_absence() == false`.

## Registered Digest Domains

- `SCHEMA-DOMAIN-LIVE-PREVIEW-FANOUT-POLICY-001` (`fss.live_preview_fanout_policy.v1`)
- `SCHEMA-DOMAIN-LIVE-PREVIEW-FANOUT-DELIVERY-001` (`fss.live_preview_delivery_receipt.v1`)
- `SCHEMA-DOMAIN-LIVE-PREVIEW-FANOUT-AUDIT-001` (`fss.live_preview_fanout_audit.v1`)

## Qualification & Reproduction

```bash
scripts/e2e/run.sh scripts/e2e/fss_057_live_preview_fanout.sh
```
