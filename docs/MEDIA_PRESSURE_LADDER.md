# Registered Media Pressure Degradation Ladder (`FSS-121` / `INV-040`)

`crates/fss-core/src/media_pressure.rs` implements the deterministic, pure-Rust (`#![forbid(unsafe_code)]`), generation-fenced media pressure degradation ladder specified by `docs/STREAMING_AND_MEDIA_KERNEL.md` §12 and `docs/PERFORMANCE_AND_MECHANICAL_SYMPATHY.md` §§12–13, 19.8.

## Registered Degradation Order (`MediaDegradationRung`)

When integer basis-point pressure (`0..=10_000`) across memory/buffer pools (`FSS-058`), decode queues (`FSS-054`), CPU, thermal headroom, local spool, archive backlog, optional accelerator availability (`DEP-INV-009`), or telemetry freshness exceeds policy thresholds, the ladder engages cumulative measures in strict registered order:

1. `Rung1ReduceUiThumbnails` (`ResourcePressure::Elevated`): reduce optional UI thumbnails and live preview refresh rate.
2. `Rung2ReduceSemanticRefinement` (`ResourcePressure::Elevated`): reduce expensive semantic refinement and secondary model stages (also engaged when optional accelerator telemetry is absent under `DEP-INV-009`).
3. `Rung3ReduceAnalysisSampling` (`ResourcePressure::Constrained`): reduce analysis sample rate and spatial resolution strictly above the owner-declared `AnalysisPolicyFloor`.
4. `Rung4DelayNonUrgentArchive` (`ResourcePressure::Constrained`): delay non-urgent remote archive replication while preserving local spool custody (`preserve_local_spool_always == true`).
5. `Rung5RejectNewOptionalWork` (`ResourcePressure::Constrained`): explicitly reject new optional queries, background compaction, embeddings, and speculative work with `MediaPressureRecoveryGuidance::WaitForPressureRecovery`.
6. `Rung6MarkObservabilityDegraded` (`ResourcePressure::Critical`): mark observability degraded (`KnowledgeState::NotObservable` or `KnowledgeState::Stale`, `Completeness::Partial`) and emit an explicit `ObservabilityDegradationWitness` with `certifies_physical_absence() == false` and invalidated negative claims.

## Non-Droppable Protected Custody (`INV-003`, `INV-040`)

At every rung `Rung0Nominal..=Rung6MarkObservabilityDegraded` and across every `MediaSchedulingLane`, the five protected custody classes are unconditionally returned as `WorkAdmissionDecision::MustAdmitProtected`:

- `SourceEvidenceCustody`
- `ContinuityRecord`
- `AuthorityDelta`
- `CommittedEffect`
- `RequiredDeletionObligation`

Policies attempting to disable `preserve_local_spool_always` or `forbid_dropping_protected_classes` fail closed with `MediaPressureError::ProtectedClassShedForbidden`.

## Hysteresis, Staleness, and Fault Containment

- **Escalation vs. Recovery:** upward escalation is immediate and records all newly engaged rungs `previous+1..=next`; downward recovery steps down strictly one rung at a time only after `min_dwell_steps_before_recovery` consecutive fresh readings at or below `escalation_bps - hysteresis_bps`.
- **Staleness fail-closed:** stale telemetry (`age > max_telemetry_age_ns`) refuses downward relaxation; prolonged staleness (`age >= stale_fail_closed_age_ns`) escalates to `Rung6MarkObservabilityDegraded` with `KnowledgeState::Stale`.
- **Idempotency & Crash/Restart:** exact duplicate `(sequence, telemetry_digest)` replays return the cached receipt (`replayed_idempotent = true`); conflicting duplicates fail closed (`IdempotencyConflict`); self-authenticating `MediaPressureCheckpoint` export/restore supports deterministic crash recovery while rejecting tampered checkpoints (`CorruptCheckpoint`).
- **Plane Separation (`INV-010`):** all receipts report `may_claim_source_evidence() == false`, `grants_effect_authority() == false`, `certifies_physical_absence() == false`, and `may_drop_protected_class() == false`.

## Registered Digest Domains

- `SCHEMA-DOMAIN-MEDIA-PRESSURE-POLICY-001` (`fss.media_pressure_ladder_policy.v1`)
- `SCHEMA-DOMAIN-MEDIA-PRESSURE-DECISION-001` (`fss.media_pressure_decision_receipt.v1`)
- `SCHEMA-DOMAIN-MEDIA-PRESSURE-AUDIT-001` (`fss.media_pressure_transition_audit.v1`)

## Qualification & Reproduction

```bash
scripts/e2e/run.sh scripts/e2e/fss_121_media_pressure_ladder.sh
```
