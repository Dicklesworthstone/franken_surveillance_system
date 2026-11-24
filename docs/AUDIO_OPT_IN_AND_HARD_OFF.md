# Audio Opt-In and Hard-Off Governance (`DOC-010`)

This document specifies the executable contract, six-stage capability separation, zero-artifact hard-off proof, explicit opt-in preconditions, microphone-fault video orthogonality, and verification evidence for **`DOC-010` (`fss-x4a.5.10`)**.

## Owning implementation

- Crate: `crates/fss-core` (`#![forbid(unsafe_code)]`, Rust 2024, pure Rust, zero floats, zero ambient I/O, zero wall clocks).
- Module: [`crates/fss-core/src/audio_governance.rs`](../crates/fss-core/src/audio_governance.rs).
- Test & E2E suite:
  - [`crates/fss-core/tests/doc_010_audio_opt_in_and_hard_off.rs`](../crates/fss-core/tests/doc_010_audio_opt_in_and_hard_off.rs)
  - [`scripts/e2e/doc_010_audio_opt_in_and_hard_off.sh`](../scripts/e2e/doc_010_audio_opt_in_and_hard_off.sh)

## Six separately capability-scoped stages

Audio is **disabled by default (`AudioMode::HardOff`)** across six independent capability stages (`AudioCapabilityStage`):

1. `Acquisition` — hardware/driver/protocol capture or audio packet ingest
2. `Decode` — codec decompression into PCM or spectral frames
3. `Storage` — local durable capsule/spool persistence
4. `Inference` — anomaly gate, speech transcription, or synchronized audio-video models
5. `Export` — operator or incident bundle export
6. `RemoteTransfer` — ATP, remote archive replication, or cloud relay

**Non-inheritance invariant (`§22.3`):** a camera advertising audio (`camera_advertises_audio == true`) or a caller holding video/camera authority (`video_capability_granted == true`) **never** implies permission for any of the six audio stages. Granting one audio stage never grants any other stage.

## Explicit opt-in preconditions (`§12.8`, `§22.3`, `PRIV-009`, `RISK-028`)

Enabling `AudioMode::ExplicitOptIn` requires all of:

- Non-empty bounded `jurisdiction_id` and non-laboratory `consent_record_digest`;
- Non-empty bounded `zone_id` outside `BystanderExclusionZone` (`PRIV-009`) and `ChildrenOrPrivateInterior` (`RISK-028`);
- Explicit `AudioPurpose`, bounded retention (`1..=MAX_AUDIO_RETENTION_SECS`), `transcript_and_embedding_deletion_bound == true`, and non-laboratory `redaction_export_policy_digest`;
- Separate admission flags for speech transcription (`speech_transcription_admitted`) and synchronized audio-video models (`av_sync_model_separately_admitted`);
- `allow_audio_only_person_identification == false` (`§12.8`: audio alone cannot identify a person in the reference profile);
- Distinct original (`SourceAudioCustody`) vs derived (`DerivedPcmFrame`, `DerivedAnomalyScore`, `DerivedTranscript`, `DerivedAudioEmbedding`, `RedactedExportAudio`) artifact identities (`INV-010`, `may_claim_source_evidence == false`, `untrusted_taint == true`, `grants_effect_authority == false`).

## Hard-off zero-artifact verification & microphone-fault orthogonality

- `verify_zero_audio_artifacts` verifies artifact manifests and scans raw byte buffers (up to `MAX_AUDIO_SCAN_BYTES`) for leaked `RIFF..WAVE`, `fLaC`, `OggS`/`OpusHead`, ISO-BMFF `soun`/`mp4a`, and ADTS AAC signatures, as well as audio track/derived-feature declarations.
- `evaluate_microphone_fault` enforces `§12.8`: microphone failure marks audio `KnowledgeState::NotObservable` / `Completeness::NotObservable` with `certifies_acoustic_absence == false`, while preserving `video_coverage_remains_valid == true` unless `policy.video_requires_audio == true` (`false` by default).
- `AudioOperatorStatusProjection` exposes unambiguous operator state distinguishing hardware advertisement (`camera_advertises_audio`) from active capture (`audio_capture_active`), per-stage grant flags, refusal counts, and hard-off zero-artifact status.

## Registered canonical digest domains

Registered in [`registries/DIGEST_DOMAINS.md`](../registries/DIGEST_DOMAINS.md):

1. `SCHEMA-DOMAIN-AUDIO-GOVERNANCE-POLICY-001` — `fss.audio_governance_policy.v1`
2. `SCHEMA-DOMAIN-AUDIO-GOVERNANCE-RECEIPT-001` — `fss.audio_governance_receipt.v1`
3. `SCHEMA-DOMAIN-AUDIO-GOVERNANCE-AUDIT-001` — `fss.audio_governance_audit.v1`
4. `SCHEMA-DOMAIN-AUDIO-ZERO-ARTIFACT-PROOF-001` — `fss.audio_zero_artifact_proof.v1`

## Verification

```sh
scripts/e2e/run.sh scripts/e2e/doc_010_audio_opt_in_and_hard_off.sh
```

## Explicit claim boundary (No-Claim)

This contract verifies deterministic pure-Rust audio capability scoping, hard-off refusal, zero-artifact container/manifest verification, opt-in privacy/zone preconditions, pressure shedding, and crash/restart recovery. It does not assert live hardware microphone driver mute-switch compliance on physical third-party cameras (covered separately by device lab suites) or `GATE-120` release authority.
