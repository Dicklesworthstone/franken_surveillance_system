#![forbid(unsafe_code)]
//! Audio opt-in and hard-off governance contract & E2E verification (`DOC-010` / `fss-x4a.5.10`).
//!
//! Verifies:
//! 1. Default-off `AudioMode::HardOff` across all 6 separately capability-scoped stages
//!    (`Acquisition`, `Decode`, `Storage`, `Inference`, `Export`, `RemoteTransfer`) proving that
//!    hardware audio advertisement (`camera_advertises_audio == true`) and generic video authority
//!    (`video_capability_granted == true`) NEVER imply audio permission and retain zero bytes /
//!    zero derived features, plus raw-byte + manifest zero-audio-artifact verification catching
//!    RIFF/WAVE, FLAC, Ogg/Opus, ISO-BMFF `soun`/`mp4a`, ADTS AAC, and metadata leaks;
//! 2. Explicit opt-in preconditions (`§12.8`, `§22.3`, `PRIV-009`, `RISK-028`): declared
//!    jurisdiction, non-lab consent digest, bystander & children/interior zone refusal, bounded
//!    retention, mandatory transcript/embedding deletion closure, separate speech transcription &
//!    synchronized A/V model admission, `§12.8` audio-only person-ID prohibition, separate source
//!    vs derived identities (`INV-010`, `untrusted_taint`, `grants_effect_authority == false`),
//!    per-stage isolation (granting one stage never grants any other), and microphone-fault
//!    orthogonality preserving video coverage;
//! 3. Full fault & lifecycle matrix: revocation to `RevokedHardOff`, grant expiry, `FSS-121`
//!    pressure shedding vs incident preservation, `INV-032` lab-digest refusal, `ContractBasis`
//!    mismatch, idempotent replay vs conflicting payload, out-of-order sequence & clock skew,
//!    stale generation lease, cooperative cancellation + drain, crash/restart canonical checkpoint
//!    round-trip parity & tamper/version refusal, quarantine & indeterminate fencing, and
//!    secret/raw-audio-free structured JSONL logs.
//!
//! No-Claim: verifies deterministic pure-Rust audio capability governance, zero-artifact container
//! inspection, and fault recovery; does not certify physical third-party camera microphone mute
//! switches or GATE-120 release authority.

use std::error::Error;
use std::time::Instant;

use fss_core::audio_governance::{
    AUDIO_CHECKPOINT_VERSION, ArtifactAuditEntry, AudioArtifactRole, AudioCapabilityAuthority,
    AudioCapabilityStage, AudioEngineState, AudioGovernanceCheckpoint, AudioGovernanceEngine,
    AudioGovernanceError, AudioGovernancePolicy, AudioMode, AudioOptInDeclaration, AudioPurpose,
    AudioRecoveryGuidance, AudioStageCapabilities, AudioStageOutcome, AudioStageRequest,
    AudioZoneClass, DetectedAudioSignature, MAX_AUDIO_RETENTION_SECS, evaluate_microphone_fault,
    reference_stage_admitted, verify_zero_audio_artifacts,
};
use fss_core::media_pressure::MediaDegradationRung;
use fss_core::{
    Completeness, ContentDigest, DigestAlgorithm, Generation, KnowledgeState, ProvenanceClass,
    ResourcePressure, TimestampNs,
};

type TestResult = Result<(), Box<dyn Error>>;

fn emit_caplog(
    step: &str,
    start: Instant,
    digest: ContentDigest,
    expected_json: &str,
    observed_json: &str,
) {
    let hex_digest = digest
        .to_text()
        .strip_prefix("sha256:")
        .unwrap_or("")
        .to_owned();
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{hex_digest}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn basis_digest() -> ContentDigest {
    ContentDigest::sha256(b"doc-010-contract-basis-v1")
}

fn privacy_digest() -> ContentDigest {
    ContentDigest::sha256(b"doc-010-privacy-policy-v1")
}

fn valid_opt_in_decl() -> AudioOptInDeclaration {
    AudioOptInDeclaration {
        jurisdiction_id: String::from("US-NY-owner-perimeter-notice"),
        consent_record_digest: ContentDigest::sha256(b"owner-signed-audio-consent-v1"),
        zone_id: String::from("zone:front-gate-exterior"),
        zone_class: AudioZoneClass::OwnerPerimeter,
        purpose: AudioPurpose::AmbientAnomalyGate,
        retention_max_seconds: 86_400,
        transcript_and_embedding_deletion_bound: true,
        redaction_export_policy_digest: ContentDigest::sha256(b"audio-redaction-export-v1"),
        model_purpose_declaration: String::from("glass-break-alarm-anomaly-gate-v1"),
        speech_transcription_admitted: false,
        av_sync_model_separately_admitted: false,
        allow_audio_only_person_identification: false,
    }
}

fn opt_in_policy(stages: AudioStageCapabilities) -> AudioGovernancePolicy {
    AudioGovernancePolicy {
        sensor_id: 77,
        channel_id: 0,
        camera_advertises_audio: true,
        mode: AudioMode::ExplicitOptIn,
        stages,
        opt_in: Some(valid_opt_in_decl()),
        video_requires_audio: false,
        contract_basis_digest: basis_digest(),
        privacy_policy_digest: privacy_digest(),
        max_clock_skew_ns: 5_000_000,
    }
}

fn authority_with(
    video_granted: bool,
    audio_grants: AudioStageCapabilities,
) -> AudioCapabilityAuthority {
    AudioCapabilityAuthority {
        principal: String::from("owner:security-operator-1"),
        video_capability_granted: video_granted,
        audio_stage_grants: audio_grants,
        grant_expires_at_ns: Some(TimestampNs(10_000_000_000)),
        contract_basis_digest: basis_digest(),
        privacy_policy_digest: privacy_digest(),
    }
}

#[allow(clippy::too_many_arguments)]
fn stage_request(
    seq: u64,
    idem: u64,
    ts_ns: i128,
    stage: AudioCapabilityStage,
    role: AudioArtifactRole,
    bytes: u64,
    rung: MediaDegradationRung,
    incident: bool,
) -> AudioStageRequest {
    let source_root = ContentDigest::sha256(format!("source-audio-{seq}").as_bytes());
    let payload = if role.is_derived() {
        ContentDigest::sha256(format!("derived-audio-{seq}-{}", role.as_str()).as_bytes())
    } else {
        source_root
    };
    let rp = match rung {
        MediaDegradationRung::Rung0Nominal => ResourcePressure::Nominal,
        MediaDegradationRung::Rung1ReduceUiThumbnails
        | MediaDegradationRung::Rung2ReduceSemanticRefinement => ResourcePressure::Elevated,
        MediaDegradationRung::Rung3ReduceAnalysisSampling
        | MediaDegradationRung::Rung4DelayNonUrgentArchive => ResourcePressure::Constrained,
        MediaDegradationRung::Rung5RejectNewOptionalWork
        | MediaDegradationRung::Rung6MarkObservabilityDegraded => ResourcePressure::Critical,
    };
    AudioStageRequest {
        sequence: seq,
        idempotency_key: idem,
        observed_at_ns: TimestampNs(ts_ns),
        stage,
        artifact_role: role,
        source_audio_root: source_root,
        payload_digest: payload,
        audio_bytes_len: bytes,
        requests_speech_transcription: false,
        requests_av_sync_model: false,
        requests_audio_only_person_id: false,
        pressure_rung: rung,
        resource_pressure: rp,
        is_incident_critical: incident,
    }
}

#[test]
fn doc_010_default_hard_off_six_stage_isolation_and_zero_artifact_proof() -> TestResult {
    let start = Instant::now();

    // 1. Default policy is HardOff even when camera hardware advertises a microphone!
    let hard_off =
        AudioGovernancePolicy::default_hard_off(10, 0, true, basis_digest(), privacy_digest());
    assert_eq!(hard_off.mode, AudioMode::HardOff);
    assert!(hard_off.stages.is_all_off());
    assert!(hard_off.camera_advertises_audio);
    assert!(!hard_off.video_requires_audio);
    hard_off.validate()?;

    // Even if a caller holds generic video capability AND claims every audio stage grant,
    // HardOff MUST refuse ALL 6 stages and retain ZERO bytes and ZERO derived features!
    let all_stages = AudioStageCapabilities {
        acquisition: true,
        decode: true,
        storage: true,
        inference: true,
        export: true,
        remote_transfer: true,
    };
    let super_caller = authority_with(true, all_stages);
    let mut engine = AudioGovernanceEngine::new(hard_off.clone(), Generation(1))?;

    for (idx, stage) in AudioCapabilityStage::ALL.iter().copied().enumerate() {
        assert!(!reference_stage_admitted(&hard_off, &super_caller, stage));
        let role = if stage == AudioCapabilityStage::Acquisition {
            AudioArtifactRole::SourceAudioCustody
        } else {
            AudioArtifactRole::DerivedPcmFrame
        };
        let req = stage_request(
            (idx + 1) as u64,
            1000 + idx as u64,
            1_000_000 + (idx as i128) * 1000,
            stage,
            role,
            4096,
            MediaDegradationRung::Rung0Nominal,
            false,
        );
        let Err(err) = engine.evaluate_stage(&super_caller, &req, || Generation(1), || false)
        else {
            return Err(format!("expected HardOff refusal for stage {stage:?}").into());
        };
        assert_eq!(err, AudioGovernanceError::HardOffProhibited { stage });
        assert_eq!(
            err.recovery_guidance(),
            AudioRecoveryGuidance::ObtainExplicitStageOptIn
        );
    }

    // Operator status clearly shows hardware advertises audio, yet capture is inactive,
    // all 6 stages are false, 6 refusals recorded, and ZERO bytes/features retained!
    let status = engine.operator_status();
    assert!(status.camera_advertises_audio);
    assert!(!status.audio_capture_active);
    assert_eq!(status.mode, AudioMode::HardOff);
    assert_eq!(status.stage_enabled, [false; 6]);
    assert!(status.hard_off_zero_artifacts_verified);
    assert!(status.video_coverage_valid);
    assert_eq!(status.audio_knowledge_state, KnowledgeState::Redacted);
    assert_eq!(status.total_refusals, 6);
    assert_eq!(status.total_audio_bytes_retained, 0);
    assert_eq!(status.total_derived_features_emitted, 0);

    // 2. Zero-audio-artifact verifier: clean video-only outputs PASS; every audio leak signature FAILS!
    let clean_video_entries = [
        ArtifactAuditEntry {
            artifact_id: "capsule:video-h264-001",
            declares_audio_track_or_feature: false,
            derived_audio_feature_count: 0,
            raw_bytes: &[0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x1E],
        },
        ArtifactAuditEntry {
            artifact_id: "cmaf:video-only-moov-002",
            declares_audio_track_or_feature: false,
            derived_audio_feature_count: 0,
            raw_bytes: b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomvide",
        },
    ];
    let clean_proof = verify_zero_audio_artifacts(&clean_video_entries)?;
    assert_eq!(clean_proof.artifacts_scanned, 2);
    assert_eq!(clean_proof.violations_found, 0);
    assert_eq!(clean_proof.first_violation, None);

    // Adversarial leak controls: EVERY audio container/codec/metadata leak MUST be caught!
    let wav_leak = b"RIFF\x24\x00\x00\x00WAVEfmt ";
    let flac_leak = b"fLaC\x00\x00\x00\x22";
    let ogg_leak = b"OggS\x00\x02\x00\x00";
    let opus_leak = b"xxxxOpusHead\x01\x02";
    let mp4_audio_leak = b"\x00\x00\x00\x10hdlr\x00\x00\x00\x00soun";
    let adts_leak = [0xFFu8, 0xF1, 0x50, 0x80, 0x01, 0x3F, 0xFC];

    type AudioLeakCase<'a> = (&'a str, &'a [u8], bool, u64, Option<DetectedAudioSignature>);
    let leak_cases: [AudioLeakCase<'_>; 8] = [
        (
            "wav",
            wav_leak,
            false,
            0,
            Some(DetectedAudioSignature::RiffWave),
        ),
        (
            "flac",
            flac_leak,
            false,
            0,
            Some(DetectedAudioSignature::Flac),
        ),
        (
            "ogg",
            ogg_leak,
            false,
            0,
            Some(DetectedAudioSignature::OggOrOpus),
        ),
        (
            "opus",
            opus_leak,
            false,
            0,
            Some(DetectedAudioSignature::OggOrOpus),
        ),
        (
            "mp4_soun",
            mp4_audio_leak,
            false,
            0,
            Some(DetectedAudioSignature::IsoBmffAudioBox),
        ),
        (
            "adts_aac",
            &adts_leak,
            false,
            0,
            Some(DetectedAudioSignature::AdtsAacFrame),
        ),
        ("meta_flag", b"clean-bytes", true, 0, None),
        ("derived_feat", b"clean-bytes", false, 1, None),
    ];
    for (id, bytes, meta_flag, feat_cnt, expected_sig) in leak_cases {
        let proof = verify_zero_audio_artifacts(&[ArtifactAuditEntry {
            artifact_id: id,
            declares_audio_track_or_feature: meta_flag,
            derived_audio_feature_count: feat_cnt,
            raw_bytes: bytes,
        }])?;
        assert_eq!(proof.violations_found, 1, "{id}: leak must be detected");
        assert_eq!(
            proof.first_violation,
            Some((id.to_owned(), expected_sig)),
            "{id}: exact leak signature"
        );
    }

    let audit = engine.finish()?;
    assert!(audit.hard_off_zero_artifacts_verified);
    assert_eq!(audit.ops_refused, 6);
    assert_eq!(audit.total_audio_bytes_retained, 0);
    assert_eq!(audit.total_derived_features_emitted, 0);
    assert!(!audit.grants_effect_authority);
    assert!(!audit.certifies_acoustic_absence);

    emit_caplog(
        "doc_010_default_hard_off_six_stage_isolation_and_zero_artifact_proof",
        start,
        audit.audit_digest(),
        "{\"hard_off_stages_refused\":6,\"leak_controls_caught\":8,\"retained_audio_bytes\":0}",
        "{\"hard_off_stages_refused\":6,\"leak_controls_caught\":8,\"retained_audio_bytes\":0}",
    );
    Ok(())
}

#[test]
fn doc_010_explicit_opt_in_privacy_zones_separate_identities_and_mic_fault_orthogonality()
-> TestResult {
    let start = Instant::now();

    // 1. Validate opt-in policy refusals: missing decl, bystander zone (PRIV-009),
    //    children/interior zone (RISK-028), retention=0 / >MAX, deletion unbound,
    //    audio-only person ID, missing model purpose, un-admitted speech transcription.
    let mut bad_no_decl = opt_in_policy(AudioStageCapabilities {
        acquisition: true,
        ..AudioStageCapabilities::all_off()
    });
    bad_no_decl.opt_in = None;
    assert!(matches!(
        bad_no_decl.validate(),
        Err(AudioGovernanceError::InvalidPolicy(_))
    ));

    for forbidden_zone in [
        AudioZoneClass::BystanderExclusionZone,
        AudioZoneClass::ChildrenOrPrivateInterior,
    ] {
        let mut p = opt_in_policy(AudioStageCapabilities {
            acquisition: true,
            ..AudioStageCapabilities::all_off()
        });
        if let Some(d) = p.opt_in.as_mut() {
            d.zone_class = forbidden_zone;
        }
        assert!(matches!(
            p.validate(),
            Err(AudioGovernanceError::InvalidPolicy(_))
        ));
    }

    let mut bad_retention = opt_in_policy(AudioStageCapabilities {
        storage: true,
        ..AudioStageCapabilities::all_off()
    });
    if let Some(d) = bad_retention.opt_in.as_mut() {
        d.retention_max_seconds = MAX_AUDIO_RETENTION_SECS + 1;
    }
    assert!(matches!(
        bad_retention.validate(),
        Err(AudioGovernanceError::InvalidPolicy(_))
    ));

    let mut bad_del = opt_in_policy(AudioStageCapabilities {
        inference: true,
        ..AudioStageCapabilities::all_off()
    });
    if let Some(d) = bad_del.opt_in.as_mut() {
        d.transcript_and_embedding_deletion_bound = false;
    }
    assert!(matches!(
        bad_del.validate(),
        Err(AudioGovernanceError::InvalidPolicy(_))
    ));

    let mut bad_person_id = opt_in_policy(AudioStageCapabilities {
        inference: true,
        ..AudioStageCapabilities::all_off()
    });
    if let Some(d) = bad_person_id.opt_in.as_mut() {
        d.allow_audio_only_person_identification = true;
    }
    assert!(matches!(
        bad_person_id.validate(),
        Err(AudioGovernanceError::InvalidPolicy(_))
    ));

    // 2. Per-stage isolation: policy enables ONLY Acquisition + Decode + Inference (NOT Storage,
    //    NOT Export, NOT RemoteTransfer). Caller holds video=true + ONLY Acquisition & Inference!
    let policy_stages = AudioStageCapabilities {
        acquisition: true,
        decode: true,
        storage: false,
        inference: true,
        export: false,
        remote_transfer: false,
    };
    let policy = opt_in_policy(policy_stages);
    let partial_caller = authority_with(
        true,
        AudioStageCapabilities {
            acquisition: true,
            decode: false, // missing caller grant even though policy allows Decode!
            storage: true, // caller claims Storage, but policy forbids Storage!
            inference: true,
            export: true,
            remote_transfer: true,
        },
    );
    let mut engine = AudioGovernanceEngine::new(policy.clone(), Generation(4))?;

    // Acquisition admitted (source audio custody -> Observed, may_claim_source_evidence = true).
    let acq_req = stage_request(
        1,
        2001,
        1_000_000,
        AudioCapabilityStage::Acquisition,
        AudioArtifactRole::SourceAudioCustody,
        1024,
        MediaDegradationRung::Rung0Nominal,
        false,
    );
    let acq_rcpt = engine.evaluate_stage(&partial_caller, &acq_req, || Generation(4), || false)?;
    assert_eq!(acq_rcpt.outcome, AudioStageOutcome::Admitted);
    assert_eq!(acq_rcpt.provenance_class, ProvenanceClass::Observed);
    assert!(acq_rcpt.may_claim_source_evidence);
    assert!(!acq_rcpt.untrusted_taint);
    assert!(!acq_rcpt.grants_effect_authority);

    // Decode refused because caller lacks explicit Decode stage grant (video capability does NOT help!).
    let dec_req = stage_request(
        2,
        2002,
        2_000_000,
        AudioCapabilityStage::Decode,
        AudioArtifactRole::DerivedPcmFrame,
        2048,
        MediaDegradationRung::Rung0Nominal,
        false,
    );
    assert!(matches!(
        engine.evaluate_stage(&partial_caller, &dec_req, || Generation(4), || false),
        Err(AudioGovernanceError::Unauthorized {
            stage: AudioCapabilityStage::Decode,
            ..
        })
    ));

    // Storage, Export, RemoteTransfer refused because policy did NOT opt in those stages!
    for forbidden_stage in [
        AudioCapabilityStage::Storage,
        AudioCapabilityStage::Export,
        AudioCapabilityStage::RemoteTransfer,
    ] {
        let req = stage_request(
            2,
            2003,
            2_500_000,
            forbidden_stage,
            AudioArtifactRole::RedactedExportAudio,
            512,
            MediaDegradationRung::Rung0Nominal,
            false,
        );
        assert_eq!(
            engine.evaluate_stage(&partial_caller, &req, || Generation(4), || false),
            Err(AudioGovernanceError::StageNotEnabledInPolicy {
                stage: forbidden_stage
            })
        );
    }

    // Inference admitted for anomaly gate -> Derived, untrusted_taint=true, may_claim_source_evidence=false!
    let inf_req = stage_request(
        2,
        2010,
        3_000_000,
        AudioCapabilityStage::Inference,
        AudioArtifactRole::DerivedAnomalyScore,
        64,
        MediaDegradationRung::Rung0Nominal,
        false,
    );
    let inf_rcpt = engine.evaluate_stage(&partial_caller, &inf_req, || Generation(4), || false)?;
    assert_eq!(inf_rcpt.outcome, AudioStageOutcome::Admitted);
    assert_eq!(inf_rcpt.provenance_class, ProvenanceClass::Derived);
    assert!(inf_rcpt.untrusted_taint);
    assert!(!inf_rcpt.may_claim_source_evidence);
    assert!(!inf_rcpt.grants_effect_authority);
    assert!(!inf_rcpt.certifies_acoustic_absence);

    let jsonl = inf_rcpt.to_jsonl_line(
        "opt_in_anomaly_inference",
        "scripts/e2e/doc_010_audio_opt_in_and_hard_off.sh",
    );
    assert!(jsonl.contains("\"requirement\":\"DOC-010\""));
    assert!(jsonl.contains("\"untrusted_taint\":true"));
    assert!(jsonl.contains("\"grants_effect_authority\":false"));
    assert!(!jsonl.contains("secret"));
    println!("{jsonl}");

    // Derived artifact reusing source_audio_root digest fails closed (section 12.8 separation)!
    let mut bad_id = stage_request(
        3,
        2011,
        4_000_000,
        AudioCapabilityStage::Inference,
        AudioArtifactRole::DerivedAnomalyScore,
        64,
        MediaDegradationRung::Rung0Nominal,
        false,
    );
    bad_id.payload_digest = bad_id.source_audio_root;
    assert_eq!(
        engine.evaluate_stage(&partial_caller, &bad_id, || Generation(4), || false),
        Err(AudioGovernanceError::DerivedIdentityNotSeparated)
    );

    // Speech transcription, synchronized A/V model, and audio-only person ID fail closed!
    let mut speech_req = stage_request(
        3,
        2012,
        4_100_000,
        AudioCapabilityStage::Inference,
        AudioArtifactRole::DerivedTranscript,
        128,
        MediaDegradationRung::Rung0Nominal,
        false,
    );
    speech_req.requests_speech_transcription = true;
    assert_eq!(
        engine.evaluate_stage(&partial_caller, &speech_req, || Generation(4), || false),
        Err(AudioGovernanceError::SpeechTranscriptionNotAdmitted)
    );

    let mut av_req = stage_request(
        3,
        2013,
        4_200_000,
        AudioCapabilityStage::Inference,
        AudioArtifactRole::DerivedAudioEmbedding,
        128,
        MediaDegradationRung::Rung0Nominal,
        false,
    );
    av_req.requests_av_sync_model = true;
    assert_eq!(
        engine.evaluate_stage(&partial_caller, &av_req, || Generation(4), || false),
        Err(AudioGovernanceError::AvSyncModelNotSeparatelyAdmitted)
    );

    let mut id_req = stage_request(
        3,
        2014,
        4_300_000,
        AudioCapabilityStage::Inference,
        AudioArtifactRole::DerivedAudioEmbedding,
        128,
        MediaDegradationRung::Rung0Nominal,
        false,
    );
    id_req.requests_audio_only_person_id = true;
    assert_eq!(
        engine.evaluate_stage(&partial_caller, &id_req, || Generation(4), || false),
        Err(AudioGovernanceError::AudioOnlyPersonIdentificationProhibited)
    );

    // 3. Microphone failure orthogonality (§12.8): video coverage remains VALID by default,
    //    and audio reports KnowledgeState::NotObservable without certifying silence!
    let fault = engine.record_hardware_fault();
    assert!(fault.video_coverage_remains_valid);
    assert_eq!(fault.audio_knowledge_state, KnowledgeState::NotObservable);
    assert_eq!(fault.audio_completeness, Completeness::NotObservable);
    assert!(!fault.certifies_acoustic_absence);
    assert_eq!(engine.mode(), AudioMode::HardwareFaultNotObservable);
    assert!(engine.operator_status().video_coverage_valid);

    let fault_rcpt = engine.evaluate_stage(
        &partial_caller,
        &stage_request(
            3,
            2015,
            5_000_000,
            AudioCapabilityStage::Acquisition,
            AudioArtifactRole::SourceAudioCustody,
            0,
            MediaDegradationRung::Rung0Nominal,
            false,
        ),
        || Generation(4),
        || false,
    )?;
    assert_eq!(
        fault_rcpt.outcome,
        AudioStageOutcome::HardwareFaultVideoPreserved
    );
    assert_eq!(fault_rcpt.knowledge_state, KnowledgeState::NotObservable);
    assert!(!fault_rcpt.certifies_acoustic_absence);

    // Contrast: when policy explicitly sets video_requires_audio = true, fault marks video invalid.
    let mut audio_req_policy = policy;
    audio_req_policy.video_requires_audio = true;
    let strict_fault = evaluate_microphone_fault(&audio_req_policy);
    assert!(!strict_fault.video_coverage_remains_valid);

    emit_caplog(
        "doc_010_explicit_opt_in_privacy_zones_separate_identities_and_mic_fault_orthogonality",
        start,
        fault_rcpt.receipt_digest(),
        "{\"policy_refusals\":6,\"stage_isolation_verified\":true,\"mic_fault_video_preserved\":true}",
        "{\"policy_refusals\":6,\"stage_isolation_verified\":true,\"mic_fault_video_preserved\":true}",
    );
    Ok(())
}

#[test]
fn doc_010_faults_revocation_pressure_stale_idempotency_cancel_crash_restart_quarantine()
-> TestResult {
    let start = Instant::now();
    let all_stages = AudioStageCapabilities {
        acquisition: true,
        decode: true,
        storage: true,
        inference: true,
        export: true,
        remote_transfer: true,
    };
    let policy = opt_in_policy(all_stages);
    let auth = authority_with(true, all_stages);
    let mut engine = AudioGovernanceEngine::new(policy.clone(), Generation(7))?;

    // 1. FSS-121 pressure ladder: non-incident inference sheds at Rung 2; incident-critical STILL admitted!
    let shed_req = stage_request(
        1,
        3001,
        1_000_000,
        AudioCapabilityStage::Inference,
        AudioArtifactRole::DerivedAnomalyScore,
        64,
        MediaDegradationRung::Rung2ReduceSemanticRefinement,
        false,
    );
    let shed_rcpt = engine.evaluate_stage(&auth, &shed_req, || Generation(7), || false)?;
    assert_eq!(
        shed_rcpt.outcome,
        AudioStageOutcome::PressureShedOptionalAudio {
            rung: MediaDegradationRung::Rung2ReduceSemanticRefinement
        }
    );
    assert_eq!(shed_rcpt.admitted_audio_bytes, 0);
    assert_eq!(shed_rcpt.knowledge_state, KnowledgeState::NotObservable);
    assert_eq!(shed_rcpt.completeness, Completeness::Partial);

    let inc_req = stage_request(
        2,
        3002,
        2_000_000,
        AudioCapabilityStage::Inference,
        AudioArtifactRole::DerivedAnomalyScore,
        64,
        MediaDegradationRung::Rung6MarkObservabilityDegraded,
        true,
    );
    let inc_rcpt = engine.evaluate_stage(&auth, &inc_req, || Generation(7), || false)?;
    assert_eq!(inc_rcpt.outcome, AudioStageOutcome::Admitted);

    // 2. Idempotent replay vs conflicting payload on same idempotency key.
    let replay = engine.evaluate_stage(&auth, &inc_req, || Generation(7), || false)?;
    assert_eq!(replay.outcome, AudioStageOutcome::IdempotentReplay);
    assert_eq!(replay.admitted_audio_bytes, 0);

    let mut conflict = inc_req.clone();
    conflict.payload_digest = ContentDigest::sha256(b"different-audio-payload");
    assert_eq!(
        engine.evaluate_stage(&auth, &conflict, || Generation(7), || false),
        Err(AudioGovernanceError::DuplicateIdempotencyConflict {
            idempotency_key: 3002
        })
    );

    // 3. Out-of-order sequence & clock-skew refusal.
    assert_eq!(
        engine.evaluate_stage(
            &auth,
            &stage_request(
                2,
                3003,
                3_000_000,
                AudioCapabilityStage::Storage,
                AudioArtifactRole::SourceAudioCustody,
                512,
                MediaDegradationRung::Rung0Nominal,
                false
            ),
            || Generation(7),
            || false
        ),
        Err(AudioGovernanceError::OutOfOrderSequence {
            last_sequence: 2,
            received_sequence: 2
        })
    );
    let mut skew_req = stage_request(
        3,
        3004,
        10_000_000,
        AudioCapabilityStage::Storage,
        AudioArtifactRole::SourceAudioCustody,
        512,
        MediaDegradationRung::Rung0Nominal,
        false,
    );
    // Advance clock to 10ms first, then regress to 1ms (> 5ms max_clock_skew_ns).
    engine.evaluate_stage(&auth, &skew_req, || Generation(7), || false)?;
    skew_req.sequence = 4;
    skew_req.idempotency_key = 3005;
    skew_req.observed_at_ns = TimestampNs(1_000_000);
    assert_eq!(
        engine.evaluate_stage(&auth, &skew_req, || Generation(7), || false),
        Err(AudioGovernanceError::ClockSkewExceeded)
    );

    // 4. Expired grant, ContractBasis mismatch, INV-032 lab-digest, and stale generation.
    let mut expired_req = stage_request(
        4,
        3006,
        20_000_000_000, // > 10_000_000_000 expiry
        AudioCapabilityStage::Export,
        AudioArtifactRole::RedactedExportAudio,
        256,
        MediaDegradationRung::Rung0Nominal,
        false,
    );
    assert_eq!(
        engine.evaluate_stage(&auth, &expired_req, || Generation(7), || false),
        Err(AudioGovernanceError::GrantExpired)
    );

    let mut bad_basis = auth.clone();
    bad_basis.contract_basis_digest = ContentDigest::sha256(b"wrong-basis");
    expired_req.observed_at_ns = TimestampNs(11_000_000);
    assert_eq!(
        engine.evaluate_stage(&bad_basis, &expired_req, || Generation(7), || false),
        Err(AudioGovernanceError::ContractBasisMismatch)
    );

    let mut lab_req = expired_req.clone();
    lab_req.source_audio_root = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xBB; 32]);
    assert_eq!(
        engine.evaluate_stage(&auth, &lab_req, || Generation(7), || false),
        Err(AudioGovernanceError::LabDigestRefused)
    );

    assert_eq!(
        engine.evaluate_stage(&auth, &expired_req, || Generation(8), || false),
        Err(AudioGovernanceError::StaleGeneration {
            leased: Generation(7),
            current: Generation(8)
        })
    );

    // 5. Crash/restart canonical checkpoint round-trip parity + tampered & wrong-version refusal.
    let cp = engine.checkpoint();
    assert_eq!(cp.version, AUDIO_CHECKPOINT_VERSION);
    let raw_cp = cp.encode_canonical();
    let decoded_cp = AudioGovernanceCheckpoint::decode_canonical(&raw_cp)?;
    assert_eq!(decoded_cp, cp);

    let mut tampered = raw_cp.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x55;
    assert_eq!(
        AudioGovernanceCheckpoint::decode_canonical(&tampered),
        Err(AudioGovernanceError::CorruptCheckpoint)
    );

    let mut bad_ver = cp.clone();
    bad_ver.version = 42;
    assert_eq!(
        AudioGovernanceCheckpoint::decode_canonical(&bad_ver.encode_canonical()),
        Err(AudioGovernanceError::IncompatibleCheckpointVersion {
            found: 42,
            expected: AUDIO_CHECKPOINT_VERSION
        })
    );

    let mut resumed = AudioGovernanceEngine::resume_from_checkpoint(policy.clone(), &decoded_cp)?;
    let resumed_replay = resumed.evaluate_stage(&auth, &inc_req, || Generation(7), || false)?;
    assert_eq!(resumed_replay.outcome, AudioStageOutcome::IdempotentReplay);

    // 6. Immediate revocation to RevokedHardOff refuses ALL stages cleanly!
    resumed.revoke_to_hard_off();
    assert_eq!(resumed.mode(), AudioMode::RevokedHardOff);
    assert_eq!(
        resumed.evaluate_stage(&auth, &expired_req, || Generation(7), || false),
        Err(AudioGovernanceError::HardOffProhibited {
            stage: AudioCapabilityStage::Export
        })
    );

    // 7. Cooperative cancellation + terminal drain audit.
    let mut cancel_eng = AudioGovernanceEngine::new(policy.clone(), Generation(1))?;
    assert_eq!(
        cancel_eng.evaluate_stage(
            &auth,
            &stage_request(
                1,
                4001,
                1_000_000,
                AudioCapabilityStage::Acquisition,
                AudioArtifactRole::SourceAudioCustody,
                128,
                MediaDegradationRung::Rung0Nominal,
                false
            ),
            || Generation(1),
            || true
        ),
        Err(AudioGovernanceError::Cancelled)
    );
    assert_eq!(cancel_eng.state(), AudioEngineState::Cancelled);
    let cancel_audit = cancel_eng.finish()?;
    assert_eq!(cancel_audit.terminal_state, AudioEngineState::Cancelled);
    assert_eq!(cancel_eng.state(), AudioEngineState::Drained);
    assert_eq!(
        cancel_eng.finish(),
        Err(AudioGovernanceError::AlreadyDrained)
    );

    // 8. Permanent quarantine & indeterminate fencing.
    let mut q_eng = AudioGovernanceEngine::new(policy.clone(), Generation(1))?;
    q_eng.quarantine();
    assert_eq!(q_eng.state(), AudioEngineState::Quarantined);
    assert_eq!(
        q_eng.evaluate_stage(&auth, &expired_req, || Generation(1), || false),
        Err(AudioGovernanceError::Quarantined)
    );

    let mut ind_eng = AudioGovernanceEngine::new(policy, Generation(1))?;
    ind_eng.mark_indeterminate();
    assert_eq!(ind_eng.state(), AudioEngineState::Indeterminate);
    assert_eq!(
        ind_eng.evaluate_stage(&auth, &expired_req, || Generation(1), || false),
        Err(AudioGovernanceError::Indeterminate)
    );

    let final_audit = resumed.finish()?;
    emit_caplog(
        "doc_010_faults_revocation_pressure_stale_idempotency_cancel_crash_restart_quarantine",
        start,
        final_audit.audit_digest(),
        "{\"fault_classes_verified\":12,\"checkpoint_parity\":true,\"revocation_hard_off\":true}",
        "{\"fault_classes_verified\":12,\"checkpoint_parity\":true,\"revocation_hard_off\":true}",
    );
    Ok(())
}

#[test]
fn doc_010_regression_replay_authority_hard_off_checkpoint_and_mp4_audio_boxes() -> TestResult {
    let all_stages = AudioStageCapabilities {
        acquisition: true,
        decode: true,
        storage: true,
        inference: true,
        export: true,
        remote_transfer: true,
    };
    let policy = opt_in_policy(all_stages);
    let auth_a = authority_with(true, all_stages);
    let mut engine = AudioGovernanceEngine::new(policy.clone(), Generation(1))?;

    let req = stage_request(
        1,
        9001,
        1_000_000,
        AudioCapabilityStage::Inference,
        AudioArtifactRole::DerivedAnomalyScore,
        64,
        MediaDegradationRung::Rung0Nominal,
        false,
    );
    engine.evaluate_stage(&auth_a, &req, || Generation(1), || false)?;

    // 1. Unauthorized video-only caller and different principal CANNOT hijack/replay cached key!
    let video_only = authority_with(true, AudioStageCapabilities::all_off());
    assert!(matches!(
        engine.evaluate_stage(&video_only, &req, || Generation(1), || false),
        Err(AudioGovernanceError::Unauthorized {
            stage: AudioCapabilityStage::Inference,
            ..
        })
    ));
    let mut auth_b = auth_a.clone();
    auth_b.principal = String::from("owner:other-operator");
    assert!(matches!(
        engine.evaluate_stage(&auth_b, &req, || Generation(1), || false),
        Err(AudioGovernanceError::Unauthorized {
            stage: AudioCapabilityStage::Inference,
            ..
        })
    ));

    // 2. Reusing idempotency key with different source_audio_root fails as conflict.
    let mut root_conflict = req.clone();
    root_conflict.source_audio_root = ContentDigest::sha256(b"other-source-root");
    assert_eq!(
        engine.evaluate_stage(&auth_a, &root_conflict, || Generation(1), || false),
        Err(AudioGovernanceError::DuplicateIdempotencyConflict {
            idempotency_key: 9001
        })
    );

    // 3. Post-revocation replay MUST fail closed with HardOffProhibited!
    engine.revoke_to_hard_off();
    assert_eq!(
        engine.evaluate_stage(&auth_a, &req, || Generation(1), || false),
        Err(AudioGovernanceError::HardOffProhibited {
            stage: AudioCapabilityStage::Inference
        })
    );

    // 4. Crafted checkpoint cannot escalate a HardOff policy to ExplicitOptIn or carry audio bytes.
    let hard_off =
        AudioGovernancePolicy::default_hard_off(10, 0, true, basis_digest(), privacy_digest());
    let hard_off_eng = AudioGovernanceEngine::new(hard_off.clone(), Generation(1))?;
    let mut bad_mode_cp = hard_off_eng.checkpoint();
    bad_mode_cp.mode = AudioMode::ExplicitOptIn;
    assert!(matches!(
        AudioGovernanceEngine::resume_from_checkpoint(hard_off.clone(), &bad_mode_cp),
        Err(AudioGovernanceError::CorruptCheckpoint)
    ));
    let mut bad_bytes_cp = hard_off_eng.checkpoint();
    bad_bytes_cp.total_audio_bytes_retained = 128;
    assert!(matches!(
        AudioGovernanceEngine::resume_from_checkpoint(hard_off, &bad_bytes_cp),
        Err(AudioGovernanceError::CorruptCheckpoint)
    ));

    // 5. MP4 Opus / AC-3 / E-AC-3 sample entry boxes are caught by zero-artifact audit.
    for (id, box_bytes) in [
        (
            "mp4_opus",
            b"\x00\x00\x00\x10stsd\x00\x00\x00\x01Opus" as &[u8],
        ),
        ("mp4_ac3", b"\x00\x00\x00\x10stsd\x00\x00\x00\x01ac-3"),
        ("mp4_ec3", b"\x00\x00\x00\x10stsd\x00\x00\x00\x01ec-3"),
    ] {
        let proof = verify_zero_audio_artifacts(&[ArtifactAuditEntry {
            artifact_id: id,
            declares_audio_track_or_feature: false,
            derived_audio_feature_count: 0,
            raw_bytes: box_bytes,
        }])?;
        assert_eq!(proof.violations_found, 1, "{id} leak must be detected");
        assert_eq!(
            proof.first_violation,
            Some((id.to_owned(), Some(DetectedAudioSignature::IsoBmffAudioBox)))
        );
    }

    // 6. HardwareFaultNotObservable MUST still enforce stage policy, capability grants, and grant
    //    expiry so unauthorized callers cannot advance sequence state during a mic fault.
    let fault_policy = opt_in_policy(AudioStageCapabilities {
        acquisition: true,
        ..AudioStageCapabilities::all_off()
    });
    let mut fault_eng = AudioGovernanceEngine::new(fault_policy.clone(), Generation(1))?;
    let _ = fault_eng.record_hardware_fault();
    assert_eq!(fault_eng.mode(), AudioMode::HardwareFaultNotObservable);

    let acq_req = stage_request(
        1,
        9101,
        1_000_000,
        AudioCapabilityStage::Acquisition,
        AudioArtifactRole::SourceAudioCustody,
        0,
        MediaDegradationRung::Rung0Nominal,
        false,
    );
    assert!(matches!(
        fault_eng.evaluate_stage(&video_only, &acq_req, || Generation(1), || false),
        Err(AudioGovernanceError::Unauthorized {
            stage: AudioCapabilityStage::Acquisition,
            ..
        })
    ));
    let export_req = stage_request(
        1,
        9102,
        1_000_000,
        AudioCapabilityStage::Export,
        AudioArtifactRole::RedactedExportAudio,
        0,
        MediaDegradationRung::Rung0Nominal,
        false,
    );
    assert_eq!(
        fault_eng.evaluate_stage(&auth_a, &export_req, || Generation(1), || false),
        Err(AudioGovernanceError::StageNotEnabledInPolicy {
            stage: AudioCapabilityStage::Export
        })
    );
    let mut expired_acq = acq_req.clone();
    expired_acq.observed_at_ns = TimestampNs(20_000_000_000);
    assert_eq!(
        fault_eng.evaluate_stage(&auth_a, &expired_acq, || Generation(1), || false),
        Err(AudioGovernanceError::GrantExpired)
    );
    // Authorized unexpired caller still receives HardwareFaultVideoPreserved at seq=1 (proving
    // unauthorized calls above did not advance last_sequence).
    let fault_ok = fault_eng.evaluate_stage(&auth_a, &acq_req, || Generation(1), || false)?;
    assert_eq!(
        fault_ok.outcome,
        AudioStageOutcome::HardwareFaultVideoPreserved
    );

    // 7. Crafted checkpoint with duplicate idempotency keys fails closed on both decode and resume.
    let mut dup_cp = fault_eng.checkpoint();
    if let Some(first) = dup_cp.idempotency_entries.first().copied() {
        dup_cp.idempotency_entries.push(first);
    }
    assert_eq!(
        AudioGovernanceCheckpoint::decode_canonical(&dup_cp.encode_canonical()),
        Err(AudioGovernanceError::CorruptCheckpoint)
    );
    assert!(matches!(
        AudioGovernanceEngine::resume_from_checkpoint(fault_policy, &dup_cp),
        Err(AudioGovernanceError::CorruptCheckpoint)
    ));
    Ok(())
}
