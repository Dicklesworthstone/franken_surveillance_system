#![forbid(unsafe_code)]
//! Audio opt-in and hard-off governance contract (`DOC-010` / `fss-x4a.5.10`).
//!
//! Enforces `COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md` §12.8 ("Audio"), §22.2
//! (`P3 Highly sensitive`), §22.3 ("Audio policy"), `PRIV-003`, `PRIV-009`, `RISK-028`, and
//! `INV-003` / `INV-010` / `INV-017` / `INV-032` / `INV-040` / `INV-072`:
//!
//! 1. **Six separately capability-scoped, default-off stages (`AudioCapabilityStage`):**
//!    `Acquisition`, `Decode`, `Storage`, `Inference`, `Export`, and `RemoteTransfer`.
//!    Every stage is `false` by default (`AudioMode::HardOff`). Generic camera/video capability
//!    or hardware microphone presence NEVER implies permission for any audio stage.
//! 2. **Strict explicit opt-in preconditions (`AudioOptInDeclaration`):**
//!    Enabling any stage requires declared jurisdiction, non-lab consent digest, explicit non-
//!    excluded zone, explicit `AudioPurpose`, bounded retention (`1..=MAX_AUDIO_RETENTION_SECS`),
//!    mandatory transcript/embedding deletion closure, non-lab redaction/export policy digest, and
//!    separate admission for speech transcription or synchronized A/V models.
//! 3. **Hard-off zero-artifact guarantee (`verify_zero_audio_artifacts`):**
//!    Disabled hardware and software paths refuse any audio payload, audio track box (`soun`,
//!    `mp4a`, `Opus`, `RIFF..WAVE`, `fLaC`, `OggS`, `OpusHead`, ADTS), or derived audio feature
//!    with zero bytes retained, zero features emitted, and verifiable byte-buffer + manifest audit.
//! 4. **Distinct source vs derived identities, non-identity default, and mic-fault orthogonality:**
//!    Original audio custody (`SourceAudioCustody`) is distinct from derived PCM, anomaly scores,
//!    transcripts, embeddings, and redacted exports (`may_claim_source_evidence == false`,
//!    `untrusted_taint == true`, `grants_effect_authority == false`). Audio alone cannot identify
//!    a person by default. Microphone failure never invalidates video coverage unless policy
//!    explicitly declared `video_requires_audio == true` (`false` by default).
//! 5. **Clear operator state, `FSS-121` pressure shedding, crash/restart checkpoints, and fencing:**
//!    Exposes machine-readable `AudioOperatorStatusProjection`, sheds optional audio inference
//!    first under pressure without ever weakening hard-off, supports canonical SHA-256-sealed
//!    crash/restart checkpoints, cooperative cancellation drain, quarantine, and indeterminate
//!    fencing. Zero floats, zero ambient I/O, zero wall clocks, zero global mutable state.

use core::fmt;
use std::collections::BTreeMap;
use std::error::Error;

use crate::media_pressure::MediaDegradationRung;
use crate::{
    CanonicalDecoder, CanonicalEncoder, Completeness, ContentDigest, DigestAlgorithm, Generation,
    KnowledgeState, ProvenanceClass, ResourcePressure, TimestampNs,
};

/// Canonical digest domain for audio governance policies (`DOC-010`).
pub const AUDIO_GOVERNANCE_POLICY_DOMAIN: &str = "fss.audio_governance_policy.v1";

/// Canonical digest domain for per-operation audio governance receipts (`DOC-010`).
pub const AUDIO_GOVERNANCE_RECEIPT_DOMAIN: &str = "fss.audio_governance_receipt.v1";

/// Canonical digest domain for audio governance drain/hard-off audit proofs (`DOC-010`).
pub const AUDIO_GOVERNANCE_AUDIT_DOMAIN: &str = "fss.audio_governance_audit.v1";

/// Canonical digest domain for zero-audio-artifact verification scans (`DOC-010`).
pub const AUDIO_ZERO_ARTIFACT_PROOF_DOMAIN: &str = "fss.audio_zero_artifact_proof.v1";

/// Immutable generation label for this pure-Rust audio governance kernel (`DOC-010`).
pub const AUDIO_GOVERNANCE_GENERATION: &str = "fss-core:audio-governance:v1";

/// Binary checkpoint wire magic (`DOC-010`).
pub const AUDIO_CHECKPOINT_MAGIC: [u8; 4] = *b"AUDG";

/// Supported checkpoint format version.
pub const AUDIO_CHECKPOINT_VERSION: u16 = 1;

/// Maximum UTF-8 bytes permitted for bounded identifiers (principal, zone, jurisdiction, model).
pub const MAX_AUDIO_ID_BYTES: usize = 128;

/// Hard upper ceiling on ordinary P3 audio retention (30 days = 2_592_000 seconds).
pub const MAX_AUDIO_RETENTION_SECS: u64 = 2_592_000;

/// Maximum idempotency entries cached in memory per governance session.
pub const MAX_AUDIO_IDEMPOTENCY_ENTRIES: usize = 512;

/// Maximum artifact byte-buffer scan budget per zero-artifact audit call (16 MiB).
pub const MAX_AUDIO_SCAN_BYTES: usize = 16 * 1024 * 1024;

/// Six separately capability-scoped audio pipeline stages (`DOC-010`).
///
/// Granting one stage (e.g., `Acquisition`) NEVER implies permission for any other stage
/// (e.g., `Decode`, `Storage`, `Inference`, `Export`, or `RemoteTransfer`), and generic
/// camera/video capability NEVER grants any audio stage.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AudioCapabilityStage {
    /// Hardware/driver/protocol microphone capture or audio packet ingest.
    Acquisition = 0,
    /// Codec decompression of compressed audio frames into PCM or spectral frames.
    Decode = 1,
    /// Local durable capsule/spool persistence of raw or derived audio bytes.
    Storage = 2,
    /// Audio anomaly gate, speech transcription, or synchronized A/V model inference.
    Inference = 3,
    /// Operator or incident bundle export containing audio tracks or transcripts.
    Export = 4,
    /// Remote transfer (ATP, remote archive replication, or cloud relay) of audio bytes.
    RemoteTransfer = 5,
}

impl AudioCapabilityStage {
    /// All six stages in canonical order.
    pub const ALL: [Self; 6] = [
        Self::Acquisition,
        Self::Decode,
        Self::Storage,
        Self::Inference,
        Self::Export,
        Self::RemoteTransfer,
    ];

    /// Zero-based index into a 6-element stage bit/flag array.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Numeric code for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Parses a stage from its canonical numeric tag.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Acquisition),
            1 => Some(Self::Decode),
            2 => Some(Self::Storage),
            3 => Some(Self::Inference),
            4 => Some(Self::Export),
            5 => Some(Self::RemoteTransfer),
            _ => None,
        }
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Acquisition => "acquisition",
            Self::Decode => "decode",
            Self::Storage => "storage",
            Self::Inference => "inference",
            Self::Export => "export",
            Self::RemoteTransfer => "remote_transfer",
        }
    }
}

/// Separate per-stage capability vector (all `false` by default).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AudioStageCapabilities {
    /// Explicit permission for hardware/protocol audio acquisition.
    pub acquisition: bool,
    /// Explicit permission for audio codec decoding.
    pub decode: bool,
    /// Explicit permission for local durable audio storage.
    pub storage: bool,
    /// Explicit permission for audio cognition / inference.
    pub inference: bool,
    /// Explicit permission for audio inclusion in exports.
    pub export: bool,
    /// Explicit permission for remote transfer / replication of audio.
    pub remote_transfer: bool,
}

impl AudioStageCapabilities {
    /// All six stages explicitly disabled (reference hard-off default).
    #[must_use]
    pub const fn all_off() -> Self {
        Self {
            acquisition: false,
            decode: false,
            storage: false,
            inference: false,
            export: false,
            remote_transfer: false,
        }
    }

    /// Returns whether `stage` is explicitly granted.
    #[must_use]
    pub const fn allows(self, stage: AudioCapabilityStage) -> bool {
        match stage {
            AudioCapabilityStage::Acquisition => self.acquisition,
            AudioCapabilityStage::Decode => self.decode,
            AudioCapabilityStage::Storage => self.storage,
            AudioCapabilityStage::Inference => self.inference,
            AudioCapabilityStage::Export => self.export,
            AudioCapabilityStage::RemoteTransfer => self.remote_transfer,
        }
    }

    /// Returns `true` when EVERY stage is `false`.
    #[must_use]
    pub const fn is_all_off(self) -> bool {
        !self.acquisition
            && !self.decode
            && !self.storage
            && !self.inference
            && !self.export
            && !self.remote_transfer
    }

    /// Fixed 6-element boolean snapshot in canonical stage order.
    #[must_use]
    pub const fn as_array(self) -> [bool; 6] {
        [
            self.acquisition,
            self.decode,
            self.storage,
            self.inference,
            self.export,
            self.remote_transfer,
        ]
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        for flag in self.as_array() {
            enc.bool(flag);
        }
    }
}

/// Non-collapsed operating mode of an audio channel (`DOC-010`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AudioMode {
    /// Default hard-off: no audio stage may acquire, decode, store, infer, export, or transfer.
    HardOff = 0,
    /// Explicitly opted-in with full jurisdiction, zone, consent, retention, and deletion binding.
    ExplicitOptIn = 1,
    /// Previously opted-in channel whose authority was revoked; fenced back to hard-off.
    RevokedHardOff = 2,
    /// Hardware microphone/path faulted (`KnowledgeState::NotObservable`); video remains orthogonal.
    HardwareFaultNotObservable = 3,
}

impl AudioMode {
    /// Numeric tag for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Parses a mode from its numeric tag.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::HardOff),
            1 => Some(Self::ExplicitOptIn),
            2 => Some(Self::RevokedHardOff),
            3 => Some(Self::HardwareFaultNotObservable),
            _ => None,
        }
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardOff => "hard_off",
            Self::ExplicitOptIn => "explicit_opt_in",
            Self::RevokedHardOff => "revoked_hard_off",
            Self::HardwareFaultNotObservable => "hardware_fault_not_observable",
        }
    }
}

/// Declared purpose required when opting in to audio (`§12.8`, `§22.3`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AudioPurpose {
    /// Non-speech acoustic anomaly gate (e.g., glass break, alarm chirp).
    AmbientAnomalyGate = 1,
    /// Bounded incident evidence retention with immutable audit & redaction variants.
    IncidentEvidenceCapture = 2,
    /// Privacy-sensitive speech transcription (requires explicit transcript deletion coverage).
    AuthorizedSpeechTranscription = 3,
    /// Shared acoustic chirp for multi-camera time synchronization (`§9.4`).
    AudioChirpTimeSync = 4,
}

impl AudioPurpose {
    /// Numeric code for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AmbientAnomalyGate => "ambient_anomaly_gate",
            Self::IncidentEvidenceCapture => "incident_evidence_capture",
            Self::AuthorizedSpeechTranscription => "authorized_speech_transcription",
            Self::AudioChirpTimeSync => "audio_chirp_time_sync",
        }
    }
}

/// Privacy classification of the physical space monitored by a sensor (`RISK-028`, `PRIV-009`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AudioZoneClass {
    /// Exterior owner-controlled perimeter.
    OwnerPerimeter = 1,
    /// Public sidewalk or neighboring property exclusion volume (`PRIV-009`: hard-off enforced).
    BystanderExclusionZone = 2,
    /// Children's area or private interior space (`RISK-028`: hard-off enforced by default).
    ChildrenOrPrivateInterior = 3,
    /// Authorized utility/entryway interior with explicit owner consent.
    AuthorizedEntryway = 4,
}

impl AudioZoneClass {
    /// Numeric tag for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OwnerPerimeter => "owner_perimeter",
            Self::BystanderExclusionZone => "bystander_exclusion_zone",
            Self::ChildrenOrPrivateInterior => "children_or_private_interior",
            Self::AuthorizedEntryway => "authorized_entryway",
        }
    }
}

/// Distinct artifact role separating raw source audio custody from every derived artifact (`§12.8`, `INV-010`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AudioArtifactRole {
    /// Immutable original source audio bytes retained in custody.
    SourceAudioCustody = 1,
    /// Decoded PCM audio frame derived from source custody (`may_claim_source_evidence == false`).
    DerivedPcmFrame = 2,
    /// Acoustic anomaly detector score derived from audio (`may_claim_source_evidence == false`).
    DerivedAnomalyScore = 3,
    /// Speech transcript derived from audio (`untrusted_taint == true`, `may_claim_source_evidence == false`).
    DerivedTranscript = 4,
    /// Audio embedding vector (`may_claim_source_evidence == false`).
    DerivedAudioEmbedding = 5,
    /// Redacted export audio track derived for authorized export (`may_claim_source_evidence == false`).
    RedactedExportAudio = 6,
}

impl AudioArtifactRole {
    /// Numeric code for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceAudioCustody => "source_audio_custody",
            Self::DerivedPcmFrame => "derived_pcm_frame",
            Self::DerivedAnomalyScore => "derived_anomaly_score",
            Self::DerivedTranscript => "derived_transcript",
            Self::DerivedAudioEmbedding => "derived_audio_embedding",
            Self::RedactedExportAudio => "redacted_export_audio",
        }
    }

    /// Whether this role represents a derived artifact (`INV-010`: never inherits source custody).
    #[must_use]
    pub const fn is_derived(self) -> bool {
        !matches!(self, Self::SourceAudioCustody)
    }
}

/// Complete opt-in declaration required whenever `AudioMode::ExplicitOptIn` is configured (`§12.8`, `§22.3`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AudioOptInDeclaration {
    /// Declared legal jurisdiction identifier (e.g., `"US-NY-one-party-owner-site"`).
    pub jurisdiction_id: String,
    /// Non-laboratory SHA-256 digest of the owner consent/notice record.
    pub consent_record_digest: ContentDigest,
    /// Explicit physical zone identifier.
    pub zone_id: String,
    /// Zone privacy classification (`BystanderExclusionZone` & `ChildrenOrPrivateInterior` refused).
    pub zone_class: AudioZoneClass,
    /// Declared operational purpose for audio processing.
    pub purpose: AudioPurpose,
    /// Explicit bounded retention in seconds (`1..=MAX_AUDIO_RETENTION_SECS`).
    pub retention_max_seconds: u64,
    /// Proof that derived transcripts and embeddings participate in graph-complete deletion closure.
    pub transcript_and_embedding_deletion_bound: bool,
    /// Non-laboratory SHA-256 digest of the redaction & export policy.
    pub redaction_export_policy_digest: ContentDigest,
    /// Declared model purpose when `Inference` stage is enabled (empty allowed if inference off).
    pub model_purpose_declaration: String,
    /// Whether speech transcription is explicitly admitted (separate opt-in on top of `Inference`).
    pub speech_transcription_admitted: bool,
    /// Whether a synchronized audio-video model is separately licensed & admitted (`§12.8`).
    pub av_sync_model_separately_admitted: bool,
    /// `§12.8`: audio alone CANNOT identify a person by default (`false` required unless separate
    /// biometric opt-in — always enforced `false` in reference profile).
    pub allow_audio_only_person_identification: bool,
}

impl AudioOptInDeclaration {
    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.jurisdiction_id);
        enc.digest(self.consent_record_digest);
        enc.text(&self.zone_id);
        enc.u8(self.zone_class.code());
        enc.u8(self.purpose.code());
        enc.u64(self.retention_max_seconds);
        enc.bool(self.transcript_and_embedding_deletion_bound);
        enc.digest(self.redaction_export_policy_digest);
        enc.text(&self.model_purpose_declaration);
        enc.bool(self.speech_transcription_admitted);
        enc.bool(self.av_sync_model_separately_admitted);
        enc.bool(self.allow_audio_only_person_identification);
    }
}

/// Complete, digest-pinned audio governance policy for one sensor/channel (`DOC-010`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AudioGovernancePolicy {
    /// Bound sensor/camera identifier.
    pub sensor_id: u64,
    /// Bound audio channel ordinal (0-based).
    pub channel_id: u32,
    /// Whether the physical camera/driver advertises audio capability (NEVER implies permission!).
    pub camera_advertises_audio: bool,
    /// Operating mode (`AudioMode::HardOff` is the normative default).
    pub mode: AudioMode,
    /// Six separately scoped audio stage capability flags (all `false` when `HardOff`).
    pub stages: AudioStageCapabilities,
    /// Mandatory opt-in declaration when `mode == AudioMode::ExplicitOptIn` (`None` when `HardOff`).
    pub opt_in: Option<AudioOptInDeclaration>,
    /// `§12.8`: whether video coverage becomes invalid if the microphone fails (`false` by default).
    pub video_requires_audio: bool,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest (`INV-017`, `INV-072`).
    pub privacy_policy_digest: ContentDigest,
    /// Maximum tolerated backward timestamp skew (nanoseconds).
    pub max_clock_skew_ns: i128,
}

impl AudioGovernancePolicy {
    /// Constructs the normative default-off hard-off policy (`DOC-010`, `§12.8`, `§22.3`).
    #[must_use]
    pub fn default_hard_off(
        sensor_id: u64,
        channel_id: u32,
        camera_advertises_audio: bool,
        contract_basis_digest: ContentDigest,
        privacy_policy_digest: ContentDigest,
    ) -> Self {
        Self {
            sensor_id,
            channel_id,
            camera_advertises_audio,
            mode: AudioMode::HardOff,
            stages: AudioStageCapabilities::all_off(),
            opt_in: None,
            video_requires_audio: false,
            contract_basis_digest,
            privacy_policy_digest,
            max_clock_skew_ns: 5_000_000,
        }
    }

    /// Validates all `DOC-010`, `§12.8`, `§22.3`, `RISK-028`, `PRIV-009`, and `INV-032` invariants.
    ///
    /// # Errors
    /// Returns [`AudioGovernanceError::InvalidPolicy`] or [`AudioGovernanceError::LabDigestRefused`].
    pub fn validate(&self) -> Result<(), AudioGovernanceError> {
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(AudioGovernanceError::LabDigestRefused);
        }
        if self.max_clock_skew_ns < 0 {
            return Err(AudioGovernanceError::InvalidPolicy(
                "max_clock_skew_ns must be non-negative",
            ));
        }
        match self.mode {
            AudioMode::HardOff | AudioMode::RevokedHardOff => {
                if !self.stages.is_all_off() {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "hard-off policy cannot enable any audio capability stage",
                    ));
                }
                if self.video_requires_audio {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "hard-off policy cannot mark video_requires_audio=true",
                    ));
                }
            }
            AudioMode::HardwareFaultNotObservable => {
                // Hardware fault does not alter explicit opt-in metadata if present,
                // but no stage may claim live acquisition while faulted.
                if self.stages.acquisition {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "faulted microphone policy cannot keep acquisition stage active",
                    ));
                }
            }
            AudioMode::ExplicitOptIn => {
                if self.stages.is_all_off() {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "explicit opt-in must grant at least one bounded audio stage",
                    ));
                }
                let Some(decl) = &self.opt_in else {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "explicit opt-in requires full AudioOptInDeclaration",
                    ));
                };
                if decl.consent_record_digest.is_laboratory()
                    || decl.redaction_export_policy_digest.is_laboratory()
                {
                    return Err(AudioGovernanceError::LabDigestRefused);
                }
                if decl.jurisdiction_id.trim().is_empty()
                    || decl.jurisdiction_id.len() > MAX_AUDIO_ID_BYTES
                {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "explicit opt-in requires bounded non-empty jurisdiction_id",
                    ));
                }
                if decl.zone_id.trim().is_empty() || decl.zone_id.len() > MAX_AUDIO_ID_BYTES {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "explicit opt-in requires bounded non-empty zone_id",
                    ));
                }
                if matches!(
                    decl.zone_class,
                    AudioZoneClass::BystanderExclusionZone
                        | AudioZoneClass::ChildrenOrPrivateInterior
                ) {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "PRIV-009/RISK-028: audio opt-in refused in bystander exclusion or children/private interior zones",
                    ));
                }
                if decl.retention_max_seconds == 0
                    || decl.retention_max_seconds > MAX_AUDIO_RETENTION_SECS
                {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "retention_max_seconds must be within 1..=MAX_AUDIO_RETENTION_SECS",
                    ));
                }
                if !decl.transcript_and_embedding_deletion_bound {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "explicit opt-in requires transcript_and_embedding_deletion_bound=true",
                    ));
                }
                if decl.allow_audio_only_person_identification {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "section 12.8: audio alone cannot identify a person in reference profile",
                    ));
                }
                if decl.model_purpose_declaration.len() > MAX_AUDIO_ID_BYTES {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "model_purpose_declaration exceeds MAX_AUDIO_ID_BYTES",
                    ));
                }
                if self.stages.inference && decl.model_purpose_declaration.trim().is_empty() {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "inference stage requires non-empty bounded model_purpose_declaration",
                    ));
                }
                if decl.purpose == AudioPurpose::AuthorizedSpeechTranscription
                    && !decl.speech_transcription_admitted
                {
                    return Err(AudioGovernanceError::InvalidPolicy(
                        "speech transcription purpose requires speech_transcription_admitted=true",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Canonical SHA-256 policy digest (`SCHEMA-DOMAIN-AUDIO-GOVERNANCE-POLICY-001`).
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(AUDIO_GOVERNANCE_POLICY_DOMAIN);
        enc.text(AUDIO_GOVERNANCE_GENERATION);
        enc.u64(self.sensor_id);
        enc.u32(self.channel_id);
        enc.bool(self.camera_advertises_audio);
        enc.u8(self.mode.code());
        self.stages.encode_into(&mut enc);
        match &self.opt_in {
            Some(decl) => {
                enc.bool(true);
                decl.encode_into(&mut enc);
            }
            None => enc.bool(false),
        }
        enc.bool(self.video_requires_audio);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.privacy_policy_digest);
        enc.bytes(&self.max_clock_skew_ns.to_be_bytes());
        // Mandatory non-authority lock.
        enc.bool(false); // video_capability_implies_audio
        enc.bool(false); // grants_effect_authority
        ContentDigest::sha256(&enc.finish())
    }
}

/// Explicit per-call capability authority (`DOC-010`).
///
/// Crucially separates `video_capability_granted` from `audio_stage_grants` so tests and
/// callers can prove that holding video/camera authority NEVER authorizes any audio stage!
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AudioCapabilityAuthority {
    /// Non-empty bounded principal identifier.
    pub principal: String,
    /// Whether the caller holds generic camera/video authority (NEVER implies audio permission!).
    pub video_capability_granted: bool,
    /// Per-stage explicit audio capability grants held by this caller.
    pub audio_stage_grants: AudioStageCapabilities,
    /// Optional grant expiry timestamp (nanoseconds); `observed_at_ns > expires_at_ns` fails closed.
    pub grant_expires_at_ns: Option<TimestampNs>,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
}

impl AudioCapabilityAuthority {
    /// Validates basic principal and digest integrity (independent of stage check).
    ///
    /// # Errors
    /// Returns [`AudioGovernanceError::Unauthorized`], [`AudioGovernanceError::LabDigestRefused`],
    /// or [`AudioGovernanceError::ContractBasisMismatch`].
    pub fn validate_common(
        &self,
        policy: &AudioGovernancePolicy,
    ) -> Result<(), AudioGovernanceError> {
        if self.principal.trim().is_empty() || self.principal.len() > MAX_AUDIO_ID_BYTES {
            return Err(AudioGovernanceError::Unauthorized {
                stage: AudioCapabilityStage::Acquisition,
                reason: "empty or overlong principal identity",
            });
        }
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(AudioGovernanceError::LabDigestRefused);
        }
        if self.contract_basis_digest != policy.contract_basis_digest
            || self.privacy_policy_digest != policy.privacy_policy_digest
        {
            return Err(AudioGovernanceError::ContractBasisMismatch);
        }
        Ok(())
    }
}

/// Lifecycle state of [`AudioGovernanceEngine`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AudioEngineState {
    /// Accepting bounded requests under active generation lease.
    Active = 1,
    /// Cooperatively cancelled; awaiting terminal drain.
    Cancelled = 2,
    /// Cleanly drained and terminal.
    Drained = 3,
    /// Permanently quarantined fail-closed (e.g., detected leaked audio bytes under HardOff).
    Quarantined = 4,
    /// Ambiguous downstream boundary; reconciliation required before reuse.
    Indeterminate = 5,
}

impl AudioEngineState {
    /// Numeric tag for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Cancelled => "cancelled",
            Self::Drained => "drained",
            Self::Quarantined => "quarantined",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// Request exercising one of the six audio pipeline stages (`DOC-010`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AudioStageRequest {
    /// Strictly increasing per-session sequence number (1-based).
    pub sequence: u64,
    /// Caller idempotency key for duplicate-delivery deduplication.
    pub idempotency_key: u64,
    /// Monotonic timestamp in nanoseconds (`>= 0`).
    pub observed_at_ns: TimestampNs,
    /// Target audio pipeline stage.
    pub stage: AudioCapabilityStage,
    /// Role of the artifact being ingested, derived, stored, exported, or transferred.
    pub artifact_role: AudioArtifactRole,
    /// Non-lab SHA-256 digest of the source audio custody root (for derived artifacts, must differ
    /// from `payload_digest` to prove separate original vs derived identities per `§12.8`).
    pub source_audio_root: ContentDigest,
    /// Non-lab SHA-256 digest of the payload at this stage.
    pub payload_digest: ContentDigest,
    /// Payload size in bytes (0 allowed only for video-only pass-through checks).
    pub audio_bytes_len: u64,
    /// Whether this inference step performs speech transcription.
    pub requests_speech_transcription: bool,
    /// Whether this inference step invokes a synchronized audio-video model.
    pub requests_av_sync_model: bool,
    /// Whether this step attempts person identification from audio alone (always refused!).
    pub requests_audio_only_person_id: bool,
    /// Active `FSS-121` resource pressure rung.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure indicator.
    pub resource_pressure: ResourcePressure,
    /// Whether this request is attached to a confirmed/active incident custody path.
    pub is_incident_critical: bool,
}

/// Non-collapsed typed outcome of evaluating one audio stage request (`DOC-010`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AudioStageOutcome {
    /// Stage was explicitly opted-in, authorized by stage grant, and admitted cleanly.
    Admitted,
    /// Duplicate idempotent request replayed without double-counting.
    IdempotentReplay,
    /// Non-incident optional audio inference/transcription was shed cleanly under `FSS-121`
    /// pressure while preserving video and source custody untouched.
    PressureShedOptionalAudio {
        /// Active degradation rung that shed optional audio cognition.
        rung: MediaDegradationRung,
    },
    /// Hardware microphone faulted; audio marked `NotObservable` while video coverage stays valid.
    HardwareFaultVideoPreserved,
}

impl AudioStageOutcome {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::IdempotentReplay => "idempotent_replay",
            Self::PressureShedOptionalAudio { .. } => "pressure_shed_optional_audio",
            Self::HardwareFaultVideoPreserved => "hardware_fault_video_preserved",
        }
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(self.as_str());
        if let Self::PressureShedOptionalAudio { rung } = self {
            enc.u8(rung.level());
        }
    }
}

/// Sealed canonical receipt emitted for every admitted/replayed/shed audio governance operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AudioGovernanceReceipt {
    /// Monotonic sequence number.
    pub sequence: u64,
    /// Caller idempotency key.
    pub idempotency_key: u64,
    /// Bound sensor identity.
    pub sensor_id: u64,
    /// Bound audio channel ordinal.
    pub channel_id: u32,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Authorized principal identity.
    pub principal: String,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned [`AudioGovernancePolicy`] digest.
    pub policy_digest: ContentDigest,
    /// Pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
    /// Target stage evaluated.
    pub stage: AudioCapabilityStage,
    /// Artifact role evaluated.
    pub artifact_role: AudioArtifactRole,
    /// Active operating mode at evaluation time.
    pub mode: AudioMode,
    /// Observed timestamp in nanoseconds.
    pub observed_at_ns: TimestampNs,
    /// Source audio custody root.
    pub source_audio_root: ContentDigest,
    /// Stage payload digest.
    pub payload_digest: ContentDigest,
    /// Admitted audio bytes (`0` when replayed, pressure-shed, or faulted).
    pub admitted_audio_bytes: u64,
    /// Non-collapsed outcome.
    pub outcome: AudioStageOutcome,
    /// Active `FSS-121` pressure rung.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure.
    pub resource_pressure: ResourcePressure,
    /// Orthogonal knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (`Observed` for `SourceAudioCustody`, `Derived` otherwise).
    pub provenance_class: ProvenanceClass,
    /// Orthogonal completeness indicator.
    pub completeness: Completeness,
    /// Whether this artifact carries untrusted cognitive taint (always `true` for transcripts/features).
    pub untrusted_taint: bool,
    /// INV-010 lock: `false` for EVERY derived audio artifact.
    pub may_claim_source_evidence: bool,
    /// Plane-separation lock: audio cognition/governance NEVER grants effect authority (`false`).
    pub grants_effect_authority: bool,
    /// Non-absence lock: refusal/shed/fault NEVER certifies physical or acoustic absence (`false`).
    pub certifies_acoustic_absence: bool,
}

impl AudioGovernanceReceipt {
    /// Canonical SHA-256 receipt digest (`SCHEMA-DOMAIN-AUDIO-GOVERNANCE-RECEIPT-001`).
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(AUDIO_GOVERNANCE_RECEIPT_DOMAIN);
        enc.text(AUDIO_GOVERNANCE_GENERATION);
        enc.u64(self.sequence);
        enc.u64(self.idempotency_key);
        enc.u64(self.sensor_id);
        enc.u32(self.channel_id);
        enc.u64(self.leased_generation.0);
        enc.text(&self.principal);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.policy_digest);
        enc.digest(self.privacy_policy_digest);
        enc.u8(self.stage.code());
        enc.u8(self.artifact_role.code());
        enc.u8(self.mode.code());
        enc.bytes(&self.observed_at_ns.0.to_be_bytes());
        enc.digest(self.source_audio_root);
        enc.digest(self.payload_digest);
        enc.u64(self.admitted_audio_bytes);
        self.outcome.encode_into(&mut enc);
        enc.u8(self.pressure_rung.level());
        enc.text(self.resource_pressure.as_str());
        enc.text(self.knowledge_state.as_str());
        enc.text(self.provenance_class.as_str());
        enc.text(self.completeness.as_str());
        enc.bool(self.untrusted_taint);
        enc.bool(self.may_claim_source_evidence);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_acoustic_absence);
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free and raw-audio-free structured JSONL proof line (`DOC-010`).
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro_cmd: &str) -> String {
        format!(
            concat!(
                "{{\"schema_version\":\"1.0\",",
                "\"requirement\":\"DOC-010\",",
                "\"scenario\":\"{}\",",
                "\"sequence\":{},",
                "\"sensor_id\":{},",
                "\"channel_id\":{},",
                "\"generation\":{},",
                "\"stage\":\"{}\",",
                "\"artifact_role\":\"{}\",",
                "\"mode\":\"{}\",",
                "\"outcome\":\"{}\",",
                "\"admitted_audio_bytes\":{},",
                "\"pressure_rung\":\"{}\",",
                "\"resource_pressure\":\"{}\",",
                "\"knowledge_state\":\"{}\",",
                "\"provenance_class\":\"{}\",",
                "\"completeness\":\"{}\",",
                "\"untrusted_taint\":{},",
                "\"may_claim_source_evidence\":{},",
                "\"grants_effect_authority\":{},",
                "\"certifies_acoustic_absence\":{},",
                "\"policy_digest\":\"{}\",",
                "\"receipt_digest\":\"{}\",",
                "\"repro\":\"{}\"}}"
            ),
            escape_json(scenario),
            self.sequence,
            self.sensor_id,
            self.channel_id,
            self.leased_generation.0,
            self.stage.as_str(),
            self.artifact_role.as_str(),
            self.mode.as_str(),
            self.outcome.as_str(),
            self.admitted_audio_bytes,
            self.pressure_rung.as_str(),
            self.resource_pressure.as_str(),
            self.knowledge_state.as_str(),
            self.provenance_class.as_str(),
            self.completeness.as_str(),
            self.untrusted_taint,
            self.may_claim_source_evidence,
            self.grants_effect_authority,
            self.certifies_acoustic_absence,
            self.policy_digest.to_text(),
            self.receipt_digest().to_text(),
            escape_json(repro_cmd),
        )
    }
}

/// Clear, non-collapsed operator status projection for one audio channel (`DOC-010`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AudioOperatorStatusProjection {
    /// Bound sensor identity.
    pub sensor_id: u64,
    /// Bound audio channel ordinal.
    pub channel_id: u32,
    /// Whether hardware advertises a microphone (explicitly distinct from `capture_active`!).
    pub camera_advertises_audio: bool,
    /// Whether audio acquisition is currently active (`true` ONLY under `ExplicitOptIn` + stage grant).
    pub audio_capture_active: bool,
    /// Current operating mode.
    pub mode: AudioMode,
    /// Per-stage enabled booleans in canonical `[Acquisition..RemoteTransfer]` order.
    pub stage_enabled: [bool; 6],
    /// Current engine lifecycle state.
    pub engine_state: AudioEngineState,
    /// Whether zero leaked audio bytes/features have been proven under hard-off mode.
    pub hard_off_zero_artifacts_verified: bool,
    /// Whether video coverage remains valid (`§12.8`: true even during microphone fault by default).
    pub video_coverage_valid: bool,
    /// Orthogonal knowledge state for the audio channel itself.
    pub audio_knowledge_state: KnowledgeState,
    /// Total requests refused under hard-off or missing per-stage capability.
    pub total_refusals: u64,
    /// Total audio bytes retained across this session (`0` guaranteed when `HardOff`).
    pub total_audio_bytes_retained: u64,
    /// Total derived audio features emitted (`0` guaranteed when `HardOff`).
    pub total_derived_features_emitted: u64,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
}

/// Evaluation result for microphone hardware failure orthogonality (`§12.8`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MicrophoneFaultAssessment {
    /// Whether video coverage remains valid despite the microphone fault.
    pub video_coverage_remains_valid: bool,
    /// Orthogonal knowledge state for the audio channel (`NotObservable`).
    pub audio_knowledge_state: KnowledgeState,
    /// Orthogonal completeness for the audio channel (`NotObservable`).
    pub audio_completeness: Completeness,
    /// Non-absence lock: a dead/unplugged microphone NEVER certifies silence (`false`).
    pub certifies_acoustic_absence: bool,
}

/// Pure deterministic oracle for `§12.8`: microphone failure does not invalidate video coverage
/// unless the policy explicitly declared `video_requires_audio == true`.
#[must_use]
pub const fn evaluate_microphone_fault(
    policy: &AudioGovernancePolicy,
) -> MicrophoneFaultAssessment {
    MicrophoneFaultAssessment {
        video_coverage_remains_valid: !policy.video_requires_audio,
        audio_knowledge_state: KnowledgeState::NotObservable,
        audio_completeness: Completeness::NotObservable,
        certifies_acoustic_absence: false,
    }
}

/// Detected audio container or codec signature in a raw byte buffer audit (`DOC-010`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetectedAudioSignature {
    /// RIFF WAVE audio header (`RIFF....WAVE`).
    RiffWave,
    /// FLAC stream marker (`fLaC`).
    Flac,
    /// Ogg/Opus container marker (`OggS` or `OpusHead`).
    OggOrOpus,
    /// MP4/ISO-BMFF audio handler/sample box (`soun`, `mp4a`, `Opus`, `ac-3`, `ec-3`).
    IsoBmffAudioBox,
    /// MPEG-2/4 ADTS AAC sync word (`0xFF 0xF1` or `0xFF 0xF9` at frame boundary).
    AdtsAacFrame,
}

/// One retained or staged artifact submitted to the zero-audio-artifact verifier (`DOC-010`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArtifactAuditEntry<'a> {
    /// Stable artifact identifier.
    pub artifact_id: &'a str,
    /// Whether metadata declares any audio track or derived audio feature.
    pub declares_audio_track_or_feature: bool,
    /// Count of derived audio feature rows attached to this artifact.
    pub derived_audio_feature_count: u64,
    /// Optional raw bytes to inspect for leaked audio container/codec signatures.
    pub raw_bytes: &'a [u8],
}

/// Result of verifying that disabled hardware/software paths retained zero audio artifacts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZeroAudioArtifactProof {
    /// Total artifacts inspected.
    pub artifacts_scanned: u64,
    /// Total raw bytes scanned for container/codec audio signatures.
    pub bytes_scanned: u64,
    /// Total audio-leak violations detected (`0` required for pass).
    pub violations_found: u64,
    /// First detected leak description, if any.
    pub first_violation: Option<(String, Option<DetectedAudioSignature>)>,
    /// Canonical SHA-256 digest over all scanned artifact digests & verdict.
    pub audit_digest: ContentDigest,
}

/// Pure deterministic zero-audio-artifact verifier (`DOC-010`, `§22.3`, `FSS-041`).
///
/// Scans artifact metadata AND raw bytes for audio declarations, derived audio feature counts,
/// and leaked audio container/codec signatures (`RIFF..WAVE`, `fLaC`, `OggS`, `OpusHead`,
/// ISO-BMFF `soun`/`mp4a`/`Opus`, and ADTS AAC sync headers).
///
/// # Errors
/// Returns [`AudioGovernanceError::ScanBudgetExceeded`] if cumulative raw bytes exceed
/// `MAX_AUDIO_SCAN_BYTES`.
pub fn verify_zero_audio_artifacts(
    entries: &[ArtifactAuditEntry<'_>],
) -> Result<ZeroAudioArtifactProof, AudioGovernanceError> {
    let mut enc = CanonicalEncoder::new();
    enc.text(AUDIO_ZERO_ARTIFACT_PROOF_DOMAIN);
    enc.u64(entries.len() as u64);

    let mut bytes_scanned = 0usize;
    let mut violations = 0u64;
    let mut first_violation = None;

    for entry in entries {
        bytes_scanned = bytes_scanned
            .checked_add(entry.raw_bytes.len())
            .ok_or(AudioGovernanceError::ScanBudgetExceeded)?;
        if bytes_scanned > MAX_AUDIO_SCAN_BYTES {
            return Err(AudioGovernanceError::ScanBudgetExceeded);
        }
        let sig = detect_audio_signature(entry.raw_bytes);
        let leaked = entry.declares_audio_track_or_feature
            || entry.derived_audio_feature_count > 0
            || sig.is_some();
        enc.text(entry.artifact_id);
        enc.digest(ContentDigest::sha256(entry.raw_bytes));
        enc.bool(leaked);
        if leaked {
            violations = violations.saturating_add(1);
            if first_violation.is_none() {
                first_violation = Some((entry.artifact_id.to_owned(), sig));
            }
        }
    }
    enc.u64(violations);

    Ok(ZeroAudioArtifactProof {
        artifacts_scanned: entries.len() as u64,
        bytes_scanned: bytes_scanned as u64,
        violations_found: violations,
        first_violation,
        audit_digest: ContentDigest::sha256(&enc.finish()),
    })
}

/// Scans a byte slice for known audio container or frame magic headers.
#[must_use]
pub fn detect_audio_signature(bytes: &[u8]) -> Option<DetectedAudioSignature> {
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return Some(DetectedAudioSignature::RiffWave);
    }
    if bytes.len() >= 4 && &bytes[0..4] == b"fLaC" {
        return Some(DetectedAudioSignature::Flac);
    }
    if bytes.len() >= 4 && &bytes[0..4] == b"OggS" {
        return Some(DetectedAudioSignature::OggOrOpus);
    }
    if bytes.windows(8).any(|w| w == b"OpusHead") {
        return Some(DetectedAudioSignature::OggOrOpus);
    }
    // ISO-BMFF / MP4 audio handler/sample boxes.
    if bytes
        .windows(4)
        .any(|w| matches!(w, b"soun" | b"mp4a" | b"Opus" | b"ac-3" | b"ec-3"))
    {
        return Some(DetectedAudioSignature::IsoBmffAudioBox);
    }
    if bytes.len() >= 7
        && bytes[0] == 0xFF
        && (bytes[1] == 0xF1 || bytes[1] == 0xF9)
        && ((bytes[2] >> 2) & 0x0F) < 13
    {
        return Some(DetectedAudioSignature::AdtsAacFrame);
    }
    None
}

/// Safe caller remediation guidance for [`AudioGovernanceError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AudioRecoveryGuidance {
    /// Hard-off or invariant refusal; do not retry unchanged.
    PermanentRefusalKeepAudioOff,
    /// Obtain an explicit per-stage audio capability grant and valid opt-in policy before retrying.
    ObtainExplicitStageOptIn,
    /// Rebase to current generation lease or ContractBasis.
    RebaseGeneration,
    /// Inspect quarantine cause (potential leaked audio bytes) before recreating engine.
    InspectQuarantine,
    /// Reconcile downstream state explicitly; never assume completion.
    ReconcileIndeterminate,
}

impl AudioRecoveryGuidance {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PermanentRefusalKeepAudioOff => "permanent_refusal_keep_audio_off",
            Self::ObtainExplicitStageOptIn => "obtain_explicit_stage_opt_in",
            Self::RebaseGeneration => "rebase_generation",
            Self::InspectQuarantine => "inspect_quarantine",
            Self::ReconcileIndeterminate => "reconcile_indeterminate",
        }
    }
}

/// Typed structured errors for audio opt-in and hard-off governance (`DOC-010`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AudioGovernanceError {
    /// Policy violated `DOC-010`, `§12.8`, `§22.3`, `PRIV-009`, or `RISK-028` invariants.
    InvalidPolicy(&'static str),
    /// Channel is in `HardOff` or `RevokedHardOff` mode; audio stage refused with zero bytes retained.
    HardOffProhibited {
        /// Stage that was refused under hard-off.
        stage: AudioCapabilityStage,
    },
    /// Channel opted in for other stages, but NOT for `stage` (separate per-stage scoping!).
    StageNotEnabledInPolicy {
        /// Stage absent from policy.
        stage: AudioCapabilityStage,
    },
    /// Caller lacked explicit per-stage capability grant (video capability never implies audio!).
    Unauthorized {
        /// Stage refused.
        stage: AudioCapabilityStage,
        /// Safe bounded refusal detail.
        reason: &'static str,
    },
    /// Caller's time-bounded audio grant expired.
    GrantExpired,
    /// Speech transcription requested without `speech_transcription_admitted == true`.
    SpeechTranscriptionNotAdmitted,
    /// Synchronized audio-video model requested without separate admission (`§12.8`).
    AvSyncModelNotSeparatelyAdmitted,
    /// Audio-only person identification attempted (`§12.8`: prohibited by default).
    AudioOnlyPersonIdentificationProhibited,
    /// Derived audio artifact reused source audio custody digest without separate identity (`§12.8`).
    DerivedIdentityNotSeparated,
    /// Caller `ContractBasis` or privacy policy digest diverged from session policy.
    ContractBasisMismatch,
    /// INV-032: laboratory placeholder digest refused on production audio governance path.
    LabDigestRefused,
    /// Sequence did not strictly increase.
    OutOfOrderSequence {
        /// Last accepted sequence.
        last_sequence: u64,
        /// Rejected sequence.
        received_sequence: u64,
    },
    /// Same idempotency key reused with a different stage/payload digest.
    DuplicateIdempotencyConflict {
        /// Conflicting idempotency key.
        idempotency_key: u64,
    },
    /// Monotonic timestamp was negative or regressed beyond `max_clock_skew_ns`.
    ClockSkewExceeded,
    /// Generation lease rotated away from leased generation.
    StaleGeneration {
        /// Leased generation.
        leased: Generation,
        /// Observed generation.
        current: Generation,
    },
    /// Cooperative cancellation observed.
    Cancelled,
    /// Engine already drained terminally.
    AlreadyDrained,
    /// Engine permanently quarantined (e.g., detected leaked audio bytes under hard-off).
    Quarantined,
    /// Engine fenced in indeterminate state awaiting reconciliation.
    Indeterminate,
    /// Zero-artifact byte scan exceeded `MAX_AUDIO_SCAN_BYTES`.
    ScanBudgetExceeded,
    /// Checkpoint format version incompatible.
    IncompatibleCheckpointVersion {
        /// Found wire version.
        found: u16,
        /// Supported wire version.
        expected: u16,
    },
    /// Checkpoint failed canonical decoding, SHA-256 seal, or policy binding.
    CorruptCheckpoint,
}

impl AudioGovernanceError {
    /// Stable canonical error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy(_) => "ERR-AUDIO-POLICY-001",
            Self::HardOffProhibited { .. } => "ERR-AUDIO-HARD-OFF-001",
            Self::StageNotEnabledInPolicy { .. } => "ERR-AUDIO-STAGE-OFF-001",
            Self::Unauthorized { .. } => "ERR-AUDIO-AUTH-DENIED-001",
            Self::GrantExpired => "ERR-AUDIO-GRANT-EXPIRED-001",
            Self::SpeechTranscriptionNotAdmitted => "ERR-AUDIO-TRANSCRIPT-UNADMITTED-001",
            Self::AvSyncModelNotSeparatelyAdmitted => "ERR-AUDIO-AVSYNC-UNADMITTED-001",
            Self::AudioOnlyPersonIdentificationProhibited => "ERR-AUDIO-ID-PROHIBITED-001",
            Self::DerivedIdentityNotSeparated => "ERR-AUDIO-LINEAGE-001",
            Self::ContractBasisMismatch => "ERR-AUDIO-BASIS-MISMATCH-001",
            Self::LabDigestRefused => "ERR-AUDIO-LAB-DIGEST-001",
            Self::OutOfOrderSequence { .. } => "ERR-AUDIO-SEQUENCE-001",
            Self::DuplicateIdempotencyConflict { .. } => "ERR-AUDIO-IDEMPOTENCY-001",
            Self::ClockSkewExceeded => "ERR-AUDIO-CLOCK-SKEW-001",
            Self::StaleGeneration { .. } => "ERR-AUDIO-STALE-GEN-001",
            Self::Cancelled => "ERR-AUDIO-CANCELLED-001",
            Self::AlreadyDrained => "ERR-AUDIO-DRAINED-001",
            Self::Quarantined => "ERR-AUDIO-QUARANTINED-001",
            Self::Indeterminate => "ERR-AUDIO-INDETERMINATE-001",
            Self::ScanBudgetExceeded => "ERR-AUDIO-SCAN-LIMIT-001",
            Self::IncompatibleCheckpointVersion { .. } => "ERR-AUDIO-CHECKPOINT-VER-001",
            Self::CorruptCheckpoint => "ERR-AUDIO-CHECKPOINT-CORRUPT-001",
        }
    }

    /// Actionable safe remediation guidance.
    #[must_use]
    pub const fn recovery_guidance(&self) -> AudioRecoveryGuidance {
        match self {
            Self::HardOffProhibited { .. }
            | Self::StageNotEnabledInPolicy { .. }
            | Self::Unauthorized { .. }
            | Self::GrantExpired
            | Self::SpeechTranscriptionNotAdmitted
            | Self::AvSyncModelNotSeparatelyAdmitted => {
                AudioRecoveryGuidance::ObtainExplicitStageOptIn
            }
            Self::ContractBasisMismatch
            | Self::OutOfOrderSequence { .. }
            | Self::ClockSkewExceeded
            | Self::StaleGeneration { .. } => AudioRecoveryGuidance::RebaseGeneration,
            Self::Quarantined => AudioRecoveryGuidance::InspectQuarantine,
            Self::Indeterminate => AudioRecoveryGuidance::ReconcileIndeterminate,
            Self::InvalidPolicy(_)
            | Self::AudioOnlyPersonIdentificationProhibited
            | Self::DerivedIdentityNotSeparated
            | Self::LabDigestRefused
            | Self::DuplicateIdempotencyConflict { .. }
            | Self::Cancelled
            | Self::AlreadyDrained
            | Self::ScanBudgetExceeded
            | Self::IncompatibleCheckpointVersion { .. }
            | Self::CorruptCheckpoint => AudioRecoveryGuidance::PermanentRefusalKeepAudioOff,
        }
    }
}

impl fmt::Display for AudioGovernanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl Error for AudioGovernanceError {}

/// Terminal audit receipt over one audio governance session (`SCHEMA-DOMAIN-AUDIO-GOVERNANCE-AUDIT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AudioGovernanceDrainAudit {
    /// Bound sensor identity.
    pub sensor_id: u64,
    /// Bound audio channel ordinal.
    pub channel_id: u32,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Final operating mode.
    pub final_mode: AudioMode,
    /// Terminal lifecycle state.
    pub terminal_state: AudioEngineState,
    /// Total admitted stage operations.
    pub ops_admitted: u64,
    /// Total idempotent replays.
    pub ops_replayed: u64,
    /// Total operations refused under hard-off or missing stage grant.
    pub ops_refused: u64,
    /// Total optional audio operations shed under `FSS-121` pressure.
    pub ops_pressure_shed: u64,
    /// Total audio bytes retained across the session (`0` guaranteed when `HardOff`).
    pub total_audio_bytes_retained: u64,
    /// Total derived audio features emitted (`0` guaranteed when `HardOff`).
    pub total_derived_features_emitted: u64,
    /// Last accepted sequence number.
    pub last_sequence: u64,
    /// Last emitted receipt digest.
    pub last_receipt_digest: ContentDigest,
    /// Proof that hard-off mode never retained any audio byte or derived feature.
    pub hard_off_zero_artifacts_verified: bool,
    /// Plane-separation lock: always `false`.
    pub grants_effect_authority: bool,
    /// Non-absence lock: always `false`.
    pub certifies_acoustic_absence: bool,
}

impl AudioGovernanceDrainAudit {
    /// Canonical SHA-256 audit digest (`SCHEMA-DOMAIN-AUDIO-GOVERNANCE-AUDIT-001`).
    #[must_use]
    pub fn audit_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(AUDIO_GOVERNANCE_AUDIT_DOMAIN);
        enc.text(AUDIO_GOVERNANCE_GENERATION);
        enc.u64(self.sensor_id);
        enc.u32(self.channel_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u8(self.final_mode.code());
        enc.u8(self.terminal_state.code());
        enc.u64(self.ops_admitted);
        enc.u64(self.ops_replayed);
        enc.u64(self.ops_refused);
        enc.u64(self.ops_pressure_shed);
        enc.u64(self.total_audio_bytes_retained);
        enc.u64(self.total_derived_features_emitted);
        enc.u64(self.last_sequence);
        enc.digest(self.last_receipt_digest);
        enc.bool(self.hard_off_zero_artifacts_verified);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_acoustic_absence);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Canonical crash/restart checkpoint preserving sequence, mode, counters, and idempotency
/// digests without storing secrets or raw audio bytes (`DOC-010`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AudioGovernanceCheckpoint {
    /// Wire format version (`AUDIO_CHECKPOINT_VERSION`).
    pub version: u16,
    /// Bound sensor identity.
    pub sensor_id: u64,
    /// Bound audio channel ordinal.
    pub channel_id: u32,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Active operating mode at checkpoint time.
    pub mode: AudioMode,
    /// Last accepted sequence number.
    pub last_sequence: u64,
    /// Last accepted monotonic timestamp (nanoseconds).
    pub last_observed_at_ns: TimestampNs,
    /// Counters preserved across restart.
    pub ops_admitted: u64,
    /// Replays preserved across restart.
    pub ops_replayed: u64,
    /// Refusals preserved across restart.
    pub ops_refused: u64,
    /// Pressure sheds preserved across restart.
    pub ops_pressure_shed: u64,
    /// Retained audio bytes preserved across restart.
    pub total_audio_bytes_retained: u64,
    /// Derived features preserved across restart.
    pub total_derived_features_emitted: u64,
    /// Last receipt digest.
    pub last_receipt_digest: ContentDigest,
    /// Bounded idempotency table: `(idempotency_key, stage_code, payload_digest, receipt_digest)`.
    pub idempotency_entries: Vec<(u64, u8, ContentDigest, ContentDigest)>,
}

impl AudioGovernanceCheckpoint {
    /// Canonical SHA-256 integrity seal over all checkpoint fields.
    #[must_use]
    pub fn integrity_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.bytes(&AUDIO_CHECKPOINT_MAGIC);
        enc.u32(u32::from(self.version));
        enc.u64(self.sensor_id);
        enc.u32(self.channel_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u8(self.mode.code());
        enc.u64(self.last_sequence);
        enc.bytes(&self.last_observed_at_ns.0.to_be_bytes());
        enc.u64(self.ops_admitted);
        enc.u64(self.ops_replayed);
        enc.u64(self.ops_refused);
        enc.u64(self.ops_pressure_shed);
        enc.u64(self.total_audio_bytes_retained);
        enc.u64(self.total_derived_features_emitted);
        enc.digest(self.last_receipt_digest);
        enc.u32(self.idempotency_entries.len() as u32);
        for &(key, stage_code, payload, rcpt) in &self.idempotency_entries {
            enc.u64(key);
            enc.u8(stage_code);
            enc.digest(payload);
            enc.digest(rcpt);
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Serializes checkpoint bytes with trailing SHA-256 integrity seal.
    #[must_use]
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        enc.bytes(&AUDIO_CHECKPOINT_MAGIC);
        enc.u32(u32::from(self.version));
        enc.u64(self.sensor_id);
        enc.u32(self.channel_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u8(self.mode.code());
        enc.u64(self.last_sequence);
        enc.bytes(&self.last_observed_at_ns.0.to_be_bytes());
        enc.u64(self.ops_admitted);
        enc.u64(self.ops_replayed);
        enc.u64(self.ops_refused);
        enc.u64(self.ops_pressure_shed);
        enc.u64(self.total_audio_bytes_retained);
        enc.u64(self.total_derived_features_emitted);
        enc.digest(self.last_receipt_digest);
        enc.u32(self.idempotency_entries.len() as u32);
        for &(key, stage_code, payload, rcpt) in &self.idempotency_entries {
            enc.u64(key);
            enc.u8(stage_code);
            enc.digest(payload);
            enc.digest(rcpt);
        }
        enc.digest(self.integrity_digest());
        enc.finish()
    }

    /// Decodes and cryptographically verifies a canonical checkpoint buffer.
    ///
    /// # Errors
    /// Returns [`AudioGovernanceError::IncompatibleCheckpointVersion`] or
    /// [`AudioGovernanceError::CorruptCheckpoint`].
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, AudioGovernanceError> {
        let mut dec = CanonicalDecoder::new(bytes);
        let magic = dec
            .bytes()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        if magic != AUDIO_CHECKPOINT_MAGIC {
            return Err(AudioGovernanceError::CorruptCheckpoint);
        }
        let version_u32 = dec
            .u32()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let version =
            u16::try_from(version_u32).map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        if version != AUDIO_CHECKPOINT_VERSION {
            return Err(AudioGovernanceError::IncompatibleCheckpointVersion {
                found: version,
                expected: AUDIO_CHECKPOINT_VERSION,
            });
        }
        let sensor_id = dec
            .u64()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let channel_id = dec
            .u32()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let leased_generation = Generation(
            dec.u64()
                .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?,
        );
        let policy_digest = dec
            .digest()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let contract_basis_digest = dec
            .digest()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let mode_code = dec
            .u8()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let mode =
            AudioMode::from_code(mode_code).ok_or(AudioGovernanceError::CorruptCheckpoint)?;
        let last_sequence = dec
            .u64()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let ts_bytes = dec
            .bytes()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let ts_arr: [u8; 16] = ts_bytes
            .try_into()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let last_observed_at_ns = TimestampNs(i128::from_be_bytes(ts_arr));
        let ops_admitted = dec
            .u64()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let ops_replayed = dec
            .u64()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let ops_refused = dec
            .u64()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let ops_pressure_shed = dec
            .u64()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let total_audio_bytes_retained = dec
            .u64()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let total_derived_features_emitted = dec
            .u64()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let last_receipt_digest = dec
            .digest()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let count = dec
            .u32()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)? as usize;
        if count > MAX_AUDIO_IDEMPOTENCY_ENTRIES {
            return Err(AudioGovernanceError::CorruptCheckpoint);
        }
        let mut seen_keys = std::collections::BTreeSet::new();
        // Each entry encodes u64 (8) + u8 (1) + digest (33) + digest (33) = 75 wire bytes.
        let mut idempotency_entries = Vec::with_capacity(count.min(dec.remaining() / 75));
        for _ in 0..count {
            let key = dec
                .u64()
                .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
            if !seen_keys.insert(key) {
                return Err(AudioGovernanceError::CorruptCheckpoint);
            }
            let stage_code = dec
                .u8()
                .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
            if AudioCapabilityStage::from_code(stage_code).is_none() {
                return Err(AudioGovernanceError::CorruptCheckpoint);
            }
            let payload = dec
                .digest()
                .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
            let rcpt = dec
                .digest()
                .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
            idempotency_entries.push((key, stage_code, payload, rcpt));
        }
        let stored_seal = dec
            .digest()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        dec.ensure_finished()
            .map_err(|_| AudioGovernanceError::CorruptCheckpoint)?;
        let cp = Self {
            version,
            sensor_id,
            channel_id,
            leased_generation,
            policy_digest,
            contract_basis_digest,
            mode,
            last_sequence,
            last_observed_at_ns,
            ops_admitted,
            ops_replayed,
            ops_refused,
            ops_pressure_shed,
            total_audio_bytes_retained,
            total_derived_features_emitted,
            last_receipt_digest,
            idempotency_entries,
        };
        if cp.integrity_digest() != stored_seal {
            return Err(AudioGovernanceError::CorruptCheckpoint);
        }
        Ok(cp)
    }
}

/// Stateful, generation-leased, deterministic audio opt-in and hard-off governance engine (`DOC-010`).
#[derive(Debug)]
pub struct AudioGovernanceEngine {
    policy: AudioGovernancePolicy,
    policy_digest: ContentDigest,
    leased_generation: Generation,
    mode: AudioMode,
    state: AudioEngineState,
    last_sequence: u64,
    last_observed_at_ns: Option<TimestampNs>,
    ops_admitted: u64,
    ops_replayed: u64,
    ops_refused: u64,
    ops_pressure_shed: u64,
    total_audio_bytes_retained: u64,
    total_derived_features_emitted: u64,
    last_receipt_digest: ContentDigest,
    idempotency_cache: BTreeMap<u64, (u8, ContentDigest, AudioGovernanceReceipt)>,
    resumed_idempotency: BTreeMap<u64, (u8, ContentDigest, ContentDigest)>,
}

impl AudioGovernanceEngine {
    /// Creates a new audio governance engine bound to `policy` and `leased_generation`.
    ///
    /// # Errors
    /// Returns [`AudioGovernanceError`] if policy validation fails.
    pub fn new(
        policy: AudioGovernancePolicy,
        leased_generation: Generation,
    ) -> Result<Self, AudioGovernanceError> {
        policy.validate()?;
        let policy_digest = policy.policy_digest();
        let mode = policy.mode;
        Ok(Self {
            policy,
            policy_digest,
            leased_generation,
            mode,
            state: AudioEngineState::Active,
            last_sequence: 0,
            last_observed_at_ns: None,
            ops_admitted: 0,
            ops_replayed: 0,
            ops_refused: 0,
            ops_pressure_shed: 0,
            total_audio_bytes_retained: 0,
            total_derived_features_emitted: 0,
            last_receipt_digest: ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]),
            idempotency_cache: BTreeMap::new(),
            resumed_idempotency: BTreeMap::new(),
        })
    }

    /// Resumes an audio governance engine from a verified canonical [`AudioGovernanceCheckpoint`].
    ///
    /// # Errors
    /// Returns [`AudioGovernanceError::CorruptCheckpoint`] or version mismatch on divergence.
    pub fn resume_from_checkpoint(
        policy: AudioGovernancePolicy,
        checkpoint: &AudioGovernanceCheckpoint,
    ) -> Result<Self, AudioGovernanceError> {
        policy.validate()?;
        if checkpoint.version != AUDIO_CHECKPOINT_VERSION {
            return Err(AudioGovernanceError::IncompatibleCheckpointVersion {
                found: checkpoint.version,
                expected: AUDIO_CHECKPOINT_VERSION,
            });
        }
        let expected_digest = policy.policy_digest();
        if checkpoint.policy_digest != expected_digest
            || checkpoint.contract_basis_digest != policy.contract_basis_digest
            || checkpoint.sensor_id != policy.sensor_id
            || checkpoint.channel_id != policy.channel_id
            || checkpoint.idempotency_entries.len() > MAX_AUDIO_IDEMPOTENCY_ENTRIES
        {
            return Err(AudioGovernanceError::CorruptCheckpoint);
        }
        if matches!(policy.mode, AudioMode::HardOff | AudioMode::RevokedHardOff)
            && !matches!(
                checkpoint.mode,
                AudioMode::HardOff | AudioMode::RevokedHardOff
            )
        {
            return Err(AudioGovernanceError::CorruptCheckpoint);
        }
        if checkpoint.mode == AudioMode::HardOff
            && (checkpoint.total_audio_bytes_retained > 0
                || checkpoint.total_derived_features_emitted > 0)
        {
            return Err(AudioGovernanceError::CorruptCheckpoint);
        }
        let mut seen_keys = std::collections::BTreeSet::new();
        for &(key, stage_code, _, _) in &checkpoint.idempotency_entries {
            if !seen_keys.insert(key) || AudioCapabilityStage::from_code(stage_code).is_none() {
                return Err(AudioGovernanceError::CorruptCheckpoint);
            }
        }
        let mut engine = Self::new(policy, checkpoint.leased_generation)?;
        engine.mode = checkpoint.mode;
        engine.last_sequence = checkpoint.last_sequence;
        if checkpoint.last_sequence > 0 {
            engine.last_observed_at_ns = Some(checkpoint.last_observed_at_ns);
        }
        engine.ops_admitted = checkpoint.ops_admitted;
        engine.ops_replayed = checkpoint.ops_replayed;
        engine.ops_refused = checkpoint.ops_refused;
        engine.ops_pressure_shed = checkpoint.ops_pressure_shed;
        engine.total_audio_bytes_retained = checkpoint.total_audio_bytes_retained;
        engine.total_derived_features_emitted = checkpoint.total_derived_features_emitted;
        engine.last_receipt_digest = checkpoint.last_receipt_digest;
        for &(key, stage_code, payload, rcpt) in &checkpoint.idempotency_entries {
            engine
                .resumed_idempotency
                .insert(key, (stage_code, payload, rcpt));
        }
        Ok(engine)
    }

    /// Current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> AudioEngineState {
        self.state
    }

    /// Current operating mode.
    #[must_use]
    pub const fn mode(&self) -> AudioMode {
        self.mode
    }

    /// Pinned policy digest.
    #[must_use]
    pub const fn policy_digest(&self) -> ContentDigest {
        self.policy_digest
    }

    /// Revokes opt-in authority immediately, transitioning the channel to `RevokedHardOff`.
    pub fn revoke_to_hard_off(&mut self) {
        self.mode = AudioMode::RevokedHardOff;
    }

    /// Records a hardware microphone fault (`§12.8`): marks audio `NotObservable` without
    /// invalidating video coverage unless `policy.video_requires_audio == true`.
    #[must_use]
    pub fn record_hardware_fault(&mut self) -> MicrophoneFaultAssessment {
        if self.mode == AudioMode::ExplicitOptIn {
            self.mode = AudioMode::HardwareFaultNotObservable;
        }
        evaluate_microphone_fault(&self.policy)
    }

    /// Permanently quarantines the engine fail-closed.
    pub fn quarantine(&mut self) {
        self.state = AudioEngineState::Quarantined;
    }

    /// Fences the engine in `Indeterminate` state until downstream state is reconciled.
    pub fn mark_indeterminate(&mut self) {
        if self.state == AudioEngineState::Active {
            self.state = AudioEngineState::Indeterminate;
        }
    }

    /// Exposes clear, non-collapsed operator status for this audio channel (`DOC-010`).
    #[must_use]
    pub fn operator_status(&self) -> AudioOperatorStatusProjection {
        let capture_active = self.mode == AudioMode::ExplicitOptIn
            && self.state == AudioEngineState::Active
            && self.policy.stages.acquisition;
        let stage_enabled =
            if self.mode == AudioMode::ExplicitOptIn && self.state == AudioEngineState::Active {
                self.policy.stages.as_array()
            } else {
                [false; 6]
            };
        let hard_off_zero_ok = match self.mode {
            AudioMode::HardOff | AudioMode::RevokedHardOff => {
                self.total_audio_bytes_retained == 0 && self.total_derived_features_emitted == 0
            }
            AudioMode::ExplicitOptIn | AudioMode::HardwareFaultNotObservable => true,
        };
        let audio_knowledge_state = match self.mode {
            AudioMode::HardOff | AudioMode::RevokedHardOff => KnowledgeState::Redacted,
            AudioMode::HardwareFaultNotObservable => KnowledgeState::NotObservable,
            AudioMode::ExplicitOptIn => match self.state {
                AudioEngineState::Indeterminate => KnowledgeState::Indeterminate,
                AudioEngineState::Quarantined => KnowledgeState::Unknown,
                _ => KnowledgeState::Known,
            },
        };
        let video_coverage_valid = match self.mode {
            AudioMode::HardwareFaultNotObservable => !self.policy.video_requires_audio,
            _ => true,
        };
        AudioOperatorStatusProjection {
            sensor_id: self.policy.sensor_id,
            channel_id: self.policy.channel_id,
            camera_advertises_audio: self.policy.camera_advertises_audio,
            audio_capture_active: capture_active,
            mode: self.mode,
            stage_enabled,
            engine_state: self.state,
            hard_off_zero_artifacts_verified: hard_off_zero_ok,
            video_coverage_valid,
            audio_knowledge_state,
            total_refusals: self.ops_refused,
            total_audio_bytes_retained: self.total_audio_bytes_retained,
            total_derived_features_emitted: self.total_derived_features_emitted,
            policy_digest: self.policy_digest,
        }
    }

    /// Captures a canonical crash/restart checkpoint without leaking secrets or raw audio.
    #[must_use]
    pub fn checkpoint(&self) -> AudioGovernanceCheckpoint {
        let mut entries = Vec::new();
        for (&key, &(stage_code, payload, rcpt)) in &self.resumed_idempotency {
            entries.push((key, stage_code, payload, rcpt));
        }
        for (&key, (stage_code, payload, rcpt)) in &self.idempotency_cache {
            if !self.resumed_idempotency.contains_key(&key) {
                entries.push((key, *stage_code, *payload, rcpt.receipt_digest()));
            }
        }
        if entries.len() > MAX_AUDIO_IDEMPOTENCY_ENTRIES {
            let drain_count = entries.len() - MAX_AUDIO_IDEMPOTENCY_ENTRIES;
            entries.drain(..drain_count);
        }
        AudioGovernanceCheckpoint {
            version: AUDIO_CHECKPOINT_VERSION,
            sensor_id: self.policy.sensor_id,
            channel_id: self.policy.channel_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            mode: self.mode,
            last_sequence: self.last_sequence,
            last_observed_at_ns: self.last_observed_at_ns.unwrap_or(TimestampNs(0)),
            ops_admitted: self.ops_admitted,
            ops_replayed: self.ops_replayed,
            ops_refused: self.ops_refused,
            ops_pressure_shed: self.ops_pressure_shed,
            total_audio_bytes_retained: self.total_audio_bytes_retained,
            total_derived_features_emitted: self.total_derived_features_emitted,
            last_receipt_digest: self.last_receipt_digest,
            idempotency_entries: entries,
        }
    }

    /// Evaluates one audio pipeline stage request against hard-off guarantees, separate per-stage
    /// capability scoping, opt-in preconditions, `FSS-121` pressure ladder, idempotency,
    /// monotonic sequence/clock, generation lease, and cooperative cancellation.
    ///
    /// # Errors
    /// Returns [`AudioGovernanceError`] fail-closed with zero audio bytes retained on refusal.
    pub fn evaluate_stage(
        &mut self,
        authority: &AudioCapabilityAuthority,
        request: &AudioStageRequest,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<AudioGovernanceReceipt, AudioGovernanceError> {
        self.ensure_active()?;
        authority.validate_common(&self.policy)?;

        // INV-032: refuse laboratory digests everywhere.
        if request.source_audio_root.is_laboratory() || request.payload_digest.is_laboratory() {
            return Err(AudioGovernanceError::LabDigestRefused);
        }
        if request.observed_at_ns.0 < 0 {
            return Err(AudioGovernanceError::ClockSkewExceeded);
        }

        // Generation lease and cooperative cancellation checks.
        let observed_gen = current_generation();
        if observed_gen != self.leased_generation {
            return Err(AudioGovernanceError::StaleGeneration {
                leased: self.leased_generation,
                current: observed_gen,
            });
        }
        if is_cancelled() {
            self.state = AudioEngineState::Cancelled;
            return Err(AudioGovernanceError::Cancelled);
        }

        // 1. HARD-OFF GATE: refuses ALL 6 audio stages unconditionally (including replays!)
        //    with ZERO bytes retained!
        if matches!(self.mode, AudioMode::HardOff | AudioMode::RevokedHardOff) {
            self.ops_refused = self.ops_refused.saturating_add(1);
            return Err(AudioGovernanceError::HardOffProhibited {
                stage: request.stage,
            });
        }

        // 2. SEPARATE PER-STAGE POLICY & CAPABILITY SCOPING (enforced BEFORE idempotency replay
        //    and also during HardwareFaultNotObservable so unauthorized or expired callers cannot
        //    bypass authority, hijack cached keys, or advance sequence state during a mic fault!).
        if matches!(
            self.mode,
            AudioMode::ExplicitOptIn | AudioMode::HardwareFaultNotObservable
        ) {
            if !self.policy.stages.allows(request.stage) {
                self.ops_refused = self.ops_refused.saturating_add(1);
                return Err(AudioGovernanceError::StageNotEnabledInPolicy {
                    stage: request.stage,
                });
            }
            if !authority.audio_stage_grants.allows(request.stage) {
                self.ops_refused = self.ops_refused.saturating_add(1);
                return Err(AudioGovernanceError::Unauthorized {
                    stage: request.stage,
                    reason: "caller lacks explicit capability grant for this exact audio stage",
                });
            }
            if let Some(exp) = authority.grant_expires_at_ns
                && request.observed_at_ns.0 > exp.0
            {
                self.ops_refused = self.ops_refused.saturating_add(1);
                return Err(AudioGovernanceError::GrantExpired);
            }
        }

        // Idempotency deduplication & conflict check before mutating sequence/counters.
        if let Some((stage_code, orig_payload, cached)) =
            self.idempotency_cache.get(&request.idempotency_key)
        {
            if cached.principal != authority.principal {
                self.ops_refused = self.ops_refused.saturating_add(1);
                return Err(AudioGovernanceError::Unauthorized {
                    stage: request.stage,
                    reason: "caller principal does not match original idempotent request",
                });
            }
            if *stage_code != request.stage.code()
                || *orig_payload != request.payload_digest
                || cached.artifact_role != request.artifact_role
                || cached.source_audio_root != request.source_audio_root
            {
                return Err(AudioGovernanceError::DuplicateIdempotencyConflict {
                    idempotency_key: request.idempotency_key,
                });
            }
            self.ops_replayed = self.ops_replayed.saturating_add(1);
            let mut replay = cached.clone();
            replay.outcome = AudioStageOutcome::IdempotentReplay;
            replay.admitted_audio_bytes = 0;
            self.last_receipt_digest = replay.receipt_digest();
            return Ok(replay);
        }
        if let Some(&(stage_code, orig_payload, _)) =
            self.resumed_idempotency.get(&request.idempotency_key)
        {
            if stage_code != request.stage.code() || orig_payload != request.payload_digest {
                return Err(AudioGovernanceError::DuplicateIdempotencyConflict {
                    idempotency_key: request.idempotency_key,
                });
            }
            self.ops_replayed = self.ops_replayed.saturating_add(1);
            let receipt = self.build_receipt(
                authority,
                request,
                0,
                AudioStageOutcome::IdempotentReplay,
                KnowledgeState::Known,
                Completeness::Complete,
            );
            self.last_receipt_digest = receipt.receipt_digest();
            return Ok(receipt);
        }

        // Monotonic sequence & bounded clock-skew validation.
        if request.sequence <= self.last_sequence {
            return Err(AudioGovernanceError::OutOfOrderSequence {
                last_sequence: self.last_sequence,
                received_sequence: request.sequence,
            });
        }
        if let Some(prev_ts) = self.last_observed_at_ns
            && request.observed_at_ns.0 < prev_ts.0
            && (prev_ts.0 - request.observed_at_ns.0) > self.policy.max_clock_skew_ns
        {
            return Err(AudioGovernanceError::ClockSkewExceeded);
        }

        // 3. HARDWARE FAULT ORTHOGONALITY: audio is NotObservable; video stays valid.
        if self.mode == AudioMode::HardwareFaultNotObservable {
            self.last_sequence = request.sequence;
            self.last_observed_at_ns = Some(request.observed_at_ns);
            let receipt = self.build_receipt(
                authority,
                request,
                0,
                AudioStageOutcome::HardwareFaultVideoPreserved,
                KnowledgeState::NotObservable,
                Completeness::NotObservable,
            );
            self.record_idempotency(request, receipt.clone());
            return Ok(receipt);
        }

        // 4. SECTION 12.8 COGNITION & IDENTITY SEPARATION GATES.
        if request.requests_audio_only_person_id {
            self.ops_refused = self.ops_refused.saturating_add(1);
            return Err(AudioGovernanceError::AudioOnlyPersonIdentificationProhibited);
        }
        if request.artifact_role.is_derived() && request.payload_digest == request.source_audio_root
        {
            self.ops_refused = self.ops_refused.saturating_add(1);
            return Err(AudioGovernanceError::DerivedIdentityNotSeparated);
        }
        if let Some(decl) = &self.policy.opt_in {
            if request.requests_speech_transcription && !decl.speech_transcription_admitted {
                self.ops_refused = self.ops_refused.saturating_add(1);
                return Err(AudioGovernanceError::SpeechTranscriptionNotAdmitted);
            }
            if request.requests_av_sync_model && !decl.av_sync_model_separately_admitted {
                self.ops_refused = self.ops_refused.saturating_add(1);
                return Err(AudioGovernanceError::AvSyncModelNotSeparatelyAdmitted);
            }
        }

        // 5. FSS-121 PRESSURE LADDER: shed optional non-incident audio inference/export/transfer
        //    under elevated/constrained/critical pressure while preserving incident custody.
        let pressure_shed = !request.is_incident_critical
            && match request.stage {
                AudioCapabilityStage::Inference => {
                    request.pressure_rung >= MediaDegradationRung::Rung2ReduceSemanticRefinement
                }
                AudioCapabilityStage::RemoteTransfer => {
                    request.pressure_rung >= MediaDegradationRung::Rung4DelayNonUrgentArchive
                }
                AudioCapabilityStage::Export => {
                    request.pressure_rung >= MediaDegradationRung::Rung5RejectNewOptionalWork
                }
                AudioCapabilityStage::Acquisition
                | AudioCapabilityStage::Decode
                | AudioCapabilityStage::Storage => {
                    request.pressure_rung >= MediaDegradationRung::Rung6MarkObservabilityDegraded
                }
            };
        if pressure_shed {
            self.last_sequence = request.sequence;
            self.last_observed_at_ns = Some(request.observed_at_ns);
            self.ops_pressure_shed = self.ops_pressure_shed.saturating_add(1);
            let receipt = self.build_receipt(
                authority,
                request,
                0,
                AudioStageOutcome::PressureShedOptionalAudio {
                    rung: request.pressure_rung,
                },
                KnowledgeState::NotObservable,
                Completeness::Partial,
            );
            self.record_idempotency(request, receipt.clone());
            return Ok(receipt);
        }

        // Post-check generation fence before committing admission counters.
        let post_gen = current_generation();
        if post_gen != self.leased_generation {
            return Err(AudioGovernanceError::StaleGeneration {
                leased: self.leased_generation,
                current: post_gen,
            });
        }
        if is_cancelled() {
            self.state = AudioEngineState::Cancelled;
            return Err(AudioGovernanceError::Cancelled);
        }

        self.last_sequence = request.sequence;
        self.last_observed_at_ns = Some(request.observed_at_ns);
        self.ops_admitted = self.ops_admitted.saturating_add(1);
        if matches!(
            request.stage,
            AudioCapabilityStage::Storage
                | AudioCapabilityStage::Export
                | AudioCapabilityStage::RemoteTransfer
        ) {
            self.total_audio_bytes_retained = self
                .total_audio_bytes_retained
                .saturating_add(request.audio_bytes_len);
        }
        if request.artifact_role.is_derived() {
            self.total_derived_features_emitted =
                self.total_derived_features_emitted.saturating_add(1);
        }

        let receipt = self.build_receipt(
            authority,
            request,
            request.audio_bytes_len,
            AudioStageOutcome::Admitted,
            KnowledgeState::Known,
            Completeness::Complete,
        );
        self.record_idempotency(request, receipt.clone());
        Ok(receipt)
    }

    /// Cleanly drains the session and emits a sealed [`AudioGovernanceDrainAudit`].
    ///
    /// # Errors
    /// Returns [`AudioGovernanceError`] if already drained, quarantined, or indeterminate.
    pub fn finish(&mut self) -> Result<AudioGovernanceDrainAudit, AudioGovernanceError> {
        match self.state {
            AudioEngineState::Active | AudioEngineState::Cancelled => {}
            AudioEngineState::Drained => return Err(AudioGovernanceError::AlreadyDrained),
            AudioEngineState::Quarantined => return Err(AudioGovernanceError::Quarantined),
            AudioEngineState::Indeterminate => return Err(AudioGovernanceError::Indeterminate),
        }
        let terminal = if self.state == AudioEngineState::Cancelled {
            AudioEngineState::Cancelled
        } else {
            AudioEngineState::Drained
        };
        self.state = AudioEngineState::Drained;
        Ok(self.build_audit(terminal))
    }

    fn ensure_active(&self) -> Result<(), AudioGovernanceError> {
        match self.state {
            AudioEngineState::Active => Ok(()),
            AudioEngineState::Cancelled => Err(AudioGovernanceError::Cancelled),
            AudioEngineState::Drained => Err(AudioGovernanceError::AlreadyDrained),
            AudioEngineState::Quarantined => Err(AudioGovernanceError::Quarantined),
            AudioEngineState::Indeterminate => Err(AudioGovernanceError::Indeterminate),
        }
    }

    fn build_receipt(
        &self,
        authority: &AudioCapabilityAuthority,
        request: &AudioStageRequest,
        admitted_audio_bytes: u64,
        outcome: AudioStageOutcome,
        knowledge_state: KnowledgeState,
        completeness: Completeness,
    ) -> AudioGovernanceReceipt {
        let derived = request.artifact_role.is_derived();
        let provenance_class = if derived {
            ProvenanceClass::Derived
        } else {
            ProvenanceClass::Observed
        };
        let untrusted_taint = matches!(
            request.artifact_role,
            AudioArtifactRole::DerivedTranscript
                | AudioArtifactRole::DerivedAnomalyScore
                | AudioArtifactRole::DerivedAudioEmbedding
        );
        AudioGovernanceReceipt {
            sequence: request.sequence,
            idempotency_key: request.idempotency_key,
            sensor_id: self.policy.sensor_id,
            channel_id: self.policy.channel_id,
            leased_generation: self.leased_generation,
            principal: authority.principal.clone(),
            contract_basis_digest: self.policy.contract_basis_digest,
            policy_digest: self.policy_digest,
            privacy_policy_digest: self.policy.privacy_policy_digest,
            stage: request.stage,
            artifact_role: request.artifact_role,
            mode: self.mode,
            observed_at_ns: request.observed_at_ns,
            source_audio_root: request.source_audio_root,
            payload_digest: request.payload_digest,
            admitted_audio_bytes,
            outcome,
            pressure_rung: request.pressure_rung,
            resource_pressure: request.resource_pressure,
            knowledge_state,
            provenance_class,
            completeness,
            untrusted_taint,
            may_claim_source_evidence: !derived,
            grants_effect_authority: false,
            certifies_acoustic_absence: false,
        }
    }

    fn record_idempotency(&mut self, request: &AudioStageRequest, receipt: AudioGovernanceReceipt) {
        self.last_receipt_digest = receipt.receipt_digest();
        if self.idempotency_cache.len() >= MAX_AUDIO_IDEMPOTENCY_ENTRIES
            && let Some(oldest) = self.idempotency_cache.keys().next().copied()
        {
            self.idempotency_cache.remove(&oldest);
        }
        self.idempotency_cache.insert(
            request.idempotency_key,
            (request.stage.code(), request.payload_digest, receipt),
        );
    }

    fn build_audit(&self, terminal_state: AudioEngineState) -> AudioGovernanceDrainAudit {
        let hard_off_zero_ok = match self.mode {
            AudioMode::HardOff | AudioMode::RevokedHardOff => {
                self.total_audio_bytes_retained == 0 && self.total_derived_features_emitted == 0
            }
            AudioMode::ExplicitOptIn | AudioMode::HardwareFaultNotObservable => true,
        };
        AudioGovernanceDrainAudit {
            sensor_id: self.policy.sensor_id,
            channel_id: self.policy.channel_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            final_mode: self.mode,
            terminal_state,
            ops_admitted: self.ops_admitted,
            ops_replayed: self.ops_replayed,
            ops_refused: self.ops_refused,
            ops_pressure_shed: self.ops_pressure_shed,
            total_audio_bytes_retained: self.total_audio_bytes_retained,
            total_derived_features_emitted: self.total_derived_features_emitted,
            last_sequence: self.last_sequence,
            last_receipt_digest: self.last_receipt_digest,
            hard_off_zero_artifacts_verified: hard_off_zero_ok,
            grants_effect_authority: false,
            certifies_acoustic_absence: false,
        }
    }
}

/// Pure stateless reference oracle checking whether `stage` may proceed under `policy` and `authority`.
#[must_use]
pub fn reference_stage_admitted(
    policy: &AudioGovernancePolicy,
    authority: &AudioCapabilityAuthority,
    stage: AudioCapabilityStage,
) -> bool {
    policy.validate().is_ok()
        && authority.validate_common(policy).is_ok()
        && policy.mode == AudioMode::ExplicitOptIn
        && policy.stages.allows(stage)
        && authority.audio_stage_grants.allows(stage)
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}
