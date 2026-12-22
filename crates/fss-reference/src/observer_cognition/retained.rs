#![forbid(unsafe_code)]
//! Bounded canonical custody records for daemon observer outcomes (RC26).
//!
//! These are cognition metadata in the existing evidence ledger. A retained receipt is a
//! historical declaration, never proof of present source availability, current privacy consent,
//! physical absence, or effect authority. Raw provider transcripts and recurrent state are not
//! represented by this format. Accepted-beat records retain scalar metadata and an original
//! receipt commitment only; answer bodies, coordinates, provider logs and transcript references
//! are omitted before publication.

use std::collections::BTreeMap;
use std::fmt;

use fss_core::semantic_observer::{
    MAX_QUESTIONS_PER_CONTRACT, ObserverBeatReceipt, ObserverContractError, ObserverLineage,
    ObserverPlaneLocks, ObserverResetReason, ProviderRetentionClass,
};
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, CaptureInterval,
    ClockBasis, ContentDigest, ContractError, DigestAlgorithm, EvidenceDelta, EvidenceDeltaBatch,
    KnowledgeState, LedgerAnchor, Plane, ProvenanceClass, SensorId, TimestampNs,
};
use fss_projection_store::{HistoryChainMode, ProjectionAnchor};

/// Single canonical evidence family for retained observer outcomes.
pub const OBSERVER_EVENT_FAMILY: &str = "observer_event";
/// Versioned domain included before every canonical record's contents.
pub const OBSERVER_EVENT_DOMAIN: &str = "fss.observer.retained_event.v1";
/// Hard record bound for lifecycle records and scalar accepted-beat metadata.
pub const MAX_OBSERVER_EVENT_BYTES: usize = 256 * 1024;
/// Maximum printable metadata field length. Refusal reasons must be stable diagnostics, never
/// provider response bodies, secrets, prompts, or transcripts.
pub const MAX_OBSERVER_EVENT_TEXT_BYTES: usize = 256;

/// Both deletion and discovery must authenticate a receipt against the same historical
/// prefix. A matching source digest by itself does not establish a custody edge.
pub(crate) fn evidence_prefixes(
    site: &str,
    batches: &[EvidenceDeltaBatch],
) -> Option<BTreeMap<u64, ProjectionAnchor>> {
    let genesis = batches.first().map_or_else(
        || LedgerAnchor::genesis(site),
        |batch| batch.basis_anchor.clone(),
    );
    if genesis.commit_sequence != 0 || genesis.site_lineage != site {
        return None;
    }
    let mode = HistoryChainMode::V2MerkleEpoch;
    let mut anchor = ProjectionAnchor::genesis(&genesis, mode).ok()?;
    let mut result = BTreeMap::from([(0, anchor)]);
    for batch in batches {
        anchor = ProjectionAnchor {
            commit_sequence: batch.new_anchor.commit_sequence,
            authority_root: batch.new_anchor.state_root,
            history_root: mode
                .successor_root(
                    anchor.history_root,
                    batch.new_anchor.commit_sequence,
                    batch.batch_digest,
                    &batch.new_anchor,
                )
                .ok()?,
            high_water_digest: batch.batch_digest,
        };
        if result.insert(anchor.commit_sequence, anchor).is_some() {
            return None;
        }
    }
    Some(result)
}

pub(crate) fn valid_declaration(batch: &EvidenceDeltaBatch, delta: &EvidenceDelta) -> bool {
    let digest = delta.payload_digest;
    let identity = digest.to_text();
    delta.family == OBSERVER_EVENT_FAMILY
        && delta.object_id.as_str() == format!("obj:observer-event:{identity}")
        && delta.delta_id == format!("delta:observer-event:{identity}")
        && delta.plane == Plane::Cognition
        && delta.prior_generation.is_none()
        && delta.new_generation == 1
        && delta.operation_id.is_none()
        && delta.witness_digest == Some(digest)
        && batch.children.binary_search(&digest).is_ok()
}

/// A commitment and bounded scalar metadata from one validated original receipt.
///
/// Answer values, spatial coordinates, provider log identifiers, transcript references and
/// transcript bodies are intentionally absent. The original receipt is not durably retained
/// by this type; its commitment is an audit identity, not a hydratable content handle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetainedObserverBeatMetadata {
    /// SHA-256 canonical commitment to the original validated receipt, before content omission.
    pub original_receipt_digest: ContentDigest,
    /// Number of answer values intentionally not retained (zero through sixteen).
    pub omitted_answer_count: u32,
    /// Fresh CSPRNG session identifier allocated per `memory_epoch`.
    pub session_id: String,
    /// Monotonic observer memory epoch incremented on every [`ObserverResetReason`].
    pub memory_epoch: u64,
    /// Monotonic question-contract epoch within the session.
    pub question_epoch: u64,
    /// Monotonic beat sequence number within `(session_id, memory_epoch)`.
    pub beat_seq: u64,
    /// Stable sensor identity whose frames produced this beat.
    pub sensor_id: SensorId,
    /// Inclusive first frame sequence anchor covered by this beat (`<= frame_anchor_end`).
    pub frame_anchor_start: u64,
    /// Inclusive final frame sequence anchor covered by this beat (`>= frame_anchor_start`).
    pub frame_anchor_end: u64,
    /// Digest of the canonical retained source frame bytes (referenced only; never raw pixels).
    pub source_frame_digest: ContentDigest,
    /// Digest of the pre-egress redaction receipt (or local derivative receipt for Tier-0).
    pub redaction_receipt_digest: ContentDigest,
    /// Digest of the active spatial privacy `MaskBinding` in effect for this beat.
    pub mask_binding_digest: ContentDigest,
    /// Digest of manifest `egress_extra_mask_rects` active for this beat.
    pub egress_extra_mask_digest: ContentDigest,
    /// Digest of sensor `osd_ignore_rects` active for this beat.
    pub osd_ignore_digest: ContentDigest,
    /// Canonical `fss.observer.question_contract.v1` digest of the evaluated `QuestionContract`.
    pub question_contract_digest: ContentDigest,
    /// Immutable model, license, and execution-tier lineage.
    pub lineage: ObserverLineage,
    /// Orthogonal provenance class — MUST equal `lineage.tier.provenance_class()` (no laundering!).
    pub provenance: ProvenanceClass,
    /// Orthogonal epistemic knowledge state of this beat.
    pub knowledge_state: KnowledgeState,
    /// Whether stateful streaming recurrent memory was active when answering this beat.
    pub stateful_memory_active: bool,
    /// Count of frames ingested during the current `memory_epoch` up to and including this beat.
    pub frames_in_memory_epoch: u64,
    /// Conservative source capture interval (`earliest <= latest`).
    pub capture: CaptureInterval,
    /// Explicit clock basis governing `capture`.
    pub clock_basis: ClockBasis,
    /// Optional raw source media presentation timestamp in nanoseconds (separate from `capture`).
    pub source_media_pts_ns: Option<i128>,
    /// Host monotonic timestamp at frame capture (`<= answered_monotonic_ns`).
    pub capture_monotonic_ns: TimestampNs,
    /// Host monotonic timestamp when the beat response arrived (`>= capture_monotonic_ns`).
    pub answered_monotonic_ns: TimestampNs,
    /// Exact monotonic observation lag (`compute_observation_lag_ns(capture, answered)`).
    pub observation_lag_ns: u64,
    /// Optional requested anytime reasoning budget in milliseconds (e.g., `span-02` `budget_ms`).
    pub reasoning_budget_ms: Option<u32>,
    /// Optional provider-reported end-to-end latency in milliseconds.
    pub provider_latency_ms: Option<u32>,
    /// Whether the request explicitly asked the provider to disable request/response logging.
    pub provider_logging_opt_out_requested: bool,
    /// Whether the request explicitly asked the provider to disable prompt/media caching.
    pub provider_cache_opt_out_requested: bool,
    /// Contractual or declared retention posture of the execution boundary.
    pub provider_retention_contract: ProviderRetentionClass,
    /// Accounted monetary cost of this beat in exact micro-USD.
    pub cost_micro_usd: u64,
    /// Count of input tokens consumed by this beat.
    pub input_tokens: u64,
    /// Count of visible output tokens emitted by this beat (never includes `reasoning_tokens`).
    pub output_tokens: u64,
    /// Optional count of unbilled internal reasoning tokens.
    pub reasoning_tokens: Option<u64>,
    /// Mandatory plane-separation locks (all 6 flags MUST be `false`).
    pub plane_locks: ObserverPlaneLocks,
}

impl RetainedObserverBeatMetadata {
    /// Validate the complete in-memory receipt before retaining only its bounded scalar metadata.
    pub fn from_receipt(receipt: &ObserverBeatReceipt) -> Result<Self, RetainedObserverEventError> {
        receipt
            .validate()
            .map_err(RetainedObserverEventError::Observer)?;
        let metadata = Self {
            original_receipt_digest: receipt.receipt_digest(),
            omitted_answer_count: receipt.answers.len() as u32,
            session_id: receipt.session_id.clone(),
            memory_epoch: receipt.memory_epoch,
            question_epoch: receipt.question_epoch,
            beat_seq: receipt.beat_seq,
            sensor_id: receipt.sensor_id.clone(),
            frame_anchor_start: receipt.frame_anchor_start,
            frame_anchor_end: receipt.frame_anchor_end,
            source_frame_digest: receipt.source_frame_digest,
            redaction_receipt_digest: receipt.redaction_receipt_digest,
            mask_binding_digest: receipt.mask_binding_digest,
            egress_extra_mask_digest: receipt.egress_extra_mask_digest,
            osd_ignore_digest: receipt.osd_ignore_digest,
            question_contract_digest: receipt.question_contract_digest,
            lineage: receipt.lineage.clone(),
            provenance: receipt.provenance,
            knowledge_state: receipt.knowledge_state,
            stateful_memory_active: receipt.stateful_memory_active,
            frames_in_memory_epoch: receipt.frames_in_memory_epoch,
            capture: receipt.capture,
            clock_basis: receipt.clock_basis,
            source_media_pts_ns: receipt.source_media_pts_ns,
            capture_monotonic_ns: receipt.capture_monotonic_ns,
            answered_monotonic_ns: receipt.answered_monotonic_ns,
            observation_lag_ns: receipt.observation_lag_ns,
            reasoning_budget_ms: receipt.reasoning_budget_ms,
            provider_latency_ms: receipt.provider_latency_ms,
            provider_logging_opt_out_requested: receipt.provider_logging_opt_out_requested,
            provider_cache_opt_out_requested: receipt.provider_cache_opt_out_requested,
            provider_retention_contract: receipt.provider_retention_contract,
            cost_micro_usd: receipt.cost_micro_usd,
            input_tokens: receipt.input_tokens,
            output_tokens: receipt.output_tokens,
            reasoning_tokens: receipt.reasoning_tokens,
            plane_locks: receipt.plane_locks,
        };
        metadata.validate()?;
        Ok(metadata)
    }

    /// Enforce the original scalar provenance, time, lineage and plane-lock contract.
    pub fn validate(&self) -> Result<(), RetainedObserverEventError> {
        if self.original_receipt_digest.algorithm() != DigestAlgorithm::Sha256
            || self.original_receipt_digest.bytes() == [0; 32]
            || self.omitted_answer_count as usize > MAX_QUESTIONS_PER_CONTRACT
        {
            return Err(RetainedObserverEventError::InvalidField(
                "receipt_commitment",
            ));
        }
        self.empty_content_header()
            .validate()
            .map_err(RetainedObserverEventError::Observer)
    }

    /// Original receipt commitment; the corresponding answer-bearing bytes are not retained.
    pub const fn receipt_digest(&self) -> ContentDigest {
        self.original_receipt_digest
    }

    // Reuse the established core scalar codec without adding a second receipt wire grammar.
    // This synthetic empty-content header is private and never presented as the original receipt.
    fn empty_content_header(&self) -> ObserverBeatReceipt {
        ObserverBeatReceipt {
            session_id: self.session_id.clone(),
            memory_epoch: self.memory_epoch,
            question_epoch: self.question_epoch,
            beat_seq: self.beat_seq,
            sensor_id: self.sensor_id.clone(),
            frame_anchor_start: self.frame_anchor_start,
            frame_anchor_end: self.frame_anchor_end,
            source_frame_digest: self.source_frame_digest,
            redaction_receipt_digest: self.redaction_receipt_digest,
            mask_binding_digest: self.mask_binding_digest,
            egress_extra_mask_digest: self.egress_extra_mask_digest,
            osd_ignore_digest: self.osd_ignore_digest,
            question_contract_digest: self.question_contract_digest,
            lineage: self.lineage.clone(),
            provenance: self.provenance,
            knowledge_state: self.knowledge_state,
            stateful_memory_active: self.stateful_memory_active,
            frames_in_memory_epoch: self.frames_in_memory_epoch,
            capture: self.capture,
            clock_basis: self.clock_basis,
            source_media_pts_ns: self.source_media_pts_ns,
            capture_monotonic_ns: self.capture_monotonic_ns,
            answered_monotonic_ns: self.answered_monotonic_ns,
            observation_lag_ns: self.observation_lag_ns,
            reasoning_budget_ms: self.reasoning_budget_ms,
            provider_latency_ms: self.provider_latency_ms,
            provider_logging_opt_out_requested: self.provider_logging_opt_out_requested,
            provider_cache_opt_out_requested: self.provider_cache_opt_out_requested,
            provider_retention_contract: self.provider_retention_contract,
            cost_micro_usd: self.cost_micro_usd,
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            reasoning_tokens: self.reasoning_tokens,
            plane_locks: self.plane_locks,
            answers: Vec::new(),
            provider_log_id: None,
            transcript_capsule_digest: None,
        }
    }

    fn encode_to(&self, encoder: &mut CanonicalEncoder) {
        encoder.digest(self.original_receipt_digest);
        encoder.u32(self.omitted_answer_count);
        self.empty_content_header().encode_canonical(encoder);
    }

    fn decode_from(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, RetainedObserverEventError> {
        let original_receipt_digest = decoder.digest()?;
        let omitted_answer_count = decoder.u32()?;
        let header = ObserverBeatReceipt::decode_canonical(decoder)?;
        if !header.answers.is_empty()
            || header.provider_log_id.is_some()
            || header.transcript_capsule_digest.is_some()
        {
            return Err(RetainedObserverEventError::InvalidField(
                "retained_receipt_content",
            ));
        }
        let mut metadata = Self::from_receipt(&header)?;
        metadata.original_receipt_digest = original_receipt_digest;
        metadata.omitted_answer_count = omitted_answer_count;
        metadata.validate()?;
        Ok(metadata)
    }
}

/// Typed supervisor outcomes, retaining lifecycle and refusal information as well as beat metadata.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RetainedObserverEventKind {
    /// A fresh observer session was opened.
    SessionOpened {
        /// Sensor owning the session.
        sensor_id: SensorId,
        /// Configured provider identifier.
        provider_id: String,
        /// Fresh opaque session identifier.
        session_id: String,
        /// Stateful memory epoch.
        memory_epoch: u64,
    },
    /// Stateful memory was invalidated for a canonical typed reason.
    CameraReset {
        /// Sensor whose state was reset.
        sensor_id: SensorId,
        /// Original reset taxonomy.
        reason: ObserverResetReason,
        /// New memory epoch.
        memory_epoch: u64,
        /// Privacy-mask epoch observed at reset.
        mask_epoch: u64,
    },
    /// Validated receipt commitment and scalar metadata; answer content is not retained.
    BeatAccepted(RetainedObserverBeatMetadata),
    /// In-flight response rejected at its stale memory/session fence.
    StaleBeatDropped {
        /// Sensor for the rejected response.
        sensor_id: SensorId,
        /// Session claimed by the response.
        beat_session_id: String,
        /// Memory epoch claimed by the response.
        beat_memory_epoch: u64,
        /// Epoch required at rejection.
        expected_memory_epoch: u64,
    },
    /// Observer work stopped at a bounded budget rung.
    BudgetExceeded {
        /// Sensor whose work was refused.
        sensor_id: SensorId,
        /// Stable diagnostic code, never a provider body.
        error_id: String,
        /// Escalation rung reported by the budget manager.
        rung: u8,
    },
    /// Observer provider changed.
    ProviderSwitched {
        /// Sensor whose provider changed.
        sensor_id: SensorId,
        /// Newly selected provider identifier.
        provider_id: String,
    },
    /// Adjudication could not be retained as a witnessed accepted recommendation.
    AdjudicationRefused {
        /// Sensor for the request.
        sensor_id: SensorId,
        /// Opaque request correlation identifier.
        request_id: String,
        /// Stable bounded refusal diagnostic.
        reason: String,
    },
    /// Explicit retention, admission, startup, or overflow gap; never a negative observation.
    Gap {
        /// Sensor scope when known; otherwise a daemon-wide gap.
        sensor_id: Option<SensorId>,
        /// Stable bounded gap diagnostic.
        reason: String,
        /// Known omitted count; zero means the gap's extent is unknown.
        dropped_count: u64,
    },
}

impl RetainedObserverEventKind {
    /// Stable metadata spelling, independent of debug formatting.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::SessionOpened { .. } => "session_opened",
            Self::CameraReset { .. } => "camera_reset",
            Self::BeatAccepted(_) => "beat_accepted",
            Self::StaleBeatDropped { .. } => "stale_beat_dropped",
            Self::BudgetExceeded { .. } => "budget_exceeded",
            Self::ProviderSwitched { .. } => "provider_switched",
            Self::AdjudicationRefused { .. } => "adjudication_refused",
            Self::Gap { .. } => "gap",
        }
    }

    /// Historical receipt metadata, if this record retains an accepted beat commitment.
    pub const fn receipt(&self) -> Option<&RetainedObserverBeatMetadata> {
        match self {
            Self::BeatAccepted(receipt) => Some(receipt),
            _ => None,
        }
    }
}

/// One canonical record published root-last through the existing daemon Combiner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetainedObserverEvent {
    /// Deployment identity, checked against the committed site lineage on read.
    pub site_id: String,
    /// Producer daemon identity.
    pub daemon_id: String,
    /// Exact previously observed native ledger/projection prefix.
    pub evidence_basis: ProjectionAnchor,
    /// Nonnegative daemon monotonic record time; not trusted UTC.
    pub recorded_at_ns: TimestampNs,
    /// Typed bounded outcome.
    pub event: RetainedObserverEventKind,
}

/// Fail-closed record error; display never includes untrusted metadata values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RetainedObserverEventError {
    /// Canonical primitive or trailing-byte validation failed.
    Contract(ContractError),
    /// Existing observer receipt contract rejected the record.
    Observer(ObserverContractError),
    /// Bounded metadata field is invalid.
    InvalidField(&'static str),
    /// Fixed record allocation/read bound was exceeded.
    OverLimit,
    /// Unsupported domain or version.
    UnsupportedVersion,
}

impl fmt::Display for RetainedObserverEventError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Contract(_) => "observer_event.invalid_canonical_record",
            Self::Observer(_) => "observer_event.invalid_receipt",
            Self::InvalidField(_) => "observer_event.invalid_metadata",
            Self::OverLimit => "observer_event.over_limit",
            Self::UnsupportedVersion => "observer_event.unsupported_version",
        })
    }
}

impl std::error::Error for RetainedObserverEventError {}

impl From<ContractError> for RetainedObserverEventError {
    fn from(error: ContractError) -> Self {
        Self::Contract(error)
    }
}

fn text_field(value: &str, field: &'static str) -> Result<(), RetainedObserverEventError> {
    if value.is_empty()
        || value.len() > MAX_OBSERVER_EVENT_TEXT_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return Err(RetainedObserverEventError::InvalidField(field));
    }
    Ok(())
}

impl RetainedObserverEvent {
    /// Check canonical bytes against an already validated declaration.
    pub(crate) fn verified_payload(
        bytes: &[u8],
        site: &str,
        batch: &EvidenceDeltaBatch,
        delta: &EvidenceDelta,
        prefixes: &BTreeMap<u64, ProjectionAnchor>,
    ) -> Option<Self> {
        let record = Self::decode(bytes).ok()?;
        let sequence = record.evidence_basis.commit_sequence;
        (ContentDigest::sha256(bytes) == delta.payload_digest
            && record.encode().ok()? == bytes
            && record.site_id == site
            && record.validity() == delta.validity
            && sequence < batch.new_anchor.commit_sequence
            && prefixes.get(&sequence) == Some(&record.evidence_basis))
        .then_some(record)
    }

    /// Validate metadata bounds and all original observer receipt invariants.
    pub fn validate(&self) -> Result<(), RetainedObserverEventError> {
        text_field(&self.site_id, "site_id")?;
        text_field(&self.daemon_id, "daemon_id")?;
        if self.recorded_at_ns.0 < 0 {
            return Err(RetainedObserverEventError::InvalidField("recorded_at_ns"));
        }
        match &self.event {
            RetainedObserverEventKind::SessionOpened {
                provider_id,
                session_id,
                ..
            } => {
                text_field(provider_id, "provider_id")?;
                text_field(session_id, "session_id")?;
            }
            RetainedObserverEventKind::BeatAccepted(receipt) => {
                receipt.validate()?;
            }
            RetainedObserverEventKind::StaleBeatDropped {
                beat_session_id, ..
            } => {
                text_field(beat_session_id, "beat_session_id")?;
            }
            RetainedObserverEventKind::BudgetExceeded { error_id, .. } => {
                text_field(error_id, "error_id")?
            }
            RetainedObserverEventKind::ProviderSwitched { provider_id, .. } => {
                text_field(provider_id, "provider_id")?
            }
            RetainedObserverEventKind::AdjudicationRefused {
                request_id, reason, ..
            } => {
                text_field(request_id, "request_id")?;
                text_field(reason, "reason")?;
            }
            RetainedObserverEventKind::Gap { reason, .. } => text_field(reason, "reason")?,
            RetainedObserverEventKind::CameraReset { .. } => {}
        }
        Ok(())
    }

    /// Sensor scope, including accepted beats; daemon-wide gaps have no sensor.
    pub fn sensor_id(&self) -> Option<&SensorId> {
        match &self.event {
            RetainedObserverEventKind::SessionOpened { sensor_id, .. }
            | RetainedObserverEventKind::CameraReset { sensor_id, .. }
            | RetainedObserverEventKind::StaleBeatDropped { sensor_id, .. }
            | RetainedObserverEventKind::BudgetExceeded { sensor_id, .. }
            | RetainedObserverEventKind::ProviderSwitched { sensor_id, .. }
            | RetainedObserverEventKind::AdjudicationRefused { sensor_id, .. } => Some(sensor_id),
            RetainedObserverEventKind::BeatAccepted(receipt) => Some(&receipt.sensor_id),
            RetainedObserverEventKind::Gap { sensor_id, .. } => sensor_id.as_ref(),
        }
    }

    /// Historical capture interval for beats, monotonic record point for lifecycle outcomes.
    pub fn validity(&self) -> CaptureInterval {
        self.event.receipt().map_or_else(
            || CaptureInterval::point(self.recorded_at_ns),
            |receipt| receipt.capture,
        )
    }

    /// Encode one checked bounded record, reusing the core receipt codec for scalar metadata.
    pub fn encode(&self) -> Result<Vec<u8>, RetainedObserverEventError> {
        self.validate()?;
        let mut encoder = CanonicalEncoder::new();
        encoder.text(OBSERVER_EVENT_DOMAIN);
        encoder.u32(1);
        encoder.text(&self.site_id);
        encoder.text(&self.daemon_id);
        self.evidence_basis.encode_canonical(&mut encoder);
        encoder.i128(self.recorded_at_ns.0);
        match &self.event {
            RetainedObserverEventKind::SessionOpened {
                sensor_id,
                provider_id,
                session_id,
                memory_epoch,
            } => {
                encoder.u8(1);
                sensor_id.encode_canonical(&mut encoder);
                encoder.text(provider_id);
                encoder.text(session_id);
                encoder.u64(*memory_epoch);
            }
            RetainedObserverEventKind::CameraReset {
                sensor_id,
                reason,
                memory_epoch,
                mask_epoch,
            } => {
                encoder.u8(2);
                sensor_id.encode_canonical(&mut encoder);
                reason.encode_canonical(&mut encoder);
                encoder.u64(*memory_epoch);
                encoder.u64(*mask_epoch);
            }
            RetainedObserverEventKind::BeatAccepted(receipt) => {
                encoder.u8(3);
                receipt.encode_to(&mut encoder);
            }
            RetainedObserverEventKind::StaleBeatDropped {
                sensor_id,
                beat_session_id,
                beat_memory_epoch,
                expected_memory_epoch,
            } => {
                encoder.u8(4);
                sensor_id.encode_canonical(&mut encoder);
                encoder.text(beat_session_id);
                encoder.u64(*beat_memory_epoch);
                encoder.u64(*expected_memory_epoch);
            }
            RetainedObserverEventKind::BudgetExceeded {
                sensor_id,
                error_id,
                rung,
            } => {
                encoder.u8(5);
                sensor_id.encode_canonical(&mut encoder);
                encoder.text(error_id);
                encoder.u8(*rung);
            }
            RetainedObserverEventKind::ProviderSwitched {
                sensor_id,
                provider_id,
            } => {
                encoder.u8(6);
                sensor_id.encode_canonical(&mut encoder);
                encoder.text(provider_id);
            }
            RetainedObserverEventKind::AdjudicationRefused {
                sensor_id,
                request_id,
                reason,
            } => {
                encoder.u8(7);
                sensor_id.encode_canonical(&mut encoder);
                encoder.text(request_id);
                encoder.text(reason);
            }
            RetainedObserverEventKind::Gap {
                sensor_id,
                reason,
                dropped_count,
            } => {
                encoder.u8(8);
                encoder.bool(sensor_id.is_some());
                if let Some(sensor_id) = sensor_id {
                    sensor_id.encode_canonical(&mut encoder);
                }
                encoder.text(reason);
                encoder.u64(*dropped_count);
            }
        }
        let bytes = encoder.finish_checked()?;
        if bytes.len() > MAX_OBSERVER_EVENT_BYTES {
            return Err(RetainedObserverEventError::OverLimit);
        }
        Ok(bytes)
    }

    /// Decode exactly one bounded canonical record, rejecting unknown tags and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, RetainedObserverEventError> {
        if bytes.len() > MAX_OBSERVER_EVENT_BYTES {
            return Err(RetainedObserverEventError::OverLimit);
        }
        let mut decoder = CanonicalDecoder::new(bytes);
        if decoder.text()? != OBSERVER_EVENT_DOMAIN || decoder.u32()? != 1 {
            return Err(RetainedObserverEventError::UnsupportedVersion);
        }
        let site_id = decoder.text()?.to_owned();
        let daemon_id = decoder.text()?.to_owned();
        let evidence_basis = ProjectionAnchor::decode_canonical(&mut decoder)?;
        let recorded_at_ns = TimestampNs(decoder.i128()?);
        let event = match decoder.u8()? {
            1 => RetainedObserverEventKind::SessionOpened {
                sensor_id: SensorId::decode_canonical(&mut decoder)?,
                provider_id: decoder.text()?.to_owned(),
                session_id: decoder.text()?.to_owned(),
                memory_epoch: decoder.u64()?,
            },
            2 => RetainedObserverEventKind::CameraReset {
                sensor_id: SensorId::decode_canonical(&mut decoder)?,
                reason: ObserverResetReason::decode_canonical(&mut decoder)?,
                memory_epoch: decoder.u64()?,
                mask_epoch: decoder.u64()?,
            },
            3 => RetainedObserverEventKind::BeatAccepted(
                RetainedObserverBeatMetadata::decode_from(&mut decoder)?,
            ),
            4 => RetainedObserverEventKind::StaleBeatDropped {
                sensor_id: SensorId::decode_canonical(&mut decoder)?,
                beat_session_id: decoder.text()?.to_owned(),
                beat_memory_epoch: decoder.u64()?,
                expected_memory_epoch: decoder.u64()?,
            },
            5 => RetainedObserverEventKind::BudgetExceeded {
                sensor_id: SensorId::decode_canonical(&mut decoder)?,
                error_id: decoder.text()?.to_owned(),
                rung: decoder.u8()?,
            },
            6 => RetainedObserverEventKind::ProviderSwitched {
                sensor_id: SensorId::decode_canonical(&mut decoder)?,
                provider_id: decoder.text()?.to_owned(),
            },
            7 => RetainedObserverEventKind::AdjudicationRefused {
                sensor_id: SensorId::decode_canonical(&mut decoder)?,
                request_id: decoder.text()?.to_owned(),
                reason: decoder.text()?.to_owned(),
            },
            8 => RetainedObserverEventKind::Gap {
                sensor_id: if decoder.bool()? {
                    Some(SensorId::decode_canonical(&mut decoder)?)
                } else {
                    None
                },
                reason: decoder.text()?.to_owned(),
                dropped_count: decoder.u64()?,
            },
            tag => return Err(ContractError::UnknownEntryTag(tag).into()),
        };
        decoder.ensure_finished()?;
        let record = Self {
            site_id,
            daemon_id,
            evidence_basis,
            recorded_at_ns,
            event,
        };
        record.validate()?;
        Ok(record)
    }

    /// Content address of the versioned canonical bytes, suitable for native pack custody.
    pub fn digest(&self) -> Result<ContentDigest, RetainedObserverEventError> {
        Ok(ContentDigest::sha256(&self.encode()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(event: RetainedObserverEventKind) -> RetainedObserverEvent {
        RetainedObserverEvent {
            site_id: "site:observer-test".to_owned(),
            daemon_id: "daemon:observer-test".to_owned(),
            evidence_basis: ProjectionAnchor {
                commit_sequence: 7,
                authority_root: ContentDigest::sha256(b"authority"),
                history_root: ContentDigest::sha256(b"history"),
                high_water_digest: ContentDigest::sha256(b"batch"),
            },
            recorded_at_ns: TimestampNs(90),
            event,
        }
    }

    #[test]
    fn lifecycle_outcomes_preserve_sensor_scope_and_custody_identity() {
        let sensor = SensorId::parse("sensor:front").expect("sensor");
        let outcomes = [
            RetainedObserverEventKind::SessionOpened {
                sensor_id: sensor.clone(),
                provider_id: "provider:local".to_owned(),
                session_id: "session:one".to_owned(),
                memory_epoch: 3,
            },
            RetainedObserverEventKind::CameraReset {
                sensor_id: sensor.clone(),
                reason: ObserverResetReason::PrivacyMaskChanged,
                memory_epoch: 4,
                mask_epoch: 2,
            },
            RetainedObserverEventKind::StaleBeatDropped {
                sensor_id: sensor.clone(),
                beat_session_id: "session:one".to_owned(),
                beat_memory_epoch: 3,
                expected_memory_epoch: 4,
            },
            RetainedObserverEventKind::BudgetExceeded {
                sensor_id: sensor.clone(),
                error_id: "observer.budget_exceeded".to_owned(),
                rung: 2,
            },
            RetainedObserverEventKind::ProviderSwitched {
                sensor_id: sensor.clone(),
                provider_id: "provider:fallback".to_owned(),
            },
            RetainedObserverEventKind::AdjudicationRefused {
                sensor_id: sensor.clone(),
                request_id: "request:one".to_owned(),
                reason: "witness_unavailable".to_owned(),
            },
            RetainedObserverEventKind::Gap {
                sensor_id: Some(sensor.clone()),
                reason: "source_unavailable".to_owned(),
                dropped_count: 1,
            },
        ];
        let mut digests = std::collections::BTreeSet::new();
        for outcome in outcomes {
            let record = record(outcome);
            let bytes = record.encode().expect("bounded record");
            assert_eq!(
                RetainedObserverEvent::decode(&bytes).expect("canonical record"),
                record
            );
            assert_eq!(record.sensor_id(), Some(&sensor));
            assert_eq!(record.validity(), CaptureInterval::point(TimestampNs(90)));
            assert_eq!(
                record.digest().expect("digest"),
                ContentDigest::sha256(&bytes)
            );
            assert!(digests.insert(record.digest().expect("digest")));
        }
        let gap = record(RetainedObserverEventKind::Gap {
            sensor_id: None,
            reason: "process_restart".to_owned(),
            dropped_count: 0,
        });
        assert_eq!(gap.sensor_id(), None);
        assert_eq!(
            RetainedObserverEvent::decode(&gap.encode().expect("gap")).expect("decode"),
            gap
        );
    }

    #[test]
    fn decoder_refuses_truncation_trailing_bytes_unknown_tags_and_overflow() {
        let record = record(RetainedObserverEventKind::Gap {
            sensor_id: None,
            reason: "process_restart".to_owned(),
            dropped_count: 0,
        });
        let bytes = record.encode().expect("encode");
        for end in 0..bytes.len() {
            assert!(RetainedObserverEvent::decode(&bytes[..end]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(RetainedObserverEvent::decode(&trailing).is_err());
        let mut decoder = CanonicalDecoder::new(&bytes);
        decoder.text().expect("domain");
        decoder.u32().expect("version");
        decoder.text().expect("site");
        decoder.text().expect("daemon");
        ProjectionAnchor::decode_canonical(&mut decoder).expect("anchor");
        decoder.i128().expect("time");
        let offset = decoder.offset();
        let mut unknown = bytes;
        unknown[offset] = 255;
        assert!(matches!(
            RetainedObserverEvent::decode(&unknown),
            Err(RetainedObserverEventError::Contract(
                ContractError::UnknownEntryTag(255)
            ))
        ));
        assert_eq!(
            RetainedObserverEvent::decode(&vec![0; MAX_OBSERVER_EVENT_BYTES + 1]),
            Err(RetainedObserverEventError::OverLimit)
        );
    }

    #[test]
    fn metadata_refuses_unbounded_controls_and_negative_monotonic_times() {
        for reason in [
            String::new(),
            "provider\nbody".to_owned(),
            "x".repeat(MAX_OBSERVER_EVENT_TEXT_BYTES + 1),
        ] {
            let record = record(RetainedObserverEventKind::Gap {
                sensor_id: None,
                reason,
                dropped_count: 1,
            });
            assert!(matches!(
                record.encode(),
                Err(RetainedObserverEventError::InvalidField("reason"))
            ));
        }
        let mut negative = record(RetainedObserverEventKind::Gap {
            sensor_id: None,
            reason: "process_restart".to_owned(),
            dropped_count: 0,
        });
        negative.recorded_at_ns = TimestampNs(-1);
        assert!(matches!(
            negative.encode(),
            Err(RetainedObserverEventError::InvalidField("recorded_at_ns"))
        ));
        negative.recorded_at_ns = TimestampNs(0);
        assert!(negative.encode().is_ok());
    }
}
