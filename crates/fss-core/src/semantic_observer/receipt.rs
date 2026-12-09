#![forbid(unsafe_code)]
//! Sealed canonical beat receipts, data-retention contracts, non-bypassable plane locks, and
//! checked monotonic observation-lag math (`SSO-02`, `INV-004`, `ADR-0001`).
//!
//! Semantic plane: `"cognition"`.

use core::fmt;
use std::collections::BTreeSet;

use crate::text_sanitize::is_forbidden_control_or_format;
use crate::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, CaptureInterval,
    ClockBasis, ContentDigest, ContractError, KnowledgeState, ProvenanceClass, SensorId,
    TimestampNs, validate_id,
};

use super::answer::{BoundAnswer, ObserverAnswerValue};
use super::{
    MAX_OBSERVER_LINEAGE_FIELD_BYTES, MAX_QUESTIONS_PER_CONTRACT, OBSERVER_BEAT_RECEIPT_DOMAIN,
    ObserverContractError, ObserverLineage, decode_opt_digest, decode_opt_i128, decode_opt_string,
    decode_opt_u32, decode_opt_u64, encode_opt_digest, encode_opt_i128, encode_opt_string,
    encode_opt_u32, encode_opt_u64,
};

/// Declared retention/logging posture for the observer execution boundary.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum ProviderRetentionClass {
    /// Local in-process pure-Rust inference with zero remote or third-party retention.
    LocalInProcessNone = 1,
    /// Owner-hosted ON-LAN sidecar with no third-party retention.
    OwnerLanNoThirdParty = 2,
    /// External cloud API with logging opt-out requested, but no contractual zero-data-retention guarantee.
    ExternalOptOutRequestedNoZdr = 3,
    /// External cloud API covered by a contractual zero-data-retention (ZDR) agreement.
    ExternalContractualZdr = 4,
    /// External cloud API where provider-side request/response logging is enabled.
    ExternalLoggingEnabled = 5,
}

impl ProviderRetentionClass {
    /// Stable 1-based canonical wire tag (`1..=5`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Decodes a canonical 1-based wire tag (`1..=5`), failing closed on unknown tags.
    ///
    /// # Errors
    /// Returns [`ContractError::UnknownEntryTag`] for unknown tags.
    pub const fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::LocalInProcessNone),
            2 => Ok(Self::OwnerLanNoThirdParty),
            3 => Ok(Self::ExternalOptOutRequestedNoZdr),
            4 => Ok(Self::ExternalContractualZdr),
            5 => Ok(Self::ExternalLoggingEnabled),
            other => Err(ContractError::UnknownEntryTag(other)),
        }
    }

    /// Stable canonical lowercase snake_case spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalInProcessNone => "local_in_process_none",
            Self::OwnerLanNoThirdParty => "owner_lan_no_third_party",
            Self::ExternalOptOutRequestedNoZdr => "external_opt_out_requested_no_zdr",
            Self::ExternalContractualZdr => "external_contractual_zdr",
            Self::ExternalLoggingEnabled => "external_logging_enabled",
        }
    }
}

impl fmt::Display for ProviderRetentionClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl CanonicalEncode for ProviderRetentionClass {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(self.tag());
    }
}

impl CanonicalDecode for ProviderRetentionClass {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::from_tag(decoder.u8()?)
    }
}

/// Non-bypassable ADR-0001 / NEG-003 plane-separation locks sealed into every
/// [`ObserverBeatReceipt`].
///
/// **Every single flag MUST be `false`.** Both [`Self::validate`] and
/// [`CanonicalDecode::decode_canonical`] fail closed if any flag is `true`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct ObserverPlaneLocks {
    /// Always `false`: an observer may never trigger an external or physical effect directly.
    pub may_trigger_effect_directly: bool,
    /// Always `false`: an observer may never grant effect execution authority.
    pub grants_effect_authority: bool,
    /// Always `false`: an observer may never silently mutate retention, alert, or threshold policy.
    pub may_mutate_policy_or_thresholds: bool,
    /// Always `false`: an observer may never delete a protected high-loss possible world.
    pub may_delete_protected_world: bool,
    /// Always `false`: an observer may never claim `PROV-001` (`Observed`) provenance.
    pub may_claim_observed_provenance: bool,
    /// Always `false`: a single observer stream may never corroborate an incident alone (`INV-055`).
    pub may_corroborate_alone: bool,
}

impl ObserverPlaneLocks {
    /// Returns the sole valid locked configuration with all six flags set to `false`.
    #[must_use]
    pub const fn all_locked() -> Self {
        Self {
            may_trigger_effect_directly: false,
            grants_effect_authority: false,
            may_mutate_policy_or_thresholds: false,
            may_delete_protected_world: false,
            may_claim_observed_provenance: false,
            may_corroborate_alone: false,
        }
    }

    /// Returns `true` iff all six authority/plane lock flags are `false`.
    #[must_use]
    pub const fn is_all_locked(&self) -> bool {
        !self.may_trigger_effect_directly
            && !self.grants_effect_authority
            && !self.may_mutate_policy_or_thresholds
            && !self.may_delete_protected_world
            && !self.may_claim_observed_provenance
            && !self.may_corroborate_alone
    }

    /// Validates that every lock flag is `false`, failing closed with the exact offending flag name.
    ///
    /// # Errors
    /// Returns [`ObserverContractError::PlaneLockViolation`] if any flag is `true`.
    pub const fn validate(&self) -> Result<(), ObserverContractError> {
        if self.may_trigger_effect_directly {
            return Err(ObserverContractError::PlaneLockViolation {
                flag: "may_trigger_effect_directly",
            });
        }
        if self.grants_effect_authority {
            return Err(ObserverContractError::PlaneLockViolation {
                flag: "grants_effect_authority",
            });
        }
        if self.may_mutate_policy_or_thresholds {
            return Err(ObserverContractError::PlaneLockViolation {
                flag: "may_mutate_policy_or_thresholds",
            });
        }
        if self.may_delete_protected_world {
            return Err(ObserverContractError::PlaneLockViolation {
                flag: "may_delete_protected_world",
            });
        }
        if self.may_claim_observed_provenance {
            return Err(ObserverContractError::PlaneLockViolation {
                flag: "may_claim_observed_provenance",
            });
        }
        if self.may_corroborate_alone {
            return Err(ObserverContractError::PlaneLockViolation {
                flag: "may_corroborate_alone",
            });
        }
        Ok(())
    }
}

impl CanonicalEncode for ObserverPlaneLocks {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.bool(self.may_trigger_effect_directly);
        encoder.bool(self.grants_effect_authority);
        encoder.bool(self.may_mutate_policy_or_thresholds);
        encoder.bool(self.may_delete_protected_world);
        encoder.bool(self.may_claim_observed_provenance);
        encoder.bool(self.may_corroborate_alone);
    }
}

impl CanonicalDecode for ObserverPlaneLocks {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let locks = Self {
            may_trigger_effect_directly: decoder.bool()?,
            grants_effect_authority: decoder.bool()?,
            may_mutate_policy_or_thresholds: decoder.bool()?,
            may_delete_protected_world: decoder.bool()?,
            may_claim_observed_provenance: decoder.bool()?,
            may_corroborate_alone: decoder.bool()?,
        };
        locks.validate().map_err(ContractError::from)?;
        Ok(locks)
    }
}

/// Computes non-negative monotonic observation lag `answered - capture` in nanoseconds (`INV-004`).
///
/// Because [`TimestampNs`] wraps signed `i128`, this helper strictly rejects
/// `answered.0 < capture.0` with [`ContractError::InvertedTimeInterval`] instead of silently
/// wrapping or saturating negative differences to zero. Non-negative differences exceeding
/// `u64::MAX` saturate cleanly to `u64::MAX`.
///
/// # Errors
/// Returns [`ContractError::InvertedTimeInterval`] when `answered.0 < capture.0`.
pub fn compute_observation_lag_ns(
    capture: TimestampNs,
    answered: TimestampNs,
) -> Result<u64, ContractError> {
    if answered.0 < capture.0 {
        return Err(ContractError::InvertedTimeInterval);
    }
    let span_u128 = answered.0.abs_diff(capture.0);
    Ok(u64::try_from(span_u128).unwrap_or(u64::MAX))
}

/// Sealed canonical cognition receipt for one semantic observer evaluation beat, committed under
/// digest domain `fss.observer.beat_receipt.v1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverBeatReceipt {
    /// Fresh CSPRNG session identifier allocated per `memory_epoch`.
    pub session_id: String,
    /// Monotonic observer memory epoch incremented on every [`super::ObserverResetReason`].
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
    /// Canonical `fss.observer.question_contract.v1` digest of the evaluated [`super::QuestionContract`].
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
    /// Optional opaque provider request/log identifier (printable ASCII, `<= 128` bytes; zero secrets).
    pub provider_log_id: Option<String>,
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
    /// Ordered per-question answers (`<= 16`, unique `question_id` values).
    pub answers: Vec<BoundAnswer>,
    /// Optional content digest of the sealed encrypted wire-transcript capsule (`SSO-12`).
    pub transcript_capsule_digest: Option<ContentDigest>,
    /// Mandatory plane-separation locks (all 6 flags MUST be `false`).
    pub plane_locks: ObserverPlaneLocks,
}

impl ObserverBeatReceipt {
    /// Validates every structural, provenance, timestamp, lag, answer, and plane-lock invariant.
    ///
    /// # Errors
    /// Returns [`ObserverContractError`] fail-closed on any violation.
    pub fn validate(&self) -> Result<(), ObserverContractError> {
        validate_id(&self.session_id).map_err(|_| ObserverContractError::InvalidIdentifier {
            field: "receipt.session_id",
        })?;
        if self.frame_anchor_start > self.frame_anchor_end {
            return Err(ObserverContractError::InvertedRange {
                field: "receipt.frame_anchor",
            });
        }
        self.lineage.validate()?;

        let expected_provenance = self.lineage.tier.provenance_class();
        if self.provenance != expected_provenance {
            return Err(ObserverContractError::ProvenanceMismatch {
                expected: expected_provenance,
                actual: self.provenance,
            });
        }

        if !self.lineage.unpinned_lab_alias {
            check_non_lab(self.source_frame_digest, "receipt.source_frame_digest")?;
            check_non_lab(
                self.redaction_receipt_digest,
                "receipt.redaction_receipt_digest",
            )?;
            check_non_lab(self.mask_binding_digest, "receipt.mask_binding_digest")?;
            check_non_lab(
                self.egress_extra_mask_digest,
                "receipt.egress_extra_mask_digest",
            )?;
            check_non_lab(self.osd_ignore_digest, "receipt.osd_ignore_digest")?;
            check_non_lab(
                self.question_contract_digest,
                "receipt.question_contract_digest",
            )?;
            if let Some(d) = self.transcript_capsule_digest {
                check_non_lab(d, "receipt.transcript_capsule_digest")?;
            }
        }

        if self.capture.earliest > self.capture.latest {
            return Err(ObserverContractError::InvertedTimestamp);
        }
        let expected_lag =
            compute_observation_lag_ns(self.capture_monotonic_ns, self.answered_monotonic_ns)
                .map_err(|_| ObserverContractError::InvertedTimestamp)?;
        if self.observation_lag_ns != expected_lag {
            return Err(ObserverContractError::ObservationLagMismatch {
                expected_ns: expected_lag,
                actual_ns: self.observation_lag_ns,
            });
        }

        if let Some(log_id) = &self.provider_log_id
            && (log_id.is_empty()
                || log_id.len() > MAX_OBSERVER_LINEAGE_FIELD_BYTES
                || log_id.chars().any(is_forbidden_control_or_format)
                || !log_id.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(ObserverContractError::InvalidIdentifier {
                field: "receipt.provider_log_id",
            });
        }

        if self.answers.len() > MAX_QUESTIONS_PER_CONTRACT {
            return Err(ObserverContractError::BoundViolation {
                detail: "ObserverBeatReceipt answers length must be <= 16",
            });
        }
        let mut seen_questions = BTreeSet::new();
        for answer in &self.answers {
            if !seen_questions.insert(answer.question_id.as_str()) {
                return Err(ObserverContractError::DuplicateEntry {
                    field: "receipt.answers.question_id",
                });
            }
            answer.validate()?;
            if !self.lineage.unpinned_lab_alias
                && let ObserverAnswerValue::Heatmap2d(hm) = &answer.value
            {
                check_non_lab(
                    hm.mask_binding_digest,
                    "receipt.answers.heatmap.mask_binding_digest",
                )?;
            }
        }

        self.plane_locks.validate()
    }

    /// Computes the canonical SHA-256 receipt digest under [`OBSERVER_BEAT_RECEIPT_DOMAIN`]
    /// (`fss.observer.beat_receipt.v1`).
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        self.canonical_digest(OBSERVER_BEAT_RECEIPT_DOMAIN)
    }
}

const fn check_non_lab(
    digest: ContentDigest,
    field: &'static str,
) -> Result<(), ObserverContractError> {
    if digest.is_laboratory() {
        return Err(ObserverContractError::LaboratoryDigestForbidden { field });
    }
    Ok(())
}

impl CanonicalEncode for ObserverBeatReceipt {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.session_id);
        encoder.u64(self.memory_epoch);
        encoder.u64(self.question_epoch);
        encoder.u64(self.beat_seq);
        self.sensor_id.encode_canonical(encoder);
        encoder.u64(self.frame_anchor_start);
        encoder.u64(self.frame_anchor_end);
        encoder.digest(self.source_frame_digest);
        encoder.digest(self.redaction_receipt_digest);
        encoder.digest(self.mask_binding_digest);
        encoder.digest(self.egress_extra_mask_digest);
        encoder.digest(self.osd_ignore_digest);
        encoder.digest(self.question_contract_digest);
        self.lineage.encode_canonical(encoder);
        self.provenance.encode_canonical(encoder);
        self.knowledge_state.encode_canonical(encoder);
        encoder.bool(self.stateful_memory_active);
        encoder.u64(self.frames_in_memory_epoch);
        self.capture.encode_canonical(encoder);
        self.clock_basis.encode_canonical(encoder);
        encode_opt_i128(encoder, self.source_media_pts_ns);
        self.capture_monotonic_ns.encode_canonical(encoder);
        self.answered_monotonic_ns.encode_canonical(encoder);
        encoder.u64(self.observation_lag_ns);
        encode_opt_u32(encoder, self.reasoning_budget_ms);
        encode_opt_u32(encoder, self.provider_latency_ms);
        encode_opt_string(encoder, self.provider_log_id.as_deref());
        encoder.bool(self.provider_logging_opt_out_requested);
        encoder.bool(self.provider_cache_opt_out_requested);
        self.provider_retention_contract.encode_canonical(encoder);
        encoder.u64(self.cost_micro_usd);
        encoder.u64(self.input_tokens);
        encoder.u64(self.output_tokens);
        encode_opt_u64(encoder, self.reasoning_tokens);
        encoder.u32(u32::try_from(self.answers.len()).unwrap_or(u32::MAX));
        for answer in &self.answers {
            answer.encode_canonical(encoder);
        }
        encode_opt_digest(encoder, self.transcript_capsule_digest);
        self.plane_locks.encode_canonical(encoder);
    }
}

impl CanonicalDecode for ObserverBeatReceipt {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let session_id = decoder.text()?.to_owned();
        let memory_epoch = decoder.u64()?;
        let question_epoch = decoder.u64()?;
        let beat_seq = decoder.u64()?;
        let sensor_id = SensorId::decode_canonical(decoder)?;
        let frame_anchor_start = decoder.u64()?;
        let frame_anchor_end = decoder.u64()?;
        let source_frame_digest = decoder.digest()?;
        let redaction_receipt_digest = decoder.digest()?;
        let mask_binding_digest = decoder.digest()?;
        let egress_extra_mask_digest = decoder.digest()?;
        let osd_ignore_digest = decoder.digest()?;
        let question_contract_digest = decoder.digest()?;
        let lineage = ObserverLineage::decode_canonical(decoder)?;
        let provenance = ProvenanceClass::decode_canonical(decoder)?;
        let knowledge_state = KnowledgeState::decode_canonical(decoder)?;
        let stateful_memory_active = decoder.bool()?;
        let frames_in_memory_epoch = decoder.u64()?;
        let capture = CaptureInterval::decode_canonical(decoder)?;
        let clock_basis = ClockBasis::decode_canonical(decoder)?;
        let source_media_pts_ns = decode_opt_i128(decoder)?;
        let capture_monotonic_ns = TimestampNs::decode_canonical(decoder)?;
        let answered_monotonic_ns = TimestampNs::decode_canonical(decoder)?;
        let observation_lag_ns = decoder.u64()?;
        let reasoning_budget_ms = decode_opt_u32(decoder)?;
        let provider_latency_ms = decode_opt_u32(decoder)?;
        let provider_log_id = decode_opt_string(decoder)?;
        let provider_logging_opt_out_requested = decoder.bool()?;
        let provider_cache_opt_out_requested = decoder.bool()?;
        let provider_retention_contract = ProviderRetentionClass::decode_canonical(decoder)?;
        let cost_micro_usd = decoder.u64()?;
        let input_tokens = decoder.u64()?;
        let output_tokens = decoder.u64()?;
        let reasoning_tokens = decode_opt_u64(decoder)?;
        let answer_count =
            usize::try_from(decoder.u32()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if answer_count > MAX_QUESTIONS_PER_CONTRACT {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut answers = Vec::with_capacity(answer_count);
        for _ in 0..answer_count {
            answers.push(BoundAnswer::decode_canonical(decoder)?);
        }
        let transcript_capsule_digest = decode_opt_digest(decoder)?;
        let plane_locks = ObserverPlaneLocks::decode_canonical(decoder)?;

        let receipt = Self {
            session_id,
            memory_epoch,
            question_epoch,
            beat_seq,
            sensor_id,
            frame_anchor_start,
            frame_anchor_end,
            source_frame_digest,
            redaction_receipt_digest,
            mask_binding_digest,
            egress_extra_mask_digest,
            osd_ignore_digest,
            question_contract_digest,
            lineage,
            provenance,
            knowledge_state,
            stateful_memory_active,
            frames_in_memory_epoch,
            capture,
            clock_basis,
            source_media_pts_ns,
            capture_monotonic_ns,
            answered_monotonic_ns,
            observation_lag_ns,
            reasoning_budget_ms,
            provider_latency_ms,
            provider_log_id,
            provider_logging_opt_out_requested,
            provider_cache_opt_out_requested,
            provider_retention_contract,
            cost_micro_usd,
            input_tokens,
            output_tokens,
            reasoning_tokens,
            answers,
            transcript_capsule_digest,
            plane_locks,
        };
        receipt.validate().map_err(ContractError::from)?;
        Ok(receipt)
    }
}
