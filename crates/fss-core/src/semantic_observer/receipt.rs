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
    ClockBasis, ContentDigest, ContractError, EventId, KnowledgeState, PrincipalId,
    ProvenanceClass, SensorId, TimestampNs, validate_id,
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

/// Relative state filename storing the versioned durable observer outcome ledger (`RC-26`, `SSO-12`).
pub const OBSERVER_OUTCOMES_FILENAME: &str = "observer_outcomes.bin";
/// Relative state filename storing the pre-publication crash-staging receipt (`RC-26`).
pub const OBSERVER_OUTCOMES_STAGING_FILENAME: &str = "observer_outcomes.staging.bin";
/// Magic header bytes for the versioned observer outcome ledger (`FSOR`).
pub const OBSERVER_OUTCOMES_MAGIC: [u8; 4] = *b"FSOR";
/// Magic header bytes for the pre-publication observer outcome staging receipt (`FSOS`).
pub const OBSERVER_OUTCOMES_STAGING_MAGIC: [u8; 4] = *b"FSOS";
/// Legacy v1 observer outcome ledger binary format version.
pub const OBSERVER_OUTCOMES_FORMAT_V1: u16 = 1;
/// Current v2 observer outcome ledger binary format version (adds witnessed-case binding,
/// shared-provenance classification, and refused advisory-action auditing).
pub const OBSERVER_OUTCOMES_FORMAT_V2: u16 = 2;
/// Pre-publication staging file binary format version.
pub const OBSERVER_OUTCOMES_STAGING_FORMAT_V1: u16 = 1;
/// Hard bound on retained observer outcome records in one persisted ledger.
pub const MAX_OBSERVER_OUTCOME_RECORDS: usize = 1_024;
/// Hard bound on persisted authorized principal entries in one observer outcome ledger.
pub const MAX_OBSERVER_AUTHORIZED_PRINCIPALS: usize = 64;
/// Hard bound on framed observer outcome ledger bytes (`1 MiB`).
pub const MAX_OBSERVER_OUTCOMES_FILE_BYTES: usize = 1024 * 1024;
/// Hard bound on framed observer outcome staging bytes (`64 KiB`).
pub const MAX_OBSERVER_OUTCOMES_STAGING_BYTES: usize = 64 * 1024;
/// Default authorized operator principals permitted to view unredacted observer beat detail.
pub const DEFAULT_OBSERVER_AUTHORIZED_PRINCIPALS: &[&str] =
    &["principal:local-operator", "principal:owner"];

const MAX_OUTCOME_IDEMPOTENCY_KEY_BYTES: usize = 192;
const MAX_OUTCOME_SUMMARY_TAG_BYTES: usize = 256;
const MAX_OUTCOME_SHARED_DOMAIN_BYTES: usize = 160;
const OUTCOME_HEADER_LEN: usize = 4 + 2 + 4;
const OUTCOME_CHECKSUM_LEN: usize = 32;

// Internal framing tags intentionally avoid registered `fss.*.vN` canonical-domain syntax.
const OUTCOMES_CHECKSUM_TAG_V1: &[u8] = b"fss-internal-observer-outcomes-v1";
const OUTCOMES_CHECKSUM_TAG_V2: &[u8] = b"fss-internal-observer-outcomes-v2";
const OUTCOMES_STAGING_CHECKSUM_TAG_V1: &[u8] = b"fss-internal-observer-outcomes-staging-v1";
const OUTCOME_RECORD_DIGEST_TAG: &[u8] = b"fss-internal-observer-outcome-record-v1";

/// Typed refusal emitted when decoding, validating, migrating, or rolling back an observer outcome
/// ledger or pre-publication staging record (`RC-26`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObserverOutcomeDecodeError {
    /// Leading magic header bytes did not match `FSOR` or `FSOS`.
    BadMagic,
    /// Persisted binary format version is unsupported (fail-closed).
    UnknownVersion(u16),
    /// Byte slice ended prematurely before completing header, payload, or checksum.
    Truncated,
    /// Unexpected bytes remained after the declared framed payload and checksum.
    TrailingBytes(usize),
    /// Trailing SHA-256 framing checksum did not match header + payload bytes.
    ChecksumMismatch,
    /// Record count, principal count, or file size exceeded its declared hard bound.
    BoundExceeded(&'static str),
    /// Structural, provenance, plane-lock, SSO-12, or witnessed-case invariant failed.
    InvalidRecord(String),
    /// Checked v2 -> v1 rollback refused because v2-only fields would be silently lost.
    LossyRollbackRefused(String),
}

impl fmt::Display for ObserverOutcomeDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => f.write_str("observer outcomes bad magic header"),
            Self::UnknownVersion(v) => write!(f, "observer outcomes unknown format version {v}"),
            Self::Truncated => f.write_str("observer outcomes payload truncated"),
            Self::TrailingBytes(n) => write!(f, "observer outcomes trailing bytes ({n})"),
            Self::ChecksumMismatch => f.write_str("observer outcomes checksum mismatch"),
            Self::BoundExceeded(field) => write!(f, "observer outcomes bound exceeded: {field}"),
            Self::InvalidRecord(detail) => write!(f, "observer outcomes invalid record: {detail}"),
            Self::LossyRollbackRefused(detail) => {
                write!(f, "observer outcomes lossy rollback refused: {detail}")
            }
        }
    }
}

impl std::error::Error for ObserverOutcomeDecodeError {}

/// Closed taxonomy of durable observer outcomes and explicit lifecycle/gap markers (`RC-26`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum ObserverOutcomeKind {
    /// Authorized derived beat accepted from a streaming or stateless observer.
    BeatDerived = 1,
    /// Witnessed-case advisory adjudication result (strictly derived / PROV-006).
    AdjudicationDerived = 2,
    /// Fresh scoped observer session opened for `(sensor_id, session_id, memory_epoch)`.
    SessionOpened = 3,
    /// Terminal camera observer session/memory reset with explicit canonical reason.
    CameraReset = 4,
    /// Terminal monetary budget exhaustion (`Rung4LocalOnly` or cap refusal).
    BudgetExhausted = 5,
    /// Active provider switched via failover or post-dwell failback.
    ProviderSwitched = 6,
    /// Stale, reordered, or post-terminal observer output rejected without reversing prior state.
    StaleOrLateOutputRejected = 7,
    /// Explicit durable gap emitted when bounded priority or beat event queues saturated.
    PrioritySaturationGap = 8,
    /// Explicit durable gap emitted when a crash intervened between staged receipt and publication.
    CrashRecoveryGap = 9,
    /// Explicit durable invalidation recorded on source deletion, privacy revocation, or lease loss.
    InvalidationMarker = 10,
}

impl ObserverOutcomeKind {
    /// Stable 1-based wire tag (`1..=10`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Decodes a canonical 1-based wire tag (`1..=10`), failing closed on unknown tags.
    pub const fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::BeatDerived),
            2 => Ok(Self::AdjudicationDerived),
            3 => Ok(Self::SessionOpened),
            4 => Ok(Self::CameraReset),
            5 => Ok(Self::BudgetExhausted),
            6 => Ok(Self::ProviderSwitched),
            7 => Ok(Self::StaleOrLateOutputRejected),
            8 => Ok(Self::PrioritySaturationGap),
            9 => Ok(Self::CrashRecoveryGap),
            10 => Ok(Self::InvalidationMarker),
            other => Err(ContractError::UnknownEntryTag(other)),
        }
    }

    /// Canonical lowercase snake_case spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeatDerived => "beat_derived",
            Self::AdjudicationDerived => "adjudication_derived",
            Self::SessionOpened => "session_opened",
            Self::CameraReset => "camera_reset",
            Self::BudgetExhausted => "budget_exhausted",
            Self::ProviderSwitched => "provider_switched",
            Self::StaleOrLateOutputRejected => "stale_or_late_output_rejected",
            Self::PrioritySaturationGap => "priority_saturation_gap",
            Self::CrashRecoveryGap => "crash_recovery_gap",
            Self::InvalidationMarker => "invalidation_marker",
        }
    }

    /// Returns `true` iff this outcome carries detailed observer-derived semantic content subject
    /// to principal capability redaction on readback.
    #[must_use]
    pub const fn carries_redactable_detail(self) -> bool {
        matches!(self, Self::BeatDerived | Self::AdjudicationDerived)
    }

    /// Returns `true` iff this outcome records a durable gap, reset, or invalidation that must
    /// never be silently coalesced away on readback or follow.
    #[must_use]
    pub const fn is_protected_gap_or_lifecycle(self) -> bool {
        matches!(
            self,
            Self::CameraReset
                | Self::BudgetExhausted
                | Self::StaleOrLateOutputRejected
                | Self::PrioritySaturationGap
                | Self::CrashRecoveryGap
                | Self::InvalidationMarker
        )
    }
}

/// Closed taxonomy of explicit observer invalidators preserved on readback (`RC-26`, `RC-T19`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum ObserverOutcomeInvalidator {
    /// Underlying source frame or import closure was deleted.
    SourceDeleted = 1,
    /// Sensor spatial privacy mask policy rotated to a new binding digest.
    PrivacyMaskRotated = 2,
    /// Privacy refusal or provider secret/watch-contract revocation fired.
    PrivacyRevoked = 3,
    /// Footage-rights lease or scoped vault lease expired.
    LeaseExpired = 4,
    /// Monetary budget pool reached exhaustion (`Rung4LocalOnly`).
    BudgetExhausted = 5,
    /// Active observer session was reset and closed terminally.
    SessionReset = 6,
    /// Crash intervened between staging the received outcome and committing publication.
    CrashBetweenReceiptAndPublication = 7,
    /// Bounded supervisor observer event queue saturated and dropped events.
    PriorityQueueSaturated = 8,
}

impl ObserverOutcomeInvalidator {
    /// Stable 1-based wire tag (`1..=8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Decodes a canonical 1-based wire tag (`1..=8`), failing closed on unknown tags.
    pub const fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::SourceDeleted),
            2 => Ok(Self::PrivacyMaskRotated),
            3 => Ok(Self::PrivacyRevoked),
            4 => Ok(Self::LeaseExpired),
            5 => Ok(Self::BudgetExhausted),
            6 => Ok(Self::SessionReset),
            7 => Ok(Self::CrashBetweenReceiptAndPublication),
            8 => Ok(Self::PriorityQueueSaturated),
            other => Err(ContractError::UnknownEntryTag(other)),
        }
    }

    /// Canonical lowercase snake_case spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceDeleted => "source_deleted",
            Self::PrivacyMaskRotated => "privacy_mask_rotated",
            Self::PrivacyRevoked => "privacy_revoked",
            Self::LeaseExpired => "lease_expired",
            Self::BudgetExhausted => "budget_exhausted",
            Self::SessionReset => "session_reset",
            Self::CrashBetweenReceiptAndPublication => "crash_between_receipt_and_publication",
            Self::PriorityQueueSaturated => "priority_queue_saturated",
        }
    }
}

/// SSO-12 wire-transcript custody disposition: either a sealed encrypted capsule digest or an
/// explicit typed omission reason (never raw hidden reasoning or unencrypted wire bytes).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObserverTranscriptDisposition {
    /// Digest of the sealed encrypted transcript capsule retained separately under SSO-12.
    SealedCapsule(ContentDigest),
    /// Explicit typed omission reason explaining why no wire transcript capsule was retained.
    ExplicitOmission(String),
}

impl ObserverTranscriptDisposition {
    /// Default SSO-12 omission marker when raw hidden reasoning/wire bytes are intentionally not retained.
    #[must_use]
    pub fn default_omission() -> Self {
        Self::ExplicitOmission("transcript_not_retained_raw_hidden_state_omitted".to_owned())
    }

    /// Validates that capsule digests are non-zero/non-laboratory and omission labels are bounded
    /// printable ASCII without control or format characters.
    pub fn validate(&self) -> Result<(), ObserverOutcomeDecodeError> {
        match self {
            Self::SealedCapsule(digest) => {
                if digest.bytes() == [0_u8; 32] || digest.is_laboratory() {
                    return Err(ObserverOutcomeDecodeError::InvalidRecord(
                        "transcript_disposition.sealed_capsule must be a non-zero non-laboratory digest"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
            Self::ExplicitOmission(reason) => validate_bounded_ascii_text(
                reason,
                "transcript_disposition.explicit_omission",
                MAX_OBSERVER_LINEAGE_FIELD_BYTES,
            ),
        }
    }

    /// Secret-free compact label used in anchored readback cells.
    #[must_use]
    pub fn compact_label(&self) -> String {
        match self {
            Self::SealedCapsule(d) => format!("sealed:{}", d.to_text()),
            Self::ExplicitOmission(reason) => format!("omitted:{reason}"),
        }
    }
}

impl CanonicalEncode for ObserverTranscriptDisposition {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self {
            Self::SealedCapsule(digest) => {
                encoder.u8(1);
                encoder.digest(*digest);
            }
            Self::ExplicitOmission(reason) => {
                encoder.u8(2);
                encoder.text(reason);
            }
        }
    }
}

impl CanonicalDecode for ObserverTranscriptDisposition {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let value = match decoder.u8()? {
            1 => Self::SealedCapsule(decoder.digest()?),
            2 => Self::ExplicitOmission(decoder.text()?.to_owned()),
            other => return Err(ContractError::UnknownEntryTag(other)),
        };
        value
            .validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(value)
    }
}

/// Durable, anchor-linked observer outcome record persisted in `state/observer_outcomes.bin`
/// (`RC-26`, `RC-T19`, `SSO-12`, `ADR-0001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverOutcomeRecord {
    /// Monotonic 1-based sequence number within the deployment's observer outcome ledger.
    pub record_seq: u64,
    /// Deterministic evidence/tick timestamp in nanoseconds (never wall-clock fabricated).
    pub recorded_at_ns: i128,
    /// Closed outcome classification (derived beat, adjudication, reset, budget exhaustion, gap).
    pub kind: ObserverOutcomeKind,
    /// Canonical idempotency key deduplicating exact retries across ticks and restarts.
    pub idempotency_key: String,
    /// Scoped camera sensor identity.
    pub sensor_id: SensorId,
    /// Scoped retained source frame digest (reference only; never raw pixels).
    pub source_frame_digest: Option<ContentDigest>,
    /// Source stream generation active when the underlying frame was captured.
    pub stream_generation: Option<u64>,
    /// Target possible-world or observer world scope identity.
    pub world_id: String,
    /// Bound investigation case identity (mandatory for [`ObserverOutcomeKind::AdjudicationDerived`]).
    pub case_id: Option<String>,
    /// Witness digest of the bound investigation case (mandatory for adjudication).
    pub case_witness_digest: Option<ContentDigest>,
    /// Optional active provider identifier (secret-free).
    pub provider_id: Option<String>,
    /// Scoped observer session identifier.
    pub session_id: String,
    /// Authoritative monotonic observer memory epoch.
    pub memory_epoch: u64,
    /// Authoritative monotonic spatial privacy mask epoch.
    pub mask_epoch: u64,
    /// Monotonic question-contract epoch.
    pub question_epoch: u64,
    /// Per-session monotonic beat sequence number (`0` for non-beat lifecycle/gap records).
    pub beat_seq: u64,
    /// Canonical `MaskBinding::digest()` active for this outcome.
    pub mask_binding_digest: ContentDigest,
    /// Registered provenance class — strictly derived (`PROV-002`) or vendor-claimed (`PROV-006`).
    pub provenance: ProvenanceClass,
    /// Orthogonal epistemic knowledge state (never `Known` for raw uncorroborated observer claims).
    pub knowledge_state: KnowledgeState,
    /// Monetary conservation rung (`0..=4`) at consumption time.
    pub budget_rung: u8,
    /// Billable cost attributed to this outcome in exact integer micro-USD.
    pub cost_micro_usd: u64,
    /// Billable input tokens attributed to this outcome.
    pub input_tokens: u64,
    /// Visible output tokens attributed to this outcome.
    pub output_tokens: u64,
    /// Unbilled internal reasoning tokens observed for telemetry only.
    pub reasoning_tokens_unbilled: u64,
    /// Optional canonical beat/adjudication receipt digest.
    pub receipt_digest: Option<ContentDigest>,
    /// SSO-12 wire-transcript custody disposition (sealed capsule handle or explicit omission).
    pub transcript_disposition: ObserverTranscriptDisposition,
    /// Shared provenance / failure-domain label ensuring single-observer claims never corroborate alone.
    pub shared_provenance_domain: String,
    /// Ordered canonical evidence anchor commit sequence publishing or bracketing this outcome.
    pub anchor_commit_sequence: u64,
    /// Canonical authority state root at `anchor_commit_sequence`.
    pub anchor_state_root: ContentDigest,
    /// Optional canonical derived `EventId` committed under `FAMILY_EVENT_REVISION`.
    pub linked_event_id: Option<EventId>,
    /// Secret-free bounded summary tag (redacted for lower-privilege principals on beat/adjudication rows).
    pub summary_tag: String,
    /// Optional advisory action label suggested by the observer; strictly informational with zero
    /// effect authority (`plane_locks.may_trigger_effect_directly == false`).
    pub observer_recommended_action: Option<String>,
    /// `true` iff this record terminally closes its `(sensor_id, session_id, memory_epoch)` or gap.
    pub terminal_disposition: bool,
    /// Optional typed invalidator carried by gaps, resets, revocations, or deletions.
    pub invalidator: Option<ObserverOutcomeInvalidator>,
    /// Mandatory ADR-0001 plane-separation locks (all 6 flags MUST be `false`).
    pub plane_locks: ObserverPlaneLocks,
}

impl ObserverOutcomeRecord {
    /// Validates every provenance, plane-lock, SSO-12, witnessed-case, and text-bound invariant.
    pub fn validate(&self) -> Result<(), ObserverOutcomeDecodeError> {
        if self.record_seq == 0 {
            return Err(ObserverOutcomeDecodeError::InvalidRecord(
                "record_seq must be >= 1".to_owned(),
            ));
        }
        validate_bounded_ascii_text(
            &self.idempotency_key,
            "idempotency_key",
            MAX_OUTCOME_IDEMPOTENCY_KEY_BYTES,
        )?;
        validate_bounded_ascii_text(&self.world_id, "world_id", MAX_OBSERVER_LINEAGE_FIELD_BYTES)?;
        if let Some(case_id) = &self.case_id {
            validate_bounded_ascii_text(case_id, "case_id", MAX_OBSERVER_LINEAGE_FIELD_BYTES)?;
        }
        if let Some(provider_id) = &self.provider_id {
            validate_bounded_ascii_text(
                provider_id,
                "provider_id",
                MAX_OBSERVER_LINEAGE_FIELD_BYTES,
            )?;
        }
        if !self.session_id.is_empty() {
            validate_bounded_ascii_text(
                &self.session_id,
                "session_id",
                MAX_OBSERVER_LINEAGE_FIELD_BYTES,
            )?;
        }
        validate_bounded_ascii_text(
            &self.shared_provenance_domain,
            "shared_provenance_domain",
            MAX_OUTCOME_SHARED_DOMAIN_BYTES,
        )?;
        validate_bounded_ascii_text(
            &self.summary_tag,
            "summary_tag",
            MAX_OUTCOME_SUMMARY_TAG_BYTES,
        )?;
        if let Some(action) = &self.observer_recommended_action {
            validate_bounded_ascii_text(
                action,
                "observer_recommended_action",
                MAX_OBSERVER_LINEAGE_FIELD_BYTES,
            )?;
        }
        if self.provenance == ProvenanceClass::Observed {
            return Err(ObserverOutcomeDecodeError::InvalidRecord(
                "observer outcomes may never claim Observed (PROV-001) provenance".to_owned(),
            ));
        }
        if self.kind.carries_redactable_detail() && self.knowledge_state == KnowledgeState::Known {
            return Err(ObserverOutcomeDecodeError::InvalidRecord(
                "derived observer beat/adjudication may never claim Known physical truth"
                    .to_owned(),
            ));
        }
        if self.kind == ObserverOutcomeKind::AdjudicationDerived {
            let valid_witness = self.case_id.as_ref().is_some_and(|c| !c.is_empty())
                && self
                    .case_witness_digest
                    .is_some_and(|d| d.bytes() != [0_u8; 32] && !d.is_laboratory());
            if !valid_witness {
                return Err(ObserverOutcomeDecodeError::InvalidRecord(
                    "adjudication outcome requires non-empty case_id and non-zero non-laboratory case_witness_digest"
                        .to_owned(),
                ));
            }
        }
        if self.budget_rung > 4 {
            return Err(ObserverOutcomeDecodeError::InvalidRecord(
                "budget_rung must be in 0..=4".to_owned(),
            ));
        }
        self.transcript_disposition.validate()?;
        self.plane_locks.validate().map_err(|err| {
            ObserverOutcomeDecodeError::InvalidRecord(format!("plane lock violation: {err}"))
        })?;
        Ok(())
    }

    /// Computes a deterministic content digest over this outcome record using an internal
    /// non-`fss.*.vN` tag.
    #[must_use]
    pub fn record_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.bytes(OUTCOME_RECORD_DIGEST_TAG);
        self.encode_v2(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    /// Returns `true` iff this record contains v2-only fields that cannot be losslessly stored in v1.
    #[must_use]
    pub fn has_v2_only_fields(&self) -> bool {
        self.case_id.is_some()
            || self.case_witness_digest.is_some()
            || self.observer_recommended_action.is_some()
            || self.shared_provenance_domain != default_shared_domain(&self.sensor_id)
    }

    fn encode_v1(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.record_seq);
        enc.i128(self.recorded_at_ns);
        enc.u8(self.kind.tag());
        enc.text(&self.idempotency_key);
        self.sensor_id.encode_canonical(enc);
        encode_opt_digest(enc, self.source_frame_digest);
        encode_opt_u64(enc, self.stream_generation);
        enc.text(&self.world_id);
        encode_opt_string(enc, self.provider_id.as_deref());
        enc.text(&self.session_id);
        enc.u64(self.memory_epoch);
        enc.u64(self.mask_epoch);
        enc.u64(self.question_epoch);
        enc.u64(self.beat_seq);
        enc.digest(self.mask_binding_digest);
        self.provenance.encode_canonical(enc);
        self.knowledge_state.encode_canonical(enc);
        enc.u8(self.budget_rung);
        enc.u64(self.cost_micro_usd);
        enc.u64(self.input_tokens);
        enc.u64(self.output_tokens);
        enc.u64(self.reasoning_tokens_unbilled);
        encode_opt_digest(enc, self.receipt_digest);
        self.transcript_disposition.encode_canonical(enc);
        enc.u64(self.anchor_commit_sequence);
        enc.digest(self.anchor_state_root);
        encode_opt_string(enc, self.linked_event_id.as_ref().map(EventId::as_str));
        enc.text(&self.summary_tag);
        enc.bool(self.terminal_disposition);
        match self.invalidator {
            Some(inv) => {
                enc.bool(true);
                enc.u8(inv.tag());
            }
            None => enc.bool(false),
        }
        self.plane_locks.encode_canonical(enc);
    }

    fn encode_v2(&self, enc: &mut CanonicalEncoder) {
        self.encode_v1(enc);
        encode_opt_string(enc, self.case_id.as_deref());
        encode_opt_digest(enc, self.case_witness_digest);
        enc.text(&self.shared_provenance_domain);
        encode_opt_string(enc, self.observer_recommended_action.as_deref());
    }

    fn decode_versioned(
        dec: &mut CanonicalDecoder<'_>,
        version: u16,
    ) -> Result<Self, ObserverOutcomeDecodeError> {
        let map_ce =
            |err: ContractError| ObserverOutcomeDecodeError::InvalidRecord(err.to_string());
        let record_seq = dec.u64().map_err(map_ce)?;
        let recorded_at_ns = dec.i128().map_err(map_ce)?;
        let kind = ObserverOutcomeKind::from_tag(dec.u8().map_err(map_ce)?).map_err(map_ce)?;
        let idempotency_key = dec.text().map_err(map_ce)?.to_owned();
        let sensor_id = SensorId::decode_canonical(dec).map_err(map_ce)?;
        let source_frame_digest = decode_opt_digest(dec).map_err(map_ce)?;
        let stream_generation = decode_opt_u64(dec).map_err(map_ce)?;
        let world_id = dec.text().map_err(map_ce)?.to_owned();
        let provider_id = decode_opt_string(dec).map_err(map_ce)?;
        let session_id = dec.text().map_err(map_ce)?.to_owned();
        let memory_epoch = dec.u64().map_err(map_ce)?;
        let mask_epoch = dec.u64().map_err(map_ce)?;
        let question_epoch = dec.u64().map_err(map_ce)?;
        let beat_seq = dec.u64().map_err(map_ce)?;
        let mask_binding_digest = dec.digest().map_err(map_ce)?;
        let provenance = ProvenanceClass::decode_canonical(dec).map_err(map_ce)?;
        let knowledge_state = KnowledgeState::decode_canonical(dec).map_err(map_ce)?;
        let budget_rung = dec.u8().map_err(map_ce)?;
        let cost_micro_usd = dec.u64().map_err(map_ce)?;
        let input_tokens = dec.u64().map_err(map_ce)?;
        let output_tokens = dec.u64().map_err(map_ce)?;
        let reasoning_tokens_unbilled = dec.u64().map_err(map_ce)?;
        let receipt_digest = decode_opt_digest(dec).map_err(map_ce)?;
        let transcript_disposition =
            ObserverTranscriptDisposition::decode_canonical(dec).map_err(map_ce)?;
        let anchor_commit_sequence = dec.u64().map_err(map_ce)?;
        let anchor_state_root = dec.digest().map_err(map_ce)?;
        let linked_event_id = decode_opt_string(dec)
            .map_err(map_ce)?
            .map(EventId::parse)
            .transpose()
            .map_err(map_ce)?;
        let summary_tag = dec.text().map_err(map_ce)?.to_owned();
        let terminal_disposition = dec.bool().map_err(map_ce)?;
        let invalidator = if dec.bool().map_err(map_ce)? {
            Some(ObserverOutcomeInvalidator::from_tag(dec.u8().map_err(map_ce)?).map_err(map_ce)?)
        } else {
            None
        };
        let plane_locks = ObserverPlaneLocks::decode_canonical(dec).map_err(map_ce)?;
        let (case_id, case_witness_digest, shared_provenance_domain, observer_recommended_action) =
            if version >= OBSERVER_OUTCOMES_FORMAT_V2 {
                (
                    decode_opt_string(dec).map_err(map_ce)?,
                    decode_opt_digest(dec).map_err(map_ce)?,
                    dec.text().map_err(map_ce)?.to_owned(),
                    decode_opt_string(dec).map_err(map_ce)?,
                )
            } else {
                (None, None, default_shared_domain(&sensor_id), None)
            };
        let record = Self {
            record_seq,
            recorded_at_ns,
            kind,
            idempotency_key,
            sensor_id,
            source_frame_digest,
            stream_generation,
            world_id,
            case_id,
            case_witness_digest,
            provider_id,
            session_id,
            memory_epoch,
            mask_epoch,
            question_epoch,
            beat_seq,
            mask_binding_digest,
            provenance,
            knowledge_state,
            budget_rung,
            cost_micro_usd,
            input_tokens,
            output_tokens,
            reasoning_tokens_unbilled,
            receipt_digest,
            transcript_disposition,
            shared_provenance_domain,
            anchor_commit_sequence,
            anchor_state_root,
            linked_event_id,
            summary_tag,
            observer_recommended_action,
            terminal_disposition,
            invalidator,
            plane_locks,
        };
        record.validate()?;
        Ok(record)
    }
}

/// Versioned durable observer outcome ledger persisted atomically under `<root>/state/observer_outcomes.bin`
/// (`RC-26`, `RC-T19`, `SSO-12`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverOutcomeLedger {
    /// Principals authorized to view unredacted derived observer detail on readback.
    pub authorized_principals: Vec<String>,
    /// Next monotonic sequence number assigned on append (`>= 1`).
    pub next_seq: u64,
    /// Ordered bounded observer outcomes (oldest first).
    pub records: Vec<ObserverOutcomeRecord>,
}

impl Default for ObserverOutcomeLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl ObserverOutcomeLedger {
    /// Creates an empty ledger initialized with [`DEFAULT_OBSERVER_AUTHORIZED_PRINCIPALS`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            authorized_principals: DEFAULT_OBSERVER_AUTHORIZED_PRINCIPALS
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
            next_seq: 1,
            records: Vec::new(),
        }
    }

    /// Returns `true` iff `principal` is authorized to view unredacted derived observer detail.
    #[must_use]
    pub fn is_principal_authorized(&self, principal: &PrincipalId) -> bool {
        self.authorized_principals
            .iter()
            .any(|allowed| allowed == principal.as_str())
    }

    /// Replaces the authorized principal set after validating bounds and identifier grammar.
    pub fn set_authorized_principals(
        &mut self,
        principals: Vec<String>,
    ) -> Result<(), ObserverOutcomeDecodeError> {
        if principals.len() > MAX_OBSERVER_AUTHORIZED_PRINCIPALS {
            return Err(ObserverOutcomeDecodeError::BoundExceeded(
                "authorized_principals",
            ));
        }
        let mut deduped = Vec::with_capacity(principals.len());
        let mut seen = BTreeSet::new();
        for p in principals {
            validate_bounded_ascii_text(
                &p,
                "authorized_principal",
                MAX_OBSERVER_LINEAGE_FIELD_BYTES,
            )?;
            if seen.insert(p.clone()) {
                deduped.push(p);
            }
        }
        self.authorized_principals = deduped;
        Ok(())
    }

    /// Returns `true` iff `idempotency_key` has already been committed into this ledger.
    #[must_use]
    pub fn contains_idempotency_key(&self, key: &str) -> bool {
        self.records.iter().any(|rec| rec.idempotency_key == key)
    }

    /// Returns `true` iff `(sensor_id, session_id, memory_epoch)` has already observed a terminal
    /// disposition (`CameraReset`, `BudgetExhausted`, revocation, lease expiry, deletion, or
    /// reconciled crash gap).
    ///
    /// Note that `CameraReset` (as well as `PrivacyMaskRotated` / `SourceDeleted` invalidation
    /// markers emitted immediately after a reset bump) carries the **new** post-reset
    /// `memory_epoch`: every earlier epoch (`< rec.memory_epoch`) is terminally closed while the
    /// new post-reset epoch itself remains open for fresh beats.
    #[must_use]
    pub fn is_epoch_terminally_closed(
        &self,
        sensor_id: &SensorId,
        session_id: &str,
        memory_epoch: u64,
    ) -> bool {
        self.records.iter().any(|rec| {
            if rec.sensor_id != *sensor_id || !rec.terminal_disposition {
                return false;
            }
            let closes_strictly_older_only = rec.kind == ObserverOutcomeKind::CameraReset
                || matches!(
                    rec.invalidator,
                    Some(
                        ObserverOutcomeInvalidator::PrivacyMaskRotated
                            | ObserverOutcomeInvalidator::SourceDeleted
                    )
                );
            if closes_strictly_older_only {
                rec.memory_epoch > memory_epoch
            } else {
                rec.memory_epoch > memory_epoch
                    || (rec.memory_epoch == memory_epoch
                        && (rec.session_id.is_empty() || rec.session_id == session_id))
            }
        })
    }

    /// Returns the highest accepted `beat_seq` recorded for `(sensor_id, session_id, memory_epoch)`.
    #[must_use]
    pub fn last_accepted_beat_seq(
        &self,
        sensor_id: &SensorId,
        session_id: &str,
        memory_epoch: u64,
    ) -> Option<u64> {
        self.records
            .iter()
            .filter(|rec| {
                rec.kind == ObserverOutcomeKind::BeatDerived
                    && rec.sensor_id == *sensor_id
                    && rec.session_id == session_id
                    && rec.memory_epoch == memory_epoch
            })
            .map(|rec| rec.beat_seq)
            .max()
    }

    /// Appends a validated record assigning the next monotonic sequence number and enforcing
    /// [`MAX_OBSERVER_OUTCOME_RECORDS`].
    pub fn append_record(
        &mut self,
        mut record: ObserverOutcomeRecord,
    ) -> Result<u64, ObserverOutcomeDecodeError> {
        let seq = self.next_seq.max(1);
        record.record_seq = seq;
        record.validate()?;
        if self.records.len() >= MAX_OBSERVER_OUTCOME_RECORDS {
            let overflow = self.records.len() + 1 - MAX_OBSERVER_OUTCOME_RECORDS;
            self.records.drain(..overflow);
        }
        self.records.push(record);
        self.next_seq = seq.saturating_add(1);
        Ok(seq)
    }

    /// Returns all records anchored at or before `commit_sequence`.
    #[must_use]
    pub fn records_up_to_commit(&self, commit_sequence: u64) -> Vec<ObserverOutcomeRecord> {
        self.records
            .iter()
            .filter(|rec| rec.anchor_commit_sequence <= commit_sequence)
            .cloned()
            .collect()
    }

    /// Encodes the ledger in current v2 framed binary format (`FSOR` v2 + trailing SHA-256 checksum).
    pub fn encode_v2_framed(&self) -> Result<Vec<u8>, ObserverOutcomeDecodeError> {
        self.validate_ledger()?;
        let mut enc = CanonicalEncoder::new();
        enc.u64(self.next_seq);
        enc.u32(
            u32::try_from(self.authorized_principals.len())
                .map_err(|_| ObserverOutcomeDecodeError::BoundExceeded("authorized_principals"))?,
        );
        for principal in &self.authorized_principals {
            enc.text(principal);
        }
        enc.u32(
            u32::try_from(self.records.len())
                .map_err(|_| ObserverOutcomeDecodeError::BoundExceeded("records"))?,
        );
        for record in &self.records {
            record.encode_v2(&mut enc);
        }
        frame_outcome_bytes(
            &OBSERVER_OUTCOMES_MAGIC,
            OBSERVER_OUTCOMES_FORMAT_V2,
            OUTCOMES_CHECKSUM_TAG_V2,
            &enc.finish(),
            MAX_OBSERVER_OUTCOMES_FILE_BYTES,
        )
    }

    /// Performs a **strict lossless rollback** to v1 framed binary format (`FSOR` v1), failing closed
    /// with [`ObserverOutcomeDecodeError::LossyRollbackRefused`] if any record carries v2-only
    /// witnessed-case, custom shared-domain, or advisory-action metadata.
    pub fn rollback_to_v1_checked(&self) -> Result<Vec<u8>, ObserverOutcomeDecodeError> {
        self.validate_ledger()?;
        for record in &self.records {
            if record.kind == ObserverOutcomeKind::AdjudicationDerived
                || record.has_v2_only_fields()
            {
                return Err(ObserverOutcomeDecodeError::LossyRollbackRefused(format!(
                    "record_seq={} carries v2-only witnessed-case or advisory metadata",
                    record.record_seq
                )));
            }
        }
        self.encode_v1_unchecked_records()
    }

    /// Performs an explicit bounded rollback to v1 framed binary format, omitting v2-only
    /// adjudication/advisory records and returning `(v1_bytes, omitted_record_count)` so the caller
    /// can retain an explicit rollback accounting receipt.
    pub fn rollback_to_v1_with_omission_report(
        &self,
    ) -> Result<(Vec<u8>, usize), ObserverOutcomeDecodeError> {
        self.validate_ledger()?;
        let mut v1_ledger = Self {
            authorized_principals: self.authorized_principals.clone(),
            next_seq: self.next_seq,
            records: Vec::with_capacity(self.records.len()),
        };
        let mut omitted = 0_usize;
        for record in &self.records {
            if record.kind == ObserverOutcomeKind::AdjudicationDerived {
                omitted = omitted.saturating_add(1);
                continue;
            }
            let mut downgraded = record.clone();
            if downgraded.has_v2_only_fields() {
                omitted = omitted.saturating_add(1);
                downgraded.case_id = None;
                downgraded.case_witness_digest = None;
                downgraded.observer_recommended_action = None;
                downgraded.shared_provenance_domain = default_shared_domain(&downgraded.sensor_id);
            }
            v1_ledger.records.push(downgraded);
        }
        let bytes = v1_ledger.encode_v1_unchecked_records()?;
        Ok((bytes, omitted))
    }

    fn encode_v1_unchecked_records(&self) -> Result<Vec<u8>, ObserverOutcomeDecodeError> {
        let mut enc = CanonicalEncoder::new();
        enc.u64(self.next_seq);
        enc.u32(
            u32::try_from(self.authorized_principals.len())
                .map_err(|_| ObserverOutcomeDecodeError::BoundExceeded("authorized_principals"))?,
        );
        for principal in &self.authorized_principals {
            enc.text(principal);
        }
        enc.u32(
            u32::try_from(self.records.len())
                .map_err(|_| ObserverOutcomeDecodeError::BoundExceeded("records"))?,
        );
        for record in &self.records {
            record.encode_v1(&mut enc);
        }
        frame_outcome_bytes(
            &OBSERVER_OUTCOMES_MAGIC,
            OBSERVER_OUTCOMES_FORMAT_V1,
            OUTCOMES_CHECKSUM_TAG_V1,
            &enc.finish(),
            MAX_OBSERVER_OUTCOMES_FILE_BYTES,
        )
    }

    fn validate_ledger(&self) -> Result<(), ObserverOutcomeDecodeError> {
        if self.authorized_principals.len() > MAX_OBSERVER_AUTHORIZED_PRINCIPALS {
            return Err(ObserverOutcomeDecodeError::BoundExceeded(
                "authorized_principals",
            ));
        }
        for principal in &self.authorized_principals {
            validate_bounded_ascii_text(
                principal,
                "authorized_principal",
                MAX_OBSERVER_LINEAGE_FIELD_BYTES,
            )?;
        }
        if self.records.len() > MAX_OBSERVER_OUTCOME_RECORDS {
            return Err(ObserverOutcomeDecodeError::BoundExceeded("records"));
        }
        let mut prev_seq = 0_u64;
        for record in &self.records {
            record.validate()?;
            if record.record_seq <= prev_seq {
                return Err(ObserverOutcomeDecodeError::InvalidRecord(
                    "record_seq must be strictly increasing".to_owned(),
                ));
            }
            prev_seq = record.record_seq;
        }
        if self.next_seq <= prev_seq {
            return Err(ObserverOutcomeDecodeError::InvalidRecord(
                "next_seq must exceed highest record_seq".to_owned(),
            ));
        }
        Ok(())
    }

    /// Versioned framed decoder supporting both v1 (transparently migrated to v2 without fabricating
    /// authority) and v2, failing closed on unknown versions, corruption, truncation, or trailing bytes.
    pub fn decode_framed(bytes: &[u8]) -> Result<(u16, Self), ObserverOutcomeDecodeError> {
        let (version, payload) = unframe_outcome_bytes(
            bytes,
            &OBSERVER_OUTCOMES_MAGIC,
            &[
                (OBSERVER_OUTCOMES_FORMAT_V1, OUTCOMES_CHECKSUM_TAG_V1),
                (OBSERVER_OUTCOMES_FORMAT_V2, OUTCOMES_CHECKSUM_TAG_V2),
            ],
            MAX_OBSERVER_OUTCOMES_FILE_BYTES,
        )?;
        let map_ce =
            |err: ContractError| ObserverOutcomeDecodeError::InvalidRecord(err.to_string());
        let mut dec = CanonicalDecoder::new(payload);
        let next_seq = dec.u64().map_err(map_ce)?;
        let principal_count = usize::try_from(dec.u32().map_err(map_ce)?)
            .map_err(|_| ObserverOutcomeDecodeError::BoundExceeded("authorized_principals"))?;
        if principal_count > MAX_OBSERVER_AUTHORIZED_PRINCIPALS {
            return Err(ObserverOutcomeDecodeError::BoundExceeded(
                "authorized_principals",
            ));
        }
        let mut authorized_principals = Vec::with_capacity(principal_count);
        for _ in 0..principal_count {
            let p = dec.text().map_err(map_ce)?.to_owned();
            validate_bounded_ascii_text(
                &p,
                "authorized_principal",
                MAX_OBSERVER_LINEAGE_FIELD_BYTES,
            )?;
            authorized_principals.push(p);
        }
        let record_count = usize::try_from(dec.u32().map_err(map_ce)?)
            .map_err(|_| ObserverOutcomeDecodeError::BoundExceeded("records"))?;
        if record_count > MAX_OBSERVER_OUTCOME_RECORDS {
            return Err(ObserverOutcomeDecodeError::BoundExceeded("records"));
        }
        let mut records = Vec::with_capacity(record_count);
        for _ in 0..record_count {
            records.push(ObserverOutcomeRecord::decode_versioned(&mut dec, version)?);
        }
        if dec.remaining() > 0 {
            return Err(ObserverOutcomeDecodeError::TrailingBytes(dec.remaining()));
        }
        let ledger = Self {
            authorized_principals,
            next_seq,
            records,
        };
        ledger.validate_ledger()?;
        Ok((version, ledger))
    }
}

/// Durable pre-publication staging record written BEFORE canonical event/ledger publication so a
/// crash between receipt and publication is always observable and recoverable (`RC-26`, `RC-T19`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverOutcomeStageRecord {
    /// Deterministic timestamp when the supervisor received the observer event.
    pub staged_at_ns: i128,
    /// Kind of outcome staged prior to canonical publication.
    pub kind: ObserverOutcomeKind,
    /// Canonical idempotency key of the staged outcome.
    pub idempotency_key: String,
    /// Scoped camera sensor identity.
    pub sensor_id: SensorId,
    /// Scoped source frame digest, if applicable.
    pub source_frame_digest: Option<ContentDigest>,
    /// Scoped observer session identifier.
    pub session_id: String,
    /// Authoritative observer memory epoch.
    pub memory_epoch: u64,
    /// Authoritative spatial privacy mask epoch.
    pub mask_epoch: u64,
    /// Beat sequence number (`0` for non-beat outcomes).
    pub beat_seq: u64,
    /// Ordered evidence anchor commit sequence immediately preceding publication.
    pub pre_commit_sequence: u64,
    /// Canonical receipt digest of the staged outcome, if available.
    pub receipt_digest: Option<ContentDigest>,
}

impl ObserverOutcomeStageRecord {
    /// Validates bounded ASCII fields before persistence or after decode.
    pub fn validate(&self) -> Result<(), ObserverOutcomeDecodeError> {
        validate_bounded_ascii_text(
            &self.idempotency_key,
            "stage.idempotency_key",
            MAX_OUTCOME_IDEMPOTENCY_KEY_BYTES,
        )?;
        if !self.session_id.is_empty() {
            validate_bounded_ascii_text(
                &self.session_id,
                "stage.session_id",
                MAX_OBSERVER_LINEAGE_FIELD_BYTES,
            )?;
        }
        Ok(())
    }

    /// Encodes the staging record in framed v1 format (`FSOS` v1 + trailing SHA-256 checksum).
    pub fn encode_framed(&self) -> Result<Vec<u8>, ObserverOutcomeDecodeError> {
        self.validate()?;
        let mut enc = CanonicalEncoder::new();
        enc.i128(self.staged_at_ns);
        enc.u8(self.kind.tag());
        enc.text(&self.idempotency_key);
        self.sensor_id.encode_canonical(&mut enc);
        encode_opt_digest(&mut enc, self.source_frame_digest);
        enc.text(&self.session_id);
        enc.u64(self.memory_epoch);
        enc.u64(self.mask_epoch);
        enc.u64(self.beat_seq);
        enc.u64(self.pre_commit_sequence);
        encode_opt_digest(&mut enc, self.receipt_digest);
        frame_outcome_bytes(
            &OBSERVER_OUTCOMES_STAGING_MAGIC,
            OBSERVER_OUTCOMES_STAGING_FORMAT_V1,
            OUTCOMES_STAGING_CHECKSUM_TAG_V1,
            &enc.finish(),
            MAX_OBSERVER_OUTCOMES_STAGING_BYTES,
        )
    }

    /// Decodes and verifies a framed v1 staging record fail-closed.
    pub fn decode_framed(bytes: &[u8]) -> Result<Self, ObserverOutcomeDecodeError> {
        let (_version, payload) = unframe_outcome_bytes(
            bytes,
            &OBSERVER_OUTCOMES_STAGING_MAGIC,
            &[(
                OBSERVER_OUTCOMES_STAGING_FORMAT_V1,
                OUTCOMES_STAGING_CHECKSUM_TAG_V1,
            )],
            MAX_OBSERVER_OUTCOMES_STAGING_BYTES,
        )?;
        let map_ce =
            |err: ContractError| ObserverOutcomeDecodeError::InvalidRecord(err.to_string());
        let mut dec = CanonicalDecoder::new(payload);
        let staged_at_ns = dec.i128().map_err(map_ce)?;
        let kind = ObserverOutcomeKind::from_tag(dec.u8().map_err(map_ce)?).map_err(map_ce)?;
        let idempotency_key = dec.text().map_err(map_ce)?.to_owned();
        let sensor_id = SensorId::decode_canonical(&mut dec).map_err(map_ce)?;
        let source_frame_digest = decode_opt_digest(&mut dec).map_err(map_ce)?;
        let session_id = dec.text().map_err(map_ce)?.to_owned();
        let memory_epoch = dec.u64().map_err(map_ce)?;
        let mask_epoch = dec.u64().map_err(map_ce)?;
        let beat_seq = dec.u64().map_err(map_ce)?;
        let pre_commit_sequence = dec.u64().map_err(map_ce)?;
        let receipt_digest = decode_opt_digest(&mut dec).map_err(map_ce)?;
        if dec.remaining() > 0 {
            return Err(ObserverOutcomeDecodeError::TrailingBytes(dec.remaining()));
        }
        let stage = Self {
            staged_at_ns,
            kind,
            idempotency_key,
            sensor_id,
            source_frame_digest,
            session_id,
            memory_epoch,
            mask_epoch,
            beat_seq,
            pre_commit_sequence,
            receipt_digest,
        };
        stage.validate()?;
        Ok(stage)
    }
}

fn default_shared_domain(sensor_id: &SensorId) -> String {
    format!("observer:shared:{}", sensor_id.as_str())
}

fn validate_bounded_ascii_text(
    value: &str,
    field: &'static str,
    max_bytes: usize,
) -> Result<(), ObserverOutcomeDecodeError> {
    if value.is_empty() || value.len() > max_bytes {
        return Err(ObserverOutcomeDecodeError::InvalidRecord(format!(
            "{field} length {} outside 1..={max_bytes}",
            value.len()
        )));
    }
    if value
        .chars()
        .any(|ch| is_forbidden_control_or_format(ch) || !ch.is_ascii())
    {
        return Err(ObserverOutcomeDecodeError::InvalidRecord(format!(
            "{field} contains forbidden control or non-ASCII characters"
        )));
    }
    Ok(())
}

fn frame_outcome_bytes(
    magic: &[u8; 4],
    version: u16,
    checksum_tag: &[u8],
    payload: &[u8],
    max_file_bytes: usize,
) -> Result<Vec<u8>, ObserverOutcomeDecodeError> {
    let total_len = OUTCOME_HEADER_LEN
        .checked_add(payload.len())
        .and_then(|n| n.checked_add(OUTCOME_CHECKSUM_LEN))
        .ok_or(ObserverOutcomeDecodeError::BoundExceeded(
            "framed_file_bytes",
        ))?;
    if total_len > max_file_bytes {
        return Err(ObserverOutcomeDecodeError::BoundExceeded(
            "framed_file_bytes",
        ));
    }
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| ObserverOutcomeDecodeError::BoundExceeded("framed_payload_len"))?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(magic);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(payload);
    let mut hash_input = Vec::with_capacity(checksum_tag.len().saturating_add(out.len()));
    hash_input.extend_from_slice(checksum_tag);
    hash_input.extend_from_slice(&out);
    let checksum = ContentDigest::sha256(&hash_input);
    out.extend_from_slice(&checksum.bytes());
    Ok(out)
}

fn unframe_outcome_bytes<'a>(
    bytes: &'a [u8],
    expected_magic: &[u8; 4],
    supported_versions: &[(u16, &[u8])],
    max_file_bytes: usize,
) -> Result<(u16, &'a [u8]), ObserverOutcomeDecodeError> {
    if bytes.len() > max_file_bytes {
        return Err(ObserverOutcomeDecodeError::BoundExceeded(
            "framed_file_bytes",
        ));
    }
    if bytes.len() < OUTCOME_HEADER_LEN + OUTCOME_CHECKSUM_LEN {
        return Err(ObserverOutcomeDecodeError::Truncated);
    }
    if &bytes[0..4] != expected_magic {
        return Err(ObserverOutcomeDecodeError::BadMagic);
    }
    let version = u16::from_be_bytes([bytes[4], bytes[5]]);
    let Some((_, checksum_tag)) = supported_versions.iter().find(|(v, _)| *v == version) else {
        return Err(ObserverOutcomeDecodeError::UnknownVersion(version));
    };
    let payload_len = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let expected_total = OUTCOME_HEADER_LEN
        .checked_add(payload_len)
        .and_then(|n| n.checked_add(OUTCOME_CHECKSUM_LEN))
        .ok_or(ObserverOutcomeDecodeError::BoundExceeded(
            "framed_file_bytes",
        ))?;
    if bytes.len() < expected_total {
        return Err(ObserverOutcomeDecodeError::Truncated);
    }
    if bytes.len() > expected_total {
        return Err(ObserverOutcomeDecodeError::TrailingBytes(
            bytes.len() - expected_total,
        ));
    }
    let body = &bytes[..OUTCOME_HEADER_LEN + payload_len];
    let stored_checksum = &bytes[OUTCOME_HEADER_LEN + payload_len..expected_total];
    let mut hash_input = Vec::with_capacity(checksum_tag.len().saturating_add(body.len()));
    hash_input.extend_from_slice(checksum_tag);
    hash_input.extend_from_slice(body);
    let expected_checksum = ContentDigest::sha256(&hash_input);
    if stored_checksum != expected_checksum.bytes() {
        return Err(ObserverOutcomeDecodeError::ChecksumMismatch);
    }
    Ok((
        version,
        &bytes[OUTCOME_HEADER_LEN..OUTCOME_HEADER_LEN + payload_len],
    ))
}
