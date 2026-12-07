#![forbid(unsafe_code)]
//! Privacy-safe tracing, append-only hash-chained audit, multidimensional health
//! telemetry, bounded-cardinality metrics, incident reconstruction, and sanitized
//! support bundles (`DOC-044`, bead `fss-x4a.5.44`, plan §26.1–§26.5).
//!
//! ## Semantic separation
//! Evidence, operational telemetry, and append-only audit records have distinct
//! semantics and never silently collapse into one another:
//!
//! * **Telemetry cannot upgrade evidence claims:** every [`SpanRecord`],
//!   [`HealthTelemetrySnapshot`], [`OverallHealthProjection`], and
//!   [`MetricSeriesSample`] carries `is_evidence_claim == false`. Reconstructing
//!   an operational episode without an explicit verified evidence proof handle
//!   cannot certify semantic success or evidence of absence.
//! * **Tracing carries correlation identity, never ambient authority:** every
//!   [`TracePropagationToken`] carries `grants_authority == false`, and canonical
//!   decoding fails closed if any tampered stream attempts to assert authority.
//! * **Fail-closed audit for consequential operations:** consequential mutations,
//!   secret accesses, generation activations, deletions, exports, effects,
//!   repairs, and release actions bind explicit [`AuthorityCx`] + [`RegionTree`]
//!   authority and fail closed if the append-only audit sink cannot commit.
//! * **Pre-emission privacy & redaction gate:** raw frames, raw audio, secrets,
//!   credentials, bearer/API tokens, PEM keys, and raw natural-language prompts
//!   are blocked or replaced with content-addressed [`ProtectedHandle`] values
//!   before emission into spans, audit entries, health details, metrics, or
//!   support bundles.
//! * **Zero global locks, zero ambient clocks, zero Tokio, zero Serde:** every
//!   registry, recorder, audit log, metrics registry, and health snapshot is
//!   explicitly caller-owned, deterministic, bounded, and uses caller-supplied
//!   [`TimestampNs`] with explicit clock uncertainty.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use fss_core::{
    BudgetError, CanonicalDecoder, CanonicalEncoder, ClockBasis, ContentDigest, ContractError,
    ErrorId, KnowledgeState, MissionId, ObligationId, OperationId, PlanId, ProvenanceClass,
    RecoveryClass, RegionError, RegionId, RegionTree, ResourcePressure, RuntimeGrant, SessionId,
    StreamId, TimestampNs, WorkspaceId, validate_error_id, validate_id,
};

use crate::authority::{AuthorityCx, AuthorityError};
use crate::grant::GrantError;
use crate::semantic_subject::SubjectName;

// Internal computation hash-domain tags (non-`fss.*.v1` internal tags).
const HANDLE_DIGEST_TAG: &str = "fss-internal-observability-handle-v1";
const AUDIT_GENESIS_TAG: &str = "fss-internal-observability-audit-genesis-v1";
const AUDIT_ENTRY_TAG: &str = "fss-internal-observability-audit-entry-v1";
const AUDIT_EPOCH_SEAL_TAG: &str = "fss-internal-observability-audit-epoch-seal-v1";
const AUDIT_CHAIN_RECEIPT_TAG: &str = "fss-internal-observability-audit-chain-receipt-v1";
const HEALTH_SNAPSHOT_TAG: &str = "fss-internal-observability-health-snapshot-v1";
const SUPPORT_BUNDLE_TAG: &str = "fss-internal-observability-support-bundle-v1";
const TRACE_SPAN_TAG: &str = "fss-internal-observability-trace-span-v1";
const TRACE_SAMPLE_TAG: &str = "fss-internal-observability-trace-sample-v1";
const AUDIT_BINARY_MAGIC: [u8; 4] = *b"FSAL";
const AUDIT_BINARY_VERSION: u16 = 1;

/// Hard ceiling on retained spans in one [`TraceRecorder`].
pub const MAX_RETAINED_SPANS: usize = 4096;
/// Hard ceiling on hot retained audit entries before epoch rotation is required.
pub const MAX_RETAINED_AUDIT_ENTRIES: usize = 8192;
/// Hard ceiling on retained sealed audit epoch summaries.
pub const MAX_SEALED_AUDIT_EPOCHS: usize = 1024;
/// Hard ceiling on distinct label-value series per registered metric.
pub const MAX_METRIC_SERIES_PER_METRIC: usize = 256;
/// Hard ceiling on labels attached to a single metric observation.
pub const MAX_METRIC_LABELS: usize = 6;
/// Hard ceiling on byte length of one metric label value.
pub const MAX_METRIC_LABEL_VALUE_BYTES: usize = 48;
/// Hard ceiling on fixed histogram bucket boundaries.
pub const MAX_HISTOGRAM_BUCKETS: usize = 16;
/// Hard ceiling on sanitized attributes attached to one span.
pub const MAX_SPAN_ATTRIBUTES: usize = 16;
/// Hard ceiling on text byte length for sanitized diagnostic notes/attributes.
pub const MAX_OBSERVABILITY_TEXT_BYTES: usize = 256;
/// Hard ceiling on dimensions in one [`HealthTelemetrySnapshot`].
pub const MAX_HEALTH_DIMENSIONS: usize = 32;
/// Hard ceiling on protected handles attached to a single record or reconstruction.
pub const MAX_PROTECTED_HANDLES: usize = 64;
/// Hard ceiling on items in one [`SupportBundleManifest`].
pub const MAX_SUPPORT_BUNDLE_ITEMS: usize = 256;
/// Minimum length in bytes for a registered secret canary needle.
pub const MIN_CANARY_LEN: usize = 4;

/// Stable error IDs for observability, audit, redaction, and cardinality contracts.
pub const ERR_OBS_PROHIBITED_CONTENT_001: &str = "ERR-OBS-PROHIBITED-CONTENT-001";
/// Audit sink failed closed on a consequential operation.
pub const ERR_OBS_AUDIT_FAIL_CLOSED_001: &str = "ERR-OBS-AUDIT-FAIL-CLOSED-001";
/// Audit hash chain verification detected tampering, truncation, or ordering drift.
pub const ERR_OBS_AUDIT_TAMPER_001: &str = "ERR-OBS-AUDIT-TAMPER-001";
/// Unregistered or tombstoned span/metric/event identity was referenced.
pub const ERR_OBS_IDENTITY_INVALID_001: &str = "ERR-OBS-IDENTITY-INVALID-001";
/// Unregistered or high-cardinality metric label/series exceeded bounds.
pub const ERR_OBS_CARDINALITY_BOUND_001: &str = "ERR-OBS-CARDINALITY-BOUND-001";
/// Trace propagation or telemetry attempted to assert effect or ambient authority.
pub const ERR_OBS_AUTHORITY_ESCALATION_001: &str = "ERR-OBS-AUTHORITY-ESCALATION-001";
/// Audit or telemetry timestamp moved backwards relative to monotonic history.
pub const ERR_OBS_CLOCK_REGRESSION_001: &str = "ERR-OBS-CLOCK-REGRESSION-001";
/// Support bundle or audit export failed capability, privacy, or redaction checks.
pub const ERR_OBS_BUNDLE_DENIED_001: &str = "ERR-OBS-BUNDLE-DENIED-001";
/// Canonical wire encoding/decoding of an audit or propagation object failed.
pub const ERR_OBS_CODEC_INVALID_001: &str = "ERR-OBS-CODEC-INVALID-001";

/// Registered canonical span identifiers.
pub const SPAN_SOURCE_CAPSULE_001: &str = "SPAN-SOURCE-CAPSULE-001";
/// Model plan / inference execution span.
pub const SPAN_MODEL_PLAN_001: &str = "SPAN-MODEL-PLAN-001";
/// Event hypothesis / corroboration span.
pub const SPAN_EVENT_EVAL_001: &str = "SPAN-EVENT-EVAL-001";
/// Policy / privacy / capability decision span.
pub const SPAN_POLICY_DECIDE_001: &str = "SPAN-POLICY-DECIDE-001";
/// Consequential effect prepare/commit/reconcile span.
pub const SPAN_EFFECT_LIFECYCLE_001: &str = "SPAN-EFFECT-LIFECYCLE-001";
/// Semantic subject fabric dispatch span (`DOC-050` integration).
pub const SPAN_SUBJECT_DISPATCH_001: &str = "SPAN-SUBJECT-DISPATCH-001";
/// Root-last archive publication/replication span.
pub const SPAN_ARCHIVE_PUBLISH_001: &str = "SPAN-ARCHIVE-PUBLISH-001";
/// Region cancellation `request -> drain -> finalize` span.
pub const SPAN_CANCEL_DRAIN_001: &str = "SPAN-CANCEL-DRAIN-001";
/// Coverage transition / blind-interval witness / recovery span.
pub const SPAN_COVERAGE_TRANSITION_001: &str = "SPAN-COVERAGE-TRANSITION-001";
/// Two-phase repair plan/apply span.
pub const SPAN_REPAIR_OPERATION_001: &str = "SPAN-REPAIR-OPERATION-001";

/// Registered canonical metric identifiers.
pub const METRIC_QUEUE_DEPTH_001: &str = "METRIC-QUEUE-DEPTH-001";
/// Packet/continuity gap counter.
pub const METRIC_PACKET_GAPS_001: &str = "METRIC-PACKET-GAPS-001";
/// Clock skew / uncertainty histogram in nanoseconds.
pub const METRIC_CLOCK_SKEW_NS_001: &str = "METRIC-CLOCK-SKEW-NS-001";
/// Local storage utilization gauge in bytes.
pub const METRIC_STORAGE_USED_BYTES_001: &str = "METRIC-STORAGE-USED-BYTES-001";
/// Pending remote archive obligations gauge.
pub const METRIC_ARCHIVE_PENDING_001: &str = "METRIC-ARCHIVE-PENDING-001";
/// Effect lifecycle outcome counter.
pub const METRIC_EFFECT_OUTCOME_001: &str = "METRIC-EFFECT-OUTCOME-001";
/// Audit append counter.
pub const METRIC_AUDIT_APPEND_001: &str = "METRIC-AUDIT-APPEND-001";
/// Model execution latency histogram in microseconds.
pub const METRIC_MODEL_LATENCY_US_001: &str = "METRIC-MODEL-LATENCY-US-001";
/// Pre-emission redaction enforcement counter.
pub const METRIC_REDACTION_ENFORCED_001: &str = "METRIC-REDACTION-ENFORCED-001";
/// Pressure shedding / backpressure counter.
pub const METRIC_PRESSURE_SHED_001: &str = "METRIC-PRESSURE-SHED-001";

/// Registered low-cardinality metric label keys (raw sensor/event/session/secret IDs are prohibited).
pub const ALLOWED_METRIC_LABEL_KEYS: &[&str] = &[
    "plane",
    "service_class",
    "pressure",
    "outcome",
    "family",
    "dimension",
    "severity",
    "retention",
    "transform",
    "fault_class",
];

// ---------------------------------------------------------------------------
// Typed Errors
// ---------------------------------------------------------------------------

/// Typed observability, audit, redaction, and telemetry failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObservabilityError {
    /// Prohibited content (raw media, secret, credential, token, PEM, or raw prompt) blocked.
    ProhibitedContentBlocked {
        /// Machine-readable reason describing the blocked content class.
        reason: &'static str,
        /// Non-secret SHA-256 handle for the blocked content.
        blocked_handle: String,
    },
    /// Consequential operation refused fail-closed because audit commit failed.
    AuditFailClosed {
        /// Underlying audit sink failure mode.
        fault: AuditSinkFault,
        /// Explicit remediation guidance.
        guidance: &'static str,
    },
    /// Cryptographic hash-chain or tamper check failed on the audit log.
    AuditTamperDetected {
        /// Sequence number where tampering or discontinuity was detected.
        at_sequence: u64,
        /// Machine-readable explanation.
        detail: String,
    },
    /// An unknown, malformed, or tombstoned observability identity was used.
    IdentityInvalid {
        /// Offending identifier.
        id: String,
        /// Human/machine diagnostic detail (including migration target if tombstoned).
        detail: String,
    },
    /// Metric label key, value, or series count violated bounded-cardinality rules.
    UnboundedLabelCardinality {
        /// Registered metric ID.
        metric_id: String,
        /// Offending label key or series limit marker.
        label_key: String,
        /// Guidance directing callers to protected handles in ledger/traces.
        guidance: &'static str,
    },
    /// Attempted authority escalation via tracing propagation or telemetry.
    AuthorityEscalationAttempt {
        /// Detail of the rejected attempt.
        detail: &'static str,
    },
    /// Authority context or capability grant refused the operation.
    AuthorityDenied {
        /// Non-secret refusal description.
        detail: String,
    },
    /// Audit or trace timestamp moved backwards relative to monotonic history.
    ClockRegression {
        /// Previously recorded timestamp.
        previous: TimestampNs,
        /// Rejected earlier timestamp.
        observed: TimestampNs,
    },
    /// Hard structural bound exceeded.
    BoundExceeded {
        /// Bounded resource name.
        bound: &'static str,
        /// Declared maximum.
        max: usize,
        /// Observed count/length.
        observed: usize,
    },
    /// Legal-hold or retention policy prevented rotation or eviction.
    RetentionLocked {
        /// Detail of the retention lock.
        detail: &'static str,
    },
    /// Support bundle failed sanitization, canary, or export-capability checks.
    SupportBundleDenied {
        /// Non-secret reason.
        detail: String,
    },
    /// Canonical encoding/decoding error.
    CodecError {
        /// Non-secret decode detail.
        detail: String,
    },
}

impl ObservabilityError {
    /// Returns the stable machine-readable `ERR-*` identity for this error.
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::ProhibitedContentBlocked { .. } => ERR_OBS_PROHIBITED_CONTENT_001,
            Self::AuditFailClosed { .. } => ERR_OBS_AUDIT_FAIL_CLOSED_001,
            Self::AuditTamperDetected { .. } => ERR_OBS_AUDIT_TAMPER_001,
            Self::IdentityInvalid { .. } => ERR_OBS_IDENTITY_INVALID_001,
            Self::UnboundedLabelCardinality { .. } => ERR_OBS_CARDINALITY_BOUND_001,
            Self::AuthorityEscalationAttempt { .. } => ERR_OBS_AUTHORITY_ESCALATION_001,
            Self::AuthorityDenied { .. } => fss_core::ERR_AUTH_DENIED_001,
            Self::ClockRegression { .. } => ERR_OBS_CLOCK_REGRESSION_001,
            Self::BoundExceeded { .. } => ERR_OBS_CARDINALITY_BOUND_001,
            Self::RetentionLocked { .. } => ERR_OBS_AUDIT_FAIL_CLOSED_001,
            Self::SupportBundleDenied { .. } => ERR_OBS_BUNDLE_DENIED_001,
            Self::CodecError { .. } => ERR_OBS_CODEC_INVALID_001,
        }
    }

    /// Returns the recovery class guiding safe retry, repair, or operator action.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::ProhibitedContentBlocked { .. }
            | Self::IdentityInvalid { .. }
            | Self::UnboundedLabelCardinality { .. }
            | Self::AuthorityEscalationAttempt { .. }
            | Self::AuthorityDenied { .. }
            | Self::BoundExceeded { .. }
            | Self::SupportBundleDenied { .. } => RecoveryClass::NeverUnchanged,
            Self::AuditFailClosed { .. }
            | Self::AuditTamperDetected { .. }
            | Self::ClockRegression { .. }
            | Self::RetentionLocked { .. }
            | Self::CodecError { .. } => RecoveryClass::OperatorActionRequired,
        }
    }
}

impl fmt::Display for ObservabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProhibitedContentBlocked {
                reason,
                blocked_handle,
            } => write!(
                f,
                "{}: blocked prohibited content ({reason}) -> {blocked_handle}",
                self.error_id()
            ),
            Self::AuditFailClosed { fault, guidance } => write!(
                f,
                "{}: consequential operation refused fail-closed on audit fault ({fault}): {guidance}",
                self.error_id()
            ),
            Self::AuditTamperDetected {
                at_sequence,
                detail,
            } => write!(
                f,
                "{}: audit tamper/integrity failure at seq {at_sequence}: {detail}",
                self.error_id()
            ),
            Self::IdentityInvalid { id, detail } => {
                write!(
                    f,
                    "{}: invalid observability id '{id}': {detail}",
                    self.error_id()
                )
            }
            Self::UnboundedLabelCardinality {
                metric_id,
                label_key,
                guidance,
            } => write!(
                f,
                "{}: metric '{metric_id}' rejected label '{label_key}': {guidance}",
                self.error_id()
            ),
            Self::AuthorityEscalationAttempt { detail } => {
                write!(
                    f,
                    "{}: authority escalation refused: {detail}",
                    self.error_id()
                )
            }
            Self::AuthorityDenied { detail } => {
                write!(f, "{}: authority denied: {detail}", self.error_id())
            }
            Self::ClockRegression { previous, observed } => write!(
                f,
                "{}: clock regression (prev={}ns > observed={}ns)",
                self.error_id(),
                previous.0,
                observed.0
            ),
            Self::BoundExceeded {
                bound,
                max,
                observed,
            } => write!(
                f,
                "{}: bound '{bound}' exceeded ({observed} > max {max})",
                self.error_id()
            ),
            Self::RetentionLocked { detail } => {
                write!(
                    f,
                    "{}: retention lock refused action: {detail}",
                    self.error_id()
                )
            }
            Self::SupportBundleDenied { detail } => {
                write!(f, "{}: support bundle denied: {detail}", self.error_id())
            }
            Self::CodecError { detail } => {
                write!(f, "{}: canonical codec error: {detail}", self.error_id())
            }
        }
    }
}

impl std::error::Error for ObservabilityError {}

impl From<AuthorityError> for ObservabilityError {
    fn from(value: AuthorityError) -> Self {
        Self::AuthorityDenied {
            detail: value.to_string(),
        }
    }
}

impl From<GrantError> for ObservabilityError {
    fn from(value: GrantError) -> Self {
        Self::AuthorityDenied {
            detail: value.to_string(),
        }
    }
}

impl From<ContractError> for ObservabilityError {
    fn from(value: ContractError) -> Self {
        Self::CodecError {
            detail: value.to_string(),
        }
    }
}

impl From<RegionError> for ObservabilityError {
    fn from(value: RegionError) -> Self {
        Self::CodecError {
            detail: value.to_string(),
        }
    }
}

impl From<BudgetError> for ObservabilityError {
    fn from(value: BudgetError) -> Self {
        Self::CodecError {
            detail: value.to_string(),
        }
    }
}

/// Validates an immutable subsystem generation identifier (`^[a-z0-9][a-z0-9:+._-]{7,255}$`)
/// and strictly refuses any mutable `"latest"` alias token (ADR-0004 / NEG-003).
pub(crate) fn validate_subsystem_generation(value: &str) -> Result<(), ContractError> {
    if value.len() < 8 || value.len() > 256 {
        return Err(ContractError::InvalidIdentifier);
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(ContractError::InvalidIdentifier);
    }
    for &byte in &bytes[1..] {
        let valid = byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b':' | b'+' | b'.' | b'_' | b'-');
        if !valid {
            return Err(ContractError::InvalidIdentifier);
        }
    }
    let lower = value.to_ascii_lowercase();
    if lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|tok| tok == "latest")
    {
        return Err(ContractError::LatestNotResolvable);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Privacy Classification, Retention, Access Transform & Pre-Emission Gate
// ---------------------------------------------------------------------------

/// Privacy sensitivity class applied before emitting any observability artifact.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PrivacyClassification {
    /// Non-sensitive operational metadata safe after standard validation.
    PublicMetadata,
    /// Interior operational detail requiring scope projection and sanitization.
    OperationalInterior,
    /// Protected visual/audio media; raw bytes are strictly prohibited in telemetry/audit.
    ProtectedMedia,
    /// Secret credentials, tokens, keys, or passphrases; raw bytes are strictly prohibited.
    SecretMaterial,
    /// Raw operator/user natural-language prompts; verbatim storage is prohibited in telemetry/audit.
    RawPromptInput,
}

impl PrivacyClassification {
    /// Returns the stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PublicMetadata => "public_metadata",
            Self::OperationalInterior => "operational_interior",
            Self::ProtectedMedia => "protected_media",
            Self::SecretMaterial => "secret_material",
            Self::RawPromptInput => "raw_prompt_input",
        }
    }

    /// Parses from canonical spelling.
    pub fn parse(s: &str) -> Result<Self, ObservabilityError> {
        match s {
            "public_metadata" => Ok(Self::PublicMetadata),
            "operational_interior" => Ok(Self::OperationalInterior),
            "protected_media" => Ok(Self::ProtectedMedia),
            "secret_material" => Ok(Self::SecretMaterial),
            "raw_prompt_input" => Ok(Self::RawPromptInput),
            _ => Err(ObservabilityError::CodecError {
                detail: "unknown privacy classification".to_string(),
            }),
        }
    }

    /// Whether raw bytes/text of this class are strictly prohibited from logs/traces/audit/metrics.
    #[must_use]
    pub const fn raw_emission_prohibited(self) -> bool {
        matches!(
            self,
            Self::ProtectedMedia | Self::SecretMaterial | Self::RawPromptInput
        )
    }
}

/// Orthogonal access transform applied to an emitted field or handle.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AccessTransform {
    /// Value emitted directly (only valid for non-prohibited metadata).
    Clear,
    /// Value replaced with a content-addressed SHA-256 protected handle.
    HashedHandle,
    /// Sensitive portion masked before emission.
    Masked,
    /// Value replaced with an explicit redaction marker and handle.
    Redacted,
    /// Access refused under the caller's privacy/capability projection.
    Denied,
}

impl AccessTransform {
    /// Returns the stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::HashedHandle => "hashed_handle",
            Self::Masked => "masked",
            Self::Redacted => "redacted",
            Self::Denied => "denied",
        }
    }

    /// Parses from canonical spelling.
    pub fn parse(s: &str) -> Result<Self, ObservabilityError> {
        match s {
            "clear" => Ok(Self::Clear),
            "hashed_handle" => Ok(Self::HashedHandle),
            "masked" => Ok(Self::Masked),
            "redacted" => Ok(Self::Redacted),
            "denied" => Ok(Self::Denied),
            _ => Err(ObservabilityError::CodecError {
                detail: "unknown access transform".to_string(),
            }),
        }
    }
}

/// Retention class governing ring eviction, epoch rotation, and legal-hold preservation.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RetentionClass {
    /// Short-lived diagnostic ring entry; eligible for bounded ring eviction.
    EphemeralDiagnostic,
    /// Operational ring entry retained within configured window.
    OperationalRing,
    /// Append-only audit record; retained across rotation via sealed epoch commitments.
    AuditImmutable,
    /// Pinned under active legal hold; cannot be rotated out or deleted until hold releases.
    LegalHoldPinned,
    /// Dropped immediately without retention (e.g., blocked prohibited payloads).
    ZeroRetainDrop,
}

impl RetentionClass {
    /// Returns the stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EphemeralDiagnostic => "ephemeral_diagnostic",
            Self::OperationalRing => "operational_ring",
            Self::AuditImmutable => "audit_immutable",
            Self::LegalHoldPinned => "legal_hold_pinned",
            Self::ZeroRetainDrop => "zero_retain_drop",
        }
    }

    /// Parses from canonical spelling.
    pub fn parse(s: &str) -> Result<Self, ObservabilityError> {
        match s {
            "ephemeral_diagnostic" => Ok(Self::EphemeralDiagnostic),
            "operational_ring" => Ok(Self::OperationalRing),
            "audit_immutable" => Ok(Self::AuditImmutable),
            "legal_hold_pinned" => Ok(Self::LegalHoldPinned),
            "zero_retain_drop" => Ok(Self::ZeroRetainDrop),
            _ => Err(ObservabilityError::CodecError {
                detail: "unknown retention class".to_string(),
            }),
        }
    }
}

/// Content-addressed non-secret handle pointing to high-cardinality or protected material
/// without embedding any raw bytes, credentials, media, or prompts.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ProtectedHandle {
    /// Stable non-secret handle identifier (`handle:sha256:<hex16>`).
    pub handle_id: String,
    /// Full SHA-256 digest of the domain-separated material.
    pub content_digest: ContentDigest,
    /// Privacy classification of the referenced object.
    pub classification: PrivacyClassification,
    /// Byte length of the underlying material.
    pub byte_len: u64,
    /// Transform applied at the observability boundary.
    pub access_transform: AccessTransform,
    /// Retention class governing the referenced artifact.
    pub retention: RetentionClass,
}

impl ProtectedHandle {
    /// Constructs a deterministic non-secret protected handle from raw bytes without retaining them.
    #[must_use]
    pub fn from_raw_bytes(
        classification: PrivacyClassification,
        retention: RetentionClass,
        raw: &[u8],
    ) -> Self {
        let mut enc = CanonicalEncoder::new();
        enc.text(HANDLE_DIGEST_TAG);
        enc.text(classification.as_str());
        enc.u64(raw.len() as u64);
        enc.bytes(raw);
        let content_digest = ContentDigest::sha256(&enc.finish());
        let short_hex = hex_prefix(&content_digest.bytes(), 8);
        Self {
            handle_id: format!("handle:sha256:{short_hex}"),
            content_digest,
            classification,
            byte_len: raw.len() as u64,
            access_transform: AccessTransform::HashedHandle,
            retention,
        }
    }

    /// Constructs a deterministic non-secret protected handle from an already-computed digest.
    #[must_use]
    pub fn from_digest(
        content_digest: ContentDigest,
        classification: PrivacyClassification,
        byte_len: u64,
        access_transform: AccessTransform,
        retention: RetentionClass,
    ) -> Self {
        let short_hex = hex_prefix(&content_digest.bytes(), 8);
        Self {
            handle_id: format!("handle:sha256:{short_hex}"),
            content_digest,
            classification,
            byte_len,
            access_transform,
            retention,
        }
    }

    /// Validates that `handle_id` matches `handle:sha256:<prefix(content_digest)>` so callers
    /// cannot smuggle arbitrary secret text inside a crafted `ProtectedHandle`.
    pub fn validate(&self) -> Result<(), ObservabilityError> {
        let expected_id = format!(
            "handle:sha256:{}",
            hex_prefix(&self.content_digest.bytes(), 8)
        );
        if self.handle_id != expected_id {
            return Err(ObservabilityError::ProhibitedContentBlocked {
                reason: "forged_protected_handle_id",
                blocked_handle: expected_id,
            });
        }
        Ok(())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.handle_id);
        enc.digest(self.content_digest);
        enc.text(self.classification.as_str());
        enc.u64(self.byte_len);
        enc.text(self.access_transform.as_str());
        enc.text(self.retention.as_str());
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ObservabilityError> {
        let handle_id = dec.text()?.to_string();
        if !handle_id.starts_with("handle:sha256:") || handle_id.len() > 80 {
            return Err(ObservabilityError::CodecError {
                detail: "invalid protected handle id prefix".to_string(),
            });
        }
        let content_digest = dec.digest()?;
        let classification = PrivacyClassification::parse(dec.text()?)?;
        let byte_len = dec.u64()?;
        let access_transform = AccessTransform::parse(dec.text()?)?;
        let retention = RetentionClass::parse(dec.text()?)?;
        let expected_id = format!("handle:sha256:{}", hex_prefix(&content_digest.bytes(), 8));
        if handle_id != expected_id {
            return Err(ObservabilityError::CodecError {
                detail: "protected handle id does not match digest".to_string(),
            });
        }
        Ok(Self {
            handle_id,
            content_digest,
            classification,
            byte_len,
            access_transform,
            retention,
        })
    }
}

/// Receipt proving a sanitization or redaction decision occurred prior to emission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SanitizedText {
    /// Safe sanitized text (guaranteed free of detected secrets, raw media, and registered canaries).
    pub text: String,
    /// Access transform that was applied.
    pub transform: AccessTransform,
    /// Whether sensitive content was detected and redacted.
    pub was_redacted: bool,
    /// Non-secret handle of the original payload when redaction occurred.
    pub redacted_handle: Option<ProtectedHandle>,
    /// Machine-readable reason code if redaction occurred.
    pub redaction_reason: Option<&'static str>,
}

/// Registered secret/protected canary pattern (raw, hex, base64 encodings) for leak containment checks.
#[derive(Clone)]
struct RegisteredCanary {
    label: String,
    needles: Vec<(&'static str, Vec<u8>)>,
}

/// Pre-emission privacy, media, prompt, and secret redaction gate.
///
/// Enforces fail-closed blocking of prohibited classifications and redacts free-form
/// diagnostic text (vendor errors, malformed payloads, exception strings) before it can
/// enter spans, audit records, health reports, metrics, or support bundles.
#[derive(Clone, Default)]
pub struct PrivacyRedactionGate {
    canaries: Vec<RegisteredCanary>,
    redactions_enforced: u64,
    prohibited_blocks: u64,
}

impl fmt::Debug for PrivacyRedactionGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately never prints canary needles.
        f.debug_struct("PrivacyRedactionGate")
            .field("registered_canaries", &self.canaries.len())
            .field("redactions_enforced", &self.redactions_enforced)
            .field("prohibited_blocks", &self.prohibited_blocks)
            .finish()
    }
}

impl PrivacyRedactionGate {
    /// Creates a new pre-emission privacy/redaction gate with built-in secret, media, and prompt detectors.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            canaries: Vec::new(),
            redactions_enforced: 0,
            prohibited_blocks: 0,
        }
    }

    /// Registers a secret or protected-content canary for zero-leak verification across
    /// raw, lowercase hex, uppercase hex, and unpadded standard/URL-safe base64 encodings.
    pub fn register_canary(
        &mut self,
        label: impl Into<String>,
        secret_bytes: &[u8],
    ) -> Result<(), ObservabilityError> {
        let label = label.into();
        validate_id(&label)?;
        if secret_bytes.len() < MIN_CANARY_LEN {
            return Err(ObservabilityError::IdentityInvalid {
                id: label,
                detail: format!("canary must be at least {MIN_CANARY_LEN} bytes"),
            });
        }
        let mut needles = Vec::with_capacity(5);
        needles.push(("raw", secret_bytes.to_vec()));
        needles.push(("hex_lower", encode_hex(secret_bytes, false)));
        needles.push(("hex_upper", encode_hex(secret_bytes, true)));
        let b64_std = encode_base64_unpadded(secret_bytes, false);
        let b64_url = encode_base64_unpadded(secret_bytes, true);
        let distinct = b64_url != b64_std;
        needles.push(("base64_std", b64_std));
        if distinct {
            needles.push(("base64_url", b64_url));
        }
        self.canaries.push(RegisteredCanary { label, needles });
        Ok(())
    }

    /// Total number of redactions enforced by this gate.
    #[must_use]
    pub const fn redactions_enforced(&self) -> u64 {
        self.redactions_enforced
    }

    /// Total number of prohibited payloads blocked outright by this gate.
    #[must_use]
    pub const fn prohibited_blocks(&self) -> u64 {
        self.prohibited_blocks
    }

    /// Strictly rejects raw emission of prohibited classifications or raw media/secret byte payloads,
    /// returning a safe [`ProtectedHandle`] only when the caller explicitly requests handle conversion.
    pub fn check_raw_payload_prohibited(
        &mut self,
        classification: PrivacyClassification,
        raw: &[u8],
    ) -> Result<(), ObservabilityError> {
        if classification.raw_emission_prohibited() {
            self.prohibited_blocks = self.prohibited_blocks.saturating_add(1);
            let handle = ProtectedHandle::from_raw_bytes(
                classification,
                RetentionClass::ZeroRetainDrop,
                raw,
            );
            return Err(ObservabilityError::ProhibitedContentBlocked {
                reason: classification.as_str(),
                blocked_handle: handle.handle_id,
            });
        }
        if let Some(reason) = self.detect_sensitive_bytes(raw) {
            self.prohibited_blocks = self.prohibited_blocks.saturating_add(1);
            let handle = ProtectedHandle::from_raw_bytes(
                PrivacyClassification::SecretMaterial,
                RetentionClass::ZeroRetainDrop,
                raw,
            );
            return Err(ObservabilityError::ProhibitedContentBlocked {
                reason,
                blocked_handle: handle.handle_id,
            });
        }
        Ok(())
    }

    /// Sanitizes free-form text (vendor error strings, malformed payloads, diagnostic messages)
    /// prior to emission. Any prohibited classification, secret pattern, raw media signature,
    /// credential URI, prompt payload, control-byte/binary blob, or registered canary is replaced
    /// completely with a non-secret `[REDACTED:<reason> <handle>]` token.
    pub fn sanitize_text(
        &mut self,
        classification: PrivacyClassification,
        retention: RetentionClass,
        input: &str,
    ) -> SanitizedText {
        if classification.raw_emission_prohibited() {
            self.redactions_enforced = self.redactions_enforced.saturating_add(1);
            let handle =
                ProtectedHandle::from_raw_bytes(classification, retention, input.as_bytes());
            let reason = classification.as_str();
            return SanitizedText {
                text: format!("[REDACTED:{reason} {}]", handle.handle_id),
                transform: AccessTransform::Redacted,
                was_redacted: true,
                redacted_handle: Some(handle),
                redaction_reason: Some(reason),
            };
        }

        if let Some(reason) = self.detect_sensitive_bytes(input.as_bytes()) {
            self.redactions_enforced = self.redactions_enforced.saturating_add(1);
            let detected_class = if reason.starts_with("raw_media") {
                PrivacyClassification::ProtectedMedia
            } else if reason == "raw_prompt_marker" {
                PrivacyClassification::RawPromptInput
            } else {
                PrivacyClassification::SecretMaterial
            };
            let handle =
                ProtectedHandle::from_raw_bytes(detected_class, retention, input.as_bytes());
            return SanitizedText {
                text: format!("[REDACTED:{reason} {}]", handle.handle_id),
                transform: AccessTransform::Redacted,
                was_redacted: true,
                redacted_handle: Some(handle),
                redaction_reason: Some(reason),
            };
        }

        // Collapse control characters and bound length to MAX_OBSERVABILITY_TEXT_BYTES.
        let cleaned: String = input
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        if cleaned.len() > MAX_OBSERVABILITY_TEXT_BYTES {
            self.redactions_enforced = self.redactions_enforced.saturating_add(1);
            let handle =
                ProtectedHandle::from_raw_bytes(classification, retention, input.as_bytes());
            return SanitizedText {
                text: format!("[BOUNDED_HANDLE {} len={}]", handle.handle_id, input.len()),
                transform: AccessTransform::HashedHandle,
                was_redacted: true,
                redacted_handle: Some(handle),
                redaction_reason: Some("oversize_text_to_handle"),
            };
        }

        SanitizedText {
            text: cleaned,
            transform: AccessTransform::Clear,
            was_redacted: false,
            redacted_handle: None,
            redaction_reason: None,
        }
    }

    /// Scans any serialized byte surface (logs, traces, audit bytes, support bundles) and returns
    /// non-secret leak findings if ANY registered canary or prohibited secret/media signature appears.
    #[must_use]
    pub fn scan_surface(&self, surface_name: &str, bytes: &[u8]) -> Vec<String> {
        let mut findings = Vec::new();
        for canary in &self.canaries {
            for (encoding, needle) in &canary.needles {
                if let Some(offset) = find_subslice(bytes, needle) {
                    findings.push(format!(
                        "canary '{}' leaked in '{}' as {} at offset {}",
                        canary.label, surface_name, encoding, offset
                    ));
                }
            }
        }
        if let Some(reason) = detect_built_in_sensitive_bytes(bytes) {
            findings.push(format!(
                "prohibited pattern '{reason}' detected in '{surface_name}'"
            ));
        }
        findings
    }

    /// Scans a canonical binary wire surface (such as serialized audit bytes or support bundle
    /// manifest bytes) for ALL registered canaries (raw/hex/base64), embedded raw media magic
    /// signatures, and any UTF-8 secret/token/PEM/URI/prompt pattern without falsely flagging
    /// binary `CanonicalEncoder` length prefixes or SHA-256 digest bytes.
    #[must_use]
    pub fn scan_binary_surface(&self, surface_name: &str, bytes: &[u8]) -> Vec<String> {
        let mut findings = Vec::new();
        for canary in &self.canaries {
            for (encoding, needle) in &canary.needles {
                if let Some(offset) = find_subslice(bytes, needle) {
                    findings.push(format!(
                        "canary '{}' leaked in '{}' as {} at offset {}",
                        canary.label, surface_name, encoding, offset
                    ));
                }
            }
        }
        // Check embedded raw media signatures anywhere in the binary stream.
        for (reason, magic) in [
            ("raw_media_png", b"\x89PNG\r\n\x1a\n".as_slice()),
            ("raw_media_jpeg_jfif", b"\xFF\xD8\xFF\xE0".as_slice()),
            ("raw_media_jpeg_exif", b"\xFF\xD8\xFF\xE1".as_slice()),
            ("raw_media_matroska", b"\x1A\x45\xDF\xA3".as_slice()),
        ] {
            if find_subslice(bytes, magic).is_some() {
                findings.push(format!(
                    "prohibited media signature '{reason}' detected in '{surface_name}'"
                ));
            }
        }
        // Scan ASCII/UTF-8 text segments inside the binary stream for secrets/tokens/PEM/prompts.
        let lossy = String::from_utf8_lossy(bytes);
        if let Some(reason) = detect_built_in_sensitive_text(&lossy) {
            findings.push(format!(
                "prohibited pattern '{reason}' detected in '{surface_name}'"
            ));
        }
        findings
    }

    /// Verifies that a canonical binary surface is completely free of registered canaries and secrets.
    pub fn assert_binary_surface_clean(
        &self,
        surface_name: &str,
        bytes: &[u8],
    ) -> Result<(), ObservabilityError> {
        let findings = self.scan_binary_surface(surface_name, bytes);
        if findings.is_empty() {
            Ok(())
        } else {
            Err(ObservabilityError::SupportBundleDenied {
                detail: findings.join("; "),
            })
        }
    }

    /// Verifies that a UTF-8 text surface is completely free of registered canaries and prohibited patterns.
    pub fn assert_surface_clean(
        &self,
        surface_name: &str,
        bytes: &[u8],
    ) -> Result<(), ObservabilityError> {
        let findings = self.scan_surface(surface_name, bytes);
        if findings.is_empty() {
            Ok(())
        } else {
            Err(ObservabilityError::SupportBundleDenied {
                detail: findings.join("; "),
            })
        }
    }

    fn detect_sensitive_bytes(&self, bytes: &[u8]) -> Option<&'static str> {
        for canary in &self.canaries {
            for (_enc, needle) in &canary.needles {
                if find_subslice(bytes, needle).is_some() {
                    return Some("registered_canary");
                }
            }
        }
        detect_built_in_sensitive_bytes(bytes)
    }
}

fn detect_built_in_sensitive_bytes(bytes: &[u8]) -> Option<&'static str> {
    // 1. Raw binary media headers (JPEG, PNG, H.264/HEVC Annex-B, MP4 ftyp, WAV/RIFF, Matroska/WebM).
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some("raw_media_jpeg");
    }
    if bytes.len() >= 8 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n" {
        return Some("raw_media_png");
    }
    if bytes.len() >= 4 && (&bytes[0..4] == b"\x00\x00\x00\x01" || &bytes[0..3] == b"\x00\x00\x01")
    {
        return Some("raw_media_annexb");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return Some("raw_media_wav");
    }
    if bytes.len() >= 4 && &bytes[0..4] == b"\x1A\x45\xDF\xA3" {
        return Some("raw_media_matroska");
    }
    if bytes.len() >= 8 && &bytes[4..8] == b"ftyp" {
        return Some("raw_media_mp4");
    }

    // Non-UTF-8 binary blobs are treated as raw media/malformed binary payloads.
    let Ok(text) = core::str::from_utf8(bytes) else {
        return Some("raw_media_non_utf8_binary");
    };

    // High density of NUL or non-printable control bytes indicates binary frame/audio data.
    if bytes.contains(&0x00) {
        return Some("raw_media_nul_bytes");
    }

    detect_built_in_sensitive_text(text)
}

fn detect_built_in_sensitive_text(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();

    // 2. Data URIs carrying embedded media.
    if lower.contains("data:image/")
        || lower.contains("data:video/")
        || lower.contains("data:audio/")
    {
        return Some("raw_media_data_uri");
    }

    // 3. PEM private keys or certificate blocks.
    if text.contains("-----BEGIN ") && text.contains("-----") {
        return Some("pem_key_material");
    }

    // 4. Embedded URL credentials (scheme://user:pass@host).
    for scheme in [
        "rtsp://",
        "rtsps://",
        "http://",
        "https://",
        "amqp://",
        "amqps://",
        "postgres://",
        "s3://",
        "ftp://",
    ] {
        let mut search_from = 0usize;
        while let Some(pos) = lower[search_from..].find(scheme) {
            let after = &lower[search_from + pos + scheme.len()..];
            let authority_end = after
                .find(['/', '?', '#', ' ', '\t', '\r', '\n', '"', '\''])
                .unwrap_or(after.len());
            let authority = &after[..authority_end];
            if let Some(at_pos) = authority.find('@')
                && authority[..at_pos].contains(':')
            {
                return Some("credential_in_uri");
            }
            search_from += pos + scheme.len();
        }
    }

    // 5. Authorization headers and well-known token prefixes.
    for header in [
        "authorization:",
        "bearer ",
        "basic ",
        "digest username=",
        "digest realm=",
        "x-api-key:",
        "x-auth-token:",
        "set-cookie:",
        "cookie:",
    ] {
        if lower.contains(header) {
            return Some("auth_header_or_token");
        }
    }
    for prefix in [
        "sk-",
        "sk_live_",
        "pk_live_",
        "ghp_",
        "gho_",
        "github_pat_",
        "akia",
        "asia",
        "xoxb-",
        "xoxp-",
        "aiza",
    ] {
        if has_token_prefix(&lower, prefix) {
            return Some("api_key_prefix");
        }
    }
    // JWT shape: eyJ<b64>.eyJ<b64>.<sig>
    if text.contains("eyJ") && text.matches('.').count() >= 2 && has_jwt_shape(text) {
        return Some("jwt_token");
    }

    // 6. Key-value secret assignments (JSON, query string, env, header, vendor field).
    for key in [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_key",
        "aws_secret_access_key",
        "private_key",
        "client_secret",
        "passphrase",
        "auth_token",
        "bearer_token",
        "session_token",
        "refresh_token",
        "credential",
    ] {
        if has_secret_assignment(&lower, key) {
            return Some("secret_field_assignment");
        }
    }

    // 7. Raw prompt envelope markers.
    if lower.contains("raw_prompt:")
        || lower.contains("raw_prompt=")
        || lower.contains("\"raw_prompt\"")
        || lower.contains("user_prompt:")
        || lower.contains("user_prompt=")
        || lower.contains("\"user_prompt\"")
        || lower.contains("system_prompt:")
        || lower.contains("system_prompt=")
    {
        return Some("raw_prompt_marker");
    }

    None
}

fn has_token_prefix(lower: &str, prefix: &str) -> bool {
    let bytes = lower.as_bytes();
    let pbytes = prefix.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(prefix) {
        let idx = start + rel;
        let boundary_ok =
            idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric() && bytes[idx - 1] != b'_';
        let after = idx + pbytes.len();
        let tail_len = bytes[after..]
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            .count();
        if boundary_ok && tail_len >= 8 {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn has_jwt_shape(text: &str) -> bool {
    for token in text.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.')) {
        let mut parts = token.split('.');
        if let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && h.starts_with("eyJ")
            && h.len() >= 8
            && p.len() >= 8
            && s.len() >= 8
        {
            return true;
        }
    }
    false
}

fn has_secret_assignment(lower: &str, key: &str) -> bool {
    let mut search = 0usize;
    while let Some(rel) = lower[search..].find(key) {
        let idx = search + rel;
        let before_ok = idx == 0
            || !lower.as_bytes()[idx - 1].is_ascii_alphanumeric()
                && lower.as_bytes()[idx - 1] != b'_';
        let after = &lower[idx + key.len()..];
        let trimmed = after.trim_start_matches(['"', '\'', ' ', '\t']);
        if before_ok
            && (trimmed.starts_with('=') || trimmed.starts_with(':'))
            && !trimmed.starts_with(":\"[redacted")
            && !trimmed.starts_with("=[redacted")
            && !trimmed.starts_with(": [redacted")
        {
            let rhs = trimmed[1..].trim_start_matches([' ', '\t', '"', '\'']);
            if !rhs.is_empty()
                && !rhs.starts_with("handle:sha256:")
                && !rhs.starts_with("[redacted")
                && !rhs.starts_with("null")
                && !rhs.starts_with("false")
                && !rhs.starts_with("true")
            {
                return true;
            }
        }
        search = idx + key.len();
    }
    false
}

// ---------------------------------------------------------------------------
// Stable Registered Observability Identities (with Tombstones)
// ---------------------------------------------------------------------------

/// Lifecycle state of a registered span, metric, or event identifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegisteredIdentityState {
    /// Active registered identity.
    Active,
    /// Retired identity; preserved permanently without renumbering and refused fail-closed.
    Tombstoned {
        /// Optional replacement identity for migration guidance.
        replaced_by: Option<String>,
        /// Reason for retirement.
        reason: String,
    },
}

/// Kind of registered bounded-cardinality metric.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum MetricKind {
    /// Monotonically increasing counter.
    Counter,
    /// Point-in-time signed or unsigned gauge.
    Gauge,
    /// Fixed-bucket histogram with explicit sorted upper bounds.
    Histogram,
}

impl MetricKind {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
            Self::Histogram => "histogram",
        }
    }
}

/// Registered span definition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpanDefinition {
    /// Stable span ID (`SPAN-*-NNN`).
    pub span_id: String,
    /// Default criticality class.
    pub default_criticality: SpanCriticality,
    /// Lifecycle state (active or tombstoned).
    pub state: RegisteredIdentityState,
}

/// Registered metric definition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetricDefinition {
    /// Stable metric ID (`METRIC-*-NNN`).
    pub metric_id: String,
    /// Counter, gauge, or fixed-bucket histogram.
    pub kind: MetricKind,
    /// Permitted subset of [`ALLOWED_METRIC_LABEL_KEYS`].
    pub allowed_labels: BTreeSet<String>,
    /// Maximum distinct label-value series retained for this metric (`<= MAX_METRIC_SERIES_PER_METRIC`).
    pub max_series: usize,
    /// Fixed sorted upper bounds for histograms (empty for counters/gauges).
    pub histogram_bounds: Vec<u64>,
    /// Lifecycle state (active or tombstoned).
    pub state: RegisteredIdentityState,
}

/// Caller-owned registry of stable span and metric identities with tombstone governance.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObservabilityIdRegistry {
    spans: BTreeMap<String, SpanDefinition>,
    metrics: BTreeMap<String, MetricDefinition>,
}

impl ObservabilityIdRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates the canonical FSS observability registry populated with all registered
    /// span and metric definitions for `DOC-044` and `DOC-050`.
    pub fn canonical() -> Result<Self, ObservabilityError> {
        let mut reg = Self::new();
        for (id, crit) in [
            (SPAN_SOURCE_CAPSULE_001, SpanCriticality::Routine),
            (SPAN_MODEL_PLAN_001, SpanCriticality::Routine),
            (SPAN_EVENT_EVAL_001, SpanCriticality::Routine),
            (SPAN_POLICY_DECIDE_001, SpanCriticality::SecurityDecision),
            (
                SPAN_EFFECT_LIFECYCLE_001,
                SpanCriticality::TerminalTransition,
            ),
            (SPAN_SUBJECT_DISPATCH_001, SpanCriticality::Routine),
            (
                SPAN_ARCHIVE_PUBLISH_001,
                SpanCriticality::TerminalTransition,
            ),
            (SPAN_CANCEL_DRAIN_001, SpanCriticality::TerminalTransition),
            (
                SPAN_COVERAGE_TRANSITION_001,
                SpanCriticality::CoverageTransition,
            ),
            (
                SPAN_REPAIR_OPERATION_001,
                SpanCriticality::TerminalTransition,
            ),
        ] {
            reg.register_span(SpanDefinition {
                span_id: id.to_string(),
                default_criticality: crit,
                state: RegisteredIdentityState::Active,
            })?;
        }

        let metric_specs: &[(&str, MetricKind, &[&str], &[u64])] = &[
            (
                METRIC_QUEUE_DEPTH_001,
                MetricKind::Gauge,
                &["plane", "service_class", "pressure"],
                &[],
            ),
            (
                METRIC_PACKET_GAPS_001,
                MetricKind::Counter,
                &["family", "fault_class"],
                &[],
            ),
            (
                METRIC_CLOCK_SKEW_NS_001,
                MetricKind::Histogram,
                &["dimension", "severity"],
                &[1_000_000, 10_000_000, 100_000_000, 1_000_000_000],
            ),
            (
                METRIC_STORAGE_USED_BYTES_001,
                MetricKind::Gauge,
                &["retention", "pressure"],
                &[],
            ),
            (
                METRIC_ARCHIVE_PENDING_001,
                MetricKind::Gauge,
                &["outcome", "pressure"],
                &[],
            ),
            (
                METRIC_EFFECT_OUTCOME_001,
                MetricKind::Counter,
                &["family", "outcome"],
                &[],
            ),
            (
                METRIC_AUDIT_APPEND_001,
                MetricKind::Counter,
                &["family", "outcome"],
                &[],
            ),
            (
                METRIC_MODEL_LATENCY_US_001,
                MetricKind::Histogram,
                &["family", "pressure"],
                &[1_000, 5_000, 20_000, 100_000, 500_000],
            ),
            (
                METRIC_REDACTION_ENFORCED_001,
                MetricKind::Counter,
                &["transform", "fault_class"],
                &[],
            ),
            (
                METRIC_PRESSURE_SHED_001,
                MetricKind::Counter,
                &["plane", "service_class", "pressure"],
                &[],
            ),
        ];

        for &(id, kind, labels, bounds) in metric_specs {
            reg.register_metric(MetricDefinition {
                metric_id: id.to_string(),
                kind,
                allowed_labels: labels.iter().map(|s| (*s).to_string()).collect(),
                max_series: 64,
                histogram_bounds: bounds.to_vec(),
                state: RegisteredIdentityState::Active,
            })?;
        }

        Ok(reg)
    }

    /// Registers a span identity. Duplicate IDs are refused without renumbering.
    pub fn register_span(&mut self, def: SpanDefinition) -> Result<(), ObservabilityError> {
        validate_registered_prefix(&def.span_id, "SPAN-")?;
        if self.spans.contains_key(&def.span_id) {
            return Err(ObservabilityError::IdentityInvalid {
                id: def.span_id,
                detail: "duplicate span identity; stable IDs are never overwritten".to_string(),
            });
        }
        self.spans.insert(def.span_id.clone(), def);
        Ok(())
    }

    /// Tombstones an existing span identity, retaining it permanently with migration guidance.
    pub fn tombstone_span(
        &mut self,
        span_id: &str,
        replaced_by: Option<String>,
        reason: impl Into<String>,
    ) -> Result<(), ObservabilityError> {
        let reason = reason.into();
        if reason.is_empty()
            || reason.len() > MAX_OBSERVABILITY_TEXT_BYTES
            || reason.chars().any(char::is_control)
        {
            return Err(ObservabilityError::IdentityInvalid {
                id: span_id.to_string(),
                detail: "tombstone reason must be 1..=256 control-free bytes".to_string(),
            });
        }
        if let Some(ref next) = replaced_by {
            if next == span_id {
                return Err(ObservabilityError::IdentityInvalid {
                    id: span_id.to_string(),
                    detail: "tombstone replaced_by cannot point to itself".to_string(),
                });
            }
            validate_registered_prefix(next, "SPAN-")?;
        }
        let entry =
            self.spans
                .get_mut(span_id)
                .ok_or_else(|| ObservabilityError::IdentityInvalid {
                    id: span_id.to_string(),
                    detail: "span identity not registered".to_string(),
                })?;
        entry.state = RegisteredIdentityState::Tombstoned {
            replaced_by,
            reason,
        };
        Ok(())
    }

    /// Resolves an active span definition, failing closed on unknown or tombstoned IDs.
    pub fn resolve_active_span(
        &self,
        span_id: &str,
    ) -> Result<&SpanDefinition, ObservabilityError> {
        let def = self
            .spans
            .get(span_id)
            .ok_or_else(|| ObservabilityError::IdentityInvalid {
                id: span_id.to_string(),
                detail: "unregistered span identity".to_string(),
            })?;
        match &def.state {
            RegisteredIdentityState::Active => Ok(def),
            RegisteredIdentityState::Tombstoned {
                replaced_by,
                reason,
            } => Err(ObservabilityError::IdentityInvalid {
                id: span_id.to_string(),
                detail: match replaced_by {
                    Some(next) => format!("span identity tombstoned ({reason}); migrate to {next}"),
                    None => format!("span identity tombstoned ({reason})"),
                },
            }),
        }
    }

    /// Registers a metric definition after verifying low-cardinality label allowlist and bounds.
    pub fn register_metric(&mut self, def: MetricDefinition) -> Result<(), ObservabilityError> {
        validate_registered_prefix(&def.metric_id, "METRIC-")?;
        if self.metrics.contains_key(&def.metric_id) {
            return Err(ObservabilityError::IdentityInvalid {
                id: def.metric_id,
                detail: "duplicate metric identity; stable IDs are never overwritten".to_string(),
            });
        }
        if def.max_series == 0 || def.max_series > MAX_METRIC_SERIES_PER_METRIC {
            return Err(ObservabilityError::BoundExceeded {
                bound: "max_series",
                max: MAX_METRIC_SERIES_PER_METRIC,
                observed: def.max_series,
            });
        }
        if def.allowed_labels.len() > MAX_METRIC_LABELS {
            return Err(ObservabilityError::BoundExceeded {
                bound: "allowed_labels",
                max: MAX_METRIC_LABELS,
                observed: def.allowed_labels.len(),
            });
        }
        for label in &def.allowed_labels {
            if !ALLOWED_METRIC_LABEL_KEYS.contains(&label.as_str()) {
                return Err(ObservabilityError::UnboundedLabelCardinality {
                    metric_id: def.metric_id,
                    label_key: label.clone(),
                    guidance: "only registered low-cardinality label keys are permitted; attach high-cardinality IDs via ProtectedHandle in ledger/traces",
                });
            }
        }
        if def.kind == MetricKind::Histogram {
            if def.histogram_bounds.is_empty() || def.histogram_bounds.len() > MAX_HISTOGRAM_BUCKETS
            {
                return Err(ObservabilityError::BoundExceeded {
                    bound: "histogram_bounds",
                    max: MAX_HISTOGRAM_BUCKETS,
                    observed: def.histogram_bounds.len(),
                });
            }
            for pair in def.histogram_bounds.windows(2) {
                if pair[0] >= pair[1] {
                    return Err(ObservabilityError::IdentityInvalid {
                        id: def.metric_id,
                        detail: "histogram bounds must be strictly ascending".to_string(),
                    });
                }
            }
        } else if !def.histogram_bounds.is_empty() {
            return Err(ObservabilityError::IdentityInvalid {
                id: def.metric_id,
                detail: "only Histogram metrics may declare histogram_bounds".to_string(),
            });
        }

        self.metrics.insert(def.metric_id.clone(), def);
        Ok(())
    }

    /// Tombstones an existing metric identity without renumbering.
    pub fn tombstone_metric(
        &mut self,
        metric_id: &str,
        replaced_by: Option<String>,
        reason: impl Into<String>,
    ) -> Result<(), ObservabilityError> {
        let reason = reason.into();
        if reason.is_empty()
            || reason.len() > MAX_OBSERVABILITY_TEXT_BYTES
            || reason.chars().any(char::is_control)
        {
            return Err(ObservabilityError::IdentityInvalid {
                id: metric_id.to_string(),
                detail: "tombstone reason must be 1..=256 control-free bytes".to_string(),
            });
        }
        if let Some(ref next) = replaced_by {
            if next == metric_id {
                return Err(ObservabilityError::IdentityInvalid {
                    id: metric_id.to_string(),
                    detail: "tombstone replaced_by cannot point to itself".to_string(),
                });
            }
            validate_registered_prefix(next, "METRIC-")?;
        }
        let entry =
            self.metrics
                .get_mut(metric_id)
                .ok_or_else(|| ObservabilityError::IdentityInvalid {
                    id: metric_id.to_string(),
                    detail: "metric identity not registered".to_string(),
                })?;
        entry.state = RegisteredIdentityState::Tombstoned {
            replaced_by,
            reason,
        };
        Ok(())
    }

    /// Resolves an active metric definition, failing closed on unknown or tombstoned IDs.
    pub fn resolve_active_metric(
        &self,
        metric_id: &str,
    ) -> Result<&MetricDefinition, ObservabilityError> {
        let def =
            self.metrics
                .get(metric_id)
                .ok_or_else(|| ObservabilityError::IdentityInvalid {
                    id: metric_id.to_string(),
                    detail: "unregistered metric identity".to_string(),
                })?;
        match &def.state {
            RegisteredIdentityState::Active => Ok(def),
            RegisteredIdentityState::Tombstoned {
                replaced_by,
                reason,
            } => Err(ObservabilityError::IdentityInvalid {
                id: metric_id.to_string(),
                detail: match replaced_by {
                    Some(next) => {
                        format!("metric identity tombstoned ({reason}); migrate to {next}")
                    }
                    None => format!("metric identity tombstoned ({reason})"),
                },
            }),
        }
    }
}

fn validate_registered_prefix(id: &str, prefix: &str) -> Result<(), ObservabilityError> {
    if !id.starts_with(prefix) || id.len() > 96 {
        return Err(ObservabilityError::IdentityInvalid {
            id: id.to_string(),
            detail: format!("identifier must start with '{prefix}' and be <= 96 bytes"),
        });
    }
    let suffix = id.rsplit('-').next().unwrap_or("");
    if suffix.len() != 3 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ObservabilityError::IdentityInvalid {
            id: id.to_string(),
            detail: "registered identifier must end with a 3-digit sequence (-NNN)".to_string(),
        });
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(ObservabilityError::IdentityInvalid {
            id: id.to_string(),
            detail: "registered identifier must use uppercase ASCII, digits, and '-'".to_string(),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Correlation Identity & Non-Authority Propagation
// ---------------------------------------------------------------------------

/// Stable end-to-end correlation coordinates spanning mission, session, workspace,
/// request, `Cx`/region, subject, source session, evidence delta batch, plan/effect/
/// obligation, and proof bundle, with explicit clock basis and uncertainty.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CorrelationContext {
    /// Active mission identity, if scoped to a mission.
    pub mission_id: Option<MissionId>,
    /// Active agent/operator session identity.
    pub session_id: Option<SessionId>,
    /// Active workspace identity.
    pub workspace_id: Option<WorkspaceId>,
    /// Active workspace revision number.
    pub workspace_revision: Option<u64>,
    /// Stable request identifier (validated portable ID).
    pub request_id: String,
    /// Owning `Cx`/region identity.
    pub region_id: RegionId,
    /// Optional semantic subject name (`DOC-050`).
    pub subject_name: Option<SubjectName>,
    /// Optional source acquisition stream/session identity.
    pub source_session_id: Option<StreamId>,
    /// Optional canonical `EvidenceDeltaBatch` root digest.
    pub evidence_delta_batch_root: Option<ContentDigest>,
    /// Optional prepared plan identity.
    pub plan_id: Option<PlanId>,
    /// Optional operation/effect identity.
    pub operation_id: Option<OperationId>,
    /// Optional tracked obligation identity.
    pub obligation_id: Option<ObligationId>,
    /// Optional retained proof bundle digest.
    pub proof_bundle_digest: Option<ContentDigest>,
    /// Clock basis under which timestamps were recorded.
    pub clock_basis: ClockBasis,
    /// Explicit clock uncertainty envelope in nanoseconds.
    pub clock_uncertainty_ns: u64,
}

impl CorrelationContext {
    /// Creates a minimal validated correlation context bound to a request and region.
    pub fn new(
        request_id: impl Into<String>,
        region_id: RegionId,
        clock_basis: ClockBasis,
        clock_uncertainty_ns: u64,
    ) -> Result<Self, ObservabilityError> {
        let request_id = request_id.into();
        validate_id(&request_id)?;
        Ok(Self {
            mission_id: None,
            session_id: None,
            workspace_id: None,
            workspace_revision: None,
            request_id,
            region_id,
            subject_name: None,
            source_session_id: None,
            evidence_delta_batch_root: None,
            plan_id: None,
            operation_id: None,
            obligation_id: None,
            proof_bundle_digest: None,
            clock_basis,
            clock_uncertainty_ns,
        })
    }

    /// Validates all fields in this correlation context.
    pub fn validate(&self) -> Result<(), ObservabilityError> {
        validate_id(&self.request_id)?;
        if self.workspace_revision.is_some() && self.workspace_id.is_none() {
            return Err(ObservabilityError::IdentityInvalid {
                id: self.request_id.clone(),
                detail: "workspace_revision requires workspace_id".to_string(),
            });
        }
        Ok(())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        encode_opt_text(enc, self.mission_id.as_ref().map(MissionId::as_str));
        encode_opt_text(enc, self.session_id.as_ref().map(SessionId::as_str));
        encode_opt_text(enc, self.workspace_id.as_ref().map(WorkspaceId::as_str));
        encode_opt_u64(enc, self.workspace_revision);
        enc.text(&self.request_id);
        enc.text(self.region_id.as_str());
        encode_opt_text(enc, self.subject_name.as_ref().map(SubjectName::as_str));
        encode_opt_text(enc, self.source_session_id.as_ref().map(StreamId::as_str));
        encode_opt_digest(enc, self.evidence_delta_batch_root);
        encode_opt_text(enc, self.plan_id.as_ref().map(PlanId::as_str));
        encode_opt_text(enc, self.operation_id.as_ref().map(OperationId::as_str));
        encode_opt_text(enc, self.obligation_id.as_ref().map(ObligationId::as_str));
        encode_opt_digest(enc, self.proof_bundle_digest);
        enc.text(self.clock_basis.as_str());
        enc.u64(self.clock_uncertainty_ns);
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ObservabilityError> {
        let mission_id = decode_opt_text(dec)?.map(MissionId::parse).transpose()?;
        let session_id = decode_opt_text(dec)?.map(SessionId::parse).transpose()?;
        let workspace_id = decode_opt_text(dec)?.map(WorkspaceId::parse).transpose()?;
        let workspace_revision = decode_opt_u64(dec)?;
        let request_id = dec.text()?.to_string();
        let region_id = RegionId::new(dec.text()?)?;
        let subject_name = decode_opt_text(dec)?
            .map(|s| {
                SubjectName::parse(s).map_err(|e| ObservabilityError::CodecError {
                    detail: e.to_string(),
                })
            })
            .transpose()?;
        let source_session_id = decode_opt_text(dec)?.map(StreamId::parse).transpose()?;
        let evidence_delta_batch_root = decode_opt_digest(dec)?;
        let plan_id = decode_opt_text(dec)?.map(PlanId::parse).transpose()?;
        let operation_id = decode_opt_text(dec)?.map(OperationId::parse).transpose()?;
        let obligation_id = decode_opt_text(dec)?.map(ObligationId::parse).transpose()?;
        let proof_bundle_digest = decode_opt_digest(dec)?;
        let clock_basis = ClockBasis::parse(dec.text()?)?;
        let clock_uncertainty_ns = dec.u64()?;
        let ctx = Self {
            mission_id,
            session_id,
            workspace_id,
            workspace_revision,
            request_id,
            region_id,
            subject_name,
            source_session_id,
            evidence_delta_batch_root,
            plan_id,
            operation_id,
            obligation_id,
            proof_bundle_digest,
            clock_basis,
            clock_uncertainty_ns,
        };
        ctx.validate()?;
        Ok(ctx)
    }
}

/// Cross-boundary tracing propagation token carrying correlation identity ONLY.
///
/// Structurally carries zero capability grants and zero ambient authority
/// (`grants_authority == false` always).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TracePropagationToken {
    /// Deterministic trace digest.
    pub trace_id: ContentDigest,
    /// Parent span digest.
    pub parent_span_id: ContentDigest,
    /// Correlated execution coordinates.
    pub correlation: CorrelationContext,
    /// Structural invariant: tracing propagation NEVER grants authority (`false`).
    pub grants_authority: bool,
}

impl TracePropagationToken {
    /// Constructs a non-authority propagation token.
    pub fn new(
        trace_id: ContentDigest,
        parent_span_id: ContentDigest,
        correlation: CorrelationContext,
    ) -> Result<Self, ObservabilityError> {
        correlation.validate()?;
        Ok(Self {
            trace_id,
            parent_span_id,
            correlation,
            grants_authority: false,
        })
    }

    /// Serializes the propagation token to deterministic canonical bytes.
    #[must_use]
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss-trace-prop-v1");
        enc.digest(self.trace_id);
        enc.digest(self.parent_span_id);
        self.correlation.encode_canonical(&mut enc);
        enc.bool(false); // Never encodes grants_authority = true.
        enc.finish()
    }

    /// Decodes a propagation token, failing closed if any byte attempts to assert authority.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ObservabilityError> {
        let mut dec = CanonicalDecoder::new(bytes);
        let tag = dec.text()?;
        if tag != "fss-trace-prop-v1" {
            return Err(ObservabilityError::CodecError {
                detail: "unexpected trace propagation tag".to_string(),
            });
        }
        let trace_id = dec.digest()?;
        let parent_span_id = dec.digest()?;
        let correlation = CorrelationContext::decode_canonical(&mut dec)?;
        let grants_authority = dec.bool()?;
        dec.ensure_finished()?;
        if grants_authority {
            return Err(ObservabilityError::AuthorityEscalationAttempt {
                detail: "trace propagation token cannot assert grants_authority=true",
            });
        }
        Ok(Self {
            trace_id,
            parent_span_id,
            correlation,
            grants_authority: false,
        })
    }
}

// ---------------------------------------------------------------------------
// Privacy-Safe Distributed Tracing with Protected Critical Sampling
// ---------------------------------------------------------------------------

/// Criticality class governing sampling and ring-eviction priority.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum SpanCriticality {
    /// Routine operational span; eligible for deterministic sampling and routine ring eviction.
    Routine,
    /// Security / capability / privacy / denial decision — NEVER dropped by sampling.
    SecurityDecision,
    /// Terminal obligation, cancellation, or effect transition — NEVER dropped by sampling.
    TerminalTransition,
    /// Coverage loss, blind-interval witness, or recovery transition — NEVER dropped by sampling.
    CoverageTransition,
    /// Audit sink failure or integrity transition — NEVER dropped by sampling.
    AuditFailure,
}

impl SpanCriticality {
    /// Whether sampling is strictly forbidden from dropping this span.
    #[must_use]
    pub const fn mandatory_retain(self) -> bool {
        !matches!(self, Self::Routine)
    }

    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Routine => "routine",
            Self::SecurityDecision => "security_decision",
            Self::TerminalTransition => "terminal_transition",
            Self::CoverageTransition => "coverage_transition",
            Self::AuditFailure => "audit_failure",
        }
    }
}

/// Deterministic sampling configuration for [`TraceRecorder`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SamplingPolicy {
    /// Parts-per-million (`0..=1_000_000`) sampling rate for [`SpanCriticality::Routine`] spans.
    /// Security, terminal, coverage, and audit-failure spans are ALWAYS retained even at `0`.
    pub routine_sample_rate_ppm: u32,
    /// Maximum spans retained in the recorder ring (`1..=MAX_RETAINED_SPANS`).
    pub max_retained_spans: usize,
}

impl SamplingPolicy {
    /// Constructs a validated deterministic sampling policy.
    pub fn new(
        routine_sample_rate_ppm: u32,
        max_retained_spans: usize,
    ) -> Result<Self, ObservabilityError> {
        if routine_sample_rate_ppm > 1_000_000 {
            return Err(ObservabilityError::BoundExceeded {
                bound: "routine_sample_rate_ppm",
                max: 1_000_000,
                observed: routine_sample_rate_ppm as usize,
            });
        }
        if max_retained_spans == 0 || max_retained_spans > MAX_RETAINED_SPANS {
            return Err(ObservabilityError::BoundExceeded {
                bound: "max_retained_spans",
                max: MAX_RETAINED_SPANS,
                observed: max_retained_spans,
            });
        }
        Ok(Self {
            routine_sample_rate_ppm,
            max_retained_spans,
        })
    }
}

/// Outcome classification attached to an emitted span or audited action.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum OperationOutcomeClass {
    /// Operation completed definitively.
    Succeeded,
    /// Operation failed with an expected typed error.
    Failed,
    /// Operation was cancelled cleanly (`request -> drain -> finalize`).
    Cancelled,
    /// Operation was refused due to authority, privacy, or policy.
    Denied,
    /// External outcome is indeterminate and requires explicit reconciliation.
    Indeterminate,
    /// Domain was not observable under current coverage.
    NotObservable,
}

impl OperationOutcomeClass {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Denied => "denied",
            Self::Indeterminate => "indeterminate",
            Self::NotObservable => "not_observable",
        }
    }

    /// Parses from canonical spelling.
    pub fn parse(s: &str) -> Result<Self, ObservabilityError> {
        match s {
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            "denied" => Ok(Self::Denied),
            "indeterminate" => Ok(Self::Indeterminate),
            "not_observable" => Ok(Self::NotObservable),
            _ => Err(ObservabilityError::CodecError {
                detail: "unknown operation outcome class".to_string(),
            }),
        }
    }
}

/// Input submitted to record one privacy-safe span.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpanSubmission {
    /// Registered span identity (`SPAN-*-NNN`).
    pub registered_span_id: String,
    /// Optional parent propagation token for trace continuity.
    pub parent: Option<TracePropagationToken>,
    /// Correlated execution coordinates.
    pub correlation: CorrelationContext,
    /// Criticality class (upgraded to at least the registered definition's default).
    pub criticality: SpanCriticality,
    /// Caller-supplied span start timestamp.
    pub started_at: TimestampNs,
    /// Caller-supplied span end timestamp (`>= started_at`).
    pub ended_at: TimestampNs,
    /// Observed operation outcome class.
    pub outcome: OperationOutcomeClass,
    /// Optional stable error ID if non-success.
    pub error_id: Option<ErrorId>,
    /// Retention class for this span.
    pub retention: RetentionClass,
    /// Raw attributes `(key, classification, value)` sanitized prior to emission.
    pub attributes: Vec<(String, PrivacyClassification, String)>,
    /// Optional non-secret protected handles attached to the span.
    pub protected_handles: Vec<ProtectedHandle>,
}

/// Emitted privacy-safe trace span stored in [`TraceRecorder`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpanRecord {
    /// Monotone sequence number within the recorder.
    pub sequence: u64,
    /// Deterministic trace identity digest.
    pub trace_id: ContentDigest,
    /// Deterministic span identity digest.
    pub span_digest: ContentDigest,
    /// Optional parent span digest.
    pub parent_span_id: Option<ContentDigest>,
    /// Registered span identity (`SPAN-*-NNN`).
    pub registered_span_id: String,
    /// Correlated execution coordinates.
    pub correlation: CorrelationContext,
    /// Effective criticality class.
    pub criticality: SpanCriticality,
    /// Span start timestamp.
    pub started_at: TimestampNs,
    /// Span end timestamp.
    pub ended_at: TimestampNs,
    /// Operation outcome class.
    pub outcome: OperationOutcomeClass,
    /// Optional stable error ID.
    pub error_id: Option<ErrorId>,
    /// Retention class.
    pub retention: RetentionClass,
    /// Sanitized attributes (zero raw secrets/media/prompts).
    pub attributes: BTreeMap<String, SanitizedText>,
    /// Non-secret protected handles referencing evidence or high-cardinality artifacts.
    pub protected_handles: Vec<ProtectedHandle>,
    /// Structural invariant: telemetry span is NEVER an authoritative evidence claim (`false`).
    pub is_evidence_claim: bool,
    /// Structural invariant: telemetry span NEVER grants authority (`false`).
    pub grants_authority: bool,
}

impl SpanRecord {
    /// Derives a non-authority [`TracePropagationToken`] for downstream child spans.
    pub fn propagation_token(&self) -> Result<TracePropagationToken, ObservabilityError> {
        TracePropagationToken::new(self.trace_id, self.span_digest, self.correlation.clone())
    }
}

/// Result of submitting a span to [`TraceRecorder`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SpanEmitOutcome {
    /// Span passed sampling (or was mandatory-retain) and was stored in the bounded ring.
    Recorded(SpanRecord),
    /// Routine span was deterministically sampled out; propagation token still carries correlation.
    SampledOut {
        /// Deterministic trace ID.
        trace_id: ContentDigest,
        /// Non-authority propagation token.
        propagation: TracePropagationToken,
    },
}

/// Caller-owned bounded, deterministic, privacy-safe trace recorder.
#[derive(Clone, Debug)]
pub struct TraceRecorder {
    policy: SamplingPolicy,
    next_sequence: u64,
    spans: VecDeque<SpanRecord>,
    total_recorded: u64,
    total_sampled_out: u64,
    evicted_routine_spans: u64,
    evicted_critical_spans: u64,
}

impl TraceRecorder {
    /// Creates a new bounded trace recorder.
    #[must_use]
    pub fn new(policy: SamplingPolicy) -> Self {
        Self {
            policy,
            next_sequence: 1,
            spans: VecDeque::with_capacity(policy.max_retained_spans.min(256)),
            total_recorded: 0,
            total_sampled_out: 0,
            evicted_routine_spans: 0,
            evicted_critical_spans: 0,
        }
    }

    /// Validates, sanitizes, applies protected deterministic sampling, and records a span.
    pub fn record_span(
        &mut self,
        registry: &ObservabilityIdRegistry,
        gate: &mut PrivacyRedactionGate,
        submission: SpanSubmission,
    ) -> Result<SpanEmitOutcome, ObservabilityError> {
        let def = registry.resolve_active_span(&submission.registered_span_id)?;
        submission.correlation.validate()?;
        if submission.ended_at < submission.started_at {
            return Err(ObservabilityError::ClockRegression {
                previous: submission.started_at,
                observed: submission.ended_at,
            });
        }
        if submission.attributes.len() > MAX_SPAN_ATTRIBUTES {
            return Err(ObservabilityError::BoundExceeded {
                bound: "span_attributes",
                max: MAX_SPAN_ATTRIBUTES,
                observed: submission.attributes.len(),
            });
        }
        if submission.protected_handles.len() > MAX_PROTECTED_HANDLES {
            return Err(ObservabilityError::BoundExceeded {
                bound: "protected_handles",
                max: MAX_PROTECTED_HANDLES,
                observed: submission.protected_handles.len(),
            });
        }
        if let Some(ref parent) = submission.parent
            && parent.grants_authority
        {
            return Err(ObservabilityError::AuthorityEscalationAttempt {
                detail: "parent trace propagation token cannot assert grants_authority=true",
            });
        }

        // Effective criticality is never weaker than the registered default;
        // denials, cancellations, and indeterminate outcomes automatically escalate to mandatory retain!
        let mut criticality = if submission.criticality > def.default_criticality {
            submission.criticality
        } else {
            def.default_criticality
        };
        if matches!(
            submission.outcome,
            OperationOutcomeClass::Denied
                | OperationOutcomeClass::Cancelled
                | OperationOutcomeClass::Indeterminate
                | OperationOutcomeClass::NotObservable
        ) && !criticality.mandatory_retain()
        {
            criticality = SpanCriticality::TerminalTransition;
        }

        let trace_id = match &submission.parent {
            Some(parent) => parent.trace_id,
            None => compute_trace_id(&submission.correlation, submission.started_at),
        };
        let parent_span_id = submission.parent.as_ref().map(|p| p.parent_span_id);

        // Sanitize all attributes BEFORE emission (and before sampling decision so gate counts reflect policy).
        for handle in &submission.protected_handles {
            handle.validate()?;
        }
        let mut sanitized_attrs = BTreeMap::new();
        for (key, class, raw_val) in submission.attributes {
            validate_id(&key)?;
            let sanitized = gate.sanitize_text(class, submission.retention, &raw_val);
            sanitized_attrs.insert(key, sanitized);
        }

        // Deterministic sampling: NEVER drops mandatory-retain spans!
        let retain = criticality.mandatory_retain()
            || deterministic_sample_keep(
                trace_id,
                &submission.registered_span_id,
                &submission.correlation.request_id,
                self.policy.routine_sample_rate_ppm,
            );

        let sequence = self.next_sequence;
        let span_digest = compute_span_digest(
            sequence,
            trace_id,
            parent_span_id,
            &submission.registered_span_id,
            &submission.correlation,
            criticality,
            submission.started_at,
            submission.ended_at,
            submission.outcome,
            submission.error_id.as_ref(),
            submission.retention,
            &sanitized_attrs,
            &submission.protected_handles,
        );

        if !retain {
            self.total_sampled_out = self.total_sampled_out.saturating_add(1);
            let propagation =
                TracePropagationToken::new(trace_id, span_digest, submission.correlation)?;
            return Ok(SpanEmitOutcome::SampledOut {
                trace_id,
                propagation,
            });
        }

        self.next_sequence = self.next_sequence.saturating_add(1);
        self.total_recorded = self.total_recorded.saturating_add(1);

        let record = SpanRecord {
            sequence,
            trace_id,
            span_digest,
            parent_span_id,
            registered_span_id: submission.registered_span_id,
            correlation: submission.correlation,
            criticality,
            started_at: submission.started_at,
            ended_at: submission.ended_at,
            outcome: submission.outcome,
            error_id: submission.error_id,
            retention: submission.retention,
            attributes: sanitized_attrs,
            protected_handles: submission.protected_handles,
            is_evidence_claim: false,
            grants_authority: false,
        };

        // Bounded ring eviction: prefer evicting oldest Routine span so critical transitions survive pressure.
        if self.spans.len() >= self.policy.max_retained_spans {
            if let Some(pos) = self
                .spans
                .iter()
                .position(|s| !s.criticality.mandatory_retain())
            {
                self.spans.remove(pos);
                self.evicted_routine_spans = self.evicted_routine_spans.saturating_add(1);
            } else if self.spans.pop_front().is_some() {
                self.evicted_critical_spans = self.evicted_critical_spans.saturating_add(1);
            }
        }
        self.spans.push_back(record.clone());
        Ok(SpanEmitOutcome::Recorded(record))
    }

    /// Returns all retained spans in chronological recording order.
    #[must_use]
    pub fn spans(&self) -> &VecDeque<SpanRecord> {
        &self.spans
    }

    /// Returns retained spans matching a given request or operation correlation ID.
    #[must_use]
    pub fn spans_for_request(&self, request_id: &str) -> Vec<&SpanRecord> {
        self.spans
            .iter()
            .filter(|s| s.correlation.request_id == request_id)
            .collect()
    }

    /// Total recorded spans.
    #[must_use]
    pub const fn total_recorded(&self) -> u64 {
        self.total_recorded
    }

    /// Total routine spans sampled out.
    #[must_use]
    pub const fn total_sampled_out(&self) -> u64 {
        self.total_sampled_out
    }

    /// Count of routine spans evicted due to bounded ring saturation.
    #[must_use]
    pub const fn evicted_routine_spans(&self) -> u64 {
        self.evicted_routine_spans
    }

    /// Count of critical spans evicted only when 100% of ring slots held critical spans.
    #[must_use]
    pub const fn evicted_critical_spans(&self) -> u64 {
        self.evicted_critical_spans
    }

    /// Computes a deterministic summary digest over all retained spans.
    #[must_use]
    pub fn retained_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(TRACE_SPAN_TAG);
        enc.u64(self.spans.len() as u64);
        for span in &self.spans {
            enc.u64(span.sequence);
            enc.digest(span.span_digest);
        }
        ContentDigest::sha256(&enc.finish())
    }
}

fn compute_trace_id(correlation: &CorrelationContext, started_at: TimestampNs) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(TRACE_SPAN_TAG);
    enc.text("trace");
    correlation.encode_canonical(&mut enc);
    enc.i128(started_at.0);
    ContentDigest::sha256(&enc.finish())
}

fn deterministic_sample_keep(
    trace_id: ContentDigest,
    registered_span_id: &str,
    request_id: &str,
    sample_rate_ppm: u32,
) -> bool {
    if sample_rate_ppm == 0 {
        return false;
    }
    if sample_rate_ppm >= 1_000_000 {
        return true;
    }
    let mut enc = CanonicalEncoder::new();
    enc.text(TRACE_SAMPLE_TAG);
    enc.digest(trace_id);
    enc.text(registered_span_id);
    enc.text(request_id);
    let digest = ContentDigest::sha256(&enc.finish());
    let b = digest.bytes();
    let sample_val = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    (sample_val % 1_000_000) < u64::from(sample_rate_ppm)
}

#[allow(clippy::too_many_arguments)]
fn compute_span_digest(
    sequence: u64,
    trace_id: ContentDigest,
    parent_span_id: Option<ContentDigest>,
    registered_span_id: &str,
    correlation: &CorrelationContext,
    criticality: SpanCriticality,
    started_at: TimestampNs,
    ended_at: TimestampNs,
    outcome: OperationOutcomeClass,
    error_id: Option<&ErrorId>,
    retention: RetentionClass,
    attributes: &BTreeMap<String, SanitizedText>,
    protected_handles: &[ProtectedHandle],
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(TRACE_SPAN_TAG);
    enc.u64(sequence);
    enc.digest(trace_id);
    encode_opt_digest(&mut enc, parent_span_id);
    enc.text(registered_span_id);
    correlation.encode_canonical(&mut enc);
    enc.text(criticality.as_str());
    enc.i128(started_at.0);
    enc.i128(ended_at.0);
    enc.text(outcome.as_str());
    encode_opt_text(&mut enc, error_id.map(ErrorId::as_str));
    enc.text(retention.as_str());
    enc.u64(attributes.len() as u64);
    for (k, v) in attributes {
        enc.text(k);
        enc.text(&v.text);
        enc.text(v.transform.as_str());
    }
    enc.u64(protected_handles.len() as u64);
    for h in protected_handles {
        h.encode_canonical(&mut enc);
    }
    ContentDigest::sha256(&enc.finish())
}

// ---------------------------------------------------------------------------
// Append-Only Cryptographic Hash-Chained Audit Log (Fail-Closed Consequential)
// ---------------------------------------------------------------------------

/// Simulated or live audit sink fault mode used to prove fail-closed behavior.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AuditSinkFault {
    /// Audit storage is full or quota exhausted.
    StorageFull,
    /// Underlying durable I/O write or fsync failed.
    IoWriteError,
    /// Audit log was sealed read-only.
    SealedReadOnly,
}

impl AuditSinkFault {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StorageFull => "storage_full",
            Self::IoWriteError => "io_write_error",
            Self::SealedReadOnly => "sealed_read_only",
        }
    }
}

impl fmt::Display for AuditSinkFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether an audited action is consequential (fail-closed) or a non-consequential read.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AuditConsequence {
    /// Consequential action: MUST fail closed if audit append fails.
    Consequential,
    /// Non-consequential read diagnostic: records explicit degraded audit status on sink fault.
    NonConsequentialRead,
}

/// Kind of secret access recorded as metadata ONLY (never raw secret bytes).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum SecretAccessOp {
    /// Secret handle resolved for scoped adapter use.
    ScopedBorrow,
    /// Secret generation rotated.
    Rotate,
    /// Secret handle revoked.
    Revoke,
    /// Secret access denied by scope or capability.
    Denied,
}

impl SecretAccessOp {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScopedBorrow => "scoped_borrow",
            Self::Rotate => "rotate",
            Self::Revoke => "revoke",
            Self::Denied => "denied",
        }
    }

    fn parse(s: &str) -> Result<Self, ObservabilityError> {
        match s {
            "scoped_borrow" => Ok(Self::ScopedBorrow),
            "rotate" => Ok(Self::Rotate),
            "revoke" => Ok(Self::Revoke),
            "denied" => Ok(Self::Denied),
            _ => Err(ObservabilityError::CodecError {
                detail: "unknown secret access op".to_string(),
            }),
        }
    }
}

/// Subsystem generation family activated or rolled back.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum GenerationKind {
    /// Retention/privacy/alert policy generation.
    Policy,
    /// Deployment configuration generation.
    Config,
    /// Immutable model artifact generation.
    Model,
    /// Device/firmware compatibility generation.
    Device,
}

impl GenerationKind {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Config => "config",
            Self::Model => "model",
            Self::Device => "device",
        }
    }

    fn parse(s: &str) -> Result<Self, ObservabilityError> {
        match s {
            "policy" => Ok(Self::Policy),
            "config" => Ok(Self::Config),
            "model" => Ok(Self::Model),
            "device" => Ok(Self::Device),
            _ => Err(ObservabilityError::CodecError {
                detail: "unknown generation kind".to_string(),
            }),
        }
    }
}

/// Data or effect operation category audited under `DOC-044`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AuditedOperationKind {
    /// Authorized evidence or metadata read.
    Read,
    /// Prepared data or support-bundle export.
    Export,
    /// Retention or operator deletion effect.
    Delete,
    /// Outbound alert dispatch effect.
    AlertEffect,
    /// Camera PTZ/setting/management effect.
    CameraControlEffect,
    /// Retention policy or legal hold mutation.
    RetentionEffect,
}

impl AuditedOperationKind {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Export => "export",
            Self::Delete => "delete",
            Self::AlertEffect => "alert_effect",
            Self::CameraControlEffect => "camera_control_effect",
            Self::RetentionEffect => "retention_effect",
        }
    }

    fn parse(s: &str) -> Result<Self, ObservabilityError> {
        match s {
            "read" => Ok(Self::Read),
            "export" => Ok(Self::Export),
            "delete" => Ok(Self::Delete),
            "alert_effect" => Ok(Self::AlertEffect),
            "camera_control_effect" => Ok(Self::CameraControlEffect),
            "retention_effect" => Ok(Self::RetentionEffect),
            _ => Err(ObservabilityError::CodecError {
                detail: "unknown audited operation kind".to_string(),
            }),
        }
    }
}

/// Two-phase repair lifecycle stage (§26.4).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RepairPhase {
    /// Read-only sealed repair plan creation.
    Plan,
    /// Explicit apply after precondition revalidation.
    Apply,
    /// Explicit rollback of a failed or reverted repair.
    Rollback,
}

impl RepairPhase {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plan => "plan",
            Self::Apply => "apply",
            Self::Rollback => "rollback",
        }
    }

    fn parse(s: &str) -> Result<Self, ObservabilityError> {
        match s {
            "plan" => Ok(Self::Plan),
            "apply" => Ok(Self::Apply),
            "rollback" => Ok(Self::Rollback),
            _ => Err(ObservabilityError::CodecError {
                detail: "unknown repair phase".to_string(),
            }),
        }
    }
}

/// Release/qualification action category.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ReleaseActionKind {
    /// Local qualification lane verified.
    Qualify,
    /// Release staged for promotion.
    Stage,
    /// Release promoted after full closure proof.
    Promote,
    /// Release rolled back to prior generation.
    Rollback,
}

impl ReleaseActionKind {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Qualify => "qualify",
            Self::Stage => "stage",
            Self::Promote => "promote",
            Self::Rollback => "rollback",
        }
    }

    fn parse(s: &str) -> Result<Self, ObservabilityError> {
        match s {
            "qualify" => Ok(Self::Qualify),
            "stage" => Ok(Self::Stage),
            "promote" => Ok(Self::Promote),
            "rollback" => Ok(Self::Rollback),
            _ => Err(ObservabilityError::CodecError {
                detail: "unknown release action kind".to_string(),
            }),
        }
    }
}

/// Every auditable action family required by `DOC-044`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuditActionKind {
    /// Authority/capability check against a typed [`RuntimeGrant`].
    AuthorityCapabilityCheck {
        /// Grant checked.
        required_grant: RuntimeGrant,
        /// Target resource label (sanitized).
        resource: String,
        /// Whether the check succeeded.
        granted: bool,
    },
    /// Secret access metadata ONLY — never contains raw secret bytes.
    SecretAccessMetadata {
        /// Opaque non-secret vault handle ID (e.g., `vault:cam-front-rtsp`,
        /// `secret_handle:cam-front-rtsp`, or `handle:sha256:...`). Raw `secret:<value>`
        /// literals are intentionally refused fail-closed by the redaction gate.
        secret_handle_id: String,
        /// Scope digest pinning the exact adapter/endpoint.
        scope_digest: ContentDigest,
        /// Secret lifecycle operation.
        operation: SecretAccessOp,
        /// Whether access was granted.
        granted: bool,
    },
    /// Policy, config, model, or device generation activation (rejects `"latest"` aliases).
    GenerationActivation {
        /// Generation family.
        kind: GenerationKind,
        /// Optional prior immutable generation ID.
        previous_generation: Option<String>,
        /// Newly activated immutable generation ID.
        activated_generation: String,
        /// Digest of the verified artifact/policy manifest.
        artifact_digest: ContentDigest,
    },
    /// Data read, export, deletion, or external effect transition.
    DataOrEffectOperation {
        /// Specific operation class.
        kind: AuditedOperationKind,
        /// Non-secret handle of the affected object or target.
        target_handle: ProtectedHandle,
        /// Observed four-valued-compatible outcome class.
        outcome: OperationOutcomeClass,
    },
    /// Explicit authority, privacy, schema, or policy denial.
    Denial {
        /// Optional missing capability grant.
        denied_grant: Option<RuntimeGrant>,
        /// Stable `ERR-*` identity.
        error_id: ErrorId,
        /// Short machine-readable reason code (sanitized).
        reason_code: String,
    },
    /// Two-phase repair plan, apply, or rollback action.
    RepairAction {
        /// Sealed repair plan digest.
        plan_digest: ContentDigest,
        /// Repair phase.
        phase: RepairPhase,
        /// Outcome class.
        outcome: OperationOutcomeClass,
    },
    /// Qualification, staging, promotion, or rollback release action.
    ReleaseAction {
        /// Immutable release identifier.
        release_version: String,
        /// Digest of local qualification closure proof.
        qualification_digest: ContentDigest,
        /// Release action kind.
        action: ReleaseActionKind,
    },
}

impl AuditActionKind {
    /// Stable metric-safe family label.
    #[must_use]
    pub const fn family_label(&self) -> &'static str {
        match self {
            Self::AuthorityCapabilityCheck { .. } => "capability_check",
            Self::SecretAccessMetadata { .. } => "secret_access",
            Self::GenerationActivation { .. } => "generation_activation",
            Self::DataOrEffectOperation { .. } => "data_or_effect",
            Self::Denial { .. } => "denial",
            Self::RepairAction { .. } => "repair",
            Self::ReleaseAction { .. } => "release",
        }
    }

    /// Default consequence class for this action family.
    #[must_use]
    pub const fn default_consequence(&self) -> AuditConsequence {
        match self {
            Self::DataOrEffectOperation {
                kind: AuditedOperationKind::Read,
                ..
            } => AuditConsequence::NonConsequentialRead,
            _ => AuditConsequence::Consequential,
        }
    }

    fn validate_and_sanitize(
        self,
        gate: &mut PrivacyRedactionGate,
    ) -> Result<Self, ObservabilityError> {
        match self {
            Self::AuthorityCapabilityCheck {
                required_grant,
                resource,
                granted,
            } => {
                let sanitized = gate.sanitize_text(
                    PrivacyClassification::OperationalInterior,
                    RetentionClass::AuditImmutable,
                    &resource,
                );
                Ok(Self::AuthorityCapabilityCheck {
                    required_grant,
                    resource: sanitized.text,
                    granted,
                })
            }
            Self::SecretAccessMetadata {
                secret_handle_id,
                scope_digest,
                operation,
                granted,
            } => {
                validate_id(&secret_handle_id)?;
                gate.check_raw_payload_prohibited(
                    PrivacyClassification::PublicMetadata,
                    secret_handle_id.as_bytes(),
                )?;
                Ok(Self::SecretAccessMetadata {
                    secret_handle_id,
                    scope_digest,
                    operation,
                    granted,
                })
            }
            Self::GenerationActivation {
                kind,
                previous_generation,
                activated_generation,
                artifact_digest,
            } => {
                validate_subsystem_generation(&activated_generation).map_err(|e| {
                    ObservabilityError::IdentityInvalid {
                        id: activated_generation.clone(),
                        detail: format!("invalid or mutable generation alias: {e}"),
                    }
                })?;
                if let Some(ref prev) = previous_generation {
                    validate_subsystem_generation(prev).map_err(|e| {
                        ObservabilityError::IdentityInvalid {
                            id: prev.clone(),
                            detail: format!("invalid prior generation alias: {e}"),
                        }
                    })?;
                }
                Ok(Self::GenerationActivation {
                    kind,
                    previous_generation,
                    activated_generation,
                    artifact_digest,
                })
            }
            Self::DataOrEffectOperation {
                kind,
                target_handle,
                outcome,
            } => {
                target_handle.validate()?;
                Ok(Self::DataOrEffectOperation {
                    kind,
                    target_handle,
                    outcome,
                })
            }
            Self::Denial {
                denied_grant,
                error_id,
                reason_code,
            } => {
                validate_error_id(error_id.as_str())?;
                let sanitized = gate.sanitize_text(
                    PrivacyClassification::OperationalInterior,
                    RetentionClass::AuditImmutable,
                    &reason_code,
                );
                Ok(Self::Denial {
                    denied_grant,
                    error_id,
                    reason_code: sanitized.text,
                })
            }
            Self::RepairAction {
                plan_digest,
                phase,
                outcome,
            } => Ok(Self::RepairAction {
                plan_digest,
                phase,
                outcome,
            }),
            Self::ReleaseAction {
                release_version,
                qualification_digest,
                action,
            } => {
                validate_subsystem_generation(&release_version).map_err(|e| {
                    ObservabilityError::IdentityInvalid {
                        id: release_version.clone(),
                        detail: format!("invalid release version: {e}"),
                    }
                })?;
                Ok(Self::ReleaseAction {
                    release_version,
                    qualification_digest,
                    action,
                })
            }
        }
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        match self {
            Self::AuthorityCapabilityCheck {
                required_grant,
                resource,
                granted,
            } => {
                enc.tag(1);
                enc.text(required_grant.as_str());
                enc.text(resource);
                enc.bool(*granted);
            }
            Self::SecretAccessMetadata {
                secret_handle_id,
                scope_digest,
                operation,
                granted,
            } => {
                enc.tag(2);
                enc.text(secret_handle_id);
                enc.digest(*scope_digest);
                enc.text(operation.as_str());
                enc.bool(*granted);
            }
            Self::GenerationActivation {
                kind,
                previous_generation,
                activated_generation,
                artifact_digest,
            } => {
                enc.tag(3);
                enc.text(kind.as_str());
                encode_opt_text(enc, previous_generation.as_deref());
                enc.text(activated_generation);
                enc.digest(*artifact_digest);
            }
            Self::DataOrEffectOperation {
                kind,
                target_handle,
                outcome,
            } => {
                enc.tag(4);
                enc.text(kind.as_str());
                target_handle.encode_canonical(enc);
                enc.text(outcome.as_str());
            }
            Self::Denial {
                denied_grant,
                error_id,
                reason_code,
            } => {
                enc.tag(5);
                encode_opt_text(enc, denied_grant.map(RuntimeGrant::as_str));
                enc.text(error_id.as_str());
                enc.text(reason_code);
            }
            Self::RepairAction {
                plan_digest,
                phase,
                outcome,
            } => {
                enc.tag(6);
                enc.digest(*plan_digest);
                enc.text(phase.as_str());
                enc.text(outcome.as_str());
            }
            Self::ReleaseAction {
                release_version,
                qualification_digest,
                action,
            } => {
                enc.tag(7);
                enc.text(release_version);
                enc.digest(*qualification_digest);
                enc.text(action.as_str());
            }
        }
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ObservabilityError> {
        match dec.tag()? {
            1 => {
                let required_grant = RuntimeGrant::from_id(dec.text()?)?;
                let resource = dec.text()?.to_string();
                verify_decoded_safe_text("audit_wire_resource_prohibited_or_oversize", &resource)?;
                let granted = dec.bool()?;
                Ok(Self::AuthorityCapabilityCheck {
                    required_grant,
                    resource,
                    granted,
                })
            }
            2 => {
                let secret_handle_id = dec.text()?.to_string();
                validate_id(&secret_handle_id)?;
                verify_decoded_safe_text("audit_wire_secret_handle_prohibited", &secret_handle_id)?;
                let scope_digest = dec.digest()?;
                let operation = SecretAccessOp::parse(dec.text()?)?;
                let granted = dec.bool()?;
                Ok(Self::SecretAccessMetadata {
                    secret_handle_id,
                    scope_digest,
                    operation,
                    granted,
                })
            }
            3 => {
                let kind = GenerationKind::parse(dec.text()?)?;
                let previous_generation = decode_opt_text(dec)?.map(str::to_string);
                let activated_generation = dec.text()?.to_string();
                validate_subsystem_generation(&activated_generation)?;
                if let Some(ref prev) = previous_generation {
                    validate_subsystem_generation(prev)?;
                }
                let artifact_digest = dec.digest()?;
                Ok(Self::GenerationActivation {
                    kind,
                    previous_generation,
                    activated_generation,
                    artifact_digest,
                })
            }
            4 => {
                let kind = AuditedOperationKind::parse(dec.text()?)?;
                let target_handle = ProtectedHandle::decode_canonical(dec)?;
                let outcome = OperationOutcomeClass::parse(dec.text()?)?;
                Ok(Self::DataOrEffectOperation {
                    kind,
                    target_handle,
                    outcome,
                })
            }
            5 => {
                let denied_grant = decode_opt_text(dec)?
                    .map(RuntimeGrant::from_id)
                    .transpose()?;
                let error_id = ErrorId::parse(dec.text()?)?;
                let reason_code = dec.text()?.to_string();
                verify_decoded_safe_text(
                    "audit_wire_reason_code_prohibited_or_oversize",
                    &reason_code,
                )?;
                Ok(Self::Denial {
                    denied_grant,
                    error_id,
                    reason_code,
                })
            }
            6 => {
                let plan_digest = dec.digest()?;
                let phase = RepairPhase::parse(dec.text()?)?;
                let outcome = OperationOutcomeClass::parse(dec.text()?)?;
                Ok(Self::RepairAction {
                    plan_digest,
                    phase,
                    outcome,
                })
            }
            7 => {
                let release_version = dec.text()?.to_string();
                validate_subsystem_generation(&release_version)?;
                let qualification_digest = dec.digest()?;
                let action = ReleaseActionKind::parse(dec.text()?)?;
                Ok(Self::ReleaseAction {
                    release_version,
                    qualification_digest,
                    action,
                })
            }
            _ => Err(ObservabilityError::CodecError {
                detail: "unknown audit action tag".to_string(),
            }),
        }
    }
}

/// One cryptographically hash-chained append-only audit entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditEntry {
    /// Monotone 1-based sequence number across all epochs.
    pub sequence: u64,
    /// Epoch number in which this entry was appended.
    pub epoch: u64,
    /// Caller-supplied monotonic timestamp.
    pub recorded_at: TimestampNs,
    /// Principal/region identity bound at append time.
    pub actor_region: RegionId,
    /// Full end-to-end correlation coordinates.
    pub correlation: CorrelationContext,
    /// Audited action payload (sanitized; zero raw secrets/media/prompts).
    pub action: AuditActionKind,
    /// Consequence classification.
    pub consequence: AuditConsequence,
    /// Retention class (`AuditImmutable` or `LegalHoldPinned`).
    pub retention: RetentionClass,
    /// Sanitized diagnostic note (never contains raw secrets/media/prompts).
    pub note: String,
    /// Digest of the immediately preceding entry (or epoch genesis digest for entry 1).
    pub prev_digest: ContentDigest,
    /// Cryptographic SHA-256 commitment over all fields of this entry including `prev_digest`.
    pub entry_digest: ContentDigest,
    /// Structural invariant: audit records operational accountability, never physical scene truth (`false`).
    pub is_evidence_claim: bool,
    /// Structural invariant: audit entry never mints effect authority (`false`).
    pub grants_authority: bool,
}

impl AuditEntry {
    fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(AUDIT_ENTRY_TAG);
        enc.u64(self.sequence);
        enc.u64(self.epoch);
        enc.i128(self.recorded_at.0);
        enc.text(self.actor_region.as_str());
        self.correlation.encode_canonical(&mut enc);
        self.action.encode_canonical(&mut enc);
        enc.tag(match self.consequence {
            AuditConsequence::Consequential => 1,
            AuditConsequence::NonConsequentialRead => 2,
        });
        enc.text(self.retention.as_str());
        enc.text(&self.note);
        enc.digest(self.prev_digest);
        enc.bool(self.is_evidence_claim);
        enc.bool(self.grants_authority);
        ContentDigest::sha256(&enc.finish())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.sequence);
        enc.u64(self.epoch);
        enc.i128(self.recorded_at.0);
        enc.text(self.actor_region.as_str());
        self.correlation.encode_canonical(enc);
        self.action.encode_canonical(enc);
        enc.tag(match self.consequence {
            AuditConsequence::Consequential => 1,
            AuditConsequence::NonConsequentialRead => 2,
        });
        enc.text(self.retention.as_str());
        enc.text(&self.note);
        enc.digest(self.prev_digest);
        enc.digest(self.entry_digest);
        enc.bool(self.is_evidence_claim);
        enc.bool(self.grants_authority);
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ObservabilityError> {
        let sequence = dec.u64()?;
        let epoch = dec.u64()?;
        let recorded_at = TimestampNs(dec.i128()?);
        let actor_region = RegionId::new(dec.text()?)?;
        let correlation = CorrelationContext::decode_canonical(dec)?;
        let action = AuditActionKind::decode_canonical(dec)?;
        let consequence = match dec.tag()? {
            1 => AuditConsequence::Consequential,
            2 => AuditConsequence::NonConsequentialRead,
            _ => {
                return Err(ObservabilityError::CodecError {
                    detail: "unknown audit consequence tag".to_string(),
                });
            }
        };
        let retention = RetentionClass::parse(dec.text()?)?;
        let note = dec.text()?.to_string();
        if note.len() > MAX_OBSERVABILITY_TEXT_BYTES
            || detect_built_in_sensitive_bytes(note.as_bytes()).is_some()
        {
            return Err(ObservabilityError::ProhibitedContentBlocked {
                reason: "audit_wire_note_prohibited_or_oversize",
                blocked_handle: ProtectedHandle::from_raw_bytes(
                    PrivacyClassification::SecretMaterial,
                    RetentionClass::ZeroRetainDrop,
                    note.as_bytes(),
                )
                .handle_id,
            });
        }
        let prev_digest = dec.digest()?;
        let entry_digest = dec.digest()?;
        let is_evidence_claim = dec.bool()?;
        let grants_authority = dec.bool()?;
        if is_evidence_claim || grants_authority {
            return Err(ObservabilityError::AuthorityEscalationAttempt {
                detail: "audit entry cannot assert is_evidence_claim=true or grants_authority=true",
            });
        }
        Ok(Self {
            sequence,
            epoch,
            recorded_at,
            actor_region,
            correlation,
            action,
            consequence,
            retention,
            note,
            prev_digest,
            entry_digest,
            is_evidence_claim: false,
            grants_authority: false,
        })
    }
}

/// Cryptographic commitment to a rotated/sealed audit epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedAuditEpoch {
    /// Epoch number (`1, 2, ...`).
    pub epoch_id: u64,
    /// First sequence number sealed in this epoch.
    pub first_sequence: u64,
    /// Last sequence number sealed in this epoch.
    pub last_sequence: u64,
    /// Predecessor digest feeding `first_sequence`.
    pub predecessor_digest: ContentDigest,
    /// Final entry digest at `last_sequence`.
    pub head_digest: ContentDigest,
    /// Timestamp when the epoch was sealed.
    pub sealed_at: TimestampNs,
    /// Whether any entry in this epoch is pinned under legal hold.
    pub legal_hold_pinned: bool,
    /// SHA-256 commitment sealing all fields above.
    pub epoch_digest: ContentDigest,
}

impl SealedAuditEpoch {
    fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(AUDIT_EPOCH_SEAL_TAG);
        enc.u64(self.epoch_id);
        enc.u64(self.first_sequence);
        enc.u64(self.last_sequence);
        enc.digest(self.predecessor_digest);
        enc.digest(self.head_digest);
        enc.i128(self.sealed_at.0);
        enc.bool(self.legal_hold_pinned);
        ContentDigest::sha256(&enc.finish())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.epoch_id);
        enc.u64(self.first_sequence);
        enc.u64(self.last_sequence);
        enc.digest(self.predecessor_digest);
        enc.digest(self.head_digest);
        enc.i128(self.sealed_at.0);
        enc.bool(self.legal_hold_pinned);
        enc.digest(self.epoch_digest);
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ObservabilityError> {
        let epoch_id = dec.u64()?;
        let first_sequence = dec.u64()?;
        let last_sequence = dec.u64()?;
        let predecessor_digest = dec.digest()?;
        let head_digest = dec.digest()?;
        let sealed_at = TimestampNs(dec.i128()?);
        let legal_hold_pinned = dec.bool()?;
        let epoch_digest = dec.digest()?;
        let epoch = Self {
            epoch_id,
            first_sequence,
            last_sequence,
            predecessor_digest,
            head_digest,
            sealed_at,
            legal_hold_pinned,
            epoch_digest,
        };
        if epoch.compute_digest() != epoch_digest {
            return Err(ObservabilityError::AuditTamperDetected {
                at_sequence: last_sequence,
                detail: format!("sealed epoch {epoch_id} digest mismatch"),
            });
        }
        Ok(epoch)
    }
}

/// Outcome returned when appending to [`AppendOnlyAuditLog`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuditAppendOutcome {
    /// Entry was durably chained into the append-only audit log.
    Committed(Box<AuditEntry>),
    /// Non-consequential read observed an audit sink fault; degraded accountability is explicit.
    DegradedReadOnly {
        /// Active sink fault.
        fault: AuditSinkFault,
        /// Digest of the unpersisted read diagnostic summary.
        diagnostic_digest: ContentDigest,
    },
}

/// Canonical authority-plane receipt proving integrity of an [`AppendOnlyAuditLog`]
/// (registered in `architecture/semantic_plane_registry.json` under `plane: "authority"`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditChainReceipt {
    /// Stable log identifier.
    pub log_id: String,
    /// Active epoch identifier.
    pub active_epoch: u64,
    /// Count of sealed predecessor epochs retained in the chain.
    pub sealed_epoch_count: usize,
    /// Count of hot entries in the active epoch.
    pub active_entry_count: usize,
    /// Highest committed sequence number (`0` if empty).
    pub head_sequence: u64,
    /// Current cryptographic chain head digest.
    pub head_digest: ContentDigest,
    /// Whether full cryptographic chain verification passed.
    pub chain_verified: bool,
    /// Count of consequential operations refused fail-closed on sink faults.
    pub fail_closed_refusals: u64,
    /// Count of non-consequential reads recorded under degraded audit availability.
    pub degraded_reads: u64,
    /// Structural invariant: audit accountability never fabricates physical scene evidence (`false`).
    pub is_evidence_claim: bool,
    /// Deterministic SHA-256 digest of this receipt.
    pub receipt_digest: ContentDigest,
}

/// Input parameters for appending one entry to [`AppendOnlyAuditLog`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditAppendRequest {
    /// End-to-end correlation coordinates.
    pub correlation: CorrelationContext,
    /// Audited action payload.
    pub action: AuditActionKind,
    /// Explicit consequence class (`Consequential` enforces fail-closed on sink fault).
    pub consequence: AuditConsequence,
    /// Retention class (`AuditImmutable` or `LegalHoldPinned`).
    pub retention: RetentionClass,
    /// Caller-supplied monotonic timestamp.
    pub recorded_at: TimestampNs,
    /// Raw diagnostic note sanitized before emission.
    pub raw_note: String,
}

/// Caller-owned append-only cryptographic hash-chained audit log with epoch rotation,
/// legal-hold preservation, tamper verification, canonical binary codec, and fail-closed
/// enforcement for consequential operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppendOnlyAuditLog {
    log_id: String,
    genesis_digest: ContentDigest,
    active_epoch: u64,
    epoch_base_digest: ContentDigest,
    sealed_epochs: Vec<SealedAuditEpoch>,
    entries: Vec<AuditEntry>,
    head_sequence: u64,
    head_digest: ContentDigest,
    last_timestamp: Option<TimestampNs>,
    max_hot_entries: usize,
    injected_fault: Option<AuditSinkFault>,
    fail_closed_refusals: u64,
    degraded_reads: u64,
}

impl AppendOnlyAuditLog {
    /// Opens a fresh append-only hash-chained audit log.
    pub fn open(
        log_id: impl Into<String>,
        max_hot_entries: usize,
    ) -> Result<Self, ObservabilityError> {
        let log_id = log_id.into();
        validate_id(&log_id)?;
        if max_hot_entries == 0 || max_hot_entries > MAX_RETAINED_AUDIT_ENTRIES {
            return Err(ObservabilityError::BoundExceeded {
                bound: "max_hot_entries",
                max: MAX_RETAINED_AUDIT_ENTRIES,
                observed: max_hot_entries,
            });
        }
        let mut enc = CanonicalEncoder::new();
        enc.text(AUDIT_GENESIS_TAG);
        enc.text(&log_id);
        let genesis_digest = ContentDigest::sha256(&enc.finish());
        Ok(Self {
            log_id,
            genesis_digest,
            active_epoch: 1,
            epoch_base_digest: genesis_digest,
            sealed_epochs: Vec::new(),
            entries: Vec::new(),
            head_sequence: 0,
            head_digest: genesis_digest,
            last_timestamp: None,
            max_hot_entries,
            injected_fault: None,
            fail_closed_refusals: 0,
            degraded_reads: 0,
        })
    }

    /// Injects or clears an audit sink fault for deterministic fault-testing of fail-closed behavior.
    pub fn set_sink_fault(&mut self, fault: Option<AuditSinkFault>) {
        self.injected_fault = fault;
    }

    /// Preflights whether a consequential audit append can currently commit (verifying chain
    /// integrity, absence of active sink faults, and available hot epoch capacity) so callers
    /// can fail closed BEFORE mutating external state.
    pub fn can_append_consequential(&self) -> Result<(), ObservabilityError> {
        let _ = self.verify_chain()?;
        if let Some(fault) = self.injected_fault {
            return Err(ObservabilityError::AuditFailClosed {
                fault,
                guidance: "rotate audit epoch or repair audit storage before retrying consequential operation",
            });
        }
        if self.entries.len() >= self.max_hot_entries {
            return Err(ObservabilityError::AuditFailClosed {
                fault: AuditSinkFault::StorageFull,
                guidance: "rotate audit epoch or repair audit storage before retrying consequential operation",
            });
        }
        Ok(())
    }

    /// Full preflight for a consequential audit append, checking authority binding, correlation
    /// validity and region alignment, monotone clock discipline, chain integrity, sink faults,
    /// and hot epoch capacity BEFORE mutating external state.
    pub fn preflight_consequential(
        &self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: &CorrelationContext,
        recorded_at: TimestampNs,
    ) -> Result<(), ObservabilityError> {
        authority.require_bound(tree)?;
        correlation.validate()?;
        if correlation.region_id != *authority.region() {
            return Err(ObservabilityError::AuthorityDenied {
                detail: format!(
                    "audit correlation region '{}' does not match bound authority region '{}'",
                    correlation.region_id,
                    authority.region()
                ),
            });
        }
        if let Some(prev_ts) = self.last_timestamp
            && recorded_at < prev_ts
        {
            return Err(ObservabilityError::ClockRegression {
                previous: prev_ts,
                observed: recorded_at,
            });
        }
        self.can_append_consequential()
    }

    /// Appends one sanitized, hash-chained audit entry bound to explicit `AuthorityCx` + `RegionTree`.
    ///
    /// Consequential operations strictly fail closed on any active [`AuditSinkFault`] or
    /// capacity exhaustion. Non-consequential read diagnostics report explicit degraded status.
    pub fn append(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        gate: &mut PrivacyRedactionGate,
        request: AuditAppendRequest,
    ) -> Result<AuditAppendOutcome, ObservabilityError> {
        authority.require_bound(tree)?;
        request.correlation.validate()?;
        if request.correlation.region_id != *authority.region() {
            return Err(ObservabilityError::AuthorityDenied {
                detail: format!(
                    "audit correlation region '{}' does not match bound authority region '{}'",
                    request.correlation.region_id,
                    authority.region()
                ),
            });
        }
        if !matches!(
            request.retention,
            RetentionClass::AuditImmutable | RetentionClass::LegalHoldPinned
        ) {
            return Err(ObservabilityError::IdentityInvalid {
                id: request.retention.as_str().to_string(),
                detail: "audit log requires AuditImmutable or LegalHoldPinned retention"
                    .to_string(),
            });
        }
        if let Some(prev_ts) = self.last_timestamp
            && request.recorded_at < prev_ts
        {
            return Err(ObservabilityError::ClockRegression {
                previous: prev_ts,
                observed: request.recorded_at,
            });
        }

        // Enforce that actions whose default consequence is Consequential cannot be downgraded.
        let effective_consequence =
            if request.action.default_consequence() == AuditConsequence::Consequential {
                AuditConsequence::Consequential
            } else {
                request.consequence
            };

        let sanitized_action = request.action.validate_and_sanitize(gate)?;
        let sanitized_note = gate.sanitize_text(
            PrivacyClassification::OperationalInterior,
            request.retention,
            &request.raw_note,
        );

        let sink_fault = if let Some(fault) = self.injected_fault {
            Some(fault)
        } else if self.entries.len() >= self.max_hot_entries {
            Some(AuditSinkFault::StorageFull)
        } else {
            None
        };

        if let Some(fault) = sink_fault {
            return match effective_consequence {
                AuditConsequence::Consequential => {
                    self.fail_closed_refusals = self.fail_closed_refusals.saturating_add(1);
                    Err(ObservabilityError::AuditFailClosed {
                        fault,
                        guidance: "rotate audit epoch or repair audit storage before retrying consequential operation",
                    })
                }
                AuditConsequence::NonConsequentialRead => {
                    self.degraded_reads = self.degraded_reads.saturating_add(1);
                    let mut enc = CanonicalEncoder::new();
                    enc.text(AUDIT_ENTRY_TAG);
                    enc.text("degraded_read");
                    request.correlation.encode_canonical(&mut enc);
                    enc.text(sanitized_action.family_label());
                    enc.text(&sanitized_note.text);
                    Ok(AuditAppendOutcome::DegradedReadOnly {
                        fault,
                        diagnostic_digest: ContentDigest::sha256(&enc.finish()),
                    })
                }
            };
        }

        let sequence = self.head_sequence.saturating_add(1);
        let prev_digest = self.head_digest;
        let mut entry = AuditEntry {
            sequence,
            epoch: self.active_epoch,
            recorded_at: request.recorded_at,
            actor_region: authority.region().clone(),
            correlation: request.correlation,
            action: sanitized_action,
            consequence: effective_consequence,
            retention: request.retention,
            note: sanitized_note.text,
            prev_digest,
            entry_digest: prev_digest,
            is_evidence_claim: false,
            grants_authority: false,
        };
        entry.entry_digest = entry.compute_digest();

        self.head_sequence = sequence;
        self.head_digest = entry.entry_digest;
        self.last_timestamp = Some(request.recorded_at);
        self.entries.push(entry.clone());
        Ok(AuditAppendOutcome::Committed(Box::new(entry)))
    }

    /// Rotates the active audit epoch into a sealed immutable commitment, freeing hot slots
    /// while preserving unbroken cryptographic chain continuity.
    ///
    /// Refuses rotation if `require_no_legal_hold` is true and any active entry is `LegalHoldPinned`.
    pub fn rotate_epoch(
        &mut self,
        sealed_at: TimestampNs,
        allow_pin_seal: bool,
    ) -> Result<SealedAuditEpoch, ObservabilityError> {
        if self.entries.is_empty() {
            return Err(ObservabilityError::IdentityInvalid {
                id: self.log_id.clone(),
                detail: "cannot rotate empty active audit epoch".to_string(),
            });
        }
        if self.sealed_epochs.len() >= MAX_SEALED_AUDIT_EPOCHS {
            return Err(ObservabilityError::BoundExceeded {
                bound: "sealed_epochs",
                max: MAX_SEALED_AUDIT_EPOCHS,
                observed: self.sealed_epochs.len() + 1,
            });
        }
        if let Some(last_ts) = self.last_timestamp
            && sealed_at < last_ts
        {
            return Err(ObservabilityError::ClockRegression {
                previous: last_ts,
                observed: sealed_at,
            });
        }
        let legal_hold_pinned = self
            .entries
            .iter()
            .any(|e| e.retention == RetentionClass::LegalHoldPinned);
        if legal_hold_pinned && !allow_pin_seal {
            return Err(ObservabilityError::RetentionLocked {
                detail: "active audit epoch contains LegalHoldPinned entries; explicit pin-preserving archival seal required",
            });
        }
        // Verify integrity before sealing so corruption can never be laundered across rotation!
        self.verify_chain()?;

        let first = &self.entries[0];
        let last = &self.entries[self.entries.len() - 1];
        let mut sealed = SealedAuditEpoch {
            epoch_id: self.active_epoch,
            first_sequence: first.sequence,
            last_sequence: last.sequence,
            predecessor_digest: self.epoch_base_digest,
            head_digest: last.entry_digest,
            sealed_at,
            legal_hold_pinned,
            epoch_digest: last.entry_digest,
        };
        sealed.epoch_digest = sealed.compute_digest();

        self.sealed_epochs.push(sealed.clone());
        self.entries.clear();
        self.active_epoch = self.active_epoch.saturating_add(1);
        self.epoch_base_digest = sealed.head_digest;
        self.last_timestamp = Some(sealed_at);
        Ok(sealed)
    }

    /// Recomputes and verifies every sealed epoch commitment and every active entry digest,
    /// sequence contiguity, timestamp monotonicity, and non-escalation invariants.
    pub fn verify_chain(&self) -> Result<AuditChainReceipt, ObservabilityError> {
        let mut expected_prev = self.genesis_digest;
        let mut expected_seq = 0u64;
        let mut expected_epoch = 1u64;
        let mut prev_ts: Option<TimestampNs> = None;

        for sealed in &self.sealed_epochs {
            if sealed.epoch_id != expected_epoch {
                return Err(ObservabilityError::AuditTamperDetected {
                    at_sequence: sealed.first_sequence,
                    detail: format!(
                        "sealed epoch id mismatch: expected {expected_epoch}, observed {}",
                        sealed.epoch_id
                    ),
                });
            }
            if sealed.predecessor_digest != expected_prev {
                return Err(ObservabilityError::AuditTamperDetected {
                    at_sequence: sealed.first_sequence,
                    detail: "sealed epoch predecessor digest broken".to_string(),
                });
            }
            if sealed.first_sequence != expected_seq.saturating_add(1)
                || sealed.last_sequence < sealed.first_sequence
            {
                return Err(ObservabilityError::AuditTamperDetected {
                    at_sequence: sealed.first_sequence,
                    detail: "sealed epoch sequence range non-contiguous".to_string(),
                });
            }
            if let Some(prev) = prev_ts
                && sealed.sealed_at < prev
            {
                return Err(ObservabilityError::AuditTamperDetected {
                    at_sequence: sealed.last_sequence,
                    detail: "timestamp regression across sealed audit epochs".to_string(),
                });
            }
            if sealed.compute_digest() != sealed.epoch_digest {
                return Err(ObservabilityError::AuditTamperDetected {
                    at_sequence: sealed.last_sequence,
                    detail: "sealed epoch digest tampered".to_string(),
                });
            }
            expected_prev = sealed.head_digest;
            expected_seq = sealed.last_sequence;
            expected_epoch = expected_epoch.saturating_add(1);
            prev_ts = Some(sealed.sealed_at);
        }

        if self.active_epoch != expected_epoch || self.epoch_base_digest != expected_prev {
            return Err(ObservabilityError::AuditTamperDetected {
                at_sequence: expected_seq,
                detail: "active epoch base digest disagrees with sealed chain".to_string(),
            });
        }

        for entry in &self.entries {
            expected_seq = expected_seq.saturating_add(1);
            if entry.sequence != expected_seq {
                return Err(ObservabilityError::AuditTamperDetected {
                    at_sequence: entry.sequence,
                    detail: format!(
                        "sequence discontinuity: expected {expected_seq}, got {}",
                        entry.sequence
                    ),
                });
            }
            if entry.epoch != self.active_epoch {
                return Err(ObservabilityError::AuditTamperDetected {
                    at_sequence: entry.sequence,
                    detail: "entry epoch mismatch".to_string(),
                });
            }
            if entry.prev_digest != expected_prev {
                return Err(ObservabilityError::AuditTamperDetected {
                    at_sequence: entry.sequence,
                    detail: "prev_digest chain link broken".to_string(),
                });
            }
            if let Some(prev) = prev_ts
                && entry.recorded_at < prev
            {
                return Err(ObservabilityError::AuditTamperDetected {
                    at_sequence: entry.sequence,
                    detail: "timestamp regression inside audit chain".to_string(),
                });
            }
            if entry.is_evidence_claim || entry.grants_authority {
                return Err(ObservabilityError::AuditTamperDetected {
                    at_sequence: entry.sequence,
                    detail: "audit entry violated non-evidence/non-authority invariant".to_string(),
                });
            }
            if entry.compute_digest() != entry.entry_digest {
                return Err(ObservabilityError::AuditTamperDetected {
                    at_sequence: entry.sequence,
                    detail: "entry cryptographic digest mismatch (tampered payload)".to_string(),
                });
            }
            expected_prev = entry.entry_digest;
            prev_ts = Some(entry.recorded_at);
        }

        if self.head_sequence != expected_seq || self.head_digest != expected_prev {
            return Err(ObservabilityError::AuditTamperDetected {
                at_sequence: self.head_sequence,
                detail: "audit head metadata disagrees with verified chain".to_string(),
            });
        }
        if self.last_timestamp != prev_ts {
            return Err(ObservabilityError::AuditTamperDetected {
                at_sequence: self.head_sequence,
                detail: "audit last_timestamp header disagrees with verified chain tip".to_string(),
            });
        }

        let mut enc = CanonicalEncoder::new();
        enc.text(AUDIT_CHAIN_RECEIPT_TAG);
        enc.text(&self.log_id);
        enc.u64(self.active_epoch);
        enc.u64(self.sealed_epochs.len() as u64);
        enc.u64(self.entries.len() as u64);
        enc.u64(self.head_sequence);
        enc.digest(self.head_digest);
        enc.u64(self.fail_closed_refusals);
        enc.u64(self.degraded_reads);
        let receipt_digest = ContentDigest::sha256(&enc.finish());

        Ok(AuditChainReceipt {
            log_id: self.log_id.clone(),
            active_epoch: self.active_epoch,
            sealed_epoch_count: self.sealed_epochs.len(),
            active_entry_count: self.entries.len(),
            head_sequence: self.head_sequence,
            head_digest: self.head_digest,
            chain_verified: true,
            fail_closed_refusals: self.fail_closed_refusals,
            degraded_reads: self.degraded_reads,
            is_evidence_claim: false,
            receipt_digest,
        })
    }

    /// Serializes the complete verified audit log (sealed epochs + active entries) to canonical bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ObservabilityError> {
        self.verify_chain()?;
        let mut enc = CanonicalEncoder::new();
        enc.bytes(&AUDIT_BINARY_MAGIC);
        enc.u32(u32::from(AUDIT_BINARY_VERSION));
        enc.text(&self.log_id);
        enc.digest(self.genesis_digest);
        enc.u64(self.active_epoch);
        enc.digest(self.epoch_base_digest);
        enc.u64(self.head_sequence);
        enc.digest(self.head_digest);
        encode_opt_ts(&mut enc, self.last_timestamp);
        enc.u64(self.max_hot_entries as u64);
        enc.u64(self.fail_closed_refusals);
        enc.u64(self.degraded_reads);
        enc.u64(self.sealed_epochs.len() as u64);
        for epoch in &self.sealed_epochs {
            epoch.encode_canonical(&mut enc);
        }
        enc.u64(self.entries.len() as u64);
        for entry in &self.entries {
            entry.encode_canonical(&mut enc);
        }
        enc.finish_checked().map_err(ObservabilityError::from)
    }

    /// Decodes an audit log from canonical bytes and immediately verifies its full hash chain.
    /// Any single-bit flip, truncation, reordering, or forged entry fails closed.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ObservabilityError> {
        let mut dec = CanonicalDecoder::new(bytes);
        let magic = dec.bytes()?;
        if magic != AUDIT_BINARY_MAGIC {
            return Err(ObservabilityError::CodecError {
                detail: "invalid audit binary magic".to_string(),
            });
        }
        let version = dec.u32()?;
        if version != u32::from(AUDIT_BINARY_VERSION) {
            return Err(ObservabilityError::CodecError {
                detail: format!("unsupported audit binary version {version}"),
            });
        }
        let log_id = dec.text()?.to_string();
        validate_id(&log_id)?;
        let genesis_digest = dec.digest()?;
        let active_epoch = dec.u64()?;
        let epoch_base_digest = dec.digest()?;
        let head_sequence = dec.u64()?;
        let head_digest = dec.digest()?;
        let last_timestamp = decode_opt_ts(&mut dec)?;
        let max_hot_entries =
            usize::try_from(dec.u64()?).map_err(|_| ObservabilityError::CodecError {
                detail: "max_hot_entries overflow".to_string(),
            })?;
        if max_hot_entries == 0 || max_hot_entries > MAX_RETAINED_AUDIT_ENTRIES {
            return Err(ObservabilityError::BoundExceeded {
                bound: "max_hot_entries",
                max: MAX_RETAINED_AUDIT_ENTRIES,
                observed: max_hot_entries,
            });
        }
        let fail_closed_refusals = dec.u64()?;
        let degraded_reads = dec.u64()?;

        let sealed_len =
            usize::try_from(dec.u64()?).map_err(|_| ObservabilityError::CodecError {
                detail: "sealed_epochs length overflow".to_string(),
            })?;
        if sealed_len > MAX_SEALED_AUDIT_EPOCHS {
            return Err(ObservabilityError::BoundExceeded {
                bound: "sealed_epochs",
                max: MAX_SEALED_AUDIT_EPOCHS,
                observed: sealed_len,
            });
        }
        let mut sealed_epochs = Vec::with_capacity(sealed_len);
        for _ in 0..sealed_len {
            sealed_epochs.push(SealedAuditEpoch::decode_canonical(&mut dec)?);
        }

        let entries_len =
            usize::try_from(dec.u64()?).map_err(|_| ObservabilityError::CodecError {
                detail: "entries length overflow".to_string(),
            })?;
        if entries_len > max_hot_entries {
            return Err(ObservabilityError::BoundExceeded {
                bound: "entries",
                max: max_hot_entries,
                observed: entries_len,
            });
        }
        let mut entries = Vec::with_capacity(entries_len);
        for _ in 0..entries_len {
            entries.push(AuditEntry::decode_canonical(&mut dec)?);
        }
        dec.ensure_finished()?;

        // Recompute expected genesis digest from log_id so genesis spoofing is also impossible.
        let mut g_enc = CanonicalEncoder::new();
        g_enc.text(AUDIT_GENESIS_TAG);
        g_enc.text(&log_id);
        let expected_genesis = ContentDigest::sha256(&g_enc.finish());
        if genesis_digest != expected_genesis {
            return Err(ObservabilityError::AuditTamperDetected {
                at_sequence: 0,
                detail: "audit genesis digest does not match log_id".to_string(),
            });
        }

        let log = Self {
            log_id,
            genesis_digest,
            active_epoch,
            epoch_base_digest,
            sealed_epochs,
            entries,
            head_sequence,
            head_digest,
            last_timestamp,
            max_hot_entries,
            injected_fault: None,
            fail_closed_refusals,
            degraded_reads,
        };
        log.verify_chain()?;
        Ok(log)
    }

    /// Returns active hot entries in strict monotone sequence order.
    #[must_use]
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Returns sealed epoch commitments.
    #[must_use]
    pub fn sealed_epochs(&self) -> &[SealedAuditEpoch] {
        &self.sealed_epochs
    }

    /// Returns entries correlated to a given request ID.
    #[must_use]
    pub fn entries_for_request(&self, request_id: &str) -> Vec<&AuditEntry> {
        self.entries
            .iter()
            .filter(|e| e.correlation.request_id == request_id)
            .collect()
    }

    /// Current head sequence number.
    #[must_use]
    pub const fn head_sequence(&self) -> u64 {
        self.head_sequence
    }

    /// Current cryptographic head digest.
    #[must_use]
    pub const fn head_digest(&self) -> ContentDigest {
        self.head_digest
    }

    /// Count of fail-closed refusals on consequential operations.
    #[must_use]
    pub const fn fail_closed_refusals(&self) -> u64 {
        self.fail_closed_refusals
    }

    /// Count of degraded non-consequential read diagnostics.
    #[must_use]
    pub const fn degraded_reads(&self) -> u64 {
        self.degraded_reads
    }

    /// Mutable entry slice exposed ONLY in test builds to prove tamper detection catches in-memory corruption.
    #[cfg(test)]
    pub(crate) fn entries_mut_for_tamper_test(&mut self) -> &mut [AuditEntry] {
        &mut self.entries
    }
}

// ---------------------------------------------------------------------------
// Multidimensional Health Telemetry (§26.2 + DOC-059 / NS-3 Foundation)
// ---------------------------------------------------------------------------

/// All 13 normative multidimensional health axes from `COMPREHENSIVE_PLAN §26.2`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum HealthDimensionKind {
    /// Device reachability and authentication.
    DeviceReachabilityAndAuth,
    /// Packet continuity and keyframe cadence.
    PacketContinuityAndKeyframeCadence,
    /// Timestamp quality and clock uncertainty.
    TimestampQuality,
    /// Image usefulness, obstruction, and exposure.
    ImageUsefulnessAndObstruction,
    /// Adapter compatibility confidence.
    AdapterCompatibilityConfidence,
    /// Calibration freshness and privacy mask validity.
    CalibrationFreshnessAndMaskValidity,
    /// Model runtime readiness and pinned generation.
    ModelRuntimeReadinessAndGeneration,
    /// Queue pressure and active degraded mode.
    QueuePressureAndDegradedMode,
    /// Local durability and free disk space.
    LocalDurabilityAndFreeSpace,
    /// Remote archive publication and replication obligations.
    RemoteArchiveObligations,
    /// Alert-channel qualification status.
    AlertChannelQualification,
    /// Privacy and deletion closure obligations.
    PrivacyAndDeletionObligations,
    /// Policy and schema compatibility.
    PolicyAndSchemaCompatibility,
}

impl HealthDimensionKind {
    /// Returns all 13 normative dimensions in canonical order.
    #[must_use]
    pub const fn all() -> [Self; 13] {
        [
            Self::DeviceReachabilityAndAuth,
            Self::PacketContinuityAndKeyframeCadence,
            Self::TimestampQuality,
            Self::ImageUsefulnessAndObstruction,
            Self::AdapterCompatibilityConfidence,
            Self::CalibrationFreshnessAndMaskValidity,
            Self::ModelRuntimeReadinessAndGeneration,
            Self::QueuePressureAndDegradedMode,
            Self::LocalDurabilityAndFreeSpace,
            Self::RemoteArchiveObligations,
            Self::AlertChannelQualification,
            Self::PrivacyAndDeletionObligations,
            Self::PolicyAndSchemaCompatibility,
        ]
    }

    /// Stable canonical label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeviceReachabilityAndAuth => "device_reachability_and_auth",
            Self::PacketContinuityAndKeyframeCadence => "packet_continuity_and_keyframe_cadence",
            Self::TimestampQuality => "timestamp_quality",
            Self::ImageUsefulnessAndObstruction => "image_usefulness_and_obstruction",
            Self::AdapterCompatibilityConfidence => "adapter_compatibility_confidence",
            Self::CalibrationFreshnessAndMaskValidity => "calibration_freshness_and_mask_validity",
            Self::ModelRuntimeReadinessAndGeneration => "model_runtime_readiness_and_generation",
            Self::QueuePressureAndDegradedMode => "queue_pressure_and_degraded_mode",
            Self::LocalDurabilityAndFreeSpace => "local_durability_and_free_space",
            Self::RemoteArchiveObligations => "remote_archive_obligations",
            Self::AlertChannelQualification => "alert_channel_qualification",
            Self::PrivacyAndDeletionObligations => "privacy_and_deletion_obligations",
            Self::PolicyAndSchemaCompatibility => "policy_and_schema_compatibility",
        }
    }

    /// Whether degradation/failure/staleness on this dimension renders a reachable sensor security-useless.
    #[must_use]
    pub const fn required_for_security_usefulness(self) -> bool {
        matches!(
            self,
            Self::PacketContinuityAndKeyframeCadence
                | Self::TimestampQuality
                | Self::ImageUsefulnessAndObstruction
                | Self::CalibrationFreshnessAndMaskValidity
                | Self::LocalDurabilityAndFreeSpace
                | Self::PolicyAndSchemaCompatibility
        )
    }
}

/// Typed status of one health dimension — never flattens unknown, stale, or not-observable into healthy.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DimensionState {
    /// Dimension is verified within its validity window.
    Healthy,
    /// Dimension is operating in an explicit degraded mode.
    Degraded,
    /// Dimension has failed and requires operator or repair action.
    Failed,
    /// Current state cannot be determined.
    Unknown,
    /// Last observation expired before evaluation time.
    Stale,
    /// Dimension is not observable or withheld under the caller's projection scope.
    NotObservable,
}

impl DimensionState {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
            Self::Stale => "stale",
            Self::NotObservable => "not_observable",
        }
    }
}

/// Severity level for health reporting.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum HealthSeverity {
    /// Informational / nominal.
    Info,
    /// Elevated risk or degradation.
    Warning,
    /// High-loss risk or coverage/durability impact.
    High,
    /// Critical failure or active safety/privacy/audit breach.
    Critical,
}

impl HealthSeverity {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Detailed report for a single health dimension.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HealthDimensionReport {
    /// Which §26.2 dimension this report describes.
    pub dimension: HealthDimensionKind,
    /// Observed state.
    pub state: DimensionState,
    /// Severity level.
    pub severity: HealthSeverity,
    /// Epistemic knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Provenance class.
    pub provenance: ProvenanceClass,
    /// Timestamp when observed.
    pub observed_at: TimestampNs,
    /// Clock basis and uncertainty.
    pub clock_basis: ClockBasis,
    /// Explicit clock uncertainty in nanoseconds.
    pub clock_uncertainty_ns: u64,
    /// Validity expiration timestamp; evaluations at `now >= valid_until` project as [`DimensionState::Stale`].
    pub valid_until: TimestampNs,
    /// Optional protected evidence handle supporting this observation.
    pub evidence_handle: Option<ProtectedHandle>,
    /// Sanitized diagnostic detail.
    pub detail: String,
    /// Optional explicit degradation reason code.
    pub degradation_reason: Option<String>,
}

/// Projection of multidimensional health preserving worst/high-loss visibility and
/// explicitly distinguishing "reachable" from "security-useful".
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OverallHealthProjection {
    /// Worst observed state across evaluated dimensions (never masks failure/staleness).
    pub worst_state: DimensionState,
    /// Worst severity across evaluated dimensions.
    pub worst_severity: HealthSeverity,
    /// Whether the sensor/deployment is reachable yet security-useless (§26.2 / NS-3).
    pub reachable_but_security_useless: bool,
    /// Whether all required security-useful dimensions are `Healthy` and unexpired at `evaluated_at`.
    pub security_useful: bool,
    /// Dimensions whose `valid_until <= evaluated_at`.
    pub stale_dimensions: Vec<HealthDimensionKind>,
    /// Dimensions currently `Degraded` or `Failed`.
    pub degraded_or_failed_dimensions: Vec<HealthDimensionKind>,
    /// Current resource pressure tier.
    pub resource_pressure: ResourcePressure,
    /// Structural invariant: health telemetry never certifies physical scene evidence (`false`).
    pub is_evidence_claim: bool,
}

/// Multidimensional point-in-time health snapshot covering queues, gaps, clock, storage,
/// publication/replication, model/adapter status, resource pressure, and explicit degradations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HealthTelemetrySnapshot {
    /// Snapshot identifier.
    pub snapshot_id: String,
    /// Timestamp when snapshot was assembled.
    pub assembled_at: TimestampNs,
    /// Current resource pressure tier.
    pub resource_pressure: ResourcePressure,
    /// Queue depth summary by low-cardinality label.
    pub queue_depths: BTreeMap<String, u64>,
    /// Observed continuity gaps in current window.
    pub packet_gaps_observed: u64,
    /// Pending remote archive/replication obligations.
    pub pending_archive_obligations: u64,
    /// Open runtime obligations count.
    pub open_obligations: u64,
    /// Per-dimension reports keyed deterministically by [`HealthDimensionKind`].
    pub dimensions: BTreeMap<HealthDimensionKind, HealthDimensionReport>,
    /// Structural invariant: telemetry cannot upgrade evidence claims (`false`).
    pub is_evidence_claim: bool,
    /// Deterministic SHA-256 digest of this snapshot.
    pub snapshot_digest: ContentDigest,
}

impl HealthTelemetrySnapshot {
    /// Builds a validated, sanitized multidimensional health snapshot.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        snapshot_id: impl Into<String>,
        assembled_at: TimestampNs,
        resource_pressure: ResourcePressure,
        queue_depths: BTreeMap<String, u64>,
        packet_gaps_observed: u64,
        pending_archive_obligations: u64,
        open_obligations: u64,
        raw_dimensions: Vec<HealthDimensionReport>,
        gate: &mut PrivacyRedactionGate,
    ) -> Result<Self, ObservabilityError> {
        let snapshot_id = snapshot_id.into();
        validate_id(&snapshot_id)?;
        for key in queue_depths.keys() {
            validate_id(key)?;
            if !gate
                .scan_surface("queue_depth_key", key.as_bytes())
                .is_empty()
            {
                return Err(ObservabilityError::ProhibitedContentBlocked {
                    reason: "sensitive_queue_depth_key",
                    blocked_handle: ProtectedHandle::from_raw_bytes(
                        PrivacyClassification::SecretMaterial,
                        RetentionClass::ZeroRetainDrop,
                        key.as_bytes(),
                    )
                    .handle_id,
                });
            }
        }
        if raw_dimensions.len() > MAX_HEALTH_DIMENSIONS {
            return Err(ObservabilityError::BoundExceeded {
                bound: "health_dimensions",
                max: MAX_HEALTH_DIMENSIONS,
                observed: raw_dimensions.len(),
            });
        }
        let mut dimensions = BTreeMap::new();
        for mut rep in raw_dimensions {
            if let Some(ref handle) = rep.evidence_handle {
                handle.validate()?;
            }
            if rep.valid_until < rep.observed_at {
                return Err(ObservabilityError::ClockRegression {
                    previous: rep.observed_at,
                    observed: rep.valid_until,
                });
            }
            rep.detail = gate
                .sanitize_text(
                    PrivacyClassification::OperationalInterior,
                    RetentionClass::OperationalRing,
                    &rep.detail,
                )
                .text;
            if let Some(reason) = rep.degradation_reason.take() {
                rep.degradation_reason = Some(
                    gate.sanitize_text(
                        PrivacyClassification::OperationalInterior,
                        RetentionClass::OperationalRing,
                        &reason,
                    )
                    .text,
                );
            }
            if dimensions.insert(rep.dimension, rep).is_some() {
                return Err(ObservabilityError::IdentityInvalid {
                    id: snapshot_id,
                    detail: "duplicate health dimension in snapshot".to_string(),
                });
            }
        }

        let snapshot_digest = compute_health_digest(
            &snapshot_id,
            assembled_at,
            resource_pressure,
            &queue_depths,
            packet_gaps_observed,
            pending_archive_obligations,
            open_obligations,
            &dimensions,
        );
        Ok(Self {
            snapshot_id,
            assembled_at,
            resource_pressure,
            queue_depths,
            packet_gaps_observed,
            pending_archive_obligations,
            open_obligations,
            dimensions,
            is_evidence_claim: false,
            snapshot_digest,
        })
    }

    /// Evaluates multidimensional health at `evaluated_at`, flagging staleness, worst-case
    /// severity, and whether a reachable sensor is actually security-useless.
    #[must_use]
    pub fn evaluate(&self, evaluated_at: TimestampNs) -> OverallHealthProjection {
        let mut worst_state = DimensionState::Healthy;
        let mut worst_severity = HealthSeverity::Info;
        let mut stale_dimensions = Vec::new();
        let mut degraded_or_failed = Vec::new();
        let mut reachable_healthy = false;
        let mut security_useful = true;

        for (kind, rep) in &self.dimensions {
            let effective_state = if evaluated_at >= rep.valid_until
                || rep.knowledge_state == KnowledgeState::Stale
            {
                stale_dimensions.push(*kind);
                DimensionState::Stale
            } else {
                rep.state
            };
            let knowledge_admissible = matches!(
                rep.knowledge_state,
                KnowledgeState::Known | KnowledgeState::Estimated
            );

            if *kind == HealthDimensionKind::DeviceReachabilityAndAuth
                && effective_state == DimensionState::Healthy
                && knowledge_admissible
            {
                reachable_healthy = true;
            }
            if kind.required_for_security_usefulness()
                && (effective_state != DimensionState::Healthy || !knowledge_admissible)
            {
                security_useful = false;
                if effective_state == DimensionState::Healthy
                    && state_rank(DimensionState::Unknown) > state_rank(worst_state)
                {
                    worst_state = DimensionState::Unknown;
                }
            }
            if matches!(
                effective_state,
                DimensionState::Degraded | DimensionState::Failed
            ) {
                degraded_or_failed.push(*kind);
            }
            if state_rank(effective_state) > state_rank(worst_state) {
                worst_state = effective_state;
            }
            let effective_severity = if effective_state == DimensionState::Stale
                && rep.severity < HealthSeverity::Warning
            {
                HealthSeverity::Warning
            } else {
                rep.severity
            };
            if effective_severity > worst_severity {
                worst_severity = effective_severity;
            }
        }

        // If any required security-usefulness dimension is missing from the snapshot, we cannot claim security-useful!
        for required in HealthDimensionKind::all() {
            if required.required_for_security_usefulness()
                && !self.dimensions.contains_key(&required)
            {
                security_useful = false;
                if state_rank(DimensionState::Unknown) > state_rank(worst_state) {
                    worst_state = DimensionState::Unknown;
                }
            }
        }

        OverallHealthProjection {
            worst_state,
            worst_severity,
            reachable_but_security_useless: reachable_healthy && !security_useful,
            security_useful,
            stale_dimensions,
            degraded_or_failed_dimensions: degraded_or_failed,
            resource_pressure: self.resource_pressure,
            is_evidence_claim: false,
        }
    }

    /// Projects this health snapshot for a narrower role/privacy scope, replacing unauthorized
    /// dimensions with explicit `NotObservable` + `KnowledgeState::Redacted` markers without leaking detail.
    #[must_use]
    pub fn project_for_scope(&self, allowed: &BTreeSet<HealthDimensionKind>) -> Self {
        let mut projected = BTreeMap::new();
        for (kind, rep) in &self.dimensions {
            if allowed.contains(kind) {
                projected.insert(*kind, rep.clone());
            } else {
                projected.insert(
                    *kind,
                    HealthDimensionReport {
                        dimension: *kind,
                        state: DimensionState::NotObservable,
                        severity: HealthSeverity::Info,
                        knowledge_state: KnowledgeState::Redacted,
                        provenance: ProvenanceClass::Policy,
                        observed_at: rep.observed_at,
                        clock_basis: rep.clock_basis,
                        clock_uncertainty_ns: rep.clock_uncertainty_ns,
                        valid_until: rep.valid_until,
                        evidence_handle: None,
                        detail: "[REDACTED:scope_projection]".to_string(),
                        degradation_reason: None,
                    },
                );
            }
        }
        let projected_queue_depths =
            if allowed.contains(&HealthDimensionKind::QueuePressureAndDegradedMode) {
                self.queue_depths.clone()
            } else {
                BTreeMap::new()
            };
        let projected_packet_gaps =
            if allowed.contains(&HealthDimensionKind::PacketContinuityAndKeyframeCadence) {
                self.packet_gaps_observed
            } else {
                0
            };
        let projected_archive_obligations =
            if allowed.contains(&HealthDimensionKind::RemoteArchiveObligations) {
                self.pending_archive_obligations
            } else {
                0
            };
        let projected_open_obligations = if allowed
            .contains(&HealthDimensionKind::PrivacyAndDeletionObligations)
            || allowed.contains(&HealthDimensionKind::RemoteArchiveObligations)
        {
            self.open_obligations
        } else {
            0
        };
        let snapshot_digest = compute_health_digest(
            &self.snapshot_id,
            self.assembled_at,
            self.resource_pressure,
            &projected_queue_depths,
            projected_packet_gaps,
            projected_archive_obligations,
            projected_open_obligations,
            &projected,
        );
        Self {
            snapshot_id: self.snapshot_id.clone(),
            assembled_at: self.assembled_at,
            resource_pressure: self.resource_pressure,
            queue_depths: projected_queue_depths,
            packet_gaps_observed: projected_packet_gaps,
            pending_archive_obligations: projected_archive_obligations,
            open_obligations: projected_open_obligations,
            dimensions: projected,
            is_evidence_claim: false,
            snapshot_digest,
        }
    }
}

const fn state_rank(state: DimensionState) -> u8 {
    match state {
        DimensionState::Healthy => 0,
        DimensionState::NotObservable => 1,
        DimensionState::Unknown => 2,
        DimensionState::Stale => 3,
        DimensionState::Degraded => 4,
        DimensionState::Failed => 5,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_health_digest(
    snapshot_id: &str,
    assembled_at: TimestampNs,
    resource_pressure: ResourcePressure,
    queue_depths: &BTreeMap<String, u64>,
    packet_gaps_observed: u64,
    pending_archive_obligations: u64,
    open_obligations: u64,
    dimensions: &BTreeMap<HealthDimensionKind, HealthDimensionReport>,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(HEALTH_SNAPSHOT_TAG);
    enc.text(snapshot_id);
    enc.i128(assembled_at.0);
    enc.text(resource_pressure.as_str());
    enc.u64(queue_depths.len() as u64);
    for (k, v) in queue_depths {
        enc.text(k);
        enc.u64(*v);
    }
    enc.u64(packet_gaps_observed);
    enc.u64(pending_archive_obligations);
    enc.u64(open_obligations);
    enc.u64(dimensions.len() as u64);
    for (kind, rep) in dimensions {
        enc.text(kind.as_str());
        enc.text(rep.state.as_str());
        enc.text(rep.severity.as_str());
        enc.text(rep.knowledge_state.as_str());
        enc.text(rep.provenance.as_str());
        enc.i128(rep.observed_at.0);
        enc.text(rep.clock_basis.as_str());
        enc.u64(rep.clock_uncertainty_ns);
        enc.i128(rep.valid_until.0);
        match &rep.evidence_handle {
            Some(handle) => {
                enc.bool(true);
                handle.encode_canonical(&mut enc);
            }
            None => enc.bool(false),
        }
        enc.text(&rep.detail);
        encode_opt_text(&mut enc, rep.degradation_reason.as_deref());
    }
    ContentDigest::sha256(&enc.finish())
}

// ---------------------------------------------------------------------------
// Bounded-Cardinality Registered Metrics
// ---------------------------------------------------------------------------

/// Fixed-bucket histogram state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistogramState {
    /// Sorted upper bounds (`<= bound`).
    pub bounds: Vec<u64>,
    /// Counts per bucket plus trailing `+Inf` overflow bucket (`len == bounds.len() + 1`).
    pub bucket_counts: Vec<u64>,
    /// Total observed samples.
    pub sample_count: u64,
    /// Saturating sum of observed samples.
    pub sample_sum: u64,
    /// Minimum observed value (if `sample_count > 0`).
    pub min_value: Option<u64>,
    /// Maximum observed value (if `sample_count > 0`).
    pub max_value: Option<u64>,
}

impl HistogramState {
    fn new(bounds: Vec<u64>) -> Self {
        let bucket_counts = vec![0u64; bounds.len() + 1];
        Self {
            bounds,
            bucket_counts,
            sample_count: 0,
            sample_sum: 0,
            min_value: None,
            max_value: None,
        }
    }

    fn observe(&mut self, value: u64) {
        let idx = self
            .bounds
            .iter()
            .position(|&b| value <= b)
            .unwrap_or(self.bounds.len());
        self.bucket_counts[idx] = self.bucket_counts[idx].saturating_add(1);
        self.sample_count = self.sample_count.saturating_add(1);
        self.sample_sum = self.sample_sum.saturating_add(value);
        self.min_value = Some(self.min_value.map_or(value, |m| m.min(value)));
        self.max_value = Some(self.max_value.map_or(value, |m| m.max(value)));
    }
}

/// Value stored in one metric series.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MetricValue {
    /// Monotone counter.
    Counter(u64),
    /// Point-in-time gauge.
    Gauge(i64),
    /// Fixed-bucket histogram.
    Histogram(HistogramState),
}

/// Snapshot sample of one bounded-cardinality metric series.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetricSeriesSample {
    /// Registered metric identity (`METRIC-*-NNN`).
    pub metric_id: String,
    /// Canonical sorted low-cardinality label map.
    pub labels: BTreeMap<String, String>,
    /// Metric value.
    pub value: MetricValue,
    /// Structural invariant: metrics never upgrade evidence claims (`false`).
    pub is_evidence_claim: bool,
}

type LabelKey = Vec<(String, String)>;

/// Caller-owned bounded-cardinality metrics store enforcing registered identities,
/// allowlisted low-cardinality label keys, secret-free label values, and hard per-metric series caps.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MetricsRegistry {
    series: BTreeMap<String, BTreeMap<LabelKey, MetricValue>>,
}

impl MetricsRegistry {
    /// Creates an empty bounded-cardinality metrics store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Increments a registered counter metric.
    pub fn increment_counter(
        &mut self,
        registry: &ObservabilityIdRegistry,
        gate: &PrivacyRedactionGate,
        metric_id: &str,
        labels: &BTreeMap<String, String>,
        delta: u64,
    ) -> Result<u64, ObservabilityError> {
        let def = registry.resolve_active_metric(metric_id)?;
        if def.kind != MetricKind::Counter {
            return Err(ObservabilityError::IdentityInvalid {
                id: metric_id.to_string(),
                detail: format!("metric is {}, expected counter", def.kind.as_str()),
            });
        }
        let key = validate_metric_labels(def, gate, labels)?;
        let metric_map = self.series.entry(def.metric_id.clone()).or_default();
        if !metric_map.contains_key(&key) && metric_map.len() >= def.max_series {
            return Err(ObservabilityError::UnboundedLabelCardinality {
                metric_id: def.metric_id.clone(),
                label_key: "max_series".to_string(),
                guidance: "series cardinality ceiling reached; aggregate labels or attach detail via ProtectedHandle",
            });
        }
        let entry = metric_map.entry(key).or_insert(MetricValue::Counter(0));
        if let MetricValue::Counter(v) = entry {
            *v = v.saturating_add(delta);
            Ok(*v)
        } else {
            Err(ObservabilityError::IdentityInvalid {
                id: def.metric_id.clone(),
                detail: "metric value kind mismatch".to_string(),
            })
        }
    }

    /// Sets a registered gauge metric.
    pub fn set_gauge(
        &mut self,
        registry: &ObservabilityIdRegistry,
        gate: &PrivacyRedactionGate,
        metric_id: &str,
        labels: &BTreeMap<String, String>,
        value: i64,
    ) -> Result<(), ObservabilityError> {
        let def = registry.resolve_active_metric(metric_id)?;
        if def.kind != MetricKind::Gauge {
            return Err(ObservabilityError::IdentityInvalid {
                id: metric_id.to_string(),
                detail: format!("metric is {}, expected gauge", def.kind.as_str()),
            });
        }
        let key = validate_metric_labels(def, gate, labels)?;
        let metric_map = self.series.entry(def.metric_id.clone()).or_default();
        if !metric_map.contains_key(&key) && metric_map.len() >= def.max_series {
            return Err(ObservabilityError::UnboundedLabelCardinality {
                metric_id: def.metric_id.clone(),
                label_key: "max_series".to_string(),
                guidance: "series cardinality ceiling reached; aggregate labels or attach detail via ProtectedHandle",
            });
        }
        metric_map.insert(key, MetricValue::Gauge(value));
        Ok(())
    }

    /// Records a sample into a registered fixed-bucket histogram metric.
    pub fn observe_histogram(
        &mut self,
        registry: &ObservabilityIdRegistry,
        gate: &PrivacyRedactionGate,
        metric_id: &str,
        labels: &BTreeMap<String, String>,
        value: u64,
    ) -> Result<(), ObservabilityError> {
        let def = registry.resolve_active_metric(metric_id)?;
        if def.kind != MetricKind::Histogram {
            return Err(ObservabilityError::IdentityInvalid {
                id: metric_id.to_string(),
                detail: format!("metric is {}, expected histogram", def.kind.as_str()),
            });
        }
        let key = validate_metric_labels(def, gate, labels)?;
        let metric_map = self.series.entry(def.metric_id.clone()).or_default();
        if !metric_map.contains_key(&key) && metric_map.len() >= def.max_series {
            return Err(ObservabilityError::UnboundedLabelCardinality {
                metric_id: def.metric_id.clone(),
                label_key: "max_series".to_string(),
                guidance: "series cardinality ceiling reached; aggregate labels or attach detail via ProtectedHandle",
            });
        }
        let entry = metric_map.entry(key).or_insert_with(|| {
            MetricValue::Histogram(HistogramState::new(def.histogram_bounds.clone()))
        });
        if let MetricValue::Histogram(hist) = entry {
            hist.observe(value);
            Ok(())
        } else {
            Err(ObservabilityError::IdentityInvalid {
                id: def.metric_id.clone(),
                detail: "metric value kind mismatch".to_string(),
            })
        }
    }

    /// Returns a deterministic snapshot of all recorded metric series.
    #[must_use]
    pub fn snapshot(&self) -> Vec<MetricSeriesSample> {
        let mut out = Vec::new();
        for (metric_id, map) in &self.series {
            for (key, value) in map {
                let labels: BTreeMap<String, String> = key.iter().cloned().collect();
                out.push(MetricSeriesSample {
                    metric_id: metric_id.clone(),
                    labels,
                    value: value.clone(),
                    is_evidence_claim: false,
                });
            }
        }
        out
    }

    /// Computes a deterministic SHA-256 commitment over all recorded metric series.
    #[must_use]
    pub fn snapshot_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss-internal-observability-metrics-v1");
        enc.u64(self.series.len() as u64);
        for (metric_id, map) in &self.series {
            enc.text(metric_id);
            enc.u64(map.len() as u64);
            for (key, value) in map {
                enc.u64(key.len() as u64);
                for (k, v) in key {
                    enc.text(k);
                    enc.text(v);
                }
                match value {
                    MetricValue::Counter(c) => {
                        enc.tag(1);
                        enc.u64(*c);
                    }
                    MetricValue::Gauge(g) => {
                        enc.tag(2);
                        enc.i128(i128::from(*g));
                    }
                    MetricValue::Histogram(h) => {
                        enc.tag(3);
                        enc.u64(h.bounds.len() as u64);
                        for &b in &h.bounds {
                            enc.u64(b);
                        }
                        enc.u64(h.sample_count);
                        enc.u64(h.sample_sum);
                        encode_opt_u64(&mut enc, h.min_value);
                        encode_opt_u64(&mut enc, h.max_value);
                        enc.u64(h.bucket_counts.len() as u64);
                        for &c in &h.bucket_counts {
                            enc.u64(c);
                        }
                    }
                }
            }
        }
        ContentDigest::sha256(&enc.finish())
    }
}

fn validate_metric_labels(
    def: &MetricDefinition,
    gate: &PrivacyRedactionGate,
    labels: &BTreeMap<String, String>,
) -> Result<LabelKey, ObservabilityError> {
    if labels.len() > MAX_METRIC_LABELS {
        return Err(ObservabilityError::BoundExceeded {
            bound: "metric_labels",
            max: MAX_METRIC_LABELS,
            observed: labels.len(),
        });
    }
    let mut out = Vec::with_capacity(labels.len());
    for (k, v) in labels {
        if !def.allowed_labels.contains(k) {
            return Err(ObservabilityError::UnboundedLabelCardinality {
                metric_id: def.metric_id.clone(),
                label_key: k.clone(),
                guidance: "label key not in metric's registered low-cardinality set; store raw camera/event/session IDs in ledger or ProtectedHandle",
            });
        }
        if v.is_empty() || v.len() > MAX_METRIC_LABEL_VALUE_BYTES {
            return Err(ObservabilityError::UnboundedLabelCardinality {
                metric_id: def.metric_id.clone(),
                label_key: k.clone(),
                guidance: "metric label value must be 1..=48 safe low-cardinality ASCII bytes",
            });
        }
        if !v.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
        }) {
            return Err(ObservabilityError::UnboundedLabelCardinality {
                metric_id: def.metric_id.clone(),
                label_key: k.clone(),
                guidance: "metric label value must be lowercase low-cardinality enum/bucket text (no spaces, URIs, or raw IDs)",
            });
        }
        if !gate.scan_surface("metric_label", v.as_bytes()).is_empty() {
            return Err(ObservabilityError::ProhibitedContentBlocked {
                reason: "sensitive_metric_label",
                blocked_handle: ProtectedHandle::from_raw_bytes(
                    PrivacyClassification::SecretMaterial,
                    RetentionClass::ZeroRetainDrop,
                    v.as_bytes(),
                )
                .handle_id,
            });
        }
        out.push((k.clone(), v.clone()));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Incident Reconstruction & Sanitized Support Bundles (§26.5)
// ---------------------------------------------------------------------------

/// Fault scenario class reconstructed from correlated audit, telemetry, and evidence handles.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum IncidentScenarioKind {
    /// Cooperative or forced cancellation drain/finalize.
    Cancellation,
    /// Source packet or coverage gap.
    PacketGap,
    /// Partial root-last archive publication.
    ArchivePartial,
    /// Model runtime crash or NaN refusal.
    ModelCrash,
    /// Authority or policy denied effect.
    DeniedEffect,
    /// Ambiguous/indeterminate external effect requiring reconciliation.
    IndeterminateEffect,
}

impl IncidentScenarioKind {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cancellation => "cancellation",
            Self::PacketGap => "packet_gap",
            Self::ArchivePartial => "archive_partial",
            Self::ModelCrash => "model_crash",
            Self::DeniedEffect => "denied_effect",
            Self::IndeterminateEffect => "indeterminate_effect",
        }
    }
}

/// Reconstructed timeline joining traces, append-only audit entries, health projection,
/// and explicit evidence proof handles for one correlated request.
///
/// Enforces the `DOC-044` proof boundary: telemetry alone NEVER certifies semantic success.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IncidentReconstruction {
    /// Correlated request ID.
    pub request_id: String,
    /// Classified fault scenario.
    pub scenario: IncidentScenarioKind,
    /// Correlated trace span digests in chronological order.
    pub span_digests: Vec<ContentDigest>,
    /// Correlated audit entry sequences in chronological order.
    pub audit_sequences: Vec<u64>,
    /// Verified audit chain head digest at reconstruction time.
    pub audit_head_digest: ContentDigest,
    /// Worst health state observed alongside the incident.
    pub health_worst_state: DimensionState,
    /// Whether the sensor/deployment was reachable yet security-useless.
    pub reachable_but_security_useless: bool,
    /// Explicit evidence handles linked to this episode (empty if telemetry-only!).
    pub evidence_handles: Vec<ProtectedHandle>,
    /// True ONLY when an explicit verified evidence handle is attached AND no failure/indeterminate/denied
    /// transition occurred — proving telemetry alone can NEVER claim success.
    pub can_certify_success: bool,
    /// Explicit explanation when success cannot be certified.
    pub claim_boundary_note: String,
}

/// Reconstructs an operational incident from correlated spans, verified audit history,
/// health evaluation, and optional verified evidence handles.
pub fn reconstruct_incident(
    request_id: &str,
    scenario: IncidentScenarioKind,
    traces: &TraceRecorder,
    audit: &AppendOnlyAuditLog,
    health: &HealthTelemetrySnapshot,
    evaluated_at: TimestampNs,
    evidence_handles: Vec<ProtectedHandle>,
) -> Result<IncidentReconstruction, ObservabilityError> {
    validate_id(request_id)?;
    if evidence_handles.len() > MAX_PROTECTED_HANDLES {
        return Err(ObservabilityError::BoundExceeded {
            bound: "evidence_handles",
            max: MAX_PROTECTED_HANDLES,
            observed: evidence_handles.len(),
        });
    }
    for handle in &evidence_handles {
        handle.validate()?;
        if matches!(
            handle.classification,
            PrivacyClassification::SecretMaterial | PrivacyClassification::RawPromptInput
        ) {
            return Err(ObservabilityError::ProhibitedContentBlocked {
                reason: "secret_or_prompt_handle_as_evidence_proof",
                blocked_handle: handle.handle_id.clone(),
            });
        }
    }
    let audit_receipt = audit.verify_chain()?;
    let matched_spans = traces.spans_for_request(request_id);
    let matched_audit = audit.entries_for_request(request_id);
    let health_proj = health.evaluate(evaluated_at);

    let any_non_success_span = matched_spans
        .iter()
        .any(|s| s.outcome != OperationOutcomeClass::Succeeded);
    let any_non_success_audit = matched_audit.iter().any(|e| match &e.action {
        AuditActionKind::Denial { .. } => true,
        AuditActionKind::AuthorityCapabilityCheck { granted, .. }
        | AuditActionKind::SecretAccessMetadata { granted, .. } => !granted,
        AuditActionKind::DataOrEffectOperation { outcome, .. }
        | AuditActionKind::RepairAction { outcome, .. } => {
            *outcome != OperationOutcomeClass::Succeeded
        }
        AuditActionKind::GenerationActivation { .. } | AuditActionKind::ReleaseAction { .. } => {
            false
        }
    });

    // Core DOC-044 rule: telemetry + audit alone NEVER certify physical/semantic success
    // without an explicit verified evidence handle AND absence of non-success transitions!
    let has_evidence_handle = !evidence_handles.is_empty();
    let can_certify_success = has_evidence_handle
        && !any_non_success_span
        && !any_non_success_audit
        && !matched_spans.is_empty()
        && health_proj.security_useful;

    let claim_boundary_note = if !has_evidence_handle {
        "telemetry_and_audit_only_cannot_certify_success_without_evidence_handle".to_string()
    } else if any_non_success_span || any_non_success_audit {
        format!(
            "incident_{}_preserved_with_non_success_transition_and_evidence_handles",
            scenario.as_str()
        )
    } else if !health_proj.security_useful {
        "health_not_security_useful_cannot_certify_success".to_string()
    } else {
        "corroborated_by_explicit_evidence_handles".to_string()
    };

    Ok(IncidentReconstruction {
        request_id: request_id.to_string(),
        scenario,
        span_digests: matched_spans.iter().map(|s| s.span_digest).collect(),
        audit_sequences: matched_audit.iter().map(|e| e.sequence).collect(),
        audit_head_digest: audit_receipt.head_digest,
        health_worst_state: health_proj.worst_state,
        reachable_but_security_useless: health_proj.reachable_but_security_useless,
        evidence_handles,
        can_certify_success,
        claim_boundary_note,
    })
}

/// Parameters for assembling a sanitized, reproducible support bundle manifest (§26.5).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SupportBundleSpec {
    /// Stable bundle identifier.
    pub bundle_id: String,
    /// Caller-supplied creation timestamp.
    pub created_at: TimestampNs,
    /// Pinned deployment/policy/model/schema generation map.
    pub generation_manifest: BTreeMap<String, String>,
    /// Sanitized config summary entries (raw secrets are redacted/blocked before emission).
    pub sanitized_config_summary: BTreeMap<String, String>,
    /// Exact operator reproduction command (sanitized).
    pub reproduction_command: String,
    /// Whether operator explicitly requested optional media samples (requires `ExportCommit` grant!).
    pub include_operator_media_samples: bool,
    /// Optional protected handles for operator-selected media samples (never raw bytes!).
    pub media_sample_handles: Vec<ProtectedHandle>,
}

/// Deterministic, sanitized, checksummed support bundle manifest (§26.5).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SupportBundleManifest {
    /// Stable bundle identifier.
    pub bundle_id: String,
    /// Creation timestamp.
    pub created_at: TimestampNs,
    /// Immutable generation manifest.
    pub generation_manifest: BTreeMap<String, String>,
    /// Sanitized configuration summary (zero secrets/credentials/prompts).
    pub sanitized_config_summary: BTreeMap<String, String>,
    /// Verified trace ring digest.
    pub trace_ring_digest: ContentDigest,
    /// Verified append-only audit chain receipt digest.
    pub audit_receipt_digest: ContentDigest,
    /// Verified health telemetry snapshot digest.
    pub health_snapshot_digest: ContentDigest,
    /// Verified bounded-cardinality metrics digest.
    pub metrics_digest: ContentDigest,
    /// Sanitized reproduction command.
    pub reproduction_command: String,
    /// Whether optional media sample handles were explicitly included under `ExportCommit`.
    pub includes_media_samples: bool,
    /// Visible privacy warning when media sample handles are included.
    pub privacy_warning: Option<String>,
    /// Protected media sample handles (empty by default; never raw bytes).
    pub media_sample_handles: Vec<ProtectedHandle>,
    /// Deterministic canonical bytes of the bundle manifest (verified clean by `PrivacyRedactionGate`).
    pub canonical_manifest_bytes: Vec<u8>,
    /// Whole-bundle SHA-256 checksum.
    pub bundle_digest: ContentDigest,
}

impl SupportBundleManifest {
    /// Assembles a sanitized, deterministic, reproducible support bundle manifest.
    ///
    /// Default bundles (`include_operator_media_samples == false`) contain zero credentials
    /// and zero media. Requesting optional media sample handles requires explicit
    /// `RuntimeGrant::ExportCommit` on the bound [`AuthorityCx`] and records a visible privacy warning.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        authority: &AuthorityCx,
        tree: &RegionTree,
        gate: &mut PrivacyRedactionGate,
        traces: &TraceRecorder,
        audit: &AppendOnlyAuditLog,
        health: &HealthTelemetrySnapshot,
        metrics: &MetricsRegistry,
        spec: SupportBundleSpec,
    ) -> Result<Self, ObservabilityError> {
        authority.require_bound(tree)?;
        validate_id(&spec.bundle_id)?;
        if spec.generation_manifest.len() + spec.sanitized_config_summary.len()
            > MAX_SUPPORT_BUNDLE_ITEMS
        {
            return Err(ObservabilityError::BoundExceeded {
                bound: "support_bundle_items",
                max: MAX_SUPPORT_BUNDLE_ITEMS,
                observed: spec.generation_manifest.len() + spec.sanitized_config_summary.len(),
            });
        }

        // Media sample selection is a prepared export effect requiring explicit ExportCommit!
        let (media_handles, privacy_warning) = if spec.include_operator_media_samples {
            if authority.is_cancel_requested(tree)? {
                return Err(ObservabilityError::AuthorityDenied {
                    detail: "cannot start media-sample support bundle export on a cancelled region"
                        .to_string(),
                });
            }
            authority.require_grant(RuntimeGrant::ExportCommit)?;
            if spec.media_sample_handles.is_empty() {
                return Err(ObservabilityError::SupportBundleDenied {
                    detail:
                        "include_operator_media_samples=true requires at least one validated handle"
                            .to_string(),
                });
            }
            if spec.media_sample_handles.len() > MAX_PROTECTED_HANDLES {
                return Err(ObservabilityError::BoundExceeded {
                    bound: "media_sample_handles",
                    max: MAX_PROTECTED_HANDLES,
                    observed: spec.media_sample_handles.len(),
                });
            }
            for handle in &spec.media_sample_handles {
                handle.validate()?;
                if matches!(
                    handle.classification,
                    PrivacyClassification::SecretMaterial | PrivacyClassification::RawPromptInput
                ) {
                    return Err(ObservabilityError::ProhibitedContentBlocked {
                        reason: "secret_or_prompt_handle_in_support_bundle_media",
                        blocked_handle: handle.handle_id.clone(),
                    });
                }
            }
            (
                spec.media_sample_handles,
                Some(
                    "PRIVACY_WARNING: operator-selected media handles included under explicit ExportCommit capability"
                        .to_string(),
                ),
            )
        } else {
            if !spec.media_sample_handles.is_empty() {
                return Err(ObservabilityError::SupportBundleDenied {
                    detail:
                        "media_sample_handles provided without include_operator_media_samples=true"
                            .to_string(),
                });
            }
            (Vec::new(), None)
        };

        // Validate every pinned generation entry refuses mutable `"latest"` aliases.
        let mut generation_manifest = BTreeMap::new();
        for (k, v) in spec.generation_manifest {
            validate_id(&k)?;
            validate_subsystem_generation(&v).map_err(|e| ObservabilityError::IdentityInvalid {
                id: v.clone(),
                detail: format!("support bundle generation entry invalid: {e}"),
            })?;
            generation_manifest.insert(k, v);
        }

        // Sanitize config summary and reproduction command through PrivacyRedactionGate.
        let mut sanitized_config_summary = BTreeMap::new();
        for (k, v) in spec.sanitized_config_summary {
            validate_id(&k)?;
            let safe_val = gate.sanitize_text(
                PrivacyClassification::OperationalInterior,
                RetentionClass::OperationalRing,
                &v,
            );
            sanitized_config_summary.insert(k, safe_val.text);
        }
        let safe_repro = gate
            .sanitize_text(
                PrivacyClassification::PublicMetadata,
                RetentionClass::OperationalRing,
                &spec.reproduction_command,
            )
            .text;

        let audit_receipt = audit.verify_chain()?;
        let trace_ring_digest = traces.retained_digest();
        let audit_receipt_digest = audit_receipt.receipt_digest;
        let health_snapshot_digest = health.snapshot_digest;
        let metrics_digest = metrics.snapshot_digest();

        let mut enc = CanonicalEncoder::new();
        enc.text(SUPPORT_BUNDLE_TAG);
        enc.text(&spec.bundle_id);
        enc.i128(spec.created_at.0);
        enc.u64(generation_manifest.len() as u64);
        for (k, v) in &generation_manifest {
            enc.text(k);
            enc.text(v);
        }
        enc.u64(sanitized_config_summary.len() as u64);
        for (k, v) in &sanitized_config_summary {
            enc.text(k);
            enc.text(v);
        }
        enc.digest(trace_ring_digest);
        enc.digest(audit_receipt_digest);
        enc.digest(health_snapshot_digest);
        enc.digest(metrics_digest);
        enc.text(&safe_repro);
        enc.bool(spec.include_operator_media_samples);
        encode_opt_text(&mut enc, privacy_warning.as_deref());
        enc.u64(media_handles.len() as u64);
        for h in &media_handles {
            h.encode_canonical(&mut enc);
        }
        let canonical_manifest_bytes = enc.finish_checked()?;

        // Final post-assembly containment scan over the serialized bundle manifest bytes!
        gate.assert_binary_surface_clean("support_bundle_manifest", &canonical_manifest_bytes)?;
        let bundle_digest = ContentDigest::sha256(&canonical_manifest_bytes);

        Ok(Self {
            bundle_id: spec.bundle_id,
            created_at: spec.created_at,
            generation_manifest,
            sanitized_config_summary,
            trace_ring_digest,
            audit_receipt_digest,
            health_snapshot_digest,
            metrics_digest,
            reproduction_command: safe_repro,
            includes_media_samples: spec.include_operator_media_samples,
            privacy_warning,
            media_sample_handles: media_handles,
            canonical_manifest_bytes,
            bundle_digest,
        })
    }
}

// ---------------------------------------------------------------------------
// Internal Encoding & Scanning Helpers
// ---------------------------------------------------------------------------

fn verify_decoded_safe_text(reason: &'static str, text: &str) -> Result<(), ObservabilityError> {
    if text.len() > MAX_OBSERVABILITY_TEXT_BYTES
        || detect_built_in_sensitive_bytes(text.as_bytes()).is_some()
    {
        return Err(ObservabilityError::ProhibitedContentBlocked {
            reason,
            blocked_handle: ProtectedHandle::from_raw_bytes(
                PrivacyClassification::SecretMaterial,
                RetentionClass::ZeroRetainDrop,
                text.as_bytes(),
            )
            .handle_id,
        });
    }
    Ok(())
}

fn encode_opt_text(enc: &mut CanonicalEncoder, val: Option<&str>) {
    match val {
        Some(s) => {
            enc.bool(true);
            enc.text(s);
        }
        None => enc.bool(false),
    }
}

fn decode_opt_text<'a>(
    dec: &mut CanonicalDecoder<'a>,
) -> Result<Option<&'a str>, ObservabilityError> {
    if dec.bool()? {
        Ok(Some(dec.text()?))
    } else {
        Ok(None)
    }
}

fn encode_opt_u64(enc: &mut CanonicalEncoder, val: Option<u64>) {
    match val {
        Some(v) => {
            enc.bool(true);
            enc.u64(v);
        }
        None => enc.bool(false),
    }
}

fn decode_opt_u64(dec: &mut CanonicalDecoder<'_>) -> Result<Option<u64>, ObservabilityError> {
    if dec.bool()? {
        Ok(Some(dec.u64()?))
    } else {
        Ok(None)
    }
}

fn encode_opt_digest(enc: &mut CanonicalEncoder, val: Option<ContentDigest>) {
    match val {
        Some(d) => {
            enc.bool(true);
            enc.digest(d);
        }
        None => enc.bool(false),
    }
}

fn decode_opt_digest(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<Option<ContentDigest>, ObservabilityError> {
    if dec.bool()? {
        Ok(Some(dec.digest()?))
    } else {
        Ok(None)
    }
}

fn encode_opt_ts(enc: &mut CanonicalEncoder, val: Option<TimestampNs>) {
    match val {
        Some(ts) => {
            enc.bool(true);
            enc.i128(ts.0);
        }
        None => enc.bool(false),
    }
}

fn decode_opt_ts(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<Option<TimestampNs>, ObservabilityError> {
    if dec.bool()? {
        Ok(Some(TimestampNs(dec.i128()?)))
    } else {
        Ok(None)
    }
}

fn hex_prefix(bytes: &[u8], take_bytes: usize) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let n = bytes.len().min(take_bytes);
    let mut out = String::with_capacity(n * 2);
    for &b in &bytes[..n] {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0x0f)] as char);
    }
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn encode_hex(bytes: &[u8], uppercase: bool) -> Vec<u8> {
    let digits: &[u8; 16] = if uppercase {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(digits[usize::from(byte >> 4)]);
        out.push(digits[usize::from(byte & 0x0f)]);
    }
    out
}

fn encode_base64_unpadded(bytes: &[u8], url_safe: bool) -> Vec<u8> {
    let alphabet: &[u8; 64] = if url_safe {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        out.push(alphabet[usize::from(a >> 2)]);
        out.push(alphabet[usize::from(((a & 0x03) << 4) | (b >> 4))]);
        if chunk.len() > 1 {
            out.push(alphabet[usize::from(((b & 0x0f) << 2) | (c >> 6))]);
        }
        if chunk.len() > 2 {
            out.push(alphabet[usize::from(c & 0x3f)]);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Focused Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use fss_core::{BudgetVector, RegionKind, RootAuthoritySpec};

    fn test_authority(
        grants: &[RuntimeGrant],
    ) -> Result<(AuthorityCx, RegionTree), ObservabilityError> {
        let budget = BudgetVector::builder()
            .bytes(4 * 1024 * 1024)
            .cpu_millis(60_000)
            .storage_operations(50_000)
            .network_bytes(4 * 1024 * 1024)
            .build()?;
        let spec = RootAuthoritySpec {
            trace_id: "trace:obs-unit".to_string(),
            operation_id: OperationId::parse("op:obs-unit")?,
            principal: "principal:ops-tester".to_string(),
            capabilities: grants.iter().map(|g| g.as_str().to_string()).collect(),
            deadline: Some(TimestampNs(1_000_000_000_000)),
            priority: 10,
            budgets: budget,
            privacy_scope: "privacy:site-local".to_string(),
            retention_scope: "retention:audit-30d".to_string(),
            anchor_universe: ContentDigest::sha256(b"site:obs-unit"),
            generation: 1,
        };
        let (cx, tree) = AuthorityCx::root(
            spec,
            RegionId::new("region:obs-root")?,
            RegionKind::Process,
            budget,
            TimestampNs(1_000),
        )?;
        Ok((cx, tree))
    }

    #[test]
    fn redaction_gate_blocks_secrets_raw_media_and_prompts() -> Result<(), ObservabilityError> {
        let mut gate = PrivacyRedactionGate::new();
        gate.register_canary("rtsp_pass", b"SuperSecretCamPass987")?;

        // Prohibited raw media header blocked outright.
        let jpeg_err = gate.check_raw_payload_prohibited(
            PrivacyClassification::PublicMetadata,
            b"\xFF\xD8\xFF\xE0\x00\x10JFIF",
        );
        assert!(matches!(
            jpeg_err,
            Err(ObservabilityError::ProhibitedContentBlocked {
                reason: "raw_media_jpeg",
                ..
            })
        ));

        // Vendor error containing credentials in RTSP URL is fully redacted to handle.
        let rtsp = gate.sanitize_text(
            PrivacyClassification::OperationalInterior,
            RetentionClass::OperationalRing,
            "camera handshake failed on rtsp://admin:SuperSecretCamPass987@192.168.1.50/stream1",
        );
        assert!(rtsp.was_redacted);
        assert_eq!(rtsp.transform, AccessTransform::Redacted);
        assert!(!rtsp.text.contains("SuperSecretCamPass987"));
        assert!(rtsp.text.contains("handle:sha256:"));
        gate.assert_surface_clean("sanitized_rtsp", rtsp.text.as_bytes())?;

        // Raw prompt classification is never echoed verbatim.
        let prompt = gate.sanitize_text(
            PrivacyClassification::RawPromptInput,
            RetentionClass::EphemeralDiagnostic,
            "Show me every person who walked past the bedroom window at 2am",
        );
        assert!(prompt.was_redacted);
        assert!(!prompt.text.contains("bedroom"));
        assert!(
            prompt
                .text
                .starts_with("[REDACTED:raw_prompt_input handle:sha256:")
        );
        Ok(())
    }

    #[test]
    fn tracing_sampling_never_drops_security_terminal_or_coverage_spans()
    -> Result<(), ObservabilityError> {
        let registry = ObservabilityIdRegistry::canonical()?;
        let mut gate = PrivacyRedactionGate::new();
        // 0% routine sampling!
        let mut recorder = TraceRecorder::new(SamplingPolicy::new(0, 16)?);
        let region = RegionId::new("region:obs-root")?;

        // Routine span is sampled out at 0 ppm.
        let routine = recorder.record_span(
            &registry,
            &mut gate,
            SpanSubmission {
                registered_span_id: SPAN_SOURCE_CAPSULE_001.to_string(),
                parent: None,
                correlation: CorrelationContext::new(
                    "req-001",
                    region.clone(),
                    ClockBasis::HostMonotonic,
                    500_000,
                )?,
                criticality: SpanCriticality::Routine,
                started_at: TimestampNs(1_000),
                ended_at: TimestampNs(2_000),
                outcome: OperationOutcomeClass::Succeeded,
                error_id: None,
                retention: RetentionClass::EphemeralDiagnostic,
                attributes: vec![],
                protected_handles: vec![],
            },
        )?;
        assert!(matches!(routine, SpanEmitOutcome::SampledOut { .. }));

        // Coverage transition, security denial, and terminal transition are ALL retained even at 0 ppm!
        for (span_id, crit, outcome) in [
            (
                SPAN_COVERAGE_TRANSITION_001,
                SpanCriticality::CoverageTransition,
                OperationOutcomeClass::NotObservable,
            ),
            (
                SPAN_POLICY_DECIDE_001,
                SpanCriticality::SecurityDecision,
                OperationOutcomeClass::Denied,
            ),
            (
                SPAN_CANCEL_DRAIN_001,
                SpanCriticality::TerminalTransition,
                OperationOutcomeClass::Cancelled,
            ),
        ] {
            let emitted = recorder.record_span(
                &registry,
                &mut gate,
                SpanSubmission {
                    registered_span_id: span_id.to_string(),
                    parent: None,
                    correlation: CorrelationContext::new(
                        "req-critical",
                        region.clone(),
                        ClockBasis::UtcDisciplined,
                        2_000_000,
                    )?,
                    criticality: crit,
                    started_at: TimestampNs(3_000),
                    ended_at: TimestampNs(4_000),
                    outcome,
                    error_id: None,
                    retention: RetentionClass::OperationalRing,
                    attributes: vec![],
                    protected_handles: vec![],
                },
            )?;
            match emitted {
                SpanEmitOutcome::Recorded(rec) => {
                    assert!(!rec.is_evidence_claim);
                    assert!(!rec.grants_authority);
                }
                SpanEmitOutcome::SampledOut { .. } => {
                    return Err(ObservabilityError::IdentityInvalid {
                        id: span_id.to_string(),
                        detail: "mandatory-retain span was erroneously sampled out".to_string(),
                    });
                }
            }
        }
        assert_eq!(recorder.spans().len(), 3);
        Ok(())
    }

    #[test]
    fn audit_log_hash_chain_tamper_detection_and_fail_closed_policy()
    -> Result<(), ObservabilityError> {
        let (cx, tree) = test_authority(&[RuntimeGrant::ObserveStatus])?;
        let mut gate = PrivacyRedactionGate::new();
        let mut log = AppendOnlyAuditLog::open("audit:site-primary", 4)?;

        let corr = CorrelationContext::new(
            "req-audit-1",
            cx.region().clone(),
            ClockBasis::UtcDisciplined,
            1_000_000,
        )?;
        let out = log.append(
            &cx,
            &tree,
            &mut gate,
            AuditAppendRequest {
                correlation: corr.clone(),
                action: AuditActionKind::AuthorityCapabilityCheck {
                    required_grant: RuntimeGrant::ObserveStatus,
                    resource: "site:alpha".to_string(),
                    granted: true,
                },
                consequence: AuditConsequence::Consequential,
                retention: RetentionClass::AuditImmutable,
                recorded_at: TimestampNs(10_000),
                raw_note: "verified status read capability".to_string(),
            },
        )?;
        assert!(matches!(out, AuditAppendOutcome::Committed(_)));

        // Inject storage fault: consequential mutation MUST fail closed!
        log.set_sink_fault(Some(AuditSinkFault::IoWriteError));
        let denied = log.append(
            &cx,
            &tree,
            &mut gate,
            AuditAppendRequest {
                correlation: corr.clone(),
                action: AuditActionKind::DataOrEffectOperation {
                    kind: AuditedOperationKind::Delete,
                    target_handle: ProtectedHandle::from_raw_bytes(
                        PrivacyClassification::ProtectedMedia,
                        RetentionClass::AuditImmutable,
                        b"segment-bytes",
                    ),
                    outcome: OperationOutcomeClass::Succeeded,
                },
                consequence: AuditConsequence::Consequential,
                retention: RetentionClass::AuditImmutable,
                recorded_at: TimestampNs(20_000),
                raw_note: "delete attempt".to_string(),
            },
        );
        assert!(matches!(
            denied,
            Err(ObservabilityError::AuditFailClosed {
                fault: AuditSinkFault::IoWriteError,
                ..
            })
        ));
        assert_eq!(log.fail_closed_refusals(), 1);

        // Non-consequential read reports explicit degraded status rather than crashing or faking commit.
        let degraded = log.append(
            &cx,
            &tree,
            &mut gate,
            AuditAppendRequest {
                correlation: corr,
                action: AuditActionKind::DataOrEffectOperation {
                    kind: AuditedOperationKind::Read,
                    target_handle: ProtectedHandle::from_raw_bytes(
                        PrivacyClassification::PublicMetadata,
                        RetentionClass::OperationalRing,
                        b"status-doc",
                    ),
                    outcome: OperationOutcomeClass::Succeeded,
                },
                consequence: AuditConsequence::NonConsequentialRead,
                retention: RetentionClass::AuditImmutable,
                recorded_at: TimestampNs(25_000),
                raw_note: "diagnostic read".to_string(),
            },
        )?;
        assert!(matches!(
            degraded,
            AuditAppendOutcome::DegradedReadOnly {
                fault: AuditSinkFault::IoWriteError,
                ..
            }
        ));
        assert_eq!(log.degraded_reads(), 1);

        // Clear fault, verify binary roundtrip, and verify single-field tamper detection.
        log.set_sink_fault(None);
        let bytes = log.to_canonical_bytes()?;
        let decoded = AppendOnlyAuditLog::from_canonical_bytes(&bytes)?;
        assert_eq!(decoded.head_digest(), log.head_digest());

        let mut tampered = decoded;
        tampered.entries_mut_for_tamper_test()[0]
            .note
            .push_str(" tampered");
        let check = tampered.verify_chain();
        assert!(matches!(
            check,
            Err(ObservabilityError::AuditTamperDetected { at_sequence: 1, .. })
        ));
        Ok(())
    }

    #[test]
    fn metrics_reject_unbounded_high_cardinality_labels() -> Result<(), ObservabilityError> {
        let registry = ObservabilityIdRegistry::canonical()?;
        let gate = PrivacyRedactionGate::new();
        let mut metrics = MetricsRegistry::new();

        let mut bad_labels = BTreeMap::new();
        bad_labels.insert("camera_id".to_string(), "cam-front-door-001".to_string());
        let err =
            metrics.increment_counter(&registry, &gate, METRIC_PACKET_GAPS_001, &bad_labels, 1);
        assert!(matches!(
            err,
            Err(ObservabilityError::UnboundedLabelCardinality { .. })
        ));

        let mut good_labels = BTreeMap::new();
        good_labels.insert("family".to_string(), "rtsp".to_string());
        good_labels.insert("fault_class".to_string(), "packet_gap".to_string());
        let count =
            metrics.increment_counter(&registry, &gate, METRIC_PACKET_GAPS_001, &good_labels, 3)?;
        assert_eq!(count, 3);
        Ok(())
    }

    #[test]
    fn health_distinguishes_reachable_from_security_useful() -> Result<(), ObservabilityError> {
        let mut gate = PrivacyRedactionGate::new();
        let mut dims = Vec::new();
        for kind in HealthDimensionKind::all() {
            let (state, severity) = if kind == HealthDimensionKind::ImageUsefulnessAndObstruction {
                (DimensionState::Failed, HealthSeverity::Critical)
            } else {
                (DimensionState::Healthy, HealthSeverity::Info)
            };
            dims.push(HealthDimensionReport {
                dimension: kind,
                state,
                severity,
                knowledge_state: KnowledgeState::Known,
                provenance: ProvenanceClass::Observed,
                observed_at: TimestampNs(1_000),
                clock_basis: ClockBasis::UtcDisciplined,
                clock_uncertainty_ns: 1_000_000,
                valid_until: TimestampNs(10_000),
                evidence_handle: None,
                detail: "nominal".to_string(),
                degradation_reason: if state == DimensionState::Failed {
                    Some("lens_obstructed_spray_paint".to_string())
                } else {
                    None
                },
            });
        }
        let snap = HealthTelemetrySnapshot::build(
            "health:cam-front",
            TimestampNs(1_000),
            ResourcePressure::Nominal,
            BTreeMap::new(),
            0,
            0,
            0,
            dims,
            &mut gate,
        )?;
        let eval = snap.evaluate(TimestampNs(2_000));
        assert!(eval.reachable_but_security_useless);
        assert!(!eval.security_useful);
        assert!(!eval.is_evidence_claim);
        assert_eq!(eval.worst_state, DimensionState::Failed);

        // Past validity deadline -> stale dimensions flagged explicitly.
        let stale_eval = snap.evaluate(TimestampNs(20_000));
        assert_eq!(stale_eval.stale_dimensions.len(), 13);
        assert!(!stale_eval.security_useful);
        Ok(())
    }
}
