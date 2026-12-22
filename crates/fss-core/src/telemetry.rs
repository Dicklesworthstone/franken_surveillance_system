#![forbid(unsafe_code)]
//! Privacy-safe tracing, append-only security audit, multidimensional health telemetry,
//! and bounded-cardinality registered metrics (`DOC-044` / `fss-x4a.5.44`, Plan §26.1–§26.2).
//!
//! ## Architectural guarantees
//!
//! - **Strict plane separation:** operational traces, security audit records, health telemetry,
//!   and bounded metrics can NEVER upgrade canonical evidence claims and NEVER carry or grant
//!   ambient authority (`can_upgrade_evidence_claim() == false`, `grants_authority() == false`).
//! - **Privacy-before-emission:** secrets, bearer/API tokens, private keys, credentialed URLs,
//!   raw media headers, and raw prompt dumps are scrubbed or rejected fail-closed before emission.
//! - **Non-droppable security/terminal/coverage transitions:** sampling applies ONLY to routine
//!   spans; security decisions, authority denials, terminal state transitions, coverage losses,
//!   audit failures, and indeterminate effects are NEVER sampled away.
//! - **Fail-closed consequential audit:** append-only hash-chained audit records bind monotonic
//!   sequence, predecessor digest, correlation handles, principal, capability, action, outcome,
//!   and privacy/access transform. If the audit sink is unavailable or full, consequential
//!   operations fail closed (`TelemetryError::AuditWriteFailedFailClosed`).
//! - **Multidimensional health (13 normative dimensions):** stale dimensions explicitly report
//!   `HealthStatus::Stale`, and overall projections preserve worst/high-loss visibility so a
//!   reachable but security-useless camera cannot hide behind one green bit.
//! - **Bounded-cardinality metrics:** only registered low-cardinality dimension keys are admitted;
//!   high-cardinality raw identifiers (camera/event/frame/IP/email) are refused fail-closed.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use crate::{
    CanonicalEncoder, ContentDigest, KnowledgeState, ObligationId, OperationId, ProvenanceClass,
    RegionId, ResourcePressure, TimestampNs,
};

/// Registered digest domain for hash-chained append-only audit records
/// (`SCHEMA-DOMAIN-TELEMETRY-AUDIT-RECORD-001`).
pub const AUDIT_RECORD_DOMAIN: &str = "fss.telemetry.audit_record.v1";

/// Registered digest domain for multidimensional health snapshots
/// (`SCHEMA-DOMAIN-TELEMETRY-HEALTH-SNAPSHOT-001`).
pub const HEALTH_SNAPSHOT_DOMAIN: &str = "fss.telemetry.health_snapshot.v1";

/// Registered digest domain for bounded-cardinality metric snapshots
/// (`SCHEMA-DOMAIN-TELEMETRY-METRIC-SNAPSHOT-001`).
pub const METRIC_SNAPSHOT_DOMAIN: &str = "fss.telemetry.metric_snapshot.v1";

/// Maximum byte length of a correlation identifier or capability label.
pub const MAX_TELEMETRY_ID_BYTES: usize = 128;

/// Maximum byte length of a sanitized diagnostic/audit detail string.
pub const MAX_TELEMETRY_DETAIL_BYTES: usize = 256;

/// Maximum trace events retained in one bounded diagnostic ring.
pub const MAX_TRACE_RING_EVENTS: usize = 4_096;

/// Maximum audit records retained in one bounded in-memory audit log.
pub const MAX_AUDIT_LOG_RECORDS: usize = 16_384;

/// Maximum unique label-value series permitted per registered metric.
pub const MAX_METRIC_SERIES_PER_METRIC: usize = 256;

/// Maximum label pairs attached to one metric observation.
pub const MAX_LABELS_PER_METRIC: usize = 8;

/// Distinct observability plane (strictly separate from source evidence & effect authority).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TelemetryPlane {
    /// Structured spans and events for runtime diagnosis.
    OperationalTrace,
    /// Tamper-evident append-only security/accountability log.
    SecurityAudit,
    /// Multidimensional operational health snapshot.
    HealthTelemetry,
    /// Bounded-cardinality counters, gauges, and histograms.
    BoundedMetric,
}

impl TelemetryPlane {
    /// Telemetry can NEVER upgrade a canonical scene or evidence claim.
    #[must_use]
    pub const fn can_upgrade_evidence_claim(self) -> bool {
        false
    }

    /// Telemetry propagation carries identity only, NEVER ambient or effect authority.
    #[must_use]
    pub const fn grants_authority(self) -> bool {
        false
    }

    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::OperationalTrace => "plane.operational_trace",
            Self::SecurityAudit => "plane.security_audit",
            Self::HealthTelemetry => "plane.health_telemetry",
            Self::BoundedMetric => "plane.bounded_metric",
        }
    }
}

/// Privacy classification applied before any telemetry or audit emission.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TelemetryPrivacyClass {
    /// Non-sensitive operational telemetry safe for routine operator views.
    PublicOperational,
    /// Diagnostic metadata requiring internal operator visibility.
    InternalDiagnostic,
    /// Protected metadata requiring elevated role scope (redacted for lower roles).
    ProtectedMetadata,
    /// Restricted security/secret-access metadata (handle-only/withheld for non-auditors).
    RestrictedAudit,
}

impl TelemetryPrivacyClass {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::PublicOperational => "public_operational",
            Self::InternalDiagnostic => "internal_diagnostic",
            Self::ProtectedMetadata => "protected_metadata",
            Self::RestrictedAudit => "restricted_audit",
        }
    }

    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::PublicOperational => 1,
            Self::InternalDiagnostic => 2,
            Self::ProtectedMetadata => 3,
            Self::RestrictedAudit => 4,
        }
    }
}

/// Explicit access transform applied to a projected telemetry/audit field.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AccessTransform {
    /// Emitted in clear sanitized form within caller's authorized privacy scope.
    Clear,
    /// High-cardinality or sensitive detail replaced with an opaque content digest handle.
    HandleOnly,
    /// Redacted due to secret/media scrubbing or role privacy projection.
    Redacted,
    /// Intentionally withheld under role capability/privacy boundaries.
    Withheld,
}

impl AccessTransform {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::HandleOnly => "handle_only",
            Self::Redacted => "redacted",
            Self::Withheld => "withheld",
        }
    }

    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Clear => 1,
            Self::HandleOnly => 2,
            Self::Redacted => 3,
            Self::Withheld => 4,
        }
    }
}

/// Typed fail-closed error emitted by the telemetry, audit, health, and metric subsystem.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TelemetryError {
    /// An identifier or field was empty, exceeded hard byte bounds, or contained control chars.
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Machine-readable detail.
        detail: String,
    },
    /// Emission attempted to leak a secret, token, private key, raw media header, or raw prompt.
    ProhibitedContentLeak {
        /// Field where prohibited content was detected.
        field: &'static str,
        /// Stable pattern category (never echoes the leaked secret!).
        category: &'static str,
    },
    /// Consequential audit write failed (sink unavailable or capacity reached) — fail closed!
    AuditWriteFailedFailClosed {
        /// Machine-readable reason.
        reason: String,
    },
    /// Monotonic clock regression detected on append-only audit log.
    ClockRegression {
        /// Previous recorded timestamp.
        previous: TimestampNs,
        /// Attempted regressed timestamp.
        observed: TimestampNs,
    },
    /// Append-only audit chain failed digest or sequence verification (tamper detected).
    AuditChainCorrupt {
        /// Record sequence number where corruption occurred.
        sequence: u64,
        /// Failure detail.
        detail: String,
    },
    /// Non-droppable trace ring reached its hard ceiling (cannot drop security/terminal events).
    NonDroppableRingFull {
        /// Hard capacity limit.
        limit: usize,
    },
    /// Metric was not registered before observation.
    UnregisteredMetric {
        /// Metric name.
        name: String,
    },
    /// Duplicate metric registration with conflicting schema.
    DuplicateMetricRegistration {
        /// Metric name.
        name: String,
    },
    /// Attempted to attach an unregistered or high-cardinality label key to a metric.
    HighCardinalityLabelRefused {
        /// Metric name.
        metric: String,
        /// Offending label key.
        label_key: String,
    },
    /// Metric exceeded its registered bounded-cardinality series ceiling.
    MetricCardinalityExceeded {
        /// Metric name.
        metric: String,
        /// Maximum admitted series.
        limit: usize,
    },
    /// Invalid sampling ratio (must be `0..=1_000_000` ppm) or bound.
    InvalidPolicy(String),
}

impl fmt::Display for TelemetryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField { field, detail } => write!(f, "invalid field '{field}': {detail}"),
            Self::ProhibitedContentLeak { field, category } => write!(
                f,
                "prohibited content ({category}) blocked before emission in field '{field}'"
            ),
            Self::AuditWriteFailedFailClosed { reason } => {
                write!(f, "consequential audit write failed closed: {reason}")
            }
            Self::ClockRegression { previous, observed } => write!(
                f,
                "audit clock regression: observed {} < previous {}",
                observed.0, previous.0
            ),
            Self::AuditChainCorrupt { sequence, detail } => {
                write!(f, "audit chain corrupt at sequence {sequence}: {detail}")
            }
            Self::NonDroppableRingFull { limit } => {
                write!(f, "non-droppable trace ring reached hard bound {limit}")
            }
            Self::UnregisteredMetric { name } => write!(f, "unregistered metric '{name}'"),
            Self::DuplicateMetricRegistration { name } => {
                write!(f, "duplicate metric registration '{name}'")
            }
            Self::HighCardinalityLabelRefused { metric, label_key } => write!(
                f,
                "high-cardinality or unregistered label '{label_key}' refused for metric '{metric}'"
            ),
            Self::MetricCardinalityExceeded { metric, limit } => {
                write!(f, "metric '{metric}' exceeded bounded cardinality {limit}")
            }
            Self::InvalidPolicy(msg) => write!(f, "invalid telemetry policy: {msg}"),
        }
    }
}

impl std::error::Error for TelemetryError {}

/// Prohibited secret/media/prompt patterns detected before emission (never echoed back in errors).
const PROHIBITED_SUBSTRINGS: &[(&str, &str)] = &[
    ("bearer ", "auth_bearer_token"),
    ("authorization:", "auth_header"),
    ("sk-", "api_secret_key"),
    ("ghp_", "github_pat_token"),
    ("xoxb-", "slack_bot_token"),
    ("akia", "cloud_access_key"),
    ("-----begin ", "pem_private_key"),
    ("password=", "inline_password"),
    ("passwd=", "inline_password"),
    ("secret=", "inline_secret"),
    ("api_key=", "inline_api_key"),
    ("token=", "inline_token"),
    ("data:image/", "raw_media_data_uri"),
    ("data:audio/", "raw_media_data_uri"),
    ("data:video/", "raw_media_data_uri"),
    ("raw_prompt:", "raw_prompt_dump"),
];

/// Validates that `text` is free of raw secrets, credentialed URIs, raw media headers,
/// control bytes, and oversized payloads. Never echoes the offending text in errors.
pub fn validate_privacy_safe_text(
    field: &'static str,
    text: &str,
    max_bytes: usize,
) -> Result<(), TelemetryError> {
    if text.len() > max_bytes {
        return Err(TelemetryError::InvalidField {
            field,
            detail: format!("length {} exceeds max {max_bytes} bytes", text.len()),
        });
    }
    if text.chars().any(|c| c.is_control() && c != '\n') {
        return Err(TelemetryError::InvalidField {
            field,
            detail: "control characters prohibited in telemetry text".to_owned(),
        });
    }
    let lower = text.to_ascii_lowercase();
    for &(needle, category) in PROHIBITED_SUBSTRINGS {
        if lower.contains(needle) {
            return Err(TelemetryError::ProhibitedContentLeak { field, category });
        }
    }
    // Block embedded credentials (`user:pass@` or `token@`) in ANY URI authority.
    let mut search_from = 0_usize;
    while let Some(rel) = lower[search_from..].find("://") {
        let after_start = search_from + rel + 3;
        let after = &lower[after_start..];
        let authority_end = after
            .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace())
            .unwrap_or(after.len());
        let authority = &after[..authority_end];
        if authority.find('@').is_some_and(|at| at > 0) {
            return Err(TelemetryError::ProhibitedContentLeak {
                field,
                category: "credentialed_uri",
            });
        }
        search_from = after_start;
    }
    // Block raw JPEG / PNG / fMP4 binary magic sequences masquerading as text.
    let bytes = text.as_bytes();
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) || bytes.starts_with(b"\x89PNG") {
        return Err(TelemetryError::ProhibitedContentLeak {
            field,
            category: "raw_media_magic",
        });
    }
    Ok(())
}

/// Validates a non-empty bounded telemetry identifier (no secrets or whitespace/control chars).
fn validate_id(field: &'static str, value: &str) -> Result<(), TelemetryError> {
    if value.trim().is_empty() {
        return Err(TelemetryError::InvalidField {
            field,
            detail: "must be non-empty".to_owned(),
        });
    }
    validate_privacy_safe_text(field, value, MAX_TELEMETRY_ID_BYTES)
}

/// Scrubbing policy applied when prohibited content is encountered in diagnostic attributes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScrubMode {
    /// Fail closed immediately with `TelemetryError::ProhibitedContentLeak`.
    FailClosed,
    /// Replace prohibited value with an opaque `ContentDigest` handle and mark `AccessTransform::Redacted`.
    RedactToHandle,
}

/// Sanitizes an arbitrary attribute string according to `mode`, returning `(safe_text, transform)`.
pub fn sanitize_attribute(
    field: &'static str,
    raw: &str,
    mode: ScrubMode,
) -> Result<(String, AccessTransform), TelemetryError> {
    match validate_privacy_safe_text(field, raw, MAX_TELEMETRY_DETAIL_BYTES) {
        Ok(()) => Ok((raw.to_owned(), AccessTransform::Clear)),
        Err(TelemetryError::ProhibitedContentLeak { category, .. })
            if mode == ScrubMode::RedactToHandle =>
        {
            let handle = ContentDigest::sha256(raw.as_bytes());
            Ok((
                format!("[REDACTED:{category}:handle={handle}]"),
                AccessTransform::Redacted,
            ))
        }
        Err(err) => Err(err),
    }
}

/// Identity-only correlation context propagated across spans, audit entries, health snapshots,
/// and proofs. Explicitly carries ZERO credentials or ambient authority (`grants_authority() == false`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CorrelationContext {
    /// Distributed trace identifier.
    pub trace_id: String,
    /// Current span identifier.
    pub span_id: String,
    /// Optional parent span identifier.
    pub parent_span_id: Option<String>,
    /// Optional mission identifier.
    pub mission_id: Option<String>,
    /// Optional agent session identifier.
    pub session_id: Option<String>,
    /// Optional workspace identifier.
    pub workspace_id: Option<String>,
    /// Optional request identifier.
    pub request_id: Option<String>,
    /// Optional owning region identity (identity only; never grants region authority!).
    pub region_id: Option<RegionId>,
    /// Optional opaque subject handle digest (high-cardinality subjects never stored raw).
    pub subject_handle: Option<ContentDigest>,
    /// Optional source capture session identifier.
    pub source_session_id: Option<String>,
    /// Optional canonical `EvidenceDeltaBatch` anchor digest.
    pub evidence_batch_digest: Option<ContentDigest>,
    /// Optional prepared plan digest.
    pub plan_digest: Option<ContentDigest>,
    /// Optional effect operation identifier.
    pub effect_operation_id: Option<OperationId>,
    /// Optional tracked obligation identifier.
    pub obligation_id: Option<ObligationId>,
    /// Optional retained proof bundle digest.
    pub proof_bundle_digest: Option<ContentDigest>,
}

impl CorrelationContext {
    /// Creates a minimal validated correlation context bound to `trace_id` and `span_id`.
    pub fn new(
        trace_id: impl Into<String>,
        span_id: impl Into<String>,
    ) -> Result<Self, TelemetryError> {
        let ctx = Self {
            trace_id: trace_id.into(),
            span_id: span_id.into(),
            parent_span_id: None,
            mission_id: None,
            session_id: None,
            workspace_id: None,
            request_id: None,
            region_id: None,
            subject_handle: None,
            source_session_id: None,
            evidence_batch_digest: None,
            plan_digest: None,
            effect_operation_id: None,
            obligation_id: None,
            proof_bundle_digest: None,
        };
        ctx.validate()?;
        Ok(ctx)
    }

    /// Derives a child span preserving correlation identity without minting any authority.
    pub fn child_span(&self, child_span_id: impl Into<String>) -> Result<Self, TelemetryError> {
        let mut child = self.clone();
        child.parent_span_id = Some(self.span_id.clone());
        child.span_id = child_span_id.into();
        child.validate()?;
        Ok(child)
    }

    /// Explicitly false: correlation propagation NEVER confers ambient or effect authority.
    #[must_use]
    pub const fn grants_authority(&self) -> bool {
        false
    }

    /// Validates all string identifiers for bounds and secret/media cleanliness.
    pub fn validate(&self) -> Result<(), TelemetryError> {
        validate_id("trace_id", &self.trace_id)?;
        validate_id("span_id", &self.span_id)?;
        if let Some(ref v) = self.parent_span_id {
            validate_id("parent_span_id", v)?;
        }
        if let Some(ref v) = self.mission_id {
            validate_id("mission_id", v)?;
        }
        if let Some(ref v) = self.session_id {
            validate_id("session_id", v)?;
        }
        if let Some(ref v) = self.workspace_id {
            validate_id("workspace_id", v)?;
        }
        if let Some(ref v) = self.request_id {
            validate_id("request_id", v)?;
        }
        if let Some(ref v) = self.source_session_id {
            validate_id("source_session_id", v)?;
        }
        Ok(())
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.trace_id);
        enc.text(&self.span_id);
        encode_opt_text(enc, self.parent_span_id.as_deref());
        encode_opt_text(enc, self.mission_id.as_deref());
        encode_opt_text(enc, self.session_id.as_deref());
        encode_opt_text(enc, self.workspace_id.as_deref());
        encode_opt_text(enc, self.request_id.as_deref());
        encode_opt_text(enc, self.region_id.as_ref().map(RegionId::as_str));
        encode_opt_digest(enc, self.subject_handle);
        encode_opt_text(enc, self.source_session_id.as_deref());
        encode_opt_digest(enc, self.evidence_batch_digest);
        encode_opt_digest(enc, self.plan_digest);
        encode_opt_text(
            enc,
            self.effect_operation_id.as_ref().map(OperationId::as_str),
        );
        encode_opt_text(enc, self.obligation_id.as_ref().map(ObligationId::as_str));
        encode_opt_digest(enc, self.proof_bundle_digest);
    }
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

fn encode_opt_digest(enc: &mut CanonicalEncoder, val: Option<ContentDigest>) {
    match val {
        Some(d) => {
            enc.bool(true);
            enc.digest(d);
        }
        None => enc.bool(false),
    }
}

// ============================================================================
// 1. Privacy-Safe Bounded Trace Ring with Non-Droppable Security/Terminal/Coverage Classes
// ============================================================================

/// Semantic class of a structured trace event.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TraceEventClass {
    /// Non-droppable: security or authority decision.
    SecurityDecision,
    /// Non-droppable: terminal lifecycle/plan/region/effect transition.
    TerminalTransition,
    /// Non-droppable: coverage gain/loss/gap transition.
    CoverageTransition,
    /// Non-droppable: capability or privacy denial.
    AuthorityDenial,
    /// Non-droppable: audit sink or integrity failure.
    AuditFailure,
    /// Non-droppable: ambiguous/indeterminate effect boundary.
    IndeterminateEffect,
    /// Sampleable: routine operational span.
    RoutineSpan,
    /// Sampleable: diagnostic detail step.
    DiagnosticStep,
    /// Sampleable: periodic liveness heartbeat.
    PeriodicHeartbeat,
}

impl TraceEventClass {
    /// True iff sampling and ring eviction may NEVER drop this event class.
    #[must_use]
    pub const fn is_non_droppable(self) -> bool {
        matches!(
            self,
            Self::SecurityDecision
                | Self::TerminalTransition
                | Self::CoverageTransition
                | Self::AuthorityDenial
                | Self::AuditFailure
                | Self::IndeterminateEffect
        )
    }

    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::SecurityDecision => "trace.security_decision",
            Self::TerminalTransition => "trace.terminal_transition",
            Self::CoverageTransition => "trace.coverage_transition",
            Self::AuthorityDenial => "trace.authority_denial",
            Self::AuditFailure => "trace.audit_failure",
            Self::IndeterminateEffect => "trace.indeterminate_effect",
            Self::RoutineSpan => "trace.routine_span",
            Self::DiagnosticStep => "trace.diagnostic_step",
            Self::PeriodicHeartbeat => "trace.periodic_heartbeat",
        }
    }
}

/// One privacy-validated structured trace event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceEvent {
    /// Monotonic event sequence.
    pub sequence: u64,
    /// Caller timestamp.
    pub timestamp: TimestampNs,
    /// Stable event code (e.g. `"EVT-TRACE-COVERAGE-LOSS-001"`).
    pub event_id: String,
    /// Event class (determines sampling & eviction immunity).
    pub class: TraceEventClass,
    /// Privacy class of this event.
    pub privacy_class: TelemetryPrivacyClass,
    /// Access transform applied before emission.
    pub access_transform: AccessTransform,
    /// Identity-only correlation context.
    pub correlation: CorrelationContext,
    /// Sanitized bounded message.
    pub message: String,
}

/// Deterministic privacy-safe trace collector with bounded ring buffer and guaranteed
/// retention of all non-droppable security, terminal, and coverage transitions.
#[derive(Clone, Debug)]
pub struct PrivacySafeTracer {
    routine_sample_ppm: u32,
    max_ring_events: usize,
    scrub_mode: ScrubMode,
    next_sequence: u64,
    non_droppable: Vec<TraceEvent>,
    sampleable_ring: VecDeque<TraceEvent>,
    sampled_out_routine_count: u64,
    evicted_routine_count: u64,
}

impl PrivacySafeTracer {
    /// Creates a bounded tracer with deterministic routine sampling rate (`0..=1_000_000` ppm).
    /// Even at `routine_sample_ppm == 0`, ALL non-droppable classes are retained 100%.
    pub fn new(
        routine_sample_ppm: u32,
        max_ring_events: usize,
        scrub_mode: ScrubMode,
    ) -> Result<Self, TelemetryError> {
        if routine_sample_ppm > 1_000_000 {
            return Err(TelemetryError::InvalidPolicy(
                "routine_sample_ppm must be <= 1_000_000".to_owned(),
            ));
        }
        if max_ring_events == 0 || max_ring_events > MAX_TRACE_RING_EVENTS {
            return Err(TelemetryError::InvalidPolicy(format!(
                "max_ring_events must be in 1..={MAX_TRACE_RING_EVENTS}"
            )));
        }
        Ok(Self {
            routine_sample_ppm,
            max_ring_events,
            scrub_mode,
            next_sequence: 1,
            non_droppable: Vec::new(),
            sampleable_ring: VecDeque::new(),
            sampled_out_routine_count: 0,
            evicted_routine_count: 0,
        })
    }

    /// Emits a structured trace event after privacy classification & scrubbing.
    /// Returns `Ok(true)` if retained, `Ok(false)` if deterministically sampled out (routine only).
    #[allow(clippy::too_many_arguments)]
    pub fn emit(
        &mut self,
        timestamp: TimestampNs,
        event_id: &str,
        class: TraceEventClass,
        privacy_class: TelemetryPrivacyClass,
        correlation: CorrelationContext,
        raw_message: &str,
    ) -> Result<bool, TelemetryError> {
        validate_id("event_id", event_id)?;
        correlation.validate()?;
        let (message, access_transform) =
            sanitize_attribute("trace_message", raw_message, self.scrub_mode)?;

        if !class.is_non_droppable() && !self.should_sample_routine(&correlation, event_id) {
            self.sampled_out_routine_count = self.sampled_out_routine_count.saturating_add(1);
            return Ok(false);
        }

        let seq = self.next_sequence;
        let event = TraceEvent {
            sequence: seq,
            timestamp,
            event_id: event_id.to_owned(),
            class,
            privacy_class,
            access_transform,
            correlation,
            message,
        };

        if class.is_non_droppable() {
            if self.non_droppable.len() >= self.max_ring_events {
                return Err(TelemetryError::NonDroppableRingFull {
                    limit: self.max_ring_events,
                });
            }
            // Evict oldest routine event first if combined capacity reached.
            if self.non_droppable.len() + self.sampleable_ring.len() >= self.max_ring_events
                && self.sampleable_ring.pop_front().is_some()
            {
                self.evicted_routine_count = self.evicted_routine_count.saturating_add(1);
            }
            self.non_droppable.push(event);
        } else {
            if self.non_droppable.len() >= self.max_ring_events {
                // Non-droppable events occupy full ring; evict routine rather than failing routine.
                self.evicted_routine_count = self.evicted_routine_count.saturating_add(1);
                return Ok(false);
            }
            while self.non_droppable.len() + self.sampleable_ring.len() >= self.max_ring_events {
                if self.sampleable_ring.pop_front().is_some() {
                    self.evicted_routine_count = self.evicted_routine_count.saturating_add(1);
                } else {
                    break;
                }
            }
            self.sampleable_ring.push_back(event);
        }

        self.next_sequence = self.next_sequence.saturating_add(1);
        Ok(true)
    }

    fn should_sample_routine(&self, corr: &CorrelationContext, event_id: &str) -> bool {
        if self.routine_sample_ppm == 0 {
            return false;
        }
        if self.routine_sample_ppm >= 1_000_000 {
            return true;
        }
        let mut enc = CanonicalEncoder::new();
        enc.text(&corr.trace_id);
        enc.text(&corr.span_id);
        enc.text(event_id);
        let d = ContentDigest::sha256(&enc.finish());
        let b = d.bytes();
        let sample_val = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) % 1_000_000;
        sample_val < self.routine_sample_ppm
    }

    /// Retained non-droppable security/terminal/coverage events.
    #[must_use]
    pub fn non_droppable_events(&self) -> &[TraceEvent] {
        &self.non_droppable
    }

    /// Retained routine sampleable events.
    #[must_use]
    pub fn sampleable_events(&self) -> &VecDeque<TraceEvent> {
        &self.sampleable_ring
    }

    /// Count of routine events dropped by deterministic sampling.
    #[must_use]
    pub const fn sampled_out_routine_count(&self) -> u64 {
        self.sampled_out_routine_count
    }

    /// Count of routine events evicted due to ring ceiling.
    #[must_use]
    pub const fn evicted_routine_count(&self) -> u64 {
        self.evicted_routine_count
    }
}

// ============================================================================
// 2. Hash-Chained Append-Only Security Audit Log with Fail-Closed Consequential Gate
// ============================================================================

/// Audited accountability action categories from `DOC-044`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AuditActionKind {
    /// Authority or capability verification check.
    AuthorityCheck,
    /// Capability grant or revocation.
    CapabilityGrantOrRevoke,
    /// Secret access metadata (handle/key ID only; NEVER secret bytes!).
    SecretAccessMetadata,
    /// Immutable policy generation activation or rollback.
    PolicyGenerationActivation,
    /// Immutable config generation activation or migration.
    ConfigGenerationActivation,
    /// Immutable model generation activation, rollback, or revocation.
    ModelGenerationActivation,
    /// Immutable device/adapter generation activation.
    DeviceGenerationActivation,
    /// Authorized evidence read or hydration.
    EvidenceRead,
    /// Authorized evidence export.
    EvidenceExport,
    /// Authorized privacy/retention deletion.
    EvidenceDelete,
    /// External effect prepare/commit/cancel/reconcile.
    ExternalEffect,
    /// Explicit authority or privacy denial.
    AccessDenial,
    /// Two-phase repair plan or apply.
    RepairAction,
    /// Local qualification or release publication action.
    ReleaseAction,
}

impl AuditActionKind {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::AuthorityCheck => "audit.authority_check",
            Self::CapabilityGrantOrRevoke => "audit.capability_grant_or_revoke",
            Self::SecretAccessMetadata => "audit.secret_access_metadata",
            Self::PolicyGenerationActivation => "audit.policy_generation_activation",
            Self::ConfigGenerationActivation => "audit.config_generation_activation",
            Self::ModelGenerationActivation => "audit.model_generation_activation",
            Self::DeviceGenerationActivation => "audit.device_generation_activation",
            Self::EvidenceRead => "audit.evidence_read",
            Self::EvidenceExport => "audit.evidence_export",
            Self::EvidenceDelete => "audit.evidence_delete",
            Self::ExternalEffect => "audit.external_effect",
            Self::AccessDenial => "audit.access_denial",
            Self::RepairAction => "audit.repair_action",
            Self::ReleaseAction => "audit.release_action",
        }
    }

    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::AuthorityCheck => 1,
            Self::CapabilityGrantOrRevoke => 2,
            Self::SecretAccessMetadata => 3,
            Self::PolicyGenerationActivation => 4,
            Self::ConfigGenerationActivation => 5,
            Self::ModelGenerationActivation => 6,
            Self::DeviceGenerationActivation => 7,
            Self::EvidenceRead => 8,
            Self::EvidenceExport => 9,
            Self::EvidenceDelete => 10,
            Self::ExternalEffect => 11,
            Self::AccessDenial => 12,
            Self::RepairAction => 13,
            Self::ReleaseAction => 14,
        }
    }
}

/// Typed outcome recorded on an audit entry.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AuditOutcome {
    /// Operation permitted and completed.
    Allowed,
    /// Operation refused by authority, capability, or privacy boundary.
    Denied,
    /// Operation failed deterministically.
    Failed,
    /// External effect outcome is indeterminate and requires reconciliation.
    Indeterminate,
    /// Operation cancelled cleanly during request -> drain -> finalize.
    Cancelled,
}

impl AuditOutcome {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Allowed => 1,
            Self::Denied => 2,
            Self::Failed => 3,
            Self::Indeterminate => 4,
            Self::Cancelled => 5,
        }
    }
}

/// Sink health controlling fail-closed consequential audit enforcement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuditSinkState {
    /// Audit sink is healthy and accepting append-only writes.
    Healthy,
    /// Audit sink is unavailable (e.g. disk full, I/O fault, sealed read-only).
    Unavailable {
        /// Secret-free diagnostic reason.
        reason: String,
    },
}

/// Input parameters for appending one hash-chained audit record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditAppendParams {
    /// Monotonic caller timestamp.
    pub recorded_at: TimestampNs,
    /// Identity-only correlation context.
    pub correlation: CorrelationContext,
    /// Acting principal label.
    pub principal: String,
    /// Evaluated capability identifier.
    pub capability: String,
    /// Audited action category.
    pub action: AuditActionKind,
    /// Typed action outcome.
    pub outcome: AuditOutcome,
    /// Opaque content digest of the target resource (never raw secrets/media).
    pub target_digest: ContentDigest,
    /// Privacy classification governing role projection.
    pub privacy_class: TelemetryPrivacyClass,
    /// Sanitized secret-free summary detail.
    pub detail: String,
}

/// Immutable, hash-chained append-only audit record (`SCHEMA-DOMAIN-TELEMETRY-AUDIT-RECORD-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditRecord {
    /// One-based strictly monotonic sequence number.
    pub sequence: u64,
    /// Digest of the preceding record (genesis digest for sequence 1).
    pub prev_digest: ContentDigest,
    /// Monotonic caller timestamp.
    pub recorded_at: TimestampNs,
    /// Identity-only correlation context.
    pub correlation: CorrelationContext,
    /// Acting principal label.
    pub principal: String,
    /// Evaluated capability identifier.
    pub capability: String,
    /// Audited action category.
    pub action: AuditActionKind,
    /// Typed outcome.
    pub outcome: AuditOutcome,
    /// Opaque target resource digest.
    pub target_digest: ContentDigest,
    /// Privacy class of this record.
    pub privacy_class: TelemetryPrivacyClass,
    /// Access transform applied on emission or role projection.
    pub access_transform: AccessTransform,
    /// Sanitized bounded detail string.
    pub detail: String,
    /// Canonical hash binding `(domain, sequence, prev_digest, ...)` — tamper-evident.
    pub record_digest: ContentDigest,
}

impl AuditRecord {
    /// Computes the canonical digest for this record under `AUDIT_RECORD_DOMAIN`.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(AUDIT_RECORD_DOMAIN);
        enc.u64(self.sequence);
        enc.digest(self.prev_digest);
        enc.i128(self.recorded_at.0);
        self.correlation.encode_into(&mut enc);
        enc.text(&self.principal);
        enc.text(&self.capability);
        enc.u8(self.action.tag());
        enc.u8(self.outcome.tag());
        enc.digest(self.target_digest);
        enc.u8(self.privacy_class.tag());
        enc.u8(self.access_transform.tag());
        enc.text(&self.detail);
        ContentDigest::sha256(&enc.finish())
    }

    /// Projects this audit record for a caller whose maximum authorized privacy class is
    /// `max_allowed_privacy`. Records above that class have sensitive fields redacted/withheld
    /// explicitly without leaking hidden resource details.
    #[must_use]
    pub fn project_for_privacy(&self, max_allowed_privacy: TelemetryPrivacyClass) -> Self {
        if self.privacy_class <= max_allowed_privacy {
            return self.clone();
        }
        let mut projected = self.clone();
        projected.access_transform = AccessTransform::Withheld;
        projected.principal = "[WITHHELD]".to_owned();
        projected.detail = format!(
            "[WITHHELD:privacy_class={}]",
            self.privacy_class.stable_id()
        );
        projected
    }
}

/// Deterministic append-only hash-chained security audit log.
#[derive(Clone, Debug)]
pub struct AppendOnlyAuditLog {
    max_records: usize,
    sink_state: AuditSinkState,
    records: Vec<AuditRecord>,
    last_timestamp: Option<TimestampNs>,
}

impl AppendOnlyAuditLog {
    /// Genesis predecessor digest for sequence 1.
    #[must_use]
    pub fn genesis_digest() -> ContentDigest {
        ContentDigest::sha256(b"telemetry-audit-chain-genesis-v1")
    }

    /// Creates a healthy empty append-only audit log with hard capacity bound `max_records`.
    pub fn new(max_records: usize) -> Result<Self, TelemetryError> {
        if max_records == 0 || max_records > MAX_AUDIT_LOG_RECORDS {
            return Err(TelemetryError::InvalidPolicy(format!(
                "max_records must be in 1..={MAX_AUDIT_LOG_RECORDS}"
            )));
        }
        Ok(Self {
            max_records,
            sink_state: AuditSinkState::Healthy,
            records: Vec::new(),
            last_timestamp: None,
        })
    }

    /// Transitions audit sink health (used to test/handle disk-full or I/O-fault fail-closed behavior).
    pub fn set_sink_state(&mut self, state: AuditSinkState) {
        self.sink_state = state;
    }

    /// Current audit sink state.
    #[must_use]
    pub fn sink_state(&self) -> &AuditSinkState {
        &self.sink_state
    }

    /// Appends a consequential audit record; fails closed if the sink is unavailable, full,
    /// clock-regressed, or if any field attempts to leak secrets/raw media.
    pub fn append_consequential(
        &mut self,
        params: AuditAppendParams,
    ) -> Result<AuditRecord, TelemetryError> {
        if let AuditSinkState::Unavailable { ref reason } = self.sink_state {
            return Err(TelemetryError::AuditWriteFailedFailClosed {
                reason: format!("audit sink unavailable: {reason}"),
            });
        }
        if self.records.len() >= self.max_records {
            return Err(TelemetryError::AuditWriteFailedFailClosed {
                reason: format!("audit log capacity {} exhausted", self.max_records),
            });
        }
        if let Some(prev_ts) = self.last_timestamp
            && params.recorded_at < prev_ts
        {
            return Err(TelemetryError::ClockRegression {
                previous: prev_ts,
                observed: params.recorded_at,
            });
        }
        params.correlation.validate()?;
        validate_id("principal", &params.principal)?;
        validate_id("capability", &params.capability)?;
        validate_privacy_safe_text("audit_detail", &params.detail, MAX_TELEMETRY_DETAIL_BYTES)?;

        let sequence = (self.records.len() as u64) + 1;
        let prev_digest = self
            .records
            .last()
            .map_or_else(Self::genesis_digest, |r| r.record_digest);
        let access_transform = if params.action == AuditActionKind::SecretAccessMetadata {
            AccessTransform::HandleOnly
        } else {
            AccessTransform::Clear
        };
        let mut record = AuditRecord {
            sequence,
            prev_digest,
            recorded_at: params.recorded_at,
            correlation: params.correlation,
            principal: params.principal,
            capability: params.capability,
            action: params.action,
            outcome: params.outcome,
            target_digest: params.target_digest,
            privacy_class: params.privacy_class,
            access_transform,
            detail: params.detail,
            record_digest: Self::genesis_digest(),
        };
        record.record_digest = record.compute_digest();
        self.records.push(record.clone());
        self.last_timestamp = Some(params.recorded_at);
        Ok(record)
    }

    /// Immutable slice of all recorded entries.
    #[must_use]
    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    /// Current head digest of the append-only chain.
    #[must_use]
    pub fn head_digest(&self) -> ContentDigest {
        self.records
            .last()
            .map_or_else(Self::genesis_digest, |r| r.record_digest)
    }

    /// Verifies sequence monotonicity, timestamp monotonicity, predecessor hash-chaining,
    /// and canonical record digest integrity over every entry in `records`.
    pub fn verify_chain(records: &[AuditRecord]) -> Result<ContentDigest, TelemetryError> {
        let mut expected_prev = Self::genesis_digest();
        let mut prev_ts: Option<TimestampNs> = None;
        for (idx, rec) in records.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if rec.sequence != expected_seq {
                return Err(TelemetryError::AuditChainCorrupt {
                    sequence: rec.sequence,
                    detail: format!(
                        "expected sequence {expected_seq}, observed {}",
                        rec.sequence
                    ),
                });
            }
            if rec.prev_digest != expected_prev {
                return Err(TelemetryError::AuditChainCorrupt {
                    sequence: rec.sequence,
                    detail: "predecessor hash-chain link broken".to_owned(),
                });
            }
            if let Some(last_ts) = prev_ts
                && rec.recorded_at < last_ts
            {
                return Err(TelemetryError::AuditChainCorrupt {
                    sequence: rec.sequence,
                    detail: "timestamp regressed inside audit chain".to_owned(),
                });
            }
            let recomputed = rec.compute_digest();
            if recomputed != rec.record_digest {
                return Err(TelemetryError::AuditChainCorrupt {
                    sequence: rec.sequence,
                    detail: "record digest mismatch (tampering detected)".to_owned(),
                });
            }
            expected_prev = rec.record_digest;
            prev_ts = Some(rec.recorded_at);
        }
        Ok(expected_prev)
    }

    /// Projects all entries through `max_allowed_privacy`.
    #[must_use]
    pub fn project_for_privacy(
        &self,
        max_allowed_privacy: TelemetryPrivacyClass,
    ) -> Vec<AuditRecord> {
        self.records
            .iter()
            .map(|r| r.project_for_privacy(max_allowed_privacy))
            .collect()
    }
}

// ============================================================================
// 3. Multidimensional Health Telemetry (13 Normative Dimensions, §26.2)
// ============================================================================

/// The 13 normative multidimensional health axes from Plan §26.2.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HealthDimension {
    /// Device network reachability and authentication state.
    DeviceReachabilityAuth,
    /// Packet continuity, gaps, and keyframe cadence.
    PacketContinuityKeyframe,
    /// Clock discipline and capture timestamp quality.
    TimestampQuality,
    /// Optical usefulness, obstruction, blur, glare, and exposure.
    ImageUsefulnessObstruction,
    /// Vendor adapter compatibility confidence and drift status.
    AdapterCompatibility,
    /// Camera calibration freshness and privacy mask validity.
    CalibrationMaskValidity,
    /// Pure-Rust model runtime readiness and active generation.
    ModelRuntimeReadiness,
    /// Queue depth pressure and degraded scheduling mode.
    QueuePressureDegradation,
    /// Local storage durability and free space headroom.
    LocalDurabilitySpace,
    /// Remote archive replication and retrievability obligations.
    RemoteArchiveObligations,
    /// Alert delivery channel qualification status.
    AlertChannelQualification,
    /// Privacy and deletion closure obligations.
    PrivacyDeletionObligations,
    /// Policy, config, and schema compatibility matrix.
    PolicySchemaCompatibility,
}

impl HealthDimension {
    /// Complete ordered list of all 13 normative dimensions.
    pub const ALL: [Self; 13] = [
        Self::DeviceReachabilityAuth,
        Self::PacketContinuityKeyframe,
        Self::TimestampQuality,
        Self::ImageUsefulnessObstruction,
        Self::AdapterCompatibility,
        Self::CalibrationMaskValidity,
        Self::ModelRuntimeReadiness,
        Self::QueuePressureDegradation,
        Self::LocalDurabilitySpace,
        Self::RemoteArchiveObligations,
        Self::AlertChannelQualification,
        Self::PrivacyDeletionObligations,
        Self::PolicySchemaCompatibility,
    ];

    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::DeviceReachabilityAuth => "health.device_reachability_auth",
            Self::PacketContinuityKeyframe => "health.packet_continuity_keyframe",
            Self::TimestampQuality => "health.timestamp_quality",
            Self::ImageUsefulnessObstruction => "health.image_usefulness_obstruction",
            Self::AdapterCompatibility => "health.adapter_compatibility",
            Self::CalibrationMaskValidity => "health.calibration_mask_validity",
            Self::ModelRuntimeReadiness => "health.model_runtime_readiness",
            Self::QueuePressureDegradation => "health.queue_pressure_degradation",
            Self::LocalDurabilitySpace => "health.local_durability_space",
            Self::RemoteArchiveObligations => "health.remote_archive_obligations",
            Self::AlertChannelQualification => "health.alert_channel_qualification",
            Self::PrivacyDeletionObligations => "health.privacy_deletion_obligations",
            Self::PolicySchemaCompatibility => "health.policy_schema_compatibility",
        }
    }

    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::DeviceReachabilityAuth => 1,
            Self::PacketContinuityKeyframe => 2,
            Self::TimestampQuality => 3,
            Self::ImageUsefulnessObstruction => 4,
            Self::AdapterCompatibility => 5,
            Self::CalibrationMaskValidity => 6,
            Self::ModelRuntimeReadiness => 7,
            Self::QueuePressureDegradation => 8,
            Self::LocalDurabilitySpace => 9,
            Self::RemoteArchiveObligations => 10,
            Self::AlertChannelQualification => 11,
            Self::PrivacyDeletionObligations => 12,
            Self::PolicySchemaCompatibility => 13,
        }
    }
}

/// Typed operational status of one health dimension (ordered by severity).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HealthStatus {
    /// Dimension is fresh and meeting operational targets.
    Healthy,
    /// Dimension is operating in an explicit degraded/shed mode.
    Degraded,
    /// Dimension observation has expired past `valid_until` — NEVER reported as `Healthy`.
    Stale,
    /// Dimension state is unknown due to missing telemetry.
    Unknown,
    /// Dimension is impaired (e.g. reachable camera that is obstructed/security-useless).
    Impaired,
    /// Dimension is unavailable or failed closed.
    Unavailable,
}

impl HealthStatus {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Healthy => 1,
            Self::Degraded => 2,
            Self::Stale => 3,
            Self::Unknown => 4,
            Self::Impaired => 5,
            Self::Unavailable => 6,
        }
    }
}

/// One typed reading along a single health dimension.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HealthDimensionReading {
    /// Health axis.
    pub dimension: HealthDimension,
    /// Operational status at `observed_at`.
    pub status: HealthStatus,
    /// Orthogonal epistemic knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class.
    pub provenance: ProvenanceClass,
    /// Resource pressure observed on this axis.
    pub pressure: ResourcePressure,
    /// Timestamp when observed.
    pub observed_at: TimestampNs,
    /// Expiration horizon after which status MUST project as `HealthStatus::Stale`.
    pub valid_until: TimestampNs,
    /// Optional opaque evidence handle digest.
    pub evidence_handle: Option<ContentDigest>,
    /// Optional secret-free degradation note.
    pub degradation_reason: Option<String>,
}

impl HealthDimensionReading {
    /// Evaluates the effective status at `eval_now`: expired readings ALWAYS become `Stale`.
    #[must_use]
    pub fn effective_status(&self, eval_now: TimestampNs) -> HealthStatus {
        if eval_now > self.valid_until {
            HealthStatus::Stale.max(self.status)
        } else {
            self.status
        }
    }
}

/// Sealed multidimensional health snapshot (`SCHEMA-DOMAIN-TELEMETRY-HEALTH-SNAPSHOT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultidimensionalHealthSnapshot {
    /// Evaluation timestamp used to check staleness across all dimensions.
    pub evaluated_at: TimestampNs,
    /// Identity-only correlation context.
    pub correlation: CorrelationContext,
    /// Per-dimension readings (ordered by `HealthDimension`).
    pub dimensions: BTreeMap<HealthDimension, HealthDimensionReading>,
    /// Worst-case effective status across all observed dimensions (never hides impairment!).
    pub worst_status: HealthStatus,
    /// Explicit list of dimensions currently degraded, stale, unknown, impaired, or unavailable.
    pub non_healthy_dimensions: Vec<HealthDimension>,
    /// Canonical digest under `HEALTH_SNAPSHOT_DOMAIN`.
    pub snapshot_digest: ContentDigest,
}

impl MultidimensionalHealthSnapshot {
    /// Evaluates and seals a multidimensional health snapshot at `evaluated_at`.
    /// Any omitted normative dimension is surfaced explicitly as `HealthStatus::Unknown`
    /// rather than silently assumed healthy.
    pub fn evaluate_and_seal(
        evaluated_at: TimestampNs,
        correlation: CorrelationContext,
        readings: Vec<HealthDimensionReading>,
    ) -> Result<Self, TelemetryError> {
        correlation.validate()?;
        let mut dimensions = BTreeMap::new();
        for mut r in readings {
            if r.valid_until < r.observed_at {
                return Err(TelemetryError::InvalidField {
                    field: "valid_until",
                    detail: "valid_until cannot precede observed_at".to_owned(),
                });
            }
            if dimensions.contains_key(&r.dimension) {
                return Err(TelemetryError::InvalidField {
                    field: "readings",
                    detail: format!(
                        "duplicate reading for health dimension '{}'",
                        r.dimension.stable_id()
                    ),
                });
            }
            if let Some(ref reason) = r.degradation_reason {
                validate_privacy_safe_text(
                    "degradation_reason",
                    reason,
                    MAX_TELEMETRY_DETAIL_BYTES,
                )?;
            }
            if evaluated_at > r.valid_until {
                r.status = HealthStatus::Stale.max(r.status);
                r.knowledge_state = KnowledgeState::Stale;
            }
            dimensions.insert(r.dimension, r);
        }

        let mut worst_status = HealthStatus::Healthy;
        let mut non_healthy_dimensions = Vec::new();
        for dim in HealthDimension::ALL {
            let eff = dimensions
                .get(&dim)
                .map_or(HealthStatus::Unknown, |r| r.effective_status(evaluated_at));
            if eff != HealthStatus::Healthy {
                non_healthy_dimensions.push(dim);
            }
            if eff > worst_status {
                worst_status = eff;
            }
        }

        let mut enc = CanonicalEncoder::new();
        enc.text(HEALTH_SNAPSHOT_DOMAIN);
        enc.i128(evaluated_at.0);
        correlation.encode_into(&mut enc);
        enc.u8(worst_status.tag());
        enc.u64(dimensions.len() as u64);
        for (dim, r) in &dimensions {
            enc.u8(dim.tag());
            enc.u8(r.status.tag());
            enc.text(r.knowledge_state.id());
            enc.text(r.provenance.id());
            enc.text(r.pressure.as_str());
            enc.i128(r.observed_at.0);
            enc.i128(r.valid_until.0);
            encode_opt_digest(&mut enc, r.evidence_handle);
            encode_opt_text(&mut enc, r.degradation_reason.as_deref());
        }
        let snapshot_digest = ContentDigest::sha256(&enc.finish());

        Ok(Self {
            evaluated_at,
            correlation,
            dimensions,
            worst_status,
            non_healthy_dimensions,
            snapshot_digest,
        })
    }

    /// Telemetry NEVER upgrades canonical evidence claims.
    #[must_use]
    pub const fn can_upgrade_evidence_claim(&self) -> bool {
        false
    }
}

// ============================================================================
// 4. Bounded-Cardinality Registered Metrics
// ============================================================================

/// Kind of registered metric.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MetricKind {
    /// Monotonically non-decreasing counter.
    Counter,
    /// Point-in-time instantaneous gauge.
    Gauge,
    /// Fixed-bucket histogram.
    Histogram,
}

impl MetricKind {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Counter => 1,
            Self::Gauge => 2,
            Self::Histogram => 3,
        }
    }
}

/// Denylisted high-cardinality label keys that MUST NEVER enter metric dimensions (§26.1).
const FORBIDDEN_HIGH_CARDINALITY_LABELS: &[&str] = &[
    "camera_id",
    "device_id",
    "event_id",
    "frame_id",
    "frame_digest",
    "object_digest",
    "subject_id",
    "session_id",
    "trace_id",
    "ip_address",
    "user_email",
    "secret",
    "token",
    "password",
];

/// Closed schema for one registered low-cardinality metric.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetricSchema {
    /// Stable metric identifier (e.g. `"fss_ingest_packets_total"`).
    pub name: String,
    /// Counter, gauge, or histogram.
    pub kind: MetricKind,
    /// Closed set of permitted low-cardinality label keys.
    pub allowed_labels: BTreeSet<String>,
    /// Hard upper bound on distinct label-value combinations (`1..=MAX_METRIC_SERIES_PER_METRIC`).
    pub max_series: usize,
}

impl MetricSchema {
    /// Validates and constructs a bounded metric schema, refusing forbidden high-cardinality keys.
    pub fn new(
        name: impl Into<String>,
        kind: MetricKind,
        allowed_labels: impl IntoIterator<Item = String>,
        max_series: usize,
    ) -> Result<Self, TelemetryError> {
        let name = name.into();
        validate_id("metric_name", &name)?;
        if max_series == 0 || max_series > MAX_METRIC_SERIES_PER_METRIC {
            return Err(TelemetryError::InvalidPolicy(format!(
                "max_series must be in 1..={MAX_METRIC_SERIES_PER_METRIC}"
            )));
        }
        let mut set = BTreeSet::new();
        for key in allowed_labels {
            validate_id("metric_label_key", &key)?;
            let lower = key.to_ascii_lowercase();
            if FORBIDDEN_HIGH_CARDINALITY_LABELS.contains(&lower.as_str()) {
                return Err(TelemetryError::HighCardinalityLabelRefused {
                    metric: name,
                    label_key: key,
                });
            }
            set.insert(key);
        }
        if set.len() > MAX_LABELS_PER_METRIC {
            return Err(TelemetryError::InvalidPolicy(format!(
                "metric labels exceed max {MAX_LABELS_PER_METRIC}"
            )));
        }
        Ok(Self {
            name,
            kind,
            allowed_labels: set,
            max_series,
        })
    }
}

/// Ordered canonical label-value pair set identifying one series.
pub type LabelSet = BTreeMap<String, String>;

/// Stored value of one metric series.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MetricValue {
    /// Monotonic counter total.
    Counter(u64),
    /// Signed gauge value.
    Gauge(i64),
    /// Fixed-bucket histogram: cumulative `(upper_bound, count)` plus sum and sample count.
    Histogram {
        /// Total observations recorded.
        count: u64,
        /// Sum of observed values.
        sum: u64,
        /// Sorted `(upper_bound_inclusive, bucket_count)` pairs.
        buckets: BTreeMap<u64, u64>,
    },
}

/// Sealed canonical snapshot of all bounded metrics (`SCHEMA-DOMAIN-TELEMETRY-METRIC-SNAPSHOT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetricSnapshot {
    /// Snapshot evaluation timestamp.
    pub recorded_at: TimestampNs,
    /// Total distinct series across all registered metrics.
    pub total_series: usize,
    /// Canonical digest under `METRIC_SNAPSHOT_DOMAIN`.
    pub snapshot_digest: ContentDigest,
}

/// Registry enforcing low-cardinality registered metric schemas and hard series ceilings.
#[derive(Clone, Debug, Default)]
pub struct BoundedMetricRegistry {
    schemas: BTreeMap<String, MetricSchema>,
    series: BTreeMap<String, BTreeMap<LabelSet, MetricValue>>,
}

impl BoundedMetricRegistry {
    /// Creates an empty metric registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a metric schema. Duplicate conflicting registrations fail closed.
    pub fn register(&mut self, schema: MetricSchema) -> Result<(), TelemetryError> {
        if let Some(existing) = self.schemas.get(&schema.name) {
            if existing == &schema {
                return Ok(());
            }
            return Err(TelemetryError::DuplicateMetricRegistration { name: schema.name });
        }
        self.series.insert(schema.name.clone(), BTreeMap::new());
        self.schemas.insert(schema.name.clone(), schema);
        Ok(())
    }

    fn validate_and_resolve_series(
        &mut self,
        name: &str,
        expected_kind: MetricKind,
        labels: &LabelSet,
    ) -> Result<&mut BTreeMap<LabelSet, MetricValue>, TelemetryError> {
        let Some(schema) = self.schemas.get(name) else {
            return Err(TelemetryError::UnregisteredMetric {
                name: name.to_owned(),
            });
        };
        if schema.kind != expected_kind {
            return Err(TelemetryError::InvalidPolicy(format!(
                "metric '{name}' registered with kind {:?}, not {:?}",
                schema.kind, expected_kind
            )));
        }
        for (k, v) in labels {
            if !schema.allowed_labels.contains(k) {
                return Err(TelemetryError::HighCardinalityLabelRefused {
                    metric: name.to_owned(),
                    label_key: k.clone(),
                });
            }
            validate_id("metric_label_value", v)?;
        }
        let max_series = schema.max_series;
        let map = self.series.entry(name.to_owned()).or_default();
        if !map.contains_key(labels) && map.len() >= max_series {
            return Err(TelemetryError::MetricCardinalityExceeded {
                metric: name.to_owned(),
                limit: max_series,
            });
        }
        Ok(map)
    }

    /// Increments a registered counter metric by `delta`.
    pub fn inc_counter(
        &mut self,
        name: &str,
        labels: LabelSet,
        delta: u64,
    ) -> Result<u64, TelemetryError> {
        let map = self.validate_and_resolve_series(name, MetricKind::Counter, &labels)?;
        let entry = map.entry(labels).or_insert(MetricValue::Counter(0));
        let MetricValue::Counter(ref mut cur) = *entry else {
            return Err(TelemetryError::InvalidPolicy(
                "metric series value kind mismatch for Counter".to_owned(),
            ));
        };
        *cur = cur.saturating_add(delta);
        Ok(*cur)
    }

    /// Sets a registered gauge metric to `value`.
    pub fn set_gauge(
        &mut self,
        name: &str,
        labels: LabelSet,
        value: i64,
    ) -> Result<(), TelemetryError> {
        let map = self.validate_and_resolve_series(name, MetricKind::Gauge, &labels)?;
        map.insert(labels, MetricValue::Gauge(value));
        Ok(())
    }

    /// Records an observation into a registered histogram using explicit sorted upper bounds.
    pub fn observe_histogram(
        &mut self,
        name: &str,
        labels: LabelSet,
        value: u64,
        bounds: &[u64],
    ) -> Result<(), TelemetryError> {
        if bounds.is_empty() {
            return Err(TelemetryError::InvalidPolicy(
                "histogram requires at least one upper bound".to_owned(),
            ));
        }
        if bounds.len() > 64 {
            return Err(TelemetryError::InvalidPolicy(
                "histogram exceeds maximum of 64 upper bounds".to_owned(),
            ));
        }
        if bounds.windows(2).any(|w| w[0] >= w[1]) {
            return Err(TelemetryError::InvalidPolicy(
                "histogram upper bounds must be strictly increasing".to_owned(),
            ));
        }
        let map = self.validate_and_resolve_series(name, MetricKind::Histogram, &labels)?;
        if let Some(MetricValue::Histogram { buckets, .. }) = map.get(&labels) {
            let mut expected = BTreeSet::new();
            for &b in bounds {
                expected.insert(b);
            }
            expected.insert(u64::MAX);
            if buckets.len() != expected.len() || !buckets.keys().all(|k| expected.contains(k)) {
                return Err(TelemetryError::InvalidPolicy(
                    "histogram upper bounds cannot change for an existing series".to_owned(),
                ));
            }
        }
        let entry = map.entry(labels).or_insert_with(|| {
            let mut buckets = BTreeMap::new();
            for &b in bounds {
                buckets.insert(b, 0);
            }
            buckets.insert(u64::MAX, 0);
            MetricValue::Histogram {
                count: 0,
                sum: 0,
                buckets,
            }
        });
        let MetricValue::Histogram {
            ref mut count,
            ref mut sum,
            ref mut buckets,
        } = *entry
        else {
            return Err(TelemetryError::InvalidPolicy(
                "metric series value kind mismatch for Histogram".to_owned(),
            ));
        };
        *count = count.saturating_add(1);
        *sum = sum.saturating_add(value);
        for (&upper, bucket_cnt) in buckets.iter_mut() {
            if value <= upper {
                *bucket_cnt = bucket_cnt.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Reads the stored value for `(name, labels)`.
    #[must_use]
    pub fn get(&self, name: &str, labels: &LabelSet) -> Option<&MetricValue> {
        self.series.get(name).and_then(|m| m.get(labels))
    }

    /// Produces a deterministic domain-separated snapshot digest over all metric series.
    #[must_use]
    pub fn snapshot(&self, recorded_at: TimestampNs) -> MetricSnapshot {
        let mut enc = CanonicalEncoder::new();
        enc.text(METRIC_SNAPSHOT_DOMAIN);
        enc.i128(recorded_at.0);
        enc.u64(self.schemas.len() as u64);
        let mut total_series = 0_usize;
        for (name, schema) in &self.schemas {
            enc.text(name);
            enc.u8(schema.kind.tag());
            let map = &self.series[name];
            enc.u64(map.len() as u64);
            total_series += map.len();
            for (labels, val) in map {
                enc.u64(labels.len() as u64);
                for (k, v) in labels {
                    enc.text(k);
                    enc.text(v);
                }
                match val {
                    MetricValue::Counter(c) => {
                        enc.u8(1);
                        enc.u64(*c);
                    }
                    MetricValue::Gauge(g) => {
                        enc.u8(2);
                        enc.i128(i128::from(*g));
                    }
                    MetricValue::Histogram {
                        count,
                        sum,
                        buckets,
                    } => {
                        enc.u8(3);
                        enc.u64(*count);
                        enc.u64(*sum);
                        enc.u64(buckets.len() as u64);
                        for (&ub, &bc) in buckets {
                            enc.u64(ub);
                            enc.u64(bc);
                        }
                    }
                }
            }
        }
        MetricSnapshot {
            recorded_at,
            total_series,
            snapshot_digest: ContentDigest::sha256(&enc.finish()),
        }
    }
}
