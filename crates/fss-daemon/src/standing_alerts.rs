#![forbid(unsafe_code)]
//! Signed standing bounded alert rules with live dispatch, token-bucket rate limiting,
//! per-zone/class cooldown, circuit breaker, bounded retry jitter, optional 1-tap `AOP-014`
//! feedback payloads, and opt-in single-camera homeowner alerts (`RC-06`).
//!
//! Semantic plane: `"authority"`.
//!
//! # Epistemic Honesty Invariant
//! [`EventState::Corroborated`] remains strictly reserved for `>= 2` independent sensor clusters.
//! Single-camera homeowners who explicitly opt into
//! [`AlertPolicyBasis::OperatorStandingSingleSensorRule`] receive alerts with mandatory
//! `"corroboration":"none_single_sensor"` metadata and the `[UNCORROBORATED · 1 camera] ` prefix;
//! their canonical event state is never upgraded to `Corroborated`.
//!
//! # At-Most-Once Effect Invariant
//! Every dispatched intent binds a deterministic `OperationId` and `IdempotencyKey` committed to
//! [`DurableEffectJournal`]. Bounded retries apply ONLY before wire commitment; once an attempt is
//! [`StandingDeliveryOutcome::Indeterminate`], it is permanently marked dispatched and never resent.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::time::Duration;

use fss_core::json_input::Value;
use fss_core::{
    CanonicalEncoder, ContentDigest, EventHypothesis, EventId, EventKind, EventState,
    IdempotencyKey, ObligationId, OperationId, TimestampNs, validate_id,
};
use fss_reference::DurableEffectJournal;
use fss_reference::notify::escalation::{
    NotificationChannelTarget, compute_notification_request_digest, dispatch_prepared_notification,
    prepare_notification_effect,
};
use fss_reference::notify::webhook::HttpsWebhookTarget;
use fss_reference::notify::x509::TlsTrustPolicy;
use fss_reference::notify::{
    DisclosureProfile, DnsResolver, H3VisualAttachment, NotifyDeadlineCx, NotifyError,
    NotifyEventMetadata, NotifyLimits, NotifyPayload,
};
use fss_vault::{EntropySource, SecretAccessCx, SecretId, SecretStore};

use crate::error::DaemonError;
use crate::manifest::reject_secret_in_endpoint;
use crate::manifest_parse::{opt_bool, opt_text, opt_u64, reject_forbidden_secret_keys, req_text};
use crate::telemetry::escape_json;

/// Canonical digest domain for operator-approved [`StandingAlertRule`] commitments.
pub const DAEMON_STANDING_ALERT_RULE_DOMAIN: &str = "fss.daemon.standing_alert_rule.v1";

/// Mandatory human-readable prefix on every alert emitted under
/// [`AlertPolicyBasis::OperatorStandingSingleSensorRule`].
pub const SINGLE_SENSOR_ALERT_PREFIX: &str = "[UNCORROBORATED · 1 camera] ";

/// Maximum standing alert rules permitted in one site manifest.
pub const MAX_STANDING_ALERT_RULES: usize = 32;
/// Maximum retained per-`(rule, zone, kind)` cooldown entries before oldest eviction.
pub const MAX_COOLDOWN_ENTRIES: usize = 1_024;
/// Maximum retained pending live alert intents queued inside [`DaemonSupervisor`].
pub const MAX_PENDING_STANDING_ALERTS: usize = 256;
/// Maximum retained dispatched `(rule_id, event_id, revision)` keys for in-memory dedup.
pub const MAX_DISPATCHED_KEYS: usize = 4_096;
/// Default cooldown window (`60` seconds).
pub const DEFAULT_ALERT_COOLDOWN_NS: u64 = 60_000_000_000;
/// Minimum allowed cooldown window (`1` second).
pub const MIN_ALERT_COOLDOWN_NS: u64 = 1_000_000_000;
/// Default token-bucket burst capacity (`5` alerts).
pub const DEFAULT_ALERT_BURST_CAPACITY: u32 = 5;
/// Hard ceiling on token-bucket burst capacity (`60` alerts).
pub const MAX_ALERT_BURST_CAPACITY: u32 = 60;
/// Default token-bucket refill period per token (`60` seconds).
pub const DEFAULT_ALERT_REFILL_PERIOD_NS: u64 = 60_000_000_000;
/// Default bounded pre-commit retry ceiling (`3`).
pub const DEFAULT_ALERT_MAX_RETRIES: u8 = 3;
/// Hard maximum bounded pre-commit retry ceiling (`5`).
pub const MAX_ALERT_RETRIES: u8 = 5;
/// Default consecutive transport failures before tripping the circuit breaker (`5`).
pub const DEFAULT_CIRCUIT_BREAKER_THRESHOLD: u32 = 5;
/// Hard ceiling on circuit breaker failure threshold (`50`).
pub const MAX_CIRCUIT_BREAKER_THRESHOLD: u32 = 50;
/// Default circuit breaker cooldown before permitting one half-open probe (`300` seconds).
pub const DEFAULT_CIRCUIT_BREAKER_COOLDOWN_NS: u64 = 300_000_000_000;
/// Default per-dispatch network deadline (`10_000` ms).
pub const DEFAULT_ALERT_TIMEOUT_MS: u64 = 10_000;

/// Explicit epistemic policy basis governing when a standing alert rule may fire.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub enum AlertPolicyBasis {
    /// Default FSS invariant: requires `EventState::Corroborated` (`>= 2` independent sensors).
    #[default]
    CorroboratedTwoSensor,
    /// Explicit homeowner opt-in for single-camera deployments. Permits `Hypothesized` and
    /// `Witnessed` single-sensor events without altering canonical `EventState::Corroborated`.
    /// Mandatorily stamps `"corroboration":"none_single_sensor"` and `[UNCORROBORATED · 1 camera]`.
    OperatorStandingSingleSensorRule,
}

impl AlertPolicyBasis {
    /// Canonical lowercase schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CorroboratedTwoSensor => "corroborated_two_sensor",
            Self::OperatorStandingSingleSensorRule => "operator_standing_single_sensor_rule",
        }
    }

    /// Parses canonical lowercase policy-basis spelling.
    pub fn parse(raw: &str) -> Result<Self, DaemonError> {
        match raw {
            "corroborated_two_sensor" => Ok(Self::CorroboratedTwoSensor),
            "operator_standing_single_sensor_rule" => Ok(Self::OperatorStandingSingleSensorRule),
            other => Err(DaemonError::InvalidManifest {
                detail: format!(
                    "unsupported alert policy_basis `{other}` (expected `corroborated_two_sensor` or `operator_standing_single_sensor_rule`)"
                ),
            }),
        }
    }

    /// Canonical wire `"corroboration"` field value for this policy basis and event state.
    #[must_use]
    pub const fn corroboration_label(self, state: EventState) -> &'static str {
        match (self, state) {
            (_, EventState::Corroborated | EventState::Adjudicated | EventState::AlertDelivered) => {
                "multi_sensor"
            }
            (Self::OperatorStandingSingleSensorRule, _) => "none_single_sensor",
            (Self::CorroboratedTwoSensor, _) => "insufficient",
        }
    }
}

/// Operator-signed standing bounded alert rule stored in `site.json` (`alert_rules`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StandingAlertRule {
    /// Stable unique rule identifier (portable opaque ID alphabet).
    pub rule_id: String,
    /// Explicit corroboration requirement (default: `CorroboratedTwoSensor`).
    pub policy_basis: AlertPolicyBasis,
    /// Whether this rule is currently active.
    pub enabled: bool,
    /// Sticky revocation flag; revoked rules refuse dispatch fail-closed even if `enabled == true`.
    pub revoked: bool,
    /// Optional zone filter (empty = all site zones).
    pub zones: BTreeSet<String>,
    /// Optional `EventKind` filter (empty = all non-`benign_routine` kinds).
    pub kinds: BTreeSet<String>,
    /// Stable outbound notification target identifier matching the vault scope.
    pub target_id: String,
    /// Strict `https://` webhook URL (no plaintext `http://`, no inline userinfo/query secrets).
    pub webhook_url: String,
    /// Opaque `fss-vault` HMAC secret identifier (never raw bytes).
    pub secret_id: SecretId,
    /// Optional pinned leaf SPKI SHA-256 digest.
    pub pin_spki: Option<ContentDigest>,
    /// Optional path to explicit PEM CA bundle (regular non-symlink file).
    pub ca_pem_path: Option<PathBuf>,
    /// Per-`(rule_id, zone_id, event_kind)` cooldown window in nanoseconds.
    pub cooldown_ns: u64,
    /// Token-bucket burst capacity (`1..=60`).
    pub burst_capacity: u32,
    /// Token-bucket refill interval per token in nanoseconds (`>= 1s`).
    pub refill_period_ns: u64,
    /// Bounded pre-commit retries (`0..=5`; never retries `Indeterminate`).
    pub max_retries: u8,
    /// Consecutive pre-send failures before opening circuit breaker (`1..=50`).
    pub circuit_breaker_threshold: u32,
    /// Duration the circuit breaker stays open before allowing one half-open probe.
    pub circuit_breaker_cooldown_ns: u64,
    /// Per-request network deadline in milliseconds (`1..=60_000`).
    pub timeout_ms: u64,
    /// Whether to include a structured 1-tap `AOP-014` feedback payload in the alert summary.
    pub include_feedback_link: bool,
    /// Exact operator commitment over [`StandingAlertRule::commitment_digest`].
    pub approval_digest: ContentDigest,
}

impl StandingAlertRule {
    /// Computes the exact domain-separated SHA-256 commitment over all rule fields except
    /// `approval_digest`, `enabled`, and `revoked` (so pausing/revoking never requires re-signing,
    /// while any escalation of URL, scope, policy_basis, or rate limits invalidates approval!).
    #[must_use]
    pub fn commitment_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.canonical.v1");
        enc.text(DAEMON_STANDING_ALERT_RULE_DOMAIN);
        enc.text(&self.rule_id);
        enc.text(self.policy_basis.as_str());
        enc.u32(self.zones.len() as u32);
        for zone in &self.zones {
            enc.text(zone);
        }
        enc.u32(self.kinds.len() as u32);
        for kind in &self.kinds {
            enc.text(kind);
        }
        enc.text(&self.target_id);
        enc.text(&self.webhook_url);
        enc.text(self.secret_id.as_str());
        enc.bool(self.pin_spki.is_some());
        if let Some(pin) = self.pin_spki {
            enc.digest(pin);
        }
        enc.bool(self.ca_pem_path.is_some());
        if let Some(path) = &self.ca_pem_path {
            enc.text(&path.to_string_lossy());
        }
        enc.u64(self.cooldown_ns);
        enc.u32(self.burst_capacity);
        enc.u64(self.refill_period_ns);
        enc.u8(self.max_retries);
        enc.u32(self.circuit_breaker_threshold);
        enc.u64(self.circuit_breaker_cooldown_ns);
        enc.u64(self.timeout_ms);
        enc.bool(self.include_feedback_link);
        ContentDigest::sha256(&enc.finish())
    }

    /// Returns `true` iff `self.approval_digest` equals [`Self::commitment_digest`].
    #[must_use]
    pub fn has_valid_approval(&self) -> bool {
        self.approval_digest == self.commitment_digest()
    }

    /// Validates rule syntax, HTTPS-only transport, secret hygiene, and bounded rate limits.
    ///
    /// Note: an unapproved or revoked rule still passes structural manifest loading? No —
    /// `validate_structure` checks syntax/HTTPS/bounds; `approval_digest` and `revoked` are
    /// enforced fail-closed at evaluation time so operators can preview/revoke rules cleanly.
    pub fn validate_structure(&self, location: &str) -> Result<(), DaemonError> {
        validate_id(&self.rule_id).map_err(|_| DaemonError::InvalidManifest {
            detail: format!("{location}.rule_id must use canonical opaque identifier alphabet"),
        })?;
        validate_id(&self.target_id).map_err(|_| DaemonError::InvalidManifest {
            detail: format!("{location}.target_id must use canonical opaque identifier alphabet"),
        })?;
        reject_secret_in_endpoint(&self.webhook_url, &format!("{location}.webhook_url"))?;
        if !self.webhook_url.starts_with("https://") {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.webhook_url must use `https://` (plaintext webhooks refused)"
                ),
            });
        }
        for kind in &self.kinds {
            if !is_valid_event_kind(kind) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("{location}.kinds contains unknown EventKind `{kind}`"),
                });
            }
        }
        if self.cooldown_ns < MIN_ALERT_COOLDOWN_NS {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.cooldown_ns must be >= {MIN_ALERT_COOLDOWN_NS} (1 second)"
                ),
            });
        }
        if self.burst_capacity == 0 || self.burst_capacity > MAX_ALERT_BURST_CAPACITY {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.burst_capacity must be in 1..={MAX_ALERT_BURST_CAPACITY}"
                ),
            });
        }
        if self.refill_period_ns < MIN_ALERT_COOLDOWN_NS {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.refill_period_ns must be >= {MIN_ALERT_COOLDOWN_NS} (1 second)"
                ),
            });
        }
        if self.max_retries > MAX_ALERT_RETRIES {
            return Err(DaemonError::InvalidManifest {
                detail: format!("{location}.max_retries must be in 0..={MAX_ALERT_RETRIES}"),
            });
        }
        if self.circuit_breaker_threshold == 0
            || self.circuit_breaker_threshold > MAX_CIRCUIT_BREAKER_THRESHOLD
        {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.circuit_breaker_threshold must be in 1..={MAX_CIRCUIT_BREAKER_THRESHOLD}"
                ),
            });
        }
        if self.circuit_breaker_cooldown_ns < MIN_ALERT_COOLDOWN_NS {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.circuit_breaker_cooldown_ns must be >= {MIN_ALERT_COOLDOWN_NS}"
                ),
            });
        }
        if self.timeout_ms == 0 || self.timeout_ms > 60_000 {
            return Err(DaemonError::InvalidManifest {
                detail: format!("{location}.timeout_ms must be in 1..=60000"),
            });
        }
        Ok(())
    }

    /// Parses one standing alert rule JSON object without Serde.
    pub fn from_json_value(value: &Value, idx: usize) -> Result<Self, DaemonError> {
        let loc = format!("alert_rules[{idx}]");
        let obj = value.object().ok_or_else(|| DaemonError::InvalidManifest {
            detail: format!("{loc} must be a JSON object"),
        })?;
        reject_forbidden_secret_keys(obj, &loc)?;

        let rule_id = req_text(obj, "rule_id")?.to_owned();
        let policy_basis = match opt_text(obj, "policy_basis")? {
            Some(raw) => AlertPolicyBasis::parse(raw)?,
            None => AlertPolicyBasis::CorroboratedTwoSensor,
        };
        let enabled = opt_bool(obj, "enabled")?.unwrap_or(true);
        let revoked = opt_bool(obj, "revoked")?.unwrap_or(false);
        let zones = parse_opt_string_set(obj, "zones", &loc)?;
        let kinds = parse_opt_string_set(obj, "kinds", &loc)?;
        let target_id = req_text(obj, "target_id")?.to_owned();
        let webhook_url = req_text(obj, "webhook_url")?.to_owned();
        let secret_id = SecretId::parse(req_text(obj, "secret_id")?)?;
        let pin_spki = parse_opt_digest_field(obj, "pin_spki", &loc)?;
        let ca_pem_path = opt_text(obj, "ca_pem_path")?.map(PathBuf::from);
        let cooldown_ns = opt_u64(obj, "cooldown_ns")?.unwrap_or(DEFAULT_ALERT_COOLDOWN_NS);
        let burst_capacity = match opt_u64(obj, "burst_capacity")? {
            Some(v) => u32::try_from(v).map_err(|_| DaemonError::InvalidManifest {
                detail: format!("{loc}.burst_capacity out of u32 range"),
            })?,
            None => DEFAULT_ALERT_BURST_CAPACITY,
        };
        let refill_period_ns =
            opt_u64(obj, "refill_period_ns")?.unwrap_or(DEFAULT_ALERT_REFILL_PERIOD_NS);
        let max_retries = match opt_u64(obj, "max_retries")? {
            Some(v) => u8::try_from(v).map_err(|_| DaemonError::InvalidManifest {
                detail: format!("{loc}.max_retries out of u8 range"),
            })?,
            None => DEFAULT_ALERT_MAX_RETRIES,
        };
        let circuit_breaker_threshold = match opt_u64(obj, "circuit_breaker_threshold")? {
            Some(v) => u32::try_from(v).map_err(|_| DaemonError::InvalidManifest {
                detail: format!("{loc}.circuit_breaker_threshold out of u32 range"),
            })?,
            None => DEFAULT_CIRCUIT_BREAKER_THRESHOLD,
        };
        let circuit_breaker_cooldown_ns = opt_u64(obj, "circuit_breaker_cooldown_ns")?
            .unwrap_or(DEFAULT_CIRCUIT_BREAKER_COOLDOWN_NS);
        let timeout_ms = opt_u64(obj, "timeout_ms")?.unwrap_or(DEFAULT_ALERT_TIMEOUT_MS);
        let include_feedback_link = opt_bool(obj, "include_feedback_link")?.unwrap_or(true);
        let approval_raw = req_text(obj, "approval_digest")?;
        let approval_digest =
            ContentDigest::parse(approval_raw).map_err(|_| DaemonError::InvalidManifest {
                detail: format!("{loc}.approval_digest must be canonical `sha256:<hex>`"),
            })?;

        let rule = Self {
            rule_id,
            policy_basis,
            enabled,
            revoked,
            zones,
            kinds,
            target_id,
            webhook_url,
            secret_id,
            pin_spki,
            ca_pem_path,
            cooldown_ns,
            burst_capacity,
            refill_period_ns,
            max_retries,
            circuit_breaker_threshold,
            circuit_breaker_cooldown_ns,
            timeout_ms,
            include_feedback_link,
            approval_digest,
        };
        rule.validate_structure(&loc)?;
        Ok(rule)
    }

    /// Appends canonical fields of this rule to a parent [`CanonicalEncoder`].
    pub(crate) fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.digest(self.commitment_digest());
        enc.digest(self.approval_digest);
        enc.bool(self.enabled);
        enc.bool(self.revoked);
    }
}

/// Structured 1-tap `AOP-014` operator feedback payload embedded in standing alerts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FeedbackActionPayload {
    /// Target event identifier.
    pub event_id: String,
    /// Exact revision digest the operator feedback binds to.
    pub revision_digest: ContentDigest,
    /// Allowed canonical operator feedback labels.
    pub verdicts: [&'static str; 3],
}

impl FeedbackActionPayload {
    /// Renders a compact secret-free JSON object for webhook/relay action buttons.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"op\":\"AOP-014\",\"event_id\":\"{}\",\"revision_digest\":\"{}\",\"verdicts\":[\"{}\",\"{}\",\"{}\"]}}",
            escape_json(&self.event_id),
            self.revision_digest.to_text(),
            self.verdicts[0],
            self.verdicts[1],
            self.verdicts[2],
        )
    }
}

/// Concrete admitted live alert intent produced by [`StandingAlertEngine::evaluate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StandingAlertIntent {
    /// Matched standing rule identifier.
    pub rule_id: String,
    /// Exact rule commitment verified against `approval_digest`.
    pub rule_approval_digest: ContentDigest,
    /// Policy basis authorizing this alert.
    pub policy_basis: AlertPolicyBasis,
    /// Canonical `"corroboration"` tag (`"multi_sensor"` or `"none_single_sensor"`).
    pub corroboration: &'static str,
    /// Deterministic `OperationId` (`op:standing:<hex>`).
    pub operation_id: OperationId,
    /// Deterministic `IdempotencyKey` (`idem:standing:<hex>`).
    pub idempotency_key: IdempotencyKey,
    /// Canonical target event identity.
    pub event_id: EventId,
    /// Monotone event revision number.
    pub event_revision: u64,
    /// Canonical event manifest root digest.
    pub event_root: ContentDigest,
    /// Exact committed event revision digest.
    pub event_revision_digest: ContentDigest,
    /// Canonical event kind label.
    pub event_kind: String,
    /// Canonical event lifecycle state label (never upgraded to `corroborated`).
    pub event_lifecycle: String,
    /// Implicated zone identifiers.
    pub zone_ids: Vec<String>,
    /// Human-readable summary (always prefixed with [`SINGLE_SENSOR_ALERT_PREFIX`] for single-sensor rules).
    pub summary: String,
    /// Structured compact JSON metadata fragment including `"corroboration"` and optional `AOP-014` feedback.
    pub structured_metadata_json: String,
    /// Optional 1-tap `AOP-014` operator feedback payload.
    pub feedback: Option<FeedbackActionPayload>,
    /// Target webhook identifier and URL.
    pub target_id: String,
    /// Strict HTTPS webhook URL.
    pub webhook_url: String,
    /// Vault-scoped HMAC secret identifier.
    pub secret_id: SecretId,
    /// Maximum bounded pre-commit retries.
    pub max_retries: u8,
    /// Network timeout in milliseconds.
    pub timeout_ms: u64,
    /// Logical timestamp when this intent was admitted.
    pub admitted_at_ns: i128,
}

impl StandingAlertIntent {
    /// Converts this admitted intent into a canonical [`NotifyPayload`] with optional pre-redacted
    /// `H3VisualAttachment` JPEG thumbnail.
    #[must_use]
    pub fn to_notify_payload(
        &self,
        channel: &str,
        visual_attachment: Option<H3VisualAttachment>,
    ) -> NotifyPayload {
        NotifyPayload {
            operation_id: self.operation_id.clone(),
            idempotency_key: self.idempotency_key.clone(),
            event_root: self.event_root,
            event_revision_digest: self.event_revision_digest,
            channel: channel.to_owned(),
            event_metadata: Some(NotifyEventMetadata {
                event_id: self.event_id.clone(),
                revision: self.event_revision,
                kind: self.event_kind.clone(),
                lifecycle: self.event_lifecycle.clone(),
                zone_ids: self.zone_ids.clone(),
                summary: self.summary.clone(),
            }),
            visual_attachment,
        }
    }
}

/// Typed reason a standing alert rule did not dispatch for a committed event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SuppressionReason {
    /// Rule has `enabled == false`.
    Disabled,
    /// Rule has `revoked == true` (fail-closed revocation).
    Revoked,
    /// Rule `approval_digest` does not match its exact canonical commitment.
    ApprovalMismatch,
    /// Event is not `Corroborated` and rule requires `CorroboratedTwoSensor`.
    RequiresCorroboration,
    /// Event lifecycle state is terminal/rejected/indeterminate/resolved.
    TerminalOrRejectedState,
    /// Event is `benign_routine` and rule did not explicitly include `benign_routine`.
    BenignRoutineExcluded,
    /// Event kind did not match rule's non-empty `kinds` filter.
    KindFiltered,
    /// Event zones did not intersect rule's non-empty `zones` filter.
    ZoneFiltered,
    /// Identical `(rule_id, event_id, revision)` was already dispatched or is indeterminate.
    AlreadyDispatched,
    /// Per-`(rule_id, zone_id, kind)` cooldown window is still active.
    CooldownActive,
    /// Rule token bucket is exhausted (alert storm suppressed).
    RateLimited,
    /// Rule circuit breaker is currently open after repeated transport failures.
    CircuitOpen,
}

/// Per-rule evaluation outcome for one committed event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StandingAlertDecision {
    /// Rule admitted a bounded live alert intent.
    Dispatch(Box<StandingAlertIntent>),
    /// Rule suppressed dispatch with an explicit machine-readable reason.
    Suppressed {
        /// Rule identifier.
        rule_id: String,
        /// Exact suppression reason.
        reason: SuppressionReason,
    },
}

/// Outcome recorded back into [`StandingAlertEngine`] after a live dispatch attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StandingDeliveryOutcome {
    /// Target accepted the request (`2xx` HTTP response received).
    Delivered,
    /// Commitment crossed the wire boundary with ambiguous outcome; **NEVER resend**.
    Indeterminate,
    /// Transport failed strictly before commitment (eligible for bounded retry & breaker count).
    FailedBeforeSend,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CircuitState {
    Closed { consecutive_failures: u32 },
    Open { reopen_at_ns: i128 },
    HalfOpen,
}

#[derive(Clone, Debug)]
struct RuleRuntimeState {
    tokens: u32,
    last_refill_ns: i128,
    circuit: CircuitState,
}

impl RuleRuntimeState {
    fn new(burst: u32, now_ns: i128) -> Self {
        Self {
            tokens: burst,
            last_refill_ns: now_ns,
            circuit: CircuitState::Closed {
                consecutive_failures: 0,
            },
        }
    }

    fn refill(&mut self, burst: u32, refill_period_ns: u64, now_ns: i128) {
        if now_ns <= self.last_refill_ns || refill_period_ns == 0 {
            return;
        }
        let elapsed = (now_ns - self.last_refill_ns) as u128;
        let period = u128::from(refill_period_ns);
        let gained = elapsed / period;
        if gained > 0 {
            let gained_u32 = u32::try_from(gained).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(gained_u32).min(burst);
            let consumed_ns = gained.saturating_mul(period);
            let advance = i128::try_from(consumed_ns).unwrap_or(i128::MAX);
            self.last_refill_ns = self.last_refill_ns.saturating_add(advance);
        }
    }
}

/// Stateful, bounded standing-alert evaluator owned by [`crate::DaemonSupervisor`].
#[derive(Clone, Debug, Default)]
pub struct StandingAlertEngine {
    rules: Vec<StandingAlertRule>,
    runtime: BTreeMap<String, RuleRuntimeState>,
    cooldowns: BTreeMap<(String, String, String), i128>,
    dispatched_order: VecDeque<(String, String, u64)>,
    dispatched_set: BTreeSet<(String, String, u64)>,
    pending_intents: VecDeque<StandingAlertIntent>,
    total_admitted: u64,
    total_suppressed: u64,
}

impl StandingAlertEngine {
    /// Creates an engine initialized with validated standing alert rules from a site manifest.
    #[must_use]
    pub fn new(rules: Vec<StandingAlertRule>) -> Self {
        Self {
            rules,
            runtime: BTreeMap::new(),
            cooldowns: BTreeMap::new(),
            dispatched_order: VecDeque::new(),
            dispatched_set: BTreeSet::new(),
            pending_intents: VecDeque::new(),
            total_admitted: 0,
            total_suppressed: 0,
        }
    }

    /// Hot-reloads standing rules while preserving cooldown, circuit-breaker, and dispatched
    /// deduplication history so a reload never causes duplicate alert storms.
    pub fn reload_rules(&mut self, rules: Vec<StandingAlertRule>) {
        let active_ids: BTreeSet<&str> = rules.iter().map(|r| r.rule_id.as_str()).collect();
        self.runtime
            .retain(|id, _| active_ids.contains(id.as_str()));
        // Drop any queued pending intents whose rule was removed, disabled, revoked, or changed.
        self.pending_intents.retain(|intent| {
            rules.iter().any(|rule| {
                rule.rule_id == intent.rule_id
                    && rule.enabled
                    && !rule.revoked
                    && rule.has_valid_approval()
                    && rule.approval_digest == intent.rule_approval_digest
            })
        });
        self.rules = rules;
    }

    /// Returns configured rules slice.
    #[must_use]
    pub fn rules(&self) -> &[StandingAlertRule] {
        &self.rules
    }

    /// Returns total intents admitted since startup.
    #[must_use]
    pub const fn total_admitted(&self) -> u64 {
        self.total_admitted
    }

    /// Returns total per-rule suppressions since startup.
    #[must_use]
    pub const fn total_suppressed(&self) -> u64 {
        self.total_suppressed
    }

    /// Returns count of queued pending live alert intents awaiting transport dispatch.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending_intents.len()
    }

    /// Drains currently queued live alert intents in FIFO order without stopping the daemon.
    pub fn drain_pending(&mut self) -> Vec<StandingAlertIntent> {
        self.pending_intents.drain(..).collect()
    }

    /// Evaluates one committed canonical event against all configured standing rules, enqueueing
    /// admitted intents into the bounded pending queue (never blocking ingestion).
    pub fn evaluate_and_enqueue(
        &mut self,
        event: &EventHypothesis,
        event_root: ContentDigest,
        event_revision_digest: ContentDigest,
        now_ns: i128,
    ) -> Vec<StandingAlertDecision> {
        let decisions = self.evaluate(event, event_root, event_revision_digest, now_ns);
        for decision in &decisions {
            if let StandingAlertDecision::Dispatch(intent) = decision {
                if self.pending_intents.len() >= MAX_PENDING_STANDING_ALERTS {
                    self.pending_intents.pop_front();
                }
                self.pending_intents.push_back((**intent).clone());
            }
        }
        decisions
    }

    /// Evaluates one committed canonical event against every standing rule.
    pub fn evaluate(
        &mut self,
        event: &EventHypothesis,
        event_root: ContentDigest,
        event_revision_digest: ContentDigest,
        now_ns: i128,
    ) -> Vec<StandingAlertDecision> {
        let mut decisions = Vec::with_capacity(self.rules.len());
        let rules_snapshot = self.rules.clone();
        for rule in &rules_snapshot {
            match self.evaluate_one(rule, event, event_root, event_revision_digest, now_ns) {
                Ok(intent) => {
                    self.total_admitted = self.total_admitted.saturating_add(1);
                    decisions.push(StandingAlertDecision::Dispatch(Box::new(intent)));
                }
                Err(reason) => {
                    self.total_suppressed = self.total_suppressed.saturating_add(1);
                    decisions.push(StandingAlertDecision::Suppressed {
                        rule_id: rule.rule_id.clone(),
                        reason,
                    });
                }
            }
        }
        decisions
    }

    fn evaluate_one(
        &mut self,
        rule: &StandingAlertRule,
        event: &EventHypothesis,
        event_root: ContentDigest,
        event_revision_digest: ContentDigest,
        now_ns: i128,
    ) -> Result<StandingAlertIntent, SuppressionReason> {
        if rule.revoked {
            return Err(SuppressionReason::Revoked);
        }
        if !rule.enabled {
            return Err(SuppressionReason::Disabled);
        }
        if !rule.has_valid_approval() {
            return Err(SuppressionReason::ApprovalMismatch);
        }
        match event.state {
            EventState::Resolved | EventState::Rejected | EventState::Indeterminate => {
                return Err(SuppressionReason::TerminalOrRejectedState);
            }
            EventState::Corroborated | EventState::Adjudicated | EventState::AlertDelivered => {}
            EventState::Hypothesized | EventState::Witnessed => {
                if rule.policy_basis != AlertPolicyBasis::OperatorStandingSingleSensorRule {
                    return Err(SuppressionReason::RequiresCorroboration);
                }
            }
        }
        let kind_str = event.kind.as_str();
        if rule.kinds.is_empty() {
            if event.kind == EventKind::BenignRoutine {
                return Err(SuppressionReason::BenignRoutineExcluded);
            }
        } else if !rule.kinds.contains(kind_str) {
            return Err(SuppressionReason::KindFiltered);
        }
        if !rule.zones.is_empty() && !event.zone_ids.iter().any(|z| rule.zones.contains(z)) {
            return Err(SuppressionReason::ZoneFiltered);
        }

        let dedup_key = (
            rule.rule_id.clone(),
            event.event_id.as_str().to_owned(),
            event.revision,
        );
        if self.dispatched_set.contains(&dedup_key) {
            return Err(SuppressionReason::AlreadyDispatched);
        }

        let primary_zone = event
            .zone_ids
            .first()
            .cloned()
            .unwrap_or_else(|| "default".to_owned());
        let cooldown_key = (
            rule.rule_id.clone(),
            primary_zone.clone(),
            kind_str.to_owned(),
        );
        if let Some(&until_ns) = self.cooldowns.get(&cooldown_key)
            && now_ns < until_ns
        {
            return Err(SuppressionReason::CooldownActive);
        }

        let rt = self
            .runtime
            .entry(rule.rule_id.clone())
            .or_insert_with(|| RuleRuntimeState::new(rule.burst_capacity, now_ns));
        match rt.circuit {
            CircuitState::Open { reopen_at_ns } if now_ns < reopen_at_ns => {
                return Err(SuppressionReason::CircuitOpen);
            }
            CircuitState::Open { .. } => {
                rt.circuit = CircuitState::HalfOpen;
            }
            CircuitState::Closed { .. } | CircuitState::HalfOpen => {}
        }

        rt.refill(rule.burst_capacity, rule.refill_period_ns, now_ns);
        if rt.tokens == 0 {
            return Err(SuppressionReason::RateLimited);
        }
        rt.tokens -= 1;

        if self.cooldowns.len() >= MAX_COOLDOWN_ENTRIES
            && let Some(oldest_key) = self
                .cooldowns
                .iter()
                .min_by_key(|(_, until)| *until)
                .map(|(k, _)| k.clone())
        {
            self.cooldowns.remove(&oldest_key);
        }
        self.cooldowns.insert(
            cooldown_key,
            now_ns.saturating_add(i128::from(rule.cooldown_ns)),
        );
        self.mark_dispatched(dedup_key);

        let corroboration = rule.policy_basis.corroboration_label(event.state);
        let is_single_sensor = corroboration == "none_single_sensor";
        let (operation_id, idempotency_key) = derive_standing_ids(
            &rule.rule_id,
            rule.approval_digest,
            &event.event_id,
            event.revision,
            event_revision_digest,
        )?;
        let feedback = rule.include_feedback_link.then(|| FeedbackActionPayload {
            event_id: event.event_id.as_str().to_owned(),
            revision_digest: event_revision_digest,
            verdicts: ["true_positive", "false_positive", "benign_routine"],
        });
        let base_summary = format!(
            "{kind_str} in {primary_zone} (event {} r{}, state={})",
            event.event_id.as_str(),
            event.revision,
            event.state.as_str(),
        );
        let summary = if is_single_sensor {
            format!("{SINGLE_SENSOR_ALERT_PREFIX}{base_summary}")
        } else {
            format!("Corroborated {base_summary}")
        };
        let feedback_json = feedback
            .as_ref()
            .map_or_else(|| "null".to_owned(), FeedbackActionPayload::to_json);
        let structured_metadata_json = format!(
            "{{\"rule_id\":\"{}\",\"policy_basis\":\"{}\",\"corroboration\":\"{}\",\"event_id\":\"{}\",\"revision\":{},\"kind\":\"{}\",\"lifecycle\":\"{}\",\"feedback\":{}}}",
            escape_json(&rule.rule_id),
            rule.policy_basis.as_str(),
            corroboration,
            escape_json(event.event_id.as_str()),
            event.revision,
            escape_json(kind_str),
            escape_json(event.state.as_str()),
            feedback_json,
        );

        Ok(StandingAlertIntent {
            rule_id: rule.rule_id.clone(),
            rule_approval_digest: rule.approval_digest,
            policy_basis: rule.policy_basis,
            corroboration,
            operation_id,
            idempotency_key,
            event_id: event.event_id.clone(),
            event_revision: event.revision,
            event_root,
            event_revision_digest,
            event_kind: kind_str.to_owned(),
            event_lifecycle: event.state.as_str().to_owned(),
            zone_ids: event.zone_ids.clone(),
            summary,
            structured_metadata_json,
            feedback,
            target_id: rule.target_id.clone(),
            webhook_url: rule.webhook_url.clone(),
            secret_id: rule.secret_id.clone(),
            max_retries: rule.max_retries,
            timeout_ms: rule.timeout_ms,
            admitted_at_ns: now_ns,
        })
    }

    fn mark_dispatched(&mut self, key: (String, String, u64)) {
        if self.dispatched_set.insert(key.clone()) {
            self.dispatched_order.push_back(key);
            while self.dispatched_order.len() > MAX_DISPATCHED_KEYS {
                if let Some(evicted) = self.dispatched_order.pop_front() {
                    self.dispatched_set.remove(&evicted);
                }
            }
        }
    }

    /// Updates circuit-breaker state and deduplication tracking after a live dispatch attempt.
    ///
    /// - [`StandingDeliveryOutcome::Delivered`]: closes circuit breaker; keeps dedup key.
    /// - [`StandingDeliveryOutcome::Indeterminate`]: keeps dedup key permanently (**never resend**).
    /// - [`StandingDeliveryOutcome::FailedBeforeSend`]: increments consecutive failures and trips
    ///   the circuit breaker once `circuit_breaker_threshold` is reached (or immediately from
    ///   `HalfOpen`).
    pub fn record_outcome(
        &mut self,
        rule_id: &str,
        outcome: StandingDeliveryOutcome,
        now_ns: i128,
    ) {
        let Some(rule) = self.rules.iter().find(|r| r.rule_id == rule_id) else {
            return;
        };
        let threshold = rule.circuit_breaker_threshold;
        let cooldown_ns = rule.circuit_breaker_cooldown_ns;
        let burst = rule.burst_capacity;
        let rt = self
            .runtime
            .entry(rule_id.to_owned())
            .or_insert_with(|| RuleRuntimeState::new(burst, now_ns));
        match outcome {
            StandingDeliveryOutcome::Delivered => {
                rt.circuit = CircuitState::Closed {
                    consecutive_failures: 0,
                };
            }
            StandingDeliveryOutcome::Indeterminate => {
                // Ambiguous post-commit outcome: keep dedup key pinned permanently.
            }
            StandingDeliveryOutcome::FailedBeforeSend => match rt.circuit {
                CircuitState::Closed {
                    consecutive_failures,
                } => {
                    let next = consecutive_failures.saturating_add(1);
                    if next >= threshold {
                        rt.circuit = CircuitState::Open {
                            reopen_at_ns: now_ns.saturating_add(i128::from(cooldown_ns)),
                        };
                    } else {
                        rt.circuit = CircuitState::Closed {
                            consecutive_failures: next,
                        };
                    }
                }
                CircuitState::HalfOpen => {
                    rt.circuit = CircuitState::Open {
                        reopen_at_ns: now_ns.saturating_add(i128::from(cooldown_ns)),
                    };
                }
                CircuitState::Open { .. } => {}
            },
        }
    }

    /// Returns `true` if the named rule's circuit breaker is currently open at `now_ns`.
    #[must_use]
    pub fn is_circuit_open(&self, rule_id: &str, now_ns: i128) -> bool {
        matches!(
            self.runtime.get(rule_id).map(|r| r.circuit),
            Some(CircuitState::Open { reopen_at_ns }) if now_ns < reopen_at_ns
        )
    }
}

/// Computes bounded exponential backoff with deterministic `0..=25%` jitter for pre-commit retry
/// attempts (`attempt` is 0-indexed). Returns `None` once `attempt >= max_retries`.
#[must_use]
pub fn compute_retry_delay_ns(
    attempt: u8,
    max_retries: u8,
    base_delay_ns: u64,
    max_delay_ns: u64,
    jitter_seed: u64,
) -> Option<u64> {
    if attempt >= max_retries || base_delay_ns == 0 || max_delay_ns == 0 {
        return None;
    }
    let shift = u32::from(attempt.min(16));
    let exp = base_delay_ns
        .saturating_mul(1_u64.checked_shl(shift).unwrap_or(u64::MAX))
        .min(max_delay_ns);
    let mix = jitter_seed
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(u64::from(attempt));
    let jitter_quarter = (exp / 4).max(1);
    let jitter = mix % jitter_quarter;
    Some(exp.saturating_add(jitter).min(max_delay_ns))
}

/// Dispatches one admitted [`StandingAlertIntent`] over pure-Rust TLS 1.3 HTTPS webhook backed by
/// [`DurableEffectJournal`] (at-most-once; never resends `Indeterminate`) without stopping the daemon.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_standing_alert_webhook(
    journal: &mut DurableEffectJournal,
    intent: &StandingAlertIntent,
    trust: TlsTrustPolicy,
    visual_attachment: Option<H3VisualAttachment>,
    secrets: &dyn SecretStore,
    secret_cx: &SecretAccessCx,
    dns: &dyn DnsResolver,
    entropy: &mut dyn EntropySource,
    now_ns: TimestampNs,
) -> Result<fss_reference::notify::escalation::DispatchedNotification, NotifyError> {
    let disclosure = if visual_attachment.is_some() {
        DisclosureProfile::EventMetadataVisualV1
    } else {
        DisclosureProfile::EventMetadataV1
    };
    let payload = intent.to_notify_payload("https-webhook", visual_attachment);
    let target = HttpsWebhookTarget::new(
        &intent.target_id,
        &intent.webhook_url,
        intent.secret_id.clone(),
        trust,
        disclosure,
        Some(intent.rule_approval_digest),
        None,
    )?;
    let route_digest = target.route_digest;
    let request_digest = compute_notification_request_digest(&payload, route_digest);
    let mut approval_enc = CanonicalEncoder::new();
    approval_enc.digest(intent.rule_approval_digest);
    approval_enc.digest(request_digest);
    let approval = ContentDigest::sha256(&approval_enc.finish());
    let ob_full = ContentDigest::sha256(intent.operation_id.as_str().as_bytes()).to_text();
    let ob_hex = ob_full.strip_prefix("sha256:").unwrap_or(&ob_full);
    let ob_short = &ob_hex[..ob_hex.len().min(32)];
    let ob_id = ObligationId::parse(format!("ob:standing:{ob_short}")).map_err(|_| {
        NotifyError::pre_send(
            "ERR-NOTIFY-INVALID-001",
            "failed building standing obligation id",
        )
    })?;
    prepare_notification_effect(journal, &payload, route_digest, approval, ob_id, now_ns)?;
    let deadline = NotifyDeadlineCx::new(now_ns, Duration::from_millis(intent.timeout_ms))?;
    dispatch_prepared_notification(
        journal,
        NotificationChannelTarget::HttpsWebhook(&target),
        &payload,
        secrets,
        secret_cx,
        dns,
        &deadline,
        NotifyLimits::default(),
        entropy,
    )
}

fn derive_standing_ids(
    rule_id: &str,
    approval_digest: ContentDigest,
    event_id: &EventId,
    revision: u64,
    revision_digest: ContentDigest,
) -> Result<(OperationId, IdempotencyKey), SuppressionReason> {
    let mut enc = CanonicalEncoder::new();
    enc.text(rule_id);
    enc.digest(approval_digest);
    enc.text(event_id.as_str());
    enc.u64(revision);
    enc.digest(revision_digest);
    let digest = ContentDigest::sha256(&enc.finish()).to_text();
    let suffix = digest.strip_prefix("sha256:").unwrap_or(&digest);
    let short = &suffix[..suffix.len().min(32)];
    let op = OperationId::parse(format!("op:standing:{short}"))
        .map_err(|_| SuppressionReason::ApprovalMismatch)?;
    let idem = IdempotencyKey::parse(format!("idem:standing:{short}"))
        .map_err(|_| SuppressionReason::ApprovalMismatch)?;
    Ok((op, idem))
}

fn is_valid_event_kind(raw: &str) -> bool {
    matches!(
        raw,
        "perimeter_breach"
            | "covert_approach"
            | "sensor_tamper"
            | "unknown_presence"
            | "benign_routine"
            | "unclassified"
    )
}

fn parse_opt_string_set(
    obj: &BTreeMap<String, Value>,
    key: &str,
    loc: &str,
) -> Result<BTreeSet<String>, DaemonError> {
    let Some(val) = obj.get(key) else {
        return Ok(BTreeSet::new());
    };
    if matches!(val, Value::Null) {
        return Ok(BTreeSet::new());
    }
    let arr = val.array().ok_or_else(|| DaemonError::InvalidManifest {
        detail: format!("{loc}.{key} must be an array of strings"),
    })?;
    let mut out = BTreeSet::new();
    for item in arr {
        let s = item.text().ok_or_else(|| DaemonError::InvalidManifest {
            detail: format!("{loc}.{key} elements must be strings"),
        })?;
        if s.is_empty() || s.len() > 128 {
            return Err(DaemonError::InvalidManifest {
                detail: format!("{loc}.{key} element length must be 1..=128"),
            });
        }
        out.insert(s.to_owned());
    }
    Ok(out)
}

fn parse_opt_digest_field(
    obj: &BTreeMap<String, Value>,
    key: &str,
    loc: &str,
) -> Result<Option<ContentDigest>, DaemonError> {
    match opt_text(obj, key)? {
        Some(raw) => ContentDigest::parse(raw)
            .map(Some)
            .map_err(|_| DaemonError::InvalidManifest {
                detail: format!("{loc}.{key} must be a canonical `sha256:<hex>` digest"),
            }),
        None => Ok(None),
    }
}

#[cfg(test)]
#[path = "standing_alerts_tests.rs"]
mod tests;
