#![forbid(unsafe_code)]
//! Signed standing bounded alert rules with live dispatch, token-bucket rate limiting,
//! per-zone/class cooldown, circuit breaker, bounded retry jitter, optional 1-tap `AOP-013`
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
//! Newly committed live events enter through
//! [`StandingAlertEngine::evaluate_retained_and_enqueue`], which replays their retained fusion
//! proof before considering any standing rule. Event labels alone do not establish independence.
//!
//! # At-Most-Once Effect Invariant
//! Every dispatched intent binds a deterministic `OperationId` and `IdempotencyKey` committed to
//! [`DurableEffectJournal`]. Bounded retries apply ONLY before wire commitment; once an attempt is
//! [`StandingDeliveryOutcome::Indeterminate`], it is permanently marked dispatched and never resent.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use fss_core::json_input::Value;
use fss_core::{
    BudgetVector, CanonicalEncoder, ContentDigest, ContextAuthority, DigestAlgorithm,
    EventHypothesis, EventId, EventKind, EventState, IdempotencyKey, ObligationId, OperationId,
    RootAuthoritySpec, TimestampNs, validate_id,
};
use fss_reference::DurableEffectJournal;
use fss_reference::ingest::live_corroborate::{LiveDecisionArtifacts, verify_live_explanation};
use fss_reference::notify::escalation::{
    DispatchedNotification, NotificationChannelTarget, compute_notification_request_digest,
    dispatch_prepared_notification, prepare_notification_effect,
};
use fss_reference::notify::webhook::{
    HttpsWebhookTarget, ValidatedHttpsUrl, WebhookFeedbackAction, WebhookStandingMetadata,
};
use fss_reference::notify::x509::{MAX_PEM_BUNDLE_BYTES, TlsTrustPolicy};
use fss_reference::notify::{
    DisclosureProfile, DnsResolver, H3VisualAttachment, MAX_RESPONSE_BYTES, MAX_TEXT_REQUEST_BYTES,
    MAX_VISUAL_REQUEST_BYTES, NotifyDeadlineCx, NotifyError, NotifyEventMetadata, NotifyLimits,
    NotifyPayload,
};
use fss_vault::{
    AdapterFamily, CAP_SECRET_READ_001, EntropySource, SecretAccessCx, SecretId, SecretScope,
    SecretStore,
};

use crate::error::DaemonError;
use crate::manifest::reject_secret_in_endpoint;
use crate::manifest_parse::{opt_bool, opt_text, opt_u64, reject_forbidden_secret_keys, req_text};
use crate::storage::notification_authority::StandingSingleSensorSource;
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
/// Maximum retained non-evictable `Indeterminate` `(rule_id, event_id, revision)` keys before fail-closed halt.
pub const MAX_INDETERMINATE_KEYS: usize = 16_384;
/// Maximum retained sticky revoked rule commitment digests before fail-closed halt.
pub const MAX_REVOKED_COMMITMENTS: usize = 1_024;
/// Maximum zone filter entries per standing alert rule.
pub const MAX_RULE_ZONES: usize = 64;
/// Maximum event kind filter entries per standing alert rule.
pub const MAX_RULE_KINDS: usize = 16;
/// Maximum automatic standing-alert dispatches executed per daemon tick (`RC-06`).
pub const MAX_DISPATCHES_PER_TICK: usize = 4;
/// Maximum bounded retry entries retained in [`StandingAlertDispatcher`].
pub const MAX_RETRY_QUEUE_LEN: usize = 64;
/// Default initial backoff delay for bounded pre-send retries (`1` second).
pub const DEFAULT_RETRY_BASE_DELAY_NS: u64 = 1_000_000_000;
/// Default maximum backoff delay for bounded pre-send retries (`30` seconds).
pub const DEFAULT_RETRY_MAX_DELAY_NS: u64 = 30_000_000_000;
/// Maximum UTF-8 byte length for `ca_pem_path`.
const MAX_CA_PEM_PATH_BYTES: usize = 4_096;

/// Explicit allowlist of JSON keys permitted inside one `alert_rules[i]` object.
const ALLOWED_RULE_KEYS: &[&str] = &[
    "rule_id",
    "policy_basis",
    "enabled",
    "revoked",
    "zones",
    "kinds",
    "target_id",
    "webhook_url",
    "secret_id",
    "pin_spki",
    "ca_pem_path",
    "ca_pem_digest",
    "use_system_roots",
    "visual_approval",
    "cooldown_ns",
    "burst_capacity",
    "refill_period_ns",
    "max_retries",
    "circuit_breaker_threshold",
    "circuit_breaker_cooldown_ns",
    "timeout_ms",
    "include_feedback_link",
    "approval_digest",
];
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

    /// Canonical wire `"corroboration"` field value for this policy basis and event state alone.
    ///
    /// Strictly emits `"multi_sensor"` only for [`EventState::Corroborated`]; for
    /// [`EventState::Adjudicated`] with independent supporting failure domains, use
    /// [`Self::corroboration_label_for_event`].
    #[must_use]
    pub const fn corroboration_label(self, state: EventState) -> &'static str {
        match (self, state) {
            (_, EventState::Corroborated) => "multi_sensor",
            (Self::OperatorStandingSingleSensorRule, _) => "none_single_sensor",
            (Self::CorroboratedTwoSensor, _) => "insufficient",
        }
    }

    /// Canonical wire `"corroboration"` field value inspecting verified supporting cluster IDs.
    ///
    /// The caller must first verify that each supporting `failure_domain` is the normalized
    /// identity of a complete independent cluster. Arbitrary domain labels are not that proof.
    #[must_use]
    pub fn corroboration_label_for_event(self, event: &EventHypothesis) -> &'static str {
        if matches!(
            event.state,
            EventState::Corroborated | EventState::Adjudicated
        ) && has_two_normalized_supporting_clusters(event)
        {
            "multi_sensor"
        } else if self == Self::OperatorStandingSingleSensorRule {
            "none_single_sensor"
        } else {
            "insufficient"
        }
    }
}

fn parse_failure_domain_hull(raw: &str) -> BTreeSet<&str> {
    raw.split(|c: char| matches!(c, ',' | ';' | '|') || c.is_ascii_whitespace())
        .map(str::trim)
        .filter(|tok| !tok.is_empty() && !tok.starts_with("egress:"))
        .collect()
}

// Compatibility projection for callers that already verified the full fusion inputs. Rejects
// unverified `Assertion` provenance and requires at least one strictly pairwise-disjoint pair
// of non-empty failure-domain hulls (so composite `"sensor:a|power:poe-1"` + `"sensor:b|power:poe-1"`
// can never launder corroboration). The daemon's live admission path must use `verified_retained_support`.
fn has_two_normalized_supporting_clusters(event: &EventHypothesis) -> bool {
    let mut hulls: Vec<BTreeSet<&str>> = Vec::new();
    for ev in &event.evidence {
        if !ev.supports
            || ev.relation.as_str() != "supports"
            || ev.class == fss_core::EvidenceClass::Assertion
            || ev.failure_domain.is_empty()
        {
            continue;
        }
        let hull = parse_failure_domain_hull(&ev.failure_domain);
        if hull.is_empty() {
            continue;
        }
        if hulls.iter().any(|existing| existing.is_disjoint(&hull)) {
            return true;
        }
        hulls.push(hull);
    }
    false
}

fn is_valid_non_zero_sha256(digest: ContentDigest) -> bool {
    digest.algorithm() == DigestAlgorithm::Sha256
        && digest.bytes() != [0_u8; 32]
        && !digest.is_laboratory()
}

fn verified_retained_support(
    event: &EventHypothesis,
    event_root: ContentDigest,
    event_revision_digest: ContentDigest,
    retained_proof: Option<&LiveDecisionArtifacts>,
) -> Result<bool, SuppressionReason> {
    if !is_valid_non_zero_sha256(event_root)
        || !is_valid_non_zero_sha256(event_revision_digest)
        || event.verify().is_err()
        || event_revision_digest != event.revision_digest()
    {
        return Err(SuppressionReason::InvalidRetainedEvidence);
    }
    let proof = retained_proof.ok_or(SuppressionReason::InvalidRetainedEvidence)?;
    // This verifies the exact event revision, support-edge identities and source capsules,
    // complete topology domains, clocks, calibration tables, and replayed fusion outcome.
    let verified = verify_live_explanation(event, proof.explanation_digest(), proof.objects())
        .map_err(|_| SuppressionReason::InvalidRetainedEvidence)?;
    let evidence = verified.fusion_query.evidence.as_slice();
    let observations = verified.observations.as_slice();
    if evidence.len() != observations.len() || evidence.len() < 2 {
        return Err(SuppressionReason::InvalidRetainedEvidence);
    }
    // Check the full domain sets, including transitive topology cluster identities, rather
    // than counting distinct strings on event edges. A reused source cannot corroborate itself.
    let has_disjoint_pair = (0..evidence.len()).any(|i| {
        ((i + 1)..evidence.len()).any(|j| {
            evidence[i].sensor != evidence[j].sensor
                && observations[i].source_capsule_digest != observations[j].source_capsule_digest
                && !evidence[i].failure_domains.is_empty()
                && !evidence[j].failure_domains.is_empty()
                && evidence[i]
                    .failure_domains
                    .is_disjoint(&evidence[j].failure_domains)
        })
    });
    Ok(verified.fusion_outcome.supporting_clusters >= 2
        && verified.fusion_outcome.supporting_clusters
            >= verified.fusion_query.policy.min_independent_support
        && has_disjoint_pair)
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
    /// Optional path to explicit PEM CA bundle (absolute normalized non-symlink file).
    pub ca_pem_path: Option<PathBuf>,
    /// Optional pinned SHA-256 digest of the PEM CA bundle bytes referenced by `ca_pem_path`.
    pub ca_pem_digest: Option<ContentDigest>,
    /// Explicit opt-in to verify peer certificate chains against host OS root CAs (mutually
    /// exclusive with `ca_pem_path`).
    pub use_system_roots: bool,
    /// Optional explicit non-zero SHA-256 visual disclosure approval digest permitting redacted
    /// `H3VisualAttachment` JPEG dispatch under `event-metadata-visual-v1`.
    pub visual_approval: Option<ContentDigest>,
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
    /// Whether to include a structured 1-tap `AOP-013` feedback payload in the alert summary.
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
        enc.bool(self.ca_pem_digest.is_some());
        if let Some(digest) = self.ca_pem_digest {
            enc.digest(digest);
        }
        enc.bool(self.use_system_roots);
        enc.bool(self.visual_approval.is_some());
        if let Some(visual) = self.visual_approval {
            enc.digest(visual);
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
        ValidatedHttpsUrl::parse_production(&self.webhook_url).map_err(|err| {
            DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.webhook_url rejected ({}): {}",
                    err.code, err.detail
                ),
            }
        })?;
        if self.zones.len() > MAX_RULE_ZONES {
            return Err(DaemonError::InvalidManifest {
                detail: format!("{location}.zones count exceeds bound {MAX_RULE_ZONES}"),
            });
        }
        for zone in &self.zones {
            if zone.is_empty() || zone.len() > 128 || zone.chars().any(char::is_control) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!(
                        "{location}.zones entries must be 1..=128 bytes without control characters"
                    ),
                });
            }
        }
        if self.kinds.len() > MAX_RULE_KINDS {
            return Err(DaemonError::InvalidManifest {
                detail: format!("{location}.kinds count exceeds bound {MAX_RULE_KINDS}"),
            });
        }
        for kind in &self.kinds {
            if kind.chars().any(char::is_control) || !is_valid_event_kind(kind) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("{location}.kinds contains unknown EventKind `{kind}`"),
                });
            }
        }
        if let Some(pin) = self.pin_spki
            && !is_valid_non_zero_sha256(pin)
        {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.pin_spki must be a non-zero non-laboratory SHA-256 digest"
                ),
            });
        }
        if let Some(ca_path) = &self.ca_pem_path {
            validate_ca_pem_path(ca_path, location)?;
        }
        if self.ca_pem_path.is_some() && self.use_system_roots {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.ca_pem_path and {location}.use_system_roots are mutually exclusive"
                ),
            });
        }
        if let Some(ca_digest) = self.ca_pem_digest {
            if self.ca_pem_path.is_none() {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("{location}.ca_pem_digest requires {location}.ca_pem_path"),
                });
            }
            if !is_valid_non_zero_sha256(ca_digest) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!(
                        "{location}.ca_pem_digest must be a non-zero non-laboratory SHA-256 digest"
                    ),
                });
            }
        }
        if let Some(visual) = self.visual_approval
            && !is_valid_non_zero_sha256(visual)
        {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.visual_approval must be a non-zero non-laboratory SHA-256 digest"
                ),
            });
        }
        if !is_valid_non_zero_sha256(self.approval_digest) {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.approval_digest must be a non-zero non-laboratory SHA-256 digest"
                ),
            });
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
        for key in obj.keys() {
            if !ALLOWED_RULE_KEYS.contains(&key.as_str()) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("{loc} contains unknown field `{key}`"),
                });
            }
        }

        let rule_id = req_text(obj, "rule_id")?.to_owned();
        let policy_basis = match opt_text(obj, "policy_basis")? {
            Some(raw) => AlertPolicyBasis::parse(raw)?,
            None => AlertPolicyBasis::CorroboratedTwoSensor,
        };
        let enabled = opt_bool(obj, "enabled")?.unwrap_or(true);
        let revoked = opt_bool(obj, "revoked")?.unwrap_or(false);
        let zones = parse_opt_string_set(obj, "zones", &loc, MAX_RULE_ZONES)?;
        let kinds = parse_opt_string_set(obj, "kinds", &loc, MAX_RULE_KINDS)?;
        let target_id = req_text(obj, "target_id")?.to_owned();
        let webhook_url = req_text(obj, "webhook_url")?.to_owned();
        let secret_id = SecretId::parse(req_text(obj, "secret_id")?)?;
        let pin_spki = parse_opt_digest_field(obj, "pin_spki", &loc)?;
        let ca_pem_path = opt_text(obj, "ca_pem_path")?.map(PathBuf::from);
        let ca_pem_digest = parse_opt_digest_field(obj, "ca_pem_digest", &loc)?;
        let use_system_roots = opt_bool(obj, "use_system_roots")?.unwrap_or(false);
        let visual_approval = parse_opt_digest_field(obj, "visual_approval", &loc)?;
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
        if approval_digest.to_text() != approval_raw {
            return Err(DaemonError::InvalidManifest {
                detail: format!("{loc}.approval_digest must use canonical lowercase spelling"),
            });
        }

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
            ca_pem_digest,
            use_system_roots,
            visual_approval,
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

/// Structured 1-tap `AOP-013` operator feedback payload embedded in standing alerts.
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
            "{{\"op\":\"AOP-013\",\"event_id\":\"{}\",\"revision_digest\":\"{}\",\"verdicts\":[\"{}\",\"{}\",\"{}\"]}}",
            escape_json(&self.event_id),
            self.revision_digest.to_text(),
            escape_json(self.verdicts[0]),
            escape_json(self.verdicts[1]),
            escape_json(self.verdicts[2]),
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
    /// Authority state root at admission; unrelated later publication may advance it.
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
    /// Structured compact JSON metadata fragment including `"corroboration"` and optional `AOP-013` feedback.
    pub structured_metadata_json: String,
    /// Optional 1-tap `AOP-013` operator feedback payload.
    pub feedback: Option<FeedbackActionPayload>,
    /// Target webhook identifier and URL.
    pub target_id: String,
    /// Strict HTTPS webhook URL.
    pub webhook_url: String,
    /// Vault-scoped HMAC secret identifier.
    pub secret_id: SecretId,
    /// Optional pinned leaf SPKI SHA-256 digest bound by the rule commitment.
    pub pin_spki: Option<ContentDigest>,
    /// Optional explicit PEM CA bundle path bound by the rule commitment.
    pub ca_pem_path: Option<PathBuf>,
    /// Optional pinned SHA-256 digest of the PEM CA bundle bytes referenced by `ca_pem_path`.
    pub ca_pem_digest: Option<ContentDigest>,
    /// Explicit opt-in to host OS root CAs bound by the rule commitment.
    pub use_system_roots: bool,
    /// Optional explicit visual disclosure approval bound by the rule commitment.
    pub visual_approval: Option<ContentDigest>,
    /// Maximum bounded pre-commit retries.
    pub max_retries: u8,
    /// Network timeout in milliseconds.
    pub timeout_ms: u64,
    /// Logical timestamp when this intent was admitted.
    pub admitted_at_ns: i128,
    /// Whether this intent owns the single in-flight half-open circuit-breaker probe slot.
    pub(crate) is_half_open_probe: bool,
    /// Storage-owned exact source/privacy context for explicit single-sensor witnesses.
    pub(crate) single_sensor_source: Option<StandingSingleSensorSource>,
}

impl StandingAlertIntent {
    /// Converts this admitted intent into structured webhook metadata bound into
    /// [`HttpsWebhookTarget::route_digest`] and serialized inside `"event"` on the wire.
    #[must_use]
    pub fn to_webhook_standing_metadata(&self) -> WebhookStandingMetadata {
        WebhookStandingMetadata {
            corroboration: Some(self.corroboration.to_owned()),
            policy_basis: Some(self.policy_basis.as_str().to_owned()),
            rule_id: Some(self.rule_id.clone()),
            feedback: self.feedback.as_ref().map(|fb| WebhookFeedbackAction {
                event_id: fb.event_id.clone(),
                revision_digest: fb.revision_digest,
                verdicts: fb.verdicts.iter().map(|v| (*v).to_owned()).collect(),
            }),
        }
    }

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
    /// Live event lacks an intact retained fusion proof bound to its exact committed revision.
    InvalidRetainedEvidence,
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
    /// Rule circuit breaker is currently open (or a single half-open probe is already in flight).
    CircuitOpen,
    /// Bounded pending standing-alert queue is full; refused without evicting unsent intents.
    QueueFull,
    /// Non-evictable `Indeterminate` tracking capacity exhausted; fail closed to prevent resend.
    IndeterminateCapacityExhausted,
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
    /// Historical name for endpoint acceptance (`2xx`). Recipient delivery remains unknown.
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
    HalfOpen { probe_in_flight: bool },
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
        if self.tokens >= burst {
            self.tokens = burst;
            self.last_refill_ns = now_ns;
            return;
        }
        let elapsed = now_ns.abs_diff(self.last_refill_ns);
        let period = u128::from(refill_period_ns);
        let gained = elapsed / period;
        if gained > 0 {
            let gained_u32 = u32::try_from(gained).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(gained_u32).min(burst);
            if self.tokens == burst {
                self.last_refill_ns = now_ns;
            } else {
                let consumed_ns = gained.saturating_mul(period);
                let advance = i128::try_from(consumed_ns).unwrap_or(i128::MAX);
                self.last_refill_ns = self.last_refill_ns.saturating_add(advance);
            }
        }
    }
}

struct StandingAdmissionCandidate {
    dedup_key: (String, String, u64),
    cooldown_key: (String, String, String),
    runtime: RuleRuntimeState,
    entering_half_open: bool,
}

/// Stateful, bounded standing-alert evaluator owned by [`crate::DaemonSupervisor`].
#[derive(Clone, Debug, Default)]
pub struct StandingAlertEngine {
    rules: Vec<StandingAlertRule>,
    runtime: BTreeMap<String, RuleRuntimeState>,
    cooldowns: BTreeMap<(String, String, String), i128>,
    dispatched_order: VecDeque<(String, String, u64)>,
    dispatched_set: BTreeSet<(String, String, u64)>,
    /// Permanent non-evictable set of post-commit ambiguous `(rule_id, event_id, revision)` keys.
    indeterminate_keys: BTreeSet<(String, String, u64)>,
    /// Sticky revoked rule commitments; cannot be un-revoked by re-supplying `revoked: false`.
    revoked_commitments: BTreeSet<ContentDigest>,
    revocation_overflow: bool,
    pending_intents: VecDeque<StandingAlertIntent>,
    total_admitted: u64,
    total_suppressed: u64,
}

impl StandingAlertEngine {
    /// Creates an engine initialized with validated standing alert rules from a site manifest.
    #[must_use]
    pub fn new(rules: Vec<StandingAlertRule>) -> Self {
        let mut engine = Self {
            rules: Vec::new(),
            runtime: BTreeMap::new(),
            cooldowns: BTreeMap::new(),
            dispatched_order: VecDeque::new(),
            dispatched_set: BTreeSet::new(),
            indeterminate_keys: BTreeSet::new(),
            revoked_commitments: BTreeSet::new(),
            revocation_overflow: false,
            pending_intents: VecDeque::new(),
            total_admitted: 0,
            total_suppressed: 0,
        };
        for rule in &rules {
            if rule.revoked {
                engine.record_revoked_commitment(rule.commitment_digest());
            }
        }
        engine.rules = dedup_rules_by_id(rules);
        engine
    }

    fn record_revoked_commitment(&mut self, commitment: ContentDigest) {
        if self.revoked_commitments.contains(&commitment) {
            return;
        }
        if self.revoked_commitments.len() >= MAX_REVOKED_COMMITMENTS {
            self.revocation_overflow = true;
            return;
        }
        self.revoked_commitments.insert(commitment);
    }

    /// Returns `true` if `commitment` has been revoked stickily (or revocation capacity overflowed).
    #[must_use]
    pub fn is_commitment_revoked(&self, commitment: ContentDigest) -> bool {
        self.revocation_overflow || self.revoked_commitments.contains(&commitment)
    }

    /// Returns `true` if `(rule_id, event_id, revision)` was ever observed `Indeterminate`.
    #[must_use]
    pub fn is_indeterminate(&self, rule_id: &str, event_id: &str, revision: u64) -> bool {
        self.indeterminate_keys
            .contains(&(rule_id.to_owned(), event_id.to_owned(), revision))
    }

    /// Returns the number of permanently pinned `Indeterminate` dedup keys.
    #[must_use]
    pub fn indeterminate_count(&self) -> usize {
        self.indeterminate_keys.len()
    }

    /// Returns `true` iff the rule authorizing `intent` is still active, approved, and unrevoked.
    #[must_use]
    pub fn is_intent_still_authorized(&self, intent: &StandingAlertIntent) -> bool {
        if self.revocation_overflow
            || self
                .revoked_commitments
                .contains(&intent.rule_approval_digest)
        {
            return false;
        }
        self.rules.iter().any(|rule| {
            rule.rule_id == intent.rule_id
                && rule.enabled
                && !rule.revoked
                && !self.revoked_commitments.contains(&rule.commitment_digest())
                && rule.has_valid_approval()
                && rule.approval_digest == intent.rule_approval_digest
        })
    }

    /// Hot-reloads standing rules while preserving cooldown, circuit-breaker, sticky revocation,
    /// indeterminate pins, and dispatched deduplication history so a reload never causes duplicate
    /// alert storms or un-revokes a revoked rule commitment.
    pub fn reload_rules(&mut self, rules: Vec<StandingAlertRule>) {
        let old_revoked: Vec<ContentDigest> = self
            .rules
            .iter()
            .filter(|r| r.revoked)
            .map(StandingAlertRule::commitment_digest)
            .collect();
        for commitment in old_revoked {
            self.record_revoked_commitment(commitment);
        }
        for rule in &rules {
            if rule.revoked {
                self.record_revoked_commitment(rule.commitment_digest());
            }
        }
        let rules = dedup_rules_by_id(rules);
        let bursts_by_id: BTreeMap<&str, u32> = rules
            .iter()
            .map(|r| (r.rule_id.as_str(), r.burst_capacity))
            .collect();
        self.runtime.retain(|id, rt| {
            if let Some(&burst) = bursts_by_id.get(id.as_str()) {
                rt.tokens = rt.tokens.min(burst);
                true
            } else {
                false
            }
        });
        self.cooldowns
            .retain(|(rule_id, _, _), _| bursts_by_id.contains_key(rule_id.as_str()));
        // Drop any queued pending intents whose rule was removed, disabled, revoked, or changed,
        // and release any in-flight half-open probe slot on retained rules whose probe was dropped.
        let overflow = self.revocation_overflow;
        let revoked_set = &self.revoked_commitments;
        let mut dropped_rule_ids: Vec<String> = Vec::new();
        self.pending_intents.retain(|intent| {
            let keep = !overflow
                && !revoked_set.contains(&intent.rule_approval_digest)
                && rules.iter().any(|rule| {
                    rule.rule_id == intent.rule_id
                        && rule.enabled
                        && !rule.revoked
                        && !revoked_set.contains(&rule.commitment_digest())
                        && rule.has_valid_approval()
                        && rule.approval_digest == intent.rule_approval_digest
                });
            if !keep && intent.is_half_open_probe {
                dropped_rule_ids.push(intent.rule_id.clone());
            }
            keep
        });
        for rule_id in dropped_rule_ids {
            self.release_half_open_probe(&rule_id);
        }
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

    /// Pops the oldest queued live alert intent in FIFO order without evicting remaining items.
    pub fn pop_pending(&mut self) -> Option<StandingAlertIntent> {
        self.pending_intents.pop_front()
    }

    /// Re-queues an unsent fresh intent to the front of the pending queue (e.g. after cooperative
    /// mid-batch cancellation). Returns `false` if the bounded queue is full.
    pub fn requeue_pending_front(&mut self, intent: StandingAlertIntent) -> bool {
        if self.pending_intents.len() >= MAX_PENDING_STANDING_ALERTS {
            return false;
        }
        self.pending_intents.push_front(intent);
        true
    }

    /// Releases an unconsumed `HalfOpen { probe_in_flight: true }` slot when a probe intent is
    /// dropped or skipped before calling `record_outcome`, preventing permanent circuit lockout.
    pub fn release_half_open_probe(&mut self, rule_id: &str) {
        if let Some(rt) = self.runtime.get_mut(rule_id)
            && matches!(
                rt.circuit,
                CircuitState::HalfOpen {
                    probe_in_flight: true
                }
            )
        {
            rt.circuit = CircuitState::HalfOpen {
                probe_in_flight: false,
            };
            for intent in &mut self.pending_intents {
                if intent.rule_id == rule_id {
                    intent.is_half_open_probe = false;
                }
            }
        }
    }

    /// Atomically checks whether an attempt may execute for `rule_id` at `now_ns`.
    /// Returns `None` when blocked by an open or already-probing circuit breaker, `Some(false)`
    /// when closed, and `Some(true)` when transitioning expired `Open` or idle `HalfOpen` into
    /// `HalfOpen { probe_in_flight: true }` (caller owns the single half-open probe).
    fn try_claim_slot(&mut self, rule_id: &str, now_ns: i128) -> Option<bool> {
        let Some(rt) = self.runtime.get_mut(rule_id) else {
            return Some(false);
        };
        match rt.circuit {
            CircuitState::Closed { .. } => Some(false),
            CircuitState::Open { reopen_at_ns } if now_ns < reopen_at_ns => None,
            CircuitState::Open { .. }
            | CircuitState::HalfOpen {
                probe_in_flight: false,
            } => {
                rt.circuit = CircuitState::HalfOpen {
                    probe_in_flight: true,
                };
                Some(true)
            }
            CircuitState::HalfOpen {
                probe_in_flight: true,
            } => None,
        }
    }

    /// Atomically checks whether a due retry may execute for `rule_id` at `now_ns`, transitioning
    /// an expired `Open` or idle `HalfOpen` breaker to `HalfOpen { probe_in_flight: true }` so
    /// retries obey single-probe half-open gating.
    pub fn try_claim_retry_slot(&mut self, rule_id: &str, now_ns: i128) -> bool {
        self.try_claim_slot(rule_id, now_ns).is_some()
    }

    /// Drains currently queued live alert intents in FIFO order without stopping the daemon.
    pub fn drain_pending(&mut self) -> Vec<StandingAlertIntent> {
        self.pending_intents.drain(..).collect()
    }

    /// Binds storage's retained source only to the just-admitted matching single-sensor witness.
    /// The unbound compatibility API cannot enter the daemon's guarded effect path by itself.
    pub(crate) fn bind_single_sensor_source(
        &mut self,
        event_id: &EventId,
        witness_digest: ContentDigest,
        source: StandingSingleSensorSource,
    ) {
        for intent in &mut self.pending_intents {
            if &intent.event_id == event_id
                && intent.event_revision_digest == witness_digest
                && intent.policy_basis == AlertPolicyBasis::OperatorStandingSingleSensorRule
            {
                intent.single_sensor_source = Some(source.clone());
            }
        }
    }

    /// Evaluates a newly committed live event only after replaying its retained fusion proof.
    ///
    /// The caller supplies the authority root returned by the successful storage commit. The
    /// revision digest must exactly match `event`, and the proof must bind its complete support
    /// identities and failure domains. Missing, substituted, or invalid evidence fails closed
    /// for every rule, including opt-in single-sensor rules, without consuming admission state.
    /// Historical proof replay does not establish current custody or permission to dispatch.
    pub fn evaluate_retained_and_enqueue(
        &mut self,
        event: &EventHypothesis,
        event_root: ContentDigest,
        event_revision_digest: ContentDigest,
        retained_proof: Option<&LiveDecisionArtifacts>,
        now_ns: i128,
    ) -> Vec<StandingAlertDecision> {
        match verified_retained_support(event, event_root, event_revision_digest, retained_proof) {
            Ok(two_domains) => self.enqueue_verified_support(
                event,
                event_root,
                event_revision_digest,
                now_ns,
                two_domains,
            ),
            Err(reason) => {
                let mut decisions = Vec::with_capacity(self.rules.len());
                for rule in &self.rules {
                    self.total_suppressed = self.total_suppressed.saturating_add(1);
                    decisions.push(StandingAlertDecision::Suppressed {
                        rule_id: rule.rule_id.clone(),
                        reason,
                    });
                }
                decisions
            }
        }
    }

    /// Evaluates an already verified canonical event against all configured standing rules.
    ///
    /// Compatibility API: callers must verify the complete evidence closure and establish that
    /// supporting `failure_domain` values are normalized independent cluster IDs before calling.
    /// New live daemon events must use [`Self::evaluate_retained_and_enqueue`].
    ///
    /// When `pending_intents.len() >= MAX_PENDING_STANDING_ALERTS`, new matches are rejected with
    /// [`SuppressionReason::QueueFull`] without mutating token buckets, cooldowns, or dedup sets.
    pub fn evaluate_and_enqueue(
        &mut self,
        event: &EventHypothesis,
        event_root: ContentDigest,
        event_revision_digest: ContentDigest,
        now_ns: i128,
    ) -> Vec<StandingAlertDecision> {
        self.enqueue_verified_support(
            event,
            event_root,
            event_revision_digest,
            now_ns,
            has_two_normalized_supporting_clusters(event),
        )
    }

    fn enqueue_verified_support(
        &mut self,
        event: &EventHypothesis,
        event_root: ContentDigest,
        event_revision_digest: ContentDigest,
        now_ns: i128,
        two_domains: bool,
    ) -> Vec<StandingAlertDecision> {
        let mut decisions = Vec::with_capacity(self.rules.len());
        let rules_snapshot = self.rules.clone();
        for rule in &rules_snapshot {
            match self.evaluate_one_fields(
                rule,
                &event.event_id,
                event.revision,
                event.state,
                event.kind,
                &event.zone_ids,
                two_domains,
                event_root,
                event_revision_digest,
                now_ns,
                true,
            ) {
                Ok(intent) => {
                    self.total_admitted = self.total_admitted.saturating_add(1);
                    self.pending_intents.push_back(intent.clone());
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

    /// Cheap conservative preflight before retaining a single-sensor source. A false result
    /// proves every opt-in rule is already ineligible; true still requires current source
    /// authority and the ordinary evaluator. No counters, tokens, queue, dedup, cooldown or
    /// circuit state are changed, including when a token refill or half-open probe is due.
    #[must_use]
    pub(crate) fn could_admit_single_sensor_witness(
        &self,
        event_id: &EventId,
        kind: EventKind,
        zone_ids: &[String],
        now_ns: i128,
    ) -> bool {
        self.rules.iter().any(|rule| {
            rule.policy_basis == AlertPolicyBasis::OperatorStandingSingleSensorRule
                && self
                    .check_admission(
                        rule,
                        event_id,
                        1,
                        EventState::Witnessed,
                        kind,
                        zone_ids,
                        false,
                        now_ns,
                        true,
                    )
                    .is_ok()
        })
    }

    /// Preserves suppression telemetry after the immutable preflight refused every opt-in rule.
    /// This does not reserve any admission state or create an intent from an unverified source.
    pub(crate) fn record_single_sensor_preflight_suppression(&mut self) {
        let suppressed = self
            .rules
            .iter()
            .filter(|rule| rule.policy_basis == AlertPolicyBasis::OperatorStandingSingleSensorRule)
            .count() as u64;
        self.total_suppressed = self.total_suppressed.saturating_add(suppressed);
    }

    /// Evaluates an opt-in single-sensor witness (`EventState::Witnessed`, revision `1`,
    /// single failure domain) directly in the authority plane without fabricating synthetic
    /// cognition-plane probability intervals or decision paths (`RC-06`).
    pub fn evaluate_single_sensor_witness_and_enqueue(
        &mut self,
        event_id: &EventId,
        kind: EventKind,
        zone_ids: &[String],
        event_root: ContentDigest,
        witness_digest: ContentDigest,
        now_ns: i128,
    ) -> Vec<StandingAlertDecision> {
        let mut decisions = Vec::with_capacity(self.rules.len());
        let rules_snapshot = self.rules.clone();
        for rule in &rules_snapshot {
            if rule.policy_basis != AlertPolicyBasis::OperatorStandingSingleSensorRule {
                continue;
            }
            match self.evaluate_one_fields(
                rule,
                event_id,
                1,
                EventState::Witnessed,
                kind,
                zone_ids,
                false,
                event_root,
                witness_digest,
                now_ns,
                true,
            ) {
                Ok(intent) => {
                    self.total_admitted = self.total_admitted.saturating_add(1);
                    self.pending_intents.push_back(intent.clone());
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

    /// Evaluates one already verified canonical event against every standing rule.
    ///
    /// As with [`Self::evaluate_and_enqueue`], the caller must verify the full evidence closure
    /// and normalized independent cluster IDs. This low-level compatibility API does not replay
    /// proof; live daemon admission must use [`Self::evaluate_retained_and_enqueue`].
    pub fn evaluate(
        &mut self,
        event: &EventHypothesis,
        event_root: ContentDigest,
        event_revision_digest: ContentDigest,
        now_ns: i128,
    ) -> Vec<StandingAlertDecision> {
        let two_domains = has_two_normalized_supporting_clusters(event);
        let mut decisions = Vec::with_capacity(self.rules.len());
        let rules_snapshot = self.rules.clone();
        for rule in &rules_snapshot {
            match self.evaluate_one_fields(
                rule,
                &event.event_id,
                event.revision,
                event.state,
                event.kind,
                &event.zone_ids,
                two_domains,
                event_root,
                event_revision_digest,
                now_ns,
                false,
            ) {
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

    /// Shared read-only admission checks. Only one bounded per-rule runtime is copied;
    /// refill and half-open eligibility remain provisional until verified admission commits.
    #[allow(clippy::too_many_arguments)]
    fn check_admission(
        &self,
        rule: &StandingAlertRule,
        event_id: &EventId,
        event_revision: u64,
        event_state: EventState,
        event_kind: EventKind,
        zone_ids: &[String],
        has_two_supporting_domains: bool,
        now_ns: i128,
        check_queue_cap: bool,
    ) -> Result<StandingAdmissionCandidate, SuppressionReason> {
        let commitment = rule.commitment_digest();
        if self.revocation_overflow
            || rule.revoked
            || self.revoked_commitments.contains(&commitment)
        {
            return Err(SuppressionReason::Revoked);
        }
        if !rule.enabled {
            return Err(SuppressionReason::Disabled);
        }
        if !is_valid_non_zero_sha256(rule.approval_digest) || rule.approval_digest != commitment {
            return Err(SuppressionReason::ApprovalMismatch);
        }
        match event_state {
            EventState::Resolved
            | EventState::Rejected
            | EventState::Indeterminate
            | EventState::AlertDelivered => {
                return Err(SuppressionReason::TerminalOrRejectedState);
            }
            EventState::Corroborated | EventState::Adjudicated => {
                if !has_two_supporting_domains
                    && rule.policy_basis != AlertPolicyBasis::OperatorStandingSingleSensorRule
                {
                    return Err(SuppressionReason::RequiresCorroboration);
                }
            }
            EventState::Hypothesized | EventState::Witnessed => {
                if rule.policy_basis != AlertPolicyBasis::OperatorStandingSingleSensorRule {
                    return Err(SuppressionReason::RequiresCorroboration);
                }
            }
        }
        let kind_str = event_kind.as_str();
        if rule.kinds.is_empty() {
            if event_kind == EventKind::BenignRoutine {
                return Err(SuppressionReason::BenignRoutineExcluded);
            }
        } else if !rule.kinds.contains(kind_str) {
            return Err(SuppressionReason::KindFiltered);
        }
        if !rule.zones.is_empty() && !zone_ids.iter().any(|z| rule.zones.contains(z)) {
            return Err(SuppressionReason::ZoneFiltered);
        }

        if self.indeterminate_keys.len() >= MAX_INDETERMINATE_KEYS {
            return Err(SuppressionReason::IndeterminateCapacityExhausted);
        }

        let dedup_key = (
            rule.rule_id.clone(),
            event_id.as_str().to_owned(),
            event_revision,
        );
        if self.indeterminate_keys.contains(&dedup_key) || self.dispatched_set.contains(&dedup_key)
        {
            return Err(SuppressionReason::AlreadyDispatched);
        }
        if check_queue_cap && self.pending_intents.len() >= MAX_PENDING_STANDING_ALERTS {
            return Err(SuppressionReason::QueueFull);
        }

        let canonical_zone_key = canonical_zones_cooldown_key(zone_ids);
        let cooldown_key = (
            rule.rule_id.clone(),
            canonical_zone_key,
            kind_str.to_owned(),
        );
        if let Some(&until_ns) = self.cooldowns.get(&cooldown_key)
            && now_ns < until_ns
        {
            return Err(SuppressionReason::CooldownActive);
        }

        // Validate circuit state and token bucket on a local copy before committing any mutation.
        let mut candidate_rt = self
            .runtime
            .get(&rule.rule_id)
            .cloned()
            .unwrap_or_else(|| RuleRuntimeState::new(rule.burst_capacity, now_ns));
        let entering_half_open = match candidate_rt.circuit {
            CircuitState::Open { reopen_at_ns } if now_ns < reopen_at_ns => {
                return Err(SuppressionReason::CircuitOpen);
            }
            CircuitState::Open { .. }
            | CircuitState::HalfOpen {
                probe_in_flight: false,
            } => true,
            CircuitState::HalfOpen {
                probe_in_flight: true,
            } => {
                return Err(SuppressionReason::CircuitOpen);
            }
            CircuitState::Closed { .. } => false,
        };
        candidate_rt.refill(rule.burst_capacity, rule.refill_period_ns, now_ns);
        if candidate_rt.tokens == 0 {
            return Err(SuppressionReason::RateLimited);
        }

        Ok(StandingAdmissionCandidate {
            dedup_key,
            cooldown_key,
            runtime: candidate_rt,
            entering_half_open,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_one_fields(
        &mut self,
        rule: &StandingAlertRule,
        event_id: &EventId,
        event_revision: u64,
        event_state: EventState,
        event_kind: EventKind,
        zone_ids: &[String],
        has_two_supporting_domains: bool,
        event_root: ContentDigest,
        event_revision_digest: ContentDigest,
        now_ns: i128,
        check_queue_cap: bool,
    ) -> Result<StandingAlertIntent, SuppressionReason> {
        let StandingAdmissionCandidate {
            dedup_key,
            cooldown_key,
            runtime: mut candidate_rt,
            entering_half_open,
        } = self.check_admission(
            rule,
            event_id,
            event_revision,
            event_state,
            event_kind,
            zone_ids,
            has_two_supporting_domains,
            now_ns,
            check_queue_cap,
        )?;
        let kind_str = event_kind.as_str();
        let primary_zone = zone_ids
            .first()
            .cloned()
            .unwrap_or_else(|| "default".to_owned());

        // Derive deterministic IDs BEFORE mutating tokens, cooldowns, circuit, or dedup state.
        let (operation_id, idempotency_key) = derive_standing_ids(
            &rule.rule_id,
            &rule.webhook_url,
            event_id,
            event_revision,
            event_revision_digest,
        )?;

        // Commit state transitions only after every fallible check has succeeded.
        candidate_rt.tokens -= 1;
        if entering_half_open {
            candidate_rt.circuit = CircuitState::HalfOpen {
                probe_in_flight: true,
            };
        }
        self.runtime.insert(rule.rule_id.clone(), candidate_rt);

        if self.cooldowns.len() >= MAX_COOLDOWN_ENTRIES
            && !self.cooldowns.contains_key(&cooldown_key)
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

        let corroboration = if matches!(
            event_state,
            EventState::Corroborated | EventState::Adjudicated
        ) && has_two_supporting_domains
        {
            "multi_sensor"
        } else if rule.policy_basis == AlertPolicyBasis::OperatorStandingSingleSensorRule {
            "none_single_sensor"
        } else {
            "insufficient"
        };
        let is_single_sensor = corroboration == "none_single_sensor";
        let feedback = rule.include_feedback_link.then(|| FeedbackActionPayload {
            event_id: event_id.as_str().to_owned(),
            revision_digest: event_revision_digest,
            verdicts: ["true_positive", "false_positive", "benign_routine"],
        });
        let base_summary = format!(
            "{kind_str} in {primary_zone} (event {} r{}, state={})",
            event_id.as_str(),
            event_revision,
            event_state.as_str(),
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
            escape_json(event_id.as_str()),
            event_revision,
            escape_json(kind_str),
            escape_json(event_state.as_str()),
            feedback_json,
        );

        Ok(StandingAlertIntent {
            rule_id: rule.rule_id.clone(),
            rule_approval_digest: rule.approval_digest,
            policy_basis: rule.policy_basis,
            corroboration,
            operation_id,
            idempotency_key,
            event_id: event_id.clone(),
            event_revision,
            event_root,
            event_revision_digest,
            event_kind: kind_str.to_owned(),
            event_lifecycle: event_state.as_str().to_owned(),
            zone_ids: zone_ids.to_vec(),
            summary,
            structured_metadata_json,
            feedback,
            target_id: rule.target_id.clone(),
            webhook_url: rule.webhook_url.clone(),
            secret_id: rule.secret_id.clone(),
            pin_spki: rule.pin_spki,
            ca_pem_path: rule.ca_pem_path.clone(),
            ca_pem_digest: rule.ca_pem_digest,
            use_system_roots: rule.use_system_roots,
            visual_approval: rule.visual_approval,
            max_retries: rule.max_retries,
            timeout_ms: rule.timeout_ms,
            admitted_at_ns: now_ns,
            single_sensor_source: None,
            is_half_open_probe: entering_half_open,
        })
    }

    fn mark_dispatched(&mut self, key: (String, String, u64)) {
        if self.dispatched_set.insert(key.clone()) {
            self.dispatched_order.push_back(key);
            while self.dispatched_order.len() > MAX_DISPATCHED_KEYS {
                if let Some(evicted) = self.dispatched_order.pop_front() {
                    // Never evict keys pinned in `indeterminate_keys` (checked independently).
                    self.dispatched_set.remove(&evicted);
                }
            }
        }
    }

    /// Updates circuit-breaker state and non-evictable `Indeterminate` tracking after a dispatch
    /// attempt for `(rule_id, event_id, revision)`.
    ///
    /// - [`StandingDeliveryOutcome::Delivered`]: closes circuit breaker; keeps dedup key.
    /// - [`StandingDeliveryOutcome::Indeterminate`]: inserts `(rule_id, event_id, revision)` into
    ///   the permanent non-evictable `indeterminate_keys` set (**never resend**), and re-opens the
    ///   circuit breaker if a half-open probe went ambiguous.
    /// - [`StandingDeliveryOutcome::FailedBeforeSend`]: increments consecutive failures and trips
    ///   the circuit breaker once `circuit_breaker_threshold` is reached (or immediately from
    ///   `HalfOpen`).
    pub fn record_outcome(
        &mut self,
        rule_id: &str,
        event_id: &str,
        revision: u64,
        outcome: StandingDeliveryOutcome,
        now_ns: i128,
    ) {
        if outcome == StandingDeliveryOutcome::Indeterminate {
            // Pin permanently even if the rule was removed or reloaded while in flight.
            self.indeterminate_keys
                .insert((rule_id.to_owned(), event_id.to_owned(), revision));
        }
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
        let was_half_open = matches!(rt.circuit, CircuitState::HalfOpen { .. });
        match outcome {
            StandingDeliveryOutcome::Delivered => {
                rt.circuit = CircuitState::Closed {
                    consecutive_failures: 0,
                };
            }
            StandingDeliveryOutcome::Indeterminate => match rt.circuit {
                CircuitState::HalfOpen { .. } => {
                    rt.circuit = CircuitState::Open {
                        reopen_at_ns: now_ns.saturating_add(i128::from(cooldown_ns)),
                    };
                }
                CircuitState::Open { reopen_at_ns } if now_ns >= reopen_at_ns => {
                    rt.circuit = CircuitState::Open {
                        reopen_at_ns: now_ns.saturating_add(i128::from(cooldown_ns)),
                    };
                }
                CircuitState::Closed { .. } | CircuitState::Open { .. } => {}
            },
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
                CircuitState::HalfOpen { .. } => {
                    rt.circuit = CircuitState::Open {
                        reopen_at_ns: now_ns.saturating_add(i128::from(cooldown_ns)),
                    };
                }
                CircuitState::Open { reopen_at_ns } if now_ns >= reopen_at_ns => {
                    rt.circuit = CircuitState::Open {
                        reopen_at_ns: now_ns.saturating_add(i128::from(cooldown_ns)),
                    };
                }
                CircuitState::Open { .. } => {}
            },
        }
        let left_half_open = was_half_open && !matches!(rt.circuit, CircuitState::HalfOpen { .. });
        if left_half_open {
            for intent in &mut self.pending_intents {
                if intent.rule_id == rule_id {
                    intent.is_half_open_probe = false;
                }
            }
        }
    }

    /// Returns `true` iff `rule_id`'s circuit breaker currently holds an in-flight `HalfOpen` probe.
    fn has_active_half_open_probe(&self, rule_id: &str) -> bool {
        matches!(
            self.runtime.get(rule_id).map(|r| r.circuit),
            Some(CircuitState::HalfOpen {
                probe_in_flight: true
            })
        )
    }

    /// Returns `true` if the named rule's circuit breaker is currently open (or already running a
    /// single `HalfOpen` probe) at `now_ns`.
    #[must_use]
    pub fn is_circuit_open(&self, rule_id: &str, now_ns: i128) -> bool {
        matches!(
            self.runtime.get(rule_id).map(|r| r.circuit),
            Some(CircuitState::Open { reopen_at_ns }) if now_ns < reopen_at_ns
        ) || matches!(
            self.runtime.get(rule_id).map(|r| r.circuit),
            Some(CircuitState::HalfOpen {
                probe_in_flight: true
            })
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

/// Loads the explicit fail-closed [`TlsTrustPolicy`] declared on `intent`.
/// Never disables TLS verification; refuses when no trust anchor is configured.
pub fn load_standing_rule_trust_policy(
    intent: &StandingAlertIntent,
) -> Result<TlsTrustPolicy, NotifyError> {
    let mut policy = if let Some(ca_path) = &intent.ca_pem_path {
        if intent.use_system_roots {
            return Err(NotifyError::tls_cert(
                "standing rule cannot combine ca_pem_path with use_system_roots",
            ));
        }
        let pem = read_ca_pem_checked(ca_path, intent.ca_pem_digest)?;
        TlsTrustPolicy::from_pem_bundle(&pem)
            .map_err(|err| NotifyError::tls_cert(err.to_string()))?
    } else if intent.use_system_roots {
        TlsTrustPolicy::from_system_roots().map_err(|err| NotifyError::tls_cert(err.to_string()))?
    } else if let Some(pin) = intent.pin_spki {
        TlsTrustPolicy::from_pinned_leaf_spki(pin)
    } else {
        return Err(NotifyError::tls_cert(
            "standing alert rule requires explicit pin_spki, ca_pem_path, or use_system_roots",
        ));
    };
    if let Some(pin) = intent.pin_spki
        && (intent.ca_pem_path.is_some() || intent.use_system_roots)
    {
        policy = policy.with_pinned_leaf_spki(pin);
    }
    Ok(policy)
}

/// Opens a regular file without following symlinks or blocking on FIFOs (`O_NOFOLLOW | O_NONBLOCK`).
pub(crate) fn open_regular_nofollow(path: &Path) -> Result<File, std::io::Error> {
    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64",
            )
        ),
        all(
            target_os = "linux",
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
            )
        ),
        target_os = "macos",
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64",
            )
        ))]
        const FLAGS: i32 = 0o400_000 | 0o4_000;
        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
            )
        ))]
        const FLAGS: i32 = 0o100_000 | 0o4_000;
        #[cfg(target_os = "macos")]
        const FLAGS: i32 = 0x0100 | 0x0004;

        let mut opts = OpenOptions::new();
        opts.read(true).custom_flags(FLAGS);
        opts.open(path)
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64",
            )
        ),
        all(
            target_os = "linux",
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
            )
        ),
        target_os = "macos",
    )))]
    {
        let _ = path;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "O_NOFOLLOW/O_NONBLOCK unsupported on target platform",
        ))
    }
}

fn read_ca_pem_checked(
    path: &Path,
    expected_digest: Option<ContentDigest>,
) -> Result<String, NotifyError> {
    validate_ca_pem_path(path, "standing_alert")
        .map_err(|err| NotifyError::tls_cert(err.to_string()))?;
    let meta = fs::symlink_metadata(path)
        .map_err(|err| NotifyError::tls_cert(format!("cannot stat ca_pem_path: {err}")))?;
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_PEM_BUNDLE_BYTES as u64
    {
        return Err(NotifyError::tls_cert(
            "ca_pem_path must be a regular non-symlink file <= 256 KiB",
        ));
    }
    let file = open_regular_nofollow(path)
        .map_err(|err| NotifyError::tls_cert(format!("cannot open ca_pem_path: {err}")))?;
    let opened_meta = file
        .metadata()
        .map_err(|err| NotifyError::tls_cert(format!("cannot stat opened ca_pem_path: {err}")))?;
    if !opened_meta.file_type().is_file() {
        return Err(NotifyError::tls_cert(
            "ca_pem_path must be a regular non-symlink file <= 256 KiB",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened_meta.dev() != meta.dev() || opened_meta.ino() != meta.ino() {
            return Err(NotifyError::tls_cert(
                "ca_pem_path file identity changed during open",
            ));
        }
    }
    let mut bytes = Vec::new();
    file.take((MAX_PEM_BUNDLE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| NotifyError::tls_cert(format!("cannot read ca_pem_path: {err}")))?;
    if bytes.len() > MAX_PEM_BUNDLE_BYTES {
        return Err(NotifyError::tls_cert("ca_pem_path exceeds 256 KiB bound"));
    }
    if let Some(expected) = expected_digest
        && ContentDigest::sha256(&bytes) != expected
    {
        return Err(NotifyError::tls_cert(
            "ca_pem_path SHA-256 digest does not match rule ca_pem_digest commitment",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| NotifyError::tls_cert("ca_pem_path must be valid UTF-8 PEM text"))
}

fn validate_trust_against_intent(
    intent: &StandingAlertIntent,
    trust: &TlsTrustPolicy,
) -> Result<(), NotifyError> {
    if intent.pin_spki.is_none() && intent.ca_pem_path.is_none() && !intent.use_system_roots {
        return Err(NotifyError::tls_cert(
            "standing alert rule requires explicit pin_spki, ca_pem_path, or use_system_roots",
        ));
    }
    if intent.ca_pem_path.is_some() && intent.use_system_roots {
        return Err(NotifyError::tls_cert(
            "standing rule cannot combine ca_pem_path with use_system_roots",
        ));
    }
    if trust.trusted_ca_certs_der.is_empty() && trust.pinned_leaf_spki_sha256.is_empty() {
        return Err(NotifyError::tls_cert(
            "standing alert requires explicit non-empty TLS trust policy",
        ));
    }
    if let Some(expected_pin) = intent.pin_spki {
        if !is_valid_non_zero_sha256(expected_pin) {
            return Err(NotifyError::tls_cert("standing rule pin_spki is invalid"));
        }
        if trust.pinned_leaf_spki_sha256.is_empty()
            || !trust
                .pinned_leaf_spki_sha256
                .iter()
                .all(|p| *p == expected_pin)
        {
            return Err(NotifyError::tls_cert(
                "supplied TlsTrustPolicy SPKI pins must exclusively match standing-rule pin",
            ));
        }
    }
    if (intent.ca_pem_path.is_some() || intent.use_system_roots)
        && trust.trusted_ca_certs_der.is_empty()
    {
        return Err(NotifyError::tls_cert(
            "supplied TlsTrustPolicy missing required CA trust anchors",
        ));
    }
    if let Some(ca_path) = &intent.ca_pem_path {
        let pem = read_ca_pem_checked(ca_path, intent.ca_pem_digest)?;
        let pinned_policy = TlsTrustPolicy::from_pem_bundle(&pem)
            .map_err(|err| NotifyError::tls_cert(err.to_string()))?;
        if trust.trusted_ca_certs_der != pinned_policy.trusted_ca_certs_der {
            return Err(NotifyError::tls_cert(
                "supplied TlsTrustPolicy CA anchors do not match rule ca_pem_path bundle",
            ));
        }
    }
    Ok(())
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
    dispatch_standing_alert_webhook_cancellable(
        journal,
        intent,
        trust,
        visual_attachment,
        secrets,
        secret_cx,
        dns,
        entropy,
        now_ns,
        None,
    )
}

/// Cancellable variant of [`dispatch_standing_alert_webhook`] forwarding a borrowed request/daemon
/// cancellation probe into [`NotifyDeadlineCx`].
#[allow(clippy::too_many_arguments)]
pub fn dispatch_standing_alert_webhook_cancellable(
    journal: &mut DurableEffectJournal,
    intent: &StandingAlertIntent,
    trust: TlsTrustPolicy,
    visual_attachment: Option<H3VisualAttachment>,
    secrets: &dyn SecretStore,
    secret_cx: &SecretAccessCx,
    dns: &dyn DnsResolver,
    entropy: &mut dyn EntropySource,
    now_ns: TimestampNs,
    cancellation_probe: Option<&(dyn Fn() -> bool + Sync)>,
) -> Result<fss_reference::notify::escalation::DispatchedNotification, NotifyError> {
    validate_trust_against_intent(intent, &trust)?;
    let has_visual = visual_attachment.is_some();
    let (disclosure, visual_approval) = if has_visual {
        (
            DisclosureProfile::EventMetadataVisualV1,
            intent.visual_approval,
        )
    } else {
        (DisclosureProfile::EventMetadataV1, None)
    };
    let payload = intent.to_notify_payload("https-webhook", visual_attachment);
    let target = HttpsWebhookTarget::new(
        &intent.target_id,
        &intent.webhook_url,
        intent.secret_id.clone(),
        trust,
        disclosure,
        Some(intent.rule_approval_digest),
        visual_approval,
    )?
    .with_standing_metadata(intent.to_webhook_standing_metadata());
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
    if journal
        .operation(&payload.operation_id)
        .is_none_or(|op| op.state.as_str() == "prepared")
    {
        prepare_notification_effect(journal, &payload, route_digest, approval, ob_id, now_ns)?;
    }
    let mut deadline = NotifyDeadlineCx::new(now_ns, Duration::from_millis(intent.timeout_ms))?;
    if let Some(probe) = cancellation_probe {
        deadline = deadline.with_cancellation_probe(probe);
    }
    let limits = NotifyLimits {
        max_request_bytes: if has_visual {
            MAX_VISUAL_REQUEST_BYTES
        } else {
            MAX_TEXT_REQUEST_BYTES
        },
        max_response_bytes: MAX_RESPONSE_BYTES,
    };
    dispatch_prepared_notification(
        journal,
        NotificationChannelTarget::HttpsWebhook(&target),
        &payload,
        secrets,
        secret_cx,
        dns,
        &deadline,
        limits,
        entropy,
    )
}

/// Summary counters returned by one bounded automatic standing-alert dispatch step (`RC-06`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StandingAlertDispatchReport {
    /// Total dispatch attempts issued during this tick step (`<= MAX_DISPATCHES_PER_TICK`).
    pub attempted: usize,
    /// Legacy counter of endpoint acceptances (`2xx`), without recipient delivery proof.
    pub delivered: usize,
    /// Attempts that failed strictly before wire commitment.
    pub failed_before_send: usize,
    /// Pre-send failures queued for a future bounded exponential-backoff retry.
    pub retry_scheduled: usize,
    /// Confirmed pre-send failures at the rule's retry limit or with backoff disabled.
    pub retry_exhausted: usize,
    /// Confirmed, retryable failures blocked by the bounded retry queue.
    pub retry_queue_full: usize,
    /// Pre-send failures without durable Failed state. Never schedule an automatic retry.
    pub retry_unconfirmed: usize,
    /// Post-write ambiguous outcomes permanently pinned against resend.
    pub indeterminate: usize,
    /// Intents dropped before dispatch because their rule was revoked, disabled, or modified.
    pub skipped_revoked: usize,
    /// Terminal event/source/privacy invalidations refused before any effect attempt.
    pub skipped_authority: usize,
    /// Intents skipped fail-closed because no unlocked vault was supplied.
    pub skipped_no_vault: usize,
    /// Intents rejected pre-send due to missing/invalid TLS trust policy configuration.
    pub skipped_trust_error: usize,
    /// Intents rejected pre-send due to invalid vault `SecretScope` or authority construction.
    pub skipped_scope_error: usize,
    /// Remaining queued pending + retry intents deferred to later ticks.
    pub deferred_remaining: usize,
}

type StandingAlertAttempt = Result<DispatchedNotification, NotifyError>;

struct DueStandingWork {
    base_intent: StandingAlertIntent,
    attempt: u8,
    prev_op: Option<OperationId>,
    owns_probe: bool,
}

#[derive(Clone, Debug)]
struct ScheduledStandingRetry {
    base_intent: StandingAlertIntent,
    attempt: u8,
    next_attempt_ns: i128,
    last_operation_id: OperationId,
}

/// Bounded per-tick standing-alert dispatcher executing automatic TLS 1.3 HMAC-signed webhook
/// deliveries and deterministic pre-send retries without stalling ingestion (`RC-06`).
#[derive(Clone, Debug)]
pub struct StandingAlertDispatcher {
    retry_queue: VecDeque<ScheduledStandingRetry>,
    principal: String,
    base_retry_delay_ns: u64,
    max_retry_delay_ns: u64,
    max_dispatches_per_tick: usize,
}

impl Default for StandingAlertDispatcher {
    fn default() -> Self {
        Self::new("principal:local-daemon")
    }
}

impl StandingAlertDispatcher {
    /// Creates a bounded dispatcher scoped to `principal` with default backoff & tick cap.
    #[must_use]
    pub fn new(principal: impl Into<String>) -> Self {
        Self {
            retry_queue: VecDeque::new(),
            principal: principal.into(),
            base_retry_delay_ns: DEFAULT_RETRY_BASE_DELAY_NS,
            max_retry_delay_ns: DEFAULT_RETRY_MAX_DELAY_NS,
            max_dispatches_per_tick: MAX_DISPATCHES_PER_TICK,
        }
    }

    /// Overrides the per-tick dispatch ceiling (clamped to `1..=MAX_DISPATCHES_PER_TICK`).
    #[must_use]
    pub fn with_max_per_tick(mut self, max_per_tick: usize) -> Self {
        self.max_dispatches_per_tick = max_per_tick.clamp(1, MAX_DISPATCHES_PER_TICK);
        self
    }

    /// Overrides retry backoff bounds (useful in deterministic tests).
    #[must_use]
    pub const fn with_retry_delays(mut self, base_delay_ns: u64, max_delay_ns: u64) -> Self {
        self.base_retry_delay_ns = base_delay_ns;
        self.max_retry_delay_ns = max_delay_ns;
        self
    }

    /// Returns count of scheduled pre-send retries waiting in memory.
    #[must_use]
    pub fn pending_retry_count(&self) -> usize {
        self.retry_queue.len()
    }

    /// Returns `true` iff there is at least one authorized, non-indeterminate fresh pending intent
    /// or due retry entry whose circuit breaker permits dispatch at `now_ns` without mutating queues
    /// (so `dispatch_batch` still counts revoked/indeterminate entries accurately).
    pub fn has_due_work(&mut self, engine: &StandingAlertEngine, now_ns: i128) -> bool {
        let has_pending = engine.pending_intents.iter().any(|intent| {
            engine.is_intent_still_authorized(intent)
                && !engine.is_indeterminate(
                    &intent.rule_id,
                    intent.event_id.as_str(),
                    intent.event_revision,
                )
                && ((intent.is_half_open_probe
                    && engine.has_active_half_open_probe(&intent.rule_id))
                    || !engine.is_circuit_open(&intent.rule_id, now_ns))
        });
        if has_pending {
            return true;
        }
        self.retry_queue.iter().any(|entry| {
            entry.next_attempt_ns <= now_ns
                && engine.is_intent_still_authorized(&entry.base_intent)
                && !engine.is_indeterminate(
                    &entry.base_intent.rule_id,
                    entry.base_intent.event_id.as_str(),
                    entry.base_intent.event_revision,
                )
                && !engine.is_circuit_open(&entry.base_intent.rule_id, now_ns)
        })
    }

    /// Opens (exclusively) the durable effect journal dedicated to automatic standing alerts at
    /// `<root_dir>/effects/standing_alerts.fssj`.
    pub fn open_journal(root_dir: &Path) -> Result<DurableEffectJournal, DaemonError> {
        let effects_dir = root_dir.join("effects");
        fs::create_dir_all(&effects_dir)
            .map_err(|err| DaemonError::io("create_effects_dir", err))?;
        DurableEffectJournal::open_exclusive(effects_dir.join("standing_alerts.fssj")).map_err(
            |err| DaemonError::InvalidConfig {
                detail: format!("failed opening standing alert effect journal: {err}"),
            },
        )
    }

    /// Drains and dispatches at most `max_dispatches_per_tick` due retries and newly admitted
    /// standing alerts, re-checking live rule revocation before every send.
    ///
    /// When `vault` is `None`, never transmits unsigned webhooks; counts skipped intents honestly.
    /// Compatibility API: its caller owns current source/privacy verification and fencing.
    /// The daemon always uses the guarded owner path instead.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_batch(
        &mut self,
        engine: &mut StandingAlertEngine,
        journal: &mut DurableEffectJournal,
        vault: Option<&dyn SecretStore>,
        dns: &dyn DnsResolver,
        entropy: &mut dyn EntropySource,
        now_ns: TimestampNs,
        is_cancelled: &(dyn Fn() -> bool + Sync),
        visual_provider: impl FnMut(&StandingAlertIntent) -> Option<H3VisualAttachment>,
    ) -> StandingAlertDispatchReport {
        self.dispatch_batch_with_authority(
            engine,
            journal,
            vault,
            dns,
            entropy,
            now_ns,
            is_cancelled,
            visual_provider,
            |_, action| Ok(action()),
        )
    }

    /// Production entry point. The owner must validate the exact current event/source/privacy
    /// and invoke the supplied bounded attempt while retaining its publication/retention guard.
    /// Visuals are resolved again inside that guard for every attempt, including retries.
    /// The visual callback must not reenter storage publication APIs while that gate is held.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dispatch_batch_with_authority(
        &mut self,
        engine: &mut StandingAlertEngine,
        journal: &mut DurableEffectJournal,
        vault: Option<&dyn SecretStore>,
        dns: &dyn DnsResolver,
        entropy: &mut dyn EntropySource,
        now_ns: TimestampNs,
        is_cancelled: &(dyn Fn() -> bool + Sync),
        mut visual_provider: impl FnMut(&StandingAlertIntent) -> Option<H3VisualAttachment>,
        mut with_authority: impl FnMut(
            &StandingAlertIntent,
            &mut dyn FnMut() -> StandingAlertAttempt,
        ) -> Result<StandingAlertAttempt, DaemonError>,
    ) -> StandingAlertDispatchReport {
        let mut report = StandingAlertDispatchReport::default();

        // Purge any queued retries whose rule was revoked, disabled, or replaced via live reload,
        // or whose key became permanently pinned as indeterminate.
        let before_retries = self.retry_queue.len();
        self.retry_queue
            .retain(|entry| engine.is_intent_still_authorized(&entry.base_intent));
        report.skipped_revoked = report
            .skipped_revoked
            .saturating_add(before_retries.saturating_sub(self.retry_queue.len()));
        let before_indet = self.retry_queue.len();
        self.retry_queue.retain(|entry| {
            !engine.is_indeterminate(
                &entry.base_intent.rule_id,
                entry.base_intent.event_id.as_str(),
                entry.base_intent.event_revision,
            )
        });
        report.indeterminate = report
            .indeterminate
            .saturating_add(before_indet.saturating_sub(self.retry_queue.len()));

        let mut remaining_budget = self.max_dispatches_per_tick;

        // 1. Collect due pre-send retries first (FIFO among due entries), enforcing single-probe
        // half-open gating atomically so multiple retries cannot burst past an expired Open breaker.
        let mut not_yet_due = VecDeque::with_capacity(self.retry_queue.len());
        let mut due_work: Vec<DueStandingWork> = Vec::with_capacity(remaining_budget);
        let mut claimed_probes: BTreeSet<String> = BTreeSet::new();
        while let Some(entry) = self.retry_queue.pop_front() {
            if remaining_budget > 0
                && entry.next_attempt_ns <= now_ns.0
                && let Some(owns_probe) =
                    engine.try_claim_slot(&entry.base_intent.rule_id, now_ns.0)
            {
                if owns_probe {
                    claimed_probes.insert(entry.base_intent.rule_id.clone());
                }
                remaining_budget -= 1;
                due_work.push(DueStandingWork {
                    base_intent: entry.base_intent,
                    attempt: entry.attempt,
                    prev_op: Some(entry.last_operation_id),
                    owns_probe,
                });
            } else {
                not_yet_due.push_back(entry);
            }
        }
        self.retry_queue = not_yet_due;

        // 2. Pull fresh admitted intents up to the remaining per-tick dispatch ceiling.
        // Non-probe intents blocked by an open or probing breaker are deferred without losing FIFO.
        let mut deferred_pending: Vec<StandingAlertIntent> = Vec::new();
        while remaining_budget > 0 {
            if is_cancelled() {
                break;
            }
            let Some(mut intent) = engine.pop_pending() else {
                break;
            };
            if !engine.is_intent_still_authorized(&intent) {
                if intent.is_half_open_probe && !claimed_probes.contains(&intent.rule_id) {
                    engine.release_half_open_probe(&intent.rule_id);
                }
                report.skipped_revoked = report.skipped_revoked.saturating_add(1);
                continue;
            }
            if engine.is_indeterminate(
                &intent.rule_id,
                intent.event_id.as_str(),
                intent.event_revision,
            ) {
                if intent.is_half_open_probe && !claimed_probes.contains(&intent.rule_id) {
                    engine.release_half_open_probe(&intent.rule_id);
                }
                report.indeterminate = report.indeterminate.saturating_add(1);
                continue;
            }
            let owns_probe = if intent.is_half_open_probe
                && engine.has_active_half_open_probe(&intent.rule_id)
                && claimed_probes.insert(intent.rule_id.clone())
            {
                true
            } else {
                intent.is_half_open_probe = false;
                if let Some(claimed_probe) = engine.try_claim_slot(&intent.rule_id, now_ns.0) {
                    if claimed_probe {
                        intent.is_half_open_probe = true;
                        claimed_probes.insert(intent.rule_id.clone());
                    }
                    claimed_probe
                } else {
                    deferred_pending.push(intent);
                    continue;
                }
            };
            remaining_budget -= 1;
            due_work.push(DueStandingWork {
                base_intent: intent,
                attempt: 0,
                prev_op: None,
                owns_probe,
            });
        }
        for intent in deferred_pending.into_iter().rev() {
            let _ = engine.requeue_pending_front(intent);
        }

        // 3. Execute collected work sequentially under explicit timeout and cancellation probes.
        let mut requeue_fresh: Vec<(StandingAlertIntent, bool)> = Vec::new();
        let mut requeue_retries: Vec<ScheduledStandingRetry> = Vec::new();
        for DueStandingWork {
            mut base_intent,
            attempt,
            prev_op,
            mut owns_probe,
        } in due_work
        {
            if is_cancelled() {
                if let Some(last_op) = prev_op {
                    if owns_probe {
                        engine.release_half_open_probe(&base_intent.rule_id);
                    }
                    requeue_retries.push(ScheduledStandingRetry {
                        base_intent,
                        attempt,
                        next_attempt_ns: now_ns.0,
                        last_operation_id: last_op,
                    });
                } else {
                    requeue_fresh.push((base_intent, owns_probe));
                }
                continue;
            }
            if !engine.is_intent_still_authorized(&base_intent) {
                if owns_probe {
                    engine.release_half_open_probe(&base_intent.rule_id);
                }
                report.skipped_revoked = report.skipped_revoked.saturating_add(1);
                continue;
            }
            if engine.is_indeterminate(
                &base_intent.rule_id,
                base_intent.event_id.as_str(),
                base_intent.event_revision,
            ) {
                if owns_probe {
                    engine.release_half_open_probe(&base_intent.rule_id);
                }
                report.indeterminate = report.indeterminate.saturating_add(1);
                continue;
            }
            if !owns_probe {
                if let Some(claimed_probe) = engine.try_claim_slot(&base_intent.rule_id, now_ns.0) {
                    if claimed_probe {
                        owns_probe = true;
                        if prev_op.is_none() {
                            base_intent.is_half_open_probe = true;
                        }
                    }
                } else {
                    if let Some(last_op) = prev_op {
                        requeue_retries.push(ScheduledStandingRetry {
                            base_intent,
                            attempt,
                            next_attempt_ns: now_ns.0,
                            last_operation_id: last_op,
                        });
                    } else {
                        requeue_fresh.push((base_intent, false));
                    }
                    continue;
                }
            }
            let Some(secret_store) = vault else {
                if owns_probe {
                    engine.release_half_open_probe(&base_intent.rule_id);
                }
                report.skipped_no_vault = report.skipped_no_vault.saturating_add(1);
                continue;
            };

            let dispatch_intent = if let Some(last_op) = prev_op.as_ref() {
                let confirmed_pre_send_failed = journal
                    .operation(last_op)
                    .is_some_and(|op| op.state.as_str() == "failed");
                if !confirmed_pre_send_failed {
                    engine.record_outcome(
                        &base_intent.rule_id,
                        base_intent.event_id.as_str(),
                        base_intent.event_revision,
                        StandingDeliveryOutcome::Indeterminate,
                        now_ns.0,
                    );
                    if owns_probe {
                        engine.release_half_open_probe(&base_intent.rule_id);
                    }
                    report.indeterminate = report.indeterminate.saturating_add(1);
                    continue;
                }
                let Ok((retry_op, retry_idem)) = derive_standing_retry_ids(&base_intent, attempt)
                else {
                    if owns_probe {
                        engine.release_half_open_probe(&base_intent.rule_id);
                    }
                    report.skipped_scope_error = report.skipped_scope_error.saturating_add(1);
                    continue;
                };
                let mut cloned = base_intent.clone();
                cloned.operation_id = retry_op;
                cloned.idempotency_key = retry_idem;
                cloned
            } else {
                base_intent.clone()
            };

            if let Some(existing) = journal.operation(&dispatch_intent.operation_id) {
                match existing.state.as_str() {
                    "prepared" => {}
                    "adapter_accepted" | "observed" | "verified" | "failed" | "cancelled" => {
                        if owns_probe {
                            engine.release_half_open_probe(&base_intent.rule_id);
                        }
                        continue;
                    }
                    _ => {
                        engine.record_outcome(
                            &base_intent.rule_id,
                            base_intent.event_id.as_str(),
                            base_intent.event_revision,
                            StandingDeliveryOutcome::Indeterminate,
                            now_ns.0,
                        );
                        if owns_probe {
                            engine.release_half_open_probe(&base_intent.rule_id);
                        }
                        report.indeterminate = report.indeterminate.saturating_add(1);
                        continue;
                    }
                }
            }

            let Ok(trust) = load_standing_rule_trust_policy(&dispatch_intent) else {
                engine.record_outcome(
                    &base_intent.rule_id,
                    base_intent.event_id.as_str(),
                    base_intent.event_revision,
                    StandingDeliveryOutcome::FailedBeforeSend,
                    now_ns.0,
                );
                report.skipped_trust_error = report.skipped_trust_error.saturating_add(1);
                continue;
            };
            let Ok(secret_cx) = build_standing_secret_cx(&self.principal, &dispatch_intent, now_ns)
            else {
                engine.record_outcome(
                    &base_intent.rule_id,
                    base_intent.event_id.as_str(),
                    base_intent.event_revision,
                    StandingDeliveryOutcome::FailedBeforeSend,
                    now_ns.0,
                );
                report.skipped_scope_error = report.skipped_scope_error.saturating_add(1);
                continue;
            };

            let mut trust = Some(trust);
            let mut attempt_once = || {
                let trust = trust.take().ok_or_else(|| {
                    NotifyError::pre_send(
                        "ERR-NOTIFY-INVALID-001",
                        "standing effect callback invoked more than once",
                    )
                })?;
                let visual = if dispatch_intent.visual_approval.is_some() {
                    visual_provider(&dispatch_intent)
                } else {
                    None
                };
                dispatch_standing_alert_webhook_cancellable(
                    journal,
                    &dispatch_intent,
                    trust,
                    visual,
                    secret_store,
                    &secret_cx,
                    dns,
                    entropy,
                    now_ns,
                    Some(is_cancelled),
                )
            };
            let outcome = match with_authority(&dispatch_intent, &mut attempt_once) {
                Ok(outcome) => {
                    report.attempted = report.attempted.saturating_add(1);
                    outcome
                }
                Err(_) if is_cancelled() => {
                    // Cancellation during proof verification preserves unsent work and its
                    // attempt ordinal. It is not a transport failure or a revoked witness.
                    if let Some(last_op) = prev_op {
                        if owns_probe {
                            engine.release_half_open_probe(&base_intent.rule_id);
                        }
                        requeue_retries.push(ScheduledStandingRetry {
                            base_intent,
                            attempt,
                            next_attempt_ns: now_ns.0,
                            last_operation_id: last_op,
                        });
                    } else {
                        requeue_fresh.push((base_intent, owns_probe));
                    }
                    continue;
                }
                Err(_) => {
                    // A stale or unavailable authority is terminal for this queued witness.
                    // It is not a transport failure and must not schedule another attempt.
                    if owns_probe {
                        engine.release_half_open_probe(&base_intent.rule_id);
                    }
                    report.skipped_authority = report.skipped_authority.saturating_add(1);
                    continue;
                }
            };
            match outcome {
                Ok(_) => {
                    engine.record_outcome(
                        &base_intent.rule_id,
                        base_intent.event_id.as_str(),
                        base_intent.event_revision,
                        StandingDeliveryOutcome::Delivered,
                        now_ns.0,
                    );
                    report.delivered = report.delivered.saturating_add(1);
                }
                Err(err) if err.is_pre_send_failure() => {
                    engine.record_outcome(
                        &base_intent.rule_id,
                        base_intent.event_id.as_str(),
                        base_intent.event_revision,
                        StandingDeliveryOutcome::FailedBeforeSend,
                        now_ns.0,
                    );
                    report.failed_before_send = report.failed_before_send.saturating_add(1);
                    let jitter_seed = u64::from_le_bytes([
                        base_intent.event_revision_digest.bytes()[0],
                        base_intent.event_revision_digest.bytes()[1],
                        base_intent.event_revision_digest.bytes()[2],
                        base_intent.event_revision_digest.bytes()[3],
                        base_intent.event_revision_digest.bytes()[4],
                        base_intent.event_revision_digest.bytes()[5],
                        base_intent.event_revision_digest.bytes()[6],
                        base_intent.event_revision_digest.bytes()[7],
                    ]);
                    let confirmed_failed = journal
                        .operation(&dispatch_intent.operation_id)
                        .is_some_and(|op| op.state.as_str() == "failed");
                    if !confirmed_failed {
                        report.retry_unconfirmed += 1;
                        continue;
                    }
                    if let Some(delay_ns) = compute_retry_delay_ns(
                        attempt,
                        base_intent.max_retries,
                        self.base_retry_delay_ns,
                        self.max_retry_delay_ns,
                        jitter_seed,
                    ) {
                        // A cancelled or breaker-deferred retry still owns its slot
                        // until the front of the queue is restored below.
                        if self.retry_queue.len() + requeue_retries.len() >= MAX_RETRY_QUEUE_LEN {
                            report.retry_queue_full += 1;
                            continue;
                        }
                        base_intent.is_half_open_probe = false;
                        self.retry_queue.push_back(ScheduledStandingRetry {
                            base_intent,
                            attempt: attempt.saturating_add(1),
                            next_attempt_ns: now_ns.0.saturating_add(i128::from(delay_ns)),
                            last_operation_id: dispatch_intent.operation_id,
                        });
                        report.retry_scheduled = report.retry_scheduled.saturating_add(1);
                    } else {
                        report.retry_exhausted += 1;
                    }
                }
                Err(_) => {
                    engine.record_outcome(
                        &base_intent.rule_id,
                        base_intent.event_id.as_str(),
                        base_intent.event_revision,
                        StandingDeliveryOutcome::Indeterminate,
                        now_ns.0,
                    );
                    report.indeterminate = report.indeterminate.saturating_add(1);
                }
            }
        }

        // Requeue deferred/cancelled fresh intents and retries in reverse so FIFO order holds.
        for (intent, owns_probe) in requeue_fresh.into_iter().rev() {
            let rule_id = intent.rule_id.clone();
            if !engine.requeue_pending_front(intent) && owns_probe {
                engine.release_half_open_probe(&rule_id);
            }
        }
        for retry in requeue_retries.into_iter().rev() {
            // Due retries are processed before fresh work. Each due retry can
            // return at most one entry and new retries reserve these slots.
            debug_assert!(self.retry_queue.len() < MAX_RETRY_QUEUE_LEN);
            self.retry_queue.push_front(retry);
        }

        report.deferred_remaining = engine
            .pending_count()
            .saturating_add(self.retry_queue.len());
        report
    }
}

/// Builds a strictly scoped read-only [`SecretAccessCx`] for one standing alert webhook target.
pub fn build_standing_secret_cx(
    principal: &str,
    intent: &StandingAlertIntent,
    now: TimestampNs,
) -> Result<SecretAccessCx, NotifyError> {
    let url = ValidatedHttpsUrl::parse_production(&intent.webhook_url)?;
    let endpoint_scope = url.canonical_endpoint_scope();
    let scope = SecretScope::new(
        AdapterFamily::AlertWebhook,
        &intent.target_id,
        &endpoint_scope,
    )
    .map_err(|_| NotifyError::pre_send("ERR-NOTIFY-VAULT-001", "invalid AlertWebhook scope"))?;
    let budgets = BudgetVector::builder()
        .bytes(65_536)
        .build()
        .map_err(|_| NotifyError::pre_send("ERR-NOTIFY-VAULT-001", "invalid vault read budget"))?;
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: format!("trace:standing:{}", intent.operation_id.as_str()),
        operation_id: intent.operation_id.clone(),
        principal: principal.to_owned(),
        capabilities: vec![CAP_SECRET_READ_001.to_owned()],
        deadline: None,
        priority: 1,
        budgets,
        privacy_scope: "privacy:daemon-standing-alerts".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: intent.event_root,
        generation: 1,
    })
    .map_err(|_| {
        NotifyError::pre_send("ERR-NOTIFY-VAULT-001", "invalid secret ContextAuthority")
    })?;
    SecretAccessCx::new(authority, scope, now)
        .map_err(|_| NotifyError::pre_send("ERR-NOTIFY-VAULT-001", "invalid SecretAccessCx"))
}

fn dedup_rules_by_id(rules: Vec<StandingAlertRule>) -> Vec<StandingAlertRule> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(rules.len());
    for rule in rules {
        if seen.insert(rule.rule_id.clone()) {
            out.push(rule);
        }
    }
    out
}

fn canonical_zones_cooldown_key(zone_ids: &[String]) -> String {
    if zone_ids.is_empty() {
        return "7:default".to_owned();
    }
    let sorted: BTreeSet<&str> = zone_ids.iter().map(String::as_str).collect();
    let mut out = String::new();
    for (idx, zone) in sorted.into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!("{}:{zone}", zone.len()));
    }
    out
}

fn validate_ca_pem_path(path: &Path, location: &str) -> Result<(), DaemonError> {
    let Some(text) = path.to_str() else {
        return Err(DaemonError::InvalidManifest {
            detail: format!("{location}.ca_pem_path must be valid UTF-8"),
        });
    };
    if text.is_empty()
        || text.len() > MAX_CA_PEM_PATH_BYTES
        || !path.is_absolute()
        || path.parent().is_none()
        || text.ends_with('/')
        || text.contains("//")
        || text.chars().any(char::is_control)
        || text.split('/').any(|part| matches!(part, "." | ".."))
        || path
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return Err(DaemonError::InvalidManifest {
            detail: format!(
                "{location}.ca_pem_path must be an absolute normalized path without `..` or control characters"
            ),
        });
    }
    Ok(())
}

fn derive_standing_ids(
    rule_id: &str,
    webhook_url: &str,
    event_id: &EventId,
    revision: u64,
    revision_digest: ContentDigest,
) -> Result<(OperationId, IdempotencyKey), SuppressionReason> {
    // Deliberately excludes volatile tuning knobs (approval_digest, timeout_ms, cooldown_ns)
    // so re-signing a rule after tuning cannot bypass idempotency for an already-dispatched event.
    let mut enc = CanonicalEncoder::new();
    enc.text(rule_id);
    enc.text(webhook_url);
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

fn derive_standing_retry_ids(
    base: &StandingAlertIntent,
    attempt: u8,
) -> Result<(OperationId, IdempotencyKey), SuppressionReason> {
    let mut enc = CanonicalEncoder::new();
    enc.text("standing_retry");
    enc.text(base.operation_id.as_str());
    enc.u8(attempt);
    let digest = ContentDigest::sha256(&enc.finish()).to_text();
    let suffix = digest.strip_prefix("sha256:").unwrap_or(&digest);
    let short = &suffix[..suffix.len().min(32)];
    let op = OperationId::parse(format!("op:standing:r{attempt}:{short}"))
        .map_err(|_| SuppressionReason::ApprovalMismatch)?;
    let idem = IdempotencyKey::parse(format!("idem:standing:r{attempt}:{short}"))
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
    max_len: usize,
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
    if arr.len() > max_len {
        return Err(DaemonError::InvalidManifest {
            detail: format!("{loc}.{key} count {} exceeds bound {max_len}", arr.len()),
        });
    }
    let mut out = BTreeSet::new();
    for item in arr {
        let s = item.text().ok_or_else(|| DaemonError::InvalidManifest {
            detail: format!("{loc}.{key} elements must be strings"),
        })?;
        if s.is_empty() || s.len() > 128 || s.chars().any(char::is_control) {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{loc}.{key} elements must be 1..=128 bytes without control characters"
                ),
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
        Some(raw) => {
            let parsed = ContentDigest::parse(raw).map_err(|_| DaemonError::InvalidManifest {
                detail: format!("{loc}.{key} must be a canonical `sha256:<hex>` digest"),
            })?;
            if parsed.to_text() != raw || !is_valid_non_zero_sha256(parsed) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!(
                        "{loc}.{key} must be a canonical non-zero non-laboratory `sha256:<hex>` digest"
                    ),
                });
            }
            Ok(Some(parsed))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
#[path = "standing_alerts_tests.rs"]
mod tests;
