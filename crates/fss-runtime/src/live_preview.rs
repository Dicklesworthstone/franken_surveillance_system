#![forbid(unsafe_code)]
//! Live preview bounded fan-out engine (`FSS-057` / `fss-x4a.12.6`).
//!
//! Distributes derived live-preview video frames from one owner-authorized source stream
//! to a bounded set of concurrent preview subscribers while enforcing strict path isolation:
//!
//! - **Source custody is never blocked or mutated (`INV-010`, `INV-043`):** Slow, stalled,
//!   full, privacy-denied, or disconnected preview subscribers shed preview frames locally
//!   in bounded $O(\text{subscribers})$ time and NEVER block, drop, or rewrite source retention.
//! - **Keyframe-aware bounded rings (`FSS-056`):** New subscribers wait for a keyframe
//!   before streaming. When a subscriber ring saturates, non-keyframes are shed and the
//!   subscriber transitions to [`SubscriberState::ResyncRequired`] until the next keyframe;
//!   an incoming keyframe coalesces stale queued preview frames cleanly within hard byte caps.
//! - **Typed pressure degradation (`FSS-022`, `INV-040`):** Composes directly with
//!   [`crate::budget::BudgetLedger`] and [`fss_core::ResourcePressure`]:
//!   `Nominal` -> full preview, `Elevated` -> 75% byte watermark, `Constrained` -> keyframe-only
//!   preview, `Critical` -> live preview paused while source custody continues unaffected.
//! - **Audio hard-off (`INV-008`, `DOC-010`):** Audio frames are unconditionally refused on
//!   the live preview fan-out plane.
//! - **Explicit authority, privacy projection, & secret hygiene:** Every admission and
//!   publish requires active capability (`CAP-LIVE-PREVIEW-001`), non-expired explicit UTC
//!   grant, exact `ContractBasis`, current authority generation and lease fence, and per-
//!   subscriber privacy projection; raw media bytes and credentials never enter receipts or logs.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest, MediaKind, ResourcePressure, TimestampNs};

use crate::budget::BudgetLedger;

/// Canonical digest domain for an immutable live-preview fan-out config (`SCHEMA-DOMAIN-LIVE-PREVIEW-CONFIG-001`).
pub const LIVE_PREVIEW_CONFIG_DOMAIN: &str = "fss.live_preview.config.v1";

/// Canonical digest domain for a sealed per-frame publish receipt (`SCHEMA-DOMAIN-LIVE-PREVIEW-FRAME-RECEIPT-001`).
pub const LIVE_PREVIEW_FRAME_RECEIPT_DOMAIN: &str = "fss.live_preview.frame_receipt.v1";

/// Canonical digest domain for a sealed fan-out lifecycle audit receipt (`SCHEMA-DOMAIN-LIVE-PREVIEW-AUDIT-001`).
pub const LIVE_PREVIEW_AUDIT_DOMAIN: &str = "fss.live_preview.fanout_audit.v1";

/// Durable format version for live preview fan-out configurations and receipts.
pub const LIVE_PREVIEW_FORMAT_VERSION: u32 = 1;

/// Required capability identity for live preview fan-out operations.
pub const CAP_LIVE_PREVIEW: &str = "CAP-LIVE-PREVIEW-001";

/// Hard upper bound on concurrent preview subscribers per stream.
pub const MAX_PREVIEW_SUBSCRIBERS: usize = 64;

/// Hard upper bound on queued frames per preview subscriber ring.
pub const MAX_SUBSCRIBER_QUEUE_FRAMES: usize = 64;

/// Hard upper bound on queued bytes per preview subscriber ring (64 MiB).
pub const MAX_SUBSCRIBER_QUEUE_BYTES: u64 = 64 * 1024 * 1024;

/// Hard upper bound on aggregate queued bytes across all subscribers (256 MiB).
pub const MAX_GLOBAL_FANOUT_BYTES: u64 = 256 * 1024 * 1024;

/// Hard upper bound on one preview frame payload (16 MiB).
pub const MAX_PREVIEW_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Hard upper bound on bounded printable ASCII label lengths.
pub const MAX_PREVIEW_LABEL_BYTES: usize = 256;

/// Stable typed error codes (never collapsed into opaque strings).
pub const ERR_CONFIG: &str = "ERR-LIVE-PREVIEW-CONFIG-001";
/// Authority, capability, expiry, generation, lease fence, or ContractBasis refusal.
pub const ERR_AUTHORITY: &str = "ERR-LIVE-PREVIEW-AUTHORITY-001";
/// Privacy projection or unmasked-zone refusal.
pub const ERR_PRIVACY: &str = "ERR-LIVE-PREVIEW-PRIVACY-001";
/// Subscriber ceiling or duplicate subscriber ID refusal.
pub const ERR_SUBSCRIBER_LIMIT: &str = "ERR-LIVE-PREVIEW-SUBSCRIBER-LIMIT-001";
/// Malformed, corrupt, oversized, duplicate, reordered, or forbidden audio frame.
pub const ERR_FRAME: &str = "ERR-LIVE-PREVIEW-FRAME-001";
/// Global byte cap or budget ledger exhaustion.
pub const ERR_PRESSURE: &str = "ERR-LIVE-PREVIEW-PRESSURE-001";
/// Cooperative cancellation active or requested.
pub const ERR_CANCELLED: &str = "ERR-LIVE-PREVIEW-CANCELLED-001";
/// Credential or secret token detected and rejected fail-closed.
pub const ERR_SECRET: &str = "ERR-LIVE-PREVIEW-SECRET-001";
/// Standalone receipt or audit tamper verification failure.
pub const ERR_TAMPER: &str = "ERR-LIVE-PREVIEW-TAMPER-001";

/// Distinct non-collapsed lifecycle states of a [`LivePreviewFanOut`] engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FanOutEngineState {
    /// Accepting frames and delivering full video preview within bounds.
    Active,
    /// Resource pressure constrained fan-out to keyframe-only preview delivery.
    DegradedKeyframeOnly,
    /// Resource pressure critical: live preview paused while source custody continues.
    PausedPressureCritical,
    /// Cooperative shutdown drain in progress: no new frames accepted, existing rings drainable.
    Draining,
    /// Cleanly drained and finalized with zero retained subscriber bytes.
    Drained,
    /// Cooperatively cancelled with explicit cleanup and zero retained bytes.
    Cancelled,
    /// Quarantined after invariant/corruption fault; no further preview frames emitted.
    Quarantined,
    /// State ambiguous after external fault requiring explicit operator reconciliation.
    Indeterminate,
}

impl FanOutEngineState {
    /// Stable machine-readable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::DegradedKeyframeOnly => "degraded_keyframe_only",
            Self::PausedPressureCritical => "paused_pressure_critical",
            Self::Draining => "draining",
            Self::Drained => "drained",
            Self::Cancelled => "cancelled",
            Self::Quarantined => "quarantined",
            Self::Indeterminate => "indeterminate",
        }
    }

    /// Canonical wire tag for recovery class.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::DegradedKeyframeOnly => 2,
            Self::PausedPressureCritical => 3,
            Self::Draining => 4,
            Self::Drained => 5,
            Self::Cancelled => 6,
            Self::Quarantined => 7,
            Self::Indeterminate => 8,
        }
    }
}

/// Distinct non-collapsed lifecycle states of one preview subscriber.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubscriberState {
    /// Newly subscribed; skipping non-keyframes until first keyframe arrives.
    AwaitingKeyframe,
    /// Receiving continuous video frames from an observed keyframe boundary.
    Streaming,
    /// Receiving keyframes only under elevated/constrained pressure.
    DegradedKeyframeOnly,
    /// Dropped at least one non-keyframe due to slow consumption or pressure; waiting for next keyframe.
    ResyncRequired,
    /// Fan-out draining; remaining buffered frames may still be popped until empty.
    Draining,
    /// Explicitly unsubscribed or drained closed; zero buffered bytes.
    Closed,
    /// Capability or privacy projection revoked; buffer purged immediately.
    Revoked,
    /// Cooperatively cancelled; buffer purged immediately.
    Cancelled,
}

impl SubscriberState {
    /// Stable machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingKeyframe => "awaiting_keyframe",
            Self::Streaming => "streaming",
            Self::DegradedKeyframeOnly => "degraded_keyframe_only",
            Self::ResyncRequired => "resync_required",
            Self::Draining => "draining",
            Self::Closed => "closed",
            Self::Revoked => "revoked",
            Self::Cancelled => "cancelled",
        }
    }

    /// Canonical wire tag for recovery class.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::AwaitingKeyframe => 1,
            Self::Streaming => 2,
            Self::DegradedKeyframeOnly => 3,
            Self::ResyncRequired => 4,
            Self::Draining => 5,
            Self::Closed => 6,
            Self::Revoked => 7,
            Self::Cancelled => 8,
        }
    }
}

/// Explicit per-subscriber privacy projection governing live preview visibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubscriberPrivacyProjection {
    /// Authorized operator preview requiring privacy/payment masks on masked streams.
    OperatorRedactedPreview,
    /// Owner-authorized full masked preview.
    OwnerMaskedPreview,
    /// Privacy projection denies live preview disclosure; fails closed.
    Denied,
}

impl SubscriberPrivacyProjection {
    /// Stable machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OperatorRedactedPreview => "operator_redacted_preview",
            Self::OwnerMaskedPreview => "owner_masked_preview",
            Self::Denied => "denied",
        }
    }

    /// Canonical wire tag for recovery class.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::OperatorRedactedPreview => 1,
            Self::OwnerMaskedPreview => 2,
            Self::Denied => 3,
        }
    }
}

/// Typed per-subscriber disposition for one published frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubscriberDeliveryOutcome {
    /// Frame queued cleanly without eviction.
    Delivered,
    /// Incoming keyframe evicted stale queued frames to preserve low-latency preview.
    CoalescedToKeyframe,
    /// Slow consumer ring full on non-keyframe; frame shed and resync marked.
    DroppedSlowConsumer,
    /// Frame shed due to `ResourcePressure` degradation ladder.
    DroppedPressure,
    /// Non-keyframe skipped while subscriber awaited initial or resync keyframe.
    SkippedAwaitingKeyframe,
    /// Frame withheld because required privacy/payment mask was absent or projection denied.
    DeniedPrivacy,
    /// Subscriber was already revoked, closed, or cancelled.
    SkippedInactive,
}

impl SubscriberDeliveryOutcome {
    /// Stable machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::CoalescedToKeyframe => "coalesced_to_keyframe",
            Self::DroppedSlowConsumer => "dropped_slow_consumer",
            Self::DroppedPressure => "dropped_pressure",
            Self::SkippedAwaitingKeyframe => "skipped_awaiting_keyframe",
            Self::DeniedPrivacy => "denied_privacy",
            Self::SkippedInactive => "skipped_inactive",
        }
    }
}

/// Typed recovery class for non-nominal fan-out outcomes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FanOutRecoveryClass {
    /// Nominal completion.
    None,
    /// Safe to retry after re-establishing subscriber or clearing cancellation.
    SafeRetry,
    /// Reduce load or wait for pressure tier to recover below constrained/critical.
    BackoffUnderPressure,
    /// Re-negotiate fresh ContractBasis, generation, lease fence, or non-expired grant.
    RebaseAuthority,
    /// Operator action required (invalid config, privacy violation, audio attempt, secret leak).
    OperatorActionRequired,
    /// Quarantine faulty stream/receipt and inspect integrity.
    QuarantineAndInspect,
}

impl FanOutRecoveryClass {
    /// Stable machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SafeRetry => "safe_retry",
            Self::BackoffUnderPressure => "backoff_under_pressure",
            Self::RebaseAuthority => "rebase_authority",
            Self::OperatorActionRequired => "operator_action_required",
            Self::QuarantineAndInspect => "quarantine_and_inspect",
        }
    }

    /// Canonical wire tag for recovery class.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::None => 0,
            Self::SafeRetry => 1,
            Self::BackoffUnderPressure => 2,
            Self::RebaseAuthority => 3,
            Self::OperatorActionRequired => 4,
            Self::QuarantineAndInspect => 5,
        }
    }
}

/// Typed refusal returned by live preview fan-out operations (secret-free).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LivePreviewError {
    /// Stable registered error ID.
    pub code: &'static str,
    /// Typed recovery class.
    pub recovery_class: FanOutRecoveryClass,
    /// Whether an identical retry is safe.
    pub safe_retry: bool,
    /// Secret-free diagnostic explanation.
    pub detail: String,
    /// Actionable operator/caller guidance.
    pub remediation: &'static str,
}

impl fmt::Display for LivePreviewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for LivePreviewError {}

/// Immutable configuration governing one live-preview bounded fan-out hub.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LivePreviewConfig {
    /// Durable format version (must equal [`LIVE_PREVIEW_FORMAT_VERSION`]).
    pub format_version: u32,
    /// Immutable policy generation label (moving aliases like `latest` are refused).
    pub policy_generation: String,
    /// Sensor identity owning this stream.
    pub sensor_id: String,
    /// Stream identity owning this fan-out hub.
    pub stream_id: String,
    /// Immutable stream configuration generation.
    pub stream_generation: u64,
    /// Exact ContractBasis digest governing this fan-out hub.
    pub contract_basis_digest: ContentDigest,
    /// Maximum simultaneous preview subscribers (1..=[`MAX_PREVIEW_SUBSCRIBERS`]).
    pub max_subscribers: usize,
    /// Maximum frames buffered per subscriber (1..=[`MAX_SUBSCRIBER_QUEUE_FRAMES`]).
    pub max_frames_per_subscriber: usize,
    /// Maximum payload bytes buffered per subscriber (1..=[`MAX_SUBSCRIBER_QUEUE_BYTES`]).
    pub max_bytes_per_subscriber: u64,
    /// Global aggregate byte cap across all subscriber rings (1..=[`MAX_GLOBAL_FANOUT_BYTES`]).
    pub max_global_bytes: u64,
    /// Maximum single frame payload bytes (1..=[`MAX_PREVIEW_FRAME_BYTES`]).
    pub max_frame_bytes: usize,
    /// Mandatory INV-008 audio hard-off lock (MUST be `true`).
    pub forbid_audio_frames: bool,
    /// Mandatory INV-043 source-custody isolation lock (MUST be `true`).
    pub source_custody_isolated: bool,
}

impl LivePreviewConfig {
    /// Validates every hard ceiling, label bound, moving-alias prohibition, and safety lock.
    pub fn validate(&self) -> Result<(), LivePreviewError> {
        if contains_secret(&self.policy_generation)
            || contains_secret(&self.sensor_id)
            || contains_secret(&self.stream_id)
        {
            return Err(err_secret(
                "credential or secret pattern rejected in LivePreviewConfig",
            ));
        }
        if self.format_version != LIVE_PREVIEW_FORMAT_VERSION {
            return Err(LivePreviewError {
                code: ERR_CONFIG,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: format!("unsupported format_version {}", self.format_version),
                remediation: "pin LivePreviewConfig.format_version to 1",
            });
        }
        if !valid_label(&self.policy_generation)
            || !valid_label(&self.sensor_id)
            || !valid_label(&self.stream_id)
        {
            return Err(LivePreviewError {
                code: ERR_CONFIG,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail:
                    "policy_generation, sensor_id, and stream_id must be bounded printable ASCII"
                        .to_owned(),
                remediation: "supply valid bounded printable ASCII identifiers",
            });
        }
        if is_moving_alias(&self.policy_generation) {
            return Err(LivePreviewError {
                code: ERR_CONFIG,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: "moving alias forbidden in policy_generation".to_owned(),
                remediation: "pin policy_generation to an explicit immutable generation",
            });
        }
        if self.stream_generation == 0 {
            return Err(LivePreviewError {
                code: ERR_CONFIG,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: "stream_generation must be nonzero".to_owned(),
                remediation: "set stream_generation >= 1",
            });
        }
        if !self.forbid_audio_frames {
            return Err(LivePreviewError {
                code: ERR_CONFIG,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: "INV-008 violation: forbid_audio_frames must be true on live preview plane"
                    .to_owned(),
                remediation: "keep audio hard-off enabled on live preview fan-out",
            });
        }
        if !self.source_custody_isolated {
            return Err(LivePreviewError {
                code: ERR_CONFIG,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: "INV-043 violation: source_custody_isolated must be true".to_owned(),
                remediation: "keep live preview fan-out strictly isolated from source custody",
            });
        }
        if !(1..=MAX_PREVIEW_SUBSCRIBERS).contains(&self.max_subscribers)
            || !(1..=MAX_SUBSCRIBER_QUEUE_FRAMES).contains(&self.max_frames_per_subscriber)
            || !(1..=MAX_SUBSCRIBER_QUEUE_BYTES).contains(&self.max_bytes_per_subscriber)
            || !(1..=MAX_GLOBAL_FANOUT_BYTES).contains(&self.max_global_bytes)
            || !(1..=MAX_PREVIEW_FRAME_BYTES).contains(&self.max_frame_bytes)
            || self.max_bytes_per_subscriber > self.max_global_bytes
            || (self.max_frame_bytes as u64) > self.max_bytes_per_subscriber
        {
            return Err(LivePreviewError {
                code: ERR_CONFIG,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: "fan-out limits out of bounds or inconsistent (frame <= per_sub <= global)"
                    .to_owned(),
                remediation: "configure positive bounds within MAX_PREVIEW_* ceilings",
            });
        }
        Ok(())
    }

    /// Computes canonical SHA-256 digest of this validated configuration.
    pub fn digest(&self) -> Result<ContentDigest, LivePreviewError> {
        self.validate()?;
        let mut enc = CanonicalEncoder::new();
        enc.text(LIVE_PREVIEW_CONFIG_DOMAIN);
        enc.u32(self.format_version);
        enc.text(&self.policy_generation);
        enc.text(&self.sensor_id);
        enc.text(&self.stream_id);
        enc.u64(self.stream_generation);
        enc.digest(self.contract_basis_digest);
        enc.u64(self.max_subscribers as u64);
        enc.u64(self.max_frames_per_subscriber as u64);
        enc.u64(self.max_bytes_per_subscriber);
        enc.u64(self.max_global_bytes);
        enc.u64(self.max_frame_bytes as u64);
        enc.bool(self.forbid_audio_frames);
        enc.bool(self.source_custody_isolated);
        Ok(ContentDigest::sha256(&enc.finish()))
    }
}

/// Explicit authority context for live preview admission, publish, and drain operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreviewAuthority {
    /// Acting principal identity.
    pub principal: String,
    /// Presented capability token (must equal [`CAP_LIVE_PREVIEW`]).
    pub capability: String,
    /// Whether capability grant is active (false = revoked).
    pub capability_active: bool,
    /// Active ContractBasis digest.
    pub contract_basis_digest: ContentDigest,
    /// Expected immutable authority generation.
    pub expected_authority_generation: u64,
    /// Currently active authority generation.
    pub active_authority_generation: u64,
    /// Caller lease fence.
    pub lease_fence: u64,
    /// Currently active minimum lease fence.
    pub active_lease_fence: u64,
    /// Explicit caller timestamp (no ambient clock).
    pub now: TimestampNs,
    /// Explicit grant expiration (`now >= expires_at` refuses).
    pub expires_at: TimestampNs,
}

impl PreviewAuthority {
    /// Validates explicit authority against `expected_basis` fail-closed.
    pub fn validate(&self, expected_basis: ContentDigest) -> Result<(), LivePreviewError> {
        if contains_secret(&self.principal) || contains_secret(&self.capability) {
            return Err(err_secret(
                "credential or secret pattern rejected in PreviewAuthority",
            ));
        }
        if !valid_label(&self.principal) {
            return Err(LivePreviewError {
                code: ERR_AUTHORITY,
                recovery_class: FanOutRecoveryClass::RebaseAuthority,
                safe_retry: false,
                detail: "acting principal is empty or invalid".to_owned(),
                remediation: "supply a valid authenticated principal identity",
            });
        }
        if !self.capability_active || self.capability != CAP_LIVE_PREVIEW {
            return Err(LivePreviewError {
                code: ERR_AUTHORITY,
                recovery_class: FanOutRecoveryClass::RebaseAuthority,
                safe_retry: false,
                detail: "live preview capability missing, mismatched, or revoked".to_owned(),
                remediation: "acquire an active CAP-LIVE-PREVIEW-001 grant",
            });
        }
        if self.now.0 >= self.expires_at.0 {
            return Err(LivePreviewError {
                code: ERR_AUTHORITY,
                recovery_class: FanOutRecoveryClass::RebaseAuthority,
                safe_retry: false,
                detail: format!(
                    "live preview authority expired at {} (now={})",
                    self.expires_at.0, self.now.0
                ),
                remediation: "renew time-bounded preview authority grant",
            });
        }
        if self.contract_basis_digest != expected_basis {
            return Err(LivePreviewError {
                code: ERR_AUTHORITY,
                recovery_class: FanOutRecoveryClass::RebaseAuthority,
                safe_retry: false,
                detail: "ContractBasis digest drift on live preview operation".to_owned(),
                remediation: "re-orient against active ContractBasis before previewing",
            });
        }
        if self.expected_authority_generation == 0
            || self.expected_authority_generation != self.active_authority_generation
        {
            return Err(LivePreviewError {
                code: ERR_AUTHORITY,
                recovery_class: FanOutRecoveryClass::RebaseAuthority,
                safe_retry: false,
                detail: format!(
                    "stale authority generation: expected {}, active {}",
                    self.expected_authority_generation, self.active_authority_generation
                ),
                remediation: "refresh authority generation before retrying",
            });
        }
        if self.lease_fence < self.active_lease_fence {
            return Err(LivePreviewError {
                code: ERR_AUTHORITY,
                recovery_class: FanOutRecoveryClass::RebaseAuthority,
                safe_retry: false,
                detail: format!(
                    "stale lease fence {} < active {}",
                    self.lease_fence, self.active_lease_fence
                ),
                remediation: "acquire current lease fence before retrying",
            });
        }
        Ok(())
    }
}

/// Bounded registration request for one live preview subscriber.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreviewSubscriberSpec {
    /// Stable unique subscriber identifier.
    pub subscriber_id: String,
    /// Acting principal owning this subscriber.
    pub principal: String,
    /// Explicit privacy projection class for this subscriber.
    pub privacy_projection: SubscriberPrivacyProjection,
    /// Optional subscriber-specific frame cap (clamped <= config ceiling, never widens).
    pub max_frames: usize,
    /// Optional subscriber-specific byte cap (clamped <= config ceiling, never widens).
    pub max_bytes: u64,
}

/// One immutable derived preview frame submitted to [`LivePreviewFanOut::publish_frame`].
///
/// The payload is a derived preview rendition linked by `source_digest` back to immutable
/// source custody; mutating or dropping this preview frame never affects source custody.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LivePreviewFrame {
    /// Strictly increasing source frame sequence number within this `stream_generation`.
    pub sequence: u64,
    /// Stream configuration generation (must match hub config).
    pub stream_generation: u64,
    /// Media kind (`MediaKind::Video` required; `MediaKind::Audio` unconditionally refused).
    pub media_kind: MediaKind,
    /// True iff this frame starts a clean random-access IDR/keyframe boundary (`FSS-056`).
    pub is_keyframe: bool,
    /// Capture/presentation timestamp supplied by the source/decode pipeline (never guessed).
    pub presentation_ts: TimestampNs,
    /// Content digest of the retained original source capsule/segment this preview derives from.
    pub source_digest: ContentDigest,
    /// Expected SHA-256 digest of `payload` bytes (independently re-hashed on publish!).
    pub payload_digest: ContentDigest,
    /// Whether this stream/frame covers a privacy or payment zone requiring a mask.
    pub requires_privacy_mask: bool,
    /// Whether the required privacy/payment mask has already been applied to `payload`.
    pub privacy_mask_applied: bool,
    /// Derived preview payload bytes (never logged or echoed in receipts).
    pub payload: Vec<u8>,
}

/// Frame delivered to a subscriber via [`LivePreviewFanOut::pop_frame`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveredPreviewFrame {
    /// Sequence number of the delivered frame.
    pub sequence: u64,
    /// Keyframe boundary flag.
    pub is_keyframe: bool,
    /// Explicit presentation timestamp.
    pub presentation_ts: TimestampNs,
    /// Linked original source digest.
    pub source_digest: ContentDigest,
    /// Verified payload digest.
    pub payload_digest: ContentDigest,
    /// Exact payload length in bytes.
    pub byte_len: u64,
    /// Derived preview payload bytes.
    pub payload: Vec<u8>,
    /// True iff this frame restored streaming after a prior drop/resync boundary.
    pub resync_boundary: bool,
}

/// Sealed per-frame publish receipt (contains ZERO raw media payload bytes).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreviewPublishReceipt {
    /// Durable format version.
    pub format_version: u32,
    /// Monotone publish operation ordinal (1-based).
    pub publish_ordinal: u64,
    /// Published frame sequence number.
    pub frame_sequence: u64,
    /// Immutable stream generation.
    pub stream_generation: u64,
    /// Keyframe indicator.
    pub is_keyframe: bool,
    /// Linked source custody digest.
    pub source_digest: ContentDigest,
    /// Verified preview payload digest.
    pub payload_digest: ContentDigest,
    /// Payload byte length.
    pub payload_bytes: u64,
    /// Effective [`ResourcePressure`] observed at publish time.
    pub pressure: ResourcePressure,
    /// Effective fan-out engine state after publish.
    pub engine_state: FanOutEngineState,
    /// Exact per-subscriber delivery outcomes keyed canonically by `subscriber_id`.
    pub subscriber_outcomes: BTreeMap<String, SubscriberDeliveryOutcome>,
    /// Count of subscribers receiving the frame cleanly or via keyframe coalescing.
    pub delivered_count: usize,
    /// Count of subscribers where a non-keyframe was shed due to slow consumption.
    pub dropped_slow_count: usize,
    /// Count of subscribers where the frame was shed due to resource pressure.
    pub dropped_pressure_count: usize,
    /// Count of subscribers awaiting an initial or resync keyframe.
    pub skipped_awaiting_keyframe_count: usize,
    /// Count of subscribers denied due to privacy projection / unmasked zone.
    pub denied_privacy_count: usize,
    /// Aggregate bytes currently held across all subscriber rings after publish.
    pub active_buffered_bytes: u64,
    /// Explicit INV-043 guarantee: preview fan-out NEVER blocks source custody.
    pub source_custody_blocked: bool,
    /// Explicit INV-010 guarantee: preview fan-out NEVER mutates source custody.
    pub source_custody_mutated: bool,
    /// Explicit non-authority marker.
    pub grants_effect_authority: bool,
    /// Explicit non-absence marker.
    pub certifies_physical_absence: bool,
    /// Canonical SHA-256 digest sealing this receipt.
    pub receipt_digest: ContentDigest,
}

impl PreviewPublishReceipt {
    /// Recomputes the canonical SHA-256 receipt digest over all fields except `receipt_digest`.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(LIVE_PREVIEW_FRAME_RECEIPT_DOMAIN);
        enc.u32(self.format_version);
        enc.u64(self.publish_ordinal);
        enc.u64(self.frame_sequence);
        enc.u64(self.stream_generation);
        enc.bool(self.is_keyframe);
        enc.digest(self.source_digest);
        enc.digest(self.payload_digest);
        enc.u64(self.payload_bytes);
        enc.text(pressure_as_str(self.pressure));
        enc.u8(self.engine_state.tag());
        enc.u64(self.subscriber_outcomes.len() as u64);
        for (sub_id, outcome) in &self.subscriber_outcomes {
            enc.text(sub_id);
            enc.text(outcome.as_str());
        }
        enc.u64(self.delivered_count as u64);
        enc.u64(self.dropped_slow_count as u64);
        enc.u64(self.dropped_pressure_count as u64);
        enc.u64(self.skipped_awaiting_keyframe_count as u64);
        enc.u64(self.denied_privacy_count as u64);
        enc.u64(self.active_buffered_bytes);
        enc.bool(self.source_custody_blocked);
        enc.bool(self.source_custody_mutated);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_physical_absence);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Per-subscriber isolated telemetry summary sealed into [`LivePreviewAuditReceipt`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubscriberSummary {
    /// Stable subscriber identifier.
    pub subscriber_id: String,
    /// Privacy projection class bound to this subscriber.
    pub privacy_projection: SubscriberPrivacyProjection,
    /// Current/final subscriber lifecycle state.
    pub state: SubscriberState,
    /// Total frames enqueued for this subscriber.
    pub frames_enqueued: u64,
    /// Total frames popped/consumed by this subscriber.
    pub frames_popped: u64,
    /// Total stale frames evicted by keyframe coalescing.
    pub frames_coalesced_evicted: u64,
    /// Total frames dropped due to slow consumption.
    pub frames_dropped_slow: u64,
    /// Total frames dropped due to resource pressure.
    pub frames_dropped_pressure: u64,
    /// Total non-keyframes skipped awaiting initial/resync keyframe.
    pub frames_skipped_awaiting_keyframe: u64,
    /// Total frames withheld due to privacy projection / unmasked zone.
    pub frames_denied_privacy: u64,
    /// Current bytes held in this subscriber's ring.
    pub queued_bytes: u64,
    /// Peak bytes ever held in this subscriber's ring.
    pub peak_queued_bytes: u64,
}

/// Complete sealed audit receipt for a [`LivePreviewFanOut`] session (`FSS-057`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LivePreviewAuditReceipt {
    /// Durable format version.
    pub format_version: u32,
    /// Sensor identity.
    pub sensor_id: String,
    /// Stream identity.
    pub stream_id: String,
    /// Immutable stream generation.
    pub stream_generation: u64,
    /// Canonical digest of governing [`LivePreviewConfig`].
    pub config_digest: ContentDigest,
    /// Governing ContractBasis digest.
    pub contract_basis_digest: ContentDigest,
    /// Acting principal that sealed this audit.
    pub principal: String,
    /// Pinned authority generation.
    pub authority_generation: u64,
    /// Pinned lease fence.
    pub lease_fence: u64,
    /// Explicit evaluation timestamp.
    pub sealed_at: TimestampNs,
    /// Terminal or current engine state.
    pub state: FanOutEngineState,
    /// Worst-case pressure tier observed over the session.
    pub peak_pressure: ResourcePressure,
    /// Ordered state transition trace.
    pub transitions: Vec<String>,
    /// Total admitted video frames published.
    pub frames_published: u64,
    /// Total frames rejected (malformed/audio/duplicate/reordered/stale-gen).
    pub frames_rejected: u64,
    /// Total audio frames refused under INV-008 hard-off lock.
    pub audio_frames_refused: u64,
    /// Current total buffered bytes across all subscribers.
    pub active_buffered_bytes: u64,
    /// Peak aggregate buffered bytes observed (guaranteed <= `config.max_global_bytes`).
    pub peak_buffered_bytes: u64,
    /// Canonically ordered per-subscriber summaries.
    pub subscribers: Vec<SubscriberSummary>,
    /// Mandatory INV-043 / INV-010 / non-authority flags.
    pub source_custody_blocked: bool,
    /// Mandatory INV-010 flag.
    pub source_custody_mutated: bool,
    /// Mandatory INV-008 flag.
    pub audio_emitted: bool,
    /// Mandatory non-authority flag.
    pub grants_effect_authority: bool,
    /// Mandatory non-absence flag.
    pub certifies_physical_absence: bool,
    /// Canonical SHA-256 digest sealing this audit receipt.
    pub audit_digest: ContentDigest,
}

impl LivePreviewAuditReceipt {
    /// Recomputes canonical SHA-256 digest over all fields except `audit_digest`.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(LIVE_PREVIEW_AUDIT_DOMAIN);
        enc.u32(self.format_version);
        enc.text(&self.sensor_id);
        enc.text(&self.stream_id);
        enc.u64(self.stream_generation);
        enc.digest(self.config_digest);
        enc.digest(self.contract_basis_digest);
        enc.text(&self.principal);
        enc.u64(self.authority_generation);
        enc.u64(self.lease_fence);
        enc.i128(self.sealed_at.0);
        enc.u8(self.state.tag());
        enc.text(pressure_as_str(self.peak_pressure));
        enc.u64(self.transitions.len() as u64);
        for tr in &self.transitions {
            enc.text(tr);
        }
        enc.u64(self.frames_published);
        enc.u64(self.frames_rejected);
        enc.u64(self.audio_frames_refused);
        enc.u64(self.active_buffered_bytes);
        enc.u64(self.peak_buffered_bytes);
        enc.u64(self.subscribers.len() as u64);
        for sub in &self.subscribers {
            enc.text(&sub.subscriber_id);
            enc.u8(sub.privacy_projection.tag());
            enc.u8(sub.state.tag());
            enc.u64(sub.frames_enqueued);
            enc.u64(sub.frames_popped);
            enc.u64(sub.frames_coalesced_evicted);
            enc.u64(sub.frames_dropped_slow);
            enc.u64(sub.frames_dropped_pressure);
            enc.u64(sub.frames_skipped_awaiting_keyframe);
            enc.u64(sub.frames_denied_privacy);
            enc.u64(sub.queued_bytes);
            enc.u64(sub.peak_queued_bytes);
        }
        enc.bool(self.source_custody_blocked);
        enc.bool(self.source_custody_mutated);
        enc.bool(self.audio_emitted);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_physical_absence);
        ContentDigest::sha256(&enc.finish())
    }

    /// Emits a secret-free, media-free JSON-lines summary record for structured E2E logs.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, seed: u64, repro_cmd: &str) -> String {
        format!(
            concat!(
                "{{\"schema\":\"{}\",\"bead\":\"fss-x4a.12.6\",\"ref\":\"FSS-057\",",
                "\"scenario\":\"{}\",\"seed\":{},\"sensor_id\":\"{}\",\"stream_id\":\"{}\",",
                "\"stream_generation\":{},\"config_digest\":\"{}\",\"contract_basis\":\"{}\",",
                "\"principal\":\"{}\",\"authority_generation\":{},\"lease_fence\":{},",
                "\"state\":\"{}\",\"peak_pressure\":\"{}\",\"frames_published\":{},",
                "\"frames_rejected\":{},\"audio_frames_refused\":{},\"subscriber_count\":{},",
                "\"active_buffered_bytes\":{},\"peak_buffered_bytes\":{},",
                "\"source_custody_blocked\":{},\"source_custody_mutated\":{},\"audio_emitted\":{},",
                "\"grants_effect_authority\":{},\"certifies_physical_absence\":{},",
                "\"audit_digest\":\"{}\",\"repro\":\"{}\"}}"
            ),
            LIVE_PREVIEW_AUDIT_DOMAIN,
            json_escape(scenario),
            seed,
            json_escape(&self.sensor_id),
            json_escape(&self.stream_id),
            self.stream_generation,
            self.config_digest,
            self.contract_basis_digest,
            json_escape(&self.principal),
            self.authority_generation,
            self.lease_fence,
            self.state.as_str(),
            pressure_as_str(self.peak_pressure),
            self.frames_published,
            self.frames_rejected,
            self.audio_frames_refused,
            self.subscribers.len(),
            self.active_buffered_bytes,
            self.peak_buffered_bytes,
            self.source_custody_blocked,
            self.source_custody_mutated,
            self.audio_emitted,
            self.grants_effect_authority,
            self.certifies_physical_absence,
            self.audit_digest,
            json_escape(repro_cmd),
        )
    }
}

#[derive(Clone, Debug)]
struct SubscriberRing {
    subscriber_id: String,
    privacy_projection: SubscriberPrivacyProjection,
    state: SubscriberState,
    max_frames: usize,
    max_bytes: u64,
    queue: VecDeque<DeliveredPreviewFrame>,
    queued_bytes: u64,
    peak_queued_bytes: u64,
    frames_enqueued: u64,
    frames_popped: u64,
    frames_coalesced_evicted: u64,
    frames_dropped_slow: u64,
    frames_dropped_pressure: u64,
    frames_skipped_awaiting_keyframe: u64,
    frames_denied_privacy: u64,
}

impl SubscriberRing {
    fn summary(&self) -> SubscriberSummary {
        SubscriberSummary {
            subscriber_id: self.subscriber_id.clone(),
            privacy_projection: self.privacy_projection,
            state: self.state,
            frames_enqueued: self.frames_enqueued,
            frames_popped: self.frames_popped,
            frames_coalesced_evicted: self.frames_coalesced_evicted,
            frames_dropped_slow: self.frames_dropped_slow,
            frames_dropped_pressure: self.frames_dropped_pressure,
            frames_skipped_awaiting_keyframe: self.frames_skipped_awaiting_keyframe,
            frames_denied_privacy: self.frames_denied_privacy,
            queued_bytes: self.queued_bytes,
            peak_queued_bytes: self.peak_queued_bytes,
        }
    }

    fn clear_ring(&mut self) -> u64 {
        let freed = self.queued_bytes;
        self.queue.clear();
        self.queued_bytes = 0;
        freed
    }
}

/// Deterministic, bounded, pure-Rust live preview fan-out hub (`FSS-057`).
#[derive(Clone, Debug)]
pub struct LivePreviewFanOut {
    config: LivePreviewConfig,
    config_digest: ContentDigest,
    state: FanOutEngineState,
    peak_pressure: ResourcePressure,
    transitions: Vec<String>,
    last_sequence: Option<u64>,
    publish_ordinal: u64,
    frames_published: u64,
    frames_rejected: u64,
    audio_frames_refused: u64,
    active_buffered_bytes: u64,
    peak_buffered_bytes: u64,
    subscribers: BTreeMap<String, SubscriberRing>,
}

impl LivePreviewFanOut {
    /// Opens a new bounded live-preview fan-out hub under explicit configuration and authority.
    pub fn open(
        config: LivePreviewConfig,
        authority: &PreviewAuthority,
    ) -> Result<Self, LivePreviewError> {
        let config_digest = config.digest()?;
        authority.validate(config.contract_basis_digest)?;
        Ok(Self {
            config,
            config_digest,
            state: FanOutEngineState::Active,
            peak_pressure: ResourcePressure::Nominal,
            transitions: vec!["opened:active".to_owned()],
            last_sequence: None,
            publish_ordinal: 0,
            frames_published: 0,
            frames_rejected: 0,
            audio_frames_refused: 0,
            active_buffered_bytes: 0,
            peak_buffered_bytes: 0,
            subscribers: BTreeMap::new(),
        })
    }

    /// Governing immutable configuration.
    #[must_use]
    pub const fn config(&self) -> &LivePreviewConfig {
        &self.config
    }

    /// Canonical digest of the governing configuration.
    #[must_use]
    pub const fn config_digest(&self) -> ContentDigest {
        self.config_digest
    }

    /// Current non-collapsed engine state.
    #[must_use]
    pub const fn state(&self) -> FanOutEngineState {
        self.state
    }

    /// Aggregate bytes currently buffered across all subscriber rings.
    #[must_use]
    pub const fn active_buffered_bytes(&self) -> u64 {
        self.active_buffered_bytes
    }

    /// Peak aggregate bytes ever buffered across all subscriber rings.
    #[must_use]
    pub const fn peak_buffered_bytes(&self) -> u64 {
        self.peak_buffered_bytes
    }

    /// Registers one bounded preview subscriber under explicit authority and privacy projection.
    pub fn subscribe(
        &mut self,
        spec: PreviewSubscriberSpec,
        authority: &PreviewAuthority,
    ) -> Result<(), LivePreviewError> {
        authority.validate(self.config.contract_basis_digest)?;
        if matches!(
            self.state,
            FanOutEngineState::Draining
                | FanOutEngineState::Drained
                | FanOutEngineState::Cancelled
                | FanOutEngineState::Quarantined
                | FanOutEngineState::Indeterminate
        ) {
            return Err(LivePreviewError {
                code: ERR_CANCELLED,
                recovery_class: FanOutRecoveryClass::SafeRetry,
                safe_retry: false,
                detail: format!(
                    "cannot admit subscriber while fan-out engine is {}",
                    self.state.as_str()
                ),
                remediation: "open a new active fan-out hub for preview subscribers",
            });
        }
        if contains_secret(&spec.subscriber_id) || contains_secret(&spec.principal) {
            return Err(err_secret(
                "credential or secret pattern rejected in PreviewSubscriberSpec",
            ));
        }
        if !valid_label(&spec.subscriber_id) || !valid_label(&spec.principal) {
            return Err(LivePreviewError {
                code: ERR_SUBSCRIBER_LIMIT,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: "subscriber_id and principal must be bounded printable ASCII".to_owned(),
                remediation: "supply valid bounded printable ASCII subscriber identifiers",
            });
        }
        if spec.privacy_projection == SubscriberPrivacyProjection::Denied {
            return Err(LivePreviewError {
                code: ERR_PRIVACY,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: "subscriber privacy projection denied live preview admission".to_owned(),
                remediation: "grant an authorized masked or redacted preview privacy projection",
            });
        }
        if self.subscribers.contains_key(&spec.subscriber_id) {
            return Err(LivePreviewError {
                code: ERR_SUBSCRIBER_LIMIT,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: format!("duplicate subscriber_id '{}'", spec.subscriber_id),
                remediation: "use a unique subscriber_id or unsubscribe existing handle first",
            });
        }
        if self.subscribers.len() >= MAX_PREVIEW_SUBSCRIBERS * 4 {
            return Err(LivePreviewError {
                code: ERR_SUBSCRIBER_LIMIT,
                recovery_class: FanOutRecoveryClass::BackoffUnderPressure,
                safe_retry: false,
                detail: format!(
                    "retained subscriber history ceiling reached ({})",
                    MAX_PREVIEW_SUBSCRIBERS * 4
                ),
                remediation: "rotate to a fresh live preview fan-out hub session",
            });
        }
        let active_count = self
            .subscribers
            .values()
            .filter(|s| {
                !matches!(
                    s.state,
                    SubscriberState::Closed | SubscriberState::Revoked | SubscriberState::Cancelled
                )
            })
            .count();
        if active_count >= self.config.max_subscribers {
            return Err(LivePreviewError {
                code: ERR_SUBSCRIBER_LIMIT,
                recovery_class: FanOutRecoveryClass::BackoffUnderPressure,
                safe_retry: true,
                detail: format!(
                    "active subscriber ceiling reached ({})",
                    self.config.max_subscribers
                ),
                remediation: "unsubscribe idle viewers or enforce viewer admission quotas",
            });
        }
        if spec.max_frames == 0 || spec.max_bytes == 0 {
            return Err(LivePreviewError {
                code: ERR_CONFIG,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: "subscriber max_frames and max_bytes must be strictly positive".to_owned(),
                remediation: "set positive subscriber bounds within hub configuration ceilings",
            });
        }
        // Monotone narrowing: subscriber bounds can NEVER widen hub ceilings.
        let eff_frames = spec.max_frames.min(self.config.max_frames_per_subscriber);
        let eff_bytes = spec.max_bytes.min(self.config.max_bytes_per_subscriber);

        self.subscribers.insert(
            spec.subscriber_id.clone(),
            SubscriberRing {
                subscriber_id: spec.subscriber_id,
                privacy_projection: spec.privacy_projection,
                state: SubscriberState::AwaitingKeyframe,
                max_frames: eff_frames,
                max_bytes: eff_bytes,
                queue: VecDeque::new(),
                queued_bytes: 0,
                peak_queued_bytes: 0,
                frames_enqueued: 0,
                frames_popped: 0,
                frames_coalesced_evicted: 0,
                frames_dropped_slow: 0,
                frames_dropped_pressure: 0,
                frames_skipped_awaiting_keyframe: 0,
                frames_denied_privacy: 0,
            },
        );
        Ok(())
    }

    /// Revokes one subscriber's access immediately, purging all buffered preview bytes.
    pub fn revoke_subscriber(
        &mut self,
        subscriber_id: &str,
        authority: &PreviewAuthority,
    ) -> Result<(), LivePreviewError> {
        authority.validate(self.config.contract_basis_digest)?;
        let Some(sub) = self.subscribers.get_mut(subscriber_id) else {
            return Err(LivePreviewError {
                code: ERR_SUBSCRIBER_LIMIT,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: format!("unknown subscriber_id '{subscriber_id}'"),
                remediation: "supply an existing subscriber_id",
            });
        };
        let freed = sub.clear_ring();
        self.active_buffered_bytes = self.active_buffered_bytes.saturating_sub(freed);
        sub.state = SubscriberState::Revoked;
        sub.privacy_projection = SubscriberPrivacyProjection::Denied;
        Ok(())
    }

    /// Unsubscribes one viewer cleanly, purging buffered preview bytes.
    pub fn unsubscribe(&mut self, subscriber_id: &str) -> Result<(), LivePreviewError> {
        let Some(sub) = self.subscribers.get_mut(subscriber_id) else {
            return Err(LivePreviewError {
                code: ERR_SUBSCRIBER_LIMIT,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: format!("unknown subscriber_id '{subscriber_id}'"),
                remediation: "supply an existing subscriber_id",
            });
        };
        let freed = sub.clear_ring();
        self.active_buffered_bytes = self.active_buffered_bytes.saturating_sub(freed);
        sub.state = SubscriberState::Closed;
        Ok(())
    }

    /// Publishes one derived preview frame across all subscribers using pressure from `ledger`.
    ///
    /// Guarantees bounded $O(\text{subscribers})$ non-blocking execution and NEVER blocks or
    /// mutates source retention regardless of slow, stalled, or revoked preview subscribers.
    pub fn publish_frame_with_ledger(
        &mut self,
        frame: &LivePreviewFrame,
        authority: &PreviewAuthority,
        ledger: &BudgetLedger,
    ) -> Result<PreviewPublishReceipt, LivePreviewError> {
        self.publish_frame(frame, authority, ledger.pressure())
    }

    /// Publishes one derived preview frame across all subscribers under explicit `pressure`.
    pub fn publish_frame(
        &mut self,
        frame: &LivePreviewFrame,
        authority: &PreviewAuthority,
        pressure: ResourcePressure,
    ) -> Result<PreviewPublishReceipt, LivePreviewError> {
        authority.validate(self.config.contract_basis_digest)?;

        if matches!(
            self.state,
            FanOutEngineState::Draining
                | FanOutEngineState::Drained
                | FanOutEngineState::Cancelled
                | FanOutEngineState::Quarantined
                | FanOutEngineState::Indeterminate
        ) {
            return Err(LivePreviewError {
                code: ERR_CANCELLED,
                recovery_class: FanOutRecoveryClass::SafeRetry,
                safe_retry: false,
                detail: format!(
                    "cannot publish preview frame in terminal/draining state {}",
                    self.state.as_str()
                ),
                remediation: "reopen an active fan-out hub before publishing frames",
            });
        }

        // INV-008 hard-off audio check before any accounting.
        if frame.media_kind != MediaKind::Video {
            self.frames_rejected = self.frames_rejected.saturating_add(1);
            if frame.media_kind == MediaKind::Audio {
                self.audio_frames_refused = self.audio_frames_refused.saturating_add(1);
            }
            return Err(LivePreviewError {
                code: ERR_FRAME,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: format!(
                    "INV-008 refusal: live preview accepts MediaKind::Video only (got {:?})",
                    frame.media_kind
                ),
                remediation: "keep audio frames off the live preview fan-out plane",
            });
        }

        if frame.stream_generation != self.config.stream_generation {
            self.frames_rejected = self.frames_rejected.saturating_add(1);
            return Err(LivePreviewError {
                code: ERR_FRAME,
                recovery_class: FanOutRecoveryClass::RebaseAuthority,
                safe_retry: false,
                detail: format!(
                    "stale or mismatched stream_generation: frame {}, hub {}",
                    frame.stream_generation, self.config.stream_generation
                ),
                remediation: "open a new fan-out hub bound to the current stream_generation",
            });
        }

        if frame.payload.is_empty() || frame.payload.len() > self.config.max_frame_bytes {
            self.frames_rejected = self.frames_rejected.saturating_add(1);
            return Err(LivePreviewError {
                code: ERR_FRAME,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: format!(
                    "preview frame payload length {} outside 1..={}",
                    frame.payload.len(),
                    self.config.max_frame_bytes
                ),
                remediation: "enforce bounded encoded preview frame dimensions/sizes",
            });
        }

        let actual_digest = ContentDigest::sha256(&frame.payload);
        if actual_digest != frame.payload_digest {
            self.frames_rejected = self.frames_rejected.saturating_add(1);
            return Err(LivePreviewError {
                code: ERR_FRAME,
                recovery_class: FanOutRecoveryClass::QuarantineAndInspect,
                safe_retry: false,
                detail: format!(
                    "preview frame payload digest mismatch: declared {}, observed {}",
                    frame.payload_digest, actual_digest
                ),
                remediation: "quarantine corrupt derived frame; source custody remains unaffected",
            });
        }

        if let Some(prev) = self.last_sequence
            && frame.sequence <= prev
        {
            self.frames_rejected = self.frames_rejected.saturating_add(1);
            return Err(LivePreviewError {
                code: ERR_FRAME,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: format!(
                    "duplicate or reordered preview frame sequence {} <= last {}",
                    frame.sequence, prev
                ),
                remediation: "preserve strict monotone sequence order from decode/chunker upstream",
            });
        }

        // Update peak pressure and engine pressure state.
        if pressure_rank(pressure) > pressure_rank(self.peak_pressure) {
            self.peak_pressure = pressure;
        }
        let next_engine_state = match pressure {
            ResourcePressure::Nominal | ResourcePressure::Elevated => FanOutEngineState::Active,
            ResourcePressure::Constrained => FanOutEngineState::DegradedKeyframeOnly,
            ResourcePressure::Critical => FanOutEngineState::PausedPressureCritical,
        };
        if next_engine_state != self.state {
            self.state = next_engine_state;
            self.transitions.push(format!(
                "pressure:{}:{}",
                pressure_as_str(pressure),
                self.state.as_str()
            ));
        }

        self.last_sequence = Some(frame.sequence);
        self.publish_ordinal = self.publish_ordinal.saturating_add(1);
        self.frames_published = self.frames_published.saturating_add(1);

        let frame_len = frame.payload.len() as u64;
        let privacy_unmasked_violation = frame.requires_privacy_mask && !frame.privacy_mask_applied;

        let mut outcomes = BTreeMap::new();
        let mut delivered_count = 0usize;
        let mut dropped_slow_count = 0usize;
        let mut dropped_pressure_count = 0usize;
        let mut skipped_awaiting_keyframe_count = 0usize;
        let mut denied_privacy_count = 0usize;

        for (sub_id, sub) in &mut self.subscribers {
            if matches!(
                sub.state,
                SubscriberState::Closed
                    | SubscriberState::Revoked
                    | SubscriberState::Cancelled
                    | SubscriberState::Draining
            ) {
                outcomes.insert(sub_id.clone(), SubscriberDeliveryOutcome::SkippedInactive);
                continue;
            }

            // Fail-closed privacy boundary: unmasked payment/privacy frame is NEVER disclosed.
            if sub.privacy_projection == SubscriberPrivacyProjection::Denied
                || privacy_unmasked_violation
            {
                sub.frames_denied_privacy = sub.frames_denied_privacy.saturating_add(1);
                if matches!(
                    sub.state,
                    SubscriberState::Streaming | SubscriberState::DegradedKeyframeOnly
                ) {
                    sub.state = SubscriberState::ResyncRequired;
                }
                denied_privacy_count += 1;
                outcomes.insert(sub_id.clone(), SubscriberDeliveryOutcome::DeniedPrivacy);
                continue;
            }

            // Pressure tier degradation ladder (FSS-022 / INV-040):
            // - Critical: shed ALL preview frames (source custody unaffected).
            // - Constrained: shed non-keyframes (forcing ResyncRequired so no orphaned deltas
            //   ever follow even if pressure later recovers); deliver keyframes under DegradedKeyframeOnly.
            // - Elevated: enforce 75% byte watermark on non-keyframes.
            if pressure == ResourcePressure::Critical {
                sub.frames_dropped_pressure = sub.frames_dropped_pressure.saturating_add(1);
                if matches!(
                    sub.state,
                    SubscriberState::Streaming | SubscriberState::DegradedKeyframeOnly
                ) {
                    sub.state = SubscriberState::ResyncRequired;
                }
                dropped_pressure_count += 1;
                outcomes.insert(sub_id.clone(), SubscriberDeliveryOutcome::DroppedPressure);
                continue;
            }

            if pressure == ResourcePressure::Constrained && !frame.is_keyframe {
                sub.frames_dropped_pressure = sub.frames_dropped_pressure.saturating_add(1);
                if sub.state != SubscriberState::AwaitingKeyframe {
                    sub.state = SubscriberState::ResyncRequired;
                }
                dropped_pressure_count += 1;
                outcomes.insert(sub_id.clone(), SubscriberDeliveryOutcome::DroppedPressure);
                continue;
            }

            // Awaiting initial keyframe or resync keyframe: never enqueue orphaned P/B deltas!
            if matches!(
                sub.state,
                SubscriberState::AwaitingKeyframe | SubscriberState::ResyncRequired
            ) && !frame.is_keyframe
            {
                sub.frames_skipped_awaiting_keyframe =
                    sub.frames_skipped_awaiting_keyframe.saturating_add(1);
                skipped_awaiting_keyframe_count += 1;
                outcomes.insert(
                    sub_id.clone(),
                    SubscriberDeliveryOutcome::SkippedAwaitingKeyframe,
                );
                continue;
            }

            // Elevated watermark check for non-keyframes (75% of subscriber byte limit).
            if pressure == ResourcePressure::Elevated && !frame.is_keyframe {
                let elevated_cap = (sub.max_bytes.saturating_mul(3)) / 4;
                if sub.queued_bytes.saturating_add(frame_len) > elevated_cap {
                    sub.frames_dropped_pressure = sub.frames_dropped_pressure.saturating_add(1);
                    sub.state = SubscriberState::ResyncRequired;
                    dropped_pressure_count += 1;
                    outcomes.insert(sub_id.clone(), SubscriberDeliveryOutcome::DroppedPressure);
                    continue;
                }
            }

            let per_sub_overflow = sub.queue.len() >= sub.max_frames
                || sub.queued_bytes.saturating_add(frame_len) > sub.max_bytes;
            let global_overflow =
                self.active_buffered_bytes.saturating_add(frame_len) > self.config.max_global_bytes;

            if !frame.is_keyframe {
                if per_sub_overflow || global_overflow {
                    sub.frames_dropped_slow = sub.frames_dropped_slow.saturating_add(1);
                    sub.state = SubscriberState::ResyncRequired;
                    dropped_slow_count += 1;
                    outcomes.insert(
                        sub_id.clone(),
                        SubscriberDeliveryOutcome::DroppedSlowConsumer,
                    );
                    continue;
                }
                let item = DeliveredPreviewFrame {
                    sequence: frame.sequence,
                    is_keyframe: false,
                    presentation_ts: frame.presentation_ts,
                    source_digest: frame.source_digest,
                    payload_digest: frame.payload_digest,
                    byte_len: frame_len,
                    payload: frame.payload.clone(),
                    resync_boundary: false,
                };
                sub.queue.push_back(item);
                sub.queued_bytes = sub.queued_bytes.saturating_add(frame_len);
                sub.peak_queued_bytes = sub.peak_queued_bytes.max(sub.queued_bytes);
                sub.frames_enqueued = sub.frames_enqueued.saturating_add(1);
                sub.state = SubscriberState::Streaming;
                self.active_buffered_bytes = self.active_buffered_bytes.saturating_add(frame_len);
                self.peak_buffered_bytes = self.peak_buffered_bytes.max(self.active_buffered_bytes);
                delivered_count += 1;
                outcomes.insert(sub_id.clone(), SubscriberDeliveryOutcome::Delivered);
            } else {
                // Check BEFORE evicting whether this keyframe could fit even in an empty ring
                // for this subscriber; never destroy playable buffered frames only to drop the new keyframe.
                let global_without_sub =
                    self.active_buffered_bytes.saturating_sub(sub.queued_bytes);
                if frame_len > sub.max_bytes
                    || global_without_sub.saturating_add(frame_len) > self.config.max_global_bytes
                {
                    sub.frames_dropped_pressure = sub.frames_dropped_pressure.saturating_add(1);
                    sub.state = SubscriberState::ResyncRequired;
                    dropped_pressure_count += 1;
                    outcomes.insert(sub_id.clone(), SubscriberDeliveryOutcome::DroppedPressure);
                    continue;
                }
                // Keyframe fits: evict oldest queued frames from THIS subscriber cleanly so preview stays fresh.
                let mut evicted = 0u64;
                while !sub.queue.is_empty()
                    && (sub.queue.len() >= sub.max_frames
                        || sub.queued_bytes.saturating_add(frame_len) > sub.max_bytes
                        || self.active_buffered_bytes.saturating_add(frame_len)
                            > self.config.max_global_bytes)
                {
                    if let Some(old) = sub.queue.pop_front() {
                        sub.queued_bytes = sub.queued_bytes.saturating_sub(old.byte_len);
                        self.active_buffered_bytes =
                            self.active_buffered_bytes.saturating_sub(old.byte_len);
                        evicted += 1;
                    }
                }
                // Never strand orphaned leading delta frames whose reference keyframe was just evicted.
                if evicted > 0 {
                    while let Some(front) = sub.queue.front()
                        && !front.is_keyframe
                    {
                        if let Some(orphan) = sub.queue.pop_front() {
                            sub.queued_bytes = sub.queued_bytes.saturating_sub(orphan.byte_len);
                            self.active_buffered_bytes =
                                self.active_buffered_bytes.saturating_sub(orphan.byte_len);
                            evicted += 1;
                        }
                    }
                }
                let resync = evicted > 0
                    || matches!(
                        sub.state,
                        SubscriberState::AwaitingKeyframe | SubscriberState::ResyncRequired
                    );
                sub.frames_coalesced_evicted = sub.frames_coalesced_evicted.saturating_add(evicted);
                let item = DeliveredPreviewFrame {
                    sequence: frame.sequence,
                    is_keyframe: true,
                    presentation_ts: frame.presentation_ts,
                    source_digest: frame.source_digest,
                    payload_digest: frame.payload_digest,
                    byte_len: frame_len,
                    payload: frame.payload.clone(),
                    resync_boundary: resync,
                };
                sub.queue.push_back(item);
                sub.queued_bytes = sub.queued_bytes.saturating_add(frame_len);
                sub.peak_queued_bytes = sub.peak_queued_bytes.max(sub.queued_bytes);
                sub.frames_enqueued = sub.frames_enqueued.saturating_add(1);
                sub.state = if pressure == ResourcePressure::Constrained {
                    SubscriberState::DegradedKeyframeOnly
                } else {
                    SubscriberState::Streaming
                };
                self.active_buffered_bytes = self.active_buffered_bytes.saturating_add(frame_len);
                self.peak_buffered_bytes = self.peak_buffered_bytes.max(self.active_buffered_bytes);
                delivered_count += 1;
                outcomes.insert(
                    sub_id.clone(),
                    if evicted > 0 {
                        SubscriberDeliveryOutcome::CoalescedToKeyframe
                    } else {
                        SubscriberDeliveryOutcome::Delivered
                    },
                );
            }
        }

        let mut receipt = PreviewPublishReceipt {
            format_version: LIVE_PREVIEW_FORMAT_VERSION,
            publish_ordinal: self.publish_ordinal,
            frame_sequence: frame.sequence,
            stream_generation: frame.stream_generation,
            is_keyframe: frame.is_keyframe,
            source_digest: frame.source_digest,
            payload_digest: frame.payload_digest,
            payload_bytes: frame_len,
            pressure,
            engine_state: self.state,
            subscriber_outcomes: outcomes,
            delivered_count,
            dropped_slow_count,
            dropped_pressure_count,
            skipped_awaiting_keyframe_count,
            denied_privacy_count,
            active_buffered_bytes: self.active_buffered_bytes,
            source_custody_blocked: false,
            source_custody_mutated: false,
            grants_effect_authority: false,
            certifies_physical_absence: false,
            receipt_digest: ContentDigest::sha256(b"unsealed-preview-publish-receipt"),
        };
        receipt.receipt_digest = receipt.compute_digest();
        Ok(receipt)
    }

    /// Pops the next queued preview frame for `subscriber_id`, releasing its byte accounting.
    pub fn pop_frame(
        &mut self,
        subscriber_id: &str,
    ) -> Result<Option<DeliveredPreviewFrame>, LivePreviewError> {
        let Some(sub) = self.subscribers.get_mut(subscriber_id) else {
            return Err(LivePreviewError {
                code: ERR_SUBSCRIBER_LIMIT,
                recovery_class: FanOutRecoveryClass::OperatorActionRequired,
                safe_retry: false,
                detail: format!("unknown subscriber_id '{subscriber_id}'"),
                remediation: "register subscriber before popping frames",
            });
        };
        if matches!(
            sub.state,
            SubscriberState::Revoked | SubscriberState::Cancelled
        ) {
            return Err(LivePreviewError {
                code: ERR_AUTHORITY,
                recovery_class: FanOutRecoveryClass::RebaseAuthority,
                safe_retry: false,
                detail: format!("subscriber '{subscriber_id}' is {}", sub.state.as_str()),
                remediation: "re-authorize and open a new preview subscription",
            });
        }
        let Some(frame) = sub.queue.pop_front() else {
            return Ok(None);
        };
        sub.queued_bytes = sub.queued_bytes.saturating_sub(frame.byte_len);
        self.active_buffered_bytes = self.active_buffered_bytes.saturating_sub(frame.byte_len);
        sub.frames_popped = sub.frames_popped.saturating_add(1);
        Ok(Some(frame))
    }

    /// Returns the isolated summary of one subscriber.
    #[must_use]
    pub fn subscriber_summary(&self, subscriber_id: &str) -> Option<SubscriberSummary> {
        self.subscribers
            .get(subscriber_id)
            .map(SubscriberRing::summary)
    }

    /// Transitions the fan-out hub into cooperative drain (`Active/Degraded -> Draining`).
    /// No new frames are admitted; already-buffered frames remain poppable until [`Self::finalize`].
    pub fn request_drain(&mut self, authority: &PreviewAuthority) -> Result<(), LivePreviewError> {
        authority.validate(self.config.contract_basis_digest)?;
        if matches!(
            self.state,
            FanOutEngineState::Drained
                | FanOutEngineState::Cancelled
                | FanOutEngineState::Quarantined
        ) {
            return Ok(());
        }
        self.state = FanOutEngineState::Draining;
        self.transitions.push("drain_requested".to_owned());
        for sub in self.subscribers.values_mut() {
            if !matches!(
                sub.state,
                SubscriberState::Closed | SubscriberState::Revoked | SubscriberState::Cancelled
            ) {
                sub.state = SubscriberState::Draining;
            }
        }
        Ok(())
    }

    /// Finalizes a draining hub, purging any unconsumed preview bytes cleanly and sealing audit.
    pub fn finalize_drain(
        &mut self,
        authority: &PreviewAuthority,
    ) -> Result<LivePreviewAuditReceipt, LivePreviewError> {
        authority.validate(self.config.contract_basis_digest)?;
        if matches!(
            self.state,
            FanOutEngineState::Quarantined | FanOutEngineState::Cancelled
        ) {
            return Err(LivePreviewError {
                code: ERR_CANCELLED,
                recovery_class: FanOutRecoveryClass::QuarantineAndInspect,
                safe_retry: false,
                detail: format!(
                    "cannot finalize_drain on terminal state {}",
                    self.state.as_str()
                ),
                remediation: "inspect terminal quarantine/cancellation audit receipt",
            });
        }
        for sub in self.subscribers.values_mut() {
            let freed = sub.clear_ring();
            self.active_buffered_bytes = self.active_buffered_bytes.saturating_sub(freed);
            if !matches!(
                sub.state,
                SubscriberState::Revoked | SubscriberState::Cancelled
            ) {
                sub.state = SubscriberState::Closed;
            }
        }
        self.state = FanOutEngineState::Drained;
        self.transitions.push("finalized:drained".to_owned());
        Ok(self.seal_audit(authority))
    }

    /// Cooperatively cancels the hub immediately, releasing 100% of buffered preview bytes.
    pub fn cancel_and_drain(
        &mut self,
        authority: &PreviewAuthority,
    ) -> Result<LivePreviewAuditReceipt, LivePreviewError> {
        authority.validate(self.config.contract_basis_digest)?;
        if self.state == FanOutEngineState::Quarantined {
            return Err(LivePreviewError {
                code: ERR_CANCELLED,
                recovery_class: FanOutRecoveryClass::QuarantineAndInspect,
                safe_retry: false,
                detail: "cannot cancel_and_drain a Quarantined fan-out hub".to_owned(),
                remediation: "inspect quarantine audit receipt and open a fresh hub",
            });
        }
        for sub in self.subscribers.values_mut() {
            let freed = sub.clear_ring();
            self.active_buffered_bytes = self.active_buffered_bytes.saturating_sub(freed);
            if sub.state != SubscriberState::Revoked {
                sub.state = SubscriberState::Cancelled;
            }
        }
        self.state = FanOutEngineState::Cancelled;
        self.transitions.push("cancelled:drained".to_owned());
        Ok(self.seal_audit(authority))
    }

    /// Quarantines the hub on external integrity fault, purging all preview rings cleanly.
    pub fn quarantine(
        &mut self,
        authority: &PreviewAuthority,
        reason: &str,
    ) -> Result<LivePreviewAuditReceipt, LivePreviewError> {
        authority.validate(self.config.contract_basis_digest)?;
        if contains_secret(reason) {
            return Err(err_secret("secret rejected in quarantine reason"));
        }
        for sub in self.subscribers.values_mut() {
            let freed = sub.clear_ring();
            self.active_buffered_bytes = self.active_buffered_bytes.saturating_sub(freed);
            if sub.state != SubscriberState::Revoked {
                sub.state = SubscriberState::Closed;
            }
        }
        self.state = FanOutEngineState::Quarantined;
        self.transitions.push(format!("quarantined:{reason}"));
        Ok(self.seal_audit(authority))
    }

    /// Seals a tamper-evident snapshot audit receipt for the current or terminal hub state.
    #[must_use]
    pub fn seal_audit(&self, authority: &PreviewAuthority) -> LivePreviewAuditReceipt {
        let subscribers: Vec<SubscriberSummary> = self
            .subscribers
            .values()
            .map(SubscriberRing::summary)
            .collect();
        let mut audit = LivePreviewAuditReceipt {
            format_version: LIVE_PREVIEW_FORMAT_VERSION,
            sensor_id: self.config.sensor_id.clone(),
            stream_id: self.config.stream_id.clone(),
            stream_generation: self.config.stream_generation,
            config_digest: self.config_digest,
            contract_basis_digest: self.config.contract_basis_digest,
            principal: redact_if_secret(&authority.principal),
            authority_generation: authority.expected_authority_generation,
            lease_fence: authority.lease_fence,
            sealed_at: authority.now,
            state: self.state,
            peak_pressure: self.peak_pressure,
            transitions: self.transitions.clone(),
            frames_published: self.frames_published,
            frames_rejected: self.frames_rejected,
            audio_frames_refused: self.audio_frames_refused,
            active_buffered_bytes: self.active_buffered_bytes,
            peak_buffered_bytes: self.peak_buffered_bytes,
            subscribers,
            source_custody_blocked: false,
            source_custody_mutated: false,
            audio_emitted: false,
            grants_effect_authority: false,
            certifies_physical_absence: false,
            audit_digest: ContentDigest::sha256(b"unsealed-preview-audit"),
        };
        audit.audit_digest = audit.compute_digest();
        audit
    }
}

/// Independently verifies a persisted [`PreviewPublishReceipt`] fail-closed.
pub fn verify_publish_receipt(receipt: &PreviewPublishReceipt) -> Result<(), LivePreviewError> {
    if receipt.format_version != LIVE_PREVIEW_FORMAT_VERSION {
        return Err(err_tamper(format!(
            "unexpected format_version {}",
            receipt.format_version
        )));
    }
    if receipt.receipt_digest != receipt.compute_digest() {
        return Err(err_tamper("publish receipt_digest mismatch".to_owned()));
    }
    if receipt.source_custody_blocked
        || receipt.source_custody_mutated
        || receipt.grants_effect_authority
        || receipt.certifies_physical_absence
    {
        return Err(err_tamper(
            "publish receipt violates source-custody isolation or claims unlawful authority"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Independently verifies a persisted [`LivePreviewAuditReceipt`] fail-closed.
pub fn verify_audit_receipt(
    audit: &LivePreviewAuditReceipt,
    config: &LivePreviewConfig,
) -> Result<(), LivePreviewError> {
    let expected_cfg = config.digest()?;
    if audit.format_version != LIVE_PREVIEW_FORMAT_VERSION {
        return Err(err_tamper(format!(
            "unexpected format_version {}",
            audit.format_version
        )));
    }
    if audit.audit_digest != audit.compute_digest() {
        return Err(err_tamper("audit_digest mismatch".to_owned()));
    }
    if audit.config_digest != expected_cfg {
        return Err(err_tamper(
            "audit config_digest does not match governing LivePreviewConfig".to_owned(),
        ));
    }
    if audit.source_custody_blocked
        || audit.source_custody_mutated
        || audit.audio_emitted
        || audit.grants_effect_authority
        || audit.certifies_physical_absence
    {
        return Err(err_tamper(
            "audit violates source isolation, audio hard-off, or non-authority invariants"
                .to_owned(),
        ));
    }
    if audit.peak_buffered_bytes > config.max_global_bytes
        || audit.active_buffered_bytes > config.max_global_bytes
    {
        return Err(err_tamper(
            "audit buffered bytes exceed hard config.max_global_bytes ceiling".to_owned(),
        ));
    }
    if matches!(
        audit.state,
        FanOutEngineState::Drained | FanOutEngineState::Cancelled | FanOutEngineState::Quarantined
    ) && audit.active_buffered_bytes != 0
    {
        return Err(err_tamper(
            "terminal drained/cancelled/quarantined audit must have zero active_buffered_bytes"
                .to_owned(),
        ));
    }
    if contains_secret(&audit.sensor_id)
        || contains_secret(&audit.stream_id)
        || contains_secret(&audit.principal)
    {
        return Err(err_secret("audit receipt contains secret pattern"));
    }
    Ok(())
}

/// Minimal stateless reference oracle step for differential parity testing (`FSS-057`).
///
/// Models a single subscriber's exact mathematical drop/coalesce/resync transition table
/// independently of [`LivePreviewFanOut`]'s multi-subscriber ring bookkeeping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OracleSubscriberModel {
    /// Current state.
    pub state: SubscriberState,
    /// Privacy projection.
    pub privacy: SubscriberPrivacyProjection,
    /// Effective frame cap.
    pub max_frames: usize,
    /// Effective byte cap.
    pub max_bytes: u64,
    /// Queued `(sequence, byte_len, is_keyframe)` triples.
    pub queued: Vec<(u64, u64, bool)>,
}

impl OracleSubscriberModel {
    /// Applies one video frame under `pressure` and returns the exact expected delivery outcome.
    pub fn step(
        &mut self,
        sequence: u64,
        byte_len: u64,
        is_keyframe: bool,
        unmasked_violation: bool,
        pressure: ResourcePressure,
    ) -> SubscriberDeliveryOutcome {
        if self.privacy == SubscriberPrivacyProjection::Denied || unmasked_violation {
            if matches!(
                self.state,
                SubscriberState::Streaming | SubscriberState::DegradedKeyframeOnly
            ) {
                self.state = SubscriberState::ResyncRequired;
            }
            return SubscriberDeliveryOutcome::DeniedPrivacy;
        }
        if pressure == ResourcePressure::Critical {
            if matches!(
                self.state,
                SubscriberState::Streaming | SubscriberState::DegradedKeyframeOnly
            ) {
                self.state = SubscriberState::ResyncRequired;
            }
            return SubscriberDeliveryOutcome::DroppedPressure;
        }
        if pressure == ResourcePressure::Constrained && !is_keyframe {
            if self.state != SubscriberState::AwaitingKeyframe {
                self.state = SubscriberState::ResyncRequired;
            }
            return SubscriberDeliveryOutcome::DroppedPressure;
        }
        if matches!(
            self.state,
            SubscriberState::AwaitingKeyframe | SubscriberState::ResyncRequired
        ) && !is_keyframe
        {
            return SubscriberDeliveryOutcome::SkippedAwaitingKeyframe;
        }
        let used: u64 = self.queued.iter().map(|(_, b, _)| *b).sum();
        if pressure == ResourcePressure::Elevated && !is_keyframe {
            if used + byte_len > (self.max_bytes * 3) / 4 {
                self.state = SubscriberState::ResyncRequired;
                return SubscriberDeliveryOutcome::DroppedPressure;
            }
        }
        if !is_keyframe {
            if self.queued.len() >= self.max_frames || used + byte_len > self.max_bytes {
                self.state = SubscriberState::ResyncRequired;
                return SubscriberDeliveryOutcome::DroppedSlowConsumer;
            }
            self.queued.push((sequence, byte_len, false));
            self.state = SubscriberState::Streaming;
            return SubscriberDeliveryOutcome::Delivered;
        }
        if byte_len > self.max_bytes {
            self.state = SubscriberState::ResyncRequired;
            return SubscriberDeliveryOutcome::DroppedPressure;
        }
        let mut evicted = false;
        while !self.queued.is_empty()
            && (self.queued.len() >= self.max_frames
                || self.queued.iter().map(|(_, b, _)| *b).sum::<u64>() + byte_len > self.max_bytes)
        {
            self.queued.remove(0);
            evicted = true;
        }
        if evicted {
            while self.queued.first().is_some_and(|(_, _, kf)| !*kf) {
                self.queued.remove(0);
            }
        }
        self.queued.push((sequence, byte_len, true));
        self.state = if pressure == ResourcePressure::Constrained {
            SubscriberState::DegradedKeyframeOnly
        } else {
            SubscriberState::Streaming
        };
        if evicted {
            SubscriberDeliveryOutcome::CoalescedToKeyframe
        } else {
            SubscriberDeliveryOutcome::Delivered
        }
    }

    /// Pops oldest frame from the oracle model.
    pub fn pop(&mut self) -> Option<u64> {
        if self.queued.is_empty() {
            None
        } else {
            Some(self.queued.remove(0).0)
        }
    }
}

const fn pressure_as_str(p: ResourcePressure) -> &'static str {
    match p {
        ResourcePressure::Nominal => "nominal",
        ResourcePressure::Elevated => "elevated",
        ResourcePressure::Constrained => "constrained",
        ResourcePressure::Critical => "critical",
    }
}

const fn pressure_rank(p: ResourcePressure) -> u8 {
    match p {
        ResourcePressure::Nominal => 0,
        ResourcePressure::Elevated => 1,
        ResourcePressure::Constrained => 2,
        ResourcePressure::Critical => 3,
    }
}

fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PREVIEW_LABEL_BYTES
        && s.bytes().all(|b| (32..=126).contains(&b))
}

fn is_moving_alias(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "latest" | "nightly" | "current" | "head" | "main" | "master" | "auto" | "unpinned"
    ) || lower.ends_with(":latest")
        || lower.ends_with("-latest")
}

/// Checks for common credential/secret patterns so secrets never enter fan-out configs or logs.
#[must_use]
pub fn contains_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("-----begin ") && lower.contains("private key-----") {
        return true;
    }
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        if text.contains(prefix) {
            return true;
        }
    }
    for scheme in ["rtsp://", "rtsps://", "http://", "https://"] {
        if let Some(idx) = lower.find(scheme) {
            let after = &lower[idx + scheme.len()..];
            let end = after.find('/').unwrap_or(after.len());
            let auth = &after[..end];
            if let Some(at) = auth.find('@')
                && auth[..at].contains(':')
            {
                return true;
            }
        }
    }
    for marker in [
        "password=",
        "password:",
        "secret=",
        "secret:",
        "apikey=",
        "apikey:",
        "bearer ",
        "token=",
        "token:",
    ] {
        if lower.contains(marker) {
            return true;
        }
    }
    false
}

fn redact_if_secret(value: &str) -> String {
    if contains_secret(value) {
        "<redacted:secret_rejected>".to_owned()
    } else {
        value.to_owned()
    }
}

fn err_secret(msg: &str) -> LivePreviewError {
    LivePreviewError {
        code: ERR_SECRET,
        recovery_class: FanOutRecoveryClass::OperatorActionRequired,
        safe_retry: false,
        detail: msg.to_owned(),
        remediation: "remove secrets or credentials from live preview identifiers",
    }
}

fn err_tamper(msg: String) -> LivePreviewError {
    LivePreviewError {
        code: ERR_TAMPER,
        recovery_class: FanOutRecoveryClass::QuarantineAndInspect,
        safe_retry: false,
        detail: msg,
        remediation: "quarantine tampered live preview receipt and re-audit stream",
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}
