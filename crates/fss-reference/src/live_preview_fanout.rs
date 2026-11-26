#![forbid(unsafe_code)]
//! Bounded, generation-pinned, pressure-aware live preview fan-out (`FSS-057` / `fss-x4a.12.6`).
//!
//! Delivers a pure-Rust (`#![forbid(unsafe_code)]`), deterministic multi-client live preview
//! fan-out over verified independently decodable fragments (`FSS-056` closed-GOP keyframes or
//! `FSS-054` bounded media fragments), composing directly with the registered media pressure
//! degradation ladder (`FSS-121` / `INV-040`) and enforcing:
//!
//! 1. **Source custody independence (`INV-003`, `docs/STREAMING_AND_MEDIA_KERNEL.md` §9.1):**
//!    Preview fan-out is a disposable derived view; staging, shedding, evicting, disconnecting,
//!    or closing preview viewers never alters or blocks source evidence custody.
//! 2. **Root-last visibility (`Staged` -> `PublishedVisible`):**
//!    Fragments staged before durable source acknowledgement remain strictly invisible to viewers
//!    until matching source-root confirmation arrives.
//! 3. **Generation-pinned UI surface (`INV-041`, §9):**
//!    Every viewer holds an immutable [`SurfaceLeaseRef`] pinned to exact stream, generation,
//!    contract basis, policy, and privacy scope. Stale generations or cross-surface tokens fail
//!    closed so stale frames can never be mislabeled live.
//! 4. **Zero-copy borrowed slices & slow-consumer isolation:**
//!    All subscribers share one fixed-capacity `VecDeque` ring; slices borrow `&self` so viewers
//!    cannot pin backing memory past eviction. Whole-fragment eviction records an explicit
//!    [`FanoutPoll::DiscontinuityGap`]; mid-fragment eviction fails closed with
//!    [`FanoutError::PartialFragmentEvicted`] (never splices corrupt partial payloads).
//! 5. **Registered pressure shedding (`FSS-121`):**
//!    Integrates [`MediaDegradationRung`] via [`evaluate_work_admission`]: Rung 1..=4 deterministically
//!    thins optional preview refresh within policy floor; Rung 5..=6 refuses new optional preview
//!    subscriptions while reporting explicit `degradation_rung` and `observability_degraded` on
//!    every delivery receipt.
//! 6. **Audio hard-off by default (`INV-008`):**
//!    Fragments declaring `audio_present == true` are refused fail-closed with
//!    [`FanoutError::AudioProhibited`] unless policy explicitly opts in AND caller holds audio
//!    preview capability.
//! 7. **Strict plane separation (`INV-010`):**
//!    Every delivery receipt and drain audit reports `may_claim_source_evidence() == false`,
//!    `grants_effect_authority() == false`, and `certifies_physical_absence() == false`.

use core::fmt;
use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::ops::Range;

use fss_core::media_kernel::{MediaKernelContract, MediaKernelId};
use fss_core::media_pressure::{
    MEDIA_PRESSURE_BPS_DENOMINATOR, MediaDegradationRung, MediaPressureLadderPolicy,
    MediaSchedulingLane, MediaWorkClass, WorkAdmissionDecision, evaluate_work_admission,
};
use fss_core::{
    CanonicalEncoder, Completeness, ContentDigest, DigestAlgorithm, Generation, KnowledgeState,
    ProvenanceClass, ResourcePressure, TimestampNs,
};
use fss_packet::chunker::ChunkerCodec;

/// Canonical digest domain for live preview fan-out policies (`FSS-057`).
pub const LIVE_PREVIEW_POLICY_DOMAIN: &str = "fss.live_preview_fanout_policy.v1";

/// Canonical digest domain for per-delivery / discontinuity receipts (`FSS-057`).
pub const LIVE_PREVIEW_DELIVERY_RECEIPT_DOMAIN: &str = "fss.live_preview_delivery_receipt.v1";

/// Canonical digest domain for terminal drain / audit proofs (`FSS-057`).
pub const LIVE_PREVIEW_DRAIN_AUDIT_DOMAIN: &str = "fss.live_preview_fanout_audit.v1";

/// Hard ceiling on simultaneous preview subscribers managed by one fan-out hub.
pub const MAX_PREVIEW_SUBSCRIBERS: usize = 64;

/// Hard ceiling on lifetime subscriptions admitted over one hub session.
pub const MAX_LIFETIME_SUBSCRIPTIONS: u64 = 65_536;

/// Hard ceiling on resident fragments in the shared bounded ring.
pub const MAX_RING_FRAGMENTS: usize = 64;

/// Hard ceiling on total resident bytes in the shared bounded ring (64 MiB).
pub const MAX_RING_BYTES: usize = 64 * 1024 * 1024;

/// Hard ceiling on one independently decodable preview fragment (8 MiB).
pub const MAX_FRAGMENT_BYTES: usize = 8 * 1024 * 1024;

/// Hard ceiling on fragment lifetime in nanoseconds (60 seconds).
pub const MAX_FRAGMENT_AGE_NS: u64 = 60_000_000_000;

/// Hard ceiling on whole-session cumulative payload bytes (4 GiB).
pub const MAX_SESSION_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Maximum UTF-8 byte length for bounded identifiers.
pub const MAX_PREVIEW_ID_BYTES: usize = 128;

/// Live preview stream profile aligned with pure-Rust media kernels (`FSS-052`/`FSS-056`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum LivePreviewProfile {
    /// Remuxed independently decodable H.264/AVC closed-GOP fragment (`avc1`).
    AvcRemux,
    /// Remuxed independently decodable H.265/HEVC closed-GOP fragment (`hev1`).
    HevcRemux,
    /// Low-latency Motion-JPEG independently decodable preview frame.
    MjpegProxy,
}

impl LivePreviewProfile {
    /// Underlying pure-Rust [`MediaKernelId`].
    #[must_use]
    pub const fn kernel(self) -> MediaKernelId {
        match self {
            Self::AvcRemux => MediaKernelId::H264,
            Self::HevcRemux => MediaKernelId::H265,
            Self::MjpegProxy => MediaKernelId::Mjpeg,
        }
    }

    /// Matching `FSS-056` [`ChunkerCodec`] for closed-GOP remux profiles (`None` for MJPEG).
    #[must_use]
    pub const fn chunker_codec(self) -> Option<ChunkerCodec> {
        match self {
            Self::AvcRemux => Some(ChunkerCodec::Avc),
            Self::HevcRemux => Some(ChunkerCodec::Hevc),
            Self::MjpegProxy => None,
        }
    }

    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AvcRemux => "avc_remux",
            Self::HevcRemux => "hevc_remux",
            Self::MjpegProxy => "mjpeg_proxy",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::AvcRemux => 1,
            Self::HevcRemux => 2,
            Self::MjpegProxy => 3,
        }
    }
}

/// Explicit non-collapsed lifecycle state of [`LivePreviewFanoutHub`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FanoutState {
    /// Accepting fragment staging, publication, subscriptions, and bounded reads.
    Active,
    /// Cooperatively cancelled; no further staging, publication, or subscriptions admitted.
    Cancelled,
    /// Cleanly drained and terminal with sealed audit proof.
    Drained,
    /// Permanently fenced fail-closed after invariant breach or explicit quarantine.
    Quarantined,
    /// Ambiguous downstream delivery or checkpoint state; reconciliation required.
    Indeterminate,
    /// Explicitly closed; all resident preview buffers and subscribers released.
    Closed,
}

impl FanoutState {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Cancelled => "cancelled",
            Self::Drained => "drained",
            Self::Quarantined => "quarantined",
            Self::Indeterminate => "indeterminate",
            Self::Closed => "closed",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Cancelled => 2,
            Self::Drained => 3,
            Self::Quarantined => 4,
            Self::Indeterminate => 5,
            Self::Closed => 6,
        }
    }
}

/// Non-collapsed machine outcome classification (`FSS-057`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FanoutOutcomeKind {
    /// Operation completed deterministically.
    Success,
    /// Deterministic typed bounds, scope, audio, cursor, or eviction refusal.
    ExpectedError,
    /// Cooperative cancellation observed.
    Cancelled,
    /// Hub permanently quarantined fail-closed.
    Quarantined,
    /// Caller generation drifted from the active lease.
    StaleGeneration,
    /// Per-subscriber, whole-session, client, or subscription budget exhausted.
    BudgetExhausted,
    /// Caller lacked explicit valid disclosure/publish authority.
    Unauthorized,
    /// Explicit shedding or rejection enforced by `FSS-121` pressure ladder.
    PressureDegraded,
    /// Ambiguous write/boundary outcome requiring explicit reconciliation.
    Indeterminate,
}

impl FanoutOutcomeKind {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::ExpectedError => "expected_error",
            Self::Cancelled => "cancelled",
            Self::Quarantined => "quarantined",
            Self::StaleGeneration => "stale_generation",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Unauthorized => "unauthorized",
            Self::PressureDegraded => "pressure_degraded",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// Safe caller/agent recovery guidance paired with every [`FanoutError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FanoutRecoveryGuidance {
    /// Re-subscribe at the newest published keyframe boundary after disconnect/eviction.
    ResubscribeAtKeyframe,
    /// Refresh authority/source anchor and re-create the fan-out hub for the current generation.
    RebaseGeneration,
    /// Wait for `FSS-121` media pressure to step down below recovery hysteresis threshold.
    WaitForPressureRecovery,
    /// Obtain or renew explicit live-preview disclosure/publish capability.
    ObtainAuthority,
    /// Inspect quarantine evidence before constructing a fresh hub.
    InspectQuarantine,
    /// Disconnect the ambiguous viewer without refunding unacknowledged bytes; reconcile explicitly.
    ReconcileIndeterminate,
    /// Respect bounded cursor/offer protocol (`poll_next` -> `offer_slice` -> `ack_write`).
    FixCursorOrRetry,
    /// Request violated a permanent invariant (e.g., audio hard-off, lab digest, invalid limits).
    PermanentRefusal,
}

impl FanoutRecoveryGuidance {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ResubscribeAtKeyframe => "resubscribe_at_keyframe",
            Self::RebaseGeneration => "rebase_generation",
            Self::WaitForPressureRecovery => "wait_for_pressure_recovery",
            Self::ObtainAuthority => "obtain_authority",
            Self::InspectQuarantine => "inspect_quarantine",
            Self::ReconcileIndeterminate => "reconcile_indeterminate",
            Self::FixCursorOrRetry => "fix_cursor_or_retry",
            Self::PermanentRefusal => "permanent_refusal",
        }
    }
}

/// Typed, payload-free refusal emitted by [`LivePreviewFanoutHub`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FanoutError {
    /// Policy bounds or generation identity failed validation.
    InvalidPolicy {
        /// Failing field name.
        field: &'static str,
    },
    /// Laboratory-domain digest attempted to cross into production preview fan-out (`INV-032`).
    LaboratoryDigestRefused,
    /// Fragment declared `audio_present == true` while INV-008 audio hard-off is active.
    AudioProhibited,
    /// Fragment lacked a verified independent keyframe boundary (`FSS-056`).
    KeyframeRequired,
    /// Fragment payload was empty or mismatched its declared SHA-256 digest.
    MalformedFragment {
        /// Failing field name.
        field: &'static str,
    },
    /// Caller lacked valid explicit authority or capability, or authority was revoked.
    Unauthorized,
    /// Caller generation drifted from the pinned hub generation (`INV-041`).
    StaleGeneration {
        /// Pinned generation in the hub lease.
        leased: Generation,
        /// Observed caller generation.
        current: Generation,
    },
    /// Contract basis, kernel contract, or privacy binding differed from the hub lease.
    IncompatibleScope {
        /// Mismatched scope field.
        field: &'static str,
    },
    /// Viewer supplied a [`SurfaceLeaseRef`] not matching this hub, generation, or subscriber.
    SurfaceRefMismatch,
    /// Monotonic caller clock regressed relative to last verified timestamp.
    ClockRegression {
        /// Previous monotonic timestamp.
        previous: TimestampNs,
        /// Attempted regressed timestamp.
        observed: TimestampNs,
    },
    /// Hub session or viewer lease reached its exclusive expiry deadline.
    Expired,
    /// Fragment decode interval preceded or overlapped an already-admitted fragment.
    ReorderedFragment,
    /// Staging slot is already occupied by a different pending source root.
    StagingSlotOccupied,
    /// Durable publication acknowledgement did not match the staged source root.
    PublicationRootMismatch,
    /// Simultaneous subscriber cap (`max_subscribers`) reached.
    SubscriberLimitReached,
    /// Lifetime subscription cap (`max_lifetime_subscriptions`) reached.
    LifetimeSubscriptionLimitReached,
    /// Per-subscriber or whole-session byte disclosure budget exhausted.
    ByteBudgetExhausted,
    /// Subscriber identifier is unknown, expired, or already disconnected.
    UnknownSubscriber,
    /// Fragment was evicted while viewer held an in-progress partial read; disconnect & re-sync.
    PartialFragmentEvicted,
    /// Requested sequence, offset, or byte count violated the active cursor/offer.
    CursorMismatch,
    /// No active byte offer exists to acknowledge.
    NoActiveOffer,
    /// `FSS-121` pressure ladder rejected new optional subscription or work.
    RejectedUnderPressure {
        /// Governing pressure rung.
        rung: MediaDegradationRung,
    },
    /// Cooperative cancellation observed.
    Cancelled,
    /// Hub was permanently quarantined fail-closed.
    Quarantined,
    /// Hub or subscriber write boundary is indeterminate pending explicit reconciliation.
    Indeterminate,
    /// Hub is already drained or closed terminally.
    AlreadyClosed,
    /// Checkpoint integrity verification failed on crash/restart restore.
    CorruptCheckpoint,
}

impl FanoutError {
    /// Non-collapsed outcome classification.
    #[must_use]
    pub const fn outcome_kind(&self) -> FanoutOutcomeKind {
        match self {
            Self::Unauthorized => FanoutOutcomeKind::Unauthorized,
            Self::StaleGeneration { .. } => FanoutOutcomeKind::StaleGeneration,
            Self::Cancelled => FanoutOutcomeKind::Cancelled,
            Self::Quarantined => FanoutOutcomeKind::Quarantined,
            Self::Indeterminate => FanoutOutcomeKind::Indeterminate,
            Self::RejectedUnderPressure { .. } => FanoutOutcomeKind::PressureDegraded,
            Self::SubscriberLimitReached
            | Self::LifetimeSubscriptionLimitReached
            | Self::ByteBudgetExhausted => FanoutOutcomeKind::BudgetExhausted,
            Self::InvalidPolicy { .. }
            | Self::LaboratoryDigestRefused
            | Self::AudioProhibited
            | Self::KeyframeRequired
            | Self::MalformedFragment { .. }
            | Self::IncompatibleScope { .. }
            | Self::SurfaceRefMismatch
            | Self::ClockRegression { .. }
            | Self::Expired
            | Self::ReorderedFragment
            | Self::StagingSlotOccupied
            | Self::PublicationRootMismatch
            | Self::UnknownSubscriber
            | Self::PartialFragmentEvicted
            | Self::CursorMismatch
            | Self::NoActiveOffer
            | Self::AlreadyClosed
            | Self::CorruptCheckpoint => FanoutOutcomeKind::ExpectedError,
        }
    }

    /// Safe recovery guidance paired with this refusal.
    #[must_use]
    pub const fn recovery_guidance(&self) -> FanoutRecoveryGuidance {
        match self {
            Self::Unauthorized => FanoutRecoveryGuidance::ObtainAuthority,
            Self::StaleGeneration { .. } | Self::IncompatibleScope { .. } => {
                FanoutRecoveryGuidance::RebaseGeneration
            }
            Self::RejectedUnderPressure { .. } => FanoutRecoveryGuidance::WaitForPressureRecovery,
            Self::PartialFragmentEvicted | Self::Expired => {
                FanoutRecoveryGuidance::ResubscribeAtKeyframe
            }
            Self::Quarantined => FanoutRecoveryGuidance::InspectQuarantine,
            Self::Indeterminate => FanoutRecoveryGuidance::ReconcileIndeterminate,
            Self::CursorMismatch
            | Self::NoActiveOffer
            | Self::StagingSlotOccupied
            | Self::ClockRegression { .. }
            | Self::Cancelled => FanoutRecoveryGuidance::FixCursorOrRetry,
            Self::InvalidPolicy { .. }
            | Self::LaboratoryDigestRefused
            | Self::AudioProhibited
            | Self::KeyframeRequired
            | Self::MalformedFragment { .. }
            | Self::SurfaceRefMismatch
            | Self::ReorderedFragment
            | Self::PublicationRootMismatch
            | Self::SubscriberLimitReached
            | Self::LifetimeSubscriptionLimitReached
            | Self::ByteBudgetExhausted
            | Self::UnknownSubscriber
            | Self::AlreadyClosed
            | Self::CorruptCheckpoint => FanoutRecoveryGuidance::PermanentRefusal,
        }
    }

    /// Stable machine-readable error identity.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy { .. } => "ERR-PREVIEW-POLICY-001",
            Self::LaboratoryDigestRefused => "ERR-PREVIEW-LAB-DIGEST-001",
            Self::AudioProhibited => "ERR-PREVIEW-AUDIO-OFF-001",
            Self::KeyframeRequired => "ERR-PREVIEW-KEYFRAME-001",
            Self::MalformedFragment { .. } => "ERR-PREVIEW-MALFORMED-001",
            Self::Unauthorized => "ERR-AUTH-DENIED-001",
            Self::StaleGeneration { .. } => "ERR-PREVIEW-STALE-GEN-001",
            Self::IncompatibleScope { .. } => "ERR-PREVIEW-SCOPE-001",
            Self::SurfaceRefMismatch => "ERR-PREVIEW-SURFACE-001",
            Self::ClockRegression { .. } => "ERR-PREVIEW-CLOCK-001",
            Self::Expired => "ERR-PREVIEW-EXPIRED-001",
            Self::ReorderedFragment => "ERR-PREVIEW-REORDER-001",
            Self::StagingSlotOccupied => "ERR-PREVIEW-PENDING-001",
            Self::PublicationRootMismatch => "ERR-PREVIEW-PUB-ROOT-001",
            Self::SubscriberLimitReached => "ERR-PREVIEW-CLIENT-LIMIT-001",
            Self::LifetimeSubscriptionLimitReached => "ERR-PREVIEW-SUB-LIMIT-001",
            Self::ByteBudgetExhausted => "ERR-PREVIEW-BYTE-BUDGET-001",
            Self::UnknownSubscriber => "ERR-PREVIEW-SUBSCRIBER-001",
            Self::PartialFragmentEvicted => "ERR-PREVIEW-EVICTED-001",
            Self::CursorMismatch => "ERR-PREVIEW-CURSOR-001",
            Self::NoActiveOffer => "ERR-PREVIEW-NO-OFFER-001",
            Self::RejectedUnderPressure { .. } => "ERR-PREVIEW-PRESSURE-001",
            Self::Cancelled => "ERR-PREVIEW-CANCELLED-001",
            Self::Quarantined => "ERR-PREVIEW-QUARANTINED-001",
            Self::Indeterminate => "ERR-PREVIEW-INDETERMINATE-001",
            Self::AlreadyClosed => "ERR-PREVIEW-CLOSED-001",
            Self::CorruptCheckpoint => "ERR-PREVIEW-CHECKPOINT-001",
        }
    }
}

impl fmt::Display for FanoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "live preview fan-out error ({})", self.stable_code())
    }
}

impl Error for FanoutError {}

/// Immutable, digest-pinned policy governing one bounded live preview fan-out hub.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LivePreviewFanoutPolicy {
    /// Positive schema/policy version (`>= 1`).
    pub policy_version: u32,
    /// Immutable generation tag (never `"latest"`).
    pub policy_generation_id: String,
    /// Stream profile (`AvcRemux`, `HevcRemux`, or `MjpegProxy`).
    pub profile: LivePreviewProfile,
    /// Canonical [`MediaKernelContract::digest`] for `profile.kernel()`.
    pub kernel_contract_digest: ContentDigest,
    /// Canonical [`MediaPressureLadderPolicy::policy_digest`] governing pressure shedding.
    pub pressure_policy_digest: ContentDigest,
    /// Owner privacy disclosure approval digest (never raw media or secrets).
    pub privacy_binding_digest: ContentDigest,
    /// Exclusive session expiry timestamp (`ns`).
    pub session_expires_at_ns: TimestampNs,
    /// Maximum simultaneous active subscribers (`1..=MAX_PREVIEW_SUBSCRIBERS`).
    pub max_subscribers: usize,
    /// Lifetime subscription ceiling (`max_subscribers..=MAX_LIFETIME_SUBSCRIPTIONS`).
    pub max_lifetime_subscriptions: u64,
    /// Maximum resident fragments in the shared ring (`1..=MAX_RING_FRAGMENTS`).
    pub max_ring_fragments: usize,
    /// Maximum total resident payload bytes in the shared ring (`1..=MAX_RING_BYTES`).
    pub max_ring_bytes: usize,
    /// Maximum single-fragment byte size (`1..=MAX_FRAGMENT_BYTES`, `<= max_ring_bytes`).
    pub max_fragment_bytes: usize,
    /// Maximum age of a fragment from staging before eviction (`1..=MAX_FRAGMENT_AGE_NS`).
    pub max_fragment_age_ns: u64,
    /// Per-subscriber cumulative byte allowance (`> 0`, `<= max_session_bytes`).
    pub max_per_subscriber_bytes: u64,
    /// Whole-session cumulative byte allowance (`<= MAX_SESSION_BYTES`).
    pub max_session_bytes: u64,
    /// INV-008 audio hard-off switch (`false` by default; `true` requires explicit audio opt-in).
    pub allow_audio: bool,
}

impl LivePreviewFanoutPolicy {
    /// Constructs a conservative validated policy for `profile`, `contract`, and `pressure_policy`.
    ///
    /// # Errors
    /// Returns [`FanoutError`] when any bound or contract binding is invalid.
    pub fn reference_for(
        policy_generation_id: impl Into<String>,
        profile: LivePreviewProfile,
        contract: &MediaKernelContract,
        pressure_policy: &MediaPressureLadderPolicy,
        privacy_binding_digest: ContentDigest,
        session_expires_at_ns: TimestampNs,
    ) -> Result<Self, FanoutError> {
        let policy = Self {
            policy_version: 1,
            policy_generation_id: policy_generation_id.into(),
            profile,
            kernel_contract_digest: contract.digest(),
            pressure_policy_digest: pressure_policy.policy_digest(),
            privacy_binding_digest,
            session_expires_at_ns,
            max_subscribers: 8,
            max_lifetime_subscriptions: 128,
            max_ring_fragments: 4,
            max_ring_bytes: 4 * 1024 * 1024,
            max_fragment_bytes: 1024 * 1024,
            max_fragment_age_ns: 5_000_000_000,
            max_per_subscriber_bytes: 32 * 1024 * 1024,
            max_session_bytes: 128 * 1024 * 1024,
            allow_audio: false,
        };
        policy.validate(contract, pressure_policy)?;
        Ok(policy)
    }

    /// Validates all limits, digest classes, non-latest generation, and cross-contract agreement.
    ///
    /// # Errors
    /// Fails closed with [`FanoutError`].
    pub fn validate(
        &self,
        contract: &MediaKernelContract,
        pressure_policy: &MediaPressureLadderPolicy,
    ) -> Result<(), FanoutError> {
        for d in [
            self.kernel_contract_digest,
            self.pressure_policy_digest,
            self.privacy_binding_digest,
        ] {
            if d.is_laboratory() {
                return Err(FanoutError::LaboratoryDigestRefused);
            }
            if d.algorithm() != DigestAlgorithm::Sha256 || d.bytes() == [0u8; 32] {
                return Err(FanoutError::InvalidPolicy { field: "digest" });
            }
        }
        contract
            .validate()
            .map_err(|_| FanoutError::IncompatibleScope {
                field: "kernel_contract",
            })?;
        pressure_policy
            .validate(contract)
            .map_err(|_| FanoutError::IncompatibleScope {
                field: "pressure_policy",
            })?;
        if self.profile.kernel() != contract.kernel
            || self.kernel_contract_digest != contract.digest()
        {
            return Err(FanoutError::IncompatibleScope {
                field: "kernel_contract_digest",
            });
        }
        if self.pressure_policy_digest != pressure_policy.policy_digest() {
            return Err(FanoutError::IncompatibleScope {
                field: "pressure_policy_digest",
            });
        }
        if self.policy_version == 0 {
            return Err(FanoutError::InvalidPolicy {
                field: "policy_version",
            });
        }
        if self.policy_generation_id.is_empty()
            || self.policy_generation_id.len() > MAX_PREVIEW_ID_BYTES
            || self
                .policy_generation_id
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f)
            || self.policy_generation_id.eq_ignore_ascii_case("latest")
        {
            return Err(FanoutError::InvalidPolicy {
                field: "policy_generation_id",
            });
        }
        if self.session_expires_at_ns.0 <= 0 {
            return Err(FanoutError::InvalidPolicy {
                field: "session_expires_at_ns",
            });
        }
        if !(1..=MAX_PREVIEW_SUBSCRIBERS).contains(&self.max_subscribers)
            || !(1..=MAX_LIFETIME_SUBSCRIPTIONS).contains(&self.max_lifetime_subscriptions)
            || self.max_lifetime_subscriptions < self.max_subscribers as u64
            || !(1..=MAX_RING_FRAGMENTS).contains(&self.max_ring_fragments)
            || !(1..=MAX_RING_BYTES).contains(&self.max_ring_bytes)
            || !(1..=MAX_FRAGMENT_BYTES).contains(&self.max_fragment_bytes)
            || self.max_fragment_bytes > self.max_ring_bytes
            || self.max_fragment_age_ns == 0
            || self.max_fragment_age_ns > MAX_FRAGMENT_AGE_NS
            || self.max_per_subscriber_bytes == 0
            || self.max_per_subscriber_bytes > self.max_session_bytes
            || self.max_session_bytes > MAX_SESSION_BYTES
        {
            return Err(FanoutError::InvalidPolicy { field: "limits" });
        }
        Ok(())
    }

    /// Canonical domain-separated SHA-256 digest of this fan-out policy.
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(LIVE_PREVIEW_POLICY_DOMAIN);
        enc.u32(self.policy_version);
        enc.text(&self.policy_generation_id);
        enc.u8(self.profile.tag());
        enc.digest(self.kernel_contract_digest);
        enc.digest(self.pressure_policy_digest);
        enc.digest(self.privacy_binding_digest);
        enc.bytes(&self.session_expires_at_ns.0.to_be_bytes());
        enc.u64(self.max_subscribers as u64);
        enc.u64(self.max_lifetime_subscriptions);
        enc.u64(self.max_ring_fragments as u64);
        enc.u64(self.max_ring_bytes as u64);
        enc.u64(self.max_fragment_bytes as u64);
        enc.u64(self.max_fragment_age_ns);
        enc.u64(self.max_per_subscriber_bytes);
        enc.u64(self.max_session_bytes);
        enc.bool(self.allow_audio);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Explicit authority context checked before every hub mutation or viewer read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FanoutAuthority {
    /// Acting principal identity.
    pub principal: String,
    /// Scoped capability (`cap.media.preview.publish`, `cap.media.preview.view`, or `cap.media.preview.admin`).
    pub capability: String,
    /// Exact pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Exact pinned privacy disclosure binding digest.
    pub privacy_binding_digest: ContentDigest,
    /// Observed active stream generation.
    pub current_generation: Generation,
    /// Explicit grant status (`false` models revoked/denied capability).
    pub granted: bool,
}

impl FanoutAuthority {
    /// Producer capability to stage, publish, and update pressure state.
    pub const CAP_PUBLISH: &'static str = "cap.media.preview.publish";
    /// Viewer capability to subscribe and read bounded preview fragments.
    pub const CAP_VIEW: &'static str = "cap.media.preview.view";
    /// Administrative capability for quarantine, indeterminate marking, and drain.
    pub const CAP_ADMIN: &'static str = "cap.media.preview.admin";

    fn validate_for(&self, allowed_caps: &[&str]) -> Result<(), FanoutError> {
        if self.contract_basis_digest.is_laboratory() || self.privacy_binding_digest.is_laboratory()
        {
            return Err(FanoutError::LaboratoryDigestRefused);
        }
        if !self.granted
            || self.principal.is_empty()
            || self.principal.len() > MAX_PREVIEW_ID_BYTES
            || self.principal.bytes().any(|b| b < 0x20 || b == 0x7f)
            || self.contract_basis_digest.algorithm() != DigestAlgorithm::Sha256
            || self.contract_basis_digest.bytes() == [0u8; 32]
            || self.privacy_binding_digest.algorithm() != DigestAlgorithm::Sha256
            || self.privacy_binding_digest.bytes() == [0u8; 32]
            || self.current_generation.get() == 0
            || !allowed_caps.contains(&self.capability.as_str())
        {
            return Err(FanoutError::Unauthorized);
        }
        Ok(())
    }
}

/// Verified input fragment submitted for staging prior to durable source-root publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreviewFragmentInput {
    /// Original immutable source custody root digest (never a laboratory digest).
    pub source_root: ContentDigest,
    /// Optional `FSS-056` `KeyframeChunkReceipt` digest or `FSS-054` `DecodedFrameLineage` digest.
    pub lineage_receipt_digest: ContentDigest,
    /// Stream profile matching the hub policy.
    pub profile: LivePreviewProfile,
    /// Must be `true`: every preview fragment begins on a verified random-access keyframe.
    pub starts_with_keyframe: bool,
    /// Whether audio bytes are present (refused fail-closed when `policy.allow_audio == false`).
    pub audio_present: bool,
    /// Number of verified samples/frames in this fragment (`>= 1`).
    pub sample_count: u32,
    /// Half-open decode interval in explicit media ticks (`start < end`).
    pub decode_interval_ticks: Range<u64>,
    /// Explicit media tick rate (`> 0`).
    pub time_scale: u32,
    /// Caller-clock instant when the source chunk was captured/admitted (`ns`).
    pub source_captured_ns: TimestampNs,
    /// Independently decodable preview payload bytes (initialization + media or proxy JPEG).
    pub payload: Vec<u8>,
    /// Precomputed SHA-256 digest of `payload` (verified before staging!).
    pub payload_sha256: ContentDigest,
}

/// Immutable generation-pinned viewer lease reference (`docs/STREAMING_AND_MEDIA_KERNEL.md` §9).
///
/// Prevents a UI consumer from mistaking a stale-generation or cross-stream frame for live video.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SurfaceLeaseRef {
    /// Session-local monotonic subscriber ordinal.
    pub subscriber_id: u64,
    /// Bound stream identifier.
    pub stream_id: u64,
    /// Immutable generation pinned at subscription time.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned contract basis digest.
    pub contract_basis_digest: ContentDigest,
    /// Viewer scheduling lane (`Interactive` or `Incident`).
    pub lane: MediaSchedulingLane,
    /// Exclusive subscription expiry (`ns`).
    pub expires_at_ns: TimestampNs,
}

/// Explicit disposition of a fragment staging request (`Staged` never means visible or durable).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FanoutStageOutcome {
    /// Fragment occupies the single unpublished staging slot (strictly invisible to viewers).
    Staged {
        /// Original source root digest.
        source_root: ContentDigest,
        /// Payload bytes resident in staging slot.
        bytes: usize,
    },
    /// Identical retry preserved the existing staged fragment and original admission timestamp.
    AlreadyStaged {
        /// Original source root digest.
        source_root: ContentDigest,
    },
    /// Fragment exceeded preview size limit and was skipped without impacting source custody.
    SkippedOversize {
        /// Original source root digest.
        source_root: ContentDigest,
        /// Actual fragment bytes that exceeded `max_fragment_bytes`.
        bytes: usize,
    },
    /// Fragment was deterministically thinned under `FSS-121` pressure while source custody stayed intact.
    ShedUnderPressure {
        /// Original source root digest.
        source_root: ContentDigest,
        /// Active degradation rung that thinned optional preview refresh.
        governing_rung: MediaDegradationRung,
        /// Effective UI refresh rate in basis points.
        effective_rate_bps: u32,
    },
}

/// Published fragment metadata visible to generation-pinned viewers (zero payload bytes).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishedFragmentMeta {
    /// Monotonic session-local published sequence (`1, 2, ...`).
    pub sequence: u64,
    /// Original immutable source custody root digest.
    pub source_root: ContentDigest,
    /// Bound `FSS-056` / `FSS-054` lineage receipt digest.
    pub lineage_receipt_digest: ContentDigest,
    /// Exact SHA-256 digest of the published preview payload bytes.
    pub payload_sha256: ContentDigest,
    /// Payload length in bytes.
    pub payload_bytes: usize,
    /// Stream profile.
    pub profile: LivePreviewProfile,
    /// Number of verified samples in this independently decodable fragment.
    pub sample_count: u32,
    /// Half-open decode interval in media ticks.
    pub decode_interval_ticks: Range<u64>,
    /// Explicit media tick rate.
    pub time_scale: u32,
    /// Timestamp when the underlying source chunk was captured/admitted (`ns`).
    pub source_captured_ns: TimestampNs,
    /// Timestamp when this preview fragment was staged (`ns`).
    pub staged_at_ns: TimestampNs,
    /// Timestamp when matching durable source acknowledgement published it (`ns`).
    pub published_at_ns: TimestampNs,
    /// Measured end-to-end staging+publication latency (`published_at_ns - source_captured_ns`).
    pub end_to_end_latency_ns: u64,
    /// Active `FSS-121` degradation rung at publication time.
    pub degradation_rung: MediaDegradationRung,
    /// Explicit INV-008 audio flag (`false` unless policy opted in).
    pub audio_present: bool,
}

/// Explicit outcome of publishing a staged fragment after source-custody acknowledgement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FanoutPublishOutcome {
    /// Fragment became visible to generation-pinned viewers in the bounded ring.
    PublishedVisible(PublishedFragmentMeta),
    /// Identical retry kept the existing published sequence.
    AlreadyPublished {
        /// Existing monotonic sequence.
        sequence: u64,
    },
    /// Fragment was not staged (e.g., previously skipped/shed under pressure).
    SkippedNotStaged {
        /// Source root acknowledged.
        source_root: ContentDigest,
    },
    /// Staged fragment exceeded `max_fragment_age_ns` before durable ack arrived and was dropped.
    SkippedExpired {
        /// Source root acknowledged.
        source_root: ContentDigest,
    },
}

/// Sealed, derived-only delivery/discontinuity receipt emitted on viewer poll (`FSS-057`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreviewDeliveryReceipt {
    /// Subscriber ordinal.
    pub subscriber_id: u64,
    /// Bound stream identifier.
    pub stream_id: u64,
    /// Pinned lease generation.
    pub leased_generation: Generation,
    /// Acting viewer principal.
    pub principal: String,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned contract basis digest.
    pub contract_basis_digest: ContentDigest,
    /// Evaluation timestamp (`ns`).
    pub polled_at_ns: TimestampNs,
    /// Active `FSS-121` pressure rung.
    pub degradation_rung: MediaDegradationRung,
    /// Canonical `ResourcePressure`.
    pub resource_pressure: ResourcePressure,
    /// Orthogonal `KnowledgeState`.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal `ProvenanceClass` (always `Derived`).
    pub provenance_class: ProvenanceClass,
    /// Orthogonal `Completeness`.
    pub completeness: Completeness,
    /// Whether observability is degraded (Rung 6 active).
    pub observability_degraded: bool,
    /// End-to-end latency in nanoseconds (`polled_at_ns - source_captured_ns` for fragments, or 0).
    pub end_to_end_latency_ns: u64,
    /// Count of skipped fragments reported in a discontinuity gap (`0` otherwise).
    pub skipped_fragments: u64,
    /// Sequence number of the delivered fragment or next expected sequence after gap.
    pub target_sequence: u64,
    /// Optional published fragment payload digest.
    pub payload_sha256: Option<ContentDigest>,
    /// Explicit INV-008 audio verification flag (`true` means audio hard-off verified).
    pub audio_off_verified: bool,
}

impl PreviewDeliveryReceipt {
    /// INV-010: live preview delivery receipts never claim source evidence custody.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// INV-010: live preview delivery receipts never grant effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// INV-005: live preview delivery receipts never certify physical absence.
    #[must_use]
    pub const fn certifies_physical_absence(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this delivery receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(LIVE_PREVIEW_DELIVERY_RECEIPT_DOMAIN);
        enc.u64(self.subscriber_id);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.get());
        enc.text(&self.principal);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.bytes(&self.polled_at_ns.0.to_be_bytes());
        enc.u8(self.degradation_rung.level());
        enc.text(self.resource_pressure.as_str());
        enc.text(self.knowledge_state.as_str());
        enc.text(self.provenance_class.as_str());
        enc.text(self.completeness.as_str());
        enc.bool(self.observability_degraded);
        enc.u64(self.end_to_end_latency_ns);
        enc.u64(self.skipped_fragments);
        enc.u64(self.target_sequence);
        match self.payload_sha256 {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.bool(self.audio_off_verified);
        enc.bool(self.may_claim_source_evidence());
        enc.bool(self.grants_effect_authority());
        enc.bool(self.certifies_physical_absence());
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free, media-free single-line JSONL record for structured E2E transcripts.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro: &str) -> String {
        format!(
            "{{\"schema\":\"{}\",\"scenario\":{},\"subscriberId\":{},\"streamId\":{},\"leasedGeneration\":{},\"principal\":{},\"policyDigest\":\"{}\",\"polledAtNs\":{},\"degradationRung\":\"{}\",\"resourcePressure\":\"{}\",\"knowledgeState\":\"{}\",\"provenanceClass\":\"{}\",\"completeness\":\"{}\",\"observabilityDegraded\":{},\"endToEndLatencyNs\":{},\"skippedFragments\":{},\"targetSequence\":{},\"audioOffVerified\":{},\"mayClaimSourceEvidence\":false,\"grantsEffectAuthority\":false,\"certifiesPhysicalAbsence\":false,\"receiptDigest\":\"{}\",\"repro\":{}}}",
            LIVE_PREVIEW_DELIVERY_RECEIPT_DOMAIN,
            json_escape(scenario),
            self.subscriber_id,
            self.stream_id,
            self.leased_generation.get(),
            json_escape(&self.principal),
            self.policy_digest.to_text(),
            self.polled_at_ns.0,
            self.degradation_rung.as_str(),
            self.resource_pressure.as_str(),
            self.knowledge_state.as_str(),
            self.provenance_class.as_str(),
            self.completeness.as_str(),
            self.observability_degraded,
            self.end_to_end_latency_ns,
            self.skipped_fragments,
            self.target_sequence,
            self.audio_off_verified,
            self.receipt_digest().to_text(),
            json_escape(repro),
        )
    }
}

/// Non-collapsed result of polling a viewer's bounded fan-out cursor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FanoutPoll {
    /// Viewer is caught up and waiting for the next published fragment.
    WaitingForNext {
        /// Receipt reporting latency/pressure/observability state.
        receipt: PreviewDeliveryReceipt,
    },
    /// Next independently decodable fragment is ready for bounded slice streaming.
    FragmentReady {
        /// Fragment metadata.
        meta: PublishedFragmentMeta,
        /// Delivery receipt with live latency and degradation state.
        receipt: PreviewDeliveryReceipt,
    },
    /// Slow viewer missed evicted whole fragments; discontinuity is made explicit (never silent).
    DiscontinuityGap {
        /// Whole unread fragments skipped since last poll.
        skipped_fragments: u64,
        /// Total bytes of evicted unread fragments skipped.
        skipped_bytes: u64,
        /// New cursor sequence aligned to the next independently decodable fragment.
        next_sequence: u64,
        /// Explicit discontinuity receipt.
        receipt: PreviewDeliveryReceipt,
    },
    /// Hub is closed or drained; no further preview fragments will arrive.
    Closed,
}

/// Sealed terminal drain/audit summary emitted on [`LivePreviewFanoutHub::drain`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LivePreviewDrainAudit {
    /// Bound stream identifier.
    pub stream_id: u64,
    /// Pinned lease generation.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned contract basis digest.
    pub contract_basis_digest: ContentDigest,
    /// Terminal state (`Drained`, `Cancelled`, or `Closed`).
    pub terminal_state: FanoutState,
    /// Active pressure rung at drain time.
    pub final_pressure_rung: MediaDegradationRung,
    /// Total newly staged fragments.
    pub fragments_staged: u64,
    /// Total newly published visible fragments.
    pub fragments_published: u64,
    /// Total fragments skipped for oversize or age expiry.
    pub fragments_skipped: u64,
    /// Total fragments thinned/shed under `FSS-121` pressure.
    pub fragments_shed_under_pressure: u64,
    /// Total fragments evicted from bounded ring.
    pub fragments_evicted: u64,
    /// Lifetime subscriptions admitted.
    pub lifetime_subscriptions: u64,
    /// Subscriptions refused under pressure.
    pub pressure_rejected_subscriptions: u64,
    /// Total bytes reserved/charged (including unacknowledged offers on disconnect/indeterminate).
    pub total_charged_bytes: u64,
    /// Total bytes explicitly acknowledged as written via `ack_write`.
    pub total_written_bytes: u64,
    /// Remaining live subscribers after drain (always `0`).
    pub remaining_subscribers: u64,
    /// Remaining resident bytes after drain (always `0`).
    pub remaining_resident_bytes: u64,
    /// INV-008 hard-off audio verification flag (`!policy.allow_audio`).
    pub audio_off_verified: bool,
}

impl LivePreviewDrainAudit {
    /// INV-010: drain audits never claim source custody.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// INV-010: drain audits never grant effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this audit record.
    #[must_use]
    pub fn audit_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(LIVE_PREVIEW_DRAIN_AUDIT_DOMAIN);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.get());
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u8(self.terminal_state.tag());
        enc.u8(self.final_pressure_rung.level());
        enc.u64(self.fragments_staged);
        enc.u64(self.fragments_published);
        enc.u64(self.fragments_skipped);
        enc.u64(self.fragments_shed_under_pressure);
        enc.u64(self.fragments_evicted);
        enc.u64(self.lifetime_subscriptions);
        enc.u64(self.pressure_rejected_subscriptions);
        enc.u64(self.total_charged_bytes);
        enc.u64(self.total_written_bytes);
        enc.u64(self.remaining_subscribers);
        enc.u64(self.remaining_resident_bytes);
        enc.bool(self.audio_off_verified);
        enc.bool(self.may_claim_source_evidence());
        enc.bool(self.grants_effect_authority());
        ContentDigest::sha256(&enc.finish())
    }
}

/// Self-authenticating crash/restart checkpoint of hub accounting & sequence continuity.
///
/// Disposable preview bytes are NOT persisted across crashes; on restart the hub resumes sequence
/// monotonicity, budget accounting, and pressure state fail-closed without mislabeling stale bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FanoutCheckpoint {
    /// Bound stream identifier.
    pub stream_id: u64,
    /// Pinned lease generation.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned contract basis digest.
    pub contract_basis_digest: ContentDigest,
    /// Hub lifecycle state.
    pub state: FanoutState,
    /// Active pressure rung.
    pub active_pressure_rung: MediaDegradationRung,
    /// Last monotonic timestamp observed.
    pub last_ns: TimestampNs,
    /// Next publication sequence ordinal.
    pub next_sequence: u64,
    /// Last admitted decode interval end tick (prevents post-restart reordered fragments).
    pub last_decode_end_tick: Option<u64>,
    /// Cumulative counters.
    pub fragments_staged: u64,
    /// Cumulative published fragments.
    pub fragments_published: u64,
    /// Cumulative skipped fragments.
    pub fragments_skipped: u64,
    /// Cumulative pressure-shed fragments.
    pub fragments_shed_under_pressure: u64,
    /// Cumulative evicted fragments.
    pub fragments_evicted: u64,
    /// Lifetime subscriptions admitted.
    pub lifetime_subscriptions: u64,
    /// Cumulative pressure-rejected subscriptions.
    pub pressure_rejected_subscriptions: u64,
    /// Cumulative charged bytes (preserves unacknowledged charges across restart!).
    pub total_charged_bytes: u64,
    /// Cumulative written bytes.
    pub total_written_bytes: u64,
    /// Self-authenticating SHA-256 digest over all fields above.
    pub integrity_digest: ContentDigest,
}

impl FanoutCheckpoint {
    fn compute_integrity_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(LIVE_PREVIEW_DRAIN_AUDIT_DOMAIN);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.get());
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u8(self.state.tag());
        enc.u8(self.active_pressure_rung.level());
        enc.bytes(&self.last_ns.0.to_be_bytes());
        enc.u64(self.next_sequence);
        match self.last_decode_end_tick {
            Some(v) => {
                enc.bool(true);
                enc.u64(v);
            }
            None => enc.bool(false),
        }
        enc.u64(self.fragments_staged);
        enc.u64(self.fragments_published);
        enc.u64(self.fragments_skipped);
        enc.u64(self.fragments_shed_under_pressure);
        enc.u64(self.fragments_evicted);
        enc.u64(self.lifetime_subscriptions);
        enc.u64(self.pressure_rejected_subscriptions);
        enc.u64(self.total_charged_bytes);
        enc.u64(self.total_written_bytes);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Pure stateless reference oracle predicting whether a fragment sequence is retained, skipped, or
/// still pending for a viewer with cursor `cursor_seq` over ring sequences `[oldest_seq..=newest_seq]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferenceCursorOracle {
    /// Cursor is caught up beyond the newest published fragment (`cursor_seq > newest_seq`).
    Waiting,
    /// Cursor points directly to a resident fragment (`oldest_seq <= cursor_seq <= newest_seq`).
    Resident(u64),
    /// Cursor fell behind the oldest resident fragment; `skipped = oldest_seq - cursor_seq`.
    EvictedGap {
        /// Exact count of skipped whole fragments.
        skipped: u64,
        /// Next resident sequence to resume from.
        resume_at: u64,
    },
}

/// Deterministic stateless oracle for bounded ring cursor advancement (`FSS-057` differential checks).
#[must_use]
pub const fn reference_cursor_state(
    cursor_seq: u64,
    ring_range: Option<(u64, u64)>,
) -> ReferenceCursorOracle {
    match ring_range {
        None => ReferenceCursorOracle::Waiting,
        Some((oldest, newest)) => {
            if cursor_seq > newest {
                ReferenceCursorOracle::Waiting
            } else if cursor_seq < oldest {
                ReferenceCursorOracle::EvictedGap {
                    skipped: oldest - cursor_seq,
                    resume_at: oldest,
                }
            } else {
                ReferenceCursorOracle::Resident(cursor_seq)
            }
        }
    }
}

struct ResidentFragment {
    meta: PublishedFragmentMeta,
    payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ActiveByteOffer {
    sequence: u64,
    offset: usize,
    length: usize,
}

struct ViewerCursor {
    lease: SurfaceLeaseRef,
    sequence: u64,
    offset: usize,
    remaining_bytes: u64,
    skipped_fragments: u64,
    skipped_bytes: u64,
    evicted_partial: bool,
    indeterminate: bool,
    offer: Option<ActiveByteOffer>,
}

/// Bounded, generation-pinned, pressure-aware live preview fan-out hub (`FSS-057`).
pub struct LivePreviewFanoutHub {
    policy: LivePreviewFanoutPolicy,
    policy_digest: ContentDigest,
    pressure_policy: MediaPressureLadderPolicy,
    stream_id: u64,
    leased_generation: Generation,
    contract_basis_digest: ContentDigest,
    state: FanoutState,
    active_pressure_rung: MediaDegradationRung,
    last_ns: TimestampNs,
    next_sequence: u64,
    last_decode_end_tick: Option<u64>,
    stage_attempt_ordinal: u64,
    candidate: Option<ResidentFragment>,
    ring: VecDeque<ResidentFragment>,
    ring_bytes: usize,
    subscribers: BTreeMap<u64, ViewerCursor>,
    fragments_staged: u64,
    fragments_published: u64,
    fragments_skipped: u64,
    fragments_shed_under_pressure: u64,
    fragments_evicted: u64,
    lifetime_subscriptions: u64,
    pressure_rejected_subscriptions: u64,
    total_charged_bytes: u64,
    total_written_bytes: u64,
}

impl fmt::Debug for LivePreviewFanoutHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LivePreviewFanoutHub")
            .field("stream_id", &self.stream_id)
            .field("state", &self.state)
            .field("active_pressure_rung", &self.active_pressure_rung)
            .field("ring_fragments", &self.ring.len())
            .field("ring_bytes", &self.ring_bytes)
            .field("subscribers", &self.subscribers.len())
            .finish_non_exhaustive()
    }
}

struct ReceiptMetrics {
    polled_at_ns: TimestampNs,
    end_to_end_latency_ns: u64,
    skipped_fragments: u64,
    target_sequence: u64,
    payload_sha256: Option<ContentDigest>,
}

impl LivePreviewFanoutHub {
    /// Creates a validated, generation-pinned bounded fan-out hub.
    ///
    /// # Errors
    /// Fails closed on invalid policy, unauthorized caller, lab digest, expired deadline, or
    /// mismatched kernel/pressure contracts.
    pub fn new(
        policy: LivePreviewFanoutPolicy,
        contract: &MediaKernelContract,
        pressure_policy: MediaPressureLadderPolicy,
        stream_id: u64,
        now_ns: TimestampNs,
        authority: &FanoutAuthority,
    ) -> Result<Self, FanoutError> {
        policy.validate(contract, &pressure_policy)?;
        authority.validate_for(&[FanoutAuthority::CAP_PUBLISH, FanoutAuthority::CAP_ADMIN])?;
        if stream_id == 0 {
            return Err(FanoutError::InvalidPolicy { field: "stream_id" });
        }
        if authority.privacy_binding_digest != policy.privacy_binding_digest {
            return Err(FanoutError::IncompatibleScope {
                field: "privacy_binding_digest",
            });
        }
        if now_ns.0 < 0 || now_ns >= policy.session_expires_at_ns {
            return Err(FanoutError::Expired);
        }
        let policy_digest = policy.policy_digest();
        let mut ring = VecDeque::new();
        ring.try_reserve_exact(policy.max_ring_fragments)
            .map_err(|_| FanoutError::InvalidPolicy {
                field: "max_ring_fragments",
            })?;
        Ok(Self {
            policy,
            policy_digest,
            pressure_policy,
            stream_id,
            leased_generation: authority.current_generation,
            contract_basis_digest: authority.contract_basis_digest,
            state: FanoutState::Active,
            active_pressure_rung: MediaDegradationRung::Rung0Nominal,
            last_ns: now_ns,
            next_sequence: 1,
            last_decode_end_tick: None,
            stage_attempt_ordinal: 0,
            candidate: None,
            ring,
            ring_bytes: 0,
            subscribers: BTreeMap::new(),
            fragments_staged: 0,
            fragments_published: 0,
            fragments_skipped: 0,
            fragments_shed_under_pressure: 0,
            fragments_evicted: 0,
            lifetime_subscriptions: 0,
            pressure_rejected_subscriptions: 0,
            total_charged_bytes: 0,
            total_written_bytes: 0,
        })
    }

    /// Exports a self-authenticating checkpoint for deterministic crash/restart continuation.
    #[must_use]
    pub fn export_checkpoint(&self) -> FanoutCheckpoint {
        let mut cp = FanoutCheckpoint {
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.contract_basis_digest,
            state: self.state,
            active_pressure_rung: self.active_pressure_rung,
            last_ns: self.last_ns,
            next_sequence: self.next_sequence,
            last_decode_end_tick: self.last_decode_end_tick,
            fragments_staged: self.fragments_staged,
            fragments_published: self.fragments_published,
            fragments_skipped: self.fragments_skipped,
            fragments_shed_under_pressure: self.fragments_shed_under_pressure,
            fragments_evicted: self.fragments_evicted,
            lifetime_subscriptions: self.lifetime_subscriptions,
            pressure_rejected_subscriptions: self.pressure_rejected_subscriptions,
            total_charged_bytes: self.total_charged_bytes,
            total_written_bytes: self.total_written_bytes,
            integrity_digest: ContentDigest::sha256(b""),
        };
        cp.integrity_digest = cp.compute_integrity_digest();
        cp
    }

    /// Restores hub accounting and sequence continuity from a verified [`FanoutCheckpoint`].
    ///
    /// # Errors
    /// Fails closed on tampered checkpoint, contract/policy/generation drift, or expired session.
    pub fn restore_from_checkpoint(
        policy: LivePreviewFanoutPolicy,
        contract: &MediaKernelContract,
        pressure_policy: MediaPressureLadderPolicy,
        now_ns: TimestampNs,
        authority: &FanoutAuthority,
        checkpoint: &FanoutCheckpoint,
    ) -> Result<Self, FanoutError> {
        policy.validate(contract, &pressure_policy)?;
        authority.validate_for(&[FanoutAuthority::CAP_PUBLISH, FanoutAuthority::CAP_ADMIN])?;
        if checkpoint.integrity_digest != checkpoint.compute_integrity_digest() {
            return Err(FanoutError::CorruptCheckpoint);
        }
        let expected_policy_digest = policy.policy_digest();
        if checkpoint.policy_digest != expected_policy_digest {
            return Err(FanoutError::IncompatibleScope {
                field: "policy_digest",
            });
        }
        if checkpoint.contract_basis_digest != authority.contract_basis_digest {
            return Err(FanoutError::IncompatibleScope {
                field: "contract_basis_digest",
            });
        }
        if authority.privacy_binding_digest != policy.privacy_binding_digest {
            return Err(FanoutError::IncompatibleScope {
                field: "privacy_binding_digest",
            });
        }
        if checkpoint.leased_generation != authority.current_generation {
            return Err(FanoutError::StaleGeneration {
                leased: checkpoint.leased_generation,
                current: authority.current_generation,
            });
        }
        if now_ns < checkpoint.last_ns {
            return Err(FanoutError::ClockRegression {
                previous: checkpoint.last_ns,
                observed: now_ns,
            });
        }
        if now_ns >= policy.session_expires_at_ns {
            return Err(FanoutError::Expired);
        }
        if checkpoint.stream_id == 0 || checkpoint.next_sequence == 0 {
            return Err(FanoutError::CorruptCheckpoint);
        }
        Ok(Self {
            policy,
            policy_digest: expected_policy_digest,
            pressure_policy,
            stream_id: checkpoint.stream_id,
            leased_generation: checkpoint.leased_generation,
            contract_basis_digest: checkpoint.contract_basis_digest,
            state: checkpoint.state,
            active_pressure_rung: checkpoint.active_pressure_rung,
            last_ns: now_ns,
            next_sequence: checkpoint.next_sequence,
            last_decode_end_tick: checkpoint.last_decode_end_tick,
            stage_attempt_ordinal: 0,
            candidate: None,
            ring: VecDeque::new(),
            ring_bytes: 0,
            subscribers: BTreeMap::new(),
            fragments_staged: checkpoint.fragments_staged,
            fragments_published: checkpoint.fragments_published,
            fragments_skipped: checkpoint.fragments_skipped,
            fragments_shed_under_pressure: checkpoint.fragments_shed_under_pressure,
            fragments_evicted: checkpoint.fragments_evicted,
            lifetime_subscriptions: checkpoint.lifetime_subscriptions,
            pressure_rejected_subscriptions: checkpoint.pressure_rejected_subscriptions,
            total_charged_bytes: checkpoint.total_charged_bytes,
            total_written_bytes: checkpoint.total_written_bytes,
        })
    }

    /// Current hub lifecycle state.
    #[must_use]
    pub const fn state(&self) -> FanoutState {
        self.state
    }

    /// Current active `FSS-121` pressure rung.
    #[must_use]
    pub const fn active_pressure_rung(&self) -> MediaDegradationRung {
        self.active_pressure_rung
    }

    /// Resident fragment count in the shared bounded ring.
    #[must_use]
    pub fn resident_fragments(&self) -> usize {
        self.ring.len()
    }

    /// Total resident payload bytes in the shared bounded ring.
    #[must_use]
    pub const fn resident_bytes(&self) -> usize {
        self.ring_bytes
    }

    /// Active subscriber count.
    #[must_use]
    pub fn active_subscribers(&self) -> usize {
        self.subscribers.len()
    }

    /// Inclusive `(oldest_sequence, newest_sequence)` currently resident in the ring.
    #[must_use]
    pub fn ring_sequence_range(&self) -> Option<(u64, u64)> {
        let oldest = self.ring.front()?.meta.sequence;
        let newest = self.ring.back()?.meta.sequence;
        Some((oldest, newest))
    }

    fn verify_gates(
        &mut self,
        now_ns: TimestampNs,
        authority: &FanoutAuthority,
        allowed_caps: &[&str],
        allow_cancelled: bool,
    ) -> Result<(), FanoutError> {
        authority.validate_for(allowed_caps)?;
        if authority.contract_basis_digest != self.contract_basis_digest {
            return Err(FanoutError::IncompatibleScope {
                field: "contract_basis_digest",
            });
        }
        if authority.privacy_binding_digest != self.policy.privacy_binding_digest {
            return Err(FanoutError::IncompatibleScope {
                field: "privacy_binding_digest",
            });
        }
        if authority.current_generation != self.leased_generation {
            return Err(FanoutError::StaleGeneration {
                leased: self.leased_generation,
                current: authority.current_generation,
            });
        }
        match self.state {
            FanoutState::Active => {}
            FanoutState::Cancelled if allow_cancelled => {}
            FanoutState::Cancelled => return Err(FanoutError::Cancelled),
            FanoutState::Drained | FanoutState::Closed => return Err(FanoutError::AlreadyClosed),
            FanoutState::Quarantined => return Err(FanoutError::Quarantined),
            FanoutState::Indeterminate => return Err(FanoutError::Indeterminate),
        }
        if now_ns < self.last_ns {
            return Err(FanoutError::ClockRegression {
                previous: self.last_ns,
                observed: now_ns,
            });
        }
        if now_ns >= self.policy.session_expires_at_ns {
            self.release_all_preview_state(FanoutState::Closed);
            return Err(FanoutError::Expired);
        }
        self.last_ns = now_ns;
        self.subscribers
            .retain(|_, sub| now_ns < sub.lease.expires_at_ns);
        self.evict_expired_fragments(now_ns);
        Ok(())
    }

    fn evict_expired_fragments(&mut self, now_ns: TimestampNs) {
        while let Some(front) = self.ring.front() {
            let age = now_ns
                .0
                .saturating_sub(front.meta.staged_at_ns.0)
                .clamp(0, i128::from(u64::MAX)) as u64;
            if age >= self.policy.max_fragment_age_ns {
                self.evict_front_fragment();
            } else {
                break;
            }
        }
    }

    fn evict_front_fragment(&mut self) {
        if let Some(evicted) = self.ring.pop_front() {
            let seq = evicted.meta.sequence;
            let bytes = evicted.payload.len();
            self.ring_bytes = self.ring_bytes.saturating_sub(bytes);
            self.fragments_evicted = self.fragments_evicted.saturating_add(1);
            for sub in self.subscribers.values_mut() {
                if sub.sequence <= seq {
                    if sub.offset != 0 || sub.offer.is_some() {
                        sub.evicted_partial = true;
                    } else {
                        let gap = (seq + 1).saturating_sub(sub.sequence);
                        sub.skipped_fragments = sub.skipped_fragments.saturating_add(gap);
                        sub.skipped_bytes = sub.skipped_bytes.saturating_add(bytes as u64);
                        sub.sequence = seq + 1;
                    }
                }
            }
        }
    }

    fn release_all_preview_state(&mut self, next_state: FanoutState) {
        self.candidate = None;
        self.ring.clear();
        self.ring_bytes = 0;
        self.subscribers.clear();
        self.state = next_state;
    }

    /// Updates the active `FSS-121` pressure rung governing live preview throttling and shedding.
    ///
    /// # Errors
    /// Fails closed on unauthorized, stale generation, clock regression, or non-active state.
    pub fn apply_pressure_rung(
        &mut self,
        rung: MediaDegradationRung,
        now_ns: TimestampNs,
        authority: &FanoutAuthority,
    ) -> Result<(), FanoutError> {
        self.verify_gates(
            now_ns,
            authority,
            &[FanoutAuthority::CAP_PUBLISH, FanoutAuthority::CAP_ADMIN],
            false,
        )?;
        self.active_pressure_rung = rung;
        Ok(())
    }

    /// Stages one verified, independently decodable fragment prior to source-custody publication.
    ///
    /// Staged fragments are strictly invisible to viewers until [`Self::publish_durable`] observes
    /// matching source-custody acknowledgement. Under `FSS-121` pressure Rung 1+, optional preview
    /// refresh is deterministically thinned while source custody remains completely untouched.
    ///
    /// # Errors
    /// Fails closed on unauthorized, stale generation, cancellation, INV-008 audio present,
    /// non-keyframe input, lab digest, digest mismatch, reordered interval, or occupied slot.
    pub fn stage_fragment(
        &mut self,
        input: PreviewFragmentInput,
        now_ns: TimestampNs,
        authority: &FanoutAuthority,
        is_cancelled: impl FnOnce() -> bool,
    ) -> Result<FanoutStageOutcome, FanoutError> {
        self.verify_gates(
            now_ns,
            authority,
            &[FanoutAuthority::CAP_PUBLISH, FanoutAuthority::CAP_ADMIN],
            false,
        )?;
        if is_cancelled() {
            self.state = FanoutState::Cancelled;
            return Err(FanoutError::Cancelled);
        }
        if input.source_root.is_laboratory()
            || input.lineage_receipt_digest.is_laboratory()
            || input.payload_sha256.is_laboratory()
        {
            return Err(FanoutError::LaboratoryDigestRefused);
        }
        if input.audio_present && !self.policy.allow_audio {
            return Err(FanoutError::AudioProhibited);
        }
        if !input.starts_with_keyframe {
            return Err(FanoutError::KeyframeRequired);
        }
        if input.profile != self.policy.profile {
            return Err(FanoutError::IncompatibleScope { field: "profile" });
        }
        if input.payload.is_empty()
            || input.sample_count == 0
            || input.time_scale == 0
            || input.decode_interval_ticks.start >= input.decode_interval_ticks.end
            || input.source_captured_ns.0 < 0
            || input.source_captured_ns > now_ns
        {
            return Err(FanoutError::MalformedFragment { field: "metadata" });
        }
        let actual_sha = ContentDigest::sha256(&input.payload);
        if actual_sha != input.payload_sha256 {
            return Err(FanoutError::MalformedFragment {
                field: "payload_sha256",
            });
        }

        // Idempotent staging retry for identical source root.
        if let Some(cand) = &self.candidate {
            return if cand.meta.source_root == input.source_root {
                Ok(FanoutStageOutcome::AlreadyStaged {
                    source_root: input.source_root,
                })
            } else {
                Err(FanoutError::StagingSlotOccupied)
            };
        }

        if let Some(last_end) = self.last_decode_end_tick
            && input.decode_interval_ticks.start < last_end
        {
            return Err(FanoutError::ReorderedFragment);
        }

        // Check FSS-121 registered pressure ladder for optional UI preview work.
        let pressure_decision = evaluate_work_admission(
            &self.pressure_policy,
            self.active_pressure_rung,
            MediaSchedulingLane::Interactive,
            MediaWorkClass::OptionalUiThumbnail,
        );
        self.stage_attempt_ordinal = self.stage_attempt_ordinal.saturating_add(1);
        match pressure_decision {
            WorkAdmissionDecision::RejectUnderPressure { governing_rung, .. } => {
                self.fragments_shed_under_pressure =
                    self.fragments_shed_under_pressure.saturating_add(1);
                self.last_decode_end_tick = Some(input.decode_interval_ticks.end);
                return Ok(FanoutStageOutcome::ShedUnderPressure {
                    source_root: input.source_root,
                    governing_rung,
                    effective_rate_bps: 0,
                });
            }
            WorkAdmissionDecision::AdmitDegraded {
                governing_rung,
                effective_rate_bps,
                ..
            } => {
                // Deterministic integer thinning: admit fraction effective_rate_bps / 10_000.
                // Using deterministic accumulator threshold: keep fragment when
                // ((ordinal - 1) * rate) / 10_000 < (ordinal * rate) / 10_000.
                let prev_bucket = self
                    .stage_attempt_ordinal
                    .saturating_sub(1)
                    .saturating_mul(u64::from(effective_rate_bps))
                    / u64::from(MEDIA_PRESSURE_BPS_DENOMINATOR);
                let curr_bucket = self
                    .stage_attempt_ordinal
                    .saturating_mul(u64::from(effective_rate_bps))
                    / u64::from(MEDIA_PRESSURE_BPS_DENOMINATOR);
                // Always keep first attempt so viewers aren't starved on immediate pressure onset.
                if self.stage_attempt_ordinal > 1 && curr_bucket == prev_bucket {
                    self.fragments_shed_under_pressure =
                        self.fragments_shed_under_pressure.saturating_add(1);
                    self.last_decode_end_tick = Some(input.decode_interval_ticks.end);
                    return Ok(FanoutStageOutcome::ShedUnderPressure {
                        source_root: input.source_root,
                        governing_rung,
                        effective_rate_bps,
                    });
                }
            }
            WorkAdmissionDecision::AdmitFullFidelity
            | WorkAdmissionDecision::MustAdmitProtected { .. }
            | WorkAdmissionDecision::DeferPreservingLocalSpool { .. } => {}
        }

        let bytes = input.payload.len();
        if bytes > self.policy.max_fragment_bytes {
            self.fragments_skipped = self.fragments_skipped.saturating_add(1);
            self.last_decode_end_tick = Some(input.decode_interval_ticks.end);
            return Ok(FanoutStageOutcome::SkippedOversize {
                source_root: input.source_root,
                bytes,
            });
        }

        self.candidate = Some(ResidentFragment {
            meta: PublishedFragmentMeta {
                sequence: 0,
                source_root: input.source_root,
                lineage_receipt_digest: input.lineage_receipt_digest,
                payload_sha256: input.payload_sha256,
                payload_bytes: bytes,
                profile: input.profile,
                sample_count: input.sample_count,
                decode_interval_ticks: input.decode_interval_ticks.clone(),
                time_scale: input.time_scale,
                source_captured_ns: input.source_captured_ns,
                staged_at_ns: now_ns,
                published_at_ns: TimestampNs(0),
                end_to_end_latency_ns: 0,
                degradation_rung: self.active_pressure_rung,
                audio_present: input.audio_present,
            },
            payload: input.payload,
        });
        self.last_decode_end_tick = Some(input.decode_interval_ticks.end);
        self.fragments_staged = self.fragments_staged.saturating_add(1);
        Ok(FanoutStageOutcome::Staged {
            source_root: input.source_root,
            bytes,
        })
    }

    /// Publishes the staged fragment into the visible ring ONLY after durable source custody ack.
    ///
    /// # Errors
    /// Fails closed on mismatched source root, unauthorized, stale generation, or cancellation.
    pub fn publish_durable(
        &mut self,
        source_root: ContentDigest,
        now_ns: TimestampNs,
        authority: &FanoutAuthority,
        is_cancelled: impl FnOnce() -> bool,
    ) -> Result<FanoutPublishOutcome, FanoutError> {
        self.verify_gates(
            now_ns,
            authority,
            &[FanoutAuthority::CAP_PUBLISH, FanoutAuthority::CAP_ADMIN],
            false,
        )?;
        if is_cancelled() {
            self.state = FanoutState::Cancelled;
            return Err(FanoutError::Cancelled);
        }
        if source_root.is_laboratory() {
            return Err(FanoutError::LaboratoryDigestRefused);
        }

        // Idempotent duplicate publish acknowledgement.
        if let Some(existing) = self.ring.iter().find(|f| f.meta.source_root == source_root) {
            return Ok(FanoutPublishOutcome::AlreadyPublished {
                sequence: existing.meta.sequence,
            });
        }

        let Some(cand) = self.candidate.as_ref() else {
            return Ok(FanoutPublishOutcome::SkippedNotStaged { source_root });
        };
        if cand.meta.source_root != source_root {
            return Err(FanoutError::PublicationRootMismatch);
        }

        let age = now_ns
            .0
            .saturating_sub(cand.meta.staged_at_ns.0)
            .clamp(0, i128::from(u64::MAX)) as u64;
        if age >= self.policy.max_fragment_age_ns {
            self.candidate = None;
            self.fragments_skipped = self.fragments_skipped.saturating_add(1);
            return Ok(FanoutPublishOutcome::SkippedExpired { source_root });
        }

        let mut frag = self
            .candidate
            .take()
            .ok_or(FanoutError::StagingSlotOccupied)?;
        let frag_bytes = frag.payload.len();
        while self.ring.len() >= self.policy.max_ring_fragments
            || self.ring_bytes.saturating_add(frag_bytes) > self.policy.max_ring_bytes
        {
            self.evict_front_fragment();
        }

        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        frag.meta.sequence = seq;
        frag.meta.published_at_ns = now_ns;
        frag.meta.end_to_end_latency_ns = now_ns
            .0
            .saturating_sub(frag.meta.source_captured_ns.0)
            .clamp(0, i128::from(u64::MAX)) as u64;
        frag.meta.degradation_rung = self.active_pressure_rung;

        let meta = frag.meta.clone();
        self.ring_bytes = self.ring_bytes.saturating_add(frag_bytes);
        self.ring.push_back(frag);
        self.fragments_published = self.fragments_published.saturating_add(1);
        Ok(FanoutPublishOutcome::PublishedVisible(meta))
    }

    /// Registers a bounded generation-pinned viewer subscription starting at the newest keyframe.
    ///
    /// Under `FSS-121` Rung 5+, new optional `Interactive` subscriptions fail closed with
    /// [`FanoutError::RejectedUnderPressure`]; `Incident` lane viewers remain admissible within
    /// hard bounds so active incident inspection is not starved by optional traffic.
    ///
    /// # Errors
    /// Fails closed on pressure rejection, client/subscription/byte limits, expired lease, or
    /// unauthorized/stale caller.
    pub fn subscribe(
        &mut self,
        lane: MediaSchedulingLane,
        expires_at_ns: TimestampNs,
        now_ns: TimestampNs,
        authority: &FanoutAuthority,
    ) -> Result<SurfaceLeaseRef, FanoutError> {
        self.verify_gates(
            now_ns,
            authority,
            &[FanoutAuthority::CAP_VIEW, FanoutAuthority::CAP_ADMIN],
            false,
        )?;
        let work_class = if lane == MediaSchedulingLane::Incident {
            MediaWorkClass::ActiveIncidentVerification
        } else {
            MediaWorkClass::NewOptionalWork
        };
        if let WorkAdmissionDecision::RejectUnderPressure { governing_rung, .. } =
            evaluate_work_admission(
                &self.pressure_policy,
                self.active_pressure_rung,
                lane,
                work_class,
            )
        {
            self.pressure_rejected_subscriptions =
                self.pressure_rejected_subscriptions.saturating_add(1);
            return Err(FanoutError::RejectedUnderPressure {
                rung: governing_rung,
            });
        }
        if expires_at_ns <= now_ns || expires_at_ns > self.policy.session_expires_at_ns {
            return Err(FanoutError::Expired);
        }
        if self.subscribers.len() >= self.policy.max_subscribers {
            return Err(FanoutError::SubscriberLimitReached);
        }
        if self.lifetime_subscriptions >= self.policy.max_lifetime_subscriptions {
            return Err(FanoutError::LifetimeSubscriptionLimitReached);
        }
        if self.total_charged_bytes >= self.policy.max_session_bytes {
            return Err(FanoutError::ByteBudgetExhausted);
        }

        let start_seq = self
            .ring
            .back()
            .map_or(self.next_sequence, |f| f.meta.sequence);
        let subscriber_id = self.lifetime_subscriptions.saturating_add(1);
        let lease = SurfaceLeaseRef {
            subscriber_id,
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.contract_basis_digest,
            lane,
            expires_at_ns,
        };
        self.subscribers.insert(
            subscriber_id,
            ViewerCursor {
                lease,
                sequence: start_seq,
                offset: 0,
                remaining_bytes: self.policy.max_per_subscriber_bytes,
                skipped_fragments: 0,
                skipped_bytes: 0,
                evicted_partial: false,
                indeterminate: false,
                offer: None,
            },
        );
        self.lifetime_subscriptions = subscriber_id;
        Ok(lease)
    }

    fn verify_surface_lease(&self, lease: &SurfaceLeaseRef) -> Result<(), FanoutError> {
        if lease.stream_id != self.stream_id
            || lease.leased_generation != self.leased_generation
            || lease.policy_digest != self.policy_digest
            || lease.contract_basis_digest != self.contract_basis_digest
        {
            return Err(FanoutError::SurfaceRefMismatch);
        }
        Ok(())
    }

    fn build_delivery_receipt(
        &self,
        lease: &SurfaceLeaseRef,
        principal: &str,
        metrics: ReceiptMetrics,
    ) -> PreviewDeliveryReceipt {
        let ReceiptMetrics {
            polled_at_ns,
            end_to_end_latency_ns,
            skipped_fragments,
            target_sequence,
            payload_sha256,
        } = metrics;
        let obs_degraded =
            self.active_pressure_rung == MediaDegradationRung::Rung6MarkObservabilityDegraded;
        let (knowledge_state, completeness) = if obs_degraded {
            (KnowledgeState::NotObservable, Completeness::Partial)
        } else if skipped_fragments > 0
            || self.active_pressure_rung >= MediaDegradationRung::Rung3ReduceAnalysisSampling
        {
            (KnowledgeState::Estimated, Completeness::Partial)
        } else {
            (KnowledgeState::Estimated, Completeness::Complete)
        };
        PreviewDeliveryReceipt {
            subscriber_id: lease.subscriber_id,
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            principal: principal.to_owned(),
            policy_digest: self.policy_digest,
            contract_basis_digest: self.contract_basis_digest,
            polled_at_ns,
            degradation_rung: self.active_pressure_rung,
            resource_pressure: self.active_pressure_rung.resource_pressure(),
            knowledge_state,
            provenance_class: ProvenanceClass::Derived,
            completeness,
            observability_degraded: obs_degraded,
            end_to_end_latency_ns,
            skipped_fragments,
            target_sequence,
            payload_sha256,
            audio_off_verified: !self.policy.allow_audio,
        }
    }

    /// Polls a generation-pinned viewer for its next fragment or explicit slow-consumer gap.
    ///
    /// # Errors
    /// Fails closed on surface-ref mismatch, unauthorized/stale caller, evicted partial read,
    /// indeterminate viewer state, or expired lease.
    pub fn poll_next(
        &mut self,
        lease: &SurfaceLeaseRef,
        now_ns: TimestampNs,
        authority: &FanoutAuthority,
    ) -> Result<FanoutPoll, FanoutError> {
        if matches!(self.state, FanoutState::Closed | FanoutState::Drained) {
            return Ok(FanoutPoll::Closed);
        }
        self.verify_surface_lease(lease)?;
        let existed_expiry = self
            .subscribers
            .get(&lease.subscriber_id)
            .map(|s| s.lease.expires_at_ns);
        self.verify_gates(
            now_ns,
            authority,
            &[FanoutAuthority::CAP_VIEW, FanoutAuthority::CAP_ADMIN],
            false,
        )?;
        match existed_expiry {
            Some(exp) if now_ns >= exp => return Err(FanoutError::Expired),
            None => return Err(FanoutError::UnknownSubscriber),
            Some(_) => {}
        }

        let (evicted_partial, indeterminate, skipped_fragments, skipped_bytes, seq) = {
            let sub = self
                .subscribers
                .get_mut(&lease.subscriber_id)
                .ok_or(FanoutError::UnknownSubscriber)?;
            if sub.lease != *lease {
                return Err(FanoutError::SurfaceRefMismatch);
            }
            let sf = sub.skipped_fragments;
            let sb = sub.skipped_bytes;
            if sf > 0 && !sub.evicted_partial && !sub.indeterminate {
                sub.skipped_fragments = 0;
                sub.skipped_bytes = 0;
            }
            (sub.evicted_partial, sub.indeterminate, sf, sb, sub.sequence)
        };

        if indeterminate {
            return Err(FanoutError::Indeterminate);
        }
        if evicted_partial {
            return Err(FanoutError::PartialFragmentEvicted);
        }
        if skipped_fragments > 0 {
            let receipt = self.build_delivery_receipt(
                lease,
                &authority.principal,
                ReceiptMetrics {
                    polled_at_ns: now_ns,
                    end_to_end_latency_ns: 0,
                    skipped_fragments,
                    target_sequence: seq,
                    payload_sha256: None,
                },
            );
            return Ok(FanoutPoll::DiscontinuityGap {
                skipped_fragments,
                skipped_bytes,
                next_sequence: seq,
                receipt,
            });
        }

        if let Some(frag) = self.ring.iter().find(|f| f.meta.sequence == seq) {
            let latency = now_ns
                .0
                .saturating_sub(frag.meta.source_captured_ns.0)
                .clamp(0, i128::from(u64::MAX)) as u64;
            let meta = frag.meta.clone();
            let receipt = self.build_delivery_receipt(
                lease,
                &authority.principal,
                ReceiptMetrics {
                    polled_at_ns: now_ns,
                    end_to_end_latency_ns: latency,
                    skipped_fragments: 0,
                    target_sequence: seq,
                    payload_sha256: Some(meta.payload_sha256),
                },
            );
            Ok(FanoutPoll::FragmentReady { meta, receipt })
        } else {
            let receipt = self.build_delivery_receipt(
                lease,
                &authority.principal,
                ReceiptMetrics {
                    polled_at_ns: now_ns,
                    end_to_end_latency_ns: 0,
                    skipped_fragments: 0,
                    target_sequence: seq,
                    payload_sha256: None,
                },
            );
            Ok(FanoutPoll::WaitingForNext { receipt })
        }
    }

    /// Reserves and borrows a bounded zero-copy slice from the shared ring before transport write.
    ///
    /// Charges both per-subscriber and whole-session byte budgets UP FRONT before exposing bytes.
    ///
    /// # Errors
    /// Fails closed on surface mismatch, cursor mismatch, evicted partial read, indeterminate
    /// viewer state, or exhausted byte budget.
    pub fn offer_slice(
        &mut self,
        lease: &SurfaceLeaseRef,
        sequence: u64,
        offset: usize,
        max_bytes: usize,
        now_ns: TimestampNs,
        authority: &FanoutAuthority,
    ) -> Result<&[u8], FanoutError> {
        self.verify_surface_lease(lease)?;
        if max_bytes == 0 {
            return Err(FanoutError::InvalidPolicy { field: "max_bytes" });
        }
        let existed_expiry = self
            .subscribers
            .get(&lease.subscriber_id)
            .map(|s| s.lease.expires_at_ns);
        self.verify_gates(
            now_ns,
            authority,
            &[FanoutAuthority::CAP_VIEW, FanoutAuthority::CAP_ADMIN],
            false,
        )?;
        match existed_expiry {
            Some(exp) if now_ns >= exp => return Err(FanoutError::Expired),
            None => return Err(FanoutError::UnknownSubscriber),
            Some(_) => {}
        }

        let sub = self
            .subscribers
            .get_mut(&lease.subscriber_id)
            .ok_or(FanoutError::UnknownSubscriber)?;
        if sub.lease != *lease {
            return Err(FanoutError::SurfaceRefMismatch);
        }
        if sub.indeterminate {
            return Err(FanoutError::Indeterminate);
        }
        if sub.evicted_partial {
            return Err(FanoutError::PartialFragmentEvicted);
        }
        if sub.sequence != sequence || sub.offset != offset || sub.skipped_fragments != 0 {
            return Err(FanoutError::CursorMismatch);
        }

        let frag = self
            .ring
            .iter()
            .find(|f| f.meta.sequence == sequence)
            .ok_or(FanoutError::PartialFragmentEvicted)?;
        let tail = frag
            .payload
            .get(offset..)
            .ok_or(FanoutError::CursorMismatch)?;
        if tail.is_empty() {
            return Err(FanoutError::CursorMismatch);
        }

        let length = if let Some(offer) = sub.offer {
            if offer.sequence != sequence || offer.offset != offset {
                return Err(FanoutError::CursorMismatch);
            }
            offer.length.min(max_bytes)
        } else {
            let session_rem = self
                .policy
                .max_session_bytes
                .saturating_sub(self.total_charged_bytes);
            let avail = sub.remaining_bytes.min(session_rem);
            let len = tail
                .len()
                .min(max_bytes)
                .min(usize::try_from(avail).unwrap_or(usize::MAX));
            if len == 0 {
                return Err(FanoutError::ByteBudgetExhausted);
            }
            sub.remaining_bytes = sub.remaining_bytes.saturating_sub(len as u64);
            self.total_charged_bytes = self.total_charged_bytes.saturating_add(len as u64);
            sub.offer = Some(ActiveByteOffer {
                sequence,
                offset,
                length: len,
            });
            len
        };
        Ok(&tail[..length])
    }

    /// Acknowledges an explicitly observed transport write, refunding ONLY the unused offer tail.
    ///
    /// # Errors
    /// Returns [`FanoutError::NoActiveOffer`], [`FanoutError::CursorMismatch`], or
    /// [`FanoutError::PartialFragmentEvicted`].
    pub fn ack_write(
        &mut self,
        lease: &SurfaceLeaseRef,
        sequence: u64,
        bytes_written: usize,
        now_ns: TimestampNs,
        authority: &FanoutAuthority,
    ) -> Result<(), FanoutError> {
        self.verify_surface_lease(lease)?;
        let sub = self
            .subscribers
            .get_mut(&lease.subscriber_id)
            .ok_or(FanoutError::UnknownSubscriber)?;
        if sub.lease != *lease {
            return Err(FanoutError::SurfaceRefMismatch);
        }
        if sub.indeterminate {
            return Err(FanoutError::Indeterminate);
        }
        let offer = sub.offer.ok_or(FanoutError::NoActiveOffer)?;
        if offer.sequence != sequence
            || sub.sequence != sequence
            || sub.offset != offer.offset
            || bytes_written > offer.length
        {
            return Err(FanoutError::CursorMismatch);
        }

        let unused = (offer.length - bytes_written) as u64;
        sub.remaining_bytes = sub.remaining_bytes.saturating_add(unused);
        self.total_charged_bytes = self.total_charged_bytes.saturating_sub(unused);
        self.total_written_bytes = self
            .total_written_bytes
            .saturating_add(bytes_written as u64);
        sub.offer = None;
        sub.offset = sub.offset.saturating_add(bytes_written);

        let was_evicted = sub.evicted_partial;
        let sub_expiry = sub.lease.expires_at_ns;
        if !was_evicted
            && self
                .ring
                .iter()
                .find(|f| f.meta.sequence == sequence)
                .is_some_and(|f| sub.offset == f.payload.len())
        {
            sub.sequence = sequence.saturating_add(1);
            sub.offset = 0;
        }

        self.verify_gates(
            now_ns,
            authority,
            &[FanoutAuthority::CAP_VIEW, FanoutAuthority::CAP_ADMIN],
            false,
        )?;
        if now_ns >= sub_expiry {
            return Err(FanoutError::Expired);
        }
        if was_evicted
            || self
                .subscribers
                .get(&lease.subscriber_id)
                .is_some_and(|s| s.evicted_partial)
        {
            return Err(FanoutError::PartialFragmentEvicted);
        }
        Ok(())
    }

    /// Marks one viewer's in-flight write ambiguous (`Indeterminate`) without refunding its offer.
    ///
    /// Prevents guessing bytes written after a broken socket or lost ACK; caller must disconnect.
    ///
    /// # Errors
    /// Fails closed if the subscriber is unknown or lease mismatches.
    pub fn mark_subscriber_indeterminate(
        &mut self,
        lease: &SurfaceLeaseRef,
    ) -> Result<(), FanoutError> {
        self.verify_surface_lease(lease)?;
        let sub = self
            .subscribers
            .get_mut(&lease.subscriber_id)
            .ok_or(FanoutError::UnknownSubscriber)?;
        sub.indeterminate = true;
        Ok(())
    }

    /// Releases one subscriber slot; any unacknowledged byte offer stays charged fail-closed.
    pub fn disconnect(&mut self, subscriber_id: u64) -> bool {
        self.subscribers.remove(&subscriber_id).is_some()
    }

    /// Cooperatively cancels the hub; forward staging/publishing/subscriptions stop until drain.
    ///
    /// # Errors
    /// Fails closed on unauthorized or stale generation.
    pub fn request_cancel(
        &mut self,
        now_ns: TimestampNs,
        authority: &FanoutAuthority,
    ) -> Result<(), FanoutError> {
        self.verify_gates(
            now_ns,
            authority,
            &[FanoutAuthority::CAP_PUBLISH, FanoutAuthority::CAP_ADMIN],
            false,
        )?;
        self.state = FanoutState::Cancelled;
        Ok(())
    }

    /// Permanently fences the hub fail-closed (`Quarantined`) and drops disposable preview buffers.
    ///
    /// # Errors
    /// Requires `CAP_ADMIN` and matching generation.
    pub fn quarantine(&mut self, authority: &FanoutAuthority) -> Result<(), FanoutError> {
        authority.validate_for(&[FanoutAuthority::CAP_ADMIN])?;
        if authority.contract_basis_digest != self.contract_basis_digest {
            return Err(FanoutError::IncompatibleScope {
                field: "contract_basis_digest",
            });
        }
        if authority.current_generation != self.leased_generation {
            return Err(FanoutError::StaleGeneration {
                leased: self.leased_generation,
                current: authority.current_generation,
            });
        }
        self.release_all_preview_state(FanoutState::Quarantined);
        Ok(())
    }

    /// Marks the entire hub `Indeterminate` pending explicit reconciliation.
    ///
    /// # Errors
    /// Requires `CAP_ADMIN` and non-quarantined state.
    pub fn mark_hub_indeterminate(
        &mut self,
        authority: &FanoutAuthority,
    ) -> Result<(), FanoutError> {
        authority.validate_for(&[FanoutAuthority::CAP_ADMIN])?;
        if authority.contract_basis_digest != self.contract_basis_digest {
            return Err(FanoutError::IncompatibleScope {
                field: "contract_basis_digest",
            });
        }
        if authority.current_generation != self.leased_generation {
            return Err(FanoutError::StaleGeneration {
                leased: self.leased_generation,
                current: authority.current_generation,
            });
        }
        if self.state == FanoutState::Quarantined {
            return Err(FanoutError::Quarantined);
        }
        self.state = FanoutState::Indeterminate;
        Ok(())
    }

    /// Cleanly drains all preview buffers and viewers and emits a sealed [`LivePreviewDrainAudit`].
    ///
    /// Preserves `Cancelled` terminal classification when draining after cancellation. Source
    /// custody is never modified.
    ///
    /// # Errors
    /// Fails closed on quarantined, indeterminate, already closed, unauthorized, or stale caller.
    pub fn drain(
        &mut self,
        now_ns: TimestampNs,
        authority: &FanoutAuthority,
    ) -> Result<LivePreviewDrainAudit, FanoutError> {
        self.verify_gates(
            now_ns,
            authority,
            &[FanoutAuthority::CAP_PUBLISH, FanoutAuthority::CAP_ADMIN],
            true,
        )?;
        let terminal_state = match self.state {
            FanoutState::Cancelled => FanoutState::Cancelled,
            _ => FanoutState::Drained,
        };
        self.release_all_preview_state(FanoutState::Drained);
        Ok(LivePreviewDrainAudit {
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.contract_basis_digest,
            terminal_state,
            final_pressure_rung: self.active_pressure_rung,
            fragments_staged: self.fragments_staged,
            fragments_published: self.fragments_published,
            fragments_skipped: self.fragments_skipped,
            fragments_shed_under_pressure: self.fragments_shed_under_pressure,
            fragments_evicted: self.fragments_evicted,
            lifetime_subscriptions: self.lifetime_subscriptions,
            pressure_rejected_subscriptions: self.pressure_rejected_subscriptions,
            total_charged_bytes: self.total_charged_bytes,
            total_written_bytes: self.total_written_bytes,
            remaining_subscribers: self.subscribers.len() as u64,
            remaining_resident_bytes: self.ring_bytes as u64,
            audio_off_verified: !self.policy.allow_audio,
        })
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let code = u32::from(c);
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fss_core::media_kernel::H264_CONTRACT;

    fn auth(cap: &str, gen_val: u64) -> FanoutAuthority {
        FanoutAuthority {
            principal: "operator.live.preview".to_owned(),
            capability: cap.to_owned(),
            contract_basis_digest: ContentDigest::sha256(b"basis-v1"),
            privacy_binding_digest: ContentDigest::sha256(b"privacy-disclosure-v1"),
            current_generation: Generation(gen_val),
            granted: true,
        }
    }

    fn frag(seq: u64, payload: &[u8], audio: bool) -> PreviewFragmentInput {
        PreviewFragmentInput {
            source_root: ContentDigest::sha256(&format!("src-{seq}").into_bytes()),
            lineage_receipt_digest: ContentDigest::sha256(&format!("lin-{seq}").into_bytes()),
            profile: LivePreviewProfile::AvcRemux,
            starts_with_keyframe: true,
            audio_present: audio,
            sample_count: 30,
            decode_interval_ticks: (seq * 90_000)..((seq + 1) * 90_000),
            time_scale: 90_000,
            source_captured_ns: TimestampNs(i128::from(seq) * 1_000_000_000),
            payload: payload.to_vec(),
            payload_sha256: ContentDigest::sha256(payload),
        }
    }

    #[test]
    fn staged_invisible_until_durable_ack_and_audio_hard_off_enforced() {
        let p_pol = MediaPressureLadderPolicy::reference_for_contract("p-gen-1", &H264_CONTRACT)
            .expect("pressure policy");
        let f_pol = LivePreviewFanoutPolicy::reference_for(
            "fanout-gen-1",
            LivePreviewProfile::AvcRemux,
            &H264_CONTRACT,
            &p_pol,
            ContentDigest::sha256(b"privacy-disclosure-v1"),
            TimestampNs(100_000_000_000),
        )
        .expect("fanout policy");
        let pub_auth = auth(FanoutAuthority::CAP_PUBLISH, 5);
        let view_auth = auth(FanoutAuthority::CAP_VIEW, 5);

        let mut hub = LivePreviewFanoutHub::new(
            f_pol,
            &H264_CONTRACT,
            p_pol,
            7,
            TimestampNs(1_000_000_000),
            &pub_auth,
        )
        .expect("hub");

        let lease = hub
            .subscribe(
                MediaSchedulingLane::Interactive,
                TimestampNs(50_000_000_000),
                TimestampNs(1_000_000_000),
                &view_auth,
            )
            .expect("sub");

        // INV-008: audio fragment fails closed!
        let audio_frag = frag(1, b"avc-with-audio", true);
        assert_eq!(
            hub.stage_fragment(audio_frag, TimestampNs(1_100_000_000), &pub_auth, || false),
            Err(FanoutError::AudioProhibited)
        );

        // Stage clean video fragment -> still strictly invisible to viewer!
        let f1 = frag(1, b"avc-idr-fragment-1", false);
        let root1 = f1.source_root;
        assert!(matches!(
            hub.stage_fragment(f1, TimestampNs(1_100_000_000), &pub_auth, || false)
                .expect("stage"),
            FanoutStageOutcome::Staged { .. }
        ));
        assert!(matches!(
            hub.poll_next(&lease, TimestampNs(1_150_000_000), &view_auth)
                .expect("poll while staged"),
            FanoutPoll::WaitingForNext { .. }
        ));

        // Publish after durable source ack -> now visible with exact latency!
        assert!(matches!(
            hub.publish_durable(root1, TimestampNs(1_200_000_000), &pub_auth, || false)
                .expect("publish"),
            FanoutPublishOutcome::PublishedVisible(_)
        ));
        let poll = hub
            .poll_next(&lease, TimestampNs(1_250_000_000), &view_auth)
            .expect("poll after publish");
        match poll {
            FanoutPoll::FragmentReady { meta, receipt } => {
                assert_eq!(meta.sequence, 1);
                assert_eq!(receipt.end_to_end_latency_ns, 250_000_000);
                assert!(receipt.audio_off_verified);
                assert!(!receipt.may_claim_source_evidence());
                assert!(!receipt.grants_effect_authority());
            }
            other => panic!("expected FragmentReady, got {other:?}"),
        }
    }
}
