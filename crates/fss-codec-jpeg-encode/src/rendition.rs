#![forbid(unsafe_code)]
//! Bounded pure-Rust encode and rendition kernels (`FSS-055` / `fss-x4a.12.4`).
//!
//! Composes first-party pure-Rust deterministic kernels with zero foreign runtimes and zero floats:
//! - Pre-encode privacy masking (`INV-054`) applied before any spatial resampling or lossy DCT;
//! - Checked integer ROI crop;
//! - Deterministic Q16 bilinear spatial resampling and ITU-R BT.601 integer RGB-to-luma conversion
//!   (bit-identical to `fss-reference::image_kernels`, zero floats);
//! - Bounded baseline JPEG encoding ([`crate::encode_jpeg`]) with compile-time source-bound
//!   [`crate::encoder_identity`], hard pixel/dimension/output limits, deterministic work
//!   accounting, and cooperative cancellation checkpoints;
//! - Registered `FSS-121` media pressure integration (`MediaDegradationRung`), generation leasing,
//!   INV-008 audio hard-off, INV-032 laboratory-digest refusal, idempotent replay/conflict checks,
//!   crash/restart checkpointing, and INV-010 derived-only canonical receipts.

use core::fmt;
use std::collections::{BTreeMap, VecDeque};
use std::error::Error;

use fss_core::media_kernel::{MediaKernelContract, MediaKernelId};
use fss_core::media_pressure::{
    MEDIA_PRESSURE_BPS_DENOMINATOR, MediaDegradationRung, MediaPressureLadderPolicy,
    MediaSchedulingLane, MediaWorkClass, WorkAdmissionDecision, evaluate_work_admission,
};
use fss_core::{
    CanonicalEncoder, Completeness, ContentDigest, DigestAlgorithm, Generation, KnowledgeState,
    ProvenanceClass, ResourcePressure, TimestampNs,
};

use crate::{
    ENCODE_WORK_MODEL, ENCODER_PROFILE, EncodeBudget, EncodeConfig, EncodeError, EncodeLimits,
    EncodedJpeg, MAX_DIMENSION, MAX_OUTPUT_BYTES, MAX_PIXELS, PixelFormat, encode_jpeg,
    encoder_identity,
};

/// Canonical digest domain for encode/rendition kernel policies (`FSS-055`).
pub const RENDITION_POLICY_DOMAIN: &str = "fss.encode_rendition_policy.v1";

/// Canonical digest domain for per-frame derived rendition receipts (`FSS-055`).
pub const RENDITION_RECEIPT_DOMAIN: &str = "fss.encode_rendition_receipt.v1";

/// Canonical digest domain for terminal drain/audit proofs (`FSS-055`).
pub const RENDITION_DRAIN_AUDIT_DOMAIN: &str = "fss.encode_rendition_audit.v1";

/// Frozen integer numeric policy tag bound into every rendition receipt.
pub const RENDITION_NUMERIC_POLICY: &str = "fss.rendition.numeric.v1;q16-bilinear;bt601-int;q16-ycbcr444;q14-dct;annex-k-huffman;no-floats";

/// Hard upper bound on idempotency entries cached by one rendition engine.
pub const MAX_RENDITION_IDEMPOTENCY_CACHE: usize = 256;

/// Hard upper bound on privacy mask rectangles per frame.
pub const MAX_PRIVACY_MASK_RECTS: usize = 64;

/// Maximum UTF-8 byte length for bounded identifiers.
pub const MAX_RENDITION_ID_BYTES: usize = 128;

/// Target rendition preset defining bounded output resolution and JPEG quality.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RenditionTier {
    /// Compact evidence thumbnail (max 320x240, quality 65).
    EvidenceThumbnail,
    /// Low-bandwidth live preview proxy (max 640x360, quality 60).
    LiveProxyLow,
    /// Balanced operator preview proxy (max 1280x720, quality 75).
    LiveProxyBalanced,
    /// High-detail still rendition (up to policy ceiling, quality 90).
    HighDetailStill,
}

impl RenditionTier {
    /// Default target `(max_width, max_height, quality)` bounds for this tier.
    #[must_use]
    pub const fn default_spec(self) -> (u32, u32, u8) {
        match self {
            Self::EvidenceThumbnail => (320, 240, 65),
            Self::LiveProxyLow => (640, 360, 60),
            Self::LiveProxyBalanced => (1_280, 720, 75),
            Self::HighDetailStill => (MAX_DIMENSION, MAX_DIMENSION, 90),
        }
    }

    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EvidenceThumbnail => "evidence_thumbnail",
            Self::LiveProxyLow => "live_proxy_low",
            Self::LiveProxyBalanced => "live_proxy_balanced",
            Self::HighDetailStill => "high_detail_still",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::EvidenceThumbnail => 1,
            Self::LiveProxyLow => 2,
            Self::LiveProxyBalanced => 3,
            Self::HighDetailStill => 4,
        }
    }
}

/// Explicit non-collapsed lifecycle state of [`RenditionEngine`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RenditionEngineState {
    /// Accepting bounded encode/rendition jobs under an active generation lease.
    Active,
    /// Cooperatively cancelled; no further rendition jobs admitted until drained.
    Cancelled,
    /// Cleanly drained and terminal with sealed audit proof.
    Drained,
    /// Permanently fenced fail-closed after invariant breach or explicit quarantine.
    Quarantined,
    /// Ambiguous handoff or downstream publication state; reconciliation required.
    Indeterminate,
}

impl RenditionEngineState {
    /// Stable canonical spelling.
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

    const fn tag(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Cancelled => 2,
            Self::Drained => 3,
            Self::Quarantined => 4,
            Self::Indeterminate => 5,
        }
    }
}

/// Non-collapsed machine outcome classification (`FSS-055`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RenditionOutcomeKind {
    /// Rendition encoded and verified deterministically.
    Success,
    /// Deterministic typed input, geometry, audio, or codec refusal.
    ExpectedError,
    /// Cooperative cancellation observed before completing output.
    Cancelled,
    /// Engine permanently fenced fail-closed.
    Quarantined,
    /// Caller generation drifted from active lease.
    StaleGeneration,
    /// Work-unit, frame-count, or output-byte budget exhausted.
    BudgetExhausted,
    /// Caller lacked explicit valid encode authorization.
    Unauthorized,
    /// Request refused under `FSS-121` pressure shedding.
    PressureDegraded,
    /// Downstream or boundary state is indeterminate.
    Indeterminate,
}

impl RenditionOutcomeKind {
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

/// Safe caller/agent recovery guidance paired with every [`RenditionError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RenditionRecoveryGuidance {
    /// Wait for media pressure recovery or downgrade to a smaller tier.
    WaitForPressureRecovery,
    /// Refresh authority/source anchor and re-lease against current generation.
    RebaseGeneration,
    /// Supply larger explicit work/output allowance or lower rendition dimensions.
    NarrowDimensionsOrRenewBudget,
    /// Obtain or refresh explicit rendition capability.
    ObtainAuthority,
    /// Inspect quarantine evidence before creating a fresh engine.
    InspectQuarantine,
    /// Reconcile ambiguous state explicitly before retrying.
    ReconcileIndeterminate,
    /// Supply monotonic sequence/clock or retry after transient cancellation.
    RetryCleanSequence,
    /// Request violated a permanent invariant (e.g., audio hard-off, lab digest, tampered input).
    PermanentRefusal,
}

impl RenditionRecoveryGuidance {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WaitForPressureRecovery => "wait_for_pressure_recovery",
            Self::RebaseGeneration => "rebase_generation",
            Self::NarrowDimensionsOrRenewBudget => "narrow_dimensions_or_renew_budget",
            Self::ObtainAuthority => "obtain_authority",
            Self::InspectQuarantine => "inspect_quarantine",
            Self::ReconcileIndeterminate => "reconcile_indeterminate",
            Self::RetryCleanSequence => "retry_clean_sequence",
            Self::PermanentRefusal => "permanent_refusal",
        }
    }
}

/// Typed, payload-free refusal emitted by [`RenditionEngine`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RenditionError {
    /// Policy bounds, limits, or generation ID failed validation.
    InvalidPolicy {
        /// Failing field name.
        field: &'static str,
    },
    /// Laboratory-domain digest attempted to cross into production rendition (`INV-032`).
    LaboratoryDigestRefused,
    /// Request carried audio payload while INV-008 audio hard-off is active.
    AudioProhibited,
    /// Caller lacked explicit valid encode authorization.
    Unauthorized,
    /// Caller generation drifted from leased generation.
    StaleGeneration {
        /// Pinned generation in lease.
        leased: Generation,
        /// Observed caller generation.
        current: Generation,
    },
    /// Contract basis, kernel contract, pressure policy, or privacy policy mismatched.
    IncompatibleContract {
        /// Mismatched contract field.
        field: &'static str,
    },
    /// Pixel buffer shape, crop rectangle, privacy mask, quality, or target dimensions invalid.
    MalformedInput {
        /// Failing input field.
        field: &'static str,
    },
    /// Supplied pixel buffer did not match its pinned `source_pixel_sha256`.
    SourceDigestMismatch,
    /// Sequence identifier was zero, skipped, or reordered.
    OutOfOrderSequence {
        /// Next expected sequence number.
        expected: u64,
        /// Observed sequence number.
        observed: u64,
    },
    /// Duplicate sequence identifier carried a different request digest.
    IdempotencyConflict {
        /// Conflicting sequence number.
        sequence: u64,
    },
    /// Monotonic caller clock regressed relative to last committed rendition.
    ClockRegression {
        /// Previous monotonic timestamp.
        previous: TimestampNs,
        /// Observed regressed timestamp.
        observed: TimestampNs,
    },
    /// Pure-Rust encoder or work-unit/frame/byte ceiling exceeded.
    BudgetOrLimitExhausted {
        /// Underlying limit category.
        detail: &'static str,
    },
    /// `FSS-121` pressure ladder refused optional rendition work.
    RejectedUnderPressure {
        /// Governing pressure rung.
        rung: MediaDegradationRung,
    },
    /// Cooperative cancellation observed (zero partial JPEG bytes emitted).
    Cancelled,
    /// Engine permanently quarantined fail-closed.
    Quarantined,
    /// Engine fenced indeterminate pending reconciliation.
    Indeterminate,
    /// Engine already drained terminally.
    AlreadyDrained,
    /// Restored checkpoint integrity verification failed.
    CorruptCheckpoint,
}

impl RenditionError {
    /// Non-collapsed outcome category.
    #[must_use]
    pub const fn outcome_kind(&self) -> RenditionOutcomeKind {
        match self {
            Self::Unauthorized => RenditionOutcomeKind::Unauthorized,
            Self::StaleGeneration { .. } => RenditionOutcomeKind::StaleGeneration,
            Self::Cancelled => RenditionOutcomeKind::Cancelled,
            Self::Quarantined => RenditionOutcomeKind::Quarantined,
            Self::Indeterminate => RenditionOutcomeKind::Indeterminate,
            Self::RejectedUnderPressure { .. } => RenditionOutcomeKind::PressureDegraded,
            Self::BudgetOrLimitExhausted { .. } => RenditionOutcomeKind::BudgetExhausted,
            Self::InvalidPolicy { .. }
            | Self::LaboratoryDigestRefused
            | Self::AudioProhibited
            | Self::IncompatibleContract { .. }
            | Self::MalformedInput { .. }
            | Self::SourceDigestMismatch
            | Self::OutOfOrderSequence { .. }
            | Self::IdempotencyConflict { .. }
            | Self::ClockRegression { .. }
            | Self::AlreadyDrained
            | Self::CorruptCheckpoint => RenditionOutcomeKind::ExpectedError,
        }
    }

    /// Safe recovery guidance paired with this error.
    #[must_use]
    pub const fn recovery_guidance(&self) -> RenditionRecoveryGuidance {
        match self {
            Self::Unauthorized => RenditionRecoveryGuidance::ObtainAuthority,
            Self::StaleGeneration { .. } | Self::IncompatibleContract { .. } => {
                RenditionRecoveryGuidance::RebaseGeneration
            }
            Self::RejectedUnderPressure { .. } => {
                RenditionRecoveryGuidance::WaitForPressureRecovery
            }
            Self::BudgetOrLimitExhausted { .. } => {
                RenditionRecoveryGuidance::NarrowDimensionsOrRenewBudget
            }
            Self::Quarantined => RenditionRecoveryGuidance::InspectQuarantine,
            Self::Indeterminate => RenditionRecoveryGuidance::ReconcileIndeterminate,
            Self::Cancelled | Self::OutOfOrderSequence { .. } | Self::ClockRegression { .. } => {
                RenditionRecoveryGuidance::RetryCleanSequence
            }
            Self::InvalidPolicy { .. }
            | Self::LaboratoryDigestRefused
            | Self::AudioProhibited
            | Self::MalformedInput { .. }
            | Self::SourceDigestMismatch
            | Self::IdempotencyConflict { .. }
            | Self::AlreadyDrained
            | Self::CorruptCheckpoint => RenditionRecoveryGuidance::PermanentRefusal,
        }
    }

    /// Stable machine-readable error identity.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy { .. } => "ERR-RENDITION-POLICY-001",
            Self::LaboratoryDigestRefused => "ERR-RENDITION-LAB-DIGEST-001",
            Self::AudioProhibited => "ERR-RENDITION-AUDIO-OFF-001",
            Self::Unauthorized => "ERR-AUTH-DENIED-001",
            Self::StaleGeneration { .. } => "ERR-RENDITION-STALE-GEN-001",
            Self::IncompatibleContract { .. } => "ERR-RENDITION-CONTRACT-001",
            Self::MalformedInput { .. } => "ERR-RENDITION-INPUT-001",
            Self::SourceDigestMismatch => "ERR-RENDITION-SRC-DIGEST-001",
            Self::OutOfOrderSequence { .. } => "ERR-RENDITION-ORDER-001",
            Self::IdempotencyConflict { .. } => "ERR-RENDITION-CONFLICT-001",
            Self::ClockRegression { .. } => "ERR-RENDITION-CLOCK-001",
            Self::BudgetOrLimitExhausted { .. } => "ERR-RENDITION-BUDGET-001",
            Self::RejectedUnderPressure { .. } => "ERR-RENDITION-PRESSURE-001",
            Self::Cancelled => "ERR-RENDITION-CANCELLED-001",
            Self::Quarantined => "ERR-RENDITION-QUARANTINED-001",
            Self::Indeterminate => "ERR-RENDITION-INDETERMINATE-001",
            Self::AlreadyDrained => "ERR-RENDITION-DRAINED-001",
            Self::CorruptCheckpoint => "ERR-RENDITION-CHECKPOINT-001",
        }
    }
}

impl fmt::Display for RenditionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pure-Rust rendition error ({})", self.stable_code())
    }
}

impl Error for RenditionError {}

/// Checked pixel-space crop rectangle applied prior to spatial resampling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RenditionCropRect {
    /// Left origin pixel column (`< source_width`).
    pub x: u32,
    /// Top origin pixel row (`< source_height`).
    pub y: u32,
    /// Non-zero cropped width (`x + width <= source_width`).
    pub width: u32,
    /// Non-zero cropped height (`y + height <= source_height`).
    pub height: u32,
}

/// Inclusive-origin pixel-space privacy mask rectangle filled BEFORE resize/DCT (`INV-054`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PrivacyMaskRect {
    /// Left pixel column.
    pub x: u32,
    /// Top pixel row.
    pub y: u32,
    /// Non-zero masked width.
    pub width: u32,
    /// Non-zero masked height.
    pub height: u32,
}

/// Immutable, digest-pinned policy governing one bounded pure-Rust encode/rendition engine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenditionPolicy {
    /// Positive schema/policy version (`>= 1`).
    pub policy_version: u32,
    /// Immutable generation tag (never `"latest"`).
    pub policy_generation_id: String,
    /// Canonical `MJPEG_CONTRACT.digest()` bound to the pure-Rust JPEG codec family.
    pub kernel_contract_digest: ContentDigest,
    /// Canonical `MediaPressureLadderPolicy::policy_digest()`.
    pub pressure_policy_digest: ContentDigest,
    /// Pinned privacy mask/disclosure policy digest.
    pub privacy_policy_digest: ContentDigest,
    /// Bounded codec ceilings passed to [`crate::encode_jpeg`].
    pub encode_limits: EncodeLimits,
    /// Maximum frames encoded under one lease (`>= 1`).
    pub max_frames_per_lease: u64,
    /// Maximum cumulative encoder work units across the lease (`>= 1`).
    pub max_total_work_units: u64,
    /// Minimum admissible JPEG quality (`1..=100`).
    pub min_quality: u8,
    /// Maximum admissible JPEG quality (`min_quality..=100`).
    pub max_quality: u8,
    /// Mandatory INV-008 lock: audio attachment is forbidden (`true`).
    pub forbid_audio: bool,
}

impl RenditionPolicy {
    /// Constructs a validated reference policy bound to `mjpeg_contract` and `pressure_policy`.
    ///
    /// # Errors
    /// Returns [`RenditionError`] on invalid contract bindings.
    pub fn reference_for(
        policy_generation_id: impl Into<String>,
        mjpeg_contract: &MediaKernelContract,
        pressure_policy: &MediaPressureLadderPolicy,
        privacy_policy_digest: ContentDigest,
    ) -> Result<Self, RenditionError> {
        let policy = Self {
            policy_version: 1,
            policy_generation_id: policy_generation_id.into(),
            kernel_contract_digest: mjpeg_contract.digest(),
            pressure_policy_digest: pressure_policy.policy_digest(),
            privacy_policy_digest,
            encode_limits: EncodeLimits {
                maximum_dimension: MAX_DIMENSION,
                maximum_pixels: MAX_PIXELS,
                maximum_output_bytes: MAX_OUTPUT_BYTES,
            },
            max_frames_per_lease: 10_000,
            max_total_work_units: 500_000_000,
            min_quality: 20,
            max_quality: 95,
            forbid_audio: true,
        };
        policy.validate(mjpeg_contract, pressure_policy)?;
        Ok(policy)
    }

    /// Validates all limits, quality bounds, non-latest generation, audio hard-off, and digests.
    ///
    /// # Errors
    /// Fails closed with [`RenditionError`].
    pub fn validate(
        &self,
        mjpeg_contract: &MediaKernelContract,
        pressure_policy: &MediaPressureLadderPolicy,
    ) -> Result<(), RenditionError> {
        for d in [
            self.kernel_contract_digest,
            self.pressure_policy_digest,
            self.privacy_policy_digest,
        ] {
            if d.is_laboratory() {
                return Err(RenditionError::LaboratoryDigestRefused);
            }
            if d.algorithm() != DigestAlgorithm::Sha256 || d.bytes() == [0u8; 32] {
                return Err(RenditionError::InvalidPolicy { field: "digest" });
            }
        }
        mjpeg_contract
            .validate()
            .map_err(|_| RenditionError::IncompatibleContract {
                field: "kernel_contract",
            })?;
        if mjpeg_contract.kernel != MediaKernelId::Mjpeg
            || self.kernel_contract_digest != mjpeg_contract.digest()
        {
            return Err(RenditionError::IncompatibleContract {
                field: "kernel_contract_digest",
            });
        }
        pressure_policy.validate(mjpeg_contract).map_err(|_| {
            RenditionError::IncompatibleContract {
                field: "pressure_policy",
            }
        })?;
        if self.pressure_policy_digest != pressure_policy.policy_digest() {
            return Err(RenditionError::IncompatibleContract {
                field: "pressure_policy_digest",
            });
        }
        if self.policy_version == 0 {
            return Err(RenditionError::InvalidPolicy {
                field: "policy_version",
            });
        }
        if self.policy_generation_id.trim().is_empty()
            || self.policy_generation_id != self.policy_generation_id.trim()
            || self.policy_generation_id.len() > MAX_RENDITION_ID_BYTES
            || self
                .policy_generation_id
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f)
            || self
                .policy_generation_id
                .split(|c: char| {
                    matches!(c, ':' | '/' | '-' | '_' | '.' | '@' | '+') || c.is_whitespace()
                })
                .any(|token| token.eq_ignore_ascii_case("latest"))
        {
            return Err(RenditionError::InvalidPolicy {
                field: "policy_generation_id",
            });
        }
        self.encode_limits
            .validate()
            .map_err(|_| RenditionError::InvalidPolicy {
                field: "encode_limits",
            })?;
        if self.max_frames_per_lease == 0
            || self.max_total_work_units == 0
            || self.min_quality == 0
            || self.max_quality > 100
            || self.min_quality > self.max_quality
        {
            return Err(RenditionError::InvalidPolicy { field: "bounds" });
        }
        if !self.forbid_audio {
            return Err(RenditionError::AudioProhibited);
        }
        Ok(())
    }

    /// Canonical domain-separated SHA-256 digest of this rendition policy.
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(RENDITION_POLICY_DOMAIN);
        enc.u32(self.policy_version);
        enc.text(&self.policy_generation_id);
        enc.digest(self.kernel_contract_digest);
        enc.digest(self.pressure_policy_digest);
        enc.digest(self.privacy_policy_digest);
        enc.u32(self.encode_limits.maximum_dimension);
        enc.u64(self.encode_limits.maximum_pixels as u64);
        enc.u64(self.encode_limits.maximum_output_bytes as u64);
        enc.u64(self.max_frames_per_lease);
        enc.u64(self.max_total_work_units);
        enc.u8(self.min_quality);
        enc.u8(self.max_quality);
        enc.bool(self.forbid_audio);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Explicit authority context checked on every rendition call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenditionAuthority {
    /// Acting principal identity.
    pub principal: String,
    /// Scoped capability (`cap.media.rendition.encode` or `cap.media.rendition.admin`).
    pub capability: String,
    /// Exact pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Exact pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
    /// Observed active generation.
    pub current_generation: Generation,
    /// Explicit grant status (`false` models revoked/denied capability).
    pub granted: bool,
}

impl RenditionAuthority {
    /// Capability to execute bounded pure-Rust renditions.
    pub const CAP_ENCODE: &'static str = "cap.media.rendition.encode";
    /// Administrative capability for quarantine and indeterminate fencing.
    pub const CAP_ADMIN: &'static str = "cap.media.rendition.admin";

    fn validate_for(&self, require_admin: bool) -> Result<(), RenditionError> {
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(RenditionError::LaboratoryDigestRefused);
        }
        if !self.granted
            || self.principal.trim().is_empty()
            || self.principal != self.principal.trim()
            || self.principal.len() > MAX_RENDITION_ID_BYTES
            || self.principal.bytes().any(|b| b < 0x20 || b == 0x7f)
            || self.contract_basis_digest.algorithm() != DigestAlgorithm::Sha256
            || self.contract_basis_digest.bytes() == [0u8; 32]
            || self.privacy_policy_digest.algorithm() != DigestAlgorithm::Sha256
            || self.privacy_policy_digest.bytes() == [0u8; 32]
            || self.current_generation.get() == 0
        {
            return Err(RenditionError::Unauthorized);
        }
        let allowed = if require_admin {
            self.capability == Self::CAP_ADMIN
        } else {
            self.capability == Self::CAP_ENCODE || self.capability == Self::CAP_ADMIN
        };
        if !allowed {
            return Err(RenditionError::Unauthorized);
        }
        Ok(())
    }
}

/// One bounded, source-linked rendition request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenditionRequest<'a> {
    /// Strictly increasing per-lease sequence ordinal (`1, 2, ...`).
    pub sequence: u64,
    /// Monotonic caller evaluation timestamp (`ns`).
    pub evaluated_at_ns: TimestampNs,
    /// Immutable source evidence root digest (never laboratory).
    pub source_custody_root: ContentDigest,
    /// Optional upstream `DecodedFrameLineage` digest.
    pub source_lineage_digest: Option<ContentDigest>,
    /// Scheduling lane (`Interactive`, `Incident`, `Background`, etc.).
    pub lane: MediaSchedulingLane,
    /// Target rendition preset.
    pub tier: RenditionTier,
    /// Input width in pixels.
    pub source_width: u32,
    /// Input height in pixels.
    pub source_height: u32,
    /// Input channel layout (`Grayscale` or `Rgb`).
    pub source_format: PixelFormat,
    /// Tightly packed raw input pixels (`width * height * channels`).
    pub source_pixels: &'a [u8],
    /// Independently pinned SHA-256 of `source_pixels`.
    pub source_pixel_sha256: ContentDigest,
    /// Optional pre-encode privacy mask rectangles applied in source coordinates (`INV-054`).
    pub privacy_masks: Vec<PrivacyMaskRect>,
    /// Opaque fill value (`0..=255`) written into masked pixels before resampling/DCT.
    pub mask_fill_value: u8,
    /// Optional ROI crop applied after privacy masking and before resampling.
    pub crop: Option<RenditionCropRect>,
    /// Target output width (clamped to tier/pressure bounds unless 0 -> error).
    pub target_width: u32,
    /// Target output height.
    pub target_height: u32,
    /// Target output pixel format (`Grayscale` or `Rgb`; `Grayscale -> Rgb` refused fail-closed).
    pub output_format: PixelFormat,
    /// Requested JPEG quality (`policy.min_quality..=policy.max_quality`).
    pub quality: u8,
    /// Whether any audio payload is attached (refused fail-closed under INV-008).
    pub audio_attached: bool,
}

impl RenditionRequest<'_> {
    /// Deterministic SHA-256 fingerprint of this request (used for exact idempotency checks).
    #[must_use]
    pub fn request_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.u64(self.sequence);
        enc.bytes(&self.evaluated_at_ns.0.to_be_bytes());
        enc.digest(self.source_custody_root);
        match self.source_lineage_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.text(self.lane.as_str());
        enc.u8(self.tier.tag());
        enc.u32(self.source_width);
        enc.u32(self.source_height);
        enc.text(self.source_format.as_str());
        enc.digest(self.source_pixel_sha256);
        enc.u64(self.privacy_masks.len() as u64);
        for m in &self.privacy_masks {
            enc.u32(m.x);
            enc.u32(m.y);
            enc.u32(m.width);
            enc.u32(m.height);
        }
        enc.u8(self.mask_fill_value);
        match self.crop {
            Some(c) => {
                enc.bool(true);
                enc.u32(c.x);
                enc.u32(c.y);
                enc.u32(c.width);
                enc.u32(c.height);
            }
            None => enc.bool(false),
        }
        enc.u32(self.target_width);
        enc.u32(self.target_height);
        enc.text(self.output_format.as_str());
        enc.u8(self.quality);
        enc.bool(self.audio_attached);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Canonical, derived-only rendition receipt emitted on every successful encode (`FSS-055`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenditionReceipt {
    /// Per-lease sequence ordinal.
    pub sequence: u64,
    /// Bound stream identifier.
    pub stream_id: u64,
    /// Pinned lease generation.
    pub leased_generation: Generation,
    /// Acting principal.
    pub principal: String,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned `RenditionPolicy::policy_digest()`.
    pub policy_digest: ContentDigest,
    /// Pinned `privacy_policy_digest`.
    pub privacy_policy_digest: ContentDigest,
    /// Compile-time source-bound encoder generation identity ([`crate::encoder_identity`]).
    pub encoder_identity: ContentDigest,
    /// Frozen encoder profile string.
    pub encoder_profile: &'static str,
    /// Frozen work model identity string.
    pub work_model: &'static str,
    /// Frozen integer numeric policy identity.
    pub numeric_policy: &'static str,
    /// Evaluation timestamp (`ns`).
    pub evaluated_at_ns: TimestampNs,
    /// Immutable source custody root digest.
    pub source_custody_root: ContentDigest,
    /// Optional upstream decode lineage digest.
    pub source_lineage_digest: Option<ContentDigest>,
    /// Original unmasked input pixel digest.
    pub source_pixel_sha256: ContentDigest,
    /// Exact pre-encode transformed pixel digest (after masking, crop, resize, color conversion).
    pub prepared_pixel_sha256: ContentDigest,
    /// Exact pre-encode luma digest (for caller/decoder round-trip differential verification).
    pub pre_encode_luma_sha256: ContentDigest,
    /// Exact SHA-256 of the complete emitted JPEG bytes.
    pub encoded_jpeg_sha256: ContentDigest,
    /// Canonical `EncodeReceipt::digest()` from `fss-codec-jpeg-encode`.
    pub codec_receipt_digest: ContentDigest,
    /// Target rendition tier.
    pub tier: RenditionTier,
    /// Effective output dimensions `[width, height]`.
    pub output_dimensions: [u32; 2],
    /// Output channel layout.
    pub output_format: PixelFormat,
    /// Effective JPEG quality applied (`policy.min_quality..=policy.max_quality`).
    pub effective_quality: u8,
    /// Complete encoded JPEG byte length.
    pub output_bytes: usize,
    /// Count of privacy masks applied prior to resampling/DCT (`INV-054`).
    pub privacy_masks_applied: u32,
    /// Total masked pixel count painted before resampling/DCT.
    pub masked_pixels_painted: u64,
    /// Deterministic work units charged by [`crate::encode_jpeg`].
    pub encode_work_units: u64,
    /// Active `FSS-121` pressure rung at rendition time.
    pub pressure_rung: MediaDegradationRung,
    /// Canonical `ResourcePressure`.
    pub resource_pressure: ResourcePressure,
    /// Orthogonal `KnowledgeState`.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal `ProvenanceClass` (always `Derived`).
    pub provenance_class: ProvenanceClass,
    /// Orthogonal `Completeness`.
    pub completeness: Completeness,
    /// Whether this receipt was served from idempotent duplicate replay.
    pub replayed_idempotent: bool,
}

impl RenditionReceipt {
    /// INV-010: a rendition/transcode is ALWAYS derived state, NEVER source evidence custody.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// INV-010: a rendition receipt NEVER grants publication or effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// INV-005: a rendition receipt NEVER certifies physical absence.
    #[must_use]
    pub const fn certifies_physical_absence(&self) -> bool {
        false
    }

    /// Lossy baseline JPEG encoding NEVER certifies exact pixel preservation of a privacy mask boundary.
    #[must_use]
    pub const fn lossy_mask_boundary_certified(&self) -> bool {
        false
    }

    /// INV-008: audio is never encoded into this rendition.
    #[must_use]
    pub const fn audio_off_verified(&self) -> bool {
        true
    }

    /// Canonical domain-separated SHA-256 digest of this rendition receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(RENDITION_RECEIPT_DOMAIN);
        enc.u64(self.sequence);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.get());
        enc.text(&self.principal);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.policy_digest);
        enc.digest(self.privacy_policy_digest);
        enc.digest(self.encoder_identity);
        enc.text(self.encoder_profile);
        enc.text(self.work_model);
        enc.text(self.numeric_policy);
        enc.bytes(&self.evaluated_at_ns.0.to_be_bytes());
        enc.digest(self.source_custody_root);
        match self.source_lineage_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.digest(self.source_pixel_sha256);
        enc.digest(self.prepared_pixel_sha256);
        enc.digest(self.pre_encode_luma_sha256);
        enc.digest(self.encoded_jpeg_sha256);
        enc.digest(self.codec_receipt_digest);
        enc.u8(self.tier.tag());
        enc.u32(self.output_dimensions[0]);
        enc.u32(self.output_dimensions[1]);
        enc.text(self.output_format.as_str());
        enc.u8(self.effective_quality);
        enc.u64(self.output_bytes as u64);
        enc.u32(self.privacy_masks_applied);
        enc.u64(self.masked_pixels_painted);
        enc.u64(self.encode_work_units);
        enc.u8(self.pressure_rung.level());
        enc.text(self.resource_pressure.as_str());
        enc.text(self.knowledge_state.as_str());
        enc.text(self.provenance_class.as_str());
        enc.text(self.completeness.as_str());
        enc.bool(self.replayed_idempotent);
        enc.bool(self.may_claim_source_evidence());
        enc.bool(self.grants_effect_authority());
        enc.bool(self.certifies_physical_absence());
        enc.bool(self.lossy_mask_boundary_certified());
        enc.bool(self.audio_off_verified());
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free, media-free single-line JSONL record for structured E2E transcripts.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro: &str) -> String {
        format!(
            "{{\"schema\":\"{}\",\"scenario\":{},\"sequence\":{},\"streamId\":{},\"leasedGeneration\":{},\"principal\":{},\"policyDigest\":\"{}\",\"evaluatedAtNs\":{},\"tier\":\"{}\",\"outputWidth\":{},\"outputHeight\":{},\"outputFormat\":\"{}\",\"effectiveQuality\":{},\"outputBytes\":{},\"privacyMasksApplied\":{},\"encodeWorkUnits\":{},\"pressureRung\":\"{}\",\"resourcePressure\":\"{}\",\"knowledgeState\":\"{}\",\"provenanceClass\":\"{}\",\"completeness\":\"{}\",\"replayedIdempotent\":{},\"audioOffVerified\":true,\"lossyMaskBoundaryCertified\":false,\"mayClaimSourceEvidence\":false,\"grantsEffectAuthority\":false,\"certifiesPhysicalAbsence\":false,\"receiptDigest\":\"{}\",\"repro\":{}}}",
            RENDITION_RECEIPT_DOMAIN,
            json_escape(scenario),
            self.sequence,
            self.stream_id,
            self.leased_generation.get(),
            json_escape(&self.principal),
            self.policy_digest.to_text(),
            self.evaluated_at_ns.0,
            self.tier.as_str(),
            self.output_dimensions[0],
            self.output_dimensions[1],
            self.output_format.as_str(),
            self.effective_quality,
            self.output_bytes,
            self.privacy_masks_applied,
            self.encode_work_units,
            self.pressure_rung.as_str(),
            self.resource_pressure.as_str(),
            self.knowledge_state.as_str(),
            self.provenance_class.as_str(),
            self.completeness.as_str(),
            self.replayed_idempotent,
            self.receipt_digest().to_text(),
            json_escape(repro),
        )
    }
}

/// Complete bounded rendition artifact pairing immutable JPEG bytes, pre-encode luma reference, and receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenditionOutput {
    /// Complete baseline JPEG bytes (SOI..=EOI; zero partial bytes ever exposed on error).
    pub jpeg_bytes: Vec<u8>,
    /// Deterministic pre-encode luma plane for pure-Rust decoder differential verification.
    pub pre_encode_luma: Vec<u8>,
    /// Canonical derived-only rendition receipt.
    pub receipt: RenditionReceipt,
}

/// Sealed terminal drain/audit proof for one rendition session (`FSS-055`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenditionDrainAudit {
    /// Bound stream identifier.
    pub stream_id: u64,
    /// Pinned lease generation.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned contract basis digest.
    pub contract_basis_digest: ContentDigest,
    /// Terminal state (`Drained` or `Cancelled`).
    pub terminal_state: RenditionEngineState,
    /// Active pressure rung at drain time.
    pub final_pressure_rung: MediaDegradationRung,
    /// Total frames encoded (excluding idempotent replays).
    pub frames_encoded: u64,
    /// Total idempotent duplicate replays served.
    pub idempotent_replays: u64,
    /// Total optional renditions refused under `FSS-121` pressure.
    pub pressure_refusals: u64,
    /// Total cumulative encoded output bytes produced.
    pub total_output_bytes: u64,
    /// Total cumulative deterministic encoder work units charged.
    pub total_work_units: u64,
    /// Last committed sequence ordinal (`0` if none).
    pub last_sequence: u64,
    /// Last committed receipt digest (`None` if none).
    pub last_receipt_digest: Option<ContentDigest>,
    /// Mandatory INV-008 audio hard-off verification flag.
    pub audio_off_verified: bool,
}

impl RenditionDrainAudit {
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

    /// Canonical domain-separated SHA-256 digest of this drain audit.
    #[must_use]
    pub fn audit_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(RENDITION_DRAIN_AUDIT_DOMAIN);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.get());
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u8(self.terminal_state.tag());
        enc.u8(self.final_pressure_rung.level());
        enc.u64(self.frames_encoded);
        enc.u64(self.idempotent_replays);
        enc.u64(self.pressure_refusals);
        enc.u64(self.total_output_bytes);
        enc.u64(self.total_work_units);
        enc.u64(self.last_sequence);
        match self.last_receipt_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.bool(self.audio_off_verified);
        enc.bool(self.may_claim_source_evidence());
        enc.bool(self.grants_effect_authority());
        ContentDigest::sha256(&enc.finish())
    }
}

/// Self-authenticating crash/restart checkpoint preserving sequence, clock, and cumulative budgets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenditionCheckpoint {
    /// Bound stream identifier.
    pub stream_id: u64,
    /// Pinned lease generation.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned contract basis digest.
    pub contract_basis_digest: ContentDigest,
    /// Engine lifecycle state.
    pub state: RenditionEngineState,
    /// Active pressure rung.
    pub active_pressure_rung: MediaDegradationRung,
    /// Last committed sequence.
    pub last_sequence: u64,
    /// Last monotonic evaluation timestamp.
    pub last_evaluated_ns: Option<TimestampNs>,
    /// Cumulative frames encoded.
    pub frames_encoded: u64,
    /// Cumulative idempotent replays.
    pub idempotent_replays: u64,
    /// Cumulative pressure refusals.
    pub pressure_refusals: u64,
    /// Cumulative output bytes produced.
    pub total_output_bytes: u64,
    /// Cumulative work units consumed.
    pub total_work_units: u64,
    /// Last committed receipt digest.
    pub last_receipt_digest: Option<ContentDigest>,
    /// Self-authenticating SHA-256 integrity digest.
    pub integrity_digest: ContentDigest,
}

impl RenditionCheckpoint {
    fn compute_integrity_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(RENDITION_DRAIN_AUDIT_DOMAIN);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.get());
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u8(self.state.tag());
        enc.u8(self.active_pressure_rung.level());
        enc.u64(self.last_sequence);
        match self.last_evaluated_ns {
            Some(ts) => {
                enc.bool(true);
                enc.bytes(&ts.0.to_be_bytes());
            }
            None => enc.bool(false),
        }
        enc.u64(self.frames_encoded);
        enc.u64(self.idempotent_replays);
        enc.u64(self.pressure_refusals);
        enc.u64(self.total_output_bytes);
        enc.u64(self.total_work_units);
        match self.last_receipt_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        ContentDigest::sha256(&enc.finish())
    }
}

/// Deterministic integer luma error metrics `(mae_milli, max_abs_err)` for decoder round-trip checks.
#[must_use]
pub fn luma_error_metrics(expected: &[u8], actual: &[u8]) -> (u64, u8) {
    if expected.is_empty() || expected.len() != actual.len() {
        return (u64::MAX, u8::MAX);
    }
    let mut sum_abs = 0u64;
    let mut max_err = 0u8;
    for (&a, &b) in expected.iter().zip(actual.iter()) {
        let diff = a.abs_diff(b);
        sum_abs = sum_abs.saturating_add(u64::from(diff));
        if diff > max_err {
            max_err = diff;
        }
    }
    let mae_milli = sum_abs.saturating_mul(1_000) / (expected.len() as u64);
    (mae_milli, max_err)
}

/// Deterministic, generation-leased pure-Rust encode/rendition kernel engine (`FSS-055`).
pub struct RenditionEngine {
    policy: RenditionPolicy,
    policy_digest: ContentDigest,
    pressure_policy: MediaPressureLadderPolicy,
    stream_id: u64,
    leased_generation: Generation,
    contract_basis_digest: ContentDigest,
    state: RenditionEngineState,
    active_pressure_rung: MediaDegradationRung,
    last_sequence: u64,
    last_evaluated_ns: Option<TimestampNs>,
    frames_encoded: u64,
    idempotent_replays: u64,
    pressure_refusals: u64,
    total_output_bytes: u64,
    total_work_units: u64,
    last_receipt_digest: Option<ContentDigest>,
    idempotency_cache: BTreeMap<u64, (ContentDigest, RenditionOutput)>,
    idempotency_order: VecDeque<u64>,
}

impl fmt::Debug for RenditionEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RenditionEngine")
            .field("stream_id", &self.stream_id)
            .field("state", &self.state)
            .field("active_pressure_rung", &self.active_pressure_rung)
            .field("frames_encoded", &self.frames_encoded)
            .finish_non_exhaustive()
    }
}

impl RenditionEngine {
    /// Creates a validated, generation-leased rendition engine.
    ///
    /// # Errors
    /// Fails closed on invalid policy, unauthorized caller, lab digest, or zero stream ID.
    pub fn new(
        policy: RenditionPolicy,
        mjpeg_contract: &MediaKernelContract,
        pressure_policy: MediaPressureLadderPolicy,
        stream_id: u64,
        authority: &RenditionAuthority,
    ) -> Result<Self, RenditionError> {
        policy.validate(mjpeg_contract, &pressure_policy)?;
        authority.validate_for(false)?;
        if stream_id == 0 {
            return Err(RenditionError::InvalidPolicy { field: "stream_id" });
        }
        if authority.privacy_policy_digest != policy.privacy_policy_digest {
            return Err(RenditionError::IncompatibleContract {
                field: "privacy_policy_digest",
            });
        }
        let policy_digest = policy.policy_digest();
        Ok(Self {
            policy,
            policy_digest,
            pressure_policy,
            stream_id,
            leased_generation: authority.current_generation,
            contract_basis_digest: authority.contract_basis_digest,
            state: RenditionEngineState::Active,
            active_pressure_rung: MediaDegradationRung::Rung0Nominal,
            last_sequence: 0,
            last_evaluated_ns: None,
            frames_encoded: 0,
            idempotent_replays: 0,
            pressure_refusals: 0,
            total_output_bytes: 0,
            total_work_units: 0,
            last_receipt_digest: None,
            idempotency_cache: BTreeMap::new(),
            idempotency_order: VecDeque::new(),
        })
    }

    /// Exports a self-authenticating crash/restart checkpoint.
    #[must_use]
    pub fn export_checkpoint(&self) -> RenditionCheckpoint {
        let mut cp = RenditionCheckpoint {
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.contract_basis_digest,
            state: self.state,
            active_pressure_rung: self.active_pressure_rung,
            last_sequence: self.last_sequence,
            last_evaluated_ns: self.last_evaluated_ns,
            frames_encoded: self.frames_encoded,
            idempotent_replays: self.idempotent_replays,
            pressure_refusals: self.pressure_refusals,
            total_output_bytes: self.total_output_bytes,
            total_work_units: self.total_work_units,
            last_receipt_digest: self.last_receipt_digest,
            integrity_digest: ContentDigest::sha256(b""),
        };
        cp.integrity_digest = cp.compute_integrity_digest();
        cp
    }

    /// Restores a rendition engine deterministically from a verified [`RenditionCheckpoint`].
    ///
    /// # Errors
    /// Fails closed on tampered checkpoint, contract/generation drift, or unauthorized caller.
    pub fn restore_from_checkpoint(
        policy: RenditionPolicy,
        mjpeg_contract: &MediaKernelContract,
        pressure_policy: MediaPressureLadderPolicy,
        authority: &RenditionAuthority,
        checkpoint: &RenditionCheckpoint,
    ) -> Result<Self, RenditionError> {
        policy.validate(mjpeg_contract, &pressure_policy)?;
        authority.validate_for(false)?;
        if checkpoint.integrity_digest != checkpoint.compute_integrity_digest() {
            return Err(RenditionError::CorruptCheckpoint);
        }
        let expected_policy_digest = policy.policy_digest();
        if checkpoint.policy_digest != expected_policy_digest {
            return Err(RenditionError::IncompatibleContract {
                field: "policy_digest",
            });
        }
        if checkpoint.contract_basis_digest != authority.contract_basis_digest {
            return Err(RenditionError::IncompatibleContract {
                field: "contract_basis_digest",
            });
        }
        if authority.privacy_policy_digest != policy.privacy_policy_digest {
            return Err(RenditionError::IncompatibleContract {
                field: "privacy_policy_digest",
            });
        }
        if checkpoint.leased_generation != authority.current_generation {
            return Err(RenditionError::StaleGeneration {
                leased: checkpoint.leased_generation,
                current: authority.current_generation,
            });
        }
        if checkpoint.stream_id == 0
            || checkpoint.frames_encoded > policy.max_frames_per_lease
            || checkpoint.total_work_units > policy.max_total_work_units
            || checkpoint.frames_encoded != checkpoint.last_sequence
            || checkpoint.last_evaluated_ns.is_some_and(|ts| ts.0 < 0)
            || checkpoint
                .last_receipt_digest
                .is_some_and(|d| d.is_laboratory() || d.bytes() == [0u8; 32])
            || (checkpoint.last_sequence > 0
                && (checkpoint.last_evaluated_ns.is_none()
                    || checkpoint.last_receipt_digest.is_none()))
            || (checkpoint.last_sequence == 0
                && (checkpoint.last_evaluated_ns.is_some()
                    || checkpoint.last_receipt_digest.is_some()
                    || checkpoint.idempotent_replays > 0
                    || checkpoint.total_output_bytes > 0
                    || checkpoint.total_work_units > 0))
        {
            return Err(RenditionError::CorruptCheckpoint);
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
            last_sequence: checkpoint.last_sequence,
            last_evaluated_ns: checkpoint.last_evaluated_ns,
            frames_encoded: checkpoint.frames_encoded,
            idempotent_replays: checkpoint.idempotent_replays,
            pressure_refusals: checkpoint.pressure_refusals,
            total_output_bytes: checkpoint.total_output_bytes,
            total_work_units: checkpoint.total_work_units,
            last_receipt_digest: checkpoint.last_receipt_digest,
            idempotency_cache: BTreeMap::new(),
            idempotency_order: VecDeque::new(),
        })
    }

    /// Current engine lifecycle state.
    #[must_use]
    pub const fn state(&self) -> RenditionEngineState {
        self.state
    }

    /// Remaining deterministic encoder work units under this lease.
    #[must_use]
    pub const fn remaining_work_units(&self) -> u64 {
        self.policy
            .max_total_work_units
            .saturating_sub(self.total_work_units)
    }

    fn verify_gates(
        &self,
        authority: &RenditionAuthority,
        require_admin: bool,
        allow_cancelled: bool,
    ) -> Result<(), RenditionError> {
        authority.validate_for(require_admin)?;
        if authority.contract_basis_digest != self.contract_basis_digest {
            return Err(RenditionError::IncompatibleContract {
                field: "contract_basis_digest",
            });
        }
        if authority.privacy_policy_digest != self.policy.privacy_policy_digest {
            return Err(RenditionError::IncompatibleContract {
                field: "privacy_policy_digest",
            });
        }
        if authority.current_generation != self.leased_generation {
            return Err(RenditionError::StaleGeneration {
                leased: self.leased_generation,
                current: authority.current_generation,
            });
        }
        match self.state {
            RenditionEngineState::Active => Ok(()),
            RenditionEngineState::Cancelled if allow_cancelled => Ok(()),
            RenditionEngineState::Cancelled => Err(RenditionError::Cancelled),
            RenditionEngineState::Drained => Err(RenditionError::AlreadyDrained),
            RenditionEngineState::Quarantined => Err(RenditionError::Quarantined),
            RenditionEngineState::Indeterminate => Err(RenditionError::Indeterminate),
        }
    }

    /// Updates active `FSS-121` pressure rung governing optional rendition admission & resolution scaling.
    ///
    /// # Errors
    /// Fails closed on unauthorized, stale generation, or non-active state.
    pub fn apply_pressure_rung(
        &mut self,
        rung: MediaDegradationRung,
        authority: &RenditionAuthority,
    ) -> Result<(), RenditionError> {
        self.verify_gates(authority, false, false)?;
        self.active_pressure_rung = rung;
        Ok(())
    }

    /// Executes the deterministic pure-Rust mask -> crop -> Q16 resize -> color convert -> baseline
    /// JPEG encode pipeline. Failures emit zero partial JPEG bytes and never mutate committed state.
    ///
    /// # Errors
    /// Returns typed [`RenditionError`].
    pub fn render_jpeg(
        &mut self,
        authority: &RenditionAuthority,
        request: &RenditionRequest<'_>,
        is_cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<RenditionOutput, RenditionError> {
        self.verify_gates(authority, false, false)?;
        if is_cancelled() {
            self.state = RenditionEngineState::Cancelled;
            return Err(RenditionError::Cancelled);
        }

        if request.source_custody_root.is_laboratory()
            || request.source_pixel_sha256.is_laboratory()
            || request
                .source_lineage_digest
                .is_some_and(ContentDigest::is_laboratory)
        {
            return Err(RenditionError::LaboratoryDigestRefused);
        }
        if request.audio_attached {
            return Err(RenditionError::AudioProhibited);
        }
        if request.source_custody_root.bytes() == [0u8; 32] {
            return Err(RenditionError::MalformedInput {
                field: "source_custody_root",
            });
        }
        if request
            .source_lineage_digest
            .is_some_and(|d| d.bytes() == [0u8; 32])
        {
            return Err(RenditionError::MalformedInput {
                field: "source_lineage_digest",
            });
        }
        if request.sequence == 0 {
            return Err(RenditionError::MalformedInput { field: "sequence" });
        }
        if request.evaluated_at_ns.0 < 0 {
            return Err(RenditionError::MalformedInput {
                field: "evaluated_at_ns",
            });
        }
        if request.privacy_masks.len() > MAX_PRIVACY_MASK_RECTS {
            return Err(RenditionError::MalformedInput {
                field: "privacy_masks",
            });
        }
        if request.source_width == 0
            || request.source_height == 0
            || request.source_width > self.policy.encode_limits.maximum_dimension
            || request.source_height > self.policy.encode_limits.maximum_dimension
            || request.target_width == 0
            || request.target_height == 0
            || request.target_width > self.policy.encode_limits.maximum_dimension
            || request.target_height > self.policy.encode_limits.maximum_dimension
        {
            return Err(RenditionError::MalformedInput {
                field: "dimensions",
            });
        }
        if request.source_format == PixelFormat::Grayscale
            && request.output_format == PixelFormat::Rgb
        {
            return Err(RenditionError::MalformedInput {
                field: "output_format",
            });
        }
        if request.quality < self.policy.min_quality || request.quality > self.policy.max_quality {
            return Err(RenditionError::MalformedInput { field: "quality" });
        }

        let src_w = request.source_width as usize;
        let src_h = request.source_height as usize;
        let src_channels: usize = match request.source_format {
            PixelFormat::Grayscale => 1,
            PixelFormat::Rgb => 3,
        };
        let src_pixels_count = src_w
            .checked_mul(src_h)
            .ok_or(RenditionError::MalformedInput {
                field: "dimensions",
            })?;
        if src_pixels_count > self.policy.encode_limits.maximum_pixels {
            return Err(RenditionError::BudgetOrLimitExhausted {
                detail: "maximum_pixels",
            });
        }
        let expected_src_bytes =
            src_pixels_count
                .checked_mul(src_channels)
                .ok_or(RenditionError::MalformedInput {
                    field: "source_pixels",
                })?;
        if request.source_pixels.len() != expected_src_bytes {
            return Err(RenditionError::MalformedInput {
                field: "source_pixels",
            });
        }
        // Verify source pixels against the pinned digest BEFORE checking idempotent replay so
        // tampered or empty source_pixels can never piggyback on a cached sequence digest.
        if request.source_pixel_sha256.algorithm() != DigestAlgorithm::Sha256
            || request.source_pixel_sha256.bytes() == [0u8; 32]
            || ContentDigest::sha256(request.source_pixels) != request.source_pixel_sha256
        {
            return Err(RenditionError::SourceDigestMismatch);
        }

        let req_digest = request.request_digest();

        // Exact idempotent replay vs conflict check.
        if let Some((cached_digest, cached_out)) = self.idempotency_cache.get(&request.sequence) {
            if *cached_digest == req_digest {
                self.idempotent_replays = self.idempotent_replays.saturating_add(1);
                let mut replayed = cached_out.clone();
                replayed.receipt.replayed_idempotent = true;
                return Ok(replayed);
            }
            return Err(RenditionError::IdempotencyConflict {
                sequence: request.sequence,
            });
        }

        let expected_seq =
            self.last_sequence
                .checked_add(1)
                .ok_or(RenditionError::BudgetOrLimitExhausted {
                    detail: "sequence_exhausted",
                })?;
        if request.sequence != expected_seq {
            return Err(RenditionError::OutOfOrderSequence {
                expected: expected_seq,
                observed: request.sequence,
            });
        }
        if let Some(prev_ts) = self.last_evaluated_ns
            && request.evaluated_at_ns < prev_ts
        {
            return Err(RenditionError::ClockRegression {
                previous: prev_ts,
                observed: request.evaluated_at_ns,
            });
        }
        if self.frames_encoded >= self.policy.max_frames_per_lease {
            return Err(RenditionError::BudgetOrLimitExhausted {
                detail: "max_frames_per_lease",
            });
        }

        // Pre-validate all privacy mask rectangles and optional crop BEFORE evaluating pressure
        // admission or cloning source pixels so malformed geometry never inflates pressure_refusals
        // or allocates image buffers.
        for rect in &request.privacy_masks {
            if rect.width == 0 || rect.height == 0 {
                return Err(RenditionError::MalformedInput {
                    field: "privacy_masks",
                });
            }
            let x_end = rect
                .x
                .checked_add(rect.width)
                .ok_or(RenditionError::MalformedInput {
                    field: "privacy_masks",
                })?;
            let y_end = rect
                .y
                .checked_add(rect.height)
                .ok_or(RenditionError::MalformedInput {
                    field: "privacy_masks",
                })?;
            if x_end > request.source_width || y_end > request.source_height {
                return Err(RenditionError::MalformedInput {
                    field: "privacy_masks",
                });
            }
        }
        if let Some(crop) = request.crop {
            if crop.width == 0 || crop.height == 0 {
                return Err(RenditionError::MalformedInput { field: "crop" });
            }
            let x_end = crop
                .x
                .checked_add(crop.width)
                .ok_or(RenditionError::MalformedInput { field: "crop" })?;
            let y_end = crop
                .y
                .checked_add(crop.height)
                .ok_or(RenditionError::MalformedInput { field: "crop" })?;
            if x_end > request.source_width || y_end > request.source_height {
                return Err(RenditionError::MalformedInput { field: "crop" });
            }
        }

        // Enforce FSS-121 registered pressure ladder.
        let work_class = match (request.lane, request.tier) {
            (MediaSchedulingLane::Incident, _) => MediaWorkClass::ActiveIncidentVerification,
            (_, RenditionTier::EvidenceThumbnail | RenditionTier::LiveProxyLow) => {
                MediaWorkClass::OptionalUiThumbnail
            }
            (_, RenditionTier::LiveProxyBalanced) => MediaWorkClass::RoutineAnalysisSampling,
            (_, RenditionTier::HighDetailStill) => MediaWorkClass::ExpensiveSemanticRefinement,
        };
        let mut pressure_res_scale_bps = MEDIA_PRESSURE_BPS_DENOMINATOR;
        match evaluate_work_admission(
            &self.pressure_policy,
            self.active_pressure_rung,
            request.lane,
            work_class,
        ) {
            WorkAdmissionDecision::RejectUnderPressure { governing_rung, .. }
            | WorkAdmissionDecision::DeferPreservingLocalSpool { governing_rung } => {
                self.pressure_refusals = self.pressure_refusals.saturating_add(1);
                return Err(RenditionError::RejectedUnderPressure {
                    rung: governing_rung,
                });
            }
            WorkAdmissionDecision::AdmitDegraded {
                effective_resolution_bps,
                ..
            } => {
                pressure_res_scale_bps = effective_resolution_bps;
            }
            WorkAdmissionDecision::AdmitFullFidelity
            | WorkAdmissionDecision::MustAdmitProtected { .. } => {}
        }

        let (tier_max_w, tier_max_h, _) = request.tier.default_spec();
        let clamped_w = request.target_width.min(tier_max_w);
        let clamped_h = request.target_height.min(tier_max_h);
        let eff_w = scale_dim_bps(clamped_w, pressure_res_scale_bps).max(1);
        let eff_h = scale_dim_bps(clamped_h, pressure_res_scale_bps).max(1);
        let eff_w_usize = eff_w as usize;
        let eff_h_usize = eff_h as usize;
        if eff_w_usize.saturating_mul(eff_h_usize) > self.policy.encode_limits.maximum_pixels {
            return Err(RenditionError::BudgetOrLimitExhausted {
                detail: "target_pixels",
            });
        }

        // Stage 1: Apply INV-054 privacy masks in source coordinates BEFORE crop/resize/DCT.
        let mut working = request.source_pixels.to_vec();
        let mut masked_pixels_painted = 0u64;
        for rect in &request.privacy_masks {
            let x_end = rect.x + rect.width;
            let y_end = rect.y + rect.height;
            for row in (rect.y as usize)..(y_end as usize) {
                for col in (rect.x as usize)..(x_end as usize) {
                    let base = (row * src_w + col) * src_channels;
                    for ch in 0..src_channels {
                        working[base + ch] = request.mask_fill_value;
                    }
                    masked_pixels_painted = masked_pixels_painted.saturating_add(1);
                }
            }
        }

        // Stage 2: Checked integer ROI crop.
        let (cropped, crop_w, crop_h) = if let Some(crop) = request.crop {
            let y_end = crop.y + crop.height;
            let cw = crop.width as usize;
            let ch = crop.height as usize;
            let mut out = Vec::with_capacity(cw * ch * src_channels);
            for row in (crop.y as usize)..(y_end as usize) {
                let start = (row * src_w + crop.x as usize) * src_channels;
                let end = start + cw * src_channels;
                out.extend_from_slice(&working[start..end]);
            }
            (out, cw, ch)
        } else {
            (working, src_w, src_h)
        };

        // Stage 3: Deterministic Q16 bilinear resize & BT.601 integer RGB-to-luma conversion.
        let (prepared_pixels, pre_encode_luma) =
            match (request.source_format, request.output_format) {
                (PixelFormat::Grayscale, PixelFormat::Grayscale) => {
                    let resized =
                        resize_bilinear_plane(&cropped, crop_w, crop_h, eff_w_usize, eff_h_usize);
                    (resized.clone(), resized)
                }
                (PixelFormat::Rgb, PixelFormat::Grayscale) => {
                    let luma = bt601_rgb_to_luma(&cropped);
                    let resized =
                        resize_bilinear_plane(&luma, crop_w, crop_h, eff_w_usize, eff_h_usize);
                    (resized.clone(), resized)
                }
                (PixelFormat::Rgb, PixelFormat::Rgb) => {
                    let resized_rgb =
                        resize_bilinear_rgb(&cropped, crop_w, crop_h, eff_w_usize, eff_h_usize);
                    let luma = bt601_rgb_to_luma(&resized_rgb);
                    (resized_rgb, luma)
                }
                (PixelFormat::Grayscale, PixelFormat::Rgb) => {
                    return Err(RenditionError::MalformedInput {
                        field: "output_format",
                    });
                }
            };

        let prepared_pixel_sha256 = ContentDigest::sha256(&prepared_pixels);
        let pre_encode_luma_sha256 = ContentDigest::sha256(&pre_encode_luma);

        // Stage 5: Real pure-Rust baseline JPEG encoding via fss-codec-jpeg-encode!
        let remaining_work = self.remaining_work_units();
        let mut budget = EncodeBudget::with_cancellation_probe(remaining_work, is_cancelled);
        let encode_cfg = EncodeConfig {
            quality: request.quality,
            format: request.output_format,
        };
        let encoded: EncodedJpeg = match encode_jpeg(
            eff_w,
            eff_h,
            &prepared_pixels,
            prepared_pixel_sha256.bytes(),
            encode_cfg,
            &self.policy.encode_limits,
            &mut budget,
        ) {
            Ok(encoded) => encoded,
            Err(err) => {
                self.total_work_units = self.total_work_units.saturating_add(budget.used());
                return Err(match err {
                    EncodeError::Cancelled => {
                        self.state = RenditionEngineState::Cancelled;
                        RenditionError::Cancelled
                    }
                    EncodeError::BudgetExhausted => RenditionError::BudgetOrLimitExhausted {
                        detail: "encode_work_budget",
                    },
                    EncodeError::Limit | EncodeError::Allocation => {
                        RenditionError::BudgetOrLimitExhausted {
                            detail: "encode_output_limit",
                        }
                    }
                    EncodeError::InvalidConfiguration
                    | EncodeError::InvalidPixels
                    | EncodeError::CoefficientRange => {
                        RenditionError::MalformedInput { field: "encode" }
                    }
                    EncodeError::SourceMismatch => RenditionError::SourceDigestMismatch,
                });
            }
        };

        let codec_receipt = encoded.receipt();
        let jpeg_bytes = encoded.into_bytes();
        let encoded_jpeg_sha256 =
            ContentDigest::new(DigestAlgorithm::Sha256, codec_receipt.encoded_sha256);

        self.last_sequence = request.sequence;
        self.last_evaluated_ns = Some(request.evaluated_at_ns);
        self.frames_encoded = self.frames_encoded.saturating_add(1);
        self.total_output_bytes = self
            .total_output_bytes
            .saturating_add(jpeg_bytes.len() as u64);
        self.total_work_units = self
            .total_work_units
            .saturating_add(codec_receipt.work_units);

        let (knowledge_state, completeness) =
            if self.active_pressure_rung == MediaDegradationRung::Rung6MarkObservabilityDegraded {
                (KnowledgeState::NotObservable, Completeness::Partial)
            } else if pressure_res_scale_bps < MEDIA_PRESSURE_BPS_DENOMINATOR {
                (KnowledgeState::Estimated, Completeness::Partial)
            } else {
                (KnowledgeState::Estimated, Completeness::Complete)
            };

        let receipt = RenditionReceipt {
            sequence: request.sequence,
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            principal: authority.principal.clone(),
            contract_basis_digest: self.contract_basis_digest,
            policy_digest: self.policy_digest,
            privacy_policy_digest: self.policy.privacy_policy_digest,
            encoder_identity: ContentDigest::new(DigestAlgorithm::Sha256, encoder_identity()),
            encoder_profile: ENCODER_PROFILE,
            work_model: ENCODE_WORK_MODEL,
            numeric_policy: RENDITION_NUMERIC_POLICY,
            evaluated_at_ns: request.evaluated_at_ns,
            source_custody_root: request.source_custody_root,
            source_lineage_digest: request.source_lineage_digest,
            source_pixel_sha256: request.source_pixel_sha256,
            prepared_pixel_sha256,
            pre_encode_luma_sha256,
            encoded_jpeg_sha256,
            codec_receipt_digest: codec_receipt.digest(),
            tier: request.tier,
            output_dimensions: [eff_w, eff_h],
            output_format: request.output_format,
            effective_quality: request.quality,
            output_bytes: jpeg_bytes.len(),
            privacy_masks_applied: request.privacy_masks.len() as u32,
            masked_pixels_painted,
            encode_work_units: codec_receipt.work_units,
            pressure_rung: self.active_pressure_rung,
            resource_pressure: self.active_pressure_rung.resource_pressure(),
            knowledge_state,
            provenance_class: ProvenanceClass::Derived,
            completeness,
            replayed_idempotent: false,
        };
        self.last_receipt_digest = Some(receipt.receipt_digest());

        let output = RenditionOutput {
            jpeg_bytes,
            pre_encode_luma,
            receipt,
        };

        if self.idempotency_cache.len() >= MAX_RENDITION_IDEMPOTENCY_CACHE
            && let Some(oldest) = self.idempotency_order.pop_front()
        {
            self.idempotency_cache.remove(&oldest);
        }
        self.idempotency_order.push_back(request.sequence);
        self.idempotency_cache
            .insert(request.sequence, (req_digest, output.clone()));

        Ok(output)
    }

    /// Permanently fences the engine fail-closed (`Quarantined`). Requires `CAP_ADMIN`.
    ///
    /// # Errors
    /// Fails closed on unauthorized or stale generation.
    pub fn quarantine(&mut self, authority: &RenditionAuthority) -> Result<(), RenditionError> {
        authority.validate_for(true)?;
        if authority.contract_basis_digest != self.contract_basis_digest {
            return Err(RenditionError::IncompatibleContract {
                field: "contract_basis_digest",
            });
        }
        if authority.privacy_policy_digest != self.policy.privacy_policy_digest {
            return Err(RenditionError::IncompatibleContract {
                field: "privacy_policy_digest",
            });
        }
        if authority.current_generation != self.leased_generation {
            return Err(RenditionError::StaleGeneration {
                leased: self.leased_generation,
                current: authority.current_generation,
            });
        }
        self.state = RenditionEngineState::Quarantined;
        Ok(())
    }

    /// Marks the engine `Indeterminate` pending explicit reconciliation. Requires `CAP_ADMIN`.
    ///
    /// # Errors
    /// Fails closed if already quarantined or unauthorized.
    pub fn mark_indeterminate(
        &mut self,
        authority: &RenditionAuthority,
    ) -> Result<(), RenditionError> {
        authority.validate_for(true)?;
        if authority.contract_basis_digest != self.contract_basis_digest {
            return Err(RenditionError::IncompatibleContract {
                field: "contract_basis_digest",
            });
        }
        if authority.privacy_policy_digest != self.policy.privacy_policy_digest {
            return Err(RenditionError::IncompatibleContract {
                field: "privacy_policy_digest",
            });
        }
        if authority.current_generation != self.leased_generation {
            return Err(RenditionError::StaleGeneration {
                leased: self.leased_generation,
                current: authority.current_generation,
            });
        }
        if self.state == RenditionEngineState::Quarantined {
            return Err(RenditionError::Quarantined);
        }
        self.state = RenditionEngineState::Indeterminate;
        Ok(())
    }

    /// Cleanly drains the rendition engine and emits a sealed [`RenditionDrainAudit`].
    ///
    /// # Errors
    /// Fails closed on quarantined, indeterminate, already drained, unauthorized, or stale caller.
    pub fn drain(
        &mut self,
        authority: &RenditionAuthority,
    ) -> Result<RenditionDrainAudit, RenditionError> {
        self.verify_gates(authority, false, true)?;
        let terminal_state = match self.state {
            RenditionEngineState::Cancelled => RenditionEngineState::Cancelled,
            _ => RenditionEngineState::Drained,
        };
        self.state = RenditionEngineState::Drained;
        Ok(RenditionDrainAudit {
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.contract_basis_digest,
            terminal_state,
            final_pressure_rung: self.active_pressure_rung,
            frames_encoded: self.frames_encoded,
            idempotent_replays: self.idempotent_replays,
            pressure_refusals: self.pressure_refusals,
            total_output_bytes: self.total_output_bytes,
            total_work_units: self.total_work_units,
            last_sequence: self.last_sequence,
            last_receipt_digest: self.last_receipt_digest,
            audio_off_verified: self.policy.forbid_audio,
        })
    }
}

fn scale_dim_bps(dim: u32, bps: u32) -> u32 {
    if bps >= MEDIA_PRESSURE_BPS_DENOMINATOR {
        return dim;
    }
    let scaled = u64::from(dim)
        .saturating_mul(u64::from(bps))
        .div_ceil(u64::from(MEDIA_PRESSURE_BPS_DENOMINATOR));
    u32::try_from(scaled).unwrap_or(dim).max(1)
}

fn resize_bilinear_plane(
    src: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
) -> Vec<u8> {
    if src_w == dst_w && src_h == dst_h {
        return src.to_vec();
    }
    let mut out = Vec::with_capacity(dst_w * dst_h);
    for dy in 0..dst_h {
        let sy_raw = (((2 * dy as u64 + 1) * (src_h as u64)) << 16) / (2 * dst_h as u64);
        let sy = sy_raw.saturating_sub(1 << 15);
        let y0 = ((sy >> 16) as usize).min(src_h - 1);
        let y1 = (y0 + 1).min(src_h - 1);
        let fy = sy & 0xFFFF;
        for dx in 0..dst_w {
            let sx_raw = (((2 * dx as u64 + 1) * (src_w as u64)) << 16) / (2 * dst_w as u64);
            let sx = sx_raw.saturating_sub(1 << 15);
            let x0 = ((sx >> 16) as usize).min(src_w - 1);
            let x1 = (x0 + 1).min(src_w - 1);
            let fx = sx & 0xFFFF;
            let p00 = u64::from(src[y0 * src_w + x0]);
            let p01 = u64::from(src[y0 * src_w + x1]);
            let p10 = u64::from(src[y1 * src_w + x0]);
            let p11 = u64::from(src[y1 * src_w + x1]);
            let top = p00 * (0x1_0000 - fx) + p01 * fx;
            let bottom = p10 * (0x1_0000 - fx) + p11 * fx;
            let val = (top * (0x1_0000 - fy) + bottom * fy + (1u64 << 31)) >> 32;
            out.push(val.min(255) as u8);
        }
    }
    out
}

fn resize_bilinear_rgb(
    src: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
) -> Vec<u8> {
    if src_w == dst_w && src_h == dst_h {
        return src.to_vec();
    }
    let count = src_w * src_h;
    let mut r_plane = Vec::with_capacity(count);
    let mut g_plane = Vec::with_capacity(count);
    let mut b_plane = Vec::with_capacity(count);
    for px in src.as_chunks::<3>().0 {
        r_plane.push(px[0]);
        g_plane.push(px[1]);
        b_plane.push(px[2]);
    }
    let r_out = resize_bilinear_plane(&r_plane, src_w, src_h, dst_w, dst_h);
    let g_out = resize_bilinear_plane(&g_plane, src_w, src_h, dst_w, dst_h);
    let b_out = resize_bilinear_plane(&b_plane, src_w, src_h, dst_w, dst_h);
    let mut out = Vec::with_capacity(dst_w * dst_h * 3);
    for i in 0..(dst_w * dst_h) {
        out.push(r_out[i]);
        out.push(g_out[i]);
        out.push(b_out[i]);
    }
    out
}

fn bt601_rgb_to_luma(rgb: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rgb.len() / 3);
    for px in rgb.as_chunks::<3>().0 {
        let val =
            (u32::from(px[0]) * 77 + u32::from(px[1]) * 150 + u32::from(px[2]) * 29 + 128) >> 8;
        out.push(val.min(255) as u8);
    }
    out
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
    use fss_core::media_kernel::MJPEG_CONTRACT;

    type UnitResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn test_setup() -> UnitResult<(
        RenditionPolicy,
        MediaPressureLadderPolicy,
        RenditionAuthority,
    )> {
        let p_pol = MediaPressureLadderPolicy::reference_for_contract("p-unit", &MJPEG_CONTRACT)?;
        let privacy_digest = ContentDigest::sha256(b"rendition-unit-privacy");
        let mut r_pol = RenditionPolicy::reference_for(
            "rendition-unit-1",
            &MJPEG_CONTRACT,
            &p_pol,
            privacy_digest,
        )?;
        r_pol.max_frames_per_lease = 2;
        let auth = RenditionAuthority {
            principal: "operator.unit".to_owned(),
            capability: RenditionAuthority::CAP_ADMIN.to_owned(),
            contract_basis_digest: ContentDigest::sha256(b"rendition-unit-contract"),
            privacy_policy_digest: privacy_digest,
            current_generation: Generation(7),
            granted: true,
        };
        Ok((r_pol, p_pol, auth))
    }

    #[test]
    fn restore_rejects_validly_sealed_semantically_corrupt_checkpoints() -> UnitResult {
        let (r_pol, p_pol, auth) = test_setup()?;
        let engine =
            RenditionEngine::new(r_pol.clone(), &MJPEG_CONTRACT, p_pol.clone(), 99, &auth)?;
        let base_cp = engine.export_checkpoint();

        // 1. frames_encoded > max_frames_per_lease (even when re-sealed).
        let mut over_frames = base_cp.clone();
        over_frames.frames_encoded = 3;
        over_frames.last_sequence = 3;
        over_frames.last_evaluated_ns = Some(TimestampNs(10));
        over_frames.last_receipt_digest = Some(ContentDigest::sha256(b"r"));
        over_frames.integrity_digest = over_frames.compute_integrity_digest();
        assert_eq!(
            RenditionEngine::restore_from_checkpoint(
                r_pol.clone(),
                &MJPEG_CONTRACT,
                p_pol.clone(),
                &auth,
                &over_frames,
            )
            .err(),
            Some(RenditionError::CorruptCheckpoint)
        );

        // 2. frames_encoded != last_sequence (re-sealed).
        let mut skew_seq = base_cp.clone();
        skew_seq.frames_encoded = 1;
        skew_seq.last_sequence = 2;
        skew_seq.last_evaluated_ns = Some(TimestampNs(10));
        skew_seq.last_receipt_digest = Some(ContentDigest::sha256(b"r"));
        skew_seq.integrity_digest = skew_seq.compute_integrity_digest();
        assert_eq!(
            RenditionEngine::restore_from_checkpoint(
                r_pol.clone(),
                &MJPEG_CONTRACT,
                p_pol.clone(),
                &auth,
                &skew_seq,
            )
            .err(),
            Some(RenditionError::CorruptCheckpoint)
        );

        // 3. last_sequence > 0 without last_evaluated_ns (re-sealed).
        let mut missing_ts = base_cp.clone();
        missing_ts.frames_encoded = 1;
        missing_ts.last_sequence = 1;
        missing_ts.last_evaluated_ns = None;
        missing_ts.last_receipt_digest = Some(ContentDigest::sha256(b"r"));
        missing_ts.integrity_digest = missing_ts.compute_integrity_digest();
        assert_eq!(
            RenditionEngine::restore_from_checkpoint(
                r_pol.clone(),
                &MJPEG_CONTRACT,
                p_pol.clone(),
                &auth,
                &missing_ts,
            )
            .err(),
            Some(RenditionError::CorruptCheckpoint)
        );

        // 4. last_sequence == 0 with non-zero work units or idempotent replays (re-sealed).
        let mut phantom_work = base_cp.clone();
        phantom_work.total_work_units = 42;
        phantom_work.integrity_digest = phantom_work.compute_integrity_digest();
        assert_eq!(
            RenditionEngine::restore_from_checkpoint(
                r_pol.clone(),
                &MJPEG_CONTRACT,
                p_pol.clone(),
                &auth,
                &phantom_work,
            )
            .err(),
            Some(RenditionError::CorruptCheckpoint)
        );

        // 5. negative last_evaluated_ns or zero/lab last_receipt_digest (re-sealed).
        let mut neg_ts = base_cp.clone();
        neg_ts.frames_encoded = 1;
        neg_ts.last_sequence = 1;
        neg_ts.last_evaluated_ns = Some(TimestampNs(-5));
        neg_ts.last_receipt_digest = Some(ContentDigest::sha256(b"r"));
        neg_ts.integrity_digest = neg_ts.compute_integrity_digest();
        assert_eq!(
            RenditionEngine::restore_from_checkpoint(
                r_pol.clone(),
                &MJPEG_CONTRACT,
                p_pol.clone(),
                &auth,
                &neg_ts,
            )
            .err(),
            Some(RenditionError::CorruptCheckpoint)
        );

        let mut zero_receipt = base_cp.clone();
        zero_receipt.frames_encoded = 1;
        zero_receipt.last_sequence = 1;
        zero_receipt.last_evaluated_ns = Some(TimestampNs(10));
        zero_receipt.last_receipt_digest =
            Some(ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]));
        zero_receipt.integrity_digest = zero_receipt.compute_integrity_digest();
        assert_eq!(
            RenditionEngine::restore_from_checkpoint(
                r_pol.clone(),
                &MJPEG_CONTRACT,
                p_pol.clone(),
                &auth,
                &zero_receipt,
            )
            .err(),
            Some(RenditionError::CorruptCheckpoint)
        );

        let mut phantom_replay = base_cp;
        phantom_replay.idempotent_replays = 1;
        phantom_replay.integrity_digest = phantom_replay.compute_integrity_digest();
        assert_eq!(
            RenditionEngine::restore_from_checkpoint(
                r_pol,
                &MJPEG_CONTRACT,
                p_pol,
                &auth,
                &phantom_replay,
            )
            .err(),
            Some(RenditionError::CorruptCheckpoint)
        );
        Ok(())
    }

    #[test]
    fn sequence_exhaustion_and_admin_privacy_policy_mismatch_fail_closed() -> UnitResult {
        let (mut r_pol, p_pol, auth) = test_setup()?;
        r_pol.max_frames_per_lease = u64::MAX;
        let mut engine = RenditionEngine::new(r_pol, &MJPEG_CONTRACT, p_pol, 100, &auth)?;
        engine.last_sequence = u64::MAX;
        engine.frames_encoded = u64::MAX;
        let pixels = vec![128_u8; 16 * 16];
        let req = RenditionRequest {
            sequence: u64::MAX,
            evaluated_at_ns: TimestampNs(1_000),
            source_custody_root: ContentDigest::sha256(b"custody"),
            source_lineage_digest: None,
            lane: MediaSchedulingLane::Interactive,
            tier: RenditionTier::LiveProxyLow,
            source_width: 16,
            source_height: 16,
            source_format: PixelFormat::Grayscale,
            source_pixels: &pixels,
            source_pixel_sha256: ContentDigest::sha256(&pixels),
            privacy_masks: vec![],
            mask_fill_value: 0,
            crop: None,
            target_width: 16,
            target_height: 16,
            output_format: PixelFormat::Grayscale,
            quality: 75,
            audio_attached: false,
        };
        assert_eq!(
            engine.render_jpeg(&auth, &req, &|| false),
            Err(RenditionError::BudgetOrLimitExhausted {
                detail: "sequence_exhausted"
            })
        );

        let mut wrong_privacy_admin = auth;
        wrong_privacy_admin.privacy_policy_digest = ContentDigest::sha256(b"other-privacy");
        assert_eq!(
            engine.mark_indeterminate(&wrong_privacy_admin),
            Err(RenditionError::IncompatibleContract {
                field: "privacy_policy_digest"
            })
        );
        assert_eq!(
            engine.quarantine(&wrong_privacy_admin),
            Err(RenditionError::IncompatibleContract {
                field: "privacy_policy_digest"
            })
        );
        Ok(())
    }

    #[test]
    fn failed_encode_charges_spent_work_units_against_lease_budget() -> UnitResult {
        let (mut r_pol, p_pol, auth) = test_setup()?;
        // Enough for header + pixel hashing (256 + 128 + 1024 + 128 = 1536) so encode_jpeg
        // consumes real work units before exhausting budget mid-frame.
        r_pol.max_total_work_units = 1_600;
        let mut engine = RenditionEngine::new(r_pol, &MJPEG_CONTRACT, p_pol, 101, &auth)?;
        let pixels = vec![128_u8; 32 * 32];
        let req = RenditionRequest {
            sequence: 1,
            evaluated_at_ns: TimestampNs(1_000),
            source_custody_root: ContentDigest::sha256(b"custody-work-charge"),
            source_lineage_digest: None,
            lane: MediaSchedulingLane::Interactive,
            tier: RenditionTier::LiveProxyLow,
            source_width: 32,
            source_height: 32,
            source_format: PixelFormat::Grayscale,
            source_pixels: &pixels,
            source_pixel_sha256: ContentDigest::sha256(&pixels),
            privacy_masks: vec![],
            mask_fill_value: 0,
            crop: None,
            target_width: 32,
            target_height: 32,
            output_format: PixelFormat::Grayscale,
            quality: 75,
            audio_attached: false,
        };
        let err = engine.render_jpeg(&auth, &req, &|| false);
        assert_eq!(
            err,
            Err(RenditionError::BudgetOrLimitExhausted {
                detail: "encode_work_budget"
            })
        );
        assert!(
            engine.total_work_units > 0,
            "failed encode must charge work units consumed before BudgetExhausted"
        );
        Ok(())
    }
}
