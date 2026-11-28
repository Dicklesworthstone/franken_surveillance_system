#![forbid(unsafe_code)]
//! Cross-kernel media contracts and limits (FSS-052).
//!
//! Each pure-Rust media kernel (H.264, H.265, MJPEG decoders) enforces its
//! own detailed `DecoderLimits`/`DecodeLimits`. This module is the
//! REGISTRY-GRADE contract layer above them: one stable identity per
//! kernel, the documented hard ceilings every implementation of that
//! kernel must respect, a canonical encoding, and a content digest — so
//! kernel limits are comparable, citable, and drift-detectable across the
//! media plane.
//!
//! The contract rows mirror the codecs' documented ceilings exactly; a
//! codec whose validation admits something its contract forbids is a
//! registry disagreement the contract family catches.

use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::{ContentDigest, ContractError, DigestAlgorithm, Generation};

/// Typed contract violation for a media-kernel contract row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaKernelContractError {
    /// A bound exceeds its documented ceiling.
    BoundsViolation {
        /// Which documented ceiling was exceeded.
        field: &'static str,
    },
    /// The contract version is zero.
    ZeroVersion,
}

impl std::fmt::Display for MediaKernelContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BoundsViolation { field } => {
                write!(
                    f,
                    "media kernel contract: {field} exceeds its documented ceiling"
                )
            }
            Self::ZeroVersion => write!(f, "media kernel contract: version is zero"),
        }
    }
}

impl std::error::Error for MediaKernelContractError {}

/// Documented hard ceiling shared by both ITU codecs: coded luma axis.
pub const MAX_CODED_AXIS: u32 = 16_384;
/// Documented hard ceiling for one NAL unit / encoded frame: 16 MiB.
pub const MAX_ENCODED_BYTES: u64 = 16 * 1024 * 1024;
/// MJPEG documented dimension ceiling.
pub const MAX_MJPEG_DIMENSION: u32 = 4_096;
/// MJPEG documented reconstructed-sample ceiling.
pub const MAX_MJPEG_PIXELS: u64 = 4_194_304;

/// One pure-Rust media kernel identity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MediaKernelId {
    /// H.264/AVC Annex-B decoder (`fss-codec-h264`).
    H264,
    /// H.265/HEVC Annex-B decoder (`fss-codec-h265`).
    H265,
    /// Motion-JPEG frame decoder (`fss-codec-mjpeg`).
    Mjpeg,
}

impl MediaKernelId {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::H265 => "h265",
            Self::Mjpeg => "mjpeg",
        }
    }
}

impl CanonicalEncode for MediaKernelId {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(match self {
            Self::H264 => 1,
            Self::H265 => 2,
            Self::Mjpeg => 3,
        });
    }
}

impl CanonicalDecode for MediaKernelId {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match decoder.u8()? {
            1 => Ok(Self::H264),
            2 => Ok(Self::H265),
            3 => Ok(Self::Mjpeg),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// The cross-kernel comparable bounds subset of one kernel's contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MediaKernelBounds {
    /// Maximum coded axis (width or height) admitted.
    pub max_axis: u32,
    /// Maximum one-unit encoded size admitted (NAL or frame).
    pub max_encoded_bytes: u64,
    /// Lifetime work bound in decoded frames. `u64::MAX` means no
    /// documented ceiling (the codecs validate only nonzero); a real
    /// ceiling is recorded the day one is documented.
    pub max_pictures: u64,
}

/// One kernel's registry contract: identity, contract version, bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MediaKernelContract {
    /// The kernel.
    pub kernel: MediaKernelId,
    /// Contract version (bumped when documented ceilings change).
    pub version: u32,
    /// Comparable bounds.
    pub bounds: MediaKernelBounds,
}

/// The H.264 contract row (mirrors `fss-codec-h264` documented ceilings).
pub const H264_CONTRACT: MediaKernelContract = MediaKernelContract {
    kernel: MediaKernelId::H264,
    version: 1,
    bounds: MediaKernelBounds {
        max_axis: MAX_CODED_AXIS,
        max_encoded_bytes: MAX_ENCODED_BYTES,
        max_pictures: u64::MAX,
    },
};

/// The H.265 contract row (mirrors `fss-codec-h265` documented ceilings).
pub const H265_CONTRACT: MediaKernelContract = MediaKernelContract {
    kernel: MediaKernelId::H265,
    version: 1,
    bounds: MediaKernelBounds {
        max_axis: MAX_CODED_AXIS,
        max_encoded_bytes: MAX_ENCODED_BYTES,
        max_pictures: u64::MAX,
    },
};

/// The MJPEG contract row (mirrors `fss-codec-mjpeg` documented ceilings).
pub const MJPEG_CONTRACT: MediaKernelContract = MediaKernelContract {
    kernel: MediaKernelId::Mjpeg,
    version: 1,
    bounds: MediaKernelBounds {
        max_axis: MAX_MJPEG_DIMENSION,
        max_encoded_bytes: MAX_ENCODED_BYTES,
        max_pictures: u64::MAX,
    },
};

/// The full registry, in canonical kernel order.
pub const KERNEL_CONTRACTS: [MediaKernelContract; 3] =
    [H264_CONTRACT, H265_CONTRACT, MJPEG_CONTRACT];

impl MediaKernelContract {
    /// Validates the contract row against the documented ceilings.
    ///
    /// # Errors
    /// Typed refusal when a bound exceeds its documented ceiling, the
    /// picture bound is zero, or the version is zero.
    pub fn validate(&self) -> Result<(), MediaKernelContractError> {
        let axis_ceiling = match self.kernel {
            MediaKernelId::H264 | MediaKernelId::H265 => MAX_CODED_AXIS,
            MediaKernelId::Mjpeg => MAX_MJPEG_DIMENSION,
        };
        if self.bounds.max_axis > axis_ceiling {
            return Err(MediaKernelContractError::BoundsViolation { field: "max_axis" });
        }
        if self.bounds.max_encoded_bytes > MAX_ENCODED_BYTES {
            return Err(MediaKernelContractError::BoundsViolation {
                field: "max_encoded_bytes",
            });
        }
        if self.bounds.max_pictures == 0 {
            return Err(MediaKernelContractError::BoundsViolation {
                field: "max_pictures",
            });
        }
        if self.version == 0 {
            return Err(MediaKernelContractError::ZeroVersion);
        }
        Ok(())
    }

    /// Canonical byte form: kernel tag, version, bounds — deterministic
    /// and codec-order independent.
    ///
    /// # Errors
    /// Never for in-memory contracts; encoding errors surface the
    /// canonical-layer failure.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        self.kernel.encode_canonical(&mut enc);
        enc.u32(self.version);
        enc.u32(self.bounds.max_axis);
        enc.bytes(&self.bounds.max_encoded_bytes.to_be_bytes());
        enc.bytes(&self.bounds.max_pictures.to_be_bytes());
        enc.finish()
    }

    /// Content digest of the canonical form: the citable limits identity.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        ContentDigest::sha256(&self.canonical_bytes())
    }

    /// Validates concrete decoder ceilings against this contract row (`FSS-054`).
    ///
    /// # Errors
    /// Returns [`DecodeEngineError::InvalidContract`] when any bound is zero or exceeds the row.
    pub fn admits_limits(
        &self,
        max_width: u32,
        max_height: u32,
        max_encoded_bytes: u64,
        max_pictures: u64,
    ) -> Result<(), DecodeEngineError> {
        self.validate()
            .map_err(|_| DecodeEngineError::InvalidContract)?;
        if max_width == 0
            || max_height == 0
            || max_encoded_bytes == 0
            || max_pictures == 0
            || max_width > self.bounds.max_axis
            || max_height > self.bounds.max_axis
            || max_encoded_bytes > self.bounds.max_encoded_bytes
            || max_pictures > self.bounds.max_pictures
        {
            return Err(DecodeEngineError::InvalidContract);
        }
        Ok(())
    }
}

// =================================================================================================
// Bounded Pure-Rust Decode Engine Contract Layer (FSS-054)
// =================================================================================================

/// Canonical digest domain for per-frame derived decode lineage receipts (`FSS-054`).
pub const DECODED_FRAME_LINEAGE_DOMAIN: &str = "fss.decoded_frame_lineage.v1";

/// Canonical digest domain for terminal or cancelled decode drain receipts (`FSS-054`).
pub const DECODE_DRAIN_RECEIPT_DOMAIN: &str = "fss.decode_drain_receipt.v1";

/// Hard upper bound on bounded input units admitted under a single [`DecodeGenerationLease`].
pub const MAX_DECODE_UNITS_PER_LEASE: u64 = 1_000_000;

/// Explicit lifecycle state of a bounded scalar decode engine (`FSS-054`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeEngineState {
    /// Accepting bounded units under an active generation lease and budget.
    Active,
    /// Cooperatively cancelled; no further decode work is admitted until drained.
    Cancelled,
    /// Cleanly drained and terminal; no further units or flushes are admitted.
    Drained,
    /// Permanently fenced fail-closed after invariant failure or explicit quarantine.
    Quarantined,
    /// Terminal or handoff boundary is ambiguous; reconciliation required before reuse.
    Indeterminate,
}

impl DecodeEngineState {
    /// Stable schema spelling.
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

/// Non-collapsed outcome classification distinguishing success from expected error, cancellation,
/// quarantine, stale generation, budget exhaustion, authority refusal, and indeterminate state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeOutcomeKind {
    /// Bounded decode completed with verified derived frames.
    Success,
    /// Deterministic typed input, format, or parameter refusal.
    ExpectedError,
    /// Cooperative cancellation observed between bounded units.
    Cancelled,
    /// Engine was permanently quarantined fail-closed.
    Quarantined,
    /// Caller generation rotated away from the leased generation.
    StaleGeneration,
    /// Deterministic unit, work-unit, or output-picture budget was exhausted.
    BudgetExhausted,
    /// Caller lacked explicit decode authorization.
    Unauthorized,
    /// Downstream or boundary outcome is indeterminate and requires reconciliation.
    Indeterminate,
}

impl DecodeOutcomeKind {
    /// Stable schema spelling.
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
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// Safe caller recovery guidance paired with every [`DecodeEngineError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeRecoveryGuidance {
    /// Re-run from a clean random-access boundary under the same generation.
    RetrySameGeneration,
    /// Refresh authority/source anchor and re-lease against the current generation.
    RebaseGeneration,
    /// Narrow requested range or supply an explicitly larger bounded work/picture budget.
    NarrowBudgetOrLimits,
    /// Preserve partial outputs and inspect quarantine cause before constructing a fresh engine.
    InspectQuarantine,
    /// Obtain or refresh explicit decode capability before retrying.
    ObtainAuthority,
    /// Reconcile downstream state explicitly; never assume completion.
    ReconcileIndeterminate,
    /// Input or profile is outside admitted scalar contract; do not retry blindly.
    PermanentRefusal,
}

impl DecodeRecoveryGuidance {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RetrySameGeneration => "retry_same_generation",
            Self::RebaseGeneration => "rebase_generation",
            Self::NarrowBudgetOrLimits => "narrow_budget_or_limits",
            Self::InspectQuarantine => "inspect_quarantine",
            Self::ObtainAuthority => "obtain_authority",
            Self::ReconcileIndeterminate => "reconcile_indeterminate",
            Self::PermanentRefusal => "permanent_refusal",
        }
    }
}

/// Typed, non-disclosing refusal emitted by bounded pure-Rust decode engines (`FSS-054`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeEngineError {
    /// Kernel contract, limits, or lease bounds violated documented ceilings.
    InvalidContract,
    /// Source-span digest or byte offsets were invalid or inverted.
    InvalidSourceSpan,
    /// A laboratory-domain digest attempted to cross into production decode lineage.
    LaboratoryDigestRefused,
    /// Caller lacked explicit decode authorization.
    Unauthorized,
    /// Source or authority generation rotated away from the engine's lease.
    StaleGeneration {
        /// Generation pinned when the lease was created.
        leased: Generation,
        /// Current generation observed at pre- or post-unit revalidation.
        current: Generation,
    },
    /// Cooperative cancellation was observed before or after a bounded unit.
    Cancelled,
    /// Deterministic unit, work-unit, or output-picture budget was exhausted.
    BudgetExhausted {
        /// Additional units or work requested.
        requested: u64,
        /// Remaining allowance at refusal time.
        remaining: u64,
    },
    /// Engine was permanently quarantined fail-closed.
    Quarantined,
    /// Engine state is indeterminate and fenced pending explicit reconciliation.
    Indeterminate,
    /// Engine was already drained terminally.
    AlreadyDrained,
    /// Encoded unit or coded-picture dimensions exceeded configured limits.
    LimitExceeded,
    /// Hostile or structurally malformed bitstream syntax.
    MalformedInput,
    /// Bitstream declared a tool or profile outside the admitted scalar subset.
    UnsupportedFeature,
    /// Slice referenced an unknown parameter set.
    MissingParameterSet,
    /// Inter slice referenced a missing DPB picture (wait for IDR/IRAP).
    MissingReference,
    /// Stream ended or advanced before all macroblocks/CTUs of a picture were decoded.
    IncompletePicture,
    /// Non-contiguous `frame_num` gap observed; concealment is never performed.
    FrameNumGap,
}

impl DecodeEngineError {
    /// Non-collapsed outcome category for machine consumers.
    #[must_use]
    pub const fn outcome_kind(self) -> DecodeOutcomeKind {
        match self {
            Self::Unauthorized => DecodeOutcomeKind::Unauthorized,
            Self::StaleGeneration { .. } => DecodeOutcomeKind::StaleGeneration,
            Self::Cancelled => DecodeOutcomeKind::Cancelled,
            Self::BudgetExhausted { .. } => DecodeOutcomeKind::BudgetExhausted,
            Self::Quarantined => DecodeOutcomeKind::Quarantined,
            Self::Indeterminate => DecodeOutcomeKind::Indeterminate,
            Self::InvalidContract
            | Self::InvalidSourceSpan
            | Self::LaboratoryDigestRefused
            | Self::AlreadyDrained
            | Self::LimitExceeded
            | Self::MalformedInput
            | Self::UnsupportedFeature
            | Self::MissingParameterSet
            | Self::MissingReference
            | Self::IncompletePicture
            | Self::FrameNumGap => DecodeOutcomeKind::ExpectedError,
        }
    }

    /// Safe recovery guidance for callers and autonomous agents.
    #[must_use]
    pub const fn recovery_guidance(self) -> DecodeRecoveryGuidance {
        match self {
            Self::Unauthorized => DecodeRecoveryGuidance::ObtainAuthority,
            Self::StaleGeneration { .. } => DecodeRecoveryGuidance::RebaseGeneration,
            Self::BudgetExhausted { .. } | Self::LimitExceeded => {
                DecodeRecoveryGuidance::NarrowBudgetOrLimits
            }
            Self::Quarantined => DecodeRecoveryGuidance::InspectQuarantine,
            Self::Indeterminate => DecodeRecoveryGuidance::ReconcileIndeterminate,
            Self::Cancelled
            | Self::MissingParameterSet
            | Self::MissingReference
            | Self::IncompletePicture
            | Self::FrameNumGap => DecodeRecoveryGuidance::RetrySameGeneration,
            Self::InvalidContract
            | Self::InvalidSourceSpan
            | Self::LaboratoryDigestRefused
            | Self::AlreadyDrained
            | Self::MalformedInput
            | Self::UnsupportedFeature => DecodeRecoveryGuidance::PermanentRefusal,
        }
    }

    /// Stable machine-readable error identity.
    #[must_use]
    pub const fn stable_code(self) -> &'static str {
        match self {
            Self::InvalidContract => "ERR-DECODE-CONTRACT-001",
            Self::InvalidSourceSpan => "ERR-DECODE-SPAN-001",
            Self::LaboratoryDigestRefused => "ERR-DECODE-LAB-DIGEST-001",
            Self::Unauthorized => "ERR-AUTH-DENIED-001",
            Self::StaleGeneration { .. } => "ERR-DECODE-STALE-GEN-001",
            Self::Cancelled => "ERR-DECODE-CANCELLED-001",
            Self::BudgetExhausted { .. } => "ERR-DECODE-BUDGET-001",
            Self::Quarantined => "ERR-DECODE-QUARANTINED-001",
            Self::Indeterminate => "ERR-DECODE-INDETERMINATE-001",
            Self::AlreadyDrained => "ERR-DECODE-DRAINED-001",
            Self::LimitExceeded => "ERR-DECODE-LIMIT-001",
            Self::MalformedInput => "ERR-DECODE-MALFORMED-001",
            Self::UnsupportedFeature => "ERR-DECODE-UNSUPPORTED-001",
            Self::MissingParameterSet => "ERR-DECODE-PARAMS-001",
            Self::MissingReference => "ERR-DECODE-REF-001",
            Self::IncompletePicture => "ERR-DECODE-INCOMPLETE-001",
            Self::FrameNumGap => "ERR-DECODE-GAP-001",
        }
    }
}

impl std::fmt::Display for DecodeEngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidContract => write!(f, "decode engine contract or lease is invalid"),
            Self::InvalidSourceSpan => write!(f, "decode source span digest or offsets invalid"),
            Self::LaboratoryDigestRefused => {
                write!(f, "laboratory-domain digest refused in production decode")
            }
            Self::Unauthorized => write!(f, "decode authorization refused"),
            Self::StaleGeneration { leased, current } => write!(
                f,
                "decode generation lease stale: leased {}, observed {}",
                leased.get(),
                current.get()
            ),
            Self::Cancelled => write!(f, "decode cancelled cooperatively between bounded units"),
            Self::BudgetExhausted {
                requested,
                remaining,
            } => write!(
                f,
                "decode budget exhausted: requested {requested}, remaining {remaining}"
            ),
            Self::Quarantined => write!(f, "decode engine permanently quarantined"),
            Self::Indeterminate => write!(f, "decode engine indeterminate pending reconciliation"),
            Self::AlreadyDrained => write!(f, "decode engine already drained"),
            Self::LimitExceeded => write!(f, "decode input or picture exceeded hard limits"),
            Self::MalformedInput => write!(f, "decode input is structurally malformed"),
            Self::UnsupportedFeature => write!(f, "decode syntax outside admitted scalar subset"),
            Self::MissingParameterSet => write!(f, "decode slice references missing parameter set"),
            Self::MissingReference => {
                write!(f, "decode slice references missing reference picture")
            }
            Self::IncompletePicture => write!(f, "decode picture incomplete and discarded"),
            Self::FrameNumGap => write!(f, "decode observed frame_num discontinuity gap"),
        }
    }
}

impl std::error::Error for DecodeEngineError {}

/// Immutable source-byte span binding one encoded input unit to its verified source digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeSourceSpan {
    /// Non-laboratory SHA-256 digest of the immutable source artifact containing this unit.
    pub source_digest: ContentDigest,
    /// Inclusive byte offset of the encoded unit within `source_digest`.
    pub byte_start: u64,
    /// Exclusive byte offset of the encoded unit within `source_digest` (must exceed `byte_start`).
    pub byte_end: u64,
    /// Zero-based unit ordinal within the stream.
    pub unit_ordinal: u64,
}

impl DecodeSourceSpan {
    /// Validates non-laboratory SHA-256 identity and strictly positive byte span.
    ///
    /// # Errors
    /// Returns [`DecodeEngineError::LaboratoryDigestRefused`] or
    /// [`DecodeEngineError::InvalidSourceSpan`].
    pub fn validate(&self) -> Result<(), DecodeEngineError> {
        if self.source_digest.is_laboratory() {
            return Err(DecodeEngineError::LaboratoryDigestRefused);
        }
        if self.source_digest.algorithm() != DigestAlgorithm::Sha256
            || self.source_digest.bytes() == [0u8; 32]
            || self.byte_start >= self.byte_end
        {
            return Err(DecodeEngineError::InvalidSourceSpan);
        }
        Ok(())
    }
}

/// Explicit generation-pinned lease governing one bounded scalar decode session (`FSS-054`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeGenerationLease {
    /// Target pure-Rust scalar kernel.
    pub kernel: MediaKernelId,
    /// Positive caller-scoped stream identifier.
    pub stream_id: u64,
    /// Immutable source/authority generation pinned for the lifetime of the session.
    pub leased_generation: Generation,
    /// Canonical [`MediaKernelContract::digest`] pinned at session creation.
    pub contract_digest: ContentDigest,
    /// Hard ceiling on encoded units (NALs/frames) admitted under this lease.
    pub max_units: u64,
    /// Hard ceiling on deterministic work units admitted under this lease.
    pub max_work_units: u64,
    /// Hard ceiling on reconstructed pictures emitted under this lease.
    pub max_output_pictures: u64,
}

impl DecodeGenerationLease {
    /// Constructs a validated lease bound to `contract`.
    ///
    /// # Errors
    /// Returns [`DecodeEngineError::InvalidContract`] when any bound is zero or exceeds ceilings.
    pub fn for_contract(
        contract: &MediaKernelContract,
        stream_id: u64,
        leased_generation: Generation,
        max_units: u64,
        max_work_units: u64,
        max_output_pictures: u64,
    ) -> Result<Self, DecodeEngineError> {
        let lease = Self {
            kernel: contract.kernel,
            stream_id,
            leased_generation,
            contract_digest: contract.digest(),
            max_units,
            max_work_units,
            max_output_pictures,
        };
        lease.validate(contract)?;
        Ok(lease)
    }

    /// Validates all lease bounds and exact contract-digest agreement.
    ///
    /// # Errors
    /// Returns [`DecodeEngineError::LaboratoryDigestRefused`] or
    /// [`DecodeEngineError::InvalidContract`].
    pub fn validate(&self, contract: &MediaKernelContract) -> Result<(), DecodeEngineError> {
        if self.contract_digest.is_laboratory() {
            return Err(DecodeEngineError::LaboratoryDigestRefused);
        }
        contract
            .validate()
            .map_err(|_| DecodeEngineError::InvalidContract)?;
        if self.kernel != contract.kernel
            || self.stream_id == 0
            || self.leased_generation.get() == 0
            || self.contract_digest != contract.digest()
            || self.max_units == 0
            || self.max_units > MAX_DECODE_UNITS_PER_LEASE
            || self.max_work_units == 0
            || self.max_output_pictures == 0
            || self.max_output_pictures > contract.bounds.max_pictures
        {
            return Err(DecodeEngineError::InvalidContract);
        }
        Ok(())
    }

    /// Revalidates that `current_generation` has not drifted from `self.leased_generation`.
    ///
    /// # Errors
    /// Returns [`DecodeEngineError::StaleGeneration`] on any mismatch.
    pub fn revalidate(&self, current_generation: Generation) -> Result<(), DecodeEngineError> {
        if current_generation != self.leased_generation {
            return Err(DecodeEngineError::StaleGeneration {
                leased: self.leased_generation,
                current: current_generation,
            });
        }
        Ok(())
    }
}

/// Deterministic checked accounting for bounded units, work units, and output pictures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeWorkBudget {
    max_units: u64,
    used_units: u64,
    max_work_units: u64,
    used_work_units: u64,
    max_output_pictures: u64,
    emitted_pictures: u64,
}

impl DecodeWorkBudget {
    /// Initializes deterministic accounting from a validated [`DecodeGenerationLease`].
    #[must_use]
    pub const fn from_lease(lease: &DecodeGenerationLease) -> Self {
        Self {
            max_units: lease.max_units,
            used_units: 0,
            max_work_units: lease.max_work_units,
            used_work_units: 0,
            max_output_pictures: lease.max_output_pictures,
            emitted_pictures: 0,
        }
    }

    /// Input units consumed so far.
    #[must_use]
    pub const fn used_units(&self) -> u64 {
        self.used_units
    }

    /// Remaining input units permitted under this budget.
    #[must_use]
    pub const fn remaining_units(&self) -> u64 {
        self.max_units.saturating_sub(self.used_units)
    }

    /// Deterministic work units charged so far.
    #[must_use]
    pub const fn used_work_units(&self) -> u64 {
        self.used_work_units
    }

    /// Remaining deterministic work units permitted under this budget.
    #[must_use]
    pub const fn remaining_work_units(&self) -> u64 {
        self.max_work_units.saturating_sub(self.used_work_units)
    }

    /// Reconstructed output pictures emitted so far.
    #[must_use]
    pub const fn emitted_pictures(&self) -> u64 {
        self.emitted_pictures
    }

    /// Remaining output pictures permitted under this budget.
    #[must_use]
    pub const fn remaining_pictures(&self) -> u64 {
        self.max_output_pictures
            .saturating_sub(self.emitted_pictures)
    }

    /// Atomically checks cancellation, unit count, and work-unit allowance before charging one unit.
    ///
    /// # Errors
    /// Returns [`DecodeEngineError::Cancelled`] or [`DecodeEngineError::BudgetExhausted`] without
    /// mutating counters on refusal.
    pub fn charge_unit(
        &mut self,
        work_units: u64,
        is_cancelled: impl FnOnce() -> bool,
    ) -> Result<(), DecodeEngineError> {
        if is_cancelled() {
            return Err(DecodeEngineError::Cancelled);
        }
        let next_units = self
            .used_units
            .checked_add(1)
            .filter(|&n| n <= self.max_units)
            .ok_or(DecodeEngineError::BudgetExhausted {
                requested: 1,
                remaining: self.remaining_units(),
            })?;
        let next_work = self
            .used_work_units
            .checked_add(work_units)
            .filter(|&w| w <= self.max_work_units)
            .ok_or(DecodeEngineError::BudgetExhausted {
                requested: work_units,
                remaining: self.remaining_work_units(),
            })?;
        self.used_units = next_units;
        self.used_work_units = next_work;
        Ok(())
    }

    /// Atomically checks cancellation and work-unit allowance before charging work units without
    /// incrementing the input-unit counter (for framing or overhead work preceding unit decode).
    ///
    /// # Errors
    /// Returns [`DecodeEngineError::Cancelled`] or [`DecodeEngineError::BudgetExhausted`] without
    /// mutating counters on refusal.
    pub fn charge_work(
        &mut self,
        work_units: u64,
        is_cancelled: impl FnOnce() -> bool,
    ) -> Result<(), DecodeEngineError> {
        if is_cancelled() {
            return Err(DecodeEngineError::Cancelled);
        }
        let next_work = self
            .used_work_units
            .checked_add(work_units)
            .filter(|&w| w <= self.max_work_units)
            .ok_or(DecodeEngineError::BudgetExhausted {
                requested: work_units,
                remaining: self.remaining_work_units(),
            })?;
        self.used_work_units = next_work;
        Ok(())
    }

    /// Reserves the next zero-based display-order output index within `max_output_pictures`.
    ///
    /// # Errors
    /// Returns [`DecodeEngineError::BudgetExhausted`] when the output ceiling is reached.
    pub fn reserve_output_picture(&mut self) -> Result<u64, DecodeEngineError> {
        let index = self.emitted_pictures;
        let next = index
            .checked_add(1)
            .filter(|&n| n <= self.max_output_pictures)
            .ok_or(DecodeEngineError::BudgetExhausted {
                requested: 1,
                remaining: self.remaining_pictures(),
            })?;
        self.emitted_pictures = next;
        Ok(index)
    }
}

/// Canonical, derived-only lineage receipt for one reconstructed scalar picture (`FSS-054`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedFrameLineage {
    /// Pure-Rust scalar kernel identity.
    pub kernel: MediaKernelId,
    /// Immutable scalar decoder generation identity.
    pub decoder_generation: &'static str,
    /// Canonical [`MediaKernelContract::digest`] enforced at decode time.
    pub contract_digest: ContentDigest,
    /// Caller stream identifier from the active lease.
    pub stream_id: u64,
    /// Leased generation verified before and after decode.
    pub leased_generation: Generation,
    /// Zero-based output (display) order index.
    pub output_index: u64,
    /// Zero-based decode-order index reported by the scalar codec.
    pub decode_index: u64,
    /// Visible cropped luma width.
    pub width: u32,
    /// Visible cropped luma height.
    pub height: u32,
    /// Explicit packed pixel layout spelling (e.g. `"i420-8bit"`).
    pub pixel_format: &'static str,
    /// SHA-256 digest of the packed reconstructed pixels.
    pub pixel_sha256: ContentDigest,
    /// Triggering immutable source span.
    pub source_span: DecodeSourceSpan,
    /// Deterministic work units charged for the unit emitting this frame.
    pub work_units_charged: u64,
}

impl DecodedFrameLineage {
    /// INV-010: a decoded frame is ALWAYS derived cognition/media state, NEVER source evidence.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this lineage receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(DECODED_FRAME_LINEAGE_DOMAIN);
        self.kernel.encode_canonical(&mut enc);
        enc.text(self.decoder_generation);
        enc.digest(self.contract_digest);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.get());
        enc.u64(self.output_index);
        enc.u64(self.decode_index);
        enc.u32(self.width);
        enc.u32(self.height);
        enc.text(self.pixel_format);
        enc.digest(self.pixel_sha256);
        enc.digest(self.source_span.source_digest);
        enc.u64(self.source_span.byte_start);
        enc.u64(self.source_span.byte_end);
        enc.u64(self.source_span.unit_ordinal);
        enc.u64(self.work_units_charged);
        enc.bool(self.may_claim_source_evidence());
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free single-line JSONL record for structured E2E and audit transcripts.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro: &str) -> String {
        format!(
            "{{\"schema\":\"{}\",\"scenario\":{},\"kernel\":\"{}\",\"decoderGeneration\":{},\"contractDigest\":\"{}\",\"streamId\":{},\"leasedGeneration\":{},\"outputIndex\":{},\"decodeIndex\":{},\"width\":{},\"height\":{},\"pixelFormat\":\"{}\",\"pixelSha256\":\"{}\",\"sourceDigest\":\"{}\",\"byteStart\":{},\"byteEnd\":{},\"unitOrdinal\":{},\"workUnitsCharged\":{},\"mayClaimSourceEvidence\":false,\"receiptDigest\":\"{}\",\"repro\":{}}}",
            DECODED_FRAME_LINEAGE_DOMAIN,
            json_escape(scenario),
            self.kernel.as_str(),
            json_escape(self.decoder_generation),
            self.contract_digest.to_text(),
            self.stream_id,
            self.leased_generation.get(),
            self.output_index,
            self.decode_index,
            self.width,
            self.height,
            self.pixel_format,
            self.pixel_sha256.to_text(),
            self.source_span.source_digest.to_text(),
            self.source_span.byte_start,
            self.source_span.byte_end,
            self.source_span.unit_ordinal,
            self.work_units_charged,
            self.receipt_digest().to_text(),
            json_escape(repro),
        )
    }
}

/// Canonical terminal or cancelled drain receipt emitted when a decode session closes (`FSS-054`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeDrainReceipt {
    /// Pure-Rust scalar kernel identity.
    pub kernel: MediaKernelId,
    /// Immutable scalar decoder generation identity active at drain time.
    pub decoder_generation: &'static str,
    /// Canonical [`MediaKernelContract::digest`].
    pub contract_digest: ContentDigest,
    /// Caller stream identifier from the active lease.
    pub stream_id: u64,
    /// Leased generation.
    pub leased_generation: Generation,
    /// Terminal classification (`Drained` on clean EOF finish; `Cancelled` on cancelled drain).
    pub terminal_state: DecodeEngineState,
    /// Total verified frames emitted before drain completed.
    pub frames_emitted: u64,
    /// Total bounded units consumed.
    pub units_consumed: u64,
    /// Total deterministic work units charged.
    pub work_units_consumed: u64,
    /// Whether an incomplete in-progress picture was discarded at drain time.
    pub incomplete_picture_discarded: bool,
}

impl DecodeDrainReceipt {
    /// INV-010: a decode drain receipt never confers source-evidence status.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this drain receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(DECODE_DRAIN_RECEIPT_DOMAIN);
        self.kernel.encode_canonical(&mut enc);
        enc.text(self.decoder_generation);
        enc.digest(self.contract_digest);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.get());
        enc.u8(self.terminal_state.tag());
        enc.u64(self.frames_emitted);
        enc.u64(self.units_consumed);
        enc.u64(self.work_units_consumed);
        enc.bool(self.incomplete_picture_discarded);
        enc.bool(self.may_claim_source_evidence());
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free single-line JSONL record for structured E2E and audit transcripts.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro: &str) -> String {
        format!(
            "{{\"schema\":\"{}\",\"scenario\":{},\"kernel\":\"{}\",\"decoderGeneration\":{},\"contractDigest\":\"{}\",\"streamId\":{},\"leasedGeneration\":{},\"terminalState\":\"{}\",\"framesEmitted\":{},\"unitsConsumed\":{},\"workUnitsConsumed\":{},\"incompletePictureDiscarded\":{},\"mayClaimSourceEvidence\":false,\"receiptDigest\":\"{}\",\"repro\":{}}}",
            DECODE_DRAIN_RECEIPT_DOMAIN,
            json_escape(scenario),
            self.kernel.as_str(),
            json_escape(self.decoder_generation),
            self.contract_digest.to_text(),
            self.stream_id,
            self.leased_generation.get(),
            self.terminal_state.as_str(),
            self.frames_emitted,
            self.units_consumed,
            self.work_units_consumed,
            self.incomplete_picture_discarded,
            self.receipt_digest().to_text(),
            json_escape(repro),
        )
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

    #[test]
    fn decode_lease_span_budget_and_receipts_enforce_fss_054_invariants()
    -> Result<(), DecodeEngineError> {
        let lease =
            DecodeGenerationLease::for_contract(&H264_CONTRACT, 7, Generation(3), 10, 1_000, 4)?;
        lease.revalidate(Generation(3))?;
        assert_eq!(
            lease.revalidate(Generation(4)),
            Err(DecodeEngineError::StaleGeneration {
                leased: Generation(3),
                current: Generation(4),
            })
        );

        let lab_span = DecodeSourceSpan {
            source_digest: ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x11; 32]),
            byte_start: 0,
            byte_end: 16,
            unit_ordinal: 0,
        };
        assert_eq!(
            lab_span.validate(),
            Err(DecodeEngineError::LaboratoryDigestRefused)
        );

        let inverted_span = DecodeSourceSpan {
            source_digest: ContentDigest::sha256(b"source-payload"),
            byte_start: 32,
            byte_end: 32,
            unit_ordinal: 0,
        };
        assert_eq!(
            inverted_span.validate(),
            Err(DecodeEngineError::InvalidSourceSpan)
        );

        let good_span = DecodeSourceSpan {
            source_digest: ContentDigest::sha256(b"source-payload"),
            byte_start: 0,
            byte_end: 64,
            unit_ordinal: 0,
        };
        good_span.validate()?;

        let mut budget = DecodeWorkBudget::from_lease(&lease);
        assert_eq!(
            budget.charge_unit(100, || true),
            Err(DecodeEngineError::Cancelled)
        );
        assert_eq!(budget.used_units(), 0);
        budget.charge_unit(600, || false)?;
        assert_eq!(
            budget.charge_unit(500, || false),
            Err(DecodeEngineError::BudgetExhausted {
                requested: 500,
                remaining: 400,
            })
        );
        assert_eq!(budget.used_units(), 1);
        assert_eq!(budget.used_work_units(), 600);
        assert_eq!(
            budget.charge_work(50, || true),
            Err(DecodeEngineError::Cancelled)
        );
        assert_eq!(budget.used_work_units(), 600);
        budget.charge_work(150, || false)?;
        assert_eq!(budget.used_units(), 1);
        assert_eq!(budget.used_work_units(), 750);
        assert_eq!(
            budget.charge_work(300, || false),
            Err(DecodeEngineError::BudgetExhausted {
                requested: 300,
                remaining: 250,
            })
        );
        assert_eq!(budget.used_work_units(), 750);
        assert_eq!(budget.reserve_output_picture()?, 0);

        let lineage = DecodedFrameLineage {
            kernel: MediaKernelId::H264,
            decoder_generation: "fss-codec-h264:scalar-ref:v1",
            contract_digest: H264_CONTRACT.digest(),
            stream_id: 7,
            leased_generation: Generation(3),
            output_index: 0,
            decode_index: 0,
            width: 176,
            height: 144,
            pixel_format: "i420-8bit",
            pixel_sha256: ContentDigest::sha256(b"i420"),
            source_span: good_span,
            work_units_charged: 600,
        };
        assert!(!lineage.may_claim_source_evidence());
        assert_eq!(lineage.receipt_digest(), lineage.receipt_digest());
        let jsonl = lineage.to_jsonl_line("unit-test", "cargo test -p fss-core");
        assert!(jsonl.contains("\"mayClaimSourceEvidence\":false"));
        assert!(jsonl.contains(DECODED_FRAME_LINEAGE_DOMAIN));

        assert_eq!(
            DecodeEngineError::Unauthorized.outcome_kind(),
            DecodeOutcomeKind::Unauthorized
        );
        assert_eq!(
            DecodeEngineError::Unauthorized.recovery_guidance(),
            DecodeRecoveryGuidance::ObtainAuthority
        );
        assert_eq!(
            DecodeEngineError::Indeterminate.outcome_kind(),
            DecodeOutcomeKind::Indeterminate
        );
        assert_eq!(
            DecodeEngineError::Quarantined.recovery_guidance(),
            DecodeRecoveryGuidance::InspectQuarantine
        );
        Ok(())
    }
}
