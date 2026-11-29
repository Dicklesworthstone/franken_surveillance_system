#![forbid(unsafe_code)]
//! First admitted H.264 profile decoder subset contract (`FSS-124` / `fss-x4a.12.23`).
//!
//! Composes the pure-Rust scalar H.264 decoder ([`crate::Decoder`] and
//! [`crate::engine::BoundedH264Engine`]) with explicit, machine-enforced profile/level/tool
//! admission, `FSS-121` resource-pressure degradation, authority and privacy projection gating,
//! source-byte custody preservation on refusal, crash/restart canonical checkpointing, and
//! INV-010/INV-032/INV-040/INV-041/INV-043/INV-049 lineage receipts.
//!
//! Key guarantees:
//! - **Honest admitted capability matrix:** explicitly distinguishes admitted progressive 8-bit
//!   4:2:0 tiers (`ConstrainedBaseline8Bit420`, `BaselineAndMain8Bit420`,
//!   `BaselineMainHigh8Bit420`) from explicitly refused profiles and tools (High 10, High 4:2:2,
//!   High 4:4:4, Extended, SVC/MVC, interlaced/PAFF/MBAFF, FMO/ASO, SP/SI switching slices,
//!   data partitioning NAL 2..=4, lossless transform bypass, and level-ceiling breaches).
//! - **Preserve source bytes on refusal (`STREAMING_AND_MEDIA_KERNEL.md`):** an unadmitted
//!   profile, level, or tool fails closed before mutating the decoder DPB and can return an
//!   explicit `SourcePreservedUnsupportedSubset` receipt keeping raw source custody intact with
//!   `KnowledgeState::NotObservable` and `certifies_physical_absence == false`.
//! - **FSS-121 media pressure integration (`INV-003`, `INV-040`):** non-incident work degrades
//!   explicitly under `Rung5RejectNewOptionalWork` / `Rung6MarkObservabilityDegraded` (returning
//!   `SourcePreservedPressureDegraded` rather than silently dropping), while incident-critical
//!   batches remain protected and continue decoding within explicit budgets.
//! - **Plane separation (`INV-010`, `INV-032`):** every receipt and audit carries
//!   `may_claim_source_evidence() == false`, `grants_effect_authority() == false`, and
//!   `certifies_physical_absence() == false`, and refuses `DigestAlgorithm::LabPlaceholder`.
//! - **Zero floats, zero ambient I/O, zero wall clocks, zero global mutable state, zero FFI.**

use core::fmt;
use std::collections::BTreeMap;
use std::error::Error;

use fss_core::media_kernel::{
    DecodeEngineError, DecodeEngineState, DecodeGenerationLease, DecodeOutcomeKind,
    DecodeRecoveryGuidance, DecodeSourceSpan, H264_CONTRACT,
};
use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{
    CanonicalDecoder, CanonicalEncoder, Completeness, ContentDigest, DigestAlgorithm, Generation,
    KnowledgeState, ProvenanceClass, ResourcePressure, TimestampNs,
};
use fss_packet::avc::{AvcError, AvcSps, AvcSyntaxLimits};

use crate::bits::BitReader;
use crate::decoder::{DecoderLimits, annex_b_nal_units};
use crate::engine::{BoundedH264Engine, H264_SCALAR_DECODER_GENERATION, LeasedH264Picture};
use crate::params::{PicParams, SeqParams, parse_pps, parse_sps};
use crate::rbsp::{NalPayload, rbsp_from_ebsp, stop_bit_position};
use crate::slice::parse_slice_prefix;
use crate::{DecodeError, UnsupportedFeature};

/// Canonical digest domain for admitted H.264 subset policies (`FSS-124`).
pub const H264_SUBSET_POLICY_DOMAIN: &str = "fss.h264_admitted_subset_policy.v1";

/// Canonical digest domain for per-batch admitted H.264 subset receipts (`FSS-124`).
pub const H264_SUBSET_RECEIPT_DOMAIN: &str = "fss.h264_admitted_subset_receipt.v1";

/// Canonical digest domain for terminal drain/cancel/checkpoint audits (`FSS-124`).
pub const H264_SUBSET_AUDIT_DOMAIN: &str = "fss.h264_admitted_subset_audit.v1";

/// Immutable generation identity for the admitted H.264 subset decoder contract (`FSS-124`).
pub const H264_ADMITTED_SUBSET_GENERATION: &str = "fss-codec-h264:admitted-subset:v1";

/// Binary checkpoint wire magic (`FSS-124`).
pub const H264_SUBSET_CHECKPOINT_MAGIC: [u8; 4] = *b"H4SB";

/// Supported checkpoint format version.
pub const H264_SUBSET_CHECKPOINT_VERSION: u16 = 1;

/// Maximum UTF-8 bytes allowed for bounded principal and reason identifiers.
pub const MAX_H264_SUBSET_ID_BYTES: usize = 128;

/// Maximum number of idempotency entries cached in memory per session.
pub const MAX_H264_IDEMPOTENCY_ENTRIES: usize = 512;

/// Maximum number of NAL units inspected in a single Annex-B batch.
pub const MAX_H264_NALS_PER_BATCH: usize = 4_096;

/// H.264 `profile_idc` constants (ITU-T H.264 Annex A).
pub const PROFILE_IDC_BASELINE: u8 = 66;
/// Main profile (`profile_idc = 77`).
pub const PROFILE_IDC_MAIN: u8 = 77;
/// Extended profile (`profile_idc = 88`, refused).
pub const PROFILE_IDC_EXTENDED: u8 = 88;
/// High profile (`profile_idc = 100`).
pub const PROFILE_IDC_HIGH: u8 = 100;
/// High 10 profile (`profile_idc = 110`, refused).
pub const PROFILE_IDC_HIGH_10: u8 = 110;
/// High 4:2:2 profile (`profile_idc = 122`, refused).
pub const PROFILE_IDC_HIGH_422: u8 = 122;
/// High 4:4:4 Predictive profile (`profile_idc = 244`, refused).
pub const PROFILE_IDC_HIGH_444: u8 = 244;
/// CAVLC 4:4:4 Intra profile (`profile_idc = 44`, refused).
pub const PROFILE_IDC_CAVLC_444: u8 = 44;

/// Normative H.264 admitted profile subset tier (`FSS-124`).
///
/// Each tier narrows the exact `profile_idc` values and coding tools admitted by the decoder.
/// Progressive 8-bit 4:2:0 framing with one slice group and raster slice order is required across
/// every tier; interlaced, high bit-depth, non-4:2:0 chroma, FMO/ASO, SP/SI, data partitioning,
/// and lossless transform bypass are unconditionally refused.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AdmittedH264ProfileTier {
    /// Strict Constrained Baseline progressive 8-bit 4:2:0: `profile_idc == 66`, CAVLC only,
    /// I and P slices only (no CABAC, no B-slices, no 8x8 transform, no scaling matrices, no
    /// weighted prediction).
    ConstrainedBaseline8Bit420 = 1,
    /// Baseline + Main progressive 8-bit 4:2:0: `profile_idc in {66, 77}`, CAVLC + CABAC,
    /// I/P/B slices with DPB reordering, weighted prediction, MMCO/LTR, POC 0/1/2 (no 8x8
    /// transform or High-profile scaling matrices).
    BaselineAndMain8Bit420 = 2,
    /// Full first admitted progressive 8-bit 4:2:0 subset: `profile_idc in {66, 77, 100}`,
    /// CAVLC + CABAC, I/P/B slices, 4x4 & 8x8 transforms, default/custom scaling matrices,
    /// weighted prediction, MMCO/LTR, and POC types 0, 1, and 2.
    BaselineMainHigh8Bit420 = 3,
}

impl AdmittedH264ProfileTier {
    /// Numeric tag for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Parses a tier from its canonical numeric tag.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::ConstrainedBaseline8Bit420),
            2 => Some(Self::BaselineAndMain8Bit420),
            3 => Some(Self::BaselineMainHigh8Bit420),
            _ => None,
        }
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConstrainedBaseline8Bit420 => "constrained_baseline_8bit_420",
            Self::BaselineAndMain8Bit420 => "baseline_and_main_8bit_420",
            Self::BaselineMainHigh8Bit420 => "baseline_main_high_8bit_420",
        }
    }

    /// Whether `profile_idc` is admitted by this tier.
    #[must_use]
    pub const fn admits_profile_idc(self, profile_idc: u8) -> bool {
        match self {
            Self::ConstrainedBaseline8Bit420 => profile_idc == PROFILE_IDC_BASELINE,
            Self::BaselineAndMain8Bit420 => {
                matches!(profile_idc, PROFILE_IDC_BASELINE | PROFILE_IDC_MAIN)
            }
            Self::BaselineMainHigh8Bit420 => matches!(
                profile_idc,
                PROFILE_IDC_BASELINE | PROFILE_IDC_MAIN | PROFILE_IDC_HIGH
            ),
        }
    }

    /// Default tool permissions implied by this profile tier.
    #[must_use]
    pub const fn default_tools(self) -> H264SubsetToolPolicy {
        match self {
            Self::ConstrainedBaseline8Bit420 => H264SubsetToolPolicy {
                allow_cabac: false,
                allow_b_slices: false,
                allow_8x8_transform: false,
                allow_scaling_matrices: false,
                allow_weighted_pred: false,
                allow_poc_type1: true,
                require_constraint_set1_for_baseline: false,
            },
            Self::BaselineAndMain8Bit420 => H264SubsetToolPolicy {
                allow_cabac: true,
                allow_b_slices: true,
                allow_8x8_transform: false,
                allow_scaling_matrices: false,
                allow_weighted_pred: true,
                allow_poc_type1: true,
                require_constraint_set1_for_baseline: false,
            },
            Self::BaselineMainHigh8Bit420 => H264SubsetToolPolicy {
                allow_cabac: true,
                allow_b_slices: true,
                allow_8x8_transform: true,
                allow_scaling_matrices: true,
                allow_weighted_pred: true,
                allow_poc_type1: true,
                require_constraint_set1_for_baseline: false,
            },
        }
    }
}

/// Fine-grained coding-tool admission flags bounded by the active [`AdmittedH264ProfileTier`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H264SubsetToolPolicy {
    /// Admit CABAC entropy coding (`entropy_coding_mode_flag == 1`).
    pub allow_cabac: bool,
    /// Admit B slices (`slice_type % 5 == 1`) with DPB display reordering.
    pub allow_b_slices: bool,
    /// Admit 8x8 inverse transform (`transform_8x8_mode_flag == 1`).
    pub allow_8x8_transform: bool,
    /// Admit explicit SPS/PPS scaling matrices (`*_scaling_matrix_present_flag == 1`).
    pub allow_scaling_matrices: bool,
    /// Admit explicit or implicit weighted prediction (`weighted_pred_flag` / `weighted_bipred_idc`).
    pub allow_weighted_pred: bool,
    /// Admit progressive POC type 1 (`pic_order_cnt_type == 1`).
    pub allow_poc_type1: bool,
    /// When `profile_idc == 66`, require `constraint_set1_flag` (strict Constrained Baseline).
    pub require_constraint_set1_for_baseline: bool,
}

impl H264SubsetToolPolicy {
    /// Validates that no tool flag exceeds what `tier` permits.
    #[must_use]
    pub const fn is_within_tier(self, tier: AdmittedH264ProfileTier) -> bool {
        let ceiling = tier.default_tools();
        (!self.allow_cabac || ceiling.allow_cabac)
            && (!self.allow_b_slices || ceiling.allow_b_slices)
            && (!self.allow_8x8_transform || ceiling.allow_8x8_transform)
            && (!self.allow_scaling_matrices || ceiling.allow_scaling_matrices)
            && (!self.allow_weighted_pred || ceiling.allow_weighted_pred)
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.bool(self.allow_cabac);
        enc.bool(self.allow_b_slices);
        enc.bool(self.allow_8x8_transform);
        enc.bool(self.allow_scaling_matrices);
        enc.bool(self.allow_weighted_pred);
        enc.bool(self.allow_poc_type1);
        enc.bool(self.require_constraint_set1_for_baseline);
    }
}

/// Static, machine-readable honest capability matrix for `FSS-124`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H264SubsetCapabilityMatrix {
    /// Immutable generation label.
    pub generation: &'static str,
    /// Underlying scalar reference decoder generation label.
    pub scalar_decoder_generation: &'static str,
    /// Admitted `profile_idc` values in the full progressive 8-bit 4:2:0 subset.
    pub admitted_profile_idcs: &'static [u8],
    /// Explicitly refused `profile_idc` values (never approximated).
    pub explicitly_refused_profile_idcs: &'static [u8],
    /// Admitted `chroma_format_idc` (`1` == 4:2:0 only).
    pub admitted_chroma_format_idc: u8,
    /// Admitted sample bit depth (8-bit only).
    pub admitted_bit_depth: u8,
    /// Whether progressive frames (`frame_mbs_only_flag == 1`) are required.
    pub progressive_only: bool,
    /// Whether interlaced / PAFF / MBAFF streams are refused.
    pub refuses_interlaced: bool,
    /// Whether FMO (`num_slice_groups > 1`) and ASO are refused.
    pub refuses_fmo_and_aso: bool,
    /// Whether data-partitioned slices (NAL types 2..=4) are refused.
    pub refuses_data_partitioning: bool,
    /// Whether SP/SI switching slices are refused.
    pub refuses_switching_slices: bool,
    /// Whether lossless transform bypass is refused.
    pub refuses_lossless_bypass: bool,
    /// Admitted POC types (`[0, 1, 2]`).
    pub admitted_poc_types: &'static [u8],
    /// Maximum supported coded width under `H264_CONTRACT`.
    pub contract_max_width: u32,
    /// Maximum supported coded height under `H264_CONTRACT`.
    pub contract_max_height: u32,
}

impl H264SubsetCapabilityMatrix {
    /// Returns the canonical static capability matrix for `fss-codec-h264`.
    #[must_use]
    pub const fn canonical() -> Self {
        Self {
            generation: H264_ADMITTED_SUBSET_GENERATION,
            scalar_decoder_generation: H264_SCALAR_DECODER_GENERATION,
            admitted_profile_idcs: &[PROFILE_IDC_BASELINE, PROFILE_IDC_MAIN, PROFILE_IDC_HIGH],
            explicitly_refused_profile_idcs: &[
                PROFILE_IDC_CAVLC_444,
                83, // Scalable Baseline
                86, // Scalable High
                PROFILE_IDC_EXTENDED,
                PROFILE_IDC_HIGH_10,
                118, // Multiview High
                PROFILE_IDC_HIGH_422,
                128, // Stereo High
                PROFILE_IDC_HIGH_444,
            ],
            admitted_chroma_format_idc: 1,
            admitted_bit_depth: 8,
            progressive_only: true,
            refuses_interlaced: true,
            refuses_fmo_and_aso: true,
            refuses_data_partitioning: true,
            refuses_switching_slices: true,
            refuses_lossless_bypass: true,
            admitted_poc_types: &[0, 1, 2],
            contract_max_width: H264_CONTRACT.bounds.max_axis,
            contract_max_height: H264_CONTRACT.bounds.max_axis,
        }
    }
}

/// Complete, digest-pinned admitted H.264 subset policy (`FSS-124`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H264SubsetPolicy {
    /// Admitted profile tier.
    pub tier: AdmittedH264ProfileTier,
    /// Explicit tool-level admission rules bounded by `tier`.
    pub tools: H264SubsetToolPolicy,
    /// Maximum admitted H.264 `level_idc` (e.g., `31` for 3.1, `41` for 4.1, `51` for 5.1,
    /// `62` for 6.2). Any SPS declaring a higher `level_idc` is refused.
    pub max_level_idc: u8,
    /// Hard decoder dimension/NAL/slice/reference bounds validated against `H264_CONTRACT`.
    pub limits: DecoderLimits,
    /// ContractBasis digest pinned to this decode session.
    pub contract_basis_digest: ContentDigest,
    /// Privacy policy digest pinned to this decode session (`INV-054`).
    pub privacy_policy_digest: ContentDigest,
    /// Scheduling lane used for `FSS-121` media pressure degradation decisions.
    pub scheduling_lane: MediaSchedulingLane,
    /// Maximum NAL units permitted under the session generation lease.
    pub max_nal_units: u64,
    /// Maximum deterministic work units permitted under the session generation lease.
    pub max_work_units: u64,
    /// Maximum decoded output pictures permitted under the session generation lease.
    pub max_output_pictures: u64,
    /// When `true`, unadmitted profiles/levels/tools emit a typed
    /// `SourcePreservedUnsupportedSubset` receipt preserving source custody intact rather than
    /// aborting with an opaque error.
    pub preserve_source_bytes_on_refusal: bool,
    /// Maximum tolerated backward timestamp skew (nanoseconds) before failing closed.
    pub max_clock_skew_ns: i128,
}

impl H264SubsetPolicy {
    /// Validates every hard ceiling, non-lab digest invariant, and tier-tool consistency rule.
    ///
    /// # Errors
    /// Returns [`H264SubsetError::InvalidPolicy`] or [`H264SubsetError::LabDigestRefused`].
    pub fn validate(&self) -> Result<(), H264SubsetError> {
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(H264SubsetError::LabDigestRefused);
        }
        if !self.tools.is_within_tier(self.tier) {
            return Err(H264SubsetError::InvalidPolicy(
                "tool policy enables coding tools disallowed by profile tier",
            ));
        }
        if self.max_level_idc < 9 || self.max_level_idc > 62 {
            return Err(H264SubsetError::InvalidPolicy(
                "max_level_idc must lie within ITU-T H.264 Table A-1 range 9..=62",
            ));
        }
        if self.max_nal_units == 0 || self.max_work_units == 0 || self.max_output_pictures == 0 {
            return Err(H264SubsetError::InvalidPolicy(
                "session NAL, work, and output-picture budgets must be positive",
            ));
        }
        if self.max_clock_skew_ns < 0 {
            return Err(H264SubsetError::InvalidPolicy(
                "max_clock_skew_ns must be non-negative",
            ));
        }
        H264_CONTRACT
            .admits_limits(
                self.limits.max_width,
                self.limits.max_height,
                self.limits.max_nal_bytes as u64,
                self.limits.max_pictures,
            )
            .map_err(|_| {
                H264SubsetError::InvalidPolicy("DecoderLimits exceed H264_CONTRACT ceilings")
            })?;
        Ok(())
    }

    /// Canonical SHA-256 policy digest (`SCHEMA-DOMAIN-H264-SUBSET-POLICY-001`).
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(H264_SUBSET_POLICY_DOMAIN);
        enc.text(H264_ADMITTED_SUBSET_GENERATION);
        enc.text(H264_SCALAR_DECODER_GENERATION);
        enc.u8(self.tier.code());
        self.tools.encode_into(&mut enc);
        enc.u8(self.max_level_idc);
        enc.u32(self.limits.max_width);
        enc.u32(self.limits.max_height);
        enc.u32(self.limits.max_macroblocks);
        enc.u64(self.limits.max_pictures);
        enc.u64(self.limits.max_nal_bytes as u64);
        enc.u32(self.limits.max_slices_per_picture);
        enc.u32(self.limits.max_reference_frames);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.privacy_policy_digest);
        enc.text(self.scheduling_lane.as_str());
        enc.u64(self.max_nal_units);
        enc.u64(self.max_work_units);
        enc.u64(self.max_output_pictures);
        enc.bool(self.preserve_source_bytes_on_refusal);
        enc.bytes(&self.max_clock_skew_ns.to_be_bytes());
        // Mandatory non-authority lock encoded directly into the policy digest.
        enc.bool(false); // grants_effect_authority
        enc.bool(false); // may_claim_source_evidence
        ContentDigest::sha256(&enc.finish())
    }
}

/// Explicit per-call authority & privacy projection capability (`INV-010`, `INV-041`, `INV-054`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H264DecodeAuthority {
    /// Explicit decode authorization bit (must be `true`).
    pub authorized: bool,
    /// Non-empty bounded principal identity.
    pub principal: String,
    /// Explicit privacy-projection permission for emitting derived pixels.
    pub privacy_projection_allowed: bool,
    /// Pinned ContractBasis digest (must match session policy).
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy-policy digest (must match session policy).
    pub privacy_policy_digest: ContentDigest,
}

impl H264DecodeAuthority {
    /// Validates explicit authority, principal bounds, privacy projection, and pinned digests.
    ///
    /// # Errors
    /// Returns [`H264SubsetError::Unauthorized`], [`H264SubsetError::PrivacyProjectionRefused`],
    /// [`H264SubsetError::ContractBasisMismatch`], or [`H264SubsetError::LabDigestRefused`].
    pub fn validate_against(&self, policy: &H264SubsetPolicy) -> Result<(), H264SubsetError> {
        if !self.authorized
            || self.principal.trim().is_empty()
            || self.principal.len() > MAX_H264_SUBSET_ID_BYTES
        {
            return Err(H264SubsetError::Unauthorized);
        }
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(H264SubsetError::LabDigestRefused);
        }
        if self.contract_basis_digest != policy.contract_basis_digest {
            return Err(H264SubsetError::ContractBasisMismatch);
        }
        if !self.privacy_projection_allowed
            || self.privacy_policy_digest != policy.privacy_policy_digest
        {
            return Err(H264SubsetError::PrivacyProjectionRefused);
        }
        Ok(())
    }
}

/// Typed reason why an H.264 bitstream falls outside the active admitted profile subset.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum H264SubsetRefusalReason {
    /// `profile_idc` is outside the active [`AdmittedH264ProfileTier`] (e.g., High 10, High 4:2:2,
    /// High 4:4:4, Extended, SVC/MVC, or High under a Baseline/Main policy).
    UnsupportedProfile {
        /// Signalled `profile_idc`.
        profile_idc: u8,
    },
    /// Baseline SPS omitted required `constraint_set1_flag` under strict constrained mode.
    MissingConstrainedBaselineFlag {
        /// Raw constraint-flags byte.
        constraint_flags: u8,
    },
    /// SPS `level_idc` exceeds `policy.max_level_idc`.
    LevelExceedsPolicy {
        /// Signalled `level_idc`.
        level_idc: u8,
        /// Configured ceiling `max_level_idc`.
        max_level_idc: u8,
    },
    /// Non-4:2:0 chroma format or >8-bit luma/chroma sample depth.
    UnsupportedSampleFormat,
    /// Lossless `qpprime_y_zero_transform_bypass_flag` enabled.
    UnsupportedTransformBypass,
    /// Interlaced / PAFF / MBAFF (`frame_mbs_only_flag == 0`).
    UnsupportedInterlaced,
    /// Multiple slice groups (FMO) or arbitrary slice order (ASO).
    UnsupportedSliceGroupsOrAso,
    /// Data-partitioned slice NAL unit (types 2..=4).
    UnsupportedDataPartitioning,
    /// SP or SI switching slice (`slice_type % 5 in {3, 4}`).
    UnsupportedSwitchingSlice,
    /// CABAC entropy coding enabled when disallowed by active tier/tool policy.
    DisallowedCabac,
    /// B-slice encountered when disallowed by active tier/tool policy.
    DisallowedBSlice,
    /// 8x8 transform enabled in PPS when disallowed by active tier/tool policy.
    DisallowedTransform8x8,
    /// SPS or PPS scaling matrix enabled when disallowed by active tier/tool policy.
    DisallowedScalingMatrix,
    /// Weighted prediction enabled in PPS when disallowed by active tier/tool policy.
    DisallowedWeightedPrediction,
    /// POC type 1 signalled when disallowed by active tool policy.
    DisallowedPocType1,
}

impl H264SubsetRefusalReason {
    /// Stable canonical tag for receipts and JSONL logs.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::UnsupportedProfile { .. } => "unsupported_profile",
            Self::MissingConstrainedBaselineFlag { .. } => "missing_constrained_baseline_flag",
            Self::LevelExceedsPolicy { .. } => "level_exceeds_policy",
            Self::UnsupportedSampleFormat => "unsupported_sample_format",
            Self::UnsupportedTransformBypass => "unsupported_transform_bypass",
            Self::UnsupportedInterlaced => "unsupported_interlaced",
            Self::UnsupportedSliceGroupsOrAso => "unsupported_slice_groups_or_aso",
            Self::UnsupportedDataPartitioning => "unsupported_data_partitioning",
            Self::UnsupportedSwitchingSlice => "unsupported_switching_slice",
            Self::DisallowedCabac => "disallowed_cabac",
            Self::DisallowedBSlice => "disallowed_b_slice",
            Self::DisallowedTransform8x8 => "disallowed_transform_8x8",
            Self::DisallowedScalingMatrix => "disallowed_scaling_matrix",
            Self::DisallowedWeightedPrediction => "disallowed_weighted_prediction",
            Self::DisallowedPocType1 => "disallowed_poc_type_1",
        }
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(self.tag());
        match *self {
            Self::UnsupportedProfile { profile_idc } => enc.u8(profile_idc),
            Self::MissingConstrainedBaselineFlag { constraint_flags } => enc.u8(constraint_flags),
            Self::LevelExceedsPolicy {
                level_idc,
                max_level_idc,
            } => {
                enc.u8(level_idc);
                enc.u8(max_level_idc);
            }
            _ => {}
        }
    }
}

/// Observed H.264 profile, level, dimensions, and coding tools parsed from the bitstream.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct H264StreamProfileSummary {
    /// Observed SPS `profile_idc` (`0` if no SPS seen yet).
    pub profile_idc: u8,
    /// Observed SPS constraint flags byte.
    pub constraint_flags: u8,
    /// Observed SPS `level_idc`.
    pub level_idc: u8,
    /// Observed SPS `pic_order_cnt_type` (`0`, `1`, or `2`).
    pub poc_type: u8,
    /// Coded luma width in samples.
    pub coded_width: u32,
    /// Coded luma height in samples.
    pub coded_height: u32,
    /// Cropped display luma width in samples.
    pub display_width: u32,
    /// Cropped display luma height in samples.
    pub display_height: u32,
    /// Number of SPS NALs inspected in this batch.
    pub sps_count: u32,
    /// Number of PPS NALs inspected in this batch.
    pub pps_count: u32,
    /// Number of VCL slice NALs inspected in this batch.
    pub slice_count: u32,
    /// Whether any PPS signalled CABAC (`entropy_coding_mode_flag == 1`).
    pub cabac_used: bool,
    /// Whether any PPS signalled 8x8 transform (`transform_8x8_mode_flag == 1`).
    pub transform_8x8_used: bool,
    /// Whether any SPS or PPS signalled scaling matrices.
    pub scaling_matrix_used: bool,
    /// Whether any PPS signalled explicit/implicit weighted prediction.
    pub weighted_pred_used: bool,
    /// Whether any slice header signalled a B slice.
    pub b_slice_observed: bool,
}

impl H264StreamProfileSummary {
    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.u8(self.profile_idc);
        enc.u8(self.constraint_flags);
        enc.u8(self.level_idc);
        enc.u8(self.poc_type);
        enc.u32(self.coded_width);
        enc.u32(self.coded_height);
        enc.u32(self.display_width);
        enc.u32(self.display_height);
        enc.u32(self.sps_count);
        enc.u32(self.pps_count);
        enc.u32(self.slice_count);
        enc.bool(self.cabac_used);
        enc.bool(self.transform_8x8_used);
        enc.bool(self.scaling_matrix_used);
        enc.bool(self.weighted_pred_used);
        enc.bool(self.b_slice_observed);
    }
}

/// Non-collapsed typed outcome of one admitted-subset H.264 decode batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H264SubsetAdmissionOutcome {
    /// Stream matched the admitted profile subset and decoded cleanly.
    Decoded,
    /// Duplicate idempotent request replayed without re-running or double-charging decode.
    IdempotentReplay,
    /// Stream fell outside the admitted profile/level/tool subset; raw source bytes remain
    /// preserved intact for custody/later analysis (`KnowledgeState::NotObservable`).
    SourcePreservedUnsupportedSubset(H264SubsetRefusalReason),
    /// Active `FSS-121` media pressure rung shed non-incident decode while preserving raw source
    /// bytes intact (`KnowledgeState::NotObservable`, `Completeness::Partial`).
    SourcePreservedPressureDegraded {
        /// Active degradation rung that triggered preservation.
        rung: MediaDegradationRung,
    },
    /// Valid partial frames were emitted before cooperative cancellation, stale generation, or
    /// budget exhaustion stopped the remaining NALs.
    PartialBeforeInterrupt(DecodeEngineError),
}

impl H264SubsetAdmissionOutcome {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Decoded => "decoded",
            Self::IdempotentReplay => "idempotent_replay",
            Self::SourcePreservedUnsupportedSubset(_) => "source_preserved_unsupported_subset",
            Self::SourcePreservedPressureDegraded { .. } => "source_preserved_pressure_degraded",
            Self::PartialBeforeInterrupt(_) => "partial_before_interrupt",
        }
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(self.as_str());
        match self {
            Self::SourcePreservedUnsupportedSubset(reason) => reason.encode_into(enc),
            Self::SourcePreservedPressureDegraded { rung } => enc.u8(rung.level()),
            Self::PartialBeforeInterrupt(err) => enc.text(err.stable_code()),
            Self::Decoded | Self::IdempotentReplay => {}
        }
    }
}

/// Request submitting one custody-bound Annex-B H.264 batch to [`AdmittedH264SubsetDecoder`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H264SubsetDecodeRequest<'a> {
    /// Strictly increasing per-session batch sequence number (1-based).
    pub sequence: u64,
    /// Caller-supplied idempotency key for duplicate-delivery deduplication.
    pub idempotency_key: u64,
    /// Monotonic capture/ingest timestamp in nanoseconds (`>= 0`).
    pub observed_at_ns: TimestampNs,
    /// Verified SHA-256 source custody digest over `annex_b` bytes (never `LabPlaceholder`).
    pub source_custody_root: ContentDigest,
    /// Raw immutable Annex-B H.264 bytes from retained custody.
    pub annex_b: &'a [u8],
    /// Active `FSS-121` media pressure degradation rung.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure indicator corresponding to `pressure_rung`.
    pub resource_pressure: ResourcePressure,
    /// Whether this batch belongs to an incident-critical custody path (`INV-003`/`INV-040`).
    pub is_incident_critical: bool,
    /// When `true`, flush any remaining DPB-reordered pictures after decoding this Annex-B batch
    /// (closed-GOP / standalone clip mode).
    pub flush_stream: bool,
}

/// Sealed canonical receipt emitted for every admitted-subset H.264 batch (`FSS-124`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H264SubsetReceipt {
    /// Monotonic batch sequence number.
    pub sequence: u64,
    /// Caller idempotency key.
    pub idempotency_key: u64,
    /// Bound stream identity.
    pub stream_id: u64,
    /// Active generation lease bound to the decode session.
    pub leased_generation: Generation,
    /// Authorized principal identity.
    pub principal: String,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned [`H264SubsetPolicy`] digest.
    pub policy_digest: ContentDigest,
    /// Pinned privacy-policy digest (`INV-054`).
    pub privacy_policy_digest: ContentDigest,
    /// Immutable subset decoder generation label.
    pub decoder_generation: &'static str,
    /// Active profile tier.
    pub tier: AdmittedH264ProfileTier,
    /// Source custody root digest verified against input bytes.
    pub source_custody_root: ContentDigest,
    /// Byte length of the custody-bound Annex-B batch.
    pub source_bytes_len: u64,
    /// Observed timestamp in nanoseconds.
    pub observed_at_ns: TimestampNs,
    /// Observed stream profile, level, dimensions, and coding tools.
    pub profile_summary: H264StreamProfileSummary,
    /// Non-collapsed batch admission/decode outcome.
    pub outcome: H264SubsetAdmissionOutcome,
    /// Number of NAL units processed in this batch.
    pub nals_processed: u64,
    /// Number of decoded pictures emitted by this batch.
    pub frames_emitted: u64,
    /// Ordered SHA-256 pixel digests of emitted display-order frames (empty if preserved/skipped).
    pub frame_pixel_digests: Vec<ContentDigest>,
    /// Cumulative work units consumed after this batch.
    pub work_units_consumed: u64,
    /// Active `FSS-121` pressure rung observed at admission.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure signal.
    pub resource_pressure: ResourcePressure,
    /// Whether this batch was protected as incident-critical.
    pub is_incident_critical: bool,
    /// Orthogonal epistemic knowledge state (never flattened).
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (always [`ProvenanceClass::Derived`]).
    pub provenance_class: ProvenanceClass,
    /// Orthogonal completeness indicator.
    pub completeness: Completeness,
    /// Raw source bytes remain preserved untouched in custody.
    pub source_bytes_preserved: bool,
    /// INV-010 lock: decoded artifacts NEVER inherit source-evidence custody status.
    pub may_claim_source_evidence: bool,
    /// Plane-separation lock: media decoding NEVER grants effect authority.
    pub grants_effect_authority: bool,
    /// Non-absence lock: refusal, pressure skip, or decode never certifies physical absence.
    pub certifies_physical_absence: bool,
}

impl H264SubsetReceipt {
    /// Canonical SHA-256 receipt digest (`SCHEMA-DOMAIN-H264-SUBSET-RECEIPT-001`).
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(H264_SUBSET_RECEIPT_DOMAIN);
        enc.u64(self.sequence);
        enc.u64(self.idempotency_key);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.text(&self.principal);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.policy_digest);
        enc.digest(self.privacy_policy_digest);
        enc.text(self.decoder_generation);
        enc.u8(self.tier.code());
        enc.digest(self.source_custody_root);
        enc.u64(self.source_bytes_len);
        enc.bytes(&self.observed_at_ns.0.to_be_bytes());
        self.profile_summary.encode_into(&mut enc);
        self.outcome.encode_into(&mut enc);
        enc.u64(self.nals_processed);
        enc.u64(self.frames_emitted);
        enc.u32(self.frame_pixel_digests.len() as u32);
        for d in &self.frame_pixel_digests {
            enc.digest(*d);
        }
        enc.u64(self.work_units_consumed);
        enc.u8(self.pressure_rung.level());
        enc.text(self.resource_pressure.as_str());
        enc.bool(self.is_incident_critical);
        enc.text(self.knowledge_state.as_str());
        enc.text(self.provenance_class.as_str());
        enc.text(self.completeness.as_str());
        enc.bool(self.source_bytes_preserved);
        enc.bool(self.may_claim_source_evidence);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_physical_absence);
        ContentDigest::sha256(&enc.finish())
    }

    /// Bounded, secret-free and raw-media-free structured JSONL record for proof logs.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro_cmd: &str) -> String {
        format!(
            concat!(
                "{{\"schema_version\":\"1.0\",",
                "\"requirement\":\"FSS-124\",",
                "\"scenario\":\"{}\",",
                "\"sequence\":{},",
                "\"stream_id\":{},",
                "\"generation\":{},",
                "\"decoder_generation\":\"{}\",",
                "\"tier\":\"{}\",",
                "\"profile_idc\":{},",
                "\"level_idc\":{},",
                "\"poc_type\":{},",
                "\"dimensions\":[{},{}],",
                "\"outcome\":\"{}\",",
                "\"frames_emitted\":{},",
                "\"nals_processed\":{},",
                "\"work_units_consumed\":{},",
                "\"pressure_rung\":\"{}\",",
                "\"resource_pressure\":\"{}\",",
                "\"incident_critical\":{},",
                "\"knowledge_state\":\"{}\",",
                "\"provenance_class\":\"{}\",",
                "\"completeness\":\"{}\",",
                "\"source_bytes_preserved\":{},",
                "\"may_claim_source_evidence\":{},",
                "\"grants_effect_authority\":{},",
                "\"certifies_physical_absence\":{},",
                "\"source_custody_root\":\"{}\",",
                "\"policy_digest\":\"{}\",",
                "\"receipt_digest\":\"{}\",",
                "\"repro\":\"{}\"}}"
            ),
            escape_json(scenario),
            self.sequence,
            self.stream_id,
            self.leased_generation.0,
            self.decoder_generation,
            self.tier.as_str(),
            self.profile_summary.profile_idc,
            self.profile_summary.level_idc,
            self.profile_summary.poc_type,
            self.profile_summary.display_width,
            self.profile_summary.display_height,
            self.outcome.as_str(),
            self.frames_emitted,
            self.nals_processed,
            self.work_units_consumed,
            self.pressure_rung.as_str(),
            self.resource_pressure.as_str(),
            self.is_incident_critical,
            self.knowledge_state.as_str(),
            self.provenance_class.as_str(),
            self.completeness.as_str(),
            self.source_bytes_preserved,
            self.may_claim_source_evidence,
            self.grants_effect_authority,
            self.certifies_physical_absence,
            self.source_custody_root.to_text(),
            self.policy_digest.to_text(),
            self.receipt_digest().to_text(),
            escape_json(repro_cmd),
        )
    }
}

/// Batch output pairing reconstructed display-order frames with the sealed [`H264SubsetReceipt`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H264SubsetBatchResult {
    /// Reconstructed display-order pictures with verified `INV-010` lineage (empty when
    /// source-preserved, replayed, or buffered pending reorder flush).
    pub pictures: Vec<LeasedH264Picture>,
    /// Sealed canonical receipt for this batch.
    pub receipt: H264SubsetReceipt,
}

/// Terminal drain/cancel/quarantine audit receipt (`SCHEMA-DOMAIN-H264-SUBSET-AUDIT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H264SubsetDrainAudit {
    /// Bound stream identity.
    pub stream_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned ContractBasis digest.
    pub contract_basis_digest: ContentDigest,
    /// Terminal lifecycle state.
    pub terminal_state: DecodeEngineState,
    /// Final pressure rung observed in the session.
    pub final_pressure_rung: MediaDegradationRung,
    /// Count of admitted batches decoded cleanly.
    pub batches_decoded: u64,
    /// Count of idempotent replays served without double-charging.
    pub batches_replayed: u64,
    /// Count of unadmitted profile/tool batches preserved as raw source custody.
    pub batches_source_preserved_unsupported: u64,
    /// Count of non-incident batches preserved as raw source custody due to pressure.
    pub batches_pressure_degraded: u64,
    /// Total display-order frames emitted across the session.
    pub frames_emitted: u64,
    /// Total NAL units admitted and decoded.
    pub nals_processed: u64,
    /// Total deterministic work units consumed.
    pub work_units_consumed: u64,
    /// Last accepted batch sequence number.
    pub last_sequence: u64,
    /// Last emitted receipt digest (or zero digest if no batches ran).
    pub last_receipt_digest: ContentDigest,
    /// Source custody remained intact throughout the session.
    pub source_custody_intact: bool,
    /// INV-010 lock: always `false`.
    pub may_claim_source_evidence: bool,
    /// Plane-separation lock: always `false`.
    pub grants_effect_authority: bool,
    /// Non-absence lock: always `false`.
    pub certifies_physical_absence: bool,
}

impl H264SubsetDrainAudit {
    /// Canonical SHA-256 audit digest (`SCHEMA-DOMAIN-H264-SUBSET-AUDIT-001`).
    #[must_use]
    pub fn audit_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(H264_SUBSET_AUDIT_DOMAIN);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.text(state_as_str(self.terminal_state));
        enc.u8(self.final_pressure_rung.level());
        enc.u64(self.batches_decoded);
        enc.u64(self.batches_replayed);
        enc.u64(self.batches_source_preserved_unsupported);
        enc.u64(self.batches_pressure_degraded);
        enc.u64(self.frames_emitted);
        enc.u64(self.nals_processed);
        enc.u64(self.work_units_consumed);
        enc.u64(self.last_sequence);
        enc.digest(self.last_receipt_digest);
        enc.bool(self.source_custody_intact);
        enc.bool(self.may_claim_source_evidence);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_physical_absence);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Crash/restart checkpoint preserving sequence, idempotency, pressure, and audit counters
/// across a deterministic process restart (never stores raw private pixels or credentials).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H264SubsetCheckpoint {
    /// Checkpoint format version (`H264_SUBSET_CHECKPOINT_VERSION`).
    pub version: u16,
    /// Bound stream identity.
    pub stream_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Pinned policy digest (verified on resume).
    pub policy_digest: ContentDigest,
    /// Pinned ContractBasis digest (verified on resume).
    pub contract_basis_digest: ContentDigest,
    /// Last accepted batch sequence number.
    pub last_sequence: u64,
    /// Last accepted monotonic timestamp (nanoseconds).
    pub last_observed_at_ns: TimestampNs,
    /// Last observed media pressure rung.
    pub last_pressure_rung: MediaDegradationRung,
    /// Session counters carried across restart.
    pub batches_decoded: u64,
    /// Count of idempotent replays served before checkpoint.
    pub batches_replayed: u64,
    /// Count of unsupported-subset preservations before checkpoint.
    pub batches_source_preserved_unsupported: u64,
    /// Count of pressure-degraded preservations before checkpoint.
    pub batches_pressure_degraded: u64,
    /// Total frames emitted before checkpoint.
    pub frames_emitted_prior: u64,
    /// Total NAL units processed before checkpoint.
    pub nals_processed_prior: u64,
    /// Total work units consumed before checkpoint.
    pub work_units_consumed_prior: u64,
    /// Last emitted receipt digest.
    pub last_receipt_digest: ContentDigest,
    /// Bounded idempotency table: `idempotency_key -> (source_custody_root, receipt_digest)`.
    pub idempotency_entries: Vec<(u64, ContentDigest, ContentDigest)>,
}

impl H264SubsetCheckpoint {
    /// Canonical SHA-256 seal over all checkpoint payload fields.
    #[must_use]
    pub fn integrity_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.bytes(&H264_SUBSET_CHECKPOINT_MAGIC);
        enc.u32(u32::from(self.version));
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u64(self.last_sequence);
        enc.bytes(&self.last_observed_at_ns.0.to_be_bytes());
        enc.u8(self.last_pressure_rung.level());
        enc.u64(self.batches_decoded);
        enc.u64(self.batches_replayed);
        enc.u64(self.batches_source_preserved_unsupported);
        enc.u64(self.batches_pressure_degraded);
        enc.u64(self.frames_emitted_prior);
        enc.u64(self.nals_processed_prior);
        enc.u64(self.work_units_consumed_prior);
        enc.digest(self.last_receipt_digest);
        enc.u32(self.idempotency_entries.len() as u32);
        for (key, src, rcpt) in &self.idempotency_entries {
            enc.u64(*key);
            enc.digest(*src);
            enc.digest(*rcpt);
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Serializes this checkpoint with trailing integrity SHA-256 seal.
    #[must_use]
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        enc.bytes(&H264_SUBSET_CHECKPOINT_MAGIC);
        enc.u32(u32::from(self.version));
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u64(self.last_sequence);
        enc.bytes(&self.last_observed_at_ns.0.to_be_bytes());
        enc.u8(self.last_pressure_rung.level());
        enc.u64(self.batches_decoded);
        enc.u64(self.batches_replayed);
        enc.u64(self.batches_source_preserved_unsupported);
        enc.u64(self.batches_pressure_degraded);
        enc.u64(self.frames_emitted_prior);
        enc.u64(self.nals_processed_prior);
        enc.u64(self.work_units_consumed_prior);
        enc.digest(self.last_receipt_digest);
        enc.u32(self.idempotency_entries.len() as u32);
        for (key, src, rcpt) in &self.idempotency_entries {
            enc.u64(*key);
            enc.digest(*src);
            enc.digest(*rcpt);
        }
        enc.digest(self.integrity_digest());
        enc.finish()
    }

    /// Decodes and cryptographically verifies a canonical checkpoint byte buffer.
    ///
    /// # Errors
    /// Returns [`H264SubsetError::IncompatibleCheckpointVersion`] or
    /// [`H264SubsetError::CorruptCheckpoint`] on any mismatch or tampering.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, H264SubsetError> {
        let mut dec = CanonicalDecoder::new(bytes);
        let magic = dec
            .bytes()
            .map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        if magic != H264_SUBSET_CHECKPOINT_MAGIC {
            return Err(H264SubsetError::CorruptCheckpoint);
        }
        let version_u32 = dec.u32().map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let version = u16::try_from(version_u32).map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        if version != H264_SUBSET_CHECKPOINT_VERSION {
            return Err(H264SubsetError::IncompatibleCheckpointVersion {
                found: version,
                expected: H264_SUBSET_CHECKPOINT_VERSION,
            });
        }
        let stream_id = dec.u64().map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let leased_generation =
            Generation(dec.u64().map_err(|_| H264SubsetError::CorruptCheckpoint)?);
        let policy_digest = dec
            .digest()
            .map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let contract_basis_digest = dec
            .digest()
            .map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let last_sequence = dec.u64().map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let ts_bytes = dec
            .bytes()
            .map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let ts_arr: [u8; 16] = ts_bytes
            .try_into()
            .map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let last_observed_at_ns = TimestampNs(i128::from_be_bytes(ts_arr));
        let rung_u8 = dec.u8().map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let last_pressure_rung =
            MediaDegradationRung::from_level(rung_u8).ok_or(H264SubsetError::CorruptCheckpoint)?;
        let batches_decoded = dec.u64().map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let batches_replayed = dec.u64().map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let batches_source_preserved_unsupported =
            dec.u64().map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let batches_pressure_degraded =
            dec.u64().map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let frames_emitted_prior = dec.u64().map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let nals_processed_prior = dec.u64().map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let work_units_consumed_prior =
            dec.u64().map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let last_receipt_digest = dec
            .digest()
            .map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        let count = dec.u32().map_err(|_| H264SubsetError::CorruptCheckpoint)? as usize;
        if count > MAX_H264_IDEMPOTENCY_ENTRIES {
            return Err(H264SubsetError::CorruptCheckpoint);
        }
        let mut idempotency_entries = Vec::with_capacity(count.min(dec.remaining() / 74));
        let mut prev_key: Option<u64> = None;
        for _ in 0..count {
            let key = dec.u64().map_err(|_| H264SubsetError::CorruptCheckpoint)?;
            if prev_key.is_some_and(|p| p >= key) {
                return Err(H264SubsetError::CorruptCheckpoint);
            }
            prev_key = Some(key);
            let src = dec
                .digest()
                .map_err(|_| H264SubsetError::CorruptCheckpoint)?;
            let rcpt = dec
                .digest()
                .map_err(|_| H264SubsetError::CorruptCheckpoint)?;
            if src.algorithm() != DigestAlgorithm::Sha256
                || rcpt.algorithm() != DigestAlgorithm::Sha256
            {
                return Err(H264SubsetError::CorruptCheckpoint);
            }
            idempotency_entries.push((key, src, rcpt));
        }
        let stored_seal = dec
            .digest()
            .map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        dec.ensure_finished()
            .map_err(|_| H264SubsetError::CorruptCheckpoint)?;
        if stream_id == 0
            || leased_generation.get() == 0
            || last_observed_at_ns.0 < 0
            || policy_digest.algorithm() != DigestAlgorithm::Sha256
            || contract_basis_digest.algorithm() != DigestAlgorithm::Sha256
            || last_receipt_digest.algorithm() != DigestAlgorithm::Sha256
            || stored_seal.algorithm() != DigestAlgorithm::Sha256
        {
            return Err(H264SubsetError::CorruptCheckpoint);
        }
        let checkpoint = Self {
            version,
            stream_id,
            leased_generation,
            policy_digest,
            contract_basis_digest,
            last_sequence,
            last_observed_at_ns,
            last_pressure_rung,
            batches_decoded,
            batches_replayed,
            batches_source_preserved_unsupported,
            batches_pressure_degraded,
            frames_emitted_prior,
            nals_processed_prior,
            work_units_consumed_prior,
            last_receipt_digest,
            idempotency_entries,
        };
        if checkpoint.integrity_digest() != stored_seal {
            return Err(H264SubsetError::CorruptCheckpoint);
        }
        Ok(checkpoint)
    }
}

/// Typed structured errors for the admitted H.264 profile subset decoder (`FSS-124`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum H264SubsetError {
    /// Policy violated `H264_CONTRACT`, tier/tool monotonicity, or positive-bound invariants.
    InvalidPolicy(&'static str),
    /// Caller was not explicitly authorized or had an invalid principal identity.
    Unauthorized,
    /// Caller's privacy projection was denied or mismatched the session privacy policy digest.
    PrivacyProjectionRefused,
    /// Caller's `ContractBasis` digest did not match the session policy.
    ContractBasisMismatch,
    /// INV-032: `DigestAlgorithm::LabPlaceholder` was supplied on a production path.
    LabDigestRefused,
    /// Input Annex-B bytes were empty or did not match `source_custody_root`.
    SourceCustodyDigestMismatch,
    /// Batch sequence number did not strictly advance beyond the last accepted sequence.
    OutOfOrderSequence {
        /// Last accepted sequence number.
        last_sequence: u64,
        /// Rejected sequence number.
        received_sequence: u64,
    },
    /// Same idempotency key was reused with a different `source_custody_root`.
    DuplicateIdempotencyConflict {
        /// Conflicting idempotency key.
        idempotency_key: u64,
    },
    /// Monotonic timestamp was negative or regressed beyond `max_clock_skew_ns`.
    ClockSkewExceeded,
    /// Stream fell outside the active admitted profile subset while strict refusal was enabled.
    UnsupportedSubset(H264SubsetRefusalReason),
    /// Batch exceeded `MAX_H264_NALS_PER_BATCH` or another hard pre-allocation limit.
    BatchLimitExceeded,
    /// Underlying bounded decode engine error (malformed, stale generation, cancel, budget,
    /// quarantine, drained, indeterminate, missing parameter set/reference, frame-num gap).
    Engine(DecodeEngineError),
    /// Checkpoint wire version is incompatible with `H264_SUBSET_CHECKPOINT_VERSION`.
    IncompatibleCheckpointVersion {
        /// Version decoded from bytes.
        found: u16,
        /// Version supported by this binary.
        expected: u16,
    },
    /// Checkpoint bytes failed canonical decoding, integrity seal, or policy/stream binding.
    CorruptCheckpoint,
}

impl H264SubsetError {
    /// Stable canonical error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy(_) => "h264_subset_invalid_policy",
            Self::Unauthorized => "h264_subset_unauthorized",
            Self::PrivacyProjectionRefused => "h264_subset_privacy_refused",
            Self::ContractBasisMismatch => "h264_subset_contract_basis_mismatch",
            Self::LabDigestRefused => "h264_subset_lab_digest_refused",
            Self::SourceCustodyDigestMismatch => "h264_subset_source_custody_mismatch",
            Self::OutOfOrderSequence { .. } => "h264_subset_out_of_order_sequence",
            Self::DuplicateIdempotencyConflict { .. } => "h264_subset_idempotency_conflict",
            Self::ClockSkewExceeded => "h264_subset_clock_skew_exceeded",
            Self::UnsupportedSubset(_) => "h264_subset_unsupported_profile_or_tool",
            Self::BatchLimitExceeded => "h264_subset_batch_limit_exceeded",
            Self::Engine(e) => e.stable_code(),
            Self::IncompatibleCheckpointVersion { .. } => "h264_subset_incompatible_checkpoint",
            Self::CorruptCheckpoint => "h264_subset_corrupt_checkpoint",
        }
    }

    /// Non-collapsed outcome classification.
    #[must_use]
    pub const fn outcome_kind(&self) -> DecodeOutcomeKind {
        match self {
            Self::Engine(e) => e.outcome_kind(),
            _ => DecodeOutcomeKind::ExpectedError,
        }
    }

    /// Actionable safe retry / rebase / reconcile / preserve-source guidance.
    #[must_use]
    pub const fn recovery_guidance(&self) -> DecodeRecoveryGuidance {
        match self {
            Self::InvalidPolicy(_)
            | Self::LabDigestRefused
            | Self::SourceCustodyDigestMismatch
            | Self::DuplicateIdempotencyConflict { .. }
            | Self::UnsupportedSubset(_)
            | Self::BatchLimitExceeded
            | Self::IncompatibleCheckpointVersion { .. }
            | Self::CorruptCheckpoint => DecodeRecoveryGuidance::PermanentRefusal,
            Self::Unauthorized | Self::PrivacyProjectionRefused => {
                DecodeRecoveryGuidance::ObtainAuthority
            }
            Self::ContractBasisMismatch
            | Self::OutOfOrderSequence { .. }
            | Self::ClockSkewExceeded => DecodeRecoveryGuidance::RebaseGeneration,
            Self::Engine(e) => e.recovery_guidance(),
        }
    }
}

impl fmt::Display for H264SubsetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(msg) => write!(f, "invalid H.264 subset policy: {msg}"),
            Self::Unauthorized => write!(f, "H.264 subset decode caller is not authorized"),
            Self::PrivacyProjectionRefused => {
                write!(f, "H.264 subset decode privacy projection refused")
            }
            Self::ContractBasisMismatch => write!(f, "H.264 subset ContractBasis digest mismatch"),
            Self::LabDigestRefused => write!(f, "laboratory placeholder digest refused (INV-032)"),
            Self::SourceCustodyDigestMismatch => {
                write!(
                    f,
                    "Annex-B bytes did not match verified source_custody_root"
                )
            }
            Self::OutOfOrderSequence {
                last_sequence,
                received_sequence,
            } => write!(
                f,
                "out-of-order H.264 batch sequence {received_sequence} <= {last_sequence}"
            ),
            Self::DuplicateIdempotencyConflict { idempotency_key } => write!(
                f,
                "idempotency key {idempotency_key} reused with different source custody digest"
            ),
            Self::ClockSkewExceeded => write!(f, "timestamp regression exceeded max_clock_skew_ns"),
            Self::UnsupportedSubset(reason) => {
                write!(
                    f,
                    "H.264 bitstream outside admitted subset: {}",
                    reason.tag()
                )
            }
            Self::BatchLimitExceeded => write!(f, "H.264 Annex-B batch exceeded NAL limit"),
            Self::Engine(e) => write!(f, "bounded H.264 engine error: {e}"),
            Self::IncompatibleCheckpointVersion { found, expected } => write!(
                f,
                "incompatible H.264 subset checkpoint version {found} (expected {expected})"
            ),
            Self::CorruptCheckpoint => write!(f, "H.264 subset checkpoint failed integrity check"),
        }
    }
}

impl Error for H264SubsetError {}

/// Pre-decode syntax inspector that evaluates every SPS, PPS, and slice prefix against
/// [`H264SubsetPolicy`] without mutating any decoder DPB state.
#[derive(Clone, Debug)]
pub struct H264SubsetInspector {
    sps_table: BTreeMap<u8, (AvcSps, SeqParams)>,
    pps_table: BTreeMap<u8, PicParams>,
}

impl Default for H264SubsetInspector {
    fn default() -> Self {
        Self::new()
    }
}

/// Outcome of pre-decode profile/level/tool inspection over an Annex-B batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum H264InspectionVerdict {
    /// Every NAL unit in the batch satisfies the active admitted subset policy.
    Admitted(H264StreamProfileSummary),
    /// At least one SPS, PPS, or slice signalled a profile, level, or coding tool outside
    /// the active admitted subset policy.
    Refused {
        /// Typed refusal reason.
        reason: H264SubsetRefusalReason,
        /// Observed summary up to the refusal point.
        summary: H264StreamProfileSummary,
    },
}

impl H264SubsetInspector {
    /// Creates an empty inspector with no cached parameter sets.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sps_table: BTreeMap::new(),
            pps_table: BTreeMap::new(),
        }
    }

    /// Inspects an Annex-B byte slice against `policy` in a staged transaction so that a
    /// refused or malformed batch NEVER mutates cached SPS/PPS state.
    ///
    /// # Errors
    /// Returns [`H264SubsetError::BatchLimitExceeded`] or [`H264SubsetError::Engine`] on
    /// structural syntax corruption or limit overflow.
    pub fn inspect_annex_b(
        &mut self,
        annex_b: &[u8],
        policy: &H264SubsetPolicy,
    ) -> Result<H264InspectionVerdict, H264SubsetError> {
        let mut staged_sps = self.sps_table.clone();
        let mut staged_pps = self.pps_table.clone();
        let mut summary = H264StreamProfileSummary::default();
        let syntax_limits = avc_syntax_limits_for(&policy.limits);

        let mut nal_count = 0usize;
        for nal in annex_b_nal_units(annex_b) {
            nal_count += 1;
            if nal_count > MAX_H264_NALS_PER_BATCH {
                return Err(H264SubsetError::BatchLimitExceeded);
            }
            if nal.len() > policy.limits.max_nal_bytes {
                return Err(H264SubsetError::Engine(DecodeEngineError::LimitExceeded));
            }
            let (header, payload) = NalPayload::new(nal)
                .split_header()
                .map_err(|e| H264SubsetError::Engine(map_decode_error(e)))?;

            match header.unit_type {
                7 => {
                    summary.sps_count = summary.sps_count.saturating_add(1);
                    if let Some(reason) = inspect_sps_nal(
                        nal,
                        payload,
                        policy,
                        syntax_limits,
                        &mut staged_sps,
                        &mut summary,
                    )? {
                        return Ok(H264InspectionVerdict::Refused { reason, summary });
                    }
                }
                8 => {
                    summary.pps_count = summary.pps_count.saturating_add(1);
                    if let Some(reason) = inspect_pps_nal(
                        nal,
                        payload,
                        policy,
                        syntax_limits,
                        &staged_sps,
                        &mut staged_pps,
                        &mut summary,
                    )? {
                        return Ok(H264InspectionVerdict::Refused { reason, summary });
                    }
                }
                2..=4 => {
                    return Ok(H264InspectionVerdict::Refused {
                        reason: H264SubsetRefusalReason::UnsupportedDataPartitioning,
                        summary,
                    });
                }
                1 | 5 => {
                    summary.slice_count = summary.slice_count.saturating_add(1);
                    if let Some(reason) =
                        inspect_slice_nal(payload, policy, &staged_sps, &staged_pps, &mut summary)?
                    {
                        return Ok(H264InspectionVerdict::Refused { reason, summary });
                    }
                }
                _ => {}
            }
        }

        // Only commit parameter-set updates after the entire batch passes subset admission.
        self.sps_table = staged_sps;
        self.pps_table = staged_pps;
        Ok(H264InspectionVerdict::Admitted(summary))
    }
}

fn avc_syntax_limits_for(limits: &DecoderLimits) -> AvcSyntaxLimits {
    let defaults = AvcSyntaxLimits::default();
    AvcSyntaxLimits {
        max_nal_bytes: limits.max_nal_bytes,
        max_parameter_set_bytes: defaults.max_parameter_set_bytes.min(limits.max_nal_bytes),
        max_width: limits.max_width,
        max_height: limits.max_height,
        max_luma_samples: u64::from(limits.max_macroblocks) * 256,
        max_reference_frames: limits.max_reference_frames,
        max_slice_identity_bits: defaults.max_slice_identity_bits,
    }
}

fn inspect_sps_nal(
    nal: &[u8],
    payload: &[u8],
    policy: &H264SubsetPolicy,
    syntax_limits: AvcSyntaxLimits,
    staged_sps: &mut BTreeMap<u8, (AvcSps, SeqParams)>,
    summary: &mut H264StreamProfileSummary,
) -> Result<Option<H264SubsetRefusalReason>, H264SubsetError> {
    let rbsp = rbsp_from_ebsp(payload, policy.limits.max_nal_bytes)
        .map_err(|e| H264SubsetError::Engine(map_decode_error(e)))?;
    if rbsp.len() < 3 {
        return Err(H264SubsetError::Engine(DecodeEngineError::MalformedInput));
    }
    let profile_idc = rbsp[0];
    let constraint_flags = rbsp[1];
    let level_idc = rbsp[2];
    summary.profile_idc = profile_idc;
    summary.constraint_flags = constraint_flags;
    summary.level_idc = level_idc;

    if !policy.tier.admits_profile_idc(profile_idc) {
        return Ok(Some(H264SubsetRefusalReason::UnsupportedProfile {
            profile_idc,
        }));
    }
    if profile_idc == PROFILE_IDC_BASELINE
        && policy.tools.require_constraint_set1_for_baseline
        && (constraint_flags & 0x40) == 0
    {
        return Ok(Some(
            H264SubsetRefusalReason::MissingConstrainedBaselineFlag { constraint_flags },
        ));
    }
    if level_idc > policy.max_level_idc {
        return Ok(Some(H264SubsetRefusalReason::LevelExceedsPolicy {
            level_idc,
            max_level_idc: policy.max_level_idc,
        }));
    }

    let params = match parse_sps(&rbsp) {
        Ok(p) => p,
        Err(DecodeError::Unsupported(feat)) => {
            return Ok(Some(map_unsupported_feature(feat, profile_idc)));
        }
        Err(other) => return Err(H264SubsetError::Engine(map_decode_error(other))),
    };

    let admitted = match fss_packet::avc::parse_sps(nal, syntax_limits) {
        Ok(sps) => sps,
        Err(AvcError::UnsupportedProfile) => {
            return Ok(Some(H264SubsetRefusalReason::UnsupportedProfile {
                profile_idc,
            }));
        }
        Err(AvcError::UnsupportedSampleFormat) => {
            return Ok(Some(H264SubsetRefusalReason::UnsupportedSampleFormat));
        }
        Err(AvcError::UnsupportedSliceGroups) => {
            return Ok(Some(H264SubsetRefusalReason::UnsupportedSliceGroupsOrAso));
        }
        Err(AvcError::Limit) => {
            return Err(H264SubsetError::Engine(DecodeEngineError::LimitExceeded));
        }
        Err(_) => {
            return Err(H264SubsetError::Engine(DecodeEngineError::MalformedInput));
        }
    };

    summary.poc_type = params.poc_type;
    summary.coded_width = params.coded_width();
    summary.coded_height = params.coded_height();
    summary.display_width = params.display_width();
    summary.display_height = params.display_height();
    if params.scaling.is_some() {
        summary.scaling_matrix_used = true;
    }

    if params.poc_type == 1 && !policy.tools.allow_poc_type1 {
        return Ok(Some(H264SubsetRefusalReason::DisallowedPocType1));
    }
    if params.scaling.is_some() && !policy.tools.allow_scaling_matrices {
        return Ok(Some(H264SubsetRefusalReason::DisallowedScalingMatrix));
    }

    staged_sps.insert(params.id, (admitted, params));
    Ok(None)
}

fn inspect_pps_nal(
    nal: &[u8],
    payload: &[u8],
    policy: &H264SubsetPolicy,
    syntax_limits: AvcSyntaxLimits,
    staged_sps: &BTreeMap<u8, (AvcSps, SeqParams)>,
    staged_pps: &mut BTreeMap<u8, PicParams>,
    summary: &mut H264StreamProfileSummary,
) -> Result<Option<H264SubsetRefusalReason>, H264SubsetError> {
    let rbsp = rbsp_from_ebsp(payload, policy.limits.max_nal_bytes)
        .map_err(|e| H264SubsetError::Engine(map_decode_error(e)))?;
    let pps = match parse_pps(&rbsp) {
        Ok(p) => p,
        Err(DecodeError::Unsupported(feat)) => {
            return Ok(Some(map_unsupported_feature(feat, summary.profile_idc)));
        }
        Err(other) => return Err(H264SubsetError::Engine(map_decode_error(other))),
    };

    let Some((admitted_sps, _)) = staged_sps.get(&pps.sps_id) else {
        return Err(H264SubsetError::Engine(
            DecodeEngineError::MissingParameterSet,
        ));
    };
    if let Err(err) = fss_packet::avc::parse_pps(nal, admitted_sps, syntax_limits) {
        return match err {
            AvcError::UnsupportedSliceGroups => {
                Ok(Some(H264SubsetRefusalReason::UnsupportedSliceGroupsOrAso))
            }
            AvcError::Limit => Err(H264SubsetError::Engine(DecodeEngineError::LimitExceeded)),
            _ => Err(H264SubsetError::Engine(DecodeEngineError::MalformedInput)),
        };
    }

    if pps.entropy_coding_mode {
        summary.cabac_used = true;
        if !policy.tools.allow_cabac {
            return Ok(Some(H264SubsetRefusalReason::DisallowedCabac));
        }
    }
    if pps.transform_8x8_mode {
        summary.transform_8x8_used = true;
        if !policy.tools.allow_8x8_transform {
            return Ok(Some(H264SubsetRefusalReason::DisallowedTransform8x8));
        }
    }
    if pps.scaling.is_some() {
        summary.scaling_matrix_used = true;
        if !policy.tools.allow_scaling_matrices {
            return Ok(Some(H264SubsetRefusalReason::DisallowedScalingMatrix));
        }
    }
    if pps.weighted_pred || pps.weighted_bipred_idc != 0 {
        summary.weighted_pred_used = true;
        if !policy.tools.allow_weighted_pred {
            return Ok(Some(H264SubsetRefusalReason::DisallowedWeightedPrediction));
        }
    }

    staged_pps.insert(pps.id, pps);
    Ok(None)
}

fn inspect_slice_nal(
    payload: &[u8],
    policy: &H264SubsetPolicy,
    staged_sps: &BTreeMap<u8, (AvcSps, SeqParams)>,
    staged_pps: &BTreeMap<u8, PicParams>,
    summary: &mut H264StreamProfileSummary,
) -> Result<Option<H264SubsetRefusalReason>, H264SubsetError> {
    let rbsp = rbsp_from_ebsp(payload, policy.limits.max_nal_bytes)
        .map_err(|e| H264SubsetError::Engine(map_decode_error(e)))?;
    let stop =
        stop_bit_position(&rbsp).map_err(|e| H264SubsetError::Engine(map_decode_error(e)))?;
    let mut reader = BitReader::new(&rbsp, stop);
    let prefix = parse_slice_prefix(&mut reader)
        .map_err(|e| H264SubsetError::Engine(map_decode_error(e)))?;
    let folded = prefix.slice_type % 5;
    if folded == 3 || folded == 4 {
        return Ok(Some(H264SubsetRefusalReason::UnsupportedSwitchingSlice));
    }
    if folded == 1 {
        summary.b_slice_observed = true;
        if !policy.tools.allow_b_slices {
            return Ok(Some(H264SubsetRefusalReason::DisallowedBSlice));
        }
    }
    if let Some(pps) = staged_pps.get(&prefix.pps_id)
        && let Some((_, sps)) = staged_sps.get(&pps.sps_id)
        && summary.profile_idc == 0
    {
        summary.profile_idc = sps.profile_idc;
        summary.level_idc = sps.level_idc;
        summary.poc_type = sps.poc_type;
        summary.coded_width = sps.coded_width();
        summary.coded_height = sps.coded_height();
        summary.display_width = sps.display_width();
        summary.display_height = sps.display_height();
    }
    Ok(None)
}

/// Complete vertical admitted H.264 profile subset decoder (`FSS-124`).
///
/// Wraps [`BoundedH264Engine`] with explicit profile/level/tool policy enforcement,
/// `FSS-121` pressure degradation, authority/privacy projection checks, source-custody
/// verification, idempotent replay detection, monotonic sequence & clock-skew fencing,
/// crash/restart checkpointing, quarantine, indeterminate state fencing, and canonical receipts.
#[derive(Debug)]
pub struct AdmittedH264SubsetDecoder {
    policy: H264SubsetPolicy,
    policy_digest: ContentDigest,
    stream_id: u64,
    leased_generation: Generation,
    engine: BoundedH264Engine,
    inspector: H264SubsetInspector,
    last_sequence: u64,
    last_observed_at_ns: Option<TimestampNs>,
    last_pressure_rung: MediaDegradationRung,
    batches_decoded: u64,
    batches_replayed: u64,
    batches_source_preserved_unsupported: u64,
    batches_pressure_degraded: u64,
    frames_emitted_prior: u64,
    nals_processed_prior: u64,
    work_units_consumed_prior: u64,
    last_receipt_digest: ContentDigest,
    idempotency_cache: BTreeMap<u64, (ContentDigest, H264SubsetReceipt)>,
    resumed_idempotency_digests: BTreeMap<u64, (ContentDigest, ContentDigest)>,
    prior_budget_exhausted: bool,
}

impl AdmittedH264SubsetDecoder {
    /// Constructs a new admitted H.264 subset decoder after validating authority, privacy scope,
    /// policy ceilings, and generation lease.
    ///
    /// # Errors
    /// Returns [`H264SubsetError`] if policy, authority, privacy, or `H264_CONTRACT` validation fails.
    pub fn new(
        authority: &H264DecodeAuthority,
        stream_id: u64,
        leased_generation: Generation,
        policy: H264SubsetPolicy,
    ) -> Result<Self, H264SubsetError> {
        policy.validate()?;
        authority.validate_against(&policy)?;
        let lease = DecodeGenerationLease::for_contract(
            &H264_CONTRACT,
            stream_id,
            leased_generation,
            policy.max_nal_units,
            policy.max_work_units,
            policy.max_output_pictures,
        )
        .map_err(H264SubsetError::Engine)?;
        let engine =
            BoundedH264Engine::new(true, policy.limits, lease).map_err(H264SubsetError::Engine)?;
        let policy_digest = policy.policy_digest();
        Ok(Self {
            policy,
            policy_digest,
            stream_id,
            leased_generation,
            engine,
            inspector: H264SubsetInspector::new(),
            last_sequence: 0,
            last_observed_at_ns: None,
            last_pressure_rung: MediaDegradationRung::Rung0Nominal,
            batches_decoded: 0,
            batches_replayed: 0,
            batches_source_preserved_unsupported: 0,
            batches_pressure_degraded: 0,
            frames_emitted_prior: 0,
            nals_processed_prior: 0,
            work_units_consumed_prior: 0,
            last_receipt_digest: ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]),
            idempotency_cache: BTreeMap::new(),
            resumed_idempotency_digests: BTreeMap::new(),
            prior_budget_exhausted: false,
        })
    }

    /// Resumes an admitted H.264 subset decoder from a verified canonical [`H264SubsetCheckpoint`]
    /// after process restart, verifying exact stream, generation, policy, and ContractBasis pins.
    ///
    /// # Errors
    /// Returns [`H264SubsetError::CorruptCheckpoint`] if checkpoint bindings diverge from `policy`,
    /// `stream_id`, or `leased_generation`.
    pub fn resume_from_checkpoint(
        authority: &H264DecodeAuthority,
        policy: H264SubsetPolicy,
        checkpoint: &H264SubsetCheckpoint,
    ) -> Result<Self, H264SubsetError> {
        policy.validate()?;
        authority.validate_against(&policy)?;
        let expected_policy_digest = policy.policy_digest();
        if checkpoint.version != H264_SUBSET_CHECKPOINT_VERSION {
            return Err(H264SubsetError::IncompatibleCheckpointVersion {
                found: checkpoint.version,
                expected: H264_SUBSET_CHECKPOINT_VERSION,
            });
        }
        if checkpoint.stream_id == 0
            || checkpoint.leased_generation.get() == 0
            || checkpoint.last_observed_at_ns.0 < 0
            || checkpoint.policy_digest != expected_policy_digest
            || checkpoint.contract_basis_digest != policy.contract_basis_digest
            || checkpoint.last_receipt_digest.algorithm() != DigestAlgorithm::Sha256
            || checkpoint.frames_emitted_prior > policy.max_output_pictures
            || checkpoint.nals_processed_prior > policy.max_nal_units
            || checkpoint.work_units_consumed_prior > policy.max_work_units
            || checkpoint.idempotency_entries.len() > MAX_H264_IDEMPOTENCY_ENTRIES
        {
            return Err(H264SubsetError::CorruptCheckpoint);
        }
        let mut prev_key: Option<u64> = None;
        for &(key, src, rcpt) in &checkpoint.idempotency_entries {
            if prev_key.is_some_and(|p| p >= key)
                || src.algorithm() != DigestAlgorithm::Sha256
                || rcpt.algorithm() != DigestAlgorithm::Sha256
            {
                return Err(H264SubsetError::CorruptCheckpoint);
            }
            prev_key = Some(key);
        }
        let rem_nals = policy.max_nal_units - checkpoint.nals_processed_prior;
        let rem_work = policy.max_work_units - checkpoint.work_units_consumed_prior;
        let rem_pics = policy.max_output_pictures - checkpoint.frames_emitted_prior;
        let prior_budget_exhausted = rem_nals == 0 || rem_work == 0 || rem_pics == 0;
        let lease = DecodeGenerationLease::for_contract(
            &H264_CONTRACT,
            checkpoint.stream_id,
            checkpoint.leased_generation,
            rem_nals.max(1),
            rem_work.max(1),
            rem_pics.max(1),
        )
        .map_err(H264SubsetError::Engine)?;
        let engine =
            BoundedH264Engine::new(true, policy.limits, lease).map_err(H264SubsetError::Engine)?;
        let mut resumed_idempotency_digests = BTreeMap::new();
        for &(key, src, rcpt) in &checkpoint.idempotency_entries {
            resumed_idempotency_digests.insert(key, (src, rcpt));
        }
        Ok(Self {
            policy,
            policy_digest: expected_policy_digest,
            stream_id: checkpoint.stream_id,
            leased_generation: checkpoint.leased_generation,
            engine,
            inspector: H264SubsetInspector::new(),
            last_sequence: checkpoint.last_sequence,
            last_observed_at_ns: (checkpoint.last_sequence > 0)
                .then_some(checkpoint.last_observed_at_ns),
            last_pressure_rung: checkpoint.last_pressure_rung,
            batches_decoded: checkpoint.batches_decoded,
            batches_replayed: checkpoint.batches_replayed,
            batches_source_preserved_unsupported: checkpoint.batches_source_preserved_unsupported,
            batches_pressure_degraded: checkpoint.batches_pressure_degraded,
            frames_emitted_prior: checkpoint.frames_emitted_prior,
            nals_processed_prior: checkpoint.nals_processed_prior,
            work_units_consumed_prior: checkpoint.work_units_consumed_prior,
            last_receipt_digest: checkpoint.last_receipt_digest,
            idempotency_cache: BTreeMap::new(),
            resumed_idempotency_digests,
            prior_budget_exhausted,
        })
    }

    /// Current lifecycle state of the underlying bounded decode engine.
    #[must_use]
    pub const fn state(&self) -> DecodeEngineState {
        self.engine.state()
    }

    /// Pinned [`H264SubsetPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &H264SubsetPolicy {
        &self.policy
    }

    /// Canonical SHA-256 digest of the active [`H264SubsetPolicy`].
    #[must_use]
    pub const fn policy_digest(&self) -> ContentDigest {
        self.policy_digest
    }

    /// Permanently quarantines the decoder so no further pixels or receipts can be emitted.
    pub fn quarantine(&mut self) {
        self.engine.quarantine();
    }

    /// Marks the session indeterminate (e.g., unknown downstream handoff) until reconciled.
    pub fn mark_indeterminate(&mut self) {
        self.engine.mark_indeterminate();
    }

    /// Captures a canonical crash/restart checkpoint without leaking pixels or credentials.
    #[must_use]
    pub fn checkpoint(&self) -> H264SubsetCheckpoint {
        let mut merged: BTreeMap<u64, (ContentDigest, ContentDigest)> =
            self.resumed_idempotency_digests.clone();
        for (&key, (src, rcpt)) in &self.idempotency_cache {
            merged.insert(key, (*src, rcpt.receipt_digest()));
        }
        let mut entries: Vec<(u64, ContentDigest, ContentDigest)> = merged
            .into_iter()
            .map(|(key, (src, rcpt))| (key, src, rcpt))
            .collect();
        if entries.len() > MAX_H264_IDEMPOTENCY_ENTRIES {
            let drain_count = entries.len() - MAX_H264_IDEMPOTENCY_ENTRIES;
            entries.drain(..drain_count);
        }
        H264SubsetCheckpoint {
            version: H264_SUBSET_CHECKPOINT_VERSION,
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            last_sequence: self.last_sequence,
            last_observed_at_ns: self.last_observed_at_ns.unwrap_or(TimestampNs(0)),
            last_pressure_rung: self.last_pressure_rung,
            batches_decoded: self.batches_decoded,
            batches_replayed: self.batches_replayed,
            batches_source_preserved_unsupported: self.batches_source_preserved_unsupported,
            batches_pressure_degraded: self.batches_pressure_degraded,
            frames_emitted_prior: self
                .frames_emitted_prior
                .saturating_add(self.engine.budget().emitted_pictures()),
            nals_processed_prior: self
                .nals_processed_prior
                .saturating_add(self.engine.budget().used_units()),
            work_units_consumed_prior: self
                .work_units_consumed_prior
                .saturating_add(self.engine.budget().used_work_units()),
            last_receipt_digest: self.last_receipt_digest,
            idempotency_entries: entries,
        }
    }

    /// Admits and decodes one custody-bound Annex-B H.264 batch under explicit authority,
    /// generation fencing, cooperative cancellation, profile/level/tool subset policy, and
    /// `FSS-121` pressure degradation.
    ///
    /// # Errors
    /// Returns a typed [`H264SubsetError`] carrying its stable code and recovery guidance.
    pub fn decode_batch(
        &mut self,
        authority: &H264DecodeAuthority,
        request: &H264SubsetDecodeRequest<'_>,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<H264SubsetBatchResult, H264SubsetError> {
        self.ensure_active()?;
        authority.validate_against(&self.policy)?;

        // INV-032 & source-custody binding: refuse lab placeholders and verify exact byte digest.
        if request.source_custody_root.is_laboratory() {
            return Err(H264SubsetError::LabDigestRefused);
        }
        if request.annex_b.is_empty()
            || ContentDigest::sha256(request.annex_b) != request.source_custody_root
        {
            return Err(H264SubsetError::SourceCustodyDigestMismatch);
        }
        if request.observed_at_ns.0 < 0 {
            return Err(H264SubsetError::ClockSkewExceeded);
        }

        // Pre-work generation lease & cancellation checks BEFORE idempotent replay or state mutation.
        self.engine
            .lease()
            .revalidate(current_generation())
            .map_err(H264SubsetError::Engine)?;
        if is_cancelled() {
            return Err(H264SubsetError::Engine(DecodeEngineError::Cancelled));
        }

        // Idempotency deduplication & conflict detection BEFORE sequence mutation.
        if let Some((orig_src, cached)) = self.idempotency_cache.get(&request.idempotency_key) {
            if *orig_src != request.source_custody_root {
                return Err(H264SubsetError::DuplicateIdempotencyConflict {
                    idempotency_key: request.idempotency_key,
                });
            }
            self.batches_replayed = self.batches_replayed.saturating_add(1);
            let mut replay = cached.clone();
            replay.outcome = H264SubsetAdmissionOutcome::IdempotentReplay;
            replay.frames_emitted = 0;
            replay.frame_pixel_digests.clear();
            self.last_receipt_digest = replay.receipt_digest();
            return Ok(H264SubsetBatchResult {
                pictures: Vec::new(),
                receipt: replay,
            });
        }
        if let Some(&(orig_src, _)) = self
            .resumed_idempotency_digests
            .get(&request.idempotency_key)
        {
            if orig_src != request.source_custody_root {
                return Err(H264SubsetError::DuplicateIdempotencyConflict {
                    idempotency_key: request.idempotency_key,
                });
            }
            self.batches_replayed = self.batches_replayed.saturating_add(1);
            let receipt = self.build_receipt(
                authority,
                request,
                H264StreamProfileSummary::default(),
                H264SubsetAdmissionOutcome::IdempotentReplay,
                0,
                Vec::new(),
                KnowledgeState::Estimated,
                Completeness::Partial,
            );
            self.last_receipt_digest = receipt.receipt_digest();
            return Ok(H264SubsetBatchResult {
                pictures: Vec::new(),
                receipt,
            });
        }

        // Strict sequence monotonicity and bounded clock-skew validation.
        if request.sequence <= self.last_sequence {
            return Err(H264SubsetError::OutOfOrderSequence {
                last_sequence: self.last_sequence,
                received_sequence: request.sequence,
            });
        }
        if let Some(prev_ts) = self.last_observed_at_ns
            && request.observed_at_ns.0 < prev_ts.0
        {
            let regression = prev_ts.0 - request.observed_at_ns.0;
            if regression > self.policy.max_clock_skew_ns {
                return Err(H264SubsetError::ClockSkewExceeded);
            }
        }

        if self.prior_budget_exhausted {
            return Err(H264SubsetError::Engine(
                DecodeEngineError::BudgetExhausted {
                    requested: 1,
                    remaining: 0,
                },
            ));
        }

        self.last_pressure_rung = request.pressure_rung;

        // FSS-121 media pressure ladder: non-incident batches degrade cleanly at Rung 5/6
        // while preserving raw source bytes; incident-critical paths remain protected (INV-003/040).
        let pressure_shed = !request.is_incident_critical
            && matches!(
                request.pressure_rung,
                MediaDegradationRung::Rung5RejectNewOptionalWork
                    | MediaDegradationRung::Rung6MarkObservabilityDegraded
            );
        if pressure_shed {
            self.last_sequence = request.sequence;
            self.last_observed_at_ns = Some(
                self.last_observed_at_ns
                    .map_or(request.observed_at_ns, |p| p.max(request.observed_at_ns)),
            );
            self.batches_pressure_degraded = self.batches_pressure_degraded.saturating_add(1);
            let receipt = self.build_receipt(
                authority,
                request,
                H264StreamProfileSummary::default(),
                H264SubsetAdmissionOutcome::SourcePreservedPressureDegraded {
                    rung: request.pressure_rung,
                },
                0,
                Vec::new(),
                KnowledgeState::NotObservable,
                Completeness::Partial,
            );
            self.record_idempotency(
                request.idempotency_key,
                request.source_custody_root,
                receipt.clone(),
            );
            return Ok(H264SubsetBatchResult {
                pictures: Vec::new(),
                receipt,
            });
        }

        // Pre-decode profile, level, and coding-tool subset gate on a staged inspector copy so
        // failed/cancelled engine decodes cannot pollute persistent SPS/PPS inspection state.
        let mut staged_inspector = self.inspector.clone();
        let summary = match staged_inspector.inspect_annex_b(request.annex_b, &self.policy)? {
            H264InspectionVerdict::Admitted(summary) => summary,
            H264InspectionVerdict::Refused { reason, summary } => {
                if !self.policy.preserve_source_bytes_on_refusal {
                    return Err(H264SubsetError::UnsupportedSubset(reason));
                }
                self.last_sequence = request.sequence;
                self.last_observed_at_ns = Some(
                    self.last_observed_at_ns
                        .map_or(request.observed_at_ns, |p| p.max(request.observed_at_ns)),
                );
                self.batches_source_preserved_unsupported =
                    self.batches_source_preserved_unsupported.saturating_add(1);
                let receipt = self.build_receipt(
                    authority,
                    request,
                    summary,
                    H264SubsetAdmissionOutcome::SourcePreservedUnsupportedSubset(reason),
                    0,
                    Vec::new(),
                    KnowledgeState::NotObservable,
                    Completeness::NotObservable,
                );
                self.record_idempotency(
                    request.idempotency_key,
                    request.source_custody_root,
                    receipt.clone(),
                );
                return Ok(H264SubsetBatchResult {
                    pictures: Vec::new(),
                    receipt,
                });
            }
        };

        // Decode through the bounded pure-Rust scalar engine.
        let outcome = self.engine.decode_annex_b_bounded(
            true,
            request.annex_b,
            request.source_custody_root,
            &mut current_generation,
            &mut is_cancelled,
        );
        let mut pictures = outcome.pictures;
        let units_processed = outcome.units_processed;

        if let Some(err) = outcome.stopped_by {
            if pictures.is_empty() {
                return Err(H264SubsetError::Engine(err));
            }
            // Valid frames emitted before interruption are preserved with explicit partiality.
            self.inspector = staged_inspector;
            self.last_sequence = request.sequence;
            self.last_observed_at_ns = Some(
                self.last_observed_at_ns
                    .map_or(request.observed_at_ns, |p| p.max(request.observed_at_ns)),
            );
            let digests = pictures.iter().map(|p| p.lineage().pixel_sha256).collect();
            let receipt = self.build_receipt(
                authority,
                request,
                summary,
                H264SubsetAdmissionOutcome::PartialBeforeInterrupt(err),
                units_processed,
                digests,
                KnowledgeState::Estimated,
                Completeness::Partial,
            );
            self.last_receipt_digest = receipt.receipt_digest();
            return Ok(H264SubsetBatchResult { pictures, receipt });
        }

        // Optional closed-GOP display-order flush.
        if request.flush_stream {
            let (flushed, _) = self
                .engine
                .finish(true, &mut current_generation, &mut is_cancelled)
                .map_err(H264SubsetError::Engine)?;
            pictures.extend(flushed);
        }

        self.inspector = staged_inspector;
        self.last_sequence = request.sequence;
        self.last_observed_at_ns = Some(
            self.last_observed_at_ns
                .map_or(request.observed_at_ns, |p| p.max(request.observed_at_ns)),
        );
        self.batches_decoded = self.batches_decoded.saturating_add(1);
        let digests = pictures.iter().map(|p| p.lineage().pixel_sha256).collect();
        let receipt = self.build_receipt(
            authority,
            request,
            summary,
            H264SubsetAdmissionOutcome::Decoded,
            units_processed,
            digests,
            KnowledgeState::Known,
            Completeness::Complete,
        );
        self.record_idempotency(
            request.idempotency_key,
            request.source_custody_root,
            receipt.clone(),
        );
        Ok(H264SubsetBatchResult { pictures, receipt })
    }

    /// Flushes remaining display-order frames from the DPB and seals a terminal
    /// [`H264SubsetDrainAudit`].
    ///
    /// # Errors
    /// Returns [`H264SubsetError`] if unauthorized, stale, cancelled, drained, or incomplete.
    pub fn finish(
        &mut self,
        authority: &H264DecodeAuthority,
        current_generation: impl FnMut() -> Generation,
        is_cancelled: impl FnMut() -> bool,
    ) -> Result<(Vec<LeasedH264Picture>, H264SubsetDrainAudit), H264SubsetError> {
        authority.validate_against(&self.policy)?;
        let (pictures, _) = self
            .engine
            .finish(true, current_generation, is_cancelled)
            .map_err(H264SubsetError::Engine)?;
        let audit = self.build_audit(DecodeEngineState::Drained);
        Ok((pictures, audit))
    }

    /// Finalizes a cooperatively cancelled session into terminal [`DecodeEngineState::Drained`]
    /// and emits a sealed [`H264SubsetDrainAudit`].
    ///
    /// # Errors
    /// Returns [`H264SubsetError`] if already drained, quarantined, or indeterminate.
    pub fn drain_cancelled(&mut self) -> Result<H264SubsetDrainAudit, H264SubsetError> {
        self.engine
            .drain_cancelled()
            .map_err(H264SubsetError::Engine)?;
        Ok(self.build_audit(DecodeEngineState::Cancelled))
    }

    /// Produces a read-only audit snapshot (useful after `flush_stream: true` or quarantine).
    #[must_use]
    pub fn audit_snapshot(&self) -> H264SubsetDrainAudit {
        self.build_audit(self.engine.state())
    }

    fn ensure_active(&self) -> Result<(), H264SubsetError> {
        match self.engine.state() {
            DecodeEngineState::Active => Ok(()),
            DecodeEngineState::Cancelled => {
                Err(H264SubsetError::Engine(DecodeEngineError::Cancelled))
            }
            DecodeEngineState::Drained => {
                Err(H264SubsetError::Engine(DecodeEngineError::AlreadyDrained))
            }
            DecodeEngineState::Quarantined => {
                Err(H264SubsetError::Engine(DecodeEngineError::Quarantined))
            }
            DecodeEngineState::Indeterminate => {
                Err(H264SubsetError::Engine(DecodeEngineError::Indeterminate))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_receipt(
        &self,
        authority: &H264DecodeAuthority,
        request: &H264SubsetDecodeRequest<'_>,
        profile_summary: H264StreamProfileSummary,
        outcome: H264SubsetAdmissionOutcome,
        nals_processed: u64,
        frame_pixel_digests: Vec<ContentDigest>,
        knowledge_state: KnowledgeState,
        completeness: Completeness,
    ) -> H264SubsetReceipt {
        let frames_emitted = frame_pixel_digests.len() as u64;
        H264SubsetReceipt {
            sequence: request.sequence,
            idempotency_key: request.idempotency_key,
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            principal: authority.principal.clone(),
            contract_basis_digest: self.policy.contract_basis_digest,
            policy_digest: self.policy_digest,
            privacy_policy_digest: self.policy.privacy_policy_digest,
            decoder_generation: H264_ADMITTED_SUBSET_GENERATION,
            tier: self.policy.tier,
            source_custody_root: request.source_custody_root,
            source_bytes_len: request.annex_b.len() as u64,
            observed_at_ns: request.observed_at_ns,
            profile_summary,
            outcome,
            nals_processed,
            frames_emitted,
            frame_pixel_digests,
            work_units_consumed: self
                .work_units_consumed_prior
                .saturating_add(self.engine.budget().used_work_units()),
            pressure_rung: request.pressure_rung,
            resource_pressure: request.resource_pressure,
            is_incident_critical: request.is_incident_critical,
            knowledge_state,
            provenance_class: ProvenanceClass::Derived,
            completeness,
            source_bytes_preserved: true,
            may_claim_source_evidence: false,
            grants_effect_authority: false,
            certifies_physical_absence: false,
        }
    }

    fn record_idempotency(
        &mut self,
        key: u64,
        source_root: ContentDigest,
        receipt: H264SubsetReceipt,
    ) {
        self.last_receipt_digest = receipt.receipt_digest();
        if self.idempotency_cache.len() >= MAX_H264_IDEMPOTENCY_ENTRIES
            && let Some(oldest) = self.idempotency_cache.keys().next().copied()
        {
            self.idempotency_cache.remove(&oldest);
        }
        self.idempotency_cache.insert(key, (source_root, receipt));
    }

    fn build_audit(&self, terminal_state: DecodeEngineState) -> H264SubsetDrainAudit {
        H264SubsetDrainAudit {
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            terminal_state,
            final_pressure_rung: self.last_pressure_rung,
            batches_decoded: self.batches_decoded,
            batches_replayed: self.batches_replayed,
            batches_source_preserved_unsupported: self.batches_source_preserved_unsupported,
            batches_pressure_degraded: self.batches_pressure_degraded,
            frames_emitted: self
                .frames_emitted_prior
                .saturating_add(self.engine.budget().emitted_pictures()),
            nals_processed: self
                .nals_processed_prior
                .saturating_add(self.engine.budget().used_units()),
            work_units_consumed: self
                .work_units_consumed_prior
                .saturating_add(self.engine.budget().used_work_units()),
            last_sequence: self.last_sequence,
            last_receipt_digest: self.last_receipt_digest,
            source_custody_intact: true,
            may_claim_source_evidence: false,
            grants_effect_authority: false,
            certifies_physical_absence: false,
        }
    }
}

/// Pure stateless reference admission oracle (`FSS-124`) that classifies an Annex-B batch
/// against an [`H264SubsetPolicy`] without allocating any DPB or mutating session state.
///
/// # Errors
/// Returns [`H264SubsetError`] on invalid policy, NAL-limit breach, or malformed bitstream.
pub fn reference_inspect_admitted_subset(
    annex_b: &[u8],
    policy: &H264SubsetPolicy,
) -> Result<H264InspectionVerdict, H264SubsetError> {
    policy.validate()?;
    let mut inspector = H264SubsetInspector::new();
    inspector.inspect_annex_b(annex_b, policy)
}

/// Validates a single [`DecodeSourceSpan`] against `INV-032` and non-empty span bounds.
///
/// # Errors
/// Returns [`H264SubsetError::LabDigestRefused`] or [`H264SubsetError::Engine`].
pub fn validate_subset_source_span(span: DecodeSourceSpan) -> Result<(), H264SubsetError> {
    if span.source_digest.is_laboratory() {
        return Err(H264SubsetError::LabDigestRefused);
    }
    span.validate().map_err(H264SubsetError::Engine)
}

const fn map_unsupported_feature(
    feature: UnsupportedFeature,
    profile_idc: u8,
) -> H264SubsetRefusalReason {
    match feature {
        UnsupportedFeature::Profile => H264SubsetRefusalReason::UnsupportedProfile { profile_idc },
        UnsupportedFeature::SampleFormat => H264SubsetRefusalReason::UnsupportedSampleFormat,
        UnsupportedFeature::TransformBypass => H264SubsetRefusalReason::UnsupportedTransformBypass,
        UnsupportedFeature::Interlaced => H264SubsetRefusalReason::UnsupportedInterlaced,
        UnsupportedFeature::SliceGroups | UnsupportedFeature::ArbitrarySliceOrder => {
            H264SubsetRefusalReason::UnsupportedSliceGroupsOrAso
        }
        UnsupportedFeature::SwitchingSlice => H264SubsetRefusalReason::UnsupportedSwitchingSlice,
        UnsupportedFeature::DataPartitioning => {
            H264SubsetRefusalReason::UnsupportedDataPartitioning
        }
        UnsupportedFeature::Cabac => H264SubsetRefusalReason::DisallowedCabac,
        UnsupportedFeature::BSlice => H264SubsetRefusalReason::DisallowedBSlice,
        UnsupportedFeature::Transform8x8 => H264SubsetRefusalReason::DisallowedTransform8x8,
        UnsupportedFeature::ScalingMatrix => H264SubsetRefusalReason::DisallowedScalingMatrix,
        UnsupportedFeature::WeightedPrediction => {
            H264SubsetRefusalReason::DisallowedWeightedPrediction
        }
        UnsupportedFeature::PocType1 => H264SubsetRefusalReason::DisallowedPocType1,
        UnsupportedFeature::RefPicListModification
        | UnsupportedFeature::LongTermReference
        | UnsupportedFeature::AdaptiveRefPicMarking
        | UnsupportedFeature::OutputReordering
        | UnsupportedFeature::LevelPrefixEscape => {
            H264SubsetRefusalReason::UnsupportedProfile { profile_idc }
        }
    }
}

const fn map_decode_error(err: DecodeError) -> DecodeEngineError {
    match err {
        DecodeError::Limit => DecodeEngineError::LimitExceeded,
        DecodeError::Malformed | DecodeError::UnexpectedNal | DecodeError::Packet(_) => {
            DecodeEngineError::MalformedInput
        }
        DecodeError::Unsupported(_) => DecodeEngineError::UnsupportedFeature,
        DecodeError::MissingParameterSet => DecodeEngineError::MissingParameterSet,
        DecodeError::MissingReference => DecodeEngineError::MissingReference,
        DecodeError::FrameNumGap => DecodeEngineError::FrameNumGap,
        DecodeError::IncompletePicture => DecodeEngineError::IncompletePicture,
    }
}

const fn state_as_str(state: DecodeEngineState) -> &'static str {
    match state {
        DecodeEngineState::Active => "active",
        DecodeEngineState::Cancelled => "cancelled",
        DecodeEngineState::Drained => "drained",
        DecodeEngineState::Quarantined => "quarantined",
        DecodeEngineState::Indeterminate => "indeterminate",
    }
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}
