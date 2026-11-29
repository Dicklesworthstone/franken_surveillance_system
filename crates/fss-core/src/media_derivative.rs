#![forbid(unsafe_code)]
//! Canonical `MediaDerivativeReceipt` lineage, DAG composition, root-last publication,
//! mask-before-egress verification, and graph-complete deletion (`DOC-041` / `fss-x4a.5.41`).
//!
//! Implements `DATA_FORMATS.md` §18 across every crop, resize, colorspace conversion, transcode,
//! clip, thumbnail, live proxy, privacy mask redaction, enhancement, and model tensor input:
//!
//! 1. **Source vs. derivative distinction (`INV-003`, `INV-010`):**
//!    A decoded, cropped, masked, transcoded, or tensorized derivative is NEVER source evidence
//!    (`may_claim_source_evidence() == false`, `grants_effect_authority() == false`,
//!    `certifies_physical_absence() == false`).
//! 2. **Retained source OR explicit policy-authorized omission:**
//!    Every receipt links exact retained source capsule/object/byte/frame/packet-AU ranges OR
//!    explicitly records a policy-authorized ephemeral source omission.
//! 3. **Composable, acyclic transformation DAG:**
//!    Multi-hop transformations compose child receipts onto parent receipts without losing any
//!    intermediate digests, redaction boundaries, quality/loss warnings, or nondeterminism flags.
//! 4. **Root-last publication & crash containment:**
//!    Derivative bytes staged before the sealed receipt root remain strictly invisible; crashes
//!    between byte write and root seal never expose unverified bytes.
//! 5. **Mask-before-egress & stale-privacy-mask enforcement (`INV-054`):**
//!    External model/network egress requires matching current privacy generation, verified
//!    redaction transform, non-laboratory provenance (`INV-032`), and published root status.
//! 6. **Graph-complete deletion & legal-hold fencing:**
//!    Deleting a source root or parent derivative cascades deterministically across every
//!    descendant derivative unless fenced by an active legal hold.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::ops::Range;

use crate::{
    CanonicalEncoder, ClockBasis, Completeness, ContentDigest, DigestAlgorithm, Generation,
    KnowledgeState, ProvenanceClass, TimestampNs,
};

/// Canonical digest domain for `MediaDerivativeReceipt` (`DOC-041`).
pub const MEDIA_DERIVATIVE_RECEIPT_DOMAIN: &str = "fss.media_derivative_receipt.v1";

/// Canonical digest domain for derivative store publication/deletion audits (`DOC-041`).
pub const MEDIA_DERIVATIVE_AUDIT_DOMAIN: &str = "fss.media_derivative_store_audit.v1";

/// Supported canonical format version for `MediaDerivativeReceipt`.
pub const MEDIA_DERIVATIVE_FORMAT_VERSION: u32 = 1;

/// Maximum UTF-8 byte length for bounded identifiers and metadata fields.
pub const MAX_DERIVATIVE_TEXT_BYTES: usize = 160;

/// Maximum nodes permitted in one transformation DAG.
pub const MAX_DAG_NODES: usize = 64;

/// Maximum parameter key-value pairs per DAG node.
pub const MAX_NODE_PARAMS: usize = 32;

/// Maximum source object or parent receipt bindings per derivative receipt.
pub const MAX_SOURCE_BINDINGS: usize = 64;

/// Distinct derivative artifact role (`DATA_FORMATS.md` §18).
///
/// Distinct roles yield distinct canonical digests even when produced inside one process.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DerivativeKind {
    /// Spatial crop.
    Crop,
    /// Spatial resize/scale.
    Resize,
    /// Color space or pixel layout conversion.
    ColorspaceConversion,
    /// Codec transcode or re-encode.
    Transcode,
    /// Operator clip extraction.
    Clip,
    /// Low-resolution UI thumbnail.
    Thumbnail,
    /// Bounded live preview proxy.
    LiveProxy,
    /// Privacy mask / redaction transform.
    PrivacyMaskRedaction,
    /// Deterministic visual enhancement.
    Enhancement,
    /// Model inference input tensor.
    ModelTensorInput,
    /// VLM frame sequence projection.
    VlmFrameSequence,
    /// Redacted portable export artifact.
    RedactedExport,
}

impl DerivativeKind {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Crop => "crop",
            Self::Resize => "resize",
            Self::ColorspaceConversion => "colorspace_conversion",
            Self::Transcode => "transcode",
            Self::Clip => "clip",
            Self::Thumbnail => "thumbnail",
            Self::LiveProxy => "live_proxy",
            Self::PrivacyMaskRedaction => "privacy_mask_redaction",
            Self::Enhancement => "enhancement",
            Self::ModelTensorInput => "model_tensor_input",
            Self::VlmFrameSequence => "vlm_frame_sequence",
            Self::RedactedExport => "redacted_export",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Crop => 1,
            Self::Resize => 2,
            Self::ColorspaceConversion => 3,
            Self::Transcode => 4,
            Self::Clip => 5,
            Self::Thumbnail => 6,
            Self::LiveProxy => 7,
            Self::PrivacyMaskRedaction => 8,
            Self::Enhancement => 9,
            Self::ModelTensorInput => 10,
            Self::VlmFrameSequence => 11,
            Self::RedactedExport => 12,
        }
    }
}

/// Exact byte span inside one retained immutable source object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceByteSpan {
    /// Non-laboratory SHA-256 digest of the source object.
    pub object_digest: ContentDigest,
    /// Inclusive byte offset.
    pub byte_start: u64,
    /// Exclusive byte offset (`> byte_start`).
    pub byte_end: u64,
}

/// Explicit reason why original source bytes were omitted for an ephemeral derivative.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceOmissionReason {
    /// Ephemeral live-only policy explicitly forbade retaining raw source bytes.
    EphemeralPolicyOmitted,
    /// Raw source bytes expired under retention schedule while audited derivative persists under hold.
    RetentionExpiredDerivativeHeld,
    /// Privacy policy required immediate disposal of unredacted source after masked capture.
    PrivacyPolicyImmediateDisposal,
}

impl SourceOmissionReason {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EphemeralPolicyOmitted => "ephemeral_policy_omitted",
            Self::RetentionExpiredDerivativeHeld => "retention_expired_derivative_held",
            Self::PrivacyPolicyImmediateDisposal => "privacy_policy_immediate_disposal",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::EphemeralPolicyOmitted => 1,
            Self::RetentionExpiredDerivativeHeld => 2,
            Self::PrivacyPolicyImmediateDisposal => 3,
        }
    }
}

/// Source custody linkage: either retained immutable source ranges OR explicit authorized omission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SourceCustodyLink {
    /// Linked to retained source custody objects, capsule, packet/AU map, and byte/frame spans.
    RetainedSource {
        /// Canonical `EvidenceAnchor` digest.
        evidence_anchor_digest: ContentDigest,
        /// Originating `SensorCapsule` digest (`FSS-006`).
        source_capsule_digest: ContentDigest,
        /// Packet / access-unit map digest.
        packet_au_map_digest: ContentDigest,
        /// Exact immutable source byte spans (non-empty).
        byte_spans: Vec<SourceByteSpan>,
        /// Half-open source frame/sample range (`start < end`).
        frame_range: Range<u64>,
    },
    /// Ephemeral input where source retention was intentionally omitted under explicit policy.
    IntentionalOmission {
        /// Explicit omission reason (never silent).
        reason: SourceOmissionReason,
        /// Digest of the governing policy authorizing source omission.
        policy_authorization_digest: ContentDigest,
        /// Principal that authorized ephemeral omission.
        authorized_principal: String,
    },
}

/// Reproducibility classification for a transformation step or composed derivative.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReproducibilityClass {
    /// Bit-for-bit deterministic across all supported platforms.
    DeterministicBitExact,
    /// Deterministic within a registered fixed-point numeric tolerance (milli-levels).
    DeterministicWithinTolerance {
        /// Registered tolerance bound in milli-levels (`>= 1`).
        max_abs_err_milli: u32,
    },
    /// Nondeterministic hardware/accelerator path (explicitly declared, never masked as exact!).
    NondeterministicHardware {
        /// Pinned accelerator/backend identity.
        accelerator_identity: String,
        /// Concise reason why bit-exactness is not claimed.
        reason: String,
    },
}

impl ReproducibilityClass {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::DeterministicBitExact => "deterministic_bit_exact",
            Self::DeterministicWithinTolerance { .. } => "deterministic_within_tolerance",
            Self::NondeterministicHardware { .. } => "nondeterministic_hardware",
        }
    }
}

/// One node in the acyclic ordered transformation DAG.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransformDagNode {
    /// Strictly ascending topological ordinal (`0, 1, 2, ...`).
    pub node_id: u32,
    /// Immediate parent node IDs (every parent MUST be `< node_id`, enforcing DAG acyclicity).
    pub parent_node_ids: Vec<u32>,
    /// Transform kind performed by this node.
    pub op_kind: DerivativeKind,
    /// Canonically ordered string parameters (e.g., crop coordinates, scale, quality).
    pub ordered_params: BTreeMap<String, String>,
    /// Input digests consumed by this node (non-laboratory SHA-256).
    pub input_digests: Vec<ContentDigest>,
    /// Intermediate or final output digest emitted by this node.
    pub output_digest: ContentDigest,
    /// Pinned kernel/implementation generation (never `"latest"`).
    pub kernel_generation: String,
    /// Reproducibility guarantee for this step.
    pub reproducibility: ReproducibilityClass,
}

/// Audio layout declaration enforcing INV-008 hard-off by default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DerivativeAudioLayout {
    /// Audio absent and hard-off verified (`INV-008`).
    AbsentHardOff,
    /// Explicitly opted-in audio layout with pinned channels and sample rate.
    OptInExplicit {
        /// Channel count (`>= 1`).
        channels: u8,
        /// Sample rate in Hz (`>= 8000`).
        sample_rate_hz: u32,
    },
}

/// Complete media format/geometry descriptor (`DATA_FORMATS.md` §18).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MediaFormatDescriptor {
    /// Codec or tensor format profile (e.g., `"jpeg-baseline-444"`, `"tensor-nchw-f32"`).
    pub codec_profile: String,
    /// Color space identifier (e.g., `"bt601-ycbcr"`, `"srgb"`, `"gray"`).
    pub color_space: String,
    /// Transfer function identifier (e.g., `"bt709"`, `"linear"`, `"unspecified"`).
    pub transfer_function: String,
    /// Signal range (`"full"` or `"limited"`).
    pub color_range: String,
    /// Explicit clockwise rotation in degrees (`0`, `90`, `180`, or `270`).
    pub rotation_deg: u16,
    /// Output width and height in pixels (`[w, h]`, both `> 0`).
    pub dimensions: [u32; 2],
    /// Audio layout (hard-off by default).
    pub audio_layout: DerivativeAudioLayout,
}

/// Access/redaction transform applied to produce this derivative (`INV-054`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DerivativeAccessTransform {
    /// Unredacted owner-local derivative (MUST NEVER leave owner-local boundary unmasked!).
    UnredactedOwnerLocal,
    /// Privacy masks applied prior to egress under an immutable mask policy generation.
    MaskedBeforeEgress {
        /// Digest of governing privacy mask policy.
        mask_policy_digest: ContentDigest,
        /// Immutable mask policy generation (checked against current active generation on egress!).
        mask_generation: Generation,
        /// Number of masked regions applied (`>= 1`).
        masked_region_count: u32,
    },
    /// Redacted metadata-only projection (zero visual pixels).
    RedactedMetadataOnly,
    /// Intentionally withheld under privacy/capability rules.
    Withheld,
}

impl DerivativeAccessTransform {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::UnredactedOwnerLocal => "unredacted_owner_local",
            Self::MaskedBeforeEgress { .. } => "masked_before_egress",
            Self::RedactedMetadataOnly => "redacted_metadata_only",
            Self::Withheld => "withheld",
        }
    }
}

/// Explicit quality, loss, concealment, and truncation warning declaration (`DATA_FORMATS.md` §18).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QualityLossDeclaration {
    /// True if transform is lossy (e.g., JPEG quantization, downscaling).
    pub lossy: bool,
    /// True if any concealment, truncation, or unsupported syntax occurred upstream.
    pub concealment_or_truncation_present: bool,
    /// Explicit warning codes (sorted, secret-free).
    pub warnings: BTreeSet<String>,
}

/// Explicit non-collapsed publication/custody state of a derivative artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DerivativePublicationState {
    /// Raw derivative bytes staged only; NOT visible to queries/exports until receipt root seals!
    StagedBytesOnly,
    /// Bytes verified against `derivative_digest` and receipt root published root-last (visible).
    PublishedRootVerified,
    /// Replicated to archive tier with verified closure.
    ArchivedReplicated,
    /// Graph-completely deleted and tombstoned (bytes purged, tombstone retained for audit).
    DeletedTombstoned,
}

impl DerivativePublicationState {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StagedBytesOnly => "staged_bytes_only",
            Self::PublishedRootVerified => "published_root_verified",
            Self::ArchivedReplicated => "archived_replicated",
            Self::DeletedTombstoned => "deleted_tombstoned",
        }
    }
}

/// Retention, legal-hold, and graph-complete deletion linkage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionDeletionLinkage {
    /// Retention class label (e.g., `"rolling_7d"`, `"incident_hold"`).
    pub retention_class: String,
    /// Active legal hold blocks deletion until explicitly released.
    pub legal_hold_active: bool,
    /// Parent receipt digests whose deletion MUST cascade to this derivative.
    pub parent_receipt_digests: Vec<ContentDigest>,
    /// Deletion scope root digest (typically source capsule or incident root).
    pub deletion_scope_root: ContentDigest,
}

/// Pinned immutable generations bound into every `MediaDerivativeReceipt`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DerivativeGenerations {
    /// Pure-Rust media kernel generation (never `"latest"`).
    pub media_kernel_generation: String,
    /// Pinned compiler/toolchain identity (never `"latest"`).
    pub toolchain_identity: String,
    /// Frozen numeric policy identifier.
    pub numeric_policy_id: String,
    /// Optional model package generation (present for model inputs/enhancements).
    pub model_generation: Option<String>,
    /// Pinned device/sensor configuration generation.
    pub device_generation: String,
    /// Pinned deployment configuration generation.
    pub config_generation: String,
    /// Pinned privacy policy generation (`>= 1`).
    pub privacy_generation: Generation,
    /// Exact `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
}

/// Execution cost and cooperative cancellation outcome recorded in the receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DerivativeResourceOutcome {
    /// Deterministic work units charged.
    pub work_units: u64,
    /// Peak buffer bytes reserved.
    pub peak_bytes: u64,
    /// Whether execution terminated early due to cooperative cancellation.
    pub cancelled: bool,
}

/// Typed, non-disclosing refusal emitted by `MediaDerivativeReceipt` validation and store ops.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DerivativeError {
    /// Unknown or zero format version (fail-closed migration boundary).
    UnsupportedVersion {
        /// Encountered format version.
        version: u32,
    },
    /// Required identifier, range, rotation, or metadata field was invalid or used `"latest"`.
    InvalidField {
        /// Failing field name.
        field: &'static str,
    },
    /// Laboratory-domain digest attempted to cross into production lineage (`INV-032`).
    LaboratoryDigestRefused,
    /// Transformation DAG was empty, cyclic, out-of-order, or exceeded `MAX_DAG_NODES`.
    InvalidTransformDag {
        /// Failing detail tag.
        detail: &'static str,
    },
    /// Child composition attempted to erase a parent redaction boundary or downgrade loss/nondeterminism.
    CompositionInvariantViolation {
        /// Violated invariant detail.
        detail: &'static str,
    },
    /// Visible read/egress attempted on bytes without a verified published receipt root!
    UnpublishedOrStagedOnly,
    /// Staged bytes digest disagreed with receipt `derivative_digest` (tamper/partial write!).
    ByteDigestMismatch,
    /// External model/network egress refused: unredacted owner-local derivative cannot leave locally!
    UnredactedEgressRefused,
    /// Privacy mask generation in receipt is stale relative to active current privacy generation!
    StalePrivacyMask {
        /// Mask generation recorded in receipt.
        receipt_generation: Generation,
        /// Current active privacy generation.
        current_generation: Generation,
    },
    /// Deletion refused because an active legal hold protects this receipt or a descendant!
    LegalHoldBlocksDeletion {
        /// Receipt digest holding the active legal hold.
        held_receipt_digest: ContentDigest,
    },
    /// Derivative was already tombstoned/deleted.
    AlreadyTombstoned,
    /// Duplicate receipt digest already registered with conflicting payload or state.
    DuplicateReceipt,
    /// Referenced receipt digest was not found in the store.
    NotFound,
    /// Caller lacked explicit valid capability or was revoked.
    Unauthorized,
    /// Cooperative cancellation observed before completing publication or deletion.
    Cancelled,
}

impl DerivativeError {
    /// Stable machine-readable error identity.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        match self {
            Self::UnsupportedVersion { .. } => "ERR-DERIVATIVE-VERSION-001",
            Self::InvalidField { .. } => "ERR-DERIVATIVE-FIELD-001",
            Self::LaboratoryDigestRefused => "ERR-DERIVATIVE-LAB-DIGEST-001",
            Self::InvalidTransformDag { .. } => "ERR-DERIVATIVE-DAG-001",
            Self::CompositionInvariantViolation { .. } => "ERR-DERIVATIVE-COMPOSE-001",
            Self::UnpublishedOrStagedOnly => "ERR-DERIVATIVE-ROOT-LAST-001",
            Self::ByteDigestMismatch => "ERR-DERIVATIVE-DIGEST-MISMATCH-001",
            Self::UnredactedEgressRefused => "ERR-DERIVATIVE-EGRESS-UNREDACTED-001",
            Self::StalePrivacyMask { .. } => "ERR-DERIVATIVE-STALE-MASK-001",
            Self::LegalHoldBlocksDeletion { .. } => "ERR-DERIVATIVE-LEGAL-HOLD-001",
            Self::AlreadyTombstoned => "ERR-DERIVATIVE-TOMBSTONED-001",
            Self::DuplicateReceipt => "ERR-DERIVATIVE-DUPLICATE-001",
            Self::NotFound => "ERR-DERIVATIVE-NOT-FOUND-001",
            Self::Unauthorized => "ERR-AUTH-DENIED-001",
            Self::Cancelled => "ERR-DERIVATIVE-CANCELLED-001",
        }
    }
}

impl fmt::Display for DerivativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "media derivative error ({})", self.stable_code())
    }
}

impl Error for DerivativeError {}

/// Canonical `MediaDerivativeReceipt` binding every media/tensor derivative to source custody,
/// transformation DAG, generations, clock uncertainty, privacy/redaction, and deletion scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MediaDerivativeReceipt {
    /// Canonical schema format version (`MEDIA_DERIVATIVE_FORMAT_VERSION`).
    pub format_version: u32,
    /// Stable bounded receipt identifier.
    pub receipt_id: String,
    /// Distinct derivative role (`Thumbnail`, `LiveProxy`, `ModelTensorInput`, etc.).
    pub derivative_kind: DerivativeKind,
    /// Exact SHA-256 digest of the produced derivative bytes.
    pub derivative_digest: ContentDigest,
    /// Derivative byte count (`> 0`).
    pub output_bytes: u64,
    /// Output frame count (`>= 1` for frame-based derivatives, `0` for non-frame metadata).
    pub output_frames: u64,
    /// Output sample/element count.
    pub output_samples: u64,
    /// Retained source custody ranges OR explicit policy-authorized ephemeral omission.
    pub source_link: SourceCustodyLink,
    /// Acyclic ordered transformation DAG preserving every intermediate digest.
    pub transform_dag: Vec<TransformDagNode>,
    /// Complete media/color/geometry/audio descriptor.
    pub format_descriptor: MediaFormatDescriptor,
    /// Immutable kernel/toolchain/numeric/model/device/config/privacy generations.
    pub generations: DerivativeGenerations,
    /// Conservative capture interval `[capture_earliest_ns, capture_latest_ns]`.
    pub capture_earliest_ns: TimestampNs,
    /// Conservative capture interval upper bound (`>= capture_earliest_ns`).
    pub capture_latest_ns: TimestampNs,
    /// Production timestamp when this derivative was materialized (`ns`).
    pub produced_at_ns: TimestampNs,
    /// Explicit clock basis for capture timestamps.
    pub clock_basis: ClockBasis,
    /// Orthogonal epistemic knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (ALWAYS `ProvenanceClass::Derived`!).
    pub provenance_class: ProvenanceClass,
    /// Orthogonal completeness classification.
    pub completeness: Completeness,
    /// Explicit access/redaction transform applied.
    pub access_transform: DerivativeAccessTransform,
    /// Quality, loss, concealment, and truncation warnings.
    pub quality_loss: QualityLossDeclaration,
    /// Overall reproducibility class (worst-case across DAG).
    pub reproducibility: ReproducibilityClass,
    /// Retention, legal-hold, and graph-complete deletion linkage.
    pub retention_deletion: RetentionDeletionLinkage,
    /// Resource cost and cooperative cancellation outcome.
    pub resource_outcome: DerivativeResourceOutcome,
}

impl MediaDerivativeReceipt {
    /// INV-010: a derivative is NEVER canonical source evidence custody.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// INV-010: a derivative receipt NEVER grants publication, retention, or effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// INV-005: a derivative receipt NEVER certifies physical absence.
    #[must_use]
    pub const fn certifies_physical_absence(&self) -> bool {
        false
    }

    /// Validates every field, DAG acyclicity/ordering, non-latest generations, non-lab digests,
    /// and provenance/timestamp invariants.
    ///
    /// # Errors
    /// Fails closed with typed [`DerivativeError`].
    pub fn validate(&self) -> Result<(), DerivativeError> {
        if self.format_version != MEDIA_DERIVATIVE_FORMAT_VERSION {
            return Err(DerivativeError::UnsupportedVersion {
                version: self.format_version,
            });
        }
        validate_text(&self.receipt_id, "receipt_id", false)?;
        validate_prod_digest(self.derivative_digest, "derivative_digest")?;
        if self.output_bytes == 0 {
            return Err(DerivativeError::InvalidField {
                field: "output_bytes",
            });
        }
        if self.provenance_class != ProvenanceClass::Derived {
            return Err(DerivativeError::InvalidField {
                field: "provenance_class",
            });
        }
        if self.capture_earliest_ns.0 < 0
            || self.capture_latest_ns < self.capture_earliest_ns
            || self.produced_at_ns.0 < 0
        {
            return Err(DerivativeError::InvalidField {
                field: "timestamps",
            });
        }

        // Validate source link (retained custody OR explicit authorized omission).
        match &self.source_link {
            SourceCustodyLink::RetainedSource {
                evidence_anchor_digest,
                source_capsule_digest,
                packet_au_map_digest,
                byte_spans,
                frame_range,
            } => {
                validate_prod_digest(*evidence_anchor_digest, "evidence_anchor_digest")?;
                validate_prod_digest(*source_capsule_digest, "source_capsule_digest")?;
                validate_prod_digest(*packet_au_map_digest, "packet_au_map_digest")?;
                if byte_spans.is_empty()
                    || byte_spans.len() > MAX_SOURCE_BINDINGS
                    || frame_range.start >= frame_range.end
                {
                    return Err(DerivativeError::InvalidField {
                        field: "source_link",
                    });
                }
                for span in byte_spans {
                    validate_prod_digest(span.object_digest, "byte_span.object_digest")?;
                    if span.byte_start >= span.byte_end {
                        return Err(DerivativeError::InvalidField {
                            field: "byte_spans",
                        });
                    }
                }
            }
            SourceCustodyLink::IntentionalOmission {
                policy_authorization_digest,
                authorized_principal,
                ..
            } => {
                validate_prod_digest(*policy_authorization_digest, "policy_authorization_digest")?;
                validate_text(authorized_principal, "authorized_principal", false)?;
            }
        }

        // Validate ordered acyclic transformation DAG.
        if self.transform_dag.is_empty() || self.transform_dag.len() > MAX_DAG_NODES {
            return Err(DerivativeError::InvalidTransformDag {
                detail: "node_count",
            });
        }
        let mut has_nondet_node = false;
        for (idx, node) in self.transform_dag.iter().enumerate() {
            if node.node_id as usize != idx {
                return Err(DerivativeError::InvalidTransformDag {
                    detail: "non_canonical_node_order",
                });
            }
            for &parent in &node.parent_node_ids {
                if parent >= node.node_id {
                    return Err(DerivativeError::InvalidTransformDag {
                        detail: "cycle_or_forward_parent",
                    });
                }
            }
            if node.ordered_params.len() > MAX_NODE_PARAMS
                || node.input_digests.is_empty()
                || node.input_digests.len() > MAX_SOURCE_BINDINGS
            {
                return Err(DerivativeError::InvalidTransformDag {
                    detail: "node_bounds",
                });
            }
            for &in_d in &node.input_digests {
                validate_prod_digest(in_d, "node.input_digest")?;
            }
            validate_prod_digest(node.output_digest, "node.output_digest")?;
            validate_text(&node.kernel_generation, "node.kernel_generation", true)?;
            match &node.reproducibility {
                ReproducibilityClass::DeterministicBitExact => {}
                ReproducibilityClass::DeterministicWithinTolerance { max_abs_err_milli } => {
                    if *max_abs_err_milli == 0 {
                        return Err(DerivativeError::InvalidField {
                            field: "max_abs_err_milli",
                        });
                    }
                }
                ReproducibilityClass::NondeterministicHardware {
                    accelerator_identity,
                    reason,
                } => {
                    has_nondet_node = true;
                    validate_text(accelerator_identity, "accelerator_identity", true)?;
                    validate_text(reason, "nondeterminism_reason", false)?;
                }
            }
        }
        // Final DAG node output must equal derivative_digest!
        if self.transform_dag.last().map(|n| n.output_digest) != Some(self.derivative_digest) {
            return Err(DerivativeError::InvalidTransformDag {
                detail: "final_digest_mismatch",
            });
        }
        // If any node is nondeterministic, receipt reproducibility CANNOT claim bit-exactness!
        if has_nondet_node
            && !matches!(
                self.reproducibility,
                ReproducibilityClass::NondeterministicHardware { .. }
            )
        {
            return Err(DerivativeError::InvalidField {
                field: "reproducibility",
            });
        }

        // Validate format descriptor.
        validate_text(
            &self.format_descriptor.codec_profile,
            "codec_profile",
            false,
        )?;
        validate_text(&self.format_descriptor.color_space, "color_space", false)?;
        validate_text(
            &self.format_descriptor.transfer_function,
            "transfer_function",
            false,
        )?;
        validate_text(&self.format_descriptor.color_range, "color_range", false)?;
        if !matches!(self.format_descriptor.rotation_deg, 0 | 90 | 180 | 270)
            || self.format_descriptor.dimensions[0] == 0
            || self.format_descriptor.dimensions[1] == 0
        {
            return Err(DerivativeError::InvalidField {
                field: "format_descriptor",
            });
        }
        if let DerivativeAudioLayout::OptInExplicit {
            channels,
            sample_rate_hz,
        } = self.format_descriptor.audio_layout
            && (channels == 0 || sample_rate_hz < 8_000)
        {
            return Err(DerivativeError::InvalidField {
                field: "audio_layout",
            });
        }

        // Validate immutable generations (never "latest").
        validate_text(
            &self.generations.media_kernel_generation,
            "media_kernel_generation",
            true,
        )?;
        validate_text(
            &self.generations.toolchain_identity,
            "toolchain_identity",
            true,
        )?;
        validate_text(
            &self.generations.numeric_policy_id,
            "numeric_policy_id",
            true,
        )?;
        if let Some(mg) = &self.generations.model_generation {
            validate_text(mg, "model_generation", true)?;
        }
        validate_text(
            &self.generations.device_generation,
            "device_generation",
            true,
        )?;
        validate_text(
            &self.generations.config_generation,
            "config_generation",
            true,
        )?;
        if self.generations.privacy_generation.get() == 0 {
            return Err(DerivativeError::InvalidField {
                field: "privacy_generation",
            });
        }
        validate_prod_digest(
            self.generations.contract_basis_digest,
            "contract_basis_digest",
        )?;

        // Validate access transform.
        if let DerivativeAccessTransform::MaskedBeforeEgress {
            mask_policy_digest,
            mask_generation,
            masked_region_count,
        } = &self.access_transform
        {
            validate_prod_digest(*mask_policy_digest, "mask_policy_digest")?;
            if mask_generation.get() == 0 || *masked_region_count == 0 {
                return Err(DerivativeError::InvalidField {
                    field: "access_transform",
                });
            }
        }

        // Validate retention/deletion linkage.
        validate_text(
            &self.retention_deletion.retention_class,
            "retention_class",
            false,
        )?;
        validate_prod_digest(
            self.retention_deletion.deletion_scope_root,
            "deletion_scope_root",
        )?;
        if self.retention_deletion.parent_receipt_digests.len() > MAX_SOURCE_BINDINGS {
            return Err(DerivativeError::InvalidField {
                field: "parent_receipt_digests",
            });
        }
        for &pd in &self.retention_deletion.parent_receipt_digests {
            validate_prod_digest(pd, "parent_receipt_digest")?;
        }
        Ok(())
    }

    /// Validates composing a child receipt `self` atop parent receipt `parent` without losing any
    /// intermediate digests, redaction boundaries, quality/loss warnings, or nondeterminism.
    ///
    /// # Errors
    /// Fails closed with [`DerivativeError::CompositionInvariantViolation`] on any boundary erasure.
    pub fn verify_composition_from(&self, parent: &Self) -> Result<(), DerivativeError> {
        parent.validate()?;
        self.validate()?;
        let parent_digest = parent.receipt_digest();
        if !self
            .retention_deletion
            .parent_receipt_digests
            .contains(&parent_digest)
        {
            return Err(DerivativeError::CompositionInvariantViolation {
                detail: "missing_parent_receipt_link",
            });
        }
        // Child must preserve parent's derivative digest as an input somewhere in its DAG!
        let references_parent_output = self
            .transform_dag
            .iter()
            .any(|n| n.input_digests.contains(&parent.derivative_digest));
        if !references_parent_output {
            return Err(DerivativeError::CompositionInvariantViolation {
                detail: "missing_intermediate_parent_digest",
            });
        }
        // Child cannot weaken a parent's privacy/redaction boundary (monotonic restriction order).
        let access_rank = |transform: &DerivativeAccessTransform| -> u8 {
            match transform {
                DerivativeAccessTransform::UnredactedOwnerLocal => 0,
                DerivativeAccessTransform::MaskedBeforeEgress { .. } => 1,
                DerivativeAccessTransform::RedactedMetadataOnly => 2,
                DerivativeAccessTransform::Withheld => 3,
            }
        };
        if access_rank(&self.access_transform) < access_rank(&parent.access_transform) {
            return Err(DerivativeError::CompositionInvariantViolation {
                detail: "redaction_boundary_erased",
            });
        }
        if let (
            DerivativeAccessTransform::MaskedBeforeEgress {
                mask_policy_digest: parent_policy,
                mask_generation: parent_gen,
                masked_region_count: parent_regions,
            },
            DerivativeAccessTransform::MaskedBeforeEgress {
                mask_policy_digest: child_policy,
                mask_generation: child_gen,
                masked_region_count: child_regions,
            },
        ) = (&parent.access_transform, &self.access_transform)
            && (child_policy != parent_policy
                || child_gen.0 < parent_gen.0
                || child_regions < parent_regions)
        {
            return Err(DerivativeError::CompositionInvariantViolation {
                detail: "redaction_boundary_erased",
            });
        }
        // Child cannot erase parent lossy/concealment flags!
        if parent.quality_loss.lossy && !self.quality_loss.lossy {
            return Err(DerivativeError::CompositionInvariantViolation {
                detail: "lossy_flag_erased",
            });
        }
        if parent.quality_loss.concealment_or_truncation_present
            && !self.quality_loss.concealment_or_truncation_present
        {
            return Err(DerivativeError::CompositionInvariantViolation {
                detail: "concealment_warning_erased",
            });
        }
        // Child cannot claim deterministic bit-exact if parent was nondeterministic!
        if matches!(
            parent.reproducibility,
            ReproducibilityClass::NondeterministicHardware { .. }
        ) && !matches!(
            self.reproducibility,
            ReproducibilityClass::NondeterministicHardware { .. }
        ) {
            return Err(DerivativeError::CompositionInvariantViolation {
                detail: "nondeterminism_erased",
            });
        }
        // Child must inherit legal hold if parent was legally held!
        if parent.retention_deletion.legal_hold_active && !self.retention_deletion.legal_hold_active
        {
            return Err(DerivativeError::CompositionInvariantViolation {
                detail: "legal_hold_dropped",
            });
        }
        Ok(())
    }

    /// Canonical domain-separated SHA-256 digest of this `MediaDerivativeReceipt`.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(MEDIA_DERIVATIVE_RECEIPT_DOMAIN);
        enc.u32(self.format_version);
        enc.text(&self.receipt_id);
        enc.u8(self.derivative_kind.tag());
        enc.digest(self.derivative_digest);
        enc.u64(self.output_bytes);
        enc.u64(self.output_frames);
        enc.u64(self.output_samples);
        match &self.source_link {
            SourceCustodyLink::RetainedSource {
                evidence_anchor_digest,
                source_capsule_digest,
                packet_au_map_digest,
                byte_spans,
                frame_range,
            } => {
                enc.u8(1);
                enc.digest(*evidence_anchor_digest);
                enc.digest(*source_capsule_digest);
                enc.digest(*packet_au_map_digest);
                enc.u64(byte_spans.len() as u64);
                for s in byte_spans {
                    enc.digest(s.object_digest);
                    enc.u64(s.byte_start);
                    enc.u64(s.byte_end);
                }
                enc.u64(frame_range.start);
                enc.u64(frame_range.end);
            }
            SourceCustodyLink::IntentionalOmission {
                reason,
                policy_authorization_digest,
                authorized_principal,
            } => {
                enc.u8(2);
                enc.u8(reason.tag());
                enc.digest(*policy_authorization_digest);
                enc.text(authorized_principal);
            }
        }
        enc.u64(self.transform_dag.len() as u64);
        for node in &self.transform_dag {
            enc.u32(node.node_id);
            enc.u64(node.parent_node_ids.len() as u64);
            for &p in &node.parent_node_ids {
                enc.u32(p);
            }
            enc.u8(node.op_kind.tag());
            enc.u64(node.ordered_params.len() as u64);
            for (k, v) in &node.ordered_params {
                enc.text(k);
                enc.text(v);
            }
            enc.u64(node.input_digests.len() as u64);
            for &d in &node.input_digests {
                enc.digest(d);
            }
            enc.digest(node.output_digest);
            enc.text(&node.kernel_generation);
            encode_repro(&node.reproducibility, &mut enc);
        }
        enc.text(&self.format_descriptor.codec_profile);
        enc.text(&self.format_descriptor.color_space);
        enc.text(&self.format_descriptor.transfer_function);
        enc.text(&self.format_descriptor.color_range);
        enc.u32(u32::from(self.format_descriptor.rotation_deg));
        enc.u32(self.format_descriptor.dimensions[0]);
        enc.u32(self.format_descriptor.dimensions[1]);
        match self.format_descriptor.audio_layout {
            DerivativeAudioLayout::AbsentHardOff => enc.u8(0),
            DerivativeAudioLayout::OptInExplicit {
                channels,
                sample_rate_hz,
            } => {
                enc.u8(1);
                enc.u8(channels);
                enc.u32(sample_rate_hz);
            }
        }
        enc.text(&self.generations.media_kernel_generation);
        enc.text(&self.generations.toolchain_identity);
        enc.text(&self.generations.numeric_policy_id);
        match &self.generations.model_generation {
            Some(m) => {
                enc.bool(true);
                enc.text(m);
            }
            None => enc.bool(false),
        }
        enc.text(&self.generations.device_generation);
        enc.text(&self.generations.config_generation);
        enc.u64(self.generations.privacy_generation.get());
        enc.digest(self.generations.contract_basis_digest);
        enc.bytes(&self.capture_earliest_ns.0.to_be_bytes());
        enc.bytes(&self.capture_latest_ns.0.to_be_bytes());
        enc.bytes(&self.produced_at_ns.0.to_be_bytes());
        enc.text(self.clock_basis.as_str());
        enc.text(self.knowledge_state.as_str());
        enc.text(self.provenance_class.as_str());
        enc.text(self.completeness.as_str());
        match &self.access_transform {
            DerivativeAccessTransform::UnredactedOwnerLocal => enc.u8(1),
            DerivativeAccessTransform::MaskedBeforeEgress {
                mask_policy_digest,
                mask_generation,
                masked_region_count,
            } => {
                enc.u8(2);
                enc.digest(*mask_policy_digest);
                enc.u64(mask_generation.get());
                enc.u32(*masked_region_count);
            }
            DerivativeAccessTransform::RedactedMetadataOnly => enc.u8(3),
            DerivativeAccessTransform::Withheld => enc.u8(4),
        }
        enc.bool(self.quality_loss.lossy);
        enc.bool(self.quality_loss.concealment_or_truncation_present);
        enc.u64(self.quality_loss.warnings.len() as u64);
        for w in &self.quality_loss.warnings {
            enc.text(w);
        }
        encode_repro(&self.reproducibility, &mut enc);
        enc.text(&self.retention_deletion.retention_class);
        enc.bool(self.retention_deletion.legal_hold_active);
        enc.u64(self.retention_deletion.parent_receipt_digests.len() as u64);
        for &d in &self.retention_deletion.parent_receipt_digests {
            enc.digest(d);
        }
        enc.digest(self.retention_deletion.deletion_scope_root);
        enc.u64(self.resource_outcome.work_units);
        enc.u64(self.resource_outcome.peak_bytes);
        enc.bool(self.resource_outcome.cancelled);
        enc.bool(self.may_claim_source_evidence());
        enc.bool(self.grants_effect_authority());
        enc.bool(self.certifies_physical_absence());
        ContentDigest::sha256(&enc.finish())
    }
}

/// Sealed audit record for root-last derivative store state and graph-complete deletion.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DerivativeStoreAudit {
    /// Total staged-only (invisible) artifacts currently awaiting root seal.
    pub staged_only_count: u64,
    /// Total root-verified visible derivative artifacts.
    pub published_count: u64,
    /// Total archived-replicated derivative artifacts.
    pub archived_count: u64,
    /// Total graph-completely deleted tombstoned artifacts.
    pub tombstoned_count: u64,
    /// Active privacy generation enforced at egress boundary.
    pub current_privacy_generation: Generation,
}

impl DerivativeStoreAudit {
    /// Canonical domain-separated SHA-256 digest of this store audit.
    #[must_use]
    pub fn audit_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(MEDIA_DERIVATIVE_AUDIT_DOMAIN);
        enc.u64(self.staged_only_count);
        enc.u64(self.published_count);
        enc.u64(self.archived_count);
        enc.u64(self.tombstoned_count);
        enc.u64(self.current_privacy_generation.get());
        ContentDigest::sha256(&enc.finish())
    }
}

#[derive(Clone, Debug)]
struct StoredDerivative {
    state: DerivativePublicationState,
    receipt: Option<MediaDerivativeReceipt>,
    bytes: Option<Vec<u8>>,
}

/// Deterministic root-last derivative registry enforcing visibility, mask-before-egress,
/// crash-between-bytes-and-root containment, and graph-complete deletion (`DOC-041`).
#[derive(Clone, Debug)]
pub struct MediaDerivativeStore {
    current_privacy_generation: Generation,
    staged_bytes: BTreeMap<ContentDigest, Vec<u8>>,
    records: BTreeMap<ContentDigest, StoredDerivative>,
    children_by_parent: BTreeMap<ContentDigest, BTreeSet<ContentDigest>>,
    receipts_by_scope_root: BTreeMap<ContentDigest, BTreeSet<ContentDigest>>,
}

impl MediaDerivativeStore {
    /// Creates an empty store enforcing `current_privacy_generation` (`>= 1`).
    ///
    /// # Errors
    /// Fails closed if `current_privacy_generation.get() == 0`.
    pub fn new(current_privacy_generation: Generation) -> Result<Self, DerivativeError> {
        if current_privacy_generation.get() == 0 {
            return Err(DerivativeError::InvalidField {
                field: "current_privacy_generation",
            });
        }
        Ok(Self {
            current_privacy_generation,
            staged_bytes: BTreeMap::new(),
            records: BTreeMap::new(),
            children_by_parent: BTreeMap::new(),
            receipts_by_scope_root: BTreeMap::new(),
        })
    }

    /// Advances active privacy generation (immediately rendering older masks stale on egress!).
    ///
    /// # Errors
    /// Fails closed if new generation is not strictly greater.
    pub fn advance_privacy_generation(
        &mut self,
        next_generation: Generation,
    ) -> Result<(), DerivativeError> {
        if next_generation <= self.current_privacy_generation {
            return Err(DerivativeError::InvalidField {
                field: "next_generation",
            });
        }
        self.current_privacy_generation = next_generation;
        Ok(())
    }

    /// Stage 1 of root-last publication: stage raw derivative bytes ONLY (strictly invisible!).
    ///
    /// Returns the computed SHA-256 digest of the staged bytes.
    ///
    /// # Errors
    /// Fails closed on empty bytes or cancellation.
    pub fn stage_derivative_bytes(
        &mut self,
        bytes: Vec<u8>,
        is_cancelled: impl FnOnce() -> bool,
    ) -> Result<ContentDigest, DerivativeError> {
        if is_cancelled() {
            return Err(DerivativeError::Cancelled);
        }
        if bytes.is_empty() {
            return Err(DerivativeError::InvalidField { field: "bytes" });
        }
        let digest = ContentDigest::sha256(&bytes);
        self.staged_bytes.insert(digest, bytes);
        Ok(digest)
    }

    /// Stage 2 of root-last publication: seal and verify `receipt` against previously staged bytes.
    ///
    /// Rejects any receipt whose bytes were not staged or mismatch `derivative_digest`, and
    /// verifies full parent composition invariants for every parent receipt!
    ///
    /// # Errors
    /// Fails closed on missing/mismatched staged bytes, invalid receipt, composition violation, or
    /// cancellation.
    pub fn publish_receipt_root(
        &mut self,
        receipt: MediaDerivativeReceipt,
        authorized: bool,
        is_cancelled: impl FnOnce() -> bool,
    ) -> Result<ContentDigest, DerivativeError> {
        if !authorized {
            return Err(DerivativeError::Unauthorized);
        }
        if is_cancelled() {
            return Err(DerivativeError::Cancelled);
        }
        receipt.validate()?;
        let receipt_digest = receipt.receipt_digest();
        if self.records.contains_key(&receipt_digest) {
            return Err(DerivativeError::DuplicateReceipt);
        }

        // Verify composition against every parent receipt already in store!
        for &parent_digest in &receipt.retention_deletion.parent_receipt_digests {
            let parent_entry = self
                .records
                .get(&parent_digest)
                .ok_or(DerivativeError::NotFound)?;
            if parent_entry.state == DerivativePublicationState::DeletedTombstoned {
                return Err(DerivativeError::AlreadyTombstoned);
            }
            if let Some(parent_rcpt) = &parent_entry.receipt {
                receipt.verify_composition_from(parent_rcpt)?;
            }
        }

        // Verify staged bytes exist AND match exact derivative_digest before removing custody!
        {
            let staged = self
                .staged_bytes
                .get(&receipt.derivative_digest)
                .ok_or(DerivativeError::UnpublishedOrStagedOnly)?;
            if ContentDigest::sha256(staged) != receipt.derivative_digest
                || staged.len() as u64 != receipt.output_bytes
            {
                return Err(DerivativeError::ByteDigestMismatch);
            }
        }
        let staged = self
            .staged_bytes
            .remove(&receipt.derivative_digest)
            .ok_or(DerivativeError::UnpublishedOrStagedOnly)?;

        for &parent_digest in &receipt.retention_deletion.parent_receipt_digests {
            self.children_by_parent
                .entry(parent_digest)
                .or_default()
                .insert(receipt_digest);
        }
        self.receipts_by_scope_root
            .entry(receipt.retention_deletion.deletion_scope_root)
            .or_default()
            .insert(receipt_digest);

        self.records.insert(
            receipt_digest,
            StoredDerivative {
                state: DerivativePublicationState::PublishedRootVerified,
                receipt: Some(receipt),
                bytes: Some(staged),
            },
        );
        Ok(receipt_digest)
    }

    /// Simulates recovery after a crash between `stage_derivative_bytes` and `publish_receipt_root`:
    /// purges all orphaned unpublished staged bytes and returns the purged count.
    pub fn recover_purge_orphaned_staged_bytes(&mut self) -> usize {
        let count = self.staged_bytes.len();
        self.staged_bytes.clear();
        count
    }

    /// Reads visible published derivative bytes ONLY when root-last publication is verified.
    ///
    /// # Errors
    /// Fails closed with `UnpublishedOrStagedOnly` or `AlreadyTombstoned` or `NotFound`.
    pub fn read_visible_derivative(
        &self,
        receipt_digest: ContentDigest,
    ) -> Result<(&MediaDerivativeReceipt, &[u8]), DerivativeError> {
        let entry = self
            .records
            .get(&receipt_digest)
            .ok_or(DerivativeError::UnpublishedOrStagedOnly)?;
        match entry.state {
            DerivativePublicationState::StagedBytesOnly => {
                Err(DerivativeError::UnpublishedOrStagedOnly)
            }
            DerivativePublicationState::DeletedTombstoned => {
                Err(DerivativeError::AlreadyTombstoned)
            }
            DerivativePublicationState::PublishedRootVerified
            | DerivativePublicationState::ArchivedReplicated => {
                let rcpt = entry
                    .receipt
                    .as_ref()
                    .ok_or(DerivativeError::UnpublishedOrStagedOnly)?;
                let bytes = entry
                    .bytes
                    .as_deref()
                    .ok_or(DerivativeError::UnpublishedOrStagedOnly)?;
                Ok((rcpt, bytes))
            }
        }
    }

    /// Mask-before-egress gate verified prior to ANY external model or network boundary (`INV-054`).
    ///
    /// # Errors
    /// Refuses unredacted owner-local derivatives, stale privacy masks, unpublished bytes, or
    /// tombstoned artifacts.
    pub fn verify_mask_before_egress(
        &self,
        receipt_digest: ContentDigest,
    ) -> Result<&MediaDerivativeReceipt, DerivativeError> {
        let (rcpt, _bytes) = self.read_visible_derivative(receipt_digest)?;
        match &rcpt.access_transform {
            DerivativeAccessTransform::UnredactedOwnerLocal
            | DerivativeAccessTransform::Withheld => Err(DerivativeError::UnredactedEgressRefused),
            DerivativeAccessTransform::RedactedMetadataOnly => {
                if rcpt.generations.privacy_generation != self.current_privacy_generation {
                    return Err(DerivativeError::StalePrivacyMask {
                        receipt_generation: rcpt.generations.privacy_generation,
                        current_generation: self.current_privacy_generation,
                    });
                }
                Ok(rcpt)
            }
            DerivativeAccessTransform::MaskedBeforeEgress {
                mask_generation, ..
            } => {
                if *mask_generation != self.current_privacy_generation
                    || rcpt.generations.privacy_generation != self.current_privacy_generation
                {
                    return Err(DerivativeError::StalePrivacyMask {
                        receipt_generation: *mask_generation,
                        current_generation: self.current_privacy_generation,
                    });
                }
                Ok(rcpt)
            }
        }
    }

    /// Graph-complete deletion over an entire `deletion_scope_root` (or receipt closure).
    ///
    /// Checks EVERY reachable descendant FIRST for active `legal_hold_active` (atomic fail-closed:
    /// if ANY descendant is legally held, ZERO derivatives are deleted!). Otherwise purges raw
    /// bytes and marks every node `DeletedTombstoned`.
    ///
    /// # Errors
    /// Returns [`DerivativeError::LegalHoldBlocksDeletion`] or [`DerivativeError::Unauthorized`].
    pub fn delete_scope_graph_complete(
        &mut self,
        deletion_scope_root: ContentDigest,
        authorized: bool,
        is_cancelled: impl FnOnce() -> bool,
    ) -> Result<Vec<ContentDigest>, DerivativeError> {
        if !authorized {
            return Err(DerivativeError::Unauthorized);
        }
        if is_cancelled() {
            return Err(DerivativeError::Cancelled);
        }
        let seeds: Vec<ContentDigest> = self
            .receipts_by_scope_root
            .get(&deletion_scope_root)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        if seeds.is_empty() {
            return Err(DerivativeError::NotFound);
        }

        // Collect complete transitive descendant closure deterministically.
        let mut closure = BTreeSet::new();
        let mut queue = seeds;
        while let Some(curr) = queue.pop() {
            if closure.insert(curr)
                && let Some(children) = self.children_by_parent.get(&curr)
            {
                for &child in children {
                    queue.push(child);
                }
            }
        }

        // Atomic pre-check: ANY legal hold anywhere in the closure blocks deletion cleanly!
        for &digest in &closure {
            if let Some(entry) = self.records.get(&digest)
                && entry.state != DerivativePublicationState::DeletedTombstoned
                && let Some(rcpt) = &entry.receipt
                && rcpt.retention_deletion.legal_hold_active
            {
                return Err(DerivativeError::LegalHoldBlocksDeletion {
                    held_receipt_digest: digest,
                });
            }
        }

        // Purge bytes and tombstone every node in closure.
        let mut tombstoned = Vec::with_capacity(closure.len());
        for digest in closure {
            if let Some(entry) = self.records.get_mut(&digest) {
                entry.bytes = None;
                entry.state = DerivativePublicationState::DeletedTombstoned;
                tombstoned.push(digest);
            }
        }
        Ok(tombstoned)
    }

    /// Emits a sealed canonical [`DerivativeStoreAudit`].
    #[must_use]
    pub fn audit(&self) -> DerivativeStoreAudit {
        let mut published = 0u64;
        let mut archived = 0u64;
        let mut tombstoned = 0u64;
        for entry in self.records.values() {
            match entry.state {
                DerivativePublicationState::StagedBytesOnly => {}
                DerivativePublicationState::PublishedRootVerified => published += 1,
                DerivativePublicationState::ArchivedReplicated => archived += 1,
                DerivativePublicationState::DeletedTombstoned => tombstoned += 1,
            }
        }
        DerivativeStoreAudit {
            staged_only_count: self.staged_bytes.len() as u64,
            published_count: published,
            archived_count: archived,
            tombstoned_count: tombstoned,
            current_privacy_generation: self.current_privacy_generation,
        }
    }
}

fn validate_prod_digest(digest: ContentDigest, field: &'static str) -> Result<(), DerivativeError> {
    if digest.is_laboratory() {
        return Err(DerivativeError::LaboratoryDigestRefused);
    }
    if digest.algorithm() != DigestAlgorithm::Sha256 || digest.bytes() == [0u8; 32] {
        return Err(DerivativeError::InvalidField { field });
    }
    Ok(())
}

fn validate_text(
    value: &str,
    field: &'static str,
    forbid_latest: bool,
) -> Result<(), DerivativeError> {
    if value.is_empty()
        || value.len() > MAX_DERIVATIVE_TEXT_BYTES
        || value.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(DerivativeError::InvalidField { field });
    }
    if forbid_latest
        && value
            .split(|c: char| {
                matches!(c, ':' | '/' | '-' | '_' | '.' | '@' | '+') || c.is_whitespace()
            })
            .any(|token| token.eq_ignore_ascii_case("latest"))
    {
        return Err(DerivativeError::InvalidField { field });
    }
    Ok(())
}

fn encode_repro(repro: &ReproducibilityClass, enc: &mut CanonicalEncoder) {
    match repro {
        ReproducibilityClass::DeterministicBitExact => enc.u8(1),
        ReproducibilityClass::DeterministicWithinTolerance { max_abs_err_milli } => {
            enc.u8(2);
            enc.u32(*max_abs_err_milli);
        }
        ReproducibilityClass::NondeterministicHardware {
            accelerator_identity,
            reason,
        } => {
            enc.u8(3);
            enc.text(accelerator_identity);
            enc.text(reason);
        }
    }
}
