#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Integrated one-version `media -> model -> graph -> event -> ATP` replay scenario (`FSS-199`,
//! `fss-x4a.26.19`, `WP-190`, `GATE-120`).
//!
//! Executes a deterministic, zero-mock, pure-Rust vertical slice across all five FSS subsystems
//! under ONE ordered `EvidenceDeltaBatch` / `LedgerAnchor` universe with strictly type-distinct
//! `Authority`, `Cognition`, and `Effect` planes:
//!
//! 1. **Media:** Applies a deterministic RGB privacy mask (zeroing masked pixels before coding),
//!    encodes via `fss_codec_jpeg_encode::encode_jpeg`, decodes & verifies via
//!    `fss_codec_mjpeg::decode_luma`, and verifies zero unmasked canary leakage.
//! 2. **Model:** Evaluates a pinned pure-Rust `ModelIrGraph` via
//!    `fss_model_ir::invocation::{prepare, execute}` bound directly to the media and decoded-luma
//!    digests, producing a genuine `ModelReceipt` with exact `ir_digest` and `ir_generation`.
//! 3. **Graph:** Builds an immutable, capability-pre-filtered `CausalEvidenceGraph` (`G_evidence`)
//!    over `fss_graph_algorithms`, runs `explain_decision_and_counterfactuals` under a bounded
//!    operation budget, and preserves contradictions, counterfactual flippers, and `GraphAlgorithmWitness`.
//! 4. **Event & Canonical Ledger:** Stages and atomically commits ONE canonically ordered
//!    `EvidenceDeltaBatch` (`fss_core::evidence::ReferenceLedger`) separating `Plane::Authority`
//!    source media from `Plane::Cognition` model/event derivations.
//! 5. **ATP & Root-Last Publication:** Stages all child artifacts BEFORE publishing the immutable
//!    `ObjectManifest` root last (`fss_publication::LocalRootPublisher`), validates a real
//!    `fss_core::transfer_receipt::TransferReceiptV1` (`grants_effect_authority() == false`),
//!    audits custody (`audit_local_roots`), and seals a bounded checksummed `FSS-109` durable
//!    envelope (`FSS199R1` v1).
//!
//! Also provides [`verify_published_one_version_replay`]: a cold-host independent verifier that
//! reads ONLY from the published root directory with zero shared producer memory and refuses
//! swapped roots, generation drift, broken batch ancestry, privacy-mask violations, revoked
//! authority, cancellation, or corrupt durable bytes.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use fss_codec_jpeg_encode::{
    EncodeBudget, EncodeConfig, EncodeLimits, PixelFormat, encode_jpeg, encoder_identity,
};
use fss_codec_mjpeg::{
    ComponentInterpretation, DecodeBudget, DecodeLimits, decode_luma, decoder_identity_for_frame,
};
use fss_core::durable::{DurableError, DurableFormat};
use fss_core::transfer_receipt::{
    TransferCountersV1, TransferReceiptStateV1, TransferReceiptV1, TransferSemanticStateV1,
    TransferVerificationV1,
};
use fss_core::{
    BatchId, CanonicalDecoder, CanonicalEncoder, CaptureInterval, ContentDigest, DigestAlgorithm,
    EvidenceDelta, EvidenceDeltaBatch, Generation, LedgerAnchor, ModelGeneration, ObjectId, Plane,
    ReferenceLedger, TimestampNs,
};
use fss_graph_algorithms::projection::{AbsenceBoundary, GraphUniverse, ProjectionAuthorityScope};
use fss_graph_algorithms::typed_universes::TypedUniverseError;
use fss_graph_algorithms::typed_universes::g_evidence::{
    CausalEvidenceGraph, EvidenceEdgeKind, EvidenceEffectOutcome, EvidenceGraphEdge,
    EvidenceGraphNode, EvidenceGraphNodeKind,
};
use fss_graph_algorithms::typed_universes::g_world::{
    WorldHypothesisDisposition, WorldKnowledgeState, WorldProvenanceClass,
};
use fss_model_ir::canonical::compute_model_ir_digest;
use fss_model_ir::graph::ModelIrGraph;
use fss_model_ir::invocation::{
    InputBinding, InvocationOutcome, ModelInvocationSpec, execute, prepare,
};
use fss_model_ir::node::GraphNode;
use fss_model_ir::op::OpCode;
use fss_model_ir::port::TensorPort;
use fss_object::{HostSpoolIo, ObjectManifest, SpoolLimits};
use fss_publication::custody_audit::{CustodyAuditLimits, audit_local_roots};
use fss_publication::{
    LocalPublicationLimits, LocalRootPublisher, SlotName, inspect, read_verified,
};
use fss_tensor::{DType, Shape};

/// Durable binary envelope magic for sealed [`OneVersionReplayBundle`] receipts (`FSS-109`).
pub const ONE_VERSION_REPLAY_MAGIC: [u8; 8] = *b"FSS199R1";
/// Supported durable format version for [`OneVersionReplayBundle`].
pub const ONE_VERSION_REPLAY_VERSION: u32 = 1;
/// Internal canonical digest domain for [`OneVersionReplayBundle`].
pub const ONE_VERSION_REPLAY_DIGEST_DOMAIN: &str = "one_version_replay_bundle.v1";
/// Hard byte ceiling for serialized [`OneVersionReplayBundle`] payloads (2 MiB).
pub const MAX_REPLAY_BUNDLE_WIRE_BYTES: usize = 2 * 1024 * 1024;
/// Hard ceiling on text identifiers in one-version replay records.
pub const MAX_REPLAY_LABEL_BYTES: usize = 128;

/// Stage boundary at which a deterministic cancellation or fault may be injected for testing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayStageBoundary {
    /// Before media privacy masking and JPEG encode/decode.
    Media,
    /// After media decode, before pure-Rust `ModelIrGraph` invocation.
    Model,
    /// After model invocation, before `CausalEvidenceGraph` (`G_evidence`) projection.
    Graph,
    /// After graph witness generation, before `EvidenceDeltaBatch` commit.
    Ledger,
    /// After ledger batch preparation, before root-last ATP publication.
    AtpPublish,
}

/// Safe operator/agent recovery guidance paired with every [`OneVersionReplayError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayRecoveryGuidance {
    /// Repair malformed frame dimensions, mask geometry, identifiers, or budget settings.
    RepairScenarioInput,
    /// Re-authorize revoked capability/privacy authority or apply mandatory privacy mask first.
    ReauthorizeOrMask,
    /// Rebase onto the pinned source/model/policy/privacy generation before replaying.
    RebaseGenerationMismatch,
    /// Reject swapped or spliced published root and verify the exact expected slot/root digest.
    RejectSwappedOrTamperedRoot,
    /// Reconcile the indeterminate publication state via custody audit before retrying.
    ReconcileIndeterminatePublication,
    /// Cooperative cancellation left zero partial publication; retry cleanly when ready.
    RetryCleanly,
    /// Reject corrupt durable bytes and replay from canonical immutable source artifacts.
    RejectCorruptBundle,
}

/// Typed fail-closed error taxonomy for `FSS-199` integrated replay execution and cold verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OneVersionReplayError {
    /// Invalid frame dimensions, mask rectangle, identifier, or model graph configuration.
    InvalidInput(String),
    /// Revoked authority/privacy, unmasked privacy canary leak, or forbidden effect authority.
    AuthorityOrPrivacyRefused(String),
    /// Generation mismatch, stale IR digest, or policy/privacy epoch drift.
    GenerationMismatch(String),
    /// Valid-but-swapped root, lineage mismatch, or broken ordered batch ancestry (`RC-T41`).
    SwappedOrBrokenAncestry(String),
    /// Work, pixel, or byte budget exceeded.
    BudgetExceeded(String),
    /// Publication state is indeterminate and must be reconciled before acceptance.
    IndeterminatePublication(String),
    /// Cooperative cancellation triggered at a named stage boundary with zero partial publication.
    Cancelled {
        /// Exact boundary where cooperative cancellation halted execution.
        boundary: ReplayStageBoundary,
    },
    /// Underlying media, model, graph, ledger, ATP, or root-last publication subsystem failure.
    SubsystemFailure {
        /// Stage where failure occurred.
        stage: &'static str,
        /// Structured diagnostic detail.
        detail: String,
    },
    /// Durable `FSS-109` wire envelope error (magic, version, limit, truncation, trailing, checksum).
    Durable(DurableError),
    /// Canonical body decoding error.
    MalformedWire(String),
}

impl OneVersionReplayError {
    /// Stable canonical machine error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR-FSS199-INVALID-INPUT-001",
            Self::AuthorityOrPrivacyRefused(_) => "ERR-FSS199-AUTHORITY-PRIVACY-001",
            Self::GenerationMismatch(_) => "ERR-FSS199-GENERATION-MISMATCH-001",
            Self::SwappedOrBrokenAncestry(_) => "ERR-FSS199-SWAPPED-ANCESTRY-001",
            Self::BudgetExceeded(_) => "ERR-FSS199-BUDGET-EXCEEDED-001",
            Self::IndeterminatePublication(_) => "ERR-FSS199-INDETERMINATE-001",
            Self::Cancelled { .. } => "ERR-FSS199-CANCELLED-001",
            Self::SubsystemFailure { .. } => "ERR-FSS199-SUBSYSTEM-FAILURE-001",
            Self::Durable(DurableError::BadMagic { .. }) => "ERR-FSS199-BAD-MAGIC-001",
            Self::Durable(DurableError::UnknownVersion { .. }) => {
                "ERR-FSS199-UNSUPPORTED-VERSION-001"
            }
            Self::Durable(DurableError::ChecksumMismatch { .. }) => {
                "ERR-FSS199-CHECKSUM-MISMATCH-001"
            }
            Self::Durable(_) => "ERR-FSS199-DURABLE-CORRUPT-001",
            Self::MalformedWire(_) => "ERR-FSS199-MALFORMED-WIRE-001",
        }
    }

    /// Safe recovery guidance paired with this error.
    #[must_use]
    pub const fn guidance(&self) -> ReplayRecoveryGuidance {
        match self {
            Self::InvalidInput(_) | Self::BudgetExceeded(_) => {
                ReplayRecoveryGuidance::RepairScenarioInput
            }
            Self::AuthorityOrPrivacyRefused(_) => ReplayRecoveryGuidance::ReauthorizeOrMask,
            Self::GenerationMismatch(_) => ReplayRecoveryGuidance::RebaseGenerationMismatch,
            Self::SwappedOrBrokenAncestry(_) => ReplayRecoveryGuidance::RejectSwappedOrTamperedRoot,
            Self::IndeterminatePublication(_) => {
                ReplayRecoveryGuidance::ReconcileIndeterminatePublication
            }
            Self::Cancelled { .. } => ReplayRecoveryGuidance::RetryCleanly,
            Self::SubsystemFailure { .. } | Self::Durable(_) | Self::MalformedWire(_) => {
                ReplayRecoveryGuidance::RejectCorruptBundle
            }
        }
    }
}

impl fmt::Display for OneVersionReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "{}: {m}", self.code()),
            Self::AuthorityOrPrivacyRefused(m) => write!(f, "{}: {m}", self.code()),
            Self::GenerationMismatch(m) => write!(f, "{}: {m}", self.code()),
            Self::SwappedOrBrokenAncestry(m) => write!(f, "{}: {m}", self.code()),
            Self::BudgetExceeded(m) => write!(f, "{}: {m}", self.code()),
            Self::IndeterminatePublication(m) => write!(f, "{}: {m}", self.code()),
            Self::Cancelled { boundary } => {
                write!(f, "{}: cancelled cleanly at {boundary:?}", self.code())
            }
            Self::SubsystemFailure { stage, detail } => {
                write!(f, "{}: stage '{stage}' failed: {detail}", self.code())
            }
            Self::Durable(err) => write!(f, "{}: {err}", self.code()),
            Self::MalformedWire(m) => write!(f, "{}: {m}", self.code()),
        }
    }
}

impl Error for OneVersionReplayError {}

impl From<DurableError> for OneVersionReplayError {
    fn from(value: DurableError) -> Self {
        Self::Durable(value)
    }
}

fn validate_label(field: &'static str, raw: &str) -> Result<(), OneVersionReplayError> {
    if raw.is_empty()
        || raw.len() > MAX_REPLAY_LABEL_BYTES
        || raw != raw.trim()
        || raw.bytes().any(|b| b < 0x21 || b == 0x7f)
    {
        return Err(OneVersionReplayError::InvalidInput(format!(
            "{field} must be 1..={MAX_REPLAY_LABEL_BYTES} printable non-whitespace bytes"
        )));
    }
    Ok(())
}

fn validate_nonzero_sha256(
    field: &'static str,
    digest: ContentDigest,
) -> Result<(), OneVersionReplayError> {
    if digest.algorithm() != DigestAlgorithm::Sha256 || digest.bytes() == [0_u8; 32] {
        return Err(OneVersionReplayError::InvalidInput(format!(
            "{field} must be a non-zero SHA-256 digest"
        )));
    }
    Ok(())
}

/// Axis-aligned pixel rectangle masked to black (`RGB = 0,0,0`) BEFORE JPEG encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrivacyMaskRect {
    /// Left pixel coordinate (inclusive).
    pub x: u32,
    /// Top pixel coordinate (inclusive).
    pub y: u32,
    /// Mask width in pixels (`>= 1`).
    pub width: u32,
    /// Mask height in pixels (`>= 1`).
    pub height: u32,
}

impl PrivacyMaskRect {
    fn validate(&self, frame_w: u32, frame_h: u32) -> Result<(), OneVersionReplayError> {
        if self.width == 0 || self.height == 0 {
            return Err(OneVersionReplayError::InvalidInput(
                "privacy mask width and height must be >= 1".to_owned(),
            ));
        }
        let x_end = self
            .x
            .checked_add(self.width)
            .ok_or_else(|| OneVersionReplayError::InvalidInput("mask x overflow".to_owned()))?;
        let y_end = self
            .y
            .checked_add(self.height)
            .ok_or_else(|| OneVersionReplayError::InvalidInput("mask y overflow".to_owned()))?;
        if x_end > frame_w || y_end > frame_h {
            return Err(OneVersionReplayError::InvalidInput(format!(
                "privacy mask ({x_end}x{y_end}) exceeds frame bounds ({frame_w}x{frame_h})"
            )));
        }
        Ok(())
    }

    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.x);
        enc.u32(self.y);
        enc.u32(self.width);
        enc.u32(self.height);
    }

    fn decode_body(dec: &mut CanonicalDecoder<'_>) -> Result<Self, OneVersionReplayError> {
        let map_e =
            |e: fss_core::ContractError| OneVersionReplayError::MalformedWire(e.to_string());
        Ok(Self {
            x: dec.u32().map_err(map_e)?,
            y: dec.u32().map_err(map_e)?,
            width: dec.u32().map_err(map_e)?,
            height: dec.u32().map_err(map_e)?,
        })
    }
}

/// Complete deterministic input for one integrated `FSS-199` replay scenario.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OneVersionReplayScenario {
    /// Stable scenario identifier (e.g. `"fss199-west-gate-v1"`).
    pub scenario_id: String,
    /// Stable site lineage pinned in `LedgerAnchor`.
    pub site_lineage: String,
    /// Immutable camera/source identifier.
    pub camera_id: String,
    /// Immutable batch identifier for the canonical `EvidenceDeltaBatch`.
    pub batch_id: String,
    /// Frame width in pixels (must be multiple of 8 for crisp privacy mask block boundaries).
    pub width: u32,
    /// Frame height in pixels (must be multiple of 8 for crisp privacy mask block boundaries).
    pub height: u32,
    /// Unmasked raw tightly-packed RGB source bytes (`width * height * 3`), containing synthetic
    /// bright canary pixels inside `privacy_mask` to prove masking occurred BEFORE encoding.
    pub raw_rgb_pixels: Vec<u8>,
    /// Mandatory privacy mask applied BEFORE encoding (`INV-008` / privacy-before-coding).
    pub privacy_mask: PrivacyMaskRect,
    /// Whether privacy masking is enabled (setting `false` MUST fail closed!).
    pub apply_privacy_mask: bool,
    /// JPEG quality (`1..=100`).
    pub jpeg_quality: u8,
    /// Immutable model generation identifier (e.g. `"model:fss199-det-v1"`).
    pub model_generation: ModelGeneration,
    /// Immutable IR/preprocess/calibration generation number (`>= 1`).
    pub ir_generation: Generation,
    /// Whether to include a second competing/contradicting observation in `G_evidence`.
    pub include_contradicting_observation: bool,
    /// Authority active flag (`false` fails closed).
    pub authority_active: bool,
    /// Privacy projection active flag (`false` fails closed).
    pub privacy_active: bool,
    /// Optional cooperative cancellation boundary injection.
    pub cancel_at: Option<ReplayStageBoundary>,
    /// Simulate an indeterminate publication failure (must fail closed with reconciliation guidance).
    pub simulate_indeterminate_publish: bool,
    /// Capture interval start/end timestamps (ns).
    pub capture_start_ns: TimestampNs,
    /// Capture interval end timestamp (ns).
    pub capture_end_ns: TimestampNs,
    /// Work bound for `CausalEvidenceGraph` explanation traversal.
    pub max_graph_ops: u64,
    /// Source node label for `TransferReceiptV1`.
    pub atp_source_node: String,
    /// Destination node label for `TransferReceiptV1`.
    pub atp_destination_node: String,
}

/// Deterministic helper constructing a synthetic RGB frame (`32x32`) containing bright canary
/// pixels (`RGB = 250, 240, 230`) strictly inside `privacy_mask` and structured scene gradient
/// pixels outside `privacy_mask`.
#[must_use]
pub fn build_deterministic_rgb_fixture(
    width: u32,
    height: u32,
    mask: PrivacyMaskRect,
    seed: u8,
) -> Vec<u8> {
    let mut pixels = vec![
        0_u8;
        (width as usize)
            .saturating_mul(height as usize)
            .saturating_mul(3)
    ];
    for y in 0..height {
        for x in 0..width {
            let idx = ((y as usize) * (width as usize) + (x as usize)) * 3;
            let in_mask = x >= mask.x
                && x < mask.x.saturating_add(mask.width)
                && y >= mask.y
                && y < mask.y.saturating_add(mask.height);
            if in_mask {
                // Bright high-luma canary strictly inside the mask region!
                pixels[idx] = 250;
                pixels[idx + 1] = 240;
                pixels[idx + 2] = 230;
            } else {
                pixels[idx] = ((x.wrapping_mul(7).wrapping_add(u32::from(seed))) % 200 + 20) as u8;
                pixels[idx + 1] =
                    ((y.wrapping_mul(9).wrapping_add(u32::from(seed))) % 200 + 20) as u8;
                pixels[idx + 2] =
                    (((x ^ y).wrapping_mul(5).wrapping_add(u32::from(seed))) % 200 + 20) as u8;
            }
        }
    }
    pixels
}

/// Builds the canonical pure-Rust `ModelIrGraph` pinned to `ir_generation` for `FSS-199`.
pub fn build_one_version_model_graph(
    ir_generation: Generation,
) -> Result<ModelIrGraph, OneVersionReplayError> {
    if ir_generation.get() == 0 {
        return Err(OneVersionReplayError::InvalidInput(
            "ir_generation must be >= 1".to_owned(),
        ));
    }
    let mk_port = |name: &str| -> Result<TensorPort, OneVersionReplayError> {
        let shape = Shape::new(vec![4]).map_err(|e| OneVersionReplayError::SubsystemFailure {
            stage: "model",
            detail: e.to_string(),
        })?;
        TensorPort::new(name, DType::F32, shape, ir_generation).map_err(|e| {
            OneVersionReplayError::SubsystemFailure {
                stage: "model",
                detail: e.to_string(),
            }
        })
    };
    let add = GraphNode::new(
        "n-fuse-media",
        OpCode::Add,
        "add",
        vec!["media_features".to_owned(), "luma_features".to_owned()],
        vec!["fused".to_owned()],
        Default::default(),
    )
    .map_err(|e| OneVersionReplayError::SubsystemFailure {
        stage: "model",
        detail: e.to_string(),
    })?;
    let relu = GraphNode::new(
        "n-score-head",
        OpCode::Relu,
        "relu",
        vec!["fused".to_owned()],
        vec!["decision_logits".to_owned()],
        Default::default(),
    )
    .map_err(|e| OneVersionReplayError::SubsystemFailure {
        stage: "model",
        detail: e.to_string(),
    })?;
    ModelIrGraph::builder("fss199-one-version-detector", ir_generation)
        .add_input(mk_port("media_features")?)
        .add_input(mk_port("luma_features")?)
        .add_output(mk_port("decision_logits")?)
        .add_node(add)
        .add_node(relu)
        .build_and_validate()
        .map_err(|e| OneVersionReplayError::SubsystemFailure {
            stage: "model",
            detail: e.to_string(),
        })
}

/// Cryptographic proof summary for Stage 1 (Media privacy-mask + pure-Rust JPEG encode/decode).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MediaStageReceipt {
    /// Frame width.
    pub width: u32,
    /// Frame height.
    pub height: u32,
    /// Mandatory privacy mask rectangle applied BEFORE encoding.
    pub privacy_mask: PrivacyMaskRect,
    /// SHA-256 digest of the masked RGB buffer passed to the encoder.
    pub masked_rgb_digest: ContentDigest,
    /// SHA-256 digest of the immutable encoded JPEG child object.
    pub encoded_jpeg_digest: ContentDigest,
    /// Byte length of the encoded JPEG object.
    pub encoded_jpeg_bytes: u64,
    /// SHA-256 digest of the pure-Rust decoded luma buffer.
    pub decoded_luma_digest: ContentDigest,
    /// Maximum reconstructed luma sample inside `privacy_mask` (proves masked canary stayed black).
    pub max_masked_decoded_luma: u8,
    /// Pinned pure-Rust JPEG encoder identity digest.
    pub encoder_identity: ContentDigest,
    /// Pinned pure-Rust MJPEG decoder identity digest.
    pub decoder_identity: ContentDigest,
}

/// Cryptographic proof summary for Stage 2 (Pure-Rust `ModelIrGraph` execution).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelStageReceipt {
    /// Immutable model generation identifier.
    pub model_generation: ModelGeneration,
    /// Immutable IR generation (`>= 1`).
    pub ir_generation: Generation,
    /// Canonical `ModelIrGraph` digest.
    pub ir_digest: ContentDigest,
    /// Deterministic invocation idempotency digest from `ModelReceipt`.
    pub invocation_digest: ContentDigest,
    /// Output tensor digest bound to `decision_logits`.
    pub output_digest: ContentDigest,
    /// Number of IR nodes evaluated.
    pub nodes_evaluated: u64,
    /// Invariant: ALWAYS `false` (cognition never grants effect authority).
    pub grants_effect_authority: bool,
}

/// Cryptographic proof summary for Stage 3 (`CausalEvidenceGraph` / `G_evidence` explanation).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphStageReceipt {
    /// Projection identifier.
    pub projection_id: String,
    /// Canonical `G_evidence` universe digest.
    pub universe_digest: ContentDigest,
    /// Certified `GraphAlgorithmWitness` output digest.
    pub witness_output_digest: ContentDigest,
    /// Whether the target event hypothesis is supported with zero active contradictions.
    pub decision_currently_supported: bool,
    /// Minimal foundational source roots supporting the hypothesis.
    pub minimal_source_roots: Vec<String>,
    /// Counterfactual single-node decision flippers.
    pub counterfactual_flippers: Vec<String>,
    /// Active contradicting node IDs (preserved, never flattened!).
    pub active_contradictions: Vec<String>,
    /// Invariant: ALWAYS `false`.
    pub grants_effect_authority: bool,
}

/// Cryptographic proof summary for Stage 4 (Canonical `EvidenceDeltaBatch` & `LedgerAnchor`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerStageReceipt {
    /// Stable batch identifier.
    pub batch_id: String,
    /// Basis anchor before batch commit.
    pub basis_anchor: LedgerAnchor,
    /// Successor anchor after atomic commit.
    pub new_anchor: LedgerAnchor,
    /// Canonical `EvidenceDeltaBatch::batch_digest`.
    pub batch_digest: ContentDigest,
    /// Number of canonically ordered deltas committed (`>= 3`: media + model + event).
    pub delta_count: u64,
    /// Explicit coverage witness digest pinning observation completeness.
    pub coverage_witness_digest: ContentDigest,
    /// Explicit honesty flag: one camera observation never certifies global physical absence.
    pub certifies_physical_absence: bool,
}

/// Cryptographic proof summary for Stage 5 (ATP `TransferReceiptV1` & root-last publication).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AtpStageReceipt {
    /// Stable transfer identifier.
    pub transfer_id: String,
    /// Root-last publication slot name.
    pub slot_name: String,
    /// Published `ObjectManifest` root digest (published LAST after all children!).
    pub published_root_digest: ContentDigest,
    /// Child digest of the serialized `FSS199R1` bundle inside the published manifest.
    pub bundle_child_digest: ContentDigest,
    /// Canonical digest of the validated `TransferReceiptV1` (`fss.transfer_receipt.record.v1`).
    pub transfer_receipt_digest: ContentDigest,
    /// Total verified bytes staged across child objects.
    pub verified_bytes: u64,
    /// Total verified child objects staged.
    pub verified_objects: u64,
    /// Invariant: ALWAYS `false` (ATP moves immutable object graphs only; zero effect authority).
    pub grants_effect_authority: bool,
}

/// Complete, self-verifying `FSS-199` integrated replay bundle serialized inside `FSS199R1` v1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OneVersionReplayBundle {
    /// Format version (`ONE_VERSION_REPLAY_VERSION`).
    pub format_version: u32,
    /// Scenario identifier.
    pub scenario_id: String,
    /// Site lineage.
    pub site_lineage: String,
    /// Camera identifier.
    pub camera_id: String,
    /// Stage 1: Media privacy mask + pure-Rust JPEG encode/decode proof.
    pub media: MediaStageReceipt,
    /// Stage 2: Pure-Rust `ModelIrGraph` execution proof.
    pub model: ModelStageReceipt,
    /// Stage 3: Certified `CausalEvidenceGraph` (`G_evidence`) proof.
    pub graph: GraphStageReceipt,
    /// Stage 4: Canonical `EvidenceDeltaBatch` & `LedgerAnchor` proof.
    pub ledger: LedgerStageReceipt,
    /// Canonical domain-separated SHA-256 digest over Stages 1..=4.
    pub bundle_digest: ContentDigest,
}

/// Complete return value from running [`execute_and_publish_one_version_replay`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishedOneVersionReplay {
    /// Sealed 4-stage semantic replay bundle.
    pub bundle: OneVersionReplayBundle,
    /// Stage 5 root-last ATP publication & `TransferReceiptV1` proof.
    pub atp: AtpStageReceipt,
    /// Validated `TransferReceiptV1` (`SCHEMA-TRANSFER-RECEIPT-001`).
    pub transfer_receipt: TransferReceiptV1,
    /// Canonical `EvidenceDeltaBatch` committed to the reference ledger.
    pub committed_batch: EvidenceDeltaBatch,
}

/// Independently supplied expected anchor checked by the cold-host verifier
/// [`verify_published_one_version_replay`] so valid-but-unrelated roots cannot be swapped silently.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpectedOneVersionAnchor {
    /// Expected scenario identifier.
    pub scenario_id: String,
    /// Expected site lineage.
    pub site_lineage: String,
    /// Expected immutable encoded media digest.
    pub expected_media_digest: ContentDigest,
    /// Expected immutable model generation.
    pub expected_model_generation: ModelGeneration,
    /// Expected canonical `ModelIrGraph` digest.
    pub expected_ir_digest: ContentDigest,
    /// Expected policy epoch.
    pub expected_policy_epoch: u64,
    /// Expected privacy epoch.
    pub expected_privacy_epoch: u64,
    /// Expected published `ObjectManifest` root digest.
    pub expected_published_root: ContentDigest,
    /// Whether verifier authority is active (`false` fails closed).
    pub authority_active: bool,
    /// Cooperative cancellation flag.
    pub cancelled: bool,
}

/// Cold-host verification verdict returned by [`verify_published_one_version_replay`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ColdReplayVerificationReport {
    /// Verified scenario identifier.
    pub scenario_id: String,
    /// Verified published `ObjectManifest` root digest.
    pub published_root_digest: ContentDigest,
    /// Verified `OneVersionReplayBundle` digest.
    pub bundle_digest: ContentDigest,
    /// Verified `EvidenceDeltaBatch` digest.
    pub batch_digest: ContentDigest,
    /// Verified `ModelIrGraph` IR digest.
    pub ir_digest: ContentDigest,
    /// Verified `G_evidence` witness digest.
    pub graph_witness_digest: ContentDigest,
    /// Verified `TransferReceiptV1` digest.
    pub transfer_receipt_digest: ContentDigest,
    /// Verified decoded media object bytes match `bundle.media.encoded_jpeg_digest`.
    pub media_bytes_reverified: bool,
    /// Active contradictions preserved in the verified graph explanation.
    pub preserved_contradictions: Vec<String>,
    /// Invariant: ALWAYS `false`.
    pub grants_effect_authority: bool,
}

fn encode_anchor(enc: &mut CanonicalEncoder, a: &LedgerAnchor) {
    enc.text(&a.site_lineage);
    enc.u64(a.ledger_epoch);
    enc.u64(a.commit_sequence);
    enc.u64(a.adapter_registry_epoch);
    enc.u64(a.schema_epoch);
    enc.u64(a.policy_epoch);
    enc.u64(a.privacy_epoch);
    enc.digest(a.state_root);
}

fn decode_anchor(dec: &mut CanonicalDecoder<'_>) -> Result<LedgerAnchor, OneVersionReplayError> {
    let map_e = |e: fss_core::ContractError| OneVersionReplayError::MalformedWire(e.to_string());
    let site_lineage = dec.text().map_err(map_e)?.to_owned();
    validate_label("site_lineage", &site_lineage)?;
    Ok(LedgerAnchor {
        site_lineage,
        ledger_epoch: dec.u64().map_err(map_e)?,
        commit_sequence: dec.u64().map_err(map_e)?,
        adapter_registry_epoch: dec.u64().map_err(map_e)?,
        schema_epoch: dec.u64().map_err(map_e)?,
        policy_epoch: dec.u64().map_err(map_e)?,
        privacy_epoch: dec.u64().map_err(map_e)?,
        state_root: dec.digest().map_err(map_e)?,
    })
}

fn encode_str_vec(enc: &mut CanonicalEncoder, items: &[String]) {
    enc.u64(items.len() as u64);
    for s in items {
        enc.text(s);
    }
}

fn decode_str_vec(
    dec: &mut CanonicalDecoder<'_>,
    field: &'static str,
    max_items: usize,
) -> Result<Vec<String>, OneVersionReplayError> {
    let map_e = |e: fss_core::ContractError| OneVersionReplayError::MalformedWire(e.to_string());
    let len = usize::try_from(dec.u64().map_err(map_e)?)
        .map_err(|_| OneVersionReplayError::MalformedWire(format!("{field} len overflow")))?;
    if len > max_items {
        return Err(OneVersionReplayError::BudgetExceeded(format!(
            "{field} len {len} > {max_items}"
        )));
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let s = dec.text().map_err(map_e)?.to_owned();
        validate_label(field, &s)?;
        out.push(s);
    }
    Ok(out)
}

impl OneVersionReplayBundle {
    /// Returns the `FSS-109` durable format specification (`FSS199R1` v1).
    #[must_use]
    pub fn durable_format() -> DurableFormat {
        DurableFormat::canonical(
            &ONE_VERSION_REPLAY_MAGIC,
            ONE_VERSION_REPLAY_VERSION,
            MAX_REPLAY_BUNDLE_WIRE_BYTES,
        )
    }

    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.format_version);
        enc.text(&self.scenario_id);
        enc.text(&self.site_lineage);
        enc.text(&self.camera_id);

        enc.u32(self.media.width);
        enc.u32(self.media.height);
        self.media.privacy_mask.encode_body(enc);
        enc.digest(self.media.masked_rgb_digest);
        enc.digest(self.media.encoded_jpeg_digest);
        enc.u64(self.media.encoded_jpeg_bytes);
        enc.digest(self.media.decoded_luma_digest);
        enc.u8(self.media.max_masked_decoded_luma);
        enc.digest(self.media.encoder_identity);
        enc.digest(self.media.decoder_identity);

        enc.text(self.model.model_generation.as_str());
        enc.u64(self.model.ir_generation.get());
        enc.digest(self.model.ir_digest);
        enc.digest(self.model.invocation_digest);
        enc.digest(self.model.output_digest);
        enc.u64(self.model.nodes_evaluated);
        enc.bool(self.model.grants_effect_authority);

        enc.text(&self.graph.projection_id);
        enc.digest(self.graph.universe_digest);
        enc.digest(self.graph.witness_output_digest);
        enc.bool(self.graph.decision_currently_supported);
        encode_str_vec(enc, &self.graph.minimal_source_roots);
        encode_str_vec(enc, &self.graph.counterfactual_flippers);
        encode_str_vec(enc, &self.graph.active_contradictions);
        enc.bool(self.graph.grants_effect_authority);

        enc.text(&self.ledger.batch_id);
        encode_anchor(enc, &self.ledger.basis_anchor);
        encode_anchor(enc, &self.ledger.new_anchor);
        enc.digest(self.ledger.batch_digest);
        enc.u64(self.ledger.delta_count);
        enc.digest(self.ledger.coverage_witness_digest);
        enc.bool(self.ledger.certifies_physical_absence);
    }

    /// Recomputes the canonical SHA-256 commitment over all 4 stages.
    pub fn compute_digest(&self) -> Result<ContentDigest, OneVersionReplayError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(ONE_VERSION_REPLAY_DIGEST_DOMAIN);
        self.encode_body(&mut enc);
        let bytes = enc
            .finish_checked()
            .map_err(|e| OneVersionReplayError::MalformedWire(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    /// Serializes this bundle inside a canonical `FSS-109` `FSS199R1` v1 checksummed envelope.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, OneVersionReplayError> {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        enc.digest(self.bundle_digest);
        let payload = enc
            .finish_checked()
            .map_err(|e| OneVersionReplayError::MalformedWire(e.to_string()))?;
        Ok(Self::durable_format().encode(&payload)?)
    }

    /// Decodes and verifies a canonical `FSS-109` `FSS199R1` v1 checksummed envelope fail-closed.
    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, OneVersionReplayError> {
        let frame = Self::durable_format().decode(raw)?;
        let map_e =
            |e: fss_core::ContractError| OneVersionReplayError::MalformedWire(e.to_string());
        let mut dec = CanonicalDecoder::new(frame.payload());

        let format_version = dec.u32().map_err(map_e)?;
        if format_version != ONE_VERSION_REPLAY_VERSION {
            return Err(OneVersionReplayError::Durable(
                DurableError::UnknownVersion {
                    expected_min: ONE_VERSION_REPLAY_VERSION,
                    expected_max: ONE_VERSION_REPLAY_VERSION,
                    actual: format_version,
                },
            ));
        }
        let scenario_id = dec.text().map_err(map_e)?.to_owned();
        validate_label("scenario_id", &scenario_id)?;
        let site_lineage = dec.text().map_err(map_e)?.to_owned();
        validate_label("site_lineage", &site_lineage)?;
        let camera_id = dec.text().map_err(map_e)?.to_owned();
        validate_label("camera_id", &camera_id)?;

        let media = MediaStageReceipt {
            width: dec.u32().map_err(map_e)?,
            height: dec.u32().map_err(map_e)?,
            privacy_mask: PrivacyMaskRect::decode_body(&mut dec)?,
            masked_rgb_digest: dec.digest().map_err(map_e)?,
            encoded_jpeg_digest: dec.digest().map_err(map_e)?,
            encoded_jpeg_bytes: dec.u64().map_err(map_e)?,
            decoded_luma_digest: dec.digest().map_err(map_e)?,
            max_masked_decoded_luma: dec.u8().map_err(map_e)?,
            encoder_identity: dec.digest().map_err(map_e)?,
            decoder_identity: dec.digest().map_err(map_e)?,
        };

        let model_generation = ModelGeneration::parse(dec.text().map_err(map_e)?).map_err(map_e)?;
        let ir_generation = Generation::from_u64(dec.u64().map_err(map_e)?);
        let model = ModelStageReceipt {
            model_generation,
            ir_generation,
            ir_digest: dec.digest().map_err(map_e)?,
            invocation_digest: dec.digest().map_err(map_e)?,
            output_digest: dec.digest().map_err(map_e)?,
            nodes_evaluated: dec.u64().map_err(map_e)?,
            grants_effect_authority: dec.bool().map_err(map_e)?,
        };
        if model.grants_effect_authority {
            return Err(OneVersionReplayError::AuthorityOrPrivacyRefused(
                "INV-002: decoded model stage illegally claimed grants_effect_authority=true"
                    .to_owned(),
            ));
        }

        let projection_id = dec.text().map_err(map_e)?.to_owned();
        validate_label("projection_id", &projection_id)?;
        let graph = GraphStageReceipt {
            projection_id,
            universe_digest: dec.digest().map_err(map_e)?,
            witness_output_digest: dec.digest().map_err(map_e)?,
            decision_currently_supported: dec.bool().map_err(map_e)?,
            minimal_source_roots: decode_str_vec(&mut dec, "minimal_source_roots", 64)?,
            counterfactual_flippers: decode_str_vec(&mut dec, "counterfactual_flippers", 64)?,
            active_contradictions: decode_str_vec(&mut dec, "active_contradictions", 64)?,
            grants_effect_authority: dec.bool().map_err(map_e)?,
        };
        if graph.grants_effect_authority {
            return Err(OneVersionReplayError::AuthorityOrPrivacyRefused(
                "INV-002: decoded graph stage illegally claimed grants_effect_authority=true"
                    .to_owned(),
            ));
        }

        let batch_id = dec.text().map_err(map_e)?.to_owned();
        validate_label("batch_id", &batch_id)?;
        let ledger = LedgerStageReceipt {
            batch_id,
            basis_anchor: decode_anchor(&mut dec)?,
            new_anchor: decode_anchor(&mut dec)?,
            batch_digest: dec.digest().map_err(map_e)?,
            delta_count: dec.u64().map_err(map_e)?,
            coverage_witness_digest: dec.digest().map_err(map_e)?,
            certifies_physical_absence: dec.bool().map_err(map_e)?,
        };

        let bundle_digest = dec.digest().map_err(map_e)?;
        dec.ensure_finished().map_err(map_e)?;

        let bundle = Self {
            format_version,
            scenario_id,
            site_lineage,
            camera_id,
            media,
            model,
            graph,
            ledger,
            bundle_digest,
        };
        let recomputed = bundle.compute_digest()?;
        if recomputed != bundle.bundle_digest {
            return Err(OneVersionReplayError::Durable(
                DurableError::ChecksumMismatch {
                    expected: bundle.bundle_digest,
                    actual: recomputed,
                },
            ));
        }
        Ok(bundle)
    }
}

fn publication_limits() -> LocalPublicationLimits {
    LocalPublicationLimits::new(4_096, 64, 64, 2 * 1024 * 1024, SpoolLimits::default())
}

/// Executes the complete integrated one-version `media -> model -> graph -> event -> ATP` replay
/// scenario and publishes its immutable object graph root-last into `publish_dir`.
///
/// Fails closed with ZERO partial publication on revoked authority/privacy, missing privacy mask,
/// cooperative cancellation at any stage boundary, budget exhaustion, or indeterminate publication.
pub fn execute_and_publish_one_version_replay(
    publish_dir: &Path,
    scenario: &OneVersionReplayScenario,
) -> Result<PublishedOneVersionReplay, OneVersionReplayError> {
    validate_label("scenario_id", &scenario.scenario_id)?;
    validate_label("site_lineage", &scenario.site_lineage)?;
    validate_label("camera_id", &scenario.camera_id)?;
    validate_label("batch_id", &scenario.batch_id)?;
    validate_label("atp_source_node", &scenario.atp_source_node)?;
    validate_label("atp_destination_node", &scenario.atp_destination_node)?;

    if !scenario.authority_active {
        return Err(OneVersionReplayError::AuthorityOrPrivacyRefused(
            "replay execution authority is revoked or inactive".to_owned(),
        ));
    }
    if !scenario.privacy_active {
        return Err(OneVersionReplayError::AuthorityOrPrivacyRefused(
            "privacy projection authority is revoked or inactive".to_owned(),
        ));
    }
    if !scenario.apply_privacy_mask {
        return Err(OneVersionReplayError::AuthorityOrPrivacyRefused(
            "privacy-before-coding invariant: cannot encode unmasked raw pixels".to_owned(),
        ));
    }
    if scenario.cancel_at == Some(ReplayStageBoundary::Media) {
        return Err(OneVersionReplayError::Cancelled {
            boundary: ReplayStageBoundary::Media,
        });
    }

    // =========================================================================
    // STAGE 1: MEDIA (Privacy-before-coding -> pure-Rust JPEG encode -> MJPEG decode)
    // =========================================================================
    if scenario.width == 0 || scenario.height == 0 {
        return Err(OneVersionReplayError::InvalidInput(
            "frame width and height must be >= 1".to_owned(),
        ));
    }
    scenario
        .privacy_mask
        .validate(scenario.width, scenario.height)?;
    let expected_rgb_len = (scenario.width as usize)
        .checked_mul(scenario.height as usize)
        .and_then(|px| px.checked_mul(3))
        .ok_or_else(|| {
            OneVersionReplayError::InvalidInput("pixel buffer size overflow".to_owned())
        })?;
    if scenario.raw_rgb_pixels.len() != expected_rgb_len {
        return Err(OneVersionReplayError::InvalidInput(format!(
            "raw_rgb_pixels length {} != expected {expected_rgb_len}",
            scenario.raw_rgb_pixels.len()
        )));
    }
    let mut masked_rgb = scenario.raw_rgb_pixels.clone();
    let mask = scenario.privacy_mask;
    for y in mask.y..mask.y.saturating_add(mask.height) {
        for x in mask.x..mask.x.saturating_add(mask.width) {
            let idx = ((y as usize) * (scenario.width as usize) + (x as usize)) * 3;
            masked_rgb[idx] = 0;
            masked_rgb[idx + 1] = 0;
            masked_rgb[idx + 2] = 0;
        }
    }
    let masked_rgb_digest = ContentDigest::sha256(&masked_rgb);

    let enc_limits = EncodeLimits::default();
    let mut enc_budget = EncodeBudget::new(16_000_000);
    let encoded = encode_jpeg(
        scenario.width,
        scenario.height,
        &masked_rgb,
        masked_rgb_digest.bytes(),
        EncodeConfig {
            quality: scenario.jpeg_quality,
            format: PixelFormat::Rgb,
        },
        &enc_limits,
        &mut enc_budget,
    )
    .map_err(|e| OneVersionReplayError::SubsystemFailure {
        stage: "media_encode",
        detail: format!("{e:?}"),
    })?;
    let jpeg_bytes = encoded.bytes().to_vec();
    let encoded_jpeg_digest = ContentDigest::sha256(&jpeg_bytes);

    let dec_limits = DecodeLimits {
        maximum_bytes: 16 * 1024 * 1024,
        maximum_dimension: 4096,
        maximum_pixels: 4_194_304,
        maximum_markers: 4096,
    };
    let cancel_flag = AtomicBool::new(false);
    let mut dec_budget = DecodeBudget::cancellable(16_000_000, &cancel_flag);
    let decoded = decode_luma(
        &jpeg_bytes,
        encoded_jpeg_digest.bytes(),
        ComponentInterpretation::YCbCr,
        dec_limits,
        &mut dec_budget,
    )
    .map_err(|e| OneVersionReplayError::SubsystemFailure {
        stage: "media_decode",
        detail: format!("{e:?}"),
    })?;
    let decoded_luma = decoded.pixels();
    let decoded_luma_digest = ContentDigest::sha256(decoded_luma);

    // Verify decoded luma inside the masked rectangle stays dark (zero unmasked canary bleed!).
    let mut max_masked_decoded_luma = 0_u8;
    for y in mask.y..mask.y.saturating_add(mask.height) {
        for x in mask.x..mask.x.saturating_add(mask.width) {
            let idx = (y as usize) * (scenario.width as usize) + (x as usize);
            if let Some(&luma) = decoded_luma.get(idx) {
                max_masked_decoded_luma = max_masked_decoded_luma.max(luma);
            }
        }
    }
    if max_masked_decoded_luma > 16 {
        return Err(OneVersionReplayError::AuthorityOrPrivacyRefused(format!(
            "privacy mask canary leaked into decoded luma (max={max_masked_decoded_luma} > 16)"
        )));
    }

    let media_receipt = MediaStageReceipt {
        width: scenario.width,
        height: scenario.height,
        privacy_mask: mask,
        masked_rgb_digest,
        encoded_jpeg_digest,
        encoded_jpeg_bytes: jpeg_bytes.len() as u64,
        decoded_luma_digest,
        max_masked_decoded_luma,
        encoder_identity: ContentDigest::new(DigestAlgorithm::Sha256, encoder_identity()),
        decoder_identity: ContentDigest::new(
            DigestAlgorithm::Sha256,
            decoder_identity_for_frame(&jpeg_bytes),
        ),
    };

    if scenario.cancel_at == Some(ReplayStageBoundary::Model) {
        return Err(OneVersionReplayError::Cancelled {
            boundary: ReplayStageBoundary::Model,
        });
    }

    // =========================================================================
    // STAGE 2: MODEL (Pure-Rust ModelIrGraph execution bound to exact media digests)
    // =========================================================================
    let model_graph = build_one_version_model_graph(scenario.ir_generation)?;
    let ir_digest = compute_model_ir_digest(&model_graph).map_err(|e| {
        OneVersionReplayError::SubsystemFailure {
            stage: "model",
            detail: e.to_string(),
        }
    })?;
    let model_root = ContentDigest::sha256(
        format!(
            "model-pkg:{}:{}",
            scenario.model_generation.as_str(),
            scenario.ir_generation.get()
        )
        .as_bytes(),
    );
    let spec = ModelInvocationSpec {
        model_root,
        preprocess_generation: scenario.ir_generation,
        calibration_generation: Some(scenario.ir_generation),
        inputs: vec![
            InputBinding {
                name: "media_features".to_owned(),
                digest: encoded_jpeg_digest,
                generation: scenario.ir_generation,
                declared_bytes: Some(media_receipt.encoded_jpeg_bytes),
            },
            InputBinding {
                name: "luma_features".to_owned(),
                digest: decoded_luma_digest,
                generation: scenario.ir_generation,
                declared_bytes: Some(decoded_luma.len() as u64),
            },
        ],
        max_nodes: 32,
    };
    let prepared =
        prepare(&model_graph, &spec).map_err(|e| OneVersionReplayError::SubsystemFailure {
            stage: "model_prepare",
            detail: e.to_string(),
        })?;
    let exec_receipt =
        execute(&model_graph, &prepared).map_err(|e| OneVersionReplayError::SubsystemFailure {
            stage: "model_execute",
            detail: e.to_string(),
        })?;
    let (model_output_digest, nodes_evaluated) = match exec_receipt.outcome {
        InvocationOutcome::Completed {
            ref outputs,
            nodes_evaluated,
            ..
        } => {
            let Some((_, out_dig)) = outputs.first() else {
                return Err(OneVersionReplayError::SubsystemFailure {
                    stage: "model_execute",
                    detail: "model receipt completed with empty outputs".to_owned(),
                });
            };
            (*out_dig, nodes_evaluated as u64)
        }
        other => {
            return Err(OneVersionReplayError::SubsystemFailure {
                stage: "model_execute",
                detail: format!(
                    "non-completed model outcome refused without laundering: {other:?}"
                ),
            });
        }
    };

    let model_receipt = ModelStageReceipt {
        model_generation: scenario.model_generation.clone(),
        ir_generation: scenario.ir_generation,
        ir_digest,
        invocation_digest: exec_receipt.invocation,
        output_digest: model_output_digest,
        nodes_evaluated,
        grants_effect_authority: false,
    };

    if scenario.cancel_at == Some(ReplayStageBoundary::Graph) {
        return Err(OneVersionReplayError::Cancelled {
            boundary: ReplayStageBoundary::Graph,
        });
    }

    // =========================================================================
    // STAGE 3: GRAPH (Certified CausalEvidenceGraph `G_evidence` + counterfactuals)
    // =========================================================================
    let mut ledger = ReferenceLedger::new(scenario.site_lineage.clone());
    let basis_anchor = ledger.current().anchor.clone();
    let coverage_witness_digest = ContentDigest::sha256(
        format!(
            "coverage:{}:{}:{}:{}",
            scenario.site_lineage,
            scenario.camera_id,
            scenario.capture_start_ns.0,
            scenario.capture_end_ns.0
        )
        .as_bytes(),
    );

    let mut allowed_universes = BTreeSet::new();
    allowed_universes.insert(GraphUniverse::GEvidence);
    let mut allowed_planes = BTreeSet::new();
    allowed_planes.insert(Plane::Authority);
    allowed_planes.insert(Plane::Cognition);

    let auth_scope = ProjectionAuthorityScope {
        authority_generation: 1,
        expected_authority_generation: 1,
        privacy_epoch: basis_anchor.privacy_epoch,
        capability_active: scenario.authority_active,
        privacy_active: scenario.privacy_active,
        allowed_universes,
        allowed_planes,
        redacted_node_ids: BTreeSet::new(),
    };

    let src_node_id = format!("src:{}:{}", scenario.scenario_id, scenario.camera_id);
    let win_node_id = format!("win:{}", scenario.scenario_id);
    let rec_node_id = format!("mrec:{}", scenario.scenario_id);
    let hyp_node_id = format!("hyp:{}", scenario.scenario_id);
    let contra_node_id = format!("contra:{}", scenario.scenario_id);

    let mut g_nodes = vec![
        EvidenceGraphNode {
            node_id: src_node_id.clone(),
            kind: EvidenceGraphNodeKind::SourceCapsule,
            knowledge_state: WorldKnowledgeState::Observed,
            provenance_class: WorldProvenanceClass::SourceRetained,
            disposition: WorldHypothesisDisposition::Supported,
            effect_outcome: EvidenceEffectOutcome::NotAnEffect,
            artifact_generation: scenario.ir_generation,
            plane: Plane::Authority,
        },
        EvidenceGraphNode {
            node_id: win_node_id.clone(),
            kind: EvidenceGraphNodeKind::DecodedWindow,
            knowledge_state: WorldKnowledgeState::Observed,
            provenance_class: WorldProvenanceClass::DerivedCognition,
            disposition: WorldHypothesisDisposition::Supported,
            effect_outcome: EvidenceEffectOutcome::NotAnEffect,
            artifact_generation: scenario.ir_generation,
            plane: Plane::Cognition,
        },
        EvidenceGraphNode {
            node_id: rec_node_id.clone(),
            kind: EvidenceGraphNodeKind::ModelReceipt,
            knowledge_state: WorldKnowledgeState::Hypothesized,
            provenance_class: WorldProvenanceClass::DerivedCognition,
            disposition: WorldHypothesisDisposition::Supported,
            effect_outcome: EvidenceEffectOutcome::NotAnEffect,
            artifact_generation: scenario.ir_generation,
            plane: Plane::Cognition,
        },
        EvidenceGraphNode {
            node_id: hyp_node_id.clone(),
            kind: EvidenceGraphNodeKind::HypothesisRevision,
            knowledge_state: if scenario.include_contradicting_observation {
                WorldKnowledgeState::Conflicted
            } else {
                WorldKnowledgeState::Hypothesized
            },
            provenance_class: WorldProvenanceClass::DerivedCognition,
            disposition: WorldHypothesisDisposition::Supported,
            effect_outcome: EvidenceEffectOutcome::NotAnEffect,
            artifact_generation: scenario.ir_generation,
            plane: Plane::Cognition,
        },
    ];
    let mut g_edges = vec![
        EvidenceGraphEdge {
            source_id: win_node_id.clone(),
            target_id: src_node_id.clone(),
            kind: EvidenceEdgeKind::DerivedFrom,
        },
        EvidenceGraphEdge {
            source_id: rec_node_id.clone(),
            target_id: win_node_id.clone(),
            kind: EvidenceEdgeKind::DerivedFrom,
        },
        EvidenceGraphEdge {
            source_id: rec_node_id.clone(),
            target_id: hyp_node_id.clone(),
            kind: EvidenceEdgeKind::Supports,
        },
    ];
    if scenario.include_contradicting_observation {
        g_nodes.push(EvidenceGraphNode {
            node_id: contra_node_id.clone(),
            kind: EvidenceGraphNodeKind::GeometryFact,
            knowledge_state: WorldKnowledgeState::Observed,
            provenance_class: WorldProvenanceClass::SourceRetained,
            disposition: WorldHypothesisDisposition::ProtectedHighLoss,
            effect_outcome: EvidenceEffectOutcome::NotAnEffect,
            artifact_generation: scenario.ir_generation,
            plane: Plane::Authority,
        });
        g_edges.push(EvidenceGraphEdge {
            source_id: contra_node_id,
            target_id: hyp_node_id.clone(),
            kind: EvidenceEdgeKind::Contradicts,
        });
    }

    let projection_id = format!("proj:fss199:{}", scenario.scenario_id);
    let evidence_graph = CausalEvidenceGraph::build(
        projection_id.clone(),
        Generation::from_u64(1),
        basis_anchor.clone(),
        encoded_jpeg_digest,
        &auth_scope,
        g_nodes,
        g_edges,
        AbsenceBoundary::CertifiedComplete {
            coverage_witness_digest,
        },
        || false,
    )
    .map_err(|e| OneVersionReplayError::SubsystemFailure {
        stage: "graph_build",
        detail: e.to_string(),
    })?;
    let explanation = evidence_graph
        .explain_decision_and_counterfactuals(&hyp_node_id, None, scenario.max_graph_ops, || false)
        .map_err(|e| match e {
            TypedUniverseError::BudgetExhausted { used, limit } => {
                OneVersionReplayError::BudgetExceeded(format!(
                    "G_evidence operation budget exhausted ({used} > {limit})"
                ))
            }
            TypedUniverseError::Cancelled => OneVersionReplayError::Cancelled {
                boundary: ReplayStageBoundary::Graph,
            },
            TypedUniverseError::AuthorityViolation(detail) => {
                OneVersionReplayError::AuthorityOrPrivacyRefused(detail)
            }
            TypedUniverseError::MixedAnchorOrGeneration(detail) => {
                OneVersionReplayError::GenerationMismatch(detail)
            }
            other => OneVersionReplayError::SubsystemFailure {
                stage: "graph_explain",
                detail: other.to_string(),
            },
        })?;
    if explanation.grants_effect_authority {
        return Err(OneVersionReplayError::AuthorityOrPrivacyRefused(
            "INV-002: graph explanation cannot grant effect authority".to_owned(),
        ));
    }
    let graph_bytes = evidence_graph.to_canonical_bytes().map_err(|e| {
        OneVersionReplayError::SubsystemFailure {
            stage: "graph_encode",
            detail: e.to_string(),
        }
    })?;
    let graph_universe_digest = ContentDigest::sha256(&graph_bytes);

    let graph_receipt = GraphStageReceipt {
        projection_id,
        universe_digest: graph_universe_digest,
        witness_output_digest: explanation.witness.output_digest(),
        decision_currently_supported: explanation.decision_currently_supported,
        minimal_source_roots: explanation.minimal_source_roots,
        counterfactual_flippers: explanation.counterfactual_decision_flippers,
        active_contradictions: explanation.active_contradictions,
        grants_effect_authority: false,
    };

    if scenario.cancel_at == Some(ReplayStageBoundary::Ledger) {
        return Err(OneVersionReplayError::Cancelled {
            boundary: ReplayStageBoundary::Ledger,
        });
    }

    // =========================================================================
    // STAGE 4: EVENT & CANONICAL LEDGER (One ordered EvidenceDeltaBatch!)
    // =========================================================================
    let validity = CaptureInterval::new(scenario.capture_start_ns, scenario.capture_end_ns)
        .map_err(|e| {
            OneVersionReplayError::InvalidInput(format!("invalid capture interval: {e}"))
        })?;
    let batch_id = BatchId::parse(&scenario.batch_id)
        .map_err(|e| OneVersionReplayError::InvalidInput(format!("invalid batch_id: {e}")))?;

    let deltas = vec![
        EvidenceDelta {
            delta_id: format!("delta:media:{}", scenario.scenario_id),
            family: "source_media_capsule".to_owned(),
            object_id: ObjectId::parse(format!("obj-media-{}", scenario.scenario_id)).map_err(
                |e| OneVersionReplayError::InvalidInput(format!("media object_id: {e}")),
            )?,
            prior_generation: None,
            new_generation: 1,
            validity,
            plane: Plane::Authority,
            payload_digest: encoded_jpeg_digest,
            witness_digest: Some(coverage_witness_digest),
            operation_id: None,
        },
        EvidenceDelta {
            delta_id: format!("delta:model:{}", scenario.scenario_id),
            family: "model_execution_receipt".to_owned(),
            object_id: ObjectId::parse(format!("obj-model-{}", scenario.scenario_id)).map_err(
                |e| OneVersionReplayError::InvalidInput(format!("model object_id: {e}")),
            )?,
            prior_generation: None,
            new_generation: scenario.ir_generation.get(),
            validity,
            plane: Plane::Cognition,
            payload_digest: exec_receipt.invocation,
            witness_digest: Some(ir_digest),
            operation_id: None,
        },
        EvidenceDelta {
            delta_id: format!("delta:event:{}", scenario.scenario_id),
            family: "event_evidence_hypothesis".to_owned(),
            object_id: ObjectId::parse(format!("obj-event-{}", scenario.scenario_id)).map_err(
                |e| OneVersionReplayError::InvalidInput(format!("event object_id: {e}")),
            )?,
            prior_generation: None,
            new_generation: 1,
            validity,
            plane: Plane::Cognition,
            payload_digest: graph_universe_digest,
            witness_digest: Some(explanation.witness.output_digest()),
            operation_id: None,
        },
    ];
    let prepared_batch = ledger
        .prepare_batch(
            batch_id,
            deltas,
            [
                encoded_jpeg_digest,
                exec_receipt.invocation,
                graph_universe_digest,
            ],
        )
        .map_err(|e| OneVersionReplayError::SubsystemFailure {
            stage: "ledger_prepare",
            detail: e.to_string(),
        })?;
    let staged = ledger.stage_append(prepared_batch.clone()).map_err(|e| {
        OneVersionReplayError::SubsystemFailure {
            stage: "ledger_stage",
            detail: e.to_string(),
        }
    })?;
    if scenario.cancel_at == Some(ReplayStageBoundary::AtpPublish) {
        // Dropping `staged` leaves the canonical ledger completely untouched!
        drop(staged);
        return Err(OneVersionReplayError::Cancelled {
            boundary: ReplayStageBoundary::AtpPublish,
        });
    }
    let committed_snap = staged.commit();
    let new_anchor = committed_snap.anchor.clone();

    let ledger_receipt = LedgerStageReceipt {
        batch_id: scenario.batch_id.clone(),
        basis_anchor,
        new_anchor,
        batch_digest: prepared_batch.batch_digest,
        delta_count: prepared_batch.deltas.len() as u64,
        coverage_witness_digest,
        certifies_physical_absence: false,
    };

    let mut bundle = OneVersionReplayBundle {
        format_version: ONE_VERSION_REPLAY_VERSION,
        scenario_id: scenario.scenario_id.clone(),
        site_lineage: scenario.site_lineage.clone(),
        camera_id: scenario.camera_id.clone(),
        media: media_receipt,
        model: model_receipt,
        graph: graph_receipt,
        ledger: ledger_receipt,
        bundle_digest: ContentDigest::sha256(b"unsealed-fss199-bundle"),
    };
    bundle.bundle_digest = bundle.compute_digest()?;
    let bundle_wire = bundle.to_wire_bytes()?;

    // =========================================================================
    // STAGE 5: ATP & ROOT-LAST PUBLICATION (children staged first, root published LAST!)
    // =========================================================================
    if scenario.simulate_indeterminate_publish {
        return Err(OneVersionReplayError::IndeterminatePublication(
            "simulated indeterminate transport/publish ack; reconcile via custody audit before retry"
                .to_owned(),
        ));
    }
    let mut publisher =
        LocalRootPublisher::open(publish_dir, publication_limits()).map_err(|e| {
            OneVersionReplayError::SubsystemFailure {
                stage: "atp_open",
                detail: e.to_string(),
            }
        })?;

    let media_child = publisher.stage_object(&jpeg_bytes).map_err(|e| {
        OneVersionReplayError::SubsystemFailure {
            stage: "atp_stage_media",
            detail: e.to_string(),
        }
    })?;
    if media_child != encoded_jpeg_digest {
        return Err(OneVersionReplayError::SubsystemFailure {
            stage: "atp_stage_media",
            detail: "staged media object digest diverged from encoded JPEG digest".to_owned(),
        });
    }
    let graph_child = publisher.stage_object(&graph_bytes).map_err(|e| {
        OneVersionReplayError::SubsystemFailure {
            stage: "atp_stage_graph",
            detail: e.to_string(),
        }
    })?;
    let bundle_child = publisher.stage_object(&bundle_wire).map_err(|e| {
        OneVersionReplayError::SubsystemFailure {
            stage: "atp_stage_bundle",
            detail: e.to_string(),
        }
    })?;

    let manifest = ObjectManifest::new(
        "fss199_one_version_replay",
        vec![media_child, graph_child],
        Some(bundle_child),
    )
    .map_err(|e| OneVersionReplayError::SubsystemFailure {
        stage: "atp_manifest",
        detail: e.to_string(),
    })?;

    let slot_text = format!("fss199-{}", scenario.scenario_id.to_ascii_lowercase());
    let slot = SlotName::parse(&slot_text).map_err(|e| {
        OneVersionReplayError::InvalidInput(format!("invalid publication slot '{slot_text}': {e}"))
    })?;
    let pub_receipt = publisher.publish(&slot, &manifest).map_err(|e| {
        OneVersionReplayError::SubsystemFailure {
            stage: "atp_publish_root",
            detail: e.to_string(),
        }
    })?;

    let verified_bytes = (jpeg_bytes.len() + graph_bytes.len() + bundle_wire.len()) as u64;
    let verified_objects = 3_u64;
    let mut timestamps = BTreeMap::new();
    timestamps.insert("staged_ns".to_owned(), scenario.capture_start_ns.0);
    timestamps.insert("root_published_ns".to_owned(), scenario.capture_end_ns.0);

    let transfer_receipt = TransferReceiptV1 {
        transfer_id: format!("atp:fss199:{}", scenario.scenario_id),
        root_digest: pub_receipt.root,
        state: TransferReceiptStateV1::RootPublished,
        semantic_state: Some(TransferSemanticStateV1::GraphClosed),
        archive_state: None,
        path_states: None,
        publication_fence: Some(1),
        contract_basis_digest: Some(bundle.bundle_digest),
        counters: Some(TransferCountersV1 {
            offered_bytes: verified_bytes,
            received_bytes: verified_bytes,
            verified_bytes,
            committed_bytes: verified_bytes,
            reused_bytes: 0,
            offered_objects: verified_objects,
            verified_objects,
            committed_objects: verified_objects,
        }),
        provider_tuple: None,
        proof_of_retrievability: None,
        reconciliation_obligation: None,
        source: scenario.atp_source_node.clone(),
        destination: scenario.atp_destination_node.clone(),
        bytes: verified_bytes,
        objects: verified_objects,
        paths: Some(vec!["local-root-last-spool".to_owned()]),
        repair: None,
        verification: TransferVerificationV1 {
            manifest: true,
            objects: true,
            closure: true,
            root: true,
            retrievability: None,
        },
        timestamps,
        journal_digest: Some(prepared_batch.batch_digest),
        error_id: None,
    };
    transfer_receipt
        .validate()
        .map_err(|e| OneVersionReplayError::SubsystemFailure {
            stage: "atp_transfer_receipt",
            detail: e.to_string(),
        })?;
    let transfer_receipt_digest =
        transfer_receipt
            .receipt_digest()
            .map_err(|e| OneVersionReplayError::SubsystemFailure {
                stage: "atp_transfer_receipt_digest",
                detail: e.to_string(),
            })?;

    // Audit local custody immediately to verify root-last invariants on disk!
    let audit = audit_local_roots(
        &HostSpoolIo,
        publish_dir,
        &[pub_receipt.root],
        &BTreeMap::new(),
        CustodyAuditLimits::default(),
        &|| false,
    )
    .map_err(|e| OneVersionReplayError::SubsystemFailure {
        stage: "atp_custody_audit",
        detail: e.to_string(),
    })?;
    if !audit.all_verified() || !audit.manifest_expansion_complete() {
        return Err(OneVersionReplayError::SubsystemFailure {
            stage: "atp_custody_audit",
            detail: "custody audit failed to verify complete root closure".to_owned(),
        });
    }

    let atp = AtpStageReceipt {
        transfer_id: transfer_receipt.transfer_id.clone(),
        slot_name: slot_text,
        published_root_digest: pub_receipt.root,
        bundle_child_digest: bundle_child,
        transfer_receipt_digest,
        verified_bytes,
        verified_objects,
        grants_effect_authority: transfer_receipt.grants_effect_authority(),
    };

    Ok(PublishedOneVersionReplay {
        bundle,
        atp,
        transfer_receipt,
        committed_batch: prepared_batch,
    })
}

/// Independent cold-host verifier reading ONLY from `publish_dir` and `expected` (zero shared
/// producer memory, zero conversation context!).
///
/// Refuses:
/// - revoked authority or cooperative cancellation;
/// - custody audit corruption or missing root/children;
/// - valid-but-swapped root digest, scenario ID, or site lineage (`RC-T41`);
/// - stale model generation, IR digest drift, or policy/privacy epoch mismatch;
/// - tampered media object bytes or privacy-mask luma leak;
/// - tampered `TransferReceiptV1` or illegal `grants_effect_authority`.
pub fn verify_published_one_version_replay(
    publish_dir: &Path,
    slot_name: &str,
    transfer_receipt: &TransferReceiptV1,
    expected: &ExpectedOneVersionAnchor,
) -> Result<ColdReplayVerificationReport, OneVersionReplayError> {
    if expected.cancelled {
        return Err(OneVersionReplayError::Cancelled {
            boundary: ReplayStageBoundary::AtpPublish,
        });
    }
    if !expected.authority_active {
        return Err(OneVersionReplayError::AuthorityOrPrivacyRefused(
            "cold replay verification authority is revoked".to_owned(),
        ));
    }
    validate_label("slot_name", slot_name)?;
    validate_nonzero_sha256("expected_media_digest", expected.expected_media_digest)?;
    validate_nonzero_sha256("expected_ir_digest", expected.expected_ir_digest)?;
    validate_nonzero_sha256("expected_published_root", expected.expected_published_root)?;

    // 1. Validate ATP transfer receipt first: ATP MUST NEVER grant effect authority!
    transfer_receipt.validate().map_err(|e| {
        OneVersionReplayError::SwappedOrBrokenAncestry(format!("invalid TransferReceiptV1: {e}"))
    })?;
    if transfer_receipt.grants_effect_authority() {
        return Err(OneVersionReplayError::AuthorityOrPrivacyRefused(
            "INV-021: ATP TransferReceiptV1 cannot grant effect authority".to_owned(),
        ));
    }
    let transfer_receipt_digest = transfer_receipt.receipt_digest().map_err(|e| {
        OneVersionReplayError::SwappedOrBrokenAncestry(format!("receipt digest failed: {e}"))
    })?;
    if transfer_receipt.root_digest != expected.expected_published_root {
        return Err(OneVersionReplayError::SwappedOrBrokenAncestry(format!(
            "swapped ATP transfer root: expected {}, got {}",
            expected.expected_published_root, transfer_receipt.root_digest
        )));
    }

    // 2. Inspect published roots & audit local custody strictly from cold disk!
    let _slot = SlotName::parse(slot_name)
        .map_err(|e| OneVersionReplayError::InvalidInput(format!("slot '{slot_name}': {e}")))?;
    let insp = inspect(publish_dir, publication_limits()).map_err(|e| {
        OneVersionReplayError::SwappedOrBrokenAncestry(format!("cold inspect failed: {e}"))
    })?;
    if !insp.report.broken_roots.is_empty() {
        return Err(OneVersionReplayError::SwappedOrBrokenAncestry(format!(
            "cold publication directory contains {} broken root(s)",
            insp.report.broken_roots.len()
        )));
    }
    let visible = insp
        .report
        .roots
        .iter()
        .find(|r| r.slot.as_str() == slot_name)
        .ok_or_else(|| {
            OneVersionReplayError::SwappedOrBrokenAncestry(format!(
                "published slot '{slot_name}' not visible on cold disk"
            ))
        })?;
    if visible.root != expected.expected_published_root {
        return Err(OneVersionReplayError::SwappedOrBrokenAncestry(format!(
            "swapped published slot root: expected {}, got {}",
            expected.expected_published_root, visible.root
        )));
    }

    let audit = audit_local_roots(
        &HostSpoolIo,
        publish_dir,
        &[visible.root],
        &BTreeMap::new(),
        CustodyAuditLimits::default(),
        &|| false,
    )
    .map_err(|e| OneVersionReplayError::SubsystemFailure {
        stage: "cold_custody_audit",
        detail: e.to_string(),
    })?;
    if !audit.all_verified() || !audit.manifest_expansion_complete() {
        return Err(OneVersionReplayError::SwappedOrBrokenAncestry(
            "cold custody audit failed to verify complete root closure".to_owned(),
        ));
    }

    let manifest_bytes = read_verified(publish_dir, visible.root, MAX_REPLAY_BUNDLE_WIRE_BYTES)
        .map_err(|e| {
            OneVersionReplayError::SwappedOrBrokenAncestry(format!(
                "cold read manifest failed: {e}"
            ))
        })?;
    let manifest = ObjectManifest::from_canonical_bytes(&manifest_bytes).map_err(|e| {
        OneVersionReplayError::MalformedWire(format!("decode published manifest: {e}"))
    })?;
    let children = manifest.children();
    let bundle_digest_ref = manifest.metadata_digest().ok_or_else(|| {
        OneVersionReplayError::SwappedOrBrokenAncestry(
            "published manifest missing bundle metadata digest".to_owned(),
        )
    })?;

    // 3. Decode & verify the FSS-109 durable replay bundle from manifest metadata_digest.
    let bundle_bytes = read_verified(publish_dir, bundle_digest_ref, MAX_REPLAY_BUNDLE_WIRE_BYTES)
        .map_err(|e| {
            OneVersionReplayError::SwappedOrBrokenAncestry(format!("read bundle child failed: {e}"))
        })?;
    let bundle = OneVersionReplayBundle::from_wire_bytes(&bundle_bytes)?;

    if bundle.scenario_id != expected.scenario_id {
        return Err(OneVersionReplayError::SwappedOrBrokenAncestry(format!(
            "swapped scenario bundle: expected '{}', got '{}'",
            expected.scenario_id, bundle.scenario_id
        )));
    }
    if bundle.site_lineage != expected.site_lineage
        || bundle.ledger.new_anchor.site_lineage != expected.site_lineage
    {
        return Err(OneVersionReplayError::SwappedOrBrokenAncestry(format!(
            "site lineage mismatch: expected '{}', got '{}'",
            expected.site_lineage, bundle.site_lineage
        )));
    }
    if bundle.ledger.new_anchor.commit_sequence
        != bundle.ledger.basis_anchor.commit_sequence.saturating_add(1)
    {
        return Err(OneVersionReplayError::SwappedOrBrokenAncestry(
            "broken ordered EvidenceDeltaBatch commit sequence ancestry".to_owned(),
        ));
    }
    if bundle.ledger.new_anchor.policy_epoch != expected.expected_policy_epoch
        || bundle.ledger.new_anchor.privacy_epoch != expected.expected_privacy_epoch
    {
        return Err(OneVersionReplayError::GenerationMismatch(format!(
            "epoch drift: expected policy={}, privacy={}; got policy={}, privacy={}",
            expected.expected_policy_epoch,
            expected.expected_privacy_epoch,
            bundle.ledger.new_anchor.policy_epoch,
            bundle.ledger.new_anchor.privacy_epoch
        )));
    }
    if bundle.model.model_generation != expected.expected_model_generation
        || bundle.model.ir_digest != expected.expected_ir_digest
    {
        return Err(OneVersionReplayError::GenerationMismatch(format!(
            "model/IR generation drift: expected ({}, {}), got ({}, {})",
            expected.expected_model_generation,
            expected.expected_ir_digest,
            bundle.model.model_generation,
            bundle.model.ir_digest
        )));
    }
    if bundle.media.encoded_jpeg_digest != expected.expected_media_digest {
        return Err(OneVersionReplayError::SwappedOrBrokenAncestry(format!(
            "media digest mismatch: expected {}, got {}",
            expected.expected_media_digest, bundle.media.encoded_jpeg_digest
        )));
    }
    if transfer_receipt.contract_basis_digest != Some(bundle.bundle_digest)
        || transfer_receipt.journal_digest != Some(bundle.ledger.batch_digest)
    {
        return Err(OneVersionReplayError::SwappedOrBrokenAncestry(
            "TransferReceiptV1 contract_basis/journal digest does not join bundle & batch"
                .to_owned(),
        ));
    }

    // 4. Independently verify manifest child closure contains exact media & G_evidence digests,
    //    then re-read & verify both directly from cold disk!
    if !children.contains(&bundle.media.encoded_jpeg_digest) {
        return Err(OneVersionReplayError::SwappedOrBrokenAncestry(
            "published manifest child closure missing bundle.media.encoded_jpeg_digest".to_owned(),
        ));
    }
    if !children.contains(&bundle.graph.universe_digest) {
        return Err(OneVersionReplayError::SwappedOrBrokenAncestry(
            "published manifest child closure missing bundle.graph.universe_digest".to_owned(),
        ));
    }

    let media_bytes = read_verified(
        publish_dir,
        bundle.media.encoded_jpeg_digest,
        MAX_REPLAY_BUNDLE_WIRE_BYTES,
    )
    .map_err(|e| {
        OneVersionReplayError::SwappedOrBrokenAncestry(format!("read media child failed: {e}"))
    })?;
    let actual_media_digest = ContentDigest::sha256(&media_bytes);
    if actual_media_digest != bundle.media.encoded_jpeg_digest {
        return Err(OneVersionReplayError::SwappedOrBrokenAncestry(
            "published media child digest does not match bundle.media.encoded_jpeg_digest"
                .to_owned(),
        ));
    }
    if bundle.media.max_masked_decoded_luma > 16 {
        return Err(OneVersionReplayError::AuthorityOrPrivacyRefused(
            "published bundle recorded privacy-mask luma breach".to_owned(),
        ));
    }

    let graph_bytes = read_verified(
        publish_dir,
        bundle.graph.universe_digest,
        MAX_REPLAY_BUNDLE_WIRE_BYTES,
    )
    .map_err(|e| {
        OneVersionReplayError::SwappedOrBrokenAncestry(format!("read graph child failed: {e}"))
    })?;
    if ContentDigest::sha256(&graph_bytes) != bundle.graph.universe_digest {
        return Err(OneVersionReplayError::SwappedOrBrokenAncestry(
            "published G_evidence child digest does not match bundle.graph.universe_digest"
                .to_owned(),
        ));
    }
    // Re-decode G_evidence wire bytes to guarantee structural integrity on cold host!
    let (_decoded_graph, _migration) = CausalEvidenceGraph::from_canonical_bytes(&graph_bytes)
        .map_err(|e| {
            OneVersionReplayError::SwappedOrBrokenAncestry(format!(
                "published G_evidence failed cold canonical decode: {e}"
            ))
        })?;

    Ok(ColdReplayVerificationReport {
        scenario_id: bundle.scenario_id,
        published_root_digest: visible.root,
        bundle_digest: bundle.bundle_digest,
        batch_digest: bundle.ledger.batch_digest,
        ir_digest: bundle.model.ir_digest,
        graph_witness_digest: bundle.graph.witness_output_digest,
        transfer_receipt_digest,
        media_bytes_reverified: true,
        preserved_contradictions: bundle.graph.active_contradictions,
        grants_effect_authority: false,
    })
}
