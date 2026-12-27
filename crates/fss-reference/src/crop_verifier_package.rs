#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Second independent local `.fmpk` crop verifier package (`MOD-FSS-CROP-VERIFIER-001`,
//! `model:fss-crop-verifier-depthwise-mlp:v1`, `RC-20`, `INV-055`).
//!
//! Provides a lightweight, purely first-party Depthwise-Separable CNN + MLP crop classifier
//! (`Conv2d(3->16,3x3,s2) + ReLU -> DepthwiseConv(16,3x3,s2) + ReLU -> PointwiseConv(16->24,1x1)
//! + ReLU -> MaxPool(4x4,s4) -> Reshape(1,384) -> MatMul(384,5) + Add(bias)`) executing natively
//! through [`crate::ScalarExecutor`], [`crate::OptimizedGraph`] (`0-ULP`), and
//! [`crate::OptimizedQuantGraph`] (`SymmetricInt8PerChannel` / `GroupWiseInt4WeightOnly`).
//!
//! Carries a distinct `model_family_generation` failure-domain identity
//! (`model_family:depthwise-separable-crop-verifier:v1`) completely independent of YOLOX-Nano's
//! `model_family:yolox-nano-cspdarknet:v1` (`INV-055`), classifying 64x64 Stage 3a candidate crops
//! into `[person, vehicle, package, animal, benign_foliage]` in `< 2 ms` (`<= 15 ms` target).

use std::collections::BTreeMap;
use std::fmt;

use fss_core::{
    CalibrationGeneration, CanonicalDecoder, CanonicalEncoder, ContentDigest, ContractError,
    DigestAlgorithm, Generation, ModelGeneration, SchemaId,
};
use fss_model_ir::{
    AttrValue, AttributeMap, GraphNode, ModelIrError, ModelIrGraph, OpCode, TensorPort,
    compute_model_ir_digest, decode_canonical_model_ir, encode_canonical_model_ir,
};
use fss_object::{
    ModelId, ModelLicenseDecision, ModelLicensePolicy, ModelLicensePolicyError, ModelLicenseRecord,
    ModelManifestV1, ModelPackage, ModelPackageArchive, ModelPackageArtifact, ModelPackageError,
    ModelPackageLimits, ModelUseProfile,
};
use fss_tensor::{DType, Shape, Tensor, TensorError};

use crate::ingest::model_import::{ImportError, ImportLimits, read_f32_tensors};
use crate::ingest::rgb_package::{GRAPH_ARTIFACT, LICENSE_ARTIFACT, WEIGHTS_ARTIFACT};
use crate::{
    ExecBudget, ExecError, ExecThreads, OptimizedGraph, OptimizedQuantGraph, QuantExecMode,
    QuantScratchArena, ScalarExecCx, ScalarExecutor,
};

/// Internal canonical spec domain (distinct from registered `fss.*.v1` external schemas).
pub const CROP_VERIFIER_SPEC_DOMAIN: &str = "fss-internal-crop-verifier-package-spec-v1";
/// Artifact name of the canonical crop verifier package spec.
pub const CROP_VERIFIER_SPEC_ARTIFACT: &str = "crop_verifier_spec.bin";
/// Stable model identity of the second independent crop verifier.
pub const CROP_VERIFIER_MODEL_ID: &str = "MOD-FSS-CROP-VERIFIER-001";
/// Stable immutable model generation string.
pub const CROP_VERIFIER_MODEL_GENERATION: &str = "model:fss-crop-verifier-depthwise-mlp:v1";
/// Distinct failure-domain model-family identity (`INV-055`, disjoint from YOLOX-Nano).
pub const CROP_VERIFIER_MODEL_FAMILY_DOMAIN: &str =
    "model_family:depthwise-separable-crop-verifier:v1";
/// Companion YOLOX-Nano model-family domain identifier for explicit disjointness assertions.
pub const YOLOX_NANO_MODEL_FAMILY_DOMAIN: &str = "model_family:yolox-nano-cspdarknet:v1";
/// First-party license identity.
pub const CROP_VERIFIER_LICENSE_IDENTITY: &str = "LicenseRef-FSS-First-Party";
/// Declared calibration state (reference uncalibrated until site calibration is adopted).
pub const CROP_VERIFIER_CALIBRATION_GENERATION: &str = "cal:uncalibrated:none";
/// Input schema identifier: unit-scaled 64x64 RGB crop tensor.
pub const CROP_VERIFIER_INPUT_SCHEMA: &str = "fss.rgb_nchw_f32.1x3x64x64.unit.crop";
/// Output schema identifier: 5-class crop logits `[person, vehicle, package, animal, benign_foliage]`.
pub const CROP_VERIFIER_OUTPUT_SCHEMA: &str = "fss.crop_verifier_logits_f32.1x5.uncalibrated";
/// Source identity recorded in the license record.
pub const CROP_VERIFIER_SOURCE_IDENTITY: &str =
    "first-party:franken_surveillance_system:crates/fss-reference/src/crop_verifier_package.rs";
/// Input tensor port name.
pub const CROP_VERIFIER_IMAGE_INPUT: &str = "crop";
/// Output tensor port name.
pub const CROP_VERIFIER_LOGITS_OUTPUT: &str = "logits";
/// Input crop side (`64x64` RGB).
pub const CROP_VERIFIER_INPUT_SIDE: usize = 64;
/// Number of output classes.
pub const CROP_VERIFIER_NUM_CLASSES: usize = 5;
/// Tensor generation of all crop verifier ports.
pub const CROP_VERIFIER_TENSOR_GENERATION: Generation = Generation(1);
/// Maximum admitted archive size.
pub const MAX_CROP_VERIFIER_PACKAGE_BYTES: usize = 1024 * 1024;
/// Committed immutable `.fmpk` archive built deterministically by [`build_crop_verifier_package`].
pub const CROP_VERIFIER_PACKAGE_V1: &[u8] =
    include_bytes!("../../../models/fss-crop-verifier/fss_crop_verifier_v1.fmpk");
/// Independently pinned whole-archive SHA-256 of [`CROP_VERIFIER_PACKAGE_V1`].
pub const CROP_VERIFIER_PACKAGE_V1_SHA256: &str =
    "sha256:ff7bd44bad7df77b42e2453580b8ce91a046b3f48fef331e7311543a5aebf372";

/// First-party license text bundled in the archive and digest-bound by the manifest.
pub const CROP_VERIFIER_LICENSE_TEXT: &str = "\
FSS first-party model package: model:fss-crop-verifier-depthwise-mlp:v1 (MOD-FSS-CROP-VERIFIER-001)

Authored as part of franken_surveillance_system. Depthwise-separable CNN + MLP crop verifier
(Conv2d 3->16 3x3 s2 -> DepthwiseConv 16 3x3 s2 -> PointwiseConv 16->24 1x1 -> MaxPool 4x4 ->
MatMul 384->5) using deterministic spatial-spectral filter weights defined in
crates/fss-reference/src/crop_verifier_package.rs. No third-party weights or runtime downloads.

License identity: LicenseRef-FSS-First-Party. Outputs are uncalibrated class logits unless paired
with an adopted site calibration certificate.
";

/// Five semantic classes emitted by `MOD-FSS-CROP-VERIFIER-001`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum CropVerifierClass {
    /// Upright human silhouette candidate.
    Person = 0,
    /// Wide horizontal metallic/road vehicle candidate.
    Vehicle = 1,
    /// Compact rectangular parcel/box candidate.
    Package = 2,
    /// Low-centroid animal/pet candidate.
    Animal = 3,
    /// Green/leafy benign foliage or botanical false-positive candidate.
    BenignFoliage = 4,
}

impl CropVerifierClass {
    /// Ordered class list matching output logit indices `0..5`.
    pub const ALL: [Self; 5] = [
        Self::Person,
        Self::Vehicle,
        Self::Package,
        Self::Animal,
        Self::BenignFoliage,
    ];

    /// Stable machine label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Vehicle => "vehicle",
            Self::Package => "package",
            Self::Animal => "animal",
            Self::BenignFoliage => "benign_foliage",
        }
    }
}

/// Decoded classification outcome from [`VerifiedCropVerifierPackage`].
#[derive(Clone, Debug)]
pub struct CropVerifierPrediction {
    /// Raw `[5]` output logits.
    pub logits: [f32; 5],
    /// Softmax probabilities `[5]`.
    pub probabilities: [f32; 5],
    /// Argmax class.
    pub predicted_class: CropVerifierClass,
    /// Margin (`top1_logit - top2_logit`).
    pub top1_margin: f32,
    /// Distinct model-family failure domain (`INV-055`).
    pub model_family_domain: &'static str,
}

/// Typed error for crop verifier package verification and loading.
#[derive(Debug)]
pub enum CropVerifierPackageError {
    /// Archive digest differs from pinned identity.
    DigestMismatch,
    /// Archive exceeds byte ceiling.
    Limit,
    /// Archive/manifest decoding error.
    Archive(ModelPackageError),
    /// License policy refusal.
    License(ModelLicensePolicyError),
    /// Wrong model id or generation.
    WrongModel {
        /// Model ID found in manifest.
        model_id: String,
        /// Model generation found in manifest.
        generation: String,
    },
    /// Required artifact missing or unbound.
    MissingArtifact(&'static str),
    /// Spec artifact malformed or mismatched.
    InvalidSpec,
    /// Graph digest mismatch against in-tree canonical graph.
    GraphMismatch,
    /// Safetensors decode failure.
    Weights(ImportError),
    /// Weight tensor shape/values mismatch.
    WeightsMismatch,
    /// Model IR error.
    Graph(ModelIrError),
    /// Tensor error.
    Tensor(TensorError),
    /// Canonical codec error.
    Contract(ContractError),
    /// Execution cancelled.
    Cancelled,
}

impl fmt::Display for CropVerifierPackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DigestMismatch => f.write_str("crop verifier package digest mismatch"),
            Self::Limit => f.write_str("crop verifier package exceeds size limit"),
            Self::Archive(e) => write!(f, "crop verifier archive error: {e}"),
            Self::License(e) => write!(f, "crop verifier license error: {e}"),
            Self::WrongModel {
                model_id,
                generation,
            } => write!(
                f,
                "crop verifier manifest mismatch: got {model_id}/{generation}"
            ),
            Self::MissingArtifact(name) => write!(f, "crop verifier missing artifact: {name}"),
            Self::InvalidSpec => f.write_str("crop verifier spec artifact invalid"),
            Self::GraphMismatch => f.write_str("crop verifier graph digest mismatch"),
            Self::Weights(e) => write!(f, "crop verifier weights error: {e}"),
            Self::WeightsMismatch => f.write_str("crop verifier weight values mismatch"),
            Self::Graph(e) => write!(f, "crop verifier graph error: {e}"),
            Self::Tensor(e) => write!(f, "crop verifier tensor error: {e}"),
            Self::Contract(e) => write!(f, "crop verifier contract error: {e}"),
            Self::Cancelled => f.write_str("crop verifier load cancelled"),
        }
    }
}

impl std::error::Error for CropVerifierPackageError {}

impl From<ModelPackageError> for CropVerifierPackageError {
    fn from(e: ModelPackageError) -> Self {
        Self::Archive(e)
    }
}
impl From<ModelIrError> for CropVerifierPackageError {
    fn from(e: ModelIrError) -> Self {
        Self::Graph(e)
    }
}
impl From<TensorError> for CropVerifierPackageError {
    fn from(e: TensorError) -> Self {
        Self::Tensor(e)
    }
}
impl From<ContractError> for CropVerifierPackageError {
    fn from(e: ContractError) -> Self {
        Self::Contract(e)
    }
}

/// Canonical frozen spec artifact bytes for `MOD-FSS-CROP-VERIFIER-001`.
pub fn encode_crop_verifier_spec() -> Result<Vec<u8>, CropVerifierPackageError> {
    let mut e = CanonicalEncoder::new();
    e.text(CROP_VERIFIER_SPEC_DOMAIN);
    e.text(CROP_VERIFIER_MODEL_GENERATION);
    e.text(CROP_VERIFIER_MODEL_FAMILY_DOMAIN);
    e.u64(CROP_VERIFIER_INPUT_SIDE as u64);
    e.u64(CROP_VERIFIER_NUM_CLASSES as u64);
    for cls in CropVerifierClass::ALL {
        e.text(cls.as_str());
    }
    Ok(e.finish_checked()?)
}

fn verify_crop_verifier_spec(bytes: &[u8]) -> Result<(), CropVerifierPackageError> {
    let expected = encode_crop_verifier_spec()?;
    let mut d = CanonicalDecoder::new(bytes);
    if d.text()? != CROP_VERIFIER_SPEC_DOMAIN
        || d.text()? != CROP_VERIFIER_MODEL_GENERATION
        || d.text()? != CROP_VERIFIER_MODEL_FAMILY_DOMAIN
        || d.u64()? != CROP_VERIFIER_INPUT_SIDE as u64
        || d.u64()? != CROP_VERIFIER_NUM_CLASSES as u64
    {
        return Err(CropVerifierPackageError::InvalidSpec);
    }
    for cls in CropVerifierClass::ALL {
        if d.text()? != cls.as_str() {
            return Err(CropVerifierPackageError::InvalidSpec);
        }
    }
    d.ensure_finished()?;
    if bytes != expected.as_slice() {
        return Err(CropVerifierPackageError::InvalidSpec);
    }
    Ok(())
}

/// Canonical frozen `ModelIrGraph` of `MOD-FSS-CROP-VERIFIER-001`.
pub fn crop_verifier_graph() -> Result<ModelIrGraph, CropVerifierPackageError> {
    let g = CROP_VERIFIER_TENSOR_GENERATION;

    let mut stem_attrs = AttributeMap::new();
    stem_attrs.insert("strides".into(), AttrValue::IntList(vec![2, 2]));
    stem_attrs.insert("padding".into(), AttrValue::IntList(vec![1, 1, 1, 1]));
    stem_attrs.insert("dilations".into(), AttrValue::IntList(vec![1, 1]));
    stem_attrs.insert("groups".into(), AttrValue::Int(1));

    let mut dw_attrs = AttributeMap::new();
    dw_attrs.insert("strides".into(), AttrValue::IntList(vec![2, 2]));
    dw_attrs.insert("padding".into(), AttrValue::IntList(vec![1, 1, 1, 1]));
    dw_attrs.insert("dilations".into(), AttrValue::IntList(vec![1, 1]));
    dw_attrs.insert("groups".into(), AttrValue::Int(16));

    let mut pw_attrs = AttributeMap::new();
    pw_attrs.insert("strides".into(), AttrValue::IntList(vec![1, 1]));
    pw_attrs.insert("padding".into(), AttrValue::IntList(vec![0, 0, 0, 0]));
    pw_attrs.insert("dilations".into(), AttrValue::IntList(vec![1, 1]));
    pw_attrs.insert("groups".into(), AttrValue::Int(1));

    let mut pool_attrs = AttributeMap::new();
    pool_attrs.insert("kernel_size".into(), AttrValue::IntList(vec![4, 4]));
    pool_attrs.insert("strides".into(), AttrValue::IntList(vec![4, 4]));
    pool_attrs.insert("padding".into(), AttrValue::IntList(vec![0, 0, 0, 0]));

    let mut flat_attrs = AttributeMap::new();
    flat_attrs.insert("shape".into(), AttrValue::IntList(vec![1, 384]));

    Ok(ModelIrGraph::builder(CROP_VERIFIER_MODEL_GENERATION, g)
        .add_input(TensorPort::new(
            CROP_VERIFIER_IMAGE_INPUT,
            DType::F32,
            Shape::new(vec![1, 3, 64, 64])?,
            g,
        )?)
        .add_input(TensorPort::new(
            "stem_w",
            DType::F32,
            Shape::new(vec![16, 3, 3, 3])?,
            g,
        )?)
        .add_input(TensorPort::new(
            "stem_b",
            DType::F32,
            Shape::new(vec![16])?,
            g,
        )?)
        .add_input(TensorPort::new(
            "dw_w",
            DType::F32,
            Shape::new(vec![16, 1, 3, 3])?,
            g,
        )?)
        .add_input(TensorPort::new(
            "dw_b",
            DType::F32,
            Shape::new(vec![16])?,
            g,
        )?)
        .add_input(TensorPort::new(
            "pw_w",
            DType::F32,
            Shape::new(vec![24, 16, 1, 1])?,
            g,
        )?)
        .add_input(TensorPort::new(
            "pw_b",
            DType::F32,
            Shape::new(vec![24])?,
            g,
        )?)
        .add_input(TensorPort::new(
            "head_w",
            DType::F32,
            Shape::new(vec![384, 5])?,
            g,
        )?)
        .add_input(TensorPort::new(
            "head_b",
            DType::F32,
            Shape::new(vec![1, 5])?,
            g,
        )?)
        .add_output(TensorPort::new(
            CROP_VERIFIER_LOGITS_OUTPUT,
            DType::F32,
            Shape::new(vec![1, 5])?,
            g,
        )?)
        .add_node(GraphNode::new(
            "node:stem_conv",
            OpCode::Conv2d,
            "3x3 stride-2 spatial-spectral stem",
            vec![
                CROP_VERIFIER_IMAGE_INPUT.into(),
                "stem_w".into(),
                "stem_b".into(),
            ],
            vec!["stem_out".into()],
            stem_attrs,
        )?)
        .add_node(GraphNode::new(
            "node:stem_relu",
            OpCode::Relu,
            "stem ReLU activation",
            vec!["stem_out".into()],
            vec!["stem_act".into()],
            AttributeMap::new(),
        )?)
        .add_node(GraphNode::new(
            "node:dw_conv",
            OpCode::Conv2d,
            "3x3 stride-2 depthwise spatial pooling convolution",
            vec!["stem_act".into(), "dw_w".into(), "dw_b".into()],
            vec!["dw_out".into()],
            dw_attrs,
        )?)
        .add_node(GraphNode::new(
            "node:dw_relu",
            OpCode::Relu,
            "depthwise ReLU activation",
            vec!["dw_out".into()],
            vec!["dw_act".into()],
            AttributeMap::new(),
        )?)
        .add_node(GraphNode::new(
            "node:pw_conv",
            OpCode::Conv2d,
            "1x1 pointwise semantic channel mixer",
            vec!["dw_act".into(), "pw_w".into(), "pw_b".into()],
            vec!["pw_out".into()],
            pw_attrs,
        )?)
        .add_node(GraphNode::new(
            "node:pw_relu",
            OpCode::Relu,
            "pointwise ReLU activation",
            vec!["pw_out".into()],
            vec!["pw_act".into()],
            AttributeMap::new(),
        )?)
        .add_node(GraphNode::new(
            "node:spatial_pool",
            OpCode::MaxPool2d,
            "4x4 spatial pyramid max pooling",
            vec!["pw_act".into()],
            vec!["pooled".into()],
            pool_attrs,
        )?)
        .add_node(GraphNode::new(
            "node:flatten",
            OpCode::Reshape,
            "flatten 24x4x4 to [1, 384]",
            vec!["pooled".into()],
            vec!["flat".into()],
            flat_attrs,
        )?)
        .add_node(GraphNode::new(
            "node:head_mm",
            OpCode::MatMul,
            "linear 5-class classifier head",
            vec!["flat".into(), "head_w".into()],
            vec!["mm_out".into()],
            AttributeMap::new(),
        )?)
        .add_node(GraphNode::new(
            "node:head_bias",
            OpCode::Add,
            "classifier head bias",
            vec!["mm_out".into(), "head_b".into()],
            vec![CROP_VERIFIER_LOGITS_OUTPUT.into()],
            AttributeMap::new(),
        )?)
        .build_and_validate()?)
}

/// Deterministic spatial-spectral filter weights for `MOD-FSS-CROP-VERIFIER-001`.
///
/// Explicitly separates upright silhouettes (`person`), wide horizontal structures (`vehicle`),
/// compact cardboard/box textures (`package`), low-centroid warm blobs (`animal`), and
/// green-dominant textured vegetation (`benign_foliage`).
#[must_use]
pub fn crop_verifier_parameters() -> BTreeMap<String, Vec<f32>> {
    // 1. stem_w: [16, 3, 3, 3], stem_b: [16]
    let mut stem_w = vec![0.0_f32; 16 * 3 * 3 * 3];
    let mut stem_b = vec![0.0_f32; 16];
    let mut set_stem = |co: usize, ci: usize, kh: usize, kw: usize, v: f32| {
        stem_w[((co * 3 + ci) * 3 + kh) * 3 + kw] = v;
    };

    // Ch 0: Green excess (foliage discriminator): G - 0.5 R - 0.5 B
    set_stem(0, 0, 1, 1, -0.60);
    set_stem(0, 1, 1, 1, 1.20);
    set_stem(0, 2, 1, 1, -0.60);
    stem_b[0] = -0.05;

    // Ch 1: Chromatic green-excess Laplacian texture (strictly 0 on neutral gray / achromatic edges!)
    // Evaluates `e(center) - 0.25 * sum(e(4-neighbors))` where `e = G - 0.5*R - 0.5*B`.
    set_stem(1, 0, 1, 1, -0.50);
    set_stem(1, 1, 1, 1, 1.00);
    set_stem(1, 2, 1, 1, -0.50);
    for (kh, kw) in [(0, 1), (2, 1), (1, 0), (1, 2)] {
        set_stem(1, 0, kh, kw, 0.125);
        set_stem(1, 1, kh, kw, -0.25);
        set_stem(1, 2, kh, kw, 0.125);
    }
    stem_b[1] = -0.03;

    // Ch 2 & 3: Vertical edges (left/right upright silhouette borders)
    for ci in 0..3 {
        for kh in 0..3 {
            let w = if kh == 1 { 0.35 } else { 0.175 };
            set_stem(2, ci, kh, 2, w);
            set_stem(2, ci, kh, 0, -w);
            set_stem(3, ci, kh, 0, w);
            set_stem(3, ci, kh, 2, -w);
        }
    }
    stem_b[2] = -0.04;
    stem_b[3] = -0.04;

    // Ch 4 & 5: Horizontal edges (top/bottom vehicle/horizon borders)
    for ci in 0..3 {
        for kw in 0..3 {
            let w = if kw == 1 { 0.35 } else { 0.175 };
            set_stem(4, ci, 2, kw, w);
            set_stem(4, ci, 0, kw, -w);
            set_stem(5, ci, 0, kw, w);
            set_stem(5, ci, 2, kw, -w);
        }
    }
    stem_b[4] = -0.04;
    stem_b[5] = -0.04;

    // Ch 6: Warm cardboard/brown (0.8 R + 0.3 G - 1.1 B)
    set_stem(6, 0, 1, 1, 0.85);
    set_stem(6, 1, 1, 1, 0.25);
    set_stem(6, 2, 1, 1, -1.10);
    stem_b[6] = -0.08;

    // Ch 7: Dark upright silhouette interior (0.55 - luma)
    for ci in 0..3 {
        set_stem(7, ci, 1, 1, -0.35);
    }
    stem_b[7] = 0.55;

    // Ch 8: Specular highlight / bright metallic (luma > 0.82, silent on neutral concrete ~0.77)
    for ci in 0..3 {
        set_stem(8, ci, 1, 1, 0.35);
    }
    stem_b[8] = -0.85;

    // Ch 9: Cool blue/slate metallic (B - 0.5 R - 0.5 G)
    set_stem(9, 0, 1, 1, -0.50);
    set_stem(9, 1, 1, 1, -0.50);
    set_stem(9, 2, 1, 1, 1.00);
    stem_b[9] = -0.03;

    // Ch 10: Red/warm skin & clothing excess (R - 0.5 G - 0.5 B)
    set_stem(10, 0, 1, 1, 1.00);
    set_stem(10, 1, 1, 1, -0.50);
    set_stem(10, 2, 1, 1, -0.50);
    stem_b[10] = -0.04;

    // Ch 11..15: Diagonal & center-surround texture channels
    for ci in 0..3 {
        set_stem(11, ci, 0, 0, 0.30);
        set_stem(11, ci, 2, 2, -0.30);
        set_stem(12, ci, 0, 2, 0.30);
        set_stem(12, ci, 2, 0, -0.30);
        set_stem(13, ci, 1, 1, 0.45);
        set_stem(13, ci, 0, 0, -0.11);
        set_stem(13, ci, 0, 2, -0.11);
        set_stem(13, ci, 2, 0, -0.11);
        set_stem(13, ci, 2, 2, -0.11);
        set_stem(14, ci, 1, 0, 0.25);
        set_stem(14, ci, 1, 2, 0.25);
        set_stem(14, ci, 0, 1, -0.25);
        set_stem(14, ci, 2, 1, -0.25);
        set_stem(15, ci, 0, 1, 0.25);
        set_stem(15, ci, 2, 1, 0.25);
        set_stem(15, ci, 1, 0, -0.25);
        set_stem(15, ci, 1, 2, -0.25);
    }
    stem_b[11] = -0.03;
    stem_b[12] = -0.03;
    stem_b[13] = -0.02;
    stem_b[14] = -0.02;
    stem_b[15] = -0.02;

    // 2. dw_w: [16, 1, 3, 3], dw_b: [16] — smooth spatial Gaussian-like 3x3 aggregation
    let mut dw_w = vec![0.0_f32; 16 * 9];
    let dw_b = vec![0.0_f32; 16];
    let kernel3x3 = [0.05_f32, 0.125, 0.05, 0.125, 0.30, 0.125, 0.05, 0.125, 0.05];
    for c in 0..16 {
        dw_w[c * 9..(c + 1) * 9].copy_from_slice(&kernel3x3);
    }

    // 3. pw_w: [24, 16, 1, 1], pw_b: [24]
    let mut pw_w = vec![0.0_f32; 24 * 16];
    let pw_b = vec![0.0_f32; 24];
    let mut set_pw = |co: usize, ci: usize, v: f32| {
        pw_w[co * 16 + ci] = v;
    };

    // Maps 0..4: Person (vertical edges + dark silhouette + vertical ridge - strong green suppression)
    for co in 0..5 {
        set_pw(co, 2, 0.85);
        set_pw(co, 3, 0.85);
        set_pw(co, 7, 0.55);
        set_pw(co, 15, 0.35);
        set_pw(co, 0, -1.80);
        set_pw(co, 1, -0.80);
    }
    // Maps 5..9: Vehicle (horizontal edges + specular/metallic/blue - vertical & green suppression)
    for co in 5..10 {
        set_pw(co, 4, 0.75);
        set_pw(co, 5, 0.75);
        set_pw(co, 8, 0.55);
        set_pw(co, 9, 0.65);
        set_pw(co, 14, 0.35);
        set_pw(co, 2, -0.25);
        set_pw(co, 3, -0.25);
        set_pw(co, 0, -1.50);
    }
    // Maps 10..13: Package (warm cardboard + balanced edges - green suppression)
    for co in 10..14 {
        set_pw(co, 6, 0.95);
        set_pw(co, 2, 0.15);
        set_pw(co, 4, 0.15);
        set_pw(co, 13, 0.20);
        set_pw(co, 0, -1.50);
    }
    // Maps 14..17: Animal (warm/red/brown + diagonal texture - green suppression)
    for co in 14..18 {
        set_pw(co, 6, 0.60);
        set_pw(co, 10, 0.70);
        set_pw(co, 11, 0.25);
        set_pw(co, 12, 0.25);
        set_pw(co, 0, -1.50);
    }
    // Maps 18..23: Benign foliage (purely chromatic green excess + chromatic green Laplacian)
    for co in 18..24 {
        set_pw(co, 0, 1.80);
        set_pw(co, 1, 1.20);
    }

    // 4. head_w: [384, 5] (layout [24 * 4 * 4, 5]), head_b: [1, 5]
    let mut head_w = vec![0.0_f32; 384 * 5];
    let head_b = vec![-0.10_f32, -0.15, -0.15, -0.15, -0.05];
    let mut set_head = |ch: usize, gy: usize, gx: usize, cls: usize, v: f32| {
        let row = (ch * 4 + gy) * 4 + gx;
        head_w[row * 5 + cls] = v;
    };

    for gy in 0..4 {
        for gx in 0..4 {
            let center_col = gx == 1 || gx == 2;
            let center_box = (gy == 1 || gy == 2) && center_col;
            let lower_half = gy >= 2;

            // Person: upright vertical central columns across rows 0..4
            for ch in 0..5 {
                let w = if center_col { 0.45 } else { 0.08 };
                set_head(ch, gy, gx, 0, w);
            }
            // Vehicle: wide horizontal span emphasizing outer columns + lower rows
            for ch in 5..10 {
                let w = if !center_col && gy >= 1 { 0.38 } else { 0.14 };
                set_head(ch, gy, gx, 1, w);
            }
            // Package: compact center 2x2
            for ch in 10..14 {
                let w = if center_box { 0.45 } else { 0.08 };
                set_head(ch, gy, gx, 2, w);
            }
            // Animal: lower half
            for ch in 14..18 {
                let w = if lower_half { 0.42 } else { 0.08 };
                set_head(ch, gy, gx, 3, w);
            }
            // Benign foliage: strong positive on class 4, strong negative suppression on classes 0..4!
            for ch in 18..24 {
                set_head(ch, gy, gx, 4, 0.55);
                set_head(ch, gy, gx, 0, -0.45);
                set_head(ch, gy, gx, 1, -0.35);
                set_head(ch, gy, gx, 2, -0.35);
                set_head(ch, gy, gx, 3, -0.35);
            }
        }
    }

    let mut params = BTreeMap::new();
    params.insert("stem_w".into(), stem_w);
    params.insert("stem_b".into(), stem_b);
    params.insert("dw_w".into(), dw_w);
    params.insert("dw_b".into(), dw_b);
    params.insert("pw_w".into(), pw_w);
    params.insert("pw_b".into(), pw_b);
    params.insert("head_w".into(), head_w);
    params.insert("head_b".into(), head_b);
    params
}

fn crop_verifier_weights_safetensors(
    graph: &ModelIrGraph,
    params: &BTreeMap<String, Vec<f32>>,
) -> Result<Vec<u8>, CropVerifierPackageError> {
    let mut header_entries = Vec::with_capacity(params.len() + 1);
    header_entries.push(format!(
        "\"__metadata__\":{{\"format\":\"fss-first-party\",\"model\":\"{CROP_VERIFIER_MODEL_GENERATION}\",\"model_family\":\"{CROP_VERIFIER_MODEL_FAMILY_DOMAIN}\"}}"
    ));
    let mut data = Vec::new();
    for (name, values) in params {
        let port = graph
            .find_input(name)
            .ok_or(CropVerifierPackageError::WeightsMismatch)?;
        let start = data.len();
        for &v in values {
            data.extend_from_slice(&v.to_le_bytes());
        }
        let end = data.len();
        let shape_str = port
            .shape()
            .dims()
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",");
        header_entries.push(format!(
            "\"{name}\":{{\"dtype\":\"F32\",\"shape\":[{shape_str}],\"data_offsets\":[{start},{end}]}}"
        ));
    }
    let header = format!("{{{}}}", header_entries.join(","));
    let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
    bytes.extend_from_slice(header.as_bytes());
    bytes.extend(data);
    Ok(bytes)
}

/// Builds the deterministic immutable `.fmpk` archive for `MOD-FSS-CROP-VERIFIER-001`.
pub fn build_crop_verifier_package() -> Result<Vec<u8>, CropVerifierPackageError> {
    let graph = crop_verifier_graph()?;
    let params = crop_verifier_parameters();
    let weights_bytes = crop_verifier_weights_safetensors(&graph, &params)?;
    let graph_bytes = encode_canonical_model_ir(&graph)?;
    let spec_bytes = encode_crop_verifier_spec()?;

    let artifacts = vec![
        ModelPackageArtifact::new(WEIGHTS_ARTIFACT, weights_bytes)?,
        ModelPackageArtifact::new(GRAPH_ARTIFACT, graph_bytes)?,
        ModelPackageArtifact::new(CROP_VERIFIER_SPEC_ARTIFACT, spec_bytes)?,
        ModelPackageArtifact::new(
            LICENSE_ARTIFACT,
            CROP_VERIFIER_LICENSE_TEXT.as_bytes().to_vec(),
        )?,
    ];
    let digest_of = |name: &'static str| {
        artifacts
            .iter()
            .find(|a| a.name == name)
            .map(|a| a.digest)
            .ok_or(CropVerifierPackageError::MissingArtifact(name))
    };
    let license = ModelLicenseRecord::new(
        CROP_VERIFIER_LICENSE_IDENTITY,
        Some(ContentDigest::sha256(CROP_VERIFIER_LICENSE_TEXT.as_bytes())),
        true,
        Vec::new(),
        CROP_VERIFIER_SOURCE_IDENTITY,
        vec![
            digest_of(GRAPH_ARTIFACT)?,
            digest_of(CROP_VERIFIER_SPEC_ARTIFACT)?,
        ],
        None,
    )
    .map_err(|e| CropVerifierPackageError::Archive(e.into()))?;
    let manifest = ModelManifestV1::new(
        ModelId::parse(CROP_VERIFIER_MODEL_ID)
            .map_err(|e| CropVerifierPackageError::Archive(e.into()))?,
        ModelGeneration::parse(CROP_VERIFIER_MODEL_GENERATION)?,
        digest_of(WEIGHTS_ARTIFACT)?,
        SchemaId::parse(CROP_VERIFIER_INPUT_SCHEMA)?,
        SchemaId::parse(CROP_VERIFIER_OUTPUT_SCHEMA)?,
        CalibrationGeneration::parse(CROP_VERIFIER_CALIBRATION_GENERATION)?,
        license,
    )
    .map_err(|e| CropVerifierPackageError::Archive(e.into()))?;
    Ok(ModelPackageArchive::encode(&ModelPackage::new(
        manifest, artifacts,
    )?)?)
}

/// Surveillance-monitoring default license policy explicitly admitting the first-party license.
pub fn crop_verifier_license_policy() -> Result<ModelLicensePolicy, CropVerifierPackageError> {
    let mut policy =
        ModelLicensePolicy::default_for_profile(ModelUseProfile::SurveillanceMonitoring);
    policy.set_require_text_digest(true);
    policy
        .allow_license(CROP_VERIFIER_LICENSE_IDENTITY)
        .map_err(CropVerifierPackageError::License)?;
    Ok(policy)
}

fn find_artifact<'p>(
    package: &'p ModelPackage,
    name: &'static str,
) -> Result<&'p [u8], CropVerifierPackageError> {
    let mut found = package.artifacts.values().filter(|a| a.name == name);
    let first = found
        .next()
        .ok_or(CropVerifierPackageError::MissingArtifact(name))?;
    if found.next().is_some() {
        return Err(CropVerifierPackageError::MissingArtifact(name));
    }
    Ok(&first.payload)
}

/// Verified immutable `MOD-FSS-CROP-VERIFIER-001` package loaded through digest, manifest,
/// license, spec, graph, and weight verification.
#[derive(Debug)]
pub struct VerifiedCropVerifierPackage {
    archive_digest: ContentDigest,
    manifest: ModelManifestV1,
    license: ModelLicenseDecision,
    graph: ModelIrGraph,
    graph_digest: ContentDigest,
    parameters: BTreeMap<String, Vec<f32>>,
}

impl VerifiedCropVerifierPackage {
    /// Verifies and loads the crop verifier `.fmpk` archive against an independently pinned SHA-256.
    pub fn load(
        bytes: &[u8],
        expected_digest: ContentDigest,
        policy: &ModelLicensePolicy,
        cx: &ScalarExecCx,
    ) -> Result<Self, CropVerifierPackageError> {
        cx.checkpoint("crop_verifier:admit")
            .map_err(|_| CropVerifierPackageError::Cancelled)?;
        if bytes.len() > MAX_CROP_VERIFIER_PACKAGE_BYTES {
            return Err(CropVerifierPackageError::Limit);
        }
        let archive_digest = ContentDigest::sha256(bytes);
        if expected_digest.algorithm() != DigestAlgorithm::Sha256
            || archive_digest != expected_digest
        {
            return Err(CropVerifierPackageError::DigestMismatch);
        }
        let package = ModelPackageArchive::decode(bytes, &ModelPackageLimits::default())?;
        let manifest = &package.manifest;
        if manifest.model_id().as_str() != CROP_VERIFIER_MODEL_ID
            || manifest.generation().as_str() != CROP_VERIFIER_MODEL_GENERATION
        {
            return Err(CropVerifierPackageError::WrongModel {
                model_id: manifest.model_id().as_str().to_owned(),
                generation: manifest.generation().as_str().to_owned(),
            });
        }
        let license = policy
            .check_manifest(manifest)
            .map_err(CropVerifierPackageError::License)?;
        let weights = find_artifact(&package, WEIGHTS_ARTIFACT)?;
        if ContentDigest::sha256(weights) != manifest.weights_digest() {
            return Err(CropVerifierPackageError::MissingArtifact(WEIGHTS_ARTIFACT));
        }
        let license_text = find_artifact(&package, LICENSE_ARTIFACT)?;
        if Some(ContentDigest::sha256(license_text)) != manifest.license().text_digest() {
            return Err(CropVerifierPackageError::MissingArtifact(LICENSE_ARTIFACT));
        }
        verify_crop_verifier_spec(find_artifact(&package, CROP_VERIFIER_SPEC_ARTIFACT)?)?;

        let graph_bytes = find_artifact(&package, GRAPH_ARTIFACT)?;
        let graph = decode_canonical_model_ir(graph_bytes, ContentDigest::sha256(graph_bytes))
            .map_err(|_| CropVerifierPackageError::GraphMismatch)?;
        let graph_digest = compute_model_ir_digest(&graph)?;
        if graph_digest != compute_model_ir_digest(&crop_verifier_graph()?)? {
            return Err(CropVerifierPackageError::GraphMismatch);
        }

        let mut loaded = read_f32_tensors(weights, &ImportLimits::default())
            .map_err(CropVerifierPackageError::Weights)?;
        let expected_params = crop_verifier_parameters();
        let mut parameters = BTreeMap::new();
        for (name, expected_vals) in &expected_params {
            let port = graph
                .find_input(name)
                .ok_or(CropVerifierPackageError::WeightsMismatch)?;
            let tensor = loaded
                .remove(name)
                .ok_or(CropVerifierPackageError::WeightsMismatch)?;
            if tensor.shape.as_slice() != port.shape().dims()
                || tensor.values.len() != expected_vals.len()
                || tensor
                    .values
                    .iter()
                    .zip(expected_vals.iter())
                    .any(|(a, b)| a.to_bits() != b.to_bits())
            {
                return Err(CropVerifierPackageError::WeightsMismatch);
            }
            parameters.insert(name.clone(), tensor.values);
        }
        if !loaded.is_empty() {
            return Err(CropVerifierPackageError::WeightsMismatch);
        }

        Ok(Self {
            archive_digest,
            manifest: package.manifest,
            license,
            graph,
            graph_digest,
            parameters,
        })
    }

    /// Archive SHA-256 digest.
    #[must_use]
    pub const fn archive_digest(&self) -> ContentDigest {
        self.archive_digest
    }

    /// Verified manifest.
    #[must_use]
    pub const fn manifest(&self) -> &ModelManifestV1 {
        &self.manifest
    }

    /// License admission decision.
    #[must_use]
    pub const fn license(&self) -> &ModelLicenseDecision {
        &self.license
    }

    /// Canonical Model IR graph.
    #[must_use]
    pub const fn graph(&self) -> &ModelIrGraph {
        &self.graph
    }

    /// Canonical IR digest.
    #[must_use]
    pub const fn graph_digest(&self) -> ContentDigest {
        self.graph_digest
    }

    /// Constant F32 parameters map.
    #[must_use]
    pub const fn parameters(&self) -> &BTreeMap<String, Vec<f32>> {
        &self.parameters
    }

    /// Distinct failure-domain model-family identity (`INV-055`).
    #[must_use]
    pub const fn model_family_domain(&self) -> &'static str {
        CROP_VERIFIER_MODEL_FAMILY_DOMAIN
    }

    /// Prepares an `OptimizedGraph` (`0-ULP` bit-exact F32).
    pub fn prepare_optimized(&self, cx: &ScalarExecCx) -> Result<OptimizedGraph, ExecError> {
        OptimizedGraph::prepare(&self.graph, &self.parameters, cx)
    }

    /// Prepares an `OptimizedQuantGraph` (`SymmetricInt8PerChannel`, `GroupWiseInt4WeightOnly`, or
    /// `FastF32Simd`).
    pub fn prepare_quantized(
        &self,
        mode: QuantExecMode,
        cx: &ScalarExecCx,
    ) -> Result<OptimizedQuantGraph, ExecError> {
        OptimizedQuantGraph::prepare(&self.graph, &self.parameters, mode, cx)
    }

    /// Runs the deterministic `ScalarExecutor` reference oracle on a `[1, 3, 64, 64]` unit-RGB crop.
    pub fn predict_scalar(
        &self,
        crop_tensor: &Tensor,
        cx: &ScalarExecCx,
    ) -> Result<CropVerifierPrediction, ExecError> {
        let mut inputs = vec![(CROP_VERIFIER_IMAGE_INPUT.to_owned(), crop_tensor.clone())];
        for (name, vals) in &self.parameters {
            let port = self
                .graph
                .find_input(name)
                .ok_or_else(|| ExecError::ShapeMismatch {
                    node_id: "crop-verifier".to_owned(),
                    op_id: "INPUT",
                    reason: format!("missing port '{name}'"),
                })?;
            inputs.push((
                name.clone(),
                Tensor::from_values(port.shape().clone(), vals, self.graph.generation())?,
            ));
        }
        let outcome = ScalarExecutor::run(&self.graph, &inputs, ExecBudget::unlimited(), cx)?;
        let out = outcome
            .get_output(CROP_VERIFIER_LOGITS_OUTPUT)
            .ok_or_else(|| ExecError::ShapeMismatch {
                node_id: "crop-verifier".to_owned(),
                op_id: "OUTPUT",
                reason: "missing logits output".to_owned(),
            })?;
        decode_prediction(&out.to_vec::<f32>()?)
    }

    /// Runs a prepared quantized/SIMD graph with zero-allocation arena reuse and automatic fallback.
    pub fn predict_quantized(
        prepared: &OptimizedQuantGraph,
        crop_tensor: &Tensor,
        arena: &mut QuantScratchArena,
        threads: ExecThreads,
        cx: &ScalarExecCx,
    ) -> Result<(CropVerifierPrediction, bool), ExecError> {
        let res = prepared.run_with_scalar_fallback(
            &[(CROP_VERIFIER_IMAGE_INPUT.to_owned(), crop_tensor.clone())],
            arena,
            threads,
            ExecBudget::unlimited(),
            cx,
        )?;
        let out = res
            .outcome
            .get_output(CROP_VERIFIER_LOGITS_OUTPUT)
            .ok_or_else(|| ExecError::ShapeMismatch {
                node_id: "crop-verifier".to_owned(),
                op_id: "OUTPUT",
                reason: "missing logits output".to_owned(),
            })?;
        Ok((
            decode_prediction(&out.to_vec::<f32>()?)?,
            res.fallback_triggered,
        ))
    }
}

/// Converts raw `[5]` logits into [`CropVerifierPrediction`] with numerically stable softmax.
pub fn decode_prediction(logits_slice: &[f32]) -> Result<CropVerifierPrediction, ExecError> {
    if logits_slice.len() != CROP_VERIFIER_NUM_CLASSES {
        return Err(ExecError::ShapeMismatch {
            node_id: "crop-verifier".to_owned(),
            op_id: "DECODE",
            reason: format!("expected 5 logits, got {}", logits_slice.len()),
        });
    }
    let mut logits = [0.0_f32; 5];
    logits.copy_from_slice(logits_slice);
    let max_l = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let mut exps = [0.0_f32; 5];
    let mut sum = 0.0_f32;
    for (i, &v) in logits.iter().enumerate() {
        let e = (v - max_l).exp();
        exps[i] = e;
        sum += e;
    }
    let mut probabilities = [0.0_f32; 5];
    let inv = if sum > 0.0 && sum.is_finite() {
        1.0 / sum
    } else {
        0.2
    };
    for i in 0..5 {
        probabilities[i] = exps[i] * inv;
    }
    let mut best_idx = 0usize;
    let mut best_val = logits[0];
    let mut second_val = f32::NEG_INFINITY;
    for (i, &v) in logits.iter().enumerate().skip(1) {
        if v > best_val {
            second_val = best_val;
            best_val = v;
            best_idx = i;
        } else if v > second_val {
            second_val = v;
        }
    }
    Ok(CropVerifierPrediction {
        logits,
        probabilities,
        predicted_class: CropVerifierClass::ALL[best_idx],
        top1_margin: best_val - second_val,
        model_family_domain: CROP_VERIFIER_MODEL_FAMILY_DOMAIN,
    })
}
