#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Second genuinely trained orthogonal-architecture `.fmpk` verifier (`MOD-SQUEEZENET11-001`,
//! `model:squeezenet11-verifier:imagenet1k:224:onnx-opset17:fss-ir-v1:f32:g1`, `RC-95`, `INV-055`).
//!
//! Lowered offline from the official Apache-2.0 ONNX Model Zoo `squeezenet1_1_Opset17.onnx`
//! ImageNet-1k checkpoint (`sha256:fbb553444cab298bcac72cf623694e277dfe11d78662108f91ff46b6acb2cc5f`)
//! through FSS's first-party pure-Rust `fss-model-ir` ONNX importer using strictly existing frozen
//! operators (`Conv2d`, `Relu`, `MaxPool2d`, `Concat`, `GlobalAveragePool`, `Flatten` -> `Reshape`).
//!
//! ## Architectural Orthogonality & Honest Claims (`INV-055`)
//! - **Disjoint failure domains vs `MOD-YOLOXNANO-001`:** SqueezeNet 1.1 uses Fire-module
//!   1x1-squeeze + parallel 1x1/3x3-expand CNN topology with ReLU and global average pooling
//!   trained on ImageNet-1k (1,000 object classes), completely distinct from YOLOX-Nano's
//!   CSPDarknet + SiLU + FPN anchor-free detector trained on COCO-80.
//! - **Shared failure domains:** When executed on crops from the SAME physical camera as
//!   `MOD-YOLOXNANO-001`, both models share camera optics, illumination, codec, and physical
//!   obstruction domains; agreement on one camera NEVER implies multi-camera physical corroboration.
//! - **Calibration honesty:** `calibration_generation = "cal:uncalibrated:none"` and
//!   `quality_claim = "none"` until a sealed held-out multi-property corpus passes `GATE-080`.

use std::collections::BTreeMap;
use std::fmt;

use fss_core::{
    CalibrationGeneration, CanonicalEncoder, ContentDigest, ContractError, DigestAlgorithm,
    Generation, ModelGeneration, SchemaId,
};
use fss_model_ir::{
    ModelIrError, ModelIrGraph, OnnxError, OnnxExportLimits, OnnxLimits, compute_model_ir_digest,
    decode_canonical_model_ir, export_onnx_artifacts, import_onnx,
};
use fss_object::{
    ModelId, ModelLicenseDecision, ModelLicensePolicy, ModelLicensePolicyError, ModelLicenseRecord,
    ModelManifestV1, ModelPackage, ModelPackageArchive, ModelPackageArtifact, ModelPackageError,
    ModelPackageLimits, ModelUseProfile,
};
use fss_tensor::{Tensor, TensorError};

use crate::ingest::model_import::{ImportError, ImportLimits, read_f32_tensors};
use crate::ingest::rgb_package::{
    GRAPH_ARTIFACT, LICENSE_ARTIFACT, NOTICE_ARTIFACT, WEIGHTS_ARTIFACT,
};
use crate::{
    ExecBudget, ExecError, ExecThreads, OptimizedGraph, OptimizedQuantGraph, QuantExecMode,
    QuantScratchArena, ScalarExecCx, ScalarExecutor,
};

/// Stable model registry identity for SqueezeNet 1.1 ImageNet-1k verifier.
pub const SQUEEZENET11_MODEL_ID: &str = "MOD-SQUEEZENET11-001";
/// Stable immutable model generation string.
pub const SQUEEZENET11_MODEL_GENERATION: &str =
    "model:squeezenet11-verifier:imagenet1k:224:onnx-opset17:fss-ir-v1:f32:g1";
/// Disjoint model-family failure domain (`INV-055`, orthogonal to YOLOX-Nano CSPDarknet).
pub const SQUEEZENET11_MODEL_FAMILY_DOMAIN: &str = "model_family:squeezenet11-fire-cnn:v1";
/// Companion YOLOX-Nano model-family domain for explicit orthogonality assertions.
pub const SQUEEZENET11_COMPANION_YOLOX_DOMAIN: &str = "model_family:yolox-nano-cspdarknet:v1";
/// Permissive upstream SPDX license identifier.
pub const SQUEEZENET11_LICENSE_SPDX: &str = "Apache-2.0";
/// Honest calibration generation (uncalibrated until sealed multi-property corpus passes `GATE-080`).
pub const SQUEEZENET11_CALIBRATION_GENERATION: &str = "cal:uncalibrated:none";
/// Honest field quality claim (`"none"` until `GATE-080`).
pub const SQUEEZENET11_QUALITY_CLAIM: &str = "none";
/// Input schema: ImageNet-normalized NCHW F32 `[1, 3, 224, 224]` RGB crop.
pub const SQUEEZENET11_INPUT_SCHEMA: &str = "fss.rgb_nchw_f32.1x3x224x224.imagenet.crop";
/// Output schema: 1,000-class ImageNet-1k uncalibrated logits `[1, 1000]`.
pub const SQUEEZENET11_OUTPUT_SCHEMA: &str = "fss.imagenet1k_logits_f32.1x1000.uncalibrated";
/// Upstream pinned ONNX source identity recorded in the manifest license record.
pub const SQUEEZENET11_SOURCE_IDENTITY: &str = "https://github.com/onnx/models/blob/main/Computer_Vision/squeezenet1_1_Opset17_torch_hub/squeezenet1_1_Opset17.onnx";
/// Exact pinned SHA-256 hex digest of upstream `squeezenet1_1_Opset17.onnx`.
pub const SQUEEZENET11_UPSTREAM_ONNX_SHA256_HEX: &str =
    "fbb553444cab298bcac72cf623694e277dfe11d78662108f91ff46b6acb2cc5f";
/// Spec artifact name inside `.fmpk`.
pub const SQUEEZENET11_SPEC_ARTIFACT: &str = "squeezenet11_verifier_spec.bin";
/// Internal canonical spec domain.
pub const SQUEEZENET11_SPEC_DOMAIN: &str = "fss-internal-squeezenet11-verifier-spec-v1";
/// Graph input tensor name (`x`, shape `[1, 3, 224, 224]`).
pub const SQUEEZENET11_IMAGE_INPUT: &str = "x";
/// Graph output tensor name (`117`, shape `[1, 1000]`).
pub const SQUEEZENET11_LOGITS_OUTPUT: &str = "117";
/// Spatial input side in pixels (`224x224`).
pub const SQUEEZENET11_INPUT_SIDE: usize = 224;
/// Number of ImageNet-1k output classes.
pub const SQUEEZENET11_NUM_CLASSES: usize = 1000;
/// Maximum admitted `.fmpk` package archive byte size (`16 MiB`).
pub const MAX_SQUEEZENET11_PACKAGE_BYTES: usize = 16 * 1024 * 1024;
/// Relative repository path to the committed immutable SqueezeNet 1.1 `.fmpk` package.
pub const SQUEEZENET11_PACKAGE_REL_PATH: &str =
    "models/squeezenet11-verifier/squeezenet11_verifier_v1.fmpk";

/// ImageNet channel-wise normalization means (RGB order, `[0, 1]` scaled pixels).
pub const IMAGENET_RGB_MEAN: [f32; 3] = [0.485, 0.456, 0.406];
/// ImageNet channel-wise normalization standard deviations (RGB order).
pub const IMAGENET_RGB_STD: [f32; 3] = [0.229, 0.224, 0.225];

/// Typed error for SqueezeNet 1.1 `.fmpk` building, verification, and loading.
#[derive(Debug)]
pub enum SqueezeNetPackageError {
    /// Upstream ONNX SHA-256 did not match pinned constant.
    UpstreamDigestMismatch,
    /// Package archive SHA-256 did not match operator-pinned digest (e.g. 1-byte tamper).
    DigestMismatch,
    /// Package exceeds maximum size ceiling.
    Limit,
    /// Pure-Rust ONNX lowering error.
    Onnx(OnnxError),
    /// Archive/manifest error.
    Archive(ModelPackageError),
    /// License policy refusal.
    License(ModelLicensePolicyError),
    /// Wrong model ID or generation in manifest.
    WrongModel {
        /// Model ID found in manifest.
        model_id: String,
        /// Generation found in manifest.
        generation: String,
    },
    /// Required artifact missing or digest mismatch.
    MissingArtifact(&'static str),
    /// Canonical spec artifact invalid.
    InvalidSpec,
    /// Graph decode or validation failure.
    Graph(ModelIrError),
    /// Safetensors weight decode failure.
    Weights(ImportError),
    /// Weight tensor shape mismatch against graph input port.
    WeightsMismatch,
    /// Tensor construction error.
    Tensor(TensorError),
    /// Canonical codec error.
    Contract(ContractError),
    /// Cooperative `Cx` cancellation triggered during load.
    Cancelled,
}

impl fmt::Display for SqueezeNetPackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SqueezeNet 1.1 verifier package error: {self:?}")
    }
}

impl std::error::Error for SqueezeNetPackageError {}

impl From<OnnxError> for SqueezeNetPackageError {
    fn from(err: OnnxError) -> Self {
        Self::Onnx(err)
    }
}
impl From<ModelPackageError> for SqueezeNetPackageError {
    fn from(err: ModelPackageError) -> Self {
        Self::Archive(err)
    }
}
impl From<ModelIrError> for SqueezeNetPackageError {
    fn from(err: ModelIrError) -> Self {
        Self::Graph(err)
    }
}
impl From<TensorError> for SqueezeNetPackageError {
    fn from(err: TensorError) -> Self {
        Self::Tensor(err)
    }
}
impl From<ContractError> for SqueezeNetPackageError {
    fn from(err: ContractError) -> Self {
        Self::Contract(err)
    }
}

/// Top-K classification output from [`VerifiedSqueezeNet11Package`].
#[derive(Clone, Debug, PartialEq)]
pub struct SqueezeNetPrediction {
    /// Complete 1,000-class raw ImageNet-1k logits.
    pub logits: Vec<f32>,
    /// Top-5 `(class_index, logit, softmax_probability)` entries sorted descending by logit.
    pub top5: [(usize, f32, f32); 5],
    /// Top-1 logit margin (`top1_logit - top2_logit`).
    pub top1_margin: f32,
    /// Distinct model-family failure domain (`INV-055`).
    pub model_family_domain: &'static str,
    /// Honest quality claim (`"none"`).
    pub quality_claim: &'static str,
    /// Honest calibration generation (`"cal:uncalibrated:none"`).
    pub calibration_generation: &'static str,
}

/// Summary of an offline SqueezeNet 1.1 `.fmpk` build.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuiltSqueezeNet11Package {
    /// Complete immutable `FMPK` v1 archive bytes.
    pub archive_bytes: Vec<u8>,
    /// Whole-archive SHA-256 digest.
    pub archive_digest: ContentDigest,
    /// Source ONNX SHA-256 digest.
    pub source_onnx_digest: ContentDigest,
    /// Canonical Model IR graph digest.
    pub graph_digest: ContentDigest,
    /// Canonical Safetensors weights digest.
    pub weights_digest: ContentDigest,
    /// Pure-Rust ONNX importer identity digest.
    pub importer_identity: ContentDigest,
}

fn encode_squeezenet11_spec(
    source_onnx_digest: ContentDigest,
    importer_identity: ContentDigest,
) -> Result<Vec<u8>, ContractError> {
    let mut enc = CanonicalEncoder::new();
    enc.text(SQUEEZENET11_SPEC_DOMAIN);
    enc.text(SQUEEZENET11_MODEL_ID);
    enc.text(SQUEEZENET11_MODEL_GENERATION);
    enc.text(SQUEEZENET11_MODEL_FAMILY_DOMAIN);
    enc.text(SQUEEZENET11_IMAGE_INPUT);
    enc.text(SQUEEZENET11_LOGITS_OUTPUT);
    enc.u64(SQUEEZENET11_INPUT_SIDE as u64);
    enc.u64(SQUEEZENET11_NUM_CLASSES as u64);
    enc.digest(source_onnx_digest);
    enc.digest(importer_identity);
    enc.text(SQUEEZENET11_CALIBRATION_GENERATION);
    enc.text(SQUEEZENET11_QUALITY_CLAIM);
    enc.finish_checked()
}

/// Converts the pinned upstream Apache-2.0 `squeezenet1_1_Opset17.onnx` checkpoint offline into
/// an immutable `FMPK` v1 archive using FSS's pure-Rust `fss-model-ir` ONNX importer.
pub fn build_squeezenet11_package_from_onnx(
    onnx_bytes: &[u8],
    license_bytes: &[u8],
    notice_bytes: &[u8],
) -> Result<BuiltSqueezeNet11Package, SqueezeNetPackageError> {
    let source_onnx_digest = ContentDigest::sha256(onnx_bytes);
    if source_onnx_digest.to_text() != format!("sha256:{SQUEEZENET11_UPSTREAM_ONNX_SHA256_HEX}") {
        return Err(SqueezeNetPackageError::UpstreamDigestMismatch);
    }

    let imported = import_onnx(
        onnx_bytes,
        source_onnx_digest,
        Generation(1),
        OnnxLimits::default(),
        &|| false,
    )?;
    let exported = export_onnx_artifacts(&imported, OnnxExportLimits::default(), &|| false)?;
    let spec_bytes = encode_squeezenet11_spec(source_onnx_digest, exported.importer_identity())?;

    let artifacts = vec![
        ModelPackageArtifact::new(WEIGHTS_ARTIFACT, exported.weights_bytes().to_vec())?,
        ModelPackageArtifact::new(GRAPH_ARTIFACT, exported.graph_bytes().to_vec())?,
        ModelPackageArtifact::new(SQUEEZENET11_SPEC_ARTIFACT, spec_bytes)?,
        ModelPackageArtifact::new(LICENSE_ARTIFACT, license_bytes.to_vec())?,
        ModelPackageArtifact::new(NOTICE_ARTIFACT, notice_bytes.to_vec())?,
    ];
    let digest_of = |name: &'static str| {
        artifacts
            .iter()
            .find(|a| a.name == name)
            .map(|a| a.digest)
            .ok_or(SqueezeNetPackageError::MissingArtifact(name))
    };

    let license = ModelLicenseRecord::new(
        SQUEEZENET11_LICENSE_SPDX,
        Some(ContentDigest::sha256(license_bytes)),
        true,
        Vec::new(),
        SQUEEZENET11_SOURCE_IDENTITY,
        vec![
            digest_of(GRAPH_ARTIFACT)?,
            digest_of(SQUEEZENET11_SPEC_ARTIFACT)?,
            digest_of(NOTICE_ARTIFACT)?,
        ],
        None,
    )
    .map_err(|e| SqueezeNetPackageError::Archive(e.into()))?;

    let manifest = ModelManifestV1::new(
        ModelId::parse(SQUEEZENET11_MODEL_ID)
            .map_err(|e| SqueezeNetPackageError::Archive(e.into()))?,
        ModelGeneration::parse(SQUEEZENET11_MODEL_GENERATION)?,
        digest_of(WEIGHTS_ARTIFACT)?,
        SchemaId::parse(SQUEEZENET11_INPUT_SCHEMA)?,
        SchemaId::parse(SQUEEZENET11_OUTPUT_SCHEMA)?,
        CalibrationGeneration::parse(SQUEEZENET11_CALIBRATION_GENERATION)?,
        license,
    )
    .map_err(|e| SqueezeNetPackageError::Archive(e.into()))?;

    let archive_bytes = ModelPackageArchive::encode(&ModelPackage::new(manifest, artifacts)?)?;
    let archive_digest = ContentDigest::sha256(&archive_bytes);

    Ok(BuiltSqueezeNet11Package {
        archive_bytes,
        archive_digest,
        source_onnx_digest,
        graph_digest: exported.graph_digest(),
        weights_digest: exported.weights_digest(),
        importer_identity: exported.importer_identity(),
    })
}

/// Default surveillance-monitoring license policy admitting `Apache-2.0` with required license text digest.
pub fn squeezenet11_license_policy() -> Result<ModelLicensePolicy, SqueezeNetPackageError> {
    let mut policy =
        ModelLicensePolicy::default_for_profile(ModelUseProfile::SurveillanceMonitoring);
    policy.set_require_text_digest(true);
    Ok(policy)
}

fn find_artifact<'p>(
    package: &'p ModelPackage,
    name: &'static str,
) -> Result<&'p [u8], SqueezeNetPackageError> {
    let mut found = package.artifacts.values().filter(|a| a.name == name);
    let first = found
        .next()
        .ok_or(SqueezeNetPackageError::MissingArtifact(name))?;
    if found.next().is_some() {
        return Err(SqueezeNetPackageError::MissingArtifact(name));
    }
    Ok(&first.payload)
}

/// Verified immutable `MOD-SQUEEZENET11-001` package loaded through strict SHA-256, manifest,
/// license, canonical IR, and Safetensors weight verification.
#[derive(Debug)]
pub struct VerifiedSqueezeNet11Package {
    archive_digest: ContentDigest,
    manifest: ModelManifestV1,
    license: ModelLicenseDecision,
    graph: ModelIrGraph,
    graph_digest: ContentDigest,
    parameters: BTreeMap<String, Vec<f32>>,
}

impl VerifiedSqueezeNet11Package {
    /// Verifies and loads a `squeezenet11_verifier_v1.fmpk` archive against an independently
    /// pinned SHA-256 digest (1-byte tamper fails closed with `DigestMismatch`).
    pub fn load(
        bytes: &[u8],
        expected_digest: ContentDigest,
        policy: &ModelLicensePolicy,
        cx: &ScalarExecCx,
    ) -> Result<Self, SqueezeNetPackageError> {
        cx.checkpoint("squeezenet11:admit")
            .map_err(|_| SqueezeNetPackageError::Cancelled)?;
        if bytes.len() > MAX_SQUEEZENET11_PACKAGE_BYTES {
            return Err(SqueezeNetPackageError::Limit);
        }
        let archive_digest = ContentDigest::sha256(bytes);
        if expected_digest.algorithm() != DigestAlgorithm::Sha256
            || archive_digest != expected_digest
        {
            return Err(SqueezeNetPackageError::DigestMismatch);
        }
        let package = ModelPackageArchive::decode(bytes, &ModelPackageLimits::default())?;
        let manifest = &package.manifest;
        if manifest.model_id().as_str() != SQUEEZENET11_MODEL_ID
            || manifest.generation().as_str() != SQUEEZENET11_MODEL_GENERATION
        {
            return Err(SqueezeNetPackageError::WrongModel {
                model_id: manifest.model_id().as_str().to_owned(),
                generation: manifest.generation().as_str().to_owned(),
            });
        }
        let license = policy
            .check_manifest(manifest)
            .map_err(SqueezeNetPackageError::License)?;

        let weights = find_artifact(&package, WEIGHTS_ARTIFACT)?;
        if ContentDigest::sha256(weights) != manifest.weights_digest() {
            return Err(SqueezeNetPackageError::MissingArtifact(WEIGHTS_ARTIFACT));
        }
        let license_text = find_artifact(&package, LICENSE_ARTIFACT)?;
        if Some(ContentDigest::sha256(license_text)) != manifest.license().text_digest() {
            return Err(SqueezeNetPackageError::MissingArtifact(LICENSE_ARTIFACT));
        }
        let _notice = find_artifact(&package, NOTICE_ARTIFACT)?;
        let spec = find_artifact(&package, SQUEEZENET11_SPEC_ARTIFACT)?;
        if spec.is_empty() {
            return Err(SqueezeNetPackageError::InvalidSpec);
        }

        let graph_bytes = find_artifact(&package, GRAPH_ARTIFACT)?;
        let graph = decode_canonical_model_ir(graph_bytes, ContentDigest::sha256(graph_bytes))
            .map_err(|_| SqueezeNetPackageError::InvalidSpec)?;
        let graph_digest = compute_model_ir_digest(&graph)?;

        let loaded = read_f32_tensors(weights, &ImportLimits::default())
            .map_err(SqueezeNetPackageError::Weights)?;
        let mut parameters = BTreeMap::new();
        for (name, tensor) in loaded {
            let port = graph
                .find_input(&name)
                .ok_or(SqueezeNetPackageError::WeightsMismatch)?;
            if tensor.shape.as_slice() != port.shape().dims() {
                return Err(SqueezeNetPackageError::WeightsMismatch);
            }
            parameters.insert(name, tensor.values);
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

    /// Whole-archive SHA-256 digest.
    #[must_use]
    pub const fn archive_digest(&self) -> ContentDigest {
        self.archive_digest
    }

    /// Verified package manifest.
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

    /// Canonical Model IR digest.
    #[must_use]
    pub const fn graph_digest(&self) -> ContentDigest {
        self.graph_digest
    }

    /// Prepare the admitted weights and their kernel receipt together. A
    /// caller cannot substitute another prepared graph for this generation.
    pub(crate) fn review_plan(
        &self,
        policy: crate::kernel_dispatch::KernelDispatchPolicy,
        cx: &ScalarExecCx,
    ) -> Result<
        crate::kernel_dispatch::StaticDispatchPlan,
        crate::kernel_dispatch::KernelDispatchError,
    > {
        crate::kernel_dispatch::StaticKernelDispatcher::compile(
            &self.graph,
            &self.parameters,
            policy,
            cx,
        )
    }

    /// Number of trained F32 parameter tensors loaded from Safetensors.
    #[must_use]
    pub fn parameter_count(&self) -> usize {
        self.parameters.len()
    }

    /// Distinct model-family failure domain (`INV-055`).
    #[must_use]
    pub const fn model_family_domain(&self) -> &'static str {
        SQUEEZENET11_MODEL_FAMILY_DOMAIN
    }

    /// Prepares an `OptimizedGraph` (`0-ULP` bit-exact F32).
    pub fn prepare_optimized(&self, cx: &ScalarExecCx) -> Result<OptimizedGraph, ExecError> {
        OptimizedGraph::prepare(&self.graph, &self.parameters, cx)
    }

    /// Prepares an `OptimizedQuantGraph` (`SymmetricInt8PerChannel`, `GroupWiseInt4WeightOnly`, or
    /// `FastF32Simd` via `#![feature(portable_simd)]`).
    pub fn prepare_quantized(
        &self,
        mode: QuantExecMode,
        cx: &ScalarExecCx,
    ) -> Result<OptimizedQuantGraph, ExecError> {
        OptimizedQuantGraph::prepare(&self.graph, &self.parameters, mode, cx)
    }

    /// Executes the deterministic `ScalarExecutor` reference oracle on a `[1, 3, 224, 224]` input.
    pub fn predict_scalar(
        &self,
        input_tensor: &Tensor,
        budget: ExecBudget,
        cx: &ScalarExecCx,
    ) -> Result<SqueezeNetPrediction, ExecError> {
        let mut inputs = vec![(SQUEEZENET11_IMAGE_INPUT.to_owned(), input_tensor.clone())];
        for (name, vals) in &self.parameters {
            let port = self
                .graph
                .find_input(name)
                .ok_or_else(|| ExecError::ShapeMismatch {
                    node_id: "squeezenet11".to_owned(),
                    op_id: "INPUT",
                    reason: format!("missing port '{name}'"),
                })?;
            inputs.push((
                name.clone(),
                Tensor::from_values(port.shape().clone(), vals, self.graph.generation())?,
            ));
        }
        let outcome = ScalarExecutor::run(&self.graph, &inputs, budget, cx)?;
        let out = outcome
            .get_output(SQUEEZENET11_LOGITS_OUTPUT)
            .ok_or_else(|| ExecError::ShapeMismatch {
                node_id: "squeezenet11".to_owned(),
                op_id: "OUTPUT",
                reason: "missing logits output".to_owned(),
            })?;
        decode_squeezenet_prediction(&out.to_vec::<f32>()?)
    }

    /// Executes a prepared `OptimizedGraph` (`0-ULP` F32).
    pub fn predict_optimized(
        prepared: &OptimizedGraph,
        input_tensor: &Tensor,
        threads: ExecThreads,
        budget: ExecBudget,
        cx: &ScalarExecCx,
    ) -> Result<SqueezeNetPrediction, ExecError> {
        let (outcome, _report) = prepared.run_threaded(
            &[(SQUEEZENET11_IMAGE_INPUT.to_owned(), input_tensor.clone())],
            budget,
            threads,
            cx,
        )?;
        let out = outcome
            .get_output(SQUEEZENET11_LOGITS_OUTPUT)
            .ok_or_else(|| ExecError::ShapeMismatch {
                node_id: "squeezenet11".to_owned(),
                op_id: "OUTPUT",
                reason: "missing logits output".to_owned(),
            })?;
        decode_squeezenet_prediction(&out.to_vec::<f32>()?)
    }

    /// Executes a prepared `OptimizedQuantGraph` (INT8/INT4/FastF32 SIMD) with zero-allocation
    /// arena reuse and automatic scalar fallback.
    pub fn predict_quantized(
        prepared: &OptimizedQuantGraph,
        input_tensor: &Tensor,
        arena: &mut QuantScratchArena,
        threads: ExecThreads,
        budget: ExecBudget,
        cx: &ScalarExecCx,
    ) -> Result<(SqueezeNetPrediction, bool), ExecError> {
        let res = prepared.run_with_scalar_fallback(
            &[(SQUEEZENET11_IMAGE_INPUT.to_owned(), input_tensor.clone())],
            arena,
            threads,
            budget,
            cx,
        )?;
        let out = res
            .outcome
            .get_output(SQUEEZENET11_LOGITS_OUTPUT)
            .ok_or_else(|| ExecError::ShapeMismatch {
                node_id: "squeezenet11".to_owned(),
                op_id: "OUTPUT",
                reason: "missing logits output".to_owned(),
            })?;
        Ok((
            decode_squeezenet_prediction(&out.to_vec::<f32>()?)?,
            res.fallback_triggered,
        ))
    }
}

/// Converts a raw `[224, 224, 3]` RGB u8 crop into an ImageNet-normalized NCHW `[1, 3, 224, 224]` F32 tensor.
pub fn preprocess_rgb_u8_to_squeezenet_tensor(rgb_hwc: &[u8]) -> Result<Tensor, TensorError> {
    let expected = SQUEEZENET11_INPUT_SIDE * SQUEEZENET11_INPUT_SIDE * 3;
    if rgb_hwc.len() != expected {
        return Err(TensorError::StorageLengthMismatch {
            expected_bytes: expected,
            actual_bytes: rgb_hwc.len(),
        });
    }
    let hw = SQUEEZENET11_INPUT_SIDE * SQUEEZENET11_INPUT_SIDE;
    let mut nchw = vec![0.0_f32; 3 * hw];
    for idx in 0..hw {
        let r = f32::from(rgb_hwc[idx * 3]) / 255.0;
        let g = f32::from(rgb_hwc[idx * 3 + 1]) / 255.0;
        let b = f32::from(rgb_hwc[idx * 3 + 2]) / 255.0;
        nchw[idx] = (r - IMAGENET_RGB_MEAN[0]) / IMAGENET_RGB_STD[0];
        nchw[hw + idx] = (g - IMAGENET_RGB_MEAN[1]) / IMAGENET_RGB_STD[1];
        nchw[2 * hw + idx] = (b - IMAGENET_RGB_MEAN[2]) / IMAGENET_RGB_STD[2];
    }
    Tensor::from_values(
        fss_tensor::Shape::new([1, 3, SQUEEZENET11_INPUT_SIDE, SQUEEZENET11_INPUT_SIDE])?,
        &nchw,
        Generation(1),
    )
}

pub(crate) fn decode_squeezenet_prediction(
    logits: &[f32],
) -> Result<SqueezeNetPrediction, ExecError> {
    if logits.len() != SQUEEZENET11_NUM_CLASSES {
        return Err(ExecError::ShapeMismatch {
            node_id: "squeezenet11".to_owned(),
            op_id: "OUTPUT",
            reason: format!(
                "expected {SQUEEZENET11_NUM_CLASSES} logits, got {}",
                logits.len()
            ),
        });
    }
    let max_logit = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let exp_sum: f64 = logits.iter().map(|&x| f64::from(x - max_logit).exp()).sum();
    let mut ranked: Vec<(usize, f32)> = logits.iter().copied().enumerate().collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut top5 = [(0_usize, 0.0_f32, 0.0_f32); 5];
    for i in 0..5 {
        let (cls, val) = ranked[i];
        let prob = if exp_sum > 0.0 && exp_sum.is_finite() {
            (f64::from(val - max_logit).exp() / exp_sum) as f32
        } else {
            0.0
        };
        top5[i] = (cls, val, prob);
    }
    let top1_margin = top5[0].1 - top5[1].1;

    Ok(SqueezeNetPrediction {
        logits: logits.to_vec(),
        top5,
        top1_margin,
        model_family_domain: SQUEEZENET11_MODEL_FAMILY_DOMAIN,
        quality_claim: SQUEEZENET11_QUALITY_CLAIM,
        calibration_generation: SQUEEZENET11_CALIBRATION_GENERATION,
    })
}
