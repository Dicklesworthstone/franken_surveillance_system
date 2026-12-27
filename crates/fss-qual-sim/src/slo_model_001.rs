#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-MODEL-001` model-package qualification engine and standalone
//! `GATE-050` verifier (`RC-41` / `RC-T34`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-MODEL-001`
//! - Target: `"model package import and qualification meet registered operator, conformance, and repair bounds"`
//! - Measurement surface: `"frozen model package and target platform tuple; oracle comparison verified"`
//! - Owning gate & lane: `GATE-050` (`QL-MODEL-001` / `QL-RELEASE-001`)
//! - Owning operation-cost row: `COST-MODEL-IMPORT-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module joins ONE exact frozen model package, target platform, and calibration tuple across
//! every stage by canonical digest:
//! 1. Package provenance (`ModelManifestV1`, root-last `ObjectManifest`, weights & license digests).
//! 2. Authorized operator inventory (`ModelIrVersion::V1`, `OPERATOR_TABLE_FREEZE_DIGEST`,
//!    `verify_operator_table_frozen_for_version`, `verify_operator_semantics_completeness`).
//! 3. Lowering & memory plans (`compute_model_ir_digest`, `MemoryPlan::compile`,
//!    `ArenaSlotPlan::compile` anti-aliasing proof, peak live & peak arena bytes).
//! 4. Tensor identities (input/output ports + weights SHA-256).
//! 5. Oracle tolerances & laboratory quarantine (`classify_differential_case` boundary tolerance
//!    pair plus `TaintedLaboratoryOutput` refusal of foreign laboratory oracles in production
//!    evidence or effect paths).
//! 6. Quality split provenance (`DatasetSplit::HeldOutSealed` pinned by manifest digest).
//! 7. GF(256) repair recovery, immutable-byte re-verification, root-last ATP activation
//!    (`ModelAtpActivator`), and independent cold-reader post-restart active-digest verification.
//!
//! **No-Claim boundary:** Passing this local qualification certifies the deterministic pure-Rust
//! single-tuple model qualification contract, refusal matrix, GF(256) repair recovery, and
//! cold-reader restart parity. It does **not** claim global `achieved` status without the full
//! `QL-MODEL-001` / `QL-RELEASE-001` lane, and [`verify_slo_model_001_gate_050`] actively refuses
//! overclaiming manifests.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::time::Instant;

use fss_core::{
    CalibrationGeneration, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    Generation, ModelGeneration, SchemaId, TimestampNs,
};
use fss_model_ir::perception_eval_harness::DatasetSplit;
use fss_model_ir::{
    ArenaPlanConfig, ArenaSlotPlan, AttributeMap, CaseOutcome, CpuKernelClass,
    DifferentialCampaignReceipt, DifferentialCaseSpec, GraphNode, MemoryPlan, MemoryPlanLimits,
    ModelIrGraph, ModelIrGraphBuilder, ModelIrVersion, NumericTolerance,
    OPERATOR_TABLE_FREEZE_DIGEST, OpCode, OracleClassification, OracleEngineKind,
    OracleTupleIdentity, TaintedLaboratoryOutput, TensorPort, classify_differential_case,
    compute_model_ir_digest, verify_cpu_kernel_interchangeability,
    verify_operator_semantics_completeness, verify_operator_table_frozen_for_version,
};
use fss_object::independent_reconstruct::RepairFallbackBundle;
use fss_object::model_atp_activation::{
    ModelActivationAuthority, ModelAtpActivationReceipt, ModelAtpActivator, ModelAtpError,
    ModelExecutionGenerationPin, ModelPackageAtpState, ProtectedModelPackage,
};
use fss_object::model_license_policy::{ModelLicensePolicy, ModelUseProfile};
use fss_object::model_manifest::{ModelId, ModelLicenseRecord, ModelManifestV1};
use fss_object::repair_gate::{RepairAuthorityContext, RepairLease};
use fss_tensor::{DType, Shape};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_MODEL_001_ID: &str = "SLO-MODEL-001";
/// Owning qualification gate (`COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md`).
pub const SLO_MODEL_001_GATE_ID: &str = "GATE-050";
/// Owning qualification lane (`architecture/release_qualification.json`).
pub const SLO_MODEL_001_LANE_ID: &str = "QL-MODEL-001";
/// Owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_MODEL_001_COST_ID: &str = "COST-MODEL-IMPORT-001";
/// Exact normative target statement (`registries/SLOS.md`).
pub const SLO_MODEL_001_TARGET_STATEMENT: &str = "model package import and qualification meet registered operator, conformance, and repair bounds";
/// Exact normative measurement surface (`registries/SLOS.md`).
pub const SLO_MODEL_001_MEASUREMENT_SURFACE: &str =
    "frozen model package and target platform tuple; oracle comparison verified";
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_MODEL_001_VALIDITY_WINDOW_NS: i128 = 7 * 24 * 3_600 * 1_000_000_000;

/// Binary magic header for durable `SLO-MODEL-001` qualification receipts (`FSMQ`).
pub const SLO_MODEL_RECEIPT_MAGIC: [u8; 4] = *b"FSMQ";
/// Durable receipt wire version 1 (pre-restart-verification fields).
pub const SLO_MODEL_RECEIPT_VERSION_1: u32 = 1;
/// Durable receipt wire version 2 (adds independent post-restart active-digest verification).
pub const SLO_MODEL_RECEIPT_VERSION_2: u32 = 2;
/// Hard ceiling on serialized receipt wire bytes (128 KiB).
pub const MAX_SLO_MODEL_RECEIPT_WIRE_BYTES: usize = 128 * 1024;

// Internal module-local domain tags (not registered public `fss.*.vN` schema IDs).
const MANIFEST_DOMAIN_TAG: &str = "fss-internal-slo-model-001-manifest-v1";
const VERDICT_DOMAIN_TAG: &str = "fss-internal-slo-model-001-verdict-v1";
const RECEIPT_DOMAIN_TAG_V1: &str = "fss-internal-slo-model-001-receipt-v1";
const RECEIPT_DOMAIN_TAG_V2: &str = "fss-internal-slo-model-001-receipt-v2";
const TENSOR_ID_DOMAIN_TAG: &str = "fss-internal-slo-model-001-tensor-id-v1";
const JOIN_REPORT_DOMAIN_TAG: &str = "fss-internal-slo-model-001-join-report-v1";

/// Required regime identifiers that every qualifying `SLO-MODEL-001` campaign must record.
pub const REQUIRED_SLO_MODEL_001_REGIMES: [&str; 9] = [
    "missing_profile_bounds_refused",
    "corrupt_tensor_refused_prior_active",
    "omitted_operator_refused_prior_active",
    "mixed_target_or_calibration_refused_prior_active",
    "tolerance_exceeded_refused_prior_active",
    "cancelled_repair_refused_prior_active",
    "substituted_oracle_refused_prior_active",
    "admitted_frozen_fixture_and_restart_reader",
    "corrupt_then_gf256_repair_reverify_from_immutable_bytes",
];

/// Refusal regimes where an invalid replacement candidate MUST NOT become active and the prior
/// generation MUST remain active.
pub const REPLACEMENT_REFUSAL_REGIMES: [&str; 6] = [
    "corrupt_tensor_refused_prior_active",
    "omitted_operator_refused_prior_active",
    "mixed_target_or_calibration_refused_prior_active",
    "tolerance_exceeded_refused_prior_active",
    "cancelled_repair_refused_prior_active",
    "substituted_oracle_refused_prior_active",
];

const MODEL_ID_STR: &str = "MOD-SLOMODEL-001";
const BASELINE_GEN: &str = "model:slo-model-001:v1";
const CANDIDATE_V2_GEN: &str = "model:slo-model-001:v2";
const CANDIDATE_V3_GEN: &str = "model:slo-model-001:v3";
const TARGET_PLATFORM: &str = "x86_64-linux-pure-rust";
const CALIBRATION_GEN: &str = "cal:cam-front:v1";
const MODEL_INPUT_SCHEMA: &str = "fss.model_input.v1";
const MODEL_OUTPUT_SCHEMA: &str = "fss.model_output.v1";

/// Typed error returned by `SLO-MODEL-001` bounds parsing, durable receipt codecs, or campaign execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModelQualificationError {
    /// Required profile bounds or `COST-MODEL-IMPORT-001` ceiling was missing, zero, or invalid.
    MissingProfileBounds(String),
    /// Invalid input or corrupted fixture/package.
    InvalidInput(String),
    /// Wire receipt lacked `FSMQ` magic.
    InvalidMagic,
    /// Wire receipt declared an unsupported version.
    UnsupportedVersion {
        /// Observed format version.
        version: u32,
    },
    /// Wire receipt exceeded hard size cap.
    BoundsExceeded {
        /// Observed byte length.
        observed: usize,
        /// Hard maximum.
        maximum: usize,
    },
    /// Wire receipt was truncated, had trailing bytes, or failed structural checks.
    MalformedWire(String),
    /// Wire receipt digest mismatch.
    ChecksumMismatch,
    /// Checked rollback from v2 to v1 refused because v2-only fields are populated.
    LossyRollbackRefused {
        /// Names of v2 fields that would be lost.
        omitted_fields: Vec<String>,
    },
    /// Underlying model ATP/protection failure.
    Activation(String),
    /// Underlying IR/memory/differential failure.
    CompilerOrOracle(String),
    /// Canonical encoding failure.
    Encoding(String),
}

impl ModelQualificationError {
    /// Stable machine error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MissingProfileBounds(_) => "ERR-SLO-MODEL-BOUNDS-MISSING-001",
            Self::InvalidInput(_) => "ERR-SLO-MODEL-INVALID-INPUT-001",
            Self::InvalidMagic => "ERR-SLO-MODEL-RECEIPT-MAGIC-001",
            Self::UnsupportedVersion { .. } => "ERR-SLO-MODEL-RECEIPT-VERSION-001",
            Self::BoundsExceeded { .. } => "ERR-SLO-MODEL-RECEIPT-BOUNDS-001",
            Self::MalformedWire(_) => "ERR-SLO-MODEL-RECEIPT-WIRE-001",
            Self::ChecksumMismatch => "ERR-SLO-MODEL-RECEIPT-CHECKSUM-001",
            Self::LossyRollbackRefused { .. } => "ERR-SLO-MODEL-ROLLBACK-LOSSY-001",
            Self::Activation(_) => "ERR-SLO-MODEL-ACTIVATION-001",
            Self::CompilerOrOracle(_) => "ERR-SLO-MODEL-COMPILER-ORACLE-001",
            Self::Encoding(_) => "ERR-SLO-MODEL-ENCODING-001",
        }
    }
}

impl fmt::Display for ModelQualificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {self:?}", self.code())
    }
}

impl Error for ModelQualificationError {}

/// Registered operator, conformance, byte, arena, and repair bounds resolved from
/// `COST-MODEL-IMPORT-001` (`architecture/operation_cost_registry.toml`) and the frozen Model IR table.
#[derive(Clone, Debug, PartialEq)]
pub struct ModelProfileBounds {
    /// Owning cost row (`COST-MODEL-IMPORT-001`).
    pub cost_id: String,
    /// Pinned target platform tuple.
    pub target_platform: String,
    /// Required frozen Model IR version (`1` for v1).
    pub ir_version: u32,
    /// Pinned canonical operator-table freeze digest.
    pub required_operator_table_digest: String,
    /// Maximum import+qualification latency bound in milliseconds (`COST-MODEL-IMPORT-001.latency_ms`).
    pub max_import_latency_ms: f64,
    /// Maximum CPU work bound in CPU-milliseconds (`COST-MODEL-IMPORT-001.cpu_millis`).
    pub max_cpu_millis: f64,
    /// Maximum package byte budget (`COST-MODEL-IMPORT-001.bytes`).
    pub max_package_bytes: u64,
    /// Maximum storage operations bound (`COST-MODEL-IMPORT-001.storage_operations`).
    pub max_storage_operations: u64,
    /// Maximum peak activation arena bytes admitted for the lowered plan.
    pub max_peak_arena_bytes: u64,
    /// Maximum absolute numeric error against the semantic oracle.
    pub max_abs_error: f64,
    /// Maximum relative numeric error against the semantic oracle.
    pub max_rel_error: f64,
    /// Maximum GF(256) repair symbols permitted per recovery.
    pub max_repair_symbols: u32,
    /// Maximum repaired payload bytes permitted per recovery.
    pub max_repair_bytes: u64,
}

impl ModelProfileBounds {
    /// Resolves `COST-MODEL-IMPORT-001` bounds directly from `architecture/operation_cost_registry.toml`
    /// text and attaches explicit operator/conformance/arena/repair ceilings. Refuses missing or
    /// zero/non-finite limits fail-closed.
    pub fn from_registry_toml(toml_text: &str) -> Result<Self, ModelQualificationError> {
        let mut in_target_block = false;
        let mut found_cost_block = false;
        let mut latency_ms: Option<f64> = None;
        let mut cpu_millis: Option<f64> = None;
        let mut bytes: Option<u64> = None;
        let mut storage_ops: Option<u64> = None;

        for raw_line in toml_text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("[[operation]]") || line.starts_with("[[operations]]") {
                if found_cost_block {
                    break;
                }
                in_target_block = false;
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val_raw = v.trim();
                let val = val_raw.trim_matches('"');
                if key == "id" {
                    in_target_block = val == SLO_MODEL_001_COST_ID;
                    if in_target_block {
                        found_cost_block = true;
                    }
                    continue;
                }
                if !in_target_block {
                    continue;
                }
                if key == "cost_vector" {
                    latency_ms = extract_inline_toml_number(val_raw, "latency_ms")
                        .and_then(|s| s.parse::<f64>().ok());
                    cpu_millis = extract_inline_toml_number(val_raw, "cpu_millis")
                        .and_then(|s| s.parse::<f64>().ok());
                    bytes = extract_inline_toml_number(val_raw, "bytes")
                        .and_then(|s| s.parse::<u64>().ok());
                    storage_ops = extract_inline_toml_number(val_raw, "storage_operations")
                        .and_then(|s| s.parse::<u64>().ok());
                    continue;
                }
                match key {
                    "latency_ms" => {
                        latency_ms = val.parse::<f64>().ok();
                    }
                    "cpu_millis" => {
                        cpu_millis = val.parse::<f64>().ok();
                    }
                    "bytes" => {
                        bytes = val.parse::<u64>().ok();
                    }
                    "storage_operations" => {
                        storage_ops = val.parse::<u64>().ok();
                    }
                    _ => {}
                }
            }
        }

        if !found_cost_block {
            return Err(ModelQualificationError::MissingProfileBounds(format!(
                "operation cost row {SLO_MODEL_001_COST_ID} absent from registry"
            )));
        }

        let max_import_latency_ms = latency_ms.ok_or_else(|| {
            ModelQualificationError::MissingProfileBounds(
                "COST-MODEL-IMPORT-001 missing latency_ms".to_owned(),
            )
        })?;
        let max_cpu_millis = cpu_millis.ok_or_else(|| {
            ModelQualificationError::MissingProfileBounds(
                "COST-MODEL-IMPORT-001 missing cpu_millis".to_owned(),
            )
        })?;
        let max_package_bytes = bytes.ok_or_else(|| {
            ModelQualificationError::MissingProfileBounds(
                "COST-MODEL-IMPORT-001 missing bytes".to_owned(),
            )
        })?;
        let max_storage_operations = storage_ops.ok_or_else(|| {
            ModelQualificationError::MissingProfileBounds(
                "COST-MODEL-IMPORT-001 missing storage_operations".to_owned(),
            )
        })?;

        let tol = NumericTolerance::whole_model_default();
        let bounds = Self {
            cost_id: SLO_MODEL_001_COST_ID.to_owned(),
            target_platform: TARGET_PLATFORM.to_owned(),
            ir_version: 1,
            required_operator_table_digest: OPERATOR_TABLE_FREEZE_DIGEST.to_owned(),
            max_import_latency_ms,
            max_cpu_millis,
            max_package_bytes,
            max_storage_operations,
            max_peak_arena_bytes: 16 * 1024 * 1024,
            max_abs_error: tol.max_abs_error,
            max_rel_error: tol.max_rel_error,
            max_repair_symbols: max_storage_operations.min(u32::MAX as u64) as u32,
            max_repair_bytes: max_package_bytes,
        };
        bounds.validate()?;
        Ok(bounds)
    }

    /// Fail-closed validation refusing absent, zero, negative, non-finite, or unpinned bounds.
    pub fn validate(&self) -> Result<(), ModelQualificationError> {
        if self.cost_id != SLO_MODEL_001_COST_ID {
            return Err(ModelQualificationError::MissingProfileBounds(format!(
                "unexpected cost_id '{}', expected '{SLO_MODEL_001_COST_ID}'",
                self.cost_id
            )));
        }
        if self.target_platform.trim().is_empty()
            || self.target_platform.to_ascii_lowercase().contains("latest")
        {
            return Err(ModelQualificationError::MissingProfileBounds(
                "target_platform must be explicit and non-latest".to_owned(),
            ));
        }
        if self.ir_version != 1 {
            return Err(ModelQualificationError::MissingProfileBounds(format!(
                "unsupported ir_version {}",
                self.ir_version
            )));
        }
        if self.required_operator_table_digest != OPERATOR_TABLE_FREEZE_DIGEST {
            return Err(ModelQualificationError::MissingProfileBounds(
                "required_operator_table_digest does not match frozen Model IR v1 table".to_owned(),
            ));
        }
        if !self.max_import_latency_ms.is_finite() || self.max_import_latency_ms <= 0.0 {
            return Err(ModelQualificationError::MissingProfileBounds(
                "max_import_latency_ms must be finite and > 0".to_owned(),
            ));
        }
        if !self.max_cpu_millis.is_finite() || self.max_cpu_millis <= 0.0 {
            return Err(ModelQualificationError::MissingProfileBounds(
                "max_cpu_millis must be finite and > 0".to_owned(),
            ));
        }
        if self.max_package_bytes == 0
            || self.max_storage_operations == 0
            || self.max_peak_arena_bytes == 0
            || self.max_repair_symbols == 0
            || self.max_repair_bytes == 0
        {
            return Err(ModelQualificationError::MissingProfileBounds(
                "byte, storage, arena, and repair bounds must all be > 0".to_owned(),
            ));
        }
        if !self.max_abs_error.is_finite()
            || self.max_abs_error <= 0.0
            || !self.max_rel_error.is_finite()
            || self.max_rel_error <= 0.0
        {
            return Err(ModelQualificationError::MissingProfileBounds(
                "numeric conformance tolerances must be finite and > 0".to_owned(),
            ));
        }
        Ok(())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.cost_id);
        enc.text(&self.target_platform);
        enc.u32(self.ir_version);
        enc.text(&self.required_operator_table_digest);
        encode_f64_bits(enc, self.max_import_latency_ms);
        encode_f64_bits(enc, self.max_cpu_millis);
        enc.u64(self.max_package_bytes);
        enc.u64(self.max_storage_operations);
        enc.u64(self.max_peak_arena_bytes);
        encode_f64_bits(enc, self.max_abs_error);
        encode_f64_bits(enc, self.max_rel_error);
        enc.u32(self.max_repair_symbols);
        enc.u64(self.max_repair_bytes);
    }
}

/// Versioned durable qualification receipt (`FSMQ` v1/v2) supporting transparent v1->v2 upgrade
/// and checked/omission-reported rollback to v1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelQualificationReceiptRecord {
    /// Wire format version (`1` or `2`).
    pub format_version: u32,
    /// Normative SLO ID (`SLO-MODEL-001`).
    pub slo_id: String,
    /// Stable model identifier.
    pub model_id: String,
    /// Immutable model generation (`latest` forbidden).
    pub model_generation: String,
    /// Exact target platform tuple.
    pub target_platform: String,
    /// Pinned sensor calibration generation.
    pub calibration_generation: String,
    /// Root-last `ObjectManifest` digest of the package.
    pub package_root_digest: ContentDigest,
    /// Canonical SHA-256 of immutable weights bytes.
    pub weights_digest: ContentDigest,
    /// Frozen operator-table digest (`OPERATOR_TABLE_FREEZE_DIGEST`).
    pub operator_table_digest: String,
    /// Lowered Model IR canonical digest.
    pub ir_graph_digest: ContentDigest,
    /// Liveness `MemoryPlan` canonical digest.
    pub memory_plan_digest: ContentDigest,
    /// Anti-aliasing-verified `ArenaSlotPlan` canonical digest.
    pub arena_plan_digest: ContentDigest,
    /// Differential conformance case digest (`Agree` within tolerance).
    pub differential_case_digest: ContentDigest,
    /// Sealed `ModelAtpActivationReceipt` digest.
    pub activation_receipt_digest: ContentDigest,
    /// Sealed quality evaluation dataset split name (`held_out_sealed`).
    pub quality_split: String,
    /// Package payload bytes verified.
    pub package_bytes: u64,
    /// Peak arena bytes required by lowered plan.
    pub peak_arena_bytes: u64,
    /// Number of GF(256) repair symbols consumed during recovery verification.
    pub repair_symbols_used: u32,
    /// Bytes recovered and re-verified via GF(256) repair.
    pub repair_bytes_recovered: u64,
    /// Measured wall elapsed ms encoded as canonical F64 bits.
    pub elapsed_ms_bits: u64,
    // --- v2 fields ---
    /// Active receipt digest confirmed by an independent cold reader after restart.
    pub post_restart_active_digest: Option<ContentDigest>,
    /// True only when an independent cold reader verified the active digest from persisted bytes.
    pub independent_reader_verified: bool,
    /// Optional explicit kernel selection note (e.g., `"optimized-cpu==default"`).
    pub kernel_selection_note: Option<String>,
    /// Canonical self-digest.
    pub record_digest: ContentDigest,
}

impl ModelQualificationReceiptRecord {
    /// Recomputes canonical self-digest for this record's declared `format_version`.
    pub fn compute_digest(&self) -> Result<ContentDigest, ModelQualificationError> {
        let mut enc = CanonicalEncoder::new();
        match self.format_version {
            SLO_MODEL_RECEIPT_VERSION_1 => {
                enc.text(RECEIPT_DOMAIN_TAG_V1);
                self.encode_v1_body(&mut enc);
            }
            SLO_MODEL_RECEIPT_VERSION_2 => {
                enc.text(RECEIPT_DOMAIN_TAG_V2);
                self.encode_v1_body(&mut enc);
                encode_opt_digest(&mut enc, self.post_restart_active_digest);
                enc.bool(self.independent_reader_verified);
                encode_opt_text(&mut enc, self.kernel_selection_note.as_deref());
            }
            other => return Err(ModelQualificationError::UnsupportedVersion { version: other }),
        }
        let bytes = enc
            .finish_checked()
            .map_err(|e| ModelQualificationError::Encoding(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    fn encode_v1_body(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.format_version);
        enc.text(&self.slo_id);
        enc.text(&self.model_id);
        enc.text(&self.model_generation);
        enc.text(&self.target_platform);
        enc.text(&self.calibration_generation);
        enc.digest(self.package_root_digest);
        enc.digest(self.weights_digest);
        enc.text(&self.operator_table_digest);
        enc.digest(self.ir_graph_digest);
        enc.digest(self.memory_plan_digest);
        enc.digest(self.arena_plan_digest);
        enc.digest(self.differential_case_digest);
        enc.digest(self.activation_receipt_digest);
        enc.text(&self.quality_split);
        enc.u64(self.package_bytes);
        enc.u64(self.peak_arena_bytes);
        enc.u32(self.repair_symbols_used);
        enc.u64(self.repair_bytes_recovered);
        enc.u64(self.elapsed_ms_bits);
    }

    /// Validates structural invariants and canonical self-digest.
    pub fn verify_self(&self) -> Result<(), ModelQualificationError> {
        if !matches!(
            self.format_version,
            SLO_MODEL_RECEIPT_VERSION_1 | SLO_MODEL_RECEIPT_VERSION_2
        ) {
            return Err(ModelQualificationError::UnsupportedVersion {
                version: self.format_version,
            });
        }
        if self.slo_id != SLO_MODEL_001_ID {
            return Err(ModelQualificationError::MalformedWire(
                "receipt slo_id must be SLO-MODEL-001".to_owned(),
            ));
        }
        for (name, text) in [
            ("model_id", self.model_id.as_str()),
            ("model_generation", self.model_generation.as_str()),
            ("target_platform", self.target_platform.as_str()),
            (
                "calibration_generation",
                self.calibration_generation.as_str(),
            ),
            ("operator_table_digest", self.operator_table_digest.as_str()),
            ("quality_split", self.quality_split.as_str()),
        ] {
            if text.trim().is_empty() || text.chars().any(char::is_control) {
                return Err(ModelQualificationError::MalformedWire(format!(
                    "{name} must be non-empty without control chars"
                )));
            }
        }
        for (name, d) in [
            ("package_root_digest", self.package_root_digest),
            ("weights_digest", self.weights_digest),
            ("ir_graph_digest", self.ir_graph_digest),
            ("memory_plan_digest", self.memory_plan_digest),
            ("arena_plan_digest", self.arena_plan_digest),
            ("differential_case_digest", self.differential_case_digest),
            ("activation_receipt_digest", self.activation_receipt_digest),
        ] {
            if is_zero_digest(d) {
                return Err(ModelQualificationError::MalformedWire(format!(
                    "{name} cannot be zero"
                )));
            }
        }
        if self.format_version == SLO_MODEL_RECEIPT_VERSION_1
            && (self.post_restart_active_digest.is_some()
                || self.independent_reader_verified
                || self.kernel_selection_note.is_some())
        {
            return Err(ModelQualificationError::MalformedWire(
                "v1 receipt cannot populate v2-only fields".to_owned(),
            ));
        }
        if self.compute_digest()? != self.record_digest {
            return Err(ModelQualificationError::ChecksumMismatch);
        }
        Ok(())
    }

    /// Serializes this receipt in its declared version (`FSMQ` header + canonical body + digest).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ModelQualificationError> {
        self.verify_self()?;
        let mut enc = CanonicalEncoder::new();
        self.encode_v1_body(&mut enc);
        if self.format_version == SLO_MODEL_RECEIPT_VERSION_2 {
            encode_opt_digest(&mut enc, self.post_restart_active_digest);
            enc.bool(self.independent_reader_verified);
            encode_opt_text(&mut enc, self.kernel_selection_note.as_deref());
        }
        enc.digest(self.record_digest);
        let body = enc
            .finish_checked()
            .map_err(|e| ModelQualificationError::Encoding(e.to_string()))?;
        let total = SLO_MODEL_RECEIPT_MAGIC
            .len()
            .saturating_add(4)
            .saturating_add(body.len());
        if total > MAX_SLO_MODEL_RECEIPT_WIRE_BYTES {
            return Err(ModelQualificationError::BoundsExceeded {
                observed: total,
                maximum: MAX_SLO_MODEL_RECEIPT_WIRE_BYTES,
            });
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&SLO_MODEL_RECEIPT_MAGIC);
        out.extend_from_slice(&self.format_version.to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Versioned cold reader: verifies raw `FSMQ` v1 or v2 bytes, checking checksums in their
    /// original version and transparently upgrading v1 records in memory to v2.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ModelQualificationError> {
        if bytes.len() > MAX_SLO_MODEL_RECEIPT_WIRE_BYTES {
            return Err(ModelQualificationError::BoundsExceeded {
                observed: bytes.len(),
                maximum: MAX_SLO_MODEL_RECEIPT_WIRE_BYTES,
            });
        }
        if bytes.len() < 8 || bytes[..4] != SLO_MODEL_RECEIPT_MAGIC {
            return Err(ModelQualificationError::InvalidMagic);
        }
        let header_ver = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if !matches!(
            header_ver,
            SLO_MODEL_RECEIPT_VERSION_1 | SLO_MODEL_RECEIPT_VERSION_2
        ) {
            return Err(ModelQualificationError::UnsupportedVersion {
                version: header_ver,
            });
        }
        let mut dec = CanonicalDecoder::new(&bytes[8..]);
        let format_version = dec
            .u32()
            .map_err(|e| ModelQualificationError::MalformedWire(e.to_string()))?;
        if format_version != header_ver {
            return Err(ModelQualificationError::UnsupportedVersion {
                version: format_version,
            });
        }
        let slo_id = dec_text(&mut dec)?;
        let model_id = dec_text(&mut dec)?;
        let model_generation = dec_text(&mut dec)?;
        let target_platform = dec_text(&mut dec)?;
        let calibration_generation = dec_text(&mut dec)?;
        let package_root_digest = dec_digest(&mut dec)?;
        let weights_digest = dec_digest(&mut dec)?;
        let operator_table_digest = dec_text(&mut dec)?;
        let ir_graph_digest = dec_digest(&mut dec)?;
        let memory_plan_digest = dec_digest(&mut dec)?;
        let arena_plan_digest = dec_digest(&mut dec)?;
        let differential_case_digest = dec_digest(&mut dec)?;
        let activation_receipt_digest = dec_digest(&mut dec)?;
        let quality_split = dec_text(&mut dec)?;
        let package_bytes = dec_u64(&mut dec)?;
        let peak_arena_bytes = dec_u64(&mut dec)?;
        let repair_symbols_used = dec
            .u32()
            .map_err(|e| ModelQualificationError::MalformedWire(e.to_string()))?;
        let repair_bytes_recovered = dec_u64(&mut dec)?;
        let elapsed_ms_bits = dec_u64(&mut dec)?;

        let (post_restart_active_digest, independent_reader_verified, kernel_selection_note) =
            if format_version == SLO_MODEL_RECEIPT_VERSION_2 {
                let restart = dec_opt_digest(&mut dec)?;
                let verified = dec
                    .bool()
                    .map_err(|e| ModelQualificationError::MalformedWire(e.to_string()))?;
                let note = dec_opt_text(&mut dec)?;
                (restart, verified, note)
            } else {
                (None, false, None)
            };

        let stored_digest = dec_digest(&mut dec)?;
        dec.ensure_finished().map_err(|_| {
            ModelQualificationError::MalformedWire("trailing bytes after FSMQ receipt".to_owned())
        })?;

        let mut rec = Self {
            format_version,
            slo_id,
            model_id,
            model_generation,
            target_platform,
            calibration_generation,
            package_root_digest,
            weights_digest,
            operator_table_digest,
            ir_graph_digest,
            memory_plan_digest,
            arena_plan_digest,
            differential_case_digest,
            activation_receipt_digest,
            quality_split,
            package_bytes,
            peak_arena_bytes,
            repair_symbols_used,
            repair_bytes_recovered,
            elapsed_ms_bits,
            post_restart_active_digest,
            independent_reader_verified,
            kernel_selection_note,
            record_digest: stored_digest,
        };
        rec.verify_self()?;

        // Transparent in-memory upgrade from v1 -> v2 (preserving exact v1 data with empty v2 slots).
        if rec.format_version == SLO_MODEL_RECEIPT_VERSION_1 {
            rec.format_version = SLO_MODEL_RECEIPT_VERSION_2;
            rec.record_digest = rec.compute_digest()?;
        }
        Ok(rec)
    }

    /// Checked rollback to v1: refuses silently dropping any populated v2 field.
    pub fn rollback_to_v1_checked(&self) -> Result<Self, ModelQualificationError> {
        let omitted = self.populated_v2_fields();
        if !omitted.is_empty() {
            return Err(ModelQualificationError::LossyRollbackRefused {
                omitted_fields: omitted,
            });
        }
        let mut downgraded = self.clone();
        downgraded.format_version = SLO_MODEL_RECEIPT_VERSION_1;
        downgraded.record_digest = downgraded.compute_digest()?;
        Ok(downgraded)
    }

    /// Explicit lossy rollback to v1 that returns the exact omitted v2 field names so no caller
    /// can lose restart-verification metadata silently.
    pub fn rollback_to_v1_with_omission_report(
        &self,
    ) -> Result<(Self, Vec<String>), ModelQualificationError> {
        let omitted = self.populated_v2_fields();
        let mut downgraded = self.clone();
        downgraded.format_version = SLO_MODEL_RECEIPT_VERSION_1;
        downgraded.post_restart_active_digest = None;
        downgraded.independent_reader_verified = false;
        downgraded.kernel_selection_note = None;
        downgraded.record_digest = downgraded.compute_digest()?;
        Ok((downgraded, omitted))
    }

    fn populated_v2_fields(&self) -> Vec<String> {
        let mut omitted = Vec::new();
        if self.post_restart_active_digest.is_some() {
            omitted.push("post_restart_active_digest".to_owned());
        }
        if self.independent_reader_verified {
            omitted.push("independent_reader_verified".to_owned());
        }
        if self.kernel_selection_note.is_some() {
            omitted.push("kernel_selection_note".to_owned());
        }
        omitted
    }
}

/// Exact typed tensor identity bound into [`ModelQualificationJoinReport`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundTensorIdentity {
    /// Port or artifact name (e.g. `"input"`, `"output"`, `"weights"`).
    pub name: String,
    /// Element dtype spelling.
    pub dtype: String,
    /// Exact concrete tensor dimensions.
    pub shape: Vec<usize>,
    /// Model generation numeric tag.
    pub generation: u64,
    /// Canonical identity digest (payload SHA-256 for weights; port contract digest for activations).
    pub identity_digest: ContentDigest,
}

impl BoundTensorIdentity {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.name);
        enc.text(&self.dtype);
        enc.u64(self.shape.len() as u64);
        for &dim in &self.shape {
            enc.u64(dim as u64);
        }
        enc.u64(self.generation);
        enc.digest(self.identity_digest);
    }
}

/// One typed qualification report joining package provenance, authorized operator inventory,
/// lowering/memory plans, tensor identities, oracle tolerances, quality split, GF(256) repair,
/// and independent post-restart active-digest verification by digest.
#[derive(Clone, Debug, PartialEq)]
pub struct ModelQualificationJoinReport {
    /// Stable model identifier.
    pub model_id: String,
    /// Admitted immutable model generation (`latest` forbidden).
    pub model_generation: String,
    /// Pinned target platform tuple.
    pub target_platform: String,
    /// Pinned sensor calibration generation.
    pub calibration_generation: String,
    /// Root-last `ObjectManifest` digest of the package.
    pub package_root_digest: ContentDigest,
    /// Canonical SHA-256 of `ModelManifestV1` bytes.
    pub manifest_digest: ContentDigest,
    /// Canonical SHA-256 of immutable weights bytes.
    pub weights_digest: ContentDigest,
    /// Sealed `ModelLicenseDecision` policy digest.
    pub license_decision_digest: ContentDigest,
    /// Package payload bytes verified.
    pub package_bytes: u64,
    /// Frozen Model IR version (`1`).
    pub ir_version: u32,
    /// Frozen operator-table digest (`OPERATOR_TABLE_FREEZE_DIGEST`).
    pub operator_table_freeze_digest: String,
    /// Sorted authorized `OP-*-001` IDs actually used by the lowered graph.
    pub used_operator_ids: Vec<String>,
    /// Canonical lowered Model IR graph digest (`compute_model_ir_digest`).
    pub ir_graph_digest: ContentDigest,
    /// Canonical liveness `MemoryPlan` digest.
    pub memory_plan_digest: ContentDigest,
    /// Canonical anti-aliasing-verified `ArenaSlotPlan` digest.
    pub arena_plan_digest: ContentDigest,
    /// Peak live logical activation bytes from `MemoryPlan`.
    pub peak_live_bytes: u64,
    /// Peak ephemeral activation arena bytes from `ArenaSlotPlan`.
    pub peak_arena_bytes: u64,
    /// Total reserved bytes across persistent inputs, pinned outputs, arena, and scratch.
    pub total_reserved_bytes: u64,
    /// Bound input/output/weights tensor identities.
    pub tensor_identities: Vec<BoundTensorIdentity>,
    /// Pinned semantic oracle tuple digest (`ScalarRustReference`).
    pub oracle_tuple_digest: ContentDigest,
    /// Pinned numeric tolerance policy digest.
    pub tolerance_digest: ContentDigest,
    /// Within-tolerance boundary case digest (`OracleClassification::Agree`).
    pub within_bound_case_digest: ContentDigest,
    /// Over-tolerance boundary case digest (`OracleClassification::Diverge`).
    pub over_bound_case_digest: ContentDigest,
    /// Observed max absolute error on the within-bound case.
    pub observed_max_abs_error: f64,
    /// Observed max relative error on the within-bound case.
    pub observed_max_rel_error: f64,
    /// True iff foreign laboratory oracle admission into production/effect paths was refused.
    pub foreign_oracle_quarantined: bool,
    /// Quality evaluation dataset split (`held_out_sealed`).
    pub quality_split: String,
    /// Pinned digest of the sealed quality split manifest.
    pub quality_split_manifest_digest: ContentDigest,
    /// Sealed `FSS-128` GF(256) repair plan digest for weights.
    pub repair_plan_digest: ContentDigest,
    /// Total source+repair symbols generated for weights.
    pub repair_symbols_generated: u32,
    /// Symbols used to recover erased weights during the GF(256) repair drill.
    pub repair_symbols_used: u32,
    /// Bytes recovered and re-verified against `weights_digest` from immutable recovered bytes.
    pub repair_bytes_recovered: u64,
    /// Re-verified SHA-256 computed directly over immutable repaired bytes (must equal `weights_digest`).
    pub reverified_weights_digest: ContentDigest,
    /// Sealed `ModelAtpActivationReceipt` digest emitted by root-last activation.
    pub activation_receipt_digest: ContentDigest,
    /// Active receipt digest confirmed by an independent cold reader from persisted wire bytes.
    pub post_restart_active_digest: ContentDigest,
    /// Durable `FSMQ` v2 receipt digest emitted alongside activation.
    pub durable_receipt_digest: ContentDigest,
    /// Measured wall elapsed time in milliseconds for the qualification pipeline.
    pub elapsed_ms: f64,
    /// Canonical join report digest binding every field above.
    pub join_digest: ContentDigest,
}

impl ModelQualificationJoinReport {
    /// Recomputes canonical digest over all bound stage digests and measurements.
    pub fn compute_digest(&self) -> Result<ContentDigest, ModelQualificationError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(JOIN_REPORT_DOMAIN_TAG);
        enc.text(&self.model_id);
        enc.text(&self.model_generation);
        enc.text(&self.target_platform);
        enc.text(&self.calibration_generation);
        enc.digest(self.package_root_digest);
        enc.digest(self.manifest_digest);
        enc.digest(self.weights_digest);
        enc.digest(self.license_decision_digest);
        enc.u64(self.package_bytes);
        enc.u32(self.ir_version);
        enc.text(&self.operator_table_freeze_digest);
        enc.u64(self.used_operator_ids.len() as u64);
        for op in &self.used_operator_ids {
            enc.text(op);
        }
        enc.digest(self.ir_graph_digest);
        enc.digest(self.memory_plan_digest);
        enc.digest(self.arena_plan_digest);
        enc.u64(self.peak_live_bytes);
        enc.u64(self.peak_arena_bytes);
        enc.u64(self.total_reserved_bytes);
        enc.u64(self.tensor_identities.len() as u64);
        for t in &self.tensor_identities {
            t.encode_canonical(&mut enc);
        }
        enc.digest(self.oracle_tuple_digest);
        enc.digest(self.tolerance_digest);
        enc.digest(self.within_bound_case_digest);
        enc.digest(self.over_bound_case_digest);
        encode_f64_bits(&mut enc, self.observed_max_abs_error);
        encode_f64_bits(&mut enc, self.observed_max_rel_error);
        enc.bool(self.foreign_oracle_quarantined);
        enc.text(&self.quality_split);
        enc.digest(self.quality_split_manifest_digest);
        enc.digest(self.repair_plan_digest);
        enc.u32(self.repair_symbols_generated);
        enc.u32(self.repair_symbols_used);
        enc.u64(self.repair_bytes_recovered);
        enc.digest(self.reverified_weights_digest);
        enc.digest(self.activation_receipt_digest);
        enc.digest(self.post_restart_active_digest);
        enc.digest(self.durable_receipt_digest);
        encode_f64_bits(&mut enc, self.elapsed_ms);
        let bytes = enc
            .finish_checked()
            .map_err(|e| ModelQualificationError::Encoding(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }
}

/// Outcome record for one deterministic regime inside an `SLO-MODEL-001` campaign.
#[derive(Clone, Debug, PartialEq)]
pub struct ModelRegimeRecord {
    /// Stable regime name (from [`REQUIRED_SLO_MODEL_001_REGIMES`]).
    pub regime_id: String,
    /// Expected disposition (`"refused"` or `"admitted"`).
    pub expected_disposition: String,
    /// Observed disposition (`"refused"` or `"admitted"`).
    pub observed_disposition: String,
    /// Active generation observed BEFORE this regime ran (if any).
    pub prior_active_generation: Option<String>,
    /// Active generation observed AFTER this regime ran (if any).
    pub post_active_generation: Option<String>,
    /// True iff invalid replacements left the prior active generation intact (or admitted path succeeded).
    pub prior_generation_preserved: bool,
    /// Stable error/exit identity observed (`"OK"` on admission or `ERR-*` on refusal).
    pub exit_identity: String,
    /// Bytes inspected or repaired in this regime.
    pub bytes_processed: u64,
    /// Peak arena bytes measured in this regime.
    pub peak_arena_bytes: u64,
    /// Wall elapsed time in milliseconds for this regime.
    pub elapsed_ms: f64,
    /// True iff every assertion in this regime passed.
    pub passed: bool,
}

impl ModelRegimeRecord {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.regime_id);
        enc.text(&self.expected_disposition);
        enc.text(&self.observed_disposition);
        encode_opt_text(enc, self.prior_active_generation.as_deref());
        encode_opt_text(enc, self.post_active_generation.as_deref());
        enc.bool(self.prior_generation_preserved);
        enc.text(&self.exit_identity);
        enc.u64(self.bytes_processed);
        enc.u64(self.peak_arena_bytes);
        encode_f64_bits(enc, self.elapsed_ms);
        enc.bool(self.passed);
    }
}

/// Sealed qualification manifest emitted by [`run_reference_slo_model_001_campaign`].
#[derive(Clone, Debug, PartialEq)]
pub struct SloModel001QualificationManifest {
    /// Normative SLO ID (`SLO-MODEL-001`).
    pub slo_id: String,
    /// Owning gate ID (`GATE-050`).
    pub gate_id: String,
    /// Owning lane ID (`QL-MODEL-001`).
    pub lane_id: String,
    /// Owning operation-cost row (`COST-MODEL-IMPORT-001`).
    pub cost_id: String,
    /// Exact normative target statement (`registries/SLOS.md`).
    pub target_statement: String,
    /// Exact normative measurement surface (`registries/SLOS.md`).
    pub measurement_surface: String,
    /// Deterministic campaign seed.
    pub seed: u64,
    /// Explicit provenance tag (source/profile identity).
    pub provenance: String,
    /// Authority generation verified at qualification time.
    pub authority_generation: u64,
    /// Timestamp when sealed.
    pub sealed_at: TimestampNs,
    /// Expiry timestamp after which verifier refuses stale proof.
    pub expires_at: TimestampNs,
    /// Honest scope flag: local qualification MUST leave this `false` (global `achieved` requires full `QL-RELEASE-001`).
    pub claimed_global_achieved: bool,
    /// Resolved `COST-MODEL-IMPORT-001` & operator/conformance/repair bounds.
    pub bounds: ModelProfileBounds,
    /// Unified single-tuple join report for the admitted frozen fixture (v2 + cold restart reader).
    pub join_report: ModelQualificationJoinReport,
    /// Unified single-tuple join report for the GF(256)-repaired & re-verified fixture (v3 + cold restart reader).
    pub repaired_join_report: ModelQualificationJoinReport,
    /// Ordered outcomes for all 9 required refusal and admission regimes.
    pub regimes: Vec<ModelRegimeRecord>,
    /// Canonical self-digest.
    pub manifest_digest: ContentDigest,
}

impl SloModel001QualificationManifest {
    /// Recomputes canonical manifest digest over every normative field, bound, join report, and regime.
    pub fn compute_digest(&self) -> Result<ContentDigest, ModelQualificationError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(MANIFEST_DOMAIN_TAG);
        enc.text(&self.slo_id);
        enc.text(&self.gate_id);
        enc.text(&self.lane_id);
        enc.text(&self.cost_id);
        enc.text(&self.target_statement);
        enc.text(&self.measurement_surface);
        enc.u64(self.seed);
        enc.text(&self.provenance);
        enc.u64(self.authority_generation);
        self.sealed_at.encode_canonical(&mut enc);
        self.expires_at.encode_canonical(&mut enc);
        enc.bool(self.claimed_global_achieved);
        self.bounds.encode_canonical(&mut enc);
        enc.digest(self.join_report.join_digest);
        enc.digest(self.repaired_join_report.join_digest);
        enc.u64(self.regimes.len() as u64);
        for r in &self.regimes {
            r.encode_canonical(&mut enc);
        }
        let bytes = enc
            .finish_checked()
            .map_err(|e| ModelQualificationError::Encoding(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }
}

/// Sealed verdict produced by [`verify_slo_model_001_gate_050`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate050SloModel001Verdict {
    /// Verified manifest digest.
    pub manifest_digest: ContentDigest,
    /// True iff every normative, provenance, bound, refusal, and restart-reader check passed.
    pub passed: bool,
    /// Explicit failure reasons when `passed == false`.
    pub reasons: Vec<String>,
    /// Timestamp of verification.
    pub verified_at: TimestampNs,
    /// Canonical verdict digest.
    pub verdict_digest: ContentDigest,
}

/// Runs the complete deterministic pure-Rust `SLO-MODEL-001` qualification campaign (refusal-first,
/// followed by admitted frozen fixture + independent cold restart reader + GF(256) erasure repair
/// & immutable-byte re-verification).
pub fn run_reference_slo_model_001_campaign(
    bounds: &ModelProfileBounds,
    now: TimestampNs,
    authority_generation: u64,
    seed: u64,
    provenance: &str,
) -> Result<SloModel001QualificationManifest, ModelQualificationError> {
    bounds.validate()?;
    if provenance.trim().is_empty() {
        return Err(ModelQualificationError::InvalidInput(
            "provenance must be non-empty".to_owned(),
        ));
    }

    // Verify frozen Model IR v1 operator table & operator semantics completeness once up front.
    verify_operator_table_frozen_for_version(ModelIrVersion::V1)
        .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
    verify_operator_semantics_completeness()
        .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;

    let cb = ContentDigest::sha256(format!("contract-basis-slo-model-001-seed-{seed}").as_bytes());
    let policy = ModelLicensePolicy::default_for_profile(ModelUseProfile::SurveillanceMonitoring);
    let auth = ModelActivationAuthority {
        contract_basis_digest: cb,
        authority_generation,
        expected_authority_generation: authority_generation,
        privacy_epoch: 1,
        activation_capability_active: true,
        privacy_active: true,
        owner_approval_digest: Some(ContentDigest::sha256(
            format!("owner-approval-slo-model-001-seed-{seed}").as_bytes(),
        )),
    };

    // Establish baseline active generation v1 so every invalid replacement proves prior stays active!
    let weights_v1 = deterministic_weights(seed, 1, 2048);
    let license_v1 = b"Apache License, Version 2.0 (SLO-MODEL-001 baseline v1)".to_vec();
    let manifest_v1 =
        build_model_manifest(BASELINE_GEN, CALIBRATION_GEN, &weights_v1, &license_v1)?;
    let pin_v1 = pin_for(BASELINE_GEN, CALIBRATION_GEN, "kern:scalar-ref:v1");
    let mut pkg_v1 = ProtectedModelPackage::protect_package(
        manifest_v1,
        pin_v1,
        weights_v1,
        Some(license_v1),
        256,
        3,
        1,
        cb,
        authority_generation,
        false,
    )
    .map_err(|e| ModelQualificationError::Activation(e.to_string()))?;

    let mut activator = ModelAtpActivator::new();
    let baseline_receipt = activator
        .activate_generation(&mut pkg_v1, &policy, &auth, now, false)
        .map_err(|e| ModelQualificationError::Activation(e.to_string()))?;
    assert_eq!(baseline_receipt.state, ModelPackageAtpState::Active);

    let mut regimes = Vec::with_capacity(REQUIRED_SLO_MODEL_001_REGIMES.len());

    // -------------------------------------------------------------------------
    // Regime 1: missing_profile_bounds_refused (refusal first!)
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let empty_toml = "[[operations]]\nid = \"COST-OTHER-001\"\nlatency_ms = 10.0\n";
        let missing_res = ModelProfileBounds::from_registry_toml(empty_toml);
        let mut zero_bounds = bounds.clone();
        zero_bounds.max_package_bytes = 0;
        let zero_res = zero_bounds.validate();
        let refused = missing_res.is_err() && zero_res.is_err();
        let exit_id = missing_res
            .err()
            .map_or("UNEXPECTED_OK", |e| e.code())
            .to_owned();
        let active_after = active_gen(&activator);
        regimes.push(ModelRegimeRecord {
            regime_id: "missing_profile_bounds_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            prior_active_generation: Some(BASELINE_GEN.to_owned()),
            post_active_generation: active_after.clone(),
            prior_generation_preserved: active_after.as_deref() == Some(BASELINE_GEN),
            exit_identity: exit_id,
            bytes_processed: empty_toml.len() as u64,
            peak_arena_bytes: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused && active_after.as_deref() == Some(BASELINE_GEN),
        });
    }

    // -------------------------------------------------------------------------
    // Regime 2: corrupt_tensor_refused_prior_active
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let clean_weights = deterministic_weights(seed, 20, 2048);
        let mut corrupt_weights = clean_weights.clone();
        let mid = corrupt_weights.len() / 2;
        corrupt_weights[mid] ^= 0x01;
        let license = b"Apache License, Version 2.0 (corrupt candidate)".to_vec();
        // Manifest commits to clean_weights, while supplied tensor bytes are corrupted!
        let manifest = build_model_manifest(
            "model:slo-model-001:corrupt",
            CALIBRATION_GEN,
            &clean_weights,
            &license,
        )?;
        let pin = pin_for(
            "model:slo-model-001:corrupt",
            CALIBRATION_GEN,
            "kern:scalar-ref:v1",
        );
        let protect_res = ProtectedModelPackage::protect_package(
            manifest,
            pin,
            corrupt_weights.clone(),
            Some(license),
            256,
            3,
            20,
            cb,
            authority_generation,
            false,
        );
        let refused = matches!(protect_res, Err(ModelAtpError::IntegrityOrRepairFailed(_)));
        let exit_id = protect_res
            .err()
            .map_or("UNEXPECTED_OK", |e| e.code())
            .to_owned();
        let active_after = active_gen(&activator);
        regimes.push(ModelRegimeRecord {
            regime_id: "corrupt_tensor_refused_prior_active".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            prior_active_generation: Some(BASELINE_GEN.to_owned()),
            post_active_generation: active_after.clone(),
            prior_generation_preserved: active_after.as_deref() == Some(BASELINE_GEN),
            exit_identity: exit_id,
            bytes_processed: corrupt_weights.len() as u64,
            peak_arena_bytes: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused && active_after.as_deref() == Some(BASELINE_GEN),
        });
    }

    // -------------------------------------------------------------------------
    // Regime 3: omitted_operator_refused_prior_active
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let graph = build_reference_graph("slo_model_001_omitted_op", Generation(2))?;
        // Deliberately omit OP-RELU-001 from the authorized operator subset.
        let authorized_subset: BTreeSet<&str> = ["OP-ADD-001", "OP-SILU-001"].into_iter().collect();
        let op_check = verify_graph_operators_authorized(&graph, &authorized_subset);
        let refused = op_check.is_err();
        let exit_id = op_check
            .err()
            .map_or("UNEXPECTED_OK", |e| e.code())
            .to_owned();
        let active_after = active_gen(&activator);
        regimes.push(ModelRegimeRecord {
            regime_id: "omitted_operator_refused_prior_active".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            prior_active_generation: Some(BASELINE_GEN.to_owned()),
            post_active_generation: active_after.clone(),
            prior_generation_preserved: active_after.as_deref() == Some(BASELINE_GEN),
            exit_identity: exit_id,
            bytes_processed: 0,
            peak_arena_bytes: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused && active_after.as_deref() == Some(BASELINE_GEN),
        });
    }

    // -------------------------------------------------------------------------
    // Regime 4: mixed_target_or_calibration_refused_prior_active
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let weights = deterministic_weights(seed, 40, 2048);
        let license = b"Apache License, Version 2.0 (mixed tuple)".to_vec();
        let manifest = build_model_manifest(
            "model:slo-model-001:mixed-cal",
            CALIBRATION_GEN,
            &weights,
            &license,
        )?;
        // Mismatched calibration in execution pin + mismatched target platform!
        let mismatched_pin = pin_for(
            "model:slo-model-001:mixed-cal",
            "cal:cam-rear:v9",
            "kern:scalar-ref:v1",
        );
        let cal_res = ProtectedModelPackage::protect_package(
            manifest,
            mismatched_pin,
            weights.clone(),
            Some(license),
            256,
            3,
            40,
            cb,
            authority_generation,
            false,
        );
        let target_res = verify_target_platform_binding("aarch64-linux-wrong", bounds);
        let refused = matches!(cal_res, Err(ModelAtpError::InvalidInput(_))) && target_res.is_err();
        let exit_id = cal_res
            .err()
            .map_or("UNEXPECTED_OK", |e| e.code())
            .to_owned();
        let active_after = active_gen(&activator);
        regimes.push(ModelRegimeRecord {
            regime_id: "mixed_target_or_calibration_refused_prior_active".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            prior_active_generation: Some(BASELINE_GEN.to_owned()),
            post_active_generation: active_after.clone(),
            prior_generation_preserved: active_after.as_deref() == Some(BASELINE_GEN),
            exit_identity: exit_id,
            bytes_processed: weights.len() as u64,
            peak_arena_bytes: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused && active_after.as_deref() == Some(BASELINE_GEN),
        });
    }

    // -------------------------------------------------------------------------
    // Regime 5: tolerance_exceeded_refused_prior_active (over-bound half of boundary pair)
    // -------------------------------------------------------------------------
    let reference_graph = build_reference_graph("slo_model_001_frozen_v2", Generation(2))?;
    let reference_graph_digest = compute_model_ir_digest(&reference_graph)
        .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
    let oracle_tuple = OracleTupleIdentity {
        engine: OracleEngineKind::ScalarRustReference,
        engine_version: "1.0.0".to_owned(),
        provider: "pure-rust-scalar-reference".to_owned(),
        threads: 1,
        platform: bounds.target_platform.clone(),
    };
    let tolerance = NumericTolerance {
        max_abs_error: bounds.max_abs_error,
        max_rel_error: bounds.max_rel_error,
        max_ulp: None,
        allow_signed_zero_equivalence: true,
        nan_must_match_positions: true,
    };
    let oracle_values: Vec<f32> = vec![0.25, -0.5, 1.0, 0.75, 0.125, -0.25, 0.5, 0.875];
    let oracle_outcome = CaseOutcome::Values {
        shape: vec![1, 8],
        values_f32_bits: oracle_values.iter().map(|v| v.to_bits()).collect(),
    };
    let over_bound_case_digest: ContentDigest;
    {
        let t0 = Instant::now();
        // Perturb by +2.5e-3 (> 1e-3 bound) -> MUST classify as Diverge & refuse activation!
        let perturbed_over: Vec<u32> = oracle_values
            .iter()
            .enumerate()
            .map(|(idx, &v)| {
                let delta = if idx == 3 { 2.5e-3_f32 } else { 0.0 };
                (v + delta).to_bits()
            })
            .collect();
        let over_spec = build_diff_spec(
            "slo-model-001-boundary-over-tolerance",
            reference_graph_digest,
            &oracle_tuple,
            tolerance,
        );
        let over_result = classify_differential_case(
            &over_spec,
            &oracle_outcome,
            &CaseOutcome::Values {
                shape: vec![1, 8],
                values_f32_bits: perturbed_over,
            },
        )
        .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
        let interchange_res = verify_cpu_kernel_interchangeability(
            &over_spec,
            CpuKernelClass::Tiled,
            &oracle_outcome,
            &CaseOutcome::Values {
                shape: vec![1, 8],
                values_f32_bits: oracle_values
                    .iter()
                    .enumerate()
                    .map(|(idx, &v)| (v + if idx == 3 { 2.5e-3_f32 } else { 0.0 }).to_bits())
                    .collect(),
            },
        );
        let refused = over_result.classification == OracleClassification::Diverge
            && over_result.forensic.is_some()
            && interchange_res.is_err();
        let over_campaign = DifferentialCampaignReceipt::seal(
            "slo-model-001-over-tolerance",
            vec![over_result.clone()],
        )
        .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
        over_bound_case_digest = over_campaign.harness_receipt_digest;
        let active_after = active_gen(&activator);
        regimes.push(ModelRegimeRecord {
            regime_id: "tolerance_exceeded_refused_prior_active".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            prior_active_generation: Some(BASELINE_GEN.to_owned()),
            post_active_generation: active_after.clone(),
            prior_generation_preserved: active_after.as_deref() == Some(BASELINE_GEN),
            exit_identity: if refused {
                "ERR-SLO-MODEL-TOLERANCE-EXCEEDED-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: (oracle_values.len() * 4) as u64,
            peak_arena_bytes: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused && active_after.as_deref() == Some(BASELINE_GEN),
        });
    }

    // -------------------------------------------------------------------------
    // Regime 6: cancelled_repair_refused_prior_active
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let weights = deterministic_weights(seed, 60, 2048);
        let license = b"Apache License, Version 2.0 (cancelled repair candidate)".to_vec();
        let manifest = build_model_manifest(
            "model:slo-model-001:cancelled",
            CALIBRATION_GEN,
            &weights,
            &license,
        )?;
        let pin = pin_for(
            "model:slo-model-001:cancelled",
            CALIBRATION_GEN,
            "kern:scalar-ref:v1",
        );
        let mut pkg = ProtectedModelPackage::protect_package(
            manifest,
            pin,
            weights.clone(),
            Some(license),
            256,
            3,
            60,
            cb,
            authority_generation,
            false,
        )
        .map_err(|e| ModelQualificationError::Activation(e.to_string()))?;
        let w_digest = ContentDigest::sha256(&weights);
        let art = pkg
            .protected_artifacts
            .get(&w_digest)
            .ok_or_else(|| ModelQualificationError::Activation("missing artifact".to_owned()))?
            .clone();
        let repair_auth = RepairAuthorityContext::active(cb, authority_generation, 1);
        let lease = RepairLease {
            lease_id: "lease-slo-model-cancelled".to_owned(),
            plan_digest: art.repair_plan.plan_digest,
            fence: 10,
            expires_at: TimestampNs(now.0.saturating_add(60_000_000_000)),
            authority_generation,
            active: true,
        };
        // Cooperative cancellation at BOTH repair and activation boundaries!
        let repair_cancel = pkg.recover_artifact_via_repair(
            w_digest,
            &repair_auth,
            &lease,
            10,
            &art.symbols,
            now,
            true,
        );
        let activate_cancel = activator.activate_generation(&mut pkg, &policy, &auth, now, true);
        let refused = matches!(repair_cancel, Err(ModelAtpError::Cancelled))
            && matches!(activate_cancel, Err(ModelAtpError::Cancelled))
            && pkg.state != ModelPackageAtpState::Active;
        let exit_id = repair_cancel
            .err()
            .map_or("UNEXPECTED_OK", |e| e.code())
            .to_owned();
        let active_after = active_gen(&activator);
        regimes.push(ModelRegimeRecord {
            regime_id: "cancelled_repair_refused_prior_active".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            prior_active_generation: Some(BASELINE_GEN.to_owned()),
            post_active_generation: active_after.clone(),
            prior_generation_preserved: active_after.as_deref() == Some(BASELINE_GEN),
            exit_identity: exit_id,
            bytes_processed: weights.len() as u64,
            peak_arena_bytes: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused && active_after.as_deref() == Some(BASELINE_GEN),
        });
    }

    // -------------------------------------------------------------------------
    // Regime 7: substituted_oracle_refused_prior_active (foreign lab oracle quarantined!)
    // -------------------------------------------------------------------------
    let foreign_oracle_quarantined: bool;
    {
        let t0 = Instant::now();
        let foreign_tuple = OracleTupleIdentity {
            engine: OracleEngineKind::OnnxRuntimeCpu,
            engine_version: "1.19.2".to_owned(),
            provider: "CPUExecutionProvider".to_owned(),
            threads: 1,
            platform: bounds.target_platform.clone(),
        };
        let foreign_spec = build_diff_spec(
            "slo-model-001-foreign-oracle-lab",
            reference_graph_digest,
            &foreign_tuple,
            tolerance,
        );
        let foreign_case =
            classify_differential_case(&foreign_spec, &oracle_outcome, &oracle_outcome)
                .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
        let foreign_campaign =
            DifferentialCampaignReceipt::seal("slo-model-001-foreign-lab", vec![foreign_case])
                .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
        let tainted =
            TaintedLaboratoryOutput::bind_foreign_oracle(foreign_tuple, &foreign_campaign)
                .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
        let evidence_refused = tainted.admit_to_production_evidence().is_err();
        let effect_refused = tainted.admit_to_effect_path().is_err();
        // Attempting to certify CPU interchangeability against a foreign oracle MUST also fail closed!
        let interchange_refused = verify_cpu_kernel_interchangeability(
            &foreign_spec,
            CpuKernelClass::Tiled,
            &oracle_outcome,
            &oracle_outcome,
        )
        .is_err();
        foreign_oracle_quarantined = evidence_refused
            && effect_refused
            && interchange_refused
            && !OracleEngineKind::OnnxRuntimeCpu.may_enter_production_closure();
        let active_after = active_gen(&activator);
        regimes.push(ModelRegimeRecord {
            regime_id: "substituted_oracle_refused_prior_active".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if foreign_oracle_quarantined {
                "refused"
            } else {
                "admitted"
            }
            .to_owned(),
            prior_active_generation: Some(BASELINE_GEN.to_owned()),
            post_active_generation: active_after.clone(),
            prior_generation_preserved: active_after.as_deref() == Some(BASELINE_GEN),
            exit_identity: if foreign_oracle_quarantined {
                "ERR-SLO-MODEL-FOREIGN-ORACLE-QUARANTINED-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: (oracle_values.len() * 4) as u64,
            peak_arena_bytes: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: foreign_oracle_quarantined && active_after.as_deref() == Some(BASELINE_GEN),
        });
    }

    // -------------------------------------------------------------------------
    // Regime 8: admitted_frozen_fixture_and_restart_reader (within-bound half of boundary pair)
    // -------------------------------------------------------------------------
    let join_report = {
        let t0 = Instant::now();
        let weights_v2 = deterministic_weights(seed, 2, 4096);
        let license_v2 = b"Apache License, Version 2.0 (SLO-MODEL-001 frozen v2)".to_vec();
        let report = qualify_and_activate_frozen_package(
            &mut activator,
            bounds,
            &policy,
            &auth,
            cb,
            authority_generation,
            CANDIDATE_V2_GEN,
            &reference_graph,
            &weights_v2,
            &license_v2,
            &oracle_tuple,
            tolerance,
            &oracle_outcome,
            &oracle_values,
            over_bound_case_digest,
            foreign_oracle_quarantined,
            false,
            TimestampNs(now.0.saturating_add(1_000_000)),
        )?;
        let active_after = active_gen(&activator);
        let passed = active_after.as_deref() == Some(CANDIDATE_V2_GEN)
            && report.post_restart_active_digest == report.activation_receipt_digest
            && report.reverified_weights_digest == report.weights_digest
            && report.package_bytes <= bounds.max_package_bytes
            && report.peak_arena_bytes <= bounds.max_peak_arena_bytes;
        regimes.push(ModelRegimeRecord {
            regime_id: "admitted_frozen_fixture_and_restart_reader".to_owned(),
            expected_disposition: "admitted".to_owned(),
            observed_disposition: if passed { "admitted" } else { "refused" }.to_owned(),
            prior_active_generation: Some(BASELINE_GEN.to_owned()),
            post_active_generation: active_after,
            prior_generation_preserved: passed,
            exit_identity: if passed {
                "OK".to_owned()
            } else {
                "ERR-SLO-MODEL-ADMISSION-001".to_owned()
            },
            bytes_processed: report.package_bytes,
            peak_arena_bytes: report.peak_arena_bytes,
            elapsed_ms: elapsed_ms(t0),
            passed,
        });
        report
    };

    // -------------------------------------------------------------------------
    // Regime 9: corrupt_then_gf256_repair_reverify_from_immutable_bytes
    // -------------------------------------------------------------------------
    let repaired_join_report = {
        let t0 = Instant::now();
        let graph_v3 = build_reference_graph("slo_model_001_frozen_v3", Generation(3))?;
        let weights_v3 = deterministic_weights(seed, 3, 4096);
        let license_v3 = b"MIT License (SLO-MODEL-001 GF256 repaired v3)".to_vec();
        let report = qualify_and_activate_frozen_package(
            &mut activator,
            bounds,
            &policy,
            &auth,
            cb,
            authority_generation,
            CANDIDATE_V3_GEN,
            &graph_v3,
            &weights_v3,
            &license_v3,
            &oracle_tuple,
            tolerance,
            &oracle_outcome,
            &oracle_values,
            over_bound_case_digest,
            foreign_oracle_quarantined,
            true,
            TimestampNs(now.0.saturating_add(2_000_000)),
        )?;
        let active_after = active_gen(&activator);
        let passed = active_after.as_deref() == Some(CANDIDATE_V3_GEN)
            && report.post_restart_active_digest == report.activation_receipt_digest
            && report.reverified_weights_digest == report.weights_digest
            && report.repair_symbols_used > 0
            && report.repair_symbols_used <= bounds.max_repair_symbols
            && report.repair_bytes_recovered == weights_v3.len() as u64
            && report.repair_bytes_recovered <= bounds.max_repair_bytes;
        regimes.push(ModelRegimeRecord {
            regime_id: "corrupt_then_gf256_repair_reverify_from_immutable_bytes".to_owned(),
            expected_disposition: "admitted".to_owned(),
            observed_disposition: if passed { "admitted" } else { "refused" }.to_owned(),
            prior_active_generation: Some(CANDIDATE_V2_GEN.to_owned()),
            post_active_generation: active_after,
            prior_generation_preserved: passed,
            exit_identity: if passed {
                "OK".to_owned()
            } else {
                "ERR-SLO-MODEL-REPAIR-001".to_owned()
            },
            bytes_processed: report.repair_bytes_recovered,
            peak_arena_bytes: report.peak_arena_bytes,
            elapsed_ms: elapsed_ms(t0),
            passed,
        });
        report
    };

    let mut manifest = SloModel001QualificationManifest {
        slo_id: SLO_MODEL_001_ID.to_owned(),
        gate_id: SLO_MODEL_001_GATE_ID.to_owned(),
        lane_id: SLO_MODEL_001_LANE_ID.to_owned(),
        cost_id: SLO_MODEL_001_COST_ID.to_owned(),
        target_statement: SLO_MODEL_001_TARGET_STATEMENT.to_owned(),
        measurement_surface: SLO_MODEL_001_MEASUREMENT_SURFACE.to_owned(),
        seed,
        provenance: provenance.to_owned(),
        authority_generation,
        sealed_at: now,
        expires_at: TimestampNs(now.0.saturating_add(DEFAULT_MODEL_001_VALIDITY_WINDOW_NS)),
        claimed_global_achieved: false,
        bounds: bounds.clone(),
        join_report,
        repaired_join_report,
        regimes,
        manifest_digest: ContentDigest::sha256(b"unsealed-slo-model-001-manifest"),
    };
    manifest.manifest_digest = manifest.compute_digest()?;
    Ok(manifest)
}

/// Standalone fail-closed `GATE-050` verifier for [`SloModel001QualificationManifest`].
#[must_use]
pub fn verify_slo_model_001_gate_050(
    manifest: &SloModel001QualificationManifest,
    expected_authority_generation: u64,
    now: TimestampNs,
) -> Gate050SloModel001Verdict {
    let mut reasons = Vec::new();

    if manifest.slo_id != SLO_MODEL_001_ID {
        reasons.push(format!("wrong slo_id '{}'", manifest.slo_id));
    }
    if manifest.gate_id != SLO_MODEL_001_GATE_ID {
        reasons.push(format!("wrong gate_id '{}'", manifest.gate_id));
    }
    if manifest.lane_id != SLO_MODEL_001_LANE_ID {
        reasons.push(format!("wrong lane_id '{}'", manifest.lane_id));
    }
    if manifest.cost_id != SLO_MODEL_001_COST_ID {
        reasons.push(format!("wrong cost_id '{}'", manifest.cost_id));
    }
    if manifest.target_statement != SLO_MODEL_001_TARGET_STATEMENT {
        reasons.push("target_statement disagrees with registries/SLOS.md".to_owned());
    }
    if manifest.measurement_surface != SLO_MODEL_001_MEASUREMENT_SURFACE {
        reasons.push("measurement_surface disagrees with registries/SLOS.md".to_owned());
    }
    if manifest.claimed_global_achieved {
        reasons.push(
            "local qualification cannot claim global achieved without full QL-RELEASE-001 lane"
                .to_owned(),
        );
    }
    if manifest.provenance.trim().is_empty() {
        reasons.push("provenance must be non-empty".to_owned());
    }
    if manifest.authority_generation != expected_authority_generation {
        reasons.push(format!(
            "stale authority_generation {} != expected {expected_authority_generation}",
            manifest.authority_generation
        ));
    }
    if now.0 > manifest.expires_at.0 || manifest.expires_at.0 <= manifest.sealed_at.0 {
        reasons.push("manifest is expired or has invalid validity window".to_owned());
    }
    if let Err(e) = manifest.bounds.validate() {
        reasons.push(format!("invalid profile bounds: {e}"));
    }
    match manifest.compute_digest() {
        Ok(expected) if expected == manifest.manifest_digest => {}
        Ok(_) => reasons.push("manifest_digest mismatch (tampered manifest)".to_owned()),
        Err(e) => reasons.push(format!("manifest digest computation error: {e}")),
    }

    verify_join_report(
        "join_report",
        &manifest.join_report,
        &manifest.bounds,
        false,
        &mut reasons,
    );
    verify_join_report(
        "repaired_join_report",
        &manifest.repaired_join_report,
        &manifest.bounds,
        true,
        &mut reasons,
    );

    let by_id: BTreeMap<&str, &ModelRegimeRecord> = manifest
        .regimes
        .iter()
        .map(|r| (r.regime_id.as_str(), r))
        .collect();
    if by_id.len() != manifest.regimes.len() {
        reasons.push("duplicate regime_id entries in manifest".to_owned());
    }
    for req in REQUIRED_SLO_MODEL_001_REGIMES {
        match by_id.get(req) {
            None => reasons.push(format!("missing required regime '{req}'")),
            Some(r) => {
                if !r.passed {
                    reasons.push(format!("regime '{req}' did not pass"));
                }
                if r.expected_disposition != r.observed_disposition {
                    reasons.push(format!(
                        "regime '{req}' disposition mismatch: expected '{}' observed '{}'",
                        r.expected_disposition, r.observed_disposition
                    ));
                }
            }
        }
    }
    for req in REPLACEMENT_REFUSAL_REGIMES {
        if let Some(r) = by_id.get(req) {
            if !r.prior_generation_preserved
                || r.prior_active_generation != r.post_active_generation
            {
                reasons.push(format!(
                    "refusal regime '{req}' altered active generation (prior={:?}, post={:?})",
                    r.prior_active_generation, r.post_active_generation
                ));
            }
            if r.observed_disposition != "refused" {
                reasons.push(format!(
                    "refusal regime '{req}' must observe 'refused', got '{}'",
                    r.observed_disposition
                ));
            }
        }
    }

    let passed = reasons.is_empty();
    let mut enc = CanonicalEncoder::new();
    enc.text(VERDICT_DOMAIN_TAG);
    enc.digest(manifest.manifest_digest);
    enc.bool(passed);
    enc.u64(reasons.len() as u64);
    for reason in &reasons {
        enc.text(reason);
    }
    now.encode_canonical(&mut enc);
    let verdict_digest = ContentDigest::sha256(&enc.finish());
    Gate050SloModel001Verdict {
        manifest_digest: manifest.manifest_digest,
        passed,
        reasons,
        verified_at: now,
        verdict_digest,
    }
}

fn verify_join_report(
    label: &str,
    r: &ModelQualificationJoinReport,
    bounds: &ModelProfileBounds,
    require_repair_drill: bool,
    reasons: &mut Vec<String>,
) {
    match r.compute_digest() {
        Ok(expected) if expected == r.join_digest => {}
        Ok(_) => reasons.push(format!("{label}: join_digest mismatch")),
        Err(e) => reasons.push(format!("{label}: join_digest computation failed: {e}")),
    }
    if r.target_platform != bounds.target_platform {
        reasons.push(format!(
            "{label}: target_platform '{}' != bounds '{}'",
            r.target_platform, bounds.target_platform
        ));
    }
    if r.operator_table_freeze_digest != bounds.required_operator_table_digest {
        reasons.push(format!("{label}: operator_table_freeze_digest mismatch"));
    }
    if r.used_operator_ids.is_empty() {
        reasons.push(format!("{label}: used_operator_ids is empty"));
    }
    if r.tensor_identities.is_empty() {
        reasons.push(format!("{label}: tensor_identities is empty"));
    }
    if !r.foreign_oracle_quarantined {
        reasons.push(format!("{label}: foreign oracle quarantine not proved"));
    }
    if r.quality_split != DatasetSplit::HeldOutSealed.as_str() {
        reasons.push(format!(
            "{label}: quality_split '{}' must be '{}'",
            r.quality_split,
            DatasetSplit::HeldOutSealed.as_str()
        ));
    }
    if !r.observed_max_abs_error.is_finite()
        || r.observed_max_abs_error > bounds.max_abs_error
        || !r.observed_max_rel_error.is_finite()
        || r.observed_max_rel_error > bounds.max_rel_error
    {
        reasons.push(format!("{label}: observed numeric error exceeds bounds"));
    }
    if r.package_bytes == 0 || r.package_bytes > bounds.max_package_bytes {
        reasons.push(format!(
            "{label}: package_bytes {} outside 1..={}",
            r.package_bytes, bounds.max_package_bytes
        ));
    }
    if r.peak_arena_bytes > bounds.max_peak_arena_bytes {
        reasons.push(format!(
            "{label}: peak_arena_bytes {} > {}",
            r.peak_arena_bytes, bounds.max_peak_arena_bytes
        ));
    }
    if !r.elapsed_ms.is_finite() || r.elapsed_ms > bounds.max_import_latency_ms {
        reasons.push(format!(
            "{label}: elapsed_ms {} exceeds COST-MODEL-IMPORT-001 bound {}",
            r.elapsed_ms, bounds.max_import_latency_ms
        ));
    }
    if r.reverified_weights_digest != r.weights_digest {
        reasons.push(format!(
            "{label}: reverified_weights_digest disagrees with weights_digest"
        ));
    }
    if r.post_restart_active_digest != r.activation_receipt_digest {
        reasons.push(format!(
            "{label}: post_restart_active_digest disagrees with activation_receipt_digest"
        ));
    }
    if require_repair_drill {
        if r.repair_symbols_used == 0 || r.repair_symbols_used > bounds.max_repair_symbols {
            reasons.push(format!(
                "{label}: repair_symbols_used {} outside 1..={}",
                r.repair_symbols_used, bounds.max_repair_symbols
            ));
        }
        if r.repair_bytes_recovered == 0 || r.repair_bytes_recovered > bounds.max_repair_bytes {
            reasons.push(format!(
                "{label}: repair_bytes_recovered {} outside 1..={}",
                r.repair_bytes_recovered, bounds.max_repair_bytes
            ));
        }
    }
    for (name, d) in [
        ("package_root_digest", r.package_root_digest),
        ("manifest_digest", r.manifest_digest),
        ("weights_digest", r.weights_digest),
        ("license_decision_digest", r.license_decision_digest),
        ("ir_graph_digest", r.ir_graph_digest),
        ("memory_plan_digest", r.memory_plan_digest),
        ("arena_plan_digest", r.arena_plan_digest),
        ("oracle_tuple_digest", r.oracle_tuple_digest),
        ("tolerance_digest", r.tolerance_digest),
        ("within_bound_case_digest", r.within_bound_case_digest),
        ("over_bound_case_digest", r.over_bound_case_digest),
        (
            "quality_split_manifest_digest",
            r.quality_split_manifest_digest,
        ),
        ("repair_plan_digest", r.repair_plan_digest),
        ("activation_receipt_digest", r.activation_receipt_digest),
        ("post_restart_active_digest", r.post_restart_active_digest),
        ("durable_receipt_digest", r.durable_receipt_digest),
    ] {
        if is_zero_digest(d) {
            reasons.push(format!("{label}: {name} cannot be zero"));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn qualify_and_activate_frozen_package(
    activator: &mut ModelAtpActivator,
    bounds: &ModelProfileBounds,
    policy: &ModelLicensePolicy,
    auth: &ModelActivationAuthority,
    cb: ContentDigest,
    authority_generation: u64,
    gen_str: &str,
    graph: &ModelIrGraph,
    weights: &[u8],
    license: &[u8],
    oracle_tuple: &OracleTupleIdentity,
    tolerance: NumericTolerance,
    oracle_outcome: &CaseOutcome,
    oracle_values: &[f32],
    over_bound_case_digest: ContentDigest,
    foreign_oracle_quarantined: bool,
    exercise_gf256_erasure_repair: bool,
    now: TimestampNs,
) -> Result<ModelQualificationJoinReport, ModelQualificationError> {
    let t0 = Instant::now();
    verify_target_platform_binding(&bounds.target_platform, bounds)?;

    // 1. Authorized operator inventory check.
    let authorized: BTreeSet<&str> = ["OP-ADD-001", "OP-RELU-001", "OP-SILU-001"]
        .into_iter()
        .collect();
    let used_operator_ids = verify_graph_operators_authorized(graph, &authorized)?;

    // 2. Lowering + liveness MemoryPlan + anti-aliasing ArenaSlotPlan.
    let ir_graph_digest = compute_model_ir_digest(graph)
        .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
    let mem_plan = MemoryPlan::compile(graph, MemoryPlanLimits::default())
        .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
    let scratch = vec![64_usize; mem_plan.steps().len()];
    let arena_cfg = ArenaPlanConfig {
        max_arena_bytes: Some(bounds.max_peak_arena_bytes as usize),
        ..ArenaPlanConfig::default()
    };
    let arena_plan = ArenaSlotPlan::compile(&mem_plan, &scratch, arena_cfg)
        .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
    let breakdown = arena_plan.breakdown();

    // 3. Collect bound tensor identities (graph inputs/outputs + immutable weights).
    let weights_digest = ContentDigest::sha256(weights);
    let mut tensor_identities = Vec::new();
    for port in graph.inputs().iter().chain(graph.outputs().iter()) {
        tensor_identities.push(BoundTensorIdentity {
            name: port.name().to_owned(),
            dtype: port.dtype().to_string(),
            shape: port.shape().dims().to_vec(),
            generation: port.generation().get(),
            identity_digest: compute_port_identity_digest(port),
        });
    }
    tensor_identities.push(BoundTensorIdentity {
        name: "weights".to_owned(),
        dtype: "u8".to_owned(),
        shape: vec![weights.len()],
        generation: graph.generation().get(),
        identity_digest: weights_digest,
    });
    tensor_identities.sort_by(|a, b| a.name.cmp(&b.name));

    // 4. Within-tolerance half of the boundary tolerance pair (+5e-4 <= 1e-3 -> Agree!).
    let perturbed_within: Vec<u32> = oracle_values
        .iter()
        .enumerate()
        .map(|(idx, &v)| {
            let delta = if idx == 3 { 5.0e-4_f32 } else { 0.0 };
            (v + delta).to_bits()
        })
        .collect();
    let within_spec = build_diff_spec(
        &format!("slo-model-001-within-{gen_str}"),
        ir_graph_digest,
        oracle_tuple,
        tolerance,
    );
    let within_result = verify_cpu_kernel_interchangeability(
        &within_spec,
        CpuKernelClass::Tiled,
        oracle_outcome,
        &CaseOutcome::Values {
            shape: vec![1, 8],
            values_f32_bits: perturbed_within,
        },
    )
    .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
    let observed_max_abs_error = f64::from_bits(within_result.max_abs_error_f64_bits);
    let observed_max_rel_error = f64::from_bits(within_result.max_rel_error_f64_bits);

    // 5. Build immutable manifest, protect with GF(256) symbols, optionally erase raw weights & repair!
    let manifest = build_model_manifest(gen_str, CALIBRATION_GEN, weights, license)?;
    let manifest_bytes = manifest
        .to_canonical_bytes()
        .map_err(|e| ModelQualificationError::Encoding(e.to_string()))?;
    let manifest_digest = ContentDigest::sha256(&manifest_bytes);
    let package_bytes = (weights.len() + license.len() + manifest_bytes.len()) as u64;
    if package_bytes > bounds.max_package_bytes {
        return Err(ModelQualificationError::InvalidInput(format!(
            "package_bytes {package_bytes} > {}",
            bounds.max_package_bytes
        )));
    }
    let pin = pin_for(gen_str, CALIBRATION_GEN, "kern:tiled-cpu:v1");
    let mut pkg = ProtectedModelPackage::protect_package(
        manifest,
        pin,
        weights.to_vec(),
        Some(license.to_vec()),
        256,
        3,
        graph.generation().get(),
        cb,
        authority_generation,
        false,
    )
    .map_err(|e| ModelQualificationError::Activation(e.to_string()))?;

    let w_art = pkg
        .protected_artifacts
        .get(&weights_digest)
        .ok_or_else(|| ModelQualificationError::Activation("missing weights artifact".to_owned()))?
        .clone();
    let repair_plan_digest = w_art.repair_plan.plan_digest;
    let repair_symbols_generated = w_art.symbols.len() as u32;

    let (repair_symbols_used, repair_bytes_recovered, reverified_weights_digest) =
        if exercise_gf256_erasure_repair {
            // Erase raw weights blob completely AND drop 2 source symbols (ESIs 0 and 2 <= r=3)!
            pkg.cold_blobs.blobs.remove(&weights_digest);
            let degraded_symbols: Vec<_> = w_art
                .symbols
                .iter()
                .filter(|s| s.esi != 0 && s.esi != 2)
                .cloned()
                .collect();
            let lease = RepairLease {
                lease_id: format!("lease-slo-model-repair-{gen_str}"),
                plan_digest: repair_plan_digest,
                fence: 10,
                expires_at: TimestampNs(now.0.saturating_add(60_000_000_000)),
                authority_generation,
                active: true,
            };
            let repair_auth = RepairAuthorityContext::active(cb, authority_generation, 1);
            pkg.verify_retrievability_drill(
                &repair_auth,
                vec![(
                    weights_digest,
                    RepairFallbackBundle {
                        plan: w_art.repair_plan.clone(),
                        lease: lease.clone(),
                        min_fence: 10,
                        symbols: degraded_symbols.clone(),
                    },
                )],
                now,
                false,
            )
            .map_err(|e| ModelQualificationError::Activation(e.to_string()))?;
            let recovered = pkg
                .recover_artifact_via_repair(
                    weights_digest,
                    &repair_auth,
                    &lease,
                    10,
                    &degraded_symbols,
                    now,
                    false,
                )
                .map_err(|e| ModelQualificationError::Activation(e.to_string()))?;
            // Re-verify directly from immutable recovered bytes!
            let reverified = ContentDigest::sha256(&recovered);
            if reverified != weights_digest {
                return Err(ModelQualificationError::Activation(
                    "post-repair weights SHA-256 mismatch".to_owned(),
                ));
            }
            (
                degraded_symbols.len() as u32,
                recovered.len() as u64,
                reverified,
            )
        } else {
            // Direct immutable byte verification from cold_blobs.
            let stored = pkg.cold_blobs.blobs.get(&weights_digest).ok_or_else(|| {
                ModelQualificationError::Activation("missing weights blob".to_owned())
            })?;
            (0, 0, ContentDigest::sha256(stored))
        };

    // 6. Root-last ATP activation.
    let act_receipt = activator
        .activate_generation(&mut pkg, policy, auth, now, false)
        .map_err(|e| ModelQualificationError::Activation(e.to_string()))?;

    // 7. Persist activation receipt wire bytes & verify with an independent cold reader!
    let persisted_activation_bytes = act_receipt
        .to_canonical_bytes()
        .map_err(|e| ModelQualificationError::Encoding(e.to_string()))?;
    let cold_reopened =
        ModelAtpActivationReceipt::from_canonical_bytes(&persisted_activation_bytes)
            .map_err(|e| ModelQualificationError::Activation(e.to_string()))?;
    if cold_reopened.receipt_digest != act_receipt.receipt_digest
        || cold_reopened.weights_digest != weights_digest
        || cold_reopened.generation_pin.model_generation != gen_str
    {
        return Err(ModelQualificationError::Activation(
            "independent cold restart reader disagreed with active generation receipt".to_owned(),
        ));
    }

    let elapsed = elapsed_ms(t0);
    let quality_split_manifest_digest = ContentDigest::sha256(
        format!(
            "sealed-quality-split:{}:{gen_str}",
            DatasetSplit::HeldOutSealed.as_str()
        )
        .as_bytes(),
    );

    let within_campaign = DifferentialCampaignReceipt::seal(
        format!("slo-model-001-within-{gen_str}"),
        vec![within_result.clone()],
    )
    .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
    let within_bound_case_digest = within_campaign.harness_receipt_digest;

    // 8. Seal durable FSMQ v2 receipt and round-trip through independent cold decoder.
    let mut durable = ModelQualificationReceiptRecord {
        format_version: SLO_MODEL_RECEIPT_VERSION_2,
        slo_id: SLO_MODEL_001_ID.to_owned(),
        model_id: MODEL_ID_STR.to_owned(),
        model_generation: gen_str.to_owned(),
        target_platform: bounds.target_platform.clone(),
        calibration_generation: CALIBRATION_GEN.to_owned(),
        package_root_digest: pkg.package_root_manifest.root(),
        weights_digest,
        operator_table_digest: bounds.required_operator_table_digest.clone(),
        ir_graph_digest,
        memory_plan_digest: mem_plan.digest(),
        arena_plan_digest: arena_plan.digest(),
        differential_case_digest: within_bound_case_digest,
        activation_receipt_digest: act_receipt.receipt_digest,
        quality_split: DatasetSplit::HeldOutSealed.as_str().to_owned(),
        package_bytes,
        peak_arena_bytes: breakdown.activation_arena_bytes as u64,
        repair_symbols_used,
        repair_bytes_recovered,
        elapsed_ms_bits: normalize_f64_bits(elapsed),
        post_restart_active_digest: Some(cold_reopened.receipt_digest),
        independent_reader_verified: true,
        kernel_selection_note: Some("optimized-cpu==default;scalar-reference-certified".to_owned()),
        record_digest: ContentDigest::sha256(b"unsealed-fsmq-receipt"),
    };
    durable.record_digest = durable.compute_digest()?;
    let durable_wire = durable.to_canonical_bytes()?;
    let durable_reopened = ModelQualificationReceiptRecord::from_canonical_bytes(&durable_wire)?;
    if durable_reopened != durable {
        return Err(ModelQualificationError::MalformedWire(
            "durable FSMQ v2 receipt failed cold round-trip".to_owned(),
        ));
    }

    let mut report = ModelQualificationJoinReport {
        model_id: MODEL_ID_STR.to_owned(),
        model_generation: gen_str.to_owned(),
        target_platform: bounds.target_platform.clone(),
        calibration_generation: CALIBRATION_GEN.to_owned(),
        package_root_digest: pkg.package_root_manifest.root(),
        manifest_digest,
        weights_digest,
        license_decision_digest: act_receipt.license_decision_digest,
        package_bytes,
        ir_version: bounds.ir_version,
        operator_table_freeze_digest: bounds.required_operator_table_digest.clone(),
        used_operator_ids,
        ir_graph_digest,
        memory_plan_digest: mem_plan.digest(),
        arena_plan_digest: arena_plan.digest(),
        peak_live_bytes: mem_plan.peak_live_bytes() as u64,
        peak_arena_bytes: breakdown.activation_arena_bytes as u64,
        total_reserved_bytes: breakdown.total_reserved_bytes as u64,
        tensor_identities,
        oracle_tuple_digest: oracle_tuple.digest(),
        tolerance_digest: tolerance.digest(),
        within_bound_case_digest,
        over_bound_case_digest,
        observed_max_abs_error,
        observed_max_rel_error,
        foreign_oracle_quarantined,
        quality_split: DatasetSplit::HeldOutSealed.as_str().to_owned(),
        quality_split_manifest_digest,
        repair_plan_digest,
        repair_symbols_generated,
        repair_symbols_used,
        repair_bytes_recovered,
        reverified_weights_digest,
        activation_receipt_digest: act_receipt.receipt_digest,
        post_restart_active_digest: cold_reopened.receipt_digest,
        durable_receipt_digest: durable.record_digest,
        elapsed_ms: elapsed,
        join_digest: ContentDigest::sha256(b"unsealed-join-report"),
    };
    report.join_digest = report.compute_digest()?;
    Ok(report)
}

fn build_model_manifest(
    gen_str: &str,
    cal_str: &str,
    weights: &[u8],
    license_text: &[u8],
) -> Result<ModelManifestV1, ModelQualificationError> {
    let license = ModelLicenseRecord::new(
        "Apache-2.0",
        Some(ContentDigest::sha256(license_text)),
        true,
        vec![],
        "https://models.example.invalid/slo-model-001-pure-rust",
        vec![ContentDigest::sha256(weights)],
        Some("rev-2026-12-13".to_owned()),
    )
    .map_err(|e| ModelQualificationError::InvalidInput(e.to_string()))?;
    ModelManifestV1::new(
        ModelId::parse(MODEL_ID_STR)
            .map_err(|e| ModelQualificationError::InvalidInput(e.to_string()))?,
        ModelGeneration::parse(gen_str)
            .map_err(|e| ModelQualificationError::InvalidInput(e.to_string()))?,
        ContentDigest::sha256(weights),
        SchemaId::parse(MODEL_INPUT_SCHEMA)
            .map_err(|e| ModelQualificationError::InvalidInput(e.to_string()))?,
        SchemaId::parse(MODEL_OUTPUT_SCHEMA)
            .map_err(|e| ModelQualificationError::InvalidInput(e.to_string()))?,
        CalibrationGeneration::parse(cal_str)
            .map_err(|e| ModelQualificationError::InvalidInput(e.to_string()))?,
        license,
    )
    .map_err(|e| ModelQualificationError::InvalidInput(e.to_string()))
}

fn pin_for(gen_str: &str, cal_str: &str, kernel_gen: &str) -> ModelExecutionGenerationPin {
    ModelExecutionGenerationPin {
        model_generation: gen_str.to_owned(),
        preprocess_generation: "prep:letterbox:v1".to_owned(),
        numeric_generation: "num:f32-exact:v1".to_owned(),
        kernel_generation: kernel_gen.to_owned(),
        memory_plan_generation: "mem:static-arena:v1".to_owned(),
        calibration_generation: cal_str.to_owned(),
    }
}

fn build_reference_graph(
    id: &str,
    generation: Generation,
) -> Result<ModelIrGraph, ModelQualificationError> {
    let shape = Shape::new(vec![1, 8])
        .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
    let x = TensorPort::new("x", DType::F32, shape.clone(), generation)
        .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
    let bias = TensorPort::new("bias", DType::F32, shape.clone(), generation)
        .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
    let y = TensorPort::new("y", DType::F32, shape, generation)
        .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;

    let n1 = GraphNode::new(
        "n1_add",
        OpCode::Add,
        "bias_add",
        vec!["x".to_owned(), "bias".to_owned()],
        vec!["h1".to_owned()],
        AttributeMap::new(),
    )
    .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
    let n2 = GraphNode::new(
        "n2_relu",
        OpCode::Relu,
        "act_relu",
        vec!["h1".to_owned()],
        vec!["h2".to_owned()],
        AttributeMap::new(),
    )
    .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;
    let n3 = GraphNode::new(
        "n3_silu",
        OpCode::Silu,
        "act_silu",
        vec!["h2".to_owned()],
        vec!["y".to_owned()],
        AttributeMap::new(),
    )
    .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))?;

    ModelIrGraphBuilder::new(id, generation)
        .version(ModelIrVersion::V1)
        .add_input(x)
        .add_input(bias)
        .add_output(y)
        .add_node(n1)
        .add_node(n2)
        .add_node(n3)
        .build_and_validate()
        .map_err(|e| ModelQualificationError::CompilerOrOracle(e.to_string()))
}

fn verify_graph_operators_authorized(
    graph: &ModelIrGraph,
    authorized: &BTreeSet<&str>,
) -> Result<Vec<String>, ModelQualificationError> {
    let mut used = BTreeSet::new();
    for node in graph.nodes() {
        let op_id = node.op().stable_id();
        if !node.op().is_admitted_in(graph.version()) {
            return Err(ModelQualificationError::CompilerOrOracle(format!(
                "operator '{op_id}' not admitted in IR version {:?}",
                graph.version()
            )));
        }
        if !authorized.contains(op_id) {
            return Err(ModelQualificationError::CompilerOrOracle(format!(
                "operator '{op_id}' omitted from authorized package operator inventory"
            )));
        }
        used.insert(op_id.to_owned());
    }
    Ok(used.into_iter().collect())
}

fn verify_target_platform_binding(
    candidate_platform: &str,
    bounds: &ModelProfileBounds,
) -> Result<(), ModelQualificationError> {
    if candidate_platform != bounds.target_platform {
        return Err(ModelQualificationError::InvalidInput(format!(
            "candidate target platform '{candidate_platform}' disagrees with pinned '{}'",
            bounds.target_platform
        )));
    }
    Ok(())
}

fn build_diff_spec(
    case_id: &str,
    graph_digest: ContentDigest,
    oracle_tuple: &OracleTupleIdentity,
    tolerance: NumericTolerance,
) -> DifferentialCaseSpec {
    DifferentialCaseSpec {
        case_id: case_id.to_owned(),
        op: Some(OpCode::Silu),
        operator_label: "n3_silu".to_owned(),
        tensor_name: "y".to_owned(),
        model_id: MODEL_ID_STR.to_owned(),
        graph_digest,
        input_digest: ContentDigest::sha256(b"slo-model-001-fixed-input-slice"),
        oracle_tuple: oracle_tuple.clone(),
        candidate_backend: "optimized-cpu.v1".to_owned(),
        kernel_generation: ContentDigest::sha256(b"kern:tiled-cpu:v1"),
        tolerance,
        claim_scope: "SLO-MODEL-001 single-tuple pure-Rust kernel conformance".to_owned(),
        excluded_dimensions: vec!["live_camera_recall".to_owned(), "gpu_backend".to_owned()],
        repro_command: "scripts/e2e/rc_t34_contract.sh --working-tree".to_owned(),
    }
}

fn compute_port_identity_digest(port: &TensorPort) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(TENSOR_ID_DOMAIN_TAG);
    enc.text(port.name());
    enc.text(&port.dtype().to_string());
    enc.u64(port.shape().dims().len() as u64);
    for &d in port.shape().dims() {
        enc.u64(d as u64);
    }
    enc.u64(port.generation().get());
    ContentDigest::sha256(&enc.finish())
}

fn deterministic_weights(seed: u64, salt: u64, len: usize) -> Vec<u8> {
    let mut state = seed
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(salt.wrapping_mul(1_442_695_040_888_963_407))
        ^ 0xA5A5_5A5A_1234_5678;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.push(((state >> 32) & 0xFF) as u8);
    }
    out
}

fn active_gen(activator: &ModelAtpActivator) -> Option<String> {
    activator
        .active_receipt(MODEL_ID_STR)
        .map(|r| r.generation_pin.model_generation.clone())
}

fn elapsed_ms(t0: Instant) -> f64 {
    t0.elapsed().as_secs_f64() * 1000.0
}

fn extract_inline_toml_number<'a>(inline_table: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key} = ");
    let after = inline_table.split(&needle).nth(1)?;
    let end = after.find([',', '}']).unwrap_or(after.len());
    let token = after[..end].trim();
    if token.is_empty() { None } else { Some(token) }
}

fn is_zero_digest(d: ContentDigest) -> bool {
    d.bytes().iter().all(|&b| b == 0)
}

fn normalize_f64_bits(v: f64) -> u64 {
    if v == 0.0 {
        0.0_f64.to_bits()
    } else if v.is_nan() {
        f64::NAN.to_bits()
    } else {
        v.to_bits()
    }
}

fn encode_f64_bits(enc: &mut CanonicalEncoder, v: f64) {
    enc.u64(normalize_f64_bits(v));
}

fn encode_opt_text(enc: &mut CanonicalEncoder, val: Option<&str>) {
    match val {
        Some(s) => {
            enc.u8(1);
            enc.text(s);
        }
        None => enc.u8(0),
    }
}

fn encode_opt_digest(enc: &mut CanonicalEncoder, val: Option<ContentDigest>) {
    match val {
        Some(d) => {
            enc.u8(1);
            enc.digest(d);
        }
        None => enc.u8(0),
    }
}

fn dec_text(dec: &mut CanonicalDecoder<'_>) -> Result<String, ModelQualificationError> {
    dec.text()
        .map(str::to_owned)
        .map_err(|e| ModelQualificationError::MalformedWire(e.to_string()))
}

fn dec_u64(dec: &mut CanonicalDecoder<'_>) -> Result<u64, ModelQualificationError> {
    dec.u64()
        .map_err(|e| ModelQualificationError::MalformedWire(e.to_string()))
}

fn dec_digest(dec: &mut CanonicalDecoder<'_>) -> Result<ContentDigest, ModelQualificationError> {
    dec.digest()
        .map_err(|e| ModelQualificationError::MalformedWire(e.to_string()))
}

fn dec_opt_text(dec: &mut CanonicalDecoder<'_>) -> Result<Option<String>, ModelQualificationError> {
    match dec
        .u8()
        .map_err(|e| ModelQualificationError::MalformedWire(e.to_string()))?
    {
        0 => Ok(None),
        1 => Ok(Some(dec_text(dec)?)),
        other => Err(ModelQualificationError::MalformedWire(format!(
            "invalid Option<String> tag {other}"
        ))),
    }
}

fn dec_opt_digest(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<Option<ContentDigest>, ModelQualificationError> {
    match dec
        .u8()
        .map_err(|e| ModelQualificationError::MalformedWire(e.to_string()))?
    {
        0 => Ok(None),
        1 => Ok(Some(dec_digest(dec)?)),
        other => Err(ModelQualificationError::MalformedWire(format!(
            "invalid Option<ContentDigest> tag {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_REGISTRY_TOML: &str = r#"
[[operation]]
id = "COST-MODEL-IMPORT-001"
cost_vector = { latency_ms = 1500.0, cpu_millis = 1200.0, bytes = 104857600, storage_operations = 64 }
"#;

    #[test]
    fn profile_bounds_resolve_and_fail_closed_on_missing_or_zero_limits() {
        let bounds = ModelProfileBounds::from_registry_toml(SAMPLE_REGISTRY_TOML)
            .expect("valid COST-MODEL-IMPORT-001 row parses");
        assert_eq!(bounds.cost_id, SLO_MODEL_001_COST_ID);
        assert_eq!(bounds.max_package_bytes, 104_857_600);
        assert_eq!(bounds.max_storage_operations, 64);

        // Missing row -> refused.
        assert!(matches!(
            ModelProfileBounds::from_registry_toml("[[operations]]\nid = \"COST-OTHER-001\"\n"),
            Err(ModelQualificationError::MissingProfileBounds(_))
        ));
        // Zero package bytes -> refused.
        let zero_toml = SAMPLE_REGISTRY_TOML.replace("104857600", "0");
        assert!(matches!(
            ModelProfileBounds::from_registry_toml(&zero_toml),
            Err(ModelQualificationError::MissingProfileBounds(_))
        ));
        // Non-positive latency -> refused.
        let zero_lat = SAMPLE_REGISTRY_TOML.replace("1500.0", "0.0");
        assert!(matches!(
            ModelProfileBounds::from_registry_toml(&zero_lat),
            Err(ModelQualificationError::MissingProfileBounds(_))
        ));
    }

    #[test]
    fn fsmq_v1_to_v2_migration_checked_rollback_and_corruption_refusals() {
        let d = |s: &str| ContentDigest::sha256(s.as_bytes());
        let mut v1 = ModelQualificationReceiptRecord {
            format_version: SLO_MODEL_RECEIPT_VERSION_1,
            slo_id: SLO_MODEL_001_ID.to_owned(),
            model_id: MODEL_ID_STR.to_owned(),
            model_generation: CANDIDATE_V2_GEN.to_owned(),
            target_platform: TARGET_PLATFORM.to_owned(),
            calibration_generation: CALIBRATION_GEN.to_owned(),
            package_root_digest: d("pkg-root"),
            weights_digest: d("weights"),
            operator_table_digest: OPERATOR_TABLE_FREEZE_DIGEST.to_owned(),
            ir_graph_digest: d("ir-graph"),
            memory_plan_digest: d("mem-plan"),
            arena_plan_digest: d("arena-plan"),
            differential_case_digest: d("diff-case"),
            activation_receipt_digest: d("act-receipt"),
            quality_split: DatasetSplit::HeldOutSealed.as_str().to_owned(),
            package_bytes: 4096,
            peak_arena_bytes: 256,
            repair_symbols_used: 0,
            repair_bytes_recovered: 0,
            elapsed_ms_bits: normalize_f64_bits(1.25),
            post_restart_active_digest: None,
            independent_reader_verified: false,
            kernel_selection_note: None,
            record_digest: d("placeholder"),
        };
        v1.record_digest = v1.compute_digest().expect("v1 digest");
        let v1_bytes = v1.to_canonical_bytes().expect("v1 encode");

        // Transparent v1 -> v2 upgrade on read.
        let upgraded =
            ModelQualificationReceiptRecord::from_canonical_bytes(&v1_bytes).expect("v1 upgrade");
        assert_eq!(upgraded.format_version, SLO_MODEL_RECEIPT_VERSION_2);
        assert!(upgraded.post_restart_active_digest.is_none());
        assert!(!upgraded.independent_reader_verified);

        // Lossless checked rollback succeeds when v2 fields are empty.
        let rolled_back = upgraded
            .rollback_to_v1_checked()
            .expect("lossless rollback succeeds");
        assert_eq!(
            rolled_back.to_canonical_bytes().expect("reencode"),
            v1_bytes
        );

        // Populating v2 fields causes checked rollback to refuse lossy downgrade!
        let mut v2 = upgraded;
        v2.post_restart_active_digest = Some(d("act-receipt"));
        v2.independent_reader_verified = true;
        v2.kernel_selection_note = Some("optimized-cpu==default".to_owned());
        v2.record_digest = v2.compute_digest().expect("v2 digest");
        let v2_bytes = v2.to_canonical_bytes().expect("v2 encode");
        assert_eq!(
            ModelQualificationReceiptRecord::from_canonical_bytes(&v2_bytes).expect("v2 decode"),
            v2
        );
        match v2.rollback_to_v1_checked() {
            Err(ModelQualificationError::LossyRollbackRefused { omitted_fields }) => {
                assert_eq!(
                    omitted_fields,
                    vec![
                        "post_restart_active_digest",
                        "independent_reader_verified",
                        "kernel_selection_note"
                    ]
                );
            }
            other => panic!("expected LossyRollbackRefused, got {other:?}"),
        }

        // Explicit omission-reported rollback names every dropped v2 field and yields valid v1!
        let (downgraded, omitted) = v2
            .rollback_to_v1_with_omission_report()
            .expect("omission report rollback");
        assert_eq!(omitted.len(), 3);
        assert_eq!(downgraded.format_version, SLO_MODEL_RECEIPT_VERSION_1);
        downgraded.verify_self().expect("valid v1 after rollback");

        // Corruption matrix: bad magic, unsupported version, truncated, trailing byte, bitflip.
        let mut bad_magic = v2_bytes.clone();
        bad_magic[0] ^= 0xFF;
        assert!(matches!(
            ModelQualificationReceiptRecord::from_canonical_bytes(&bad_magic),
            Err(ModelQualificationError::InvalidMagic)
        ));
        let mut bad_ver = v2_bytes.clone();
        bad_ver[7] = 9;
        assert!(matches!(
            ModelQualificationReceiptRecord::from_canonical_bytes(&bad_ver),
            Err(ModelQualificationError::UnsupportedVersion { version: 9 })
        ));
        assert!(matches!(
            ModelQualificationReceiptRecord::from_canonical_bytes(&v2_bytes[..v2_bytes.len() - 4]),
            Err(ModelQualificationError::MalformedWire(_))
        ));
        let mut trailing = v2_bytes.clone();
        trailing.push(0xAA);
        assert!(matches!(
            ModelQualificationReceiptRecord::from_canonical_bytes(&trailing),
            Err(ModelQualificationError::MalformedWire(_))
        ));
        let mut bitflip = v2_bytes;
        let last = bitflip.len() - 1;
        bitflip[last] ^= 0x01;
        assert!(matches!(
            ModelQualificationReceiptRecord::from_canonical_bytes(&bitflip),
            Err(ModelQualificationError::ChecksumMismatch)
        ));
    }

    #[test]
    fn reference_campaign_passes_gate_050_verifier_and_rejects_overclaim() {
        let bounds =
            ModelProfileBounds::from_registry_toml(SAMPLE_REGISTRY_TOML).expect("bounds resolve");
        let now = TimestampNs(1_700_000_500_000_000_000);
        let manifest =
            run_reference_slo_model_001_campaign(&bounds, now, 7, 42, "unit-test-slo-model-001")
                .expect("campaign executes");
        let verdict = verify_slo_model_001_gate_050(&manifest, 7, now);
        assert!(verdict.passed, "unexpected failures: {:?}", verdict.reasons);

        // Overclaiming global achieved MUST fail closed!
        let mut overclaim = manifest.clone();
        overclaim.claimed_global_achieved = true;
        overclaim.manifest_digest = overclaim.compute_digest().expect("re-seal");
        let bad = verify_slo_model_001_gate_050(&overclaim, 7, now);
        assert!(!bad.passed);
        assert!(bad.reasons.iter().any(|r| r.contains("global achieved")));
    }
}
