#![forbid(unsafe_code)]
//! Machine-readable operator semantics and resource formulas for all frozen Model IR v1/v2
//! operators (`MODEL-OPERATOR-001`, `architecture/model_runtime_registry.json`).
//!
//! Additive to [`crate::op::OPERATOR_SPECS`] and [`crate::op::OPERATOR_SPECS_V2`] so existing
//! canonical operator-table freeze digests (`OPERATOR_TABLE_FREEZE_DIGEST`,
//! `OPERATOR_TABLE_FREEZE_DIGEST_V2`) remain bit-identical and unbroken.

use crate::error::ModelIrError;
use crate::graph::ModelIrVersion;
use crate::op::{OPERATOR_SPECS_V2, OpCode};

/// Normative input/output dtype rule for a closed first-party operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperatorDTypeRule {
    /// All input and output tensors must be IEEE-754 `F32`.
    F32Only,
    /// Lookup table tensor is `F32`; index tensor is signed integer (`I32`/`I64`); output is `F32`.
    F32TableWithIntIndices,
    /// Preserves the input tensor's exact element dtype across structural rearrangement.
    PreserveInputDType,
}

impl OperatorDTypeRule {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::F32Only => "f32-only",
            Self::F32TableWithIntIndices => "f32-table-int-indices",
            Self::PreserveInputDType => "preserve-input-dtype",
        }
    }
}

/// Normative memory-layout semantics for a closed first-party operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperatorLayoutRule {
    /// Logical element order with exact shape preservation.
    LogicalElementOrder,
    /// Logical element order with unidirectional/multidirectional NumPy-style broadcast.
    BroadcastLogicalOrder,
    /// Batched matrix multiplication over the last two dimensions `[..., M, K] x [..., K, N]`.
    MatrixLastTwoDims,
    /// Spatial 4D `NCHW` image layout `[N, C, H, W]`.
    NchwSpatial4D,
    /// Reduction or normalization along one or more declared trailing/explicit axes.
    AxisReductionOrNorm,
    /// Deterministic rank, axis permutation, concatenation, or sub-tensor slice transformation.
    ShapeOrAxisTransform,
    /// Table lookup mapping integer index shape `I` to `[I..., embedding_dim]`.
    TableIndexLookup,
}

impl OperatorLayoutRule {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::LogicalElementOrder => "logical-element-order",
            Self::BroadcastLogicalOrder => "broadcast-logical-order",
            Self::MatrixLastTwoDims => "matrix-last-two-dims",
            Self::NchwSpatial4D => "nchw-spatial-4d",
            Self::AxisReductionOrNorm => "axis-reduction-or-norm",
            Self::ShapeOrAxisTransform => "shape-or-axis-transform",
            Self::TableIndexLookup => "table-index-lookup",
        }
    }
}

/// Normative buffer-aliasing policy for materialized pure-Rust execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperatorAliasPolicy {
    /// Output is freshly materialized with zero aliasing against caller-owned or live input storage.
    MaterializedNoInputAlias,
}

impl OperatorAliasPolicy {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::MaterializedNoInputAlias => "materialized-no-input-alias",
        }
    }
}

/// Normative numeric policy for a closed first-party operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperatorNumericSemantics {
    /// Rounding or deterministic approximation law.
    pub rounding: &'static str,
    /// Maximum finite F32 ULP error envelope against exact real math (`None` for exact bitwise/structural ops or reduction dot-products bounded by abs/rel tolerance).
    pub max_ulp_envelope: Option<u32>,
    /// Whether `-0.0` sign bit is preserved where mathematically defined.
    pub preserves_signed_zero: bool,
    /// Whether NaN outputs are normalized to canonical quiet F32 NaN.
    pub canonicalizes_nan: bool,
    /// Concise normative numeric contract summary.
    pub summary: &'static str,
}

/// Checked resource cost formula for an operator invocation (`MODEL-OPERATOR-001`).
///
/// Mirrors the registry formulas in `architecture/model_runtime_registry.json`:
/// - `work_units = output_elements * work_units_per_output_elem + output_elements * reduction_extent * work_units_per_mac`
/// - `temp_bytes = output_elements * temp_bytes_per_output_elem`
/// - `output_bytes = output_elements * output_bytes_per_elem`
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperatorResourceFormula {
    /// Fixed checked logical work units per output element.
    pub work_units_per_output_elem: u64,
    /// Additional checked logical work units per reduction/MAC step per output element.
    pub work_units_per_mac: u64,
    /// Temporary scratch payload bytes per output element (excluding separately liveness-tracked inputs).
    pub temp_bytes_per_output_elem: u64,
    /// Output payload bytes per output element (`4` for F32).
    pub output_bytes_per_elem: u64,
    /// Cooperative cancellation poll stride in elements inside inner arithmetic loops.
    pub cancel_poll_stride: usize,
}

/// Checked concrete resource estimate computed from an [`OperatorResourceFormula`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperatorResourceEstimate {
    /// Total checked logical work units.
    pub work_units: u64,
    /// Total checked temporary payload bytes.
    pub temp_bytes: u64,
    /// Total checked output tensor payload bytes.
    pub output_bytes: u64,
    /// Cooperative cancellation poll stride in elements.
    pub cancel_poll_stride: usize,
}

impl OperatorResourceFormula {
    /// Computes checked resource bounds for `output_elements` and `reduction_extent`.
    ///
    /// # Errors
    /// Returns [`ModelIrError::ArithmeticOverflow`] if any multiplication or addition overflows `u64`.
    pub fn estimate(
        &self,
        output_elements: u64,
        reduction_extent: u64,
    ) -> Result<OperatorResourceEstimate, ModelIrError> {
        let base_work = output_elements
            .checked_mul(self.work_units_per_output_elem)
            .ok_or(ModelIrError::ArithmeticOverflow {
                operation: "operator resource base work units",
            })?;
        let mac_steps = output_elements.checked_mul(reduction_extent).ok_or(
            ModelIrError::ArithmeticOverflow {
                operation: "operator resource reduction extent",
            },
        )?;
        let mac_work = mac_steps.checked_mul(self.work_units_per_mac).ok_or(
            ModelIrError::ArithmeticOverflow {
                operation: "operator resource mac work units",
            },
        )?;
        let work_units =
            base_work
                .checked_add(mac_work)
                .ok_or(ModelIrError::ArithmeticOverflow {
                    operation: "operator resource total work units",
                })?;
        let temp_bytes = output_elements
            .checked_mul(self.temp_bytes_per_output_elem)
            .ok_or(ModelIrError::ArithmeticOverflow {
                operation: "operator resource temp bytes",
            })?;
        let output_bytes = output_elements
            .checked_mul(self.output_bytes_per_elem)
            .ok_or(ModelIrError::ArithmeticOverflow {
                operation: "operator resource output bytes",
            })?;
        Ok(OperatorResourceEstimate {
            work_units,
            temp_bytes,
            output_bytes,
            cancel_poll_stride: self.cancel_poll_stride,
        })
    }
}

/// Complete typed semantics record for one frozen first-party operator (`MODEL-OPERATOR-001`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperatorSemantics {
    /// Enumeration opcode.
    pub opcode: OpCode,
    /// Stable normative identifier (`OP-...-001`).
    pub stable_id: &'static str,
    /// First IR version admitting this operator.
    pub minimum_ir_version: ModelIrVersion,
    /// Typed dtype rule.
    pub dtype_rule: OperatorDTypeRule,
    /// Typed memory layout rule.
    pub layout_rule: OperatorLayoutRule,
    /// Materialization / aliasing contract.
    pub alias_policy: OperatorAliasPolicy,
    /// Numeric semantics and ULP envelope.
    pub numeric: OperatorNumericSemantics,
    /// Checked resource cost and cancellation-polling formula.
    pub resource_formula: OperatorResourceFormula,
    /// Authoritative first-party scalar reference implementation path.
    pub reference_owner: &'static str,
}

const SCALAR_REF_OWNER: &str = "crates/fss-reference/src/scalar_executor.rs";

/// Complete static semantics table for all 24 frozen operators in Model IR v1 and v2.
///
/// Ordinally aligned 1:1 with [`OPERATOR_SPECS_V2`].
pub const OPERATOR_SEMANTICS_V2: &[OperatorSemantics] = &[
    OperatorSemantics {
        opcode: OpCode::Add,
        stable_id: "OP-ADD-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::BroadcastLogicalOrder,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "ieee754-f32-round-to-nearest-even",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: true,
            canonicalizes_nan: true,
            summary: "Exact IEEE-754 F32 addition with NumPy-style broadcast.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 1,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 0,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Sub,
        stable_id: "OP-SUB-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::BroadcastLogicalOrder,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "ieee754-f32-round-to-nearest-even",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: true,
            canonicalizes_nan: true,
            summary: "Exact IEEE-754 F32 subtraction with NumPy-style broadcast.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 1,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 0,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Mul,
        stable_id: "OP-MUL-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::BroadcastLogicalOrder,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "ieee754-f32-round-to-nearest-even",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: true,
            canonicalizes_nan: true,
            summary: "Exact IEEE-754 F32 multiplication with NumPy-style broadcast.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 1,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 0,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Div,
        stable_id: "OP-DIV-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::BroadcastLogicalOrder,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "ieee754-f32-round-to-nearest-even",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: true,
            canonicalizes_nan: true,
            summary: "Exact IEEE-754 F32 division with NumPy-style broadcast.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 4,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 0,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Relu,
        stable_id: "OP-RELU-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::LogicalElementOrder,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "exact-piecewise-f32",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: false,
            canonicalizes_nan: true,
            summary: "Exact max(0.0, x) with canonical NaN propagation.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 1,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 0,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Gelu,
        stable_id: "OP-GELU-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::LogicalElementOrder,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "first-party-deterministic-f64-to-f32",
            max_ulp_envelope: Some(4),
            preserves_signed_zero: true,
            canonicalizes_nan: true,
            summary: "Deterministic Gaussian error linear unit evaluated in F64 and rounded to F32.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 16,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 8,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Silu,
        stable_id: "OP-SILU-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::LogicalElementOrder,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "first-party-deterministic-f64-to-f32",
            max_ulp_envelope: Some(2),
            preserves_signed_zero: true,
            canonicalizes_nan: true,
            summary: "Deterministic x * sigmoid(x) using first-party bounded sigmoid evaluation.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 12,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 8,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Sigmoid,
        stable_id: "OP-SIGMOID-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::LogicalElementOrder,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "first-party-deterministic-f64-to-f32",
            max_ulp_envelope: Some(2),
            preserves_signed_zero: false,
            canonicalizes_nan: true,
            summary: "Deterministic 1 / (1 + exp(-x)) via overflow-safe two-branch F64 evaluation.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 10,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 8,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Tanh,
        stable_id: "OP-TANH-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::LogicalElementOrder,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "first-party-deterministic-f64-to-f32",
            max_ulp_envelope: Some(2),
            preserves_signed_zero: true,
            canonicalizes_nan: true,
            summary: "Deterministic hyperbolic tangent evaluated in F64 with signed-zero preservation.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 12,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 8,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::MatMul,
        stable_id: "OP-MATMUL-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::MatrixLastTwoDims,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "ordered-f32-or-f64-dot-reduction",
            max_ulp_envelope: None,
            preserves_signed_zero: false,
            canonicalizes_nan: true,
            summary: "Deterministic inner-product reduction over K; bounded by abs/rel tolerance against lab oracles and 0-ULP across scalar vs tiled Rust kernels.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 1,
            work_units_per_mac: 2,
            temp_bytes_per_output_elem: 8,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Reshape,
        stable_id: "OP-RESHAPE-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::PreserveInputDType,
        layout_rule: OperatorLayoutRule::ShapeOrAxisTransform,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "bit-exact-copy",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: true,
            canonicalizes_nan: false,
            summary: "Bit-exact element-count-preserving reshape into materialized contiguous output.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 1,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 0,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Transpose,
        stable_id: "OP-TRANSPOSE-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::PreserveInputDType,
        layout_rule: OperatorLayoutRule::ShapeOrAxisTransform,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "bit-exact-permutation",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: true,
            canonicalizes_nan: false,
            summary: "Bit-exact axis permutation materialized in contiguous row-major output order.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 2,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 0,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Squeeze,
        stable_id: "OP-SQUEEZE-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::PreserveInputDType,
        layout_rule: OperatorLayoutRule::ShapeOrAxisTransform,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "bit-exact-copy",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: true,
            canonicalizes_nan: false,
            summary: "Bit-exact removal of size-1 axes into materialized output.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 1,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 0,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Unsqueeze,
        stable_id: "OP-UNSQUEEZE-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::PreserveInputDType,
        layout_rule: OperatorLayoutRule::ShapeOrAxisTransform,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "bit-exact-copy",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: true,
            canonicalizes_nan: false,
            summary: "Bit-exact insertion of size-1 axes into materialized output.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 1,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 0,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Concat,
        stable_id: "OP-CONCAT-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::PreserveInputDType,
        layout_rule: OperatorLayoutRule::ShapeOrAxisTransform,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "bit-exact-copy",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: true,
            canonicalizes_nan: false,
            summary: "Bit-exact concatenation along an admitted axis into materialized output.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 1,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 0,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Slice,
        stable_id: "OP-SLICE-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::PreserveInputDType,
        layout_rule: OperatorLayoutRule::ShapeOrAxisTransform,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "bit-exact-copy",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: true,
            canonicalizes_nan: false,
            summary: "Bit-exact strided sub-tensor extraction into materialized output.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 2,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 0,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::LayerNorm,
        stable_id: "OP-LAYERNORM-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::AxisReductionOrNorm,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "ordered-f64-stats-to-f32",
            max_ulp_envelope: None,
            preserves_signed_zero: false,
            canonicalizes_nan: true,
            summary: "Two-pass F64 mean and variance normalization with epsilon > 0, rounded to F32; protected higher-precision boundary under quantization.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 8,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 8,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::RMSNorm,
        stable_id: "OP-RMSNORM-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::AxisReductionOrNorm,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "ordered-f64-rms-to-f32",
            max_ulp_envelope: None,
            preserves_signed_zero: false,
            canonicalizes_nan: true,
            summary: "Ordered F64 root-mean-square normalization with epsilon > 0, rounded to F32; protected higher-precision boundary under quantization.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 6,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 8,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Softmax,
        stable_id: "OP-SOFTMAX-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::AxisReductionOrNorm,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "max-shifted-f64-exp-sum-to-f32",
            max_ulp_envelope: None,
            preserves_signed_zero: false,
            canonicalizes_nan: true,
            summary: "Overflow-safe max-shifted F64 exponential normalization along declared axis; protected higher-precision boundary under quantization.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 16,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 8,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Conv2d,
        stable_id: "OP-CONV2D-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::NchwSpatial4D,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "ordered-nchw-f32-dot-reduction",
            max_ulp_envelope: None,
            preserves_signed_zero: false,
            canonicalizes_nan: true,
            summary: "Deterministic NCHW 2D convolution supporting groups, strides, padding, dilation, and optional bias; 0-ULP bit-identical across scalar vs packed-tiled Rust kernels.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 2,
            work_units_per_mac: 2,
            temp_bytes_per_output_elem: 8,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::MaxPool2d,
        stable_id: "OP-MAXPOOL2D-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::NchwSpatial4D,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "exact-f32-window-max",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: true,
            canonicalizes_nan: true,
            summary: "Exact NCHW spatial window maximum with deterministic NaN propagation.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 1,
            work_units_per_mac: 1,
            temp_bytes_per_output_elem: 0,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Embedding,
        stable_id: "OP-EMBEDDING-001",
        minimum_ir_version: ModelIrVersion::V1,
        dtype_rule: OperatorDTypeRule::F32TableWithIntIndices,
        layout_rule: OperatorLayoutRule::TableIndexLookup,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "bit-exact-row-gather",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: true,
            canonicalizes_nan: false,
            summary: "Bounds-checked integer-indexed row gather into materialized F32 output.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 2,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 0,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Sqrt,
        stable_id: "OP-SQRT-001",
        minimum_ir_version: ModelIrVersion::V2,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::LogicalElementOrder,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "ieee754-f32-correctly-rounded-sqrt",
            max_ulp_envelope: Some(0),
            preserves_signed_zero: true,
            canonicalizes_nan: true,
            summary: "Correctly rounded IEEE F32 square root; signed zero and positive infinity preserved; negative finite values, negative infinity and NaN produce canonical F32 NaN.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 8,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 8,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
    OperatorSemantics {
        opcode: OpCode::Erf,
        stable_id: "OP-ERF-001",
        minimum_ir_version: ModelIrVersion::V2,
        dtype_rule: OperatorDTypeRule::F32Only,
        layout_rule: OperatorLayoutRule::LogicalElementOrder,
        alias_policy: OperatorAliasPolicy::MaterializedNoInputAlias,
        numeric: OperatorNumericSemantics {
            rounding: "first-party-bounded-erf-2ulp",
            max_ulp_envelope: Some(2),
            preserves_signed_zero: true,
            canonicalizes_nan: true,
            summary: "First-party bounded deterministic error function, finite F32 envelope at most 2 ULP; odd signed-zero-preserving evaluation, infinities map to signed one and NaN to canonical F32 NaN.",
        },
        resource_formula: OperatorResourceFormula {
            work_units_per_output_elem: 896,
            work_units_per_mac: 0,
            temp_bytes_per_output_elem: 8,
            output_bytes_per_elem: 4,
            cancel_poll_stride: 64,
        },
        reference_owner: SCALAR_REF_OWNER,
    },
];

/// Looks up the typed [`OperatorSemantics`] record for any admitted v1/v2 [`OpCode`].
#[must_use]
pub const fn operator_semantics(op: OpCode) -> &'static OperatorSemantics {
    &OPERATOR_SEMANTICS_V2[op as usize]
}

/// Verifies complete 1:1 alignment between [`OPERATOR_SEMANTICS_V2`] and [`OPERATOR_SPECS_V2`].
///
/// # Errors
/// Returns [`ModelIrError::InvalidAttribute`] if any operator is missing, misordered, or mismatched.
pub fn verify_operator_semantics_completeness() -> Result<(), ModelIrError> {
    if OPERATOR_SEMANTICS_V2.len() != OPERATOR_SPECS_V2.len() {
        return Err(ModelIrError::InvalidAttribute {
            node_id: "operator_semantics".to_owned(),
            attr_name: "count".to_owned(),
            reason: format!(
                "semantics table len {} != operator specs len {}",
                OPERATOR_SEMANTICS_V2.len(),
                OPERATOR_SPECS_V2.len()
            ),
        });
    }
    for (spec, sem) in OPERATOR_SPECS_V2.iter().zip(OPERATOR_SEMANTICS_V2.iter()) {
        if spec.opcode != sem.opcode
            || spec.stable_id != sem.stable_id
            || spec.opcode.minimum_ir_version() != sem.minimum_ir_version
            || sem.resource_formula.cancel_poll_stride == 0
            || sem.resource_formula.output_bytes_per_elem == 0
            || sem.reference_owner.is_empty()
        {
            return Err(ModelIrError::InvalidAttribute {
                node_id: spec.stable_id.to_owned(),
                attr_name: "operator_semantics".to_owned(),
                reason: format!(
                    "semantics mismatch for {} ({:?})",
                    spec.stable_id, spec.opcode
                ),
            });
        }
    }
    Ok(())
}
