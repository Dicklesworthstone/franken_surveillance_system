#![cfg_attr(not(test), deny(clippy::unreachable))]
#![feature(portable_simd)]
//! Deterministic, frozen Model Operator Intermediate Representation (IR) v1 and v2.
//!
//! Part of the Franken Surveillance System (FSS) pure-Rust model pipeline.
//! Enforces a closed, stable operator set, typed attributes, checked dtype/shape
//! inference over `fss-tensor` types, cycle-free DAG validation, and deterministic
//! canonical encoding under each version's registered digest domain.

#![forbid(unsafe_code)]

extern crate alloc;

pub mod accelerator;
pub mod attribute;
pub mod canonical;
/// Shadow/canary/promotion/rollback Decision Cards for immutable model generations (FSS-148).
pub mod decision_card;
pub mod decode;
/// First pure-Rust detector/segmenter candidate integration contract (FSS-076).
pub mod detector_segmenter;
/// Pure-Rust lab differential conformance verifier and 4-class oracle classifier (FSS-144/145).
pub mod differential;
pub mod error;
pub mod graph;
/// Model invocation/receipt protocol (FSS-072).
pub mod invocation;
/// Model qualification, shadow evaluation, authorized activation, and rollback (FSS-074).
pub mod lifecycle;
pub mod memory;
pub mod node;
/// Bounded offline ONNX conversion; no external execution, downloads or model activation.
pub mod onnx;
pub mod op;
/// Bounded, evidence-localized pure-Rust open-vocabulary verification lane (FSS-079).
pub mod open_vocab_verifier;
/// Open-set novelty escalation without threat laundering (OPENSET-NOVELTY-001).
pub mod openset_novelty;
/// Machine-readable operator dtype/layout/alias/numeric semantics and checked resource formulas (`MODEL-OPERATOR-001`).
pub mod op_semantics;
/// Held-out perception cascade evaluation harness (`FSS-080` / `WP-090`).
pub mod perception_eval_harness;
pub mod port;
/// Quantized model generations, pure-Rust weight packing/MatMul, and calibration receipts (FSS-146).
pub mod quantization;
/// Model invocation quotas and memory-pressure admission (FSS-073).
pub mod quotas;
/// CPU thermal/pressure-aware model scheduler with hard floors (FSS-150).
pub mod scheduler;
/// Deterministic alignment-aware scratch arena & buffer-reuse planner (FSS-140).
pub mod scratch_planner;
pub mod shape_inference;
/// First pure-Rust multi-object tracker candidate integration contract (FSS-077).
pub mod tracker_candidate;
pub mod validator;

pub use attribute::{AttrValue, AttributeMap};
pub use canonical::{
    MODEL_IR_DIGEST_DOMAIN, MODEL_IR_DIGEST_DOMAIN_V2, compute_model_ir_digest,
    encode_canonical_attr_value, encode_canonical_model_ir, model_ir_digest_domain,
};
pub use decision_card::{
    CANARY_EVIDENCE_DOMAIN, CanaryDisposition, CanaryEvidence, CanaryRollbackThresholds,
    ClampedModelOption, DominatedModelOption, MAX_CANARY_TRAFFIC_PPM,
    MAX_MODEL_CARD_INVALIDATORS, MAX_MODEL_CARD_OPTIONS, MAX_MODEL_CARD_TEXT_BYTES,
    MAX_MODEL_CARD_WIRE_BYTES, MODEL_CARD_MAGIC, MODEL_CARD_VERSION,
    MODEL_DECISION_CARD_DOMAIN, MODEL_DECISION_CARD_FAMILY_ID,
    MODEL_DECISION_CARD_SAFE_FALLBACK, ModelCardError, ModelCardGuidance, ModelDecisionCard,
    ModelDecisionCardBuilder, ModelDecisionContext, ModelFrontierOption, ModelObjectiveVector,
    ModelRolloutCandidate, ModelRolloutPhase, evaluate_canary_health,
};
pub use decode::{
    MAX_MODEL_IR_BYTES, MAX_MODEL_IR_ITEMS, MAX_MODEL_IR_TEXT_BYTES, ModelIrDecodeError,
    decode_canonical_model_ir,
};
pub use differential::{
    CampaignVerdict, CaseOutcome, ClassificationSubReason, CpuKernelClass,
    DifferentialCampaignReceipt, DifferentialCaseResult, DifferentialCaseSpec, DifferentialError,
    ForensicDivergence, MAX_DIFF_TEXT_BYTES, MAX_FIXTURE_ELEMENTS, MODEL_DIFF_HARNESS_DOMAIN,
    MODEL_ORACLE_CLASSIFICATION_DOMAIN, NumericTolerance, OPERATOR_ORACLE_FIXTURE_HEADER,
    OracleClassification, OracleEngineKind, OracleTupleIdentity, SealedOperatorFixtureCase,
    SealedOperatorOracleFixture, TAINTED_LABORATORY_OUTPUT_MARKER, TaintedLaboratoryOutput,
    classify_differential_case, f32_ulp_distance, parse_operator_oracle_fixture,
    verify_cpu_kernel_interchangeability,
};
pub use error::ModelIrError;
pub use graph::{ModelIrGraph, ModelIrGraphBuilder, ModelIrVersion, UnsupportedVersion};
pub use memory::{
    ARENA_SLOT_PLAN_DOMAIN, ArenaFallbackReason, ArenaPlanConfig, ArenaPlanError,
    ArenaPlanResolution, ArenaSlot, ArenaSlotPlan, BufferClass, DEFAULT_ARENA_ALIGNMENT_BYTES,
    MAX_ARENA_ALIGNMENT_BYTES, MAX_FRAGMENTATION_BPS, MemoryClassBreakdown, MemoryPlan,
    MemoryPlanError, MemoryPlanLimits, MemoryStep, SizeBinningPolicy, SlotAssignment,
    TensorLifetime,
};
pub use node::GraphNode;
pub use onnx::{
    ImportedOnnx, OnnxArtifacts, OnnxChannelOrder, OnnxDflHeadDecode, OnnxDflPyramidDecode,
    OnnxDflPyramidLayout, OnnxDflPyramidLevel, OnnxError, OnnxExportLimits, OnnxHeadLayout,
    OnnxImageTransform, OnnxLimits, OnnxSplitHeadAssembly, assemble_onnx_softmax_split_head,
    assemble_onnx_split_head, decode_onnx_dfl_head, decode_onnx_dfl_pyramid, export_onnx_artifacts,
    import_onnx, onnx_importer_identity, transform_onnx_image,
};
pub use op::{
    AttributeSpec, AttributeType, OPERATOR_BASELINE_IDS, OPERATOR_SPECS, OPERATOR_SPECS_V2,
    OPERATOR_TABLE_DIGEST_DOMAIN, OPERATOR_TABLE_DIGEST_DOMAIN_V2, OPERATOR_TABLE_FREEZE_DIGEST,
    OPERATOR_TABLE_FREEZE_DIGEST_V2, OPERATOR_TOMBSTONES, OpCode, OperatorSpec,
    compute_operator_table_digest, compute_operator_table_digest_for_version,
    operator_specs_for_version, verify_operator_baseline, verify_operator_table_digest,
    verify_operator_table_frozen, verify_operator_table_frozen_for_version,
};
pub use op_semantics::{
    OPERATOR_SEMANTICS_V2, OperatorAliasPolicy, OperatorDTypeRule, OperatorLayoutRule,
    OperatorNumericSemantics, OperatorResourceEstimate, OperatorResourceFormula, OperatorSemantics,
    operator_semantics, verify_operator_semantics_completeness,
};
pub use port::TensorPort;
pub use quantization::{
    AccumulatorDType, MAX_QUANT_LABEL_BYTES, MODEL_QUANT_CALIBRATION_DOMAIN,
    MODEL_QUANT_GENERATION_DOMAIN, PACKED_QUANT_FORMAT_VERSION_V1, QUANT_PPM_SCALE,
    QuantActivationDecision, QuantError, QuantQualityGate, QuantQualityMetrics, QuantScheme,
    QuantizationCalibrationReceipt, QuantizedModelGeneration, QuantizedWeightTensor,
    SaturationPolicy, assert_same_score_space, quantized_matmul_f32_weight_only,
};
pub use scheduler::{
    BackendRoute, DegradationReason, DispatchedBatch, HardFloorPolicy, HostPressureSnapshot,
    JobPriorityClass, JobState, MAX_JOB_ID_BYTES, MAX_PRIVACY_CLASS_BYTES,
    MAX_RETAINED_JOB_RECORDS, MAX_SCHEDULER_BATCH_SIZE, MAX_SCHEDULER_QUEUE_DEPTH,
    MAX_SCHEDULER_REASON_BYTES, MAX_SCHEDULER_THREADS, MODEL_SCHEDULER_RECEIPT_DOMAIN,
    ModelJobSpec, ModelScheduler, RecoveryGuidance, SchedulerDecisionReceipt, SchedulerError,
    TelemetryHealth, TerminalOutcome, ThermalBand, ThermalThresholds,
};
pub use scratch_planner::{
    DEFAULT_SCRATCH_ALIGNMENT, MAX_SCRATCH_ALIGNMENT, MAX_SCRATCH_ARENA_BYTES,
    MAX_SCRATCH_PLAN_WIRE_BYTES, SCRATCH_ARENA_PLAN_DOMAIN, SCRATCH_PLAN_WIRE_MAGIC,
    SCRATCH_PLAN_WIRE_VERSION, ScratchArenaPlan, ScratchPlanBudget, ScratchPlanError,
    ScratchPlanGuidance, ScratchSlotAssignment,
};
pub use shape_inference::{broadcast_shapes, infer_operator_outputs};
pub use validator::{GraphValidator, ProducerId, order_independent_num_elements};
