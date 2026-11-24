#![forbid(unsafe_code)]
//! Static kernel dispatch decisions and canonical decision-path receipts (FSS-141, `fss-x4a.14.12`).
//!
//! Every node in a canonical `ModelIrGraph` receives an explicit, deterministic dispatch decision
//! naming the exact kernel selected (`OptimizedKernel`, `FusedIntoProducer`, or
//! `ScalarReferenceFallback`), the structured `DispatchReason`, and the canonical step or fusion
//! producer link. No node is silently dropped, no fallback is undocumented, and the complete
//! ordered decision table seals into a domain-separated `decision_path_digest`
//! (`SCHEMA-DOMAIN-KERNEL-DISPATCH-RECEIPT-001`).

use fss_core::{CanonicalEncoder, ContentDigest};
use fss_model_ir::{GraphValidator, ModelIrGraph, OpCode, ProducerId, encode_canonical_model_ir};
use std::collections::BTreeMap;

use super::{KernelBackend, scalar_kernel_generation};
use crate::ExecError;

/// Registered digest domain for static kernel dispatch receipts
/// (`SCHEMA-DOMAIN-KERNEL-DISPATCH-RECEIPT-001`).
pub const KERNEL_DISPATCH_RECEIPT_DOMAIN: &str = "fss.model_kernel_dispatch_receipt.v1";

/// Kernel label recorded for a SiLU consumer node folded into its sole Conv2d producer.
pub const FUSED_SILU_CONSUMER_LABEL: &str = "fused-into-conv2d-silu.v1";

/// Kernel label recorded when an operator runs directly on the scalar reference executor.
pub const SCALAR_REFERENCE_DIRECT_LABEL: &str = "scalar-reference-direct.v1";

/// Coarse dispatch outcome for one canonical graph node.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum DispatchClass {
    /// Node executes through a specialized safe-Rust optimized CPU kernel.
    OptimizedKernel,
    /// Node was statically fused into an earlier producer step (no separate activation buffer).
    FusedIntoProducer,
    /// Node executes through the deterministic scalar reference oracle.
    ScalarReferenceFallback,
}

impl DispatchClass {
    /// Stable canonical tag for serialization and structured logging.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::OptimizedKernel => "optimized_kernel",
            Self::FusedIntoProducer => "fused_into_producer",
            Self::ScalarReferenceFallback => "scalar_reference_fallback",
        }
    }
}

/// Exact static justification explaining why a node received its kernel assignment.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum DispatchReason {
    /// Conv2d constant weights packed into register-tile panels (depthwise, pointwise, or row GEMM).
    PackedConstantWeights,
    /// Conv2d constant weights packed with sole-consumer SiLU activation fused in-register.
    PackedConstantWeightsFusedSilu,
    /// SiLU node statically fused into its sole Conv2d producer step.
    FusedConsumerSilu,
    /// MatMul dispatched to 4x8 tiled broadcast kernel preserving scalar reduction order.
    TiledBatchedMatMul,
    /// Elementwise, pooling, or data-movement node dispatched to specialized optimized kernel.
    DirectOptimizedKernel,
    /// Conv2d fell back to scalar reference because weight or bias operand was not a bound constant.
    NonConstantConvWeights,
    /// Conv2d geometry fell outside packed-kernel preconditions and fell back to scalar reference.
    UnsupportedConvGeometry,
    /// Binary operator arity fell outside the 2-input optimized fast path.
    UnsupportedBinaryArity,
    /// MaxPool2d geometry fell outside the direct pooling kernel preconditions.
    UnsupportedPoolGeometry,
    /// MatMul shape (rank < 2 or zero-sized axis) fell back to scalar reference.
    UnsupportedMatMulGeometry,
    /// Slice/Transpose/Concat geometry fell outside the strided-run/block layout kernel.
    UnsupportedLayoutGeometry,
    /// Operator family is intentionally served by the scalar reference oracle.
    ReferenceOnlyOperator,
    /// Caller explicitly selected `KernelBackend::ScalarReference` for the entire graph.
    ExplicitScalarBackend,
}

impl DispatchReason {
    /// Stable canonical identifier recorded in receipts and structured logs.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::PackedConstantWeights => "packed_constant_weights",
            Self::PackedConstantWeightsFusedSilu => "packed_constant_weights_fused_silu",
            Self::FusedConsumerSilu => "fused_consumer_silu",
            Self::TiledBatchedMatMul => "tiled_batched_matmul",
            Self::DirectOptimizedKernel => "direct_optimized_kernel",
            Self::NonConstantConvWeights => "non_constant_conv_weights",
            Self::UnsupportedConvGeometry => "unsupported_conv_geometry",
            Self::UnsupportedBinaryArity => "unsupported_binary_arity",
            Self::UnsupportedPoolGeometry => "unsupported_pool_geometry",
            Self::UnsupportedMatMulGeometry => "unsupported_matmul_geometry",
            Self::UnsupportedLayoutGeometry => "unsupported_layout_geometry",
            Self::ReferenceOnlyOperator => "reference_only_operator",
            Self::ExplicitScalarBackend => "explicit_scalar_backend",
        }
    }
}

/// Static dispatch decision recorded for one node in canonical topological order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeDispatchDecision {
    /// Zero-based index of this node in the graph's canonical topological order.
    pub node_index: usize,
    /// Stable node identifier from the `ModelIrGraph`.
    pub node_id: String,
    /// Frozen operator code.
    pub op: OpCode,
    /// Executed step index (`None` if statically fused into a producer step).
    pub step_index: Option<usize>,
    /// Producer node ID if this node was statically fused into an earlier step.
    pub fused_into_node_id: Option<String>,
    /// Stable label of the exact selected kernel or fusion disposition.
    pub selected_kernel: &'static str,
    /// Coarse dispatch outcome (optimized, fused, or scalar fallback).
    pub dispatch_class: DispatchClass,
    /// Exact static justification for the kernel selection or fallback.
    pub reason: DispatchReason,
}

/// Complete, immutable static dispatch and decision-path receipt for a prepared model graph.
///
/// Binds every canonical graph node to its exact kernel selection and seals the complete table
/// under [`KERNEL_DISPATCH_RECEIPT_DOMAIN`]. Grants no model activation or effect authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StaticDispatchReceipt {
    backend: KernelBackend,
    kernel_generation: ContentDigest,
    graph_digest: ContentDigest,
    plan_digest: ContentDigest,
    decisions: Vec<NodeDispatchDecision>,
    optimized_node_count: usize,
    fused_node_count: usize,
    fallback_node_count: usize,
    decision_path_digest: ContentDigest,
}

impl StaticDispatchReceipt {
    /// Seal a verified decision table emitted during graph preparation.
    #[must_use]
    pub(super) fn seal(
        backend: KernelBackend,
        kernel_generation: ContentDigest,
        graph_digest: ContentDigest,
        plan_digest: ContentDigest,
        decisions: Vec<NodeDispatchDecision>,
    ) -> Self {
        let mut optimized_node_count = 0_usize;
        let mut fused_node_count = 0_usize;
        let mut fallback_node_count = 0_usize;
        for d in &decisions {
            match d.dispatch_class {
                DispatchClass::OptimizedKernel => optimized_node_count += 1,
                DispatchClass::FusedIntoProducer => fused_node_count += 1,
                DispatchClass::ScalarReferenceFallback => fallback_node_count += 1,
            }
        }
        let decision_path_digest = compute_decision_path_digest(
            backend,
            kernel_generation,
            graph_digest,
            plan_digest,
            &decisions,
            optimized_node_count,
            fused_node_count,
            fallback_node_count,
        );
        Self {
            backend,
            kernel_generation,
            graph_digest,
            plan_digest,
            decisions,
            optimized_node_count,
            fused_node_count,
            fallback_node_count,
            decision_path_digest,
        }
    }

    /// Build the canonical static dispatch receipt for a pure `KernelBackend::ScalarReference`
    /// execution of `graph` (every canonical node recorded as `ExplicitScalarBackend`).
    pub fn for_scalar_reference(graph: &ModelIrGraph) -> Result<Self, ExecError> {
        if !graph.version().is_supported() {
            return Err(ExecError::UnsupportedVersion {
                expected: 2,
                actual: graph.version().as_u32(),
            });
        }
        GraphValidator::validate(graph).map_err(ExecError::Ir)?;
        let mut producer_map = BTreeMap::new();
        for input in graph.inputs() {
            producer_map.insert(input.name(), ProducerId::GraphInput);
        }
        for node in graph.nodes() {
            for out_name in node.outputs() {
                producer_map.insert(out_name.as_str(), ProducerId::Node(node.id()));
            }
        }
        let sorted =
            GraphValidator::topological_sort(graph, &producer_map).map_err(ExecError::Ir)?;
        let graph_digest =
            ContentDigest::sha256(&encode_canonical_model_ir(graph).map_err(ExecError::Ir)?);
        let kernel_generation = scalar_kernel_generation();
        let decisions = sorted
            .iter()
            .enumerate()
            .map(|(idx, node)| NodeDispatchDecision {
                node_index: idx,
                node_id: node.id().to_owned(),
                op: node.op(),
                step_index: Some(idx),
                fused_into_node_id: None,
                selected_kernel: SCALAR_REFERENCE_DIRECT_LABEL,
                dispatch_class: DispatchClass::ScalarReferenceFallback,
                reason: DispatchReason::ExplicitScalarBackend,
            })
            .collect();
        Ok(Self::seal(
            KernelBackend::ScalarReference,
            kernel_generation,
            graph_digest,
            graph_digest,
            decisions,
        ))
    }

    /// Independently verify 1:1 coverage of every canonical node in `graph`, count conservation,
    /// and exact recomputation of [`Self::decision_path_digest`].
    pub fn verify_against_graph(&self, graph: &ModelIrGraph) -> Result<(), ExecError> {
        GraphValidator::validate(graph).map_err(ExecError::Ir)?;
        let graph_digest =
            ContentDigest::sha256(&encode_canonical_model_ir(graph).map_err(ExecError::Ir)?);
        if self.graph_digest != graph_digest {
            return Err(super::mismatch(
                "dispatch_receipt",
                KERNEL_DISPATCH_RECEIPT_DOMAIN,
                "graph digest mismatch",
            ));
        }
        let mut producer_map = BTreeMap::new();
        for input in graph.inputs() {
            producer_map.insert(input.name(), ProducerId::GraphInput);
        }
        for node in graph.nodes() {
            for out_name in node.outputs() {
                producer_map.insert(out_name.as_str(), ProducerId::Node(node.id()));
            }
        }
        let sorted =
            GraphValidator::topological_sort(graph, &producer_map).map_err(ExecError::Ir)?;
        if self.decisions.len() != sorted.len() {
            return Err(super::mismatch(
                "dispatch_receipt",
                KERNEL_DISPATCH_RECEIPT_DOMAIN,
                "decision count does not match canonical node count",
            ));
        }
        let mut opt = 0_usize;
        let mut fused = 0_usize;
        let mut fallback = 0_usize;
        for (idx, (decision, node)) in self.decisions.iter().zip(sorted.iter()).enumerate() {
            if decision.node_index != idx
                || decision.node_id != node.id()
                || decision.op != node.op()
            {
                return Err(super::mismatch(
                    node.id(),
                    KERNEL_DISPATCH_RECEIPT_DOMAIN,
                    "node decision does not match canonical topology",
                ));
            }
            match decision.dispatch_class {
                DispatchClass::OptimizedKernel => {
                    if decision.step_index.is_none() || decision.fused_into_node_id.is_some() {
                        return Err(super::mismatch(
                            node.id(),
                            KERNEL_DISPATCH_RECEIPT_DOMAIN,
                            "optimized decision must carry step_index and no fused producer",
                        ));
                    }
                    opt += 1;
                }
                DispatchClass::FusedIntoProducer => {
                    if decision.step_index.is_some() || decision.fused_into_node_id.is_none() {
                        return Err(super::mismatch(
                            node.id(),
                            KERNEL_DISPATCH_RECEIPT_DOMAIN,
                            "fused decision must name producer and have no independent step",
                        ));
                    }
                    fused += 1;
                }
                DispatchClass::ScalarReferenceFallback => {
                    if decision.step_index.is_none() || decision.fused_into_node_id.is_some() {
                        return Err(super::mismatch(
                            node.id(),
                            KERNEL_DISPATCH_RECEIPT_DOMAIN,
                            "fallback decision must carry step_index and no fused producer",
                        ));
                    }
                    fallback += 1;
                }
            }
        }
        if opt != self.optimized_node_count
            || fused != self.fused_node_count
            || fallback != self.fallback_node_count
            || opt + fused + fallback != sorted.len()
        {
            return Err(super::mismatch(
                "dispatch_receipt",
                KERNEL_DISPATCH_RECEIPT_DOMAIN,
                "dispatch class counts do not sum to canonical node count",
            ));
        }
        let expected = compute_decision_path_digest(
            self.backend,
            self.kernel_generation,
            self.graph_digest,
            self.plan_digest,
            &self.decisions,
            self.optimized_node_count,
            self.fused_node_count,
            self.fallback_node_count,
        );
        if expected != self.decision_path_digest {
            return Err(super::mismatch(
                "dispatch_receipt",
                KERNEL_DISPATCH_RECEIPT_DOMAIN,
                "decision path digest mismatch",
            ));
        }
        Ok(())
    }

    /// Selected kernel backend (`OptimizedCpuV1` or `ScalarReference`).
    #[must_use]
    pub const fn backend(&self) -> KernelBackend {
        self.backend
    }

    /// Kernel implementation generation digest bound into this receipt.
    #[must_use]
    pub const fn kernel_generation(&self) -> ContentDigest {
        self.kernel_generation
    }

    /// Canonical Model IR graph digest bound into this receipt.
    #[must_use]
    pub const fn graph_digest(&self) -> ContentDigest {
        self.graph_digest
    }

    /// Prepared execution plan digest (or graph digest for direct scalar reference).
    #[must_use]
    pub const fn plan_digest(&self) -> ContentDigest {
        self.plan_digest
    }

    /// Complete per-node static dispatch decisions in canonical topological order.
    #[must_use]
    pub fn decisions(&self) -> &[NodeDispatchDecision] {
        &self.decisions
    }

    /// Count of canonical nodes assigned to specialized optimized CPU kernels.
    #[must_use]
    pub const fn optimized_node_count(&self) -> usize {
        self.optimized_node_count
    }

    /// Count of canonical nodes statically fused into an earlier producer step.
    #[must_use]
    pub const fn fused_node_count(&self) -> usize {
        self.fused_node_count
    }

    /// Count of canonical nodes delegated to the scalar reference oracle.
    #[must_use]
    pub const fn fallback_node_count(&self) -> usize {
        self.fallback_node_count
    }

    /// Domain-separated digest over the complete static dispatch decision path.
    #[must_use]
    pub const fn decision_path_digest(&self) -> ContentDigest {
        self.decision_path_digest
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_decision_path_digest(
    backend: KernelBackend,
    kernel_generation: ContentDigest,
    graph_digest: ContentDigest,
    plan_digest: ContentDigest,
    decisions: &[NodeDispatchDecision],
    optimized_node_count: usize,
    fused_node_count: usize,
    fallback_node_count: usize,
) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(KERNEL_DISPATCH_RECEIPT_DOMAIN);
    e.text(backend.stable_id());
    e.digest(kernel_generation);
    e.digest(graph_digest);
    e.digest(plan_digest);
    e.u64(optimized_node_count as u64);
    e.u64(fused_node_count as u64);
    e.u64(fallback_node_count as u64);
    e.u64(decisions.len() as u64);
    for d in decisions {
        e.u64(d.node_index as u64);
        e.text(&d.node_id);
        e.text(d.op.stable_id());
        match d.step_index {
            Some(step) => {
                e.u8(1);
                e.u64(step as u64);
            }
            None => e.u8(0),
        }
        match &d.fused_into_node_id {
            Some(producer) => {
                e.u8(1);
                e.text(producer);
            }
            None => e.u8(0),
        }
        e.text(d.selected_kernel);
        e.text(d.dispatch_class.stable_id());
        e.text(d.reason.stable_id());
    }
    ContentDigest::sha256(&e.finish())
}
