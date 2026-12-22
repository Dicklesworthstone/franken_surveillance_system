#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Safe `core::simd` (`#![forbid(unsafe_code)]`) INT8 & Group-INT4 quantized graph executor with
//! E-Graph `Focus2x2` fusion, region-owned persistent morsel pool, spatial column-tile
//! partitioning, zero-allocation steady-state scratch arena, and automatic fail-safe fallback to
//! [`crate::ScalarExecutor`] (`RC-20`).
//!
//! Register-blocked at `Q_MR = 4, Q_NR = 8` (`Simd<f32, 8>`, `Simd<i16, 8> -> Simd<i32, 8>`) so
//! accumulators fit cleanly in registers with zero spills on SSE2 (8/16 XMM), AVX2+FMA (4/16 YMM),
//! and ARM64 NEON (8/32 V-regs). Wires [`fss_model_ir::quantization::QuantizedWeightTensor`]
//! directly into full-graph CPU execution under distinct immutable generation identities
//! (`MODEL-INV-006`).

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Range;
use std::simd::cmp::SimdPartialOrd;
use std::simd::num::{SimdFloat, SimdInt};
#[cfg(target_feature = "fma")]
use std::simd::StdFloat;
use std::simd::{Select, Simd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use fss_core::{CanonicalEncoder, ContentDigest};
use fss_runtime::asupersync_ops::{ScopedWorkerGroup, WorkerGroupBounds};
use fss_model_ir::quantization::{QuantError, QuantizedWeightTensor};
use fss_model_ir::{
    GraphNode, GraphValidator, ModelIrGraph, OpCode, ProducerId, TensorPort,
    encode_canonical_model_ir, infer_operator_outputs,
};
use fss_tensor::Tensor;

use super::egraph_fusion::{
    Focus2x2Match, FusionRewriteReceipt, analyze_egraph_fusions, run_focus_2x2,
};
use super::layout::{Concat, Gather};
use super::pointwise::{BinaryOp, Broadcast, Pool};
use super::{ExecThreads, ScalarExecCx};
use crate::scalar_executor::compute_node_macs;
use crate::{ExecBudget, ExecError, ExecOutcome, ScalarExecutor};

const Q_MR: usize = 4;
const Q_NR: usize = 8;
const QUANT_SIMD_PLAN_TAG: &str = "fss-internal-quant-simd-plan-v1";
const MIN_QUANT_WORK_PER_THREAD: u64 = 1 << 20;
const WORKER_SPIN_TICKS: u32 = 128;

/// Quantized execution mode selecting immutable packed weight format and microkernel family.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum QuantExecMode {
    /// Per-channel symmetric INT8 (`[-127, 127]`, paired-tap `Simd<i16, 8> -> Simd<i32, 8>`
    /// GEMM) on dense/pointwise Conv2d + `Simd<f32, 8>` depthwise Conv2d + fast `Simd<f32, 8>`
    /// minimax SiLU.
    SymmetricInt8PerChannel,
    /// Group-wise signed 4-bit weight-only (`[-8, 7]`, 2 weights/byte packed nibbles on hidden
    /// body layers where `taps >= group_size && c_out >= 16`, with per-channel Symmetric INT8 on
    /// narrow stem/head boundary layers to prevent cross-channel scale collapse) + `Simd<f32, 8>`
    /// GEMM/depthwise/SiLU.
    GroupWiseInt4WeightOnly {
        /// Group size (`32`, `64`, or `128`).
        group_size: usize,
    },
    /// Full F32 weights with `Simd<f32, 8>` FMA GEMM + fast `Simd<f32, 8>` minimax SiLU +
    /// E-Graph `Focus2x2` fusion + persistent spatial-tiled morsel pool.
    FastF32Simd,
}

impl QuantExecMode {
    /// Stable canonical machine name.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::SymmetricInt8PerChannel => "quant-simd-int8-per-channel.v1",
            Self::GroupWiseInt4WeightOnly { .. } => "quant-simd-int4-groupwise.v1",
            Self::FastF32Simd => "fast-f32-simd.v1",
        }
    }
}

/// Typed reason an execution fell back automatically to [`ScalarExecutor`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuantFallbackReason {
    /// Non-finite (`NaN`/`Inf`) value detected in runtime inputs before quantized execution.
    NonFiniteInputActivation,
    /// Quantized packed weight or per-channel scale SHA-256 checksum mismatch detected.
    CorruptQuantizedChecksum,
    /// Non-finite (`NaN`/`Inf`) value detected in quantized output tensors.
    NonFiniteOutputActivation,
    /// Persistent morsel worker pool encountered a scheduling or worker panic fault.
    WorkerPoolFault,
}

impl QuantFallbackReason {
    /// Stable canonical machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NonFiniteInputActivation => "non_finite_input_activation",
            Self::CorruptQuantizedChecksum => "corrupt_quantized_checksum",
            Self::NonFiniteOutputActivation => "non_finite_output_activation",
            Self::WorkerPoolFault => "worker_pool_fault",
        }
    }
}

/// Telemetry & result emitted by [`OptimizedQuantGraph::run_with_scalar_fallback`].
#[derive(Clone, Debug)]
pub struct QuantExecOutcome {
    /// Execution outputs (from quantized SIMD path or automatic `ScalarExecutor` fallback).
    pub outcome: ExecOutcome,
    /// Kernel mode requested.
    pub mode: QuantExecMode,
    /// Immutable quantized kernel generation digest (distinct from F32 scalar/optimized).
    pub quantized_generation_digest: ContentDigest,
    /// Whether automatic fail-safe fallback to `ScalarExecutor` was triggered.
    pub fallback_triggered: bool,
    /// Exact fallback trigger reason when `fallback_triggered == true`.
    pub fallback_reason: Option<QuantFallbackReason>,
    /// Number of heap-capacity reallocations performed on activation slots during this run
    /// (`0` in steady state when reusing a warmed [`QuantScratchArena`]).
    pub steady_state_slot_reallocations: usize,
    /// Thread count used.
    pub threads_used: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ActKind {
    None,
    Silu,
    Relu,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Taps {
    lo: usize,
    hi: usize,
}

#[derive(Clone, Debug)]
enum QuantWeightStorage {
    /// Pre-packed `[groups][co_blocks][taps][Q_MR]` signed `i8` + per-channel `scales_w` +
    /// owning `QuantizedWeightTensor` + SHA-256 and zero-alloc 64-bit runtime checksums.
    Int8 {
        packed_i8: Vec<i8>,
        packed_digest: ContentDigest,
        packed_fast_tag: u64,
        scales_w: Vec<f32>,
        scales_digest: ContentDigest,
        scales_fast_tag: u64,
        source_quant: QuantizedWeightTensor,
    },
    /// True 4-bit nibble-packed `[groups][co_blocks][taps][2]` (2 signed nibbles per byte,
    /// `[-8, 7]`) + per-group `group_scales` + power-of-two shift + SHA-256 and zero-alloc
    /// 64-bit runtime checksums.
    Int4 {
        packed_nibble_pairs: Vec<u8>,
        packed_digest: ContentDigest,
        packed_fast_tag: u64,
        group_scales: Vec<f32>,
        scales_digest: ContentDigest,
        scales_fast_tag: u64,
        group_size: usize,
        group_shift: Option<u32>,
        source_quant: QuantizedWeightTensor,
    },
    /// F32 packed `[groups][co_blocks][taps][Q_MR]` (used for depthwise 3x3 & `FastF32Simd`).
    F32 { packed_f32: Vec<f32> },
}

#[derive(Clone, Debug)]
struct PreparedQuantConv {
    batch: usize,
    c_in: usize,
    h_in: usize,
    w_in: usize,
    c_out: usize,
    h_out: usize,
    w_out: usize,
    k_h: usize,
    k_w: usize,
    stride_h: usize,
    stride_w: usize,
    dilation_h: usize,
    dilation_w: usize,
    pad_top: usize,
    pad_left: usize,
    groups: usize,
    cpg_in: usize,
    cpg_out: usize,
    depthwise: bool,
    pointwise: bool,
    co_blocks: usize,
    taps: usize,
    rows: Vec<Taps>,
    cols: Vec<Taps>,
    interior: Taps,
    bias: Vec<f32>,
    act: ActKind,
    weights: QuantWeightStorage,
}

impl PreparedQuantConv {
    fn verify_checksum(&self) -> Result<(), QuantError> {
        match &self.weights {
            QuantWeightStorage::Int8 {
                packed_i8,
                packed_digest,
                packed_fast_tag,
                scales_w,
                scales_digest,
                scales_fast_tag,
                source_quant,
            } => {
                source_quant.verify_integrity()?;
                if fast_tag_i8(packed_i8) != *packed_fast_tag {
                    return Err(QuantError::IntegrityFailed(
                        "packed INT8 weight panel fast checksum mismatch".to_owned(),
                    ));
                }
                let raw_bytes: Vec<u8> = packed_i8.iter().map(|&v| v as u8).collect();
                if ContentDigest::sha256(&raw_bytes) != *packed_digest {
                    return Err(QuantError::IntegrityFailed(
                        "packed INT8 weight panel digest mismatch".to_owned(),
                    ));
                }
                if fast_tag_f32_finite_pos(scales_w) != Some(*scales_fast_tag)
                    || digest_f32_slice(scales_w) != *scales_digest
                {
                    return Err(QuantError::IntegrityFailed(
                        "INT8 per-channel scale digest/finiteness mismatch".to_owned(),
                    ));
                }
                Ok(())
            }
            QuantWeightStorage::Int4 {
                packed_nibble_pairs,
                packed_digest,
                packed_fast_tag,
                group_scales,
                scales_digest,
                scales_fast_tag,
                source_quant,
                ..
            } => {
                source_quant.verify_integrity()?;
                if fast_tag_bytes(packed_nibble_pairs) != *packed_fast_tag
                    || ContentDigest::sha256(packed_nibble_pairs) != *packed_digest
                {
                    return Err(QuantError::IntegrityFailed(
                        "packed INT4 nibble panel digest mismatch".to_owned(),
                    ));
                }
                if fast_tag_f32_finite_pos(group_scales) != Some(*scales_fast_tag)
                    || digest_f32_slice(group_scales) != *scales_digest
                {
                    return Err(QuantError::IntegrityFailed(
                        "INT4 group scale digest/finiteness mismatch".to_owned(),
                    ));
                }
                Ok(())
            }
            QuantWeightStorage::F32 { .. } => Ok(()),
        }
    }

    /// Zero-allocation per-frame runtime integrity check (`~0.04 ms` for whole YOLOX-Nano) that
    /// deterministically detects any bit-flip or non-finite/non-positive corruption in packed
    /// weights or per-channel/group scales without allocating or thrashing L2 with SHA-256.
    fn verify_fast_runtime_checksum(&self) -> Result<(), QuantError> {
        match &self.weights {
            QuantWeightStorage::Int8 {
                packed_i8,
                packed_fast_tag,
                scales_w,
                scales_fast_tag,
                ..
            } => {
                if fast_tag_f32_finite_pos(scales_w) != Some(*scales_fast_tag)
                    || fast_tag_i8(packed_i8) != *packed_fast_tag
                {
                    return Err(QuantError::IntegrityFailed(
                        "INT8 runtime checksum/finiteness mismatch".to_owned(),
                    ));
                }
                Ok(())
            }
            QuantWeightStorage::Int4 {
                packed_nibble_pairs,
                packed_fast_tag,
                group_scales,
                scales_fast_tag,
                ..
            } => {
                if fast_tag_f32_finite_pos(group_scales) != Some(*scales_fast_tag)
                    || fast_tag_bytes(packed_nibble_pairs) != *packed_fast_tag
                {
                    return Err(QuantError::IntegrityFailed(
                        "INT4 runtime checksum/finiteness mismatch".to_owned(),
                    ));
                }
                Ok(())
            }
            QuantWeightStorage::F32 { .. } => Ok(()),
        }
    }

    fn resident_bytes(&self) -> usize {
        let w = match &self.weights {
            QuantWeightStorage::Int8 {
                packed_i8,
                scales_w,
                ..
            } => packed_i8.len() + scales_w.len() * 4,
            QuantWeightStorage::Int4 {
                packed_nibble_pairs,
                group_scales,
                ..
            } => packed_nibble_pairs.len() + group_scales.len() * 4,
            QuantWeightStorage::F32 { packed_f32 } => packed_f32.len() * 4,
        };
        w + self.bias.len() * 4
    }

    fn output_len(&self) -> usize {
        self.batch * self.c_out * self.h_out * self.w_out
    }

    fn work(&self) -> u64 {
        let taps = if self.depthwise {
            self.k_h * self.k_w
        } else {
            self.taps
        };
        (self.output_len() as u64).saturating_mul(taps as u64 + 4)
    }

    #[allow(clippy::too_many_arguments)]
    fn pack_int8(
        node_id: &str,
        w_name: &str,
        w_dims: &[usize],
        weights: &[f32],
        groups: usize,
        co_blocks: usize,
        cpg_out: usize,
        taps_per_group: usize,
    ) -> Result<QuantWeightStorage, ExecError> {
        let qwt = QuantizedWeightTensor::calibrate_symmetric_i8_per_channel(
            w_name,
            w_dims.to_vec(),
            0,
            weights,
        )
        .map_err(|err| ExecError::ShapeMismatch {
            node_id: node_id.to_owned(),
            op_id: "OP-CONV2D-001",
            reason: format!("INT8 quantization failed: {err}"),
        })?;
        let scales_w: Vec<f32> = qwt
            .scales_f32_bits
            .iter()
            .copied()
            .map(f32::from_bits)
            .collect();
        let mut packed_i8 = vec![0_i8; groups * co_blocks * taps_per_group * Q_MR];
        for g in 0..groups {
            for block in 0..co_blocks {
                for i in 0..Q_MR {
                    let co_g = block * Q_MR + i;
                    if co_g >= cpg_out {
                        continue;
                    }
                    let co = g * cpg_out + co_g;
                    let base = ((g * co_blocks + block) * taps_per_group) * Q_MR;
                    for tap in 0..taps_per_group {
                        packed_i8[base + tap * Q_MR + i] =
                            qwt.packed_bytes[co * taps_per_group + tap] as i8;
                    }
                }
            }
        }
        let raw: Vec<u8> = packed_i8.iter().map(|&v| v as u8).collect();
        let packed_digest = ContentDigest::sha256(&raw);
        let packed_fast_tag = fast_tag_i8(&packed_i8);
        let scales_digest = digest_f32_slice(&scales_w);
        let scales_fast_tag =
            fast_tag_f32_finite_pos(&scales_w).ok_or_else(|| ExecError::ShapeMismatch {
                node_id: node_id.to_owned(),
                op_id: "OP-CONV2D-001",
                reason: "INT8 scale is non-finite or non-positive".to_owned(),
            })?;
        Ok(QuantWeightStorage::Int8 {
            packed_i8,
            packed_digest,
            packed_fast_tag,
            scales_w,
            scales_digest,
            scales_fast_tag,
            source_quant: qwt,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare(
        node: &GraphNode,
        x: &TensorPort,
        weights: (&TensorPort, &[f32]),
        bias: Option<&[f32]>,
        out: &TensorPort,
        mode: QuantExecMode,
        is_head_or_stem_boundary: bool,
    ) -> Result<Option<Self>, ExecError> {
        let strides = attr_list(node, "strides", &[1, 1])?;
        let padding = attr_list(node, "padding", &[0, 0, 0, 0])?;
        let dilations = attr_list(node, "dilations", &[1, 1])?;
        let groups = match node.attributes().get("groups") {
            Some(a) => a.as_usize(node.id(), "groups").map_err(ExecError::Ir)?,
            None => 1,
        }
        .max(1);
        let stride_h = strides.first().copied().unwrap_or(1);
        let stride_w = strides.get(1).copied().unwrap_or(1);
        let pad_top = padding.first().copied().unwrap_or(0);
        let pad_left = padding.get(1).copied().unwrap_or(0);
        let dilation_h = dilations.first().copied().unwrap_or(1);
        let dilation_w = dilations.get(1).copied().unwrap_or(1);
        let (x_dims, w_dims, o_dims) = (
            x.shape().dims(),
            weights.0.shape().dims(),
            out.shape().dims(),
        );
        if x_dims.len() != 4 || w_dims.len() != 4 || o_dims.len() != 4 {
            return Ok(None);
        }
        let [batch, c_in, h_in, w_in] = [x_dims[0], x_dims[1], x_dims[2], x_dims[3]];
        let [c_out, h_out, w_out] = [o_dims[1], o_dims[2], o_dims[3]];
        let [k_h, k_w] = [w_dims[2], w_dims[3]];
        if groups == 0
            || o_dims[0] != batch
            || c_in % groups != 0
            || c_out % groups != 0
            || w_dims[0] != c_out
            || w_dims[1] != c_in / groups
            || c_in == 0
            || c_out == 0
            || stride_h == 0
            || stride_w == 0
            || dilation_h == 0
            || dilation_w == 0
            || bias.is_some_and(|b| b.len() != c_out)
        {
            return Ok(None);
        }
        let (cpg_in, cpg_out) = (c_in / groups, c_out / groups);
        let taps_per_group = cpg_in
            .checked_mul(k_h)
            .and_then(|v| v.checked_mul(k_w))
            .ok_or(ExecError::ArithmeticOverflow {
                operation: "quant conv taps",
            })?;
        if c_out.checked_mul(taps_per_group) != Some(weights.1.len()) {
            return Ok(None);
        }
        let mut rows = Vec::with_capacity(h_out);
        for oh in 0..h_out {
            let Some(t) = compute_taps(oh, stride_h, dilation_h, pad_top, k_h, h_in) else {
                return Ok(None);
            };
            rows.push(t);
        }
        let mut cols = Vec::with_capacity(w_out);
        for ow in 0..w_out {
            let Some(t) = compute_taps(ow, stride_w, dilation_w, pad_left, k_w, w_in) else {
                return Ok(None);
            };
            cols.push(t);
        }
        let full: Vec<usize> = (0..w_out)
            .filter(|&ow| cols[ow] == Taps { lo: 0, hi: k_w })
            .collect();
        let interior = match (full.first(), full.last()) {
            (Some(&lo), Some(&hi)) if hi + 1 - lo == full.len() && k_w > 0 => {
                Taps { lo, hi: hi + 1 }
            }
            _ => Taps { lo: 0, hi: 0 },
        };
        let depthwise = cpg_in == 1 && cpg_out == 1;
        let pointwise = k_h == 1
            && k_w == 1
            && stride_h == 1
            && stride_w == 1
            && pad_top == 0
            && pad_left == 0
            && h_out == h_in
            && w_out == w_in
            && !depthwise;
        let bias = bias.map_or_else(|| vec![0.0_f32; c_out], <[f32]>::to_vec);
        let co_blocks = cpg_out.div_ceil(Q_MR);

        let weight_storage = if depthwise {
            QuantWeightStorage::F32 {
                packed_f32: weights.1.to_vec(),
            }
        } else {
            match mode {
                QuantExecMode::SymmetricInt8PerChannel => Self::pack_int8(
                    node.id(),
                    weights.0.name(),
                    w_dims,
                    weights.1,
                    groups,
                    co_blocks,
                    cpg_out,
                    taps_per_group,
                )?,
                QuantExecMode::GroupWiseInt4WeightOnly { group_size } => {
                    // Preserve stem, detection-head, and narrow-channel FPN/neck precision by
                    // holding layers with `taps < 128 || c_out < 64` at per-channel Symmetric INT8
                    // while packing all heavy backbone/bottleneck layers (`taps >= 128 && c_out >= 64`)
                    // into true 4-bit signed nibbles (2 weights/byte)!
                    if is_head_or_stem_boundary
                        || taps_per_group < 128.max(group_size)
                        || !taps_per_group.is_multiple_of(group_size)
                        || c_out < 64
                    {
                        Self::pack_int8(
                            node.id(),
                            weights.0.name(),
                            w_dims,
                            weights.1,
                            groups,
                            co_blocks,
                            cpg_out,
                            taps_per_group,
                        )?
                    } else {
                        let qwt = QuantizedWeightTensor::calibrate_groupwise_i4(
                            weights.0.name(),
                            w_dims.to_vec(),
                            group_size,
                            weights.1,
                        )
                        .map_err(|err| ExecError::ShapeMismatch {
                            node_id: node.id().to_owned(),
                            op_id: "OP-CONV2D-001",
                            reason: format!("Group-INT4 quantization failed: {err}"),
                        })?;
                        let group_scales: Vec<f32> = qwt
                            .scales_f32_bits
                            .iter()
                            .copied()
                            .map(f32::from_bits)
                            .collect();
                        let mut packed_nibble_pairs =
                            vec![0_u8; groups * co_blocks * taps_per_group * 2];
                        for g in 0..groups {
                            for block in 0..co_blocks {
                                let base = ((g * co_blocks + block) * taps_per_group) * 2;
                                for tap in 0..taps_per_group {
                                    let mut n4 = [0_u8; Q_MR];
                                    for (i, slot) in n4.iter_mut().enumerate() {
                                        let co_g = block * Q_MR + i;
                                        if co_g >= cpg_out {
                                            continue;
                                        }
                                        let co = g * cpg_out + co_g;
                                        let flat = co * taps_per_group + tap;
                                        let byte = qwt.packed_bytes[flat / 2];
                                        *slot = if flat % 2 == 0 {
                                            byte & 0x0F
                                        } else {
                                            (byte >> 4) & 0x0F
                                        };
                                    }
                                    packed_nibble_pairs[base + tap * 2] = n4[0] | (n4[1] << 4);
                                    packed_nibble_pairs[base + tap * 2 + 1] = n4[2] | (n4[3] << 4);
                                }
                            }
                        }
                        let packed_digest = ContentDigest::sha256(&packed_nibble_pairs);
                        let packed_fast_tag = fast_tag_bytes(&packed_nibble_pairs);
                        let scales_digest = digest_f32_slice(&group_scales);
                        let scales_fast_tag = fast_tag_f32_finite_pos(&group_scales).ok_or_else(
                            || ExecError::ShapeMismatch {
                                node_id: node.id().to_owned(),
                                op_id: "OP-CONV2D-001",
                                reason: "INT4 group scale is non-finite or non-positive".to_owned(),
                            },
                        )?;
                        let group_shift = group_size
                            .is_power_of_two()
                            .then_some(group_size.trailing_zeros());
                        QuantWeightStorage::Int4 {
                            packed_nibble_pairs,
                            packed_digest,
                            packed_fast_tag,
                            group_scales,
                            scales_digest,
                            scales_fast_tag,
                            group_size,
                            group_shift,
                            source_quant: qwt,
                        }
                    }
                }
                QuantExecMode::FastF32Simd => {
                    let mut packed_f32 = vec![0.0_f32; groups * co_blocks * taps_per_group * Q_MR];
                    for g in 0..groups {
                        for block in 0..co_blocks {
                            for i in 0..Q_MR {
                                let co_g = block * Q_MR + i;
                                if co_g >= cpg_out {
                                    continue;
                                }
                                let co = g * cpg_out + co_g;
                                let base = ((g * co_blocks + block) * taps_per_group) * Q_MR;
                                for tap in 0..taps_per_group {
                                    packed_f32[base + tap * Q_MR + i] =
                                        weights.1[co * taps_per_group + tap];
                                }
                            }
                        }
                    }
                    QuantWeightStorage::F32 { packed_f32 }
                }
            }
        };

        let mut conv = Self {
            batch,
            c_in,
            h_in,
            w_in,
            c_out,
            h_out,
            w_out,
            k_h,
            k_w,
            stride_h,
            stride_w,
            dilation_h,
            dilation_w,
            pad_top,
            pad_left,
            groups,
            cpg_in,
            cpg_out,
            depthwise,
            pointwise,
            co_blocks,
            taps: taps_per_group,
            rows,
            cols,
            interior,
            bias,
            act: ActKind::None,
            weights: weight_storage,
        };
        if pointwise {
            let plane = h_in * w_in;
            conv.h_in = 1;
            conv.w_in = plane;
            conv.h_out = 1;
            conv.w_out = plane;
            conv.rows = vec![Taps { lo: 0, hi: 1 }];
            conv.cols = vec![Taps { lo: 0, hi: 1 }; plane];
            conv.interior = Taps { lo: 0, hi: plane };
        }
        Ok(Some(conv))
    }

    #[inline]
    fn ih(&self, oh: usize, kh: usize) -> usize {
        oh * self.stride_h + kh * self.dilation_h - self.pad_top
    }

    #[inline]
    fn iw(&self, ow: usize, kw: usize) -> usize {
        ow * self.stride_w + kw * self.dilation_w - self.pad_left
    }

    #[inline]
    fn input_row<'a>(&self, x: &'a [f32], n: usize, cin: usize, ih: usize) -> &'a [f32] {
        let start = ((n * self.c_in + cin) * self.h_in + ih) * self.w_in;
        &x[start..start + self.w_in]
    }

    /// Fast branchless path for `1x1` pointwise convolutions (~65% of YOLOX-Nano MACs) over a
    /// contiguous spatial column slice `ow_range` (`Q_NR = 8`, zero register spills on SSE2/AVX2).
    fn run_pointwise_morsel(
        &self,
        x: &[f32],
        n: usize,
        ow_range: Range<usize>,
        tile_out: &mut [f32],
        panel_f32: &mut [f32],
        panel_i16: &mut [i16],
    ) {
        let plane = self.w_in;
        let tile_w = ow_range.len();
        let x_batch = &x[n * self.c_in * plane..(n + 1) * self.c_in * plane];
        let need_col_max = matches!(self.weights, QuantWeightStorage::Int4 { .. });

        for g in 0..self.groups {
            let c_in_base = g * self.cpg_in;
            let wg_base = g * self.co_blocks * self.taps * Q_MR;
            let mut ow0 = ow_range.start;
            while ow0 < ow_range.end {
                let width = Q_NR.min(ow_range.end - ow0);
                let local_ow = ow0 - ow_range.start;

                let mut col_max = Simd::<f32, Q_NR>::splat(0.0);
                if width == Q_NR {
                    if need_col_max {
                        for c in 0..self.cpg_in {
                            let src = &x_batch[(c_in_base + c) * plane + ow0..][..Q_NR];
                            let v = Simd::<f32, Q_NR>::from_slice(src);
                            col_max = col_max.simd_max(v.abs());
                            panel_f32[c * Q_NR..(c + 1) * Q_NR].copy_from_slice(src);
                        }
                    } else {
                        for c in 0..self.cpg_in {
                            let src = &x_batch[(c_in_base + c) * plane + ow0..][..Q_NR];
                            panel_f32[c * Q_NR..(c + 1) * Q_NR].copy_from_slice(src);
                        }
                    }
                } else {
                    for c in 0..self.cpg_in {
                        let src = &x_batch[(c_in_base + c) * plane + ow0..][..width];
                        let dst = &mut panel_f32[c * Q_NR..(c + 1) * Q_NR];
                        dst[..width].copy_from_slice(src);
                        dst[width..].fill(0.0);
                        if need_col_max {
                            col_max = col_max.simd_max(Simd::<f32, Q_NR>::from_slice(dst).abs());
                        }
                    }
                }

                self.emit_interior_tile(
                    g,
                    wg_base,
                    self.cpg_in,
                    true,
                    Taps { lo: 0, hi: 1 },
                    1,
                    col_max,
                    width,
                    tile_w,
                    0,
                    tile_w,
                    local_ow,
                    tile_out,
                    panel_f32,
                    panel_i16,
                );
                ow0 += width;
            }
        }
    }

    /// Executes a spatial slice (`oh_range` for general 2D conv, or `ow_range` for pointwise 1x1)
    /// across all `c_out` channels into a compact tile buffer `[c_out, slice_elems]`.
    #[allow(clippy::too_many_arguments)]
    fn run_spatial_morsel(
        &self,
        x: &[f32],
        n: usize,
        oh_range: Range<usize>,
        ow_range: Range<usize>,
        tile_out: &mut [f32],
        panel_f32: &mut [f32],
        panel_i16: &mut [i16],
    ) {
        if self.pointwise {
            self.run_pointwise_morsel(x, n, ow_range, tile_out, panel_f32, panel_i16);
            return;
        }
        let tile_h = oh_range.len();
        let tile_w = ow_range.len();
        let tile_plane = tile_h * tile_w;
        let kk = self.k_h * self.k_w;
        let need_col_max = matches!(self.weights, QuantWeightStorage::Int4 { .. });

        for g in 0..self.groups {
            let wg_base = g * self.co_blocks * self.taps * Q_MR;
            for (local_oh, oh) in oh_range.clone().enumerate() {
                let rows = self.rows[oh];
                let seg = (rows.hi - rows.lo) * self.k_w;
                let int_lo = self.interior.lo.max(ow_range.start);
                let int_hi = self.interior.hi.min(ow_range.end);

                let mut ow0 = int_lo;
                while ow0 < int_hi {
                    let width = Q_NR.min(int_hi - ow0);
                    let local_ow = ow0 - ow_range.start;

                    let mut r = 0usize;
                    let mut col_max = Simd::<f32, Q_NR>::splat(0.0);
                    for c in 0..self.cpg_in {
                        let cin = g * self.cpg_in + c;
                        for kh in rows.lo..rows.hi {
                            let row = self.input_row(x, n, cin, self.ih(oh, kh));
                            for kw in 0..self.k_w {
                                let dst = &mut panel_f32[r * Q_NR..(r + 1) * Q_NR];
                                let start = self.iw(ow0, kw);
                                if self.stride_w == 1 && width == Q_NR {
                                    dst.copy_from_slice(&row[start..start + Q_NR]);
                                } else if self.stride_w == 1 {
                                    dst[..width].copy_from_slice(&row[start..start + width]);
                                    dst[width..].fill(0.0);
                                } else {
                                    for (d, s) in dst[..width]
                                        .iter_mut()
                                        .zip(row[start..].iter().step_by(self.stride_w))
                                    {
                                        *d = *s;
                                    }
                                    dst[width..].fill(0.0);
                                }
                                if need_col_max {
                                    let v = Simd::<f32, Q_NR>::from_slice(dst).abs();
                                    col_max = col_max.simd_max(v);
                                }
                                r += 1;
                            }
                        }
                    }

                    self.emit_interior_tile(
                        g,
                        wg_base,
                        r,
                        seg == kk,
                        rows,
                        seg,
                        col_max,
                        width,
                        tile_plane,
                        local_oh,
                        tile_w,
                        local_ow,
                        tile_out,
                        panel_f32,
                        panel_i16,
                    );
                    ow0 += width;
                }

                // Border columns (padded 3x3 left/right edge columns inside ow_range)
                for ow in (ow_range.start..int_lo).chain(int_hi..ow_range.end) {
                    let cols = self.cols[ow];
                    let local_ow = ow - ow_range.start;
                    for block in 0..self.co_blocks {
                        let mut acc = [0.0_f32; Q_MR];
                        let w_block_base = wg_base + block * self.taps * Q_MR;
                        let n4_block_base = (g * self.co_blocks + block) * self.taps * 2;
                        for c in 0..self.cpg_in {
                            let cin = g * self.cpg_in + c;
                            for kh in rows.lo..rows.hi {
                                let row = self.input_row(x, n, cin, self.ih(oh, kh));
                                for kw in cols.lo..cols.hi {
                                    let xv = row[self.iw(ow, kw)];
                                    let k = c * kk + kh * self.k_w + kw;
                                    match &self.weights {
                                        QuantWeightStorage::Int8 {
                                            packed_i8,
                                            scales_w,
                                            ..
                                        } => {
                                            for (i, slot) in acc.iter_mut().enumerate() {
                                                let co_g = block * Q_MR + i;
                                                if co_g >= self.cpg_out {
                                                    break;
                                                }
                                                let co = g * self.cpg_out + co_g;
                                                let wv = f32::from(
                                                    packed_i8[w_block_base + k * Q_MR + i],
                                                ) * scales_w[co];
                                                *slot += xv * wv;
                                            }
                                        }
                                        QuantWeightStorage::Int4 {
                                            packed_nibble_pairs,
                                            group_scales,
                                            group_size,
                                            group_shift,
                                            ..
                                        } => {
                                            let w4 = unpack_four_i4(
                                                packed_nibble_pairs[n4_block_base + k * 2],
                                                packed_nibble_pairs[n4_block_base + k * 2 + 1],
                                            );
                                            for (i, slot) in acc.iter_mut().enumerate() {
                                                let co_g = block * Q_MR + i;
                                                if co_g >= self.cpg_out {
                                                    break;
                                                }
                                                let co = g * self.cpg_out + co_g;
                                                let s = group_scale_lookup(
                                                    group_scales,
                                                    co * self.taps + k,
                                                    *group_size,
                                                    *group_shift,
                                                );
                                                *slot += xv * (f32::from(w4[i]) * s);
                                            }
                                        }
                                        QuantWeightStorage::F32 { packed_f32 } => {
                                            for (i, slot) in acc.iter_mut().enumerate() {
                                                let co_g = block * Q_MR + i;
                                                if co_g >= self.cpg_out {
                                                    break;
                                                }
                                                *slot += xv * packed_f32[w_block_base + k * Q_MR + i];
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        for (i, &val) in acc.iter().enumerate() {
                            let co_g = block * Q_MR + i;
                            if co_g >= self.cpg_out {
                                break;
                            }
                            let co = g * self.cpg_out + co_g;
                            let dst_idx = co * tile_plane + local_oh * tile_w + local_ow;
                            tile_out[dst_idx] = apply_act_scalar(val + self.bias[co], self.act);
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn emit_interior_tile(
        &self,
        g: usize,
        wg_base: usize,
        valid_taps: usize,
        full_seg: bool,
        rows: Taps,
        seg: usize,
        col_max: Simd<f32, Q_NR>,
        width: usize,
        tile_plane: usize,
        local_oh: usize,
        tile_w: usize,
        local_ow: usize,
        tile_out: &mut [f32],
        panel_f32: &[f32],
        panel_i16: &mut [i16],
    ) {
        match &self.weights {
            QuantWeightStorage::Int8 {
                packed_i8,
                scales_w,
                ..
            } => self.emit_interior_tile_int8(
                g,
                wg_base,
                valid_taps,
                full_seg,
                rows,
                seg,
                width,
                tile_plane,
                local_oh,
                tile_w,
                local_ow,
                tile_out,
                panel_f32,
                packed_i8,
                scales_w,
            ),
            QuantWeightStorage::Int4 {
                packed_nibble_pairs,
                group_scales,
                group_size,
                group_shift,
                ..
            } => self.emit_interior_tile_int4(
                g,
                valid_taps,
                full_seg,
                rows,
                seg,
                col_max,
                width,
                tile_plane,
                local_oh,
                tile_w,
                local_ow,
                tile_out,
                panel_f32,
                panel_i16,
                packed_nibble_pairs,
                group_scales,
                *group_size,
                *group_shift,
            ),
            QuantWeightStorage::F32 { packed_f32 } => self.emit_interior_tile_f32(
                g,
                wg_base,
                valid_taps,
                full_seg,
                rows,
                seg,
                width,
                tile_plane,
                local_oh,
                tile_w,
                local_ow,
                tile_out,
                panel_f32,
                packed_f32,
            ),
        }
    }

    /// Out-of-line register-clean (`4x8`) weight-only per-channel Symmetric INT8 kernel:
    /// streams 1-byte `i8` packed weights (4x less cache traffic than F32) directly into
    /// hardware `Simd<f32, 8>` `mul+add`/`vfmadd231ps` accumulators (zero `libm::fmaf`,
    /// zero activation quantization overhead, and per-channel `scales_w` applied once per block).
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn emit_interior_tile_int8(
        &self,
        g: usize,
        wg_base: usize,
        valid_taps: usize,
        full_seg: bool,
        rows: Taps,
        seg: usize,
        width: usize,
        tile_plane: usize,
        local_oh: usize,
        tile_w: usize,
        local_ow: usize,
        tile_out: &mut [f32],
        panel_f32: &[f32],
        packed_i8: &[i8],
        scales_w: &[f32],
    ) {
        let kk = self.k_h * self.k_w;
        for block in 0..self.co_blocks {
            let w = &packed_i8[wg_base + block * self.taps * Q_MR..][..self.taps * Q_MR];
            let mut c0 = Simd::<f32, Q_NR>::splat(0.0);
            let mut c1 = Simd::<f32, Q_NR>::splat(0.0);
            let mut c2 = Simd::<f32, Q_NR>::splat(0.0);
            let mut c3 = Simd::<f32, Q_NR>::splat(0.0);
            if full_seg {
                tile_i8_w8a32_simd8(
                    &mut c0,
                    &mut c1,
                    &mut c2,
                    &mut c3,
                    w,
                    &panel_f32[..valid_taps * Q_NR],
                );
            } else {
                for c in 0..self.cpg_in {
                    let k0 = c * kk + rows.lo * self.k_w;
                    tile_i8_w8a32_simd8(
                        &mut c0,
                        &mut c1,
                        &mut c2,
                        &mut c3,
                        &w[k0 * Q_MR..(k0 + seg) * Q_MR],
                        &panel_f32[c * seg * Q_NR..(c + 1) * seg * Q_NR],
                    );
                }
            }
            for (i, acc) in [c0, c1, c2, c3].into_iter().enumerate() {
                let co_g = block * Q_MR + i;
                if co_g >= self.cpg_out {
                    break;
                }
                let co = g * self.cpg_out + co_g;
                let y_vec = apply_act_simd8(
                    mul_add_simd8(acc, Simd::splat(scales_w[co]), Simd::splat(self.bias[co])),
                    self.act,
                );
                let dst_base = co * tile_plane + local_oh * tile_w + local_ow;
                if width == Q_NR {
                    y_vec.copy_to_slice(&mut tile_out[dst_base..dst_base + Q_NR]);
                } else {
                    let arr = y_vec.to_array();
                    tile_out[dst_base..dst_base + width].copy_from_slice(&arr[..width]);
                }
            }
        }
    }

    /// Out-of-line register-clean (`4x8`) Group-INT4 kernel using overflow-free 32-tap
    /// `Simd<i16, 8> -> Simd<i32, 8>` accumulation (`32 * 127 * 8 = 32,512 <= i16::MAX`,
    /// 4 XMM accumulators, zero `libm::fmaf`, zero cross-arm spills).
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn emit_interior_tile_int4(
        &self,
        g: usize,
        valid_taps: usize,
        full_seg: bool,
        rows: Taps,
        seg: usize,
        col_max: Simd<f32, Q_NR>,
        width: usize,
        tile_plane: usize,
        local_oh: usize,
        tile_w: usize,
        local_ow: usize,
        tile_out: &mut [f32],
        panel_f32: &[f32],
        panel_i16: &mut [i16],
        packed_nibble_pairs: &[u8],
        group_scales: &[f32],
        gs: usize,
        group_shift: Option<u32>,
    ) {
        let kk = self.k_h * self.k_w;
        let n4_g_base = g * self.co_blocks * self.taps * 2;
        let use_i16_fast = full_seg && self.taps.is_multiple_of(gs) && gs.is_multiple_of(32);
        let scale_x = if use_i16_fast {
            quantize_panel_f32_to_i16(col_max, valid_taps, panel_f32, panel_i16)
        } else {
            Simd::splat(1.0)
        };
        for block in 0..self.co_blocks {
            let w_pairs =
                &packed_nibble_pairs[n4_g_base + block * self.taps * 2..][..self.taps * 2];
            let mut c0 = Simd::<f32, Q_NR>::splat(0.0);
            let mut c1 = Simd::<f32, Q_NR>::splat(0.0);
            let mut c2 = Simd::<f32, Q_NR>::splat(0.0);
            let mut c3 = Simd::<f32, Q_NR>::splat(0.0);
            let co_base = g * self.cpg_out + block * Q_MR;
            let co_valid = (self.cpg_out - block * Q_MR).min(Q_MR);
            if use_i16_fast {
                let groups_per_co = self.taps / gs;
                let chunks_per_grp = gs / 32;
                for grp in 0..groups_per_co {
                    let mut gi0 = Simd::<i32, Q_NR>::splat(0);
                    let mut gi1 = Simd::<i32, Q_NR>::splat(0);
                    let mut gi2 = Simd::<i32, Q_NR>::splat(0);
                    let mut gi3 = Simd::<i32, Q_NR>::splat(0);
                    for ch in 0..chunks_per_grp {
                        let mut h0 = Simd::<i16, Q_NR>::splat(0);
                        let mut h1 = Simd::<i16, Q_NR>::splat(0);
                        let mut h2 = Simd::<i16, Q_NR>::splat(0);
                        let mut h3 = Simd::<i16, Q_NR>::splat(0);
                        let tap_start = grp * gs + ch * 32;
                        for tap in tap_start..tap_start + 32 {
                            let xv = Simd::<i16, Q_NR>::from_slice(
                                &panel_i16[tap * Q_NR..(tap + 1) * Q_NR],
                            );
                            let w4 = unpack_four_i4(w_pairs[tap * 2], w_pairs[tap * 2 + 1]);
                            h0 += xv * Simd::splat(i16::from(w4[0]));
                            h1 += xv * Simd::splat(i16::from(w4[1]));
                            h2 += xv * Simd::splat(i16::from(w4[2]));
                            h3 += xv * Simd::splat(i16::from(w4[3]));
                        }
                        gi0 += h0.cast::<i32>();
                        gi1 += h1.cast::<i32>();
                        gi2 += h2.cast::<i32>();
                        gi3 += h3.cast::<i32>();
                    }
                    let s0 = group_scales[co_base * groups_per_co + grp];
                    c0 = mul_add_simd8(gi0.cast::<f32>(), Simd::splat(s0), c0);
                    if co_valid > 1 {
                        let s1 = group_scales[(co_base + 1) * groups_per_co + grp];
                        c1 = mul_add_simd8(gi1.cast::<f32>(), Simd::splat(s1), c1);
                    }
                    if co_valid > 2 {
                        let s2 = group_scales[(co_base + 2) * groups_per_co + grp];
                        c2 = mul_add_simd8(gi2.cast::<f32>(), Simd::splat(s2), c2);
                    }
                    if co_valid > 3 {
                        let s3 = group_scales[(co_base + 3) * groups_per_co + grp];
                        c3 = mul_add_simd8(gi3.cast::<f32>(), Simd::splat(s3), c3);
                    }
                }
            } else if full_seg && self.taps.is_multiple_of(gs) {
                let groups_per_co = self.taps / gs;
                for grp in 0..groups_per_co {
                    let mut g0 = Simd::<f32, Q_NR>::splat(0.0);
                    let mut g1 = Simd::<f32, Q_NR>::splat(0.0);
                    let mut g2 = Simd::<f32, Q_NR>::splat(0.0);
                    let mut g3 = Simd::<f32, Q_NR>::splat(0.0);
                    let tap_start = grp * gs;
                    for tap in tap_start..tap_start + gs {
                        let xv = Simd::<f32, Q_NR>::from_slice(
                            &panel_f32[tap * Q_NR..(tap + 1) * Q_NR],
                        );
                        let w4 = unpack_four_i4(w_pairs[tap * 2], w_pairs[tap * 2 + 1]);
                        g0 = mul_add_simd8(xv, Simd::splat(f32::from(w4[0])), g0);
                        g1 = mul_add_simd8(xv, Simd::splat(f32::from(w4[1])), g1);
                        g2 = mul_add_simd8(xv, Simd::splat(f32::from(w4[2])), g2);
                        g3 = mul_add_simd8(xv, Simd::splat(f32::from(w4[3])), g3);
                    }
                    let s0 = group_scales[co_base * groups_per_co + grp];
                    c0 = mul_add_simd8(g0, Simd::splat(s0), c0);
                    if co_valid > 1 {
                        let s1 = group_scales[(co_base + 1) * groups_per_co + grp];
                        c1 = mul_add_simd8(g1, Simd::splat(s1), c1);
                    }
                    if co_valid > 2 {
                        let s2 = group_scales[(co_base + 2) * groups_per_co + grp];
                        c2 = mul_add_simd8(g2, Simd::splat(s2), c2);
                    }
                    if co_valid > 3 {
                        let s3 = group_scales[(co_base + 3) * groups_per_co + grp];
                        c3 = mul_add_simd8(g3, Simd::splat(s3), c3);
                    }
                }
            } else {
                for c in 0..self.cpg_in {
                    let k0 = c * kk + rows.lo * self.k_w;
                    for local_t in 0..seg {
                        let tap = k0 + local_t;
                        let p_idx = c * seg + local_t;
                        let xv = Simd::<f32, Q_NR>::from_slice(
                            &panel_f32[p_idx * Q_NR..(p_idx + 1) * Q_NR],
                        );
                        let w4 = unpack_four_i4(w_pairs[tap * 2], w_pairs[tap * 2 + 1]);
                        let s0 = group_scale_lookup(
                            group_scales,
                            co_base * self.taps + tap,
                            gs,
                            group_shift,
                        );
                        c0 = mul_add_simd8(xv, Simd::splat(f32::from(w4[0]) * s0), c0);
                        if co_valid > 1 {
                            let s1 = group_scale_lookup(
                                group_scales,
                                (co_base + 1) * self.taps + tap,
                                gs,
                                group_shift,
                            );
                            c1 = mul_add_simd8(xv, Simd::splat(f32::from(w4[1]) * s1), c1);
                        }
                        if co_valid > 2 {
                            let s2 = group_scale_lookup(
                                group_scales,
                                (co_base + 2) * self.taps + tap,
                                gs,
                                group_shift,
                            );
                            c2 = mul_add_simd8(xv, Simd::splat(f32::from(w4[2]) * s2), c2);
                        }
                        if co_valid > 3 {
                            let s3 = group_scale_lookup(
                                group_scales,
                                (co_base + 3) * self.taps + tap,
                                gs,
                                group_shift,
                            );
                            c3 = mul_add_simd8(xv, Simd::splat(f32::from(w4[3]) * s3), c3);
                        }
                    }
                }
            }
            for (i, acc) in [c0, c1, c2, c3].into_iter().take(co_valid).enumerate() {
                let co = co_base + i;
                let pre = if use_i16_fast {
                    mul_add_simd8(acc, scale_x, Simd::splat(self.bias[co]))
                } else {
                    acc + Simd::splat(self.bias[co])
                };
                let y_vec = apply_act_simd8(pre, self.act);
                let dst_base = co * tile_plane + local_oh * tile_w + local_ow;
                if width == Q_NR {
                    y_vec.copy_to_slice(&mut tile_out[dst_base..dst_base + Q_NR]);
                } else {
                    let arr = y_vec.to_array();
                    tile_out[dst_base..dst_base + width].copy_from_slice(&arr[..width]);
                }
            }
        }
    }

    /// Out-of-line register-clean (`4x8`) F32 SIMD kernel (zero `libm::fmaf`, zero spills).
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn emit_interior_tile_f32(
        &self,
        g: usize,
        wg_base: usize,
        valid_taps: usize,
        full_seg: bool,
        rows: Taps,
        seg: usize,
        width: usize,
        tile_plane: usize,
        local_oh: usize,
        tile_w: usize,
        local_ow: usize,
        tile_out: &mut [f32],
        panel_f32: &[f32],
        packed_f32: &[f32],
    ) {
        let kk = self.k_h * self.k_w;
        for block in 0..self.co_blocks {
            let w = &packed_f32[wg_base + block * self.taps * Q_MR..][..self.taps * Q_MR];
            let mut c0 = Simd::<f32, Q_NR>::splat(0.0);
            let mut c1 = Simd::<f32, Q_NR>::splat(0.0);
            let mut c2 = Simd::<f32, Q_NR>::splat(0.0);
            let mut c3 = Simd::<f32, Q_NR>::splat(0.0);
            if full_seg {
                tile_f32_simd8(
                    &mut c0,
                    &mut c1,
                    &mut c2,
                    &mut c3,
                    w,
                    &panel_f32[..valid_taps * Q_NR],
                );
            } else {
                for c in 0..self.cpg_in {
                    let k0 = c * kk + rows.lo * self.k_w;
                    tile_f32_simd8(
                        &mut c0,
                        &mut c1,
                        &mut c2,
                        &mut c3,
                        &w[k0 * Q_MR..(k0 + seg) * Q_MR],
                        &panel_f32[c * seg * Q_NR..(c + 1) * seg * Q_NR],
                    );
                }
            }
            for (i, acc) in [c0, c1, c2, c3].into_iter().enumerate() {
                let co_g = block * Q_MR + i;
                if co_g >= self.cpg_out {
                    break;
                }
                let co = g * self.cpg_out + co_g;
                let y_vec = apply_act_simd8(acc + Simd::splat(self.bias[co]), self.act);
                let dst_base = co * tile_plane + local_oh * tile_w + local_ow;
                if width == Q_NR {
                    y_vec.copy_to_slice(&mut tile_out[dst_base..dst_base + Q_NR]);
                } else {
                    let arr = y_vec.to_array();
                    tile_out[dst_base..dst_base + width].copy_from_slice(&arr[..width]);
                }
            }
        }
    }

    /// Executes depthwise 3x3 channels `[c_start..c_end)` using safe `Simd<f32, 8>` row
    /// vectorization + fast `Simd<f32, 8>` minimax SiLU/ReLU.
    fn run_depthwise_channels(
        &self,
        x: &[f32],
        n: usize,
        c_range: Range<usize>,
        out_slice: &mut [f32],
        row_acc: &mut [f32],
    ) {
        let QuantWeightStorage::F32 { packed_f32 } = &self.weights else {
            return;
        };
        let kk = self.k_h * self.k_w;
        let plane = self.h_out * self.w_out;
        let Taps { lo, hi } = self.interior;
        let width = hi.saturating_sub(lo);

        for (local_c, c) in c_range.enumerate() {
            let w = &packed_f32[c * kk..(c + 1) * kk];
            let bias = self.bias[c];
            let bias_v = Simd::<f32, Q_NR>::splat(bias);
            for oh in 0..self.h_out {
                let rows = self.rows[oh];
                let run = &mut row_acc[..width];
                run.fill(0.0);
                for kh in rows.lo..rows.hi {
                    let row = self.input_row(x, n, c, self.ih(oh, kh));
                    for kw in 0..self.k_w {
                        if width == 0 {
                            continue;
                        }
                        let wv = w[kh * self.k_w + kw];
                        let w_vec = Simd::<f32, Q_NR>::splat(wv);
                        let start = self.iw(lo, kw);
                        if self.stride_w == 1 {
                            let src = &row[start..start + width];
                            let mut j = 0usize;
                            while j + Q_NR <= width {
                                let a = Simd::<f32, Q_NR>::from_slice(&run[j..j + Q_NR]);
                                let s = Simd::<f32, Q_NR>::from_slice(&src[j..j + Q_NR]);
                                mul_add_simd8(s, w_vec, a).copy_to_slice(&mut run[j..j + Q_NR]);
                                j += Q_NR;
                            }
                            while j < width {
                                run[j] += src[j] * wv;
                                j += 1;
                            }
                        } else if self.stride_w == 2 {
                            let src = &row[start..];
                            let mut j = 0usize;
                            while j + Q_NR <= width {
                                let s = Simd::<f32, Q_NR>::from_array([
                                    src[j * 2],
                                    src[(j + 1) * 2],
                                    src[(j + 2) * 2],
                                    src[(j + 3) * 2],
                                    src[(j + 4) * 2],
                                    src[(j + 5) * 2],
                                    src[(j + 6) * 2],
                                    src[(j + 7) * 2],
                                ]);
                                let a = Simd::<f32, Q_NR>::from_slice(&run[j..j + Q_NR]);
                                mul_add_simd8(s, w_vec, a).copy_to_slice(&mut run[j..j + Q_NR]);
                                j += Q_NR;
                            }
                            while j < width {
                                run[j] += src[j * 2] * wv;
                                j += 1;
                            }
                        } else {
                            for (a, xv) in
                                run.iter_mut().zip(row[start..].iter().step_by(self.stride_w))
                            {
                                *a += *xv * wv;
                            }
                        }
                    }
                }
                let out_base = local_c * plane + oh * self.w_out;
                let dst = &mut out_slice[out_base + lo..out_base + hi];
                let mut j = 0usize;
                while j + Q_NR <= width {
                    let v = Simd::<f32, Q_NR>::from_slice(&run[j..j + Q_NR]) + bias_v;
                    apply_act_simd8(v, self.act).copy_to_slice(&mut dst[j..j + Q_NR]);
                    j += Q_NR;
                }
                while j < width {
                    dst[j] = apply_act_scalar(run[j] + bias, self.act);
                    j += 1;
                }
                for ow in (0..lo).chain(hi..self.w_out) {
                    let cols = self.cols[ow];
                    let mut s = 0.0_f32;
                    for kh in rows.lo..rows.hi {
                        let row = self.input_row(x, n, c, self.ih(oh, kh));
                        for kw in cols.lo..cols.hi {
                            s += row[self.iw(ow, kw)] * w[kh * self.k_w + kw];
                        }
                    }
                    out_slice[out_base + ow] = apply_act_scalar(s + bias, self.act);
                }
            }
        }
    }
}

#[inline(always)]
fn unpack_four_i4(b0: u8, b1: u8) -> [i8; 4] {
    [
        ((b0 << 4) as i8) >> 4,
        (b0 as i8) >> 4,
        ((b1 << 4) as i8) >> 4,
        (b1 as i8) >> 4,
    ]
}

#[inline(always)]
fn group_scale_lookup(
    group_scales: &[f32],
    flat: usize,
    group_size: usize,
    group_shift: Option<u32>,
) -> f32 {
    let idx = match group_shift {
        Some(sh) => flat >> sh,
        None => flat / group_size,
    };
    group_scales[idx]
}

#[inline(always)]
fn quantize_panel_f32_to_i16(
    col_max: Simd<f32, Q_NR>,
    valid_taps: usize,
    panel_f32: &[f32],
    panel_i16: &mut [i16],
) -> Simd<f32, Q_NR> {
    // Pure branchless SIMD rounding (0 libm `roundf` calls on SSE2/AVX2/NEON!).
    let zero = Simd::<f32, Q_NR>::splat(0.0);
    let inv127 = Simd::<f32, Q_NR>::splat(1.0 / 127.0);
    let min_pos = Simd::<f32, Q_NR>::splat(f32::MIN_POSITIVE);
    let raw_scale = col_max * inv127;
    let mask_pos = col_max.simd_gt(zero);
    let scale_x = mask_pos.select(raw_scale.simd_max(min_pos), Simd::splat(1.0));
    let inv_scale_x = mask_pos.select(Simd::splat(1.0) / scale_x, zero);
    let lo_q = Simd::<f32, Q_NR>::splat(-127.0);
    let hi_q = Simd::<f32, Q_NR>::splat(127.0);
    let half_pos = Simd::<f32, Q_NR>::splat(0.5);
    let half_neg = Simd::<f32, Q_NR>::splat(-0.5);
    for t in 0..valid_taps {
        let fv = Simd::<f32, Q_NR>::from_slice(&panel_f32[t * Q_NR..(t + 1) * Q_NR]);
        let scaled = (fv * inv_scale_x).simd_clamp(lo_q, hi_q);
        let adj = scaled.simd_ge(zero).select(half_pos, half_neg);
        let q = (scaled + adj).cast::<i16>();
        q.copy_to_slice(&mut panel_i16[t * Q_NR..(t + 1) * Q_NR]);
    }
    scale_x
}

/// Hardware FMA when compiled with `+fma` (`-C target-cpu=x86-64-v3`), or zero-overhead
/// hardware `mul + add` on baseline SSE2 (never falls back to scalar `libm::fmaf`!).
#[inline(always)]
fn mul_add_simd8(a: Simd<f32, Q_NR>, b: Simd<f32, Q_NR>, c: Simd<f32, Q_NR>) -> Simd<f32, Q_NR> {
    #[cfg(target_feature = "fma")]
    {
        a.mul_add(b, c)
    }
    #[cfg(not(target_feature = "fma"))]
    {
        c + a * b
    }
}

/// Register-blocked (`4x8`, 0 spills on SSE2/AVX2/NEON) weight-only INT8 (`W8A32`) microkernel:
/// streams 1-byte `i8` packed weights (4x less cache traffic than F32) directly into hardware
/// `Simd<f32, 8>` accumulators.
#[inline(always)]
fn tile_i8_w8a32_simd8(
    c0: &mut Simd<f32, Q_NR>,
    c1: &mut Simd<f32, Q_NR>,
    c2: &mut Simd<f32, Q_NR>,
    c3: &mut Simd<f32, Q_NR>,
    w: &[i8],
    b: &[f32],
) {
    let (w_chunks, _) = w.as_chunks::<Q_MR>();
    let (b_chunks, _) = b.as_chunks::<Q_NR>();
    for (&[w0, w1, w2, w3], b_row) in w_chunks.iter().zip(b_chunks) {
        let bv = Simd::<f32, Q_NR>::from_array(*b_row);
        *c0 = mul_add_simd8(bv, Simd::splat(f32::from(w0)), *c0);
        *c1 = mul_add_simd8(bv, Simd::splat(f32::from(w1)), *c1);
        *c2 = mul_add_simd8(bv, Simd::splat(f32::from(w2)), *c2);
        *c3 = mul_add_simd8(bv, Simd::splat(f32::from(w3)), *c3);
    }
}

/// Register-blocked (`4x8`, 0 spills on SSE2/AVX2/NEON) safe `Simd<f32, 8>` FMA microkernel.
#[inline(always)]
fn tile_f32_simd8(
    c0: &mut Simd<f32, Q_NR>,
    c1: &mut Simd<f32, Q_NR>,
    c2: &mut Simd<f32, Q_NR>,
    c3: &mut Simd<f32, Q_NR>,
    w: &[f32],
    b: &[f32],
) {
    let (w_chunks, _) = w.as_chunks::<Q_MR>();
    let (b_chunks, _) = b.as_chunks::<Q_NR>();
    for (&[w0, w1, w2, w3], b_row) in w_chunks.iter().zip(b_chunks) {
        let bv = Simd::<f32, Q_NR>::from_array(*b_row);
        *c0 = mul_add_simd8(bv, Simd::splat(w0), *c0);
        *c1 = mul_add_simd8(bv, Simd::splat(w1), *c1);
        *c2 = mul_add_simd8(bv, Simd::splat(w2), *c2);
        *c3 = mul_add_simd8(bv, Simd::splat(w3), *c3);
    }
}

#[inline(always)]
fn exp_neg_abs_simd8(x: Simd<f32, 8>) -> Simd<f32, 8> {
    let one = Simd::<f32, 8>::splat(1.0);
    let z = (-x.abs()).simd_max(Simd::splat(-87.0));
    let kf = (z * Simd::splat(std::f32::consts::LOG2_E) - Simd::splat(0.5)).cast::<i32>();
    let r = z - kf.cast::<f32>() * Simd::splat(std::f32::consts::LN_2);
    let p = one
        + r * (one
            + r * (Simd::splat(0.5)
                + r * (Simd::splat(1.0 / 6.0)
                    + r * (Simd::splat(1.0 / 24.0) + r * Simd::splat(1.0 / 120.0)))));
    let exp2_k =
        Simd::<f32, 8>::from_bits(((kf + Simd::splat(127)) << Simd::splat(23)).cast::<u32>());
    p * exp2_k
}

/// Fast safe `core::simd` minimax SiLU (`max_abs_err < 2.5e-6`, 0 `exp` calls, 8 lanes = 1 YMM / 2 XMM).
#[inline(always)]
pub fn silu_fast_simd8(x: Simd<f32, 8>) -> Simd<f32, 8> {
    let zero = Simd::<f32, 8>::splat(0.0);
    let one = Simd::<f32, 8>::splat(1.0);
    let e = exp_neg_abs_simd8(x);
    let num = x.simd_ge(zero).select(x, x * e);
    num / (one + e)
}

/// Fast safe `core::simd` minimax Sigmoid (`max_abs_err < 2.5e-6`, 0 `exp` calls, 8 lanes).
#[inline(always)]
fn sigmoid_fast_simd8(x: Simd<f32, 8>) -> Simd<f32, 8> {
    let zero = Simd::<f32, 8>::splat(0.0);
    let one = Simd::<f32, 8>::splat(1.0);
    let e = exp_neg_abs_simd8(x);
    let num = x.simd_ge(zero).select(one, e);
    num / (one + e)
}

/// 16-lane convenience wrapper delegating to two 8-lane register-clean evaluations.
#[inline(always)]
pub fn silu_fast_simd16(x: Simd<f32, 16>) -> Simd<f32, 16> {
    let arr = x.to_array();
    let lo = silu_fast_simd8(Simd::from_slice(&arr[..8])).to_array();
    let hi = silu_fast_simd8(Simd::from_slice(&arr[8..])).to_array();
    Simd::from_array([
        lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7], hi[0], hi[1], hi[2], hi[3], hi[4],
        hi[5], hi[6], hi[7],
    ])
}

#[inline(always)]
fn apply_act_simd8(v: Simd<f32, 8>, act: ActKind) -> Simd<f32, 8> {
    match act {
        ActKind::None => v,
        ActKind::Silu => silu_fast_simd8(v),
        ActKind::Relu => v.simd_max(Simd::splat(0.0)),
    }
}

#[inline(always)]
fn apply_act_scalar(v: f32, act: ActKind) -> f32 {
    match act {
        ActKind::None => v,
        ActKind::Silu => {
            let z = (-v.abs()).max(-87.0);
            let e = z.exp();
            if v >= 0.0 {
                v / (1.0 + e)
            } else {
                (v * e) / (1.0 + e)
            }
        }
        ActKind::Relu => v.max(0.0),
    }
}

// ---------------------------------------------------------------------------
// Region-owned persistent morsel-driven worker pool (owned by QuantScratchArena,
// zero per-frame or per-layer thread spawns, strict RAII request->drain->finalize!)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum MorselWork {
    DepthwiseChannels { c_range: Range<usize> },
    PointwiseCols { ow_range: Range<usize> },
    SpatialRows { oh_range: Range<usize> },
}

struct QuantJob {
    conv: Arc<PreparedQuantConv>,
    input: Arc<Vec<f32>>,
    tasks: Vec<MorselWork>,
    active_workers: usize,
    failed: AtomicBool,
}

struct QuantPoolInner {
    generation: u64,
    closing: bool,
    worker_panicked: bool,
    alive_workers: usize,
    busy: usize,
    job: Option<Arc<QuantJob>>,
}

struct QuantPoolShared {
    gen_hint: AtomicU64,
    mu: Mutex<QuantPoolInner>,
    work_cv: Condvar,
    done_cv: Condvar,
}

fn lock_unpoisoned<T>(mu: &Mutex<T>) -> MutexGuard<'_, T> {
    match mu.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

fn wait_unpoisoned<'a, T>(cv: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    match cv.wait(guard) {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

struct QuantWorkerDoneGuard<'b> {
    shared: &'b QuantPoolShared,
    job: Option<&'b Arc<QuantJob>>,
}

impl Drop for QuantWorkerDoneGuard<'_> {
    fn drop(&mut self) {
        let panicked = std::thread::panicking();
        if panicked && let Some(job) = self.job {
            job.failed.store(true, Ordering::Release);
        }
        let mut guard = lock_unpoisoned(&self.shared.mu);
        if panicked {
            guard.worker_panicked = true;
            guard.alive_workers = guard.alive_workers.saturating_sub(1);
        }
        guard.busy = guard.busy.saturating_sub(1);
        if guard.busy == 0 || panicked {
            self.shared.done_cv.notify_all();
        }
    }
}

type WorkerPanels = Arc<Vec<Mutex<(Vec<f32>, Vec<i16>)>>>;
type WorkerTiles = Arc<Vec<Mutex<Vec<f32>>>>;

/// Region-owned persistent morsel worker pool stored inside [`QuantScratchArena`].
/// Spawns workers ONCE per arena lifetime (0 per-frame or per-layer `pthread_create`/`join`),
/// reuses pre-allocated worker scratch buffers across every Conv2d layer and every frame, and
/// enforces strict `request -> drain -> finalize` thread teardown in [`Drop`] (0 detached threads,
/// 0 global singletons).
struct PersistentQuantPool {
    worker_count: usize,
    shared: Arc<QuantPoolShared>,
    worker_tiles: WorkerTiles,
    worker_group: Option<ScopedWorkerGroup>,
}

impl PersistentQuantPool {
    fn new(
        worker_count: usize,
        worker_panels: WorkerPanels,
        worker_tiles: WorkerTiles,
    ) -> Self {
        let shared = Arc::new(QuantPoolShared {
            gen_hint: AtomicU64::new(0),
            mu: Mutex::new(QuantPoolInner {
                generation: 0,
                closing: false,
                worker_panicked: false,
                alive_workers: 0,
                busy: 0,
                job: None,
            }),
            work_cv: Condvar::new(),
            done_cv: Condvar::new(),
        });
        let worker_group = if worker_count > 0 {
            WorkerGroupBounds::for_region_label(
                "region:ref:quant_simd",
                "fss-quant-morsel",
                worker_count,
                worker_count,
                worker_count,
                Duration::from_secs(2),
            )
            .ok()
            .and_then(|bounds| ScopedWorkerGroup::new(bounds).ok())
        } else {
            None
        };
        let mut pool = Self {
            worker_count: 0,
            shared,
            worker_tiles,
            worker_group,
        };
        for worker_id in 0..worker_count {
            let Some(group) = pool.worker_group.as_ref() else {
                break;
            };
            let worker_shared = Arc::clone(&pool.shared);
            let panels_ref = Arc::clone(&worker_panels);
            let tiles_ref = Arc::clone(&pool.worker_tiles);
            {
                let mut guard = lock_unpoisoned(&pool.shared.mu);
                guard.alive_workers += 1;
            }
            let spawned = group.spawn_worker(move |cancel| {
                let mut panels_guard = lock_unpoisoned(&panels_ref[worker_id]);
                let (panel_f32, panel_i16) = &mut *panels_guard;
                let mut seen_gen = 0_u64;
                loop {
                    // Brief bounded spin before parking so consecutive 0.2 ms Conv2d layers
                    // avoid futex sleep/wake jitter while idling cleanly at frame boundaries.
                    for _ in 0..WORKER_SPIN_TICKS {
                        if cancel.is_cancelled()
                            || worker_shared.gen_hint.load(Ordering::Acquire) != seen_gen
                        {
                            break;
                        }
                        std::hint::spin_loop();
                    }
                    let job = {
                        let mut guard = lock_unpoisoned(&worker_shared.mu);
                        while !cancel.is_cancelled() && !guard.closing && guard.generation == seen_gen {
                            guard = wait_unpoisoned(&worker_shared.work_cv, guard);
                        }
                        if cancel.is_cancelled() || guard.closing {
                            if guard.generation != seen_gen {
                                guard.busy = guard.busy.saturating_sub(1);
                            }
                            guard.alive_workers = guard.alive_workers.saturating_sub(1);
                            worker_shared.done_cv.notify_all();
                            return;
                        }
                        seen_gen = guard.generation;
                        guard.job.clone()
                    };
                    let _done = QuantWorkerDoneGuard {
                        shared: &worker_shared,
                        job: job.as_ref(),
                    };
                    let Some(job) = job.as_ref() else {
                        continue;
                    };
                    let task_idx = worker_id + 1;
                    if worker_id >= job.active_workers || task_idx >= job.tasks.len() {
                        continue;
                    }
                    let x = job.input.as_slice();
                    let mut tile_guard = lock_unpoisoned(&tiles_ref[worker_id]);
                    match &job.tasks[task_idx] {
                        MorselWork::DepthwiseChannels { c_range } => {
                            let len = c_range.len() * job.conv.h_out * job.conv.w_out;
                            job.conv.run_depthwise_channels(
                                x,
                                0,
                                c_range.clone(),
                                &mut tile_guard[..len],
                                panel_f32,
                            );
                        }
                        MorselWork::PointwiseCols { ow_range } => {
                            let len = job.conv.c_out * ow_range.len();
                            job.conv.run_pointwise_morsel(
                                x,
                                0,
                                ow_range.clone(),
                                &mut tile_guard[..len],
                                panel_f32,
                                panel_i16,
                            );
                        }
                        MorselWork::SpatialRows { oh_range } => {
                            let len = job.conv.c_out * oh_range.len() * job.conv.w_out;
                            job.conv.run_spatial_morsel(
                                x,
                                0,
                                oh_range.clone(),
                                0..job.conv.w_out,
                                &mut tile_guard[..len],
                                panel_f32,
                                panel_i16,
                            );
                        }
                    }
                }
            });
            match spawned {
                Ok(()) => {
                    pool.worker_count += 1;
                }
                Err(_) => {
                    let mut guard = lock_unpoisoned(&pool.shared.mu);
                    guard.alive_workers = guard.alive_workers.saturating_sub(1);
                    break;
                }
            }
        }
        pool
    }

    #[allow(clippy::too_many_arguments)]
    fn run_conv(
        &self,
        conv: &Arc<PreparedQuantConv>,
        input: Arc<Vec<f32>>,
        out: &mut [f32],
        caller_f32: &mut [f32],
        caller_i16: &mut [i16],
        caller_tile: &mut [f32],
        threads: usize,
    ) -> Result<(), QuantFallbackReason> {
        let want_threads = threads
            .min((conv.work() / MIN_QUANT_WORK_PER_THREAD).max(1) as usize)
            .min(self.worker_count + 1)
            .max(1);

        if want_threads <= 1 || conv.batch != 1 {
            run_conv_single(conv, input.as_slice(), out, caller_f32, caller_i16);
            return Ok(());
        }

        let plane = conv.h_out * conv.w_out;
        let tasks: Vec<MorselWork> = if conv.depthwise && conv.c_out >= 4 {
            let active = want_threads.min(conv.c_out);
            let chunk = conv.c_out.div_ceil(active);
            let mut v = Vec::with_capacity(active);
            let mut c0 = 0usize;
            while c0 < conv.c_out {
                let c1 = (c0 + chunk).min(conv.c_out);
                v.push(MorselWork::DepthwiseChannels { c_range: c0..c1 });
                c0 = c1;
            }
            v
        } else if conv.pointwise && conv.w_out >= Q_NR * 2 {
            let active = want_threads.min(conv.w_out / Q_NR);
            let cols_per = conv.w_out.div_ceil(active).next_multiple_of(Q_NR);
            let mut v = Vec::with_capacity(active);
            let mut cur = 0usize;
            while cur < conv.w_out {
                let end = (cur + cols_per).min(conv.w_out);
                v.push(MorselWork::PointwiseCols { ow_range: cur..end });
                cur = end;
            }
            v
        } else if !conv.depthwise && conv.h_out >= 4 {
            let active = want_threads.min(conv.h_out);
            let rows_per = conv.h_out.div_ceil(active);
            let mut v = Vec::with_capacity(active);
            let mut cur = 0usize;
            while cur < conv.h_out {
                let end = (cur + rows_per).min(conv.h_out);
                v.push(MorselWork::SpatialRows { oh_range: cur..end });
                cur = end;
            }
            v
        } else {
            run_conv_single(conv, input.as_slice(), out, caller_f32, caller_i16);
            return Ok(());
        };

        if tasks.len() <= 1 {
            run_conv_single(conv, input.as_slice(), out, caller_f32, caller_i16);
            return Ok(());
        }

        let active_workers = tasks.len() - 1;
        let job = Arc::new(QuantJob {
            conv: Arc::clone(conv),
            input: Arc::clone(&input),
            tasks: tasks.clone(),
            active_workers,
            failed: AtomicBool::new(false),
        });
        {
            let mut guard = lock_unpoisoned(&self.shared.mu);
            if guard.worker_panicked || guard.closing {
                return Err(QuantFallbackReason::WorkerPoolFault);
            }
            guard.job = Some(Arc::clone(&job));
            guard.busy = guard.alive_workers;
            let next_gen = guard.generation.wrapping_add(1);
            guard.generation = next_gen;
            self.shared.gen_hint.store(next_gen, Ordering::Release);
            self.shared.work_cv.notify_all();
        }

        // Calling thread executes task 0 concurrently!
        let x = input.as_slice();
        match &tasks[0] {
            MorselWork::DepthwiseChannels { c_range } => {
                let len = c_range.len() * plane;
                conv.run_depthwise_channels(
                    x,
                    0,
                    c_range.clone(),
                    &mut out[c_range.start * plane..c_range.start * plane + len],
                    caller_f32,
                );
            }
            MorselWork::PointwiseCols { ow_range } => {
                let len = conv.c_out * ow_range.len();
                conv.run_pointwise_morsel(
                    x,
                    0,
                    ow_range.clone(),
                    &mut caller_tile[..len],
                    caller_f32,
                    caller_i16,
                );
            }
            MorselWork::SpatialRows { oh_range } => {
                let len = conv.c_out * oh_range.len() * conv.w_out;
                conv.run_spatial_morsel(
                    x,
                    0,
                    oh_range.clone(),
                    0..conv.w_out,
                    &mut caller_tile[..len],
                    caller_f32,
                    caller_i16,
                );
            }
        }

        // Wait for all workers to finish this generation.
        let worker_panicked = {
            let mut guard = lock_unpoisoned(&self.shared.mu);
            while guard.busy > 0 {
                guard = wait_unpoisoned(&self.shared.done_cv, guard);
            }
            guard.job = None;
            guard.worker_panicked
        };
        if worker_panicked || job.failed.load(Ordering::Acquire) {
            return Err(QuantFallbackReason::WorkerPoolFault);
        }

        // Scatter contiguous channel spans from caller_tile (task 0) and worker_tiles (tasks 1..).
        match &tasks[0] {
            MorselWork::DepthwiseChannels { .. } => {
                for (w_idx, task) in tasks.iter().enumerate().skip(1) {
                    if let MorselWork::DepthwiseChannels { c_range } = task {
                        let len = c_range.len() * plane;
                        let tile = lock_unpoisoned(&self.worker_tiles[w_idx - 1]);
                        out[c_range.start * plane..c_range.start * plane + len]
                            .copy_from_slice(&tile[..len]);
                    }
                }
            }
            MorselWork::PointwiseCols { ow_range } => {
                let tw0 = ow_range.len();
                for co in 0..conv.c_out {
                    out[co * conv.w_out + ow_range.start..co * conv.w_out + ow_range.end]
                        .copy_from_slice(&caller_tile[co * tw0..(co + 1) * tw0]);
                }
                for (w_idx, task) in tasks.iter().enumerate().skip(1) {
                    if let MorselWork::PointwiseCols { ow_range } = task {
                        let tw = ow_range.len();
                        let tile = lock_unpoisoned(&self.worker_tiles[w_idx - 1]);
                        for co in 0..conv.c_out {
                            out[co * conv.w_out + ow_range.start..co * conv.w_out + ow_range.end]
                                .copy_from_slice(&tile[co * tw..(co + 1) * tw]);
                        }
                    }
                }
            }
            MorselWork::SpatialRows { oh_range } => {
                let r0 = oh_range.len() * conv.w_out;
                let s0 = oh_range.start * conv.w_out;
                for co in 0..conv.c_out {
                    out[co * plane + s0..co * plane + s0 + r0]
                        .copy_from_slice(&caller_tile[co * r0..(co + 1) * r0]);
                }
                for (w_idx, task) in tasks.iter().enumerate().skip(1) {
                    if let MorselWork::SpatialRows { oh_range } = task {
                        let r_elems = oh_range.len() * conv.w_out;
                        let row_start = oh_range.start * conv.w_out;
                        let tile = lock_unpoisoned(&self.worker_tiles[w_idx - 1]);
                        for co in 0..conv.c_out {
                            out[co * plane + row_start..co * plane + row_start + r_elems]
                                .copy_from_slice(&tile[co * r_elems..(co + 1) * r_elems]);
                        }
                    }
                }
            }
        }

        Ok(())
    }

    fn signal_close(&self) {
        let mut guard = lock_unpoisoned(&self.shared.mu);
        if let Some(job) = guard.job.as_ref() {
            job.failed.store(true, Ordering::Release);
        }
        guard.closing = true;
        guard.job = None;
        self.shared.gen_hint.store(u64::MAX, Ordering::Release);
        self.shared.work_cv.notify_all();
        self.shared.done_cv.notify_all();
    }
}

impl Drop for PersistentQuantPool {
    fn drop(&mut self) {
        self.signal_close();
        if let Some(group) = self.worker_group.take() {
            let _ = group.drain_and_shutdown();
        }
    }
}

fn run_conv_single(
    conv: &PreparedQuantConv,
    x: &[f32],
    out: &mut [f32],
    panel_f32: &mut [f32],
    panel_i16: &mut [i16],
) {
    let plane = conv.h_out * conv.w_out;
    if conv.depthwise {
        for n in 0..conv.batch {
            let start = n * conv.c_out * plane;
            conv.run_depthwise_channels(
                x,
                n,
                0..conv.c_out,
                &mut out[start..start + conv.c_out * plane],
                panel_f32,
            );
        }
    } else {
        for n in 0..conv.batch {
            let base = n * conv.c_out * plane;
            conv.run_spatial_morsel(
                x,
                n,
                0..conv.h_out,
                0..conv.w_out,
                &mut out[base..base + conv.c_out * plane],
                panel_f32,
                panel_i16,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Graph compilation, scratch arena, and execution
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum QSource {
    Slot(usize),
    Const(usize),
}

#[derive(Clone, Debug)]
enum QKernel {
    Conv(Arc<PreparedQuantConv>),
    Focus2x2 {
        in_dims: [usize; 4],
        quadrants: [(usize, usize); 4],
    },
    Silu,
    Sigmoid,
    Relu,
    Binary(BinaryOp, Broadcast),
    Pool(Pool),
    Gather(Gather),
    Concat(Concat),
    Copy,
    MatMul {
        m: usize,
        k: usize,
        n: usize,
        const_rhs_quant: Option<QuantizedWeightTensor>,
    },
}

#[derive(Clone, Debug)]
struct QStep {
    kernel: QKernel,
    sources: Vec<QSource>,
    output: usize,
    output_len: usize,
}

/// Reusable pre-allocated activation, worker scratch, and region-owned persistent morsel pool for
/// **zero steady-state per-frame heap allocations and zero per-frame thread spawns** (`RC-20`).
pub struct QuantScratchArena {
    slots: Vec<Arc<Vec<f32>>>,
    empty_slot: Arc<Vec<f32>>,
    caller_f32_panel: Vec<f32>,
    caller_i16_panel: Vec<i16>,
    caller_tile: Vec<f32>,
    worker_panels: WorkerPanels,
    worker_tiles: WorkerTiles,
    max_workers: usize,
    pool: Option<PersistentQuantPool>,
}

impl fmt::Debug for QuantScratchArena {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuantScratchArena")
            .field("slots", &self.slots.len())
            .field("max_workers", &self.max_workers)
            .field(
                "active_pool_workers",
                &self.pool.as_ref().map_or(0, |p| p.worker_count),
            )
            .finish()
    }
}

impl QuantScratchArena {
    /// Pre-allocates every activation slot and per-worker buffer needed for `graph` at up to
    /// `max_threads` so subsequent frames execute with 0 slot reallocations and 0 thread spawns.
    #[must_use]
    pub fn for_graph(graph: &OptimizedQuantGraph, max_threads: ExecThreads) -> Self {
        let slots = graph
            .slot_capacities
            .iter()
            .map(|&cap| Arc::new(vec![0.0_f32; cap]))
            .collect();
        let workers = max_threads.get().saturating_sub(1);
        let panels_vec: Vec<Mutex<(Vec<f32>, Vec<i16>)>> = (0..workers)
            .map(|_| {
                Mutex::new((
                    vec![0.0_f32; graph.max_panel_floats],
                    vec![0_i16; graph.max_panel_floats],
                ))
            })
            .collect();
        let tiles_vec: Vec<Mutex<Vec<f32>>> = (0..workers)
            .map(|_| Mutex::new(vec![0.0_f32; graph.max_morsel_out_floats]))
            .collect();
        Self {
            slots,
            empty_slot: Arc::new(Vec::new()),
            caller_f32_panel: vec![0.0_f32; graph.max_panel_floats],
            caller_i16_panel: vec![0_i16; graph.max_panel_floats],
            caller_tile: vec![0.0_f32; graph.max_morsel_out_floats],
            worker_panels: Arc::new(panels_vec),
            worker_tiles: Arc::new(tiles_vec),
            max_workers: workers,
            pool: None,
        }
    }
}

/// Prepared quantized `core::simd` execution graph with immutable generation binding,
/// compile-time E-Graph fusion receipt, persistent morsel worker pool, and automatic
/// `ScalarExecutor` fallback (`RC-20`).
#[derive(Clone, Debug)]
pub struct OptimizedQuantGraph {
    mode: QuantExecMode,
    graph: ModelIrGraph,
    raw_parameters: BTreeMap<String, Vec<f32>>,
    constants: Vec<Arc<Vec<f32>>>,
    runtime_inputs: Vec<(String, usize, usize)>,
    outputs: Vec<(String, usize, TensorPort)>,
    steps: Vec<QStep>,
    slot_capacities: Vec<usize>,
    max_panel_floats: usize,
    max_morsel_out_floats: usize,
    fusion_receipt: FusionRewriteReceipt,
    quantized_generation_digest: ContentDigest,
    resident_bytes: usize,
    total_macs: u64,
}

impl OptimizedQuantGraph {
    /// Prepares a quantized `core::simd` execution plan from a frozen `ModelIrGraph` and constant
    /// F32 parameters, wiring [`QuantizedWeightTensor`] + [`analyze_egraph_fusions`].
    pub fn prepare(
        graph: &ModelIrGraph,
        parameters: &BTreeMap<String, Vec<f32>>,
        mode: QuantExecMode,
        cx: &ScalarExecCx,
    ) -> Result<Self, ExecError> {
        GraphValidator::validate(graph)?;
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

        let mut ports: BTreeMap<String, TensorPort> = BTreeMap::new();
        let mut sources: BTreeMap<String, QSource> = BTreeMap::new();
        let mut constants: Vec<Arc<Vec<f32>>> = Vec::new();
        let mut runtime_inputs: Vec<(String, usize, usize)> = Vec::new();
        let mut slot_capacities: Vec<usize> = Vec::new();

        for port in graph.inputs() {
            ports.insert(port.name().to_owned(), port.clone());
            let elems = port.shape().num_elements()?;
            if let Some(vals) = parameters.get(port.name()) {
                if vals.len() != elems {
                    return Err(ExecError::ShapeMismatch {
                        node_id: "quant-prepare".to_owned(),
                        op_id: "PREPARE",
                        reason: format!("parameter '{}' length mismatch", port.name()),
                    });
                }
                let cid = constants.len();
                constants.push(Arc::new(vals.clone()));
                sources.insert(port.name().to_owned(), QSource::Const(cid));
            } else {
                let sid = slot_capacities.len();
                slot_capacities.push(elems);
                sources.insert(port.name().to_owned(), QSource::Slot(sid));
                runtime_inputs.push((port.name().to_owned(), sid, elems));
            }
        }

        let mut out_ports = Vec::with_capacity(sorted.len());
        let mut total_macs = 0_u64;
        for node in &sorted {
            let mut ins = Vec::with_capacity(node.inputs().len());
            for name in node.inputs() {
                let p = ports.get(name).ok_or_else(|| ExecError::ShapeMismatch {
                    node_id: node.id().to_owned(),
                    op_id: node.op().stable_id(),
                    reason: format!("missing input port '{name}'"),
                })?;
                ins.push(p.clone());
            }
            let refs: Vec<&TensorPort> = ins.iter().collect();
            let outs = infer_operator_outputs(
                node.id(),
                node.op(),
                &refs,
                node.outputs(),
                node.attributes(),
                graph.generation(),
            )?;
            let node_macs = compute_node_macs(node, &ins, &outs).unwrap_or(0);
            total_macs = total_macs.saturating_add(node_macs);
            for port in &outs {
                ports.insert(port.name().to_owned(), port.clone());
                let sid = slot_capacities.len();
                slot_capacities.push(port.shape().num_elements()?);
                sources.insert(port.name().to_owned(), QSource::Slot(sid));
            }
            out_ports.push(outs);
        }

        // Compile-time E-Graph / rewrite-rule fusion pass (§6.6)!
        let fusion_receipt = analyze_egraph_fusions(graph, &sorted, &ports);

        let output_names: Vec<&str> = graph.outputs().iter().map(TensorPort::name).collect();
        let mut uses: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (idx, node) in sorted.iter().enumerate() {
            if fusion_receipt.eliminated_nodes.contains(node.id()) {
                continue;
            }
            for name in node.inputs() {
                uses.entry(name.as_str()).or_default().push(idx);
            }
        }

        let resolve_source = |name: &str,
                              sources: &BTreeMap<String, QSource>,
                              aliases: &BTreeMap<String, String>|
         -> Option<QSource> {
            let mut cur = name;
            while let Some(next) = aliases.get(cur) {
                cur = next.as_str();
            }
            sources.get(cur).copied()
        };

        let mut fused_act: Vec<bool> = vec![false; sorted.len()];
        let mut steps = Vec::with_capacity(sorted.len());
        let mut max_panel_floats = 64usize;
        let mut max_morsel_out_floats = 64usize;
        let mut resident_bytes = 0usize;
        let mut conv_seen = 0usize;

        for (index, node) in sorted.iter().enumerate() {
            cx.checkpoint("quant:prepare-node")?;
            if fused_act[index] || fusion_receipt.eliminated_nodes.contains(node.id()) {
                continue;
            }
            let out = &out_ports[index][0];
            let out_dims = out.shape().dims();
            let out_len = out.shape().num_elements()?;

            // E-Graph Focus2x2 fused SpaceToDepth match!
            if let Some(Focus2x2Match {
                source_input,
                output_name,
                quadrant_order,
                in_dims,
                ..
            }) = fusion_receipt.focus_matches.get(node.id())
            {
                let src = resolve_source(source_input, &sources, &fusion_receipt.identity_aliases)
                    .ok_or_else(|| ExecError::ShapeMismatch {
                        node_id: node.id().to_owned(),
                        op_id: "FOCUS2X2",
                        reason: "missing focus source".to_owned(),
                    })?;
                let Some(QSource::Slot(output)) = sources.get(output_name).copied() else {
                    return Err(ExecError::ShapeMismatch {
                        node_id: node.id().to_owned(),
                        op_id: "FOCUS2X2",
                        reason: "missing focus output slot".to_owned(),
                    });
                };
                steps.push(QStep {
                    kernel: QKernel::Focus2x2 {
                        in_dims: *in_dims,
                        quadrants: *quadrant_order,
                    },
                    sources: vec![src],
                    output,
                    output_len: out_len,
                });
                continue;
            }

            let mut step_sources = Vec::with_capacity(node.inputs().len());
            for inp in node.inputs() {
                step_sources.push(
                    resolve_source(inp, &sources, &fusion_receipt.identity_aliases).ok_or_else(
                        || ExecError::ShapeMismatch {
                            node_id: node.id().to_owned(),
                            op_id: node.op().stable_id(),
                            reason: format!("missing resolved source '{inp}'"),
                        },
                    )?,
                );
            }
            let in_dims = |i: usize| -> Vec<usize> {
                ports[node.inputs()[i].as_str()].shape().dims().to_vec()
            };
            let mut final_output_name = out.name().to_owned();

            let kernel = match node.op() {
                OpCode::Conv2d => {
                    let w_src = step_sources.get(1).copied();
                    let b_src = step_sources.get(2).copied();
                    let Some(QSource::Const(w_cid)) = w_src else {
                        return Err(ExecError::ShapeMismatch {
                            node_id: node.id().to_owned(),
                            op_id: "OP-CONV2D-001",
                            reason: "non-constant conv weights unsupported in quantized graph"
                                .to_owned(),
                        });
                    };
                    let bias_slice = match b_src {
                        Some(QSource::Const(b_cid)) => Some(constants[b_cid].as_slice()),
                        _ => None,
                    };
                    // Detect stem (first conv) or detection-head output projection (unfused conv
                    // feeding Sigmoid/Concat/Reshape or graph output directly).
                    let consumers = uses.get(out.name()).map(Vec::as_slice).unwrap_or(&[]);
                    let feeds_head_or_output = output_names.contains(&out.name())
                        || consumers.iter().any(|&c_idx| {
                            matches!(
                                sorted[c_idx].op(),
                                OpCode::Sigmoid | OpCode::Concat | OpCode::Reshape
                            )
                        });
                    let is_head_or_stem_boundary = conv_seen == 0 || feeds_head_or_output;
                    conv_seen += 1;

                    let mut conv = PreparedQuantConv::prepare(
                        node,
                        &ports[node.inputs()[0].as_str()],
                        (&ports[node.inputs()[1].as_str()], constants[w_cid].as_slice()),
                        bias_slice,
                        out,
                        mode,
                        is_head_or_stem_boundary,
                    )?
                    .ok_or_else(|| ExecError::ShapeMismatch {
                        node_id: node.id().to_owned(),
                        op_id: "OP-CONV2D-001",
                        reason: "unsupported conv geometry in quantized graph".to_owned(),
                    })?;
                    if let &[only] = consumers
                        && !output_names.contains(&out.name())
                        && sorted[only].inputs().len() == 1
                    {
                        match sorted[only].op() {
                            OpCode::Silu => {
                                conv.act = ActKind::Silu;
                                fused_act[only] = true;
                                final_output_name = sorted[only].outputs()[0].clone();
                            }
                            OpCode::Relu => {
                                conv.act = ActKind::Relu;
                                fused_act[only] = true;
                                final_output_name = sorted[only].outputs()[0].clone();
                            }
                            _ => {}
                        }
                    }
                    let panel_need = if conv.depthwise {
                        conv.w_out
                    } else {
                        conv.taps * Q_NR
                    };
                    max_panel_floats = max_panel_floats.max(panel_need);
                    max_morsel_out_floats = max_morsel_out_floats.max(conv.output_len());
                    resident_bytes = resident_bytes.saturating_add(conv.resident_bytes());
                    step_sources.truncate(1);
                    QKernel::Conv(Arc::new(conv))
                }
                OpCode::Silu => QKernel::Silu,
                OpCode::Sigmoid => QKernel::Sigmoid,
                OpCode::Relu => QKernel::Relu,
                OpCode::Add | OpCode::Sub | OpCode::Mul | OpCode::Div => {
                    let op = BinaryOp::of(node.op()).ok_or_else(|| ExecError::ShapeMismatch {
                        node_id: node.id().to_owned(),
                        op_id: node.op().stable_id(),
                        reason: "invalid binary op".to_owned(),
                    })?;
                    QKernel::Binary(op, Broadcast::new(&in_dims(0), &in_dims(1), out_dims))
                }
                OpCode::MaxPool2d => {
                    let pool = Pool::new(node, &in_dims(0), out_dims)?.ok_or_else(|| {
                        ExecError::ShapeMismatch {
                            node_id: node.id().to_owned(),
                            op_id: "OP-MAXPOOL2D-001",
                            reason: "unsupported pool geometry".to_owned(),
                        }
                    })?;
                    QKernel::Pool(pool)
                }
                OpCode::Transpose | OpCode::Slice => {
                    let g = Gather::new(node, &in_dims(0), out_dims)?.ok_or_else(|| {
                        ExecError::ShapeMismatch {
                            node_id: node.id().to_owned(),
                            op_id: node.op().stable_id(),
                            reason: "unsupported gather geometry".to_owned(),
                        }
                    })?;
                    QKernel::Gather(g)
                }
                OpCode::Concat => {
                    let dims: Vec<Vec<usize>> = (0..node.inputs().len()).map(in_dims).collect();
                    let refs: Vec<&[usize]> = dims.iter().map(Vec::as_slice).collect();
                    let c = Concat::new(node, &refs, out_dims)?.ok_or_else(|| {
                        ExecError::ShapeMismatch {
                            node_id: node.id().to_owned(),
                            op_id: "OP-CONCAT-001",
                            reason: "unsupported concat geometry".to_owned(),
                        }
                    })?;
                    QKernel::Concat(c)
                }
                OpCode::Reshape | OpCode::Squeeze | OpCode::Unsqueeze => QKernel::Copy,
                OpCode::MatMul => {
                    let ad = in_dims(0);
                    let bd = in_dims(1);
                    if ad.len() != 2 || bd.len() != 2 || ad[1] != bd[0] {
                        return Err(ExecError::ShapeMismatch {
                            node_id: node.id().to_owned(),
                            op_id: "OP-MATMUL-001",
                            reason: "quantized MatMul expects 2D [M,K]x[K,N]".to_owned(),
                        });
                    }
                    let const_rhs_quant = if let Some(QSource::Const(cid)) = step_sources.get(1) {
                        let q = match mode {
                            QuantExecMode::SymmetricInt8PerChannel => Some(
                                QuantizedWeightTensor::calibrate_symmetric_i8_per_channel(
                                    node.inputs()[1].clone(),
                                    bd.clone(),
                                    1,
                                    &constants[*cid],
                                ),
                            ),
                            QuantExecMode::GroupWiseInt4WeightOnly { group_size } => {
                                Some(QuantizedWeightTensor::calibrate_groupwise_i4(
                                    node.inputs()[1].clone(),
                                    bd.clone(),
                                    group_size,
                                    &constants[*cid],
                                ))
                            }
                            QuantExecMode::FastF32Simd => None,
                        };
                        match q {
                            Some(Ok(qt)) => Some(qt),
                            Some(Err(err)) => {
                                return Err(ExecError::ShapeMismatch {
                                    node_id: node.id().to_owned(),
                                    op_id: "OP-MATMUL-001",
                                    reason: format!("quantized matmul prep failed: {err}"),
                                });
                            }
                            None => None,
                        }
                    } else {
                        None
                    };
                    QKernel::MatMul {
                        m: ad[0],
                        k: ad[1],
                        n: bd[1],
                        const_rhs_quant,
                    }
                }
                _ => {
                    return Err(ExecError::ShapeMismatch {
                        node_id: node.id().to_owned(),
                        op_id: node.op().stable_id(),
                        reason: "operator unsupported in OptimizedQuantGraph".to_owned(),
                    });
                }
            };

            let Some(QSource::Slot(output)) = sources.get(&final_output_name).copied() else {
                return Err(ExecError::ShapeMismatch {
                    node_id: node.id().to_owned(),
                    op_id: node.op().stable_id(),
                    reason: "missing step output slot".to_owned(),
                });
            };
            steps.push(QStep {
                kernel,
                sources: step_sources,
                output,
                output_len: out_len,
            });
        }

        let mut outputs = Vec::with_capacity(graph.outputs().len());
        for port in graph.outputs() {
            let Some(QSource::Slot(slot)) =
                resolve_source(port.name(), &sources, &fusion_receipt.identity_aliases)
            else {
                return Err(ExecError::ShapeMismatch {
                    node_id: "quant-prepare".to_owned(),
                    op_id: "OUTPUT",
                    reason: format!("missing output slot '{}'", port.name()),
                });
            };
            outputs.push((port.name().to_owned(), slot, port.clone()));
        }

        let ir_bytes = encode_canonical_model_ir(graph)?;
        let mut enc = CanonicalEncoder::new();
        enc.text(QUANT_SIMD_PLAN_TAG);
        enc.text(mode.stable_id());
        enc.digest(ContentDigest::sha256(&ir_bytes));
        enc.digest(fusion_receipt.receipt_digest);
        enc.u64(resident_bytes as u64);
        let quantized_generation_digest = ContentDigest::sha256(&enc.finish());

        let prepared = Self {
            mode,
            graph: graph.clone(),
            raw_parameters: parameters.clone(),
            constants,
            runtime_inputs,
            outputs,
            steps,
            slot_capacities,
            max_panel_floats,
            max_morsel_out_floats,
            fusion_receipt,
            quantized_generation_digest,
            resident_bytes,
            total_macs,
        };
        prepared
            .verify_quantized_integrity()
            .map_err(|err| ExecError::ShapeMismatch {
                node_id: "quant-prepare".to_owned(),
                op_id: "INTEGRITY",
                reason: format!("prepared quantized integrity check failed: {err}"),
            })?;
        Ok(prepared)
    }

    /// Quantized mode selected for this immutable prepared plan.
    #[must_use]
    pub const fn mode(&self) -> QuantExecMode {
        self.mode
    }

    /// Compile-time E-Graph / rewrite-rule fusion receipt (`§6.6`).
    #[must_use]
    pub const fn fusion_receipt(&self) -> &FusionRewriteReceipt {
        &self.fusion_receipt
    }

    /// Distinct immutable quantized kernel/plan generation digest (`MODEL-INV-006`).
    #[must_use]
    pub const fn quantized_generation_digest(&self) -> ContentDigest {
        self.quantized_generation_digest
    }

    /// Total bytes of packed quantized weights and bias resident in this plan.
    #[must_use]
    pub const fn resident_bytes(&self) -> usize {
        self.resident_bytes
    }

    /// Verifies SHA-256 weight and scale checksums across every quantized convolution and MatMul
    /// layer in this graph.
    pub fn verify_quantized_integrity(&self) -> Result<(), QuantError> {
        for step in &self.steps {
            match &step.kernel {
                QKernel::Conv(conv) => conv.verify_checksum()?,
                QKernel::MatMul {
                    const_rhs_quant: Some(q),
                    ..
                } => q.verify_integrity()?,
                _ => {}
            }
        }
        Ok(())
    }

    /// Zero-allocation per-frame runtime integrity check across every quantized layer.
    fn verify_runtime_integrity_fast(&self) -> Result<(), QuantError> {
        for step in &self.steps {
            match &step.kernel {
                QKernel::Conv(conv) => conv.verify_fast_runtime_checksum()?,
                QKernel::MatMul {
                    const_rhs_quant: Some(q),
                    ..
                } => q.verify_integrity()?,
                _ => {}
            }
        }
        Ok(())
    }

    /// Test-only helper to corrupt the first quantized scale bit in-place so adversarial suites
    /// can prove automatic fail-safe fallback to `ScalarExecutor`.
    pub fn corrupt_first_scale_for_fault_test(&mut self) -> bool {
        for step in &mut self.steps {
            if let QKernel::Conv(conv_arc) = &mut step.kernel {
                let conv = Arc::make_mut(conv_arc);
                match &mut conv.weights {
                    QuantWeightStorage::Int8 { scales_w, .. } if !scales_w.is_empty() => {
                        scales_w[0] = f32::from_bits(scales_w[0].to_bits() ^ 0x0001_0000);
                        return true;
                    }
                    QuantWeightStorage::Int4 { group_scales, .. } if !group_scales.is_empty() => {
                        group_scales[0] = f32::from_bits(group_scales[0].to_bits() ^ 0x0001_0000);
                        return true;
                    }
                    _ => {}
                }
            }
        }
        false
    }

    /// Executes into a pre-allocated [`QuantScratchArena`] (0 steady-state slot reallocations and
    /// 0 per-frame thread spawns!) with explicit `threads`, region-owned persistent morsel pool,
    /// zero-alloc per-frame integrity verification, finiteness guards, and **automatic fail-safe
    /// fallback to [`ScalarExecutor`]** on any NaN/Inf activation or corrupt checksum!
    pub fn run_with_scalar_fallback(
        &self,
        inputs: &[(String, Tensor)],
        arena: &mut QuantScratchArena,
        threads: ExecThreads,
        budget: ExecBudget,
        cx: &ScalarExecCx,
    ) -> Result<QuantExecOutcome, ExecError> {
        if self.verify_runtime_integrity_fast().is_err() {
            return self.fallback_to_scalar(
                inputs,
                budget,
                cx,
                QuantFallbackReason::CorruptQuantizedChecksum,
            );
        }

        let mut reallocations = 0usize;
        for (name, slot, expected_len) in &self.runtime_inputs {
            let tensor = inputs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, t)| t)
                .ok_or_else(|| ExecError::ShapeMismatch {
                    node_id: "quant-run".to_owned(),
                    op_id: "INPUT",
                    reason: format!("missing runtime input '{name}'"),
                })?;
            let vals = tensor.to_vec::<f32>()?;
            if vals.len() != *expected_len {
                return Err(ExecError::ShapeMismatch {
                    node_id: "quant-run".to_owned(),
                    op_id: "INPUT",
                    reason: format!("input '{name}' length mismatch"),
                });
            }
            if vals.iter().any(|v| !v.is_finite()) {
                return self.fallback_to_scalar(
                    inputs,
                    budget,
                    cx,
                    QuantFallbackReason::NonFiniteInputActivation,
                );
            }
            let buf = Arc::make_mut(&mut arena.slots[*slot]);
            let cap_before = buf.capacity();
            buf.resize(*expected_len, 0.0);
            if buf.capacity() != cap_before {
                reallocations += 1;
            }
            buf.copy_from_slice(&vals);
        }

        let t_count = threads.get();
        let needed_workers = t_count.saturating_sub(1);
        if arena.max_workers < needed_workers {
            // Drain any existing pool before replacing worker scratch buffers.
            arena.pool = None;
            let panels_vec: Vec<Mutex<(Vec<f32>, Vec<i16>)>> = (0..needed_workers)
                .map(|_| {
                    Mutex::new((
                        vec![0.0_f32; self.max_panel_floats],
                        vec![0_i16; self.max_panel_floats],
                    ))
                })
                .collect();
            let tiles_vec: Vec<Mutex<Vec<f32>>> = (0..needed_workers)
                .map(|_| Mutex::new(vec![0.0_f32; self.max_morsel_out_floats]))
                .collect();
            arena.worker_panels = Arc::new(panels_vec);
            arena.worker_tiles = Arc::new(tiles_vec);
            arena.max_workers = needed_workers;
            reallocations += 1;
        }
        if needed_workers == 0 {
            // Single-threaded call leaves any warm pool idle (zero futex wakes) or unused.
        } else if arena
            .pool
            .as_ref()
            .is_none_or(|p| p.worker_count != needed_workers)
        {
            arena.pool = None;
            arena.pool = Some(PersistentQuantPool::new(
                needed_workers,
                Arc::clone(&arena.worker_panels),
                Arc::clone(&arena.worker_tiles),
            ));
        }

        let mut pool_fault: Option<QuantFallbackReason> = None;
        for step in &self.steps {
            cx.checkpoint("quant:step")?;
            let out_slot = step.output;
            let mut out_arc = std::mem::replace(
                &mut arena.slots[out_slot],
                Arc::clone(&arena.empty_slot),
            );
            let out_vec = Arc::make_mut(&mut out_arc);
            let cap_before = out_vec.capacity();
            out_vec.resize(step.output_len, 0.0);
            if out_vec.capacity() != cap_before {
                reallocations += 1;
            }

            match &step.kernel {
                QKernel::Conv(conv) => {
                    let q_in = match step.sources[0] {
                        QSource::Const(cid) => Arc::clone(&self.constants[cid]),
                        QSource::Slot(sid) => Arc::clone(&arena.slots[sid]),
                    };
                    if needed_workers > 0
                        && let Some(p) = &arena.pool
                    {
                        if let Err(reason) = p.run_conv(
                            conv,
                            q_in,
                            out_vec,
                            &mut arena.caller_f32_panel,
                            &mut arena.caller_i16_panel,
                            &mut arena.caller_tile,
                            t_count,
                        ) {
                            arena.slots[out_slot] = out_arc;
                            pool_fault = Some(reason);
                            break;
                        }
                    } else {
                        run_conv_single(
                            conv,
                            q_in.as_slice(),
                            out_vec,
                            &mut arena.caller_f32_panel,
                            &mut arena.caller_i16_panel,
                        );
                    }
                }
                QKernel::Focus2x2 { in_dims, quadrants } => {
                    let src = borrow_source(step.sources[0], &arena.slots, &self.constants);
                    run_focus_2x2(src, *in_dims, *quadrants, out_vec);
                }
                QKernel::Silu => {
                    let src = borrow_source(step.sources[0], &arena.slots, &self.constants);
                    out_vec.copy_from_slice(src);
                    let mut i = 0usize;
                    while i + 8 <= out_vec.len() {
                        let v = Simd::<f32, 8>::from_slice(&out_vec[i..i + 8]);
                        silu_fast_simd8(v).copy_to_slice(&mut out_vec[i..i + 8]);
                        i += 8;
                    }
                    while i < out_vec.len() {
                        out_vec[i] = apply_act_scalar(out_vec[i], ActKind::Silu);
                        i += 1;
                    }
                }
                QKernel::Sigmoid => {
                    let src = borrow_source(step.sources[0], &arena.slots, &self.constants);
                    let mut i = 0usize;
                    while i + 8 <= src.len() {
                        let v = Simd::<f32, 8>::from_slice(&src[i..i + 8]);
                        sigmoid_fast_simd8(v).copy_to_slice(&mut out_vec[i..i + 8]);
                        i += 8;
                    }
                    while i < src.len() {
                        out_vec[i] = 1.0 / (1.0 + (-src[i]).clamp(-87.0, 87.0).exp());
                        i += 1;
                    }
                }
                QKernel::Relu => {
                    let src = borrow_source(step.sources[0], &arena.slots, &self.constants);
                    let mut i = 0usize;
                    let zero = Simd::<f32, 8>::splat(0.0);
                    while i + 8 <= src.len() {
                        Simd::<f32, 8>::from_slice(&src[i..i + 8])
                            .simd_max(zero)
                            .copy_to_slice(&mut out_vec[i..i + 8]);
                        i += 8;
                    }
                    while i < src.len() {
                        out_vec[i] = src[i].max(0.0);
                        i += 1;
                    }
                }
                QKernel::Binary(op, bcast) => {
                    let a = borrow_source(step.sources[0], &arena.slots, &self.constants);
                    let b = borrow_source(step.sources[1], &arena.slots, &self.constants);
                    bcast.run(*op, a, b, out_vec);
                }
                QKernel::Pool(pool_op) => {
                    let a = borrow_source(step.sources[0], &arena.slots, &self.constants);
                    pool_op.run(a, out_vec);
                }
                QKernel::Gather(g) => {
                    let a = borrow_source(step.sources[0], &arena.slots, &self.constants);
                    g.run(a, out_vec);
                }
                QKernel::Concat(c) => {
                    let slices: Vec<&[f32]> = step
                        .sources
                        .iter()
                        .map(|&s| borrow_source(s, &arena.slots, &self.constants))
                        .collect();
                    c.run(&slices, out_vec);
                }
                QKernel::Copy => {
                    let src = borrow_source(step.sources[0], &arena.slots, &self.constants);
                    out_vec.copy_from_slice(src);
                }
                QKernel::MatMul {
                    m,
                    k,
                    n,
                    const_rhs_quant,
                } => {
                    let a = borrow_source(step.sources[0], &arena.slots, &self.constants);
                    if let Some(rhs_q) = const_rhs_quant {
                        let res = fss_model_ir::quantization::quantized_matmul_simd(
                            a, *m, *k, rhs_q, *n,
                        )
                        .map_err(|err| ExecError::ShapeMismatch {
                            node_id: "quant-matmul".to_owned(),
                            op_id: "OP-MATMUL-001",
                            reason: format!("quantized_matmul_simd failed: {err}"),
                        })?;
                        out_vec.resize(res.len(), 0.0);
                        out_vec.copy_from_slice(&res);
                    } else {
                        let b = borrow_source(step.sources[1], &arena.slots, &self.constants);
                        out_vec.resize(m * n, 0.0);
                        for r in 0..*m {
                            for c in 0..*n {
                                let mut acc = 0.0_f32;
                                for kk in 0..*k {
                                    acc += a[r * *k + kk] * b[kk * *n + c];
                                }
                                out_vec[r * *n + c] = acc;
                            }
                        }
                    }
                }
            }
            arena.slots[out_slot] = out_arc;
        }

        if let Some(reason) = pool_fault {
            arena.pool = None;
            return self.fallback_to_scalar(inputs, budget, cx, reason);
        }

        let mut out_tensors = BTreeMap::new();
        for (name, slot, port) in &self.outputs {
            let vals = arena.slots[*slot].as_slice();
            if vals.iter().any(|v| !v.is_finite()) {
                return self.fallback_to_scalar(
                    inputs,
                    budget,
                    cx,
                    QuantFallbackReason::NonFiniteOutputActivation,
                );
            }
            let tensor = Tensor::from_values(port.shape().clone(), vals, self.graph.generation())?;
            out_tensors.insert(name.clone(), tensor);
        }

        let outcome = ExecOutcome::new(
            out_tensors,
            self.total_macs,
            self.resident_bytes,
            self.steps.len(),
        );
        Ok(QuantExecOutcome {
            outcome,
            mode: self.mode,
            quantized_generation_digest: self.quantized_generation_digest,
            fallback_triggered: false,
            fallback_reason: None,
            steady_state_slot_reallocations: reallocations,
            threads_used: t_count,
        })
    }

    fn fallback_to_scalar(
        &self,
        runtime_inputs: &[(String, Tensor)],
        budget: ExecBudget,
        cx: &ScalarExecCx,
        reason: QuantFallbackReason,
    ) -> Result<QuantExecOutcome, ExecError> {
        let mut all_inputs = runtime_inputs.to_vec();
        for (name, vals) in &self.raw_parameters {
            if let Some(port) = self.graph.find_input(name) {
                all_inputs.push((
                    name.clone(),
                    Tensor::from_values(port.shape().clone(), vals, self.graph.generation())?,
                ));
            }
        }
        let outcome = ScalarExecutor::run(&self.graph, &all_inputs, budget, cx)?;
        Ok(QuantExecOutcome {
            outcome,
            mode: self.mode,
            quantized_generation_digest: self.quantized_generation_digest,
            fallback_triggered: true,
            fallback_reason: Some(reason),
            steady_state_slot_reallocations: 0,
            threads_used: 1,
        })
    }
}

fn borrow_source<'a>(
    src: QSource,
    slots: &'a [Arc<Vec<f32>>],
    constants: &'a [Arc<Vec<f32>>],
) -> &'a [f32] {
    match src {
        QSource::Slot(i) => slots[i].as_slice(),
        QSource::Const(i) => constants[i].as_slice(),
    }
}

#[inline]
fn mix_u64(mut h: u64, x: u64) -> u64 {
    h ^= x;
    h = h.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(27);
    h ^ (h >> 31)
}

fn fast_tag_bytes(bytes: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325_u64 ^ (bytes.len() as u64);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for &c in chunks {
        h = mix_u64(h, u64::from_le_bytes(c));
    }
    if !rem.is_empty() {
        let mut tail = [0_u8; 8];
        tail[..rem.len()].copy_from_slice(rem);
        h = mix_u64(h, u64::from_le_bytes(tail));
    }
    h
}

fn fast_tag_i8(vals: &[i8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325_u64 ^ (vals.len() as u64);
    let (chunks, rem) = vals.as_chunks::<8>();
    for &c in chunks {
        let b = [
            c[0] as u8, c[1] as u8, c[2] as u8, c[3] as u8, c[4] as u8, c[5] as u8, c[6] as u8,
            c[7] as u8,
        ];
        h = mix_u64(h, u64::from_le_bytes(b));
    }
    if !rem.is_empty() {
        let mut tail = [0_u8; 8];
        for (d, &s) in tail.iter_mut().zip(rem) {
            *d = s as u8;
        }
        h = mix_u64(h, u64::from_le_bytes(tail));
    }
    h
}

fn fast_tag_f32_finite_pos(vals: &[f32]) -> Option<u64> {
    let mut h = 0x517C_C1B7_2722_0A95_u64 ^ (vals.len() as u64);
    for &v in vals {
        if !v.is_finite() || v <= 0.0 {
            return None;
        }
        h = mix_u64(h, u64::from(v.to_bits()));
    }
    Some(h)
}

fn attr_list(node: &GraphNode, name: &str, default: &[usize]) -> Result<Vec<usize>, ExecError> {
    match node.attributes().get(name) {
        Some(a) => a.as_usize_list(node.id(), name).map_err(ExecError::Ir),
        None => Ok(default.to_vec()),
    }
}

fn compute_taps(
    o: usize,
    stride: usize,
    dilation: usize,
    pad: usize,
    k: usize,
    n: usize,
) -> Option<Taps> {
    let mut first = None;
    let mut last = 0;
    for t in 0..k {
        let valid = o
            .checked_mul(stride)
            .and_then(|s| s.checked_add(t.checked_mul(dilation)?))
            .is_some_and(|p| p >= pad && p - pad < n);
        if valid {
            if first.is_some() && last + 1 != t {
                return None;
            }
            first.get_or_insert(t);
            last = t;
        }
    }
    Some(match first {
        Some(lo) => Taps { lo, hi: last + 1 },
        None => Taps { lo: 0, hi: 0 },
    })
}

fn digest_f32_slice(values: &[f32]) -> ContentDigest {
    let mut bytes = Vec::with_capacity(values.len() * 4);
    for &v in values {
        bytes.extend_from_slice(&v.to_bits().to_le_bytes());
    }
    ContentDigest::sha256(&bytes)
}
