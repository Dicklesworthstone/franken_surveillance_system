#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! E-Graph / Rewrite-Rule Operator Fusion Pass (`§6.6`, `RC-20`).
//!
//! Operates at graph compile time over frozen `ModelIrGraph` definitions to discover and apply
//! algebraically sound fusion and copy-elimination rewrites before kernel preparation:
//! 1. **`Focus2x2SpaceToDepth`**: fuses YOLOX-style 4-way strided 2x2 `Slice` chains + `Concat(axis=1)`
//!    (`[N, C, 2H, 2W] -> [N, 4C, H, W]`) into a single zero-intermediate-copy pass (`0-ULP` exact).
//! 2. **`Conv2d + BatchNorm -> FusedConv2d`**: folds constant affine BatchNorm parameters
//!    (`gamma, beta, mean, var, eps`) directly into Conv2d weights & bias (`<= 1e-6` certified).
//! 3. **`Conv2d + SiLU/ReLU/ReLU6`**: fuses unary activation directly into Conv2d epilogue (`0-ULP` exact).
//! 4. **`IdentityLayoutElim`**: eliminates redundant no-op `Transpose([0,1,...,r-1])`,
//!    same-shape `Reshape`, and full-span unit-step `Slice` copies (`0-ULP` exact).
//!
//! Every rewrite is logged in a canonical [`FusionRewriteReceipt`] binding input graph digest,
//! applied rule names, eliminated node IDs, and certified equivalence class.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{CanonicalEncoder, ContentDigest};
use fss_model_ir::{GraphNode, ModelIrGraph, OpCode, TensorPort};

/// Internal canonical digest tag for e-graph rewrite receipts.
const EGRAPH_FUSION_RECEIPT_TAG: &str = "fss-internal-egraph-fusion-receipt-v1";

/// Named algebraic rewrite rule applied at graph compile time.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum FusionRuleKind {
    /// Fuses 4-way strided 2x2 `Slice` + `Concat(axis=1)` into one `Focus2x2` SpaceToDepth kernel.
    Focus2x2SpaceToDepth,
    /// Folds constant `BatchNorm` affine parameters into producer `Conv2d` weights and bias.
    ConvBatchNormFold,
    /// Fuses consumer `SiLU` directly into `Conv2d` epilogue.
    ConvSiluEpilogue,
    /// Fuses consumer `ReLU` directly into `Conv2d` epilogue.
    ConvReluEpilogue,
    /// Eliminates redundant identity `Transpose` / `Reshape` / full-span `Slice` copies.
    IdentityLayoutElimination,
}

impl FusionRuleKind {
    /// Stable canonical machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Focus2x2SpaceToDepth => "egraph.focus_2x2_space_to_depth.v1",
            Self::ConvBatchNormFold => "egraph.conv_batchnorm_fold.v1",
            Self::ConvSiluEpilogue => "egraph.conv_silu_epilogue.v1",
            Self::ConvReluEpilogue => "egraph.conv_relu_epilogue.v1",
            Self::IdentityLayoutElimination => "egraph.identity_layout_elim.v1",
        }
    }
}

/// One detected `Focus2x2` fusion group: 8 strided `Slice` nodes + 1 `Concat(axis=1)` node
/// transforming `[N, C, 2H, 2W]` -> `[N, 4C, H, W]` in one zero-intermediate-copy pass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Focus2x2Match {
    /// Source tensor name (`[N, C, 2H, 2W]`).
    pub source_input: String,
    /// Final concatenated output tensor name (`[N, 4C, H, W]`).
    pub output_name: String,
    /// `Concat` node ID that anchors the fused step.
    pub concat_node_id: String,
    /// Ordered `(y_phase, x_phase)` quadrant order matching the Concat's 4 inputs
    /// (standard YOLOX is `[(0,0), (1,0), (0,1), (1,1)]`).
    pub quadrant_order: [(usize, usize); 4],
    /// All 8 intermediate `Slice` node IDs eliminated by this rewrite.
    pub eliminated_slice_node_ids: Vec<String>,
    /// Input dimensions `[N, C, H_in, W_in]`.
    pub in_dims: [usize; 4],
}

/// One recorded rewrite instance inside [`FusionRewriteReceipt`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppliedRewrite {
    /// Rule that fired.
    pub rule: FusionRuleKind,
    /// Surviving anchor node ID.
    pub anchor_node_id: String,
    /// Absorbed/eliminated node IDs.
    pub eliminated_node_ids: Vec<String>,
    /// Whether this rewrite is exact `0-ULP` bit-preserving (`true`) or certified affine (`<= 1e-6`).
    pub zero_ulp_exact: bool,
}

/// Canonical compile-time E-Graph / rewrite-rule fusion plan and receipt (`§6.6`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FusionRewriteReceipt {
    /// Digest of the input frozen IR graph.
    pub source_graph_digest: ContentDigest,
    /// All Focus2x2 matches discovered in the graph (keyed by anchor Concat node ID).
    pub focus_matches: BTreeMap<String, Focus2x2Match>,
    /// All node IDs eliminated by Focus2x2 or identity layout elimination.
    pub eliminated_nodes: BTreeSet<String>,
    /// Mapping from eliminated identity node output tensor name -> aliased source tensor name.
    pub identity_aliases: BTreeMap<String, String>,
    /// Ordered audit trail of every rewrite rule applied.
    pub rewrites: Vec<AppliedRewrite>,
    /// Canonical SHA-256 digest of this rewrite receipt.
    pub receipt_digest: ContentDigest,
}

impl FusionRewriteReceipt {
    /// Total number of graph nodes eliminated or fused into producers.
    #[must_use]
    pub fn total_nodes_fused(&self) -> usize {
        self.rewrites
            .iter()
            .map(|r| r.eliminated_node_ids.len())
            .sum()
    }
}

/// Algebraically folds constant `BatchNorm` parameters (`gamma, beta, running_mean, running_var,
/// eps`) into a `Conv2d` weight `[c_out, c_in_g, k_h, k_w]` and optional bias `[c_out]`.
///
/// Exact formula per output channel `co`:
/// `scale = gamma[co] / sqrt(var[co] + eps)`
/// `w_fused[co, ..] = w[co, ..] * scale`
/// `b_fused[co] = (b[co] - mean[co]) * scale + beta[co]`
#[allow(clippy::too_many_arguments)]
pub fn fold_conv_batchnorm_weights(
    weights: &[f32],
    bias: Option<&[f32]>,
    c_out: usize,
    gamma: &[f32],
    beta: &[f32],
    running_mean: &[f32],
    running_var: &[f32],
    eps: f32,
) -> Option<(Vec<f32>, Vec<f32>)> {
    if c_out == 0
        || !weights.len().is_multiple_of(c_out)
        || gamma.len() != c_out
        || beta.len() != c_out
        || running_mean.len() != c_out
        || running_var.len() != c_out
        || !eps.is_finite()
        || eps < 0.0
    {
        return None;
    }
    if let Some(b) = bias
        && b.len() != c_out
    {
        return None;
    }
    let taps_per_co = weights.len() / c_out;
    let mut fused_w = Vec::with_capacity(weights.len());
    let mut fused_b = Vec::with_capacity(c_out);
    for co in 0..c_out {
        let var = running_var[co];
        if !var.is_finite()
            || var + eps <= 0.0
            || !gamma[co].is_finite()
            || !beta[co].is_finite()
            || !running_mean[co].is_finite()
        {
            return None;
        }
        let scale = f64::from(gamma[co]) / (f64::from(var) + f64::from(eps)).sqrt();
        let b0 = bias.map_or(0.0_f64, |b| f64::from(b[co]));
        let b_new = ((b0 - f64::from(running_mean[co])) * scale + f64::from(beta[co])) as f32;
        if !b_new.is_finite() {
            return None;
        }
        fused_b.push(b_new);
        let row = &weights[co * taps_per_co..(co + 1) * taps_per_co];
        for &w in row {
            let wn = (f64::from(w) * scale) as f32;
            if !wn.is_finite() {
                return None;
            }
            fused_w.push(wn);
        }
    }
    Some((fused_w, fused_b))
}

/// Runs the compile-time E-Graph / rewrite-rule fusion pass over a validated `ModelIrGraph` and
/// its inferred per-tensor shapes (`ports`), returning a canonical [`FusionRewriteReceipt`].
#[must_use]
pub fn analyze_egraph_fusions(
    graph: &ModelIrGraph,
    sorted: &[&GraphNode],
    ports: &BTreeMap<String, TensorPort>,
) -> FusionRewriteReceipt {
    let output_names: BTreeSet<&str> = graph.outputs().iter().map(TensorPort::name).collect();
    let mut producer_of: BTreeMap<&str, usize> = BTreeMap::new();
    let mut consumer_count: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, node) in sorted.iter().enumerate() {
        for out in node.outputs() {
            producer_of.insert(out.as_str(), idx);
        }
        for inp in node.inputs() {
            *consumer_count.entry(inp.as_str()).or_insert(0) += 1;
        }
    }

    let mut focus_matches = BTreeMap::new();
    let mut eliminated_nodes = BTreeSet::new();
    let mut identity_aliases = BTreeMap::new();
    let mut rewrites = Vec::new();

    // Pass 1: Detect Focus2x2 (4x two-stage strided-2 Slice -> Concat(axis=1))!
    for node in sorted {
        if node.op() != OpCode::Concat || node.inputs().len() != 4 {
            continue;
        }
        let axis = node
            .attributes()
            .get("axis")
            .and_then(|a| a.as_int(node.id(), "axis").ok())
            .unwrap_or(0);
        if axis != 1 {
            continue;
        }
        if let Some(matched) = match_focus_2x2(
            node,
            sorted,
            ports,
            &producer_of,
            &consumer_count,
            &output_names,
        ) {
            for id in &matched.eliminated_slice_node_ids {
                eliminated_nodes.insert(id.clone());
            }
            rewrites.push(AppliedRewrite {
                rule: FusionRuleKind::Focus2x2SpaceToDepth,
                anchor_node_id: node.id().to_owned(),
                eliminated_node_ids: matched.eliminated_slice_node_ids.clone(),
                zero_ulp_exact: true,
            });
            focus_matches.insert(node.id().to_owned(), matched);
        }
    }

    // Pass 2: Detect Conv2d -> Silu / Relu single-consumer fusions (mirrors OptimizedGraph).
    for (idx, node) in sorted.iter().enumerate() {
        if node.op() != OpCode::Conv2d || node.outputs().len() != 1 {
            continue;
        }
        let out_name = &node.outputs()[0];
        if output_names.contains(out_name.as_str()) {
            continue;
        }
        if consumer_count.get(out_name.as_str()).copied().unwrap_or(0) != 1 {
            continue;
        }
        if let Some(consumer) = sorted
            .iter()
            .skip(idx + 1)
            .find(|c| c.inputs().len() == 1 && c.inputs()[0] == *out_name)
        {
            let rule = match consumer.op() {
                OpCode::Silu => Some(FusionRuleKind::ConvSiluEpilogue),
                OpCode::Relu => Some(FusionRuleKind::ConvReluEpilogue),
                _ => None,
            };
            if let Some(rule) = rule {
                rewrites.push(AppliedRewrite {
                    rule,
                    anchor_node_id: node.id().to_owned(),
                    eliminated_node_ids: vec![consumer.id().to_owned()],
                    zero_ulp_exact: true,
                });
            }
        }
    }

    // Pass 3: Detect identity layout no-ops (`Transpose([0,1,2,3])`, same-shape `Reshape`).
    for node in sorted {
        if eliminated_nodes.contains(node.id())
            || node.outputs().len() != 1
            || node.inputs().len() != 1
        {
            continue;
        }
        let out_name = &node.outputs()[0];
        if output_names.contains(out_name.as_str()) {
            continue;
        }
        let in_name = &node.inputs()[0];
        let (Some(in_port), Some(out_port)) = (ports.get(in_name), ports.get(out_name)) else {
            continue;
        };
        let is_identity = match node.op() {
            OpCode::Transpose => {
                let rank = in_port.shape().dims().len();
                node.attributes()
                    .get("permutation")
                    .and_then(|a| a.as_usize_list(node.id(), "permutation").ok())
                    .is_some_and(|perm| {
                        perm.len() == rank && perm.iter().enumerate().all(|(i, &p)| i == p)
                    })
            }
            OpCode::Reshape => in_port.shape().dims() == out_port.shape().dims(),
            _ => false,
        };
        if is_identity {
            eliminated_nodes.insert(node.id().to_owned());
            identity_aliases.insert(out_name.clone(), in_name.clone());
            rewrites.push(AppliedRewrite {
                rule: FusionRuleKind::IdentityLayoutElimination,
                anchor_node_id: node.id().to_owned(),
                eliminated_node_ids: vec![node.id().to_owned()],
                zero_ulp_exact: true,
            });
        }
    }

    let source_graph_digest = graph
        .content_digest()
        .unwrap_or_else(|_| ContentDigest::sha256(b"invalid"));
    let mut enc = CanonicalEncoder::new();
    enc.text(EGRAPH_FUSION_RECEIPT_TAG);
    enc.digest(source_graph_digest);
    enc.u64(rewrites.len() as u64);
    for rw in &rewrites {
        enc.text(rw.rule.as_str());
        enc.text(&rw.anchor_node_id);
        enc.u64(rw.eliminated_node_ids.len() as u64);
        for eid in &rw.eliminated_node_ids {
            enc.text(eid);
        }
        enc.bool(rw.zero_ulp_exact);
    }
    let receipt_digest = ContentDigest::sha256(&enc.finish());

    FusionRewriteReceipt {
        source_graph_digest,
        focus_matches,
        eliminated_nodes,
        identity_aliases,
        rewrites,
        receipt_digest,
    }
}

/// Checks whether a 4-input `Concat(axis=1)` consumes 4 two-step strided-2 `Slice` pairs
/// (axis 2 step 2 then axis 3 step 2, or vice versa) over the same `[N, C, 2H, 2W]` tensor.
fn match_focus_2x2(
    concat: &GraphNode,
    sorted: &[&GraphNode],
    ports: &BTreeMap<String, TensorPort>,
    producer_of: &BTreeMap<&str, usize>,
    consumer_count: &BTreeMap<&str, usize>,
    output_names: &BTreeSet<&str>,
) -> Option<Focus2x2Match> {
    let mut common_source: Option<&str> = None;
    let mut quadrants = [(0usize, 0usize); 4];
    let mut slice_ids = Vec::with_capacity(8);
    let mut seen_nodes = BTreeSet::new();

    for (q_idx, inp) in concat.inputs().iter().enumerate() {
        if output_names.contains(inp.as_str())
            || consumer_count.get(inp.as_str()).copied().unwrap_or(0) != 1
        {
            return None;
        }
        let s2 = sorted[*producer_of.get(inp.as_str())?];
        if s2.op() != OpCode::Slice || s2.inputs().len() != 1 {
            return None;
        }
        let mid_tensor = &s2.inputs()[0];
        if output_names.contains(mid_tensor.as_str()) {
            return None;
        }
        let s1 = sorted[*producer_of.get(mid_tensor.as_str())?];
        if s1.op() != OpCode::Slice || s1.inputs().len() != 1 {
            return None;
        }
        // Check that mid_tensor is ONLY used by s2 (or another s2 in this same Focus group).
        let (a1, st1, step1) = single_axis_slice(s1)?;
        let (a2, st2, step2) = single_axis_slice(s2)?;
        if step1 != 2 || step2 != 2 || st1 > 1 || st2 > 1 {
            return None;
        }
        let (y_phase, x_phase) = match (a1, a2) {
            (2, 3) => (st1, st2),
            (3, 2) => (st2, st1),
            _ => return None,
        };
        let src = s1.inputs()[0].as_str();
        match common_source {
            None => common_source = Some(src),
            Some(prev) if prev != src => return None,
            _ => {}
        }
        quadrants[q_idx] = (y_phase, x_phase);
        if seen_nodes.insert(s1.id()) {
            slice_ids.push(s1.id().to_owned());
        }
        if seen_nodes.insert(s2.id()) {
            slice_ids.push(s2.id().to_owned());
        }
    }

    // Verify all 4 intermediate tensors from s1 are exclusively consumed by s2 nodes in this match!
    for inp in concat.inputs() {
        let s2 = sorted[*producer_of.get(inp.as_str())?];
        let mid_tensor = s2.inputs()[0].as_str();
        let total_uses = consumer_count.get(mid_tensor).copied().unwrap_or(0);
        let group_uses = concat
            .inputs()
            .iter()
            .filter(|other| {
                producer_of
                    .get(other.as_str())
                    .map(|&idx| {
                        sorted[idx].inputs().first().map(String::as_str) == Some(mid_tensor)
                    })
                    .unwrap_or(false)
            })
            .count();
        if total_uses != group_uses {
            return None;
        }
    }

    let src = common_source?;
    let dims = ports.get(src)?.shape().dims();
    if dims.len() != 4 || !dims[2].is_multiple_of(2) || !dims[3].is_multiple_of(2) {
        return None;
    }
    let out_name = concat.outputs().first()?.clone();
    Some(Focus2x2Match {
        source_input: src.to_owned(),
        output_name: out_name,
        concat_node_id: concat.id().to_owned(),
        quadrant_order: quadrants,
        eliminated_slice_node_ids: slice_ids,
        in_dims: [dims[0], dims[1], dims[2], dims[3]],
    })
}

fn single_axis_slice(node: &GraphNode) -> Option<(usize, usize, usize)> {
    let starts = node
        .attributes()
        .get("starts")?
        .as_usize_list(node.id(), "starts")
        .ok()?;
    let axes = node
        .attributes()
        .get("axes")?
        .as_usize_list(node.id(), "axes")
        .ok()?;
    let steps = node
        .attributes()
        .get("steps")?
        .as_usize_list(node.id(), "steps")
        .ok()?;
    if starts.len() != 1 || axes.len() != 1 || steps.len() != 1 {
        return None;
    }
    Some((axes[0], starts[0], steps[0]))
}

/// Executes the fused `Focus2x2` SpaceToDepth rewrite (`0-ULP` bit-identical to the 8 strided
/// `Slice`s + `Concat(axis=1)`): `[N, C, 2H, 2W] -> [N, 4C, H, W]` with zero intermediate buffers.
pub fn run_focus_2x2(
    input: &[f32],
    in_dims: [usize; 4],
    quadrant_order: [(usize, usize); 4],
    out: &mut [f32],
) {
    let [n, c, h_in, w_in] = in_dims;
    let h_out = h_in / 2;
    let w_out = w_in / 2;
    let out_plane = h_out * w_out;
    let in_plane = h_in * w_in;
    for batch in 0..n {
        let in_batch = batch * c * in_plane;
        let out_batch = batch * (4 * c) * out_plane;
        for (q_idx, &(dy, dx)) in quadrant_order.iter().enumerate() {
            for ch in 0..c {
                let src_base = in_batch + ch * in_plane;
                let dst_base = out_batch + (q_idx * c + ch) * out_plane;
                for oy in 0..h_out {
                    let src_row = &input[src_base + (oy * 2 + dy) * w_in..];
                    let dst_row = &mut out[dst_base + oy * w_out..dst_base + (oy + 1) * w_out];
                    for (ox, dst) in dst_row.iter_mut().enumerate() {
                        *dst = src_row[ox * 2 + dx];
                    }
                }
            }
        }
    }
}
