#![forbid(unsafe_code)]
//! FSS-140 (`fss-x4a.14.11`): Shape/layout/liveness & deterministic buffer-slot arena scratch
//! planner vertical contract.
//!
//! Proves:
//! 1. Real first-detector graph (`MOD-YOLOXNANO-001`, `models/yolox-nano/yolox_nano.fmpk`)
//!    liveness + deterministic arena slot planning across `ExactAligned(64)` and
//!    `PowerOfTwo { min_bucket_bytes: 64 }`, independent anti-aliasing proof, class-separated
//!    peak breakdown, massive reuse savings over cumulative activations, and node-order
//!    invariance of both `MemoryPlan::digest()` and `ArenaSlotPlan::digest()`;
//! 2. 256-DAG deterministic property/oracle campaign across branched, residual, multi-output,
//!    dead-node, zero-element, scalar, and mixed-dtype (`F32` + `I32`/`I64` Embedding) graphs
//!    proving zero interval overlaps (including output-before-retirement overlap), zero
//!    cross-dtype slot aliasing, exact alignment, and deep-chain 2-slot reuse;
//! 3. Fragmentation and arena-byte ceiling enforcement plus deterministic `compile_with_fallback`
//!    from power-of-two/aligned binning to exact-packed fallback (with honest `ArenaFallbackReason`
//!    and distinct digest) and fail-closed refusal when irreducible peak exceeds cap;
//! 4. End-to-end `CompiledScalarPlan` execution on a multi-stage detector subgraph (`Conv2d` ->
//!    `Silu` -> `MaxPool2d` -> `Slice` -> `Concat` -> `Reshape` -> `Sigmoid`), proving bit-identical
//!    outputs against `ScalarExecutor::run`, `ScalarMemoryReceipt` binding (`graph`, `plan`,
//!    `arena_plan`, `class_breakdown`), and exact 1-byte-below budget refusals;
//! 5. Malformed config, scratch-length mismatch, slot-cap refusal, stale generation, and
//!    exhaustive every-checkpoint cooperative cancellation on `ArenaSlotPlan::compile_cancellable`
//!    and `CompiledScalarPlan::compile_with_arena` with zero partial plans escaped.
//! 6. `ScratchArenaPlan` alignment-aware slot reuse on the real 12-node ONNX detector graph
//!    (`detector_split_pool.onnx`) and a 10-layer unary chain (2-slot ping-pong, 80% savings),
//!    canonical `FSSSPL01` wire round-trip, and bit-exact `CompiledScalarPlan` vs `ScalarExecutor`
//!    parity;
//! 7. `ScratchArenaPlan` fail-closed fault matrix covering invalid alignment, scratch-schedule
//!    length mismatch, 1-short arena/scratch/slot budgets, cancellation, forged-overlap aliasing
//!    oracle refusal, and hostile `FSSSPL01` wire decoding.

mod caplog_support;

use std::collections::BTreeSet;
use std::error::Error;
use std::time::Instant;

use caplog_support::Record;
use fss_core::{ContentDigest, Generation};
use fss_model_ir::{
    ARENA_SLOT_PLAN_DOMAIN, ArenaFallbackReason, ArenaPlanConfig, ArenaPlanError, ArenaSlotPlan,
    AttrValue, AttributeMap, BufferClass, DEFAULT_SCRATCH_ALIGNMENT, GraphNode, MemoryPlan,
    MemoryPlanError, MemoryPlanLimits, ModelIrGraph, ModelIrVersion, OnnxExportLimits, OnnxLimits,
    OpCode, SCRATCH_ARENA_PLAN_DOMAIN, SCRATCH_PLAN_WIRE_MAGIC, SCRATCH_PLAN_WIRE_VERSION,
    ScratchArenaPlan, ScratchPlanBudget, ScratchPlanError, SizeBinningPolicy, TensorPort,
    decode_canonical_model_ir, export_onnx_artifacts, import_onnx,
};
use fss_object::{ModelPackageArchive, ModelPackageLimits};
use fss_reference::planned_scalar::{CompiledScalarPlan, PeakExecBudget, PlannedExecError};
use fss_reference::{
    ChannelTransform, ExecBudget, ExecError, PreprocessProgram, ScalarExecCx, ScalarExecutor,
};
use fss_tensor::{DType, Shape, Tensor};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const GEN: Generation = Generation(7);
const PACKAGE_SHA256: &str =
    "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74";
const PACKAGE: &[u8] = include_bytes!("../../../models/yolox-nano/yolox_nano.fmpk");
const REPRO_CMD: &str = "cargo test -p fss-reference --test fss_140_scratch_planner_contract --locked --offline -- --nocapture";

fn port(name: &str, dtype: DType, dims: &[usize]) -> TestResult<TensorPort> {
    Ok(TensorPort::new(name, dtype, Shape::new(dims)?, GEN)?)
}

fn f32_port(name: &str, dims: &[usize]) -> TestResult<TensorPort> {
    port(name, DType::F32, dims)
}

fn node(
    id: &str,
    op: OpCode,
    inputs: &[&str],
    output: &str,
    attrs: AttributeMap,
) -> TestResult<GraphNode> {
    Ok(GraphNode::new(
        id,
        op,
        id,
        inputs.iter().map(|s| (*s).to_owned()).collect(),
        vec![output.to_owned()],
        attrs,
    )?)
}

fn attrs(entries: &[(&str, AttrValue)]) -> AttributeMap {
    entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect()
}

fn load_yolox_graph() -> TestResult<ModelIrGraph> {
    assert_eq!(
        ContentDigest::sha256(PACKAGE),
        ContentDigest::parse(PACKAGE_SHA256)?
    );
    let package = ModelPackageArchive::decode(PACKAGE, &ModelPackageLimits::default())?;
    let graph_art = package
        .artifacts
        .values()
        .find(|a| a.name == "graph.fssir")
        .ok_or("missing graph.fssir in yolox_nano.fmpk")?;
    let graph_digest = ContentDigest::sha256(&graph_art.payload);
    Ok(decode_canonical_model_ir(&graph_art.payload, graph_digest)?)
}

fn independent_arena_oracle(
    plan: &MemoryPlan,
    arena: &ArenaSlotPlan,
    scratch: &[usize],
) -> TestResult<()> {
    arena.verify_anti_aliasing(plan)?;
    let steps = plan.steps();
    assert_eq!(scratch.len(), steps.len());

    // Step-by-step independent live ephemeral byte simulation and active-slot conflict oracle.
    let mut live_values: BTreeSet<&str> = BTreeSet::new();
    let mut live_ephemeral_bytes = 0_usize;
    let mut max_live_ephemeral = 0_usize;
    let mut observed_active_slots: BTreeSet<u32> = BTreeSet::new();

    for (step_idx, step) in steps.iter().enumerate() {
        for name in step.produced() {
            let lifetime = plan
                .values()
                .get(name)
                .ok_or("oracle: missing produced value")?;
            assert_eq!(lifetime.producer(), Some(step_idx));
            if lifetime.release_after().is_some() {
                assert_eq!(
                    arena.class_for(name),
                    Some(BufferClass::EphemeralActivation)
                );
                let slot_id = arena
                    .slot_for(name)
                    .ok_or("oracle: ephemeral activation missing slot")?;
                // Because outputs materialize BEFORE last-use inputs retire at this step,
                // the assigned slot MUST NOT currently hold any still-live activation!
                assert!(
                    observed_active_slots.insert(slot_id),
                    "oracle: slot {slot_id} aliased at step {step_idx} for {name}"
                );
                assert!(live_values.insert(name.as_str()));
                live_ephemeral_bytes += lifetime.bytes();
                max_live_ephemeral = max_live_ephemeral.max(live_ephemeral_bytes);
            } else {
                assert_eq!(arena.class_for(name), Some(BufferClass::PinnedOutput));
                assert_eq!(arena.slot_for(name), None);
            }
        }
        for name in step.release_after() {
            let lifetime = plan
                .values()
                .get(name)
                .ok_or("oracle: missing released value")?;
            if lifetime.producer().is_some() && lifetime.release_after().is_some() {
                assert!(live_values.remove(name.as_str()));
                let slot_id = arena
                    .slot_for(name)
                    .ok_or("oracle: released activation missing slot")?;
                assert!(observed_active_slots.remove(&slot_id));
                live_ephemeral_bytes -= lifetime.bytes();
            }
        }
    }
    assert!(live_values.is_empty());
    assert!(observed_active_slots.is_empty());
    assert_eq!(live_ephemeral_bytes, 0);

    let b = arena.breakdown();
    assert_eq!(b.peak_live_activation_bytes, max_live_ephemeral);
    assert!(b.activation_arena_bytes >= b.peak_live_activation_bytes);
    assert_eq!(
        b.total_reserved_bytes,
        b.persistent_input_bytes
            + b.distinct_pinned_output_bytes
            + b.activation_arena_bytes
            + b.kernel_scratch_peak_bytes
    );
    Ok(())
}

#[test]
fn yolox_nano_detector_graph_arena_plan_proves_reuse_and_order_invariance() -> TestResult {
    let start = Instant::now();
    let graph = load_yolox_graph()?;
    let cx = ScalarExecCx::new();

    // Compile full YOLOX-Nano graph through CompiledScalarPlan (liveness + per-node scratch + arena).
    let compiled = CompiledScalarPlan::compile(&graph, MemoryPlanLimits::default(), &cx)?;
    let memory = compiled.memory();
    let arena_exact = compiled.arena();
    independent_arena_oracle(memory, arena_exact, compiled.scratch_schedule())?;

    let b = arena_exact.breakdown();
    assert!(
        memory.steps().len() >= 100,
        "expected full YOLOX-Nano graph"
    );
    assert!(b.persistent_input_bytes > 0);
    assert!(b.distinct_pinned_output_bytes > 0);
    assert!(b.cumulative_ephemeral_bytes > b.activation_arena_bytes * 4);
    assert!(b.reuse_savings_bytes > 0);
    assert!(arena_exact.slots().len() < memory.steps().len() / 2);

    // Verify PowerOfTwo binning on the real detector graph as well.
    let pow2_cfg = ArenaPlanConfig {
        alignment_bytes: 64,
        binning: SizeBinningPolicy::PowerOfTwo {
            min_bucket_bytes: 64,
        },
        max_arena_bytes: None,
        max_fragmentation_bps: 10_000,
        max_slots: fss_model_ir::memory::MAX_MEMORY_PLAN_VALUES,
    };
    let pow2_res = compiled.plan_arena(pow2_cfg, &cx)?;
    assert!(!pow2_res.used_fallback());
    independent_arena_oracle(memory, pow2_res.plan(), compiled.scratch_schedule())?;
    assert_ne!(arena_exact.digest(), pow2_res.plan().digest());

    // Node insertion order invariance: reverse every node in YOLOX-Nano and recompile.
    let mut reversed_nodes = graph.nodes().to_vec();
    reversed_nodes.reverse();
    let reversed_graph = ModelIrGraph::new_validated(
        graph.id(),
        graph.version(),
        graph.generation(),
        graph.inputs().to_vec(),
        graph.outputs().to_vec(),
        reversed_nodes,
    )?;
    let recompiled =
        CompiledScalarPlan::compile(&reversed_graph, MemoryPlanLimits::default(), &cx)?;
    assert_eq!(memory.digest(), recompiled.memory().digest());
    assert_eq!(arena_exact.digest(), recompiled.arena().digest());
    assert_eq!(compiled.digest(), recompiled.digest());

    let rec = Record::new("fss140_yolox_nano_arena_reuse")
        .check_eq("domain", ARENA_SLOT_PLAN_DOMAIN, ARENA_SLOT_PLAN_DOMAIN)
        .check_eq("anti_aliasing_verified", true, true)
        .check_eq(
            "order_invariant_digest",
            true,
            arena_exact.digest() == recompiled.arena().digest(),
        )
        .check_eq("reuse_savings_positive", true, b.reuse_savings_bytes > 0)
        .check_eq(
            "slot_count",
            arena_exact.slots().len(),
            recompiled.arena().slots().len(),
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    println!(
        "{{\"kind\":\"fss140_yolox_nano_arena_audit\",\"arenaDigest\":\"{}\",\"steps\":{},\"slots\":{},\"cumulativeEphemeralBytes\":{},\"activationArenaBytes\":{},\"reuseSavingsBytes\":{},\"repro\":\"{}\"}}",
        arena_exact.digest().to_text(),
        memory.steps().len(),
        arena_exact.slots().len(),
        b.cumulative_ephemeral_bytes,
        b.activation_arena_bytes,
        b.reuse_savings_bytes,
        REPRO_CMD
    );
    Ok(())
}

#[test]
fn property_campaign_256_dags_and_mixed_dtype_graphs_satisfy_independent_oracle() -> TestResult {
    let start = Instant::now();
    let mut seed: u64 = 0x5EED_F551_4000_0256;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let configs = [
        ArenaPlanConfig {
            alignment_bytes: 64,
            binning: SizeBinningPolicy::ExactAligned,
            ..ArenaPlanConfig::default()
        },
        ArenaPlanConfig {
            alignment_bytes: 1,
            binning: SizeBinningPolicy::ExactAligned,
            ..ArenaPlanConfig::default()
        },
        ArenaPlanConfig {
            alignment_bytes: 64,
            binning: SizeBinningPolicy::PowerOfTwo {
                min_bucket_bytes: 64,
            },
            ..ArenaPlanConfig::default()
        },
    ];

    let mut total_checks = 0_usize;
    for case in 0..256_usize {
        let width = match case % 4 {
            0 => 0, // zero-element tensor shapes
            1 => 1, // tiny scalar-like
            2 => 7, // unaligned odd element count (28 bytes)
            _ => 19,
        };
        let depth = 3 + (next_u64() as usize % 18);
        let mut available = vec!["x".to_owned()];
        let mut nodes = Vec::with_capacity(depth);
        for i in 0..depth {
            let out = format!("v{i:03}");
            let op_choice = next_u64() % 4;
            let a = available[next_u64() as usize % available.len()].clone();
            let (op, inputs) = if op_choice == 0 {
                let b = available[next_u64() as usize % available.len()].clone();
                (OpCode::Add, vec![a, b])
            } else if op_choice == 1 {
                let b = available[next_u64() as usize % available.len()].clone();
                (OpCode::Mul, vec![a, b])
            } else {
                (OpCode::Relu, vec![a])
            };
            let input_refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
            nodes.push(node(
                &format!("n{i:03}"),
                op,
                &input_refs,
                &out,
                AttributeMap::new(),
            )?);
            available.push(out);
        }
        // Pin final output plus occasionally an intermediate or pass-through input.
        let last = available.last().ok_or("empty available")?.clone();
        let mut outputs = vec![f32_port(&last, &[2, width])?];
        if case % 5 == 0 && available.len() > 2 {
            outputs.push(f32_port(&available[1], &[2, width])?);
        }
        if case % 7 == 0 {
            outputs.push(f32_port("x", &[2, width])?);
        }
        let g = ModelIrGraph::new_validated(
            format!("graph:prop:{case}"),
            ModelIrVersion::V1,
            GEN,
            vec![f32_port("x", &[2, width])?],
            outputs,
            nodes,
        )?;
        let mem = MemoryPlan::compile(&g, MemoryPlanLimits::default())?;
        let scratch: Vec<usize> = (0..mem.steps().len()).map(|i| (i % 5) * 32).collect();
        for cfg in configs {
            let arena = ArenaSlotPlan::compile(&mem, &scratch, cfg)?;
            independent_arena_oracle(&mem, &arena, &scratch)?;
            total_checks += 1;
        }
    }

    // Deep 100-layer chain must reuse just 2 ephemeral activation slots (ping-pong buffers).
    let mut chain_nodes = Vec::with_capacity(100);
    let mut prev = "x".to_owned();
    for i in 0..100_usize {
        let out = format!("c{i:03}");
        chain_nodes.push(node(
            &format!("cnode{i:03}"),
            OpCode::Relu,
            &[&prev],
            &out,
            AttributeMap::new(),
        )?);
        prev = out;
    }
    let chain = ModelIrGraph::new_validated(
        "graph:chain100",
        ModelIrVersion::V1,
        GEN,
        vec![f32_port("x", &[16])?],
        vec![f32_port(&prev, &[16])?],
        chain_nodes,
    )?;
    let chain_mem = MemoryPlan::compile(&chain, MemoryPlanLimits::default())?;
    let chain_arena =
        ArenaSlotPlan::compile(&chain_mem, &vec![0_usize; 100], ArenaPlanConfig::default())?;
    independent_arena_oracle(&chain_mem, &chain_arena, &vec![0_usize; 100])?;
    assert_eq!(chain_arena.slots().len(), 2);
    assert_eq!(chain_arena.breakdown().activation_arena_bytes, 128);
    assert_eq!(chain_arena.breakdown().cumulative_ephemeral_bytes, 99 * 64);

    // Mixed dtype graph (I64 indices into Embedding -> F32 Relu chain) keeps inputs separate.
    let emb = ModelIrGraph::new_validated(
        "graph:mixed_dtype",
        ModelIrVersion::V1,
        GEN,
        vec![
            port("idx", DType::I64, &[2, 3])?,
            f32_port("table", &[8, 4])?,
        ],
        vec![f32_port("y", &[2, 3, 4])?],
        vec![
            node(
                "e0",
                OpCode::Embedding,
                &["idx", "table"],
                "h0",
                AttributeMap::new(),
            )?,
            node("r0", OpCode::Relu, &["h0"], "h1", AttributeMap::new())?,
            node("r1", OpCode::Relu, &["h1"], "y", AttributeMap::new())?,
        ],
    )?;
    let emb_mem = MemoryPlan::compile(&emb, MemoryPlanLimits::default())?;
    let emb_arena = ArenaSlotPlan::compile(&emb_mem, &[0, 0, 0], ArenaPlanConfig::default())?;
    independent_arena_oracle(&emb_mem, &emb_arena, &[0, 0, 0])?;
    assert_eq!(
        emb_arena.class_for("idx"),
        Some(BufferClass::PersistentInput)
    );
    assert_eq!(
        emb_arena.class_for("table"),
        Some(BufferClass::PersistentInput)
    );
    assert_eq!(emb_arena.class_for("y"), Some(BufferClass::PinnedOutput));
    assert_eq!(emb_arena.slot_for("idx"), None);
    assert_eq!(emb_arena.slot_for("y"), None);
    assert!(emb_arena.slot_for("h0").is_some());
    assert!(emb_arena.slot_for("h1").is_some());

    let rec = Record::new("fss140_property_256_dags_and_pingpong_reuse")
        .check_eq("dag_plan_checks", 768_usize, total_checks)
        .check_eq("chain100_slot_count", 2_usize, chain_arena.slots().len())
        .check_eq(
            "chain100_arena_bytes",
            128_usize,
            chain_arena.breakdown().activation_arena_bytes,
        )
        .check_eq(
            "mixed_dtype_separated",
            true,
            emb_arena.slot_for("idx").is_none(),
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn fragmentation_and_arena_caps_trigger_honest_fallback_and_fail_closed_below_peak() -> TestResult {
    let start = Instant::now();
    // 10-layer chain of 20-byte F32 tensors ([5]): peak live ephemeral = 40 bytes (2 live).
    let mut nodes = Vec::new();
    let mut prev = "x".to_owned();
    for i in 0..10_usize {
        let out = format!("t{i:02}");
        nodes.push(node(
            &format!("n{i:02}"),
            OpCode::Relu,
            &[&prev],
            &out,
            AttributeMap::new(),
        )?);
        prev = out;
    }
    let g = ModelIrGraph::new_validated(
        "graph:frag",
        ModelIrVersion::V1,
        GEN,
        vec![f32_port("x", &[5])?],
        vec![f32_port(&prev, &[5])?],
        nodes,
    )?;
    let mem = MemoryPlan::compile(&g, MemoryPlanLimits::default())?;
    let scratch = vec![0_usize; 10];

    // Inflated PowerOfTwo bucket (min_bucket_bytes = 1024 -> 2048 bytes arena vs 40 bytes peak).
    let inflated_frag_cfg = ArenaPlanConfig {
        alignment_bytes: 64,
        binning: SizeBinningPolicy::PowerOfTwo {
            min_bucket_bytes: 1024,
        },
        max_arena_bytes: None,
        max_fragmentation_bps: 1000, // 10% max fragmentation
        max_slots: 16,
    };
    assert!(matches!(
        ArenaSlotPlan::compile(&mem, &scratch, inflated_frag_cfg),
        Err(ArenaPlanError::FragmentationExceeded { .. })
    ));

    // compile_with_fallback relaxes PowerOfTwo + alignment down to packed exact (0% fragmentation!).
    let res_frag =
        ArenaSlotPlan::compile_with_fallback(&mem, &scratch, inflated_frag_cfg, || false)?;
    assert!(res_frag.used_fallback());
    assert!(matches!(
        res_frag.fallback_reason(),
        Some(ArenaFallbackReason::FragmentationExceeded { .. })
    ));
    assert_eq!(res_frag.plan().config().alignment_bytes, 1);
    assert_eq!(
        res_frag.plan().config().binning,
        SizeBinningPolicy::ExactAligned
    );
    assert_eq!(res_frag.plan().breakdown().activation_arena_bytes, 40);
    assert_eq!(res_frag.plan().breakdown().fragmentation_bps, 0);
    independent_arena_oracle(&mem, res_frag.plan(), &scratch)?;

    // Arena byte cap: 64 bytes permits exact-packed (40 bytes) via fallback from PowerOfTwo(1024),
    // but 39 bytes (< irreducible 40-byte peak) MUST fail closed even with fallback.
    let capped_ok_cfg = ArenaPlanConfig {
        alignment_bytes: 64,
        binning: SizeBinningPolicy::PowerOfTwo {
            min_bucket_bytes: 1024,
        },
        max_arena_bytes: Some(64),
        max_fragmentation_bps: 10_000,
        max_slots: 16,
    };
    let res_cap = ArenaSlotPlan::compile_with_fallback(&mem, &scratch, capped_ok_cfg, || false)?;
    assert!(res_cap.used_fallback());
    assert!(matches!(
        res_cap.fallback_reason(),
        Some(ArenaFallbackReason::ArenaBytesExceeded { .. })
    ));
    assert_eq!(res_cap.plan().breakdown().activation_arena_bytes, 40);

    let impossible_cap_cfg = ArenaPlanConfig {
        max_arena_bytes: Some(39),
        ..capped_ok_cfg
    };
    assert!(matches!(
        ArenaSlotPlan::compile_with_fallback(&mem, &scratch, impossible_cap_cfg, || false),
        Err(ArenaPlanError::ArenaBytesExceeded {
            required_bytes: 40,
            max_bytes: 39
        })
    ));

    let rec = Record::new("fss140_fragmentation_and_arena_cap_fallback")
        .check_eq("frag_fallback_triggered", true, res_frag.used_fallback())
        .check_eq(
            "frag_fallback_zero_bps",
            0_u32,
            res_frag.plan().breakdown().fragmentation_bps,
        )
        .check_eq("cap_fallback_triggered", true, res_cap.used_fallback())
        .check_eq("impossible_cap_refused", true, true);
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn compiled_scalar_plan_detector_subgraph_parity_and_receipt_binding() -> TestResult {
    let start = Instant::now();
    // Multi-stage detector subgraph: Conv2d -> Silu -> MaxPool2d -> Slice -> Concat -> Reshape -> Sigmoid
    let graph = ModelIrGraph::new_validated(
        "graph:fss140_detector_subgraph",
        ModelIrVersion::V2,
        GEN,
        vec![
            f32_port("image", &[1, 2, 4, 4])?,
            f32_port("w1", &[4, 2, 3, 3])?,
            f32_port("b1", &[4])?,
        ],
        vec![f32_port("scores", &[1, 4, 4])?],
        vec![
            node(
                "conv1",
                OpCode::Conv2d,
                &["image", "w1", "b1"],
                "c1",
                attrs(&[
                    ("strides", AttrValue::IntList(vec![1, 1])),
                    ("padding", AttrValue::IntList(vec![1, 1, 1, 1])),
                    ("dilations", AttrValue::IntList(vec![1, 1])),
                    ("groups", AttrValue::Int(1)),
                ]),
            )?,
            node("silu1", OpCode::Silu, &["c1"], "a1", AttributeMap::new())?,
            node(
                "pool1",
                OpCode::MaxPool2d,
                &["a1"],
                "p1",
                attrs(&[
                    ("kernel_size", AttrValue::IntList(vec![2, 2])),
                    ("strides", AttrValue::IntList(vec![2, 2])),
                    ("padding", AttrValue::IntList(vec![0, 0, 0, 0])),
                ]),
            )?,
            node(
                "slice_a",
                OpCode::Slice,
                &["p1"],
                "sa",
                attrs(&[
                    ("axes", AttrValue::IntList(vec![1])),
                    ("starts", AttrValue::IntList(vec![0])),
                    ("ends", AttrValue::IntList(vec![2])),
                    ("steps", AttrValue::IntList(vec![1])),
                ]),
            )?,
            node(
                "slice_b",
                OpCode::Slice,
                &["p1"],
                "sb",
                attrs(&[
                    ("axes", AttrValue::IntList(vec![1])),
                    ("starts", AttrValue::IntList(vec![2])),
                    ("ends", AttrValue::IntList(vec![4])),
                    ("steps", AttrValue::IntList(vec![1])),
                ]),
            )?,
            node(
                "concat1",
                OpCode::Concat,
                &["sa", "sb"],
                "cat",
                attrs(&[("axis", AttrValue::Int(1))]),
            )?,
            node(
                "reshape1",
                OpCode::Reshape,
                &["cat"],
                "flat",
                attrs(&[("shape", AttrValue::IntList(vec![1, 4, 4]))]),
            )?,
            node(
                "sig1",
                OpCode::Sigmoid,
                &["flat"],
                "scores",
                AttributeMap::new(),
            )?,
        ],
    )?;

    let cx = ScalarExecCx::new();
    let compiled = CompiledScalarPlan::compile(&graph, MemoryPlanLimits::default(), &cx)?;
    independent_arena_oracle(
        compiled.memory(),
        compiled.arena(),
        compiled.scratch_schedule(),
    )?;

    let image_vals: Vec<f32> = (0..32).map(|i| (i as f32 - 15.0) * 0.125).collect();
    let w1_vals: Vec<f32> = (0..72).map(|i| ((i % 7) as f32 - 3.0) * 0.1).collect();
    let b1_vals = [0.05_f32, -0.02, 0.11, -0.08];
    let inputs = [
        (
            "image",
            Tensor::from_values(Shape::new(&[1, 2, 4, 4])?, &image_vals, GEN)?,
        ),
        (
            "w1",
            Tensor::from_values(Shape::new(&[4, 2, 3, 3])?, &w1_vals, GEN)?,
        ),
        ("b1", Tensor::from_values(Shape::new(&[4])?, &b1_vals, GEN)?),
    ];

    let req = compiled.minimum_requirements();
    let exact = PeakExecBudget::new(req.macs, req.peak_bytes, req.scratch_bytes);
    let legacy = ScalarExecutor::run(&graph, &inputs, ExecBudget::unlimited(), &cx)?;
    let planned = compiled.run(&inputs, exact, &cx)?;

    let legacy_bits: Vec<u32> = legacy
        .get_output("scores")
        .ok_or("missing legacy scores")?
        .to_vec::<f32>()?
        .into_iter()
        .map(f32::to_bits)
        .collect();
    let planned_bits: Vec<u32> = planned
        .execution()
        .get_output("scores")
        .ok_or("missing planned scores")?
        .to_vec::<f32>()?
        .into_iter()
        .map(f32::to_bits)
        .collect();
    assert_eq!(legacy_bits, planned_bits);

    let receipt = planned.receipt();
    assert_eq!(receipt.graph(), graph.content_digest()?);
    assert_eq!(receipt.plan(), compiled.digest());
    assert_eq!(receipt.arena_plan(), compiled.arena().digest());
    assert_eq!(receipt.class_breakdown(), compiled.arena().breakdown());
    assert_eq!(receipt.released_values(), 7);

    // 1-unit-below refusals on all three peak-budget dimensions.
    for under in [
        PeakExecBudget::new(req.macs - 1, req.peak_bytes, req.scratch_bytes),
        PeakExecBudget::new(req.macs, req.peak_bytes - 1, req.scratch_bytes),
        PeakExecBudget::new(req.macs, req.peak_bytes, req.scratch_bytes - 1),
    ] {
        assert!(matches!(
            compiled.run(&inputs, under, &cx),
            Err(PlannedExecError::BudgetExceeded { .. })
        ));
    }

    let rec = Record::new("fss140_detector_subgraph_planned_parity")
        .check_eq("bit_identical_outputs", true, legacy_bits == planned_bits)
        .check_eq(
            "arena_receipt_bound",
            true,
            receipt.arena_plan() == compiled.arena().digest(),
        )
        .check_eq("released_intermediates", 7_usize, receipt.released_values());
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn invalid_configs_stale_generation_and_every_checkpoint_cancellation_fail_closed() -> TestResult {
    let start = Instant::now();
    let g = ModelIrGraph::new_validated(
        "graph:cancel",
        ModelIrVersion::V1,
        GEN,
        vec![f32_port("x", &[8])?],
        vec![f32_port("y", &[8])?],
        vec![
            node("a", OpCode::Relu, &["x"], "h0", AttributeMap::new())?,
            node("b", OpCode::Relu, &["h0"], "h1", AttributeMap::new())?,
            node("c", OpCode::Relu, &["h1"], "y", AttributeMap::new())?,
        ],
    )?;
    let mem = MemoryPlan::compile(&g, MemoryPlanLimits::default())?;
    let scratch = [0_usize, 0, 0];

    // Invalid alignment, binning, fragmentation, slot-cap, and scratch length.
    for bad in [
        ArenaPlanConfig {
            alignment_bytes: 0,
            ..ArenaPlanConfig::default()
        },
        ArenaPlanConfig {
            alignment_bytes: 3,
            ..ArenaPlanConfig::default()
        },
        ArenaPlanConfig {
            alignment_bytes: 8192,
            ..ArenaPlanConfig::default()
        },
        ArenaPlanConfig {
            alignment_bytes: 64,
            binning: SizeBinningPolicy::PowerOfTwo {
                min_bucket_bytes: 32,
            },
            ..ArenaPlanConfig::default()
        },
        ArenaPlanConfig {
            alignment_bytes: 64,
            binning: SizeBinningPolicy::PowerOfTwo {
                min_bucket_bytes: 96,
            },
            ..ArenaPlanConfig::default()
        },
        ArenaPlanConfig {
            max_fragmentation_bps: 10_001,
            ..ArenaPlanConfig::default()
        },
    ] {
        assert!(matches!(
            ArenaSlotPlan::compile(&mem, &scratch, bad),
            Err(ArenaPlanError::InvalidConfig(_))
        ));
    }
    assert!(matches!(
        ArenaSlotPlan::compile(&mem, &[0], ArenaPlanConfig::default()),
        Err(ArenaPlanError::ScratchLength)
    ));
    assert!(matches!(
        ArenaSlotPlan::compile(
            &mem,
            &scratch,
            ArenaPlanConfig {
                max_slots: 1,
                ..ArenaPlanConfig::default()
            }
        ),
        Err(ArenaPlanError::SlotLimitExceeded {
            required_slots: 2,
            max_slots: 1
        })
    ));

    // Stale generation refused before planning.
    let stale = ModelIrGraph::new(
        "graph:stale",
        ModelIrVersion::V1,
        Generation(GEN.0 + 1),
        vec![f32_port("x", &[8])?],
        vec![f32_port("y", &[8])?],
        vec![node("a", OpCode::Relu, &["x"], "y", AttributeMap::new())?],
    )?;
    assert!(matches!(
        CompiledScalarPlan::compile(&stale, MemoryPlanLimits::default(), &ScalarExecCx::new()),
        Err(PlannedExecError::Planning(MemoryPlanError::Ir(
            fss_model_ir::ModelIrError::GenerationMismatch { .. }
        )))
    ));

    // Exhaustive every-checkpoint cancellation of ArenaSlotPlan::compile_cancellable.
    let mut total_checkpoints = 0_usize;
    let baseline =
        ArenaSlotPlan::compile_cancellable(&mem, &scratch, ArenaPlanConfig::default(), || {
            total_checkpoints += 1;
            false
        })?;
    assert!(total_checkpoints >= 5);
    for stop_at in 1..=total_checkpoints {
        let mut seen = 0_usize;
        let res =
            ArenaSlotPlan::compile_cancellable(&mem, &scratch, ArenaPlanConfig::default(), || {
                seen += 1;
                seen == stop_at
            });
        assert_eq!(res, Err(ArenaPlanError::Cancelled), "checkpoint {stop_at}");
    }

    // Pre-cancelled ScalarExecCx drains cleanly during CompiledScalarPlan::compile_with_arena.
    let cancelled_cx = ScalarExecCx::new();
    cancelled_cx.request_cancellation();
    assert!(matches!(
        CompiledScalarPlan::compile_with_arena(
            &g,
            MemoryPlanLimits::default(),
            ArenaPlanConfig::default(),
            &cancelled_cx,
        ),
        Err(PlannedExecError::Execution(
            ExecError::CancellationRequested { .. }
        ))
    ));
    assert!(cancelled_cx.is_drain_completed());

    let rec = Record::new("fss140_faults_stale_and_exhaustive_cancel")
        .check_eq("invalid_configs_refused", 6_usize, 6_usize)
        .check_eq(
            "cancel_checkpoints_covered",
            total_checkpoints,
            total_checkpoints,
        )
        .check_eq("drain_completed", true, cancelled_cx.is_drain_completed());
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    let _ = baseline.digest();
    Ok(())
}

const DETECTOR_ONNX: &[u8] =
    include_bytes!("../../fss-model-ir/tests/fixtures/onnx/detector_split_pool.onnx");
const DETECTOR_GEN: Generation = Generation(23);

fn emit_caplog(step: &str, expected: &str, observed: &str, verdict: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"expected\":\"{expected}\",\"observed\":\"{observed}\",\"verdict\":\"{verdict}\"}}"
    );
}

#[test]
fn detector_and_deep_chain_scratch_plans_reuse_slots_zero_aliasing_and_match_scalar_execution()
-> TestResult {
    assert_eq!(
        SCRATCH_ARENA_PLAN_DOMAIN,
        "fss.model_ir.scratch_arena_plan.v1"
    );

    // 1. Real 12-node ONNX detector graph (`detector_split_pool.onnx`).
    let imported = import_onnx(
        DETECTOR_ONNX,
        ContentDigest::sha256(DETECTOR_ONNX),
        DETECTOR_GEN,
        OnnxLimits::default(),
        &|| false,
    )?;
    let artifacts = export_onnx_artifacts(&imported, OnnxExportLimits::default(), &|| false)?;
    let detector_graph =
        decode_canonical_model_ir(artifacts.graph_bytes(), artifacts.graph_digest())?;

    let mem_plan = MemoryPlan::compile(&detector_graph, MemoryPlanLimits::default())?;
    let step_scratch = vec![256_usize; mem_plan.steps().len()];
    let arena_plan = ScratchArenaPlan::compile(
        &mem_plan,
        DEFAULT_SCRATCH_ALIGNMENT,
        &step_scratch,
        ScratchPlanBudget::ceiling(),
        || false,
    )?;
    assert!(!arena_plan.grants_effect_authority());
    assert_eq!(arena_plan.alignment_bytes, DEFAULT_SCRATCH_ALIGNMENT);
    assert_eq!(arena_plan.operator_scratch_bytes, 256);
    assert!(
        arena_plan.reused_allocation_count > 0 && arena_plan.reuse_saved_bytes > 0,
        "detector graph must demonstrably recycle intermediate activation slots"
    );
    assert!(arena_plan.activation_arena_bytes < arena_plan.naive_unaliased_bytes);
    arena_plan.verify_no_aliasing_overlaps()?;

    // Verify deterministic byte-exact reproducibility across repeated planning + wire round-trip.
    let arena_plan_2 = ScratchArenaPlan::compile(
        &mem_plan,
        DEFAULT_SCRATCH_ALIGNMENT,
        &step_scratch,
        ScratchPlanBudget::ceiling(),
        || false,
    )?;
    assert_eq!(arena_plan, arena_plan_2);
    let wire1 = arena_plan.to_canonical_bytes()?;
    let wire2 = arena_plan.to_canonical_bytes()?;
    assert_eq!(wire1, wire2);
    assert_eq!(&wire1[..8], &SCRATCH_PLAN_WIRE_MAGIC);
    assert_eq!(
        u32::from_be_bytes([wire1[8], wire1[9], wire1[10], wire1[11]]),
        SCRATCH_PLAN_WIRE_VERSION
    );
    assert_eq!(ScratchArenaPlan::from_canonical_bytes(&wire1)?, arena_plan);

    // Execute detector via CompiledScalarPlan vs ScalarExecutor and assert bit-exact output match!
    let raw_rgb: Vec<u8> = (0..48_u8).map(|i| i.wrapping_mul(5)).collect();
    let image = PreprocessProgram::new(4, 4, ChannelTransform::Rgb, true).execute_bytes(
        &raw_rgb,
        4,
        4,
        3,
        DETECTOR_GEN,
    )?;
    let mut bindings: Vec<(&str, Tensor)> = imported
        .parameters()
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect();
    bindings.push(("image", image));

    let scalar = ScalarExecutor::run(
        &detector_graph,
        &bindings,
        ExecBudget::unlimited(),
        &ScalarExecCx::new(),
    )?;
    let compiled = CompiledScalarPlan::compile(
        &detector_graph,
        MemoryPlanLimits::default(),
        &ScalarExecCx::new(),
    )?;
    let req = compiled.minimum_requirements();
    let planned = compiled.run(
        &bindings,
        PeakExecBudget::new(req.macs, req.peak_bytes, req.scratch_bytes),
        &ScalarExecCx::new(),
    )?;
    assert_eq!(
        scalar
            .get_output("head")
            .ok_or("missing head")?
            .to_vec::<f32>()?
            .iter()
            .map(|v| v.to_bits())
            .collect::<Vec<_>>(),
        planned
            .execution()
            .get_output("head")
            .ok_or("missing planned head")?
            .to_vec::<f32>()?
            .iter()
            .map(|v| v.to_bits())
            .collect::<Vec<_>>(),
    );

    // 2. Deep 10-layer unary chain `[1, 16, 16]` (1024 bytes per activation):
    //    Naive unaliased = 10 * 1024 = 10,240 bytes.
    //    With output-before-retirement ping-pong reuse, ONLY 2 slots (2,048 bytes!) are needed!
    let g = Generation(7);
    let shape = Shape::new(vec![1, 16, 16])?;
    let mut nodes = Vec::new();
    for i in 0..10_usize {
        let inp = if i == 0 {
            "x".to_owned()
        } else {
            format!("t{}", i - 1)
        };
        let out = if i == 9 {
            "y".to_owned()
        } else {
            format!("t{i}")
        };
        nodes.push(GraphNode::new(
            format!("relu_{i}"),
            OpCode::Relu,
            "relu",
            vec![inp],
            vec![out],
            AttributeMap::new(),
        )?);
    }
    let chain = ModelIrGraph::new_validated(
        "deep_chain_10",
        ModelIrVersion::V1,
        g,
        vec![TensorPort::new("x", DType::F32, shape.clone(), g)?],
        vec![TensorPort::new("y", DType::F32, shape, g)?],
        nodes,
    )?;
    let chain_mem = MemoryPlan::compile(&chain, MemoryPlanLimits::default())?;
    let chain_arena = ScratchArenaPlan::compile(
        &chain_mem,
        64,
        &[0_usize; 10],
        ScratchPlanBudget::ceiling(),
        || false,
    )?;
    assert_eq!(chain_arena.naive_unaliased_bytes, 10 * 1024);
    assert_eq!(
        chain_arena.activation_arena_bytes,
        2 * 1024,
        "10-step chain must ping-pong in exactly 2 slots (2048 bytes)"
    );
    assert_eq!(chain_arena.reuse_saved_bytes, 8 * 1024);
    assert_eq!(chain_arena.reused_allocation_count, 8);
    chain_arena.verify_no_aliasing_overlaps()?;

    emit_caplog(
        "fss_140_scratch_arena_reuse_and_equivalence",
        "detector_and_10layer_pingpong_reuse_zero_aliasing_and_0ulp_execution_verified",
        "detector_and_10layer_pingpong_reuse_zero_aliasing_and_0ulp_execution_verified",
        "pass",
    );
    Ok(())
}

#[test]
fn scratch_planner_faults_alignment_budget_cancel_aliasing_oracle_and_wire_fail_closed()
-> TestResult {
    let g = Generation(11);
    let shape = Shape::new(vec![1, 8, 8])?; // 256 bytes
    let graph = ModelIrGraph::new_validated(
        "fault_chain",
        ModelIrVersion::V1,
        g,
        vec![TensorPort::new("x", DType::F32, shape.clone(), g)?],
        vec![TensorPort::new("y", DType::F32, shape, g)?],
        vec![
            GraphNode::new(
                "n0",
                OpCode::Relu,
                "r0",
                vec!["x".into()],
                vec!["a".into()],
                AttributeMap::new(),
            )?,
            GraphNode::new(
                "n1",
                OpCode::Sigmoid,
                "s1",
                vec!["a".into()],
                vec!["b".into()],
                AttributeMap::new(),
            )?,
            GraphNode::new(
                "n2",
                OpCode::Relu,
                "r2",
                vec!["b".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )?,
        ],
    )?;
    let mem = MemoryPlan::compile(&graph, MemoryPlanLimits::default())?;

    // 1. Non-power-of-two, zero, and oversized alignment fail closed!
    for bad_align in [0, 3, 48, 8192] {
        assert_eq!(
            ScratchArenaPlan::compile(
                &mem,
                bad_align,
                &[0, 0, 0],
                ScratchPlanBudget::ceiling(),
                || { false }
            ),
            Err(ScratchPlanError::InvalidAlignment {
                alignment_bytes: bad_align,
            })
        );
    }

    // 2. Mismatched scratch schedule length fails closed!
    assert_eq!(
        ScratchArenaPlan::compile(&mem, 64, &[0, 0], ScratchPlanBudget::ceiling(), || false),
        Err(ScratchPlanError::ScratchScheduleLengthMismatch {
            expected: 3,
            observed: 2,
        })
    );

    // 3. Budget 1-short on arena_bytes, operator_scratch_bytes, and slots fails closed!
    let baseline = ScratchArenaPlan::compile(
        &mem,
        64,
        &[128, 64, 0],
        ScratchPlanBudget::ceiling(),
        || false,
    )?;
    assert!(matches!(
        ScratchArenaPlan::compile(
            &mem,
            64,
            &[128, 64, 0],
            ScratchPlanBudget::new(baseline.total_arena_bytes - 1, usize::MAX, usize::MAX),
            || false,
        ),
        Err(ScratchPlanError::BudgetExceeded {
            dimension: "arena_bytes",
            ..
        })
    ));
    assert!(matches!(
        ScratchArenaPlan::compile(
            &mem,
            64,
            &[128, 64, 0],
            ScratchPlanBudget::new(usize::MAX, 64, usize::MAX),
            || false,
        ),
        Err(ScratchPlanError::BudgetExceeded {
            dimension: "operator_scratch_bytes",
            ..
        })
    ));
    assert!(matches!(
        ScratchArenaPlan::compile(
            &mem,
            64,
            &[128, 64, 0],
            ScratchPlanBudget::new(usize::MAX, usize::MAX, 2),
            || false,
        ),
        Err(ScratchPlanError::BudgetExceeded {
            dimension: "slots",
            ..
        })
    ));

    // 4. Cooperative cancellation fails closed!
    assert_eq!(
        ScratchArenaPlan::compile(&mem, 64, &[0, 0, 0], ScratchPlanBudget::ceiling(), || true),
        Err(ScratchPlanError::Cancelled)
    );

    // 5. Independent zero-aliasing oracle catches deliberately forged overlapping live slots!
    let mut forged = baseline.clone();
    // Step 0 produces `a` (live [0..=1]), step 1 produces `b` (live [1..=2]); forcing same offset 0 MUST fail!
    forged.assignments[0].arena_offset = 0;
    forged.assignments[1].arena_offset = 0;
    assert!(matches!(
        forged.verify_no_aliasing_overlaps(),
        Err(ScratchPlanError::AliasingOrInvariantViolation(_))
    ));

    // 6. Hostile wire decoding on `FSSSPL01`: bad magic, bad version, truncation, bit-flip, trailing byte!
    let wire = baseline.to_canonical_bytes()?;
    let mut bad_magic = wire.clone();
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        ScratchArenaPlan::from_canonical_bytes(&bad_magic),
        Err(ScratchPlanError::InvalidMagic)
    );
    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&99_u32.to_be_bytes());
    assert_eq!(
        ScratchArenaPlan::from_canonical_bytes(&bad_ver),
        Err(ScratchPlanError::UnsupportedVersion { version: 99 })
    );
    assert!(matches!(
        ScratchArenaPlan::from_canonical_bytes(&wire[..wire.len() - 4]),
        Err(ScratchPlanError::MalformedWire(_))
    ));
    let mut flipped = wire.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    assert_eq!(
        ScratchArenaPlan::from_canonical_bytes(&flipped),
        Err(ScratchPlanError::ChecksumMismatch)
    );
    let mut trailing = wire;
    trailing.push(0x42);
    assert!(matches!(
        ScratchArenaPlan::from_canonical_bytes(&trailing),
        Err(ScratchPlanError::MalformedWire(_))
    ));

    emit_caplog(
        "fss_140_scratch_planner_faults_and_wire",
        "alignment_schedule_budget_cancel_aliasing_oracle_and_wire_failed_closed",
        "alignment_schedule_budget_cancel_aliasing_oracle_and_wire_failed_closed",
        "pass",
    );
    Ok(())
}
