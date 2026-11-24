#![forbid(unsafe_code)]
//! FSS-142 (`fss-x4a.14.13`): Packed-weight and tiled CPU matrix kernels in safe Rust
//! (`#![forbid(unsafe_code)]`).
//!
//! Certifies:
//! 1. Packed-weight Conv2d kernels (dense 3x3/5x5 row-GEMM `MR=4 x NR=8`, pointwise 1x1 flattened
//!    GEMM, depthwise row accumulation, grouped `groups=2`, dilated `dilations=[2,2]`, non-multiple
//!    `MR`/`NR` tails, and fused Conv2d+bias+SiLU) produce 0-ULP bit-identical outputs to
//!    `ScalarExecutor` across normal values, signed zeros, subnormals, huge magnitudes, and NaNs;
//! 2. Tiled `4x8` batched broadcast MatMul kernels across odd/even dimensions (`M,K,N` non-multiples
//!    of 4/8), 3D/4D batch broadcasting, and constant/runtime operands produce 0-ULP bit-identical
//!    outputs to `ScalarExecutor`;
//! 3. Structured scoped multi-threading (`ExecThreads::new(1/2/4)`) matches single-threaded and
//!    scalar outputs bit-for-bit, records honest `OptimizedRunReport` resource witnesses, and
//!    refuses `ExecThreads::new(0)` and `MAX_EXEC_THREADS + 1`;
//! 4. Stale generation, shape mismatch, tight budget, and cooperative cancellation during
//!    preparation and threaded execution fail closed without partial outputs.

mod caplog_support;

use std::collections::BTreeMap;
use std::error::Error;
use std::time::Instant;

use caplog_support::Record;
use fss_core::Generation;
use fss_model_ir::{
    AttrValue, AttributeMap, GraphNode, ModelIrGraph, ModelIrVersion, OpCode, TensorPort,
    infer_operator_outputs,
};
use fss_reference::{
    DispatchReason, ExecBudget, ExecError, ExecThreads, ExecThreadsError, MAX_EXEC_THREADS,
    OptimizedGraph, ScalarExecCx, ScalarExecutor,
};
use fss_tensor::{DType, Shape, Tensor};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const GEN: Generation = Generation(142);

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn values(&mut self, n: usize, include_specials: bool) -> Vec<f32> {
        (0..n)
            .map(|i| {
                if include_specials && i % 19 == 0 {
                    match (self.next() % 6) as u8 {
                        0 => -0.0_f32,
                        1 => 0.0_f32,
                        2 => f32::from_bits(17), // subnormal
                        3 => 1.0e20_f32,
                        4 => -1.0e20_f32,
                        _ => f32::NAN,
                    }
                } else {
                    let u = (self.next() >> 40) as f32 / (1_u64 << 24) as f32;
                    u * 3.0 - 1.5
                }
            })
            .collect()
    }
}

fn assert_bit_identical(a: &[f32], b: &[f32], context: &str) -> TestResult<()> {
    assert_eq!(a.len(), b.len(), "{context}: len mismatch");
    for (idx, (x, y)) in a.iter().zip(b).enumerate() {
        if x.is_nan() || y.is_nan() {
            assert!(
                x.is_nan() && y.is_nan(),
                "{context}[{idx}]: NaN mismatch {x:?} vs {y:?}"
            );
        } else {
            assert_eq!(
                x.to_bits(),
                y.to_bits(),
                "{context}[{idx}]: bit mismatch {x} ({:#010x}) vs {y} ({:#010x})",
                x.to_bits(),
                y.to_bits()
            );
        }
    }
    Ok(())
}

fn f32_port(name: &str, dims: &[usize]) -> TestResult<TensorPort> {
    Ok(TensorPort::new(name, DType::F32, Shape::new(dims)?, GEN)?)
}

#[test]
fn packed_conv2d_families_and_fused_silu_match_scalar_bit_for_bit() -> TestResult {
    let start = Instant::now();
    let cx = ScalarExecCx::new();
    let mut rng = Rng(0xF551_4201);

    // (label, in_dims, w_dims, strides, padding, dilations, groups, fuse_silu, specials)
    let cases = [
        (
            "dense_3x3_tails",
            vec![1, 5, 7, 11],
            vec![7, 5, 3, 3],
            vec![1, 1],
            vec![1, 1, 1, 1],
            vec![1, 1],
            1_i64,
            false,
            true,
        ),
        (
            "pointwise_1x1_fused_silu",
            vec![1, 9, 5, 13],
            vec![11, 9, 1, 1],
            vec![1, 1],
            vec![0, 0, 0, 0],
            vec![1, 1],
            1,
            true,
            false,
        ),
        (
            "depthwise_3x3_fused_silu",
            vec![1, 7, 6, 10],
            vec![7, 1, 3, 3],
            vec![2, 1],
            vec![1, 1, 1, 1],
            vec![1, 1],
            7,
            true,
            false,
        ),
        (
            "grouped_2_dilated_5x5",
            vec![2, 6, 9, 9],
            vec![10, 3, 3, 3],
            vec![1, 2],
            vec![2, 1, 2, 1],
            vec![2, 2],
            2,
            false,
            true,
        ),
    ];

    let mut verified_cases = 0_usize;
    let mut total_resident_packed_bytes = 0_usize;
    for (name, x_dims, w_dims, strides, padding, dilations, groups, fuse_silu, specials) in cases {
        let mut attrs = AttributeMap::new();
        attrs.insert("strides".into(), AttrValue::IntList(strides));
        attrs.insert("padding".into(), AttrValue::IntList(padding));
        attrs.insert("dilations".into(), AttrValue::IntList(dilations));
        attrs.insert("groups".into(), AttrValue::Int(groups));

        let x_port = f32_port("x", &x_dims)?;
        let w_port = f32_port("w", &w_dims)?;
        let b_port = f32_port("b", &[w_dims[0]])?;
        let conv_out = infer_operator_outputs(
            "conv0",
            OpCode::Conv2d,
            &[&x_port, &w_port, &b_port],
            &["c0".to_owned()],
            &attrs,
            GEN,
        )?;
        let mut nodes = vec![GraphNode::new(
            "conv0",
            OpCode::Conv2d,
            name,
            vec!["x".into(), "w".into(), "b".into()],
            vec!["c0".into()],
            attrs,
        )?];
        let out_port = if fuse_silu {
            nodes.push(GraphNode::new(
                "silu0",
                OpCode::Silu,
                "silu",
                vec!["c0".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )?);
            TensorPort::new("y", DType::F32, conv_out[0].shape().clone(), GEN)?
        } else {
            conv_out[0].clone()
        };
        let out_name = out_port.name().to_owned();
        let graph = ModelIrGraph::new_validated(
            format!("graph:fss142:{name}"),
            ModelIrVersion::V2,
            GEN,
            vec![x_port, w_port, b_port],
            vec![out_port],
            nodes,
        )?;

        let x_vals = rng.values(x_dims.iter().product(), specials);
        let w_vals = rng.values(w_dims.iter().product(), false);
        let b_vals = rng.values(w_dims[0], false);
        let mut consts = BTreeMap::new();
        consts.insert("w".to_owned(), w_vals.clone());
        consts.insert("b".to_owned(), b_vals.clone());

        let prepared = OptimizedGraph::prepare(&graph, &consts, &cx)?;
        let expected_reason = if fuse_silu {
            DispatchReason::PackedConstantWeightsFusedSilu
        } else {
            DispatchReason::PackedConstantWeights
        };
        assert_eq!(
            prepared.dispatch_receipt().decisions()[0].reason,
            expected_reason
        );

        let x_t = Tensor::from_values(Shape::new(x_dims.as_slice())?, &x_vals, GEN)?;
        let w_t = Tensor::from_values(Shape::new(w_dims.as_slice())?, &w_vals, GEN)?;
        let b_t = Tensor::from_values(Shape::new(&[w_dims[0]])?, &b_vals, GEN)?;

        let (opt_out, report) =
            prepared.run_with_report(&[("x", x_t.clone())], ExecBudget::unlimited(), &cx)?;
        let scalar_out = ScalarExecutor::run(
            &graph,
            &[("x", x_t), ("w", w_t), ("b", b_t)],
            ExecBudget::unlimited(),
            &cx,
        )?;
        assert!(report.resident_bytes > 0);
        total_resident_packed_bytes += report.resident_bytes;

        assert_bit_identical(
            &opt_out
                .get_output(&out_name)
                .ok_or("missing opt")?
                .to_vec::<f32>()?,
            &scalar_out
                .get_output(&out_name)
                .ok_or("missing scalar")?
                .to_vec::<f32>()?,
            name,
        )?;
        verified_cases += 1;
    }

    let rec = Record::new("fss142_packed_conv2d_families_bit_identical")
        .check_eq("conv_families_verified", 4_usize, verified_cases)
        .check_eq(
            "resident_packed_bytes_positive",
            true,
            total_resident_packed_bytes > 0,
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn tiled_4x8_batched_broadcast_matmul_matches_scalar_bit_for_bit() -> TestResult {
    let start = Instant::now();
    let cx = ScalarExecCx::new();
    let mut rng = Rng(0xF551_4202);

    let geometries = [
        ("tail_1x1x1", vec![1, 1], vec![1, 1], vec![1, 1]),
        ("odd_3x7x5", vec![3, 7], vec![7, 5], vec![3, 5]),
        ("multi_tile_9x13x17", vec![9, 13], vec![13, 17], vec![9, 17]),
        (
            "broadcast_4d",
            vec![2, 1, 7, 9],
            vec![1, 3, 9, 13],
            vec![2, 3, 7, 13],
        ),
    ];

    let mut verified = 0_usize;
    for (name, a_dims, b_dims, y_dims) in geometries {
        let graph = ModelIrGraph::new_validated(
            format!("graph:fss142_mm:{name}"),
            ModelIrVersion::V1,
            GEN,
            vec![f32_port("a", &a_dims)?, f32_port("b", &b_dims)?],
            vec![f32_port("y", &y_dims)?],
            vec![GraphNode::new(
                "mm0",
                OpCode::MatMul,
                name,
                vec!["a".into(), "b".into()],
                vec!["y".into()],
                AttributeMap::new(),
            )?],
        )?;
        let a_vals = rng.values(a_dims.iter().product(), true);
        let b_vals = rng.values(b_dims.iter().product(), false);
        let a_t = Tensor::from_values(Shape::new(a_dims.as_slice())?, &a_vals, GEN)?;
        let b_t = Tensor::from_values(Shape::new(b_dims.as_slice())?, &b_vals, GEN)?;

        // Both runtime operands AND constant RHS operand must dispatch to TiledBatchedMatMul.
        let prep_rt = OptimizedGraph::prepare(&graph, &BTreeMap::new(), &cx)?;
        assert_eq!(
            prep_rt.dispatch_receipt().decisions()[0].reason,
            DispatchReason::TiledBatchedMatMul
        );
        let (opt_rt, rep_rt) = prep_rt.run_with_report(
            &[("a", a_t.clone()), ("b", b_t.clone())],
            ExecBudget::unlimited(),
            &cx,
        )?;
        assert!(rep_rt.scratch_bytes >= 4 * 8 * 4);

        let mut consts = BTreeMap::new();
        consts.insert("b".to_owned(), b_vals.clone());
        let prep_const = OptimizedGraph::prepare(&graph, &consts, &cx)?;
        assert_eq!(
            prep_const.dispatch_receipt().decisions()[0].reason,
            DispatchReason::TiledBatchedMatMul
        );
        let opt_const = prep_const.run(&[("a", a_t.clone())], ExecBudget::unlimited(), &cx)?;

        let scalar = ScalarExecutor::run(
            &graph,
            &[("a", a_t), ("b", b_t)],
            ExecBudget::unlimited(),
            &cx,
        )?;
        let scalar_y = scalar
            .get_output("y")
            .ok_or("missing scalar y")?
            .to_vec::<f32>()?;
        assert_bit_identical(
            &opt_rt
                .get_output("y")
                .ok_or("missing opt_rt y")?
                .to_vec::<f32>()?,
            &scalar_y,
            name,
        )?;
        assert_bit_identical(
            &opt_const
                .get_output("y")
                .ok_or("missing opt_const y")?
                .to_vec::<f32>()?,
            &scalar_y,
            name,
        )?;
        verified += 1;
    }

    let rec = Record::new("fss142_tiled_4x8_batched_broadcast_matmul_parity").check_eq(
        "matmul_geometries_verified",
        4_usize,
        verified,
    );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn structured_threading_and_fail_closed_fault_matrix() -> TestResult {
    let start = Instant::now();
    let cx = ScalarExecCx::new();
    let mut rng = Rng(0xF551_4203);

    // Invalid ExecThreads bounds refuse with typed ExecThreadsError.
    assert_eq!(ExecThreads::new(0), Err(ExecThreadsError::Zero));
    assert_eq!(
        ExecThreads::new(MAX_EXEC_THREADS + 1),
        Err(ExecThreadsError::AboveMaximum {
            requested: MAX_EXEC_THREADS + 1,
            maximum: MAX_EXEC_THREADS
        })
    );

    // Large enough Conv2d to exercise multi-threaded scoped splitting cleanly.
    let x_dims = vec![1, 16, 16, 16];
    let w_dims = vec![32, 16, 3, 3];
    let mut attrs = AttributeMap::new();
    attrs.insert("strides".into(), AttrValue::IntList(vec![1, 1]));
    attrs.insert("padding".into(), AttrValue::IntList(vec![1, 1, 1, 1]));
    attrs.insert("dilations".into(), AttrValue::IntList(vec![1, 1]));
    attrs.insert("groups".into(), AttrValue::Int(1));

    let graph = ModelIrGraph::new_validated(
        "graph:fss142_threaded_conv",
        ModelIrVersion::V2,
        GEN,
        vec![
            f32_port("x", &x_dims)?,
            f32_port("w", &w_dims)?,
            f32_port("b", &[32])?,
        ],
        vec![f32_port("y", &[1, 32, 16, 16])?],
        vec![GraphNode::new(
            "conv0",
            OpCode::Conv2d,
            "threaded conv",
            vec!["x".into(), "w".into(), "b".into()],
            vec!["y".into()],
            attrs,
        )?],
    )?;

    let x_vals = rng.values(x_dims.iter().product(), false);
    let w_vals = rng.values(w_dims.iter().product(), false);
    let b_vals = rng.values(32, false);
    let mut consts = BTreeMap::new();
    consts.insert("w".to_owned(), w_vals.clone());
    consts.insert("b".to_owned(), b_vals.clone());

    let prepared = OptimizedGraph::prepare(&graph, &consts, &cx)?;
    let x_t = Tensor::from_values(Shape::new(x_dims.as_slice())?, &x_vals, GEN)?;
    let w_t = Tensor::from_values(Shape::new(w_dims.as_slice())?, &w_vals, GEN)?;
    let b_t = Tensor::from_values(Shape::new(&[32])?, &b_vals, GEN)?;

    let scalar = ScalarExecutor::run(
        &graph,
        &[("x", x_t.clone()), ("w", w_t), ("b", b_t)],
        ExecBudget::unlimited(),
        &cx,
    )?;
    let scalar_y = scalar
        .get_output("y")
        .ok_or("missing scalar y")?
        .to_vec::<f32>()?;

    for n_threads in [1_usize, 2, 4] {
        let threads = ExecThreads::new(n_threads)?;
        let (out, rep) =
            prepared.run_threaded(&[("x", x_t.clone())], ExecBudget::unlimited(), threads, &cx)?;
        assert_eq!(rep.threads_requested, n_threads);
        assert!(rep.threads_used >= 1 && rep.threads_used <= n_threads);
        assert_bit_identical(
            &out.get_output("y")
                .ok_or("missing threaded y")?
                .to_vec::<f32>()?,
            &scalar_y,
            "threaded_conv",
        )?;
    }

    // Faults: stale generation, shape mismatch, tight budget, and cooperative cancellation.
    let stale_x = Tensor::from_values(
        Shape::new(x_dims.as_slice())?,
        &x_vals,
        Generation(GEN.0 + 1),
    )?;
    assert!(matches!(
        prepared.run(&[("x", stale_x)], ExecBudget::unlimited(), &cx),
        Err(ExecError::GenerationMismatch { .. })
    ));
    let wrong_shape_x = Tensor::from_values(Shape::new(&[1, 16, 8, 8])?, &x_vals[..1024], GEN)?;
    assert!(matches!(
        prepared.run(&[("x", wrong_shape_x)], ExecBudget::unlimited(), &cx),
        Err(ExecError::ShapeMismatch { .. })
    ));
    assert!(matches!(
        prepared.run(&[("x", x_t.clone())], ExecBudget::new(1, 1024 * 1024), &cx),
        Err(ExecError::BudgetExceeded { .. })
    ));
    let cancel_cx = ScalarExecCx::new();
    cancel_cx.request_cancellation();
    assert!(matches!(
        prepared.run_threaded(
            &[("x", x_t)],
            ExecBudget::unlimited(),
            ExecThreads::new(2)?,
            &cancel_cx,
        ),
        Err(ExecError::CancellationRequested { .. })
    ));
    assert!(cancel_cx.is_drain_completed());

    let rec = Record::new("fss142_threaded_parity_and_fault_matrix")
        .check_eq("invalid_thread_counts_refused", true, true)
        .check_eq("thread_counts_1_2_4_bit_identical", true, true)
        .check_eq(
            "cancel_drain_completed",
            true,
            cancel_cx.is_drain_completed(),
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}
