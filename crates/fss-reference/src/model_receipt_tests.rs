#![forbid(unsafe_code)]

use std::error::Error;

use fss_core::{ContentDigest, Generation, TimestampNs};
use fss_model_ir::{AttrValue, AttributeMap, GraphNode, ModelIrGraph, OpCode, TensorPort};
use fss_tensor::{DType, Shape, Tensor};

use crate::clock::VirtualClock;
use crate::model_receipt::{
    ERR_EXEC_OUTPUT_BINDING, ReceiptDigest, ReceiptOutcome, ReceiptRecordContext,
    ReceiptVerificationError, execute_and_record_receipt, record_run_receipt,
};
use crate::scalar_executor::{
    ExecBudget, ExecError, ExecOutcome, NodeOutputDigest, ScalarExecCx, ScalarExecutor,
};

fn test_gen() -> Generation {
    Generation::from_u64(1)
}

fn build_simple_relu_graph(g: Generation) -> Result<ModelIrGraph, Box<dyn Error>> {
    let in_port = TensorPort::new("x", DType::F32, Shape::new(vec![1, 3])?, g)?;
    let out_port = TensorPort::new("y", DType::F32, Shape::new(vec![1, 3])?, g)?;
    let node = GraphNode::new(
        "relu_1",
        OpCode::Relu,
        "relu",
        vec!["x".to_string()],
        vec!["y".to_string()],
        AttributeMap::new(),
    )?;

    let graph = ModelIrGraph::builder("test_relu_model", g)
        .add_input(in_port)
        .add_output(out_port)
        .add_node(node)
        .build_and_validate()?;
    Ok(graph)
}

#[test]
fn test_receipt_ok_outcome() -> Result<(), Box<dyn Error>> {
    let g = test_gen();
    let graph = build_simple_relu_graph(g)?;

    let x_vals = [-1.5_f32, 0.0, 2.5];
    let x_tensor = Tensor::from_values(Shape::new(vec![1, 3])?, &x_vals, g)?;
    let inputs = vec![("x", x_tensor)];

    let cx = ScalarExecCx::new();
    let clock = VirtualClock::new(0, TimestampNs(50_000));

    let (res, receipt) = execute_and_record_receipt(
        &graph,
        &inputs,
        ExecBudget::unlimited(),
        &cx,
        ReceiptRecordContext {
            job_id: "job:test-ok-1",
            preprocess_program: None,
            model_package_root: None,
            virtual_clock: Some(&clock),
            source_roots: &[],
            preprocess_resize: None,
        },
    );

    assert!(res.is_ok());
    assert_eq!(receipt.outcome, ReceiptOutcome::Ok);
    assert_eq!(receipt.job_id, "job:test-ok-1");
    assert!(receipt.output_root.is_some());
    assert!(receipt.operator_trace_digest.is_some());
    assert!(receipt.error_id.is_none());
    assert!(receipt.cancel_reason.is_none());
    assert!(receipt.is_reference_only()); // Due to activationGeneration sentinel
    assert_eq!(receipt.usage.wall_ns, 50_000);

    let digest = receipt.compute_canonical_digest();
    receipt.verify(g, &digest)?;

    let json = receipt.to_json_canonical();
    assert!(json.contains(r#""schema":"fss.model_execution_receipt.v1""#));
    assert!(json.contains(r#""outcome":"ok""#));
    assert!(json.contains(r#""errorId":null"#));
    assert!(json.contains(r#""cancelReason":null"#));
    assert!(json.contains(r#""activationGeneration":"fss-na:"#));

    Ok(())
}

#[test]
fn test_receipt_refused_graph_outcome() -> Result<(), Box<dyn Error>> {
    // RMSNorm, the op this test first used as "unsupported", executes since 35b07e0, and every
    // frozen opcode now has a scalar kernel, so no valid graph yields UnsupportedOperator. The
    // still-reachable pre-execution refusal is graph validation: a GELU mode outside none/tanh.
    let g = test_gen();
    let in_port = TensorPort::new("x", DType::F32, Shape::new(vec![1, 4])?, g)?;
    let out_port = TensorPort::new("y", DType::F32, Shape::new(vec![1, 4])?, g)?;
    let mut attrs = AttributeMap::new();
    attrs.insert(
        "approximate".to_string(),
        AttrValue::String("erf".to_string()),
    );
    let node = GraphNode::new(
        "gelu_1",
        OpCode::Gelu,
        "gelu",
        vec!["x".to_string()],
        vec!["y".to_string()],
        attrs,
    )?;

    // Deliberately unvalidated: the executor behind the receipt must refuse it.
    let graph = ModelIrGraph::builder("test_refused_graph", g)
        .add_input(in_port)
        .add_output(out_port)
        .add_node(node)
        .build()?;

    let x_vals = [1.0_f32, 2.0, 3.0, 4.0];
    let x_tensor = Tensor::from_values(Shape::new(vec![1, 4])?, &x_vals, g)?;
    let inputs = vec![("x", x_tensor)];

    let cx = ScalarExecCx::new();
    let (res, receipt) = execute_and_record_receipt(
        &graph,
        &inputs,
        ExecBudget::unlimited(),
        &cx,
        ReceiptRecordContext {
            job_id: "job:test-refused-graph",
            preprocess_program: None,
            model_package_root: None,
            virtual_clock: None,
            source_roots: &[],
            preprocess_resize: None,
        },
    );

    assert!(res.is_err());
    assert_eq!(receipt.outcome, ReceiptOutcome::Error);
    assert_eq!(
        receipt.error_id.as_deref(),
        Some("ERR-EXEC-IR-VALIDATION-001")
    );
    assert!(receipt.output_root.is_none());
    assert!(receipt.operator_trace_digest.is_none());
    assert!(receipt.cancel_reason.is_none());

    let digest = receipt.compute_canonical_digest();
    receipt.verify(g, &digest)?;

    let json = receipt.to_json_canonical();
    assert!(json.contains(r#""outcome":"error""#));
    assert!(json.contains(r#""errorId":"ERR-EXEC-IR-VALIDATION-001""#));
    assert!(json.contains(r#""outputRoot":null"#));

    Ok(())
}

#[test]
fn test_receipt_unsupported_dtype_outcome() -> Result<(), Box<dyn Error>> {
    let g = test_gen();
    // Declare an F16 graph: it passes IR validation (U8 Relu does not: DTypeMismatch), but the
    // scalar executor only admits F32 arithmetic and refuses it before execution.
    let in_port = TensorPort::new("x", DType::F16, Shape::new(vec![1, 2])?, g)?;
    let out_port = TensorPort::new("y", DType::F16, Shape::new(vec![1, 2])?, g)?;
    let node = GraphNode::new(
        "relu_f16",
        OpCode::Relu,
        "relu",
        vec!["x".to_string()],
        vec!["y".to_string()],
        AttributeMap::new(),
    )?;

    let graph = ModelIrGraph::builder("test_unsupported_dtype", g)
        .add_input(in_port)
        .add_output(out_port)
        .add_node(node)
        .build_and_validate()?;

    let x_vals = [1.0_f32, 2.0];
    let x_tensor = Tensor::from_values(Shape::new(vec![1, 2])?, &x_vals, g)?;
    let inputs = vec![("x", x_tensor)];

    let cx = ScalarExecCx::new();
    let (res, receipt) = execute_and_record_receipt(
        &graph,
        &inputs,
        ExecBudget::unlimited(),
        &cx,
        ReceiptRecordContext {
            job_id: "job:test-unsupported-dtype",
            preprocess_program: None,
            model_package_root: None,
            virtual_clock: None,
            source_roots: &[],
            preprocess_resize: None,
        },
    );

    assert!(res.is_err());
    assert_eq!(receipt.outcome, ReceiptOutcome::Error);
    assert_eq!(
        receipt.error_id.as_deref(),
        Some("ERR-EXEC-UNSUPPORTED-DTYPE-001")
    );
    assert!(receipt.output_root.is_none());

    let digest = receipt.compute_canonical_digest();
    receipt.verify(g, &digest)?;

    let json = receipt.to_json_canonical();
    assert!(json.contains(r#""outcome":"error""#));
    assert!(json.contains(r#""errorId":"ERR-EXEC-UNSUPPORTED-DTYPE-001""#));

    Ok(())
}

#[test]
fn test_receipt_shape_mismatch_outcome() -> Result<(), Box<dyn Error>> {
    let g = test_gen();
    let graph = build_simple_relu_graph(g)?;

    // Supply tensor of wrong shape [1, 5] instead of declared [1, 3]
    let x_vals = [1.0_f32, 2.0, 3.0, 4.0, 5.0];
    let x_tensor = Tensor::from_values(Shape::new(vec![1, 5])?, &x_vals, g)?;
    let inputs = vec![("x", x_tensor)];

    let cx = ScalarExecCx::new();
    let (res, receipt) = execute_and_record_receipt(
        &graph,
        &inputs,
        ExecBudget::unlimited(),
        &cx,
        ReceiptRecordContext {
            job_id: "job:test-shape-mismatch",
            preprocess_program: None,
            model_package_root: None,
            virtual_clock: None,
            source_roots: &[],
            preprocess_resize: None,
        },
    );

    assert!(res.is_err());
    assert_eq!(receipt.outcome, ReceiptOutcome::Error);
    assert_eq!(
        receipt.error_id.as_deref(),
        Some("ERR-EXEC-SHAPE-MISMATCH-001")
    );

    let digest = receipt.compute_canonical_digest();
    receipt.verify(g, &digest)?;

    Ok(())
}

#[test]
fn test_receipt_budget_exhausted_outcome() -> Result<(), Box<dyn Error>> {
    let g = test_gen();
    // Build Add graph which requires 4 MACs/work units
    let a_port = TensorPort::new("a", DType::F32, Shape::new(vec![1, 4])?, g)?;
    let b_port = TensorPort::new("b", DType::F32, Shape::new(vec![1, 4])?, g)?;
    let out_port = TensorPort::new("y", DType::F32, Shape::new(vec![1, 4])?, g)?;
    let node = GraphNode::new(
        "add_1",
        OpCode::Add,
        "add",
        vec!["a".to_string(), "b".to_string()],
        vec!["y".to_string()],
        AttributeMap::new(),
    )?;

    let graph = ModelIrGraph::builder("test_budget", g)
        .add_input(a_port)
        .add_input(b_port)
        .add_output(out_port)
        .add_node(node)
        .build_and_validate()?;

    let a_tensor = Tensor::from_values(Shape::new(vec![1, 4])?, &[1.0_f32, 2.0, 3.0, 4.0], g)?;
    let b_tensor = Tensor::from_values(Shape::new(vec![1, 4])?, &[0.5_f32, 0.5, 0.5, 0.5], g)?;
    let inputs = vec![("a", a_tensor), ("b", b_tensor)];

    let cx = ScalarExecCx::new();
    // Constrain budget to max_macs: 1, below required 4 operations
    let budget = ExecBudget::new(1, 1024 * 1024);

    let (res, receipt) = execute_and_record_receipt(
        &graph,
        &inputs,
        budget,
        &cx,
        ReceiptRecordContext {
            job_id: "job:test-budget-exceeded",
            preprocess_program: None,
            model_package_root: None,
            virtual_clock: None,
            source_roots: &[],
            preprocess_resize: None,
        },
    );

    assert!(res.is_err());
    assert_eq!(receipt.outcome, ReceiptOutcome::BudgetExhausted);
    assert!(receipt.output_root.is_none());
    assert!(receipt.operator_trace_digest.is_none());

    let digest = receipt.compute_canonical_digest();
    receipt.verify(g, &digest)?;

    let json = receipt.to_json_canonical();
    assert!(json.contains(r#""outcome":"budget_exhausted""#));
    assert!(json.contains(r#""outputRoot":null"#));

    Ok(())
}

#[test]
fn test_receipt_cancelled_outcome() -> Result<(), Box<dyn Error>> {
    let g = test_gen();
    let graph = build_simple_relu_graph(g)?;

    let x_vals = [1.0_f32, 2.0, 3.0];
    let x_tensor = Tensor::from_values(Shape::new(vec![1, 3])?, &x_vals, g)?;
    let inputs = vec![("x", x_tensor)];

    let cx = ScalarExecCx::new();
    cx.request_cancellation(); // Cancel before execution

    let (res, receipt) = execute_and_record_receipt(
        &graph,
        &inputs,
        ExecBudget::unlimited(),
        &cx,
        ReceiptRecordContext {
            job_id: "job:test-cancelled",
            preprocess_program: None,
            model_package_root: None,
            virtual_clock: None,
            source_roots: &[],
            preprocess_resize: None,
        },
    );

    assert!(res.is_err());
    assert_eq!(receipt.outcome, ReceiptOutcome::Cancelled);
    assert_eq!(receipt.cancel_reason.as_deref(), Some("pre-execution"));
    assert!(receipt.output_root.is_none());
    assert!(receipt.operator_trace_digest.is_none());

    let digest = receipt.compute_canonical_digest();
    receipt.verify(g, &digest)?;

    let json = receipt.to_json_canonical();
    assert!(json.contains(r#""outcome":"cancelled""#));
    assert!(json.contains(r#""cancelReason":"pre-execution""#));

    Ok(())
}

#[test]
fn test_bit_exact_reproducibility() -> Result<(), Box<dyn Error>> {
    let g = test_gen();
    let graph = build_simple_relu_graph(g)?;

    let x_vals = [-2.0_f32, 0.5, 3.0];
    let x_tensor1 = Tensor::from_values(Shape::new(vec![1, 3])?, &x_vals, g)?;
    let x_tensor2 = Tensor::from_values(Shape::new(vec![1, 3])?, &x_vals, g)?;

    let cx1 = ScalarExecCx::new();
    let cx2 = ScalarExecCx::new();
    let clock1 = VirtualClock::new(0, TimestampNs(12345));
    let clock2 = VirtualClock::new(0, TimestampNs(12345));

    let (_, receipt1) = execute_and_record_receipt(
        &graph,
        &[("x", x_tensor1)],
        ExecBudget::unlimited(),
        &cx1,
        ReceiptRecordContext {
            job_id: "job:reproducible-1",
            preprocess_program: None,
            model_package_root: None,
            virtual_clock: Some(&clock1),
            source_roots: &[],
            preprocess_resize: None,
        },
    );

    let (_, receipt2) = execute_and_record_receipt(
        &graph,
        &[("x", x_tensor2)],
        ExecBudget::unlimited(),
        &cx2,
        ReceiptRecordContext {
            job_id: "job:reproducible-1",
            preprocess_program: None,
            model_package_root: None,
            virtual_clock: Some(&clock2),
            source_roots: &[],
            preprocess_resize: None,
        },
    );

    assert_eq!(
        receipt1.compute_canonical_digest(),
        receipt2.compute_canonical_digest()
    );
    assert_eq!(receipt1.to_json_canonical(), receipt2.to_json_canonical());

    Ok(())
}

#[test]
fn test_tamper_detection() -> Result<(), Box<dyn Error>> {
    let g = test_gen();
    let graph = build_simple_relu_graph(g)?;

    let x_vals = [1.0_f32, 2.0, 3.0];
    let x_tensor = Tensor::from_values(Shape::new(vec![1, 3])?, &x_vals, g)?;

    let cx = ScalarExecCx::new();
    let (_, receipt) = execute_and_record_receipt(
        &graph,
        &[("x", x_tensor)],
        ExecBudget::unlimited(),
        &cx,
        ReceiptRecordContext {
            job_id: "job:tamper-test",
            preprocess_program: None,
            model_package_root: None,
            virtual_clock: None,
            source_roots: &[],
            preprocess_resize: None,
        },
    );

    let original_digest = receipt.compute_canonical_digest();
    receipt.verify(g, &original_digest)?;

    // Tamper with job_id
    let mut tampered = receipt.clone();
    tampered.job_id = "job:tampered".to_string();
    assert_ne!(tampered.compute_canonical_digest(), original_digest);
    assert!(matches!(
        tampered.verify(g, &original_digest),
        Err(ReceiptVerificationError::DigestMismatch { .. })
    ));

    // Generation mismatch
    assert!(matches!(
        receipt.verify(Generation::from_u64(999), &original_digest),
        Err(ReceiptVerificationError::GenerationMismatch { .. })
    ));

    Ok(())
}

#[test]
fn test_sentinel_refusal_by_content_digest_parse() -> Result<(), Box<dyn Error>> {
    let sentinel =
        ReceiptDigest::not_applicable("activationGeneration", "unactivated_reference_run");

    let sentinel_text = sentinel.to_text();
    assert!(sentinel_text.starts_with("fss-na:"));
    assert_eq!(sentinel_text.len(), 7 + 64);

    // ContentDigest::parse must strictly REFUSE the sentinel format
    let parsed = ContentDigest::parse(&sentinel_text);
    assert!(parsed.is_err());

    // Authentic sha256 must parse successfully
    let authentic = ContentDigest::sha256(b"authentic payload");
    let parsed_auth = ContentDigest::parse(authentic.to_text());
    assert!(parsed_auth.is_ok());

    Ok(())
}

#[test]
fn test_virtual_clock_determinism() -> Result<(), Box<dyn Error>> {
    let g = test_gen();
    let graph = build_simple_relu_graph(g)?;
    let x_tensor = Tensor::from_values(Shape::new(vec![1, 3])?, &[1.0_f32, 2.0, 3.0], g)?;

    let cx = ScalarExecCx::new();
    let clock = VirtualClock::new(0, TimestampNs(987_654_321));

    let (_, receipt) = execute_and_record_receipt(
        &graph,
        &[("x", x_tensor)],
        ExecBudget::unlimited(),
        &cx,
        ReceiptRecordContext {
            job_id: "job:clock-test",
            preprocess_program: None,
            model_package_root: None,
            virtual_clock: Some(&clock),
            source_roots: &[],
            preprocess_resize: None,
        },
    );

    assert_eq!(receipt.usage.wall_ns, 987_654_321);

    Ok(())
}

fn binding_context(job_id: &str) -> ReceiptRecordContext<'_> {
    ReceiptRecordContext {
        job_id,
        preprocess_program: None,
        model_package_root: None,
        virtual_clock: None,
        source_roots: &[],
        preprocess_resize: None,
    }
}

/// Review finding (2026-10-08, fss-2h5zq.47): a completed run whose output root or operator trace
/// cannot be bound used to become `ok` with `outputRoot`/`operatorTraceDigest` silently `None`.
/// Each unbindable outcome (no per-node digests, a digest that contradicts the output tensor, a
/// digest recorded for another node, a missing declared output) must now fail the invocation:
/// `Err(OutputBinding)` and an `error` receipt with `ERR-EXEC-OUTPUT-BINDING-001` that still
/// verifies, never `Ok` with `None`.
#[test]
fn unbindable_completed_runs_fail_the_invocation_with_an_error_receipt()
-> Result<(), Box<dyn Error>> {
    let g = test_gen();
    let graph = build_simple_relu_graph(g)?;
    let inputs = vec![(
        "x",
        Tensor::from_values(Shape::new(vec![1, 3])?, &[-1.5_f32, 0.0, 2.5], g)?,
    )];
    let run = || {
        ScalarExecutor::run(
            &graph,
            &inputs,
            ExecBudget::unlimited(),
            &ScalarExecCx::new(),
        )
    };

    // The intact outcome binds: this is what the failing cases differ from.
    let intact = run()?;
    assert_eq!(intact.node_output_digests().len(), 1);
    let (res, receipt) = record_run_receipt(
        &graph,
        &inputs,
        ExecBudget::unlimited(),
        binding_context("job:binding:intact"),
        Ok(intact.clone()),
    );
    assert!(res.is_ok());
    assert_eq!(receipt.outcome, ReceiptOutcome::Ok);
    assert!(receipt.output_root.is_some() && receipt.operator_trace_digest.is_some());

    let unbindable: Vec<(&str, ExecOutcome)> = vec![
        (
            "no_node_digests",
            run()?.with_node_output_digests(Vec::new()),
        ),
        (
            "contradicting_digest",
            run()?.with_node_output_digests(vec![NodeOutputDigest {
                node_id: "relu_1".to_owned(),
                port: "y".to_owned(),
                digest: ContentDigest::sha256(b"not the relu output"),
            }]),
        ),
        (
            "other_node",
            run()?.with_node_output_digests(vec![NodeOutputDigest {
                node_id: "relu_9".to_owned(),
                port: "y".to_owned(),
                digest: intact.node_output_digests()[0].digest,
            }]),
        ),
        (
            "missing_output",
            ExecOutcome::new(
                std::collections::BTreeMap::new(),
                intact.executed_macs(),
                intact.allocated_bytes(),
                intact.nodes_executed(),
            )
            .with_node_output_digests(intact.node_output_digests().to_vec()),
        ),
    ];
    for (case, outcome) in unbindable {
        let (res, receipt) = record_run_receipt(
            &graph,
            &inputs,
            ExecBudget::unlimited(),
            binding_context("job:binding:refused"),
            Ok(outcome),
        );
        assert!(
            matches!(res, Err(ExecError::OutputBinding { .. })),
            "{case}: {res:?}"
        );
        assert_eq!(receipt.outcome, ReceiptOutcome::Error, "{case}");
        assert_eq!(
            receipt.error_id.as_deref(),
            Some(ERR_EXEC_OUTPUT_BINDING),
            "{case}"
        );
        assert_eq!(receipt.output_root, None, "{case}");
        assert_eq!(receipt.operator_trace_digest, None, "{case}");
        assert_eq!(receipt.cancel_reason, None, "{case}");
        receipt.verify(g, &receipt.compute_canonical_digest())?;
        let json = receipt.to_json_canonical();
        assert!(json.contains(r#""outcome":"error""#), "{case}");
        assert!(
            json.contains(r#""errorId":"ERR-EXEC-OUTPUT-BINDING-001""#),
            "{case}"
        );
    }
    Ok(())
}

#[test]
fn scalar_executor_receipts_bridge_losslessly_to_fss_core_schema_contract()
-> Result<(), Box<dyn Error>> {
    use fss_core::ModelExecutionReceiptV1;

    let g = test_gen();
    let graph = build_simple_relu_graph(g)?;
    let inputs = vec![(
        "x",
        Tensor::from_values(Shape::new(vec![1, 3])?, &[-1.5_f32, 0.0, 2.5], g)?,
    )];

    // 1. Live Ok execution receipt
    let intact = ScalarExecutor::run(
        &graph,
        &inputs,
        ExecBudget::unlimited(),
        &ScalarExecCx::new(),
    )?;
    let (ok_res, ok_receipt) = record_run_receipt(
        &graph,
        &inputs,
        ExecBudget::unlimited(),
        binding_context("job:bridge:ok"),
        Ok(intact),
    );
    assert!(ok_res.is_ok());

    let core_from_method = ok_receipt.to_schema_receipt()?;
    let ref_json = ok_receipt.to_json_canonical();
    let core_from_json = ModelExecutionReceiptV1::from_json(&ref_json)?;
    assert_eq!(core_from_method, core_from_json);
    assert_eq!(
        core_from_method.is_reference_only(),
        ok_receipt.is_reference_only()
    );
    assert!(!core_from_method.grants_effect_authority());

    // Wire FSSMER01 round-trip + preserved-identity check
    let wire = core_from_method.to_canonical_bytes()?;
    let core_from_wire = ModelExecutionReceiptV1::from_canonical_bytes(&wire)?;
    assert_eq!(core_from_wire, core_from_method);
    core_from_wire.verify_preserved_identity(&core_from_json)?;

    // 2. Live Error execution receipt (unbindable output)
    let bad_outcome = ExecOutcome::new(std::collections::BTreeMap::new(), 0, 0, 0);
    let (err_res, err_receipt) = record_run_receipt(
        &graph,
        &inputs,
        ExecBudget::unlimited(),
        binding_context("job:bridge:err"),
        Ok(bad_outcome),
    );
    assert!(err_res.is_err());
    let err_core = err_receipt.to_schema_receipt()?;
    let err_parsed = ModelExecutionReceiptV1::from_json(&err_receipt.to_json_canonical())?;
    assert_eq!(err_core, err_parsed);
    assert_eq!(err_core.output_root, None);
    assert!(err_core.error_id.is_some());

    Ok(())
}
