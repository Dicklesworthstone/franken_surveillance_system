#![forbid(unsafe_code)]
//! FSS-139 (`fss-x4a.14.10`): Deterministic scalar operator executor vertical contract for the
//! first trained detector graph (`MOD-YOLOXNANO-001`, `models/yolox-nano/yolox_nano.fmpk`).
//!
//! Proves the complete vertical contract across:
//! 1. Digest-pinned, license-verified `MOD-YOLOXNANO-001` execution through
//!    `KernelBackend::ScalarReference` against real retained JPEG media, matching the pinned
//!    ONNX Runtime laboratory oracle (`tests/fixtures/yolox_nano/conformance.txt`) and cold-reload
//!    bit-reproducibility without mutating deployment authority;
//! 2. Multi-stage first-detector subgraph (`Conv2d` -> `Silu` -> `MaxPool2d` -> `Slice` ->
//!    `Concat` -> `Reshape` -> `Sigmoid`) bit-identical parity between `ScalarExecutor::run`,
//!    reversed input-binding order, `CompiledScalarPlan` peak-memory liveness planning, and
//!    schema-valid `fss.model_execution_receipt.v1` emission;
//! 3. Fail-closed refusals on tampered packages, unsupported dtypes, shape/missing-port errors,
//!    and non-finite values (abstention never laundered into negative evidence);
//! 4. Stale-generation and incompatible-version refusals without partial outputs;
//! 5. Cooperative cancellation (`ScalarExecCx` and `ReplayCx`) and budget/memory pressure
//!    (`ImportBudget`, `ExecBudget`, `PeakExecBudget`) draining cleanly with zero leaked outputs;
//! 6. Privacy-mask pixel substitution before resize/inference, source-binding tamper refusal,
//!    and honest `absence_certifiable == false` semantics.

mod caplog_support;

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use caplog_support::Record;
use fss_codec_mjpeg::color::RgbDecodeLimits;
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget};
use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{
    BudgetVector, ContentDigest, Generation, OperationId, SensorId, StreamId, TimestampNs,
};
use fss_model_ir::{
    AttrValue, AttributeMap, GraphNode, MemoryPlanLimits, ModelIrGraph, ModelIrVersion, OpCode,
    TensorPort, compute_operator_table_digest_for_version,
};
use fss_reference::executor_activity::{
    ActivityThresholdPolicy, ExecutorAbstentionReason, ExecutorModelOutcome,
};
use fss_reference::ingest::package_detect::{
    PackageDetectLimits, PackageDetectRequest, run_package_detection,
};
use fss_reference::ingest::rgb_detections::{RgbDetectionBudget, project_rgb_detections};
use fss_reference::ingest::rgb_inference::{RgbInferenceError, RgbRunLimits, RgbSourceBinding};
use fss_reference::ingest::rgb_package::{RgbDetectorPackage, RgbPackageError};
use fss_reference::ingest::{FileIngestAdapter, FileIngestRequest};
use fss_reference::model_receipt::{
    ReceiptDigest, ReceiptOutcome, ReceiptRecordContext, execute_and_record_receipt,
};
use fss_reference::planned_scalar::{CompiledScalarPlan, PeakExecBudget, PlannedExecError};
use fss_reference::{
    ChannelTransform, ExecBudget, ExecError, KernelBackend, PreprocessProgram, ReferenceDeployment,
    ReplayCx, ScalarExecCx, ScalarExecutor,
};
use fss_tensor::{DType, F16, Shape, Tensor};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const PACKAGE_SHA256: &str =
    "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74";
const PACKAGE: &[u8] = include_bytes!("../../../models/yolox-nano/yolox_nano.fmpk");
const ORACLE_FIXTURE: &str = include_str!("fixtures/yolox_nano/conformance.txt");
const JPEG: &[u8] =
    include_bytes!("../../../tests/fixtures/media/jpeg/rgb_64x48_colorbars_420.jpg");
const BOX_TOLERANCE: u32 = 128;
const REPRO_CMD: &str = "cargo test -p fss-reference --test fss_139_scalar_detector_contract --locked --offline -- --nocapture";

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        for attempt in 0..100_u32 {
            let path = std::env::temp_dir()
                .join(format!("fss-139-{tag}-{}-{attempt}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err.into()),
            }
        }
        Err(std::io::Error::other("temp dir exhausted").into())
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn replay_cx(root: &Path, capabilities: Vec<String>) -> TestResult<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:fss-139-scalar-detector".into(),
        operation_id: OperationId::parse("operation:fss-139-scalar-detector")?,
        principal: "principal:fss-139-test".into(),
        capabilities,
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(64 * 1024 * 1024)
            .storage_operations(4096)
            .build()?,
        privacy_scope: "privacy:fss-139".into(),
        retention_scope: "retention:fss-139".into(),
        anchor_universe: ContentDigest::sha256(b"site:fss-139"),
        generation: 1,
    })?;
    authority.validate()?;
    Ok(ReplayCx::from_context_authority(
        &authority,
        root.to_path_buf(),
    )?)
}

fn load_yolox_scalar(root: &Path) -> TestResult<RgbDetectorPackage> {
    let cx = replay_cx(root, vec!["ADP-REPLAY-001".into()])?;
    let scalar = ScalarExecCx::new();
    Ok(RgbDetectorPackage::load_with_backend(
        PACKAGE,
        ContentDigest::parse(PACKAGE_SHA256)?,
        1 << 40,
        KernelBackend::ScalarReference,
        &cx,
        &scalar,
    )?)
}

fn oracle_jpeg_detections() -> TestResult<Vec<(usize, [u32; 4])>> {
    let mut in_case = false;
    let mut expected = Vec::new();
    for line in ORACLE_FIXTURE.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            ["case", name] => in_case = *name == "jpeg_colorbars",
            ["det", "300000", _row, class, _score, b @ ..] if in_case => {
                expected.push((
                    class.parse::<usize>()?,
                    [
                        b[0].parse::<u32>()?,
                        b[1].parse()?,
                        b[2].parse()?,
                        b[3].parse()?,
                    ],
                ));
            }
            _ => {}
        }
    }
    Ok(expected)
}

fn build_detector_subgraph(
    version: ModelIrVersion,
    generation: Generation,
) -> TestResult<(ModelIrGraph, Vec<(&'static str, Tensor)>)> {
    let port = |name: &str, dims: &[usize]| -> TestResult<TensorPort> {
        Ok(TensorPort::new(
            name,
            DType::F32,
            Shape::new(dims)?,
            generation,
        )?)
    };
    let list = |vals: &[i64]| AttrValue::IntList(vals.to_vec());
    let attrs = |entries: &[(&str, AttrValue)]| -> AttributeMap {
        entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect()
    };

    // Multi-stage first-detector subgraph:
    // image [1,2,4,4] -> Conv2d(k=3,p=1) -> Silu -> MaxPool2d(2x2) -> Slice(ch0/ch1) -> Concat -> Reshape -> Sigmoid
    let mut nodes = vec![
        GraphNode::new(
            "stem_conv",
            OpCode::Conv2d,
            "detector stem conv",
            vec!["image".into(), "stem_w".into(), "stem_b".into()],
            vec!["conv_out".into()],
            attrs(&[
                ("strides", list(&[1, 1])),
                ("padding", list(&[1, 1, 1, 1])),
                ("dilations", list(&[1, 1])),
                ("groups", AttrValue::Int(1)),
            ]),
        )?,
        GraphNode::new(
            "stem_act",
            if version == ModelIrVersion::V2 {
                OpCode::Silu
            } else {
                OpCode::Relu
            },
            "detector stem activation",
            vec!["conv_out".into()],
            vec!["act_out".into()],
            AttributeMap::new(),
        )?,
        GraphNode::new(
            "stage_pool",
            OpCode::MaxPool2d,
            "detector downsample pool",
            vec!["act_out".into()],
            vec!["pool_out".into()],
            attrs(&[
                ("kernel_size", list(&[2, 2])),
                ("strides", list(&[2, 2])),
                ("padding", list(&[0, 0, 0, 0])),
            ]),
        )?,
    ];
    if version == ModelIrVersion::V2 {
        nodes.push(GraphNode::new(
            "head_slice_a",
            OpCode::Slice,
            "split channel 0",
            vec!["pool_out".into()],
            vec!["ch0".into()],
            attrs(&[
                ("axes", list(&[1])),
                ("starts", list(&[0])),
                ("ends", list(&[1])),
                ("steps", list(&[1])),
            ]),
        )?);
        nodes.push(GraphNode::new(
            "head_slice_b",
            OpCode::Slice,
            "split channel 1",
            vec!["pool_out".into()],
            vec!["ch1".into()],
            attrs(&[
                ("axes", list(&[1])),
                ("starts", list(&[1])),
                ("ends", list(&[2])),
                ("steps", list(&[1])),
            ]),
        )?);
        nodes.push(GraphNode::new(
            "head_concat",
            OpCode::Concat,
            "rejoin split channels",
            vec!["ch1".into(), "ch0".into()],
            vec!["cat_out".into()],
            attrs(&[("axis", AttrValue::Int(1))]),
        )?);
        nodes.push(GraphNode::new(
            "head_flat",
            OpCode::Reshape,
            "flatten detection rows",
            vec!["cat_out".into()],
            vec!["flat_out".into()],
            attrs(&[("shape", list(&[1, 8]))]),
        )?);
    } else {
        nodes.push(GraphNode::new(
            "head_flat",
            OpCode::Reshape,
            "flatten detection rows",
            vec!["pool_out".into()],
            vec!["flat_out".into()],
            attrs(&[("shape", list(&[1, 8]))]),
        )?);
    }
    nodes.push(GraphNode::new(
        "head_scores",
        OpCode::Sigmoid,
        "objectness probabilities",
        vec!["flat_out".into()],
        vec!["scores".into()],
        AttributeMap::new(),
    )?);

    let graph = ModelIrGraph::new_validated(
        "graph:fss-139-detector-subgraph",
        version,
        generation,
        vec![
            port("image", &[1, 2, 4, 4])?,
            port("stem_w", &[2, 2, 3, 3])?,
            port("stem_b", &[2])?,
        ],
        vec![port("scores", &[1, 8])?],
        nodes,
    )?;

    let image_vals: Vec<f32> = (0..32).map(|i| (i as f32 - 15.0) * 0.0625).collect();
    let weight_vals: Vec<f32> = (0..36)
        .map(|i| if i % 2 == 0 { 0.125 } else { -0.0625 })
        .collect();
    let bias_vals = [0.25_f32, -0.125_f32];
    let inputs = vec![
        (
            "image",
            Tensor::from_values(Shape::new(vec![1, 2, 4, 4])?, &image_vals, generation)?,
        ),
        (
            "stem_w",
            Tensor::from_values(Shape::new(vec![2, 2, 3, 3])?, &weight_vals, generation)?,
        ),
        (
            "stem_b",
            Tensor::from_values(Shape::new(vec![2])?, &bias_vals, generation)?,
        ),
    ];
    Ok((graph, inputs))
}

#[test]
fn first_detector_graph_scalar_execution_matches_oracle_and_emits_honest_report() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("yolox-scalar-oracle")?;
    let deploy_root = dir.0.join("deployment");
    let media_path = dir.0.join("colorbars.jpg");
    fs::write(&media_path, JPEG)?;

    let cx = replay_cx(&deploy_root, vec!["ADP-REPLAY-001".into()])?;
    let mut deployment = ReferenceDeployment::open(&deploy_root, "site:fss-139", &cx)?;
    let ingest_req = FileIngestRequest::new(
        media_path,
        SensorId::parse("sensor:fss-139-cam")?,
        StreamId::parse("stream:fss-139-cam")?,
    )
    .with_receive_time(TimestampNs(1_000_000_000));
    let import_id = FileIngestAdapter::ingest(ingest_req, &cx, &mut deployment)?.import_identity;
    let anchor_before = deployment.current_anchor().clone();

    let scalar = ScalarExecCx::new();
    let pkg_a = load_yolox_scalar(&deploy_root)?;
    let pkg_b = load_yolox_scalar(&deploy_root)?;
    let pkg_opt = RgbDetectorPackage::load_with_backend(
        PACKAGE,
        ContentDigest::parse(PACKAGE_SHA256)?,
        1 << 40,
        KernelBackend::OptimizedCpuV1,
        &cx,
        &scalar,
    )?;

    // Kernel generation is part of model identity so scalar vs optimized evidence never silently mixes.
    assert_eq!(pkg_a.model().backend(), KernelBackend::ScalarReference);
    assert_eq!(pkg_a.model().digest(), pkg_b.model().digest());
    assert_ne!(pkg_a.model().digest(), pkg_opt.model().digest());
    assert_eq!(pkg_a.manifest().model_id().as_str(), "MOD-YOLOXNANO-001");
    assert_eq!(pkg_a.manifest().license().spdx_or_identity(), "Apache-2.0");

    let req = PackageDetectRequest {
        import_identity: import_id,
        first_segment: 0,
        segment_count: 1,
        interpretation: ComponentInterpretation::YCbCr,
        minimum_score_ppm: None,
    };
    let limits = PackageDetectLimits::default();
    let report_a = run_package_detection(&deployment, &pkg_a, &req, &limits, &cx, &scalar)?;
    let report_b = run_package_detection(&deployment, &pkg_b, &req, &limits, &cx, &scalar)?;

    // Read-only cognition: zero authority mutation and cold-reload byte-identical report digest.
    assert_eq!(*deployment.current_anchor(), anchor_before);
    assert_eq!(report_a.digest, report_b.digest);
    assert_eq!(report_a.json, report_b.json);
    for required in [
        "\"schema\":\"fss.package_detection_report.v1\"",
        "\"model_id\":\"MOD-YOLOXNANO-001\"",
        "\"model_outputs\":\"uncalibrated\"",
        "\"absence_certifiable\":false",
        "\"effects_authorized\":false",
        "\"quality_claim\":\"none\"",
        &format!("\"package_digest\":\"{PACKAGE_SHA256}\""),
    ] {
        assert!(
            report_a.json.contains(required),
            "missing required honesty field {required}"
        );
    }

    let expected = oracle_jpeg_detections()?;
    let observed: Vec<(usize, [u32; 4])> = report_a.frames[0]
        .detections
        .detections()
        .iter()
        .map(|d| (d.class_index(), d.bounds()))
        .collect();
    assert!(!expected.is_empty());
    assert_eq!(observed.len(), expected.len());
    for (cls, bounds) in &expected {
        assert!(
            observed.iter().any(|(c, b)| {
                c == cls
                    && b.iter()
                        .zip(bounds)
                        .all(|(x, y)| x.abs_diff(*y) <= BOX_TOLERANCE)
            }),
            "scalar detector missed oracle detection class={cls} bounds={bounds:?}"
        );
    }

    println!(
        "{{\"kind\":\"fss139_scalar_detector_audit\",\"scenario\":\"yolox_nano_scalar_oracle\",\"modelId\":\"MOD-YOLOXNANO-001\",\"backend\":\"scalar_reference\",\"packageDigest\":\"{PACKAGE_SHA256}\",\"modelDigest\":\"{}\",\"reportDigest\":\"{}\",\"oracleDetections\":{},\"repro\":\"{REPRO_CMD}\"}}",
        pkg_a.model().digest(),
        report_a.digest,
        observed.len()
    );
    let rec = Record::new("fss139_yolox_nano_scalar_oracle_and_cold_reload")
        .check_eq(
            "model_id",
            "MOD-YOLOXNANO-001",
            pkg_a.manifest().model_id().as_str(),
        )
        .check_eq(
            "cold_reload_digest_match",
            true,
            report_a.digest == report_b.digest,
        )
        .check_eq(
            "kernel_digest_distinct",
            true,
            pkg_a.model().digest() != pkg_opt.model().digest(),
        )
        .check_eq("oracle_detection_count", expected.len(), observed.len())
        .check_eq(
            "anchor_unchanged",
            true,
            *deployment.current_anchor() == anchor_before,
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn scalar_detector_subgraph_matches_planned_scalar_memory_plan_and_input_order_invariance()
-> TestResult {
    let start = Instant::now();
    let generation = Generation::from_u64(19);
    let (graph, inputs) = build_detector_subgraph(ModelIrVersion::V2, generation)?;
    let reversed: Vec<(&str, Tensor)> = inputs.iter().rev().cloned().collect();

    let cx = ScalarExecCx::new();
    let direct = ScalarExecutor::run(&graph, &inputs, ExecBudget::unlimited(), &cx)?;
    let reordered = ScalarExecutor::run(&graph, &reversed, ExecBudget::unlimited(), &cx)?;
    assert_eq!(direct.nodes_executed(), 8);
    assert_eq!(direct.executed_macs(), reordered.executed_macs());
    assert_eq!(
        direct.node_output_digests(),
        reordered.node_output_digests()
    );
    let direct_bits: Vec<u32> = direct
        .get_output("scores")
        .ok_or("missing scores")?
        .to_vec::<f32>()?
        .into_iter()
        .map(f32::to_bits)
        .collect();
    let reordered_bits: Vec<u32> = reordered
        .get_output("scores")
        .ok_or("missing scores")?
        .to_vec::<f32>()?
        .into_iter()
        .map(f32::to_bits)
        .collect();
    assert_eq!(direct_bits, reordered_bits);

    // Peak-memory liveness planner over the exact same detector subgraph must be bit-identical.
    let compiled = CompiledScalarPlan::compile(&graph, MemoryPlanLimits::default(), &cx)?;
    let reqs = compiled.minimum_requirements();
    let exact_budget = PeakExecBudget::new(reqs.macs, reqs.peak_bytes, reqs.scratch_bytes);
    let planned = compiled.run(&inputs, exact_budget, &cx)?;
    let planned_bits: Vec<u32> = planned
        .execution()
        .get_output("scores")
        .ok_or("missing planned scores")?
        .to_vec::<f32>()?
        .into_iter()
        .map(f32::to_bits)
        .collect();
    assert_eq!(direct_bits, planned_bits);
    assert_eq!(direct.executed_macs(), planned.execution().executed_macs());
    assert_eq!(
        direct.nodes_executed(),
        planned.execution().nodes_executed()
    );

    // Emit and verify canonical model_execution_receipt.v1 binding graph, registry, preprocess, and package root.
    let preprocess = PreprocessProgram::new(4, 4, ChannelTransform::Rgb, true);
    let pkg_root = ContentDigest::parse(PACKAGE_SHA256)?;
    let (run_res, receipt) = execute_and_record_receipt(
        &graph,
        &inputs,
        ExecBudget::unlimited(),
        &cx,
        ReceiptRecordContext {
            job_id: "job:fss-139-detector-subgraph",
            preprocess_program: Some(&preprocess),
            model_package_root: Some(pkg_root),
            virtual_clock: None,
            source_roots: &[],
            preprocess_resize: None,
        },
    );
    let _ = run_res?;
    let expected_registry = compute_operator_table_digest_for_version(ModelIrVersion::V2)?;
    assert_eq!(receipt.schema, "fss.model_execution_receipt.v1");
    assert_eq!(receipt.outcome, ReceiptOutcome::Ok);
    assert_eq!(receipt.generation, generation);
    assert_eq!(receipt.model_package_root, ReceiptDigest::Content(pkg_root));
    assert_eq!(
        receipt.operator_registry_generation,
        ReceiptDigest::Content(expected_registry)
    );
    assert!(receipt.output_root.is_some());
    assert!(receipt.operator_trace_digest.is_some());
    let receipt_digest_a = receipt.compute_canonical_digest();
    let receipt_digest_b = receipt.compute_canonical_digest();
    assert_eq!(receipt_digest_a, receipt_digest_b);

    let rec = Record::new("fss139_subgraph_planned_parity_and_receipt")
        .check_eq("nodes_executed", 8_usize, direct.nodes_executed())
        .check_eq(
            "reordered_bit_identical",
            true,
            direct_bits == reordered_bits,
        )
        .check_eq("planned_bit_identical", true, direct_bits == planned_bits)
        .check_eq(
            "receipt_schema",
            "fss.model_execution_receipt.v1",
            receipt.schema.as_str(),
        )
        .check_eq("receipt_ok", true, receipt.outcome == ReceiptOutcome::Ok);
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn malformed_tampered_package_dtype_shape_and_nonfinite_inputs_fail_closed() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("fss139-malformed")?;
    let cx = replay_cx(&dir.0, vec!["ADP-REPLAY-001".into()])?;
    let scalar = ScalarExecCx::new();

    // 1. Tampered package digest refused BEFORE archive parse; re-pinned tampered bytes also refused.
    let expected = ContentDigest::parse(PACKAGE_SHA256)?;
    let mut tampered = PACKAGE.to_vec();
    tampered[PACKAGE.len() / 2] ^= 0x80;
    let err_tampered = RgbDetectorPackage::load_with_backend(
        &tampered,
        expected,
        1 << 40,
        KernelBackend::ScalarReference,
        &cx,
        &scalar,
    )
    .err();
    let digest_mismatch_refused = matches!(
        err_tampered,
        Some(ref e @ RgbPackageError::DigestMismatch) if e.stable_id() == "ERR-MODEL-PACKAGE-DIGEST-001"
    );
    assert!(digest_mismatch_refused);
    let repinned_refused = RgbDetectorPackage::load_with_backend(
        &tampered,
        ContentDigest::sha256(&tampered),
        1 << 40,
        KernelBackend::ScalarReference,
        &cx,
        &scalar,
    )
    .is_err();
    assert!(repinned_refused);

    // 2. Unsupported dtype (F16) fails closed with typed error and Error receipt.
    let g = Generation::from_u64(5);
    let f16_graph = ModelIrGraph::new_validated(
        "graph:fss139-f16",
        ModelIrVersion::V1,
        g,
        vec![TensorPort::new(
            "x",
            DType::F16,
            Shape::new(vec![1, 2])?,
            g,
        )?],
        vec![TensorPort::new(
            "y",
            DType::F16,
            Shape::new(vec![1, 2])?,
            g,
        )?],
        vec![GraphNode::new(
            "relu_f16",
            OpCode::Relu,
            "f16 refusal",
            vec!["x".into()],
            vec!["y".into()],
            AttributeMap::new(),
        )?],
    )?;
    let f16_tensor = Tensor::from_values(
        Shape::new(vec![1, 2])?,
        &[F16::from_bits(0x3c00), F16::from_bits(0x4000)],
        g,
    )?;
    let (f16_res, f16_receipt) = execute_and_record_receipt(
        &f16_graph,
        &[("x", f16_tensor)],
        ExecBudget::unlimited(),
        &scalar,
        ReceiptRecordContext {
            job_id: "job:fss139-f16",
            preprocess_program: None,
            model_package_root: None,
            virtual_clock: None,
            source_roots: &[],
            preprocess_resize: None,
        },
    );
    let f16_refused = matches!(
        f16_res,
        Err(ExecError::UnsupportedDType {
            expected: DType::F32,
            actual: DType::F16,
            ..
        })
    );
    assert!(f16_refused);
    assert_eq!(f16_receipt.outcome, ReceiptOutcome::Error);

    // 3. Missing input port and shape mismatch fail before node execution.
    let (det_graph, det_inputs) = build_detector_subgraph(ModelIrVersion::V2, g)?;
    let missing_refused = matches!(
        ScalarExecutor::run(
            &det_graph,
            &det_inputs[..2],
            ExecBudget::unlimited(),
            &scalar
        ),
        Err(ExecError::MissingInputPort { .. })
    );
    assert!(missing_refused);
    let mut bad_shape_inputs = det_inputs.clone();
    bad_shape_inputs[2].1 = Tensor::from_values(Shape::new(vec![3])?, &[0.0_f32, 0.0, 0.0], g)?;
    let shape_refused = matches!(
        ScalarExecutor::run(
            &det_graph,
            &bad_shape_inputs,
            ExecBudget::unlimited(),
            &scalar
        ),
        Err(ExecError::ShapeMismatch { .. })
    );
    assert!(shape_refused);

    // 4. Non-finite scores produce typed Abstention, NEVER NoActivity or negative evidence.
    let policy = ActivityThresholdPolicy::reference()?;
    let nan_abstained = matches!(
        policy.classify(f32::NAN),
        ExecutorModelOutcome::Abstained {
            reason: ExecutorAbstentionReason::NonFiniteScore,
            ..
        }
    );
    let inf_abstained = matches!(
        policy.classify(f32::INFINITY),
        ExecutorModelOutcome::Abstained {
            reason: ExecutorAbstentionReason::NonFiniteScore,
            ..
        }
    );
    assert!(nan_abstained && inf_abstained);

    let rec = Record::new("fss139_malformed_tamper_dtype_shape_nonfinite")
        .check_eq("digest_mismatch_refused", true, digest_mismatch_refused)
        .check_eq("repinned_tampered_refused", true, repinned_refused)
        .check_eq(
            "f16_refused_with_error_receipt",
            true,
            f16_refused && f16_receipt.outcome == ReceiptOutcome::Error,
        )
        .check_eq(
            "missing_port_and_shape_refused",
            true,
            missing_refused && shape_refused,
        )
        .check_eq(
            "nonfinite_abstained_not_negative",
            true,
            nan_abstained && inf_abstained,
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn stale_generation_and_incompatible_version_refuse_without_partial_outputs() -> TestResult {
    let start = Instant::now();
    let expected_gen = Generation::from_u64(11);
    let stale_gen = Generation::from_u64(10);
    let (graph, mut inputs) = build_detector_subgraph(ModelIrVersion::V2, expected_gen)?;
    let cx = ScalarExecCx::new();

    // Replace one input with a stale generation tensor: both direct and planned executors must refuse.
    inputs[0].1 = Tensor::from_values(
        Shape::new(vec![1, 2, 4, 4])?,
        &vec![0.25_f32; 32],
        stale_gen,
    )?;
    let stale_direct = matches!(
        ScalarExecutor::run(&graph, &inputs, ExecBudget::unlimited(), &cx),
        Err(ExecError::GenerationMismatch {
            expected,
            actual,
            ..
        }) if expected == expected_gen && actual == stale_gen
    );
    assert!(stale_direct);

    let compiled = CompiledScalarPlan::compile(&graph, MemoryPlanLimits::default(), &cx)?;
    let reqs = compiled.minimum_requirements();
    let stale_planned = matches!(
        compiled.run(
            &inputs,
            PeakExecBudget::new(reqs.macs, reqs.peak_bytes, reqs.scratch_bytes),
            &cx
        ),
        Err(PlannedExecError::InputContract)
    );
    assert!(stale_planned);

    // Model IR V1 graph attempting to declare a V2-only op (Sqrt) and an unsupported IR version
    // (v99) both refuse cleanly without partial outputs.
    let v1_v2_op_rejected = ModelIrGraph::new_validated(
        "graph:fss139-v1-sqrt-reject",
        ModelIrVersion::V1,
        expected_gen,
        vec![TensorPort::new(
            "x",
            DType::F32,
            Shape::new(vec![1, 4])?,
            expected_gen,
        )?],
        vec![TensorPort::new(
            "y",
            DType::F32,
            Shape::new(vec![1, 4])?,
            expected_gen,
        )?],
        vec![GraphNode::new(
            "bad_sqrt",
            OpCode::Sqrt,
            "v2 op in v1 graph",
            vec!["x".into()],
            vec!["y".into()],
            AttributeMap::new(),
        )?],
    )
    .is_err();
    assert!(v1_v2_op_rejected);

    let unsupported_ver = ModelIrVersion::Unsupported(fss_model_ir::UnsupportedVersion::new(99)?);
    let unsupported_graph = ModelIrGraph::new(
        "graph:fss139-v99-reject",
        unsupported_ver,
        expected_gen,
        vec![TensorPort::new(
            "x",
            DType::F32,
            Shape::new(vec![1, 4])?,
            expected_gen,
        )?],
        vec![TensorPort::new(
            "y",
            DType::F32,
            Shape::new(vec![1, 4])?,
            expected_gen,
        )?],
        vec![GraphNode::new(
            "r0",
            OpCode::Relu,
            "relu on unsupported ir",
            vec!["x".into()],
            vec!["y".into()],
            AttributeMap::new(),
        )?],
    )?;
    let unsupported_version_rejected = matches!(
        ScalarExecutor::run(
            &unsupported_graph,
            &[(
                "x",
                Tensor::from_values(Shape::new(vec![1, 4])?, &[1.0, 2.0, 3.0, 4.0], expected_gen)?
            )],
            ExecBudget::unlimited(),
            &ScalarExecCx::new(),
        ),
        Err(ExecError::UnsupportedVersion {
            expected: 2,
            actual: 99
        })
    );
    assert!(unsupported_version_rejected);

    let rec = Record::new("fss139_stale_generation_and_version_refusal")
        .check_eq("stale_direct_refused", true, stale_direct)
        .check_eq("stale_planned_refused", true, stale_planned)
        .check_eq("v2_op_in_v1_rejected", true, v1_v2_op_rejected)
        .check_eq(
            "unsupported_version_rejected",
            true,
            unsupported_version_rejected,
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn cooperative_cancellation_and_budget_pressure_drain_cleanly_without_partial_outputs() -> TestResult
{
    let start = Instant::now();
    let dir = TempDir::new("fss139-cancel-budget")?;
    let expected = ContentDigest::parse(PACKAGE_SHA256)?;

    // 1. Cancelled ReplayCx authority refuses package load before touching archive bytes.
    let cancelled_cx = replay_cx(&dir.0, vec!["ADP-REPLAY-001".into()])?;
    cancelled_cx.request_cancellation();
    let scalar_fresh = ScalarExecCx::new();
    let authority_cancel = matches!(
        RgbDetectorPackage::load_with_backend(
            PACKAGE,
            expected,
            1 << 40,
            KernelBackend::ScalarReference,
            &cancelled_cx,
            &scalar_fresh,
        ),
        Err(RgbPackageError::Cancelled)
    );
    assert!(authority_cancel);

    // 2. ImportBudget exhaustion under pressure refuses cleanly.
    let live_cx = replay_cx(&dir.0, vec!["ADP-REPLAY-001".into()])?;
    let import_budget_refused = matches!(
        RgbDetectorPackage::load_with_backend(
            PACKAGE,
            expected,
            1,
            KernelBackend::ScalarReference,
            &live_cx,
            &scalar_fresh,
        ),
        Err(RgbPackageError::Import(_))
    );
    assert!(import_budget_refused);

    // 3. Cooperative ScalarExecCx cancellation drains cleanly and emits Cancelled receipt.
    let (graph, inputs) = build_detector_subgraph(ModelIrVersion::V2, Generation::from_u64(3))?;
    let cancelled_exec = ScalarExecCx::new();
    cancelled_exec.request_cancellation();
    let (cancel_res, cancel_receipt) = execute_and_record_receipt(
        &graph,
        &inputs,
        ExecBudget::unlimited(),
        &cancelled_exec,
        ReceiptRecordContext {
            job_id: "job:fss139-cancel",
            preprocess_program: None,
            model_package_root: Some(expected),
            virtual_clock: None,
            source_roots: &[],
            preprocess_resize: None,
        },
    );
    let cancel_drained = matches!(cancel_res, Err(ExecError::CancellationRequested { .. }))
        && cancelled_exec.is_drain_completed()
        && cancel_receipt.outcome == ReceiptOutcome::Cancelled;
    assert!(cancel_drained);

    // 4. Direct ExecBudget MAC and byte ceilings emit BudgetExhausted receipts.
    let (mac_res, mac_receipt) = execute_and_record_receipt(
        &graph,
        &inputs,
        ExecBudget::new(1, 1024 * 1024),
        &scalar_fresh,
        ReceiptRecordContext {
            job_id: "job:fss139-mac-budget",
            preprocess_program: None,
            model_package_root: Some(expected),
            virtual_clock: None,
            source_roots: &[],
            preprocess_resize: None,
        },
    );
    let mac_budget_ok = matches!(mac_res, Err(ExecError::BudgetExceeded { .. }))
        && mac_receipt.outcome == ReceiptOutcome::BudgetExhausted;
    assert!(mac_budget_ok);

    // 5. Planned peak-memory ceiling 1 byte below exact minimum requirement refuses before execution.
    let compiled = CompiledScalarPlan::compile(&graph, MemoryPlanLimits::default(), &scalar_fresh)?;
    let reqs = compiled.minimum_requirements();
    let peak_refused = matches!(
        compiled.run(
            &inputs,
            PeakExecBudget::new(
                reqs.macs,
                reqs.peak_bytes.saturating_sub(1),
                reqs.scratch_bytes
            ),
            &scalar_fresh,
        ),
        Err(PlannedExecError::BudgetExceeded { .. })
    );
    assert!(peak_refused);

    let rec = Record::new("fss139_cancellation_and_budget_pressure")
        .check_eq("authority_cancel_refused", true, authority_cancel)
        .check_eq("import_budget_refused", true, import_budget_refused)
        .check_eq("scalar_cancel_drained_and_receipted", true, cancel_drained)
        .check_eq("mac_budget_exhausted_receipted", true, mac_budget_ok)
        .check_eq("planned_peak_budget_exact_boundary", true, peak_refused);
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}

#[test]
fn privacy_mask_and_source_binding_enforce_pixel_denial_and_no_absence_laundering() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("fss139-privacy")?;
    let package = load_yolox_scalar(&dir.0)?;
    let scalar = ScalarExecCx::new();

    // Colorbars JPEG is 64x48 = 3,072 pixels. Deny ALL pixels (permission == 0).
    let denied_mask = vec![0_u8; 64 * 48];
    let jpeg_sha = ContentDigest::sha256(JPEG).bytes();
    let limits = RgbRunLimits {
        decode: RgbDecodeLimits::default(),
        preprocess: ExecBudget::new(1 << 40, 256 * 1024 * 1024),
        execution: ExecBudget::new(1 << 40, 256 * 1024 * 1024),
        maximum_output_bytes: 16 * 1024 * 1024,
    };

    // 1. Tampered permission_mask digest refuses with SourceMismatch before inference.
    let bad_mask_binding = RgbSourceBinding {
        encoded_sha256: jpeg_sha,
        exposure: [2; 32],
        camera: 7,
        clock: 1,
        capture: [10, 20],
        image_domain: [3; 32],
        calibration: [4; 32],
        permission_mask: [0xEE; 32],
    };
    let mask_tamper_refused = matches!(
        package.model().run_jpeg(
            JPEG,
            ComponentInterpretation::YCbCr,
            bad_mask_binding,
            &denied_mask,
            limits,
            &mut DecodeBudget::new(1 << 30),
            &scalar,
        ),
        Err(RgbInferenceError::SourceMismatch)
    );
    assert!(mask_tamper_refused);

    // 2. Tampered encoded_sha256 refuses with Decode(SourceMismatch) before decode.
    let mut bad_source_binding = bad_mask_binding;
    bad_source_binding.permission_mask = ContentDigest::sha256(&denied_mask).bytes();
    bad_source_binding.encoded_sha256[0] ^= 0x01;
    let source_tamper_refused = matches!(
        package.model().run_jpeg(
            JPEG,
            ComponentInterpretation::YCbCr,
            bad_source_binding,
            &denied_mask,
            limits,
            &mut DecodeBudget::new(1 << 30),
            &scalar,
        ),
        Err(RgbInferenceError::Decode(
            fss_codec_mjpeg::DecodeError::SourceMismatch
        ))
    );
    assert!(source_tamper_refused);

    // 3. Valid full-denied privacy mask substitutes masked_rgb BEFORE resize/inference and
    //    yields zero detections touching any masked pixel.
    let valid_denied_binding = RgbSourceBinding {
        encoded_sha256: jpeg_sha,
        exposure: [2; 32],
        camera: 7,
        clock: 1,
        capture: [10, 20],
        image_domain: [3; 32],
        calibration: [4; 32],
        permission_mask: ContentDigest::sha256(&denied_mask).bytes(),
    };
    let inference = package.model().run_jpeg(
        JPEG,
        ComponentInterpretation::YCbCr,
        valid_denied_binding,
        &denied_mask,
        limits,
        &mut DecodeBudget::new(1 << 30),
        &scalar,
    )?;
    let detections = project_rgb_detections(
        &inference,
        package.contract(),
        &denied_mask,
        &mut RgbDetectionBudget::new(1 << 40, 1 << 30),
        &scalar,
    )?;
    assert_eq!(detections.detections().len(), 0);

    let rec = Record::new("fss139_privacy_mask_and_source_binding")
        .check_eq("mask_tamper_refused", true, mask_tamper_refused)
        .check_eq("source_tamper_refused", true, source_tamper_refused)
        .check_eq(
            "masked_frame_zero_detections",
            0_usize,
            detections.detections().len(),
        );
    assert!(rec.emit_checked(start.elapsed().as_millis(), true));
    Ok(())
}
