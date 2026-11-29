#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Deterministic contract, wire (`FSSMER01`), canonical JSON v1, all-7-outcomes, batch and
//! shadowComparison coverage, every-byte wire tamper, non-canonical decode, all-15 missing
//! required fields, hostile JSON, seeded property round-trip, preserved-identity compatibility,
//! and Draft 2020-12 JSON Schema oracle test suite for `SCHEMA-MODEL-RECEIPT-001`
//! (`fss.model_execution_receipt.v1`).

use std::collections::BTreeMap;
use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, ContentDigest, ContractError,
    MAX_MODEL_RECEIPT_FEATURES, MAX_MODEL_RECEIPT_INPUT_ROOTS, MAX_MODEL_RECEIPT_JOB_ID_BYTES,
    MAX_MODEL_RECEIPT_SHADOW_METRICS, MAX_MODEL_RECEIPT_WIRE_BYTES,
    MODEL_EXECUTION_RECEIPT_FORMAT_VERSION, MODEL_EXECUTION_RECEIPT_WIRE_MAGIC,
    ModelBackendDescriptorV1, ModelBatchDescriptorV1, ModelExecutionOutcomeV1,
    ModelExecutionReceiptError, ModelExecutionReceiptV1, ModelReceiptDigest,
    ModelResourceCountersV1, ModelShadowComparisonV1, RecoveryClass, Sha256Hasher,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct SeededRng(u64);

impl SeededRng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_digest(&mut self, tag: &str) -> ModelReceiptDigest {
        let mut buf = Vec::with_capacity(tag.len() + 16);
        buf.extend_from_slice(tag.as_bytes());
        buf.extend_from_slice(&self.next_u64().to_be_bytes());
        buf.extend_from_slice(&self.next_u64().to_be_bytes());
        ModelReceiptDigest::content(ContentDigest::sha256(&buf))
    }
}

fn d(label: &str) -> ModelReceiptDigest {
    ModelReceiptDigest::content(ContentDigest::sha256(label.as_bytes()))
}

fn ok_receipt_full() -> ModelExecutionReceiptV1 {
    let mut metrics = BTreeMap::new();
    metrics.insert("cosine_similarity".to_owned(), 0.99998);
    metrics.insert("max_abs_diff".to_owned(), 0.0000125);
    metrics.insert("zero_delta".to_owned(), 0.0);

    ModelExecutionReceiptV1 {
        job_id: "job:site-north:cam-01:frame-42".to_owned(),
        input_roots: vec![d("tensor:rgb:42"), d("decode-receipt:42")],
        model_package_root: d("pkg:rfdetr:v1"),
        activation_generation: d("act:gen:v1"),
        preprocess_program: d("preprocess:resize-640"),
        postprocess_program: d("postprocess:nms-v1"),
        operator_registry_generation: d("opreg:gen:v1"),
        execution_plan_digest: d("plan:scalar:v1"),
        backend: ModelBackendDescriptorV1 {
            id: "optimized-cpu".to_owned(),
            implementation: "fss-reference optimized_executor@1".to_owned(),
            hardware: "aarch64-neon-fixed-order".to_owned(),
            feature_set: vec![
                "f32".to_owned(),
                "fixed-order".to_owned(),
                "no-fma".to_owned(),
                "input_roots:tensors=1,sources=1".to_owned(),
            ],
        },
        batch: Some(ModelBatchDescriptorV1 {
            class: Some("realtime-detect".to_owned()),
            size: Some(4),
            shape_digest: Some(d("shape:4x3x640x640")),
        }),
        numeric_policy_digest: d("numpol:ieee754-strict"),
        budget: ModelResourceCountersV1 {
            input_bytes: 4_915_200,
            output_bytes: 262_144,
            peak_bytes: 67_108_864,
            work_units: 12_000_000_000,
            wall_ns: 250_000_000,
        },
        usage: ModelResourceCountersV1 {
            input_bytes: 4_915_200,
            output_bytes: 16_384,
            peak_bytes: 33_554_432,
            work_units: 8_421_990_000,
            wall_ns: 41_250_000,
        },
        outcome: ModelExecutionOutcomeV1::Ok,
        cancel_reason: None,
        error_id: None,
        output_root: Some(d("output:detections:42")),
        operator_trace_digest: Some(d("trace:nodes:42")),
        decision_path_digest: d("decision:path:42"),
        shadow_comparison: Some(ModelShadowComparisonV1 {
            oracle_identity: Some("lab-onnx-reference-1.19".to_owned()),
            oracle_output_digest: Some(d("oracle:output:42")),
            divergence_class: Some("within_tolerance".to_owned()),
            metrics: Some(metrics),
        }),
    }
}

fn receipt_for_outcome(outcome: ModelExecutionOutcomeV1) -> ModelExecutionReceiptV1 {
    let mut r = ok_receipt_full();
    r.outcome = outcome;
    match outcome {
        ModelExecutionOutcomeV1::Ok => {}
        ModelExecutionOutcomeV1::Error => {
            r.error_id = Some("ERR-MODEL-OUTPUT-001".to_owned());
            r.output_root = None;
            r.operator_trace_digest = None;
        }
        ModelExecutionOutcomeV1::Cancelled => {
            r.cancel_reason = Some("operator_region_cancelled_at_node_7".to_owned());
            r.output_root = None;
            r.operator_trace_digest = None;
        }
        ModelExecutionOutcomeV1::Panicked => {
            r.error_id = Some("ERR-MODEL-UNAVAILABLE-001".to_owned());
            r.output_root = None;
            r.operator_trace_digest = None;
        }
        ModelExecutionOutcomeV1::Oom => {
            r.error_id = Some("ERR-MODEL-UNAVAILABLE-001".to_owned());
            r.output_root = None;
            r.operator_trace_digest = None;
        }
        ModelExecutionOutcomeV1::BudgetExhausted => {
            r.output_root = None;
            r.operator_trace_digest = None;
        }
        ModelExecutionOutcomeV1::Indeterminate => {
            r.output_root = None;
            r.operator_trace_digest = None;
        }
    }
    r
}

#[test]
fn model_execution_receipt_v1_roundtrips_all_seven_outcomes_sentinels_and_optional_blocks()
-> TestResult {
    assert_eq!(
        ModelExecutionReceiptV1::SCHEMA,
        "fss.model_execution_receipt.v1"
    );
    assert_eq!(
        ModelExecutionReceiptV1::DIGEST_DOMAIN,
        "fss.model_execution_receipt.receipt.v1"
    );

    let all_outcomes = [
        ModelExecutionOutcomeV1::Ok,
        ModelExecutionOutcomeV1::Error,
        ModelExecutionOutcomeV1::Cancelled,
        ModelExecutionOutcomeV1::Panicked,
        ModelExecutionOutcomeV1::Oom,
        ModelExecutionOutcomeV1::BudgetExhausted,
        ModelExecutionOutcomeV1::Indeterminate,
    ];

    for outcome in all_outcomes {
        let receipt = receipt_for_outcome(outcome);
        assert!(!receipt.grants_effect_authority());
        assert!(!receipt.is_reference_only());

        let wire = receipt.to_canonical_bytes()?;
        assert_eq!(&wire[..8], &MODEL_EXECUTION_RECEIPT_WIRE_MAGIC);
        let ver: [u8; 4] = wire[8..12].try_into()?;
        assert_eq!(
            u32::from_be_bytes(ver),
            MODEL_EXECUTION_RECEIPT_FORMAT_VERSION
        );
        let from_wire = ModelExecutionReceiptV1::from_canonical_bytes(&wire)?;
        assert_eq!(from_wire, receipt);
        assert_eq!(from_wire.receipt_digest()?, receipt.receipt_digest()?);

        let json_a = receipt.to_canonical_json()?;
        let json_b = receipt.to_canonical_json()?;
        assert_eq!(json_a, json_b);
        let from_json = ModelExecutionReceiptV1::from_json(&json_a)?;
        assert_eq!(from_json, receipt);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        assert_eq!(from_json.receipt_digest()?, receipt.receipt_digest()?);
    }

    // Reference-only sentinel (`fss-na:`) MUST be flagged `is_reference_only() == true`,
    // fail `ContentDigest::parse`, and round-trip losslessly across wire & JSON.
    let mut ref_only = ok_receipt_full();
    ref_only.batch = None;
    ref_only.shadow_comparison = None;
    ref_only.model_package_root =
        ModelReceiptDigest::not_applicable_sentinel("modelPackageRoot", "inline_graph");
    ref_only.activation_generation =
        ModelReceiptDigest::not_applicable_sentinel("activationGeneration", "unactivated_run");
    assert!(ref_only.is_reference_only());
    assert!(!ref_only.grants_effect_authority());
    assert!(ContentDigest::parse(ref_only.model_package_root.to_text()).is_err());

    let ref_wire = ref_only.to_canonical_bytes()?;
    assert_eq!(
        ModelExecutionReceiptV1::from_canonical_bytes(&ref_wire)?,
        ref_only
    );
    let ref_json = ref_only.to_canonical_json()?;
    assert!(!ref_json.contains("\"batch\""));
    assert!(ref_json.contains("\"shadowComparison\":null"));
    assert_eq!(ModelExecutionReceiptV1::from_json(&ref_json)?, ref_only);

    Ok(())
}

#[test]
fn model_execution_receipt_v1_rejects_every_wire_byte_tamper_and_envelope_faults() -> TestResult {
    let receipt = ok_receipt_full();
    let wire = receipt.to_canonical_bytes()?;

    // Every single byte flip in the entire FSSMER01 envelope MUST fail closed.
    for idx in 0..wire.len() {
        let mut tampered = wire.clone();
        tampered[idx] ^= 0x01;
        assert!(
            ModelExecutionReceiptV1::from_canonical_bytes(&tampered).is_err(),
            "flipping byte {idx} of {} MUST fail",
            wire.len()
        );
    }

    // Truncation, trailing byte, bad magic, unknown version, oversize.
    for cut in [0, 1, 8, 12, 16, 47, wire.len() - 1] {
        assert_eq!(
            ModelExecutionReceiptV1::from_canonical_bytes(&wire[..cut]),
            Err(ModelExecutionReceiptError::Truncated)
        );
    }
    let mut extra = wire.clone();
    extra.push(0xAA);
    assert_eq!(
        ModelExecutionReceiptV1::from_canonical_bytes(&extra),
        Err(ModelExecutionReceiptError::TrailingBytes)
    );

    let mut bad_magic = wire.clone();
    bad_magic[..8].copy_from_slice(b"BADMAGIC");
    assert_eq!(
        ModelExecutionReceiptV1::from_canonical_bytes(&bad_magic),
        Err(ModelExecutionReceiptError::BadMagic(*b"BADMAGIC"))
    );

    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        ModelExecutionReceiptV1::from_canonical_bytes(&bad_ver),
        Err(ModelExecutionReceiptError::UnsupportedVersion(2))
    );

    let huge = vec![0u8; MAX_MODEL_RECEIPT_WIRE_BYTES + 1];
    let huge_err = ModelExecutionReceiptV1::from_canonical_bytes(&huge)
        .err()
        .ok_or("oversized must fail")?;
    assert_eq!(huge_err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");
    assert_eq!(
        huge_err.recovery_class(),
        RecoveryClass::OperatorActionRequired
    );

    // Non-canonical binary decode: -0.0 metric bit pattern or unsorted metric keys MUST fail.
    let mut bad_zero = ok_receipt_full();
    if let Some(sc) = &mut bad_zero.shadow_comparison
        && let Some(m) = &mut sc.metrics
    {
        m.insert("neg_zero".to_owned(), -0.0);
    }
    // Canonical encode normalizes -0.0 -> 0.0:
    let norm_wire = bad_zero.to_canonical_bytes()?;
    let norm_rt = ModelExecutionReceiptV1::from_canonical_bytes(&norm_wire)?;
    assert_eq!(norm_rt, bad_zero);

    // Direct CanonicalDecode on raw bytes with NaN or -0.0 bits MUST reject!
    let mut raw_enc = fss_core::CanonicalEncoder::new();
    raw_enc.bool(false); // oracle_identity
    raw_enc.bool(false); // oracle_output_digest
    raw_enc.bool(false); // divergence_class
    raw_enc.bool(true); // metrics present
    raw_enc.u64(1);
    raw_enc.text("m");
    raw_enc.u64((-0.0_f64).to_bits());
    let neg_zero_bytes = raw_enc.finish();
    let mut dec = CanonicalDecoder::new(&neg_zero_bytes);
    assert_eq!(
        ModelShadowComparisonV1::decode_canonical(&mut dec),
        Err(ContractError::NonCanonicalOrdering)
    );

    let mut nan_enc = fss_core::CanonicalEncoder::new();
    nan_enc.bool(false);
    nan_enc.bool(false);
    nan_enc.bool(false);
    nan_enc.bool(true);
    nan_enc.u64(1);
    nan_enc.text("m");
    nan_enc.u64(f64::NAN.to_bits());
    let nan_bytes = nan_enc.finish();
    let mut dec2 = CanonicalDecoder::new(&nan_bytes);
    assert_eq!(
        ModelShadowComparisonV1::decode_canonical(&mut dec2),
        Err(ContractError::InvalidIdentifier)
    );

    // Direct CanonicalDecode on raw receipt with invalid outcome/output MUST reject!
    let mut bogus = ok_receipt_full();
    bogus.output_root = None; // invalid for Ok
    let raw_bogus = bogus.canonical_bytes();
    let mut dec3 = CanonicalDecoder::new(&raw_bogus);
    assert_eq!(
        ModelExecutionReceiptV1::decode_canonical(&mut dec3),
        Err(ContractError::InvalidIdentifier)
    );

    Ok(())
}

#[test]
fn model_execution_receipt_v1_enforces_preserved_identity_compatibility_rule() -> TestResult {
    let base = ok_receipt_full();
    // Identical receipt passes compatibility; shadow comparison / usage wall_ns metadata alone
    // does not violate core input/model/plan/backend/numeric/budget/outcome/output identity.
    base.verify_preserved_identity(&base)?;

    let mut replayed = base.clone();
    replayed.usage.wall_ns += 500;
    replayed.verify_preserved_identity(&base)?;

    // Mutating ANY protected identity dimension MUST fail closed with ERR-MODEL-GENERATION-001!
    type ReceiptMutator = fn(&mut ModelExecutionReceiptV1);
    let mutations: [(&str, ReceiptMutator); 14] = [
        ("job_id", |r| r.job_id = "job:other".to_owned()),
        ("input_roots", |r| r.input_roots.push(d("extra:input"))),
        ("model_package_root", |r| {
            r.model_package_root = d("pkg:other")
        }),
        ("activation_generation", |r| {
            r.activation_generation = d("act:other")
        }),
        ("preprocess_program", |r| {
            r.preprocess_program = d("pre:other")
        }),
        ("postprocess_program", |r| {
            r.postprocess_program = d("post:other")
        }),
        ("operator_registry_generation", |r| {
            r.operator_registry_generation = d("opreg:other")
        }),
        ("execution_plan_digest", |r| {
            r.execution_plan_digest = d("plan:other")
        }),
        ("backend", |r| r.backend.id = "scalar-reference".to_owned()),
        ("numeric_policy_digest", |r| {
            r.numeric_policy_digest = d("numpol:other")
        }),
        ("budget", |r| r.budget.work_units += 1),
        ("outcome_and_output", |r| {
            r.outcome = ModelExecutionOutcomeV1::BudgetExhausted;
            r.output_root = None;
        }),
        ("output_root", |r| r.output_root = Some(d("output:other"))),
        ("decision_path_digest", |r| {
            r.decision_path_digest = d("decision:other")
        }),
    ];
    for (name, mutate) in mutations {
        let mut drifted = base.clone();
        mutate(&mut drifted);
        let err = drifted
            .verify_preserved_identity(&base)
            .err()
            .ok_or(format!("drift on {name} must fail compatibility"))?;
        assert_eq!(err.error_id(), "ERR-MODEL-GENERATION-001", "{name}");
        assert_eq!(
            err.recovery_class(),
            RecoveryClass::RebaseRequired,
            "{name}"
        );
    }

    Ok(())
}

#[test]
fn model_execution_receipt_v1_rejects_every_hostile_json_and_outcome_violation() -> TestResult {
    let base = ok_receipt_full();
    let valid_json = base.to_canonical_json()?;

    // 1. Non-object / duplicate keys / rogue properties on root and nested objects.
    for raw in ["", "[]", "null", "123", "{bad"] {
        assert!(ModelExecutionReceiptV1::from_json(raw).is_err());
    }
    let dup = valid_json.replacen(
        "\"outcome\":\"ok\"",
        "\"outcome\":\"ok\",\"outcome\":\"ok\"",
        1,
    );
    assert!(ModelExecutionReceiptV1::from_json(&dup).is_err());

    for (needle, replacement) in [
        ("{", "{\"rogue\":1,"),
        ("\"backend\":{", "\"backend\":{\"rogue\":1,"),
        ("\"batch\":{", "\"batch\":{\"rogue\":1,"),
        ("\"budget\":{", "\"budget\":{\"rogue\":1,"),
        ("\"usage\":{", "\"usage\":{\"rogue\":1,"),
        (
            "\"shadowComparison\":{",
            "\"shadowComparison\":{\"rogue\":1,",
        ),
    ] {
        let tampered = valid_json.replacen(needle, replacement, 1);
        assert_ne!(tampered, valid_json);
        assert!(ModelExecutionReceiptV1::from_json(&tampered).is_err());
    }

    // 2. Schema mismatch -> typed SchemaMismatch (`ERR-SCHEMA-UNSUPPORTED-001`).
    let bad_schema = valid_json.replace(
        "fss.model_execution_receipt.v1",
        "fss.model_execution_receipt.v2",
    );
    let err = ModelExecutionReceiptV1::from_json(&bad_schema)
        .err()
        .ok_or("bad schema must fail")?;
    assert_eq!(
        err,
        ModelExecutionReceiptError::SchemaMismatch {
            expected: ModelExecutionReceiptV1::SCHEMA,
            observed: "fss.model_execution_receipt.v2".to_owned(),
        }
    );
    assert_eq!(err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");

    // 3. `batch: null` is forbidden by schema (`batch` has `type: object`, not nullable).
    let null_batch = {
        let mut r = ok_receipt_full();
        r.batch = None;
        r.to_canonical_json()?.replacen('{', "{\"batch\":null,", 1)
    };
    assert!(ModelExecutionReceiptV1::from_json(&null_batch).is_err());

    // 4. `batch.size == 0` MUST be rejected (`minimum: 1`).
    let zero_batch = valid_json.replace("\"size\":4", "\"size\":0");
    assert!(ModelExecutionReceiptV1::from_json(&zero_batch).is_err());

    // 5. Missing EACH of the 15 required root fields MUST be rejected.
    let stripped_cases = [
        "activationGeneration",
        "backend",
        "budget",
        "decisionPathDigest",
        "executionPlanDigest",
        "inputRoots",
        "jobId",
        "modelPackageRoot",
        "numericPolicyDigest",
        "operatorRegistryGeneration",
        "outcome",
        "postprocessProgram",
        "preprocessProgram",
        "schema",
        "usage",
    ];
    let parsed_root = fss_core::json_input::parse(&valid_json)?;
    let root_obj = parsed_root.object().ok_or("root object")?;
    for req_field in stripped_cases {
        let mut clone = root_obj.clone();
        assert!(clone.remove(req_field).is_some(), "missing key {req_field}");
        assert!(
            ModelExecutionReceiptV1::from_json_value(&fss_core::json_input::Value::Object(clone))
                .is_err(),
            "omitting required field '{req_field}' MUST fail"
        );
    }

    // 6. Outcome inconsistency violations (Ok without outputRoot, Ok with errorId, Error without
    //    errorId, Error with outputRoot, Cancelled without cancelReason, Panicked/Oom/Indeterminate
    //    with outputRoot).
    let mut bad = ok_receipt_full();
    bad.output_root = None;
    assert!(matches!(
        bad.validate(),
        Err(ModelExecutionReceiptError::InconsistentOutcome(_))
    ));

    let mut bad = ok_receipt_full();
    bad.error_id = Some("ERR-MODEL-OUTPUT-001".to_owned());
    assert!(matches!(
        bad.validate(),
        Err(ModelExecutionReceiptError::InconsistentOutcome(_))
    ));

    let mut bad = receipt_for_outcome(ModelExecutionOutcomeV1::Error);
    bad.error_id = None;
    assert!(matches!(
        bad.validate(),
        Err(ModelExecutionReceiptError::InconsistentOutcome(_))
    ));

    let mut bad = receipt_for_outcome(ModelExecutionOutcomeV1::Cancelled);
    bad.cancel_reason = None;
    assert!(matches!(
        bad.validate(),
        Err(ModelExecutionReceiptError::InconsistentOutcome(_))
    ));

    for non_ok in [
        ModelExecutionOutcomeV1::Error,
        ModelExecutionOutcomeV1::Cancelled,
        ModelExecutionOutcomeV1::Panicked,
        ModelExecutionOutcomeV1::Oom,
        ModelExecutionOutcomeV1::BudgetExhausted,
        ModelExecutionOutcomeV1::Indeterminate,
    ] {
        let mut r = receipt_for_outcome(non_ok);
        r.output_root = Some(d("laundered:output"));
        assert!(matches!(
            r.validate(),
            Err(ModelExecutionReceiptError::InconsistentOutcome(_))
        ));
    }

    // 7. Bounds & hostile strings: bidi override, oversize jobId, empty inputRoots, oversize
    //    featureSet, non-finite shadow metric, invalid digest.
    let mut bidi = ok_receipt_full();
    bidi.job_id = "job:\u{202E}spoof".to_owned();
    assert!(bidi.validate().is_err());

    let mut big_job = ok_receipt_full();
    big_job.job_id = "j".repeat(MAX_MODEL_RECEIPT_JOB_ID_BYTES + 1);
    assert!(big_job.validate().is_err());

    let mut empty_in = ok_receipt_full();
    empty_in.input_roots.clear();
    assert!(empty_in.validate().is_err());

    let mut too_many_in = ok_receipt_full();
    too_many_in.input_roots = vec![d("in"); MAX_MODEL_RECEIPT_INPUT_ROOTS + 1];
    assert!(too_many_in.validate().is_err());

    let mut too_many_feats = ok_receipt_full();
    too_many_feats.backend.feature_set = vec!["f".to_owned(); MAX_MODEL_RECEIPT_FEATURES + 1];
    assert!(too_many_feats.validate().is_err());

    let mut too_many_metrics = ok_receipt_full();
    let mut big_map = BTreeMap::new();
    for i in 0..=MAX_MODEL_RECEIPT_SHADOW_METRICS {
        big_map.insert(format!("m_{i}"), i as f64);
    }
    if let Some(sc) = &mut too_many_metrics.shadow_comparison {
        sc.metrics = Some(big_map);
    }
    assert!(too_many_metrics.validate().is_err());

    let inf_metric = valid_json.replace("0.99998", "1e309");
    assert!(ModelExecutionReceiptV1::from_json(&inf_metric).is_err());

    assert!(ModelReceiptDigest::parse("md5:0000").is_err());
    assert!(ModelReceiptDigest::parse("fss-na:SHORT").is_err());
    assert!(
        ModelReceiptDigest::parse(
            "sha256:UPPERCASE0000000000000000000000000000000000000000000000000000000"
        )
        .is_err()
    );

    // 8. Exact SHA-256 wire checksum mismatch detection.
    let mut bad_sum = base.to_canonical_bytes()?;
    let last = bad_sum.len() - 1;
    bad_sum[last] ^= 0xFF;
    let sum_err = ModelExecutionReceiptV1::from_canonical_bytes(&bad_sum)
        .err()
        .ok_or("checksum flip must fail")?;
    assert_eq!(sum_err, ModelExecutionReceiptError::ChecksumMismatch);
    assert_eq!(sum_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");

    // Verify independent wire checksum formula matches.
    let wire_ok = base.to_canonical_bytes()?;
    let body_end = wire_ok.len() - 32;
    let mut h = Sha256Hasher::new();
    h.update(ModelExecutionReceiptV1::SCHEMA.as_bytes());
    h.update(&[0]);
    h.update(&wire_ok[..body_end]);
    assert_eq!(&wire_ok[body_end..], &h.finalize()?);

    Ok(())
}

#[test]
fn model_execution_receipt_v1_seeded_property_roundtrip() -> TestResult {
    const SEED: u64 = 0x5CA1_E000_0030_0021;
    let mut rng = SeededRng::new(SEED);
    let outcomes = [
        ModelExecutionOutcomeV1::Ok,
        ModelExecutionOutcomeV1::Error,
        ModelExecutionOutcomeV1::Cancelled,
        ModelExecutionOutcomeV1::Panicked,
        ModelExecutionOutcomeV1::Oom,
        ModelExecutionOutcomeV1::BudgetExhausted,
        ModelExecutionOutcomeV1::Indeterminate,
    ];

    for idx in 0..28usize {
        let outcome = outcomes[idx % outcomes.len()];
        let is_ref = idx % 4 == 0;
        let mut r = ModelExecutionReceiptV1 {
            job_id: format!("job:seed:{SEED:x}:{idx}"),
            input_roots: vec![rng.next_digest("in0"), rng.next_digest("in1")],
            model_package_root: if is_ref {
                ModelReceiptDigest::not_applicable_sentinel("modelPackageRoot", "prop_inline")
            } else {
                rng.next_digest("pkg")
            },
            activation_generation: if is_ref {
                ModelReceiptDigest::not_applicable_sentinel("activationGeneration", "prop_unact")
            } else {
                rng.next_digest("act")
            },
            preprocess_program: rng.next_digest("pre"),
            postprocess_program: rng.next_digest("post"),
            operator_registry_generation: rng.next_digest("opreg"),
            execution_plan_digest: rng.next_digest("plan"),
            backend: ModelBackendDescriptorV1 {
                id: format!("backend-{}", idx % 3),
                implementation: format!("fss-exec@{}", idx % 2),
                hardware: "host-independent-scalar".to_owned(),
                feature_set: vec!["f32".to_owned(), format!("case:{idx}")],
            },
            batch: if idx % 2 == 0 {
                Some(ModelBatchDescriptorV1 {
                    class: Some("batch-class".to_owned()),
                    size: Some((idx as u64 % 8) + 1),
                    shape_digest: Some(rng.next_digest("shape")),
                })
            } else {
                None
            },
            numeric_policy_digest: rng.next_digest("numpol"),
            budget: ModelResourceCountersV1 {
                input_bytes: rng.next_u64() % 10_000_000,
                output_bytes: rng.next_u64() % 1_000_000,
                peak_bytes: rng.next_u64() % 100_000_000,
                work_units: rng.next_u64() % 1_000_000_000,
                wall_ns: rng.next_u64() % 1_000_000_000,
            },
            usage: ModelResourceCountersV1 {
                input_bytes: rng.next_u64() % 10_000_000,
                output_bytes: rng.next_u64() % 1_000_000,
                peak_bytes: rng.next_u64() % 100_000_000,
                work_units: rng.next_u64() % 1_000_000_000,
                wall_ns: rng.next_u64() % 1_000_000_000,
            },
            outcome,
            cancel_reason: (outcome == ModelExecutionOutcomeV1::Cancelled)
                .then(|| format!("cancel-stage-{idx}")),
            error_id: (outcome == ModelExecutionOutcomeV1::Error)
                .then(|| "ERR-MODEL-OUTPUT-001".to_owned()),
            output_root: (outcome == ModelExecutionOutcomeV1::Ok).then(|| rng.next_digest("out")),
            operator_trace_digest: (outcome == ModelExecutionOutcomeV1::Ok)
                .then(|| rng.next_digest("trace")),
            decision_path_digest: rng.next_digest("dpath"),
            shadow_comparison: None,
        };
        if idx % 3 == 0 {
            let mut m = BTreeMap::new();
            m.insert("l2_err".to_owned(), (idx as f64) * 0.000125);
            r.shadow_comparison = Some(ModelShadowComparisonV1 {
                oracle_identity: Some("lab-oracle-v1".to_owned()),
                oracle_output_digest: Some(rng.next_digest("oracle")),
                divergence_class: Some("exact".to_owned()),
                metrics: Some(m),
            });
        }
        assert_eq!(r.is_reference_only(), is_ref);
        let wire = r.to_canonical_bytes()?;
        let json = r.to_canonical_json()?;
        let from_wire = ModelExecutionReceiptV1::from_canonical_bytes(&wire)?;
        let from_json = ModelExecutionReceiptV1::from_json(&json)?;
        assert_eq!(from_wire, r);
        assert_eq!(from_json, r);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        assert_eq!(from_json.receipt_digest()?, r.receipt_digest()?);
    }
    Ok(())
}

#[test]
fn model_execution_receipt_v1_emitted_json_validates_against_draft_2020_12_schema_via_oracle()
-> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/model_execution_receipt.v1.json");

    let mut ref_only = ok_receipt_full();
    ref_only.batch = None;
    ref_only.shadow_comparison = None;
    ref_only.model_package_root =
        ModelReceiptDigest::not_applicable_sentinel("modelPackageRoot", "inline_graph");
    ref_only.activation_generation =
        ModelReceiptDigest::not_applicable_sentinel("activationGeneration", "unactivated_run");

    let cases = [
        ("ok_full", ok_receipt_full().to_canonical_json()?),
        ("ref_only_sentinels", ref_only.to_canonical_json()?),
        (
            "error",
            receipt_for_outcome(ModelExecutionOutcomeV1::Error).to_canonical_json()?,
        ),
        (
            "cancelled",
            receipt_for_outcome(ModelExecutionOutcomeV1::Cancelled).to_canonical_json()?,
        ),
        (
            "panicked",
            receipt_for_outcome(ModelExecutionOutcomeV1::Panicked).to_canonical_json()?,
        ),
        (
            "oom",
            receipt_for_outcome(ModelExecutionOutcomeV1::Oom).to_canonical_json()?,
        ),
        (
            "budget_exhausted",
            receipt_for_outcome(ModelExecutionOutcomeV1::BudgetExhausted).to_canonical_json()?,
        ),
        (
            "indeterminate",
            receipt_for_outcome(ModelExecutionOutcomeV1::Indeterminate).to_canonical_json()?,
        ),
    ];

    let tmp_dir =
        std::env::temp_dir().join(format!("fss-model-receipt-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir)?;
    for (name, json_text) in cases {
        let out_file = tmp_dir.join(format!("{name}.json"));
        std::fs::write(&out_file, &json_text)?;
        let output = Command::new("python3")
            .arg(&validator)
            .arg(&schema)
            .arg(&out_file)
            .output()?;
        let _ = std::fs::remove_file(&out_file);
        assert!(
            output.status.success(),
            "json_instance_validate.py failed for {name}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let _ = std::fs::remove_dir(&tmp_dir);
    Ok(())
}

#[test]
fn model_execution_receipt_v1_fresh_eyes_hardening_regressions() -> TestResult {
    // 1. outcome == Ok with a `fss-na:` sentinel as outputRoot MUST fail closed.
    let mut fake_ok = ok_receipt_full();
    fake_ok.output_root = Some(ModelReceiptDigest::not_applicable_sentinel(
        "outputRoot",
        "laundered",
    ));
    assert!(matches!(
        fake_ok.validate(),
        Err(ModelExecutionReceiptError::InconsistentOutcome(_))
    ));
    assert!(fake_ok.to_canonical_bytes().is_err());
    assert!(fake_ok.to_canonical_json().is_err());

    // 2. Preserved-identity compatibility MUST detect drift in batch, errorId, and cancelReason.
    let base = ok_receipt_full();
    let mut drifted_batch = base.clone();
    if let Some(b) = &mut drifted_batch.batch {
        b.size = Some(8);
    }
    assert_eq!(
        drifted_batch
            .verify_preserved_identity(&base)
            .err()
            .map(|e| e.error_id()),
        Some("ERR-MODEL-GENERATION-001")
    );

    let err_base = receipt_for_outcome(ModelExecutionOutcomeV1::Error);
    let mut err_drift = err_base.clone();
    err_drift.error_id = Some("ERR-MODEL-UNAVAILABLE-001".to_owned());
    assert_eq!(
        err_drift
            .verify_preserved_identity(&err_base)
            .err()
            .map(|e| e.error_id()),
        Some("ERR-MODEL-GENERATION-001")
    );

    let cancel_base = receipt_for_outcome(ModelExecutionOutcomeV1::Cancelled);
    let mut cancel_drift = cancel_base.clone();
    cancel_drift.cancel_reason = Some("different_cancellation_stage".to_owned());
    assert_eq!(
        cancel_drift
            .verify_preserved_identity(&cancel_base)
            .err()
            .map(|e| e.error_id()),
        Some("ERR-MODEL-GENERATION-001")
    );

    Ok(())
}
