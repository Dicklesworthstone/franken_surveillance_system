#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Deterministic contract, wire (`FSSMPM01`), canonical JSON v1, all-9 tensor dtypes,
//! quantization scalar encoding, every-byte wire tamper, non-canonical decode, all-15 missing
//! required root fields, unknown keys on root & all 8 nested objects, non-latest enforcement,
//! immutable package-root preservation & successor verification, seeded property round-trip,
//! and Draft 2020-12 JSON Schema oracle test suite for `SCHEMA-MODEL-PACKAGE-001`
//! (`fss.model_package_manifest.v1`).

use std::collections::BTreeMap;
use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, MAX_MODEL_PACKAGE_TENSOR_RANK, MAX_MODEL_PACKAGE_WIRE_BYTES,
    MODEL_PACKAGE_MANIFEST_FORMAT_VERSION, MODEL_PACKAGE_MANIFEST_WIRE_MAGIC, ModelPackageGraphV1,
    ModelPackageLicenseV1, ModelPackageManifestError, ModelPackageManifestV1,
    ModelPackageNumericPolicyV1, ModelPackageOperatorRegistryV1, ModelPackageQualificationV1,
    ModelPackageResourceEnvelopeV1, ModelPackageSourceV1, ModelPackageTensorV1,
    ModelQuantizationParamV1, ModelTensorDtypeV1, RecoveryClass, Sha256Hasher,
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

    fn next_digest(&mut self, tag: &str) -> ContentDigest {
        let mut buf = Vec::with_capacity(tag.len() + 16);
        buf.extend_from_slice(tag.as_bytes());
        buf.extend_from_slice(&self.next_u64().to_be_bytes());
        buf.extend_from_slice(&self.next_u64().to_be_bytes());
        ContentDigest::sha256(&buf)
    }
}

fn d(label: &str) -> ContentDigest {
    ContentDigest::sha256(label.as_bytes())
}

fn full_manifest() -> ModelPackageManifestV1 {
    let mut quant = BTreeMap::new();
    quant.insert(
        "per_channel".to_owned(),
        ModelQuantizationParamV1::Bool(true),
    );
    quant.insert(
        "scale".to_owned(),
        ModelQuantizationParamV1::Float(0.0078125),
    );
    quant.insert(
        "scheme".to_owned(),
        ModelQuantizationParamV1::Text("symmetric_int8".to_owned()),
    );
    quant.insert(
        "zero_point".to_owned(),
        ModelQuantizationParamV1::Integer(0),
    );
    quant.insert("extra_note".to_owned(), ModelQuantizationParamV1::Null);

    ModelPackageManifestV1 {
        package_root: d("pkg:root:rfdetr:v1"),
        model_id: "MOD-RFDETR-NANO-001".to_owned(),
        model_family: "rfdetr-transformer-detector".to_owned(),
        source: ModelPackageSourceV1 {
            identity: "oci://registry.local/models/rfdetr-nano".to_owned(),
            artifact_digests: vec![d("art:weights:1"), d("art:graph:2")],
            upstream_revision: Some("git:0123456789abcdef".to_owned()),
        },
        license: ModelPackageLicenseV1 {
            spdx_or_identity: "Apache-2.0".to_owned(),
            text_digest: Some(d("license:apache-2.0")),
            use_approved: true,
            restrictions: vec!["offline_inference_only".to_owned()],
        },
        preprocess_program: d("preprocess:rgb-letterbox-640"),
        postprocess_program: d("postprocess:nms-0.45"),
        operator_registry: ModelPackageOperatorRegistryV1 {
            generation: d("opreg:gen:v1"),
            required_operators: vec![
                "OP-CONV2D-001".to_owned(),
                "OP-LAYERNORM-001".to_owned(),
                "OP-MATMUL-001".to_owned(),
            ],
        },
        graph: ModelPackageGraphV1 {
            graph_digest: d("graph:ir:v1"),
            input_names: vec!["rgb_frame".to_owned()],
            output_names: vec!["boxes".to_owned(), "class_logits".to_owned()],
        },
        tensors: vec![
            ModelPackageTensorV1 {
                name: "backbone.stem.conv.weight".to_owned(),
                digest: d("tensor:stem:weight"),
                dtype: ModelTensorDtypeV1::I8,
                shape: vec![64, 3, 7, 7],
                layout: "NCHW".to_owned(),
                byte_length: 9408,
                quantization: Some(quant),
            },
            ModelPackageTensorV1 {
                name: "head.bias".to_owned(),
                digest: d("tensor:head:bias"),
                dtype: ModelTensorDtypeV1::F32,
                shape: vec![80],
                layout: "row_major".to_owned(),
                byte_length: 320,
                quantization: None,
            },
        ],
        numeric_policy: ModelPackageNumericPolicyV1 {
            rounding: "round_to_nearest_even".to_owned(),
            overflow: "saturate".to_owned(),
            nan: "canonical_qnan_fail_closed".to_owned(),
            reduction_order: "fixed_left_to_right_no_fma".to_owned(),
            quantization_generation: Some(d("quant:gen:v1")),
        },
        resource_envelope: ModelPackageResourceEnvelopeV1 {
            max_input_bytes: 4_915_200,
            max_output_bytes: 262_144,
            max_peak_bytes: 134_217_728,
            max_work_units: 25_000_000_000,
            max_wall_ns: 150_000_000,
        },
        output_schema: "fss.model_detection_output.v1".to_owned(),
        qualification: ModelPackageQualificationV1 {
            reference_vector_root: d("qual:vectors:v1"),
            operator_coverage_root: d("qual:opcov:v1"),
            quality_receipt_root: d("qual:receipt:v1"),
            known_limitations: vec!["tested_on_640x640_rgb_only".to_owned()],
        },
    }
}

#[test]
fn model_package_manifest_v1_roundtrips_wire_json_all_nine_dtypes_and_quantization() -> TestResult {
    assert_eq!(
        ModelPackageManifestV1::SCHEMA,
        "fss.model_package_manifest.v1"
    );
    assert_eq!(
        ModelPackageManifestV1::DIGEST_DOMAIN,
        "fss.model_package_manifest.record.v1"
    );

    let all_dtypes = [
        ModelTensorDtypeV1::F32,
        ModelTensorDtypeV1::F16,
        ModelTensorDtypeV1::Bf16,
        ModelTensorDtypeV1::I8,
        ModelTensorDtypeV1::U8,
        ModelTensorDtypeV1::I16,
        ModelTensorDtypeV1::I32,
        ModelTensorDtypeV1::I64,
        ModelTensorDtypeV1::Bool,
    ];

    let mut manifest = full_manifest();
    assert!(!manifest.grants_effect_authority());
    manifest.tensors = all_dtypes
        .iter()
        .enumerate()
        .map(|(i, &dt)| ModelPackageTensorV1 {
            name: format!("layer_{i}_{}", dt.as_str()),
            digest: d(&format!("tensor:{i}")),
            dtype: dt,
            shape: vec![1, 4],
            layout: "row_major".to_owned(),
            byte_length: 32,
            quantization: (i == 0).then(|| {
                let mut q = BTreeMap::new();
                q.insert("scale".to_owned(), ModelQuantizationParamV1::Float(0.25));
                q.insert("zp".to_owned(), ModelQuantizationParamV1::Integer(-12));
                q.insert("signed".to_owned(), ModelQuantizationParamV1::Bool(true));
                q.insert(
                    "mode".to_owned(),
                    ModelQuantizationParamV1::Text("affine".to_owned()),
                );
                q.insert("unused".to_owned(), ModelQuantizationParamV1::Null);
                q
            }),
        })
        .collect();

    let wire = manifest.to_canonical_bytes()?;
    assert_eq!(&wire[..8], &MODEL_PACKAGE_MANIFEST_WIRE_MAGIC);
    let ver: [u8; 4] = wire[8..12].try_into()?;
    assert_eq!(
        u32::from_be_bytes(ver),
        MODEL_PACKAGE_MANIFEST_FORMAT_VERSION
    );
    let from_wire = ModelPackageManifestV1::from_canonical_bytes(&wire)?;
    assert_eq!(from_wire, manifest);
    assert_eq!(from_wire.manifest_digest()?, manifest.manifest_digest()?);

    let json_a = manifest.to_canonical_json()?;
    let json_b = manifest.to_canonical_json()?;
    assert_eq!(json_a, json_b);
    let from_json = ModelPackageManifestV1::from_json(&json_a)?;
    assert_eq!(from_json, manifest);
    assert_eq!(from_json.to_canonical_bytes()?, wire);
    assert_eq!(from_json.manifest_digest()?, manifest.manifest_digest()?);

    Ok(())
}

#[test]
fn model_package_manifest_v1_rejects_every_wire_byte_tamper_and_non_canonical_decode() -> TestResult
{
    let manifest = full_manifest();
    let wire = manifest.to_canonical_bytes()?;

    // Every single byte flip in FSSMPM01 envelope MUST fail closed.
    for idx in 0..wire.len() {
        let mut tampered = wire.clone();
        tampered[idx] ^= 0x01;
        assert!(
            ModelPackageManifestV1::from_canonical_bytes(&tampered).is_err(),
            "flipping byte {idx} of {} MUST fail",
            wire.len()
        );
    }

    // Truncated, trailing byte, bad magic, unknown version, checksum mismatch, oversized.
    for cut in [0, 1, 8, 12, 16, 47, wire.len() - 1] {
        assert_eq!(
            ModelPackageManifestV1::from_canonical_bytes(&wire[..cut]),
            Err(ModelPackageManifestError::Truncated)
        );
    }
    let mut trailing = wire.clone();
    trailing.push(0x00);
    assert_eq!(
        ModelPackageManifestV1::from_canonical_bytes(&trailing),
        Err(ModelPackageManifestError::TrailingBytes)
    );

    let mut bad_magic = wire.clone();
    bad_magic[..8].copy_from_slice(b"BADMAGIC");
    assert_eq!(
        ModelPackageManifestV1::from_canonical_bytes(&bad_magic),
        Err(ModelPackageManifestError::BadMagic(*b"BADMAGIC"))
    );

    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&99u32.to_be_bytes());
    assert_eq!(
        ModelPackageManifestV1::from_canonical_bytes(&bad_ver),
        Err(ModelPackageManifestError::UnsupportedVersion(99))
    );

    let mut bad_sum = wire.clone();
    let last = bad_sum.len() - 1;
    bad_sum[last] ^= 0xFF;
    let sum_err = ModelPackageManifestV1::from_canonical_bytes(&bad_sum)
        .err()
        .ok_or("checksum flip must fail")?;
    assert_eq!(sum_err, ModelPackageManifestError::ChecksumMismatch);
    assert_eq!(sum_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");

    let body_end = wire.len() - 32;
    let mut h = Sha256Hasher::new();
    h.update(ModelPackageManifestV1::SCHEMA.as_bytes());
    h.update(&[0]);
    h.update(&wire[..body_end]);
    assert_eq!(&wire[body_end..], &h.finalize()?);

    let huge = vec![0u8; MAX_MODEL_PACKAGE_WIRE_BYTES + 1];
    assert_eq!(
        ModelPackageManifestV1::from_canonical_bytes(&huge)
            .err()
            .map(|e| e.error_id()),
        Some("ERR-SCHEMA-UNSUPPORTED-001")
    );

    // Direct CanonicalDecode on non-canonical -0.0 or NaN quantization float MUST reject!
    let mut enc_neg0 = CanonicalEncoder::new();
    enc_neg0.u8(3);
    enc_neg0.u64((-0.0_f64).to_bits());
    let neg0_bytes = enc_neg0.finish();
    let mut dec = CanonicalDecoder::new(&neg0_bytes);
    assert_eq!(
        ModelQuantizationParamV1::decode_canonical(&mut dec),
        Err(ContractError::NonCanonicalOrdering)
    );

    let mut enc_nan = CanonicalEncoder::new();
    enc_nan.u8(3);
    enc_nan.u64(f64::NAN.to_bits());
    let nan_bytes = enc_nan.finish();
    let mut dec2 = CanonicalDecoder::new(&nan_bytes);
    assert_eq!(
        ModelQuantizationParamV1::decode_canonical(&mut dec2),
        Err(ContractError::InvalidIdentifier)
    );

    // Direct CanonicalDecode on duplicate tensor names MUST fail!
    let mut dup_tensors = full_manifest();
    dup_tensors.tensors[1].name = dup_tensors.tensors[0].name.clone();
    let raw_dup = dup_tensors.canonical_bytes();
    let mut dec3 = CanonicalDecoder::new(&raw_dup);
    assert_eq!(
        ModelPackageManifestV1::decode_canonical(&mut dec3),
        Err(ContractError::InvalidIdentifier)
    );

    Ok(())
}

#[test]
fn model_package_manifest_v1_enforces_immutable_root_and_successor_rules() -> TestResult {
    let base = full_manifest();
    base.verify_preserved_identity(&base)?;

    // Mutating ANY bound identity while keeping the same immutable packageRoot MUST fail closed!
    type ManifestMutator = fn(&mut ModelPackageManifestV1);
    let mutations: [(&str, ManifestMutator); 12] = [
        ("package_root", |m| m.package_root = d("pkg:other")),
        ("model_id", |m| m.model_id = "MOD-OTHER-001".to_owned()),
        ("model_family", |m| {
            m.model_family = "other-family".to_owned()
        }),
        ("source", |m| {
            m.source.identity = "oci://other/repo".to_owned()
        }),
        ("license", |m| m.license.spdx_or_identity = "MIT".to_owned()),
        ("preprocess", |m| m.preprocess_program = d("pre:other")),
        ("postprocess", |m| m.postprocess_program = d("post:other")),
        ("operator_registry", |m| {
            m.operator_registry
                .required_operators
                .push("OP-SOFTMAX-001".to_owned())
        }),
        ("graph", |m| m.graph.graph_digest = d("graph:other")),
        ("tensors", |m| m.tensors[0].byte_length += 1),
        ("numeric_policy", |m| {
            m.numeric_policy.overflow = "wrap".to_owned()
        }),
        ("qualification", |m| {
            m.qualification.quality_receipt_root = d("qual:other")
        }),
    ];
    for (name, mutate) in mutations {
        let mut drifted = base.clone();
        mutate(&mut drifted);
        let err = drifted
            .verify_preserved_identity(&base)
            .err()
            .ok_or(format!("mutation '{name}' must fail preserved identity"))?;
        assert_eq!(err.error_id(), "ERR-MODEL-GENERATION-001", "{name}");
        assert_eq!(
            err.recovery_class(),
            RecoveryClass::RebaseRequired,
            "{name}"
        );
    }

    // Successor requires same modelId, strictly distinct packageRoot, and useApproved == true.
    let mut succ = base.clone();
    succ.package_root = d("pkg:root:rfdetr:v2");
    succ.verify_successor(&base)?;

    // Same packageRoot -> refused
    assert_eq!(
        base.verify_successor(&base).err().map(|e| e.error_id()),
        Some("ERR-MODEL-GENERATION-001")
    );
    // Different modelId -> refused
    let mut wrong_mod = succ.clone();
    wrong_mod.model_id = "MOD-OTHER-999".to_owned();
    assert_eq!(
        wrong_mod
            .verify_successor(&base)
            .err()
            .map(|e| e.error_id()),
        Some("ERR-MODEL-GENERATION-001")
    );
    // Unapproved license -> ERR-MODEL-PACKAGE-LICENSE-001
    let mut unapproved = succ;
    unapproved.license.use_approved = false;
    assert_eq!(
        unapproved
            .verify_successor(&base)
            .err()
            .map(|e| e.error_id()),
        Some("ERR-MODEL-PACKAGE-LICENSE-001")
    );

    Ok(())
}

#[test]
fn model_package_manifest_v1_rejects_hostile_json_latest_alias_and_missing_required_fields()
-> TestResult {
    let base = full_manifest();
    let valid_json = base.to_canonical_json()?;

    // 1. Malformed JSON, non-object, duplicate keys, schema mismatch.
    for raw in ["", "[]", "null", "42", "{bad"] {
        assert!(ModelPackageManifestV1::from_json(raw).is_err());
    }
    let dup = valid_json.replacen(
        "\"modelId\":\"MOD-RFDETR-NANO-001\"",
        "\"modelId\":\"MOD-RFDETR-NANO-001\",\"modelId\":\"MOD-RFDETR-NANO-001\"",
        1,
    );
    assert!(ModelPackageManifestV1::from_json(&dup).is_err());

    let bad_schema = valid_json.replace(
        "fss.model_package_manifest.v1",
        "fss.model_package_manifest.v2",
    );
    assert_eq!(
        ModelPackageManifestV1::from_json(&bad_schema),
        Err(ModelPackageManifestError::SchemaMismatch {
            expected: ModelPackageManifestV1::SCHEMA,
            observed: "fss.model_package_manifest.v2".to_owned(),
        })
    );

    // 2. Unknown property (`additionalProperties: false`) on root and ALL 8 strict nested objects.
    for (needle, replacement) in [
        ("{", "{\"rogue\":1,"),
        ("\"source\":{", "\"source\":{\"rogue\":1,"),
        ("\"license\":{", "\"license\":{\"rogue\":1,"),
        (
            "\"operatorRegistry\":{",
            "\"operatorRegistry\":{\"rogue\":1,",
        ),
        ("\"graph\":{", "\"graph\":{\"rogue\":1,"),
        ("\"tensors\":[{", "\"tensors\":[{\"rogue\":1,"),
        ("\"numericPolicy\":{", "\"numericPolicy\":{\"rogue\":1,"),
        (
            "\"resourceEnvelope\":{",
            "\"resourceEnvelope\":{\"rogue\":1,",
        ),
        ("\"qualification\":{", "\"qualification\":{\"rogue\":1,"),
    ] {
        let tampered = valid_json.replacen(needle, replacement, 1);
        assert_ne!(tampered, valid_json);
        assert!(ModelPackageManifestV1::from_json(&tampered).is_err());
    }

    // 3. Missing EACH of the 15 required root fields MUST be rejected.
    let required = [
        "schema",
        "packageRoot",
        "modelId",
        "modelFamily",
        "source",
        "license",
        "preprocessProgram",
        "postprocessProgram",
        "operatorRegistry",
        "graph",
        "tensors",
        "numericPolicy",
        "resourceEnvelope",
        "outputSchema",
        "qualification",
    ];
    let parsed_root = fss_core::json_input::parse(&valid_json)?;
    let root_obj = parsed_root.object().ok_or("root object")?;
    for req_key in required {
        let mut clone = root_obj.clone();
        assert!(clone.remove(req_key).is_some(), "missing {req_key}");
        assert!(
            ModelPackageManifestV1::from_json_value(&fss_core::json_input::Value::Object(clone))
                .is_err(),
            "omitting required field '{req_key}' MUST fail"
        );
    }

    // 4. Regex violations (`^MOD-[A-Z0-9-]+$`, `^OP-[A-Z0-9-]+$`), `latest` alias refusal,
    //    duplicate artifact/operator/IO/tensor entries, shape overflow, oversize rank, bidi chars.
    for bad_mod in ["mod-lower", "WRONG-001", "MOD-", "MOD-LATEST"] {
        let mut m = full_manifest();
        m.model_id = bad_mod.to_owned();
        assert!(m.validate().is_err(), "modelId '{bad_mod}' must fail");
    }

    let mut latest_rev = full_manifest();
    latest_rev.source.upstream_revision = Some("tag:latest".to_owned());
    assert_eq!(
        latest_rev.validate(),
        Err(ModelPackageManifestError::LatestAliasForbidden(
            "source.upstreamRevision".to_owned()
        ))
    );

    let mut bad_op = full_manifest();
    bad_op
        .operator_registry
        .required_operators
        .push("op-lowercase".to_owned());
    assert!(bad_op.validate().is_err());

    let mut dup_op = full_manifest();
    dup_op
        .operator_registry
        .required_operators
        .push("OP-CONV2D-001".to_owned());
    assert!(dup_op.validate().is_err());

    let mut dup_art = full_manifest();
    dup_art.source.artifact_digests.push(d("art:weights:1"));
    assert!(dup_art.validate().is_err());

    let mut dup_io = full_manifest();
    dup_io.graph.output_names.push("boxes".to_owned());
    assert!(dup_io.validate().is_err());

    let mut deep_rank = full_manifest();
    deep_rank.tensors[0].shape = vec![1; MAX_MODEL_PACKAGE_TENSOR_RANK + 1];
    assert!(deep_rank.validate().is_err());

    let mut shape_ovf = full_manifest();
    shape_ovf.tensors[0].shape = vec![u64::MAX, u64::MAX, 2];
    assert!(shape_ovf.validate().is_err());

    let mut bidi_fam = full_manifest();
    bidi_fam.model_family = "rfdetr\u{202E}spoof".to_owned();
    assert!(bidi_fam.validate().is_err());

    Ok(())
}

#[test]
fn model_package_manifest_v1_seeded_property_roundtrip() -> TestResult {
    const SEED: u64 = 0x5CA1_E000_0030_0020;
    let mut rng = SeededRng::new(SEED);
    let dtypes = [
        ModelTensorDtypeV1::F32,
        ModelTensorDtypeV1::F16,
        ModelTensorDtypeV1::Bf16,
        ModelTensorDtypeV1::I8,
        ModelTensorDtypeV1::U8,
        ModelTensorDtypeV1::I16,
        ModelTensorDtypeV1::I32,
        ModelTensorDtypeV1::I64,
        ModelTensorDtypeV1::Bool,
    ];

    for idx in 0..24usize {
        let manifest = ModelPackageManifestV1 {
            package_root: rng.next_digest("pkg"),
            model_id: format!("MOD-SEED-{idx:03}"),
            model_family: format!("family-{idx}"),
            source: ModelPackageSourceV1 {
                identity: format!("offline://bundle/{idx}"),
                artifact_digests: vec![rng.next_digest("a0"), rng.next_digest("a1")],
                upstream_revision: (idx % 2 == 0).then(|| format!("rev-{idx:04}")),
            },
            license: ModelPackageLicenseV1 {
                spdx_or_identity: if idx % 2 == 0 {
                    "Apache-2.0".to_owned()
                } else {
                    "MIT".to_owned()
                },
                text_digest: (idx % 3 == 0).then(|| rng.next_digest("lic")),
                use_approved: idx % 5 != 0,
                restrictions: if idx % 2 == 0 {
                    vec!["no_cloud_upload".to_owned()]
                } else {
                    Vec::new()
                },
            },
            preprocess_program: rng.next_digest("pre"),
            postprocess_program: rng.next_digest("post"),
            operator_registry: ModelPackageOperatorRegistryV1 {
                generation: rng.next_digest("opreg"),
                required_operators: vec![format!("OP-TEST-{idx:03}")],
            },
            graph: ModelPackageGraphV1 {
                graph_digest: rng.next_digest("graph"),
                input_names: vec!["in0".to_owned()],
                output_names: vec!["out0".to_owned()],
            },
            tensors: vec![ModelPackageTensorV1 {
                name: format!("w.{idx}"),
                digest: rng.next_digest("w"),
                dtype: dtypes[idx % dtypes.len()],
                shape: vec![1, (idx as u64) + 1],
                layout: "row_major".to_owned(),
                byte_length: ((idx as u64) + 1) * 4,
                quantization: None,
            }],
            numeric_policy: ModelPackageNumericPolicyV1 {
                rounding: "round_to_nearest_even".to_owned(),
                overflow: "saturate".to_owned(),
                nan: "canonical_qnan_fail_closed".to_owned(),
                reduction_order: "fixed_left_to_right_no_fma".to_owned(),
                quantization_generation: (idx % 2 == 0).then(|| rng.next_digest("qgen")),
            },
            resource_envelope: ModelPackageResourceEnvelopeV1 {
                max_input_bytes: rng.next_u64() % 10_000_000,
                max_output_bytes: rng.next_u64() % 1_000_000,
                max_peak_bytes: rng.next_u64() % 200_000_000,
                max_work_units: rng.next_u64() % 50_000_000_000,
                max_wall_ns: rng.next_u64() % 1_000_000_000,
            },
            output_schema: "fss.model_output.v1".to_owned(),
            qualification: ModelPackageQualificationV1 {
                reference_vector_root: rng.next_digest("refv"),
                operator_coverage_root: rng.next_digest("opcov"),
                quality_receipt_root: rng.next_digest("qual"),
                known_limitations: vec![format!("seed-{SEED:x}-case-{idx}")],
            },
        };
        let wire = manifest.to_canonical_bytes()?;
        let json = manifest.to_canonical_json()?;
        let from_wire = ModelPackageManifestV1::from_canonical_bytes(&wire)?;
        let from_json = ModelPackageManifestV1::from_json(&json)?;
        assert_eq!(from_wire, manifest);
        assert_eq!(from_json, manifest);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        assert_eq!(from_json.manifest_digest()?, manifest.manifest_digest()?);
    }
    Ok(())
}

#[test]
fn model_package_manifest_v1_emitted_json_validates_against_draft_2020_12_schema_via_oracle()
-> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/model_package_manifest.v1.json");

    let mut minimal = full_manifest();
    minimal.source.upstream_revision = None;
    minimal.license.text_digest = None;
    minimal.license.restrictions.clear();
    minimal.numeric_policy.quantization_generation = None;
    minimal.tensors.clear();
    minimal.qualification.known_limitations.clear();

    let cases = [
        ("full_quantized", full_manifest().to_canonical_json()?),
        ("minimal_nullable_fields", minimal.to_canonical_json()?),
    ];

    let tmp_dir = std::env::temp_dir().join(format!(
        "fss-model-pkg-manifest-oracle-{}",
        std::process::id()
    ));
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
fn model_package_manifest_v1_hardening_float_roundtrip_whitespace_and_decode_bounds() -> TestResult
{
    // 1. Integer-valued quantization Float(0.0), Float(-0.0), Float(1.0), and Float(1e20) MUST
    //    preserve their Float variant across canonical JSON round-trip (and canonicalize -0.0).
    let mut m = full_manifest();
    let mut q = BTreeMap::new();
    q.insert("f_zero".to_owned(), ModelQuantizationParamV1::Float(0.0));
    q.insert(
        "f_neg_zero".to_owned(),
        ModelQuantizationParamV1::Float(-0.0),
    );
    q.insert("f_one".to_owned(), ModelQuantizationParamV1::Float(1.0));
    q.insert("f_big".to_owned(), ModelQuantizationParamV1::Float(1e20));
    q.insert("i_one".to_owned(), ModelQuantizationParamV1::Integer(1));
    m.tensors[0].quantization = Some(q);

    let json = m.to_canonical_json()?;
    assert!(json.contains("\"f_zero\":0.0"));
    assert!(json.contains("\"f_neg_zero\":0.0"));
    assert!(json.contains("\"f_one\":1.0"));
    assert!(json.contains("\"i_one\":1"));
    let roundtrip = ModelPackageManifestV1::from_json(&json)?;
    assert_eq!(roundtrip, m);
    assert_eq!(roundtrip.to_canonical_bytes()?, m.to_canonical_bytes()?);

    // 2. Whitespace-only non-empty fields MUST fail validation.
    let mut ws = full_manifest();
    ws.model_family = "   ".to_owned();
    assert!(ws.validate().is_err());

    let mut ws_num = full_manifest();
    ws_num.numeric_policy.rounding = " \t ".to_owned();
    assert!(ws_num.validate().is_err());

    let mut ws_qkey = full_manifest();
    let mut bad_q = BTreeMap::new();
    bad_q.insert("   ".to_owned(), ModelQuantizationParamV1::Integer(1));
    ws_qkey.tensors[0].quantization = Some(bad_q);
    assert!(ws_qkey.validate().is_err());

    // 3. Direct CanonicalDecode on oversized numericPolicy fields MUST fail before validation.
    let mut enc = CanonicalEncoder::new();
    enc.text(&"x".repeat(200));
    enc.text("saturate");
    enc.text("canonical_qnan");
    enc.text("fixed");
    enc.bool(false);
    let raw = enc.finish();
    let mut dec = CanonicalDecoder::new(&raw);
    assert_eq!(
        ModelPackageNumericPolicyV1::decode_canonical(&mut dec),
        Err(ContractError::InvalidIdentifier)
    );

    Ok(())
}
