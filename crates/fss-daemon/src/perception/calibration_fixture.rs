#![forbid(unsafe_code)]
//! Tiny executable RGB package for daemon calibration admission tests.
//! This deterministic native graph is a test fixture, not a trained-model claim.

use fss_core::{CalibrationGeneration, ContentDigest, Generation, ModelGeneration, SchemaId};
use fss_model_ir::{
    AttrValue, AttributeMap, GraphNode, ModelIrGraph, OpCode, TensorPort, encode_canonical_model_ir,
};
use fss_object::{
    ModelId, ModelLicenseRecord, ModelManifestV1, ModelPackage, ModelPackageArchive,
    ModelPackageArtifact,
};
use fss_reference::ingest::rgb_detections::{HeadBoxes, HeadClasses, HeadLayout, HeadScore};
use fss_reference::ingest::rgb_package::{
    GRAPH_ARTIFACT, LICENSE_ARTIFACT, NOTICE_ARTIFACT, PackageHeadSpec, PackageSource,
    RgbPackageSpec, SPEC_ARTIFACT, WEIGHTS_ARTIFACT,
};
use fss_reference::preprocess::ResizeFilter;
use fss_tensor::{DType, Shape};

type FixtureResult<T> = Result<T, Box<dyn std::error::Error>>;

pub(super) fn build_compact_rgb_detector_fmpk() -> FixtureResult<(Vec<u8>, ContentDigest)> {
    let g = Generation(1);
    let mut flat_attr = AttributeMap::new();
    flat_attr.insert("shape".into(), AttrValue::IntList(vec![1, 48]));
    let mut out_attr = AttributeMap::new();
    out_attr.insert("shape".into(), AttrValue::IntList(vec![1, 1, 7]));

    let graph = ModelIrGraph::builder("model:test-compact-det:v1", g)
        .add_input(TensorPort::new(
            "images",
            DType::F32,
            Shape::new(vec![1, 3, 4, 4])?,
            g,
        )?)
        .add_input(TensorPort::new(
            "proj_w",
            DType::F32,
            Shape::new(vec![48, 7])?,
            g,
        )?)
        .add_input(TensorPort::new(
            "proj_b",
            DType::F32,
            Shape::new(vec![1, 7])?,
            g,
        )?)
        .add_output(TensorPort::new(
            "dets",
            DType::F32,
            Shape::new(vec![1, 1, 7])?,
            g,
        )?)
        .add_node(GraphNode::new(
            "n:flat",
            OpCode::Reshape,
            "flatten",
            vec!["images".into()],
            vec!["flat".into()],
            flat_attr,
        )?)
        .add_node(GraphNode::new(
            "n:mm",
            OpCode::MatMul,
            "proj",
            vec!["flat".into(), "proj_w".into()],
            vec!["lin".into()],
            AttributeMap::new(),
        )?)
        .add_node(GraphNode::new(
            "n:add",
            OpCode::Add,
            "bias",
            vec!["lin".into(), "proj_b".into()],
            vec!["row".into()],
            AttributeMap::new(),
        )?)
        .add_node(GraphNode::new(
            "n:out",
            OpCode::Reshape,
            "head",
            vec!["row".into()],
            vec!["dets".into()],
            out_attr,
        )?)
        .build_and_validate()?;

    let mut proj_w = vec![0.0_f32; 48 * 7];
    for row in 0..48 {
        proj_w[row * 7 + 5] = 0.002_f32;
    }
    let proj_b = [0.5_f32, 0.5, 3.5, 3.5, 0.90, 0.70, 0.15];
    let mut data = Vec::with_capacity((proj_w.len() + proj_b.len()) * 4);
    for v in &proj_w {
        data.extend_from_slice(&v.to_le_bytes());
    }
    let w_end = data.len();
    for v in &proj_b {
        data.extend_from_slice(&v.to_le_bytes());
    }
    let b_end = data.len();
    let header = format!(
        "{{\"proj_b\":{{\"dtype\":\"F32\",\"shape\":[1,7],\"data_offsets\":[{w_end},{b_end}]}},\"proj_w\":{{\"dtype\":\"F32\",\"shape\":[48,7],\"data_offsets\":[0,{w_end}]}}}}"
    );
    let mut weights_bytes = (header.len() as u64).to_le_bytes().to_vec();
    weights_bytes.extend_from_slice(header.as_bytes());
    weights_bytes.extend(data);

    let spec = RgbPackageSpec {
        image_input: "images".to_owned(),
        target: [4, 4],
        filter: ResizeFilter::Nearest,
        letterbox_pad: 114,
        masked_rgb: [0, 0, 0],
        scale_to_unit: true,
        head: PackageHeadSpec {
            output_port: "dets".to_owned(),
            layout: HeadLayout::Rows,
            boxes: HeadBoxes::PixelCorners,
            class_score: HeadScore::Probability,
            objectness: Some(HeadScore::Probability),
            classes: HeadClasses::Best,
            minimum_score_ppm: 300_000,
            nms_iou_ppm: 450_000,
            maximum_rows: 16,
            maximum_candidates: 16,
            maximum_detections: 16,
        },
        labels: vec!["person".to_owned(), "vehicle".to_owned()],
        source: PackageSource {
            upstream: "local-test-fixture".to_owned(),
            revision: "v1".to_owned(),
            source_sha256: ContentDigest::sha256(b"compact-test-detector-source"),
            producer: "fss-unit-test".to_owned(),
            opset: 17,
        },
        importer: ContentDigest::sha256(b"compact-test-detector-importer"),
    };
    let license_text = b"MIT License\nTest fixture compact RGB detector package.\n";
    let notice_text = b"Compact test detector notice.\n";
    let artifacts = vec![
        ModelPackageArtifact::new(WEIGHTS_ARTIFACT, weights_bytes)?,
        ModelPackageArtifact::new(GRAPH_ARTIFACT, encode_canonical_model_ir(&graph)?)?,
        ModelPackageArtifact::new(SPEC_ARTIFACT, spec.encode()?)?,
        ModelPackageArtifact::new(LICENSE_ARTIFACT, license_text.to_vec())?,
        ModelPackageArtifact::new(NOTICE_ARTIFACT, notice_text.to_vec())?,
    ];
    let digest_of = |name: &str| -> FixtureResult<ContentDigest> {
        artifacts
            .iter()
            .find(|a| a.name == name)
            .map(|a| a.digest)
            .ok_or_else(|| format!("missing artifact {name}").into())
    };
    let license = ModelLicenseRecord::new(
        "MIT",
        Some(ContentDigest::sha256(license_text)),
        true,
        Vec::new(),
        "test:compact-detector",
        vec![
            digest_of(GRAPH_ARTIFACT)?,
            digest_of(SPEC_ARTIFACT)?,
            digest_of(NOTICE_ARTIFACT)?,
        ],
        None,
    )?;
    let manifest = ModelManifestV1::new(
        ModelId::parse("MOD-TEST-COMPACT-DET-001")?,
        ModelGeneration::parse("model:test-compact-det:v1")?,
        digest_of(WEIGHTS_ARTIFACT)?,
        SchemaId::parse("fss.rgb_nchw_f32.1x3x4x4.unit")?,
        SchemaId::parse("fss.rgb_dets_f32.1x1x7")?,
        CalibrationGeneration::parse("cal:uncalibrated:none")?,
        license,
    )?;
    let archive = ModelPackageArchive::encode(&ModelPackage::new(manifest, artifacts)?)?;
    let digest = ContentDigest::sha256(&archive);
    Ok((archive, digest))
}
