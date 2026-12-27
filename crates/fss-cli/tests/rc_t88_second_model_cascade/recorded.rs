#![forbid(unsafe_code)]
//! RC-T88. Independent scalar reconstruction of a real, retained detector
//! proposal. Never use the review producer's crop sampler or its preprocessing.

use super::{TestResult, load_committed_squeezenet, now_ns, repo_root};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use fss_codec_mjpeg::ComponentInterpretation;
use fss_core::json_input::{Value, parse};
use fss_core::{
    BudgetVector, ContentDigest, ContextAuthority, Generation, OperationId, RootAuthoritySpec,
};
use fss_reference::ingest::recorded_decode::h264::{RecordedH264Request, decode_h264_range};
use fss_reference::retained_source::{
    ImmutableRetainedReadLimits, ImmutableRetainedSource, RetainedSource,
};
use fss_reference::{ADP_REPLAY_ROW_ID, ExecBudget, ReplayCx, ScalarExecCx};
use fss_tensor::{Shape, Tensor};

const SITE: &str = "site:juniper-house";
const MOVIE: &str = "sha256:46d6ff6b1c9459e062722f975d80d69515cd35ee8f0dffe4a32ea5129372587d";
const YOLO: &str = "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74";
const SQUEEZE: &str = "sha256:3ed8f0e807686df4f88895be2c910c0abf4f5ad0438648ac35adb4efc439fe16";

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn field<'a>(record: &'a Value, key: &str) -> TestResult<&'a Value> {
    Ok(record
        .object()
        .and_then(|o| o.get(key))
        .ok_or_else(|| format!("missing {key}"))?)
}

fn single<'a>(record: &'a Value, key: &str) -> TestResult<&'a Value> {
    let [only] = field(record, key)?.array().ok_or("expected array")? else {
        return Err(format!("expected one {key} item").into());
    };
    Ok(only)
}

fn require_digest(record: &Value, key: &str, digest: ContentDigest) -> TestResult {
    assert_eq!(
        field(record, key)?.text(),
        Some(digest.to_text().as_str()),
        "{key}"
    );
    Ok(())
}

fn run(args: &[&str]) -> TestResult<Value> {
    let reply = Command::new(env!("CARGO_BIN_EXE_fss"))
        .current_dir(repo_root()?)
        .args(args)
        .output()?;
    assert!(
        reply.status.success(),
        "{:?}",
        String::from_utf8_lossy(&reply.stderr)
    );
    Ok(parse(std::str::from_utf8(&reply.stdout)?)?)
}

fn source_frame(
    root: &Path,
    id: ContentDigest,
    parent: &Value,
    frame: &Value,
) -> TestResult<Vec<u8>> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:t88".into(),
        operation_id: OperationId::parse("operation:t88")?,
        principal: "agent:t88".into(),
        capabilities: vec![ADP_REPLAY_ROW_ID.into()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(1 << 30)
            .storage_operations(100_000)
            .build()?,
        privacy_scope: "private:property".into(),
        retention_scope: "retention:existing-deployment-policy".into(),
        anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
        generation: 1,
    })?;
    let cx = ReplayCx::from_context_authority_read_only(&authority, root.to_path_buf())?;
    let source = ImmutableRetainedSource::open(
        root,
        ImmutableRetainedReadLimits {
            snapshot: Default::default(),
            max_read_bytes: 1 << 30,
            max_read_objects: 100_000,
        },
        &cx,
    )?;
    assert_eq!(source.site_lineage(), SITE);
    let mut frames = decode_h264_range(
        &source,
        RecordedH264Request {
            import_identity: id,
            first_segment: 0,
            segment_count: 1,
            interpretation: ComponentInterpretation::YCbCr,
            read_limits: Default::default(),
            decoder_limits: Default::default(),
        },
        &cx,
    )?;
    assert_eq!(frames.len(), 1);
    let decoded = frames.pop().ok_or("empty source")?;
    assert_eq!(decoded.dimensions(), [640, 360]);
    require_digest(frame, "capsule_digest", decoded.capsule_digest())?;
    require_digest(parent, "import_root", decoded.receipt().import_root())?;
    let pixels = decoded.to_rgb()?;
    source.revalidate_snapshot_metadata()?;
    source.revalidate()?;
    Ok(pixels)
}

// Direct rational interpolation of endpoints, independent of the production
// sampler's incremental floor. Use the frozen source-plane proposal.
fn input_from_rgb(pixels: &[u8]) -> TestResult<(ContentDigest, Tensor)> {
    let at = |pixel: usize, low: usize, high: usize| {
        let right = 2 * pixel + 1;
        ((448 - right) * low + right * high) / (448 * 256)
    };
    let mut crop = Vec::with_capacity(224 * 224 * 3);
    for y in 0..224 {
        for x in 0..224 {
            let pixel = 640 * at(y, 38_585, 52_515) + at(x, 109_001, 114_339);
            crop.extend_from_slice(&pixels[pixel * 3..pixel * 3 + 3]);
        }
    }
    let mut channel_major = Vec::with_capacity(crop.len());
    for (channel, mean, std) in [
        (0, 0.485_f32, 0.229_f32),
        (1, 0.456, 0.224),
        (2, 0.406, 0.225),
    ] {
        channel_major.extend(
            crop.as_chunks::<3>()
                .0
                .iter()
                .map(|rgb| (f32::from(rgb[channel]) / 255.0 - mean) / std),
        );
    }
    let tensor = Tensor::from_values(Shape::new([1, 3, 224, 224])?, &channel_major, Generation(1))?;
    Ok((ContentDigest::sha256(&crop), tensor))
}

#[test]
fn retained_proposal_matches_independent_crop_and_all_scalar_logits() -> TestResult {
    let temp = std::env::temp_dir().join(format!("rc-t88-{}-{}", std::process::id(), now_ns()));
    fs::create_dir(&temp)?;
    let owned = Fixture(temp);
    let root = owned.0.canonicalize()?.join("site");
    let path = root.to_str().ok_or("non-UTF8 fixture path")?;
    let imported = run(&[
        "media",
        "import",
        "--root",
        path,
        "--site",
        SITE,
        "--input",
        "website/public/watch/night-digest/after-hours.mp4",
        "--sensor",
        "sensor:porch",
        "--stream",
        "stream:after-hours",
        "--media-format",
        "mp4avc",
        "--receive-time-ns",
        "110000000000",
        "--capture-start-ns",
        "100000000000",
        "--capture-uncertainty-ns",
        "1000000",
        "--assumed-fps",
        "8",
        "--json",
    ])?;
    assert_eq!(field(&imported, "input_sha256")?.text(), Some(MOVIE));
    let import = field(&imported, "import_identity")?
        .text()
        .ok_or("missing import id")?;
    let report = run(&[
        "infer",
        "package-detect",
        "--root",
        path,
        "--site",
        SITE,
        "--import-id",
        import,
        "--first-segment",
        "0",
        "--frames",
        "1",
        "--interpretation",
        "ycbcr",
        "--threads",
        "2",
        "--package",
        "models/yolox-nano/yolox_nano.fmpk",
        "--package-digest",
        YOLO,
        "--review-package",
        "models/squeezenet11-verifier/squeezenet11_verifier_v1.fmpk",
        "--review-package-digest",
        SQUEEZE,
        "--max-review-crops",
        "1",
    ])?;
    let parent = field(&report, "detector")?;
    let frame = single(parent, "frames")?;
    let proposal = single(frame, "detections")?;
    let row = single(&report, "reviews")?;
    assert_eq!(field(parent, "source_import")?.text(), Some(import));
    assert_eq!(field(frame, "segment")?.integer(), Some(0));
    assert_eq!(field(row, "row")?.integer(), Some(1283));
    assert_eq!(field(row, "class_index")?.integer(), Some(0));
    assert_eq!(
        field(row, "bounds_subpixel")?,
        &parse("[109001,38585,114339,52515]")?
    );
    for key in ["row", "class_index", "bounds_subpixel"] {
        assert_eq!(field(row, key)?, field(proposal, key)?);
    }
    for key in ["segment", "inference_identity"] {
        assert_eq!(field(row, key)?, field(frame, key)?);
    }
    let rgb = source_frame(&root, ContentDigest::parse(import)?, &report, frame)?;
    require_digest(row, "masked_rgb_digest", ContentDigest::sha256(&rgb))?;
    let (crop, input) = input_from_rgb(&rgb)?;
    require_digest(row, "crop_digest", crop)?;
    require_digest(row, "input_digest", input.content_digest()?)?;

    let cx = ScalarExecCx::new();
    let (bytes, model) = load_committed_squeezenet(&cx)?;
    assert_eq!(ContentDigest::sha256(&bytes).to_text(), SQUEEZE);
    let proof = field(&report, "verifier")?;
    require_digest(proof, "graph_digest", model.graph_digest())?;
    require_digest(proof, "license_decision", model.license().decision_digest())?;
    require_digest(
        proof,
        "manifest_digest",
        model.manifest().manifest_digest()?,
    )?;
    let scalar = model.predict_scalar(&input, ExecBudget::new(8_000_000_000, 256 << 20), &cx)?;
    let logits = Tensor::from_values(
        Shape::new([1, 1000])?,
        &scalar.logits,
        model.graph().generation(),
    )?;
    require_digest(row, "output_digest", logits.content_digest()?)?;
    assert_eq!(
        field(row, "imagenet_index")?.integer(),
        Some(scalar.top5[0].0 as i128)
    );
    assert_eq!(
        field(row, "logit_f32_bits")?.text(),
        Some(format!("{:08x}", scalar.top5[0].1.to_bits()).as_str())
    );
    assert_eq!(field(row, "decision")?.text(), Some("abstain"));
    for key in ["effects_authorized", "absence_certifiable", "corroborated"] {
        assert_eq!(field(&report, key)?.boolean(), Some(false));
    }
    Ok(())
}
