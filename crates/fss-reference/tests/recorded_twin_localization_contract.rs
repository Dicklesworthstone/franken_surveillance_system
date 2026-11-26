#![forbid(unsafe_code)]
//! Retained source/privacy -> native pixels -> actual twin poses, including native raw differential.

mod caplog_support;
#[path = "recorded_twin_localization/features.rs"]
mod feature_contract;
#[path = "recorded_twin_localization/retained.rs"]
mod retained_contract;
#[path = "../../fss-twin/tests/common/mod.rs"]
mod twin_fixture;

use caplog_support::Record;
use fss_core::{
    BudgetVector, ContentDigest, ContextAuthority, OperationId, RootAuthoritySpec, SensorId,
    StreamId, TimestampNs,
};
use fss_geometry::{GeometryError, PinholeIntrinsics, PoseSolverOptions, WorkBudget};
use fss_reference::ingest::privacy_mask::{PrivacyMaskPolicy, declare_mask, preview_mask};
use fss_reference::ingest::recorded_decode::h264::{
    DecoderLimits, RecordedH264Range, RecordedH264Request,
};
use fss_reference::ingest::recorded_decode::h265::{
    DecoderLimits as H265Limits, RecordedH265Range, RecordedH265Request,
};
use fss_reference::ingest::recorded_decode::video_budget::RecordedVideoDecodeBudget;
use fss_reference::ingest::recorded_decode::{
    ComponentInterpretation, DecodeBudget, DecodeLimits, RecordedDecodeError,
    RecordedDecodeRequest, RecordedFrame, retained_source_capsule,
};
use fss_reference::ingest::twin_localization::*;
use fss_reference::ingest::{
    FileFormatHint, FileIngestAdapter, FileIngestRequest, RetainedFileImport, RetainedReadLimits,
};
use fss_reference::{ReferenceDeployment, ReplayCx};
use fss_twin::PropertyTwin;
use fss_twin::localization::native::*;
use fss_twin::localization::*;
use fss_twin::rectification::*;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Instant;

const RAW_RECTIFIED_SHA256: &str =
    "7e31c6e153dded00386436ef3b1bdc98dba5a8dd9049c3fb65bb6ce68bd20e98";

fn hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn outcome_tag(outcome: &LocalizationOutcome) -> &'static str {
    match outcome {
        LocalizationOutcome::Candidates(_) => "candidates",
        LocalizationOutcome::InsufficientMatches => "insufficient_matches",
        LocalizationOutcome::GeometricFailure(_) => "geometric_failure",
    }
}

fn lcg_texture_96x96() -> Vec<u8> {
    let mut state = 1973_u32;
    (0..96 * 96)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            20 + ((state >> 16) % 180) as u8
        })
        .collect()
}

fn rotate_96x96_cw(pixels: &[u8]) -> Vec<u8> {
    let mut output = vec![0u8; pixels.len()];
    for y in 0..96 {
        for x in 0..96 {
            output[x * 96 + 95 - y] = pixels[y * 96 + x];
        }
    }
    output
}

fn pose_within_tolerance(
    result: &ImageLocalization,
    expected_rotation: [[f64; 3]; 3],
    max_center_err: f64,
    max_rot_err: f64,
    max_rms_px: f64,
) -> (bool, usize, f64, f64, f64) {
    let LocalizationOutcome::Candidates(search) = &result.localization.outcome else {
        return (false, 0, f64::NAN, f64::NAN, f64::NAN);
    };
    let count = search.candidates().len();
    if count != 1 {
        return (false, count, f64::NAN, f64::NAN, f64::NAN);
    }
    let c = &search.candidates()[0];
    let rms = c.rms_px();
    let center = c.pose().center();
    let rotation = c.pose().rotation();
    let all_finite = rms.is_finite()
        && center.iter().all(|v| v.is_finite())
        && rotation.iter().flatten().all(|v| v.is_finite());
    if !all_finite {
        return (false, count, f64::NAN, f64::NAN, rms);
    }
    let max_center = center.iter().fold(0.0_f64, |acc, v| acc.max(v.abs()));
    let max_rot = rotation
        .iter()
        .flatten()
        .zip(expected_rotation.iter().flatten())
        .fold(0.0_f64, |acc, (a, b)| acc.max((a - b).abs()));
    let ok = rms <= max_rms_px && max_center < max_center_err && max_rot < max_rot_err;
    (ok, count, max_center, max_rot, rms)
}

type Test<T = ()> = Result<T, Box<dyn Error>>;
const JPEG: &[u8] = include_bytes!("../../../tests/fixtures/media/jpeg/brown_luma_q100.jpg");
const QFIX: &[u8] = include_bytes!("../../../tests/fixtures/media/jpeg/brown_luma_qfix.jpg");
const RAW: &[u8] = include_bytes!("../../fss-twin/tests/fixtures/brown_luma_96x96.gray");
const AVC: &[u8] = include_bytes!("../../fss-packet/tests/fixtures/avc/high_cropped.264");
const BASELINE: &[u8] = include_bytes!("../../fss-packet/tests/fixtures/avc/baseline.264");
const UNSUPPORTED_AVC: &[u8] =
    include_bytes!("../../fss-codec-h264/tests/fixtures/decode/unsupported_high422.h264");
const HEVC: &[u8] =
    include_bytes!("../../fss-codec-h265/tests/fixtures/decode/f_qcif_default.h265");
const SITE: &str = "site:retained-localization";

struct Scratch(PathBuf);
impl Scratch {
    fn new(tag: &str) -> Test<Self> {
        for n in 0..100 {
            let p = std::env::temp_dir().join(format!(
                "fss-retained-localize-{tag}-{}-{n}",
                std::process::id()
            ));
            match fs::create_dir(&p) {
                Ok(()) => return Ok(Self(p)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err("scratch directory capacity".into())
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn context(root: &Path) -> Test<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:retained-localize".into(),
        operation_id: OperationId::parse("operation:retained-localize")?,
        principal: "principal:retained-localize".into(),
        capabilities: vec!["ADP-REPLAY-001".into()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(512 * 1024 * 1024)
            .storage_operations(65536)
            .build()?,
        privacy_scope: "privacy:test".into(),
        retention_scope: "retention:test".into(),
        anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
        generation: 1,
    })?;
    Ok(ReplayCx::from_context_authority(
        &authority,
        root.to_path_buf(),
    )?)
}
struct Imported {
    cx: ReplayCx,
    deployment: ReferenceDeployment,
    identity: ContentDigest,
    count: usize,
    directory: Scratch,
}
fn import(tag: &str, bytes: &[u8], format: Option<FileFormatHint>) -> Test<Imported> {
    let directory = Scratch::new(tag)?;
    let root = directory.0.join("deployment");
    let path = directory.0.join("original.media");
    fs::write(&path, bytes)?;
    let cx = context(&root)?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &cx)?;
    let mut request = FileIngestRequest::new(
        path.clone(),
        SensorId::parse("sensor:retained-localize")?,
        StreamId::parse("stream:retained-localize")?,
    )
    .with_receive_time(TimestampNs(1_000_000_000));
    request.format_hint = format;
    let receipt = FileIngestAdapter::ingest(request, &cx, &mut deployment)?;
    fs::remove_file(path)?;
    Ok(Imported {
        cx,
        deployment,
        identity: receipt.import_identity,
        count: receipt.manifest.segment_spans.len(),
        directory,
    })
}
fn jpeg(identity: ContentDigest) -> RecordedLocalizationSource {
    RecordedLocalizationSource::Jpeg(RecordedDecodeRequest {
        import_identity: identity,
        segment_index: 0,
        interpretation: ComponentInterpretation::Grayscale,
        read_limits: RetainedReadLimits::default(),
        decode_limits: DecodeLimits::default(),
    })
}
fn options() -> ImageLocalizationOptions {
    ImageLocalizationOptions {
        extraction: ExtractionOptions {
            maximum_features: 200,
            ..ExtractionOptions::default()
        },
        matching: MatchOptions::default(),
        solving: PoseSolverOptions {
            ransac_trials: 0,
            ..PoseSolverOptions::default()
        },
    }
}
fn setup(exposure: [u8; 32]) -> Test<(PropertyTwin, LocalizationAtlas, RectificationSpec)> {
    let mut budget = WorkBudget::new(2_000_000_000);
    let twin = twin_fixture::twin(&[0.0], None)?;
    let pixels = lcg_texture_96x96();
    let allowed = vec![1; pixels.len()];
    let gray = GrayImage::new(
        ImageIdentity {
            exposure,
            pixels: ContentDigest::sha256(&pixels).bytes(),
            image_domain: [9; 32],
            dimensions: [96, 96],
        },
        &pixels,
        &allowed,
        &mut budget,
    )?;
    let frame = extract_gray(&gray, options().extraction, &mut budget)?.frame;
    let mut landmarks = Vec::new();
    let mut bindings = Vec::new();
    for (i, point) in frame.features().iter().enumerate() {
        let depth = 6.0 + (i % 7) as f64 * 0.5;
        landmarks.push(AtlasLandmark {
            id: i as u64 + 1,
            physical_group: i as u64 + 1,
            feature: 0,
            world: [
                (point.pixel[0] - 48.0) * depth / 80.0,
                (point.pixel[1] - 48.0) * depth / 80.0,
                depth,
            ],
            evidence: [8; 32],
            error: None,
        });
        bindings.push(AtlasBinding {
            landmark: i as u64 + 1,
            reference: 1,
            image_feature: point.id,
        });
    }
    let atlas = LocalizationAtlas::new(
        &twin,
        landmarks,
        vec![AtlasReference { id: 1, frame }],
        bindings,
        &mut budget,
    )?;
    let camera = PinholeIntrinsics::new(96, 96, 80.0, 80.0, 48.0, 48.0)?;
    Ok((
        twin,
        atlas,
        RectificationSpec {
            source: camera,
            target: camera,
            distortion: LensDistortion::BrownConrady {
                radial: [-0.1, 0.001, 0.0001],
                tangential: [0.001, -0.001],
            },
            maximum_radius: 1.0,
            source_domain: [3; 32],
            calibration: [4; 32],
            range: LumaRange::Full,
        },
    ))
}
fn localize(
    imported: &mut Imported,
    source: &RecordedLocalizationSource,
    twin: &PropertyTwin,
    atlas: &LocalizationAtlas,
    image: RecordedImageMode,
) -> Test<RecordedLocalization> {
    Ok(localize_recorded_frame(
        &mut imported.deployment,
        source,
        RecordedLocalizationPlan {
            twin,
            atlas,
            image,
            options: options(),
        },
        &mut DecodeBudget::new(1_000_000_000),
        &mut RecordedVideoDecodeBudget::new(1_000_000_000),
        &mut WorkBudget::new(2_000_000_000),
        &imported.cx,
    )?)
}
fn accurate_candidates(result: &ImageLocalization, maximum_center_error: f64) -> Test {
    let LocalizationOutcome::Candidates(search) = &result.localization.outcome else {
        return Err(format!(
            "expected an admitted pose, got {:?}",
            result.localization.outcome
        )
        .into());
    };
    assert_eq!(search.candidates().len(), 1);
    let c = &search.candidates()[0];
    assert!(c.rms_px() <= 0.5, "RMS {}", c.rms_px());
    for n in c.pose().center() {
        assert!(
            n.abs() < maximum_center_error,
            "center {:?}",
            c.pose().center()
        );
    }
    for (row, expected) in
        c.pose()
            .rotation()
            .into_iter()
            .zip([[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]])
    {
        for (a, b) in row.into_iter().zip(expected) {
            assert!((a - b).abs() < 0.02);
        }
    }
    Ok(())
}

#[test]
fn retained_q100_jpeg_localizes_against_the_raw_oracle_and_replays_after_cold_open() -> Test {
    let t0 = Instant::now();
    let mut imported = import("jpeg-cold", JPEG, None)?;
    let (twin, atlas, spec) = setup([1; 32])?;
    let source = jpeg(imported.identity);
    let result = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Raw(spec),
    )?;
    let identity_rot = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
    let (pose_ok, cand_count, max_center, max_rot, rms) =
        pose_within_tolerance(result.result(), identity_rot, 0.05, 0.02, 0.5);
    let RecordedLocalizationSource::Jpeg(request) = &source else {
        return Err("JPEG source".into());
    };
    let frame = RecordedFrame::open(&imported.deployment, request, &imported.cx)?;
    let len_match = frame.pixels().len() == RAW.len() && !RAW.is_empty();
    let errors: Vec<f64> = frame
        .pixels()
        .iter()
        .zip(RAW)
        .map(|(a, b)| f64::from(a.abs_diff(*b)))
        .collect();
    let max_diff_ok = len_match && errors.iter().all(|v| *v <= 2.0);
    let mse = if len_match {
        errors.iter().map(|v| v * v).sum::<f64>() / errors.len() as f64
    } else {
        f64::NAN
    };
    let psnr = 10.0 * (255.0_f64.powi(2) / mse).log10();
    let psnr_ok = len_match && !psnr.is_nan() && psnr >= 55.0;

    let mut budget = WorkBudget::new(2_000_000_000);
    let allowed = vec![1; RAW.len()];
    let raw = RawGrayFrame::new(
        RawFrameIdentity {
            exposure: result.source().exposure.bytes(),
            storage: ContentDigest::sha256(RAW).bytes(),
            allowed_mask: ContentDigest::sha256(&allowed).bytes(),
            image_domain: spec.source_domain,
            calibration: spec.calibration,
            dimensions: [96, 96],
            row_stride: 96,
            range: LumaRange::Full,
        },
        RAW,
        &allowed,
        &mut budget,
    )?;
    let plan = RectificationPlan::compile(spec, &mut budget)?;
    let oracle = localize_raw_frame(&atlas, &twin, &plan, &raw, options(), &mut budget)?;
    let raw_rectified_hex = hex32(&oracle.rectification.output.pixels);
    let raw_rectified_ok = raw_rectified_hex == RAW_RECTIFIED_SHA256;
    let (oracle_ok, _, _, _, _) =
        pose_within_tolerance(&oracle.result, identity_rot, 0.0001, 0.02, 0.5);
    let rect_map = result.rectification().ok_or("rectification")?;
    let map_match = rect_map.map_digest == oracle.rectification.map_digest;
    let bytes = result.encoded().to_vec();
    let anchor = imported.deployment.current_anchor().clone();
    let root = imported.directory.0.join("deployment");
    drop(imported.deployment);
    imported.deployment = ReferenceDeployment::reopen(&root, SITE, &imported.cx)?;
    let again = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Raw(spec),
    )?;
    let cold_replay_ok =
        again.encoded() == bytes && imported.deployment.current_anchor() == &anchor;
    let truth_guard_ok = RECEIPT_DOMAIN == "fss.recorded_twin_localization_receipt.v1"
        && !bytes
            .windows(b"ExtrinsicsCertificate".len())
            .any(|w| w == b"ExtrinsicsCertificate")
        && !bytes
            .windows(b"CoverageWitness".len())
            .any(|w| w == b"CoverageWitness");

    let observed_mode = if result.rectification().is_some() {
        "raw"
    } else {
        "pinhole"
    };
    let expected_luma_hex = hex32(&frame.receipt().codec().luma_sha256);
    let observed_luma_hex = hex32(&result.source().luma.bytes());
    let oracle_map_hex = hex32(&oracle.rectification.map_digest);
    let observed_map_hex = hex32(&rect_map.map_digest);
    let expected_twin_hex = hex32(&twin.digest());
    let observed_atlas_twin_hex = hex32(&atlas.twin_digest());
    let luma_match = observed_luma_hex == expected_luma_hex;
    let twin_match = observed_atlas_twin_hex == expected_twin_hex;
    let correspondences_ok = result.result().localization.matches.correspondences.len() >= 16;
    let frame_receipt_digest = frame.receipt().digest()?;
    let frame_exposure = retained_exposure(frame.receipt().capsule())?;
    let source_bindings_ok = result.source().encoded_source == ContentDigest::sha256(JPEG)
        && result.source().decode_receipt == frame_receipt_digest
        && result.source().decode_root == Some(frame.publication_root())
        && result.source().exposure == frame_exposure
        && rect_map.source.exposure == oracle.rectification.source.exposure
        && result.source().mask_policy.is_none();
    let receipt_bounded_ok = result.encoded().len() <= MAX_RECEIPT_BYTES;

    let all_ok = observed_mode == "raw"
        && luma_match
        && twin_match
        && pose_ok
        && oracle_ok
        && correspondences_ok
        && source_bindings_ok
        && receipt_bounded_ok
        && raw_rectified_ok
        && map_match
        && max_diff_ok
        && psnr_ok
        && cold_replay_ok
        && truth_guard_ok;
    println!(
        "q100 raw differential: mode={observed_mode} outcome={} matches={} max_center={max_center:.6} max_rot={max_rot:.6} rms_px={rms:.6} psnr={psnr:.2} luma={observed_luma_hex} rect_map={observed_map_hex} atlas={} twin={expected_twin_hex}",
        outcome_tag(&result.result().localization.outcome),
        result.result().localization.matches.correspondences.len(),
        hex32(&atlas.digest()),
    );
    Record::new("twin_raw_brown_luma_q100")
        .check("mode", "raw", observed_mode)
        .check("luma_sha256", &expected_luma_hex, &observed_luma_hex)
        .check(
            "raw_rectified_sha256",
            RAW_RECTIFIED_SHA256,
            &raw_rectified_hex,
        )
        .check("rect_map_digest", &oracle_map_hex, &observed_map_hex)
        .check("twin_digest", &expected_twin_hex, &observed_atlas_twin_hex)
        .check(
            "outcome",
            "candidates",
            outcome_tag(&result.result().localization.outcome),
        )
        .check("candidates", 1usize, cand_count)
        .check("correspondences_ge_16", true, correspondences_ok)
        .check("source_bindings_ok", true, source_bindings_ok)
        .check("receipt_bounded", true, receipt_bounded_ok)
        .check("pose_within_tol", true, pose_ok)
        .check("oracle_pose_within_tol", true, oracle_ok)
        .check("max_diff_le_2", true, max_diff_ok)
        .check("psnr_ge_55", true, psnr_ok)
        .check("cold_replay_deterministic", true, cold_replay_ok)
        .check("truth_guard_no_cert", true, truth_guard_ok)
        .emit_checked(t0.elapsed().as_millis(), all_ok);

    accurate_candidates(result.result(), 0.05)?;
    assert!(correspondences_ok);
    assert_eq!(result.source().encoded_source, ContentDigest::sha256(JPEG));
    assert_eq!(
        result.source().luma.bytes(),
        frame.receipt().codec().luma_sha256
    );
    assert_eq!(result.source().decode_receipt, frame_receipt_digest);
    assert_eq!(result.source().decode_root, Some(frame.publication_root()));
    assert_eq!(result.source().exposure, frame_exposure);
    assert!(max_diff_ok, "q100 decoded luma max abs diff exceeded 2");
    assert!(psnr_ok, "q100 decoded luma PSNR {psnr:.2} < 55.0 dB");
    assert_eq!(raw_rectified_hex, RAW_RECTIFIED_SHA256);
    accurate_candidates(&oracle.result, 0.0001)?;
    assert_eq!(rect_map.map_digest, oracle.rectification.map_digest);
    assert_eq!(
        rect_map.source.exposure,
        oracle.rectification.source.exposure
    );
    assert_eq!(result.source().mask_policy, None);
    assert_eq!(again.encoded(), bytes);
    assert_eq!(imported.deployment.current_anchor(), &anchor);
    assert!(truth_guard_ok);
    assert!(receipt_bounded_ok);
    Ok(())
}

#[test]
fn current_privacy_excludes_entire_descriptor_support_and_starts_a_distinct_derivation() -> Test {
    let mut imported = import("privacy", JPEG, None)?;
    let (twin, atlas, spec) = setup([1; 32])?;
    let source = jpeg(imported.identity);
    let before = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Raw(spec),
    )?;
    let policy = PrivacyMaskPolicy::new(
        SensorId::parse("sensor:retained-localize")?,
        [96, 96],
        &[[0, 0, 96, 96]],
    )?;
    let approval = preview_mask(&imported.deployment, &policy)?.approval;
    declare_mask(&mut imported.deployment, &policy, approval, &imported.cx)?;
    let masked = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Raw(spec),
    )?;
    assert!(matches!(
        masked.result().localization.outcome,
        LocalizationOutcome::InsufficientMatches
    ));
    assert_eq!(masked.result().selection.tested_centers, 0);
    assert_eq!(masked.result().selection.selected, 0);
    assert!(masked.result().localization.matches.decisions.is_empty());
    let rectification = masked.rectification().ok_or("rectification")?;
    assert_eq!(rectification.allowed_pixels, 0);
    assert_eq!(
        rectification.privacy_rejected,
        rectification.coverage.mapped
    );
    assert_eq!(masked.source().mask_policy, Some(policy.digest()));
    assert_eq!(masked.source().exposure, before.source().exposure);
    assert_ne!(masked.source().mask_binding, before.source().mask_binding);
    assert_ne!(masked.source().luma, before.source().luma);
    assert_ne!(masked.digest(), before.digest());
    // A one-pixel-wide exclusion through every candidate patch also admits no features.
    let policy = PrivacyMaskPolicy::new(
        SensorId::parse("sensor:retained-localize")?,
        [96, 96],
        &[[16, 0, 1, 96], [48, 0, 1, 96], [80, 0, 1, 96]],
    )?;
    let approval = preview_mask(&imported.deployment, &policy)?.approval;
    declare_mask(&mut imported.deployment, &policy, approval, &imported.cx)?;
    let partial = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Pinhole(LocalizationCamera {
            intrinsics: spec.source,
            image_domain: spec.source_domain,
        }),
    )?;
    assert_eq!(partial.result().selection.tested_centers, 0);
    assert!(matches!(
        partial.result().localization.outcome,
        LocalizationOutcome::InsufficientMatches
    ));
    Ok(())
}

#[test]
fn source_or_decoded_custody_tamper_is_refused_even_after_a_successful_pose() -> Test {
    let t0 = Instant::now();
    let mut source_tamper_refused = false;
    let mut luma_tamper_refused = false;
    for source_tamper in [true, false] {
        let mut imported = import(
            if source_tamper {
                "source-tamper"
            } else {
                "luma-tamper"
            },
            JPEG,
            None,
        )?;
        let (twin, atlas, spec) = setup([1; 32])?;
        let source = jpeg(imported.identity);
        let result = localize(
            &mut imported,
            &source,
            &twin,
            &atlas,
            RecordedImageMode::Raw(spec),
        )?;
        let retained = RetainedFileImport::open(
            &imported.deployment,
            imported.identity,
            RetainedReadLimits::default(),
            &imported.cx,
        )?;
        let digest = if source_tamper {
            retained.manifest().ordered_chunks[0]
        } else {
            result.source().luma
        };
        fs::write(
            imported.deployment.publisher().spool().object_path(digest),
            b"corrupt retained object",
        )?;
        let anchor = imported.deployment.current_anchor().clone();
        let err = localize(
            &mut imported,
            &source,
            &twin,
            &atlas,
            RecordedImageMode::Raw(spec),
        )
        .is_err();
        let anchor_unchanged = imported.deployment.current_anchor() == &anchor;
        if source_tamper {
            source_tamper_refused = err && anchor_unchanged;
        } else {
            luma_tamper_refused = err && anchor_unchanged;
        }
    }

    // Direct BasisMismatch checks: 1-byte flipped luma in pinhole mode and wrong calibration in raw mode.
    let (twin, atlas, spec) = setup([1; 32])?;
    let mut budget = WorkBudget::new(2_000_000_000);
    let pixels = lcg_texture_96x96();
    let mut flipped = pixels.clone();
    flipped[0] ^= 1;
    let allowed = vec![1; pixels.len()];
    let pinhole_basis_ok = matches!(
        GrayImage::new(
            ImageIdentity {
                exposure: [2; 32],
                pixels: ContentDigest::sha256(&pixels).bytes(),
                image_domain: [9; 32],
                dimensions: [96, 96],
            },
            &flipped,
            &allowed,
            &mut budget,
        ),
        Err(LocalizationError::BasisMismatch)
    );
    let plan = RectificationPlan::compile(spec, &mut budget)?;
    let mut bad_cal_spec = spec;
    bad_cal_spec.calibration = [5; 32];
    let bad_raw = RawGrayFrame::new(
        RawFrameIdentity {
            exposure: [2; 32],
            storage: ContentDigest::sha256(RAW).bytes(),
            allowed_mask: ContentDigest::sha256(&allowed).bytes(),
            image_domain: bad_cal_spec.source_domain,
            calibration: bad_cal_spec.calibration,
            dimensions: [96, 96],
            row_stride: 96,
            range: LumaRange::Full,
        },
        RAW,
        &allowed,
        &mut budget,
    )?;
    let raw_cal_basis_ok = matches!(
        localize_raw_frame(&atlas, &twin, &plan, &bad_raw, options(), &mut budget),
        Err(RawLocalizationError::Rectification(
            RectificationError::BasisMismatch
        ))
    );

    let all_ok =
        source_tamper_refused && luma_tamper_refused && pinhole_basis_ok && raw_cal_basis_ok;
    Record::new("twin_refusal_custody_and_basis_tamper")
        .check("source_tamper_refused", true, source_tamper_refused)
        .check("luma_tamper_refused", true, luma_tamper_refused)
        .check(
            "pinhole_flipped_byte_basis_mismatch",
            true,
            pinhole_basis_ok,
        )
        .check(
            "raw_wrong_calibration_basis_mismatch",
            true,
            raw_cal_basis_ok,
        )
        .emit_checked(t0.elapsed().as_millis(), all_ok);

    assert!(source_tamper_refused);
    assert!(luma_tamper_refused);
    assert!(pinhole_basis_ok);
    assert!(raw_cal_basis_ok);
    Ok(())
}

#[test]
fn reference_exposure_reuse_wrong_grid_and_invalid_lens_are_refused() -> Test {
    let t0 = Instant::now();
    let mut imported = import("basis", JPEG, None)?;
    let source = jpeg(imported.identity);
    let retained = RetainedFileImport::open(
        &imported.deployment,
        imported.identity,
        RetainedReadLimits::default(),
        &imported.cx,
    )?;
    let capsule = retained_source_capsule(&imported.deployment, &retained, 0)?;
    let (twin, atlas, spec) = setup(retained_exposure(&capsule)?.bytes())?;
    let ref_exp_ok = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Raw(spec),
    )
    .err()
    .and_then(|e| e.downcast::<RecordedLocalizationError>().ok())
    .is_some_and(|e| {
        matches!(
            *e,
            RecordedLocalizationError::Localization(LocalizationError::ReferenceExposure)
        )
    });

    let (twin, atlas, mut spec) = setup([1; 32])?;
    let bad_camera = PinholeIntrinsics::new(95, 96, 80.0, 80.0, 48.0, 48.0)?;
    let bad_grid_ok = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Pinhole(LocalizationCamera {
            intrinsics: bad_camera,
            image_domain: [9; 32],
        }),
    )
    .is_err();

    let bad_domain_ok = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Pinhole(LocalizationCamera {
            intrinsics: spec.source,
            image_domain: [0; 32],
        }),
    )
    .is_err();

    let mut bad_cal_spec = spec;
    bad_cal_spec.calibration = [0; 32];
    let bad_cal_ok = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Raw(bad_cal_spec),
    )
    .is_err();

    let wrong_twin = twin_fixture::twin(&[1.0], None)?;
    let wrong_twin_ok = localize(
        &mut imported,
        &source,
        &wrong_twin,
        &atlas,
        RecordedImageMode::Raw(spec),
    )
    .err()
    .and_then(|e| e.downcast::<RecordedLocalizationError>().ok())
    .is_some_and(|e| matches!(*e, RecordedLocalizationError::InvalidRequest));

    spec.maximum_radius = f64::NAN;
    let anchor = imported.deployment.current_anchor().clone();
    let bad_lens_ok = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Raw(spec),
    )
    .is_err()
        && imported.deployment.current_anchor() == &anchor;

    let all_ok =
        ref_exp_ok && bad_grid_ok && bad_domain_ok && bad_cal_ok && wrong_twin_ok && bad_lens_ok;
    Record::new("twin_refusal_exposure_grid_domain_calibration")
        .check("reference_exposure_laundering", true, ref_exp_ok)
        .check("wrong_dimensions", true, bad_grid_ok)
        .check("zero_image_domain", true, bad_domain_ok)
        .check("zero_calibration", true, bad_cal_ok)
        .check("mismatched_twin_basis", true, wrong_twin_ok)
        .check("nan_maximum_radius", true, bad_lens_ok)
        .emit_checked(t0.elapsed().as_millis(), all_ok);

    assert!(ref_exp_ok);
    assert!(bad_grid_ok);
    assert!(bad_domain_ok);
    assert!(bad_cal_ok);
    assert!(wrong_twin_ok);
    assert!(bad_lens_ok);
    Ok(())
}

#[test]
fn work_exhaustion_and_both_cancellation_boundaries_return_no_proposal() -> Test {
    let t0 = Instant::now();
    let mut imported = import("budgets", JPEG, None)?;
    let source = jpeg(imported.identity);
    let (twin, atlas, spec) = setup([1; 32])?;
    let plan = RecordedLocalizationPlan {
        twin: &twin,
        atlas: &atlas,
        image: RecordedImageMode::Raw(spec),
        options: options(),
    };
    let before = imported.deployment.current_anchor().clone();
    let cancelled = AtomicBool::new(true);
    let mut budget_cancel_ok = true;
    for mut budget in [
        WorkBudget::new(1),
        WorkBudget::cancellable(2_000_000_000, &cancelled),
    ] {
        let ok = matches!(
            localize_recorded_frame(
                &mut imported.deployment,
                &source,
                plan,
                &mut DecodeBudget::new(1_000_000_000),
                &mut RecordedVideoDecodeBudget::new(1_000_000_000),
                &mut budget,
                &imported.cx
            ),
            Err(RecordedLocalizationError::Geometry(
                GeometryError::BudgetExhausted | GeometryError::Cancelled
            ))
        ) && imported.deployment.current_anchor() == &before;
        budget_cancel_ok = budget_cancel_ok && ok;
    }
    imported
        .cx
        .set_cancel_at_checkpoint(STAGE_LOCALIZATION_COMPLETE);
    let complete_cancel_ok = matches!(
        localize_recorded_frame(
            &mut imported.deployment,
            &source,
            plan,
            &mut DecodeBudget::new(1_000_000_000),
            &mut RecordedVideoDecodeBudget::new(1_000_000_000),
            &mut WorkBudget::new(2_000_000_000),
            &imported.cx
        ),
        Err(RecordedLocalizationError::Cancelled)
    );
    let cancelled = context(&imported.directory.0.join("deployment"))?;
    cancelled.request_cancellation();
    let pre_cancel_ok = matches!(
        localize_recorded_frame(
            &mut imported.deployment,
            &source,
            plan,
            &mut DecodeBudget::new(1_000_000_000),
            &mut RecordedVideoDecodeBudget::new(1_000_000_000),
            &mut WorkBudget::new(2_000_000_000),
            &cancelled
        ),
        Err(RecordedLocalizationError::Cancelled)
    );
    let all_ok = budget_cancel_ok && complete_cancel_ok && pre_cancel_ok;
    Record::new("twin_refusal_budget_and_cancel")
        .check("work_budget_and_flag_refused", true, budget_cancel_ok)
        .check("complete_checkpoint_cancelled", true, complete_cancel_ok)
        .check("pre_cancelled_cx_refused", true, pre_cancel_ok)
        .emit_checked(t0.elapsed().as_millis(), all_ok);

    assert!(budget_cancel_ok);
    assert!(complete_cancel_ok);
    assert!(pre_cancel_ok);
    Ok(())
}

#[test]
fn avc_and_hevc_select_original_coding_segments_despite_display_reordering() -> Test {
    for hevc in [false, true] {
        let mut imported = import(
            if hevc { "hevc" } else { "avc" },
            if hevc { HEVC } else { AVC },
            Some(if hevc {
                FileFormatHint::Hevc
            } else {
                FileFormatHint::AnnexB
            }),
        )?;
        let (twin, atlas, _) = setup([1; 32])?;
        let selected = 1;
        let source;
        let mut order = Vec::new();
        let mut expected = None;
        if hevc {
            let request = RecordedH265Request {
                import_identity: imported.identity,
                first_segment: 0,
                segment_count: imported.count,
                interpretation: ComponentInterpretation::YCbCr,
                read_limits: RetainedReadLimits::default(),
                decoder_limits: H265Limits::default(),
            };
            let mut range =
                RecordedH265Range::open(&imported.deployment, request.clone(), &imported.cx)?;
            while let Some(frame) = range.next_frame(&imported.deployment, &imported.cx)? {
                order.push(frame.segment_index());
                if frame.segment_index() == selected as u64 {
                    expected = Some((
                        frame.receipt().digest(),
                        frame.receipt().luma_sha256(),
                        frame.dimensions(),
                    ));
                }
            }
            source = RecordedLocalizationSource::H265 {
                request,
                segment: selected,
            };
        } else {
            let request = RecordedH264Request {
                import_identity: imported.identity,
                first_segment: 0,
                segment_count: imported.count,
                interpretation: ComponentInterpretation::YCbCr,
                read_limits: RetainedReadLimits::default(),
                decoder_limits: DecoderLimits::default(),
            };
            let mut range =
                RecordedH264Range::open(&imported.deployment, request.clone(), &imported.cx)?;
            while let Some(frame) = range.next_frame(&imported.deployment, &imported.cx)? {
                order.push(frame.segment_index());
                if frame.segment_index() == selected as u64 {
                    expected = Some((
                        frame.receipt().digest(),
                        frame.receipt().luma_sha256(),
                        frame.dimensions(),
                    ));
                }
            }
            source = RecordedLocalizationSource::H264 {
                request,
                segment: selected,
            };
        }
        let mut sorted = order.clone();
        sorted.sort_unstable();
        assert_ne!(
            order, sorted,
            "fixture must actually reorder display output"
        );
        let (receipt, luma, [w, h]) = expected.ok_or("selected original picture")?;
        let image = RecordedImageMode::Pinhole(LocalizationCamera {
            intrinsics: PinholeIntrinsics::new(w, h, 80.0, 80.0, w as f64 / 2.0, h as f64 / 2.0)?,
            image_domain: [9; 32],
        });
        let anchor = imported.deployment.current_anchor().clone();
        let result = localize(&mut imported, &source, &twin, &atlas, image)?;
        assert_eq!(result.source().segment, selected as u64);
        assert_eq!(result.source().decode_receipt, receipt);
        assert_eq!(result.source().luma, luma);
        assert_eq!(result.source().range_count, imported.count as u64);
        assert!(result.source().decode_root.is_none());
        assert_eq!(imported.deployment.current_anchor(), &anchor);
    }
    Ok(())
}

#[test]
fn later_unsupported_video_access_unit_refuses_the_entire_selected_picture_proposal() -> Test {
    let bytes = [BASELINE, UNSUPPORTED_AVC].concat();
    let mut imported = import("late-avc-refusal", &bytes, Some(FileFormatHint::AnnexB))?;
    let (twin, atlas, spec) = setup([1; 32])?;
    let source = RecordedLocalizationSource::H264 {
        segment: 0,
        request: RecordedH264Request {
            import_identity: imported.identity,
            first_segment: 0,
            segment_count: imported.count,
            interpretation: ComponentInterpretation::YCbCr,
            read_limits: RetainedReadLimits::default(),
            decoder_limits: DecoderLimits::default(),
        },
    };
    let anchor = imported.deployment.current_anchor().clone();
    let result = localize_recorded_frame(
        &mut imported.deployment,
        &source,
        RecordedLocalizationPlan {
            twin: &twin,
            atlas: &atlas,
            image: RecordedImageMode::Pinhole(LocalizationCamera {
                intrinsics: spec.source,
                image_domain: [9; 32],
            }),
            options: options(),
        },
        &mut DecodeBudget::new(1_000_000_000),
        &mut RecordedVideoDecodeBudget::new(1_000_000_000),
        &mut WorkBudget::new(2_000_000_000),
        &imported.cx,
    );
    assert!(matches!(
        result,
        Err(RecordedLocalizationError::Decode(
            RecordedDecodeError::H264(_)
        ))
    ));
    assert_eq!(imported.deployment.current_anchor(), &anchor);
    Ok(())
}

#[test]
fn realistic_quantization_keeps_an_explicit_native_outcome() -> Test {
    let t0 = Instant::now();
    let mut imported = import("qfix", QFIX, None)?;
    let (twin, atlas, spec) = setup([1; 32])?;
    let source = jpeg(imported.identity);
    let result = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Raw(spec),
    )?;
    let identity_rot = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
    let outcome_name = outcome_tag(&result.result().localization.outcome);
    let matches_count = result.result().localization.matches.correspondences.len();
    let rect_map = result.rectification().ok_or("rectification")?;
    let (no_wrong_pose, max_center, max_rot, rms) = match &result.result().localization.outcome {
        LocalizationOutcome::Candidates(_) => {
            let (ok, _, mc, mr, r) =
                pose_within_tolerance(result.result(), identity_rot, 0.10, 0.02, 0.5);
            (ok, mc, mr, r)
        }
        LocalizationOutcome::InsufficientMatches | LocalizationOutcome::GeometricFailure(_) => {
            (true, f64::NAN, f64::NAN, f64::NAN)
        }
    };
    let observed_mode = if result.rectification().is_some() {
        "raw"
    } else {
        "pinhole"
    };
    let expected_twin_hex = hex32(&twin.digest());
    let observed_atlas_twin_hex = hex32(&atlas.twin_digest());
    let twin_match = observed_atlas_twin_hex == expected_twin_hex;
    let source_ok = result.source().encoded_source == ContentDigest::sha256(QFIX);
    let bounded_ok = result.encoded().len() <= MAX_RECEIPT_BYTES;
    println!(
        "qfix observation: mode={observed_mode} outcome={outcome_name} matches={matches_count} max_center={max_center:.6} max_rot={max_rot:.6} rms_px={rms:.6} luma={} rect_map={} atlas={} twin={expected_twin_hex}",
        result.source().luma.to_text(),
        hex32(&rect_map.map_digest),
        hex32(&atlas.digest()),
    );
    Record::new("twin_raw_brown_luma_qfix")
        .check("mode", "raw", observed_mode)
        .check("twin_digest", &expected_twin_hex, &observed_atlas_twin_hex)
        .check(
            "outcome_explicit",
            true,
            matches!(
                outcome_name,
                "candidates" | "insufficient_matches" | "geometric_failure"
            ),
        )
        .check("no_confident_wrong_pose", true, no_wrong_pose)
        .check("source_bound", true, source_ok)
        .check("receipt_bounded", true, bounded_ok)
        .emit_checked(
            t0.elapsed().as_millis(),
            observed_mode == "raw" && twin_match && no_wrong_pose && source_ok && bounded_ok,
        );

    if matches!(
        result.result().localization.outcome,
        LocalizationOutcome::Candidates(_)
    ) {
        accurate_candidates(result.result(), 0.10)?;
    }
    assert!(source_ok);
    assert!(bounded_ok);
    Ok(())
}

#[test]
fn pinhole_q100_rotated_jpeg_localizes_to_rotated_camera_pose() -> Test {
    use fss_reference::media_fixture::jpeg::{JpegConfig, Subsampling, encode_jpeg};
    let t0 = Instant::now();
    let rotated_pixels = rotate_96x96_cw(&lcg_texture_96x96());
    let rotated_jpeg = encode_jpeg(
        96,
        96,
        &rotated_pixels,
        &JpegConfig {
            quality: 100,
            subsampling: Subsampling::Grayscale,
            restart_interval: 0,
            custom_markers: Vec::new(),
        },
    )?;
    let mut imported = import("pinhole-rot-q100", &rotated_jpeg, None)?;
    let (twin, atlas, spec) = setup([1; 32])?;
    let source = jpeg(imported.identity);
    let camera = LocalizationCamera {
        intrinsics: spec.source,
        image_domain: [9; 32],
    };
    let result = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Pinhole(camera),
    )?;
    let expected_rot = [[0.0, -1.0, 0.0], [1.0, 0.0, 0.0], [0.0, 0.0, 1.0]];
    let (pose_ok, cand_count, max_center, max_rot, rms) =
        pose_within_tolerance(result.result(), expected_rot, 0.05, 0.02, 0.5);
    let replay = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Pinhole(camera),
    )?;
    let observed_mode = if result.rectification().is_some() {
        "raw"
    } else {
        "pinhole"
    };
    let deterministic = result.digest() == replay.digest() && result.rectification().is_none();

    println!(
        "pinhole rotated q100: mode={observed_mode} outcome={} matches={} max_center={max_center:.6} max_rot={max_rot:.6} rms_px={rms:.6} luma={} atlas={} twin={}",
        outcome_tag(&result.result().localization.outcome),
        result.result().localization.matches.correspondences.len(),
        result.source().luma.to_text(),
        hex32(&atlas.digest()),
        hex32(&twin.digest()),
    );
    Record::new("twin_pinhole_rotated_q100")
        .check("mode", "pinhole", observed_mode)
        .check(
            "outcome",
            "candidates",
            outcome_tag(&result.result().localization.outcome),
        )
        .check("candidates", 1usize, cand_count)
        .check("rotated_pose_within_tol", true, pose_ok)
        .check("deterministic_receipt", true, deterministic)
        .emit_checked(
            t0.elapsed().as_millis(),
            observed_mode == "pinhole" && pose_ok && deterministic,
        );

    assert!(
        pose_ok,
        "rotated pinhole Q100 JPEG failed tolerance: count={cand_count} max_center={max_center} max_rot={max_rot} rms={rms}"
    );
    assert!(deterministic);
    Ok(())
}

#[test]
fn atlas_archive_roundtrip_preserves_digest_and_localizes_deterministically() -> Test {
    use fss_twin::atlas_archive::{
        ArchiveExpectation, ReferenceProvenance, decode_atlas, encode_atlas,
    };
    let t0 = Instant::now();
    let mut imported = import("archive-rt", JPEG, None)?;
    let (twin, atlas, spec) = setup([1; 32])?;
    let mut budget = WorkBudget::new(2_000_000_000);
    let archive_bytes = encode_atlas(
        &atlas,
        [7; 32],
        &[ReferenceProvenance {
            reference: 1,
            source_record: [6; 32],
            allowed_mask: [5; 32],
        }],
        &mut budget,
    )?;
    let archived_atlas = decode_atlas(
        &archive_bytes,
        &twin,
        ArchiveExpectation {
            package: ContentDigest::sha256(&archive_bytes).bytes(),
            provenance: [7; 32],
            descriptor: descriptor_domain(),
        },
        &mut budget,
    )?;
    let decoded_atlas = archived_atlas.atlas();
    let digest_preserved = decoded_atlas.digest() == atlas.digest();
    let source = jpeg(imported.identity);
    let r1 = localize(
        &mut imported,
        &source,
        &twin,
        decoded_atlas,
        RecordedImageMode::Raw(spec),
    )?;
    let r2 = localize(
        &mut imported,
        &source,
        &twin,
        decoded_atlas,
        RecordedImageMode::Raw(spec),
    )?;
    let identity_rot = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
    let (pose_ok, _, _, _, _) = pose_within_tolerance(r1.result(), identity_rot, 0.05, 0.02, 0.5);
    let deterministic = r1.digest() == r2.digest() && r1.encoded() == r2.encoded();

    Record::new("twin_archive_roundtrip_and_determinism")
        .check("atlas_digest_preserved", true, digest_preserved)
        .check("decoded_archive_pose_ok", true, pose_ok)
        .check("repeated_receipt_digest_equal", true, deterministic)
        .emit_checked(
            t0.elapsed().as_millis(),
            digest_preserved && pose_ok && deterministic,
        );

    assert!(digest_preserved);
    assert!(pose_ok);
    assert!(deterministic);
    Ok(())
}

#[test]
fn raw_mask_identity_hash_obeys_the_remaining_geometry_allowance() -> Test {
    let mut imported = import("raw-mask-hash-budget", JPEG, None)?;
    let source = jpeg(imported.identity);
    let (twin, atlas, spec) = setup([1; 32])?;
    let mut map_work = WorkBudget::new(2_000_000_000);
    let _ = RectificationPlan::compile(spec, &mut map_work)?;
    // Admit the complete rectification map and source exclusion-mask initialization,
    // but no work to hash that mask into the next source identity.
    let limit = MAX_RECEIPT_BYTES as u64 + map_work.used() + RAW.len() as u64;
    let mut geometry = WorkBudget::new(limit);
    let result = localize_recorded_frame(
        &mut imported.deployment,
        &source,
        RecordedLocalizationPlan {
            twin: &twin,
            atlas: &atlas,
            image: RecordedImageMode::Raw(spec),
            options: options(),
        },
        &mut DecodeBudget::new(1_000_000_000),
        &mut RecordedVideoDecodeBudget::new(1_000_000_000),
        &mut geometry,
        &imported.cx,
    );
    assert!(
        matches!(
            result,
            Err(RecordedLocalizationError::Geometry(
                GeometryError::BudgetExhausted
            ))
        ),
        "refuse before hashing the mask, not later while verifying an already-built raw frame"
    );
    assert_eq!(geometry.used(), limit);
    // Existing JPEG custody may complete independently; retrying localization under a
    // sufficient allowance produces a complete proposal without another ledger commit.
    let RecordedLocalizationSource::Jpeg(request) = &source else {
        return Err("JPEG source".into());
    };
    let _ = RecordedFrame::open(&imported.deployment, request, &imported.cx)?;
    let anchor = imported.deployment.current_anchor().clone();
    let completed = localize(
        &mut imported,
        &source,
        &twin,
        &atlas,
        RecordedImageMode::Raw(spec),
    )?;
    assert!(completed.geometry_work() > limit);
    assert_eq!(imported.deployment.current_anchor(), &anchor);
    Ok(())
}
