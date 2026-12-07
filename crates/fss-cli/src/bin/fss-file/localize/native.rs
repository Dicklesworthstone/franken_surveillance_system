#![forbid(unsafe_code)]
//! Read-only native recording -> sealed privacy-screened luma -> camera-pose preview.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fss_cli::agent_json as json;
use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{BudgetVector, ContentDigest, DigestAlgorithm, OperationId};
use fss_geometry::{PinholeIntrinsics, WorkBudget};
use fss_reference::ReplayCx;
use fss_reference::ingest::twin_localization::{RecordedImageMode, RecordedLocalizationPlan};
use fss_reference::retained_source::native::localization::{
    NativeLocalization, NativeLumaDecodeLimits, localize_native_frame,
};
use fss_reference::retained_source::native::{NativePredictionChunk, NativeRetainedImport};
use fss_reference::retained_source::{ImmutableRetainedSource, RetainedReadUsage, RetainedSource};
use fss_twin::atlas_archive::{MAX_ATLAS_BYTES, decode_atlas};
use fss_twin::localization::LocalizationOutcome;
use fss_twin::rectification::{LensDistortion, LumaRange};
use fss_twin::{ImportLimits, import_twin};

use super::super::Options;
use super::{Action, RunResult, read, write_new};

const REPORT_SCHEMA: &str = "fss.native_twin_localization_report.v1";
const MAX_REPORT_BYTES: usize = 512 * 1024;
const DEADLINE: Duration = Duration::from_secs(60);

pub(super) fn run(action: &Action, options: &Options, out: &mut impl Write) -> RunResult<()> {
    if !fs::symlink_metadata(&options.root)?.file_type().is_dir()
        || !fs::symlink_metadata(options.root.join("LAYOUT"))?
            .file_type()
            .is_file()
    {
        return Err("native localization requires an existing non-symlink deployment".into());
    }
    let root = fs::canonicalize(&options.root)?;
    // The local operator's explicit input paths establish read/export intent. This
    // authority carries no publisher, external-effect or calibration-adoption grant.
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:native-localization-cli".to_owned(),
        operation_id: OperationId::parse("operation:native-localization-cli")?,
        principal: options.principal.clone(),
        capabilities: vec!["ADP-REPLAY-001".to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(options.read_limits.max_read_bytes as u64)
            .storage_operations(options.read_limits.max_read_objects as u64)
            .build()?,
        privacy_scope: "privacy:local-authorized-files".to_owned(),
        retention_scope: "retention:existing-deployment-policy".to_owned(),
        anchor_universe: ContentDigest::sha256(options.site.as_bytes()),
        generation: 1,
    })?;
    authority.validate()?;
    let cx = ReplayCx::from_context_authority_read_only(&authority, root.clone())?;
    let started = Instant::now();
    let cancelled = || started.elapsed() >= DEADLINE;
    let outcome = (|| -> RunResult<()> {
        // Refuse known path conflicts before source work or any artifact export.
        let report_path = destination(&action.report, &root, &cx)?;
        let receipt_path = action
            .receipt
            .as_ref()
            .map(|path| destination(path, &root, &cx))
            .transpose()?;
        if receipt_path.as_ref() == Some(&report_path) {
            return Err("report and receipt destinations must be distinct".into());
        }
        let owner =
            ImmutableRetainedSource::open_cancellable(&root, options.read_limits, &cx, &cancelled)?;
        if owner.site_lineage() != options.site {
            return Err("deployment site does not match".into());
        }
        let source = NativeRetainedImport::open(&owner, action.identity)?
            .ok_or("selected import is not a committed native recording")?;
        let twin_bytes = read(&action.twin_path, ImportLimits::default().bytes, &cx)?;
        let atlas_bytes = read(&action.atlas_path, MAX_ATLAS_BYTES, &cx)?;
        let mut geometry = WorkBudget::with_cancellation_probe(action.geometry_work, &cancelled);
        let twin = import_twin(
            &twin_bytes,
            action.twin_expected,
            ImportLimits::default(),
            &mut geometry,
        )?;
        let atlas = decode_atlas(&atlas_bytes, &twin, action.atlas_expected, &mut geometry)?;
        let result = localize_native_frame(
            &source,
            action.segment,
            RecordedLocalizationPlan {
                twin: &twin,
                atlas: atlas.atlas(),
                image: action.image,
                options: action.options,
            },
            NativeLumaDecodeLimits {
                max_dimension: action.decode_limits.maximum_dimension,
                max_pixels: action.decode_limits.maximum_pixels as u64,
                max_work_units: action.decode_work,
            },
            &mut geometry,
            &cancelled,
        )?;
        let geometry_work = geometry.used();
        // Final export fence. Every original/predictor object, current privacy wrapper,
        // catalog and authority is rechecked before either file or stdout is released.
        // Do not invoke a geometry/caller cancellation callback after this fence.
        source.revalidate_mask()?;
        owner.revalidate()?;
        let usage = owner.usage();
        let report = report(&result, action, options, geometry_work, usage);
        if report.len() > MAX_REPORT_BYTES {
            return Err("complete native localization report exceeds its output bound".into());
        }
        let mut status = Vec::new();
        writeln!(status, "operation=localize-native")?;
        writeln!(status, "localization_receipt={}", result.digest())?;
        writeln!(status, "deployment_mutated=false")?;
        writeln!(status, "calibration_activated=false")?;
        writeln!(status, "coverage_certified=false")?;
        writeln!(status, "payload_read_bytes={}", usage.read_bytes)?;
        writeln!(status, "payload_read_attempts={}", usage.read_objects)?;
        writeln!(status, "localization_report={report}")?;
        if let Some(path) = &receipt_path {
            write_new(path, result.encoded(), &root, &cx)?;
        }
        write_new(&report_path, report.as_bytes(), &root, &cx)?;
        if options.json {
            // The common CLI renderer preserves an already complete JSON document.
            // Native machine output is the versioned report, not an escaped JSON string.
            out.write_all(report.as_bytes())?;
        } else {
            out.write_all(&status)?;
        }
        Ok(())
    })();
    cx.drain_and_finalize();
    outcome
}

/// Preflight create-only output intent; actual creation retains the existing no-overwrite
/// and outside-deployment checks. Canonical parents also reveal aliasing destinations.
fn destination(path: &Path, root: &Path, cx: &ReplayCx) -> RunResult<PathBuf> {
    cx.checkpoint("native_localization_cli:export_preflight")?;
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes
        .last()
        .is_some_and(|byte| *byte == b'/' || *byte == std::path::MAIN_SEPARATOR as u8)
    {
        return Err("native localization exports must name files".into());
    }
    let name = path
        .file_name()
        .ok_or("native localization exports must name files")?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent)?;
    if !fs::symlink_metadata(&parent)?.file_type().is_dir() || parent.starts_with(root) {
        return Err("native localization exports must be outside the deployment".into());
    }
    let resolved = parent.join(name);
    match fs::symlink_metadata(&resolved) {
        Ok(_) => return Err("native localization export destination already exists".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(resolved)
}

fn digest(value: ContentDigest) -> String {
    json::string(&value.to_text())
}
fn hash(value: [u8; 32]) -> String {
    digest(ContentDigest::new(DigestAlgorithm::Sha256, value))
}

fn camera(value: PinholeIntrinsics) -> String {
    json::object(&[
        ("dimensions", format!("{:?}", value.dimensions())),
        ("focal_lengths_px", format!("{:?}", value.focal_lengths())),
        (
            "principal_point_px",
            format!("{:?}", value.principal_point()),
        ),
    ])
}

fn image_mode(mode: RecordedImageMode) -> String {
    match mode {
        RecordedImageMode::Pinhole(value) => json::object(&[
            ("mode", json::string("pinhole")),
            ("camera", camera(value.intrinsics)),
            ("image_domain", hash(value.image_domain)),
        ]),
        RecordedImageMode::Raw(value) => {
            let lens = match value.distortion {
                LensDistortion::Pinhole => json::object(&[("model", json::string("pinhole"))]),
                LensDistortion::BrownConrady { radial, tangential } => json::object(&[
                    ("model", json::string("brown_conrady")),
                    ("radial", format!("{radial:?}")),
                    ("tangential", format!("{tangential:?}")),
                ]),
                LensDistortion::Fisheye { coefficients } => json::object(&[
                    ("model", json::string("fisheye")),
                    ("coefficients", format!("{coefficients:?}")),
                ]),
            };
            json::object(&[
                ("mode", json::string("raw")),
                ("source_camera", camera(value.source)),
                ("target_camera", camera(value.target)),
                ("distortion", lens),
                ("maximum_radius", value.maximum_radius.to_string()),
                ("source_domain", hash(value.source_domain)),
                ("calibration", hash(value.calibration)),
                (
                    "luma_range",
                    json::string(match value.range {
                        LumaRange::Full => "full",
                        LumaRange::Video => "video",
                    }),
                ),
            ])
        }
    }
}

fn predictor(part: &NativePredictionChunk) -> String {
    json::object(&[
        ("root_id", json::string(&part.root_id)),
        ("root_record_digest", digest(part.root_record_digest)),
        ("root_generation", part.root_generation.to_string()),
        ("media_chunk_digest", digest(part.media_chunk_digest)),
        (
            "import_metadata_digest",
            digest(part.import_metadata_digest),
        ),
        (
            "import_commit_sequence",
            part.import_commit_sequence.to_string(),
        ),
        ("first_frame_index", part.first_frame_index.to_string()),
        ("frame_count", part.frame_count.to_string()),
        ("first_sequence", part.first_sequence.to_string()),
        ("last_sequence", part.last_sequence.to_string()),
        (
            "source_digests",
            json::array(
                &part
                    .source_digests
                    .iter()
                    .copied()
                    .map(digest)
                    .collect::<Vec<_>>(),
            ),
        ),
        (
            "event_hold_proofs",
            json::array(
                &part
                    .event_hold_proofs
                    .iter()
                    .copied()
                    .map(digest)
                    .collect::<Vec<_>>(),
            ),
        ),
    ])
}

fn report(
    result: &NativeLocalization,
    action: &Action,
    options: &Options,
    geometry_work: u64,
    usage: RetainedReadUsage,
) -> String {
    let source = result.source();
    let selection = &result.result().selection;
    let (outcome, reason, candidates) = match &result.result().localization.outcome {
        LocalizationOutcome::InsufficientMatches => ("insufficient_matches", None, Vec::new()),
        LocalizationOutcome::GeometricFailure(error) => {
            ("geometric_failure", Some(error.to_string()), Vec::new())
        }
        LocalizationOutcome::Candidates(search) => (
            "candidates",
            None,
            search
                .candidates()
                .iter()
                .map(|candidate| {
                    json::object(&[
                        ("center", format!("{:?}", candidate.pose().center())),
                        ("rotation", format!("{:?}", candidate.pose().rotation())),
                        ("rms_px", candidate.rms_px().to_string()),
                        (
                            "inlier_landmarks",
                            format!("{:?}", candidate.inlier_landmarks()),
                        ),
                    ])
                })
                .collect(),
        ),
    };
    let rectification = result.rectification().map_or_else(
        || "null".to_owned(),
        |value| {
            json::object(&[
                ("map_digest", hash(value.map_digest)),
                ("output_domain", hash(value.output.image_domain)),
                ("output_pixels", hash(value.output.pixels)),
                ("allowed_pixels", value.allowed_pixels.to_string()),
                ("source_allowed_mask", hash(value.source.allowed_mask)),
                ("output_allowed_mask", hash(value.allowed_mask)),
                ("mapped_pixels", value.coverage.mapped.to_string()),
                ("privacy_rejected", value.privacy_rejected.to_string()),
                ("outside_source", value.coverage.outside_source.to_string()),
                (
                    "outside_lens_domain",
                    value.coverage.outside_lens_domain.to_string(),
                ),
            ])
        },
    );
    let native_source = json::object(&[
        ("root_id", json::string(&source.root_id)),
        ("root_record_digest", digest(source.root_record_digest)),
        ("root_generation", source.root_generation.to_string()),
        ("import_identity", digest(source.media_chunk_digest)),
        (
            "import_metadata_digest",
            digest(source.import_metadata_digest),
        ),
        (
            "import_commit_sequence",
            source.import_commit_sequence.to_string(),
        ),
        ("sensor_id", json::string(source.sensor_id.as_str())),
        ("stream_id", json::string(source.stream_id.as_str())),
        ("stream_generation", source.stream_generation.to_string()),
        ("frame_index", source.frame_index.to_string()),
        ("sequence", source.sequence.to_string()),
        ("host_receive_ns", source.host_receive_ns.to_string()),
        ("clock_basis", json::string("host_monotonic")),
        ("encoded_source", digest(source.source_digest)),
        ("source_bytes", source.source_bytes.to_string()),
        (
            "codec",
            json::string(match source.codec {
                fss_pack::MediaCodec::Mjpeg => "mjpeg",
                fss_pack::MediaCodec::H264 => "h264",
                fss_pack::MediaCodec::H265 => "h265",
            }),
        ),
        ("flags", source.flags.to_string()),
        ("dimensions", format!("{:?}", source.dimensions)),
        (
            "prediction_start",
            source
                .prediction_start
                .map_or_else(|| "null".to_owned(), |index| index.to_string()),
        ),
        (
            "prediction_chain",
            source.prediction_chain.as_ref().map_or_else(
                || "null".to_owned(),
                |chain| json::array(&chain.iter().map(predictor).collect::<Vec<_>>()),
            ),
        ),
        ("decoder_identity", digest(source.decoder_identity)),
        ("decoded_luma", digest(source.masked_luma_sha256)),
        ("exposure", digest(source.exposure)),
        ("decode_receipt", digest(source.decode_receipt)),
        ("privacy_mask_binding", digest(source.mask_binding)),
        (
            "privacy_mask_policy",
            source.mask_policy.map_or_else(|| "null".to_owned(), digest),
        ),
    ]);
    let config = action.options;
    let geometry_options = json::object(&[
        ("feature_threshold", config.extraction.threshold.to_string()),
        (
            "maximum_features",
            config.extraction.maximum_features.to_string(),
        ),
        (
            "feature_separation",
            config.extraction.separation.to_string(),
        ),
        (
            "maximum_match_distance",
            config.matching.maximum_distance.to_string(),
        ),
        (
            "match_ratio_percent",
            config.matching.ratio_percent.to_string(),
        ),
        ("ransac_trials", config.solving.ransac_trials.to_string()),
        (
            "refinement_iterations",
            config.solving.refinement_iterations.to_string(),
        ),
        ("seed", config.solving.seed.to_string()),
        (
            "inlier_threshold_px",
            config.solving.inlier_threshold_px.to_string(),
        ),
        (
            "minimum_inliers",
            config.solving.minimum_inliers.to_string(),
        ),
        (
            "minimum_inlier_fraction",
            config.solving.minimum_inlier_fraction.to_string(),
        ),
        (
            "minimum_axis_ratio",
            config.solving.minimum_axis_ratio.to_string(),
        ),
        (
            "minimum_image_span",
            config.solving.minimum_image_span.to_string(),
        ),
    ]);
    let budgets = json::object(&[
        (
            "max_dimension",
            action.decode_limits.maximum_dimension.to_string(),
        ),
        (
            "max_pixels",
            action.decode_limits.maximum_pixels.to_string(),
        ),
        ("decode_work_limit", action.decode_work.to_string()),
        (
            "decode_work_remaining",
            action
                .decode_work
                .saturating_sub(result.decode_work())
                .to_string(),
        ),
        ("geometry_work_limit", action.geometry_work.to_string()),
        (
            "geometry_work_remaining",
            action
                .geometry_work
                .saturating_sub(geometry_work)
                .to_string(),
        ),
        (
            "max_read_bytes",
            options.read_limits.max_read_bytes.to_string(),
        ),
        (
            "max_read_objects",
            options.read_limits.max_read_objects.to_string(),
        ),
        (
            "read_bytes_remaining",
            (options.read_limits.max_read_bytes as u64)
                .saturating_sub(usage.read_bytes)
                .to_string(),
        ),
        (
            "read_objects_remaining",
            (options.read_limits.max_read_objects as u64)
                .saturating_sub(usage.read_objects)
                .to_string(),
        ),
        ("cooperative_deadline_ms", DEADLINE.as_millis().to_string()),
        ("max_report_bytes", MAX_REPORT_BYTES.to_string()),
    ]);
    json::object(&[
        ("schema", json::string(REPORT_SCHEMA)),
        (
            "operation",
            json::string("native_retained_twin_localization"),
        ),
        ("site_id", json::string(&options.site)),
        ("principal", json::string(&options.principal)),
        ("outcome", json::string(outcome)),
        ("reason", json::optional_string(reason.as_deref())),
        ("calibration_activated", "false".to_owned()),
        ("coverage_certified", "false".to_owned()),
        ("deployment_mutated", "false".to_owned()),
        ("receipt_digest", digest(result.digest())),
        (
            "source_anchor",
            json::evidence_anchor(result.source_anchor()),
        ),
        ("native_source", native_source),
        ("image_interpretation", image_mode(action.image)),
        ("geometry_options", geometry_options),
        ("twin", hash(action.twin_expected.package_sha256)),
        ("scene", hash(action.twin_expected.source_scene_sha256)),
        ("property", action.property.to_string()),
        ("revision", action.revision.to_string()),
        ("atlas", hash(result.result().localization.matches.atlas)),
        ("atlas_package", hash(action.atlas_expected.package)),
        ("atlas_provenance", hash(action.atlas_expected.provenance)),
        ("descriptor", hash(action.atlas_expected.descriptor)),
        ("tested_centers", selection.tested_centers.to_string()),
        ("selected_features", selection.selected.to_string()),
        ("omitted_features", selection.omitted.to_string()),
        ("allowed_mask", hash(selection.mask_digest)),
        (
            "matched_landmarks",
            result
                .result()
                .localization
                .matches
                .correspondences
                .len()
                .to_string(),
        ),
        ("decode_work_units", result.decode_work().to_string()),
        ("geometry_work_units", result.geometry_work().to_string()),
        ("total_geometry_work_units", geometry_work.to_string()),
        ("payload_read_bytes", usage.read_bytes.to_string()),
        ("payload_read_attempts", usage.read_objects.to_string()),
        ("budgets", budgets),
        ("rectification", rectification),
        ("candidates", json::array(&candidates)),
    ])
}
