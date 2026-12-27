#![forbid(unsafe_code)]
//! Actual daemon source -> immutable native luma -> the existing raw-camera twin solver.

#[path = "native_twin_localization/fixture.rs"]
mod fixture;

use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use fixture::{Archives, Fixture, JPEG, SITE, Test, append_mask, options, read_limits, snapshot};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeLimits, decode_luma};
use fss_core::{ContentDigest, DigestAlgorithm};
use fss_geometry::{GeometryBasis, PinholeIntrinsics, WorkBudget};
use fss_reference::ingest::twin_localization::{RecordedImageMode, RecordedLocalizationPlan};
use fss_reference::retained_source::ImmutableRetainedSource;
use fss_reference::retained_source::native::localization::{
    NativeLocalization, localize_native_frame,
};
use fss_reference::retained_source::native::{NativeLumaDecodeLimits, NativeRetainedImport};
use fss_twin::localization::{LocalizationCamera, LocalizationOutcome};
use fss_twin::rectification::{
    RawFrameIdentity, RawGrayFrame, RectificationPlan, localize_raw_frame,
};

fn plan(archives: &Archives, image: RecordedImageMode) -> RecordedLocalizationPlan<'_> {
    RecordedLocalizationPlan {
        twin: &archives.twin,
        atlas: &archives.atlas,
        image,
        options: options(),
    }
}

fn run(
    fixture: &Fixture,
    archives: &Archives,
    image: RecordedImageMode,
) -> Test<NativeLocalization> {
    let cx = fixture.context()?;
    let owner = ImmutableRetainedSource::open(&fixture.root, read_limits(), &cx)?;
    let source = NativeRetainedImport::open(&owner, fixture.import.import_id)?
        .ok_or("native import unavailable")?;
    Ok(localize_native_frame(
        &source,
        0,
        plan(archives, image),
        NativeLumaDecodeLimits::default(),
        &mut WorkBudget::new(2_000_000_000),
        &|| false,
    )?)
}

#[test]
fn native_jpeg_localization_matches_actual_decoder_luma_and_leaves_live_storage_unchanged() -> Test
{
    let fixture = Fixture::new()?;
    let archives = Archives::new()?;
    let before = snapshot(&fixture.root)?;
    let result = run(&fixture, &archives, RecordedImageMode::Raw(archives.image))?;
    let source = result.source();
    assert_eq!(source.source_digest, ContentDigest::sha256(JPEG));
    assert_eq!(source.dimensions, [96, 96]);
    let decoded = decode_luma(
        JPEG,
        ContentDigest::sha256(JPEG).bytes(),
        ComponentInterpretation::Grayscale,
        DecodeLimits::default(),
        &mut DecodeBudget::new(100_000_000),
    )?;
    assert_eq!(
        source.masked_luma_sha256.bytes(),
        decoded.receipt().luma_sha256
    );
    let mut geometry = WorkBudget::new(2_000_000_000);
    let allowed = vec![1; 96 * 96];
    let raw = RawGrayFrame::new(
        RawFrameIdentity {
            exposure: source.exposure.bytes(),
            storage: decoded.receipt().luma_sha256,
            allowed_mask: ContentDigest::sha256(&allowed).bytes(),
            image_domain: archives.image.source_domain,
            calibration: archives.image.calibration,
            dimensions: decoded.dimensions(),
            row_stride: 96,
            range: archives.image.range,
        },
        decoded.pixels(),
        &allowed,
        &mut geometry,
    )?;
    let rectifier = RectificationPlan::compile(archives.image, &mut geometry)?;
    let direct = localize_raw_frame(
        &archives.atlas,
        &archives.twin,
        &rectifier,
        &raw,
        options(),
        &mut geometry,
    )?;
    assert_eq!(result.result().selection, direct.result.selection);
    assert_eq!(result.rectification(), Some(&direct.rectification));
    let LocalizationOutcome::Candidates(native_candidates) = &result.result().localization.outcome
    else {
        return Err("native raw JPEG did not produce real pose candidates".into());
    };
    let LocalizationOutcome::Candidates(direct_candidates) = &direct.result.localization.outcome
    else {
        return Err("raw luma oracle did not produce candidates".into());
    };
    assert_eq!(
        native_candidates.candidates().len(),
        direct_candidates.candidates().len()
    );
    for (native, direct) in native_candidates
        .candidates()
        .iter()
        .zip(direct_candidates.candidates())
    {
        assert_eq!(native.pose(), direct.pose());
        assert_eq!(native.rms_px(), direct.rms_px());
        assert_eq!(native.inlier_landmarks(), direct.inlier_landmarks());
        assert!(
            native
                .pose()
                .center()
                .iter()
                .all(|value| value.abs() < 0.05)
        );
        assert!(native.rms_px() <= 0.5);
    }
    assert_eq!(result.digest(), ContentDigest::sha256(result.encoded()));
    let repeat = run(&fixture, &archives, RecordedImageMode::Raw(archives.image))?;
    assert_eq!(repeat.encoded(), result.encoded());
    assert_eq!(snapshot(&fixture.root)?, before);
    Ok(())
}

#[test]
fn native_localization_receipt_keeps_durable_identity_across_owner_local_geometry_handles() -> Test
{
    let fixture = Fixture::new()?;
    let first = Archives::new()?;
    let renumbered = Archives::with_basis(GeometryBasis::new(9, 4)?)?;
    assert_eq!(first.twin_bytes, renumbered.twin_bytes);
    assert_eq!(first.atlas_bytes, renumbered.atlas_bytes);
    let result = run(&fixture, &first, RecordedImageMode::Raw(first.image))?;
    let changed = run(
        &fixture,
        &renumbered,
        RecordedImageMode::Raw(renumbered.image),
    )?;
    assert_eq!(
        result.source().decode_receipt,
        changed.source().decode_receipt
    );
    assert_eq!(result.source().exposure, changed.source().exposure);
    // GeometryBasis handles are process-local by contract. Exact twin/atlas archives,
    // source identity and actual geometry define the durable computation instead.
    assert_eq!(result.digest(), changed.digest());
    Ok(())
}

#[test]
fn native_localization_excludes_complete_masked_descriptor_support_without_changing_exposure()
-> Test {
    let mut fixture = Fixture::new()?;
    fixture.close_writer();
    let archives = Archives::new()?;
    let image = RecordedImageMode::Pinhole(LocalizationCamera {
        intrinsics: archives.image.source,
        image_domain: archives.image.source_domain,
    });
    let original = run(&fixture, &archives, image)?;
    let half_mask = fixture.mask(&[[0, 0, 48, 96]])?;
    let masked = run(&fixture, &archives, image)?;
    assert_eq!(masked.source().exposure, original.source().exposure);
    assert_eq!(
        masked.source().source_digest,
        original.source().source_digest
    );
    assert_eq!(masked.source().mask_policy, Some(half_mask));
    assert_ne!(
        masked.source().masked_luma_sha256,
        original.source().masked_luma_sha256
    );
    assert!(masked.result().selection.selected > 0);
    // The descriptor is 33x33. Black filling alone would leave boundary-centred
    // features; every admitted center must lie beyond the entire private footprint.
    assert!(
        masked
            .result()
            .query_features()
            .features()
            .iter()
            .all(|f| f.pixel[0] > 64.0)
    );
    let full_mask = fixture.mask(&[[0, 0, 96, 96]])?;
    let before = snapshot(&fixture.root)?;
    let hidden = run(&fixture, &archives, image)?;
    assert_eq!(hidden.source().exposure, original.source().exposure);
    assert_eq!(hidden.source().mask_policy, Some(full_mask));
    assert_eq!(hidden.result().selection.selected, 0);
    assert!(matches!(
        hidden.result().localization.outcome,
        LocalizationOutcome::InsufficientMatches
    ));
    assert_eq!(snapshot(&fixture.root)?, before);
    Ok(())
}

#[test]
fn native_localization_refuses_changed_privacy_and_deleted_cached_source() -> Test {
    let mut fixture = Fixture::new()?;
    fixture.close_writer();
    let archives = Archives::new()?;
    let cx = fixture.context()?;
    let owner = ImmutableRetainedSource::open(&fixture.root, read_limits(), &cx)?;
    let source =
        NativeRetainedImport::open(&owner, fixture.import.import_id)?.ok_or("native source")?;
    let changed = AtomicBool::new(false);
    let root = fixture.root.clone();
    let import = fixture.import.clone();
    let change_privacy = || {
        // Deliberate fault injection after source admission, not a production probe.
        if !changed.swap(true, Ordering::SeqCst) {
            append_mask(&root, &import, &[[0, 0, 96, 96]]).expect("inject canonical mask");
        }
        false
    };
    let mut geometry = WorkBudget::with_cancellation_probe(2_000_000_000, &change_privacy);
    assert!(
        localize_native_frame(
            &source,
            0,
            plan(&archives, RecordedImageMode::Raw(archives.image)),
            NativeLumaDecodeLimits::default(),
            &mut geometry,
            &|| false,
        )
        .is_err()
    );
    assert!(changed.load(Ordering::SeqCst));
    drop(source);
    drop(owner);
    let owner = ImmutableRetainedSource::open(&fixture.root, read_limits(), &cx)?;
    let source = NativeRetainedImport::open(&owner, fixture.import.import_id)?
        .ok_or("source before deletion")?;
    fixture.delete()?;
    let before = snapshot(&fixture.root)?;
    assert!(
        localize_native_frame(
            &source,
            0,
            plan(&archives, RecordedImageMode::Raw(archives.image)),
            NativeLumaDecodeLimits::default(),
            &mut WorkBudget::new(2_000_000_000),
            &|| false,
        )
        .is_err()
    );
    assert_eq!(snapshot(&fixture.root)?, before);
    Ok(())
}

#[test]
fn native_localization_refuses_work_exhaustion_cancellation_wrong_grid_and_missing_frame() -> Test {
    let fixture = Fixture::new()?;
    let archives = Archives::new()?;
    let before = snapshot(&fixture.root)?;
    let cx = fixture.context()?;
    let owner = ImmutableRetainedSource::open(&fixture.root, read_limits(), &cx)?;
    let source =
        NativeRetainedImport::open(&owner, fixture.import.import_id)?.ok_or("native source")?;
    let raw = plan(&archives, RecordedImageMode::Raw(archives.image));
    assert!(
        localize_native_frame(
            &source,
            0,
            raw,
            NativeLumaDecodeLimits::default(),
            &mut WorkBudget::new(0),
            &|| false,
        )
        .is_err()
    );
    let empty_decode = NativeLumaDecodeLimits {
        max_work_units: 0,
        ..Default::default()
    };
    assert!(
        localize_native_frame(
            &source,
            0,
            raw,
            empty_decode,
            &mut WorkBudget::new(2_000_000_000),
            &|| false,
        )
        .is_err()
    );
    assert!(
        localize_native_frame(
            &source,
            0,
            raw,
            NativeLumaDecodeLimits::default(),
            &mut WorkBudget::new(2_000_000_000),
            &|| true,
        )
        .is_err()
    );
    assert!(
        localize_native_frame(
            &source,
            1,
            raw,
            NativeLumaDecodeLimits::default(),
            &mut WorkBudget::new(2_000_000_000),
            &|| false,
        )
        .is_err()
    );
    let wrong_grid = RecordedImageMode::Pinhole(LocalizationCamera {
        intrinsics: PinholeIntrinsics::new(95, 96, 80.0, 80.0, 48.0, 48.0)?,
        image_domain: archives.image.source_domain,
    });
    assert!(run(&fixture, &archives, wrong_grid).is_err());
    assert_eq!(snapshot(&fixture.root)?, before);
    Ok(())
}

fn hash(value: [u8; 32]) -> String {
    ContentDigest::new(DigestAlgorithm::Sha256, value).to_text()
}

fn native_command(fixture: &Fixture, archives: &Archives, prefix: &str) -> Test<Command> {
    let twin = fixture.directory.join("property.fsstwin");
    let atlas = fixture.directory.join("property.fssatlas");
    fs::write(&twin, &archives.twin_bytes)?;
    fs::write(&atlas, &archives.atlas_bytes)?;
    let mut command = Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-file",
    ));
    command
        .args(["localize-native", "--root"])
        .arg(&fixture.root)
        .args([
            "--site",
            SITE,
            "--import-id",
            &fixture.import.import_id.to_text(),
            "--frame-index",
            "0",
            "--twin",
        ])
        .arg(twin)
        .args([
            "--twin-sha256",
            &ContentDigest::sha256(&archives.twin_bytes).to_text(),
            "--scene-sha256",
            &hash([1; 32]),
            "--property",
            "1",
            "--revision",
            "1",
            "--atlas",
        ])
        .arg(atlas)
        .args([
            "--atlas-sha256",
            &ContentDigest::sha256(&archives.atlas_bytes).to_text(),
            "--atlas-provenance-sha256",
            &hash([7; 32]),
            "--image-mode",
            "raw",
            "--camera",
            "96,96,80,80,48,48",
            "--image-domain",
            &hash([3; 32]),
            "--source-camera",
            "96,96,80,80,48,48",
            "--distortion",
            "brown,-0.1,0.001,0.0001,0.001,-0.001",
            "--maximum-radius",
            "1",
            "--calibration-sha256",
            &hash([4; 32]),
            "--luma-range",
            "full",
            "--maximum-features",
            "200",
            "--ransac-trials",
            "0",
            "--report-out",
        ])
        .arg(fixture.directory.join(format!("{prefix}.json")))
        .arg("--receipt-out")
        .arg(fixture.directory.join(format!("{prefix}.receipt")));
    Ok(command)
}

#[test]
fn native_localization_cli_runs_with_live_writer_and_exports_exact_receipt_outside_deployment()
-> Test {
    let fixture = Fixture::new()?;
    let archives = Archives::new()?;
    let mut command = native_command(&fixture, &archives, "pose")?;
    command.arg("--json");
    let before = snapshot(&fixture.root)?;
    let output = command.output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = fs::read_to_string(fixture.directory.join("pose.json"))?;
    assert_eq!(String::from_utf8(output.stdout)?.trim(), report.trim());
    assert!(report.contains("fss.native_twin_localization_report.v1"));
    assert!(report.contains("\"outcome\":\"candidates\""));
    assert!(report.contains(&fixture.import.import_id.to_text()));
    assert!(report.contains(&ContentDigest::sha256(JPEG).to_text()));
    let receipt = fs::read(fixture.directory.join("pose.receipt"))?;
    assert!(report.contains(&ContentDigest::sha256(&receipt).to_text()));
    assert_eq!(snapshot(&fixture.root)?, before);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in ["pose.json", "pose.receipt"] {
            assert_eq!(
                fs::metadata(fixture.directory.join(file))?
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }
    Ok(())
}

#[test]
fn native_localization_cli_refuses_deleted_source_without_any_export_or_storage_change() -> Test {
    let mut fixture = Fixture::new()?;
    fixture.close_writer();
    let archives = Archives::new()?;
    let mut command = native_command(&fixture, &archives, "refused")?;
    fixture.delete()?;
    let before = snapshot(&fixture.root)?;
    let output = command.output()?;
    assert!(!output.status.success());
    assert!(!fixture.directory.join("refused.json").exists());
    assert!(!fixture.directory.join("refused.receipt").exists());
    assert_eq!(snapshot(&fixture.root)?, before);
    Ok(())
}

#[test]
fn native_localization_cli_preflights_all_outputs_before_exporting_a_receipt() -> Test {
    let fixture = Fixture::new()?;
    let archives = Archives::new()?;
    let mut command = native_command(&fixture, &archives, "existing")?;
    let report = fixture.directory.join("existing.json");
    fs::write(&report, b"preserve existing report")?;
    let before = snapshot(&fixture.root)?;
    let output = command.output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(&report)?, b"preserve existing report");
    assert!(!fixture.directory.join("existing.receipt").exists());
    assert_eq!(snapshot(&fixture.root)?, before);
    Ok(())
}
