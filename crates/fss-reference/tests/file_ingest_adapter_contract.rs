#![forbid(unsafe_code)]
//! Deterministic contract tests for [`FileIngestAdapter`] (`ADP-FILE-001`).
//!
//! Asserts exact-equality behavior on:
//! 1. Clean H.264 elementary stream import with 5 capsules and chunked manifest.
//! 2. Clean MJPEG stream import with 3 capsules.
//! 3. Rejection of non-regular files (directories).
//! 4. Rejection of symlinks (`SymlinkNotAllowed`).
//! 5. Rejection of oversize files (`FileTooLarge`) leaving deployment unchanged.
//! 6. Format conflict detection between file signature and caller hint.
//! 7. Time truth: refusal of future capture hint (`CaptureHintAfterReceive`); refusal of a hint
//!    whose interval for any frame would end after receive time
//!    (`CaptureHintLatestAfterReceive`, nothing staged), and admission at exact equality.
//! 8. Chunk boundary spanning and round-trip payload reassembly via [`fetch_segment_bytes`].
//! 9. Idempotent re-import returning [`FileIngestOutcome::IdempotentExisting`].
//! 10. Absence non-certifiability over the reopened ledger the import wrote: no coverage or
//!     continuity delta, and the retained acquisition session's absence gate refuses.
//! 11. Time truth honesty: unspecified hint produces full interval with `"unknown"`,
//!     specified hint produces calculated interval with `"operator_assumption"`.
//! 12. Empty file refusal (`EmptyFile`).
//! 13. Tracking of `gap_before` across corrupted / garbage spans in MJPEG.
//! 14. Capacity pre-check refusal leaves spool and ledger completely unmodified.
//! 15. Real executed source mutation coverage.
//! 17. `chunk_bytes` above the spool object bound is invalid limits (fss-n62w2 D3).
//! 18. An oversized import manifest is refused before any stage (fss-n62w2 D3).
//! 19. A source path swapped after admission is refused (symlink TOCTOU, fss-n62w2).
//! 20. Every committed MJPEG fixture imports to exactly the generator manifest's frame spans and
//!     digests (fss-dazsb: 0xFF fill bytes before SOI belong to no frame).

use std::error::Error;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use fss_core::{
    AcquisitionError, AcquisitionStateKind, BudgetVector, CanonicalDecode, CanonicalDecoder,
    CanonicalEncode, ContentDigest, ContextAuthority, OperationId, RootAuthoritySpec,
    SensorCapsule, SensorId, StreamId, TimestampNs,
};
use fss_reference::ingest::{
    AcquisitionRetention, CaptureHint, DetectedFileFormat, FILE_IMPORT_MANIFEST_SCHEMA,
    FileFormatHint, FileIngestAdapter, FileIngestError, FileIngestLimits, FileIngestOutcome,
    FileIngestRequest, fetch_segment_bytes, sniff_format,
};
use fss_reference::media_fixture::jpeg::{build_mjpeg_manifest_json, generate_all_mjpeg_fixtures};
use fss_reference::{
    ADP_FILE_ROW_ID, ADP_REPLAY_ROW_ID, DeploymentLimits, ReferenceDeployment, ReplayCx,
    ReplayIoAuthority,
};

fn repo_root() -> Result<PathBuf, Box<dyn Error>> {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(PathBuf::from)
        .ok_or_else(|| "cannot find repo root".into())
}

fn test_cx(label: &str) -> Result<ReplayCx, Box<dyn Error>> {
    let spec = RootAuthoritySpec {
        trace_id: format!("trace:file-ingest-{label}"),
        operation_id: OperationId::parse(format!("operation:file-ingest-{label}"))?,
        principal: format!("operator:file-ingest-{label}"),
        capabilities: vec![
            ADP_FILE_ROW_ID.to_string(),
            ADP_REPLAY_ROW_ID.to_string(),
            "adp:file:001".to_string(),
        ],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::default(),
        privacy_scope: "privacy:internal".to_string(),
        retention_scope: "retention:ephemeral".to_string(),
        anchor_universe: ContentDigest::sha256(b"test-anchor-universe"),
        generation: 1,
    };
    let root_auth = ContextAuthority::new_root(spec)?;
    let scratch_root = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!(
            "test-file-ingest-cx-{label}-{}",
            std::process::id()
        ));
    fs::create_dir_all(&scratch_root)?;
    let io = ReplayIoAuthority::from_context_authority(&root_auth, scratch_root)?;
    Ok(ReplayCx::new(io))
}

fn temp_deployment_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("test-deploy-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn test_01_h264_clean_file_import() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_path = root.join("tests/fixtures/media/h264/clean.264");
    assert!(h264_path.is_file(), "clean.264 fixture must exist");

    let dep_dir = temp_deployment_dir("h264-clean")?;
    let cx = test_cx("h264-clean")?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:h264-clean", &cx)?;

    let request = FileIngestRequest::new(
        h264_path.clone(),
        SensorId::parse("sensor:cam-001")?,
        StreamId::parse("stream:h264-main")?,
    )
    .with_format_hint(FileFormatHint::AnnexB)
    .with_receive_time(TimestampNs(2_000_000_000));

    let receipt = FileIngestAdapter::ingest(request, &cx, &mut deployment)?;

    assert_eq!(receipt.outcome, FileIngestOutcome::New);
    assert_eq!(receipt.format, DetectedFileFormat::AnnexB);
    assert_eq!(receipt.capsule_count, 5);
    assert_eq!(receipt.manifest.segment_spans.len(), 5);
    assert_eq!(receipt.manifest.ordered_chunks.len(), 1);
    assert_eq!(receipt.chunk_count, 1);
    assert_eq!(receipt.input_bytes, fs::metadata(&h264_path)?.len());
    assert_eq!(
        receipt.input_sha256,
        ContentDigest::sha256(&fs::read(&h264_path)?)
    );

    // Root publication slot check
    let visible_root = deployment
        .publisher()
        .root(&receipt.root_slot)
        .ok_or("root slot fi-<id> must be published")?;
    assert_eq!(visible_root.root, receipt.import_root);
    assert_eq!(visible_root.slot, receipt.root_slot);

    // Verify final batch moves file_import to generation 2
    let ledger = deployment.effects_and_ledger().1;
    let final_batch = ledger.batches().last().ok_or("ledger must have batches")?;
    let import_delta = final_batch
        .deltas
        .iter()
        .find(|d| d.family == "file_import")
        .ok_or("final batch must contain file_import delta")?;
    assert_eq!(import_delta.new_generation, 2);

    // Verify all 5 capsules can be read and decoded from the publisher spool
    for (i, seg) in receipt.manifest.segment_spans.iter().enumerate() {
        let capsule = &receipt.capsules[i];
        let object_id = format!("object:capsule:{}", capsule.capsule_id.as_str());
        let payload_digest = deployment
            .effects_and_ledger()
            .1
            .batches()
            .iter()
            .flat_map(|batch| &batch.deltas)
            .find(|delta| delta.family == "sensor_capsule" && delta.object_id.as_str() == object_id)
            .ok_or("capsule must have a published ledger payload")?
            .payload_digest;
        let capsule_bytes = deployment.publisher().spool().read(payload_digest)?;
        let mut decoder = CanonicalDecoder::new(&capsule_bytes);
        let decoded = SensorCapsule::decode_canonical(&mut decoder)?;
        assert_eq!(&decoded.capsule_id, &seg.capsule_id);
        assert_eq!(decoded.source_digest, seg.segment_sha256);
        assert_eq!(decoded.frame_count, 1);
        assert_eq!(decoded.source_bytes, seg.len);
    }

    Ok(())
}

#[test]
fn test_02_mjpeg_clean_file_import() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let mjpeg_path = root.join("tests/fixtures/media/mjpeg/mjpeg_clean_3frames.mjpeg");
    assert!(mjpeg_path.is_file(), "mjpeg fixture must exist");

    let dep_dir = temp_deployment_dir("mjpeg-clean")?;
    let cx = test_cx("mjpeg-clean")?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:mjpeg-clean", &cx)?;

    let request = FileIngestRequest::new(
        mjpeg_path.clone(),
        SensorId::parse("sensor:cam-mjpeg")?,
        StreamId::parse("stream:mjpeg-live")?,
    )
    .with_receive_time(TimestampNs(2_000_000_000));

    let receipt = FileIngestAdapter::ingest(request, &cx, &mut deployment)?;

    assert_eq!(receipt.outcome, FileIngestOutcome::New);
    assert_eq!(receipt.format, DetectedFileFormat::JpegStream);
    assert_eq!(receipt.capsule_count, 3);
    assert_eq!(receipt.manifest.segment_spans.len(), 3);
    assert_eq!(receipt.input_bytes, fs::metadata(&mjpeg_path)?.len());

    Ok(())
}

#[test]
fn test_03_non_regular_file_refusal() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let dir_path = root.join("tests/fixtures/media");

    let dep_dir = temp_deployment_dir("dir-refusal")?;
    let cx = test_cx("dir-refusal")?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:dir-refusal", &cx)?;

    let request = FileIngestRequest::new(
        dir_path.clone(),
        SensorId::parse("sensor:cam-001")?,
        StreamId::parse("stream:h264")?,
    );

    match FileIngestAdapter::ingest(request, &cx, &mut deployment) {
        Err(FileIngestError::NotRegularFile { path }) => {
            assert_eq!(path, dir_path);
        }
        other => return Err(format!("expected NotRegularFile, got {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_04_symlink_refusal() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let target = root.join("tests/fixtures/media/h264/clean.264");

    let dep_dir = temp_deployment_dir("symlink-refusal")?;
    let cx = test_cx("symlink-refusal")?;
    let link_path = cx.root_dir().join("clean_symlink.264");
    let _ = fs::remove_file(&link_path);
    symlink(&target, &link_path)?;

    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:symlink-refusal", &cx)?;

    let request = FileIngestRequest::new(
        link_path.clone(),
        SensorId::parse("sensor:cam-001")?,
        StreamId::parse("stream:h264")?,
    );

    match FileIngestAdapter::ingest(request, &cx, &mut deployment) {
        Err(FileIngestError::SymlinkNotAllowed { path }) => {
            assert_eq!(path, link_path);
        }
        other => return Err(format!("expected SymlinkNotAllowed, got {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_05_oversize_file_refusal() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_path = root.join("tests/fixtures/media/h264/clean.264");
    let file_len = fs::metadata(&h264_path)?.len();

    let dep_dir = temp_deployment_dir("oversize-refusal")?;
    let cx = test_cx("oversize-refusal")?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:oversize-refusal", &cx)?;

    let initial_objects = deployment.publisher().spool().object_count();

    let mut request = FileIngestRequest::new(
        h264_path.clone(),
        SensorId::parse("sensor:cam-001")?,
        StreamId::parse("stream:h264")?,
    );
    request.limits.max_file_bytes = file_len - 1; // 1 byte too small

    match FileIngestAdapter::ingest(request, &cx, &mut deployment) {
        Err(FileIngestError::FileTooLarge { path, len, max }) => {
            assert_eq!(path, h264_path);
            assert_eq!(len, file_len);
            assert_eq!(max, file_len - 1);
        }
        other => return Err(format!("expected FileTooLarge, got {other:?}").into()),
    }

    // Verify deployment object count remains unchanged
    assert_eq!(
        deployment.publisher().spool().object_count(),
        initial_objects
    );

    Ok(())
}

#[test]
fn test_06_format_conflict_refusal() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_path = root.join("tests/fixtures/media/h264/clean.264");

    let dep_dir = temp_deployment_dir("format-conflict")?;
    let cx = test_cx("format-conflict")?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:format-conflict", &cx)?;

    let request = FileIngestRequest::new(
        h264_path,
        SensorId::parse("sensor:cam-001")?,
        StreamId::parse("stream:h264")?,
    )
    .with_format_hint(FileFormatHint::JpegStream); // Intentional mismatch

    match FileIngestAdapter::ingest(request, &cx, &mut deployment) {
        Err(FileIngestError::FormatConflict { hint, detected }) => {
            assert_eq!(hint, FileFormatHint::JpegStream);
            assert_eq!(detected, DetectedFileFormat::AnnexB);
        }
        other => return Err(format!("expected FormatConflict, got {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_07_capture_hint_after_receive_refusal() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_path = root.join("tests/fixtures/media/h264/clean.264");

    let dep_dir = temp_deployment_dir("hint-future")?;
    let cx = test_cx("hint-future")?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:hint-future", &cx)?;

    let receive_time = TimestampNs(1_000_000_000);
    let future_start = TimestampNs(receive_time.0 + 1_000_000_000); // 1s in the future

    let hint = CaptureHint::new(future_start, 500_000, 30.0)?;

    let request = FileIngestRequest::new(
        h264_path,
        SensorId::parse("sensor:cam-001")?,
        StreamId::parse("stream:h264")?,
    )
    .with_receive_time(receive_time)
    .with_capture_hint(hint);

    match FileIngestAdapter::ingest(request, &cx, &mut deployment) {
        Err(FileIngestError::CaptureHintAfterReceive {
            hint_start,
            receive_time: rec,
        }) => {
            assert_eq!(hint_start, future_start);
            assert_eq!(rec, receive_time);
        }
        other => return Err(format!("expected CaptureHintAfterReceive, got {other:?}").into()),
    }

    Ok(())
}

/// Ingests `clean.264` (5 access units) with `hint` into a fresh deployment and reports the
/// outcome together with whether the spool, ledger and published roots were left untouched.
fn ingest_clean_h264_with_hint(
    label: &str,
    receive_time: TimestampNs,
    hint: CaptureHint,
) -> Result<
    (
        Result<fss_reference::ingest::FileIngestReceipt, FileIngestError>,
        bool,
    ),
    Box<dyn Error>,
> {
    let root = repo_root()?;
    let dep_dir = temp_deployment_dir(label)?;
    let cx = test_cx(label)?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, &format!("site:deploy:{label}"), &cx)?;
    let objects_before = deployment.publisher().spool().object_count();
    let bytes_before = deployment.publisher().spool().occupied_bytes();
    let batches_before = deployment.ledger().batches().len();

    let request = FileIngestRequest::new(
        root.join("tests/fixtures/media/h264/clean.264"),
        SensorId::parse("sensor:cam-roeq0")?,
        StreamId::parse("stream:h264-roeq0")?,
    )
    .with_format_hint(FileFormatHint::AnnexB)
    .with_receive_time(receive_time)
    .with_capture_hint(hint);
    let outcome = FileIngestAdapter::ingest(request, &cx, &mut deployment);

    let untouched = deployment.publisher().spool().object_count() == objects_before
        && deployment.publisher().spool().occupied_bytes() == bytes_before
        && deployment.ledger().batches().len() == batches_before;
    Ok((outcome, untouched))
}

#[test]
fn test_07b_capture_hint_latest_after_receive_refused_before_any_stage()
-> Result<(), Box<dyn Error>> {
    // fss-roeq0 (owner decision: REFUSE, never clamp). The bead's reproducer: the hint starts
    // 1 ns before arrival, so segment 0's interval [start - 1 ms, start + 1 ms] would end after
    // receive_time. Refused before the adapter accepts, with nothing staged and no batch.
    let receive_time = TimestampNs(2_000_000_000);
    let start = TimestampNs(receive_time.0 - 1);
    let hint = CaptureHint::new(start, 1_000_000, 30.0)?;
    let (outcome, untouched) = ingest_clean_h264_with_hint("roeq0-first", receive_time, hint)?;
    match outcome {
        Err(
            error @ FileIngestError::CaptureHintLatestAfterReceive {
                hint_start,
                segment_index,
                capture_latest,
                receive_time: rec,
            },
        ) => {
            assert_eq!(hint_start, start);
            assert_eq!(segment_index, 0);
            assert_eq!(capture_latest, TimestampNs(start.0 + 1_000_000));
            assert_eq!(rec, receive_time);
            assert_eq!(
                error.stable_id(),
                Some("ERR-INGEST-CAPTURE-HINT-AFTER-RECEIVE-001")
            );
        }
        other => {
            return Err(format!("expected CaptureHintLatestAfterReceive, got {other:?}").into());
        }
    }
    assert!(
        untouched,
        "a refused hint must stage nothing and append no batch"
    );

    // A later frame overflowing: at 25 fps the 5th access unit (index 4) is nominally 160 ms
    // after start, so start = receive - 160 ms with 1 ns uncertainty overflows only there.
    let start = TimestampNs(receive_time.0 - 160_000_000);
    let hint = CaptureHint::new(start, 1, 25.0)?;
    let (outcome, untouched) = ingest_clean_h264_with_hint("roeq0-last", receive_time, hint)?;
    match outcome {
        Err(FileIngestError::CaptureHintLatestAfterReceive {
            segment_index,
            capture_latest,
            ..
        }) => {
            assert_eq!(segment_index, 4);
            assert_eq!(capture_latest, TimestampNs(receive_time.0 + 1));
        }
        other => {
            return Err(format!("expected CaptureHintLatestAfterReceive, got {other:?}").into());
        }
    }
    assert!(
        untouched,
        "a refused hint must stage nothing and append no batch"
    );
    Ok(())
}

#[test]
fn test_07c_capture_hint_latest_equal_to_receive_is_admitted() -> Result<(), Box<dyn Error>> {
    // Boundary (fss-roeq0): the last interval ending exactly at receive_time is admitted, and
    // every capsule's capture.latest stays <= receive_time.
    let receive_time = TimestampNs(2_000_000_000);
    let uncertainty: i128 = 250_000;
    let start = TimestampNs(receive_time.0 - 160_000_000 - uncertainty);
    let hint = CaptureHint::new(start, uncertainty as u64, 25.0)?;
    let (outcome, untouched) = ingest_clean_h264_with_hint("roeq0-equal", receive_time, hint)?;
    let receipt = outcome?;
    assert!(!untouched, "an admitted import commits");
    assert_eq!(receipt.capsule_count, 5);
    assert_eq!(receipt.capture_time_label, "operator_assumption");
    for capsule in &receipt.capsules {
        assert!(capsule.capture.latest <= receive_time);
    }
    let last = receipt.capsules.last().ok_or("five capsules expected")?;
    assert_eq!(last.capture.latest, receive_time);
    Ok(())
}

#[test]
fn test_07d_first_entirely_late_sample_reports_its_index() -> Result<(), Box<dyn Error>> {
    let start = TimestampNs(5_000_000_000);
    for index in 1..5 {
        let latest = start.0 + 40_000_000 * index as i128;
        let receive = TimestampNs(latest - 1);
        let (outcome, untouched) = ingest_clean_h264_with_hint(
            &format!("t191-late-{index}"),
            receive,
            CaptureHint::new(start, 0, 25.0)?,
        )?;
        assert!(untouched);
        match outcome {
            Err(FileIngestError::CaptureHintLatestAfterReceive {
                segment_index,
                capture_latest,
                hint_start,
                receive_time,
            }) => {
                assert_eq!(
                    (segment_index, capture_latest),
                    (index, TimestampNs(latest))
                );
                assert_eq!((hint_start, receive_time), (start, receive));
            }
            _ => return Err("a late access unit must identify that unit".into()),
        }
    }
    Ok(())
}

#[test]
fn test_07e_unrepresentable_timing_never_stages_or_commits() -> Result<(), Box<dyn Error>> {
    // At the last representable receive time, clamping any of these would
    // silently turn a late capture into an admissible one.
    let max = i128::MAX;
    for (label, start, width, rate, index) in [
        ("start", max, 1, 25.0, 0),
        ("center", max - 159_999_999, 0, 25.0, 4),
        ("radius", max - 160_000_000, 1, 25.0, 4),
        ("limit", 0, 0, 1_000_000_000.0 / 2.0_f64.powi(127), 1),
        ("range", 0, 0, 1.0e-200, 1),
        ("infinite", 0, 0, f64::MIN_POSITIVE, 1),
    ] {
        let hint = CaptureHint::new(TimestampNs(start), width, rate)?;
        let (outcome, untouched) =
            ingest_clean_h264_with_hint(&format!("t191-{label}"), TimestampNs(max), hint)?;
        assert!(untouched, "{label} staged source or appended a batch");
        let Err(error) = outcome else {
            return Err(format!("accepted {label}").into());
        };
        assert_eq!(
            error.stable_id(),
            Some("ERR-INGEST-CAPTURE-HINT-INVALID-001")
        );
        assert!(
            matches!(error, FileIngestError::InvalidCaptureHint { ref detail }
            if detail.contains(&format!("segment {index}")))
        );
    }

    // Direct callers may have filled in the public struct without using new().
    for (index, rate) in [0.0, -1.0, f64::NAN, f64::INFINITY].into_iter().enumerate() {
        let hint = CaptureHint {
            start_ns: TimestampNs(0),
            uncertainty_ns: 1,
            assumed_fps: rate,
        };
        let (outcome, untouched) =
            ingest_clean_h264_with_hint(&format!("t191-invalid-{index}"), TimestampNs(max), hint)?;
        assert!(matches!(
            outcome,
            Err(FileIngestError::InvalidCaptureHint { .. })
        ));
        assert!(untouched);
    }
    Ok(())
}

#[test]
fn test_07f_media_clock_controls_reordered_samples_and_survives_reopen()
-> Result<(), Box<dyn Error>> {
    // The pinned testsrc2 MP4 has ten 5 Hz samples. Its stts + ctts tables
    // give these presentation ordinals in file order at 10,240 ticks/s.
    let ordinals = [0_i128, 3, 1, 2, 4, 5, 6, 8, 7, 9];
    let movie = repo_root()?.join("crates/fss-container/tests/fixtures/interleaved_av.mp4");
    let raw = fs::read(&movie)?;
    let root = temp_deployment_dir("t191-container")?;
    let cx = test_cx("t191-container")?;
    let site = "site:deploy:t191-container";
    let mut dep = ReferenceDeployment::open(&root, site, &cx)?;
    let start = i128::MAX - 1_800_000_000 - 7;
    let request = |start| -> Result<FileIngestRequest, Box<dyn Error>> {
        Ok(FileIngestRequest::new(
            movie.clone(),
            SensorId::parse("sensor:sample")?,
            StreamId::parse("stream:sample")?,
        )
        .with_format_hint(FileFormatHint::Mp4Avc)
        .with_receive_time(TimestampNs(i128::MAX))
        // A finite frame rate unusable on raw elementary streams. MP4
        // supplies exact timestamps and must not use this rate.
        .with_capture_hint(CaptureHint::new(TimestampNs(start), 7, 1.0e-200)?))
    };
    let count = dep.publisher().spool().object_count();
    let batches = dep.ledger().batches().len();
    let err = FileIngestAdapter::ingest(request(start + 1)?, &cx, &mut dep);
    assert!(
        matches!(err, Err(FileIngestError::InvalidCaptureHint { ref detail })
        if detail.contains("segment 9"))
    );
    assert_eq!(dep.publisher().spool().object_count(), count);
    assert_eq!(dep.ledger().batches().len(), batches);

    let receipt = FileIngestAdapter::ingest(request(start)?, &cx, &mut dep)?;
    drop(dep);
    let reopened = ReferenceDeployment::open(&root, site, &cx)?;
    assert_eq!(receipt.capsules.len(), ordinals.len());
    for (i, (capsule, ordinal)) in receipt.capsules.iter().zip(ordinals).enumerate() {
        let at = start + ordinal * 200_000_000;
        assert_eq!(capsule.capture.earliest, TimestampNs(at - 7));
        assert_eq!(capsule.capture.latest, TimestampNs(at + 7));
        assert_eq!(capsule.clock_basis, fss_core::ClockBasis::Estimated);
        let span = &receipt.manifest.segment_spans[i];
        let retained = fetch_segment_bytes(&receipt.manifest, &reopened, i)?;
        assert_eq!(
            retained.as_slice(),
            &raw[span.offset as usize..(span.offset + span.len) as usize]
        );
    }
    Ok(())
}

#[test]
fn test_08_chunking_and_fetch_segment_bytes() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_path = root.join("tests/fixtures/media/h264/clean.264");
    let raw_bytes = fs::read(&h264_path)?;

    let dep_dir = temp_deployment_dir("chunking-fetch")?;
    let cx = test_cx("chunking-fetch")?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:chunking-fetch", &cx)?;

    let mut request = FileIngestRequest::new(
        h264_path,
        SensorId::parse("sensor:cam-001")?,
        StreamId::parse("stream:h264")?,
    )
    .with_receive_time(TimestampNs(2_000_000_000));
    request.limits.chunk_bytes = 512; // Small chunks so a ~2.6KB file creates 6 chunks

    let receipt = FileIngestAdapter::ingest(request, &cx, &mut deployment)?;

    assert!(
        receipt.manifest.ordered_chunks.len() > 1,
        "must have split into multiple chunks"
    );

    // Verify round-trip reassembly for every single segment
    for i in 0..receipt.manifest.segment_spans.len() {
        let span = &receipt.manifest.segment_spans[i];
        let fetched_bytes = fetch_segment_bytes(&receipt.manifest, &deployment, i)?;
        let expected_bytes = &raw_bytes[span.offset as usize..(span.offset + span.len) as usize];
        assert_eq!(
            fetched_bytes.as_slice(),
            expected_bytes,
            "segment {i} reassembled bytes must match original file slice exactly"
        );
        assert_eq!(
            ContentDigest::sha256(&fetched_bytes),
            span.segment_sha256,
            "segment {i} reassembled digest must match span digest"
        );
    }

    Ok(())
}

#[test]
fn test_09_idempotent_reimport() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_path = root.join("tests/fixtures/media/h264/clean.264");

    let dep_dir = temp_deployment_dir("idempotent")?;
    let cx = test_cx("idempotent")?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:idempotent", &cx)?;

    let request1 = FileIngestRequest::new(
        h264_path.clone(),
        SensorId::parse("sensor:cam-001")?,
        StreamId::parse("stream:h264")?,
    )
    .with_receive_time(TimestampNs(2_000_000_000));

    // Ingest 1
    let receipt1 = FileIngestAdapter::ingest(request1, &cx, &mut deployment)?;
    assert_eq!(receipt1.outcome, FileIngestOutcome::New);

    let batches_after_first = deployment.effects_and_ledger().1.batches().len();

    // Ingest 2 (idempotent retry with exact same parameters)
    let request2 = FileIngestRequest::new(
        h264_path,
        SensorId::parse("sensor:cam-001")?,
        StreamId::parse("stream:h264")?,
    )
    .with_receive_time(TimestampNs(2_000_000_000));
    let receipt2 = FileIngestAdapter::ingest(request2, &cx, &mut deployment)?;

    assert_eq!(receipt2.outcome, FileIngestOutcome::IdempotentExisting);
    assert_eq!(receipt1.manifest_digest, receipt2.manifest_digest);
    assert_eq!(receipt1.import_root, receipt2.import_root);

    // Verify ledger did NOT advance or record new batches
    let batches_after_second = deployment.effects_and_ledger().1.batches().len();
    assert_eq!(
        batches_after_first, batches_after_second,
        "idempotent re-import must not append new batches to ledger"
    );

    Ok(())
}

/// test_10 (rewritten, fss-n62w2): the absence question is asked of the deployment the import
/// actually wrote, reopened from disk, not of a fresh store that never saw it. Expected (module
/// docs "Time Truth Discipline" and "Acquisition lifecycle"): the reopened ledger holds the
/// complete import (its manifest batch moves `object:file-import:<id>` to generation 2) and no
/// coverage or continuity delta of any kind; the acquisition session retained in the completing
/// batch replays, and its core absence gate refuses with `AbsenceClaimForbidden` in a state that
/// is not `ContinuityVerified`; the receipt agrees (`absence_certifiable: false`).
#[test]
fn test_10_absence_query_not_certifiable() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_path = root.join("tests/fixtures/media/h264/clean.264");

    let dep_dir = temp_deployment_dir("absence-test")?;
    let cx = test_cx("absence-test")?;
    let receipt = {
        let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:absence-test", &cx)?;
        let request = FileIngestRequest::new(
            h264_path,
            SensorId::parse("sensor:cam-001")?,
            StreamId::parse("stream:h264")?,
        )
        .with_receive_time(TimestampNs(2_000_000_000));
        FileIngestAdapter::ingest(request, &cx, &mut deployment)?
    };
    assert!(
        !receipt.absence_certifiable,
        "a file import never certifies absence"
    );

    // The real ledger, reopened from disk.
    let deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:absence-test", &cx)?;
    let hex: String = receipt
        .import_identity
        .bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let manifest_batch = format!("batch:file-import:{hex}:manifest");
    let import_object = format!("object:file-import:{hex}");
    let completing = deployment
        .ledger()
        .batches()
        .iter()
        .find(|b| b.batch_id.as_str() == manifest_batch)
        .ok_or("the reopened ledger must hold the import's completing batch")?;
    assert!(
        completing.deltas.iter().any(|d| d.family == "file_import"
            && d.object_id.as_str() == import_object
            && d.new_generation == 2),
        "the completing batch moves the import to generation 2"
    );
    let mut capsule_deltas = 0_usize;
    for batch in deployment.ledger().batches() {
        for delta in &batch.deltas {
            assert!(
                !delta.family.contains("coverage") && !delta.family.contains("continuity"),
                "file import committed a {} delta in {}",
                delta.family,
                batch.batch_id.as_str()
            );
            if delta.family == "sensor_capsule" {
                capsule_deltas += 1;
            }
        }
    }
    assert_eq!(
        capsule_deltas, receipt.capsule_count,
        "every imported capsule is in the reopened ledger"
    );

    // The absence gate over the session retained in that batch.
    let retained = AcquisitionRetention::open(&deployment, receipt.import_identity)?;
    let history = retained
        .history()
        .ok_or("the completing batch must retain the acquisition session")?;
    assert!(history.retained());
    assert_ne!(history.terminal(), AcquisitionStateKind::ContinuityVerified);
    match history.absence_claim() {
        Err(AcquisitionError::AbsenceClaimForbidden { state, .. }) => {
            assert_eq!(state, history.terminal());
        }
        other => {
            return Err(format!("expected AbsenceClaimForbidden, got {other:?}").into());
        }
    }

    Ok(())
}

#[test]
fn test_11_time_truth_unspecified_vs_specified() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_path = root.join("tests/fixtures/media/h264/clean.264");

    let dep_dir = temp_deployment_dir("time-truth")?;
    let cx = test_cx("time-truth")?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:time-truth", &cx)?;

    let receive_time = TimestampNs(20_000_000_000);

    // 1. Ingest without capture hint
    let request_unspecified = FileIngestRequest::new(
        h264_path.clone(),
        SensorId::parse("sensor:cam-time-1")?,
        StreamId::parse("stream:h264-unspec")?,
    )
    .with_receive_time(receive_time);

    let receipt1 = FileIngestAdapter::ingest(request_unspecified, &cx, &mut deployment)?;
    assert_eq!(receipt1.capture_time_label, "unknown");

    for capsule in &receipt1.capsules {
        assert_eq!(capsule.capture.earliest, TimestampNs(0));
        assert_eq!(capsule.capture.latest, receive_time);
    }

    // A capture hint starting before the epoch is refused typed (owner decision (a)):
    // never clamped into a fabricated window.
    let negative_hint = CaptureHint::new(TimestampNs(-1_000_000_000), 250_000, 25.0)?;
    let request_negative = FileIngestRequest::new(
        h264_path.clone(),
        SensorId::parse("sensor:cam-time-3")?,
        StreamId::parse("stream:h264-negative")?,
    )
    .with_receive_time(receive_time)
    .with_capture_hint(negative_hint);
    match FileIngestAdapter::ingest(request_negative, &cx, &mut deployment) {
        Err(FileIngestError::InvalidCaptureHint { detail }) => {
            assert!(
                detail.contains("non-negative"),
                "unexpected detail: {detail}"
            );
        }
        other => return Err(format!("expected InvalidCaptureHint, got {other:?}").into()),
    }

    // 2. Ingest with capture hint inside the representable window
    let hint_start = TimestampNs(receive_time.0 - 10_000_000_000); // 10s ago, still positive
    let hint = CaptureHint::new(hint_start, 250_000, 25.0)?;

    let request_specified = FileIngestRequest::new(
        h264_path,
        SensorId::parse("sensor:cam-time-2")?,
        StreamId::parse("stream:h264-spec")?,
    )
    .with_receive_time(receive_time)
    .with_capture_hint(hint);

    let receipt2 = FileIngestAdapter::ingest(request_specified, &cx, &mut deployment)?;
    assert_eq!(receipt2.capture_time_label, "operator_assumption");

    let frame_period_ns: i128 = 40_000_000;
    for (i, capsule) in receipt2.capsules.iter().enumerate() {
        let nominal = hint_start.0 + (i as i128) * frame_period_ns;
        let expected_earliest = TimestampNs(nominal - 250_000);
        let expected_latest = TimestampNs(nominal + 250_000);
        assert_eq!(capsule.capture.earliest, expected_earliest);
        assert_eq!(capsule.capture.latest, expected_latest);
    }

    Ok(())
}

#[test]
fn test_12_empty_file_refusal() -> Result<(), Box<dyn Error>> {
    let dep_dir = temp_deployment_dir("empty-file")?;
    let cx = test_cx("empty-file")?;
    let empty_file_path = cx.root_dir().join("empty.bin");
    fs::write(&empty_file_path, b"")?;

    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:empty-file", &cx)?;

    let request = FileIngestRequest::new(
        empty_file_path.clone(),
        SensorId::parse("sensor:cam-001")?,
        StreamId::parse("stream:h264")?,
    );

    match FileIngestAdapter::ingest(request, &cx, &mut deployment) {
        Err(FileIngestError::EmptyFile { path }) => {
            assert_eq!(path, empty_file_path);
        }
        other => return Err(format!("expected EmptyFile, got {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_13_mjpeg_garbage_tracks_gap_before() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let mjpeg_path = root.join("tests/fixtures/media/mjpeg/mjpeg_garbage_between_frames.mjpeg");
    assert!(mjpeg_path.is_file(), "mjpeg garbage fixture must exist");

    let dep_dir = temp_deployment_dir("mjpeg-garbage")?;
    let cx = test_cx("mjpeg-garbage")?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:mjpeg-garbage", &cx)?;

    let request = FileIngestRequest::new(
        mjpeg_path,
        SensorId::parse("sensor:cam-mjpeg-gap")?,
        StreamId::parse("stream:mjpeg-gap")?,
    )
    .with_receive_time(TimestampNs(2_000_000_000));

    let receipt = FileIngestAdapter::ingest(request, &cx, &mut deployment)?;

    // Frames 1 and 2 follow garbage spans; frame 0 does not (3-frame fixture).
    assert_eq!(receipt.manifest.segment_spans.len(), 3);
    assert!(!receipt.manifest.segment_spans[0].gap_before);
    assert!(
        receipt.manifest.segment_spans[1].gap_before
            && receipt.manifest.segment_spans[2].gap_before,
        "segments after garbage spans must have gap_before == true"
    );

    Ok(())
}

#[test]
fn test_14_capacity_rejection_leaves_state_clean() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_path = root.join("tests/fixtures/media/h264/clean.264");

    let dep_dir = temp_deployment_dir("capacity-clean")?;
    let cx = test_cx("capacity-clean")?;
    let mut dep_limits = DeploymentLimits::standard();
    dep_limits.spool_total_max_bytes = 100; // Far too small for 2.6KB file + metadata
    dep_limits.scan_max_objects = dep_limits.spool_max_objects;

    let mut deployment = ReferenceDeployment::open_with_limits(
        &dep_dir,
        "site:deploy:capacity-clean",
        dep_limits,
        &cx,
    )?;

    let initial_objects = deployment.publisher().spool().object_count();
    let initial_bytes = deployment.publisher().spool().occupied_bytes();

    let request = FileIngestRequest::new(
        h264_path,
        SensorId::parse("sensor:cam-cap")?,
        StreamId::parse("stream:h264-cap")?,
    );

    match FileIngestAdapter::ingest(request, &cx, &mut deployment) {
        Err(FileIngestError::SpoolCapacityExceeded { .. }) => {
            // Expected capacity rejection
        }
        other => return Err(format!("expected SpoolCapacityExceeded, got {other:?}").into()),
    }

    // Verify spool and ledger are pristine
    assert_eq!(
        deployment.publisher().spool().object_count(),
        initial_objects
    );
    assert_eq!(
        deployment.publisher().spool().occupied_bytes(),
        initial_bytes
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// Executed Mutation Killers
// ---------------------------------------------------------------------------

#[test]
fn test_m01_kill_sniffer_annexb_detection() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = [0x00, 0x00, 0x01, 0x67, 0x42, 0x00];
    let (detected, _) = sniff_format(&bytes).map_err(|e| format!("must detect AnnexB: {e:?}"))?;
    assert_eq!(detected, DetectedFileFormat::AnnexB);
    Ok(())
}

#[test]
fn test_m02_kill_sniffer_jpeg_detection() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    let (detected, _) =
        sniff_format(&bytes).map_err(|e| format!("must detect JpegStream: {e:?}"))?;
    assert_eq!(detected, DetectedFileFormat::JpegStream);
    Ok(())
}

#[test]
fn test_m03_kill_sniffer_rtpplay_detection() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = b"#!rtpplay1.0 127.0.0.1/5004\n";
    let (detected, _) = sniff_format(bytes).map_err(|e| format!("must detect RtpPlay: {e:?}"))?;
    assert_eq!(detected, DetectedFileFormat::RtpPlay);
    Ok(())
}

#[test]
fn test_m04_kill_file_import_manifest_schema_pin() {
    assert_eq!(FILE_IMPORT_MANIFEST_SCHEMA, "fss.file_import.manifest.v1");
}

#[test]
fn test_m05_kill_fetch_segment_bounds_check() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_path = root.join("tests/fixtures/media/h264/clean.264");

    let dep_dir = temp_deployment_dir("m05-bounds")?;
    let cx = test_cx("m05-bounds")?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:m05-bounds", &cx)?;

    let request = FileIngestRequest::new(
        h264_path,
        SensorId::parse("sensor:cam-001")?,
        StreamId::parse("stream:h264")?,
    )
    .with_receive_time(TimestampNs(2_000_000_000));

    let receipt = FileIngestAdapter::ingest(request, &cx, &mut deployment)?;

    // Segment index out of bounds must return SegmentIndexOutOfBounds
    match fetch_segment_bytes(&receipt.manifest, &deployment, 9999) {
        Err(FileIngestError::SegmentIndexOutOfBounds { index, count }) => {
            assert_eq!(index, 9999);
            assert_eq!(count, receipt.manifest.segment_spans.len());
        }
        other => return Err(format!("expected SegmentIndexOutOfBounds, got {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_15_receive_time_must_be_explicit() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_path = root.join("tests/fixtures/media/h264/clean.264");

    let dep_dir = temp_deployment_dir("receive-time-explicit")?;
    let cx = test_cx("receive-time-explicit")?;
    let mut deployment =
        ReferenceDeployment::open(&dep_dir, "site:deploy:receive-time-explicit", &cx)?;

    // No with_receive_time: the adapter must refuse rather than fabricate 1 s precision
    // (review-2036 finding (b): receive_time comes from the caller, never a default).
    let request = FileIngestRequest::new(
        h264_path,
        SensorId::parse("sensor:cam-recv")?,
        StreamId::parse("stream:h264-recv")?,
    );

    match FileIngestAdapter::ingest(request, &cx, &mut deployment) {
        Err(FileIngestError::MissingReceiveTime {}) => {}
        other => return Err(format!("expected MissingReceiveTime, got {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_15_zero_chunk_bytes_refused_typed() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_path = root.join("tests/fixtures/media/h264/clean.264");

    let dep_dir = temp_deployment_dir("zero-chunk")?;
    let cx = test_cx("zero-chunk")?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:zero-chunk", &cx)?;

    let limits = FileIngestLimits {
        chunk_bytes: 0,
        ..FileIngestLimits::standard()
    };
    let request = FileIngestRequest::new(
        h264_path,
        SensorId::parse("sensor:cam-zero")?,
        StreamId::parse("stream:h264-zero")?,
    )
    .with_limits(limits)
    .with_receive_time(TimestampNs(2_000_000_000));

    match FileIngestAdapter::ingest(request, &cx, &mut deployment) {
        Err(FileIngestError::InvalidLimits { detail }) => {
            assert!(
                detail.contains("chunk_bytes"),
                "unexpected detail: {detail}"
            );
        }
        other => return Err(format!("expected InvalidLimits, got {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_16_file_too_large_for_limit_refused_typed() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_path = root.join("tests/fixtures/media/h264/clean.264");
    let file_len = fs::metadata(&h264_path)?.len();

    let dep_dir = temp_deployment_dir("bounded-read")?;
    let cx = test_cx("bounded-read")?;
    let mut deployment = ReferenceDeployment::open(&dep_dir, "site:deploy:bounded-read", &cx)?;

    // max_file_bytes below the fixture size: refusal must come from the stat check
    // (FileTooLarge) BEFORE any read; the read itself must be bounded by that limit.
    let limits = FileIngestLimits {
        max_file_bytes: file_len - 1,
        ..FileIngestLimits::standard()
    };
    let request = FileIngestRequest::new(
        h264_path,
        SensorId::parse("sensor:cam-bounded")?,
        StreamId::parse("stream:h264-bounded")?,
    )
    .with_limits(limits)
    .with_receive_time(TimestampNs(2_000_000_000));

    match FileIngestAdapter::ingest(request, &cx, &mut deployment) {
        Err(FileIngestError::FileTooLarge { .. }) => {}
        other => return Err(format!("expected FileTooLarge, got {other:?}").into()),
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// fss-n62w2: object bound, oversized metadata, source-open race
// ---------------------------------------------------------------------------

/// Deployment whose spool admits objects of at most `object_max` bytes.
fn deployment_with_object_bound(
    label: &str,
    object_max: u64,
    cx: &ReplayCx,
) -> Result<ReferenceDeployment, Box<dyn Error>> {
    let dep_dir = temp_deployment_dir(label)?;
    let limits = DeploymentLimits {
        spool_object_max_bytes: object_max,
        ..DeploymentLimits::standard()
    };
    Ok(ReferenceDeployment::open_with_limits(
        &dep_dir,
        &format!("site:deploy:{label}"),
        limits,
        cx,
    )?)
}

fn h264_request(label: &str, chunk_bytes: u64) -> Result<FileIngestRequest, Box<dyn Error>> {
    let limits = FileIngestLimits {
        chunk_bytes,
        ..FileIngestLimits::standard()
    };
    Ok(FileIngestRequest::new(
        repo_root()?.join("tests/fixtures/media/h264/clean.264"),
        SensorId::parse(format!("sensor:{label}"))?,
        StreamId::parse(format!("stream:{label}"))?,
    )
    .with_limits(limits)
    .with_receive_time(TimestampNs(2_000_000_000)))
}

/// test_17 (D3): `chunk_bytes` above the spool object bound is invalid limits, refused before
/// the file is opened and whatever the file's length (the fixture is smaller than the bound, so
/// its single chunk would even fit). At exactly the bound the same import completes.
#[test]
fn test_17_chunk_bytes_above_spool_object_bound_refused_before_staging()
-> Result<(), Box<dyn Error>> {
    const BOUND: u64 = 4096;
    let file_len = fs::metadata(repo_root()?.join("tests/fixtures/media/h264/clean.264"))?.len();
    assert!(
        file_len < BOUND,
        "precondition: the whole file fits one object"
    );

    let cx = test_cx("chunk-bound")?;
    let mut deployment = deployment_with_object_bound("chunk-bound", BOUND, &cx)?;
    match FileIngestAdapter::ingest(h264_request("chunk-over", BOUND + 1)?, &cx, &mut deployment) {
        Err(FileIngestError::InvalidLimits { detail }) => {
            assert!(
                detail.contains("chunk_bytes") && detail.contains("spool object bound 4096"),
                "unexpected detail: {detail}"
            );
        }
        other => return Err(format!("expected InvalidLimits, got {other:?}").into()),
    }
    assert_eq!(deployment.publisher().spool().object_count(), 0);
    assert!(deployment.ledger().batches().is_empty());

    let receipt =
        FileIngestAdapter::ingest(h264_request("chunk-at", BOUND)?, &cx, &mut deployment)?;
    assert_eq!(receipt.outcome, FileIngestOutcome::New);
    assert_eq!(receipt.chunk_bytes, BOUND);
    assert_eq!(receipt.chunk_count, 1);
    Ok(())
}

/// test_18 (D3): a `FileImportManifest` larger than the spool object bound is refused typed
/// (`spool_object_max_bytes`, naming the manifest's exact size) BEFORE any chunk is staged: the
/// spool, the ledger and the import slot are untouched. The bound is one byte below the
/// manifest's canonical size measured by a probe import of the same request; the chunks
/// (512 bytes), capsules and custody manifest all fit it.
#[test]
fn test_18_oversized_import_manifest_refused_before_any_stage() -> Result<(), Box<dyn Error>> {
    let probe_cx = test_cx("manifest-probe")?;
    let mut probe = deployment_with_object_bound(
        "manifest-probe",
        DeploymentLimits::STANDARD_SPOOL_OBJECT_MAX_BYTES,
        &probe_cx,
    )?;
    let request = h264_request("manifest-bound", 512)?;
    let probe_receipt = FileIngestAdapter::ingest(request.clone(), &probe_cx, &mut probe)?;
    let manifest_len = probe_receipt.manifest.canonical_bytes().len() as u64;
    let largest_capsule = probe_receipt
        .capsules
        .iter()
        .map(|c| c.canonical_bytes().len() as u64)
        .max()
        .ok_or("probe import has capsules")?;
    assert!(
        512 < manifest_len - 1 && largest_capsule < manifest_len - 1,
        "precondition: only the import metadata exceeds the bound \
         (manifest {manifest_len}, largest capsule {largest_capsule})"
    );

    let cx = test_cx("manifest-bound")?;
    let mut deployment = deployment_with_object_bound("manifest-bound", manifest_len - 1, &cx)?;
    let objects = deployment.publisher().spool().object_count();
    let occupied = deployment.publisher().spool().occupied_bytes()?;
    match FileIngestAdapter::ingest(request, &cx, &mut deployment) {
        Err(FileIngestError::SpoolCapacityExceeded {
            limit: "spool_object_max_bytes",
            required,
            available,
        }) => {
            assert_eq!(required, manifest_len, "the manifest is the refused object");
            assert_eq!(available, manifest_len - 1);
        }
        other => {
            return Err(format!("expected a pre-stage object-bound refusal, got {other:?}").into());
        }
    }
    assert_eq!(deployment.publisher().spool().object_count(), objects);
    assert_eq!(deployment.publisher().spool().occupied_bytes()?, occupied);
    assert!(deployment.ledger().batches().is_empty());
    assert!(
        deployment
            .publisher()
            .root(&probe_receipt.root_slot)
            .is_none()
    );
    Ok(())
}

/// test_19 (symlink TOCTOU): the source is opened as the file its `symlink_metadata` admitted, or
/// not at all. Each case admits a regular file at a path, replaces the path in the window between
/// that check and the open, and calls the adapter's open step with the stale admission:
/// (a) a symlink to a different file is `SymlinkNotAllowed`; (b) a symlink to the admitted inode
/// itself is `SymlinkNotAllowed` on Linux x86_64/aarch64 (`O_NOFOLLOW`; elsewhere the read would
/// be of the admitted inode); (c) a different regular file renamed over the path is
/// `SourceChanged`; (d) a revoked I/O authority opens nothing (`CancellationRequested` at the
/// read stage). The unchanged control opens and reads the admitted bytes. A symlink named
/// directly is refused up front by `ingest` (test_04), so both orders refuse it.
#[test]
fn test_19_source_swapped_after_admission_is_refused() -> Result<(), Box<dyn Error>> {
    use fss_reference::ingest::file_adapter::{STAGE_READ, open_admitted_source};
    use std::io::Read;

    let cx = test_cx("toctou")?;
    let dir = cx.root_dir().join("toctou");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let path = dir.join("source.264");
    let other = dir.join("other.264");
    fs::write(&other, b"other bytes")?;

    // Control: unchanged path opens and reads exactly the admitted file.
    fs::write(&path, b"admitted bytes")?;
    let admitted = fs::symlink_metadata(&path)?;
    let mut bytes = Vec::new();
    open_admitted_source(&cx, &path, &admitted)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"admitted bytes");

    // (a) symlink to a different file swapped in after the check.
    fs::remove_file(&path)?;
    symlink(&other, &path)?;
    match open_admitted_source(&cx, &path, &admitted) {
        Err(FileIngestError::SymlinkNotAllowed { path: refused }) => assert_eq!(refused, path),
        other => return Err(format!("(a) expected SymlinkNotAllowed, got {other:?}").into()),
    }

    // (b) symlink to the admitted inode itself (the file moved aside, a link put in its place).
    fs::remove_file(&path)?;
    fs::write(&path, b"admitted bytes")?;
    let admitted = fs::symlink_metadata(&path)?;
    let moved = dir.join("moved.264");
    fs::rename(&path, &moved)?;
    symlink(&moved, &path)?;
    let same_inode = open_admitted_source(&cx, &path, &admitted);
    if cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )) {
        match same_inode {
            Err(FileIngestError::SymlinkNotAllowed { path: refused }) => {
                assert_eq!(refused, path);
            }
            other => return Err(format!("(b) expected SymlinkNotAllowed, got {other:?}").into()),
        }
    }

    // (c) a different regular file renamed over the admitted path.
    fs::remove_file(&path)?;
    fs::write(&path, b"admitted bytes")?;
    let admitted = fs::symlink_metadata(&path)?;
    let replacement = dir.join("replacement.264");
    fs::write(&replacement, b"admitted bytes")?;
    fs::rename(&replacement, &path)?;
    match open_admitted_source(&cx, &path, &admitted) {
        Err(FileIngestError::SourceChanged { path: refused }) => assert_eq!(refused, path),
        other => return Err(format!("(c) expected SourceChanged, got {other:?}").into()),
    }

    // (d) a revoked I/O authority opens nothing, even an unchanged admitted file.
    let admitted = fs::symlink_metadata(&path)?;
    let revoked = test_cx("toctou-revoked")?;
    revoked.io_authority().revoke();
    match open_admitted_source(&revoked, &path, &admitted) {
        Err(FileIngestError::CancellationRequested { stage }) => assert_eq!(stage, STAGE_READ),
        other => return Err(format!("(d) expected CancellationRequested, got {other:?}").into()),
    }
    Ok(())
}

/// fss-dazsb: imports every committed MJPEG fixture through the file adapter and requires the
/// import's segment spans, segment digests, capsule source digests, retained bytes, and omission
/// spans to equal the fixture manifest the in-repo generator defines (which is byte-identical to
/// the committed `fixture_manifest.json`). A complete frame (ending in EOI) is one segment at
/// exactly the manifest offset and length; a truncated frame is no segment; every byte outside the
/// manifest frames is an omission span.
#[test]
fn test_20_every_mjpeg_fixture_imports_to_manifest_spans_and_digests() -> Result<(), Box<dyn Error>>
{
    let dir = repo_root()?.join("tests/fixtures/media/mjpeg");
    let generated = generate_all_mjpeg_fixtures()?;
    assert_eq!(
        build_mjpeg_manifest_json(&generated),
        fs::read_to_string(dir.join("fixture_manifest.json"))?,
        "committed MJPEG manifest must be the generator's manifest"
    );
    let mut committed: Vec<String> = fs::read_dir(&dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".mjpeg"))
        .collect();
    committed.sort();
    let mut listed: Vec<String> = generated.iter().map(|f| f.name.clone()).collect();
    listed.sort();
    assert_eq!(
        committed, listed,
        "every committed MJPEG fixture is in the manifest"
    );

    for (n, fixture) in generated.iter().enumerate() {
        let path = dir.join(&fixture.name);
        let bytes = fs::read(&path)?;
        assert_eq!(
            bytes, fixture.file_bytes,
            "{}: committed bytes",
            fixture.name
        );
        let label = format!("mjpeg-manifest-{n}");
        let dep_dir = temp_deployment_dir(&label)?;
        let cx = test_cx(&label)?;
        let mut deployment =
            ReferenceDeployment::open(&dep_dir, &format!("site:deploy:{label}"), &cx)?;
        let request = FileIngestRequest::new(
            path.clone(),
            SensorId::parse("sensor:cam-mjpeg-manifest")?,
            StreamId::parse("stream:mjpeg-manifest")?,
        )
        .with_receive_time(TimestampNs(2_000_000_000));
        if fixture.frame_count == 0 {
            match FileIngestAdapter::ingest(request, &cx, &mut deployment) {
                Err(FileIngestError::EmptyFile { path: refused }) => assert_eq!(refused, path),
                other => {
                    return Err(
                        format!("{}: expected EmptyFile, got {other:?}", fixture.name).into(),
                    );
                }
            }
            continue;
        }
        let receipt = FileIngestAdapter::ingest(request, &cx, &mut deployment)?;
        assert_eq!(
            receipt.format,
            DetectedFileFormat::JpegStream,
            "{}",
            fixture.name
        );

        let complete: Vec<_> = fixture
            .frames
            .iter()
            .filter(|f| bytes[f.offset..f.offset + f.length].ends_with(&[0xFF, 0xD9]))
            .collect();
        let expected: Vec<(u64, u64, String)> = complete
            .iter()
            .map(|f| {
                (
                    f.offset as u64,
                    f.length as u64,
                    format!("sha256:{}", f.frame_sha256),
                )
            })
            .collect();
        let observed: Vec<(u64, u64, String)> = receipt
            .manifest
            .segment_spans
            .iter()
            .map(|s| (s.offset, s.len, s.segment_sha256.to_string()))
            .collect();
        assert_eq!(
            observed, expected,
            "{}: segment spans and digests",
            fixture.name
        );
        assert_eq!(receipt.capsules.len(), complete.len(), "{}", fixture.name);
        for (i, (capsule, frame)) in receipt.capsules.iter().zip(&complete).enumerate() {
            assert_eq!(
                capsule.source_digest.to_string(),
                format!("sha256:{}", frame.frame_sha256),
                "{} capsule {i}: source digest",
                fixture.name
            );
            assert_eq!(capsule.source_bytes, frame.length as u64);
            assert_eq!(
                fetch_segment_bytes(&receipt.manifest, &deployment, i)?,
                bytes[frame.offset..frame.offset + frame.length].to_vec(),
                "{} segment {i}: retained bytes",
                fixture.name
            );
        }

        // Every byte outside the manifest frames is omitted, and nothing else is.
        let mut gaps = Vec::new();
        let mut cursor = 0_usize;
        for frame in &fixture.frames {
            if frame.offset > cursor {
                gaps.push((cursor as u64, (frame.offset - cursor) as u64));
            }
            cursor = frame.offset + frame.length;
        }
        if bytes.len() > cursor {
            gaps.push((cursor as u64, (bytes.len() - cursor) as u64));
        }
        let omitted: Vec<(u64, u64)> = receipt
            .manifest
            .omission_spans
            .iter()
            .map(|o| (o.offset, o.len))
            .collect();
        assert_eq!(omitted, gaps, "{}: omission spans", fixture.name);
    }
    Ok(())
}

/// [fss-swmxu] The macOS admitted-open flag bits are the SDK values: opening a symlink
/// with `O_NOFOLLOW` must fail at the kernel, not fall through to the metadata checks.
/// If the constant were wrong (a non-flag bit), this open would succeed.
#[cfg(target_os = "macos")]
#[test]
fn test_macos_onofollow_flag_refuses_symlink_at_open() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::OpenOptionsExt;

    let root = repo_root()?;
    let target = root.join("tests/fixtures/media/h264/clean.264");
    let dep_dir = temp_deployment_dir("macos-nofollow")?;
    let link_path = dep_dir.join("flag_probe_symlink.264");
    let _ = fs::remove_file(&link_path);
    symlink(&target, &link_path)?;

    // The exact bits open_admitted_source applies on macOS (file_adapter open_flags).
    const O_NONBLOCK: i32 = 0x0000_0004;
    const O_NOFOLLOW: i32 = 0x0000_0100;
    let opened = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK | O_NOFOLLOW)
        .open(&link_path);
    match opened {
        Ok(_) => Err("open() succeeded through a symlink: O_NOFOLLOW bit is wrong".into()),
        Err(error) => {
            assert!(
                matches!(
                    error.raw_os_error(),
                    Some(62) | Some(40) // EMLINK (macOS) | ELOOP (generic)
                ),
                "unexpected errno for refused symlink open: {error}"
            );
            Ok(())
        }
    }
}
