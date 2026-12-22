#![forbid(unsafe_code)]
//! `fss-file import` process contract on the checked-in media fixtures (fss-2h5zq.18).
//!
//! The original bead text targeted `fss-lab ingest`, which was closed as superseded by the
//! product command `fss-file import` (fss-2h5zq.17); these tests pin the same contract
//! against the real binary. Clean H.264 Annex-B, MJPEG and JPEG fixtures import with a
//! key=value report matching the fixture manifests (segment counts, input bytes, input
//! sha256); degraded fixtures give typed findings; an oversize input is refused before any
//! allocation; rtpplay routes through the recorded-RTP import and is never guessed; the
//! report is byte-identical across two fresh roots; a re-run into the same root is
//! idempotent; multi-chunk import keeps the segment spans but changes the import identity;
//! out-of-range chunk bytes are a parse error; reopening + verifying the import re-derives
//! the same source digest; and the acquisition history uses the real state-kind names.
//! Each case prints one CAPLOG record.

use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use fss_core::ContentDigest;

type TestResult = Result<(), Box<dyn Error>>;

/// Committed rtpdump fixtures (tests/fixtures/media/rtp), SSRC 0x11223344, payload type 96.
const SSRC: &str = "287454020";

/// `clean.264` manifest (tests/fixtures/media/h264/fixture_manifest.json).
const H264_SHA256: &str = "8c306a4717970585256481714c96b1e868206c83f7cfa964602878276a09eff8";
const H264_BYTES: u64 = 3558;
const H264_AU: &str = "5";

/// `mjpeg_clean_3frames.mjpeg` manifest (tests/fixtures/media/mjpeg/fixture_manifest.json).
const MJPEG_CLEAN_SHA256: &str = "5d0ad1de84dd83b354310d873ec1f1f8d02557b33b4420f3838673679d7591e7";
const MJPEG_CLEAN_BYTES: u64 = 2510;

/// `gray_16x16_flat.jpg` manifest (tests/fixtures/media/jpeg/fixture_manifest.json).
const JPEG_SHA256: &str = "bb89bdbebe3b4aa81a6bb3a0d3a548d4d8b4e0d633a511de75b0fd6c41062577";
const JPEG_BYTES: u64 = 329;

#[path = "../../fss-reference/tests/caplog_support/mod.rs"]
mod caplog_support;
use caplog_support::Record;

fn fixture(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/media")
        .join(relative)
}

/// A scratch directory removed on drop (the deployment root lives inside it).
struct Scratch(PathBuf);
impl Scratch {
    fn new(name: &str) -> Result<Self, Box<dyn Error>> {
        for attempt in 0..100_u32 {
            let path = std::env::temp_dir().join(format!(
                "fss-lab-ingest-{name}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err("test directory capacity".into())
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Run `fss-file import` on `source` into `root` with the extra options (e.g. `--media-format`).
fn import(root: &Path, source: &Path, extra: &[&str]) -> io::Result<Output> {
    Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-file"))
        .arg("import")
        .arg("--root")
        .arg(root)
        .args(["--site", "site:lab-ingest-cli"])
        .arg("--input")
        .arg(source)
        .args([
            "--sensor",
            "sensor:lab-ingest-cli",
            "--stream",
            "stream:lab-ingest-cli",
            "--receive-time-ns",
            "2000000000",
        ])
        .args(extra)
        .output()
}

/// Run another `fss-file` action (`inspect`, `verify`) against an existing root.
fn action(root: &Path, argv: &[&str]) -> io::Result<Output> {
    Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-file"))
        .args(argv)
        .arg("--root")
        .arg(root)
        .args(["--site", "site:lab-ingest-cli"])
        .output()
}

/// The owner's stream binding for the committed rtpdump fixtures (never sniffed).
const RTP_BINDING: [&str; 10] = [
    "--media-format",
    "rtpplay",
    "--rtp-generation",
    "1",
    "--rtp-ssrc",
    SSRC,
    "--rtp-payload-type",
    "96",
    "--rtp-mode",
    "non-interleaved",
];

fn success(output: &Output) {
    assert!(
        output.status.success(),
        "exit {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn field(output: &Output, name: &str) -> Result<String, Box<dyn Error>> {
    let text = std::str::from_utf8(&output.stdout)?;
    let prefix = format!("{name}=");
    text.lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other(format!("missing output field {name}")).into())
}

fn sha256_text(bytes: &[u8]) -> String {
    ContentDigest::sha256(bytes).to_text()
}

/// The media report for a clean fixture: counts, spans, digests, format, and the file-session
/// absence gate (a file import never certifies absence).
fn assert_clean_media_report(output: &Output, seg_count: &str) -> TestResult {
    success(output);
    assert_eq!(field(output, "operation")?, "new");
    assert_eq!(field(output, "segment_count")?, seg_count);
    assert_eq!(field(output, "absence_certifiable")?, "false");
    // A file session ends at end-of-source with the terminal `cancelled` kind (no live
    // continuity); the history carries the real state-kind names.
    assert_eq!(field(output, "acquisition_terminal")?, "cancelled");
    assert_eq!(field(output, "acquisition_ending")?, "end_of_file_source");
    // A file import never claims `first_frame_observed`: the core witness needs a verified decode and
    // the importer retains bytes undecoded, so it degrades with `first_frame_decode_not_attempted`
    // instead (see crates/fss-reference/src/ingest/file_session.rs).
    let history = field(output, "acquisition_history")?;
    for kind in [
        "requested",
        "authenticated",
        "adapter_accepted",
        "degraded",
        "cancelled",
    ] {
        assert!(
            history.split(',').any(|k| k == kind),
            "history {history:?} missing kind {kind:?}"
        );
    }
    Ok(())
}

/// Clean H.264 Annex-B: the whole stream is one import; the report matches the manifest.
#[test]
fn clean_h264_import_matches_manifest() -> TestResult {
    let scratch = Scratch::new("h264")?;
    let input = fixture("h264/clean.264");
    let output = import(
        &scratch.0.join("root"),
        &input,
        &["--media-format", "annexb"],
    )?;
    let record = Record::new("clean_h264_import")
        .check(
            "input_sha256",
            format!("sha256:{H264_SHA256}"),
            field(&output, "input_sha256")?,
        )
        .check(
            "input_bytes",
            H264_BYTES.to_string(),
            field(&output, "input_bytes")?,
        )
        .check(
            "segment_count",
            H264_AU.to_string(),
            field(&output, "segment_count")?,
        )
        .check(
            "media_format",
            "annexb".to_string(),
            field(&output, "media_format")?,
        );
    record.emit_checked(0, record.passed());
    assert_clean_media_report(&output, H264_AU)?;
    // Annex-B carries delimiters the importer does not retain as payload, so the clean fixture still
    // reports three omissions; every other clean import reports none.
    assert_eq!(field(&output, "omission_count")?, "3");
    Ok(())
}

/// Clean MJPEG: every frame is a segment; the report matches the manifest.
#[test]
fn clean_mjpeg_import_matches_manifest() -> TestResult {
    let scratch = Scratch::new("mjpeg")?;
    let input = fixture("mjpeg/mjpeg_clean_3frames.mjpeg");
    let output = import(
        &scratch.0.join("root"),
        &input,
        &["--media-format", "mjpeg"],
    )?;
    let record = Record::new("clean_mjpeg_import")
        .check(
            "input_sha256",
            format!("sha256:{MJPEG_CLEAN_SHA256}"),
            field(&output, "input_sha256")?,
        )
        .check(
            "input_bytes",
            MJPEG_CLEAN_BYTES.to_string(),
            field(&output, "input_bytes")?,
        )
        .check(
            "segment_count",
            "3".to_string(),
            field(&output, "segment_count")?,
        )
        .check(
            "media_format",
            "mjpeg".to_string(),
            field(&output, "media_format")?,
        );
    record.emit_checked(0, record.passed());
    assert_clean_media_report(&output, "3")?;
    assert_eq!(field(&output, "omission_count")?, "0");
    Ok(())
}

/// Clean single-frame JPEG: auto-detection imports one segment; the report matches the manifest.
#[test]
fn clean_jpeg_import_matches_manifest() -> TestResult {
    let scratch = Scratch::new("jpeg")?;
    let input = fixture("jpeg/gray_16x16_flat.jpg");
    let output = import(&scratch.0.join("root"), &input, &[])?;
    let record = Record::new("clean_jpeg_import")
        .check(
            "input_sha256",
            format!("sha256:{JPEG_SHA256}"),
            field(&output, "input_sha256")?,
        )
        .check(
            "input_bytes",
            JPEG_BYTES.to_string(),
            field(&output, "input_bytes")?,
        )
        .check(
            "segment_count",
            "1".to_string(),
            field(&output, "segment_count")?,
        );
    record.emit_checked(0, record.passed());
    assert_clean_media_report(&output, "1")?;
    Ok(())
}

/// Determinism: the same clean fixture into two fresh roots produces byte-identical reports.
#[test]
fn clean_import_is_deterministic_across_roots() -> TestResult {
    let scratch = Scratch::new("determinism")?;
    let input = fixture("mjpeg/mjpeg_clean_3frames.mjpeg");
    let first = import(&scratch.0.join("a"), &input, &["--media-format", "mjpeg"])?;
    let second = import(&scratch.0.join("b"), &input, &["--media-format", "mjpeg"])?;
    let a = String::from_utf8_lossy(&first.stdout).to_string();
    let b = String::from_utf8_lossy(&second.stdout).to_string();
    let pass = a == b;
    Record::new("clean_determinism_across_roots")
        .check(
            "report_digest",
            sha256_text(a.as_bytes()),
            sha256_text(b.as_bytes()),
        )
        .emit_checked(0, pass);
    assert!(pass, "reports differ across roots:\n{a}\n{b}");
    Ok(())
}

/// Idempotent re-run: a second import into the same root reports `idempotent_existing`
/// and re-derives the same identity and authority anchor.
#[test]
fn repeated_import_is_idempotent() -> TestResult {
    let scratch = Scratch::new("idempotent")?;
    let root = scratch.0.join("root");
    let input = fixture("mjpeg/mjpeg_clean_3frames.mjpeg");
    let first = import(&root, &input, &["--media-format", "mjpeg"])?;
    let second = import(&root, &input, &["--media-format", "mjpeg"])?;
    let pass = field(&second, "operation")? == "idempotent_existing";
    Record::new("repeated_import_idempotent")
        .check(
            "operation",
            "idempotent_existing".to_string(),
            field(&second, "operation")?,
        )
        .check(
            "identity_stable",
            field(&first, "import_identity")?,
            field(&second, "import_identity")?,
        )
        .emit_checked(0, pass);
    assert!(pass);
    Ok(())
}

/// Truncated last frame: two intact segments; the truncated tail is dropped (not counted as
/// an omission) and the session records a `degraded` acquisition state, not an absence.
#[test]
fn truncated_last_is_degraded() -> TestResult {
    let scratch = Scratch::new("truncated")?;
    let input = fixture("mjpeg/mjpeg_truncated_last.mjpeg");
    let output = import(
        &scratch.0.join("root"),
        &input,
        &["--media-format", "mjpeg"],
    )?;
    let history = field(&output, "acquisition_history")?;
    let pass = field(&output, "segment_count")? == "2" && history.contains("degraded");
    Record::new("truncated_last_degraded")
        .check(
            "segment_count",
            "2".to_string(),
            field(&output, "segment_count")?,
        )
        .check("degraded_recorded", true, history.contains("degraded"))
        .emit_checked(0, pass);
    success(&output);
    assert!(pass);
    Ok(())
}

/// Garbage between frames: all three intact frames decode to segments; the two garbage spans
/// are reported as omissions, not lost frames.
#[test]
fn garbage_between_frames_reports_omissions() -> TestResult {
    let scratch = Scratch::new("garbage")?;
    let input = fixture("mjpeg/mjpeg_garbage_between_frames.mjpeg");
    let output = import(
        &scratch.0.join("root"),
        &input,
        &["--media-format", "mjpeg"],
    )?;
    let omitted = field(&output, "omission_count")?;
    let pass = field(&output, "segment_count")? == "3" && omitted.parse::<u64>().unwrap_or(0) >= 2;
    Record::new("garbage_between_frames_omissions")
        .check(
            "segment_count",
            "3".to_string(),
            field(&output, "segment_count")?,
        )
        .check(
            "omission_count_at_least_2",
            true,
            omitted.parse::<u64>().unwrap_or(0) >= 2,
        )
        .emit_checked(0, pass);
    success(&output);
    assert!(pass);
    Ok(())
}

/// A zero-length file is refused at import: exit 1, no report on stdout.
#[test]
fn zero_length_file_is_refused() -> TestResult {
    let scratch = Scratch::new("zero")?;
    let input = fixture("mjpeg/mjpeg_zero_length.mjpeg");
    let output = import(
        &scratch.0.join("root"),
        &input,
        &["--media-format", "mjpeg"],
    )?;
    let pass = !output.status.success() && output.stdout.is_empty();
    Record::new("zero_length_refused")
        .check("exit_nonzero", true, !output.status.success())
        .check("stdout_empty", true, output.stdout.is_empty())
        .emit_checked(0, pass);
    assert!(pass);
    Ok(())
}

/// An oversize input is refused from metadata before any read/allocation: a typed limit error,
/// exit 1, and no import report.
#[test]
fn oversize_input_refused_before_allocation() -> TestResult {
    let scratch = Scratch::new("oversize")?;
    let input = scratch.0.join("big.mjpeg");
    let mut bytes = Vec::with_capacity(64 * 1024);
    // Copy the clean MJPEG so the bytes are plausible, then pad well past the limit.
    bytes.extend_from_slice(&fs::read(fixture("mjpeg/mjpeg_clean_3frames.mjpeg"))?);
    while (bytes.len() as u64) < 64 * 1024 {
        bytes.push(0x00);
    }
    fs::write(&input, &bytes)?;
    let output = import(
        &scratch.0.join("root"),
        &input,
        &["--media-format", "mjpeg", "--max-source-bytes", "1024"],
    )?;
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let pass = !output.status.success()
        && stderr.contains("ERR-CLI-RUNTIME-FAILURE-001")
        && stderr.contains("exceeds limit");
    Record::new("oversize_refused_before_allocation")
        .check("exit_nonzero", true, !output.status.success())
        .check("typed_limit_error", true, stderr.contains("exceeds limit"))
        .emit_checked(0, pass);
    assert!(pass, "stderr: {stderr}");
    Ok(())
}

/// Out-of-range source bounds are parse errors (exit 2), refused before the file is opened.
#[test]
fn out_of_range_source_bounds_are_usage_errors() -> TestResult {
    let scratch = Scratch::new("bounds")?;
    let input = fixture("mjpeg/mjpeg_clean_3frames.mjpeg");
    let zero = import(
        &scratch.0.join("root"),
        &input,
        &["--media-format", "mjpeg", "--chunk-bytes", "0"],
    )?;
    let pass = zero.status.code() == Some(2)
        && String::from_utf8_lossy(&zero.stderr).contains("ERR-CLI-MALFORMED-VALUE-001");
    Record::new("out_of_range_chunk_zero")
        .check("exit_2", true, zero.status.code() == Some(2))
        .check(
            "malformed_value",
            true,
            String::from_utf8_lossy(&zero.stderr).contains("ERR-CLI-MALFORMED-VALUE-001"),
        )
        .emit_checked(0, pass);
    assert!(pass);
    Ok(())
}

/// Multi-chunk: `--chunk-bytes 4096` keeps the same segment count and input digest but yields a
/// different import identity than the default chunk size.
#[test]
fn multi_chunk_keeps_spans_changes_identity() -> TestResult {
    let scratch = Scratch::new("multichunk")?;
    let input = fixture("mjpeg/mjpeg_clean_3frames.mjpeg");
    let default = import(&scratch.0.join("a"), &input, &["--media-format", "mjpeg"])?;
    let chunked = import(
        &scratch.0.join("b"),
        &input,
        &["--media-format", "mjpeg", "--chunk-bytes", "4096"],
    )?;
    let same_segments = field(&default, "segment_count")? == field(&chunked, "segment_count")?;
    let same_digest = field(&default, "input_sha256")? == field(&chunked, "input_sha256")?;
    let different_identity =
        field(&default, "import_identity")? != field(&chunked, "import_identity")?;
    let pass = same_segments && same_digest && different_identity;
    Record::new("multi_chunk_same_spans_new_identity")
        .check("segment_count_stable", true, same_segments)
        .check("input_digest_stable", true, same_digest)
        .check("identity_changes", true, different_identity)
        .emit_checked(0, pass);
    assert!(pass);
    Ok(())
}

/// rtpplay routes a recorded RTP session through the recorded-RTP import; the binding is the
/// owner's and is never guessed.
#[test]
fn rtpplay_imports_and_auto_is_refused() -> TestResult {
    let scratch = Scratch::new("rtp")?;
    let source = fixture("rtp/clean.rtp");
    let imported = import(&scratch.0.join("a"), &source, &RTP_BINDING)?;
    let auto = import(&scratch.0.join("b"), &source, &["--media-format", "auto"])?;
    let auto_refused = !auto.status.success()
        && String::from_utf8_lossy(&auto.stderr).contains("rtp_binding_required");
    let pass = field(&imported, "media_format")? == "rtpplay"
        && field(&imported, "access_unit_count")? == "5"
        && field(&imported, "capsule_count")? == "5"
        && auto_refused;
    Record::new("rtpplay_import_and_auto_refused")
        .check(
            "media_format",
            "rtpplay".to_string(),
            field(&imported, "media_format")?,
        )
        .check(
            "access_unit_count",
            "5".to_string(),
            field(&imported, "access_unit_count")?,
        )
        .check(
            "capsule_count",
            "5".to_string(),
            field(&imported, "capsule_count")?,
        )
        .check("auto_refused", true, auto_refused)
        .emit_checked(0, pass);
    success(&imported);
    assert!(pass);
    Ok(())
}

/// Reopen + verify: a separate process reopens the retained import and re-derives the source
/// digest, cross-checking the ledger/publication state against the original report.
#[test]
fn reopen_verify_rederives_source_digest() -> TestResult {
    let scratch = Scratch::new("reopen")?;
    let root = scratch.0.join("root");
    let input = fixture("mjpeg/mjpeg_clean_3frames.mjpeg");
    let imported = import(&root, &input, &["--media-format", "mjpeg"])?;
    let identity = field(&imported, "import_identity")?;
    let verify = action(&root, &["verify", "--import-id", &identity])?;
    let pass = field(&verify, "verified_source_sha256")? == field(&imported, "input_sha256")?
        && field(&verify, "authority_sequence")? == field(&imported, "authority_sequence")?;
    Record::new("reopen_verify_rederives_source")
        .check(
            "verified_source_sha256",
            field(&imported, "input_sha256")?,
            field(&verify, "verified_source_sha256")?,
        )
        .check(
            "authority_sequence_stable",
            field(&imported, "authority_sequence")?,
            field(&verify, "authority_sequence")?,
        )
        .emit_checked(0, pass);
    success(&verify);
    assert!(pass);
    Ok(())
}

/// Foreign site lineage: importing into an existing root under a different `--site` refuses
/// without modifying the stored deployment.
#[test]
fn foreign_site_lineage_is_refused() -> TestResult {
    let scratch = Scratch::new("foreign-site")?;
    let root = scratch.0.join("root");
    let input = fixture("jpeg/gray_16x16_flat.jpg");
    let first = import(&root, &input, &[])?;
    success(&first);

    let objects_dir = root.join("objects").join("spool").join("objects");
    let before_objects = fs::read_dir(&objects_dir)?.count();

    let foreign = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-file"))
        .arg("import")
        .arg("--root")
        .arg(&root)
        .args(["--site", "site:foreign-site"])
        .arg("--input")
        .arg(&input)
        .args([
            "--sensor",
            "sensor:lab-ingest-cli",
            "--stream",
            "stream:lab-ingest-cli",
            "--receive-time-ns",
            "2000000000",
        ])
        .output()?;
    let after_objects = fs::read_dir(&objects_dir)?.count();
    let pass =
        !foreign.status.success() && foreign.stdout.is_empty() && before_objects == after_objects;
    Record::new("foreign_site_lineage_refused")
        .check("exit_nonzero", true, !foreign.status.success())
        .check("stdout_empty", true, foreign.stdout.is_empty())
        .check("object_count_unchanged", before_objects, after_objects)
        .emit_checked(0, pass);
    assert!(
        pass,
        "foreign site import unexpectedly succeeded: stderr={}",
        String::from_utf8_lossy(&foreign.stderr)
    );
    Ok(())
}

// =============================================================================
// Recorded RTSP/1.0 interleaved-TCP transcript CLI contract (fss-2h5zq.36/.37)
// =============================================================================

const RTSP_CLEAN_SHA256: &str = "76466b3c4a20de1026920697eff2c240a0c25d82056e8d85ef9edde905389b07";
const RTSP_SPLIT_SHA256: &str = "3dd594eba7ed5b98cc62ed8b33997dd4cc932be3e698d849cae364b6c683bbf5";
const RTSP_TIMEOUT_SHA256: &str =
    "481aa6ed4c62e7a56cdcff42cb179907c7647bfe6e4118066393e6b2d1b78f1a";
const RTSP_RSIZE_SHA256: &str = "8f268b4232377deaf4f0a84b93200d62d5a67b0bb3076dacad2b2bdef8e0bc11";
const RTSP_SR_ABSENT_SHA256: &str =
    "8cb42ac5fa03fe84945e5a9fed073400c0b17003cf200cf6396e75a60ef52242";
const RTSP_KEEPALIVE_SHA256: &str =
    "dc8440930c7c94b044c850144743e51a50db95cb87d2b12c00fb9adb6d30b759";

fn run_doctor(root: &Path) -> io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["doctor", "--json", "--root"])
        .arg(root)
        .output()
}

fn count_spool_objects(root: &Path) -> usize {
    let dir = root.join("objects").join("spool").join("objects");
    fs::read_dir(dir).map(|it| it.count()).unwrap_or(0)
}

/// Cross-checks the on-disk deployment ledger and publication roots via `fss doctor --json`
/// and verifies that the published slot directory contains the reported root digest.
fn assert_rtsp_root_healthy_and_cross_checked(root: &Path, output: &Output) -> TestResult {
    let doctor = run_doctor(root)?;
    let doctor_stdout = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        doctor.status.success(),
        "doctor failed after rtsp import (exit {:?}):\nstdout: {doctor_stdout}\nstderr: {}",
        doctor.status.code(),
        String::from_utf8_lossy(&doctor.stderr)
    );
    assert!(
        doctor_stdout.contains("\"verdict\":\"healthy\""),
        "expected healthy doctor report: {doctor_stdout}"
    );
    let slot = field(output, "import_slot")?;
    let import_root = field(output, "import_root")?;
    assert!(slot.starts_with("rtp-"), "unexpected slot {slot}");
    assert!(
        import_root.starts_with("sha256:"),
        "unexpected root {import_root}"
    );
    let root_record = root
        .join("objects")
        .join("roots")
        .join(format!("{slot}.root"));
    let root_bytes = fs::read(&root_record)?;
    let parsed_root = ContentDigest::parse(&import_root)?;
    assert!(
        root_bytes.windows(32).any(|w| w == parsed_root.bytes()),
        "published root record {} did not bind {import_root}",
        root_record.display()
    );
    assert!(
        doctor_stdout.contains("\"ledgered_roots\":1")
            && doctor_stdout.contains("\"visible_roots\":1")
            && doctor_stdout.contains("\"orphaned_staging\":0"),
        "doctor linkage counts unexpected: {doctor_stdout}"
    );
    let auth_seq: u64 = field(output, "authority_sequence")?.parse()?;
    assert!(
        auth_seq >= 2,
        "expected committed ledger batches, got {auth_seq}"
    );
    Ok(())
}

/// Clean RTSP transcript: explicit format + auto-sniff determinism, full state trace, SDP/RTCP
/// summary, SR presence, ledger/publication cross-check, and idempotent rerun.
#[test]
fn rtsp_clean_transcript_imports_and_cross_checks_ledger() -> TestResult {
    let scratch = Scratch::new("rtsp-clean")?;
    let input = fixture("rtsp/clean.transcript");
    let root_a = scratch.0.join("a");
    let root_b = scratch.0.join("b");
    let explicit = import(&root_a, &input, &["--media-format", "rtsp-transcript"])?;
    success(&explicit);
    let auto = import(&root_b, &input, &["--media-format", "auto"])?;
    success(&auto);
    let deterministic = explicit.stdout == auto.stdout;

    assert_rtsp_root_healthy_and_cross_checked(&root_a, &explicit)?;

    let rerun = import(&root_a, &input, &["--media-format", "rtsp-transcript"])?;
    success(&rerun);
    let rerun_same_root = field(&rerun, "import_root")? == field(&explicit, "import_root")?;

    let pass = deterministic
        && rerun_same_root
        && field(&explicit, "format")? == "rtsp-transcript"
        && field(&explicit, "media_format")? == "rtsp-transcript"
        && field(&explicit, "input_sha256")? == format!("sha256:{RTSP_CLEAN_SHA256}")
        && field(&explicit, "input_bytes")? == "5437"
        && field(&explicit, "rtsp_state_trace")?
            == "init,options_done,described,set_up,playing,tearing_down,closed"
        && field(&explicit, "rtsp_terminal_state")? == "closed"
        && field(&explicit, "rtsp_session_timeout_seconds")? == "60"
        && field(&explicit, "rtsp_keepalive_obligation")? == "not_applicable_recorded_transcript"
        && field(&explicit, "rtsp_sdp_codec")? == "H264"
        && field(&explicit, "rtsp_sdp_payload_type")? == "96"
        && field(&explicit, "rtsp_sdp_clock_rate_hz")? == "90000"
        && field(&explicit, "rtsp_rtcp_mode")? == "compound"
        && field(&explicit, "rtsp_sr_count")? == "3"
        && field(&explicit, "rtsp_sr_present")? == "true"
        && field(&explicit, "rtsp_sr_clock_bound")? == "true"
        && field(&explicit, "rtsp_rtcp_finding_count")? == "0"
        && field(&explicit, "rtp_packet_count")? == "15"
        && field(&explicit, "access_unit_count")? == "5"
        && field(&explicit, "capsule_count")? == "5"
        && field(&explicit, "absence_certifiable")? == "false";
    Record::new("rtsp_clean_transcript_import")
        .check(
            "format",
            "rtsp-transcript".to_string(),
            field(&explicit, "format")?,
        )
        .check(
            "terminal_state",
            "closed".to_string(),
            field(&explicit, "rtsp_terminal_state")?,
        )
        .check(
            "rtcp_mode",
            "compound".to_string(),
            field(&explicit, "rtsp_rtcp_mode")?,
        )
        .check(
            "sr_present",
            "true".to_string(),
            field(&explicit, "rtsp_sr_present")?,
        )
        .check(
            "capsule_count",
            "5".to_string(),
            field(&explicit, "capsule_count")?,
        )
        .check("deterministic_auto_vs_explicit", true, deterministic)
        .check("idempotent_rerun_root", true, rerun_same_root)
        .emit_checked(0, pass);
    assert!(
        pass,
        "stdout:\n{}",
        String::from_utf8_lossy(&explicit.stdout)
    );
    Ok(())
}

/// Auth-required RTSP transcript: exits non-zero with the registered out-of-scope error ID,
/// never echoes challenge nonces, publishes nothing, and doctor reports nothing staged.
#[test]
fn rtsp_auth_required_refuses_and_doctor_reports_nothing_staged() -> TestResult {
    let scratch = Scratch::new("rtsp-auth")?;
    let root = scratch.0.join("root");
    let input = fixture("rtsp/auth_required.transcript");
    let output = import(&root, &input, &["--media-format", "rtsp-transcript"])?;
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let doctor = run_doctor(&root)?;
    let doctor_stdout = String::from_utf8_lossy(&doctor.stdout).to_string();
    let objects_staged = count_spool_objects(&root);

    let pass = !output.status.success()
        && output.stdout.is_empty()
        && stderr.contains("ERR-RTSP-TRANSCRIPT-AUTH-OUT-OF-SCOPE-001")
        && !stderr.contains("dcd98b7102dd2f0e8b11d0f600bfb0c093")
        && doctor.status.success()
        && doctor_stdout.contains("\"verdict\":\"healthy\"")
        && objects_staged == 0;
    Record::new("rtsp_auth_required_refused")
        .check("exit_nonzero", true, !output.status.success())
        .check("stdout_empty", true, output.stdout.is_empty())
        .check(
            "registered_error_id",
            true,
            stderr.contains("ERR-RTSP-TRANSCRIPT-AUTH-OUT-OF-SCOPE-001"),
        )
        .check("doctor_healthy", true, doctor.status.success())
        .check("objects_staged", 0usize, objects_staged)
        .emit_checked(0, pass);
    assert!(pass, "stderr: {stderr}\ndoctor: {doctor_stdout}");
    Ok(())
}

/// Interleave-split RTSP transcript: split interleaved TCP frame reassembles cleanly and yields
/// the exact same RTP stream root and capsules as `clean.transcript`.
#[test]
fn rtsp_interleave_split_matches_clean_root() -> TestResult {
    let scratch = Scratch::new("rtsp-split")?;
    let clean = import(
        &scratch.0.join("clean"),
        &fixture("rtsp/clean.transcript"),
        &[],
    )?;
    let split = import(
        &scratch.0.join("split"),
        &fixture("rtsp/interleave_split.transcript"),
        &[],
    )?;
    success(&clean);
    success(&split);
    assert_rtsp_root_healthy_and_cross_checked(&scratch.0.join("split"), &split)?;
    let same_root = field(&clean, "import_root")? == field(&split, "import_root")?;
    let pass = same_root
        && field(&split, "input_sha256")? == format!("sha256:{RTSP_SPLIT_SHA256}")
        && field(&split, "rtsp_terminal_state")? == "closed"
        && field(&split, "rtp_packet_count")? == "15"
        && field(&split, "capsule_count")? == "5";
    Record::new("rtsp_interleave_split_import")
        .check("same_import_root_as_clean", true, same_root)
        .check(
            "capsule_count",
            "5".to_string(),
            field(&split, "capsule_count")?,
        )
        .emit_checked(0, pass);
    assert!(pass);
    Ok(())
}

/// Session-timeout, RTCP reduced-size (`a=rtcp-rsize`), SR-absent, GET_PARAMETER keepalive, and
/// bad-Content-Length variants all match their exact protocol contracts.
#[test]
fn rtsp_variant_transcripts_match_protocol_contracts() -> TestResult {
    let scratch = Scratch::new("rtsp-variants")?;

    // 1. session_timeout_header (timeout=30)
    let timeout_root = scratch.0.join("timeout");
    let timeout = import(
        &timeout_root,
        &fixture("rtsp/session_timeout_header.transcript"),
        &[],
    )?;
    success(&timeout);
    assert_rtsp_root_healthy_and_cross_checked(&timeout_root, &timeout)?;
    let timeout_ok = field(&timeout, "input_sha256")? == format!("sha256:{RTSP_TIMEOUT_SHA256}")
        && field(&timeout, "rtsp_session_timeout_seconds")? == "30"
        && field(&timeout, "rtsp_keepalive_obligation")? == "not_applicable_recorded_transcript"
        && field(&timeout, "rtsp_terminal_state")? == "closed"
        && field(&timeout, "capsule_count")? == "5";
    Record::new("rtsp_session_timeout_header")
        .check(
            "timeout_seconds",
            "30".to_string(),
            field(&timeout, "rtsp_session_timeout_seconds")?,
        )
        .check(
            "capsule_count",
            "5".to_string(),
            field(&timeout, "capsule_count")?,
        )
        .emit_checked(0, timeout_ok);
    assert!(timeout_ok);

    // 2. rtcp_rsize (a=rtcp-rsize -> reduced_size)
    let rsize_root = scratch.0.join("rsize");
    let rsize = import(&rsize_root, &fixture("rtsp/rtcp_rsize.transcript"), &[])?;
    success(&rsize);
    assert_rtsp_root_healthy_and_cross_checked(&rsize_root, &rsize)?;
    let rsize_ok = field(&rsize, "input_sha256")? == format!("sha256:{RTSP_RSIZE_SHA256}")
        && field(&rsize, "rtsp_rtcp_mode")? == "reduced_size"
        && field(&rsize, "rtsp_sr_count")? == "3"
        && field(&rsize, "rtsp_sr_present")? == "true"
        && field(&rsize, "rtsp_rtcp_finding_count")? == "0"
        && field(&rsize, "capsule_count")? == "5";
    Record::new("rtsp_rtcp_rsize")
        .check(
            "rtcp_mode",
            "reduced_size".to_string(),
            field(&rsize, "rtsp_rtcp_mode")?,
        )
        .check("sr_count", "3".to_string(), field(&rsize, "rtsp_sr_count")?)
        .check(
            "rtcp_finding_count",
            "0".to_string(),
            field(&rsize, "rtsp_rtcp_finding_count")?,
        )
        .emit_checked(0, rsize_ok);
    assert!(rsize_ok);

    // 3. sr_absent (no RTCP SRs on channel 1)
    let sr_absent_root = scratch.0.join("sr_absent");
    let sr_absent = import(&sr_absent_root, &fixture("rtsp/sr_absent.transcript"), &[])?;
    success(&sr_absent);
    assert_rtsp_root_healthy_and_cross_checked(&sr_absent_root, &sr_absent)?;
    let sr_absent_ok = field(&sr_absent, "input_sha256")?
        == format!("sha256:{RTSP_SR_ABSENT_SHA256}")
        && field(&sr_absent, "rtsp_rtcp_mode")? == "compound"
        && field(&sr_absent, "rtsp_rtcp_packet_count")? == "0"
        && field(&sr_absent, "rtsp_sr_count")? == "0"
        && field(&sr_absent, "rtsp_sr_present")? == "false"
        && field(&sr_absent, "rtsp_sr_clock_bound")? == "false"
        && field(&sr_absent, "capsule_count")? == "5";
    Record::new("rtsp_sr_absent")
        .check(
            "sr_present",
            "false".to_string(),
            field(&sr_absent, "rtsp_sr_present")?,
        )
        .check(
            "capsule_count",
            "5".to_string(),
            field(&sr_absent, "capsule_count")?,
        )
        .emit_checked(0, sr_absent_ok);
    assert!(sr_absent_ok);

    // 4. get_parameter_keepalive
    let ka_root = scratch.0.join("keepalive");
    let ka = import(
        &ka_root,
        &fixture("rtsp/get_parameter_keepalive.transcript"),
        &[],
    )?;
    success(&ka);
    assert_rtsp_root_healthy_and_cross_checked(&ka_root, &ka)?;
    let ka_ok = field(&ka, "input_sha256")? == format!("sha256:{RTSP_KEEPALIVE_SHA256}")
        && field(&ka, "rtsp_keepalive_requests")? == "1"
        && field(&ka, "rtsp_keepalive_acked")? == "1"
        && field(&ka, "rtsp_terminal_state")? == "closed"
        && field(&ka, "capsule_count")? == "5";
    Record::new("rtsp_get_parameter_keepalive")
        .check(
            "keepalive_acked",
            "1".to_string(),
            field(&ka, "rtsp_keepalive_acked")?,
        )
        .check(
            "terminal_state",
            "closed".to_string(),
            field(&ka, "rtsp_terminal_state")?,
        )
        .emit_checked(0, ka_ok);
    assert!(ka_ok);

    // 5. bad_content_length refuses and stages nothing
    let bad_root = scratch.0.join("bad_cl");
    let bad = import(
        &bad_root,
        &fixture("rtsp/bad_content_length.transcript"),
        &[],
    )?;
    let bad_stderr = String::from_utf8_lossy(&bad.stderr).to_string();
    let bad_doctor = run_doctor(&bad_root)?;
    let bad_staged = count_spool_objects(&bad_root);
    let bad_ok = !bad.status.success()
        && bad.stdout.is_empty()
        && bad_stderr.contains("ERR-RTSP-TRANSCRIPT-PROTOCOL-001")
        && bad_doctor.status.success()
        && bad_staged == 0;
    Record::new("rtsp_bad_content_length_refused")
        .check("exit_nonzero", true, !bad.status.success())
        .check(
            "protocol_error_id",
            true,
            bad_stderr.contains("ERR-RTSP-TRANSCRIPT-PROTOCOL-001"),
        )
        .check("objects_staged", 0usize, bad_staged)
        .emit_checked(0, bad_ok);
    assert!(bad_ok, "stderr: {bad_stderr}");
    Ok(())
}

/// Decodable Baseline H.264 RTSP transcript through the CLI: clean stream verifies continuity
/// with a real `ContinuityWitness` digest; dropping one RTP packet degrades honestly.
#[test]
fn rtsp_decodable_baseline_verifies_continuity_and_loss_degrades_cli() -> TestResult {
    use fss_reference::media_fixture::rtsp::{
        TranscriptDirection, TranscriptRecord, build_compound_rtcp_sr, encode_base64,
        encode_interleaved_frame, serialize_transcript,
    };

    let baseline: &[u8] = include_bytes!("../../fss-packet/tests/fixtures/avc/baseline.264");
    let mut starts = Vec::new();
    let mut at = 0usize;
    while at + 3 <= baseline.len() {
        let prefix = if baseline.get(at..at + 4) == Some(&[0, 0, 0, 1]) {
            4
        } else if baseline[at..at + 3] == [0, 0, 1] {
            3
        } else {
            0
        };
        if prefix > 0 {
            starts.push((at, at + prefix));
            at += prefix;
        } else {
            at += 1;
        }
    }
    let nals: Vec<&[u8]> = starts
        .iter()
        .enumerate()
        .map(|(i, &(_, start))| {
            let mut end = starts.get(i + 1).map_or(baseline.len(), |s| s.0);
            while end > start && baseline[end - 1] == 0 {
                end -= 1;
            }
            &baseline[start..end]
        })
        .collect();
    let sps = nals
        .iter()
        .find(|n| (n[0] & 0x1f) == 7)
        .copied()
        .unwrap_or(&[]);
    let pps = nals
        .iter()
        .find(|n| (n[0] & 0x1f) == 8)
        .copied()
        .unwrap_or(&[]);
    let sdp = format!(
        "v=0\r\no=- 0 0 IN IP4 fixture.invalid\r\ns=FSS CLI Baseline\r\nc=IN IP4 fixture.invalid\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1;sprop-parameter-sets={},{}\r\na=control:trackID=1\r\n",
        encode_base64(sps),
        encode_base64(pps)
    );
    let build = |drop_idx: Option<usize>| -> Vec<u8> {
        let ssrc = 0x1122_3344_u32;
        let uri = "rtsp://fixture.invalid/cli-baseline";
        let sid = "99887766";
        let mut recs = vec![
            TranscriptRecord {
                direction: TranscriptDirection::ClientToServer,
                offset_ms: 0,
                bytes: format!("OPTIONS {uri} RTSP/1.0\r\nCSeq: 1\r\n\r\n").into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ServerToClient,
                offset_ms: 0,
                bytes: b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n".to_vec(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ClientToServer,
                offset_ms: 0,
                bytes: format!("DESCRIBE {uri} RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\n\r\n").into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ServerToClient,
                offset_ms: 0,
                bytes: format!(
                    "RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
                    sdp.len()
                )
                .into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ClientToServer,
                offset_ms: 0,
                bytes: format!("SETUP {uri}/trackID=1 RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n").into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ServerToClient,
                offset_ms: 0,
                bytes: format!("RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: {sid};timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1;ssrc={ssrc:08x}\r\n\r\n").into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ClientToServer,
                offset_ms: 0,
                bytes: format!("PLAY {uri} RTSP/1.0\r\nCSeq: 4\r\nSession: {sid}\r\n\r\n").into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ServerToClient,
                offset_ms: 0,
                bytes: format!("RTSP/1.0 200 OK\r\nCSeq: 4\r\nSession: {sid}\r\n\r\n").into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ServerToClient,
                offset_ms: 0,
                bytes: encode_interleaved_frame(
                    1,
                    &build_compound_rtcp_sr(
                        ssrc,
                        3_900_000_000,
                        0,
                        90_000,
                        0,
                        0,
                        "fss-fixture@fixture.invalid",
                    ),
                ),
            },
        ];
        let mut seq = 65_534_u16;
        let mut idx = 0usize;
        let mut pic = 0_u32;
        let push = |recs: &mut Vec<TranscriptRecord>,
                    seq: u16,
                    marker: bool,
                    ts: u32,
                    ms: u32,
                    p: &[u8]| {
            let mut rtp = Vec::with_capacity(12 + p.len());
            rtp.push(0x80);
            rtp.push(96 | if marker { 0x80 } else { 0 });
            rtp.extend_from_slice(&seq.to_be_bytes());
            rtp.extend_from_slice(&ts.to_be_bytes());
            rtp.extend_from_slice(&ssrc.to_be_bytes());
            rtp.extend_from_slice(p);
            recs.push(TranscriptRecord {
                direction: TranscriptDirection::ServerToClient,
                offset_ms: ms,
                bytes: encode_interleaved_frame(0, &rtp),
            });
        };
        push(&mut recs, seq, false, 90_000, 0, &[0x09, 0xf0]);
        seq = seq.wrapping_add(1);
        idx += 1;
        for _ in 0..2 {
            for nal in &nals {
                let vcl = matches!(nal[0] & 0x1f, 1 | 5);
                if drop_idx != Some(idx) {
                    push(
                        &mut recs,
                        seq,
                        vcl,
                        90_000_u32.wrapping_add(pic * 3_600),
                        pic * 40,
                        nal,
                    );
                }
                seq = seq.wrapping_add(1);
                idx += 1;
                if vcl {
                    pic += 1;
                }
            }
        }
        let end_ms = pic * 40 + 10;
        recs.push(TranscriptRecord {
            direction: TranscriptDirection::ClientToServer,
            offset_ms: end_ms,
            bytes: format!("TEARDOWN {uri} RTSP/1.0\r\nCSeq: 5\r\nSession: {sid}\r\n\r\n")
                .into_bytes(),
        });
        recs.push(TranscriptRecord {
            direction: TranscriptDirection::ServerToClient,
            offset_ms: end_ms,
            bytes: format!("RTSP/1.0 200 OK\r\nCSeq: 5\r\nSession: {sid}\r\n\r\n").into_bytes(),
        });
        serialize_transcript(&recs)
    };

    let scratch = Scratch::new("rtsp-continuity-cli")?;
    let clean_path = scratch.0.join("baseline_clean.transcript");
    let loss_path = scratch.0.join("baseline_loss.transcript");
    fs::write(&clean_path, build(None))?;
    fs::write(&loss_path, build(Some(6)))?;

    let clean_root = scratch.0.join("clean_root");
    let clean = import(
        &clean_root,
        &clean_path,
        &["--media-format", "rtsp-transcript"],
    )?;
    success(&clean);
    assert_rtsp_root_healthy_and_cross_checked(&clean_root, &clean)?;
    let witness = field(&clean, "continuity_witness_digest")?;
    let acq = field(&clean, "acquisition_states")?;
    let clean_ok = field(&clean, "continuity")? == "verified"
        && field(&clean, "first_frame_verified")? == "true"
        && field(&clean, "continuity_degraded_windows")? == "0"
        && witness.starts_with("sha256:")
        && acq.contains("continuity_verified")
        && field(&clean, "absence_certifiable")? == "false";

    let loss_root = scratch.0.join("loss_root");
    let loss = import(
        &loss_root,
        &loss_path,
        &["--media-format", "rtsp-transcript"],
    )?;
    success(&loss);
    assert_rtsp_root_healthy_and_cross_checked(&loss_root, &loss)?;
    let loss_ok = field(&loss, "continuity")? == "degraded"
        && field(&loss, "continuity_degraded_windows")?
            .parse::<usize>()
            .unwrap_or(0)
            >= 1
        && field(&loss, "sequence_missing")?
            .parse::<u64>()
            .unwrap_or(0)
            >= 1
        && field(&loss, "absence_certifiable")? == "false";

    let pass = clean_ok && loss_ok;
    Record::new("rtsp_decodable_continuity_verified_and_loss_degraded")
        .check(
            "clean_continuity",
            "verified".to_string(),
            field(&clean, "continuity")?,
        )
        .check("clean_witness_sha256", true, witness.starts_with("sha256:"))
        .check(
            "loss_continuity",
            "degraded".to_string(),
            field(&loss, "continuity")?,
        )
        .emit_checked(0, pass);
    assert!(
        pass,
        "clean:\n{}\nloss:\n{}",
        String::from_utf8_lossy(&clean.stdout),
        String::from_utf8_lossy(&loss.stdout)
    );
    Ok(())
}
