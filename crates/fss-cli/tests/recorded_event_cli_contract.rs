#![forbid(unsafe_code)]
//! Cross-process event preparation, exact publication, restart, and export refusal.

use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{
    BudgetVector, ContentDigest, EventHypothesis, EventState, OperationId, SensorId, StreamId,
    TimestampNs,
};
use fss_reference::ingest::analysis::{
    AnalysisBudget, AnalysisFrame, AnalysisLimits, AnalysisPlan, AnalysisReport,
};
use fss_reference::ingest::detections::{BoxEncoding, CoordinateSpace, DetectionSpec};
use fss_reference::ingest::inference::{RecordedInference, RecordedModel};
use fss_reference::ingest::recorded_decode::{
    ComponentInterpretation, DecodeBudget, DecodeLimits, RecordedDecodeRequest, RecordedFrame,
};
use fss_reference::ingest::tracking::TrackingConfig;
use fss_reference::ingest::{
    FileIngestAdapter, FileIngestRequest, RetainedFileImport, RetainedReadLimits,
};
use fss_reference::{ExecBudget, ReferenceDeployment, ReplayCx, ScalarExecCx};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const JPEG: &[u8] = include_bytes!("fixtures/retained_file_8x8.jpg");
const MODEL: &[u8] = include_bytes!("fixtures/detector_rows_8x8.fssmodel");
struct Directory(PathBuf);
impl Directory {
    fn new(label: &str) -> TestResult<Self> {
        for attempt in 0..100 {
            let path = std::env::temp_dir().join(format!(
                "fss-event-cli-{label}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(std::io::Error::other("test directory capacity").into())
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Fixture {
    directory: Directory,
    root: PathBuf,
    report: PathBuf,
    bytes: Vec<u8>,
    digest: String,
    track: String,
    import: String,
    runs: PathBuf,
}
fn context(root: &Path) -> TestResult<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:event-cli-test".into(),
        operation_id: OperationId::parse("operation:event-cli-test")?,
        principal: "principal:event-cli-test".into(),
        capabilities: vec!["ADP-REPLAY-001".into()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder().bytes(64 * 1024 * 1024).build()?,
        privacy_scope: "privacy:test".into(),
        retention_scope: "retention:test".into(),
        anchor_universe: ContentDigest::sha256(b"site:event-cli"),
        generation: 1,
    })?;
    authority.validate()?;
    Ok(ReplayCx::from_context_authority(
        &authority,
        root.to_path_buf(),
    )?)
}
fn fixture(label: &str) -> TestResult<Fixture> {
    let directory = Directory::new(label)?;
    let root = directory.0.join("deployment");
    let source = directory.0.join("source.mjpeg");
    fs::write(&source, [JPEG, JPEG].concat())?;
    let cx = context(&root)?;
    let mut deployment = ReferenceDeployment::open(&root, "site:event-cli", &cx)?;
    let imported = FileIngestAdapter::ingest(
        FileIngestRequest::new(
            &source,
            SensorId::parse("sensor:event-cli")?,
            StreamId::parse("stream:event-cli")?,
        )
        .with_receive_time(TimestampNs(1_000_000_000)),
        &cx,
        &mut deployment,
    )?;
    let model = RecordedModel::decode(MODEL, ContentDigest::sha256(MODEL))?;
    let mut frames = Vec::new();
    for segment_index in 0..2 {
        let request = RecordedDecodeRequest {
            import_identity: imported.import_identity,
            segment_index,
            interpretation: ComponentInterpretation::Grayscale,
            read_limits: RetainedReadLimits::default(),
            decode_limits: DecodeLimits::default(),
        };
        RecordedFrame::decode_and_publish(
            &mut deployment,
            &request,
            &mut DecodeBudget::new(100_000_000),
            &cx,
        )?;
        let run = RecordedInference::run_and_publish(
            &mut deployment,
            &request,
            &model,
            ExecBudget::new(100_000_000, 64 * 1024 * 1024),
            &ScalarExecCx::new(),
            &cx,
        )?;
        frames.push(AnalysisFrame {
            segment_index,
            run_identity: run.identity(),
        });
    }
    let runs = directory.0.join("runs.txt");
    fs::write(
        &runs,
        frames
            .iter()
            .map(|f| format!("{} {}\n", f.segment_index, f.run_identity))
            .collect::<String>(),
    )?;
    let import = imported.import_identity.to_text();
    let plan = AnalysisPlan::new(
        imported.import_identity,
        ComponentInterpretation::Grayscale,
        DetectionSpec {
            model_digest: model.digest(),
            output_port: "detections".into(),
            labels: vec!["vehicle".into(), "animal".into()],
            encoding: BoxEncoding::Xyxy,
            coordinates: CoordinateSpace::Normalized,
            minimum_score_ppm: 500_000,
            nms_iou_ppm: 500_000,
            maximum_rows: 4096,
            maximum_detections: 128,
        },
        TrackingConfig {
            minimum_iou_ppm: 100_000,
            confirmation_hits: 2,
            maximum_missed_frames: 1,
            maximum_tracks: 128,
        },
        frames,
    )?;
    let report = AnalysisReport::read(
        &deployment,
        &plan,
        &AnalysisLimits::default(),
        &mut AnalysisBudget::new(100_000_000, 100_000_000),
        &cx,
    )?;
    let track = report.observations()[0]
        .tracking()
        .tracks
        .first()
        .ok_or("fixture track missing")?
        .id
        .to_text();
    let bytes = report.encoded().to_vec();
    let digest = report.digest().to_text();
    let path = directory.0.join("analysis.bin");
    fs::write(&path, &bytes)?;
    fs::remove_file(&source)?;
    drop(deployment);
    cx.drain_and_finalize();
    Ok(Fixture {
        directory,
        root,
        report: path,
        bytes,
        digest,
        track,
        import,
        runs,
    })
}
fn command(f: &Fixture, action: &str) -> Command {
    let mut c = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-event"));
    c.arg(action)
        .arg("--root")
        .arg(&f.root)
        .args(["--site", "site:event-cli"]);
    if matches!(action, "prepare" | "publish") {
        c.arg("--report")
            .arg(&f.report)
            .args(["--report-digest", &f.digest, "--track", &f.track]);
    }
    c
}
fn success(output: &Output) {
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
fn field(output: &Output, key: &str) -> TestResult<String> {
    std::str::from_utf8(&output.stdout)?
        .lines()
        .find_map(|s| s.strip_prefix(&format!("{key}=")))
        .map(str::to_owned)
        .ok_or_else(|| std::io::Error::other(format!("missing {key}")).into())
}

/// Serializes this binary's tests. Tests open a `ReferenceDeployment` in this process, which holds
/// its native flock owner lock, and spawn real CLI processes. A child spawned by a concurrent test
/// thread inherits, until its exec closes it, every descriptor open at that instant, including
/// another test's held deployment lock; the flock then outlives its owner's drop, and that test's
/// next child or read-only inspection sees the deployment as Locked or as having an active writer.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn familiarity_template_advice_and_refusals_preserve_native_event_and_custody() -> TestResult {
    use fss_core::familiarity::FamiliarityContext;
    use fss_core::json_input;

    let _serial = serial();
    let f = fixture("familiarity")?;
    let id = published_id(&f)?;
    let before = deployment_bytes(&f.root)?;
    let baseline = command(&f, "read").args(["--event-id", &id]).output()?;
    success(&baseline);
    let template = command(&f, "read")
        .args(["--event-id", &id, "--familiarity-template", "yes"])
        .output()?;
    success(&template);
    let raw = field(&template, "familiarity_context_template")?;
    let context = FamiliarityContext::from_json(&raw)?;
    assert!(context.signals.is_empty());
    assert_eq!(context.event_id.as_str(), id);
    let at = field(&template, "familiarity_evaluation_time_hint_ns")?;
    let context_path = f.directory.0.join("familiarity.json");
    fs::write(&context_path, &raw)?;
    let context_digest = ContentDigest::sha256(raw.as_bytes()).to_text();
    let assess = |expected: &str| {
        let mut c = command(&f, "read");
        c.args(["--event-id", &id])
            .arg("--familiarity-context")
            .arg(&context_path)
            .args(["--familiarity-digest", expected, "--familiarity-at-ns", &at]);
        c
    };
    let advised = assess(&context_digest).output()?;
    success(&advised);
    let report = json_input::parse(&field(&advised, "familiarity_advice")?)?;
    let advice = report.object().ok_or("advice must be an object")?;
    assert_eq!(
        advice["schema"].text(),
        Some("fss.event_familiarity_advice.v1")
    );
    assert_eq!(advice["disposition"].text(), Some("insufficient_context"));
    assert_eq!(advice["identity"].text(), Some("unresolved"));
    assert_eq!(
        advice["context_provenance"].text(),
        Some("operator_asserted")
    );
    assert_eq!(advice["event_unchanged"].boolean(), Some(true));
    for key in [
        "independence_verified",
        "alert_suppression_authorized",
        "absence_certifiable",
        "effects_authorized",
    ] {
        assert_eq!(advice[key].boolean(), Some(false), "{key}");
    }
    for key in ["coverage", "threat_actions", "sensor_integrity"] {
        assert_eq!(advice[key].text(), Some("unknown"), "{key}");
    }
    let repeat = assess(&context_digest).output()?;
    success(&repeat);
    assert_eq!(advised.stdout, repeat.stdout);

    // Complete failure stays buffered: no successful native report or export escapes.
    let stale_root = raw.replace(
        &context.authority_root.to_text(),
        &ContentDigest::sha256(b"stale-authority").to_text(),
    );
    let stale_policy = raw.replace(
        &context.event_policy_generation.to_text(),
        &ContentDigest::sha256(b"stale-policy").to_text(),
    );
    let wrong_scope = raw.replace("privacy:local-authorized-files", "privacy:other");
    let bad_schema = raw.replace(
        "fss.event_familiarity_context.v1",
        "fss.event_familiarity_context.v999",
    );
    for (index, altered) in [stale_root, stale_policy, wrong_scope, bad_schema]
        .into_iter()
        .enumerate()
    {
        fs::write(&context_path, &altered)?;
        let digest = ContentDigest::sha256(altered.as_bytes()).to_text();
        let event_out = f
            .directory
            .0
            .join(format!("familiarity-refused-{index}.json"));
        let refused = assess(&digest)
            .arg("--event-out")
            .arg(&event_out)
            .output()?;
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert!(!event_out.exists());
    }
    fs::write(&context_path, b"{}")?;
    let bad_digest = assess(&context_digest).output()?;
    assert_eq!(bad_digest.status.code(), Some(1));
    assert!(bad_digest.stdout.is_empty());
    let partial = command(&f, "read")
        .args(["--event-id", &id])
        .arg("--familiarity-context")
        .arg(&context_path)
        .output()?;
    assert_eq!(partial.status.code(), Some(2));
    assert!(partial.stdout.is_empty());
    let mixed = assess(&context_digest)
        .args(["--familiarity-template", "yes"])
        .output()?;
    assert_eq!(mixed.status.code(), Some(2));
    assert!(mixed.stdout.is_empty());
    let after = command(&f, "read").args(["--event-id", &id]).output()?;
    success(&after);
    assert_eq!(baseline.stdout, after.stdout);
    assert_eq!(deployment_bytes(&f.root)?, before);
    Ok(())
}

#[test]
fn prepare_publish_and_restart_recover_canonical_event_and_report() -> TestResult {
    let _serial = serial();
    let f = fixture("restart")?;
    let prepared = command(&f, "prepare").output()?;
    success(&prepared);
    let id = field(&prepared, "event_id")?;
    let missing = command(&f, "read").args(["--event-id", &id]).output()?;
    assert_eq!(missing.status.code(), Some(1));
    let published = command(&f, "publish")
        .args(["--proposal-digest", &field(&prepared, "proposal_digest")?])
        .output()?;
    success(&published);
    fs::remove_file(&f.report)?;
    let event_path = f.directory.0.join("event.json");
    let report_path = f.directory.0.join("recovered.bin");
    let read = command(&f, "read")
        .args(["--event-id", &id])
        .arg("--event-out")
        .arg(&event_path)
        .arg("--report-out")
        .arg(&report_path)
        .output()?;
    success(&read);
    assert_eq!(
        field(&read, "authority_sequence")?,
        field(&published, "authority_sequence")?
    );
    assert_eq!(
        field(&read, "event_root")?,
        field(&published, "event_root")?
    );
    assert_eq!(fs::read(report_path)?, f.bytes);
    let event = EventHypothesis::from_json(&fs::read_to_string(event_path)?)?;
    assert_eq!(event.state, EventState::Indeterminate);
    assert!(event.decision_path.abstained);
    assert!(event.evidence.iter().all(|e| !e.supports));
    assert_eq!(field(&read, "absence_certifiable")?, "false");
    assert_eq!(field(&read, "effects_authorized")?, "false");
    Ok(())
}

#[test]
fn wrong_approval_refuses_and_exact_publication_retry_reuses_authority() -> TestResult {
    let _serial = serial();
    let f = fixture("approval")?;
    let prepared = command(&f, "prepare").output()?;
    success(&prepared);
    let bad = ContentDigest::sha256(b"unapproved").to_text();
    let result = command(&f, "publish")
        .args(["--proposal-digest", &bad])
        .output()?;
    assert_eq!(result.status.code(), Some(1));
    let result = command(&f, "read")
        .args(["--event-id", &field(&prepared, "event_id")?])
        .output()?;
    assert_eq!(result.status.code(), Some(1));
    let approved = field(&prepared, "proposal_digest")?;
    let first = command(&f, "publish")
        .args(["--proposal-digest", &approved])
        .output()?;
    let second = command(&f, "publish")
        .args(["--proposal-digest", &approved])
        .output()?;
    success(&first);
    success(&second);
    for key in [
        "authority_sequence",
        "event_root",
        "event_revision_digest",
        "revision",
    ] {
        assert_eq!(field(&first, key)?, field(&second, key)?);
    }
    Ok(())
}

#[test]
fn repeated_identical_prepare_publish_then_read_stays_readable() -> TestResult {
    // fss-xsz23 regression: repeated identical prepares and publication retries
    // must leave the published event readable — read returns the published
    // candidate with the published root. Verified on 2026-10-12 main: the
    // original live-repro Conflict does not reproduce (prepare x2 / publish x2
    // and prepare x1 / publish x2 both stay readable); this pins it that way.
    let _serial = serial();
    let f = fixture("repeated")?;
    let first = command(&f, "prepare").output()?;
    success(&first);
    let second = command(&f, "prepare").output()?;
    success(&second);
    assert_eq!(
        field(&first, "proposal_digest")?,
        field(&second, "proposal_digest")?,
        "identical prepare arguments must produce the same proposal digest"
    );
    let id = field(&first, "event_id")?;
    let published = command(&f, "publish")
        .args(["--proposal-digest", &field(&first, "proposal_digest")?])
        .output()?;
    success(&published);
    let republished = command(&f, "publish")
        .args(["--proposal-digest", &field(&second, "proposal_digest")?])
        .output()?;
    success(&republished);
    // Publication retry reuses authority (same root/revision asserted below); the
    // operation label differs between "published" and "already_published" by path, so
    // pin identity instead of the label.
    for key in ["event_root", "revision", "event_revision_digest"] {
        assert_eq!(
            field(&republished, key)?,
            field(&published, key)?,
            "publication retry must not change {key}"
        );
    }
    let read = command(&f, "read").args(["--event-id", &id]).output()?;
    success(&read);
    assert_eq!(
        field(&read, "event_root")?,
        field(&published, "event_root")?
    );
    Ok(())
}

#[test]
fn exports_never_overwrite_or_enter_the_deployment() -> TestResult {
    let _serial = serial();
    let f = fixture("export")?;
    let existing = f.directory.0.join("existing.json");
    fs::write(&existing, b"operator-owned")?;
    let refused = command(&f, "prepare")
        .arg("--event-out")
        .arg(&existing)
        .output()?;
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(fs::read(&existing)?, b"operator-owned");
    let inside = f.root.join("not-an-evidence-object");
    let refused = command(&f, "prepare")
        .arg("--event-out")
        .arg(&inside)
        .output()?;
    assert_eq!(refused.status.code(), Some(1));
    assert!(!inside.exists());
    Ok(())
}

#[test]
fn malformed_approval_and_missing_deployment_do_not_create_storage() -> TestResult {
    let _serial = serial();
    let directory = Directory::new("absent")?;
    let root = directory.0.join("absent");
    let digest = ContentDigest::sha256(b"absent").to_text();
    let parsed = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-event"))
        .arg("publish")
        .arg("--root")
        .arg(&root)
        .args([
            "--site",
            "site:event-cli",
            "--report",
            "missing.bin",
            "--report-digest",
            &digest,
            "--track",
            &digest,
        ])
        .output()?;
    assert_eq!(parsed.status.code(), Some(2));
    assert!(!root.exists());
    let missing = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-event"))
        .arg("read")
        .arg("--root")
        .arg(&root)
        .args(["--site", "site:event-cli", "--event-id", "event:missing"])
        .output()?;
    assert_eq!(missing.status.code(), Some(1));
    assert!(!root.exists());
    Ok(())
}

#[test]
fn report_command_reproduces_the_library_recipe_and_lists_event_candidates() -> TestResult {
    let _serial = serial();
    let f = fixture("report")?;
    let path = f.directory.0.join("cli-analysis.bin");
    let result = report_command(&f, &path).output()?;
    success(&result);
    assert_eq!(field(&result, "report_digest")?, f.digest);
    assert_eq!(fs::read(path)?, f.bytes);
    assert_eq!(field(&result, "frames")?, "2");
    assert!(
        std::str::from_utf8(&result.stdout)?
            .lines()
            .any(|s| s == format!("track={}", f.track))
    );
    Ok(())
}

fn report_command(f: &Fixture, path: &Path) -> Command {
    let mut result = command(f, "report");
    result
        .args([
            "--import-id",
            &f.import,
            "--interpretation",
            "gray",
            "--model-digest",
            &ContentDigest::sha256(MODEL).to_text(),
            "--output-port",
            "detections",
            "--labels",
            "vehicle,animal",
            "--box-format",
            "xyxy",
            "--coordinates",
            "normalized",
        ])
        .arg("--runs")
        .arg(&f.runs)
        .arg("--report-out")
        .arg(path);
    result
}

fn deployment_bytes(root: &Path) -> TestResult<BTreeMap<PathBuf, Vec<u8>>> {
    let mut pending = vec![root.to_path_buf()];
    let mut files = BTreeMap::new();
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push(entry.path());
            } else {
                assert!(kind.is_file(), "fixture contains a non-regular entry");
                files.insert(
                    entry.path().strip_prefix(root)?.to_path_buf(),
                    fs::read(entry.path())?,
                );
            }
        }
    }
    Ok(files)
}

fn published_id(f: &Fixture) -> TestResult<String> {
    let prepared = command(f, "prepare").output()?;
    success(&prepared);
    let published = command(f, "publish")
        .args(["--proposal-digest", &field(&prepared, "proposal_digest")?])
        .output()?;
    success(&published);
    field(&published, "event_id")
}

#[test]
fn native_read_and_report_coexist_with_a_live_writer_and_preserve_all_bytes() -> TestResult {
    let _serial = serial();
    let f = fixture("immutable-live-writer")?;
    let id = published_id(&f)?;
    fs::remove_file(&f.report)?;
    let cx = context(&f.root)?;
    let writer = ReferenceDeployment::open(&f.root, "site:event-cli", &cx)?;
    let before = deployment_bytes(&f.root)?;
    let event_path = f.directory.0.join("immutable-event.json");
    let read_report = f.directory.0.join("immutable-read.bin");
    let read = command(&f, "read")
        .args(["--event-id", &id])
        .arg("--event-out")
        .arg(&event_path)
        .arg("--report-out")
        .arg(&read_report)
        .output()?;
    success(&read);
    assert_eq!(field(&read, "operation")?, "read_verified");
    assert_eq!(fs::read(&read_report)?, f.bytes);
    assert_eq!(
        EventHypothesis::from_json(&fs::read_to_string(&event_path)?)?
            .event_id
            .as_str(),
        id
    );
    let existing = fs::read(&event_path)?;
    let refused = command(&f, "read")
        .args(["--event-id", &id])
        .arg("--event-out")
        .arg(&event_path)
        .output()?;
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(fs::read(&event_path)?, existing);
    let analysis_path = f.directory.0.join("immutable-analysis.bin");
    let analysis = report_command(&f, &analysis_path).output()?;
    success(&analysis);
    assert_eq!(fs::read(analysis_path)?, f.bytes);
    assert_eq!(deployment_bytes(&f.root)?, before);
    drop(writer);
    cx.drain_and_finalize();
    Ok(())
}

#[test]
fn prepare_coexists_with_capture_and_keeps_the_exact_later_publication_approval() -> TestResult {
    let _serial = serial();
    let f = fixture("immutable-prepare")?;
    let cx = context(&f.root)?;
    let writer = ReferenceDeployment::open(&f.root, "site:event-cli", &cx)?;
    let expected = fss_reference::ingest::recorded_event::RecordedEventProposal::prepare(
        &writer,
        &f.bytes,
        ContentDigest::parse(&f.digest)?,
        ContentDigest::parse(&f.track)?,
        &AnalysisLimits::default(),
        &mut AnalysisBudget::new(100_000_000, 100_000_000),
        &cx,
    )?;
    let before = deployment_bytes(&f.root)?;
    let event_path = f.directory.0.join("prepared-while-capturing.json");
    let prepared = command(&f, "prepare")
        .arg("--event-out")
        .arg(&event_path)
        .output()?;
    success(&prepared);
    assert_eq!(
        field(&prepared, "proposal_digest")?,
        expected.digest().to_text()
    );
    assert_eq!(field(&prepared, "operation")?, "prepared");
    assert_eq!(field(&prepared, "effects_authorized")?, "false");
    assert_eq!(
        EventHypothesis::from_json(&fs::read_to_string(event_path)?)?,
        *expected.event()
    );
    assert_eq!(deployment_bytes(&f.root)?, before);

    // Previewing carries no write authority and never removes the capture owner's lock.
    let approval = field(&prepared, "proposal_digest")?;
    let blocked = command(&f, "publish")
        .args(["--proposal-digest", &approval])
        .output()?;
    assert_eq!(blocked.status.code(), Some(1));
    assert!(blocked.stdout.is_empty());
    assert_eq!(deployment_bytes(&f.root)?, before);
    drop(writer);
    cx.drain_and_finalize();

    let published = command(&f, "publish")
        .args(["--proposal-digest", &approval])
        .output()?;
    success(&published);
    assert_eq!(
        field(&published, "event_revision_digest")?,
        field(&prepared, "event_revision_digest")?
    );
    Ok(())
}

#[test]
fn immutable_reads_refuse_incomplete_journals_without_repair_or_exports() -> TestResult {
    let _serial = serial();
    let f = fixture("immutable-journal-tail")?;
    let id = published_id(&f)?;
    for relative in [
        fss_reference::reference_deployment::RELATIVE_PATH_LEDGER,
        fss_reference::reference_deployment::RELATIVE_PATH_EFFECTS,
    ] {
        let journal = f.root.join(relative);
        let original = fs::read(&journal)?;
        let mut incomplete = original.clone();
        incomplete.push(0xff);
        fs::write(&journal, &incomplete)?;
        let before = deployment_bytes(&f.root)?;
        let event_path = f.directory.0.join("refused-event.json");
        let read_report = f.directory.0.join("refused-read.bin");
        let read = command(&f, "read")
            .args(["--event-id", &id])
            .arg("--event-out")
            .arg(&event_path)
            .arg("--report-out")
            .arg(&read_report)
            .output()?;
        assert_eq!(read.status.code(), Some(1));
        assert!(read.stdout.is_empty());
        assert!(!event_path.exists() && !read_report.exists());
        let analysis_path = f.directory.0.join("refused-analysis.bin");
        let report = report_command(&f, &analysis_path).output()?;
        assert_eq!(report.status.code(), Some(1));
        assert!(report.stdout.is_empty());
        assert!(!analysis_path.exists());
        let prepared = command(&f, "prepare")
            .arg("--event-out")
            .arg(&event_path)
            .output()?;
        assert_eq!(prepared.status.code(), Some(1));
        assert!(prepared.stdout.is_empty());
        assert!(!event_path.exists());
        assert_eq!(deployment_bytes(&f.root)?, before);
        fs::write(journal, original)?;
    }
    Ok(())
}

#[test]
fn aggregate_read_allowances_withhold_outputs_and_exports() -> TestResult {
    let _serial = serial();
    let f = fixture("immutable-read-budget")?;
    let id = published_id(&f)?;
    let before = deployment_bytes(&f.root)?;
    for key in ["--max-read-bytes", "--max-read-objects"] {
        let event_path = f.directory.0.join("budget-event.json");
        let read = command(&f, "read")
            .args(["--event-id", &id, key, "1"])
            .arg("--event-out")
            .arg(&event_path)
            .output()?;
        assert_eq!(read.status.code(), Some(1));
        assert!(read.stdout.is_empty());
        assert!(!event_path.exists());
        let analysis_path = f.directory.0.join("budget-report.bin");
        let report = report_command(&f, &analysis_path)
            .args([key, "1"])
            .output()?;
        assert_eq!(report.status.code(), Some(1));
        assert!(report.stdout.is_empty());
        assert!(!analysis_path.exists());
        let prepared = command(&f, "prepare")
            .args([key, "1"])
            .arg("--event-out")
            .arg(&event_path)
            .output()?;
        assert_eq!(prepared.status.code(), Some(1));
        assert!(prepared.stdout.is_empty());
        assert!(!event_path.exists());
    }
    assert_eq!(deployment_bytes(&f.root)?, before);
    Ok(())
}

#[test]
fn corrupt_source_custody_is_refused_without_repair() -> TestResult {
    let _serial = serial();
    let f = fixture("immutable-corrupt-source")?;
    let id = published_id(&f)?;
    let cx = context(&f.root)?;
    let writer = ReferenceDeployment::open(&f.root, "site:event-cli", &cx)?;
    let imported = RetainedFileImport::open(
        &writer,
        ContentDigest::parse(&f.import)?,
        RetainedReadLimits::default(),
        &cx,
    )?;
    let source = *imported
        .manifest()
        .ordered_chunks
        .first()
        .ok_or("missing source chunk")?;
    let path = writer.publisher().spool().object_path(source);
    drop(writer);
    cx.drain_and_finalize();
    let mut damaged = fs::read(&path)?;
    *damaged.last_mut().ok_or("empty source object")? ^= 1;
    fs::write(path, damaged)?;
    let before = deployment_bytes(&f.root)?;
    let event_path = f.directory.0.join("corrupt-event.json");
    fs::write(&event_path, b"operator-owned")?;
    let read_report = f.directory.0.join("corrupt-read.bin");
    let read = command(&f, "read")
        .args(["--event-id", &id])
        .arg("--event-out")
        .arg(&event_path)
        .arg("--report-out")
        .arg(&read_report)
        .output()?;
    assert_eq!(read.status.code(), Some(1));
    assert!(read.stdout.is_empty());
    assert_eq!(fs::read(&event_path)?, b"operator-owned");
    assert!(!read_report.exists());
    let report_path = f.directory.0.join("corrupt-report.bin");
    let report = report_command(&f, &report_path).output()?;
    assert_eq!(report.status.code(), Some(1));
    assert!(report.stdout.is_empty());
    assert!(!report_path.exists());
    let prepared_path = f.directory.0.join("corrupt-preparation.json");
    let prepared = command(&f, "prepare")
        .arg("--event-out")
        .arg(&prepared_path)
        .output()?;
    assert_eq!(prepared.status.code(), Some(1));
    assert!(prepared.stdout.is_empty());
    assert!(!prepared_path.exists());
    assert_eq!(deployment_bytes(&f.root)?, before);
    Ok(())
}
