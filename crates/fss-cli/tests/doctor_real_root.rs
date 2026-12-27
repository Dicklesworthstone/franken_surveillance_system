#![forbid(unsafe_code)]
//! Real-root integration tests for `fss doctor --json --root <dir>` (fss-2h5zq.58, CAP- DOCTOR).
//!
//! Exercises the real `fss` and `fss-lab` binaries (plus `inspect_deployment_with` where custom
//! `DoctorLimits` or faulted `DoctorIo` are tested) across:
//! 1. Unchanged legacy no-root `fss doctor --json` (`design_only`, exit 0).
//! 2. Handcrafted roots: clean, incomplete ledger tail, orphaned staging (+ recover -> healthy),
//!    broken root, pending root, indeterminate obligation, incomplete import (+ manifest -> healthy),
//!    empty dir, random dir, and unreadable root/LAYOUT (exit 1).
//! 3. Exhaustive 29-row `fss-lab crash-matrix` corpus: every `not_applicable` slug verified absent,
//!    every runnable sub-root verified read-only via before/after tree digest, and the round-3
//!    `doctor -> recover / rerun -> doctor` loop reaching `healthy` for every recoverable slug
//!    (and honestly staying `indeterminate_obligations` for `effect.after_commit_before_dispatch`).
//! 4. Foreign trailing bytes on the exact same file (`doctor` `plan_digest` == `fss-lab recover
//!    --plan-ledger-repair` == `--apply-ledger-repair <digest>`, expecting the quarantine sidecar
//!    after apply and byte-identical invariance on every doctor call) plus `corrupt_history`
//!    (bad record followed by valid record -> `owner_action`, never `--apply-ledger-repair`).
//! 5. Limit cases: oversize journal (`over_budget`), 10,000 orphaned staging entries with scan
//!    limit above 10,000 (output truncated to `max_listed_ids`, exact `*_total`, continuation
//!    cursor, bounded JSON), and scan limit below entry count (`over_budget`, no fabricated count).
//! 6. Concurrent writer held via `ReferenceDeployment::open` (`/proc/locks` -> `concurrent_writer`,
//!    `possibly_stale: true`, `possibly_in_flight` while held, `incomplete_tail` once released).
//!
//! Every check emits a truthful `CAPLOG` record for `scripts/e2e/cap_doctor.sh`.

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use fss_cli::ERR_LAB_RECOVER_CORRUPT_HISTORY;
use fss_core::{
    BatchId, BudgetVector, CaptureInterval, ContentDigest, ContextAuthority, EffectIntent,
    EffectState, EvidenceDelta, IdempotencyKey, ObjectId, ObligationId, OperationId, Plane,
    RootAuthoritySpec, TimestampNs,
};
use fss_ledger::{
    DurableReferenceLedger, IncompleteTailPolicy, JournalFileMetadata, JournalReadIo,
};
use fss_object::{HostSpoolIo, ObjectManifest, SpoolLimits};
use fss_publication::{
    HostLockTableSource, LOCAL_ROOTS_DIR, LOCAL_SPOOL_DIR, LedgerCutPoint, LocalPublicationLimits,
    LocalRootPublisher, PublishCutPoint, ROOT_RECORD_SUFFIX, SlotName,
};
use fss_reference::doctor::{DoctorIo, DoctorLimits, DoctorVerdict, inspect_deployment_with};
use fss_reference::reference_deployment::{
    FAMILY_FILE_IMPORT_MANIFEST, RELATIVE_PATH_EFFECTS, RELATIVE_PATH_LEDGER, RELATIVE_PATH_OBJECTS,
};
use fss_reference::{
    ADP_REPLAY_ROW_ID, AppendPhase, DurableEffectJournal, ReferenceDeployment, ReplayCx,
    ReplayIoAuthority,
};

#[path = "../../fss-reference/tests/caplog_support/mod.rs"]
mod caplog_support;
use caplog_support::Record;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const LINEAGE: &str = "site:doctor-real-root";
const CONTENT_DIGEST_MAX: u64 = 1024 * 1024;
const EXPECTED_MATRIX_ROWS: usize = 4 + 1 + 8 + 2 + 14;

/// Serializes all tests in this binary so an in-process held `ReferenceDeployment` flock cannot
/// bleed across concurrently spawned child processes.
static SERIAL: Mutex<()> = Mutex::new(());
fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Owned temporary directory scoped to this test process and removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TestResult<Self> {
        let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("doctor_real_root-{}", std::process::id()));
        fs::create_dir_all(&base)?;
        for n in 0..1000_u32 {
            let path = base.join(format!("{label}-{n}"));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err.into()),
            }
        }
        Err(format!("unable to allocate temp directory for {label}").into())
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// RAII guard that restores a file's Unix mode on drop so chmod-000 fixtures always clean up.
struct ModeGuard {
    path: PathBuf,
    restore_mode: u32,
}

impl ModeGuard {
    fn set(path: &Path, new_mode: u32, restore_mode: u32) -> TestResult<Self> {
        fs::set_permissions(path, fs::Permissions::from_mode(new_mode))?;
        Ok(Self {
            path: path.to_path_buf(),
            restore_mode,
        })
    }
}

impl Drop for ModeGuard {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.restore_mode));
    }
}

// ---------------------------------------------------------------------------
// Read-only tree digest & binary execution helpers
// ---------------------------------------------------------------------------

/// Canonical digest over a directory tree's paths, unix metadata (mode, size, mtime, ctime,
/// inode, link count), sorted directory listings, and file bytes (for files <= 1 MiB).
fn tree_digest(root: &Path) -> TestResult<String> {
    let mut entries: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let meta = fs::symlink_metadata(&path)?;
        let rel = path.strip_prefix(root)?.to_path_buf();
        let common = format!(
            "mode={:o} size={} mtime={}.{} ctime={}.{} ino={} nlink={}",
            meta.mode(),
            meta.size(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
            meta.ino(),
            meta.nlink()
        );
        let detail = if meta.file_type().is_dir() {
            let mut names = Vec::new();
            for entry in fs::read_dir(&path)? {
                let entry = entry?;
                names.push(entry.file_name().to_string_lossy().into_owned());
                pending.push(entry.path());
            }
            names.sort();
            format!("dir [{}]", names.join(","))
        } else if meta.file_type().is_file() && meta.size() <= CONTENT_DIGEST_MAX {
            format!("file {}", ContentDigest::sha256(&fs::read(&path)?))
        } else {
            "large-or-special".to_owned()
        };
        entries.insert(rel, format!("{common} {detail}"));
    }
    let mut material = Vec::new();
    for (rel, line) in entries {
        material.extend_from_slice(rel.to_string_lossy().as_bytes());
        material.push(0);
        material.extend_from_slice(line.as_bytes());
        material.push(b'\n');
    }
    Ok(ContentDigest::sha256(&material).to_text())
}

struct DoctorRun {
    exit_code: i32,
    stdout: String,
    before_digest: String,
    after_digest: String,
}

fn run_doctor_read_only(root: &Path) -> TestResult<DoctorRun> {
    let before_digest = tree_digest(root)?;
    let output = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args([
            OsString::from("doctor"),
            OsString::from("--json"),
            OsString::from("--root"),
            root.as_os_str().to_owned(),
        ])
        .output()?;
    let after_digest = tree_digest(root)?;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    assert_eq!(
        before_digest,
        after_digest,
        "fss doctor mutated root {}",
        root.display()
    );
    assert!(
        stderr.is_empty(),
        "fss doctor printed unexpected stderr for {}: {stderr}",
        root.display()
    );
    let exit_code = output
        .status
        .code()
        .ok_or("fss doctor terminated by signal")?;
    Ok(DoctorRun {
        exit_code,
        stdout,
        before_digest,
        after_digest,
    })
}

fn run_lab(args: &[&str], root: &Path) -> TestResult<Output> {
    Ok(Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-lab",
    ))
    .args(args)
    .arg("--root")
    .arg(root)
    .output()?)
}

fn run_lab_recover(root: &Path, args: &[&str]) -> TestResult<Output> {
    Ok(Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-lab",
    ))
    .arg("recover")
    .arg("--root")
    .arg(root)
    .args(args)
    .arg("--json")
    .output()?)
}

fn copy_tree(from: &Path, to: &Path) -> TestResult {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal deterministic JSON inspection helpers (zero external deps)
// ---------------------------------------------------------------------------

/// Extracts the exact balanced JSON object slice `{"id":"<id>",...}` from a doctor report's
/// `"checks":[...]` array.
fn extract_check_json<'a>(report: &'a str, check_id: &str) -> TestResult<&'a str> {
    let needle = format!("{{\"id\":\"{check_id}\"");
    let start = report
        .find(&needle)
        .ok_or_else(|| format!("check {check_id} missing from report: {report}"))?;
    let bytes = report.as_bytes();
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escape = false;
    for (offset, &byte) in bytes[start..].iter().enumerate() {
        if in_string {
            if escape {
                escape = false;
            } else if byte == b'\\' {
                escape = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok(&report[start..=start + offset]);
                }
            }
            _ => {}
        }
    }
    Err(format!("unterminated check object for {check_id}").into())
}

/// Extracts a JSON string value for `"<key>":"..."` (supports standard escapes inside value).
fn json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let mut out = String::new();
    let mut chars = json[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                let esc = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    None
}

/// Extracts an unsigned integer field `"<key>":123`.
fn json_u64_field(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    let end = rest.find([',', '}', ']']).unwrap_or(rest.len());
    rest[..end].parse::<u64>().ok()
}

/// Extracts a boolean field `"<key>":true|false`.
fn json_bool_field(json: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\":");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// Counts string elements inside a flat JSON string array `"<key>":["a","b",...]`.
fn json_string_array_len(json: &str, key: &str) -> TestResult<usize> {
    let needle = format!("\"{key}\":[");
    let start = json
        .find(&needle)
        .ok_or_else(|| format!("array key {key} missing"))?
        + needle.len();
    let bytes = json.as_bytes();
    let mut in_string = false;
    let mut escape = false;
    let mut count = 0_usize;
    for &byte in &bytes[start..] {
        if in_string {
            if escape {
                escape = false;
            } else if byte == b'\\' {
                escape = true;
            } else if byte == b'"' {
                in_string = false;
                count += 1;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b']' => return Ok(count),
            _ => {}
        }
    }
    Err(format!("unterminated array for {key}").into())
}

fn check_status(report: &str, check_id: &str) -> TestResult<String> {
    let check = extract_check_json(report, check_id)?;
    json_string_field(check, "status")
        .ok_or_else(|| format!("missing status in check {check_id}: {check}").into())
}

fn check_severity(report: &str, check_id: &str) -> TestResult<String> {
    let check = extract_check_json(report, check_id)?;
    json_string_field(check, "severity")
        .ok_or_else(|| format!("missing severity in check {check_id}: {check}").into())
}

// ---------------------------------------------------------------------------
// Fixture builders
// ---------------------------------------------------------------------------

fn test_cx(scratch_base: &Path, label: &str) -> TestResult<ReplayCx> {
    let spec = RootAuthoritySpec {
        trace_id: format!("trace:doctor-real-{label}"),
        operation_id: OperationId::parse(format!("operation:doctor-real-{label}"))?,
        principal: format!("operator:doctor-real-{label}"),
        capabilities: vec![ADP_REPLAY_ROW_ID.to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::default(),
        privacy_scope: "privacy:internal".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: ContentDigest::sha256(b"doctor-real-root-universe"),
        generation: 1,
    };
    let root_auth = ContextAuthority::new_root(spec)?;
    let io = ReplayIoAuthority::from_context_authority(&root_auth, scratch_base.join(label))?;
    Ok(ReplayCx::new(io))
}

fn init_empty_deployment(dir: &Path, cx_scratch: &Path, label: &str) -> TestResult {
    let cx = test_cx(cx_scratch, label)?;
    let dep = ReferenceDeployment::open(dir, LINEAGE, &cx)?;
    drop(dep);
    Ok(())
}

fn init_intrusion_deployment(dir: &Path) -> TestResult {
    let out = run_lab(&["run", "intrusion"], dir)?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "fss-lab run intrusion failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn append_bytes(path: &Path, bytes: &[u8]) -> TestResult {
    let mut file = OpenOptions::new().append(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn append_batch(
    path: &Path,
    lineage: &str,
    batch_id: &str,
    object: &str,
    family: &str,
) -> TestResult {
    let mut ledger = DurableReferenceLedger::open(path, lineage, IncompleteTailPolicy::Reject)?;
    let delta = EvidenceDelta {
        delta_id: format!("delta:{object}"),
        family: family.to_owned(),
        object_id: ObjectId::parse(object)?,
        prior_generation: None,
        new_generation: 1,
        validity: CaptureInterval::new(TimestampNs(100), TimestampNs(200))?,
        plane: Plane::Authority,
        payload_digest: ContentDigest::sha256(object.as_bytes()),
        witness_digest: None,
        operation_id: None,
    };
    let batch = ledger.prepare_batch(BatchId::parse(batch_id)?, vec![delta], [])?;
    let _ = ledger.append(batch)?;
    Ok(())
}

fn hex64(seed: &[u8]) -> String {
    let text = ContentDigest::sha256(seed).to_text();
    text.strip_prefix("sha256:").unwrap_or(&text).to_owned()
}

fn small_pub_limits() -> LocalPublicationLimits {
    LocalPublicationLimits::new(8, 16, 8, 64, SpoolLimits::new(64, 1 << 20, 4096, 64))
}

fn publish_slot_without_ledger(dep: &Path, slot: &str) -> TestResult {
    let mut local = LocalRootPublisher::open(dep.join(RELATIVE_PATH_OBJECTS), small_pub_limits())?;
    let child = local.stage_object(format!("payload-{slot}").as_bytes())?;
    let manifest = ObjectManifest::new("event_archive", [child], None)?;
    let _ = local.publish(&SlotName::parse(slot)?, &manifest)?;
    Ok(())
}

/// Faulted `JournalReadIo` returning `PermissionDenied` for deterministic unreadable tests
/// regardless of whether the host test runner executes as root or a regular user.
struct PermissionDeniedLayoutIo;

impl JournalReadIo for PermissionDeniedLayoutIo {
    fn symlink_metadata(&self, _path: &Path) -> io::Result<JournalFileMetadata> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "simulated permission denied on LAYOUT",
        ))
    }

    fn read_bounded(&self, _path: &Path, _max_bytes: usize) -> io::Result<Vec<u8>> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "simulated permission denied on LAYOUT",
        ))
    }
}

// ---------------------------------------------------------------------------
// Test 1: No-root legacy output unchanged
// ---------------------------------------------------------------------------

#[test]
fn test_no_root_doctor_reports_honest_unqualified_status() -> TestResult {
    let _serial = serial();
    let started = Instant::now();
    let output = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["doctor", "--json"])
        .output()?;
    let exit_code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    let provenance = fss_core::build_provenance::BuildProvenance::current().to_json();
    let expected = format!(
        "{{\"schema\":\"fss.doctor.v1\",\"version\":\"{}\",\"verdict\":\"no_deployment_root\",\"buildProvenance\":{provenance},\"checks\":[{{\"id\":\"core.contracts\",\"status\":\"present\"}},{{\"id\":\"runtime.acquisition\",\"status\":\"implemented_unqualified\"}},{{\"id\":\"release.qualification\",\"status\":\"not_qualified\"}}]}}\n",
        env!("CARGO_PKG_VERSION")
    );
    let exact_match = stdout == expected && stderr.is_empty();
    let rec = Record::new("doctor_no_root_status")
        .check("exit_code", 0_i32, exit_code)
        .check("exact_no_root_status_output", true, exact_match);
    rec.emit_checked(started.elapsed().as_millis(), rec.passed());
    assert_eq!(exit_code, 0);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(stdout, expected);
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 2: Handcrafted roots (clean, faults, imports, empty, random, unreadable)
// ---------------------------------------------------------------------------

#[test]
fn test_handcrafted_roots_verdicts_exit_codes_and_read_only_proof() -> TestResult {
    let _serial = serial();
    let tmp = TempDir::new("handcrafted")?;
    let cx_dir = tmp.path().join("cx");
    fs::create_dir_all(&cx_dir)?;

    // 2a. Clean deployment created by real `fss-lab run intrusion`
    {
        let started = Instant::now();
        let dep = tmp.path().join("clean");
        init_intrusion_deployment(&dep)?;
        let run = run_doctor_read_only(&dep)?;
        let verdict = json_string_field(&run.stdout, "verdict").unwrap_or_default();
        let all_clean = [
            "deployment.layout",
            "deployment.writer",
            "ledger.journal",
            "effects.journal",
            "effects.obligations",
            "publication.staging",
            "objects.spool",
            "publication.roots",
            "objects.unreferenced",
            "objects.tombstones",
            "imports.incomplete",
            "ledger.sidecars",
            "effects.sidecars",
        ]
        .iter()
        .all(|id| check_status(&run.stdout, id).ok().as_deref() == Some("clean"));
        let rec = Record::new("doctor_handcrafted_clean")
            .check("exit_code", 0_i32, run.exit_code)
            .check("verdict", "healthy", verdict.as_str())
            .check("all_checks_clean", true, all_clean)
            .check(
                "tree_digest",
                run.before_digest.as_str(),
                run.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(run.exit_code, 0);
        assert_eq!(verdict, "healthy");
        assert!(all_clean, "expected all clean: {}", run.stdout);
    }

    // 2b. Incomplete ledger tail
    {
        let started = Instant::now();
        let dep = tmp.path().join("incomplete_tail");
        init_empty_deployment(&dep, &cx_dir, "incomplete_tail")?;
        append_bytes(&dep.join(RELATIVE_PATH_LEDGER), b"FSSJRN01")?;
        let run = run_doctor_read_only(&dep)?;
        let verdict = json_string_field(&run.stdout, "verdict").unwrap_or_default();
        let ledger_status = check_status(&run.stdout, "ledger.journal")?;
        let ledger_json = extract_check_json(&run.stdout, "ledger.journal")?;
        let names_truncate = ledger_json.contains("--truncate-incomplete-tail ledger");
        let rec = Record::new("doctor_handcrafted_incomplete_tail")
            .check("exit_code", 3_i32, run.exit_code)
            .check("verdict", "attention_required", verdict.as_str())
            .check("ledger_status", "incomplete_tail", ledger_status.as_str())
            .check("names_truncate", true, names_truncate)
            .check(
                "tree_digest",
                run.before_digest.as_str(),
                run.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(run.exit_code, 3);
        assert_eq!(ledger_status, "incomplete_tail");
        assert!(names_truncate, "{ledger_json}");
    }

    // 2c. Orphaned staging + recover --discard-orphaned-staging -> healthy
    {
        let started = Instant::now();
        let dep = tmp.path().join("orphaned_staging");
        init_empty_deployment(&dep, &cx_dir, "orphaned_staging")?;
        let staging_file = dep
            .join(RELATIVE_PATH_OBJECTS)
            .join(LOCAL_SPOOL_DIR)
            .join("staging")
            .join(format!("{}.0.tmp", hex64(b"orphan-stage-1")));
        fs::write(&staging_file, b"partial-staged-payload")?;
        let before_run = run_doctor_read_only(&dep)?;
        let staging_status = check_status(&before_run.stdout, "publication.staging")?;
        let staging_json = extract_check_json(&before_run.stdout, "publication.staging")?;
        let names_discard = staging_json.contains("--discard-orphaned-staging");
        assert_eq!(before_run.exit_code, 3);
        assert_eq!(staging_status, "orphaned_staging");
        assert!(names_discard, "{staging_json}");

        let recover_out = run_lab_recover(&dep, &["--discard-orphaned-staging"])?;
        let recover_stdout = String::from_utf8(recover_out.stdout)?;
        assert_eq!(recover_out.status.code(), Some(0), "{recover_stdout}");
        assert!(
            recover_stdout.contains("\"outcome\":\"applied\""),
            "{recover_stdout}"
        );

        let after_run = run_doctor_read_only(&dep)?;
        let after_verdict = json_string_field(&after_run.stdout, "verdict").unwrap_or_default();
        let rec = Record::new("doctor_handcrafted_orphaned_staging")
            .check("initial_exit", 3_i32, before_run.exit_code)
            .check(
                "staging_status",
                "orphaned_staging",
                staging_status.as_str(),
            )
            .check("names_discard", true, names_discard)
            .check(
                "initial_tree_digest",
                before_run.before_digest.as_str(),
                before_run.after_digest.as_str(),
            )
            .check("post_exit", 0_i32, after_run.exit_code)
            .check("post_verdict", "healthy", after_verdict.as_str())
            .check(
                "post_tree_digest",
                after_run.before_digest.as_str(),
                after_run.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(after_run.exit_code, 0);
        assert_eq!(after_verdict, "healthy");
    }

    // 2d. Broken root
    {
        let started = Instant::now();
        let dep = tmp.path().join("broken_root");
        init_empty_deployment(&dep, &cx_dir, "broken_root")?;
        publish_slot_without_ledger(&dep, "slot_broken")?;
        fs::write(
            dep.join(RELATIVE_PATH_OBJECTS)
                .join(LOCAL_ROOTS_DIR)
                .join(format!("slot_broken{ROOT_RECORD_SUFFIX}")),
            b"corrupt-root-record-bytes",
        )?;
        let run = run_doctor_read_only(&dep)?;
        let roots_status = check_status(&run.stdout, "publication.roots")?;
        let unref_status = check_status(&run.stdout, "objects.unreferenced")?;
        let rec = Record::new("doctor_handcrafted_broken_root")
            .check("exit_code", 3_i32, run.exit_code)
            .check("roots_status", "broken_roots", roots_status.as_str())
            .check(
                "unreferenced_status",
                "unreferenced_objects",
                unref_status.as_str(),
            )
            .check(
                "tree_digest",
                run.before_digest.as_str(),
                run.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(run.exit_code, 3);
        assert_eq!(roots_status, "broken_roots");
        assert_eq!(unref_status, "unreferenced_objects");
    }

    // 2e. Pending root (durable root without matching ledger batch)
    {
        let started = Instant::now();
        let dep = tmp.path().join("pending_root");
        init_empty_deployment(&dep, &cx_dir, "pending_root")?;
        publish_slot_without_ledger(&dep, "slot_pending")?;
        let run = run_doctor_read_only(&dep)?;
        let roots_status = check_status(&run.stdout, "publication.roots")?;
        let roots_json = extract_check_json(&run.stdout, "publication.roots")?;
        let names_rerun = roots_json.contains("\"action\":\"rerun_producing_command\"");
        let rec = Record::new("doctor_handcrafted_pending_root")
            .check("exit_code", 3_i32, run.exit_code)
            .check("roots_status", "pending_roots", roots_status.as_str())
            .check("names_rerun", true, names_rerun)
            .check(
                "tree_digest",
                run.before_digest.as_str(),
                run.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(run.exit_code, 3);
        assert_eq!(roots_status, "pending_roots");
        assert!(names_rerun, "{roots_json}");
    }

    // 2f. Indeterminate obligation (lost ack)
    {
        let started = Instant::now();
        let dep = tmp.path().join("indeterminate_obligation");
        init_empty_deployment(&dep, &cx_dir, "indeterminate_obligation")?;
        {
            let mut journal = DurableEffectJournal::open(
                dep.join(RELATIVE_PATH_EFFECTS),
                IncompleteTailPolicy::Reject,
            )?;
            let op = OperationId::parse("op:doctor-real:lost-ack")?;
            let intent = EffectIntent {
                operation_id: op.clone(),
                idempotency_key: IdempotencyKey::parse("idempotency:doctor-real:lost-ack")?,
                effect_class: "alert.dispatch".to_owned(),
                request_digest: ContentDigest::sha256(b"alert-req"),
                precondition_digest: ContentDigest::sha256(b"alert-pre"),
            };
            let obligation = ObligationId::parse("obligation:doctor-real:lost-ack")?;
            let _ = journal.prepare(intent, obligation, "delivery_ack", TimestampNs(10))?;
            let _ = journal.transition(&op, EffectState::Committed, TimestampNs(20), None, None)?;
            let _ = journal.mark_indeterminate(&op, TimestampNs(30), "provider_ack_lost")?;
            assert!(
                journal
                    .operations()
                    .any(|r| r.intent.operation_id == op && r.state == EffectState::Indeterminate)
            );
        }
        let run = run_doctor_read_only(&dep)?;
        let ob_status = check_status(&run.stdout, "effects.obligations")?;
        let ob_json = extract_check_json(&run.stdout, "effects.obligations")?;
        let names_reconcile = ob_json.contains("--reconcile-effects");
        let rec = Record::new("doctor_handcrafted_indeterminate_obligation")
            .check("exit_code", 3_i32, run.exit_code)
            .check(
                "obligations_status",
                "indeterminate_obligations",
                ob_status.as_str(),
            )
            .check("names_reconcile", true, names_reconcile)
            .check(
                "tree_digest",
                run.before_digest.as_str(),
                run.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(run.exit_code, 3);
        assert_eq!(ob_status, "indeterminate_obligations");
        assert!(names_reconcile, "{ob_json}");
    }

    // 2g. Incomplete file import -> healthy once manifest batch lands
    {
        let started = Instant::now();
        let dep = tmp.path().join("incomplete_import");
        init_empty_deployment(&dep, &cx_dir, "incomplete_import")?;
        let ledger_path = dep.join(RELATIVE_PATH_LEDGER);
        append_batch(
            &ledger_path,
            LINEAGE,
            "batch:file-import:imp42:c0",
            "obj:import:imp42:c0",
            "sensor_capsule",
        )?;
        let before_run = run_doctor_read_only(&dep)?;
        let imp_status = check_status(&before_run.stdout, "imports.incomplete")?;
        let imp_json = extract_check_json(&before_run.stdout, "imports.incomplete")?;
        let lists_imp42 = imp_json.contains("\"incomplete_imports\":[\"imp42\"]");
        assert_eq!(before_run.exit_code, 3);
        assert_eq!(imp_status, "incomplete_imports");
        assert!(lists_imp42, "{imp_json}");

        append_batch(
            &ledger_path,
            LINEAGE,
            "batch:file-import:imp42:manifest",
            "obj:import:imp42:manifest",
            FAMILY_FILE_IMPORT_MANIFEST,
        )?;
        let after_run = run_doctor_read_only(&dep)?;
        let after_status = check_status(&after_run.stdout, "imports.incomplete")?;
        let after_verdict = json_string_field(&after_run.stdout, "verdict").unwrap_or_default();
        let rec = Record::new("doctor_handcrafted_incomplete_import")
            .check("initial_exit", 3_i32, before_run.exit_code)
            .check("initial_status", "incomplete_imports", imp_status.as_str())
            .check("lists_import_id", true, lists_imp42)
            .check(
                "initial_tree_digest",
                before_run.before_digest.as_str(),
                before_run.after_digest.as_str(),
            )
            .check("post_exit", 0_i32, after_run.exit_code)
            .check("post_verdict", "healthy", after_verdict.as_str())
            .check("post_status", "clean", after_status.as_str())
            .check(
                "post_tree_digest",
                after_run.before_digest.as_str(),
                after_run.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(after_run.exit_code, 0);
        assert_eq!(after_verdict, "healthy");
        assert_eq!(after_status, "clean");
    }

    // 2h. Empty directory -> not_a_deployment (exit 4)
    {
        let started = Instant::now();
        let empty = tmp.path().join("empty_dir");
        fs::create_dir_all(&empty)?;
        let run = run_doctor_read_only(&empty)?;
        let verdict = json_string_field(&run.stdout, "verdict").unwrap_or_default();
        let layout_status = check_status(&run.stdout, "deployment.layout")?;
        let rec = Record::new("doctor_handcrafted_empty_dir")
            .check("exit_code", 4_i32, run.exit_code)
            .check("verdict", "not_a_deployment", verdict.as_str())
            .check("layout_status", "missing", layout_status.as_str())
            .check(
                "tree_digest",
                run.before_digest.as_str(),
                run.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(run.exit_code, 4);
        assert_eq!(verdict, "not_a_deployment");
        assert_eq!(layout_status, "missing");
    }

    // 2i. Random non-deployment directory -> not_a_deployment (exit 4)
    {
        let started = Instant::now();
        let random_dir = tmp.path().join("random_dir");
        fs::create_dir_all(random_dir.join("notes"))?;
        fs::write(random_dir.join("readme.txt"), b"ordinary operator files")?;
        fs::write(random_dir.join("notes").join("data.bin"), b"\x00\x01\x02")?;
        let run = run_doctor_read_only(&random_dir)?;
        let verdict = json_string_field(&run.stdout, "verdict").unwrap_or_default();
        let layout_status = check_status(&run.stdout, "deployment.layout")?;
        let rec = Record::new("doctor_handcrafted_random_dir")
            .check("exit_code", 4_i32, run.exit_code)
            .check("verdict", "not_a_deployment", verdict.as_str())
            .check("layout_status", "missing", layout_status.as_str())
            .check(
                "tree_digest",
                run.before_digest.as_str(),
                run.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(run.exit_code, 4);
        assert_eq!(verdict, "not_a_deployment");
        assert_eq!(layout_status, "missing");
    }

    // 2j. Unreadable LAYOUT / root -> unreadable (exit 1)
    {
        let started = Instant::now();
        let dep = tmp.path().join("unreadable_root");
        init_empty_deployment(&dep, &cx_dir, "unreadable_root")?;

        // Deterministic check via DoctorIo (works even if remote rch worker runs as uid 0).
        let before_io = tree_digest(&dep)?;
        let io = DoctorIo {
            fs: &HostSpoolIo,
            files: &PermissionDeniedLayoutIo,
            lock_table: &HostLockTableSource,
        };
        let report = inspect_deployment_with(&dep, io, DoctorLimits::default());
        let after_io = tree_digest(&dep)?;
        let io_json = report.to_json();
        let io_access_status = check_status(&io_json, "deployment.access")?;
        assert_eq!(before_io, after_io);
        assert_eq!(report.verdict, DoctorVerdict::Unreadable);
        assert_eq!(report.exit_code(), 1);
        assert_eq!(io_access_status, "unreadable");

        // Also test real `chmod 0o000` through the real `fss` binary when the kernel enforces
        // non-root DAC permissions (automatically restored by `ModeGuard` on drop).
        let layout_path = dep.join("LAYOUT");
        let _mode_guard = ModeGuard::set(&layout_path, 0o000, 0o600)?;
        let real_chmod_enforced = matches!(
            fs::read(&layout_path),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied
        );
        let mut observed_binary_exit: Option<i32> = None;
        let mut observed_binary_verdict: Option<String> = None;
        if real_chmod_enforced {
            let output = Command::new(env!("CARGO_BIN_EXE_fss"))
                .args([
                    OsString::from("doctor"),
                    OsString::from("--json"),
                    OsString::from("--root"),
                    dep.as_os_str().to_owned(),
                ])
                .output()?;
            let code = output.status.code().unwrap_or(-1);
            let stdout = String::from_utf8(output.stdout)?;
            let stderr = String::from_utf8(output.stderr)?;
            assert!(stderr.is_empty(), "{stderr}");
            let verdict = json_string_field(&stdout, "verdict").unwrap_or_default();
            assert_eq!(code, 1, "{stdout}");
            assert_eq!(verdict, "unreadable", "{stdout}");
            assert_eq!(check_status(&stdout, "deployment.access")?, "unreadable");
            observed_binary_exit = Some(code);
            observed_binary_verdict = Some(verdict);
        }
        drop(_mode_guard);

        let expected_binary_exit = real_chmod_enforced.then_some(1_i32);
        let expected_binary_verdict = real_chmod_enforced.then(|| "unreadable".to_owned());
        let rec = Record::new("doctor_handcrafted_unreadable")
            .check("io_exit", 1_i32, i32::from(report.exit_code()))
            .check("io_access_status", "unreadable", io_access_status.as_str())
            .check(
                "binary_chmod_exit",
                expected_binary_exit,
                observed_binary_exit,
            )
            .check(
                "binary_chmod_verdict",
                expected_binary_verdict,
                observed_binary_verdict,
            )
            .check("tree_digest", before_io.as_str(), after_io.as_str());
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Test 3: Exhaustive 29-row crash-matrix corpus + round-3 doctor->recover->doctor loop
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum MatrixSlugExpect {
    /// Not applicable in the intrusion scenario; no sub-root exists.
    NotApplicable,
    /// Already healthy before recovery (including `cancel.deployment_open` after crash-matrix's
    /// reopen check); producing-command rerun stays healthy.
    AlreadyHealthy,
    /// Pending root (`publication.roots = pending_roots`); resolved by rerunning the producing
    /// command (`rerun/<slug>`).
    PendingRootRerun,
    /// Unreferenced objects (`objects.unreferenced = unreferenced_objects`); resolved by rerunning
    /// the producing command (`rerun/<slug>`). `is_cancel` also checks zero orphans and zero
    /// indeterminate obligations.
    UnreferencedRerun { is_cancel: bool },
    /// `publish.after_root_temp_write`: `orphaned_root_temps` + `unreferenced_objects`;
    /// `fss-lab recover --discard-orphaned-temps` clears the root temp, and producing-command
    /// rerun (`rerun/<slug>`) reaches `healthy`.
    OrphanedTempRecoverThenRerun,
    /// `append.body_write` / `append.body_sync`: `incomplete_tail`;
    /// `fss-lab recover --truncate-incomplete-tail ledger` clears the torn tail leaving
    /// `pending_roots`, and producing-command rerun (`rerun/<slug>`) reaches `healthy`.
    IncompleteTailRecoverThenRerun,
    /// `effect.lost_ack`: `indeterminate_obligations` + `unreferenced_objects`;
    /// `fss-lab recover --reconcile-effects` resolves the obligation to `Verified`, and
    /// producing-command rerun (`rerun/<slug>`) reaches `healthy`.
    LostAckReconcileThenRerun,
    /// `effect.after_commit_before_dispatch`: `indeterminate_obligations`; `--reconcile-effects`
    /// returns `indeterminate_remains`, and doctor MUST honestly stay `indeterminate_obligations`.
    UnobservedEffectStaysIndeterminate,
}

const fn matrix_publish_expect(point: PublishCutPoint) -> (&'static str, MatrixSlugExpect) {
    match point {
        PublishCutPoint::AfterChildrenVerified => (
            "publish.after_children_verified",
            MatrixSlugExpect::UnreferencedRerun { is_cancel: false },
        ),
        PublishCutPoint::AfterManifestBody => (
            "publish.after_manifest_body",
            MatrixSlugExpect::UnreferencedRerun { is_cancel: false },
        ),
        PublishCutPoint::AfterRootTempWrite => (
            "publish.after_root_temp_write",
            MatrixSlugExpect::OrphanedTempRecoverThenRerun,
        ),
        PublishCutPoint::AfterRootRename => (
            "publish.after_root_rename",
            MatrixSlugExpect::PendingRootRerun,
        ),
    }
}

const fn matrix_ledger_expect(point: LedgerCutPoint) -> (&'static str, MatrixSlugExpect) {
    match point {
        LedgerCutPoint::AfterRootDurable => (
            "ledger.after_root_durable",
            MatrixSlugExpect::PendingRootRerun,
        ),
    }
}

const fn matrix_append_expect(phase: AppendPhase) -> (&'static str, MatrixSlugExpect) {
    match phase {
        AppendPhase::BodyWrite => (
            "append.body_write",
            MatrixSlugExpect::IncompleteTailRecoverThenRerun,
        ),
        AppendPhase::BodySync => (
            "append.body_sync",
            MatrixSlugExpect::IncompleteTailRecoverThenRerun,
        ),
        AppendPhase::CommitWrite => ("append.commit_write", MatrixSlugExpect::AlreadyHealthy),
        AppendPhase::CommitSync => ("append.commit_sync", MatrixSlugExpect::AlreadyHealthy),
        AppendPhase::ReconcileRead => ("append.reconcile_read", MatrixSlugExpect::NotApplicable),
        AppendPhase::ReconcileTruncate => {
            ("append.reconcile_truncate", MatrixSlugExpect::NotApplicable)
        }
        AppendPhase::ReconcileSync => ("append.reconcile_sync", MatrixSlugExpect::NotApplicable),
        AppendPhase::ReconcileSeek => ("append.reconcile_seek", MatrixSlugExpect::NotApplicable),
    }
}

fn expected_matrix_slugs() -> Vec<(&'static str, MatrixSlugExpect)> {
    let mut rows = Vec::with_capacity(EXPECTED_MATRIX_ROWS);
    for point in [
        PublishCutPoint::AfterChildrenVerified,
        PublishCutPoint::AfterManifestBody,
        PublishCutPoint::AfterRootTempWrite,
        PublishCutPoint::AfterRootRename,
    ] {
        rows.push(matrix_publish_expect(point));
    }
    rows.push(matrix_ledger_expect(LedgerCutPoint::AfterRootDurable));
    for phase in [
        AppendPhase::BodyWrite,
        AppendPhase::BodySync,
        AppendPhase::CommitWrite,
        AppendPhase::CommitSync,
        AppendPhase::ReconcileRead,
        AppendPhase::ReconcileTruncate,
        AppendPhase::ReconcileSync,
        AppendPhase::ReconcileSeek,
    ] {
        rows.push(matrix_append_expect(phase));
    }
    rows.extend_from_slice(&[
        (
            "effect.lost_ack",
            MatrixSlugExpect::LostAckReconcileThenRerun,
        ),
        (
            "effect.after_commit_before_dispatch",
            MatrixSlugExpect::UnobservedEffectStaysIndeterminate,
        ),
        ("cancel.deployment_open", MatrixSlugExpect::AlreadyHealthy),
        ("cancel.stage_objects", MatrixSlugExpect::NotApplicable),
        ("cancel.stage_manifest", MatrixSlugExpect::NotApplicable),
        (
            "cancel.publish_root",
            MatrixSlugExpect::UnreferencedRerun { is_cancel: true },
        ),
        (
            "cancel.publish_event",
            MatrixSlugExpect::UnreferencedRerun { is_cancel: true },
        ),
        ("cancel.append_batch", MatrixSlugExpect::NotApplicable),
        (
            "cancel.evaluate_policy",
            MatrixSlugExpect::UnreferencedRerun { is_cancel: true },
        ),
        (
            "cancel.dispatch_alert",
            MatrixSlugExpect::UnreferencedRerun { is_cancel: true },
        ),
        ("cancel.compile_situation", MatrixSlugExpect::AlreadyHealthy),
        ("cancel.seal_handoff", MatrixSlugExpect::AlreadyHealthy),
        (
            "cancel.after_children_verified",
            MatrixSlugExpect::UnreferencedRerun { is_cancel: true },
        ),
        (
            "cancel.after_manifest_body",
            MatrixSlugExpect::UnreferencedRerun { is_cancel: true },
        ),
        (
            "cancel.after_root_temp_write",
            MatrixSlugExpect::UnreferencedRerun { is_cancel: true },
        ),
        ("cancel.after_root_rename", MatrixSlugExpect::AlreadyHealthy),
    ]);
    rows
}

#[test]
fn test_crash_matrix_corpus_doctor_recover_doctor_loop() -> TestResult {
    let _serial = serial();
    let tmp = TempDir::new("crash_matrix_corpus")?;
    let matrix_root = tmp.path().join("matrix");
    let work_root = tmp.path().join("work");
    fs::create_dir_all(&work_root)?;

    let matrix_out = run_lab(&["crash-matrix", "--json"], &matrix_root)?;
    let matrix_stdout = String::from_utf8(matrix_out.stdout)?;
    assert_eq!(
        matrix_out.status.code(),
        Some(0),
        "fss-lab crash-matrix failed: {matrix_stdout}\n{}",
        String::from_utf8_lossy(&matrix_out.stderr)
    );
    assert!(
        matrix_stdout.trim_end().ends_with("\"verdict\":\"pass\"}"),
        "{matrix_stdout}"
    );

    let slugs = expected_matrix_slugs();
    assert_eq!(slugs.len(), EXPECTED_MATRIX_ROWS);
    let matrix_rows: Vec<&str> = matrix_stdout.split("{\"fault\":").skip(1).collect();
    assert_eq!(matrix_rows.len(), EXPECTED_MATRIX_ROWS);

    for (slug, expect) in slugs {
        let started = Instant::now();
        let step_name = format!("doctor_slug_{}", slug.replace('.', "_"));
        let subroot = matrix_root.join(slug);

        let row_json = matrix_rows
            .iter()
            .copied()
            .find(|row| row.starts_with(&format!("\"{slug}\"")))
            .ok_or_else(|| format!("missing crash-matrix row for {slug}"))?;

        if matches!(expect, MatrixSlugExpect::NotApplicable) {
            let obs_class = json_string_field(row_json, "observed_class").unwrap_or_default();
            let dir_absent = !subroot.exists();
            let rec = Record::new(&step_name)
                .check("observed_class", "not_applicable", obs_class.as_str())
                .check("subroot_absent", true, dir_absent);
            rec.emit_checked(started.elapsed().as_millis(), rec.passed());
            assert_eq!(obs_class, "not_applicable", "{slug}: {row_json}");
            assert!(dir_absent, "{slug} must not create a directory");
            continue;
        }

        assert!(
            subroot.is_dir(),
            "runnable crash-matrix slug {slug} missing subroot at {}",
            subroot.display()
        );

        // 1. Initial doctor call on untouched crashed sub-root (strict read-only proof)
        let init_doc = run_doctor_read_only(&subroot)?;
        let init_verdict = json_string_field(&init_doc.stdout, "verdict").unwrap_or_default();

        let (exp_init_exit, exp_init_verdict, exp_primary_check, obs_primary_check) = match expect {
            MatrixSlugExpect::NotApplicable => {
                return Err(format!("unexpected NotApplicable arm for {slug}").into());
            }
            MatrixSlugExpect::AlreadyHealthy => (
                0_i32,
                "healthy",
                "clean",
                check_status(&init_doc.stdout, "publication.roots")?,
            ),
            MatrixSlugExpect::PendingRootRerun => {
                let roots_json = extract_check_json(&init_doc.stdout, "publication.roots")?;
                assert!(
                    roots_json.contains("\"action\":\"rerun_producing_command\""),
                    "{slug}: {roots_json}"
                );
                (
                    3_i32,
                    "attention_required",
                    "pending_roots",
                    check_status(&init_doc.stdout, "publication.roots")?,
                )
            }
            MatrixSlugExpect::UnreferencedRerun { is_cancel } => {
                if is_cancel {
                    assert_eq!(
                        check_status(&init_doc.stdout, "publication.staging")?,
                        "clean",
                        "{slug}"
                    );
                    assert_eq!(
                        check_status(&init_doc.stdout, "publication.roots")?,
                        "clean",
                        "{slug}"
                    );
                    assert_eq!(
                        check_status(&init_doc.stdout, "effects.obligations")?,
                        "clean",
                        "{slug}"
                    );
                }
                (
                    3_i32,
                    "attention_required",
                    "unreferenced_objects",
                    check_status(&init_doc.stdout, "objects.unreferenced")?,
                )
            }
            MatrixSlugExpect::OrphanedTempRecoverThenRerun => {
                let roots_json = extract_check_json(&init_doc.stdout, "publication.roots")?;
                assert!(
                    roots_json.contains("--discard-orphaned-temps"),
                    "{slug}: {roots_json}"
                );
                assert_eq!(
                    check_status(&init_doc.stdout, "objects.unreferenced")?,
                    "unreferenced_objects",
                    "{slug}"
                );
                (
                    3_i32,
                    "attention_required",
                    "orphaned_root_temps",
                    check_status(&init_doc.stdout, "publication.roots")?,
                )
            }
            MatrixSlugExpect::IncompleteTailRecoverThenRerun => {
                let ledger_json = extract_check_json(&init_doc.stdout, "ledger.journal")?;
                assert!(
                    ledger_json.contains("--truncate-incomplete-tail ledger"),
                    "{slug}: {ledger_json}"
                );
                // The committed prefix before the torn root-commit record replays cleanly,
                // so doctor already knows the durable slot-sources root is `pending_roots`.
                assert_eq!(
                    check_status(&init_doc.stdout, "publication.roots")?,
                    "pending_roots",
                    "{slug}"
                );
                assert_eq!(
                    check_status(&init_doc.stdout, "imports.incomplete")?,
                    "clean",
                    "{slug}"
                );
                (
                    3_i32,
                    "attention_required",
                    "incomplete_tail",
                    check_status(&init_doc.stdout, "ledger.journal")?,
                )
            }
            MatrixSlugExpect::LostAckReconcileThenRerun
            | MatrixSlugExpect::UnobservedEffectStaysIndeterminate => {
                let ob_json = extract_check_json(&init_doc.stdout, "effects.obligations")?;
                assert!(ob_json.contains("--reconcile-effects"), "{slug}: {ob_json}");
                (
                    3_i32,
                    "attention_required",
                    "indeterminate_obligations",
                    check_status(&init_doc.stdout, "effects.obligations")?,
                )
            }
        };

        assert_eq!(
            init_doc.exit_code, exp_init_exit,
            "{slug} initial exit mismatch: {}",
            init_doc.stdout
        );
        assert_eq!(
            init_verdict, exp_init_verdict,
            "{slug} initial verdict mismatch: {}",
            init_doc.stdout
        );
        assert_eq!(
            obs_primary_check, exp_primary_check,
            "{slug} initial primary check mismatch: {}",
            init_doc.stdout
        );

        // 2. For operator-action slugs, run separate-process `fss-lab recover` on a fresh copy
        //    and verify the exact post-recover doctor transition (read-only).
        match expect {
            MatrixSlugExpect::OrphanedTempRecoverThenRerun => {
                let copy = work_root.join(slug);
                copy_tree(&subroot, &copy)?;
                let rec_out = run_lab_recover(&copy, &["--discard-orphaned-temps"])?;
                let rec_stdout = String::from_utf8(rec_out.stdout)?;
                assert_eq!(rec_out.status.code(), Some(0), "{slug}: {rec_stdout}");
                assert!(
                    rec_stdout.contains("\"outcome\":\"applied\""),
                    "{rec_stdout}"
                );
                let mid_doc = run_doctor_read_only(&copy)?;
                assert_eq!(
                    check_status(&mid_doc.stdout, "publication.roots")?,
                    "clean",
                    "{slug} orphaned temp must clear after recover"
                );
                assert_eq!(
                    check_status(&mid_doc.stdout, "objects.unreferenced")?,
                    "unreferenced_objects",
                    "{slug} staged objects stay unreferenced until producing-command rerun"
                );
            }
            MatrixSlugExpect::IncompleteTailRecoverThenRerun => {
                let copy = work_root.join(slug);
                copy_tree(&subroot, &copy)?;
                let rec_out = run_lab_recover(&copy, &["--truncate-incomplete-tail", "ledger"])?;
                let rec_stdout = String::from_utf8(rec_out.stdout)?;
                assert_eq!(rec_out.status.code(), Some(0), "{slug}: {rec_stdout}");
                assert!(
                    rec_stdout.contains("\"outcome\":\"applied\""),
                    "{rec_stdout}"
                );
                let mid_doc = run_doctor_read_only(&copy)?;
                assert_eq!(check_status(&mid_doc.stdout, "ledger.journal")?, "clean");
                assert_eq!(
                    check_status(&mid_doc.stdout, "publication.roots")?,
                    "pending_roots"
                );
            }
            MatrixSlugExpect::LostAckReconcileThenRerun => {
                let copy = work_root.join(slug);
                copy_tree(&subroot, &copy)?;
                let rec_out = run_lab_recover(&copy, &["--reconcile-effects"])?;
                let rec_stdout = String::from_utf8(rec_out.stdout)?;
                assert_eq!(rec_out.status.code(), Some(0), "{slug}: {rec_stdout}");
                assert!(
                    rec_stdout.contains("\"outcome\":\"applied\""),
                    "{rec_stdout}"
                );
                assert!(rec_stdout.contains("\"indeterminate\":0"), "{rec_stdout}");
                let mid_doc = run_doctor_read_only(&copy)?;
                assert_eq!(
                    check_status(&mid_doc.stdout, "effects.obligations")?,
                    "clean",
                    "{slug} reconciled obligation must clear to clean"
                );
                assert_eq!(
                    check_status(&mid_doc.stdout, "objects.unreferenced")?,
                    "unreferenced_objects",
                    "{slug} staged objects stay unreferenced until producing-command rerun"
                );
            }
            MatrixSlugExpect::UnobservedEffectStaysIndeterminate => {
                let copy = work_root.join(slug);
                copy_tree(&subroot, &copy)?;
                let rec_out = run_lab_recover(&copy, &["--reconcile-effects"])?;
                let rec_stdout = String::from_utf8(rec_out.stdout)?;
                assert_eq!(rec_out.status.code(), Some(0), "{slug}: {rec_stdout}");
                assert!(
                    rec_stdout.contains("\"outcome\":\"indeterminate_remains\""),
                    "{slug}: {rec_stdout}"
                );
                let mid_doc = run_doctor_read_only(&copy)?;
                assert_eq!(mid_doc.exit_code, 3);
                assert_eq!(
                    check_status(&mid_doc.stdout, "effects.obligations")?,
                    "indeterminate_obligations",
                    "{slug} must stay indeterminate_obligations"
                );
            }
            MatrixSlugExpect::NotApplicable
            | MatrixSlugExpect::AlreadyHealthy
            | MatrixSlugExpect::PendingRootRerun
            | MatrixSlugExpect::UnreferencedRerun { .. } => {}
        }

        // 3. Final doctor call on the recovered + producing-command-rerun sub-root
        //    (`<matrix_root>/rerun/<slug>`), with strict read-only tree-digest proof.
        let rerun_root = matrix_root.join("rerun").join(slug);
        assert!(
            rerun_root.is_dir(),
            "missing rerun subroot for {slug} at {}",
            rerun_root.display()
        );
        let post_doc = run_doctor_read_only(&rerun_root)?;
        let (exp_post_exit, exp_post_verdict) = match expect {
            MatrixSlugExpect::NotApplicable => {
                return Err(format!("unexpected NotApplicable post arm for {slug}").into());
            }
            MatrixSlugExpect::UnobservedEffectStaysIndeterminate => {
                assert_eq!(
                    check_status(&post_doc.stdout, "effects.obligations")?,
                    "indeterminate_obligations",
                    "{slug} rerun must still honestly report indeterminate_obligations"
                );
                (3_i32, "attention_required")
            }
            MatrixSlugExpect::AlreadyHealthy
            | MatrixSlugExpect::PendingRootRerun
            | MatrixSlugExpect::UnreferencedRerun { .. }
            | MatrixSlugExpect::OrphanedTempRecoverThenRerun
            | MatrixSlugExpect::IncompleteTailRecoverThenRerun
            | MatrixSlugExpect::LostAckReconcileThenRerun => (0_i32, "healthy"),
        };

        let post_verdict = json_string_field(&post_doc.stdout, "verdict").unwrap_or_default();
        let rec = Record::new(&step_name)
            .check("initial_exit", exp_init_exit, init_doc.exit_code)
            .check("initial_verdict", exp_init_verdict, init_verdict.as_str())
            .check(
                "initial_primary_check",
                exp_primary_check,
                obs_primary_check.as_str(),
            )
            .check(
                "initial_tree_digest",
                init_doc.before_digest.as_str(),
                init_doc.after_digest.as_str(),
            )
            .check("post_exit", exp_post_exit, post_doc.exit_code)
            .check("post_verdict", exp_post_verdict, post_verdict.as_str())
            .check(
                "post_tree_digest",
                post_doc.before_digest.as_str(),
                post_doc.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(
            post_doc.exit_code, exp_post_exit,
            "{slug} post-recovery exit mismatch: {}",
            post_doc.stdout
        );
        assert_eq!(
            post_verdict, exp_post_verdict,
            "{slug} post-recovery verdict mismatch: {}",
            post_doc.stdout
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Test 4: Foreign trailing bytes same-file plan-digest equality & corrupt history
// ---------------------------------------------------------------------------

#[test]
fn test_foreign_trailing_bytes_same_file_plan_digest_and_corrupt_history() -> TestResult {
    let _serial = serial();
    let tmp = TempDir::new("foreign_and_corrupt")?;

    // 4a. Foreign trailing bytes on the EXACT same deployment root & file (never a copy)
    {
        let started = Instant::now();
        let dep = tmp.path().join("foreign_same_file");
        init_intrusion_deployment(&dep)?;
        let ledger_path = dep.join(RELATIVE_PATH_LEDGER);
        append_bytes(&ledger_path, b"FOREIGN_TRAILING_GARBAGE_NOT_FSS_RECORD")?;

        // Doctor call #1 (read-only)
        let doc_before = run_doctor_read_only(&dep)?;
        let ledger_check = extract_check_json(&doc_before.stdout, "ledger.journal")?;
        let ledger_status = check_status(&doc_before.stdout, "ledger.journal")?;
        let doctor_plan_digest =
            json_string_field(ledger_check, "plan_digest").ok_or("missing doctor plan_digest")?;
        let doctor_names_apply =
            ledger_check.contains(&format!("--apply-ledger-repair {doctor_plan_digest}"));
        assert_eq!(doc_before.exit_code, 3);
        assert_eq!(ledger_status, "foreign_trailing_bytes");
        assert!(doctor_names_apply, "{ledger_check}");

        // Plan via `fss-lab recover --plan-ledger-repair` on the exact same file (also read-only)
        let plan_before_digest = tree_digest(&dep)?;
        let plan_out = run_lab_recover(&dep, &["--plan-ledger-repair"])?;
        let plan_after_digest = tree_digest(&dep)?;
        let plan_stdout = String::from_utf8(plan_out.stdout)?;
        assert_eq!(plan_out.status.code(), Some(0), "{plan_stdout}");
        assert_eq!(plan_before_digest, plan_after_digest);
        let recover_plan_digest =
            json_string_field(&plan_stdout, "plan_digest").ok_or("missing recover plan_digest")?;
        assert_eq!(
            doctor_plan_digest, recover_plan_digest,
            "doctor plan_digest must equal recover --plan-ledger-repair on the exact same file"
        );

        // Apply on the exact same file using doctor's plan_digest directly
        let apply_out = run_lab_recover(&dep, &["--apply-ledger-repair", &doctor_plan_digest])?;
        let apply_stdout = String::from_utf8(apply_out.stdout)?;
        assert_eq!(
            apply_out.status.code(),
            Some(0),
            "apply failed: {apply_stdout}\n{}",
            String::from_utf8_lossy(&apply_out.stderr)
        );
        assert!(
            apply_stdout.contains("\"outcome\":\"applied\""),
            "{apply_stdout}"
        );

        // Confirm the expected quarantine sidecar was created in `ledger/`
        let quarantine_count = fs::read_dir(dep.join("ledger"))?
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.ends_with(".quarantine"))
            })
            .count();
        assert_eq!(
            quarantine_count, 1,
            "expected exactly one quarantine sidecar"
        );

        // Doctor call #2 (read-only after apply): healthy with informational quarantine_sidecars
        let doc_after = run_doctor_read_only(&dep)?;
        let after_verdict = json_string_field(&doc_after.stdout, "verdict").unwrap_or_default();
        let after_ledger = check_status(&doc_after.stdout, "ledger.journal")?;
        let after_sidecars = check_status(&doc_after.stdout, "ledger.sidecars")?;
        let after_sidecars_sev = check_severity(&doc_after.stdout, "ledger.sidecars")?;

        let rec = Record::new("doctor_foreign_trailing_bytes_same_file_plan_digest")
            .check("initial_exit", 3_i32, doc_before.exit_code)
            .check(
                "initial_ledger_status",
                "foreign_trailing_bytes",
                ledger_status.as_str(),
            )
            .check("doctor_names_apply", true, doctor_names_apply)
            .check(
                "plan_digest_equal",
                doctor_plan_digest.as_str(),
                recover_plan_digest.as_str(),
            )
            .check(
                "initial_tree_digest",
                doc_before.before_digest.as_str(),
                doc_before.after_digest.as_str(),
            )
            .check("quarantine_sidecar_count", 1_usize, quarantine_count)
            .check("post_exit", 0_i32, doc_after.exit_code)
            .check("post_verdict", "healthy", after_verdict.as_str())
            .check("post_ledger_status", "clean", after_ledger.as_str())
            .check(
                "post_sidecars_status",
                "quarantine_sidecars",
                after_sidecars.as_str(),
            )
            .check(
                "post_sidecars_severity",
                "info",
                after_sidecars_sev.as_str(),
            )
            .check(
                "post_tree_digest",
                doc_after.before_digest.as_str(),
                doc_after.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(doc_after.exit_code, 0);
        assert_eq!(after_verdict, "healthy");
        assert_eq!(after_ledger, "clean");
        assert_eq!(after_sidecars, "quarantine_sidecars");
        assert_eq!(after_sidecars_sev, "info");
    }

    // 4b. Corrupt history: bad bytes followed by a structurally valid record
    {
        let started = Instant::now();
        let dep = tmp.path().join("corrupt_history");
        init_intrusion_deployment(&dep)?;

        let donor_dir = tmp.path().join("corrupt_donor");
        fs::create_dir_all(&donor_dir)?;
        let donor_path = donor_dir.join("journal.fssj");
        append_batch(
            &donor_path,
            "site:lab",
            "batch:donor:corrupt-history",
            "obj:donor:corrupt-history",
            "sensor_capsule",
        )?;
        let mut corrupt_tail = b"BAD_NON_MAGIC_BYTES_".to_vec();
        corrupt_tail.extend_from_slice(&fs::read(&donor_path)?);
        append_bytes(&dep.join(RELATIVE_PATH_LEDGER), &corrupt_tail)?;

        let doc = run_doctor_read_only(&dep)?;
        let ledger_status = check_status(&doc.stdout, "ledger.journal")?;
        let ledger_json = extract_check_json(&doc.stdout, "ledger.journal")?;
        let has_owner_action = ledger_json.contains("\"availability\":\"owner_decision\"")
            && ledger_json.contains("\"action\":\"owner_action\"");
        let never_suggests_repair = !doc.stdout.contains("--apply-ledger-repair");

        // Also confirm `fss-lab recover --plan-ledger-repair` refuses with corrupt_history.
        let before_refuse = tree_digest(&dep)?;
        let plan_refuse = run_lab_recover(&dep, &["--plan-ledger-repair"])?;
        let after_refuse = tree_digest(&dep)?;
        let refuse_stderr = String::from_utf8(plan_refuse.stderr)?;
        let refuse_code = plan_refuse.status.code().unwrap_or(-1);
        let refused_corrupt =
            refuse_code == 6 && refuse_stderr.contains(ERR_LAB_RECOVER_CORRUPT_HISTORY);
        assert_eq!(before_refuse, after_refuse);

        let rec = Record::new("doctor_corrupt_history_owner_action")
            .check("exit_code", 3_i32, doc.exit_code)
            .check("ledger_status", "corrupt_history", ledger_status.as_str())
            .check("has_owner_action", true, has_owner_action)
            .check(
                "no_apply_ledger_repair_suggested",
                true,
                never_suggests_repair,
            )
            .check("recover_refuses_corrupt_history", true, refused_corrupt)
            .check(
                "tree_digest",
                doc.before_digest.as_str(),
                doc.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(doc.exit_code, 3);
        assert_eq!(ledger_status, "corrupt_history");
        assert!(has_owner_action, "{ledger_json}");
        assert!(never_suggests_repair, "{}", doc.stdout);
        assert!(refused_corrupt, "exit={refuse_code} stderr={refuse_stderr}");
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Test 5: Limit cases (oversize journal, 10k orphans truncated, scan limit over_budget)
// ---------------------------------------------------------------------------

#[test]
fn test_limits_oversize_journal_10k_orphans_truncation_and_over_budget() -> TestResult {
    let _serial = serial();
    let tmp = TempDir::new("limits")?;
    let cx_dir = tmp.path().join("cx");
    fs::create_dir_all(&cx_dir)?;

    // 5a. Oversize journal (> default 64 MiB max_journal_bytes via sparse set_len)
    {
        let started = Instant::now();
        let dep = tmp.path().join("oversize_journal");
        init_empty_deployment(&dep, &cx_dir, "oversize_journal")?;
        let oversize = 65_u64 * 1024 * 1024;
        OpenOptions::new()
            .write(true)
            .open(dep.join(RELATIVE_PATH_LEDGER))?
            .set_len(oversize)?;

        let doc = run_doctor_read_only(&dep)?;
        let ledger_status = check_status(&doc.stdout, "ledger.journal")?;
        let ledger_json = extract_check_json(&doc.stdout, "ledger.journal")?;
        let limit_name = json_string_field(ledger_json, "limit_name").unwrap_or_default();
        let observed_bytes = json_u64_field(ledger_json, "observed_bytes").unwrap_or(0);
        let roots_status = check_status(&doc.stdout, "publication.roots")?;
        let imports_status = check_status(&doc.stdout, "imports.incomplete")?;

        let rec = Record::new("doctor_limit_oversize_journal")
            .check("exit_code", 3_i32, doc.exit_code)
            .check("ledger_status", "over_budget", ledger_status.as_str())
            .check("limit_name", "max_journal_bytes", limit_name.as_str())
            .check("observed_bytes", oversize, observed_bytes)
            .check("roots_status", "linkage_unknown", roots_status.as_str())
            .check("imports_status", "unknown", imports_status.as_str())
            .check(
                "tree_digest",
                doc.before_digest.as_str(),
                doc.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(doc.exit_code, 3);
        assert_eq!(ledger_status, "over_budget");
        assert_eq!(limit_name, "max_journal_bytes");
        assert_eq!(observed_bytes, oversize);
        assert_eq!(roots_status, "linkage_unknown");
        assert_eq!(imports_status, "unknown");
    }

    // 5b. Limit Case A: 10,000 orphaned staging entries with scan limit ABOVE 10,000
    // (DeploymentLimits::STANDARD_SCAN_MAX_OBJECTS = 131_072, max_listed_ids = 32)
    // -> output list truncated to 32, exact total = 10,000, continuation cursor present,
    // and bounded output size.
    {
        let started = Instant::now();
        let dep = tmp.path().join("orphans_10k");
        init_empty_deployment(&dep, &cx_dir, "orphans_10k")?;
        let staging_dir = dep
            .join(RELATIVE_PATH_OBJECTS)
            .join(LOCAL_SPOOL_DIR)
            .join("staging");
        let total_orphans: usize = 10_000;
        for i in 0..total_orphans {
            let name = format!("{:064x}.0.tmp", i);
            let _ = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(staging_dir.join(name))?;
        }

        let doc = run_doctor_read_only(&dep)?;
        let staging_status = check_status(&doc.stdout, "publication.staging")?;
        let staging_json = extract_check_json(&doc.stdout, "publication.staging")?;
        let listed_len = json_string_array_len(staging_json, "orphaned_staging")?;
        let total_reported = json_u64_field(staging_json, "orphaned_staging_total").unwrap_or(0);
        let omitted = json_u64_field(staging_json, "omitted").unwrap_or(0);
        let has_resume_after = json_string_field(staging_json, "resume_after")
            .is_some_and(|v| v.starts_with("staging/"));
        let bounded_stdout = doc.stdout.len() < 32 * 1024;

        let rec = Record::new("doctor_limit_10k_orphans_truncated")
            .check("exit_code", 3_i32, doc.exit_code)
            .check(
                "staging_status",
                "orphaned_staging",
                staging_status.as_str(),
            )
            .check("listed_len", 32_usize, listed_len)
            .check("total_reported", 10_000_u64, total_reported)
            .check("continuation_omitted", 9_968_u64, omitted)
            .check("has_resume_after", true, has_resume_after)
            .check("bounded_stdout", true, bounded_stdout)
            .check(
                "tree_digest",
                doc.before_digest.as_str(),
                doc.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(doc.exit_code, 3);
        assert_eq!(staging_status, "orphaned_staging");
        assert_eq!(listed_len, 32);
        assert_eq!(total_reported, 10_000);
        assert_eq!(omitted, 9_968);
        assert!(has_resume_after, "{staging_json}");
        assert!(
            bounded_stdout,
            "stdout must stay bounded, got {} bytes",
            doc.stdout.len()
        );
    }

    // 5c. Limit Case B: scan limit BELOW entry count -> `over_budget` with NO fabricated count.
    // Exercised BOTH via real `fss` binary hitting default `max_sidecar_entries` (4096) with
    // 4097 sidecar files AND via `inspect_deployment_with` with a tighter `max_sidecar_entries`.
    {
        let started = Instant::now();
        let dep = tmp.path().join("scan_over_budget");
        init_empty_deployment(&dep, &cx_dir, "scan_over_budget")?;
        let ledger_dir = dep.join("ledger");
        for i in 0..4_097_usize {
            let name = format!("{:064x}.tmp.1.0", i);
            let _ = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(ledger_dir.join(name))?;
        }

        let doc = run_doctor_read_only(&dep)?;
        let sidecars_status = check_status(&doc.stdout, "ledger.sidecars")?;
        let sidecars_json = extract_check_json(&doc.stdout, "ledger.sidecars")?;
        let limit_name = json_string_field(sidecars_json, "limit_name").unwrap_or_default();
        let limit_entries = json_u64_field(sidecars_json, "limit_entries").unwrap_or(0);
        let at_least = json_u64_field(sidecars_json, "observed_entries_at_least").unwrap_or(0);
        let no_fabricated_total = !sidecars_json.contains("leftover_repair_temps_total")
            && !sidecars_json.contains("\"counts\":");

        // Also check tight custom scan limit via `inspect_deployment_with` (read-only).
        let tight_dep = tmp.path().join("scan_over_budget_tight");
        init_empty_deployment(&tight_dep, &cx_dir, "scan_over_budget_tight")?;
        for i in 0..20_usize {
            let name = format!("{:064x}.tmp.2.0", i);
            let _ = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(tight_dep.join("ledger").join(name))?;
        }
        let tight_before = tree_digest(&tight_dep)?;
        let tight_limits = DoctorLimits {
            max_sidecar_entries: 10,
            ..DoctorLimits::default()
        };
        let tight_report = inspect_deployment_with(&tight_dep, DoctorIo::host(), tight_limits);
        let tight_after = tree_digest(&tight_dep)?;
        let tight_json = tight_report.to_json();
        let tight_sidecars = extract_check_json(&tight_json, "ledger.sidecars")?;
        let tight_ok = tight_before == tight_after
            && tight_report.exit_code() == 3
            && check_status(&tight_json, "ledger.sidecars")? == "over_budget"
            && json_u64_field(tight_sidecars, "limit_entries") == Some(10)
            && json_u64_field(tight_sidecars, "observed_entries_at_least") == Some(11)
            && !tight_sidecars.contains("leftover_repair_temps_total");

        let rec = Record::new("doctor_limit_scan_over_budget")
            .check("exit_code", 3_i32, doc.exit_code)
            .check("sidecars_status", "over_budget", sidecars_status.as_str())
            .check("limit_name", "max_sidecar_entries", limit_name.as_str())
            .check("limit_entries", 4_096_u64, limit_entries)
            .check("observed_at_least", 4_097_u64, at_least)
            .check("no_fabricated_total", true, no_fabricated_total)
            .check("tight_custom_limit_ok", true, tight_ok)
            .check(
                "tree_digest",
                doc.before_digest.as_str(),
                doc.after_digest.as_str(),
            );
        rec.emit_checked(started.elapsed().as_millis(), rec.passed());
        assert_eq!(doc.exit_code, 3);
        assert_eq!(sidecars_status, "over_budget");
        assert_eq!(limit_name, "max_sidecar_entries");
        assert_eq!(limit_entries, 4_096);
        assert_eq!(at_least, 4_097);
        assert!(no_fabricated_total, "{sidecars_json}");
        assert!(tight_ok, "{tight_sidecars}");
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Test 6: Concurrent writer detection via `/proc/locks`
// ---------------------------------------------------------------------------

#[test]
fn test_concurrent_writer_held_lock_via_proc_locks() -> TestResult {
    let _serial = serial();
    let started = Instant::now();
    let tmp = TempDir::new("concurrent_writer")?;
    let dep = tmp.path().join("live_dep");
    let cx = test_cx(&tmp.path().join("cx"), "concurrent_writer")?;

    let live_deployment = ReferenceDeployment::open(&dep, LINEAGE, &cx)?;

    // While writer lock is held: exit 0, `concurrent_writer` (`info`), `possibly_stale: true`.
    let held_clean = run_doctor_read_only(&dep)?;
    let held_verdict = json_string_field(&held_clean.stdout, "verdict").unwrap_or_default();
    let held_possibly_stale = json_bool_field(&held_clean.stdout, "possibly_stale") == Some(true);
    let writer_json = extract_check_json(&held_clean.stdout, "deployment.writer")?;
    let writer_status = check_status(&held_clean.stdout, "deployment.writer")?;
    let writer_state = json_string_field(writer_json, "writer_state").unwrap_or_default();
    let writer_state_after =
        json_string_field(writer_json, "writer_state_after").unwrap_or_default();
    let probe_method = json_string_field(writer_json, "probe_method").unwrap_or_default();
    let pid_hint = json_u64_field(writer_json, "pid_hint").unwrap_or(0);
    let expected_pid = u64::from(std::process::id());

    assert_eq!(held_clean.exit_code, 0, "{}", held_clean.stdout);
    assert_eq!(held_verdict, "healthy");
    assert!(held_possibly_stale);
    assert_eq!(writer_status, "concurrent_writer");
    assert_eq!(writer_state, "held");
    assert_eq!(writer_state_after, "held");
    assert_eq!(probe_method, "proc_locks");
    assert_eq!(pid_hint, expected_pid);

    // Append an incomplete tail while writer lock is STILL held -> `possibly_in_flight` (info, exit 0).
    append_bytes(&dep.join(RELATIVE_PATH_LEDGER), b"FSSJRN01")?;
    let held_tail = run_doctor_read_only(&dep)?;
    let held_tail_status = check_status(&held_tail.stdout, "ledger.journal")?;
    let held_tail_sev = check_severity(&held_tail.stdout, "ledger.journal")?;
    assert_eq!(held_tail.exit_code, 0, "{}", held_tail.stdout);
    assert_eq!(held_tail_status, "possibly_in_flight");
    assert_eq!(held_tail_sev, "info");

    // Release the writer lock -> doctor now sees `deployment.writer = clean`, `possibly_stale: false`,
    // and classifies the exact same tail bytes as `incomplete_tail` (exit 3).
    drop(live_deployment);
    let released_tail = run_doctor_read_only(&dep)?;
    let released_writer = check_status(&released_tail.stdout, "deployment.writer")?;
    let released_stale = json_bool_field(&released_tail.stdout, "possibly_stale") == Some(false);
    let released_ledger = check_status(&released_tail.stdout, "ledger.journal")?;

    let rec = Record::new("doctor_concurrent_writer_proc_locks")
        .check("held_exit", 0_i32, held_clean.exit_code)
        .check("writer_status", "concurrent_writer", writer_status.as_str())
        .check("writer_state", "held", writer_state.as_str())
        .check("probe_method", "proc_locks", probe_method.as_str())
        .check("pid_hint", expected_pid, pid_hint)
        .check("possibly_stale_when_held", true, held_possibly_stale)
        .check(
            "held_tree_digest",
            held_clean.before_digest.as_str(),
            held_clean.after_digest.as_str(),
        )
        .check("held_tail_exit", 0_i32, held_tail.exit_code)
        .check(
            "held_tail_status",
            "possibly_in_flight",
            held_tail_status.as_str(),
        )
        .check("released_exit", 3_i32, released_tail.exit_code)
        .check("released_writer_status", "clean", released_writer.as_str())
        .check("released_not_stale", true, released_stale)
        .check(
            "released_ledger_status",
            "incomplete_tail",
            released_ledger.as_str(),
        )
        .check(
            "released_tree_digest",
            released_tail.before_digest.as_str(),
            released_tail.after_digest.as_str(),
        );
    rec.emit_checked(started.elapsed().as_millis(), rec.passed());
    assert_eq!(released_tail.exit_code, 3);
    assert_eq!(released_writer, "clean");
    assert!(released_stale);
    assert_eq!(released_ledger, "incomplete_tail");
    Ok(())
}
