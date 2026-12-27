#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T02` (`fss-rc-bridge-epic-tzu2o.12`): Companion unit, adversarial & cold-host binary
//! integration suite verifying `RC-16` (`fss quickstart` atomic root-last `LAYOUT` deployment
//! initialization, conflict safety, symlink/mid-init refusal, and immediate `doctor`/`session open`/
//! `orient` usability).

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_cli::escape_json_str;
use fss_core::ContentDigest;
use fss_core::json_input::{Value, parse as parse_json};
use fss_daemon::SiteManifest;
use fss_reference::migration::DeploymentLayoutV2;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fss-rc-t02-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct JsonlLogger {
    path: PathBuf,
}

impl JsonlLogger {
    fn open(test_name: &str) -> TestResult<Self> {
        let dir = std::env::var_os("FSS_TEST_LOG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("fss-rc-t02-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("rc_t02_{test_name}_{}.jsonl", std::process::id()));
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        test_name: &str,
        step_id: &str,
        correlation_id: &str,
        plane: &str,
        seed: u64,
        latency_ms: u64,
        obligations_open: u64,
        input_bytes: &[u8],
        output_bytes: &[u8],
        outcome: &str,
        error_code: Option<&str>,
        detail: &str,
    ) -> TestResult {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let input_digest = ContentDigest::sha256(input_bytes).to_string();
        let output_digest = ContentDigest::sha256(output_bytes).to_string();
        let err_json = match error_code {
            Some(code) => format!("\"{}\"", escape_json_str(code)),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"fss-rc-bridge-epic-tzu2o.12\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"{}\",\"plane\":\"{}\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}\n",
            escape_json_str(test_name),
            escape_json_str(step_id),
            escape_json_str(correlation_id),
            escape_json_str(plane),
            escape_json_str(&input_digest),
            escape_json_str(&output_digest),
            escape_json_str(outcome),
            escape_json_str(detail),
        );
        // Validate our own JSONL line parses cleanly before persisting.
        let parsed = parse_json(line.trim())?;
        if parsed.object().is_none() {
            return Err("structured JSONL record must parse as JSON object".into());
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }
}

fn fss_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fss")
}

fn run_fss(args: &[&str]) -> TestResult<(i32, String, String, u64)> {
    let started = Instant::now();
    let out = Command::new(fss_bin()).args(args).output()?;
    let latency_ms = started.elapsed().as_millis() as u64;
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(out.stdout)?;
    let stderr = String::from_utf8(out.stderr)?;
    Ok((code, stdout, stderr, latency_ms))
}

#[test]
fn quickstart_keeps_one_absolute_destination_across_working_directories() -> TestResult {
    let tmp = TempDir::new("cwd")?;
    let base = tmp.path().canonicalize()?;
    let site = base.join("parent/my site");
    let launch = |cwd: &Path, requested: &Path| {
        Command::new(fss_bin())
            .current_dir(cwd)
            .args([
                "quickstart",
                "rtsp://127.0.0.1:1/never",
                "--no-model",
                "--root",
            ])
            .arg(requested)
            .args(["--systemd", "--launchd", "--force", "--json"])
            .output()
    };
    let created = launch(&base, Path::new("./parent/my site"))?;
    assert!(created.status.success());
    let path = site.join("site.json");
    let response = parse_json(std::str::from_utf8(&created.stdout)?)?;
    let fields = response.object().ok_or("missing quickstart response")?;
    for (key, file) in [
        ("manifest_path", "site.json"),
        ("layout_path", "LAYOUT"),
        ("systemd_unit", "fss-daemon.service"),
        ("launchd_plist", "com.fss.daemon.plist"),
    ] {
        assert_eq!(
            fields.get(key).and_then(Value::text),
            site.join(file).to_str()
        );
        assert!(site.join(file).is_file());
    }
    let original = fs::read(&path)?;
    assert_eq!(SiteManifest::from_file(&path)?.deployment_root, site);
    let retried = launch(&site, &site)?;
    assert!(retried.status.success());
    assert!(String::from_utf8(retried.stdout)?.contains("verified_existing"));
    let hints = Command::new(fss_bin())
        .current_dir(&base)
        .args([
            "quickstart",
            "rtsp://127.0.0.1:1/never",
            "--no-model",
            "--force",
            "--systemd",
            "--launchd",
            "--root",
            "./parent/my site",
        ])
        .output()?;
    assert!(hints.status.success());
    let expected = format!(
        "fss site run --manifest '{}' --root '{}'",
        path.display(),
        site.display()
    );
    assert!(String::from_utf8(hints.stdout)?.contains(&expected));
    assert_eq!(fs::read(path)?, original);
    assert!(!site.join("parent").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn quickstart_admits_the_last_local_socket_byte_and_refuses_overflow_before_writes() -> TestResult {
    use std::os::unix::net::SocketAddr;

    let tmp = TempDir::new("ipc")?;
    let base = tmp.path().canonicalize()?;
    let fits = |name: &str| {
        SocketAddr::from_pathname(fss_ipc::default_socket_path(&base.join(name))).is_ok()
    };
    let width = (1..=255)
        .take_while(|n| fits(&"a".repeat(*n)))
        .last()
        .ok_or("use a shorter TMPDIR for the socket boundary fixture")?;
    let launch = |name: &str| {
        Command::new(fss_bin())
            .current_dir(&base)
            .args([
                "quickstart",
                "rtsp://127.0.0.1:1/never",
                "--root",
                name,
                "--no-model",
                "--json",
            ])
            .output()
    };
    let last = "a".repeat(width);
    let good = launch(&last)?;
    assert!(good.status.success());
    let accepted = base.join(last);
    assert!(accepted.join("LAYOUT").is_file());
    let manifest = SiteManifest::from_file(accepted.join("site.json"))?;
    assert_eq!(manifest.deployment_root, accepted);
    let daemon = fss_daemon::DaemonSupervisor::start(fss_daemon::DaemonStartConfig::new(manifest))?;
    assert!(fss_ipc::default_socket_path(&accepted).exists());
    assert_eq!(daemon.shutdown_graceful()?.leaked_obligations, 0);
    let multibyte = format!("{}é", "b".repeat(width - 1));
    assert_eq!(multibyte.chars().count(), width);
    for name in ["a".repeat(width + 1), multibyte] {
        assert_eq!(name.len(), width + 1);
        assert!(!fits(&name));
        let root = base.join(&name);
        let refused = launch(&name)?;
        assert_eq!(refused.status.code(), Some(2));
        let text = String::from_utf8(refused.stdout)? + &String::from_utf8(refused.stderr)?;
        assert!(text.contains("ERR-CLI-MALFORMED-VALUE-001"));
        assert!(text.contains("shorter --root"));
        assert!(!root.exists());
        fs::create_dir(&root)?;
        let sentinel = root.join("keep");
        fs::write(&sentinel, b"retained")?;
        assert_eq!(launch(&name)?.status.code(), Some(2));
        assert_eq!(fs::read_dir(&root)?.count(), 1);
        assert_eq!(fs::read(sentinel)?, b"retained");
    }
    Ok(())
}

#[test]
fn rc_t02_quickstart_happy_path_initializes_v2_layout_and_unlocks_doctor_session_orient()
-> TestResult {
    let test_name = "rc_t02_quickstart_happy_path";
    let logger = JsonlLogger::open(test_name)?;
    let tmp = TempDir::new("happy")?;
    let root = tmp.path().join("site-root");
    let root_s = root.to_str().ok_or("non-UTF-8 temp path")?.to_owned();

    // Step 1: Real compiled `fss quickstart` initializes canonical v2 deployment root.
    let (code, stdout, stderr, ms) = run_fss(&[
        "quickstart",
        "rtsp://127.0.0.1:8554/stream1",
        "--root",
        &root_s,
        "--site",
        "site:home-t02",
        "--no-model",
        "--json",
    ])?;
    logger.emit(
        test_name,
        "quickstart_init",
        "corr:t02:happy:1",
        "authority",
        101,
        ms,
        0,
        root_s.as_bytes(),
        stdout.as_bytes(),
        if code == 0 { "pass" } else { "fail" },
        None,
        &format!("exit={code} stderr_len={}", stderr.len()),
    )?;
    if code != 0 {
        return Err(format!(
            "fss quickstart failed (code={code}): stdout={stdout} stderr={stderr}"
        )
        .into());
    }
    let qs_val = parse_json(stdout.trim())?;
    let qs_obj = qs_val
        .object()
        .ok_or("quickstart output must be JSON object")?;
    if qs_obj
        .get("deployment_layout_initialized")
        .and_then(Value::boolean)
        != Some(true)
    {
        return Err(format!("expected deployment_layout_initialized=true: {stdout}").into());
    }

    // Verify canonical v2 LAYOUT, site.json, and v2 storage subdirectories exist.
    let layout_path = root.join("LAYOUT");
    let site_path = root.join("site.json");
    let layout_text = fs::read_to_string(&layout_path)?;
    let parsed_layout = DeploymentLayoutV2::parse_canonical_text(&layout_text)?;
    if parsed_layout.site_lineage != "site:home-t02" {
        return Err(format!(
            "unexpected LAYOUT site_lineage: {}",
            parsed_layout.site_lineage
        )
        .into());
    }
    let site_text = fs::read_to_string(&site_path)?;
    let parsed_manifest = SiteManifest::parse_json(&site_text)?;
    if parsed_manifest.site_id != "site:home-t02" {
        return Err(format!("unexpected site.json site_id: {}", parsed_manifest.site_id).into());
    }
    for subdir in ["objects", "ledger", "projections", "effects"] {
        if !root.join(subdir).is_dir() {
            return Err(format!(
                "expected canonical v2 directory {subdir} under {}",
                root.display()
            )
            .into());
        }
    }

    // Step 2: `fss doctor --root <dir> --json` succeeds with valid envelope (NEVER not_a_deployment).
    let (doc_code, doc_out, doc_err, doc_ms) = run_fss(&["doctor", "--root", &root_s, "--json"])?;
    logger.emit(
        test_name,
        "doctor_verify",
        "corr:t02:happy:2",
        "authority",
        101,
        doc_ms,
        0,
        root_s.as_bytes(),
        doc_out.as_bytes(),
        if doc_code == 0 { "pass" } else { "fail" },
        None,
        &format!("exit={doc_code} stderr_len={}", doc_err.len()),
    )?;
    if doc_code != 0
        || doc_out.contains("not_a_deployment")
        || doc_out.contains("ERR-DOCTOR-NOT-A-DEPLOYMENT-001")
    {
        return Err(format!(
            "doctor failed or reported not_a_deployment (code={doc_code}): {doc_out} {doc_err}"
        )
        .into());
    }
    let doc_val = parse_json(doc_out.trim())?;
    if doc_val.object().is_none() {
        return Err("doctor --json must return JSON object".into());
    }

    // Step 3: `fss session open` succeeds immediately on the freshly quickstarted root.
    let (sess_code, sess_out, sess_err, sess_ms) = run_fss(&[
        "session",
        "open",
        "--root",
        &root_s,
        "--mission",
        "Verify front entry",
        "--objective",
        "Confirm clean quickstart session open",
        "--json",
    ])?;
    logger.emit(
        test_name,
        "session_open",
        "corr:t02:happy:3",
        "agent",
        101,
        sess_ms,
        0,
        root_s.as_bytes(),
        sess_out.as_bytes(),
        if sess_code == 0 { "pass" } else { "fail" },
        None,
        &format!("exit={sess_code} stderr_len={}", sess_err.len()),
    )?;
    if sess_code != 0 || sess_out.contains("ERR-DOCTOR-NOT-A-DEPLOYMENT-001") {
        return Err(
            format!("session open failed (code={sess_code}): {sess_out} {sess_err}").into(),
        );
    }

    // Step 4: `fss orient --root <dir> --json` succeeds immediately on the fresh root.
    let (ori_code, ori_out, ori_err, ori_ms) = run_fss(&["orient", "--root", &root_s, "--json"])?;
    logger.emit(
        test_name,
        "session_orient",
        "corr:t02:happy:4",
        "agent",
        101,
        ori_ms,
        0,
        root_s.as_bytes(),
        ori_out.as_bytes(),
        if ori_code == 0 { "pass" } else { "fail" },
        None,
        &format!("exit={ori_code} stderr_len={}", ori_err.len()),
    )?;
    if ori_code != 0 || ori_out.contains("ERR-DOCTOR-NOT-A-DEPLOYMENT-001") {
        return Err(format!("orient failed (code={ori_code}): {ori_out} {ori_err}").into());
    }
    Ok(())
}

#[test]
fn rc_t02_quickstart_conflict_safety_and_mismatched_lineage_leave_root_byte_identical() -> TestResult
{
    let test_name = "rc_t02_quickstart_conflict_safety";
    let logger = JsonlLogger::open(test_name)?;
    let tmp = TempDir::new("conflict")?;
    let root = tmp.path().join("site-root");
    let root_s = root.to_str().ok_or("non-UTF-8 temp path")?.to_owned();

    let (init_code, init_out, init_err, _) = run_fss(&[
        "quickstart",
        "rtsp://127.0.0.1:8554/stream1",
        "--root",
        &root_s,
        "--site",
        "site:home-conflict",
        "--no-model",
        "--json",
    ])?;
    if init_code != 0 {
        return Err(format!("initial quickstart failed: {init_out} {init_err}").into());
    }
    let orig_site = fs::read(root.join("site.json"))?;
    let orig_layout = fs::read(root.join("LAYOUT"))?;

    // Re-run WITHOUT `--force`: must fail closed with ERR-QUICKSTART-EXISTS-001 and leave files byte-identical.
    let (code, out, err, ms) = run_fss(&[
        "quickstart",
        "rtsp://127.0.0.1:8554/stream2",
        "--root",
        &root_s,
        "--site",
        "site:home-conflict",
        "--no-model",
        "--json",
    ])?;
    let combined = format!("{out}{err}");
    let refused_ok = code != 0 && combined.contains("ERR-QUICKSTART-EXISTS-001");
    logger.emit(
        test_name,
        "rerun_without_force",
        "corr:t02:conflict:1",
        "authority",
        202,
        ms,
        0,
        &orig_site,
        combined.as_bytes(),
        if refused_ok { "pass" } else { "fail" },
        Some("ERR-QUICKSTART-EXISTS-001"),
        &format!("exit={code}"),
    )?;
    if !refused_ok {
        return Err(format!(
            "expected ERR-QUICKSTART-EXISTS-001 refusal, got code={code}: {combined}"
        )
        .into());
    }
    if fs::read(root.join("site.json"))? != orig_site
        || fs::read(root.join("LAYOUT"))? != orig_layout
    {
        return Err("conflict re-run mutated existing site.json or LAYOUT bytes".into());
    }

    // Re-run WITH `--force` and mismatched `--site` lineage: must fail closed leaving files byte-identical.
    let (lin_code, lin_out, lin_err, lin_ms) = run_fss(&[
        "quickstart",
        "rtsp://127.0.0.1:8554/stream2",
        "--root",
        &root_s,
        "--site",
        "site:other-lineage",
        "--no-model",
        "--force",
        "--json",
    ])?;
    let lin_combined = format!("{lin_out}{lin_err}");
    let lin_refused = lin_code != 0 && lin_combined.contains("site_lineage");
    logger.emit(
        test_name,
        "force_mismatched_lineage",
        "corr:t02:conflict:2",
        "authority",
        202,
        lin_ms,
        0,
        &orig_layout,
        lin_combined.as_bytes(),
        if lin_refused { "pass" } else { "fail" },
        Some("ERR-CLI-MALFORMED-VALUE-001"),
        &format!("exit={lin_code}"),
    )?;
    if !lin_refused {
        return Err(
            format!("expected site_lineage refusal, got code={lin_code}: {lin_combined}").into(),
        );
    }
    if fs::read(root.join("site.json"))? != orig_site
        || fs::read(root.join("LAYOUT"))? != orig_layout
    {
        return Err("mismatched --force re-run mutated existing site.json or LAYOUT bytes".into());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn rc_t02_quickstart_mid_init_failure_on_corrupt_or_symlinked_layout_leaves_zero_site_json()
-> TestResult {
    use std::os::unix::fs::symlink;

    let test_name = "rc_t02_quickstart_mid_init_failure";
    let logger = JsonlLogger::open(test_name)?;
    let tmp = TempDir::new("mid-init")?;
    let root = tmp.path().join("site-root");
    fs::create_dir_all(&root)?;
    let decoy = tmp.path().join("decoy-layout");
    fs::write(&decoy, b"not-a-valid-layout")?;
    symlink(&decoy, root.join("LAYOUT"))?;

    let root_s = root.to_str().ok_or("non-UTF-8 temp path")?.to_owned();
    let (code, out, err, ms) = run_fss(&[
        "quickstart",
        "rtsp://127.0.0.1:8554/stream1",
        "--root",
        &root_s,
        "--site",
        "site:home-fail",
        "--no-model",
        "--force",
        "--json",
    ])?;
    let combined = format!("{out}{err}");
    let failed_cleanly = code != 0 && !root.join("site.json").exists();
    logger.emit(
        test_name,
        "symlink_layout_fail_closed",
        "corr:t02:midinit:1",
        "authority",
        303,
        ms,
        0,
        b"symlink:LAYOUT",
        combined.as_bytes(),
        if failed_cleanly { "pass" } else { "fail" },
        Some("ERR-QUICKSTART-IO-001"),
        &format!(
            "exit={code} site_json_exists={}",
            root.join("site.json").exists()
        ),
    )?;
    if !failed_cleanly {
        return Err(format!(
            "expected clean refusal with zero site.json written, got code={code}: {combined}"
        )
        .into());
    }
    Ok(())
}
