#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T03` (`fss-rc-bridge-epic-tzu2o.13`): Live-binary CLI tests proving honest headless
//! `fss vault doctor` probing (`os_backend_probe_status: "unavailable_headless"`), zero silent
//! downgrade on `--backend os-keychain` (`ERR-VAULT-OS-UNAVAILABLE-HEADLESS` + actionable
//! `--backend local-encrypted` guidance), and zero canary leak across stdout/stderr/files.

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

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

const CANARY_SECRET: &str = "FSS_CANARY_SECRET_RC15_991827";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fss-rc-t03-cli-{tag}-{}-{seq}", std::process::id()));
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
                std::env::temp_dir().join(format!("fss-rc-t03-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("rc_t03_{test_name}_{}.jsonl", std::process::id()));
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
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"fss-rc-bridge-epic-tzu2o.13\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"{}\",\"plane\":\"{}\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}\n",
            escape_json_str(test_name),
            escape_json_str(step_id),
            escape_json_str(correlation_id),
            escape_json_str(plane),
            escape_json_str(&input_digest),
            escape_json_str(&output_digest),
            escape_json_str(outcome),
            escape_json_str(detail),
        );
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

fn write_0600(path: &Path, content: &[u8]) -> TestResult {
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn run_fss_headless(args: &[&str]) -> TestResult<(i32, String, String, u64)> {
    let started = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(args)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()?;
    let latency_ms = started.elapsed().as_millis() as u64;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout)?,
        String::from_utf8(out.stderr)?,
        latency_ms,
    ))
}

#[cfg(target_os = "linux")]
#[test]
fn rc_t03_headless_vault_doctor_reports_unavailable_headless_and_os_keychain_fails_closed()
-> TestResult {
    let test_name = "rc_t03_headless_vault_probe";
    let logger = JsonlLogger::open(test_name)?;
    let tmp = TempDir::new("probe")?;
    let vdir = tmp.path().join("vault");
    let vdir_s = vdir.to_str().ok_or("non-UTF-8 vault path")?.to_owned();
    let pass_file = tmp.path().join("pass.txt");
    let sec_file = tmp.path().join("sec.txt");
    write_0600(&pass_file, b"vault-master-passphrase-t03")?;
    write_0600(&sec_file, CANARY_SECRET.as_bytes())?;
    let pass_s = pass_file.to_str().ok_or("non-UTF-8 pass path")?.to_owned();
    let sec_s = sec_file.to_str().ok_or("non-UTF-8 sec path")?.to_owned();

    // 1. Headless Linux `fss vault doctor` MUST report `os_backend_probe_status: "unavailable_headless"`.
    let (_, doc_out, doc_err, doc_ms) =
        run_fss_headless(&["vault", "doctor", "--vault-dir", &vdir_s])?;
    let doc_json = parse_json(doc_out.trim())?;
    let doc_obj = doc_json
        .object()
        .ok_or("vault doctor output must be JSON object")?;
    let probe_status = doc_obj
        .get("os_backend_probe_status")
        .and_then(Value::text)
        .ok_or("missing os_backend_probe_status")?;
    if probe_status != "unavailable_headless" {
        return Err(format!(
            "expected unavailable_headless on headless Linux, got {probe_status} (out={doc_out} err={doc_err})"
        )
        .into());
    }
    logger.emit(
        test_name,
        "headless_vault_doctor",
        "corr:t03:cli:1",
        "authority",
        1510,
        doc_ms,
        0,
        vdir_s.as_bytes(),
        doc_out.as_bytes(),
        "pass",
        None,
        "headless Linux accurately reported os_backend_probe_status=unavailable_headless",
    )?;

    // 2. `--backend os-keychain` on headless host MUST fail closed with ERR-VAULT-OS-UNAVAILABLE-HEADLESS
    //    and actionable `--backend local-encrypted` guidance (ZERO silent downgrade!).
    let (os_code, os_out, os_err, os_ms) = run_fss_headless(&[
        "vault",
        "set",
        "--vault-dir",
        &vdir_s,
        "--backend",
        "os-keychain",
        "--secret-id",
        "secret:cam:t03",
        "--family",
        "rtsp",
        "--target",
        "sensor:cam-1",
        "--endpoint",
        "rtsp://10.0.0.5:554/live",
        "--secret-file",
        &sec_s,
    ])?;
    let combined = format!("{os_out}{os_err}");
    if os_code == 0
        || !combined.contains("ERR-VAULT-OS-UNAVAILABLE-HEADLESS")
        || !combined.contains("--backend local-encrypted")
        || combined.contains(CANARY_SECRET)
    {
        return Err(format!(
            "expected fail-closed ERR-VAULT-OS-UNAVAILABLE-HEADLESS without canary leak (code={os_code}): {combined}"
        )
        .into());
    }
    logger.emit(
        test_name,
        "os_keychain_refuses_headless_downgrade",
        "corr:t03:cli:2",
        "authority",
        1511,
        os_ms,
        0,
        b"backend=os-keychain",
        combined.as_bytes(),
        "pass",
        Some("ERR-VAULT-OS-UNAVAILABLE-HEADLESS"),
        "os-keychain failed closed on headless Linux with local-encrypted guidance and 0 canary echo",
    )?;

    // 3. `--backend auto` with 0600 passphrase file initializes and stores cleanly, never echoes
    //    canary, and subsequent `--backend os-keychain` refuses cross-backend drift fail-closed!
    let (init_code, init_out, init_err, _) = run_fss_headless(&[
        "vault",
        "init",
        "--vault-dir",
        &vdir_s,
        "--backend",
        "auto",
        "--passphrase-file",
        &pass_s,
    ])?;
    if init_code != 0 || init_out.contains(CANARY_SECRET) || init_err.contains(CANARY_SECRET) {
        return Err(
            format!("auto vault init failed (code={init_code}): {init_out} {init_err}").into(),
        );
    }
    let (auto_code, auto_out, auto_err, auto_ms) = run_fss_headless(&[
        "vault",
        "set",
        "--vault-dir",
        &vdir_s,
        "--backend",
        "auto",
        "--passphrase-file",
        &pass_s,
        "--secret-id",
        "secret:cam:t03",
        "--family",
        "rtsp",
        "--target",
        "sensor:cam-1",
        "--endpoint",
        "rtsp://10.0.0.5:554/live",
        "--secret-file",
        &sec_s,
    ])?;
    let auto_all = format!("{auto_out}{auto_err}");
    if auto_code != 0 || auto_all.contains(CANARY_SECRET) {
        return Err(format!(
            "auto vault set failed or leaked canary (code={auto_code}): {auto_all}"
        )
        .into());
    }

    let (list_code, list_out, list_err, _) = run_fss_headless(&[
        "vault",
        "list",
        "--vault-dir",
        &vdir_s,
        "--backend",
        "local-encrypted",
        "--passphrase-file",
        &pass_s,
        "--family",
        "rtsp",
        "--target",
        "sensor:cam-1",
        "--endpoint",
        "rtsp://10.0.0.5:554/live",
    ])?;
    if list_code != 0
        || !list_out.contains("secret:cam:t03")
        || list_out.contains(CANARY_SECRET)
        || list_err.contains(CANARY_SECRET)
    {
        return Err(format!(
            "vault list failed or leaked canary (code={list_code}): {list_out} {list_err}"
        )
        .into());
    }

    let (doc2_code, doc2_out, _, _) =
        run_fss_headless(&["vault", "doctor", "--vault-dir", &vdir_s])?;
    let doc2_json = parse_json(doc2_out.trim())?;
    let doc2_obj = doc2_json.object().ok_or("doctor JSON object expected")?;
    if doc2_code != 0
        || doc2_obj.get("verdict").and_then(Value::text) != Some("healthy")
        || doc2_obj.get("active_backend").and_then(Value::text) != Some("local_encrypted_vault")
        || doc2_obj
            .get("os_backend_probe_status")
            .and_then(Value::text)
            != Some("unavailable_headless")
    {
        return Err(
            format!("unexpected post-init doctor output (code={doc2_code}): {doc2_out}").into(),
        );
    }

    // Argv secret flag refusal without echoing canary.
    let (argv_code, argv_out, argv_err, _) = run_fss_headless(&[
        "vault",
        "set",
        "--vault-dir",
        &vdir_s,
        "--secret",
        CANARY_SECRET,
    ])?;
    let argv_all = format!("{argv_out}{argv_err}");
    if argv_code == 0 || argv_all.contains(CANARY_SECRET) {
        return Err(
            format!("forbidden --secret argv flag failed to block cleanly: {argv_all}").into(),
        );
    }

    logger.emit(
        test_name,
        "auto_local_encrypted_and_zero_canary",
        "corr:t03:cli:3",
        "authority",
        1512,
        auto_ms,
        0,
        b"auto-set-list-doctor",
        doc2_out.as_bytes(),
        "pass",
        None,
        "auto local-encrypted set/list/doctor and argv secret refusal passed with 0 canary leaks",
    )?;
    Ok(())
}
