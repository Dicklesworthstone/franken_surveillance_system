#![forbid(unsafe_code)]
//! Real compiled `fss` CLI binary E2E test for North Star Scenario `NS-5` (`fss-x4a.5.58.5`):
//! exercises `fss calibration prove-ns5` and `fss calibration verify-ns5` from an isolated clean
//! workspace and verifies fail-closed refusal on unauthorized callers, tight work budgets,
//! critical pressure, sensitive CLI inputs (zero echo), expired verification timestamps,
//! `ContractBasis` drift, and post-publication tampering.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const BASE_NOW_NS: &str = "1764000000000000000";
const EXPIRED_NOW_NS: &str = "1774000000000000000";
const CUSTOM_BASIS: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DRIFTED_BASIS: &str = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn fss_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fss")
}

fn unique_temp_dir(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "fss_ns5_cli_{tag}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn ns5_cli_prove_and_verify_root_last_bundle_and_refuse_faults() -> TestResult {
    let start = Instant::now();
    let workspace = unique_temp_dir("e2e")?;
    let bundle_dir = workspace.join("ns5_bundle");
    let bundle_arg = bundle_dir.to_string_lossy().into_owned();

    // 1. Real CLI `fss calibration prove-ns5` publishes complete 20-step root-last bundle.
    let prove_out = Command::new(fss_bin())
        .args([
            "calibration",
            "prove-ns5",
            "--bundle-dir",
            &bundle_arg,
            "--principal",
            "principal:owner-drone-cal",
            "--capability",
            "calibration:prove_ns5",
            "--access-level",
            "owner",
            "--now-unix-ns",
            BASE_NOW_NS,
            "--contract-basis",
            CUSTOM_BASIS,
            "--json",
        ])
        .output()?;
    assert!(
        prove_out.status.success(),
        "prove-ns5 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&prove_out.stdout),
        String::from_utf8_lossy(&prove_out.stderr)
    );
    let prove_json = String::from_utf8_lossy(&prove_out.stdout);
    assert!(prove_json.contains("\"ok\":true"));
    assert!(prove_json.contains("\"scenario_id\":\"NS-5\""));
    assert!(prove_json.contains("\"step_count\":20"));
    assert!(prove_json.contains("\"autonomous_flight_available\":false"));
    assert!(prove_json.contains("\"grants_flight_control_authority\":false"));
    assert!(bundle_dir.join("PROOF_ROOT").is_file());
    assert!(bundle_dir.join("manifest.json").is_file());
    assert!(bundle_dir.join("events.jsonl").is_file());

    // 2. Real CLI `fss calibration verify-ns5` verifies bundle cleanly with matching basis.
    let verify_out = Command::new(fss_bin())
        .args([
            "calibration",
            "verify-ns5",
            "--bundle-dir",
            &bundle_arg,
            "--now-unix-ns",
            BASE_NOW_NS,
            "--expected-contract-basis",
            CUSTOM_BASIS,
            "--json",
        ])
        .output()?;
    assert!(
        verify_out.status.success(),
        "verify-ns5 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_json = String::from_utf8_lossy(&verify_out.stdout);
    assert!(verify_json.contains("\"passed\":true"));
    assert!(verify_json.contains("\"verified_steps\":20"));

    // 3. Unauthorized principal (missing calibration:prove_ns5) refused fail-closed.
    let unauth_out = Command::new(fss_bin())
        .args([
            "calibration",
            "prove-ns5",
            "--bundle-dir",
            &workspace.join("unauth_bundle").to_string_lossy(),
            "--principal",
            "principal:readonly-viewer",
            "--capability",
            "calibration:read_only",
            "--now-unix-ns",
            BASE_NOW_NS,
            "--json",
        ])
        .output()?;
    assert!(!unauth_out.status.success());
    assert!(String::from_utf8_lossy(&unauth_out.stdout).contains("ERR-AUTH-DENIED-001"));

    // 4. Exhausted --max-work-units refused fail-closed.
    let budget_out = Command::new(fss_bin())
        .args([
            "calibration",
            "prove-ns5",
            "--bundle-dir",
            &workspace.join("budget_bundle").to_string_lossy(),
            "--principal",
            "principal:owner-drone-cal",
            "--capability",
            "calibration:prove_ns5",
            "--max-work-units",
            "10",
            "--now-unix-ns",
            BASE_NOW_NS,
            "--json",
        ])
        .output()?;
    assert!(!budget_out.status.success());

    // 5. Critical pressure refused fail-closed.
    let pressure_out = Command::new(fss_bin())
        .args([
            "calibration",
            "prove-ns5",
            "--bundle-dir",
            &workspace.join("pressure_bundle").to_string_lossy(),
            "--principal",
            "principal:owner-drone-cal",
            "--capability",
            "calibration:prove_ns5",
            "--pressure",
            "critical",
            "--now-unix-ns",
            BASE_NOW_NS,
            "--json",
        ])
        .output()?;
    assert!(!pressure_out.status.success());

    // 6. Sensitive material in CLI argument refused with ZERO echo.
    let leak_probe = "rtsp://admin:superpass99@10.0.0.9/live";
    let sens_out = Command::new(fss_bin())
        .args([
            "calibration",
            "prove-ns5",
            "--bundle-dir",
            &workspace.join("sens_bundle").to_string_lossy(),
            "--principal",
            leak_probe,
            "--capability",
            "calibration:prove_ns5",
            "--now-unix-ns",
            BASE_NOW_NS,
            "--json",
        ])
        .output()?;
    assert!(!sens_out.status.success());
    let sens_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&sens_out.stdout),
        String::from_utf8_lossy(&sens_out.stderr)
    );
    assert!(
        !sens_combined.contains("superpass99"),
        "CLI error echoed sensitive credential: {sens_combined}"
    );

    // 6b. Malformed multi-byte UTF-8 flag value straddling byte 96 returns structured error without panicking.
    let utf8_boundary_bad_seed = format!("{}ééé", "9".repeat(95));
    let utf8_out = Command::new(fss_bin())
        .args([
            "calibration",
            "prove-ns5",
            "--bundle-dir",
            &workspace.join("utf8_bundle").to_string_lossy(),
            "--principal",
            "principal:owner-drone-cal",
            "--capability",
            "calibration:prove_ns5",
            "--seed",
            &utf8_boundary_bad_seed,
            "--now-unix-ns",
            BASE_NOW_NS,
            "--json",
        ])
        .output()?;
    assert!(!utf8_out.status.success());
    let utf8_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&utf8_out.stdout),
        String::from_utf8_lossy(&utf8_out.stderr)
    );
    assert!(
        !utf8_combined.contains("panicked"),
        "multi-byte UTF-8 CLI arg panicked: {utf8_combined}"
    );

    // 7. Expired verify timestamp fails closed.
    let exp_out = Command::new(fss_bin())
        .args([
            "calibration",
            "verify-ns5",
            "--bundle-dir",
            &bundle_arg,
            "--now-unix-ns",
            EXPIRED_NOW_NS,
            "--expected-contract-basis",
            CUSTOM_BASIS,
            "--json",
        ])
        .output()?;
    assert!(!exp_out.status.success());
    assert!(String::from_utf8_lossy(&exp_out.stdout).contains("\"passed\":false"));

    // 8. Drifted ContractBasis fails closed.
    let drift_out = Command::new(fss_bin())
        .args([
            "calibration",
            "verify-ns5",
            "--bundle-dir",
            &bundle_arg,
            "--now-unix-ns",
            BASE_NOW_NS,
            "--expected-contract-basis",
            DRIFTED_BASIS,
            "--json",
        ])
        .output()?;
    assert!(!drift_out.status.success());

    // 9. Post-publication tamper fails closed.
    fs::write(bundle_dir.join("events.jsonl"), b"{\"tampered\":true}\n")?;
    let tamper_out = Command::new(fss_bin())
        .args([
            "calibration",
            "verify-ns5",
            "--bundle-dir",
            &bundle_arg,
            "--now-unix-ns",
            BASE_NOW_NS,
            "--expected-contract-basis",
            CUSTOM_BASIS,
            "--json",
        ])
        .output()?;
    assert!(!tamper_out.status.success());

    let _ = fs::remove_dir_all(&workspace);

    emit_caplog(
        "ns5_cli_prove_and_verify_root_last_bundle_and_refuse_faults",
        start.elapsed().as_millis(),
        "{\"cli_prove_ok\":true,\"cli_verify_ok\":true,\"unauth_refused\":true,\"budget_refused\":true,\"pressure_refused\":true,\"zero_cred_echo\":true,\"expiry_basis_tamper_refused\":true}",
    );
    Ok(())
}
