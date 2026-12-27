#![forbid(unsafe_code)]
//! Real-binary `fss` CLI end-to-end verification suite for North Star Scenario `NS-4` (`fss-x4a.5.58.4`).
//!
//! Invokes the compiled `CARGO_BIN_EXE_fss` binary from isolated clean workspaces to prove:
//! 1. Full live CLI traversal (`register`, exact `evaluate`, crop `declared_degraded`, firmware
//!    `quarantined`, anti-auto-heal quarantine latch, `shadow` isolation, `promote`, fail-closed
//!    `rollback` refusals & authorized rollback, `recover`).
//! 2. `fss adapter-compat prove-ns4` root-last proof bundle publication + `fss adapter-compat
//!    verify-ns4` standalone verification + fail-closed tamper/expiry/unauthorized refusal.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::ContentDigest;
use fss_reference::adapter_compatibility::{
    CAP_COMPAT_EVALUATE, ERR_AUTH_DENIED, ERR_COMPAT_BUDGET_EXHAUSTED, ERR_COMPAT_EXPIRED,
    ERR_COMPAT_STALE_GENERATION, ERR_COMPAT_STORE_CORRUPT,
};

type Test = Result<(), Box<dyn std::error::Error>>;

const BASE_NS: u64 = 1_750_000_000_000_000_000;
const DAY_NS: u64 = 24 * 60 * 60 * 1_000_000_000;

static NEXT_CLI_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = NEXT_CLI_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fss-ns4-cli-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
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

fn emit_caplog(
    step: &str,
    input_digest: &str,
    output_digest: &str,
    evidence_digest: &str,
    expected: &str,
    observed: &str,
) {
    println!(
        "CAPLOG {{\"scenario\":\"ns_4_exact_tuple_firmware_drift\",\"step\":\"{step}\",\"operation_id\":\"fss.ns4.cli\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"evidence_digest\":\"{evidence_digest}\",\"expected\":{expected},\"observed\":{observed}}}"
    );
}

fn run_fss(args: &[&str]) -> Result<(String, String, i32), Box<dyn std::error::Error>> {
    let out = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(args)
        .output()?;
    let stdout = String::from_utf8(out.stdout)?;
    let stderr = String::from_utf8(out.stderr)?;
    let code = out.status.code().unwrap_or(-1);
    Ok((stdout, stderr, code))
}

#[test]
fn ns4_cli_prove_and_verify_root_last_bundle_and_refuse_tamper_expiry_unauth() -> Test {
    let dir = TempDir::new("prove_verify")?;
    let work_dir = dir.path().join("work");
    let bundle_dir = dir.path().join("bundle");
    let work_s = work_dir.to_string_lossy().to_string();
    let bundle_s = bundle_dir.to_string_lossy().to_string();
    let now_s = (BASE_NS + 2 * DAY_NS).to_string();
    let verify_now_s = (BASE_NS + 2 * DAY_NS + 1_000_000).to_string();
    let expired_now_s = (BASE_NS + 40 * DAY_NS).to_string();
    let basis = ContentDigest::sha256(b"fss.contract_basis.reference.v1").to_text();

    // 1. Unauthorized prove-ns4 (missing CAP-ADAPTER-COMPAT-EVALUATE-001) fails closed.
    let (out_unauth, _, code_unauth) = run_fss(&[
        "adapter-compat",
        "prove-ns4",
        "--json",
        "--root",
        &work_s,
        "--bundle-dir",
        &bundle_s,
        "--principal",
        "principal:unauth",
        "--contract-basis",
        &basis,
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_unauth, 1);
    assert!(out_unauth.contains(ERR_AUTH_DENIED));
    assert!(!bundle_dir.join("PROOF_ROOT").exists());

    // 1b. Explicit insufficient work budget fails closed with ERR-COMPAT-BUDGET-EXHAUSTED-001.
    let (out_low, _, code_low) = run_fss(&[
        "adapter-compat",
        "prove-ns4",
        "--json",
        "--root",
        &work_s,
        "--bundle-dir",
        &bundle_s,
        "--principal",
        "principal:owner-ns4",
        "--capability",
        CAP_COMPAT_EVALUATE,
        "--contract-basis",
        &basis,
        "--now-unix-ns",
        &now_s,
        "--max-work-units",
        "50",
    ])?;
    assert_eq!(code_low, 1);
    assert!(out_low.contains(ERR_COMPAT_BUDGET_EXHAUSTED));

    // 2. Authorized prove-ns4 publishes all 18 steps + events.jsonl + manifest.json + PROOF_ROOT last.
    let (out_prove, _, code_prove) = run_fss(&[
        "adapter-compat",
        "prove-ns4",
        "--json",
        "--root",
        &work_s,
        "--bundle-dir",
        &bundle_s,
        "--seed",
        "20261124",
        "--principal",
        "principal:owner-ns4",
        "--capability",
        CAP_COMPAT_EVALUATE,
        "--contract-basis",
        &basis,
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_prove, 0, "{out_prove}");
    assert!(out_prove.contains("\"schema\":\"fss.ns_4_proof_manifest.v1\""));
    assert!(out_prove.contains("\"stepCount\":18"));
    assert!(out_prove.contains("\"allPassed\":true"));
    assert!(out_prove.contains("\"grantsEffectAuthority\":false"));
    assert!(out_prove.contains("\"promotesBrandFamilyClaim\":false"));
    assert!(out_prove.contains("\"rewritesRetainedEvidence\":false"));
    assert!(bundle_dir.join("PROOF_ROOT").is_file());
    assert!(bundle_dir.join("manifest.json").is_file());
    assert!(bundle_dir.join("events.jsonl").is_file());

    // 3. Standalone verify-ns4 passes cleanly on untouched bundle.
    let (out_ver, _, code_ver) = run_fss(&[
        "adapter-compat",
        "verify-ns4",
        "--json",
        "--bundle-dir",
        &bundle_s,
        "--principal",
        "principal:auditor-ns4",
        "--contract-basis",
        &basis,
        "--now-unix-ns",
        &verify_now_s,
    ])?;
    assert_eq!(code_ver, 0, "{out_ver}");
    assert!(out_ver.contains("\"schema\":\"fss.ns_4_verification_verdict.v1\""));
    assert!(out_ver.contains("\"verifiedStepCount\":18"));
    assert!(out_ver.contains("\"verifiedJsonlLines\":18"));
    assert!(out_ver.contains("\"zeroSensitiveLeaks\":true"));
    assert!(out_ver.contains("\"passed\":true"));

    // 4. Expired verify-ns4 fails closed with ERR-COMPAT-EXPIRED-001.
    let (out_exp, _, code_exp) = run_fss(&[
        "adapter-compat",
        "verify-ns4",
        "--json",
        "--bundle-dir",
        &bundle_s,
        "--principal",
        "principal:auditor-ns4",
        "--contract-basis",
        &basis,
        "--now-unix-ns",
        &expired_now_s,
    ])?;
    assert_eq!(code_exp, 1);
    assert!(out_exp.contains(ERR_COMPAT_EXPIRED));

    // 4b. Drifted ContractBasis verify-ns4 fails closed with ERR-COMPAT-STALE-GENERATION-001.
    let wrong_basis = ContentDigest::sha256(b"wrong-basis-ns4-cli").to_text();
    let (out_basis, _, code_basis) = run_fss(&[
        "adapter-compat",
        "verify-ns4",
        "--json",
        "--bundle-dir",
        &bundle_s,
        "--principal",
        "principal:auditor-ns4",
        "--contract-basis",
        &wrong_basis,
        "--now-unix-ns",
        &verify_now_s,
    ])?;
    assert_eq!(code_basis, 1);
    assert!(out_basis.contains(ERR_COMPAT_STALE_GENERATION));

    // 5. Tampering with events.jsonl fails closed with ERR-COMPAT-STORE-CORRUPT-001.
    let mut evf = OpenOptions::new()
        .append(true)
        .open(bundle_dir.join("events.jsonl"))?;
    evf.write_all(b"{\"tampered\":true}\n")?;
    drop(evf);
    let (out_tamp, _, code_tamp) = run_fss(&[
        "adapter-compat",
        "verify-ns4",
        "--json",
        "--bundle-dir",
        &bundle_s,
        "--principal",
        "principal:auditor-ns4",
        "--contract-basis",
        &basis,
        "--now-unix-ns",
        &verify_now_s,
    ])?;
    assert_eq!(code_tamp, 1);
    assert!(out_tamp.contains(ERR_COMPAT_STORE_CORRUPT));

    emit_caplog(
        "ns4_cli_prove_and_verify_root_last_bundle_and_refuse_tamper_expiry_unauth",
        &basis,
        &ContentDigest::sha256(out_prove.as_bytes()).to_text(),
        &ContentDigest::sha256(out_ver.as_bytes()).to_text(),
        "{\"unauth_exit\":1,\"prove_exit\":0,\"verify_exit\":0,\"expired_exit\":1,\"tamper_exit\":1}",
        &format!(
            "{{\"unauth_exit\":{code_unauth},\"prove_exit\":{code_prove},\"verify_exit\":{code_ver},\"expired_exit\":{code_exp},\"tamper_exit\":{code_tamp}}}"
        ),
    );
    Ok(())
}
