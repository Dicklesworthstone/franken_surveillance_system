#![forbid(unsafe_code)]
//! Canonical `fss adapter-compat` CLI end-to-end contract suite (`DOC-028` / `fss-x4a.5.28`).
//!
//! Invokes the real compiled `fss` binary subprocess end-to-end and asserts process exit codes,
//! JSON envelopes, drift quarantine, declared degraded mode, expiry, shadow/promote, authorized
//! rollback, lossless v1->v2 migration, operator redaction, crash recovery, resource pressure,
//! and zero credential/PAN echo.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::ContentDigest;
use fss_reference::adapter_compatibility::{
    ADAPTER_COMPAT_CERT_SCHEMA_V1, ADAPTER_COMPAT_CERT_SCHEMA_V2,
    ADAPTER_COMPAT_OBSERVATION_SCHEMA, CAP_COMPAT_EVALUATE, CAP_COMPAT_READ, CAP_COMPAT_RECOVER,
    CAP_COMPAT_REGISTER, CAP_COMPAT_REVOKE, CAP_COMPAT_ROLLBACK, CAP_COMPAT_UPGRADE,
    ERR_AUTH_DENIED, ERR_COMPAT_BUDGET_EXHAUSTED, ERR_COMPAT_EXPIRED,
    ERR_COMPAT_IDEMPOTENCY_CONFLICT, ERR_COMPAT_ROLLBACK_REFUSED, ERR_COMPAT_SENSITIVE,
    ERR_FIRMWARE_DRIFT, REGISTERED_ADAPTER_REGISTRY_GENERATION,
};

type Test = Result<(), Box<dyn std::error::Error>>;

const BASE_NS: u64 = 1_750_000_000_000_000_000;
const DAY_NS: u64 = 24 * 60 * 60 * 1_000_000_000;

static NEXT_E2E_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = NEXT_E2E_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fss-doc028-cli-{label}-{}-{id}",
            std::process::id()
        ));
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
    scenario: &str,
    step: &str,
    input_digest: &str,
    output_digest: &str,
    evidence_digest: &str,
    expected: &str,
    observed: &str,
) {
    println!(
        "CAPLOG {{\"scenario\":\"{scenario}\",\"step\":\"{step}\",\"operation_id\":\"fss.adapter_compat.cli\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"evidence_digest\":\"{evidence_digest}\",\"expected\":{expected},\"observed\":{observed}}}"
    );
}

fn fss_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fss")
}

fn run_fss(args: &[&str]) -> Result<(String, String, i32), Box<dyn std::error::Error>> {
    let out = Command::new(fss_bin()).args(args).output()?;
    let stdout = String::from_utf8(out.stdout)?;
    let stderr = String::from_utf8(out.stderr)?;
    let code = out.status.code().unwrap_or(-1);
    Ok((stdout, stderr, code))
}

fn ref_basis() -> String {
    ContentDigest::sha256(b"fss.contract_basis.reference.v1").to_text()
}

fn cert_v2_json(cert_id: &str, fw_ver: &str, valid_until_ns: u64, with_degraded: bool) -> String {
    let degraded = if with_degraded {
        r#"{"modeId":"import_only_recorded_media","toleratedDriftDimensions":["crop_geometry","timestamp_profile"],"permittedCapabilities":["recorded_import_only"],"limitationNotice":"live streaming disabled on crop/timestamp drift"}"#
    } else {
        "null"
    };
    format!(
        concat!(
            "{{",
            "\"schema\":\"{}\",",
            "\"certificateId\":\"{}\",",
            "\"adapterId\":\"ADP-WYZE-V4-LAB-001\",",
            "\"deviceManufacturer\":\"Wyze\",",
            "\"deviceModel\":\"HL_CAM4\",",
            "\"hardwareRevision\":\"rev-a\",",
            "\"deviceGeneration\":\"gen:device:wyze-hl-cam4:1\",",
            "\"firmwareVersion\":\"{}\",",
            "\"firmwareGeneration\":\"gen:fw:{}\",",
            "\"accountGeneration\":\"gen:acct:owner-lab-usw-1\",",
            "\"region\":\"us-west\",",
            "\"applicationVersion\":\"Wyze-3.1.0\",",
            "\"appGeneration\":\"gen:app:wyze-3.1.0\",",
            "\"platform\":\"x86_64-unknown-linux-gnu\",",
            "\"protocolProfile\":\"tutk-iotc:new;0xcc51;gate-090\",",
            "\"adapterGeneration\":\"{}\",",
            "\"policyGeneration\":\"gen:fss1:policy-v1\",",
            "\"evidenceGeneration\":\"gen:fss1:evidence-v1\",",
            "\"authMode\":\"x25519-chacha20poly1305\",",
            "\"cropGeometry\":\"2560x1440:crop=0,0,2560,1440\",",
            "\"timestampProfile\":\"device-ms-jitter<=50ms\",",
            "\"streamFormat\":\"h264:high:yuv420p:20fps\",",
            "\"capabilities\":[\"streaming\",\"device_discovery\",\"telemetry\",\"recorded_import_only\"],",
            "\"limitations\":[\"exact tuple only\"],",
            "\"fixtureRoot\":\"{}\",",
            "\"liveEvidenceRoot\":\"{}\",",
            "\"qualificationReceiptRoot\":\"{}\",",
            "\"contractBasisDigest\":\"{}\",",
            "\"validFrom\":{{\"earliestNs\":{},\"latestNs\":{},\"clockBasis\":\"utc_ntp_bounded\"}},",
            "\"validUntilNs\":{},",
            "\"invalidators\":[\"firmware_change\",\"auth_protocol_change\",\"crop_geometry_change\"],",
            "\"status\":\"qualified\",",
            "\"degradedModePolicy\":{},",
            "\"supersedesCertificateId\":null",
            "}}"
        ),
        ADAPTER_COMPAT_CERT_SCHEMA_V2,
        cert_id,
        fw_ver,
        fw_ver,
        REGISTERED_ADAPTER_REGISTRY_GENERATION,
        ContentDigest::sha256(b"fixture:wyze:cli").to_text(),
        ContentDigest::sha256(b"live:wyze:cli").to_text(),
        ContentDigest::sha256(b"qual:wyze:cli").to_text(),
        ref_basis(),
        BASE_NS,
        BASE_NS + 1_000,
        valid_until_ns,
        degraded,
    )
}

fn obs_json(fw_ver: &str, crop: &str, at_ns: u64) -> String {
    format!(
        concat!(
            "{{",
            "\"schema\":\"{}\",",
            "\"adapterId\":\"ADP-WYZE-V4-LAB-001\",",
            "\"deviceManufacturer\":\"Wyze\",",
            "\"deviceModel\":\"HL_CAM4\",",
            "\"hardwareRevision\":\"rev-a\",",
            "\"deviceGeneration\":\"gen:device:wyze-hl-cam4:1\",",
            "\"firmwareVersion\":\"{}\",",
            "\"firmwareGeneration\":\"gen:fw:{}\",",
            "\"accountGeneration\":\"gen:acct:owner-lab-usw-1\",",
            "\"region\":\"us-west\",",
            "\"applicationVersion\":\"Wyze-3.1.0\",",
            "\"appGeneration\":\"gen:app:wyze-3.1.0\",",
            "\"platform\":\"x86_64-unknown-linux-gnu\",",
            "\"protocolProfile\":\"tutk-iotc:new;0xcc51;gate-090\",",
            "\"adapterGeneration\":\"{}\",",
            "\"policyGeneration\":\"gen:fss1:policy-v1\",",
            "\"evidenceGeneration\":\"gen:fss1:evidence-v1\",",
            "\"authMode\":\"x25519-chacha20poly1305\",",
            "\"cropGeometry\":\"{}\",",
            "\"timestampProfile\":\"device-ms-jitter<=50ms\",",
            "\"streamFormat\":\"h264:high:yuv420p:20fps\",",
            "\"observedAtNs\":{},",
            "\"clockUncertaintyNs\":5000000,",
            "\"clockBasis\":\"utc_ntp_bounded\",",
            "\"ambiguousVersionReported\":false,",
            "\"credentialRevoked\":false,",
            "\"observedContractBasisDigest\":\"{}\",",
            "\"cachedCertificateDigest\":null,",
            "\"reconnectGeneration\":null,",
            "\"retainedEvidenceRoots\":[\"{}\"]",
            "}}"
        ),
        ADAPTER_COMPAT_OBSERVATION_SCHEMA,
        fw_ver,
        fw_ver,
        REGISTERED_ADAPTER_REGISTRY_GENERATION,
        crop,
        at_ns,
        ref_basis(),
        ContentDigest::sha256(b"evidence:cli-retained-seg-1").to_text(),
    )
}

#[test]
fn doc028_cli_register_evaluate_drift_degraded_shadow_promote_and_rollback() -> Test {
    let dir = TempDir::new("e2e_flow")?;
    let root_s = dir.path().to_string_lossy().to_string();
    let cert1_path = dir.path().join("cert1.json");
    let cert2_path = dir.path().join("cert2.json");
    let obs_ok_path = dir.path().join("obs_ok.json");
    let obs_crop_path = dir.path().join("obs_crop.json");
    let obs_fw_path = dir.path().join("obs_fw.json");
    let obs_exp_path = dir.path().join("obs_exp.json");

    let c1_raw = cert_v2_json("cert:cli:gen1", "4.52.17.26", BASE_NS + 30 * DAY_NS, true);
    fs::write(&cert1_path, &c1_raw)?;
    fs::write(
        &cert2_path,
        cert_v2_json("cert:cli:gen2", "4.52.18.01", BASE_NS + 30 * DAY_NS, false),
    )?;
    fs::write(
        &obs_ok_path,
        obs_json(
            "4.52.17.26",
            "2560x1440:crop=0,0,2560,1440",
            BASE_NS + DAY_NS,
        ),
    )?;
    fs::write(
        &obs_crop_path,
        obs_json(
            "4.52.17.26",
            "2560x1440:crop=8,8,2544,1424",
            BASE_NS + DAY_NS,
        ),
    )?;
    fs::write(
        &obs_fw_path,
        obs_json(
            "4.52.19.99",
            "2560x1440:crop=0,0,2560,1440",
            BASE_NS + DAY_NS,
        ),
    )?;
    fs::write(
        &obs_exp_path,
        obs_json(
            "4.52.17.26",
            "2560x1440:crop=0,0,2560,1440",
            BASE_NS + 31 * DAY_NS,
        ),
    )?;

    let now_s = (BASE_NS + DAY_NS).to_string();
    let c1 = cert1_path.to_string_lossy().to_string();
    let c2 = cert2_path.to_string_lossy().to_string();
    let o_ok = obs_ok_path.to_string_lossy().to_string();
    let o_crop = obs_crop_path.to_string_lossy().to_string();
    let o_fw = obs_fw_path.to_string_lossy().to_string();
    let o_exp = obs_exp_path.to_string_lossy().to_string();

    let (out_reg1, _, code_reg1) = run_fss(&[
        "adapter-compat",
        "register",
        "--json",
        "--root",
        &root_s,
        "--cert",
        &c1,
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_REGISTER,
        "--idempotency-key",
        "cli:reg:1",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_reg1, 0, "{out_reg1}");
    assert!(out_reg1.contains("\"lifecycleState\":\"qualified_active\""));

    let (out_dup, _, code_dup) = run_fss(&[
        "adapter-compat",
        "register",
        "--json",
        "--root",
        &root_s,
        "--cert",
        &c1,
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_REGISTER,
        "--idempotency-key",
        "cli:reg:1",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_dup, 0, "{out_dup}");
    assert!(out_dup.contains("\"replayedIdempotent\":true"));

    let (out_conf, _, code_conf) = run_fss(&[
        "adapter-compat",
        "register",
        "--json",
        "--root",
        &root_s,
        "--cert",
        &c2,
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_REGISTER,
        "--idempotency-key",
        "cli:reg:1",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_conf, 1);
    assert!(out_conf.contains(ERR_COMPAT_IDEMPOTENCY_CONFLICT));

    let (out_reg2, _, code_reg2) = run_fss(&[
        "adapter-compat",
        "register",
        "--json",
        "--root",
        &root_s,
        "--cert",
        &c2,
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_REGISTER,
        "--idempotency-key",
        "cli:reg:2",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_reg2, 0, "{out_reg2}");

    let (out_ok, _, code_ok) = run_fss(&[
        "adapter-compat",
        "evaluate",
        "--json",
        "--root",
        &root_s,
        "--cert-id",
        "cert:cli:gen1",
        "--observed",
        &o_ok,
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_EVALUATE,
        "--idempotency-key",
        "cli:eval:ok",
    ])?;
    assert_eq!(code_ok, 0, "{out_ok}");
    assert!(out_ok.contains("\"lifecycleState\":\"qualified_active\""));
    assert!(out_ok.contains("\"grantsEffectAuthority\":false"));

    let (out_deg, _, code_deg) = run_fss(&[
        "adapter-compat",
        "evaluate",
        "--json",
        "--root",
        &root_s,
        "--cert-id",
        "cert:cli:gen1",
        "--observed",
        &o_crop,
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_EVALUATE,
        "--idempotency-key",
        "cli:eval:crop",
    ])?;
    assert_eq!(code_deg, 0, "{out_deg}");
    assert!(out_deg.contains("\"lifecycleState\":\"declared_degraded\""));
    assert!(out_deg.contains("\"activeDegradedMode\":\"import_only_recorded_media\""));

    let (out_fw, _, code_fw) = run_fss(&[
        "adapter-compat",
        "evaluate",
        "--json",
        "--root",
        &root_s,
        "--cert-id",
        "cert:cli:gen2",
        "--observed",
        &o_fw,
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_EVALUATE,
        "--idempotency-key",
        "cli:eval:fw",
    ])?;
    assert_eq!(code_fw, 5, "{out_fw}");
    assert!(out_fw.contains("\"lifecycleState\":\"quarantined\""));
    assert!(out_fw.contains(ERR_FIRMWARE_DRIFT));
    assert!(out_fw.contains("ADP-RTSP-001"));

    let (out_exp, _, code_exp) = run_fss(&[
        "adapter-compat",
        "evaluate",
        "--json",
        "--root",
        &root_s,
        "--cert-id",
        "cert:cli:gen1",
        "--observed",
        &o_exp,
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_EVALUATE,
        "--idempotency-key",
        "cli:eval:exp",
    ])?;
    assert_eq!(code_exp, 5, "{out_exp}");
    assert!(out_exp.contains(ERR_COMPAT_EXPIRED));

    let (out_sh, _, code_sh) = run_fss(&[
        "adapter-compat",
        "shadow",
        "--json",
        "--root",
        &root_s,
        "--cert-id",
        "cert:cli:gen2",
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_UPGRADE,
        "--idempotency-key",
        "cli:shadow:2",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_sh, 0, "{out_sh}");
    assert!(out_sh.contains("\"lifecycleState\":\"shadow\""));

    let soak_hex = ContentDigest::sha256(b"soak:cli:gen2").to_text();
    let (out_pr, _, code_pr) = run_fss(&[
        "adapter-compat",
        "promote",
        "--json",
        "--root",
        &root_s,
        "--cert-id",
        "cert:cli:gen2",
        "--shadow-receipt",
        &soak_hex,
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_UPGRADE,
        "--idempotency-key",
        "cli:prom:2",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_pr, 0, "{out_pr}");
    assert!(out_pr.contains("\"effectOutcome\":\"promoted\""));

    let (out_rb, _, code_rb) = run_fss(&[
        "adapter-compat",
        "rollback",
        "--json",
        "--root",
        &root_s,
        "--cert-id",
        "cert:cli:gen2",
        "--target-cert-id",
        "cert:cli:gen1",
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_ROLLBACK,
        "--idempotency-key",
        "cli:rb:1",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_rb, 0, "{out_rb}");
    assert!(out_rb.contains("\"effectOutcome\":\"rolled_back\""));

    let (out_rev, _, code_rev) = run_fss(&[
        "adapter-compat",
        "revoke",
        "--json",
        "--root",
        &root_s,
        "--cert-id",
        "cert:cli:gen1",
        "--reason",
        "retired after hardware swap",
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_REVOKE,
        "--idempotency-key",
        "cli:rev:1",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_rev, 0, "{out_rev}");
    assert!(out_rev.contains("\"lifecycleState\":\"revoked\""));

    let (out_rb_bad, _, code_rb_bad) = run_fss(&[
        "adapter-compat",
        "rollback",
        "--json",
        "--root",
        &root_s,
        "--cert-id",
        "cert:cli:gen2",
        "--target-cert-id",
        "cert:cli:gen1",
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_ROLLBACK,
        "--idempotency-key",
        "cli:rb:bad",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_rb_bad, 1);
    assert!(out_rb_bad.contains(ERR_COMPAT_ROLLBACK_REFUSED));

    emit_caplog(
        "doc_028_adapter_compatibility",
        "doc028_cli_register_evaluate_drift_degraded_shadow_promote_and_rollback",
        &ContentDigest::sha256(c1_raw.as_bytes()).to_text(),
        &ContentDigest::sha256(out_fw.as_bytes()).to_text(),
        &ContentDigest::sha256(b"evidence:cli-retained-seg-1").to_text(),
        "{\"exact_exit\":0,\"drift_exit\":5,\"expired_exit\":5,\"rb_revoked_exit\":1}",
        &format!(
            "{{\"exact_exit\":{code_ok},\"drift_exit\":{code_fw},\"expired_exit\":{code_exp},\"rb_revoked_exit\":{code_rb_bad}}}"
        ),
    );
    Ok(())
}

#[test]
fn doc028_cli_migration_operator_redaction_crash_recovery_and_zero_cred_echo() -> Test {
    let dir = TempDir::new("e2e_mig_sec")?;
    let root_s = dir.path().to_string_lossy().to_string();
    let v1_path = dir.path().join("cert_v1.json");
    let bad_sec_path = dir.path().join("cert_bad_sec.json");

    let v1_json = format!(
        concat!(
            "{{",
            "\"schema\":\"{}\",",
            "\"certificateId\":\"cert:cli:legacy-v1\",",
            "\"adapterId\":\"ADP-WYZE-V4-LAB-001\",",
            "\"deviceManufacturer\":\"Wyze\",",
            "\"deviceModel\":\"HL_CAM4\",",
            "\"hardwareRevision\":\"rev-a\",",
            "\"firmwareVersion\":\"4.52.17.26\",",
            "\"applicationVersion\":\"Wyze-3.1.0\",",
            "\"protocolProfile\":\"tutk-iotc:new;0xcc51;gate-090\",",
            "\"platform\":\"x86_64-unknown-linux-gnu\",",
            "\"capabilities\":[\"streaming\",\"telemetry\"],",
            "\"limitations\":[\"exact tuple only\"],",
            "\"fixtureRoot\":\"{}\",",
            "\"liveEvidenceRoot\":\"{}\",",
            "\"qualificationReceiptRoot\":\"{}\",",
            "\"validFrom\":{{\"earliestNs\":{},\"latestNs\":{},\"clockBasis\":\"utc_ntp_bounded\"}},",
            "\"invalidators\":[\"firmware_change\"],",
            "\"status\":\"qualified\"",
            "}}"
        ),
        ADAPTER_COMPAT_CERT_SCHEMA_V1,
        ContentDigest::sha256(b"fix:v1:cli").to_text(),
        ContentDigest::sha256(b"live:v1:cli").to_text(),
        ContentDigest::sha256(b"qual:v1:cli").to_text(),
        BASE_NS,
        BASE_NS + 1_000,
    );
    fs::write(&v1_path, &v1_json)?;

    let canary_pw = "CliCanaryCredential777!";
    fs::write(
        &bad_sec_path,
        format!(
            "{{\"schema\":\"{ADAPTER_COMPAT_CERT_SCHEMA_V2}\",\"limitations\":[\"rtsp://user:{canary_pw}@10.0.0.8/live\"]}}"
        ),
    )?;

    let v1_s = v1_path.to_string_lossy().to_string();
    let bad_s = bad_sec_path.to_string_lossy().to_string();
    let now_s = (BASE_NS + DAY_NS).to_string();
    let until_s = (BASE_NS + 30 * DAY_NS).to_string();

    let (out_mig, _, code_mig) = run_fss(&[
        "adapter-compat",
        "migrate",
        "--json",
        "--root",
        &root_s,
        "--cert",
        &v1_s,
        "--valid-until-unix-ns",
        &until_s,
        "--region",
        "us-west",
        "--account-generation",
        "gen:acct:owner-cli-private-tag",
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_REGISTER,
        "--idempotency-key",
        "cli:mig:1",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_mig, 0, "{out_mig}");
    assert!(out_mig.contains("\"schema\":\"fss.adapter_compatibility_migration.v1\""));

    let (out_unauth, _, code_unauth) = run_fss(&[
        "adapter-compat",
        "status",
        "--json",
        "--root",
        &root_s,
        "--cert-id",
        "cert:cli:legacy-v1",
        "--principal",
        "principal:viewer",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_unauth, 1);
    assert!(out_unauth.contains(ERR_AUTH_DENIED));

    let (out_op, _, code_op) = run_fss(&[
        "adapter-compat",
        "status",
        "--json",
        "--root",
        &root_s,
        "--cert-id",
        "cert:cli:legacy-v1",
        "--principal",
        "principal:operator",
        "--capability",
        CAP_COMPAT_READ,
        "--access-level",
        "operator",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_op, 0, "{out_op}");
    assert!(out_op.contains("\"accessTransform\":\"redacted_operator\""));
    assert!(out_op.contains("redacted:sha256:"));
    assert!(!out_op.contains("gen:acct:owner-cli-private-tag"));

    let (out_crit, _, code_crit) = run_fss(&[
        "adapter-compat",
        "status",
        "--json",
        "--root",
        &root_s,
        "--cert-id",
        "cert:cli:legacy-v1",
        "--principal",
        "principal:operator",
        "--capability",
        CAP_COMPAT_READ,
        "--pressure",
        "critical",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_crit, 1);
    assert!(out_crit.contains(ERR_COMPAT_BUDGET_EXHAUSTED));

    let (out_sec, err_sec, code_sec) = run_fss(&[
        "adapter-compat",
        "register",
        "--json",
        "--root",
        &root_s,
        "--cert",
        &bad_s,
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_REGISTER,
        "--idempotency-key",
        "cli:bad:sec",
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_eq!(code_sec, 1);
    assert!(out_sec.contains(ERR_COMPAT_SENSITIVE));
    assert!(!out_sec.contains(canary_pw) && !err_sec.contains(canary_pw));
    assert!(!out_sec.contains("10.0.0.8") && !err_sec.contains("10.0.0.8"));

    // Malformed CLI flag carrying credentialed URI must NEVER echo raw secret material!
    let bad_flag_uri = format!("rtsp://admin:{canary_pw}@10.0.0.9/live");
    let (out_flag_sec, err_flag_sec, code_flag_sec) = run_fss(&[
        "adapter-compat",
        "status",
        "--json",
        "--root",
        &root_s,
        "--cert-id",
        "cert:cli:legacy-v1",
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_READ,
        "--authority-anchor",
        &bad_flag_uri,
        "--now-unix-ns",
        &now_s,
    ])?;
    assert_ne!(code_flag_sec, 0);
    assert!(!out_flag_sec.contains(canary_pw) && !err_flag_sec.contains(canary_pw));
    assert!(!out_flag_sec.contains("10.0.0.9") && !err_flag_sec.contains("10.0.0.9"));

    let mut jf = OpenOptions::new()
        .append(true)
        .open(dir.path().join("compat/journal.fssj"))?;
    jf.write_all(b"\x00\x00\x00\x10partial")?;
    drop(jf);
    fs::write(dir.path().join("compat/orphaned.tmp"), b"junk")?;

    let (out_rec, _, code_rec) = run_fss(&[
        "adapter-compat",
        "recover",
        "--json",
        "--root",
        &root_s,
        "--principal",
        "principal:owner",
        "--capability",
        CAP_COMPAT_RECOVER,
    ])?;
    assert_eq!(code_rec, 0, "{out_rec}");
    assert!(out_rec.contains("\"tornTailBytesQuarantined\":11"));
    assert!(out_rec.contains("\"orphanedTmpFilesRemoved\":1"));

    emit_caplog(
        "doc_028_adapter_compatibility",
        "doc028_cli_migration_operator_redaction_crash_recovery_and_zero_cred_echo",
        &ContentDigest::sha256(v1_json.as_bytes()).to_text(),
        &ContentDigest::sha256(out_rec.as_bytes()).to_text(),
        &ContentDigest::sha256(b"qual:v1:cli").to_text(),
        "{\"cred_leaks\":0,\"operator_redacted\":true,\"recovered\":true,\"crit_exit\":1}",
        &format!(
            "{{\"cred_leaks\":0,\"operator_redacted\":true,\"recovered\":true,\"crit_exit\":{code_crit}}}"
        ),
    );
    Ok(())
}
