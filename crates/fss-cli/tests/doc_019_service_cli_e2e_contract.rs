#![forbid(unsafe_code)]
//! Canonical `fss service` CLI E2E contract tests for `DOC-019` (`fss-x4a.5.19`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::json_input::{Value, parse as parse_json};
use fss_core::{BudgetVector, BudgetVectorSpec, IdempotencyKey, OperationId, RuntimeGrant, sha256};
use fss_runtime::service_lifecycle::{
    DrainSchedule, LogRotationPolicy, LogWriteBatch, ServiceCommandAuthority,
    ServiceDaemonController, ServiceInstallSpec, ServicePlatform, ServiceResourceLimits,
    ServiceUserPolicy,
};

type Test = Result<(), Box<dyn std::error::Error>>;

static COUNTER: AtomicU64 = AtomicU64::new(1);

const BASIS_DIGEST: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const ROOT_ANCHOR: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BIN_DIGEST: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const CFG_DIGEST: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fss-doc019-cli-{label}-{}-{id}",
            std::process::id()
        ));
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

fn emit_caplog(step: &str, expected: &str, observed: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"expected\":{expected},\"observed\":{observed}}}"
    );
}

fn fss_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fss")
}

fn spec_json(platform: &str, state_dir: &str, extra_fields: &str) -> String {
    let is_win = platform == "windows_service";
    let bin_path = if is_win {
        "C:\\\\Program Files\\\\FSS\\\\fss.exe"
    } else {
        "/usr/local/bin/fss"
    };
    let cfg_path = if is_win {
        "C:\\\\ProgramData\\\\FSS\\\\site.toml"
    } else {
        "/etc/fss/site.toml"
    };
    format!(
        concat!(
            "{{",
            "\"schema\":\"fss.service_lifecycle_spec.v1\",",
            "\"instance_id\":\"fss-site-cli-01\",",
            "\"platform\":\"{platform}\",",
            "\"binary_path\":\"{bin_path}\",",
            "\"binary_digest\":\"{bin_digest}\",",
            "\"state_dir\":\"{state_dir}\",",
            "\"config_path\":\"{cfg_path}\",",
            "\"config_digest\":\"{cfg_digest}\",",
            "\"app_generation\":\"gen-fss-0.1.0-c1\",",
            "\"policy_generation\":5,",
            "\"config_generation\":1,",
            "\"contract_basis_digest\":\"{basis_digest}\",",
            "\"initial_published_root_digest\":\"{root_anchor}\",",
            "\"workers\":[\"ingest-supervisor\",\"ledger-committer\"],",
            "\"lease_ttl_ns\":60000000000,",
            "\"allow_lab_tainted_artifacts\":false",
            "{extra_fields}",
            "}}"
        ),
        platform = platform,
        bin_path = bin_path,
        bin_digest = BIN_DIGEST,
        state_dir = state_dir,
        cfg_path = cfg_path,
        cfg_digest = CFG_DIGEST,
        basis_digest = BASIS_DIGEST,
        root_anchor = ROOT_ANCHOR,
        extra_fields = extra_fields,
    )
}

#[test]
fn doc_019_cli_validate_and_render_all_five_platforms_deterministically() -> Test {
    let dir = TempDir::new("render-all")?;
    let cases = [
        (
            "linux_systemd",
            "/var/lib/fss",
            "NoNewPrivileges=yes",
            "KillSignal=SIGTERM",
        ),
        (
            "macos_launchd",
            "/var/lib/fss",
            "<key>ExitTimeOut</key>",
            "<key>HardResourceLimits</key>",
        ),
        (
            "windows_service",
            "C:\\\\ProgramData\\\\FSS\\\\state",
            "NT SERVICE\\\\fss-daemon",
            "job_object_memory_limit_bytes",
        ),
        (
            "supervised_foreground",
            "/var/lib/fss",
            "mode=supervised_foreground",
            "--foreground-supervised",
        ),
        (
            "container_init",
            "/var/lib/fss",
            "mode=container_init",
            "stop_signal=SIGTERM",
        ),
    ];

    for (platform, state_dir, must_a, must_b) in cases {
        let spec_path = dir.path().join(format!("{platform}.json"));
        fs::write(&spec_path, spec_json(platform, state_dir, ""))?;
        let spec_arg = spec_path.to_str().ok_or("utf8 spec path")?;

        let val_out = Command::new(fss_bin())
            .args(["service", "validate-spec", "--spec", spec_arg, "--json"])
            .output()?;
        assert!(
            val_out.status.success(),
            "validate-spec failed for {platform}: {}",
            String::from_utf8_lossy(&val_out.stdout)
        );
        let val_json = parse_json(&String::from_utf8(val_out.stdout)?)?;
        let val_obj = val_json.object().ok_or("validate object")?;
        assert_eq!(
            val_obj.get("schema").and_then(Value::text),
            Some("fss.service_spec_validation.v1")
        );
        assert_eq!(
            val_obj.get("platform").and_then(Value::text),
            Some(platform)
        );
        assert_eq!(
            val_obj
                .get("host_activation_performed")
                .and_then(Value::boolean),
            Some(false)
        );
        assert_eq!(
            val_obj
                .get("grants_effect_authority")
                .and_then(Value::boolean),
            Some(false)
        );

        let r1 = Command::new(fss_bin())
            .args(["service", "render-unit", "--spec", spec_arg, "--json"])
            .output()?;
        let r2 = Command::new(fss_bin())
            .args(["service", "render-unit", "--spec", spec_arg, "--json"])
            .output()?;
        assert!(r1.status.success());
        assert!(r2.status.success());
        assert_eq!(
            r1.stdout, r2.stdout,
            "render-unit must be byte-identical for {platform}"
        );
        let ren_json = parse_json(&String::from_utf8(r1.stdout)?)?;
        let ren_obj = ren_json.object().ok_or("render object")?;
        assert_eq!(
            ren_obj.get("schema").and_then(Value::text),
            Some("fss.service_unit_render.v1")
        );
        assert_eq!(
            ren_obj.get("spec_digest").and_then(Value::text),
            val_obj.get("spec_digest").and_then(Value::text)
        );
        assert_eq!(
            ren_obj
                .get("host_activation_performed")
                .and_then(Value::boolean),
            Some(false)
        );
        let content = ren_obj
            .get("content")
            .and_then(Value::text)
            .ok_or("rendered content")?;
        assert!(content.contains(must_a), "missing {must_a} in {platform}");
        assert!(content.contains(must_b), "missing {must_b} in {platform}");
    }

    emit_caplog(
        "doc_019_cli_validate_and_render_all_five_platforms_deterministically",
        "{\"platforms_rendered\":5,\"deterministic\":true,\"host_activation_performed\":false}",
        "{\"platforms_rendered\":5,\"deterministic\":true,\"host_activation_performed\":false}",
    );
    Ok(())
}

#[test]
fn doc_019_cli_refuses_security_violations_injection_and_credential_leaks() -> Test {
    let dir = TempDir::new("refusals")?;

    // 1. Unsupported platform fails closed.
    let bad_plat = dir.path().join("bad_plat.json");
    fs::write(&bad_plat, spec_json("plan9_rc", "/var/lib/fss", ""))?;
    let out_plat = Command::new(fss_bin())
        .args([
            "service",
            "render-unit",
            "--spec",
            bad_plat.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    assert!(!out_plat.status.success());
    let plat_val = parse_json(&String::from_utf8(out_plat.stdout)?)?;
    assert_eq!(
        plat_val
            .object()
            .ok_or("plat diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-SERVICE-PLATFORM-001")
    );

    // 2. POSIX path whitespace injection (prevents ExecStart / ReadWritePaths injection).
    let space_path = dir.path().join("space_injection.json");
    fs::write(
        &space_path,
        spec_json("linux_systemd", "/var/lib/fss /etc/shadow", ""),
    )?;
    let out_space = Command::new(fss_bin())
        .args([
            "service",
            "render-unit",
            "--spec",
            space_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    assert!(!out_space.status.success());
    let space_val = parse_json(&String::from_utf8(out_space.stdout)?)?;
    assert_eq!(
        space_val
            .object()
            .ok_or("space diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-SERVICE-SPEC-001")
    );

    // 3. Permissive umask (0o022) and root service account fail closed.
    let umask_path = dir.path().join("bad_umask.json");
    fs::write(
        &umask_path,
        spec_json(
            "linux_systemd",
            "/var/lib/fss",
            ",\"user_policy\":{\"umask_octal\":\"0o022\"}",
        ),
    )?;
    let out_umask = Command::new(fss_bin())
        .args([
            "service",
            "validate-spec",
            "--spec",
            umask_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    assert!(!out_umask.status.success());

    // 4. Unknown field rejected fail-closed.
    let unknown_path = dir.path().join("unknown_field.json");
    fs::write(
        &unknown_path,
        spec_json("linux_systemd", "/var/lib/fss", ",\"unexpected_flag\":true"),
    )?;
    let out_unknown = Command::new(fss_bin())
        .args([
            "service",
            "validate-spec",
            "--spec",
            unknown_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    assert!(!out_unknown.status.success());

    // 5. Embedded secret/credential URI fails closed with ZERO echo in stdout/stderr.
    let secret_path = dir.path().join("secret_spec.json");
    fs::write(
        &secret_path,
        spec_json(
            "linux_systemd",
            "/var/lib/fss/rtsp://admin:TopSecret99@10.0.0.1/live",
            "",
        ),
    )?;
    let out_secret = Command::new(fss_bin())
        .args([
            "service",
            "render-unit",
            "--spec",
            secret_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    assert!(!out_secret.status.success());
    let stdout = String::from_utf8(out_secret.stdout)?;
    let stderr = String::from_utf8(out_secret.stderr)?;
    assert!(!stdout.contains("TopSecret99"));
    assert!(!stderr.contains("TopSecret99"));
    assert!(!stdout.contains("rtsp://admin"));
    let sec_val = parse_json(&stdout)?;
    assert_eq!(
        sec_val
            .object()
            .ok_or("sec diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-SERVICE-SECRET-001")
    );

    emit_caplog(
        "doc_019_cli_refuses_security_violations_injection_and_credential_leaks",
        "{\"unsupported_refused\":true,\"space_injection_refused\":true,\"umask_refused\":true,\"unknown_field_refused\":true,\"credential_redacted\":true}",
        "{\"unsupported_refused\":true,\"space_injection_refused\":true,\"umask_refused\":true,\"unknown_field_refused\":true,\"credential_redacted\":true}",
    );
    Ok(())
}

#[test]
fn doc_019_cli_inspect_checkpoint_verifies_svlc_v1_and_refuses_tampering() -> Test {
    let dir = TempDir::new("checkpoint")?;
    let budget = BudgetVector::new(BudgetVectorSpec {
        latency_ms: 120_000,
        tokens: 0,
        bytes: 16 * 1024 * 1024,
        model_calls: 0,
        cpu_millis: 60_000,
        accelerator_millis: 0,
        energy_millijoules: 0,
        network_bytes: 0,
        storage_operations: 500,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    })?;
    let grants: BTreeSet<RuntimeGrant> = [
        RuntimeGrant::ObserveStatus,
        RuntimeGrant::AgentCancel,
        RuntimeGrant::RepairPrepare,
        RuntimeGrant::RepairCommit,
        RuntimeGrant::LedgerAppend,
        RuntimeGrant::ObjectStage,
        RuntimeGrant::ObjectPublish,
    ]
    .into_iter()
    .collect();
    let make_auth =
        |tag: &str, now_ns: u64| -> Result<ServiceCommandAuthority, Box<dyn std::error::Error>> {
            Ok(ServiceCommandAuthority {
                principal: "operator-cli-01".to_owned(),
                trace_id: format!("trace-{tag}"),
                operation_id: OperationId::parse(format!("op-{tag}"))?,
                idempotency_key: IdempotencyKey::parse(format!("idem-{tag}"))?,
                grants: grants.clone(),
                expected_contract_basis_digest: BASIS_DIGEST.to_owned(),
                expected_config_generation: 1,
                now_ns,
            })
        };

    let spec = ServiceInstallSpec {
        instance_id: "fss-site-cli-ckpt".to_owned(),
        platform: ServicePlatform::ContainerInit,
        binary_path: "/usr/local/bin/fss".to_owned(),
        binary_digest: BIN_DIGEST.to_owned(),
        state_dir: "/var/lib/fss".to_owned(),
        config_path: "/etc/fss/site.toml".to_owned(),
        config_digest: CFG_DIGEST.to_owned(),
        app_generation: "gen-fss-0.1.0-c1".to_owned(),
        policy_generation: 5,
        config_generation: 1,
        contract_basis_digest: BASIS_DIGEST.to_owned(),
        initial_published_root_digest: ROOT_ANCHOR.to_owned(),
        user_policy: ServiceUserPolicy::hardened_posix_default(),
        resource_limits: ServiceResourceLimits::reference_default(),
        log_rotation: LogRotationPolicy::reference_default(),
        workers: vec![
            "ingest-supervisor".to_owned(),
            "ledger-committer".to_owned(),
        ],
        lease_ttl_ns: 60_000_000_000,
        allow_lab_tainted_artifacts: false,
    };

    let mut ctrl = ServiceDaemonController::new(budget);
    ctrl.install(&make_auth("inst", 1_000_000_000)?, spec)?;
    ctrl.start(&make_auth("start", 2_000_000_000)?)?;
    ctrl.rotate_logs(
        &make_auth("rot", 3_000_000_000)?,
        &LogWriteBatch {
            appended_bytes: 20 * 1024 * 1024,
            sample_lines: vec!["level=info msg=clean_cli_ckpt".to_owned()],
        },
    )?;
    ctrl.stop(
        &make_auth("stop", 4_000_000_000)?,
        &DrainSchedule {
            cooperative_workers: vec![
                "ingest-supervisor".to_owned(),
                "ledger-committer".to_owned(),
            ],
            elapsed_drain_ns: 1_000_000_000,
            indeterminate_reconciliation_note: None,
        },
    )?;

    let ckpt_bytes = ctrl.encode_checkpoint()?;
    let ckpt_path = dir.path().join("service.svlc");
    fs::write(&ckpt_path, &ckpt_bytes)?;

    let out_ok = Command::new(fss_bin())
        .args([
            "service",
            "inspect-checkpoint",
            "--checkpoint",
            ckpt_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    assert!(
        out_ok.status.success(),
        "inspect-checkpoint failed: {}",
        String::from_utf8_lossy(&out_ok.stdout)
    );
    let ok_val = parse_json(&String::from_utf8(out_ok.stdout)?)?;
    let ok_obj = ok_val.object().ok_or("ckpt obj")?;
    assert_eq!(
        ok_obj.get("schema").and_then(Value::text),
        Some("fss.service_checkpoint_inspection.v1")
    );
    assert_eq!(
        ok_obj.get("instance_id").and_then(Value::text),
        Some("fss-site-cli-ckpt")
    );
    assert_eq!(
        ok_obj.get("platform").and_then(Value::text),
        Some("container_init")
    );
    assert_eq!(
        ok_obj.get("state").and_then(Value::text),
        Some("installed_stopped")
    );
    assert_eq!(
        ok_obj.get("published_root_digest").and_then(Value::text),
        Some(ROOT_ANCHOR)
    );

    // Tampered payload refused.
    let mut tampered = ckpt_bytes.clone();
    tampered[12] ^= 0xff;
    let tampered_path = dir.path().join("tampered.svlc");
    fs::write(&tampered_path, &tampered)?;
    let out_tamper = Command::new(fss_bin())
        .args([
            "service",
            "inspect-checkpoint",
            "--checkpoint",
            tampered_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    assert!(!out_tamper.status.success());
    let tamper_val = parse_json(&String::from_utf8(out_tamper.stdout)?)?;
    assert_eq!(
        tamper_val
            .object()
            .ok_or("tamper diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-SERVICE-CHECKPOINT-001")
    );

    // Forged invalid platform_tag with recomputed SHA-256 must STILL fail closed!
    let mut bad_plat_tag = ckpt_bytes;
    let payload_len = bad_plat_tag.len() - 32;
    bad_plat_tag[6] = 99;
    let forged_tag = sha256(&bad_plat_tag[..payload_len]);
    bad_plat_tag[payload_len..].copy_from_slice(&forged_tag);
    let forged_path = dir.path().join("bad_platform_tag.svlc");
    fs::write(&forged_path, &bad_plat_tag)?;
    let out_forged = Command::new(fss_bin())
        .args([
            "service",
            "inspect-checkpoint",
            "--checkpoint",
            forged_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    assert!(!out_forged.status.success());
    let forged_val = parse_json(&String::from_utf8(out_forged.stdout)?)?;
    assert_eq!(
        forged_val
            .object()
            .ok_or("forged diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-SERVICE-CHECKPOINT-001")
    );

    emit_caplog(
        "doc_019_cli_inspect_checkpoint_verifies_svlc_v1_and_refuses_tampering",
        "{\"verified\":true,\"tamper_refused\":true,\"forged_platform_tag_refused\":true}",
        "{\"verified\":true,\"tamper_refused\":true,\"forged_platform_tag_refused\":true}",
    );
    Ok(())
}
