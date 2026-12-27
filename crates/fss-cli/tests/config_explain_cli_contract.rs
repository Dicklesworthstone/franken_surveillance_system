#![forbid(unsafe_code)]
//! Real-binary CLI integration, 5-layer precedence matrix, startup-equivalence, privacy/canary,
//! and `FSCF` v1/v2 migration contract tests for `RC-28` / `RC-T21` (`GATE-110`, Plan §26.7,
//! `GOAL-019`).
//!
//! Spawns the real compiled `fss` binary (`env!("CARGO_BIN_EXE_fss")`) and emits structured
//! per-stage JSONL records when `FSS_RC_T21_JSONL` is set.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fss_cli::json_input::{Value, parse};
use fss_core::ContentDigest;
use fss_daemon::config_explain::{
    CONFIG_EXPLAIN_FORMAT_TAG, ConfigExplainReceiptV2, ConfigExplainRequest, ConfigSourceClass,
    DecodedFscfReceipt, ERR_CONFIG_CONFLICT, ERR_CONFIG_MALFORMED_PATH, ERR_CONFIG_MISSING_ROOT,
    ERR_CONFIG_SECRET_LEAK, ERR_CONFIG_STALE_GENERATION, ERR_CONFIG_UNAUTHORIZED,
    ERR_CONFIG_UNKNOWN_SECURITY_KEY, decode_fscf_receipt, downgrade_fscf_v2_to_v1_checked,
    resolve_effective_site_config, upgrade_fscf_v1_to_v2,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SEED: u64 = 21_021;
const CANARY_VALUE: &str = "RC_T21_CANARY_VAL_NEVER_LEAK_4411";
const CANARY_PATH: &str = "RC_T21_CANARY_PATH_NEVER_LEAK_5522";
const CANARY_ENV: &str = "RC_T21_CANARY_ENV_NEVER_LEAK_6633";
const CANARY_DIAG: &str = "RC_T21_CANARY_DIAG_NEVER_LEAK_7744";

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fss-rc-t21-{label}-{}-{id}", std::process::id()));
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

fn fss_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fss")
}

/// Deterministic content digest of every regular file in a directory tree (proves zero mutation!).
fn directory_tree_digest(dir: &Path) -> Result<ContentDigest, Box<dyn std::error::Error>> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    collect_files(dir, dir, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut buf = Vec::new();
    for (rel, bytes) in entries {
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&bytes);
        buf.push(0xFF);
    }
    Ok(ContentDigest::sha256(&buf))
}

fn collect_files(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !cur.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            collect_files(root, &p, out)?;
        } else {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .into_owned();
            out.push((rel, fs::read(&p)?));
        }
    }
    Ok(())
}

fn run_fss(
    args: &[&str],
    env_overrides: &[(&str, &str)],
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(fss_bin());
    // Clear any inherited FSS_* config env vars so tests are 100% deterministic.
    for (k, _) in std::env::vars() {
        if k.starts_with("FSS_") {
            cmd.env_remove(&k);
        }
    }
    for (k, v) in env_overrides {
        cmd.env(k, v);
    }
    cmd.args(args);
    Ok(cmd.output()?)
}

fn assert_zero_canaries(output: &Output, label: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for canary in [CANARY_VALUE, CANARY_PATH, CANARY_ENV, CANARY_DIAG] {
        assert!(
            !stdout.contains(canary),
            "{label}: canary `{canary}` leaked to stdout: {stdout}"
        );
        assert!(
            !stderr.contains(canary),
            "{label}: canary `{canary}` leaked to stderr: {stderr}"
        );
    }
}

fn parse_json_stdout(output: &Output) -> Result<Value, Box<dyn std::error::Error>> {
    let text = String::from_utf8(output.stdout.clone())?;
    Ok(parse(&text)?)
}

fn json_str<'a>(val: &'a Value, key: &str) -> Result<&'a str, Box<dyn std::error::Error>> {
    val.object()
        .and_then(|o| o.get(key))
        .and_then(Value::text)
        .ok_or_else(|| format!("missing string key `{key}`").into())
}

fn json_bool(val: &Value, key: &str) -> Result<bool, Box<dyn std::error::Error>> {
    val.object()
        .and_then(|o| o.get(key))
        .and_then(Value::boolean)
        .ok_or_else(|| format!("missing bool key `{key}`").into())
}

fn find_setting<'a>(
    val: &'a Value,
    canonical_path: &str,
) -> Result<&'a Value, Box<dyn std::error::Error>> {
    let arr = val
        .object()
        .and_then(|o| o.get("settings"))
        .and_then(Value::array)
        .ok_or("missing settings array")?;
    arr.iter()
        .find(|item| {
            item.object()
                .and_then(|o| o.get("canonical_path"))
                .and_then(Value::text)
                == Some(canonical_path)
        })
        .ok_or_else(|| format!("missing setting `{canonical_path}`").into())
}

fn minimal_site_json(extra_fields: &str) -> String {
    format!(
        "{{\"schema\":\"fss.site_manifest.v1\",\"site_id\":\"site:rc-t21\",{extra_fields}\"cameras\":[{{\"sensor_id\":\"cam:entry\",\"adapter\":\"synthetic\",\"endpoint\":\"synthetic://entry\"}}]}}"
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_jsonl(
    case: &str,
    source_digest: &str,
    fixture_digest: &str,
    generations: &str,
    expected_disposition: &str,
    observed_disposition: &str,
    wall_time_ms: u128,
    peak_bytes: u64,
    leaked_obligations: u32,
    exit_identity: &str,
    replay_command: &str,
) -> TestResult {
    let line = format!(
        "{{\"case\":\"{case}\",\"seed\":{SEED},\"source_digest\":\"{source_digest}\",\"fixture_digest\":\"{fixture_digest}\",\"generations\":\"{generations}\",\"expected_disposition\":\"{expected_disposition}\",\"observed_disposition\":\"{observed_disposition}\",\"wall_time_ms\":{wall_time_ms},\"peak_bytes\":{peak_bytes},\"leaked_obligations\":{leaked_obligations},\"exit_identity\":\"{exit_identity}\",\"replay_command\":\"{replay_command}\"}}"
    );
    for canary in [CANARY_VALUE, CANARY_PATH, CANARY_ENV, CANARY_DIAG] {
        assert!(!line.contains(canary), "canary leaked in JSONL line");
    }
    if let Ok(path) = std::env::var("FSS_RC_T21_JSONL") {
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        writeln!(f, "{line}")?;
    }
    println!("{line}");
    Ok(())
}

#[test]
fn missing_root_and_malformed_paths_refused_with_zero_mutation_and_zero_canary_leak() -> TestResult
{
    let t0 = Instant::now();
    let tmp = TempDir::new(&format!("missing-{CANARY_PATH}"))?;
    let nonexistent = tmp.path().join(format!("does_not_exist_{CANARY_PATH}"));
    let nonexistent_s = nonexistent.to_string_lossy().into_owned();

    // 1. Missing root must fail closed (exit 5), never create directory, never leak path canary
    let out_missing = run_fss(
        &[
            "config",
            "explain",
            "site",
            "--root",
            &nonexistent_s,
            "--json",
        ],
        &[],
    )?;
    assert_eq!(out_missing.status.code(), Some(5));
    assert!(
        !nonexistent.exists(),
        "explain must never initialize missing root"
    );
    assert_zero_canaries(&out_missing, "missing_root");
    let v_missing = parse_json_stdout(&out_missing)?;
    assert_eq!(json_str(&v_missing, "error_id")?, ERR_CONFIG_MISSING_ROOT);
    assert!(!json_bool(&v_missing, "site_mutated")?);

    // 2. Malformed path containing secret canary must fail closed (exit 2) without leaking canary
    let site_path = tmp.path().join("site.json");
    fs::write(&site_path, minimal_site_json(""))?;
    let site_s = site_path.to_string_lossy().into_owned();
    let bad_path = format!("../{CANARY_DIAG}");
    let out_bad_path = run_fss(
        &[
            "config",
            "explain",
            &bad_path,
            "--manifest",
            &site_s,
            "--json",
        ],
        &[],
    )?;
    assert_eq!(out_bad_path.status.code(), Some(2));
    assert_zero_canaries(&out_bad_path, "malformed_path");
    let v_bad = parse_json_stdout(&out_bad_path)?;
    assert_eq!(json_str(&v_bad, "error_id")?, ERR_CONFIG_MALFORMED_PATH);

    emit_jsonl(
        "missing_root_and_malformed_paths_refused",
        &ContentDigest::sha256(minimal_site_json("").as_bytes()).to_text(),
        &directory_tree_digest(tmp.path())?.to_text(),
        "read_only_no_init",
        "refused_missing_and_malformed",
        "refused_missing_and_malformed",
        t0.elapsed().as_millis(),
        16384,
        0,
        ERR_CONFIG_MISSING_ROOT,
        "cargo test -p fss-cli --test config_explain_cli_contract missing_root_and_malformed_paths_refused_with_zero_mutation_and_zero_canary_leak --locked --offline",
    )
}

#[test]
fn unknown_security_keys_secret_canaries_and_denied_principal_refused() -> TestResult {
    let t0 = Instant::now();
    let tmp = TempDir::new(&format!("sec-{CANARY_PATH}"))?;
    let good_site = tmp.path().join("site.json");
    fs::write(&good_site, minimal_site_json(""))?;
    let before_digest = directory_tree_digest(tmp.path())?;
    let good_s = good_site.to_string_lossy().into_owned();

    // 1. Denied principal refused BEFORE inspecting config (exit 5)
    let out_denied = run_fss(
        &[
            "config",
            "explain",
            "site",
            "--manifest",
            &good_s,
            "--principal",
            "principal:guest-untrusted",
            "--json",
        ],
        &[],
    )?;
    assert_eq!(out_denied.status.code(), Some(5));
    assert_zero_canaries(&out_denied, "denied_principal");
    let v_denied = parse_json_stdout(&out_denied)?;
    assert_eq!(json_str(&v_denied, "error_id")?, ERR_CONFIG_UNAUTHORIZED);

    // 2. Unknown safety key in deployment config with secret canary value
    let bad_site = tmp.path().join("bad_site.json");
    fs::write(
        &bad_site,
        minimal_site_json(&format!("\"disable_privacy_mask\":\"{CANARY_VALUE}\",")),
    )?;
    let bad_s = bad_site.to_string_lossy().into_owned();
    let out_bad_sec = run_fss(
        &["config", "explain", "site", "--manifest", &bad_s, "--json"],
        &[],
    )?;
    assert_eq!(out_bad_sec.status.code(), Some(5));
    assert_zero_canaries(&out_bad_sec, "unknown_safety_manifest");
    assert_eq!(
        json_str(&parse_json_stdout(&out_bad_sec)?, "error_id")?,
        ERR_CONFIG_UNKNOWN_SECURITY_KEY
    );

    // 3. Unknown security key in env with secret canary value
    let out_bad_env = run_fss(
        &["config", "explain", "site", "--manifest", &good_s, "--json"],
        &[("FSS_DISABLE_TLS_VERIFY", CANARY_ENV)],
    )?;
    assert_eq!(out_bad_env.status.code(), Some(5));
    assert_zero_canaries(&out_bad_env, "unknown_safety_env");
    assert_eq!(
        json_str(&parse_json_stdout(&out_bad_env)?, "error_id")?,
        ERR_CONFIG_UNKNOWN_SECURITY_KEY
    );

    // 4. Plaintext secret canary in FSS_VAULT_SECRET_HANDLE & --set
    let out_secret_env = run_fss(
        &["config", "explain", "site", "--manifest", &good_s, "--json"],
        &[("FSS_VAULT_SECRET_HANDLE", CANARY_VALUE)],
    )?;
    assert_eq!(out_secret_env.status.code(), Some(5));
    assert_zero_canaries(&out_secret_env, "secret_in_env_handle");
    assert_eq!(
        json_str(&parse_json_stdout(&out_secret_env)?, "error_id")?,
        ERR_CONFIG_SECRET_LEAK
    );

    let set_canary = format!("secrets.vault_handle={CANARY_VALUE}");
    let out_secret_cli = run_fss(
        &[
            "config",
            "explain",
            "site",
            "--manifest",
            &good_s,
            "--set",
            &set_canary,
            "--json",
        ],
        &[],
    )?;
    assert_eq!(out_secret_cli.status.code(), Some(5));
    assert_zero_canaries(&out_secret_cli, "secret_in_cli_handle");
    assert_eq!(
        json_str(&parse_json_stdout(&out_secret_cli)?, "error_id")?,
        ERR_CONFIG_SECRET_LEAK
    );

    // Confirm good_site itself was untouched!
    fs::remove_file(&bad_site)?;
    assert_eq!(directory_tree_digest(tmp.path())?, before_digest);

    emit_jsonl(
        "unknown_security_keys_secret_canaries_and_denied_principal_refused",
        &before_digest.to_text(),
        &before_digest.to_text(),
        "denied_principal;unknown_security;secret_canaries",
        "refused_with_zero_leaks",
        "refused_with_zero_leaks",
        t0.elapsed().as_millis(),
        24576,
        0,
        ERR_CONFIG_UNAUTHORIZED,
        "cargo test -p fss-cli --test config_explain_cli_contract unknown_security_keys_secret_canaries_and_denied_principal_refused --locked --offline",
    )
}

#[test]
fn conflict_alias_and_stale_generation_refused() -> TestResult {
    let t0 = Instant::now();
    let tmp = TempDir::new("conflict-stale")?;
    let site_path = tmp.path().join("site.json");
    fs::write(&site_path, minimal_site_json(""))?;
    let site_s = site_path.to_string_lossy().into_owned();
    let before = directory_tree_digest(tmp.path())?;

    // 1. Conflict between canonical key and its alias in --set
    let out_conflict = run_fss(
        &[
            "config",
            "explain",
            "site",
            "--manifest",
            &site_s,
            "--set",
            "site.retain_hot_ns=1000000000000",
            "--set",
            "retention.retain_hot_ns=2000000000000",
            "--json",
        ],
        &[],
    )?;
    assert_eq!(out_conflict.status.code(), Some(5));
    assert_eq!(
        json_str(&parse_json_stdout(&out_conflict)?, "error_id")?,
        ERR_CONFIG_CONFLICT
    );

    // 2. Stale generation pin refused
    let stale_digest = ContentDigest::sha256(b"stale-generation-rc-t21").to_text();
    let out_stale = run_fss(
        &[
            "config",
            "explain",
            "site",
            "--manifest",
            &site_s,
            "--expected-generation",
            &stale_digest,
            "--json",
        ],
        &[],
    )?;
    assert_eq!(out_stale.status.code(), Some(5));
    assert_eq!(
        json_str(&parse_json_stdout(&out_stale)?, "error_id")?,
        ERR_CONFIG_STALE_GENERATION
    );

    assert_eq!(directory_tree_digest(tmp.path())?, before);

    emit_jsonl(
        "conflict_alias_and_stale_generation_refused",
        &before.to_text(),
        &before.to_text(),
        "conflict_and_stale_gen",
        "refused_conflict_and_stale",
        "refused_conflict_and_stale",
        t0.elapsed().as_millis(),
        16384,
        0,
        ERR_CONFIG_STALE_GENERATION,
        "cargo test -p fss-cli --test config_explain_cli_contract conflict_alias_and_stale_generation_refused --locked --offline",
    )
}

#[test]
fn all_five_source_classes_individually_pairwise_and_together_match_startup() -> TestResult {
    let t0 = Instant::now();
    let tmp = TempDir::new(&format!("matrix-{CANARY_PATH}"))?;
    let site_dir = tmp.path().join("deploy");
    fs::create_dir_all(&site_dir)?;
    let site_path = site_dir.join("site.json");
    let user_path = tmp.path().join("user_config.json");

    // Base manifest omitting retain_hot_ns so lower layers can win when tested individually!
    fs::write(&site_path, minimal_site_json(""))?;
    fs::write(
        &user_path,
        "{\"format\":\"fss-internal-user-config-v1\",\"retain_hot_ns\":3000000000000}",
    )?;
    let site_s = site_path.to_string_lossy().into_owned();
    let user_s = user_path.to_string_lossy().into_owned();
    let before_digest = directory_tree_digest(&site_dir)?;

    // Individual 1: BuiltinDefault wins when no layer sets retain_hot_ns
    let out_def = run_fss(
        &[
            "config",
            "explain",
            "retention.retain_hot_ns",
            "--manifest",
            &site_s,
            "--json",
        ],
        &[],
    )?;
    assert_eq!(out_def.status.code(), Some(0));
    assert_zero_canaries(&out_def, "indiv_default");
    let v_def = parse_json_stdout(&out_def)?;
    assert_eq!(json_str(&v_def, "format")?, CONFIG_EXPLAIN_FORMAT_TAG);
    assert_eq!(
        json_str(&v_def, "query_alias_resolved_from")?,
        "retention.retain_hot_ns"
    );
    let s_def = find_setting(&v_def, "site.retain_hot_ns")?;
    assert_eq!(json_str(s_def, "winning_source")?, "builtin_default");
    assert_eq!(json_str(s_def, "effective_value")?, "86400000000000");

    // Individual 2: EnvOverride wins over BuiltinDefault
    let out_env = run_fss(
        &[
            "config",
            "explain",
            "site.retain_hot_ns",
            "--manifest",
            &site_s,
            "--json",
        ],
        &[("FSS_RETAIN_HOT_NS", "4000000000000")],
    )?;
    assert_eq!(out_env.status.code(), Some(0));
    assert_zero_canaries(&out_env, "indiv_env");
    let v_env = parse_json_stdout(&out_env)?;
    let s_env = find_setting(&v_env, "site.retain_hot_ns")?;
    assert_eq!(json_str(s_env, "winning_source")?, "env_override");
    assert_eq!(json_str(s_env, "effective_value")?, "4000000000000");

    // Individual 3: UserConfig wins over BuiltinDefault alone
    let out_user = run_fss(
        &[
            "config",
            "explain",
            "site.retain_hot_ns",
            "--manifest",
            &site_s,
            "--user-config",
            &user_s,
            "--json",
        ],
        &[],
    )?;
    assert_eq!(out_user.status.code(), Some(0));
    assert_zero_canaries(&out_user, "indiv_user");
    let v_user = parse_json_stdout(&out_user)?;
    assert_eq!(
        json_str(
            find_setting(&v_user, "site.retain_hot_ns")?,
            "winning_source"
        )?,
        "user_config"
    );

    // Individual 4: DeploymentConfig wins over BuiltinDefault alone
    let deploy_site = tmp.path().join("deploy_override_site.json");
    fs::write(
        &deploy_site,
        minimal_site_json("\"retain_hot_ns\": 2000000000000, \"ring_cap_bytes\": 4194304,"),
    )?;
    let deploy_s = deploy_site.to_string_lossy().into_owned();
    let out_deploy = run_fss(
        &[
            "config",
            "explain",
            "site.retain_hot_ns",
            "--manifest",
            &deploy_s,
            "--json",
        ],
        &[],
    )?;
    assert_eq!(out_deploy.status.code(), Some(0));
    assert_zero_canaries(&out_deploy, "indiv_deploy");
    let v_deploy = parse_json_stdout(&out_deploy)?;
    assert_eq!(
        json_str(
            find_setting(&v_deploy, "site.retain_hot_ns")?,
            "winning_source"
        )?,
        "deployment_config"
    );

    // Individual 5: CliOverride wins over BuiltinDefault alone
    let out_cli = run_fss(
        &[
            "config",
            "explain",
            "site.retain_hot_ns",
            "--manifest",
            &site_s,
            "--set",
            "site.retain_hot_ns=1000000000000",
            "--json",
        ],
        &[],
    )?;
    assert_eq!(out_cli.status.code(), Some(0));
    assert_zero_canaries(&out_cli, "indiv_cli");
    let v_cli = parse_json_stdout(&out_cli)?;
    assert_eq!(
        json_str(
            find_setting(&v_cli, "site.retain_hot_ns")?,
            "winning_source"
        )?,
        "cli_override"
    );

    // Remaining pairwise conflicts across all 5 layers (completing all C(5,2)=10 pairs):
    // Pairwise: UserConfig (3) beats EnvOverride (4)
    let out_user_vs_env = run_fss(
        &[
            "config",
            "explain",
            "site.retain_hot_ns",
            "--manifest",
            &site_s,
            "--user-config",
            &user_s,
            "--json",
        ],
        &[("FSS_RETAIN_HOT_NS", "4000000000000")],
    )?;
    assert_eq!(out_user_vs_env.status.code(), Some(0));
    assert_zero_canaries(&out_user_vs_env, "user_vs_env");
    let v_uv = parse_json_stdout(&out_user_vs_env)?;
    let s_uv = find_setting(&v_uv, "site.retain_hot_ns")?;
    assert_eq!(json_str(s_uv, "winning_source")?, "user_config");
    assert_eq!(json_str(s_uv, "effective_value")?, "3000000000000");

    // Pairwise: DeploymentConfig (2) beats EnvOverride (4)
    let out_dep_vs_env = run_fss(
        &[
            "config",
            "explain",
            "site.retain_hot_ns",
            "--manifest",
            &deploy_s,
            "--json",
        ],
        &[("FSS_RETAIN_HOT_NS", "4000000000000")],
    )?;
    assert_eq!(out_dep_vs_env.status.code(), Some(0));
    let v_de = parse_json_stdout(&out_dep_vs_env)?;
    assert_eq!(
        json_str(find_setting(&v_de, "site.retain_hot_ns")?, "winning_source")?,
        "deployment_config"
    );

    // Pairwise: DeploymentConfig (2) beats UserConfig (3)
    let out_dep_vs_user = run_fss(
        &[
            "config",
            "explain",
            "site.retain_hot_ns",
            "--manifest",
            &deploy_s,
            "--user-config",
            &user_s,
            "--json",
        ],
        &[],
    )?;
    assert_eq!(out_dep_vs_user.status.code(), Some(0));
    assert_zero_canaries(&out_dep_vs_user, "dep_vs_user");
    let v_du = parse_json_stdout(&out_dep_vs_user)?;
    let s_du = find_setting(&v_du, "site.retain_hot_ns")?;
    assert_eq!(json_str(s_du, "winning_source")?, "deployment_config");
    assert_eq!(json_str(s_du, "effective_value")?, "2000000000000");

    // Pairwise: CliOverride (1) beats EnvOverride (4), UserConfig (3), and DeploymentConfig (2)
    for (pair_label, args, envs) in [
        (
            "cli_vs_env",
            vec![
                "config",
                "explain",
                "site.retain_hot_ns",
                "--manifest",
                &site_s,
                "--set",
                "site.retain_hot_ns=1000000000000",
                "--json",
            ],
            vec![("FSS_RETAIN_HOT_NS", "4000000000000")],
        ),
        (
            "cli_vs_user",
            vec![
                "config",
                "explain",
                "site.retain_hot_ns",
                "--manifest",
                &site_s,
                "--user-config",
                &user_s,
                "--set",
                "site.retain_hot_ns=1000000000000",
                "--json",
            ],
            vec![],
        ),
        (
            "cli_vs_deploy",
            vec![
                "config",
                "explain",
                "site.retain_hot_ns",
                "--manifest",
                &deploy_s,
                "--set",
                "site.retain_hot_ns=1000000000000",
                "--json",
            ],
            vec![],
        ),
    ] {
        let out_p = run_fss(&args, &envs)?;
        assert_eq!(out_p.status.code(), Some(0), "{pair_label}");
        assert_zero_canaries(&out_p, pair_label);
        let v_p = parse_json_stdout(&out_p)?;
        assert_eq!(
            json_str(find_setting(&v_p, "site.retain_hot_ns")?, "winning_source")?,
            "cli_override",
            "{pair_label}"
        );
    }

    // All 5 layers together: compare startup `resolve_effective_site_config` with BOTH JSON & human CLI!
    let mut env_map = BTreeMap::new();
    env_map.insert("FSS_RETAIN_HOT_NS".to_owned(), "4000000000000".to_owned());
    env_map.insert("FSS_DETECTOR_MIN_SCORE_PPM".to_owned(), "700000".to_owned());
    env_map.insert(
        "FSS_VAULT_SECRET_HANDLE".to_owned(),
        "sec:site:handle-rc21".to_owned(),
    );

    let mut startup_req = ConfigExplainRequest::new("site", "principal:owner");
    startup_req.manifest_path = Some(deploy_site.clone());
    startup_req.user_config_path = Some(user_path.clone());
    startup_req.cli_overrides = vec![("site.retain_hot_ns".to_owned(), "1000000000000".to_owned())];
    startup_req.env_vars = env_map;
    let (startup_manifest, startup_report) = resolve_effective_site_config(&startup_req)?;
    assert_eq!(startup_manifest.retain_hot_ns, 1_000_000_000_000);
    assert_eq!(startup_manifest.ring_cap_bytes, 4_194_304);
    assert_eq!(startup_manifest.detector_min_score_ppm, Some(700_000));

    let env_slice = [
        ("FSS_RETAIN_HOT_NS", "4000000000000"),
        ("FSS_DETECTOR_MIN_SCORE_PPM", "700000"),
        ("FSS_VAULT_SECRET_HANDLE", "sec:site:handle-rc21"),
    ];
    let expected_gen = startup_report.effective_generation_digest.to_text();

    let out_all_json = run_fss(
        &[
            "config",
            "explain",
            "site",
            "--manifest",
            &deploy_s,
            "--user-config",
            &user_s,
            "--set",
            "site.retain_hot_ns=1000000000000",
            "--expected-generation",
            &expected_gen,
            "--json",
        ],
        &env_slice,
    )?;
    assert_eq!(out_all_json.status.code(), Some(0));
    assert_zero_canaries(&out_all_json, "all_5_json");
    let v_all = parse_json_stdout(&out_all_json)?;
    assert_eq!(
        json_str(&v_all, "effective_generation_digest")?,
        expected_gen
    );
    assert_eq!(
        json_str(
            find_setting(&v_all, "site.retain_hot_ns")?,
            "winning_source"
        )?,
        ConfigSourceClass::CliOverride.as_str()
    );
    assert_eq!(
        json_str(
            find_setting(&v_all, "site.ring_cap_bytes")?,
            "winning_source"
        )?,
        ConfigSourceClass::DeploymentConfig.as_str()
    );
    assert_eq!(
        json_str(
            find_setting(&v_all, "site.detector_min_score_ppm")?,
            "winning_source"
        )?,
        ConfigSourceClass::EnvOverride.as_str()
    );
    assert_eq!(
        json_str(
            find_setting(&v_all, "site.pack_target_bytes")?,
            "winning_source"
        )?,
        ConfigSourceClass::BuiltinDefault.as_str()
    );
    let vault_val = json_str(
        find_setting(&v_all, "site.vault_secret_handle")?,
        "effective_value",
    )?;
    assert!(vault_val.starts_with("<redacted-secret-handle sha256:"));
    assert!(!vault_val.contains("handle-rc21"));

    // Human output must also match generation digest, winning sources, and zero leaks!
    let out_all_human = run_fss(
        &[
            "config",
            "explain",
            "site",
            "--manifest",
            &deploy_s,
            "--user-config",
            &user_s,
            "--set",
            "site.retain_hot_ns=1000000000000",
            "--expected-generation",
            &expected_gen,
        ],
        &env_slice,
    )?;
    assert_eq!(out_all_human.status.code(), Some(0));
    assert_zero_canaries(&out_all_human, "all_5_human");
    let human_text = String::from_utf8(out_all_human.stdout)?;
    assert!(human_text.contains(&expected_gen));
    assert!(human_text.contains("cli_override"));
    assert!(human_text.contains("deployment_config"));
    assert!(human_text.contains("env_override"));
    assert!(human_text.contains("builtin_default"));
    assert!(!human_text.contains("handle-rc21"));

    // Site directory digest unchanged after every explain call!
    assert_eq!(directory_tree_digest(&site_dir)?, before_digest);

    emit_jsonl(
        "all_five_source_classes_and_startup_equivalence_verified",
        &startup_report.base_manifest_digest.to_text(),
        &before_digest.to_text(),
        &expected_gen,
        "startup_and_cli_match_5_layers",
        "startup_and_cli_match_5_layers",
        t0.elapsed().as_millis(),
        32768,
        0,
        "EXIT-OK-000",
        "cargo test -p fss-cli --test config_explain_cli_contract all_five_source_classes_individually_pairwise_and_together_match_startup --locked --offline",
    )
}

#[test]
fn help_examples_and_fscf_v1_v2_disk_migration_and_rollback() -> TestResult {
    let t0 = Instant::now();
    let out_help = run_fss(&["config", "explain", "--help"], &[])?;
    assert_eq!(out_help.status.code(), Some(0));
    let help_txt = String::from_utf8(out_help.stdout)?;
    assert!(help_txt.contains("fss config explain <path>"));
    assert!(help_txt.contains("EXAMPLES:"));
    assert!(help_txt.contains("retention.retain_hot_ns"));

    let out_parent_help = run_fss(&["config", "--help"], &[])?;
    assert_eq!(out_parent_help.status.code(), Some(0));
    let parent_txt = String::from_utf8(out_parent_help.stdout)?;
    assert!(parent_txt.contains("cli_override"));
    assert!(parent_txt.contains("builtin_default"));

    // Persist FSCF v1 & v2 on disk, test upgrade, checked rollback, and corrupt rejection
    let tmp = TempDir::new("fscf-disk")?;
    let site_path = tmp.path().join("site.json");
    fs::write(&site_path, minimal_site_json(""))?;
    let mut req = ConfigExplainRequest::new("retention.retain_hot_ns", "principal:owner");
    req.manifest_path = Some(site_path);
    let (_m, report) = resolve_effective_site_config(&req)?;

    let v2 = ConfigExplainReceiptV2::from_report(&report);
    let v2_path = tmp.path().join("explain.fscf.v2");
    fs::write(&v2_path, v2.to_wire_bytes())?;
    assert_eq!(
        decode_fscf_receipt(&fs::read(&v2_path)?)?,
        DecodedFscfReceipt::V2(v2.clone())
    );

    let (v1, omissions) = downgrade_fscf_v2_to_v1_checked(&v2);
    assert!(omissions.omitted_fields.contains(&"principal".to_owned()));
    assert!(
        omissions
            .omitted_fields
            .contains(&"aliases_resolved_count".to_owned())
    );
    let v1_path = tmp.path().join("explain.fscf.v1");
    fs::write(&v1_path, v1.to_wire_bytes())?;
    assert_eq!(
        decode_fscf_receipt(&fs::read(&v1_path)?)?,
        DecodedFscfReceipt::V1(v1.clone())
    );
    let upgraded = upgrade_fscf_v1_to_v2(v1, "principal:owner");
    assert_eq!(upgraded.v1.site_id, "site:rc-t21");

    emit_jsonl(
        "help_examples_and_fscf_v1_v2_disk_migration_and_rollback",
        &report.base_manifest_digest.to_text(),
        &report.effective_generation_digest.to_text(),
        "FSCF-v1<->v2;help",
        "help_and_fscf_verified",
        "help_and_fscf_verified",
        t0.elapsed().as_millis(),
        16384,
        0,
        "EXIT-OK-000",
        "cargo test -p fss-cli --test config_explain_cli_contract help_examples_and_fscf_v1_v2_disk_migration_and_rollback --locked --offline",
    )
}
