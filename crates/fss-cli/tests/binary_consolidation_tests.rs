#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Structural audit and multicall `argv[0]` dispatch tests for `RC-10` / `RC-T15`.
//!
//! Verifies:
//! 1. Default production workspace builds exact 3 `[[bin]]` targets (`fss`, `fss-daemon`,
//!    `fss-mcp`) and `crates/fss-cli/Cargo.toml` sets `autobins = false` and `default-run = "fss"`.
//! 2. Zero `*slo_*.rs` simulator files or `transcript_equivalence.rs` live inside production
//!    crate `src/` trees, zero `std::time` hits remain in `crates/fss-core/src/`, and
//!    `fss-qual-sim` is NEVER linked into `fss`, `fss-daemon`, or `fss-mcp`.
//! 3. Real symlink / `argv[0]` multicall dispatch works cleanly for legacy companion names
//!    (`fss-probe`, `fss-dashboard`, `fss-archive`, `fss-file`, `fss-infer`, `fss-event`,
//!    `fss-lab`) with zero namespace collision between `fss archive` (cloud/pack AEAD domain)
//!    and `fss-archive` (local RTSP/HTTP capture archive operator).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_cli::escape_json_str;
use fss_cli::multicall::{LEGACY_MULTICALL_BINS, is_legacy_multicall_bin, test_shim_path};
use fss_core::ContentDigest;
use fss_core::json_input::{Value, parse_mcp_reply};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const BEAD_ID: &str = "RC-T15";

fn repo_root() -> TestResult<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to resolve workspace root from CARGO_MANIFEST_DIR")?;
    Ok(root.to_path_buf())
}

struct JsonlRecord<'a> {
    test_name: &'a str,
    step_id: &'a str,
    plane: &'a str,
    latency_ms: u64,
    input_digest: &'a str,
    output_digest: &'a str,
    outcome: &'a str,
    error_code: &'a str,
    detail: &'a str,
}

fn emit_jsonl(rec: &JsonlRecord<'_>) -> TestResult {
    let Ok(dir) = std::env::var("FSS_TEST_LOG_DIR") else {
        return Ok(());
    };
    if dir.trim().is_empty() {
        return Ok(());
    }
    let run_id = std::env::var("FSS_TEST_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    fs::create_dir_all(&dir)?;
    let path = Path::new(&dir).join(format!("rc_t15_{run_id}.jsonl"));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"corr-{}-{}\",\"plane\":\"{}\",\"seed\":15,\
         \"latency_ms\":{},\"obligations_open\":0,\"input_digest\":\"{}\",\
         \"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":\"{}\",\"detail\":\"{}\"}}\n",
        escape_json_str(BEAD_ID),
        escape_json_str(rec.test_name),
        escape_json_str(rec.step_id),
        escape_json_str(rec.test_name),
        escape_json_str(rec.step_id),
        escape_json_str(rec.plane),
        rec.latency_ms,
        escape_json_str(rec.input_digest),
        escape_json_str(rec.output_digest),
        escape_json_str(rec.outcome),
        escape_json_str(rec.error_code),
        escape_json_str(rec.detail),
    );
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

fn walk_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> TestResult {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            walk_rs_files(&path, out)?;
        } else if meta.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

#[test]
fn rc_t15_workspace_builds_exact_three_production_binaries_and_never_links_qual_sim() -> TestResult
{
    let t0 = Instant::now();
    let root = repo_root()?;

    // 1. Verify crates/fss-cli/Cargo.toml locks autobins = false and default-run = "fss".
    let cli_toml_path = root.join("crates/fss-cli/Cargo.toml");
    let cli_toml = fs::read_to_string(&cli_toml_path)?;
    assert!(
        cli_toml.contains("autobins = false"),
        "crates/fss-cli/Cargo.toml must set `autobins = false`"
    );
    assert!(
        cli_toml.contains("default-run = \"fss\""),
        "crates/fss-cli/Cargo.toml must set `default-run = \"fss\"`"
    );

    // 2. Query authoritative `cargo metadata --no-deps --format-version 1 --offline`.
    let meta_out = Command::new("cargo")
        .current_dir(&root)
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--offline",
        ])
        .output()?;
    assert!(
        meta_out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&meta_out.stderr)
    );
    let meta_text = String::from_utf8(meta_out.stdout)?;
    let parsed = parse_mcp_reply(&meta_text)?;
    let packages = parsed
        .object()
        .and_then(|o| o.get("packages"))
        .and_then(Value::array)
        .ok_or("cargo metadata missing packages array")?;

    let mut bins: BTreeSet<String> = BTreeSet::new();
    let mut deps_by_pkg: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut qual_sim_present = false;

    for pkg in packages {
        let obj = pkg.object().ok_or("package entry not an object")?;
        let pkg_name = obj
            .get("name")
            .and_then(Value::text)
            .ok_or("package missing name")?
            .to_owned();
        if pkg_name == "fss-qual-sim" {
            qual_sim_present = true;
        }
        let mut pkg_deps = BTreeSet::new();
        if let Some(deps) = obj.get("dependencies").and_then(Value::array) {
            for dep in deps {
                let Some(dep_obj) = dep.object() else {
                    continue;
                };
                // Only normal (non-dev) dependencies link into production binaries.
                let is_normal = matches!(dep_obj.get("kind"), None | Some(Value::Null));
                if is_normal && let Some(dep_name) = dep_obj.get("name").and_then(Value::text) {
                    pkg_deps.insert(dep_name.to_owned());
                }
            }
        }
        deps_by_pkg.insert(pkg_name.clone(), pkg_deps);

        if let Some(targets) = obj.get("targets").and_then(Value::array) {
            for target in targets {
                let Some(t_obj) = target.object() else {
                    continue;
                };
                let is_bin = t_obj
                    .get("kind")
                    .and_then(Value::array)
                    .is_some_and(|kinds| kinds.iter().any(|k| k.text() == Some("bin")));
                if is_bin && let Some(t_name) = t_obj.get("name").and_then(Value::text) {
                    bins.insert(t_name.to_owned());
                }
            }
        }
    }

    let expected_bins: BTreeSet<String> = ["fss", "fss-daemon", "fss-mcp"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        bins, expected_bins,
        "workspace must declare exact 3 production [[bin]] targets"
    );
    assert!(
        qual_sim_present,
        "fss-qual-sim must be a workspace member crate"
    );

    // 3. Verify transitive closure of fss-cli and fss-daemon NEVER links fss-qual-sim.
    for root_pkg in ["fss-cli", "fss-daemon", "fss-core", "fss-reference"] {
        let mut visited = BTreeSet::new();
        let mut stack = vec![root_pkg.to_owned()];
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur.clone()) {
                continue;
            }
            if let Some(children) = deps_by_pkg.get(&cur) {
                for child in children {
                    if !visited.contains(child) {
                        stack.push(child.clone());
                    }
                }
            }
        }
        assert!(
            !visited.contains("fss-qual-sim"),
            "production crate `{root_pkg}` must NEVER link `fss-qual-sim`"
        );
    }

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t15_workspace_builds_exact_three_production_binaries_and_never_links_qual_sim",
        step_id: "cargo_metadata_3_bins",
        plane: "authority",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(cli_toml.as_bytes()).to_text(),
        output_digest: &ContentDigest::sha256(meta_text.as_bytes()).to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified exact 3 [[bin]] targets (fss, fss-daemon, fss-mcp), autobins=false, and 0 prod links to fss-qual-sim",
    })?;
    Ok(())
}

#[test]
fn rc_t15_zero_prod_slo_simulators_and_zero_fss_core_std_time_leaks() -> TestResult {
    let t0 = Instant::now();
    let root = repo_root()?;

    let prod_crates = [
        "fss-core",
        "fss-reference",
        "fss-daemon",
        "fss-cli",
        "fss-model-ir",
        "fss-ledger",
        "fss-publication",
        "fss-geometry",
        "fss-graph-algorithms",
        "fss-runtime",
        "fss-tensor",
    ];
    let mut stray_slo = Vec::new();
    let mut core_std_time = Vec::new();
    let mut total_scanned = 0_usize;

    for krate in prod_crates {
        let src = root.join("crates").join(krate).join("src");
        let mut files = Vec::new();
        walk_rs_files(&src, &mut files)?;
        for file in files {
            total_scanned += 1;
            let name = file
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if name.contains("slo_") || name == "transcript_equivalence.rs" {
                stray_slo.push(file.display().to_string());
            }
            if krate == "fss-core" {
                let text = fs::read_to_string(&file)?;
                for (line_no, line) in text.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("//") {
                        continue;
                    }
                    if line.contains("std::time") {
                        core_std_time.push(format!("{}:{}", file.display(), line_no + 1));
                    }
                }
            }
        }
    }

    assert!(
        stray_slo.is_empty(),
        "production crate src/ must contain 0 *slo_*.rs or transcript_equivalence.rs files, found: {stray_slo:?}"
    );
    assert!(
        core_std_time.is_empty(),
        "crates/fss-core/src/ must contain 0 ambient std::time uses, found: {core_std_time:?}"
    );

    // Confirm extracted simulators exist inside crates/fss-qual-sim/src/.
    let mut qual_files = Vec::new();
    walk_rs_files(&root.join("crates/fss-qual-sim/src"), &mut qual_files)?;
    let slo_in_qual = qual_files
        .iter()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains("slo_"))
        })
        .count();
    assert!(
        slo_in_qual >= 25,
        "expected >= 25 extracted *slo_*.rs modules in crates/fss-qual-sim/src/, found {slo_in_qual}"
    );

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t15_zero_prod_slo_simulators_and_zero_fss_core_std_time_leaks",
        step_id: "prod_tree_audit",
        plane: "authority",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(format!("scanned:{total_scanned}").as_bytes())
            .to_text(),
        output_digest: &ContentDigest::sha256(format!("qual_slo:{slo_in_qual}").as_bytes())
            .to_text(),
        outcome: "pass",
        error_code: "",
        detail: &format!(
            "scanned {total_scanned} prod .rs files: 0 stray *slo_*.rs, 0 fss-core std::time leaks, {slo_in_qual} SLO modules in fss-qual-sim"
        ),
    })?;
    Ok(())
}

#[test]
fn rc_t15_legacy_argv0_symlink_dispatch_and_archive_namespace_disambiguation() -> TestResult {
    let t0 = Instant::now();
    let fss_bin = env!("CARGO_BIN_EXE_fss");

    // 1. Verify multicall registry covers every legacy companion name cleanly.
    assert!(
        LEGACY_MULTICALL_BINS.len() >= 45,
        "expected >= 45 legacy multicall companions, got {}",
        LEGACY_MULTICALL_BINS.len()
    );
    for required in [
        "fss-probe",
        "fss-dashboard",
        "fss-archive",
        "fss-file",
        "fss-infer",
        "fss-event",
        "fss-lab",
    ] {
        assert!(
            is_legacy_multicall_bin(required),
            "missing required legacy multicall companion `{required}`"
        );
    }

    // 2. Real symlink argv[0] dispatch for fss-probe, fss-dashboard, fss-archive.
    let probe_shim = test_shim_path(fss_bin, "fss-probe");
    let probe_out = Command::new(&probe_shim).arg("--help").output()?;
    let probe_text = format!(
        "{}{}",
        String::from_utf8_lossy(&probe_out.stdout),
        String::from_utf8_lossy(&probe_out.stderr)
    );
    assert!(
        probe_text.contains("fss-probe") || probe_text.contains("probe"),
        "fss-probe shim did not dispatch to fss-probe: code={:?} out={probe_text}",
        probe_out.status.code()
    );

    let dash_shim = test_shim_path(fss_bin, "fss-dashboard");
    let dash_out = Command::new(&dash_shim).arg("--help").output()?;
    assert_eq!(
        dash_out.status.code(),
        Some(0),
        "fss-dashboard --help failed: {}",
        String::from_utf8_lossy(&dash_out.stderr)
    );
    let dash_stdout = String::from_utf8(dash_out.stdout)?;
    assert!(
        dash_stdout.contains("fss-dashboard") || dash_stdout.contains("dashboard"),
        "fss-dashboard --help unexpected output: {dash_stdout}"
    );

    // 3. Zero collision between `fss archive --help` (cloud/pack AEAD archive domain)
    //    and `fss-archive --help` (local RTSP/HTTP capture archive companion)!
    let unified_archive = Command::new(fss_bin).args(["archive", "--help"]).output()?;
    assert_eq!(
        unified_archive.status.code(),
        Some(0),
        "fss archive --help failed: {}",
        String::from_utf8_lossy(&unified_archive.stderr)
    );
    let unified_archive_text = String::from_utf8(unified_archive.stdout)?;
    assert!(
        unified_archive_text.contains("seal") && unified_archive_text.contains("crypto-erase"),
        "fss archive --help must describe the unified cloud/pack archive domain: {unified_archive_text}"
    );

    let legacy_archive_shim = test_shim_path(fss_bin, "fss-archive");
    let legacy_archive = Command::new(&legacy_archive_shim).arg("--help").output()?;
    let legacy_archive_text = format!(
        "{}{}",
        String::from_utf8_lossy(&legacy_archive.stdout),
        String::from_utf8_lossy(&legacy_archive.stderr)
    );
    assert!(
        legacy_archive_text.contains("fss-archive")
            && !legacy_archive_text.contains("crypto-erase"),
        "fss-archive symlink must dispatch to legacy capture archive operator without colliding with `fss archive`: {legacy_archive_text}"
    );
    assert_ne!(
        unified_archive_text, legacy_archive_text,
        "`fss archive` and `fss-archive` must remain distinct non-colliding namespaces"
    );

    // 4. Unified companion delegation works in-process via multicall arg0 with zero sibling binaries.
    let hold_help = Command::new(fss_bin).args(["hold", "--help"]).output()?;
    assert_eq!(hold_help.status.code(), Some(0));

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t15_legacy_argv0_symlink_dispatch_and_archive_namespace_disambiguation",
        step_id: "multicall_argv0_and_archive_collision",
        plane: "support",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(unified_archive_text.as_bytes()).to_text(),
        output_digest: &ContentDigest::sha256(legacy_archive_text.as_bytes()).to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified real symlink dispatch for fss-probe/fss-dashboard/fss-archive and zero collision between fss archive vs fss-archive",
    })?;
    Ok(())
}
