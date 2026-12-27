#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T12` (`fss-rc-bridge-epic-tzu2o.22`) / `RC-21` (`fss-rc-bridge-epic-tzu2o.9`):
//! Compiler-enforced type-level visibility proof (`INV-017`, `FORMAL-009`) proving that
//! downstream consumers CANNOT construct `MaskedFrameView` directly, CANNOT read raw pixel
//! fields/buffers out of `SealedRawFrame`, and CANNOT pass an unmasked `SealedRawFrame` into
//! downstream Stage-1 optical health or observer `EgressMediaGate` boundaries.
//!
//! Includes a mandatory positive compile-pass control using the exact same `rustc` command line
//! so negative cases prove genuine type/visibility enforcement (never broken search paths).

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::ContentDigest;
use fss_daemon::escape_json;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct JsonlLogger {
    path: PathBuf,
}

impl JsonlLogger {
    fn open(test_name: &str) -> TestResult<Self> {
        let dir = std::env::var_os("FSS_TEST_LOG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("fss-rct12-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("rc_t12_{test_name}_{}.jsonl", std::process::id()));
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
            Some(code) => format!("\"{}\"", escape_json(code)),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"fss-rc-bridge-epic-tzu2o.22\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"{}\",\"plane\":\"{}\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}\n",
            escape_json(test_name),
            escape_json(step_id),
            escape_json(correlation_id),
            escape_json(plane),
            escape_json(&input_digest),
            escape_json(&output_digest),
            escape_json(outcome),
            escape_json(detail),
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }
}

struct RustcDeps {
    dep_dirs: Vec<PathBuf>,
    fss_reference_rlib: PathBuf,
    fss_core_rlib: PathBuf,
}

fn newest_crate_artifact_in(dir: &Path, prefix: &str) -> Option<(SystemTime, PathBuf)> {
    let entries = fs::read_dir(dir).ok()?;
    let mut best_rmeta: Option<(SystemTime, PathBuf)> = None;
    let mut best_rlib: Option<(SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with(prefix) {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(UNIX_EPOCH);
        if name.ends_with(".rmeta") && best_rmeta.as_ref().is_none_or(|(t, _)| mtime > *t) {
            best_rmeta = Some((mtime, path));
        } else if name.ends_with(".rlib") && best_rlib.as_ref().is_none_or(|(t, _)| mtime > *t) {
            best_rlib = Some((mtime, path));
        }
    }
    best_rmeta.or(best_rlib)
}

fn discover_rustc_deps() -> TestResult<RustcDeps> {
    let exe = std::env::current_exe()?;
    let mut dep_dirs = Vec::new();
    let mut best_ref: Option<(SystemTime, PathBuf)> = None;
    let mut best_core: Option<(SystemTime, PathBuf)> = None;

    // Locate the profile directory (either `<target>/<profile>/deps` or `<target>/<profile>/build`).
    let mut profile_dir: Option<PathBuf> = None;
    for anc in exe.ancestors() {
        if anc.file_name().and_then(|n| n.to_str()) == Some("build")
            && let Some(parent) = anc.parent()
        {
            profile_dir = Some(parent.to_path_buf());
            break;
        }
        if anc.file_name().and_then(|n| n.to_str()) == Some("deps")
            && let Some(parent) = anc.parent()
        {
            profile_dir = Some(parent.to_path_buf());
            break;
        }
    }
    let profile_dir =
        profile_dir.ok_or("could not locate Cargo profile directory from current_exe")?;

    // Classic `deps/` directory if present.
    let classic_deps = profile_dir.join("deps");
    if classic_deps.is_dir() {
        if let Some(cand) = newest_crate_artifact_in(&classic_deps, "libfss_reference-")
            && best_ref.as_ref().is_none_or(|(t, _)| cand.0 > *t)
        {
            best_ref = Some(cand);
        }
        if let Some(cand) = newest_crate_artifact_in(&classic_deps, "libfss_core-")
            && best_core.as_ref().is_none_or(|(t, _)| cand.0 > *t)
        {
            best_core = Some(cand);
        }
        dep_dirs.push(classic_deps);
    }

    // Fine-grained Cargo `build/<crate>/<hash>/out` layout.
    let build_root = profile_dir.join("build");
    if build_root.is_dir() {
        for crate_dir in fs::read_dir(&build_root)?.flatten() {
            let crate_path = crate_dir.path();
            if !crate_path.is_dir() {
                continue;
            }
            let Ok(hashes) = fs::read_dir(&crate_path) else {
                continue;
            };
            for hash_dir in hashes.flatten() {
                let out_dir = hash_dir.path().join("out");
                if !out_dir.is_dir() {
                    continue;
                }
                if let Some(cand) = newest_crate_artifact_in(&out_dir, "libfss_reference-")
                    && best_ref.as_ref().is_none_or(|(t, _)| cand.0 > *t)
                {
                    best_ref = Some(cand);
                }
                if let Some(cand) = newest_crate_artifact_in(&out_dir, "libfss_core-")
                    && best_core.as_ref().is_none_or(|(t, _)| cand.0 > *t)
                {
                    best_core = Some(cand);
                }
                dep_dirs.push(out_dir);
            }
        }
    }

    let (_, fss_reference_rlib) =
        best_ref.ok_or("libfss_reference-*.rlib not found in Cargo target artifacts")?;
    let (_, fss_core_rlib) =
        best_core.ok_or("libfss_core-*.rlib not found in Cargo target artifacts")?;
    Ok(RustcDeps {
        dep_dirs,
        fss_reference_rlib,
        fss_core_rlib,
    })
}

fn compile_snippet(deps: &RustcDeps, name: &str, source: &str) -> TestResult<(bool, String)> {
    let scratch = std::env::temp_dir().join(format!("fss-rct12-cf-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    fs::create_dir_all(&scratch)?;
    let src_path = scratch.join(format!("{name}.rs"));
    let out_path = scratch.join(format!("lib{name}.rmeta"));
    fs::write(&src_path, source)?;

    let mut cmd = Command::new(std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned()));
    cmd.arg("--edition=2024")
        .arg("--crate-type=lib")
        .arg("--emit=metadata")
        .arg("--out-dir")
        .arg(&scratch)
        .arg("--extern")
        .arg(format!(
            "fss_reference={}",
            deps.fss_reference_rlib.display()
        ))
        .arg("--extern")
        .arg(format!("fss_core={}", deps.fss_core_rlib.display()));
    for dir in &deps.dep_dirs {
        cmd.arg("-L").arg(format!("dependency={}", dir.display()));
    }
    cmd.arg(&src_path);

    let output = cmd.output()?;
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let _ = fs::remove_file(&out_path);
    let _ = fs::remove_dir_all(&scratch);
    Ok((output.status.success(), stderr))
}

#[test]
fn rc_t12_compile_time_visibility_proves_unmasked_bypass_is_unrepresentable() -> TestResult {
    let test_name = "compile_fail_visibility_proof";
    let logger = JsonlLogger::open(test_name)?;
    let deps = discover_rustc_deps()?;

    // Case 0 (MANDATORY positive control): valid sealed path MUST compile cleanly!
    let t0 = Instant::now();
    let valid_src = r#"
#![forbid(unsafe_code)]
use fss_core::{ContentDigest, SensorId};
use fss_reference::ingest::privacy_mask::{ColorimetrySpec, MaskBinding, MaskedFrameView, SealedRawFrame};
use std::sync::Arc;

pub fn valid_seal(raw: SealedRawFrame) -> Option<Arc<MaskedFrameView>> {
    let _ = (ColorimetrySpec::Bt709Limited, ContentDigest::sha256(b"x"), SensorId::parse("sensor:a"));
    raw.seal_through_privacy_mask(&MaskBinding::NoPolicy, 1).ok()
}
"#;
    let (ok, stderr) = compile_snippet(&deps, "positive_control", valid_src)?;
    if !ok {
        return Err(format!("positive control failed to compile:\n{stderr}").into());
    }
    logger.emit(
        test_name,
        "positive_control_valid_seal",
        "corr:rc-t12:cf:0",
        "authority",
        1200,
        t0.elapsed().as_millis() as u64,
        0,
        valid_src.as_bytes(),
        b"compiled_ok",
        "pass",
        None,
        "positive control compiled cleanly against live fss_reference rlib",
    )?;

    // Negative cases: EVERY attempt to bypass privacy masking MUST fail to compile with exact rustc error!
    let cases: [(&str, &str, &[&str]); 4] = [
        (
            "read_private_raw_pixels",
            r#"
#![forbid(unsafe_code)]
use fss_reference::ingest::privacy_mask::SealedRawFrame;
pub fn leak_raw(raw: &SealedRawFrame) -> usize {
    raw.pixels.len()
}
"#,
            &["E0616", "E0609"],
        ),
        (
            "direct_construct_masked_frame_view",
            r#"
#![forbid(unsafe_code)]
use fss_reference::ingest::privacy_mask::MaskedFrameView;
pub fn forge_view() -> MaskedFrameView {
    MaskedFrameView {
        luma: vec![255; 16],
    }
}
"#,
            &["E0451", "E0063", "due to private fields"],
        ),
        (
            "pass_sealed_raw_to_optical_health",
            r#"
#![forbid(unsafe_code)]
use fss_core::{CaptureInterval, ContentDigest, TimestampNs};
use fss_reference::ingest::privacy_mask::SealedRawFrame;
use fss_reference::ingest::sensor_health::{OpticalThresholds, screen_optical_quality_from_masked_view};
pub fn bypass_health(raw: &SealedRawFrame) {
    let cap = CaptureInterval::point(TimestampNs(1));
    let _ = screen_optical_quality_from_masked_view(
        raw,
        ContentDigest::sha256(b"g"),
        cap,
        OpticalThresholds::default(),
        || Ok(()),
    );
}
"#,
            &["E0308"],
        ),
        (
            "pass_sealed_raw_to_egress_media_gate",
            r#"
#![forbid(unsafe_code)]
use fss_reference::ingest::privacy_mask::{MaskBinding, MaskEpochGuard, SealedRawFrame};
use fss_reference::observer_net::{EgressCoverageGate, EgressFirewallPolicy, EgressMediaGate};
pub fn bypass_egress(raw: &SealedRawFrame, guard: &MaskEpochGuard, policy: &EgressFirewallPolicy) {
    let _ = EgressMediaGate::prepare_from_masked_view(
        raw,
        guard,
        EgressCoverageGate::Covered,
        &MaskBinding::NoPolicy,
        policy,
    );
}
"#,
            &["E0308"],
        ),
    ];

    for (idx, (case_name, src, expected_codes)) in cases.iter().enumerate() {
        let t = Instant::now();
        let (compiled, stderr) = compile_snippet(&deps, case_name, src)?;
        if compiled {
            return Err(format!(
                "SECURITY FAILURE: compile-fail case `{case_name}` unexpectedly COMPILED!"
            )
            .into());
        }
        let matched = expected_codes.iter().any(|code| stderr.contains(code));
        if !matched {
            return Err(format!(
                "case `{case_name}` failed for unexpected reason (expected one of {expected_codes:?}):\n{stderr}"
            )
            .into());
        }
        logger.emit(
            test_name,
            case_name,
            &format!("corr:rc-t12:cf:{}", idx + 1),
            "authority",
            1201 + idx as u64,
            t.elapsed().as_millis() as u64,
            0,
            src.as_bytes(),
            stderr.as_bytes(),
            "pass",
            None,
            &format!(
                "rustc rejected bypass `{case_name}` with expected error code in {expected_codes:?}"
            ),
        )?;
    }

    Ok(())
}
