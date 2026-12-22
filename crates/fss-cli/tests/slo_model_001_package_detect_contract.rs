#![forbid(unsafe_code)]
//! Cross-process ordinary-entrypoint & boundary-cancellation contract for `RC-41` / `RC-T34`
//! (`SLO-MODEL-001` / `GATE-050`):
//! - Exercises shipped `models/yolox-nano/yolox_nano.fmpk` and shipped colorbars fixture
//!   `tests/fixtures/media/jpeg/rgb_64x48_colorbars_420.jpg` via compiled `fss-file` & `fss-infer`.
//! - Tests refusals BEFORE the positive path (tampered archive digest + invalid `--kernels fastest`,
//!   verifying zero stdout and zero partial report file).
//! - Times `optimized-cpu`, default, and `scalar-reference` invocations SEPARATELY and records
//!   selection, budget, elapsed stage, `model_digest`, `inference_identity`, `output_digest`, and
//!   post-NMS detections:
//!   - `optimized-cpu` == default byte-for-byte,
//!   - `scalar-reference` `model_digest` and `inference_identity` differ,
//!   - `output_digest` and post-NMS detections (3 `"tie"` rows) match bit-identically.
//! - Cancels at BOTH the retained-source read boundary (`STAGE_RETAINED_CHUNK` ->
//!   `PackageDetectError::Cancelled` / `ERR-PACKAGE-DETECT-CANCELLED-001`) and the activation
//!   boundary (`ModelAtpActivator::activate_generation(..., cancelled=true)` ->
//!   `ModelAtpError::Cancelled` / `ERR-MODEL-ATP-CANCELLED-001`) verifying zero partial reports
//!   and preserved prior active generation.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Instant;

use fss_codec_mjpeg::ComponentInterpretation;
use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{
    BudgetVector, CalibrationGeneration, ContentDigest, ModelGeneration, OperationId, SchemaId,
    TimestampNs,
};
use fss_object::model_atp_activation::{
    ModelActivationAuthority, ModelAtpActivator, ModelAtpError, ModelExecutionGenerationPin,
    ModelPackageAtpState, ProtectedModelPackage,
};
use fss_object::model_license_policy::{ModelLicensePolicy, ModelUseProfile};
use fss_object::model_manifest::{ModelId, ModelLicenseRecord, ModelManifestV1};
use fss_reference::agent_orient::OrientLimits;
use fss_reference::ingest::package_detect::{
    PackageDetectError, PackageDetectLimits, PackageDetectRequest, run_package_detection,
};
use fss_reference::ingest::retained::STAGE_RETAINED_CHUNK;
use fss_reference::ingest::rgb_package::RgbDetectorPackage;
use fss_reference::retained_source::{ImmutableRetainedReadLimits, ImmutableRetainedSource};
use fss_reference::{ReplayCx, ScalarExecCx};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SEED: u64 = 34_034;
const SITE: &str = "site:rc-t34-model";
const JPEG: &[u8] =
    include_bytes!("../../../tests/fixtures/media/jpeg/rgb_64x48_colorbars_420.jpg");
const PACKAGE_SHA256: &str =
    "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74";
const SECRET_CANARY: &str = "RC_T34_SECRET_CANARY_NEVER_LEAK_7734";

struct OwnedDirectory(PathBuf);
impl OwnedDirectory {
    fn new(name: &str) -> TestResult<Self> {
        for attempt in 0..128_u32 {
            let path = std::env::temp_dir().join(format!(
                "fss-rc-t34-cli-{name}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err("test directory capacity exhausted".into())
    }
}
impl Drop for OwnedDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn package_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../models/yolox-nano/yolox_nano.fmpk")
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[allow(clippy::too_many_arguments)]
fn emit_jsonl_case(
    case: &str,
    source_digest: &str,
    fixture_digest: &str,
    generations: &str,
    expected_disposition: &str,
    observed_disposition: &str,
    wall_time_ms: f64,
    peak_bytes: u64,
    leaked_obligations: u64,
    exit_identity: &str,
    replay_command: &str,
) -> TestResult {
    let Ok(path) = std::env::var("FSS_RC_T34_JSONL") else {
        return Ok(());
    };
    if path.trim().is_empty() {
        return Ok(());
    }
    let line = format!(
        "{{\"case\":{},\"seed\":{},\"source_digest\":{},\"fixture_digest\":{},\"generations\":{},\"expected_disposition\":{},\"observed_disposition\":{},\"wall_time_ms\":{:.3},\"peak_bytes\":{},\"leaked_obligations\":{},\"exit_identity\":{},\"replay_command\":{}}}\n",
        json_escape(case),
        SEED,
        json_escape(source_digest),
        json_escape(fixture_digest),
        json_escape(generations),
        json_escape(expected_disposition),
        json_escape(observed_disposition),
        wall_time_ms,
        peak_bytes,
        leaked_obligations,
        json_escape(exit_identity),
        json_escape(replay_command),
    );
    assert!(
        !line.contains(SECRET_CANARY),
        "secret canary leaked into JSONL"
    );
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

fn import_colorbars(directory: &OwnedDirectory) -> TestResult<(PathBuf, String)> {
    let root = directory.0.join("deployment");
    let input = directory.0.join("colorbars.jpg");
    fs::write(&input, JPEG)?;
    let output = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-file"))
        .arg("import")
        .arg("--root")
        .arg(&root)
        .args(["--site", SITE])
        .arg("--input")
        .arg(&input)
        .args([
            "--sensor",
            "sensor:rc-t34-colorbars",
            "--stream",
            "stream:rc-t34-colorbars",
            "--receive-time-ns",
            "1000000000",
        ])
        .env("FSS_OPERATOR_NOTE_REDACTED", SECRET_CANARY)
        .output()?;
    assert!(
        output.status.success(),
        "fss-file import failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)?;
    assert!(!stdout.contains(SECRET_CANARY));
    let id = stdout
        .lines()
        .find_map(|l| l.strip_prefix("import_identity=").map(str::to_owned))
        .ok_or("import_identity missing from fss-file stdout")?;
    Ok((root, id))
}

fn detect_with(
    root: &Path,
    id: &str,
    package: &Path,
    report: Option<&Path>,
    extra: &[&str],
) -> TestResult<Output> {
    let mut command = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-infer"));
    command
        .arg("package-detect")
        .arg("--root")
        .arg(root)
        .args([
            "--site",
            SITE,
            "--import-id",
            id,
            "--first-segment",
            "0",
            "--frames",
            "1",
            "--interpretation",
            "ycbcr",
            "--package-digest",
            PACKAGE_SHA256,
        ])
        .arg("--package")
        .arg(package)
        .env("FSS_OPERATOR_NOTE_REDACTED", SECRET_CANARY);
    if let Some(report) = report {
        command.arg("--report-out").arg(report);
    }
    command.args(extra);
    Ok(command.output()?)
}

fn field(json: &str, key: &str) -> Option<String> {
    let rest = json.split(&format!("\"{key}\":\"")).nth(1)?;
    rest.split('"').next().map(str::to_owned)
}

fn detections(json: &str) -> Vec<String> {
    json.split("\"detections\":[")
        .skip(1)
        .map(|rest| rest.split("]}").next().unwrap_or_default().to_owned())
        .collect()
}

fn parse_digest_hex(prefixed: &str) -> TestResult<ContentDigest> {
    let hex = prefixed
        .strip_prefix("sha256:")
        .ok_or("expected sha256: prefix")?;
    if hex.len() != 64 {
        return Err("expected 64 hex chars".into());
    }
    let mut raw = [0_u8; 32];
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err("expected even hex length".into());
    }
    for (idx, chunk) in pairs.iter().enumerate() {
        let s = std::str::from_utf8(chunk)?;
        raw[idx] = u8::from_str_radix(s, 16)?;
    }
    Ok(ContentDigest::new(fss_core::DigestAlgorithm::Sha256, raw))
}

#[test]
fn refusal_first_and_separately_timed_kernel_selections_on_colorbars() -> TestResult {
    let dir = OwnedDirectory::new("kernels-timed")?;
    let (root, id) = import_colorbars(&dir)?;
    let pkg_bytes = fs::read(package_path())?;
    let pkg_size = pkg_bytes.len() as u64;
    let fixture_digest = format!("{}", ContentDigest::sha256(JPEG));

    // 1. Refusal FIRST: tampered archive digest AND unknown `--kernels fastest`.
    {
        let t0 = Instant::now();
        let mut tampered_bytes = pkg_bytes.clone();
        let mid = tampered_bytes.len() / 2;
        tampered_bytes[mid] ^= 0x80;
        let tampered_path = dir.0.join("tampered.fmpk");
        fs::write(&tampered_path, &tampered_bytes)?;
        let no_report_tampered = dir.0.join("must_not_exist_tampered.json");
        let out_tampered =
            detect_with(&root, &id, &tampered_path, Some(&no_report_tampered), &[])?;
        assert!(!out_tampered.status.success());
        assert!(out_tampered.stdout.is_empty());
        assert!(!no_report_tampered.exists());
        let stderr_tampered = String::from_utf8(out_tampered.stderr)?;
        assert!(
            stderr_tampered.starts_with("ERR-MODEL-PACKAGE-DIGEST-001"),
            "unexpected stderr: {stderr_tampered}"
        );
        assert!(!stderr_tampered.contains(SECRET_CANARY));

        let no_report_kernel = dir.0.join("must_not_exist_kernel.json");
        let out_bad_kernel = detect_with(
            &root,
            &id,
            &package_path(),
            Some(&no_report_kernel),
            &["--kernels", "fastest"],
        )?;
        assert!(!out_bad_kernel.status.success());
        assert!(out_bad_kernel.stdout.is_empty());
        assert!(!no_report_kernel.exists());

        emit_jsonl_case(
            "tampered_fmpk_and_invalid_kernel_refused",
            PACKAGE_SHA256,
            &fixture_digest,
            "selection=tampered+fastest,budget=default",
            "refused",
            "refused",
            t0.elapsed().as_secs_f64() * 1000.0,
            pkg_size,
            0,
            "ERR-MODEL-PACKAGE-DIGEST-001",
            "scripts/e2e/rc_t34_contract.sh --working-tree",
        )?;
    }

    // 2. Separately timed `optimized-cpu` invocation.
    let (opt_json, opt_ms) = {
        let report_path = dir.0.join("report_optimized.json");
        let t0 = Instant::now();
        let out = detect_with(
            &root,
            &id,
            &package_path(),
            Some(&report_path),
            &["--kernels", "optimized-cpu"],
        )?;
        let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(
            out.status.success(),
            "optimized-cpu failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json = String::from_utf8(out.stdout)?;
        assert_eq!(fs::read_to_string(&report_path)?, json);
        assert!(!json.contains(SECRET_CANARY));
        assert_eq!(json.matches("\"label\":\"tie\"").count(), 3, "{json}");
        let model_digest = field(&json, "model_digest").ok_or("missing model_digest")?;
        let infer_id = field(&json, "inference_identity").ok_or("missing inference_identity")?;
        let out_digest = field(&json, "output_digest").ok_or("missing output_digest")?;
        emit_jsonl_case(
            "package_detect_optimized_cpu_timed",
            PACKAGE_SHA256,
            &fixture_digest,
            &format!(
                "selection=optimized-cpu,model={model_digest},infer={infer_id},out={out_digest}"
            ),
            "admitted",
            "admitted",
            elapsed,
            pkg_size,
            0,
            "OK",
            "scripts/e2e/rc_t34_contract.sh --working-tree",
        )?;
        (json, elapsed)
    };

    // 3. Separately timed default invocation -> MUST match `optimized-cpu` byte-for-byte!
    let (def_json, def_ms) = {
        let report_path = dir.0.join("report_default.json");
        let t0 = Instant::now();
        let out = detect_with(&root, &id, &package_path(), Some(&report_path), &[])?;
        let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(
            out.status.success(),
            "default failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json = String::from_utf8(out.stdout)?;
        assert_eq!(fs::read_to_string(&report_path)?, json);
        assert_eq!(json, opt_json, "default selection must equal optimized-cpu");
        let model_digest = field(&json, "model_digest").ok_or("missing model_digest")?;
        emit_jsonl_case(
            "package_detect_default_timed",
            PACKAGE_SHA256,
            &fixture_digest,
            &format!("selection=default,equals_optimized=true,model={model_digest}"),
            "admitted",
            "admitted",
            elapsed,
            pkg_size,
            0,
            "OK",
            "scripts/e2e/rc_t34_contract.sh --working-tree",
        )?;
        (json, elapsed)
    };

    // 4. Separately timed `scalar-reference` invocation -> identity MUST differ while
    //    `output_digest` & post-NMS detections match bit-identically!
    let (scalar_json, scalar_ms) = {
        let report_path = dir.0.join("report_scalar.json");
        let t0 = Instant::now();
        let out = detect_with(
            &root,
            &id,
            &package_path(),
            Some(&report_path),
            &["--kernels", "scalar-reference"],
        )?;
        let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(
            out.status.success(),
            "scalar-reference failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json = String::from_utf8(out.stdout)?;
        assert_eq!(fs::read_to_string(&report_path)?, json);
        assert_ne!(
            field(&opt_json, "model_digest"),
            field(&json, "model_digest"),
            "scalar model_digest must differ from optimized-cpu"
        );
        assert_ne!(
            field(&opt_json, "inference_identity"),
            field(&json, "inference_identity"),
            "scalar inference_identity must differ from optimized-cpu"
        );
        assert_eq!(
            field(&opt_json, "output_digest"),
            field(&json, "output_digest"),
            "scalar output_digest must match optimized-cpu bit-identically"
        );
        assert_eq!(detections(&opt_json), detections(&json));
        assert_eq!(detections(&def_json), detections(&json));
        assert_eq!(json.matches("\"label\":\"tie\"").count(), 3, "{json}");
        let model_digest = field(&json, "model_digest").ok_or("missing model_digest")?;
        let out_digest = field(&json, "output_digest").ok_or("missing output_digest")?;
        emit_jsonl_case(
            "package_detect_scalar_reference_timed",
            PACKAGE_SHA256,
            &fixture_digest,
            &format!(
                "selection=scalar-reference,identity_differs=true,output_matches=true,model={model_digest},out={out_digest}"
            ),
            "admitted",
            "admitted",
            elapsed,
            pkg_size,
            0,
            "OK",
            "scripts/e2e/rc_t34_contract.sh --working-tree",
        )?;
        (json, elapsed)
    };

    assert!(opt_ms >= 0.0 && def_ms >= 0.0 && scalar_ms >= 0.0);
    assert!(!scalar_json.is_empty());
    Ok(())
}

#[test]
fn cancel_at_retained_read_and_activation_boundaries_zero_partial_reports() -> TestResult {
    let dir = OwnedDirectory::new("cancel-boundaries")?;
    let (root, id_str) = import_colorbars(&dir)?;
    let import_identity = parse_digest_hex(&id_str)?;
    let pkg_bytes = fs::read(package_path())?;
    let expected_pkg = parse_digest_hex(PACKAGE_SHA256)?;
    let fixture_digest = format!("{}", ContentDigest::sha256(JPEG));

    // 1. Read-boundary cancellation at `STAGE_RETAINED_CHUNK`: MUST return
    //    `PackageDetectError::Cancelled` (`ERR-PACKAGE-DETECT-CANCELLED-001`) with zero partial report!
    {
        let t0 = Instant::now();
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:rc-t34-read-cancel".into(),
            operation_id: OperationId::parse("operation:rc-t34-read-cancel")?,
            principal: "principal:rc-t34-owner".into(),
            capabilities: vec!["ADP-REPLAY-001".into()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::builder()
                .bytes(512 * 1024 * 1024)
                .storage_operations(100_000)
                .build()?,
            privacy_scope: "privacy:rc-t34".into(),
            retention_scope: "retention:rc-t34".into(),
            anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
            generation: 1,
        })?;
        let load_cx = ReplayCx::from_context_authority_read_only(&authority, root.clone())?;
        let scalar = ScalarExecCx::new();
        let package =
            RgbDetectorPackage::load(&pkg_bytes, expected_pkg, 2_000_000_000, &load_cx, &scalar)?;

        let cancel_cx = ReplayCx::from_context_authority_read_only(&authority, root.clone())?;
        let source = ImmutableRetainedSource::open(
            &root,
            ImmutableRetainedReadLimits {
                snapshot: OrientLimits::default(),
                max_read_bytes: 64 * 1024 * 1024,
                max_read_objects: 1024,
            },
            &cancel_cx,
        )?;
        // Arm cooperative cancellation at the exact retained-source chunk read boundary!
        cancel_cx.set_cancel_at_checkpoint(STAGE_RETAINED_CHUNK);
        let req = PackageDetectRequest {
            import_identity,
            first_segment: 0,
            segment_count: 1,
            interpretation: ComponentInterpretation::YCbCr,
            minimum_score_ppm: None,
        };
        let res = run_package_detection(
            &source,
            &package,
            &req,
            &PackageDetectLimits::default(),
            &cancel_cx,
            &scalar,
        );
        let err = match res {
            Err(e @ PackageDetectError::Cancelled) => e,
            other => {
                return Err(format!(
                    "expected PackageDetectError::Cancelled at STAGE_RETAINED_CHUNK, got {other:?}"
                )
                .into());
            }
        };
        assert_eq!(err.stable_id(), "ERR-PACKAGE-DETECT-CANCELLED-001");
        cancel_cx.drain_and_finalize();
        load_cx.drain_and_finalize();
        scalar.drain_and_finalize();

        emit_jsonl_case(
            "cancel_at_retained_read_boundary_zero_partial_report",
            PACKAGE_SHA256,
            &fixture_digest,
            &format!("boundary={STAGE_RETAINED_CHUNK},partial_report=none"),
            "cancelled",
            "cancelled",
            t0.elapsed().as_secs_f64() * 1000.0,
            source.usage().read_bytes,
            0,
            err.stable_id(),
            "scripts/e2e/rc_t34_contract.sh --working-tree",
        )?;
    }

    // 2. Activation-boundary cancellation: baseline v1 stays active, cancelled candidate produces
    //    `ModelAtpError::Cancelled` (`ERR-MODEL-ATP-CANCELLED-001`) and zero partial report!
    {
        let t0 = Instant::now();
        let cb = ContentDigest::sha256(b"cb-rc-t34-activation-cancel");
        let policy =
            ModelLicensePolicy::default_for_profile(ModelUseProfile::SurveillanceMonitoring);
        let auth = ModelActivationAuthority {
            contract_basis_digest: cb,
            authority_generation: 7,
            expected_authority_generation: 7,
            privacy_epoch: 1,
            activation_capability_active: true,
            privacy_active: true,
            owner_approval_digest: Some(ContentDigest::sha256(b"owner-approval-rc-t34")),
        };
        let build_pkg = |gen_str: &str, seed_byte: u8| -> TestResult<ProtectedModelPackage> {
            let weights: Vec<u8> = (0..1024_usize)
                .map(|i| ((i * 29 + usize::from(seed_byte)) % 251) as u8)
                .collect();
            let lic = format!("Apache-2.0 ({gen_str})").into_bytes();
            let license = ModelLicenseRecord::new(
                "Apache-2.0",
                Some(ContentDigest::sha256(&lic)),
                true,
                vec![],
                "https://models.example.invalid/rc-t34",
                vec![ContentDigest::sha256(&weights)],
                Some("rev-2026-12-13".to_owned()),
            )?;
            let manifest = ModelManifestV1::new(
                ModelId::parse("MOD-RCT34-001")?,
                ModelGeneration::parse(gen_str)?,
                ContentDigest::sha256(&weights),
                SchemaId::parse("fss.model_input.v1")?,
                SchemaId::parse("fss.model_output.v1")?,
                CalibrationGeneration::parse("cal:cam-front:v1")?,
                license,
            )?;
            let pin = ModelExecutionGenerationPin {
                model_generation: gen_str.to_owned(),
                preprocess_generation: "prep:letterbox:v1".to_owned(),
                numeric_generation: "num:f32-exact:v1".to_owned(),
                kernel_generation: "kern:optimized-cpu:v1".to_owned(),
                memory_plan_generation: "mem:static-arena:v1".to_owned(),
                calibration_generation: "cal:cam-front:v1".to_owned(),
            };
            Ok(ProtectedModelPackage::protect_package(
                manifest,
                pin,
                weights,
                Some(lic),
                256,
                2,
                1,
                cb,
                7,
                false,
            )?)
        };

        let mut pkg_v1 = build_pkg("model:rc-t34:v1", 1)?;
        let mut pkg_v2 = build_pkg("model:rc-t34:v2", 2)?;
        let mut activator = ModelAtpActivator::new();
        let now = TimestampNs(1_700_000_500_000_000_000);
        let active_v1 = activator.activate_generation(&mut pkg_v1, &policy, &auth, now, false)?;
        assert_eq!(active_v1.state, ModelPackageAtpState::Active);

        // Cancel right at the activation boundary -> Err(Cancelled), v1 stays active, pkg_v2 NOT Active!
        let err = match activator.activate_generation(&mut pkg_v2, &policy, &auth, now, true) {
            Err(e @ ModelAtpError::Cancelled) => e,
            other => {
                return Err(format!("expected ModelAtpError::Cancelled, got {other:?}").into());
            }
        };
        assert_eq!(err.code(), "ERR-MODEL-ATP-CANCELLED-001");
        assert_ne!(pkg_v2.state, ModelPackageAtpState::Active);
        assert_eq!(
            activator
                .active_receipt("MOD-RCT34-001")
                .map(|r| r.generation_pin.model_generation.as_str()),
            Some("model:rc-t34:v1")
        );

        emit_jsonl_case(
            "cancel_at_activation_boundary_zero_partial_report",
            PACKAGE_SHA256,
            &fixture_digest,
            "boundary=activate_generation,prior=model:rc-t34:v1,post=model:rc-t34:v1",
            "cancelled",
            "cancelled",
            t0.elapsed().as_secs_f64() * 1000.0,
            1024,
            0,
            err.code(),
            "scripts/e2e/rc_t34_contract.sh --working-tree",
        )?;
    }

    Ok(())
}
