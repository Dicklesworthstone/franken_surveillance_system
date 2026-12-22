#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live end-to-end CLI producer/consumer bridge contract connecting:
//!   REAL `python3 scripts/release_artifacts.py verify` CLI on a staged directory
//!   (executable binary, non-executable config, 0-byte marker)
//!     -> REL-INV-005 rejection controls and a typed design-skeleton fixture
//!     -> `verification.json` + `STAGE_SHA256SUMS.txt`
//!     -> `fss-core::ReleaseStageVerificationV1::from_json` (`SCHEMA-RELEASE-STAGE-001`,
//!        `FSSRSV01` wire + Draft 2020-12 oracle)
//!     -> bit-for-bit parity with pure-Rust `ReleaseStageVerificationV1::from_observed_stage_files`,
//!        `to_stage_sha256sums_text`, and `verify_stage_sha256sums_text`
//!     -> exact leftover atomic-writer temp file refusal parity (CLI exit 3 vs pure-Rust
//!        `ReleaseStageVerificationError::LeftoverAtomicTempFile`)
//!     -> live cross-artifact bridges to `ReleaseQualificationReceiptV1` (`target` alignment) and
//!        `SourceManifestV1` (`version` & `sourceDateEpoch` alignment).

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

use fss_core::{
    ContentDigest, ObservedBuildInputs, ReleaseBuildReceiptV1, ReleaseClaimBoundaryV1,
    ReleaseCommandStatusV1, ReleaseQualificationCommandV1, ReleaseQualificationReceiptV1,
    ReleaseQualificationStatusV1, ReleaseQualificationTimestampV1, ReleaseStageVerificationError,
    ReleaseStageVerificationV1, SourceManifestV1,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn workspace_root() -> TestResult<PathBuf> {
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?
        .to_path_buf())
}

fn d_str(label: &str) -> String {
    ContentDigest::sha256(label.as_bytes()).to_text()
}

fn set_executable(path: &Path, executable: bool) -> TestResult {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if executable { 0o755 } else { 0o644 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, executable);
    }
    Ok(())
}

#[test]
fn real_release_artifacts_verify_cli_bridges_to_pure_rust_stage_custody_and_receipts() -> TestResult
{
    let root = workspace_root()?;
    let script = root.join("scripts/release_artifacts.py");
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/release_stage_verification.v1.json");

    let work_dir = std::env::temp_dir().join(format!(
        "fss-release-stage-bridge-cli-{}",
        std::process::id()
    ));
    let _guard = TempDirGuard(work_dir.clone());
    let stage_dir = work_dir.join("stage");
    let artifacts_dir = work_dir.join("artifacts");
    let receipts_dir = work_dir.join("receipts");
    std::fs::create_dir_all(stage_dir.join("bin"))?;
    std::fs::create_dir_all(stage_dir.join("share/doc"))?;

    let bin_bytes: &[u8] = b"#!/usr/bin/env sh\necho fss-stage-smoke\n";
    let readme_bytes: &[u8] = b"Franken Surveillance System staged release notes.\n";
    let marker_bytes: &[u8] = b"";

    let bin_path = stage_dir.join("bin/fss");
    let readme_path = stage_dir.join("share/doc/README.txt");
    let marker_path = stage_dir.join("share/empty.keep");
    std::fs::write(&bin_path, bin_bytes)?;
    set_executable(&bin_path, true)?;
    std::fs::write(&readme_path, readme_bytes)?;
    set_executable(&readme_path, false)?;
    std::fs::write(&marker_path, marker_bytes)?;
    set_executable(&marker_path, false)?;

    let version = "0.1.0-rc.1";
    let target = "aarch64-apple-darwin";
    let epoch: u64 = 1_700_000_000;
    let commit_hex = "00363c16e00112233445566778899aabbccddeef";
    let verification_json_path = receipts_dir.join("verification.json");
    let stage_sums_path = receipts_dir.join("STAGE_SHA256SUMS.txt");
    let verify = |source: &str| {
        Command::new("python3")
            .arg(&script)
            .args(["verify", "--version", version, "--target", target])
            .arg("--stage")
            .arg(&stage_dir)
            .arg("--artifacts")
            .arg(&artifacts_dir)
            .arg("--receipts")
            .arg(&receipts_dir)
            .arg("--source-date-epoch")
            .arg(epoch.to_string())
            .args(["--source-commit", source])
            .output()
    };

    // 1. The inventory cannot be issued before a matching build receipt is present.
    let missing = verify(commit_hex)?;
    assert_eq!(missing.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&missing.stderr)
            .contains("REL-INV-005 missing or malformed build.json")
    );
    assert!(!verification_json_path.exists() && !stage_sums_path.exists());

    // These are deterministic fixture inputs, never native host or release evidence.
    let inputs = ObservedBuildInputs {
        cargo_lock: b"stage:lock",
        cargo_metadata: br#"{"packages":[]}"#,
        smoke_help: b"fss-stage-smoke\n",
        capabilities:
            br#"{"schema":"fss.capabilities.v1","status":"design_skeleton","qualified":[]}"#,
        manifest_layers: None,
    };
    let hex = |bytes: &[u8]| {
        ContentDigest::sha256(bytes)
            .to_text()
            .trim_start_matches("sha256:")
            .to_owned()
    };
    let build = ReleaseBuildReceiptV1 {
        version: version.to_owned(),
        target: target.to_owned(),
        host_target: target.to_owned(),
        toolchain: "nightly-2026-08-31".to_owned(),
        source_commit: commit_hex.to_owned(),
        source_date_epoch: epoch,
        cargo_lock_sha256: hex(inputs.cargo_lock),
        repository_manifest_sha256: hex(b"stage:manifest"),
        repository_manifest_layers: None,
        cargo_metadata_sha256: hex(inputs.cargo_metadata),
        smoke_help_sha256: hex(inputs.smoke_help),
        capabilities_sha256: hex(inputs.capabilities),
        claim_boundary: ReleaseClaimBoundaryV1::DesignSkeleton,
    };
    build.verify_observed_inputs(inputs)?;
    let build_path = receipts_dir.join("build.json");
    let build_json = build.to_canonical_json()?;
    std::fs::write(&build_path, &build_json)?;
    let wrong_source = verify("10363c16e00112233445566778899aabbccddeef")?;
    assert_eq!(wrong_source.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&wrong_source.stderr)
            .contains("REL-INV-005 build receipt sourceCommit mismatch")
    );
    assert!(!verification_json_path.exists() && !stage_sums_path.exists());
    assert_eq!(std::fs::read_to_string(&build_path)?, build_json);

    let cli_out = verify(commit_hex)?;
    assert!(
        cli_out.status.success(),
        "release_artifacts.py verify failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cli_out.stdout),
        String::from_utf8_lossy(&cli_out.stderr)
    );

    assert_eq!(std::fs::read_to_string(&build_path)?, build_json);
    let verification_json = std::fs::read_to_string(&verification_json_path)?;
    let stage_sums_txt = std::fs::read_to_string(&stage_sums_path)?;

    // 2. Parse REAL CLI output with pure-Rust owner + wire round-trip + Draft 2020-12 oracle.
    let parsed = ReleaseStageVerificationV1::from_json(&verification_json)?;
    build.verify_matches_stage_verification(&parsed)?;
    assert!(!parsed.grants_effect_authority());
    assert_eq!(parsed.file_count, 3);
    assert_eq!(parsed.target, target);
    assert_eq!(parsed.version, version);
    assert_eq!(parsed.source_date_epoch, epoch);

    let wire = parsed.to_canonical_bytes()?;
    assert_eq!(
        ReleaseStageVerificationV1::from_canonical_bytes(&wire)?,
        parsed
    );

    // Draft 2020-12 oracle validates BOTH the real CLI verification.json AND pure-Rust emitted JSON!
    let rust_json_path = work_dir.join("rust_verification.json");
    std::fs::write(&rust_json_path, parsed.to_canonical_json()?)?;
    for candidate in [&verification_json_path, &rust_json_path] {
        let val_out = Command::new("python3")
            .arg(&validator)
            .arg(&schema)
            .arg(candidate)
            .output()?;
        assert!(
            val_out.status.success(),
            "json_instance_validate.py failed for {}:\nstdout: {}\nstderr: {}",
            candidate.display(),
            String::from_utf8_lossy(&val_out.stdout),
            String::from_utf8_lossy(&val_out.stderr)
        );
    }

    // 3. Prove BIT-FOR-BIT parity with pure-Rust sans-IO builder and real STAGE_SHA256SUMS.txt!
    let mut observed: BTreeMap<String, (&[u8], bool)> = BTreeMap::new();
    observed.insert("bin/fss".to_owned(), (bin_bytes, true));
    observed.insert("share/doc/README.txt".to_owned(), (readme_bytes, false));
    observed.insert("share/empty.keep".to_owned(), (marker_bytes, false));

    parsed.verify_observed_stage_bytes(&observed)?;
    let rust_built =
        ReleaseStageVerificationV1::from_observed_stage_files(version, target, epoch, &observed)?;
    assert_eq!(rust_built, parsed);
    assert_eq!(rust_built.to_canonical_json()?, parsed.to_canonical_json()?);
    assert_eq!(rust_built.stage_digest()?, parsed.stage_digest()?);
    assert_eq!(rust_built.to_stage_sha256sums_text()?, stage_sums_txt);
    parsed.verify_stage_sha256sums_text(&stage_sums_txt)?;

    // Executable bit loss on bin/fss MUST fail closed with ExecutableBitDrift.
    let mut dropped_exec = observed.clone();
    if let Some(entry) = dropped_exec.get_mut("bin/fss") {
        entry.1 = false;
    }
    assert_eq!(
        parsed.verify_observed_stage_bytes(&dropped_exec),
        Err(ReleaseStageVerificationError::ExecutableBitDrift {
            path: "bin/fss".to_owned(),
            expected: true,
            observed: false,
        })
    );

    // 4. Leftover atomic-writer temp file refusal parity:
    //    REAL CLI exits 3 (`EXIT_LEFTOVER_ATOMIC_TEMP`), and pure-Rust owner refuses with
    //    `LeftoverAtomicTempFile`.
    let temp_rel = "bin/.fss.tmp.crash42";
    std::fs::write(stage_dir.join(temp_rel), b"interrupted write")?;
    let temp_cli_out = verify(commit_hex)?;
    assert_eq!(
        temp_cli_out.status.code(),
        Some(3),
        "real CLI must exit 3 on leftover atomic temp file"
    );
    assert_eq!(std::fs::read_to_string(&build_path)?, build_json);
    assert_eq!(
        std::fs::read_to_string(&verification_json_path)?,
        verification_json
    );
    assert_eq!(std::fs::read_to_string(&stage_sums_path)?, stage_sums_txt);
    let mut observed_with_temp = observed;
    observed_with_temp.insert(temp_rel.to_owned(), (b"interrupted write", false));
    assert_eq!(
        parsed.verify_observed_stage_bytes(&observed_with_temp),
        Err(ReleaseStageVerificationError::LeftoverAtomicTempFile {
            path: temp_rel.to_owned(),
        })
    );

    // 5. Cross-artifact custody bridges:
    //    - ReleaseQualificationReceiptV1 (`SCHEMA-RELEASE-RECEIPT-001`, exact target alignment)
    //    - SourceManifestV1 (`SCHEMA-SOURCE-MANIFEST-001`, exact version & sourceDateEpoch alignment)
    let qual_receipt = ReleaseQualificationReceiptV1 {
        receipt_id: "local:release:stage-bridge".to_owned(),
        lane_id: "QL-RELEASE-001".to_owned(),
        source_commit: format!("git:{commit_hex}"),
        source_tree: "git-tree:11223344556677889900aabbccddeeff00112233".to_owned(),
        sibling_closure_digest: d_str("stage:sib"),
        cargo_lock_digest: Some(d_str("stage:lock")),
        toolchain: "nightly-2026-08-31".to_owned(),
        host_identity: d_str("stage:host"),
        target: target.to_owned(),
        features: vec![],
        commands: vec![ReleaseQualificationCommandV1 {
            argv: vec![
                "scripts/release_artifacts.py".to_owned(),
                "verify".to_owned(),
            ],
            status: ReleaseCommandStatusV1::Passed,
            output_digest: d_str("stage:out"),
        }],
        artifact_manifest_digest: Some(parsed.stage_digest()?.to_text()),
        started_at: ReleaseQualificationTimestampV1 {
            earliest_ns: 1_700_000_000_000_000_000,
            latest_ns: 1_700_000_000_000_000_000,
            clock_basis: "host-realtime".to_owned(),
            uncertainty_reason: None,
        },
        finished_at: ReleaseQualificationTimestampV1 {
            earliest_ns: 1_700_000_001_000_000_000,
            latest_ns: 1_700_000_001_000_000_000,
            clock_basis: "host-realtime".to_owned(),
            uncertainty_reason: None,
        },
        status: ReleaseQualificationStatusV1::Passed,
    };
    parsed.verify_matches_qualification_receipt(&qual_receipt)?;
    build.verify_matches_qualification_receipt(&qual_receipt)?;

    let mut wrong_target_receipt = qual_receipt;
    wrong_target_receipt.target = "x86_64-unknown-linux-gnu".to_owned();
    assert!(matches!(
        parsed.verify_matches_qualification_receipt(&wrong_target_receipt),
        Err(ReleaseStageVerificationError::CompatibilityViolation(_))
    ));

    let mut src_files: BTreeMap<String, (&[u8], bool)> = BTreeMap::new();
    src_files.insert("Cargo.toml".to_owned(), (b"[workspace]\n", false));
    let source_manifest =
        SourceManifestV1::from_observed_files(version, commit_hex, epoch, &src_files)?;
    parsed.verify_matches_source_manifest(&source_manifest)?;
    build.verify_matches_source_manifest(&source_manifest)?;

    let mut wrong_epoch_manifest = source_manifest.clone();
    wrong_epoch_manifest.source_date_epoch += 60;
    assert!(matches!(
        parsed.verify_matches_source_manifest(&wrong_epoch_manifest),
        Err(ReleaseStageVerificationError::CompatibilityViolation(_))
    ));

    let mut wrong_ver_manifest = source_manifest;
    wrong_ver_manifest.version = "0.2.0".to_owned();
    assert!(matches!(
        parsed.verify_matches_source_manifest(&wrong_ver_manifest),
        Err(ReleaseStageVerificationError::CompatibilityViolation(_))
    ));

    Ok(())
}
