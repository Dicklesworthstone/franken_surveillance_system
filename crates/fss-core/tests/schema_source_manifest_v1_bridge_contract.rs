#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live end-to-end producer/consumer bridge contract connecting:
//!   REAL `scripts/release_artifacts.py::source_manifest` on live tracked repository files
//!   (both executable scripts and non-executable files)
//!     -> `fss-core::SourceManifestV1::from_json` (`SCHEMA-SOURCE-MANIFEST-001`,
//!        `FSSSMF01` wire + Draft 2020-12 oracle)
//!     -> bit-for-bit parity with pure-Rust `SourceManifestV1::from_observed_files` and
//!        sans-IO `SourceManifestV1::verify_observed_bytes` (including executable-bit drift refusal)
//!     -> live commit-alignment bridge to `fss-core::ReleaseQualificationReceiptV1`
//!        (`SCHEMA-RELEASE-RECEIPT-001`).

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

use fss_core::{
    ContentDigest, ReleaseCommandStatusV1, ReleaseQualificationCommandV1,
    ReleaseQualificationReceiptV1, ReleaseQualificationStatusV1, ReleaseQualificationTimestampV1,
    SourceManifestError, SourceManifestV1,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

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

fn is_posix_executable(path: &Path) -> TestResult<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path)?;
        Ok((meta.permissions().mode() & 0o100) != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(false)
    }
}

#[test]
fn real_release_artifacts_py_source_manifest_bridges_to_pure_rust_custody_and_release_receipt()
-> TestResult {
    let root = workspace_root()?;
    let rel_paths = [
        "Cargo.lock",
        "Cargo.toml",
        "schemas/source_manifest.v1.json",
        "scripts/qualify.sh",
        "scripts/release_artifacts.py",
    ];
    let commit_hex = "b6718fdca00112233445566778899aabbccddeef";
    let version = "0.1.0-rc.1";
    let epoch: u64 = 1_700_000_000;

    // 1. Invoke the REAL `scripts/release_artifacts.py::source_manifest` on those 4 tracked files!
    let py_code = r#"
import importlib.util, json, pathlib, sys
root = pathlib.Path(sys.argv[1]).resolve()
version = sys.argv[2]
commit = sys.argv[3]
epoch = int(sys.argv[4])
rel_files = sys.argv[5:]
sys.path.insert(0, str(root / "scripts"))
spec = importlib.util.spec_from_file_location("release_artifacts", root / "scripts/release_artifacts.py")
mod = importlib.util.module_from_spec(spec)
sys.modules["release_artifacts"] = mod
spec.loader.exec_module(mod)
ctx = mod.Context(
    version=version,
    target="aarch64-apple-darwin",
    stage=root / "target",
    artifacts=root / "target",
    receipts=root / "target",
    source_date_epoch=epoch,
)
paths = [root / p for p in rel_files]
doc = mod.source_manifest(ctx, paths, commit)
print(json.dumps(doc, sort_keys=True, separators=(",", ":")))
"#;
    let out = Command::new("python3")
        .arg("-c")
        .arg(py_code)
        .arg(&root)
        .arg(version)
        .arg(commit_hex)
        .arg(epoch.to_string())
        .args(rel_paths)
        .output()?;
    assert!(
        out.status.success(),
        "release_artifacts.py::source_manifest failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let py_json = String::from_utf8(out.stdout)?.trim().to_owned();

    // 2. Parse REAL Python output with pure-Rust owner + verify wire + Draft 2020-12 oracle!
    let parsed = SourceManifestV1::from_json(&py_json)?;
    assert!(!parsed.grants_effect_authority());
    assert_eq!(parsed.file_count, 5);
    assert_eq!(parsed.source_commit, commit_hex);

    let wire = parsed.to_canonical_bytes()?;
    assert_eq!(SourceManifestV1::from_canonical_bytes(&wire)?, parsed);

    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/source_manifest.v1.json");
    let tmp_dir =
        std::env::temp_dir().join(format!("fss-source-manifest-bridge-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir)?;
    let out_file = tmp_dir.join("py_source_manifest.json");
    std::fs::write(&out_file, parsed.to_canonical_json()?)?;
    let val_out = Command::new("python3")
        .arg(&validator)
        .arg(&schema)
        .arg(&out_file)
        .output()?;
    let _ = std::fs::remove_file(&out_file);
    let _ = std::fs::remove_dir(&tmp_dir);
    assert!(
        val_out.status.success(),
        "json_instance_validate.py failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&val_out.stdout),
        String::from_utf8_lossy(&val_out.stderr)
    );

    // 3. Independently read real bytes + executable bits from disk and prove BIT-FOR-BIT parity
    //    between Python `release_artifacts.source_manifest` and pure-Rust `from_observed_files`!
    let mut owned_bytes: BTreeMap<String, (Vec<u8>, bool)> = BTreeMap::new();
    for rel in rel_paths {
        let full = root.join(rel);
        let raw = std::fs::read(&full)?;
        let exec = is_posix_executable(&full)?;
        owned_bytes.insert(rel.to_owned(), (raw, exec));
    }
    assert!(
        owned_bytes["scripts/qualify.sh"].1,
        "scripts/qualify.sh must be executable in tracked tree"
    );
    assert!(
        !owned_bytes["Cargo.toml"].1,
        "Cargo.toml must not be executable in tracked tree"
    );

    let borrowed: BTreeMap<String, (&[u8], bool)> = owned_bytes
        .iter()
        .map(|(k, (v, exec))| (k.clone(), (v.as_slice(), *exec)))
        .collect();
    parsed.verify_observed_bytes(&borrowed)?;

    let rust_built = SourceManifestV1::from_observed_files(version, commit_hex, epoch, &borrowed)?;
    assert_eq!(rust_built, parsed);
    assert_eq!(rust_built.to_canonical_json()?, parsed.to_canonical_json()?);
    assert_eq!(rust_built.manifest_digest()?, parsed.manifest_digest()?);

    // 4. Executable bit loss on scripts/qualify.sh MUST fail closed with ExecutableBitDrift!
    let mut dropped_exec = borrowed.clone();
    if let Some(entry) = dropped_exec.get_mut("scripts/qualify.sh") {
        entry.1 = false;
    }
    assert_eq!(
        parsed.verify_observed_bytes(&dropped_exec),
        Err(SourceManifestError::ExecutableBitDrift {
            path: "scripts/qualify.sh".to_owned(),
            expected: true,
            observed: false,
        })
    );

    // 5. Bridge directly to SCHEMA-RELEASE-RECEIPT-001 (`ReleaseQualificationReceiptV1`):
    //    matching `git:<commit>` AND matching `Cargo.lock` SHA-256 passes; drifted commit OR
    //    drifted `cargoLockDigest` fails closed!
    let real_cargo_lock_sha = parsed
        .files
        .iter()
        .find(|f| f.path == "Cargo.lock")
        .ok_or("Cargo.lock must be present in manifest")?
        .sha256
        .clone();
    let receipt = ReleaseQualificationReceiptV1 {
        receipt_id: "local:release:b6718fdca".to_owned(),
        lane_id: "QL-RELEASE-001".to_owned(),
        source_commit: format!("git:{commit_hex}"),
        source_tree: "git-tree:11223344556677889900aabbccddeeff00112233".to_owned(),
        sibling_closure_digest: d_str("bridge:sib"),
        cargo_lock_digest: Some(format!("sha256:{real_cargo_lock_sha}")),
        toolchain: "nightly-2026-08-31".to_owned(),
        host_identity: d_str("bridge:host"),
        target: "aarch64-apple-darwin".to_owned(),
        features: vec![],
        commands: vec![ReleaseQualificationCommandV1 {
            argv: vec![
                "scripts/qualify.sh".to_owned(),
                "--lane".to_owned(),
                "release".to_owned(),
            ],
            status: ReleaseCommandStatusV1::Passed,
            output_digest: d_str("bridge:out"),
        }],
        artifact_manifest_digest: Some(parsed.manifest_digest()?.to_text()),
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
    parsed.verify_matches_qualification_receipt(&receipt)?;

    let mut drifted_commit = receipt.clone();
    drifted_commit.source_commit = "git:ffffffffffffffffffffffffffffffffffffffff".to_owned();
    assert!(matches!(
        parsed.verify_matches_qualification_receipt(&drifted_commit),
        Err(SourceManifestError::CompatibilityViolation(_))
    ));

    let mut drifted_lock = receipt;
    drifted_lock.cargo_lock_digest = Some(d_str("bridge:drifted-cargo-lock"));
    assert!(matches!(
        parsed.verify_matches_qualification_receipt(&drifted_lock),
        Err(SourceManifestError::CompatibilityViolation(_))
    ));

    Ok(())
}
