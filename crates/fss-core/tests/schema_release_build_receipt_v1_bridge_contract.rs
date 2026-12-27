#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live end-to-end producer/consumer bridge contract connecting:
//!   REAL `scripts/release_qualify.sh` build-receipt generator snippet (extracted directly from
//!   `scripts/release_qualify.sh`) executed against live repository `Cargo.lock`,
//!   `MANIFEST.sha256`, `MANIFEST.delta.sha256`, and deterministic `effectiveRoot`
//!     -> `build.json` validated by `scripts/json_instance_validate.py` against
//!        `schemas/release_build_receipt.v1.json`
//!     -> `fss-core::ReleaseBuildReceiptV1::from_json` (`SCHEMA-RELEASE-BUILD-001`, `FSSRBR01`
//!        wire + sans-IO `verify_observed_inputs` against exact disk bytes)
//!     -> full 4-way custody bridge across:
//!        - `ReleaseQualificationReceiptV1` (`SCHEMA-RELEASE-RECEIPT-001`)
//!        - `SourceManifestV1` (`SCHEMA-SOURCE-MANIFEST-001`)
//!        - `ReleaseStageVerificationV1` (`SCHEMA-RELEASE-STAGE-001`, verifying staged
//!          `MANIFEST.sha256` & `MANIFEST.delta.sha256` digests!).
//! A Git-free snapshot must refuse real publication. It exercises the same
//! measured fields and all four readers using a separate schema fixture.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

use fss_core::{
    ContentDigest, ObservedBuildInputs, ReleaseBuildReceiptError, ReleaseBuildReceiptV1,
    ReleaseCommandStatusV1, ReleaseQualificationCommandV1, ReleaseQualificationReceiptV1,
    ReleaseQualificationStatusV1, ReleaseQualificationTimestampV1, ReleaseStageVerificationV1,
    Sha256Hasher, SourceManifestV1,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn workspace_root() -> TestResult<PathBuf> {
    // A shared target can reuse a binary compiled from another snapshot.
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR").ok_or("Cargo test manifest directory")?;
    Ok(Path::new(&manifest)
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?
        .to_path_buf())
}

fn sha256_hex(data: &[u8]) -> TestResult<String> {
    let mut h = Sha256Hasher::new();
    h.update(data);
    let raw = h.finalize()?;
    let mut out = String::with_capacity(64);
    for b in raw {
        use core::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

fn d_str(label: &str) -> String {
    ContentDigest::sha256(label.as_bytes()).to_text()
}

/// Extracts the exact inline Python generator heredoc (`python3 - "$RECEIPT_DIR/build.json" <<'PY' ... PY`)
/// from the live `scripts/release_qualify.sh` so this bridge proves live script parity with zero copy drift.
fn extract_release_qualify_build_python(script_text: &str) -> TestResult<String> {
    let start_marker = "python3 - \"$RECEIPT_DIR/build.json\" <<'PY'\n";
    let start = script_text
        .find(start_marker)
        .ok_or("build.json heredoc start marker not found in scripts/release_qualify.sh")?
        + start_marker.len();
    let rest = &script_text[start..];
    let end = rest
        .find("\nPY\n")
        .ok_or("build.json heredoc end marker not found in scripts/release_qualify.sh")?;
    Ok(rest[..end].to_owned())
}

#[test]
fn real_release_qualify_build_receipt_bridges_all_four_release_custody_schemas() -> TestResult {
    let root = workspace_root()?;
    let script_path = root.join("scripts/release_qualify.sh");
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/release_build_receipt.v1.json");

    let script_text = std::fs::read_to_string(&script_path)?;
    let py_snippet = extract_release_qualify_build_python(&script_text)?;

    let work_dir =
        std::env::temp_dir().join(format!("fss-release-build-bridge-{}", std::process::id()));
    let _guard = TempDirGuard(work_dir.clone());
    let receipts_dir = work_dir.join("receipts");
    std::fs::create_dir_all(&receipts_dir)?;

    let cargo_metadata_bytes = b"{\"packages\":[{\"name\":\"fss-core\"}]}\n";
    let smoke_help_bytes = b"Usage: fss <COMMAND>\n";
    let capabilities_bytes = br#"{"schema":"fss.capabilities.v1","status":"reference_implementation_unqualified","qualified":[]}"#;
    let effective_root_hex = sha256_hex(b"live-bridge:effective-manifest-root")?;
    let audit_txt = format!(
        "schema=fss.repository_manifest_audit.v1\neffectiveRoot=sha256:{effective_root_hex}\nstatus=passed\n"
    );

    std::fs::write(
        receipts_dir.join("cargo-metadata.json"),
        cargo_metadata_bytes,
    )?;
    std::fs::write(receipts_dir.join("smoke-help.txt"), smoke_help_bytes)?;
    std::fs::write(
        receipts_dir.join("repository-manifest-audit.txt"),
        &audit_txt,
    )?;

    let version = "0.1.0-rc.1";
    let target = "aarch64-apple-darwin";
    let toolchain = "nightly-2026-08-31";
    let epoch: u64 = 1_700_000_000;
    let published = receipts_dir.join("build.json");
    let checkout = root.join(".git").try_exists()?;

    // 1. Run the EXACT Python snippet extracted from live `scripts/release_qualify.sh`!
    let execute = |program: &str| {
        Command::new("python3")
            .arg("-B")
            .arg("-c")
            .arg(program)
            .arg(&published)
            .current_dir(&root)
            .env("VERSION", version)
            .env("TARGET", target)
            .env("HOST_TARGET", target)
            .env("TOOLCHAIN", toolchain)
            .env("SOURCE_DATE_EPOCH", epoch.to_string())
            .env("RECEIPT_DIR", &receipts_dir)
            .output()
    };
    let capabilities_path = receipts_dir.join("capabilities.json");
    for invalid in [
        r#"{"schema":"fss.capabilities.v1","status":"qualified_release"}"#,
        r#"{"schema":"fss.capabilities.v1","status":"operational_candidate"}"#,
        r#"{"schema":"fss.capabilities.v1","status":"reference_implementation_unqualified","qualified":["deployment"]}"#,
        r#"{"schema":"fss.capabilities.v1","status":"qualified_release","status":"reference_implementation_unqualified"}"#,
        r#"{"schema":"other","status":"reference_implementation_unqualified"}"#,
    ] {
        std::fs::write(&capabilities_path, invalid)?;
        let result = execute(&py_snippet)?;
        assert!(!result.status.success());
        let reason = String::from_utf8(result.stderr)?;
        assert!(
            reason.contains("unsupported capabilities schema or release readiness claim")
                || reason.contains("duplicate JSON key"),
            "unexpected capabilities refusal: {reason}"
        );
        assert!(!published.try_exists()?);
    }
    // Prove a failed or ambiguous manifest audit cannot become a build receipt.
    let audit_path = receipts_dir.join("repository-manifest-audit.txt");
    std::fs::write(&capabilities_path, capabilities_bytes)?;
    for invalid in [
        audit_txt.replace("status=passed", "status=failed"),
        format!("{audit_txt}effectiveRoot=sha256:{effective_root_hex}\n"),
        audit_txt.replace(&effective_root_hex, "abc"),
        audit_txt.replace(&effective_root_hex, &"0".repeat(64)),
    ] {
        std::fs::write(&audit_path, invalid)?;
        let result = execute(&py_snippet)?;
        assert!(!result.status.success());
        assert!(String::from_utf8(result.stderr)?.contains("repository manifest"));
        assert!(!published.try_exists()?);
    }
    std::fs::write(&audit_path, &audit_txt)?;
    let schema_fixture = work_dir.join("schema-fixture.json");
    let build_json_path = if checkout {
        &published
    } else {
        &schema_fixture
    };
    let generate = || -> TestResult {
        let result = execute(&py_snippet)?;
        let reason = String::from_utf8(result.stderr)?;
        if checkout {
            assert!(
                result.status.success(),
                "Git release producer failed: {reason}"
            );
            assert!(published.is_file());
        } else {
            assert!(!result.status.success());
            assert_eq!(
                reason.trim(),
                "REL-INV-005 release build receipt requires a Git checkout"
            );
            assert!(!published.try_exists()?);
            // The schema sample ID is confined to the test vector. Neither the
            // producer nor a release bundle ever receives it as a Git identity.
            let sample = execute(
                r#"
import json, os, sys
sys.path.insert(0, "scripts")
from release_artifacts import observed_build_fields
fields = observed_build_fields(os.environ)
assert "sourceCommit" not in fields and "schema" not in fields
print(json.dumps(dict(fields, schema="fss.release_build_receipt.v1",
                      sourceCommit="0bbf4a00c00112233445566778899aabbccddeef"), sort_keys=True))
"#,
            )?;
            assert!(
                sample.status.success(),
                "{}",
                String::from_utf8_lossy(&sample.stderr)
            );
            std::fs::write(&schema_fixture, sample.stdout)?;
            assert!(!published.try_exists()?);
        }
        Ok(())
    };
    // Older v1 captures omitted the status. They may only claim the lowest level.
    std::fs::write(&capabilities_path, br#"{"schema":"fss.capabilities.v1"}"#)?;
    generate()?;
    let legacy = ReleaseBuildReceiptV1::from_json(&std::fs::read_to_string(build_json_path)?)?;
    assert_eq!(
        legacy.claim_boundary,
        fss_core::ReleaseClaimBoundaryV1::DesignSkeleton
    );
    std::fs::write(&capabilities_path, capabilities_bytes)?;
    generate()?;

    // 2. Validate the correct artifact for the current source mode.
    let val_out = Command::new("python3")
        .arg(&validator)
        .arg(&schema)
        .arg(build_json_path)
        .output()?;
    assert!(
        val_out.status.success(),
        "real release_qualify.sh build.json failed Draft 2020-12 validation:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&val_out.stdout),
        String::from_utf8_lossy(&val_out.stderr)
    );

    // 3. Parse with pure-Rust `ReleaseBuildReceiptV1`, verify wire round-trip, and sans-IO hash
    //    real `Cargo.lock`, `MANIFEST.sha256`, `MANIFEST.delta.sha256`, and smoke outputs!
    let build_json_text = std::fs::read_to_string(build_json_path)?;
    let parsed = ReleaseBuildReceiptV1::from_json(&build_json_text)?;
    assert_eq!(legacy.source_commit, parsed.source_commit);
    if checkout {
        let head = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&root)
            .output()?;
        assert!(head.status.success());
        assert_eq!(parsed.source_commit, String::from_utf8(head.stdout)?.trim());
    } else {
        assert_eq!(
            parsed.source_commit,
            "0bbf4a00c00112233445566778899aabbccddeef"
        );
        assert!(!published.try_exists()?);
    }
    assert_ne!(parsed.capabilities_sha256, legacy.capabilities_sha256);
    assert_eq!(
        parsed.claim_boundary,
        fss_core::ReleaseClaimBoundaryV1::DesignSkeleton
    );
    assert!(!parsed.grants_effect_authority());
    assert_eq!(parsed.repository_manifest_sha256, effective_root_hex);
    assert!(parsed.repository_manifest_layers.is_some());

    let wire = parsed.to_canonical_bytes()?;
    assert_eq!(ReleaseBuildReceiptV1::from_canonical_bytes(&wire)?, parsed);

    let cargo_lock_bytes = std::fs::read(root.join("Cargo.lock"))?;
    let manifest_base_bytes = std::fs::read(root.join("MANIFEST.sha256"))?;
    let manifest_delta_bytes = std::fs::read(root.join("MANIFEST.delta.sha256"))?;
    parsed.verify_observed_inputs(ObservedBuildInputs {
        cargo_lock: &cargo_lock_bytes,
        cargo_metadata: cargo_metadata_bytes,
        smoke_help: smoke_help_bytes,
        capabilities: capabilities_bytes,
        manifest_layers: Some((&manifest_base_bytes, &manifest_delta_bytes)),
    })?;

    // 4. Bridge #1: `ReleaseQualificationReceiptV1` (`SCHEMA-RELEASE-RECEIPT-001`)!
    let qual_receipt = ReleaseQualificationReceiptV1 {
        receipt_id: "local:release:build-bridge".to_owned(),
        lane_id: "QL-RELEASE-001".to_owned(),
        source_commit: format!("git:{}", parsed.source_commit),
        source_tree: "git-tree:11223344556677889900aabbccddeeff00112233".to_owned(),
        sibling_closure_digest: d_str("build:sib"),
        cargo_lock_digest: Some(format!("sha256:{}", parsed.cargo_lock_sha256)),
        toolchain: toolchain.to_owned(),
        host_identity: d_str("build:host"),
        target: target.to_owned(),
        features: vec![],
        commands: vec![ReleaseQualificationCommandV1 {
            argv: vec!["scripts/release_qualify.sh".to_owned(), "build".to_owned()],
            status: ReleaseCommandStatusV1::Passed,
            output_digest: d_str("build:out"),
        }],
        artifact_manifest_digest: Some(parsed.build_digest()?.to_text()),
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

    let mut bad_tc_qual = qual_receipt.clone();
    bad_tc_qual.toolchain = "nightly-2026-09-01".to_owned();
    assert!(matches!(
        parsed.verify_matches_qualification_receipt(&bad_tc_qual),
        Err(ReleaseBuildReceiptError::CompatibilityViolation(_))
    ));
    let mut bad_lock_qual = qual_receipt;
    bad_lock_qual.cargo_lock_digest = Some(d_str("build:drifted-lock"));
    assert!(matches!(
        parsed.verify_matches_qualification_receipt(&bad_lock_qual),
        Err(ReleaseBuildReceiptError::CompatibilityViolation(_))
    ));

    // 5. Bridge #2: `SourceManifestV1` (`SCHEMA-SOURCE-MANIFEST-001`, including real `Cargo.lock`)!
    let mut src_obs: BTreeMap<String, (&[u8], bool)> = BTreeMap::new();
    src_obs.insert("Cargo.lock".to_owned(), (&cargo_lock_bytes, false));
    let source_manifest =
        SourceManifestV1::from_observed_files(version, &parsed.source_commit, epoch, &src_obs)?;
    parsed.verify_matches_source_manifest(&source_manifest)?;

    let mut drifted_src = source_manifest;
    drifted_src.files[0].sha256 = sha256_hex(b"drifted-cargo-lock")?;
    assert!(matches!(
        parsed.verify_matches_source_manifest(&drifted_src),
        Err(ReleaseBuildReceiptError::CompatibilityViolation(_))
    ));

    // 6. Bridge #3: `ReleaseStageVerificationV1` (`SCHEMA-RELEASE-STAGE-001`, verifying staged
    //    `MANIFEST.sha256` and `MANIFEST.delta.sha256` against build receipt layered digests)!
    let mut stage_obs: BTreeMap<String, (&[u8], bool)> = BTreeMap::new();
    stage_obs.insert("fss".to_owned(), (b"#!/bin/sh\n", true));
    stage_obs.insert("MANIFEST.sha256".to_owned(), (&manifest_base_bytes, false));
    stage_obs.insert(
        "MANIFEST.delta.sha256".to_owned(),
        (&manifest_delta_bytes, false),
    );
    let stage =
        ReleaseStageVerificationV1::from_observed_stage_files(version, target, epoch, &stage_obs)?;
    parsed.verify_matches_stage_verification(&stage)?;

    let mut drifted_stage = stage;
    if let Some(delta_entry) = drifted_stage
        .files
        .iter_mut()
        .find(|f| f.path == "MANIFEST.delta.sha256")
    {
        delta_entry.sha256 = sha256_hex(b"tampered-staged-delta")?;
    }
    assert!(matches!(
        parsed.verify_matches_stage_verification(&drifted_stage),
        Err(ReleaseBuildReceiptError::CompatibilityViolation(_))
    ));

    Ok(())
}
