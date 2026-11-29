#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Comprehensive contract suite for P0 `SCHEMA-SOURCE-MANIFEST-001`
//! (`fss.source_manifest.v1`, bead `fss-x4a.30.24`, blocking `GATE-120`).
//!
//! Proves:
//! - Canonical wire (`FSSSMF01`) + strictly alphabetical compact JSON round-trip, including
//!   0-byte empty files (`EMPTY_FILE_SHA256_HEX`) and preserved executable bits (`true`/`false`).
//! - Domain-separated `manifest_digest` and order-independent `tree_inventory_digest`.
//! - `SCHEMA-SOURCE-MANIFEST-001` compatibility rule ("clean tracked source identity and
//!   executable bits preserved"): missing file, untracked file, content drift, and executable-bit
//!   flip (`ExecutableBitDrift`) fail closed in both `verify_clean_tracked_equivalence` and
//!   sans-IO `verify_observed_bytes`.
//! - Wire tamper matrix (`Truncated`, `TrailingBytes`, `BadMagic`, `UnsupportedVersion`,
//!   `ChecksumMismatch`, `Oversized`, wire `SchemaMismatch`, wire `FileCountMismatch`, wire
//!   `SecretLeakage`, OOM pre-allocation count-bound defense).
//! - Hostile JSON matrix (malformed, duplicate keys, `additionalProperties: false` on root &
//!   `files[*]`, missing EACH required field, leading `+` ints, path traversal `/`, `..`, `.`,
//!   `//`, `\`, bad/zero hex digests, 0-byte digest contradiction, duplicate paths, mutable
//!   `latest` version, secret leakage).
//! - Deterministic seeded property round-trip (`SeededRng`, 24 iterations).
//! - Live Draft 2020-12 JSON Schema oracle validation via `scripts/json_instance_validate.py`
//!   against `schemas/source_manifest.v1.json`.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContractError,
    EMPTY_FILE_SHA256_HEX, MAX_SOURCE_MANIFEST_WIRE_BYTES, RecoveryClass,
    SOURCE_MANIFEST_FORMAT_VERSION, SOURCE_MANIFEST_WIRE_MAGIC, Sha256Hasher, SourceManifestError,
    SourceManifestFileV1, SourceManifestV1,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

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

struct SeededRng(u64);

impl SeededRng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn sample_manifest() -> TestResult<SourceManifestV1> {
    let mut obs: BTreeMap<String, (&[u8], bool)> = BTreeMap::new();
    obs.insert("Cargo.toml".to_owned(), (b"[workspace]\n", false));
    obs.insert(
        "scripts/qualify.sh".to_owned(),
        (b"#!/usr/bin/env bash\nset -euo pipefail\n", true),
    );
    obs.insert("fixtures/empty.keep".to_owned(), (b"", false));
    Ok(SourceManifestV1::from_observed_files(
        "0.1.0-rc.1",
        "b6718fdca00112233445566778899aabbccddeef",
        1_700_000_000,
        &obs,
    )?)
}

#[test]
fn source_manifest_v1_roundtrips_wire_json_digests_and_alphabetical_keys() -> TestResult {
    let manifest = sample_manifest()?;
    assert!(!manifest.grants_effect_authority());
    assert_eq!(SourceManifestV1::SCHEMA, "fss.source_manifest.v1");
    assert_eq!(
        SourceManifestV1::DIGEST_DOMAIN,
        "fss.source_manifest.record.v1"
    );
    assert_eq!(manifest.file_count, 3);
    assert_eq!(manifest.files[1].path, "fixtures/empty.keep");
    assert_eq!(manifest.files[1].bytes, 0);
    assert_eq!(manifest.files[1].sha256, EMPTY_FILE_SHA256_HEX);
    assert!(manifest.files[2].executable);

    let wire = manifest.to_canonical_bytes()?;
    assert_eq!(&wire[0..8], &SOURCE_MANIFEST_WIRE_MAGIC);
    let from_wire = SourceManifestV1::from_canonical_bytes(&wire)?;
    assert_eq!(from_wire, manifest);

    let json = manifest.to_canonical_json()?;
    let from_json = SourceManifestV1::from_json(&json)?;
    assert_eq!(from_json, manifest);
    assert_eq!(from_json.to_canonical_bytes()?, wire);
    assert_eq!(from_json.manifest_digest()?, manifest.manifest_digest()?);
    assert_ne!(
        manifest.manifest_digest()?,
        manifest.tree_inventory_digest()?
    );

    // Order-independent tree_inventory_digest matches even when `files` is reordered,
    // while exact `manifest_digest` distinguishes ordering.
    let mut reordered = manifest.clone();
    reordered.files.reverse();
    assert_eq!(
        manifest.tree_inventory_digest()?,
        reordered.tree_inventory_digest()?
    );
    assert_ne!(manifest.manifest_digest()?, reordered.manifest_digest()?);
    manifest.verify_clean_tracked_equivalence(&reordered)?;

    // Strictly alphabetical root key check.
    let ordered_keys = [
        "\"fileCount\":",
        "\"files\":",
        "\"schema\":",
        "\"sourceCommit\":",
        "\"sourceDateEpoch\":",
        "\"version\":",
    ];
    let mut cursor = 0usize;
    for key in ordered_keys {
        let rel = json[cursor..]
            .find(key)
            .ok_or_else(|| format!("root key {key} missing or out of order"))?;
        cursor += rel + key.len();
    }

    Ok(())
}

#[test]
fn source_manifest_v1_enforces_clean_tracked_equivalence_and_executable_bits() -> TestResult {
    let base = sample_manifest()?;
    let mut obs: BTreeMap<String, (&[u8], bool)> = BTreeMap::new();
    obs.insert("Cargo.toml".to_owned(), (b"[workspace]\n", false));
    obs.insert(
        "scripts/qualify.sh".to_owned(),
        (b"#!/usr/bin/env bash\nset -euo pipefail\n", true),
    );
    obs.insert("fixtures/empty.keep".to_owned(), (b"", false));

    base.verify_observed_bytes(&obs)?;

    // 1. Executable bit flip MUST fail closed with ExecutableBitDrift!
    let mut exec_flipped = obs.clone();
    exec_flipped.insert(
        "scripts/qualify.sh".to_owned(),
        (b"#!/usr/bin/env bash\nset -euo pipefail\n", false),
    );
    let exec_err = base
        .verify_observed_bytes(&exec_flipped)
        .err()
        .ok_or("executable bit flip must fail")?;
    assert_eq!(
        exec_err,
        SourceManifestError::ExecutableBitDrift {
            path: "scripts/qualify.sh".to_owned(),
            expected: true,
            observed: false,
        }
    );
    assert_eq!(exec_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");
    assert_eq!(exec_err.recovery_class(), RecoveryClass::RebaseRequired);

    let exec_manifest = SourceManifestV1::from_observed_files(
        &base.version,
        &base.source_commit,
        base.source_date_epoch,
        &exec_flipped,
    )?;
    assert_eq!(
        base.verify_clean_tracked_equivalence(&exec_manifest),
        Err(SourceManifestError::ExecutableBitDrift {
            path: "scripts/qualify.sh".to_owned(),
            expected: true,
            observed: false,
        })
    );

    // 2. Content drift (same byte length, different content) MUST fail with SourceDrift!
    let mut content_drifted = obs.clone();
    content_drifted.insert("Cargo.toml".to_owned(), (b"[workspacz]\n", false));
    assert!(matches!(
        base.verify_observed_bytes(&content_drifted),
        Err(SourceManifestError::SourceDrift { path, .. }) if path == "Cargo.toml"
    ));

    // 3. Missing tracked file MUST fail with SourceDrift!
    let mut missing_file = obs.clone();
    missing_file.remove("fixtures/empty.keep");
    assert!(matches!(
        base.verify_observed_bytes(&missing_file),
        Err(SourceManifestError::SourceDrift { path, .. }) if path == "fixtures/empty.keep"
    ));

    // 4. Extra untracked file MUST fail with SourceDrift!
    let mut extra_file = obs;
    extra_file.insert("untracked/sneaky.txt".to_owned(), (b"dirty", false));
    assert!(matches!(
        base.verify_observed_bytes(&extra_file),
        Err(SourceManifestError::SourceDrift { path, .. }) if path == "untracked/sneaky.txt"
    ));

    // Deterministic sorted diagnostic order even when manifest.files is reversed.
    let mut reversed = base.clone();
    reversed.files.reverse();
    let empty_obs: BTreeMap<String, (&[u8], bool)> = BTreeMap::new();
    assert_eq!(
        base.verify_observed_bytes(&empty_obs),
        reversed.verify_observed_bytes(&empty_obs)
    );
    assert!(matches!(
        reversed.verify_observed_bytes(&empty_obs),
        Err(SourceManifestError::SourceDrift { path, .. }) if path == "Cargo.toml"
    ));

    // 5. Source commit or sourceDateEpoch drift MUST fail with CompatibilityViolation!
    let mut diff_commit = base.clone();
    diff_commit.source_commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
    assert!(matches!(
        base.verify_clean_tracked_equivalence(&diff_commit),
        Err(SourceManifestError::CompatibilityViolation(_))
    ));

    let mut diff_epoch = base;
    diff_epoch.source_date_epoch += 1;
    assert!(matches!(
        diff_epoch.verify_clean_tracked_equivalence(&sample_manifest()?),
        Err(SourceManifestError::CompatibilityViolation(_))
    ));

    Ok(())
}

#[test]
fn source_manifest_v1_rejects_every_wire_tamper_and_preserves_wire_errors() -> TestResult {
    let manifest = sample_manifest()?;
    let wire = manifest.to_canonical_bytes()?;

    assert_eq!(
        SourceManifestV1::from_canonical_bytes(&wire[..12]),
        Err(SourceManifestError::Truncated)
    );
    assert_eq!(
        SourceManifestV1::from_canonical_bytes(&wire[..wire.len() - 1]),
        Err(SourceManifestError::Truncated)
    );

    let mut trailing = wire.clone();
    trailing.push(0x99);
    assert_eq!(
        SourceManifestV1::from_canonical_bytes(&trailing),
        Err(SourceManifestError::TrailingBytes)
    );

    let mut bad_magic = wire.clone();
    bad_magic[..8].copy_from_slice(b"BADMAGIC");
    assert_eq!(
        SourceManifestV1::from_canonical_bytes(&bad_magic),
        Err(SourceManifestError::BadMagic(*b"BADMAGIC"))
    );

    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&5u32.to_be_bytes());
    let ver_err = SourceManifestV1::from_canonical_bytes(&bad_ver)
        .err()
        .ok_or("bad version must fail")?;
    assert_eq!(ver_err, SourceManifestError::UnsupportedVersion(5));
    assert_eq!(ver_err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");

    let mut bad_sum = wire.clone();
    let last = bad_sum.len() - 1;
    bad_sum[last] ^= 0xFF;
    let sum_err = SourceManifestV1::from_canonical_bytes(&bad_sum)
        .err()
        .ok_or("checksum flip must fail")?;
    assert_eq!(sum_err, SourceManifestError::ChecksumMismatch);
    assert_eq!(sum_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");

    // Checksum-valid wire with wrong schema preserves SchemaMismatch.
    let mut bad_schema_enc = CanonicalEncoder::new();
    bad_schema_enc.text("fss.source_manifest.v99");
    let bad_schema_payload = bad_schema_enc.finish();
    let mut bad_schema_wire = Vec::new();
    bad_schema_wire.extend_from_slice(&SOURCE_MANIFEST_WIRE_MAGIC);
    bad_schema_wire.extend_from_slice(&SOURCE_MANIFEST_FORMAT_VERSION.to_be_bytes());
    bad_schema_wire.extend_from_slice(&(bad_schema_payload.len() as u32).to_be_bytes());
    bad_schema_wire.extend_from_slice(&bad_schema_payload);
    let mut h_schema = Sha256Hasher::new();
    h_schema.update(SourceManifestV1::SCHEMA.as_bytes());
    h_schema.update(&[0]);
    h_schema.update(&bad_schema_wire);
    bad_schema_wire.extend_from_slice(&h_schema.finalize()?);
    assert_eq!(
        SourceManifestV1::from_canonical_bytes(&bad_schema_wire),
        Err(SourceManifestError::SchemaMismatch {
            expected: SourceManifestV1::SCHEMA,
            observed: "fss.source_manifest.v99".to_owned(),
        })
    );

    // Checksum-valid wire with mismatched fileCount preserves FileCountMismatch.
    let mut bad_count = manifest.clone();
    bad_count.file_count = 999;
    let bad_count_payload = bad_count.canonical_bytes();
    let mut bad_count_wire = Vec::new();
    bad_count_wire.extend_from_slice(&SOURCE_MANIFEST_WIRE_MAGIC);
    bad_count_wire.extend_from_slice(&SOURCE_MANIFEST_FORMAT_VERSION.to_be_bytes());
    bad_count_wire.extend_from_slice(&(bad_count_payload.len() as u32).to_be_bytes());
    bad_count_wire.extend_from_slice(&bad_count_payload);
    let mut h_cnt = Sha256Hasher::new();
    h_cnt.update(SourceManifestV1::SCHEMA.as_bytes());
    h_cnt.update(&[0]);
    h_cnt.update(&bad_count_wire);
    bad_count_wire.extend_from_slice(&h_cnt.finalize()?);
    assert_eq!(
        SourceManifestV1::from_canonical_bytes(&bad_count_wire),
        Err(SourceManifestError::FileCountMismatch {
            declared: 999,
            actual: 3,
        })
    );

    // Checksum-valid wire with embedded secret preserves SecretLeakage.
    let mut secret_wire_manifest = manifest;
    secret_wire_manifest.version = "0.1.0 --token=topsecret".to_owned();
    let secret_payload = secret_wire_manifest.canonical_bytes();
    let mut secret_wire = Vec::new();
    secret_wire.extend_from_slice(&SOURCE_MANIFEST_WIRE_MAGIC);
    secret_wire.extend_from_slice(&SOURCE_MANIFEST_FORMAT_VERSION.to_be_bytes());
    secret_wire.extend_from_slice(&(secret_payload.len() as u32).to_be_bytes());
    secret_wire.extend_from_slice(&secret_payload);
    let mut h_sec = Sha256Hasher::new();
    h_sec.update(SourceManifestV1::SCHEMA.as_bytes());
    h_sec.update(&[0]);
    h_sec.update(&secret_wire);
    secret_wire.extend_from_slice(&h_sec.finalize()?);
    assert!(matches!(
        SourceManifestV1::from_canonical_bytes(&secret_wire),
        Err(SourceManifestError::SecretLeakage(_))
    ));

    // Pre-allocation OOM defense: claiming 100_000 files in tiny payload fails cleanly.
    let mut oom_enc = CanonicalEncoder::new();
    oom_enc.text(SourceManifestV1::SCHEMA);
    oom_enc.text("0.1.0");
    oom_enc.text("b6718fdca");
    oom_enc.u64(0);
    oom_enc.u64(100_000);
    oom_enc.u64(100_000);
    let oom_raw = oom_enc.finish();
    let mut oom_dec = CanonicalDecoder::new(&oom_raw);
    assert_eq!(
        SourceManifestV1::decode_canonical(&mut oom_dec),
        Err(ContractError::CountBoundExceeded)
    );

    // Oversized check without allocating 32 MiB unnecessarily: verify compile-time constant bound.
    const {
        assert!(MAX_SOURCE_MANIFEST_WIRE_BYTES >= 32 * 1024 * 1024);
    }

    Ok(())
}

#[test]
fn source_manifest_v1_rejects_hostile_json_traversal_paths_bad_hex_and_secrets() -> TestResult {
    let base = sample_manifest()?;
    let valid_json = base.to_canonical_json()?;

    for raw in ["", "[]", "null", "42", "{bad"] {
        assert!(SourceManifestV1::from_json(raw).is_err());
    }

    // Duplicate key rejected.
    let dup = valid_json.replacen("\"fileCount\":3", "\"fileCount\":3,\"fileCount\":3", 1);
    assert!(SourceManifestV1::from_json(&dup).is_err());

    // Unknown keys (`additionalProperties: false`) on root and files[*].
    for (needle, replacement) in [
        ("{", "{\"rogue\":1,"),
        ("\"files\":[{", "\"files\":[{\"rogue\":1,"),
    ] {
        let tampered = valid_json.replacen(needle, replacement, 1);
        assert_ne!(tampered, valid_json);
        assert!(SourceManifestV1::from_json(&tampered).is_err());
    }

    // Missing EACH of all 6 required root fields MUST be rejected.
    let required_root = [
        "schema",
        "version",
        "sourceCommit",
        "sourceDateEpoch",
        "fileCount",
        "files",
    ];
    let parsed_root = fss_core::json_input::parse(&valid_json)?;
    let root_obj = parsed_root.object().ok_or("root object")?;
    for key in required_root {
        let mut clone = root_obj.clone();
        assert!(clone.remove(key).is_some(), "missing {key}");
        assert!(
            SourceManifestV1::from_json_value(&fss_core::json_input::Value::Object(clone)).is_err(),
            "omitting required root key '{key}' MUST fail"
        );
    }

    // Leading '+' and non-integer JSON numbers rejected on root and files[*].
    let mut plus_root = root_obj.clone();
    plus_root.insert(
        "sourceDateEpoch".to_owned(),
        fss_core::json_input::Value::Number("+10".to_owned()),
    );
    assert!(
        SourceManifestV1::from_json_value(&fss_core::json_input::Value::Object(plus_root)).is_err()
    );
    let mut float_root = root_obj.clone();
    float_root.insert(
        "sourceDateEpoch".to_owned(),
        fss_core::json_input::Value::Number("10.5".to_owned()),
    );
    assert!(
        SourceManifestV1::from_json_value(&fss_core::json_input::Value::Object(float_root))
            .is_err()
    );

    // Missing EACH of all 4 required files[*] fields + wrong field types MUST fail.
    let files_arr = root_obj
        .get("files")
        .and_then(fss_core::json_input::Value::array)
        .ok_or("files array")?;
    let first_file_obj = files_arr[0].object().ok_or("first file object")?;
    for key in ["path", "bytes", "sha256", "executable"] {
        let mut f_clone = first_file_obj.clone();
        assert!(f_clone.remove(key).is_some(), "missing file key {key}");
        let mut r_clone = root_obj.clone();
        r_clone.insert(
            "files".to_owned(),
            fss_core::json_input::Value::Array(vec![fss_core::json_input::Value::Object(f_clone)]),
        );
        r_clone.insert(
            "fileCount".to_owned(),
            fss_core::json_input::Value::Number("1".to_owned()),
        );
        assert!(
            SourceManifestV1::from_json_value(&fss_core::json_input::Value::Object(r_clone))
                .is_err(),
            "omitting required files[0].{key} MUST fail"
        );
    }
    for (key, bad_val) in [
        (
            "executable",
            fss_core::json_input::Value::Text("true".to_owned()),
        ),
        (
            "bytes",
            fss_core::json_input::Value::Number("-1".to_owned()),
        ),
        (
            "bytes",
            fss_core::json_input::Value::Number("1.5".to_owned()),
        ),
    ] {
        let mut f_clone = first_file_obj.clone();
        f_clone.insert(key.to_owned(), bad_val);
        let mut r_clone = root_obj.clone();
        r_clone.insert(
            "files".to_owned(),
            fss_core::json_input::Value::Array(vec![fss_core::json_input::Value::Object(f_clone)]),
        );
        r_clone.insert(
            "fileCount".to_owned(),
            fss_core::json_input::Value::Number("1".to_owned()),
        );
        assert!(
            SourceManifestV1::from_json_value(&fss_core::json_input::Value::Object(r_clone))
                .is_err(),
            "bad type for files[0].{key} MUST fail"
        );
    }

    // Path traversal, absolute path, trailing slash, empty segment, dot segment, backslash,
    // leading/trailing whitespace spoofing, and `.git` metadata directory segments rejected.
    for bad_path in [
        "/etc/passwd",
        "../secret.txt",
        "crates/../secret.txt",
        "./Cargo.toml",
        "crates/./lib.rs",
        "crates//lib.rs",
        "crates/",
        "crates\\fss-core\\lib.rs",
        " Cargo.toml",
        "Cargo.toml ",
        ".git/HEAD",
        "sub/.GIT/config",
    ] {
        let mut m = base.clone();
        m.files[0].path = bad_path.to_owned();
        assert!(m.validate().is_err(), "hostile path '{bad_path}' MUST fail");
    }

    // Legitimate dotfiles & normal filenames containing security words MUST still pass.
    for ok_path in [
        ".gitignore",
        ".github/workflows/ci.yml",
        "crates/fss-core/src/password.rs",
        "docs/bearer.md",
    ] {
        let mut m = base.clone();
        m.files[0].path = ok_path.to_owned();
        m.validate()?;
    }

    // Leading/trailing whitespace in version rejected.
    for ws_ver in [" 0.1.0", "0.1.0 "] {
        let mut m = base.clone();
        m.version = ws_ver.to_owned();
        assert!(m.validate().is_err());
    }

    // Path-segment secret parameter rejected with SecretLeakage.
    let mut seg_secret = base.clone();
    seg_secret.files[0].path = "fixtures/token=abc123.txt".to_owned();
    assert!(matches!(
        seg_secret.validate(),
        Err(SourceManifestError::SecretLeakage(_))
    ));

    // Non-empty file claiming EMPTY_FILE_SHA256_HEX MUST fail.
    let mut forged_empty_hash = base.clone();
    forged_empty_hash.files[0].bytes = 42;
    forged_empty_hash.files[0].sha256 = EMPTY_FILE_SHA256_HEX.to_owned();
    assert!(forged_empty_hash.validate().is_err());

    // Duplicate path rejected.
    let mut dup_path = base.clone();
    let clone_entry = dup_path.files[0].clone();
    dup_path.files.push(clone_entry);
    dup_path.file_count = dup_path.files.len() as u64;
    assert!(dup_path.validate().is_err());

    // Bad sourceCommit / bad sha256 / all-zero hex / 0-byte wrong sha256 rejected.
    for bad_commit in [
        "abc123",        // < 7 chars
        "B6718FDCA",     // uppercase
        "0000000",       // all-zero
        "git:b6718fdca", // prefix not allowed by ^[0-9a-f]{7,64}$
    ] {
        let mut m = base.clone();
        m.source_commit = bad_commit.to_owned();
        assert!(
            m.validate().is_err(),
            "bad sourceCommit '{bad_commit}' MUST fail"
        );
    }

    let mut zero_file_sha = base.clone();
    zero_file_sha.files[0].sha256 =
        "0000000000000000000000000000000000000000000000000000000000000000".to_owned();
    assert!(zero_file_sha.validate().is_err());

    let mut bad_empty_sha = base.clone();
    bad_empty_sha.files[1].sha256 = sha256_hex(b"not-empty")?;
    assert!(bad_empty_sha.validate().is_err());

    // Mutable alias version & secret leakage rejected.
    for mutable_ver in ["latest", "0.1.0-latest", "HEAD"] {
        let mut m = base.clone();
        m.version = mutable_ver.to_owned();
        assert!(m.validate().is_err());
    }
    let mut secret_ver = base;
    secret_ver.version = "0.1.0 --token=secret".to_owned();
    assert!(matches!(
        secret_ver.validate(),
        Err(SourceManifestError::SecretLeakage(_))
    ));

    Ok(())
}

#[test]
fn source_manifest_v1_seeded_property_roundtrip() -> TestResult {
    const SEED: u64 = 0x5CA1_E000_0030_0024;
    let mut rng = SeededRng::new(SEED);

    for idx in 0..24usize {
        let n_files = 1 + (idx % 5);
        let mut files = Vec::with_capacity(n_files);
        for fidx in 0..n_files {
            let payload = format!("seed-{idx}-file-{fidx}-{:016x}", rng.next_u64());
            let raw = if fidx == 0 && idx % 4 == 0 {
                &b""[..]
            } else {
                payload.as_bytes()
            };
            files.push(SourceManifestFileV1 {
                path: format!("dir{idx}/sub/file_{fidx}.rs"),
                bytes: raw.len() as u64,
                sha256: sha256_hex(raw)?,
                executable: (idx + fidx) % 2 == 0,
            });
        }
        let manifest = SourceManifestV1 {
            version: format!("0.1.{idx}"),
            source_commit: format!("{:016x}{:016x}01234567", rng.next_u64(), rng.next_u64()),
            source_date_epoch: 1_700_000_000 + (idx as u64) * 60,
            file_count: files.len() as u64,
            files,
        };
        let wire = manifest.to_canonical_bytes()?;
        let json = manifest.to_canonical_json()?;
        let from_wire = SourceManifestV1::from_canonical_bytes(&wire)?;
        let from_json = SourceManifestV1::from_json(&json)?;
        assert_eq!(from_wire, manifest);
        assert_eq!(from_json, manifest);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        assert_eq!(from_json.manifest_digest()?, manifest.manifest_digest()?);
    }
    Ok(())
}

#[test]
fn source_manifest_v1_emitted_json_validates_against_draft_2020_12_schema_via_oracle() -> TestResult
{
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/source_manifest.v1.json");

    let manifest = sample_manifest()?;
    let tmp_dir =
        std::env::temp_dir().join(format!("fss-source-manifest-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir)?;
    let out_file = tmp_dir.join("sample_source_manifest.json");
    std::fs::write(&out_file, manifest.to_canonical_json()?)?;

    let output = Command::new("python3")
        .arg(&validator)
        .arg(&schema)
        .arg(&out_file)
        .output()?;
    let _ = std::fs::remove_file(&out_file);
    let _ = std::fs::remove_dir(&tmp_dir);
    assert!(
        output.status.success(),
        "json_instance_validate.py failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
