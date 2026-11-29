#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Comprehensive contract suite for P0 `SCHEMA-RELEASE-STAGE-001`
//! (`fss.release_stage_verification.v1`, bead `fss-x4a.30.23`, blocking `GATE-120`).
//!
//! Proves:
//! - Canonical wire (`FSSRSV01`) + strictly alphabetical compact JSON round-trip, including
//!   0-byte empty files (`EMPTY_FILE_SHA256_HEX`) and preserved executable bits (`true`/`false`).
//! - Domain-separated `stage_digest` and order-independent `inventory_digest`.
//! - `SCHEMA-RELEASE-STAGE-001` compatibility rule ("stage inventory and content digests
//!   preserved exactly"): version/target/epoch drift, missing file, extra file, content drift,
//!   and executable-bit flip (`ExecutableBitDrift`) fail closed in `verify_stage_equivalence`
//!   and sans-IO `verify_observed_stage_bytes`.
//! - Exact `STAGE_SHA256SUMS.txt` emission and cross-check (`to_stage_sha256sums_text`,
//!   `verify_stage_sha256sums_text`), rejecting missing newline, bad lines, duplicate/missing/extra
//!   paths, hash drift, and leftover atomic temp filenames.
//! - Exact `is_atomic_temp_name` parity with `scripts/qualification_receipt.py::ATOMIC_TEMP_NAME_RE`
//!   and `LeftoverAtomicTempFile` refusal across `validate`, `from_json`, wire decode, and
//!   `verify_observed_stage_bytes`.
//! - Wire tamper matrix (`Truncated`, `TrailingBytes`, `BadMagic`, `UnsupportedVersion`,
//!   `ChecksumMismatch`, wire `SchemaMismatch`, wire `FileCountMismatch`, wire
//!   `LeftoverAtomicTempFile`, wire `SecretLeakage`, OOM pre-allocation count-bound defense).
//! - Hostile JSON matrix (malformed, duplicate keys, `additionalProperties: false` on root &
//!   `files[*]`, missing EACH required root & file field, wrong types, leading `+` & float ints,
//!   path traversal `/`, `..`, `.`, `//`, `\`, `.git`, leading/trailing whitespace, bad/zero hex
//!   digests, bidirectional 0-byte digest contradictions, duplicate paths, wildcard/mutable
//!   target & version, secret leakage including path-segment `dir/token=value`).
//! - Deterministic seeded property round-trip (`SeededRng`, 24 iterations).
//! - Live Draft 2020-12 JSON Schema oracle validation via `scripts/json_instance_validate.py`
//!   against `schemas/release_stage_verification.v1.json`.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContractError,
    EMPTY_FILE_SHA256_HEX, MAX_RELEASE_STAGE_VERIFICATION_WIRE_BYTES,
    RELEASE_STAGE_VERIFICATION_FORMAT_VERSION, RELEASE_STAGE_VERIFICATION_WIRE_MAGIC,
    RecoveryClass, ReleaseStageFileV1, ReleaseStageVerificationError, ReleaseStageVerificationV1,
    Sha256Hasher, is_atomic_temp_name,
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

fn wrap_wire_with_valid_checksum(payload: &[u8]) -> TestResult<Vec<u8>> {
    let mut wire = Vec::with_capacity(16 + payload.len() + 32);
    wire.extend_from_slice(&RELEASE_STAGE_VERIFICATION_WIRE_MAGIC);
    wire.extend_from_slice(&RELEASE_STAGE_VERIFICATION_FORMAT_VERSION.to_be_bytes());
    wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    wire.extend_from_slice(payload);
    let mut h = Sha256Hasher::new();
    h.update(ReleaseStageVerificationV1::SCHEMA.as_bytes());
    h.update(&[0]);
    h.update(&wire);
    wire.extend_from_slice(&h.finalize()?);
    Ok(wire)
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

fn sample_stage_receipt() -> TestResult<ReleaseStageVerificationV1> {
    let mut obs: BTreeMap<String, (&[u8], bool)> = BTreeMap::new();
    obs.insert("bin/fss".to_owned(), (b"\x7fELF-fss-stage-bin\n", true));
    obs.insert("share/README.md".to_owned(), (b"# FSS Stage\n", false));
    obs.insert("share/empty.marker".to_owned(), (b"", false));
    Ok(ReleaseStageVerificationV1::from_observed_stage_files(
        "0.1.0-rc.1",
        "aarch64-apple-darwin",
        1_700_000_000,
        &obs,
    )?)
}

#[test]
fn release_stage_v1_roundtrips_wire_json_digests_and_alphabetical_keys() -> TestResult {
    let receipt = sample_stage_receipt()?;
    assert!(!receipt.grants_effect_authority());
    assert_eq!(
        ReleaseStageVerificationV1::SCHEMA,
        "fss.release_stage_verification.v1"
    );
    assert_eq!(
        ReleaseStageVerificationV1::DIGEST_DOMAIN,
        "fss.release_stage_verification.record.v1"
    );
    assert_eq!(receipt.file_count, 3);
    assert!(receipt.files[0].executable);
    assert_eq!(receipt.files[2].bytes, 0);
    assert_eq!(receipt.files[2].sha256, EMPTY_FILE_SHA256_HEX);
    assert_eq!(
        receipt.files[2].content_digest()?.to_text(),
        format!("sha256:{EMPTY_FILE_SHA256_HEX}")
    );

    let wire = receipt.to_canonical_bytes()?;
    assert_eq!(&wire[0..8], &RELEASE_STAGE_VERIFICATION_WIRE_MAGIC);
    let from_wire = ReleaseStageVerificationV1::from_canonical_bytes(&wire)?;
    assert_eq!(from_wire, receipt);

    let json = receipt.to_canonical_json()?;
    let from_json = ReleaseStageVerificationV1::from_json(&json)?;
    assert_eq!(from_json, receipt);
    assert_eq!(from_json.to_canonical_bytes()?, wire);
    assert_eq!(from_json.stage_digest()?, receipt.stage_digest()?);
    assert_ne!(receipt.stage_digest()?, receipt.inventory_digest()?);

    // Order-independent inventory_digest matches across reordered files, while stage_digest differs.
    let mut reordered = receipt.clone();
    reordered.files.reverse();
    assert_eq!(receipt.inventory_digest()?, reordered.inventory_digest()?);
    assert_ne!(receipt.stage_digest()?, reordered.stage_digest()?);
    receipt.verify_stage_equivalence(&reordered)?;

    // Strictly alphabetical root keys.
    let ordered_keys = [
        "\"fileCount\":",
        "\"files\":",
        "\"schema\":",
        "\"sourceDateEpoch\":",
        "\"target\":",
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
fn release_stage_v1_enforces_exact_stage_equivalence_and_stage_sha256sums() -> TestResult {
    let base = sample_stage_receipt()?;
    let mut obs: BTreeMap<String, (&[u8], bool)> = BTreeMap::new();
    obs.insert("bin/fss".to_owned(), (b"\x7fELF-fss-stage-bin\n", true));
    obs.insert("share/README.md".to_owned(), (b"# FSS Stage\n", false));
    obs.insert("share/empty.marker".to_owned(), (b"", false));

    base.verify_observed_stage_bytes(&obs)?;

    // STAGE_SHA256SUMS.txt round-trip & tamper refusal.
    let sums = base.to_stage_sha256sums_text()?;
    base.verify_stage_sha256sums_text(&sums)?;
    assert!(matches!(
        base.verify_stage_sha256sums_text(sums.trim_end_matches('\n')),
        Err(ReleaseStageVerificationError::ChecksumListMismatch { .. })
    ));
    let crlf_sums = sums.replace('\n', "\r\n");
    assert!(matches!(
        base.verify_stage_sha256sums_text(&crlf_sums),
        Err(ReleaseStageVerificationError::ChecksumListMismatch { .. })
    ));
    let tampered_hash = sums.replacen(&base.files[0].sha256, &sha256_hex(b"tampered")?, 1);
    assert!(matches!(
        base.verify_stage_sha256sums_text(&tampered_hash),
        Err(ReleaseStageVerificationError::ChecksumListMismatch { .. })
    ));
    let extra_line = format!("{sums}{}  bin/sneaky\n", sha256_hex(b"extra")?);
    assert!(matches!(
        base.verify_stage_sha256sums_text(&extra_line),
        Err(ReleaseStageVerificationError::ChecksumListMismatch { .. })
    ));
    let dup_line = format!("{sums}{}  bin/fss\n", base.files[0].sha256);
    assert!(matches!(
        base.verify_stage_sha256sums_text(&dup_line),
        Err(ReleaseStageVerificationError::ChecksumListMismatch { .. })
    ));
    let missing_line: String = sums.lines().skip(1).map(|l| format!("{l}\n")).collect();
    assert!(matches!(
        base.verify_stage_sha256sums_text(&missing_line),
        Err(ReleaseStageVerificationError::ChecksumListMismatch { .. })
    ));
    let atomic_sum_line = format!(
        "{sums}{}  .verification.json.tmp.crash1\n",
        sha256_hex(b"tmp")?
    );
    assert!(matches!(
        base.verify_stage_sha256sums_text(&atomic_sum_line),
        Err(ReleaseStageVerificationError::LeftoverAtomicTempFile { .. })
    ));

    // Executable bit flip fails closed with ExecutableBitDrift.
    let mut exec_flipped = obs.clone();
    exec_flipped.insert("bin/fss".to_owned(), (b"\x7fELF-fss-stage-bin\n", false));
    let exec_err = base
        .verify_observed_stage_bytes(&exec_flipped)
        .err()
        .ok_or("executable bit flip must fail")?;
    assert_eq!(
        exec_err,
        ReleaseStageVerificationError::ExecutableBitDrift {
            path: "bin/fss".to_owned(),
            expected: true,
            observed: false,
        }
    );
    assert_eq!(exec_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");
    assert_eq!(exec_err.recovery_class(), RecoveryClass::RebaseRequired);

    let exec_receipt = ReleaseStageVerificationV1::from_observed_stage_files(
        &base.version,
        &base.target,
        base.source_date_epoch,
        &exec_flipped,
    )?;
    assert_eq!(
        base.verify_stage_equivalence(&exec_receipt),
        Err(ReleaseStageVerificationError::ExecutableBitDrift {
            path: "bin/fss".to_owned(),
            expected: true,
            observed: false,
        })
    );

    // Content drift (same byte length, different content).
    let mut content_drifted = obs.clone();
    content_drifted.insert("share/README.md".to_owned(), (b"# FSS Stagz\n", false));
    assert!(matches!(
        base.verify_observed_stage_bytes(&content_drifted),
        Err(ReleaseStageVerificationError::StageDrift { path, .. }) if path == "share/README.md"
    ));

    // Missing staged file.
    let mut missing = obs.clone();
    missing.remove("share/empty.marker");
    assert!(matches!(
        base.verify_observed_stage_bytes(&missing),
        Err(ReleaseStageVerificationError::StageDrift { path, .. }) if path == "share/empty.marker"
    ));

    // Extra unexpected staged file.
    let mut extra = obs.clone();
    extra.insert("bin/rogue".to_owned(), (b"rogue", true));
    assert!(matches!(
        base.verify_observed_stage_bytes(&extra),
        Err(ReleaseStageVerificationError::StageDrift { path, .. }) if path == "bin/rogue"
    ));

    // Leftover atomic temp file (both `/` and `\` separators) in observed stage bytes MUST fail
    // with LeftoverAtomicTempFile.
    for temp_rel in ["bin/.fss.tmp.deadbeef", "bin\\.fss.tmp.deadbeef"] {
        let mut leftover = obs.clone();
        leftover.insert(temp_rel.to_owned(), (b"partial", false));
        assert_eq!(
            base.verify_observed_stage_bytes(&leftover),
            Err(ReleaseStageVerificationError::LeftoverAtomicTempFile {
                path: temp_rel.to_owned(),
            })
        );
    }

    // Deterministic sorted diagnostic order even when receipt.files was deserialized unsorted!
    let mut reversed_receipt = base.clone();
    reversed_receipt.files.reverse();
    let empty_obs: BTreeMap<String, (&[u8], bool)> = BTreeMap::new();
    assert_eq!(
        base.verify_observed_stage_bytes(&empty_obs),
        reversed_receipt.verify_observed_stage_bytes(&empty_obs)
    );
    assert!(matches!(
        reversed_receipt.verify_observed_stage_bytes(&empty_obs),
        Err(ReleaseStageVerificationError::StageDrift { path, .. }) if path == "bin/fss"
    ));

    // Version, target, and sourceDateEpoch drift MUST fail with CompatibilityViolation.
    let mut diff_ver = base.clone();
    diff_ver.version = "0.2.0".to_owned();
    assert!(matches!(
        base.verify_stage_equivalence(&diff_ver),
        Err(ReleaseStageVerificationError::CompatibilityViolation(_))
    ));

    let mut diff_target = base.clone();
    diff_target.target = "x86_64-unknown-linux-gnu".to_owned();
    assert!(matches!(
        base.verify_stage_equivalence(&diff_target),
        Err(ReleaseStageVerificationError::CompatibilityViolation(_))
    ));

    let mut diff_epoch = base;
    diff_epoch.source_date_epoch += 1;
    assert!(matches!(
        diff_epoch.verify_stage_equivalence(&sample_stage_receipt()?),
        Err(ReleaseStageVerificationError::CompatibilityViolation(_))
    ));

    Ok(())
}

#[test]
fn release_stage_v1_atomic_temp_name_matches_qualification_receipt_regex() -> TestResult {
    for temp in [
        ".verification.json.tmp.abc12345",
        ".STAGE_SHA256SUMS.txt.tmp.x",
        ".foo.tmp.bar.tmp.baz",
    ] {
        assert!(
            is_atomic_temp_name(temp),
            "atomic temp name '{temp}' MUST match"
        );
    }
    for non_temp in [
        "verification.json.tmp.abc12345", // missing leading dot
        ".tmp.abc12345",                  // empty target before .tmp.
        "..tmp.abc12345",                 // empty target after leading dot
        ".verification.json.tmp.",        // empty suffix
        ".gitignore",
        "bin/fss",
    ] {
        assert!(
            !is_atomic_temp_name(non_temp),
            "non-temp name '{non_temp}' MUST NOT match"
        );
    }
    Ok(())
}

#[test]
fn release_stage_v1_rejects_every_wire_tamper_and_preserves_wire_errors() -> TestResult {
    let receipt = sample_stage_receipt()?;
    let wire = receipt.to_canonical_bytes()?;

    assert_eq!(
        ReleaseStageVerificationV1::from_canonical_bytes(&wire[..12]),
        Err(ReleaseStageVerificationError::Truncated)
    );
    assert_eq!(
        ReleaseStageVerificationV1::from_canonical_bytes(&wire[..wire.len() - 1]),
        Err(ReleaseStageVerificationError::Truncated)
    );

    let mut trailing = wire.clone();
    trailing.push(0xAA);
    assert_eq!(
        ReleaseStageVerificationV1::from_canonical_bytes(&trailing),
        Err(ReleaseStageVerificationError::TrailingBytes)
    );

    let mut bad_magic = wire.clone();
    bad_magic[..8].copy_from_slice(b"BADMAGIC");
    assert_eq!(
        ReleaseStageVerificationV1::from_canonical_bytes(&bad_magic),
        Err(ReleaseStageVerificationError::BadMagic(*b"BADMAGIC"))
    );

    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&9u32.to_be_bytes());
    let ver_err = ReleaseStageVerificationV1::from_canonical_bytes(&bad_ver)
        .err()
        .ok_or("bad version must fail")?;
    assert_eq!(
        ver_err,
        ReleaseStageVerificationError::UnsupportedVersion(9)
    );
    assert_eq!(ver_err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");

    let mut bad_sum = wire.clone();
    let last = bad_sum.len() - 1;
    bad_sum[last] ^= 0xFF;
    let sum_err = ReleaseStageVerificationV1::from_canonical_bytes(&bad_sum)
        .err()
        .ok_or("checksum flip must fail")?;
    assert_eq!(sum_err, ReleaseStageVerificationError::ChecksumMismatch);
    assert_eq!(sum_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");

    // Checksum-valid wire with wrong schema preserves SchemaMismatch.
    let mut bad_schema_enc = CanonicalEncoder::new();
    bad_schema_enc.text("fss.release_stage_verification.v99");
    let bad_schema_wire = wrap_wire_with_valid_checksum(&bad_schema_enc.finish())?;
    assert_eq!(
        ReleaseStageVerificationV1::from_canonical_bytes(&bad_schema_wire),
        Err(ReleaseStageVerificationError::SchemaMismatch {
            expected: ReleaseStageVerificationV1::SCHEMA,
            observed: "fss.release_stage_verification.v99".to_owned(),
        })
    );

    // Checksum-valid wire with mismatched fileCount preserves FileCountMismatch.
    let mut bad_count = receipt.clone();
    bad_count.file_count = 777;
    let bad_count_wire = wrap_wire_with_valid_checksum(&bad_count.canonical_bytes())?;
    assert_eq!(
        ReleaseStageVerificationV1::from_canonical_bytes(&bad_count_wire),
        Err(ReleaseStageVerificationError::FileCountMismatch {
            declared: 777,
            actual: 3,
        })
    );

    // Checksum-valid wire with atomic temp file preserves LeftoverAtomicTempFile.
    let mut temp_wire_receipt = receipt.clone();
    temp_wire_receipt.files[0].path = "bin/.fss.tmp.crash99".to_owned();
    let temp_wire = wrap_wire_with_valid_checksum(&temp_wire_receipt.canonical_bytes())?;
    assert_eq!(
        ReleaseStageVerificationV1::from_canonical_bytes(&temp_wire),
        Err(ReleaseStageVerificationError::LeftoverAtomicTempFile {
            path: "bin/.fss.tmp.crash99".to_owned(),
        })
    );

    // Checksum-valid wire with embedded secret preserves SecretLeakage.
    let mut secret_wire_receipt = receipt;
    secret_wire_receipt.version = "0.1.0 --token=topsecret".to_owned();
    let secret_wire = wrap_wire_with_valid_checksum(&secret_wire_receipt.canonical_bytes())?;
    assert!(matches!(
        ReleaseStageVerificationV1::from_canonical_bytes(&secret_wire),
        Err(ReleaseStageVerificationError::SecretLeakage(_))
    ));

    // Pre-allocation OOM defense: claiming 100_000 files in tiny payload fails cleanly.
    let mut oom_enc = CanonicalEncoder::new();
    oom_enc.text(ReleaseStageVerificationV1::SCHEMA);
    oom_enc.text("0.1.0");
    oom_enc.text("aarch64-apple-darwin");
    oom_enc.u64(0);
    oom_enc.u64(100_000);
    oom_enc.u64(100_000);
    let oom_raw = oom_enc.finish();
    let mut oom_dec = CanonicalDecoder::new(&oom_raw);
    assert_eq!(
        ReleaseStageVerificationV1::decode_canonical(&mut oom_dec),
        Err(ContractError::CountBoundExceeded)
    );

    const {
        assert!(MAX_RELEASE_STAGE_VERIFICATION_WIRE_BYTES >= 32 * 1024 * 1024);
    }

    Ok(())
}

#[test]
fn release_stage_v1_rejects_hostile_json_paths_targets_digests_and_secrets() -> TestResult {
    let base = sample_stage_receipt()?;
    let valid_json = base.to_canonical_json()?;

    for raw in ["", "[]", "null", "42", "{bad"] {
        assert!(ReleaseStageVerificationV1::from_json(raw).is_err());
    }

    // Duplicate key rejected.
    let dup = valid_json.replacen("\"fileCount\":3", "\"fileCount\":3,\"fileCount\":3", 1);
    assert!(ReleaseStageVerificationV1::from_json(&dup).is_err());

    // Unknown keys (`additionalProperties: false`) on root and files[*].
    for (needle, replacement) in [
        ("{", "{\"rogue\":1,"),
        ("\"files\":[{", "\"files\":[{\"rogue\":1,"),
    ] {
        let tampered = valid_json.replacen(needle, replacement, 1);
        assert_ne!(tampered, valid_json);
        assert!(ReleaseStageVerificationV1::from_json(&tampered).is_err());
    }

    // Missing EACH of all 6 required root fields MUST fail.
    let parsed_root = fss_core::json_input::parse(&valid_json)?;
    let root_obj = parsed_root.object().ok_or("root object")?;
    for key in [
        "schema",
        "version",
        "target",
        "sourceDateEpoch",
        "fileCount",
        "files",
    ] {
        let mut clone = root_obj.clone();
        assert!(clone.remove(key).is_some(), "missing {key}");
        assert!(
            ReleaseStageVerificationV1::from_json_value(&fss_core::json_input::Value::Object(
                clone
            ))
            .is_err(),
            "omitting required root key '{key}' MUST fail"
        );
    }

    // Leading '+' and float JSON integers rejected.
    for bad_num in ["+10", "10.5", "-1"] {
        let mut clone = root_obj.clone();
        clone.insert(
            "sourceDateEpoch".to_owned(),
            fss_core::json_input::Value::Number(bad_num.to_owned()),
        );
        assert!(
            ReleaseStageVerificationV1::from_json_value(&fss_core::json_input::Value::Object(
                clone
            ))
            .is_err()
        );
    }

    // Missing EACH of all 4 required files[*] fields + wrong types MUST fail.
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
            ReleaseStageVerificationV1::from_json_value(&fss_core::json_input::Value::Object(
                r_clone
            ))
            .is_err(),
            "omitting files[0].{key} MUST fail"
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
            ReleaseStageVerificationV1::from_json_value(&fss_core::json_input::Value::Object(
                r_clone
            ))
            .is_err()
        );
    }

    // Hostile paths rejected; legitimate dotfiles & normal security-word filenames accepted.
    for bad_path in [
        "/usr/bin/fss",
        "../bin/fss",
        "bin/../fss",
        "./bin/fss",
        "bin/./fss",
        "bin//fss",
        "bin/",
        "bin\\fss",
        " bin/fss",
        "bin/fss ",
        ".git/HEAD",
        "sub/.GIT/config",
    ] {
        let mut m = base.clone();
        m.files[0].path = bad_path.to_owned();
        assert!(m.validate().is_err(), "hostile path '{bad_path}' MUST fail");
    }
    for ok_path in [
        ".gitignore",
        "share/password.md",
        "share/bearer.txt",
        ".github/release.yml",
    ] {
        let mut m = base.clone();
        m.files[0].path = ok_path.to_owned();
        m.validate()?;
    }

    // Atomic temp filename rejected with LeftoverAtomicTempFile.
    let mut temp_path = base.clone();
    temp_path.files[0].path = "bin/.fss.tmp.xyz987".to_owned();
    assert_eq!(
        temp_path.validate(),
        Err(ReleaseStageVerificationError::LeftoverAtomicTempFile {
            path: "bin/.fss.tmp.xyz987".to_owned(),
        })
    );

    // Bidirectional empty-file SHA-256 checks + all-zero SHA-256 + duplicate path.
    let mut forged_empty = base.clone();
    forged_empty.files[0].bytes = 42;
    forged_empty.files[0].sha256 = EMPTY_FILE_SHA256_HEX.to_owned();
    assert!(forged_empty.validate().is_err());

    let mut bad_zero_bytes = base.clone();
    bad_zero_bytes.files[2].sha256 = sha256_hex(b"not-empty")?;
    assert!(bad_zero_bytes.validate().is_err());

    let mut zero_sha = base.clone();
    zero_sha.files[0].sha256 =
        "0000000000000000000000000000000000000000000000000000000000000000".to_owned();
    assert!(zero_sha.validate().is_err());

    let mut dup_path = base.clone();
    let cloned = dup_path.files[0].clone();
    dup_path.files.push(cloned);
    dup_path.file_count = dup_path.files.len() as u64;
    assert!(dup_path.validate().is_err());

    // Hostile targets (wildcards, whitespace, slashes, mutable aliases) and mutable/whitespace versions.
    for bad_target in [
        "aarch64-*",
        "x86_64-unknown-linux-?",
        "aarch64 apple darwin",
        "aarch64-apple-darwin/",
        " aarch64-apple-darwin",
        "latest",
        "any",
        "auto",
        "target:current",
    ] {
        let mut m = base.clone();
        m.target = bad_target.to_owned();
        assert!(
            m.validate().is_err(),
            "hostile target '{bad_target}' MUST fail"
        );
    }
    for bad_ver in ["latest", "0.1.0-latest", "HEAD", " 0.1.0", "0.1.0 "] {
        let mut m = base.clone();
        m.version = bad_ver.to_owned();
        assert!(m.validate().is_err());
    }

    // Secret leakage in version and path segments rejected with SecretLeakage.
    let mut seg_secret = base.clone();
    seg_secret.files[0].path = "share/token=abc123.txt".to_owned();
    assert!(matches!(
        seg_secret.validate(),
        Err(ReleaseStageVerificationError::SecretLeakage(_))
    ));
    let mut ver_secret = base;
    ver_secret.version = "0.1.0 Authorization: Bearer xyz".to_owned();
    assert!(matches!(
        ver_secret.validate(),
        Err(ReleaseStageVerificationError::SecretLeakage(_))
    ));

    Ok(())
}

#[test]
fn release_stage_v1_seeded_property_roundtrip() -> TestResult {
    const SEED: u64 = 0x5CA1_E000_0030_0023;
    let mut rng = SeededRng::new(SEED);
    let targets = [
        "aarch64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-pc-windows-msvc",
    ];

    for idx in 0..24usize {
        let n_files = 1 + (idx % 5);
        let mut files = Vec::with_capacity(n_files);
        for fidx in 0..n_files {
            let payload = format!("stage-seed-{idx}-{fidx}-{:016x}", rng.next_u64());
            let raw = if fidx == 0 && idx % 4 == 0 {
                &b""[..]
            } else {
                payload.as_bytes()
            };
            files.push(ReleaseStageFileV1 {
                path: format!("stage{idx}/asset_{fidx}.bin"),
                bytes: raw.len() as u64,
                sha256: sha256_hex(raw)?,
                executable: (idx + fidx) % 2 == 0,
            });
        }
        let receipt = ReleaseStageVerificationV1 {
            version: format!("0.1.{idx}"),
            target: targets[idx % targets.len()].to_owned(),
            source_date_epoch: 1_700_000_000 + (idx as u64) * 120,
            file_count: files.len() as u64,
            files,
        };
        let wire = receipt.to_canonical_bytes()?;
        let json = receipt.to_canonical_json()?;
        let sums = receipt.to_stage_sha256sums_text()?;
        let from_wire = ReleaseStageVerificationV1::from_canonical_bytes(&wire)?;
        let from_json = ReleaseStageVerificationV1::from_json(&json)?;
        assert_eq!(from_wire, receipt);
        assert_eq!(from_json, receipt);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        assert_eq!(from_json.stage_digest()?, receipt.stage_digest()?);
        from_json.verify_stage_sha256sums_text(&sums)?;
    }
    Ok(())
}

#[test]
fn release_stage_v1_emitted_json_validates_against_draft_2020_12_schema_via_oracle() -> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/release_stage_verification.v1.json");

    let receipt = sample_stage_receipt()?;
    let tmp_dir =
        std::env::temp_dir().join(format!("fss-release-stage-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir)?;
    let out_file = tmp_dir.join("sample_stage_verification.json");
    std::fs::write(&out_file, receipt.to_canonical_json()?)?;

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
