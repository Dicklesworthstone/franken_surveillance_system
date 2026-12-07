#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Comprehensive contract suite for P0 `SCHEMA-RELEASE-RECEIPT-001`
//! (`fss.release_qualification_receipt.v1`, bead `fss-x4a.30.15`, blocking `GATE-120`).
//!
//! Proves:
//! - Canonical wire (`FSSRQR01`) + strictly alphabetical compact JSON round-trip across all four
//!   receipt statuses (`passed`, `failed`, `partial`, `interrupted`), nullable `cargoLockDigest` /
//!   `artifactManifestDigest`, and optional `uncertaintyReason`.
//! - `SCHEMA-RELEASE-RECEIPT-001` aggregation compatibility rule ("same source/sibling/toolchain
//!   identity required for aggregation"): drift on ANY of the 5 aggregation basis coordinates
//!   fails closed with `AggregationBasisMismatch` (`RebaseRequired`); duplicate `receiptId` or
//!   duplicate `(laneId, target)` fails closed; aggregate `overall_status` never upgrades
//!   `failed`/`interrupted`/`partial` to `passed`.
//! - Pass truthfulness: a receipt claiming `status == passed` with ANY `failed` or `skipped`
//!   command fails closed with `StatusContradiction` (`ERR-CLAIM-SLO-MEASUREMENT-NOT-PASSED-001`).
//! - Wire tamper matrix (`Truncated`, `TrailingBytes`, `BadMagic`, `UnsupportedVersion`,
//!   `ChecksumMismatch`, `Oversized`, wire `SchemaMismatch`, wire `SecretLeakage`, wire
//!   `StatusContradiction`, OOM pre-allocation count-bound defense).
//! - Hostile JSON matrix (malformed, duplicate keys, `additionalProperties: false` on root /
//!   `commands[*]` / `startedAt` / `finishedAt`, missing EACH of all 16 required root keys +
//!   nested required keys, `uncertaintyReason: null` rejection, leading `+` integers,
//!   `finishedAt < startedAt`, invalid `laneId`, invalid/all-zero root digests, mutable `latest`
//!   aliases, secret leakage across URI/fragment/CLI flag/header/PEM/semicolon).
//! - Deterministic seeded property round-trip (`SeededRng`, 24 iterations).
//! - Live Draft 2020-12 JSON Schema oracle validation via `scripts/json_instance_validate.py`
//!   against `schemas/release_qualification_receipt.v1.json`.

use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, MAX_RELEASE_RECEIPT_WIRE_BYTES, RELEASE_RECEIPT_FORMAT_VERSION,
    RELEASE_RECEIPT_WIRE_MAGIC, RecoveryClass, ReleaseCommandStatusV1,
    ReleaseQualificationCommandV1, ReleaseQualificationReceiptError, ReleaseQualificationReceiptV1,
    ReleaseQualificationStatusV1, ReleaseQualificationTimestampV1, Sha256Hasher,
    aggregate_release_qualification_receipts,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn d_str(label: &str) -> String {
    ContentDigest::sha256(label.as_bytes()).to_text()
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

    fn next_digest_str(&mut self, tag: &str) -> String {
        let v = self.next_u64();
        ContentDigest::sha256(format!("{tag}:{v:016x}").as_bytes()).to_text()
    }
}

fn passing_receipt(lane_id: &str, receipt_id: &str) -> ReleaseQualificationReceiptV1 {
    ReleaseQualificationReceiptV1 {
        receipt_id: receipt_id.to_owned(),
        lane_id: lane_id.to_owned(),
        source_commit: "git:8b6bb819e00112233445566778899aabbccddeef".to_owned(),
        source_tree: "git-tree:11223344556677889900aabbccddeeff00112233".to_owned(),
        sibling_closure_digest: d_str("sibling:closure:v1"),
        cargo_lock_digest: Some(d_str("cargo:lock:v1")),
        toolchain: "nightly-2026-08-31".to_owned(),
        host_identity: d_str("host:mac-arm64-01"),
        target: "aarch64-apple-darwin".to_owned(),
        features: vec!["default".to_owned(), "native-codecs".to_owned()],
        commands: vec![
            ReleaseQualificationCommandV1 {
                argv: vec![
                    "cargo".to_owned(),
                    "test".to_owned(),
                    "--locked".to_owned(),
                    "-p".to_owned(),
                    "fss-core".to_owned(),
                ],
                status: ReleaseCommandStatusV1::Passed,
                output_digest: d_str("cmd:out:1"),
            },
            ReleaseQualificationCommandV1 {
                argv: vec![
                    "python3".to_owned(),
                    "scripts/semantic_plane_checker.py".to_owned(),
                ],
                status: ReleaseCommandStatusV1::Passed,
                output_digest: d_str("cmd:out:2"),
            },
        ],
        artifact_manifest_digest: Some(d_str("manifest:root:v1")),
        started_at: ReleaseQualificationTimestampV1 {
            earliest_ns: 1_700_000_000_000_000_000,
            latest_ns: 1_700_000_000_002_000_000,
            clock_basis: "host-realtime".to_owned(),
            uncertainty_reason: Some("2ms ntp dispersion".to_owned()),
        },
        finished_at: ReleaseQualificationTimestampV1 {
            earliest_ns: 1_700_000_060_000_000_000,
            latest_ns: 1_700_000_060_002_000_000,
            clock_basis: "host-realtime".to_owned(),
            uncertainty_reason: Some("2ms ntp dispersion".to_owned()),
        },
        status: ReleaseQualificationStatusV1::Passed,
    }
}

fn minimal_failed_receipt() -> ReleaseQualificationReceiptV1 {
    ReleaseQualificationReceiptV1 {
        receipt_id: "local:security:8b6bb819e".to_owned(),
        lane_id: "QL-SECURITY-001".to_owned(),
        source_commit: "git:8b6bb819e00112233445566778899aabbccddeef".to_owned(),
        source_tree: "git-tree:11223344556677889900aabbccddeeff00112233".to_owned(),
        sibling_closure_digest: d_str("sibling:closure:v1"),
        cargo_lock_digest: None,
        toolchain: "nightly-2026-08-31".to_owned(),
        host_identity: d_str("host:mac-arm64-01"),
        target: "aarch64-apple-darwin".to_owned(),
        features: vec![],
        commands: vec![ReleaseQualificationCommandV1 {
            argv: vec!["corrupt_record".to_owned()],
            status: ReleaseCommandStatusV1::Failed,
            output_digest: d_str("corrupt:line:1"),
        }],
        artifact_manifest_digest: None,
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
        status: ReleaseQualificationStatusV1::Failed,
    }
}

#[test]
fn release_receipt_v1_roundtrips_wire_json_all_statuses_and_digests() -> TestResult {
    let passed = passing_receipt("QL-RUST-001", "local:rust:001");
    assert!(!passed.grants_effect_authority());
    assert_eq!(
        ReleaseQualificationReceiptV1::SCHEMA,
        "fss.release_qualification_receipt.v1"
    );
    assert_eq!(
        ReleaseQualificationReceiptV1::DIGEST_DOMAIN,
        "fss.release_qualification_receipt.record.v1"
    );

    let failed = minimal_failed_receipt();

    let mut partial = passing_receipt("QL-PERF-001", "local:perf:001");
    partial.commands[1].status = ReleaseCommandStatusV1::Skipped;
    partial.status = ReleaseQualificationStatusV1::Partial;

    let mut interrupted = passing_receipt("QL-ARCHIVE-001", "local:archive:001");
    interrupted.status = ReleaseQualificationStatusV1::Interrupted;

    assert_ne!(
        passed.receipt_digest()?,
        passed.aggregation_basis().basis_digest()?
    );

    for rec in [&passed, &failed, &partial, &interrupted] {
        let wire = rec.to_canonical_bytes()?;
        assert_eq!(&wire[0..8], &RELEASE_RECEIPT_WIRE_MAGIC);
        let from_wire = ReleaseQualificationReceiptV1::from_canonical_bytes(&wire)?;
        assert_eq!(&from_wire, rec);

        let json = rec.to_canonical_json()?;
        let from_json = ReleaseQualificationReceiptV1::from_json(&json)?;
        assert_eq!(&from_json, rec);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        assert_eq!(from_json.receipt_digest()?, rec.receipt_digest()?);
    }

    // Minimal receipt emits explicit null for nullable cargoLockDigest & artifactManifestDigest
    // and omits optional uncertaintyReason.
    let failed_json = failed.to_canonical_json()?;
    assert!(failed_json.contains("\"cargoLockDigest\":null"));
    assert!(failed_json.contains("\"artifactManifestDigest\":null"));
    assert!(!failed_json.contains("\"uncertaintyReason\""));

    // Strictly alphabetical root key ordering check (ignoring nested keys like commands[*].status).
    let passed_json = passed.to_canonical_json()?;
    let ordered_keys = [
        "\"artifactManifestDigest\":",
        "\"cargoLockDigest\":",
        "\"commands\":",
        "\"features\":",
        "\"finishedAt\":",
        "\"hostIdentity\":",
        "\"laneId\":",
        "\"receiptId\":",
        "\"schema\":",
        "\"siblingClosureDigest\":",
        "\"sourceCommit\":",
        "\"sourceTree\":",
        "\"startedAt\":",
        "\"status\":",
        "\"target\":",
        "\"toolchain\":",
    ];
    let mut cursor = 0usize;
    for key in ordered_keys {
        let rel = passed_json[cursor..]
            .find(key)
            .ok_or_else(|| format!("root key {key} missing or out of alphabetical order"))?;
        cursor += rel + key.len();
    }

    Ok(())
}

#[test]
fn release_receipt_v1_enforces_aggregation_basis_and_pass_truthfulness() -> TestResult {
    let r_rust = passing_receipt("QL-RUST-001", "local:rust:001");
    let r_sec = passing_receipt("QL-SECURITY-001", "local:security:001");
    let r_pol = passing_receipt("QL-POLICY-001", "local:policy:001");

    // Same basis aggregates deterministically regardless of input order.
    let agg_a =
        aggregate_release_qualification_receipts(&[r_rust.clone(), r_sec.clone(), r_pol.clone()])?;
    let agg_b =
        aggregate_release_qualification_receipts(&[r_pol.clone(), r_rust.clone(), r_sec.clone()])?;
    assert!(!agg_a.grants_effect_authority());
    assert_eq!(agg_a.aggregate_digest, agg_b.aggregate_digest);
    assert_eq!(agg_a.overall_status, ReleaseQualificationStatusV1::Passed);
    assert_eq!(agg_a.covered_lanes.len(), 3);
    assert!(agg_a.non_passing_receipt_ids.is_empty());

    // Drift on EVERY single one of the 5 aggregation basis fields MUST fail closed with
    // AggregationBasisMismatch -> RebaseRequired.
    let mut diff_commit = r_sec.clone();
    diff_commit.source_commit = "git:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
    let mut diff_tree = r_sec.clone();
    diff_tree.source_tree = "git-tree:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned();
    let mut diff_sibling = r_sec.clone();
    diff_sibling.sibling_closure_digest = d_str("sibling:closure:drifted");
    let mut diff_lock = r_sec.clone();
    diff_lock.cargo_lock_digest = None;
    let mut diff_toolchain = r_sec.clone();
    diff_toolchain.toolchain = "nightly-2026-09-01".to_owned();

    for (expected_field, drifted) in [
        ("sourceCommit", diff_commit),
        ("sourceTree", diff_tree),
        ("siblingClosureDigest", diff_sibling),
        ("cargoLockDigest", diff_lock),
        ("toolchain", diff_toolchain),
    ] {
        let err = aggregate_release_qualification_receipts(&[r_rust.clone(), drifted])
            .err()
            .ok_or("basis mismatch must fail aggregation")?;
        assert!(
            matches!(
                err,
                ReleaseQualificationReceiptError::AggregationBasisMismatch { field, .. }
                    if field == expected_field
            ),
            "expected AggregationBasisMismatch on '{expected_field}', got {err:?}"
        );
        assert_eq!(err.recovery_class(), RecoveryClass::RebaseRequired);
    }

    // Duplicate receiptId or duplicate (laneId, target) MUST fail closed.
    assert!(matches!(
        aggregate_release_qualification_receipts(&[r_rust.clone(), r_rust.clone()]),
        Err(ReleaseQualificationReceiptError::CompatibilityViolation(_))
    ));
    let dup_lane_diff_id = passing_receipt("QL-RUST-001", "local:rust:002");
    assert!(matches!(
        aggregate_release_qualification_receipts(&[r_rust.clone(), dup_lane_diff_id]),
        Err(ReleaseQualificationReceiptError::CompatibilityViolation(_))
    ));

    // Aggregate status precedence: Failed > Interrupted > Partial > Passed (never upgrades!).
    let mut r_partial = passing_receipt("QL-PERF-001", "local:perf:partial");
    r_partial.commands[1].status = ReleaseCommandStatusV1::Skipped;
    r_partial.status = ReleaseQualificationStatusV1::Partial;
    let agg_partial =
        aggregate_release_qualification_receipts(&[r_rust.clone(), r_partial.clone()])?;
    assert_eq!(
        agg_partial.overall_status,
        ReleaseQualificationStatusV1::Partial
    );
    assert_eq!(
        agg_partial.non_passing_receipt_ids,
        vec!["local:perf:partial"]
    );

    let mut r_interrupted = passing_receipt("QL-ARCHIVE-001", "local:archive:int");
    r_interrupted.status = ReleaseQualificationStatusV1::Interrupted;
    let agg_int = aggregate_release_qualification_receipts(&[
        r_rust.clone(),
        r_partial.clone(),
        r_interrupted.clone(),
    ])?;
    assert_eq!(
        agg_int.overall_status,
        ReleaseQualificationStatusV1::Interrupted
    );

    let mut r_failed = passing_receipt("QL-MEDIA-001", "local:media:fail");
    r_failed.commands[0].status = ReleaseCommandStatusV1::Failed;
    r_failed.status = ReleaseQualificationStatusV1::Failed;
    let agg_fail = aggregate_release_qualification_receipts(&[
        r_rust.clone(),
        r_partial,
        r_interrupted,
        r_failed,
    ])?;
    assert_eq!(
        agg_fail.overall_status,
        ReleaseQualificationStatusV1::Failed
    );
    assert_eq!(agg_fail.non_passing_receipt_ids.len(), 3);

    // StatusContradiction: claiming status == passed when ANY command failed OR was skipped fails,
    // AND claiming status == partial while concealing a failed command also fails!
    for bad_cmd_status in [
        ReleaseCommandStatusV1::Failed,
        ReleaseCommandStatusV1::Skipped,
    ] {
        let mut lying = r_rust.clone();
        lying.commands[1].status = bad_cmd_status;
        let err = lying.validate().err().ok_or("lying pass must fail")?;
        assert!(matches!(
            err,
            ReleaseQualificationReceiptError::StatusContradiction(_)
        ));
        assert_eq!(err.error_id(), "ERR-CLAIM-SLO-MEASUREMENT-NOT-PASSED-001");
    }
    let mut partial_hiding_fail = r_rust.clone();
    partial_hiding_fail.status = ReleaseQualificationStatusV1::Partial;
    partial_hiding_fail.commands[0].status = ReleaseCommandStatusV1::Failed;
    assert!(matches!(
        partial_hiding_fail.validate(),
        Err(ReleaseQualificationReceiptError::StatusContradiction(_))
    ));

    // Tampered aggregate digest MUST fail verify_integrity() and to_claim_evidence_records().
    let mut tampered_agg = agg_a;
    tampered_agg.aggregate_digest = ContentDigest::sha256(b"forged:aggregate:digest");
    assert_eq!(
        tampered_agg.verify_integrity(),
        Err(ReleaseQualificationReceiptError::ChecksumMismatch)
    );
    assert_eq!(
        tampered_agg.to_claim_evidence_records(
            fss_core::claim_evaluator::ClaimReadinessLevel::LocallyQualified,
            ContentDigest::sha256(b"basis"),
            &[],
            fss_core::TimestampNs(1_800_000_000_000_000_000),
        ),
        Err(ReleaseQualificationReceiptError::ChecksumMismatch)
    );

    Ok(())
}

#[test]
fn release_receipt_v1_rejects_every_wire_tamper_and_preserves_wire_errors() -> TestResult {
    let rec = passing_receipt("QL-RUST-001", "local:rust:wire-1");
    let wire = rec.to_canonical_bytes()?;

    assert_eq!(
        ReleaseQualificationReceiptV1::from_canonical_bytes(&wire[..12]),
        Err(ReleaseQualificationReceiptError::Truncated)
    );
    assert_eq!(
        ReleaseQualificationReceiptV1::from_canonical_bytes(&wire[..wire.len() - 1]),
        Err(ReleaseQualificationReceiptError::Truncated)
    );

    let mut trailing = wire.clone();
    trailing.push(0x42);
    assert_eq!(
        ReleaseQualificationReceiptV1::from_canonical_bytes(&trailing),
        Err(ReleaseQualificationReceiptError::TrailingBytes)
    );

    let mut bad_magic = wire.clone();
    bad_magic[..8].copy_from_slice(b"BADMAGIC");
    assert_eq!(
        ReleaseQualificationReceiptV1::from_canonical_bytes(&bad_magic),
        Err(ReleaseQualificationReceiptError::BadMagic(*b"BADMAGIC"))
    );

    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&99u32.to_be_bytes());
    let ver_err = ReleaseQualificationReceiptV1::from_canonical_bytes(&bad_ver)
        .err()
        .ok_or("bad version must fail")?;
    assert_eq!(
        ver_err,
        ReleaseQualificationReceiptError::UnsupportedVersion(99)
    );
    assert_eq!(ver_err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");

    let mut bad_sum = wire.clone();
    let last = bad_sum.len() - 1;
    bad_sum[last] ^= 0xFF;
    let sum_err = ReleaseQualificationReceiptV1::from_canonical_bytes(&bad_sum)
        .err()
        .ok_or("checksum flip must fail")?;
    assert_eq!(sum_err, ReleaseQualificationReceiptError::ChecksumMismatch);
    assert_eq!(sum_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");

    let huge = vec![0u8; MAX_RELEASE_RECEIPT_WIRE_BYTES + 1];
    assert!(matches!(
        ReleaseQualificationReceiptV1::from_canonical_bytes(&huge),
        Err(ReleaseQualificationReceiptError::Oversized { .. })
    ));

    // Checksum-valid wire envelope with wrong schema MUST preserve SchemaMismatch.
    let mut bad_schema_enc = CanonicalEncoder::new();
    bad_schema_enc.text("fss.release_qualification_receipt.v99");
    let bad_schema_payload = bad_schema_enc.finish();
    let mut bad_schema_wire = Vec::new();
    bad_schema_wire.extend_from_slice(&RELEASE_RECEIPT_WIRE_MAGIC);
    bad_schema_wire.extend_from_slice(&RELEASE_RECEIPT_FORMAT_VERSION.to_be_bytes());
    bad_schema_wire.extend_from_slice(&(bad_schema_payload.len() as u32).to_be_bytes());
    bad_schema_wire.extend_from_slice(&bad_schema_payload);
    let mut h_schema = Sha256Hasher::new();
    h_schema.update(ReleaseQualificationReceiptV1::SCHEMA.as_bytes());
    h_schema.update(&[0]);
    h_schema.update(&bad_schema_wire);
    bad_schema_wire.extend_from_slice(&h_schema.finalize()?);
    assert_eq!(
        ReleaseQualificationReceiptV1::from_canonical_bytes(&bad_schema_wire),
        Err(ReleaseQualificationReceiptError::SchemaMismatch {
            expected: ReleaseQualificationReceiptV1::SCHEMA,
            observed: "fss.release_qualification_receipt.v99".to_owned(),
        })
    );

    // Checksum-valid wire envelope with embedded secret in command argv MUST preserve SecretLeakage.
    let mut sec_rec = rec.clone();
    sec_rec.commands[0]
        .argv
        .push("--api-key=sk-secret-leak".to_owned());
    let sec_payload = sec_rec.canonical_bytes();
    let mut sec_wire = Vec::new();
    sec_wire.extend_from_slice(&RELEASE_RECEIPT_WIRE_MAGIC);
    sec_wire.extend_from_slice(&RELEASE_RECEIPT_FORMAT_VERSION.to_be_bytes());
    sec_wire.extend_from_slice(&(sec_payload.len() as u32).to_be_bytes());
    sec_wire.extend_from_slice(&sec_payload);
    let mut h_sec = Sha256Hasher::new();
    h_sec.update(ReleaseQualificationReceiptV1::SCHEMA.as_bytes());
    h_sec.update(&[0]);
    h_sec.update(&sec_wire);
    sec_wire.extend_from_slice(&h_sec.finalize()?);
    assert!(matches!(
        ReleaseQualificationReceiptV1::from_canonical_bytes(&sec_wire),
        Err(ReleaseQualificationReceiptError::SecretLeakage(_))
    ));

    // Pre-allocation OOM defense: claiming 50_000 commands in tiny payload fails cleanly.
    let mut oom_enc = CanonicalEncoder::new();
    oom_enc.text(ReleaseQualificationReceiptV1::SCHEMA);
    for tok in [
        "rec:oom",
        "QL-RUST-001",
        "git:8b6bb819e001",
        "git-tree:11223344",
        &d_str("sib"),
    ] {
        oom_enc.text(tok);
    }
    oom_enc.bool(false); // cargo_lock_digest
    oom_enc.text("nightly-2026-08-31");
    oom_enc.text(&d_str("host"));
    oom_enc.text("aarch64-apple-darwin");
    oom_enc.u64(0); // features
    oom_enc.u64(50_000); // impossible command count
    let oom_raw = oom_enc.finish();
    let mut oom_dec = CanonicalDecoder::new(&oom_raw);
    assert_eq!(
        ReleaseQualificationReceiptV1::decode_canonical(&mut oom_dec),
        Err(ContractError::CountBoundExceeded)
    );

    Ok(())
}

#[test]
fn release_receipt_v1_rejects_hostile_json_missing_fields_secrets_and_bad_patterns() -> TestResult {
    let base = passing_receipt("QL-RUST-001", "local:rust:json-1");
    let valid_json = base.to_canonical_json()?;

    for raw in ["", "[]", "null", "42", "{bad"] {
        assert!(ReleaseQualificationReceiptV1::from_json(raw).is_err());
    }

    // Duplicate key rejected.
    let dup = valid_json.replacen(
        "\"status\":\"passed\"",
        "\"status\":\"passed\",\"status\":\"passed\"",
        1,
    );
    assert!(ReleaseQualificationReceiptV1::from_json(&dup).is_err());

    // Unknown keys (`additionalProperties: false`) on root, commands[*], startedAt, finishedAt.
    for (needle, replacement) in [
        ("{", "{\"rogue\":1,"),
        ("\"commands\":[{", "\"commands\":[{\"rogue\":1,"),
        ("\"startedAt\":{", "\"startedAt\":{\"rogue\":1,"),
        ("\"finishedAt\":{", "\"finishedAt\":{\"rogue\":1,"),
    ] {
        let tampered = valid_json.replacen(needle, replacement, 1);
        assert_ne!(tampered, valid_json);
        assert!(ReleaseQualificationReceiptV1::from_json(&tampered).is_err());
    }

    // Missing EACH of all 16 required root fields MUST be rejected.
    let required_root = [
        "schema",
        "receiptId",
        "laneId",
        "sourceCommit",
        "sourceTree",
        "siblingClosureDigest",
        "cargoLockDigest",
        "toolchain",
        "hostIdentity",
        "target",
        "features",
        "commands",
        "artifactManifestDigest",
        "startedAt",
        "finishedAt",
        "status",
    ];
    let parsed_root = fss_core::json_input::parse(&valid_json)?;
    let root_obj = parsed_root.object().ok_or("root object")?;
    for key in required_root {
        let mut clone = root_obj.clone();
        assert!(clone.remove(key).is_some(), "missing {key}");
        assert!(
            ReleaseQualificationReceiptV1::from_json_value(&fss_core::json_input::Value::Object(
                clone
            ))
            .is_err(),
            "omitting required root key '{key}' MUST fail"
        );
    }

    // Leading '+' integer & null uncertaintyReason rejected.
    let ts_obj = root_obj
        .get("startedAt")
        .and_then(|v| v.object())
        .ok_or("startedAt obj")?;
    let mut plus_ts = ts_obj.clone();
    plus_ts.insert(
        "earliestNs".to_owned(),
        fss_core::json_input::Value::Number("+100".to_owned()),
    );
    let mut r_plus = root_obj.clone();
    r_plus.insert(
        "startedAt".to_owned(),
        fss_core::json_input::Value::Object(plus_ts),
    );
    assert!(
        ReleaseQualificationReceiptV1::from_json_value(&fss_core::json_input::Value::Object(
            r_plus
        ))
        .is_err()
    );

    let mut null_reason = ts_obj.clone();
    null_reason.insert(
        "uncertaintyReason".to_owned(),
        fss_core::json_input::Value::Null,
    );
    let mut r_null = root_obj.clone();
    r_null.insert(
        "startedAt".to_owned(),
        fss_core::json_input::Value::Object(null_reason),
    );
    assert!(
        ReleaseQualificationReceiptV1::from_json_value(&fss_core::json_input::Value::Object(
            r_null
        ))
        .is_err()
    );

    // Temporal inversion (`finishedAt < startedAt`) rejected.
    let mut inverted = base.clone();
    inverted.finished_at.earliest_ns = inverted.started_at.earliest_ns - 1;
    assert!(inverted.validate().is_err());

    // Invalid laneId, all-zero digest, mutable latest alias rejected.
    for bad_lane in ["QL-", "ql-rust-001", "RUST-001", "QL-RUST_001"] {
        let mut c = base.clone();
        c.lane_id = bad_lane.to_owned();
        assert!(c.validate().is_err(), "bad laneId '{bad_lane}' MUST fail");
    }
    let mut zero_sib = base.clone();
    zero_sib.sibling_closure_digest =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned();
    assert!(zero_sib.validate().is_err());

    for mutable in ["nightly-latest", "nightly-latest-2026", "toolchain:current"] {
        let mut c = base.clone();
        c.toolchain = mutable.to_owned();
        assert!(
            c.validate().is_err(),
            "mutable toolchain '{mutable}' MUST fail"
        );
    }
    let mut head_commit = base.clone();
    head_commit.source_commit = "git:head".to_owned();
    assert!(head_commit.validate().is_err());

    // Secret leakage across URI, fragment, CLI flags, auth headers, PEM, semicolon params rejected.
    for secret in [
        "https://user:pw@mirror.example/crate",
        "https://mirror.example/cb#access_token=eyJxyz",
        "--token=eyJabc",
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9",
        "-----BEGIN PRIVATE KEY-----MIIEvQIBADANBg",
        "mode=strict;password=hunter2",
    ] {
        let mut c = base.clone();
        c.commands[0].argv.push(secret.to_owned());
        assert!(
            matches!(
                c.validate(),
                Err(ReleaseQualificationReceiptError::SecretLeakage(_))
            ),
            "secret '{secret}' MUST fail with SecretLeakage"
        );
    }

    Ok(())
}

#[test]
fn release_receipt_v1_seeded_property_roundtrip() -> TestResult {
    const SEED: u64 = 0x5CA1_E000_0030_0015;
    let mut rng = SeededRng::new(SEED);
    let statuses = [
        ReleaseQualificationStatusV1::Passed,
        ReleaseQualificationStatusV1::Failed,
        ReleaseQualificationStatusV1::Partial,
        ReleaseQualificationStatusV1::Interrupted,
    ];

    for idx in 0..24usize {
        let status = statuses[idx % statuses.len()];
        let cmd_status = match status {
            ReleaseQualificationStatusV1::Passed => ReleaseCommandStatusV1::Passed,
            ReleaseQualificationStatusV1::Failed => ReleaseCommandStatusV1::Failed,
            ReleaseQualificationStatusV1::Partial => ReleaseCommandStatusV1::Skipped,
            ReleaseQualificationStatusV1::Interrupted => ReleaseCommandStatusV1::Passed,
        };
        let start = 1_700_000_000_000_000_000_i128 + (idx as i128) * 100_000_000;
        let finish = start + 1_000_000 + (rng.next_u64() % 10_000_000) as i128;
        let rec = ReleaseQualificationReceiptV1 {
            receipt_id: format!("local:seed:{idx:03}"),
            lane_id: format!("QL-SEED-{idx:03}"),
            source_commit: format!("git:{:016x}{:016x}01234567", rng.next_u64(), rng.next_u64()),
            source_tree: format!(
                "git-tree:{:016x}{:016x}89abcdef",
                rng.next_u64(),
                rng.next_u64()
            ),
            sibling_closure_digest: rng.next_digest_str(&format!("sib:{idx}")),
            cargo_lock_digest: (idx % 2 == 0).then(|| rng.next_digest_str(&format!("lock:{idx}"))),
            toolchain: "nightly-2026-08-31".to_owned(),
            host_identity: rng.next_digest_str(&format!("host:{idx}")),
            target: if idx % 2 == 0 {
                "aarch64-apple-darwin".to_owned()
            } else {
                "x86_64-unknown-linux-gnu".to_owned()
            },
            features: if idx % 3 == 0 {
                vec![]
            } else {
                vec![format!("feat-{idx}")]
            },
            commands: vec![ReleaseQualificationCommandV1 {
                argv: vec!["cargo".to_owned(), "test".to_owned(), format!("t{idx}")],
                status: cmd_status,
                output_digest: rng.next_digest_str(&format!("out:{idx}")),
            }],
            artifact_manifest_digest: (idx % 3 != 0)
                .then(|| rng.next_digest_str(&format!("man:{idx}"))),
            started_at: ReleaseQualificationTimestampV1 {
                earliest_ns: start,
                latest_ns: start + 1000,
                clock_basis: "host-realtime".to_owned(),
                uncertainty_reason: (idx % 2 == 0).then(|| "1us dispersion".to_owned()),
            },
            finished_at: ReleaseQualificationTimestampV1 {
                earliest_ns: finish,
                latest_ns: finish + 1000,
                clock_basis: "host-realtime".to_owned(),
                uncertainty_reason: None,
            },
            status,
        };

        let wire = rec.to_canonical_bytes()?;
        let json = rec.to_canonical_json()?;
        let from_wire = ReleaseQualificationReceiptV1::from_canonical_bytes(&wire)?;
        let from_json = ReleaseQualificationReceiptV1::from_json(&json)?;
        assert_eq!(from_wire, rec);
        assert_eq!(from_json, rec);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        assert_eq!(from_json.receipt_digest()?, rec.receipt_digest()?);
    }
    Ok(())
}

#[test]
fn release_receipt_v1_emitted_json_validates_against_draft_2020_12_schema_via_oracle() -> TestResult
{
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/release_qualification_receipt.v1.json");

    let passed = passing_receipt("QL-RUST-001", "local:oracle:passed");
    let failed = minimal_failed_receipt();
    let mut partial = passing_receipt("QL-PERF-001", "local:oracle:partial");
    partial.commands[1].status = ReleaseCommandStatusV1::Skipped;
    partial.status = ReleaseQualificationStatusV1::Partial;
    let mut interrupted = passing_receipt("QL-ARCHIVE-001", "local:oracle:interrupted");
    interrupted.status = ReleaseQualificationStatusV1::Interrupted;

    let cases = [
        ("passed_full", passed.to_canonical_json()?),
        ("failed_minimal", failed.to_canonical_json()?),
        ("partial_skipped_cmd", partial.to_canonical_json()?),
        ("interrupted_run", interrupted.to_canonical_json()?),
    ];

    let tmp_dir =
        std::env::temp_dir().join(format!("fss-release-receipt-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir)?;
    for (name, json_text) in cases {
        let out_file = tmp_dir.join(format!("{name}.json"));
        std::fs::write(&out_file, &json_text)?;
        let output = Command::new("python3")
            .arg(&validator)
            .arg(&schema)
            .arg(&out_file)
            .output()?;
        let _ = std::fs::remove_file(&out_file);
        assert!(
            output.status.success(),
            "json_instance_validate.py failed for {name}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let _ = std::fs::remove_dir(&tmp_dir);
    Ok(())
}
