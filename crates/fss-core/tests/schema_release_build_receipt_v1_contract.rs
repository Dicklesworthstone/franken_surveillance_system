#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Comprehensive contract suite for P0 `SCHEMA-RELEASE-BUILD-001`
//! (`fss.release_build_receipt.v1`, bead `fss-x4a.30.22`, blocking `GATE-120`).
//!
//! Proves:
//! - Canonical wire (`FSSRBR01`) + strictly alphabetical compact JSON round-trip for both 13-key
//!   base receipts and 16-key layered-manifest receipts across all 3 `ReleaseClaimBoundaryV1`
//!   variants.
//! - Native-build enforcement (`CrossCompileForbidden` on `target != hostTarget`), immutable
//!   identity equivalence (`verify_immutable_build_identity` covering every single field), and
//!   sans-IO `verify_observed_inputs`.
//! - Wire tamper matrix (`Truncated`, `TrailingBytes`, `BadMagic`, `UnsupportedVersion`,
//!   `ChecksumMismatch`, `Oversized`, wire `SchemaMismatch`, wire `CrossCompileForbidden`,
//!   wire `SecretLeakage`, bad `claimBoundary` tag).
//! - Hostile JSON matrix (malformed, duplicate keys, `additionalProperties: false`, missing EACH
//!   of all 13 required fields, partial layered-manifest subsets, mismatched `effectiveRoot` vs
//!   `repositoryManifestSha256`, invalid calendar nightly toolchains including non-leap Feb 29,
//!   short `< 40` hex commits, all-zero hex digests, leading `+`/float `sourceDateEpoch`,
//!   wildcard/whitespace targets, mutable aliases, secret leakage).
//! - Deterministic seeded property round-trip (`SeededRng`, 24 iterations).
//! - Live Draft 2020-12 JSON Schema oracle validation via `scripts/json_instance_validate.py`
//!   against `schemas/release_build_receipt.v1.json` (accepting both 13-key and 16-key valid
//!   receipts, rejecting partial layered-manifest subsets).

use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    CanonicalEncode, CanonicalEncoder, MAX_RELEASE_BUILD_RECEIPT_WIRE_BYTES, ObservedBuildInputs,
    RELEASE_BUILD_RECEIPT_FORMAT_VERSION, RELEASE_BUILD_RECEIPT_WIRE_MAGIC, RecoveryClass,
    ReleaseBuildReceiptError, ReleaseBuildReceiptV1, ReleaseClaimBoundaryV1,
    RepositoryManifestLayerBindingV1, Sha256Hasher,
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
    wire.extend_from_slice(&RELEASE_BUILD_RECEIPT_WIRE_MAGIC);
    wire.extend_from_slice(&RELEASE_BUILD_RECEIPT_FORMAT_VERSION.to_be_bytes());
    wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    wire.extend_from_slice(payload);
    let mut h = Sha256Hasher::new();
    h.update(ReleaseBuildReceiptV1::SCHEMA.as_bytes());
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

fn sample_receipt(layered: bool) -> TestResult<ReleaseBuildReceiptV1> {
    let manifest_hex = sha256_hex(b"sample:effective-manifest-root")?;
    let layers = if layered {
        Some(RepositoryManifestLayerBindingV1 {
            base_sha256: sha256_hex(b"sample:manifest-base")?,
            delta_sha256: sha256_hex(b"sample:manifest-delta")?,
            effective_root: format!("sha256:{manifest_hex}"),
        })
    } else {
        None
    };
    Ok(ReleaseBuildReceiptV1 {
        version: "0.1.0-rc.1".to_owned(),
        target: "aarch64-apple-darwin".to_owned(),
        host_target: "aarch64-apple-darwin".to_owned(),
        toolchain: "nightly-2026-08-31".to_owned(),
        source_commit: "0bbf4a00c00112233445566778899aabbccddeef".to_owned(),
        source_date_epoch: 1_700_000_000,
        cargo_lock_sha256: sha256_hex(b"sample:cargo-lock")?,
        repository_manifest_sha256: manifest_hex,
        repository_manifest_layers: layers,
        cargo_metadata_sha256: sha256_hex(b"sample:cargo-metadata")?,
        smoke_help_sha256: sha256_hex(b"sample:smoke-help")?,
        capabilities_sha256: sha256_hex(b"sample:capabilities")?,
        claim_boundary: ReleaseClaimBoundaryV1::DesignSkeleton,
    })
}

#[test]
fn release_build_v1_roundtrips_wire_json_digests_and_alphabetical_keys() -> TestResult {
    for layered in [false, true] {
        for boundary in [
            ReleaseClaimBoundaryV1::DesignSkeleton,
            ReleaseClaimBoundaryV1::OperationalCandidate,
            ReleaseClaimBoundaryV1::QualifiedRelease,
        ] {
            let mut receipt = sample_receipt(layered)?;
            receipt.claim_boundary = boundary;
            assert!(!receipt.grants_effect_authority());
            assert_eq!(
                ReleaseBuildReceiptV1::SCHEMA,
                "fss.release_build_receipt.v1"
            );
            assert_eq!(
                ReleaseBuildReceiptV1::DIGEST_DOMAIN,
                "fss.release_build_receipt.record.v1"
            );

            let wire = receipt.to_canonical_bytes()?;
            assert_eq!(&wire[0..8], &RELEASE_BUILD_RECEIPT_WIRE_MAGIC);
            let from_wire = ReleaseBuildReceiptV1::from_canonical_bytes(&wire)?;
            assert_eq!(from_wire, receipt);

            let json = receipt.to_canonical_json()?;
            let from_json = ReleaseBuildReceiptV1::from_json(&json)?;
            assert_eq!(from_json, receipt);
            assert_eq!(from_json.to_canonical_bytes()?, wire);
            assert_eq!(from_json.build_digest()?, receipt.build_digest()?);

            let ordered_keys: Vec<&str> = if layered {
                vec![
                    "\"capabilitiesSha256\":",
                    "\"cargoLockSha256\":",
                    "\"cargoMetadataSha256\":",
                    "\"claimBoundary\":",
                    "\"hostTarget\":",
                    "\"repositoryManifestBaseSha256\":",
                    "\"repositoryManifestDeltaSha256\":",
                    "\"repositoryManifestEffectiveRoot\":",
                    "\"repositoryManifestSha256\":",
                    "\"schema\":",
                    "\"smokeHelpSha256\":",
                    "\"sourceCommit\":",
                    "\"sourceDateEpoch\":",
                    "\"target\":",
                    "\"toolchain\":",
                    "\"version\":",
                ]
            } else {
                vec![
                    "\"capabilitiesSha256\":",
                    "\"cargoLockSha256\":",
                    "\"cargoMetadataSha256\":",
                    "\"claimBoundary\":",
                    "\"hostTarget\":",
                    "\"repositoryManifestSha256\":",
                    "\"schema\":",
                    "\"smokeHelpSha256\":",
                    "\"sourceCommit\":",
                    "\"sourceDateEpoch\":",
                    "\"target\":",
                    "\"toolchain\":",
                    "\"version\":",
                ]
            };
            let mut cursor = 0usize;
            for key in ordered_keys {
                let rel = json[cursor..]
                    .find(key)
                    .ok_or_else(|| format!("root key {key} missing or out of order"))?;
                cursor += rel + key.len();
            }
        }
    }

    assert_ne!(
        sample_receipt(false)?.build_digest()?,
        sample_receipt(true)?.build_digest()?
    );
    Ok(())
}

#[test]
fn release_build_v1_enforces_native_target_immutability_and_observed_inputs() -> TestResult {
    let base = sample_receipt(true)?;
    base.verify_immutable_build_identity(&base)?;

    // Cross-compile forbidden (target != hostTarget).
    let mut cross = base.clone();
    cross.target = "x86_64-unknown-linux-gnu".to_owned();
    let cross_err = cross.validate().err().ok_or("cross-compile must fail")?;
    assert_eq!(
        cross_err,
        ReleaseBuildReceiptError::CrossCompileForbidden {
            target: "x86_64-unknown-linux-gnu".to_owned(),
            host_target: "aarch64-apple-darwin".to_owned(),
        }
    );
    assert_eq!(cross_err.error_id(), "ERR-REPLAY-DIVERGED-001");
    assert_eq!(cross_err.recovery_class(), RecoveryClass::RebaseRequired);

    // Every immutable field mutation MUST trigger BuildIdentityDrift with exact field label.
    let alt_hex = sha256_hex(b"sample:drifted")?;
    let mut cases: Vec<(&str, ReleaseBuildReceiptV1)> = Vec::new();
    {
        let mut r = base.clone();
        r.version = "0.2.0".to_owned();
        cases.push(("version", r));
    }
    {
        let mut r = base.clone();
        r.target = "x86_64-unknown-linux-gnu".to_owned();
        r.host_target = "x86_64-unknown-linux-gnu".to_owned();
        cases.push(("target", r));
    }
    {
        let mut r = base.clone();
        r.toolchain = "nightly-2026-09-01".to_owned();
        cases.push(("toolchain", r));
    }
    {
        let mut r = base.clone();
        r.source_commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
        cases.push(("sourceCommit", r));
    }
    {
        let mut r = base.clone();
        r.source_date_epoch += 1;
        cases.push(("sourceDateEpoch", r));
    }
    {
        let mut r = base.clone();
        r.cargo_lock_sha256 = alt_hex.clone();
        cases.push(("cargoLockSha256", r));
    }
    {
        let mut r = base.clone();
        r.repository_manifest_sha256 = alt_hex.clone();
        if let Some(layers) = &mut r.repository_manifest_layers {
            layers.effective_root = format!("sha256:{alt_hex}");
        }
        cases.push(("repositoryManifestSha256", r));
    }
    {
        let mut r = base.clone();
        r.repository_manifest_layers = None;
        cases.push(("repositoryManifestLayers", r));
    }
    {
        let mut r = base.clone();
        r.cargo_metadata_sha256 = alt_hex.clone();
        cases.push(("cargoMetadataSha256", r));
    }
    {
        let mut r = base.clone();
        r.smoke_help_sha256 = alt_hex.clone();
        cases.push(("smokeHelpSha256", r));
    }
    {
        let mut r = base.clone();
        r.capabilities_sha256 = alt_hex;
        cases.push(("capabilitiesSha256", r));
    }
    {
        let mut r = base.clone();
        r.claim_boundary = ReleaseClaimBoundaryV1::OperationalCandidate;
        cases.push(("claimBoundary", r));
    }

    for (expected_field, drifted) in cases {
        let err = base
            .verify_immutable_build_identity(&drifted)
            .err()
            .ok_or_else(|| format!("mutating {expected_field} must fail"))?;
        assert!(
            matches!(err, ReleaseBuildReceiptError::BuildIdentityDrift { field, .. } if field == expected_field),
            "expected BuildIdentityDrift on {expected_field}, got {err:?}"
        );
        assert_eq!(err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");
    }

    // Sans-IO observed input verification passes on exact bytes, fails on drift or omitted layers.
    let good_inputs = ObservedBuildInputs {
        cargo_lock: b"sample:cargo-lock",
        cargo_metadata: b"sample:cargo-metadata",
        smoke_help: b"sample:smoke-help",
        capabilities: b"sample:capabilities",
        manifest_layers: Some((b"sample:manifest-base", b"sample:manifest-delta")),
    };
    base.verify_observed_inputs(good_inputs)?;

    let mut drifted_smoke = good_inputs;
    drifted_smoke.smoke_help = b"sample:tampered-smoke-help";
    assert!(matches!(
        base.verify_observed_inputs(drifted_smoke),
        Err(ReleaseBuildReceiptError::BuildIdentityDrift {
            field: "smokeHelpSha256",
            ..
        })
    ));

    let mut drifted_delta = good_inputs;
    drifted_delta.manifest_layers = Some((b"sample:manifest-base", b"sample:tampered-delta"));
    assert!(matches!(
        base.verify_observed_inputs(drifted_delta),
        Err(ReleaseBuildReceiptError::BuildIdentityDrift {
            field: "repositoryManifestDeltaSha256",
            ..
        })
    ));

    let mut omitted_layers = good_inputs;
    omitted_layers.manifest_layers = None;
    assert!(matches!(
        base.verify_observed_inputs(omitted_layers),
        Err(ReleaseBuildReceiptError::CompatibilityViolation(_))
    ));

    // Non-layered receipt rejects unexpected manifest_layers bytes instead of silently ignoring them.
    let non_layered = sample_receipt(false)?;
    non_layered.verify_observed_inputs(omitted_layers)?;
    assert!(matches!(
        non_layered.verify_observed_inputs(good_inputs),
        Err(ReleaseBuildReceiptError::CompatibilityViolation(_))
    ));

    Ok(())
}

#[test]
fn release_build_v1_rejects_every_wire_tamper_and_preserves_wire_errors() -> TestResult {
    let receipt = sample_receipt(true)?;
    let wire = receipt.to_canonical_bytes()?;

    assert_eq!(
        ReleaseBuildReceiptV1::from_canonical_bytes(&wire[..12]),
        Err(ReleaseBuildReceiptError::Truncated)
    );
    assert_eq!(
        ReleaseBuildReceiptV1::from_canonical_bytes(&wire[..wire.len() - 1]),
        Err(ReleaseBuildReceiptError::Truncated)
    );

    let mut trailing = wire.clone();
    trailing.push(0x42);
    assert_eq!(
        ReleaseBuildReceiptV1::from_canonical_bytes(&trailing),
        Err(ReleaseBuildReceiptError::TrailingBytes)
    );

    let mut bad_magic = wire.clone();
    bad_magic[..8].copy_from_slice(b"BADMAGIC");
    assert_eq!(
        ReleaseBuildReceiptV1::from_canonical_bytes(&bad_magic),
        Err(ReleaseBuildReceiptError::BadMagic(*b"BADMAGIC"))
    );

    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&7u32.to_be_bytes());
    let ver_err = ReleaseBuildReceiptV1::from_canonical_bytes(&bad_ver)
        .err()
        .ok_or("bad version must fail")?;
    assert_eq!(ver_err, ReleaseBuildReceiptError::UnsupportedVersion(7));
    assert_eq!(ver_err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");

    let mut bad_sum = wire.clone();
    let last = bad_sum.len() - 1;
    bad_sum[last] ^= 0xFF;
    let sum_err = ReleaseBuildReceiptV1::from_canonical_bytes(&bad_sum)
        .err()
        .ok_or("checksum flip must fail")?;
    assert_eq!(sum_err, ReleaseBuildReceiptError::ChecksumMismatch);
    assert_eq!(sum_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");

    // Oversized wire frame rejected immediately.
    let huge = vec![0u8; MAX_RELEASE_BUILD_RECEIPT_WIRE_BYTES + 1];
    assert_eq!(
        ReleaseBuildReceiptV1::from_canonical_bytes(&huge),
        Err(ReleaseBuildReceiptError::Oversized {
            limit: MAX_RELEASE_BUILD_RECEIPT_WIRE_BYTES,
            actual: MAX_RELEASE_BUILD_RECEIPT_WIRE_BYTES + 1,
        })
    );

    // Checksum-valid wire with wrong schema preserves SchemaMismatch.
    let mut bad_schema_enc = CanonicalEncoder::new();
    bad_schema_enc.text("fss.release_build_receipt.v99");
    let bad_schema_wire = wrap_wire_with_valid_checksum(&bad_schema_enc.finish())?;
    assert_eq!(
        ReleaseBuildReceiptV1::from_canonical_bytes(&bad_schema_wire),
        Err(ReleaseBuildReceiptError::SchemaMismatch {
            expected: ReleaseBuildReceiptV1::SCHEMA,
            observed: "fss.release_build_receipt.v99".to_owned(),
        })
    );

    // Checksum-valid wire with cross-compiled target != hostTarget preserves CrossCompileForbidden.
    let mut cross = receipt.clone();
    cross.target = "x86_64-unknown-linux-gnu".to_owned();
    let cross_wire = wrap_wire_with_valid_checksum(&cross.canonical_bytes())?;
    assert!(matches!(
        ReleaseBuildReceiptV1::from_canonical_bytes(&cross_wire),
        Err(ReleaseBuildReceiptError::CrossCompileForbidden { .. })
    ));

    // Checksum-valid wire with embedded secret preserves SecretLeakage.
    let mut sec = receipt.clone();
    sec.version = "0.1.0 --token=topsecret".to_owned();
    let sec_wire = wrap_wire_with_valid_checksum(&sec.canonical_bytes())?;
    assert!(matches!(
        ReleaseBuildReceiptV1::from_canonical_bytes(&sec_wire),
        Err(ReleaseBuildReceiptError::SecretLeakage(_))
    ));

    // Checksum-valid wire with invalid claimBoundary wire tag (99) fails with MalformedPayload.
    let mut bad_cb_enc = CanonicalEncoder::new();
    bad_cb_enc.text(ReleaseBuildReceiptV1::SCHEMA);
    bad_cb_enc.text(&receipt.version);
    bad_cb_enc.text(&receipt.target);
    bad_cb_enc.text(&receipt.host_target);
    bad_cb_enc.text(&receipt.toolchain);
    bad_cb_enc.text(&receipt.source_commit);
    bad_cb_enc.u64(receipt.source_date_epoch);
    bad_cb_enc.text(&receipt.cargo_lock_sha256);
    bad_cb_enc.text(&receipt.repository_manifest_sha256);
    bad_cb_enc.text(&receipt.cargo_metadata_sha256);
    bad_cb_enc.text(&receipt.smoke_help_sha256);
    bad_cb_enc.text(&receipt.capabilities_sha256);
    bad_cb_enc.u8(99);
    bad_cb_enc.bool(false);
    let bad_cb_wire = wrap_wire_with_valid_checksum(&bad_cb_enc.finish())?;
    assert!(matches!(
        ReleaseBuildReceiptV1::from_canonical_bytes(&bad_cb_wire),
        Err(ReleaseBuildReceiptError::MalformedPayload(_))
    ));

    Ok(())
}

#[test]
fn release_build_v1_rejects_hostile_json_calendar_toolchains_layers_and_secrets() -> TestResult {
    let base = sample_receipt(true)?;
    let valid_json = base.to_canonical_json()?;

    for raw in ["", "[]", "null", "42", "{bad"] {
        assert!(ReleaseBuildReceiptV1::from_json(raw).is_err());
    }

    // Duplicate key rejected.
    let dup = valid_json.replacen(
        "\"sourceDateEpoch\":1700000000",
        "\"sourceDateEpoch\":1700000000,\"sourceDateEpoch\":1700000000",
        1,
    );
    assert!(ReleaseBuildReceiptV1::from_json(&dup).is_err());

    // Unknown key (`additionalProperties: false`) rejected.
    let rogue = valid_json.replacen("{", "{\"rogue\":1,", 1);
    assert!(ReleaseBuildReceiptV1::from_json(&rogue).is_err());

    // Missing EACH of all 13 required fields MUST fail.
    let parsed_root = fss_core::json_input::parse(&valid_json)?;
    let root_obj = parsed_root.object().ok_or("root object")?;
    for key in [
        "schema",
        "version",
        "target",
        "hostTarget",
        "toolchain",
        "sourceCommit",
        "sourceDateEpoch",
        "cargoLockSha256",
        "repositoryManifestSha256",
        "cargoMetadataSha256",
        "smokeHelpSha256",
        "capabilitiesSha256",
        "claimBoundary",
    ] {
        let mut clone = root_obj.clone();
        assert!(clone.remove(key).is_some(), "missing {key}");
        assert!(
            ReleaseBuildReceiptV1::from_json_value(&fss_core::json_input::Value::Object(clone))
                .is_err(),
            "omitting required key '{key}' MUST fail"
        );
    }

    // Partial layered manifest subsets (removing 1 or 2 of the 3 optional layered keys) MUST fail.
    for drop_key in [
        "repositoryManifestBaseSha256",
        "repositoryManifestDeltaSha256",
        "repositoryManifestEffectiveRoot",
    ] {
        let mut partial = root_obj.clone();
        assert!(partial.remove(drop_key).is_some());
        assert!(
            ReleaseBuildReceiptV1::from_json_value(&fss_core::json_input::Value::Object(partial))
                .is_err(),
            "partial layered manifest dropping '{drop_key}' MUST fail"
        );
    }

    // Contradicting repositoryManifestEffectiveRoot vs repositoryManifestSha256 MUST fail.
    let mut bad_root_link = base.clone();
    if let Some(layers) = &mut bad_root_link.repository_manifest_layers {
        layers.effective_root = format!("sha256:{}", sha256_hex(b"other-root")?);
    }
    assert!(matches!(
        bad_root_link.validate(),
        Err(ReleaseBuildReceiptError::CompatibilityViolation(_))
    ));

    // Leading '+', negative, float sourceDateEpoch rejected.
    for bad_num in ["+10", "-1", "10.5"] {
        let mut clone = root_obj.clone();
        clone.insert(
            "sourceDateEpoch".to_owned(),
            fss_core::json_input::Value::Number(bad_num.to_owned()),
        );
        assert!(
            ReleaseBuildReceiptV1::from_json_value(&fss_core::json_input::Value::Object(clone))
                .is_err()
        );
    }

    // Calendar-valid nightly toolchains (including leap day 2024-02-29) accepted; invalid dates
    // and non-pinned channels rejected.
    let mut leap_ok = base.clone();
    leap_ok.toolchain = "nightly-2024-02-29".to_owned();
    leap_ok.validate()?;

    for bad_tc in [
        "nightly",
        "nightly-latest",
        "stable",
        "1.85.0",
        "nightly-2026-02-29", // 2026 is not a leap year
        "nightly-2026-13-01", // invalid month
        "nightly-2026-04-31", // April has 30 days
        "nightly-2026-00-10",
        "nightly-2026-08-00",
        "nightly-2014-12-31", // predates Rust 1.0 / nightly format era
        "nightly-2026-8-31",
    ] {
        let mut m = base.clone();
        m.toolchain = bad_tc.to_owned();
        assert!(
            m.validate().is_err(),
            "bad toolchain '{bad_tc}' MUST fail validation"
        );
    }

    // Short (< 40 hex) commit, uppercase commit, git: prefix, all-zero commit/sha256 rejected.
    for bad_commit in [
        "0bbf4a00c",                                // < 40 hex
        "0BBF4A00C00112233445566778899AABBCCDDEEF", // uppercase
        "git:0bbf4a00c00112233445566778899aabbccddeef",
        "0000000000000000000000000000000000000000",
    ] {
        let mut m = base.clone();
        m.source_commit = bad_commit.to_owned();
        assert!(m.validate().is_err(), "bad commit '{bad_commit}' MUST fail");
    }

    let mut zero_lock = base.clone();
    zero_lock.cargo_lock_sha256 =
        "0000000000000000000000000000000000000000000000000000000000000000".to_owned();
    assert!(zero_lock.validate().is_err());

    // Invalid claimBoundary rejected.
    let mut bad_cb = root_obj.clone();
    bad_cb.insert(
        "claimBoundary".to_owned(),
        fss_core::json_input::Value::Text("production_ready".to_owned()),
    );
    assert!(
        ReleaseBuildReceiptV1::from_json_value(&fss_core::json_input::Value::Object(bad_cb))
            .is_err()
    );

    // Wildcard/whitespace/mutable target & version + secret leakage rejected.
    for bad_target in ["aarch64-*", "aarch64 apple darwin", "latest", "any"] {
        let mut m = base.clone();
        m.target = bad_target.to_owned();
        m.host_target = bad_target.to_owned();
        assert!(m.validate().is_err());
    }
    let mut secret_ver = base;
    secret_ver.version = "0.1.0 Authorization: Bearer secret".to_owned();
    assert!(matches!(
        secret_ver.validate(),
        Err(ReleaseBuildReceiptError::SecretLeakage(_))
    ));

    Ok(())
}

#[test]
fn release_build_v1_seeded_property_roundtrip() -> TestResult {
    const SEED: u64 = 0x5CA1_E000_0030_0022;
    let mut rng = SeededRng::new(SEED);
    let targets = [
        "aarch64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-pc-windows-msvc",
    ];
    let boundaries = [
        ReleaseClaimBoundaryV1::DesignSkeleton,
        ReleaseClaimBoundaryV1::OperationalCandidate,
        ReleaseClaimBoundaryV1::QualifiedRelease,
    ];

    for idx in 0..24usize {
        let target = targets[idx % targets.len()].to_owned();
        let manifest_hex = sha256_hex(format!("m:{idx}:{}", rng.next_u64()).as_bytes())?;
        let layers = if idx % 2 == 0 {
            Some(RepositoryManifestLayerBindingV1 {
                base_sha256: sha256_hex(format!("b:{idx}:{}", rng.next_u64()).as_bytes())?,
                delta_sha256: sha256_hex(format!("d:{idx}:{}", rng.next_u64()).as_bytes())?,
                effective_root: format!("sha256:{manifest_hex}"),
            })
        } else {
            None
        };
        let receipt = ReleaseBuildReceiptV1 {
            version: format!("0.1.{idx}"),
            target: target.clone(),
            host_target: target,
            toolchain: format!("nightly-2026-08-{:02}", 1 + (idx % 28)),
            source_commit: format!("{:016x}{:016x}01234567", rng.next_u64(), rng.next_u64()),
            source_date_epoch: 1_700_000_000 + (idx as u64) * 300,
            cargo_lock_sha256: sha256_hex(format!("l:{idx}:{}", rng.next_u64()).as_bytes())?,
            repository_manifest_sha256: manifest_hex,
            repository_manifest_layers: layers,
            cargo_metadata_sha256: sha256_hex(format!("cm:{idx}:{}", rng.next_u64()).as_bytes())?,
            smoke_help_sha256: sha256_hex(format!("sh:{idx}:{}", rng.next_u64()).as_bytes())?,
            capabilities_sha256: sha256_hex(format!("cap:{idx}:{}", rng.next_u64()).as_bytes())?,
            claim_boundary: boundaries[idx % boundaries.len()],
        };
        let wire = receipt.to_canonical_bytes()?;
        let json = receipt.to_canonical_json()?;
        let from_wire = ReleaseBuildReceiptV1::from_canonical_bytes(&wire)?;
        let from_json = ReleaseBuildReceiptV1::from_json(&json)?;
        assert_eq!(from_wire, receipt);
        assert_eq!(from_json, receipt);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        assert_eq!(from_json.build_digest()?, receipt.build_digest()?);
    }
    Ok(())
}

#[test]
fn release_build_v1_emitted_json_validates_against_draft_2020_12_schema_via_oracle() -> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/release_build_receipt.v1.json");

    let tmp_dir =
        std::env::temp_dir().join(format!("fss-release-build-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir)?;

    // Both minimal (13-key) and layered (16-key) receipts MUST validate against Draft 2020-12 schema!
    for (name, layered) in [("minimal.json", false), ("layered.json", true)] {
        let receipt = sample_receipt(layered)?;
        let out_file = tmp_dir.join(name);
        std::fs::write(&out_file, receipt.to_canonical_json()?)?;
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

    // Partial layered receipt (only 1 of 3 layered keys) MUST be rejected by Draft 2020-12 schema!
    let minimal_json = sample_receipt(false)?.to_canonical_json()?;
    let partial_json = minimal_json.replacen(
        "\"repositoryManifestSha256\":",
        &format!(
            "\"repositoryManifestBaseSha256\":\"{}\",\"repositoryManifestSha256\":",
            sha256_hex(b"only-base")?
        ),
        1,
    );
    let partial_file = tmp_dir.join("partial_invalid.json");
    std::fs::write(&partial_file, &partial_json)?;
    let partial_out = Command::new("python3")
        .arg(&validator)
        .arg(&schema)
        .arg(&partial_file)
        .output()?;
    let _ = std::fs::remove_file(&partial_file);
    let _ = std::fs::remove_dir(&tmp_dir);
    assert!(
        !partial_out.status.success(),
        "Draft 2020-12 schema MUST reject partial layered manifest receipt"
    );
    Ok(())
}
