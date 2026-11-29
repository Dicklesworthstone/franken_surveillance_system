#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Deterministic contract, wire (`FSSEVB01`), canonical sorted-key JSON v1, all 4 retention states,
//! every-byte wire tamper, wire-preserved `SchemaMismatch` / `SecretLeakage` /
//! `ReplayIntegrityViolation` / `UnsupportedVersion`, pre-allocation OOM bounds, hostile JSON
//! (all 7 missing required root fields, unknown keys on root/objects/environment/replay, leading
//! `+`, all-zero digests, embedded URI credentials, duplicate `(digest, role)`), replay
//! reproducibility, decision-fingerprint verification, live H4 `ReplayBundleRef` bridge, seeded
//! property round-trip, and Draft 2020-12 JSON Schema oracle test suite for
//! `SCHEMA-EVIDENCE-BUNDLE-001` (`fss.evidence_bundle.v1`).

use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, EVIDENCE_BUNDLE_FORMAT_VERSION, EVIDENCE_BUNDLE_WIRE_MAGIC,
    EvidenceBundleEnvironmentV1, EvidenceBundleError, EvidenceBundleObjectV1,
    EvidenceBundleReplayV1, EvidenceBundleRetentionStateV1, EvidenceBundleV1,
    MAX_EVIDENCE_BUNDLE_WIRE_BYTES, RecoveryClass, Sha256Hasher,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct SeededRng(u64);

impl SeededRng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_digest(&mut self, tag: &str) -> ContentDigest {
        let mut buf = Vec::with_capacity(tag.len() + 16);
        buf.extend_from_slice(tag.as_bytes());
        buf.extend_from_slice(&self.next_u64().to_be_bytes());
        buf.extend_from_slice(&self.next_u64().to_be_bytes());
        ContentDigest::sha256(&buf)
    }
}

fn d(label: &str) -> ContentDigest {
    ContentDigest::sha256(label.as_bytes())
}

fn zero_digest() -> TestResult<ContentDigest> {
    Ok(ContentDigest::parse(format!("sha256:{}", "0".repeat(64)))?)
}

fn full_evidence_bundle() -> EvidenceBundleV1 {
    EvidenceBundleV1 {
        bundle_id: "bundle:incident:2026-driveway-001".to_owned(),
        created_at_ns: 1_700_000_000_123_456_789,
        event_root: d("event:root:001"),
        objects: vec![
            EvidenceBundleObjectV1 {
                digest: d("obj:capsule:001"),
                role: "sensor_capsule".to_owned(),
                size_bytes: 8192,
                retention_state: EvidenceBundleRetentionStateV1::Embedded,
                uri_hint: Some("bundle://objects/capsule-001.bin".to_owned()),
            },
            EvidenceBundleObjectV1 {
                digest: d("obj:local:002"),
                role: "metadata".to_owned(),
                size_bytes: 512,
                retention_state: EvidenceBundleRetentionStateV1::Local,
                uri_hint: Some("file:///var/lib/fss/objects/meta-002.bin".to_owned()),
            },
            EvidenceBundleObjectV1 {
                digest: d("obj:remote:003"),
                role: "media_segment".to_owned(),
                size_bytes: 65_536,
                retention_state: EvidenceBundleRetentionStateV1::Remote,
                uri_hint: Some("s3://owner-archive/site01/seg-003.fsp".to_owned()),
            },
            EvidenceBundleObjectV1 {
                digest: d("obj:omitted:004"),
                role: "raw_audio_redacted".to_owned(),
                size_bytes: 4096,
                retention_state: EvidenceBundleRetentionStateV1::IntentionallyOmitted,
                uri_hint: None,
            },
        ],
        environment: EvidenceBundleEnvironmentV1 {
            build_digest: d("env:build:001"),
            config_digest: d("env:config:001"),
            device_registry_digest: d("env:devices:001"),
            model_registry_digest: d("env:models:001"),
        },
        replay: EvidenceBundleReplayV1 {
            command: vec![
                "fss-replay".to_owned(),
                "--bundle".to_owned(),
                "bundle:incident:2026-driveway-001".to_owned(),
                "--verify-fingerprint".to_owned(),
            ],
            expected_decision_fingerprint: d("decision:fingerprint:001"),
            seed: Some(42_000_007),
        },
    }
}

fn minimal_evidence_bundle() -> EvidenceBundleV1 {
    EvidenceBundleV1 {
        bundle_id: "bundle:minimal:001".to_owned(),
        created_at_ns: 0,
        event_root: d("event:root:min"),
        objects: vec![EvidenceBundleObjectV1 {
            digest: d("obj:min:001"),
            role: "event_root".to_owned(),
            size_bytes: 0,
            retention_state: EvidenceBundleRetentionStateV1::Embedded,
            uri_hint: None,
        }],
        environment: EvidenceBundleEnvironmentV1 {
            build_digest: d("env:build:min"),
            config_digest: d("env:config:min"),
            device_registry_digest: d("env:devices:min"),
            model_registry_digest: d("env:models:min"),
        },
        replay: EvidenceBundleReplayV1 {
            command: vec!["fss-replay".to_owned()],
            expected_decision_fingerprint: d("decision:fingerprint:min"),
            seed: None,
        },
    }
}

#[test]
fn evidence_bundle_v1_roundtrips_wire_json_all_retention_states_and_replay_ref() -> TestResult {
    assert_eq!(EvidenceBundleV1::SCHEMA, "fss.evidence_bundle.v1");
    assert_eq!(
        EvidenceBundleV1::DIGEST_DOMAIN,
        "fss.evidence_bundle.record.v1"
    );

    let full = full_evidence_bundle();
    assert!(!full.grants_effect_authority());

    // Prefix-free domain separation: bundle_digest and environment_digest are strictly distinct.
    let bundle_digest = full.bundle_digest()?;
    let env_digest = full.environment.environment_digest()?;
    assert_ne!(bundle_digest, env_digest);

    // Exhaustive retention state enum check.
    for st in [
        EvidenceBundleRetentionStateV1::Embedded,
        EvidenceBundleRetentionStateV1::Local,
        EvidenceBundleRetentionStateV1::Remote,
        EvidenceBundleRetentionStateV1::IntentionallyOmitted,
    ] {
        assert_eq!(EvidenceBundleRetentionStateV1::parse(st.as_str()), Some(st));
    }

    // Wire roundtrip.
    let wire = full.to_canonical_bytes()?;
    assert_eq!(&wire[..8], &EVIDENCE_BUNDLE_WIRE_MAGIC);
    let ver: [u8; 4] = wire[8..12].try_into()?;
    assert_eq!(u32::from_be_bytes(ver), EVIDENCE_BUNDLE_FORMAT_VERSION);
    let from_wire = EvidenceBundleV1::from_canonical_bytes(&wire)?;
    assert_eq!(from_wire, full);
    assert_eq!(from_wire.bundle_digest()?, bundle_digest);

    // Sorted-key JSON roundtrip.
    let json_a = full.to_canonical_json()?;
    let json_b = full.to_canonical_json()?;
    assert_eq!(json_a, json_b);
    let from_json = EvidenceBundleV1::from_json(&json_a)?;
    assert_eq!(from_json, full);
    assert_eq!(from_json.to_canonical_bytes()?, wire);

    // Omitting optional nullable uriHint or seed parses identically to null.
    let min = minimal_evidence_bundle();
    let min_json = min.to_canonical_json()?;
    assert!(min_json.contains("\"seed\":null"));
    assert!(min_json.contains("\"uriHint\":null"));
    let omitted_opt =
        min_json
            .replacen(",\"seed\":null", "", 1)
            .replacen(",\"uriHint\":null", "", 1);
    assert_eq!(EvidenceBundleV1::from_json(&omitted_opt)?, min);

    // Same content digest under TWO distinct roles is legal (distinct roles preserve provenance).
    let mut dual_role = min.clone();
    dual_role.objects.push(EvidenceBundleObjectV1 {
        digest: d("obj:min:001"),
        role: "secondary_reference".to_owned(),
        size_bytes: 0,
        retention_state: EvidenceBundleRetentionStateV1::Local,
        uri_hint: None,
    });
    dual_role.validate()?;

    // Live H4 ReplayBundleRef bridge verification!
    let replay_ref = full.to_replay_bundle_ref(3)?;
    assert_eq!(replay_ref.bundle_id, full.bundle_id);
    assert_eq!(replay_ref.bundle_digest, bundle_digest);
    assert_eq!(replay_ref.manifest_root, full.event_root);
    assert_eq!(replay_ref.seed, 42_000_007);
    assert_eq!(replay_ref.delta_batch_count, 3);
    assert_eq!(replay_ref.environment_digest, env_digest);
    full.verify_matches_replay_bundle_ref(&replay_ref)?;

    // Reproducibility & decision fingerprint verification.
    full.verify_replay_reproducibility(&from_wire)?;
    full.verify_decision_fingerprint(d("decision:fingerprint:001"))?;

    Ok(())
}

#[test]
fn evidence_bundle_v1_rejects_every_wire_byte_tamper_and_preserves_wire_errors() -> TestResult {
    let bundle = full_evidence_bundle();
    let wire = bundle.to_canonical_bytes()?;

    // Every single byte flip in FSSEVB01 envelope MUST fail closed.
    for idx in 0..wire.len() {
        let mut tampered = wire.clone();
        tampered[idx] ^= 0x01;
        assert!(
            EvidenceBundleV1::from_canonical_bytes(&tampered).is_err(),
            "flipping byte {idx} of {} MUST fail",
            wire.len()
        );
    }

    for cut in [0, 1, 8, 12, 16, 47, wire.len() - 1] {
        assert_eq!(
            EvidenceBundleV1::from_canonical_bytes(&wire[..cut]),
            Err(EvidenceBundleError::Truncated)
        );
    }
    let mut trailing = wire.clone();
    trailing.push(0x00);
    assert_eq!(
        EvidenceBundleV1::from_canonical_bytes(&trailing),
        Err(EvidenceBundleError::TrailingBytes)
    );

    let mut bad_magic = wire.clone();
    bad_magic[..8].copy_from_slice(b"BADMAGIC");
    assert_eq!(
        EvidenceBundleV1::from_canonical_bytes(&bad_magic),
        Err(EvidenceBundleError::BadMagic(*b"BADMAGIC"))
    );

    // Unsupported version fails explicitly ("old proof bundles remain replayable or explicitly unsupported").
    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&99u32.to_be_bytes());
    let ver_err = EvidenceBundleV1::from_canonical_bytes(&bad_ver)
        .err()
        .ok_or("bad version must fail")?;
    assert_eq!(ver_err, EvidenceBundleError::UnsupportedVersion(99));
    assert_eq!(ver_err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");

    let mut bad_sum = wire.clone();
    let last = bad_sum.len() - 1;
    bad_sum[last] ^= 0xFF;
    let sum_err = EvidenceBundleV1::from_canonical_bytes(&bad_sum)
        .err()
        .ok_or("checksum flip must fail")?;
    assert_eq!(sum_err, EvidenceBundleError::ChecksumMismatch);
    assert_eq!(sum_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");

    let body_end = wire.len() - 32;
    let mut h = Sha256Hasher::new();
    h.update(EvidenceBundleV1::SCHEMA.as_bytes());
    h.update(&[0]);
    h.update(&wire[..body_end]);
    assert_eq!(&wire[body_end..], &h.finalize()?);

    let huge = vec![0u8; MAX_EVIDENCE_BUNDLE_WIRE_BYTES + 1];
    assert_eq!(
        EvidenceBundleV1::from_canonical_bytes(&huge)
            .err()
            .map(|e| e.error_id()),
        Some("ERR-SCHEMA-UNSUPPORTED-001")
    );

    // Checksum-valid wire envelope with wrong schema MUST preserve SchemaMismatch.
    let mut bad_schema_enc = CanonicalEncoder::new();
    bad_schema_enc.text("fss.evidence_bundle.v99");
    let bad_schema_payload = bad_schema_enc.finish();
    let mut bad_schema_wire = Vec::new();
    bad_schema_wire.extend_from_slice(&EVIDENCE_BUNDLE_WIRE_MAGIC);
    bad_schema_wire.extend_from_slice(&EVIDENCE_BUNDLE_FORMAT_VERSION.to_be_bytes());
    bad_schema_wire.extend_from_slice(&(bad_schema_payload.len() as u32).to_be_bytes());
    bad_schema_wire.extend_from_slice(&bad_schema_payload);
    let mut h_schema = Sha256Hasher::new();
    h_schema.update(EvidenceBundleV1::SCHEMA.as_bytes());
    h_schema.update(&[0]);
    h_schema.update(&bad_schema_wire);
    bad_schema_wire.extend_from_slice(&h_schema.finalize()?);
    let schema_err = EvidenceBundleV1::from_canonical_bytes(&bad_schema_wire)
        .err()
        .ok_or("wire schema mismatch must fail")?;
    assert_eq!(
        schema_err,
        EvidenceBundleError::SchemaMismatch {
            expected: EvidenceBundleV1::SCHEMA,
            observed: "fss.evidence_bundle.v99".to_owned(),
        }
    );
    assert_eq!(schema_err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");

    // Checksum-valid wire envelope with embedded secret URI MUST preserve SecretLeakage.
    let mut secret_bundle = minimal_evidence_bundle();
    secret_bundle.objects[0].uri_hint = Some("s3://operator:topsecret@vault/obj".to_owned());
    let secret_payload = secret_bundle.canonical_bytes();
    let mut secret_wire = Vec::new();
    secret_wire.extend_from_slice(&EVIDENCE_BUNDLE_WIRE_MAGIC);
    secret_wire.extend_from_slice(&EVIDENCE_BUNDLE_FORMAT_VERSION.to_be_bytes());
    secret_wire.extend_from_slice(&(secret_payload.len() as u32).to_be_bytes());
    secret_wire.extend_from_slice(&secret_payload);
    let mut h_sec = Sha256Hasher::new();
    h_sec.update(EvidenceBundleV1::SCHEMA.as_bytes());
    h_sec.update(&[0]);
    h_sec.update(&secret_wire);
    secret_wire.extend_from_slice(&h_sec.finalize()?);
    assert!(matches!(
        EvidenceBundleV1::from_canonical_bytes(&secret_wire),
        Err(EvidenceBundleError::SecretLeakage(_))
    ));

    // Pre-allocation bound defense: claiming 50_000 objects in tiny payload MUST fail cleanly.
    let mut oom_enc = CanonicalEncoder::new();
    oom_enc.text(EvidenceBundleV1::SCHEMA);
    oom_enc.text("bundle:oom");
    oom_enc.i128(100);
    d("ev").encode_canonical(&mut oom_enc);
    oom_enc.u64(50_000);
    let oom_raw = oom_enc.finish();
    let mut oom_dec = CanonicalDecoder::new(&oom_raw);
    assert_eq!(
        EvidenceBundleV1::decode_canonical(&mut oom_dec),
        Err(ContractError::CountBoundExceeded)
    );

    Ok(())
}

#[test]
fn evidence_bundle_v1_enforces_replay_integrity_secrets_and_replay_ref_compatibility() -> TestResult
{
    let base = full_evidence_bundle();

    // 1. IntentionallyOmitted with uriHint MUST fail with ReplayIntegrityViolation.
    let mut bad_omit = base.clone();
    bad_omit.objects[3].uri_hint = Some("s3://bucket/secret-omitted".to_owned());
    assert!(matches!(
        bad_omit.validate(),
        Err(EvidenceBundleError::ReplayIntegrityViolation(_))
    ));

    // 2. Embedded credentials in uriHint OR replay.command MUST fail with SecretLeakage.
    let mut secret_uri = base.clone();
    secret_uri.objects[2].uri_hint = Some("https://user:pass@archive.example/obj".to_owned());
    assert!(matches!(
        secret_uri.validate(),
        Err(EvidenceBundleError::SecretLeakage(_))
    ));

    let mut presigned_uri = base.clone();
    presigned_uri.objects[2].uri_hint =
        Some("https://archive.example/obj?X-Amz-Signature=deadbeef".to_owned());
    assert!(matches!(
        presigned_uri.validate(),
        Err(EvidenceBundleError::SecretLeakage(_))
    ));

    let mut secret_cmd = base.clone();
    secret_cmd
        .replay
        .command
        .push("rtsp://cam:pw@10.0.0.5/stream".to_owned());
    assert!(matches!(
        secret_cmd.validate(),
        Err(EvidenceBundleError::SecretLeakage(_))
    ));

    // OAuth fragment secret, multi-URI trailing credential, inline CLI secret flag,
    // standalone secret flag, and env-style secret assignment MUST ALL fail with SecretLeakage.
    for hostile_uri in [
        "https://archive.example/obj#access_token=eyJabc123",
        "https://safe.example/a,https://user:pw@evil.example/b",
    ] {
        let mut bad = base.clone();
        bad.objects[2].uri_hint = Some(hostile_uri.to_owned());
        assert!(
            matches!(bad.validate(), Err(EvidenceBundleError::SecretLeakage(_))),
            "hostile uri_hint '{hostile_uri}' MUST be rejected"
        );
    }
    for hostile_arg in [
        "--password=hunter2",
        "--api-key=sk-live-secret",
        "--token",
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI",
        "--sources=https://safe.example/a,https://archive.example/b#client_secret=xyz",
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9",
        "-----BEGIN PRIVATE KEY-----MIIEvQIBADANBg",
        "mode=strict;password=hunter2",
    ] {
        let mut bad = base.clone();
        bad.replay.command.push(hostile_arg.to_owned());
        assert!(
            matches!(bad.validate(), Err(EvidenceBundleError::SecretLeakage(_))),
            "hostile replay arg '{hostile_arg}' MUST be rejected"
        );
    }

    // 3. Decision fingerprint mismatch fails with ERR-NEG-CHECKSUM-MISMATCH-001.
    let fp_err = base
        .verify_decision_fingerprint(d("decision:fingerprint:drifted"))
        .err()
        .ok_or("fingerprint drift must fail")?;
    assert!(matches!(
        fp_err,
        EvidenceBundleError::DecisionFingerprintMismatch { .. }
    ));
    assert_eq!(fp_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");

    // 4. Replay reproducibility rejects silent mutation with RebaseRequired.
    let mut drifted = base.clone();
    drifted.environment.config_digest = d("env:config:drifted");
    let drift_err = drifted
        .verify_replay_reproducibility(&base)
        .err()
        .ok_or("bundle drift must fail")?;
    assert!(matches!(
        drift_err,
        EvidenceBundleError::CompatibilityViolation(_)
    ));
    assert_eq!(drift_err.recovery_class(), RecoveryClass::RebaseRequired);

    // 5. ReplayBundleRef rejects negative seed, delta_batch_count=0, and digest drift.
    let mut neg_seed = base.clone();
    neg_seed.replay.seed = Some(-1);
    neg_seed.validate()?;
    assert!(matches!(
        neg_seed.to_replay_bundle_ref(1),
        Err(EvidenceBundleError::ReplayIntegrityViolation(_))
    ));
    assert!(base.to_replay_bundle_ref(0).is_err());

    let mut bad_ref = base.to_replay_bundle_ref(2)?;
    bad_ref.seed += 1;
    assert!(matches!(
        base.verify_matches_replay_bundle_ref(&bad_ref),
        Err(EvidenceBundleError::CompatibilityViolation(_))
    ));

    Ok(())
}

#[test]
fn evidence_bundle_v1_rejects_hostile_json_missing_fields_and_zero_digests() -> TestResult {
    let base = full_evidence_bundle();
    let valid_json = base.to_canonical_json()?;

    for raw in ["", "[]", "null", "42", "{bad"] {
        assert!(EvidenceBundleV1::from_json(raw).is_err());
    }
    let dup = valid_json.replacen(
        "\"createdAtNs\":1700000000123456789",
        "\"createdAtNs\":1700000000123456789,\"createdAtNs\":1700000000123456789",
        1,
    );
    assert!(EvidenceBundleV1::from_json(&dup).is_err());

    let bad_schema = valid_json.replace("fss.evidence_bundle.v1", "fss.evidence_bundle.v2");
    assert_eq!(
        EvidenceBundleV1::from_json(&bad_schema),
        Err(EvidenceBundleError::SchemaMismatch {
            expected: EvidenceBundleV1::SCHEMA,
            observed: "fss.evidence_bundle.v2".to_owned(),
        })
    );

    // Unknown keys (`additionalProperties: false`) on root, objects[*], environment, and replay.
    for (needle, replacement) in [
        ("{", "{\"rogue\":1,"),
        ("\"objects\":[{", "\"objects\":[{\"rogue\":1,"),
        ("\"environment\":{", "\"environment\":{\"rogue\":1,"),
        ("\"replay\":{", "\"replay\":{\"rogue\":1,"),
    ] {
        let tampered = valid_json.replacen(needle, replacement, 1);
        assert_ne!(tampered, valid_json);
        assert!(EvidenceBundleV1::from_json(&tampered).is_err());
    }

    // Missing EACH of the 7 required root fields MUST be rejected.
    let required = [
        "schema",
        "bundleId",
        "createdAtNs",
        "eventRoot",
        "objects",
        "environment",
        "replay",
    ];
    let parsed_root = fss_core::json_input::parse(&valid_json)?;
    let root_obj = parsed_root.object().ok_or("root object")?;
    for req_key in required {
        let mut clone = root_obj.clone();
        assert!(clone.remove(req_key).is_some(), "missing {req_key}");
        assert!(
            EvidenceBundleV1::from_json_value(&fss_core::json_input::Value::Object(clone)).is_err(),
            "omitting required field '{req_key}' MUST fail"
        );
    }

    // Leading '+' number rejected.
    let mut plus_obj = root_obj.clone();
    plus_obj.insert(
        "createdAtNs".to_owned(),
        fss_core::json_input::Value::Number("+123".to_owned()),
    );
    assert!(
        EvidenceBundleV1::from_json_value(&fss_core::json_input::Value::Object(plus_obj)).is_err()
    );

    // Empty objects, empty command, duplicate (digest, role), all-zero digests, whitespace/bidi.
    let mut empty_objs = base.clone();
    empty_objs.objects.clear();
    assert!(empty_objs.validate().is_err());

    let mut empty_cmd = base.clone();
    empty_cmd.replay.command.clear();
    assert!(empty_cmd.validate().is_err());

    let mut dup_obj = base.clone();
    let first_obj = dup_obj.objects[0].clone();
    dup_obj.objects.push(first_obj);
    assert!(dup_obj.validate().is_err());

    let mut zero_root = base.clone();
    zero_root.event_root = zero_digest()?;
    assert!(zero_root.validate().is_err());

    let mut zero_env = base.clone();
    zero_env.environment.model_registry_digest = zero_digest()?;
    assert!(zero_env.validate().is_err());

    let mut zero_fp = base.clone();
    zero_fp.replay.expected_decision_fingerprint = zero_digest()?;
    assert!(zero_fp.validate().is_err());

    let mut bidi_id = base;
    bidi_id.bundle_id = "bundle\u{202E}spoof".to_owned();
    assert!(bidi_id.validate().is_err());

    Ok(())
}

#[test]
fn evidence_bundle_v1_seeded_property_roundtrip() -> TestResult {
    const SEED: u64 = 0x5CA1_E000_0030_0007;
    let mut rng = SeededRng::new(SEED);
    let states = [
        EvidenceBundleRetentionStateV1::Embedded,
        EvidenceBundleRetentionStateV1::Local,
        EvidenceBundleRetentionStateV1::Remote,
        EvidenceBundleRetentionStateV1::IntentionallyOmitted,
    ];

    for idx in 0..24usize {
        let obj_count = 1 + (idx % 4);
        let mut objects = Vec::with_capacity(obj_count);
        for oidx in 0..obj_count {
            let retention_state = states[(idx + oidx) % states.len()];
            let uri_hint =
                if retention_state == EvidenceBundleRetentionStateV1::IntentionallyOmitted {
                    None
                } else {
                    (oidx % 2 == 0).then(|| format!("s3://archive-vault/b{idx}/o{oidx}.bin"))
                };
            objects.push(EvidenceBundleObjectV1 {
                digest: rng.next_digest(&format!("obj:{idx}:{oidx}")),
                role: format!("role_{oidx}"),
                size_bytes: rng.next_u64() % 1_000_000,
                retention_state,
                uri_hint,
            });
        }
        let bundle = EvidenceBundleV1 {
            bundle_id: format!("bundle:seed:{idx:03}"),
            created_at_ns: 1_700_000_000_000_000_000_i128 + (idx as i128) * 1_000_000,
            event_root: rng.next_digest(&format!("event:{idx}")),
            objects,
            environment: EvidenceBundleEnvironmentV1 {
                build_digest: rng.next_digest(&format!("build:{idx}")),
                config_digest: rng.next_digest(&format!("cfg:{idx}")),
                device_registry_digest: rng.next_digest(&format!("dev:{idx}")),
                model_registry_digest: rng.next_digest(&format!("mod:{idx}")),
            },
            replay: EvidenceBundleReplayV1 {
                command: vec![
                    "fss-replay".to_owned(),
                    "--id".to_owned(),
                    format!("b-{idx}"),
                ],
                expected_decision_fingerprint: rng.next_digest(&format!("fp:{idx}")),
                seed: (idx % 2 == 0).then_some(rng.next_u64() as i128),
            },
        };

        let wire = bundle.to_canonical_bytes()?;
        let json = bundle.to_canonical_json()?;
        let from_wire = EvidenceBundleV1::from_canonical_bytes(&wire)?;
        let from_json = EvidenceBundleV1::from_json(&json)?;
        assert_eq!(from_wire, bundle);
        assert_eq!(from_json, bundle);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        assert_eq!(from_json.bundle_digest()?, bundle.bundle_digest()?);
        let rref = bundle.to_replay_bundle_ref(1 + (idx as u32 % 5))?;
        bundle.verify_matches_replay_bundle_ref(&rref)?;
    }
    Ok(())
}

#[test]
fn evidence_bundle_v1_emitted_json_validates_against_draft_2020_12_schema_via_oracle() -> TestResult
{
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/evidence_bundle.v1.json");

    let cases = [
        (
            "full_all_retention_states",
            full_evidence_bundle().to_canonical_json()?,
        ),
        (
            "minimal_null_optionals",
            minimal_evidence_bundle().to_canonical_json()?,
        ),
    ];

    let tmp_dir =
        std::env::temp_dir().join(format!("fss-evidence-bundle-oracle-{}", std::process::id()));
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
