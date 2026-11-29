#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Deterministic contract, wire (`FSSCDC01`), canonical JSON v1, all-5 terminal outcomes,
//! embedded `EvidenceAnchorRecordV1` (`fss.evidence_anchor.v1`), self-binding `certificateDigest`,
//! every-byte wire tamper, non-canonical decode, all-12 missing required fields, unknown keys on
//! root & all nested objects, clean-quiescence honesty enforcement, outcome/effect preservation
//! compatibility checks, seeded property round-trip, and Draft 2020-12 JSON Schema oracle test
//! suite for `SCHEMA-CANCEL-DRAIN-001` (`fss.cancellation_drain_certificate.v1`).

use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    CANCEL_DRAIN_CERT_FORMAT_VERSION, CANCEL_DRAIN_CERT_WIRE_MAGIC, CancelDrainOutcomeV1,
    CancelDrainTimestampV1, CancellationDrainCertificateError, CancellationDrainCertificateV1,
    CanonicalDecode, CanonicalDecoder, CanonicalEncoder, ContentDigest, ContractError,
    DrainPotentialSampleV1, EvidenceAnchorRecordV1, MAX_CANCEL_DRAIN_WIRE_BYTES, RecoveryClass,
    Sha256Hasher,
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

fn sample_anchor() -> EvidenceAnchorRecordV1 {
    EvidenceAnchorRecordV1 {
        deployment_id: "dep-site-01".to_owned(),
        observation_epoch: 12,
        capsule_sequence: 4096,
        authority_root: ContentDigest::sha256(b"auth:root:4096").to_text(),
        device_generation: "devgen:2026-11-28:v1".to_owned(),
        stream_generation: "streamgen:cam01:v3".to_owned(),
        schema_epoch: 1,
        policy_epoch: 7,
        adapter_epoch: 2,
        model_generation: Some("modgen:rfdetr:v1".to_owned()),
        calibration_generation: Some("calgen:site01:v2".to_owned()),
        graph_generation: None,
        search_generation: None,
        privacy_epoch: Some(3),
    }
}

fn sample_indeterminate_cert() -> TestResult<CancellationDrainCertificateV1> {
    let cert = CancellationDrainCertificateV1 {
        region_id: "region:site01:ingest".to_owned(),
        request_id: "req:drain:0001".to_owned(),
        requested_at: CancelDrainTimestampV1 {
            earliest_ns: 1_700_000_000_000_000_000,
            latest_ns: 1_700_000_000_005_000_000,
            clock_basis: "virtual_lab_clock".to_owned(),
            uncertainty_reason: Some("bounded request-to-drain_start skew".to_owned()),
        },
        reason_chain: vec![
            "operator_shutdown".to_owned(),
            "drain_deadline_exceeded".to_owned(),
        ],
        potential_samples: vec![
            DrainPotentialSampleV1 {
                time_ns: 1_700_000_000_005_000_000,
                value: 3.0,
                regime: "draining".to_owned(),
            },
            DrainPotentialSampleV1 {
                time_ns: 1_700_000_001_005_000_000,
                value: 1.5,
                regime: "draining".to_owned(),
            },
            DrainPotentialSampleV1 {
                time_ns: 1_700_000_002_005_000_000,
                value: 1.0,
                regime: "deadline_exceeded".to_owned(),
            },
        ],
        completed_children: vec![
            "task:cam01:reader".to_owned(),
            "task:cam02:reader".to_owned(),
        ],
        abandoned_children: vec!["task:cam03:stuck_rtsp".to_owned()],
        outstanding_effects: vec!["ob:alert:webhook:99".to_owned()],
        last_authority_anchor: Some(sample_anchor()),
        terminal_outcome: CancelDrainOutcomeV1::Indeterminate,
        certificate_digest: String::new(),
    }
    .sealed()?;
    Ok(cert)
}

#[test]
fn cancel_drain_cert_v1_roundtrips_wire_json_all_five_outcomes_and_self_digest() -> TestResult {
    assert_eq!(
        CancellationDrainCertificateV1::SCHEMA,
        "fss.cancellation_drain_certificate.v1"
    );
    assert_eq!(
        CancellationDrainCertificateV1::DIGEST_DOMAIN,
        "fss.cancellation_drain_certificate.record.v1"
    );

    let outcomes = [
        (CancelDrainOutcomeV1::Cancelled, false),
        (CancelDrainOutcomeV1::Completed, false),
        (CancelDrainOutcomeV1::Failed, true),
        (CancelDrainOutcomeV1::Panicked, true),
        (CancelDrainOutcomeV1::Indeterminate, true),
    ];

    for (idx, (outcome, allow_residual)) in outcomes.into_iter().enumerate() {
        let cert = CancellationDrainCertificateV1 {
            region_id: format!("region:test:{idx}"),
            request_id: format!("req:test:{idx}"),
            requested_at: CancelDrainTimestampV1 {
                earliest_ns: -500 + (idx as i64) * 100,
                latest_ns: -400 + (idx as i64) * 100,
                clock_basis: "host_monotonic".to_owned(),
                uncertainty_reason: (idx % 2 == 0).then(|| "clock_jitter".to_owned()),
            },
            reason_chain: vec![format!("reason:{idx}")],
            potential_samples: vec![
                DrainPotentialSampleV1 {
                    time_ns: 100,
                    value: 2.0,
                    regime: "draining".to_owned(),
                },
                DrainPotentialSampleV1 {
                    time_ns: 200,
                    value: if allow_residual { 1.0 } else { 0.0 },
                    regime: if allow_residual {
                        "residual"
                    } else {
                        "quiescent"
                    }
                    .to_owned(),
                },
            ],
            completed_children: vec!["child:ok".to_owned()],
            abandoned_children: if allow_residual {
                vec!["child:abandoned".to_owned()]
            } else {
                Vec::new()
            },
            outstanding_effects: if allow_residual {
                vec!["effect:pending".to_owned()]
            } else {
                Vec::new()
            },
            last_authority_anchor: (idx % 2 == 0).then(sample_anchor),
            terminal_outcome: outcome,
            certificate_digest: String::new(),
        }
        .sealed()?;

        assert!(!cert.grants_effect_authority());
        cert.verify_self_digest()?;

        let wire = cert.to_canonical_bytes()?;
        assert_eq!(&wire[..8], &CANCEL_DRAIN_CERT_WIRE_MAGIC);
        let ver: [u8; 4] = wire[8..12].try_into()?;
        assert_eq!(u32::from_be_bytes(ver), CANCEL_DRAIN_CERT_FORMAT_VERSION);
        let from_wire = CancellationDrainCertificateV1::from_canonical_bytes(&wire)?;
        assert_eq!(from_wire, cert);
        from_wire.verify_self_digest()?;

        let json_a = cert.to_canonical_json()?;
        let json_b = cert.to_canonical_json()?;
        assert_eq!(json_a, json_b);
        let from_json = CancellationDrainCertificateV1::from_json(&json_a)?;
        assert_eq!(from_json, cert);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        from_json.verify_self_digest()?;

        // Tampering body without resealing MUST fail verify_self_digest with checksum error ID.
        let mut tampered_body = cert.clone();
        tampered_body.reason_chain.push("extra_unsealed".to_owned());
        let err = tampered_body
            .verify_self_digest()
            .err()
            .ok_or("tampered body must fail verify_self_digest")?;
        assert!(matches!(
            err,
            CancellationDrainCertificateError::CertificateDigestMismatch { .. }
        ));
        assert_eq!(err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");
    }

    Ok(())
}

#[test]
fn cancel_drain_cert_v1_rejects_every_wire_byte_tamper_and_non_canonical_decode() -> TestResult {
    let cert = sample_indeterminate_cert()?;
    let wire = cert.to_canonical_bytes()?;

    // Every single byte flip in FSSCDC01 envelope MUST fail closed.
    for idx in 0..wire.len() {
        let mut tampered = wire.clone();
        tampered[idx] ^= 0x01;
        assert!(
            CancellationDrainCertificateV1::from_canonical_bytes(&tampered).is_err(),
            "flipping byte {idx} of {} MUST fail",
            wire.len()
        );
    }

    for cut in [0, 1, 8, 12, 16, 47, wire.len() - 1] {
        assert_eq!(
            CancellationDrainCertificateV1::from_canonical_bytes(&wire[..cut]),
            Err(CancellationDrainCertificateError::Truncated)
        );
    }
    let mut trailing = wire.clone();
    trailing.push(0x00);
    assert_eq!(
        CancellationDrainCertificateV1::from_canonical_bytes(&trailing),
        Err(CancellationDrainCertificateError::TrailingBytes)
    );

    let mut bad_magic = wire.clone();
    bad_magic[..8].copy_from_slice(b"BADMAGIC");
    assert_eq!(
        CancellationDrainCertificateV1::from_canonical_bytes(&bad_magic),
        Err(CancellationDrainCertificateError::BadMagic(*b"BADMAGIC"))
    );

    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&99u32.to_be_bytes());
    assert_eq!(
        CancellationDrainCertificateV1::from_canonical_bytes(&bad_ver),
        Err(CancellationDrainCertificateError::UnsupportedVersion(99))
    );

    let mut bad_sum = wire.clone();
    let last = bad_sum.len() - 1;
    bad_sum[last] ^= 0xFF;
    let sum_err = CancellationDrainCertificateV1::from_canonical_bytes(&bad_sum)
        .err()
        .ok_or("checksum flip must fail")?;
    assert_eq!(sum_err, CancellationDrainCertificateError::ChecksumMismatch);
    assert_eq!(sum_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");

    let body_end = wire.len() - 32;
    let mut h = Sha256Hasher::new();
    h.update(CancellationDrainCertificateV1::SCHEMA.as_bytes());
    h.update(&[0]);
    h.update(&wire[..body_end]);
    assert_eq!(&wire[body_end..], &h.finalize()?);

    let huge = vec![0u8; MAX_CANCEL_DRAIN_WIRE_BYTES + 1];
    assert_eq!(
        CancellationDrainCertificateV1::from_canonical_bytes(&huge)
            .err()
            .map(|e| e.error_id()),
        Some("ERR-SCHEMA-UNSUPPORTED-001")
    );

    // Direct CanonicalDecode on non-canonical -0.0 or negative or NaN potential value MUST reject!
    let mut enc_neg0 = CanonicalEncoder::new();
    enc_neg0.u64(10);
    enc_neg0.u64((-0.0_f64).to_bits());
    enc_neg0.text("draining");
    let raw_neg0 = enc_neg0.finish();
    let mut dec0 = CanonicalDecoder::new(&raw_neg0);
    assert_eq!(
        DrainPotentialSampleV1::decode_canonical(&mut dec0),
        Err(ContractError::NonCanonicalOrdering)
    );

    let mut enc_neg = CanonicalEncoder::new();
    enc_neg.u64(10);
    enc_neg.u64((-1.0_f64).to_bits());
    enc_neg.text("draining");
    let raw_neg = enc_neg.finish();
    let mut dec1 = CanonicalDecoder::new(&raw_neg);
    assert_eq!(
        DrainPotentialSampleV1::decode_canonical(&mut dec1),
        Err(ContractError::InvalidIdentifier)
    );

    let mut enc_nan = CanonicalEncoder::new();
    enc_nan.u64(10);
    enc_nan.u64(f64::NAN.to_bits());
    enc_nan.text("draining");
    let raw_nan = enc_nan.finish();
    let mut dec2 = CanonicalDecoder::new(&raw_nan);
    assert_eq!(
        DrainPotentialSampleV1::decode_canonical(&mut dec2),
        Err(ContractError::InvalidIdentifier)
    );

    Ok(())
}

#[test]
fn cancel_drain_cert_v1_enforces_honesty_and_outcome_effect_preservation() -> TestResult {
    let base = sample_indeterminate_cert()?;
    base.verify_preserved_outcome(&base)?;

    // Clean quiescence (`completed` / `cancelled`) MUST be refused when abandonedChildren or
    // outstandingEffects are non-empty!
    for clean_outcome in [
        CancelDrainOutcomeV1::Completed,
        CancelDrainOutcomeV1::Cancelled,
    ] {
        let mut with_abandoned = base.clone();
        with_abandoned.outstanding_effects.clear();
        with_abandoned.terminal_outcome = clean_outcome;
        assert!(matches!(
            with_abandoned.validate(),
            Err(CancellationDrainCertificateError::InconsistentOutcome(_))
        ));

        let mut with_effects = base.clone();
        with_effects.abandoned_children.clear();
        with_effects.terminal_outcome = clean_outcome;
        assert!(matches!(
            with_effects.validate(),
            Err(CancellationDrainCertificateError::InconsistentOutcome(_))
        ));
    }

    // Mutating ANY protected identity or silently dropping outcomes/effects across replay MUST
    // fail closed with ERR-QUIESCENCE-001 and RecoveryClass::RebaseRequired.
    type CertMutator = fn(&mut CancellationDrainCertificateV1);
    let drifts: [(&str, CertMutator); 11] = [
        ("region_id", |c| c.region_id = "region:other".to_owned()),
        ("request_id", |c| c.request_id = "req:other".to_owned()),
        ("terminal_outcome", |c| {
            c.terminal_outcome = CancelDrainOutcomeV1::Failed;
        }),
        ("drop_outstanding_effect", |c| {
            c.outstanding_effects.clear();
        }),
        ("add_outstanding_effect", |c| {
            c.outstanding_effects.push("ob:extra".to_owned());
        }),
        ("abandoned_children", |c| {
            c.abandoned_children.push("task:another".to_owned());
        }),
        ("last_authority_anchor", |c| {
            c.last_authority_anchor = None;
        }),
        ("requested_at", |c| {
            c.requested_at.latest_ns += 1;
        }),
        ("reason_chain", |c| {
            c.reason_chain.push("extra_reason".to_owned());
        }),
        ("potential_samples", |c| {
            c.potential_samples.clear();
        }),
        ("certificate_digest", |c| {
            c.certificate_digest = ContentDigest::sha256(b"other:cert:digest").to_text();
        }),
    ];

    for (name, mutate) in drifts {
        let mut drifted = base.clone();
        mutate(&mut drifted);
        let err = drifted
            .verify_preserved_outcome(&base)
            .err()
            .ok_or(format!("drift '{name}' must fail verify_preserved_outcome"))?;
        assert_eq!(err.error_id(), "ERR-QUIESCENCE-001", "{name}");
        assert_eq!(
            err.recovery_class(),
            RecoveryClass::RebaseRequired,
            "{name}"
        );
    }

    Ok(())
}

#[test]
fn cancel_drain_cert_v1_rejects_hostile_json_missing_fields_and_invalid_bounds() -> TestResult {
    let base = sample_indeterminate_cert()?;
    let valid_json = base.to_canonical_json()?;

    // 1. Malformed JSON, non-object, duplicate keys, schema mismatch.
    for raw in ["", "[]", "null", "42", "{bad"] {
        assert!(CancellationDrainCertificateV1::from_json(raw).is_err());
    }
    let dup = valid_json.replacen(
        "\"regionId\":\"region:site01:ingest\"",
        "\"regionId\":\"region:site01:ingest\",\"regionId\":\"region:site01:ingest\"",
        1,
    );
    assert!(CancellationDrainCertificateV1::from_json(&dup).is_err());

    let bad_schema = valid_json.replace(
        "fss.cancellation_drain_certificate.v1",
        "fss.cancellation_drain_certificate.v2",
    );
    assert_eq!(
        CancellationDrainCertificateV1::from_json(&bad_schema),
        Err(CancellationDrainCertificateError::SchemaMismatch {
            expected: CancellationDrainCertificateV1::SCHEMA,
            observed: "fss.cancellation_drain_certificate.v2".to_owned(),
        })
    );

    let bad_anchor_schema = valid_json.replace("fss.evidence_anchor.v1", "fss.evidence_anchor.v2");
    assert_ne!(bad_anchor_schema, valid_json);
    let anchor_err = CancellationDrainCertificateV1::from_json(&bad_anchor_schema)
        .err()
        .ok_or("unsupported embedded anchor schema must fail")?;
    assert_eq!(
        anchor_err,
        CancellationDrainCertificateError::SchemaMismatch {
            expected: EvidenceAnchorRecordV1::SCHEMA,
            observed: "fss.evidence_anchor.v2".to_owned(),
        }
    );
    assert_eq!(anchor_err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");

    // 2. Unknown property (`additionalProperties: false`) on root & all nested objects.
    for (needle, replacement) in [
        ("{", "{\"rogue\":1,"),
        ("\"requestedAt\":{", "\"requestedAt\":{\"rogue\":1,"),
        (
            "\"potentialSamples\":[{",
            "\"potentialSamples\":[{\"rogue\":1,",
        ),
        (
            "\"lastAuthorityAnchor\":{",
            "\"lastAuthorityAnchor\":{\"rogue\":1,",
        ),
    ] {
        let tampered = valid_json.replacen(needle, replacement, 1);
        assert_ne!(tampered, valid_json);
        assert!(CancellationDrainCertificateV1::from_json(&tampered).is_err());
    }

    // 3. Explicit null for non-nullable requestedAt.uncertaintyReason MUST be rejected.
    let null_ur = valid_json.replace(
        "\"uncertaintyReason\":\"bounded request-to-drain_start skew\"",
        "\"uncertaintyReason\":null",
    );
    assert_ne!(null_ur, valid_json);
    assert!(CancellationDrainCertificateV1::from_json(&null_ur).is_err());

    // 4. Missing EACH of the 12 required root fields MUST be rejected.
    let required = [
        "schema",
        "regionId",
        "requestId",
        "requestedAt",
        "reasonChain",
        "potentialSamples",
        "completedChildren",
        "abandonedChildren",
        "outstandingEffects",
        "lastAuthorityAnchor",
        "terminalOutcome",
        "certificateDigest",
    ];
    let parsed_root = fss_core::json_input::parse(&valid_json)?;
    let root_obj = parsed_root.object().ok_or("root object")?;
    for req_key in required {
        let mut clone = root_obj.clone();
        assert!(clone.remove(req_key).is_some(), "missing {req_key}");
        assert!(
            CancellationDrainCertificateV1::from_json_value(&fss_core::json_input::Value::Object(
                clone
            ))
            .is_err(),
            "omitting required field '{req_key}' MUST fail"
        );
    }

    // 5. Domain invariant violations: inverted timestamps, empty reasonChain, overlapping
    //    completed/abandoned child, duplicates, negative potential, invalid digest token, bidi.
    let mut inv_ts = base.clone();
    inv_ts.requested_at.earliest_ns = 100;
    inv_ts.requested_at.latest_ns = 99;
    assert!(inv_ts.validate().is_err());

    let mut empty_reasons = base.clone();
    empty_reasons.reason_chain.clear();
    assert!(empty_reasons.validate().is_err());

    let mut overlap = base.clone();
    overlap
        .abandoned_children
        .push(overlap.completed_children[0].clone());
    assert!(overlap.validate().is_err());

    let mut dup_eff = base.clone();
    dup_eff
        .outstanding_effects
        .push(dup_eff.outstanding_effects[0].clone());
    assert!(dup_eff.validate().is_err());

    let mut neg_pot = base.clone();
    neg_pot.potential_samples[0].value = -0.5;
    assert!(neg_pot.validate().is_err());

    let mut bad_digest = base.clone();
    bad_digest.certificate_digest = "BAD_UPPER".to_owned();
    assert!(bad_digest.validate().is_err());

    let mut bidi_reg = base.clone();
    bidi_reg.region_id = "region\u{202E}spoof".to_owned();
    assert!(bidi_reg.validate().is_err());

    let mut ws_req = base;
    ws_req.request_id = "   ".to_owned();
    assert!(ws_req.validate().is_err());

    Ok(())
}

#[test]
fn cancel_drain_cert_v1_seeded_property_roundtrip() -> TestResult {
    const SEED: u64 = 0x5CA1_E000_0030_0017;
    let mut rng = SeededRng::new(SEED);
    let outcomes = [
        CancelDrainOutcomeV1::Cancelled,
        CancelDrainOutcomeV1::Completed,
        CancelDrainOutcomeV1::Failed,
        CancelDrainOutcomeV1::Panicked,
        CancelDrainOutcomeV1::Indeterminate,
    ];

    for idx in 0..32usize {
        let outcome = outcomes[idx % outcomes.len()];
        let allow_residual = !outcome.claims_clean_quiescence();
        let t0 = (rng.next_u64() % 1_000_000_000) as i64;
        let t1 = t0 + (rng.next_u64() % 10_000) as i64;

        let anchor = (idx % 2 == 0).then(|| EvidenceAnchorRecordV1 {
            deployment_id: format!("dep-{idx:02}"),
            observation_epoch: idx as u64,
            capsule_sequence: rng.next_u64() % 100_000,
            authority_root: rng.next_digest("auth").to_text(),
            device_generation: format!("devgen:seed:{idx:02}"),
            stream_generation: format!("streamgen:seed:{idx:02}"),
            schema_epoch: 1,
            policy_epoch: 2,
            adapter_epoch: 3,
            model_generation: None,
            calibration_generation: None,
            graph_generation: None,
            search_generation: None,
            privacy_epoch: (idx % 4 == 0).then_some(idx as u64),
        });

        let cert = CancellationDrainCertificateV1 {
            region_id: format!("region:seed:{idx:03}"),
            request_id: format!("req:seed:{idx:03}"),
            requested_at: CancelDrainTimestampV1 {
                earliest_ns: t0,
                latest_ns: t1,
                clock_basis: "virtual_lab_clock".to_owned(),
                uncertainty_reason: (t0 != t1).then(|| format!("skew-case-{idx}")),
            },
            reason_chain: vec![format!("seed-{SEED:x}-case-{idx}")],
            potential_samples: vec![
                DrainPotentialSampleV1 {
                    time_ns: t0,
                    value: 2.0,
                    regime: "draining".to_owned(),
                },
                DrainPotentialSampleV1 {
                    time_ns: t1,
                    value: if allow_residual { 1.0 } else { 0.0 },
                    regime: if allow_residual {
                        "residual"
                    } else {
                        "quiescent"
                    }
                    .to_owned(),
                },
            ],
            completed_children: vec![format!("child:done:{idx}")],
            abandoned_children: if allow_residual && idx % 3 == 0 {
                vec![format!("child:stuck:{idx}")]
            } else {
                Vec::new()
            },
            outstanding_effects: if allow_residual && idx % 2 == 1 {
                vec![format!("effect:open:{idx}")]
            } else {
                Vec::new()
            },
            last_authority_anchor: anchor,
            terminal_outcome: outcome,
            certificate_digest: String::new(),
        }
        .sealed()?;

        let wire = cert.to_canonical_bytes()?;
        let json = cert.to_canonical_json()?;
        let from_wire = CancellationDrainCertificateV1::from_canonical_bytes(&wire)?;
        let from_json = CancellationDrainCertificateV1::from_json(&json)?;
        assert_eq!(from_wire, cert);
        assert_eq!(from_json, cert);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        from_wire.verify_self_digest()?;
        from_json.verify_self_digest()?;
    }
    Ok(())
}

#[test]
fn cancel_drain_cert_v1_emitted_json_validates_against_draft_2020_12_schema_via_oracle()
-> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/cancellation_drain_certificate.v1.json");

    let indeterminate_full = sample_indeterminate_cert()?;
    let clean_minimal = CancellationDrainCertificateV1 {
        region_id: "region:minimal:01".to_owned(),
        request_id: "req:minimal:01".to_owned(),
        requested_at: CancelDrainTimestampV1 {
            earliest_ns: 1000,
            latest_ns: 1000,
            clock_basis: "virtual_lab_clock".to_owned(),
            uncertainty_reason: None,
        },
        reason_chain: vec!["clean_shutdown".to_owned()],
        potential_samples: Vec::new(),
        completed_children: Vec::new(),
        abandoned_children: Vec::new(),
        outstanding_effects: Vec::new(),
        last_authority_anchor: None,
        terminal_outcome: CancelDrainOutcomeV1::Cancelled,
        certificate_digest: String::new(),
    }
    .sealed()?;

    let panicked_with_anchor = CancellationDrainCertificateV1 {
        region_id: "region:panic:01".to_owned(),
        request_id: "req:panic:01".to_owned(),
        requested_at: CancelDrainTimestampV1 {
            earliest_ns: 2000,
            latest_ns: 2500,
            clock_basis: "host_monotonic".to_owned(),
            uncertainty_reason: Some("bounded monotonic drift".to_owned()),
        },
        reason_chain: vec!["worker_panic".to_owned()],
        potential_samples: vec![DrainPotentialSampleV1 {
            time_ns: 2500,
            value: 1.0,
            regime: "panicked".to_owned(),
        }],
        completed_children: vec!["task:ok".to_owned()],
        abandoned_children: vec!["task:panicked".to_owned()],
        outstanding_effects: vec!["ob:unreconciled".to_owned()],
        last_authority_anchor: Some(sample_anchor()),
        terminal_outcome: CancelDrainOutcomeV1::Panicked,
        certificate_digest: String::new(),
    }
    .sealed()?;

    let cases = [
        (
            "indeterminate_full_with_anchor",
            indeterminate_full.to_canonical_json()?,
        ),
        (
            "clean_minimal_null_anchor",
            clean_minimal.to_canonical_json()?,
        ),
        (
            "panicked_with_anchor",
            panicked_with_anchor.to_canonical_json()?,
        ),
    ];

    let tmp_dir = std::env::temp_dir().join(format!(
        "fss-cancel-drain-cert-oracle-{}",
        std::process::id()
    ));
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
