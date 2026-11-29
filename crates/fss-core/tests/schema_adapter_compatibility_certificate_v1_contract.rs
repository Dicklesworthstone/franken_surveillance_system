#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Comprehensive contract suite for P0 `SCHEMA-ADAPTER-CERT-001`
//! (`fss.adapter_compatibility_certificate.v1`, bead `fss-x4a.30.16`, blocking `GATE-020`).
//!
//! Proves:
//! - Canonical wire (`FSSACC01`) + strictly alphabetical compact JSON round-trip across all four
//!   statuses (`qualified`, `degraded`, `revoked`, `lab_only`) and nullable/optional fields.
//! - `SCHEMA-ADAPTER-CERT-001` exact-tuple enforcement (`ERR-FIRMWARE-DRIFT-001` on drift in ANY
//!   of the 8 tuple coordinates; wildcard `*` rejection; `INV-024` `NotQualified` refusal).
//! - Declared invalidator transitions (`qualified -> degraded`, `qualified -> revoked`,
//!   `degraded -> revoked`, `lab_only -> revoked`), terminal `revoked` anti-resurrection,
//!   cross-tuple mutation refusal, stale-receipt promotion refusal, and `qualified` requiring
//!   retained `liveEvidenceRoot`.
//! - Hostile wire & JSON rejection (every magic/version/length/checksum/trailing-byte tamper,
//!   wire `SchemaMismatch` / `SecretLeakage` preservation, OOM pre-allocation count bound,
//!   missing EACH of all 18 required root keys + 3 `validFrom` keys, `additionalProperties: false`,
//!   duplicate keys, `uncertaintyReason: null` rejection, leading `+` integers, secret leakage,
//!   invalid root patterns, all-zero digests, forbidden control/bidi chars).
//! - Deterministic seeded property round-trip (`SeededRng`, 24 iterations).
//! - Live Draft 2020-12 JSON Schema oracle validation via `scripts/json_instance_validate.py`
//!   against `schemas/adapter_compatibility_certificate.v1.json`.

use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    ADAPTER_CERT_FORMAT_VERSION, ADAPTER_CERT_WIRE_MAGIC, AdapterCertValidFromV1,
    AdapterCompatibilityCertificateError, AdapterCompatibilityCertificateV1,
    AdapterCompatibilityStatusV1, AdapterCompatibilityTupleV1, CanonicalDecode, CanonicalDecoder,
    CanonicalEncode, CanonicalEncoder, ContentDigest, ContractError, MAX_ADAPTER_CERT_WIRE_BYTES,
    RecoveryClass, Sha256Hasher,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn d(label: &str) -> ContentDigest {
    ContentDigest::sha256(label.as_bytes())
}

fn d_str(label: &str) -> String {
    d(label).to_text()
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

fn qualified_cert() -> AdapterCompatibilityCertificateV1 {
    AdapterCompatibilityCertificateV1 {
        certificate_id: "cert:adp-rtsp-001:axis-p3245v:v1".to_owned(),
        adapter_id: "adapter:adp-rtsp-001".to_owned(),
        device_manufacturer: "Axis".to_owned(),
        device_model: "P3245-V".to_owned(),
        hardware_revision: "HW-2.0".to_owned(),
        firmware_version: "gen:firmware:11-8-64".to_owned(),
        application_version: Some("gen:app:axis-os-11-8".to_owned()),
        protocol_profile: "rtsp:rfc2326:tcp-interleaved".to_owned(),
        platform: "aarch64-apple-darwin".to_owned(),
        capabilities: vec![
            "snapshot".to_owned(),
            "streaming".to_owned(),
            "telemetry".to_owned(),
        ],
        limitations: vec!["h264 main/high profile only; no two-way audio".to_owned()],
        fixture_root: d_str("fixture:axis:p3245v:v1"),
        live_evidence_root: Some(d_str("live:axis:p3245v:v1")),
        qualification_receipt_root: d_str("receipt:axis:p3245v:v1"),
        valid_from: AdapterCertValidFromV1 {
            earliest_ns: 1_700_000_000_000_000_000,
            latest_ns: 1_700_000_000_005_000_000,
            clock_basis: "ntp_synced".to_owned(),
            uncertainty_reason: Some("5ms ntp dispersion window".to_owned()),
        },
        invalidators: vec![
            "firmware_ota_update".to_owned(),
            "rtsp_sdp_grammar_change".to_owned(),
        ],
        status: AdapterCompatibilityStatusV1::Qualified,
    }
}

fn lab_only_minimal_cert() -> AdapterCompatibilityCertificateV1 {
    AdapterCompatibilityCertificateV1 {
        certificate_id: "cert:adp-wyze-v4-lab-001:hl-cam4:lab-1".to_owned(),
        adapter_id: "adapter:adp-wyze-v4-lab-001".to_owned(),
        device_manufacturer: "Wyze".to_owned(),
        device_model: "HL_CAM4".to_owned(),
        hardware_revision: "rev-a".to_owned(),
        firmware_version: "gen:firmware:4-52-17-26".to_owned(),
        application_version: None,
        protocol_profile: "tutk-iotc:new;gate-090".to_owned(),
        platform: "aarch64-apple-darwin".to_owned(),
        capabilities: vec![],
        limitations: vec![],
        fixture_root: "fixture:wyze-v4:lab-2026-10-07".to_owned(),
        live_evidence_root: None,
        qualification_receipt_root: "receipt:wyze-v4:lab-2026-10-07".to_owned(),
        valid_from: AdapterCertValidFromV1 {
            earliest_ns: 1_700_100_000_000_000_000,
            latest_ns: 1_700_100_000_000_000_000,
            clock_basis: "virtual_lab_clock".to_owned(),
            uncertainty_reason: None,
        },
        invalidators: vec!["firmware_ota_update".to_owned()],
        status: AdapterCompatibilityStatusV1::LabOnly,
    }
}

#[test]
fn adapter_cert_v1_roundtrips_wire_json_all_statuses_and_digests() -> TestResult {
    let qual = qualified_cert();
    assert!(!qual.grants_effect_authority());
    assert_eq!(
        AdapterCompatibilityCertificateV1::SCHEMA,
        "fss.adapter_compatibility_certificate.v1"
    );
    assert_eq!(
        AdapterCompatibilityCertificateV1::DIGEST_DOMAIN,
        "fss.adapter_compatibility_certificate.record.v1"
    );

    let lab = lab_only_minimal_cert();
    let degraded = qual.transition_on_invalidator(
        "rtsp_sdp_grammar_change",
        AdapterCompatibilityStatusV1::Degraded,
        "cert:adp-rtsp-001:axis-p3245v:v2-degraded",
        d_str("receipt:axis:p3245v:v2-degraded"),
        AdapterCertValidFromV1 {
            earliest_ns: 1_700_000_100_000_000_000,
            latest_ns: 1_700_000_100_002_000_000,
            clock_basis: "ntp_synced".to_owned(),
            uncertainty_reason: None,
        },
    )?;
    let revoked = degraded.transition_on_invalidator(
        "firmware_ota_update",
        AdapterCompatibilityStatusV1::Revoked,
        "cert:adp-rtsp-001:axis-p3245v:v3-revoked",
        d_str("receipt:axis:p3245v:v3-revoked"),
        AdapterCertValidFromV1 {
            earliest_ns: 1_700_000_200_000_000_000,
            latest_ns: 1_700_000_200_002_000_000,
            clock_basis: "ntp_synced".to_owned(),
            uncertainty_reason: None,
        },
    )?;

    // All three transitioned certificates share the exact same tuple_digest, while their
    // certificate_digests are strictly distinct.
    assert_eq!(
        qual.tuple().tuple_digest()?,
        degraded.tuple().tuple_digest()?
    );
    assert_eq!(
        qual.tuple().tuple_digest()?,
        revoked.tuple().tuple_digest()?
    );
    assert_ne!(qual.certificate_digest()?, degraded.certificate_digest()?);
    assert_ne!(
        degraded.certificate_digest()?,
        revoked.certificate_digest()?
    );
    assert_ne!(qual.certificate_digest()?, qual.tuple().tuple_digest()?);

    for cert in [&qual, &lab, &degraded, &revoked] {
        let wire = cert.to_canonical_bytes()?;
        assert_eq!(&wire[0..8], &ADAPTER_CERT_WIRE_MAGIC);
        let from_wire = AdapterCompatibilityCertificateV1::from_canonical_bytes(&wire)?;
        assert_eq!(&from_wire, cert);

        let json = cert.to_canonical_json()?;
        let from_json = AdapterCompatibilityCertificateV1::from_json(&json)?;
        assert_eq!(&from_json, cert);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        assert_eq!(from_json.certificate_digest()?, cert.certificate_digest()?);
    }

    // Minimal lab cert omits optional uncertaintyReason and emits explicit null for nullable
    // applicationVersion and liveEvidenceRoot.
    let lab_json = lab.to_canonical_json()?;
    assert!(lab_json.contains("\"applicationVersion\":null"));
    assert!(lab_json.contains("\"liveEvidenceRoot\":null"));
    assert!(!lab_json.contains("\"uncertaintyReason\""));

    // Strictly alphabetical root key ordering check.
    let qual_json = qual.to_canonical_json()?;
    let ordered_keys = [
        "\"adapterId\":",
        "\"applicationVersion\":",
        "\"capabilities\":",
        "\"certificateId\":",
        "\"deviceManufacturer\":",
        "\"deviceModel\":",
        "\"firmwareVersion\":",
        "\"fixtureRoot\":",
        "\"hardwareRevision\":",
        "\"invalidators\":",
        "\"limitations\":",
        "\"liveEvidenceRoot\":",
        "\"platform\":",
        "\"protocolProfile\":",
        "\"qualificationReceiptRoot\":",
        "\"schema\":",
        "\"status\":",
        "\"validFrom\":",
    ];
    let mut prev_pos = 0usize;
    for key in ordered_keys {
        let pos = qual_json.find(key).ok_or("missing root key")?;
        assert!(pos >= prev_pos, "root key {key} out of alphabetical order");
        prev_pos = pos;
    }

    Ok(())
}

#[test]
fn adapter_cert_v1_enforces_exact_tuple_and_invalidator_transitions() -> TestResult {
    let cert = qualified_cert();
    let exact_tuple = cert.tuple();
    cert.verify_exact_tuple(&exact_tuple)?;
    cert.verify_qualified_for_tuple(&exact_tuple)?;

    // Drift on EVERY single one of the 8 tuple coordinates MUST fail closed with
    // TupleMismatch -> ERR-FIRMWARE-DRIFT-001 (RebaseRequired).
    let drifted_cases: Vec<(&'static str, AdapterCompatibilityTupleV1)> = vec![
        (
            "adapterId",
            AdapterCompatibilityTupleV1 {
                adapter_id: "adapter:adp-rtsp-002".to_owned(),
                ..exact_tuple.clone()
            },
        ),
        (
            "deviceManufacturer",
            AdapterCompatibilityTupleV1 {
                device_manufacturer: "Hikvision".to_owned(),
                ..exact_tuple.clone()
            },
        ),
        (
            "deviceModel",
            AdapterCompatibilityTupleV1 {
                device_model: "P3245-LVE".to_owned(),
                ..exact_tuple.clone()
            },
        ),
        (
            "hardwareRevision",
            AdapterCompatibilityTupleV1 {
                hardware_revision: "HW-2.1".to_owned(),
                ..exact_tuple.clone()
            },
        ),
        (
            "firmwareVersion",
            AdapterCompatibilityTupleV1 {
                firmware_version: "gen:firmware:11-8-65".to_owned(),
                ..exact_tuple.clone()
            },
        ),
        (
            "applicationVersion",
            AdapterCompatibilityTupleV1 {
                application_version: None,
                ..exact_tuple.clone()
            },
        ),
        (
            "protocolProfile",
            AdapterCompatibilityTupleV1 {
                protocol_profile: "rtsp:rfc2326:udp".to_owned(),
                ..exact_tuple.clone()
            },
        ),
        (
            "platform",
            AdapterCompatibilityTupleV1 {
                platform: "x86_64-unknown-linux-gnu".to_owned(),
                ..exact_tuple.clone()
            },
        ),
    ];
    for (expected_field, drifted_tuple) in drifted_cases {
        let err = cert
            .verify_exact_tuple(&drifted_tuple)
            .err()
            .ok_or("drifted tuple must fail")?;
        assert!(
            matches!(
                err,
                AdapterCompatibilityCertificateError::TupleMismatch { field, .. }
                    if field == expected_field
            ),
            "expected TupleMismatch on '{expected_field}', got {err:?}"
        );
        assert_eq!(err.error_id(), "ERR-FIRMWARE-DRIFT-001");
        assert_eq!(err.recovery_class(), RecoveryClass::RebaseRequired);
    }

    // Wildcards (`*`, `?`) and mutable aliases (`latest`, `any`, `gen:firmware:latest`) MUST be
    // rejected at validation time ("exact tuple only").
    for hostile_fw in [
        "gen:firmware:11-8-*",
        "gen:firmware:11-8-6?",
        "gen:firmware:latest",
        "latest",
        "any",
        "unknown",
    ] {
        let mut bad_fw = cert.clone();
        bad_fw.firmware_version = hostile_fw.to_owned();
        assert!(
            bad_fw.validate().is_err(),
            "mutable/wildcard firmwareVersion '{hostile_fw}' MUST fail"
        );
    }

    // Qualified without liveEvidenceRoot MUST fail closed.
    let mut qual_no_live = cert.clone();
    qual_no_live.live_evidence_root = None;
    assert!(matches!(
        qual_no_live.validate(),
        Err(AdapterCompatibilityCertificateError::CompatibilityViolation(_))
    ));

    // LabOnly, Degraded, Revoked pass verify_exact_tuple on matching tuple,
    // but ALL fail verify_qualified_for_tuple (`INV-024`).
    let lab = lab_only_minimal_cert();
    lab.verify_exact_tuple(&lab.tuple())?;
    let lab_err = lab
        .verify_qualified_for_tuple(&lab.tuple())
        .err()
        .ok_or("lab_only cannot claim qualified")?;
    assert!(matches!(
        lab_err,
        AdapterCompatibilityCertificateError::NotQualified {
            status: AdapterCompatibilityStatusV1::LabOnly,
            ..
        }
    ));
    assert_eq!(lab_err.error_id(), "ERR-ADAPTER-SEMANTIC-INVARIANT-001");

    // Undeclared invalidator MUST fail.
    let vf_next = AdapterCertValidFromV1 {
        earliest_ns: cert.valid_from.earliest_ns + 1_000,
        latest_ns: cert.valid_from.latest_ns + 1_000,
        clock_basis: "ntp_synced".to_owned(),
        uncertainty_reason: None,
    };
    assert!(matches!(
        cert.transition_on_invalidator(
            "undeclared_reason",
            AdapterCompatibilityStatusV1::Revoked,
            "cert:new-1",
            d_str("receipt:new-1"),
            vf_next.clone(),
        ),
        Err(AdapterCompatibilityCertificateError::CompatibilityViolation(_))
    ));

    // Invalidator cannot keep Qualified or transition to LabOnly.
    for illegal_target in [
        AdapterCompatibilityStatusV1::Qualified,
        AdapterCompatibilityStatusV1::LabOnly,
    ] {
        assert!(matches!(
            cert.transition_on_invalidator(
                "firmware_ota_update",
                illegal_target,
                "cert:new-illegal",
                d_str("receipt:new-illegal"),
                vf_next.clone(),
            ),
            Err(AdapterCompatibilityCertificateError::CompatibilityViolation(_))
        ));
    }

    // Invalidator reusing stale qualificationReceiptRoot MUST fail closed.
    assert!(matches!(
        cert.transition_on_invalidator(
            "firmware_ota_update",
            AdapterCompatibilityStatusV1::Degraded,
            "cert:stale-receipt",
            cert.qualification_receipt_root.clone(),
            vf_next.clone(),
        ),
        Err(AdapterCompatibilityCertificateError::CompatibilityViolation(_))
    ));

    // Revoked is terminal: cannot transition further AND cannot be resurrected.
    let revoked = cert.transition_on_invalidator(
        "firmware_ota_update",
        AdapterCompatibilityStatusV1::Revoked,
        "cert:revoked-1",
        d_str("receipt:revoked-1"),
        vf_next.clone(),
    )?;
    assert!(matches!(
        revoked.transition_on_invalidator(
            "firmware_ota_update",
            AdapterCompatibilityStatusV1::Degraded,
            "cert:revoked-2",
            d_str("receipt:revoked-2"),
            vf_next.clone(),
        ),
        Err(AdapterCompatibilityCertificateError::CompatibilityViolation(_))
    ));
    let mut resurrected = revoked.clone();
    resurrected.certificate_id = "cert:resurrected".to_owned();
    resurrected.status = AdapterCompatibilityStatusV1::Qualified;
    resurrected.qualification_receipt_root = d_str("receipt:resurrected");
    assert!(matches!(
        resurrected.verify_transition_from(&revoked),
        Err(AdapterCompatibilityCertificateError::CompatibilityViolation(_))
    ));

    // Promoting LabOnly -> Qualified with stale qualificationReceiptRoot fails closed;
    // with new receipt AND liveEvidenceRoot succeeds!
    let mut stale_promote = lab.clone();
    stale_promote.certificate_id = "cert:wyze-promoted-stale".to_owned();
    stale_promote.live_evidence_root = Some(d_str("live:wyze:v1"));
    stale_promote.status = AdapterCompatibilityStatusV1::Qualified;
    assert!(matches!(
        stale_promote.verify_transition_from(&lab),
        Err(AdapterCompatibilityCertificateError::CompatibilityViolation(_))
    ));
    let mut valid_promote = stale_promote;
    valid_promote.qualification_receipt_root = d_str("receipt:wyze:qualified:v2");
    valid_promote.verify_transition_from(&lab)?;

    // Cross-tuple transition MUST fail with TupleMismatch.
    let mut cross_tuple = cert.clone();
    cross_tuple.certificate_id = "cert:cross-tuple".to_owned();
    cross_tuple.firmware_version = "gen:firmware:11-9-0".to_owned();
    assert!(matches!(
        cross_tuple.verify_transition_from(&cert),
        Err(AdapterCompatibilityCertificateError::TupleMismatch {
            field: "firmwareVersion",
            ..
        })
    ));

    Ok(())
}

#[test]
fn adapter_cert_v1_rejects_every_wire_tamper_and_preserves_wire_errors() -> TestResult {
    let cert = qualified_cert();
    let wire = cert.to_canonical_bytes()?;

    assert_eq!(
        AdapterCompatibilityCertificateV1::from_canonical_bytes(&wire[..10]),
        Err(AdapterCompatibilityCertificateError::Truncated)
    );
    assert_eq!(
        AdapterCompatibilityCertificateV1::from_canonical_bytes(&wire[..wire.len() - 1]),
        Err(AdapterCompatibilityCertificateError::Truncated)
    );

    let mut trailing = wire.clone();
    trailing.push(0xAA);
    assert_eq!(
        AdapterCompatibilityCertificateV1::from_canonical_bytes(&trailing),
        Err(AdapterCompatibilityCertificateError::TrailingBytes)
    );

    let mut bad_magic = wire.clone();
    bad_magic[..8].copy_from_slice(b"BADMAGIC");
    assert_eq!(
        AdapterCompatibilityCertificateV1::from_canonical_bytes(&bad_magic),
        Err(AdapterCompatibilityCertificateError::BadMagic(*b"BADMAGIC"))
    );

    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&7u32.to_be_bytes());
    let ver_err = AdapterCompatibilityCertificateV1::from_canonical_bytes(&bad_ver)
        .err()
        .ok_or("bad version must fail")?;
    assert_eq!(
        ver_err,
        AdapterCompatibilityCertificateError::UnsupportedVersion(7)
    );
    assert_eq!(ver_err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");

    let mut bad_sum = wire.clone();
    let last = bad_sum.len() - 1;
    bad_sum[last] ^= 0xFF;
    let sum_err = AdapterCompatibilityCertificateV1::from_canonical_bytes(&bad_sum)
        .err()
        .ok_or("checksum flip must fail")?;
    assert_eq!(
        sum_err,
        AdapterCompatibilityCertificateError::ChecksumMismatch
    );
    assert_eq!(sum_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");

    let huge = vec![0u8; MAX_ADAPTER_CERT_WIRE_BYTES + 1];
    assert!(matches!(
        AdapterCompatibilityCertificateV1::from_canonical_bytes(&huge),
        Err(AdapterCompatibilityCertificateError::Oversized { .. })
    ));

    // Checksum-valid wire envelope with wrong schema MUST preserve SchemaMismatch.
    let mut bad_schema_enc = CanonicalEncoder::new();
    bad_schema_enc.text("fss.adapter_compatibility_certificate.v99");
    let bad_schema_payload = bad_schema_enc.finish();
    let mut bad_schema_wire = Vec::new();
    bad_schema_wire.extend_from_slice(&ADAPTER_CERT_WIRE_MAGIC);
    bad_schema_wire.extend_from_slice(&ADAPTER_CERT_FORMAT_VERSION.to_be_bytes());
    bad_schema_wire.extend_from_slice(&(bad_schema_payload.len() as u32).to_be_bytes());
    bad_schema_wire.extend_from_slice(&bad_schema_payload);
    let mut h_schema = Sha256Hasher::new();
    h_schema.update(AdapterCompatibilityCertificateV1::SCHEMA.as_bytes());
    h_schema.update(&[0]);
    h_schema.update(&bad_schema_wire);
    bad_schema_wire.extend_from_slice(&h_schema.finalize()?);
    assert_eq!(
        AdapterCompatibilityCertificateV1::from_canonical_bytes(&bad_schema_wire),
        Err(AdapterCompatibilityCertificateError::SchemaMismatch {
            expected: AdapterCompatibilityCertificateV1::SCHEMA,
            observed: "fss.adapter_compatibility_certificate.v99".to_owned(),
        })
    );

    // Checksum-valid wire envelope with embedded secret MUST preserve SecretLeakage.
    let mut secret_cert = lab_only_minimal_cert();
    secret_cert
        .limitations
        .push("rtsp://admin:hunter2@192.168.1.9/stream".to_owned());
    let secret_payload = secret_cert.canonical_bytes();
    let mut secret_wire = Vec::new();
    secret_wire.extend_from_slice(&ADAPTER_CERT_WIRE_MAGIC);
    secret_wire.extend_from_slice(&ADAPTER_CERT_FORMAT_VERSION.to_be_bytes());
    secret_wire.extend_from_slice(&(secret_payload.len() as u32).to_be_bytes());
    secret_wire.extend_from_slice(&secret_payload);
    let mut h_sec = Sha256Hasher::new();
    h_sec.update(AdapterCompatibilityCertificateV1::SCHEMA.as_bytes());
    h_sec.update(&[0]);
    h_sec.update(&secret_wire);
    secret_wire.extend_from_slice(&h_sec.finalize()?);
    assert!(matches!(
        AdapterCompatibilityCertificateV1::from_canonical_bytes(&secret_wire),
        Err(AdapterCompatibilityCertificateError::SecretLeakage(_))
    ));

    // Pre-allocation OOM defense: claiming 50_000 capabilities in tiny payload MUST fail cleanly.
    let mut oom_enc = CanonicalEncoder::new();
    oom_enc.text(AdapterCompatibilityCertificateV1::SCHEMA);
    for tok in ["cert:oom", "adapter:oom", "Mfg", "Model", "Rev1", "fw-1"] {
        oom_enc.text(tok);
    }
    oom_enc.bool(false); // application_version
    oom_enc.text("rtsp:rfc2326");
    oom_enc.text("aarch64-apple-darwin");
    oom_enc.u64(50_000); // impossible capability count
    let oom_raw = oom_enc.finish();
    let mut oom_dec = CanonicalDecoder::new(&oom_raw);
    assert_eq!(
        AdapterCompatibilityCertificateV1::decode_canonical(&mut oom_dec),
        Err(ContractError::CountBoundExceeded)
    );

    Ok(())
}

#[test]
fn adapter_cert_v1_rejects_hostile_json_missing_fields_secrets_and_bad_roots() -> TestResult {
    let base = qualified_cert();
    let valid_json = base.to_canonical_json()?;

    for raw in ["", "[]", "null", "42", "{bad"] {
        assert!(AdapterCompatibilityCertificateV1::from_json(raw).is_err());
    }

    // Duplicate key rejected.
    let dup = valid_json.replacen(
        "\"status\":\"qualified\"",
        "\"status\":\"qualified\",\"status\":\"qualified\"",
        1,
    );
    assert!(AdapterCompatibilityCertificateV1::from_json(&dup).is_err());

    // Wrong schema rejected with SchemaMismatch.
    let bad_schema = valid_json.replace(
        "fss.adapter_compatibility_certificate.v1",
        "fss.adapter_compatibility_certificate.v2",
    );
    assert_eq!(
        AdapterCompatibilityCertificateV1::from_json(&bad_schema),
        Err(AdapterCompatibilityCertificateError::SchemaMismatch {
            expected: AdapterCompatibilityCertificateV1::SCHEMA,
            observed: "fss.adapter_compatibility_certificate.v2".to_owned(),
        })
    );

    // Unknown keys (`additionalProperties: false`) on root and validFrom.
    for (needle, replacement) in [
        ("{", "{\"rogue\":1,"),
        ("\"validFrom\":{", "\"validFrom\":{\"rogue\":1,"),
    ] {
        let tampered = valid_json.replacen(needle, replacement, 1);
        assert_ne!(tampered, valid_json);
        assert!(AdapterCompatibilityCertificateV1::from_json(&tampered).is_err());
    }

    // Missing EACH of the 18 required root fields MUST be rejected (including nullable
    // applicationVersion and liveEvidenceRoot!).
    let required_root = [
        "schema",
        "certificateId",
        "adapterId",
        "deviceManufacturer",
        "deviceModel",
        "hardwareRevision",
        "firmwareVersion",
        "applicationVersion",
        "protocolProfile",
        "platform",
        "capabilities",
        "limitations",
        "fixtureRoot",
        "liveEvidenceRoot",
        "qualificationReceiptRoot",
        "validFrom",
        "invalidators",
        "status",
    ];
    let parsed_root = fss_core::json_input::parse(&valid_json)?;
    let root_obj = parsed_root.object().ok_or("root object")?;
    for key in required_root {
        let mut clone = root_obj.clone();
        assert!(clone.remove(key).is_some(), "missing {key}");
        assert!(
            AdapterCompatibilityCertificateV1::from_json_value(
                &fss_core::json_input::Value::Object(clone)
            )
            .is_err(),
            "omitting required root key '{key}' MUST fail"
        );
    }

    // Missing EACH of validFrom's 3 required fields, null uncertaintyReason, leading '+' int,
    // and inverted earliestNs > latestNs MUST fail.
    let vf_obj = root_obj
        .get("validFrom")
        .and_then(|v| v.object())
        .ok_or("validFrom obj")?;
    for req_vf in ["earliestNs", "latestNs", "clockBasis"] {
        let mut vf_clone = vf_obj.clone();
        vf_clone.remove(req_vf);
        let mut r_clone = root_obj.clone();
        r_clone.insert(
            "validFrom".to_owned(),
            fss_core::json_input::Value::Object(vf_clone),
        );
        assert!(
            AdapterCompatibilityCertificateV1::from_json_value(
                &fss_core::json_input::Value::Object(r_clone)
            )
            .is_err()
        );
    }
    let mut null_reason_vf = vf_obj.clone();
    null_reason_vf.insert(
        "uncertaintyReason".to_owned(),
        fss_core::json_input::Value::Null,
    );
    let mut r_null_reason = root_obj.clone();
    r_null_reason.insert(
        "validFrom".to_owned(),
        fss_core::json_input::Value::Object(null_reason_vf),
    );
    assert!(
        AdapterCompatibilityCertificateV1::from_json_value(&fss_core::json_input::Value::Object(
            r_null_reason
        ))
        .is_err()
    );

    let mut plus_vf = vf_obj.clone();
    plus_vf.insert(
        "earliestNs".to_owned(),
        fss_core::json_input::Value::Number("+100".to_owned()),
    );
    let mut r_plus = root_obj.clone();
    r_plus.insert(
        "validFrom".to_owned(),
        fss_core::json_input::Value::Object(plus_vf),
    );
    assert!(
        AdapterCompatibilityCertificateV1::from_json_value(&fss_core::json_input::Value::Object(
            r_plus
        ))
        .is_err()
    );

    let mut inverted = base.clone();
    inverted.valid_from.earliest_ns = inverted.valid_from.latest_ns + 1;
    assert!(inverted.validate().is_err());

    // Invalid root tokens (too short, uppercase, all-zero sha256) MUST fail.
    for bad_root in [
        "short",
        "UPPERCASE:root:123",
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "sha256:not-64-hex",
    ] {
        let mut c = base.clone();
        c.fixture_root = bad_root.to_owned();
        assert!(c.validate().is_err(), "bad root '{bad_root}' MUST fail");
    }

    // Secret leakage in URI/fragment/inline flags/headers/PEM/semicolon-delimited params MUST fail.
    for secret in [
        "https://user:pw@vendor.example/fw",
        "https://vendor.example/cb#access_token=eyJxyz",
        "--api-key=sk-secret-123",
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI",
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9",
        "-----BEGIN PRIVATE KEY-----MIIEvQIBADANBg",
        "mode=strict;password=hunter2",
    ] {
        let mut c = base.clone();
        c.limitations.push(secret.to_owned());
        assert!(
            matches!(
                c.validate(),
                Err(AdapterCompatibilityCertificateError::SecretLeakage(_))
            ),
            "secret '{secret}' MUST fail with SecretLeakage"
        );
    }

    // Control / bidi chars & duplicate entries MUST fail.
    let mut bidi = base.clone();
    bidi.certificate_id = "cert:\u{202E}spoof".to_owned();
    assert!(bidi.validate().is_err());

    let mut dup_cap = base;
    dup_cap.capabilities.push("streaming".to_owned());
    assert!(dup_cap.validate().is_err());

    Ok(())
}

#[test]
fn adapter_cert_v1_seeded_property_roundtrip() -> TestResult {
    const SEED: u64 = 0x5CA1_E000_0030_0016;
    let mut rng = SeededRng::new(SEED);
    let statuses = [
        AdapterCompatibilityStatusV1::Qualified,
        AdapterCompatibilityStatusV1::Degraded,
        AdapterCompatibilityStatusV1::Revoked,
        AdapterCompatibilityStatusV1::LabOnly,
    ];

    for idx in 0..24usize {
        let status = statuses[idx % statuses.len()];
        let earliest = 1_700_000_000_000_000_000_i128 + (idx as i128) * 10_000_000;
        let delta = (rng.next_u64() % 5_000_000) as i128;
        let live_evidence_root =
            if status == AdapterCompatibilityStatusV1::Qualified || idx % 2 == 0 {
                Some(rng.next_digest_str(&format!("live:{idx}")))
            } else {
                None
            };
        let cert = AdapterCompatibilityCertificateV1 {
            certificate_id: format!("cert:seed:{idx:03}"),
            adapter_id: format!("adapter:adp-seed-{idx:02}"),
            device_manufacturer: format!("Vendor{}", idx % 5),
            device_model: format!("Model-{}", 100 + idx),
            hardware_revision: format!("HW-{}.{}", idx % 3, idx % 4),
            firmware_version: format!("gen:firmware:{}.{}.{}", 1 + idx % 4, idx % 10, idx % 20),
            application_version: (idx % 3 != 0).then(|| format!("gen:app:{idx}.0")),
            protocol_profile: format!("rtsp:rfc2326:profile-{idx}"),
            platform: if idx % 2 == 0 {
                "aarch64-apple-darwin".to_owned()
            } else {
                "x86_64-unknown-linux-gnu".to_owned()
            },
            capabilities: vec!["streaming".to_owned(), format!("cap_{idx}")],
            limitations: vec![format!("limit_{idx}: bounded test")],
            fixture_root: rng.next_digest_str(&format!("fix:{idx}")),
            live_evidence_root,
            qualification_receipt_root: rng.next_digest_str(&format!("qual:{idx}")),
            valid_from: AdapterCertValidFromV1 {
                earliest_ns: earliest,
                latest_ns: earliest + delta,
                clock_basis: "ntp_synced".to_owned(),
                uncertainty_reason: (delta > 0).then(|| format!("window={delta}ns")),
            },
            invalidators: vec![format!("inv_{idx}_fw_bump")],
            status,
        };

        let wire = cert.to_canonical_bytes()?;
        let json = cert.to_canonical_json()?;
        let from_wire = AdapterCompatibilityCertificateV1::from_canonical_bytes(&wire)?;
        let from_json = AdapterCompatibilityCertificateV1::from_json(&json)?;
        assert_eq!(from_wire, cert);
        assert_eq!(from_json, cert);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        assert_eq!(from_json.certificate_digest()?, cert.certificate_digest()?);
        cert.verify_exact_tuple(&cert.tuple())?;
    }
    Ok(())
}

#[test]
fn adapter_cert_v1_emitted_json_validates_against_draft_2020_12_schema_via_oracle() -> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/adapter_compatibility_certificate.v1.json");

    let qual = qualified_cert();
    let lab = lab_only_minimal_cert();
    let degraded = qual.transition_on_invalidator(
        "rtsp_sdp_grammar_change",
        AdapterCompatibilityStatusV1::Degraded,
        "cert:oracle:degraded",
        d_str("receipt:oracle:degraded"),
        AdapterCertValidFromV1 {
            earliest_ns: qual.valid_from.earliest_ns + 100,
            latest_ns: qual.valid_from.latest_ns + 100,
            clock_basis: "ntp_synced".to_owned(),
            uncertainty_reason: None,
        },
    )?;
    let revoked = degraded.transition_on_invalidator(
        "firmware_ota_update",
        AdapterCompatibilityStatusV1::Revoked,
        "cert:oracle:revoked",
        d_str("receipt:oracle:revoked"),
        AdapterCertValidFromV1 {
            earliest_ns: degraded.valid_from.earliest_ns + 100,
            latest_ns: degraded.valid_from.latest_ns + 100,
            clock_basis: "ntp_synced".to_owned(),
            uncertainty_reason: None,
        },
    )?;

    let cases = [
        ("qualified_full", qual.to_canonical_json()?),
        ("lab_only_minimal", lab.to_canonical_json()?),
        ("degraded_transition", degraded.to_canonical_json()?),
        ("revoked_terminal", revoked.to_canonical_json()?),
    ];

    let tmp_dir =
        std::env::temp_dir().join(format!("fss-adapter-cert-oracle-{}", std::process::id()));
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
