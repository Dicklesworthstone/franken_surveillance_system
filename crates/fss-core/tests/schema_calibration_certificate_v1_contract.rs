#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Deterministic contract, golden JSON, binary wire, compatibility-rule, every-byte-tamper,
//! physical-invariant, and hostile-input test suite for `SCHEMA-CALIBRATION-CERT-001`
//! (`fss.calibration_certificate.v1`).

use std::error::Error;

use fss_core::{
    CALIBRATION_CERT_FORMAT_VERSION, CALIBRATION_CERT_WIRE_MAGIC, CalibrationCertificateCodecError,
    CalibrationCertificateV1, CalibrationCertificateV1Params, CalibrationCoverageV1,
    CalibrationResidualsV1, CalibrationSensorEntryV1, CalibrationSensorEntryV1Params,
    CalibrationTransitionKind, CalibrationValidityV1, CanonicalDecode, CanonicalDecoder,
    CanonicalEncode, CanonicalEncoder, ContentDigest, ContractError, MAX_CALIBRATION_CERT_SENSORS,
    MAX_CALIBRATION_CERT_WIRE_BYTES, RecoveryClass,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn identity_4x4() -> [f64; 16] {
    [
        1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0,
    ]
}

fn yaw_transform_4x4(yaw_rad: f64, tx: f64, ty: f64, tz: f64) -> [f64; 16] {
    let (c, s) = (yaw_rad.cos(), yaw_rad.sin());
    [
        c, 0.0, s, tx, 0.0, 1.0, 0.0, ty, -s, 0.0, c, tz, 0.0, 0.0, 0.0, 1.0,
    ]
}

fn reference_cert(
    cert_id: &str,
    generation: u64,
) -> Result<CalibrationCertificateV1, CalibrationCertificateCodecError> {
    let cam_a = CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
        sensor_id: "sensor:cam-front".to_owned(),
        intrinsics_digest: ContentDigest::sha256(b"intrinsics:cam-front:v1"),
        extrinsics: identity_4x4(),
        time_offset_ns: 0.0,
        uncertainty: vec![1e-6, 1e-6, 2e-6, 4e-6, 4e-6, 9e-6],
    })?;
    let cam_b = CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
        sensor_id: "sensor:cam-yard".to_owned(),
        intrinsics_digest: ContentDigest::sha256(b"intrinsics:cam-yard:v1"),
        extrinsics: yaw_transform_4x4(0.35, 2.4, -0.75, 0.4),
        time_offset_ns: -125_500.0,
        uncertainty: vec![2e-6, 3e-6, 2e-6, 9e-6, 8e-6, 1.2e-5],
    })?;
    let coverage = CalibrationCoverageV1::new(
        ContentDigest::sha256(b"volume:protected:yard"),
        0.925,
        ContentDigest::sha256(b"volume:blindspot:yard"),
    )?;
    let residuals = CalibrationResidualsV1::new(0.18, 0.47, 1.25)?;
    let validity = CalibrationValidityV1::new(
        1_700_000_000_000_000_000,
        1_700_086_400_000_000_000,
        vec![
            "residual_drift".to_owned(),
            "camera_moved".to_owned(),
            "optics_changed".to_owned(),
        ],
    )?;
    CalibrationCertificateV1::new(CalibrationCertificateV1Params {
        certificate_id: cert_id.to_owned(),
        generation,
        world_frame: "site:north-yard:enu-m".to_owned(),
        sensors: vec![cam_b, cam_a], // intentionally unsorted to prove canonical ordering
        coverage,
        residuals,
        validity,
        evidence_root: ContentDigest::sha256(b"evidence:cal:root:v1"),
    })
}

#[test]
fn calibration_certificate_v1_roundtrips_binary_json_canonical_order_and_neg_zero() -> TestResult {
    let cert = reference_cert("cert:cal:site-north:g1", 1)?;
    assert_eq!(
        CalibrationCertificateV1::SCHEMA,
        "fss.calibration_certificate.v1"
    );
    assert_eq!(
        CalibrationCertificateV1::DIGEST_DOMAIN,
        "fss.calibration_certificate.record.v1"
    );
    assert!(!cert.grants_effect_authority());
    assert_eq!(cert.certificate_id(), "cert:cal:site-north:g1");
    assert_eq!(cert.generation(), 1);
    assert_eq!(cert.world_frame(), "site:north-yard:enu-m");

    // Canonical sorting of sensors and invalidators.
    assert_eq!(cert.sensors().len(), 2);
    assert_eq!(cert.sensors()[0].sensor_id(), "sensor:cam-front");
    assert_eq!(cert.sensors()[1].sensor_id(), "sensor:cam-yard");
    assert_eq!(
        cert.sensor("sensor:cam-yard").map(|s| s.sensor_id()),
        Some("sensor:cam-yard")
    );
    assert!(cert.sensor("sensor:nonexistent").is_none());
    assert_eq!(
        cert.validity().invalidators(),
        &[
            "camera_moved".to_owned(),
            "optics_changed".to_owned(),
            "residual_drift".to_owned(),
        ]
    );

    // Validity window boundary checks [issuedAtNs, expiresAtNs).
    assert!(cert.verify_validity_at(1_700_000_000_000_000_000).is_ok());
    assert!(cert.verify_validity_at(1_700_086_399_999_999_999).is_ok());
    let before = cert.verify_validity_at(1_699_999_999_999_999_999);
    assert_eq!(
        before.as_ref().err().map(|e| e.error_id()),
        Some("ERR-CALIBRATION-INVALID-001")
    );
    let at_expiry = cert.verify_validity_at(1_700_086_400_000_000_000);
    assert_eq!(
        at_expiry.as_ref().err().map(|e| e.error_id()),
        Some("ERR-CALIBRATION-INVALID-001")
    );

    // Exact binary wire round-trip (FSSCLC01) and direct CanonicalEncode/CanonicalDecode traits.
    let mut raw_enc = CanonicalEncoder::new();
    cert.encode_canonical(&mut raw_enc);
    let raw_bytes = raw_enc.finish_checked()?;
    let mut raw_dec = CanonicalDecoder::new(&raw_bytes);
    let decoded_raw = CalibrationCertificateV1::decode_canonical(&mut raw_dec)?;
    assert!(raw_dec.is_empty());
    assert_eq!(decoded_raw, cert);

    let wire = cert.to_canonical_bytes()?;
    assert_eq!(&wire[0..8], &CALIBRATION_CERT_WIRE_MAGIC);
    assert_eq!(
        u32::from_be_bytes([wire[8], wire[9], wire[10], wire[11]]),
        CALIBRATION_CERT_FORMAT_VERSION
    );
    let decoded_wire = CalibrationCertificateV1::from_canonical_bytes(&wire)?;
    assert_eq!(decoded_wire, cert);
    assert_eq!(decoded_wire.digest(), cert.digest());
    assert_eq!(decoded_wire.to_canonical_bytes()?, wire);

    // Exact JSON round-trip (sorted keys, bit-identical canonical JSON and digest).
    let json = cert.to_canonical_json();
    assert!(json.contains("\"schema\":\"fss.calibration_certificate.v1\""));
    assert!(json.starts_with("{\"certificateId\":\"cert:cal:site-north:g1\",\"coverage\":{"));
    let decoded_json = CalibrationCertificateV1::from_json(&json)?;
    assert_eq!(decoded_json, cert);
    assert_eq!(decoded_json.digest(), cert.digest());
    assert_eq!(decoded_json.to_canonical_json(), json);
    assert_eq!(decoded_json.to_canonical_bytes()?, wire);

    // Negative zero normalization: -0.0 in constructor or JSON normalizes identically to +0.0.
    let mut neg_zero_ext = identity_4x4();
    neg_zero_ext[1] = -0.0;
    neg_zero_ext[12] = -0.0;
    let sensor_neg = CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
        sensor_id: "sensor:zero".to_owned(),
        intrinsics_digest: ContentDigest::sha256(b"intr:zero"),
        extrinsics: neg_zero_ext,
        time_offset_ns: -0.0,
        uncertainty: vec![-0.0, 0.0, -0.0, 0.0, 0.0, 0.0],
    })?;
    let sensor_pos = CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
        sensor_id: "sensor:zero".to_owned(),
        intrinsics_digest: ContentDigest::sha256(b"intr:zero"),
        extrinsics: identity_4x4(),
        time_offset_ns: 0.0,
        uncertainty: vec![0.0; 6],
    })?;
    let cert_neg = CalibrationCertificateV1::new(CalibrationCertificateV1Params {
        certificate_id: "cert:zero".to_owned(),
        generation: 1,
        world_frame: "world:zero".to_owned(),
        sensors: vec![sensor_neg],
        coverage: CalibrationCoverageV1::new(
            ContentDigest::sha256(b"pv"),
            -0.0,
            ContentDigest::sha256(b"bs"),
        )?,
        residuals: CalibrationResidualsV1::new(-0.0, -0.0, -0.0)?,
        validity: CalibrationValidityV1::new(100, 200, vec![])?,
        evidence_root: ContentDigest::sha256(b"ev"),
    })?;
    let cert_pos = CalibrationCertificateV1::new(CalibrationCertificateV1Params {
        certificate_id: "cert:zero".to_owned(),
        generation: 1,
        world_frame: "world:zero".to_owned(),
        sensors: vec![sensor_pos],
        coverage: CalibrationCoverageV1::new(
            ContentDigest::sha256(b"pv"),
            0.0,
            ContentDigest::sha256(b"bs"),
        )?,
        residuals: CalibrationResidualsV1::new(0.0, 0.0, 0.0)?,
        validity: CalibrationValidityV1::new(100, 200, vec![])?,
        evidence_root: ContentDigest::sha256(b"ev"),
    })?;
    assert_eq!(cert_neg.digest(), cert_pos.digest());
    assert_eq!(
        cert_neg.to_canonical_bytes()?,
        cert_pos.to_canonical_bytes()?
    );
    assert_eq!(cert_neg.to_canonical_json(), cert_pos.to_canonical_json());
    assert!(!cert_neg.to_canonical_json().contains("-0"));

    // Valid packed 21-element and full 36-element correlated covariance matrices round-trip cleanly.
    let mut cov36 = vec![0.0_f64; 36];
    for i in 0..6 {
        cov36[i * 6 + i] = 0.04;
    }
    cov36[1] = 0.01;
    cov36[6] = 0.01;
    let mut cov21 = vec![0.0_f64; 21];
    for &d in &[0_usize, 6, 11, 15, 18, 20] {
        cov21[d] = 0.04;
    }
    cov21[1] = 0.01;
    let cert_cov = CalibrationCertificateV1::new(CalibrationCertificateV1Params {
        certificate_id: "cert:cov:full".to_owned(),
        generation: 2,
        world_frame: "world:site".to_owned(),
        sensors: vec![
            CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
                sensor_id: "sensor:packed21".to_owned(),
                intrinsics_digest: ContentDigest::sha256(b"intr:21"),
                extrinsics: identity_4x4(),
                time_offset_ns: 12.5,
                uncertainty: cov21,
            })?,
            CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
                sensor_id: "sensor:full36".to_owned(),
                intrinsics_digest: ContentDigest::sha256(b"intr:36"),
                extrinsics: yaw_transform_4x4(-0.2, 1.0, 2.0, 3.0),
                time_offset_ns: -42.25,
                uncertainty: cov36,
            })?,
        ],
        coverage: CalibrationCoverageV1::new(
            ContentDigest::sha256(b"pv2"),
            1.0,
            ContentDigest::sha256(b"bs2"),
        )?,
        residuals: CalibrationResidualsV1::new(0.2, 0.2, 0.0)?,
        validity: CalibrationValidityV1::new(10, 20, vec!["camera_moved".to_owned()])?,
        evidence_root: ContentDigest::sha256(b"ev2"),
    })?;
    let cov_json = cert_cov.to_canonical_json();
    assert_eq!(CalibrationCertificateV1::from_json(&cov_json)?, cert_cov);
    assert_eq!(
        CalibrationCertificateV1::from_canonical_bytes(&cert_cov.to_canonical_bytes()?)?,
        cert_cov
    );

    Ok(())
}

#[test]
fn calibration_certificate_v1_enforces_generation_immutability_and_invalidation_transitions()
-> TestResult {
    let g1 = reference_cert("cert:cal:site-north:g1", 1)?;
    let g1_clone = CalibrationCertificateV1::from_json(&g1.to_canonical_json())?;

    // Same generation + identical state -> allowed.
    let same = g1_clone.verify_generation_transition(&g1)?;
    assert_eq!(
        same,
        CalibrationTransitionKind::IdenticalSameGeneration {
            generation: 1,
            digest: g1.digest(),
        }
    );

    // Same generation + ANY mutated field -> refused (generation immutable).
    let mutated_same_gen = CalibrationCertificateV1::new(CalibrationCertificateV1Params {
        certificate_id: g1.certificate_id().to_owned(),
        generation: 1,
        world_frame: g1.world_frame().to_owned(),
        sensors: g1.sensors().to_vec(),
        coverage: g1.coverage().clone(),
        residuals: CalibrationResidualsV1::new(0.18, 0.55, 1.25)?, // drifted p95!
        validity: g1.validity().clone(),
        evidence_root: g1.evidence_root(),
    })?;
    let err_same = mutated_same_gen.verify_generation_transition(&g1);
    assert!(matches!(
        err_same,
        Err(CalibrationCertificateCodecError::CompatibilityViolation(_))
    ));
    assert_eq!(
        err_same.as_ref().err().map(|e| e.error_id()),
        Some("ERR-CALIBRATION-CERT-COMPAT-001")
    );
    assert_eq!(
        err_same.as_ref().err().map(|e| e.recovery_class()),
        Some(RecoveryClass::OperatorActionRequired)
    );

    // Higher generation with new certificateId -> SupersededNewState!
    let g2 = reference_cert("cert:cal:site-north:g2", 2)?;
    let superseded = g2.verify_generation_transition(&g1)?;
    assert_eq!(
        superseded,
        CalibrationTransitionKind::SupersededNewState {
            prior_generation: 1,
            new_generation: 2,
            prior_digest: g1.digest(),
            new_digest: g2.digest(),
        }
    );

    // Higher generation reusing same certificateId -> refused!
    let reused_id = reference_cert("cert:cal:site-north:g1", 2)?;
    assert!(matches!(
        reused_id.verify_generation_transition(&g1),
        Err(CalibrationCertificateCodecError::CompatibilityViolation(_))
    ));

    // Generation downgrade (g2 -> g1) -> refused!
    assert!(matches!(
        g1.verify_generation_transition(&g2),
        Err(CalibrationCertificateCodecError::CompatibilityViolation(_))
    ));

    Ok(())
}

#[test]
fn calibration_certificate_v1_rejects_every_single_wire_byte_tamper_and_envelope_faults()
-> TestResult {
    let cert = reference_cert("cert:cal:tamper:g1", 1)?;
    let wire = cert.to_canonical_bytes()?;

    // Exhaustive 1-byte bitflip across EVERY offset in the FSSCLC01 wire envelope.
    for offset in 0..wire.len() {
        let mut tampered = wire.clone();
        tampered[offset] ^= 0x01;
        let res = CalibrationCertificateV1::from_canonical_bytes(&tampered);
        assert!(
            res.is_err(),
            "1-byte bitflip at wire offset {offset} must be rejected"
        );
    }

    // Wrong magic.
    let mut bad_magic = wire.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        CalibrationCertificateV1::from_canonical_bytes(&bad_magic),
        Err(CalibrationCertificateCodecError::InvalidMagic)
    );

    // Unsupported version.
    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&2_u32.to_be_bytes());
    assert_eq!(
        CalibrationCertificateV1::from_canonical_bytes(&bad_ver),
        Err(CalibrationCertificateCodecError::UnsupportedVersion { version: 2 })
    );

    // Truncated envelope.
    assert!(matches!(
        CalibrationCertificateV1::from_canonical_bytes(&wire[..10]),
        Err(CalibrationCertificateCodecError::MalformedPayload(_))
    ));
    assert!(matches!(
        CalibrationCertificateV1::from_canonical_bytes(&wire[..wire.len() - 1]),
        Err(CalibrationCertificateCodecError::MalformedPayload(_))
    ));

    // Trailing byte appended.
    let mut extra = wire.clone();
    extra.push(0x00);
    assert!(matches!(
        CalibrationCertificateV1::from_canonical_bytes(&extra),
        Err(CalibrationCertificateCodecError::MalformedPayload(_))
    ));

    // Oversized buffer > MAX_CALIBRATION_CERT_WIRE_BYTES.
    let huge = vec![0_u8; MAX_CALIBRATION_CERT_WIRE_BYTES + 1];
    assert_eq!(
        CalibrationCertificateV1::from_canonical_bytes(&huge),
        Err(CalibrationCertificateCodecError::WireTooLarge {
            observed: MAX_CALIBRATION_CERT_WIRE_BYTES + 1,
            maximum: MAX_CALIBRATION_CERT_WIRE_BYTES,
        })
    );

    Ok(())
}

#[test]
fn calibration_certificate_v1_rejects_non_canonical_binary_decode_and_raw_neg_zero() -> TestResult {
    let cert = reference_cert("cert:cal:noncanon:g1", 1)?;

    // Helper to encode raw canonical body with custom sensor order or raw float bits.
    let encode_raw_with_sensor_order = |sensors: &[&CalibrationSensorEntryV1],
                                        invalidators: &[&str],
                                        raw_time_bits: Option<u64>,
                                        domain: &str| {
        let mut enc = CanonicalEncoder::new();
        enc.text(domain);
        enc.text(cert.certificate_id());
        enc.u64(cert.generation());
        enc.text(cert.world_frame());
        enc.u64(sensors.len() as u64);
        for s in sensors {
            enc.text(s.sensor_id());
            enc.digest(s.intrinsics_digest());
            for v in s.extrinsics() {
                enc.u64(v.to_bits());
            }
            enc.u64(raw_time_bits.unwrap_or_else(|| s.time_offset_ns().to_bits()));
            enc.u64(s.uncertainty().len() as u64);
            for v in s.uncertainty() {
                enc.u64(v.to_bits());
            }
        }
        enc.digest(cert.coverage().protected_volume_digest());
        enc.u64(cert.coverage().observed_fraction_lower_bound().to_bits());
        enc.digest(cert.coverage().blind_spot_digest());
        enc.u64(cert.residuals().reprojection_p50_px().to_bits());
        enc.u64(cert.residuals().reprojection_p95_px().to_bits());
        enc.u64(cert.residuals().time_alignment_p95_ms().to_bits());
        enc.i128(i128::from(cert.validity().issued_at_ns()));
        enc.i128(i128::from(cert.validity().expires_at_ns()));
        enc.u64(invalidators.len() as u64);
        for inv in invalidators {
            enc.text(inv);
        }
        enc.digest(cert.evidence_root());
        enc.finish()
    };

    let s0 = &cert.sensors()[0];
    let s1 = &cert.sensors()[1];

    // 1. Unsorted sensors -> NonCanonicalOrdering.
    let unsorted_sensors = encode_raw_with_sensor_order(
        &[s1, s0],
        &["camera_moved"],
        None,
        CalibrationCertificateV1::DIGEST_DOMAIN,
    );
    let mut dec = CanonicalDecoder::new(&unsorted_sensors);
    assert_eq!(
        CalibrationCertificateV1::decode_canonical(&mut dec),
        Err(ContractError::NonCanonicalOrdering)
    );

    // 2. Unsorted invalidators -> NonCanonicalOrdering.
    let unsorted_invs = encode_raw_with_sensor_order(
        &[s0, s1],
        &["residual_drift", "camera_moved"],
        None,
        CalibrationCertificateV1::DIGEST_DOMAIN,
    );
    let mut dec = CanonicalDecoder::new(&unsorted_invs);
    assert_eq!(
        CalibrationCertificateV1::decode_canonical(&mut dec),
        Err(ContractError::NonCanonicalOrdering)
    );

    // 3. Raw IEEE-754 -0.0 bits -> InvalidDigest.
    let raw_neg_zero = encode_raw_with_sensor_order(
        &[s0, s1],
        &["camera_moved"],
        Some((-0.0_f64).to_bits()),
        CalibrationCertificateV1::DIGEST_DOMAIN,
    );
    let mut dec = CanonicalDecoder::new(&raw_neg_zero);
    assert_eq!(
        CalibrationCertificateV1::decode_canonical(&mut dec),
        Err(ContractError::InvalidDigest)
    );

    // 4. Wrong digest domain -> InvalidIdentifier.
    let wrong_domain =
        encode_raw_with_sensor_order(&[s0, s1], &["camera_moved"], None, "fss.wrong_domain.v1");
    let mut dec = CanonicalDecoder::new(&wrong_domain);
    assert_eq!(
        CalibrationCertificateV1::decode_canonical(&mut dec),
        Err(ContractError::InvalidIdentifier)
    );

    Ok(())
}

#[test]
fn calibration_certificate_v1_rejects_physical_and_schema_invariant_violations() -> TestResult {
    let base = reference_cert("cert:base:g1", 1)?;

    // Floating alias "latest" and malformed IDs refused.
    for bad_id in ["", "latest", "LATEST", "cal:latest", " leading", "bad\nid"] {
        let res = CalibrationCertificateV1::new(CalibrationCertificateV1Params {
            certificate_id: bad_id.to_owned(),
            generation: 1,
            world_frame: base.world_frame().to_owned(),
            sensors: base.sensors().to_vec(),
            coverage: base.coverage().clone(),
            residuals: base.residuals().clone(),
            validity: base.validity().clone(),
            evidence_root: base.evidence_root(),
        });
        assert!(res.is_err(), "bad certificateId '{bad_id}' must fail");
    }

    // generation == 0 refused.
    assert!(
        CalibrationCertificateV1::new(CalibrationCertificateV1Params {
            certificate_id: "cert:g0".to_owned(),
            generation: 0,
            world_frame: base.world_frame().to_owned(),
            sensors: base.sensors().to_vec(),
            coverage: base.coverage().clone(),
            residuals: base.residuals().clone(),
            validity: base.validity().clone(),
            evidence_root: base.evidence_root(),
        })
        .is_err()
    );

    // worldFrame > 128 bytes refused.
    assert!(
        CalibrationCertificateV1::new(CalibrationCertificateV1Params {
            certificate_id: "cert:wf".to_owned(),
            generation: 1,
            world_frame: "w".repeat(129),
            sensors: base.sensors().to_vec(),
            coverage: base.coverage().clone(),
            residuals: base.residuals().clone(),
            validity: base.validity().clone(),
            evidence_root: base.evidence_root(),
        })
        .is_err()
    );

    // Empty sensors or duplicate sensorId or > MAX_CALIBRATION_CERT_SENSORS refused.
    assert!(
        CalibrationCertificateV1::new(CalibrationCertificateV1Params {
            certificate_id: "cert:empty".to_owned(),
            generation: 1,
            world_frame: "wf".to_owned(),
            sensors: vec![],
            coverage: base.coverage().clone(),
            residuals: base.residuals().clone(),
            validity: base.validity().clone(),
            evidence_root: base.evidence_root(),
        })
        .is_err()
    );
    let dup = base.sensors()[0].clone();
    assert!(
        CalibrationCertificateV1::new(CalibrationCertificateV1Params {
            certificate_id: "cert:dup".to_owned(),
            generation: 1,
            world_frame: "wf".to_owned(),
            sensors: vec![dup.clone(), dup],
            coverage: base.coverage().clone(),
            residuals: base.residuals().clone(),
            validity: base.validity().clone(),
            evidence_root: base.evidence_root(),
        })
        .is_err()
    );
    let mut too_many = Vec::with_capacity(MAX_CALIBRATION_CERT_SENSORS + 1);
    for idx in 0..=MAX_CALIBRATION_CERT_SENSORS {
        too_many.push(CalibrationSensorEntryV1::new(
            CalibrationSensorEntryV1Params {
                sensor_id: format!("sensor:{idx:03}"),
                intrinsics_digest: ContentDigest::sha256(b"intr"),
                extrinsics: identity_4x4(),
                time_offset_ns: 0.0,
                uncertainty: vec![1e-6; 6],
            },
        )?);
    }
    assert_eq!(
        CalibrationCertificateV1::new(CalibrationCertificateV1Params {
            certificate_id: "cert:many".to_owned(),
            generation: 1,
            world_frame: "wf".to_owned(),
            sensors: too_many,
            coverage: base.coverage().clone(),
            residuals: base.residuals().clone(),
            validity: base.validity().clone(),
            evidence_root: base.evidence_root(),
        }),
        Err(CalibrationCertificateCodecError::Contract(
            ContractError::CountBoundExceeded
        ))
    );

    // Non-rigid extrinsics: bad bottom row, reflection det=-1, scaling 2x, non-finite.
    let mut bad_bottom = identity_4x4();
    bad_bottom[15] = 2.0;
    let mut reflection = identity_4x4();
    reflection[0] = -1.0;
    let mut scaled = identity_4x4();
    scaled[0] = 2.0;
    let mut nan_ext = identity_4x4();
    nan_ext[3] = f64::NAN;
    for ext in [bad_bottom, reflection, scaled, nan_ext] {
        assert!(
            CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
                sensor_id: "sensor:bad-ext".to_owned(),
                intrinsics_digest: ContentDigest::sha256(b"intr"),
                extrinsics: ext,
                time_offset_ns: 0.0,
                uncertainty: vec![1e-6; 6],
            })
            .is_err()
        );
    }

    // Invalid uncertainty lengths, negative variances, asymmetry, Cauchy-Schwarz violations.
    let mut asym36 = vec![0.0; 36];
    for i in 0..6 {
        asym36[i * 6 + i] = 1.0;
    }
    asym36[1] = 0.2;
    let mut cs_bad36 = vec![0.0; 36];
    for i in 0..6 {
        cs_bad36[i * 6 + i] = 0.04;
    }
    cs_bad36[1] = 0.5;
    cs_bad36[6] = 0.5;
    let mut cs_bad21 = vec![0.0; 21];
    for &d in &[0_usize, 6, 11, 15, 18, 20] {
        cs_bad21[d] = 0.04;
    }
    cs_bad21[1] = 0.5;
    for unc in [
        vec![0.0; 5],
        vec![0.0; 37],
        vec![-0.1, 0.0, 0.0, 0.0, 0.0, 0.0],
        vec![f64::INFINITY, 0.0, 0.0, 0.0, 0.0, 0.0],
        asym36,
        cs_bad36,
        cs_bad21,
    ] {
        assert!(
            CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
                sensor_id: "sensor:bad-unc".to_owned(),
                intrinsics_digest: ContentDigest::sha256(b"intr"),
                extrinsics: identity_4x4(),
                time_offset_ns: 0.0,
                uncertainty: unc,
            })
            .is_err()
        );
    }

    // Coverage out of [0, 1] and non-monotonic / negative residuals.
    assert!(
        CalibrationCoverageV1::new(
            ContentDigest::sha256(b"a"),
            -0.01,
            ContentDigest::sha256(b"b")
        )
        .is_err()
    );
    assert!(
        CalibrationCoverageV1::new(
            ContentDigest::sha256(b"a"),
            1.01,
            ContentDigest::sha256(b"b")
        )
        .is_err()
    );
    assert!(CalibrationResidualsV1::new(-0.1, 0.2, 0.0).is_err());
    assert!(CalibrationResidualsV1::new(0.5, 0.4, 0.0).is_err());
    assert!(CalibrationResidualsV1::new(0.1, 0.2, -0.01).is_err());

    // Validity inverted/equal window and duplicate invalidators.
    assert!(CalibrationValidityV1::new(100, 100, vec![]).is_err());
    assert!(CalibrationValidityV1::new(200, 100, vec![]).is_err());
    assert!(
        CalibrationValidityV1::new(100, 200, vec!["dup".to_owned(), "dup".to_owned()]).is_err()
    );

    Ok(())
}

#[test]
fn calibration_certificate_v1_rejects_hostile_json_inputs() -> TestResult {
    let cert = reference_cert("cert:hostile:g1", 1)?;
    let valid = cert.to_canonical_json();

    // Wrong schema -> SchemaMismatch.
    let wrong_schema = valid.replace(
        "\"schema\":\"fss.calibration_certificate.v1\"",
        "\"schema\":\"fss.calibration_certificate.v2\"",
    );
    assert!(matches!(
        CalibrationCertificateV1::from_json(&wrong_schema),
        Err(CalibrationCertificateCodecError::SchemaMismatch { .. })
    ));

    // Unknown root property (`additionalProperties: false`).
    let extra_root = valid.replacen('{', "{\"rogue\":true,", 1);
    assert!(matches!(
        CalibrationCertificateV1::from_json(&extra_root),
        Err(CalibrationCertificateCodecError::MalformedPayload(_))
    ));

    // Unknown nested property in coverage, residuals, validity, and sensors[0].
    let extra_cov = valid.replace("\"coverage\":{", "\"coverage\":{\"extra\":1,");
    assert!(CalibrationCertificateV1::from_json(&extra_cov).is_err());
    let extra_res = valid.replace("\"residuals\":{", "\"residuals\":{\"extra\":1,");
    assert!(CalibrationCertificateV1::from_json(&extra_res).is_err());
    let extra_val = valid.replace("\"validity\":{", "\"validity\":{\"extra\":1,");
    assert!(CalibrationCertificateV1::from_json(&extra_val).is_err());
    let extra_sensor = valid.replace("\"sensors\":[{", "\"sensors\":[{\"extra\":1,");
    assert!(CalibrationCertificateV1::from_json(&extra_sensor).is_err());

    // String-encoded or fractional integer fields rejected.
    let str_gen = valid.replace("\"generation\":1", "\"generation\":\"1\"");
    assert!(CalibrationCertificateV1::from_json(&str_gen).is_err());
    let frac_gen = valid.replace("\"generation\":1", "\"generation\":1.5");
    assert!(CalibrationCertificateV1::from_json(&frac_gen).is_err());
    let str_issued = valid.replace(
        "\"issuedAtNs\":1700000000000000000",
        "\"issuedAtNs\":\"1700000000000000000\"",
    );
    assert!(CalibrationCertificateV1::from_json(&str_issued).is_err());
    let frac_issued = valid.replace(
        "\"issuedAtNs\":1700000000000000000",
        "\"issuedAtNs\":1700000000000000000.5",
    );
    assert!(CalibrationCertificateV1::from_json(&frac_issued).is_err());

    // Duplicate JSON key rejected.
    let dup_key = valid.replace("\"generation\":1", "\"generation\":1,\"generation\":2");
    assert!(CalibrationCertificateV1::from_json(&dup_key).is_err());

    // Trailing garbage rejected.
    let trailing = format!("{valid} {{}}");
    assert!(CalibrationCertificateV1::from_json(&trailing).is_err());

    // Malformed digest rejected.
    let bad_digest = valid.replace("sha256:", "md5:");
    assert!(CalibrationCertificateV1::from_json(&bad_digest).is_err());

    Ok(())
}

#[test]
fn calibration_certificate_v1_deterministic_property_sweep_across_32_multi_sensor_configs()
-> TestResult {
    let mut state: u64 = 0x5c41_b7a7_10ce_2026;
    let mut next_u64 = || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d_u64)
    };

    for trial in 0..32_u64 {
        let sensor_count = ((next_u64() % 5) + 1) as usize;
        let mut sensors = Vec::with_capacity(sensor_count);
        for s_idx in 0..sensor_count {
            let yaw = (((next_u64() % 6283) as f64) / 1000.0) - std::f64::consts::PI;
            let tx = (((next_u64() % 2000) as f64) - 1000.0) / 100.0;
            let ty = (((next_u64() % 2000) as f64) - 1000.0) / 100.0;
            let tz = (((next_u64() % 1000) as f64) - 500.0) / 100.0;
            let offset_ns = ((next_u64() % 400_000) as f64) - 200_000.0;
            sensors.push(CalibrationSensorEntryV1::new(
                CalibrationSensorEntryV1Params {
                    sensor_id: format!("sensor:t{trial:02}:c{:02}", sensor_count - 1 - s_idx),
                    intrinsics_digest: ContentDigest::sha256(
                        format!("intr:{trial}:{s_idx}").as_bytes(),
                    ),
                    extrinsics: yaw_transform_4x4(yaw, tx, ty, tz),
                    time_offset_ns: offset_ns,
                    uncertainty: vec![1e-6 * ((s_idx + 1) as f64), 2e-6, 1.5e-6, 5e-6, 5e-6, 8e-6],
                },
            )?);
        }
        let frac = (next_u64() % 1001) as f64 / 1000.0;
        let p50 = (next_u64() % 100) as f64 / 100.0;
        let p95 = p50 + (next_u64() % 200) as f64 / 100.0;
        let t95 = (next_u64() % 500) as f64 / 100.0;
        let issued = 1_700_000_000_000_000_000 + (trial as i64) * 1_000_000;
        let expires = issued + 3_600_000_000_000;

        let cert = CalibrationCertificateV1::new(CalibrationCertificateV1Params {
            certificate_id: format!("cert:prop:t{trial:02}"),
            generation: trial + 1,
            world_frame: format!("site:prop:{trial:02}"),
            sensors,
            coverage: CalibrationCoverageV1::new(
                ContentDigest::sha256(format!("pv:{trial}").as_bytes()),
                frac,
                ContentDigest::sha256(format!("bs:{trial}").as_bytes()),
            )?,
            residuals: CalibrationResidualsV1::new(p50, p95, t95)?,
            validity: CalibrationValidityV1::new(
                issued,
                expires,
                vec!["optics_changed".to_owned(), "camera_moved".to_owned()],
            )?,
            evidence_root: ContentDigest::sha256(format!("ev:{trial}").as_bytes()),
        })?;

        let wire = cert.to_canonical_bytes()?;
        let from_wire = CalibrationCertificateV1::from_canonical_bytes(&wire)?;
        let json = cert.to_canonical_json();
        let from_json = CalibrationCertificateV1::from_json(&json)?;

        assert_eq!(from_wire, cert);
        assert_eq!(from_json, cert);
        assert_eq!(from_wire.digest(), cert.digest());
        assert_eq!(from_json.digest(), cert.digest());
        assert_eq!(from_json.to_canonical_json(), json);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        for s in cert.sensors() {
            assert_eq!(cert.sensor(s.sensor_id()), Some(s));
        }
    }

    Ok(())
}

#[test]
fn calibration_certificate_v1_fresh_eyes_psd_unicode_capacity_and_schema_parity_regressions()
-> TestResult {
    // 1. Indefinite 6x6 covariance that satisfies EVERY pairwise Cauchy-Schwarz bound
    //    ([[1, 0.8, 0.8], [0.8, 1, -0.8], [0.8, -0.8, 1]] has eigenvalue -0.6) MUST fail
    //    for BOTH full 36-element and packed 21-element encodings.
    let mut indefinite36 = vec![0.0_f64; 36];
    for i in 0..6 {
        indefinite36[i * 6 + i] = 1.0;
    }
    indefinite36[1] = 0.8;
    indefinite36[6] = 0.8;
    indefinite36[2] = 0.8;
    indefinite36[12] = 0.8;
    indefinite36[8] = -0.8;
    indefinite36[13] = -0.8;
    assert!(
        CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
            sensor_id: "sensor:indef36".to_owned(),
            intrinsics_digest: ContentDigest::sha256(b"intr:indef36"),
            extrinsics: identity_4x4(),
            time_offset_ns: 0.0,
            uncertainty: indefinite36,
        })
        .is_err(),
        "non-PSD 36-element covariance must be rejected"
    );

    let mut indefinite21 = vec![0.0_f64; 21];
    for &d in &[0_usize, 6, 11, 15, 18, 20] {
        indefinite21[d] = 1.0;
    }
    indefinite21[1] = 0.8; // (0,1)
    indefinite21[2] = 0.8; // (0,2)
    indefinite21[7] = -0.8; // (1,2)
    assert!(
        CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
            sensor_id: "sensor:indef21".to_owned(),
            intrinsics_digest: ContentDigest::sha256(b"intr:indef21"),
            extrinsics: identity_4x4(),
            time_offset_ns: 0.0,
            uncertainty: indefinite21,
        })
        .is_err(),
        "non-PSD packed 21-element covariance must be rejected"
    );

    // 2. Valid rank-1 PSD covariance v*v^T MUST be accepted.
    let v = [0.2_f64, -0.3, 0.0, 0.5, 0.0, 0.1];
    let mut rank1_36 = vec![0.0_f64; 36];
    for r in 0..6 {
        for c in 0..6 {
            rank1_36[r * 6 + c] = v[r] * v[c];
        }
    }
    assert!(
        CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
            sensor_id: "sensor:rank1".to_owned(),
            intrinsics_digest: ContentDigest::sha256(b"intr:rank1"),
            extrinsics: identity_4x4(),
            time_offset_ns: 0.0,
            uncertainty: rank1_36,
        })
        .is_ok()
    );

    // 3. Invisible/bidi Trojan-Source Unicode chars refused across all identifier fields.
    for bad in ["cam\u{200B}1", "cam\u{202E}1", "cam\u{FEFF}1"] {
        assert!(
            CalibrationSensorEntryV1::new(CalibrationSensorEntryV1Params {
                sensor_id: bad.to_owned(),
                intrinsics_digest: ContentDigest::sha256(b"intr:bidi"),
                extrinsics: identity_4x4(),
                time_offset_ns: 0.0,
                uncertainty: vec![1e-6; 6],
            })
            .is_err()
        );
        assert!(CalibrationValidityV1::new(100, 200, vec![bad.to_owned()]).is_err());
    }

    // 4. Maximal bounded 128-sensor 36-element covariance certificate fits in MAX_CALIBRATION_CERT_WIRE_BYTES.
    let mut max_sensors = Vec::with_capacity(MAX_CALIBRATION_CERT_SENSORS);
    let mut diag36 = vec![0.0_f64; 36];
    for i in 0..6 {
        diag36[i * 6 + i] = 1e-5;
    }
    for idx in 0..MAX_CALIBRATION_CERT_SENSORS {
        max_sensors.push(CalibrationSensorEntryV1::new(
            CalibrationSensorEntryV1Params {
                sensor_id: format!("sensor:max:{idx:03}:{}", "x".repeat(64)),
                intrinsics_digest: ContentDigest::sha256(format!("intr:max:{idx}").as_bytes()),
                extrinsics: identity_4x4(),
                time_offset_ns: idx as f64,
                uncertainty: diag36.clone(),
            },
        )?);
    }
    let max_cert = CalibrationCertificateV1::new(CalibrationCertificateV1Params {
        certificate_id: "cert:max-128:g1".to_owned(),
        generation: 1,
        world_frame: "site:max-128".to_owned(),
        sensors: max_sensors,
        coverage: CalibrationCoverageV1::new(
            ContentDigest::sha256(b"pv-max"),
            0.99,
            ContentDigest::sha256(b"bs-max"),
        )?,
        residuals: CalibrationResidualsV1::new(0.1, 0.2, 0.5)?,
        validity: CalibrationValidityV1::new(1_000, 2_000, vec!["camera_moved".to_owned()])?,
        evidence_root: ContentDigest::sha256(b"ev-max"),
    })?;
    let max_wire = max_cert.to_canonical_bytes()?;
    assert!(max_wire.len() <= MAX_CALIBRATION_CERT_WIRE_BYTES);
    assert_eq!(
        CalibrationCertificateV1::from_canonical_bytes(&max_wire)?,
        max_cert
    );

    // 5. Direct property-set parity check against schemas/calibration_certificate.v1.json.
    let schema_doc = fss_core::json_input::parse(include_str!(
        "../../../schemas/calibration_certificate.v1.json"
    ))
    .map_err(|e| e.to_string())?;
    let cert = reference_cert("cert:schema-parity:g1", 1)?;
    let emitted =
        fss_core::json_input::parse(&cert.to_canonical_json()).map_err(|e| e.to_string())?;
    let schema_obj = schema_doc.object().ok_or("schema root object")?;
    let emitted_obj = emitted.object().ok_or("emitted root object")?;
    let schema_props = schema_obj
        .get("properties")
        .and_then(|v| v.object())
        .ok_or("schema root properties")?;
    assert_eq!(
        emitted_obj.keys().collect::<Vec<_>>(),
        schema_props.keys().collect::<Vec<_>>(),
        "emitted root JSON keys must match schemas/calibration_certificate.v1.json 1:1"
    );
    for nested in ["coverage", "residuals", "validity"] {
        let s_nested = schema_props
            .get(nested)
            .and_then(|v| v.object())
            .and_then(|o| o.get("properties"))
            .and_then(|v| v.object())
            .ok_or("nested schema properties")?;
        let e_nested = emitted_obj
            .get(nested)
            .and_then(|v| v.object())
            .ok_or("nested emitted object")?;
        assert_eq!(
            e_nested.keys().collect::<Vec<_>>(),
            s_nested.keys().collect::<Vec<_>>(),
            "nested '{nested}' keys must match schema 1:1"
        );
    }
    let s_sensor = schema_props
        .get("sensors")
        .and_then(|v| v.object())
        .and_then(|o| o.get("items"))
        .and_then(|v| v.object())
        .and_then(|o| o.get("properties"))
        .and_then(|v| v.object())
        .ok_or("sensor item schema properties")?;
    let e_sensor = emitted_obj
        .get("sensors")
        .and_then(|v| v.array())
        .and_then(|a| a.first())
        .and_then(|v| v.object())
        .ok_or("emitted sensor[0] object")?;
    assert_eq!(
        e_sensor.keys().collect::<Vec<_>>(),
        s_sensor.keys().collect::<Vec<_>>(),
        "sensors[0] keys must match schema 1:1"
    );

    Ok(())
}
