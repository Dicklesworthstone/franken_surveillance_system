#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live end-to-end producer/consumer bridge contract connecting:
//!   `fss-reference` registered adapter identities (`adp_rtsp_adapter_identity`,
//!   `adp_uvc_adapter_identity`, `adp_onvif_t_adapter_identity`, `adp_wyze_adapter_identity`)
//!     + `fss-core::DeviceIdentity` + `fss-core::SensorCapsuleV1`
//!     -> `AdapterCompatibilityCertificateV1::from_adapter_and_device` (`SCHEMA-ADAPTER-CERT-001`,
//!        `FSSACC01` wire + Draft 2020-12 oracle)
//!     -> `fss-reference::AdapterCompatibilityRegistry` (`INV-024` exact-tuple admission,
//!        firmware drift refusal, unproven capability refusal, and declared invalidator
//!        revoke/degrade lifecycle transitions).

use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    AdapterCapabilities, AdapterCertValidFromV1, AdapterCertificateBuildParams,
    AdapterCompatibilityCertificateError, AdapterCompatibilityCertificateV1,
    AdapterCompatibilityStatusV1, AdapterIdentity, AppGeneration, CapsuleId, CaptureInterval,
    ClockBasis, ContentDigest, ContinuityState, DecodeState, DeviceCapabilities, DeviceClass,
    DeviceGeneration, DeviceId, DeviceIdentity, ExplicitOmission, FirmwareGeneration,
    IntegrityWitness, MediaDescriptor, MediaKind, PrivacyDescriptor, PublicationDescriptor,
    PublicationState, RedactionState, SensorCapsuleV1, SensorId, SourceCustody, SourceId,
    SourceIdentity, SourceKind, StreamGeneration, StreamId, TimestampNs,
};
use fss_reference::{
    AdapterCompatibilityRegistry, adp_onvif_t_adapter_identity, adp_rtsp_adapter_identity,
    adp_uvc_adapter_identity, adp_wyze_adapter_identity,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn d_str(label: &str) -> String {
    ContentDigest::sha256(label.as_bytes()).to_text()
}

fn build_device(
    device_id: &str,
    manufacturer: &str,
    model: &str,
    hw_rev: &str,
    firmware: &str,
    app: Option<&str>,
) -> TestResult<DeviceIdentity> {
    let app_gen = match app {
        Some(a) => Some(AppGeneration::parse(a)?),
        None => None,
    };
    Ok(DeviceIdentity {
        device_id: DeviceId::parse(device_id)?,
        generation: DeviceGeneration::parse("gen:dev:2026-11-29:rev1")?,
        manufacturer: manufacturer.to_owned(),
        model: model.to_owned(),
        hardware_revision: hw_rev.to_owned(),
        firmware_version: FirmwareGeneration::parse(firmware)?,
        application_version: app_gen,
        model_generation: None,
        device_class: DeviceClass::Camera,
        capabilities: DeviceCapabilities::NONE,
        failure_domain: "power:poe-switch-1".to_owned(),
    })
}

fn build_capsule(
    capsule_id: &str,
    adapter: &AdapterIdentity,
    device: &DeviceIdentity,
    seq: u64,
) -> TestResult<SensorCapsuleV1> {
    let source_digest = ContentDigest::sha256(format!("frame-{capsule_id}-{seq}").as_bytes());
    let mut capsule = SensorCapsuleV1 {
        schema: SensorCapsuleV1::SCHEMA.to_owned(),
        capsule_id: CapsuleId::parse(capsule_id)?,
        source_id: SourceId::parse("src:entry-cam-01")?,
        device_id: device.device_id.clone(),
        adapter_id: adapter.adapter_id.clone(),
        sensor_id: SensorId::parse("sensor:entry-01")?,
        stream_id: StreamId::parse("stream:entry-h264")?,
        source_identity: SourceIdentity {
            source_id: SourceId::parse("src:entry-cam-01")?,
            device_id: device.device_id.clone(),
            adapter_id: adapter.adapter_id.clone(),
            source_kind: SourceKind::PhysicalSensor,
            media_kind: MediaKind::Video,
            channel: "video_main".to_owned(),
            nominal_clock_basis: ClockBasis::HostMonotonic,
            stream_generation: StreamGeneration::parse("gen:stream:1080p30-h264")?,
            failure_domain: "power:poe-switch-1".to_owned(),
            is_live: true,
        },
        device_identity: device.clone(),
        adapter_identity: adapter.clone(),
        sequence: seq,
        capture_interval: CaptureInterval::new(
            TimestampNs(1_700_000_000_000_000_000),
            TimestampNs(1_700_000_000_005_000_000),
        )?,
        capture_uncertainty_reason: "conservative_window".to_owned(),
        receive_time_ns: TimestampNs(1_700_000_000_006_000_000),
        clock_basis: ClockBasis::HostMonotonic,
        custody: SourceCustody::Retained {
            source_digest,
            source_bytes: 2048,
            storage_handle: format!("store://cas/sha256/{capsule_id}"),
        },
        omission: ExplicitOmission::None,
        media: MediaDescriptor {
            kind: MediaKind::Video,
            codec: "h264".to_owned(),
            container: Some("mp4".to_owned()),
            width: Some(1920),
            height: Some(1080),
            source_bytes: 2048,
            frame_count: 1,
            source_digest: Some(source_digest),
            proxy_digest: None,
        },
        integrity: IntegrityWitness {
            metadata_digest: ContentDigest::sha256(b"placeholder"),
            continuity: ContinuityState::Verified,
            decode: DecodeState::Verified,
            firmware_fingerprint: Some(d_str("fw-fp")),
        },
        privacy: PrivacyDescriptor {
            mask_generation: None,
            redaction_state: RedactionState::NotRequired,
            retention_class: "standard_30d".to_owned(),
        },
        publication: PublicationDescriptor {
            state: PublicationState::Published,
            root_digest: ContentDigest::sha256(b"pub-root"),
            ledger_revision: Some(seq),
        },
    };
    capsule.seal_metadata_digest()?;
    Ok(capsule)
}

fn validate_against_schema(name: &str, json_text: &str) -> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/adapter_compatibility_certificate.v1.json");
    let tmp_dir = std::env::temp_dir().join(format!(
        "fss-adapter-cert-bridge-oracle-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp_dir)?;
    let out_file = tmp_dir.join(format!("{name}.json"));
    std::fs::write(&out_file, json_text)?;
    let output = Command::new("python3")
        .arg(&validator)
        .arg(&schema)
        .arg(&out_file)
        .output()?;
    let _ = std::fs::remove_file(&out_file);
    let _ = std::fs::remove_dir(&tmp_dir);
    assert!(
        output.status.success(),
        "json_instance_validate.py failed ({name}):\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn registered_adapters_and_sensor_capsules_bridge_to_adapter_cert_registry_and_oracle() -> TestResult
{
    let rtsp_adapter = adp_rtsp_adapter_identity()?;
    let uvc_adapter = adp_uvc_adapter_identity()?;
    let onvif_adapter = adp_onvif_t_adapter_identity()?;
    let wyze_adapter = adp_wyze_adapter_identity()?;

    let axis_dev = build_device(
        "dev:axis-entry-01",
        "Axis",
        "P3245-V",
        "HW-2.0",
        "gen:firmware:11-8-64",
        None,
    )?;
    let uvc_dev = build_device(
        "dev:uvc-desk-01",
        "Logitech",
        "Brio-4K",
        "HW-1.0",
        "gen:firmware:2-0-64",
        None,
    )?;
    let onvif_dev = build_device(
        "dev:onvif-yard-01",
        "Reolink",
        "RLC-810A",
        "IPC_523128M8MP",
        "gen:firmware:3-1-0-956",
        None,
    )?;
    let wyze_dev = build_device(
        "dev:wyze-lab-01",
        "Wyze",
        "HL_CAM4",
        "rev-a",
        "gen:firmware:4-52-17-26",
        Some("gen:app:wyze-lab-2026-10"),
    )?;

    let platform = "aarch64-apple-darwin";
    let vf = AdapterCertValidFromV1 {
        earliest_ns: 1_700_000_000_000_000_000,
        latest_ns: 1_700_000_000_001_000_000,
        clock_basis: "ntp_synced".to_owned(),
        uncertainty_reason: Some("1ms ntp bound".to_owned()),
    };

    let rtsp_cert = AdapterCompatibilityCertificateV1::from_adapter_and_device(
        &rtsp_adapter,
        &axis_dev,
        AdapterCertificateBuildParams {
            certificate_id: "cert:bridge:rtsp:axis:v1".to_owned(),
            platform: platform.to_owned(),
            capabilities_override: None,
            limitations: vec![
                "tcp interleaved framing verified; udp multicast uncertified".to_owned(),
            ],
            fixture_root: d_str("bridge:rtsp:fixture"),
            live_evidence_root: Some(d_str("bridge:rtsp:live")),
            qualification_receipt_root: d_str("bridge:rtsp:receipt"),
            valid_from: vf.clone(),
            invalidators: vec![
                "firmware_ota_update".to_owned(),
                "rtsp_auth_negotiation_change".to_owned(),
            ],
            status: AdapterCompatibilityStatusV1::Qualified,
        },
    )?;

    let uvc_cert = AdapterCompatibilityCertificateV1::from_adapter_and_device(
        &uvc_adapter,
        &uvc_dev,
        AdapterCertificateBuildParams {
            certificate_id: "cert:bridge:uvc:brio:v1".to_owned(),
            platform: platform.to_owned(),
            capabilities_override: None,
            limitations: vec!["mjpeg 1080p30 qualified".to_owned()],
            fixture_root: d_str("bridge:uvc:fixture"),
            live_evidence_root: Some(d_str("bridge:uvc:live")),
            qualification_receipt_root: d_str("bridge:uvc:receipt"),
            valid_from: vf.clone(),
            invalidators: vec!["usb_firmware_update".to_owned()],
            status: AdapterCompatibilityStatusV1::Qualified,
        },
    )?;

    let onvif_cert = AdapterCompatibilityCertificateV1::from_adapter_and_device(
        &onvif_adapter,
        &onvif_dev,
        AdapterCertificateBuildParams {
            certificate_id: "cert:bridge:onvif:reolink:v1".to_owned(),
            platform: platform.to_owned(),
            capabilities_override: None,
            limitations: vec!["profile-t media2 only".to_owned()],
            fixture_root: d_str("bridge:onvif:fixture"),
            live_evidence_root: Some(d_str("bridge:onvif:live")),
            qualification_receipt_root: d_str("bridge:onvif:receipt"),
            valid_from: vf.clone(),
            invalidators: vec!["firmware_ota_update".to_owned()],
            status: AdapterCompatibilityStatusV1::Qualified,
        },
    )?;

    // T3 Wyze owner-auth lab adapter stays honestly `lab_only` until promoted past GATE-090.
    let wyze_lab_cert = AdapterCompatibilityCertificateV1::from_adapter_and_device(
        &wyze_adapter,
        &wyze_dev,
        AdapterCertificateBuildParams {
            certificate_id: "cert:bridge:wyze:hlcam4:lab-1".to_owned(),
            platform: platform.to_owned(),
            capabilities_override: None,
            limitations: vec![
                "T3 research target gated by GATE-090; no PTZ/two-way audio".to_owned(),
            ],
            fixture_root: d_str("bridge:wyze:fixture"),
            live_evidence_root: Some(d_str("bridge:wyze:lab-2026-10-07")),
            qualification_receipt_root: d_str("bridge:wyze:lab-receipt"),
            valid_from: vf.clone(),
            invalidators: vec!["firmware_ota_protocol_change".to_owned()],
            status: AdapterCompatibilityStatusV1::LabOnly,
        },
    )?;

    // Register all four in AdapterCompatibilityRegistry and validate wire + JSON oracle.
    let mut registry = AdapterCompatibilityRegistry::new();
    for (name, cert) in [
        ("rtsp_axis", &rtsp_cert),
        ("uvc_brio", &uvc_cert),
        ("onvif_reolink", &onvif_cert),
        ("wyze_lab", &wyze_lab_cert),
    ] {
        assert!(!cert.grants_effect_authority());
        let wire = cert.to_canonical_bytes()?;
        assert_eq!(
            AdapterCompatibilityCertificateV1::from_canonical_bytes(&wire)?,
            *cert
        );
        let json = cert.to_canonical_json()?;
        validate_against_schema(name, &json)?;
        assert_eq!(AdapterCompatibilityCertificateV1::from_json(&json)?, *cert);
        registry.register(cert.clone())?;
    }
    assert_eq!(registry.len(), 4);

    // 1. Live SensorCapsuleV1 matching qualified RTSP tuple passes production admission.
    let rtsp_capsule = build_capsule("cap:entry:001", &rtsp_adapter, &axis_dev, 1)?;
    let admitted = registry.admit_sensor_capsule_qualified(&rtsp_capsule, platform)?;
    assert_eq!(admitted.certificate_id, "cert:bridge:rtsp:axis:v1");

    // 2. Single-patch firmware drift on SensorCapsuleV1 fails closed with ERR-FIRMWARE-DRIFT-001!
    let mut drifted_dev = axis_dev.clone();
    drifted_dev.firmware_version = FirmwareGeneration::parse("gen:firmware:11-8-65")?;
    let drifted_capsule = build_capsule("cap:entry:002", &rtsp_adapter, &drifted_dev, 2)?;
    let drift_err = registry
        .admit_sensor_capsule_qualified(&drifted_capsule, platform)
        .err()
        .ok_or("drifted firmware capsule must fail")?;
    assert_eq!(drift_err.error_id(), "ERR-FIRMWARE-DRIFT-001");

    // 3. T3 lab_only Wyze capsule passes exact-tuple check (`verify_sensor_capsule`),
    //    is visible via lookup_identities as LabOnly (distinguished from unregistered None),
    //    but FAILS production qualified admission (`INV-024`)!
    let wyze_capsule = build_capsule("cap:wyze:001", &wyze_adapter, &wyze_dev, 1)?;
    wyze_lab_cert.verify_sensor_capsule(&wyze_capsule, platform)?;
    assert_eq!(
        registry
            .lookup_identities(&wyze_adapter, &wyze_dev, platform)?
            .map(|c| c.status),
        Some(AdapterCompatibilityStatusV1::LabOnly)
    );
    assert_eq!(
        registry.lookup_identities(&rtsp_adapter, &drifted_dev, platform)?,
        None
    );
    let wyze_err = registry
        .admit_sensor_capsule_qualified(&wyze_capsule, platform)
        .err()
        .ok_or("lab_only wyze cannot pass qualified admission")?;
    assert!(matches!(
        wyze_err,
        AdapterCompatibilityCertificateError::NotQualified {
            status: AdapterCompatibilityStatusV1::LabOnly,
            ..
        }
    ));

    // 4. Unproven capability claim (claiming PTZ_CONTROL on Wyze which does not declare it) fails!
    assert!(
        !wyze_adapter
            .capabilities
            .contains(AdapterCapabilities::PTZ_CONTROL)
    );
    let cap_err = AdapterCompatibilityCertificateV1::from_adapter_and_device(
        &wyze_adapter,
        &wyze_dev,
        AdapterCertificateBuildParams {
            certificate_id: "cert:bridge:wyze:forged-ptz".to_owned(),
            platform: platform.to_owned(),
            capabilities_override: Some(vec!["streaming".to_owned(), "ptz_control".to_owned()]),
            limitations: vec![],
            fixture_root: d_str("fix"),
            live_evidence_root: None,
            qualification_receipt_root: d_str("rec"),
            valid_from: vf.clone(),
            invalidators: vec!["fw".to_owned()],
            status: AdapterCompatibilityStatusV1::LabOnly,
        },
    );
    assert!(matches!(
        cap_err,
        Err(AdapterCompatibilityCertificateError::CompatibilityViolation(_))
    ));

    // 5. Triggering declared invalidator transitions RTSP tuple to `revoked`; subsequent admission
    //    fails closed with NotQualified(Revoked), and re-registering/resurrecting fails closed!
    let revoked = registry.apply_invalidator(
        &rtsp_cert.tuple(),
        "firmware_ota_update",
        AdapterCompatibilityStatusV1::Revoked,
        "cert:bridge:rtsp:axis:v2-revoked",
        d_str("bridge:rtsp:revoked-receipt"),
        AdapterCertValidFromV1 {
            earliest_ns: vf.earliest_ns + 60_000_000_000,
            latest_ns: vf.latest_ns + 60_000_000_000,
            clock_basis: "ntp_synced".to_owned(),
            uncertainty_reason: None,
        },
    )?;
    assert_eq!(revoked.status, AdapterCompatibilityStatusV1::Revoked);
    validate_against_schema("rtsp_axis_revoked", &revoked.to_canonical_json()?)?;

    let post_revoke_err = registry
        .admit_sensor_capsule_qualified(&rtsp_capsule, platform)
        .err()
        .ok_or("revoked tuple must fail admission")?;
    assert!(matches!(
        post_revoke_err,
        AdapterCompatibilityCertificateError::NotQualified {
            status: AdapterCompatibilityStatusV1::Revoked,
            ..
        }
    ));

    // Stable certificateId reuse MUST fail closed.
    assert!(matches!(
        registry.register(rtsp_cert),
        Err(AdapterCompatibilityCertificateError::CompatibilityViolation(_))
    ));

    Ok(())
}
