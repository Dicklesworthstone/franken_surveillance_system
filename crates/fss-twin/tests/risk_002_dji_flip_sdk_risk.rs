#![forbid(unsafe_code)]
//! RISK-002 (`fss-x4a.3.2`): DJI Flip lacks a supportable low-latency SDK path.
//!
//! End-to-end risk-control gauntlet verifying the full mitigation stack (`FSS-094` recorded-first
//! media/SRT importer + `FSS-095` bounded live capture-bridge route evaluator + `NEG-001` explicit
//! negative evidence):
//!
//! 1. **Recorded-file baseline (`FSS-094`)** ingests manual-flight MP4 + SRT with `INV-054`
//!    default GPS redaction, explicit `FrameCnt` gap witnesses, corrupt-block preservation, and
//!    mandatory `live_sdk_supported = false` / `grants_flight_control_authority = false`.
//! 2. **Bounded live capture-bridge experiment (`FSS-095`)** evaluates pinned hardware/firmware
//!    tuples (`DJI Flip v01.00.0400`, `DJI RC 2 v03.01.0200`) with zero architecture dependence:
//!    - HDMI-to-UVC bridge is conditionally admissible ONLY with `FSS-039` digest, `INV-008`
//!      `audio_off_verified == true`, bounded latency, and explicit telemetry-sidecar-absence notice.
//!    - Local LAN RTMP is experimental ONLY on private RFC1918 destinations with `INV-003` raw
//!      custody; public internet / cloud destinations fail closed.
//!    - Mobile screen capture / app automation (`AGENTS.md` prohibited shortcut) and undocumented
//!      wireless/RF interception ALWAYS fail closed with explicit `NEG-001` negative-evidence
//!      records naming exact revival conditions.
//! 3. **Adversarial & lifecycle faults:** unpinned `"latest"` firmware refusal, unauthorized
//!    operator refusal, missing capability refusal, `ResourcePressure::Critical` quarantine,
//!    clean cancellation drain, and tamper detection on sealed receipts.

use std::time::Instant;

use fss_core::effect::EffectAuthority;
use fss_core::network_zones::Ipv4AddrPure;
use fss_core::{ContentDigest, KnowledgeState, ProvenanceClass, ResourcePressure, TimestampNs};
use fss_twin::capture_manifest::{
    CaptureManifestError, CaptureMissionManifest, CapturePlatformKind, CaptureSegmentPlan,
    DraftCaptureManifestParams, ScaleAnchorSpec,
};
use fss_twin::dji_importer::{
    CAP_DJI_RECORDED_IMPORT, DjiDeviceTuple, DjiImportOutcome, GpsDisclosurePolicy,
    ImportDjiRecordingParams, import_dji_recording,
};
use fss_twin::dji_live_routes::{
    ADP_DJI_FLIP_ROW_ID, CAP_DJI_ROUTE_EVAL, DjiCaptureRouteKind, DjiFlipHardwareTuple,
    DjiRouteCandidate, DjiRouteEvalError, DjiRouteVerdict, evaluate_dji_flip_capture_routes,
};

fn emit_caplog(step: &str, duration_ms: u128, payload: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

fn sealed_dji_manifest() -> Result<CaptureMissionManifest, CaptureManifestError> {
    CaptureMissionManifest::draft(DraftCaptureManifestParams {
        manifest_id: "manifest:risk002-dji-flip".to_owned(),
        manifest_generation: 1,
        site_id: "site:risk002".to_owned(),
        principal: "owner:operator".to_owned(),
        platform: CapturePlatformKind::ManualDroneFlight,
        owner_authorization_digest: ContentDigest::sha256(b"owner manual flight auth risk-002"),
        privacy_exclusions: Vec::new(),
        scale_anchors: vec![ScaleAnchorSpec {
            anchor_id: "anchor:pad".to_owned(),
            label: "Measured takeoff pad width".to_owned(),
            distance_mm: 1_000,
            uncertainty_mm: 5,
        }],
        segments: vec![CaptureSegmentPlan {
            segment_id: "seg:01-roofline".to_owned(),
            zone_label: "roofline".to_owned(),
            min_overlap_ppm: 750_000,
            min_keyframes: 3,
            min_elevation_mm: 2_000,
            max_elevation_mm: 18_000,
            camera_profile: "dji-flip-wide-24mm".to_owned(),
        }],
        created_at: TimestampNs(1_000),
    })?
    .seal_for_acquisition(TimestampNs(2_000))
}

fn pinned_dji_tuple() -> DjiFlipHardwareTuple {
    DjiFlipHardwareTuple {
        aircraft_model: "DJI Flip".to_owned(),
        aircraft_firmware: "v01.00.0400".to_owned(),
        controller_model: "DJI RC 2".to_owned(),
        controller_firmware: "v03.01.0200".to_owned(),
        host_platform: "linux-x86_64-kernel-6.8".to_owned(),
    }
}

const SAMPLE_SRT: &str = "\
1
00:00:00,000 --> 00:00:00,033
<font size=\"28\">FrameCnt: 1, DiffTime: 33ms
2026-08-31 14:22:01.100
[iso: 100] [focal_len: 24.00] [latitude: 37.421999] [longitude: -122.084057] [rel_alt: 12.400 abs_alt: 45.200] [gb_yaw: -45.2 gb_pitch: -30.0 gb_roll: 0.5]</font>

2
00:00:00,066 --> 00:00:00,099
<font size=\"28\">FrameCnt: 3, DiffTime: 33ms
2026-08-31 14:22:01.166
[iso: 100] [focal_len: 24.00] [latitude: 37.422019] [longitude: -122.084037] [rel_alt: 12.800 abs_alt: 45.600] [gb_yaw: -44.8 gb_pitch: -29.8 gb_roll: 0.0]</font>
";

#[test]
fn risk_002_recorded_baseline_and_bounded_live_route_mitigation_gauntlet()
-> Result<(), CaptureManifestError> {
    let start = Instant::now();

    // 1. Verify recorded-file baseline (FSS-094) operates with ZERO live SDK dependence,
    //    default GPS privacy redaction, and explicit FrameCnt gap preservation.
    let manifest = sealed_dji_manifest()?;
    let import_auth =
        EffectAuthority::new("owner:operator", CAP_DJI_RECORDED_IMPORT, Some(1)).unwrap();
    let import_receipt = import_dji_recording(
        &ImportDjiRecordingParams {
            manifest: &manifest,
            segment_id: "seg:01-roofline",
            device_tuple: DjiDeviceTuple {
                model_name: "DJI Flip".to_owned(),
                firmware_version: "v01.00.0400".to_owned(),
                container_codec: "mp4/h265".to_owned(),
            },
            media_content_digest: ContentDigest::sha256(b"recorded-dji-flip-h265-clip-fixture"),
            media_byte_len: 12_345_678,
            srt_bytes: SAMPLE_SRT.as_bytes(),
            gps_policy: GpsDisclosurePolicy::RedactedToLocalRelative,
            now: TimestampNs(10_000),
            pressure: ResourcePressure::Nominal,
            cancelled: false,
        },
        &import_auth,
    )
    .expect("recorded baseline import succeeds");
    import_receipt.verify().expect("import receipt verifies");
    assert!(!import_receipt.live_sdk_supported);
    assert!(!import_receipt.grants_flight_control_authority);
    assert_eq!(
        import_receipt.outcome,
        DjiImportOutcome::ImportedWithGapsOrCorruptBlocks
    );
    assert_eq!(import_receipt.gaps.len(), 1);
    assert!(
        import_receipt
            .frames
            .iter()
            .all(|f| f.raw_latitude_udeg.is_none())
    );
    assert!(
        import_receipt
            .frames
            .iter()
            .all(|f| f.raw_longitude_udeg.is_none())
    );

    // 2. Verify bounded live capture-bridge experiment (FSS-095) produces explicit unsupported
    //    SDK verdict, NEG-001 prohibited-shortcut negative evidence, and zero architecture lock-in.
    let tuple = pinned_dji_tuple();
    let eval_auth = EffectAuthority::new("owner:operator", CAP_DJI_ROUTE_EVAL, Some(4)).unwrap();
    let candidates = vec![
        DjiRouteCandidate {
            route_id: "route:recorded-baseline".to_owned(),
            kind: DjiCaptureRouteKind::RecordedMediaAndSrtImport,
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:hdmi-uvc-admissible".to_owned(),
            kind: DjiCaptureRouteKind::ControllerHdmiToUvcBridge {
                uvc_negotiation_digest: Some(ContentDigest::sha256(b"fss-039-uvc-commit")),
                audio_off_verified: true,
                measured_latency_ms: 95,
                hdmi_telemetry_absence_acknowledged: true,
            },
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:local-lan-rtmp-experimental".to_owned(),
            kind: DjiCaptureRouteKind::OwnerLocalRtmpRelay {
                receiver_ipv4: Ipv4AddrPure::new(192, 168, 10, 20),
                receiver_port: 1935,
                retains_raw_source_bytes: true,
                measured_latency_ms: 480,
            },
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:prohibited-screen-scrape".to_owned(),
            kind: DjiCaptureRouteKind::MobileScreenCaptureOrAppAutomation,
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:prohibited-rf-intercept".to_owned(),
            kind: DjiCaptureRouteKind::UndocumentedWirelessInterception,
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:rejected-public-cloud-rtmp".to_owned(),
            kind: DjiCaptureRouteKind::OwnerLocalRtmpRelay {
                receiver_ipv4: Ipv4AddrPure::new(1, 1, 1, 1),
                receiver_port: 1935,
                retains_raw_source_bytes: true,
                measured_latency_ms: 350,
            },
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:rejected-hdmi-audio-on".to_owned(),
            kind: DjiCaptureRouteKind::ControllerHdmiToUvcBridge {
                uvc_negotiation_digest: Some(ContentDigest::sha256(b"fss-039")),
                audio_off_verified: false,
                measured_latency_ms: 95,
                hdmi_telemetry_absence_acknowledged: true,
            },
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:rejected-excessive-latency".to_owned(),
            kind: DjiCaptureRouteKind::OwnerLocalRtmpRelay {
                receiver_ipv4: Ipv4AddrPure::new(10, 0, 0, 5),
                receiver_port: 1935,
                retains_raw_source_bytes: true,
                measured_latency_ms: 9_000,
            },
            owner_authorized: true,
        },
    ];

    let receipt = evaluate_dji_flip_capture_routes(
        &tuple,
        &candidates,
        4,
        &eval_auth,
        TimestampNs(20_000),
        ResourcePressure::Nominal,
        false,
    )
    .expect("route evaluation succeeds");
    receipt.verify().expect("route receipt verifies");
    assert_eq!(receipt.adapter_row_id, ADP_DJI_FLIP_ROW_ID);
    assert!(!receipt.live_sdk_supported);
    assert!(!receipt.grants_flight_control_authority);
    assert!(!receipt.grants_effect_authority);
    assert_eq!(receipt.provenance, ProvenanceClass::Derived);

    let verdict_of = |id: &str| {
        receipt
            .routes
            .iter()
            .find(|r| r.route_id == id)
            .expect("route present")
            .verdict
    };
    let hdmi_route = receipt
        .routes
        .iter()
        .find(|r| r.route_id == "route:hdmi-uvc-admissible")
        .expect("hdmi route present");
    assert_eq!(hdmi_route.knowledge_state, KnowledgeState::Estimated);
    assert!(hdmi_route.telemetry_sidecar_absent);
    assert_eq!(
        verdict_of("route:recorded-baseline"),
        DjiRouteVerdict::SupportedBaseline
    );
    assert_eq!(
        verdict_of("route:hdmi-uvc-admissible"),
        DjiRouteVerdict::ConditionallyAdmissibleViaUvc
    );
    assert_eq!(
        verdict_of("route:local-lan-rtmp-experimental"),
        DjiRouteVerdict::ExperimentalLocalLanOnly
    );
    assert_eq!(
        verdict_of("route:prohibited-screen-scrape"),
        DjiRouteVerdict::RejectedProhibitedShortcut
    );
    assert_eq!(
        verdict_of("route:prohibited-rf-intercept"),
        DjiRouteVerdict::RejectedSecurityBoundary
    );
    assert_eq!(
        verdict_of("route:rejected-public-cloud-rtmp"),
        DjiRouteVerdict::RejectedSecurityBoundary
    );
    assert_eq!(
        verdict_of("route:rejected-hdmi-audio-on"),
        DjiRouteVerdict::RejectedPrerequisiteUnmet
    );
    assert_eq!(
        verdict_of("route:rejected-excessive-latency"),
        DjiRouteVerdict::RejectedPrerequisiteUnmet
    );
    assert!(
        receipt.negative_evidence.len() >= 2,
        "must preserve explicit NEG-001 negative evidence for rejected routes"
    );

    emit_caplog(
        "risk_002_recorded_baseline_and_live_route_matrix",
        start.elapsed().as_millis(),
        r#"{"live_sdk_supported":false,"recorded_baseline_ok":true,"evaluated_routes":8,"negative_evidence_preserved":true,"flight_control_authority":false}"#,
    );
    Ok(())
}

#[test]
fn risk_002_trigger_detection_quarantine_cancellation_and_tamper_gauntlet() {
    let start = Instant::now();
    let tuple = pinned_dji_tuple();
    let eval_auth = EffectAuthority::new("owner:operator", CAP_DJI_ROUTE_EVAL, Some(4)).unwrap();
    let baseline = vec![DjiRouteCandidate {
        route_id: "route:baseline".to_owned(),
        kind: DjiCaptureRouteKind::RecordedMediaAndSrtImport,
        owner_authorized: true,
    }];

    // 1. Trigger: unpinned "latest" aircraft firmware fails closed!
    let mut unpinned = tuple.clone();
    unpinned.aircraft_firmware = "latest".to_owned();
    assert_eq!(
        evaluate_dji_flip_capture_routes(
            &unpinned,
            &baseline,
            4,
            &eval_auth,
            TimestampNs(30_000),
            ResourcePressure::Nominal,
            false,
        ),
        Err(DjiRouteEvalError::UnpinnedVersion)
    );

    // 2. Trigger: unauthorized capability fails closed!
    let wrong_auth =
        EffectAuthority::new("owner:operator", "CAP-WRONG-CAPABILITY-001", Some(4)).unwrap();
    assert!(matches!(
        evaluate_dji_flip_capture_routes(
            &tuple,
            &baseline,
            4,
            &wrong_auth,
            TimestampNs(30_000),
            ResourcePressure::Nominal,
            false,
        ),
        Err(DjiRouteEvalError::Unauthorized(_))
    ));

    // 3. Containment: ResourcePressure::Critical quarantines fail-closed!
    assert_eq!(
        evaluate_dji_flip_capture_routes(
            &tuple,
            &baseline,
            4,
            &eval_auth,
            TimestampNs(30_000),
            ResourcePressure::Critical,
            false,
        ),
        Err(DjiRouteEvalError::ResourcePressureRefused)
    );

    // 4. Clean cancellation drain emits Cancelled receipt with zero live routes admitted!
    let cancelled = evaluate_dji_flip_capture_routes(
        &tuple,
        &baseline,
        4,
        &eval_auth,
        TimestampNs(30_000),
        ResourcePressure::Nominal,
        true,
    )
    .expect("cancelled drain yields verifiable receipt");
    cancelled.verify().expect("cancelled receipt verifies");
    assert!(cancelled.cancelled);
    assert!(!cancelled.live_sdk_supported);

    // 5. Tampering with live_sdk_supported on a sealed receipt fails closed!
    let mut tampered = cancelled;
    tampered.live_sdk_supported = true;
    assert_eq!(tampered.verify(), Err(DjiRouteEvalError::ReceiptTampered));

    emit_caplog(
        "risk_002_triggers_quarantine_cancellation_tamper",
        start.elapsed().as_millis(),
        r#"{"unpinned_refused":true,"wrong_cap_refused":true,"critical_pressure_quarantined":true,"clean_cancel_verified":true,"tamper_detected":true}"#,
    );
}
