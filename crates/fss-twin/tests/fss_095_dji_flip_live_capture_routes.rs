#![forbid(unsafe_code)]
//! FSS-095 (`fss-x4a.22.2`): Authorized DJI Flip live capture route evaluation, `NEG-001`
//! prohibited-shortcut refusal, conditional HDMI-to-UVC & local-LAN RTMP admission, and
//! tamper-evident negative-evidence receipt E2E suite.

use std::time::Instant;

use fss_core::effect::EffectAuthority;
use fss_core::network_zones::Ipv4AddrPure;
use fss_core::{ContentDigest, KnowledgeState, ProvenanceClass, ResourcePressure, TimestampNs};
use fss_twin::dji_live_routes::{
    ADP_DJI_FLIP_ROW_ID, CAP_DJI_ROUTE_EVAL, DJI_LIVE_ROUTE_EVAL_RECEIPT_DOMAIN,
    DjiCaptureRouteKind, DjiFlipHardwareTuple, DjiRouteCandidate, DjiRouteEvalError,
    DjiRouteVerdict, evaluate_dji_flip_capture_routes,
};

fn emit_caplog(step: &str, duration_ms: u128, payload: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

fn pinned_tuple() -> DjiFlipHardwareTuple {
    DjiFlipHardwareTuple {
        aircraft_model: "DJI Flip".to_owned(),
        aircraft_firmware: "v01.00.0400".to_owned(),
        controller_model: "DJI RC 2".to_owned(),
        controller_firmware: "v03.01.0200".to_owned(),
        host_platform: "linux-x86_64-kernel-6.8".to_owned(),
    }
}

#[test]
fn fss_095_route_evaluation_matrix_negative_evidence_and_deterministic_replay_e2e() {
    let start = Instant::now();
    let tuple = pinned_tuple();
    let auth = EffectAuthority::new("operator:dji-lab", CAP_DJI_ROUTE_EVAL, Some(4)).unwrap();

    let candidates = vec![
        DjiRouteCandidate {
            route_id: "route:1-recorded-baseline".to_owned(),
            kind: DjiCaptureRouteKind::RecordedMediaAndSrtImport,
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:2-hdmi-uvc-valid".to_owned(),
            kind: DjiCaptureRouteKind::ControllerHdmiToUvcBridge {
                uvc_negotiation_digest: Some(ContentDigest::sha256(b"fss-039-uvc-commit")),
                audio_off_verified: true,
                measured_latency_ms: 85,
                hdmi_telemetry_absence_acknowledged: true,
            },
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:3-local-rtmp-lan".to_owned(),
            kind: DjiCaptureRouteKind::OwnerLocalRtmpRelay {
                receiver_ipv4: Ipv4AddrPure::new(192, 168, 50, 10),
                receiver_port: 1935,
                retains_raw_source_bytes: true,
                measured_latency_ms: 420,
            },
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:4-mobile-screen-shortcut".to_owned(),
            kind: DjiCaptureRouteKind::MobileScreenCaptureOrAppAutomation,
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:5-rf-interception".to_owned(),
            kind: DjiCaptureRouteKind::UndocumentedWirelessInterception,
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:6-public-cloud-rtmp".to_owned(),
            kind: DjiCaptureRouteKind::OwnerLocalRtmpRelay {
                receiver_ipv4: Ipv4AddrPure::new(8, 8, 8, 8),
                receiver_port: 1935,
                retains_raw_source_bytes: true,
                measured_latency_ms: 300,
            },
            owner_authorized: true,
        },
        DjiRouteCandidate {
            route_id: "route:7-hdmi-missing-audio-off".to_owned(),
            kind: DjiCaptureRouteKind::ControllerHdmiToUvcBridge {
                uvc_negotiation_digest: Some(ContentDigest::sha256(b"fss-039")),
                audio_off_verified: false,
                measured_latency_ms: 90,
                hdmi_telemetry_absence_acknowledged: true,
            },
            owner_authorized: true,
        },
    ];

    let r1 = evaluate_dji_flip_capture_routes(
        &tuple,
        &candidates,
        4,
        &auth,
        TimestampNs(50_000),
        ResourcePressure::Nominal,
        false,
    )
    .expect("evaluate route matrix");
    r1.verify().expect("verify receipt");

    // Reversed input order MUST produce bit-identical canonical receipt & digest!
    let mut reversed = candidates.clone();
    reversed.reverse();
    let r2 = evaluate_dji_flip_capture_routes(
        &tuple,
        &reversed,
        4,
        &auth,
        TimestampNs(50_000),
        ResourcePressure::Nominal,
        false,
    )
    .expect("replay reversed order");
    assert_eq!(r1, r2);
    assert_eq!(r1.receipt_digest, r2.receipt_digest);

    // Non-negotiable NEG-001 & INV-032 flags
    assert_eq!(r1.domain, DJI_LIVE_ROUTE_EVAL_RECEIPT_DOMAIN);
    assert_eq!(r1.adapter_row_id, ADP_DJI_FLIP_ROW_ID);
    assert_eq!(r1.provenance, ProvenanceClass::Derived);
    assert!(!r1.live_sdk_supported);
    assert!(!r1.grants_flight_control_authority);
    assert!(!r1.grants_effect_authority);
    assert_eq!(r1.routes.len(), 7);
    assert_eq!(r1.negative_evidence.len(), 4);

    let verdict_of = |id: &str| r1.routes.iter().find(|x| x.route_id == id).unwrap().verdict;
    assert_eq!(
        verdict_of("route:1-recorded-baseline"),
        DjiRouteVerdict::SupportedBaseline
    );
    assert_eq!(
        verdict_of("route:2-hdmi-uvc-valid"),
        DjiRouteVerdict::ConditionallyAdmissibleViaUvc
    );
    assert_eq!(
        verdict_of("route:3-local-rtmp-lan"),
        DjiRouteVerdict::ExperimentalLocalLanOnly
    );
    assert_eq!(
        verdict_of("route:4-mobile-screen-shortcut"),
        DjiRouteVerdict::RejectedProhibitedShortcut
    );
    assert_eq!(
        verdict_of("route:5-rf-interception"),
        DjiRouteVerdict::RejectedSecurityBoundary
    );
    assert_eq!(
        verdict_of("route:6-public-cloud-rtmp"),
        DjiRouteVerdict::RejectedSecurityBoundary
    );
    assert_eq!(
        verdict_of("route:7-hdmi-missing-audio-off"),
        DjiRouteVerdict::RejectedPrerequisiteUnmet
    );

    // HDMI-to-UVC explicitly flags telemetry_sidecar_absent=true & Estimated knowledge state
    let hdmi = r1
        .routes
        .iter()
        .find(|x| x.route_id == "route:2-hdmi-uvc-valid")
        .unwrap();
    assert!(hdmi.telemetry_sidecar_absent);
    assert_eq!(hdmi.knowledge_state, KnowledgeState::Estimated);

    // Tampered live_sdk_supported=true fails verify()!
    let mut tampered = r1.clone();
    tampered.live_sdk_supported = true;
    assert_eq!(tampered.verify(), Err(DjiRouteEvalError::ReceiptTampered));

    emit_caplog(
        "fss_095_route_evaluation_matrix_negative_evidence_and_deterministic_replay_e2e",
        start.elapsed().as_millis(),
        "{\"routes_evaluated\":7,\"negative_evidence_entries\":4,\"prohibited_shortcut_refused\":true,\"public_rtmp_refused\":true,\"bit_exact_replay\":true,\"live_sdk_supported\":false}",
    );
}

#[test]
fn fss_095_authority_unpinned_version_pressure_and_cancel_fail_closed() {
    let start = Instant::now();
    let tuple = pinned_tuple();
    let good_auth = EffectAuthority::new("operator:dji-lab", CAP_DJI_ROUTE_EVAL, Some(4)).unwrap();
    let wrong_cap =
        EffectAuthority::new("operator:dji-lab", "CAP-AGENT-QUERY-001", Some(4)).unwrap();
    let base = vec![DjiRouteCandidate {
        route_id: "route:baseline".to_owned(),
        kind: DjiCaptureRouteKind::RecordedMediaAndSrtImport,
        owner_authorized: true,
    }];

    // 1. Wrong capability refused!
    assert!(matches!(
        evaluate_dji_flip_capture_routes(
            &tuple,
            &base,
            4,
            &wrong_cap,
            TimestampNs(10),
            ResourcePressure::Nominal,
            false
        ),
        Err(DjiRouteEvalError::Unauthorized(_))
    ));

    // 2. Stale policy generation refused!
    assert_eq!(
        evaluate_dji_flip_capture_routes(
            &tuple,
            &base,
            5,
            &good_auth,
            TimestampNs(10),
            ResourcePressure::Nominal,
            false
        ),
        Err(DjiRouteEvalError::StaleGeneration)
    );

    // 3. Unpinned "latest" firmware version refused!
    let mut bad_tuple = tuple.clone();
    bad_tuple.aircraft_firmware = "latest".to_owned();
    assert_eq!(
        evaluate_dji_flip_capture_routes(
            &bad_tuple,
            &base,
            4,
            &good_auth,
            TimestampNs(10),
            ResourcePressure::Nominal,
            false
        ),
        Err(DjiRouteEvalError::UnpinnedVersion)
    );

    // 4. Critical resource pressure refused!
    assert_eq!(
        evaluate_dji_flip_capture_routes(
            &tuple,
            &base,
            4,
            &good_auth,
            TimestampNs(10),
            ResourcePressure::Critical,
            false
        ),
        Err(DjiRouteEvalError::ResourcePressureRefused)
    );

    // 5. Cooperative cancel yields empty verified cancelled receipt (never admits routes!)
    let cancelled = evaluate_dji_flip_capture_routes(
        &tuple,
        &base,
        4,
        &good_auth,
        TimestampNs(10),
        ResourcePressure::Nominal,
        true,
    )
    .expect("cancelled receipt");
    cancelled.verify().expect("verify cancelled receipt");
    assert!(cancelled.cancelled);
    assert!(cancelled.routes.is_empty());

    emit_caplog(
        "fss_095_authority_unpinned_version_pressure_and_cancel_fail_closed",
        start.elapsed().as_millis(),
        "{\"wrong_cap_refused\":true,\"stale_gen_refused\":true,\"latest_version_refused\":true,\"critical_pressure_refused\":true,\"cancel_clean\":true}",
    );
}
