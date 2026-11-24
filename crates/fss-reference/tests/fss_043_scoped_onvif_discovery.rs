#![forbid(unsafe_code)]
//! FSS-043 (`fss-x4a.11.1`): Capability-scoped, CIDR-allowlisted, anti-SSRF ONVIF WS-Discovery
//! contract & live loopback UDP probe E2E verification.

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::{Duration, Instant};

use fss_core::effect::EffectAuthority;
use fss_core::network_zones::{Ipv4AddrPure, Ipv4Cidr};
use fss_core::{ResourcePressure, TimestampNs};
use fss_reference::onvif::scoped_discovery::{
    CAP_ONVIF_DISCOVER, DiscoveryDatagramDisposition, DiscoveryOutcomeKind,
    SCOPED_ONVIF_DISCOVERY_RECEIPT_DOMAIN, ScopedDiscoveryError, ScopedOnvifDiscoveryPolicy,
    ScopedOnvifDiscoverySession, run_scoped_udp_probe,
};

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn wsd_match_xml(types: &str, scopes: &str, xaddrs: &str) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><s:Body><d:ProbeMatches><d:ProbeMatch><d:Types>{types}</d:Types><d:Scopes>{scopes}</d:Scopes><d:XAddrs>{xaddrs}</d:XAddrs></d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"#
    )
    .into_bytes()
}

#[test]
fn fss_043_scope_policy_hygiene_anti_ssrf_and_negative_evidence() {
    let start = Instant::now();

    // 1. Broad /8 scan and public internet CIDR MUST fail closed at policy seal!
    assert_eq!(
        ScopedOnvifDiscoveryPolicy::seal(
            1,
            "svc:onvif-disc",
            vec![Ipv4Cidr::new(Ipv4AddrPure::new(10, 0, 0, 0), 8).unwrap()],
            64,
            16,
            500,
            true,
        ),
        Err(ScopedDiscoveryError::BroadScanForbidden)
    );
    assert_eq!(
        ScopedOnvifDiscoveryPolicy::seal(
            1,
            "svc:onvif-disc",
            vec![Ipv4Cidr::new(Ipv4AddrPure::new(203, 0, 113, 0), 24).unwrap()],
            64,
            16,
            500,
            true,
        ),
        Err(ScopedDiscoveryError::PublicOrBlockedScopeForbidden)
    );

    let lan_policy = ScopedOnvifDiscoveryPolicy::seal(
        3,
        "svc:onvif-disc",
        vec![Ipv4Cidr::new(Ipv4AddrPure::new(192, 168, 20, 0), 24).unwrap()],
        64,
        16,
        500,
        true,
    )
    .expect("seal valid LAN policy");

    let good_auth = EffectAuthority::new("svc:onvif-disc", CAP_ONVIF_DISCOVER, Some(1)).unwrap();
    let bad_auth = EffectAuthority::new("svc:onvif-disc", "CAP-AGENT-QUERY-001", Some(1)).unwrap();

    // Unauthorized capability, stale generation, cancellation, and critical pressure fail closed!
    assert!(matches!(
        ScopedOnvifDiscoverySession::start(
            lan_policy.clone(),
            3,
            &bad_auth,
            TimestampNs(10),
            ResourcePressure::Nominal,
            false
        ),
        Err(ScopedDiscoveryError::Unauthorized(_))
    ));
    assert!(matches!(
        ScopedOnvifDiscoverySession::start(
            lan_policy.clone(),
            2,
            &good_auth,
            TimestampNs(10),
            ResourcePressure::Nominal,
            false
        ),
        Err(ScopedDiscoveryError::StalePolicyGeneration {
            expected: 2,
            active: 3
        })
    ));
    assert!(matches!(
        ScopedOnvifDiscoverySession::start(
            lan_policy.clone(),
            3,
            &good_auth,
            TimestampNs(10),
            ResourcePressure::Critical,
            false
        ),
        Err(ScopedDiscoveryError::ResourcePressureRefused)
    ));

    // 2. Deterministic adversarial datagram triage:
    let mut sess = ScopedOnvifDiscoverySession::start(
        lan_policy.clone(),
        3,
        &good_auth,
        TimestampNs(100),
        ResourcePressure::Nominal,
        false,
    )
    .unwrap();

    // Out-of-scope responder IP rejected!
    let valid_cam_xml = wsd_match_xml(
        "dn:NetworkVideoTransmitter",
        "onvif://www.onvif.org/Profile/Streaming",
        "http://192.168.20.11:80/onvif/device_service",
    );
    assert_eq!(
        sess.ingest_datagram(
            Ipv4AddrPure::new(192, 168, 99, 11),
            &valid_cam_xml,
            TimestampNs(110),
            ResourcePressure::Nominal,
            false
        )
        .unwrap(),
        DiscoveryDatagramDisposition::RejectedOutOfScopeResponder
    );

    // SSRF cloud metadata XAddr rejected!
    let ssrf_xml = wsd_match_xml(
        "dn:NetworkVideoTransmitter",
        "onvif://www.onvif.org/Profile/Streaming",
        "http://169.254.169.254/latest/meta-data/",
    );
    assert_eq!(
        sess.ingest_datagram(
            Ipv4AddrPure::new(192, 168, 20, 11),
            &ssrf_xml,
            TimestampNs(120),
            ResourcePressure::Nominal,
            false
        )
        .unwrap(),
        DiscoveryDatagramDisposition::RejectedSpoofedOrSsrfXAddr
    );

    // Cross-host spoofed XAddr (responder .11 claims XAddr .12) rejected!
    let spoof_xml = wsd_match_xml(
        "dn:NetworkVideoTransmitter",
        "onvif://www.onvif.org/Profile/Streaming",
        "http://192.168.20.12:80/onvif/device_service",
    );
    assert_eq!(
        sess.ingest_datagram(
            Ipv4AddrPure::new(192, 168, 20, 11),
            &spoof_xml,
            TimestampNs(130),
            ResourcePressure::Nominal,
            false
        )
        .unwrap(),
        DiscoveryDatagramDisposition::RejectedSpoofedOrSsrfXAddr
    );

    // Credentialed XAddr rejected!
    let cred_xml = wsd_match_xml(
        "dn:NetworkVideoTransmitter",
        "onvif://www.onvif.org/Profile/Streaming",
        "http://admin:hunter2@192.168.20.11:80/onvif/device_service",
    );
    assert_eq!(
        sess.ingest_datagram(
            Ipv4AddrPure::new(192, 168, 20, 11),
            &cred_xml,
            TimestampNs(140),
            ResourcePressure::Nominal,
            false
        )
        .unwrap(),
        DiscoveryDatagramDisposition::RejectedSpoofedOrSsrfXAddr
    );

    // Non-ONVIF printer WS-Discovery responder excluded!
    let printer_xml = wsd_match_xml(
        "wsdp:Device",
        "http://schemas.xmlsoap.org/ws/2006/02/devprof",
        "http://192.168.20.15:80/wsd",
    );
    assert_eq!(
        sess.ingest_datagram(
            Ipv4AddrPure::new(192, 168, 20, 15),
            &printer_xml,
            TimestampNs(150),
            ResourcePressure::Nominal,
            false
        )
        .unwrap(),
        DiscoveryDatagramDisposition::RejectedNonOnvifDevice
    );

    // Malformed XML rejected!
    assert_eq!(
        sess.ingest_datagram(
            Ipv4AddrPure::new(192, 168, 20, 11),
            b"<not-valid-wsd",
            TimestampNs(160),
            ResourcePressure::Nominal,
            false
        )
        .unwrap(),
        DiscoveryDatagramDisposition::RejectedMalformedOrOversized
    );

    // Genuine in-scope ONVIF camera admitted ONCE and deduplicated on repeat!
    assert_eq!(
        sess.ingest_datagram(
            Ipv4AddrPure::new(192, 168, 20, 11),
            &valid_cam_xml,
            TimestampNs(170),
            ResourcePressure::Nominal,
            false
        )
        .unwrap(),
        DiscoveryDatagramDisposition::AdmittedCandidate
    );
    assert_eq!(
        sess.ingest_datagram(
            Ipv4AddrPure::new(192, 168, 20, 11),
            &valid_cam_xml,
            TimestampNs(180),
            ResourcePressure::Nominal,
            false
        )
        .unwrap(),
        DiscoveryDatagramDisposition::Deduplicated
    );

    let receipt = sess.finalize(TimestampNs(200));
    assert_eq!(receipt.outcome, DiscoveryOutcomeKind::CandidatesObserved);
    assert_eq!(receipt.candidates.len(), 1);
    assert_eq!(
        receipt.candidates[0].canonical_xaddr,
        "http://192.168.20.11:80/onvif/device_service"
    );
    assert!(!receipt.candidates[0].grants_authority);
    assert_eq!(receipt.rejected_out_of_scope, 1);
    assert_eq!(receipt.rejected_spoofed_or_ssrf, 3);
    assert_eq!(receipt.rejected_non_onvif, 1);
    assert_eq!(receipt.rejected_malformed, 1);
    assert_eq!(receipt.deduplicated_count, 1);
    assert!(!receipt.absence_certifiable);
    assert!(!receipt.grants_effect_authority);
    assert!(receipt.verify().is_ok());

    // Tamper check!
    let mut tampered = receipt.clone();
    tampered.absence_certifiable = true;
    assert_eq!(
        tampered.verify(),
        Err(ScopedDiscoveryError::ReceiptTampered)
    );

    // 3. Honest zero-responder negative evidence (NEVER certifies absence!)
    let silent = ScopedOnvifDiscoverySession::start(
        lan_policy,
        3,
        &good_auth,
        TimestampNs(300),
        ResourcePressure::Nominal,
        false,
    )
    .unwrap();
    let silent_receipt = silent.finalize(TimestampNs(400));
    assert_eq!(
        silent_receipt.outcome,
        DiscoveryOutcomeKind::ZeroRespondersNegativeEvidence
    );
    assert!(silent_receipt.candidates.is_empty());
    assert!(!silent_receipt.absence_certifiable);
    assert!(silent_receipt.verify().is_ok());

    emit_caplog(
        "fss_043_scope_policy_hygiene_anti_ssrf_and_negative_evidence",
        start.elapsed().as_millis(),
        &format!(
            "{{\"domain\":\"{}\",\"admitted\":1,\"rejected_ssrf_or_spoof\":3,\"zero_responder_non_absence_verified\":true,\"receipt_digest\":\"{}\"}}",
            SCOPED_ONVIF_DISCOVERY_RECEIPT_DOMAIN, receipt.receipt_digest
        ),
    );
}

#[test]
fn fss_043_live_loopback_udp_ws_discovery_probe_end_to_end() {
    let start = Instant::now();
    let responder = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .expect("bind loopback responder");
    responder
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set timeout");
    let responder_addr = match responder.local_addr().unwrap() {
        std::net::SocketAddr::V4(v4) => v4,
        std::net::SocketAddr::V6(_) => panic!("expected v4"),
    };

    let srv = thread::spawn(move || {
        let mut buf = [0_u8; 4096];
        let (n, peer) = responder
            .recv_from(&mut buf)
            .expect("recv WS-Discovery Probe");
        let probe_text = std::str::from_utf8(&buf[..n]).expect("utf8 probe");
        assert!(probe_text.contains("NetworkVideoTransmitter"));
        // Send one SSRF spoofed packet (must be rejected) + one legitimate loopback ONVIF match!
        let bad = wsd_match_xml(
            "dn:NetworkVideoTransmitter",
            "onvif://www.onvif.org/Profile/Streaming",
            "http://169.254.169.254/metadata",
        );
        responder.send_to(&bad, peer).expect("send spoofed");
        let good = wsd_match_xml(
            "dn:NetworkVideoTransmitter",
            "onvif://www.onvif.org/Profile/Streaming onvif://www.onvif.org/hardware/LabCam",
            "http://127.0.0.1:8080/onvif/device_service",
        );
        responder.send_to(&good, peer).expect("send valid");
    });

    let loopback_policy = ScopedOnvifDiscoveryPolicy::seal(
        1,
        "svc:onvif-disc",
        vec![Ipv4Cidr::new(Ipv4AddrPure::new(127, 0, 0, 1), 32).unwrap()],
        16,
        8,
        250,
        true,
    )
    .expect("seal loopback policy");
    let auth = EffectAuthority::new("svc:onvif-disc", CAP_ONVIF_DISCOVER, Some(1)).unwrap();
    let cancel = AtomicBool::new(false);

    // Out-of-scope target refused BEFORE opening any socket!
    assert_eq!(
        run_scoped_udp_probe(
            loopback_policy.clone(),
            1,
            &auth,
            Ipv4Addr::LOCALHOST,
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 50), 3702),
            TimestampNs(10),
            ResourcePressure::Nominal,
            &cancel,
        ),
        Err(ScopedDiscoveryError::ProbeTargetOutOfScope)
    );

    let receipt = run_scoped_udp_probe(
        loopback_policy,
        1,
        &auth,
        Ipv4Addr::LOCALHOST,
        responder_addr,
        TimestampNs(100),
        ResourcePressure::Nominal,
        &cancel,
    )
    .expect("live loopback WS-Discovery probe");
    srv.join().expect("responder thread clean");

    assert_eq!(receipt.outcome, DiscoveryOutcomeKind::CandidatesObserved);
    assert_eq!(receipt.candidates.len(), 1);
    assert_eq!(receipt.rejected_spoofed_or_ssrf, 1);
    assert_eq!(
        receipt.candidates[0].canonical_xaddr,
        "http://127.0.0.1:8080/onvif/device_service"
    );
    assert!(!receipt.absence_certifiable);
    assert!(!receipt.grants_effect_authority);
    assert!(receipt.verify().is_ok());

    emit_caplog(
        "fss_043_live_loopback_udp_ws_discovery_probe_end_to_end",
        start.elapsed().as_millis(),
        &format!(
            "{{\"live_udp_admitted\":1,\"live_udp_ssrf_rejected\":1,\"receipt_digest\":\"{}\"}}",
            receipt.receipt_digest
        ),
    );
}
