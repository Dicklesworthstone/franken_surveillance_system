#![forbid(unsafe_code)]
//! FSS-051 (`fss-x4a.11.9`): SHA-256-checksummed ONVIF + RTSP protocol fixture corpus
//! integrity, zero-secret hygiene, and real pure-Rust wire parser conformance verification.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use fss_core::effect::EffectAuthority;
use fss_core::json_input::{Value, parse};
use fss_core::network_zones::{Ipv4AddrPure, Ipv4Cidr};
use fss_core::{ContentDigest, ResourcePressure, TimestampNs};
use fss_reference::discovery::standards::parse_wsd_match;
use fss_reference::onvif::scoped_discovery::{
    CAP_ONVIF_DISCOVER, DiscoveryDatagramDisposition, ScopedOnvifDiscoveryPolicy,
    ScopedOnvifDiscoverySession,
};
use fss_reference::onvif::wire::{
    SoapFaultSubcode, VideoEncoding, parse_capabilities, parse_media2_profiles,
    parse_media2_service, parse_profiles, parse_soap_fault, parse_stream_uri,
    parse_system_date_and_time,
};

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn repo_root() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from)
        .join("../..")
}

type VerifiedFixture = (String, String, Vec<u8>);

fn verify_manifest_entries(
    dir: &Path,
    expected_family: &str,
) -> Result<Vec<VerifiedFixture>, Box<dyn std::error::Error>> {
    let manifest_raw = fs::read_to_string(dir.join("fixture_manifest.json"))?;
    let manifest = parse(&manifest_raw)?;
    let obj = manifest
        .object()
        .ok_or("expected fixture manifest object")?;
    assert_eq!(
        obj.get("family").and_then(Value::text),
        Some(expected_family)
    );
    let fixtures = obj
        .get("fixtures")
        .and_then(Value::array)
        .ok_or("expected fixtures array")?;
    assert!(
        !fixtures.is_empty(),
        "{expected_family}: empty fixture list"
    );

    let mut verified = Vec::new();
    for entry in fixtures {
        let eo = entry.object().ok_or("expected fixture entry object")?;
        let name = eo
            .get("name")
            .and_then(Value::text)
            .ok_or("missing fixture name")?;
        let variant = eo
            .get("variant")
            .and_then(Value::text)
            .ok_or("missing fixture variant")?;
        let expected_sha = eo
            .get("sha256")
            .and_then(Value::text)
            .ok_or("missing fixture SHA-256")?;
        let expected_len = usize::try_from(
            eo.get("byte_len")
                .and_then(Value::integer)
                .ok_or("missing fixture byte_len")?,
        )?;
        let data = fs::read(dir.join(name)).map_err(|e| format!("read {name}: {e}"))?;
        assert_eq!(data.len(), expected_len, "{name}: byte_len mismatch");
        let actual_sha = ContentDigest::sha256(&data)
            .to_text()
            .trim_start_matches("sha256:")
            .to_owned();
        assert_eq!(actual_sha, expected_sha, "{name}: sha256 mismatch");
        if let Ok(text) = std::str::from_utf8(&data) {
            let lower = text.to_ascii_lowercase();
            for pat in [
                "bearer ",
                "authorization:",
                "-----begin ",
                "password=",
                "passwd=",
                "secret=",
                "api_key=",
                "ghp_",
                "xoxb-",
                "akia",
            ] {
                assert!(
                    !lower.contains(pat),
                    "{name} failed redaction hygiene: matched '{pat}'"
                );
            }
            for scheme in ["http://", "https://", "rtsp://", "rtsps://"] {
                let mut rest = lower.as_str();
                while let Some(pos) = rest.find(scheme) {
                    rest = &rest[pos + scheme.len()..];
                    let authority = rest
                        .split(['/', '<', '"', ' ', '\r', '\n'])
                        .next()
                        .unwrap_or("");
                    assert!(
                        !authority.contains('@'),
                        "{name} failed redaction hygiene: credentialed URI authority"
                    );
                }
            }
        }
        verified.push((name.to_owned(), variant.to_owned(), data));
    }
    Ok(verified)
}

#[test]
fn fss_051_rtsp_and_onvif_fixture_corpora_sha256_and_zero_secret_verified()
-> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    let root = repo_root();

    let rtsp_fixtures = verify_manifest_entries(&root.join("tests/fixtures/media/rtsp"), "rtsp")?;
    assert!(
        rtsp_fixtures.len() >= 8,
        "expected >= 8 RTSP fixtures, found {}",
        rtsp_fixtures.len()
    );
    let onvif_fixtures =
        verify_manifest_entries(&root.join("tests/fixtures/media/onvif"), "onvif")?;
    assert_eq!(onvif_fixtures.len(), 9);

    emit_caplog(
        "fss_051_rtsp_and_onvif_fixture_corpora_sha256_and_zero_secret_verified",
        start.elapsed().as_millis(),
        &format!(
            "{{\"rtsp_fixtures_verified\":{},\"onvif_fixtures_verified\":{},\"redaction_hygiene_verified\":true}}",
            rtsp_fixtures.len(),
            onvif_fixtures.len()
        ),
    );
    Ok(())
}

#[test]
fn fss_051_every_onvif_corpus_fixture_parses_through_native_wire_owners() {
    let start = Instant::now();
    let dir = repo_root().join("tests/fixtures/media/onvif");
    let load = |name: &str| fs::read(dir.join(name)).expect(name);

    // 1. Valid WS-Discovery ProbeMatch -> parsed + admitted by ScopedOnvifDiscoverySession!
    let wsd_valid = load("ws_discovery_probe_match_valid.xml");
    let m = parse_wsd_match("192.168.20.11", &wsd_valid).expect("parse valid ProbeMatch");
    assert!(m.is_onvif_camera());

    // 2. Adversarial SSRF metadata ProbeMatch -> rejected by ScopedOnvifDiscoverySession!
    let wsd_ssrf = load("ws_discovery_probe_match_ssrf_metadata.xml");
    let policy = ScopedOnvifDiscoveryPolicy::seal(
        1,
        "svc:corpus",
        vec![Ipv4Cidr::new(Ipv4AddrPure::new(192, 168, 20, 0), 24).unwrap()],
        16,
        8,
        500,
        true,
    )
    .unwrap();
    let auth = EffectAuthority::new("svc:corpus", CAP_ONVIF_DISCOVER, Some(1)).unwrap();
    let mut sess = ScopedOnvifDiscoverySession::start(
        policy,
        1,
        &auth,
        TimestampNs(10),
        ResourcePressure::Nominal,
        false,
    )
    .unwrap();
    assert_eq!(
        sess.ingest_datagram(
            Ipv4AddrPure::new(192, 168, 20, 11),
            &wsd_valid,
            TimestampNs(20),
            ResourcePressure::Nominal,
            false,
        )
        .unwrap(),
        DiscoveryDatagramDisposition::AdmittedCandidate
    );
    assert_eq!(
        sess.ingest_datagram(
            Ipv4AddrPure::new(192, 168, 20, 11),
            &wsd_ssrf,
            TimestampNs(30),
            ResourcePressure::Nominal,
            false,
        )
        .unwrap(),
        DiscoveryDatagramDisposition::RejectedSpoofedOrSsrfXAddr
    );

    // 3. Media1 GetCapabilities, GetProfiles, GetStreamUri
    let caps = parse_capabilities(&load("media1_get_capabilities_response.xml")).unwrap();
    assert_eq!(
        caps.media_xaddr.as_deref(),
        Some("http://192.168.20.11:80/onvif/media_service")
    );
    let m1_profs = parse_profiles(&load("media1_get_profiles_response.xml")).unwrap();
    assert_eq!(m1_profs.len(), 1);
    assert_eq!(
        m1_profs[0].video.as_ref().unwrap().encoding,
        VideoEncoding::H264
    );
    let m1_uri = parse_stream_uri(&load("media1_get_stream_uri_response.xml")).unwrap();
    assert_eq!(m1_uri.uri, "rtsp://192.168.20.11:554/stream1");

    // 4. Media2 GetServices, GetProfiles (HEVC)
    let m2_svc = parse_media2_service(&load("media2_get_services_response.xml"))
        .unwrap()
        .expect("media2 service");
    assert_eq!(m2_svc.xaddr, "http://192.168.20.11:80/onvif/media2_service");
    let m2_profs = parse_media2_profiles(&load("media2_get_profiles_hevc_response.xml")).unwrap();
    assert_eq!(m2_profs.len(), 1);
    assert_eq!(
        m2_profs[0].video.as_ref().unwrap().encoding,
        VideoEncoding::H265
    );

    // 5. Device GetSystemDateAndTime & SOAP Fault
    let utc = parse_system_date_and_time(&load("get_system_date_and_time_response.xml")).unwrap();
    assert_eq!(utc.to_rfc3339(), "2026-08-31T14:30:05Z");
    let fault = parse_soap_fault(&load("soap_fault_not_authorized.xml")).unwrap();
    assert_eq!(fault.subcode, SoapFaultSubcode::NotAuthorized);

    emit_caplog(
        "fss_051_every_onvif_corpus_fixture_parses_through_native_wire_owners",
        start.elapsed().as_millis(),
        "{\"onvif_fixtures_parsed\":9,\"ssrf_fixture_refused\":true,\"soap_fault_classified\":true}",
    );
}
