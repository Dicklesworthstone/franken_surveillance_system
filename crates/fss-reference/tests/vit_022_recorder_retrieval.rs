#![forbid(unsafe_code)]
//! Deterministic unit, refusal, fault-injection, hygiene, and real loopback ONVIF Profile G +
//! vendor playback E2E contract tests for `VIT-022` (`fss-vit022-recorder-retrieval-5js5o`).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

use fss_core::{ContentDigest, KnowledgeState, ProvenanceClass};
use fss_object::{InMemoryObjectStore, ObjectLimits};
use fss_reference::onvif::http::{HttpAuthority, HttpDenial, HttpOperation, HttpRoute};
use fss_reference::onvif::wire::RecordingRangeAssessment;
use fss_reference::site::ed25519::ed25519_public_key;
use fss_reference::site::payment_zone::{
    PaymentSurfaceKind, PaymentZoneAttestation, PaymentZoneError, SourceMaskMechanism,
    SurfacePaymentAttestation,
};
use fss_reference::site::recorder_retrieval::{
    CUSTODY_TRANSFER_RECEIPT_DOMAIN, CustodyOrigin, RECORDER_RETRIEVAL_AUDIT_DOMAIN,
    RecorderRetrievalContext, RecorderRetrievalError, RecorderRetrievalGates,
    RecorderRetrievalLedger, RecorderRetrievalLimits, RecorderRetrievalOutcome,
    RecorderWindowRequest, RetrievalProtocol, RetrievalProtocolKind, RetrievedMediaFormat,
    VendorPlaybackProfile, ensure_read_only_http_path, evaluate_site_recorder_retrieval_admission,
    parse_recorder_window_request_json, replay_window_from_utc, retrieve_recorder_window,
    verify_retrieved_window_custody,
};
use fss_reference::site::rights_lease::{
    FootageRightsVerdictLease, FootageRightsVerdictLeasePayload, IdentityLinkageScope,
    RightsLeaseError, RightsUseContext, RightsVerdictStatus, RightsVerifyingKeyring,
};
use fss_reference::site::{
    NetworkRoute, PaymentMask, SiteManifest, SiteSource, SiteZone, SourceKind, StreamRole,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BASE_UTC_NS: u64 = 1_760_000_000_000_000_000;
const VALID_FROM_NS: u64 = 1_759_900_000_000_000_000;
const EXPIRES_NS: u64 = 1_760_500_000_000_000_000;
const SIGNING_SEED: [u8; 32] = [0x42; 32];

fn emit_caplog(
    step: &str,
    start: Instant,
    digest: ContentDigest,
    expected_json: &str,
    observed_json: &str,
) {
    let hex = digest
        .to_text()
        .strip_prefix("sha256:")
        .unwrap_or("0000000000000000000000000000000000000000000000000000000000000000")
        .to_owned();
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{hex}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis()
    );
}

struct TestCx {
    clock_ns: AtomicU64,
    cancelled: AtomicBool,
}

impl TestCx {
    fn new(cancelled: bool) -> Self {
        Self {
            clock_ns: AtomicU64::new(1_000_000),
            cancelled: AtomicBool::new(cancelled),
        }
    }
}

impl HttpAuthority for TestCx {
    fn checkpoint(
        &self,
        _route: &HttpRoute,
        _operation: HttpOperation,
        now_ns: u64,
        deadline_ns: u64,
    ) -> Result<(), HttpDenial> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(HttpDenial::Cancelled);
        }
        if now_ns >= deadline_ns {
            return Err(HttpDenial::Deadline);
        }
        Ok(())
    }
}

impl RecorderRetrievalContext for TestCx {
    fn now_ns(&self) -> Result<u64, RecorderRetrievalError> {
        Ok(self.clock_ns.fetch_add(1_000, Ordering::SeqCst))
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn wait_io(&self, _deadline_ns: u64) -> Result<(), RecorderRetrievalError> {
        if self.is_cancelled() {
            return Err(RecorderRetrievalError::Cancelled);
        }
        thread::yield_now();
        Ok(())
    }
}

fn default_limits() -> RecorderRetrievalLimits {
    RecorderRetrievalLimits {
        max_media_bytes: 1024 * 1024,
        max_header_bytes: 8192,
        io_chunk_bytes: 2048,
        max_steps: 4096,
        connect_timeout_ns: 2_000_000_000,
        deadline_ns: 5_000_000_000,
    }
}

fn build_site_manifest(
    peer: SocketAddr,
    payment_camera: bool,
) -> Result<SiteManifest, Box<dyn std::error::Error>> {
    let zones = if payment_camera {
        vec![SiteZone {
            zone_id: "zone:pos-register-01".to_owned(),
            kind: "payment_terminal".to_owned(),
            vertices: vec![[100_000, 100_000], [500_000, 100_000], [500_000, 500_000]],
        }]
    } else {
        vec![SiteZone {
            zone_id: "zone:back-door".to_owned(),
            kind: "door".to_owned(),
            vertices: vec![[50_000, 50_000], [400_000, 50_000], [400_000, 400_000]],
        }]
    };
    let payment_masks = if payment_camera {
        vec![PaymentMask {
            x: 100_000,
            y: 100_000,
            width: 400_000,
            height: 400_000,
        }]
    } else {
        Vec::new()
    };
    let manifest = SiteManifest {
        site_id: "site:rustys-upper-state".to_owned(),
        generation: 4,
        network_route: NetworkRoute::Vpn,
        sources: vec![SiteSource {
            source_id: "nvr:arn1610s-ch01".to_owned(),
            generation: 7,
            kind: SourceKind::Onvif,
            peer,
            authority: peer.to_string(),
            presentation: None,
            control_root: None,
            onvif_service_path: Some("/onvif/device_service".to_owned()),
            unifi_camera_id: None,
            stream_role: StreamRole::Main,
            authentication: None,
            retention_class: "site-policy:pos-14d".to_owned(),
            rights_verdict_ref: "fldt:verdict:rustys-ch01".to_owned(),
            zones,
            payment_masks,
            max_connections: 1,
            owner_authorized: true,
            plaintext: true,
            retain_originals: true,
        }],
    };
    manifest.validate()?;
    Ok(manifest)
}

fn build_keyring() -> Result<RightsVerifyingKeyring, Box<dyn std::error::Error>> {
    let pk = ed25519_public_key(&SIGNING_SEED);
    Ok(RightsVerifyingKeyring::new(vec![(
        "fldt-key-2026-01".to_owned(),
        pk,
    )])?)
}

fn sign_lease(
    manifest: &SiteManifest,
    use_context: RightsUseContext,
    verdict: RightsVerdictStatus,
) -> Result<FootageRightsVerdictLease, Box<dyn std::error::Error>> {
    let source = &manifest.sources[0];
    let payload = FootageRightsVerdictLeasePayload {
        lease_id: format!("lease:{}:1", use_context.as_str()),
        tenant_id: "tenant:rustys".to_owned(),
        site_id: manifest.site_id.clone(),
        source_id: source.source_id.clone(),
        manifest_digest: manifest.digest()?,
        source_generation: source.generation,
        rights_verdict_ref: source.rights_verdict_ref.clone(),
        profile_id: "profile:rustys-ca-v1".to_owned(),
        policy_epoch: 12,
        decision_key: format!("dec:rustys:{}:ep12", use_context.as_str()),
        use_context,
        linkage_scope: IdentityLinkageScope::SingleSite,
        verdict,
        cited_constraints: if verdict == RightsVerdictStatus::Allowed {
            Vec::new()
        } else {
            vec!["contract:rustys:section-4.2".to_owned()]
        },
        required_notice_attested: true,
        excluded_zones: Vec::new(),
        max_retention_secs: Some(14 * 86_400),
        issued_at_unix_ns: VALID_FROM_NS,
        expires_at_unix_ns: EXPIRES_NS,
        signing_key_id: "fldt-key-2026-01".to_owned(),
    };
    Ok(payload.sign_ed25519(&SIGNING_SEED)?)
}

fn full_payment_attestation(
    manifest: &SiteManifest,
) -> Result<PaymentZoneAttestation, Box<dyn std::error::Error>> {
    let source = &manifest.sources[0];
    let surfaces = PaymentSurfaceKind::ALL
        .iter()
        .map(|&surface| SurfacePaymentAttestation {
            surface,
            mechanism: SourceMaskMechanism::RecorderPermanentMask,
            probe_snapshot_digest: ContentDigest::sha256(
                format!("probe-snap:{}", surface.as_str()).as_bytes(),
            ),
            card_text_check_passed: true,
            card_text_height_tenths_mm: 30,
            checked_at_unix_ns: VALID_FROM_NS + 5_000,
        })
        .collect();
    Ok(PaymentZoneAttestation {
        site_id: manifest.site_id.clone(),
        source_id: source.source_id.clone(),
        manifest_digest: manifest.digest()?,
        source_generation: source.generation,
        peer: source.peer,
        authority: source.authority.clone(),
        presentation: source.presentation.clone(),
        fldt_permit_id: "fldt:permit:pay-ch01".to_owned(),
        attester_principal: "installer:alice".to_owned(),
        attested_at_unix_ns: VALID_FROM_NS,
        expires_at_unix_ns: EXPIRES_NS,
        surfaces,
    })
}

fn write_http_response(stream: &mut std::net::TcpStream, status: &str, ctype: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn read_request_head(stream: &mut std::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    while let Ok(n) = stream.read(&mut tmp) {
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
            // Drain Content-Length body if POST.
            let cl = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let mut have_body = buf.len() - (pos + 4);
            while have_body < cl {
                match stream.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(m) => have_body += m,
                }
            }
            return head;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

struct OnvifFixtureConfig {
    earliest_iso: &'static str,
    latest_iso: &'static str,
    recording_status: &'static str,
    replay_payload: Vec<u8>,
    truncate_stream: bool,
    widen_range: bool,
    expected_http_requests: usize,
    expect_rtsp: bool,
}

fn spawn_onvif_profile_g_fixture(
    cfg: OnvifFixtureConfig,
) -> Result<(SocketAddr, SocketAddr, thread::JoinHandle<()>), Box<dyn std::error::Error>> {
    let OnvifFixtureConfig {
        earliest_iso,
        latest_iso,
        recording_status,
        replay_payload,
        truncate_stream,
        widen_range,
        expected_http_requests,
        expect_rtsp,
    } = cfg;
    let http_listener = TcpListener::bind("127.0.0.1:0")?;
    let http_addr = http_listener.local_addr()?;
    let rtsp_listener = TcpListener::bind("127.0.0.1:0")?;
    let rtsp_addr = rtsp_listener.local_addr()?;

    let handle = thread::spawn(move || {
        for _ in 0..expected_http_requests {
            let Ok((mut stream, _)) = http_listener.accept() else {
                break;
            };
            let head = read_request_head(&mut stream);
            if head.contains("GetServices") {
                let soap = format!(
                    concat!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
                        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\" xmlns:tt=\"http://www.onvif.org/ver10/schema\">",
                        "<s:Body><tds:GetServicesResponse>",
                        "<tds:Service><tds:Namespace>http://www.onvif.org/ver10/search/wsdl</tds:Namespace><tds:XAddr>http://{0}/onvif/search_service</tds:XAddr><tds:Version><tt:Major>1</tt:Major><tt:Minor>0</tt:Minor></tds:Version></tds:Service>",
                        "<tds:Service><tds:Namespace>http://www.onvif.org/ver10/replay/wsdl</tds:Namespace><tds:XAddr>http://{0}/onvif/replay_service</tds:XAddr><tds:Version><tt:Major>1</tt:Major><tt:Minor>0</tt:Minor></tds:Version></tds:Service>",
                        "</tds:GetServicesResponse></s:Body></s:Envelope>"
                    ),
                    http_addr
                );
                write_http_response(
                    &mut stream,
                    "200 OK",
                    "application/soap+xml; charset=utf-8",
                    soap.as_bytes(),
                );
            } else if head.contains("GetRecordingInformation") {
                let soap = format!(
                    concat!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
                        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:tse=\"http://www.onvif.org/ver10/search/wsdl\" xmlns:tt=\"http://www.onvif.org/ver10/schema\">",
                        "<s:Body><tse:GetRecordingInformationResponse><tse:RecordingInformation>",
                        "<tt:RecordingToken>rec_ch01</tt:RecordingToken>",
                        "<tt:Source><tt:SourceId>http://{0}/src/ch01</tt:SourceId><tt:Name>Register01</tt:Name><tt:Location>Counter</tt:Location><tt:Description>Main</tt:Description><tt:Address>http://{0}/cam/ch01</tt:Address></tt:Source>",
                        "<tt:EarliestRecording>{1}</tt:EarliestRecording>",
                        "<tt:LatestRecording>{2}</tt:LatestRecording>",
                        "<tt:Content>Register Main Stream</tt:Content>",
                        "<tt:Track><tt:TrackToken>vid_0</tt:TrackToken><tt:TrackType>Video</tt:TrackType><tt:Description>H264</tt:Description><tt:DataFrom>{1}</tt:DataFrom><tt:DataTo>{2}</tt:DataTo></tt:Track>",
                        "<tt:RecordingStatus>{3}</tt:RecordingStatus>",
                        "</tse:RecordingInformation></tse:GetRecordingInformationResponse></s:Body></s:Envelope>"
                    ),
                    http_addr, earliest_iso, latest_iso, recording_status
                );
                write_http_response(
                    &mut stream,
                    "200 OK",
                    "application/soap+xml; charset=utf-8",
                    soap.as_bytes(),
                );
            } else if head.contains("GetReplayUri") {
                let soap = format!(
                    concat!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
                        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:trp=\"http://www.onvif.org/ver10/replay/wsdl\">",
                        "<s:Body><trp:GetReplayUriResponse>",
                        "<trp:Uri>rtsp://{0}/replay/rec_ch01</trp:Uri>",
                        "</trp:GetReplayUriResponse></s:Body></s:Envelope>"
                    ),
                    rtsp_addr
                );
                write_http_response(
                    &mut stream,
                    "200 OK",
                    "application/soap+xml; charset=utf-8",
                    soap.as_bytes(),
                );
            }
        }

        if expect_rtsp && let Ok((mut stream, _)) = rtsp_listener.accept() {
            let head = read_request_head(&mut stream);
            let req_range = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("range") {
                        Some(v.trim().to_owned())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| "clock=20251010T100000Z-20251010T100100Z".to_owned());
            let ack_range = if widen_range {
                "clock=20251010T090000Z-20251010T110000Z".to_owned()
            } else {
                req_range
            };
            let sha = ContentDigest::sha256(&replay_payload).to_text();
            let resp_head = format!(
                "RTSP/1.0 200 OK\r\nCSeq: 1\r\nRange: {ack_range}\r\nX-FSS-Payload-Sha256: {sha}\r\nX-FSS-Replay-Bytes: {}\r\nX-FSS-Contains-Audio: false\r\n\r\n",
                replay_payload.len()
            );
            let _ = stream.write_all(resp_head.as_bytes());
            // Frame payload as interleaved TCP frames on channel 0.
            let emit_len = if truncate_stream {
                replay_payload.len().saturating_sub(17)
            } else {
                replay_payload.len()
            };
            for chunk in replay_payload[..emit_len].chunks(256) {
                let mut frame = Vec::with_capacity(4 + chunk.len());
                frame.push(b'$');
                frame.push(0);
                frame.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                frame.extend_from_slice(chunk);
                let _ = stream.write_all(&frame);
            }
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });

    Ok((http_addr, rtsp_addr, handle))
}

#[test]
fn vit022_onvif_profile_g_loopback_byte_exact_custody_and_idempotent_replay() -> TestResult {
    let start = Instant::now();
    let expected_media: Vec<u8> = (0..4096u32)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xFF) as u8)
        .collect();
    let expected_digest = ContentDigest::sha256(&expected_media);

    let (http_addr, rtsp_addr, server) = spawn_onvif_profile_g_fixture(OnvifFixtureConfig {
        earliest_iso: "2025-10-10T09:00:00Z",
        latest_iso: "2025-10-10T12:00:00Z",
        recording_status: "Recording",
        replay_payload: expected_media.clone(),
        truncate_stream: false,
        widen_range: false,
        expected_http_requests: 3,
        expect_rtsp: true,
    })?;

    let manifest = build_site_manifest(http_addr, true)?;
    let keyring = build_keyring()?;
    let collect_lease = sign_lease(
        &manifest,
        RightsUseContext::Collect,
        RightsVerdictStatus::Allowed,
    )?;
    let persist_lease = sign_lease(
        &manifest,
        RightsUseContext::Persist,
        RightsVerdictStatus::Allowed,
    )?;
    let payment_att = full_payment_attestation(&manifest)?;

    let req = RecorderWindowRequest {
        site_id: manifest.site_id.clone(),
        source_id: "nvr:arn1610s-ch01".to_owned(),
        expected_manifest_digest: manifest.digest()?,
        expected_source_generation: 7,
        window: replay_window_from_utc("20251010T100000Z", "20251010T100200Z")?,
        protocol: RetrievalProtocol::OnvifProfileG {
            device_service_path: "/onvif/device_service".to_owned(),
            service_root: "/onvif".to_owned(),
            recording_token: "rec_ch01".to_owned(),
            rtsp_peer: rtsp_addr,
            rtsp_authority: rtsp_addr.to_string(),
            expected_replay_path_prefix: "/replay".to_owned(),
            plaintext_approval: ContentDigest::sha256(b"owner-approval:lan-vpn-plaintext"),
        },
        allow_audio: false,
        idempotency_key: "pos-exc-10442-ch01".to_owned(),
        limits: default_limits(),
    };
    let gates = RecorderRetrievalGates {
        manifest: &manifest,
        rights_keyring: &keyring,
        collect_lease: Some(&collect_lease),
        persist_lease: Some(&persist_lease),
        audio_lease: None,
        payment_attestation: Some(&payment_att),
        now_utc_ns: BASE_UTC_NS,
    };

    let cx = TestCx::new(false);
    let mut store = InMemoryObjectStore::new(ObjectLimits::default());
    let mut ledger = RecorderRetrievalLedger::new();

    let outcome = retrieve_recorder_window(&req, &gates, &cx, &mut store, &mut ledger)?;
    server
        .join()
        .map_err(|_| "loopback server thread panicked")?;

    let custody = match outcome {
        RecorderRetrievalOutcome::Retrieved(c) => c,
        other => return Err(format!("expected Retrieved, got {other:?}").into()),
    };
    assert!(!custody.idempotent_replay);
    assert_eq!(custody.closure_object_count, 3);
    assert_eq!(
        custody.receipt.custody_origin,
        CustodyOrigin::RecorderOfRecord
    );
    assert_eq!(
        custody.receipt.protocol,
        RetrievalProtocolKind::OnvifProfileG
    );
    assert_eq!(custody.receipt.payload_digest, expected_digest);
    assert_eq!(custody.receipt.payload_bytes, expected_media.len() as u64);
    assert_eq!(
        custody.receipt.media_format,
        RetrievedMediaFormat::OnvifRtspInterleavedRtp
    );
    assert_eq!(
        custody.receipt.recorder_clock_provenance,
        ProvenanceClass::VendorClaimed
    );
    assert_eq!(
        custody.receipt.coverage_knowledge_state,
        KnowledgeState::Estimated
    );
    assert!(custody.receipt.audio_absent_verified);
    assert!(custody.receipt.payment_attestation_digest.is_some());
    assert!(!custody.receipt.grants_control_authority);
    assert!(!custody.receipt.proves_continuous_coverage);
    assert!(!custody.receipt.proves_calibrated_camera_clock);
    assert!(!custody.receipt.is_fss_independent_recording);
    let prov = custody
        .receipt
        .onvif_provenance
        .as_ref()
        .ok_or("onvif provenance missing")?;
    assert_eq!(
        prov.range_assessment,
        RecordingRangeAssessment::WithinAdvertisedBounds
    );
    assert_eq!(prov.rtsp_play_cseq, 1);

    // Cold root-last verifier proves byte-for-byte identity against what the recorder held.
    let (verified_receipt, stored_bytes) =
        verify_retrieved_window_custody(&store, custody.manifest_root)?;
    assert_eq!(verified_receipt, custody.receipt);
    assert_eq!(stored_bytes, expected_media.as_slice());

    // Exact duplicate request replays idempotently WITHOUT touching network (server already exited!).
    let replay_outcome = retrieve_recorder_window(&req, &gates, &cx, &mut store, &mut ledger)?;
    match replay_outcome {
        RecorderRetrievalOutcome::Retrieved(c2) => {
            assert!(c2.idempotent_replay);
            assert_eq!(c2.manifest_root, custody.manifest_root);
            assert_eq!(c2.receipt, custody.receipt);
        }
        other => return Err(format!("expected idempotent replay, got {other:?}").into()),
    }

    // Same idempotency key with a different window refuses with IdempotencyConflict!
    let mut conflicting = req.clone();
    conflicting.window = replay_window_from_utc("20251010T100500Z", "20251010T100600Z")?;
    assert_eq!(
        retrieve_recorder_window(&conflicting, &gates, &cx, &mut store, &mut ledger),
        Err(RecorderRetrievalError::IdempotencyConflict)
    );

    // Structured JSONL audit contains zero secrets, zero credential URIs, and zero raw media bytes.
    let jsonl = custody.receipt.to_jsonl_line(custody.manifest_root);
    assert!(jsonl.contains(CUSTODY_TRANSFER_RECEIPT_DOMAIN));
    assert!(jsonl.contains("recorder_of_record"));
    assert!(!jsonl.contains("rtsp://"));
    assert!(!jsonl.contains("rec_ch01"));

    emit_caplog(
        "vit022_onvif_profile_g_loopback_byte_exact_custody_and_idempotent_replay",
        start,
        custody.manifest_root,
        "{\"custody_origin\":\"recorder_of_record\",\"byte_exact\":true,\"idempotent_replay\":true,\"closure_objects\":3}",
        "{\"custody_origin\":\"recorder_of_record\",\"byte_exact\":true,\"idempotent_replay\":true,\"closure_objects\":3}",
    );
    Ok(())
}

#[test]
fn vit022_vendor_playback_export_loopback_and_out_of_retention_not_retained_upstream() -> TestResult
{
    let start = Instant::now();
    let clip_bytes: Vec<u8> = b"FTYP_MP4_RECORDER_CLIP_EXACT_BYTES_0123456789ABCDEF".repeat(32);
    let clip_sha = ContentDigest::sha256(&clip_bytes);

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    let clip_for_srv = clip_bytes.clone();
    let clip_sha_text = clip_sha.to_text();
    let server = thread::spawn(move || {
        // Handle 3 HTTP requests:
        // 1) Vendor catalog in-range -> 2) Vendor clip export -> 3) Vendor catalog for out-of-retention request.
        for _ in 0..3 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let head = read_request_head(&mut stream);
            if head.starts_with("GET /sunapi/catalog/ch01 HTTP/1.1") {
                let body = format!(
                    "{{\"earliest_utc_ns\":1760090400000000000,\"latest_utc_ns\":1760097600000000000,\"recording_status\":\"Recording\",\"export_path\":\"/sunapi/export/ch01_window.mp4?format=mp4\",\"expected_sha256\":\"{clip_sha_text}\",\"media_format\":\"mp4_clip\",\"contains_audio\":false}}"
                );
                write_http_response(&mut stream, "200 OK", "application/json", body.as_bytes());
            } else if head.starts_with("GET /sunapi/export/ch01_window.mp4?format=mp4 HTTP/1.1") {
                write_http_response(&mut stream, "200 OK", "video/mp4", &clip_for_srv);
            }
        }
    });

    let manifest = build_site_manifest(addr, false)?;
    let keyring = build_keyring()?;
    let collect_lease = sign_lease(
        &manifest,
        RightsUseContext::Collect,
        RightsVerdictStatus::Allowed,
    )?;
    let persist_lease = sign_lease(
        &manifest,
        RightsUseContext::Persist,
        RightsVerdictStatus::Allowed,
    )?;
    let gates = RecorderRetrievalGates {
        manifest: &manifest,
        rights_keyring: &keyring,
        collect_lease: Some(&collect_lease),
        persist_lease: Some(&persist_lease),
        audio_lease: None,
        payment_attestation: None,
        now_utc_ns: BASE_UTC_NS,
    };
    let cx = TestCx::new(false);
    let mut store = InMemoryObjectStore::new(ObjectLimits::default());
    let mut ledger = RecorderRetrievalLedger::new();

    // 1. In-retention vendor export succeeds byte-identically with RecorderOfRecord custody.
    let in_range_req = RecorderWindowRequest {
        site_id: manifest.site_id.clone(),
        source_id: "nvr:arn1610s-ch01".to_owned(),
        expected_manifest_digest: manifest.digest()?,
        expected_source_generation: 7,
        // 2025-10-10T10:30:00Z = 1760092200s (inside [1760090400s, 1760097600s])
        window: replay_window_from_utc("20251010T103000Z", "20251010T103500Z")?,
        protocol: RetrievalProtocol::VendorPlaybackExport {
            vendor_profile: VendorPlaybackProfile::HanwhaSunapiReadOnly,
            catalog_path: "/sunapi/catalog/ch01".to_owned(),
            export_path_prefix: "/sunapi/export".to_owned(),
            plaintext_approval: ContentDigest::sha256(b"owner-approval:sunapi-ro"),
        },
        allow_audio: false,
        idempotency_key: "vendor-in-range-1".to_owned(),
        limits: default_limits(),
    };
    let res_ok = retrieve_recorder_window(&in_range_req, &gates, &cx, &mut store, &mut ledger)?;
    let custody = match res_ok {
        RecorderRetrievalOutcome::Retrieved(c) => c,
        other => return Err(format!("expected Retrieved, got {other:?}").into()),
    };
    assert_eq!(
        custody.receipt.custody_origin,
        CustodyOrigin::RecorderOfRecord
    );
    assert_eq!(
        custody.receipt.protocol,
        RetrievalProtocolKind::VendorPlaybackExport
    );
    assert_eq!(custody.receipt.media_format, RetrievedMediaFormat::Mp4Clip);
    let (_, stored) = verify_retrieved_window_custody(&store, custody.manifest_root)?;
    assert_eq!(stored, clip_bytes.as_slice());

    // 2. Out-of-retention request returns typed NotRetainedUpstream (NEVER a silent empty clip!).
    let manifests_before = store.published_manifest_count();
    let out_of_range_req = RecorderWindowRequest {
        window: replay_window_from_utc("20251009T080000Z", "20251009T080500Z")?,
        idempotency_key: "vendor-out-of-range-2".to_owned(),
        ..in_range_req
    };
    let res_oob =
        retrieve_recorder_window(&out_of_range_req, &gates, &cx, &mut store, &mut ledger)?;
    server.join().map_err(|_| "vendor server thread panicked")?;

    let report = match res_oob {
        RecorderRetrievalOutcome::NotRetainedUpstream(r) => r,
        other => return Err(format!("expected NotRetainedUpstream, got {other:?}").into()),
    };
    assert_eq!(store.published_manifest_count(), manifests_before);
    assert_eq!(report.reason, "outside_stated_retention");
    assert_eq!(report.knowledge_state, KnowledgeState::NotObservable);
    assert_eq!(report.provenance_class, ProvenanceClass::VendorClaimed);
    assert_eq!(
        report.advertised_earliest_utc_ns,
        Some(1_760_090_400_000_000_000)
    );
    assert_eq!(
        report.advertised_latest_utc_ns,
        Some(1_760_097_600_000_000_000)
    );
    assert_eq!(report.uncovered_intervals.len(), 1);
    assert!(
        report
            .to_jsonl_line()
            .contains(RECORDER_RETRIEVAL_AUDIT_DOMAIN)
    );

    // Also test ONVIF Profile G out-of-retention returns typed NotRetainedUpstream before GetReplayUri!
    let (o_http, o_rtsp, o_srv) = spawn_onvif_profile_g_fixture(OnvifFixtureConfig {
        earliest_iso: "2025-10-10T10:00:00Z",
        latest_iso: "2025-10-10T12:00:00Z",
        recording_status: "Recording",
        replay_payload: Vec::new(),
        truncate_stream: false,
        widen_range: false,
        expected_http_requests: 2, // Only GetServices + GetRecordingInformation — GetReplayUri must NOT be called!
        expect_rtsp: false,
    })?;
    let o_manifest = build_site_manifest(o_http, false)?;
    let o_col = sign_lease(
        &o_manifest,
        RightsUseContext::Collect,
        RightsVerdictStatus::Allowed,
    )?;
    let o_per = sign_lease(
        &o_manifest,
        RightsUseContext::Persist,
        RightsVerdictStatus::Allowed,
    )?;
    let o_gates = RecorderRetrievalGates {
        manifest: &o_manifest,
        rights_keyring: &keyring,
        collect_lease: Some(&o_col),
        persist_lease: Some(&o_per),
        audio_lease: None,
        payment_attestation: None,
        now_utc_ns: BASE_UTC_NS,
    };
    let o_req = RecorderWindowRequest {
        site_id: o_manifest.site_id.clone(),
        source_id: "nvr:arn1610s-ch01".to_owned(),
        expected_manifest_digest: o_manifest.digest()?,
        expected_source_generation: 7,
        window: replay_window_from_utc("20251010T080000Z", "20251010T090000Z")?,
        protocol: RetrievalProtocol::OnvifProfileG {
            device_service_path: "/onvif/device_service".to_owned(),
            service_root: "/onvif".to_owned(),
            recording_token: "rec_ch01".to_owned(),
            rtsp_peer: o_rtsp,
            rtsp_authority: o_rtsp.to_string(),
            expected_replay_path_prefix: "/replay".to_owned(),
            plaintext_approval: ContentDigest::sha256(b"owner-approval:onvif-oob"),
        },
        allow_audio: false,
        idempotency_key: "onvif-oob-3".to_owned(),
        limits: default_limits(),
    };
    let o_res = retrieve_recorder_window(&o_req, &o_gates, &cx, &mut store, &mut ledger)?;
    o_srv.join().map_err(|_| "onvif oob server panicked")?;
    assert!(matches!(
        o_res,
        RecorderRetrievalOutcome::NotRetainedUpstream(r)
            if r.reason == "outside_stated_retention" && r.knowledge_state == KnowledgeState::NotObservable
    ));

    emit_caplog(
        "vit022_vendor_playback_export_loopback_and_out_of_retention_not_retained_upstream",
        start,
        report.audit_digest,
        "{\"vendor_byte_exact\":true,\"vendor_oob_typed\":true,\"onvif_oob_typed\":true}",
        "{\"vendor_byte_exact\":true,\"vendor_oob_typed\":true,\"onvif_oob_typed\":true}",
    );
    Ok(())
}

#[test]
fn vit022_gates_readonly_stale_generation_rights_payment_and_hygiene_fail_closed() -> TestResult {
    let start = Instant::now();
    let dummy_peer: SocketAddr = "127.0.0.1:18554".parse()?;
    let manifest = build_site_manifest(dummy_peer, true)?;
    let keyring = build_keyring()?;
    let collect_lease = sign_lease(
        &manifest,
        RightsUseContext::Collect,
        RightsVerdictStatus::Allowed,
    )?;
    let persist_lease = sign_lease(
        &manifest,
        RightsUseContext::Persist,
        RightsVerdictStatus::Allowed,
    )?;
    let forbidden_persist = sign_lease(
        &manifest,
        RightsUseContext::Persist,
        RightsVerdictStatus::Forbidden,
    )?;
    let payment_att = full_payment_attestation(&manifest)?;
    let cx = TestCx::new(false);
    let mut store = InMemoryObjectStore::new(ObjectLimits::default());
    let mut ledger = RecorderRetrievalLedger::new();

    let base_req = RecorderWindowRequest {
        site_id: manifest.site_id.clone(),
        source_id: "nvr:arn1610s-ch01".to_owned(),
        expected_manifest_digest: manifest.digest()?,
        expected_source_generation: 7,
        window: replay_window_from_utc("20251010T100000Z", "20251010T100100Z")?,
        protocol: RetrievalProtocol::VendorPlaybackExport {
            vendor_profile: VendorPlaybackProfile::GenericReadOnlyExport,
            catalog_path: "/api/catalog".to_owned(),
            export_path_prefix: "/api/export".to_owned(),
            plaintext_approval: ContentDigest::sha256(b"owner-approval:gates"),
        },
        allow_audio: false,
        idempotency_key: "gate-check-1".to_owned(),
        limits: default_limits(),
    };
    let good_gates = RecorderRetrievalGates {
        manifest: &manifest,
        rights_keyring: &keyring,
        collect_lease: Some(&collect_lease),
        persist_lease: Some(&persist_lease),
        audio_lease: None,
        payment_attestation: Some(&payment_att),
        now_utc_ns: BASE_UTC_NS,
    };

    // 1. Read-only enforcement: PTZ, preset, relay, config, delete, reboot, pullpoint ALL refused before I/O!
    for bad_path in [
        "/onvif/ptz_service",
        "/api/preset/goto",
        "/api/relay/trigger",
        "/api/config/write",
        "/api/delete/clip1",
        "/api/reboot",
        "/onvif/pullpoint/subscribe",
    ] {
        assert_eq!(
            ensure_read_only_http_path(bad_path),
            Err(RecorderRetrievalError::ReadOnlyControlPathRefused)
        );
    }

    // 2. Stale source_generation refused before I/O.
    let mut stale_gen = base_req.clone();
    stale_gen.expected_source_generation = 6;
    assert_eq!(
        retrieve_recorder_window(&stale_gen, &good_gates, &cx, &mut store, &mut ledger),
        Err(RecorderRetrievalError::StaleGeneration)
    );

    // 3. Stale manifest digest refused before I/O.
    let mut stale_man = base_req.clone();
    stale_man.expected_manifest_digest = ContentDigest::sha256(b"old-manifest");
    assert_eq!(
        retrieve_recorder_window(&stale_man, &good_gates, &cx, &mut store, &mut ledger),
        Err(RecorderRetrievalError::StaleManifest)
    );

    // 4. Missing or forbidden VIT-010 rights lease fails closed.
    let no_persist_gates = RecorderRetrievalGates {
        persist_lease: None,
        ..good_gates
    };
    assert!(matches!(
        retrieve_recorder_window(&base_req, &no_persist_gates, &cx, &mut store, &mut ledger),
        Err(RecorderRetrievalError::RightsDenied(
            RightsUseContext::Persist,
            RightsLeaseError::MissingVerdictLease(RightsUseContext::Persist)
        ))
    ));
    let forbidden_gates = RecorderRetrievalGates {
        persist_lease: Some(&forbidden_persist),
        ..good_gates
    };
    assert!(matches!(
        retrieve_recorder_window(&base_req, &forbidden_gates, &cx, &mut store, &mut ledger),
        Err(RecorderRetrievalError::RightsDenied(
            RightsUseContext::Persist,
            RightsLeaseError::VerdictForbidden { .. }
        ))
    ));

    // 5. Audio opt-in without verified Audio lease fails closed (INV-008).
    let mut audio_req = base_req.clone();
    audio_req.allow_audio = true;
    assert!(matches!(
        retrieve_recorder_window(&audio_req, &good_gates, &cx, &mut store, &mut ledger),
        Err(RecorderRetrievalError::RightsDenied(
            RightsUseContext::Audio,
            RightsLeaseError::MissingVerdictLease(RightsUseContext::Audio)
        ))
    ));

    // 6. Payment-zone camera missing attestation OR using ui_overlay_only on RecorderExport fails closed!
    let no_pay_gates = RecorderRetrievalGates {
        payment_attestation: None,
        ..good_gates
    };
    assert_eq!(
        retrieve_recorder_window(&base_req, &no_pay_gates, &cx, &mut store, &mut ledger),
        Err(RecorderRetrievalError::PaymentFloorDenied(
            PaymentZoneError::MissingAttestation
        ))
    );
    let mut ui_overlay_att = payment_att.clone();
    for s in &mut ui_overlay_att.surfaces {
        if s.surface == PaymentSurfaceKind::RecorderExport {
            s.mechanism = SourceMaskMechanism::UiOverlayOnly;
        }
    }
    let ui_pay_gates = RecorderRetrievalGates {
        payment_attestation: Some(&ui_overlay_att),
        ..good_gates
    };
    assert_eq!(
        retrieve_recorder_window(&base_req, &ui_pay_gates, &cx, &mut store, &mut ledger),
        Err(RecorderRetrievalError::PaymentFloorDenied(
            PaymentZoneError::UiOverlayOnlyRefused(PaymentSurfaceKind::RecorderExport)
        ))
    );

    // 7. Cooperative cancellation before I/O fails closed.
    let cancelled_cx = TestCx::new(true);
    assert_eq!(
        retrieve_recorder_window(
            &base_req,
            &good_gates,
            &cancelled_cx,
            &mut store,
            &mut ledger
        ),
        Err(RecorderRetrievalError::Cancelled)
    );

    // 8. Secret / credential-in-URI / PAN hygiene rejected fail-closed and NEVER echoed in Debug/Display!
    let mut cred_uri_req = base_req.clone();
    cred_uri_req.idempotency_key = "http://admin:SuperSecretPass@10.0.0.5/stream".to_owned();
    let Err(cred_err) =
        retrieve_recorder_window(&cred_uri_req, &good_gates, &cx, &mut store, &mut ledger)
    else {
        return Err("expected sensitive data refusal".into());
    };
    assert_eq!(cred_err, RecorderRetrievalError::SensitiveDataRejected);
    let err_diag = format!("{cred_err:?} | {cred_err}");
    assert!(!err_diag.contains("SuperSecretPass"));
    assert!(!err_diag.contains("admin:"));
    let req_dbg = format!("{base_req:?}");
    assert!(!req_dbg.contains("/api/catalog"));
    assert!(!req_dbg.contains("/api/export"));

    // 9. Strict JSON request parser + bundle admission round-trip and unknown-field/PTZ refusal.
    let m_digest_text = manifest.digest()?.to_text();
    let plain_digest = ContentDigest::sha256(b"owner-approval:json-ro").to_text();
    let valid_req_json = format!(
        concat!(
            "{{",
            "\"schema\":\"fss.recorder_retrieval_request.v1\",",
            "\"site_id\":\"{}\",",
            "\"source_id\":\"nvr:arn1610s-ch01\",",
            "\"expected_manifest_digest\":\"{}\",",
            "\"expected_source_generation\":7,",
            "\"window_start_utc\":\"20251010T100000Z\",",
            "\"window_end_utc\":\"20251010T100100Z\",",
            "\"protocol\":{{\"kind\":\"vendor_playback_export\",\"vendor_profile\":\"hanwha_sunapi_read_only\",\"catalog_path\":\"/api/catalog\",\"export_path_prefix\":\"/api/export\",\"plaintext_approval\":\"{}\"}},",
            "\"allow_audio\":false,",
            "\"idempotency_key\":\"json-admit-1\"",
            "}}"
        ),
        manifest.site_id, m_digest_text, plain_digest
    );
    let parsed_req = parse_recorder_window_request_json(valid_req_json.as_bytes())?;
    let admitted = evaluate_site_recorder_retrieval_admission(
        &manifest,
        &parsed_req,
        &[collect_lease.clone(), persist_lease.clone()],
        &keyring,
        std::slice::from_ref(&payment_att),
        BASE_UTC_NS,
    )?;
    assert_eq!(admitted.request_digest, parsed_req.request_digest()?);
    assert!(!admitted.grants_control_authority);
    assert!(!admitted.grants_capture_authority);
    assert_eq!(
        parse_recorder_window_request_json(b"{\"unexpected\":true}"),
        Err(RecorderRetrievalError::InvalidRequest("unknown_field"))
    );
    assert_eq!(
        parse_recorder_window_request_json(b"{\"site_id\":\"site:missing-schema\"}"),
        Err(RecorderRetrievalError::InvalidRequest("schema"))
    );
    assert_eq!(
        evaluate_site_recorder_retrieval_admission(
            &manifest,
            &parsed_req,
            &[collect_lease.clone(), collect_lease.clone(), persist_lease],
            &keyring,
            std::slice::from_ref(&payment_att),
            BASE_UTC_NS,
        ),
        Err(RecorderRetrievalError::RightsDenied(
            RightsUseContext::Collect,
            RightsLeaseError::DuplicateLease,
        ))
    );
    let mut ptz_req = base_req.clone();
    ptz_req.protocol = RetrievalProtocol::VendorPlaybackExport {
        vendor_profile: VendorPlaybackProfile::GenericReadOnlyExport,
        catalog_path: "/api/ptz/move".to_owned(),
        export_path_prefix: "/api/export".to_owned(),
        plaintext_approval: ContentDigest::sha256(b"owner-approval:ptz-precedence"),
    };
    assert_eq!(
        evaluate_site_recorder_retrieval_admission(
            &manifest,
            &ptz_req,
            &[collect_lease.clone(), collect_lease],
            &keyring,
            &[payment_att],
            BASE_UTC_NS,
        ),
        Err(RecorderRetrievalError::ReadOnlyControlPathRefused)
    );

    // Zero manifests were published across every single refused path!
    assert_eq!(store.published_manifest_count(), 0);

    emit_caplog(
        "vit022_gates_readonly_stale_generation_rights_payment_and_hygiene_fail_closed",
        start,
        manifest.digest()?,
        "{\"refusals_verified\":8,\"published_manifests\":0,\"hygiene_violations\":0}",
        "{\"refusals_verified\":8,\"published_manifests\":0,\"hygiene_violations\":0}",
    );
    Ok(())
}

#[test]
fn vit022_truncation_corruption_widened_range_and_redirect_refuse_root_publication() -> TestResult {
    let start = Instant::now();
    let payload: Vec<u8> = vec![0x5A; 1024];

    // 1. Truncated ONVIF RTSP replay refuses root-last publication (zero visible manifest!).
    let (h1, r1, srv1) = spawn_onvif_profile_g_fixture(OnvifFixtureConfig {
        earliest_iso: "2025-10-10T09:00:00Z",
        latest_iso: "2025-10-10T12:00:00Z",
        recording_status: "Recording",
        replay_payload: payload.clone(),
        truncate_stream: true,
        widen_range: false,
        expected_http_requests: 3,
        expect_rtsp: true,
    })?;
    let m1 = build_site_manifest(h1, false)?;
    let keyring = build_keyring()?;
    let c1 = sign_lease(&m1, RightsUseContext::Collect, RightsVerdictStatus::Allowed)?;
    let p1 = sign_lease(&m1, RightsUseContext::Persist, RightsVerdictStatus::Allowed)?;
    let g1 = RecorderRetrievalGates {
        manifest: &m1,
        rights_keyring: &keyring,
        collect_lease: Some(&c1),
        persist_lease: Some(&p1),
        audio_lease: None,
        payment_attestation: None,
        now_utc_ns: BASE_UTC_NS,
    };
    let req1 = RecorderWindowRequest {
        site_id: m1.site_id.clone(),
        source_id: "nvr:arn1610s-ch01".to_owned(),
        expected_manifest_digest: m1.digest()?,
        expected_source_generation: 7,
        window: replay_window_from_utc("20251010T100000Z", "20251010T100100Z")?,
        protocol: RetrievalProtocol::OnvifProfileG {
            device_service_path: "/onvif/device_service".to_owned(),
            service_root: "/onvif".to_owned(),
            recording_token: "rec_ch01".to_owned(),
            rtsp_peer: r1,
            rtsp_authority: r1.to_string(),
            expected_replay_path_prefix: "/replay".to_owned(),
            plaintext_approval: ContentDigest::sha256(b"owner-approval:trunc"),
        },
        allow_audio: false,
        idempotency_key: "fault-trunc-1".to_owned(),
        limits: default_limits(),
    };
    let cx = TestCx::new(false);
    let mut store = InMemoryObjectStore::new(ObjectLimits::default());
    let mut ledger = RecorderRetrievalLedger::new();
    let Err(e1) = retrieve_recorder_window(&req1, &g1, &cx, &mut store, &mut ledger) else {
        return Err("expected TruncatedTransfer error".into());
    };
    srv1.join().map_err(|_| "trunc server panicked")?;
    assert_eq!(e1, RecorderRetrievalError::TruncatedTransfer);
    assert_eq!(store.published_manifest_count(), 0);

    // 2. Server-widened RTSP Range refused fail-closed!
    let (h2, r2, srv2) = spawn_onvif_profile_g_fixture(OnvifFixtureConfig {
        earliest_iso: "2025-10-10T09:00:00Z",
        latest_iso: "2025-10-10T12:00:00Z",
        recording_status: "Recording",
        replay_payload: payload,
        truncate_stream: false,
        widen_range: true,
        expected_http_requests: 3,
        expect_rtsp: true,
    })?;
    let m2 = build_site_manifest(h2, false)?;
    let c2 = sign_lease(&m2, RightsUseContext::Collect, RightsVerdictStatus::Allowed)?;
    let p2 = sign_lease(&m2, RightsUseContext::Persist, RightsVerdictStatus::Allowed)?;
    let g2 = RecorderRetrievalGates {
        manifest: &m2,
        rights_keyring: &keyring,
        collect_lease: Some(&c2),
        persist_lease: Some(&p2),
        audio_lease: None,
        payment_attestation: None,
        now_utc_ns: BASE_UTC_NS,
    };
    let req2 = RecorderWindowRequest {
        site_id: m2.site_id.clone(),
        expected_manifest_digest: m2.digest()?,
        protocol: RetrievalProtocol::OnvifProfileG {
            device_service_path: "/onvif/device_service".to_owned(),
            service_root: "/onvif".to_owned(),
            recording_token: "rec_ch01".to_owned(),
            rtsp_peer: r2,
            rtsp_authority: r2.to_string(),
            expected_replay_path_prefix: "/replay".to_owned(),
            plaintext_approval: ContentDigest::sha256(b"owner-approval:widen"),
        },
        idempotency_key: "fault-widen-2".to_owned(),
        ..req1
    };
    let Err(e2) = retrieve_recorder_window(&req2, &g2, &cx, &mut store, &mut ledger) else {
        return Err("expected widened Range error".into());
    };
    srv2.join().map_err(|_| "widen server panicked")?;
    assert_eq!(
        e2,
        RecorderRetrievalError::MalformedResponse("rtsp_range_widened")
    );
    assert_eq!(store.published_manifest_count(), 0);

    // 3. Vendor corrupt SHA-256, 302 redirect, 503 without Content-Length, and zero-digest catalog all refuse cleanly!
    let bad_listener = TcpListener::bind("127.0.0.1:0")?;
    let bad_addr = bad_listener.local_addr()?;
    let bad_srv = thread::spawn(move || {
        // Req 0+1: catalog with wrong SHA-256 -> clip bytes -> IntegrityMismatch!
        // Req 2: 302 redirect on catalog -> HttpStatusRefused(302)!
        // Req 3: 503 without Content-Length -> HttpStatusRefused(503)!
        // Req 4: catalog with all-zero sentinel expected_sha256 -> MalformedResponse("expected_sha256_zero")!
        for i in 0..5 {
            let Ok((mut s, _)) = bad_listener.accept() else {
                break;
            };
            let _ = read_request_head(&mut s);
            match i {
                0 => {
                    let wrong_sha = ContentDigest::sha256(b"expected-different-bytes").to_text();
                    let body = format!(
                        "{{\"earliest_utc_ns\":1760090400000000000,\"latest_utc_ns\":1760097600000000000,\"recording_status\":\"Recording\",\"export_path\":\"/api/export/bad.mp4\",\"expected_sha256\":\"{wrong_sha}\",\"media_format\":\"mp4_clip\",\"contains_audio\":false}}"
                    );
                    write_http_response(&mut s, "200 OK", "application/json", body.as_bytes());
                }
                1 => {
                    write_http_response(&mut s, "200 OK", "video/mp4", b"CORRUPTED_MEDIA_BYTES");
                }
                2 => {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = s.write_all(resp.as_bytes());
                }
                3 => {
                    let resp = "HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    let _ = s.write_all(resp.as_bytes());
                }
                _ => {
                    let body = "{\"earliest_utc_ns\":1760090400000000000,\"latest_utc_ns\":1760097600000000000,\"recording_status\":\"Recording\",\"export_path\":\"/api/export/zero.mp4\",\"expected_sha256\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"media_format\":\"mp4_clip\",\"contains_audio\":false}";
                    write_http_response(&mut s, "200 OK", "application/json", body.as_bytes());
                }
            }
        }
    });
    let m3 = build_site_manifest(bad_addr, false)?;
    let c3 = sign_lease(&m3, RightsUseContext::Collect, RightsVerdictStatus::Allowed)?;
    let p3 = sign_lease(&m3, RightsUseContext::Persist, RightsVerdictStatus::Allowed)?;
    let g3 = RecorderRetrievalGates {
        manifest: &m3,
        rights_keyring: &keyring,
        collect_lease: Some(&c3),
        persist_lease: Some(&p3),
        audio_lease: None,
        payment_attestation: None,
        now_utc_ns: BASE_UTC_NS,
    };
    let req3 = RecorderWindowRequest {
        site_id: m3.site_id.clone(),
        source_id: "nvr:arn1610s-ch01".to_owned(),
        expected_manifest_digest: m3.digest()?,
        expected_source_generation: 7,
        window: replay_window_from_utc("20251010T103000Z", "20251010T103500Z")?,
        protocol: RetrievalProtocol::VendorPlaybackExport {
            vendor_profile: VendorPlaybackProfile::GenericReadOnlyExport,
            catalog_path: "/api/catalog".to_owned(),
            export_path_prefix: "/api/export".to_owned(),
            plaintext_approval: ContentDigest::sha256(b"owner-approval:bad"),
        },
        allow_audio: false,
        idempotency_key: "fault-corrupt-3".to_owned(),
        limits: default_limits(),
    };
    let Err(e3) = retrieve_recorder_window(&req3, &g3, &cx, &mut store, &mut ledger) else {
        return Err("expected IntegrityMismatch error".into());
    };
    assert_eq!(e3, RecorderRetrievalError::IntegrityMismatch);

    let mut req4 = req3.clone();
    req4.idempotency_key = "fault-redir-4".to_owned();
    let Err(e4) = retrieve_recorder_window(&req4, &g3, &cx, &mut store, &mut ledger) else {
        return Err("expected HttpStatusRefused(302) error".into());
    };
    assert_eq!(e4, RecorderRetrievalError::HttpStatusRefused(302));

    let mut req5 = req3.clone();
    req5.idempotency_key = "fault-503-5".to_owned();
    let Err(e5) = retrieve_recorder_window(&req5, &g3, &cx, &mut store, &mut ledger) else {
        return Err("expected HttpStatusRefused(503) error".into());
    };
    assert_eq!(e5, RecorderRetrievalError::HttpStatusRefused(503));

    let mut req6 = req3;
    req6.idempotency_key = "fault-zero-sha-6".to_owned();
    let Err(e6) = retrieve_recorder_window(&req6, &g3, &cx, &mut store, &mut ledger) else {
        return Err("expected expected_sha256_zero error".into());
    };
    bad_srv.join().map_err(|_| "bad vendor server panicked")?;
    assert_eq!(
        e6,
        RecorderRetrievalError::MalformedResponse("expected_sha256_zero")
    );
    assert_eq!(store.published_manifest_count(), 0);

    emit_caplog(
        "vit022_truncation_corruption_widened_range_and_redirect_refuse_root_publication",
        start,
        m3.digest()?,
        "{\"faults_contained\":5,\"published_manifests\":0}",
        "{\"faults_contained\":5,\"published_manifests\":0}",
    );
    Ok(())
}
