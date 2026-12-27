#![forbid(unsafe_code)]
//! FSS-044 (`fss-x4a.11.2`): ONVIF Media1 & Media2 capability negotiation E2E verification
//! over real owned loopback HTTP/SOAP endpoints. Verifies exact Digest authentication, explicit
//! `StreamValidity` lifetime basis, zero implicit Media2->Media1 fallback, anti-traversal scope
//! boundaries before credential release, and secret-free diagnostic rendering.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fss_core::ContentDigest;
use fss_reference::onvif::client::{
    AuthenticationConfig, ClientConfig, ClientError, DigestConfig, MediaDiscovery, OnvifContext,
    RtspScope, StreamValidity, run,
};
use fss_reference::onvif::http::{HttpAuthority, HttpDenial, HttpLimits, HttpOperation, HttpRoute};
use fss_reference::onvif::wire::{MediaVersion, ServiceVersion, VideoEncoding};
use fss_reference::rtsp::authentication::{
    DigestAuthorization, DigestChallenge, DigestCredentials, DigestPolicy,
};

const REALM: &str = "fss044-fixture-cam";
const PROFILE_ID: &str = "profile-main";
const STREAM: &str = "rtsp://127.0.0.1:554/live/main";

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

struct LoopbackSoapServer {
    peer: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<TestResult<usize>>>,
}

impl LoopbackSoapServer {
    fn start(replies: impl FnOnce(SocketAddr) -> Vec<String>) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let peer = listener.local_addr()?;
        let replies = replies(peer);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::Builder::new().spawn(move || -> TestResult<usize> {
            let started = Instant::now();
            let mut requests = 0;
            for reply in replies {
                let mut stream = loop {
                    if stopped.load(Ordering::SeqCst) {
                        return Err("fixture stopped before all replies were sent".into());
                    }
                    if started.elapsed() > Duration::from_secs(5) {
                        return Err("fixture timed out waiting for request".into());
                    }
                    match listener.accept() {
                        Ok((s, _)) => break s,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(e) => return Err(e.into()),
                    }
                };
                stream.set_read_timeout(Some(Duration::from_secs(1)))?;
                stream.set_write_timeout(Some(Duration::from_secs(1)))?;
                let mut req = Vec::new();
                let mut chunk = [0_u8; 1024];
                loop {
                    let n = stream.read(&mut chunk)?;
                    assert!(n > 0);
                    req.extend_from_slice(&chunk[..n]);
                    if let Some(head) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdrs = std::str::from_utf8(&req[..head])?;
                        let cl: usize = hdrs
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .ok_or("missing request Content-Length")?
                            .parse()?;
                        if req.len() - (head + 4) >= cl {
                            break;
                        }
                    }
                }
                std::str::from_utf8(&req)?;
                requests += 1;
                stream.write_all(reply.as_bytes())?;
            }
            Ok(requests)
        })?;
        Ok(Self {
            peer,
            stop,
            thread: Some(thread),
        })
    }

    fn finish(mut self) -> TestResult<usize> {
        self.thread
            .take()
            .ok_or("missing fixture worker")?
            .join()
            .map_err(|_| "loopback fixture worker panicked")?
    }
}

impl Drop for LoopbackSoapServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

struct TestCx {
    start: Instant,
    peer: SocketAddr,
    auth_calls: AtomicU32,
}

impl TestCx {
    fn new(peer: SocketAddr) -> Self {
        Self {
            start: Instant::now(),
            peer,
            auth_calls: AtomicU32::new(0),
        }
    }
}

impl HttpAuthority for TestCx {
    fn checkpoint(
        &self,
        route: &HttpRoute,
        _operation: HttpOperation,
        now_ns: u64,
        deadline_ns: u64,
    ) -> Result<(), HttpDenial> {
        if now_ns >= deadline_ns {
            return Err(HttpDenial::Deadline);
        }
        if route.peer() == self.peer {
            Ok(())
        } else {
            Err(HttpDenial::Unauthorized)
        }
    }
}

impl OnvifContext for TestCx {
    fn now_ns(&self) -> Result<u64, ClientError> {
        Ok(self.start.elapsed().as_nanos() as u64)
    }
    fn wait(&self, deadline_ns: u64) -> Result<(), ClientError> {
        if self.now_ns()? >= deadline_ns {
            return Err(ClientError::Deadline);
        }
        thread::sleep(Duration::from_millis(1));
        Ok(())
    }
    fn authorize(
        &self,
        route: &HttpRoute,
        challenge: &DigestChallenge,
    ) -> Result<DigestAuthorization, ClientError> {
        let n = self.auth_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let creds = DigestCredentials::new("fixture-user", "fixture-pass")?;
        Ok(challenge.authorize("POST", route.target(), &creds, [n as u8; 16], 1)?)
    }
}

fn ok_soap(body: &str) -> String {
    let xml = format!(
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\" xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\" xmlns:tr2=\"http://www.onvif.org/ver20/media/wsdl\" xmlns:tt=\"http://www.onvif.org/ver10/schema\"><s:Body>{body}</s:Body></s:Envelope>"
    );
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
        xml.len()
    )
}

fn digest_challenge() -> String {
    format!(
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"{REALM}\", nonce=\"n044\", algorithm=SHA-256, qop=\"auth\"\r\nContent-Length: 0\r\n\r\n"
    )
}

fn base_cfg(peer: SocketAddr, version: MediaVersion) -> TestResult<ClientConfig> {
    Ok(ClientConfig {
        media_version: version,
        device: HttpRoute::new(
            peer,
            &peer.to_string(),
            "/onvif/device_service",
            1,
            ContentDigest::sha256(b"owner-plaintext-approval-fss044"),
        )?,
        service_root: "/onvif".into(),
        auth: Some(AuthenticationConfig::HttpDigest(DigestConfig {
            expected_realm: REALM.into(),
            policy: DigestPolicy::default(),
        })),
        rtsp: Some(RtspScope {
            peer: "127.0.0.1:554".parse()?,
            authority: "127.0.0.1:554".into(),
        }),
        limits: HttpLimits::default(),
        deadline_ns: 4_000_000_000,
        max_steps: 10_000,
    })
}

#[test]
fn fss_044_media1_and_media2_capability_negotiation_loopback_e2e() -> TestResult {
    let start = Instant::now();

    // 1. Media1: GetCapabilities -> GetProfiles -> GetStreamUri with Digest auth
    let m1_srv = LoopbackSoapServer::start(|peer| {
        vec![
            digest_challenge(),
            ok_soap(&format!(
                "<tds:GetCapabilitiesResponse><tds:Capabilities><tt:Media><tt:XAddr>http://{peer}/onvif/media_service</tt:XAddr><tt:StreamingCapabilities><tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP></tt:StreamingCapabilities></tt:Media></tds:Capabilities></tds:GetCapabilitiesResponse>"
            )),
            digest_challenge(),
            ok_soap(&format!(
                "<trt:GetProfilesResponse><trt:Profiles token=\"{PROFILE_ID}\"><tt:Name>Main</tt:Name><tt:VideoEncoderConfiguration token=\"e1\"><tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration></trt:Profiles></trt:GetProfilesResponse>"
            )),
            digest_challenge(),
            ok_soap(&format!(
                "<trt:GetStreamUriResponse><trt:MediaUri><tt:Uri>{STREAM}</tt:Uri><tt:InvalidAfterConnect>false</tt:InvalidAfterConnect><tt:InvalidAfterReboot>false</tt:InvalidAfterReboot><tt:Timeout>PT0S</tt:Timeout></trt:MediaUri></trt:GetStreamUriResponse>"
            )),
        ]
    })?;
    let m1_cx = TestCx::new(m1_srv.peer);
    let m1 = run(
        &base_cfg(m1_srv.peer, MediaVersion::Media1)?,
        Some(PROFILE_ID),
        &m1_cx,
    )
    .expect("Media1 negotiation");
    assert_eq!(m1_srv.finish()?, 6);
    assert_eq!(m1.exchanges, 6);
    assert_eq!(m1.discovery.media_version(), MediaVersion::Media1);
    let m1_sel = m1.selection.as_ref().unwrap();
    assert_eq!(
        m1_sel.profile.video.as_ref().unwrap().encoding,
        VideoEncoding::H264
    );
    assert!(matches!(
        m1_sel.stream.validity,
        StreamValidity::Media1 { .. }
    ));
    assert!(m1_sel.stream.is_stable());
    assert!(!format!("{m1:?} {:?}", m1_sel.stream).contains("fixture-pass"));

    // 2. Media2: GetServices -> GetProfiles (HEVC) -> GetStreamUri with explicit Media2Indefinite
    let m2_srv = LoopbackSoapServer::start(|peer| {
        vec![
            digest_challenge(),
            ok_soap(&format!(
                "<tds:GetServicesResponse><tds:Service><tds:Namespace>http://www.onvif.org/ver20/media/wsdl</tds:Namespace><tds:XAddr>http://{peer}/onvif/media2_service</tds:XAddr><tds:Version><tt:Major>24</tt:Major><tt:Minor>6</tt:Minor></tds:Version></tds:Service></tds:GetServicesResponse>"
            )),
            digest_challenge(),
            ok_soap(&format!(
                "<tr2:GetProfilesResponse><tr2:Profiles token=\"{PROFILE_ID}\"><tr2:Name>Main2</tr2:Name><tr2:Configurations><tr2:VideoEncoder token=\"hevc\"><tt:Encoding>H265</tt:Encoding><tt:Resolution><tt:Width>3840</tt:Width><tt:Height>2160</tt:Height></tt:Resolution></tr2:VideoEncoder></tr2:Configurations></tr2:Profiles></tr2:GetProfilesResponse>"
            )),
            digest_challenge(),
            ok_soap(&format!(
                "<tr2:GetStreamUriResponse><tr2:Uri>{STREAM}</tr2:Uri></tr2:GetStreamUriResponse>"
            )),
        ]
    })?;
    let m2_cx = TestCx::new(m2_srv.peer);
    let m2 = run(
        &base_cfg(m2_srv.peer, MediaVersion::Media2)?,
        Some(PROFILE_ID),
        &m2_cx,
    )
    .expect("Media2 negotiation");
    assert_eq!(m2_srv.finish()?, 6);
    assert_eq!(m2.exchanges, 6);
    assert!(matches!(
        &m2.discovery,
        MediaDiscovery::Media2(s) if s.version == ServiceVersion { major: 24, minor: 6 }
    ));
    let m2_sel = m2.selection.as_ref().unwrap();
    assert_eq!(
        m2_sel.profile.video.as_ref().unwrap().encoding,
        VideoEncoding::H265
    );
    assert_eq!(m2_sel.stream.validity, StreamValidity::Media2Indefinite);

    emit_caplog(
        "fss_044_media1_and_media2_capability_negotiation_loopback_e2e",
        start.elapsed().as_millis(),
        "{\"media1_exchanges\":6,\"media2_exchanges\":6,\"h264_and_h265_verified\":true,\"redacted_debug_verified\":true}",
    );
    Ok(())
}

#[test]
fn fss_044_anti_fallback_scope_traversal_and_rtsp_pinning_fail_closed() -> TestResult {
    let start = Instant::now();

    // 1. Media2 missing service NEVER falls back to Media1!
    let srv_no_m2 = LoopbackSoapServer::start(|peer| {
        vec![ok_soap(&format!(
            "<tds:GetServicesResponse><tds:Service><tds:Namespace>http://www.onvif.org/ver10/media/wsdl</tds:Namespace><tds:XAddr>http://{peer}/onvif/media_service</tds:XAddr><tds:Version><tt:Major>2</tt:Major><tt:Minor>0</tt:Minor></tds:Version></tds:Service></tds:GetServicesResponse>"
        ))]
    })?;
    let cx1 = TestCx::new(srv_no_m2.peer);
    assert!(matches!(
        run(
            &base_cfg(srv_no_m2.peer, MediaVersion::Media2)?,
            Some(PROFILE_ID),
            &cx1
        ),
        Err(ClientError::Unsupported)
    ));
    assert_eq!(srv_no_m2.finish()?, 1);
    assert_eq!(cx1.auth_calls.load(Ordering::SeqCst), 0);

    // 2. Traversal / foreign origin XAddr fails BEFORE follow-up or credentials!
    let srv_trav = LoopbackSoapServer::start(|peer| {
        vec![ok_soap(&format!(
            "<tds:GetServicesResponse><tds:Service><tds:Namespace>http://www.onvif.org/ver20/media/wsdl</tds:Namespace><tds:XAddr>http://{peer}/onvif/../admin</tds:XAddr><tds:Version><tt:Major>24</tt:Major><tt:Minor>6</tt:Minor></tds:Version></tds:Service></tds:GetServicesResponse>"
        ))]
    })?;
    let cx2 = TestCx::new(srv_trav.peer);
    assert!(matches!(
        run(&base_cfg(srv_trav.peer, MediaVersion::Media2)?, None, &cx2),
        Err(ClientError::Scope)
    ));
    assert_eq!(srv_trav.finish()?, 1);
    assert_eq!(cx2.auth_calls.load(Ordering::SeqCst), 0);

    // 3. Out-of-scope RTSP URI returned by GetStreamUri fails closed!
    let srv_bad_rtsp = LoopbackSoapServer::start(|peer| {
        vec![
            ok_soap(&format!(
                "<tds:GetServicesResponse><tds:Service><tds:Namespace>http://www.onvif.org/ver20/media/wsdl</tds:Namespace><tds:XAddr>http://{peer}/onvif/media2_service</tds:XAddr><tds:Version><tt:Major>24</tt:Major><tt:Minor>6</tt:Minor></tds:Version></tds:Service></tds:GetServicesResponse>"
            )),
            ok_soap(&format!(
                "<tr2:GetProfilesResponse><tr2:Profiles token=\"{PROFILE_ID}\"><tr2:Name>M</tr2:Name><tr2:Configurations><tr2:VideoEncoder token=\"hevc\"><tt:Encoding>H265</tt:Encoding><tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution></tr2:VideoEncoder></tr2:Configurations></tr2:Profiles></tr2:GetProfilesResponse>"
            )),
            ok_soap(
                "<tr2:GetStreamUriResponse><tr2:Uri>rtsp://127.0.0.2:554/hijacked</tr2:Uri></tr2:GetStreamUriResponse>",
            ),
        ]
    })?;
    assert!(matches!(
        run(
            &base_cfg(srv_bad_rtsp.peer, MediaVersion::Media2)?,
            Some(PROFILE_ID),
            &TestCx::new(srv_bad_rtsp.peer)
        ),
        Err(ClientError::Scope)
    ));
    assert_eq!(srv_bad_rtsp.finish()?, 3);

    emit_caplog(
        "fss_044_anti_fallback_scope_traversal_and_rtsp_pinning_fail_closed",
        start.elapsed().as_millis(),
        "{\"no_media2_to_media1_fallback\":true,\"path_traversal_blocked\":true,\"foreign_rtsp_uri_blocked\":true}",
    );
    Ok(())
}
