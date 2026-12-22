#![forbid(unsafe_code)]
//! Bounded, zero-`unsafe`, pure-Rust network boundary transports for Franken Surveillance System.
//!
//! Semantic plane: `"boundary"` (pure transport framing without cognition, decision, or effect
//! authority). Remote endpoints require verified RFC 8446 TLS 1.3; plaintext loopback is permitted
//! only on `127.0.0.1` or `::1` when explicitly opted in for a local sidecar.

/// Unified pure-Rust RFC 8446 TLS 1.3 + WebPKI transport surface shared across camera/device
/// transports (`rtsps://`, ONVIF HTTPS, UniFi Protect HTTPS/RTSPS), observer WebSockets, and
/// notification relays.
pub mod tls13 {
    use std::io::{self, Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
    use fss_core::TimestampNs;
    use fss_vault::EntropySource;

    pub use crate::notify::ed25519::{Ed25519SigningKey, Ed25519VerifyingKey};
    pub use crate::notify::tls13::{
        CipherSuite, MAX_TLS_CIPHERTEXT_LEN, MAX_TLS_HANDSHAKE_BYTES, MAX_TLS_PLAINTEXT_LEN,
        Tls13Error, Tls13Stream,
    };
    pub use crate::notify::x509::{
        CertBuilderParams, ERR_NOTIFY_TLS_CERT_001, ParsedX509Cert, PublicKey, SanEntry,
        SignatureAlgorithm, TlsTrustPolicy, VerifiedPeerCert, X509Error, build_ed25519_x509_der,
        encode_cert_pem, load_root_cas_pem_from_path, load_system_root_cas_pem,
        parse_pem_certificates, parse_x509_der, verify_certificate_chain,
    };

    /// Stable error code for X.509 certificate / hostname / validity verification failures.
    pub const ERR_TLS_CERT_VERIFY: &str = ERR_NOTIFY_TLS_CERT_001;
    /// Stable error code for leaf SPKI SHA-256 pin mismatch failures.
    pub const ERR_TLS_PIN_MISMATCH: &str = "ERR-TLS-PIN-MISMATCH-001";
    /// Stable error code when a TLS-protected route refuses silent plaintext downgrade.
    pub const ERR_TLS_DOWNGRADE_REFUSED: &str = "ERR-TLS-DOWNGRADE-REFUSED-001";

    /// Borrowed configuration for establishing one bounded pure-Rust RFC 8446 TLS 1.3 TCP link.
    #[derive(Clone, Copy, Debug)]
    pub struct Tls13ClientConfig<'a> {
        /// Exact SNI hostname or IP literal verified against the server certificate's SANs.
        pub server_name: &'a str,
        /// Fail-closed WebPKI trust policy (pinned leaf SPKI SHA-256, custom CA, or OS roots).
        pub trust: &'a TlsTrustPolicy,
        /// Optional ALPN protocol offers (e.g. `&[b"http/1.1"]`).
        pub alpn_protocols: &'a [&'a [u8]],
        /// Bounded TCP connect + handshake I/O timeout.
        pub connect_timeout: Duration,
        /// Explicit Unix timestamp used for X.509 `notBefore`/`notAfter` enforcement.
        pub now_unix_ns: TimestampNs,
        /// When `true`, transitions the underlying `TcpStream` to nonblocking mode after the
        /// TLS 1.3 handshake completes so staged / async callers never block their poll loop.
        pub nonblocking_after_handshake: bool,
    }

    /// Connects a bounded TCP socket to `peer`, performs an authenticated pure-Rust RFC 8446
    /// TLS 1.3 handshake against `config.trust`, and optionally switches the underlying socket
    /// to nonblocking mode after handshake completion.
    pub fn connect_tls13_tcp(
        peer: SocketAddr,
        config: &Tls13ClientConfig<'_>,
        entropy: &mut dyn EntropySource,
    ) -> Result<Tls13Stream<TcpStream>, Tls13Error> {
        if config.connect_timeout.is_zero() {
            return Err(Tls13Error::Protocol(
                "TLS 1.3 connect_timeout must be non-zero".to_owned(),
            ));
        }
        let stream = TcpStream::connect_timeout(&peer, config.connect_timeout)?;
        if stream.peer_addr()? != peer {
            return Err(Tls13Error::Protocol(
                "connected peer address differs from pinned target".to_owned(),
            ));
        }
        stream.set_read_timeout(Some(config.connect_timeout))?;
        stream.set_write_timeout(Some(config.connect_timeout))?;
        let tls = Tls13Stream::connect_client_with_alpn(
            stream,
            config.server_name,
            config.trust,
            config.now_unix_ns,
            entropy,
            config.alpn_protocols,
        )?;
        if config.nonblocking_after_handshake {
            let _ = tls.get_ref().set_read_timeout(None);
            let _ = tls.get_ref().set_write_timeout(None);
            tls.get_ref().set_nonblocking(true)?;
        }
        Ok(tls)
    }

    /// `asupersync`-native [`AsyncRead`] + [`AsyncWrite`] adapter over a nonblocking
    /// [`Tls13Stream`] (zero `unsafe`, zero Tokio, non-fatal staged I/O).
    pub struct AsyncTls13Stream<S: Read + Write> {
        inner: Tls13Stream<S>,
    }

    impl<S: Read + Write> AsyncTls13Stream<S> {
        /// Wraps an already-handshaked (and nonblocking) [`Tls13Stream`].
        #[must_use]
        pub const fn new(inner: Tls13Stream<S>) -> Self {
            Self { inner }
        }

        /// Returns the verified peer certificate details established during the handshake.
        #[must_use]
        pub const fn verified_peer_cert(&self) -> Option<&VerifiedPeerCert> {
            self.inner.verified_peer_cert()
        }

        /// Returns the negotiated TLS 1.3 cipher suite.
        #[must_use]
        pub const fn negotiated_cipher_suite(&self) -> CipherSuite {
            self.inner.negotiated_cipher_suite()
        }

        /// Returns the negotiated ALPN protocol bytes, if any.
        #[must_use]
        pub fn negotiated_alpn(&self) -> Option<&[u8]> {
            self.inner.negotiated_alpn()
        }

        /// Initiates an RFC 8446 post-handshake `KeyUpdate` and rotates outbound traffic keys.
        pub fn initiate_key_update(&mut self, request_peer_update: bool) -> Result<(), Tls13Error> {
            self.inner.initiate_key_update(request_peer_update)
        }

        /// Number of RFC 8446 `KeyUpdate` rotations sent by this endpoint.
        #[must_use]
        pub const fn key_updates_sent(&self) -> usize {
            self.inner.key_updates_sent()
        }

        /// Number of RFC 8446 `KeyUpdate` rotations received from the peer.
        #[must_use]
        pub const fn key_updates_received(&self) -> usize {
            self.inner.key_updates_received()
        }

        /// Borrows the inner [`Tls13Stream`].
        #[must_use]
        pub const fn inner(&self) -> &Tls13Stream<S> {
            &self.inner
        }

        /// Unwraps the inner [`Tls13Stream`].
        #[must_use]
        pub fn into_inner(self) -> Tls13Stream<S> {
            self.inner
        }
    }

    impl<S: Read + Write + Unpin> AsyncRead for AsyncTls13Stream<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let unfilled = buf.unfilled();
            if unfilled.is_empty() {
                return Poll::Ready(Ok(()));
            }
            match this.inner.read(unfilled) {
                Ok(n) => {
                    buf.advance(n);
                    Poll::Ready(Ok(()))
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Err(err) => Poll::Ready(Err(err)),
            }
        }
    }

    impl<S: Read + Write + Unpin> AsyncWrite for AsyncTls13Stream<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            match this.inner.write(buf) {
                Ok(n) => Poll::Ready(Ok(n)),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Err(err) => Poll::Ready(Err(err)),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            match this.inner.flush() {
                Ok(()) => Poll::Ready(Ok(())),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Err(err) => Poll::Ready(Err(err)),
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if let Err(err) = this.inner.queue_close_notify() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    err.to_string(),
                )));
            }
            match this.inner.flush() {
                Ok(()) => Poll::Ready(Ok(())),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Err(err) => Poll::Ready(Err(err)),
            }
        }
    }
}

/// Pure-Rust RFC 6455 WebSocket client over non-fatal staged [`crate::notify::tls13::Tls13Stream`].
pub mod websocket;

pub use websocket::{
    DEFAULT_CLOSE_DRAIN_TIMEOUT_MS, DEFAULT_MAX_AUTO_PONGS_PER_POLL, DEFAULT_MAX_FRAGMENTS,
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HANDSHAKE_HEADER_BYTES, DEFAULT_MAX_MESSAGE_BYTES,
    DEFAULT_PING_INTERVAL_MS, DEFAULT_PONG_TIMEOUT_MS, ERR_OBSERVER_AUDIO_FORBIDDEN_001,
    ERR_OBSERVER_WS_PROTOCOL_001, MAX_CLOSE_DRAIN_TIMEOUT_MS, PureRustWsClient, WsError, WsLimits,
    WsMessage, WsTransport, assert_audio_egress_hard_off, compute_websocket_accept,
    is_valid_wire_close_code,
};

#[cfg(test)]
mod tls13_camera_transport_tests {
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::thread;
    use std::time::Duration;

    use asupersync::Cx;
    use asupersync::runtime::RuntimeBuilder;
    use fss_core::{
        BudgetVector, CaptureInterval, ClockBasis, ContentDigest, OperationId, RegionId,
        RegionKind, RootAuthoritySpec, RuntimeGrant, SensorId, StreamId, TaskId, TaskOutcome,
        TimestampNs,
    };
    use fss_packet::StreamKey;
    use fss_runtime::authority::AuthorityCx;
    use fss_runtime::execution::{TaskCompletion, TaskSpec, run_owned_async};
    use fss_vault::{EntropySource, LabEntropy};

    use super::tls13::{
        CertBuilderParams, Ed25519SigningKey, Tls13Stream, TlsTrustPolicy, build_ed25519_x509_der,
        parse_x509_der,
    };
    use crate::onvif::http::{
        HttpAuthority, HttpDenial, HttpError, HttpExchange, HttpLimits, HttpOperation,
        HttpProgress, HttpRoute,
    };
    use crate::onvif::wire::get_system_date_and_time_request;
    use crate::rtsp::client::{ClientCommand, ClientConfig, RtspClientSession};
    use crate::rtsp::tcp::{
        RtspTcpLink, TcpAuthority, TcpBinding, TcpDenial, TcpError, TcpLimits, TcpOperation,
        TcpReadStep, TcpSecurityPolicy, TcpWriteStep,
    };
    use crate::unifi_direct::camera_api;
    use crate::unifi_direct::camera_http;
    use crate::unifi_direct::metered::{MeteredClock, MeteredIo};
    use crate::unifi_direct::protect_live::{
        UniFiCaptureOrigin, UniFiProtectLimits, UniFiProtectLiveAdapter, UniFiProtectLiveConfig,
        UniFiProtectTransport,
    };

    const VALID_NOT_BEFORE_S: i64 = 1_700_000_000;
    const VALID_NOT_AFTER_S: i64 = 1_800_000_000;
    const NOW_UNIX_NS: TimestampNs = TimestampNs(1_750_000_000_i128 * 1_000_000_000);
    const EXPIRED_UNIX_NS: TimestampNs = TimestampNs(1_850_000_000_i128 * 1_000_000_000);

    struct LoopbackPki {
        ca_der: Vec<u8>,
        leaf_der: Vec<u8>,
        leaf_spki: ContentDigest,
    }

    fn build_loopback_pki(seed_base: u8) -> LoopbackPki {
        let ca_sk = Ed25519SigningKey::from_seed([seed_base; 32]);
        let ca_vk = ca_sk.verifying_key();
        let leaf_sk = Ed25519SigningKey::from_seed([seed_base.wrapping_add(1); 32]);
        let leaf_vk = leaf_sk.verifying_key();

        let ca_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 1,
                issuer_cn: "FSS Lab Camera Root CA",
                subject_cn: "FSS Lab Camera Root CA",
                san_dns: &[],
                san_ips: &[],
                not_before_unix_s: VALID_NOT_BEFORE_S,
                not_after_unix_s: VALID_NOT_AFTER_S,
                is_ca: true,
            },
            &ca_vk,
            &ca_sk,
        );
        let leaf_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 2,
                issuer_cn: "FSS Lab Camera Root CA",
                subject_cn: "127.0.0.1",
                san_dns: &["camera.local"],
                san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                not_before_unix_s: VALID_NOT_BEFORE_S,
                not_after_unix_s: VALID_NOT_AFTER_S,
                is_ca: false,
            },
            &leaf_vk,
            &ca_sk,
        );
        let leaf_spki = parse_x509_der(&leaf_der).unwrap().spki_sha256;
        LoopbackPki {
            ca_der,
            leaf_der,
            leaf_spki,
        }
    }

    struct PermitTcp;
    impl TcpAuthority for PermitTcp {
        fn checkpoint(
            &self,
            _binding: &TcpBinding,
            _operation: TcpOperation,
            _now_ns: u64,
            _deadline_ns: u64,
        ) -> Result<(), TcpDenial> {
            Ok(())
        }
    }

    struct PermitHttp;
    impl HttpAuthority for PermitHttp {
        fn checkpoint(
            &self,
            _route: &HttpRoute,
            _operation: HttpOperation,
            _now_ns: u64,
            _deadline_ns: u64,
        ) -> Result<(), HttpDenial> {
            Ok(())
        }
    }

    #[test]
    fn rc19_rtsps_loopback_tls13_spki_pin_and_adversarial_cert_rejection() {
        let pki = build_loopback_pki(0x41);
        let rogue_pki = build_loopback_pki(0x99);

        // 1. Valid SPKI-pinned RTSPS exchange over real loopback TLS 1.3
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let chain = vec![pki.leaf_der.clone(), pki.ca_der.clone()];
        let leaf_seed = [0x42_u8; 32];
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let mut rng = LabEntropy::from_seed([0x11; 32]);
            let sk = Ed25519SigningKey::from_seed(leaf_seed);
            let mut tls = Tls13Stream::accept_server(tcp, &chain, &sk, &mut rng).unwrap();
            let mut req_buf = [0_u8; 512];
            let n = tls.read_application_data(&mut req_buf).unwrap();
            let req_text = std::str::from_utf8(&req_buf[..n]).unwrap();
            assert!(req_text.starts_with("DESCRIBE "));
            let resp = b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY\r\n\r\n";
            tls.write_application_data(resp).unwrap();
            let _ = tls.close_notify();
        });

        let authority = format!("127.0.0.1:{}", peer.port());
        let tls_binding = TcpBinding::new(
            StreamKey {
                ingress: 7,
                generation: 1,
                ssrc: 0x1122_3344,
            },
            peer,
            &authority,
            TcpSecurityPolicy::VerifiedTls13,
        )
        .unwrap();

        // Fail-closed: plaintext RtspTcpLink::connect refuses VerifiedTls13 without touching socket.
        let downgrade = RtspTcpLink::connect(
            tls_binding.clone(),
            TcpLimits::default(),
            10,
            5_000_000_000,
            &PermitTcp,
        );
        assert_eq!(downgrade.unwrap_err().reason, TcpError::Configuration);

        let trust = TlsTrustPolicy::from_pinned_leaf_spki(pki.leaf_spki);
        let mut client_rng = LabEntropy::from_seed([0x22; 32]);
        let mut link = RtspTcpLink::connect_tls(
            tls_binding,
            "127.0.0.1",
            &trust,
            &[],
            NOW_UNIX_NS,
            &mut client_rng,
            TcpLimits::default(),
            10,
            5_000_000_000,
            &PermitTcp,
        )
        .unwrap();
        assert_eq!(link.verified_peer_spki(), Some(pki.leaf_spki));

        let mut rtsp = RtspClientSession::new(ClientConfig {
            presentation_uri: format!("rtsp://{authority}/live/"),
            control_root_uri: format!("rtsp://{authority}/live"),
            media_index: 0,
            channels: (0, 1),
            response_timeout_ns: 2_000_000_000,
            default_session_timeout_seconds: 60,
        })
        .unwrap();
        let options_req = rtsp.request(ClientCommand::Describe, 20).unwrap();
        link.queue_request(options_req, 20, &PermitTcp).unwrap();

        let mut received = Vec::new();
        let mut now_ns = 30_u64;
        for _ in 0..400 {
            if link.has_pending_request() {
                let _ = link.write_step(now_ns, &PermitTcp).unwrap();
                now_ns += 1_000;
            }
            match link.read_step(now_ns, &PermitTcp).unwrap() {
                TcpReadStep::Buffered => {
                    if let Some(chunk) = link.acknowledge_read() {
                        received.extend_from_slice(chunk.expose());
                        if received.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
                TcpReadStep::Eof => break,
                TcpReadStep::Pending => thread::sleep(Duration::from_millis(2)),
            }
            now_ns += 1_000;
        }
        assert!(matches!(
            link.write_step(now_ns + 1_000, &PermitTcp),
            Ok(TcpWriteStep::Idle) | Err(TcpError::Closed)
        ));
        server.join().unwrap();
        let resp_str = std::str::from_utf8(&received).unwrap();
        assert!(
            resp_str.contains("RTSP/1.0 200 OK"),
            "unexpected RTSPS response: {resp_str:?}"
        );

        // 2. Adversarial rejection: wrong SPKI pin, untrusted CA, and expired virtual clock
        for (label, bad_trust, check_now) in [
            (
                "wrong_spki_pin",
                TlsTrustPolicy::from_pinned_leaf_spki(rogue_pki.leaf_spki),
                NOW_UNIX_NS,
            ),
            (
                "untrusted_ca",
                TlsTrustPolicy::from_ca_certs_der(vec![rogue_pki.ca_der.clone()]),
                NOW_UNIX_NS,
            ),
            (
                "expired_cert",
                TlsTrustPolicy::from_ca_certs_der(vec![pki.ca_der.clone()]),
                EXPIRED_UNIX_NS,
            ),
        ] {
            let bad_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let bad_peer = bad_listener.local_addr().unwrap();
            let chain = vec![pki.leaf_der.clone(), pki.ca_der.clone()];
            let srv = thread::spawn(move || {
                if let Ok((tcp, _)) = bad_listener.accept() {
                    let mut rng = LabEntropy::from_seed([0x33; 32]);
                    let sk = Ed25519SigningKey::from_seed(leaf_seed);
                    let _ = Tls13Stream::accept_server(tcp, &chain, &sk, &mut rng);
                }
            });
            let bad_binding = TcpBinding::new(
                StreamKey {
                    ingress: 7,
                    generation: 1,
                    ssrc: 0x1122_3344,
                },
                bad_peer,
                &format!("127.0.0.1:{}", bad_peer.port()),
                TcpSecurityPolicy::VerifiedTls13,
            )
            .unwrap();
            let mut rng = LabEntropy::from_seed([0x44; 32]);
            let err = RtspTcpLink::connect_tls(
                bad_binding,
                "127.0.0.1",
                &bad_trust,
                &[],
                check_now,
                &mut rng,
                TcpLimits::default(),
                10,
                5_000_000_000,
                &PermitTcp,
            )
            .unwrap_err();
            assert_eq!(
                err.reason,
                TcpError::TlsVerify,
                "expected TlsVerify for adversarial case {label}"
            );
            let _ = srv.join();
        }
    }

    #[test]
    fn rc19_onvif_https_loopback_tls13_soap_and_downgrade_refusal() {
        let pki = build_loopback_pki(0x55);
        let rogue_pki = build_loopback_pki(0xaa);
        let trust = TlsTrustPolicy::from_ca_certs_der(vec![pki.ca_der.clone()]);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let authority = format!("127.0.0.1:{}", peer.port());
        let route = HttpRoute::new_https(
            peer,
            &authority,
            "/onvif/device_service",
            1,
            trust.digest(),
        )
        .unwrap();
        assert!(route.is_tls());

        // Downgrade refusals: http:// snapshot from HTTPS route and plaintext connect() both fail closed
        assert_eq!(
            route.snapshot_https(&format!("http://{authority}/snap.jpg")),
            Err(HttpError::Configuration)
        );
        assert!(
            route
                .snapshot_https(&format!("https://{authority}/snap.jpg"))
                .unwrap()
                .is_tls()
        );
        let soap_req = get_system_date_and_time_request();
        assert_eq!(
            HttpExchange::connect(
                route.clone(),
                &soap_req,
                None,
                HttpLimits::default(),
                10,
                5_000_000_000,
                &PermitHttp,
            )
            .unwrap_err(),
            HttpError::Configuration
        );
        // Trust-policy binding: passing a TlsTrustPolicy whose digest differs from the
        // route's pinned tls_policy_digest must fail closed BEFORE any TCP I/O.
        let mismatched_trust = TlsTrustPolicy::from_ca_certs_der(vec![rogue_pki.ca_der.clone()]);
        let mut mismatch_rng = LabEntropy::from_seed([0x60; 32]);
        assert_eq!(
            HttpExchange::connect_https(
                route.clone(),
                &soap_req,
                None,
                "127.0.0.1",
                &mismatched_trust,
                NOW_UNIX_NS,
                &mut mismatch_rng,
                HttpLimits::default(),
                10,
                5_000_000_000,
                &PermitHttp,
            )
            .unwrap_err(),
            HttpError::Configuration
        );

        let chain = vec![pki.leaf_der.clone(), pki.ca_der.clone()];
        let leaf_seed = [0x56_u8; 32];
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let mut rng = LabEntropy::from_seed([0x61; 32]);
            let sk = Ed25519SigningKey::from_seed(leaf_seed);
            let mut tls = Tls13Stream::accept_server_with_alpn(
                tcp,
                &chain,
                &sk,
                &mut rng,
                Some(b"http/1.1"),
            )
            .unwrap();
            let mut req_bytes = Vec::new();
            let mut buf = [0_u8; 2048];
            while !req_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls.read_application_data(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                req_bytes.extend_from_slice(&buf[..n]);
            }
            let head = String::from_utf8_lossy(&req_bytes);
            assert!(head.starts_with("POST /onvif/device_service HTTP/1.1\r\n"));
            let soap_body = b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><tds:GetSystemDateAndTimeResponse xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"/></s:Body></s:Envelope>";
            let http_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                soap_body.len()
            );
            let mut wire = http_resp.into_bytes();
            wire.extend_from_slice(soap_body);
            tls.write_application_data(&wire).unwrap();
            let _ = tls.close_notify();
        });

        let mut rng = LabEntropy::from_seed([0x62; 32]);
        let mut exchange = HttpExchange::connect_https(
            route,
            &soap_req,
            None,
            "127.0.0.1",
            &trust,
            NOW_UNIX_NS,
            &mut rng,
            HttpLimits::default(),
            10,
            5_000_000_000,
            &PermitHttp,
        )
        .unwrap();
        assert_eq!(exchange.verified_peer_spki(), Some(pki.leaf_spki));

        let mut now_ns = 20_u64;
        let mut complete = false;
        for _ in 0..400 {
            match exchange.step(now_ns, &PermitHttp).unwrap() {
                HttpProgress::Complete => {
                    complete = true;
                    break;
                }
                HttpProgress::Advanced => {}
                HttpProgress::Pending => thread::sleep(Duration::from_millis(2)),
            }
            now_ns += 1_000;
        }
        server.join().unwrap();
        assert!(complete, "HTTPS ONVIF exchange did not complete");
        let resp = exchange.take_response(now_ns + 1_000, &PermitHttp).unwrap();
        assert_eq!(resp.status(), 200);
        assert!(
            std::str::from_utf8(resp.body())
                .unwrap()
                .contains("GetSystemDateAndTimeResponse")
        );

        // Wrong CA must fail with HttpError::TlsVerify
        let bad_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let bad_peer = bad_listener.local_addr().unwrap();
        let bad_chain = vec![pki.leaf_der.clone(), pki.ca_der.clone()];
        let bad_srv = thread::spawn(move || {
            if let Ok((tcp, _)) = bad_listener.accept() {
                let mut rng = LabEntropy::from_seed([0x63; 32]);
                let sk = Ed25519SigningKey::from_seed(leaf_seed);
                let _ = Tls13Stream::accept_server(tcp, &bad_chain, &sk, &mut rng);
            }
        });
        let wrong_trust = TlsTrustPolicy::from_ca_certs_der(vec![rogue_pki.ca_der]);
        let bad_route = HttpRoute::new_https(
            bad_peer,
            &format!("127.0.0.1:{}", bad_peer.port()),
            "/onvif/device_service",
            1,
            wrong_trust.digest(),
        )
        .unwrap();
        let mut bad_rng = LabEntropy::from_seed([0x64; 32]);
        assert_eq!(
            HttpExchange::connect_https(
                bad_route,
                &soap_req,
                None,
                "127.0.0.1",
                &wrong_trust,
                NOW_UNIX_NS,
                &mut bad_rng,
                HttpLimits::default(),
                10,
                5_000_000_000,
                &PermitHttp,
            )
            .unwrap_err(),
            HttpError::TlsVerify
        );
        let _ = bad_srv.join();
    }

    struct AllowAllUniFi;
    impl camera_http::Authority for AllowAllUniFi {
        fn permits(&self, _peer: Ipv4Addr, _generation: u64, _op: camera_http::Operation) -> bool {
            true
        }
    }

    #[test]
    fn rc19_unifi_protect_rtsps_and_async_camera_https_tls13_loopback() {
        let pki = build_loopback_pki(0x71);
        let trust = TlsTrustPolicy::from_pinned_leaf_spki(pki.leaf_spki);

        // 1. UniFi Protect RTSPS (tls: true) connects via connect_protect_rtsps_tls13;
        //    plaintext config (tls: false) refuses connect_protect_rtsps_tls13 fail-closed.
        let rtsps_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let rtsps_peer = rtsps_listener.local_addr().unwrap();
        let chain = vec![pki.leaf_der.clone(), pki.ca_der.clone()];
        let leaf_seed = [0x72_u8; 32];
        let rtsps_srv = thread::spawn(move || {
            let (tcp, _) = rtsps_listener.accept().unwrap();
            let mut rng = LabEntropy::from_seed([0x73; 32]);
            let sk = Ed25519SigningKey::from_seed(leaf_seed);
            let mut tls = Tls13Stream::accept_server(tcp, &chain, &sk, &mut rng).unwrap();
            let _ = tls.close_notify();
        });

        let plain_adapter = UniFiProtectLiveAdapter::new(UniFiProtectLiveConfig {
            sensor_id: SensorId::parse("sensor:unifi-tls-test").unwrap(),
            stream_id: StreamId::parse("stream:unifi-tls-test").unwrap(),
            transport: UniFiProtectTransport::ProtectRtsp {
                host: Ipv4Addr::LOCALHOST,
                port: rtsps_peer.port(),
                path: "/high".to_owned(),
                tls: false,
            },
            resource: "unifi:127.0.0.1".to_owned(),
            limits: UniFiProtectLimits::default(),
        })
        .unwrap();
        let mut rng = LabEntropy::from_seed([0x74; 32]);
        assert_eq!(
            plain_adapter
                .connect_protect_rtsps_tls13(
                    StreamKey {
                        ingress: 1,
                        generation: 1,
                        ssrc: 1,
                    },
                    &trust,
                    NOW_UNIX_NS,
                    &mut rng,
                    TcpLimits::default(),
                    10,
                    5_000_000_000,
                    &PermitTcp,
                )
                .unwrap_err()
                .reason,
            TcpError::Configuration
        );

        let rtsps_adapter = UniFiProtectLiveAdapter::new(UniFiProtectLiveConfig {
            sensor_id: SensorId::parse("sensor:unifi-tls-test").unwrap(),
            stream_id: StreamId::parse("stream:unifi-tls-test").unwrap(),
            transport: UniFiProtectTransport::ProtectRtsp {
                host: Ipv4Addr::LOCALHOST,
                port: rtsps_peer.port(),
                path: "/high".to_owned(),
                tls: true,
            },
            resource: "unifi:127.0.0.1".to_owned(),
            limits: UniFiProtectLimits::default(),
        })
        .unwrap();
        let rtsps_link = rtsps_adapter
            .connect_protect_rtsps_tls13(
                StreamKey {
                    ingress: 1,
                    generation: 1,
                    ssrc: 1,
                },
                &trust,
                NOW_UNIX_NS,
                &mut rng,
                TcpLimits::default(),
                10,
                5_000_000_000,
                &PermitTcp,
            )
            .unwrap();
        assert_eq!(rtsps_link.verified_peer_spki(), Some(pki.leaf_spki));
        rtsps_srv.join().unwrap();

        // 2. Direct camera-local HTTPS via AsyncTls13Stream + MeteredIo + camera_http::Owner
        let https_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let https_peer = https_listener.local_addr().unwrap();
        let jpeg: Vec<u8> = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9];
        let jpeg_for_srv = jpeg.clone();
        let https_chain = vec![pki.leaf_der.clone(), pki.ca_der.clone()];
        let https_srv = thread::spawn(move || {
            let (tcp, _) = https_listener.accept().unwrap();
            let mut rng = LabEntropy::from_seed([0x75; 32]);
            let sk = Ed25519SigningKey::from_seed(leaf_seed);
            let mut tls = Tls13Stream::accept_server_with_alpn(
                tcp,
                &https_chain,
                &sk,
                &mut rng,
                Some(b"http/1.1"),
            )
            .unwrap();

            // Helper to read one complete HTTP/1.1 request (headers + Content-Length body)
            let mut pending = Vec::new();
            let mut read_req = |stream: &mut Tls13Stream<std::net::TcpStream>| -> String {
                let mut tmp = [0_u8; 2048];
                loop {
                    if let Some(pos) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head_end = pos + 4;
                        let head_str = String::from_utf8_lossy(&pending[..head_end]).into_owned();
                        let cl: usize = head_str
                            .lines()
                            .find_map(|l| {
                                l.split_once(':')
                                    .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                    .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if pending.len() >= head_end + cl {
                            let req =
                                String::from_utf8_lossy(&pending[..head_end + cl]).into_owned();
                            pending.drain(..head_end + cl);
                            return req;
                        }
                    }
                    let n = stream.read_application_data(&mut tmp).unwrap();
                    assert!(n > 0, "unexpected EOF waiting for HTTP/1.1 request");
                    pending.extend_from_slice(&tmp[..n]);
                }
            };

            let login_req = read_req(&mut tls);
            assert!(login_req.contains("POST /api/1.2/login HTTP/1.1"));
            tls.write_application_data(
                b"HTTP/1.1 200 OK\r\nSet-Cookie: authId=tls13sess; Path=/; HttpOnly\r\nContent-Length: 2\r\n\r\n{}",
            )
            .unwrap();

            let status_req = read_req(&mut tls);
            assert!(
                status_req.contains("GET /api/1.1/status HTTP/1.1"),
                "unexpected status request: {status_req:?}"
            );
            assert!(status_req.contains("Cookie: authId=tls13sess"));
            let status_body = br#"{"board":{},"firmware":{},"controller":{"port":7442}}"#;
            let mut status_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                status_body.len()
            )
            .into_bytes();
            status_resp.extend_from_slice(status_body);
            tls.write_application_data(&status_resp).unwrap();

            let snap_req = read_req(&mut tls);
            assert!(snap_req.contains("GET /snap.jpeg HTTP/1.1"));
            assert!(snap_req.contains("Cookie: authId=tls13sess"));
            let mut snap_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                jpeg_for_srv.len()
            )
            .into_bytes();
            snap_resp.extend_from_slice(&jpeg_for_srv);
            tls.write_application_data(&snap_resp).unwrap();
            let _ = tls.close_notify();
        });

        let resource = format!("unifi-camera:127.0.0.1:{}", https_peer.port());
        let mut budget = BudgetVector::ZERO;
        budget.network_bytes = 16 * 1024 * 1024;
        budget.bytes = 16 * 1024 * 1024;
        let root_spec = RootAuthoritySpec {
            trace_id: "trace:rc19-unifi-https-tls13".into(),
            operation_id: OperationId::parse("operation:rc19-unifi-https-tls13").unwrap(),
            principal: "principal:owner".into(),
            capabilities: vec![
                RuntimeGrant::AdapterNet.as_str().into(),
                RuntimeGrant::AdapterAuth.as_str().into(),
                RuntimeGrant::ObserveStatus.as_str().into(),
                RuntimeGrant::ReadMedia.as_str().into(),
            ],
            deadline: Some(TimestampNs(NOW_UNIX_NS.0 + 30_000_000_000)),
            priority: 10,
            budgets: budget,
            privacy_scope: "privacy:owner-local".into(),
            retention_scope: "retention:owner-local".into(),
            anchor_universe: ContentDigest::sha256(b"site:owner-lan"),
            generation: 1,
        };
        let (mut authority, mut tree) = AuthorityCx::root(
            root_spec,
            RegionId::new("region:rc19-unifi-https-tls13").unwrap(),
            RegionKind::Process,
            budget,
            NOW_UNIX_NS,
        )
        .unwrap();
        let scope_set = BTreeSet::from([resource.clone()]);
        let grants = authority
            .grants()
            .clone()
            .with_scope(RuntimeGrant::AdapterNet, scope_set.clone())
            .with_scope(RuntimeGrant::AdapterAuth, scope_set.clone())
            .with_scope(RuntimeGrant::ObserveStatus, scope_set.clone())
            .with_scope(RuntimeGrant::ReadMedia, scope_set);
        authority.narrow_grants(grants).unwrap();

        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(1, 1)
            .build()
            .unwrap();
        let cfg = UniFiProtectLiveConfig {
            sensor_id: SensorId::parse("sensor:g4-instant-tls13").unwrap(),
            stream_id: StreamId::parse("stream:g4-instant-tls13").unwrap(),
            transport: UniFiProtectTransport::LocalCameraHttpSnapshot {
                camera_ip: Ipv4Addr::LOCALHOST,
                port: https_peer.port(),
                login_endpoint: camera_api::LoginEndpoint::V1_2,
            },
            resource: resource.clone(),
            limits: UniFiProtectLimits::default(),
        };

        let obs = runtime
            .block_on(async {
                let cx = Cx::current().unwrap();
                let spec = TaskSpec {
                    task_id: TaskId::new("task:rc19-unifi-https-tls13").unwrap(),
                    started_at: NOW_UNIX_NS,
                };
                run_owned_async(
                    &mut authority,
                    &mut tree,
                    spec,
                    &cx,
                    async move |task, runtime_cx| {
                        let mut adapter = UniFiProtectLiveAdapter::new(cfg).unwrap();
                        let mut client_rng = LabEntropy::from_seed([0x76; 32]);
                        let async_tls = adapter
                            .connect_camera_https_tls13(
                                task,
                                runtime_cx,
                                &trust,
                                NOW_UNIX_NS,
                                &mut client_rng,
                            )
                            .unwrap();
                        assert_eq!(async_tls.negotiated_alpn(), Some(b"http/1.1".as_slice()));
                        assert_eq!(
                            async_tls.verified_peer_cert().unwrap().leaf_spki_sha256,
                            pki.leaf_spki
                        );

                        let clock = MeteredClock::new(task, runtime_cx, NOW_UNIX_NS).unwrap();
                        let metered =
                            MeteredIo::with_clock(async_tls, clock, &resource, 4096).unwrap();
                        let allow = AllowAllUniFi;
                        let mut owner = camera_http::Owner::new(
                            metered,
                            task,
                            runtime_cx,
                            clock,
                            &allow,
                            Ipv4Addr::LOCALHOST,
                            1,
                            &resource,
                        )
                        .unwrap();
                        owner
                            .login_at(
                                camera_api::LoginEndpoint::V1_2,
                                br#"{"username":"ubnt","password":"fixture-non-secret"}"#,
                                Duration::from_secs(3),
                            )
                            .await
                            .unwrap();
                        let _ = owner.status(Duration::from_secs(3)).await.unwrap();
                        let now = clock.now().unwrap();
                        let capture = CaptureInterval {
                            earliest: NOW_UNIX_NS,
                            latest: now,
                        };
                        let obs = adapter
                            .capture_local_snapshot(
                                &mut owner,
                                task,
                                runtime_cx,
                                capture,
                                now,
                                ClockBasis::HostMonotonic,
                                false,
                            )
                            .await
                            .unwrap();
                        let done_at = clock.now().unwrap();
                        let _ = owner;
                        TaskCompletion {
                            output: obs,
                            outcome: TaskOutcome::Success,
                            completed_at: done_at,
                        }
                    },
                )
                .await
                .unwrap()
            })
            .output;

        https_srv.join().unwrap();
        assert_eq!(obs.origin, UniFiCaptureOrigin::LocalCameraSnapshot);
        assert_eq!(obs.source_bytes, jpeg);
        assert_eq!(
            obs.capsule.source_digest,
            ContentDigest::sha256(&jpeg)
        );

        // Sanity check that EntropySource is usable and unused-import lint stays quiet
        let mut check_rng = LabEntropy::from_seed([0x01; 32]);
        let mut b = [0_u8; 4];
        check_rng.fill_bytes(&mut b).unwrap();
        assert_ne!(b, [0_u8; 4]);
    }
}
