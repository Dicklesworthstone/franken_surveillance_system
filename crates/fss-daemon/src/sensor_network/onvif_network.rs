#![forbid(unsafe_code)]
//! Live pure-Rust ONVIF HTTPS/HTTP Media1/Media2 SOAP, PullPoint `VendorClaimed` event
//! ingestion, and leased two-phase PTZ wire controller (`RC-08`; `FSS-046`, `FSS-050`, `INV-005`,
//! `INV-024`, `INV-054`, `NEG-003`).
//!
//! Semantic plane: `"authority"`.
//!
//! ## Architectural guarantees
//! - **Unified `RC-19` TLS 1.3 WebPKI/SPKI verification:** HTTPS ONVIF endpoints verify the peer
//!   certificate chain/SPKI via `fss_reference::net::tls13::connect_tls13_tcp`. Plaintext HTTP is
//!   only used when explicitly configured on `http://` LAN/loopback routes.
//! - **Strict `VendorClaimed` provenance isolation (`FSS-046`):** Every ONVIF PullPoint motion or
//!   analytics event is tagged strictly [`ProvenanceClass::VendorClaimed`] and can NEVER be
//!   promoted to [`ProvenanceClass::Observed`] or trigger effects directly.
//! - **Full leased PTZ lifecycle (`FSS-050`):** Composes `fss_reference::onvif::ptz_lease` with
//!   `LeaseRegistry`, `EffectCoordinator`, `INV-054` privacy keepout zones, and real HTTPS/HTTP
//!   SOAP `AbsoluteMove` + `GetStatus` readback verification (`prepare -> revalidate -> commit ->
//!   adapter_accepted -> observe -> verified/failed/indeterminate`).

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use fss_core::{
    ContentDigest, IdempotencyKey, OperationId, ProvenanceClass, RegionTree, ResourcePressure,
    SensorId, TimestampNs,
};
use fss_reference::net::tls13::{Tls13ClientConfig, TlsTrustPolicy, connect_tls13_tcp};
use fss_reference::onvif::ptz_lease::{
    PtzEffectReceipt, PtzLeaseError, PtzSafetyPolicy, acquire_ptz_lease, commit_ptz_move,
    observe_and_verify_ptz_status, prepare_ptz_move, record_ptz_adapter_accepted,
    record_ptz_indeterminate,
};
use fss_reference::onvif::wire::{
    EventDocument, MediaVersion, PropertyOperation, PtzPositionPpm, SoapRequest,
    create_pull_point_request, get_media2_profiles_request, get_media2_stream_uri_request,
    get_profiles_request, get_stream_uri_request, parse_media2_profiles, parse_media2_stream_uri,
    parse_profiles, parse_pull_messages_response, parse_pull_point_subscription, parse_stream_uri,
    parse_unsubscribe_response, ptz_get_status_request, pull_messages_request,
    unsubscribe_pull_point_request,
};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::effect::EffectCoordinator;
use fss_runtime::lease::{Lease, LeaseRegistry};
use fss_vault::EntropySource;

/// Default bounded I/O timeout for ONVIF SOAP HTTP/HTTPS calls (`5 s`).
pub const DEFAULT_ONVIF_SOAP_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum ONVIF SOAP HTTP response size accepted (`256 KiB`).
const MAX_ONVIF_HTTP_RESPONSE_BYTES: usize = 256 * 1024;

/// Transport binding for live ONVIF SOAP calls (verified `RC-19` TLS 1.3 HTTPS or explicit LAN HTTP).
#[derive(Clone, Debug)]
pub enum OnvifSoapTransport {
    /// Verified RFC 8446 TLS 1.3 over TCP with explicit SPKI/CA trust policy.
    HttpsTls13 {
        /// Target camera socket address.
        peer: SocketAddr,
        /// Exact SNI hostname or IP verified against SANs.
        server_name: String,
        /// Fail-closed WebPKI / SPKI trust policy.
        trust: TlsTrustPolicy,
        /// Per-request I/O timeout.
        timeout: Duration,
    },
    /// Owner-approved plaintext LAN HTTP (refused if caller expects HTTPS).
    PlaintextLanHttp {
        /// Target camera socket address.
        peer: SocketAddr,
        /// HTTP `Host` header authority.
        host_header: String,
        /// Per-request I/O timeout.
        timeout: Duration,
    },
}

/// Strictly `VendorClaimed` event derived from an ONVIF PullPoint `PullMessagesResponse`.
///
/// NEVER carries `ProvenanceClass::Observed` and NEVER grants downstream effect authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnvifVendorClaimedEvent {
    /// Camera sensor identifier.
    pub sensor_id: SensorId,
    /// Namespace-qualified ONVIF event topic path (e.g., `RuleEngine/CellMotionDetector/Motion`).
    pub topic_path: String,
    /// Optional ONVIF property lifecycle (`Initialized`, `Changed`, `Deleted`).
    pub property_operation: Option<PropertyOperation>,
    /// Device-declared UTC lexical timestamp (vendor claim, NOT trusted host clock).
    pub vendor_utc_time: String,
    /// SHA-256 digest of the complete retained `PullMessagesResponse` SOAP XML.
    pub source_soap_digest: ContentDigest,
    /// Always [`ProvenanceClass::VendorClaimed`] — NEVER promoted to `Observed`!
    pub provenance: ProvenanceClass,
    /// Host receive timestamp when this SOAP batch was admitted.
    pub host_received_ns: TimestampNs,
}

/// Summary of an ONVIF Media1/Media2 discovery + stream URI resolution exchange.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnvifMediaDiscoveryResult {
    /// Selected media service version (`Media1` or `Media2`).
    pub version: MediaVersion,
    /// Selected ONVIF profile token.
    pub profile_token: String,
    /// Advertised RTSP/RTSPS stream URI from `GetStreamUriResponse`.
    pub stream_uri: String,
    /// Verified leaf SPKI SHA-256 when connected over `HttpsTls13`.
    pub verified_spki: Option<ContentDigest>,
}

/// Typed fail-closed errors for live ONVIF Media, PullPoint, and PTZ operations.
#[derive(Clone, Debug, PartialEq)]
pub enum OnvifLiveError {
    /// TLS handshake or certificate/SPKI verification failed.
    TlsVerify(String),
    /// Remote HTTP non-200 status or malformed response.
    HttpStatus(u16),
    /// Underlying network I/O error or timeout.
    Io(String),
    /// ONVIF SOAP XML parse/build error.
    Wire(String),
    /// Leased PTZ safety, keepout, fence, or verification failure (`FSS-050`).
    Ptz(PtzLeaseError),
    /// Camera returned zero admissible media profiles.
    NoMediaProfile,
}

impl fmt::Display for OnvifLiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ONVIF live adapter error: {self:?}")
    }
}

impl std::error::Error for OnvifLiveError {}

impl From<PtzLeaseError> for OnvifLiveError {
    fn from(err: PtzLeaseError) -> Self {
        Self::Ptz(err)
    }
}

/// Sends one ONVIF SOAP 1.2 request over [`OnvifSoapTransport`] and returns `(response_xml, verified_spki)`.
pub fn execute_onvif_soap(
    transport: &OnvifSoapTransport,
    path: &str,
    soap: &SoapRequest,
    now_unix_ns: TimestampNs,
    entropy: &mut dyn EntropySource,
) -> Result<(Vec<u8>, Option<ContentDigest>), OnvifLiveError> {
    let body = soap.body();
    let host_header = match transport {
        OnvifSoapTransport::HttpsTls13 { server_name, .. } => server_name.as_str(),
        OnvifSoapTransport::PlaintextLanHttp { host_header, .. } => host_header.as_str(),
    };
    let mut wire = Vec::with_capacity(256 + body.len());
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(body);

    match transport {
        OnvifSoapTransport::HttpsTls13 {
            peer,
            server_name,
            trust,
            timeout,
        } => {
            let mut tls = connect_tls13_tcp(
                *peer,
                &Tls13ClientConfig {
                    server_name,
                    trust,
                    alpn_protocols: &[b"http/1.1"],
                    connect_timeout: *timeout,
                    now_unix_ns,
                    nonblocking_after_handshake: false,
                },
                entropy,
            )
            .map_err(|e| OnvifLiveError::TlsVerify(e.to_string()))?;
            let spki = tls.verified_peer_cert().map(|c| c.leaf_spki_sha256);
            tls.write_application_data(&wire)
                .map_err(|e| OnvifLiveError::Io(e.to_string()))?;
            let (status, resp_body) = read_soap_http_response(&mut tls)?;
            let _ = tls.close_notify();
            if status != 200 {
                return Err(OnvifLiveError::HttpStatus(status));
            }
            Ok((resp_body, spki))
        }
        OnvifSoapTransport::PlaintextLanHttp { peer, timeout, .. } => {
            let mut tcp = TcpStream::connect_timeout(peer, *timeout)
                .map_err(|e| OnvifLiveError::Io(e.to_string()))?;
            let _ = tcp.set_read_timeout(Some(*timeout));
            let _ = tcp.set_write_timeout(Some(*timeout));
            tcp.write_all(&wire)
                .map_err(|e| OnvifLiveError::Io(e.to_string()))?;
            tcp.flush().map_err(|e| OnvifLiveError::Io(e.to_string()))?;
            let (status, resp_body) = read_soap_http_response(&mut tcp)?;
            if status != 200 {
                return Err(OnvifLiveError::HttpStatus(status));
            }
            Ok((resp_body, None))
        }
    }
}

/// Discovers ONVIF Media1 or Media2 profiles and resolves the stream URI over verified HTTPS/HTTP.
pub fn discover_onvif_media_stream(
    transport: &OnvifSoapTransport,
    media_path: &str,
    version: MediaVersion,
    now_unix_ns: TimestampNs,
    entropy: &mut dyn EntropySource,
) -> Result<OnvifMediaDiscoveryResult, OnvifLiveError> {
    match version {
        MediaVersion::Media1 => {
            let (profiles_xml, spki) = execute_onvif_soap(
                transport,
                media_path,
                &get_profiles_request(),
                now_unix_ns,
                entropy,
            )?;
            let profiles =
                parse_profiles(&profiles_xml).map_err(|e| OnvifLiveError::Wire(e.to_string()))?;
            let first = profiles.first().ok_or(OnvifLiveError::NoMediaProfile)?;
            let uri_req = get_stream_uri_request(&first.token)
                .map_err(|e| OnvifLiveError::Wire(e.to_string()))?;
            let (uri_xml, spki2) =
                execute_onvif_soap(transport, media_path, &uri_req, now_unix_ns, entropy)?;
            let parsed_uri =
                parse_stream_uri(&uri_xml).map_err(|e| OnvifLiveError::Wire(e.to_string()))?;
            Ok(OnvifMediaDiscoveryResult {
                version,
                profile_token: first.token.clone(),
                stream_uri: parsed_uri.uri,
                verified_spki: spki2.or(spki),
            })
        }
        MediaVersion::Media2 => {
            let (profiles_xml, spki) = execute_onvif_soap(
                transport,
                media_path,
                &get_media2_profiles_request(),
                now_unix_ns,
                entropy,
            )?;
            let profiles = parse_media2_profiles(&profiles_xml)
                .map_err(|e| OnvifLiveError::Wire(e.to_string()))?;
            let first = profiles.first().ok_or(OnvifLiveError::NoMediaProfile)?;
            let uri_req = get_media2_stream_uri_request(&first.token)
                .map_err(|e| OnvifLiveError::Wire(e.to_string()))?;
            let (uri_xml, spki2) =
                execute_onvif_soap(transport, media_path, &uri_req, now_unix_ns, entropy)?;
            let parsed_uri = parse_media2_stream_uri(&uri_xml)
                .map_err(|e| OnvifLiveError::Wire(e.to_string()))?;
            Ok(OnvifMediaDiscoveryResult {
                version,
                profile_token: first.token.clone(),
                stream_uri: parsed_uri.uri,
                verified_spki: spki2.or(spki),
            })
        }
    }
}

/// Runs one bounded ONVIF PullPoint cycle (`CreatePullPointSubscription` -> `PullMessages` ->
/// `Unsubscribe`) over verified HTTPS/HTTP and returns strictly `ProvenanceClass::VendorClaimed`
/// events (NEVER `ProvenanceClass::Observed`).
#[allow(clippy::too_many_arguments)]
pub fn poll_onvif_pullpoint_vendor_events(
    transport: &OnvifSoapTransport,
    events_path: &str,
    sensor_id: &SensorId,
    now_unix_ns: TimestampNs,
    entropy: &mut dyn EntropySource,
) -> Result<Vec<OnvifVendorClaimedEvent>, OnvifLiveError> {
    let events_uri = match transport {
        OnvifSoapTransport::HttpsTls13 {
            peer, server_name, ..
        } => format!("https://{server_name}:{}{events_path}", peer.port()),
        OnvifSoapTransport::PlaintextLanHttp {
            peer, host_header, ..
        } => {
            if host_header.contains(':') {
                format!("http://{host_header}{events_path}")
            } else {
                format!("http://{host_header}:{}{events_path}", peer.port())
            }
        }
    };
    let create_req = create_pull_point_request(&events_uri, 60)
        .map_err(|e| OnvifLiveError::Wire(e.to_string()))?;
    let (create_xml, _) =
        execute_onvif_soap(transport, events_path, &create_req, now_unix_ns, entropy)?;
    let sub = parse_pull_point_subscription(&create_xml)
        .map_err(|e| OnvifLiveError::Wire(e.to_string()))?;
    let sub_path = extract_path_only(sub.endpoint());

    let pull_req =
        pull_messages_request(&sub, 5, 32).map_err(|e| OnvifLiveError::Wire(e.to_string()))?;
    let (pull_xml, _) = execute_onvif_soap(transport, &sub_path, &pull_req, now_unix_ns, entropy)?;
    let source_soap_digest = ContentDigest::sha256(&pull_xml);
    let doc: EventDocument =
        parse_pull_messages_response(&pull_xml).map_err(|e| OnvifLiveError::Wire(e.to_string()))?;

    // Explicitly clean up the remote subscription before returning.
    let unsub_req =
        unsubscribe_pull_point_request(&sub).map_err(|e| OnvifLiveError::Wire(e.to_string()))?;
    let (unsub_xml, _) =
        execute_onvif_soap(transport, &sub_path, &unsub_req, now_unix_ns, entropy)?;
    parse_unsubscribe_response(&unsub_xml).map_err(|e| OnvifLiveError::Wire(e.to_string()))?;

    let mut out = Vec::with_capacity(doc.notifications.len());
    for notif in doc.notifications {
        let topic_path = notif.topic.path.join("/");
        out.push(OnvifVendorClaimedEvent {
            sensor_id: sensor_id.clone(),
            topic_path,
            property_operation: notif.property_operation,
            vendor_utc_time: notif.utc_time,
            source_soap_digest,
            // HARD INVARIANT (FSS-046): camera vendor events NEVER upgrade to Observed!
            provenance: ProvenanceClass::VendorClaimed,
            host_received_ns: now_unix_ns,
        });
    }
    Ok(out)
}

/// Live wire executor wrapping `fss_reference::onvif::ptz_lease` (`FSS-050`) over verified
/// HTTPS/HTTP ONVIF PTZ SOAP endpoints.
pub struct OnvifLivePtzController {
    transport: OnvifSoapTransport,
    ptz_path: String,
    policy: PtzSafetyPolicy,
}

impl OnvifLivePtzController {
    /// Creates a new live PTZ controller after validating `policy` (soft limits + `INV-054`
    /// privacy keepout zones) fail-closed.
    pub fn new(
        transport: OnvifSoapTransport,
        ptz_path: impl Into<String>,
        policy: PtzSafetyPolicy,
    ) -> Result<Self, OnvifLiveError> {
        policy.validate()?;
        Ok(Self {
            transport,
            ptz_path: ptz_path.into(),
            policy,
        })
    }

    /// Acquires an exclusive PTZ lease in `leases` bound to `policy`.
    pub fn acquire_lease(
        &self,
        leases: &mut LeaseRegistry,
        holder_region: &str,
        ttl_ns: u64,
        now: TimestampNs,
    ) -> Result<Lease, OnvifLiveError> {
        Ok(acquire_ptz_lease(
            leases,
            &self.policy,
            holder_region,
            ttl_ns,
            now,
        )?)
    }

    /// Executes the full canonical two-phase leased PTZ move over the live ONVIF SOAP wire:
    /// `prepare -> revalidate/commit -> AbsoluteMove -> adapter_accepted -> GetStatus* -> verified`.
    ///
    /// - Refuses expired leases, stale fences (concurrent operator override), out-of-range targets,
    ///   and `INV-054` privacy keepout zones BEFORE dispatch!
    /// - Preserves `EffectState::Indeterminate` on transport/ACK timeout without blindly resending!
    /// - Verifies final `IDLE` coordinates within `position_tolerance_ppm` before returning
    ///   a sealed [`PtzEffectReceipt`].
    #[allow(clippy::too_many_arguments)]
    pub fn execute_leased_absolute_move(
        &self,
        coordinator: &mut EffectCoordinator,
        authority: &AuthorityCx,
        tree: &mut RegionTree,
        leases: &mut LeaseRegistry,
        operation: &OperationId,
        idempotency_key: IdempotencyKey,
        target: PtzPositionPpm,
        fence: u64,
        now: TimestampNs,
        commit_now: TimestampNs,
        max_status_polls: usize,
        pressure: ResourcePressure,
        entropy: &mut dyn EntropySource,
    ) -> Result<PtzEffectReceipt, OnvifLiveError> {
        // Phase 1: Prepare (checks soft limits, INV-054 keepout zones, PtzPrepare grant, active lease).
        let prepared = prepare_ptz_move(
            coordinator,
            authority,
            tree,
            leases,
            &self.policy,
            operation,
            idempotency_key,
            target,
            fence,
            now,
            pressure,
        )?;

        // Phase 2: Revalidate & Commit (rechecks keepout zones, policy digest, PtzCommit grant,
        // active non-expired lease & monotone fence at commit_now!).
        let mut committed = commit_ptz_move(
            coordinator,
            authority,
            tree,
            leases,
            &self.policy,
            prepared,
            commit_now,
            pressure,
        )?;

        // Phase 3: Dispatch single-use AbsoluteMove SOAP over verified HTTPS/HTTP.
        let move_xml = match execute_onvif_soap(
            &self.transport,
            &self.ptz_path,
            &committed.soap_request,
            commit_now,
            entropy,
        ) {
            Ok((xml, _)) => xml,
            Err(io_err) => {
                // Lost ACK / timeout after dispatch -> Indeterminate (NEVER blind resend!).
                let (_retained, receipt) = record_ptz_indeterminate(
                    coordinator,
                    tree,
                    authority,
                    committed,
                    &format!("PTZ AbsoluteMove transport uncertain: {io_err}"),
                    commit_now,
                )?;
                return Ok(receipt);
            }
        };
        let _accept_digest = record_ptz_adapter_accepted(
            coordinator,
            &mut committed,
            &move_xml,
            TimestampNs(commit_now.0 + 1_000_000),
        )?;

        // Phase 4: Independently observe & verify physical settlement via GetStatus!
        let status_req = ptz_get_status_request(&self.policy.profile_token)
            .map_err(|e| OnvifLiveError::Wire(e.to_string()))?;
        let polls = max_status_polls.max(1);
        for poll_idx in 0..polls {
            let poll_ts = TimestampNs(commit_now.0 + ((poll_idx as i128) + 2) * 10_000_000);
            let (status_xml, _) = match execute_onvif_soap(
                &self.transport,
                &self.ptz_path,
                &status_req,
                poll_ts,
                entropy,
            ) {
                Ok(res) => res,
                Err(io_err) => {
                    let (_retained, receipt) = record_ptz_indeterminate(
                        coordinator,
                        tree,
                        authority,
                        committed,
                        &format!("PTZ GetStatus poll failed: {io_err}"),
                        poll_ts,
                    )?;
                    return Ok(receipt);
                }
            };
            // Check whether camera is still MOVING before consuming `committed` into verification.
            let parsed_status =
                fss_reference::onvif::wire::parse_ptz_get_status_response(&status_xml)
                    .map_err(|e| OnvifLiveError::Wire(e.to_string()))?;
            if parsed_status.is_moving() && poll_idx + 1 < polls {
                continue;
            }
            let receipt = observe_and_verify_ptz_status(
                coordinator,
                tree,
                authority,
                &self.policy,
                committed,
                &status_xml,
                poll_ts,
            )?;
            receipt.verify()?;
            return Ok(receipt);
        }

        Err(OnvifLiveError::Wire(
            "PTZ status poll loop exhausted".to_owned(),
        ))
    }
}

fn read_soap_http_response(stream: &mut impl Read) -> Result<(u16, Vec<u8>), OnvifLiveError> {
    let mut raw = Vec::new();
    let mut buf = [0_u8; 4096];
    let mut expected_total: Option<usize> = None;
    while raw.len() < MAX_ONVIF_HTTP_RESPONSE_BYTES {
        if let Some(total) = expected_total
            && raw.len() >= total
        {
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if expected_total.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let head = String::from_utf8_lossy(&raw[..pos]);
                    for line in head.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                            && let Ok(len) = v.trim().parse::<usize>()
                        {
                            expected_total = Some(pos + 4 + len);
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(OnvifLiveError::Io(e.to_string())),
        }
    }
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(OnvifLiveError::Io(
            "malformed ONVIF HTTP response (missing CRLFCRLF)".to_owned(),
        ));
    };
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| OnvifLiveError::Io("malformed ONVIF HTTP status line".to_owned()))?;
    let end = expected_total.unwrap_or(raw.len()).min(raw.len());
    Ok((status, raw[split + 4..end].to_vec()))
}

fn extract_path_only(uri: &str) -> String {
    let rest = uri.split_once("://").map_or(uri, |(_, r)| r);
    match rest.find('/') {
        Some(pos) => rest[pos..].to_owned(),
        None => "/".to_owned(),
    }
}
