#![forbid(unsafe_code)]
//! Pure-Rust S3 / Cloudflare R2 / Backblaze B2 compatible cold pack transport boundary.
//!
//! Security and authority invariants:
//! - Explicit pinned `SocketAddr` + `Host` + operator `endpoint_approval` digest; ZERO ambient DNS.
//! - Zero redirects (HTTP 3xx responses fail closed).
//! - Explicit `AdapterFamily::ArchiveS3` [`SecretScope`] credentials held in [`SecretBytes`] /
//!   [`Zeroizing`]; ZERO ambient environment variable or filesystem credential discovery.
//! - ZERO credentials, signing keys, or raw provider bodies in error messages or `Debug` output.

use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm, TimestampNs};
use fss_vault::{
    AdapterFamily, REDACTED_SECRET_DISPLAY, SecretAccessCx, SecretBytes, SecretId, SecretOperation,
    SecretScope, SecretStore,
};
use zeroize::Zeroizing;

use crate::archive::manifest::ColdProviderKind;
use crate::archive::s3_wire::{
    HttpReply, build_complete_multipart_xml, build_sigv4_request_head, canonical_query,
    encode_base64, parse_flat_s3_xml, read_http1_response, validate_object_key, write_socket_all,
};
use crate::error::PackError;

/// Canonical digest domain binding an explicitly approved local plaintext cold S3/R2/B2 endpoint route.
pub const PACK_COLD_ENDPOINT_DOMAIN: &str = "fss.pack.cold_endpoint.v1";
/// Canonical digest domain binding an explicitly approved HTTPS TLS 1.3 cold S3/R2/B2 endpoint route.
pub const PACK_COLD_HTTPS_ENDPOINT_DOMAIN: &str = "fss.pack.cold_https_endpoint.v1";

/// S3 Object Lock WORM retention mode signed on cold archive uploads (`x-amz-object-lock-mode`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ColdObjectLockMode {
    /// Governance mode (`GOVERNANCE`).
    Governance,
    /// Compliance mode (`COMPLIANCE`).
    Compliance,
}

impl ColdObjectLockMode {
    /// Parses exact uppercase S3 Object Lock mode spelling (`GOVERNANCE` or `COMPLIANCE`).
    pub fn parse(raw: &str) -> Result<Self, PackError> {
        match raw {
            "GOVERNANCE" => Ok(Self::Governance),
            "COMPLIANCE" => Ok(Self::Compliance),
            _ => Err(PackError::InvalidConfig {
                detail: "invalid Object Lock mode (expected GOVERNANCE or COMPLIANCE)".to_owned(),
            }),
        }
    }

    /// Canonical AWS S3 header value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Governance => "GOVERNANCE",
            Self::Compliance => "COMPLIANCE",
        }
    }
}

/// Optional S3 Object Lock WORM retention policy (`YYYY-MM-DDTHH:MM:SSZ`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ColdObjectLockPolicy {
    mode: ColdObjectLockMode,
    retain_until_utc: String,
    retain_until_unix_s: i64,
}

impl ColdObjectLockPolicy {
    /// Validates and constructs an Object Lock retention policy.
    pub fn new(mode: ColdObjectLockMode, retain_until_utc: &str) -> Result<Self, PackError> {
        let Some(retain_until_unix_s) = parse_iso8601_utc_second(retain_until_utc) else {
            return Err(PackError::InvalidConfig {
                detail:
                    "invalid Object Lock retain-until timestamp (expected YYYY-MM-DDTHH:MM:SSZ)"
                        .to_owned(),
            });
        };
        Ok(Self {
            mode,
            retain_until_utc: retain_until_utc.to_owned(),
            retain_until_unix_s,
        })
    }

    /// Configured WORM mode.
    #[must_use]
    pub const fn mode(&self) -> ColdObjectLockMode {
        self.mode
    }

    /// Validated `YYYY-MM-DDTHH:MM:SSZ` retention timestamp.
    #[must_use]
    pub fn retain_until_utc(&self) -> &str {
        &self.retain_until_utc
    }

    /// Exact Unix UTC second corresponding to `retain_until_utc`.
    #[must_use]
    pub const fn retain_until_unix_s(&self) -> i64 {
        self.retain_until_unix_s
    }

    /// Verifies that `retain_until_utc` is strictly in the future relative to `now_ns`.
    pub fn ensure_in_future(&self, now_ns: TimestampNs) -> Result<(), PackError> {
        let now_s = now_ns.0.div_euclid(1_000_000_000);
        if i128::from(self.retain_until_unix_s) <= now_s {
            return Err(PackError::InvalidConfig {
                detail: "Object Lock retain-until timestamp must be strictly in the future"
                    .to_owned(),
            });
        }
        Ok(())
    }

    fn push_headers(&self, target: &mut Vec<(&'static str, String)>) {
        target.push(("x-amz-object-lock-mode", self.mode.as_str().to_owned()));
        target.push((
            "x-amz-object-lock-retain-until-date",
            self.retain_until_utc.clone(),
        ));
    }
}

fn parse_iso8601_utc_second(raw: &str) -> Option<i64> {
    let b = raw.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let parse_u32 = |slice: &[u8]| -> Option<u32> {
        std::str::from_utf8(slice)
            .ok()
            .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse::<u32>().ok())
    };
    let (year, month, day, hour, minute, second) = (
        parse_u32(&b[0..4])?,
        parse_u32(&b[5..7])?,
        parse_u32(&b[8..10])?,
        parse_u32(&b[11..13])?,
        parse_u32(&b[14..16])?,
        parse_u32(&b[17..19])?,
    );
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day < 1 || day > max_day {
        return None;
    }
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_numeric_or_hex_label(label: &str) -> bool {
    !label.is_empty()
        && (label.bytes().all(|b| b.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())))
}

fn is_valid_dns_hostname(lower: &str) -> bool {
    if lower.is_empty()
        || lower.len() > 253
        || lower.starts_with('.')
        || lower.ends_with('.')
        || lower.contains("..")
    {
        return false;
    }
    let Some(last) = lower.rsplit('.').next() else {
        return false;
    };
    !is_numeric_or_hex_label(last) && lower.split('.').all(is_valid_dns_label)
}

fn is_ipv4_like_bucket(bucket: &str) -> bool {
    let mut parts = 0_usize;
    for part in bucket.split('.') {
        parts += 1;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    parts == 4
}

fn is_valid_bucket_name(bucket: &str) -> bool {
    (3..=63).contains(&bucket.len())
        && bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
        && bucket.as_bytes()[0].is_ascii_alphanumeric()
        && bucket.as_bytes()[bucket.len() - 1].is_ascii_alphanumeric()
        && !bucket.contains("..")
        && !bucket.contains(".-")
        && !bucket.contains("-.")
        && !is_ipv4_like_bucket(bucket)
}

fn is_valid_port_str(port_part: &str) -> bool {
    !port_part.is_empty()
        && !port_part.starts_with('0')
        && port_part.bytes().all(|b| b.is_ascii_digit())
        && port_part.parse::<u16>().is_ok_and(|p| p != 0)
}

fn is_valid_etag(etag: &str) -> bool {
    !etag.is_empty() && etag.len() <= 1024 && !etag.chars().any(char::is_control)
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    let normalized = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    match normalized {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    }
}

/// Normalizes an HTTPS host input: strips `[...]` ONLY for valid IPv6 literals, rejects
/// unspecified/multicast/broadcast (and IPv4-mapped equivalents) IPs, canonicalizes IP literals,
/// and lowercases validated DNS hostnames (rejecting numeric/hex rightmost labels).
fn normalize_https_host(raw: &str) -> Option<(String, bool)> {
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    if let Some(after_open) = raw.strip_prefix('[') {
        let inner = after_open.strip_suffix(']')?;
        let ip = inner.parse::<Ipv6Addr>().ok()?;
        let addr = IpAddr::V6(ip);
        if is_forbidden_ip(addr) {
            return None;
        }
        return Some((ip.to_string(), true));
    }
    if raw.contains('[') || raw.contains(']') {
        return None;
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        if is_forbidden_ip(ip) {
            return None;
        }
        return Some((ip.to_string(), matches!(ip, IpAddr::V6(_))));
    }
    let lower = raw.to_ascii_lowercase();
    is_valid_dns_hostname(&lower).then_some((lower, false))
}

fn validate_region(region: &str) -> bool {
    let b = region.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && !region.contains("--")
}

fn parse_plaintext_host_port(raw: &str) -> Option<&str> {
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    if let Some(after_open) = raw.strip_prefix('[') {
        let (inner, rest) = after_open.split_once(']')?;
        inner.parse::<Ipv6Addr>().ok()?;
        if rest.is_empty() {
            return Some(inner);
        }
        let port_part = rest.strip_prefix(':')?;
        return is_valid_port_str(port_part).then_some(inner);
    }
    if raw.contains('[') || raw.contains(']') {
        return None;
    }
    let host_part = if let Some((host_part, port_part)) = raw.rsplit_once(':') {
        if host_part.is_empty() || host_part.contains(':') || !is_valid_port_str(port_part) {
            return None;
        }
        host_part
    } else {
        raw
    };
    if host_part.parse::<Ipv4Addr>().is_ok()
        || is_valid_dns_hostname(&host_part.to_ascii_lowercase())
    {
        Some(host_part)
    } else {
        None
    }
}

/// Bucket addressing style for S3/R2/B2 HTTP requests and SigV4 canonicalization.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ColdS3AddressingStyle {
    /// Path-style addressing (`Host: <host>[:<port>]`, target `/<bucket>/<key>`).
    #[default]
    PathStyle,
    /// Virtual-hosted-style addressing (`Host: <bucket>.<host>[:<port>]`, target `/<key>`).
    VirtualHosted,
}

impl ColdS3AddressingStyle {
    /// Parses CLI/config addressing style (`path` or `virtual-hosted`).
    pub fn parse(raw: &str) -> Result<Self, PackError> {
        match raw {
            "path" | "path-style" | "path_style" => Ok(Self::PathStyle),
            "virtual-hosted" | "virtual_hosted" => Ok(Self::VirtualHosted),
            _ => Err(PackError::InvalidConfig {
                detail: "invalid S3 addressing style (expected path or virtual-hosted)".to_owned(),
            }),
        }
    }

    /// Canonical CLI/JSON representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PathStyle => "path",
            Self::VirtualHosted => "virtual-hosted",
        }
    }
}

/// Typed transport addressing mode for [`ColdS3Endpoint`] (no synthetic `0.0.0.0` placeholder peers).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ColdEndpointTransport {
    /// Approved loopback/private/link-local plaintext HTTP/1.1 with pinned socket peer.
    PlaintextLocal {
        /// Pinned non-public peer socket address.
        peer: SocketAddr,
    },
    /// Verified RFC 8446 TLS 1.3 HTTPS with optional pinned socket peer or bounded DNS lookup.
    HttpsTls13 {
        /// Optional pinned socket address (`None` resolves `(sni_host, port)` at connect time).
        pinned_peer: Option<SocketAddr>,
        /// Target TCP port (`1..=65535`).
        port: u16,
        /// Normalized lowercase DNS hostname or bare IP literal (no brackets or `:port`).
        sni_host: String,
    },
}

/// Bidirectional stream returned by a [`ColdStreamConnector`] (for example verified TLS 1.3).
pub trait ColdStream: Read + Write + Send {}
impl<T: Read + Write + Send> ColdStream for T {}

/// Pluggable transport connector keeping `fss-pack` free of upper-layer TLS crate dependencies.
pub trait ColdStreamConnector: Send + Sync {
    /// Connects to `endpoint` with enforced `connect_timeout`, `io_timeout`, and verification `now_ns`.
    fn connect(
        &self,
        endpoint: &ColdS3Endpoint,
        connect_timeout: Duration,
        io_timeout: Duration,
        now_ns: TimestampNs,
    ) -> Result<Box<dyn ColdStream>, PackError>;
}

/// Explicitly approved S3 / Cloudflare R2 / Backblaze B2 compatible cold endpoint.
///
/// Local plaintext routes require a loopback/private/link-local pinned `SocketAddr`.
/// HTTPS routes allow public IPs and validated DNS hostnames when paired with an explicit TLS
/// [`ColdStreamConnector`].
#[derive(Clone)]
pub struct ColdS3Endpoint {
    provider: ColdProviderKind,
    transport: ColdEndpointTransport,
    addressing_style: ColdS3AddressingStyle,
    base_host: String,
    host: String,
    region: String,
    bucket: String,
    trust_binding: Option<ContentDigest>,
    endpoint_approval: ContentDigest,
    endpoint_digest: ContentDigest,
}

impl ColdS3Endpoint {
    /// Validates and constructs an explicitly approved local/loopback/private cold S3 endpoint.
    pub fn new_local_approved(
        provider: ColdProviderKind,
        peer: SocketAddr,
        host: &str,
        region: &str,
        bucket: &str,
        endpoint_approval: ContentDigest,
    ) -> Result<Self, PackError> {
        let is_local = match peer.ip() {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => {
                ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
            }
        };
        if !is_local || is_forbidden_ip(peer.ip()) {
            return Err(PackError::ArchiveTransport {
                detail: "plaintext HTTP/1.1 cold transport refuses non-local peer IP".to_owned(),
            });
        }
        Self::build_validated(provider, peer, host, region, bucket, endpoint_approval)
    }

    /// Validates and constructs an explicitly approved HTTPS (TLS 1.3) cold S3/R2/B2 endpoint
    /// supporting public IPv4/IPv6 addresses and DNS hostnames. Requires pairing with a TLS
    /// [`ColdStreamConnector`] via [`S3CompatiblePackTransport::with_connector`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_https_approved(
        provider: ColdProviderKind,
        pinned_peer: Option<SocketAddr>,
        host: &str,
        port: u16,
        region: &str,
        bucket: &str,
        trust_binding: ContentDigest,
        endpoint_approval: ContentDigest,
    ) -> Result<Self, PackError> {
        let Some((normalized, is_ipv6)) = normalize_https_host(host) else {
            return Err(PackError::InvalidConfig {
                detail: "invalid HTTPS cold S3/R2/B2 hostname or forbidden IP address".to_owned(),
            });
        };
        if port == 0
            || pinned_peer.is_some_and(|addr| addr.port() != port || is_forbidden_ip(addr.ip()))
            || !validate_region(region)
            || !is_valid_bucket_name(bucket)
            || trust_binding.algorithm() != DigestAlgorithm::Sha256
            || trust_binding.is_laboratory()
            || trust_binding.bytes() == [0_u8; 32]
            || endpoint_approval.algorithm() != DigestAlgorithm::Sha256
            || endpoint_approval.is_laboratory()
            || endpoint_approval.bytes() == [0_u8; 32]
        {
            return Err(PackError::InvalidConfig {
                detail: "invalid HTTPS cold S3/R2/B2 endpoint configuration, trust binding, or approval digest"
                    .to_owned(),
            });
        }
        let host_header = match (is_ipv6, port) {
            (true, 443) => format!("[{normalized}]"),
            (true, p) => format!("[{normalized}]:{p}"),
            (false, 443) => normalized.clone(),
            (false, p) => format!("{normalized}:{p}"),
        };
        if host_header.len() > 253 {
            return Err(PackError::InvalidConfig {
                detail: "HTTPS cold S3 Host header exceeds 253 bytes".to_owned(),
            });
        }

        let transport = ColdEndpointTransport::HttpsTls13 {
            pinned_peer,
            port,
            sni_host: normalized.clone(),
        };
        let endpoint_digest = Self::compute_digest(
            provider,
            &transport,
            ColdS3AddressingStyle::PathStyle,
            &host_header,
            region,
            bucket,
            Some(trust_binding),
            endpoint_approval,
        )?;

        Ok(Self {
            provider,
            transport,
            addressing_style: ColdS3AddressingStyle::PathStyle,
            base_host: normalized,
            host: host_header,
            region: region.to_owned(),
            bucket: bucket.to_owned(),
            trust_binding: Some(trust_binding),
            endpoint_approval,
            endpoint_digest,
        })
    }

    fn build_validated(
        provider: ColdProviderKind,
        peer: SocketAddr,
        host: &str,
        region: &str,
        bucket: &str,
        endpoint_approval: ContentDigest,
    ) -> Result<Self, PackError> {
        let Some(base_host) = parse_plaintext_host_port(host) else {
            return Err(PackError::InvalidConfig {
                detail: "invalid cold S3/R2/B2 host or port".to_owned(),
            });
        };
        if peer.port() == 0
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
            || !validate_region(region)
            || !is_valid_bucket_name(bucket)
            || endpoint_approval.algorithm() != DigestAlgorithm::Sha256
            || endpoint_approval.is_laboratory()
            || endpoint_approval.bytes() == [0_u8; 32]
        {
            return Err(PackError::InvalidConfig {
                detail: "invalid cold S3/R2/B2 endpoint configuration or approval digest"
                    .to_owned(),
            });
        }

        let transport = ColdEndpointTransport::PlaintextLocal { peer };
        let endpoint_digest = Self::compute_digest(
            provider,
            &transport,
            ColdS3AddressingStyle::PathStyle,
            host,
            region,
            bucket,
            None,
            endpoint_approval,
        )?;

        Ok(Self {
            provider,
            transport,
            addressing_style: ColdS3AddressingStyle::PathStyle,
            base_host: base_host.to_owned(),
            host: host.to_owned(),
            region: region.to_owned(),
            bucket: bucket.to_owned(),
            trust_binding: None,
            endpoint_approval,
            endpoint_digest,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_digest(
        provider: ColdProviderKind,
        transport: &ColdEndpointTransport,
        addressing_style: ColdS3AddressingStyle,
        host_header: &str,
        region: &str,
        bucket: &str,
        trust_binding: Option<ContentDigest>,
        endpoint_approval: ContentDigest,
    ) -> Result<ContentDigest, PackError> {
        let mut enc = CanonicalEncoder::new();
        match transport {
            ColdEndpointTransport::PlaintextLocal { peer } => {
                enc.text(PACK_COLD_ENDPOINT_DOMAIN);
                enc.tag(provider.to_tag());
                enc.text(&peer.to_string());
                enc.text(host_header);
                enc.text(region);
                enc.text(bucket);
                enc.digest(endpoint_approval);
            }
            ColdEndpointTransport::HttpsTls13 {
                pinned_peer,
                port,
                sni_host,
            } => {
                let trust = trust_binding.ok_or_else(|| PackError::InvalidConfig {
                    detail: "HTTPS cold S3 endpoint requires a trust binding digest".to_owned(),
                })?;
                enc.text(PACK_COLD_HTTPS_ENDPOINT_DOMAIN);
                enc.tag(provider.to_tag());
                match pinned_peer {
                    Some(addr) => {
                        enc.bool(true);
                        enc.text(&addr.to_string());
                    }
                    None => enc.bool(false),
                }
                enc.text(sni_host);
                enc.u64(u64::from(*port));
                enc.text(host_header);
                enc.text(region);
                enc.text(bucket);
                enc.digest(trust);
                enc.digest(endpoint_approval);
            }
        }
        if addressing_style == ColdS3AddressingStyle::VirtualHosted {
            enc.text("virtual_hosted_v1");
        }
        Ok(ContentDigest::sha256(&enc.finish_checked()?))
    }

    /// Selects path-style (default) or virtual-hosted-style bucket addressing.
    ///
    /// Under [`ColdS3AddressingStyle::VirtualHosted`], IP literal hosts are refused, TLS endpoints
    /// require single-label RFC 952/1123 buckets (no `.`, avoiding wildcard certificate mismatch),
    /// `Host` becomes `<bucket>.<host>[:<port>]`, and the canonical digest binds the style.
    /// Leaving [`ColdS3AddressingStyle::PathStyle`] keeps endpoint digests bit-identical.
    pub fn with_addressing_style(
        mut self,
        style: ColdS3AddressingStyle,
    ) -> Result<Self, PackError> {
        if style == self.addressing_style {
            return Ok(self);
        }
        match style {
            ColdS3AddressingStyle::PathStyle => {
                // Reconstruct path-style headers from `base_host`.
                let (new_transport, new_host) = match self.transport {
                    ColdEndpointTransport::PlaintextLocal { peer } => {
                        let suffix = self
                            .host
                            .strip_prefix(&format!("{}.", self.bucket))
                            .unwrap_or(&self.base_host)
                            .to_owned();
                        (ColdEndpointTransport::PlaintextLocal { peer }, suffix)
                    }
                    ColdEndpointTransport::HttpsTls13 {
                        pinned_peer, port, ..
                    } => {
                        let is_ipv6 = self.base_host.parse::<Ipv6Addr>().is_ok();
                        let h = match (is_ipv6, port) {
                            (true, 443) => format!("[{}]", self.base_host),
                            (true, p) => format!("[{}]:{p}", self.base_host),
                            (false, 443) => self.base_host.clone(),
                            (false, p) => format!("{}:{p}", self.base_host),
                        };
                        (
                            ColdEndpointTransport::HttpsTls13 {
                                pinned_peer,
                                port,
                                sni_host: self.base_host.clone(),
                            },
                            h,
                        )
                    }
                };
                self.endpoint_digest = Self::compute_digest(
                    self.provider,
                    &new_transport,
                    style,
                    &new_host,
                    &self.region,
                    &self.bucket,
                    self.trust_binding,
                    self.endpoint_approval,
                )?;
                self.transport = new_transport;
                self.host = new_host;
                self.addressing_style = style;
                Ok(self)
            }
            ColdS3AddressingStyle::VirtualHosted => {
                if self.base_host.parse::<IpAddr>().is_ok() {
                    return Err(PackError::InvalidConfig {
                        detail: "virtual-hosted S3 addressing requires a DNS hostname, not an IP literal"
                            .to_owned(),
                    });
                }
                let is_https = self.is_https();
                let bucket_ok = if is_https {
                    !self.bucket.contains('.') && is_valid_dns_label(&self.bucket)
                } else {
                    !self.bucket.contains("..") && self.bucket.split('.').all(is_valid_dns_label)
                };
                if !bucket_ok {
                    return Err(PackError::InvalidConfig {
                        detail:
                            "bucket name is incompatible with virtual-hosted S3 DNS/TLS addressing"
                                .to_owned(),
                    });
                }
                let base_lower = self.base_host.to_ascii_lowercase();
                if !is_valid_dns_hostname(&base_lower) {
                    return Err(PackError::InvalidConfig {
                        detail:
                            "base host is not a valid DNS name for virtual-hosted S3 addressing"
                                .to_owned(),
                    });
                }
                let vhost = format!("{}.{base_lower}", self.bucket);
                if vhost.len() > 253 {
                    return Err(PackError::InvalidConfig {
                        detail: "virtual-hosted S3 hostname exceeds 253 bytes".to_owned(),
                    });
                }
                let (new_transport, new_host) = match self.transport {
                    ColdEndpointTransport::PlaintextLocal { peer } => {
                        let new_host =
                            format!("{}.{}", self.bucket, self.host.to_ascii_lowercase());
                        if new_host.len() > 253 {
                            return Err(PackError::InvalidConfig {
                                detail: "virtual-hosted S3 Host header exceeds 253 bytes"
                                    .to_owned(),
                            });
                        }
                        (ColdEndpointTransport::PlaintextLocal { peer }, new_host)
                    }
                    ColdEndpointTransport::HttpsTls13 {
                        pinned_peer, port, ..
                    } => {
                        let new_host = if port == 443 {
                            vhost.clone()
                        } else {
                            format!("{vhost}:{port}")
                        };
                        if new_host.len() > 253 {
                            return Err(PackError::InvalidConfig {
                                detail: "virtual-hosted HTTPS S3 Host header exceeds 253 bytes"
                                    .to_owned(),
                            });
                        }
                        (
                            ColdEndpointTransport::HttpsTls13 {
                                pinned_peer,
                                port,
                                sni_host: vhost,
                            },
                            new_host,
                        )
                    }
                };
                self.endpoint_digest = Self::compute_digest(
                    self.provider,
                    &new_transport,
                    style,
                    &new_host,
                    &self.region,
                    &self.bucket,
                    self.trust_binding,
                    self.endpoint_approval,
                )?;
                self.transport = new_transport;
                self.host = new_host;
                self.addressing_style = style;
                Ok(self)
            }
        }
    }

    /// Returns the typed transport addressing mode.
    #[must_use]
    pub const fn transport(&self) -> &ColdEndpointTransport {
        &self.transport
    }

    /// Returns the bucket addressing style (`PathStyle` or `VirtualHosted`).
    #[must_use]
    pub const fn addressing_style(&self) -> ColdS3AddressingStyle {
        self.addressing_style
    }

    /// Returns whether this endpoint requires verified TLS 1.3 HTTPS transport.
    #[must_use]
    pub const fn is_https(&self) -> bool {
        matches!(self.transport, ColdEndpointTransport::HttpsTls13 { .. })
    }

    /// Returns the optional pinned socket address (`None` indicates DNS resolution of `sni_host:port`).
    #[must_use]
    pub const fn pinned_peer(&self) -> Option<SocketAddr> {
        match self.transport {
            ColdEndpointTransport::PlaintextLocal { peer } => Some(peer),
            ColdEndpointTransport::HttpsTls13 { pinned_peer, .. } => pinned_peer,
        }
    }

    /// Returns the target TCP port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        match self.transport {
            ColdEndpointTransport::PlaintextLocal { peer } => peer.port(),
            ColdEndpointTransport::HttpsTls13 { port, .. } => port,
        }
    }

    /// Returns the SNI / DNS hostname (without brackets or `:port`).
    #[must_use]
    pub fn sni_host(&self) -> &str {
        match &self.transport {
            ColdEndpointTransport::PlaintextLocal { .. } => {
                parse_plaintext_host_port(&self.host).unwrap_or(self.host.as_str())
            }
            ColdEndpointTransport::HttpsTls13 { sni_host, .. } => sni_host.as_str(),
        }
    }

    /// Returns the normalized base host without bucket prefix, brackets, or `:port`.
    #[must_use]
    pub fn base_host(&self) -> &str {
        &self.base_host
    }

    /// Returns the provider family (`AwsS3`, `CloudflareR2`, `BackblazeB2`, `LocalS3Compatible`).
    #[must_use]
    pub const fn provider(&self) -> ColdProviderKind {
        self.provider
    }

    /// Returns the pinned socket address when present (`None` for DNS-resolved HTTPS routes).
    #[must_use]
    pub const fn peer(&self) -> Option<SocketAddr> {
        self.pinned_peer()
    }

    /// Returns the explicit HTTP `Host` header value.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the bucket name.
    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// Returns the signing region (e.g., `"us-east-1"`, `"auto"`, `"us-west-004"`).
    #[must_use]
    pub fn region(&self) -> &str {
        &self.region
    }

    /// Returns the canonical SHA-256 endpoint approval identity digest.
    #[must_use]
    pub const fn endpoint_digest(&self) -> ContentDigest {
        self.endpoint_digest
    }

    /// Returns the independent operator approval digest.
    #[must_use]
    pub const fn endpoint_approval(&self) -> ContentDigest {
        self.endpoint_approval
    }
}

impl fmt::Debug for ColdS3Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ColdS3Endpoint")
            .field("provider", &self.provider)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("endpoint_digest", &self.endpoint_digest)
            .finish()
    }
}

/// Scope-bound S3/R2/B2 credentials wrapped in [`Zeroizing`] / [`SecretBytes`].
///
/// Unconditionally prints `"[REDACTED]"` in `Debug` and `Display`.
pub struct ColdS3Credentials {
    access_key_id: Zeroizing<String>,
    secret_access_key: SecretBytes,
    session_token: Option<SecretBytes>,
    scope: SecretScope,
}

impl ColdS3Credentials {
    /// Constructs validated credentials explicitly bound to an `AdapterFamily::ArchiveS3` scope.
    pub fn new(
        access_key_id: &str,
        secret_access_key: SecretBytes,
        session_token: Option<SecretBytes>,
        scope: SecretScope,
    ) -> Result<Self, PackError> {
        if scope.adapter_family() != AdapterFamily::ArchiveS3 {
            return Err(PackError::CryptoAuthority {
                detail: format!(
                    "ColdS3Credentials requires AdapterFamily::ArchiveS3, got {}",
                    scope.adapter_family()
                ),
            });
        }
        if access_key_id.is_empty()
            || access_key_id.len() > 128
            || !access_key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(PackError::InvalidConfig {
                detail: "invalid S3 access key identifier format".to_owned(),
            });
        }
        if secret_access_key.len() > 256
            || !secret_access_key
                .as_slice()
                .iter()
                .all(|&b| (33..=126).contains(&b))
        {
            return Err(PackError::InvalidConfig {
                detail: "invalid S3 secret access key format".to_owned(),
            });
        }
        if let Some(tok) = &session_token
            && (tok.len() > 4096 || !tok.as_slice().iter().all(|&b| (33..=126).contains(&b)))
        {
            return Err(PackError::InvalidConfig {
                detail: "invalid S3 session token format".to_owned(),
            });
        }
        Ok(Self {
            access_key_id: Zeroizing::new(access_key_id.to_owned()),
            secret_access_key,
            session_token,
            scope,
        })
    }

    /// Loads the S3 secret access key from an explicit [`SecretStore`] under caller [`SecretAccessCx`].
    pub fn from_vault(
        store: &dyn SecretStore,
        cx: &SecretAccessCx,
        access_key_id: &str,
        secret_id: &SecretId,
        session_token: Option<SecretBytes>,
    ) -> Result<Self, PackError> {
        if cx.scope().adapter_family() != AdapterFamily::ArchiveS3 {
            return Err(PackError::CryptoAuthority {
                detail: format!(
                    "SecretAccessCx for S3 requires AdapterFamily::ArchiveS3, got {}",
                    cx.scope().adapter_family()
                ),
            });
        }
        cx.authorize(SecretOperation::Read, Some(secret_id), None)?;
        let (handle, secret) = store.fetch(cx, secret_id)?.into_parts();
        Self::new(access_key_id, secret, session_token, handle.scope)
    }

    /// Returns the bound [`SecretScope`].
    #[must_use]
    pub const fn scope(&self) -> &SecretScope {
        &self.scope
    }

    pub(super) fn access_key_id(&self) -> &str {
        self.access_key_id.as_str()
    }

    pub(super) fn secret_access_key(&self) -> &SecretBytes {
        &self.secret_access_key
    }

    pub(super) fn session_token(&self) -> Option<&SecretBytes> {
        self.session_token.as_ref()
    }
}

impl fmt::Debug for ColdS3Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ColdS3Credentials({REDACTED_SECRET_DISPLAY})")
    }
}

impl fmt::Display for ColdS3Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ColdS3Credentials({REDACTED_SECRET_DISPLAY})")
    }
}

/// Hard resource and timeout bounds for [`S3CompatiblePackTransport`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ColdS3Limits {
    /// Maximum HTTP response head length in bytes (default `32 KiB`).
    pub max_header_bytes: usize,
    /// Maximum HTTP response body length in bytes (default `256 MiB`).
    pub max_response_bytes: usize,
    /// TCP connect timeout in milliseconds (default `5_000 ms`).
    pub connect_timeout_ms: u64,
    /// Socket read/write timeout in milliseconds (default `30_000 ms`).
    pub io_timeout_ms: u64,
}

impl Default for ColdS3Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: 32 * 1024,
            max_response_bytes: 256 * 1024 * 1024,
            connect_timeout_ms: 5_000,
            io_timeout_ms: 30_000,
        }
    }
}

/// Verified upload receipt returned by [`ColdPackTransport::put_object`] or multipart upload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ColdPutReceipt {
    /// Uploaded opaque object key.
    pub object_key: String,
    /// Remote provider ETag returned on completion.
    pub etag: String,
    /// Total ciphertext bytes uploaded.
    pub bytes_uploaded: u64,
    /// Number of parts uploaded (`1` for single PUT).
    pub part_count: u32,
    /// SHA-256 of the complete uploaded payload.
    pub content_sha256: ContentDigest,
}

/// Verified partial-content response returned by [`ColdPackTransport::get_object_range`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ColdRangeResponse {
    /// Requested object key.
    pub object_key: String,
    /// Inclusive start byte offset requested.
    pub start_inclusive: u64,
    /// Inclusive end byte offset requested.
    pub end_inclusive: u64,
    /// Remote provider ETag returned with the range response.
    pub etag: String,
    /// Exact downloaded range bytes.
    pub body: Vec<u8>,
}

/// Verified full-object response returned by [`ColdPackTransport::get_object`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ColdGetResponse {
    /// Requested object key.
    pub object_key: String,
    /// Remote provider ETag returned with the object.
    pub etag: String,
    /// Downloaded object bytes.
    pub body: Vec<u8>,
}

/// Explicit cold-tier S3/R2/B2 object transport boundary.
pub trait ColdPackTransport {
    /// Returns the canonical SHA-256 identity of the bound endpoint.
    fn endpoint_digest(&self) -> ContentDigest;

    /// Uploads one complete object via signed HTTP `PUT`.
    fn put_object(
        &mut self,
        object_key: &str,
        body: &[u8],
        content_sha256: ContentDigest,
        now_ns: TimestampNs,
    ) -> Result<ColdPutReceipt, PackError>;

    /// Uploads a large object via S3 multipart (`POST ?uploads=`, `PUT ?partNumber=`, `POST ?uploadId=`).
    fn put_object_multipart(
        &mut self,
        object_key: &str,
        body: &[u8],
        part_size: usize,
        now_ns: TimestampNs,
    ) -> Result<ColdPutReceipt, PackError>;

    /// Performs a bounded signed HTTP `GET` with `Range: bytes=start-end` (requires HTTP `206`).
    fn get_object_range(
        &mut self,
        object_key: &str,
        start_inclusive: u64,
        end_inclusive: u64,
        now_ns: TimestampNs,
    ) -> Result<ColdRangeResponse, PackError>;

    /// Performs a bounded signed HTTP `GET` for the complete object (requires HTTP `200`).
    fn get_object(
        &mut self,
        object_key: &str,
        max_bytes: usize,
        now_ns: TimestampNs,
    ) -> Result<ColdGetResponse, PackError>;
}

/// Pure-Rust HTTP/1.1 (or pluggable TLS 1.3 HTTPS) + AWS SigV4 cold-tier S3 / Cloudflare R2 /
/// Backblaze B2 transport.
pub struct S3CompatiblePackTransport {
    endpoint: ColdS3Endpoint,
    credentials: ColdS3Credentials,
    limits: ColdS3Limits,
    connector: Option<Box<dyn ColdStreamConnector>>,
    object_lock: Option<ColdObjectLockPolicy>,
}

impl S3CompatiblePackTransport {
    /// Creates a new transport bound to an approved local plaintext [`ColdS3Endpoint`] and
    /// [`ColdS3Credentials`]. Refuses HTTPS endpoints unless a TLS connector is supplied via
    /// [`Self::with_connector`].
    pub fn new(
        endpoint: ColdS3Endpoint,
        credentials: ColdS3Credentials,
        limits: ColdS3Limits,
    ) -> Result<Self, PackError> {
        if endpoint.is_https() {
            return Err(PackError::InvalidConfig {
                detail: "HTTPS cold S3 endpoint requires an explicit TLS ColdStreamConnector"
                    .to_owned(),
            });
        }
        Self::build_inner(endpoint, credentials, limits, None)
    }

    /// Creates a new transport using an explicit [`ColdStreamConnector`] (required for HTTPS TLS 1.3).
    pub fn with_connector(
        endpoint: ColdS3Endpoint,
        credentials: ColdS3Credentials,
        limits: ColdS3Limits,
        connector: Box<dyn ColdStreamConnector>,
    ) -> Result<Self, PackError> {
        Self::build_inner(endpoint, credentials, limits, Some(connector))
    }

    fn build_inner(
        endpoint: ColdS3Endpoint,
        credentials: ColdS3Credentials,
        limits: ColdS3Limits,
        connector: Option<Box<dyn ColdStreamConnector>>,
    ) -> Result<Self, PackError> {
        if limits.max_header_bytes < 1024
            || limits.max_response_bytes == 0
            || limits.connect_timeout_ms == 0
            || limits.io_timeout_ms == 0
        {
            return Err(PackError::InvalidConfig {
                detail: "invalid ColdS3Limits bounds".to_owned(),
            });
        }
        Ok(Self {
            endpoint,
            credentials,
            limits,
            connector,
            object_lock: None,
        })
    }

    /// Attaches an optional S3 Object Lock WORM retention policy signed on uploads.
    ///
    /// Refuses [`ColdProviderKind::CloudflareR2`], which does not support S3 Object Lock headers.
    pub fn with_object_lock(mut self, policy: ColdObjectLockPolicy) -> Result<Self, PackError> {
        if self.endpoint.provider() == ColdProviderKind::CloudflareR2 {
            return Err(PackError::InvalidConfig {
                detail: "Cloudflare R2 does not support S3 Object Lock WORM retention headers"
                    .to_owned(),
            });
        }
        self.object_lock = Some(policy);
        Ok(self)
    }

    /// Returns the bound [`ColdS3Endpoint`].
    #[must_use]
    pub const fn endpoint(&self) -> &ColdS3Endpoint {
        &self.endpoint
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_signed(
        &self,
        method: &str,
        object_key: &str,
        query: &str,
        extra_headers: &[(&'static str, String)],
        body: &[u8],
        payload_digest: ContentDigest,
        now_ns: TimestampNs,
        max_response_bytes: usize,
    ) -> Result<HttpReply, PackError> {
        validate_object_key(object_key)?;
        let req_head = build_sigv4_request_head(
            &self.endpoint,
            &self.credentials,
            now_ns,
            method,
            object_key,
            query,
            extra_headers,
            payload_digest,
            body.len(),
            self.limits.max_header_bytes,
        )?;

        let connect_timeout = Duration::from_millis(self.limits.connect_timeout_ms);
        let io_timeout = Duration::from_millis(self.limits.io_timeout_ms);
        let effective_max = max_response_bytes.min(self.limits.max_response_bytes);
        let head_request = method == "HEAD";
        if let Some(connector) = &self.connector {
            let mut stream =
                connector.connect(&self.endpoint, connect_timeout, io_timeout, now_ns)?;
            write_socket_all(stream.as_mut(), &req_head)?;
            if !body.is_empty() {
                write_socket_all(stream.as_mut(), body)?;
            }
            let _ = stream.flush();
            return read_http1_response(
                stream.as_mut(),
                self.limits.max_header_bytes,
                effective_max,
                head_request,
            );
        }
        let ColdEndpointTransport::PlaintextLocal { peer } = self.endpoint.transport else {
            return Err(PackError::ArchiveTransport {
                detail: "refusing plaintext connect for HTTPS cold S3 endpoint".to_owned(),
            });
        };
        let mut stream = TcpStream::connect_timeout(&peer, connect_timeout).map_err(|_| {
            PackError::ArchiveTransport {
                detail: "TCP connect to cold S3 endpoint failed".to_owned(),
            }
        })?;
        stream
            .set_write_timeout(Some(io_timeout))
            .map_err(|_| PackError::ArchiveTransport {
                detail: "failed to configure socket write timeout".to_owned(),
            })?;
        stream
            .set_read_timeout(Some(io_timeout))
            .map_err(|_| PackError::ArchiveTransport {
                detail: "failed to configure socket read timeout".to_owned(),
            })?;

        write_socket_all(&mut stream, &req_head)?;
        if !body.is_empty() {
            write_socket_all(&mut stream, body)?;
        }

        read_http1_response(
            &mut stream,
            self.limits.max_header_bytes,
            effective_max,
            head_request,
        )
    }

    fn abort_multipart_best_effort(&self, object_key: &str, upload_id: &str, now_ns: TimestampNs) {
        let query = canonical_query(&[("uploadId", upload_id)]);
        let _ = self.execute_signed(
            "DELETE",
            object_key,
            &query,
            &[],
            b"",
            ContentDigest::sha256(b""),
            now_ns,
            16 * 1024,
        );
    }
}

impl fmt::Debug for S3CompatiblePackTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("S3CompatiblePackTransport")
            .field("endpoint", &self.endpoint)
            .field("credentials", &REDACTED_SECRET_DISPLAY)
            .finish()
    }
}

impl ColdPackTransport for S3CompatiblePackTransport {
    fn endpoint_digest(&self) -> ContentDigest {
        self.endpoint.endpoint_digest
    }

    fn put_object(
        &mut self,
        object_key: &str,
        body: &[u8],
        content_sha256: ContentDigest,
        now_ns: TimestampNs,
    ) -> Result<ColdPutReceipt, PackError> {
        let actual_sha = ContentDigest::sha256(body);
        if actual_sha != content_sha256 {
            return Err(PackError::DigestMismatch {
                expected: content_sha256,
                actual: actual_sha,
            });
        }
        let checksum_b64 = encode_base64(&content_sha256.bytes());
        let mut headers = vec![
            ("content-type", "application/octet-stream".to_owned()),
            ("x-amz-checksum-sha256", checksum_b64),
        ];
        if let Some(lock) = &self.object_lock {
            if self.endpoint.provider() == ColdProviderKind::CloudflareR2 {
                return Err(PackError::InvalidConfig {
                    detail: "Cloudflare R2 does not support S3 Object Lock WORM retention headers"
                        .to_owned(),
                });
            }
            lock.ensure_in_future(now_ns)?;
            lock.push_headers(&mut headers);
        }
        let reply = self.execute_signed(
            "PUT",
            object_key,
            "",
            &headers,
            body,
            content_sha256,
            now_ns,
            64 * 1024,
        )?;
        if reply.status != 200 {
            return Err(PackError::ArchiveTransport {
                detail: format!("S3 PUT rejected with HTTP status {}", reply.status),
            });
        }
        let etag = reply.unique_header("etag")?.to_owned();
        if !is_valid_etag(&etag) {
            return Err(PackError::ArchiveTransport {
                detail: "S3 PUT response missing valid ETag".to_owned(),
            });
        }
        Ok(ColdPutReceipt {
            object_key: object_key.to_owned(),
            etag,
            bytes_uploaded: body.len() as u64,
            part_count: 1,
            content_sha256,
        })
    }

    fn put_object_multipart(
        &mut self,
        object_key: &str,
        body: &[u8],
        part_size: usize,
        now_ns: TimestampNs,
    ) -> Result<ColdPutReceipt, PackError> {
        if part_size == 0 || body.is_empty() {
            return Err(PackError::InvalidConfig {
                detail: "multipart upload requires non-empty body and part_size >= 1".to_owned(),
            });
        }
        let part_count_usize = body.len().div_ceil(part_size);
        if part_count_usize > 10_000 {
            return Err(PackError::InvalidConfig {
                detail: format!("multipart part count {part_count_usize} exceeds S3 limit 10000"),
            });
        }
        let whole_sha = ContentDigest::sha256(body);

        let mut init_headers = vec![("x-amz-checksum-algorithm", "SHA256".to_owned())];
        if let Some(lock) = &self.object_lock {
            if self.endpoint.provider() == ColdProviderKind::CloudflareR2 {
                return Err(PackError::InvalidConfig {
                    detail: "Cloudflare R2 does not support S3 Object Lock WORM retention headers"
                        .to_owned(),
                });
            }
            lock.ensure_in_future(now_ns)?;
            lock.push_headers(&mut init_headers);
        }
        let init_reply = self.execute_signed(
            "POST",
            object_key,
            "uploads=",
            &init_headers,
            b"",
            ContentDigest::sha256(b""),
            now_ns,
            64 * 1024,
        )?;
        if init_reply.status != 200 {
            return Err(PackError::ArchiveTransport {
                detail: format!(
                    "InitiateMultipartUpload rejected with HTTP status {}",
                    init_reply.status
                ),
            });
        }
        let init_fields = parse_flat_s3_xml(&init_reply.body, "InitiateMultipartUploadResult")?;
        if init_fields
            .get("Bucket")
            .is_some_and(|b| b != self.endpoint.bucket())
            || init_fields.get("Key").is_some_and(|k| k != object_key)
        {
            return Err(PackError::ArchiveTransport {
                detail: "InitiateMultipartUploadResult Bucket/Key mismatch".to_owned(),
            });
        }
        let upload_id = init_fields
            .get("UploadId")
            .filter(|id| !id.is_empty() && id.len() <= 1024 && !id.chars().any(char::is_control))
            .ok_or_else(|| PackError::ArchiveTransport {
                detail: "InitiateMultipartUploadResult missing valid UploadId".to_owned(),
            })?
            .clone();

        let mut completed_parts: Vec<(u32, String, ContentDigest)> =
            Vec::with_capacity(part_count_usize);
        for (idx, chunk) in body.chunks(part_size).enumerate() {
            let part_number = u32::try_from(idx + 1).map_err(|_| PackError::ArithmeticOverflow)?;
            let part_sha = ContentDigest::sha256(chunk);
            let checksum_b64 = encode_base64(&part_sha.bytes());
            let part_num_str = part_number.to_string();
            let query = canonical_query(&[("partNumber", &part_num_str), ("uploadId", &upload_id)]);
            let part_res = self.execute_signed(
                "PUT",
                object_key,
                &query,
                &[("x-amz-checksum-sha256", checksum_b64)],
                chunk,
                part_sha,
                now_ns,
                64 * 1024,
            );
            let reply = match part_res {
                Ok(r) if r.status == 200 => r,
                Ok(r) => {
                    self.abort_multipart_best_effort(object_key, &upload_id, now_ns);
                    return Err(PackError::ArchiveTransport {
                        detail: format!(
                            "UploadPart {part_number} rejected with HTTP status {}",
                            r.status
                        ),
                    });
                }
                Err(err) => {
                    self.abort_multipart_best_effort(object_key, &upload_id, now_ns);
                    return Err(err);
                }
            };
            let etag = match reply.unique_header("etag") {
                Ok(e) if is_valid_etag(e) => e.to_owned(),
                _ => {
                    self.abort_multipart_best_effort(object_key, &upload_id, now_ns);
                    return Err(PackError::ArchiveTransport {
                        detail: format!("UploadPart {part_number} missing valid ETag"),
                    });
                }
            };
            completed_parts.push((part_number, etag, part_sha));
        }

        let complete_xml = build_complete_multipart_xml(&completed_parts)?;
        let complete_sha = ContentDigest::sha256(&complete_xml);
        let complete_query = canonical_query(&[("uploadId", &upload_id)]);
        let complete_reply = self.execute_signed(
            "POST",
            object_key,
            &complete_query,
            &[("content-type", "application/xml".to_owned())],
            &complete_xml,
            complete_sha,
            now_ns,
            64 * 1024,
        )?;
        if complete_reply.status != 200 {
            return Err(PackError::ArchiveTransport {
                detail: format!(
                    "CompleteMultipartUpload rejected with HTTP status {}",
                    complete_reply.status
                ),
            });
        }
        let complete_fields =
            parse_flat_s3_xml(&complete_reply.body, "CompleteMultipartUploadResult")?;
        if complete_fields
            .get("Bucket")
            .is_some_and(|b| b != self.endpoint.bucket())
            || complete_fields.get("Key").is_some_and(|k| k != object_key)
        {
            return Err(PackError::ArchiveTransport {
                detail: "CompleteMultipartUploadResult Bucket/Key mismatch".to_owned(),
            });
        }
        let final_etag = complete_fields
            .get("ETag")
            .filter(|e| is_valid_etag(e))
            .ok_or_else(|| PackError::ArchiveTransport {
                detail: "CompleteMultipartUploadResult missing valid ETag".to_owned(),
            })?
            .clone();

        Ok(ColdPutReceipt {
            object_key: object_key.to_owned(),
            etag: final_etag,
            bytes_uploaded: body.len() as u64,
            part_count: u32::try_from(completed_parts.len())
                .map_err(|_| PackError::ArithmeticOverflow)?,
            content_sha256: whole_sha,
        })
    }

    fn get_object_range(
        &mut self,
        object_key: &str,
        start_inclusive: u64,
        end_inclusive: u64,
        now_ns: TimestampNs,
    ) -> Result<ColdRangeResponse, PackError> {
        if end_inclusive < start_inclusive {
            return Err(PackError::InvalidConfig {
                detail: "Range end_inclusive must be >= start_inclusive".to_owned(),
            });
        }
        let expected_len_u64 = end_inclusive
            .checked_sub(start_inclusive)
            .and_then(|d| d.checked_add(1))
            .ok_or(PackError::ArithmeticOverflow)?;
        let expected_len =
            usize::try_from(expected_len_u64).map_err(|_| PackError::ArithmeticOverflow)?;
        let range_header = format!("bytes={start_inclusive}-{end_inclusive}");
        let reply = self.execute_signed(
            "GET",
            object_key,
            "",
            &[("range", range_header)],
            b"",
            ContentDigest::sha256(b""),
            now_ns,
            expected_len.saturating_add(1024),
        )?;
        if reply.status == 404 {
            return Err(PackError::ArchiveMissing {
                object_key: object_key.to_owned(),
            });
        }
        if reply.status != 206 {
            return Err(PackError::ArchiveTransport {
                detail: format!("Range-GET expected HTTP 206, received {}", reply.status),
            });
        }
        reply.verify_content_range(start_inclusive, end_inclusive)?;
        if reply.body.len() != expected_len {
            return Err(PackError::ArchiveIntegrity {
                detail: format!(
                    "Range-GET returned {} bytes, expected {expected_len}",
                    reply.body.len()
                ),
            });
        }
        let etag = reply.unique_header("etag")?.to_owned();
        if !is_valid_etag(&etag) {
            return Err(PackError::ArchiveTransport {
                detail: "Range-GET response missing valid ETag".to_owned(),
            });
        }
        Ok(ColdRangeResponse {
            object_key: object_key.to_owned(),
            start_inclusive,
            end_inclusive,
            etag,
            body: reply.body,
        })
    }

    fn get_object(
        &mut self,
        object_key: &str,
        max_bytes: usize,
        now_ns: TimestampNs,
    ) -> Result<ColdGetResponse, PackError> {
        let reply = self.execute_signed(
            "GET",
            object_key,
            "",
            &[],
            b"",
            ContentDigest::sha256(b""),
            now_ns,
            max_bytes,
        )?;
        if reply.status == 404 {
            return Err(PackError::ArchiveMissing {
                object_key: object_key.to_owned(),
            });
        }
        if reply.status != 200 {
            return Err(PackError::ArchiveTransport {
                detail: format!("S3 GET expected HTTP 200, received {}", reply.status),
            });
        }
        let etag = reply.unique_header("etag")?.to_owned();
        if !is_valid_etag(&etag) {
            return Err(PackError::ArchiveTransport {
                detail: "S3 GET response missing valid ETag".to_owned(),
            });
        }
        Ok(ColdGetResponse {
            object_key: object_key.to_owned(),
            etag,
            body: reply.body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_dns_endpoint_has_no_dummy_peer_and_normalizes_host_and_ipv6()
    -> Result<(), Box<dyn std::error::Error>> {
        let trust = ContentDigest::sha256(b"trust-anchor");
        let approval = ContentDigest::sha256(b"endpoint-approval");

        let dns = ColdS3Endpoint::new_https_approved(
            ColdProviderKind::AwsS3,
            None,
            "S3.US-EAST-1.AmazonAWS.com",
            443,
            "us-east-1",
            "archive-bucket",
            trust,
            approval,
        )?;
        assert_eq!(dns.peer(), None);
        assert_eq!(dns.pinned_peer(), None);
        assert_eq!(dns.sni_host(), "s3.us-east-1.amazonaws.com");
        assert_eq!(dns.host(), "s3.us-east-1.amazonaws.com");
        assert!(matches!(
            dns.transport(),
            ColdEndpointTransport::HttpsTls13 {
                pinned_peer: None,
                port: 443,
                ..
            }
        ));

        // Bracketed and unbracketed IPv6 produce identical normalized host & digest.
        let v6_a = ColdS3Endpoint::new_https_approved(
            ColdProviderKind::LocalS3Compatible,
            Some("[::1]:8443".parse()?),
            "[::1]",
            8443,
            "auto",
            "archive-bucket",
            trust,
            approval,
        )?;
        let v6_b = ColdS3Endpoint::new_https_approved(
            ColdProviderKind::LocalS3Compatible,
            Some("[::1]:8443".parse()?),
            "0:0::1",
            8443,
            "auto",
            "archive-bucket",
            trust,
            approval,
        )?;
        assert_eq!(v6_a.endpoint_digest(), v6_b.endpoint_digest());
        assert_eq!(v6_a.sni_host(), "::1");
        assert_eq!(v6_a.host(), "[::1]:8443");

        // Local plaintext strips :port and [...] in sni_host().
        let local = ColdS3Endpoint::new_local_approved(
            ColdProviderKind::LocalS3Compatible,
            "[::1]:9000".parse()?,
            "[::1]:9000",
            "us-east-1",
            "archive-bucket",
            approval,
        )?;
        assert_eq!(local.sni_host(), "::1");
        assert_eq!(local.peer(), Some("[::1]:9000".parse()?));

        // Reject mismatched pinned_peer port, bracketed non-IPv6, unspecified/multicast, bad region.
        assert!(
            ColdS3Endpoint::new_https_approved(
                ColdProviderKind::AwsS3,
                Some("127.0.0.1:9443".parse()?),
                "s3.example.com",
                443,
                "us-east-1",
                "archive-bucket",
                trust,
                approval,
            )
            .is_err()
        );
        for bad_host in [
            "[s3.example.com]",
            "[127.0.0.1]",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
        ] {
            assert!(
                ColdS3Endpoint::new_https_approved(
                    ColdProviderKind::AwsS3,
                    None,
                    bad_host,
                    443,
                    "us-east-1",
                    "archive-bucket",
                    trust,
                    approval,
                )
                .is_err(),
                "host `{bad_host}` must be rejected"
            );
        }
        assert!(
            ColdS3Endpoint::new_https_approved(
                ColdProviderKind::AwsS3,
                None,
                "s3.example.com",
                443,
                "-bad-region",
                "archive-bucket",
                trust,
                approval,
            )
            .is_err()
        );

        // Dotted bucket refused under HTTPS virtual-hosted addressing; IP literal refused too.
        let dotted = ColdS3Endpoint::new_https_approved(
            ColdProviderKind::AwsS3,
            None,
            "s3.example.com",
            443,
            "us-east-1",
            "my.dotted.bucket",
            trust,
            approval,
        )?;
        assert!(
            dotted
                .with_addressing_style(ColdS3AddressingStyle::VirtualHosted)
                .is_err()
        );
        assert!(
            v6_a.with_addressing_style(ColdS3AddressingStyle::VirtualHosted)
                .is_err()
        );

        // Past retention date refused.
        let past =
            ColdObjectLockPolicy::new(ColdObjectLockMode::Compliance, "2020-01-01T00:00:00Z")?;
        assert!(
            past.ensure_in_future(TimestampNs(1_760_000_000_000_000_000))
                .is_err()
        );
        let future =
            ColdObjectLockPolicy::new(ColdObjectLockMode::Compliance, "2030-01-01T00:00:00Z")?;
        future.ensure_in_future(TimestampNs(1_760_000_000_000_000_000))?;
        Ok(())
    }

    #[test]
    fn rejects_ipv4_mapped_broadcast_numeric_dns_bad_ports_buckets_and_r2_object_lock()
    -> Result<(), Box<dyn std::error::Error>> {
        let trust = ContentDigest::sha256(b"trust-anchor");
        let approval = ContentDigest::sha256(b"endpoint-approval");

        for bad_host in [
            "::ffff:0.0.0.0",
            "[::ffff:0.0.0.0]",
            "::ffff:224.0.0.1",
            "::ffff:255.255.255.255",
            "255.255.255.255",
            "127.1",
            "2130706433",
            "0x7f000001",
            "0X7F000001",
            "127.0.0x1",
            "foo.123",
            "foo.0x1a",
        ] {
            assert!(
                ColdS3Endpoint::new_https_approved(
                    ColdProviderKind::AwsS3,
                    None,
                    bad_host,
                    443,
                    "us-east-1",
                    "archive-bucket",
                    trust,
                    approval,
                )
                .is_err(),
                "host `{bad_host}` must fail closed"
            );
        }

        // Plaintext `:port` validation (must be 1..=65535 with no leading zeros).
        let loop_peer: SocketAddr = "127.0.0.1:9000".parse()?;
        for bad_plain_host in [
            "localhost:0",
            "localhost:080",
            "localhost:65536",
            "localhost:",
            "[::1]:0",
            "[::1]:09000",
            "[::1]:99999",
            "a:b:80",
            "::1",
            "fe80::1",
            "..:9000",
            "-bad-:9000",
            "..",
            "-bad-",
        ] {
            assert!(
                ColdS3Endpoint::new_local_approved(
                    ColdProviderKind::LocalS3Compatible,
                    loop_peer,
                    bad_plain_host,
                    "us-east-1",
                    "archive-bucket",
                    approval,
                )
                .is_err(),
                "plaintext host `{bad_plain_host}` must fail closed"
            );
        }
        for good_plain_host in ["localhost", "127.0.0.1", "127.0.0.1:9000", "[::1]:9000"] {
            assert!(
                ColdS3Endpoint::new_local_approved(
                    ColdProviderKind::LocalS3Compatible,
                    loop_peer,
                    good_plain_host,
                    "us-east-1",
                    "archive-bucket",
                    approval,
                )
                .is_ok(),
                "plaintext host `{good_plain_host}` must remain accepted"
            );
        }

        // Plaintext VirtualHosted lowercases Host header.
        let plain_upper = ColdS3Endpoint::new_local_approved(
            ColdProviderKind::LocalS3Compatible,
            loop_peer,
            "S3.LOCAL:9000",
            "us-east-1",
            "archive-bucket",
            approval,
        )?
        .with_addressing_style(ColdS3AddressingStyle::VirtualHosted)?;
        assert_eq!(plain_upper.host(), "archive-bucket.s3.local:9000");

        // Invalid bucket names (`..`, `.-`, `-.`, IP-formatted).
        for bad_bucket in [
            "bad..bucket",
            "bad.-bucket",
            "bad-.bucket",
            "192.168.1.1",
            "192.168.01.1",
        ] {
            assert!(
                ColdS3Endpoint::new_https_approved(
                    ColdProviderKind::AwsS3,
                    None,
                    "s3.example.com",
                    443,
                    "us-east-1",
                    bad_bucket,
                    trust,
                    approval,
                )
                .is_err(),
                "bucket `{bad_bucket}` must fail closed"
            );
        }

        // Control chars rejected in ETag helper.
        assert!(is_valid_etag("\"abc-123\""));
        assert!(!is_valid_etag(""));
        assert!(!is_valid_etag("\"bad\x00etag\""));
        assert!(!is_valid_etag("\"bad\x0betag\""));
        assert!(!is_valid_etag("\"bad\x7fetag\""));

        // CloudflareR2 + ColdObjectLockPolicy fails closed.
        let r2_ep = ColdS3Endpoint::new_local_approved(
            ColdProviderKind::CloudflareR2,
            loop_peer,
            "127.0.0.1:9000",
            "auto",
            "r2-bucket",
            approval,
        )?;
        let scope = SecretScope::new(AdapterFamily::ArchiveS3, "t1", "r2-bucket")?;
        let secret = SecretBytes::from_slice(b"secret-key-material-0123456789")?;
        let creds = ColdS3Credentials::new("AKIAEXAMPLE123", secret, None, scope)?;
        let transport = S3CompatiblePackTransport::new(r2_ep, creds, ColdS3Limits::default())?;
        let lock =
            ColdObjectLockPolicy::new(ColdObjectLockMode::Compliance, "2030-01-01T00:00:00Z")?;
        assert!(transport.with_object_lock(lock).is_err());
        Ok(())
    }
}
