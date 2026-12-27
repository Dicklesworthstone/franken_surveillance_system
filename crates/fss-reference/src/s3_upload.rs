#![forbid(unsafe_code)]
//! Native, serial S3-compatible multipart writes to an explicitly approved local plaintext
//! endpoint or a verified RFC 8446 TLS 1.3 HTTPS endpoint (AWS S3, Cloudflare R2, Backblaze B2).
//!
//! This is the wire adapter for the existing durable multipart owner, not another
//! upload state machine or an archive-root/retrievability claim. Each operation
//! uses its real TransportCx and one owned, bounded socket. Public-address
//! plaintext, redirects, credential discovery and automatic retries remain
//! refused fail-closed. HTTPS routes support optional DNS resolution and
//! explicit trust anchors (`TlsTrustPolicy`: OS root CAs, PEM bundle, or SPKI pin).
//! Optional S3 Object Lock WORM headers (`GOVERNANCE` / `COMPLIANCE`) are signed
//! via SigV4 on `InitiateMultipartUpload`. A lost acknowledgement remains uncertain;
//! a read-only HEAD bound to journal origin, intent and checksum can prove an
//! uncertain completion. Legacy objects without origin metadata stay uncertain.
//! A complete checksum-bound ListParts response can also recover a lost part
//! acknowledgement for a pending, unexpired owner. Missing parts stay uncertain.
//! Absence from an object listing cannot authorize another create or complete.
//! Independent retrieval uses a fresh media-read owner and sequential signed
//! ranges pinned to one opaque ETag; the owner hashes the returned bytes itself.

mod http;
mod inventory;
mod retrieval;
mod signing;
/// Separately authorized verification without an upload journal.
pub mod verification;
mod xml;

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use fss_core::{
    BudgetVector, CanonicalEncoder, ContentDigest, DigestAlgorithm, RuntimeGrant, TimestampNs,
};
use fss_object::multipart::{
    ETag, MultipartPhase, MultipartRecovery, MultipartTransport, PartReceipt, ProviderUploadState,
    Reconciliation, TransportCx, TransportOperation, UploadId, UploadIntent,
};
use fss_object::planner::PlannedChunk;
use zeroize::Zeroizing;

use crate::notify::x509::TlsTrustPolicy;

/// Canonical digest domain binding an HTTPS TLS 1.3 S3-compatible multipart endpoint route.
pub const S3_HTTPS_ENDPOINT_DOMAIN: &str = "fss.s3_https_endpoint.v1";

/// S3 Object Lock WORM retention mode signed on `InitiateMultipartUpload` (`x-amz-object-lock-mode`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum S3ObjectLockMode {
    /// Governance mode (`GOVERNANCE`): deletion/shortening requires privileged bypass permission.
    Governance,
    /// Compliance mode (`COMPLIANCE`): immutable until `retain_until_utc` for all principals including root.
    Compliance,
}

impl S3ObjectLockMode {
    /// Parses exact uppercase S3 Object Lock header mode spelling.
    pub fn parse(raw: &str) -> Result<Self, S3Error> {
        match raw {
            "GOVERNANCE" => Ok(Self::Governance),
            "COMPLIANCE" => Ok(Self::Compliance),
            _ => Err(S3Error::Configuration),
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

/// Optional S3 Object Lock WORM retention policy (`x-amz-object-lock-mode` and
/// `x-amz-object-lock-retain-until-date` in strict `YYYY-MM-DDTHH:MM:SSZ` UTC format).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct S3ObjectLockPolicy {
    mode: S3ObjectLockMode,
    retain_until_utc: String,
    retain_until_unix_s: i64,
}

impl S3ObjectLockPolicy {
    /// Validates and constructs an S3 Object Lock retention policy.
    pub fn new(mode: S3ObjectLockMode, retain_until_utc: &str) -> Result<Self, S3Error> {
        let Some(retain_until_unix_s) = parse_iso8601_utc_second(retain_until_utc) else {
            return Err(S3Error::Configuration);
        };
        Ok(Self {
            mode,
            retain_until_utc: retain_until_utc.to_owned(),
            retain_until_unix_s,
        })
    }

    /// Configured WORM retention mode.
    #[must_use]
    pub const fn mode(&self) -> S3ObjectLockMode {
        self.mode
    }

    /// Validated `YYYY-MM-DDTHH:MM:SSZ` retention expiration timestamp.
    #[must_use]
    pub fn retain_until_utc(&self) -> &str {
        &self.retain_until_utc
    }

    /// Exact Unix UTC second corresponding to `retain_until_utc`.
    #[must_use]
    pub const fn retain_until_unix_s(&self) -> i64 {
        self.retain_until_unix_s
    }

    /// Refuses past or already-elapsed retention deadlines relative to `now`.
    pub fn ensure_in_future(&self, now: TimestampNs) -> Result<(), S3Error> {
        let now_s = now.0.div_euclid(1_000_000_000);
        if i128::from(self.retain_until_unix_s) <= now_s {
            return Err(S3Error::Configuration);
        }
        Ok(())
    }

    pub(super) fn headers(&self) -> [(&'static str, String); 2] {
        [
            ("x-amz-object-lock-mode", self.mode.as_str().to_owned()),
            (
                "x-amz-object-lock-retain-until-date",
                self.retain_until_utc.clone(),
            ),
        ]
    }
}

/// Bucket addressing style for S3-compatible HTTP `Host` headers and SigV4 request targets.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum S3AddressingStyle {
    /// Path-style addressing (`Host: <host>[:<port>]`, target `/<bucket>/<key>`).
    #[default]
    PathStyle,
    /// Virtual-hosted-style addressing (`Host: <bucket>.<host>[:<port>]`, target `/<key>`).
    VirtualHosted,
}

impl S3AddressingStyle {
    /// Parses CLI/config addressing style (`path` or `virtual-hosted`).
    pub fn parse(raw: &str) -> Result<Self, S3Error> {
        match raw {
            "path" | "path-style" | "path_style" => Ok(Self::PathStyle),
            "virtual-hosted" | "virtual_hosted" => Ok(Self::VirtualHosted),
            _ => Err(S3Error::Configuration),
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

/// Compares a `HeadObject` `x-amz-object-lock-retain-until-date` header value against the
/// canonical 20-byte `YYYY-MM-DDTHH:MM:SSZ` timestamp sent at upload time, accepting AWS S3 /
/// MinIO's zero-valued fractional-second serialization (e.g., `.000Z` .. `.000000000Z`).
fn retain_until_header_matches(actual: &str, expected: &str) -> bool {
    if actual == expected {
        return true;
    }
    let Some(base_expected) = expected.strip_suffix('Z') else {
        return false;
    };
    let Some(body) = actual.strip_suffix('Z') else {
        return false;
    };
    let Some((prefix, frac)) = body.split_once('.') else {
        return false;
    };
    prefix == base_expected && (1..=9).contains(&frac.len()) && frac.bytes().all(|b| b == b'0')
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

fn is_valid_s3_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_numeric_or_hex_s3_label(label: &str) -> bool {
    !label.is_empty()
        && (label.bytes().all(|b| b.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())))
}

fn is_valid_s3_dns_hostname(lower: &str) -> bool {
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
    !is_numeric_or_hex_s3_label(last) && lower.split('.').all(is_valid_s3_dns_label)
}

fn is_ipv4_like_s3_bucket(bucket: &str) -> bool {
    let mut parts = 0_usize;
    for part in bucket.split('.') {
        parts += 1;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    parts == 4
}

fn is_valid_s3_bucket(bucket: &str) -> bool {
    (3..=63).contains(&bucket.len())
        && bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
        && bucket.as_bytes()[0].is_ascii_alphanumeric()
        && bucket.as_bytes()[bucket.len() - 1].is_ascii_alphanumeric()
        && !bucket.contains("..")
        && !bucket.contains(".-")
        && !bucket.contains("-.")
        && !is_ipv4_like_s3_bucket(bucket)
}

fn is_valid_s3_port_str(port_part: &str) -> bool {
    !port_part.is_empty()
        && !port_part.starts_with('0')
        && port_part.bytes().all(|b| b.is_ascii_digit())
        && port_part.parse::<u16>().is_ok_and(|p| p != 0)
}

pub(super) fn is_forbidden_s3_ip(ip: IpAddr) -> bool {
    let normalized = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    match normalized {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    }
}

fn normalize_s3_https_host(raw: &str) -> Option<(String, bool)> {
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    if let Some(after_open) = raw.strip_prefix('[') {
        let inner = after_open.strip_suffix(']')?;
        let ip = inner.parse::<Ipv6Addr>().ok()?;
        let addr = IpAddr::V6(ip);
        if is_forbidden_s3_ip(addr) {
            return None;
        }
        return Some((ip.to_string(), true));
    }
    if raw.contains('[') || raw.contains(']') {
        return None;
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        if is_forbidden_s3_ip(ip) {
            return None;
        }
        return Some((ip.to_string(), matches!(ip, IpAddr::V6(_))));
    }
    let lower = raw.to_ascii_lowercase();
    is_valid_s3_dns_hostname(&lower).then_some((lower, false))
}

fn parse_s3_plaintext_host_port(raw: &str) -> Option<&str> {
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
        return is_valid_s3_port_str(port_part).then_some(inner);
    }
    if raw.contains('[') || raw.contains(']') {
        return None;
    }
    let host_part = if let Some((host_part, port_part)) = raw.rsplit_once(':') {
        if host_part.is_empty() || host_part.contains(':') || !is_valid_s3_port_str(port_part) {
            return None;
        }
        host_part
    } else {
        raw
    };
    if host_part.parse::<Ipv4Addr>().is_ok()
        || is_valid_s3_dns_hostname(&host_part.to_ascii_lowercase())
    {
        Some(host_part)
    } else {
        None
    }
}

fn validate_s3_region(region: &str) -> bool {
    let b = region.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && !region.contains("--")
}

fn validate_s3_common_parts(region: &str, bucket: &str, key: &str) -> bool {
    validate_s3_region(region)
        && is_valid_s3_bucket(bucket)
        && !key.is_empty()
        && key.len() <= 1024
        && !key.chars().any(char::is_control)
}

#[derive(Clone)]
pub(super) enum S3TransportMode {
    PlaintextLocal {
        peer: SocketAddr,
    },
    HttpsTls13 {
        pinned_peer: Option<SocketAddr>,
        port: u16,
        sni_host: String,
        trust: TlsTrustPolicy,
    },
}

/// Payload-free transport refusal. No credential, object key or provider body is included.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum S3Error {
    /// Endpoint, credential shape or bounds are invalid.
    Configuration,
    /// The exact current scoped authority refused the operation.
    Authority,
    /// Supplied clock is invalid, reversed or unavailable.
    Clock,
    /// The bounded exchange elapsed; its remote outcome may be unknown.
    Deadline,
    /// A fixed memory, wire, part or I/O-count bound was reached.
    Limit,
    /// The socket could not be opened, read, written or configured.
    Io,
    /// HTTP framing, XML or independent checksum did not establish success.
    Protocol,
    /// Downloaded bytes did not match the independently supplied object identity.
    Integrity,
    /// A provider returned a non-success status; the upload owner remains uncertain.
    Status(u16),
    /// This adapter is already bound to another intent or upload.
    Binding,
    /// A previous dispatch requires independent reconciliation.
    Uncertain,
}
impl fmt::Display for S3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "S3 transport refused: {self:?}")
    }
}
impl std::error::Error for S3Error {}

/// Pinned S3 route (either owner-approved local plaintext HTTP/1.1 or verified RFC 8446 TLS 1.3
/// HTTPS with optional DNS resolution for AWS S3, Cloudflare R2, and Backblaze B2). Defaults to
/// path-style addressing (`S3AddressingStyle::PathStyle`); call [`Self::with_addressing_style`]
/// for virtual-hosted style and [`Self::with_object_lock`] to canonically bind WORM retention.
#[derive(Clone)]
pub struct S3Endpoint {
    transport: S3TransportMode,
    addressing_style: S3AddressingStyle,
    object_lock: Option<S3ObjectLockPolicy>,
    plaintext_approval: Option<ContentDigest>,
    base_host: String,
    host: String,
    region: String,
    bucket: String,
    key: String,
    digest: ContentDigest,
    resource: String,
}
impl S3Endpoint {
    /// Validate a local/loopback peer, explicit Host, region, bucket and exact key.
    /// The host is sent unchanged and never resolved. Keys are not normalized.
    pub fn new(
        peer: SocketAddr,
        host: &str,
        region: &str,
        bucket: &str,
        key: &str,
        plaintext_approval: ContentDigest,
    ) -> Result<Self, S3Error> {
        let local = match peer.ip() {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => {
                ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
            }
        };
        let Some(base_host) = parse_s3_plaintext_host_port(host) else {
            return Err(S3Error::Configuration);
        };
        if !local
            || is_forbidden_s3_ip(peer.ip())
            || peer.port() == 0
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
            || !validate_s3_common_parts(region, bucket, key)
            || plaintext_approval.algorithm() != DigestAlgorithm::Sha256
            || plaintext_approval.is_laboratory()
            || plaintext_approval.bytes() == [0; 32]
        {
            return Err(S3Error::Configuration);
        }
        let transport = S3TransportMode::PlaintextLocal { peer };
        let digest = Self::compute_digest(
            &transport,
            S3AddressingStyle::PathStyle,
            None,
            Some(plaintext_approval),
            host,
            region,
            bucket,
            key,
        )?;
        Ok(Self {
            transport,
            addressing_style: S3AddressingStyle::PathStyle,
            object_lock: None,
            plaintext_approval: Some(plaintext_approval),
            base_host: base_host.to_owned(),
            host: host.to_owned(),
            region: region.to_owned(),
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            digest,
            resource: format!("archive:s3:{}", signing::hex(&digest.bytes())),
        })
    }

    /// Validate an HTTPS (RFC 8446 TLS 1.3) S3-compatible endpoint supporting public IPv4/IPv6
    /// literals and DNS hostnames (AWS S3, Cloudflare R2, Backblaze B2).
    ///
    /// Fails closed unless `trust` contains at least one trusted CA certificate or pinned leaf
    /// SPKI SHA-256 digest. When `pinned_peer` is `None`, `(host, port)` is resolved via host DNS
    /// strictly at connection time under the caller's bounded `TransportCx` deadline. All trust
    /// anchors are bound canonically into [`S3Endpoint::digest`] and [`S3Endpoint::resource`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_https(
        pinned_peer: Option<SocketAddr>,
        host: &str,
        port: u16,
        region: &str,
        bucket: &str,
        key: &str,
        trust: TlsTrustPolicy,
    ) -> Result<Self, S3Error> {
        let Some((normalized_host, is_ipv6)) = normalize_s3_https_host(host) else {
            return Err(S3Error::Configuration);
        };
        if port == 0
            || pinned_peer.is_some_and(|addr| addr.port() != port || is_forbidden_s3_ip(addr.ip()))
            || !validate_s3_common_parts(region, bucket, key)
            || (trust.trusted_ca_certs_der.is_empty() && trust.pinned_leaf_spki_sha256.is_empty())
            || trust.pinned_leaf_spki_sha256.iter().any(|d| {
                d.algorithm() != DigestAlgorithm::Sha256
                    || d.is_laboratory()
                    || d.bytes() == [0; 32]
            })
        {
            return Err(S3Error::Configuration);
        }
        let host_header = match (is_ipv6, port) {
            (true, 443) => format!("[{normalized_host}]"),
            (true, p) => format!("[{normalized_host}]:{p}"),
            (false, 443) => normalized_host.clone(),
            (false, p) => format!("{normalized_host}:{p}"),
        };
        if host_header.len() > 253 {
            return Err(S3Error::Configuration);
        }

        let transport = S3TransportMode::HttpsTls13 {
            pinned_peer,
            port,
            sni_host: normalized_host.clone(),
            trust,
        };
        let digest = Self::compute_digest(
            &transport,
            S3AddressingStyle::PathStyle,
            None,
            None,
            &host_header,
            region,
            bucket,
            key,
        )?;
        Ok(Self {
            transport,
            addressing_style: S3AddressingStyle::PathStyle,
            object_lock: None,
            plaintext_approval: None,
            base_host: normalized_host,
            host: host_header,
            region: region.to_owned(),
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            digest,
            resource: format!("archive:s3:{}", signing::hex(&digest.bytes())),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_digest(
        transport: &S3TransportMode,
        addressing_style: S3AddressingStyle,
        object_lock: Option<&S3ObjectLockPolicy>,
        plaintext_approval: Option<ContentDigest>,
        host_header: &str,
        region: &str,
        bucket: &str,
        key: &str,
    ) -> Result<ContentDigest, S3Error> {
        let mut e = CanonicalEncoder::new();
        match transport {
            S3TransportMode::PlaintextLocal { peer } => {
                let approval = plaintext_approval.ok_or(S3Error::Configuration)?;
                e.text("fss.s3_local_endpoint.v1");
                e.text(&peer.to_string());
                e.text(host_header);
                e.text(region);
                e.text(bucket);
                e.text(key);
                e.digest(approval);
            }
            S3TransportMode::HttpsTls13 {
                pinned_peer,
                port,
                sni_host,
                trust,
            } => {
                e.text(S3_HTTPS_ENDPOINT_DOMAIN);
                match pinned_peer {
                    Some(addr) => {
                        e.bool(true);
                        e.text(&addr.to_string());
                    }
                    None => e.bool(false),
                }
                e.text(sni_host);
                e.u64(u64::from(*port));
                e.text(host_header);
                e.text(region);
                e.text(bucket);
                e.text(key);
                e.digest(trust.digest());
            }
        }
        // Append optional fields strictly when non-default so existing PathStyle + None
        // plaintext endpoint digests remain 100% bit-identical.
        if addressing_style == S3AddressingStyle::VirtualHosted {
            e.text("virtual_hosted_v1");
        }
        if let Some(lock) = object_lock {
            e.text("object_lock_v1");
            e.text(lock.mode.as_str());
            e.text(&lock.retain_until_utc);
        }
        Ok(ContentDigest::sha256(&e.finish()))
    }

    /// Canonically binds an S3 Object Lock WORM retention policy into [`Self::digest`] and
    /// [`Self::resource`] so durable upload recovery and `HEAD` reconciliation verify it.
    ///
    /// Refuses replacing an already-bound distinct policy (prevents silent WORM downgrade).
    pub fn with_object_lock(mut self, policy: S3ObjectLockPolicy) -> Result<Self, S3Error> {
        if let Some(existing) = &self.object_lock {
            return if existing == &policy {
                Ok(self)
            } else {
                Err(S3Error::Configuration)
            };
        }
        self.object_lock = Some(policy);
        self.digest = Self::compute_digest(
            &self.transport,
            self.addressing_style,
            self.object_lock.as_ref(),
            self.plaintext_approval,
            &self.host,
            &self.region,
            &self.bucket,
            &self.key,
        )?;
        self.resource = format!("archive:s3:{}", signing::hex(&self.digest.bytes()));
        Ok(self)
    }

    /// Selects path-style (default) or virtual-hosted-style bucket addressing.
    ///
    /// Under [`S3AddressingStyle::VirtualHosted`], IP literal hosts are refused, HTTPS endpoints
    /// require single-label RFC 952/1123 buckets (no `.`, matching wildcard TLS certificates),
    /// `Host` becomes `<bucket>.<host>[:<port>]`, and [`Self::digest`] binds the style.
    pub fn with_addressing_style(mut self, style: S3AddressingStyle) -> Result<Self, S3Error> {
        if style == self.addressing_style {
            return Ok(self);
        }
        match style {
            S3AddressingStyle::PathStyle => {
                let (new_transport, new_host) = match self.transport {
                    S3TransportMode::PlaintextLocal { peer } => {
                        let restored = self
                            .host
                            .strip_prefix(&format!("{}.", self.bucket))
                            .unwrap_or(&self.base_host)
                            .to_owned();
                        (S3TransportMode::PlaintextLocal { peer }, restored)
                    }
                    S3TransportMode::HttpsTls13 {
                        pinned_peer,
                        port,
                        trust,
                        ..
                    } => {
                        let is_ipv6 = self.base_host.parse::<Ipv6Addr>().is_ok();
                        let h = match (is_ipv6, port) {
                            (true, 443) => format!("[{}]", self.base_host),
                            (true, p) => format!("[{}]:{p}", self.base_host),
                            (false, 443) => self.base_host.clone(),
                            (false, p) => format!("{}:{p}", self.base_host),
                        };
                        (
                            S3TransportMode::HttpsTls13 {
                                pinned_peer,
                                port,
                                sni_host: self.base_host.clone(),
                                trust,
                            },
                            h,
                        )
                    }
                };
                self.digest = Self::compute_digest(
                    &new_transport,
                    style,
                    self.object_lock.as_ref(),
                    self.plaintext_approval,
                    &new_host,
                    &self.region,
                    &self.bucket,
                    &self.key,
                )?;
                self.resource = format!("archive:s3:{}", signing::hex(&self.digest.bytes()));
                self.transport = new_transport;
                self.host = new_host;
                self.addressing_style = style;
                Ok(self)
            }
            S3AddressingStyle::VirtualHosted => {
                if self.base_host.parse::<IpAddr>().is_ok() {
                    return Err(S3Error::Configuration);
                }
                let is_https = self.is_https();
                let bucket_ok = if is_https {
                    !self.bucket.contains('.') && is_valid_s3_dns_label(&self.bucket)
                } else {
                    !self.bucket.contains("..") && self.bucket.split('.').all(is_valid_s3_dns_label)
                };
                if !bucket_ok {
                    return Err(S3Error::Configuration);
                }
                let base_lower = self.base_host.to_ascii_lowercase();
                if !is_valid_s3_dns_hostname(&base_lower) {
                    return Err(S3Error::Configuration);
                }
                let vhost = format!("{}.{base_lower}", self.bucket);
                if vhost.len() > 253 {
                    return Err(S3Error::Configuration);
                }
                let (new_transport, new_host) = match self.transport {
                    S3TransportMode::PlaintextLocal { peer } => {
                        let h = format!("{}.{}", self.bucket, self.host.to_ascii_lowercase());
                        if h.len() > 253 {
                            return Err(S3Error::Configuration);
                        }
                        (S3TransportMode::PlaintextLocal { peer }, h)
                    }
                    S3TransportMode::HttpsTls13 {
                        pinned_peer,
                        port,
                        trust,
                        ..
                    } => {
                        let h = if port == 443 {
                            vhost.clone()
                        } else {
                            format!("{vhost}:{port}")
                        };
                        if h.len() > 253 {
                            return Err(S3Error::Configuration);
                        }
                        (
                            S3TransportMode::HttpsTls13 {
                                pinned_peer,
                                port,
                                sni_host: vhost,
                                trust,
                            },
                            h,
                        )
                    }
                };
                self.digest = Self::compute_digest(
                    &new_transport,
                    style,
                    self.object_lock.as_ref(),
                    self.plaintext_approval,
                    &new_host,
                    &self.region,
                    &self.bucket,
                    &self.key,
                )?;
                self.resource = format!("archive:s3:{}", signing::hex(&self.digest.bytes()));
                self.transport = new_transport;
                self.host = new_host;
                self.addressing_style = style;
                Ok(self)
            }
        }
    }

    pub(super) fn request_path(&self, encoded_key: &str) -> String {
        match self.addressing_style {
            S3AddressingStyle::PathStyle => format!("/{}/{encoded_key}", self.bucket),
            S3AddressingStyle::VirtualHosted => format!("/{encoded_key}"),
        }
    }

    /// Returns `true` when this route uses verified RFC 8446 TLS 1.3 HTTPS transport.
    #[must_use]
    pub const fn is_https(&self) -> bool {
        matches!(self.transport, S3TransportMode::HttpsTls13 { .. })
    }

    /// Returns the bound bucket addressing style (`PathStyle` or `VirtualHosted`).
    #[must_use]
    pub const fn addressing_style(&self) -> S3AddressingStyle {
        self.addressing_style
    }

    /// Returns the optional Object Lock WORM retention policy bound to this endpoint.
    #[must_use]
    pub const fn object_lock(&self) -> Option<&S3ObjectLockPolicy> {
        self.object_lock.as_ref()
    }

    /// Canonical HTTP `Host` header value bound to this route.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Exact route-specific resource used for network, object and secret grants.
    #[must_use]
    pub fn resource(&self) -> &str {
        &self.resource
    }

    /// Route and approval/TLS-trust binding; no secret is included.
    #[must_use]
    pub const fn digest(&self) -> ContentDigest {
        self.digest
    }
}
impl fmt::Debug for S3Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Endpoint")
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

/// An ephemeral credential lease supplied by the authorized caller. No ambient
/// environment/config lookup occurs. All fields and owned parser input zeroize.
pub struct S3Credentials {
    access_key: Zeroizing<String>,
    secret_key: Zeroizing<String>,
    session_token: Option<Zeroizing<String>>,
}
impl S3Credentials {
    /// Accept bounded explicit credential values. The caller owns resolution,
    /// expiry and revocation; signing separately checks AdapterAuth each time.
    pub fn new(
        access_key: &str,
        secret_key: &str,
        session_token: Option<&str>,
    ) -> Result<Self, S3Error> {
        if access_key.is_empty()
            || access_key.len() > 128
            || !access_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || secret_key.is_empty()
            || secret_key.len() > 256
            || !secret_key.bytes().all(|b| (33..=126).contains(&b))
            || session_token.is_some_and(|token| {
                token.is_empty()
                    || token.len() > 4096
                    || !token.bytes().all(|b| (33..=126).contains(&b))
            })
        {
            return Err(S3Error::Configuration);
        }
        Ok(Self {
            access_key: Zeroizing::new(access_key.to_owned()),
            secret_key: Zeroizing::new(secret_key.to_owned()),
            session_token: session_token.map(|value| Zeroizing::new(value.to_owned())),
        })
    }

    /// Consume a secret file containing two or three LF-terminated UTF-8 lines:
    /// access key, secret key, optional session token. CR and control bytes refuse.
    /// Input is zeroized even on malformed, oversized or invalid-UTF-8 data.
    pub fn from_lines(bytes: Vec<u8>) -> Result<Self, S3Error> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() > 8192 || !bytes.ends_with(b"\n") {
            return Err(S3Error::Configuration);
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| S3Error::Configuration)?;
        let mut lines = text[..text.len() - 1].split('\n');
        let access = lines.next().ok_or(S3Error::Configuration)?;
        let secret = lines.next().ok_or(S3Error::Configuration)?;
        let token = lines.next();
        if lines.next().is_some() {
            return Err(S3Error::Configuration);
        }
        Self::new(access, secret, token)
    }
}
impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("S3Credentials([redacted])")
    }
}

/// Caller-owned clock boundary. A current UTC sample is used for signing and
/// operation deadlines. Clock errors and regressions never restart an exchange.
pub trait S3Clock {
    /// Observe time under the actual admitted upload context.
    fn now(&mut self, cx: &TransportCx<'_>) -> Result<TimestampNs, S3Error>;
}

/// Hard bounds for one request/response. Payload bytes remain charged by the
/// multipart protocol. This adapter additionally charges all framing/control
/// bytes and bounded parsing/signer allocations before network I/O.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct S3Limits {
    /// Request head and each complete response head, at most 32 KiB.
    pub header_bytes: usize,
    /// Transfer-decoded response body, at most 1 MiB.
    pub response_bytes: usize,
    /// Entire response including chunked framing, at most 2 MiB.
    pub wire_bytes: usize,
    /// One socket read/write offer, at most 64 KiB.
    pub io_bytes: usize,
    /// Total connect/configure/read/write calls, at most one million.
    pub io_calls: u64,
    /// One connect timeout, at most five seconds.
    pub connect_timeout_ns: u64,
    /// One read/write timeout, at most one second.
    pub io_timeout_ns: u64,
    /// Whole operation timeout, including cleanup, at most five minutes.
    pub exchange_timeout_ns: u64,
}
impl Default for S3Limits {
    fn default() -> Self {
        Self {
            header_bytes: 16 * 1024,
            response_bytes: 256 * 1024,
            wire_bytes: 512 * 1024,
            io_bytes: 64 * 1024,
            io_calls: 65_536,
            connect_timeout_ns: 3_000_000_000,
            io_timeout_ns: 1_000_000_000,
            exchange_timeout_ns: 120_000_000_000,
        }
    }
}
impl S3Limits {
    fn validate(self) -> Result<(), S3Error> {
        if !(4096..=32 * 1024).contains(&self.header_bytes)
            || !(1024..=1024 * 1024).contains(&self.response_bytes)
            || self.wire_bytes < self.response_bytes + self.header_bytes
            || self.wire_bytes > 2 * 1024 * 1024
            || !(1..=64 * 1024).contains(&self.io_bytes)
            || !(8..=1_000_000).contains(&self.io_calls)
            || !(1..=5_000_000_000).contains(&self.connect_timeout_ns)
            || !(1..=1_000_000_000).contains(&self.io_timeout_ns)
            || !(1..=300_000_000_000).contains(&self.exchange_timeout_ns)
        {
            return Err(S3Error::Configuration);
        }
        Ok(())
    }

    fn memory_per_call(self) -> u64 {
        // Includes codec, XML, signing and bounded response copies. Source payload
        // remains borrowed; it is never copied into a complete HTTP request.
        (self.response_bytes as u64 + self.header_bytes as u64) * 8 + 32 * 1024
    }

    /// Conservative additional reservation for parts plus five lifecycle calls.
    /// Add this to minimum_upload_budget and separately authorized source/journal
    /// work. It does not replenish allowance on recovery or include payload twice.
    pub fn overhead_budget(self, part_count: usize) -> Result<BudgetVector, S3Error> {
        self.validate()?;
        if !(1..=10_000).contains(&part_count) {
            return Err(S3Error::Limit);
        }
        let calls = part_count as u64 + 5;
        let completion = xml::completion_bound(part_count)? as u64;
        let observation =
            part_count as u64 * (std::mem::size_of::<PartReceipt>() as u64 + 1024 + 32) + 1024;
        let mut budget = BudgetVector::ZERO;
        budget.bytes = self
            .memory_per_call()
            .checked_mul(calls)
            .and_then(|n| n.checked_add(completion * 2 + observation + part_count as u64 * 256))
            .ok_or(S3Error::Limit)?;
        budget.network_bytes = ((self.header_bytes + self.wire_bytes) as u64)
            .checked_mul(calls)
            .and_then(|n| n.checked_add(completion))
            .ok_or(S3Error::Limit)?;
        Ok(budget)
    }
}

/// One serial wire owner for one immutable multipart intent. The protocol and
/// durable journal remain authoritative. An uncertain adapter never retries a
/// mutation; use the same durable recovery or retain explicit indeterminacy.
pub struct NativeS3Transport<C: S3Clock> {
    endpoint: S3Endpoint,
    credentials: S3Credentials,
    limits: S3Limits,
    clock: C,
    object_lock: Option<S3ObjectLockPolicy>,
    intent: Option<UploadIntent>,
    origin: Option<ContentDigest>,
    upload: Option<UploadId>,
    intended: BTreeMap<u64, (u64, ContentDigest)>,
    parts: BTreeMap<u64, PartReceipt>,
    confirmed_bytes: u64,
    phase: MultipartPhase,
    retrieval: retrieval::ReadState,
}
impl<C: S3Clock> fmt::Debug for NativeS3Transport<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeS3Transport")
            .field("endpoint", &self.endpoint.digest)
            .field("phase", &self.phase)
            .field("confirmed_parts", &self.parts.len())
            .finish_non_exhaustive()
    }
}
impl<C: S3Clock> NativeS3Transport<C> {
    /// Pure preparation. This creates no socket and performs no credential lookup.
    pub fn new(
        endpoint: S3Endpoint,
        credentials: S3Credentials,
        limits: S3Limits,
        clock: C,
    ) -> Result<Self, S3Error> {
        limits.validate()?;
        let object_lock = endpoint.object_lock().cloned();
        Ok(Self {
            endpoint,
            credentials,
            limits,
            clock,
            object_lock,
            intent: None,
            origin: None,
            upload: None,
            intended: BTreeMap::new(),
            parts: BTreeMap::new(),
            confirmed_bytes: 0,
            phase: MultipartPhase::Prepared,
            retrieval: retrieval::ReadState::default(),
        })
    }

    /// Attach or verify an S3 Object Lock WORM retention policy against [`S3Endpoint::object_lock`].
    ///
    /// Prefer binding the policy directly on [`S3Endpoint::with_object_lock`] before constructing
    /// authority scopes so `endpoint.resource()` matches `UploadIntent`. Fails closed with
    /// [`S3Error::Binding`] if a conflicting policy is already bound or an upload intent is active.
    pub fn with_object_lock(mut self, policy: S3ObjectLockPolicy) -> Result<Self, S3Error> {
        if let Some(bound) = self.endpoint.object_lock() {
            if bound != &policy {
                return Err(S3Error::Binding);
            }
            self.object_lock = Some(policy);
            return Ok(self);
        }
        if self.intent.is_some() {
            return Err(S3Error::Binding);
        }
        self.endpoint = self.endpoint.with_object_lock(policy.clone())?;
        self.object_lock = Some(policy);
        Ok(self)
    }

    /// Returns the bound [`S3Endpoint`].
    #[must_use]
    pub const fn endpoint(&self) -> &S3Endpoint {
        &self.endpoint
    }

    /// Bind inert verified journal data. It grants no authority or network I/O.
    /// Known active uploads can resume; uncertain records remain uncertain and
    /// cannot mint another upload ID or blindly republish the object.
    pub fn from_recovery(
        endpoint: S3Endpoint,
        credentials: S3Credentials,
        limits: S3Limits,
        clock: C,
        recovery: &MultipartRecovery,
    ) -> Result<Self, S3Error> {
        if recovery.intent().resource() != endpoint.resource()
            || recovery.owner_metadata().is_empty()
        {
            return Err(S3Error::Binding);
        }
        let mut result = Self::new(endpoint, credentials, limits, clock)?;
        result.intent = Some(recovery.intent().clone());
        result.origin = recovery.origin_binding();
        result.upload = recovery.upload_id().cloned();
        for (index, digest) in recovery.intended_parts() {
            let position = usize::try_from(index).map_err(|_| S3Error::Binding)?;
            let chunk = recovery
                .plan()
                .chunks
                .get(position)
                .ok_or(S3Error::Binding)?;
            if index >= 10_000 || chunk.index != index {
                return Err(S3Error::Binding);
            }
            result.intended.insert(index, (chunk.len, digest));
        }
        result.parts = recovery
            .part_receipts()
            .map(|part| (part.index, part.clone()))
            .collect();
        for part in result.parts.values() {
            let index = usize::try_from(part.index).map_err(|_| S3Error::Binding)?;
            let chunk = recovery.plan().chunks.get(index).ok_or(S3Error::Binding)?;
            if result.intended.get(&part.index) != Some(&(chunk.len, part.content_digest)) {
                return Err(S3Error::Binding);
            }
            result.confirmed_bytes = result
                .confirmed_bytes
                .checked_add(chunk.len)
                .ok_or(S3Error::Limit)?;
        }
        if matches!(
            recovery.phase(),
            MultipartPhase::Uncertain(TransportOperation::Complete) | MultipartPhase::Completed
        ) && (result.parts.len() != recovery.plan().chunks.len()
            || result.confirmed_bytes != recovery.plan().object_bytes)
        {
            return Err(S3Error::Binding);
        }
        result.phase = recovery.phase();
        Ok(result)
    }

    fn check(
        &mut self,
        cx: &mut TransportCx<'_>,
        operation: TransportOperation,
    ) -> Result<TimestampNs, S3Error> {
        if cx.resource() != self.endpoint.resource() || cx.operation() != operation {
            return Err(S3Error::Binding);
        }
        if self.intent.is_some() && self.origin != cx.origin_binding() {
            return Err(S3Error::Binding);
        }
        // The protocol-only v1 recovery mask covers object/network grants.
        // Native signing additionally uses AdapterAuth. Only StagedUpload's
        // validated owner metadata durably preserves its dynamic revocation.
        if cx.is_durable() && !cx.has_durable_upload_owner() {
            return Err(S3Error::Binding);
        }
        cx.checkpoint(cx.now()).map_err(|_| S3Error::Authority)?;
        cx.authority()
            .require_grant_for(RuntimeGrant::AdapterAuth, self.endpoint.resource())
            .map_err(|_| S3Error::Authority)?;
        let now = self.clock.now(cx)?;
        cx.checkpoint(now).map_err(|_| S3Error::Authority)?;
        Ok(now)
    }

    fn bind(
        &mut self,
        intent: &UploadIntent,
        origin: Option<ContentDigest>,
    ) -> Result<(), S3Error> {
        if intent.resource() != self.endpoint.resource()
            || self.intent.as_ref().is_some_and(|bound| bound != intent)
            || (self.intent.is_some() && self.origin != origin)
            || origin.is_some_and(|value| {
                value.algorithm() != DigestAlgorithm::Sha256
                    || value.bytes() == [0; 32]
                    || value.is_laboratory()
            })
        {
            return Err(S3Error::Binding);
        }
        if self.intent.is_none() {
            self.intent = Some(intent.clone());
            self.origin = origin;
        }
        Ok(())
    }

    fn active(&self, upload: &UploadId) -> Result<(), S3Error> {
        if self.phase != MultipartPhase::Uploading {
            return Err(S3Error::Uncertain);
        }
        if self.upload.as_ref() != Some(upload) {
            return Err(S3Error::Binding);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn exchange(
        &mut self,
        cx: &mut TransportCx<'_>,
        method: &str,
        query: &str,
        headers: &[(&'static str, String)],
        body: &[u8],
        digest: ContentDigest,
        payload: bool,
    ) -> Result<http::Reply, S3Error> {
        let operation = cx.operation();
        let now = self.check(cx, operation)?;
        // Reserve the full bounded response, all framing and scratch before
        // allocation or socket creation. A payload is already protocol-charged.
        let extra_body = if payload { 0 } else { body.len() as u64 };
        cx.charge_io(
            now,
            self.limits.memory_per_call(),
            (self.limits.header_bytes + self.limits.wire_bytes) as u64 + extra_body,
        )
        .map_err(|_| S3Error::Authority)?;
        let head = signing::request_head(
            &self.endpoint,
            &self.credentials,
            now,
            method,
            query,
            headers,
            digest,
            body.len(),
            self.limits.header_bytes,
        )?;
        http::exchange(
            &self.endpoint,
            self.limits,
            &mut self.clock,
            cx,
            now,
            &head,
            body,
            method == "HEAD",
        )
    }

    fn initiate_inner(
        &mut self,
        cx: &mut TransportCx<'_>,
        intent: &UploadIntent,
    ) -> Result<UploadId, S3Error> {
        let now = self.check(cx, TransportOperation::Initiate)?;
        self.bind(intent, cx.origin_binding())?;
        if self.phase == MultipartPhase::Uploading {
            return self.upload.clone().ok_or(S3Error::Binding);
        }
        if self.phase != MultipartPhase::Prepared {
            return Err(S3Error::Uncertain);
        }
        if let Some(lock) = &self.object_lock {
            lock.ensure_in_future(now)?;
        }
        self.phase = MultipartPhase::Uncertain(TransportOperation::Initiate);
        let mut headers = vec![
            ("x-amz-checksum-algorithm", "SHA256".to_owned()),
            ("x-amz-checksum-type", "COMPOSITE".to_owned()),
            (
                "x-amz-meta-fss-intent",
                signing::hex(&intent.digest().bytes()),
            ),
            (
                "x-amz-meta-fss-plan",
                signing::hex(&intent.plan_digest().bytes()),
            ),
            (
                "x-amz-meta-fss-root",
                signing::hex(&intent.manifest_root().bytes()),
            ),
        ];
        if let Some(origin) = self.origin {
            headers.push(("x-amz-meta-fss-origin", signing::hex(&origin.bytes())));
        }
        if let Some(lock) = &self.object_lock {
            headers.extend(lock.headers());
        }
        let response = self.exchange(
            cx,
            "POST",
            "uploads=",
            &headers,
            &[],
            ContentDigest::sha256(b""),
            false,
        )?;
        response.status(200)?;
        let fields = xml::response(&response.0.body, "InitiateMultipartUploadResult")?;
        xml::target(&fields, &self.endpoint.bucket, &self.endpoint.key)?;
        let id = xml::required(&fields, "UploadId")?;
        if id.is_empty() || id.len() > 1024 || id.chars().any(char::is_control) {
            return Err(S3Error::Protocol);
        }
        let upload = UploadId(id.to_owned());
        self.upload = Some(upload.clone());
        self.phase = MultipartPhase::Uploading;
        Ok(upload)
    }

    fn upload_inner(
        &mut self,
        cx: &mut TransportCx<'_>,
        upload: &UploadId,
        chunk: &PlannedChunk,
        bytes: &[u8],
        content_digest: ContentDigest,
    ) -> Result<PartReceipt, S3Error> {
        self.check(cx, TransportOperation::UploadPart)?;
        self.active(upload)?;
        if chunk.index >= 10_000
            || chunk.len != bytes.len() as u64
            || bytes.len() > 64 * 1024 * 1024
            || ContentDigest::sha256(bytes) != content_digest
        {
            return Err(S3Error::Configuration);
        }
        if let Some(part) = self.parts.get(&chunk.index) {
            return if part.content_digest == content_digest {
                Ok(part.clone())
            } else {
                Err(S3Error::Binding)
            };
        }
        let intended = (chunk.len, content_digest);
        if self
            .intended
            .get(&chunk.index)
            .is_some_and(|original| *original != intended)
        {
            return Err(S3Error::Binding);
        }
        if let std::collections::btree_map::Entry::Vacant(e) = self.intended.entry(chunk.index) {
            // Admit the retained map entry before allocation. Its lifetime
            // includes a lost ACK, so recovery can compare the original bytes.
            cx.charge_io(cx.now(), 256, 0)
                .map_err(|_| S3Error::Authority)?;
            e.insert(intended);
        }
        let confirmed_bytes = self
            .confirmed_bytes
            .checked_add(chunk.len)
            .ok_or(S3Error::Limit)?;
        self.phase = MultipartPhase::Uncertain(TransportOperation::UploadPart);
        let checksum = signing::base64(&content_digest.bytes());
        let part_number = (chunk.index + 1).to_string();
        let query = signing::query(&[("partNumber", &part_number), ("uploadId", &upload.0)]);
        let response = self.exchange(
            cx,
            "PUT",
            &query,
            &[("x-amz-checksum-sha256", checksum.clone())],
            bytes,
            content_digest,
            true,
        )?;
        response.status(200)?;
        if !response.0.body.is_empty()
            || response.unique_header("x-amz-checksum-sha256")? != checksum
        {
            return Err(S3Error::Protocol);
        }
        let etag = response.unique_header("etag")?;
        if etag.is_empty() || etag.len() > 1024 || etag.chars().any(char::is_control) {
            return Err(S3Error::Protocol);
        }
        let receipt = PartReceipt {
            index: chunk.index,
            content_digest,
            etag: ETag(etag.to_owned()),
        };
        self.parts.insert(chunk.index, receipt.clone());
        self.confirmed_bytes = confirmed_bytes;
        self.phase = MultipartPhase::Uploading;
        Ok(receipt)
    }

    fn complete_inner(
        &mut self,
        cx: &mut TransportCx<'_>,
        upload: &UploadId,
        intent: &UploadIntent,
        parts: &[PartReceipt],
    ) -> Result<(), S3Error> {
        let now = self.check(cx, TransportOperation::Complete)?;
        self.bind(intent, cx.origin_binding())?;
        self.active(upload)?;
        if parts.len() != self.parts.len()
            || parts.is_empty()
            || parts.len() > 10_000
            || parts.iter().enumerate().any(|(index, part)| {
                part.index != index as u64 || self.parts.get(&part.index) != Some(part)
            })
        {
            return Err(S3Error::Binding);
        }
        let bound = xml::completion_bound(parts.len())?;
        cx.charge_io(now, bound as u64 * 2, 0)
            .map_err(|_| S3Error::Authority)?;
        let body = xml::completion(parts)?;
        let digest = ContentDigest::sha256(&body);
        self.phase = MultipartPhase::Uncertain(TransportOperation::Complete);
        let query = signing::query(&[("uploadId", &upload.0)]);
        let response = self.exchange(
            cx,
            "POST",
            &query,
            &[
                ("content-type", "application/xml".to_owned()),
                ("if-none-match", "*".to_owned()),
                ("x-amz-checksum-type", "COMPOSITE".to_owned()),
            ],
            &body,
            digest,
            false,
        )?;
        response.status(200)?;
        // HTTP 200 may contain whitespace followed by Error. Only the complete,
        // bounded success document plus its independently returned checksum counts.
        let fields = xml::response(&response.0.body, "CompleteMultipartUploadResult")?;
        xml::target(&fields, &self.endpoint.bucket, &self.endpoint.key)?;
        let etag = xml::required(&fields, "ETag")?;
        if etag.is_empty()
            || etag.len() > 1024
            || xml::required(&fields, "ChecksumSHA256")? != xml::composite_checksum(parts.iter())
            || fields
                .get("ChecksumType")
                .is_some_and(|kind| kind != "COMPOSITE")
        {
            return Err(S3Error::Protocol);
        }
        self.phase = MultipartPhase::Completed;
        Ok(())
    }

    fn abort_inner(
        &mut self,
        cx: &mut TransportCx<'_>,
        upload: &UploadId,
        intent: &UploadIntent,
    ) -> Result<(), S3Error> {
        self.check(cx, TransportOperation::Abort)?;
        self.bind(intent, cx.origin_binding())?;
        self.active(upload)?;
        // All earlier sends had full acknowledgements and this owner never
        // dispatches concurrently. An uncertain earlier send cannot reach here.
        self.phase = MultipartPhase::Uncertain(TransportOperation::Abort);
        let query = signing::query(&[("uploadId", &upload.0)]);
        let response = self.exchange(
            cx,
            "DELETE",
            &query,
            &[],
            &[],
            ContentDigest::sha256(b""),
            false,
        )?;
        response.status(204)?;
        if !response.0.body.is_empty() {
            return Err(S3Error::Protocol);
        }
        self.phase = MultipartPhase::Aborted;
        Ok(())
    }

    fn reconcile_inner(
        &mut self,
        cx: &mut TransportCx<'_>,
        intent: &UploadIntent,
    ) -> Result<Reconciliation, S3Error> {
        if cx.is_media_retrieval() {
            return Err(S3Error::Binding);
        }
        self.check(cx, TransportOperation::Reconcile)?;
        self.bind(intent, cx.origin_binding())?;
        let mut observation = Reconciliation {
            intent_digest: intent.digest(),
            state: ProviderUploadState::Unknown,
        };
        if self.phase == MultipartPhase::Uncertain(TransportOperation::UploadPart) {
            return self.reconcile_part(cx, intent);
        }
        // A standard S3 listing cannot establish that a lost initiation or
        // abort did not run. Completion requires the complete acknowledged
        // inventory and this journal's initiation metadata for a positive proof.
        if self.phase != MultipartPhase::Uncertain(TransportOperation::Complete) {
            return Ok(observation);
        }
        // An identical semantic intent can be attempted by another journal.
        // Only an origin committed before this initiation distinguishes its
        // completed object from a prior attempt that left this upload active.
        // Legacy and non-durable uploads therefore cannot acquire positive
        // completion evidence from object metadata alone.
        let Some(origin) = self.origin else {
            return Ok(observation);
        };
        if self.upload.is_none()
            || self.parts.is_empty()
            || self.parts.len() > 10_000
            || self
                .parts
                .values()
                .enumerate()
                .any(|(index, part)| part.index != index as u64)
        {
            return Err(S3Error::Binding);
        }
        let response = self.exchange(
            cx,
            "HEAD",
            "",
            &[("x-amz-checksum-mode", "ENABLED".to_owned())],
            &[],
            ContentDigest::sha256(b""),
            false,
        )?;
        // Missing, denied, redirected or conflicting objects say nothing about
        // whether the original request committed. No observation here ever
        // authorizes another Complete, UploadPart, Abort or Initiate request.
        if response.0.status != 200 {
            return Ok(observation);
        }
        // The checksum scratch scales with part count, independently of the
        // configured response/header bounds. Admit it before allocating it.
        cx.charge_io(cx.now(), self.parts.len() as u64 * 32, 0)
            .map_err(|_| S3Error::Authority)?;
        for (name, expected) in [
            (
                "x-amz-meta-fss-intent",
                signing::hex(&intent.digest().bytes()),
            ),
            (
                "x-amz-meta-fss-plan",
                signing::hex(&intent.plan_digest().bytes()),
            ),
            (
                "x-amz-meta-fss-root",
                signing::hex(&intent.manifest_root().bytes()),
            ),
            ("x-amz-meta-fss-origin", signing::hex(&origin.bytes())),
            (
                "x-amz-checksum-sha256",
                xml::composite_checksum(self.parts.values()),
            ),
            ("x-amz-checksum-type", "COMPOSITE".to_owned()),
            ("content-length", self.confirmed_bytes.to_string()),
        ] {
            if response.optional_header(name)? != Some(expected.as_str()) {
                return Ok(observation);
            }
        }
        if let Some(lock) = &self.object_lock
            && (response.optional_header("x-amz-object-lock-mode")? != Some(lock.mode().as_str())
                || !response
                    .optional_header("x-amz-object-lock-retain-until-date")?
                    .is_some_and(|actual| {
                        retain_until_header_matches(actual, lock.retain_until_utc())
                    }))
        {
            return Ok(observation);
        }
        if response.optional_header("content-range")?.is_some()
            || response
                .optional_header("x-amz-delete-marker")?
                .is_some_and(|value| value != "false")
            || !response.optional_header("etag")?.is_some_and(|value| {
                !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
            })
        {
            return Ok(observation);
        }
        let upload = self.upload.as_ref().ok_or(S3Error::Binding)?;
        let inventory_bytes =
            self.parts
                .values()
                .try_fold(upload.0.len() as u64, |sum, part| {
                    sum.checked_add(
                        std::mem::size_of::<PartReceipt>() as u64 + part.etag.0.len() as u64,
                    )
                    .ok_or(S3Error::Limit)
                })?;
        cx.charge_io(cx.now(), inventory_bytes, 0)
            .map_err(|_| S3Error::Authority)?;
        observation.state = ProviderUploadState::Completed {
            upload: upload.clone(),
            manifest_root: intent.manifest_root(),
            parts: self.parts.values().cloned().collect(),
        };
        // The owning protocol validates and durably records this observation.
        // Keep the adapter's uncertain phase so a failed journal append or a
        // separately owned read-only observation cannot reactivate old work.
        Ok(observation)
    }

    fn reconcile_part(
        &mut self,
        cx: &mut TransportCx<'_>,
        intent: &UploadIntent,
    ) -> Result<Reconciliation, S3Error> {
        let mut observation = Reconciliation {
            intent_digest: intent.digest(),
            state: ProviderUploadState::Unknown,
        };
        // This first slice belongs to the original pending mutation owner.
        // Observing a closed owner cannot resurrect it or confer write grants.
        if self.origin.is_none() || !cx.is_durable() || cx.is_read_only_observation() {
            return Ok(observation);
        }
        cx.require_forward_reconciliation()
            .map_err(|_| S3Error::Authority)?;
        // A nonterminal observation must leave one operation and native
        // exchange allowance for aborting staging after a cold reopen.
        let remaining = cx.authority().budget().remaining();
        let memory_floor = self.limits.memory_per_call();
        let wire_floor = (self.limits.header_bytes + self.limits.wire_bytes) as u64;
        if remaining.bytes < memory_floor * 2 || remaining.network_bytes < wire_floor * 2 {
            return Err(S3Error::Authority);
        }
        if self.intended.is_empty()
            || self.intended.len() > inventory::MAX_PARTS
            || self.intended.len() != self.parts.len() + 1
        {
            return Ok(observation);
        }
        let upload = self.upload.as_ref().ok_or(S3Error::Binding)?;
        let query = signing::query(&[
            ("max-parts", "1000"),
            ("part-number-marker", "0"),
            ("uploadId", &upload.0),
        ]);
        let response = self.exchange(
            cx,
            "GET",
            &query,
            &[],
            &[],
            ContentDigest::sha256(b""),
            false,
        )?;
        if response.0.status != 200 {
            return Ok(observation);
        }
        let upload = self.upload.as_ref().ok_or(S3Error::Binding)?;
        let Some(parts) = inventory::verify(
            &response.0.body,
            &self.endpoint.bucket,
            &self.endpoint.key,
            upload,
            &self.intended,
            &self.parts,
        )?
        else {
            return Ok(observation);
        };
        // Parsing and checksum comparison cannot hide an expiry or revocation.
        self.check(cx, TransportOperation::Reconcile)?;
        observation.state = ProviderUploadState::Active {
            upload: self.upload.clone().ok_or(S3Error::Binding)?,
            parts,
        };
        // The protocol must durably accept this inventory before any new work.
        // Keep the adapter uncertain; cold recovery from its committed journal
        // creates the next active adapter. No same-call mutation is dispatched.
        Ok(observation)
    }
}
impl<C: S3Clock> MultipartTransport for NativeS3Transport<C> {
    fn initiate(
        &mut self,
        cx: &mut TransportCx<'_>,
        intent: &UploadIntent,
    ) -> Result<UploadId, String> {
        self.initiate_inner(cx, intent)
            .map_err(|error| error.to_string())
    }

    fn upload_part(
        &mut self,
        cx: &mut TransportCx<'_>,
        upload: &UploadId,
        chunk: &PlannedChunk,
        bytes: &[u8],
        content_digest: ContentDigest,
    ) -> Result<PartReceipt, String> {
        self.upload_inner(cx, upload, chunk, bytes, content_digest)
            .map_err(|error| error.to_string())
    }

    fn complete(
        &mut self,
        cx: &mut TransportCx<'_>,
        upload: &UploadId,
        intent: &UploadIntent,
        parts: &[PartReceipt],
    ) -> Result<(), String> {
        self.complete_inner(cx, upload, intent, parts)
            .map_err(|error| error.to_string())
    }

    fn abort(
        &mut self,
        cx: &mut TransportCx<'_>,
        upload: &UploadId,
        intent: &UploadIntent,
    ) -> Result<(), String> {
        self.abort_inner(cx, upload, intent)
            .map_err(|error| error.to_string())
    }

    fn reconcile(
        &mut self,
        cx: &mut TransportCx<'_>,
        intent: &UploadIntent,
    ) -> Result<Reconciliation, String> {
        self.reconcile_inner(cx, intent)
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod pass2_object_lock_tests {
    use super::retain_until_header_matches;

    #[test]
    fn retain_until_matches_exact_and_aws_zero_fractional_seconds() {
        let exp = "2030-01-01T00:00:00Z";
        assert!(retain_until_header_matches("2030-01-01T00:00:00Z", exp));
        assert!(retain_until_header_matches("2030-01-01T00:00:00.0Z", exp));
        assert!(retain_until_header_matches("2030-01-01T00:00:00.000Z", exp));
        assert!(retain_until_header_matches(
            "2030-01-01T00:00:00.000000Z",
            exp
        ));
        assert!(retain_until_header_matches(
            "2030-01-01T00:00:00.000000000Z",
            exp
        ));
        // Non-zero fractional seconds, empty dot, >9 digits, missing Z, or shifted second must fail.
        assert!(!retain_until_header_matches(
            "2030-01-01T00:00:00.001Z",
            exp
        ));
        assert!(!retain_until_header_matches(
            "2029-12-31T23:59:59.999Z",
            exp
        ));
        assert!(!retain_until_header_matches("2030-01-01T00:00:00.Z", exp));
        assert!(!retain_until_header_matches(
            "2030-01-01T00:00:00.0000000000Z",
            exp
        ));
        assert!(!retain_until_header_matches(
            "2030-01-01T00:00:00.000+00:00",
            exp
        ));
    }

    #[test]
    fn endpoint_rejects_mapped_ipv6_broadcast_numeric_dns_bad_ports_and_buckets()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::{S3AddressingStyle, S3Endpoint, S3Error};
        use crate::notify::x509::TlsTrustPolicy;
        use fss_core::ContentDigest;
        use std::net::SocketAddr;

        let trust = TlsTrustPolicy::from_pinned_leaf_spki(ContentDigest::sha256(b"spki-pin"));
        let approval = ContentDigest::sha256(b"local-approval");
        for bad_host in [
            "::ffff:0.0.0.0",
            "[::ffff:0.0.0.0]",
            "::ffff:224.0.0.1",
            "::ffff:255.255.255.255",
            "255.255.255.255",
            "127.1",
            "0x7f000001",
            "foo.0x1f",
            "foo.42",
        ] {
            assert_eq!(
                S3Endpoint::new_https(
                    None,
                    bad_host,
                    443,
                    "us-east-1",
                    "archive",
                    "k",
                    trust.clone(),
                )
                .err(),
                Some(S3Error::Configuration),
                "host `{bad_host}` must be rejected"
            );
        }

        let peer: SocketAddr = "127.0.0.1:9000".parse()?;
        for bad_plain in [
            "localhost:0",
            "localhost:080",
            "localhost:65536",
            "[::1]:0",
            "[::1]:09000",
            "[::1]:99999",
            "::1",
            "fe80::1",
            "..:9000",
            "-bad-:9000",
            "..",
            "-bad-",
        ] {
            assert_eq!(
                S3Endpoint::new(peer, bad_plain, "us-east-1", "archive", "k", approval).err(),
                Some(S3Error::Configuration),
                "plaintext host `{bad_plain}` must be rejected"
            );
        }
        for good_plain in ["localhost", "127.0.0.1", "127.0.0.1:9000", "[::1]:9000"] {
            assert!(
                S3Endpoint::new(peer, good_plain, "us-east-1", "archive", "k", approval).is_ok(),
                "plaintext host `{good_plain}` must remain accepted"
            );
        }

        let vhost = S3Endpoint::new(
            peer,
            "LOCALHOST:9000",
            "us-east-1",
            "archive",
            "k",
            approval,
        )?
        .with_addressing_style(S3AddressingStyle::VirtualHosted)?;
        assert_eq!(vhost.host(), "archive.localhost:9000");

        for bad_bucket in ["a..b", "a.-b", "a-.b", "192.168.1.1", "10.0.00.1"] {
            assert_eq!(
                S3Endpoint::new(
                    peer,
                    "localhost:9000",
                    "us-east-1",
                    bad_bucket,
                    "k",
                    approval
                )
                .err(),
                Some(S3Error::Configuration),
                "bucket `{bad_bucket}` must be rejected"
            );
        }
        Ok(())
    }
}
