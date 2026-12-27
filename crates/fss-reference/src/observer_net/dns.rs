#![forbid(unsafe_code)]
//! Anti-SSRF DNS policy, endpoint validation, direct-only TCP connect helper, and
//! `NetworkZone::Model` enforcer integration for semantic observers (`SSO-04`, `ADR-0017`).
//!
//! Semantic plane: `"authority"` (boundary egress admission only — zero effect authority).
//!
//! # Security Guarantees
//! - Unwraps IPv4-mapped IPv6 (`::ffff:0:0/96`) before evaluating cloud SSRF blocklists or LAN
//!   sidecar allowlists.
//! - Rejects obfuscated numeric and `0x`/`0X` hex rightmost TLD labels (`127.1`, `2130706433`,
//!   `0x7f000001`).
//! - Fails closed on **split-horizon DNS rebinding**: if *any* address in a DNS response violates
//!   the active [`ObserverExecutionTier`] policy (even past index 8), the entire resolution is
//!   rejected rather than silently connecting to another record.
//! - Connects directly to validated [`SocketAddr`] entries while retaining the original unbracketed
//!   hostname for TLS SNI/SAN verification.
//! - Enforces direct-only egress (`ignore_proxy_env == true` unconditionally), ignoring ambient
//!   `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` environment variables without mutating process env.
//! - Integrates directly with [`NetworkZoneEnforcer`] over [`NetworkZone::Model`] (admitting
//!   [`RuntimeGrant::ModelInfer`] per `ADR-0017` Option A).

use core::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use fss_core::semantic_observer::ObserverExecutionTier;
use fss_core::text_sanitize::reject_secret_in_endpoint;
use fss_core::{IdempotencyKey, RegionTree, ResourcePressure, RuntimeGrant, TimestampNs};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::network_zone::{
    ERR_NET_SSRF_OR_DNS_PIN_001, ERR_NET_UNAUTHORIZED_001, EgressRequest, EgressTraceSink,
    NetworkEgressDecisionReceipt, NetworkProtocol, NetworkZone, NetworkZoneEnforcer,
    NetworkZoneError, is_cloud_metadata_ip, is_ipv4_mapped_v6,
};
use fss_runtime::observability::CorrelationContext;
use fss_vault::scope::canonicalize_observer_endpoint_scope;

use super::ObserverTransportError;

/// Inclusive hard cap on deduplicated DNS socket addresses admitted per resolution.
pub const MAX_OBSERVER_DNS_ADDRS: usize = 8;

/// Default total TCP connect timeout budget in milliseconds (`5 s`).
pub const DEFAULT_OBSERVER_CONNECT_TIMEOUT_MS: u32 = 5_000;

/// Inclusive hard ceiling on TCP connect timeout budget in milliseconds (`30 s`).
pub const MAX_OBSERVER_CONNECT_TIMEOUT_MS: u32 = 30_000;

/// Ambient proxy environment variable names intentionally ignored by direct-only observer egress.
pub const IGNORED_PROXY_ENV_VARS: &[&str] = &[
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "WS_PROXY",
    "ws_proxy",
    "WSS_PROXY",
    "wss_proxy",
];

/// Unwraps IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into its underlying `IpAddr::V4`.
#[must_use]
fn unwrap_ipv4_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Returns `true` iff `ip` is forbidden as a resolved destination for
/// [`ObserverExecutionTier::ExternalCloudApi`] (full SSRF blocklist).
///
/// Unwraps IPv4-mapped IPv6 (`::ffff:0:0/96`) via `Ipv6Addr::to_ipv4_mapped` before applying
/// IPv4 CIDR checks. Blocks:
/// - **IPv4:** loopback (`127/8`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local
///   (`169.254/16`), CGNAT (`100.64.0.0/10`), benchmark (`198.18.0.0/15`), unspecified
///   (`0.0.0.0/8`), multicast (`224/4`), broadcast (`255.255.255.255`), IETF protocol
///   (`192.0.0.0/24`), documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and
///   reserved Class E (`240.0.0.0/4`).
/// - **IPv6:** loopback (`::1`), unspecified (`::`), multicast (`ff00::/8`), link-local
///   (`fe80::/10`), deprecated site-local (`fec0::/10`), ULA (`fc00::/7`), NAT64
///   (`64:ff9b::/96` and `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001:0000::/32`),
///   documentation (`2001:db8::/32`), discard (`100::/64`), IPv4-translated (`::ffff:0:0:0/96`),
///   and deprecated IPv4-compatible (`::/96`).
#[must_use]
pub fn is_forbidden_cloud_observer_ip(ip: IpAddr) -> bool {
    let unwrapped = unwrap_ipv4_mapped(ip);
    if is_cloud_metadata_ip(ip) || is_cloud_metadata_ip(unwrapped) {
        return true;
    }
    match unwrapped {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 127 // 127.0.0.0/8 loopback
                || o[0] == 10 // 10.0.0.0/8 RFC1918
                || (o[0] == 172 && (16..=31).contains(&o[1])) // 172.16.0.0/12 RFC1918
                || (o[0] == 192 && o[1] == 168) // 192.168.0.0/16 RFC1918
                || (o[0] == 169 && o[1] == 254) // 169.254.0.0/16 link-local / IMDS
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT / Tailscale / Alibaba IMDS
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 RFC2544 benchmark
                || o[0] == 0 // 0.0.0.0/8 unspecified / "this network"
                || (o[0] & 0xf0) == 224 // 224.0.0.0/4 multicast
                || v4.is_broadcast() // 255.255.255.255
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
                || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24 TEST-NET-1
                || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24 TEST-NET-2
                || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24 TEST-NET-3
                || o[0] >= 240 // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback() // ::1
                || v6.is_unspecified() // ::
                || v6.is_multicast() // ff00::/8
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (s[0] == 0x0064
                    && s[1] == 0xff9b
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0
                    && s[5] == 0) // 64:ff9b::/96 NAT64 well-known
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001) // 64:ff9b:1::/48 NAT64 local-use
                || s[0] == 0x2002 // 2002::/16 6to4
                || (s[0] == 0x2001 && s[1] == 0x0000) // 2001:0000::/32 Teredo
                || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 documentation
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // 100::/64 discard
                || (s[0] == 0
                    && s[1] == 0
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0xffff
                    && s[5] == 0) // ::ffff:0:0:0/96 IPv4-translated
                || (s[0] == 0
                    && s[1] == 0
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0
                    && s[5] == 0) // ::/96 deprecated IPv4-compatible
        }
    }
}

/// Returns `true` iff `ip` is permitted as a resolved destination for
/// [`ObserverExecutionTier::OwnerHostedLanSidecar`].
///
/// Unwraps IPv4-mapped IPv6 (`::ffff:0:0/96`), unconditionally rejects cloud metadata endpoints
/// (including Alibaba IMDS `100.100.100.200` inside `100.64/10` and the AWS IPv6 metadata / EKS
/// Pod Identity range `fd00:ec2::/32` covering `fd00:ec2::254` and `fd00:ec2::23` inside
/// `fc00::/7`), and allows **only**:
/// - exact loopback `127.0.0.1` or `::1`,
/// - RFC1918 private ranges (`10/8`, `172.16/12`, `192.168/16`),
/// - IPv6 ULA (`fc00::/7`, excluding `fd00:ec2::/32`), or
/// - CGNAT (`100.64.0.0/10`, for owner Tailscale VPN meshes).
///
/// All public, unspecified (`0.0.0.0`, `::`), link-local (`169.254/16`, `fe80::/10`), multicast,
/// and broadcast addresses are rejected fail-closed.
#[must_use]
pub fn is_allowed_lan_sidecar_ip(ip: IpAddr) -> bool {
    let unwrapped = unwrap_ipv4_mapped(ip);
    if is_cloud_metadata_ip(ip) || is_cloud_metadata_ip(unwrapped) {
        return false;
    }
    match unwrapped {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() || v4.is_link_local() {
                return false;
            }
            let o = v4.octets();
            v4 == Ipv4Addr::LOCALHOST
                || o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if s[0] == 0xfd00 && s[1] == 0x0ec2 {
                // Block AWS IPv6 metadata / Pod Identity `fd00:ec2::/32` (`::254`, `::23`, etc.).
                return false;
            }
            v6.is_loopback() || (s[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Validates an observer endpoint host token (valid IPv4 literal, bracketed IPv6 literal, or
/// ASCII DNS hostname `1..=253` bytes).
///
/// Rejects:
/// - unbracketed IPv6 literals or stray brackets,
/// - leading, trailing, or consecutive `.` characters,
/// - labels outside `1..=63` bytes, containing characters outside `[a-zA-Z0-9-]`, or starting/ending
///   with `-`,
/// - all-ASCII-digit rightmost TLD labels (`127.1`, `2130706433`, `example.123`), and
/// - `0x` / `0X` hex-prefixed rightmost TLD labels (`0x7f000001`, `example.0x1`).
#[must_use]
pub fn is_valid_observer_hostname(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().is_ok();
    }
    if host.contains('[') || host.contains(']') || host.contains(':') || host.len() > 253 {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    if last_label.is_empty() {
        return false;
    }
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if last_label.starts_with("0x") || last_label.starts_with("0X") {
        return false;
    }
    true
}

/// Returns the static names of any ambient proxy environment variables currently set and non-empty.
///
/// Direct-only observer egress unconditionally ignores these variables. This helper neither
/// mutates the process environment nor reads/returns variable values (which may contain embedded
/// proxy credentials).
#[must_use]
pub fn detect_ignored_proxy_env_present() -> Vec<&'static str> {
    IGNORED_PROXY_ENV_VARS
        .iter()
        .copied()
        .filter(|name| std::env::var_os(name).is_some_and(|val| !val.is_empty()))
        .collect()
}

/// Validated, canonicalized, secret-free semantic observer endpoint descriptor.
///
/// All fields are strictly private so external callers can obtain a `ValidatedObserverEndpoint`
/// only via [`ObserverDnsPolicy::validate_endpoint`] and cannot tamper with its scheme, host,
/// port, plaintext flag, or execution tier after validation.
#[derive(Clone, Eq, PartialEq)]
pub struct ValidatedObserverEndpoint {
    /// Canonical vault endpoint scope (`"{scheme}://{lower_host}:{port}{base_path}"`, query stripped).
    canonical_scope: String,
    /// Normalized lowercase scheme (`"https"`, `"wss"`, or loopback-only `"http"` / `"ws"`).
    scheme: String,
    /// Unbracketed lowercase hostname or IP literal (for TLS SNI/SAN and `NetworkZoneEnforcer`).
    host: String,
    /// Explicit or default TCP port (`1..=65535`).
    port: u16,
    /// Normalized absolute request path plus optional secret-checked `?query` (no `#fragment`).
    path_and_query: String,
    /// `true` iff this endpoint uses plaintext `http://` or `ws://` on exact loopback
    /// (`127.0.0.1` or `::1`) under explicit `OwnerHostedLanSidecar` opt-in.
    is_plaintext_loopback: bool,
    /// Execution boundary tier under which this endpoint was validated.
    tier: ObserverExecutionTier,
}

impl fmt::Debug for ValidatedObserverEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedObserverEndpoint")
            .field("canonical_scope", &self.canonical_scope)
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("has_query", &self.path_and_query.contains('?'))
            .field("is_plaintext_loopback", &self.is_plaintext_loopback)
            .field("tier", &self.tier)
            .finish()
    }
}

impl ValidatedObserverEndpoint {
    /// Returns the canonical vault endpoint scope (`"{scheme}://{lower_host}:{port}{base_path}"`,
    /// query stripped).
    #[must_use]
    pub fn canonical_scope(&self) -> &str {
        &self.canonical_scope
    }

    /// Returns the normalized lowercase scheme (`"https"`, `"wss"`, or loopback-only `"http"` /
    /// `"ws"`).
    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Returns the unbracketed lowercase hostname or IP literal (for TLS SNI/SAN and
    /// `NetworkZoneEnforcer`).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the explicit or default TCP port (`1..=65535`).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the normalized absolute request path plus optional secret-checked `?query` (no
    /// `#fragment`).
    #[must_use]
    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }

    /// Returns `true` iff this endpoint uses plaintext `http://` or `ws://` on exact loopback
    /// (`127.0.0.1` or `::1`) under explicit `OwnerHostedLanSidecar` opt-in.
    #[must_use]
    pub const fn is_plaintext_loopback(&self) -> bool {
        self.is_plaintext_loopback
    }

    /// Returns the execution boundary tier under which this endpoint was validated.
    #[must_use]
    pub const fn tier(&self) -> ObserverExecutionTier {
        self.tier
    }

    /// Formats the host with `[...]` brackets when it is an IPv6 literal, otherwise unchanged.
    #[must_use]
    pub fn bracketed_host(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    /// Formats the HTTP/1.1 `Host:` header value, bracketing IPv6 literals and omitting default
    /// ports (`443` for `https`/`wss`, `80` for `http`/`ws`).
    #[must_use]
    pub fn host_header(&self) -> String {
        let host = self.bracketed_host();
        let default_port = match self.scheme.as_str() {
            "https" | "wss" => 443_u16,
            "http" | "ws" => 80_u16,
            _ => 0_u16,
        };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Returns `true` iff the scheme uses TLS (`https` or `wss`).
    #[must_use]
    pub fn is_tls(&self) -> bool {
        matches!(self.scheme.as_str(), "https" | "wss")
    }

    /// Returns `true` iff the scheme is a WebSocket transport (`ws` or `wss`).
    #[must_use]
    pub fn is_websocket(&self) -> bool {
        matches!(self.scheme.as_str(), "ws" | "wss")
    }

    /// Returns `Some(ip)` if `self.host` is a literal IP address, else `None`.
    #[must_use]
    pub fn literal_ip(&self) -> Option<IpAddr> {
        self.host.parse::<IpAddr>().ok()
    }
}

/// Caller-supplied parameters for [`ObserverDnsPolicy::authorize_with_zone_enforcer`].
///
/// Target zone is always locked to [`NetworkZone::Model`] and `redirect_hop_count` is always
/// locked to `0` (fail-closed anti-redirect).
pub struct ObserverZoneAuthParams<'a> {
    /// Network zone from which the caller originates (`Model` or `Operator` allowed; `Source` and
    /// `VendorLab` are refused by `RISK-030` containment).
    pub origin_zone: NetworkZone,
    /// Caller's pinned expected immutable `NetworkZonePolicy` generation.
    pub expected_policy_generation: &'a str,
    /// Optional pinned immutable adapter/model generation presented for rule matching.
    pub adapter_generation: Option<&'a str>,
    /// Optional exact resource scope verified against `AuthorityCx::require_grant_for`.
    pub resource_scope: Option<&'a str>,
    /// `true` iff outbound bytes passed ON-LAN privacy redaction (`RISK-026`).
    pub privacy_minimized_projection: bool,
    /// `true` iff outbound payload carries unredacted raw media (refused on remote `Model`!).
    pub contains_raw_media: bool,
    /// Explicit caller-supplied timestamp (no ambient clock).
    pub requested_at: TimestampNs,
    /// Correlation context for the fail-closed audit log entry.
    pub correlation: CorrelationContext,
    /// Optional replay-safe idempotency key.
    pub idempotency_key: Option<&'a IdempotencyKey>,
    /// Active host resource pressure class (`Critical` sheds remote `Model` egress).
    pub pressure: ResourcePressure,
    /// Optional `SPAN-POLICY-DECIDE-001` trace sink.
    pub trace_sink: Option<EgressTraceSink<'a>>,
}

/// Fail-closed DNS resolution, SSRF guard, and direct-only connect policy for semantic observers.
///
/// Defaults to [`ObserverExecutionTier::LocalPureRustFmpk`] (all network egress refused) per
/// `ADR-0017`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObserverDnsPolicy {
    /// Execution boundary tier governing allowed IPs and plaintext loopback eligibility.
    pub tier: ObserverExecutionTier,
    /// Explicit opt-in permitting plaintext `http://`/`ws://` **strictly** on `127.0.0.1` or
    /// `[::1]` when `tier == OwnerHostedLanSidecar`. Defaults to `false`.
    pub allow_insecure_loopback_sidecar: bool,
    /// Maximum deduplicated socket addresses returned by [`Self::filter_resolved_addrs`]
    /// (`1..=8`, clamped to [`MAX_OBSERVER_DNS_ADDRS`]).
    pub max_addrs: usize,
    /// Total TCP connect deadline budget in milliseconds (`1..=30_000`).
    pub connect_timeout_ms: u32,
    /// Always `true` (direct-only egress ignoring proxy env vars). Setting `false` fails closed!
    pub ignore_proxy_env: bool,
}

impl Default for ObserverDnsPolicy {
    fn default() -> Self {
        Self::for_tier(ObserverExecutionTier::LocalPureRustFmpk)
    }
}

impl ObserverDnsPolicy {
    /// Constructs the default direct-only policy for `tier` (`allow_insecure_loopback_sidecar =
    /// false`, `max_addrs = 8`, `connect_timeout_ms = 5_000`, `ignore_proxy_env = true`).
    #[must_use]
    pub const fn for_tier(tier: ObserverExecutionTier) -> Self {
        Self {
            tier,
            allow_insecure_loopback_sidecar: false,
            max_addrs: MAX_OBSERVER_DNS_ADDRS,
            connect_timeout_ms: DEFAULT_OBSERVER_CONNECT_TIMEOUT_MS,
            ignore_proxy_env: true,
        }
    }

    /// Default policy for [`ObserverExecutionTier::ExternalCloudApi`].
    #[must_use]
    pub const fn cloud_default() -> Self {
        Self::for_tier(ObserverExecutionTier::ExternalCloudApi)
    }

    /// Default TLS-required policy for [`ObserverExecutionTier::OwnerHostedLanSidecar`].
    #[must_use]
    pub const fn lan_sidecar_default() -> Self {
        Self::for_tier(ObserverExecutionTier::OwnerHostedLanSidecar)
    }

    /// Builder setting `allow_insecure_loopback_sidecar`.
    #[must_use]
    pub const fn with_insecure_loopback_sidecar(mut self, allow: bool) -> Self {
        self.allow_insecure_loopback_sidecar = allow;
        self
    }

    /// Validates internal policy invariants fail-closed.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::EgressDenied`] if `ignore_proxy_env` is `false` or if
    /// `allow_insecure_loopback_sidecar` is enabled on a non-sidecar tier, and
    /// [`ObserverTransportError::InvalidInput`] on out-of-range limits.
    pub fn validate_policy(&self) -> Result<(), ObserverTransportError> {
        if !self.ignore_proxy_env {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "proxy environment forwarding is forbidden; observer egress is direct-only"
                    .to_owned(),
            });
        }
        if self.allow_insecure_loopback_sidecar
            && self.tier != ObserverExecutionTier::OwnerHostedLanSidecar
        {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail:
                    "allow_insecure_loopback_sidecar is permitted only for OwnerHostedLanSidecar"
                        .to_owned(),
            });
        }
        if self.max_addrs == 0 || self.max_addrs > MAX_OBSERVER_DNS_ADDRS {
            return Err(ObserverTransportError::InvalidInput {
                detail: "ObserverDnsPolicy max_addrs must be within 1..=8".to_owned(),
            });
        }
        if self.connect_timeout_ms == 0 || self.connect_timeout_ms > MAX_OBSERVER_CONNECT_TIMEOUT_MS
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "ObserverDnsPolicy connect_timeout_ms must be within 1..=30000".to_owned(),
            });
        }
        Ok(())
    }

    /// Validates and canonicalizes an observer endpoint URL against secret-hygiene rules,
    /// `fss_vault::scope::canonicalize_observer_endpoint_scope`, hostname anti-obfuscation rules,
    /// plaintext loopback restrictions, and literal-IP tier policy.
    ///
    /// # Errors
    /// - [`ObserverTransportError::EgressDenied`] when `tier == LocalPureRustFmpk` or plaintext
    ///   `http://`/`ws://` is used without authorized loopback sidecar opt-in.
    /// - [`ObserverTransportError::InvalidInput`] on embedded credentials, fragments, malformed
    ///   syntax, or over-length scopes (never echoing the raw URL or secret!).
    /// - [`ObserverTransportError::DnsBlocked`] on obfuscated numeric/`0x` TLDs or literal IPs
    ///   forbidden for `self.tier`.
    pub fn validate_endpoint(
        &self,
        url: &str,
    ) -> Result<ValidatedObserverEndpoint, ObserverTransportError> {
        self.validate_policy()?;
        if self.tier == ObserverExecutionTier::LocalPureRustFmpk {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "LocalPureRustFmpk tier prohibits all outbound network egress".to_owned(),
            });
        }
        if let Err(reason) = reject_secret_in_endpoint(url) {
            return Err(ObserverTransportError::InvalidInput {
                detail: format!("observer endpoint rejected: {reason}"),
            });
        }

        let (raw_scheme, raw_rest) =
            url.split_once("://")
                .ok_or_else(|| ObserverTransportError::InvalidInput {
                    detail: "observer endpoint must include an explicit scheme".to_owned(),
                })?;
        let lower_scheme = raw_scheme.to_ascii_lowercase();
        let raw_is_plaintext = matches!(lower_scheme.as_str(), "http" | "ws");
        if !matches!(lower_scheme.as_str(), "https" | "wss" | "http" | "ws") {
            return Err(ObserverTransportError::InvalidInput {
                detail: "observer endpoint scheme must be https, wss, or loopback-only http/ws"
                    .to_owned(),
            });
        }

        // Pre-screen raw host token so obfuscated numeric/`0x` hosts produce DnsBlocked
        // consistently even before vault scope canonicalization rejects all-numeric labels.
        let (before_query, raw_query) = match raw_rest.split_once('?') {
            Some((before, q)) => (before, Some(q)),
            None => (raw_rest, None),
        };
        let raw_authority = before_query.split('/').next().unwrap_or("");
        if let Some(raw_host) = extract_raw_host_token(raw_authority)
            && !is_valid_observer_hostname(raw_host)
        {
            return Err(ObserverTransportError::DnsBlocked {
                detail: "observer endpoint hostname failed syntax or numeric/hex TLD validation"
                    .to_owned(),
            });
        }

        let canonical_scope = canonicalize_observer_endpoint_scope(url).map_err(|err| {
            if raw_is_plaintext && err.to_string().contains("plaintext") {
                ObserverTransportError::EgressDenied {
                    zone_error_id: None,
                    detail: "plaintext http/ws observer endpoints are restricted to loopback 127.0.0.1 or [::1]"
                        .to_owned(),
                }
            } else {
                ObserverTransportError::InvalidInput {
                    detail: "observer endpoint failed canonical scope validation".to_owned(),
                }
            }
        })?;

        let (scheme, after_scheme) = canonical_scope.split_once("://").ok_or_else(|| {
            ObserverTransportError::InvalidInput {
                detail: "canonical observer scope missing scheme separator".to_owned(),
            }
        })?;
        let (canonical_authority, base_path) = match after_scheme.find('/') {
            Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
            None => (after_scheme, "/"),
        };
        let (canonical_host_token, host, port) = parse_canonical_authority(canonical_authority)?;

        if !is_valid_observer_hostname(canonical_host_token) {
            return Err(ObserverTransportError::DnsBlocked {
                detail: "observer endpoint hostname failed anti-obfuscation validation".to_owned(),
            });
        }

        let is_plaintext = matches!(scheme, "http" | "ws");
        let is_exact_loopback = host == "127.0.0.1" || host == "::1";
        if is_plaintext
            && !(self.tier == ObserverExecutionTier::OwnerHostedLanSidecar
                && self.allow_insecure_loopback_sidecar
                && is_exact_loopback)
        {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "plaintext http/ws egress requires OwnerHostedLanSidecar with allow_insecure_loopback_sidecar=true on 127.0.0.1 or [::1]"
                    .to_owned(),
            });
        }

        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_ipv4_mapped_v6(ip) {
                return Err(ObserverTransportError::DnsBlocked {
                    detail: "IPv4-mapped IPv6 literal host (::ffff:...) is forbidden".to_owned(),
                });
            }
            self.check_ip_allowed_for_tier(ip)?;
        }

        let scheme_owned = scheme.to_owned();
        let host_owned = host.to_owned();
        let path_and_query = match raw_query {
            Some(q) if !q.is_empty() => format!("{base_path}?{q}"),
            _ => base_path.to_owned(),
        };

        Ok(ValidatedObserverEndpoint {
            canonical_scope,
            scheme: scheme_owned,
            host: host_owned,
            port,
            path_and_query,
            is_plaintext_loopback: is_plaintext && is_exact_loopback,
            tier: self.tier,
        })
    }

    /// Validates, unwraps IPv4-mapped IPv6, pins `endpoint.port`, deduplicates (preserving order),
    /// and caps (`<= min(self.max_addrs, 8)`) a raw DNS resolution result.
    ///
    /// **Fail-closed split-horizon guard:** inspects *every* entry in `raw` before capping; if
    /// *any* resolved IP violates `self.tier` policy (or points off-loopback for a plaintext
    /// loopback endpoint), the entire resolution fails closed with
    /// [`ObserverTransportError::DnsBlocked`].
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::DnsBlocked`] on empty or policy-violating resolutions, or
    /// [`ObserverTransportError::EgressDenied`] on tier mismatch / `LocalPureRustFmpk`.
    pub fn filter_resolved_addrs(
        &self,
        endpoint: &ValidatedObserverEndpoint,
        raw: &[SocketAddr],
    ) -> Result<Vec<SocketAddr>, ObserverTransportError> {
        self.validate_policy()?;
        if self.tier == ObserverExecutionTier::LocalPureRustFmpk || endpoint.tier != self.tier {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "endpoint execution tier mismatches ObserverDnsPolicy or forbids egress"
                    .to_owned(),
            });
        }
        if endpoint.port == 0
            || !matches!(endpoint.scheme.as_str(), "https" | "wss" | "http" | "ws")
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "observer endpoint must have a valid scheme and non-zero port".to_owned(),
            });
        }
        let is_plaintext =
            matches!(endpoint.scheme.as_str(), "http" | "ws") || endpoint.is_plaintext_loopback;
        if is_plaintext {
            if !(self.tier == ObserverExecutionTier::OwnerHostedLanSidecar
                && self.allow_insecure_loopback_sidecar)
            {
                return Err(ObserverTransportError::EgressDenied {
                    zone_error_id: None,
                    detail: "plaintext http/ws egress requires OwnerHostedLanSidecar with allow_insecure_loopback_sidecar=true"
                        .to_owned(),
                });
            }
            if endpoint.host != "127.0.0.1" && endpoint.host != "::1" {
                return Err(ObserverTransportError::EgressDenied {
                    zone_error_id: None,
                    detail:
                        "plaintext http/ws endpoint host must be exact loopback 127.0.0.1 or ::1"
                            .to_owned(),
                });
            }
        }
        if raw.is_empty() {
            return Err(ObserverTransportError::DnsBlocked {
                detail: "DNS resolution returned zero addresses".to_owned(),
            });
        }

        let literal_ip = endpoint.literal_ip().map(unwrap_ipv4_mapped);
        let cap = self.max_addrs.min(MAX_OBSERVER_DNS_ADDRS);
        let mut out = Vec::with_capacity(raw.len().min(cap));
        for &addr in raw {
            let original_ip = addr.ip();
            self.check_ip_allowed_for_tier(original_ip)?;
            let effective_ip = unwrap_ipv4_mapped(original_ip);
            if is_plaintext
                && effective_ip != IpAddr::V4(Ipv4Addr::LOCALHOST)
                && effective_ip != IpAddr::V6(Ipv6Addr::LOCALHOST)
            {
                return Err(ObserverTransportError::DnsBlocked {
                    detail: "plaintext loopback endpoint resolved to non-loopback address"
                        .to_owned(),
                });
            }
            if let Some(lit) = literal_ip
                && effective_ip != lit
            {
                return Err(ObserverTransportError::DnsBlocked {
                    detail: "resolved IP does not match endpoint literal IP".to_owned(),
                });
            }
            let pinned = SocketAddr::new(effective_ip, endpoint.port);
            if out.len() < cap && !out.contains(&pinned) {
                out.push(pinned);
            }
        }
        if out.is_empty() {
            return Err(ObserverTransportError::DnsBlocked {
                detail: "no permitted resolved socket addresses remained".to_owned(),
            });
        }
        Ok(out)
    }

    /// Computes the per-candidate TCP connect timeout slice by dividing `remaining` across
    /// `remaining_candidates + 1` (reserving one slice as TLS handshake headroom), clamped to at
    /// least `1 ms`.
    #[must_use]
    pub fn candidate_connect_timeout(remaining: Duration, remaining_candidates: usize) -> Duration {
        let slices = remaining_candidates.saturating_add(1).max(1);
        let divisor = u32::try_from(slices).unwrap_or(u32::MAX);
        remaining
            .checked_div(divisor)
            .unwrap_or(Duration::ZERO)
            .max(Duration::from_millis(1))
    }

    /// Authorizes one validated observer egress target against [`NetworkZoneEnforcer`] under
    /// [`NetworkZone::Model`] (admitting [`RuntimeGrant::ModelInfer`] per `ADR-0017` Option A).
    ///
    /// First enforces [`Self::filter_resolved_addrs`] on `resolved_ip` (unwrapping IPv4-mapped
    /// IPv6 and rejecting SSRF / tier violations), then delegates to
    /// `enforcer.evaluate_egress(...)` so a fail-closed cryptographic audit entry is committed for
    /// every allow and deny decision (including `ERR_NET_REMOTE_MODEL_PRIVACY_001`).
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::DnsBlocked`], [`ObserverTransportError::EgressDenied`]
    /// (preserving `zone_error_id`), [`ObserverTransportError::Cancelled`], or
    /// [`ObserverTransportError::InvalidInput`].
    pub fn authorize_with_zone_enforcer(
        &self,
        enforcer: &mut NetworkZoneEnforcer,
        authority: &AuthorityCx,
        tree: &RegionTree,
        endpoint: &ValidatedObserverEndpoint,
        resolved_ip: IpAddr,
        params: ObserverZoneAuthParams<'_>,
    ) -> Result<NetworkEgressDecisionReceipt, ObserverTransportError> {
        let validated =
            self.filter_resolved_addrs(endpoint, &[SocketAddr::new(resolved_ip, endpoint.port)])?;
        let Some(&first_addr) = validated.first() else {
            return Err(ObserverTransportError::DnsBlocked {
                detail: "no permitted resolved socket addresses remained".to_owned(),
            });
        };
        let effective_ip = first_addr.ip();

        let is_plaintext =
            matches!(endpoint.scheme.as_str(), "http" | "ws") || endpoint.is_plaintext_loopback;
        let protocol = if is_plaintext {
            if !(self.tier == ObserverExecutionTier::OwnerHostedLanSidecar
                && self.allow_insecure_loopback_sidecar)
            {
                return Err(ObserverTransportError::EgressDenied {
                    zone_error_id: None,
                    detail: "plaintext http/ws egress requires OwnerHostedLanSidecar with allow_insecure_loopback_sidecar=true"
                        .to_owned(),
                });
            }
            NetworkProtocol::LocalLoopbackControl
        } else {
            NetworkProtocol::HttpsTls13
        };

        let request = EgressRequest {
            origin_zone: params.origin_zone,
            target_zone: NetworkZone::Model,
            protocol,
            target_host_or_ip: endpoint.host.clone(),
            resolved_ip: Some(effective_ip),
            port: endpoint.port,
            redirect_hop_count: 0,
            expected_policy_generation: params.expected_policy_generation.to_owned(),
            adapter_generation: params.adapter_generation.map(str::to_owned),
            resource_scope: params.resource_scope.map(str::to_owned),
            privacy_minimized_projection: params.privacy_minimized_projection,
            contains_raw_media: params.contains_raw_media,
            requested_at: params.requested_at,
        };

        let receipt = enforcer
            .evaluate_egress(
                authority,
                tree,
                &request,
                params.correlation,
                params.idempotency_key,
                params.pressure,
                params.trace_sink,
            )
            .map_err(map_zone_error)?;

        if !receipt.allowed
            || receipt.target_zone != NetworkZone::Model
            || receipt.checked_grant != Some(RuntimeGrant::ModelInfer)
        {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: Some(ERR_NET_UNAUTHORIZED_001),
                detail:
                    "NetworkZoneEnforcer receipt did not certify ModelInfer on NetworkZone::Model"
                        .to_owned(),
            });
        }
        Ok(receipt)
    }

    /// Connects a blocking [`TcpStream`] directly to the first reachable pre-validated
    /// [`SocketAddr`] within `total_budget`, defeating DNS rebinding.
    ///
    /// Returns [`ObserverTransportError::Timeout`] when every attempted candidate fails with
    /// `ErrorKind::TimedOut` or when `total_budget` expires.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::DnsBlocked`], [`ObserverTransportError::Timeout`], or
    /// [`ObserverTransportError::Io`].
    pub fn connect_validated_tcp(
        addrs: &[SocketAddr],
        total_budget: Duration,
    ) -> Result<(TcpStream, SocketAddr), ObserverTransportError> {
        Self::connect_validated_tcp_cancellable(addrs, total_budget, &|| false)
    }

    /// Like [`Self::connect_validated_tcp`], checking a synchronous cooperative cancellation probe
    /// before each candidate attempt.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::Cancelled`], [`ObserverTransportError::DnsBlocked`],
    /// [`ObserverTransportError::Timeout`], or [`ObserverTransportError::Io`].
    pub fn connect_validated_tcp_cancellable(
        addrs: &[SocketAddr],
        total_budget: Duration,
        cancel: &dyn Fn() -> bool,
    ) -> Result<(TcpStream, SocketAddr), ObserverTransportError> {
        if addrs.is_empty() {
            return Err(ObserverTransportError::DnsBlocked {
                detail: "cannot open TCP connection with zero validated addresses".to_owned(),
            });
        }
        if total_budget.is_zero() {
            return Err(ObserverTransportError::Timeout {
                detail: "TCP connect total_budget is zero".to_owned(),
            });
        }
        let started = Instant::now();
        let mut saw_non_timeout_io = false;
        let mut last_io_kind: Option<io::ErrorKind> = None;
        let mut attempted = 0_usize;

        for (idx, &addr) in addrs.iter().enumerate() {
            if cancel() {
                return Err(ObserverTransportError::Cancelled {
                    detail: "TCP connect cancelled before candidate attempt".to_owned(),
                });
            }
            let Some(remaining) = total_budget.checked_sub(started.elapsed()) else {
                return Err(ObserverTransportError::Timeout {
                    detail: format!(
                        "TCP connect budget expired after {attempted} candidate attempt(s)"
                    ),
                });
            };
            if remaining.is_zero() {
                return Err(ObserverTransportError::Timeout {
                    detail: format!(
                        "TCP connect budget expired after {attempted} candidate attempt(s)"
                    ),
                });
            }
            let slice = Self::candidate_connect_timeout(remaining, addrs.len() - idx);
            attempted += 1;
            match TcpStream::connect_timeout(&addr, slice) {
                Ok(stream) => return Ok((stream, addr)),
                Err(err) => {
                    if err.kind() != io::ErrorKind::TimedOut {
                        saw_non_timeout_io = true;
                        last_io_kind = Some(err.kind());
                    }
                }
            }
        }

        let budget_expired = total_budget
            .checked_sub(started.elapsed())
            .is_none_or(|rem| rem.is_zero());
        if !saw_non_timeout_io || budget_expired {
            return Err(ObserverTransportError::Timeout {
                detail: format!("TCP connect timed out across {attempted} candidate address(es)"),
            });
        }
        Err(ObserverTransportError::Io {
            kind: last_io_kind.unwrap_or(io::ErrorKind::Other),
            detail: format!("TCP connect failed across {attempted} candidate address(es)"),
        })
    }

    fn check_ip_allowed_for_tier(&self, ip: IpAddr) -> Result<(), ObserverTransportError> {
        match self.tier {
            ObserverExecutionTier::LocalPureRustFmpk => Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "LocalPureRustFmpk tier prohibits all network addresses".to_owned(),
            }),
            ObserverExecutionTier::ExternalCloudApi => {
                if is_forbidden_cloud_observer_ip(ip) {
                    return Err(ObserverTransportError::DnsBlocked {
                        detail: "resolved IP blocked by ExternalCloudApi anti-SSRF policy"
                            .to_owned(),
                    });
                }
                Ok(())
            }
            ObserverExecutionTier::OwnerHostedLanSidecar => {
                if !is_allowed_lan_sidecar_ip(ip) {
                    return Err(ObserverTransportError::DnsBlocked {
                        detail:
                            "resolved IP rejected by OwnerHostedLanSidecar private-LAN allowlist"
                                .to_owned(),
                    });
                }
                Ok(())
            }
        }
    }
}

fn map_zone_error(err: NetworkZoneError) -> ObserverTransportError {
    match err {
        NetworkZoneError::EgressDenied {
            error_id, detail, ..
        } => {
            if error_id == ERR_NET_SSRF_OR_DNS_PIN_001 {
                ObserverTransportError::DnsBlocked { detail }
            } else {
                ObserverTransportError::EgressDenied {
                    zone_error_id: Some(error_id),
                    detail,
                }
            }
        }
        NetworkZoneError::Cancelled { reason } => {
            ObserverTransportError::Cancelled { detail: reason }
        }
        NetworkZoneError::AuthorityDenied { detail } => ObserverTransportError::EgressDenied {
            zone_error_id: Some(ERR_NET_UNAUTHORIZED_001),
            detail,
        },
        NetworkZoneError::InvalidInput { detail } => {
            ObserverTransportError::InvalidInput { detail }
        }
        other => ObserverTransportError::EgressDenied {
            zone_error_id: Some(other.error_id()),
            detail: other.to_string(),
        },
    }
}

fn extract_raw_host_token(authority: &str) -> Option<&str> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        return Some(&authority[..=close]);
    }
    match authority.split_once(':') {
        Some((h, p)) if !p.contains(':') => Some(h),
        Some(_) => Some(authority),
        None => Some(authority),
    }
}

fn parse_canonical_authority(authority: &str) -> Result<(&str, &str, u16), ObserverTransportError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| ObserverTransportError::InvalidInput {
                detail: "canonical IPv6 authority missing closing bracket".to_owned(),
            })?;
        let token = &authority[..=close + 1];
        let unbracketed = &after_open[..close];
        let port_str = after_open[close + 1..].strip_prefix(':').ok_or_else(|| {
            ObserverTransportError::InvalidInput {
                detail: "canonical IPv6 authority missing explicit port".to_owned(),
            }
        })?;
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| ObserverTransportError::InvalidInput {
                detail: "canonical IPv6 authority port invalid".to_owned(),
            })?;
        return Ok((token, unbracketed, port));
    }
    let (host, port_str) =
        authority
            .rsplit_once(':')
            .ok_or_else(|| ObserverTransportError::InvalidInput {
                detail: "canonical authority missing explicit port".to_owned(),
            })?;
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| ObserverTransportError::InvalidInput {
            detail: "canonical authority port invalid".to_owned(),
        })?;
    Ok((host, host, port))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::TcpListener;

    use fss_core::{
        BudgetVector, ClockBasis, ContentDigest, OperationId, RegionId, RegionKind,
        RootAuthoritySpec,
    };
    use fss_runtime::network_zone::{
        AllowedDestinationRule, DestinationTarget, ERR_NET_REMOTE_MODEL_PRIVACY_001,
        ERR_NET_ZONE_ISOLATION_001, NetworkZonePolicy,
    };

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn open_region(
        region: &str,
        grants: &[RuntimeGrant],
    ) -> Result<(AuthorityCx, RegionTree), Box<dyn std::error::Error>> {
        let budget = BudgetVector::builder()
            .bytes(1024 * 1024)
            .cpu_millis(10_000)
            .storage_operations(10_000)
            .build()?;
        let spec = RootAuthoritySpec {
            trace_id: format!("trace:obsdns:{region}"),
            operation_id: OperationId::parse(format!("op:obsdns:{region}"))?,
            principal: "principal:owner".to_owned(),
            capabilities: grants.iter().map(|g| g.as_str().to_owned()).collect(),
            deadline: Some(TimestampNs(10_000_000_000_000)),
            priority: 10,
            budgets: budget,
            privacy_scope: "privacy:site-local".to_owned(),
            retention_scope: "retention:audit-90d".to_owned(),
            anchor_universe: ContentDigest::sha256(b"site:obsdns"),
            generation: 1,
        };
        let (cx, tree) = AuthorityCx::root(
            spec,
            RegionId::new(region)?,
            RegionKind::Process,
            budget,
            TimestampNs(1_000),
        )?;
        Ok((cx, tree))
    }

    fn corr(
        req: &str,
        region: &RegionId,
    ) -> Result<CorrelationContext, Box<dyn std::error::Error>> {
        Ok(CorrelationContext::new(
            req,
            region.clone(),
            ClockBasis::UtcDisciplined,
            1_000_000,
        )?)
    }

    #[test]
    fn cloud_ssrf_blocklist_covers_every_required_cidr_and_ipv4_mapped_v6() -> TestResult {
        let forbidden = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.255.254",
            "169.254.169.254",
            "169.254.170.2",
            "100.64.0.1",
            "100.100.100.200",
            "100.127.255.254",
            "198.18.0.1",
            "198.19.255.254",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "239.255.255.250",
            "255.255.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "240.0.0.1",
            "254.254.254.254",
            // IPv4-mapped IPv6 bypass attempts:
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:172.16.5.4",
            "::ffff:192.168.1.10",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:198.18.0.1",
            "::ffff:255.255.255.255",
            "::ffff:203.0.113.7",
            // IPv6 forbidden ranges:
            "::1",
            "::",
            "ff02::1",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "fd00:ec2::254",
            "fd12:3456:789a::1",
            "64:ff9b::1",
            "64:ff9b:1::1",
            "2002::1",
            "2001::1",
            "2001:db8::1",
            "100::1",
            "::127.0.0.1",
            "::93.184.216.34",
            "::ffff:0:93.184.216.34",
        ];
        for raw in forbidden {
            let ip: IpAddr = raw.parse()?;
            assert!(
                is_forbidden_cloud_observer_ip(ip),
                "expected cloud SSRF block for {raw}"
            );
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "172.15.255.254",
            "172.32.0.1",
            "100.63.255.254",
            "100.128.0.1",
            "198.17.255.254",
            "198.20.0.1",
            "2606:4700:4700::1111",
            "2606:2800:220:1:248:1893:25c8:1946",
            "2001:4860:4860::8888",
            "::ffff:93.184.216.34",
        ];
        for raw in allowed {
            let ip: IpAddr = raw.parse()?;
            assert!(
                !is_forbidden_cloud_observer_ip(ip),
                "expected public cloud IP allowance for {raw}"
            );
        }
        Ok(())
    }

    #[test]
    fn lan_sidecar_allowlist_permits_private_tailscale_ula_and_loopback_only() -> TestResult {
        let allowed = [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "10.0.0.5",
            "::ffff:10.0.0.5",
            "172.16.4.2",
            "172.31.0.9",
            "192.168.1.50",
            "::ffff:192.168.1.50",
            "100.64.0.1",
            "100.127.255.254",
            "fc00::1",
            "fd12:3456:789a::42",
        ];
        for raw in allowed {
            let ip: IpAddr = raw.parse()?;
            assert!(
                is_allowed_lan_sidecar_ip(ip),
                "expected LAN sidecar allowance for {raw}"
            );
        }

        let denied = [
            "0.0.0.0",
            "::",
            "127.0.0.2",
            "169.254.169.254",
            "169.254.1.10",
            "fe80::1",
            "100.100.100.200", // Alibaba IMDS inside CGNAT!
            "fd00:ec2::254",   // AWS IPv6 IMDS inside ULA!
            "fd00:ec2::23",    // AWS IPv6 EKS Pod Identity inside ULA!
            "fd00:ec2:1::1",   // Sibling address inside fd00:ec2::/32!
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "1.1.1.1",
            "93.184.216.34",
            "::ffff:93.184.216.34",
            "2606:4700:4700::1111",
            "64:ff9b::1",
            "2002::1",
            "2001::1",
        ];
        for raw in denied {
            let ip: IpAddr = raw.parse()?;
            assert!(
                !is_allowed_lan_sidecar_ip(ip),
                "expected LAN sidecar refusal for {raw}"
            );
        }
        Ok(())
    }

    #[test]
    fn hostname_validator_rejects_numeric_and_hex_tld_obfuscations() {
        assert!(is_valid_observer_hostname("gateway.respan.ai"));
        assert!(is_valid_observer_hostname("gpu-box.lan"));
        assert!(is_valid_observer_hostname("localhost"));
        assert!(is_valid_observer_hostname("127.0.0.1"));
        assert!(is_valid_observer_hostname("93.184.216.34"));
        assert!(is_valid_observer_hostname("[::1]"));
        assert!(is_valid_observer_hostname("[fd00::5]"));

        // Numeric and hex rightmost TLD obfuscation MUST fail:
        assert!(!is_valid_observer_hostname("127.1"));
        assert!(!is_valid_observer_hostname("127.0.1"));
        assert!(!is_valid_observer_hostname("2130706433"));
        assert!(!is_valid_observer_hostname("0x7f000001"));
        assert!(!is_valid_observer_hostname("0X7F000001"));
        assert!(!is_valid_observer_hostname("foo.123"));
        assert!(!is_valid_observer_hostname("foo.0x1"));
        assert!(!is_valid_observer_hostname("foo.0X7f"));

        // Structural hostname violations:
        assert!(!is_valid_observer_hostname(""));
        assert!(!is_valid_observer_hostname(".example.com"));
        assert!(!is_valid_observer_hostname("example.com."));
        assert!(!is_valid_observer_hostname("a..example.com"));
        assert!(!is_valid_observer_hostname("-bad.example.com"));
        assert!(!is_valid_observer_hostname("bad-.example.com"));
        assert!(!is_valid_observer_hostname("::1")); // must be bracketed
        assert!(!is_valid_observer_hostname("[::1"));
        assert!(!is_valid_observer_hostname("a".repeat(64).as_str()));
        let too_long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );
        assert!(too_long.len() > 253);
        assert!(!is_valid_observer_hostname(&too_long));
    }

    #[test]
    fn endpoint_validation_enforces_tier_tls_loopback_proxy_and_secret_rules() -> TestResult {
        // LocalPureRustFmpk refuses all network egress fail-closed.
        let local = ObserverDnsPolicy::default();
        assert_eq!(local.tier, ObserverExecutionTier::LocalPureRustFmpk);
        assert!(matches!(
            local.validate_endpoint("https://gateway.respan.ai/api/v1/systemone"),
            Err(ObserverTransportError::EgressDenied { .. })
        ));

        // Disabling ignore_proxy_env fails closed.
        let mut bad_proxy = ObserverDnsPolicy::cloud_default();
        bad_proxy.ignore_proxy_env = false;
        assert!(matches!(
            bad_proxy.validate_endpoint("https://gateway.respan.ai/api/v1/systemone"),
            Err(ObserverTransportError::EgressDenied { .. })
        ));

        // Cloud API accepts valid HTTPS/WSS with benign query params and strips query from scope.
        let cloud = ObserverDnsPolicy::cloud_default();
        let ep = cloud.validate_endpoint("WSS://Gateway.Respan.AI/v1/realtime?model=span-03")?;
        assert_eq!(
            ep.canonical_scope(),
            "wss://gateway.respan.ai:443/v1/realtime"
        );
        assert_eq!(ep.scheme(), "wss");
        assert_eq!(ep.host(), "gateway.respan.ai");
        assert_eq!(ep.port(), 443);
        assert_eq!(ep.path_and_query(), "/v1/realtime?model=span-03");
        assert_eq!(ep.tier(), ObserverExecutionTier::ExternalCloudApi);
        assert_eq!(ep.host_header(), "gateway.respan.ai");
        assert!(ep.is_tls());
        assert!(ep.is_websocket());
        assert!(!ep.is_plaintext_loopback());

        // Cloud API refuses plaintext loopback, private/loopback IP literals, numeric/hex TLDs, and secrets.
        assert!(matches!(
            cloud.validate_endpoint("http://127.0.0.1:8000/v1/systemone"),
            Err(ObserverTransportError::EgressDenied { .. })
        ));
        assert!(matches!(
            cloud.validate_endpoint("https://127.0.0.1:8000/v1/systemone"),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        assert!(matches!(
            cloud.validate_endpoint("https://[::ffff:127.0.0.1]/v1"),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        assert!(matches!(
            cloud.validate_endpoint("https://[::ffff:93.184.216.34]/v1"),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        assert!(matches!(
            cloud.validate_endpoint("https://127.1/v1"),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        assert!(matches!(
            cloud.validate_endpoint("https://2130706433/v1"),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        assert!(matches!(
            cloud.validate_endpoint("https://0x7f000001/v1"),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        let secret_canary = "TEST-KEY-DO-NOT-ECHO-4242";
        let secret_err = cloud
            .validate_endpoint(&format!(
                "https://gateway.respan.ai/v1/systemone?api_key={secret_canary}"
            ))
            .err()
            .ok_or("expected secret query rejection")?;
        assert!(!secret_err.to_string().contains(secret_canary));

        // LAN sidecar default requires TLS (refuses plaintext loopback unless opted in).
        let lan_tls = ObserverDnsPolicy::lan_sidecar_default();
        assert!(matches!(
            lan_tls.validate_endpoint("http://127.0.0.1:8000/v1/systemone"),
            Err(ObserverTransportError::EgressDenied { .. })
        ));
        assert!(matches!(
            lan_tls.validate_endpoint("ws://[::1]:8000/ws"),
            Err(ObserverTransportError::EgressDenied { .. })
        ));
        // Allows RFC1918, Tailscale CGNAT, and IPv6 ULA over TLS!
        assert_eq!(
            lan_tls
                .validate_endpoint("https://192.168.1.50:8000/v1/systemone")?
                .host_header(),
            "192.168.1.50:8000"
        );
        assert_eq!(
            lan_tls
                .validate_endpoint("https://100.64.12.34:8000/v1/systemone")?
                .host(),
            "100.64.12.34"
        );
        let ula_ep = lan_tls.validate_endpoint("https://[fd00::5]:8443/v1/systemone")?;
        assert_eq!(ula_ep.host(), "fd00::5");
        assert_eq!(ula_ep.host_header(), "[fd00::5]:8443");

        // Refuses public IP and cloud IMDS/Pod Identity (including fd00:ec2::/32) on LAN sidecar!
        assert!(matches!(
            lan_tls.validate_endpoint("https://93.184.216.34/v1/systemone"),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        assert!(matches!(
            lan_tls.validate_endpoint("https://100.100.100.200:8000/v1/systemone"),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        assert!(matches!(
            lan_tls.validate_endpoint("https://[fd00:ec2::23]:8000/v1/systemone"),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));

        // Opt-in plaintext loopback sidecar allows 127.0.0.1 and [::1], NEVER off-loopback LAN!
        let lan_loopback = lan_tls.with_insecure_loopback_sidecar(true);
        let lb4 = lan_loopback.validate_endpoint("http://127.0.0.1:8000/v1/systemone")?;
        assert!(lb4.is_plaintext_loopback());
        assert_eq!(lb4.tier(), ObserverExecutionTier::OwnerHostedLanSidecar);
        assert!(!lb4.is_tls());
        let lb6 = lan_loopback.validate_endpoint("ws://[::1]:8000/ws")?;
        assert!(lb6.is_plaintext_loopback());
        assert!(lb6.is_websocket());
        assert_eq!(lb6.host_header(), "[::1]:8000");
        assert!(matches!(
            lan_loopback.validate_endpoint("http://192.168.1.50:8000/v1/systemone"),
            Err(ObserverTransportError::EgressDenied { .. })
        ));
        assert!(matches!(
            lan_loopback.validate_endpoint("http://localhost:8000/v1/systemone"),
            Err(ObserverTransportError::EgressDenied { .. })
        ));

        // Cloud tier forbids allow_insecure_loopback_sidecar outright.
        let bad_cloud = cloud.with_insecure_loopback_sidecar(true);
        assert!(matches!(
            bad_cloud.validate_endpoint("https://gateway.respan.ai/v1"),
            Err(ObserverTransportError::EgressDenied { .. })
        ));
        Ok(())
    }

    #[test]
    fn filter_resolved_addrs_dedups_caps_pins_port_and_defeats_split_horizon_rebinding()
    -> TestResult {
        let cloud = ObserverDnsPolicy::cloud_default();
        let ep = cloud.validate_endpoint("https://gateway.respan.ai:8443/api/v1/systemone")?;

        // Empty list refused.
        assert!(matches!(
            cloud.filter_resolved_addrs(&ep, &[]),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));

        // Split-horizon: valid public IP + private IP -> ENTIRE resolution rejected!
        let split = [
            SocketAddr::new("93.184.216.34".parse()?, 80),
            SocketAddr::new("10.0.0.1".parse()?, 80),
        ];
        assert!(matches!(
            cloud.filter_resolved_addrs(&ep, &split),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));

        // Split-horizon hiding forbidden IP past index 8 MUST STILL FAIL CLOSED!
        let mut past_cap: Vec<SocketAddr> = (1_u8..=9)
            .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, i)), 443))
            .collect();
        past_cap.push(SocketAddr::new("::ffff:127.0.0.1".parse()?, 443));
        assert!(matches!(
            cloud.filter_resolved_addrs(&ep, &past_cap),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));

        // Valid list: unwraps ::ffff:93.184.216.1, deduplicates preserving order, pins port 8443,
        // and caps to MAX_OBSERVER_DNS_ADDRS (8).
        let mut raw = vec![
            SocketAddr::new("93.184.216.1".parse()?, 9999),
            SocketAddr::new("::ffff:93.184.216.1".parse()?, 1111), // duplicate once unwrapped!
        ];
        for i in 2_u8..=12 {
            raw.push(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, i)),
                1234,
            ));
        }
        let filtered = cloud.filter_resolved_addrs(&ep, &raw)?;
        assert_eq!(filtered.len(), MAX_OBSERVER_DNS_ADDRS);
        assert_eq!(
            filtered[0],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 1)), 8443)
        );
        assert_eq!(
            filtered[7],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 8)), 8443)
        );

        // LAN sidecar rejects split-horizon mixing RFC1918 and public IP.
        let lan = ObserverDnsPolicy::lan_sidecar_default();
        let lan_ep = lan.validate_endpoint("https://gpu.lan:8000/v1/systemone")?;
        let lan_split = [
            SocketAddr::new("192.168.1.50".parse()?, 8000),
            SocketAddr::new("1.1.1.1".parse()?, 8000),
        ];
        assert!(matches!(
            lan.filter_resolved_addrs(&lan_ep, &lan_split),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        Ok(())
    }

    #[test]
    fn candidate_connect_timeout_reserves_tls_headroom_and_floors_at_1ms() {
        assert_eq!(
            ObserverDnsPolicy::candidate_connect_timeout(Duration::from_millis(1000), 3),
            Duration::from_millis(250)
        );
        assert_eq!(
            ObserverDnsPolicy::candidate_connect_timeout(Duration::from_millis(1000), 1),
            Duration::from_millis(500)
        );
        assert_eq!(
            ObserverDnsPolicy::candidate_connect_timeout(Duration::from_micros(200), 4),
            Duration::from_millis(1)
        );
        assert_eq!(
            ObserverDnsPolicy::candidate_connect_timeout(Duration::ZERO, 1),
            Duration::from_millis(1)
        );
    }

    #[test]
    fn authorize_with_zone_enforcer_checks_model_zone_grant_privacy_and_containment() -> TestResult
    {
        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let rule = AllowedDestinationRule {
            rule_id: "rule:model:respan".to_owned(),
            zone: NetworkZone::Model,
            protocol: NetworkProtocol::HttpsTls13,
            target: DestinationTarget::ExactFqdn("gateway.respan.ai".to_owned()),
            port_start: 443,
            port_end: 443,
            required_grant: RuntimeGrant::ModelInfer,
            required_resource_scope: None,
            required_adapter_generation: None,
            pinned_ips: BTreeSet::from([public_ip]),
            allow_private_ip: false,
            remote_model_egress_approved: true,
            tombstoned: false,
            tombstone_reason: None,
        };
        let policy = NetworkZonePolicy::new("policy:obs:v1", "config:obs:v1", vec![rule])?;
        let mut enforcer = NetworkZoneEnforcer::open(policy, "audit:obs-dns", 64)?;

        let (cx_ok, tree_ok) = open_region("region:obs-ok", &[RuntimeGrant::ModelInfer])?;
        let region_id = RegionId::new("region:obs-ok")?;
        let dns_policy = ObserverDnsPolicy::cloud_default();
        let ep = dns_policy.validate_endpoint("https://gateway.respan.ai/api/v1/systemone")?;

        // Authorized, privacy-minimized, zero raw media -> allowed with ModelInfer receipt!
        let receipt = dns_policy.authorize_with_zone_enforcer(
            &mut enforcer,
            &cx_ok,
            &tree_ok,
            &ep,
            public_ip,
            ObserverZoneAuthParams {
                origin_zone: NetworkZone::Model,
                expected_policy_generation: "policy:obs:v1",
                adapter_generation: None,
                resource_scope: None,
                privacy_minimized_projection: true,
                contains_raw_media: false,
                requested_at: TimestampNs(2_000),
                correlation: corr("req:allow-1", &region_id)?,
                idempotency_key: None,
                pressure: ResourcePressure::Nominal,
                trace_sink: None,
            },
        )?;
        assert!(receipt.allowed);
        assert_eq!(receipt.target_zone, NetworkZone::Model);
        assert_eq!(receipt.checked_grant, Some(RuntimeGrant::ModelInfer));

        // Raw media flag rejected with ERR_NET_REMOTE_MODEL_PRIVACY_001!
        let raw_err = dns_policy
            .authorize_with_zone_enforcer(
                &mut enforcer,
                &cx_ok,
                &tree_ok,
                &ep,
                public_ip,
                ObserverZoneAuthParams {
                    origin_zone: NetworkZone::Model,
                    expected_policy_generation: "policy:obs:v1",
                    adapter_generation: None,
                    resource_scope: None,
                    privacy_minimized_projection: true,
                    contains_raw_media: true,
                    requested_at: TimestampNs(3_000),
                    correlation: corr("req:raw-deny", &region_id)?,
                    idempotency_key: None,
                    pressure: ResourcePressure::Nominal,
                    trace_sink: None,
                },
            )
            .err()
            .ok_or("expected raw media refusal")?;
        assert!(matches!(
            raw_err,
            ObserverTransportError::EgressDenied {
                zone_error_id: Some(ERR_NET_REMOTE_MODEL_PRIVACY_001),
                ..
            }
        ));

        // Missing privacy_minimized_projection rejected with ERR_NET_REMOTE_MODEL_PRIVACY_001!
        let unproj_err = dns_policy
            .authorize_with_zone_enforcer(
                &mut enforcer,
                &cx_ok,
                &tree_ok,
                &ep,
                public_ip,
                ObserverZoneAuthParams {
                    origin_zone: NetworkZone::Model,
                    expected_policy_generation: "policy:obs:v1",
                    adapter_generation: None,
                    resource_scope: None,
                    privacy_minimized_projection: false,
                    contains_raw_media: false,
                    requested_at: TimestampNs(4_000),
                    correlation: corr("req:unproj-deny", &region_id)?,
                    idempotency_key: None,
                    pressure: ResourcePressure::Nominal,
                    trace_sink: None,
                },
            )
            .err()
            .ok_or("expected unprojected payload refusal")?;
        assert!(matches!(
            unproj_err,
            ObserverTransportError::EgressDenied {
                zone_error_id: Some(ERR_NET_REMOTE_MODEL_PRIVACY_001),
                ..
            }
        ));

        // Cross-zone compromise containment (Source -> Model blocked by RISK-030)!
        let pivot_err = dns_policy
            .authorize_with_zone_enforcer(
                &mut enforcer,
                &cx_ok,
                &tree_ok,
                &ep,
                public_ip,
                ObserverZoneAuthParams {
                    origin_zone: NetworkZone::Source,
                    expected_policy_generation: "policy:obs:v1",
                    adapter_generation: None,
                    resource_scope: None,
                    privacy_minimized_projection: true,
                    contains_raw_media: false,
                    requested_at: TimestampNs(5_000),
                    correlation: corr("req:pivot-deny", &region_id)?,
                    idempotency_key: None,
                    pressure: ResourcePressure::Nominal,
                    trace_sink: None,
                },
            )
            .err()
            .ok_or("expected RISK-030 cross-zone denial")?;
        assert!(matches!(
            pivot_err,
            ObserverTransportError::EgressDenied {
                zone_error_id: Some(ERR_NET_ZONE_ISOLATION_001),
                ..
            }
        ));

        // Missing RuntimeGrant::ModelInfer denied!
        let (cx_no_grant, tree_no_grant) =
            open_region("region:obs-no", &[RuntimeGrant::AdapterNet])?;
        let no_grant_region = RegionId::new("region:obs-no")?;
        let grant_err = dns_policy
            .authorize_with_zone_enforcer(
                &mut enforcer,
                &cx_no_grant,
                &tree_no_grant,
                &ep,
                public_ip,
                ObserverZoneAuthParams {
                    origin_zone: NetworkZone::Model,
                    expected_policy_generation: "policy:obs:v1",
                    adapter_generation: None,
                    resource_scope: None,
                    privacy_minimized_projection: true,
                    contains_raw_media: false,
                    requested_at: TimestampNs(6_000),
                    correlation: corr("req:no-grant", &no_grant_region)?,
                    idempotency_key: None,
                    pressure: ResourcePressure::Nominal,
                    trace_sink: None,
                },
            )
            .err()
            .ok_or("expected missing grant denial")?;
        assert!(matches!(
            grant_err,
            ObserverTransportError::EgressDenied {
                zone_error_id: Some(ERR_NET_UNAUTHORIZED_001),
                ..
            }
        ));

        // SSRF IP blocked before touching NetworkZoneEnforcer!
        let ssrf_err = dns_policy
            .authorize_with_zone_enforcer(
                &mut enforcer,
                &cx_ok,
                &tree_ok,
                &ep,
                IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                ObserverZoneAuthParams {
                    origin_zone: NetworkZone::Model,
                    expected_policy_generation: "policy:obs:v1",
                    adapter_generation: None,
                    resource_scope: None,
                    privacy_minimized_projection: true,
                    contains_raw_media: false,
                    requested_at: TimestampNs(7_000),
                    correlation: corr("req:imds", &region_id)?,
                    idempotency_key: None,
                    pressure: ResourcePressure::Nominal,
                    trace_sink: None,
                },
            )
            .err()
            .ok_or("expected SSRF IMDS block")?;
        assert!(matches!(
            ssrf_err,
            ObserverTransportError::DnsBlocked { .. }
        ));

        // Verify cryptographic audit chain integrity across all decisions.
        let chain = enforcer.verify_audit_chain()?;
        assert!(chain.chain_verified);
        assert_eq!(chain.active_entry_count, 5);
        Ok(())
    }

    #[test]
    fn connect_validated_tcp_connects_to_loopback_and_honors_cancel_and_zero_budget() -> TestResult
    {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        assert!(matches!(
            ObserverDnsPolicy::connect_validated_tcp(&[], Duration::from_millis(100)),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        assert!(matches!(
            ObserverDnsPolicy::connect_validated_tcp(&[addr], Duration::ZERO),
            Err(ObserverTransportError::Timeout { .. })
        ));
        assert!(matches!(
            ObserverDnsPolicy::connect_validated_tcp_cancellable(
                &[addr],
                Duration::from_millis(500),
                &|| true,
            ),
            Err(ObserverTransportError::Cancelled { .. })
        ));

        let (_stream, connected) =
            ObserverDnsPolicy::connect_validated_tcp(&[addr], Duration::from_secs(2))?;
        assert_eq!(connected, addr);

        // Proxy detection returns only static allowlisted variable names (never mutates env).
        let ignored = detect_ignored_proxy_env_present();
        assert!(
            ignored
                .iter()
                .all(|name| IGNORED_PROXY_ENV_VARS.contains(name))
        );
        Ok(())
    }

    #[test]
    fn plaintext_loopback_endpoint_rejected_by_tls_only_policy_and_literal_ip_mismatch_blocked()
    -> TestResult {
        let lan_tls = ObserverDnsPolicy::lan_sidecar_default();
        let lan_loopback = lan_tls.with_insecure_loopback_sidecar(true);
        let lb4 = lan_loopback.validate_endpoint("http://127.0.0.1:8000/v1/systemone")?;
        let lb6 = lan_loopback.validate_endpoint("ws://[::1]:8000/ws")?;

        let v4_loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v6_loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let v4_mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse()?;

        // TLS-only lan_sidecar_default() MUST refuse plaintext loopback endpoints created under
        // an opted-in policy in BOTH filter_resolved_addrs and authorize_with_zone_enforcer.
        assert!(matches!(
            lan_tls.filter_resolved_addrs(&lb4, &[SocketAddr::new(v4_loopback, 8000)]),
            Err(ObserverTransportError::EgressDenied { .. })
        ));
        assert!(matches!(
            lan_tls.filter_resolved_addrs(&lb6, &[SocketAddr::new(v6_loopback, 8000)]),
            Err(ObserverTransportError::EgressDenied { .. })
        ));

        let rule = AllowedDestinationRule {
            rule_id: "rule:model:loopback".to_owned(),
            zone: NetworkZone::Model,
            protocol: NetworkProtocol::LocalLoopbackControl,
            target: DestinationTarget::ExactIp(v4_loopback),
            port_start: 8000,
            port_end: 8000,
            required_grant: RuntimeGrant::ModelInfer,
            required_resource_scope: None,
            required_adapter_generation: None,
            pinned_ips: BTreeSet::from([v4_loopback]),
            allow_private_ip: true,
            remote_model_egress_approved: false,
            tombstoned: false,
            tombstone_reason: None,
        };
        let zone_policy =
            NetworkZonePolicy::new("policy:obs-lb:v1", "config:obs-lb:v1", vec![rule])?;
        let mut enforcer = NetworkZoneEnforcer::open(zone_policy, "audit:obs-lb", 32)?;
        let (cx, tree) = open_region("region:obs-lb", &[RuntimeGrant::ModelInfer])?;
        let region_id = RegionId::new("region:obs-lb")?;

        let tls_zone_err = lan_tls
            .authorize_with_zone_enforcer(
                &mut enforcer,
                &cx,
                &tree,
                &lb4,
                v4_loopback,
                ObserverZoneAuthParams {
                    origin_zone: NetworkZone::Model,
                    expected_policy_generation: "policy:obs-lb:v1",
                    adapter_generation: None,
                    resource_scope: None,
                    privacy_minimized_projection: true,
                    contains_raw_media: false,
                    requested_at: TimestampNs(2_000),
                    correlation: corr("req:lb-tls-deny", &region_id)?,
                    idempotency_key: None,
                    pressure: ResourcePressure::Nominal,
                    trace_sink: None,
                },
            )
            .err()
            .ok_or("expected TLS-only sidecar policy to reject plaintext loopback endpoint")?;
        assert!(matches!(
            tls_zone_err,
            ObserverTransportError::EgressDenied { .. }
        ));

        // Positive control: opted-in loopback policy authorizes the same endpoint cleanly.
        let allowed_receipt = lan_loopback.authorize_with_zone_enforcer(
            &mut enforcer,
            &cx,
            &tree,
            &lb4,
            v4_loopback,
            ObserverZoneAuthParams {
                origin_zone: NetworkZone::Model,
                expected_policy_generation: "policy:obs-lb:v1",
                adapter_generation: None,
                resource_scope: None,
                privacy_minimized_projection: true,
                contains_raw_media: false,
                requested_at: TimestampNs(3_000),
                correlation: corr("req:lb-allow", &region_id)?,
                idempotency_key: None,
                pressure: ResourcePressure::Nominal,
                trace_sink: None,
            },
        )?;
        assert!(allowed_receipt.allowed);

        // Literal IP mismatch checks (including 127.0.0.1 vs ::1 and public literal mismatch).
        assert!(matches!(
            lan_loopback.filter_resolved_addrs(&lb4, &[SocketAddr::new(v6_loopback, 8000)]),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        assert!(matches!(
            lan_loopback.filter_resolved_addrs(&lb6, &[SocketAddr::new(v4_loopback, 8000)]),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        assert!(matches!(
            lan_loopback.filter_resolved_addrs(&lb6, &[SocketAddr::new(v4_mapped_loopback, 8000)]),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        assert_eq!(
            lan_loopback
                .filter_resolved_addrs(&lb4, &[SocketAddr::new(v4_mapped_loopback, 8000)])?,
            vec![SocketAddr::new(v4_loopback, 8000)]
        );

        let cloud = ObserverDnsPolicy::cloud_default();
        let cloud_lit = cloud.validate_endpoint("https://93.184.216.34/v1/systemone")?;
        assert!(matches!(
            cloud.filter_resolved_addrs(&cloud_lit, &[SocketAddr::new("1.1.1.1".parse()?, 443)],),
            Err(ObserverTransportError::DnsBlocked { .. })
        ));
        assert_eq!(
            cloud.filter_resolved_addrs(
                &cloud_lit,
                &[SocketAddr::new("::ffff:93.184.216.34".parse()?, 443)],
            )?,
            vec![SocketAddr::new("93.184.216.34".parse()?, 443)]
        );

        // Defensive invalid port / scheme checks inside filter_resolved_addrs.
        let mut zero_port = cloud_lit.clone();
        zero_port.port = 0;
        assert!(matches!(
            cloud.filter_resolved_addrs(
                &zero_port,
                &[SocketAddr::new("93.184.216.34".parse()?, 443)],
            ),
            Err(ObserverTransportError::InvalidInput { .. })
        ));
        let mut bad_scheme = cloud_lit;
        bad_scheme.scheme = "ftp".to_owned();
        assert!(matches!(
            cloud.filter_resolved_addrs(
                &bad_scheme,
                &[SocketAddr::new("93.184.216.34".parse()?, 443)],
            ),
            Err(ObserverTransportError::InvalidInput { .. })
        ));
        Ok(())
    }
}
