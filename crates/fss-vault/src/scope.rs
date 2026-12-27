#![forbid(unsafe_code)]
//! Adapter-family secret scopes, backend kinds, and non-secret metadata handles.

use core::fmt;
use core::str::FromStr;
use std::net::{Ipv4Addr, Ipv6Addr};

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, TimestampNs,
};

pub use crate::access_cx::{
    CAP_SECRET_READ_001, CAP_SECRET_ROTATE_001, CAP_SECRET_WRITE_001, SecretAccessCx,
    SecretOperation,
};
use crate::error::SecretError;
use crate::secret::SecretId;

/// Canonical digest domain for [`SecretScope`].
pub const VAULT_SCOPE_DOMAIN: &str = "fss.vault.secret_scope.v1";

/// Maximum ASCII byte length for a scope target or sensor identifier.
pub const MAX_SCOPE_TARGET_LEN: usize = 128;

/// Maximum ASCII byte length for an endpoint scope string.
pub const MAX_ENDPOINT_SCOPE_LEN: usize = 256;

/// Typed adapter or subsystem family owning a scoped credential.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AdapterFamily {
    /// RTSP camera stream credentials.
    Rtsp,
    /// TUTK / P2P camera credentials.
    Tutk,
    /// ONVIF device management credentials.
    Onvif,
    /// UniFi Protect controller or camera credentials.
    UniFiProtect,
    /// Outbound alert webhook signing or bearer credentials.
    AlertWebhook,
    /// Outbound alert relay credentials.
    AlertRelay,
    /// Local storage key-encryption key.
    StorageKek,
    /// S3-compatible archive bucket credentials.
    ArchiveS3,
    /// Operator vault/CLI administrative session credentials.
    OperatorSession,
    /// Optional semantic observer endpoint credentials (`ADR-0017`, wire tag `10`).
    SemanticObserver,
}

impl AdapterFamily {
    /// Returns the canonical machine-readable string name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rtsp => "rtsp",
            Self::Tutk => "tutk",
            Self::Onvif => "onvif",
            Self::UniFiProtect => "unifi_protect",
            Self::AlertWebhook => "alert_webhook",
            Self::AlertRelay => "alert_relay",
            Self::StorageKek => "storage_kek",
            Self::ArchiveS3 => "archive_s3",
            Self::OperatorSession => "operator_session",
            Self::SemanticObserver => "semantic_observer",
        }
    }

    /// Returns the canonical wire discriminator tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Rtsp => 1,
            Self::Tutk => 2,
            Self::Onvif => 3,
            Self::UniFiProtect => 4,
            Self::AlertWebhook => 5,
            Self::AlertRelay => 6,
            Self::StorageKek => 7,
            Self::ArchiveS3 => 8,
            Self::OperatorSession => 9,
            Self::SemanticObserver => 10,
        }
    }

    /// Parses an adapter family from its canonical wire tag.
    pub fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::Rtsp),
            2 => Ok(Self::Tutk),
            3 => Ok(Self::Onvif),
            4 => Ok(Self::UniFiProtect),
            5 => Ok(Self::AlertWebhook),
            6 => Ok(Self::AlertRelay),
            7 => Ok(Self::StorageKek),
            8 => Ok(Self::ArchiveS3),
            9 => Ok(Self::OperatorSession),
            10 => Ok(Self::SemanticObserver),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

impl fmt::Display for AdapterFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AdapterFamily {
    type Err = SecretError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "rtsp" => Ok(Self::Rtsp),
            "tutk" => Ok(Self::Tutk),
            "onvif" => Ok(Self::Onvif),
            "unifi_protect" => Ok(Self::UniFiProtect),
            "alert_webhook" => Ok(Self::AlertWebhook),
            "alert_relay" => Ok(Self::AlertRelay),
            "storage_kek" => Ok(Self::StorageKek),
            "archive_s3" => Ok(Self::ArchiveS3),
            "operator_session" => Ok(Self::OperatorSession),
            "semantic_observer" => Ok(Self::SemanticObserver),
            _ => Err(SecretError::InvalidInput {
                detail: format!("unknown adapter family '{s}'"),
            }),
        }
    }
}

impl CanonicalEncode for AdapterFamily {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.tag(self.tag());
    }
}

impl CanonicalDecode for AdapterFamily {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::from_tag(decoder.tag()?)
    }
}

/// Exact adapter, target, and endpoint binding for a stored credential.
///
/// Cross-adapter, cross-sensor, or cross-endpoint reuse is refused at both the
/// access-control layer and the per-record AEAD associated-data layer.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SecretScope {
    adapter_family: AdapterFamily,
    sensor_or_target_id: String,
    endpoint_scope: String,
}

impl SecretScope {
    /// Constructs and validates an immutable [`SecretScope`].
    pub fn new(
        adapter_family: AdapterFamily,
        sensor_or_target_id: impl Into<String>,
        endpoint_scope: impl Into<String>,
    ) -> Result<Self, SecretError> {
        let sensor_or_target_id = sensor_or_target_id.into();
        let endpoint_scope = endpoint_scope.into();
        validate_scope_text(
            "sensor_or_target_id",
            &sensor_or_target_id,
            MAX_SCOPE_TARGET_LEN,
        )?;
        validate_scope_text("endpoint_scope", &endpoint_scope, MAX_ENDPOINT_SCOPE_LEN)?;
        Ok(Self {
            adapter_family,
            sensor_or_target_id,
            endpoint_scope,
        })
    }

    /// Returns the bound adapter family.
    #[must_use]
    pub const fn adapter_family(&self) -> AdapterFamily {
        self.adapter_family
    }

    /// Returns the bound sensor or target identifier.
    #[must_use]
    pub fn sensor_or_target_id(&self) -> &str {
        &self.sensor_or_target_id
    }

    /// Returns the bound endpoint scope string.
    #[must_use]
    pub fn endpoint_scope(&self) -> &str {
        &self.endpoint_scope
    }

    /// Computes the canonical SHA-256 scope digest under [`VAULT_SCOPE_DOMAIN`].
    #[must_use]
    pub fn scope_digest(&self) -> ContentDigest {
        self.canonical_digest(VAULT_SCOPE_DOMAIN)
    }
}

fn validate_scope_text(field: &str, value: &str, max_len: usize) -> Result<(), SecretError> {
    if value.is_empty() || value.len() > max_len {
        return Err(SecretError::InvalidInput {
            detail: format!("{field} length must be within 1..={max_len}"),
        });
    }
    if !value.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(SecretError::InvalidInput {
            detail: format!("{field} must contain printable non-whitespace ASCII only"),
        });
    }
    Ok(())
}

/// Canonicalizes a semantic observer endpoint URL into a deterministic, secret-free
/// [`SecretScope`] endpoint binding (`"{scheme}://{lower_host}:{port}{base_path}"`).
///
/// # Security & Normalization Guarantees (`ADR-0017`, `SSO-03`)
/// - Runs [`fss_core::text_sanitize::reject_secret_in_endpoint`] first, refusing inline
///   userinfo (`user:pass@`), URL fragments (`#...`), control/length violations, and
///   credential query parameters (including percent-encoded key names) without ever
///   echoing the URL or secret value.
/// - Permits `https` / `wss` (default port `443`) for any valid host, and permits plaintext
///   `http` / `ws` (default port `80`) **strictly** for loopback `127.0.0.1` or `[::1]`
///   so off-loopback TLS 1.3 is enforced fail-closed at the vault scope boundary.
/// - Preserves distinct `https` vs `wss` (and `http` vs `ws`) schemes so REST and WebSocket
///   credentials produce distinct scope digests.
/// - Strips benign `?query` parameters after secret inspection so long model query strings
///   do not inflate the bound `endpoint_scope`.
/// - Normalizes hostnames/IPv6 literals to canonical lowercase, trims a single redundant
///   trailing `'/'` on non-root paths, rejects `//`, `\`, and `.` / `..` (including
///   percent-encoded dot/separator) segments, and enforces `1..=MAX_ENDPOINT_SCOPE_LEN` (`256`).
pub fn canonicalize_observer_endpoint_scope(url: &str) -> Result<String, SecretError> {
    if let Err(reason) = fss_core::text_sanitize::reject_secret_in_endpoint(url) {
        return Err(SecretError::InvalidInput {
            detail: format!("observer endpoint rejected: {reason}"),
        });
    }
    if url.is_empty() || !url.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint must be non-empty printable non-whitespace ASCII"
                .to_string(),
        });
    }
    if url.contains('#') {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint must not contain a URL fragment".to_string(),
        });
    }

    let Some((raw_scheme, rest)) = url.split_once("://") else {
        return Err(SecretError::InvalidInput {
            detail:
                "observer endpoint must include an explicit scheme (`scheme://host[:port]/path`)"
                    .to_string(),
        });
    };
    let lower_scheme = raw_scheme.to_ascii_lowercase();
    let (scheme, default_port, is_plaintext) = match lower_scheme.as_str() {
        "https" => ("https", 443_u16, false),
        "wss" => ("wss", 443_u16, false),
        "http" => ("http", 80_u16, true),
        "ws" => ("ws", 80_u16, true),
        _ => {
            return Err(SecretError::InvalidInput {
                detail: "observer endpoint scheme must be https, wss, or loopback-only http/ws"
                    .to_string(),
            });
        }
    };

    // Strip `?query` strictly AFTER `reject_secret_in_endpoint` inspected the complete URL.
    let without_query = rest.split_once('?').map_or(rest, |(before, _)| before);
    let (authority, raw_path) = match without_query.find('/') {
        Some(idx) => (&without_query[..idx], &without_query[idx..]),
        None => (without_query, ""),
    };

    let (canonical_host, port, is_loopback) = parse_observer_authority(authority, default_port)?;
    if is_plaintext && !is_loopback {
        return Err(SecretError::InvalidInput {
            detail: "plaintext http/ws observer endpoints are restricted to loopback 127.0.0.1 or [::1]; use https or wss off-loopback"
                .to_string(),
        });
    }

    let base_path = normalize_observer_base_path(raw_path)?;
    let canonical = format!("{scheme}://{canonical_host}:{port}{base_path}");
    validate_scope_text("endpoint_scope", &canonical, MAX_ENDPOINT_SCOPE_LEN)?;
    Ok(canonical)
}

fn parse_observer_authority(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16, bool), SecretError> {
    if authority.is_empty() {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint authority must not be empty".to_string(),
        });
    }
    if authority.contains('@') {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint must not contain inline userinfo credentials".to_string(),
        });
    }
    if authority.contains('%') || authority.contains('\\') {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint host contains forbidden percent-encoding or backslash"
                .to_string(),
        });
    }
    if !authority.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint authority must be printable non-whitespace ASCII"
                .to_string(),
        });
    }

    if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(SecretError::InvalidInput {
                detail: "observer endpoint has unterminated IPv6 host bracket".to_string(),
            });
        };
        let ipv6_str = &after_open[..close_idx];
        let v6 = Ipv6Addr::from_str(ipv6_str).map_err(|_| SecretError::InvalidInput {
            detail: "observer endpoint contains an invalid bracketed IPv6 address".to_string(),
        })?;
        let port_tail = &after_open[close_idx + 1..];
        let port = if port_tail.is_empty() {
            default_port
        } else if let Some(raw_port) = port_tail.strip_prefix(':') {
            parse_observer_port(raw_port)?
        } else {
            return Err(SecretError::InvalidInput {
                detail: "observer endpoint has malformed characters after IPv6 host bracket"
                    .to_string(),
            });
        };
        return Ok((format!("[{v6}]"), port, v6.is_loopback()));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint host contains unexpected bracket character".to_string(),
        });
    }

    let (raw_host, port) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return Err(SecretError::InvalidInput {
                    detail: "observer endpoint IPv6 hosts must be enclosed in brackets `[...]`"
                        .to_string(),
                });
            }
            (h, parse_observer_port(p)?)
        }
        None => (authority, default_port),
    };

    if raw_host.is_empty() || raw_host.len() > 253 {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint host length must be within 1..=253 bytes".to_string(),
        });
    }

    let lower_host = raw_host.to_ascii_lowercase();
    if let Ok(v4) = Ipv4Addr::from_str(&lower_host) {
        return Ok((v4.to_string(), port, v4 == Ipv4Addr::LOCALHOST));
    }

    validate_ascii_hostname(&lower_host)?;
    Ok((lower_host, port, false))
}

fn parse_observer_port(raw_port: &str) -> Result<u16, SecretError> {
    if raw_port.is_empty()
        || raw_port.len() > 5
        || raw_port.starts_with('0')
        || !raw_port.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint port must be a decimal integer in 1..=65535 without leading zeros"
                .to_string(),
        });
    }
    let port = raw_port
        .parse::<u16>()
        .map_err(|_| SecretError::InvalidInput {
            detail: "observer endpoint port exceeds maximum 65535".to_string(),
        })?;
    if port == 0 {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint port must be within 1..=65535".to_string(),
        });
    }
    Ok(port)
}

fn validate_ascii_hostname(lower_host: &str) -> Result<(), SecretError> {
    if lower_host.starts_with('.') || lower_host.ends_with('.') || lower_host.contains("..") {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint hostname must not have empty, leading, or trailing labels"
                .to_string(),
        });
    }
    if !lower_host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
    {
        return Err(SecretError::InvalidInput {
            detail:
                "observer endpoint hostname must contain only ASCII letters, digits, `-`, and `.`"
                    .to_string(),
        });
    }
    let mut all_numeric_labels = true;
    for label in lower_host.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(SecretError::InvalidInput {
                detail: "observer endpoint hostname label is invalid".to_string(),
            });
        }
        if !label.bytes().all(|b| b.is_ascii_digit()) {
            all_numeric_labels = false;
        }
    }
    if all_numeric_labels {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint all-numeric host is not a valid IPv4 address".to_string(),
        });
    }
    Ok(())
}

const MAX_PATH_PERCENT_DECODE_PASSES: usize =
    fss_core::text_sanitize::MAX_ENDPOINT_PERCENT_DECODE_PASSES;

fn normalize_observer_base_path(raw_path: &str) -> Result<String, SecretError> {
    if raw_path.is_empty() {
        return Ok("/".to_string());
    }
    if !raw_path.starts_with('/') {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint path must start with `/`".to_string(),
        });
    }
    if raw_path.contains('\\') || raw_path.contains("//") {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint path must not contain `//` or `\\`".to_string(),
        });
    }
    if !raw_path.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint path must contain printable non-whitespace ASCII only"
                .to_string(),
        });
    }
    let trimmed = if raw_path.len() > 1 {
        raw_path.strip_suffix('/').unwrap_or(raw_path)
    } else {
        raw_path
    };
    if trimmed.len() == 1 {
        return Ok("/".to_string());
    }
    let mut canonical = String::with_capacity(trimmed.len());
    for segment in trimmed[1..].split('/') {
        let norm_seg = canonicalize_and_validate_path_segment(segment)?;
        canonical.push('/');
        canonical.push_str(&norm_seg);
    }
    Ok(canonical)
}

fn canonicalize_and_validate_path_segment(segment: &str) -> Result<String, SecretError> {
    let bytes = segment.as_bytes();
    let mut canonical = String::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err(SecretError::InvalidInput {
                    detail: "observer endpoint path contains malformed percent-encoding"
                        .to_string(),
                });
            }
            canonical.push('%');
            canonical.push(char::from(bytes[i + 1].to_ascii_uppercase()));
            canonical.push(char::from(bytes[i + 2].to_ascii_uppercase()));
            i += 3;
            continue;
        }
        canonical.push(char::from(bytes[i]));
        i += 1;
    }

    let mut current = canonical.as_bytes().to_vec();
    if is_disallowed_decoded_segment(&current) {
        return Err(SecretError::InvalidInput {
            detail:
                "observer endpoint path must not contain dot, control, or encoded-separator segments"
                    .to_string(),
        });
    }
    for _ in 0..MAX_PATH_PERCENT_DECODE_PASSES {
        let next = percent_decode_bytes_once(&current);
        if next == current {
            return Ok(canonical);
        }
        if is_disallowed_decoded_segment(&next) {
            return Err(SecretError::InvalidInput {
                detail: "observer endpoint path must not contain dot, control, or encoded-separator segments"
                    .to_string(),
            });
        }
        current = next;
    }
    if percent_decode_bytes_once(&current) != current {
        return Err(SecretError::InvalidInput {
            detail: "observer endpoint path exceeds maximum percent-encoding depth".to_string(),
        });
    }
    Ok(canonical)
}

fn is_disallowed_decoded_segment(segment: &[u8]) -> bool {
    if segment == b"."
        || segment == b".."
        || segment.starts_with(b".;")
        || segment.starts_with(b"..;")
    {
        return true;
    }
    segment
        .iter()
        .any(|&b| b < 0x20 || b == 0x7F || b == b'/' || b == b'\\')
}

fn percent_decode_bytes_once(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0_usize;
    while i < input.len() {
        if input[i] == b'%'
            && i + 2 < input.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(input[i + 1]), hex_nibble(input[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for SecretScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.adapter_family, self.sensor_or_target_id, self.endpoint_scope
        )
    }
}

impl CanonicalEncode for SecretScope {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.adapter_family.encode_canonical(encoder);
        encoder.text(&self.sensor_or_target_id);
        encoder.text(&self.endpoint_scope);
    }
}

impl CanonicalDecode for SecretScope {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let adapter_family = AdapterFamily::decode_canonical(decoder)?;
        let sensor_or_target_id = decoder.text()?.to_string();
        let endpoint_scope = decoder.text()?.to_string();
        Self::new(adapter_family, sensor_or_target_id, endpoint_scope)
            .map_err(|_| ContractError::InvalidIdentifier)
    }
}

/// Concrete storage backend backing a secret handle.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum SecretBackendKind {
    /// Cross-platform ChaCha20-Poly1305 encrypted local operator vault.
    LocalEncryptedVault,
    /// Native macOS Keychain backend.
    MacOsKeychain,
    /// Native Linux Secret-Service / keyring backend.
    LinuxSecretService,
    /// Local encrypted vault whose master KEK is wrapped by the OS keychain/keyring.
    ComposedOsKekLocalVault,
}

impl SecretBackendKind {
    /// Returns the canonical machine-readable backend identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalEncryptedVault => "local_encrypted_vault",
            Self::MacOsKeychain => "macos_keychain",
            Self::LinuxSecretService => "linux_secret_service",
            Self::ComposedOsKekLocalVault => "composed_os_kek_local_vault",
        }
    }

    /// Returns the canonical wire discriminator tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::LocalEncryptedVault => 1,
            Self::MacOsKeychain => 2,
            Self::LinuxSecretService => 3,
            Self::ComposedOsKekLocalVault => 4,
        }
    }

    /// Parses a backend kind from its canonical wire tag.
    pub fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::LocalEncryptedVault),
            2 => Ok(Self::MacOsKeychain),
            3 => Ok(Self::LinuxSecretService),
            4 => Ok(Self::ComposedOsKekLocalVault),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

impl fmt::Display for SecretBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl CanonicalEncode for SecretBackendKind {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.tag(self.tag());
    }
}

impl CanonicalDecode for SecretBackendKind {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::from_tag(decoder.tag()?)
    }
}

/// Non-secret metadata handle for a stored credential.
///
/// Safe to serialize, log, and inspect; never stores or references raw secret bytes.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SecretHandle {
    /// Canonical secret identifier.
    pub secret_id: SecretId,
    /// Exact adapter/target/endpoint scope bound to this secret.
    pub scope: SecretScope,
    /// Monotonically increasing secret generation (starts at 1).
    pub generation: u64,
    /// Canonical SHA-256 digest of `scope` under [`VAULT_SCOPE_DOMAIN`].
    pub scope_digest: ContentDigest,
    /// Timestamp when generation 1 was created.
    pub created_at_ns: TimestampNs,
    /// Timestamp of the most recent rotation or revocation.
    pub rotated_at_ns: TimestampNs,
    /// Whether this secret has been permanently revoked and tombstoned.
    pub revoked: bool,
    /// Backend that stores or protects this secret.
    pub backend_kind: SecretBackendKind,
}

impl SecretHandle {
    /// Validates internal invariants (`generation >= 1`, matching `scope_digest`).
    pub fn validate(&self) -> Result<(), SecretError> {
        if self.generation == 0 {
            return Err(SecretError::Tampered {
                detail: "secret handle generation must be >= 1",
            });
        }
        if self.scope_digest != self.scope.scope_digest() {
            return Err(SecretError::Tampered {
                detail: "secret handle scope_digest does not match scope",
            });
        }
        Ok(())
    }
}

impl fmt::Display for SecretHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (gen={}, scope={}, backend={}, revoked={})",
            self.secret_id, self.generation, self.scope, self.backend_kind, self.revoked
        )
    }
}

impl CanonicalEncode for SecretHandle {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.secret_id.encode_canonical(encoder);
        self.scope.encode_canonical(encoder);
        encoder.u64(self.generation);
        encoder.digest(self.scope_digest);
        self.created_at_ns.encode_canonical(encoder);
        self.rotated_at_ns.encode_canonical(encoder);
        encoder.bool(self.revoked);
        self.backend_kind.encode_canonical(encoder);
    }
}

impl CanonicalDecode for SecretHandle {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let secret_id = SecretId::decode_canonical(decoder)?;
        let scope = SecretScope::decode_canonical(decoder)?;
        let generation = decoder.u64()?;
        let scope_digest = decoder.digest()?;
        let created_at_ns = TimestampNs::decode_canonical(decoder)?;
        let rotated_at_ns = TimestampNs::decode_canonical(decoder)?;
        let revoked = decoder.bool()?;
        let backend_kind = SecretBackendKind::decode_canonical(decoder)?;
        let handle = Self {
            secret_id,
            scope,
            generation,
            scope_digest,
            created_at_ns,
            rotated_at_ns,
            revoked,
            backend_kind,
        };
        handle
            .validate()
            .map_err(|_| ContractError::InvalidDigest)?;
        Ok(handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_CANARY: &str = "TEST-CANARY-OBSERVER-KEY-0000";

    #[test]
    fn semantic_observer_adapter_family_tag_and_display_round_trip()
    -> Result<(), Box<dyn std::error::Error>> {
        let family = AdapterFamily::SemanticObserver;
        assert_eq!(family.as_str(), "semantic_observer");
        assert_eq!(family.to_string(), "semantic_observer");
        assert_eq!(family.tag(), 10);
        assert_eq!(AdapterFamily::from_tag(10), Ok(family));
        assert_eq!(AdapterFamily::from_str("semantic_observer"), Ok(family));
        assert!(AdapterFamily::from_tag(11).is_err());

        let mut enc = CanonicalEncoder::new();
        family.encode_canonical(&mut enc);
        let bytes = enc.finish();
        let mut dec = CanonicalDecoder::new(&bytes);
        let decoded = AdapterFamily::decode_canonical(&mut dec)?;
        assert_eq!(decoded, family);
        assert_eq!(dec.remaining(), 0);
        Ok(())
    }

    #[test]
    fn canonicalize_observer_endpoint_scope_normalizes_and_separates_schemes()
    -> Result<(), Box<dyn std::error::Error>> {
        let https_a =
            canonicalize_observer_endpoint_scope("https://gateway.respan.ai/api/v1/systemone")?;
        let https_b =
            canonicalize_observer_endpoint_scope("HTTPS://Gateway.Respan.AI/api/v1/systemone/")?;
        assert_eq!(https_a, "https://gateway.respan.ai:443/api/v1/systemone");
        assert_eq!(https_a, https_b);
        // Idempotent under repeated canonicalization.
        assert_eq!(canonicalize_observer_endpoint_scope(&https_a)?, https_a);

        // Root path preserved cleanly.
        assert_eq!(
            canonicalize_observer_endpoint_scope("https://gateway.respan.ai")?,
            "https://gateway.respan.ai:443/"
        );
        assert_eq!(
            canonicalize_observer_endpoint_scope("https://gateway.respan.ai/")?,
            "https://gateway.respan.ai:443/"
        );

        // `https` and `wss` remain strictly distinct scopes and scope digests.
        let wss = canonicalize_observer_endpoint_scope("wss://gateway.respan.ai/api/v1/systemone")?;
        assert_eq!(wss, "wss://gateway.respan.ai:443/api/v1/systemone");
        assert_ne!(https_a, wss);
        let scope_https = SecretScope::new(
            AdapterFamily::SemanticObserver,
            "observer:respan",
            https_a.as_str(),
        )?;
        let scope_wss = SecretScope::new(
            AdapterFamily::SemanticObserver,
            "observer:respan",
            wss.as_str(),
        )?;
        assert_ne!(scope_https.scope_digest(), scope_wss.scope_digest());

        // Cross-family `SecretScope` digest inequality.
        for other_family in [
            AdapterFamily::Rtsp,
            AdapterFamily::AlertWebhook,
            AdapterFamily::ArchiveS3,
            AdapterFamily::StorageKek,
        ] {
            let other = SecretScope::new(other_family, "observer:respan", https_a.as_str())?;
            assert_ne!(
                scope_https.scope_digest(),
                other.scope_digest(),
                "scope digest must isolate SemanticObserver from {other_family}"
            );
        }

        // Benign query string is stripped BEFORE enforcing `MAX_ENDPOINT_SCOPE_LEN` (256 B).
        let long_benign_url = format!(
            "https://generativelanguage.googleapis.com/ws/v1beta/live?model=gemini-live-foo&pad={}",
            "a".repeat(240)
        );
        assert!(long_benign_url.len() > MAX_ENDPOINT_SCOPE_LEN);
        let stripped = canonicalize_observer_endpoint_scope(&long_benign_url)?;
        assert_eq!(
            stripped,
            "https://generativelanguage.googleapis.com:443/ws/v1beta/live"
        );
        assert!(stripped.len() <= MAX_ENDPOINT_SCOPE_LEN);

        // Bracketed IPv6 and loopback plaintext `http`/`ws` accepted.
        assert_eq!(
            canonicalize_observer_endpoint_scope("https://[::1]:8443/v1/systemone/")?,
            "https://[::1]:8443/v1/systemone"
        );
        assert_eq!(
            canonicalize_observer_endpoint_scope("https://[2001:DB8::1]:8443/v1")?,
            "https://[2001:db8::1]:8443/v1"
        );
        assert_eq!(
            canonicalize_observer_endpoint_scope("http://127.0.0.1:8000/v1/systemone")?,
            "http://127.0.0.1:8000/v1/systemone"
        );
        assert_eq!(
            canonicalize_observer_endpoint_scope("ws://[0:0:0:0:0:0:0:1]:8080/live")?,
            "ws://[::1]:8080/live"
        );
        assert_eq!(
            canonicalize_observer_endpoint_scope("http://127.0.0.1/v1")?,
            "http://127.0.0.1:80/v1"
        );
        Ok(())
    }

    #[test]
    fn canonicalize_observer_endpoint_scope_rejects_secrets_with_zero_echo()
    -> Result<(), Box<dyn std::error::Error>> {
        let secret_urls = [
            format!("https://gateway.respan.ai/api/v1?key={TEST_CANARY}"),
            format!("https://gateway.respan.ai/api/v1?api_key={TEST_CANARY}"),
            format!("https://gateway.respan.ai/api/v1?token={TEST_CANARY}"),
            format!("https://gateway.respan.ai/api/v1?%61%70%69%5f%6b%65%79={TEST_CANARY}"),
            format!("https://user:{TEST_CANARY}@gateway.respan.ai/api/v1"),
            format!("https://gateway.respan.ai/api/v1#{TEST_CANARY}"),
        ];
        for bad in &secret_urls {
            let Err(err) = canonicalize_observer_endpoint_scope(bad) else {
                return Err("expected secret-bearing endpoint to fail".into());
            };
            let rendered = format!("{err} | {err:?}");
            assert!(
                !rendered.contains(TEST_CANARY),
                "error output leaked secret canary: {rendered}"
            );
        }
        Ok(())
    }

    #[test]
    fn canonicalize_observer_endpoint_scope_rejects_plaintext_bad_hosts_paths_and_length() {
        let invalid = [
            "",
            "gateway.respan.ai/v1",
            "ftp://gateway.respan.ai/v1",
            "file:///etc/passwd",
            "rtsp://127.0.0.1:554/stream1",
            "data:text/plain,hello",
            "http://gateway.respan.ai/v1",
            "ws://gateway.respan.ai/v1",
            "http://192.168.1.50:8000/v1",
            "ws://10.0.0.5:8080/live",
            "http://127.0.0.2:8000/v1",
            "http://localhost:8000/v1",
            "http://[::ffff:127.0.0.1]:8000/v1",
            "https:///v1",
            "https://.example.com/v1",
            "https://example.com./v1",
            "https://a..b.com/v1",
            "https://-bad.example.com/v1",
            "https://bad-.example.com/v1",
            "https://bad%20host.example.com/v1",
            "https://999.999.999.999/v1",
            "https://::1:8443/v1",
            "https://[::1/v1",
            "https://gateway.respan.ai:0/v1",
            "https://gateway.respan.ai:0443/v1",
            "https://gateway.respan.ai:65536/v1",
            "https://gateway.respan.ai:/v1",
            "https://gateway.respan.ai/v1//systemone",
            "https://gateway.respan.ai/v1/./systemone",
            "https://gateway.respan.ai/v1/../systemone",
            "https://gateway.respan.ai/v1/..",
            "https://gateway.respan.ai/v1/%2e%2e/systemone",
            "https://gateway.respan.ai/v1/a%2fb",
            "https://gateway.respan.ai/v1\\systemone",
            "https://gateway.respan.ai/v1/with space",
            "https://gateway.respan.ai/v1/\nline",
        ];
        for bad in invalid {
            assert!(
                canonicalize_observer_endpoint_scope(bad).is_err(),
                "expected invalid endpoint `{bad}` to be refused"
            );
        }

        // Exact 256-byte canonical scope passes; 257-byte canonical scope fails.
        let prefix = "https://example.com:443/";
        let exact_path = "x".repeat(MAX_ENDPOINT_SCOPE_LEN - prefix.len());
        let exact_url = format!("https://example.com/{exact_path}");
        assert!(canonicalize_observer_endpoint_scope(&exact_url).is_ok());

        let too_long_url = format!("https://example.com/{exact_path}y");
        assert!(canonicalize_observer_endpoint_scope(&too_long_url).is_err());
    }

    #[test]
    fn canonicalize_observer_endpoint_scope_normalizes_hex_case_and_rejects_encoded_traversal()
    -> Result<(), Box<dyn std::error::Error>> {
        // Lowercase and uppercase percent-encoding normalize to identical uppercase canonical form
        // and identical `SecretScope::scope_digest()`.
        let lower = canonicalize_observer_endpoint_scope("https://gateway.respan.ai/v1/item%2a")?;
        let upper = canonicalize_observer_endpoint_scope("https://gateway.respan.ai/v1/item%2A")?;
        assert_eq!(lower, "https://gateway.respan.ai:443/v1/item%2A");
        assert_eq!(lower, upper);
        assert_eq!(canonicalize_observer_endpoint_scope(&lower)?, lower);

        let scope_lower =
            SecretScope::new(AdapterFamily::SemanticObserver, "observer:respan", lower)?;
        let scope_upper =
            SecretScope::new(AdapterFamily::SemanticObserver, "observer:respan", upper)?;
        assert_eq!(scope_lower.scope_digest(), scope_upper.scope_digest());

        // Malformed escapes, multi-encoded traversal/separators, control bytes, path-param dot
        // segments, and >8-pass nested percent encoding all fail closed.
        let invalid = [
            "https://gateway.respan.ai/v1/%ZZ",
            "https://gateway.respan.ai/v1/%2",
            "https://gateway.respan.ai/v1/%",
            "https://gateway.respan.ai/v1/%252e%252e/admin",
            "https://gateway.respan.ai/v1/%252e/admin",
            "https://gateway.respan.ai/v1/a%252fb",
            "https://gateway.respan.ai/v1/a%255cb",
            "https://gateway.respan.ai/v1/a%00b",
            "https://gateway.respan.ai/v1/a%1fb",
            "https://gateway.respan.ai/v1/a%7fb",
            "https://gateway.respan.ai/v1/a%2500b",
            "https://gateway.respan.ai/v1/.;matrix=1",
            "https://gateway.respan.ai/v1/..;matrix=1",
            "https://gateway.respan.ai/v1/%2e;matrix=1",
            "https://gateway.respan.ai/v1/%2e%2e%3bmatrix=1",
            "https://gateway.respan.ai/v1/%252e%253bmatrix=1",
            "https://gateway.respan.ai/v1/%252525252525252525",
        ];
        for bad in invalid {
            assert!(
                canonicalize_observer_endpoint_scope(bad).is_err(),
                "expected invalid percent-encoded path `{bad}` to be refused"
            );
        }

        // Exact 8-pass nested `%25` settles to literal `%` and remains accepted.
        assert_eq!(
            canonicalize_observer_endpoint_scope("https://gateway.respan.ai/v1/%2525252525252525")?,
            "https://gateway.respan.ai:443/v1/%2525252525252525"
        );
        Ok(())
    }
}
