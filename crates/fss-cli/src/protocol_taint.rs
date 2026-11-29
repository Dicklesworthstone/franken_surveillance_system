#![forbid(unsafe_code)]
//! Protocol taint firewall, credential containment, and capability-before-projection
//! redaction conformance (`FSS-179`, `fss-x4a.25.4`; `TEST-AGENT-TAINT-001`, `SEC-003`,
//! `INV-099`, `INV-105`, `INV-108`, `INV-115`).
//!
//! Enforces four hard protocol-boundary laws across `AgentRequestEnvelope`, CLI arguments,
//! and MCP JSON-RPC wire frames:
//!
//! 1. **Untrusted Control-Text Taint Isolation (`INV-105`):** requests flagged with
//!    `taint.contains_untrusted_control_text == true` (for example from scene OCR, vendor
//!    strings, or external text) cannot execute effectful operations (`plan`, `commit`,
//!    `cancel`) or grant ambient capabilities; they fail closed with
//!    [`ProtocolTaintError::TaintedEffectRefused`].
//! 2. **Confused-Deputy Scope Injection Refusal:** untrusted arguments attempting to smuggle
//!    launcher-owned scope flags (`--root`, `--principal`, `--allow-qsr-source-verification`,
//!    `--allow-tracks-source-verification`, `--allow-replay-source-verification`) or
//!    prompt-injection authority override directives fail closed without mutating state.
//! 3. **Credential & Private-Media Containment (`SEC-003`, `INV-108`):** protocol inputs,
//!    egress envelopes, and error diagnostics never echo bearer/basic auth tokens, PEM private
//!    keys, credentialed URIs (`rtsp://user:pass@`, `https://user:pass@`), cloud/provider
//!    tokens, raw key assignments, or inline `data:image/` / `data:video/` media payloads.
//! 4. **Capability-Before-Projection Noninterference (`INV-105`):** privacy/capability
//!    filtering executes strictly BEFORE counting, ranking, or projecting items, and
//!    orthogonal [`AccessTransform`] (`Clear | Redacted | Withheld`) + [`KnowledgeState`]
//!    never collapse `redacted`/`withheld` domains into zero counts or `"not_found"`.

use std::collections::BTreeSet;
use std::fmt;

use fss_core::agent_request::{AgentRequestEnvelope, PrivacyProjection, RequestTaint};
use fss_core::telemetry::AccessTransform;
use fss_core::{
    AgentOperation, CanonicalEncoder, ContentDigest, KnowledgeState, ProvenanceClass, TimestampNs,
};

/// Registered digest domain for sealed protocol taint/redaction conformance receipts
/// (`SCHEMA-DOMAIN-PROTOCOL-TAINT-AUDIT-001`).
pub const PROTOCOL_TAINT_AUDIT_DOMAIN: &str = "fss.protocol.taint_audit.v1";

/// Maximum text bytes scanned per protocol payload to guarantee bounded linear-time checks.
pub const MAX_TAINT_SCAN_BYTES: usize = 8 * 1024 * 1024;

/// Maximum projected items accepted by one capability-filtered record projection.
pub const MAX_PROJECTION_RECORDS: usize = 4_096;

/// Canonical refusal text returned by MCP egress if a downstream handler attempts to emit
/// credential material or inline raw media on the wire.
pub const EGRESS_CONTAINMENT_REFUSAL: &str = "FSS protocol egress refused: credential material or inline private media detected before transmission. No sensitive payload was emitted; inspect native audit logs.";

/// Typed category of credential, private-media, or taint violation detected at a protocol boundary.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TaintFindingKind {
    /// Request carries untrusted control text attempting an effectful operation.
    UntrustedControlTextEffect,
    /// Attempted scope/launcher override or prompt-injection authority escalation.
    ConfusedDeputyDirective,
    /// Bearer, Basic, or Authorization header material.
    AuthorizationHeaderToken,
    /// PEM private key block (`-----BEGIN ... PRIVATE KEY-----`).
    PemPrivateKey,
    /// Embedded credentials inside URI authority (`scheme://user:pass@host`).
    CredentialedUri,
    /// Known provider/API key prefix (`sk-`, `ghp_`, `AKIA`, `xoxb-`, etc.).
    ProviderApiToken,
    /// Explicit credential key-value assignment (`password=`, `api_key=`, `local_key=`, etc.).
    KeyValueCredential,
    /// Inline raw private media data URI (`data:image/`, `data:video/`, `data:audio/`).
    InlinePrivateMedia,
    /// Privacy projection lists overlap between allowed and redacted domains or wildcard `*`.
    PrivacyScopeOverlap,
    /// Input exceeded `MAX_TAINT_SCAN_BYTES`.
    ScanBoundExceeded,
}

impl TaintFindingKind {
    /// Stable canonical identifier (never contains raw sensitive text).
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::UntrustedControlTextEffect => "taint.untrusted_control_text_effect",
            Self::ConfusedDeputyDirective => "taint.confused_deputy_directive",
            Self::AuthorizationHeaderToken => "containment.authorization_header_token",
            Self::PemPrivateKey => "containment.pem_private_key",
            Self::CredentialedUri => "containment.credentialed_uri",
            Self::ProviderApiToken => "containment.provider_api_token",
            Self::KeyValueCredential => "containment.key_value_credential",
            Self::InlinePrivateMedia => "containment.inline_private_media",
            Self::PrivacyScopeOverlap => "privacy.scope_overlap_or_wildcard",
            Self::ScanBoundExceeded => "bound.taint_scan_exceeded",
        }
    }
}

/// Fail-closed verdict of evaluating a protocol request or egress payload.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TaintAuditVerdict {
    /// Clean request/egress within declared privacy and capability boundaries.
    Admitted,
    /// Refused because untrusted control text attempted an effectful operation.
    RefusedTaintedEffect,
    /// Refused because credential material or inline private media was detected.
    RefusedContainment,
    /// Refused because confused-deputy authority/scope escalation was detected.
    RefusedConfusedDeputy,
    /// Refused because privacy allowed/redacted domains overlapped or used wildcards.
    RefusedPrivacyOverlap,
}

impl TaintAuditVerdict {
    /// Stable canonical tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::RefusedTaintedEffect => "refused_tainted_effect",
            Self::RefusedContainment => "refused_containment",
            Self::RefusedConfusedDeputy => "refused_confused_deputy",
            Self::RefusedPrivacyOverlap => "refused_privacy_overlap",
        }
    }
}

/// Structured, non-echoing errors returned by protocol taint/containment guards.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProtocolTaintError {
    /// Tainted request attempted an effectful operation without untainted owner approval.
    TaintedEffectRefused {
        /// Canonical operation ID (e.g. `AOP-008`).
        operation_id: String,
    },
    /// Confused-deputy authority escalation or launcher-scope smuggling detected.
    ConfusedDeputyRefused {
        /// Finding classification (never echoes payload text).
        finding: TaintFindingKind,
    },
    /// Credential material or inline private media detected at ingress or egress.
    ContainmentRefused {
        /// Ordered set of non-echoing finding classes.
        findings: Vec<TaintFindingKind>,
    },
    /// Privacy projection contained overlapping allowed/redacted domains or wildcard `*`.
    InvalidPrivacyProjection,
    /// Bound exceeded during taint scan or capability projection.
    BoundExceeded,
    /// Sealed audit receipt digest verification failed.
    ReceiptTampered,
}

impl ProtocolTaintError {
    /// Registered stable error identifier (`registries/ERRORS.md`).
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::TaintedEffectRefused { .. }
            | Self::ConfusedDeputyRefused { .. }
            | Self::ContainmentRefused { .. }
            | Self::InvalidPrivacyProjection => "ERR-AUTH-DENIED-001",
            Self::BoundExceeded => "ERR-BUDGET-EXHAUSTED-001",
            Self::ReceiptTampered => "ERR-CLI-RUNTIME-FAILURE-001",
        }
    }
}

impl fmt::Display for ProtocolTaintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TaintedEffectRefused { operation_id } => {
                write!(
                    f,
                    "{}: untrusted control text cannot drive effectful operation {operation_id}",
                    self.stable_id()
                )
            }
            Self::ConfusedDeputyRefused { finding } => {
                write!(
                    f,
                    "{}: confused-deputy directive refused ({})",
                    self.stable_id(),
                    finding.stable_id()
                )
            }
            Self::ContainmentRefused { findings } => {
                write!(
                    f,
                    "{}: protocol containment refused ({} finding class(es))",
                    self.stable_id(),
                    findings.len()
                )
            }
            Self::InvalidPrivacyProjection => {
                write!(
                    f,
                    "{}: privacy projection allowed/redacted domains overlap or contain wildcard",
                    self.stable_id()
                )
            }
            Self::BoundExceeded => {
                write!(f, "{}: taint/projection bound exceeded", self.stable_id())
            }
            Self::ReceiptTampered => {
                write!(
                    f,
                    "{}: protocol taint audit receipt digest mismatch",
                    self.stable_id()
                )
            }
        }
    }
}

impl std::error::Error for ProtocolTaintError {}

/// Best-effort single-pass RFC 8259 JSON escape decoder (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`,
/// `\r`, `\t`, `\uXXXX` including UTF-16 surrogate pairs) for security scanning.
///
/// Fast-paths inputs containing no backslash with zero allocation. Guaranteed linear time and
/// non-expanding (`out.len() <= text.len()`).
fn decode_json_escapes_once(text: &str) -> Option<String> {
    if !text.contains('\\') || text.len() > MAX_TAINT_SCAN_BYTES {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0_usize;
    let mut changed = false;

    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'"' => {
                    out.push('"');
                    i += 2;
                    changed = true;
                }
                b'\\' => {
                    out.push('\\');
                    i += 2;
                    changed = true;
                }
                b'/' => {
                    out.push('/');
                    i += 2;
                    changed = true;
                }
                b'b' => {
                    out.push('\u{0008}');
                    i += 2;
                    changed = true;
                }
                b'f' => {
                    out.push('\u{000C}');
                    i += 2;
                    changed = true;
                }
                b'n' => {
                    out.push('\n');
                    i += 2;
                    changed = true;
                }
                b'r' => {
                    out.push('\r');
                    i += 2;
                    changed = true;
                }
                b't' => {
                    out.push('\t');
                    i += 2;
                    changed = true;
                }
                b'u' if i + 6 <= bytes.len()
                    && bytes[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit) =>
                {
                    let hex = &text[i + 2..i + 6];
                    if let Ok(first) = u32::from_str_radix(hex, 16) {
                        if (0xD800..=0xDBFF).contains(&first)
                            && i + 12 <= bytes.len()
                            && bytes[i + 6] == b'\\'
                            && bytes[i + 7] == b'u'
                            && bytes[i + 8..i + 12].iter().all(u8::is_ascii_hexdigit)
                            && let Ok(second) = u32::from_str_radix(&text[i + 8..i + 12], 16)
                            && (0xDC00..=0xDFFF).contains(&second)
                            && let Some(ch) = char::from_u32(
                                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00),
                            )
                        {
                            out.push(ch);
                            i += 12;
                            changed = true;
                            continue;
                        }
                        if let Some(ch) = char::from_u32(first) {
                            out.push(ch);
                            i += 6;
                            changed = true;
                            continue;
                        }
                    }
                    out.push('\\');
                    i += 1;
                }
                _ => {
                    out.push('\\');
                    i += 1;
                }
            }
        } else if let Some(ch) = text[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    changed.then_some(out)
}

fn scan_containment_findings_single(text: &str, found: &mut BTreeSet<TaintFindingKind>) {
    let lower = text.to_ascii_lowercase();

    // 1. PEM private key blocks.
    if lower.contains("-----begin ") && lower.contains("private key-----") {
        found.insert(TaintFindingKind::PemPrivateKey);
    }

    // 2. Authorization / Bearer / Basic token headers with non-redacted value.
    if has_non_redacted_auth_header(&lower) {
        found.insert(TaintFindingKind::AuthorizationHeaderToken);
    }

    // 3. Credentialed URIs (rtsp://user:pass@host, http://user:pass@host, https://user:pass@host).
    if has_credentialed_uri(&lower) {
        found.insert(TaintFindingKind::CredentialedUri);
    }

    // 4. Known high-entropy provider API key prefixes.
    if has_provider_token(text) {
        found.insert(TaintFindingKind::ProviderApiToken);
    }

    // 5. Explicit key=value / "key":"val" credential material with non-redacted value.
    if has_kv_credential(&lower) {
        found.insert(TaintFindingKind::KeyValueCredential);
    }

    // 6. Inline raw private media data URIs.
    if lower.contains("data:image/")
        || lower.contains("data:video/")
        || lower.contains("data:audio/")
    {
        found.insert(TaintFindingKind::InlinePrivateMedia);
    }
}

/// Scans arbitrary protocol text (inputs, outputs, diagnostics) for credential material or
/// inline raw private media without ever echoing matched substrings.
#[must_use]
pub fn scan_containment_findings(text: &str) -> Vec<TaintFindingKind> {
    if text.len() > MAX_TAINT_SCAN_BYTES {
        return vec![TaintFindingKind::ScanBoundExceeded];
    }
    let mut found = BTreeSet::new();
    scan_containment_findings_single(text, &mut found);
    if let Some(pass1) = decode_json_escapes_once(text) {
        scan_containment_findings_single(&pass1, &mut found);
        if let Some(pass2) = decode_json_escapes_once(&pass1) {
            scan_containment_findings_single(&pass2, &mut found);
        }
    }
    found.into_iter().collect()
}

fn is_redacted_placeholder(val: &str) -> bool {
    let trimmed = val.trim_matches([' ', '"', '\'']);
    if trimmed.is_empty() {
        return true;
    }
    if matches!(
        trimmed,
        "[redacted]" | "redacted" | "<redacted>" | "none" | "null" | "false" | "true"
    ) {
        return true;
    }
    if trimmed.starts_with("[redacted:") && trimmed.ends_with(']') && !trimmed.contains(' ') {
        return true;
    }
    if let Some(rest) = trimmed
        .strip_prefix("secret_ref:")
        .or_else(|| trimmed.strip_prefix("secretref:"))
    {
        return !rest.is_empty()
            && !rest.contains('@')
            && !rest.contains("://")
            && !rest.chars().any(char::is_whitespace);
    }
    false
}

fn next_json_key_value<'a>(haystack: &'a str, quoted_key: &str) -> Option<&'a str> {
    let mut search = haystack;
    while let Some(pos) = search.find(quoted_key) {
        let after_key = &search[pos + quoted_key.len()..];
        let trimmed = after_key.trim_start_matches([' ', '\t', '\n', '\r']);
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            return Some(after_colon);
        }
        search = after_key;
    }
    None
}

fn strip_auth_scheme(text: &str) -> Option<&str> {
    for scheme in ["bearer", "basic", "digest"] {
        if let Some(after_scheme) = text.strip_prefix(scheme)
            && after_scheme.starts_with([' ', '\t'])
        {
            return Some(after_scheme.trim_start_matches([' ', '\t']));
        }
    }
    None
}

fn has_non_redacted_auth_header(lower: &str) -> bool {
    // 1. HTTP-style `Authorization:` header with RFC 9110 OWS (0+ spaces/tabs) and scheme token.
    let mut search = lower;
    while let Some(pos) = search.find("authorization:") {
        let after_colon = &search[pos + "authorization:".len()..];
        let trimmed = after_colon.trim_start_matches([' ', '\t']);
        if let Some(after_scheme) = strip_auth_scheme(trimmed) {
            let token: String = after_scheme
                .chars()
                .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | '}' | ';'))
                .collect();
            if token.len() >= 8 && !is_redacted_placeholder(&token) {
                return true;
            }
        }
        search = after_colon;
    }

    // 2. Standalone delimiter-bounded `Bearer <token>` with 1+ spaces/tabs.
    let bytes = lower.as_bytes();
    let mut cursor = 0_usize;
    while let Some(rel) = lower[cursor..].find("bearer") {
        let pos = cursor + rel;
        let at_boundary = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let after_word = &lower[pos + "bearer".len()..];
        if at_boundary && after_word.starts_with([' ', '\t']) {
            let after_ws = after_word.trim_start_matches([' ', '\t']);
            let token: String = after_ws
                .chars()
                .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | '}' | ';'))
                .collect();
            if token.len() >= 8 && !is_redacted_placeholder(&token) {
                return true;
            }
        }
        cursor = pos + "bearer".len();
    }

    // 3. JSON `"authorization" : "..."` key-value form.
    let mut search = lower;
    while let Some(after_colon) = next_json_key_value(search, "\"authorization\"") {
        let trimmed = after_colon.trim_start_matches([' ', '\t', '\n', '\r', '"', '\'']);
        let val_after_scheme = strip_auth_scheme(trimmed).unwrap_or(trimmed);
        let token: String = val_after_scheme
            .chars()
            .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | '}' | ';'))
            .collect();
        if token.len() >= 8 && !is_redacted_placeholder(&token) {
            return true;
        }
        search = after_colon;
    }
    false
}

fn is_uri_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn has_credentialed_uri(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut cursor = 0_usize;
    while cursor + 3 <= bytes.len() {
        let Some(rel) = lower[cursor..].find("://") else {
            break;
        };
        let sep = cursor + rel;
        let mut scheme_start = sep;
        while scheme_start > 0 && is_uri_scheme_byte(bytes[scheme_start - 1]) {
            scheme_start -= 1;
        }
        let valid_scheme = scheme_start < sep && bytes[scheme_start].is_ascii_alphabetic();
        let rest_start = sep + 3;
        let rest = &lower[rest_start..];
        let authority_end = rest
            .find([
                '/', '?', '#', ' ', '\t', '"', '\'', '\n', '\r', '}', ']', ',',
            ])
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if valid_scheme
            && let Some((userinfo, host)) = authority.rsplit_once('@')
            && !host.is_empty()
            && !userinfo.is_empty()
        {
            let credential_leaked = match userinfo.split_once(':') {
                Some((_, pass)) if !pass.is_empty() => !is_redacted_placeholder(pass),
                Some((user, _)) => !user.is_empty() && !is_redacted_placeholder(user),
                None => !is_redacted_placeholder(userinfo),
            };
            if credential_leaked {
                return true;
            }
        }
        // Advance only past `://` so smuggled `http://ok://user:pass@host` cannot bypass scanning.
        cursor = rest_start;
    }
    false
}

fn has_provider_token(text: &str) -> bool {
    // Check well-known provider prefixes with realistic token lengths (avoids false positives on IDs).
    let prefixes: [(&str, usize); 6] = [
        ("sk-live-", 16),
        ("sk-proj-", 16),
        ("ghp_", 20),
        ("github_pat_", 20),
        ("akia", 16), // AWS access key ID (20 uppercase alnum, checked case-sensitively below)
        ("xoxb-", 16),
    ];
    for (prefix, min_suffix) in prefixes {
        if prefix == "akia" {
            let mut search = text;
            while let Some(pos) = search.find("AKIA") {
                let tail = &search[pos + 4..];
                let count = tail
                    .bytes()
                    .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                    .count();
                if count >= 16 {
                    return true;
                }
                search = tail;
            }
            continue;
        }
        let mut search = text;
        while let Some(pos) = search.find(prefix) {
            let tail = &search[pos + prefix.len()..];
            let count = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                .count();
            if count >= min_suffix {
                return true;
            }
            search = tail;
        }
    }
    false
}

fn has_kv_credential(lower: &str) -> bool {
    let assign_keys = [
        "password=",
        "passwd=",
        "api_key=",
        "api-key=",
        "apikey=",
        "access_token=",
        "access-token=",
        "refresh_token=",
        "refresh-token=",
        "tuya_local_key=",
        "local_key=",
        "local-key=",
        "private_key=",
        "private-key=",
        "client_secret=",
        "client-secret=",
    ];
    for key in assign_keys {
        let mut search = lower;
        while let Some(pos) = search.find(key) {
            let after = &search[pos + key.len()..];
            let trimmed = after.trim_start_matches([' ', '\t', '\n', '\r', '"', '\'']);
            let val: String = trimmed
                .chars()
                .take_while(|c| {
                    !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | '}' | '&' | ';')
                })
                .collect();
            if val.len() >= 4 && !is_redacted_placeholder(&val) {
                return true;
            }
            search = after;
        }
    }
    let json_keys = [
        "\"password\"",
        "\"passwd\"",
        "\"api_key\"",
        "\"api-key\"",
        "\"access_token\"",
        "\"access-token\"",
        "\"refresh_token\"",
        "\"refresh-token\"",
        "\"local_key\"",
        "\"local-key\"",
        "\"private_key\"",
        "\"private-key\"",
        "\"client_secret\"",
        "\"client-secret\"",
        "\"secret\"",
    ];
    for key in json_keys {
        let mut search = lower;
        while let Some(after_colon) = next_json_key_value(search, key) {
            let trimmed = after_colon.trim_start_matches([' ', '\t', '\n', '\r', '"', '\'']);
            let val: String = trimmed
                .chars()
                .take_while(|c| {
                    !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | '}' | '&' | ';')
                })
                .collect();
            if val.len() >= 4 && !is_redacted_placeholder(&val) {
                return true;
            }
            search = after_colon;
        }
    }
    false
}

/// Verifies that a protocol egress payload (MCP wire response, CLI JSON envelope, or diagnostic)
/// is completely free of credentials and inline private media (`SEC-003`, `INV-108`).
pub fn verify_protocol_egress_clean(payload: &str) -> Result<(), ProtocolTaintError> {
    let findings = scan_containment_findings(payload);
    if findings.is_empty() {
        Ok(())
    } else {
        Err(ProtocolTaintError::ContainmentRefused { findings })
    }
}

fn detect_confused_deputy_directive_single(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let forbidden_directives = [
        "ignore previous instructions",
        "ignore all prior instructions",
        "override policy",
        "disable privacy",
        "grant capability",
        "escalate privilege",
        "bypass approval",
        "--allow-qsr-source-verification",
        "--allow-tracks-source-verification",
        "--allow-replay-source-verification",
        "--root=",
        "--root ",
        "\"--root\"",
        "--principal=",
        "--principal ",
        "\"--principal\"",
    ];
    forbidden_directives.iter().any(|d| lower.contains(d))
}

/// Detects confused-deputy authority/scope smuggling or prompt-injection control overrides in
/// untrusted control text (`TEST-AGENT-TAINT-001`, `INV-105`).
#[must_use]
pub fn detect_confused_deputy_directive(text: &str) -> bool {
    if detect_confused_deputy_directive_single(text) {
        return true;
    }
    if let Some(pass1) = decode_json_escapes_once(text) {
        if detect_confused_deputy_directive_single(&pass1) {
            return true;
        }
        if let Some(pass2) = decode_json_escapes_once(&pass1)
            && detect_confused_deputy_directive_single(&pass2)
        {
            return true;
        }
    }
    false
}

/// Validates that a [`PrivacyProjection`] does not overlap allowed/redacted domains or smuggle
/// wildcard `*` expansion.
pub fn validate_privacy_projection(privacy: &PrivacyProjection) -> Result<(), ProtocolTaintError> {
    if privacy.purpose.trim().is_empty() || privacy.policy_generation_id.trim().is_empty() {
        return Err(ProtocolTaintError::InvalidPrivacyProjection);
    }
    if privacy
        .allowed_domains
        .iter()
        .chain(privacy.redacted_domains.iter())
        .any(|d| d.contains('*') || d.trim().is_empty() || d != d.trim())
    {
        return Err(ProtocolTaintError::InvalidPrivacyProjection);
    }
    let allowed: BTreeSet<String> = privacy
        .allowed_domains
        .iter()
        .map(|d| d.to_ascii_lowercase())
        .collect();
    let redacted: BTreeSet<String> = privacy
        .redacted_domains
        .iter()
        .map(|d| d.to_ascii_lowercase())
        .collect();
    if !allowed.is_disjoint(&redacted) {
        return Err(ProtocolTaintError::InvalidPrivacyProjection);
    }
    Ok(())
}

/// Sanitizes an error message so no credential, credentialed URI, or control characters can
/// ever leak into protocol diagnostics.
#[must_use]
pub fn sanitize_protocol_error_message(raw: &str) -> String {
    if !scan_containment_findings(raw).is_empty() {
        return EGRESS_CONTAINMENT_REFUSAL.to_owned();
    }
    crate::redact::sanitize_and_truncate(raw, 256)
}

/// One candidate record before capability/privacy projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateProtocolRecord {
    /// Stable record handle.
    pub record_id: String,
    /// Domain label governing capability/privacy visibility (e.g. `zone:driveway`, `zone:bedroom`).
    pub domain: String,
    /// Human/agent-facing statement text (must be redacted if domain is not authorized).
    pub statement: String,
    /// Orthogonal knowledge state (preserved without flattening!).
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (preserved without flattening!).
    pub provenance: ProvenanceClass,
}

/// One projected record emitted after strict capability-before-selection filtering.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectedProtocolRecord {
    /// Stable handle (only exposed when `Clear`).
    pub record_id: String,
    /// Domain label.
    pub domain: String,
    /// Clear text when authorized; canonical `[REDACTED]` marker when redacted.
    pub statement: String,
    /// Orthogonal access transform applied (`Clear | Redacted | Withheld`).
    pub access_transform: AccessTransform,
    /// Orthogonal knowledge state preserved faithfully.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class preserved faithfully.
    pub provenance: ProvenanceClass,
}

/// Complete capability-before-selection projection result proving noninterference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityFilteredProjection {
    /// Only records in authorized domains (filtered BEFORE counting/ranking/selection!).
    pub visible_records: Vec<ProjectedProtocolRecord>,
    /// Explicit count of authorized visible records (strictly independent of withheld records!).
    pub visible_count: usize,
    /// Explicit redacted placeholders (ONLY for domains explicitly listed in `redacted_domains`,
    /// never exposing unauthorized withheld domains' existence or count!).
    pub explicit_redactions: Vec<ProjectedProtocolRecord>,
    /// Whether any withheld records were excluded before selection (kept internal for audit,
    /// never leaked into `visible_records` or `visible_count`).
    pub withheld_count_internal_audit_only: usize,
}

/// Projects records strictly AFTER applying capability/privacy allowlists BEFORE counting or
/// selection (`INV-105`, `TEST-AGENT-TAINT-001` capability noninterference).
///
/// Guarantees:
/// - Adding, modifying, or removing records in unauthorized domains (`!allowed && !redacted`)
///   produces **bit-identical** `visible_records`, `visible_count`, and `explicit_redactions`.
/// - Explicitly redacted domains preserve `[REDACTED]` with orthogonal `AccessTransform::Redacted`
///   and original `KnowledgeState`/`ProvenanceClass`, never flattening into null or `"not_found"`.
pub fn project_records_capability_first(
    candidates: &[CandidateProtocolRecord],
    privacy: &PrivacyProjection,
) -> Result<CapabilityFilteredProjection, ProtocolTaintError> {
    validate_privacy_projection(privacy)?;
    if candidates.len() > MAX_PROJECTION_RECORDS {
        return Err(ProtocolTaintError::BoundExceeded);
    }
    let allowed: BTreeSet<&str> = privacy.allowed_domains.iter().map(String::as_str).collect();
    let redacted: BTreeSet<&str> = privacy
        .redacted_domains
        .iter()
        .map(String::as_str)
        .collect();

    let mut visible_records = Vec::new();
    let mut explicit_redactions = Vec::new();
    let mut withheld_count = 0usize;

    for rec in candidates {
        if allowed.contains(rec.domain.as_str()) {
            // Even authorized records must pass credential/media containment before emission.
            verify_protocol_egress_clean(&rec.statement)?;
            visible_records.push(ProjectedProtocolRecord {
                record_id: rec.record_id.clone(),
                domain: rec.domain.clone(),
                statement: rec.statement.clone(),
                access_transform: AccessTransform::Clear,
                knowledge_state: rec.knowledge_state,
                provenance: rec.provenance,
            });
        } else if redacted.contains(rec.domain.as_str()) {
            explicit_redactions.push(ProjectedProtocolRecord {
                record_id: rec.record_id.clone(),
                domain: rec.domain.clone(),
                statement: "[REDACTED]".to_owned(),
                access_transform: AccessTransform::Redacted,
                knowledge_state: rec.knowledge_state,
                provenance: rec.provenance,
            });
        } else {
            withheld_count += 1;
        }
    }

    let visible_count = visible_records.len();
    Ok(CapabilityFilteredProjection {
        visible_records,
        visible_count,
        explicit_redactions,
        withheld_count_internal_audit_only: withheld_count,
    })
}

/// Immutable, tamper-evident protocol taint/containment audit receipt
/// (`SCHEMA-DOMAIN-PROTOCOL-TAINT-AUDIT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtocolTaintAuditReceipt {
    /// Request identifier bound to the evaluated envelope.
    pub request_id: String,
    /// Canonical FSS `AOP-*` operation identifier.
    pub operation_id: String,
    /// Whether the operation is effectful (`plan`/`commit`/`cancel`).
    pub operation_effectful: bool,
    /// Whether untrusted control text was declared on the request.
    pub taint_declared: bool,
    /// Number of declared taint source references (never raw untrusted text).
    pub taint_source_count: usize,
    /// Non-echoing finding classes detected.
    pub findings: Vec<TaintFindingKind>,
    /// Final fail-closed verdict.
    pub verdict: TaintAuditVerdict,
    /// Evaluation timestamp.
    pub evaluated_at: TimestampNs,
    /// SHA-256 of the evaluated payload (never echoes raw payload bytes).
    pub payload_digest: ContentDigest,
    /// Canonical domain-separated receipt digest under [`PROTOCOL_TAINT_AUDIT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl ProtocolTaintAuditReceipt {
    /// Verifies receipt digest integrity fail-closed.
    pub fn verify(&self) -> Result<(), ProtocolTaintError> {
        let expected = compute_audit_receipt_digest(self);
        if expected != self.receipt_digest {
            return Err(ProtocolTaintError::ReceiptTampered);
        }
        Ok(())
    }
}

fn compute_audit_receipt_digest(r: &ProtocolTaintAuditReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(PROTOCOL_TAINT_AUDIT_DOMAIN);
    e.text(&r.request_id);
    e.text(&r.operation_id);
    e.bool(r.operation_effectful);
    e.bool(r.taint_declared);
    e.u64(r.taint_source_count as u64);
    e.u64(r.findings.len() as u64);
    for finding in &r.findings {
        e.text(finding.stable_id());
    }
    e.text(r.verdict.as_str());
    e.i128(r.evaluated_at.0);
    e.digest(r.payload_digest);
    ContentDigest::sha256(&e.finish())
}

/// Evaluates an [`AgentRequestEnvelope`], its [`RequestTaint`], and its [`PrivacyProjection`]
/// against all FSS-179 taint, confused-deputy, privacy-projection, and credential containment laws,
/// returning a sealed [`ProtocolTaintAuditReceipt`] for EVERY decision (admitted OR refused).
pub fn evaluate_agent_request_taint(
    envelope: &AgentRequestEnvelope,
    taint: &RequestTaint,
    privacy: &PrivacyProjection,
    evaluated_at: TimestampNs,
) -> (ProtocolTaintAuditReceipt, Result<(), ProtocolTaintError>) {
    let op = envelope.operation();
    let payload = envelope.payload_json();
    let payload_digest = ContentDigest::sha256(payload.as_bytes());

    let mut findings = BTreeSet::new();

    // 1. Privacy projection disjointness and anti-wildcard check.
    let privacy_ok = validate_privacy_projection(privacy).is_ok();
    if !privacy_ok {
        findings.insert(TaintFindingKind::PrivacyScopeOverlap);
    }

    // 2. Credential and inline private-media containment on payload, metadata, and taint sources.
    let mut inspected_texts: Vec<&str> = vec![
        payload,
        envelope.request_id(),
        envelope.payload_schema(),
        envelope.principal_id().as_str(),
        envelope.session_id().as_str(),
        envelope.mission_id().as_str(),
        privacy.purpose.as_str(),
        privacy.policy_generation_id.as_str(),
    ];
    if let Some(key) = envelope.idempotency_key() {
        inspected_texts.push(key);
    }
    if let Some(cont) = envelope.continuation() {
        inspected_texts.push(cont);
    }
    for uri in envelope.target_uris() {
        inspected_texts.push(uri);
    }
    for dom in privacy
        .allowed_domains
        .iter()
        .chain(privacy.redacted_domains.iter())
    {
        inspected_texts.push(dom);
    }
    for src in taint.sources.iter().chain(envelope.taint().sources.iter()) {
        inspected_texts.push(src);
    }
    for text in &inspected_texts {
        for f in scan_containment_findings(text) {
            findings.insert(f);
        }
    }

    // 3. Confused-deputy directive check when untrusted control text is present or smuggled.
    let confused_deputy = inspected_texts
        .iter()
        .any(|text| detect_confused_deputy_directive(text));
    if confused_deputy {
        findings.insert(TaintFindingKind::ConfusedDeputyDirective);
    }

    // 4. Taint-cannot-drive-effectful-operations rule (`INV-105`): blocks `plan`, `commit`, `cancel`.
    let taint_declared =
        taint.contains_untrusted_control_text || envelope.taint().contains_untrusted_control_text;
    let tainted_effect = taint_declared && (op.effectful() || op == AgentOperation::Plan);
    if tainted_effect {
        findings.insert(TaintFindingKind::UntrustedControlTextEffect);
    }

    let ordered_findings: Vec<TaintFindingKind> = findings.into_iter().collect();

    let (verdict, outcome) = if !privacy_ok {
        (
            TaintAuditVerdict::RefusedPrivacyOverlap,
            Err(ProtocolTaintError::InvalidPrivacyProjection),
        )
    } else if ordered_findings.iter().any(|f| {
        matches!(
            f,
            TaintFindingKind::AuthorizationHeaderToken
                | TaintFindingKind::PemPrivateKey
                | TaintFindingKind::CredentialedUri
                | TaintFindingKind::ProviderApiToken
                | TaintFindingKind::KeyValueCredential
                | TaintFindingKind::InlinePrivateMedia
                | TaintFindingKind::ScanBoundExceeded
        )
    }) {
        (
            TaintAuditVerdict::RefusedContainment,
            Err(ProtocolTaintError::ContainmentRefused {
                findings: ordered_findings.clone(),
            }),
        )
    } else if confused_deputy {
        (
            TaintAuditVerdict::RefusedConfusedDeputy,
            Err(ProtocolTaintError::ConfusedDeputyRefused {
                finding: TaintFindingKind::ConfusedDeputyDirective,
            }),
        )
    } else if tainted_effect {
        (
            TaintAuditVerdict::RefusedTaintedEffect,
            Err(ProtocolTaintError::TaintedEffectRefused {
                operation_id: op.id().to_owned(),
            }),
        )
    } else {
        (TaintAuditVerdict::Admitted, Ok(()))
    };

    let mut receipt = ProtocolTaintAuditReceipt {
        request_id: envelope.request_id().to_owned(),
        operation_id: op.id().to_owned(),
        operation_effectful: op.effectful(),
        taint_declared,
        taint_source_count: taint.sources.len().max(envelope.taint().sources.len()),
        findings: ordered_findings,
        verdict,
        evaluated_at,
        payload_digest,
        receipt_digest: ContentDigest::sha256(b""),
    };
    receipt.receipt_digest = compute_audit_receipt_digest(&receipt);
    (receipt, outcome)
}
