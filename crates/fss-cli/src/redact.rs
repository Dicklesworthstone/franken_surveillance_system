#![forbid(unsafe_code)]
//! Redaction and bounding utilities for safe CLI error and diagnostic rendering.

use crate::hydration_cmd::VALID_HYDRATION_SCENARIOS;
use crate::lab_cmd::VALID_SCENARIOS;

const DEFAULT_BOUND_LEN: usize = 64;

/// Known prefixes that contain sensitive values and must have their values redacted.
const SENSITIVE_PREFIXES_BYTES: [&[u8]; 19] = [
    b"--signing-seed-hex=",
    b"--password=",
    b"--passphrase=",
    b"--pass=",
    b"--secret=",
    b"--token=",
    b"--key=",
    b"--api-key=",
    b"--apikey=",
    b"--hmac-key=",
    b"--auth=",
    b"--bearer=",
    b"--authorization=",
    b"-p=",
    b"-k=",
    b"-s=",
    b"-t=",
    b"bearer ",
    b"authorization:",
];

/// Delimiter-bounded bare sensitive keys and auth schemes (e.g., query parameters, env-style
/// `password=...`, `api_key=...`, `Basic ...`, `Digest ...`).
const SENSITIVE_BARE_KEYS_BYTES: [&[u8]; 27] = [
    b"password=",
    b"passwd=",
    b"pass=",
    b"passphrase=",
    b"secret=",
    b"token=",
    b"api_key=",
    b"api-key=",
    b"apikey=",
    b"hmac_key=",
    b"hmac-key=",
    b"access_token=",
    b"access-token=",
    b"auth_token=",
    b"auth-token=",
    b"refresh_token=",
    b"refresh-token=",
    b"local_key=",
    b"local-key=",
    b"private_key=",
    b"private-key=",
    b"signing_key=",
    b"signing-key=",
    b"auth=",
    b"key=",
    b"basic ",
    b"digest ",
];

/// Known standalone sensitive flags whose following argument token carries a sensitive value.
pub const SENSITIVE_STANDALONE_FLAGS: [&str; 17] = [
    "--signing-seed-hex",
    "--password",
    "--passphrase",
    "--pass",
    "-p",
    "--token",
    "-t",
    "--secret",
    "-s",
    "--key",
    "-k",
    "--api-key",
    "--apikey",
    "--hmac-key",
    "--auth",
    "--bearer",
    "--authorization",
];

/// Checks whether a flag is a known sensitive standalone flag.
#[must_use]
pub fn is_sensitive_standalone_flag(flag: &str) -> bool {
    SENSITIVE_STANDALONE_FLAGS
        .iter()
        .any(|&f| f.eq_ignore_ascii_case(flag))
}

/// Checks whether an option name is a registered public option whose value may be safely echoed.
#[must_use]
pub fn is_registered_public_option_with_value(opt_name: &str, val: &str) -> bool {
    if opt_name == "--scenario" {
        VALID_HYDRATION_SCENARIOS.contains(&val)
    } else if opt_name == "--repeat" {
        val.parse::<usize>().is_ok()
    } else {
        false
    }
}

/// Redacts sensitive values, escapes control characters, and truncates to a bounded length.
/// For any unknown option containing '=', redacts the value part unconditionally.
#[must_use]
pub fn redact_argument(input: &str) -> String {
    redact_argument_bounded(input, DEFAULT_BOUND_LEN)
}

fn is_sensitive_short_flag_byte(b: u8) -> bool {
    matches!(b.to_ascii_lowercase(), b'p' | b'k' | b's' | b't')
}

fn is_attached_sensitive_short_flag_bytes(bytes: &[u8]) -> bool {
    let prefix = bytes.split(|&b| b == b'=').next().unwrap_or(bytes);
    prefix.len() > 2
        && prefix[0] == b'-'
        && prefix[1] != b'-'
        && prefix[1..]
            .iter()
            .copied()
            .any(is_sensitive_short_flag_byte)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn redact_argument_bounded(input: &str, max_len: usize) -> String {
    if is_attached_sensitive_short_flag_bytes(input.as_bytes()) {
        let first = input.as_bytes()[1];
        if is_sensitive_short_flag_byte(first) {
            let redacted = format!("-{}[REDACTED]", first as char);
            return sanitize_and_truncate(&redacted, max_len);
        }
        return sanitize_and_truncate("[REDACTED]", max_len);
    }
    let sanitized = redact_sensitive_prefixes(input);
    if sanitized != input {
        if (input.starts_with("--") || input.starts_with('-'))
            && let Some((opt_name, _)) = input.split_once('=')
        {
            if !is_attached_sensitive_short_flag_bytes(opt_name.as_bytes())
                && !opt_name.contains("://")
                && sanitized.starts_with(opt_name)
                && sanitized.as_bytes().get(opt_name.len()) == Some(&b'=')
            {
                return sanitize_and_truncate(&format!("{opt_name}=[REDACTED]"), max_len);
            }
            return sanitize_and_truncate("[REDACTED]", max_len);
        }
        return sanitize_and_truncate(&sanitized, max_len);
    }
    if (input.starts_with("--") || input.starts_with('-'))
        && let Some((opt_name, val)) = input.split_once('=')
        && !is_registered_public_option_with_value(opt_name, val)
    {
        let redacted_opt = format!("{opt_name}=[redacted]");
        return sanitize_and_truncate(&redacted_opt, max_len);
    }
    sanitize_and_truncate(&sanitized, max_len)
}

fn is_uri_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn is_uri_authority_terminator(b: u8) -> bool {
    matches!(
        b,
        b'/' | b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\''
    )
}

/// Finds `(userinfo_start, at_pos)` byte spans for embedded `scheme://userinfo@host` credentials.
/// Both indices are guaranteed ASCII byte boundaries (`"://"` and `'@'`), so they are valid UTF-8
/// char boundaries whenever `bytes` is valid UTF-8.
fn find_uri_userinfo_spans(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut cursor = 0;
    while cursor + 3 <= bytes.len() {
        let Some(rel_sep) = bytes[cursor..].windows(3).position(|w| w == b"://") else {
            break;
        };
        let sep = cursor + rel_sep;
        let mut scheme_start = sep;
        while scheme_start > 0 && is_uri_scheme_byte(bytes[scheme_start - 1]) {
            scheme_start -= 1;
        }
        // Skip leading non-alphabetic scheme-continuation bytes (e.g. `--rtsp://user:pass@host`
        // or `+https://user:pass@host`) so CLI flag prefixes cannot disguise embedded credentials.
        while scheme_start < sep && !bytes[scheme_start].is_ascii_alphabetic() {
            scheme_start += 1;
        }
        let auth_start = sep + 3;
        let valid_scheme = scheme_start < sep;
        let mut auth_end = auth_start;
        while auth_end < bytes.len() && !is_uri_authority_terminator(bytes[auth_end]) {
            auth_end += 1;
        }
        if valid_scheme
            && let Some(rel_at) = bytes[auth_start..auth_end].iter().rposition(|&b| b == b'@')
            && rel_at > 0
        {
            spans.push((auth_start, auth_start + rel_at));
            // Advance immediately past `@` so adjacent `://` schemes embedded in the host
            // portion (e.g., `rtsp://a:p1@h1://a:p2@h2`) are not skipped past `:`.
            cursor = auth_start + rel_at + 1;
        } else {
            // Advance only past `://` so nested/smuggled `scheme://ok://user:pass@host`
            // sequences are still scanned cleanly.
            cursor = auth_start;
        }
    }
    spans
}

fn update_earliest(earliest: &mut Option<(usize, usize)>, pos: usize, len: usize) {
    match *earliest {
        Some((best_pos, best_len)) if pos < best_pos || (pos == best_pos && len > best_len) => {
            *earliest = Some((pos, len));
        }
        None => {
            *earliest = Some((pos, len));
        }
        _ => {}
    }
}

/// Finds the earliest `(start_pos, prefix_len)` ASCII match for any sensitive prefix or
/// delimiter-bounded sensitive key/auth scheme.
fn find_earliest_sensitive_prefix(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut earliest: Option<(usize, usize)> = None;
    for &prefix in &SENSITIVE_PREFIXES_BYTES {
        if bytes.len() >= prefix.len() {
            for (i, window) in bytes.windows(prefix.len()).enumerate() {
                if window
                    .iter()
                    .zip(prefix.iter())
                    .all(|(&b, &p)| b.to_ascii_lowercase() == p)
                {
                    update_earliest(&mut earliest, i, prefix.len());
                    break;
                }
            }
        }
    }
    for &key in &SENSITIVE_BARE_KEYS_BYTES {
        if bytes.len() >= key.len() {
            for (i, window) in bytes.windows(key.len()).enumerate() {
                let at_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                if at_boundary
                    && window
                        .iter()
                        .zip(key.iter())
                        .all(|(&b, &p)| b.to_ascii_lowercase() == p)
                {
                    update_earliest(&mut earliest, i, key.len());
                    break;
                }
            }
        }
    }
    earliest
}

/// Redacts embedded URI userinfo and the value portion of options/keys matching sensitive
/// prefix patterns anywhere in the string.
fn redact_sensitive_prefixes(input: &str) -> String {
    let spans = find_uri_userinfo_spans(input.as_bytes());
    let stage1 = if spans.is_empty() {
        input.to_owned()
    } else {
        let mut out = String::with_capacity(input.len());
        let mut cursor = 0;
        for (start, end) in spans {
            out.push_str(&input[cursor..start]);
            out.push_str("[REDACTED]");
            cursor = end;
        }
        out.push_str(&input[cursor..]);
        out
    };
    if let Some((pos, prefix_len)) = find_earliest_sensitive_prefix(stage1.as_bytes()) {
        let actual_prefix = &stage1[..pos + prefix_len];
        return format!("{actual_prefix}[REDACTED]");
    }
    stage1
}

/// Redacts embedded URI userinfo and sensitive value portions of raw byte slices matching known
/// sensitive prefixes or delimiter-bounded sensitive keys anywhere in the slice.
#[must_use]
pub fn redact_sensitive_bytes(bytes: &[u8]) -> Vec<u8> {
    let spans = find_uri_userinfo_spans(bytes);
    let stage1 = if spans.is_empty() {
        bytes.to_vec()
    } else {
        let mut out = Vec::with_capacity(bytes.len());
        let mut cursor = 0;
        for (start, end) in spans {
            out.extend_from_slice(&bytes[cursor..start]);
            out.extend_from_slice(b"[REDACTED]");
            cursor = end;
        }
        out.extend_from_slice(&bytes[cursor..]);
        out
    };

    if let Some((pos, prefix_len)) = find_earliest_sensitive_prefix(&stage1) {
        let mut out = stage1[..pos + prefix_len].to_vec();
        out.extend_from_slice(b"[REDACTED]");
        return out;
    }
    stage1
}

const FSS_COMMANDS: &[&str] = &[
    "help",
    "version",
    "capabilities",
    "doctor",
    "status",
    "session",
    "orient",
    "explain",
    "follow",
    "query",
    "investigate",
    "plan",
    "commit",
    "wait",
    "cancel",
    "handoff",
    "feedback",
    "migrate",
    "export-evidence",
    "search",
    "memory",
    "site",
    "service",
    "adapter-compat",
    "calibration",
    "negative-evidence",
    "camera",
    "media",
    "infer",
    "event",
    "fuse",
    "graph",
    "hold",
    "privacy",
    "backup",
    "vault",
    "notify",
    "archive",
    "observer",
    "key",
    "import",
    "rotate",
    "revoke",
    "quickstart",
    "open",
    "resume",
    "validate",
    "probe",
    "preview",
    "dispatch",
];

const LAB_COMMANDS: [&str; 6] = ["help", "list", "matrix", "self-test", "run", "replay"];

const COMMON_FLAGS: [&str; 9] = [
    "--help",
    "-h",
    "--version",
    "-V",
    "--json",
    "--scenario",
    "--repeat",
    "--strict",
    "--timeout-ms",
];

/// Checks whether a token is an allowed safe identifier (registered command name, option, scenario).
/// Arbitrary numeric strings are NOT considered safe identifiers (F3).
/// Scenarios are derived from registered lists as the single source of truth (F5).
#[must_use]
pub fn is_safe_to_echo(token: &str) -> bool {
    if FSS_COMMANDS.contains(&token)
        || LAB_COMMANDS.contains(&token)
        || COMMON_FLAGS.contains(&token)
        || VALID_SCENARIOS.contains(&token)
        || VALID_HYDRATION_SCENARIOS.contains(&token)
    {
        return true;
    }

    if let Some(val) = token.strip_prefix("--scenario=") {
        return VALID_HYDRATION_SCENARIOS.contains(&val);
    }

    false
}

/// Redacts sensitive values or arbitrary unrecognized values to an opaque bounded length form.
/// Emits deterministic plain `[redacted]` (or `[REDACTED]` when sensitive prefixes/credentials were
/// stripped) with NO host/path echo, length, or preimage-derived digest (F2).
#[must_use]
pub fn redact_value_or_digest(input: &str) -> String {
    if is_attached_sensitive_short_flag_bytes(input.as_bytes()) {
        return "[REDACTED]".to_owned();
    }
    let sanitized = redact_sensitive_prefixes(input);
    if sanitized != input {
        if (input.starts_with("--") || input.starts_with('-'))
            && let Some((opt_name, _)) = input.split_once('=')
            && !is_attached_sensitive_short_flag_bytes(opt_name.as_bytes())
            && !opt_name.contains("://")
            && sanitized.starts_with(opt_name)
            && sanitized.as_bytes().get(opt_name.len()) == Some(&b'=')
        {
            let redacted_opt = format!("{opt_name}=[REDACTED]");
            return sanitize_and_truncate(&redacted_opt, DEFAULT_BOUND_LEN);
        }
        return "[REDACTED]".to_owned();
    }

    if (input.starts_with("--") || input.starts_with('-'))
        && let Some((opt_name, val)) = input.split_once('=')
        && !is_registered_public_option_with_value(opt_name, val)
    {
        let redacted_opt = format!("{opt_name}=[redacted]");
        return sanitize_and_truncate(&redacted_opt, DEFAULT_BOUND_LEN);
    }

    if is_safe_to_echo(input) {
        return sanitize_and_truncate(input, DEFAULT_BOUND_LEN);
    }

    "[redacted]".to_owned()
}

/// Escapes control characters and truncates strings exceeding `max_len`.
#[must_use]
pub fn sanitize_and_truncate(input: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut truncated = false;

    for (char_count, ch) in input.chars().enumerate() {
        if char_count >= max_len {
            truncated = true;
            break;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }

    if truncated {
        out.push_str("...[truncated]");
    }
    out
}

/// Renders a safe representation of arbitrary raw bytes, formatting non-ASCII as hex escapes.
/// Redacts sensitive prefixes anywhere in the byte slice before formatting.
#[must_use]
pub fn safe_os_repr(bytes: &[u8], max_len: usize) -> String {
    let redacted_bytes = if is_attached_sensitive_short_flag_bytes(bytes) {
        if is_sensitive_short_flag_byte(bytes[1]) {
            let mut out = Vec::with_capacity(2 + b"[REDACTED]".len());
            out.extend_from_slice(&bytes[..2]);
            out.extend_from_slice(b"[REDACTED]");
            out
        } else {
            b"[REDACTED]".to_vec()
        }
    } else {
        let stage = redact_sensitive_bytes(bytes);
        if bytes.starts_with(b"-")
            && let Some(eq_pos) = bytes.iter().position(|&b| b == b'=')
        {
            let opt_name = &bytes[..eq_pos];
            if stage != bytes {
                if !is_attached_sensitive_short_flag_bytes(opt_name)
                    && !contains_bytes(opt_name, b"://")
                    && stage.starts_with(opt_name)
                    && stage.get(eq_pos) == Some(&b'=')
                {
                    let mut out = Vec::with_capacity(eq_pos + 1 + b"[REDACTED]".len());
                    out.extend_from_slice(opt_name);
                    out.extend_from_slice(b"=[REDACTED]");
                    out
                } else {
                    b"[REDACTED]".to_vec()
                }
            } else {
                let val = &bytes[eq_pos + 1..];
                let is_public = core::str::from_utf8(opt_name)
                    .ok()
                    .zip(core::str::from_utf8(val).ok())
                    .is_some_and(|(o, v)| is_registered_public_option_with_value(o, v));
                if is_public {
                    stage
                } else {
                    let mut out = Vec::with_capacity(eq_pos + 1 + b"[redacted]".len());
                    out.extend_from_slice(opt_name);
                    out.extend_from_slice(b"=[redacted]");
                    out
                }
            }
        } else {
            stage
        }
    };
    let bytes = &redacted_bytes[..];

    let mut out = String::new();
    let mut truncated = false;

    for (byte_count, &byte) in bytes.iter().enumerate() {
        if byte_count >= max_len {
            truncated = true;
            break;
        }
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7E => out.push(byte as char),
            b => {
                out.push_str(&format!("\\x{b:02x}"));
            }
        }
    }

    if truncated {
        out.push_str("...[truncated]");
    }
    out
}

/// Renders a safe representation of arbitrary UTF-16 code units (for example Windows `OsString`
/// arguments containing unpaired surrogates), redacting embedded credentials and sensitive
/// options BEFORE applying the `max_len` truncation bound.
#[must_use]
pub fn safe_utf16_repr(wide: &[u16], max_len: usize) -> String {
    use std::fmt::Write as _;

    let mut escaped = String::with_capacity(wide.len());
    for &unit in wide {
        if (0x20..=0x7E).contains(&unit) && unit != b'\\' as u16 && unit != b'"' as u16 {
            escaped.push(unit as u8 as char);
        } else {
            let _ = write!(escaped, "\\u{{{unit:04x}}}");
        }
    }
    redact_argument_bounded(&escaped, max_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_prefixes_are_redacted() {
        assert_eq!(
            redact_argument("--signing-seed-hex=discard"),
            "--signing-seed-hex=[REDACTED]"
        );
        assert!(is_sensitive_standalone_flag("--signing-seed-hex"));
        assert_eq!(
            redact_argument("--password=supersecret"),
            "--password=[REDACTED]"
        );
        assert_eq!(redact_argument("--TOKEN=xyz12345"), "--TOKEN=[REDACTED]");
        assert_eq!(redact_argument("--api-key=mykey"), "--api-key=[REDACTED]");
        assert_eq!(redact_argument("-p=secret"), "-p=[REDACTED]");
        assert_eq!(redact_argument("-k=secret"), "-k=[REDACTED]");
    }

    #[test]
    fn long_inputs_are_bounded() {
        let long_str = "a".repeat(200);
        let redacted = redact_argument(&long_str);
        assert!(redacted.len() < 100);
        assert!(redacted.ends_with("...[truncated]"));
    }

    #[test]
    fn control_characters_are_escaped() {
        assert_eq!(redact_argument("hello\nworld"), "hello\\nworld");
        assert_eq!(redact_argument("tab\there"), "tab\\there");
    }

    #[test]
    fn raw_bytes_representation_is_safe() {
        let bytes = [0xFF, 0xFE, b'a', b'b'];
        assert_eq!(safe_os_repr(&bytes, 10), "\\xff\\xfeab");
    }

    #[test]
    fn raw_bytes_sensitive_prefixes_are_redacted() {
        let bytes = b"--password=supersecret\xff";
        let repr = safe_os_repr(bytes, 64);
        assert!(!repr.contains("supersecret"));
        assert!(repr.contains("[REDACTED]"));
    }

    #[test]
    fn is_safe_to_echo_recognizes_commands_and_not_arbitrary_numerics() {
        assert!(is_safe_to_echo("status"));
        assert!(is_safe_to_echo("session"));
        assert!(is_safe_to_echo("query"));
        assert!(is_safe_to_echo("notify"));
        assert!(!is_safe_to_echo("42"));
        assert!(is_safe_to_echo("--repeat"));
        assert!(!is_safe_to_echo("secret_token"));
    }

    #[test]
    fn redact_value_or_digest_redacts_unknown_tokens_opaquely() {
        let redacted = redact_value_or_digest("my_unknown_secret");
        assert_eq!(redacted, "[redacted]");
        assert_eq!(redact_value_or_digest("status"), "status");
    }

    #[test]
    fn uri_credentials_and_bare_sensitive_keys_are_redacted() {
        let rtsp = redact_argument("rtsp://admin:MyCamP@ss99@192.168.1.50:554/stream");
        assert!(!rtsp.contains("MyCamP@ss99"));
        assert!(!rtsp.contains("admin"));
        assert_eq!(rtsp, "rtsp://[REDACTED]@192.168.1.50:554/stream");

        let rtsp_with_query = redact_argument("rtsp://admin:pass1@10.0.0.5/live?token=tok2");
        assert!(!rtsp_with_query.contains("pass1"));
        assert!(!rtsp_with_query.contains("tok2"));
        assert_eq!(
            rtsp_with_query,
            "rtsp://[REDACTED]@10.0.0.5/live?token=[REDACTED]"
        );

        let smuggled_uri = redact_argument("http://ok://admin:hunter2@192.168.1.50/live");
        assert!(!smuggled_uri.contains("hunter2"));
        assert!(!smuggled_uri.contains("admin"));
        assert_eq!(smuggled_uri, "http://ok://[REDACTED]@192.168.1.50/live");

        let bare_pw = redact_argument("password=hunter2");
        assert!(!bare_pw.contains("hunter2"));
        assert_eq!(bare_pw, "password=[REDACTED]");

        let bare_local_key = redact_argument("local_key=0123456789abcdef");
        assert!(!bare_local_key.contains("0123456789abcdef"));
        assert_eq!(bare_local_key, "local_key=[REDACTED]");

        let basic_auth = redact_argument("Basic dXNlcjpwYXNz");
        assert!(!basic_auth.contains("dXNlcjpwYXNz"));
        assert_eq!(basic_auth, "Basic [REDACTED]");

        let digest_auth = redact_argument("Digest username=\"cam\"");
        assert!(!digest_auth.contains("username"));
        assert_eq!(digest_auth, "Digest [REDACTED]");

        // Path '@' and non-boundary substring like "monkey=business" are not falsely mangled.
        assert_eq!(
            redact_argument("https://example.com/users/@alice"),
            "https://example.com/users/@alice"
        );
        assert_eq!(redact_argument("monkey=business"), "monkey=business");
    }

    #[test]
    fn raw_bytes_uri_credentials_and_bearer_options_are_redacted() {
        let rtsp_bytes = b"rtsp://admin:camPass\xff@192.168.1.50/live";
        let repr = safe_os_repr(rtsp_bytes, 64);
        assert!(!repr.contains("camPass"));
        assert!(!repr.contains("admin"));
        assert_eq!(repr, "rtsp://[REDACTED]@192.168.1.50/live");

        let bearer_bytes = b"--bearer=jwt_secret_payload\x80";
        let bearer_repr = safe_os_repr(bearer_bytes, 64);
        assert!(!bearer_repr.contains("jwt_secret_payload"));
        assert_eq!(bearer_repr, "--bearer=[REDACTED]");

        let authz_bytes = b"--authorization=Basic dXNlcjpwYXNz\x80";
        let authz_repr = safe_os_repr(authz_bytes, 64);
        assert!(!authz_repr.contains("dXNlcjpwYXNz"));
        assert_eq!(authz_repr, "--authorization=[REDACTED]");
    }

    #[test]
    fn utf16_repr_redacts_before_truncating_long_credentials_and_surrogates() {
        // Long RTSP URI (> 32 UTF-16 code units before '@') with unpaired surrogate in password:
        // redaction MUST run before max_len truncation so the password prefix never leaks.
        let mut rtsp_wide: Vec<u16> = "rtsp://admin:VeryLongCamSecretPassword99999999"
            .encode_utf16()
            .collect();
        rtsp_wide.push(0xD800); // unpaired high surrogate
        rtsp_wide.extend("@192.168.1.50:554/live".encode_utf16());
        let rtsp_repr = safe_utf16_repr(&rtsp_wide, 32);
        assert!(!rtsp_repr.contains("VeryLongCamSecret"));
        assert!(!rtsp_repr.contains("admin"));
        assert!(rtsp_repr.starts_with("rtsp://[REDACTED]@"));

        let mut pw_wide: Vec<u16> = "--password=TopSecretValue1234567890"
            .encode_utf16()
            .collect();
        pw_wide.push(0xDC00);
        let pw_repr = safe_utf16_repr(&pw_wide, 32);
        assert!(!pw_repr.contains("TopSecretValue"));
        assert_eq!(pw_repr, "--password=[REDACTED]");

        let malformed = |option: &str| {
            format!("{option}=HiddenValue9999999999")
                .encode_utf16()
                .collect::<Vec<_>>()
        };
        let mut unknown_secret_wide = malformed("--custom-secret");
        unknown_secret_wide.push(0xD801);
        let secret_flag_repr = safe_utf16_repr(&unknown_secret_wide, 32);
        assert!(!secret_flag_repr.contains("HiddenValue"));
        assert_eq!(secret_flag_repr, "--custom-secret=[REDACTED]");

        let mut unknown_flag_wide = malformed("--custom-flag");
        unknown_flag_wide.push(0xD802);
        let flag_repr = safe_utf16_repr(&unknown_flag_wide, 32);
        assert!(!flag_repr.contains("HiddenValue"));
        assert_eq!(flag_repr, "--custom-flag=[redacted]");

        let mut benign_wide: Vec<u16> = "prefix_text_".encode_utf16().collect();
        benign_wide.push(0xD800);
        benign_wide.extend("_012345678901234567890123456789".encode_utf16());
        let benign_repr = safe_utf16_repr(&benign_wide, 32);
        assert!(benign_repr.contains("\\u{d800}"));
        assert!(benign_repr.ends_with("...[truncated]"));
    }

    #[test]
    fn adjacent_uri_credentials_extra_prefixes_and_opaque_value_redaction() {
        // Adjacent `://` embedded after host must redact BOTH credentials.
        let adjacent = redact_argument("rtsp://a:p1@h1://a:p2@h2/live");
        assert!(!adjacent.contains("p1"), "{adjacent}");
        assert!(!adjacent.contains("p2"), "{adjacent}");
        assert_eq!(adjacent, "rtsp://[REDACTED]@h1://[REDACTED]@h2/live");

        let adjacent_bytes = safe_os_repr(b"rtsp://a:p1@h1://a:p2@h2", 64);
        assert!(!adjacent_bytes.contains("p1"), "{adjacent_bytes}");
        assert!(!adjacent_bytes.contains("p2"), "{adjacent_bytes}");
        assert_eq!(adjacent_bytes, "rtsp://[REDACTED]@h1://[REDACTED]@h2");

        // Newly added sensitive option prefixes and bare keys.
        assert_eq!(redact_argument("--pass=s3cr3t"), "--pass=[REDACTED]");
        assert_eq!(redact_argument("--apikey=k12345"), "--apikey=[REDACTED]");
        assert_eq!(redact_argument("auth_token=t1"), "auth_token=[REDACTED]");
        assert_eq!(redact_argument("auth-token=t2"), "auth-token=[REDACTED]");
        assert_eq!(redact_argument("private_key=pk1"), "private_key=[REDACTED]");
        assert_eq!(redact_argument("private-key=pk2"), "private-key=[REDACTED]");
        assert_eq!(redact_argument("signing_key=sk1"), "signing_key=[REDACTED]");
        assert_eq!(redact_argument("signing-key=sk2"), "signing-key=[REDACTED]");

        // `safe_os_repr` redacts unknown `--flag=val` values like `redact_argument_bounded`.
        let unknown_opt = safe_os_repr(b"--custom-flag=HiddenPayload\xff", 64);
        assert!(!unknown_opt.contains("HiddenPayload"), "{unknown_opt}");
        assert_eq!(unknown_opt, "--custom-flag=[redacted]");
        assert_eq!(safe_os_repr(b"--repeat=5", 64), "--repeat=5");

        // `redact_value_or_digest` hides host/path on credentialed URIs and options.
        let opaque_uri =
            redact_value_or_digest("rtsp://admin:hunter2@10.20.30.40:554/private/cam1");
        assert!(!opaque_uri.contains("hunter2"), "{opaque_uri}");
        assert!(!opaque_uri.contains("10.20.30.40"), "{opaque_uri}");
        assert!(!opaque_uri.contains("private"), "{opaque_uri}");
        assert_eq!(opaque_uri, "[REDACTED]");

        let opaque_opt_uri =
            redact_value_or_digest("--url=rtsp://admin:hunter2@10.20.30.40:554/private");
        assert!(!opaque_opt_uri.contains("10.20.30.40"), "{opaque_opt_uri}");
        assert_eq!(opaque_opt_uri, "--url=[REDACTED]");
        assert_eq!(redact_value_or_digest("--token=abc"), "--token=[REDACTED]");
        assert_eq!(
            redact_value_or_digest("--rtsp://u:p@10.0.0.1=val"),
            "[REDACTED]"
        );
    }

    #[test]
    fn observer_commands_are_safe_to_echo_and_attached_short_secret_flags_redact() {
        for safe_cmd in ["observer", "key", "import", "rotate", "revoke"] {
            assert!(is_safe_to_echo(safe_cmd), "expected `{safe_cmd}` safe");
            assert_eq!(redact_value_or_digest(safe_cmd), safe_cmd);
        }
        assert_eq!(
            redact_argument("--api-key=TEST-CANARY-OBSERVER-KEY-0000"),
            "--api-key=[REDACTED]"
        );
        assert_eq!(
            redact_argument("--key=TEST-CANARY-OBSERVER-KEY-0000"),
            "--key=[REDACTED]"
        );
        assert_eq!(
            redact_argument("--token=TEST-CANARY-OBSERVER-KEY-0000"),
            "--token=[REDACTED]"
        );
        for (raw, expected) in [
            ("-kTEST-CANARY-OBSERVER-KEY-0000", "-k[REDACTED]"),
            ("-tTEST-CANARY-OBSERVER-KEY-0000", "-t[REDACTED]"),
            ("-pTEST-CANARY-OBSERVER-KEY-0000", "-p[REDACTED]"),
            ("-sTEST-CANARY-OBSERVER-KEY-0000", "-s[REDACTED]"),
        ] {
            let redacted = redact_argument(raw);
            assert_eq!(redacted, expected);
            assert!(!redacted.contains("TEST-CANARY"));
            assert_eq!(redact_value_or_digest(raw), "[REDACTED]");
        }
        let raw_os = safe_os_repr(b"-kTEST-CANARY-OBSERVER-KEY-0000\xff", 64);
        assert_eq!(raw_os, "-k[REDACTED]");
        assert!(!raw_os.contains("TEST-CANARY"));
    }

    #[test]
    fn pass4_attached_short_flags_precede_embedded_sensitive_prefixes_and_standalone_flags() {
        let arg = redact_argument("-kCANARY_SECRET-key=1");
        assert_eq!(arg, "-k[REDACTED]");
        assert!(!arg.contains("CANARY"));

        let val1 = redact_value_or_digest("-kCANARY_SECRET-key=1");
        assert_eq!(val1, "[REDACTED]");
        assert!(!val1.contains("CANARY"));

        let val2 = redact_value_or_digest("-pCANARY=token=x");
        assert_eq!(val2, "[REDACTED]");
        assert!(!val2.contains("CANARY"));

        let raw_os = safe_os_repr(b"-kCANARY_SECRET-p=1\xff", 64);
        assert_eq!(raw_os, "-k[REDACTED]");
        assert!(!raw_os.contains("CANARY"));

        for (raw, expected) in [
            ("-p=secret", "-p=[REDACTED]"),
            ("-k=secret", "-k=[REDACTED]"),
            ("-s=secret", "-s=[REDACTED]"),
            ("-t=secret", "-t=[REDACTED]"),
        ] {
            assert_eq!(redact_argument(raw), expected);
            assert_eq!(redact_value_or_digest(raw), expected);
            assert_eq!(safe_os_repr(raw.as_bytes(), 64), expected);
        }

        for benign in ["-1", "-2", "-h", "-V"] {
            assert_eq!(redact_argument(benign), benign);
            assert_eq!(safe_os_repr(benign.as_bytes(), 64), benign);
        }

        assert!(is_sensitive_standalone_flag("--apikey"));
        assert!(is_sensitive_standalone_flag("--APIKEY"));
        assert!(is_sensitive_standalone_flag("--pass"));
        assert!(is_sensitive_standalone_flag("--PASS"));
    }

    #[test]
    fn pass5_flag_with_embedded_sensitive_key_hides_value_prefix() {
        for (raw, expected) in [
            (
                "--custom-flag=CANARY_SECRET-key=1",
                "--custom-flag=[REDACTED]",
            ),
            (
                "--custom-flag=CANARY_SECRET&token=1",
                "--custom-flag=[REDACTED]",
            ),
            ("-a=CANARY_SECRET-key=1", "-a=[REDACTED]"),
            ("--rtsp://u:CANARY_SECRET@host=val", "[REDACTED]"),
        ] {
            let redacted = redact_argument(raw);
            assert_eq!(redacted, expected, "redact_argument({raw})");
            assert!(!redacted.contains("CANARY_SECRET"), "{redacted}");
        }

        let raw_os = safe_os_repr(b"--custom-flag=CANARY_SECRET-key=1\xff", 64);
        assert_eq!(raw_os, "--custom-flag=[REDACTED]");
        assert!(!raw_os.contains("CANARY_SECRET"), "{raw_os}");

        let raw_os_uri_opt = safe_os_repr(b"--rtsp://u:CANARY_SECRET@host=val\xff", 64);
        assert_eq!(raw_os_uri_opt, "[REDACTED]");
        assert!(
            !raw_os_uri_opt.contains("CANARY_SECRET"),
            "{raw_os_uri_opt}"
        );

        let raw_os_short = safe_os_repr(b"-a=CANARY_SECRET&token=1\xff", 64);
        assert_eq!(raw_os_short, "-a=[REDACTED]");
        assert!(!raw_os_short.contains("CANARY_SECRET"), "{raw_os_short}");
    }

    #[test]
    fn pass6_uri_equals_inside_userinfo_never_leaks_and_respects_max_len() {
        let uri_with_eq = "--rtsp://u:CANARY_SECRET=pad@host/stream";
        let arg = redact_argument(uri_with_eq);
        assert_eq!(arg, "[REDACTED]");
        assert!(!arg.contains("CANARY_SECRET"), "{arg}");

        let val = redact_value_or_digest(uri_with_eq);
        assert_eq!(val, "[REDACTED]");
        assert!(!val.contains("CANARY_SECRET"), "{val}");

        let raw_os = safe_os_repr(b"--rtsp://u:CANARY_SECRET=pad@host/stream\xff", 64);
        assert_eq!(raw_os, "[REDACTED]");
        assert!(!raw_os.contains("CANARY_SECRET"), "{raw_os}");

        // Single-dash variant and embedded bearer prefix before `=`.
        for raw in [
            "-https://user:CANARY_SECRET=v2@example.invalid/live",
            "--bearer CANARY_SECRET=1",
        ] {
            let r_arg = redact_argument(raw);
            assert_eq!(r_arg, "[REDACTED]", "redact_argument({raw})");
            assert!(!r_arg.contains("CANARY_SECRET"), "{r_arg}");
            let r_val = redact_value_or_digest(raw);
            assert_eq!(r_val, "[REDACTED]", "redact_value_or_digest({raw})");
            assert!(!r_val.contains("CANARY_SECRET"), "{r_val}");
            let r_os = safe_os_repr(raw.as_bytes(), 64);
            assert_eq!(r_os, "[REDACTED]", "safe_os_repr({raw})");
            assert!(!r_os.contains("CANARY_SECRET"), "{r_os}");
        }

        // `[REDACTED]` fallback honors `max_len` via `sanitize_and_truncate`.
        let tight = redact_argument_bounded(uri_with_eq, 5);
        assert_eq!(tight, "[REDA...[truncated]");
        assert!(!tight.contains("CANARY_SECRET"), "{tight}");
    }

    #[test]
    fn pass8_bundled_short_secret_flags_redacted_across_all_helpers() {
        for raw in [
            "-vkCANARY_SECRET",
            "-vkCANARY=1",
            "-vKCANARY_SECRET",
            "-xpCANARY_SECRET",
            "-xSCANARY_SECRET",
            "-vtCANARY=pad",
        ] {
            assert_eq!(redact_argument(raw), "[REDACTED]", "redact_argument({raw})");
            assert_eq!(
                redact_value_or_digest(raw),
                "[REDACTED]",
                "redact_value_or_digest({raw})"
            );
            assert_eq!(
                safe_os_repr(raw.as_bytes(), 64),
                "[REDACTED]",
                "safe_os_repr({raw})"
            );
            let wide: Vec<u16> = raw.encode_utf16().collect();
            assert_eq!(
                safe_utf16_repr(&wide, 64),
                "[REDACTED]",
                "safe_utf16_repr({raw})"
            );
        }
        assert_eq!(
            redact_argument_bounded("-vkCANARY_SECRET", 5),
            "[REDA...[truncated]"
        );
        assert_eq!(redact_argument("-kCANARY_SECRET"), "-k[REDACTED]");
        assert_eq!(redact_argument("-KCANARY_SECRET"), "-K[REDACTED]");
        assert_eq!(redact_argument("-p=secret"), "-p=[REDACTED]");
        assert_eq!(redact_argument("-vv"), "-vv");
        assert_eq!(safe_os_repr(b"-vv", 64), "-vv");
    }
}
