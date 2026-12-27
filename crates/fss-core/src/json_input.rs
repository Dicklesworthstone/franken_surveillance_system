#![forbid(unsafe_code)]
//! Bounded, strict JSON parsing for control, integration, and report input. This pure input
//! boundary performs no I/O and defines no durable format: values are decoded into typed
//! requests and the original bytes are never retained as authority.
//!
//! Strictness: duplicate object keys, trailing bytes, non-UTF-8 input, unpaired surrogates, and
//! inputs past the depth, node, string, or byte bounds are refused. Numbers are kept as their
//! exact decimal text so integer fields keep full precision.

use std::collections::BTreeMap;

/// Largest accepted intent document.
pub const MAX_INPUT_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_NUMBER_BYTES: usize = 64;
const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 65_536;
const MAX_RETAINED_REPORT_BYTES: usize = 2 * 1024 * 1024;
const MAX_RETAINED_REPORT_NODES: usize = 262_144;
/// Complete local archive export reports have a separate 4 MiB input envelope.
pub const MAX_ARCHIVE_EXPORT_REPORT_BYTES: usize = 4 * 1024 * 1024;
const MAX_ARCHIVE_EXPORT_REPORT_NODES: usize = 524_288;
const MAX_STRING_BYTES: usize = 64 * 1024;
const MAX_RECONSTRUCTION_ATLAS_REPORT_BYTES: usize = 32 * 1024 * 1024;
const MAX_RECONSTRUCTION_ATLAS_REPORT_NODES: usize = 2_097_152;
/// Largest native result embedded as text in one MCP tool response.
pub const MAX_MCP_TOOL_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_AGENT_RESPONSE_NODES: usize = 524_288;
// JSON escaping can expand a byte to six bytes, including within a 128-byte
// string ID. Reserve 1 KiB for that ID and the result wrapper.
const MAX_MCP_REPLY_BYTES: usize = 6 * MAX_MCP_TOOL_OUTPUT_BYTES + 1024;

/// One decoded JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` / `false`.
    Bool(bool),
    /// A number, as its exact source text.
    Number(String),
    /// A string.
    Text(String),
    /// An array.
    Array(Vec<Value>),
    /// An object with unique keys.
    Object(BTreeMap<String, Value>),
}

/// Why an intent document was refused (a position and a reason, never the document bytes).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsonError {
    /// Byte offset of the failure.
    pub at: usize,
    /// What was wrong.
    pub reason: &'static str,
}

impl std::fmt::Display for JsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} at byte {}", self.reason, self.at)
    }
}

impl std::error::Error for JsonError {}

impl Value {
    /// The object's fields, if this is an object.
    #[must_use]
    pub const fn object(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Object(fields) => Some(fields),
            _ => None,
        }
    }

    /// The array's items, if this is an array.
    #[must_use]
    pub fn array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// The string, if this is a string.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The boolean, if this is a boolean.
    #[must_use]
    pub const fn boolean(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// An exact signed integer from a JSON integer or a canonical decimal string.
    #[must_use]
    pub fn integer(&self) -> Option<i128> {
        let text = match self {
            Self::Number(text) | Self::Text(text) => text.as_str(),
            _ => return None,
        };
        let digits = text.strip_prefix('-').unwrap_or(text);
        if digits.is_empty()
            || !digits.bytes().all(|byte| byte.is_ascii_digit())
            || (digits.len() > 1 && digits.starts_with('0'))
        {
            return None;
        }
        text.parse().ok()
    }
}

/// Decodes one complete JSON document.
pub fn parse(text: &str) -> Result<Value, JsonError> {
    parse_bounded(
        text,
        MAX_INPUT_BYTES,
        MAX_NODES,
        MAX_STRING_BYTES,
        "document exceeds the input bound",
    )
}

/// Parses a migration receipt under the caller's file-size bound. Its only variable-length
/// collection contains digest strings with at least 64 hexadecimal digits each.
pub fn parse_migration_receipt(text: &str, max_bytes: usize) -> Result<Value, JsonError> {
    parse_bounded(
        text,
        max_bytes,
        64 + text.len() / 64,
        MAX_STRING_BYTES,
        "document exceeds the migration receipt bound",
    )
}

/// Decodes one MCP reply with a bounded native tool result embedded as a JSON string.
///
/// Only the reply profile admits strings up to the tool-output ceiling. Use `parse`
/// for ordinary intents and decode the inner text under its own document contract.
pub fn parse_mcp_reply(text: &str) -> Result<Value, JsonError> {
    parse_bounded(
        text,
        MAX_MCP_REPLY_BYTES,
        MAX_NODES,
        MAX_MCP_TOOL_OUTPUT_BYTES,
        "document exceeds the MCP reply bound",
    )
}

/// Decode one native agent response, after removing its transport framing.
///
/// A replay of a priced compact answer may fill the complete 4 MiB tool result.
/// Retain the ordinary 64 KiB string, depth and numeric limits on the inner
/// document and allow at most 524,288 nodes. Use [`parse`] for request inputs.
pub fn parse_agent_response(text: &str) -> Result<Value, JsonError> {
    parse_bounded(
        text,
        MAX_MCP_TOOL_OUTPUT_BYTES,
        MAX_AGENT_RESPONSE_NODES,
        MAX_STRING_BYTES,
        "document exceeds the agent response bound",
    )
}

/// Checks a complete retained-supervisor output before durable publication and redelivery.
///
/// Retained output has its own finite 2 MiB / 262,144-node envelope. Ordinary intent parsing
/// retains its original smaller limits. Duplicate keys, depth, strings and trailing bytes remain
/// subject to the same strict parser, and this function does not grant source or effect authority.
pub fn parse_retained_supervisor_report(text: &str) -> Result<Value, JsonError> {
    parse_bounded(
        text,
        MAX_RETAINED_REPORT_BYTES,
        MAX_RETAINED_REPORT_NODES,
        MAX_STRING_BYTES,
        "document exceeds the retained report bound",
    )
}

/// Parse an existing local archive export report without widening ordinary intents.
///
/// The exporter permits 4 MiB reports containing complete per-window file descriptors.
/// This report-only profile admits that same byte bound and at most 524,288 value nodes;
/// duplicate-key, depth, numeric, string and Unicode checks are unchanged. Parsing grants
/// neither source/disclosure authority nor proof that the named files are available.
pub fn parse_archive_export_report(text: &str) -> Result<Value, JsonError> {
    parse_bounded(
        text,
        MAX_ARCHIVE_EXPORT_REPORT_BYTES,
        MAX_ARCHIVE_EXPORT_REPORT_NODES,
        MAX_STRING_BYTES,
        "document exceeds the archive export report bound",
    )
}

/// Inspect a complete reconstructed-atlas report or its exact provenance manifest.
///
/// Reports embed the entire source/geometry manifest as one UTF-8 JSON string. This
/// report-only profile admits 32 MiB total, strings up to that same bound, and at most
/// 2,097,152 value nodes. Depth, duplicate-key, numeric and Unicode checks are unchanged.
/// Ordinary intents and retained supervisor reports retain their smaller limits.
/// Parsing authenticates neither the report nor its archive or source references.
pub fn parse_reconstruction_atlas_report(text: &str) -> Result<Value, JsonError> {
    parse_bounded(
        text,
        MAX_RECONSTRUCTION_ATLAS_REPORT_BYTES,
        MAX_RECONSTRUCTION_ATLAS_REPORT_NODES,
        MAX_RECONSTRUCTION_ATLAS_REPORT_BYTES,
        "document exceeds the reconstructed atlas report bound",
    )
}

fn parse_bounded(
    text: &str,
    maximum_bytes: usize,
    maximum_nodes: usize,
    maximum_string_bytes: usize,
    oversize_reason: &'static str,
) -> Result<Value, JsonError> {
    if text.len() > maximum_bytes {
        return Err(JsonError {
            at: maximum_bytes,
            reason: oversize_reason,
        });
    }
    let mut parser = Parser {
        bytes: text.as_bytes(),
        text,
        at: 0,
        nodes: 0,
        maximum_nodes,
        maximum_string_bytes,
    };
    let value = parser.value(0)?;
    parser.whitespace();
    if parser.at != parser.bytes.len() {
        return parser.fail("trailing bytes after the document");
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    text: &'a str,
    at: usize,
    nodes: usize,
    maximum_nodes: usize,
    maximum_string_bytes: usize,
}

impl Parser<'_> {
    fn fail<T>(&self, reason: &'static str) -> Result<T, JsonError> {
        Err(JsonError {
            at: self.at,
            reason,
        })
    }

    fn whitespace(&mut self) {
        while self
            .bytes
            .get(self.at)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        {
            self.at += 1;
        }
    }

    fn literal(&mut self, word: &str, value: Value) -> Result<Value, JsonError> {
        if self.text[self.at..].starts_with(word) {
            self.at += word.len();
            Ok(value)
        } else {
            self.fail("invalid literal")
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return self.fail("document nests too deeply");
        }
        self.nodes += 1;
        if self.nodes > self.maximum_nodes {
            return self.fail("document has too many values");
        }
        self.whitespace();
        match self.bytes.get(self.at) {
            None => self.fail("unexpected end of document"),
            Some(b'n') => self.literal("null", Value::Null),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'"') => self.string().map(Value::Text),
            Some(b'[') => self.array(depth),
            Some(b'{') => self.object(depth),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => self.fail("unexpected character"),
        }
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        let start = self.at;
        if self.bytes.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        let digits = |parser: &mut Self| {
            let begin = parser.at;
            while parser.bytes.get(parser.at).is_some_and(u8::is_ascii_digit) {
                parser.at += 1;
            }
            parser.at - begin
        };
        let integer_start = self.at;
        let integer = digits(self);
        if integer == 0 || (integer > 1 && self.bytes[integer_start] == b'0') {
            return self.fail("invalid number");
        }
        if self.bytes.get(self.at) == Some(&b'.') {
            self.at += 1;
            if digits(self) == 0 {
                return self.fail("invalid number fraction");
            }
        }
        if matches!(self.bytes.get(self.at), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.bytes.get(self.at), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if digits(self) == 0 {
                return self.fail("invalid number exponent");
            }
        }
        if self.at - start > MAX_NUMBER_BYTES {
            return self.fail("number is too long");
        }
        Ok(Value::Number(self.text[start..self.at].to_owned()))
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let Some(bytes) = self.bytes.get(self.at..self.at + 4) else {
            return self.fail("truncated unicode escape");
        };
        if !bytes.iter().all(u8::is_ascii_hexdigit) {
            return self.fail("invalid unicode escape");
        }
        let chunk = &self.text[self.at..self.at + 4];
        let value =
            u32::from_str_radix(chunk, 16).or_else(|_| self.fail("invalid unicode escape"))?;
        self.at += 4;
        Ok(value)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let Some(&byte) = self.bytes.get(self.at) else {
                return self.fail("unterminated string");
            };
            match byte {
                b'"' => {
                    self.at += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.at += 1;
                    let Some(&escape) = self.bytes.get(self.at) else {
                        return self.fail("unterminated escape");
                    };
                    self.at += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let scalar = if (0xD800..0xDC00).contains(&first) {
                                if self.text.get(self.at..self.at + 2) != Some("\\u") {
                                    return self.fail("unpaired surrogate");
                                }
                                self.at += 2;
                                let second = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&second) {
                                    return self.fail("unpaired surrogate");
                                }
                                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&first) {
                                return self.fail("unpaired surrogate");
                            } else {
                                first
                            };
                            let Some(character) = char::from_u32(scalar) else {
                                return self.fail("invalid unicode scalar");
                            };
                            out.push(character);
                        }
                        _ => return self.fail("invalid escape"),
                    }
                }
                0x00..=0x1f => return self.fail("control character in string"),
                _ => {
                    let Some(character) = self.text[self.at..].chars().next() else {
                        return self.fail("unterminated string");
                    };
                    out.push(character);
                    self.at += character.len_utf8();
                }
            }
            if out.len() > self.maximum_string_bytes {
                return self.fail("string exceeds its bound");
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.at += 1;
        let mut items = Vec::new();
        self.whitespace();
        if self.bytes.get(self.at) == Some(&b']') {
            self.at += 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.whitespace();
            match self.bytes.get(self.at) {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Value::Array(items));
                }
                _ => return self.fail("expected `,` or `]`"),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.at += 1;
        let mut fields = BTreeMap::new();
        self.whitespace();
        if self.bytes.get(self.at) == Some(&b'}') {
            self.at += 1;
            return Ok(Value::Object(fields));
        }
        loop {
            self.whitespace();
            if self.bytes.get(self.at) != Some(&b'"') {
                return self.fail("expected an object key");
            }
            let key = self.string()?;
            self.whitespace();
            if self.bytes.get(self.at) != Some(&b':') {
                return self.fail("expected `:`");
            }
            self.at += 1;
            let value = self.value(depth + 1)?;
            if fields.insert(key, value).is_some() {
                return self.fail("duplicate object key");
            }
            self.whitespace();
            match self.bytes.get(self.at) {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(Value::Object(fields));
                }
                _ => return self.fail("expected `,` or `}`"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_nested_documents_exactly() -> Result<(), JsonError> {
        let value = parse(r#" {"a": [1, -20, "xé😀", true, null], "b": {"c": 0.5e3}} "#)?;
        let fields = value.object().ok_or(JsonError {
            at: 0,
            reason: "not object",
        })?;
        let items = fields["a"].array().ok_or(JsonError {
            at: 0,
            reason: "not array",
        })?;
        assert_eq!(items[0].integer(), Some(1));
        assert_eq!(items[1].integer(), Some(-20));
        assert_eq!(items[2].text(), Some("x\u{e9}\u{1f600}"));
        assert_eq!(items[3].boolean(), Some(true));
        assert_eq!(items[4], Value::Null);
        assert_eq!(fields["b"].object().map(|b| b["c"].integer()), Some(None));
        Ok(())
    }

    #[test]
    fn refuses_malformed_and_ambiguous_documents() {
        for bad in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":1} x"#,
            r#"[01]"#,
            r#""\ud800""#,
            r#""\u+041""#,
            r#""\u-001""#,
            "\"\\u00é\"",
            "\"a\u{1}\"",
            r#"{"a" 1}"#,
            "[1,]",
            "",
        ] {
            assert!(parse(bad).is_err(), "{bad:?} must be refused");
        }
        let deep = "[".repeat(40) + &"]".repeat(40);
        assert!(parse(&deep).is_err());
    }

    #[test]
    fn integers_keep_full_precision_and_reject_non_canonical_text() {
        let big = Value::Text("-170141183460469231731687303715884105728".to_owned());
        assert_eq!(big.integer(), Some(i128::MIN));
        assert_eq!(Value::Text("007".to_owned()).integer(), None);
        assert_eq!(Value::Number("1.5".to_owned()).integer(), None);
        assert_eq!(Value::Text("".to_owned()).integer(), None);
    }

    #[test]
    fn mcp_reply_accepts_embedded_output_under_a_separate_bound() -> Result<(), JsonError> {
        let native = "x".repeat(MAX_STRING_BYTES + 1);
        let reply = format!(r#"{{"content":[{{"type":"text","text":"{native}"}}]}}"#);
        assert!(parse(&reply).is_err());
        let expected = Value::Text(native);
        let parsed = parse_mcp_reply(&reply)?;
        assert_eq!(
            parsed
                .object()
                .and_then(|reply| reply.get("content"))
                .and_then(Value::array)
                .and_then(|content| content.first())
                .and_then(Value::object)
                .and_then(|item| item.get("text")),
            Some(&expected),
        );
        let oversized = format!(r#""{}""#, "x".repeat(MAX_MCP_TOOL_OUTPUT_BYTES + 1));
        assert!(parse_mcp_reply(&oversized).is_err());
        assert!(parse_mcp_reply(r#"{"id":1,"id":2}"#).is_err());
        Ok(())
    }

    #[test]
    fn agent_response_limits_are_separate_from_request_and_mcp_wrapper_limits()
    -> Result<(), JsonError> {
        let document = format!("{}null", " ".repeat(MAX_MCP_TOOL_OUTPUT_BYTES - 4));
        assert!(parse(&document).is_err());
        assert_eq!(parse_agent_response(&document)?, Value::Null);
        assert!(parse_agent_response(&format!("{document} ")).is_err());
        let text = format!("\"{}\"", "x".repeat(MAX_STRING_BYTES + 1));
        assert!(parse_mcp_reply(&text).is_ok());
        assert!(parse_agent_response(&text).is_err());
        let entries = "0,".repeat(MAX_AGENT_RESPONSE_NODES - 2);
        assert!(parse(&format!("[{entries}0]")).is_err());
        assert!(parse_agent_response(&format!("[{entries}0]")).is_ok());
        assert!(parse_agent_response(&format!("[{entries}0,0]")).is_err());
        assert!(parse_agent_response(r#"{"a":1,"a":2}"#).is_err());
        assert!(
            parse_agent_response(&format!(
                "{}0{}",
                "[".repeat(MAX_DEPTH + 1),
                "]".repeat(MAX_DEPTH + 1)
            ))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn retained_report_bounds_do_not_expand_intent_admission() -> Result<(), JsonError> {
        let item = format!("\"{}\"", "a".repeat(32 * 1024));
        let large = format!("[{}]", vec![item; 40].join(","));
        assert!(large.len() > MAX_INPUT_BYTES);
        assert!(parse(&large).is_err());
        assert_eq!(
            parse_retained_supervisor_report(&large)?
                .array()
                .map(<[Value]>::len),
            Some(40),
        );

        let many = format!("[{}]", vec!["0"; MAX_NODES + 1].join(","));
        assert!(many.len() < MAX_INPUT_BYTES);
        assert!(parse(&many).is_err());
        assert_eq!(
            parse_retained_supervisor_report(&many)?
                .array()
                .map(<[Value]>::len),
            Some(MAX_NODES + 1),
        );
        Ok(())
    }

    #[test]
    fn retained_reports_still_refuse_ambiguity_and_complete_capacity_overflow() {
        for bad in [r#"{"a":1,"a":2}"#, r#"{"a":1} trailing"#] {
            assert!(parse_retained_supervisor_report(bad).is_err());
        }
        let oversized = " ".repeat(MAX_RETAINED_REPORT_BYTES + 1);
        assert!(parse_retained_supervisor_report(&oversized).is_err());
        let too_many = format!("[{}]", vec!["0"; MAX_RETAINED_REPORT_NODES].join(","));
        assert!(parse_retained_supervisor_report(&too_many).is_err());
    }

    #[test]
    fn archive_export_profile_admits_full_reports_without_widening_intents() -> Result<(), JsonError>
    {
        let item = format!("\"{}\"", "a".repeat(32 * 1024));
        let report = format!("[{}]", vec![item; 100].join(","));
        assert!(report.len() > MAX_RETAINED_REPORT_BYTES);
        assert!(parse(&report).is_err());
        assert!(parse_retained_supervisor_report(&report).is_err());
        assert_eq!(
            parse_archive_export_report(&report)?
                .array()
                .map(<[Value]>::len),
            Some(100)
        );
        Ok(())
    }

    #[test]
    fn archive_export_profile_refuses_ambiguity_and_capacity_overflow() {
        for bad in [r#"{"a":1,"a":2}"#, r#"{"a":1} trailing"#, r#""\ud800""#] {
            assert!(parse_archive_export_report(bad).is_err());
        }
        let too_large = " ".repeat(MAX_ARCHIVE_EXPORT_REPORT_BYTES + 1);
        assert!(parse_archive_export_report(&too_large).is_err());
        let too_many = format!("[{}]", vec!["0"; MAX_ARCHIVE_EXPORT_REPORT_NODES].join(","));
        assert!(parse_archive_export_report(&too_many).is_err());
    }

    #[test]
    fn atlas_report_preserves_the_exact_large_embedded_provenance_string() -> Result<(), JsonError>
    {
        let manifest = format!(
            r#"{{"original":"UTF-8 café 😀; quoted \"source\"\nline","geometry":"{}"}}"#,
            "x".repeat(MAX_STRING_BYTES + 1),
        );
        let escaped = manifest.replace('\\', "\\\\").replace('"', "\\\"");
        let report = format!(r#"{{"provenance_manifest_utf8":"{escaped}"}}"#);
        let parsed = parse_reconstruction_atlas_report(&report)?;
        let exact = parsed
            .object()
            .and_then(|fields| fields.get("provenance_manifest_utf8"))
            .and_then(Value::text);
        assert_eq!(exact, Some(manifest.as_str()));
        assert!(
            parse_reconstruction_atlas_report(&manifest)?
                .object()
                .is_some()
        );
        assert!(parse(&report).is_err());
        assert!(parse_retained_supervisor_report(&report).is_err());
        Ok(())
    }

    #[test]
    fn atlas_report_node_allowance_does_not_expand_existing_reader_profiles()
    -> Result<(), JsonError> {
        let many = format!("[{}]", vec!["0"; MAX_RETAINED_REPORT_NODES].join(","));
        assert!(parse(&many).is_err());
        assert!(parse_retained_supervisor_report(&many).is_err());
        assert_eq!(
            parse_reconstruction_atlas_report(&many)?
                .array()
                .map(<[Value]>::len),
            Some(MAX_RETAINED_REPORT_NODES),
        );
        Ok(())
    }

    #[test]
    fn atlas_reports_keep_hard_capacity_depth_and_strict_json_refusals() {
        for bad in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":1} trailing"#,
            r#""\ud800""#,
            "[01]",
        ] {
            assert!(parse_reconstruction_atlas_report(bad).is_err());
        }
        let deep = "[".repeat(MAX_DEPTH + 2) + &"]".repeat(MAX_DEPTH + 2);
        assert!(parse_reconstruction_atlas_report(&deep).is_err());
        let too_large = " ".repeat(MAX_RECONSTRUCTION_ATLAS_REPORT_BYTES + 1);
        assert!(parse_reconstruction_atlas_report(&too_large).is_err());
        // Exercise the exact report node bound without a large string payload.
        let too_many = format!(
            "[{}]",
            vec!["0"; MAX_RECONSTRUCTION_ATLAS_REPORT_NODES].join(",")
        );
        assert!(parse_reconstruction_atlas_report(&too_many).is_err());
    }
}
