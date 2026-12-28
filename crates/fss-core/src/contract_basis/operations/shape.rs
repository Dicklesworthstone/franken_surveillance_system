#![forbid(unsafe_code)]
//! Read the named definition in the embedded operational schema. This reader has
//! no input schema, network resolver, global cache, or mutable registry. Its three
//! dependencies are the same bytes shipped to offline readers. Unused documents
//! cost no parse and repeated rows reuse the request's copy.

use super::Object;
use crate::json_input::{self, Value};
use std::cell::{Cell, OnceCell};

pub(super) const PAYLOAD: &str =
    include_str!("../../../../../schemas/agent_operational_payload.v1.json");
pub(super) const REQUEST: &str =
    include_str!("../../../../../schemas/agent_operational_request.v1.json");
pub(super) const ANCHOR: &str = include_str!("../../../../../schemas/evidence_anchor.v1.json");
pub(super) const CONTROL: &str =
    include_str!("../../../../../schemas/daemon_control_outcome.v1.json");
pub(super) const WITNESS: &str =
    include_str!("../../../../../schemas/graph_algorithm_witness.v1.json");

struct Documents {
    anchor: OnceCell<Option<Value>>,
    control: OnceCell<Option<Value>>,
    witness: OnceCell<Option<Value>>,
    remaining: Cell<usize>,
}

fn definition<'a>(doc: &'a Value, name: &str) -> Option<&'a Value> {
    doc.object()?.get("$defs")?.object()?.get(name)
}

pub(super) fn valid(schema: &str, data: &Value) -> bool {
    valid_in(PAYLOAD, super::OperationalReply::SCHEMA, schema, data)
}

pub(super) fn valid_request(operation: &str, data: &Value) -> bool {
    valid_in(REQUEST, super::REQUEST_SCHEMA, operation, data)
}

pub(in crate::contract_basis) fn valid_in(
    source: &str,
    identity: &str,
    schema: &str,
    data: &Value,
) -> bool {
    let Ok(doc) = json_input::parse(source) else {
        return false;
    };
    let Some(file) = identity.strip_prefix("fss.") else {
        return false;
    };
    let expected = format!("https://franken-surveillance-system.invalid/schemas/{file}.json");
    if doc.object().and_then(|obj| super::text(obj, "$id")) != Some(&expected) {
        return false;
    }
    let Some(child) = definition(&doc, schema) else {
        return false;
    };
    let docs = Documents {
        anchor: OnceCell::new(),
        control: OnceCell::new(),
        witness: OnceCell::new(),
        remaining: Cell::new(1_048_576),
    };
    docs.accepts(&doc, child, data, 32) == Some(true)
}

impl Documents {
    fn linked(&self, name: &str) -> Option<&Value> {
        let (cache, source) = match name {
            "evidence_anchor.v1.json" => (&self.anchor, ANCHOR),
            "daemon_control_outcome.v1.json" => (&self.control, CONTROL),
            "graph_algorithm_witness.v1.json" => (&self.witness, WITNESS),
            _ => return None,
        };
        cache
            .get_or_init(|| json_input::parse(source).ok())
            .as_ref()
    }

    // None means an unsupported contract or an exhausted bound. In particular
    // neither "not" nor an alternate branch can convert that into acceptance.
    fn accepts(&self, doc: &Value, rule: &Value, data: &Value, depth: usize) -> Option<bool> {
        let depth = depth.checked_sub(1)?;
        self.remaining.set(self.remaining.get().checked_sub(1)?);
        let fields = rule.object()?;
        let check = |rule: &Value| self.accepts(doc, rule, data, depth);
        for (key, param) in fields {
            let ok = match key.as_str() {
                "$id" | "$schema" | "$defs" | "title" | "description" | "then" | "else" => true,
                "$ref" => {
                    let link = param.text()?;
                    if let Some(name) = link.strip_prefix("#/$defs/") {
                        check(definition(doc, name)?)?
                    } else {
                        let linked = self.linked(link)?;
                        self.accepts(linked, linked, data, depth)?
                    }
                }
                "const" => data == param,
                "enum" => param.array()?.contains(data),
                "not" => !check(param)?,
                "allOf" | "anyOf" | "oneOf" => {
                    let mut count = 0;
                    let choices = param.array()?;
                    for child in choices {
                        count += usize::from(check(child)?);
                    }
                    match key.as_str() {
                        "allOf" => count == choices.len(),
                        "anyOf" => count > 0,
                        _ => count == 1,
                    }
                }
                "if" => {
                    let branch = if check(param)? { "then" } else { "else" };
                    match fields.get(branch) {
                        Some(child) => check(child)?,
                        None => true,
                    }
                }
                "type" => match param {
                    Value::Text(kind) => has_type(kind, data)?,
                    _ => {
                        let mut matched = false;
                        for item in param.array()? {
                            matched |= has_type(item.text()?, data)?;
                        }
                        matched
                    }
                },
                "maxProperties" | "additionalProperties" | "properties" | "required" => {
                    let Some(object) = data.object() else {
                        continue;
                    };
                    self.check_object(doc, fields, key, param, object, depth)?
                }
                "items" | "prefixItems" | "minItems" | "maxItems" => {
                    let Some(items) = data.array() else { continue };
                    match key.as_str() {
                        "minItems" => items.len() >= limit(param)?,
                        "maxItems" => items.len() <= limit(param)?,
                        "prefixItems" => {
                            for (child, item) in param.array()?.iter().zip(items) {
                                if !self.accepts(doc, child, item, depth)? {
                                    return Some(false);
                                }
                            }
                            true
                        }
                        _ => {
                            let start = fields
                                .get("prefixItems")
                                .and_then(Value::array)
                                .map_or(0, <[Value]>::len);
                            for item in items.iter().skip(start) {
                                if !self.accepts(doc, param, item, depth)? {
                                    return Some(false);
                                }
                            }
                            true
                        }
                    }
                }
                "minLength" | "maxLength" | "pattern" => {
                    let Some(value) = data.text() else { continue };
                    match key.as_str() {
                        "minLength" => value.chars().count() >= limit(param)?,
                        "maxLength" => value.chars().count() <= limit(param)?,
                        _ => pattern(param.text()?, value)?,
                    }
                }
                "minimum" | "maximum" => {
                    if !matches!(data, Value::Number(_)) {
                        continue;
                    }
                    let Some(n) = data.integer() else {
                        return Some(false);
                    };
                    if key == "minimum" {
                        n >= param.integer()?
                    } else {
                        n <= param.integer()?
                    }
                }
                _ => return None,
            };
            if !ok {
                return Some(false);
            }
        }
        Some(true)
    }

    fn check_object(
        &self,
        doc: &Value,
        fields: &Object,
        key: &str,
        param: &Value,
        object: &Object,
        depth: usize,
    ) -> Option<bool> {
        match key {
            "maxProperties" => Some(object.len() <= limit(param)?),
            "required" => {
                for field in param.array()? {
                    if !object.contains_key(field.text()?) {
                        return Some(false);
                    }
                }
                Some(true)
            }
            "properties" => {
                for (name, child) in param.object()? {
                    if let Some(value) = object.get(name)
                        && !self.accepts(doc, child, value, depth)?
                    {
                        return Some(false);
                    }
                }
                Some(true)
            }
            "additionalProperties" => {
                let allowed = fields.get("properties").and_then(Value::object);
                for (name, value) in object {
                    if allowed.is_some_and(|keys| keys.contains_key(name)) {
                        continue;
                    }
                    let ok = match param.boolean() {
                        Some(b) => b,
                        None => self.accepts(doc, param, value, depth)?,
                    };
                    if !ok {
                        return Some(false);
                    }
                }
                Some(true)
            }
            _ => None,
        }
    }
}

fn has_type(kind: &str, value: &Value) -> Option<bool> {
    Some(match kind {
        "object" => value.object().is_some(),
        "array" => value.array().is_some(),
        // Value::integer also converts decimal strings. For oneOf and
        // integer-only rows the JSON token itself must be numeric.
        "integer" => matches!(value, Value::Number(_)) && value.integer().is_some(),
        "number" => matches!(value, Value::Number(_)),
        "boolean" => value.boolean().is_some(),
        "string" => value.text().is_some(),
        "null" => matches!(value, Value::Null),
        _ => return None,
    })
}
fn limit(value: &Value) -> Option<usize> {
    usize::try_from(value.integer()?).ok()
}

// Only the fixed patterns in the five pinned documents are executable.
fn pattern(kind: &str, value: &str) -> Option<bool> {
    let lower = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    Some(match kind {
        "^sha256:[0-9a-f]{64}$" => value.strip_prefix("sha256:").is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        }),
        "^[a-z0-9][a-z0-9:+._-]{7,255}$" => {
            (8..=256).contains(&value.len())
                && value.bytes().next().is_some_and(lower)
                && value.bytes().all(|b| lower(b) || b":+._-".contains(&b))
        }
        "^ALG-[A-Z0-9-]+$" => value.strip_prefix("ALG-").is_some_and(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        }),
        "^gop:[a-zA-Z0-9._:-]+$" => value.strip_prefix("gop:").is_some_and(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        }),
        "^(0|[1-9][0-9]{0,19})$" | "^[1-9][0-9]{0,19}$" => {
            (1..=20).contains(&value.len())
                && value.bytes().all(|b| b.is_ascii_digit())
                && (!value.starts_with('0') || (value == "0" && kind.starts_with("^(")))
        }
        "^-?(0|[1-9][0-9]{0,38})$" => {
            let s = value.strip_prefix('-').unwrap_or(value);
            (1..=39).contains(&s.len())
                && (s == "0" || !s.starts_with('0'))
                && s.bytes().all(|b| b.is_ascii_digit())
        }
        r"^[^\u0000-\u001f\u007f]+$" => {
            !value.is_empty() && !value.bytes().any(|b| b.is_ascii_control())
        }
        _ => return None,
    })
}
