#![forbid(unsafe_code)]
//! Closed AOP-005 transport for session-owned H0/H1 and capability-gated H2/H3 hydration.

use std::collections::BTreeMap;
use std::ffi::OsString;

use super::json::Value;

fn is_sha256_nonzero(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && value[7..].bytes().any(|byte| byte != b'0')
}

fn canonical_u64(value: &Value, min: u64, max: u64) -> Option<u64> {
    let Value::Number(raw) = value else {
        return None;
    };
    raw.parse::<u64>()
        .ok()
        .filter(|n| (min..=max).contains(n) && n.to_string() == *raw)
}

fn bounded_clean_text(value: &Value, max_len: usize) -> Option<&str> {
    value
        .text()
        .filter(|v| !v.is_empty() && v.len() <= max_len && !v.chars().any(char::is_control))
}

pub(super) fn arguments(
    fields: &BTreeMap<String, Value>,
    allow_visual_hydration: bool,
    granted_capabilities: &[String],
    mut argv: Vec<OsString>,
) -> Result<Vec<OsString>, (i32, &'static str)> {
    if matches!(fields.get("level").and_then(Value::text), Some("H2" | "H3")) {
        return fss_cli::event_hydration_query_cmd::input::media_arguments(
            &super::json::input_fields(fields),
            allow_visual_hydration,
            granted_capabilities,
            argv,
        )
        .map_err(|why| (-32602, why));
    }
    let allowed = [
        "target",
        "session",
        "generation",
        "event_id",
        "revision_digest",
        "anchor",
        "level",
        "descriptor_digest",
        "budget_tokens",
        "continuation",
    ];
    if fields.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err((
            -32602,
            "Unexpected evidence-hydration argument or authority override",
        ));
    }
    if fields.get("target").and_then(Value::text) != Some("evidence-hydration") {
        return Err((-32602, "Expected exact evidence-hydration query target"));
    }
    argv.push("--target=evidence-hydration".into());
    let level = fields
        .get("level")
        .and_then(Value::text)
        .filter(|value| matches!(*value, "H0" | "H1"))
        .ok_or((-32602, "Evidence hydration admits only H0, H1, H2, or H3"))?;
    argv.push(format!("--level={level}").into());
    for (field, flag, maximum) in [
        ("session", "session", 128),
        ("event_id", "event-id", 128),
        ("anchor", "anchor", 256),
    ] {
        let value = fields
            .get(field)
            .and_then(|v| bounded_clean_text(v, maximum))
            .ok_or((
                -32602,
                "Expected exact retained session, event and current anchor identities",
            ))?;
        argv.push(format!("--{flag}={value}").into());
    }
    let generation = fields
        .get("generation")
        .and_then(Value::text)
        .filter(|value| {
            value
                .parse::<u64>()
                .is_ok_and(|number| number.to_string() == *value)
        })
        .ok_or((
            -32602,
            "Session generation requires a canonical nonnegative u64 decimal string",
        ))?;
    argv.push(format!("--generation={generation}").into());
    for (field, flag, required) in [
        ("revision_digest", "revision-digest", true),
        ("descriptor_digest", "descriptor-digest", level == "H1"),
    ] {
        match fields.get(field) {
            Some(value) => {
                let value = value.text().filter(|v| is_sha256_nonzero(v)).ok_or((
                    -32602,
                    "Expected a canonical nonzero SHA-256 revision or descriptor digest",
                ))?;
                argv.push(format!("--{flag}={value}").into());
            }
            None if required => {
                return Err((
                    -32602,
                    "Exact revision and the H1 descriptor precondition are required",
                ));
            }
            None => {}
        }
    }
    if let Some(value) = fields.get("budget_tokens") {
        let tokens = canonical_u64(value, 1, 16_000).ok_or((
            -32602,
            "Hydration budget_tokens must be a JSON integer in 1..16000",
        ))?;
        argv.push(format!("--budget-tokens={tokens}").into());
    }
    if let Some(value) = fields.get("continuation") {
        if level != "H1" || !fields.contains_key("descriptor_digest") {
            return Err((
                -32602,
                "A progressive continuation requires H1 and its exact descriptor",
            ));
        }
        let value = value
            .text()
            .filter(|value| !value.is_empty() && value.len() <= 16 * 1024)
            .ok_or((
                -32602,
                "Continuation requires the complete native cursor JSON as a bounded string",
            ))?;
        argv.push(format!("--continuation={value}").into());
    }
    Ok(argv)
}
