#![forbid(unsafe_code)]
//! Compile one closed analytic or visual selector to the existing command parser.
//! Both JSON transports keep root, principal, capability and consent out of the selector.
use fss_core::{contract_basis::media_hydration::MediaRoute, json_input::Value};
use std::{collections::BTreeMap, ffi::OsString};

fn bounded_list(value: &Value) -> Result<String, &'static str> {
    match value {
        Value::Array(items) => Ok(items
            .iter()
            .map(decimal)
            .collect::<Result<Vec<_>, _>>()?
            .join(",")),
        Value::Text(raw) => {
            let indices = super::parse_segment_indices(raw, 0)
                .map_err(|_| "segment_indices must use canonical decimals")?;
            if indices.len() > 16 || indices.iter().any(|n| *n > 1_000_000) {
                return Err("segment_indices must fit the registered count and index bounds");
            }
            Ok(raw.clone())
        }
        _ => Err("invalid segment_indices"),
    }
}

fn decimal(value: &Value) -> Result<&str, &'static str> {
    if let Value::Number(n) = value
        && n.parse::<u64>().is_ok_and(|v| v.to_string() == *n)
    {
        return Ok(n);
    }
    Err("expected a canonical nonnegative integer")
}

fn crop(value: &Value) -> Result<String, &'static str> {
    let raw = match value {
        Value::Text(raw) => raw.clone(),
        Value::Object(fields) => ["x", "y", "width", "height"]
            .iter()
            .map(|k| decimal(fields.get(*k).ok_or("missing crop coordinate")?))
            .collect::<Result<Vec<_>, _>>()?
            .join(","),
        _ => return Err("invalid crop_box"),
    };
    crate::query_cmd::hydration::CropBox::parse(&raw)
        .map_err(|_| "crop_box must be canonical X,Y,W,H")?;
    Ok(raw)
}

/// Translate request fields only after matching the profile. The caller supplies the
/// authenticated launcher flags. Actual access is checked by the retained source owner.
pub fn media_arguments(
    fields: &BTreeMap<String, Value>,
    allow_visual_hydration: bool,
    granted_capabilities: &[String],
    mut argv: Vec<OsString>,
) -> Result<Vec<OsString>, &'static str> {
    let value = Value::Object(fields.clone());
    let route = MediaRoute::selector(&value)
        .filter(|r| r.valid_request(&value))
        .ok_or("Invalid evidence-hydration selector or authority override")?;
    argv.push("--target=evidence-hydration".into());
    argv.push(format!("--level={}", route.level().as_str()).into());
    for (key, field) in fields {
        let value = match key.as_str() {
            "target" | "level" => continue,
            "native_event" => "yes".to_owned(),
            "import_id" | "revision_digest" | "descriptor_digest" | "anchor" | "session"
            | "event_id" | "generation" => {
                let text = field.text().ok_or("expected a string identity")?;
                let max = if key == "anchor" { 256 } else { 128 };
                if text.len() > max
                    || text.chars().any(char::is_control)
                    || (key == "generation" && text.parse::<u64>().is_err())
                {
                    return Err("invalid identity or session generation");
                }
                text.to_owned()
            }
            "budget_tokens" | "max_h3_frames" | "max_h3_bytes" | "max_dimension" => {
                decimal(field)?.to_owned()
            }
            "segment_indices" => bounded_list(field)?,
            "crop_box" => crop(field)?,
            _ => return Err("unexpected hydration argument"),
        };
        argv.push(format!("--{}={value}", key.replace('_', "-")).into());
    }
    if allow_visual_hydration && route == MediaRoute::VisualH3 {
        argv.push("--allow-visual-hydration".into());
    }
    for capability in granted_capabilities {
        argv.push(format!("--capability={capability}").into());
    }
    Ok(argv)
}
