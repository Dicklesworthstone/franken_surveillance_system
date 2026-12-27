#![forbid(unsafe_code)]
//! Strict shared decoder for cognition-only operational probes. Both transports
//! supply the launcher identity and grant ceiling separately. No storage access.

use super::{allow_only, optional_clean_text, optional_string_vec};
use crate::query_cmd::ops_targets::OpsDispatch;
use crate::query_cmd::ops_targets::probes::{
    CorroborateCameraSpec, CorroborateCorridorSpec, CorroborateObservationSpec,
    MAX_PROBE_CORROBORATE_CAMERAS, MAX_PROBE_CORROBORATE_OBSERVATIONS, MAX_PROBE_DETECT_FRAMES,
    ProbeCorroborateRequest, ProbeDetectRequest,
};
use fss_core::json_input::Value;
use fss_core::{ContentDigest, DigestAlgorithm, EventId, PrincipalId, SessionId};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

type Args = BTreeMap<String, Value>;

/// Compile one of the two read-only investigation transitions. Never admits
/// mutations, root overrides, grant declarations, or an implicit session.
pub fn parse_probe(
    root: &Path,
    principal: &PrincipalId,
    grants: BTreeSet<String>,
    args: &Args,
) -> Result<OpsDispatch, &'static str> {
    match args.get("transition").and_then(Value::text) {
        Some("probe-detect") => parse_probe_detect(root, principal, grants, args),
        Some("probe-corroborate") => parse_probe_corroborate(root, principal, grants, args),
        _ => Err("Unsupported probe transition"),
    }
}

fn required_clean_text(args: &Args, key: &str, max: usize) -> Result<String, &'static str> {
    optional_clean_text(args, key, max)?.ok_or("Missing required bounded text argument")
}

fn required_session(args: &Args) -> Result<SessionId, &'static str> {
    SessionId::parse(required_clean_text(args, "session", 128)?)
        .map_err(|_| "Invalid session identity")
}

fn parse_sha256_value(value: &Value) -> Result<ContentDigest, &'static str> {
    value
        .text()
        .and_then(|raw| ContentDigest::parse(raw).ok())
        .filter(|id| {
            id.algorithm() == DigestAlgorithm::Sha256 && id.bytes().iter().any(|&b| b != 0)
        })
        .ok_or("Digest must be a nonzero SHA-256 digest")
}

// Preserve exactly represented 128-bit wire times and track identifiers.
// Both transports admit canonical integers as JSON numbers or decimal text.
fn integer<T: std::str::FromStr + ToString>(value: &Value) -> Result<T, &'static str> {
    match value {
        Value::Number(raw) | Value::Text(raw) => raw
            .parse::<T>()
            .ok()
            .filter(|n| n.to_string() == *raw)
            .ok_or("Noncanonical integer or overflow"),
        _ => Err("Expected integer"),
    }
}

fn required_i128(args: &Args, key: &str) -> Result<i128, &'static str> {
    integer(args.get(key).ok_or("Missing required timestamp argument")?)
}

fn optional_u64(args: &Args, key: &str, min: u64, max: u64) -> Result<Option<u64>, &'static str> {
    let number = args.get(key).map(integer::<u64>).transpose()?;
    if number.is_some_and(|n| !(min..=max).contains(&n)) {
        return Err("Integer outside admitted bounds");
    }
    Ok(number)
}

fn required_u64(args: &Args, key: &str, min: u64, max: u64) -> Result<u64, &'static str> {
    optional_u64(args, key, min, max)?.ok_or("Missing required integer argument")
}

fn optional_bool(args: &Args, key: &str) -> Result<Option<bool>, &'static str> {
    args.get(key)
        .map(|value| value.boolean().ok_or("Expected boolean argument"))
        .transpose()
}

fn parse_probe_detect(
    root: &std::path::Path,
    principal: &PrincipalId,
    grants: BTreeSet<String>,
    args: &BTreeMap<String, Value>,
) -> Result<OpsDispatch, &'static str> {
    allow_only(
        args,
        &[
            "transition",
            "session",
            "case_id",
            "hypothesis_id",
            "event_id",
            "import_id",
            "max_frames",
        ],
    )?;
    let event_id = optional_clean_text(args, "event_id", 128)?
        .map(|v| EventId::parse(v).map_err(|_| "Invalid event_id"))
        .transpose()?;
    let import_id = args.get("import_id").map(parse_sha256_value).transpose()?;
    if event_id.is_none() && import_id.is_none() {
        return Err("probe-detect requires event_id or import_id");
    }
    Ok(OpsDispatch::ProbeDetect(ProbeDetectRequest {
        root: root.to_path_buf(),
        principal: principal.clone(),
        session_id: required_session(args)?,
        case_id: required_clean_text(args, "case_id", 128)?,
        hypothesis_id: required_clean_text(args, "hypothesis_id", 128)?,
        event_id,
        import_id,
        max_frames: optional_u64(args, "max_frames", 1, MAX_PROBE_DETECT_FRAMES as u64)?
            .unwrap_or(4) as usize,
        granted_capabilities: grants,
    }))
}

fn parse_probe_corroborate(
    root: &std::path::Path,
    principal: &PrincipalId,
    grants: BTreeSet<String>,
    args: &BTreeMap<String, Value>,
) -> Result<OpsDispatch, &'static str> {
    allow_only(
        args,
        &[
            "transition",
            "session",
            "case_id",
            "hypothesis_id",
            "cameras",
            "corridors",
            "observations",
            "max_clock_uncertainty_ns",
            "shared_zone_max_separation_ns",
            "use_probe_calibration",
        ],
    )?;
    let cam_arr = match args.get("cameras") {
        Some(Value::Array(items)) if (2..=MAX_PROBE_CORROBORATE_CAMERAS).contains(&items.len()) => {
            items
        }
        _ => return Err("probe-corroborate requires 2..=8 camera objects"),
    };
    let mut cameras = Vec::with_capacity(cam_arr.len());
    for item in cam_arr {
        let obj = item.object().ok_or("camera entry must be an object")?;
        allow_only(obj, &["sensor_id", "failure_domains", "zones"])?;
        cameras.push(CorroborateCameraSpec {
            sensor_id: required_clean_text(obj, "sensor_id", 128)?,
            failure_domains: optional_string_vec(obj, "failure_domains", 16, 128)?
                .into_iter()
                .collect(),
            zones: optional_string_vec(obj, "zones", 16, 128)?
                .into_iter()
                .collect(),
        });
    }
    let corridors = match args.get("corridors") {
        None => Vec::new(),
        Some(Value::Array(items)) if items.len() <= 8 => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let obj = item.object().ok_or("corridor entry must be an object")?;
                allow_only(
                    obj,
                    &[
                        "corridor_id",
                        "from_camera",
                        "from_zone",
                        "to_camera",
                        "to_zone",
                        "min_transit_ns",
                        "max_transit_ns",
                        "bidirectional",
                    ],
                )?;
                out.push(CorroborateCorridorSpec {
                    corridor_id: required_clean_text(obj, "corridor_id", 128)?,
                    from_camera: required_clean_text(obj, "from_camera", 128)?,
                    from_zone: required_clean_text(obj, "from_zone", 128)?,
                    to_camera: required_clean_text(obj, "to_camera", 128)?,
                    to_zone: required_clean_text(obj, "to_zone", 128)?,
                    min_transit_ns: required_u64(obj, "min_transit_ns", 0, u64::MAX)?,
                    max_transit_ns: required_u64(obj, "max_transit_ns", 1, u64::MAX)?,
                    bidirectional: optional_bool(obj, "bidirectional")?.unwrap_or(true),
                });
            }
            out
        }
        _ => return Err("corridors must be an array of at most 8 objects"),
    };
    let obs_arr = match args.get("observations") {
        Some(Value::Array(items))
            if (2..=MAX_PROBE_CORROBORATE_OBSERVATIONS).contains(&items.len()) =>
        {
            items
        }
        _ => {
            return Err("probe-corroborate requires 2..=16 observation objects");
        }
    };
    let mut observations = Vec::with_capacity(obs_arr.len());
    for item in obs_arr {
        let obj = item.object().ok_or("observation entry must be an object")?;
        allow_only(
            obj,
            &[
                "sensor_id",
                "zone_id",
                "track_id",
                "class_label",
                "score_ppm",
                "earliest_ns",
                "latest_ns",
            ],
        )?;
        observations.push(CorroborateObservationSpec {
            sensor_id: required_clean_text(obj, "sensor_id", 128)?,
            zone_id: required_clean_text(obj, "zone_id", 128)?,
            track_id: required_u64(obj, "track_id", 0, u64::MAX)?,
            class_label: required_clean_text(obj, "class_label", 64)?,
            score_ppm: required_u64(obj, "score_ppm", 0, 1_000_000)? as u32,
            earliest_ns: required_i128(obj, "earliest_ns")?,
            latest_ns: required_i128(obj, "latest_ns")?,
        });
    }
    Ok(OpsDispatch::ProbeCorroborate(ProbeCorroborateRequest {
        root: root.to_path_buf(),
        principal: principal.clone(),
        session_id: required_session(args)?,
        case_id: optional_clean_text(args, "case_id", 128)?,
        hypothesis_id: optional_clean_text(args, "hypothesis_id", 128)?,
        cameras,
        corridors,
        observations,
        max_clock_uncertainty_ns: optional_u64(args, "max_clock_uncertainty_ns", 1, u64::MAX)?
            .unwrap_or(500_000_000),
        shared_zone_max_separation_ns: optional_u64(
            args,
            "shared_zone_max_separation_ns",
            1,
            u64::MAX,
        )?
        .unwrap_or(5_000_000_000),
        use_probe_calibration: optional_bool(args, "use_probe_calibration")?.unwrap_or(true),
        granted_capabilities: grants,
    }))
}
