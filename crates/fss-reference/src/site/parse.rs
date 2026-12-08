#![forbid(unsafe_code)]
//! Strict JSON admission; no field outside these versioned contracts is accepted.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;

use fss_core::ContentDigest;
use fss_core::json_input::{self, Value};

use super::{
    ClockOffsetDirection, ClockWitness, MAX_PAYMENT_MASKS, MAX_PROBE_FRAMES, MAX_SITE_INPUT_BYTES,
    MAX_SITE_SOURCES, MAX_SOURCE_ZONES, MAX_ZONE_VERTICES, NetworkRoute, PaymentMask, ProbeCodec,
    SITE_MANIFEST_SCHEMA, SITE_MANIFEST_V2_SCHEMA, SITE_PROBE_RECEIPT_SCHEMA, SiteAuthentication,
    SiteError, SiteManifest, SiteProbeReceipt, SiteSource, SiteZone, SourceKind, StreamRole,
};

type Fields = BTreeMap<String, Value>;

mod clock;
use clock::clock_observation;

/// Explicit top-level keys admitted in `fss.site_camera_manifest.v1` (strict).
const V1_MANIFEST_KEYS: &[&str] = &[
    "schema",
    "site_id",
    "generation",
    "network_route",
    "sources",
];

/// Explicit top-level keys admitted in unified `fss.site_manifest.v2` (onboarding + daemon runtime;
/// still rejects every unknown or secret-bearing key fail-closed).
const V2_MANIFEST_KEYS: &[&str] = &[
    "schema",
    "site_id",
    "generation",
    "network_route",
    "sources",
    "deployment_root",
    "ring_cap_bytes",
    "soft_watermark_pct",
    "hard_watermark_pct",
    "pack_target_bytes",
    "scrub_budget_bytes_per_tick",
    "retain_hot_ns",
    "ipc_socket_override",
    "detector_package_path",
    "detector_package_digest",
    "detector_min_score_ppm",
    "detector_calibration",
    "topology",
    "alert_rules",
];

/// Forbidden plaintext secret-bearing JSON keys rejected recursively at any nesting depth.
const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "secret",
    "secret_value",
    "plaintext_secret",
    "password",
    "passwd",
    "pass",
    "pwd",
    "token",
    "access_token",
    "auth_token",
    "refresh_token",
    "passphrase",
    "api_key",
    "api-key",
    "apikey",
    "bearer",
    "authorization",
    "auth",
    "basic_auth",
    "credentials",
    "private_key",
    "private-key",
    "hmac_key",
    "hmac-key",
    "local_key",
    "local-key",
    "signing_key",
    "signing-key",
];

const MAX_SECRET_SCAN_DEPTH: usize = 64;
const MAX_V2_ALERT_RULES: usize = 32;
const MAX_V2_PATH_BYTES: usize = 4096;

const V2_TOPOLOGY_KEYS: &[&str] = &[
    "default_homography_time_gate_ns",
    "shared_zones",
    "transit_corridors",
    "homographies",
];

const V2_ALERT_RULE_KEYS: &[&str] = &[
    "rule_id",
    "policy_basis",
    "enabled",
    "revoked",
    "zones",
    "kinds",
    "target_id",
    "webhook_url",
    "secret_id",
    "pin_spki",
    "ca_pem_path",
    "ca_pem_digest",
    "use_system_roots",
    "visual_approval",
    "cooldown_ns",
    "burst_capacity",
    "refill_period_ns",
    "max_retries",
    "circuit_breaker_threshold",
    "circuit_breaker_cooldown_ns",
    "timeout_ms",
    "include_feedback_link",
    "approval_digest",
];

/// Decode one complete site manifest (`fss.site_camera_manifest.v1` or unified
/// `fss.site_manifest.v2`). Syntax, bounds and semantics are checked before return.
pub fn parse_manifest(bytes: &[u8]) -> Result<SiteManifest, SiteError> {
    let value = parse(bytes)?;
    reject_forbidden_secret_keys_recursive(&value, 0)?;
    let raw_fields = value.object().ok_or(SiteError::Shape)?;
    let allowed = match raw_fields.get("schema").and_then(Value::text) {
        Some(SITE_MANIFEST_V2_SCHEMA) => V2_MANIFEST_KEYS,
        _ => V1_MANIFEST_KEYS,
    };
    let fields = object(&value, allowed)?;
    let declared_schema = text(fields, "schema")?;
    if declared_schema != SITE_MANIFEST_SCHEMA && declared_schema != SITE_MANIFEST_V2_SCHEMA {
        return Err(SiteError::InvalidField("schema"));
    }
    if declared_schema == SITE_MANIFEST_V2_SCHEMA {
        validate_v2_daemon_fields(fields)?;
    }
    let sources = array(fields, "sources", 1, MAX_SITE_SOURCES)?;
    let manifest = SiteManifest {
        site_id: text(fields, "site_id")?.to_owned(),
        generation: integer(fields, "generation")?,
        network_route: match text(fields, "network_route")? {
            "lan" => NetworkRoute::Lan,
            "vpn" => NetworkRoute::Vpn,
            _ => return Err(SiteError::InvalidField("network_route")),
        },
        sources: sources.iter().map(source).collect::<Result<_, _>>()?,
    };
    manifest.validate()?;
    Ok(manifest)
}

fn reject_forbidden_secret_keys_recursive(value: &Value, depth: usize) -> Result<(), SiteError> {
    if depth > MAX_SECRET_SCAN_DEPTH {
        return Err(SiteError::Limit);
    }
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let lower = key.to_ascii_lowercase();
                if FORBIDDEN_SECRET_KEYS.contains(&lower.as_str()) {
                    return Err(SiteError::UnknownField);
                }
                reject_forbidden_secret_keys_recursive(child, depth + 1)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                reject_forbidden_secret_keys_recursive(item, depth + 1)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Text(_) => {}
    }
    Ok(())
}

fn optional_path_text(fields: &Fields, name: &'static str) -> Result<Option<String>, SiteError> {
    match optional_text(fields, name)? {
        None => Ok(None),
        Some(s) => {
            if s.is_empty() || s.len() > MAX_V2_PATH_BYTES || s.chars().any(char::is_control) {
                return Err(SiteError::InvalidField(name));
            }
            Ok(Some(s))
        }
    }
}

fn optional_integer<T>(fields: &Fields, name: &'static str) -> Result<Option<T>, SiteError>
where
    T: std::str::FromStr + ToString,
{
    match fields.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => number(v, name).map(Some),
    }
}

fn optional_boolean(fields: &Fields, name: &'static str) -> Result<Option<bool>, SiteError> {
    match fields.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(SiteError::InvalidField(name)),
    }
}

fn optional_digest(fields: &Fields, name: &'static str) -> Result<Option<ContentDigest>, SiteError> {
    match fields.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => digest(fields, name).map(Some),
    }
}

fn validate_v2_daemon_fields(fields: &Fields) -> Result<(), SiteError> {
    let _ = optional_path_text(fields, "deployment_root")?;
    if let Some(cap) = optional_integer::<u64>(fields, "ring_cap_bytes")?
        && cap < 4_096
    {
        return Err(SiteError::InvalidField("ring_cap_bytes"));
    }
    let soft = optional_integer::<u8>(fields, "soft_watermark_pct")?.unwrap_or(75);
    let hard = optional_integer::<u8>(fields, "hard_watermark_pct")?.unwrap_or(95);
    if soft == 0 || hard > 100 || soft >= hard {
        return Err(SiteError::InvalidField("soft_watermark_pct"));
    }
    if let Some(pack) = optional_integer::<u64>(fields, "pack_target_bytes")?
        && pack == 0
    {
        return Err(SiteError::InvalidField("pack_target_bytes"));
    }
    if let Some(scrub) = optional_integer::<u64>(fields, "scrub_budget_bytes_per_tick")?
        && scrub == 0
    {
        return Err(SiteError::InvalidField("scrub_budget_bytes_per_tick"));
    }
    let _ = optional_integer::<u64>(fields, "retain_hot_ns")?;
    let _ = optional_path_text(fields, "ipc_socket_override")?;
    let pkg_path = optional_path_text(fields, "detector_package_path")?;
    let pkg_digest = optional_digest(fields, "detector_package_digest")?;
    if pkg_path.is_some() != pkg_digest.is_some() {
        return Err(SiteError::InvalidField("detector_package_digest"));
    }
    if let Some(ppm) = optional_integer::<u32>(fields, "detector_min_score_ppm")?
        && (ppm == 0 || ppm > 1_000_000)
    {
        return Err(SiteError::InvalidField("detector_min_score_ppm"));
    }
    if let Some(cal) = fields.get("detector_calibration")
        && !matches!(cal, Value::Null | Value::Object(_))
    {
        return Err(SiteError::InvalidField("detector_calibration"));
    }
    if let Some(topo) = fields.get("topology")
        && !matches!(topo, Value::Null)
    {
        let topo_fields = object(topo, V2_TOPOLOGY_KEYS)?;
        let _ = optional_integer::<u64>(topo_fields, "default_homography_time_gate_ns")?;
        for arr_key in ["shared_zones", "transit_corridors", "homographies"] {
            if let Some(v) = topo_fields.get(arr_key)
                && !matches!(v, Value::Null)
            {
                let items = v.array().ok_or(SiteError::InvalidField("topology"))?;
                if items.iter().any(|item| item.object().is_none()) {
                    return Err(SiteError::InvalidField("topology"));
                }
            }
        }
    }
    if let Some(rules_val) = fields.get("alert_rules")
        && !matches!(rules_val, Value::Null)
    {
        let rules = rules_val
            .array()
            .ok_or(SiteError::InvalidField("alert_rules"))?;
        if rules.len() > MAX_V2_ALERT_RULES {
            return Err(SiteError::Limit);
        }
        for rule_val in rules {
            validate_v2_alert_rule(rule_val)?;
        }
    }
    Ok(())
}

fn validate_v2_alert_rule(value: &Value) -> Result<(), SiteError> {
    let rf = object(value, V2_ALERT_RULE_KEYS)?;
    let rule_id = text(rf, "rule_id")?;
    if rule_id.is_empty() || rule_id.len() > 128 || rule_id.chars().any(char::is_control) {
        return Err(SiteError::InvalidField("alert_rules"));
    }
    if let Some(basis) = optional_text(rf, "policy_basis")?
        && !matches!(
            basis.as_str(),
            "corroborated_two_sensor" | "operator_standing_single_sensor_rule"
        )
    {
        return Err(SiteError::InvalidField("alert_rules"));
    }
    let _ = optional_boolean(rf, "enabled")?;
    let _ = optional_boolean(rf, "revoked")?;
    for set_key in ["zones", "kinds"] {
        if let Some(v) = rf.get(set_key)
            && !matches!(v, Value::Null)
        {
            let items = v.array().ok_or(SiteError::InvalidField("alert_rules"))?;
            if items.len() > 64 {
                return Err(SiteError::Limit);
            }
            for item in items {
                let s = item.text().ok_or(SiteError::InvalidField("alert_rules"))?;
                if s.is_empty() || s.len() > 128 || s.chars().any(char::is_control) {
                    return Err(SiteError::InvalidField("alert_rules"));
                }
            }
        }
    }
    let target_id = text(rf, "target_id")?;
    if target_id.is_empty() || target_id.len() > 128 || target_id.chars().any(char::is_control) {
        return Err(SiteError::InvalidField("alert_rules"));
    }
    let webhook_url = text(rf, "webhook_url")?;
    let has_https_scheme = webhook_url
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    if !has_https_scheme
        || webhook_url.len() > 2048
        || webhook_url.contains('#')
        || webhook_url.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(SiteError::InvalidField("alert_rules"));
    }
    let authority = webhook_url["https://".len()..]
        .split(['/', '?'])
        .next()
        .unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(SiteError::InvalidField("alert_rules"));
    }
    let secret_id = text(rf, "secret_id")?;
    if secret_id.is_empty() || secret_id.len() > 128 || secret_id.chars().any(char::is_control) {
        return Err(SiteError::InvalidField("alert_rules"));
    }
    let _ = optional_digest(rf, "pin_spki")?;
    let ca_path = optional_path_text(rf, "ca_pem_path")?;
    let ca_digest = optional_digest(rf, "ca_pem_digest")?;
    let use_sys = optional_boolean(rf, "use_system_roots")?.unwrap_or(false);
    if ca_path.is_some() && use_sys {
        return Err(SiteError::InvalidField("alert_rules"));
    }
    if ca_digest.is_some() && ca_path.is_none() {
        return Err(SiteError::InvalidField("alert_rules"));
    }
    let _ = optional_digest(rf, "visual_approval")?;
    let _ = optional_integer::<u64>(rf, "cooldown_ns")?;
    let _ = optional_integer::<u32>(rf, "burst_capacity")?;
    let _ = optional_integer::<u64>(rf, "refill_period_ns")?;
    let _ = optional_integer::<u8>(rf, "max_retries")?;
    let _ = optional_integer::<u32>(rf, "circuit_breaker_threshold")?;
    let _ = optional_integer::<u64>(rf, "circuit_breaker_cooldown_ns")?;
    let _ = optional_integer::<u64>(rf, "timeout_ms")?;
    let _ = optional_boolean(rf, "include_feedback_link")?;
    let _ = digest(rf, "approval_digest")?;
    Ok(())
}

/// Decode a complete bounded JSON array of probe receipts; duplicate sources are refused.
/// An empty array is valid: a compiler must report each source's missing evidence explicitly.
pub fn parse_probe_receipts(bytes: &[u8]) -> Result<Vec<SiteProbeReceipt>, SiteError> {
    let value = parse(bytes)?;
    let values = value.array().ok_or(SiteError::Shape)?;
    if values.len() > MAX_SITE_SOURCES {
        return Err(SiteError::Limit);
    }
    let mut identities = BTreeSet::new();
    let mut receipts = Vec::with_capacity(values.len());
    for value in values {
        let receipt = receipt(value)?;
        if !identities.insert((receipt.site_id.clone(), receipt.source_id.clone())) {
            return Err(SiteError::DuplicateProbe);
        }
        receipts.push(receipt);
    }
    Ok(receipts)
}

fn parse(bytes: &[u8]) -> Result<Value, SiteError> {
    if bytes.len() > MAX_SITE_INPUT_BYTES {
        return Err(SiteError::Limit);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| SiteError::Json)?;
    json_input::parse(text).map_err(|_| SiteError::Json)
}

fn object<'a>(value: &'a Value, allowed: &[&str]) -> Result<&'a Fields, SiteError> {
    let fields = value.object().ok_or(SiteError::Shape)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(SiteError::UnknownField);
    }
    Ok(fields)
}

fn field<'a>(fields: &'a Fields, name: &'static str) -> Result<&'a Value, SiteError> {
    fields.get(name).ok_or(SiteError::MissingField(name))
}

fn text<'a>(fields: &'a Fields, name: &'static str) -> Result<&'a str, SiteError> {
    field(fields, name)?
        .text()
        .ok_or(SiteError::InvalidField(name))
}

fn optional_text(fields: &Fields, name: &'static str) -> Result<Option<String>, SiteError> {
    match fields.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(value)) => Ok(Some(value.clone())),
        _ => Err(SiteError::InvalidField(name)),
    }
}

fn integer<T>(fields: &Fields, name: &'static str) -> Result<T, SiteError>
where
    T: std::str::FromStr + ToString,
{
    number(field(fields, name)?, name)
}

fn number<T>(value: &Value, name: &'static str) -> Result<T, SiteError>
where
    T: std::str::FromStr + ToString,
{
    let Value::Number(raw) = value else {
        return Err(SiteError::InvalidField(name));
    };
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SiteError::InvalidField(name));
    }
    let parsed: T = raw.parse().map_err(|_| SiteError::InvalidField(name))?;
    if parsed.to_string() != *raw {
        return Err(SiteError::InvalidField(name));
    }
    Ok(parsed)
}

fn boolean(fields: &Fields, name: &'static str) -> Result<bool, SiteError> {
    field(fields, name)?
        .boolean()
        .ok_or(SiteError::InvalidField(name))
}

fn array<'a>(
    fields: &'a Fields,
    name: &'static str,
    min: usize,
    max: usize,
) -> Result<&'a [Value], SiteError> {
    let values = field(fields, name)?
        .array()
        .ok_or(SiteError::InvalidField(name))?;
    if !(min..=max).contains(&values.len()) {
        return Err(SiteError::Limit);
    }
    Ok(values)
}

fn schema(fields: &Fields, expected: &str) -> Result<(), SiteError> {
    if text(fields, "schema")? != expected {
        return Err(SiteError::InvalidField("schema"));
    }
    Ok(())
}

fn peer(fields: &Fields) -> Result<SocketAddr, SiteError> {
    let raw = text(fields, "peer")?;
    if raw.len() > 64 {
        return Err(SiteError::InvalidField("peer"));
    }
    let peer: SocketAddr = raw.parse().map_err(|_| SiteError::InvalidField("peer"))?;
    // Canonical literal spelling avoids equivalent numeric routes having hidden aliases.
    if peer.to_string() != raw {
        return Err(SiteError::InvalidField("peer"));
    }
    super::peer(peer)?;
    Ok(peer)
}

fn digest(fields: &Fields, name: &'static str) -> Result<ContentDigest, SiteError> {
    let raw = text(fields, name)?;
    let value = ContentDigest::parse(raw).map_err(|_| SiteError::InvalidField(name))?;
    super::digest(value)?;
    if value.to_text() != raw {
        return Err(SiteError::InvalidField(name));
    }
    Ok(value)
}

fn source(value: &Value) -> Result<SiteSource, SiteError> {
    let fields = object(
        value,
        &[
            "source_id",
            "generation",
            "kind",
            "peer",
            "authority",
            "presentation",
            "control_root",
            "onvif_service_path",
            "unifi_camera_id",
            "stream_role",
            "authentication",
            "retention_class",
            "rights_verdict_ref",
            "zones",
            "payment_masks",
            "max_connections",
            "owner_authorized",
            "plaintext",
            "retain_originals",
        ],
    )?;
    let kind = match text(fields, "kind")? {
        "rtsp" => SourceKind::Rtsp,
        "onvif" => SourceKind::Onvif,
        "unifi_protect" => SourceKind::UnifiProtect,
        "nvr_channel" => SourceKind::NvrChannel,
        _ => return Err(SiteError::InvalidField("kind")),
    };
    let stream_role = match text(fields, "stream_role")? {
        "main" => StreamRole::Main,
        "sub" => StreamRole::Sub,
        _ => return Err(SiteError::InvalidField("stream_role")),
    };
    let authentication = match fields.get("authentication") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let fields = object(
                value,
                &["credential_file", "realm", "legacy_md5", "legacy_no_qop"],
            )?;
            Some(SiteAuthentication {
                credential_file: PathBuf::from(text(fields, "credential_file")?),
                realm: text(fields, "realm")?.to_owned(),
                legacy_md5: boolean(fields, "legacy_md5")?,
                legacy_no_qop: boolean(fields, "legacy_no_qop")?,
            })
        }
    };
    Ok(SiteSource {
        source_id: text(fields, "source_id")?.to_owned(),
        generation: integer(fields, "generation")?,
        kind,
        peer: peer(fields)?,
        authority: text(fields, "authority")?.to_owned(),
        presentation: optional_text(fields, "presentation")?,
        control_root: optional_text(fields, "control_root")?,
        onvif_service_path: optional_text(fields, "onvif_service_path")?,
        unifi_camera_id: optional_text(fields, "unifi_camera_id")?,
        stream_role,
        authentication,
        retention_class: text(fields, "retention_class")?.to_owned(),
        rights_verdict_ref: text(fields, "rights_verdict_ref")?.to_owned(),
        zones: array(fields, "zones", 0, MAX_SOURCE_ZONES)?
            .iter()
            .map(zone)
            .collect::<Result<_, _>>()?,
        payment_masks: array(fields, "payment_masks", 0, MAX_PAYMENT_MASKS)?
            .iter()
            .map(mask)
            .collect::<Result<_, _>>()?,
        max_connections: integer(fields, "max_connections")?,
        owner_authorized: boolean(fields, "owner_authorized")?,
        plaintext: boolean(fields, "plaintext")?,
        retain_originals: boolean(fields, "retain_originals")?,
    })
}

fn zone(value: &Value) -> Result<SiteZone, SiteError> {
    let fields = object(value, &["zone_id", "kind", "vertices"])?;
    let vertices = array(fields, "vertices", 3, MAX_ZONE_VERTICES)?
        .iter()
        .map(|vertex| {
            let items = vertex.array().ok_or(SiteError::InvalidField("vertices"))?;
            if items.len() != 2 {
                return Err(SiteError::InvalidField("vertices"));
            }
            Ok([
                number(&items[0], "vertices")?,
                number(&items[1], "vertices")?,
            ])
        })
        .collect::<Result<_, _>>()?;
    Ok(SiteZone {
        zone_id: text(fields, "zone_id")?.to_owned(),
        kind: text(fields, "kind")?.to_owned(),
        vertices,
    })
}

fn mask(value: &Value) -> Result<PaymentMask, SiteError> {
    let fields = object(value, &["x", "y", "width", "height"])?;
    Ok(PaymentMask {
        x: integer(fields, "x")?,
        y: integer(fields, "y")?,
        width: integer(fields, "width")?,
        height: integer(fields, "height")?,
    })
}

fn receipt(value: &Value) -> Result<SiteProbeReceipt, SiteError> {
    let fields = object(
        value,
        &[
            "schema",
            "site_id",
            "source_id",
            "manifest_digest",
            "source_generation",
            "peer",
            "authority",
            "presentation",
            "control_root",
            "media_index",
            "rtp_channel",
            "rtcp_channel",
            "sdp_digest",
            "codec",
            "payload_type",
            "ssrc",
            "frame_duration_ticks",
            "clock_rate_hz",
            "observed_frames",
            "first_rtp_timestamp",
            "last_rtp_timestamp",
            "parameter_set_digests",
            "server_identity",
            "clock_evidence",
            "clock_observation",
        ],
    )?;
    schema(fields, SITE_PROBE_RECEIPT_SCHEMA)?;
    let codec = match text(fields, "codec")? {
        "avc" => ProbeCodec::Avc,
        "hevc" => ProbeCodec::Hevc,
        "jpeg" => ProbeCodec::Jpeg,
        _ => return Err(SiteError::InvalidField("codec")),
    };
    let mut parameter_set_digests = Vec::new();
    for item in array(fields, "parameter_set_digests", 0, 3)? {
        let text = item
            .text()
            .ok_or(SiteError::InvalidField("parameter_set_digests"))?;
        let digest = ContentDigest::parse(text)
            .map_err(|_| SiteError::InvalidField("parameter_set_digests"))?;
        super::digest(digest)?;
        if digest.to_text() != text {
            return Err(SiteError::InvalidField("parameter_set_digests"));
        }
        parameter_set_digests.push(digest);
    }
    let clock_evidence = match fields.get("clock_evidence") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let fields = object(
                value,
                &[
                    "wall_clock_unix_ns",
                    "monotonic_ns",
                    "ntp_offset_ns",
                    "ntp_offset_direction",
                    "ntp_uncertainty_ns",
                ],
            )?;
            let ntp_offset_direction = match text(fields, "ntp_offset_direction")? {
                "ahead" => ClockOffsetDirection::Ahead,
                "behind" => ClockOffsetDirection::Behind,
                _ => return Err(SiteError::InvalidField("ntp_offset_direction")),
            };
            Some(ClockWitness {
                wall_clock_unix_ns: integer(fields, "wall_clock_unix_ns")?,
                monotonic_ns: integer(fields, "monotonic_ns")?,
                ntp_offset_ns: integer(fields, "ntp_offset_ns")?,
                ntp_offset_direction,
                ntp_uncertainty_ns: integer(fields, "ntp_uncertainty_ns")?,
            })
        }
    };
    let receipt = SiteProbeReceipt {
        site_id: text(fields, "site_id")?.to_owned(),
        source_id: text(fields, "source_id")?.to_owned(),
        manifest_digest: digest(fields, "manifest_digest")?,
        source_generation: integer(fields, "source_generation")?,
        peer: peer(fields)?,
        authority: text(fields, "authority")?.to_owned(),
        presentation: text(fields, "presentation")?.to_owned(),
        control_root: text(fields, "control_root")?.to_owned(),
        media_index: integer(fields, "media_index")?,
        rtp_channel: integer(fields, "rtp_channel")?,
        rtcp_channel: integer(fields, "rtcp_channel")?,
        sdp_digest: digest(fields, "sdp_digest")?,
        codec,
        payload_type: integer(fields, "payload_type")?,
        ssrc: integer(fields, "ssrc")?,
        frame_duration_ticks: integer(fields, "frame_duration_ticks")?,
        clock_rate_hz: integer(fields, "clock_rate_hz")?,
        observed_frames: integer(fields, "observed_frames")?,
        first_rtp_timestamp: integer(fields, "first_rtp_timestamp")?,
        last_rtp_timestamp: integer(fields, "last_rtp_timestamp")?,
        parameter_set_digests,
        server_identity: text(fields, "server_identity")?.to_owned(),
        clock_evidence,
        clock_observation: match fields.get("clock_observation") {
            None | Some(Value::Null) => None,
            Some(value) => Some(clock_observation(value)?),
        },
    };
    if receipt.observed_frames > MAX_PROBE_FRAMES {
        return Err(SiteError::Limit);
    }
    receipt.validate()?;
    Ok(receipt)
}
