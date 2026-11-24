#![forbid(unsafe_code)]
//! Bounded, namespace-aware ONVIF PTZ v2.0 SOAP 1.2 wire subset (`FSS-050`).
//!
//! Contracts: `https://www.onvif.org/ver20/ptz/wsdl/ptz.wsdl` and
//! `https://www.onvif.org/ver10/schema/onvif.xsd`.
//!
//! All pan/tilt/zoom values use exact integer parts-per-million (`1_000_000` == `1.000000`)
//! to avoid floating-point rounding nondeterminism across digests, bounds, and keepout checks.

use std::fmt;

use super::media2::{ServiceVersion, parse_services};
use super::{
    OnvifOperation, SCHEMA_NS, SOAP_NS, SoapRequest, WireError, escaped_reference, required,
    response, unique, xml,
};

/// ONVIF PTZ v2.0 WSDL namespace.
pub const PTZ_NS: &str = "http://www.onvif.org/ver20/ptz/wsdl";

/// Exact fixed-point normalized PTZ coordinate (`1_000_000` == `1.000000`).
///
/// Pan and tilt occupy `[-1_000_000..=1_000_000]`; zoom occupies `[0..=1_000_000]`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PtzPositionPpm {
    /// Normalized pan coordinate in `[-1_000_000..=1_000_000]`.
    pub pan_ppm: i32,
    /// Normalized tilt coordinate in `[-1_000_000..=1_000_000]`.
    pub tilt_ppm: i32,
    /// Normalized zoom coordinate in `[0..=1_000_000]`.
    pub zoom_ppm: i32,
}

impl PtzPositionPpm {
    /// Validates canonical ONVIF normalized coordinate ranges.
    pub const fn validate(self) -> Result<(), WireError> {
        if self.pan_ppm < -1_000_000
            || self.pan_ppm > 1_000_000
            || self.tilt_ppm < -1_000_000
            || self.tilt_ppm > 1_000_000
            || self.zoom_ppm < 0
            || self.zoom_ppm > 1_000_000
        {
            return Err(WireError::InvalidField);
        }
        Ok(())
    }

    /// Maximum axis-wise distance in ppm between two PTZ positions.
    #[must_use]
    pub fn max_axis_diff_ppm(self, other: Self) -> i32 {
        let dp = (i64::from(self.pan_ppm) - i64::from(other.pan_ppm)).abs();
        let dt = (i64::from(self.tilt_ppm) - i64::from(other.tilt_ppm)).abs();
        let dz = (i64::from(self.zoom_ppm) - i64::from(other.zoom_ppm)).abs();
        i32::try_from(dp.max(dt).max(dz)).unwrap_or(i32::MAX)
    }
}

/// ONVIF PTZ movement state reported by `GetStatusResponse`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PtzMoveStatus {
    /// Axis is stationary.
    Idle,
    /// Axis is actively moving.
    Moving,
    /// Camera reported `UNKNOWN` or omitted move status.
    Unknown,
}

impl PtzMoveStatus {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Idle => 1,
            Self::Moving => 2,
            Self::Unknown => 3,
        }
    }
}

/// Exact ONVIF PTZ service advertisement from `GetServicesResponse`; grants no route authority.
#[derive(Clone, Eq, PartialEq)]
pub struct PtzService {
    /// Untrusted advertised XAddr; must be checked against owner-approved scope.
    pub xaddr: String,
    /// Reported service version.
    pub version: ServiceVersion,
}

impl fmt::Debug for PtzService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PtzService")
            .field("xaddr", &"[redacted]")
            .field("version", &self.version)
            .finish()
    }
}

/// Parsed camera status from ONVIF `GetStatusResponse`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PtzStatusSnapshot {
    /// Reported pan/tilt/zoom position (if reported by camera).
    pub position: Option<PtzPositionPpm>,
    /// Reported pan/tilt motion status.
    pub pan_tilt_status: PtzMoveStatus,
    /// Reported zoom motion status.
    pub zoom_status: PtzMoveStatus,
    /// Optional camera-reported UTC timestamp string (untrusted camera clock).
    pub utc_time: Option<String>,
}

impl PtzStatusSnapshot {
    /// True iff both pan/tilt and zoom explicitly report `Idle`.
    #[must_use]
    pub const fn is_idle(&self) -> bool {
        matches!(self.pan_tilt_status, PtzMoveStatus::Idle)
            && matches!(self.zoom_status, PtzMoveStatus::Idle)
    }

    /// True iff either pan/tilt or zoom reports `Moving`.
    #[must_use]
    pub const fn is_moving(&self) -> bool {
        matches!(self.pan_tilt_status, PtzMoveStatus::Moving)
            || matches!(self.zoom_status, PtzMoveStatus::Moving)
    }
}

fn ptz_request(operation: OnvifOperation, content: &str) -> SoapRequest {
    SoapRequest {
        action: operation.action(),
        username_token: false,
        body: format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"{SOAP_NS}\" xmlns:tptz=\"{PTZ_NS}\" xmlns:tt=\"{SCHEMA_NS}\"><s:Body>{content}</s:Body></s:Envelope>"
        )
        .into_bytes(),
    }
}

/// Formats an integer ppm value (`[-1_000_000..=1_000_000]`) as an exact fixed-point decimal string.
#[must_use]
pub fn format_ppm_decimal(ppm: i32) -> String {
    let sign = if ppm < 0 { "-" } else { "" };
    let abs = ppm.unsigned_abs();
    let whole = abs / 1_000_000;
    let frac = abs % 1_000_000;
    format!("{sign}{whole}.{frac:06}")
}

/// Parses a bounded ONVIF decimal attribute into exact fixed-point ppm within `[min_ppm..=max_ppm]`.
///
/// Rejects NaN, Inf, scientific notation, whitespace, or out-of-range values fail-closed.
pub fn parse_ppm_decimal(text: &str, min_ppm: i32, max_ppm: i32) -> Result<i32, WireError> {
    if text.is_empty() || text.len() > 24 {
        return Err(WireError::InvalidField);
    }
    let (neg, rest) = if let Some(r) = text.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = text.strip_prefix('+') {
        (false, r)
    } else {
        (false, text)
    };
    if rest.is_empty() {
        return Err(WireError::InvalidField);
    }
    let (whole_str, frac_str) = match rest.split_once('.') {
        Some((w, f)) => (w, f),
        None => (rest, ""),
    };
    if whole_str.is_empty()
        || whole_str.len() > 2
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(WireError::InvalidField);
    }
    let whole: i64 = whole_str.parse().map_err(|_| WireError::InvalidField)?;
    let mut frac: i64 = 0;
    let mut scale: i64 = 100_000;
    for b in frac_str.bytes().take(6) {
        frac += i64::from(b - b'0') * scale;
        scale /= 10;
    }
    // Round half-up on 7th fractional digit if present (exact integer math).
    if let Some(&seventh) = frac_str.as_bytes().get(6)
        && seventh >= b'5'
    {
        frac += 1;
    }
    let mag = whole
        .checked_mul(1_000_000)
        .and_then(|v| v.checked_add(frac))
        .ok_or(WireError::InvalidField)?;
    let signed = if neg { -mag } else { mag };
    let val = i32::try_from(signed).map_err(|_| WireError::InvalidField)?;
    if val < min_ppm || val > max_ppm {
        return Err(WireError::InvalidField);
    }
    Ok(val)
}

/// Builds a bounded ONVIF PTZ v2.0 `AbsoluteMove` SOAP 1.2 request.
pub fn ptz_absolute_move_request(
    profile_token: &str,
    target: PtzPositionPpm,
) -> Result<SoapRequest, WireError> {
    target.validate()?;
    let token = escaped_reference(profile_token)?;
    let x = format_ppm_decimal(target.pan_ppm);
    let y = format_ppm_decimal(target.tilt_ppm);
    let z = format_ppm_decimal(target.zoom_ppm);
    Ok(ptz_request(
        OnvifOperation::PtzAbsoluteMove,
        &format!(
            "<tptz:AbsoluteMove><tptz:ProfileToken>{token}</tptz:ProfileToken><tptz:Position><tt:PanTilt x=\"{x}\" y=\"{y}\"/><tt:Zoom x=\"{z}\"/></tptz:Position></tptz:AbsoluteMove>"
        ),
    ))
}

/// Builds a bounded ONVIF PTZ v2.0 `Stop` SOAP 1.2 request (stops both pan/tilt and zoom).
pub fn ptz_stop_request(profile_token: &str) -> Result<SoapRequest, WireError> {
    let token = escaped_reference(profile_token)?;
    Ok(ptz_request(
        OnvifOperation::PtzStop,
        &format!(
            "<tptz:Stop><tptz:ProfileToken>{token}</tptz:ProfileToken><tptz:PanTilt>true</tptz:PanTilt><tptz:Zoom>true</tptz:Zoom></tptz:Stop>"
        ),
    ))
}

/// Builds a bounded ONVIF PTZ v2.0 `GetStatus` SOAP 1.2 request.
pub fn ptz_get_status_request(profile_token: &str) -> Result<SoapRequest, WireError> {
    let token = escaped_reference(profile_token)?;
    Ok(ptz_request(
        OnvifOperation::PtzGetStatus,
        &format!("<tptz:GetStatus><tptz:ProfileToken>{token}</tptz:ProfileToken></tptz:GetStatus>"),
    ))
}

/// Selects the exact ONVIF PTZ v2.0 service from a complete `GetServicesResponse`.
pub fn parse_ptz_service(bytes: &[u8]) -> Result<Option<PtzService>, WireError> {
    Ok(parse_services(bytes)?
        .into_iter()
        .find(|svc| svc.namespace == PTZ_NS)
        .map(|svc| PtzService {
            xaddr: svc.xaddr,
            version: svc.version,
        }))
}

/// Validates an ONVIF PTZ v2.0 `AbsoluteMoveResponse` SOAP 1.2 envelope.
pub fn parse_ptz_absolute_move_response(bytes: &[u8]) -> Result<(), WireError> {
    let (doc, root) = response(bytes, PTZ_NS, "AbsoluteMoveResponse")?;
    if doc.child_ids(root).next().is_some() {
        return Err(WireError::UnexpectedResponse);
    }
    Ok(())
}

/// Validates an ONVIF PTZ v2.0 `StopResponse` SOAP 1.2 envelope.
pub fn parse_ptz_stop_response(bytes: &[u8]) -> Result<(), WireError> {
    let (doc, root) = response(bytes, PTZ_NS, "StopResponse")?;
    if doc.child_ids(root).next().is_some() {
        return Err(WireError::UnexpectedResponse);
    }
    Ok(())
}

/// Parses an ONVIF PTZ v2.0 `GetStatusResponse` SOAP 1.2 envelope into exact fixed-point ppm.
pub fn parse_ptz_get_status_response(bytes: &[u8]) -> Result<PtzStatusSnapshot, WireError> {
    let (doc, root) = response(bytes, PTZ_NS, "GetStatusResponse")?;
    let ptz_status = required(&doc, root, PTZ_NS, "PTZStatus")?;
    if doc.child_ids(root).any(|id| id != ptz_status) {
        return Err(WireError::UnexpectedResponse);
    }

    let position = if let Some(pos) = unique(&doc, ptz_status, SCHEMA_NS, "Position")? {
        let pt = required(&doc, pos, SCHEMA_NS, "PanTilt")?;
        let zoom = required(&doc, pos, SCHEMA_NS, "Zoom")?;
        let pan_ppm = parse_ppm_decimal(
            doc.attribute(pt, "", "x").ok_or(WireError::MissingField)?,
            -1_000_000,
            1_000_000,
        )?;
        let tilt_ppm = parse_ppm_decimal(
            doc.attribute(pt, "", "y").ok_or(WireError::MissingField)?,
            -1_000_000,
            1_000_000,
        )?;
        let zoom_ppm = parse_ppm_decimal(
            doc.attribute(zoom, "", "x")
                .ok_or(WireError::MissingField)?,
            0,
            1_000_000,
        )?;
        Some(PtzPositionPpm {
            pan_ppm,
            tilt_ppm,
            zoom_ppm,
        })
    } else {
        None
    };

    let (pan_tilt_status, zoom_status) =
        if let Some(ms) = unique(&doc, ptz_status, SCHEMA_NS, "MoveStatus")? {
            let pt_s = unique(&doc, ms, SCHEMA_NS, "PanTilt")?
                .map(|id| parse_move_status(&doc, id))
                .transpose()?
                .unwrap_or(PtzMoveStatus::Unknown);
            let z_s = unique(&doc, ms, SCHEMA_NS, "Zoom")?
                .map(|id| parse_move_status(&doc, id))
                .transpose()?
                .unwrap_or(PtzMoveStatus::Unknown);
            (pt_s, z_s)
        } else {
            (PtzMoveStatus::Unknown, PtzMoveStatus::Unknown)
        };

    let utc_time = unique(&doc, ptz_status, SCHEMA_NS, "UtcTime")?
        .map(|id| super::scalar(&doc, id).map(ToOwned::to_owned))
        .transpose()?;

    Ok(PtzStatusSnapshot {
        position,
        pan_tilt_status,
        zoom_status,
        utc_time,
    })
}

fn parse_move_status(doc: &xml::Document, id: usize) -> Result<PtzMoveStatus, WireError> {
    match super::scalar(doc, id)? {
        "IDLE" => Ok(PtzMoveStatus::Idle),
        "MOVING" => Ok(PtzMoveStatus::Moving),
        "UNKNOWN" => Ok(PtzMoveStatus::Unknown),
        _ => Err(WireError::InvalidField),
    }
}
