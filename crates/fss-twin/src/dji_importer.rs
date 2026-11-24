#![forbid(unsafe_code)]
//! Recorded DJI drone media + SRT telemetry importer (`FSS-094` / `fss-x4a.22.1`;
//! `INV-003`, `INV-009`, `INV-019`, `INV-032`, `INV-054`).
//!
//! ## Architectural guarantees
//!
//! - **100% Pure Safe Rust & Hostile-Input Safe:** Bounded byte/block limits, checked integer
//!   fixed-point parsing (microdegrees for WGS-84 coordinates, millimeters for altitude,
//!   millidegrees for gimbal attitude), zero regex, zero Serde, zero live vendor SDK!
//! - **Manifest & Source Custody Binding:** Links exact SHA-256 digests of the recorded media
//!   file and DJI `.SRT` telemetry sidecar to a sealed [`CaptureMissionManifest`] generation
//!   and declared segment ID.
//! - **Privacy-by-Default GPS Projection (`INV-054`):** Raw absolute latitude/longitude are
//!   redacted by default (`GpsDisclosurePolicy::RedactedToLocalRelative`), preserving only
//!   relative millimeter ENU displacements from frame 1 plus an opaque SHA-256 origin hash.
//! - **Honest Clock & Gap Semantics (`INV-019`, `INV-032`):** DJI SRT timestamps are explicitly
//!   marked device-declared/unverified (never trusted UTC), non-contiguous `FrameCnt` jumps
//!   emit explicit [`TelemetryGapSpan`] witnesses, and live flight/SDK control is explicitly
//!   unsupported (`live_sdk_supported = false`, `grants_flight_control_authority = false`).

use std::fmt;

use fss_core::effect::EffectAuthority;
use fss_core::{CanonicalEncoder, ContentDigest, ResourcePressure, TimestampNs};

use crate::capture_manifest::{CaptureMissionManifest, ManifestLifecycleState};

/// Registered digest domain for recorded DJI media/telemetry import receipts
/// (`SCHEMA-DOMAIN-DJI-RECORDED-IMPORT-001`).
pub const DJI_RECORDED_IMPORT_DOMAIN: &str = "fss.twin.dji_recorded_import.v1";

/// Exact capability identity required to import recorded DJI media/telemetry.
pub const CAP_DJI_RECORDED_IMPORT: &str = "CAP-TWIN-DJI-IMPORT-001";

/// Hard upper bound on input `.SRT` telemetry bytes (4 MiB).
pub const MAX_DJI_SRT_BYTES: usize = 4 * 1024 * 1024;

/// Hard upper bound on parsed telemetry frames per single clip import.
pub const MAX_DJI_SRT_FRAMES: usize = 16_384;

/// Maximum UTF-8 bytes for device model / firmware tuple labels.
pub const MAX_DJI_TUPLE_LABEL_BYTES: usize = 128;

/// Explicit GPS disclosure policy enforcing privacy projection (`INV-054`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GpsDisclosurePolicy {
    /// Default: redact raw absolute WGS-84 lat/lon; emit only relative ENU mm offsets from frame 1
    /// and a SHA-256 digest of the origin coordinate.
    RedactedToLocalRelative,
    /// Explicitly owner-approved absolute coordinate retention (must never be default!).
    OwnerApprovedAbsolute,
}

impl GpsDisclosurePolicy {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::RedactedToLocalRelative => 1,
            Self::OwnerApprovedAbsolute => 2,
        }
    }
}

/// Exact recorded DJI device/firmware tuple (for reproducibility & compatibility matrices).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DjiDeviceTuple {
    /// Model family (e.g. `"DJI Flip"`, `"DJI Mini 4 Pro"`).
    pub model_name: String,
    /// Declared aircraft firmware string (device-reported, unverified).
    pub firmware_version: String,
    /// Video container format label (e.g. `"mp4/h265"`, `"mp4/h264"`).
    pub container_codec: String,
}

impl DjiDeviceTuple {
    /// Validates label bounds and control-character cleanliness.
    pub fn validate(&self) -> Result<(), DjiImportError> {
        validate_label("model_name", &self.model_name)?;
        validate_label("firmware_version", &self.firmware_version)?;
        validate_label("container_codec", &self.container_codec)?;
        Ok(())
    }
}

/// One parsed, checked fixed-point DJI SRT telemetry frame sample.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DjiTelemetryFrame {
    /// Monotone `FrameCnt` reported by the aircraft.
    pub frame_cnt: u32,
    /// `DiffTime` in milliseconds when reported.
    pub diff_time_ms: Option<u32>,
    /// Start offset in milliseconds parsed from the SRT timecode (`HH:MM:SS,mmm`).
    pub srt_start_ms: u64,
    /// End offset in milliseconds parsed from the SRT timecode (`HH:MM:SS,mmm`).
    pub srt_end_ms: u64,
    /// Relative altitude above takeoff point in millimeters (`rel_alt * 1000`).
    pub rel_alt_mm: Option<i64>,
    /// Absolute altitude in millimeters (`abs_alt * 1000`, redacted if policy is local-only).
    pub abs_alt_mm: Option<i64>,
    /// Optional raw latitude in microdegrees (`deg * 1_000_000`; `None` when redacted!).
    pub raw_latitude_udeg: Option<i64>,
    /// Optional raw longitude in microdegrees (`deg * 1_000_000`; `None` when redacted!).
    pub raw_longitude_udeg: Option<i64>,
    /// Local relative north offset from first GPS fix in millimeters.
    pub local_north_mm: Option<i64>,
    /// Local relative east offset from first GPS fix in millimeters.
    pub local_east_mm: Option<i64>,
    /// Gimbal yaw angle in millidegrees (`deg * 1000`).
    pub gimbal_yaw_mdeg: Option<i32>,
    /// Gimbal pitch angle in millidegrees (`deg * 1000`).
    pub gimbal_pitch_mdeg: Option<i32>,
    /// Gimbal roll angle in millidegrees (`deg * 1000`).
    pub gimbal_roll_mdeg: Option<i32>,
    /// ISO sensitivity when present.
    pub iso: Option<u32>,
    /// Focal length in hundredths of a millimeter (e.g. `24.00` -> `2400`).
    pub focal_len_centimm: Option<u32>,
}

/// Explicit discontinuity witness when `FrameCnt` jumps (`next > prev + 1`) or corrupt SRT blocks
/// are dropped — never silently interpolated!
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TelemetryGapSpan {
    /// Last valid `FrameCnt` before the gap.
    pub after_frame_cnt: u32,
    /// Next valid `FrameCnt` after the gap.
    pub before_frame_cnt: u32,
    /// Number of missing frames (`before - after - 1`).
    pub missing_frames: u32,
}

/// Terminal outcome of a recorded DJI import job.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DjiImportOutcome {
    /// Complete clip telemetry imported with zero corrupt blocks and zero gaps.
    ImportedComplete,
    /// Partial telemetry imported cleanly; corrupt blocks or `FrameCnt` gaps explicitly recorded.
    ImportedWithGapsOrCorruptBlocks,
    /// Budget ceiling (`MAX_DJI_SRT_FRAMES`) reached; validated prefix preserved.
    BudgetBoundedPartial,
}

impl DjiImportOutcome {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ImportedComplete => 1,
            Self::ImportedWithGapsOrCorruptBlocks => 2,
            Self::BudgetBoundedPartial => 3,
        }
    }
}

/// Immutable, tamper-evident recorded DJI media + telemetry import receipt
/// (`SCHEMA-DOMAIN-DJI-RECORDED-IMPORT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DjiRecordedImportReceipt {
    /// Bound capture mission manifest digest.
    pub manifest_digest: ContentDigest,
    /// Bound planned segment ID inside the manifest.
    pub segment_id: String,
    /// Acting principal label.
    pub principal: String,
    /// Recorded device/firmware tuple.
    pub device_tuple: DjiDeviceTuple,
    /// Immutable SHA-256 of the recorded media container bytes.
    pub media_content_digest: ContentDigest,
    /// Exact byte length of the recorded media file.
    pub media_byte_len: u64,
    /// Immutable SHA-256 of the raw `.SRT` telemetry sidecar bytes.
    pub srt_content_digest: ContentDigest,
    /// Applied GPS disclosure policy.
    pub gps_policy: GpsDisclosurePolicy,
    /// Opaque SHA-256 hash of first raw GPS fix (preserves correlation without leaking coordinates!).
    pub origin_gps_hash: Option<ContentDigest>,
    /// Explicit clock basis warning (`"device_declared_unverified"` — never trusted UTC!).
    pub clock_basis: String,
    /// Explicit outcome.
    pub outcome: DjiImportOutcome,
    /// Total parsed valid telemetry frames.
    pub valid_frame_count: usize,
    /// Count of malformed/unparseable SRT blocks skipped fail-closed.
    pub corrupt_blocks_skipped: usize,
    /// Explicit `FrameCnt` discontinuity witnesses.
    pub gaps: Vec<TelemetryGapSpan>,
    /// Parsed & privacy-projected telemetry frames.
    pub frames: Vec<DjiTelemetryFrame>,
    /// Import timestamp.
    pub imported_at: TimestampNs,
    /// Always `false`: live vendor SDK capture is NOT supported here.
    pub live_sdk_supported: bool,
    /// Always `false`: importer NEVER grants autonomous flight control authority.
    pub grants_flight_control_authority: bool,
    /// Always `false`: recorded import NEVER certifies physical coverage or absence.
    pub grants_effect_authority: bool,
    /// Canonical receipt digest under [`DJI_RECORDED_IMPORT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl DjiRecordedImportReceipt {
    /// Independently verifies digest integrity, privacy redaction invariant, and non-authority flags.
    pub fn verify(&self) -> Result<(), DjiImportError> {
        if self.live_sdk_supported
            || self.grants_flight_control_authority
            || self.grants_effect_authority
            || self.clock_basis != "device_declared_unverified"
        {
            return Err(DjiImportError::ReceiptTampered);
        }
        if self.gps_policy == GpsDisclosurePolicy::RedactedToLocalRelative
            && self
                .frames
                .iter()
                .any(|f| f.raw_latitude_udeg.is_some() || f.raw_longitude_udeg.is_some())
        {
            return Err(DjiImportError::ReceiptTampered);
        }
        if compute_receipt_digest(self) != self.receipt_digest {
            return Err(DjiImportError::ReceiptTampered);
        }
        Ok(())
    }
}

/// Typed fail-closed errors emitted by the recorded DJI importer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DjiImportError {
    /// Caller lacked `CAP-TWIN-DJI-IMPORT-001`.
    Unauthorized(&'static str),
    /// Manifest was not sealed or segment ID was not declared in the manifest.
    ManifestScopeMismatch(&'static str),
    /// Invalid tuple label or zero media size/digest.
    InvalidInput(&'static str),
    /// SRT sidecar exceeded 4 MiB or contained invalid UTF-8 / zero valid frames.
    MalformedSrt(&'static str),
    /// Cooperative cancellation requested.
    Cancelled,
    /// Critical host resource pressure refused import.
    ResourcePressureRefused,
    /// Receipt digest or invariant check failed.
    ReceiptTampered,
}

impl DjiImportError {
    /// Stable registered error ID.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) => "ERR-AUTH-DENIED-001",
            Self::ManifestScopeMismatch(_) => "ERR-PRECONDITION-STALE-001",
            Self::ResourcePressureRefused => "ERR-BUDGET-EXHAUSTED-001",
            Self::Cancelled => "ERR-QUIESCENCE-001",
            Self::InvalidInput(_) | Self::MalformedSrt(_) | Self::ReceiptTampered => {
                "ERR-OP-EXECUTION-FAILED-001"
            }
        }
    }
}

impl fmt::Display for DjiImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.stable_id(), self)
    }
}

impl std::error::Error for DjiImportError {}

/// Parameters for importing one recorded DJI media clip + `.SRT` telemetry sidecar.
#[derive(Clone, Debug)]
pub struct ImportDjiRecordingParams<'a> {
    /// Governing sealed capture mission manifest.
    pub manifest: &'a CaptureMissionManifest,
    /// Declared planned segment ID inside `manifest`.
    pub segment_id: &'a str,
    /// Exact device/firmware compatibility tuple.
    pub device_tuple: DjiDeviceTuple,
    /// Immutable SHA-256 of the recorded media bytes (never mutated or re-encoded).
    pub media_content_digest: ContentDigest,
    /// Exact media file byte length (`>= 1`).
    pub media_byte_len: u64,
    /// Raw `.SRT` telemetry sidecar bytes (treated as hostile!).
    pub srt_bytes: &'a [u8],
    /// GPS coordinate disclosure policy (`RedactedToLocalRelative` by default).
    pub gps_policy: GpsDisclosurePolicy,
    /// Explicit import timestamp.
    pub now: TimestampNs,
    /// Host resource pressure.
    pub pressure: ResourcePressure,
    /// Cooperative cancellation flag.
    pub cancelled: bool,
}

/// Imports and validates one recorded DJI media clip + `.SRT` telemetry sidecar against a sealed
/// [`CaptureMissionManifest`], enforcing capability scope, hostile-byte bounds, GPS redaction,
/// gap preservation, and tamper-evident receipt sealing (`FSS-094`).
pub fn import_dji_recording(
    params: &ImportDjiRecordingParams<'_>,
    authority: &EffectAuthority,
) -> Result<DjiRecordedImportReceipt, DjiImportError> {
    if params.cancelled {
        return Err(DjiImportError::Cancelled);
    }
    if params.pressure == ResourcePressure::Critical {
        return Err(DjiImportError::ResourcePressureRefused);
    }
    if authority.capability != CAP_DJI_RECORDED_IMPORT {
        return Err(DjiImportError::Unauthorized(
            "requires CAP-TWIN-DJI-IMPORT-001",
        ));
    }
    params.manifest.verify().map_err(|_| {
        DjiImportError::ManifestScopeMismatch("manifest failed integrity verification")
    })?;
    if !matches!(
        params.manifest.lifecycle,
        ManifestLifecycleState::SealedForAcquisition
            | ManifestLifecycleState::CompletedWithEvidence
    ) {
        return Err(DjiImportError::ManifestScopeMismatch(
            "manifest must be SealedForAcquisition or CompletedWithEvidence",
        ));
    }
    if !params
        .manifest
        .segments
        .iter()
        .any(|s| s.segment_id == params.segment_id)
    {
        return Err(DjiImportError::ManifestScopeMismatch(
            "segment_id not declared in manifest",
        ));
    }
    params.device_tuple.validate()?;
    if params.media_byte_len == 0 {
        return Err(DjiImportError::InvalidInput("media_byte_len must be >= 1"));
    }
    if params.srt_bytes.is_empty() || params.srt_bytes.len() > MAX_DJI_SRT_BYTES {
        return Err(DjiImportError::MalformedSrt(
            "SRT bytes empty or exceed 4 MiB ceiling",
        ));
    }
    let srt_text = std::str::from_utf8(params.srt_bytes)
        .map_err(|_| DjiImportError::MalformedSrt("SRT payload is not valid UTF-8"))?;

    let mut frames = Vec::new();
    let mut gaps = Vec::new();
    let mut corrupt_blocks = 0_usize;
    let mut budget_hit = false;
    let mut origin_gps: Option<(i64, i64)> = None;
    let mut origin_gps_hash: Option<ContentDigest> = None;
    let mut last_frame_cnt: Option<u32> = None;

    // Split SRT blocks cleanly on double newlines (supporting both CRLF and LF).
    let normalized = srt_text.replace("\r\n", "\n");
    for raw_block in normalized.split("\n\n") {
        let block = raw_block.trim();
        if block.is_empty() {
            continue;
        }
        if frames.len() >= MAX_DJI_SRT_FRAMES {
            budget_hit = true;
            break;
        }
        match parse_dji_srt_block(
            block,
            params.gps_policy,
            &mut origin_gps,
            &mut origin_gps_hash,
        ) {
            Some(frame) => {
                if let Some(prev) = last_frame_cnt {
                    if frame.frame_cnt <= prev {
                        // Non-monotonic / duplicate frame counter treated as corrupt block!
                        corrupt_blocks += 1;
                        continue;
                    }
                    if frame.frame_cnt > prev + 1 {
                        gaps.push(TelemetryGapSpan {
                            after_frame_cnt: prev,
                            before_frame_cnt: frame.frame_cnt,
                            missing_frames: frame.frame_cnt - prev - 1,
                        });
                    }
                }
                last_frame_cnt = Some(frame.frame_cnt);
                frames.push(frame);
            }
            None => {
                corrupt_blocks += 1;
            }
        }
    }

    if frames.is_empty() {
        return Err(DjiImportError::MalformedSrt(
            "zero valid DJI telemetry blocks parsed",
        ));
    }

    let outcome = if budget_hit {
        DjiImportOutcome::BudgetBoundedPartial
    } else if corrupt_blocks > 0 || !gaps.is_empty() {
        DjiImportOutcome::ImportedWithGapsOrCorruptBlocks
    } else {
        DjiImportOutcome::ImportedComplete
    };

    let mut receipt = DjiRecordedImportReceipt {
        manifest_digest: params.manifest.manifest_digest,
        segment_id: params.segment_id.to_owned(),
        principal: authority.principal.clone(),
        device_tuple: params.device_tuple.clone(),
        media_content_digest: params.media_content_digest,
        media_byte_len: params.media_byte_len,
        srt_content_digest: ContentDigest::sha256(params.srt_bytes),
        gps_policy: params.gps_policy,
        origin_gps_hash,
        clock_basis: "device_declared_unverified".to_owned(),
        outcome,
        valid_frame_count: frames.len(),
        corrupt_blocks_skipped: corrupt_blocks,
        gaps,
        frames,
        imported_at: params.now,
        live_sdk_supported: false,
        grants_flight_control_authority: false,
        grants_effect_authority: false,
        receipt_digest: ContentDigest::sha256(b""),
    };
    receipt.receipt_digest = compute_receipt_digest(&receipt);
    Ok(receipt)
}

fn parse_dji_srt_block(
    block: &str,
    gps_policy: GpsDisclosurePolicy,
    origin_gps: &mut Option<(i64, i64)>,
    origin_gps_hash: &mut Option<ContentDigest>,
) -> Option<DjiTelemetryFrame> {
    let mut lines = block.lines();
    let seq_line = lines.next()?.trim();
    let _seq: u32 = seq_line.parse().ok()?;
    let time_line = lines.next()?.trim();
    let (start_str, end_str) = time_line.split_once("-->")?;
    let srt_start_ms = parse_srt_timecode_ms(start_str.trim())?;
    let srt_end_ms = parse_srt_timecode_ms(end_str.trim())?;
    if srt_end_ms < srt_start_ms {
        return None;
    }

    let rest: String = lines.collect::<Vec<_>>().join(" ");
    let frame_cnt = extract_u32_after(&rest, "FrameCnt:")?;
    let diff_time_ms = extract_u32_after(&rest, "DiffTime:");
    let iso = extract_bracket_u32(&rest, "iso:");
    let focal_len_centimm = extract_bracket_scaled_u32(&rest, "focal_len:", 100);

    let raw_lat = extract_bracket_scaled_i64(&rest, "latitude:", 1_000_000)
        .filter(|v| (-90_000_000..=90_000_000).contains(v));
    let raw_lon = extract_bracket_scaled_i64(&rest, "longitude:", 1_000_000)
        .filter(|v| (-180_000_000..=180_000_000).contains(v));

    let rel_alt_mm = extract_key_scaled_i64(&rest, "rel_alt:", 1_000);
    let abs_alt_raw = extract_key_scaled_i64(&rest, "abs_alt:", 1_000);
    let gimbal_yaw_mdeg =
        extract_key_scaled_i64(&rest, "gb_yaw:", 1_000).and_then(|v| i32::try_from(v).ok());
    let gimbal_pitch_mdeg =
        extract_key_scaled_i64(&rest, "gb_pitch:", 1_000).and_then(|v| i32::try_from(v).ok());
    let gimbal_roll_mdeg =
        extract_key_scaled_i64(&rest, "gb_roll:", 1_000).and_then(|v| i32::try_from(v).ok());

    let (local_north_mm, local_east_mm) = match (raw_lat, raw_lon) {
        (Some(lat), Some(lon)) => {
            let (lat0, lon0) = match *origin_gps {
                Some(pair) => pair,
                None => {
                    *origin_gps = Some((lat, lon));
                    let mut enc = CanonicalEncoder::new();
                    enc.text(DJI_RECORDED_IMPORT_DOMAIN);
                    enc.text("origin_gps");
                    enc.i128(i128::from(lat));
                    enc.i128(i128::from(lon));
                    *origin_gps_hash = Some(ContentDigest::sha256(&enc.finish()));
                    (lat, lon)
                }
            };
            // Deterministic equirectangular local approximation: 1 microdegree lat ~= 111.32 mm.
            let d_north = (lat - lat0).saturating_mul(111);
            let d_east = (lon - lon0).saturating_mul(111);
            (Some(d_north), Some(d_east))
        }
        _ => (None, None),
    };

    let (raw_latitude_udeg, raw_longitude_udeg, abs_alt_mm) = match gps_policy {
        GpsDisclosurePolicy::RedactedToLocalRelative => (None, None, None),
        GpsDisclosurePolicy::OwnerApprovedAbsolute => (raw_lat, raw_lon, abs_alt_raw),
    };

    Some(DjiTelemetryFrame {
        frame_cnt,
        diff_time_ms,
        srt_start_ms,
        srt_end_ms,
        rel_alt_mm,
        abs_alt_mm,
        raw_latitude_udeg,
        raw_longitude_udeg,
        local_north_mm,
        local_east_mm,
        gimbal_yaw_mdeg,
        gimbal_pitch_mdeg,
        gimbal_roll_mdeg,
        iso,
        focal_len_centimm,
    })
}

fn parse_srt_timecode_ms(tc: &str) -> Option<u64> {
    let (hms, ms_str) = tc.split_once(',').or_else(|| tc.split_once('.'))?;
    let mut parts = hms.split(':');
    let h: u64 = parts.next()?.parse().ok()?;
    let m: u64 = parts.next()?.parse().ok()?;
    let s: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || m >= 60 || s >= 60 {
        return None;
    }
    let ms: u64 = ms_str.parse().ok()?;
    if ms >= 1000 {
        return None;
    }
    h.checked_mul(3_600_000)?
        .checked_add(m * 60_000)?
        .checked_add(s * 1_000)?
        .checked_add(ms)
}

fn extract_u32_after(text: &str, needle: &str) -> Option<u32> {
    let pos = text.find(needle)? + needle.len();
    let digits: String = text[pos..]
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

fn extract_bracket_u32(text: &str, key: &str) -> Option<u32> {
    extract_u32_after(text, key)
}

fn extract_bracket_scaled_u32(text: &str, key: &str, scale: i64) -> Option<u32> {
    let val = extract_key_scaled_i64(text, key, scale)?;
    u32::try_from(val).ok()
}

fn extract_bracket_scaled_i64(text: &str, key: &str, scale: i64) -> Option<i64> {
    extract_key_scaled_i64(text, key, scale)
}

fn extract_key_scaled_i64(text: &str, key: &str, scale: i64) -> Option<i64> {
    let pos = text.find(key)? + key.len();
    let trimmed = text[pos..].trim_start();
    let token: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_digit() || matches!(c, '-' | '+' | '.'))
        .collect();
    parse_fixed_decimal_i64(&token, scale)
}

/// Exact integer decimal parser (e.g. `"-122.084057"` with `scale=1_000_000` -> `-122_084_057`)
/// with ZERO IEEE-754 floating-point rounding!
fn parse_fixed_decimal_i64(token: &str, scale: i64) -> Option<i64> {
    if token.is_empty() {
        return None;
    }
    let (neg, unsigned) = if let Some(r) = token.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = token.strip_prefix('+') {
        (false, r)
    } else {
        (false, token)
    };
    let (int_str, frac_str) = match unsigned.split_once('.') {
        Some((i, f)) => (i, f),
        None => (unsigned, ""),
    };
    if int_str.is_empty() || !int_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !frac_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let int_part: i64 = int_str.parse().ok()?;
    let mut frac_val: i64 = 0;
    let mut div: i64 = scale;
    for b in frac_str.bytes() {
        if div < 10 {
            break;
        }
        div /= 10;
        frac_val = frac_val.checked_add(i64::from(b - b'0').checked_mul(div)?)?;
    }
    let magnitude = int_part.checked_mul(scale)?.checked_add(frac_val)?;
    if neg {
        magnitude.checked_neg()
    } else {
        Some(magnitude)
    }
}

fn validate_label(field: &'static str, s: &str) -> Result<(), DjiImportError> {
    if s.is_empty() || s.len() > MAX_DJI_TUPLE_LABEL_BYTES || s.chars().any(char::is_control) {
        return Err(DjiImportError::InvalidInput(field));
    }
    Ok(())
}

fn compute_receipt_digest(r: &DjiRecordedImportReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(DJI_RECORDED_IMPORT_DOMAIN);
    e.digest(r.manifest_digest);
    e.text(&r.segment_id);
    e.text(&r.principal);
    e.text(&r.device_tuple.model_name);
    e.text(&r.device_tuple.firmware_version);
    e.text(&r.device_tuple.container_codec);
    e.digest(r.media_content_digest);
    e.u64(r.media_byte_len);
    e.digest(r.srt_content_digest);
    e.u8(r.gps_policy.tag());
    match r.origin_gps_hash {
        Some(d) => {
            e.bool(true);
            e.digest(d);
        }
        None => e.bool(false),
    }
    e.text(&r.clock_basis);
    e.u8(r.outcome.tag());
    e.u64(r.valid_frame_count as u64);
    e.u64(r.corrupt_blocks_skipped as u64);
    e.u64(r.gaps.len() as u64);
    for g in &r.gaps {
        e.u32(g.after_frame_cnt);
        e.u32(g.before_frame_cnt);
        e.u32(g.missing_frames);
    }
    e.u64(r.frames.len() as u64);
    for f in &r.frames {
        e.u32(f.frame_cnt);
        encode_opt_u32(&mut e, f.diff_time_ms);
        e.u64(f.srt_start_ms);
        e.u64(f.srt_end_ms);
        encode_opt_i64(&mut e, f.rel_alt_mm);
        encode_opt_i64(&mut e, f.abs_alt_mm);
        encode_opt_i64(&mut e, f.raw_latitude_udeg);
        encode_opt_i64(&mut e, f.raw_longitude_udeg);
        encode_opt_i64(&mut e, f.local_north_mm);
        encode_opt_i64(&mut e, f.local_east_mm);
        encode_opt_i32(&mut e, f.gimbal_yaw_mdeg);
        encode_opt_i32(&mut e, f.gimbal_pitch_mdeg);
        encode_opt_i32(&mut e, f.gimbal_roll_mdeg);
        encode_opt_u32(&mut e, f.iso);
        encode_opt_u32(&mut e, f.focal_len_centimm);
    }
    e.i128(r.imported_at.0);
    e.bool(r.live_sdk_supported);
    e.bool(r.grants_flight_control_authority);
    e.bool(r.grants_effect_authority);
    ContentDigest::sha256(&e.finish())
}

fn encode_opt_u32(e: &mut CanonicalEncoder, v: Option<u32>) {
    match v {
        Some(n) => {
            e.bool(true);
            e.u32(n);
        }
        None => e.bool(false),
    }
}

fn encode_opt_i32(e: &mut CanonicalEncoder, v: Option<i32>) {
    match v {
        Some(n) => {
            e.bool(true);
            e.i128(i128::from(n));
        }
        None => e.bool(false),
    }
}

fn encode_opt_i64(e: &mut CanonicalEncoder, v: Option<i64>) {
    match v {
        Some(n) => {
            e.bool(true);
            e.i128(i128::from(n));
        }
        None => e.bool(false),
    }
}
