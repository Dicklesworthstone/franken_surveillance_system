#![forbid(unsafe_code)]
//! Pure-Rust deterministic UVC 1.1/1.5 mode negotiation, bandwidth bounding,
//! `VS_PROBE_CONTROL`/`VS_COMMIT_CONTROL` binary wire codec, firmware-clamp verification,
//! and `INV-008` audio-off enforcement (`FSS-039` / `fss-x4a.10.2`; `INV-003`, `INV-005`,
//! `INV-008`, `INV-016`, `INV-024`).
//!
//! ## Architectural guarantees
//!
//! - **100% Pure Safe Rust:** Enforces `forbid(unsafe_code)`, zero FFI/libv4l/FFmpeg,
//!   zero floating-point rounding ambiguity (rational 100ns frame intervals & `u128` checked math).
//! - **Two-phase probe -> verify -> commit:** Distinguishes `StagedProbe` (policy-admitted
//!   probe payload, not yet acknowledged by hardware) from `CommittedMode` (device probe
//!   reply verified against owner policy, commit wire bytes sealed).
//! - **Anti-downgrade & anti-OOM firmware clamp checks:** Hostile or buggy camera firmware
//!   cannot silently switch format/frame index, degrade FPS outside policy tolerance, or
//!   inflate `dwMaxVideoFrameSize` past memory or USB bandwidth ceilings.
//! - **`INV-008` hard audio-off lock:** Video mode negotiation NEVER enables sibling UAC
//!   audio interfaces (`audio_capture_enabled = false`, `audio_off_verified = true`).
//! - **Explicit negative evidence (`INV-005`):** When zero device modes satisfy policy,
//!   emits `UvcNegotiationOutcome::NoCompatibleMode` with complete per-mode rejection audit.

use std::collections::BTreeSet;
use std::fmt;

use fss_core::effect::EffectAuthority;
use fss_core::{CanonicalEncoder, ContentDigest, ResourcePressure, TimestampNs};

use crate::adapter_uvc::{
    ADP_UVC_GENERATION, ADP_UVC_MAX_BANDWIDTH_BYTES_PER_SEC, ADP_UVC_ROW_ID,
    UvcAudioInterfaceState, UvcDeviceRecord, UvcHardwareIdentity, UvcModeTuple, UvcPixelFormat,
};

/// Registered digest domain for UVC mode negotiation receipts
/// (`SCHEMA-DOMAIN-UVC-MODE-NEGOTIATION-001`).
pub const UVC_MODE_NEGOTIATION_RECEIPT_DOMAIN: &str = "fss.uvc.mode_negotiation_receipt.v1";

/// Exact capability required to negotiate a UVC capture mode.
pub const CAP_UVC_NEGOTIATE: &str = "CAP-UVC-NEGOTIATE-001";

/// Standard UVC 1.1 `VS_PROBE_CONTROL` / `VS_COMMIT_CONTROL` binary payload size (bytes).
pub const UVC11_PROBE_COMMIT_LEN: usize = 34;

/// Standard UVC 1.5 `VS_PROBE_CONTROL` / `VS_COMMIT_CONTROL` binary payload size (bytes).
pub const UVC15_PROBE_COMMIT_LEN: usize = 48;

/// Hard upper bound on single-frame buffer size admitted by mode negotiation (16 MiB).
pub const MAX_NEGOTIATED_FRAME_BYTES: u32 = 16 * 1024 * 1024;

/// Hard upper bound on USB payload transfer chunk size admitted by mode negotiation (64 KiB).
pub const MAX_USB_PAYLOAD_TRANSFER_BYTES: u32 = 64 * 1024;

/// Hard ceiling on `UvcModePolicy` candidate mode audits retained in one receipt.
pub const MAX_MODE_REJECTIONS_RECORDED: usize = 64;

/// Standard UVC specification revision for the binary probe/commit control block.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum UvcControlRevision {
    /// UVC 1.1 34-byte `VS_PROBE_CONTROL` / `VS_COMMIT_CONTROL`.
    Uvc11,
    /// UVC 1.5 48-byte `VS_PROBE_CONTROL` / `VS_COMMIT_CONTROL`.
    Uvc15,
}

impl UvcControlRevision {
    /// Wire length in bytes.
    #[must_use]
    pub const fn wire_len(self) -> usize {
        match self {
            Self::Uvc11 => UVC11_PROBE_COMMIT_LEN,
            Self::Uvc15 => UVC15_PROBE_COMMIT_LEN,
        }
    }

    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Uvc11 => 1,
            Self::Uvc15 => 2,
        }
    }
}

/// Pure-Rust representation of USB Video Class 1.1 (34-byte) and 1.5 (48-byte)
/// `VS_PROBE_CONTROL` / `VS_COMMIT_CONTROL` binary wire payloads (USB UVC 1.5 Table 4-75).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UvcProbeCommitControl {
    /// Protocol control revision (`Uvc11` = 34 bytes, `Uvc15` = 48 bytes).
    pub revision: UvcControlRevision,
    /// Bitfield indicating which fields should be kept fixed (`bmHint`).
    pub bm_hint: u16,
    /// 1-based video format descriptor index (`bFormatIndex`).
    pub format_index: u8,
    /// 1-based video frame descriptor index (`bFrameIndex`).
    pub frame_index: u8,
    /// Frame interval in 100-nanosecond ticks (`dwFrameInterval`).
    pub frame_interval_100ns: u32,
    /// Key frame rate in key-frame per video-frame units (`wKeyFrameRate`).
    pub key_frame_rate: u16,
    /// PFrame rate in PFrame/key frame units (`wPFrameRate`).
    pub p_frame_rate: u16,
    /// Compression quality (`wCompQuality`, 0..=10_000).
    pub comp_quality: u16,
    /// Window size for average bit rate (`wCompWindowSize`).
    pub comp_window_size: u16,
    /// Internal video streaming interface latency in ms (`wDelay`).
    pub delay_ms: u16,
    /// Maximum video frame or codec-specific segment size in bytes (`dwMaxVideoFrameSize`).
    pub max_video_frame_size: u32,
    /// Maximum number of bytes the device can transmit/receive in a single payload transfer (`dwMaxPayloadTransferSize`).
    pub max_payload_transfer_size: u32,
    /// Device clock frequency in Hz (`dwClockFrequency`, UVC 1.1+).
    pub clock_frequency_hz: u32,
    /// Framing info bitmask (`bmFramingInfo`, UVC 1.1+).
    pub framing_info: u8,
    /// Preferred payload format version (`bPreferedVersion`, UVC 1.1+).
    pub preferred_version: u8,
    /// Minimum supported payload format version (`bMinVersion`, UVC 1.1+).
    pub min_version: u8,
    /// Maximum supported payload format version (`bMaxVersion`, UVC 1.1+).
    pub max_version: u8,
    /// UVC 1.5 stream usage (`bUsage`).
    pub usage: u8,
    /// UVC 1.5 luma bit depth minus 8 (`bBitDepthLuma`).
    pub bit_depth_luma: u8,
    /// UVC 1.5 settings bitfield (`bmSettings`).
    pub settings: u8,
    /// UVC 1.5 max reference frames plus 1 (`bMaxNumberOfRefFramesPlus1`).
    pub max_ref_frames_plus_1: u8,
    /// UVC 1.5 rate control modes (`bmRateControlModes`).
    pub rate_control_modes: u16,
    /// UVC 1.5 stream layout (`bmLayoutPerStream`).
    pub layout_per_stream: u64,
}

impl UvcProbeCommitControl {
    /// Serializes this control block into exact little-endian UVC 1.1 (34-byte) or
    /// UVC 1.5 (48-byte) wire bytes.
    #[must_use]
    pub fn encode_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.revision.wire_len());
        out.extend_from_slice(&self.bm_hint.to_le_bytes());
        out.push(self.format_index);
        out.push(self.frame_index);
        out.extend_from_slice(&self.frame_interval_100ns.to_le_bytes());
        out.extend_from_slice(&self.key_frame_rate.to_le_bytes());
        out.extend_from_slice(&self.p_frame_rate.to_le_bytes());
        out.extend_from_slice(&self.comp_quality.to_le_bytes());
        out.extend_from_slice(&self.comp_window_size.to_le_bytes());
        out.extend_from_slice(&self.delay_ms.to_le_bytes());
        out.extend_from_slice(&self.max_video_frame_size.to_le_bytes());
        out.extend_from_slice(&self.max_payload_transfer_size.to_le_bytes());
        out.extend_from_slice(&self.clock_frequency_hz.to_le_bytes());
        out.push(self.framing_info);
        out.push(self.preferred_version);
        out.push(self.min_version);
        out.push(self.max_version);
        if self.revision == UvcControlRevision::Uvc15 {
            out.push(self.usage);
            out.push(self.bit_depth_luma);
            out.push(self.settings);
            out.push(self.max_ref_frames_plus_1);
            out.extend_from_slice(&self.rate_control_modes.to_le_bytes());
            out.extend_from_slice(&self.layout_per_stream.to_le_bytes());
        }
        debug_assert_eq!(out.len(), self.revision.wire_len());
        out
    }

    /// Parses untrusted/hostile firmware `VS_PROBE_CONTROL` / `VS_COMMIT_CONTROL` wire bytes.
    ///
    /// Accepts ONLY exact 34-byte (UVC 1.1) or 48-byte (UVC 1.5) payloads with non-zero
    /// format/frame indices, valid 1..=240 fps frame interval, and non-zero frame/payload sizes.
    pub fn decode_wire(bytes: &[u8]) -> Result<Self, UvcModeNegotiationError> {
        let revision = match bytes.len() {
            UVC11_PROBE_COMMIT_LEN => UvcControlRevision::Uvc11,
            UVC15_PROBE_COMMIT_LEN => UvcControlRevision::Uvc15,
            _ => {
                return Err(UvcModeNegotiationError::MalformedControlPayload(
                    "VS_PROBE/COMMIT payload must be exactly 34 (UVC 1.1) or 48 (UVC 1.5) bytes",
                ));
            }
        };

        let bm_hint = u16::from_le_bytes([bytes[0], bytes[1]]);
        let format_index = bytes[2];
        let frame_index = bytes[3];
        let frame_interval_100ns = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let key_frame_rate = u16::from_le_bytes([bytes[8], bytes[9]]);
        let p_frame_rate = u16::from_le_bytes([bytes[10], bytes[11]]);
        let comp_quality = u16::from_le_bytes([bytes[12], bytes[13]]);
        let comp_window_size = u16::from_le_bytes([bytes[14], bytes[15]]);
        let delay_ms = u16::from_le_bytes([bytes[16], bytes[17]]);
        let max_video_frame_size = u32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
        let max_payload_transfer_size =
            u32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
        let clock_frequency_hz = u32::from_le_bytes([bytes[26], bytes[27], bytes[28], bytes[29]]);
        let framing_info = bytes[30];
        let preferred_version = bytes[31];
        let min_version = bytes[32];
        let max_version = bytes[33];

        let (
            usage,
            bit_depth_luma,
            settings,
            max_ref_frames_plus_1,
            rate_control_modes,
            layout_per_stream,
        ) = if revision == UvcControlRevision::Uvc15 {
            (
                bytes[34],
                bytes[35],
                bytes[36],
                bytes[37],
                u16::from_le_bytes([bytes[38], bytes[39]]),
                u64::from_le_bytes([
                    bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46],
                    bytes[47],
                ]),
            )
        } else {
            (0, 0, 0, 0, 0, 0)
        };

        if format_index == 0 || frame_index == 0 {
            return Err(UvcModeNegotiationError::MalformedControlPayload(
                "bFormatIndex and bFrameIndex must be >= 1",
            ));
        }
        if !(41_666..=10_000_000).contains(&frame_interval_100ns) {
            return Err(UvcModeNegotiationError::MalformedControlPayload(
                "dwFrameInterval outside 1..=240 fps UVC range",
            ));
        }
        if max_video_frame_size == 0 || max_payload_transfer_size == 0 {
            return Err(UvcModeNegotiationError::MalformedControlPayload(
                "dwMaxVideoFrameSize and dwMaxPayloadTransferSize must be non-zero",
            ));
        }
        if comp_quality > 10_000 {
            return Err(UvcModeNegotiationError::MalformedControlPayload(
                "wCompQuality exceeds UVC 10_000 ceiling",
            ));
        }

        Ok(Self {
            revision,
            bm_hint,
            format_index,
            frame_index,
            frame_interval_100ns,
            key_frame_rate,
            p_frame_rate,
            comp_quality,
            comp_window_size,
            delay_ms,
            max_video_frame_size,
            max_payload_transfer_size,
            clock_frequency_hz,
            framing_info,
            preferred_version,
            min_version,
            max_version,
            usage,
            bit_depth_luma,
            settings,
            max_ref_frames_plus_1,
            rate_control_modes,
            layout_per_stream,
        })
    }

    /// SHA-256 digest of the canonical wire payload.
    #[must_use]
    pub fn wire_digest(&self) -> ContentDigest {
        ContentDigest::sha256(&self.encode_wire())
    }
}

/// Computes an exact conservative upper-bound single-frame byte size for a UVC mode tuple
/// using checked integer arithmetic (never under-estimates uncompressed frame size).
pub fn conservative_frame_bytes(mode: UvcModeTuple) -> Result<u32, UvcModeNegotiationError> {
    mode.validate()
        .map_err(|_| UvcModeNegotiationError::InvalidPolicy("invalid UVC mode tuple"))?;
    let pixels = u64::from(mode.width)
        .checked_mul(u64::from(mode.height))
        .ok_or(UvcModeNegotiationError::ArithmeticOverflow)?;
    let bytes = match mode.format {
        UvcPixelFormat::Yuyv422 => pixels
            .checked_mul(2)
            .ok_or(UvcModeNegotiationError::ArithmeticOverflow)?,
        UvcPixelFormat::Nv12 => pixels
            .checked_mul(3)
            .ok_or(UvcModeNegotiationError::ArithmeticOverflow)?
            .div_ceil(2),
        // Conservative worst-case compressed frame sizes when device does not declare a tighter bound:
        // MJPEG <= 4 bits/pixel (0.5 B/px), H.264 peak IDR <= 2 bits/pixel (0.25 B/px).
        UvcPixelFormat::Mjpeg => pixels.div_ceil(2).max(4096),
        UvcPixelFormat::H264 => pixels.div_ceil(4).max(4096),
    };
    u32::try_from(bytes).map_err(|_| UvcModeNegotiationError::ArithmeticOverflow)
}

/// Computes exact conservative bandwidth in bytes/sec for `frame_bytes` at `frame_interval_100ns`
/// using integer `u128` ceiling division (`ceil(frame_bytes * 10_000_000 / frame_interval_100ns)`).
pub fn estimate_bandwidth_bytes_per_sec(
    frame_bytes: u32,
    frame_interval_100ns: u32,
) -> Result<u64, UvcModeNegotiationError> {
    if frame_bytes == 0 || frame_interval_100ns == 0 {
        return Err(UvcModeNegotiationError::InvalidPolicy(
            "frame_bytes and frame_interval_100ns must be non-zero",
        ));
    }
    let numerator = u128::from(frame_bytes)
        .checked_mul(10_000_000_u128)
        .ok_or(UvcModeNegotiationError::ArithmeticOverflow)?;
    let bps = numerator.div_ceil(u128::from(frame_interval_100ns));
    u64::try_from(bps).map_err(|_| UvcModeNegotiationError::ArithmeticOverflow)
}

/// Owner-declared deterministic UVC mode selection and firmware-clamp safety policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UvcModePolicy {
    /// Non-zero immutable policy generation.
    pub policy_generation: u64,
    /// Target UVC control revision (`Uvc11` or `Uvc15`).
    pub control_revision: UvcControlRevision,
    /// Ordered preference list of allowed pixel formats (first = most preferred; non-empty, unique).
    pub preferred_formats: Vec<UvcPixelFormat>,
    /// Minimum admitted frame width (`16..=7680`).
    pub min_width: u16,
    /// Maximum admitted frame width (`min_width..=7680`).
    pub max_width: u16,
    /// Minimum admitted frame height (`16..=4320`).
    pub min_height: u16,
    /// Maximum admitted frame height (`min_height..=4320`).
    pub max_height: u16,
    /// Target preferred frame width for deterministic closest-resolution tie-breaking.
    pub target_width: u16,
    /// Target preferred frame height for deterministic closest-resolution tie-breaking.
    pub target_height: u16,
    /// Minimum admitted frame interval in 100ns ticks (highest admitted FPS).
    pub min_interval_100ns: u32,
    /// Maximum admitted frame interval in 100ns ticks (lowest admitted FPS).
    pub max_interval_100ns: u32,
    /// Hard USB bandwidth ceiling in bytes/sec (`1..=ADP_UVC_MAX_BANDWIDTH_BYTES_PER_SEC`).
    pub max_bandwidth_bytes_per_sec: u64,
    /// Hard single-frame buffer ceiling in bytes (`1024..=MAX_NEGOTIATED_FRAME_BYTES`).
    pub max_frame_bytes: u32,
    /// Hard single USB payload transfer chunk ceiling in bytes (`512..=MAX_USB_PAYLOAD_TRANSFER_BYTES`).
    pub max_payload_transfer_bytes: u32,
    /// Maximum allowed percentage increase in firmware-returned `dwFrameInterval` (0..=50).
    /// `0` enforces zero silent FPS downgrade by camera firmware.
    pub max_firmware_interval_relaxation_pct: u8,
    /// `INV-008`: MUST be `true` for video-only UVC negotiation; disabling audio-off lock is refused.
    pub require_audio_off: bool,
}

impl UvcModePolicy {
    /// Validates every policy bound fail-closed.
    pub fn validate(&self) -> Result<(), UvcModeNegotiationError> {
        if self.policy_generation == 0 {
            return Err(UvcModeNegotiationError::InvalidGeneration);
        }
        if !self.require_audio_off {
            return Err(UvcModeNegotiationError::AudioOptInRequired);
        }
        if self.preferred_formats.is_empty() || self.preferred_formats.len() > 4 {
            return Err(UvcModeNegotiationError::InvalidPolicy(
                "preferred_formats must contain 1..=4 unique formats",
            ));
        }
        let mut seen = BTreeSet::new();
        for f in &self.preferred_formats {
            if !seen.insert(*f) {
                return Err(UvcModeNegotiationError::InvalidPolicy(
                    "preferred_formats contains duplicate format",
                ));
            }
        }
        if self.min_width < 16
            || self.max_width > 7680
            || self.min_width > self.max_width
            || self.min_height < 16
            || self.max_height > 4320
            || self.min_height > self.max_height
        {
            return Err(UvcModeNegotiationError::InvalidPolicy(
                "resolution bounds outside 16..=7680 x 16..=4320",
            ));
        }
        if !(self.min_width..=self.max_width).contains(&self.target_width)
            || !(self.min_height..=self.max_height).contains(&self.target_height)
        {
            return Err(UvcModeNegotiationError::InvalidPolicy(
                "target resolution outside min..=max bounds",
            ));
        }
        if self.min_interval_100ns < 41_666
            || self.max_interval_100ns > 10_000_000
            || self.min_interval_100ns > self.max_interval_100ns
        {
            return Err(UvcModeNegotiationError::InvalidPolicy(
                "frame interval bounds outside 1..=240 fps",
            ));
        }
        if self.max_bandwidth_bytes_per_sec == 0
            || self.max_bandwidth_bytes_per_sec > ADP_UVC_MAX_BANDWIDTH_BYTES_PER_SEC
        {
            return Err(UvcModeNegotiationError::InvalidPolicy(
                "max_bandwidth_bytes_per_sec outside 1..=ADP_UVC_MAX_BANDWIDTH_BYTES_PER_SEC",
            ));
        }
        if !(1024..=MAX_NEGOTIATED_FRAME_BYTES).contains(&self.max_frame_bytes) {
            return Err(UvcModeNegotiationError::InvalidPolicy(
                "max_frame_bytes outside 1024..=16MiB",
            ));
        }
        if !(512..=MAX_USB_PAYLOAD_TRANSFER_BYTES).contains(&self.max_payload_transfer_bytes) {
            return Err(UvcModeNegotiationError::InvalidPolicy(
                "max_payload_transfer_bytes outside 512..=64KiB",
            ));
        }
        if self.max_firmware_interval_relaxation_pct > 50 {
            return Err(UvcModeNegotiationError::InvalidPolicy(
                "max_firmware_interval_relaxation_pct exceeds 50%",
            ));
        }
        Ok(())
    }

    /// Canonical SHA-256 policy digest.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text("fss.uvc.mode_policy.v1");
        e.u64(self.policy_generation);
        e.u8(self.control_revision.tag());
        e.u64(self.preferred_formats.len() as u64);
        for f in &self.preferred_formats {
            e.u8(f.tag());
        }
        e.u32(u32::from(self.min_width));
        e.u32(u32::from(self.max_width));
        e.u32(u32::from(self.min_height));
        e.u32(u32::from(self.max_height));
        e.u32(u32::from(self.target_width));
        e.u32(u32::from(self.target_height));
        e.u32(self.min_interval_100ns);
        e.u32(self.max_interval_100ns);
        e.u64(self.max_bandwidth_bytes_per_sec);
        e.u32(self.max_frame_bytes);
        e.u32(self.max_payload_transfer_bytes);
        e.u8(self.max_firmware_interval_relaxation_pct);
        e.bool(self.require_audio_off);
        ContentDigest::sha256(&e.finish())
    }
}

/// Explicit per-candidate rejection reason preserved for auditability and negative evidence.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ModeRejectionReason {
    /// Candidate mode failed UVC physical/interval bounds.
    InvalidTuple,
    /// Pixel format is not present in owner `preferred_formats`.
    FormatDisallowed,
    /// Width or height is outside owner `min..=max` bounds.
    ResolutionOutOfBounds,
    /// Frame interval (FPS) is outside owner `min_interval_100ns..=max_interval_100ns`.
    FrameIntervalOutOfBounds,
    /// Single-frame byte size exceeds `max_frame_bytes`.
    FrameSizeExceedsBudget,
    /// Conservative bandwidth exceeds `max_bandwidth_bytes_per_sec`.
    BandwidthCeilingExceeded,
}

impl ModeRejectionReason {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::InvalidTuple => 1,
            Self::FormatDisallowed => 2,
            Self::ResolutionOutOfBounds => 3,
            Self::FrameIntervalOutOfBounds => 4,
            Self::FrameSizeExceedsBudget => 5,
            Self::BandwidthCeilingExceeded => 6,
        }
    }
}

/// One candidate mode rejected during deterministic selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RejectedUvcMode {
    /// Candidate tuple evaluated.
    pub mode: UvcModeTuple,
    /// Exact primary reason this candidate was rejected.
    pub reason: ModeRejectionReason,
}

/// Specific reason a camera firmware's `GET_CUR(VS_PROBE_CONTROL)` reply was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirmwareClampViolation {
    /// Firmware switched `bFormatIndex` or `bFrameIndex` away from the staged selection.
    FormatOrFrameIndexMutated,
    /// Firmware clamped `dwFrameInterval` outside owner policy or relaxation tolerance.
    IntervalClampedOutOfPolicy,
    /// Firmware inflated `dwMaxVideoFrameSize` above `policy.max_frame_bytes`.
    MaxVideoFrameSizeExceeded,
    /// Firmware frame size + interval exceeds `policy.max_bandwidth_bytes_per_sec`.
    EffectiveBandwidthExceeded,
    /// Firmware `dwMaxPayloadTransferSize` exceeds `policy.max_payload_transfer_bytes`.
    PayloadTransferSizeExceeded,
    /// Firmware replied with a different UVC control revision than requested.
    ControlRevisionMismatch,
}

impl FirmwareClampViolation {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::FormatOrFrameIndexMutated => 1,
            Self::IntervalClampedOutOfPolicy => 2,
            Self::MaxVideoFrameSizeExceeded => 3,
            Self::EffectiveBandwidthExceeded => 4,
            Self::PayloadTransferSizeExceeded => 5,
            Self::ControlRevisionMismatch => 6,
        }
    }
}

/// Explicit non-collapsed terminal or intermediate state of UVC mode negotiation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UvcNegotiationOutcome {
    /// Mode selected and probe payload staged; awaiting hardware probe verification (NOT committed).
    StagedProbe,
    /// Hardware probe response verified against policy and commit payload sealed.
    CommittedMode,
    /// Zero advertised modes satisfied owner policy (honest negative evidence).
    NoCompatibleMode,
    /// Hardware firmware clamped the probe reply outside owner safety/bandwidth bounds.
    FirmwareClampRejected,
    /// Cooperatively cancelled prior to commit (no orphan hardware state).
    Cancelled,
}

impl UvcNegotiationOutcome {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::StagedProbe => 1,
            Self::CommittedMode => 2,
            Self::NoCompatibleMode => 3,
            Self::FirmwareClampRejected => 4,
            Self::Cancelled => 5,
        }
    }
}

/// Explicit staged probe handle produced by Phase 1 (`stage_probe`) before hardware commit.
///
/// Holding a `StagedUvcProbe` does NOT grant live capture authority; the caller must
/// exchange `probe_wire_bytes` with the UVC device and pass the returned bytes through
/// [`commit_verified_probe_reply`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedUvcProbe {
    /// Policy digest governing this staged negotiation.
    pub policy_digest: ContentDigest,
    /// Policy generation bound at probe staging.
    pub policy_generation: u64,
    /// Immutable monotonic stream generation pinned to this negotiation.
    pub stream_generation: u64,
    /// Acting principal.
    pub principal: String,
    /// Bound hardware identity tuple.
    pub hardware: UvcHardwareIdentity,
    /// Observed audio state from enumeration (`INV-008`).
    pub audio_state: UvcAudioInterfaceState,
    /// Selected deterministic mode tuple.
    pub selected_mode: UvcModeTuple,
    /// Estimated conservative bandwidth (bytes/sec) for the selected mode.
    pub estimated_bandwidth_bytes_per_sec: u64,
    /// Exact staged `VS_PROBE_CONTROL` control struct.
    pub staged_probe: UvcProbeCommitControl,
    /// Rejected candidate modes preserved for the final receipt.
    pub rejected_modes: Vec<RejectedUvcMode>,
    /// Timestamp when probe was staged.
    pub staged_at: TimestampNs,
}

impl StagedUvcProbe {
    /// Returns the exact UVC binary wire bytes to send via `SET_CUR(VS_PROBE_CONTROL)`.
    #[must_use]
    pub fn probe_wire_bytes(&self) -> Vec<u8> {
        self.staged_probe.encode_wire()
    }
}

/// Immutable, tamper-evident UVC mode negotiation receipt
/// (`SCHEMA-DOMAIN-UVC-MODE-NEGOTIATION-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UvcModeNegotiationReceipt {
    /// Adapter row ID (`ADP-UVC-001`).
    pub adapter_row_id: String,
    /// Pinned adapter generation (`gen:fss1:adapters-v1`).
    pub adapter_generation: String,
    /// Governing policy digest.
    pub policy_digest: ContentDigest,
    /// Governing policy generation.
    pub policy_generation: u64,
    /// Immutable stream generation bound to this mode contract.
    pub stream_generation: u64,
    /// Acting principal.
    pub principal: String,
    /// Evaluation timestamp.
    pub evaluated_at: TimestampNs,
    /// Bound hardware identity (with SHA-256 `serial_hash`, never raw serial).
    pub hardware: UvcHardwareIdentity,
    /// Explicit non-collapsed outcome.
    pub outcome: UvcNegotiationOutcome,
    /// Selected mode tuple (if compatible mode existed).
    pub selected_mode: Option<UvcModeTuple>,
    /// Staged probe wire digest (if probe was staged).
    pub probe_digest: Option<ContentDigest>,
    /// Verified committed control block (ONLY `Some` when `outcome == CommittedMode`).
    pub committed_control: Option<UvcProbeCommitControl>,
    /// Verified committed wire digest (ONLY `Some` when `outcome == CommittedMode`).
    pub commit_digest: Option<ContentDigest>,
    /// Effective negotiated bandwidth in bytes/sec (ONLY `Some` when `selected_mode` exists).
    pub effective_bandwidth_bytes_per_sec: Option<u64>,
    /// Specific firmware clamp violation (ONLY `Some` when `outcome == FirmwareClampRejected`).
    pub firmware_clamp_violation: Option<FirmwareClampViolation>,
    /// Bounded candidate rejection audit table.
    pub rejected_modes: Vec<RejectedUvcMode>,
    /// Explicit `INV-008` audio interface observation.
    pub audio_state: UvcAudioInterfaceState,
    /// Always `false`: UVC mode negotiation NEVER activates UAC audio capture.
    pub audio_capture_enabled: bool,
    /// Always `true`: guarantees `INV-008` hard audio-off holds across mode negotiation.
    pub audio_off_verified: bool,
    /// Always `false`: mode negotiation prepares/seals the mode contract; live capture
    /// still requires an explicit `FSS-040` session capability and region.
    pub grants_effect_authority: bool,
    /// Canonical SHA-256 digest under [`UVC_MODE_NEGOTIATION_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl UvcModeNegotiationReceipt {
    /// Independently verifies digest integrity, state consistency, and `INV-008` audio-off proof.
    pub fn verify(&self) -> Result<(), UvcModeNegotiationError> {
        if self.audio_capture_enabled
            || !self.audio_off_verified
            || self.grants_effect_authority
            || self.policy_generation == 0
            || self.stream_generation == 0
        {
            return Err(UvcModeNegotiationError::ReceiptTampered);
        }
        match self.outcome {
            UvcNegotiationOutcome::CommittedMode => {
                if self.selected_mode.is_none()
                    || self.probe_digest.is_none()
                    || self.committed_control.is_none()
                    || self.commit_digest.is_none()
                    || self.firmware_clamp_violation.is_some()
                {
                    return Err(UvcModeNegotiationError::ReceiptTampered);
                }
            }
            UvcNegotiationOutcome::FirmwareClampRejected => {
                if self.firmware_clamp_violation.is_none()
                    || self.committed_control.is_some()
                    || self.commit_digest.is_some()
                {
                    return Err(UvcModeNegotiationError::ReceiptTampered);
                }
            }
            UvcNegotiationOutcome::NoCompatibleMode
            | UvcNegotiationOutcome::StagedProbe
            | UvcNegotiationOutcome::Cancelled => {
                if self.committed_control.is_some() || self.commit_digest.is_some() {
                    return Err(UvcModeNegotiationError::ReceiptTampered);
                }
            }
        }
        if compute_mode_receipt_digest(self) != self.receipt_digest {
            return Err(UvcModeNegotiationError::ReceiptTampered);
        }
        Ok(())
    }
}

/// Result of Phase 1 (`stage_uvc_mode_probe`): either a staged probe ready for device I/O,
/// or a terminal receipt (`NoCompatibleMode` or `Cancelled`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UvcProbeStageResult {
    /// Compatible mode selected and UVC `VS_PROBE_CONTROL` payload staged.
    Staged {
        /// Staged probe handle carrying wire bytes for `SET_CUR(VS_PROBE_CONTROL)`.
        probe: StagedUvcProbe,
        /// Non-committed `StagedProbe` receipt for audit trail.
        staged_receipt: UvcModeNegotiationReceipt,
    },
    /// Terminal non-committed outcome (`NoCompatibleMode` or `Cancelled`).
    Terminal(UvcModeNegotiationReceipt),
}

/// Typed fail-closed errors for UVC mode negotiation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UvcModeNegotiationError {
    /// Caller lacked exact `CAP-UVC-NEGOTIATE-001` capability.
    Unauthorized(&'static str),
    /// Policy or stream generation is zero or stale relative to authority/policy.
    InvalidGeneration,
    /// `INV-008`: audio capture cannot be enabled through video mode negotiation.
    AudioOptInRequired,
    /// Caller supplied an invalid or out-of-bounds policy.
    InvalidPolicy(&'static str),
    /// Critical host resource pressure refused mode negotiation.
    ResourcePressureRefused,
    /// Checked integer arithmetic overflow.
    ArithmeticOverflow,
    /// Untrusted device probe/commit binary payload failed wire validation.
    MalformedControlPayload(&'static str),
    /// Device record violated enumeration invariants (e.g., `audio_capture_enabled == true`).
    InvalidDeviceRecord(&'static str),
    /// Staged probe did not match active policy or authority.
    StaleStagedProbe(&'static str),
    /// Receipt digest or state invariant check failed.
    ReceiptTampered,
}

impl UvcModeNegotiationError {
    /// Stable registered error ID.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) | Self::AudioOptInRequired => "ERR-AUTH-DENIED-001",
            Self::InvalidGeneration | Self::StaleStagedProbe(_) => "ERR-PRECONDITION-STALE-001",
            Self::ResourcePressureRefused => "ERR-BUDGET-EXHAUSTED-001",
            Self::InvalidPolicy(_)
            | Self::ArithmeticOverflow
            | Self::MalformedControlPayload(_)
            | Self::InvalidDeviceRecord(_)
            | Self::ReceiptTampered => "ERR-OP-EXECUTION-FAILED-001",
        }
    }
}

impl fmt::Display for UvcModeNegotiationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.stable_id(), self)
    }
}

impl std::error::Error for UvcModeNegotiationError {}

/// Phase 1: deterministically selects the optimal UVC mode tuple from an enumerated
/// [`UvcDeviceRecord`] under owner [`UvcModePolicy`] and stages a canonical UVC 1.1/1.5
/// `VS_PROBE_CONTROL` payload.
///
/// Never opens audio interfaces, never silently relaxes bounds, and never grants capture
/// authority prior to Phase 2 device verification.
#[allow(clippy::too_many_arguments)]
pub fn stage_uvc_mode_probe(
    device: &UvcDeviceRecord,
    policy: &UvcModePolicy,
    active_policy_generation: u64,
    stream_generation: u64,
    authority: &EffectAuthority,
    now: TimestampNs,
    pressure: ResourcePressure,
    cancelled: bool,
) -> Result<UvcProbeStageResult, UvcModeNegotiationError> {
    if authority.capability != CAP_UVC_NEGOTIATE {
        return Err(UvcModeNegotiationError::Unauthorized(
            "exact CAP-UVC-NEGOTIATE-001 capability required",
        ));
    }
    policy.validate()?;
    if active_policy_generation == 0
        || policy.policy_generation != active_policy_generation
        || stream_generation == 0
    {
        return Err(UvcModeNegotiationError::InvalidGeneration);
    }
    if device.audio_capture_enabled {
        return Err(UvcModeNegotiationError::InvalidDeviceRecord(
            "INV-008 violation: device record has audio_capture_enabled=true",
        ));
    }
    if pressure == ResourcePressure::Critical {
        return Err(UvcModeNegotiationError::ResourcePressureRefused);
    }

    let policy_digest = policy.digest();

    if cancelled {
        let receipt = seal_mode_receipt(
            policy_digest,
            policy.policy_generation,
            stream_generation,
            authority.principal.clone(),
            now,
            device.hardware.clone(),
            UvcNegotiationOutcome::Cancelled,
            None,
            None,
            None,
            None,
            None,
            None,
            Vec::new(),
            device.audio_state,
        );
        return Ok(UvcProbeStageResult::Terminal(receipt));
    }

    type AdmittedUvcMode = (usize, u64, u32, UvcModeTuple, u32, u64, u8, u8);
    let mut rejections = Vec::new();
    let mut admitted: Vec<AdmittedUvcMode> = Vec::new();
    let target_pixels = u64::from(policy.target_width) * u64::from(policy.target_height);

    // Assign deterministic 1-based UVC format/frame indices matching sorted descriptor order.
    let mut format_indices: Vec<UvcPixelFormat> = Vec::new();
    for mode in &device.supported_modes {
        if !format_indices.contains(&mode.format) {
            format_indices.push(mode.format);
        }
    }

    for (idx, mode) in device.supported_modes.iter().copied().enumerate() {
        if mode.validate().is_err() {
            push_rejection(&mut rejections, mode, ModeRejectionReason::InvalidTuple);
            continue;
        }
        let Some(fmt_rank) = policy
            .preferred_formats
            .iter()
            .position(|f| *f == mode.format)
        else {
            push_rejection(&mut rejections, mode, ModeRejectionReason::FormatDisallowed);
            continue;
        };
        if !(policy.min_width..=policy.max_width).contains(&mode.width)
            || !(policy.min_height..=policy.max_height).contains(&mode.height)
        {
            push_rejection(
                &mut rejections,
                mode,
                ModeRejectionReason::ResolutionOutOfBounds,
            );
            continue;
        }
        if !(policy.min_interval_100ns..=policy.max_interval_100ns)
            .contains(&mode.frame_interval_100ns)
        {
            push_rejection(
                &mut rejections,
                mode,
                ModeRejectionReason::FrameIntervalOutOfBounds,
            );
            continue;
        }
        let frame_bytes = conservative_frame_bytes(mode)?;
        if frame_bytes > policy.max_frame_bytes {
            push_rejection(
                &mut rejections,
                mode,
                ModeRejectionReason::FrameSizeExceedsBudget,
            );
            continue;
        }
        let bps = estimate_bandwidth_bytes_per_sec(frame_bytes, mode.frame_interval_100ns)?;
        if bps > policy.max_bandwidth_bytes_per_sec {
            push_rejection(
                &mut rejections,
                mode,
                ModeRejectionReason::BandwidthCeilingExceeded,
            );
            continue;
        }

        let pixels = u64::from(mode.width) * u64::from(mode.height);
        let pixel_distance = pixels.abs_diff(target_pixels);
        let format_index = format_indices
            .iter()
            .position(|f| *f == mode.format)
            .map_or(1_u8, |p| u8::try_from(p + 1).unwrap_or(u8::MAX));
        let frame_index = u8::try_from(idx + 1).unwrap_or(u8::MAX);
        admitted.push((
            fmt_rank,
            pixel_distance,
            mode.frame_interval_100ns,
            mode,
            frame_bytes,
            bps,
            format_index,
            frame_index,
        ));
    }

    admitted.sort_by_key(|a| (a.0, a.1, a.2, a.3));

    let Some((_, _, _, selected_mode, frame_bytes, est_bps, format_index, frame_index)) =
        admitted.into_iter().next()
    else {
        let receipt = seal_mode_receipt(
            policy_digest,
            policy.policy_generation,
            stream_generation,
            authority.principal.clone(),
            now,
            device.hardware.clone(),
            UvcNegotiationOutcome::NoCompatibleMode,
            None,
            None,
            None,
            None,
            None,
            None,
            rejections,
            device.audio_state,
        );
        return Ok(UvcProbeStageResult::Terminal(receipt));
    };

    // Pin bmHint bit 0 (dwFrameInterval kept fixed by default).
    let staged_probe = UvcProbeCommitControl {
        revision: policy.control_revision,
        bm_hint: 0x0001,
        format_index,
        frame_index,
        frame_interval_100ns: selected_mode.frame_interval_100ns,
        key_frame_rate: 0,
        p_frame_rate: 0,
        comp_quality: 0,
        comp_window_size: 0,
        delay_ms: 0,
        max_video_frame_size: frame_bytes,
        max_payload_transfer_size: policy.max_payload_transfer_bytes.min(frame_bytes.max(512)),
        clock_frequency_hz: 0,
        framing_info: 0x03, // FID + EOF required
        preferred_version: 1,
        min_version: 1,
        max_version: 1,
        usage: 0,
        bit_depth_luma: 0,
        settings: 0,
        max_ref_frames_plus_1: 0,
        rate_control_modes: 0,
        layout_per_stream: 0,
    };
    let probe_digest = staged_probe.wire_digest();

    let probe = StagedUvcProbe {
        policy_digest,
        policy_generation: policy.policy_generation,
        stream_generation,
        principal: authority.principal.clone(),
        hardware: device.hardware.clone(),
        audio_state: device.audio_state,
        selected_mode,
        estimated_bandwidth_bytes_per_sec: est_bps,
        staged_probe,
        rejected_modes: rejections.clone(),
        staged_at: now,
    };

    let staged_receipt = seal_mode_receipt(
        policy_digest,
        policy.policy_generation,
        stream_generation,
        authority.principal.clone(),
        now,
        device.hardware.clone(),
        UvcNegotiationOutcome::StagedProbe,
        Some(selected_mode),
        Some(probe_digest),
        None,
        None,
        Some(est_bps),
        None,
        rejections,
        device.audio_state,
    );

    Ok(UvcProbeStageResult::Staged {
        probe,
        staged_receipt,
    })
}

/// Phase 2: parses and verifies the untrusted camera firmware's `GET_CUR(VS_PROBE_CONTROL)`
/// response against the staged probe and governing [`UvcModePolicy`], refusing silent
/// downgrades or memory/bandwidth blowups, and seals the committed mode receipt.
#[allow(clippy::too_many_arguments)]
pub fn commit_verified_probe_reply(
    staged: &StagedUvcProbe,
    policy: &UvcModePolicy,
    active_policy_generation: u64,
    authority: &EffectAuthority,
    device_probe_reply_wire: &[u8],
    now: TimestampNs,
    pressure: ResourcePressure,
    cancelled: bool,
) -> Result<UvcModeNegotiationReceipt, UvcModeNegotiationError> {
    if authority.capability != CAP_UVC_NEGOTIATE {
        return Err(UvcModeNegotiationError::Unauthorized(
            "exact CAP-UVC-NEGOTIATE-001 capability required",
        ));
    }
    policy.validate()?;
    if active_policy_generation == 0 || policy.policy_generation != active_policy_generation {
        return Err(UvcModeNegotiationError::InvalidGeneration);
    }
    if staged.policy_digest != policy.digest()
        || staged.policy_generation != policy.policy_generation
        || staged.principal != authority.principal
    {
        return Err(UvcModeNegotiationError::StaleStagedProbe(
            "staged probe does not match current policy generation, digest, or principal",
        ));
    }
    if pressure == ResourcePressure::Critical {
        return Err(UvcModeNegotiationError::ResourcePressureRefused);
    }

    let probe_digest = staged.staged_probe.wire_digest();

    if cancelled {
        return Ok(seal_mode_receipt(
            staged.policy_digest,
            staged.policy_generation,
            staged.stream_generation,
            authority.principal.clone(),
            now,
            staged.hardware.clone(),
            UvcNegotiationOutcome::Cancelled,
            Some(staged.selected_mode),
            Some(probe_digest),
            None,
            None,
            Some(staged.estimated_bandwidth_bytes_per_sec),
            None,
            staged.rejected_modes.clone(),
            staged.audio_state,
        ));
    }

    let reply = UvcProbeCommitControl::decode_wire(device_probe_reply_wire)?;

    // Check every anti-downgrade and anti-OOM firmware clamp invariant!
    if reply.revision != staged.staged_probe.revision {
        return Ok(reject_clamp(
            staged,
            probe_digest,
            now,
            FirmwareClampViolation::ControlRevisionMismatch,
            None,
        ));
    }
    if reply.format_index != staged.staged_probe.format_index
        || reply.frame_index != staged.staged_probe.frame_index
    {
        return Ok(reject_clamp(
            staged,
            probe_digest,
            now,
            FirmwareClampViolation::FormatOrFrameIndexMutated,
            None,
        ));
    }

    let max_allowed_interval = u64::from(staged.selected_mode.frame_interval_100ns)
        .checked_mul(100_u64 + u64::from(policy.max_firmware_interval_relaxation_pct))
        .ok_or(UvcModeNegotiationError::ArithmeticOverflow)?
        / 100_u64;
    if !(policy.min_interval_100ns..=policy.max_interval_100ns)
        .contains(&reply.frame_interval_100ns)
        || u64::from(reply.frame_interval_100ns) > max_allowed_interval
    {
        return Ok(reject_clamp(
            staged,
            probe_digest,
            now,
            FirmwareClampViolation::IntervalClampedOutOfPolicy,
            None,
        ));
    }

    if reply.max_video_frame_size > policy.max_frame_bytes {
        return Ok(reject_clamp(
            staged,
            probe_digest,
            now,
            FirmwareClampViolation::MaxVideoFrameSizeExceeded,
            None,
        ));
    }

    if reply.max_payload_transfer_size > policy.max_payload_transfer_bytes {
        return Ok(reject_clamp(
            staged,
            probe_digest,
            now,
            FirmwareClampViolation::PayloadTransferSizeExceeded,
            None,
        ));
    }

    let effective_bps =
        estimate_bandwidth_bytes_per_sec(reply.max_video_frame_size, reply.frame_interval_100ns)?;
    if effective_bps > policy.max_bandwidth_bytes_per_sec {
        return Ok(reject_clamp(
            staged,
            probe_digest,
            now,
            FirmwareClampViolation::EffectiveBandwidthExceeded,
            Some(effective_bps),
        ));
    }

    let committed_mode = UvcModeTuple {
        frame_interval_100ns: reply.frame_interval_100ns,
        ..staged.selected_mode
    };
    let commit_digest = reply.wire_digest();

    Ok(seal_mode_receipt(
        staged.policy_digest,
        staged.policy_generation,
        staged.stream_generation,
        authority.principal.clone(),
        now,
        staged.hardware.clone(),
        UvcNegotiationOutcome::CommittedMode,
        Some(committed_mode),
        Some(probe_digest),
        Some(reply),
        Some(commit_digest),
        Some(effective_bps),
        None,
        staged.rejected_modes.clone(),
        staged.audio_state,
    ))
}

fn push_rejection(
    rejections: &mut Vec<RejectedUvcMode>,
    mode: UvcModeTuple,
    reason: ModeRejectionReason,
) {
    if rejections.len() < MAX_MODE_REJECTIONS_RECORDED {
        rejections.push(RejectedUvcMode { mode, reason });
    }
}

fn reject_clamp(
    staged: &StagedUvcProbe,
    probe_digest: ContentDigest,
    now: TimestampNs,
    violation: FirmwareClampViolation,
    observed_bps: Option<u64>,
) -> UvcModeNegotiationReceipt {
    seal_mode_receipt(
        staged.policy_digest,
        staged.policy_generation,
        staged.stream_generation,
        staged.principal.clone(),
        now,
        staged.hardware.clone(),
        UvcNegotiationOutcome::FirmwareClampRejected,
        Some(staged.selected_mode),
        Some(probe_digest),
        None,
        None,
        observed_bps.or(Some(staged.estimated_bandwidth_bytes_per_sec)),
        Some(violation),
        staged.rejected_modes.clone(),
        staged.audio_state,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_mode_receipt(
    policy_digest: ContentDigest,
    policy_generation: u64,
    stream_generation: u64,
    principal: String,
    evaluated_at: TimestampNs,
    hardware: UvcHardwareIdentity,
    outcome: UvcNegotiationOutcome,
    selected_mode: Option<UvcModeTuple>,
    probe_digest: Option<ContentDigest>,
    committed_control: Option<UvcProbeCommitControl>,
    commit_digest: Option<ContentDigest>,
    effective_bandwidth_bytes_per_sec: Option<u64>,
    firmware_clamp_violation: Option<FirmwareClampViolation>,
    rejected_modes: Vec<RejectedUvcMode>,
    audio_state: UvcAudioInterfaceState,
) -> UvcModeNegotiationReceipt {
    let mut receipt = UvcModeNegotiationReceipt {
        adapter_row_id: ADP_UVC_ROW_ID.to_owned(),
        adapter_generation: ADP_UVC_GENERATION.to_owned(),
        policy_digest,
        policy_generation,
        stream_generation,
        principal,
        evaluated_at,
        hardware,
        outcome,
        selected_mode,
        probe_digest,
        committed_control,
        commit_digest,
        effective_bandwidth_bytes_per_sec,
        firmware_clamp_violation,
        rejected_modes,
        audio_state,
        audio_capture_enabled: false,
        audio_off_verified: true,
        grants_effect_authority: false,
        receipt_digest: ContentDigest::sha256(b""),
    };
    receipt.receipt_digest = compute_mode_receipt_digest(&receipt);
    receipt
}

fn compute_mode_receipt_digest(r: &UvcModeNegotiationReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(UVC_MODE_NEGOTIATION_RECEIPT_DOMAIN);
    e.text(&r.adapter_row_id);
    e.text(&r.adapter_generation);
    e.digest(r.policy_digest);
    e.u64(r.policy_generation);
    e.u64(r.stream_generation);
    e.text(&r.principal);
    e.i128(r.evaluated_at.0);
    e.u32(u32::from(r.hardware.usb_vid));
    e.u32(u32::from(r.hardware.usb_pid));
    e.u32(u32::from(r.hardware.bcd_device));
    e.u32(u32::from(r.hardware.bus_number));
    e.u32(u32::from(r.hardware.device_address));
    e.text(&r.hardware.video_node);
    e.text(&r.hardware.sysfs_name);
    encode_opt_digest(&mut e, r.hardware.serial_hash);
    e.u8(r.outcome.tag());
    match r.selected_mode {
        Some(m) => {
            e.bool(true);
            e.u8(m.format.tag());
            e.u32(u32::from(m.width));
            e.u32(u32::from(m.height));
            e.u32(m.frame_interval_100ns);
        }
        None => e.bool(false),
    }
    encode_opt_digest(&mut e, r.probe_digest);
    encode_opt_digest(&mut e, r.commit_digest);
    match r.effective_bandwidth_bytes_per_sec {
        Some(bps) => {
            e.bool(true);
            e.u64(bps);
        }
        None => e.bool(false),
    }
    match r.firmware_clamp_violation {
        Some(v) => {
            e.bool(true);
            e.u8(v.tag());
        }
        None => e.bool(false),
    }
    e.u64(r.rejected_modes.len() as u64);
    for rej in &r.rejected_modes {
        e.u8(rej.mode.format.tag());
        e.u32(u32::from(rej.mode.width));
        e.u32(u32::from(rej.mode.height));
        e.u32(rej.mode.frame_interval_100ns);
        e.u8(rej.reason.tag());
    }
    e.u8(r.audio_state.tag());
    e.bool(r.audio_capture_enabled);
    e.bool(r.audio_off_verified);
    e.bool(r.grants_effect_authority);
    ContentDigest::sha256(&e.finish())
}

fn encode_opt_digest(e: &mut CanonicalEncoder, d: Option<ContentDigest>) {
    match d {
        Some(v) => {
            e.bool(true);
            e.digest(v);
        }
        None => e.bool(false),
    }
}
