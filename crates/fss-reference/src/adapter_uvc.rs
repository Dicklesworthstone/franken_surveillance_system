#![forbid(unsafe_code)]
//! Typed registry-row realization for `ADP-UVC-001` (`fss-x4a.30.89.3`) AND pure-Rust
//! capability-scoped UVC 1.5 device & mode-tuple enumeration with explicit audio-off proof
//! (`FSS-038` / `fss-x4a.10.1`; `INV-003`, `INV-005`, `INV-008`, `INV-016`, `INV-024`).
//!
//! ## Architectural guarantees
//!
//! - **100% Pure Safe Rust:** Enforces `forbid(unsafe_code)`, zero FFI/libv4l/FFmpeg, zero external command
//!   shell-outs (`v4l2-ctl`). Parses genuine USB Video Class 1.5 `CS_INTERFACE` binary
//!   descriptors (`VS_FORMAT_UNCOMPRESSED`, `VS_FRAME_UNCOMPRESSED`, `VS_FORMAT_MJPEG`,
//!   `VS_FRAME_MJPEG`) and Linux `/sys/class/video4linux` sysfs attributes directly.
//! - **Audio-off proof (`INV-008`):** Enumeration NEVER opens or enables UAC audio interfaces;
//!   sibling USB Audio Class (`0x01`) interfaces are explicitly classified as
//!   `AudioPresentUnclaimed` with `audio_capture_enabled = false`.
//! - **Privacy hygiene:** Raw USB serial numbers are SHA-256 hashed (`serial_hash`) and never
//!   emitted raw in receipts.
//! - **Honest negative evidence (`INV-005`):** Zero discovered UVC nodes yields
//!   `UvcEnumerationOutcome::ZeroDevicesObserved` with `absence_certifiable = false`.
//! - **Candidate-only boundary:** Enumeration grants ZERO streaming, capture, or effect authority.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;

use fss_core::effect::EffectAuthority;
use fss_core::{
    AdapterCapabilities, AdapterGeneration, AdapterId, AdapterIdentity, AdapterKind,
    CanonicalEncoder, ContentDigest, ContractError, CredentialMethod, IsolationMode,
    ResourcePressure, TimestampNs,
};

/// Row identifier in `registries/DEVICE_ADAPTERS.md`.
pub const ADP_UVC_ROW_ID: &str = "ADP-UVC-001";

/// Runtime adapter identifier in the canonical `adapter:` grammar, derived
/// from the registry row (lowercased, hyphen-preserved).
pub const ADP_UVC_RUNTIME_ID: &str = "adapter:adp-uvc-001";

/// Surface name for the adapter.
pub const ADP_UVC_SURFACE: &str = "UVC/UAC";

/// Device adapter tier.
pub const ADP_UVC_TIER: &str = "T1";

/// Current qualification lifecycle state.
pub const ADP_UVC_CURRENT_STATE: &str = "specified";

/// Promotion gate requirement.
pub const ADP_UVC_PROMOTION_GATE: &str = "GATE-020";

/// Pinned adapter generation identifier.
pub const ADP_UVC_GENERATION: &str = "gen:fss1:adapters-v1";

/// Protocol profile (specification/gate-cited per NEG-002 rule 2).
pub const ADP_UVC_PROTOCOL_PROFILE: &str = "uvc:1.5;uac:1.0;gate-020";

/// Lab bandwidth ceiling.
pub const ADP_UVC_MAX_BANDWIDTH_BYTES_PER_SEC: u64 = 32 * 1024 * 1024;

/// Lab ring-buffer frame depth.
pub const ADP_UVC_MAX_BUFFER_FRAMES: u32 = 256;

/// Lab request timeout in nanoseconds.
pub const ADP_UVC_REQUEST_TIMEOUT_NS: u64 = 10_000_000_000;

/// The declared capability set. The UVC/UAC contract: streaming plus snapshot.
pub const ADP_UVC_CAPABILITIES: AdapterCapabilities =
    AdapterCapabilities::STREAMING.union(AdapterCapabilities::SNAPSHOT);

/// Registered digest domain for UVC device enumeration receipts
/// (`SCHEMA-DOMAIN-UVC-ENUMERATION-001`).
pub const UVC_ENUMERATION_RECEIPT_DOMAIN: &str = "fss.uvc.enumeration_receipt.v1";

/// Exact capability required to enumerate local UVC devices.
pub const CAP_UVC_ENUMERATE: &str = "CAP-UVC-ENUMERATE-001";

/// Hard upper bound on UVC devices retained in one enumeration receipt.
pub const MAX_UVC_DEVICES: usize = 32;

/// Hard upper bound on mode tuples retained per UVC device.
pub const MAX_MODES_PER_DEVICE: usize = 64;

/// Maximum bounded UVC descriptor blob bytes parsed per device (64 KiB).
pub const MAX_UVC_DESCRIPTOR_BYTES: usize = 65_536;

/// USB standard GUID for YUY2 (`32595559-0000-0010-8000-00AA00389B71`).
pub const UVC_GUID_YUY2: [u8; 16] = [
    0x59, 0x55, 0x59, 0x32, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

/// USB standard GUID for NV12 (`3231564E-0000-0010-8000-00AA00389B71`).
pub const UVC_GUID_NV12: [u8; 16] = [
    0x4E, 0x56, 0x31, 0x32, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

/// Constructs the typed identity for the row, fully verified: structural
/// invariants (`verify`) and NEG-002 standards compliance must both pass.
pub fn adapter_identity() -> Result<AdapterIdentity, ContractError> {
    let identity = AdapterIdentity {
        adapter_id: AdapterId::parse(ADP_UVC_RUNTIME_ID)?,
        generation: AdapterGeneration::parse(ADP_UVC_GENERATION)?,
        adapter_kind: AdapterKind::Uvc,
        protocol_profile: ADP_UVC_PROTOCOL_PROFILE.to_string(),
        isolation_mode: IsolationMode::NativePureRust,
        credential_method: CredentialMethod::None,
        capabilities: ADP_UVC_CAPABILITIES,
        max_bandwidth_bytes_per_sec: ADP_UVC_MAX_BANDWIDTH_BYTES_PER_SEC,
        max_buffer_frames: ADP_UVC_MAX_BUFFER_FRAMES,
        request_timeout_ns: ADP_UVC_REQUEST_TIMEOUT_NS,
    };
    identity.verify()?;
    identity
        .verify_standards_compliance()
        .map_err(|_| ContractError::InvalidIdentifier)?;
    Ok(identity)
}

/// Admitted standard UVC video pixel formats (unknown vendor FOURCCs are never silently guessed).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum UvcPixelFormat {
    /// Motion-JPEG compressed frames (`VS_FORMAT_MJPEG`).
    Mjpeg,
    /// Uncompressed packed YUY2 / YUYV 4:2:2 (`UVC_GUID_YUY2`).
    Yuyv422,
    /// Uncompressed semi-planar NV12 4:2:0 (`UVC_GUID_NV12`).
    Nv12,
    /// H.264 / AVC frame-based payload.
    H264,
}

impl UvcPixelFormat {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::Mjpeg => "uvc.fmt.mjpeg",
            Self::Yuyv422 => "uvc.fmt.yuyv422",
            Self::Nv12 => "uvc.fmt.nv12",
            Self::H264 => "uvc.fmt.h264",
        }
    }

    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Mjpeg => 1,
            Self::Yuyv422 => 2,
            Self::Nv12 => 3,
            Self::H264 => 4,
        }
    }
}

/// Exact deterministic UVC capture mode tuple (rational integer FPS; zero float ambiguity).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct UvcModeTuple {
    /// Pixel format.
    pub format: UvcPixelFormat,
    /// Frame width in pixels (`16..=7680`).
    pub width: u16,
    /// Frame height in pixels (`16..=4320`).
    pub height: u16,
    /// Frame interval in 100-nanosecond UVC ticks (e.g. `333_333` = 30.00003 fps, `333_667` = 29.97 fps).
    pub frame_interval_100ns: u32,
}

impl UvcModeTuple {
    /// Validates physical and UVC specification bounds on this mode tuple.
    pub fn validate(self) -> Result<(), UvcEnumerationError> {
        if !(16..=7680).contains(&self.width) || !(16..=4320).contains(&self.height) {
            return Err(UvcEnumerationError::MalformedDescriptor(
                "frame dimensions outside 16..=7680 x 16..=4320",
            ));
        }
        // Frame interval between ~240 fps (41_666 * 100ns) and 1 fps (10_000_000 * 100ns).
        if !(41_666..=10_000_000).contains(&self.frame_interval_100ns) {
            return Err(UvcEnumerationError::MalformedDescriptor(
                "frame_interval_100ns outside 1..=240 fps bounds",
            ));
        }
        Ok(())
    }
}

/// Explicit audio interface observation enforcing `INV-008` audio-off proof.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum UvcAudioInterfaceState {
    /// No USB Audio Class (`0x01`) sibling interface detected; audio disabled verified.
    NoAudioInterfacePresent,
    /// Sibling USB Audio Class (`0x01`) interface exists on the composite USB device, but is
    /// explicitly UNCLAIMED and DISABLED (`audio_capture_enabled == false`).
    AudioPresentUnclaimed,
    /// Composite sibling interfaces could not be inspected; audio remains strictly disabled.
    AudioStateUnknownDisabled,
}

impl UvcAudioInterfaceState {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::NoAudioInterfacePresent => 1,
            Self::AudioPresentUnclaimed => 2,
            Self::AudioStateUnknownDisabled => 3,
        }
    }
}

/// Exact hardware identity tuple for one enumerated local UVC video node.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct UvcHardwareIdentity {
    /// USB Vendor ID (`idVendor`).
    pub usb_vid: u16,
    /// USB Product ID (`idProduct`).
    pub usb_pid: u16,
    /// USB device release (`bcdDevice`).
    pub bcd_device: u16,
    /// USB bus number (`busnum`).
    pub bus_number: u16,
    /// USB device address (`devnum`).
    pub device_address: u16,
    /// Local video node label (e.g. `"video0"`).
    pub video_node: String,
    /// V4L2 device friendly name from sysfs `name`.
    pub sysfs_name: String,
    /// Optional manufacturer label (sanitized, bounded).
    pub manufacturer: Option<String>,
    /// Optional product label (sanitized, bounded).
    pub product: Option<String>,
    /// Optional SHA-256 hash of raw USB serial number (raw serial is NEVER persisted clear!).
    pub serial_hash: Option<ContentDigest>,
}

/// One enumerated UVC video device candidate (grants ZERO capture or audio authority).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UvcDeviceRecord {
    /// Exact hardware identity tuple.
    pub hardware: UvcHardwareIdentity,
    /// Canonically sorted verified UVC mode tuples.
    pub supported_modes: Vec<UvcModeTuple>,
    /// Explicit audio interface classification (`INV-008`).
    pub audio_state: UvcAudioInterfaceState,
    /// Always `false`: UVC enumeration NEVER activates UAC audio capture!
    pub audio_capture_enabled: bool,
    /// SHA-256 of raw parsed UVC descriptor bytes when present.
    pub descriptor_digest: Option<ContentDigest>,
    /// Always `false`: enumeration NEVER grants live capture authority.
    pub grants_capture_authority: bool,
    // Deterministic projection of exactly the VS bytes bound by descriptor_digest.
    // Keep this private so callers cannot substitute a different wire mapping.
    descriptors: Option<DescriptorModes>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DescriptorModes {
    digest: ContentDigest,
    indices: BTreeMap<UvcModeTuple, (u8, u8)>,
    truncated: bool,
}

impl UvcDeviceRecord {
    /// Construct a candidate from one isolated VideoStreaming interface, or an
    /// identity-only observation if the descriptors were unavailable.
    pub fn from_vs_descriptors(
        hardware: UvcHardwareIdentity,
        audio_state: UvcAudioInterfaceState,
        vs: Option<&[u8]>,
    ) -> Result<Self, UvcEnumerationError> {
        let descriptors = vs.map(parse_descriptor_modes).transpose()?;
        Ok(Self {
            hardware,
            supported_modes: descriptors
                .as_ref()
                .map_or_else(Vec::new, |d| d.indices.keys().copied().collect()),
            audio_state,
            audio_capture_enabled: false,
            descriptor_digest: descriptors.as_ref().map(|d| d.digest),
            grants_capture_authority: false,
            descriptors,
        })
    }

    pub(crate) fn matches_descriptors(&self) -> bool {
        match &self.descriptors {
            Some(d) => {
                self.descriptor_digest == Some(d.digest)
                    && self.supported_modes.iter().eq(d.indices.keys())
            }
            None => self.descriptor_digest.is_none() && self.supported_modes.is_empty(),
        }
    }

    pub(crate) fn probe_indices(&self, mode: &UvcModeTuple) -> Option<(u8, u8)> {
        self.descriptors.as_ref()?.indices.get(mode).copied()
    }

    fn modes_truncated(&self) -> bool {
        self.descriptors.as_ref().is_some_and(|d| d.truncated)
    }
}

/// Non-collapsed terminal outcome of a UVC device enumeration sweep.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UvcEnumerationOutcome {
    /// One or more UVC video capture devices were enumerated cleanly.
    DevicesEnumerated,
    /// Sweep completed cleanly with zero UVC devices observed (`absence_certifiable = false`).
    ZeroDevicesObserved,
    /// Device or mode ceiling reached; validated prefix preserved.
    BudgetBoundedPartial,
    /// Cooperatively cancelled before completion.
    Cancelled,
}

impl UvcEnumerationOutcome {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::DevicesEnumerated => 1,
            Self::ZeroDevicesObserved => 2,
            Self::BudgetBoundedPartial => 3,
            Self::Cancelled => 4,
        }
    }
}

/// Immutable, tamper-evident UVC enumeration receipt (`SCHEMA-DOMAIN-UVC-ENUMERATION-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UvcEnumerationReceipt {
    /// Adapter row ID (`ADP-UVC-001`).
    pub adapter_row_id: String,
    /// Pinned adapter generation (`gen:fss1:adapters-v1`).
    pub adapter_generation: String,
    /// Acting principal label.
    pub principal: String,
    /// Policy generation bound at enumeration time.
    pub policy_generation: u64,
    /// Enumeration timestamp.
    pub evaluated_at: TimestampNs,
    /// Explicit non-collapsed outcome.
    pub outcome: UvcEnumerationOutcome,
    /// Total candidate nodes inspected (including skipped metadata/non-UVC entries).
    pub nodes_inspected: usize,
    /// Count of non-capture metadata nodes (`index != 0`) or non-UVC (`bInterfaceClass != 0e`) skipped.
    pub nodes_skipped_non_uvc_or_metadata: usize,
    /// Count of malformed descriptors/entries skipped fail-closed.
    pub malformed_entries_skipped: usize,
    /// Canonically sorted enumerated UVC devices.
    pub devices: Vec<UvcDeviceRecord>,
    /// Always `true`: guarantees zero UAC audio capture activation across all enumerated devices.
    pub audio_off_verified: bool,
    /// Always `false`: zero enumerated devices NEVER certifies physical absence of USB hardware.
    pub absence_certifiable: bool,
    /// Always `false`: enumeration NEVER grants live streaming or effect authority.
    pub grants_effect_authority: bool,
    /// Canonical SHA-256 digest under [`UVC_ENUMERATION_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl UvcEnumerationReceipt {
    /// Independently verifies digest integrity, audio-off proof, and anti-laundering invariants.
    pub fn verify(&self) -> Result<(), UvcEnumerationError> {
        if !self.audio_off_verified
            || self.absence_certifiable
            || self.grants_effect_authority
            || self.devices.iter().any(|d| {
                d.audio_capture_enabled
                    || d.grants_capture_authority
                    || !d.matches_descriptors()
                    || (d.modes_truncated()
                        && self.outcome != UvcEnumerationOutcome::BudgetBoundedPartial)
            })
        {
            return Err(UvcEnumerationError::ReceiptTampered);
        }
        if compute_receipt_digest(self) != self.receipt_digest {
            return Err(UvcEnumerationError::ReceiptTampered);
        }
        Ok(())
    }
}

/// Typed fail-closed errors emitted by UVC descriptor parsing and enumeration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UvcEnumerationError {
    /// Caller lacked exact `CAP-UVC-ENUMERATE-001` capability.
    Unauthorized(&'static str),
    /// Caller policy generation is zero or stale.
    InvalidGeneration,
    /// Cooperative cancellation was active.
    Cancelled,
    /// Critical host resource pressure refused enumeration.
    ResourcePressureRefused,
    /// Binary USB Video Class 1.5 descriptor stream was truncated, cyclic, or invalid.
    MalformedDescriptor(&'static str),
    /// Sysfs directory could not be read due to I/O error.
    SysfsIo(String),
    /// Receipt digest or invariant check failed.
    ReceiptTampered,
}

impl UvcEnumerationError {
    /// Stable registered error ID.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) => "ERR-AUTH-DENIED-001",
            Self::InvalidGeneration => "ERR-PRECONDITION-STALE-001",
            Self::ResourcePressureRefused => "ERR-BUDGET-EXHAUSTED-001",
            Self::Cancelled => "ERR-QUIESCENCE-001",
            Self::MalformedDescriptor(_) | Self::SysfsIo(_) | Self::ReceiptTampered => {
                "ERR-OP-EXECUTION-FAILED-001"
            }
        }
    }
}

impl fmt::Display for UvcEnumerationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.stable_id(), self)
    }
}

impl std::error::Error for UvcEnumerationError {}

/// Pure-Rust USB Video Class 1.5 `CS_INTERFACE` (`0x24`) VideoStreaming descriptor parser.
///
/// Parses standard UVC 1.5 binary descriptors (`bLength`, `bDescriptorType=0x24`,
/// `bDescriptorSubtype`):
/// - `0x04` (`VS_FORMAT_UNCOMPRESSED`): extracts 16-byte GUID (`UVC_GUID_YUY2` / `UVC_GUID_NV12`).
/// - `0x05` (`VS_FRAME_UNCOMPRESSED`): extracts `wWidth`, `wHeight`, `dwDefaultFrameInterval` +
///   discrete frame intervals.
/// - `0x06` (`VS_FORMAT_MJPEG`): selects `UvcPixelFormat::Mjpeg`.
/// - `0x07` (`VS_FRAME_MJPEG`): extracts `wWidth`, `wHeight`, `dwDefaultFrameInterval` +
///   discrete frame intervals.
///
/// Rejects truncated, zero-length, oversized (`> 64 KiB`), or out-of-bounds descriptors fail-closed.
pub fn parse_uvc_vs_descriptors(bytes: &[u8]) -> Result<Vec<UvcModeTuple>, UvcEnumerationError> {
    Ok(parse_descriptor_modes(bytes)?.indices.into_keys().collect())
}

use UvcEnumerationError::MalformedDescriptor;

fn take_descriptor<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], UvcEnumerationError> {
    let len = usize::from(bytes.first().copied().unwrap_or(0));
    if len < 2 || len > bytes.len() {
        return Err(MalformedDescriptor("invalid USB descriptor length"));
    }
    let (desc, rest) = bytes.split_at(len);
    *bytes = rest;
    Ok(desc)
}

struct VsFormat {
    index: u8,
    pixel: Option<UvcPixelFormat>,
    frame_type: u8,
    remaining: u8,
    frame_ids: BTreeSet<u8>,
}

fn parse_descriptor_modes(mut bytes: &[u8]) -> Result<DescriptorModes, UvcEnumerationError> {
    if bytes.is_empty() || bytes.len() > MAX_UVC_DESCRIPTOR_BYTES {
        return Err(MalformedDescriptor(
            "empty or oversized VS descriptor stream",
        ));
    }
    let mut modes = DescriptorModes {
        digest: ContentDigest::sha256(bytes),
        indices: BTreeMap::new(),
        truncated: false,
    };
    let mut format_ids = BTreeSet::new();
    let mut active: Option<VsFormat> = None;
    while !bytes.is_empty() {
        let desc = take_descriptor(&mut bytes)?;
        if matches!(desc[1], 1 | 2 | 4) {
            return Err(MalformedDescriptor(
                "expected a single isolated VS descriptor stream",
            ));
        }
        if desc[1] != 0x24 {
            continue;
        }
        let &subtype = desc
            .get(2)
            .ok_or(MalformedDescriptor("missing VS subtype"))?;
        if matches!(subtype, 0x05 | 0x07) {
            let Some(fmt) = active.as_mut() else {
                return Err(MalformedDescriptor("VS frame without matching format"));
            };
            if desc.len() < 26
                || fmt.frame_type != subtype
                || fmt.remaining == 0
                || desc[3] == 0
                || !fmt.frame_ids.insert(desc[3])
            {
                return Err(MalformedDescriptor(
                    "invalid or duplicate VS frame descriptor",
                ));
            }
            fmt.remaining -= 1;
            if let Some(pixel) = fmt.pixel {
                parse_frame(&mut modes, pixel, fmt.index, desc)?;
            }
            continue;
        }
        if active.take().is_some_and(|fmt| fmt.remaining != 0) {
            return Err(MalformedDescriptor("incomplete VS frame list"));
        }
        let pixel = match subtype {
            0x04 if desc.len() >= 27 => {
                let guid = &desc[5..21];
                if guid == UVC_GUID_YUY2 {
                    Some(UvcPixelFormat::Yuyv422)
                } else if guid == UVC_GUID_NV12 {
                    Some(UvcPixelFormat::Nv12)
                } else {
                    None
                }
            }
            0x06 if desc.len() >= 11 => Some(UvcPixelFormat::Mjpeg),
            0x04 | 0x06 => return Err(MalformedDescriptor("short VS format descriptor")),
            0x02 => return Err(MalformedDescriptor("VS output is not a capture interface")),
            _ => continue,
        };
        if desc[3] == 0 || desc[4] == 0 || !format_ids.insert(desc[3]) {
            return Err(MalformedDescriptor(
                "invalid or duplicate VS format descriptor",
            ));
        }
        active = Some(VsFormat {
            index: desc[3],
            pixel,
            frame_type: subtype + 1,
            remaining: desc[4],
            frame_ids: BTreeSet::new(),
        });
    }
    if active.is_some_and(|fmt| fmt.remaining != 0) {
        return Err(MalformedDescriptor("truncated VS frame list"));
    }
    Ok(modes)
}

fn parse_frame(
    modes: &mut DescriptorModes,
    format: UvcPixelFormat,
    format_index: u8,
    desc: &[u8],
) -> Result<(), UvcEnumerationError> {
    let count = usize::from(desc[25]);
    let interval = |i| u32::from_le_bytes([desc[i], desc[i + 1], desc[i + 2], desc[i + 3]]);
    let default = interval(21);
    let intervals = if count == 0 {
        // A continuous range is represented conservatively by its advertised default.
        if desc.len() != 38 {
            return Err(MalformedDescriptor("invalid continuous VS interval range"));
        }
        let (min, max, step) = (interval(26), interval(30), interval(34));
        if min == 0
            || !(min..=max).contains(&default)
            || (step != 0 && !(default - min).is_multiple_of(step))
        {
            return Err(MalformedDescriptor(
                "invalid continuous VS default interval",
            ));
        }
        &desc[21..25]
    } else {
        if desc.len() != 26 + 4 * count {
            return Err(MalformedDescriptor("invalid discrete VS interval array"));
        }
        &desc[26..]
    };
    for &[a, b, c, d] in intervals.as_chunks::<4>().0 {
        let tuple = UvcModeTuple {
            format,
            width: u16::from_le_bytes([desc[5], desc[6]]),
            height: u16::from_le_bytes([desc[7], desc[8]]),
            frame_interval_100ns: u32::from_le_bytes([a, b, c, d]),
        };
        tuple.validate()?;
        // Repeated rates and equivalent frames keep the first advertised wire pair.
        if modes.indices.len() == MAX_MODES_PER_DEVICE {
            modes.truncated |= !modes.indices.contains_key(&tuple);
        } else {
            modes
                .indices
                .entry(tuple)
                .or_insert((format_index, desc[3]));
        }
    }
    Ok(())
}

/// Pure-Rust capability-gated read-only enumerator over a Linux `/sys/class/video4linux` root
/// (or deterministic test fixture root). Safe Rust only, zero FFI, zero audio activation!
#[allow(clippy::too_many_arguments)]
pub fn enumerate_sysfs_video4linux(
    sysfs_v4l_root: &Path,
    policy_generation: u64,
    authority: &EffectAuthority,
    now: TimestampNs,
    pressure: ResourcePressure,
    cancelled: bool,
) -> Result<UvcEnumerationReceipt, UvcEnumerationError> {
    if cancelled {
        return Err(UvcEnumerationError::Cancelled);
    }
    if pressure == ResourcePressure::Critical {
        return Err(UvcEnumerationError::ResourcePressureRefused);
    }
    if authority.capability != CAP_UVC_ENUMERATE {
        return Err(UvcEnumerationError::Unauthorized(
            "requires CAP-UVC-ENUMERATE-001",
        ));
    }
    if policy_generation == 0 {
        return Err(UvcEnumerationError::InvalidGeneration);
    }

    let mut nodes_inspected = 0_usize;
    let mut nodes_skipped = 0_usize;
    let mut malformed_skipped = 0_usize;
    let mut budget_hit = false;
    let mut devices = Vec::new();

    if !sysfs_v4l_root.exists() {
        return Ok(seal_receipt(
            authority.principal.clone(),
            policy_generation,
            now,
            UvcEnumerationOutcome::ZeroDevicesObserved,
            0,
            0,
            0,
            Vec::new(),
        ));
    }

    let mut entries: Vec<_> = fs::read_dir(sysfs_v4l_root)
        .map_err(|e| UvcEnumerationError::SysfsIo(e.to_string()))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let node_name = entry.file_name().to_string_lossy().into_owned();
        if !node_name.starts_with("video") {
            continue;
        }
        nodes_inspected += 1;
        if devices.len() >= MAX_UVC_DEVICES {
            budget_hit = true;
            break;
        }
        let node_dir = entry.path();

        // Only index == 0 video capture nodes (skip metadata index == 1 nodes!).
        if let Some(idx_str) = read_trimmed_opt(&node_dir.join("index"))
            && idx_str != "0"
        {
            nodes_skipped += 1;
            continue;
        }

        // Verify USB Video Class interface (`bInterfaceClass == 0e`).
        let iface_dir = node_dir.join("device");
        let iface_class = read_trimmed_opt(&iface_dir.join("bInterfaceClass"));
        if iface_class.as_deref() != Some("0e") {
            nodes_skipped += 1;
            continue;
        }

        // Locate parent USB device directory (`device/usb_device` in test fixtures or `device/..`).
        let usb_dir = if iface_dir.join("idVendor").exists() {
            iface_dir.clone()
        } else if let Some(parent) = iface_dir
            .canonicalize()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
        {
            parent
        } else {
            malformed_skipped += 1;
            continue;
        };

        let Some(usb_vid) = read_hex_u16(&usb_dir.join("idVendor")) else {
            malformed_skipped += 1;
            continue;
        };
        let Some(usb_pid) = read_hex_u16(&usb_dir.join("idProduct")) else {
            malformed_skipped += 1;
            continue;
        };
        let bcd_device = read_hex_u16(&usb_dir.join("bcdDevice")).unwrap_or(0);
        let bus_number = read_dec_u16(&usb_dir.join("busnum")).unwrap_or(0);
        let device_address = read_dec_u16(&usb_dir.join("devnum")).unwrap_or(0);
        let sysfs_name =
            read_trimmed_opt(&node_dir.join("name")).unwrap_or_else(|| node_name.clone());
        let manufacturer = read_trimmed_opt(&usb_dir.join("manufacturer")).map(truncate_label);
        let product = read_trimmed_opt(&usb_dir.join("product")).map(truncate_label);
        // Privacy hygiene: NEVER store raw USB serial in receipts — SHA-256 hash only!
        let serial_hash = read_trimmed_opt(&usb_dir.join("serial"))
            .filter(|s| !s.is_empty())
            .map(|s| ContentDigest::sha256(s.as_bytes()));

        let hardware = UvcHardwareIdentity {
            usb_vid,
            usb_pid,
            bcd_device,
            bus_number,
            device_address,
            video_node: node_name,
            sysfs_name: truncate_label(sysfs_name),
            manufacturer,
            product,
            serial_hash,
        };
        match read_candidate(&usb_dir, &iface_dir, hardware) {
            Ok(device) => {
                budget_hit |= device.modes_truncated();
                devices.push(device);
            }
            Err(UvcEnumerationError::MalformedDescriptor(_)) => malformed_skipped += 1,
            Err(error) => return Err(error),
        }
    }

    devices.sort_by(|a, b| a.hardware.cmp(&b.hardware));

    let outcome = if budget_hit {
        UvcEnumerationOutcome::BudgetBoundedPartial
    } else if devices.is_empty() {
        UvcEnumerationOutcome::ZeroDevicesObserved
    } else {
        UvcEnumerationOutcome::DevicesEnumerated
    };

    Ok(seal_receipt(
        authority.principal.clone(),
        policy_generation,
        now,
        outcome,
        nodes_inspected,
        nodes_skipped,
        malformed_skipped,
        devices,
    ))
}

fn read_blob(path: &Path) -> Result<Option<Vec<u8>>, UvcEnumerationError> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(UvcEnumerationError::SysfsIo(e.to_string())),
    };
    let mut raw = Vec::new();
    file.take(MAX_UVC_DESCRIPTOR_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| UvcEnumerationError::SysfsIo(e.to_string()))?;
    if raw.len() > MAX_UVC_DESCRIPTOR_BYTES {
        return Err(MalformedDescriptor("USB descriptors exceed 64 KiB"));
    }
    Ok(Some(raw))
}

fn read_candidate(
    usb: &Path,
    iface: &Path,
    hardware: UvcHardwareIdentity,
) -> Result<UvcDeviceRecord, UvcEnumerationError> {
    let mut audio = inspect_sibling_audio_state(usb);
    if let Some(raw) = read_blob(&usb.join("descriptors"))? {
        let configuration = read_dec_u16(&usb.join("bConfigurationValue"))
            .and_then(|n| u8::try_from(n).ok())
            .filter(|n| *n != 0)
            .ok_or(MalformedDescriptor("unknown active USB configuration"))?;
        let number = read_hex_u16(&iface.join("bInterfaceNumber"))
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(MalformedDescriptor("unknown USB video interface"))?;
        let config = active_configuration(&raw, &hardware, configuration)?;
        let (vs, has_audio) = capture_stream(config, number)?;
        if has_audio {
            audio = UvcAudioInterfaceState::AudioPresentUnclaimed;
        }
        return UvcDeviceRecord::from_vs_descriptors(hardware, audio, Some(vs));
    }
    // Isolated VS fixtures are only eligible when the native file is absent.
    let vs = read_blob(&iface.join("uvc_vs_descriptors.bin"))?;
    UvcDeviceRecord::from_vs_descriptors(hardware, audio, vs.as_deref())
}

// The Linux USB sysfs ABI concatenates descriptors. Walk bLength boundaries
// even when a device advertises an incorrect wTotalLength.
fn take_until<'a>(raw: &mut &'a [u8], kind: u8) -> Result<&'a [u8], UvcEnumerationError> {
    let start = *raw;
    while !raw.is_empty() && raw.get(1) != Some(&kind) {
        take_descriptor(raw)?;
    }
    Ok(&start[..start.len() - raw.len()])
}

fn active_configuration<'a>(
    mut raw: &'a [u8],
    hardware: &UvcHardwareIdentity,
    value: u8,
) -> Result<&'a [u8], UvcEnumerationError> {
    let device = take_descriptor(&mut raw)?;
    if device.len() != 18
        || device[1] != 1
        || device[8..10] != hardware.usb_vid.to_le_bytes()
        || device[10..12] != hardware.usb_pid.to_le_bytes()
        || device[12..14] != hardware.bcd_device.to_le_bytes()
    {
        return Err(MalformedDescriptor("USB device identity mismatch"));
    }
    let mut selected = None;
    for _ in 0..device[17] {
        let cfg = take_descriptor(&mut raw)?;
        if cfg.len() < 9 || cfg[1] != 2 {
            return Err(MalformedDescriptor("invalid USB configuration"));
        }
        let body = take_until(&mut raw, 2)?;
        if cfg[5] == value && selected.replace(body).is_some() {
            return Err(MalformedDescriptor("ambiguous active USB configuration"));
        }
    }
    if !raw.is_empty() {
        return Err(MalformedDescriptor("unexpected USB configuration"));
    }
    selected.ok_or(MalformedDescriptor("missing active USB configuration"))
}

// Linux may attach a video node to the VideoControl interface. Its VC_HEADER
// collection must identify one stream. Never pool modes across interfaces.
fn capture_stream(mut config: &[u8], number: u8) -> Result<(&[u8], bool), UvcEnumerationError> {
    let mut streams = BTreeMap::new();
    let mut selected = None;
    let mut has_audio = false;
    let mut seen = BTreeSet::new();
    take_until(&mut config, 4)?;
    while !config.is_empty() {
        let iface = take_descriptor(&mut config)?;
        if iface.len() < 9 {
            return Err(MalformedDescriptor("short USB interface"));
        }
        let body = take_until(&mut config, 4)?;
        if iface[3] != 0 {
            continue; // bandwidth alternate setting
        }
        let id = iface[2];
        if !seen.insert(id) {
            return Err(MalformedDescriptor("duplicate USB interface"));
        }
        has_audio |= iface[5] == 1;
        if iface[5] != 0x0e {
            continue;
        }
        if iface[6] == 2 {
            streams.insert(id, body);
            if id == number {
                selected = Some(id);
            }
        } else if iface[6] == 1 && id == number {
            let mut control = body;
            while !control.is_empty() {
                let d = take_descriptor(&mut control)?;
                if d[1] == 0x24
                    && d.get(2) == Some(&1)
                    && (d.len() != 13 || d[11] != 1 || selected.replace(d[12]).is_some())
                {
                    return Err(MalformedDescriptor("ambiguous VC stream collection"));
                }
            }
        }
    }
    let stream = selected
        .and_then(|id| streams.get(&id).copied())
        .ok_or(MalformedDescriptor(
            "missing linked VideoStreaming interface",
        ))?;
    Ok((stream, has_audio))
}

fn inspect_sibling_audio_state(usb_dir: &Path) -> UvcAudioInterfaceState {
    let Ok(rd) = fs::read_dir(usb_dir) else {
        return UvcAudioInterfaceState::AudioStateUnknownDisabled;
    };
    let mut saw_any_iface = false;
    for entry in rd.flatten() {
        let class_path = entry.path().join("bInterfaceClass");
        if let Some(cls) = read_trimmed_opt(&class_path) {
            saw_any_iface = true;
            if cls.eq_ignore_ascii_case("01") {
                return UvcAudioInterfaceState::AudioPresentUnclaimed;
            }
        }
    }
    if saw_any_iface {
        UvcAudioInterfaceState::NoAudioInterfacePresent
    } else {
        UvcAudioInterfaceState::AudioStateUnknownDisabled
    }
}

fn read_trimmed_opt(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }
    Some(trimmed.to_owned())
}

fn read_hex_u16(path: &Path) -> Option<u16> {
    let s = read_trimmed_opt(path)?;
    u16::from_str_radix(s.trim_start_matches("0x"), 16).ok()
}

fn read_dec_u16(path: &Path) -> Option<u16> {
    read_trimmed_opt(path)?.parse::<u16>().ok()
}

fn truncate_label(s: String) -> String {
    s.chars().filter(|c| !c.is_control()).take(128).collect()
}

#[allow(clippy::too_many_arguments)]
fn seal_receipt(
    principal: String,
    policy_generation: u64,
    evaluated_at: TimestampNs,
    outcome: UvcEnumerationOutcome,
    nodes_inspected: usize,
    nodes_skipped_non_uvc_or_metadata: usize,
    malformed_entries_skipped: usize,
    devices: Vec<UvcDeviceRecord>,
) -> UvcEnumerationReceipt {
    let mut receipt = UvcEnumerationReceipt {
        adapter_row_id: ADP_UVC_ROW_ID.to_owned(),
        adapter_generation: ADP_UVC_GENERATION.to_owned(),
        principal,
        policy_generation,
        evaluated_at,
        outcome,
        nodes_inspected,
        nodes_skipped_non_uvc_or_metadata,
        malformed_entries_skipped,
        devices,
        audio_off_verified: true,
        absence_certifiable: false,
        grants_effect_authority: false,
        receipt_digest: ContentDigest::sha256(b""),
    };
    receipt.receipt_digest = compute_receipt_digest(&receipt);
    receipt
}

fn compute_receipt_digest(r: &UvcEnumerationReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(UVC_ENUMERATION_RECEIPT_DOMAIN);
    e.text(&r.adapter_row_id);
    e.text(&r.adapter_generation);
    e.text(&r.principal);
    e.u64(r.policy_generation);
    e.i128(r.evaluated_at.0);
    e.u8(r.outcome.tag());
    e.u64(r.nodes_inspected as u64);
    e.u64(r.nodes_skipped_non_uvc_or_metadata as u64);
    e.u64(r.malformed_entries_skipped as u64);
    e.u64(r.devices.len() as u64);
    for d in &r.devices {
        e.u32(u32::from(d.hardware.usb_vid));
        e.u32(u32::from(d.hardware.usb_pid));
        e.u32(u32::from(d.hardware.bcd_device));
        e.u32(u32::from(d.hardware.bus_number));
        e.u32(u32::from(d.hardware.device_address));
        e.text(&d.hardware.video_node);
        e.text(&d.hardware.sysfs_name);
        encode_opt_str(&mut e, d.hardware.manufacturer.as_deref());
        encode_opt_str(&mut e, d.hardware.product.as_deref());
        encode_opt_digest(&mut e, d.hardware.serial_hash);
        e.u64(d.supported_modes.len() as u64);
        for m in &d.supported_modes {
            e.u8(m.format.tag());
            e.u32(u32::from(m.width));
            e.u32(u32::from(m.height));
            e.u32(m.frame_interval_100ns);
        }
        e.u8(d.audio_state.tag());
        e.bool(d.audio_capture_enabled);
        encode_opt_digest(&mut e, d.descriptor_digest);
        e.bool(d.grants_capture_authority);
    }
    e.bool(r.audio_off_verified);
    e.bool(r.absence_certifiable);
    e.bool(r.grants_effect_authority);
    ContentDigest::sha256(&e.finish())
}

fn encode_opt_str(e: &mut CanonicalEncoder, s: Option<&str>) {
    match s {
        Some(v) => {
            e.bool(true);
            e.text(v);
        }
        None => e.bool(false),
    }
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
