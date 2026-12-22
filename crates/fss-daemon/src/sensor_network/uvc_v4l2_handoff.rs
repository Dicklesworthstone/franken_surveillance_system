#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Clean Linux V4L2/UVC supervision handoff interface consumed by `RC-76` (`DEP-V4L2-001`, `RC-93`).
//!
//! Ensures daemon site supervision consumes ONLY the audited [`V4l2NegotiatedSession`] /
//! [`LinuxCharV4l2Transport`] boundary with strict `S_IFCHR` + major-`81` validation, exact
//! FourCC/dimension matching, `BufferAccountant` ring-memory ceilings, and `CoverageGap`
//! hot-unplug transitions — never the legacy raw-file reader.

use std::path::PathBuf;

use fss_core::{Generation, TimestampNs};
use fss_reference::adapter_uvc::UvcPixelFormat;
use fss_reference::adapter_uvc_v4l2_kernel::{
    BufferAccountant, LinuxCharV4l2Transport, V4l2FormatRequest, V4l2NegotiatedSession,
    V4l2TransportError, uvc_format_to_fourcc,
};

/// Site-supervision configuration for one owner-authorized Linux UVC/V4L2 camera node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UvcSupervisionConfig {
    /// Owner-authorized `/dev/video*` path (audio nodes refused fail-closed under `INV-008`).
    pub device_path: PathBuf,
    /// Stable sensor owner identity bound into `BufferAccountant` reservations.
    pub owner_id: String,
    /// Exact required pixel format (silent drift refused with `ERR-UVC-FORMAT-MISMATCH`).
    pub pixel_format: UvcPixelFormat,
    /// Exact required frame width in pixels.
    pub width: u32,
    /// Exact required frame height in pixels.
    pub height: u32,
    /// Maximum admitted raw frame size in bytes.
    pub max_frame_bytes: usize,
    /// Requested V4L2 kernel ring buffer count.
    pub ring_buffer_count: u32,
    /// Maximum bounded `EAGAIN` readiness waits per supervision poll tick.
    pub max_eagain_waits: u32,
    /// Non-blocking poll timeout in milliseconds.
    pub poll_timeout_ms: u32,
    /// Whether to record a `FHV4` Hindsight minimal nondeterminism log for deterministic replay.
    pub record_hindsight: bool,
}

impl UvcSupervisionConfig {
    /// Converts this supervision config into a strict [`V4l2FormatRequest`].
    #[must_use]
    pub const fn format_request(&self) -> V4l2FormatRequest {
        V4l2FormatRequest {
            fourcc: uvc_format_to_fourcc(self.pixel_format),
            width: self.width,
            height: self.height,
            max_frame_bytes: self.max_frame_bytes,
            ring_buffer_count: self.ring_buffer_count,
        }
    }
}

/// Opens and negotiates a live Linux `/dev/video*` supervision session through
/// [`LinuxCharV4l2Transport`] + [`V4l2NegotiatedSession`], enforcing `DEP-V4L2-001` char-device
/// verification, exact mode negotiation, `BufferAccountant` ceiling, and `Cx` cancellation.
pub fn open_live_v4l2_supervision_session(
    config: &UvcSupervisionConfig,
    accountant: &mut BufferAccountant,
    generation: Generation,
    now_ns: TimestampNs,
    cancelled: &dyn Fn() -> bool,
) -> Result<V4l2NegotiatedSession<LinuxCharV4l2Transport>, V4l2TransportError> {
    let transport = LinuxCharV4l2Transport::open(&config.device_path)?;
    V4l2NegotiatedSession::negotiate_and_start(
        transport,
        config.owner_id.clone(),
        config.format_request(),
        accountant,
        generation,
        now_ns,
        config.record_hindsight,
        cancelled,
    )
}
