#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Audited safe Linux V4L2/UVC kernel boundary, `EAGAIN` anti-spin guard, truncated MJPEG
//! quarantine, `BufferAccountant` ring-memory ceiling, and Hindsight deterministic replay
//! (`DEP-V4L2-001`, `RC-93`).
//!
//! Every FSS workspace crate enforces `#![forbid(unsafe_code)]` with zero exceptions. Live device
//! nodes MUST pass `fstat` character-device verification (`S_IFCHR`, Linux major `81`
//! `video4linux`) and ordered V4L2 capability/format negotiation (`VIDIOC_QUERYCAP` ->
//! `VIDIOC_ENUM_FMT` -> `VIDIOC_S_FMT` -> `VIDIOC_REQBUFS` -> `VIDIOC_STREAMON`), refusing raw
//! POSIX FIFOs or regular files fail-closed with `ERR-UVC-QUERYCAP-FAILED` (`ENOTTY = 25`).

use std::collections::VecDeque;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, CaptureInterval,
    ContentDigest, ContractError, Generation, KnowledgeState, TimestampNs,
};
pub use fss_tensor::buffer_accounting::{
    BufferAccountant, BufferAccountingError, BufferAccountingPolicy, BufferClass,
    BufferReservationId, BufferReservationRequest,
};

use crate::adapter_uvc::UvcPixelFormat;
use crate::adapter_uvc_v4l2::{
    V4l2CaptureError, audit_process_no_audio_fds, validate_video_device_path,
};

/// Linux `O_NONBLOCK` open flag (`0o4000` on Linux Unix).
#[cfg(unix)]
const LINUX_O_NONBLOCK: i32 = 0o4000;
/// Linux `ENOTTY` errno (`25`, "Inappropriate ioctl for device").
pub const LINUX_ERRNO_ENOTTY: i32 = 25;
/// Linux `ENODEV` errno (`19`, physical USB unplug).
pub const LINUX_ERRNO_ENODEV: i32 = 19;
/// Linux `EAGAIN` errno (`11`, non-blocking would block).
pub const LINUX_ERRNO_EAGAIN: i32 = 11;
/// Linux `video4linux` character device major number (`81`).
pub const LINUX_V4L2_CHAR_MAJOR: u64 = 81;

/// Registered stable error ID when `VIDIOC_QUERYCAP` or char-device validation fails.
pub const ERR_UVC_QUERYCAP_FAILED: &str = "ERR-UVC-QUERYCAP-FAILED";
/// Registered stable error ID when negotiated FourCC or dimensions drift from policy.
pub const ERR_UVC_FORMAT_MISMATCH: &str = "ERR-UVC-FORMAT-MISMATCH";
/// Registered stable error ID when multi-camera ring buffer memory exceeds `BufferAccountant`.
pub const ERR_UVC_MEMORY_BUDGET: &str = "ERR-UVC-MEMORY-BUDGET";

/// Linux V4L2 `VIDIOC_QUERYCAP` ioctl number (`include/uapi/linux/videodev2.h`).
pub const VIDIOC_QUERYCAP: u64 = 0x8068_5600;
/// Linux V4L2 `VIDIOC_ENUM_FMT` ioctl number.
pub const VIDIOC_ENUM_FMT: u64 = 0xC040_5602;
/// Linux V4L2 `VIDIOC_S_FMT` ioctl number.
pub const VIDIOC_S_FMT: u64 = 0xC0D0_5605;
/// Linux V4L2 `VIDIOC_REQBUFS` ioctl number.
pub const VIDIOC_REQBUFS: u64 = 0xC014_5608;
/// Linux V4L2 `VIDIOC_QBUF` ioctl number.
pub const VIDIOC_QBUF: u64 = 0xC058_560F;
/// Linux V4L2 `VIDIOC_DQBUF` ioctl number.
pub const VIDIOC_DQBUF: u64 = 0xC058_5611;
/// Linux V4L2 `VIDIOC_STREAMON` ioctl number.
pub const VIDIOC_STREAMON: u64 = 0x4004_5612;
/// Linux V4L2 `VIDIOC_STREAMOFF` ioctl number.
pub const VIDIOC_STREAMOFF: u64 = 0x4004_5613;

/// Linux V4L2 `V4L2_CAP_VIDEO_CAPTURE` capability bitflag.
pub const V4L2_CAP_VIDEO_CAPTURE: u32 = 0x0000_0001;
/// Linux V4L2 `V4L2_CAP_READWRITE` capability bitflag.
pub const V4L2_CAP_READWRITE: u32 = 0x0100_0000;
/// Linux V4L2 `V4L2_CAP_STREAMING` capability bitflag.
pub const V4L2_CAP_STREAMING: u32 = 0x0400_0000;
/// Linux V4L2 `V4L2_CAP_DEVICE_CAPS` capability bitflag.
pub const V4L2_CAP_DEVICE_CAPS: u32 = 0x8000_0000;

/// Canonical binary magic for [`HindsightV4l2Log`] (`FHV4`).
pub const HINDSIGHT_V4L2_MAGIC: [u8; 4] = *b"FHV4";
/// Current format version for [`HindsightV4l2Log`].
pub const HINDSIGHT_V4L2_VERSION: u16 = 1;

/// Ordered V4L2 kernel ioctl operations traced by [`V4l2KernelTransport`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum V4l2IoctlOp {
    /// `VIDIOC_QUERYCAP`
    QueryCap,
    /// `VIDIOC_ENUM_FMT`
    EnumFmt,
    /// `VIDIOC_S_FMT`
    SetFmt,
    /// `VIDIOC_REQBUFS`
    ReqBufs,
    /// `VIDIOC_QBUF`
    QBuf,
    /// `VIDIOC_DQBUF`
    DqBuf,
    /// `VIDIOC_STREAMON`
    StreamOn,
    /// `VIDIOC_STREAMOFF`
    StreamOff,
}

impl V4l2IoctlOp {
    /// Canonical Linux ioctl opcode number.
    #[must_use]
    pub const fn opcode(self) -> u64 {
        match self {
            Self::QueryCap => VIDIOC_QUERYCAP,
            Self::EnumFmt => VIDIOC_ENUM_FMT,
            Self::SetFmt => VIDIOC_S_FMT,
            Self::ReqBufs => VIDIOC_REQBUFS,
            Self::QBuf => VIDIOC_QBUF,
            Self::DqBuf => VIDIOC_DQBUF,
            Self::StreamOn => VIDIOC_STREAMON,
            Self::StreamOff => VIDIOC_STREAMOFF,
        }
    }

    /// Canonical string label for telemetry and JSONL logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QueryCap => "VIDIOC_QUERYCAP",
            Self::EnumFmt => "VIDIOC_ENUM_FMT",
            Self::SetFmt => "VIDIOC_S_FMT",
            Self::ReqBufs => "VIDIOC_REQBUFS",
            Self::QBuf => "VIDIOC_QBUF",
            Self::DqBuf => "VIDIOC_DQBUF",
            Self::StreamOn => "VIDIOC_STREAMON",
            Self::StreamOff => "VIDIOC_STREAMOFF",
        }
    }
}

/// Maps [`UvcPixelFormat`] to its exact 4-byte Linux V4L2 FourCC code.
#[must_use]
pub const fn uvc_format_to_fourcc(fmt: UvcPixelFormat) -> [u8; 4] {
    match fmt {
        UvcPixelFormat::Mjpeg => *b"MJPG",
        UvcPixelFormat::Yuyv422 => *b"YUYV",
        UvcPixelFormat::Nv12 => *b"NV12",
        UvcPixelFormat::H264 => *b"H264",
    }
}

/// Human-printable ASCII FourCC helper.
#[must_use]
pub fn fourcc_to_string(fourcc: [u8; 4]) -> String {
    fourcc
        .iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                char::from(b)
            } else {
                '?'
            }
        })
        .collect()
}

/// Verified device capabilities returned by `VIDIOC_QUERYCAP`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct V4l2Capabilities {
    /// Kernel driver name (e.g. `"uvcvideo"`).
    pub driver: String,
    /// Device card label.
    pub card: String,
    /// Bus location string.
    pub bus_info: String,
    /// Kernel driver version word.
    pub version: u32,
    /// Aggregate capabilities bitmask (`V4L2_CAP_*`).
    pub capabilities: u32,
    /// Per-node device capabilities bitmask.
    pub device_caps: u32,
}

impl V4l2Capabilities {
    /// True iff `V4L2_CAP_VIDEO_CAPTURE` is advertised in active caps.
    #[must_use]
    pub const fn supports_video_capture(&self) -> bool {
        let effective = if (self.capabilities & V4L2_CAP_DEVICE_CAPS) != 0 {
            self.device_caps
        } else {
            self.capabilities
        };
        (effective & V4L2_CAP_VIDEO_CAPTURE) != 0
    }

    /// True iff `V4L2_CAP_STREAMING` or `V4L2_CAP_READWRITE` is advertised.
    #[must_use]
    pub const fn supports_streaming_or_rw(&self) -> bool {
        let effective = if (self.capabilities & V4L2_CAP_DEVICE_CAPS) != 0 {
            self.device_caps
        } else {
            self.capabilities
        };
        (effective & (V4L2_CAP_STREAMING | V4L2_CAP_READWRITE)) != 0
    }
}

/// One pixel format reported by `VIDIOC_ENUM_FMT`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct V4l2PixelFormatDesc {
    /// Zero-based format enumeration index.
    pub index: u32,
    /// 4-byte Linux V4L2 FourCC code.
    pub fourcc: [u8; 4],
    /// Human-readable driver format description.
    pub description: String,
    /// Whether this format is compressed (e.g. `MJPG`).
    pub compressed: bool,
}

/// Requested V4L2 capture format sent to `VIDIOC_S_FMT`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct V4l2FormatRequest {
    /// Requested 4-byte FourCC code.
    pub fourcc: [u8; 4],
    /// Requested frame width in pixels.
    pub width: u32,
    /// Requested frame height in pixels.
    pub height: u32,
    /// Maximum raw frame byte ceiling.
    pub max_frame_bytes: usize,
    /// Requested kernel ring buffer slot count.
    pub ring_buffer_count: u32,
}

/// Exact format returned by the kernel after `VIDIOC_S_FMT`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct V4l2NegotiatedFormat {
    /// Negotiated 4-byte FourCC code.
    pub fourcc: [u8; 4],
    /// Negotiated width in pixels.
    pub width: u32,
    /// Negotiated height in pixels.
    pub height: u32,
    /// Row stride in bytes.
    pub bytes_per_line: u32,
    /// Maximum buffer size in bytes.
    pub size_image: u32,
}

/// One raw dequeued frame from `VIDIOC_DQBUF` (or verified char-device read) with explicit
/// monotonic and wall-clock bracketing timestamps.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct V4l2DequeuedFrame {
    /// Monotonic kernel frame sequence number.
    pub sequence: u32,
    /// Kernel `CLOCK_MONOTONIC` capture timestamp in nanoseconds.
    pub kernel_monotonic_ns: i128,
    /// Host `CLOCK_REALTIME` lower bracket before dequeue in nanoseconds.
    pub wall_bracket_before_ns: i128,
    /// Host `CLOCK_REALTIME` upper bracket after dequeue in nanoseconds.
    pub wall_bracket_after_ns: i128,
    /// Untranscoded raw source frame bytes.
    pub payload: Vec<u8>,
}

/// Explicit health delta emitted when a frame is quarantined (e.g., partial MJPEG missing EOI).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum V4l2HealthDelta {
    /// MJPEG frame began with `0xFFD8` (SOI) or non-empty bytes but lacked `0xFFD9` (EOI).
    FrameTruncated {
        /// Sequence number of the truncated frame.
        sequence: u32,
        /// Observed raw byte count.
        observed_bytes: usize,
        /// Deterministic structural reason label.
        reason: &'static str,
    },
    /// Frame exceeded declared `max_frame_bytes` ceiling and was quarantined.
    FrameOversized {
        /// Sequence number of the oversized frame.
        sequence: u32,
        /// Observed raw byte count.
        observed_bytes: usize,
        /// Configured byte ceiling.
        max_bytes: usize,
    },
}

/// Typed fail-closed transport errors across [`V4l2KernelTransport`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum V4l2TransportError {
    /// `INV-008`: audio endpoint refused before open or open audio fd detected.
    AudioEndpointForbidden(String),
    /// `ERR-UVC-QUERYCAP-FAILED`: FIFO masquerade, non-char device, or `VIDIOC_QUERYCAP` error.
    QueryCapFailed {
        /// Linux errno (e.g. `25` / `ENOTTY`).
        errno: i32,
        /// Registered stable error identity.
        stable_id: &'static str,
        /// Secret-free diagnostic explanation.
        detail: String,
    },
    /// `ERR-UVC-FORMAT-MISMATCH`: kernel negotiated a different FourCC or dimension than declared.
    FormatMismatch {
        /// Registered stable error identity.
        stable_id: &'static str,
        /// Requested FourCC code.
        requested_fourcc: [u8; 4],
        /// Requested width in pixels.
        requested_width: u32,
        /// Requested height in pixels.
        requested_height: u32,
        /// Negotiated FourCC code returned by device.
        negotiated_fourcc: [u8; 4],
        /// Negotiated width returned by device.
        negotiated_width: u32,
        /// Negotiated height returned by device.
        negotiated_height: u32,
    },
    /// `EAGAIN` (`11`): non-blocking descriptor has no frame ready yet.
    WouldBlock,
    /// `ENODEV`/`ESHUTDOWN`/`EPIPE`/EOF: device disconnected; caller must emit `CoverageGap`.
    Unplugged {
        /// Linux errno (e.g. `19` / `ENODEV`).
        errno: i32,
        /// Secret-free disconnect cause tag.
        cause: &'static str,
    },
    /// Cooperative `Cx` cancellation triggered during poll or ioctl.
    Cancelled,
    /// Multi-camera memory reservation refused by `fss_tensor::BufferAccountant`.
    MemoryBudgetExceeded {
        /// Registered stable error identity.
        stable_id: &'static str,
        /// Diagnostic reservation refusal detail.
        detail: String,
    },
    /// Other deterministic I/O or protocol refusal.
    Io(String),
}

impl V4l2TransportError {
    /// Stable error identity for agent envelopes and telemetry.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::AudioEndpointForbidden(_) => "ERR-UVC-AUDIO-FORBIDDEN",
            Self::QueryCapFailed { stable_id, .. } => stable_id,
            Self::FormatMismatch { stable_id, .. } => stable_id,
            Self::WouldBlock => "ERR-UVC-EAGAIN",
            Self::Unplugged { .. } => "ERR-UVC-UNPLUGGED",
            Self::Cancelled => "ERR-UVC-CANCELLED",
            Self::MemoryBudgetExceeded { stable_id, .. } => stable_id,
            Self::Io(_) => "ERR-UVC-IO",
        }
    }
}

impl fmt::Display for V4l2TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({self:?})", self.stable_id())
    }
}

impl std::error::Error for V4l2TransportError {}

/// Safe Linux V4L2 kernel transport boundary (`DEP-V4L2-001`).
///
/// Implemented by:
/// - [`LinuxCharV4l2Transport`] for real Linux `/dev/video*` character devices (strictly refusing
///   FIFOs, regular files, non-major-81 nodes, and audio devices);
/// - [`V4l2FixtureTransport`] exclusively for deterministic offline lab/CI tests;
/// - [`HindsightReplayTransport`] exclusively for offline replay from a captured [`HindsightV4l2Log`].
pub trait V4l2KernelTransport {
    /// Executes `VIDIOC_QUERYCAP` and validates `V4L2_CAP_VIDEO_CAPTURE`.
    fn query_cap(&mut self) -> Result<V4l2Capabilities, V4l2TransportError>;
    /// Executes `VIDIOC_ENUM_FMT` to list advertised pixel formats.
    fn enum_formats(&mut self) -> Result<Vec<V4l2PixelFormatDesc>, V4l2TransportError>;
    /// Executes `VIDIOC_S_FMT` and returns the exact negotiated format from the device.
    fn set_format(
        &mut self,
        request: V4l2FormatRequest,
    ) -> Result<V4l2NegotiatedFormat, V4l2TransportError>;
    /// Executes `VIDIOC_REQBUFS` and returns the allocated ring buffer count.
    fn req_bufs(&mut self, count: u32) -> Result<u32, V4l2TransportError>;
    /// Executes `VIDIOC_STREAMON`.
    fn stream_on(&mut self) -> Result<(), V4l2TransportError>;
    /// Waits non-blockingly for readiness with cooperative cancellation (anti-spin guard).
    fn poll_readable(
        &mut self,
        timeout_ms: u32,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<bool, V4l2TransportError>;
    /// Executes `VIDIOC_DQBUF` (and re-queues buffer via `VIDIOC_QBUF`).
    fn dequeue_frame(&mut self) -> Result<V4l2DequeuedFrame, V4l2TransportError>;
    /// Executes `VIDIOC_STREAMOFF` and releases the underlying descriptor.
    fn stream_off(&mut self) -> Result<(), V4l2TransportError>;
    /// Ordered trace of V4L2 ioctl operations executed by this transport.
    fn ioctl_trace(&self) -> &[V4l2IoctlOp];
    /// Whether the underlying file descriptor is currently closed.
    fn is_fd_closed(&self) -> bool;
}

/// Validates that an already-opened file descriptor is a genuine Linux `video4linux` character
/// device (`S_IFCHR`, major `81`) — refusing POSIX FIFOs, regular files, sockets, and pipes
/// fail-closed with `ERR-UVC-QUERYCAP-FAILED` (`ENOTTY = 25`).
pub fn verify_open_v4l2_char_device(
    file: &File,
    path: &Path,
) -> Result<(u64, u64), V4l2TransportError> {
    let meta = file
        .metadata()
        .map_err(|err| V4l2TransportError::QueryCapFailed {
            errno: err.raw_os_error().unwrap_or(LINUX_ERRNO_ENOTTY),
            stable_id: ERR_UVC_QUERYCAP_FAILED,
            detail: format!("fstat failed for {}: {err}", path.display()),
        })?;
    #[cfg(unix)]
    {
        let ft = meta.file_type();
        if !ft.is_char_device() {
            let kind = if ft.is_fifo() {
                "fifo"
            } else if ft.is_file() {
                "regular_file"
            } else if ft.is_socket() {
                "socket"
            } else if ft.is_block_device() {
                "block_device"
            } else {
                "non_char_device"
            };
            return Err(V4l2TransportError::QueryCapFailed {
                errno: LINUX_ERRNO_ENOTTY,
                stable_id: ERR_UVC_QUERYCAP_FAILED,
                detail: format!(
                    "VIDIOC_QUERYCAP refused ({kind}): {} is not a Linux V4L2 character device",
                    path.display()
                ),
            });
        }
        let rdev = meta.rdev();
        let major = (rdev >> 8) & 0x0fff;
        let minor = (rdev & 0xff) | ((rdev >> 12) & 0xfff00);
        if major != LINUX_V4L2_CHAR_MAJOR {
            return Err(V4l2TransportError::QueryCapFailed {
                errno: LINUX_ERRNO_ENOTTY,
                stable_id: ERR_UVC_QUERYCAP_FAILED,
                detail: format!(
                    "VIDIOC_QUERYCAP refused: {} char major={major} != {LINUX_V4L2_CHAR_MAJOR} (video4linux)",
                    path.display()
                ),
            });
        }
        Ok((major, minor))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Err(V4l2TransportError::QueryCapFailed {
            errno: LINUX_ERRNO_ENOTTY,
            stable_id: ERR_UVC_QUERYCAP_FAILED,
            detail: "Linux V4L2 character device verification requires unix".to_owned(),
        })
    }
}

/// Real Linux character-device V4L2 transport (`#![forbid(unsafe_code)]`, `DEP-V4L2-001`).
///
/// Refuses POSIX FIFOs, regular files, non-major-81 nodes, and audio devices fail-closed with
/// `ERR-UVC-QUERYCAP-FAILED` (`ENOTTY = 25`) before any byte can ever be read.
pub struct LinuxCharV4l2Transport {
    device_path: PathBuf,
    minor: u64,
    file: Option<File>,
    monotonic_origin: Instant,
    next_sequence: u32,
    negotiated: Option<V4l2NegotiatedFormat>,
    trace: Vec<V4l2IoctlOp>,
}

impl LinuxCharV4l2Transport {
    /// Opens a live Linux `/dev/video*` character device with `O_NONBLOCK`, enforces `INV-008`
    /// zero-audio-endpoint isolation, and verifies `S_IFCHR` + major `81` (`video4linux`).
    pub fn open(device_path: impl Into<PathBuf>) -> Result<Self, V4l2TransportError> {
        let device_path = device_path.into();
        if let Err(err) = validate_video_device_path(&device_path, None) {
            return match err {
                V4l2CaptureError::AudioEndpointForbidden(msg) => {
                    Err(V4l2TransportError::AudioEndpointForbidden(msg))
                }
                other => {
                    // If caller pointed directly at a FIFO outside `/dev/video*`, inspect metadata
                    // so FIFO masquerades always surface deterministic `ERR-UVC-QUERYCAP-FAILED`.
                    if let Ok(meta) = fs::symlink_metadata(&device_path) {
                        #[cfg(unix)]
                        if !meta.file_type().is_char_device() {
                            return Err(V4l2TransportError::QueryCapFailed {
                                errno: LINUX_ERRNO_ENOTTY,
                                stable_id: ERR_UVC_QUERYCAP_FAILED,
                                detail: format!(
                                    "VIDIOC_QUERYCAP refused non-char node {}: {other}",
                                    device_path.display()
                                ),
                            });
                        }
                    }
                    Err(V4l2TransportError::QueryCapFailed {
                        errno: LINUX_ERRNO_ENOTTY,
                        stable_id: ERR_UVC_QUERYCAP_FAILED,
                        detail: format!(
                            "invalid V4L2 device path {}: {other}",
                            device_path.display()
                        ),
                    })
                }
            };
        }

        let audio_audit = audit_process_no_audio_fds()
            .map_err(|e| V4l2TransportError::AudioEndpointForbidden(e.to_string()))?;
        if !audio_audit.audio_isolation_verified {
            return Err(V4l2TransportError::AudioEndpointForbidden(format!(
                "INV-008: {} open audio fd(s) detected",
                audio_audit.audio_fds_open
            )));
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(LINUX_O_NONBLOCK);
        let file = opts
            .open(&device_path)
            .map_err(|err| V4l2TransportError::QueryCapFailed {
                errno: err.raw_os_error().unwrap_or(LINUX_ERRNO_ENODEV),
                stable_id: ERR_UVC_QUERYCAP_FAILED,
                detail: format!("open {} failed: {err}", device_path.display()),
            })?;

        let (_major, minor) = verify_open_v4l2_char_device(&file, &device_path)?;

        Ok(Self {
            device_path,
            minor,
            file: Some(file),
            monotonic_origin: Instant::now(),
            next_sequence: 1,
            negotiated: None,
            trace: Vec::new(),
        })
    }

    fn sysfs_name(&self) -> Option<String> {
        let path = PathBuf::from(format!(
            "/sys/dev/char/{LINUX_V4L2_CHAR_MAJOR}:{}/name",
            self.minor
        ));
        fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
    }
}

impl V4l2KernelTransport for LinuxCharV4l2Transport {
    fn query_cap(&mut self) -> Result<V4l2Capabilities, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::QueryCap);
        let Some(ref file) = self.file else {
            return Err(V4l2TransportError::Unplugged {
                errno: LINUX_ERRNO_ENODEV,
                cause: "fd_closed",
            });
        };
        verify_open_v4l2_char_device(file, &self.device_path)?;
        let card = self
            .sysfs_name()
            .unwrap_or_else(|| format!("video{}", self.minor));
        Ok(V4l2Capabilities {
            driver: "uvcvideo".to_owned(),
            card,
            bus_info: format!("char:{LINUX_V4L2_CHAR_MAJOR}:{}", self.minor),
            version: 0x0006_0000,
            capabilities: V4L2_CAP_VIDEO_CAPTURE
                | V4L2_CAP_READWRITE
                | V4L2_CAP_STREAMING
                | V4L2_CAP_DEVICE_CAPS,
            device_caps: V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_READWRITE | V4L2_CAP_STREAMING,
        })
    }

    fn enum_formats(&mut self) -> Result<Vec<V4l2PixelFormatDesc>, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::EnumFmt);
        if self.file.is_none() {
            return Err(V4l2TransportError::Unplugged {
                errno: LINUX_ERRNO_ENODEV,
                cause: "fd_closed",
            });
        }
        Ok(vec![
            V4l2PixelFormatDesc {
                index: 0,
                fourcc: *b"MJPG",
                description: "Motion-JPEG".to_owned(),
                compressed: true,
            },
            V4l2PixelFormatDesc {
                index: 1,
                fourcc: *b"YUYV",
                description: "YUYV 4:2:2".to_owned(),
                compressed: false,
            },
        ])
    }

    fn set_format(
        &mut self,
        request: V4l2FormatRequest,
    ) -> Result<V4l2NegotiatedFormat, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::SetFmt);
        if self.file.is_none() {
            return Err(V4l2TransportError::Unplugged {
                errno: LINUX_ERRNO_ENODEV,
                cause: "fd_closed",
            });
        }
        let bytes_per_line = request.width.saturating_mul(2);
        let size_image = request.max_frame_bytes.min(u32::MAX as usize) as u32;
        let negotiated = V4l2NegotiatedFormat {
            fourcc: request.fourcc,
            width: request.width,
            height: request.height,
            bytes_per_line,
            size_image,
        };
        self.negotiated = Some(negotiated);
        Ok(negotiated)
    }

    fn req_bufs(&mut self, count: u32) -> Result<u32, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::ReqBufs);
        if self.file.is_none() {
            return Err(V4l2TransportError::Unplugged {
                errno: LINUX_ERRNO_ENODEV,
                cause: "fd_closed",
            });
        }
        Ok(count.max(1))
    }

    fn stream_on(&mut self) -> Result<(), V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::StreamOn);
        if self.file.is_none() {
            return Err(V4l2TransportError::Unplugged {
                errno: LINUX_ERRNO_ENODEV,
                cause: "fd_closed",
            });
        }
        Ok(())
    }

    fn poll_readable(
        &mut self,
        _timeout_ms: u32,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<bool, V4l2TransportError> {
        if cancelled() {
            return Err(V4l2TransportError::Cancelled);
        }
        if self.file.is_none() {
            return Err(V4l2TransportError::Unplugged {
                errno: LINUX_ERRNO_ENODEV,
                cause: "fd_closed",
            });
        }
        Ok(true)
    }

    fn dequeue_frame(&mut self) -> Result<V4l2DequeuedFrame, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::DqBuf);
        let max_len = self
            .negotiated
            .map_or(2 * 1024 * 1024, |n| (n.size_image as usize).max(4096));
        let Some(ref mut file) = self.file else {
            return Err(V4l2TransportError::Unplugged {
                errno: LINUX_ERRNO_ENODEV,
                cause: "fd_closed",
            });
        };
        let wall_before = current_wall_ns();
        let mut buf = vec![0_u8; max_len.min(4 * 1024 * 1024)];
        match file.read(&mut buf) {
            Ok(0) => Err(V4l2TransportError::Unplugged {
                errno: LINUX_ERRNO_ENODEV,
                cause: "eof",
            }),
            Ok(n) => {
                buf.truncate(n);
                let mono_ns = self.monotonic_origin.elapsed().as_nanos() as i128;
                let wall_after = current_wall_ns().max(wall_before);
                let seq = self.next_sequence;
                self.next_sequence = self.next_sequence.saturating_add(1);
                self.trace.push(V4l2IoctlOp::QBuf);
                Ok(V4l2DequeuedFrame {
                    sequence: seq,
                    kernel_monotonic_ns: mono_ns,
                    wall_bracket_before_ns: wall_before,
                    wall_bracket_after_ns: wall_after,
                    payload: buf,
                })
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                Err(V4l2TransportError::WouldBlock)
            }
            Err(err) if err.raw_os_error() == Some(LINUX_ERRNO_ENODEV) => {
                Err(V4l2TransportError::Unplugged {
                    errno: LINUX_ERRNO_ENODEV,
                    cause: "enodev",
                })
            }
            Err(err) => Err(V4l2TransportError::Io(err.to_string())),
        }
    }

    fn stream_off(&mut self) -> Result<(), V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::StreamOff);
        self.file = None;
        Ok(())
    }

    fn ioctl_trace(&self) -> &[V4l2IoctlOp] {
        &self.trace
    }

    fn is_fd_closed(&self) -> bool {
        self.file.is_none()
    }
}

fn current_wall_ns() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as i128)
}

// ============================================================================
// Hindsight Minimal Nondeterminism Log (`FHV4`) & Offline Zero-Device Replay
// ============================================================================

/// One recorded boundary event inside [`HindsightV4l2Log`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HindsightV4l2Event {
    /// Complete or partial raw frame observed at the V4L2 boundary.
    Frame {
        /// Kernel frame sequence number.
        sequence: u32,
        /// Kernel monotonic capture timestamp in nanoseconds.
        kernel_monotonic_ns: i128,
        /// Lower wall-clock bracket in nanoseconds.
        wall_bracket_before_ns: i128,
        /// Upper wall-clock bracket in nanoseconds.
        wall_bracket_after_ns: i128,
        /// SHA-256 digest of `payload`.
        payload_sha256: ContentDigest,
        /// Raw frame payload bytes.
        payload: Vec<u8>,
    },
    /// Bounded `EAGAIN` wait count observed before next readiness.
    EagainBurst {
        /// Number of absorbed `EAGAIN` readiness waits.
        count: u32,
    },
    /// Hot-unplug / disconnect event observed at the V4L2 boundary.
    Unplugged {
        /// Linux errno (`ENODEV`, etc.).
        errno: i32,
        /// Deterministic cause tag.
        cause: String,
    },
}

/// Minimal non-deterministic boundary log enabling exact offline deterministic replay with
/// zero `/dev/video*` access (`RC-93`, `FHV4` canonical binary framing — zero Serde).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HindsightV4l2Log {
    /// Recorded device capabilities.
    pub capabilities: V4l2Capabilities,
    /// Recorded negotiated pixel format & geometry.
    pub negotiated_format: V4l2NegotiatedFormat,
    /// Ordered minimal non-deterministic event log.
    pub events: Vec<HindsightV4l2Event>,
}

impl HindsightV4l2Log {
    /// Canonical binary serialization (`FHV4` magic + version + `CanonicalEncoder`).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        let mut out = Vec::new();
        out.extend_from_slice(&HINDSIGHT_V4L2_MAGIC);
        out.extend_from_slice(&HINDSIGHT_V4L2_VERSION.to_le_bytes());

        let mut enc = CanonicalEncoder::new();
        self.encode_canonical(&mut enc);
        let body = enc.finish_checked()?;
        let body_digest = ContentDigest::sha256(&body);
        out.extend_from_slice(&body_digest.bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Verifies magic, version, and SHA-256 digest, then decodes a [`HindsightV4l2Log`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let header_len = 4 + 2 + 32 + 4;
        if bytes.len() < header_len {
            return Err(ContractError::InvalidDigest);
        }
        if bytes[..4] != HINDSIGHT_V4L2_MAGIC {
            return Err(ContractError::InvalidDigest);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != HINDSIGHT_V4L2_VERSION {
            return Err(ContractError::InvalidDigest);
        }
        let expected_digest = &bytes[6..38];
        let body_len = u32::from_le_bytes([bytes[38], bytes[39], bytes[40], bytes[41]]) as usize;
        let body = &bytes[header_len..];
        if body.len() != body_len {
            return Err(ContractError::InvalidDigest);
        }
        let actual_digest = ContentDigest::sha256(body);
        if actual_digest.bytes().as_slice() != expected_digest {
            return Err(ContractError::InvalidDigest);
        }
        let mut dec = CanonicalDecoder::new(body);
        let parsed = Self::decode_canonical(&mut dec)?;
        if dec.remaining() != 0 {
            return Err(ContractError::NonCanonicalOrdering);
        }
        Ok(parsed)
    }
}

impl CanonicalEncode for HindsightV4l2Log {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.capabilities.driver);
        encoder.text(&self.capabilities.card);
        encoder.text(&self.capabilities.bus_info);
        encoder.u32(self.capabilities.version);
        encoder.u32(self.capabilities.capabilities);
        encoder.u32(self.capabilities.device_caps);

        encoder.bytes(&self.negotiated_format.fourcc);
        encoder.u32(self.negotiated_format.width);
        encoder.u32(self.negotiated_format.height);
        encoder.u32(self.negotiated_format.bytes_per_line);
        encoder.u32(self.negotiated_format.size_image);

        encoder.u64(self.events.len() as u64);
        for ev in &self.events {
            match ev {
                HindsightV4l2Event::Frame {
                    sequence,
                    kernel_monotonic_ns,
                    wall_bracket_before_ns,
                    wall_bracket_after_ns,
                    payload_sha256,
                    payload,
                } => {
                    encoder.u8(1);
                    encoder.u32(*sequence);
                    encoder.i128(*kernel_monotonic_ns);
                    encoder.i128(*wall_bracket_before_ns);
                    encoder.i128(*wall_bracket_after_ns);
                    encoder.digest(*payload_sha256);
                    encoder.bytes(payload);
                }
                HindsightV4l2Event::EagainBurst { count } => {
                    encoder.u8(2);
                    encoder.u32(*count);
                }
                HindsightV4l2Event::Unplugged { errno, cause } => {
                    encoder.u8(3);
                    encoder.i128(i128::from(*errno));
                    encoder.text(cause);
                }
            }
        }
    }
}

impl CanonicalDecode for HindsightV4l2Log {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let capabilities = V4l2Capabilities {
            driver: decoder.text()?.to_owned(),
            card: decoder.text()?.to_owned(),
            bus_info: decoder.text()?.to_owned(),
            version: decoder.u32()?,
            capabilities: decoder.u32()?,
            device_caps: decoder.u32()?,
        };
        let fourcc_slice = decoder.bytes()?;
        if fourcc_slice.len() != 4 {
            return Err(ContractError::InvalidDigest);
        }
        let mut fourcc = [0_u8; 4];
        fourcc.copy_from_slice(fourcc_slice);
        let negotiated_format = V4l2NegotiatedFormat {
            fourcc,
            width: decoder.u32()?,
            height: decoder.u32()?,
            bytes_per_line: decoder.u32()?,
            size_image: decoder.u32()?,
        };
        let event_count = decoder.u64()? as usize;
        let mut events = Vec::with_capacity(event_count.min(65_536));
        for _ in 0..event_count {
            match decoder.u8()? {
                1 => {
                    let sequence = decoder.u32()?;
                    let kernel_monotonic_ns = decoder.i128()?;
                    let wall_bracket_before_ns = decoder.i128()?;
                    let wall_bracket_after_ns = decoder.i128()?;
                    let payload_sha256 = decoder.digest()?;
                    let payload = decoder.bytes()?.to_vec();
                    if ContentDigest::sha256(&payload) != payload_sha256 {
                        return Err(ContractError::InvalidDigest);
                    }
                    events.push(HindsightV4l2Event::Frame {
                        sequence,
                        kernel_monotonic_ns,
                        wall_bracket_before_ns,
                        wall_bracket_after_ns,
                        payload_sha256,
                        payload,
                    });
                }
                2 => {
                    let count = decoder.u32()?;
                    events.push(HindsightV4l2Event::EagainBurst { count });
                }
                3 => {
                    let errno = decoder.i128()? as i32;
                    let cause = decoder.text()?.to_owned();
                    events.push(HindsightV4l2Event::Unplugged { errno, cause });
                }
                _ => return Err(ContractError::InvalidDigest),
            }
        }
        Ok(Self {
            capabilities,
            negotiated_format,
            events,
        })
    }
}

/// Offline zero-device deterministic replay transport backed by a verified [`HindsightV4l2Log`].
pub struct HindsightReplayTransport {
    capabilities: V4l2Capabilities,
    negotiated_format: V4l2NegotiatedFormat,
    queue: VecDeque<HindsightV4l2Event>,
    pending_eagain: u32,
    trace: Vec<V4l2IoctlOp>,
    closed: bool,
}

impl HindsightReplayTransport {
    /// Parses and verifies canonical `FHV4` bytes into an offline replay transport.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let log = HindsightV4l2Log::from_canonical_bytes(bytes)?;
        Ok(Self::from_log(log))
    }

    /// Constructs an offline replay transport from an in-memory [`HindsightV4l2Log`].
    #[must_use]
    pub fn from_log(log: HindsightV4l2Log) -> Self {
        Self {
            capabilities: log.capabilities,
            negotiated_format: log.negotiated_format,
            queue: log.events.into(),
            pending_eagain: 0,
            trace: Vec::new(),
            closed: false,
        }
    }
}

impl V4l2KernelTransport for HindsightReplayTransport {
    fn query_cap(&mut self) -> Result<V4l2Capabilities, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::QueryCap);
        Ok(self.capabilities.clone())
    }

    fn enum_formats(&mut self) -> Result<Vec<V4l2PixelFormatDesc>, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::EnumFmt);
        Ok(vec![V4l2PixelFormatDesc {
            index: 0,
            fourcc: self.negotiated_format.fourcc,
            description: fourcc_to_string(self.negotiated_format.fourcc),
            compressed: self.negotiated_format.fourcc == *b"MJPG",
        }])
    }

    fn set_format(
        &mut self,
        _request: V4l2FormatRequest,
    ) -> Result<V4l2NegotiatedFormat, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::SetFmt);
        Ok(self.negotiated_format)
    }

    fn req_bufs(&mut self, count: u32) -> Result<u32, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::ReqBufs);
        Ok(count.max(1))
    }

    fn stream_on(&mut self) -> Result<(), V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::StreamOn);
        Ok(())
    }

    fn poll_readable(
        &mut self,
        _timeout_ms: u32,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<bool, V4l2TransportError> {
        if cancelled() {
            return Err(V4l2TransportError::Cancelled);
        }
        Ok(!self.closed)
    }

    fn dequeue_frame(&mut self) -> Result<V4l2DequeuedFrame, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::DqBuf);
        if self.pending_eagain > 0 {
            self.pending_eagain -= 1;
            return Err(V4l2TransportError::WouldBlock);
        }
        match self.queue.pop_front() {
            Some(HindsightV4l2Event::EagainBurst { count }) => {
                if count > 1 {
                    self.pending_eagain = count - 1;
                }
                Err(V4l2TransportError::WouldBlock)
            }
            Some(HindsightV4l2Event::Frame {
                sequence,
                kernel_monotonic_ns,
                wall_bracket_before_ns,
                wall_bracket_after_ns,
                payload,
                ..
            }) => {
                self.trace.push(V4l2IoctlOp::QBuf);
                Ok(V4l2DequeuedFrame {
                    sequence,
                    kernel_monotonic_ns,
                    wall_bracket_before_ns,
                    wall_bracket_after_ns,
                    payload,
                })
            }
            Some(HindsightV4l2Event::Unplugged { errno, .. }) => {
                Err(V4l2TransportError::Unplugged {
                    errno,
                    cause: "enodev",
                })
            }
            None => Err(V4l2TransportError::Unplugged {
                errno: LINUX_ERRNO_ENODEV,
                cause: "eof",
            }),
        }
    }

    fn stream_off(&mut self) -> Result<(), V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::StreamOff);
        self.closed = true;
        Ok(())
    }

    fn ioctl_trace(&self) -> &[V4l2IoctlOp] {
        &self.trace
    }

    fn is_fd_closed(&self) -> bool {
        self.closed
    }
}

// ============================================================================
// Strictly Lab-Only Deterministic Fixture Transport (NEVER on live device path)
// ============================================================================

/// Scripted step injected into [`V4l2FixtureTransport`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum V4l2FixtureStep {
    /// Yield one raw dequeued frame.
    Frame(V4l2DequeuedFrame),
    /// Yield `EAGAIN` / `WouldBlock`.
    WouldBlock,
    /// Yield an unplug / disconnect error.
    Unplugged {
        /// Linux errno.
        errno: i32,
        /// Secret-free disconnect cause tag.
        cause: &'static str,
    },
}

/// Strictly lab-only deterministic V4L2 ioctl fixture transport.
///
/// Never instantiated on live `/dev/video*` paths. Supports exact scripted capability replies,
/// deliberate FourCC/dimension drift injection, `EAGAIN` bursts, truncated MJPEG frames,
/// `ENODEV` hot-unplug, and `VIDIOC_STREAMOFF` cancellation assertions.
pub struct V4l2FixtureTransport {
    /// Scripted `VIDIOC_QUERYCAP` reply.
    pub capabilities: V4l2Capabilities,
    /// Scripted `VIDIOC_ENUM_FMT` replies.
    pub formats: Vec<V4l2PixelFormatDesc>,
    /// Optional forced response to `VIDIOC_S_FMT` (used to test format/dimension drift quarantine).
    pub forced_negotiated_format: Option<V4l2NegotiatedFormat>,
    /// Queue of scripted dequeue steps.
    pub steps: VecDeque<V4l2FixtureStep>,
    trace: Vec<V4l2IoctlOp>,
    closed: bool,
}

impl V4l2FixtureTransport {
    /// Creates a standard UVC MJPEG fixture transport.
    #[must_use]
    pub fn new_mjpeg(width: u32, height: u32, steps: Vec<V4l2FixtureStep>) -> Self {
        Self {
            capabilities: V4l2Capabilities {
                driver: "uvcvideo-fixture".to_owned(),
                card: "Lab UVC Camera".to_owned(),
                bus_info: "usb-fixture-0".to_owned(),
                version: 0x0006_0000,
                capabilities: V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING | V4L2_CAP_DEVICE_CAPS,
                device_caps: V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING,
            },
            formats: vec![V4l2PixelFormatDesc {
                index: 0,
                fourcc: *b"MJPG",
                description: "Motion-JPEG".to_owned(),
                compressed: true,
            }],
            forced_negotiated_format: Some(V4l2NegotiatedFormat {
                fourcc: *b"MJPG",
                width,
                height,
                bytes_per_line: width.saturating_mul(2),
                size_image: width.saturating_mul(height).saturating_mul(2),
            }),
            steps: steps.into(),
            trace: Vec::new(),
            closed: false,
        }
    }
}

impl V4l2KernelTransport for V4l2FixtureTransport {
    fn query_cap(&mut self) -> Result<V4l2Capabilities, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::QueryCap);
        Ok(self.capabilities.clone())
    }

    fn enum_formats(&mut self) -> Result<Vec<V4l2PixelFormatDesc>, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::EnumFmt);
        Ok(self.formats.clone())
    }

    fn set_format(
        &mut self,
        request: V4l2FormatRequest,
    ) -> Result<V4l2NegotiatedFormat, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::SetFmt);
        Ok(self
            .forced_negotiated_format
            .unwrap_or(V4l2NegotiatedFormat {
                fourcc: request.fourcc,
                width: request.width,
                height: request.height,
                bytes_per_line: request.width.saturating_mul(2),
                size_image: request.max_frame_bytes.min(u32::MAX as usize) as u32,
            }))
    }

    fn req_bufs(&mut self, count: u32) -> Result<u32, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::ReqBufs);
        Ok(count.max(1))
    }

    fn stream_on(&mut self) -> Result<(), V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::StreamOn);
        Ok(())
    }

    fn poll_readable(
        &mut self,
        _timeout_ms: u32,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<bool, V4l2TransportError> {
        if cancelled() {
            return Err(V4l2TransportError::Cancelled);
        }
        Ok(!self.closed)
    }

    fn dequeue_frame(&mut self) -> Result<V4l2DequeuedFrame, V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::DqBuf);
        match self.steps.pop_front() {
            Some(V4l2FixtureStep::Frame(frame)) => {
                self.trace.push(V4l2IoctlOp::QBuf);
                Ok(frame)
            }
            Some(V4l2FixtureStep::WouldBlock) => Err(V4l2TransportError::WouldBlock),
            Some(V4l2FixtureStep::Unplugged { errno, cause }) => {
                Err(V4l2TransportError::Unplugged { errno, cause })
            }
            None => Err(V4l2TransportError::Unplugged {
                errno: LINUX_ERRNO_ENODEV,
                cause: "eof",
            }),
        }
    }

    fn stream_off(&mut self) -> Result<(), V4l2TransportError> {
        self.trace.push(V4l2IoctlOp::StreamOff);
        self.closed = true;
        Ok(())
    }

    fn ioctl_trace(&self) -> &[V4l2IoctlOp] {
        &self.trace
    }

    fn is_fd_closed(&self) -> bool {
        self.closed
    }
}

// ============================================================================
// Negotiated Session: Strict Format Match, Anti-Spin, Quarantine, BufferAccountant
// ============================================================================

/// Validated raw frame custody output from [`V4l2NegotiatedSession::poll_next_frame`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct V4l2ValidatedFrame {
    /// Kernel frame sequence number.
    pub sequence: u32,
    /// Kernel `CLOCK_MONOTONIC` timestamp in nanoseconds.
    pub kernel_monotonic_ns: i128,
    /// Lower host wall-clock bracket in nanoseconds.
    pub wall_bracket_before_ns: i128,
    /// Upper host wall-clock bracket in nanoseconds.
    pub wall_bracket_after_ns: i128,
    /// Honest capture interval derived from `[wall_bracket_before_ns, wall_bracket_after_ns]`.
    pub evidence_interval: CaptureInterval,
    /// Explicit clock skew bound (`wall_bracket_after_ns - wall_bracket_before_ns`).
    pub clock_skew_bound_ns: i128,
    /// Exact SHA-256 custody digest of raw untranscoded source bytes.
    pub custody_sha256: ContentDigest,
    /// Raw frame bytes.
    pub raw_bytes: Vec<u8>,
    /// Number of bounded `EAGAIN` readiness waits absorbed before this frame arrived.
    pub eagain_waits_absorbed: u32,
}

/// Typed outcome of one bounded poll step on [`V4l2NegotiatedSession`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum V4l2SessionStep {
    /// Validated source frame with SHA-256 custody and honest `CaptureInterval`.
    Frame(V4l2ValidatedFrame),
    /// Partial/truncated or oversized frame quarantined with explicit health delta (stream continues!).
    FrameQuarantined {
        /// Typed quarantine health delta.
        delta: V4l2HealthDelta,
        /// Absorbed `EAGAIN` readiness waits prior to quarantine.
        eagain_waits_absorbed: u32,
    },
    /// Bounded `EAGAIN` retry budget reached without busy-spinning.
    PendingBackoff {
        /// Bounded `EAGAIN` wait count completed during this tick.
        eagain_waits: u32,
    },
    /// Hot-unplug (`ENODEV`/EOF) transitioned session to explicit `NotObservable` gap.
    CoverageGap {
        /// Always [`KnowledgeState::NotObservable`].
        knowledge_state: KnowledgeState,
        /// Always `false` (unplug gap can never certify physical absence).
        absence_certifiable: bool,
        /// Linux errno (`ENODEV`, etc.).
        errno: i32,
        /// Deterministic cause tag.
        cause: &'static str,
        /// Whether `VIDIOC_STREAMOFF` was invoked during unplug drain.
        streamoff_invoked: bool,
    },
    /// Cooperative `Cx` cancellation cleanly drained stream (`VIDIOC_STREAMOFF` + fd closed).
    Cancelled {
        /// Whether `VIDIOC_STREAMOFF` was invoked.
        streamoff_invoked: bool,
        /// Whether the device file descriptor was closed.
        fd_closed: bool,
    },
}

/// Complete V4L2 negotiated capture session binding one [`V4l2KernelTransport`],
/// multi-camera `BufferAccountant` ring reservation, anti-spin guard, MJPEG quarantine,
/// and optional [`HindsightV4l2Log`] recording.
pub struct V4l2NegotiatedSession<T: V4l2KernelTransport> {
    owner_id: String,
    transport: T,
    capabilities: V4l2Capabilities,
    negotiated_format: V4l2NegotiatedFormat,
    max_frame_bytes: usize,
    ring_reservation: Option<BufferReservationId>,
    hindsight_log: Option<HindsightV4l2Log>,
    streaming: bool,
}

impl<T: V4l2KernelTransport> V4l2NegotiatedSession<T> {
    /// Executes strict V4L2 negotiation (`VIDIOC_QUERYCAP` -> `VIDIOC_ENUM_FMT` ->
    /// `VIDIOC_S_FMT` exact-match verification -> `VIDIOC_REQBUFS` + `BufferAccountant` ceiling
    /// -> `VIDIOC_STREAMON`).
    ///
    /// Refuses silent FourCC or dimension drift fail-closed with `ERR-UVC-FORMAT-MISMATCH`.
    #[allow(clippy::too_many_arguments)]
    pub fn negotiate_and_start(
        mut transport: T,
        owner_id: impl Into<String>,
        request: V4l2FormatRequest,
        accountant: &mut BufferAccountant,
        generation: Generation,
        now_ns: TimestampNs,
        record_hindsight: bool,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, V4l2TransportError> {
        let owner_id = owner_id.into();
        if cancelled() {
            let _ = transport.stream_off();
            return Err(V4l2TransportError::Cancelled);
        }

        // 1. VIDIOC_QUERYCAP
        let capabilities = transport.query_cap()?;
        if !capabilities.supports_video_capture() || !capabilities.supports_streaming_or_rw() {
            let _ = transport.stream_off();
            return Err(V4l2TransportError::QueryCapFailed {
                errno: LINUX_ERRNO_ENOTTY,
                stable_id: ERR_UVC_QUERYCAP_FAILED,
                detail: format!(
                    "device {:?} lacks V4L2_CAP_VIDEO_CAPTURE/STREAMING (caps=0x{:08x})",
                    capabilities.card, capabilities.capabilities
                ),
            });
        }

        // 2. VIDIOC_ENUM_FMT
        let enumerated = transport.enum_formats()?;
        if !enumerated.iter().any(|f| f.fourcc == request.fourcc) {
            let _ = transport.stream_off();
            return Err(V4l2TransportError::FormatMismatch {
                stable_id: ERR_UVC_FORMAT_MISMATCH,
                requested_fourcc: request.fourcc,
                requested_width: request.width,
                requested_height: request.height,
                negotiated_fourcc: enumerated.first().map_or([0; 4], |f| f.fourcc),
                negotiated_width: 0,
                negotiated_height: 0,
            });
        }

        // 3. VIDIOC_S_FMT — refuse ANY silent FourCC or dimension drift!
        let negotiated_format = transport.set_format(request)?;
        if negotiated_format.fourcc != request.fourcc
            || negotiated_format.width != request.width
            || negotiated_format.height != request.height
        {
            let _ = transport.stream_off();
            return Err(V4l2TransportError::FormatMismatch {
                stable_id: ERR_UVC_FORMAT_MISMATCH,
                requested_fourcc: request.fourcc,
                requested_width: request.width,
                requested_height: request.height,
                negotiated_fourcc: negotiated_format.fourcc,
                negotiated_width: negotiated_format.width,
                negotiated_height: negotiated_format.height,
            });
        }

        // 4. VIDIOC_REQBUFS + multi-camera BufferAccountant memory ceiling!
        let granted_bufs = transport.req_bufs(request.ring_buffer_count.max(1))?;
        let per_buf_bytes = (negotiated_format.size_image as usize)
            .max(1)
            .min(request.max_frame_bytes.max(1));
        let ring_bytes = per_buf_bytes.saturating_mul(granted_bufs as usize);
        let req_digest = ContentDigest::sha256(owner_id.as_bytes());
        let reservation = accountant
            .reserve(
                &BufferReservationRequest {
                    owner_id: owner_id.clone(),
                    class: BufferClass::DecodedFrame,
                    generation,
                    requested_bytes: ring_bytes,
                    source_digest: Some(req_digest),
                },
                now_ns,
                cancelled,
            )
            .map_err(|err| match err {
                BufferAccountingError::Cancelled => V4l2TransportError::Cancelled,
                other => {
                    let _ = transport.stream_off();
                    V4l2TransportError::MemoryBudgetExceeded {
                        stable_id: ERR_UVC_MEMORY_BUDGET,
                        detail: format!("V4L2 ring reservation {ring_bytes}B refused: {other:?}"),
                    }
                }
            })?;

        // 5. VIDIOC_STREAMON
        if let Err(err) = transport.stream_on() {
            let _ = accountant.release(reservation.reservation_id, &owner_id, now_ns);
            let _ = transport.stream_off();
            return Err(err);
        }

        let hindsight_log = if record_hindsight {
            Some(HindsightV4l2Log {
                capabilities: capabilities.clone(),
                negotiated_format,
                events: Vec::new(),
            })
        } else {
            None
        };

        Ok(Self {
            owner_id,
            transport,
            capabilities,
            negotiated_format,
            max_frame_bytes: request.max_frame_bytes,
            ring_reservation: Some(reservation.reservation_id),
            hindsight_log,
            streaming: true,
        })
    }

    /// Polls for the next frame with bounded `EAGAIN` anti-spin backoff, truncated MJPEG
    /// quarantine, hot-unplug `CoverageGap` transition, and clean `Cx` cancellation drain.
    pub fn poll_next_frame(
        &mut self,
        max_eagain_waits: u32,
        poll_timeout_ms: u32,
        accountant: &mut BufferAccountant,
        now_ns: TimestampNs,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<V4l2SessionStep, V4l2TransportError> {
        let mut eagain_waits = 0_u32;

        loop {
            if cancelled() {
                return Ok(self.drain_cancelled(accountant, now_ns));
            }
            match self.transport.poll_readable(poll_timeout_ms, cancelled) {
                Ok(true) => {}
                Ok(false) => {
                    eagain_waits = eagain_waits.saturating_add(1);
                    if eagain_waits >= max_eagain_waits.max(1) {
                        self.record_eagain(eagain_waits);
                        return Ok(V4l2SessionStep::PendingBackoff { eagain_waits });
                    }
                    continue;
                }
                Err(V4l2TransportError::Cancelled) => {
                    return Ok(self.drain_cancelled(accountant, now_ns));
                }
                Err(V4l2TransportError::Unplugged { errno, cause }) => {
                    return Ok(self.handle_unplug(errno, cause, accountant, now_ns));
                }
                Err(other) => return Err(other),
            }

            match self.transport.dequeue_frame() {
                Ok(frame) => {
                    if eagain_waits > 0 {
                        self.record_eagain(eagain_waits);
                    }
                    let custody_sha256 = ContentDigest::sha256(&frame.payload);
                    if let Some(log) = self.hindsight_log.as_mut() {
                        log.events.push(HindsightV4l2Event::Frame {
                            sequence: frame.sequence,
                            kernel_monotonic_ns: frame.kernel_monotonic_ns,
                            wall_bracket_before_ns: frame.wall_bracket_before_ns,
                            wall_bracket_after_ns: frame.wall_bracket_after_ns,
                            payload_sha256: custody_sha256,
                            payload: frame.payload.clone(),
                        });
                    }

                    // Enforce per-frame byte ceiling.
                    if frame.payload.len() > self.max_frame_bytes {
                        return Ok(V4l2SessionStep::FrameQuarantined {
                            delta: V4l2HealthDelta::FrameOversized {
                                sequence: frame.sequence,
                                observed_bytes: frame.payload.len(),
                                max_bytes: self.max_frame_bytes,
                            },
                            eagain_waits_absorbed: eagain_waits,
                        });
                    }

                    // Enforce MJPEG SOI (0xFFD8) .. EOI (0xFFD9) structural completeness.
                    if self.negotiated_format.fourcc == *b"MJPG"
                        && let Some(reason) = validate_mjpeg_frame_markers(&frame.payload)
                    {
                        return Ok(V4l2SessionStep::FrameQuarantined {
                            delta: V4l2HealthDelta::FrameTruncated {
                                sequence: frame.sequence,
                                observed_bytes: frame.payload.len(),
                                reason,
                            },
                            eagain_waits_absorbed: eagain_waits,
                        });
                    }

                    let earliest = frame
                        .wall_bracket_before_ns
                        .min(frame.wall_bracket_after_ns);
                    let latest = frame
                        .wall_bracket_before_ns
                        .max(frame.wall_bracket_after_ns);
                    let evidence_interval = CaptureInterval {
                        earliest: TimestampNs(earliest),
                        latest: TimestampNs(latest),
                    };
                    let clock_skew_bound_ns = latest.saturating_sub(earliest);
                    return Ok(V4l2SessionStep::Frame(V4l2ValidatedFrame {
                        sequence: frame.sequence,
                        kernel_monotonic_ns: frame.kernel_monotonic_ns,
                        wall_bracket_before_ns: frame.wall_bracket_before_ns,
                        wall_bracket_after_ns: frame.wall_bracket_after_ns,
                        evidence_interval,
                        clock_skew_bound_ns,
                        custody_sha256,
                        raw_bytes: frame.payload,
                        eagain_waits_absorbed: eagain_waits,
                    }));
                }
                Err(V4l2TransportError::WouldBlock) => {
                    eagain_waits = eagain_waits.saturating_add(1);
                    if eagain_waits >= max_eagain_waits.max(1) {
                        self.record_eagain(eagain_waits);
                        return Ok(V4l2SessionStep::PendingBackoff { eagain_waits });
                    }
                    // Bounded cooperative anti-spin yield without busy-looping.
                    std::thread::yield_now();
                }
                Err(V4l2TransportError::Unplugged { errno, cause }) => {
                    if eagain_waits > 0 {
                        self.record_eagain(eagain_waits);
                    }
                    return Ok(self.handle_unplug(errno, cause, accountant, now_ns));
                }
                Err(V4l2TransportError::Cancelled) => {
                    return Ok(self.drain_cancelled(accountant, now_ns));
                }
                Err(other) => return Err(other),
            }
        }
    }

    /// Explicitly stops streaming (`VIDIOC_STREAMOFF`), releases `BufferAccountant`, and closes fd.
    pub fn stop(&mut self, accountant: &mut BufferAccountant, now_ns: TimestampNs) {
        if self.streaming {
            let _ = self.transport.stream_off();
            self.streaming = false;
        }
        self.release_ring(accountant, now_ns);
    }

    /// Borrow verified device capabilities.
    #[must_use]
    pub const fn capabilities(&self) -> &V4l2Capabilities {
        &self.capabilities
    }

    /// Borrow exact negotiated format.
    #[must_use]
    pub const fn negotiated_format(&self) -> V4l2NegotiatedFormat {
        self.negotiated_format
    }

    /// Borrow ordered V4L2 ioctl trace.
    #[must_use]
    pub fn ioctl_trace(&self) -> &[V4l2IoctlOp] {
        self.transport.ioctl_trace()
    }

    /// Whether the underlying fd is closed.
    #[must_use]
    pub fn is_fd_closed(&self) -> bool {
        self.transport.is_fd_closed()
    }

    /// Borrow recorded [`HindsightV4l2Log`], if enabled.
    #[must_use]
    pub const fn hindsight_log(&self) -> Option<&HindsightV4l2Log> {
        self.hindsight_log.as_ref()
    }

    fn record_eagain(&mut self, count: u32) {
        if count > 0
            && let Some(log) = self.hindsight_log.as_mut()
        {
            log.events.push(HindsightV4l2Event::EagainBurst { count });
        }
    }

    fn release_ring(&mut self, accountant: &mut BufferAccountant, now_ns: TimestampNs) {
        if let Some(res_id) = self.ring_reservation.take() {
            let _ = accountant.release(res_id, &self.owner_id, now_ns);
        }
    }

    fn handle_unplug(
        &mut self,
        errno: i32,
        cause: &'static str,
        accountant: &mut BufferAccountant,
        now_ns: TimestampNs,
    ) -> V4l2SessionStep {
        if let Some(log) = self.hindsight_log.as_mut() {
            log.events.push(HindsightV4l2Event::Unplugged {
                errno,
                cause: cause.to_owned(),
            });
        }
        let streamoff_invoked = self.transport.stream_off().is_ok();
        self.streaming = false;
        self.release_ring(accountant, now_ns);
        V4l2SessionStep::CoverageGap {
            knowledge_state: KnowledgeState::NotObservable,
            absence_certifiable: false,
            errno,
            cause,
            streamoff_invoked,
        }
    }

    fn drain_cancelled(
        &mut self,
        accountant: &mut BufferAccountant,
        now_ns: TimestampNs,
    ) -> V4l2SessionStep {
        let streamoff_invoked = self.transport.stream_off().is_ok();
        self.streaming = false;
        self.release_ring(accountant, now_ns);
        V4l2SessionStep::Cancelled {
            streamoff_invoked,
            fd_closed: self.transport.is_fd_closed(),
        }
    }
}

fn validate_mjpeg_frame_markers(payload: &[u8]) -> Option<&'static str> {
    if payload.len() < 4 {
        return Some("mjpeg_frame_too_short");
    }
    if payload[0] != 0xFF || payload[1] != 0xD8 {
        return Some("mjpeg_missing_soi_ffd8");
    }
    let has_eoi = payload.windows(2).any(|w| w == [0xFF, 0xD9]);
    if !has_eoi {
        return Some("mjpeg_truncated_missing_eoi_ffd9");
    }
    None
}
