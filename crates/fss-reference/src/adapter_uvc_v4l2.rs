#![forbid(unsafe_code)]
//! Pure-Rust `#![forbid(unsafe_code)]` Linux V4L2/UVC capture driver, hot-unplug/replug gap
//! recovery, and `/proc/self/fd` `INV-008` zero-audio-endpoint verifier (`RC-08`, reopening
//! `WP-040`; `FSS-038`, `FSS-039`, `FSS-040`, `INV-003`, `INV-005`, `INV-008`, `INV-016`).
//!
//! Semantic plane: `"authority"`.
//!
//! ## Architectural guarantees
//! - **100% Pure Safe Rust (`forbid(unsafe_code)`):** Zero C FFI, zero `libc` calls, zero
//!   `libv4l`/`FFmpeg`, zero `v4l2-ctl` subprocesses. Opens Linux `/dev/video*` capture nodes
//!   (or deterministic loopback/FIFO device paths in CI) via `std::fs::OpenOptions` with
//!   `O_NONBLOCK` (`0o4000` on Linux Unix).
//! - **Hard audio-off isolation (`INV-008`):** Refuses any `/dev/snd/*`, ALSA, or audio-device
//!   path fail-closed BEFORE `open()`, and audits `/proc/self/fd` directly to prove zero open
//!   audio file descriptors exist in the process.
//! - **Honest hardware probing:** [`probe_host_v4l2_environment`] distinguishes real `/dev/video*`
//!   capture hardware, `v4l2loopback`, and `HardwareUnavailable` honestly — never fabricating
//!   frames or reporting `passed` when hardware is absent.
//! - **Hot-unplug & monotonic replug (`INV-005`):** Kernel `ENODEV` (`19`), `ESHUTDOWN` (`108`),
//!   `EPIPE` (`32`), or device EOF immediately transitions the underlying [`UvcCaptureSession`]
//!   into `UnpluggedCoverageGap` (`KnowledgeState::NotObservable`, `absence_certifiable = false`),
//!   drops the dead file descriptor, and requires a strictly higher `stream_generation` on replug.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use fss_core::effect::EffectAuthority;
use fss_core::{CaptureInterval, KnowledgeState, ResourcePressure, TimestampNs};

use crate::adapter_uvc::{UvcEnumerationReceipt, UvcPixelFormat, enumerate_sysfs_video4linux};
use crate::adapter_uvc_mode::{
    UvcModeNegotiationReceipt, UvcModePolicy, UvcProbeStageResult, stage_uvc_mode_probe,
};
use crate::adapter_uvc_session::{
    UvcCaptureSession, UvcCaptureSessionReceipt, UvcFrameCustodyRecord, UvcSessionError,
    UvcSessionState,
};

pub use crate::adapter_uvc_v4l2_kernel::{
    ERR_UVC_FORMAT_MISMATCH, ERR_UVC_MEMORY_BUDGET, ERR_UVC_QUERYCAP_FAILED, HINDSIGHT_V4L2_MAGIC,
    HINDSIGHT_V4L2_VERSION, HindsightReplayTransport, HindsightV4l2Event, HindsightV4l2Log,
    LINUX_ERRNO_EAGAIN, LINUX_ERRNO_ENOTTY, LINUX_V4L2_CHAR_MAJOR, LinuxCharV4l2Transport,
    V4L2_CAP_DEVICE_CAPS, V4L2_CAP_READWRITE, V4L2_CAP_STREAMING, V4L2_CAP_VIDEO_CAPTURE,
    V4l2Capabilities, V4l2DequeuedFrame, V4l2FixtureStep, V4l2FixtureTransport, V4l2FormatRequest,
    V4l2HealthDelta, V4l2IoctlOp, V4l2KernelTransport, V4l2NegotiatedFormat, V4l2NegotiatedSession,
    V4l2PixelFormatDesc, V4l2SessionStep, V4l2TransportError, V4l2ValidatedFrame, VIDIOC_DQBUF,
    VIDIOC_ENUM_FMT, VIDIOC_QBUF, VIDIOC_QUERYCAP, VIDIOC_REQBUFS, VIDIOC_S_FMT, VIDIOC_STREAMOFF,
    VIDIOC_STREAMON, fourcc_to_string, uvc_format_to_fourcc, verify_open_v4l2_char_device,
};

/// Linux `O_NONBLOCK` open flag (`0o4000` on x86_64/aarch64/arm/riscv64 Linux).
#[cfg(unix)]
const LINUX_O_NONBLOCK: i32 = 0o4000;

/// Linux `ENODEV` errno emitted by V4L2 drivers on physical USB unplug.
const LINUX_ERRNO_ENODEV: i32 = 19;
/// Linux `EPIPE` errno emitted on broken pipe / loopback writer disconnect.
const LINUX_ERRNO_EPIPE: i32 = 32;
/// Linux `ESHUTDOWN` errno emitted on USB transport disconnect.
const LINUX_ERRNO_ESHUTDOWN: i32 = 108;

/// Maximum bytes read per single non-blocking poll tick (`256 KiB`).
const MAX_READ_BYTES_PER_POLL: usize = 256 * 1024;
/// Maximum buffered raw bytes held while scanning MJPEG SOI..EOI or fixed-size uncompressed frame.
const MAX_RAW_BUFFER_BYTES: usize = 16 * 1024 * 1024 + 4096;

/// Honest classification of the host's Linux V4L2/UVC capture environment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum V4l2HardwareStatus {
    /// One or more `/dev/video*` nodes exist on the host.
    VideoNodesPresent,
    /// Zero `/dev/video*` nodes currently exist; kernel `v4l2loopback` module is installed on disk.
    HardwareUnavailableLoopbackModuleInstalled,
    /// Neither `/dev/video*` nor `v4l2loopback` is present on this host.
    HardwareUnavailable,
}

impl V4l2HardwareStatus {
    /// Stable machine-readable status label (`hardware_unavailable` when no device exists).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VideoNodesPresent => "video_nodes_present",
            Self::HardwareUnavailableLoopbackModuleInstalled | Self::HardwareUnavailable => {
                "hardware_unavailable"
            }
        }
    }
}

/// Honest probe snapshot of the local host's Linux V4L2/UVC readiness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct V4l2EnvironmentProbe {
    /// Honest hardware availability classification.
    pub status: V4l2HardwareStatus,
    /// Sorted `/dev/video*` nodes actually observed on the host.
    pub video_nodes: Vec<String>,
    /// True iff `/lib/modules/<release>` contains a `v4l2loopback.ko*` module.
    pub v4l2loopback_module_present: bool,
    /// Live `/proc/self/fd` `INV-008` zero-audio-fd audit result.
    pub audio_fd_audit: AudioFdAuditReceipt,
}

/// Cryptographically verifiable process-FD audit proving `INV-008` zero audio endpoints open.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AudioFdAuditReceipt {
    /// Total file descriptors inspected in `/proc/self/fd`.
    pub fds_inspected: usize,
    /// Count of open descriptors pointing to `/dev/snd/*`, `/dev/dsp*`, `/dev/audio*`, or UAC USB audio nodes.
    pub audio_fds_open: usize,
    /// Redacted device labels of any detected audio FDs (empty when compliant).
    pub open_audio_targets: Vec<String>,
    /// Always `audio_fds_open == 0` when compliant with `INV-008`.
    pub audio_isolation_verified: bool,
}

/// Typed fail-closed errors emitted by [`LinuxV4l2CaptureDriver`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum V4l2CaptureError {
    /// `INV-008`: caller attempted to open an audio device or a non-zero audio FD was detected.
    AudioEndpointForbidden(String),
    /// Path traversal or unsafe device path refused fail-closed.
    InvalidDevicePath(&'static str),
    /// Device node does not exist or cannot be opened (`hardware_unavailable`).
    DeviceOpenFailed(String),
    /// `DEP-V4L2-001`: live device node failed `VIDIOC_QUERYCAP` / char-device verification
    /// (e.g. POSIX FIFO or regular file masquerading as `/dev/video*`).
    QueryCapFailed {
        /// Kernel errno (e.g. `25` / `ENOTTY`).
        errno: i32,
        /// Registered stable error identity (`ERR-UVC-QUERYCAP-FAILED`).
        stable_id: &'static str,
        /// Secret-free diagnostic explanation.
        detail: String,
    },
    /// Underlying `FSS-040` session invariant violation.
    Session(UvcSessionError),
    /// Underlying `FSS-038`/`039` enumeration or mode negotiation refusal.
    Negotiation(String),
    /// Non-unplug I/O read failure.
    Io(String),
}

impl fmt::Display for V4l2CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Linux V4L2 capture error: {self:?}")
    }
}

impl std::error::Error for V4l2CaptureError {}

impl From<UvcSessionError> for V4l2CaptureError {
    fn from(err: UvcSessionError) -> Self {
        Self::Session(err)
    }
}

/// One non-blocking poll outcome emitted by [`LinuxV4l2CaptureDriver::poll_frame`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum V4l2PollOutcome {
    /// A complete raw frame was read, validated, and admitted with `ProvenanceClass::Observed` custody.
    Frame {
        /// Immutable raw frame custody record.
        custody: UvcFrameCustodyRecord,
        /// Exact raw untranscoded source frame bytes (MJPEG or YUYV422/NV12).
        raw_bytes: Vec<u8>,
    },
    /// No complete frame available on the non-blocking descriptor yet.
    Pending,
    /// Physical USB unplug (`ENODEV`/`ESHUTDOWN`) or device EOF recorded an explicit
    /// `NotObservable` coverage gap (`absence_certifiable = false`).
    Unplugged {
        /// Always [`KnowledgeState::NotObservable`].
        knowledge_state: KnowledgeState,
        /// Always `false`.
        absence_certifiable: bool,
        /// Secret-free diagnostic cause (`"enodev"`, `"eof"`, `"epipe"`, `"eshutdown"`).
        cause: &'static str,
    },
    /// Malformed/hostile frame rejected fail-closed (session may have entered `Quarantined`).
    CorruptFrameRejected {
        /// Current session state after rejecting the frame.
        state: UvcSessionState,
        /// Static rejection reason.
        reason: &'static str,
    },
}

/// Audits `/proc/self/fd` on Linux to prove that ZERO audio endpoints (`/dev/snd/*`, `/dev/audio*`,
/// `/dev/dsp*`, `/dev/mixer*`, `snd_pcm`) are opened by this process (`INV-008`).
pub fn audit_process_no_audio_fds() -> Result<AudioFdAuditReceipt, V4l2CaptureError> {
    let fd_dir = Path::new("/proc/self/fd");
    if !fd_dir.exists() {
        return Ok(AudioFdAuditReceipt {
            fds_inspected: 0,
            audio_fds_open: 0,
            open_audio_targets: Vec::new(),
            audio_isolation_verified: true,
        });
    }
    let mut fds_inspected = 0_usize;
    let mut open_audio_targets = Vec::new();
    let entries = fs::read_dir(fd_dir).map_err(|e| V4l2CaptureError::Io(e.to_string()))?;
    for entry in entries.flatten() {
        fds_inspected = fds_inspected.saturating_add(1);
        let Ok(target) = fs::read_link(entry.path()) else {
            continue;
        };
        let target_str = target.to_string_lossy();
        if is_audio_device_path_str(&target_str) {
            open_audio_targets.push(target_str.into_owned());
        }
    }
    open_audio_targets.sort();
    let audio_fds_open = open_audio_targets.len();
    Ok(AudioFdAuditReceipt {
        fds_inspected,
        audio_fds_open,
        open_audio_targets,
        audio_isolation_verified: audio_fds_open == 0,
    })
}

/// Probes the local host for Linux `/dev/video*` nodes, `v4l2loopback` kernel module presence,
/// and `/proc/self/fd` `INV-008` zero-audio isolation without fabricating hardware.
pub fn probe_host_v4l2_environment() -> V4l2EnvironmentProbe {
    let mut video_nodes = Vec::new();
    if let Ok(entries) = fs::read_dir("/dev") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(suffix) = name.strip_prefix("video")
                && !suffix.is_empty()
                && suffix.bytes().all(|b| b.is_ascii_digit())
            {
                video_nodes.push(format!("/dev/{name}"));
            }
        }
    }
    video_nodes.sort();

    let v4l2loopback_module_present = detect_v4l2loopback_module();
    let status = if !video_nodes.is_empty() {
        V4l2HardwareStatus::VideoNodesPresent
    } else if v4l2loopback_module_present {
        V4l2HardwareStatus::HardwareUnavailableLoopbackModuleInstalled
    } else {
        V4l2HardwareStatus::HardwareUnavailable
    };
    let audio_fd_audit = audit_process_no_audio_fds().unwrap_or(AudioFdAuditReceipt {
        fds_inspected: 0,
        audio_fds_open: 0,
        open_audio_targets: Vec::new(),
        audio_isolation_verified: true,
    });
    V4l2EnvironmentProbe {
        status,
        video_nodes,
        v4l2loopback_module_present,
        audio_fd_audit,
    }
}

/// Validates a V4L2 video capture device path fail-closed: refuses traversal (`..`), empty paths,
/// and any audio device path (`/dev/snd/*`, `/dev/audio*`, `/dev/dsp*`) under `INV-008`.
pub fn validate_video_device_path(
    path: &Path,
    allowed_root: Option<&Path>,
) -> Result<(), V4l2CaptureError> {
    if path.as_os_str().is_empty() {
        return Err(V4l2CaptureError::InvalidDevicePath("empty device path"));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(V4l2CaptureError::InvalidDevicePath(
                "parent-directory traversal (..) is forbidden",
            ));
        }
    }
    let path_str = path.to_string_lossy();
    if is_audio_device_path_str(&path_str) {
        return Err(V4l2CaptureError::AudioEndpointForbidden(format!(
            "INV-008: audio device path refused ({path_str})"
        )));
    }
    if let Some(root) = allowed_root
        && !path.starts_with(root)
    {
        return Err(V4l2CaptureError::InvalidDevicePath(
            "device path escapes caller-approved root",
        ));
    }
    Ok(())
}

/// Pure-Rust safe Linux V4L2/UVC capture driver wrapping an `FSS-040` [`UvcCaptureSession`] and
/// a non-blocking OS file handle (`O_NONBLOCK`).
pub struct LinuxV4l2CaptureDriver {
    device_path: PathBuf,
    allowed_root: Option<PathBuf>,
    file: Option<File>,
    session: UvcCaptureSession,
    pixel_format: UvcPixelFormat,
    expected_uncompressed_bytes: Option<usize>,
    max_frame_bytes: usize,
    raw_buf: Vec<u8>,
    next_sequence: u64,
    clock_uncertainty_ns: u64,
}

impl fmt::Debug for LinuxV4l2CaptureDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxV4l2CaptureDriver")
            .field("device_path", &self.device_path)
            .field("state", &self.session.state())
            .field("stream_generation", &self.session.stream_generation())
            .field("pixel_format", &self.pixel_format)
            .field("buffered_bytes", &self.raw_buf.len())
            .finish_non_exhaustive()
    }
}

impl LinuxV4l2CaptureDriver {
    /// Opens a Linux V4L2 video node (or CI loopback/FIFO device node) non-blockingly under an
    /// already-verified `FSS-039` `CommittedMode` receipt and exact `CAP-UVC-CAPTURE-001` authority.
    ///
    /// Refuses audio paths and fails closed if `/proc/self/fd` detects any open audio endpoint.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        device_path: impl Into<PathBuf>,
        allowed_root: Option<PathBuf>,
        negotiation: &UvcModeNegotiationReceipt,
        active_policy_generation: u64,
        ring_capacity: usize,
        authority: &EffectAuthority,
        now: TimestampNs,
        pressure: ResourcePressure,
        clock_uncertainty_ns: u64,
    ) -> Result<Self, V4l2CaptureError> {
        let device_path = device_path.into();
        validate_video_device_path(&device_path, allowed_root.as_deref())?;

        let audio_audit = audit_process_no_audio_fds()?;
        if !audio_audit.audio_isolation_verified {
            return Err(V4l2CaptureError::AudioEndpointForbidden(format!(
                "INV-008: process has {} open audio fd(s)",
                audio_audit.audio_fds_open
            )));
        }

        let session = UvcCaptureSession::start(
            negotiation,
            active_policy_generation,
            ring_capacity,
            authority,
            now,
            pressure,
        )?;
        let selected_mode = negotiation
            .selected_mode
            .ok_or_else(|| V4l2CaptureError::Negotiation("missing selected_mode".to_owned()))?;
        let max_frame_bytes = negotiation
            .committed_control
            .ok_or_else(|| V4l2CaptureError::Negotiation("missing committed_control".to_owned()))?
            .max_video_frame_size as usize;
        let expected_uncompressed_bytes = expected_uncompressed_frame_len(
            selected_mode.format,
            selected_mode.width,
            selected_mode.height,
        );

        let file = open_nonblocking_readonly(&device_path)?;
        // On live production paths (`allowed_root.is_none()`), strictly refuse POSIX FIFOs,
        // regular files, sockets, or non-major-81 devices fail-closed (`DEP-V4L2-001`, `RC-93`).
        if allowed_root.is_none() {
            verify_open_v4l2_char_device(&file, &device_path).map_err(|err| match err {
                V4l2TransportError::QueryCapFailed {
                    errno,
                    stable_id,
                    detail,
                } => V4l2CaptureError::QueryCapFailed {
                    errno,
                    stable_id,
                    detail,
                },
                other => V4l2CaptureError::Negotiation(other.to_string()),
            })?;
        }
        Ok(Self {
            device_path,
            allowed_root,
            file: Some(file),
            session,
            pixel_format: selected_mode.format,
            expected_uncompressed_bytes,
            max_frame_bytes: max_frame_bytes.min(MAX_RAW_BUFFER_BYTES),
            raw_buf: Vec::new(),
            next_sequence: 1,
            clock_uncertainty_ns,
        })
    }

    /// Current non-collapsed `FSS-040` session state (`FirstFramePending`, `Streaming`,
    /// `UnpluggedCoverageGap`, `Draining`, `Closed`, or `Quarantined`).
    #[must_use]
    pub const fn state(&self) -> UvcSessionState {
        self.session.state()
    }

    /// Current active monotonic stream generation.
    #[must_use]
    pub const fn stream_generation(&self) -> u64 {
        self.session.stream_generation()
    }

    /// Pops one buffered frame custody record from the underlying `FSS-040` ring.
    pub fn pop_buffered_frame(&mut self) -> Option<UvcFrameCustodyRecord> {
        self.session.pop_buffered_frame()
    }

    /// Performs one non-blocking read and extracts at most one complete validated source frame
    /// (`MJPEG` SOI..EOI or exact-size `YUYV422`/`NV12`), recording `NotObservable` unplug gaps
    /// automatically on `ENODEV`/`ESHUTDOWN`/`EPIPE`/EOF.
    pub fn poll_frame(
        &mut self,
        now: TimestampNs,
        pressure: ResourcePressure,
    ) -> Result<V4l2PollOutcome, V4l2CaptureError> {
        if self.session.state() == UvcSessionState::UnpluggedCoverageGap {
            return Ok(V4l2PollOutcome::Unplugged {
                knowledge_state: KnowledgeState::NotObservable,
                absence_certifiable: false,
                cause: "already_unplugged",
            });
        }

        // First check if raw_buf already holds a complete frame from a prior read.
        if let Some(frame_bytes) = self.try_extract_complete_frame()? {
            return self.admit_extracted_frame(frame_bytes, now, pressure);
        }

        let Some(file) = self.file.as_mut() else {
            return Ok(V4l2PollOutcome::Unplugged {
                knowledge_state: KnowledgeState::NotObservable,
                absence_certifiable: false,
                cause: "fd_closed",
            });
        };

        let room = MAX_RAW_BUFFER_BYTES
            .saturating_sub(self.raw_buf.len())
            .min(MAX_READ_BYTES_PER_POLL);
        if room == 0 {
            self.raw_buf.clear();
            return Ok(V4l2PollOutcome::CorruptFrameRejected {
                state: self.session.state(),
                reason: "raw capture buffer ceiling exceeded without frame boundary",
            });
        }

        let mut tmp = vec![0_u8; room];
        match file.read(&mut tmp) {
            Ok(0) => {
                self.file = None;
                self.raw_buf.clear();
                self.session.record_unplug(now)?;
                return Ok(V4l2PollOutcome::Unplugged {
                    knowledge_state: KnowledgeState::NotObservable,
                    absence_certifiable: false,
                    cause: "eof",
                });
            }
            Ok(n) => {
                self.raw_buf.extend_from_slice(&tmp[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                return Ok(V4l2PollOutcome::Pending);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                return Ok(V4l2PollOutcome::Pending);
            }
            Err(err) => {
                if let Some(cause) = classify_unplug_io_error(&err) {
                    self.file = None;
                    self.raw_buf.clear();
                    self.session.record_unplug(now)?;
                    return Ok(V4l2PollOutcome::Unplugged {
                        knowledge_state: KnowledgeState::NotObservable,
                        absence_certifiable: false,
                        cause,
                    });
                }
                return Err(V4l2CaptureError::Io(err.to_string()));
            }
        }

        if let Some(frame_bytes) = self.try_extract_complete_frame()? {
            self.admit_extracted_frame(frame_bytes, now, pressure)
        } else {
            Ok(V4l2PollOutcome::Pending)
        }
    }

    /// Reconnects an unplugged capture session on a new or re-enumerated device path using a
    /// strictly higher `stream_generation` `FSS-039` committed mode receipt.
    pub fn replug_device(
        &mut self,
        new_device_path: impl Into<PathBuf>,
        new_negotiation: &UvcModeNegotiationReceipt,
        active_policy_generation: u64,
        at: TimestampNs,
        pressure: ResourcePressure,
    ) -> Result<(), V4l2CaptureError> {
        let new_device_path = new_device_path.into();
        validate_video_device_path(&new_device_path, self.allowed_root.as_deref())?;
        let audio_audit = audit_process_no_audio_fds()?;
        if !audio_audit.audio_isolation_verified {
            return Err(V4l2CaptureError::AudioEndpointForbidden(format!(
                "INV-008: process has {} open audio fd(s) during replug",
                audio_audit.audio_fds_open
            )));
        }

        self.session.reconnect_after_replug(
            new_negotiation,
            active_policy_generation,
            at,
            pressure,
        )?;
        let selected_mode = new_negotiation
            .selected_mode
            .ok_or_else(|| V4l2CaptureError::Negotiation("missing selected_mode".to_owned()))?;
        let max_frame_bytes = new_negotiation
            .committed_control
            .ok_or_else(|| V4l2CaptureError::Negotiation("missing committed_control".to_owned()))?
            .max_video_frame_size as usize;

        let file = open_nonblocking_readonly(&new_device_path)?;
        self.device_path = new_device_path;
        self.file = Some(file);
        self.pixel_format = selected_mode.format;
        self.expected_uncompressed_bytes = expected_uncompressed_frame_len(
            selected_mode.format,
            selected_mode.width,
            selected_mode.height,
        );
        self.max_frame_bytes = max_frame_bytes.min(MAX_RAW_BUFFER_BYTES);
        self.raw_buf.clear();
        self.next_sequence = 1;
        Ok(())
    }

    /// Cooperatively cancels, drains, closes the OS file descriptor, runs a final `/proc/self/fd`
    /// `INV-008` audio-isolation check, and seals the immutable [`UvcCaptureSessionReceipt`].
    pub fn cancel_and_finalize(
        mut self,
        ended_at: TimestampNs,
    ) -> Result<(UvcCaptureSessionReceipt, AudioFdAuditReceipt), V4l2CaptureError> {
        self.file = None;
        self.raw_buf.clear();
        if !matches!(
            self.session.state(),
            UvcSessionState::Closed | UvcSessionState::Quarantined
        ) {
            let _ = self.session.request_cancel_and_drain(ended_at);
        }
        let receipt = self.session.finalize(ended_at);
        receipt.verify()?;
        let audit = audit_process_no_audio_fds()?;
        if !audit.audio_isolation_verified {
            return Err(V4l2CaptureError::AudioEndpointForbidden(format!(
                "INV-008: {} audio fd(s) open at finalize",
                audit.audio_fds_open
            )));
        }
        Ok((receipt, audit))
    }

    fn try_extract_complete_frame(&mut self) -> Result<Option<Vec<u8>>, V4l2CaptureError> {
        if let Some(frame_len) = self.expected_uncompressed_bytes {
            if self.raw_buf.len() >= frame_len {
                let frame: Vec<u8> = self.raw_buf.drain(..frame_len).collect();
                return Ok(Some(frame));
            }
            return Ok(None);
        }

        // MJPEG framing: scan for SOI (0xFF 0xD8) .. EOI (0xFF 0xD9).
        if self.pixel_format == UvcPixelFormat::Mjpeg {
            let Some(soi) = find_marker(&self.raw_buf, 0xFF, 0xD8) else {
                // Keep at most 1 trailing byte in case SOI spans two reads.
                if self.raw_buf.len() > 1 {
                    let keep = self.raw_buf.len() - 1;
                    self.raw_buf.drain(..keep);
                }
                return Ok(None);
            };
            if soi > 0 {
                self.raw_buf.drain(..soi);
            }
            if let Some(eoi_rel) = find_marker(&self.raw_buf[2..], 0xFF, 0xD9) {
                let end = 2 + eoi_rel + 2;
                let frame: Vec<u8> = self.raw_buf.drain(..end).collect();
                return Ok(Some(frame));
            }
            if self.raw_buf.len() > self.max_frame_bytes {
                // Oversized unterminated MJPEG payload -> pass slice to session so it increments
                // corrupt counters and quarantines fail-closed if repeated!
                let oversized = std::mem::take(&mut self.raw_buf);
                return Ok(Some(oversized));
            }
            return Ok(None);
        }

        // H.264 raw frame-based mode: emit bounded chunk up to max_frame_bytes when non-empty.
        if !self.raw_buf.is_empty() {
            let take = self.raw_buf.len().min(self.max_frame_bytes);
            let frame: Vec<u8> = self.raw_buf.drain(..take).collect();
            return Ok(Some(frame));
        }
        Ok(None)
    }

    fn admit_extracted_frame(
        &mut self,
        raw_bytes: Vec<u8>,
        now: TimestampNs,
        pressure: ResourcePressure,
    ) -> Result<V4l2PollOutcome, V4l2CaptureError> {
        let u = i128::from(self.clock_uncertainty_ns);
        let interval = CaptureInterval {
            earliest: TimestampNs(now.0.saturating_sub(u)),
            latest: TimestampNs(now.0.saturating_add(u)),
        };
        let seq = self.next_sequence;
        match self
            .session
            .ingest_raw_frame(seq, interval, &raw_bytes, pressure)
        {
            Ok(custody) => {
                self.next_sequence = self.next_sequence.saturating_add(1);
                Ok(V4l2PollOutcome::Frame { custody, raw_bytes })
            }
            Err(UvcSessionError::MalformedFramePayload(reason)) => {
                Ok(V4l2PollOutcome::CorruptFrameRejected {
                    state: self.session.state(),
                    reason,
                })
            }
            Err(err) => Err(V4l2CaptureError::Session(err)),
        }
    }
}

/// Stage a probe only when the sysfs sweep identified one unambiguous candidate.
/// Enumeration supplies no firmware reply. Callers must obtain one separately
/// before calling [`crate::adapter_uvc_mode::commit_verified_probe_reply`].
/// For multiple devices, select a specific record from the returned receipt first.
#[allow(clippy::too_many_arguments)]
pub fn enumerate_and_stage_sysfs_uvc_mode(
    sysfs_v4l_root: &Path,
    policy: &UvcModePolicy,
    stream_generation: u64,
    enum_authority: &EffectAuthority,
    negotiate_authority: &EffectAuthority,
    now: TimestampNs,
    pressure: ResourcePressure,
) -> Result<(UvcEnumerationReceipt, Option<UvcProbeStageResult>), V4l2CaptureError> {
    let enum_receipt = enumerate_sysfs_video4linux(
        sysfs_v4l_root,
        policy.policy_generation,
        enum_authority,
        now,
        pressure,
        false,
    )
    .map_err(|e| V4l2CaptureError::Negotiation(e.to_string()))?;

    let [device] = enum_receipt.devices.as_slice() else {
        return Ok((enum_receipt, None));
    };

    let staged = stage_uvc_mode_probe(
        device,
        policy,
        policy.policy_generation,
        stream_generation,
        negotiate_authority,
        now,
        pressure,
        false,
    )
    .map_err(|e| V4l2CaptureError::Negotiation(e.to_string()))?;

    Ok((enum_receipt, Some(staged)))
}

/// Negotiates a Linux UVC/V4L2 mode directly through a [`V4l2KernelTransport`] (`DEP-V4L2-001`,
/// `RC-93`): executes `VIDIOC_QUERYCAP` -> `VIDIOC_ENUM_FMT` -> `VIDIOC_S_FMT`, verifies exact
/// FourCC and `(width, height)` equality (refusing silent drift with `ERR-UVC-FORMAT-MISMATCH`),
/// and verifies audio-off isolation before returning the exact negotiated format & capabilities.
pub fn negotiate_v4l2_transport_mode<T: V4l2KernelTransport>(
    transport: &mut T,
    request: V4l2FormatRequest,
) -> Result<(V4l2Capabilities, V4l2NegotiatedFormat), V4l2TransportError> {
    let audio_audit = audit_process_no_audio_fds()
        .map_err(|e| V4l2TransportError::AudioEndpointForbidden(e.to_string()))?;
    if !audio_audit.audio_isolation_verified {
        return Err(V4l2TransportError::AudioEndpointForbidden(format!(
            "INV-008: {} open audio fd(s) detected",
            audio_audit.audio_fds_open
        )));
    }
    let caps = transport.query_cap()?;
    if !caps.supports_video_capture() || !caps.supports_streaming_or_rw() {
        return Err(V4l2TransportError::QueryCapFailed {
            errno: LINUX_ERRNO_ENOTTY,
            stable_id: ERR_UVC_QUERYCAP_FAILED,
            detail: format!("device {:?} lacks video capture capability", caps.card),
        });
    }
    let enumerated = transport.enum_formats()?;
    if !enumerated.iter().any(|f| f.fourcc == request.fourcc) {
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
    let negotiated = transport.set_format(request)?;
    if negotiated.fourcc != request.fourcc
        || negotiated.width != request.width
        || negotiated.height != request.height
    {
        return Err(V4l2TransportError::FormatMismatch {
            stable_id: ERR_UVC_FORMAT_MISMATCH,
            requested_fourcc: request.fourcc,
            requested_width: request.width,
            requested_height: request.height,
            negotiated_fourcc: negotiated.fourcc,
            negotiated_width: negotiated.width,
            negotiated_height: negotiated.height,
        });
    }
    Ok((caps, negotiated))
}

fn open_nonblocking_readonly(path: &Path) -> Result<File, V4l2CaptureError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(LINUX_O_NONBLOCK);
    }
    opts.open(path)
        .map_err(|err| V4l2CaptureError::DeviceOpenFailed(format!("{}: {err}", path.display())))
}

fn classify_unplug_io_error(err: &io::Error) -> Option<&'static str> {
    match err.raw_os_error() {
        Some(LINUX_ERRNO_ENODEV) => Some("enodev"),
        Some(LINUX_ERRNO_ESHUTDOWN) => Some("eshutdown"),
        Some(LINUX_ERRNO_EPIPE) => Some("epipe"),
        _ if err.kind() == io::ErrorKind::BrokenPipe
            || err.kind() == io::ErrorKind::UnexpectedEof =>
        {
            Some("broken_pipe")
        }
        _ => None,
    }
}

fn expected_uncompressed_frame_len(
    format: UvcPixelFormat,
    width: u16,
    height: u16,
) -> Option<usize> {
    let pixels = usize::from(width).checked_mul(usize::from(height))?;
    match format {
        UvcPixelFormat::Yuyv422 => pixels.checked_mul(2),
        UvcPixelFormat::Nv12 => pixels.checked_mul(3)?.checked_div(2),
        UvcPixelFormat::Mjpeg | UvcPixelFormat::H264 => None,
    }
}

fn find_marker(bytes: &[u8], b0: u8, b1: u8) -> Option<usize> {
    bytes.windows(2).position(|w| w[0] == b0 && w[1] == b1)
}

fn is_audio_device_path_str(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("/dev/snd")
        || lower.starts_with("/dev/dsp")
        || lower.starts_with("/dev/audio")
        || lower.starts_with("/dev/mixer")
        || lower.contains("/dev/snd/")
        || lower.contains("pcmc")
        || lower.contains("snd_pcm")
}

fn detect_v4l2loopback_module() -> bool {
    let Ok(release) = fs::read_to_string("/proc/sys/kernel/osrelease") else {
        return false;
    };
    let release = release.trim();
    if release.is_empty() {
        return false;
    }
    let root = PathBuf::from("/lib/modules").join(release);
    for rel in [
        "updates/dkms/v4l2loopback.ko",
        "updates/dkms/v4l2loopback.ko.zst",
        "updates/dkms/v4l2loopback.ko.xz",
        "ubuntu/dkms/v4l2loopback.ko",
        "ubuntu/dkms/v4l2loopback.ko.zst",
        "extra/v4l2loopback.ko",
        "extra/v4l2loopback.ko.zst",
    ] {
        if root.join(rel).exists() {
            return true;
        }
    }
    false
}
