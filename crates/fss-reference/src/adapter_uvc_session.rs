#![forbid(unsafe_code)]
//! Pure-Rust UVC capture session lifecycle, source-byte custody, `INV-005` coverage-gap
//! witnesses, `INV-008` zero-audio-artifact proof, monotonic stream-generation fencing,
//! USB unplug/replug recovery, and cooperative cancellation drain (`FSS-040` / `fss-x4a.10.3`;
//! `INV-003`, `INV-005`, `INV-008`, `INV-016`, `INV-024`).
//!
//! ## Architectural guarantees
//!
//! - **Adapter acceptance != streaming:** A newly started session enters `FirstFramePending`
//!   and transitions to `Streaming` ONLY after receiving and validating its first real frame
//!   against the committed `FSS-039` mode tuple (MJPEG SOI/EOI markers or exact uncompressed
//!   YUYV422/NV12 frame dimensions & byte ceiling).
//! - **Raw source custody (`INV-003`):** Every admitted frame seals its exact raw source byte
//!   SHA-256 (`ProvenanceClass::Observed`) and capture interval; decoded or derived artifacts
//!   never inherit source-evidence custody.
//! - **Hard audio-off zero-artifact proof (`INV-008`, `FSS-041`):** Every session and sealed
//!   receipt asserts `audio_off_verified == true`, `audio_bytes_retained == 0`, and
//!   `audio_artifacts_emitted == 0`.
//! - **Honest unplug/gap witnesses (`INV-005`, `FSS-042`):** USB disconnects (`ENODEV`),
//!   sequence drops, and pressure pauses emit explicit `UvcCoverageGapWitness` spans with
//!   `absence_certifiable = false` — missing frames are NEVER flattened into zero detections.
//! - **Monotonic stream-generation fencing:** Replugging a device requires a fresh verified
//!   `FSS-039` `CommittedMode` receipt with a strictly higher `stream_generation`; stale
//!   generations are refused fail-closed.

use std::collections::VecDeque;
use std::fmt;

use fss_core::effect::EffectAuthority;
use fss_core::{
    CanonicalEncoder, CaptureInterval, ContentDigest, ProvenanceClass, ResourcePressure,
    TimestampNs,
};

use crate::adapter_uvc::{
    ADP_UVC_GENERATION, ADP_UVC_MAX_BUFFER_FRAMES, ADP_UVC_ROW_ID, UvcAudioInterfaceState,
    UvcHardwareIdentity, UvcModeTuple, UvcPixelFormat,
};
use crate::adapter_uvc_mode::{UvcModeNegotiationReceipt, UvcNegotiationOutcome};

/// Registered digest domain for UVC capture session lifecycle receipts
/// (`SCHEMA-DOMAIN-UVC-CAPTURE-SESSION-001`).
pub const UVC_CAPTURE_SESSION_RECEIPT_DOMAIN: &str = "fss.uvc.capture_session_receipt.v1";

/// Exact capability required to run a UVC video capture session (video only; never audio!).
pub const CAP_UVC_CAPTURE: &str = "CAP-UVC-CAPTURE-001";

/// Maximum coverage-gap witnesses retained in one session receipt before saturation.
pub const MAX_UVC_COVERAGE_GAPS: usize = 512;

/// Maximum consecutive malformed/hostile frames before automatic session quarantine.
pub const MAX_CONSECUTIVE_CORRUPT_FRAMES: u32 = 3;

/// Explicit non-collapsed lifecycle state of a UVC video capture session.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum UvcSessionState {
    /// Session opened on verified `FSS-039` mode; waiting for first valid frame (NOT streaming!).
    FirstFramePending,
    /// At least one valid source frame has been verified and admitted.
    Streaming,
    /// USB device disconnected / `ENODEV`; open coverage gap active (`absence_certifiable = false`).
    UnpluggedCoverageGap,
    /// Cooperative cancellation requested; draining in-flight state, admitting zero new frames.
    Draining,
    /// Session cleanly finalized with zero leaked obligations.
    Closed,
    /// Session quarantined fail-closed on hostile frame/invariant violation.
    Quarantined,
}

impl UvcSessionState {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::FirstFramePending => 1,
            Self::Streaming => 2,
            Self::UnpluggedCoverageGap => 3,
            Self::Draining => 4,
            Self::Closed => 5,
            Self::Quarantined => 6,
        }
    }
}

/// Explicit cause of a non-absence-certifying UVC capture coverage gap (`INV-005`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum UvcCoverageGapReason {
    /// Physical USB unplug / bus reset (`ENODEV` / `ESHUTDOWN`).
    DeviceUnplugged,
    /// Host frame sequence discontinuity / dropped USB isoc/bulk frames.
    SequenceDiscontinuity,
    /// Host ring buffer reached `max_buffer_frames` under backpressure.
    RingBufferOverflow,
    /// Critical host resource pressure paused frame admission.
    ResourcePressurePause,
    /// Hostile/corrupt frame dropped or triggered session quarantine.
    CorruptFrameQuarantine,
}

impl UvcCoverageGapReason {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::DeviceUnplugged => 1,
            Self::SequenceDiscontinuity => 2,
            Self::RingBufferOverflow => 3,
            Self::ResourcePressurePause => 4,
            Self::CorruptFrameQuarantine => 5,
        }
    }
}

/// Explicit coverage gap witness emitted whenever UVC capture continuity breaks (`INV-005`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UvcCoverageGapWitness {
    /// Stream generation active when the gap started.
    pub stream_generation: u64,
    /// Gap start instant.
    pub started_at: TimestampNs,
    /// Gap end instant (or session close instant if unresolved).
    pub ended_at: TimestampNs,
    /// Exact gap cause.
    pub reason: UvcCoverageGapReason,
    /// Always `false`: a gap NEVER certifies absence of physical events!
    pub absence_certifiable: bool,
}

/// Immutable source-byte custody record for one admitted raw UVC video frame (`INV-003`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UvcFrameCustodyRecord {
    /// Stream generation that produced this frame.
    pub stream_generation: u64,
    /// Monotonic frame sequence within this `stream_generation`.
    pub sequence: u64,
    /// Conservative capture interval (never fabricated camera UTC).
    pub capture_interval: CaptureInterval,
    /// Exact raw source byte length.
    pub byte_len: u32,
    /// Exact SHA-256 of raw untranscoded source payload bytes.
    pub source_digest: ContentDigest,
    /// Always `ProvenanceClass::Observed` (distinct from derived/decoded views).
    pub provenance: ProvenanceClass,
    /// Always `0`: video capture NEVER retains audio bytes (`INV-008`).
    pub audio_bytes_retained: u64,
}

/// Immutable, tamper-evident UVC capture session receipt
/// (`SCHEMA-DOMAIN-UVC-CAPTURE-SESSION-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UvcCaptureSessionReceipt {
    /// Adapter row ID (`ADP-UVC-001`).
    pub adapter_row_id: String,
    /// Adapter generation (`gen:fss1:adapters-v1`).
    pub adapter_generation: String,
    /// Acting principal.
    pub principal: String,
    /// Governing policy generation.
    pub policy_generation: u64,
    /// Hardware identity tuple (SHA-256 `serial_hash` only; zero clear USB serial).
    pub hardware: UvcHardwareIdentity,
    /// Initial `FSS-039` mode negotiation receipt digest.
    pub initial_negotiation_digest: ContentDigest,
    /// Latest active `FSS-039` mode negotiation receipt digest (advances on replug!).
    pub latest_negotiation_digest: ContentDigest,
    /// Latest monotonic stream generation.
    pub latest_stream_generation: u64,
    /// Total replug/reconnect generation transitions completed.
    pub reconnect_count: u32,
    /// Final non-collapsed session state (`Closed` or `Quarantined`).
    pub final_state: UvcSessionState,
    /// Session open timestamp.
    pub started_at: TimestampNs,
    /// Session terminal close/quarantine timestamp.
    pub ended_at: TimestampNs,
    /// Total valid source frames admitted with raw custody digests.
    pub frames_admitted: u64,
    /// Total valid source bytes custody-hashed.
    pub total_source_bytes: u64,
    /// Total malformed/corrupt frames rejected fail-closed.
    pub frames_rejected_corrupt: u64,
    /// Total frames dropped due to ring backpressure or sequence gaps.
    pub frames_dropped_backpressure: u64,
    /// Rolling SHA-256 chain digest over every admitted [`UvcFrameCustodyRecord`].
    pub frame_custody_chain_digest: ContentDigest,
    /// Explicit non-absence-certifying coverage gaps recorded during the session.
    pub coverage_gaps: Vec<UvcCoverageGapWitness>,
    /// Observed USB sibling audio state (`INV-008`).
    pub audio_state: UvcAudioInterfaceState,
    /// Always `true`: `INV-008` hard audio-off maintained across entire session & all replugs!
    pub audio_off_verified: bool,
    /// Always `0`: zero audio bytes ever captured or retained (`FSS-041`).
    pub audio_bytes_retained: u64,
    /// Always `0`: zero audio artifacts ever emitted (`FSS-041`).
    pub audio_artifacts_emitted: u64,
    /// Always `false`: capture receipts grant ZERO downstream effect authority.
    pub grants_effect_authority: bool,
    /// Canonical SHA-256 digest under [`UVC_CAPTURE_SESSION_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl UvcCaptureSessionReceipt {
    /// Independently verifies receipt digest integrity, `INV-008` zero-audio proof,
    /// `INV-005` non-absence-certifying gap invariants, and terminal state consistency.
    pub fn verify(&self) -> Result<(), UvcSessionError> {
        if !self.audio_off_verified
            || self.audio_bytes_retained != 0
            || self.audio_artifacts_emitted != 0
            || self.grants_effect_authority
            || self.latest_stream_generation == 0
            || !matches!(
                self.final_state,
                UvcSessionState::Closed | UvcSessionState::Quarantined
            )
            || self.coverage_gaps.iter().any(|g| g.absence_certifiable)
        {
            return Err(UvcSessionError::ReceiptTampered);
        }
        if compute_session_receipt_digest(self) != self.receipt_digest {
            return Err(UvcSessionError::ReceiptTampered);
        }
        Ok(())
    }
}

/// Typed fail-closed errors for the UVC capture session lifecycle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UvcSessionError {
    /// Caller lacked exact `CAP-UVC-CAPTURE-001` capability.
    Unauthorized(&'static str),
    /// Supplied `FSS-039` negotiation receipt is tampered, uncommitted, or audio-tainted.
    InvalidNegotiationReceipt(&'static str),
    /// Stale or non-monotonic policy or stream generation refused fail-closed.
    StaleGeneration,
    /// Hardware identity changed unexpectedly on replug (different USB VID/PID/serial).
    HardwareIdentityMismatch,
    /// Session state forbids the requested transition (e.g., closed, draining, quarantined).
    InvalidStateTransition {
        /// Current state.
        current: UvcSessionState,
        /// Requested action label.
        action: &'static str,
    },
    /// Hostile or malformed video frame payload rejected (zero-len, oversized, invalid SOI/EOI).
    MalformedFramePayload(&'static str),
    /// Invalid ring-buffer bound (`0` or `> ADP_UVC_MAX_BUFFER_FRAMES`).
    InvalidRingCapacity,
    /// Critical host resource pressure refused session start or frame admission.
    ResourcePressureRefused,
    /// Receipt digest or invariant check failed.
    ReceiptTampered,
}

impl UvcSessionError {
    /// Stable registered error ID.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) => "ERR-AUTH-DENIED-001",
            Self::StaleGeneration | Self::HardwareIdentityMismatch => "ERR-PRECONDITION-STALE-001",
            Self::ResourcePressureRefused => "ERR-BUDGET-EXHAUSTED-001",
            _ => "ERR-OP-EXECUTION-FAILED-001",
        }
    }
}

impl fmt::Display for UvcSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.stable_id(), self)
    }
}

impl std::error::Error for UvcSessionError {}

/// Live, bounded pure-Rust UVC video capture session owner (`FSS-040`).
#[derive(Clone, Debug)]
pub struct UvcCaptureSession {
    principal: String,
    policy_generation: u64,
    hardware: UvcHardwareIdentity,
    audio_state: UvcAudioInterfaceState,
    initial_negotiation_digest: ContentDigest,
    latest_negotiation_digest: ContentDigest,
    active_mode: UvcModeTuple,
    max_frame_bytes: u32,
    stream_generation: u64,
    reconnect_count: u32,
    state: UvcSessionState,
    started_at: TimestampNs,
    last_sequence: Option<u64>,
    ring_capacity: usize,
    ring: VecDeque<UvcFrameCustodyRecord>,
    frames_admitted: u64,
    total_source_bytes: u64,
    frames_rejected_corrupt: u64,
    frames_dropped_backpressure: u64,
    consecutive_corrupt: u32,
    frame_custody_chain: ContentDigest,
    open_gap: Option<(TimestampNs, UvcCoverageGapReason)>,
    coverage_gaps: Vec<UvcCoverageGapWitness>,
}

impl UvcCaptureSession {
    /// Starts a new UVC capture session in `FirstFramePending` state bound to a verified
    /// `FSS-039` `CommittedMode` receipt.
    pub fn start(
        negotiation: &UvcModeNegotiationReceipt,
        active_policy_generation: u64,
        ring_capacity: usize,
        authority: &EffectAuthority,
        now: TimestampNs,
        pressure: ResourcePressure,
    ) -> Result<Self, UvcSessionError> {
        if authority.capability != CAP_UVC_CAPTURE {
            return Err(UvcSessionError::Unauthorized(
                "exact CAP-UVC-CAPTURE-001 capability required",
            ));
        }
        if ring_capacity == 0 || ring_capacity > ADP_UVC_MAX_BUFFER_FRAMES as usize {
            return Err(UvcSessionError::InvalidRingCapacity);
        }
        if pressure == ResourcePressure::Critical {
            return Err(UvcSessionError::ResourcePressureRefused);
        }
        validate_committed_negotiation(negotiation, active_policy_generation)?;
        let selected_mode =
            negotiation
                .selected_mode
                .ok_or(UvcSessionError::InvalidNegotiationReceipt(
                    "missing selected_mode",
                ))?;
        let max_frame_bytes = negotiation
            .committed_control
            .ok_or(UvcSessionError::InvalidNegotiationReceipt(
                "missing committed_control",
            ))?
            .max_video_frame_size;

        Ok(Self {
            principal: authority.principal.clone(),
            policy_generation: active_policy_generation,
            hardware: negotiation.hardware.clone(),
            audio_state: negotiation.audio_state,
            initial_negotiation_digest: negotiation.receipt_digest,
            latest_negotiation_digest: negotiation.receipt_digest,
            active_mode: selected_mode,
            max_frame_bytes,
            stream_generation: negotiation.stream_generation,
            reconnect_count: 0,
            state: UvcSessionState::FirstFramePending,
            started_at: now,
            last_sequence: None,
            ring_capacity,
            ring: VecDeque::with_capacity(ring_capacity.min(64)),
            frames_admitted: 0,
            total_source_bytes: 0,
            frames_rejected_corrupt: 0,
            frames_dropped_backpressure: 0,
            consecutive_corrupt: 0,
            frame_custody_chain: ContentDigest::sha256(b"fss.uvc.frame_chain.genesis.v1"),
            open_gap: None,
            coverage_gaps: Vec::new(),
        })
    }

    /// Current non-collapsed session state.
    #[must_use]
    pub const fn state(&self) -> UvcSessionState {
        self.state
    }

    /// Current active monotonic stream generation.
    #[must_use]
    pub const fn stream_generation(&self) -> u64 {
        self.stream_generation
    }

    /// Currently buffered frame custody records waiting for downstream consumption.
    #[must_use]
    pub fn buffered_frames(&self) -> usize {
        self.ring.len()
    }

    /// Pops the oldest buffered frame custody record (consumer drain).
    pub fn pop_buffered_frame(&mut self) -> Option<UvcFrameCustodyRecord> {
        self.ring.pop_front()
    }

    /// Admits one raw UVC video frame payload, validating format syntax, byte bounds,
    /// sequence continuity, and host pressure.
    ///
    /// Transitions `FirstFramePending -> Streaming` on the first valid frame. Quarantines the
    /// session after [`MAX_CONSECUTIVE_CORRUPT_FRAMES`] consecutive hostile payloads.
    pub fn ingest_raw_frame(
        &mut self,
        sequence: u64,
        capture_interval: CaptureInterval,
        raw_bytes: &[u8],
        pressure: ResourcePressure,
    ) -> Result<UvcFrameCustodyRecord, UvcSessionError> {
        if !matches!(
            self.state,
            UvcSessionState::FirstFramePending | UvcSessionState::Streaming
        ) {
            return Err(UvcSessionError::InvalidStateTransition {
                current: self.state,
                action: "ingest_raw_frame",
            });
        }
        if pressure == ResourcePressure::Critical {
            self.frames_dropped_backpressure = self.frames_dropped_backpressure.saturating_add(1);
            self.record_gap(
                capture_interval.earliest,
                capture_interval.latest,
                UvcCoverageGapReason::ResourcePressurePause,
            );
            return Err(UvcSessionError::ResourcePressureRefused);
        }

        if let Err(reason) =
            validate_raw_frame_payload(self.active_mode, self.max_frame_bytes, raw_bytes)
        {
            self.frames_rejected_corrupt = self.frames_rejected_corrupt.saturating_add(1);
            self.consecutive_corrupt = self.consecutive_corrupt.saturating_add(1);
            if self.consecutive_corrupt >= MAX_CONSECUTIVE_CORRUPT_FRAMES {
                self.state = UvcSessionState::Quarantined;
                self.record_gap(
                    capture_interval.earliest,
                    capture_interval.latest,
                    UvcCoverageGapReason::CorruptFrameQuarantine,
                );
            }
            return Err(UvcSessionError::MalformedFramePayload(reason));
        }
        self.consecutive_corrupt = 0;

        // Detect sequence discontinuity -> explicit coverage gap witness (never silently ignored!).
        if let Some(prev) = self.last_sequence
            && sequence != prev.saturating_add(1)
        {
            self.frames_dropped_backpressure = self
                .frames_dropped_backpressure
                .saturating_add(sequence.saturating_sub(prev.saturating_add(1)).max(1));
            self.record_gap(
                capture_interval.earliest,
                capture_interval.latest,
                UvcCoverageGapReason::SequenceDiscontinuity,
            );
        }
        self.last_sequence = Some(sequence);

        // Enforce bounded ring capacity (drop oldest with explicit gap witness if consumer fell behind).
        if self.ring.len() >= self.ring_capacity {
            let _ = self.ring.pop_front();
            self.frames_dropped_backpressure = self.frames_dropped_backpressure.saturating_add(1);
            self.record_gap(
                capture_interval.earliest,
                capture_interval.latest,
                UvcCoverageGapReason::RingBufferOverflow,
            );
        }

        let source_digest = ContentDigest::sha256(raw_bytes);
        let record = UvcFrameCustodyRecord {
            stream_generation: self.stream_generation,
            sequence,
            capture_interval,
            byte_len: u32::try_from(raw_bytes.len()).unwrap_or(u32::MAX),
            source_digest,
            provenance: ProvenanceClass::Observed,
            audio_bytes_retained: 0,
        };

        self.frame_custody_chain = extend_frame_chain(self.frame_custody_chain, &record);
        self.frames_admitted = self.frames_admitted.saturating_add(1);
        self.total_source_bytes = self
            .total_source_bytes
            .saturating_add(raw_bytes.len() as u64);
        self.ring.push_back(record.clone());
        self.state = UvcSessionState::Streaming;
        Ok(record)
    }

    /// Records a USB disconnect / unplug event (`ENODEV`), opening a non-absence-certifying
    /// coverage gap span until either clean replug reconnect or session close.
    pub fn record_unplug(&mut self, at: TimestampNs) -> Result<(), UvcSessionError> {
        if !matches!(
            self.state,
            UvcSessionState::FirstFramePending | UvcSessionState::Streaming
        ) {
            return Err(UvcSessionError::InvalidStateTransition {
                current: self.state,
                action: "record_unplug",
            });
        }
        self.state = UvcSessionState::UnpluggedCoverageGap;
        self.open_gap = Some((at, UvcCoverageGapReason::DeviceUnplugged));
        Ok(())
    }

    /// Reconnects an unplugged session using a fresh verified `FSS-039` `CommittedMode` receipt
    /// with a STRICTLY HIGHER `stream_generation` and matching hardware identity (same VID/PID/serial).
    ///
    /// Closes the unplug coverage gap witness and enters `FirstFramePending` (NOT immediately `Streaming`!).
    pub fn reconnect_after_replug(
        &mut self,
        new_negotiation: &UvcModeNegotiationReceipt,
        active_policy_generation: u64,
        at: TimestampNs,
        pressure: ResourcePressure,
    ) -> Result<(), UvcSessionError> {
        if self.state != UvcSessionState::UnpluggedCoverageGap {
            return Err(UvcSessionError::InvalidStateTransition {
                current: self.state,
                action: "reconnect_after_replug",
            });
        }
        if pressure == ResourcePressure::Critical {
            return Err(UvcSessionError::ResourcePressureRefused);
        }
        validate_committed_negotiation(new_negotiation, active_policy_generation)?;
        if new_negotiation.stream_generation <= self.stream_generation {
            return Err(UvcSessionError::StaleGeneration);
        }
        if new_negotiation.hardware.usb_vid != self.hardware.usb_vid
            || new_negotiation.hardware.usb_pid != self.hardware.usb_pid
            || new_negotiation.hardware.serial_hash != self.hardware.serial_hash
        {
            return Err(UvcSessionError::HardwareIdentityMismatch);
        }

        if let Some((gap_start, reason)) = self.open_gap.take() {
            self.record_gap(gap_start, at, reason);
        }

        let selected_mode =
            new_negotiation
                .selected_mode
                .ok_or(UvcSessionError::InvalidNegotiationReceipt(
                    "missing selected_mode",
                ))?;
        let max_frame_bytes = new_negotiation
            .committed_control
            .ok_or(UvcSessionError::InvalidNegotiationReceipt(
                "missing committed_control",
            ))?
            .max_video_frame_size;

        self.policy_generation = active_policy_generation;
        self.latest_negotiation_digest = new_negotiation.receipt_digest;
        self.active_mode = selected_mode;
        self.max_frame_bytes = max_frame_bytes;
        self.stream_generation = new_negotiation.stream_generation;
        self.audio_state = new_negotiation.audio_state;
        self.last_sequence = None;
        self.consecutive_corrupt = 0;
        self.reconnect_count = self.reconnect_count.saturating_add(1);
        self.state = UvcSessionState::FirstFramePending;
        Ok(())
    }

    /// Cooperative cancellation request (`request -> drain`): forbids new frames while allowing
    /// the caller to drain remaining buffered custody records before [`finalize`].
    pub fn request_cancel_and_drain(&mut self, at: TimestampNs) -> Result<(), UvcSessionError> {
        if matches!(
            self.state,
            UvcSessionState::Closed | UvcSessionState::Quarantined
        ) {
            return Err(UvcSessionError::InvalidStateTransition {
                current: self.state,
                action: "request_cancel_and_drain",
            });
        }
        if let Some((gap_start, reason)) = self.open_gap.take() {
            self.record_gap(gap_start, at, reason);
        }
        self.state = UvcSessionState::Draining;
        Ok(())
    }

    /// Finalizes the session (`drain -> finalize`), clearing buffered handles and sealing the
    /// immutable tamper-evident [`UvcCaptureSessionReceipt`].
    pub fn finalize(mut self, ended_at: TimestampNs) -> UvcCaptureSessionReceipt {
        if let Some((gap_start, reason)) = self.open_gap.take() {
            self.record_gap(gap_start, ended_at, reason);
        }
        self.ring.clear();
        let final_state = if self.state == UvcSessionState::Quarantined {
            UvcSessionState::Quarantined
        } else {
            UvcSessionState::Closed
        };
        let mut receipt = UvcCaptureSessionReceipt {
            adapter_row_id: ADP_UVC_ROW_ID.to_owned(),
            adapter_generation: ADP_UVC_GENERATION.to_owned(),
            principal: self.principal,
            policy_generation: self.policy_generation,
            hardware: self.hardware,
            initial_negotiation_digest: self.initial_negotiation_digest,
            latest_negotiation_digest: self.latest_negotiation_digest,
            latest_stream_generation: self.stream_generation,
            reconnect_count: self.reconnect_count,
            final_state,
            started_at: self.started_at,
            ended_at,
            frames_admitted: self.frames_admitted,
            total_source_bytes: self.total_source_bytes,
            frames_rejected_corrupt: self.frames_rejected_corrupt,
            frames_dropped_backpressure: self.frames_dropped_backpressure,
            frame_custody_chain_digest: self.frame_custody_chain,
            coverage_gaps: self.coverage_gaps,
            audio_state: self.audio_state,
            audio_off_verified: true,
            audio_bytes_retained: 0,
            audio_artifacts_emitted: 0,
            grants_effect_authority: false,
            receipt_digest: ContentDigest::sha256(b""),
        };
        receipt.receipt_digest = compute_session_receipt_digest(&receipt);
        receipt
    }

    fn record_gap(
        &mut self,
        started_at: TimestampNs,
        ended_at: TimestampNs,
        reason: UvcCoverageGapReason,
    ) {
        if self.coverage_gaps.len() < MAX_UVC_COVERAGE_GAPS {
            self.coverage_gaps.push(UvcCoverageGapWitness {
                stream_generation: self.stream_generation,
                started_at,
                ended_at: TimestampNs(ended_at.0.max(started_at.0)),
                reason,
                absence_certifiable: false,
            });
        }
    }
}

fn validate_committed_negotiation(
    negotiation: &UvcModeNegotiationReceipt,
    active_policy_generation: u64,
) -> Result<(), UvcSessionError> {
    negotiation
        .verify()
        .map_err(|_| UvcSessionError::InvalidNegotiationReceipt("negotiation digest invalid"))?;
    if negotiation.outcome != UvcNegotiationOutcome::CommittedMode {
        return Err(UvcSessionError::InvalidNegotiationReceipt(
            "negotiation receipt is not CommittedMode",
        ));
    }
    if active_policy_generation == 0 || negotiation.policy_generation != active_policy_generation {
        return Err(UvcSessionError::StaleGeneration);
    }
    if negotiation.audio_capture_enabled || !negotiation.audio_off_verified {
        return Err(UvcSessionError::InvalidNegotiationReceipt(
            "INV-008 violation: audio must be verified off",
        ));
    }
    Ok(())
}

fn validate_raw_frame_payload(
    mode: UvcModeTuple,
    max_frame_bytes: u32,
    raw: &[u8],
) -> Result<(), &'static str> {
    if raw.is_empty() {
        return Err("empty raw UVC frame");
    }
    if raw.len() > max_frame_bytes as usize {
        return Err("raw UVC frame exceeds committed dwMaxVideoFrameSize");
    }
    match mode.format {
        UvcPixelFormat::Mjpeg => {
            if raw.len() < 4 || raw[0] != 0xFF || raw[1] != 0xD8 {
                return Err("MJPEG frame missing SOI marker (0xFF 0xD8)");
            }
            if raw[raw.len() - 2] != 0xFF || raw[raw.len() - 1] != 0xD9 {
                return Err("MJPEG frame missing EOI marker (0xFF 0xD9)");
            }
        }
        UvcPixelFormat::Yuyv422 => {
            let expected = usize::from(mode.width) * usize::from(mode.height) * 2;
            if raw.len() != expected {
                return Err("YUYV422 raw frame byte length mismatch");
            }
        }
        UvcPixelFormat::Nv12 => {
            let expected = (usize::from(mode.width) * usize::from(mode.height) * 3) / 2;
            if raw.len() != expected {
                return Err("NV12 raw frame byte length mismatch");
            }
        }
        UvcPixelFormat::H264 => {
            let has_start_code =
                raw.starts_with(&[0x00, 0x00, 0x00, 0x01]) || raw.starts_with(&[0x00, 0x00, 0x01]);
            if !has_start_code {
                return Err("H264 Annex-B frame missing start code");
            }
        }
    }
    Ok(())
}

fn extend_frame_chain(prev: ContentDigest, rec: &UvcFrameCustodyRecord) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text("fss.uvc.frame_chain.step.v1");
    e.digest(prev);
    e.u64(rec.stream_generation);
    e.u64(rec.sequence);
    e.i128(rec.capture_interval.earliest.0);
    e.i128(rec.capture_interval.latest.0);
    e.u32(rec.byte_len);
    e.digest(rec.source_digest);
    e.u64(rec.audio_bytes_retained);
    ContentDigest::sha256(&e.finish())
}

fn compute_session_receipt_digest(r: &UvcCaptureSessionReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(UVC_CAPTURE_SESSION_RECEIPT_DOMAIN);
    e.text(&r.adapter_row_id);
    e.text(&r.adapter_generation);
    e.text(&r.principal);
    e.u64(r.policy_generation);
    e.u32(u32::from(r.hardware.usb_vid));
    e.u32(u32::from(r.hardware.usb_pid));
    e.u32(u32::from(r.hardware.bcd_device));
    e.text(&r.hardware.video_node);
    match r.hardware.serial_hash {
        Some(h) => {
            e.bool(true);
            e.digest(h);
        }
        None => e.bool(false),
    }
    e.digest(r.initial_negotiation_digest);
    e.digest(r.latest_negotiation_digest);
    e.u64(r.latest_stream_generation);
    e.u32(r.reconnect_count);
    e.u8(r.final_state.tag());
    e.i128(r.started_at.0);
    e.i128(r.ended_at.0);
    e.u64(r.frames_admitted);
    e.u64(r.total_source_bytes);
    e.u64(r.frames_rejected_corrupt);
    e.u64(r.frames_dropped_backpressure);
    e.digest(r.frame_custody_chain_digest);
    e.u64(r.coverage_gaps.len() as u64);
    for g in &r.coverage_gaps {
        e.u64(g.stream_generation);
        e.i128(g.started_at.0);
        e.i128(g.ended_at.0);
        e.u8(g.reason.tag());
        e.bool(g.absence_certifiable);
    }
    e.u8(r.audio_state.tag());
    e.bool(r.audio_off_verified);
    e.u64(r.audio_bytes_retained);
    e.u64(r.audio_artifacts_emitted);
    e.bool(r.grants_effect_authority);
    ContentDigest::sha256(&e.finish())
}
