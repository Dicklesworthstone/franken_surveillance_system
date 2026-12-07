#![forbid(unsafe_code)]
//! Native selected-SDP HEVC capture with independent source-protection journal barriers.
//!
//! One immutable configuration belongs to one accepted media offer. Completed pictures retain
//! their real prefix/AUD/end witnesses; markers and socket EOF never fabricate a boundary.
//! Storage pauses the whole live path. Explicit input retirement can precede checkpoint I/O,
//! after which only already-admitted windows drain under the separate publication deadline.
//! A typed abrupt read failure can seal its replay-verified prefix through the same protected
//! writer, retaining all unfinished input and the original failure rather than inventing EOF.

mod interruption;
pub use interruption::HevcReadInterruption;
use interruption::InterruptedCapture;

use std::fmt;

use fss_packet::PacketLimits;
use fss_packet::hevc::{HevcConfiguration, HevcConfigurationLimits};
use fss_publication::{LocalRootPublisher, PublishCancellation};

use super::archive_pins::{
    ArchivePinAnchor, ArchivePinError, ArchivePinState, HevcArchivePinJournal,
    JournaledArchiveProgress, JournaledHevcArchiveRetirement, JournaledHevcArchiveWriter,
};
use super::authentication::DigestCredentials;
use super::client::inband::{
    H265InbandSync, H265SyncOutcome, InbandSyncLimits, ParameterSetOrigin, RtspIntakeTelemetry,
};
use super::client::replay::ReplayWindow;
use super::client::{ClientCommand, ClientProgress, ClientState};
use super::hevc_client::pictures::{HevcPictureClientError, HevcPictureClientPoll as Event};
use super::hevc_client::{HevcClientError, HevcClientPoll};
use super::hevc_recording_capture::live::{
    AutomaticHevcRecordingStep, Control, LiveHevcRecordingConfig, control,
};
use super::hevc_recording_capture::{
    CaptureError, HevcCapturePoll, HevcCaptureRetirement, HevcPictureTimingRequest,
    HevcRecordingCapture, TimedHevcCapture,
};
use super::hevc_recording_collector::{HevcCollectionSeal, HevcRecordingCollector};
use super::live_archive::LiveArchiveCompletion;
use super::live_hevc::{
    LiveHevcConfig, LiveHevcConnection, LiveHevcError, LiveHevcFailure, LiveHevcRetirement,
    LiveHevcStep, SocketReadiness,
};
use super::recording::hevc::{HevcRecordingTiming, PreparedHevcRecording};
use super::recording::{MAX_RECORDING_BYTES, RecordingScope};
use super::recording_archive::checkpoint::ArchiveWorkLimits;
use super::recording_archive::hevc::{HevcArchiveNamespace, HevcArchiveSnapshot};
use super::recording_archive::{
    ArchiveAdmission, ArchiveError, ArchiveLimits, ArchiveWriteProgress,
};
use super::recording_collector::CollectorLimits;
use super::tcp::{TcpAuthority, TcpBinding, TcpDenial, TcpOperation, TcpRetirement, TcpTotals};

/// Owner limits and identity for a configuration obtained from the exact selected description.
/// The owner's exact payload selects one offer; this owner additionally requires exactly one
/// VPS, SPS and PPS from that offer. Missing or ambiguous configuration refuses before SETUP/PLAY.
#[derive(Clone, Debug)]
pub struct SelectedHevcRecordingConfig {
    /// Canonical sensor, stream, generation and receive-clock provenance.
    pub scope: RecordingScope,
    /// Exact expected RTP payload type; no fallback to another offer or payload is allowed.
    pub payload_type: u8,
    /// Explicit media timescale; neither arrival time nor RTP supplies decode timing.
    pub time_scale: u32,
    /// Independent original-source, picture, age and metadata bounds.
    pub limits: CollectorLimits,
    /// Owner-supplied parameter, coded-dimension and luma bounds applied before installing
    /// the selected recording configuration. The session's SDP bounds also remain in force.
    pub configuration_limits: HevcConfigurationLimits,
}

/// Finite storage policy for the codec-specific archive and its protected final drain.
#[derive(Clone, Debug)]
pub struct LiveHevcArchiveConfig {
    /// HEVC-only immutable window/catalog routing and explicit recording/decode-clock scope.
    pub namespace: HevcArchiveNamespace,
    /// Bounded inventory and immutable page sizes.
    pub limits: ArchiveLimits,
    /// Complete prepared recording allowance, including original source and all children.
    pub max_window_bytes: usize,
    /// Finite outer request, poll, timing, sealing and finalization admissions.
    pub max_steps: u64,
    /// Absolute storage deadline, including the drain after input closes.
    pub publication_deadline_ns: u64,
    /// Maximum continuous storage pause, in 1 ns..=60 seconds; no progress resets this pause.
    pub max_storage_pause_ns: u64,
}

/// Payload-free stage information; none of these outcomes authorizes an implicit retry.
#[derive(Debug)]
pub enum LiveHevcArchiveError {
    /// Invalid scope, policy, bounds or initial lease; no connection is attempted.
    Configuration,
    /// Selected SDP payload or exact VPS/SPS/PPS tuple was absent, ambiguous or unsupported.
    Selection,
    /// Original native transport, protocol or HEVC acquisition refusal.
    Network(LiveHevcError),
    /// Original timing, collection or sealing refusal.
    Capture(CaptureError),
    /// Ordinary recording/catalog publication or admission failure.
    Archive(ArchiveError),
    /// Independent journal or write-ahead protection failed and needs reconciliation.
    Pins(ArchivePinError),
    /// The live route's grant expired or was withdrawn before input retirement.
    Authority(TcpDenial),
    /// Monotonic admission time reversed; this refusal changes no state.
    ClockReversed,
    /// Absolute publication deadline expired.
    Deadline,
    /// The current continuous storage pause reached its bound.
    StoragePauseExpired,
    /// Finite outer work allowance was exhausted.
    WorkBudget,
    /// Previously admitted storage must drain before another timing, seal or flush.
    Backpressure,
    /// Input or terminal ownership has already closed.
    Closed,
    /// An impossible transition was refused without inventing EOF or completion.
    Invariant,
}
impl fmt::Display for LiveHevcArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Configuration => "invalid live HEVC archive configuration",
            Self::Selection => "selected HEVC configuration refused",
            Self::Network(_) => "live HEVC archive input refused",
            Self::Capture(_) => "live HEVC archive collection refused",
            Self::Archive(_) => "live HEVC archive publication requires reconciliation",
            Self::Pins(_) => "live HEVC archive protection requires reconciliation",
            Self::Authority(_) => "live HEVC archive authority refused",
            Self::ClockReversed => "live HEVC archive clock regressed",
            Self::Deadline => "live HEVC archive publication deadline expired",
            Self::StoragePauseExpired => "live HEVC archive storage pause expired",
            Self::WorkBudget => "live HEVC archive work allowance exhausted",
            Self::Backpressure => "live HEVC archive storage must drain first",
            Self::Closed => "live HEVC archive admission closed",
            Self::Invariant => "live HEVC archive state refused",
        })
    }
}
impl std::error::Error for LiveHevcArchiveError {}

/// Recovery and policy preflight precede any native connection attempt.
#[derive(Debug)]
pub struct LiveHevcArchiveConnectFailure {
    /// Typed failure without payload, credential, address or path disclosure.
    pub reason: LiveHevcArchiveError,
    /// A connection was attempted, not a successful RTSP session or capture.
    pub connection_attempted: bool,
}
impl fmt::Display for LiveHevcArchiveConnectFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.reason, f)
    }
}
impl std::error::Error for LiveHevcArchiveConnectFailure {}

/// Input ownership, including failures before the selected description created a collector.
#[must_use]
#[derive(Debug)]
pub struct SelectedHevcRecordingRetirement {
    /// Buffered wire, remote-session uncertainty and unfinished packet/picture work.
    /// Absent when an earlier native terminal event already transferred this ownership.
    pub connection: Option<LiveHevcRetirement>,
    /// Exact unsealed originals and any held picture; absent before SDP initialization.
    pub capture: Option<HevcCaptureRetirement>,
    /// Original event refused before the capture owner accepted it.
    pub unoffered_event: Option<Box<Event>>,
    /// Terminal socket receipt accompanying such an unoffered event.
    pub terminal_transport: Option<Box<TcpRetirement>>,
}

/// Exact unacknowledged source plus independently retained work-root candidates.
#[must_use]
#[derive(Debug)]
pub struct LiveHevcArchiveRetirement {
    /// Remaining input, unless a returned terminal event already owns it.
    pub recording: Option<SelectedHevcRecordingRetirement>,
    /// Native HEVC pending work, acknowledged inventory, journal pins and uncertain confirmation.
    pub archive: Option<JournaledHevcArchiveRetirement>,
    /// An exact window refused before the writer took ownership; never a durability claim.
    pub unoffered_window: Option<PreparedHevcRecording>,
    /// Original read cause and seal releases retained through final prefix preservation,
    /// including when a later storage failure supersedes the acquisition failure.
    pub interruption: Option<HevcReadInterruption>,
}

/// Safe timing corrections preserve the owner; fatal failures transfer all remaining work once.
#[derive(Debug)]
pub struct LiveHevcArchiveFailure {
    /// Original failure stage, not authorization to retry an ambiguous effect.
    pub reason: LiveHevcArchiveError,
    /// Present only if this call closed the owner and transferred its complete remaining state.
    pub retirement: Option<Box<LiveHevcArchiveRetirement>>,
}
impl fmt::Display for LiveHevcArchiveFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.reason, f)
    }
}
impl std::error::Error for LiveHevcArchiveFailure {}

/// Capture, admission, protected publication and indexing are separate observations.
#[must_use]
#[derive(Debug)]
pub enum LiveHevcArchiveStep {
    /// Original acquisition/capture output, except a successful prepared window owned by the writer.
    /// Before SDP initialization, protocol/auth originals are returned as Network::Protocol.
    Recording(Box<AutomaticHevcRecordingStep>),
    /// In-memory admission of the exact native HEVC recording; no storage receipt yet.
    WindowAccepted(ArchiveAdmission),
    /// Independent pin/work synchronization or ordinary archive publication progress.
    Archive(Box<JournaledArchiveProgress>),
    /// Accepted windows and final catalog finished under the independent storage deadline.
    Finished {
        /// Exact existing writer completion, including snapshot and inventory counts.
        archive: ArchiveWriteProgress,
        /// Observed source termination (EOF/EOB) and explicit owner stop remain distinguishable.
        cause: LiveArchiveCompletion,
    },
    /// Input invalidation stopped progress without sealing unsafe work or fabricating EOF.
    Stopped {
        /// Original source-bearing trigger, which may itself own terminal input.
        trigger: Box<AutomaticHevcRecordingStep>,
        /// All other remaining capture, archive and pin obligations.
        retained: Box<LiveHevcArchiveRetirement>,
    },
    /// Terminal output already transferred; no repeated completion or publication receipt.
    Ended,
}

/// One authorized socket, one selected configuration, one capture slot and one protected writer.
///
/// Storage work never reads the socket. Input is closed immediately by finish_capture, even
/// after WindowAccepted and before its first checkpoint. Source admitted to the writer remains
/// protected by the same pin -> work -> confirmation -> window/page barriers as cold HEVC work.
#[must_use]
pub struct JournaledLiveHevcArchive<'a, 'p> {
    connection: Option<LiveHevcConnection>,
    capture: Option<HevcRecordingCapture>,
    selected: Option<SelectedHevcRecordingConfig>,
    supplied_collector: Option<HevcRecordingCollector>,
    writer: Option<JournaledHevcArchiveWriter<'a, 'p>>,
    binding: TcpBinding,
    awaiting_sender: bool,
    live_deadline_ns: u64,
    publication_deadline_ns: u64,
    max_window_bytes: usize,
    remaining_steps: u64,
    max_storage_pause_ns: u64,
    storage_since_ns: Option<u64>,
    last_ns: u64,
    ready: bool,
    next: Option<Control>,
    keepalive: ClientCommand,
    replay: Option<ReplayWindow>,
    timing_lookahead_enabled: bool,
    allow_inband_parameter_sets: bool,
    inband_limits: InbandSyncLimits,
    inband_sync: Option<H265InbandSync>,
    telemetry: RtspIntakeTelemetry,
    control_blocked: bool,
    network_ended: bool,
    completion: Option<LiveArchiveCompletion>,
    interrupted: Option<InterruptedCapture>,
    finished: bool,
    last_anchor: ArchivePinAnchor,
    last_pins: ArchivePinState,
}
impl fmt::Debug for JournaledLiveHevcArchive<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JournaledLiveHevcArchive")
            .field("state", &self.state())
            .field("configured", &self.capture.is_some())
            .field("ready", &self.ready)
            .field("keepalive", &self.keepalive)
            .field("replay", &self.replay)
            .field("completion", &self.completion)
            .field("remaining_steps", &self.remaining_steps)
            .finish_non_exhaustive()
    }
}
impl<'a, 'p> JournaledLiveHevcArchive<'a, 'p> {
    /// Validate all owner ceilings and settled protected HEVC history before connecting once.
    /// SDP supplies only the exact selected configuration, never authority or capture timing.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::result_large_err)]
    pub fn connect(
        live: LiveHevcConfig,
        recording: SelectedHevcRecordingConfig,
        archive: LiveHevcArchiveConfig,
        work: ArchiveWorkLimits,
        publisher: &'a mut LocalRootPublisher,
        pins: &'p mut HevcArchivePinJournal,
        now: u64,
        authority: &dyn TcpAuthority,
        cancel: &dyn PublishCancellation,
    ) -> Result<Self, LiveHevcArchiveConnectFailure> {
        let refused = |reason| LiveHevcArchiveConnectFailure {
            reason,
            connection_attempted: false,
        };
        if archive.namespace.scope().recording != recording.scope
            || archive.namespace.scope().time_scale != recording.time_scale
            || recording.scope.generation != live.binding.key().generation
            || live.binding.key().ingress == 0
            || live.binding.key().generation == 0
            || recording.payload_type > 127
            || recording.time_scale == 0
            || recording.limits.validate().is_err()
            || recording.configuration_limits.validate().is_err()
            || archive.limits.validate().is_err()
            || work.validate(archive.limits).is_err()
            || work.max_new_bytes == 0
            || archive.max_window_bytes > work.max_pending_bytes
            || !(1..=MAX_RECORDING_BYTES).contains(&archive.max_window_bytes)
            || !(1..=60_000_000_000).contains(&archive.max_storage_pause_ns)
            || archive.max_steps == 0
            || now >= live.deadline_ns
            || live.deadline_ns > archive.publication_deadline_ns
        {
            return Err(refused(LiveHevcArchiveError::Configuration));
        }
        let binding = live.binding.clone();
        let awaiting_sender = binding.ssrc_policy() == super::tcp::SsrcPolicy::LearnOnce;
        let live_deadline_ns = live.deadline_ns;
        let writer = JournaledHevcArchiveWriter::open(
            publisher,
            pins,
            archive.namespace,
            archive.limits,
            work,
            archive.max_steps,
            now,
            archive.publication_deadline_ns,
            cancel,
        )
        .map_err(|e| refused(LiveHevcArchiveError::Pins(e)))?;
        let connection = LiveHevcConnection::connect_with_payload_type(
            live,
            recording.payload_type,
            now,
            authority,
        )
        .map_err(|e| LiveHevcArchiveConnectFailure {
            reason: LiveHevcArchiveError::Network(e.reason),
            connection_attempted: e.connection_attempted,
        })?;
        let last_anchor = writer.journal_anchor();
        let last_pins = writer.pin_state().clone();
        Ok(Self {
            connection: Some(connection),
            capture: None,
            selected: Some(recording),
            supplied_collector: None,
            writer: Some(writer),
            binding,
            awaiting_sender,
            live_deadline_ns,
            publication_deadline_ns: archive.publication_deadline_ns,
            max_window_bytes: archive.max_window_bytes,
            remaining_steps: archive.max_steps,
            max_storage_pause_ns: archive.max_storage_pause_ns,
            storage_since_ns: Some(now),
            last_ns: now,
            ready: false,
            next: Some(Control::Request(ClientCommand::Describe)),
            keepalive: ClientCommand::KeepAlive,
            replay: None,
            timing_lookahead_enabled: false,
            allow_inband_parameter_sets: false,
            inband_limits: InbandSyncLimits::default(),
            inband_sync: None,
            telemetry: RtspIntakeTelemetry::default(),
            control_blocked: false,
            network_ended: false,
            completion: None,
            interrupted: None,
            finished: false,
            last_anchor,
            last_pins,
        })
    }
    /// Select OPTIONS or empty GET_PARAMETER before the first RTSP request is prepared.
    /// This pure configuration call performs no I/O and grants no network or secret authority.
    /// No active or challenged request can have its method changed, and no refusal enables
    /// automatic fallback. Invalid/late selection leaves all original ownership intact.
    #[allow(clippy::result_large_err)]
    pub fn select_keepalive(
        &mut self,
        command: ClientCommand,
    ) -> Result<(), LiveHevcArchiveFailure> {
        if !command.is_keepalive()
            || self.finished
            || self.completion.is_some()
            || self.network_ended
            || self.state() != ClientState::Idle
            || !matches!(self.next, Some(Control::Request(ClientCommand::Describe)))
            || !self.totals().is_some_and(|totals| {
                totals.read_calls == 0 && totals.write_calls == 0 && totals.sent_bytes == 0
            })
        {
            return Err(safe(LiveHevcArchiveError::Configuration));
        }
        self.keepalive = command;
        Ok(())
    }
    /// Exact locally pinned liveness intent; it is not camera health or remote acceptance.
    pub fn keepalive_command(&self) -> ClientCommand {
        self.keepalive
    }
    /// Select one closed recorder replay interval before the first RTSP request.
    /// Replay always requires the caller's pinned SSRC and uses the same native
    /// source, timing and protected publication owners as live HEVC acquisition.
    /// This pure selection grants no authority and never enables a live fallback.
    #[allow(clippy::result_large_err)]
    pub fn select_replay(&mut self, window: ReplayWindow) -> Result<(), LiveHevcArchiveFailure> {
        if self.finished
            || self.completion.is_some()
            || self.network_ended
            || self.replay.is_some()
            || self.binding.ssrc_policy() != super::tcp::SsrcPolicy::Pinned
            || self.state() != ClientState::Idle
            || !matches!(self.next, Some(Control::Request(ClientCommand::Describe)))
            || !self.totals().is_some_and(|totals| {
                totals.read_calls == 0 && totals.write_calls == 0 && totals.sent_bytes == 0
            })
            || ReplayWindow::new(window.start(), window.end()).is_err()
        {
            return Err(safe(LiveHevcArchiveError::Configuration));
        }
        self.replay = Some(window);
        Ok(())
    }

    /// Locally selected protocol interval; no remote acceptance or UTC frame claim.
    pub fn replay_window(&self) -> Option<ReplayWindow> {
        self.replay
    }

    /// Require one verified successor picture before requesting explicit timing.
    /// Select before the first RTSP request; the choice also applies to collectors
    /// installed later from SDP or a verified in-band parameter prefix. The caller
    /// separately owns its no-reorder assertion and bounded RTP-delta policy.
    pub fn enable_timing_lookahead(&mut self) -> Result<(), CaptureError> {
        if self.finished
            || self.completion.is_some()
            || self.network_ended
            || self.capture.is_some()
            || self.inband_sync.is_some()
            || self.state() != ClientState::Idle
            || !matches!(self.next, Some(Control::Request(ClientCommand::Describe)))
            || !self.totals().is_some_and(|totals| {
                totals.read_calls == 0 && totals.write_calls == 0 && totals.sent_bytes == 0
            })
        {
            return Err(CaptureError::Backpressure);
        }
        self.timing_lookahead_enabled = true;
        Ok(())
    }

    /// Complete successor retained with the current timing request, never an EOF tail.
    pub fn timing_lookahead(&self) -> Option<HevcPictureTimingRequest> {
        self.capture
            .as_ref()
            .and_then(HevcRecordingCapture::timing_lookahead)
    }

    /// Opt in before DESCRIBE to acquire HEVC VPS/SPS/PPS in-band from RTP when SDP omits
    /// or partially omits `sprop-vps`/`sprop-sps`/`sprop-pps`. Default is strict SDP (`false`).
    #[allow(clippy::result_large_err)]
    pub fn set_allow_inband_parameter_sets(
        &mut self,
        enabled: bool,
    ) -> Result<(), LiveHevcArchiveFailure> {
        if self.finished
            || self.completion.is_some()
            || self.network_ended
            || self.supplied_collector.is_some()
            || self.state() != ClientState::Idle
            || !matches!(self.next, Some(Control::Request(ClientCommand::Describe)))
        {
            return Err(safe(LiveHevcArchiveError::Configuration));
        }
        self.allow_inband_parameter_sets = enabled;
        Ok(())
    }

    /// Override bounded pre-roll ceilings for in-band HEVC parameter-set acquisition before DESCRIBE.
    #[allow(clippy::result_large_err)]
    pub fn set_inband_sync_limits(
        &mut self,
        limits: InbandSyncLimits,
    ) -> Result<(), LiveHevcArchiveFailure> {
        if self.finished
            || self.completion.is_some()
            || self.network_ended
            || self.state() != ClientState::Idle
            || limits.validate().is_err()
        {
            return Err(safe(LiveHevcArchiveError::Configuration));
        }
        self.inband_limits = limits;
        Ok(())
    }

    /// Explicit provenance and pre-sync discard counters for HEVC intake.
    pub fn intake_telemetry(&self) -> RtspIntakeTelemetry {
        self.telemetry
    }

    fn selected_control(&self, event: &Event) -> Option<Control> {
        control(event).map(|command| match (command, self.replay) {
            (Control::Request(ClientCommand::Setup), Some(_)) => {
                Control::Request(ClientCommand::SetupReplay)
            }
            (Control::Request(ClientCommand::Play), Some(window)) => {
                Control::Request(ClientCommand::PlayReplay(window))
            }
            _ => command,
        })
    }
    /// Use an independently supplied immutable VPS/SPS/PPS tuple, including when SDP omits it.
    /// The tuple and collector are validated before storage or a connection attempt. DESCRIBE
    /// must still select the exact expected HEVC payload before SETUP; it cannot replace this
    /// configuration. Source parameter changes remain subject to the normal collector checks.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::result_large_err)]
    pub fn connect_with_configuration(
        live: LiveHevcConfig,
        recording: LiveHevcRecordingConfig,
        archive: LiveHevcArchiveConfig,
        work: ArchiveWorkLimits,
        publisher: &'a mut LocalRootPublisher,
        pins: &'p mut HevcArchivePinJournal,
        now: u64,
        authority: &dyn TcpAuthority,
        cancel: &dyn PublishCancellation,
    ) -> Result<Self, LiveHevcArchiveConnectFailure> {
        let selected = SelectedHevcRecordingConfig {
            scope: recording.scope.clone(),
            payload_type: recording.payload_type,
            time_scale: recording.time_scale,
            limits: recording.limits,
            configuration_limits: HevcConfigurationLimits::default(),
        };
        let collector = HevcRecordingCollector::new(
            recording.scope,
            live.binding.key(),
            recording.payload_type,
            recording.configuration,
            recording.time_scale,
            recording.limits,
        )
        .map_err(|error| LiveHevcArchiveConnectFailure {
            reason: LiveHevcArchiveError::Capture(CaptureError::Collection(error)),
            connection_attempted: false,
        })?;
        let mut owner = Self::connect(
            live, selected, archive, work, publisher, pins, now, authority, cancel,
        )?;
        // This collector has accepted no network event or original source yet. Installing it
        // only after the exact selected offer keeps pre-DESCRIBE auth/control ownership intact.
        owner.supplied_collector = Some(collector);
        Ok(owner)
    }
    /// Acknowledged native HEVC inventory only, absent after terminal ownership transfers.
    pub fn snapshot(&self) -> Option<&HevcArchiveSnapshot> {
        self.writer.as_ref().map(|w| w.snapshot())
    }
    /// Exact accepted pending window, without copying original source payload.
    pub fn pending(&self) -> Option<&PreparedHevcRecording> {
        self.writer.as_ref().and_then(|w| w.pending())
    }
    /// Native protocol state; Playing does not prove complete pictures or custody.
    pub fn state(&self) -> ClientState {
        self.connection
            .as_ref()
            .map_or(ClientState::Closed, |c| c.state())
    }
    /// Actual transport observations, absent after input retirement transfers them.
    pub fn totals(&self) -> Option<TcpTotals> {
        self.connection.as_ref().and_then(|c| c.totals())
    }
    /// Last acknowledged protected journal prefix, also retained after terminal transfer.
    pub fn journal_anchor(&self) -> ArchivePinAnchor {
        self.writer
            .as_ref()
            .map_or(self.last_anchor, |w| w.journal_anchor())
    }
    /// Candidate/predecessor metadata, never a substitute for current source verification.
    pub fn pin_state(&self) -> &ArchivePinState {
        self.writer
            .as_ref()
            .map_or(&self.last_pins, |w| w.pin_state())
    }
    /// Whether the next poll can borrow credentials for one automatic preparation.
    /// No credentials or cnonce are retained during storage/capture backpressure.
    pub fn needs_credentials(&self) -> bool {
        !self.finished
            && self.completion.is_none()
            && !self.network_ended
            && self.ready
            && self.next.is_some()
            && !self.control_blocked
            && !self.capture_busy()
    }
    /// Whether an actual held challenge awaits the owner. Callers without credential authority
    /// must stop here instead of supplying placeholder secrets to a subsequent automatic poll.
    pub fn requires_authentication(&self) -> bool {
        self.completion.is_none() && !self.finished && matches!(self.next, Some(Control::Respond))
    }
    /// Earliest useful owner wake. Storage is immediately runnable; blocked input does not
    /// manufacture a busy wake or renew collection, protocol, live or publication deadlines.
    pub fn next_wake_ns(&self) -> Option<u64> {
        if self.finished || self.writer.is_none() {
            return None;
        }
        let mut at = self.publication_deadline_ns;
        if let Some(since) = self.storage_since_ns {
            at = at.min(since.saturating_add(self.max_storage_pause_ns));
        }
        if !self.ready {
            return Some(at.min(self.last_ns));
        }
        // EOF sealing still has a ready window and final capture retirement to transfer.
        // Its collector is closed, so this wake cannot retain an expired source deadline.
        if let Some(wake) = self.capture.as_ref().and_then(|c| c.next_wake_ns()) {
            at = at.min(wake);
        }
        if self.completion.is_none() && self.interrupted.is_none() {
            at = at.min(self.live_deadline_ns);
            if let Some(deadline) = self
                .inband_sync
                .as_ref()
                .and_then(H265InbandSync::deadline_ns)
            {
                at = at.min(deadline);
            }
            if self.needs_credentials() {
                at = at.min(self.last_ns);
            } else if !self.capture_busy()
                && !self.network_ended
                && let Some(wake) = self.connection.as_ref().and_then(|c| c.next_wake_ns())
            {
                at = at.min(wake);
            }
        }
        Some(at)
    }
    /// Supply independent timing for the exact held, source-closed HEVC picture.
    /// Safe timing errors keep the original picture and its fixed residence deadline intact.
    #[allow(clippy::result_large_err)]
    pub fn supply_timing(
        &mut self,
        timing: HevcRecordingTiming,
        now: u64,
        authority: &dyn TcpAuthority,
        cancel: &dyn PublishCancellation,
    ) -> Result<TimedHevcCapture, LiveHevcArchiveFailure> {
        self.admit(now, authority, cancel)?;
        self.require_input()?;
        self.capture
            .as_mut()
            .ok_or_else(|| safe(LiveHevcArchiveError::Selection))?
            .supply_timing(timing, now)
            .map_err(|e| safe(LiveHevcArchiveError::Capture(e)))
    }
    /// Seal only an actually completed prefix with its real final boundary witness packet.
    /// Released original packets remain caller-owned; some may already occur in prepared custody.
    #[allow(clippy::result_large_err)]
    pub fn seal(
        &mut self,
        now: u64,
        authority: &dyn TcpAuthority,
        cancel: &dyn PublishCancellation,
    ) -> Result<HevcCollectionSeal, LiveHevcArchiveFailure> {
        self.admit(now, authority, cancel)?;
        self.require_input()?;
        self.capture
            .as_mut()
            .ok_or_else(|| safe(LiveHevcArchiveError::Selection))?
            .seal(now)
            .map_err(|e| safe(LiveHevcArchiveError::Capture(e)))
    }
    /// Request an immutable catalog page through its independent pin/work protection.
    #[allow(clippy::result_large_err)]
    pub fn flush(
        &mut self,
        now: u64,
        authority: &dyn TcpAuthority,
        cancel: &dyn PublishCancellation,
    ) -> Result<(), LiveHevcArchiveFailure> {
        self.admit(now, authority, cancel)?;
        self.require_input()?;
        let result = self
            .writer
            .as_mut()
            .ok_or_else(|| safe(LiveHevcArchiveError::Closed))?
            .flush(now);
        if let Err(error) = result {
            return Err(self.fatal(LiveHevcArchiveError::Pins(error), None, None));
        }
        self.pause(now);
        Ok(())
    }
    /// Close input now, including at WindowAccepted before any checkpoint publication.
    /// No seal, EOF or remote TEARDOWN is fabricated. Accepted windows drain independently;
    /// untimed, incomplete and unsealed source transfers immediately and is not called archived.
    #[allow(clippy::result_large_err)]
    pub fn finish_capture(
        &mut self,
        now: u64,
        authority: &dyn TcpAuthority,
        cancel: &dyn PublishCancellation,
    ) -> Result<Option<SelectedHevcRecordingRetirement>, LiveHevcArchiveFailure> {
        self.admit(now, authority, cancel)?;
        if self.completion.is_some() || self.interrupted.is_some() {
            return Err(safe(LiveHevcArchiveError::Closed));
        }
        let recording = self.retire_input(None, None, None);
        self.completion = Some(LiveArchiveCompletion::OwnerStopped);
        let result = self
            .writer
            .as_mut()
            .ok_or_else(|| safe(LiveHevcArchiveError::Closed))?
            .finish(now);
        if let Err(error) = result {
            return Err(self.fatal(LiveHevcArchiveError::Pins(error), recording, None));
        }
        self.pause(now);
        Ok(recording)
    }
    /// One protected storage step OR one existing capture/control/socket step.
    /// Borrow fresh cnonce entropy only when needs_credentials is true. The caller owns secret
    /// acquisition policy and must refuse a held challenge if it lacks credential authority.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::result_large_err)]
    pub fn poll(
        &mut self,
        readiness: SocketReadiness,
        credentials: &DigestCredentials<'_>,
        cnonce: [u8; 16],
        now: u64,
        authority: &dyn TcpAuthority,
        cancel: &dyn PublishCancellation,
    ) -> Result<LiveHevcArchiveStep, LiveHevcArchiveFailure> {
        if self.finished || self.writer.is_none() {
            return Ok(LiveHevcArchiveStep::Ended);
        }
        self.admit(now, authority, cancel)?;
        if let Some(failure) = self.finish_interruption() {
            return Err(failure);
        }
        if !self.ready {
            return self.storage_step(now, cancel);
        }
        if let Some(capture) = self.capture.as_mut() {
            match capture.poll(now) {
                Ok(HevcCapturePoll::Pending { .. }) => {}
                Ok(event) => return self.capture_step(event, now),
                Err(error) => {
                    return Err(self.fatal(LiveHevcArchiveError::Capture(error), None, None));
                }
            }
        }
        if self.network_ended || self.completion.is_some() {
            return Err(self.fatal(LiveHevcArchiveError::Invariant, None, None));
        }
        if self.inband_sync.as_ref().is_some_and(|s| s.is_expired(now)) {
            return Err(self.fatal(LiveHevcArchiveError::Selection, None, None));
        }
        if let Some(action) = self.next.filter(|_| !self.control_blocked) {
            let connection = self
                .connection
                .as_mut()
                .ok_or_else(|| safe(LiveHevcArchiveError::Closed))?;
            let result = match action {
                Control::Request(command) => {
                    let command = if command == ClientCommand::KeepAlive {
                        self.keepalive
                    } else {
                        command
                    };
                    connection.request(command, credentials, cnonce, now, authority)
                }
                Control::Respond => connection.respond(credentials, cnonce, now, authority),
            };
            return match result {
                Ok(queued) => {
                    self.next = None;
                    Ok(LiveHevcArchiveStep::Recording(Box::new(
                        AutomaticHevcRecordingStep::Queued(queued),
                    )))
                }
                Err(failure) => {
                    if failure.retirement.is_none()
                        && matches!(
                            &failure.reason,
                            LiveHevcError::Backpressure
                                | LiveHevcError::Protocol(HevcPictureClientError::Backpressure)
                                | LiveHevcError::Protocol(HevcPictureClientError::Client(
                                    HevcClientError::Backpressure
                                ))
                        )
                    {
                        self.control_blocked = true;
                    }
                    Err(self.network_failure(failure))
                }
            };
        }
        let result = self
            .connection
            .as_mut()
            .ok_or_else(|| safe(LiveHevcArchiveError::Closed))?
            .poll(readiness, now, authority);
        let step = match result {
            Ok(step) => step,
            Err(failure) => return self.preserve_read_failure(failure, now),
        };
        match step {
            LiveHevcStep::Protocol { event, transport } => {
                self.protocol_step(event, transport, now)
            }
            LiveHevcStep::Pending(mut wait) => {
                self.control_blocked = false;
                wait.wake_at_ns = self.next_wake_ns();
                Ok(LiveHevcArchiveStep::Recording(Box::new(
                    AutomaticHevcRecordingStep::Network(LiveHevcStep::Pending(wait)),
                )))
            }
            LiveHevcStep::Ended => Err(self.fatal(LiveHevcArchiveError::Invariant, None, None)),
            other => Ok(LiveHevcArchiveStep::Recording(Box::new(
                AutomaticHevcRecordingStep::Network(other),
            ))),
        }
    }
    /// Close and transfer work without any storage write, source deletion or implicit recovery.
    pub fn cancel(&mut self) -> Option<LiveHevcArchiveRetirement> {
        if self.writer.is_none() && self.connection.is_none() && self.capture.is_none() {
            return None;
        }
        Some(self.retire(None, None))
    }
    fn capture_busy(&self) -> bool {
        self.capture.as_ref().is_some_and(|c| c.busy())
    }
    #[allow(clippy::result_large_err)]
    fn require_input(&self) -> Result<(), LiveHevcArchiveFailure> {
        if self.completion.is_some() || self.interrupted.is_some() {
            return Err(safe(LiveHevcArchiveError::Closed));
        }
        if !self.ready {
            return Err(safe(LiveHevcArchiveError::Backpressure));
        }
        Ok(())
    }
    fn pause(&mut self, now: u64) {
        self.ready = false;
        self.storage_since_ns = self.storage_since_ns.or(Some(now));
    }
    #[allow(clippy::result_large_err)]
    fn admit(
        &mut self,
        now: u64,
        authority: &dyn TcpAuthority,
        cancel: &dyn PublishCancellation,
    ) -> Result<(), LiveHevcArchiveFailure> {
        if self.finished || self.writer.is_none() {
            return Err(safe(LiveHevcArchiveError::Closed));
        }
        if now < self.last_ns {
            return Err(safe(LiveHevcArchiveError::ClockReversed));
        }
        if self.remaining_steps == 0 {
            return Err(self.fatal(LiveHevcArchiveError::WorkBudget, None, None));
        }
        self.remaining_steps -= 1;
        self.last_ns = now;
        if now >= self.publication_deadline_ns {
            return Err(self.fatal(LiveHevcArchiveError::Deadline, None, None));
        }
        if self
            .storage_since_ns
            .is_some_and(|since| now - since >= self.max_storage_pause_ns)
        {
            return Err(self.fatal(LiveHevcArchiveError::StoragePauseExpired, None, None));
        }
        // Once input ownership transfers, only publication authority/deadlines remain relevant.
        if self.completion.is_none() && self.interrupted.is_none() {
            let result = if now >= self.live_deadline_ns {
                Err(TcpDenial::Deadline)
            } else {
                authority.checkpoint(
                    &self.binding,
                    TcpOperation::Poll,
                    now,
                    self.live_deadline_ns,
                )
            };
            if let Err(error) = result {
                return Err(self.fatal(LiveHevcArchiveError::Authority(error), None, None));
            }
        }
        let checked = self
            .writer
            .as_mut()
            .ok_or_else(|| safe(LiveHevcArchiveError::Closed))?
            .verify_pins(cancel);
        if let Err(error) = checked {
            return Err(self.fatal(LiveHevcArchiveError::Pins(error), None, None));
        }
        Ok(())
    }
    #[allow(clippy::result_large_err)]
    fn storage_step(
        &mut self,
        now: u64,
        cancel: &dyn PublishCancellation,
    ) -> Result<LiveHevcArchiveStep, LiveHevcArchiveFailure> {
        let result = self
            .writer
            .as_mut()
            .ok_or_else(|| safe(LiveHevcArchiveError::Closed))?
            .step(now, cancel);
        let progress = match result {
            Ok(progress) => progress,
            Err(error) => return Err(self.fatal(LiveHevcArchiveError::Pins(error), None, None)),
        };
        if matches!(
            &progress,
            JournaledArchiveProgress::Archive(ArchiveWriteProgress::Ready { .. })
        ) {
            self.ready = true;
            self.storage_since_ns = None;
        }
        match progress {
            JournaledArchiveProgress::Archive(archive @ ArchiveWriteProgress::Finished { .. }) => {
                self.finish_archive(archive)
            }
            progress => Ok(LiveHevcArchiveStep::Archive(Box::new(progress))),
        }
    }
    #[allow(clippy::result_large_err)]
    fn capture_step(
        &mut self,
        event: HevcCapturePoll,
        now: u64,
    ) -> Result<LiveHevcArchiveStep, LiveHevcArchiveFailure> {
        match event {
            HevcCapturePoll::Window(window) => {
                let result = self
                    .writer
                    .as_mut()
                    .ok_or_else(|| safe(LiveHevcArchiveError::Closed))?
                    .offer(*window, self.max_window_bytes, now);
                match result {
                    Ok(admission) => {
                        self.pause(now);
                        Ok(LiveHevcArchiveStep::WindowAccepted(admission))
                    }
                    Err(refusal) => Err(self.fatal(
                        LiveHevcArchiveError::Archive(*refusal.reason),
                        None,
                        Some(*refusal.recording),
                    )),
                }
            }
            HevcCapturePoll::Sealed(seal) => {
                // Only collector.finish emits this event: admitted source input has drained
                // after an observed EOF or EOB. This does not assert physical TCP EOF.
                // Retire the live grant before the final window crosses its checkpoint barrier,
                // but keep capture ownership until Window and Ended transfer its exact source.
                self.completion = Some(LiveArchiveCompletion::InputEnded);
                self.next = None;
                self.control_blocked = false;
                self.network_ended = true;
                let connection = self
                    .connection
                    .take()
                    .and_then(|mut c| c.cancel())
                    .map(Box::new);
                Ok(LiveHevcArchiveStep::Recording(Box::new(
                    AutomaticHevcRecordingStep::Capture {
                        event: Box::new(HevcCapturePoll::Sealed(seal)),
                        connection,
                    },
                )))
            }
            HevcCapturePoll::Ended { retained } => {
                self.capture = None; // the returned event already owns its exact final capture state
                let connection = self.connection.take().and_then(|mut c| c.cancel());
                self.next = None;
                self.completion = Some(LiveArchiveCompletion::InputEnded);
                let result = self
                    .writer
                    .as_mut()
                    .ok_or_else(|| safe(LiveHevcArchiveError::Closed))?
                    .finish(now);
                if let Err(error) = result {
                    let recording = Some(SelectedHevcRecordingRetirement {
                        connection,
                        capture: retained.map(|c| *c),
                        unoffered_event: None,
                        terminal_transport: None,
                    });
                    return Err(self.fatal(LiveHevcArchiveError::Pins(error), recording, None));
                }
                self.pause(now);
                Ok(LiveHevcArchiveStep::Recording(Box::new(
                    AutomaticHevcRecordingStep::Capture {
                        event: Box::new(HevcCapturePoll::Ended { retained }),
                        connection: connection.map(Box::new),
                    },
                )))
            }
            event @ HevcCapturePoll::Stopped { .. } => {
                self.capture = None; // Stopped owns the complete capture retirement
                let connection = self
                    .connection
                    .take()
                    .and_then(|mut c| c.cancel())
                    .map(Box::new);
                let retained = self.retire(None, None);
                Ok(LiveHevcArchiveStep::Stopped {
                    trigger: Box::new(AutomaticHevcRecordingStep::Capture {
                        event: Box::new(event),
                        connection,
                    }),
                    retained: Box::new(retained),
                })
            }
            other => {
                if let HevcCapturePoll::Receiver(source) = &other
                    && let Some(next) = self.selected_control(source)
                {
                    self.next = Some(next);
                }
                Ok(LiveHevcArchiveStep::Recording(Box::new(
                    AutomaticHevcRecordingStep::Capture {
                        event: Box::new(other),
                        connection: None,
                    },
                )))
            }
        }
    }
    #[allow(clippy::result_large_err)]
    fn protocol_step(
        &mut self,
        event: Event,
        transport: Option<Box<TcpRetirement>>,
        now: u64,
    ) -> Result<LiveHevcArchiveStep, LiveHevcArchiveFailure> {
        self.network_ended |= transport.is_some();
        if self.capture.is_none() {
            if self.inband_sync.is_none()
                && matches!(
                    control(&event),
                    Some(Control::Request(ClientCommand::Setup))
                )
            {
                if let Err(reason) = self.initialize_capture() {
                    let recording = self.retire_input(None, Some(Box::new(event)), transport);
                    return Err(self.fatal(reason, recording, None));
                }
            } else if self.inband_sync.is_some() {
                if let Some(next) = self.selected_control(&event) {
                    self.next = Some(next);
                }
                if let Event::Client {
                    event: client_event,
                    ..
                } = &event
                    && matches!(
                        client_event.as_ref(),
                        HevcClientPoll::Control {
                            progress: ClientProgress::Accepted(ClientState::Playing)
                                | ClientProgress::ReplayAccepted(_),
                            ..
                        }
                    )
                    && let Some(sync) = self.inband_sync.as_mut()
                {
                    sync.start(now);
                }
                if let Event::Source { source, .. } = &event {
                    let Some(mut sync) = self.inband_sync.take() else {
                        let recording = self.retire_input(None, Some(Box::new(event)), transport);
                        return Err(self.fatal(LiveHevcArchiveError::Invariant, recording, None));
                    };
                    match sync.observe(source, now) {
                        Ok(H265SyncOutcome::Awaiting) => {
                            self.telemetry.pre_sync_discarded = sync.pre_sync_discarded();
                            self.inband_sync = Some(sync);
                            let trigger =
                                AutomaticHevcRecordingStep::Network(LiveHevcStep::Protocol {
                                    event,
                                    transport,
                                });
                            if self.network_ended {
                                let retained = self.retire(None, None);
                                return Ok(LiveHevcArchiveStep::Stopped {
                                    trigger: Box::new(trigger),
                                    retained: Box::new(retained),
                                });
                            }
                            return Ok(LiveHevcArchiveStep::Recording(Box::new(trigger)));
                        }
                        Ok(H265SyncOutcome::Synced {
                            configuration,
                            prefix_packets,
                        }) => {
                            self.telemetry.pre_sync_discarded = sync.pre_sync_discarded();
                            self.telemetry.parameter_set_origin =
                                Some(ParameterSetOrigin::InbandRtp);
                            if let Err(reason) =
                                self.install_inband_capture(*configuration, prefix_packets, now)
                            {
                                let recording =
                                    self.retire_input(None, Some(Box::new(event)), transport);
                                return Err(self.fatal(reason, recording, None));
                            }
                        }
                        Err(_) => {
                            self.telemetry.pre_sync_discarded = sync.pre_sync_discarded();
                            let recording =
                                self.retire_input(None, Some(Box::new(event)), transport);
                            return Err(self.fatal(
                                LiveHevcArchiveError::Selection,
                                recording,
                                None,
                            ));
                        }
                    }
                } else {
                    let trigger = AutomaticHevcRecordingStep::Network(LiveHevcStep::Protocol {
                        event,
                        transport,
                    });
                    if self.network_ended {
                        let retained = self.retire(None, None);
                        return Ok(LiveHevcArchiveStep::Stopped {
                            trigger: Box::new(trigger),
                            retained: Box::new(retained),
                        });
                    }
                    return Ok(LiveHevcArchiveStep::Recording(Box::new(trigger)));
                }
            } else {
                if let Some(next) = self.selected_control(&event) {
                    self.next = Some(next);
                }
                let trigger = AutomaticHevcRecordingStep::Network(LiveHevcStep::Protocol {
                    event,
                    transport,
                });
                if self.network_ended {
                    let retained = self.retire(None, None);
                    return Ok(LiveHevcArchiveStep::Stopped {
                        trigger: Box::new(trigger),
                        retained: Box::new(retained),
                    });
                }
                return Ok(LiveHevcArchiveStep::Recording(Box::new(trigger)));
            }
        }
        // If in-band sync was initialized during DESCRIBE, self.capture is still None:
        // forward the DESCRIBE event as a normal pre-capture network event so SETUP runs next.
        if self.capture.is_none() {
            if let Some(next) = self.selected_control(&event) {
                self.next = Some(next);
            }
            let trigger =
                AutomaticHevcRecordingStep::Network(LiveHevcStep::Protocol { event, transport });
            if self.network_ended {
                let retained = self.retire(None, None);
                return Ok(LiveHevcArchiveStep::Stopped {
                    trigger: Box::new(trigger),
                    retained: Box::new(retained),
                });
            }
            return Ok(LiveHevcArchiveStep::Recording(Box::new(trigger)));
        }
        if self.awaiting_sender
            && let Some(key) = self.connection.as_ref().and_then(|c| c.bound_key())
        {
            let result = self
                .capture
                .as_mut()
                .ok_or(LiveHevcArchiveError::Invariant)
                .and_then(|capture| {
                    capture
                        .bind_initial_sender(key)
                        .map_err(LiveHevcArchiveError::Capture)
                });
            if let Err(reason) = result {
                let recording = self.retire_input(None, Some(Box::new(event)), transport);
                return Err(self.fatal(reason, recording, None));
            }
            self.awaiting_sender = false;
        }
        match self
            .capture
            .as_mut()
            .ok_or_else(|| safe(LiveHevcArchiveError::Invariant))?
            .offer(event, now)
        {
            Ok(()) => Ok(LiveHevcArchiveStep::Recording(Box::new(
                AutomaticHevcRecordingStep::ProtocolQueued { transport },
            ))),
            Err(refusal) => {
                let recording = self.retire_input(None, Some(refusal.event), transport);
                Err(self.fatal(
                    LiveHevcArchiveError::Capture(refusal.reason),
                    recording,
                    None,
                ))
            }
        }
    }
    fn initialize_capture(&mut self) -> Result<(), LiveHevcArchiveError> {
        let selected = self
            .selected
            .as_ref()
            .ok_or(LiveHevcArchiveError::Invariant)?;
        let media = self
            .connection
            .as_ref()
            .and_then(|c| c.media())
            .ok_or(LiveHevcArchiveError::Selection)?;
        if media.payload_type() != selected.payload_type {
            return Err(LiveHevcArchiveError::Selection);
        }
        if let Some(collector) = self.supplied_collector.take() {
            self.selected = None;
            let collector = if self.awaiting_sender {
                collector
                    .defer_initial_sender()
                    .map_err(|e| LiveHevcArchiveError::Capture(CaptureError::Collection(e)))?
            } else {
                collector
            };
            self.capture = Some(HevcRecordingCapture::with_selected_timing(
                collector,
                self.timing_lookahead_enabled,
            ));
            return Ok(());
        }
        if media.vps().len() != 1 || media.sps().len() != 1 || media.pps().len() != 1 {
            if !self.allow_inband_parameter_sets {
                return Err(LiveHevcArchiveError::Selection);
            }
            let sync = H265InbandSync::new(
                PacketLimits::default(),
                selected.configuration_limits,
                self.inband_limits,
                (media.vps().len() == 1).then(|| media.vps()[0].clone()),
                (media.sps().len() == 1).then(|| media.sps()[0].clone()),
                (media.pps().len() == 1).then(|| media.pps()[0].clone()),
            )
            .map_err(|_| LiveHevcArchiveError::Selection)?;
            self.inband_sync = Some(sync);
            return Ok(());
        }
        let configuration = HevcConfiguration::parse(
            &media.vps()[0],
            &media.sps()[0],
            &media.pps()[0],
            selected.configuration_limits,
        )
        .map_err(|_| LiveHevcArchiveError::Selection)?;
        self.telemetry.parameter_set_origin = Some(ParameterSetOrigin::SdpFmtp);
        let selected = self
            .selected
            .take()
            .ok_or(LiveHevcArchiveError::Invariant)?;
        let collector = HevcRecordingCollector::new(
            selected.scope,
            self.binding.key(),
            selected.payload_type,
            configuration,
            selected.time_scale,
            selected.limits,
        )
        .map_err(|e| LiveHevcArchiveError::Capture(CaptureError::Collection(e)))?;
        let collector = if self.awaiting_sender {
            collector
                .defer_initial_sender()
                .map_err(|e| LiveHevcArchiveError::Capture(CaptureError::Collection(e)))?
        } else {
            collector
        };
        self.capture = Some(HevcRecordingCapture::with_selected_timing(
            collector,
            self.timing_lookahead_enabled,
        ));
        Ok(())
    }
    fn install_inband_capture(
        &mut self,
        configuration: HevcConfiguration,
        prefix_packets: Vec<super::client::inband::HevcPrefixPacket>,
        now: u64,
    ) -> Result<(), LiveHevcArchiveError> {
        let selected = self
            .selected
            .take()
            .ok_or(LiveHevcArchiveError::Invariant)?;
        let key = if self.awaiting_sender {
            self.connection
                .as_ref()
                .and_then(|c| c.bound_key())
                .unwrap_or_else(|| self.binding.key())
        } else {
            self.binding.key()
        };
        let mut collector = HevcRecordingCollector::new(
            selected.scope,
            key,
            selected.payload_type,
            configuration,
            selected.time_scale,
            selected.limits,
        )
        .map_err(|e| LiveHevcArchiveError::Capture(CaptureError::Collection(e)))?;
        if self.awaiting_sender {
            if self
                .connection
                .as_ref()
                .and_then(|c| c.bound_key())
                .is_some()
            {
                self.awaiting_sender = false;
            } else {
                collector = collector
                    .defer_initial_sender()
                    .map_err(|e| LiveHevcArchiveError::Capture(CaptureError::Collection(e)))?;
            }
        }
        for packet in prefix_packets {
            collector
                .push_source(
                    key,
                    super::recording::RecordingPacket {
                        sequence: packet.sequence,
                        received_ns: packet.received_ns,
                        bytes: &packet.bytes,
                    },
                    now,
                )
                .map_err(|e| LiveHevcArchiveError::Capture(CaptureError::Collection(e)))?;
        }
        self.capture = Some(HevcRecordingCapture::with_selected_timing(
            collector,
            self.timing_lookahead_enabled,
        ));
        Ok(())
    }
    fn network_failure(&mut self, failure: LiveHevcFailure) -> LiveHevcArchiveFailure {
        let reason = LiveHevcArchiveError::Network(failure.reason);
        match failure.retirement {
            Some(connection) => {
                let recording = self.retire_input(Some(*connection), None, None);
                self.fatal(reason, recording, None)
            }
            None => safe(reason),
        }
    }
    fn retire_input(
        &mut self,
        connection: Option<LiveHevcRetirement>,
        event: Option<Box<Event>>,
        transport: Option<Box<TcpRetirement>>,
    ) -> Option<SelectedHevcRecordingRetirement> {
        let owned_connection = self.connection.take().and_then(|mut c| c.cancel());
        let capture = self.capture.take().map(|mut c| c.cancel());
        self.selected = None;
        self.supplied_collector = None;
        self.inband_sync = None;
        self.next = None;
        self.network_ended = true;
        let connection = connection.or(owned_connection);
        if connection.is_none() && capture.is_none() && event.is_none() && transport.is_none() {
            return None;
        }
        Some(SelectedHevcRecordingRetirement {
            connection,
            capture,
            unoffered_event: event,
            terminal_transport: transport,
        })
    }
    fn fatal(
        &mut self,
        reason: LiveHevcArchiveError,
        recording: Option<SelectedHevcRecordingRetirement>,
        window: Option<PreparedHevcRecording>,
    ) -> LiveHevcArchiveFailure {
        LiveHevcArchiveFailure {
            reason,
            retirement: Some(Box::new(self.retire(recording, window))),
        }
    }
    fn retire(
        &mut self,
        recording: Option<SelectedHevcRecordingRetirement>,
        window: Option<PreparedHevcRecording>,
    ) -> LiveHevcArchiveRetirement {
        let owned = self.retire_input(None, None, None);
        self.finished = true;
        let archive = self.writer.take().map(|w| w.retire());
        if let Some(archive) = &archive {
            self.last_anchor = archive.journal_anchor;
            self.last_pins = archive.pins.clone();
        }
        let (interrupted_recording, interruption) = self
            .interrupted
            .take()
            .map_or((None, None), |state| (state.recording, Some(state.receipt)));
        LiveHevcArchiveRetirement {
            recording: recording.or(interrupted_recording).or(owned),
            archive,
            unoffered_window: window,
            interruption,
        }
    }
}
fn safe(reason: LiveHevcArchiveError) -> LiveHevcArchiveFailure {
    LiveHevcArchiveFailure {
        reason,
        retirement: None,
    }
}
