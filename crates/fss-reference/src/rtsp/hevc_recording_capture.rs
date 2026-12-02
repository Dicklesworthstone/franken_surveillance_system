#![forbid(unsafe_code)]
//! Bounded event bridge from the existing plain/Digest HEVC picture client to recording.
//!
//! The caller owns upstream I/O, authorization and timer delivery. This bridge
//! owns collection ordering and automatically fences every supplied invalidation.

use super::hevc_client::{HevcClientPoll, pictures::HevcPictureClientPoll as Event};
use super::hevc_recording_collector::{
    HevcCollectionAdmission, HevcCollectionRetirement, HevcCollectionSeal, HevcRecordingCollector,
};
use super::recording::hevc::{HevcRecordingTiming, PreparedHevcRecording};
pub use super::recording_capture::{CaptureError, MAX_PENDING_EVENT_AGE_NS};
use super::recording_collector::{CollectionStop, CollectorError};
use fss_packet::hevc::{HevcAssemblyStep, HevcBoundary, HevcPictureGroup};
use fss_packet::{H265ReceivePoll, ReorderDisposition, StreamKey};

/// Payload-free request for explicit owner timing; RTP time is never used as DTS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HevcPictureTimingRequest {
    /// Exact owner stream epoch.
    pub key: StreamKey,
    /// Unconverted RTP timestamp.
    pub rtp_timestamp: u32,
    /// Observed IDR classification, not a random-access certificate.
    pub idr: bool,
    /// Observed boundary, never upgraded from an unverified EOF tail.
    pub boundary: HevcBoundary,
    /// Held reconstructed NAL bytes, not decoded pixels.
    pub bytes: usize,
}
impl HevcPictureTimingRequest {
    fn new(p: &HevcPictureGroup) -> Self {
        Self {
            key: p.key(),
            rtp_timestamp: p.timestamp(),
            idr: matches!(p.prefix().nal_type, 19 | 20),
            boundary: p.boundary(),
            bytes: p.byte_len(),
        }
    }
}

/// An unconsumed event returned on admission failure, including every original source.
#[derive(Debug)]
pub struct HevcCaptureRefusal {
    /// Typed refusal; no event ownership was accepted.
    pub reason: CaptureError,
    /// Exact original event available for an ordered retry.
    pub event: Box<Event>,
}
impl std::fmt::Display for HevcCaptureRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.reason, f)
    }
}
impl std::error::Error for HevcCaptureRefusal {}

/// Successful timing admission still transfers the original picture event intact.
#[derive(Debug)]
pub struct TimedHevcCapture {
    /// Selected/awaiting-IDR result and released original packet ownership.
    pub admission: HevcCollectionAdmission,
    /// Original event, including the borrowed picture, EOB and remote-session receipts.
    pub event: Box<Event>,
}

/// Complete local ownership on EOF, failure or cancellation. No upstream I/O is cancelled here.
#[derive(Debug)]
pub struct HevcCaptureRetirement {
    /// Prepared root plus unsealed originals and process-local picture commitments.
    pub collection: HevcCollectionRetirement,
    /// One held event/picture, including any unprocessed source or terminal receipts.
    pub event: Option<Box<Event>>,
    /// Earlier complete picture waiting for a verified successor's timing witness.
    /// Its original event, including terminal receipts, is never synthesized or discarded.
    pub picture_event: Option<Box<Event>>,
}

/// One bounded capture step; no return silently loses a source-bearing receiver event.
#[derive(Debug)]
pub enum HevcCapturePoll {
    /// Original event after any required source retention. EOF tails remain in
    /// this event, not selected or assigned invented timing.
    Receiver(Box<Event>),
    /// One picture is retained until explicit timing succeeds, cancellation, or expiry.
    TimingRequired(HevcPictureTimingRequest),
    /// Exact prepared window for the existing source-first/root-last publisher.
    Window(Box<PreparedHevcRecording>),
    /// EOF sealing released source bytes. A ready Window and final Ended follow.
    Sealed(HevcCollectionSeal),
    /// An accepted source event remains held while the owner seals or cancels.
    Backpressure {
        /// Retry-safe collector refusal, not a packet loss assertion.
        reason: CollectorError,
        /// Fixed event/source deadline, not an immediate busy-poll hint.
        wake_at_ns: Option<u64>,
    },
    /// Explicit input invalidation or expiry stopped collection without sealing unsafe work.
    Stopped {
        /// Collection deadline or input-discontinuity cause.
        reason: CollectionStop,
        /// Additional local refusal, when there was one.
        error: Option<CollectorError>,
        /// All retained source, picture and prepared-root ownership.
        retained: Box<HevcCaptureRetirement>,
    },
    /// No local work. The caller must ALSO drive the upstream client's timer.
    Pending {
        /// Earliest retained-event or collection deadline.
        wake_at_ns: Option<u64>,
    },
    /// EOF drain completed. Remaining originals transfer only on the first terminal poll.
    Ended {
        /// Trailing original ownership, absent on repeated polls.
        retained: Option<Box<HevcCaptureRetirement>>,
    },
}

/// Bounded bridge over the existing collector and HEVC client event vocabulary.
///
/// Offer every upstream event in order and drain this bridge before polling the
/// client again. Complete pictures require supply_timing; optional lookahead holds
/// the current picture plus one successor under their original deadlines. Control/authentication
/// and RTCP events retain their original ownership and meaning. The bridge has
/// no mutable collector escape hatch or alternate injected picture API. It does
/// not open sockets, infer source authority, or replace the upstream timer owner.
#[derive(Debug)]
pub struct HevcRecordingCapture {
    collector: HevcRecordingCollector,
    event: Option<Box<Event>>,
    event_deadline_ns: Option<u64>,
    event_witness_sequence: Option<u64>,
    picture_event: Option<Box<Event>>,
    picture_deadline_ns: Option<u64>,
    picture_witness_sequence: Option<u64>,
    lookahead_enabled: bool,
    input_accepted: bool,
    timing_required: bool,
    blocked: bool,
    input_ended: bool,
    finished: bool,
    closed: bool,
    last_ns: u64,
}
impl HevcRecordingCapture {
    /// Initial sender selection only; no pending or historical source can be relabeled.
    pub(super) fn bind_initial_sender(&mut self, key: StreamKey) -> Result<(), CaptureError> {
        if self.event.is_some()
            || self.picture_event.is_some()
            || self.timing_required
            || self.input_ended
            || self.finished
            || self.closed
        {
            return Err(CaptureError::Backpressure);
        }
        self.collector
            .bind_initial_sender(key)
            .map_err(CaptureError::Collection)
    }
    /// Take exclusive collection ownership; no I/O or effect capability is granted.
    pub fn new(collector: HevcRecordingCollector) -> Self {
        Self::with_selected_timing(collector, false)
    }
    /// The selected-media archive fixes this policy before its first RTSP request.
    /// Its collector may already retain the verified in-band parameter prefix,
    /// but no capture event or picture has yet been admitted to this bridge.
    pub(super) fn with_selected_timing(
        collector: HevcRecordingCollector,
        lookahead_enabled: bool,
    ) -> Self {
        Self {
            collector,
            event: None,
            event_deadline_ns: None,
            event_witness_sequence: None,
            picture_event: None,
            picture_deadline_ns: None,
            picture_witness_sequence: None,
            lookahead_enabled,
            input_accepted: false,
            timing_required: false,
            blocked: false,
            input_ended: false,
            finished: false,
            closed: false,
            last_ns: 0,
        }
    }
    /// Read-only source/window accounting; mutation must use the ordered event contract.
    pub fn collector(&self) -> &HevcRecordingCollector {
        &self.collector
    }
    /// Enable one complete-picture timing lookahead before any input is accepted.
    /// The owner must separately assert no picture reordering and validate RTP deltas;
    /// this bridge never converts RTP time to DTS or guesses an unwitnessed tail's duration.
    pub fn enable_timing_lookahead(&mut self) -> Result<(), CaptureError> {
        if self.input_accepted
            || self.event.is_some()
            || self.picture_event.is_some()
            || self.input_ended
            || self.finished
            || self.closed
            || !self.collector.is_pristine()
        {
            return Err(CaptureError::Backpressure);
        }
        self.lookahead_enabled = true;
        Ok(())
    }
    /// The next verified complete picture, exposed only alongside a timing request.
    /// EOF tails and packet/control timestamps are never accepted as timing witnesses.
    pub fn timing_lookahead(&self) -> Option<HevcPictureTimingRequest> {
        if !self.lookahead_enabled || !self.timing_required {
            return None;
        }
        self.event
            .as_deref()
            .and_then(picture)
            .map(HevcPictureTimingRequest::new)
    }
    /// Whether already-owned input/output must drain before another upstream event or command.
    /// This read-only admission hint does not bypass timing, source or terminal checks.
    pub(crate) fn busy(&self) -> bool {
        self.event.is_some()
            || self.collector.has_ready()
            || self.input_ended
            || self.finished
            || self.closed
    }
    /// Immediate only for runnable local work. Missing timing and capacity pressure
    /// wait on fixed deadlines instead of resetting them or busy-polling.
    pub fn next_wake_ns(&self) -> Option<u64> {
        if self.closed {
            return None;
        }
        if self.collector.has_ready()
            || (self.event.is_some() && !self.timing_required && !self.blocked)
            || (self.input_ended && self.event.is_none())
        {
            return Some(self.last_ns);
        }
        earlier(
            self.collector.next_wake_ns(),
            earlier(self.event_deadline_ns, self.picture_deadline_ns),
        )
    }
    /// Retain exactly one event. All refused events are returned intact and must
    /// be retried before the owner requests more upstream progress.
    pub fn offer(&mut self, event: Event, now: u64) -> std::result::Result<(), HevcCaptureRefusal> {
        let result = self.check_time(now).and_then(|()| {
            if self.closed || self.input_ended {
                return Err(CaptureError::Closed);
            }
            if self.event.is_some() || self.collector.has_ready() {
                return Err(CaptureError::Backpressure);
            }
            self.collector
                .check_admission(now)
                .map_err(CaptureError::Collection)
        });
        if let Err(reason) = result {
            return Err(HevcCaptureRefusal {
                reason,
                event: Box::new(event),
            });
        }
        let Some(deadline) = now.checked_add(MAX_PENDING_EVENT_AGE_NS) else {
            return Err(HevcCaptureRefusal {
                reason: CaptureError::Collection(CollectorError::Deadline),
                event: Box::new(event),
            });
        };
        self.event = Some(Box::new(event));
        self.event_deadline_ns = Some(deadline);
        self.event_witness_sequence = None;
        self.input_accepted = true;
        self.blocked = false;
        self.last_ns = now;
        Ok(())
    }
    /// Apply explicit timing without taking the original event until collection
    /// succeeds. Invalid timing/capacity keeps the exact picture and original deadline.
    pub fn supply_timing(
        &mut self,
        timing: HevcRecordingTiming,
        now: u64,
    ) -> std::result::Result<TimedHevcCapture, CaptureError> {
        self.check_live(now)?;
        if !self.timing_required {
            return Err(CaptureError::NoPicture);
        }
        let current = if self.lookahead_enabled {
            &self.picture_event
        } else {
            &self.event
        };
        let picture = current
            .as_deref()
            .and_then(picture)
            .ok_or(CaptureError::NoPicture)?;
        let admission = if self.lookahead_enabled {
            self.collector.push_picture_with_witness(
                picture,
                timing,
                self.picture_witness_sequence
                    .ok_or(CaptureError::NoPicture)?,
                now,
            )
        } else {
            self.collector.push_picture(picture, timing, now)
        }
        .map_err(CaptureError::Collection)?;
        let event = if self.lookahead_enabled {
            let event = self.picture_event.take().ok_or(CaptureError::NoPicture)?;
            self.picture_event = self.event.take();
            self.picture_deadline_ns = self.event_deadline_ns.take();
            self.picture_witness_sequence = self.event_witness_sequence.take();
            self.input_ended |= self.picture_event.as_deref().is_some_and(terminal);
            event
        } else {
            self.event.take().ok_or(CaptureError::NoPicture)?
        };
        self.input_ended |= terminal(&event);
        self.timing_required = false;
        self.event_deadline_ns = None;
        self.event_witness_sequence = None;
        self.blocked = false;
        self.last_ns = now;
        Ok(TimedHevcCapture { admission, event })
    }
    /// Explicitly seal a completed prefix to relieve pressure. A queued failure
    /// cannot be bypassed by sealing before poll processes its invalidation.
    pub fn seal(&mut self, now: u64) -> std::result::Result<HevcCollectionSeal, CaptureError> {
        self.check_live(now)?;
        if self.event.as_deref().is_some_and(invalidates) {
            return Err(CaptureError::Backpressure);
        }
        let output = self.collector.seal(now).map_err(CaptureError::Collection)?;
        self.last_ns = now;
        self.blocked = false;
        Ok(output)
    }
    /// Process one original event, timing request, ready window or terminal step.
    pub fn poll(&mut self, now: u64) -> std::result::Result<HevcCapturePoll, CaptureError> {
        self.check_time(now)?;
        self.last_ns = now;
        if self.closed {
            return Ok(HevcCapturePoll::Ended { retained: None });
        }
        if let Some(collection) = self
            .collector
            .expire(now)
            .map_err(CaptureError::Collection)?
        {
            return Ok(self.stopped(
                CollectionStop::Deadline,
                Some(CollectorError::Deadline),
                collection,
            ));
        }
        if earlier(self.event_deadline_ns, self.picture_deadline_ns).is_some_and(|at| now >= at) {
            let collection = self.collector.retire(CollectionStop::Deadline);
            return Ok(self.stopped(
                CollectionStop::Deadline,
                Some(CollectorError::Deadline),
                collection,
            ));
        }
        if self.event.as_deref().is_some_and(invalidates) {
            let collection = self.collector.invalidate();
            return Ok(self.stopped(CollectionStop::InputDiscontinuity, None, collection));
        }
        if let Some(window) = self.collector.take_ready() {
            return Ok(HevcCapturePoll::Window(Box::new(window)));
        }
        if self.finished {
            self.closed = true;
            return Ok(HevcCapturePoll::Ended {
                retained: Some(Box::new(self.cancel())),
            });
        }
        if self.timing_required {
            let p = self
                .timed_event()
                .as_deref()
                .and_then(picture)
                .ok_or(CaptureError::NoPicture)?;
            return Ok(HevcCapturePoll::TimingRequired(
                HevcPictureTimingRequest::new(p),
            ));
        }
        if self.input_ended && self.event.is_none() {
            if self.picture_event.is_some() {
                let collection = self.collector.retire(CollectionStop::EndOfInput);
                return Ok(self.stopped(CollectionStop::EndOfInput, None, collection));
            }
            let sealed = self
                .collector
                .finish(now)
                .map_err(CaptureError::Collection)?;
            self.finished = true;
            return Ok(HevcCapturePoll::Sealed(sealed));
        }
        let Some(event) = self.event.take() else {
            return Ok(HevcCapturePoll::Pending {
                wake_at_ns: self.next_wake_ns(),
            });
        };
        if let Event::Source { source, .. } = event.as_ref()
            && let Err(error) = self.collector.push_ordered(source, now)
        {
            self.event = Some(event);
            if matches!(
                error,
                CollectorError::Capacity
                    | CollectorError::Allocation
                    | CollectorError::Backpressure
            ) {
                self.blocked = true;
                return Ok(HevcCapturePoll::Backpressure {
                    reason: error,
                    wake_at_ns: self.next_wake_ns(),
                });
            }
            let collection = self.collector.invalidate();
            return Ok(self.stopped(CollectionStop::InputDiscontinuity, Some(error), collection));
        }
        if let Some(p) = picture(&event) {
            let request = HevcPictureTimingRequest::new(p);
            if self.lookahead_enabled {
                if p.boundary() == HevcBoundary::EndOfInputUnverified || p.discontinuity_before() {
                    self.event = Some(event);
                    let collection = self.collector.invalidate();
                    return Ok(self.stopped(
                        CollectionStop::InputDiscontinuity,
                        Some(CollectorError::UnverifiedPicture),
                        collection,
                    ));
                }
                let witness = match self.collector.picture_witness_sequence() {
                    Ok(witness) => witness,
                    Err(error) => {
                        self.event = Some(event);
                        let collection = self.collector.invalidate();
                        return Ok(self.stopped(
                            CollectionStop::InputDiscontinuity,
                            Some(error),
                            collection,
                        ));
                    }
                };
                if self.picture_event.is_none() {
                    self.input_ended |= terminal(&event);
                    self.picture_event = Some(event);
                    self.picture_deadline_ns = self.event_deadline_ns.take();
                    self.picture_witness_sequence = Some(witness);
                    if self.input_ended {
                        let collection = self.collector.retire(CollectionStop::EndOfInput);
                        return Ok(self.stopped(CollectionStop::EndOfInput, None, collection));
                    }
                    return Ok(HevcCapturePoll::Pending {
                        wake_at_ns: self.next_wake_ns(),
                    });
                }
                self.event = Some(event);
                self.event_witness_sequence = Some(witness);
                self.timing_required = true;
                let current = self
                    .picture_event
                    .as_deref()
                    .and_then(picture)
                    .ok_or(CaptureError::NoPicture)?;
                return Ok(HevcCapturePoll::TimingRequired(
                    HevcPictureTimingRequest::new(current),
                ));
            }
            self.event = Some(event);
            self.timing_required = true;
            return Ok(HevcCapturePoll::TimingRequired(request));
        }
        self.input_ended |= terminal(&event);
        if self.lookahead_enabled && self.input_ended && self.picture_event.is_some() {
            self.event = Some(event);
            let collection = self.collector.retire(CollectionStop::EndOfInput);
            return Ok(self.stopped(CollectionStop::EndOfInput, None, collection));
        }
        self.event_deadline_ns = None;
        self.blocked = false;
        Ok(HevcCapturePoll::Receiver(event))
    }
    /// Transfer all retained capture work; independently cancel/drain upstream I/O.
    /// Neither this method nor Drop sends TEARDOWN or deletes a published recording.
    pub fn cancel(&mut self) -> HevcCaptureRetirement {
        self.closed = true;
        self.event_deadline_ns = None;
        self.picture_deadline_ns = None;
        self.timing_required = false;
        HevcCaptureRetirement {
            collection: self.collector.cancel(),
            event: self.event.take(),
            picture_event: self.picture_event.take(),
        }
    }
    fn stopped(
        &mut self,
        reason: CollectionStop,
        error: Option<CollectorError>,
        collection: HevcCollectionRetirement,
    ) -> HevcCapturePoll {
        self.closed = true;
        self.event_deadline_ns = None;
        self.picture_deadline_ns = None;
        self.timing_required = false;
        HevcCapturePoll::Stopped {
            reason,
            error,
            retained: Box::new(HevcCaptureRetirement {
                collection,
                event: self.event.take(),
                picture_event: self.picture_event.take(),
            }),
        }
    }
    fn check_live(&self, now: u64) -> std::result::Result<(), CaptureError> {
        self.check_time(now)?;
        if self.closed || self.finished {
            return Err(CaptureError::Closed);
        }
        if earlier(self.event_deadline_ns, self.picture_deadline_ns).is_some_and(|at| now >= at) {
            return Err(CaptureError::Collection(CollectorError::Deadline));
        }
        self.collector
            .check_admission(now)
            .map_err(CaptureError::Collection)
    }
    fn check_time(&self, now: u64) -> std::result::Result<(), CaptureError> {
        if now < self.last_ns {
            Err(CaptureError::Collection(CollectorError::ClockReversed))
        } else {
            Ok(())
        }
    }
    fn timed_event(&self) -> &Option<Box<Event>> {
        if self.lookahead_enabled {
            &self.picture_event
        } else {
            &self.event
        }
    }
}

fn picture(event: &Event) -> Option<&HevcPictureGroup> {
    match event {
        Event::Assembly {
            step: HevcAssemblyStep::Accepted(output),
            ..
        } => output.picture.as_ref(),
        _ => None,
    }
}
fn terminal(event: &Event) -> bool {
    matches!(
        event,
        Event::Ended { .. }
            | Event::Assembly {
                retirement: Some(_),
                ..
            }
    )
}
fn invalidates(event: &Event) -> bool {
    match event {
        Event::Source {
            gap_before,
            fragment,
            picture,
            ..
        } => *gap_before || fragment.is_some() || picture.is_some(),
        Event::CodecRefused { .. }
        | Event::Gap { .. }
        | Event::FragmentRetired { .. }
        | Event::PictureRetired(_)
        | Event::QueueRetired(_)
        | Event::Fault { .. } => true,
        Event::Assembly { step, .. } => match step {
            HevcAssemblyStep::Refused(_) => true,
            HevcAssemblyStep::Accepted(output) => output.retired.is_some(),
        },
        Event::Client { event, work } => work.is_some() || client_invalidates(event),
        Event::Ended {
            client,
            interrupted_picture,
            tail,
        } => {
            interrupted_picture.is_some()
                || client.as_deref().is_some_and(client_invalidates)
                || tail.as_ref().is_some_and(|output| output.retired.is_some())
        }
        Event::Pending { .. } => false,
    }
}
fn client_invalidates(event: &HevcClientPoll) -> bool {
    match event {
        HevcClientPoll::Fault { .. } => true,
        HevcClientPoll::Rtp {
            admission,
            retirement,
            ..
        } => {
            retirement.is_some()
                || admission.discarded.is_some()
                || admission.transport.discarded.is_some()
                || admission.transport.disposition == ReorderDisposition::RestartRequired
        }
        HevcClientPoll::Ended { media, .. } => {
            matches!(media, Some(H265ReceivePoll::Ended { discarded: Some(_) }))
        }
        // Raw media cannot be substituted for picture-client source/assembly events.
        HevcClientPoll::Media(progress) => !matches!(progress, H265ReceivePoll::Pending { .. }),
        // RTCP validity is deliberately independent of video continuity. Ordinary
        // Control, AuthenticationRequired and Backpressure are not media loss.
        HevcClientPoll::Control { .. }
        | HevcClientPoll::Rtcp { .. }
        | HevcClientPoll::AuthenticationRequired { .. }
        | HevcClientPoll::Backpressure { .. }
        | HevcClientPoll::KeepAliveDue
        | HevcClientPoll::Pending { .. } => false,
    }
}
fn earlier(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Exclusive automatic native HEVC acquisition and source-linked recording collection.
///
/// The sans-I/O capture owner above remains unchanged. This composition is opt-in, adds
/// no extra source queue, and never infers picture timing, custody or camera coverage.
pub mod live {
    #![forbid(unsafe_code)]

    use super::*;
    use crate::rtsp::authentication::DigestCredentials;
    use crate::rtsp::client::{ClientCommand, ClientProgress, ClientState};
    use crate::rtsp::hevc_client::HevcClientError;
    use crate::rtsp::hevc_client::pictures::HevcPictureClientError;
    use crate::rtsp::live_hevc::{
        LiveHevcConfig, LiveHevcConnection, LiveHevcError, LiveHevcFailure, LiveHevcRetirement,
        LiveHevcStep, QueuedHevcRequest, SocketReadiness,
    };
    use crate::rtsp::recording::RecordingScope;
    use crate::rtsp::recording_collector::CollectorLimits;
    use crate::rtsp::tcp::{
        TcpAuthority, TcpBinding, TcpError, TcpOperation, TcpRetirement, TcpTotals,
    };
    use fss_packet::hevc::HevcConfiguration;

    /// Independent recording scope, exact configuration and finite collection limits.
    #[derive(Debug)]
    pub struct LiveHevcRecordingConfig {
        /// Canonical sensor/stream/generation and receive-clock provenance.
        pub scope: RecordingScope,
        /// Exact expected RTP payload, checked against selected SDP before SETUP and
        /// checked again by the original collector before admitting source bytes.
        pub payload_type: u8,
        /// Independently supplied immutable VPS/SPS/PPS configuration, rechecked at sealing.
        pub configuration: HevcConfiguration,
        /// Explicit media timescale; packet arrival and RTP timestamps do not supply DTS.
        pub time_scale: u32,
        /// Existing finite source, picture, age and output bounds.
        pub limits: CollectorLimits,
    }

    /// Original network and collection failures, without echoing any source bytes.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub enum LiveHevcRecordingError {
        /// Native connection or its protocol owner refused progress.
        Network(LiveHevcError),
        /// Original collection, timing or sealing owner refused progress.
        Capture(CaptureError),
    }
    impl std::fmt::Display for LiveHevcRecordingError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "live HEVC recording refusal: {self:?}")
        }
    }
    impl std::error::Error for LiveHevcRecordingError {}

    /// Invalid collection configuration performs no connection attempt.
    #[derive(Debug)]
    pub struct LiveHevcRecordingConnectFailure {
        /// Original typed reason.
        pub reason: LiveHevcRecordingError,
        /// A TCP attempt occurred, not a successful camera session.
        pub connection_attempted: bool,
    }
    impl std::fmt::Display for LiveHevcRecordingConnectFailure {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            std::fmt::Display::fmt(&self.reason, f)
        }
    }
    impl std::error::Error for LiveHevcRecordingConnectFailure {}

    /// Complete remaining ownership, with no implicit publication, deletion or resend.
    #[must_use]
    #[derive(Debug)]
    pub struct LiveHevcRecordingRetirement {
        /// Present unless a previous terminal network event already transferred it.
        pub connection: Option<LiveHevcRetirement>,
        /// Prepared windows, exact unsealed packets and any held picture/control event.
        pub capture: HevcCaptureRetirement,
        /// Original event returned intact if the capture bridge refused its offer.
        pub unoffered_event: Option<Box<Event>>,
        /// Terminal transport accompanying an event whose capture offer failed.
        /// Successful offers instead transfer this in `ProtocolQueued`.
        pub terminal_transport: Option<Box<TcpRetirement>>,
    }

    /// Fatal refusal closes the socket and transfers all work; safe timing refusals preserve it.
    #[derive(Debug)]
    pub struct LiveHevcRecordingFailure {
        /// Payload-free stage and reason.
        pub reason: LiveHevcRecordingError,
        /// Present exactly once on fatal retirement.
        pub retirement: Option<Box<LiveHevcRecordingRetirement>>,
    }
    impl std::fmt::Display for LiveHevcRecordingFailure {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            std::fmt::Display::fmt(&self.reason, f)
        }
    }
    impl std::error::Error for LiveHevcRecordingFailure {}

    /// One request preparation, native step or collection step; never hidden bulk progress.
    #[must_use]
    #[derive(Debug)]
    #[allow(clippy::large_enum_variant)]
    pub enum AutomaticHevcRecordingStep {
        /// One automatically prepared request; any consumed challenge transfers with it.
        Queued(QueuedHevcRequest),
        /// Original wire, local write, actual EOF or bounded native wait.
        Network(LiveHevcStep),
        /// One original picture-client event moved into the sole capture slot.
        ProtocolQueued {
            /// Present when the event also closed the socket. Protocol receipts stay in capture.
            transport: Option<Box<TcpRetirement>>,
        },
        /// Source, explicit timing, prepared window, refusal or terminal collection output.
        Capture {
            /// Unchanged result from the existing HEVC capture owner.
            event: Box<HevcCapturePoll>,
            /// Socket/protocol retirement when capture stopped before the network did.
            connection: Option<Box<LiveHevcRetirement>>,
        },
        /// All terminal ownership has already transferred.
        Ended,
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) enum Control {
        Request(ClientCommand),
        Respond,
    }

    /// DESCRIBE/Digest/SETUP/PLAY/keepalive over one native HEVC recording owner.
    ///
    /// Every protocol event enters capture in order, including failures and EOF. A picture
    /// awaiting timing, a prepared window or collector pressure blocks further network reads.
    /// Protocol deadlines are not renewed while capture is blocked: any overdue protocol work
    /// is checked before resuming network progress. Capture's own fixed deadline and the live
    /// lease continue to run, without busy-waking on blocked upstream NAL work.
    ///
    /// Returned windows are only prepared: use the existing HEVC root-last publisher, retain
    /// or explicitly omit all other originals, and never equate PLAY with recorded evidence.
    #[must_use]
    #[derive(Debug)]
    pub struct AutomaticLiveHevcRecording {
        connection: LiveHevcConnection,
        capture: HevcRecordingCapture,
        binding: TcpBinding,
        expected_payload_type: u8,
        deadline_ns: u64,
        last_ns: u64,
        remaining_steps: u64,
        next: Option<Control>,
        keepalive: ClientCommand,
        control_started: bool,
        control_blocked: bool,
        network_ended: bool,
        closed: bool,
    }
    impl AutomaticLiveHevcRecording {
        /// Validate collection scope before opening the single authorized native connection.
        pub fn connect(
            live: LiveHevcConfig,
            recording: LiveHevcRecordingConfig,
            now: u64,
            authority: &dyn TcpAuthority,
        ) -> Result<Self, LiveHevcRecordingConnectFailure> {
            Self::connect_with_keepalive(live, recording, ClientCommand::KeepAlive, now, authority)
        }

        pub(crate) fn connect_with_keepalive(
            live: LiveHevcConfig,
            recording: LiveHevcRecordingConfig,
            keepalive: ClientCommand,
            now: u64,
            authority: &dyn TcpAuthority,
        ) -> Result<Self, LiveHevcRecordingConnectFailure> {
            if !keepalive.is_keepalive() {
                return Err(LiveHevcRecordingConnectFailure {
                    reason: LiveHevcRecordingError::Network(LiveHevcError::Configuration),
                    connection_attempted: false,
                });
            }
            // This legacy caller-supplied collector owner has no provisional
            // source contract. The journaled archive owner supports LearnOnce.
            if live.binding.ssrc_policy() != super::super::tcp::SsrcPolicy::Pinned {
                return Err(LiveHevcRecordingConnectFailure {
                    reason: LiveHevcRecordingError::Network(LiveHevcError::Configuration),
                    connection_attempted: false,
                });
            }
            let expected_payload_type = recording.payload_type;
            let collector = HevcRecordingCollector::new(
                recording.scope,
                live.binding.key(),
                recording.payload_type,
                recording.configuration,
                recording.time_scale,
                recording.limits,
            )
            .map_err(|e| LiveHevcRecordingConnectFailure {
                reason: LiveHevcRecordingError::Capture(CaptureError::Collection(e)),
                connection_attempted: false,
            })?;
            let binding = live.binding.clone();
            let deadline_ns = live.deadline_ns;
            let remaining_steps = live.max_steps;
            let connection = LiveHevcConnection::connect_with_payload_type(
                live,
                expected_payload_type,
                now,
                authority,
            )
            .map_err(|e| LiveHevcRecordingConnectFailure {
                reason: LiveHevcRecordingError::Network(e.reason),
                connection_attempted: e.connection_attempted,
            })?;
            Ok(Self {
                connection,
                capture: HevcRecordingCapture::new(collector),
                binding,
                expected_payload_type,
                deadline_ns,
                last_ns: now,
                remaining_steps,
                next: Some(Control::Request(ClientCommand::Describe)),
                keepalive,
                control_started: false,
                control_blocked: false,
                network_ended: false,
                closed: false,
            })
        }
        /// Choose OPTIONS or empty-body GET_PARAMETER before the first request is prepared.
        /// No implicit fallback is allowed. The choice is immutable through authentication
        /// and cannot be changed even while the first queued request remains unsent.
        /// Selection performs no I/O, borrows no credentials and consumes no work allowance.
        pub fn select_keepalive(
            &mut self,
            command: ClientCommand,
        ) -> Result<(), LiveHevcRecordingFailure> {
            if !command.is_keepalive()
                || self.closed
                || self.control_started
                || self.state() != ClientState::Idle
                || !self.totals().is_some_and(|totals| {
                    totals.read_calls == 0 && totals.write_calls == 0 && totals.sent_bytes == 0
                })
            {
                return Err(safe(LiveHevcRecordingError::Network(
                    LiveHevcError::Configuration,
                )));
            }
            self.keepalive = command;
            Ok(())
        }

        /// Owner-selected liveness command, fixed after automatic control begins.
        pub fn keepalive_command(&self) -> ClientCommand {
            self.keepalive
        }

        /// Original protocol state, not camera health or durable custody.
        pub fn state(&self) -> ClientState {
            self.connection.state()
        }
        /// Read-only collector accounting; no injection path bypasses ordered event admission.
        pub fn collector(&self) -> &HevcRecordingCollector {
            self.capture.collector()
        }
        /// Opt into one verified successor picture before any capture input is accepted.
        /// The caller still owns no-reorder declarations and bounded timestamp conversion.
        pub fn enable_timing_lookahead(&mut self) -> Result<(), CaptureError> {
            self.capture.enable_timing_lookahead()
        }
        /// Payload-free successor of the currently requested picture, when enabled.
        pub fn timing_lookahead(&self) -> Option<HevcPictureTimingRequest> {
            self.capture.timing_lookahead()
        }
        /// Actual native transport observations, absent after terminal transfer.
        pub fn totals(&self) -> Option<TcpTotals> {
            self.connection.totals()
        }
        /// Remaining outer work admissions; timing and sealing also consume this allowance.
        pub fn remaining_steps(&self) -> u64 {
            self.remaining_steps
        }
        /// Whether the next poll may borrow credentials for one automatic preparation.
        /// It never stores the supplied credentials or cnonce, including during backpressure.
        pub fn needs_credentials(&self) -> bool {
            !self.closed
                && !self.network_ended
                && self.next.is_some()
                && !self.control_blocked
                && !self.capture_busy()
        }
        /// Capture work takes priority. Blocked upstream runnable work cannot busy-poll a
        /// timing wait; the immutable capture deadline and outer lease still wake the owner.
        pub fn next_wake_ns(&self) -> Option<u64> {
            if self.closed {
                return None;
            }
            let mut wake = earlier(Some(self.deadline_ns), self.capture.next_wake_ns());
            if self.needs_credentials() {
                wake = earlier(wake, Some(self.last_ns));
            } else if !self.capture_busy() && !self.network_ended {
                wake = earlier(wake, self.connection.next_wake_ns());
            }
            wake
        }
        /// One capture result OR one automatic preparation OR one native connection step.
        /// Supply fresh owner-generated cnonce entropy whenever `needs_credentials` is true.
        /// A safe protocol backpressure refusal retains the intent; subsequent polls drain the
        /// original protocol before attempting it again, never replaying a prepared request.
        pub fn poll(
            &mut self,
            readiness: SocketReadiness,
            credentials: &DigestCredentials<'_>,
            cnonce: [u8; 16],
            now: u64,
            authority: &dyn TcpAuthority,
        ) -> Result<AutomaticHevcRecordingStep, LiveHevcRecordingFailure> {
            if self.closed {
                return Ok(AutomaticHevcRecordingStep::Ended);
            }
            self.admit(now, authority)?;
            match self.capture.poll(now) {
                Ok(HevcCapturePoll::Pending { .. }) => {}
                Ok(event) => {
                    if let HevcCapturePoll::Receiver(source) = &event
                        && let Some(control) = control(source)
                    {
                        self.next = Some(control);
                    }
                    let terminal = matches!(
                        &event,
                        HevcCapturePoll::Stopped { .. } | HevcCapturePoll::Ended { .. }
                    );
                    let connection = if terminal {
                        self.closed = true;
                        self.next = None;
                        self.connection.cancel().map(Box::new)
                    } else {
                        None
                    };
                    return Ok(AutomaticHevcRecordingStep::Capture {
                        event: Box::new(event),
                        connection,
                    });
                }
                Err(error) => {
                    return Err(self.fatal(
                        LiveHevcRecordingError::Capture(error),
                        None,
                        None,
                        None,
                    ));
                }
            }
            if self.network_ended {
                return Err(self.fatal(
                    LiveHevcRecordingError::Network(LiveHevcError::Closed),
                    None,
                    None,
                    None,
                ));
            }
            if let Some(action) = self.next.filter(|_| !self.control_blocked) {
                let result = match action {
                    Control::Request(command) => {
                        let command = if command == ClientCommand::KeepAlive {
                            self.keepalive
                        } else {
                            command
                        };
                        self.connection
                            .request(command, credentials, cnonce, now, authority)
                    }
                    Control::Respond => {
                        self.connection.respond(credentials, cnonce, now, authority)
                    }
                };
                return match result {
                    Ok(queued) => {
                        self.control_started = true;
                        self.next = None;
                        Ok(AutomaticHevcRecordingStep::Queued(queued))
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
            let step = match self.connection.poll(readiness, now, authority) {
                Ok(step) => step,
                Err(failure) => return Err(self.network_failure(failure)),
            };
            match step {
                LiveHevcStep::Protocol { event, transport } => {
                    // Check the exact accepted description before capture can schedule SETUP.
                    // The protocol's selected media owns SDP parsing; another offer, successful
                    // PLAY, or a later matching RTP packet cannot repair the owner binding.
                    if matches!(
                        control(&event),
                        Some(Control::Request(ClientCommand::Setup))
                    ) && self
                        .connection
                        .media()
                        .is_none_or(|media| media.payload_type() != self.expected_payload_type)
                    {
                        return Err(self.fatal(
                            LiveHevcRecordingError::Capture(CaptureError::Collection(
                                CollectorError::StreamMismatch,
                            )),
                            None,
                            Some(Box::new(event)),
                            transport,
                        ));
                    }
                    self.network_ended |= transport.is_some();
                    match self.capture.offer(event, now) {
                        Ok(()) => Ok(AutomaticHevcRecordingStep::ProtocolQueued { transport }),
                        Err(refusal) => Err(self.fatal(
                            LiveHevcRecordingError::Capture(refusal.reason),
                            None,
                            Some(refusal.event),
                            transport,
                        )),
                    }
                }
                LiveHevcStep::Pending(mut wait) => {
                    self.control_blocked = false;
                    wait.wake_at_ns = self.next_wake_ns();
                    Ok(AutomaticHevcRecordingStep::Network(LiveHevcStep::Pending(
                        wait,
                    )))
                }
                LiveHevcStep::Ended => Err(self.fatal(
                    LiveHevcRecordingError::Network(LiveHevcError::Closed),
                    None,
                    None,
                    None,
                )),
                other => Ok(AutomaticHevcRecordingStep::Network(other)),
            }
        }
        /// Supply explicit timing for the exact held picture. A rejected value does not consume
        /// it, replenish its residence deadline or authorize another network read.
        pub fn supply_timing(
            &mut self,
            timing: HevcRecordingTiming,
            now: u64,
            authority: &dyn TcpAuthority,
        ) -> Result<TimedHevcCapture, LiveHevcRecordingFailure> {
            self.admit(now, authority)?;
            self.capture
                .supply_timing(timing, now)
                .map_err(|e| safe(LiveHevcRecordingError::Capture(e)))
        }
        /// Seal only an actually completed prefix. Released original bytes remain caller-owned;
        /// poll returns the prepared window, which still requires explicit root-last publication.
        pub fn seal(
            &mut self,
            now: u64,
            authority: &dyn TcpAuthority,
        ) -> Result<HevcCollectionSeal, LiveHevcRecordingFailure> {
            self.admit(now, authority)?;
            self.capture
                .seal(now)
                .map_err(|e| safe(LiveHevcRecordingError::Capture(e)))
        }
        /// Close without network/storage effects, even after revocation. Prepared roots,
        /// unsealed packets, held pictures and protocol uncertainty transfer exactly once.
        pub fn cancel(&mut self) -> Option<LiveHevcRecordingRetirement> {
            if self.closed {
                return None;
            }
            Some(self.retire(None, None, None))
        }
        fn capture_busy(&self) -> bool {
            self.capture.busy()
        }
        fn admit(
            &mut self,
            now: u64,
            authority: &dyn TcpAuthority,
        ) -> Result<(), LiveHevcRecordingFailure> {
            if self.closed {
                return Err(safe(LiveHevcRecordingError::Network(LiveHevcError::Closed)));
            }
            if now < self.last_ns {
                return Err(safe(LiveHevcRecordingError::Network(
                    LiveHevcError::ClockReversed,
                )));
            }
            if self.remaining_steps == 0 {
                return Err(self.fatal(
                    LiveHevcRecordingError::Network(LiveHevcError::WorkBudget),
                    None,
                    None,
                    None,
                ));
            }
            self.remaining_steps -= 1;
            self.last_ns = now;
            let result = if now >= self.deadline_ns {
                Err(TcpError::Deadline)
            } else {
                authority
                    .checkpoint(&self.binding, TcpOperation::Poll, now, self.deadline_ns)
                    .map_err(TcpError::Denied)
            };
            result.map_err(|e| {
                self.fatal(
                    LiveHevcRecordingError::Network(LiveHevcError::Transport(e)),
                    None,
                    None,
                    None,
                )
            })
        }
        fn network_failure(&mut self, failure: LiveHevcFailure) -> LiveHevcRecordingFailure {
            let reason = LiveHevcRecordingError::Network(failure.reason);
            match failure.retirement {
                Some(retired) => self.fatal(reason, Some(*retired), None, None),
                None => safe(reason),
            }
        }
        fn fatal(
            &mut self,
            reason: LiveHevcRecordingError,
            connection: Option<LiveHevcRetirement>,
            event: Option<Box<Event>>,
            transport: Option<Box<TcpRetirement>>,
        ) -> LiveHevcRecordingFailure {
            LiveHevcRecordingFailure {
                reason,
                retirement: Some(Box::new(self.retire(connection, event, transport))),
            }
        }
        fn retire(
            &mut self,
            connection: Option<LiveHevcRetirement>,
            event: Option<Box<Event>>,
            transport: Option<Box<TcpRetirement>>,
        ) -> LiveHevcRecordingRetirement {
            self.closed = true;
            self.next = None;
            LiveHevcRecordingRetirement {
                connection: connection.or_else(|| self.connection.cancel()),
                capture: self.capture.cancel(),
                unoffered_event: event,
                terminal_transport: transport,
            }
        }
    }
    fn safe(reason: LiveHevcRecordingError) -> LiveHevcRecordingFailure {
        LiveHevcRecordingFailure {
            reason,
            retirement: None,
        }
    }
    pub(crate) fn control(event: &Event) -> Option<Control> {
        let Event::Client { event, work: None } = event else {
            return None;
        };
        match event.as_ref() {
            HevcClientPoll::AuthenticationRequired { .. } => Some(Control::Respond),
            HevcClientPoll::Control {
                progress: ClientProgress::Accepted(ClientState::Described),
                ..
            } => Some(Control::Request(ClientCommand::Setup)),
            HevcClientPoll::Control {
                progress: ClientProgress::Accepted(ClientState::Ready),
                ..
            } => Some(Control::Request(ClientCommand::Play)),
            HevcClientPoll::KeepAliveDue => Some(Control::Request(ClientCommand::KeepAlive)),
            _ => None,
        }
    }
}
