#![forbid(unsafe_code)]
//! Bounded RTSP wire -> negotiated RTP/RTCP -> loss-aware AVC picture integration.

use super::client::inband::{
    H264InbandError, H264InbandSync, H264SyncOutcome, InbandSyncLimits, ParameterSetOrigin,
    RtspIntakeTelemetry,
};
use super::client::{
    ClientChannel, ClientCloseReceipt, ClientCommand, ClientConfig, ClientError, ClientProgress,
    ClientRequest, ClientState, RtspClientSession,
};
use super::tcp::{SenderBinding, SsrcPolicy};
use super::{RtspError, RtspEvent, RtspLimits, RtspParser};
use fss_packet::avc::{
    AvcError, AvcReceiveAdmission, AvcReceiveCancellation, AvcReceiveError, AvcReceiveLimits,
    AvcReceivePoll, AvcReceiver, parse_pps, parse_sps,
};
use fss_packet::{
    H264Mode, H264ReceiveError, PacketError, ReorderDisposition, ReorderError, RtcpCompound,
    RtcpMode, StreamKey,
};
use std::fmt;

const MAX_CHUNK: usize = 4_096;
const MAX_BUFFER: usize = 135_168;
const PARTIAL_TIMEOUT: u64 = 5_000_000_000;

/// Payload-free connection/pump refusal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AvcClientError {
    /// Session negotiation, authority, time, or expiry failed.
    Session(ClientError),
    /// Existing RTSP wire parser rejected a message or lost framing.
    Wire(RtspError),
    /// SDP parameter bytes failed the real AVC syntax owner.
    Syntax(AvcError),
    /// Ordered media admission or reconstruction failed.
    Video(AvcReceiveError),
    /// Drain pending events before providing more input; this chunk was not consumed.
    Backpressure,
    /// Chunk or total partial-frame byte ceiling exceeded before input consumption.
    InputLimit,
    /// Partial RTSP message or interleaved frame exceeded its fixed lifetime.
    PartialTimeout,
    /// EOF occurred inside an RTSP message or interleaved frame.
    Truncated,
    /// Owner binding is invalid or disagrees with the SETUP SSRC assertion.
    StreamBinding,
    /// Server-initiated requests have no admitted handling contract.
    ServerRequest,
    /// Bounded in-band parameter-set acquisition exhausted its packet, byte, or time budget
    /// (or reached EOF) without observing a valid SPS + PPS + IDR sync point.
    ParameterSetSyncTimeout,
    /// Admission is closed; reconnect needs a new connection and stream epoch.
    Closed,
}
impl fmt::Display for AvcClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RTSP AVC refusal: {self:?}")
    }
}
impl std::error::Error for AvcClientError {}

/// Exact interleaved payload and its channel. Debug never includes media bytes.
/// The owner separately retains the complete original TCP stream, including `$` framing.
pub struct InterleavedSource {
    channel: u8,
    received_ns: u64,
    payload: Vec<u8>,
}
impl InterleavedSource {
    /// Exact original RTP/RTCP datagram (without the RTSP four-byte envelope).
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
    /// Channel from the RTSP framing, not inferred from payload bytes.
    pub fn channel(&self) -> u8 {
        self.channel
    }
    /// Owner time when the parser completed this frame, not capture time.
    pub fn received_ns(&self) -> u64 {
        self.received_ns
    }
}
impl fmt::Debug for InterleavedSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InterleavedSource")
            .field("channel", &self.channel)
            .field("received_ns", &self.received_ns)
            .field("bytes", &self.payload.len())
            .finish()
    }
}

/// Local teardown accounting; remote session existence remains a separate question.
#[derive(Debug)]
pub struct AvcClientRetirement {
    /// Pinned or observed source key; None if automatic selection never completed.
    pub source_key: Option<StreamKey>,
    /// Remote-session uncertainty and the outstanding CSeq, if any.
    pub session: ClientCloseReceipt,
    /// Every retained RTP/NAL/picture derivative retired, if the codec was configured.
    pub video: Option<AvcReceiveCancellation>,
    /// Parsed events retired before admission, including a backpressured RTP frame.
    pub pending_events: usize,
    /// Parsed media payload bytes retired before admission (control bodies not included).
    pub pending_media_bytes: usize,
    /// Remaining unparsed RTSP framing/body bytes retired.
    pub partial_wire_bytes: usize,
}

/// Failed input/request operation. A retirement distinguishes fatal closure from safe refusal.
#[derive(Debug)]
pub struct AvcClientFailure {
    /// No input contents occur in this typed category.
    pub reason: AvcClientError,
    /// Present only when this operation closed the connection and retired its state.
    pub retirement: Option<Box<AvcClientRetirement>>,
}
impl fmt::Display for AvcClientFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.reason, f)
    }
}
impl std::error::Error for AvcClientFailure {}

/// One bounded owner-visible step; all exact source media survives success and refusal.
#[derive(Debug)]
pub enum AvcClientPoll {
    /// Negotiation/keepalive progress; no frame or continuity claim.
    Control(ClientProgress),
    /// Original datagram and sequence/restart admission receipt.
    Rtp {
        /// Complete original RTP bytes, including its own headers and padding.
        source: InterleavedSource,
        /// Admission result; codec reconstruction is delivered by later Media steps.
        admission: AvcReceiveAdmission,
        /// Confirmed stream restart closes this connection; no old epoch is reused.
        retirement: Option<AvcClientRetirement>,
    },
    /// Complete RTCP validation; raw reports remain available without inventing wall time.
    Rtcp {
        /// Exact original compound bytes, even when malformed.
        source: InterleavedSource,
        /// Full-compound packet count or typed failure. Invalid RTCP does not assert a video gap.
        validation: Result<usize, PacketError>,
    },
    /// Existing loss-aware AVC receiver output, preserving packet spans and picture boundaries.
    Media(AvcReceivePoll),
    /// RTP queue pressure retains the unconsumed frame; no duplicate admission or source drop.
    Backpressure {
        /// Drive the earlier media/session wake before retrying this retained frame.
        wake_at_ns: Option<u64>,
    },
    /// No immediate work; arrange this wake even if the socket stays silent.
    Pending {
        /// Earliest response, keepalive, partial-frame, reorder, fragment, or picture timer.
        wake_at_ns: Option<u64>,
    },
    /// Fatal input/session failure with complete retirement and any rejected source datagram.
    Fault {
        /// Typed refusal, never wire text.
        reason: AvcClientError,
        /// Local quiescence and remote uncertainty accounting.
        retirement: AvcClientRetirement,
        /// A parsed datagram returned intact when admission failed.
        source: Option<InterleavedSource>,
    },
    /// EOF drained accepted input. Tail boundaries remain explicitly unverified.
    Ended {
        /// Final AVC EOF event, including an unverified tail or explicit retirement.
        media: Option<AvcReceivePoll>,
        /// Closing receipt, absent on repeated terminal polls.
        retirement: Option<AvcClientRetirement>,
    },
}

/// Sans-I/O client pump using the existing RTSP parser, client session, and AVC receiver.
/// Ingest chunks no larger than 4 KiB and poll to Pending between feeds. This bounds
/// parser output batches (including zero-length `$` frames) and the partial wire buffer.
/// A backpressured RTP frame is retained until timer-driven queue progress is possible.
/// Original TCP custody, actual I/O, credentials, and network capabilities stay with the owner.
pub struct RtspAvcClient {
    session: RtspClientSession,
    parser: RtspParser,
    sender: SenderBinding,
    limits: AvcReceiveLimits,
    inband_limits: InbandSyncLimits,
    inband_sync: Option<H264InbandSync>,
    parameter_set_origin: Option<ParameterSetOrigin>,
    pre_sync_discarded: u64,
    companion_packets_discarded: u64,
    video: Option<AvcReceiver>,
    events: std::vec::IntoIter<RtspEvent>,
    event_time_ns: u64,
    retry: Option<InterleavedSource>,
    last_ns: u64,
    partial_deadline_ns: Option<u64>,
    input_ended: bool,
    draining: bool,
    closed: bool,
}
impl fmt::Debug for RtspAvcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RtspAvcClient")
            .field("key", &self.sender.key())
            .field("state", &self.session.state())
            .field("queued_events", &self.events.len())
            .field("partial_wire_bytes", &self.parser.buffered_bytes())
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}
impl RtspAvcClient {
    /// Bind an explicit owner epoch/expected SSRC and independent media budgets.
    pub fn new(
        config: ClientConfig,
        key: StreamKey,
        limits: AvcReceiveLimits,
    ) -> Result<Self, AvcClientError> {
        if key.ingress == 0 || key.generation == 0 {
            return Err(AvcClientError::StreamBinding);
        }
        limits.syntax.validate().map_err(AvcClientError::Syntax)?;
        let mut parser = RtspParser::with_limits(RtspLimits {
            max_line_bytes: 2_048,
            max_headers: 32,
            max_body_bytes: 65_536,
            max_interleaved_bytes: 65_535,
        });
        parser.set_lossy_nonframing_headers(true);
        Ok(Self {
            session: RtspClientSession::new(config).map_err(AvcClientError::Session)?,
            parser,
            sender: SenderBinding::new(key, SsrcPolicy::Pinned),
            limits,
            inband_limits: InbandSyncLimits::default(),
            inband_sync: None,
            parameter_set_origin: None,
            pre_sync_discarded: 0,
            companion_packets_discarded: 0,
            video: None,
            events: Vec::new().into_iter(),
            event_time_ns: 0,
            retry: None,
            last_ns: 0,
            partial_deadline_ns: None,
            input_ended: false,
            draining: false,
            closed: false,
        })
    }
    /// Opt in before DESCRIBE to acquire H.264 SPS/PPS in-band from RTP when SDP omits
    /// `sprop-parameter-sets`. Default is strict SDP (`false`).
    pub fn set_allow_inband_parameter_sets(&mut self, enabled: bool) -> Result<(), AvcClientError> {
        self.session
            .set_allow_inband_parameter_sets(enabled)
            .map_err(AvcClientError::Session)
    }
    /// Override bounded pre-roll ceilings for in-band parameter-set acquisition before DESCRIBE.
    pub fn set_inband_sync_limits(
        &mut self,
        limits: InbandSyncLimits,
    ) -> Result<(), AvcClientError> {
        if self.session.state() != ClientState::Idle || self.closed {
            return Err(AvcClientError::Session(ClientError::State));
        }
        limits
            .validate()
            .map_err(|_| AvcClientError::Session(ClientError::Configuration))?;
        self.inband_limits = limits;
        Ok(())
    }
    /// Opt in before DESCRIBE to SETUP companion `m=audio` tracks and drain their interleaved packets.
    pub fn set_setup_companion_tracks(&mut self, enabled: bool) -> Result<(), AvcClientError> {
        self.session
            .set_setup_companion_tracks(enabled)
            .map_err(AvcClientError::Session)
    }
    /// Explicit provenance and pre-sync / companion-track discard counters.
    pub fn intake_telemetry(&self) -> RtspIntakeTelemetry {
        RtspIntakeTelemetry {
            parameter_set_origin: self.parameter_set_origin,
            pre_sync_discarded: self.pre_sync_discarded,
            companion_packets_discarded: self.companion_packets_discarded,
        }
    }
    /// Construct an untouched client with explicit pinned or learn-once sender policy.
    /// Automatic binding never changes the selected channel, payload, route or epoch.
    pub fn new_with_ssrc_policy(
        config: ClientConfig,
        key: StreamKey,
        limits: AvcReceiveLimits,
        policy: SsrcPolicy,
    ) -> Result<Self, AvcClientError> {
        let mut client = Self::new(config, key, limits)?;
        client.sender = SenderBinding::new(key, policy);
        Ok(client)
    }
    /// Pinned or actually observed source key; automatic selection stays None until bound.
    /// This identifies the source epoch and does not authenticate the camera.
    pub fn bound_key(&self) -> Option<StreamKey> {
        self.sender.key()
    }
    /// Protocol state; not camera health or decodability.
    pub fn state(&self) -> ClientState {
        self.session.state()
    }
    /// Number of currently unparsed TCP bytes.
    pub fn buffered_wire_bytes(&self) -> usize {
        self.parser.buffered_bytes()
    }
    /// Retained codec derivative bytes; original source custody is separately owned.
    pub fn retained_nal_bytes(&self) -> usize {
        self.video
            .as_ref()
            .map_or(0, AvcReceiver::retained_nal_bytes)
    }
    /// Replay a recorded UDP SETUP and its matching 461 response before TCP negotiation.
    /// No request is sent. The unchanged selected track must still acknowledge a fresh
    /// TCP SETUP and PLAY before a single media datagram can enter this receiver.
    pub fn observe_udp_setup_refusal(
        &mut self,
        request: &super::RtspRequest,
        sent_ns: u64,
        response: &super::RtspResponse,
        now_ns: u64,
    ) -> Result<u32, AvcClientError> {
        self.check_time(sent_ns)?;
        if self.closed || self.input_ended {
            return Err(AvcClientError::Closed);
        }
        if self.events.len() != 0 || self.retry.is_some() || self.buffered_wire_bytes() != 0 {
            return Err(AvcClientError::Backpressure);
        }
        let cseq = self
            .session
            .observe_udp_setup_refusal(request, sent_ns, response, now_ns)
            .map_err(AvcClientError::Session)?;
        self.last_ns = now_ns;
        Ok(cseq)
    }

    /// Prepare a request; no actual socket write occurs here.
    pub fn request(
        &mut self,
        command: ClientCommand,
        now: u64,
    ) -> Result<ClientRequest, AvcClientFailure> {
        self.check_time(now).map_err(refusal)?;
        if self.closed || self.input_ended {
            return Err(refusal(AvcClientError::Closed));
        }
        self.last_ns = now;
        if self.partial_deadline_ns.is_some_and(|at| now >= at) {
            return Err(AvcClientFailure {
                reason: AvcClientError::PartialTimeout,
                retirement: Some(Box::new(self.cancel())),
            });
        }
        match self.session.request(command, now) {
            Ok(request) => Ok(request),
            Err(error) => {
                let retirement = if self.session.state() == ClientState::Failed {
                    Some(Box::new(self.cancel()))
                } else {
                    None
                };
                Err(AvcClientFailure {
                    reason: AvcClientError::Session(error),
                    retirement,
                })
            }
        }
    }
    /// Consume one bounded TCP chunk. Backpressure/byte refusals consume nothing.
    /// Fatal parse errors retire the connection; never automatically retry those bytes.
    pub fn ingest(&mut self, bytes: &[u8], now: u64) -> Result<(), AvcClientFailure> {
        self.check_time(now).map_err(refusal)?;
        if self.closed || self.input_ended {
            return Err(refusal(AvcClientError::Closed));
        }
        if self.events.len() != 0 || self.retry.is_some() {
            return Err(refusal(AvcClientError::Backpressure));
        }
        if bytes.len() > MAX_CHUNK
            || self.parser.buffered_bytes().saturating_add(bytes.len()) > MAX_BUFFER
        {
            return Err(refusal(AvcClientError::InputLimit));
        }
        let deadline = now
            .checked_add(PARTIAL_TIMEOUT)
            .ok_or_else(|| refusal(AvcClientError::Session(ClientError::Exhausted)))?;
        self.last_ns = now;
        // Check before feeding: otherwise a late final byte could empty the
        // parser buffer and erase the expired partial-frame deadline.
        if self.partial_deadline_ns.is_some_and(|at| now >= at) {
            return Err(AvcClientFailure {
                reason: AvcClientError::PartialTimeout,
                retirement: Some(Box::new(self.cancel())),
            });
        }
        if let Err(error) = self.session.tick(now) {
            return Err(AvcClientFailure {
                reason: AvcClientError::Session(error),
                retirement: Some(Box::new(self.cancel())),
            });
        }
        match self.parser.feed(bytes) {
            Ok(events) => {
                self.events = events.into_iter();
                self.event_time_ns = now;
                self.partial_deadline_ns = if self.parser.buffered_bytes() == 0 {
                    None
                }
                // A complete event proves the prior frame ended; a residual
                // partial frame belongs to the next message, with its own age.
                else if self.events.len() != 0 {
                    Some(deadline)
                } else {
                    self.partial_deadline_ns.or(Some(deadline))
                };
                Ok(())
            }
            Err(error) => Err(AvcClientFailure {
                reason: AvcClientError::Wire(error),
                retirement: Some(Box::new(self.cancel())),
            }),
        }
    }
    /// Earliest session/media/framing wake; queued parsed input requests immediate polling.
    pub fn next_wake_ns(&self) -> Option<u64> {
        self.next_wake_with_keepalive(true)
    }
    // The exact-wire owner cannot issue a command while a previous frame is
    // partial. Keepalive is advisory; hard expiry and all media/framing wakes
    // must still run while that owner finishes its already-admitted source.
    fn next_wake_with_keepalive(&self, allow_keepalive: bool) -> Option<u64> {
        if self.closed {
            return None;
        }
        if self.events.len() != 0 && self.retry.is_none()
            || self.input_ended && self.retry.is_none()
        {
            return Some(self.last_ns);
        }
        let mut wake = if allow_keepalive {
            self.session.next_wake_ns()
        } else {
            self.session.next_expiry_ns()
        };
        for at in [
            self.partial_deadline_ns,
            self.inband_sync
                .as_ref()
                .and_then(H264InbandSync::deadline_ns),
            self.video.as_ref().and_then(AvcReceiver::next_wake_ns),
        ] {
            wake = earlier(wake, at);
        }
        wake.map(|at| at.max(self.last_ns))
    }
    /// One bounded progress step. Drive until Pending/Backpressure/Ended and honor timer wakes.
    pub fn poll(&mut self, now: u64) -> Result<AvcClientPoll, AvcClientError> {
        self.check_time(now)?;
        self.last_ns = now;
        if self.closed {
            return Ok(AvcClientPoll::Ended {
                media: None,
                retirement: None,
            });
        }
        if !self.draining {
            if let Err(error) = self.session.tick(now) {
                return Ok(self.fault(AvcClientError::Session(error), None));
            }
            if self.partial_deadline_ns.is_some_and(|at| now >= at) {
                return Ok(self.fault(AvcClientError::PartialTimeout, None));
            }
            if self.inband_sync.as_ref().is_some_and(|s| s.is_expired(now)) {
                return Ok(self.fault(AvcClientError::ParameterSetSyncTimeout, None));
            }
        }
        if let Some(video) = &mut self.video {
            match video.poll(now) {
                Ok(AvcReceivePoll::Pending { .. }) => {}
                Ok(event @ AvcReceivePoll::Ended { .. }) => {
                    let retirement = self.cancel();
                    return Ok(AvcClientPoll::Ended {
                        media: Some(event),
                        retirement: Some(retirement),
                    });
                }
                Ok(event) => return Ok(AvcClientPoll::Media(event)),
                Err(error) => return Ok(self.fault(AvcClientError::Video(error), None)),
            }
        }
        if let Some(source) = self.retry.take() {
            return Ok(self.frame(source, now));
        }
        if let Some(event) = self.events.next() {
            return Ok(match event {
                RtspEvent::Response(response) | RtspEvent::AuthRequired { response, .. } => {
                    match self.session.accept(&response, now) {
                        Ok(progress) => {
                            if self.session.state() == ClientState::Ready
                                && self.video.is_none()
                                && self.inband_sync.is_none()
                                && let Err(error) = self.configure_video()
                            {
                                return Ok(self.fault(error, None));
                            }
                            if self.session.state() == ClientState::Playing
                                && let Some(sync) = &mut self.inband_sync
                            {
                                sync.start(now);
                            }
                            if self.session.state() == ClientState::Closed {
                                self.input_ended = true;
                                self.draining = true;
                                if let Some(v) = &mut self.video {
                                    v.finish();
                                }
                            }
                            AvcClientPoll::Control(progress)
                        }
                        Err(error) => self.fault(AvcClientError::Session(error), None),
                    }
                }
                RtspEvent::Interleaved { channel, span } => self.frame(
                    InterleavedSource {
                        channel,
                        payload: span,
                        received_ns: self.event_time_ns,
                    },
                    now,
                ),
                RtspEvent::Request(_) => self.fault(AvcClientError::ServerRequest, None),
            });
        }
        // Surface the existing parser's deferred error before any new wire can be admitted.
        match self.parser.feed(&[]) {
            Err(error) => return Ok(self.fault(AvcClientError::Wire(error), None)),
            Ok(events) if !events.is_empty() => {
                if self.parser.buffered_bytes() == 0 {
                    self.partial_deadline_ns = None;
                }
                self.events = events.into_iter();
                return Ok(AvcClientPoll::Pending {
                    wake_at_ns: Some(now),
                });
            }
            Ok(_) => {}
        }
        if self.parser.buffered_bytes() == 0 {
            self.partial_deadline_ns = None;
        }
        if self.input_ended {
            if self.parser.buffered_bytes() != 0 {
                return Ok(self.fault(AvcClientError::Truncated, None));
            }
            if self.inband_sync.is_some() {
                return Ok(self.fault(AvcClientError::ParameterSetSyncTimeout, None));
            }
            self.draining = true;
            if let Some(video) = &mut self.video {
                video.finish();
                return Ok(AvcClientPoll::Pending {
                    wake_at_ns: Some(now),
                });
            }
            let retirement = self.cancel();
            return Ok(AvcClientPoll::Ended {
                media: None,
                retirement: Some(retirement),
            });
        }
        if self.session.tick(now).map_err(AvcClientError::Session)? == ClientProgress::KeepAliveDue
        {
            return Ok(AvcClientPoll::Control(ClientProgress::KeepAliveDue));
        }
        Ok(AvcClientPoll::Pending {
            wake_at_ns: self.next_wake_ns(),
        })
    }
    fn configure_video(&mut self) -> Result<(), AvcClientError> {
        self.sender
            .setup(self.session.server_ssrc())
            .map_err(|()| AvcClientError::StreamBinding)?;
        let media = self.session.media().ok_or(AvcClientError::StreamBinding)?;
        let mode = if media.packetization_mode() == 0 {
            H264Mode::SingleNal
        } else {
            H264Mode::NonInterleaved
        };
        if !media.has_parameter_sets() {
            if !self.session.allow_inband_parameter_sets() {
                return Err(AvcClientError::StreamBinding);
            }
            self.inband_sync = Some(
                H264InbandSync::new(
                    media.payload_type(),
                    mode,
                    self.limits.reorder.packet,
                    self.limits.syntax,
                    self.inband_limits,
                )
                .map_err(|_| AvcClientError::StreamBinding)?,
            );
            return Ok(());
        }
        let (sps, pps) = media.parameter_sets();
        let sps = parse_sps(sps, self.limits.syntax).map_err(AvcClientError::Syntax)?;
        let pps = parse_pps(pps, &sps, self.limits.syntax).map_err(AvcClientError::Syntax)?;
        self.parameter_set_origin = Some(ParameterSetOrigin::SdpFmtp);
        // SDP syntax is still checked at SETUP. Without a sender assertion, only
        // the receiver's identity-dependent construction waits for selected RTP.
        let Some(key) = self.sender.key() else {
            return Ok(());
        };
        self.video = Some(
            AvcReceiver::new(key, media.payload_type(), mode, self.limits, (sps, pps))
                .map_err(AvcClientError::Video)?,
        );
        Ok(())
    }
    fn frame(&mut self, source: InterleavedSource, now: u64) -> AvcClientPoll {
        match self.session.is_companion_channel(source.channel, now) {
            Ok(true) => {
                self.companion_packets_discarded =
                    self.companion_packets_discarded.saturating_add(1);
                return AvcClientPoll::Pending {
                    wake_at_ns: Some(now),
                };
            }
            Ok(false) => {}
            Err(error) => return self.fault(AvcClientError::Session(error), Some(source)),
        }
        let channel = match self.session.admit_channel(source.channel, now) {
            Ok(channel) => channel,
            Err(error) => return self.fault(AvcClientError::Session(error), Some(source)),
        };
        if channel == ClientChannel::Rtcp {
            let reduced = self.session.media().is_some_and(|m| m.reduced_rtcp());
            let mode = if reduced {
                RtcpMode::ReducedSize
            } else {
                RtcpMode::Compound
            };
            let parsed = RtcpCompound::parse(&source.payload, self.limits.reorder.packet, mode);
            if parsed.as_ref().is_ok_and(|compound| {
                self.sender
                    .key()
                    .is_some_and(|key| compound.has_goodbye_for(key.ssrc))
            }) {
                return self.fault(
                    AvcClientError::Session(ClientError::SourceEnded),
                    Some(source),
                );
            }
            let validation = parsed.map(|compound| compound.packet_count());
            return AvcClientPoll::Rtcp { source, validation };
        }
        if self.inband_sync.is_some() {
            let Some(media) = self.session.media() else {
                return self.fault(AvcClientError::StreamBinding, Some(source));
            };
            let payload_type = media.payload_type();
            let mode = if media.packetization_mode() == 0 {
                H264Mode::SingleNal
            } else {
                H264Mode::NonInterleaved
            };
            if self.sender.key().is_none()
                && self
                    .sender
                    .packet(&source.payload, payload_type, self.limits.reorder.packet)
                    .is_err()
            {
                return self.fault(AvcClientError::StreamBinding, Some(source));
            }
            let Some(key) = self.sender.key() else {
                return self.fault(AvcClientError::StreamBinding, Some(source));
            };
            let Some(mut sync) = self.inband_sync.take() else {
                return self.fault(AvcClientError::StreamBinding, Some(source));
            };
            match sync.observe(
                source.channel,
                &source.payload,
                source.received_ns,
                now,
                key.ssrc,
            ) {
                Ok(H264SyncOutcome::Awaiting) => {
                    self.pre_sync_discarded = sync.pre_sync_discarded();
                    self.inband_sync = Some(sync);
                    return AvcClientPoll::Pending {
                        wake_at_ns: Some(now),
                    };
                }
                Ok(H264SyncOutcome::Synced { sps, pps, primer }) => {
                    self.pre_sync_discarded = sync.pre_sync_discarded();
                    self.parameter_set_origin = Some(ParameterSetOrigin::InbandRtp);
                    let mut receiver = match AvcReceiver::new(
                        key,
                        payload_type,
                        mode,
                        self.limits,
                        (*sps, *pps),
                    ) {
                        Ok(receiver) => receiver,
                        Err(error) => {
                            return self.fault(AvcClientError::Video(error), Some(source));
                        }
                    };
                    if let Some(primer) = primer
                        && let Err(error) =
                            receiver.ingest_received(key, &primer.payload, primer.received_ns, now)
                    {
                        return self.fault(AvcClientError::Video(error), Some(source));
                    }
                    self.video = Some(receiver);
                }
                Err(error) => {
                    self.pre_sync_discarded = sync.pre_sync_discarded();
                    let reason = match error {
                        H264InbandError::BudgetPackets
                        | H264InbandError::BudgetBytes
                        | H264InbandError::Timeout => AvcClientError::ParameterSetSyncTimeout,
                        H264InbandError::Syntax(syntax) => AvcClientError::Syntax(syntax),
                        H264InbandError::Limits
                        | H264InbandError::MalformedRtp
                        | H264InbandError::MalformedPacketization => AvcClientError::StreamBinding,
                    };
                    return self.fault(reason, Some(source));
                }
            }
        }
        if self.video.is_none() {
            let Some(media) = self.session.media() else {
                return self.fault(AvcClientError::StreamBinding, Some(source));
            };
            if self
                .sender
                .packet(
                    &source.payload,
                    media.payload_type(),
                    self.limits.reorder.packet,
                )
                .is_err()
            {
                return self.fault(AvcClientError::StreamBinding, Some(source));
            }
            if let Err(error) = self.configure_video() {
                return self.fault(error, Some(source));
            }
        }
        let Some(key) = self.sender.key() else {
            return self.fault(AvcClientError::StreamBinding, Some(source));
        };
        let result = match &mut self.video {
            Some(video) => video.ingest_received(key, &source.payload, source.received_ns, now),
            None => return self.fault(AvcClientError::StreamBinding, Some(source)),
        };
        match result {
            Ok(admission) => {
                let restart = admission.transport.transport.disposition
                    == ReorderDisposition::RestartRequired;
                let retirement = if restart { Some(self.cancel()) } else { None };
                AvcClientPoll::Rtp {
                    source,
                    admission,
                    retirement,
                }
            }
            Err(AvcReceiveError::Transport(H264ReceiveError::Transport(
                ReorderError::PacketCapacity | ReorderError::ByteCapacity,
            ))) => {
                if source.payload.len() > self.limits.reorder.max_bytes {
                    return self.fault(AvcClientError::InputLimit, Some(source));
                }
                self.retry = Some(source);
                AvcClientPoll::Backpressure {
                    wake_at_ns: self.next_wake_ns(),
                }
            }
            Err(error) => self.fault(AvcClientError::Video(error), Some(source)),
        }
    }
    /// Mark TCP EOF. Already accepted complete events drain before codec EOF;
    /// truncated framing instead fences the entire derivative path.
    pub fn finish(&mut self) {
        self.input_ended = true;
    }
    /// Stop every layer and return bounded receipts. Original custody is never implicitly deleted.
    pub fn cancel(&mut self) -> AvcClientRetirement {
        let pending_events = self.events.len() + usize::from(self.retry.is_some());
        let pending_media_bytes = self
            .events
            .as_slice()
            .iter()
            .map(|e| match e {
                RtspEvent::Interleaved { span, .. } => span.len(),
                _ => 0,
            })
            .sum::<usize>()
            + self.retry.as_ref().map_or(0, |s| s.payload.len());
        let partial_wire_bytes = self.parser.buffered_bytes();
        self.events = Vec::new().into_iter();
        self.retry = None;
        self.inband_sync = None;
        self.parser.reset();
        self.partial_deadline_ns = None;
        self.closed = true;
        AvcClientRetirement {
            source_key: self.sender.key(),
            session: self.session.cancel(),
            video: self.video.as_mut().map(AvcReceiver::cancel),
            pending_events,
            pending_media_bytes,
            partial_wire_bytes,
        }
    }
    fn fault(
        &mut self,
        reason: AvcClientError,
        source: Option<InterleavedSource>,
    ) -> AvcClientPoll {
        AvcClientPoll::Fault {
            reason,
            retirement: self.cancel(),
            source,
        }
    }
    fn check_time(&self, now: u64) -> Result<(), AvcClientError> {
        if now < self.last_ns {
            Err(AvcClientError::Session(ClientError::ClockReversed))
        } else {
            Ok(())
        }
    }
}
fn earlier(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}
fn refusal(reason: AvcClientError) -> AvcClientFailure {
    AvcClientFailure {
        reason,
        retirement: None,
    }
}

/// Explicitly authenticated TCP intake using the same session and AVC receiver.
pub mod authenticated;
