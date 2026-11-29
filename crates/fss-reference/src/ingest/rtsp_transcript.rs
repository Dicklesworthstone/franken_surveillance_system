#![forbid(unsafe_code)]
//! Recorded RTSP/1.0 interleaved-TCP transcript ingest (`fss-2h5zq.36`).
//!
//! Routes `#!fss-rtsp-transcript v1` recordings through the sans-IO RTSP wire/SDP parsers,
//! validates interleaved RTCP compounds and sender reports without promoting unverified wall
//! clocks, feeds interleaved RTP/RTCP datagrams through the real `fss-packet` + `rtpdump::import`
//! capsule/ledger pipeline, and drives [`crate::ingest::rtp_continuity::drive_rtp_continuity`]
//! over the verified retained import.
//!
//! # Security and Truth Boundaries
//!
//! - Zero sockets, zero `std::net`, zero ambient clock reads.
//! - Zero credential handling: a `401`/`407` challenge stops immediately with
//!   [`ERR_RTSP_TRANSCRIPT_AUTH_OUT_OF_SCOPE`] before touching the deployment, so nothing is
//!   staged or published and no challenge parameters are logged.
//! - Session timeout headers (`Session: ...;timeout=N`) are preserved as metadata with
//!   `keepalive_obligation = "not_applicable_recorded_transcript"`.
//! - Continuity comes strictly from [`drive_rtp_continuity`]: a transcript whose stream decodes
//!   its first picture cleanly reaches `verified` continuity with a [`fss_core::ContinuityWitness`]
//!   digest; a transcript with packet loss, framing damage, or non-decodable synthetic slices
//!   degrades honestly and never claims verified continuity or certifiable absence.

use std::fmt;
use std::ops::Range;

use fss_core::{ContentDigest, ContractError, DeviceId, SourceId, TimestampNs};
use fss_packet::{H264Mode, PacketLimits, RtcpCompound, RtcpMode, SenderReportClock, StreamKey};

use crate::adapter_replay::ReplayCx;
use crate::ingest::file_adapter::FileIngestRequest;
use crate::ingest::rtp_continuity::{
    RtpContinuityError, RtpContinuityPolicy, RtpContinuityReport, RtpContinuityScope,
    RtpWindowOutcome, drive_rtp_continuity,
};
use crate::ingest::rtpdump::import::{
    RtpFileImportReceipt, RtpImportError, RtpImportLimits, RtpImportScope, load_rtp_import,
    prepare_rtp_import, publish_rtp_import,
};
use crate::ingest::rtpdump::replay::{RtpReplayConfig, RtpReplayError};
use crate::reference_deployment::ReferenceDeployment;
use crate::rtsp::{
    AuthScheme, RtspError, RtspEvent, RtspMethod, RtspParser, RtspTransport, SdpError,
    parse_sdp_bytes,
};

/// Header line required for the recorded RTSP transcript container format.
pub const RTSP_TRANSCRIPT_MAGIC_HEADER: &[u8] = b"#!fss-rtsp-transcript v1\n";

/// Direction of traffic in an RTSP transcript record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum TranscriptDirection {
    /// Client-to-Server message.
    ClientToServer,
    /// Server-to-Client message or interleaved frame.
    ServerToClient,
}

impl TranscriptDirection {
    /// Wire byte representation (0 for C2S, 1 for S2C).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::ClientToServer => 0,
            Self::ServerToClient => 1,
        }
    }

    /// Canonical string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientToServer => "C2S",
            Self::ServerToClient => "S2C",
        }
    }

    /// Parses wire byte back into direction variant.
    #[must_use]
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::ClientToServer),
            1 => Some(Self::ServerToClient),
            _ => None,
        }
    }
}

/// Stable error identity when a recorded RTSP transcript requires authentication (401/407).
pub const ERR_RTSP_TRANSCRIPT_AUTH_OUT_OF_SCOPE: &str = "ERR-RTSP-TRANSCRIPT-AUTH-OUT-OF-SCOPE-001";
/// Stable error identity for recorded RTSP transcript container or protocol refusals.
pub const ERR_RTSP_TRANSCRIPT_PROTOCOL: &str = "ERR-RTSP-TRANSCRIPT-PROTOCOL-001";

/// Maximum transcript records admitted in one recorded session.
pub const MAX_TRANSCRIPT_RECORDS: usize = 65_536;
/// Maximum transcript input length admitted (64 MiB).
pub const MAX_TRANSCRIPT_BYTES: usize = 64 * 1024 * 1024;
/// Maximum single transcript record payload length (2 MiB).
pub const MAX_RECORD_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

/// State of the recorded RTSP session driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RtspTranscriptState {
    /// Initial state before any RTSP exchange.
    Init,
    /// `OPTIONS` succeeded.
    OptionsDone,
    /// `DESCRIBE` succeeded and SDP was parsed.
    Described,
    /// `SETUP` negotiated TCP-interleaved transport and session ID.
    SetUp,
    /// `PLAY` succeeded and interleaved frames may arrive.
    Playing,
    /// `TEARDOWN` request issued; awaiting server confirmation.
    TearingDown,
    /// `TEARDOWN` acknowledged cleanly.
    Closed,
    /// Server demanded authentication (`401`/`407`); terminal refusal.
    AuthRequired,
    /// Protocol or framing fault; terminal refusal.
    Failed,
}

impl RtspTranscriptState {
    /// Stable lowercase state label for reports and traces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::OptionsDone => "options_done",
            Self::Described => "described",
            Self::SetUp => "set_up",
            Self::Playing => "playing",
            Self::TearingDown => "tearing_down",
            Self::Closed => "closed",
            Self::AuthRequired => "auth_required",
            Self::Failed => "failed",
        }
    }
}

/// Summary of the negotiated H.264 SDP media section.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RtspSdpSummary {
    /// Video codec encoding name (currently `"H264"`).
    pub codec: String,
    /// Dynamic RTP payload type (`96..=127`).
    pub payload_type: u8,
    /// RTP media clock rate in Hertz (typically `90_000`).
    pub clock_rate_hz: u32,
    /// Negotiated RFC 6184 packetization mode (`0` or `1`).
    pub packetization_mode: u8,
    /// Negotiated RTCP mode (`Compound` unless SDP explicitly declares `a=rtcp-rsize`).
    pub rtcp_mode: RtcpMode,
    /// Whether `sprop-parameter-sets` included a decoded SPS NAL.
    pub has_sps: bool,
    /// Whether `sprop-parameter-sets` included a decoded PPS NAL.
    pub has_pps: bool,
    /// Optional media-level `a=control` attribute.
    pub control: Option<String>,
}

/// Typed RTCP parsing or sender-report validation finding with exact transcript byte span.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RtspRtcpFinding {
    /// Closed payload-free finding category (never echoes raw wire bytes).
    pub kind: String,
    /// Byte span of the offending record in the original transcript file.
    pub byte_span: Range<usize>,
    /// Transcript millisecond offset of the record.
    pub offset_ms: u32,
}

/// Complete RTSP signaling and control-channel summary from a recorded transcript.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RtspSessionSummary {
    /// Ordered states visited by the recorded session.
    pub state_trace: Vec<RtspTranscriptState>,
    /// Final state reached at EOF.
    pub terminal_state: RtspTranscriptState,
    /// Parsed `Session: ...;timeout=N` value in seconds, if advertised.
    pub session_timeout_seconds: Option<u64>,
    /// Keepalive obligation classification (`"not_applicable_recorded_transcript"` or `"none"`).
    pub keepalive_obligation: &'static str,
    /// Number of C2S `GET_PARAMETER` keepalive requests observed.
    pub keepalive_requests: usize,
    /// Number of `GET_PARAMETER` responses acknowledged with 2xx.
    pub keepalive_acked: usize,
    /// Negotiated SDP video description.
    pub sdp: RtspSdpSummary,
    /// Interleaved RTP channel index.
    pub rtp_channel: u8,
    /// Interleaved RTCP channel index.
    pub rtcp_channel: u8,
    /// Bound synchronization source identifier (SSRC).
    pub ssrc: u32,
    /// Negotiated RTCP parsing mode (`Compound` or `ReducedSize`).
    pub rtcp_mode: RtcpMode,
    /// Total interleaved RTCP packets observed on `rtcp_channel`.
    pub rtcp_packet_count: usize,
    /// Number of valid RTCP Sender Reports observed and bound via `SenderReportClock`.
    pub sr_count: usize,
    /// Whether at least one valid RTCP Sender Report was observed.
    pub sr_present: bool,
    /// Whether at least one Sender Report successfully initialized `SenderReportClock`.
    pub sr_clock_bound: bool,
    /// Typed RTCP packet or sender-report validation findings (empty on clean transcripts).
    pub rtcp_findings: Vec<RtspRtcpFinding>,
    /// Total interleaved RTP datagrams routed into `rtpdump::import`.
    pub rtp_packet_count: usize,
}

/// Complete receipt returned after recorded RTSP transcript ingest, publication, and continuity.
#[derive(Debug)]
pub struct RtspTranscriptReceipt {
    /// SHA-256 of the complete original `#!fss-rtsp-transcript v1` file.
    pub transcript_sha256: ContentDigest,
    /// Length in bytes of the complete original transcript file.
    pub transcript_bytes: usize,
    /// Published and ledgered RTP import receipt (capsules, root manifest, ledger anchor).
    pub rtp_receipt: RtpFileImportReceipt,
    /// Signaling, SDP, RTCP mode, SR presence, and RTCP findings summary.
    pub session: RtspSessionSummary,
    /// Core `AcquisitionSession` and window-level continuity evaluation over the verified import.
    pub continuity: RtpContinuityReport,
    /// Overall continuity verdict (`"verified"`, `"degraded"`, or `"unverified"`).
    pub continuity_verdict: &'static str,
    /// Canonical digest of the latest verified `ContinuityWitness`, if any window verified.
    pub continuity_witness_digest: Option<ContentDigest>,
    /// Number of verified continuity windows.
    pub verified_windows: usize,
    /// Number of degraded continuity windows.
    pub degraded_windows: usize,
    /// Whether the first stream generation decoded a verified first picture.
    pub first_frame_verified: bool,
    /// Always `false`: recorded transcripts have estimated timing and no live continuity.
    pub absence_certifiable: bool,
}

/// Typed, payload-free refusal for recorded RTSP transcript ingestion.
#[derive(Debug)]
pub enum RtspTranscriptError {
    /// Server returned 401/407; credentialed transcripts are out of scope and publish nothing.
    AuthRequired {
        /// Classified challenge scheme if present (never realm, nonce, or credentials).
        scheme: Option<AuthScheme>,
        /// HTTP/RTSP status code (`401` or `407`).
        status_code: u16,
    },
    /// Transcript container header or record framing is malformed or truncated.
    Container(&'static str),
    /// Sans-IO RTSP wire parser refused the stream (e.g. bad `Content-Length`).
    Wire(RtspError),
    /// SDP body parsing failed.
    Sdp(SdpError),
    /// Session state machine, CSeq pairing, session ID, or transport negotiation failed.
    Protocol(&'static str),
    /// Server returned a non-2xx, non-auth status code.
    RejectedStatus(u16),
    /// Transcript exceeds explicit record or byte bounds.
    Limit,
    /// Explicit receive time was omitted.
    MissingReceiveTime,
    /// Per-frame operator capture hint is refused for recorded RTSP transcripts.
    CaptureHintUnsupported,
    /// Cooperative cancellation was observed.
    Cancelled {
        /// Stage where cancellation was observed.
        stage: &'static str,
    },
    /// Replay binding configuration failed packet-kernel validation.
    ReplayConfig(RtpReplayError),
    /// Recorded-RTP import/publication refused.
    RtpImport(Box<RtpImportError>),
    /// Recorded-RTP continuity driver refused.
    Continuity(Box<RtpContinuityError>),
    /// Core contract validation failed.
    Contract(ContractError),
}

impl RtspTranscriptError {
    /// Registered stable error identity in `registries/ERRORS.md`, if applicable.
    #[must_use]
    pub const fn stable_id(&self) -> Option<&'static str> {
        match self {
            Self::AuthRequired { .. } => Some(ERR_RTSP_TRANSCRIPT_AUTH_OUT_OF_SCOPE),
            Self::Container(_)
            | Self::Wire(_)
            | Self::Sdp(_)
            | Self::Protocol(_)
            | Self::RejectedStatus(_)
            | Self::Limit
            | Self::CaptureHintUnsupported
            | Self::ReplayConfig(_) => Some(ERR_RTSP_TRANSCRIPT_PROTOCOL),
            Self::MissingReceiveTime
            | Self::Cancelled { .. }
            | Self::RtpImport(_)
            | Self::Continuity(_)
            | Self::Contract(_) => None,
        }
    }
}

impl fmt::Display for RtspTranscriptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthRequired {
                scheme,
                status_code,
            } => write!(
                f,
                "{ERR_RTSP_TRANSCRIPT_AUTH_OUT_OF_SCOPE}: credentialed RTSP transcript ({status_code}, scheme={scheme:?}) is out of scope; nothing was staged or published"
            ),
            Self::Container(reason) => {
                write!(f, "{ERR_RTSP_TRANSCRIPT_PROTOCOL}: container fault: {reason}")
            }
            Self::Wire(err) => write!(f, "{ERR_RTSP_TRANSCRIPT_PROTOCOL}: wire parse fault: {err}"),
            Self::Sdp(err) => write!(f, "{ERR_RTSP_TRANSCRIPT_PROTOCOL}: SDP fault: {err}"),
            Self::Protocol(reason) => {
                write!(f, "{ERR_RTSP_TRANSCRIPT_PROTOCOL}: protocol fault: {reason}")
            }
            Self::RejectedStatus(code) => write!(
                f,
                "{ERR_RTSP_TRANSCRIPT_PROTOCOL}: server rejected request with status {code}"
            ),
            Self::Limit => write!(
                f,
                "{ERR_RTSP_TRANSCRIPT_PROTOCOL}: transcript exceeded record or byte ceiling"
            ),
            Self::MissingReceiveTime => {
                f.write_str("recorded RTSP transcript requires an explicit receive time")
            }
            Self::CaptureHintUnsupported => f.write_str(
                "recorded RTSP transcript has no per-frame capture hint; capture time remains unknown",
            ),
            Self::Cancelled { stage } => {
                write!(f, "recorded RTSP transcript cancelled at {stage}")
            }
            Self::ReplayConfig(err) => write!(f, "recorded RTSP replay config refused: {err}"),
            Self::RtpImport(err) => write!(f, "recorded RTSP RTP import refused: {err}"),
            Self::Continuity(err) => write!(f, "recorded RTSP continuity refused: {err}"),
            Self::Contract(err) => write!(f, "recorded RTSP contract error: {err}"),
        }
    }
}

impl std::error::Error for RtspTranscriptError {}

impl From<RtspError> for RtspTranscriptError {
    fn from(err: RtspError) -> Self {
        Self::Wire(err)
    }
}

impl From<SdpError> for RtspTranscriptError {
    fn from(err: SdpError) -> Self {
        Self::Sdp(err)
    }
}

impl From<ContractError> for RtspTranscriptError {
    fn from(err: ContractError) -> Self {
        Self::Contract(err)
    }
}

impl From<RtpImportError> for RtspTranscriptError {
    fn from(err: RtpImportError) -> Self {
        Self::RtpImport(Box::new(err))
    }
}

impl From<RtpContinuityError> for RtspTranscriptError {
    fn from(err: RtpContinuityError) -> Self {
        Self::Continuity(Box::new(err))
    }
}

struct RawRecord<'a> {
    span: Range<usize>,
    direction: TranscriptDirection,
    offset_ms: u32,
    bytes: &'a [u8],
}

fn parse_bounded_records(input: &[u8]) -> Result<Vec<RawRecord<'_>>, RtspTranscriptError> {
    if input.len() > MAX_TRANSCRIPT_BYTES {
        return Err(RtspTranscriptError::Limit);
    }
    if input.len() < RTSP_TRANSCRIPT_MAGIC_HEADER.len()
        || &input[..RTSP_TRANSCRIPT_MAGIC_HEADER.len()] != RTSP_TRANSCRIPT_MAGIC_HEADER
    {
        return Err(RtspTranscriptError::Container("invalid_magic_header"));
    }
    let mut pos = RTSP_TRANSCRIPT_MAGIC_HEADER.len();
    let mut out = Vec::new();
    while pos < input.len() {
        if out.len() >= MAX_TRANSCRIPT_RECORDS {
            return Err(RtspTranscriptError::Limit);
        }
        let record_start = pos;
        if pos + 9 > input.len() {
            return Err(RtspTranscriptError::Container("truncated_record_header"));
        }
        let direction = TranscriptDirection::from_u8(input[pos])
            .ok_or(RtspTranscriptError::Container("unknown_direction"))?;
        let offset_ms = u32::from_be_bytes([
            input[pos + 1],
            input[pos + 2],
            input[pos + 3],
            input[pos + 4],
        ]);
        let len = u32::from_be_bytes([
            input[pos + 5],
            input[pos + 6],
            input[pos + 7],
            input[pos + 8],
        ]) as usize;
        if len > MAX_RECORD_PAYLOAD_BYTES {
            return Err(RtspTranscriptError::Limit);
        }
        pos += 9;
        let payload_end = pos
            .checked_add(len)
            .ok_or(RtspTranscriptError::Container("record_length_overflow"))?;
        if payload_end > input.len() {
            return Err(RtspTranscriptError::Container("truncated_record_payload"));
        }
        out.push(RawRecord {
            span: record_start..payload_end,
            direction,
            offset_ms,
            bytes: &input[pos..payload_end],
        });
        pos = payload_end;
    }
    if out.is_empty() {
        return Err(RtspTranscriptError::Container("empty_transcript"));
    }
    Ok(out)
}

fn parse_transport_ssrc(raw_transport: &str) -> Result<Option<u32>, RtspTranscriptError> {
    let first = raw_transport.split(',').next().unwrap_or(raw_transport);
    for part in first.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=')
            && k.trim().eq_ignore_ascii_case("ssrc")
        {
            let trimmed = v.trim();
            if trimmed.is_empty()
                || trimmed.len() > 8
                || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(RtspTranscriptError::Protocol("invalid_transport_ssrc"));
            }
            let parsed = u32::from_str_radix(trimmed, 16)
                .map_err(|_| RtspTranscriptError::Protocol("invalid_transport_ssrc"))?;
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

fn build_rtpdump_bytes(packets: &[(u32, bool, Vec<u8>)]) -> Result<Vec<u8>, RtspTranscriptError> {
    const HEADER: &[u8] = b"#!rtpplay1.0 0.0.0.0/0\n";
    let mut total = HEADER.len() + 16;
    for (_, _, payload) in packets {
        let rec_len = payload
            .len()
            .checked_add(8)
            .ok_or(RtspTranscriptError::Limit)?;
        if rec_len > usize::from(u16::MAX) {
            return Err(RtspTranscriptError::Limit);
        }
        total = total
            .checked_add(rec_len)
            .ok_or(RtspTranscriptError::Limit)?;
    }
    if total > MAX_TRANSCRIPT_BYTES {
        return Err(RtspTranscriptError::Limit);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(HEADER);
    out.extend_from_slice(&[0u8; 16]);
    for (offset_ms, is_rtp, payload) in packets {
        let rec_len = u16::try_from(payload.len() + 8).map_err(|_| RtspTranscriptError::Limit)?;
        let plen = if *is_rtp {
            u16::try_from(payload.len()).map_err(|_| RtspTranscriptError::Limit)?
        } else {
            // rtpdump convention (rtpdump/framing.rs): plen == 0 marks an RTCP record.
            0u16
        };
        out.extend_from_slice(&rec_len.to_be_bytes());
        out.extend_from_slice(&plen.to_be_bytes());
        out.extend_from_slice(&offset_ms.to_be_bytes());
        out.extend_from_slice(payload);
    }
    Ok(out)
}

fn transition(
    state: &mut RtspTranscriptState,
    trace: &mut Vec<RtspTranscriptState>,
    next: RtspTranscriptState,
) {
    if *state != next {
        *state = next;
        trace.push(next);
    }
}

/// Stable lowercase label for an [`RtcpMode`] (`"compound"` or `"reduced_size"`).
#[must_use]
pub const fn rtcp_mode_str(mode: RtcpMode) -> &'static str {
    match mode {
        RtcpMode::Compound => "compound",
        RtcpMode::ReducedSize => "reduced_size",
    }
}

fn check_session_id(
    expected: Option<&str>,
    actual: Option<&str>,
) -> Result<(), RtspTranscriptError> {
    if let (Some(exp), Some(got)) = (expected, actual)
        && exp != got
    {
        return Err(RtspTranscriptError::Protocol("session_id_mismatch"));
    }
    Ok(())
}

/// Parse, validate, publish, and evaluate continuity for an already-read `#!fss-rtsp-transcript v1`
/// recording.
///
/// Any authentication challenge (`401`/`407`), container error, wire error, SDP error, or protocol
/// violation fails closed BEFORE touching `deployment`, leaving zero staged objects or ledger
/// mutations.
pub fn import_rtsp_transcript_snapshot(
    request: &FileIngestRequest,
    input: &[u8],
    cx: &ReplayCx,
    deployment: &mut ReferenceDeployment,
) -> Result<RtspTranscriptReceipt, RtspTranscriptError> {
    cx.checkpoint("rtsp_transcript:start")
        .map_err(|_| RtspTranscriptError::Cancelled {
            stage: "rtsp_transcript:start",
        })?;

    let receive_time = request
        .receive_time
        .ok_or(RtspTranscriptError::MissingReceiveTime)?;
    if request.capture_hint.is_some() {
        return Err(RtspTranscriptError::CaptureHintUnsupported);
    }
    if input.len() as u64 > request.limits.max_file_bytes {
        return Err(RtspTranscriptError::Limit);
    }

    let transcript_sha256 = ContentDigest::try_sha256(input)?;
    let records = parse_bounded_records(input)?;

    let mut c2s_parser = RtspParser::new();
    let mut s2c_parser = RtspParser::new();
    let mut state = RtspTranscriptState::Init;
    let mut state_trace = vec![RtspTranscriptState::Init];
    let mut pending_request: Option<(u32, RtspMethod)> = None;
    let mut session_id: Option<String> = None;
    let mut session_timeout_seconds: Option<u64> = None;
    let mut sdp_summary: Option<RtspSdpSummary> = None;
    let mut interleaved: Option<(u8, u8)> = None;
    let mut setup_ssrc: Option<u32> = None;
    let mut keepalive_requests = 0usize;
    let mut keepalive_acked = 0usize;

    let mut extracted_packets: Vec<(u32, bool, Vec<u8>)> = Vec::new();
    let mut rtp_packet_count = 0usize;
    let mut rtcp_packet_count = 0usize;
    let mut sr_count = 0usize;
    let mut sr_clock_bound = false;
    let mut rtcp_findings: Vec<RtspRtcpFinding> = Vec::new();

    for rec in &records {
        cx.checkpoint("rtsp_transcript:step")
            .map_err(|_| RtspTranscriptError::Cancelled {
                stage: "rtsp_transcript:step",
            })?;
        match rec.direction {
            TranscriptDirection::ClientToServer => {
                let events = c2s_parser.feed(rec.bytes)?;
                for event in events {
                    let RtspEvent::Request(req) = event else {
                        return Err(RtspTranscriptError::Protocol("unexpected_c2s_event"));
                    };
                    if pending_request.is_some() {
                        return Err(RtspTranscriptError::Protocol("overlapping_pending_request"));
                    }
                    let cseq = req
                        .headers
                        .cseq()
                        .ok_or(RtspTranscriptError::Protocol("missing_request_cseq"))??;
                    check_session_id(session_id.as_deref(), req.headers.session_id())?;
                    match req.method {
                        RtspMethod::Options => {
                            if !matches!(
                                state,
                                RtspTranscriptState::Init
                                    | RtspTranscriptState::OptionsDone
                                    | RtspTranscriptState::Described
                                    | RtspTranscriptState::SetUp
                                    | RtspTranscriptState::Playing
                            ) {
                                return Err(RtspTranscriptError::Protocol("options_invalid_state"));
                            }
                        }
                        RtspMethod::Describe => {
                            if !matches!(
                                state,
                                RtspTranscriptState::Init | RtspTranscriptState::OptionsDone
                            ) {
                                return Err(RtspTranscriptError::Protocol(
                                    "describe_invalid_state",
                                ));
                            }
                        }
                        RtspMethod::Setup => {
                            if state != RtspTranscriptState::Described {
                                return Err(RtspTranscriptError::Protocol("setup_invalid_state"));
                            }
                        }
                        RtspMethod::Play => {
                            if state != RtspTranscriptState::SetUp {
                                return Err(RtspTranscriptError::Protocol("play_invalid_state"));
                            }
                        }
                        RtspMethod::GetParameter => {
                            if !matches!(
                                state,
                                RtspTranscriptState::SetUp | RtspTranscriptState::Playing
                            ) {
                                return Err(RtspTranscriptError::Protocol(
                                    "keepalive_invalid_state",
                                ));
                            }
                            keepalive_requests += 1;
                        }
                        RtspMethod::Teardown => {
                            if !matches!(
                                state,
                                RtspTranscriptState::SetUp | RtspTranscriptState::Playing
                            ) {
                                return Err(RtspTranscriptError::Protocol(
                                    "teardown_invalid_state",
                                ));
                            }
                            transition(
                                &mut state,
                                &mut state_trace,
                                RtspTranscriptState::TearingDown,
                            );
                        }
                        RtspMethod::Pause => {
                            return Err(RtspTranscriptError::Protocol("pause_not_supported"));
                        }
                    }
                    pending_request = Some((cseq, req.method));
                }
            }
            TranscriptDirection::ServerToClient => {
                let events = match s2c_parser.feed(rec.bytes) {
                    Ok(events) => events,
                    Err(err) => {
                        transition(&mut state, &mut state_trace, RtspTranscriptState::Failed);
                        return Err(RtspTranscriptError::Wire(err));
                    }
                };
                for event in events {
                    match event {
                        RtspEvent::AuthRequired { scheme, response } => {
                            transition(
                                &mut state,
                                &mut state_trace,
                                RtspTranscriptState::AuthRequired,
                            );
                            return Err(RtspTranscriptError::AuthRequired {
                                scheme: Some(scheme),
                                status_code: response.status_code,
                            });
                        }
                        RtspEvent::Response(resp) => {
                            if matches!(resp.status_code, 401 | 407) {
                                transition(
                                    &mut state,
                                    &mut state_trace,
                                    RtspTranscriptState::AuthRequired,
                                );
                                return Err(RtspTranscriptError::AuthRequired {
                                    scheme: resp.auth_challenge,
                                    status_code: resp.status_code,
                                });
                            }
                            let cseq = resp
                                .headers
                                .cseq()
                                .ok_or(RtspTranscriptError::Protocol("missing_response_cseq"))??;
                            let (expected_cseq, method) = pending_request
                                .take()
                                .ok_or(RtspTranscriptError::Protocol("unsolicited_response"))?;
                            if cseq != expected_cseq {
                                return Err(RtspTranscriptError::Protocol("cseq_mismatch"));
                            }
                            if !(200..300).contains(&resp.status_code) {
                                return Err(RtspTranscriptError::RejectedStatus(resp.status_code));
                            }
                            match method {
                                RtspMethod::Options => {
                                    if state == RtspTranscriptState::Init {
                                        transition(
                                            &mut state,
                                            &mut state_trace,
                                            RtspTranscriptState::OptionsDone,
                                        );
                                    }
                                }
                                RtspMethod::Describe => {
                                    let sdp = parse_sdp_bytes(&resp.body)?;
                                    let video = sdp.video_media.as_ref().ok_or(
                                        RtspTranscriptError::Protocol("sdp_missing_video_media"),
                                    )?;
                                    let codec = video.encoding_name.as_deref().ok_or(
                                        RtspTranscriptError::Protocol("sdp_missing_encoding"),
                                    )?;
                                    if !codec.eq_ignore_ascii_case("H264") {
                                        return Err(RtspTranscriptError::Protocol(
                                            "unsupported_sdp_codec",
                                        ));
                                    }
                                    if !(96..=127).contains(&video.payload_type) {
                                        return Err(RtspTranscriptError::Protocol(
                                            "invalid_sdp_payload_type",
                                        ));
                                    }
                                    let clock_rate_hz = video
                                        .clock_rate
                                        .filter(|&r| r > 0 && r <= 1_000_000_000)
                                        .ok_or(RtspTranscriptError::Protocol(
                                            "invalid_sdp_clock_rate",
                                        ))?;
                                    let packetization_mode = video.packetization_mode.unwrap_or(0);
                                    if packetization_mode > 1 {
                                        return Err(RtspTranscriptError::Protocol(
                                            "unsupported_h264_packetization_mode",
                                        ));
                                    }
                                    let rtcp_mode = if video.rtcp_reduced_size {
                                        RtcpMode::ReducedSize
                                    } else {
                                        RtcpMode::Compound
                                    };
                                    sdp_summary = Some(RtspSdpSummary {
                                        codec: codec.to_ascii_uppercase(),
                                        payload_type: video.payload_type,
                                        clock_rate_hz,
                                        packetization_mode,
                                        rtcp_mode,
                                        has_sps: video.sps.is_some(),
                                        has_pps: video.pps.is_some(),
                                        control: video.control.clone(),
                                    });
                                    transition(
                                        &mut state,
                                        &mut state_trace,
                                        RtspTranscriptState::Described,
                                    );
                                }
                                RtspMethod::Setup => {
                                    let sid =
                                        resp.headers.session_id().filter(|s| !s.is_empty()).ok_or(
                                            RtspTranscriptError::Protocol(
                                                "setup_missing_session_id",
                                            ),
                                        )?;
                                    session_id = Some(sid.to_owned());
                                    session_timeout_seconds = resp.headers.session_timeout();
                                    let raw_transport = resp.headers.get("Transport").ok_or(
                                        RtspTranscriptError::Protocol("setup_missing_transport"),
                                    )?;
                                    let parsed = RtspTransport::parse(raw_transport)?;
                                    if !parsed.profile.eq_ignore_ascii_case("RTP/AVP/TCP") {
                                        return Err(RtspTranscriptError::Protocol(
                                            "setup_transport_not_interleaved_tcp",
                                        ));
                                    }
                                    let channels =
                                        parsed.interleaved.ok_or(RtspTranscriptError::Protocol(
                                            "setup_missing_interleaved_channels",
                                        ))?;
                                    interleaved = Some(channels);
                                    setup_ssrc = parse_transport_ssrc(raw_transport)?;
                                    transition(
                                        &mut state,
                                        &mut state_trace,
                                        RtspTranscriptState::SetUp,
                                    );
                                }
                                RtspMethod::Play => {
                                    check_session_id(
                                        session_id.as_deref(),
                                        resp.headers.session_id(),
                                    )?;
                                    transition(
                                        &mut state,
                                        &mut state_trace,
                                        RtspTranscriptState::Playing,
                                    );
                                }
                                RtspMethod::GetParameter => {
                                    check_session_id(
                                        session_id.as_deref(),
                                        resp.headers.session_id(),
                                    )?;
                                    keepalive_acked += 1;
                                }
                                RtspMethod::Teardown => {
                                    check_session_id(
                                        session_id.as_deref(),
                                        resp.headers.session_id(),
                                    )?;
                                    transition(
                                        &mut state,
                                        &mut state_trace,
                                        RtspTranscriptState::Closed,
                                    );
                                }
                                RtspMethod::Pause => {
                                    return Err(RtspTranscriptError::Protocol(
                                        "pause_not_supported",
                                    ));
                                }
                            }
                        }
                        RtspEvent::Interleaved { channel, span } => {
                            if state != RtspTranscriptState::Playing {
                                return Err(RtspTranscriptError::Protocol(
                                    "interleaved_outside_playing",
                                ));
                            }
                            let (rtp_ch, rtcp_ch) = interleaved
                                .ok_or(RtspTranscriptError::Protocol("interleaved_before_setup"))?;
                            if channel == rtp_ch {
                                rtp_packet_count += 1;
                                extracted_packets.push((rec.offset_ms, true, span));
                            } else if channel == rtcp_ch {
                                rtcp_packet_count += 1;
                                let sdp = sdp_summary
                                    .as_ref()
                                    .ok_or(RtspTranscriptError::Protocol("rtcp_before_describe"))?;
                                let expected_ssrc =
                                    request.rtp_binding.map(|b| b.key.ssrc).or(setup_ssrc);
                                match RtcpCompound::parse(
                                    &span,
                                    PacketLimits::default(),
                                    sdp.rtcp_mode,
                                ) {
                                    Ok(compound) => {
                                        for pkt in compound.packets() {
                                            if let Some(sr) = pkt.sender_report() {
                                                let key = StreamKey {
                                                    ingress: 1,
                                                    generation: 1,
                                                    ssrc: expected_ssrc.unwrap_or(sr.ssrc),
                                                };
                                                let arrival_ns = u64::from(rec.offset_ms)
                                                    .saturating_mul(1_000_000)
                                                    .saturating_add(1_000_000);
                                                match SenderReportClock::new(
                                                    key,
                                                    sdp.clock_rate_hz,
                                                    sr,
                                                    arrival_ns,
                                                    10_000_000,
                                                    sdp.clock_rate_hz.saturating_mul(10),
                                                ) {
                                                    Ok(_) => {
                                                        sr_count += 1;
                                                        sr_clock_bound = true;
                                                    }
                                                    Err(err) => {
                                                        rtcp_findings.push(RtspRtcpFinding {
                                                            kind: format!("{err:?}"),
                                                            byte_span: rec.span.clone(),
                                                            offset_ms: rec.offset_ms,
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        rtcp_findings.push(RtspRtcpFinding {
                                            kind: format!("{err:?}"),
                                            byte_span: rec.span.clone(),
                                            offset_ms: rec.offset_ms,
                                        });
                                    }
                                }
                                extracted_packets.push((rec.offset_ms, false, span));
                            } else {
                                rtcp_findings.push(RtspRtcpFinding {
                                    kind: format!("UnexpectedChannel({channel})"),
                                    byte_span: rec.span.clone(),
                                    offset_ms: rec.offset_ms,
                                });
                            }
                        }
                        RtspEvent::Request(_) => {
                            return Err(RtspTranscriptError::Protocol(
                                "server_initiated_request_unsupported",
                            ));
                        }
                    }
                }
            }
        }
    }

    if c2s_parser.buffered_bytes() != 0 || s2c_parser.buffered_bytes() != 0 {
        return Err(RtspTranscriptError::Protocol("truncated_rtsp_wire_stream"));
    }
    if pending_request.is_some() {
        return Err(RtspTranscriptError::Protocol("unanswered_request_at_eof"));
    }
    let sdp = sdp_summary.ok_or(RtspTranscriptError::Protocol("missing_describe_sdp"))?;
    let (rtp_channel, rtcp_channel) =
        interleaved.ok_or(RtspTranscriptError::Protocol("missing_setup_transport"))?;
    if rtp_packet_count == 0 {
        return Err(RtspTranscriptError::Protocol("no_interleaved_rtp_packets"));
    }

    let h264_mode = if sdp.packetization_mode == 0 {
        H264Mode::SingleNal
    } else {
        H264Mode::NonInterleaved
    };
    let (ssrc, mut config) = if let Some(binding) = request.rtp_binding {
        if binding.payload_type != sdp.payload_type || binding.mode != h264_mode {
            return Err(RtspTranscriptError::Protocol("rtp_binding_sdp_mismatch"));
        }
        if let Some(negotiated) = setup_ssrc
            && binding.key.ssrc != negotiated
        {
            return Err(RtspTranscriptError::Protocol("rtp_binding_ssrc_mismatch"));
        }
        (binding.key.ssrc, binding)
    } else {
        let negotiated =
            setup_ssrc.ok_or(RtspTranscriptError::Protocol("setup_missing_ssrc_binding"))?;
        let binding = RtpReplayConfig::owner_binding(
            &request.stream_id,
            1,
            negotiated,
            sdp.payload_type,
            h264_mode,
        )
        .map_err(RtspTranscriptError::ReplayConfig)?;
        (negotiated, binding)
    };
    config.rtcp = sdp.rtcp_mode;
    config
        .validate()
        .map_err(RtspTranscriptError::ReplayConfig)?;

    let rtpdump_bytes = build_rtpdump_bytes(&extracted_packets)?;
    let rtp_scope = RtpImportScope {
        sensor: request.sensor_id.clone(),
        stream: request.stream_id.clone(),
        receive_time,
    };
    let mut rtp_limits = RtpImportLimits::default();
    if let Ok(chunk_bytes) = usize::try_from(request.limits.chunk_bytes)
        && (1..=16 * 1024 * 1024).contains(&chunk_bytes)
    {
        rtp_limits.chunk_bytes = chunk_bytes;
    }

    let plan = prepare_rtp_import(&rtpdump_bytes, rtp_scope, config, rtp_limits, cx)?;
    let rtp_receipt = publish_rtp_import(plan, cx, deployment)?;
    let verified = load_rtp_import(&rtp_receipt, cx, deployment)?;

    let sensor_tail = request
        .sensor_id
        .as_str()
        .strip_prefix("sensor:")
        .unwrap_or(request.sensor_id.as_str());
    let continuity_scope = RtpContinuityScope {
        source_id: SourceId::parse(format!("src:{sensor_tail}"))?,
        device_id: DeviceId::parse(format!("device:{sensor_tail}"))?,
        failure_domain: format!("domain:{sensor_tail}"),
        recording_origin: TimestampNs(0),
        basis: deployment.current_anchor().clone(),
        negative_predicate: "no_unknown_person_present".to_owned(),
    };
    let continuity_policy = RtpContinuityPolicy {
        clock_rate: sdp.clock_rate_hz,
        ..RtpContinuityPolicy::default()
    };
    let continuity = drive_rtp_continuity(
        &rtp_receipt,
        &verified,
        &continuity_scope,
        continuity_policy,
        cx,
    )?;

    let mut verified_windows = 0usize;
    let mut degraded_windows = 0usize;
    let mut latest_witness_digest: Option<ContentDigest> = None;
    for window in continuity.windows() {
        match &window.outcome {
            RtpWindowOutcome::Verified { witness } => {
                verified_windows += 1;
                latest_witness_digest = Some(witness.witness_digest());
            }
            RtpWindowOutcome::Degraded { .. } => {
                degraded_windows += 1;
            }
            RtpWindowOutcome::CleanNotVerified { .. } | RtpWindowOutcome::TooShort => {}
        }
    }
    let unverified_generations = continuity
        .generations()
        .iter()
        .filter(|g| g.first_picture.is_none())
        .count();
    let first_frame_verified = continuity
        .generations()
        .first()
        .is_some_and(|g| g.first_picture.is_some());
    let continuity_verdict =
        if verified_windows > 0 && degraded_windows == 0 && unverified_generations == 0 {
            "verified"
        } else if degraded_windows > 0 || unverified_generations > 0 {
            "degraded"
        } else {
            "unverified"
        };

    let keepalive_obligation = if session_timeout_seconds.is_some() {
        "not_applicable_recorded_transcript"
    } else {
        "none"
    };
    let session = RtspSessionSummary {
        state_trace,
        terminal_state: state,
        session_timeout_seconds,
        keepalive_obligation,
        keepalive_requests,
        keepalive_acked,
        rtcp_mode: sdp.rtcp_mode,
        sdp,
        rtp_channel,
        rtcp_channel,
        ssrc,
        rtcp_packet_count,
        sr_count,
        sr_present: sr_count > 0,
        sr_clock_bound,
        rtcp_findings,
        rtp_packet_count,
    };

    Ok(RtspTranscriptReceipt {
        transcript_sha256,
        transcript_bytes: input.len(),
        rtp_receipt,
        session,
        continuity,
        continuity_verdict,
        continuity_witness_digest: latest_witness_digest,
        verified_windows,
        degraded_windows,
        first_frame_verified,
        absence_certifiable: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::file_adapter::{FileFormatHint, FileImport, FileIngestAdapter};
    use crate::media_fixture::h264::{H264FixtureParams, generate_h264_annexb};
    use crate::media_fixture::rtsp::{
        RtspTranscriptParams, TranscriptRecord, build_compound_rtcp_sr, build_rtcp_sender_report,
        encode_base64, encode_interleaved_frame, generate_transcript_auth_required,
        generate_transcript_bad_content_length, generate_transcript_clean,
        generate_transcript_get_parameter_keepalive, generate_transcript_interleave_split,
        generate_transcript_rtcp_rsize, generate_transcript_session_timeout,
        generate_transcript_sr_absent, serialize_transcript,
    };
    use fss_core::region::{ContextAuthority, RootAuthoritySpec};
    use fss_core::{BudgetVector, OperationId, SensorId, StreamId};
    use std::path::PathBuf;

    fn test_cx(root: PathBuf) -> Result<ReplayCx, Box<dyn std::error::Error>> {
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:rtsp-transcript-unit".to_owned(),
            operation_id: OperationId::parse("operation:rtsp-transcript-unit")?,
            principal: "principal:test".to_owned(),
            capabilities: vec!["ADP-REPLAY-001".to_owned()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::default(),
            privacy_scope: "privacy:test".to_owned(),
            retention_scope: "retention:test".to_owned(),
            anchor_universe: ContentDigest::sha256(b"site:rtsp-unit"),
            generation: 1,
        })?;
        Ok(ReplayCx::from_context_authority(&authority, root)?)
    }

    fn temp_dir(label: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!(
            "fss-rtsp-transcript-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base)?;
        Ok(base)
    }

    #[test]
    fn clean_and_variant_transcripts_route_through_file_adapter()
    -> Result<(), Box<dyn std::error::Error>> {
        let annexb = generate_h264_annexb(&H264FixtureParams::default())?;
        let params = RtspTranscriptParams::default();
        let clean = generate_transcript_clean(&annexb, &params)?;
        let split = generate_transcript_interleave_split(&annexb, &params)?;
        let timeout = generate_transcript_session_timeout(&annexb, &params)?;
        let rsize = generate_transcript_rtcp_rsize(&annexb, &params)?;
        let sr_absent = generate_transcript_sr_absent(&annexb, &params)?;
        let keepalive = generate_transcript_get_parameter_keepalive(&annexb, &params)?;

        for (label, bytes, expected_timeout, expected_mode, expected_sr, expected_ka) in [
            (
                "clean",
                &clean.bytes,
                Some(60u64),
                RtcpMode::Compound,
                true,
                0usize,
            ),
            ("split", &split.bytes, Some(60), RtcpMode::Compound, true, 0),
            (
                "timeout",
                &timeout.bytes,
                Some(30),
                RtcpMode::Compound,
                true,
                0,
            ),
            (
                "rsize",
                &rsize.bytes,
                Some(60),
                RtcpMode::ReducedSize,
                true,
                0,
            ),
            (
                "sr_absent",
                &sr_absent.bytes,
                Some(60),
                RtcpMode::Compound,
                false,
                0,
            ),
            (
                "keepalive",
                &keepalive.bytes,
                Some(60),
                RtcpMode::Compound,
                true,
                1,
            ),
        ] {
            let dir = temp_dir(label)?;
            let file = dir.join(format!("{label}.transcript"));
            std::fs::write(&file, bytes)?;
            let dep_root = dir.join("dep");
            let cx = test_cx(dep_root.clone())?;
            let mut dep = ReferenceDeployment::open(&dep_root, "site:rtsp-unit", &cx)?;
            let req = FileIngestRequest::new(
                file,
                SensorId::parse("sensor:rtsp-unit")?,
                StreamId::parse("stream:rtsp-unit")?,
            )
            .with_receive_time(TimestampNs(2_000_000_000))
            .with_format_hint(FileFormatHint::RtspTranscript);
            let FileImport::RtspTranscript(receipt) =
                FileIngestAdapter::ingest_file(req, &cx, &mut dep)?
            else {
                return Err(format!("{label}: expected FileImport::RtspTranscript").into());
            };
            assert_eq!(receipt.session.terminal_state, RtspTranscriptState::Closed);
            assert_eq!(receipt.session.session_timeout_seconds, expected_timeout);
            assert_eq!(receipt.session.rtcp_mode, expected_mode);
            assert_eq!(receipt.session.sr_present, expected_sr);
            assert_eq!(receipt.session.keepalive_acked, expected_ka);
            assert!(receipt.session.rtcp_findings.is_empty(), "{label}");
            assert_eq!(receipt.rtp_receipt.report().access_units().len(), 5);
            assert!(!receipt.absence_certifiable);
            let _ = std::fs::remove_dir_all(&dir);
        }
        Ok(())
    }

    #[test]
    fn auth_required_and_bad_content_length_refuse_and_stage_nothing()
    -> Result<(), Box<dyn std::error::Error>> {
        let annexb = generate_h264_annexb(&H264FixtureParams::default())?;
        let params = RtspTranscriptParams::default();
        let auth = generate_transcript_auth_required(&params)?;
        let bad_cl = generate_transcript_bad_content_length(&annexb, &params)?;

        for (label, bytes, expected_id) in [
            ("auth", &auth.bytes, ERR_RTSP_TRANSCRIPT_AUTH_OUT_OF_SCOPE),
            ("bad_cl", &bad_cl.bytes, ERR_RTSP_TRANSCRIPT_PROTOCOL),
        ] {
            let dir = temp_dir(label)?;
            let file = dir.join(format!("{label}.transcript"));
            std::fs::write(&file, bytes)?;
            let dep_root = dir.join("dep");
            let cx = test_cx(dep_root.clone())?;
            let mut dep = ReferenceDeployment::open(&dep_root, "site:rtsp-unit", &cx)?;
            let req = FileIngestRequest::new(
                file,
                SensorId::parse("sensor:rtsp-unit")?,
                StreamId::parse("stream:rtsp-unit")?,
            )
            .with_receive_time(TimestampNs(2_000_000_000));
            let err = FileIngestAdapter::ingest_file(req, &cx, &mut dep).unwrap_err();
            assert_eq!(err.stable_id(), Some(expected_id), "{label}: {err}");
            assert_eq!(
                dep.ledger().batches().len(),
                0,
                "{label}: ledger must be empty"
            );
            assert_eq!(
                dep.publisher().spool().object_count(),
                0,
                "{label}: spool must be empty"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
        Ok(())
    }

    #[test]
    fn compound_mode_flags_bare_reduced_size_sr_as_typed_finding()
    -> Result<(), Box<dyn std::error::Error>> {
        let annexb = generate_h264_annexb(&H264FixtureParams::default())?;
        let params = RtspTranscriptParams::default();
        let clean = generate_transcript_clean(&annexb, &params)?;
        // Replace the first compound SR on channel 1 with a bare 28-byte reduced-size SR while
        // keeping SDP in Compound mode (no a=rtcp-rsize).
        let bare_sr = build_rtcp_sender_report(params.ssrc, 3_900_000_000, 0, 90_000, 0, 0);
        let mut replaced = false;
        let records: Vec<TranscriptRecord> = clean
            .records
            .into_iter()
            .map(|mut r| {
                if !replaced
                    && r.direction == TranscriptDirection::ServerToClient
                    && r.bytes.starts_with(b"$\x01")
                {
                    replaced = true;
                    r.bytes = encode_interleaved_frame(1, &bare_sr);
                }
                r
            })
            .collect();
        let mutated = serialize_transcript(&records);
        let dir = temp_dir("rtcp_finding")?;
        let file = dir.join("bad_rtcp.transcript");
        std::fs::write(&file, &mutated)?;
        let dep_root = dir.join("dep");
        let cx = test_cx(dep_root.clone())?;
        let mut dep = ReferenceDeployment::open(&dep_root, "site:rtsp-unit", &cx)?;
        let req = FileIngestRequest::new(
            file,
            SensorId::parse("sensor:rtsp-unit")?,
            StreamId::parse("stream:rtsp-unit")?,
        )
        .with_receive_time(TimestampNs(2_000_000_000));
        let FileImport::RtspTranscript(receipt) =
            FileIngestAdapter::ingest_file(req, &cx, &mut dep)?
        else {
            return Err("expected FileImport::RtspTranscript".into());
        };
        assert_eq!(receipt.session.rtcp_mode, RtcpMode::Compound);
        assert_eq!(receipt.session.rtcp_findings.len(), 1);
        assert!(receipt.session.rtcp_findings[0].byte_span.start > 0);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    fn scan_annexb_nals(bytes: &[u8]) -> Vec<&[u8]> {
        let mut starts = Vec::new();
        let mut at = 0usize;
        while at + 3 <= bytes.len() {
            let prefix = if bytes.get(at..at + 4) == Some(&[0, 0, 0, 1]) {
                4
            } else if bytes[at..at + 3] == [0, 0, 1] {
                3
            } else {
                0
            };
            if prefix > 0 {
                starts.push((at, at + prefix));
                at += prefix;
            } else {
                at += 1;
            }
        }
        starts
            .iter()
            .enumerate()
            .map(|(i, &(_, start))| {
                let mut end = starts.get(i + 1).map_or(bytes.len(), |s| s.0);
                while end > start && bytes[end - 1] == 0 {
                    end -= 1;
                }
                &bytes[start..end]
            })
            .collect()
    }

    fn build_decodable_baseline_transcript(drop_seq_index: Option<usize>) -> Vec<u8> {
        let baseline: &[u8] = include_bytes!("../../../fss-packet/tests/fixtures/avc/baseline.264");
        let nals = scan_annexb_nals(baseline);
        let sps = nals
            .iter()
            .find(|n| (n[0] & 0x1f) == 7)
            .copied()
            .unwrap_or(&[]);
        let pps = nals
            .iter()
            .find(|n| (n[0] & 0x1f) == 8)
            .copied()
            .unwrap_or(&[]);
        let sdp = format!(
            "v=0\r\n\
             o=- 0 0 IN IP4 fixture.invalid\r\n\
             s=FSS Decodable Baseline RTSP\r\n\
             c=IN IP4 fixture.invalid\r\n\
             t=0 0\r\n\
             m=video 0 RTP/AVP 96\r\n\
             a=rtpmap:96 H264/90000\r\n\
             a=fmtp:96 packetization-mode=1;sprop-parameter-sets={},{}\r\n\
             a=control:trackID=1\r\n",
            encode_base64(sps),
            encode_base64(pps)
        );
        let ssrc = 0x1122_3344_u32;
        let uri = "rtsp://fixture.invalid/baseline";
        let sid = "87654321";
        let mut records = vec![
            TranscriptRecord {
                direction: TranscriptDirection::ClientToServer,
                offset_ms: 0,
                bytes: format!("OPTIONS {uri} RTSP/1.0\r\nCSeq: 1\r\n\r\n").into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ServerToClient,
                offset_ms: 0,
                bytes: b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n".to_vec(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ClientToServer,
                offset_ms: 0,
                bytes: format!("DESCRIBE {uri} RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\n\r\n").into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ServerToClient,
                offset_ms: 0,
                bytes: format!(
                    "RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
                    sdp.len()
                )
                .into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ClientToServer,
                offset_ms: 0,
                bytes: format!(
                    "SETUP {uri}/trackID=1 RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
                )
                .into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ServerToClient,
                offset_ms: 0,
                bytes: format!(
                    "RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: {sid};timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1;ssrc={ssrc:08x}\r\n\r\n"
                )
                .into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ClientToServer,
                offset_ms: 0,
                bytes: format!("PLAY {uri} RTSP/1.0\r\nCSeq: 4\r\nSession: {sid}\r\n\r\n").into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ServerToClient,
                offset_ms: 0,
                bytes: format!("RTSP/1.0 200 OK\r\nCSeq: 4\r\nSession: {sid}\r\n\r\n").into_bytes(),
            },
            TranscriptRecord {
                direction: TranscriptDirection::ServerToClient,
                offset_ms: 0,
                bytes: encode_interleaved_frame(
                    1,
                    &build_compound_rtcp_sr(
                        ssrc,
                        3_900_000_000,
                        0,
                        90_000,
                        0,
                        0,
                        "fss-fixture@fixture.invalid",
                    ),
                ),
            },
        ];
        // Packetize 2 repeats of baseline.264 with a leading sacrificial AUD probation packet.
        let mut seq = 65_534_u16;
        let mut pkt_idx = 0usize;
        let mut picture = 0_u32;
        let push_rtp = |records: &mut Vec<TranscriptRecord>,
                        seq: u16,
                        marker: bool,
                        ts: u32,
                        offset_ms: u32,
                        payload: &[u8]| {
            let mut rtp = Vec::with_capacity(12 + payload.len());
            rtp.push(0x80);
            rtp.push(96 | if marker { 0x80 } else { 0 });
            rtp.extend_from_slice(&seq.to_be_bytes());
            rtp.extend_from_slice(&ts.to_be_bytes());
            rtp.extend_from_slice(&ssrc.to_be_bytes());
            rtp.extend_from_slice(payload);
            records.push(TranscriptRecord {
                direction: TranscriptDirection::ServerToClient,
                offset_ms,
                bytes: encode_interleaved_frame(0, &rtp),
            });
        };
        push_rtp(&mut records, seq, false, 90_000, 0, &[0x09, 0xf0]);
        seq = seq.wrapping_add(1);
        pkt_idx += 1;
        for _ in 0..2 {
            for nal in &nals {
                let vcl = matches!(nal[0] & 0x1f, 1 | 5);
                let ts = 90_000_u32.wrapping_add(picture * 3_600);
                let offset_ms = picture * 40;
                if drop_seq_index != Some(pkt_idx) {
                    push_rtp(&mut records, seq, vcl, ts, offset_ms, nal);
                }
                seq = seq.wrapping_add(1);
                pkt_idx += 1;
                if vcl {
                    picture += 1;
                }
            }
        }
        let end_ms = picture * 40 + 10;
        records.push(TranscriptRecord {
            direction: TranscriptDirection::ClientToServer,
            offset_ms: end_ms,
            bytes: format!("TEARDOWN {uri} RTSP/1.0\r\nCSeq: 5\r\nSession: {sid}\r\n\r\n")
                .into_bytes(),
        });
        records.push(TranscriptRecord {
            direction: TranscriptDirection::ServerToClient,
            offset_ms: end_ms,
            bytes: format!("RTSP/1.0 200 OK\r\nCSeq: 5\r\nSession: {sid}\r\n\r\n").into_bytes(),
        });
        serialize_transcript(&records)
    }

    #[test]
    fn decodable_baseline_transcript_verifies_continuity_and_loss_degrades()
    -> Result<(), Box<dyn std::error::Error>> {
        // Clean decodable baseline transcript reaches verified continuity with witness digest.
        let clean_bytes = build_decodable_baseline_transcript(None);
        let dir_clean = temp_dir("decodable_clean")?;
        let file_clean = dir_clean.join("baseline_clean.transcript");
        std::fs::write(&file_clean, &clean_bytes)?;
        let dep_root = dir_clean.join("dep");
        let cx = test_cx(dep_root.clone())?;
        let mut dep = ReferenceDeployment::open(&dep_root, "site:rtsp-unit", &cx)?;
        let req = FileIngestRequest::new(
            file_clean,
            SensorId::parse("sensor:rtsp-unit")?,
            StreamId::parse("stream:rtsp-unit")?,
        )
        .with_receive_time(TimestampNs(2_000_000_000));
        let FileImport::RtspTranscript(clean_receipt) =
            FileIngestAdapter::ingest_file(req, &cx, &mut dep)?
        else {
            return Err("expected FileImport::RtspTranscript".into());
        };
        assert_eq!(
            clean_receipt.session.terminal_state,
            RtspTranscriptState::Closed
        );
        assert!(clean_receipt.first_frame_verified);
        assert_eq!(clean_receipt.continuity_verdict, "verified");
        assert!(clean_receipt.verified_windows >= 1);
        assert_eq!(clean_receipt.degraded_windows, 0);
        assert!(clean_receipt.continuity_witness_digest.is_some());
        assert!(!clean_receipt.absence_certifiable);
        let _ = std::fs::remove_dir_all(&dir_clean);

        // Dropping a later RTP packet causes continuity degradation with packet_loss.
        let loss_bytes = build_decodable_baseline_transcript(Some(6));
        let dir_loss = temp_dir("decodable_loss")?;
        let file_loss = dir_loss.join("baseline_loss.transcript");
        std::fs::write(&file_loss, &loss_bytes)?;
        let dep_root_loss = dir_loss.join("dep");
        let cx_loss = test_cx(dep_root_loss.clone())?;
        let mut dep_loss = ReferenceDeployment::open(&dep_root_loss, "site:rtsp-unit", &cx_loss)?;
        let req_loss = FileIngestRequest::new(
            file_loss,
            SensorId::parse("sensor:rtsp-unit")?,
            StreamId::parse("stream:rtsp-unit")?,
        )
        .with_receive_time(TimestampNs(2_000_000_000));
        let FileImport::RtspTranscript(loss_receipt) =
            FileIngestAdapter::ingest_file(req_loss, &cx_loss, &mut dep_loss)?
        else {
            return Err("expected FileImport::RtspTranscript".into());
        };
        assert_eq!(loss_receipt.continuity_verdict, "degraded");
        assert!(loss_receipt.degraded_windows >= 1);
        assert!(loss_receipt.rtp_receipt.report().stats().missing >= 1);
        assert!(!loss_receipt.absence_certifiable);
        let _ = std::fs::remove_dir_all(&dir_loss);
        Ok(())
    }

    #[test]
    fn transport_ssrc_rejects_signed_or_non_hex_values() {
        assert!(matches!(
            parse_transport_ssrc("RTP/AVP/TCP;unicast;ssrc=1a2B3c4D"),
            Ok(Some(0x1a2b_3c4d))
        ));
        assert!(parse_transport_ssrc("RTP/AVP/TCP;unicast;ssrc=+1234").is_err());
        assert!(parse_transport_ssrc("RTP/AVP/TCP;unicast;ssrc=-1").is_err());
        assert!(parse_transport_ssrc("RTP/AVP/TCP;unicast;ssrc=0x1234").is_err());
    }
}
