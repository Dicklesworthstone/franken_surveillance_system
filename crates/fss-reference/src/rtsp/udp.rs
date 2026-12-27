#![forbid(unsafe_code)]
//! Bounded pure-Rust RTP-over-UDP + RTCP SR/RR receiver, `FORMAL-010` clock-skew clamp,
//! `FSS-049` deterministic TCP-interleaved fallback, and `asupersync::net::UdpSocket` async
//! session driver (`RC-08`; `INV-005`, `INV-016`, `INV-024`, `FORMAL-010`).
//!
//! Semantic plane: `"authority"`.
//!
//! ## Architectural guarantees
//! - **100% Pure Safe Rust (`forbid(unsafe_code)`), Asupersync-native:** Zero Tokio, zero FFI.
//!   Async UDP sockets checkpoint explicit [`asupersync::Cx`] cancellation before every I/O step.
//! - **Bounded reorder jitter buffer (`<= 128` packets):** Reuses [`fss_packet::H264Receiver`]
//!   and [`fss_packet::H265Receiver`] directly; late, duplicated, reordered, or truncated NALs
//!   never corrupt decoder state or allocate unboundedly.
//! - **Explicit non-absence-certifying gaps (`INV-005`):** Every lost packet hole, truncated
//!   FU-A/FU discard, NAT silence timeout, or transport fallback emits an [`RtpUdpCoverageGap`]
//!   with `knowledge_state = KnowledgeState::NotObservable` and `certifies_absence = false`.
//! - **`FORMAL-010` RTCP SR clock-skew clamp:** Sender Reports whose NTP wall-clock deviates
//!   beyond `max_sr_clock_skew_ns` from the host reference clock (e.g. ±20 s drift/spoofing) are
//!   rejected fail-closed without poisoning host `CaptureInterval` bounds.
//! - **Deterministic `FSS-049` TCP fallback:** Sustained packet loss or NAT silence advances
//!   [`TransportFallbackController`] cleanly from `TransportMode::RtspRtpUdp` to
//!   `TransportMode::RtspInterleavedTcp` on a strictly incremented stream generation.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use asupersync::Cx;
use asupersync::net::UdpSocket;
use fss_core::{
    CaptureInterval, ClockBasis, ContentDigest, KnowledgeState, ResourcePressure, TimestampNs,
};
use fss_packet::{
    H264Limits, H264Mode, H264Output, H264ReceiveError, H264ReceivePoll, H264Receiver, H265Limits,
    H265Output, H265ReceiveError, H265ReceivePoll, H265Receiver, JitterEstimator, NtpTimestamp,
    PacketError, ReceptionReport, ReorderError, ReorderLimits, RtcpCompound, RtcpMode, RtpPacket,
    SenderReport, SenderReportClock, SequenceStats, StreamKey, arrival_ticks,
};

use crate::rtsp::transport_fallback::{
    AttemptGrant, FallbackControllerState, TransportCoverageGapWitness, TransportFailureClass,
    TransportFallbackController, TransportFallbackError, TransportMode,
};

/// Seconds between NTP epoch (1900-01-01) and Unix epoch (1970-01-01).
pub const NTP_UNIX_EPOCH_OFFSET_SECS: i128 = 2_208_988_800;

/// Maximum datagram size read from an RTP/RTCP UDP socket (64 KiB).
pub const MAX_UDP_DATAGRAM_BYTES: usize = 65_535;

/// Default maximum permitted RTCP SR NTP wall-clock skew relative to host time (`2 s`, `FORMAL-010`).
pub const DEFAULT_MAX_SR_CLOCK_SKEW_NS: u64 = 2_000_000_000;

/// Default packet-loss ratio in basis points (`1500 bps` = 15%) triggering `FSS-049` TCP fallback.
pub const DEFAULT_FALLBACK_LOSS_THRESHOLD_BPS: u16 = 1_500;

/// Minimum expected RTP packets before loss-ratio fallback triggers (avoids startup flapping).
pub const DEFAULT_FALLBACK_MIN_EXPECTED_PACKETS: u64 = 10;

/// Default NAT silence timeout (`5 s`) before triggering `FSS-049` TCP fallback.
pub const DEFAULT_NAT_KEEPALIVE_TIMEOUT_NS: u64 = 5_000_000_000;

/// Default RTCP Receiver Report emission cadence (`1 s`).
pub const DEFAULT_RTCP_RR_INTERVAL_NS: u64 = 1_000_000_000;

/// Default conservative host clock uncertainty (`2 ms`).
pub const DEFAULT_HOST_CLOCK_UNCERTAINTY_NS: u64 = 2_000_000;

/// Maximum coverage-gap witnesses retained in one receiver before saturating.
pub const MAX_UDP_COVERAGE_GAPS: usize = 1024;

/// Maximum RTCP SR extrapolation distance in 90 kHz RTP clock ticks (10 seconds).
const DEFAULT_SR_MAX_DISTANCE_TICKS: u32 = 900_000;

/// Negotiated video codec carried over this RTP-over-UDP stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RtpUdpCodec {
    /// RFC 6184 H.264 / AVC over RTP.
    H264 {
        /// Negotiated packetization mode (usually `NonInterleaved`).
        mode: H264Mode,
        /// Independent NAL/fragment resource bounds.
        limits: H264Limits,
    },
    /// RFC 7798 H.265 / HEVC over RTP (`sprop-max-don-diff = 0`).
    H265 {
        /// Negotiated `sprop-max-don-diff` (must be `0` for SRST/no-DON).
        sprop_max_don_diff: u16,
        /// Independent NAL/fragment resource bounds.
        limits: H265Limits,
    },
}

/// Immutable configuration for one bounded [`RtpUdpReceiver`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RtpUdpConfig {
    /// Owner-issued ingress binding, monotone stream generation, and expected SSRC.
    pub stream_key: StreamKey,
    /// Negotiated RTP payload type (`0..=127`).
    pub payload_type: u8,
    /// Negotiated RTP clock rate in Hz (typically `90_000`).
    pub clock_rate_hz: u32,
    /// Negotiated H.264 or H.265 depacketizer mode and limits.
    pub codec: RtpUdpCodec,
    /// Bounded reorder jitter buffer policy (`<= 128` packets, `<= 16 MiB`).
    pub reorder: ReorderLimits,
    /// `FORMAL-010`: maximum allowed absolute skew between RTCP SR NTP time and host UTC.
    pub max_sr_clock_skew_ns: u64,
    /// Packet loss threshold in basis points (`0..=10_000`) triggering `FSS-049` TCP fallback.
    pub fallback_loss_threshold_bps: u16,
    /// Minimum expected sequence count before evaluating loss-ratio fallback.
    pub fallback_min_expected_packets: u64,
    /// Maximum tolerated RTP silence (e.g. NAT pinhole timeout) before TCP fallback.
    pub nat_keepalive_timeout_ns: u64,
    /// Minimum interval between emitted RTCP Receiver Reports (`PT=201`).
    pub rtcp_rr_interval_ns: u64,
    /// Local receiver SSRC stamped on outbound RTCP RR packets.
    pub receiver_ssrc: u32,
    /// Conservative host capture-clock uncertainty in nanoseconds.
    pub host_clock_uncertainty_ns: u64,
}

impl RtpUdpConfig {
    /// Constructs a conservative H.264 90 kHz RTP/UDP configuration.
    #[must_use]
    pub fn h264_default(stream_key: StreamKey, payload_type: u8, receiver_ssrc: u32) -> Self {
        Self {
            stream_key,
            payload_type,
            clock_rate_hz: 90_000,
            codec: RtpUdpCodec::H264 {
                mode: H264Mode::NonInterleaved,
                limits: H264Limits::default(),
            },
            reorder: ReorderLimits::default(),
            max_sr_clock_skew_ns: DEFAULT_MAX_SR_CLOCK_SKEW_NS,
            fallback_loss_threshold_bps: DEFAULT_FALLBACK_LOSS_THRESHOLD_BPS,
            fallback_min_expected_packets: DEFAULT_FALLBACK_MIN_EXPECTED_PACKETS,
            nat_keepalive_timeout_ns: DEFAULT_NAT_KEEPALIVE_TIMEOUT_NS,
            rtcp_rr_interval_ns: DEFAULT_RTCP_RR_INTERVAL_NS,
            receiver_ssrc,
            host_clock_uncertainty_ns: DEFAULT_HOST_CLOCK_UNCERTAINTY_NS,
        }
    }

    /// Constructs a conservative H.265 90 kHz RTP/UDP configuration.
    #[must_use]
    pub fn h265_default(stream_key: StreamKey, payload_type: u8, receiver_ssrc: u32) -> Self {
        Self {
            stream_key,
            payload_type,
            clock_rate_hz: 90_000,
            codec: RtpUdpCodec::H265 {
                sprop_max_don_diff: 0,
                limits: H265Limits::default(),
            },
            reorder: ReorderLimits::default(),
            max_sr_clock_skew_ns: DEFAULT_MAX_SR_CLOCK_SKEW_NS,
            fallback_loss_threshold_bps: DEFAULT_FALLBACK_LOSS_THRESHOLD_BPS,
            fallback_min_expected_packets: DEFAULT_FALLBACK_MIN_EXPECTED_PACKETS,
            nat_keepalive_timeout_ns: DEFAULT_NAT_KEEPALIVE_TIMEOUT_NS,
            rtcp_rr_interval_ns: DEFAULT_RTCP_RR_INTERVAL_NS,
            receiver_ssrc,
            host_clock_uncertainty_ns: DEFAULT_HOST_CLOCK_UNCERTAINTY_NS,
        }
    }
}

/// Specific cause for an explicit non-absence-certifying RTP/UDP coverage gap (`INV-005`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RtpUdpGapReason {
    /// Missing RTP sequence hole retired after reorder deadline or EOF.
    PacketLossHole,
    /// Truncated, corrupt, or interrupted FU-A/FU NAL chain discarded.
    TruncatedNalDiscard,
    /// RTCP Sender Report violated `FORMAL-010` clock-skew clamp (wall clock untrusted).
    ClockSkewRejected,
    /// RTP stream went silent past `nat_keepalive_timeout_ns`.
    NatSilenceTimeout,
    /// Deterministic `FSS-049` fallback transitioned from UDP to RTSP TCP interleaved.
    FallbackToTcp,
}

/// Explicit non-absence-certifying coverage-gap witness emitted by [`RtpUdpReceiver`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RtpUdpCoverageGap {
    /// Owner stream epoch.
    pub stream_key: StreamKey,
    /// First affected extended RTP sequence (inclusive, `0` if pre-baseline).
    pub first_sequence: u64,
    /// Last affected extended RTP sequence (inclusive, `0` if pre-baseline).
    pub last_sequence: u64,
    /// Gap start timestamp on the host reference clock.
    pub started_ns: TimestampNs,
    /// Gap end timestamp on the host reference clock.
    pub ended_ns: TimestampNs,
    /// Always [`KnowledgeState::NotObservable`]: missing packets are NEVER zero detections!
    pub knowledge_state: KnowledgeState,
    /// Always `false`: packet loss or fallback NEVER certifies physical absence!
    pub certifies_absence: bool,
    /// Typed cause of the coverage gap.
    pub reason: RtpUdpGapReason,
}

/// Complete, transport-reconstructed NAL unit emitted by [`RtpUdpReceiver::poll`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RtpUdpNalUnit {
    /// Owner stream epoch and SSRC.
    pub stream_key: StreamKey,
    /// Raw RTP timestamp in negotiated clock units.
    pub rtp_timestamp: u32,
    /// RTP marker bit on the terminating packet.
    pub marker: bool,
    /// Reconstructed raw NAL bytes (without Annex-B start code).
    pub bytes: Vec<u8>,
    /// SHA-256 digest of the reconstructed NAL bytes.
    pub source_digest: ContentDigest,
    /// Conservative capture interval bounded by host clock (or skew-verified RTCP SR).
    pub capture_interval: CaptureInterval,
    /// Provenance of the timestamp mapping (`HostMonotonic` if SR absent or skew-rejected).
    pub clock_basis: ClockBasis,
}

/// Result of processing one inbound RTCP datagram (`PT=200` SR / `PT=203` BYE).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RtcpSrOutcome {
    /// Sender Report passed `FORMAL-010` clock-skew clamp and updated [`SenderReportClock`].
    Accepted {
        /// Parsed RFC 3550 Sender Report.
        report: SenderReport,
        /// Signed skew `sr_unix_ns - host_unix_ns` within `[-max_sr_clock_skew_ns..=+max_sr_clock_skew_ns]`.
        observed_skew_ns: i128,
        /// Active conservative clock basis.
        clock_basis: ClockBasis,
    },
    /// Sender Report violated `FORMAL-010` skew clamp (e.g., ±20 s camera clock drift/spoof);
    /// rejected without poisoning host `CaptureInterval` bounds.
    ClockSkewRejected {
        /// Parsed RFC 3550 Sender Report.
        report: SenderReport,
        /// Signed skew `sr_unix_ns - host_unix_ns` that exceeded `max_allowed_skew_ns`.
        observed_skew_ns: i128,
        /// Configured ceiling in nanoseconds.
        max_allowed_skew_ns: u64,
        /// Always `true`: receiver stays clamped to host monotonic/UTC bounds.
        clamped_to_host_clock: bool,
    },
    /// Validated RFC 3550 BYE naming the active stream SSRC.
    Goodbye {
        /// SSRC named in the validated BYE packet.
        ssrc: u32,
    },
    /// Valid RTCP compound containing no SR/BYE for our SSRC.
    NoSenderReport,
}

/// Reason why the UDP transport elected `FSS-049` fallback to interleaved TCP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RtpUdpFallbackReason {
    /// Sustained packet loss met or exceeded `fallback_loss_threshold_bps`.
    SustainedPacketLoss,
    /// No RTP packets arrived within `nat_keepalive_timeout_ns` (NAT pinhole / firewall drop).
    NatSilenceTimeout,
    /// Confirmed source restart / discontinuity requiring a fresh stream generation.
    SourceRestartRequired,
}

/// Deterministic decision returned by [`RtpUdpReceiver::evaluate_fallback`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RtpUdpFallbackDecision {
    /// Current RTP-over-UDP health remains within policy thresholds.
    StayOnUdp {
        /// Measured loss ratio in basis points (`0..=10_000`).
        loss_bps: u16,
        /// Expected packets since baseline.
        expected_packets: u64,
        /// Elapsed nanoseconds since last RTP datagram (or `0` before first packet).
        silence_ns: u64,
    },
    /// Policy requires deterministic `FSS-049` fallback to `TransportMode::RtspInterleavedTcp`.
    FallbackToInterleavedTcp {
        /// Exact cause triggering TCP fallback.
        reason: RtpUdpFallbackReason,
        /// Canonical `FSS-049` failure class for [`TransportFallbackController`].
        failure_class: TransportFailureClass,
        /// Measured loss ratio in basis points (`0..=10_000`).
        loss_bps: u16,
        /// Elapsed nanoseconds since last RTP datagram.
        silence_ns: u64,
    },
}

/// One bounded poll output emitted by [`RtpUdpReceiver::poll`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RtpUdpPoll {
    /// One or more complete NAL units decoded from an ordered RTP packet.
    Nals {
        /// Extended RTP sequence number of the releasing packet.
        sequence: u64,
        /// Complete NAL units emitted by this packet.
        nals: Vec<RtpUdpNalUnit>,
    },
    /// An ordered packet was buffered as a partial fragment (or ignored duplicate); keep polling.
    FragmentPending {
        /// Extended RTP sequence number.
        sequence: u64,
    },
    /// Explicit coverage gap (`PacketLossHole` or `TruncatedNalDiscard`, `certifies_absence = false`).
    Gap(RtpUdpCoverageGap),
    /// No ready output; caller should wake at `wake_at_ns` or on next socket readiness.
    Pending {
        /// Earliest reorder/depacketizer timer wake in monotonic nanoseconds.
        wake_at_ns: Option<u64>,
    },
    /// Receiver cleanly drained and closed.
    Ended,
}

/// Typed fail-closed error emitted by [`RtpUdpReceiver`] and [`RtpUdpAsyncSession`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RtpUdpError {
    /// Invalid configuration or bounds.
    Configuration(&'static str),
    /// Wire RTP/RTCP packet parse failure.
    Packet(PacketError),
    /// Reorder buffer refusal (backpressure, wrong SSRC, reversed clock).
    Reorder(ReorderError),
    /// H.264 receiver refusal.
    H264(H264ReceiveError),
    /// H.265 receiver refusal.
    H265(H265ReceiveError),
    /// `FSS-049` fallback controller refusal.
    Fallback(TransportFallbackError),
    /// Cooperative cancellation requested via [`asupersync::Cx`].
    Cancelled,
    /// Underlying UDP socket I/O error.
    Io(String),
}

impl fmt::Display for RtpUdpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RTP/UDP transport error: {self:?}")
    }
}

impl std::error::Error for RtpUdpError {}

impl From<io::Error> for RtpUdpError {
    fn from(err: io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

/// Monotone health and fault accounting snapshot for [`RtpUdpReceiver`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RtpUdpStats {
    /// Underlying RFC 3550 sequence statistics.
    pub sequence: SequenceStats,
    /// Current RFC 3550 A.8 interarrival jitter in RTP clock ticks.
    pub jitter_ticks: u32,
    /// Total valid RTCP Sender Reports accepted within the `FORMAL-010` skew clamp.
    pub sr_accepted: u64,
    /// Total RTCP Sender Reports rejected by the `FORMAL-010` skew clamp.
    pub sr_clock_skew_rejected: u64,
    /// Total RTCP Receiver Reports constructed.
    pub rr_built: u64,
    /// Total complete NAL units emitted.
    pub nals_emitted: u64,
    /// Total truncated/corrupt NAL fragment chains discarded with gap witnesses.
    pub truncated_nal_discards: u64,
    /// Total explicit `NotObservable` coverage gaps recorded.
    pub coverage_gaps_recorded: u64,
    /// True iff a valid BYE packet was observed for our SSRC.
    pub goodbye_observed: bool,
    /// True iff sequence tracking signaled a confirmed source restart.
    pub restart_required: bool,
}

enum CodecReceiver {
    H264(H264Receiver),
    H265(H265Receiver),
}

/// Pure-Rust, bounded sans-IO RTP-over-UDP + RTCP SR/RR receiver (`RC-08`).
pub struct RtpUdpReceiver {
    config: RtpUdpConfig,
    codec_rx: CodecReceiver,
    jitter: JitterEstimator,
    sr_clock: Option<SenderReportClock>,
    last_sr: Option<SenderReport>,
    last_sr_rx_ns: Option<u64>,
    last_rtp_rx_ns: Option<u64>,
    last_rr_tx_ns: Option<u64>,
    last_rr_expected: u64,
    last_rr_unique: u64,
    highest_ext_seq: u64,
    coverage_gaps: Vec<RtpUdpCoverageGap>,
    stats: RtpUdpStats,
}

impl fmt::Debug for RtpUdpReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RtpUdpReceiver")
            .field("stream_key", &self.config.stream_key)
            .field("payload_type", &self.config.payload_type)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl RtpUdpReceiver {
    /// Creates a new bounded [`RtpUdpReceiver`] after validating all bounds fail-closed.
    pub fn new(config: RtpUdpConfig) -> Result<Self, RtpUdpError> {
        if config.clock_rate_hz == 0 || config.clock_rate_hz > 1_000_000_000 {
            return Err(RtpUdpError::Configuration(
                "clock_rate_hz must be in 1..=1_000_000_000",
            ));
        }
        if config.payload_type > 127 {
            return Err(RtpUdpError::Configuration("payload_type must be 0..=127"));
        }
        if config.max_sr_clock_skew_ns == 0 {
            return Err(RtpUdpError::Configuration(
                "max_sr_clock_skew_ns must be > 0",
            ));
        }
        if config.fallback_loss_threshold_bps > 10_000 {
            return Err(RtpUdpError::Configuration(
                "fallback_loss_threshold_bps must be <= 10_000",
            ));
        }
        if config.nat_keepalive_timeout_ns == 0 {
            return Err(RtpUdpError::Configuration(
                "nat_keepalive_timeout_ns must be > 0",
            ));
        }
        let codec_rx = match config.codec {
            RtpUdpCodec::H264 { mode, limits } => CodecReceiver::H264(
                H264Receiver::new(
                    config.stream_key,
                    config.payload_type,
                    mode,
                    config.reorder,
                    limits,
                )
                .map_err(RtpUdpError::H264)?,
            ),
            RtpUdpCodec::H265 {
                sprop_max_don_diff,
                limits,
            } => CodecReceiver::H265(
                H265Receiver::new(
                    config.stream_key,
                    config.payload_type,
                    sprop_max_don_diff,
                    config.reorder,
                    limits,
                )
                .map_err(RtpUdpError::H265)?,
            ),
        };
        Ok(Self {
            config,
            codec_rx,
            jitter: JitterEstimator::default(),
            sr_clock: None,
            last_sr: None,
            last_sr_rx_ns: None,
            last_rtp_rx_ns: None,
            last_rr_tx_ns: None,
            last_rr_expected: 0,
            last_rr_unique: 0,
            highest_ext_seq: 0,
            coverage_gaps: Vec::new(),
            stats: RtpUdpStats::default(),
        })
    }

    /// Returns the immutable configuration governing this receiver.
    #[must_use]
    pub const fn config(&self) -> &RtpUdpConfig {
        &self.config
    }

    /// Returns current queued packets inside the bounded reorder jitter buffer (`<= 128`).
    #[must_use]
    pub fn queued_packets(&self) -> usize {
        match &self.codec_rx {
            CodecReceiver::H264(rx) => rx.queued_packets(),
            CodecReceiver::H265(rx) => rx.queued_packets(),
        }
    }

    /// Returns current monotone statistics snapshot.
    #[must_use]
    pub fn stats(&self) -> RtpUdpStats {
        let mut s = self.stats;
        s.sequence = match &self.codec_rx {
            CodecReceiver::H264(rx) => rx.stats(),
            CodecReceiver::H265(rx) => rx.stats(),
        };
        s.jitter_ticks = self.jitter.ticks();
        s
    }

    /// Returns all recorded explicit `NotObservable` coverage-gap witnesses (`certifies_absence = false`).
    #[must_use]
    pub fn coverage_gaps(&self) -> &[RtpUdpCoverageGap] {
        &self.coverage_gaps
    }

    /// True iff a skew-validated RTCP Sender Report clock is currently bound.
    #[must_use]
    pub const fn has_validated_sr_clock(&self) -> bool {
        self.sr_clock.is_some()
    }

    /// Admits one raw RTP UDP datagram into the bounded reorder buffer and updates RFC 3550
    /// interarrival jitter estimation.
    pub fn ingest_rtp_datagram(
        &mut self,
        wire: &[u8],
        now_monotonic_ns: u64,
    ) -> Result<(), RtpUdpError> {
        let parsed =
            RtpPacket::parse(wire, self.config.reorder.packet).map_err(RtpUdpError::Packet)?;
        let rtp_ts = parsed.timestamp();
        let ssrc = parsed.ssrc();
        let pt = parsed.payload_type();

        let (ext_seq, restart_required) = match &mut self.codec_rx {
            CodecReceiver::H264(rx) => {
                let adm = rx
                    .ingest(self.config.stream_key, wire, now_monotonic_ns)
                    .map_err(RtpUdpError::H264)?;
                (
                    adm.transport.sequence.extended_sequence,
                    adm.transport.disposition == fss_packet::ReorderDisposition::RestartRequired,
                )
            }
            CodecReceiver::H265(rx) => {
                let adm = rx
                    .ingest(self.config.stream_key, wire, now_monotonic_ns)
                    .map_err(RtpUdpError::H265)?;
                (
                    adm.transport.sequence.extended_sequence,
                    adm.transport.disposition == fss_packet::ReorderDisposition::RestartRequired,
                )
            }
        };

        self.last_rtp_rx_ns = Some(now_monotonic_ns);
        if let Some(seq) = ext_seq {
            self.highest_ext_seq = self.highest_ext_seq.max(seq);
        }
        if restart_required {
            self.stats.restart_required = true;
        }
        if ssrc == self.config.stream_key.ssrc
            && pt == self.config.payload_type
            && let Ok(ticks) = arrival_ticks(now_monotonic_ns, self.config.clock_rate_hz)
        {
            let _ = self.jitter.observe(ticks, rtp_ts);
        }
        Ok(())
    }

    /// Processes one inbound RTCP datagram (`PT=200` SR and/or `PT=203` BYE), enforcing the
    /// `FORMAL-010` wall-clock skew clamp before accepting sender-clock alignment.
    pub fn ingest_rtcp_datagram(
        &mut self,
        wire: &[u8],
        now_monotonic_ns: u64,
        host_unix_ns: TimestampNs,
    ) -> Result<RtcpSrOutcome, RtpUdpError> {
        let compound = RtcpCompound::parse(wire, self.config.reorder.packet, RtcpMode::ReducedSize)
            .map_err(RtpUdpError::Packet)?;

        if compound.has_goodbye_for(self.config.stream_key.ssrc) {
            self.stats.goodbye_observed = true;
            return Ok(RtcpSrOutcome::Goodbye {
                ssrc: self.config.stream_key.ssrc,
            });
        }

        for pkt in compound.packets() {
            let Some(sr) = pkt.sender_report() else {
                continue;
            };
            if sr.ssrc != self.config.stream_key.ssrc {
                continue;
            }
            let sr_unix_ns = ntp_to_unix_ns(sr.ntp);
            let observed_skew_ns = sr_unix_ns.saturating_sub(host_unix_ns.0);
            let abs_skew_ns = observed_skew_ns.unsigned_abs();
            if abs_skew_ns > u128::from(self.config.max_sr_clock_skew_ns) {
                self.stats.sr_clock_skew_rejected =
                    self.stats.sr_clock_skew_rejected.saturating_add(1);
                // Explicitly refuse to bind skewed SR clock; retain conservative host clock.
                let gap = self.push_gap(
                    self.highest_ext_seq,
                    self.highest_ext_seq,
                    host_unix_ns,
                    host_unix_ns,
                    RtpUdpGapReason::ClockSkewRejected,
                );
                let _ = gap;
                return Ok(RtcpSrOutcome::ClockSkewRejected {
                    report: sr,
                    observed_skew_ns,
                    max_allowed_skew_ns: self.config.max_sr_clock_skew_ns,
                    clamped_to_host_clock: true,
                });
            }

            let clock = SenderReportClock::new(
                self.config.stream_key,
                self.config.clock_rate_hz,
                sr,
                now_monotonic_ns,
                self.config.host_clock_uncertainty_ns,
                DEFAULT_SR_MAX_DISTANCE_TICKS,
            )
            .map_err(|err| RtpUdpError::Reorder(ReorderError::Continuity(err)))?;
            self.sr_clock = Some(clock);
            self.last_sr = Some(sr);
            self.last_sr_rx_ns = Some(now_monotonic_ns);
            self.stats.sr_accepted = self.stats.sr_accepted.saturating_add(1);
            return Ok(RtcpSrOutcome::Accepted {
                report: sr,
                observed_skew_ns,
                clock_basis: ClockBasis::UtcDisciplined,
            });
        }
        Ok(RtcpSrOutcome::NoSenderReport)
    }

    /// Performs one bounded ordered-delivery + NAL depacketization step.
    pub fn poll(
        &mut self,
        now_monotonic_ns: u64,
        host_unix_ns: TimestampNs,
    ) -> Result<RtpUdpPoll, RtpUdpError> {
        let host_interval = self.host_capture_interval(host_unix_ns);
        match &mut self.codec_rx {
            CodecReceiver::H264(rx) => {
                match rx.poll(now_monotonic_ns).map_err(RtpUdpError::H264)? {
                    H264ReceivePoll::Packet {
                        source,
                        reconstruction,
                    } => {
                        let seq = source.sequence();
                        match reconstruction {
                            Ok(H264Output {
                                nals, discarded, ..
                            }) => {
                                if let Some(disc) = discarded {
                                    self.stats.truncated_nal_discards =
                                        self.stats.truncated_nal_discards.saturating_add(1);
                                    self.push_gap(
                                        disc.first_sequence,
                                        disc.last_sequence,
                                        host_unix_ns,
                                        host_unix_ns,
                                        RtpUdpGapReason::TruncatedNalDiscard,
                                    );
                                }
                                if nals.is_empty() {
                                    Ok(RtpUdpPoll::FragmentPending { sequence: seq })
                                } else {
                                    let out: Vec<RtpUdpNalUnit> = nals
                                        .into_iter()
                                        .map(|nal| {
                                            let rtp_ts = nal.timestamp();
                                            let (interval, basis) =
                                                self.derive_capture_interval(rtp_ts, host_interval);
                                            let bytes = nal.bytes().to_vec();
                                            let source_digest = ContentDigest::sha256(&bytes);
                                            RtpUdpNalUnit {
                                                stream_key: nal.key(),
                                                rtp_timestamp: rtp_ts,
                                                marker: nal.marker(),
                                                bytes,
                                                source_digest,
                                                capture_interval: interval,
                                                clock_basis: basis,
                                            }
                                        })
                                        .collect();
                                    self.stats.nals_emitted =
                                        self.stats.nals_emitted.saturating_add(out.len() as u64);
                                    Ok(RtpUdpPoll::Nals {
                                        sequence: seq,
                                        nals: out,
                                    })
                                }
                            }
                            Err(_) => {
                                self.stats.truncated_nal_discards =
                                    self.stats.truncated_nal_discards.saturating_add(1);
                                let gap = self.push_gap(
                                    seq,
                                    seq,
                                    host_unix_ns,
                                    host_unix_ns,
                                    RtpUdpGapReason::TruncatedNalDiscard,
                                );
                                Ok(RtpUdpPoll::Gap(gap))
                            }
                        }
                    }
                    H264ReceivePoll::Gap { gap, discarded } => {
                        if discarded.is_some() {
                            self.stats.truncated_nal_discards =
                                self.stats.truncated_nal_discards.saturating_add(1);
                        }
                        let witness = self.push_gap(
                            gap.first_sequence,
                            gap.last_sequence,
                            host_unix_ns,
                            host_unix_ns,
                            RtpUdpGapReason::PacketLossHole,
                        );
                        Ok(RtpUdpPoll::Gap(witness))
                    }
                    H264ReceivePoll::FragmentDiscarded(disc) => {
                        self.stats.truncated_nal_discards =
                            self.stats.truncated_nal_discards.saturating_add(1);
                        let witness = self.push_gap(
                            disc.first_sequence,
                            disc.last_sequence,
                            host_unix_ns,
                            host_unix_ns,
                            RtpUdpGapReason::TruncatedNalDiscard,
                        );
                        Ok(RtpUdpPoll::Gap(witness))
                    }
                    H264ReceivePoll::Pending { wake_at_ns } => {
                        Ok(RtpUdpPoll::Pending { wake_at_ns })
                    }
                    H264ReceivePoll::Ended { discarded } => {
                        if let Some(disc) = discarded {
                            self.stats.truncated_nal_discards =
                                self.stats.truncated_nal_discards.saturating_add(1);
                            let witness = self.push_gap(
                                disc.first_sequence,
                                disc.last_sequence,
                                host_unix_ns,
                                host_unix_ns,
                                RtpUdpGapReason::TruncatedNalDiscard,
                            );
                            return Ok(RtpUdpPoll::Gap(witness));
                        }
                        Ok(RtpUdpPoll::Ended)
                    }
                }
            }
            CodecReceiver::H265(rx) => {
                match rx.poll(now_monotonic_ns).map_err(RtpUdpError::H265)? {
                    H265ReceivePoll::Packet {
                        source,
                        reconstruction,
                    } => {
                        let seq = source.sequence();
                        match reconstruction {
                            Ok(H265Output {
                                nals, discarded, ..
                            }) => {
                                if let Some(disc) = discarded {
                                    self.stats.truncated_nal_discards =
                                        self.stats.truncated_nal_discards.saturating_add(1);
                                    self.push_gap(
                                        disc.first_sequence,
                                        disc.last_sequence,
                                        host_unix_ns,
                                        host_unix_ns,
                                        RtpUdpGapReason::TruncatedNalDiscard,
                                    );
                                }
                                if nals.is_empty() {
                                    Ok(RtpUdpPoll::FragmentPending { sequence: seq })
                                } else {
                                    let out: Vec<RtpUdpNalUnit> = nals
                                        .into_iter()
                                        .map(|nal| {
                                            let rtp_ts = nal.timestamp();
                                            let (interval, basis) =
                                                self.derive_capture_interval(rtp_ts, host_interval);
                                            let bytes = nal.bytes().to_vec();
                                            let source_digest = ContentDigest::sha256(&bytes);
                                            RtpUdpNalUnit {
                                                stream_key: nal.key(),
                                                rtp_timestamp: rtp_ts,
                                                marker: nal.marker(),
                                                bytes,
                                                source_digest,
                                                capture_interval: interval,
                                                clock_basis: basis,
                                            }
                                        })
                                        .collect();
                                    self.stats.nals_emitted =
                                        self.stats.nals_emitted.saturating_add(out.len() as u64);
                                    Ok(RtpUdpPoll::Nals {
                                        sequence: seq,
                                        nals: out,
                                    })
                                }
                            }
                            Err(_) => {
                                self.stats.truncated_nal_discards =
                                    self.stats.truncated_nal_discards.saturating_add(1);
                                let gap = self.push_gap(
                                    seq,
                                    seq,
                                    host_unix_ns,
                                    host_unix_ns,
                                    RtpUdpGapReason::TruncatedNalDiscard,
                                );
                                Ok(RtpUdpPoll::Gap(gap))
                            }
                        }
                    }
                    H265ReceivePoll::Gap { gap, discarded } => {
                        if discarded.is_some() {
                            self.stats.truncated_nal_discards =
                                self.stats.truncated_nal_discards.saturating_add(1);
                        }
                        let witness = self.push_gap(
                            gap.first_sequence,
                            gap.last_sequence,
                            host_unix_ns,
                            host_unix_ns,
                            RtpUdpGapReason::PacketLossHole,
                        );
                        Ok(RtpUdpPoll::Gap(witness))
                    }
                    H265ReceivePoll::FragmentDiscarded(disc) => {
                        self.stats.truncated_nal_discards =
                            self.stats.truncated_nal_discards.saturating_add(1);
                        let witness = self.push_gap(
                            disc.first_sequence,
                            disc.last_sequence,
                            host_unix_ns,
                            host_unix_ns,
                            RtpUdpGapReason::TruncatedNalDiscard,
                        );
                        Ok(RtpUdpPoll::Gap(witness))
                    }
                    H265ReceivePoll::Pending { wake_at_ns } => {
                        Ok(RtpUdpPoll::Pending { wake_at_ns })
                    }
                    H265ReceivePoll::Ended { discarded } => {
                        if let Some(disc) = discarded {
                            self.stats.truncated_nal_discards =
                                self.stats.truncated_nal_discards.saturating_add(1);
                            let witness = self.push_gap(
                                disc.first_sequence,
                                disc.last_sequence,
                                host_unix_ns,
                                host_unix_ns,
                                RtpUdpGapReason::TruncatedNalDiscard,
                            );
                            return Ok(RtpUdpPoll::Gap(witness));
                        }
                        Ok(RtpUdpPoll::Ended)
                    }
                }
            }
        }
    }

    /// Signals end-of-input so remaining buffered packets drain deterministically.
    pub fn finish(&mut self) {
        match &mut self.codec_rx {
            CodecReceiver::H264(rx) => rx.finish(),
            CodecReceiver::H265(rx) => rx.finish(),
        }
    }

    /// Cooperatively cancels the receiver, retiring buffered packets and partial NALs immediately.
    pub fn cancel(&mut self) {
        match &mut self.codec_rx {
            CodecReceiver::H264(rx) => {
                let _ = rx.cancel();
            }
            CodecReceiver::H265(rx) => {
                let _ = rx.cancel();
            }
        }
    }

    /// Builds a 32-byte RFC 3550 RTCP Receiver Report (`PT=201`) whenever the configured
    /// `rtcp_rr_interval_ns` has elapsed (or `force` is true).
    pub fn maybe_build_rtcp_rr(
        &mut self,
        now_monotonic_ns: u64,
        force: bool,
    ) -> Option<([u8; 32], ReceptionReport)> {
        if !force
            && let Some(last_tx) = self.last_rr_tx_ns
            && now_monotonic_ns.saturating_sub(last_tx) < self.config.rtcp_rr_interval_ns
        {
            return None;
        }
        let seq_stats = self.stats().sequence;
        let expected_interval = seq_stats.expected.saturating_sub(self.last_rr_expected);
        let received_interval = seq_stats.unique.saturating_sub(self.last_rr_unique);
        let lost_interval = expected_interval.saturating_sub(received_interval);
        let fraction_lost = lost_interval
            .saturating_mul(256)
            .checked_div(expected_interval)
            .map_or(0_u8, |scaled| u8::try_from(scaled.min(255)).unwrap_or(255));
        let cumulative_lost =
            i32::try_from(seq_stats.missing.min(0x007f_ffff)).unwrap_or(0x007f_ffff);
        let (lsr, dlsr) = self
            .sr_clock
            .and_then(|clk| clk.report_delay(now_monotonic_ns).ok())
            .unwrap_or((0, 0));

        let block = ReceptionReport {
            ssrc: self.config.stream_key.ssrc,
            fraction_lost,
            cumulative_lost,
            extended_highest_sequence: self.highest_ext_seq as u32,
            jitter: self.jitter.ticks(),
            last_sender_report: lsr,
            delay_since_last_sender_report: dlsr,
        };
        let wire = build_rtcp_receiver_report(self.config.receiver_ssrc, &block);
        self.last_rr_tx_ns = Some(now_monotonic_ns);
        self.last_rr_expected = seq_stats.expected;
        self.last_rr_unique = seq_stats.unique;
        self.stats.rr_built = self.stats.rr_built.saturating_add(1);
        Some((wire, block))
    }

    /// Evaluates whether sustained packet loss, NAT silence, or source restart requires
    /// deterministic `FSS-049` fallback to `TransportMode::RtspInterleavedTcp`.
    #[must_use]
    pub fn evaluate_fallback(&self, now_monotonic_ns: u64) -> RtpUdpFallbackDecision {
        let seq = self.stats().sequence;
        let loss_bps = seq
            .missing
            .saturating_mul(10_000)
            .checked_div(seq.expected)
            .map_or(0_u16, |scaled| {
                u16::try_from(scaled.min(10_000)).unwrap_or(10_000)
            });
        let silence_ns = self
            .last_rtp_rx_ns
            .map_or(0, |last| now_monotonic_ns.saturating_sub(last));

        if self.stats.restart_required {
            return RtpUdpFallbackDecision::FallbackToInterleavedTcp {
                reason: RtpUdpFallbackReason::SourceRestartRequired,
                failure_class: TransportFailureClass::ProgressStalled,
                loss_bps,
                silence_ns,
            };
        }
        if seq.expected >= self.config.fallback_min_expected_packets
            && loss_bps >= self.config.fallback_loss_threshold_bps
        {
            return RtpUdpFallbackDecision::FallbackToInterleavedTcp {
                reason: RtpUdpFallbackReason::SustainedPacketLoss,
                failure_class: TransportFailureClass::TransportModeRejectedByPeer,
                loss_bps,
                silence_ns,
            };
        }
        if self.last_rtp_rx_ns.is_some() && silence_ns >= self.config.nat_keepalive_timeout_ns {
            return RtpUdpFallbackDecision::FallbackToInterleavedTcp {
                reason: RtpUdpFallbackReason::NatSilenceTimeout,
                failure_class: TransportFailureClass::TransportModeRejectedByPeer,
                loss_bps,
                silence_ns,
            };
        }
        RtpUdpFallbackDecision::StayOnUdp {
            loss_bps,
            expected_packets: seq.expected,
            silence_ns,
        }
    }

    /// Executes deterministic `FSS-049` fallback on `controller` from `RtspRtpUdp` to the next
    /// owner-approved candidate (typically `RtspInterleavedTcp`), returning the new
    /// strictly-incremented [`AttemptGrant`] plus the explicit [`RtpUdpCoverageGap`].
    #[allow(clippy::too_many_arguments)]
    pub fn drive_fss049_tcp_fallback(
        &mut self,
        controller: &mut TransportFallbackController,
        failure_class: TransportFailureClass,
        failed_at: TimestampNs,
        last_durable_frame_ns: Option<TimestampNs>,
        durable_pictures: u64,
        retry_at: TimestampNs,
        pressure: ResourcePressure,
        cancelled: bool,
    ) -> Result<(AttemptGrant, RtpUdpCoverageGap), RtpUdpError> {
        let next_state = controller
            .record_attempt_failure(
                failure_class,
                failed_at,
                last_durable_frame_ns,
                durable_pictures,
                pressure,
                cancelled,
            )
            .map_err(RtpUdpError::Fallback)?;
        if next_state != FallbackControllerState::BackoffWaiting {
            return Err(RtpUdpError::Fallback(TransportFallbackError::InvalidState(
                next_state,
            )));
        }
        let grant = controller
            .begin_next_attempt(retry_at, pressure, cancelled)
            .map_err(RtpUdpError::Fallback)?;
        if grant.candidate.mode != TransportMode::RtspInterleavedTcp
            && grant.candidate.mode != TransportMode::RtspsInterleavedTls
        {
            return Err(RtpUdpError::Configuration(
                "FSS-049 fallback target must be RtspInterleavedTcp or RtspsInterleavedTls",
            ));
        }
        let gap = self.push_gap(
            self.highest_ext_seq,
            self.highest_ext_seq,
            last_durable_frame_ns.unwrap_or(failed_at),
            retry_at,
            RtpUdpGapReason::FallbackToTcp,
        );
        Ok((grant, gap))
    }

    fn host_capture_interval(&self, host_unix_ns: TimestampNs) -> CaptureInterval {
        let u = i128::from(self.config.host_clock_uncertainty_ns);
        CaptureInterval {
            earliest: TimestampNs(host_unix_ns.0.saturating_sub(u)),
            latest: TimestampNs(host_unix_ns.0.saturating_add(u)),
        }
    }

    fn derive_capture_interval(
        &self,
        rtp_timestamp: u32,
        host_fallback: CaptureInterval,
    ) -> (CaptureInterval, ClockBasis) {
        if let Some(sr_clk) = self.sr_clock
            && let Ok(est) = sr_clk.estimate(self.config.stream_key, rtp_timestamp)
        {
            let unix_earliest = est
                .earliest_ntp_ns
                .saturating_sub(NTP_UNIX_EPOCH_OFFSET_SECS * 1_000_000_000);
            let unix_latest = est
                .latest_ntp_ns
                .saturating_sub(NTP_UNIX_EPOCH_OFFSET_SECS * 1_000_000_000);
            let mid = (unix_earliest / 2).saturating_add(unix_latest / 2);
            let host_mid =
                (host_fallback.earliest.0 / 2).saturating_add(host_fallback.latest.0 / 2);
            if mid.abs_diff(host_mid) <= u128::from(self.config.max_sr_clock_skew_ns) {
                return (
                    CaptureInterval {
                        earliest: TimestampNs(unix_earliest),
                        latest: TimestampNs(unix_latest.max(unix_earliest)),
                    },
                    ClockBasis::UtcDisciplined,
                );
            }
        }
        (host_fallback, ClockBasis::HostMonotonic)
    }

    fn push_gap(
        &mut self,
        first_sequence: u64,
        last_sequence: u64,
        started_ns: TimestampNs,
        ended_ns: TimestampNs,
        reason: RtpUdpGapReason,
    ) -> RtpUdpCoverageGap {
        let gap = RtpUdpCoverageGap {
            stream_key: self.config.stream_key,
            first_sequence,
            last_sequence: last_sequence.max(first_sequence),
            started_ns,
            ended_ns: if ended_ns < started_ns {
                started_ns
            } else {
                ended_ns
            },
            knowledge_state: KnowledgeState::NotObservable,
            certifies_absence: false,
            reason,
        };
        self.stats.coverage_gaps_recorded = self.stats.coverage_gaps_recorded.saturating_add(1);
        if self.coverage_gaps.len() < MAX_UDP_COVERAGE_GAPS {
            self.coverage_gaps.push(gap);
        }
        gap
    }
}

/// Converts a 64-bit NTP fixed-point timestamp into signed Unix epoch nanoseconds without floats.
#[must_use]
pub fn ntp_to_unix_ns(ntp: NtpTimestamp) -> i128 {
    let unix_secs = i128::from(ntp.seconds) - NTP_UNIX_EPOCH_OFFSET_SECS;
    let frac_ns = (i128::from(ntp.fraction) * 1_000_000_000) >> 32;
    unix_secs * 1_000_000_000 + frac_ns
}

/// Converts signed Unix epoch nanoseconds into a 64-bit NTP fixed-point timestamp.
#[must_use]
pub fn unix_ns_to_ntp(unix_ns: TimestampNs) -> NtpTimestamp {
    let total_secs = unix_ns.0.div_euclid(1_000_000_000) + NTP_UNIX_EPOCH_OFFSET_SECS;
    let rem_ns = unix_ns.0.rem_euclid(1_000_000_000);
    let seconds = u32::try_from(total_secs.max(0)).unwrap_or(u32::MAX);
    let fraction = ((rem_ns << 32) / 1_000_000_000) as u32;
    NtpTimestamp { seconds, fraction }
}

/// Encodes one RFC 3550 28-byte RTCP Sender Report (`PT=200`, `RC=0`).
#[must_use]
pub fn build_rtcp_sender_report(sr: &SenderReport) -> [u8; 28] {
    let mut out = [0_u8; 28];
    out[0] = 0x80; // V=2, P=0, RC=0
    out[1] = 200; // PT=SR
    out[2..4].copy_from_slice(&6_u16.to_be_bytes()); // (6 + 1) * 4 = 28 bytes
    out[4..8].copy_from_slice(&sr.ssrc.to_be_bytes());
    out[8..12].copy_from_slice(&sr.ntp.seconds.to_be_bytes());
    out[12..16].copy_from_slice(&sr.ntp.fraction.to_be_bytes());
    out[16..20].copy_from_slice(&sr.rtp_timestamp.to_be_bytes());
    out[20..24].copy_from_slice(&sr.packet_count.to_be_bytes());
    out[24..28].copy_from_slice(&sr.octet_count.to_be_bytes());
    out
}

/// Encodes one RFC 3550 32-byte RTCP Receiver Report (`PT=201`, `RC=1`).
#[must_use]
pub fn build_rtcp_receiver_report(receiver_ssrc: u32, block: &ReceptionReport) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out[0] = 0x81; // V=2, P=0, RC=1
    out[1] = 201; // PT=RR
    out[2..4].copy_from_slice(&7_u16.to_be_bytes()); // (7 + 1) * 4 = 32 bytes
    out[4..8].copy_from_slice(&receiver_ssrc.to_be_bytes());
    out[8..12].copy_from_slice(&block.ssrc.to_be_bytes());
    out[12] = block.fraction_lost;
    let clamped_cum = block.cumulative_lost.clamp(-8_388_608, 8_388_607);
    let cum_u24 = (clamped_cum as u32) & 0x00ff_ffff;
    out[13] = ((cum_u24 >> 16) & 0xff) as u8;
    out[14] = ((cum_u24 >> 8) & 0xff) as u8;
    out[15] = (cum_u24 & 0xff) as u8;
    out[16..20].copy_from_slice(&block.extended_highest_sequence.to_be_bytes());
    out[20..24].copy_from_slice(&block.jitter.to_be_bytes());
    out[24..28].copy_from_slice(&block.last_sender_report.to_be_bytes());
    out[28..32].copy_from_slice(&block.delay_since_last_sender_report.to_be_bytes());
    out
}

/// Async `asupersync::net::UdpSocket` RTP + RTCP paired transport session with explicit [`Cx`]
/// cancellation checkpoints (`RC-08`).
pub struct RtpUdpAsyncSession {
    rtp_socket: UdpSocket,
    rtcp_socket: UdpSocket,
    receiver: RtpUdpReceiver,
    recv_buf: Vec<u8>,
}

impl RtpUdpAsyncSession {
    /// Binds a local RTP + RTCP `asupersync::net::UdpSocket` pair on `bind_ip` (ephemeral ports
    /// when `rtp_port == 0`, or `(rtp_port, rtp_port + 1)` when `rtp_port > 0`).
    pub async fn bind_pair(
        cx: &Cx,
        bind_ip: IpAddr,
        rtp_port: u16,
        config: RtpUdpConfig,
    ) -> Result<Self, RtpUdpError> {
        cx.checkpoint().map_err(|_| RtpUdpError::Cancelled)?;
        let receiver = RtpUdpReceiver::new(config)?;
        let rtp_addr = SocketAddr::new(bind_ip, rtp_port);
        let rtcp_addr = SocketAddr::new(
            bind_ip,
            if rtp_port == 0 {
                0
            } else {
                rtp_port
                    .checked_add(1)
                    .ok_or(RtpUdpError::Configuration("RTCP port overflow"))?
            },
        );
        let rtp_socket = UdpSocket::bind(rtp_addr).await?;
        let rtcp_socket = UdpSocket::bind(rtcp_addr).await?;
        Ok(Self {
            rtp_socket,
            rtcp_socket,
            receiver,
            recv_buf: vec![0_u8; MAX_UDP_DATAGRAM_BYTES],
        })
    }

    /// Convenience constructor binding an ephemeral loopback (`127.0.0.1:0`) RTP+RTCP socket pair.
    pub async fn bind_loopback_ephemeral(
        cx: &Cx,
        config: RtpUdpConfig,
    ) -> Result<Self, RtpUdpError> {
        Self::bind_pair(cx, IpAddr::V4(Ipv4Addr::LOCALHOST), 0, config).await
    }

    /// Returns the bound local RTP socket address.
    pub fn rtp_local_addr(&self) -> Result<SocketAddr, RtpUdpError> {
        Ok(self.rtp_socket.local_addr()?)
    }

    /// Returns the bound local RTCP socket address.
    pub fn rtcp_local_addr(&self) -> Result<SocketAddr, RtpUdpError> {
        Ok(self.rtcp_socket.local_addr()?)
    }

    /// Borrows the inner sans-IO [`RtpUdpReceiver`].
    #[must_use]
    pub const fn receiver(&self) -> &RtpUdpReceiver {
        &self.receiver
    }

    /// Mutably borrows the inner sans-IO [`RtpUdpReceiver`].
    pub fn receiver_mut(&mut self) -> &mut RtpUdpReceiver {
        &mut self.receiver
    }

    /// Receives one RTP datagram from `rtp_socket` under an explicit [`Cx`] checkpoint and admits
    /// it into [`RtpUdpReceiver`].
    pub async fn recv_rtp_once(
        &mut self,
        cx: &Cx,
        now_monotonic_ns: u64,
    ) -> Result<(usize, SocketAddr), RtpUdpError> {
        cx.checkpoint().map_err(|_| RtpUdpError::Cancelled)?;
        let (len, peer) = self.rtp_socket.recv_from(&mut self.recv_buf).await?;
        self.receiver
            .ingest_rtp_datagram(&self.recv_buf[..len], now_monotonic_ns)?;
        Ok((len, peer))
    }

    /// Receives one RTCP datagram from `rtcp_socket` under an explicit [`Cx`] checkpoint and
    /// validates it through the `FORMAL-010` clock-skew clamp.
    pub async fn recv_rtcp_once(
        &mut self,
        cx: &Cx,
        now_monotonic_ns: u64,
        host_unix_ns: TimestampNs,
    ) -> Result<(RtcpSrOutcome, SocketAddr), RtpUdpError> {
        cx.checkpoint().map_err(|_| RtpUdpError::Cancelled)?;
        let (len, peer) = self.rtcp_socket.recv_from(&mut self.recv_buf).await?;
        let outcome = self.receiver.ingest_rtcp_datagram(
            &self.recv_buf[..len],
            now_monotonic_ns,
            host_unix_ns,
        )?;
        Ok((outcome, peer))
    }

    /// Sends an RFC 3550 RTCP Receiver Report (`PT=201`) to `peer_rtcp` under an explicit [`Cx`]
    /// checkpoint.
    pub async fn send_rtcp_rr(
        &mut self,
        cx: &Cx,
        peer_rtcp: SocketAddr,
        now_monotonic_ns: u64,
        force: bool,
    ) -> Result<Option<ReceptionReport>, RtpUdpError> {
        cx.checkpoint().map_err(|_| RtpUdpError::Cancelled)?;
        let Some((wire, block)) = self.receiver.maybe_build_rtcp_rr(now_monotonic_ns, force) else {
            return Ok(None);
        };
        let _ = self.rtcp_socket.send_to(&wire, peer_rtcp).await?;
        Ok(Some(block))
    }

    /// Helper verifying that a [`TransportCoverageGapWitness`] emitted across a fallback preserves
    /// `absence_certifiable == false` and strictly increasing `next_generation > prior_generation`.
    #[must_use]
    pub fn verify_fallback_gap_witness(gap: &TransportCoverageGapWitness) -> bool {
        !gap.absence_certifiable && gap.next_generation > gap.prior_generation
    }
}
