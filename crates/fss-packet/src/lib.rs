#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Bounded, dependency-free packet truth for owner-authorized media ingestion.
//!
//! This crate parses supplied wire bytes. It performs no I/O, authenticates no
//! sender, and does not turn packet acceptance into continuity or capture truth.
//! The owning adapter retains the original datagram and its stream generation.

// Independent of fss-core. Track the same admission input in rustc dep-info
// so backdated exports cannot reuse this crate from another snapshot.
const _: Option<&str> = option_env!("FSS_BUILD_ADMISSION_DIGEST");

/// Explicit fixed-cadence presentation reordering, independent of capture-time truth.
/// Bounded H.264 access-unit/SPS/PPS parser (FSS-113).
pub mod access_unit;
pub mod avc;
pub mod cadence;
/// Bounded, deterministic keyframe-aware AVC/HEVC streaming chunker (FSS-056).
pub mod chunker;
/// Scoped, bounded BlueZ signal decoding without I/O or authority inference.
pub mod dbus_bluez_signal;
/// Restricted, bounded local D-Bus handshake framing for future BlueZ access.
pub mod dbus_handshake;
/// Bounded read-only D-Bus ObjectManager body parsing for BlueZ inventory.
pub mod dbus_object_manager;
/// Bounded, source-preserving parsing of the experimental UniFi extended-FLV wire format.
pub mod extended_flv;
/// Bounded H.265 access-unit/VPS/SPS/PPS parser (FSS-114).
pub mod h265_access_unit;
pub mod hevc;
/// Bounded RFC 2435 RTP/JPEG reconstruction with complete source-to-derived byte maps.
pub mod jpeg;
/// Bounded basic-mode SNTPv4 packet evidence with conservative offset intervals.
pub mod ntp;
/// Bounded uncompressed ONVIF metadata documents over owner-scoped RTP.
pub mod onvif_metadata;
/// Bounded recorded-RTP time assertions with an explicitly supplied NTP era.
pub mod onvif_replay;
/// Bounded reassembly of the experimental UniFi BLE packet stream.
pub mod unifi_ble;
/// Bounded, untrusted Ubiquiti discovery datagram parsing.
pub mod unifi_discovery;

mod continuity;
mod error;
mod h264;
mod h265;
mod h265_receiver;
mod receiver;
mod reorder;
mod rtcp;
mod rtp;
mod timing;

pub use error::{PacketError, PacketLimits};
pub use rtcp::{
    GoodbyeSources, NtpTimestamp, ReceptionReport, ReportBlocks, RtcpCompound, RtcpMode,
    RtcpPacket, RtcpPackets, SenderReport,
};
pub use rtp::{HeaderExtension, RtpPacket};

pub use continuity::{
    ContinuityError, SequenceClass, SequenceObservation, SequenceStats, SequenceTracker, StreamKey,
};
pub use timing::{JitterEstimator, SenderReportClock, SenderTimeEstimate, arrival_ticks};

pub use h264::{
    FragmentDiscard, H264Depacketizer, H264Error, H264Failure, H264Limits, H264Mode, H264Output,
    H264Status, NalSourceSpan, NalUnit,
};
pub use h265::{
    H265Depacketizer, H265Error, H265Failure, H265FragmentDiscard, H265Limits, H265NalUnit,
    H265Output, H265SourceSpan, H265Status,
};
pub use h265_receiver::{
    H265ReceiveAdmission, H265ReceiveCancellation, H265ReceiveError, H265ReceivePoll, H265Receiver,
};
pub use receiver::{
    H264ReceiveAdmission, H264ReceiveCancellation, H264ReceiveError, H264ReceivePoll, H264Receiver,
};
pub use reorder::{
    OrderedRtpPacket, QueueDiscard, QueueDiscardReason, ReorderAdmission, ReorderDisposition,
    ReorderError, ReorderGap, ReorderGapReason, ReorderLimits, ReorderPoll, RtpReorderBuffer,
};

pub use onvif_metadata::{
    OnvifMetadataBoundary, OnvifMetadataDiscard, OnvifMetadataDiscardReason, OnvifMetadataDocument,
    OnvifMetadataError, OnvifMetadataFailure, OnvifMetadataLimits, OnvifMetadataOutput,
    OnvifMetadataReceiveAdmission, OnvifMetadataReceiveCancellation, OnvifMetadataReceiveError,
    OnvifMetadataReceivePoll, OnvifMetadataReceiver, OnvifMetadataSourceSpan, OnvifMetadataStatus,
};

pub use onvif_replay::{
    MAX_RECORDED_UTC_NS, REPLAY_EXTENSION_BYTES, REPLAY_EXTENSION_PROFILE, RecordedUtcInterval,
    ReplayExtensionError, ReplayHeaderExtension, parse_replay_extension,
};
