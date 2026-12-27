#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Lossless compressed H.264/AVC and H.265/HEVC Matroska (`.mkv`) container muxer (`RC-23`).
//!
//! Remuxes compressed AVC (`V_MPEG4/ISO/AVC`) and HEVC (`V_MPEGH/ISO/HEVC`, both 8-bit Main and
//! 10-bit Main10) elementary GOP bitstreams into deterministic, bounded Matroska containers with:
//! - Zero re-encoding (every VCL/non-VCL NAL payload is length-prefixed verbatim with 4-byte
//!   big-endian lengths inside unlaced `SimpleBlock`s);
//! - Exact ISO/IEC 14496-15 `avcC` / `hvcC` `CodecPrivate` records;
//! - Exact presentation timestamps (`PTS`) and validated monotonic decode timestamps (`DTS`);
//! - Working keyframe `Cues` (`CuePoint` -> `CueTime` + `CueTrackPositions` ->
//!   `CueClusterPosition`) and `SeekHead` pointers to `Info`, `Tracks`, and `Cues`;
//! - Explicit hard bounds checked before copying media bytes.
//!
//! No ambient I/O, no wall clocks, no threads, and no foreign muxing runtime.

use std::fmt;

// EBML / Matroska element IDs (RFC 8794 / RFC 9559).
const ID_EBML: &[u8] = &[0x1A, 0x45, 0xDF, 0xA3];
const ID_EBML_VERSION: &[u8] = &[0x42, 0x86];
const ID_EBML_READ_VERSION: &[u8] = &[0x42, 0xF7];
const ID_EBML_MAX_ID_LEN: &[u8] = &[0x42, 0xF2];
const ID_EBML_MAX_SIZE_LEN: &[u8] = &[0x42, 0xF3];
const ID_DOC_TYPE: &[u8] = &[0x42, 0x82];
const ID_DOC_TYPE_VERSION: &[u8] = &[0x42, 0x87];
const ID_DOC_TYPE_READ_VERSION: &[u8] = &[0x42, 0x85];

const ID_SEGMENT: &[u8] = &[0x18, 0x53, 0x80, 0x67];
const ID_SEEK_HEAD: &[u8] = &[0x11, 0x4D, 0x9B, 0x74];
const ID_SEEK: &[u8] = &[0x4D, 0xBB];
const ID_SEEK_ID: &[u8] = &[0x53, 0xAB];
const ID_SEEK_POSITION: &[u8] = &[0x53, 0xAC];

const ID_INFO: &[u8] = &[0x15, 0x49, 0xA9, 0x66];
const ID_TIMESTAMP_SCALE: &[u8] = &[0x2A, 0xD7, 0xB1];
const ID_DURATION: &[u8] = &[0x44, 0x89];
const ID_MUXING_APP: &[u8] = &[0x4D, 0x80];
const ID_WRITING_APP: &[u8] = &[0x57, 0x41];

const ID_TRACKS: &[u8] = &[0x16, 0x54, 0xAE, 0x6B];
const ID_TRACK_ENTRY: &[u8] = &[0xAE];
const ID_TRACK_NUMBER: &[u8] = &[0xD7];
const ID_TRACK_UID: &[u8] = &[0x73, 0xC5];
const ID_TRACK_TYPE: &[u8] = &[0x83];
const ID_FLAG_LACING: &[u8] = &[0x9C];
const ID_DEFAULT_DURATION: &[u8] = &[0x23, 0xE3, 0x83];
const ID_CODEC_ID: &[u8] = &[0x86];
const ID_CODEC_PRIVATE: &[u8] = &[0x63, 0xA2];
const ID_VIDEO: &[u8] = &[0xE0];
const ID_PIXEL_WIDTH: &[u8] = &[0xB0];
const ID_PIXEL_HEIGHT: &[u8] = &[0xBA];

const ID_CLUSTER: &[u8] = &[0x1F, 0x43, 0xB6, 0x75];
const ID_CLUSTER_TIMESTAMP: &[u8] = &[0xE7];
const ID_SIMPLE_BLOCK: &[u8] = &[0xA3];

const ID_CUES: &[u8] = &[0x1C, 0x53, 0xBB, 0x6B];
const ID_CUE_POINT: &[u8] = &[0xBB];
const ID_CUE_TIME: &[u8] = &[0xB3];
const ID_CUE_TRACK_POSITIONS: &[u8] = &[0xB7];
const ID_CUE_TRACK: &[u8] = &[0xF7];
const ID_CUE_CLUSTER_POSITION: &[u8] = &[0xF1];

/// Default Matroska `TimestampScale` (1,000,000 ns = 1 ms per tick).
pub const DEFAULT_MKV_TIMESTAMP_SCALE_NS: u64 = 1_000_000;

/// Matroska `CodecID` for H.264/AVC.
pub const MKV_CODEC_ID_AVC: &str = "V_MPEG4/ISO/AVC";

/// Matroska `CodecID` for H.265/HEVC.
pub const MKV_CODEC_ID_HEVC: &str = "V_MPEGH/ISO/HEVC";

/// Payload-free, deterministic error taxonomy for compressed AVC/HEVC Matroska muxing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MatroskaMuxError {
    /// Invalid configuration, track dimensions, bit depth, or bounds.
    Configuration,
    /// Invalid or mismatched SPS/PPS/VPS parameter set NAL unit.
    ParameterSet,
    /// Zero access units supplied.
    EmptyStream,
    /// First access unit is not a verified IDR/IRAP keyframe, or a claimed keyframe lacks IDR/IRAP.
    RandomAccessRequired,
    /// Non-monotonic DTS, negative/unrepresentable cluster offset, or timestamp overflow.
    Timeline,
    /// Sample count, NAL count, parameter-set size, or container byte budget exceeded.
    Limit,
    /// Structural NAL or EBML encoding violation (empty NAL, missing VCL, forbidden header bit).
    Layout,
    /// Bounded output allocation failed.
    Allocation,
}

impl fmt::Display for MatroskaMuxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "compressed Matroska mux refusal: {self:?}")
    }
}

impl std::error::Error for MatroskaMuxError {}

/// Hard resource ceilings checked before copying media bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MatroskaMuxLimits {
    /// Maximum access units per muxed `.mkv` segment (`1..=65_536`).
    pub max_samples: usize,
    /// Maximum total NAL units across all access units (`1..=262_144`).
    pub max_nals: usize,
    /// Maximum total encoded `.mkv` output bytes (`256..=256 MiB`).
    pub max_output_bytes: usize,
    /// Soft cluster payload ceiling before opening a fresh cluster (`1024..=64 MiB`).
    pub max_cluster_bytes: usize,
    /// Maximum PTS span inside one cluster in ticks (`1..=32_767`, SimpleBlock `i16` ceiling).
    pub max_cluster_span_ticks: u64,
    /// Maximum byte size of each individual parameter-set NAL (`8..=65_535`).
    pub max_parameter_set_bytes: usize,
}

impl Default for MatroskaMuxLimits {
    fn default() -> Self {
        Self {
            max_samples: 4_096,
            max_nals: 65_536,
            max_output_bytes: 64 * 1_024 * 1_024,
            max_cluster_bytes: 8 * 1_024 * 1_024,
            max_cluster_span_ticks: 30_000,
            max_parameter_set_bytes: 16_384,
        }
    }
}

impl MatroskaMuxLimits {
    /// Validates every hard ceiling before any work begins.
    pub fn validate(self) -> Result<(), MatroskaMuxError> {
        if !(1..=65_536).contains(&self.max_samples)
            || !(1..=262_144).contains(&self.max_nals)
            || !(256..=256 * 1_024 * 1_024).contains(&self.max_output_bytes)
            || !(1_024..=64 * 1_024 * 1_024).contains(&self.max_cluster_bytes)
            || !(1..=32_767).contains(&self.max_cluster_span_ticks)
            || !(8..=65_535).contains(&self.max_parameter_set_bytes)
        {
            return Err(MatroskaMuxError::Configuration);
        }
        Ok(())
    }
}

/// Video codec track declaration and out-of-band parameter sets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompressedVideoTrack {
    /// H.264/AVC (`V_MPEG4/ISO/AVC`) with raw SPS (type 7) and PPS (type 8) NALs (no start codes).
    Avc {
        /// Coded display width in pixels (`1..=16_384`).
        width: u16,
        /// Coded display height in pixels (`1..=16_384`).
        height: u16,
        /// Raw SPS NAL bytes (beginning with NAL header byte, type 7).
        sps: Vec<u8>,
        /// Raw PPS NAL bytes (beginning with NAL header byte, type 8).
        pps: Vec<u8>,
    },
    /// H.265/HEVC (`V_MPEGH/ISO/HEVC`) with raw VPS (32), SPS (33), PPS (34) NALs and bit depth.
    Hevc {
        /// Coded display width in pixels (`1..=16_384`).
        width: u16,
        /// Coded display height in pixels (`1..=16_384`).
        height: u16,
        /// Raw VPS NAL bytes (2-byte NAL header, type 32).
        vps: Vec<u8>,
        /// Raw SPS NAL bytes (2-byte NAL header, type 33).
        sps: Vec<u8>,
        /// Raw PPS NAL bytes (2-byte NAL header, type 34).
        pps: Vec<u8>,
        /// Sample bit depth (`8` for Main, `10` for Main10).
        bit_depth: u8,
    },
}

impl CompressedVideoTrack {
    /// Matroska `CodecID` string.
    #[must_use]
    pub const fn codec_id(&self) -> &'static str {
        match self {
            Self::Avc { .. } => MKV_CODEC_ID_AVC,
            Self::Hevc { .. } => MKV_CODEC_ID_HEVC,
        }
    }

    /// Track pixel dimensions `[width, height]`.
    #[must_use]
    pub const fn dimensions(&self) -> [u16; 2] {
        match self {
            Self::Avc { width, height, .. } | Self::Hevc { width, height, .. } => [*width, *height],
        }
    }

    /// Builds the exact ISO/IEC 14496-15 `avcC` or `hvcC` `CodecPrivate` record.
    pub fn build_codec_private(
        &self,
        limits: &MatroskaMuxLimits,
    ) -> Result<Vec<u8>, MatroskaMuxError> {
        match self {
            Self::Avc {
                width,
                height,
                sps,
                pps,
            } => {
                if *width == 0 || *height == 0 || *width > 16_384 || *height > 16_384 {
                    return Err(MatroskaMuxError::Configuration);
                }
                if sps.len() < 4
                    || pps.len() < 2
                    || sps.len() > limits.max_parameter_set_bytes
                    || pps.len() > limits.max_parameter_set_bytes
                {
                    return Err(MatroskaMuxError::ParameterSet);
                }
                if (sps[0] & 0x80) != 0 || (sps[0] & 0x1F) != 7 {
                    return Err(MatroskaMuxError::ParameterSet);
                }
                if (pps[0] & 0x80) != 0 || (pps[0] & 0x1F) != 8 {
                    return Err(MatroskaMuxError::ParameterSet);
                }
                let sps_rbsp = strip_emulation_prevention(&sps[1..])?;
                if sps_rbsp.len() < 3 {
                    return Err(MatroskaMuxError::ParameterSet);
                }
                let profile_idc = sps_rbsp[0];
                let profile_compat = sps_rbsp[1];
                let level_idc = sps_rbsp[2];
                let sps_len =
                    u16::try_from(sps.len()).map_err(|_| MatroskaMuxError::ParameterSet)?;
                let pps_len =
                    u16::try_from(pps.len()).map_err(|_| MatroskaMuxError::ParameterSet)?;
                let mut out = Vec::with_capacity(16 + sps.len() + pps.len());
                out.extend_from_slice(&[
                    1,              // configurationVersion
                    profile_idc,    // AVCProfileIndication
                    profile_compat, // profile_compatibility
                    level_idc,      // AVCLevelIndication
                    0xFF,           // reserved(6)=111111 + lengthSizeMinusOne(2)=3 (4-byte NAL len)
                    0xE1,           // reserved(3)=111 + numOfSequenceParameterSets(5)=1
                ]);
                out.extend_from_slice(&sps_len.to_be_bytes());
                out.extend_from_slice(sps);
                out.push(1); // numOfPictureParameterSets = 1
                out.extend_from_slice(&pps_len.to_be_bytes());
                out.extend_from_slice(pps);
                if matches!(profile_idc, 100 | 110 | 122 | 144) {
                    // ISO/IEC 14496-15 High profile chroma_format (4:2:0) & 8-bit bit depths.
                    out.extend_from_slice(&[0xFD, 0xF8, 0xF8, 0x00]);
                }
                Ok(out)
            }
            Self::Hevc {
                width,
                height,
                vps,
                sps,
                pps,
                bit_depth,
            } => {
                if *width == 0
                    || *height == 0
                    || *width > 16_384
                    || *height > 16_384
                    || !matches!(*bit_depth, 8 | 10)
                {
                    return Err(MatroskaMuxError::Configuration);
                }
                for (nal, expected_type) in [(vps, 32u8), (sps, 33u8), (pps, 34u8)] {
                    if nal.len() < 3 || nal.len() > limits.max_parameter_set_bytes {
                        return Err(MatroskaMuxError::ParameterSet);
                    }
                    if (nal[0] & 0x80) != 0 || ((nal[0] >> 1) & 0x3F) != expected_type {
                        return Err(MatroskaMuxError::ParameterSet);
                    }
                    // nuh_temporal_id_plus1 must be non-zero.
                    if (nal[1] & 0x07) == 0 {
                        return Err(MatroskaMuxError::ParameterSet);
                    }
                }
                // ITU-T H.265 Clause 7.3.2.2.1: after the 2-byte NAL header, RBSP byte 0 holds
                // sps_vps_id(4) | sps_max_sub_layers_minus1(3) | sps_temporal_id_nesting_flag(1),
                // and RBSP bytes 1..13 hold the exact byte-aligned 12-byte profile_tier_level.
                let sps_rbsp = strip_emulation_prevention(&sps[2..])?;
                if sps_rbsp.len() < 13 {
                    return Err(MatroskaMuxError::ParameterSet);
                }
                let temporal_layers = ((sps_rbsp[0] >> 1) & 0x07) + 1;
                let temporal_nested = (sps_rbsp[0] & 0x01) != 0;
                let ptl = &sps_rbsp[1..13];
                let bd_minus8 = bit_depth - 8;

                let mut out = Vec::with_capacity(38 + vps.len() + sps.len() + pps.len());
                out.push(1); // configurationVersion
                out.extend_from_slice(ptl); // 12 bytes profile_tier_level
                out.extend_from_slice(&0xF000_u16.to_be_bytes()); // min_spatial_segmentation_idc
                out.push(0xFC); // parallelismType
                out.push(0xFD); // chromaFormat = 1 (4:2:0)
                out.push(0xF8 | bd_minus8); // bitDepthLumaMinus8
                out.push(0xF8 | bd_minus8); // bitDepthChromaMinus8
                out.extend_from_slice(&0_u16.to_be_bytes()); // avgFrameRate
                // constantFrameRate(2)=0 | numTemporalLayers(3) | temporalIdNested(1) | lengthSizeMinusOne(2)=3
                out.push(((temporal_layers & 0x07) << 3) | (u8::from(temporal_nested) << 2) | 3);
                out.push(3); // numOfArrays (VPS, SPS, PPS)
                for (nal_type, bytes) in [(32u8, vps), (33u8, sps), (34u8, pps)] {
                    let len =
                        u16::try_from(bytes.len()).map_err(|_| MatroskaMuxError::ParameterSet)?;
                    out.push(0x80 | nal_type); // array_completeness=1 | nal_unit_type
                    out.extend_from_slice(&1_u16.to_be_bytes()); // numNalus = 1
                    out.extend_from_slice(&len.to_be_bytes());
                    out.extend_from_slice(bytes);
                }
                Ok(out)
            }
        }
    }

    fn matches_param_set(&self, nal: &[u8]) -> bool {
        match self {
            Self::Avc { sps, pps, .. } => nal == sps.as_slice() || nal == pps.as_slice(),
            Self::Hevc { vps, sps, pps, .. } => {
                nal == vps.as_slice() || nal == sps.as_slice() || nal == pps.as_slice()
            }
        }
    }
}

/// Configuration for lossless AVC/HEVC Matroska muxing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MatroskaAvcHevcConfig {
    /// Track codec, dimensions, and exact parameter sets.
    pub track: CompressedVideoTrack,
    /// Nanoseconds per timestamp tick (must be `1..=1_000_000_000`; default `1_000_000` = 1 ms).
    pub timestamp_scale_ns: u64,
    /// Optional explicit frame default duration in nanoseconds.
    pub default_duration_ns: Option<u64>,
    /// Hard bounded-work and output-size limits.
    pub limits: MatroskaMuxLimits,
}

impl MatroskaAvcHevcConfig {
    /// Constructs a configuration using [`DEFAULT_MKV_TIMESTAMP_SCALE_NS`] and default limits.
    #[must_use]
    pub fn new(track: CompressedVideoTrack) -> Self {
        Self {
            track,
            timestamp_scale_ns: DEFAULT_MKV_TIMESTAMP_SCALE_NS,
            default_duration_ns: None,
            limits: MatroskaMuxLimits::default(),
        }
    }
}

/// One compressed video access unit (frame) in decode order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompressedAccessUnit<'a> {
    /// Presentation timestamp in `TimestampScale` ticks.
    pub pts_ticks: u64,
    /// Optional decode timestamp in `TimestampScale` ticks (checked monotonically non-decreasing).
    pub dts_ticks: Option<u64>,
    /// Whether this access unit is a random-access keyframe (verified against IDR/IRAP NAL presence).
    pub keyframe: bool,
    /// Raw NAL units (without Annex-B start codes), copied verbatim with 4-byte length prefixes.
    pub nals: Vec<&'a [u8]>,
}

/// One serialized keyframe cue entry inside the Matroska `Cues` element.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MatroskaCuePoint {
    /// Keyframe presentation timestamp in `TimestampScale` ticks (`CueTime`).
    pub cue_time_ticks: u64,
    /// Track number (`CueTrack`, always `1`).
    pub track_number: u64,
    /// Byte offset of the target `Cluster` header relative to `Segment` data start
    /// (`CueClusterPosition`).
    pub cluster_position: u64,
}

/// Output of lossless compressed AVC/HEVC Matroska muxing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MuxedMatroska {
    /// Complete serialized `.mkv` container bytes.
    pub bytes: Vec<u8>,
    /// Exact ISO/IEC 14496-15 `avcC` or `hvcC` written as `CodecPrivate`.
    pub codec_private: Vec<u8>,
    /// `Segment` data start offset in `bytes` (relative base for `SeekHead` and `Cues`).
    pub segment_data_offset: usize,
    /// Cluster byte offsets relative to `segment_data_offset`.
    pub cluster_offsets: Vec<u64>,
    /// Keyframe `CuePoint` index written into `Cues`.
    pub cue_points: Vec<MatroskaCuePoint>,
    /// Number of compressed video samples written.
    pub sample_count: usize,
}

/// Splits an Annex-B byte stream (3- or 4-byte start codes) into raw NAL slices without copying.
#[must_use]
pub fn split_annex_b_nals(bytes: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == 0 && bytes[i + 1] == 0 {
            if bytes[i + 2] == 1 {
                starts.push((i, i + 3));
                i += 3;
                continue;
            }
            if i + 3 < bytes.len() && bytes[i + 2] == 0 && bytes[i + 3] == 1 {
                starts.push((i, i + 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    let mut nals = Vec::with_capacity(starts.len());
    for idx in 0..starts.len() {
        let payload_start = starts[idx].1;
        let payload_end = if idx + 1 < starts.len() {
            starts[idx + 1].0
        } else {
            bytes.len()
        };
        if payload_start < payload_end {
            nals.push(&bytes[payload_start..payload_end]);
        }
    }
    nals
}

/// Muxes compressed H.264/AVC or H.265/HEVC access units losslessly into a bounded Matroska
/// (`.mkv`) container with exact `avcC`/`hvcC` `CodecPrivate`, exact PTS/DTS validation,
/// `SeekHead`, and working keyframe `Cues`.
pub fn mux_compressed_mkv(
    config: &MatroskaAvcHevcConfig,
    samples: &[CompressedAccessUnit<'_>],
) -> Result<MuxedMatroska, MatroskaMuxError> {
    config.limits.validate()?;
    if !(1..=1_000_000_000).contains(&config.timestamp_scale_ns) {
        return Err(MatroskaMuxError::Configuration);
    }
    if config.default_duration_ns == Some(0) {
        return Err(MatroskaMuxError::Configuration);
    }
    if samples.is_empty() {
        return Err(MatroskaMuxError::EmptyStream);
    }
    if samples.len() > config.limits.max_samples {
        return Err(MatroskaMuxError::Limit);
    }

    let codec_private = config.track.build_codec_private(&config.limits)?;

    // Phase 1: Validate every sample's NAL structure, keyframe honesty, DTS monotonicity,
    // and hard NAL/byte ceilings BEFORE allocating container output.
    let mut total_nals = 0usize;
    let mut prev_dts: Option<u64> = None;
    let mut sample_payload_lens = Vec::with_capacity(samples.len());
    for (idx, sample) in samples.iter().enumerate() {
        if let Some(dts) = sample.dts_ticks {
            if let Some(prev) = prev_dts
                && dts < prev
            {
                return Err(MatroskaMuxError::Timeline);
            }
            prev_dts = Some(dts);
        }
        if sample.nals.is_empty() {
            return Err(MatroskaMuxError::Layout);
        }
        total_nals = total_nals
            .checked_add(sample.nals.len())
            .ok_or(MatroskaMuxError::Limit)?;
        if total_nals > config.limits.max_nals {
            return Err(MatroskaMuxError::Limit);
        }
        let mut has_vcl = false;
        let mut has_idr = false;
        let mut payload_len = 0usize;
        for &nal in &sample.nals {
            if nal.is_empty() || u32::try_from(nal.len()).is_err() {
                return Err(MatroskaMuxError::Layout);
            }
            let (is_param, is_idr, is_vcl) = classify_nal(&config.track, nal)?;
            if is_param && !config.track.matches_param_set(nal) {
                return Err(MatroskaMuxError::ParameterSet);
            }
            has_idr |= is_idr;
            has_vcl |= is_vcl;
            payload_len = payload_len
                .checked_add(4)
                .and_then(|n| n.checked_add(nal.len()))
                .ok_or(MatroskaMuxError::Limit)?;
        }
        if !has_vcl {
            return Err(MatroskaMuxError::Layout);
        }
        if idx == 0 && (!sample.keyframe || !has_idr) {
            return Err(MatroskaMuxError::RandomAccessRequired);
        }
        if sample.keyframe && !has_idr {
            return Err(MatroskaMuxError::RandomAccessRequired);
        }
        sample_payload_lens.push(payload_len);
    }

    // Phase 2: Partition samples into bounded Clusters. Every keyframe opens a new Cluster so
    // CueClusterPosition lands directly on the keyframe's Cluster header.
    let mut cluster_ranges: Vec<std::ops::Range<usize>> = Vec::new();
    let mut cluster_start = 0usize;
    let mut cluster_min_pts = samples[0].pts_ticks;
    let mut cluster_max_pts = samples[0].pts_ticks;
    let mut cluster_bytes = sample_payload_lens[0];

    for idx in 1..samples.len() {
        let s = &samples[idx];
        let next_min = cluster_min_pts.min(s.pts_ticks);
        let next_max = cluster_max_pts.max(s.pts_ticks);
        let next_span = next_max.saturating_sub(next_min);
        let next_bytes = cluster_bytes.saturating_add(sample_payload_lens[idx] + 16);
        let must_split = s.keyframe
            || next_span > config.limits.max_cluster_span_ticks
            || next_span > i16::MAX as u64
            || next_bytes > config.limits.max_cluster_bytes;
        if must_split {
            cluster_ranges.push(cluster_start..idx);
            cluster_start = idx;
            cluster_min_pts = s.pts_ticks;
            cluster_max_pts = s.pts_ticks;
            cluster_bytes = sample_payload_lens[idx];
        } else {
            cluster_min_pts = next_min;
            cluster_max_pts = next_max;
            cluster_bytes = next_bytes;
        }
    }
    cluster_ranges.push(cluster_start..samples.len());

    // Phase 3: Build Info, Tracks, and Clusters payloads.
    let min_pts = samples.iter().map(|s| s.pts_ticks).min().unwrap_or(0);
    let max_pts = samples.iter().map(|s| s.pts_ticks).max().unwrap_or(0);
    let last_frame_ticks = config
        .default_duration_ns
        .map(|ns| ns.div_ceil(config.timestamp_scale_ns).max(1))
        .unwrap_or(1);
    let total_duration_ticks = max_pts
        .saturating_sub(min_pts)
        .saturating_add(last_frame_ticks);

    let info_elem = build_info_element(config.timestamp_scale_ns, total_duration_ticks)?;
    let tracks_elem = build_tracks_element(config, &codec_private)?;

    let mut cluster_elems: Vec<(Vec<u8>, Option<u64>)> = Vec::with_capacity(cluster_ranges.len());
    for range in cluster_ranges {
        let group = &samples[range];
        let cluster_ts = group
            .iter()
            .map(|s| s.pts_ticks)
            .min()
            .ok_or(MatroskaMuxError::Layout)?;
        let keyframe_cue_time = group.first().filter(|s| s.keyframe).map(|s| s.pts_ticks);
        let mut body = Vec::new();
        write_unsigned(&mut body, ID_CLUSTER_TIMESTAMP, cluster_ts)?;
        for sample in group {
            let rel = sample
                .pts_ticks
                .checked_sub(cluster_ts)
                .ok_or(MatroskaMuxError::Timeline)?;
            let rel_i16 = i16::try_from(rel).map_err(|_| MatroskaMuxError::Timeline)?;
            let block_payload_len = 4usize
                .checked_add(
                    sample
                        .nals
                        .iter()
                        .try_fold(0usize, |acc, n| acc.checked_add(4 + n.len()))
                        .ok_or(MatroskaMuxError::Limit)?,
                )
                .ok_or(MatroskaMuxError::Limit)?;
            write_header(&mut body, ID_SIMPLE_BLOCK, block_payload_len)?;
            body.push(0x81); // TrackNumber VINT = 1
            body.extend_from_slice(&rel_i16.to_be_bytes());
            body.push(if sample.keyframe { 0x80 } else { 0x00 }); // Flags: keyframe, unlaced
            for &nal in &sample.nals {
                let len = u32::try_from(nal.len()).map_err(|_| MatroskaMuxError::Layout)?;
                body.extend_from_slice(&len.to_be_bytes());
                body.extend_from_slice(nal);
            }
        }
        let mut cluster = Vec::new();
        write_element(&mut cluster, ID_CLUSTER, &body)?;
        cluster_elems.push((cluster, keyframe_cue_time));
    }

    // Phase 4: Exact Segment-relative layout with constant-size 3-entry SeekHead (68 bytes).
    let dummy_seek_head = build_seek_head(0, 0, 0)?;
    let info_offset = u64::try_from(dummy_seek_head.len()).map_err(|_| MatroskaMuxError::Limit)?;
    let tracks_offset = info_offset
        .checked_add(u64::try_from(info_elem.len()).map_err(|_| MatroskaMuxError::Limit)?)
        .ok_or(MatroskaMuxError::Limit)?;
    let mut cursor = tracks_offset
        .checked_add(u64::try_from(tracks_elem.len()).map_err(|_| MatroskaMuxError::Limit)?)
        .ok_or(MatroskaMuxError::Limit)?;

    let mut cluster_offsets = Vec::with_capacity(cluster_elems.len());
    let mut cue_points = Vec::new();
    for (cluster_bytes, keyframe_cue_time) in &cluster_elems {
        cluster_offsets.push(cursor);
        if let Some(cue_time_ticks) = *keyframe_cue_time {
            cue_points.push(MatroskaCuePoint {
                cue_time_ticks,
                track_number: 1,
                cluster_position: cursor,
            });
        }
        cursor = cursor
            .checked_add(u64::try_from(cluster_bytes.len()).map_err(|_| MatroskaMuxError::Limit)?)
            .ok_or(MatroskaMuxError::Limit)?;
    }
    let cues_offset = cursor;
    let cues_elem = build_cues_element(&cue_points)?;
    let seek_head_elem = build_seek_head(info_offset, tracks_offset, cues_offset)?;
    if seek_head_elem.len() != dummy_seek_head.len() {
        return Err(MatroskaMuxError::Layout);
    }

    let segment_body_len = usize::try_from(cues_offset)
        .ok()
        .and_then(|n| n.checked_add(cues_elem.len()))
        .ok_or(MatroskaMuxError::Limit)?;

    let ebml_elem = build_ebml_header()?;
    let mut seg_header = Vec::with_capacity(12);
    write_header(&mut seg_header, ID_SEGMENT, segment_body_len)?;
    let total_bytes = ebml_elem
        .len()
        .checked_add(seg_header.len())
        .and_then(|n| n.checked_add(segment_body_len))
        .ok_or(MatroskaMuxError::Limit)?;
    if total_bytes > config.limits.max_output_bytes {
        return Err(MatroskaMuxError::Limit);
    }

    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(total_bytes)
        .map_err(|_| MatroskaMuxError::Allocation)?;
    bytes.extend_from_slice(&ebml_elem);
    bytes.extend_from_slice(&seg_header);
    let segment_data_offset = bytes.len();
    bytes.extend_from_slice(&seek_head_elem);
    bytes.extend_from_slice(&info_elem);
    bytes.extend_from_slice(&tracks_elem);
    for (cluster_bytes, _) in &cluster_elems {
        bytes.extend_from_slice(cluster_bytes);
    }
    bytes.extend_from_slice(&cues_elem);

    Ok(MuxedMatroska {
        bytes,
        codec_private,
        segment_data_offset,
        cluster_offsets,
        cue_points,
        sample_count: samples.len(),
    })
}

/// Parses keyframe [`MatroskaCuePoint`] entries back out of a serialized `.mkv` buffer so
/// callers and verifiers can independently check every `CueClusterPosition`.
pub fn parse_cues_from_mkv(mkv: &[u8]) -> Result<Vec<MatroskaCuePoint>, MatroskaMuxError> {
    let (ebml_id, ebml_data, ebml_size) = read_ebml_header(mkv, 0)?;
    if ebml_id != 0x1A45_DFA3 {
        return Err(MatroskaMuxError::Layout);
    }
    let seg_start = ebml_data
        .checked_add(ebml_size)
        .filter(|&p| p <= mkv.len())
        .ok_or(MatroskaMuxError::Layout)?;
    let (seg_id, seg_data, seg_size) = read_ebml_header(mkv, seg_start)?;
    if seg_id != 0x1853_8067 {
        return Err(MatroskaMuxError::Layout);
    }
    let seg_end = seg_data
        .checked_add(seg_size)
        .filter(|&p| p <= mkv.len())
        .ok_or(MatroskaMuxError::Layout)?;

    let mut pos = seg_data;
    let mut cues = Vec::new();
    while pos < seg_end {
        let (id, data, size) = read_ebml_header(mkv, pos)?;
        let end = data
            .checked_add(size)
            .filter(|&p| p <= seg_end)
            .ok_or(MatroskaMuxError::Layout)?;
        if id == 0x1C53_BB6B {
            let mut cp = data;
            while cp < end {
                let (pid, pdata, psize) = read_ebml_header(mkv, cp)?;
                let pend = pdata
                    .checked_add(psize)
                    .filter(|&p| p <= end)
                    .ok_or(MatroskaMuxError::Layout)?;
                if pid == 0xBB {
                    cues.push(parse_cue_point(mkv, pdata, pend)?);
                }
                cp = pend;
            }
        }
        pos = end;
    }
    Ok(cues)
}

fn parse_cue_point(
    mkv: &[u8],
    start: usize,
    end: usize,
) -> Result<MatroskaCuePoint, MatroskaMuxError> {
    let mut pos = start;
    let mut cue_time = None;
    let mut track = None;
    let mut cluster_pos = None;
    while pos < end {
        let (id, data, size) = read_ebml_header(mkv, pos)?;
        let elem_end = data
            .checked_add(size)
            .filter(|&p| p <= end)
            .ok_or(MatroskaMuxError::Layout)?;
        match id {
            0xB3 => cue_time = Some(read_be_uint(&mkv[data..elem_end])?),
            0xB7 => {
                let mut tp = data;
                while tp < elem_end {
                    let (tid, tdata, tsize) = read_ebml_header(mkv, tp)?;
                    let tend = tdata
                        .checked_add(tsize)
                        .filter(|&p| p <= elem_end)
                        .ok_or(MatroskaMuxError::Layout)?;
                    match tid {
                        0xF7 => track = Some(read_be_uint(&mkv[tdata..tend])?),
                        0xF1 => cluster_pos = Some(read_be_uint(&mkv[tdata..tend])?),
                        _ => {}
                    }
                    tp = tend;
                }
            }
            _ => {}
        }
        pos = elem_end;
    }
    Ok(MatroskaCuePoint {
        cue_time_ticks: cue_time.ok_or(MatroskaMuxError::Layout)?,
        track_number: track.ok_or(MatroskaMuxError::Layout)?,
        cluster_position: cluster_pos.ok_or(MatroskaMuxError::Layout)?,
    })
}

fn read_be_uint(bytes: &[u8]) -> Result<u64, MatroskaMuxError> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(MatroskaMuxError::Layout);
    }
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

fn read_ebml_header(bytes: &[u8], offset: usize) -> Result<(u32, usize, usize), MatroskaMuxError> {
    let first = *bytes.get(offset).ok_or(MatroskaMuxError::Layout)?;
    let id_len = first.leading_zeros() as usize + 1;
    if id_len > 4 || offset + id_len > bytes.len() {
        return Err(MatroskaMuxError::Layout);
    }
    let mut id = 0u32;
    for &b in &bytes[offset..offset + id_len] {
        id = (id << 8) | u32::from(b);
    }
    let size_pos = offset + id_len;
    let sfirst = *bytes.get(size_pos).ok_or(MatroskaMuxError::Layout)?;
    let size_len = sfirst.leading_zeros() as usize + 1;
    if size_len > 8 || size_pos + size_len > bytes.len() {
        return Err(MatroskaMuxError::Layout);
    }
    let mask = if size_len == 8 {
        0u8
    } else {
        (1u8 << (8 - size_len)) - 1
    };
    let mut size = u64::from(sfirst & mask);
    for &b in &bytes[size_pos + 1..size_pos + size_len] {
        size = (size << 8) | u64::from(b);
    }
    let size_usize = usize::try_from(size).map_err(|_| MatroskaMuxError::Limit)?;
    Ok((id, size_pos + size_len, size_usize))
}

fn classify_nal(
    track: &CompressedVideoTrack,
    nal: &[u8],
) -> Result<(bool, bool, bool), MatroskaMuxError> {
    match track {
        CompressedVideoTrack::Avc { .. } => {
            if (nal[0] & 0x80) != 0 {
                return Err(MatroskaMuxError::Layout);
            }
            let kind = nal[0] & 0x1F;
            if kind == 0 {
                return Err(MatroskaMuxError::Layout);
            }
            Ok((matches!(kind, 7 | 8 | 13), kind == 5, matches!(kind, 1 | 5)))
        }
        CompressedVideoTrack::Hevc { .. } => {
            if nal.len() < 2 || (nal[0] & 0x80) != 0 || (nal[1] & 0x07) == 0 {
                return Err(MatroskaMuxError::Layout);
            }
            let kind = (nal[0] >> 1) & 0x3F;
            let is_irap = (16..=21).contains(&kind);
            Ok((matches!(kind, 32..=34), is_irap, is_irap || kind <= 9))
        }
    }
}

fn strip_emulation_prevention(raw: &[u8]) -> Result<Vec<u8>, MatroskaMuxError> {
    let mut out = Vec::with_capacity(raw.len());
    let mut zeros = 0u32;
    for &b in raw {
        if zeros == 2 && b == 0x03 {
            zeros = 0;
            continue;
        }
        out.push(b);
        if b == 0 {
            zeros = zeros.saturating_add(1);
        } else {
            zeros = 0;
        }
    }
    Ok(out)
}

fn build_ebml_header() -> Result<Vec<u8>, MatroskaMuxError> {
    let mut body = Vec::with_capacity(48);
    write_unsigned(&mut body, ID_EBML_VERSION, 1)?;
    write_unsigned(&mut body, ID_EBML_READ_VERSION, 1)?;
    write_unsigned(&mut body, ID_EBML_MAX_ID_LEN, 4)?;
    write_unsigned(&mut body, ID_EBML_MAX_SIZE_LEN, 8)?;
    write_element(&mut body, ID_DOC_TYPE, b"matroska")?;
    write_unsigned(&mut body, ID_DOC_TYPE_VERSION, 4)?;
    write_unsigned(&mut body, ID_DOC_TYPE_READ_VERSION, 2)?;
    let mut elem = Vec::with_capacity(body.len() + 8);
    write_element(&mut elem, ID_EBML, &body)?;
    Ok(elem)
}

fn build_seek_head(
    info_offset: u64,
    tracks_offset: u64,
    cues_offset: u64,
) -> Result<Vec<u8>, MatroskaMuxError> {
    let mut body = Vec::with_capacity(64);
    for (id, offset) in [
        (ID_INFO, info_offset),
        (ID_TRACKS, tracks_offset),
        (ID_CUES, cues_offset),
    ] {
        let mut entry = Vec::with_capacity(20);
        write_element(&mut entry, ID_SEEK_ID, id)?;
        // Fixed 8-byte big-endian SeekPosition keeps SeekHead byte length invariant.
        write_element(&mut entry, ID_SEEK_POSITION, &offset.to_be_bytes())?;
        write_element(&mut body, ID_SEEK, &entry)?;
    }
    let mut elem = Vec::with_capacity(body.len() + 8);
    write_element(&mut elem, ID_SEEK_HEAD, &body)?;
    Ok(elem)
}

fn build_info_element(
    timestamp_scale_ns: u64,
    duration_ticks: u64,
) -> Result<Vec<u8>, MatroskaMuxError> {
    let mut body = Vec::with_capacity(80);
    write_unsigned(&mut body, ID_TIMESTAMP_SCALE, timestamp_scale_ns)?;
    write_element(
        &mut body,
        ID_DURATION,
        &(duration_ticks as f64).to_be_bytes(),
    )?;
    write_element(&mut body, ID_MUXING_APP, b"fss-container")?;
    write_element(
        &mut body,
        ID_WRITING_APP,
        b"fss-container-matroska-avc-hevc",
    )?;
    let mut elem = Vec::with_capacity(body.len() + 8);
    write_element(&mut elem, ID_INFO, &body)?;
    Ok(elem)
}

fn build_tracks_element(
    config: &MatroskaAvcHevcConfig,
    codec_private: &[u8],
) -> Result<Vec<u8>, MatroskaMuxError> {
    let [width, height] = config.track.dimensions();
    let mut video = Vec::with_capacity(16);
    write_unsigned(&mut video, ID_PIXEL_WIDTH, u64::from(width))?;
    write_unsigned(&mut video, ID_PIXEL_HEIGHT, u64::from(height))?;

    let mut entry = Vec::with_capacity(64 + codec_private.len());
    write_unsigned(&mut entry, ID_TRACK_NUMBER, 1)?;
    write_unsigned(&mut entry, ID_TRACK_UID, 1)?;
    write_unsigned(&mut entry, ID_TRACK_TYPE, 1)?;
    write_unsigned(&mut entry, ID_FLAG_LACING, 0)?;
    if let Some(default_duration_ns) = config.default_duration_ns {
        write_unsigned(&mut entry, ID_DEFAULT_DURATION, default_duration_ns)?;
    }
    write_element(&mut entry, ID_CODEC_ID, config.track.codec_id().as_bytes())?;
    write_element(&mut entry, ID_CODEC_PRIVATE, codec_private)?;
    write_element(&mut entry, ID_VIDEO, &video)?;

    let mut tracks_body = Vec::with_capacity(entry.len() + 8);
    write_element(&mut tracks_body, ID_TRACK_ENTRY, &entry)?;
    let mut elem = Vec::with_capacity(tracks_body.len() + 8);
    write_element(&mut elem, ID_TRACKS, &tracks_body)?;
    Ok(elem)
}

fn build_cues_element(cue_points: &[MatroskaCuePoint]) -> Result<Vec<u8>, MatroskaMuxError> {
    let mut body = Vec::with_capacity(cue_points.len() * 24);
    for cue in cue_points {
        let mut pos_body = Vec::with_capacity(16);
        write_unsigned(&mut pos_body, ID_CUE_TRACK, cue.track_number)?;
        write_unsigned(&mut pos_body, ID_CUE_CLUSTER_POSITION, cue.cluster_position)?;

        let mut point_body = Vec::with_capacity(24);
        write_unsigned(&mut point_body, ID_CUE_TIME, cue.cue_time_ticks)?;
        write_element(&mut point_body, ID_CUE_TRACK_POSITIONS, &pos_body)?;
        write_element(&mut body, ID_CUE_POINT, &point_body)?;
    }
    let mut elem = Vec::with_capacity(body.len() + 8);
    write_element(&mut elem, ID_CUES, &body)?;
    Ok(elem)
}

fn size_width(size: usize) -> Result<usize, MatroskaMuxError> {
    let size = u64::try_from(size).map_err(|_| MatroskaMuxError::Limit)?;
    for width in 1..=8 {
        if size < (1_u64 << (7 * width)) - 1 {
            return Ok(width);
        }
    }
    Err(MatroskaMuxError::Limit)
}

fn write_header(out: &mut Vec<u8>, id: &[u8], size: usize) -> Result<(), MatroskaMuxError> {
    out.extend_from_slice(id);
    let width = size_width(size)?;
    let value = u64::try_from(size).map_err(|_| MatroskaMuxError::Limit)?;
    let encoded = ((1_u64 << (7 * width)) | value).to_be_bytes();
    out.extend_from_slice(&encoded[8 - width..]);
    Ok(())
}

fn write_element(out: &mut Vec<u8>, id: &[u8], value: &[u8]) -> Result<(), MatroskaMuxError> {
    write_header(out, id, value.len())?;
    out.extend_from_slice(value);
    Ok(())
}

fn write_unsigned(out: &mut Vec<u8>, id: &[u8], value: u64) -> Result<(), MatroskaMuxError> {
    let width = ((u64::BITS - value.leading_zeros()) as usize)
        .div_ceil(8)
        .max(1);
    let encoded = value.to_be_bytes();
    write_element(out, id, &encoded[8 - width..])
}
