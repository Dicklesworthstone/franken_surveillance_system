#![forbid(unsafe_code)]
//! Deterministic CMAF (`styp` + `moof` + `mdat`) media-segment framing and bounded stream assembly
//! over [`AvcMuxer`] / [`HevcMuxer`] and [`crate::demux::AvcMp4`] (FSS-115).
//!
//! Preserves all existing `AvcMuxer` and `HevcMuxer` initialization and fragment bytes bit-for-bit,
//! adds deterministic ISO/IEC 23000-19 `styp` framing, canonical segment receipts
//! (`fss.cmaf_segment_receipt.v1`), transactional stream assembly, and direct round-trip reader
//! verification without introducing ambient I/O, network state, or decoder dependencies.

use std::ops::Range;

use fss_core::{CanonicalEncoder, ContentDigest};

use crate::boxes::Writer;
use crate::demux::{AvcMp4, DemuxError, DemuxLimits, VideoCodec};
use crate::{AvcFragment, HevcFragment, Mp4Error, Mp4Limits};

/// Canonical digest domain for deterministic CMAF segment receipts (FSS-115).
pub const CMAF_SEGMENT_RECEIPT_DOMAIN: &str = "fss.cmaf_segment_receipt.v1";

/// ISO/IEC 23000-19 CMAF media-segment major brand.
pub const CMAF_MAJOR_BRAND: [u8; 4] = *b"cmf2";

/// Compatible brands emitted for AVC (`avc1`) CMAF media segments.
pub const CMAF_COMPATIBLE_BRANDS_AVC: [[u8; 4]; 4] = [*b"cmfc", *b"iso6", *b"msdh", *b"avc1"];

/// Compatible brands emitted for HEVC (`hev1`) CMAF media segments.
pub const CMAF_COMPATIBLE_BRANDS_HEVC: [[u8; 4]; 4] = [*b"cmfc", *b"iso6", *b"msdh", *b"hev1"];

/// Hard upper bound on a single `styp` box length in bytes.
pub const MAX_CMAF_STYP_BYTES: usize = 64;

/// Hard upper bound on CMAF segments assembled into one bounded byte stream.
pub const MAX_CMAF_SEGMENTS_PER_STREAM: usize = 4_096;

/// Hard upper bound on total assembled CMAF byte stream size (256 MiB).
pub const MAX_CMAF_STREAM_BYTES: usize = 256 * 1024 * 1024;

/// Video sample-entry profile carried by a deterministic CMAF track.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CmafTrackProfile {
    /// H.264 / AVC single-track `avc1` profile.
    Avc1,
    /// H.265 / HEVC single-track `hev1` profile.
    Hev1,
}

impl CmafTrackProfile {
    /// Stable lowercase spelling for canonical digests and structured logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Avc1 => "avc1",
            Self::Hev1 => "hev1",
        }
    }

    /// Corresponding demuxer [`VideoCodec`].
    #[must_use]
    pub const fn codec(self) -> VideoCodec {
        match self {
            Self::Avc1 => VideoCodec::Avc,
            Self::Hev1 => VideoCodec::Hevc,
        }
    }

    /// Compatible brand list emitted inside this profile's `styp` box.
    #[must_use]
    pub const fn compatible_brands(self) -> [[u8; 4]; 4] {
        match self {
            Self::Avc1 => CMAF_COMPATIBLE_BRANDS_AVC,
            Self::Hev1 => CMAF_COMPATIBLE_BRANDS_HEVC,
        }
    }
}

/// Parsed fields of one ISO BMFF `styp` segment-type box.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CmafSegmentHeader {
    /// Four-byte major brand (e.g. `cmf2`).
    pub major_brand: [u8; 4],
    /// Minor version field.
    pub minor_version: u32,
    /// Ordered four-byte compatible brands.
    pub compatible_brands: Vec<[u8; 4]>,
    /// Total byte length of the `styp` box including its 8-byte header.
    pub box_len: usize,
}

/// Inspects a leading `styp` box from `bytes`, verifying exact ISO BMFF box framing and bounds.
pub fn inspect_styp(bytes: &[u8]) -> Result<CmafSegmentHeader, DemuxError> {
    if bytes.len() < 16 {
        return Err(DemuxError::Truncated);
    }
    let size = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if &bytes[4..8] != b"styp" {
        return Err(DemuxError::MissingBox(*b"styp"));
    }
    if size < 16 || !(size - 16).is_multiple_of(4) {
        return Err(DemuxError::Layout);
    }
    if size > MAX_CMAF_STYP_BYTES {
        return Err(DemuxError::Limit);
    }
    if bytes.len() < size {
        return Err(DemuxError::Truncated);
    }
    let major_brand: [u8; 4] = bytes[8..12].try_into().map_err(|_| DemuxError::Layout)?;
    let minor_version = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let mut compatible_brands = Vec::with_capacity((size - 16) / 4);
    let mut at = 16;
    while at < size {
        let brand: [u8; 4] = bytes[at..at + 4]
            .try_into()
            .map_err(|_| DemuxError::Layout)?;
        compatible_brands.push(brand);
        at += 4;
    }
    Ok(CmafSegmentHeader {
        major_brand,
        minor_version,
        compatible_brands,
        box_len: size,
    })
}

/// Canonical evidence receipt for one deterministic CMAF media segment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CmafSegmentReceipt {
    /// Track coding profile (`avc1` or `hev1`).
    pub profile: CmafTrackProfile,
    /// Strictly positive movie-fragment sequence number (`mfhd`).
    pub sequence: u32,
    /// Byte length of the leading `styp` box.
    pub styp_bytes: usize,
    /// Byte length of the `moof` + `mdat` fragment body.
    pub fragment_bytes: usize,
    /// Number of samples carried in the fragment.
    pub sample_count: usize,
    /// First sample decode time in track ticks.
    pub first_decode_time: u64,
    /// Total duration of all samples in this fragment in track ticks.
    pub duration_ticks: u64,
    /// Explicit gap before this fragment when discontinuous from its predecessor.
    pub timeline_gap: Option<Range<u64>>,
    /// Exact SHA-256 of the complete serialized CMAF segment bytes (`styp` + `moof` + `mdat`).
    pub payload_digest: ContentDigest,
    /// Canonical domain-separated receipt digest (`fss.cmaf_segment_receipt.v1`).
    pub receipt_digest: ContentDigest,
}

impl CmafSegmentReceipt {
    /// Computes the domain-separated SHA-256 receipt digest over all typed segment metadata.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(CMAF_SEGMENT_RECEIPT_DOMAIN);
        enc.text(self.profile.as_str());
        enc.u32(self.sequence);
        enc.u64(self.styp_bytes as u64);
        enc.u64(self.fragment_bytes as u64);
        enc.u64(self.sample_count as u64);
        enc.u64(self.first_decode_time);
        enc.u64(self.duration_ticks);
        match &self.timeline_gap {
            Some(gap) => {
                enc.bool(true);
                enc.u64(gap.start);
                enc.u64(gap.end);
            }
            None => enc.bool(false),
        }
        enc.digest(self.payload_digest);
        ContentDigest::sha256(&enc.finish())
    }

    /// Formats one secret-free JSON-lines diagnostic record for E2E qualification logs.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro_cmd: &str) -> String {
        let gap_json = match &self.timeline_gap {
            Some(g) => format!("{{\"start\":{},\"end\":{}}}", g.start, g.end),
            None => "null".to_owned(),
        };
        format!(
            concat!(
                "{{\"schema\":\"{}\",\"scenario\":\"{}\",\"profile\":\"{}\",",
                "\"sequence\":{},\"stypBytes\":{},\"fragmentBytes\":{},",
                "\"sampleCount\":{},\"firstDecodeTime\":{},\"durationTicks\":{},",
                "\"timelineGap\":{},\"payloadDigest\":\"{}\",\"receiptDigest\":\"{}\",",
                "\"repro\":\"{}\"}}"
            ),
            CMAF_SEGMENT_RECEIPT_DOMAIN,
            json_escape(scenario),
            self.profile.as_str(),
            self.sequence,
            self.styp_bytes,
            self.fragment_bytes,
            self.sample_count,
            self.first_decode_time,
            self.duration_ticks,
            gap_json,
            self.payload_digest,
            self.receipt_digest,
            json_escape(repro_cmd),
        )
    }
}

/// Immutable deterministic CMAF media segment (`styp` + `moof` + `mdat`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CmafSegment {
    profile: CmafTrackProfile,
    sequence: u32,
    styp_range: Range<usize>,
    fragment_range: Range<usize>,
    bytes: Vec<u8>,
    receipt: CmafSegmentReceipt,
}

impl CmafSegment {
    /// Wraps an immutable [`AvcFragment`] with a deterministic `styp` box under `limits`.
    pub fn from_avc_fragment(fragment: &AvcFragment, limits: Mp4Limits) -> Result<Self, Mp4Error> {
        let samples = fragment.samples();
        let first = samples.first().ok_or(Mp4Error::Limit)?;
        let duration_ticks = samples
            .iter()
            .try_fold(0_u64, |acc, s| acc.checked_add(u64::from(s.duration)))
            .ok_or(Mp4Error::Timeline)?;
        Self::build(
            CmafTrackProfile::Avc1,
            fragment.sequence(),
            fragment.bytes(),
            samples.len(),
            first.decode_time,
            duration_ticks,
            fragment.timeline_gap(),
            limits,
        )
    }

    /// Wraps an immutable [`HevcFragment`] with a deterministic `styp` box under `limits`.
    pub fn from_hevc_fragment(
        fragment: &HevcFragment,
        limits: Mp4Limits,
    ) -> Result<Self, Mp4Error> {
        let samples = fragment.samples();
        let first = samples.first().ok_or(Mp4Error::Limit)?;
        let duration_ticks = samples
            .iter()
            .try_fold(0_u64, |acc, s| acc.checked_add(u64::from(s.duration)))
            .ok_or(Mp4Error::Timeline)?;
        Self::build(
            CmafTrackProfile::Hev1,
            fragment.sequence(),
            fragment.bytes(),
            samples.len(),
            first.decode_time,
            duration_ticks,
            fragment.timeline_gap(),
            limits,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        profile: CmafTrackProfile,
        sequence: u32,
        fragment_bytes: &[u8],
        sample_count: usize,
        first_decode_time: u64,
        duration_ticks: u64,
        timeline_gap: Option<Range<u64>>,
        limits: Mp4Limits,
    ) -> Result<Self, Mp4Error> {
        limits.validate()?;
        if sequence == 0 || sample_count == 0 || fragment_bytes.is_empty() {
            return Err(Mp4Error::Layout);
        }
        let styp_bytes = build_styp(profile)?;
        let total_len = styp_bytes
            .len()
            .checked_add(fragment_bytes.len())
            .ok_or(Mp4Error::Limit)?;
        if total_len > limits.max_fragment_bytes {
            return Err(Mp4Error::Limit);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(total_len)
            .map_err(|_| Mp4Error::Allocation)?;
        bytes.extend_from_slice(&styp_bytes);
        bytes.extend_from_slice(fragment_bytes);

        let styp_range = 0..styp_bytes.len();
        let fragment_range = styp_bytes.len()..total_len;
        let payload_digest = ContentDigest::sha256(&bytes);
        let mut receipt = CmafSegmentReceipt {
            profile,
            sequence,
            styp_bytes: styp_range.len(),
            fragment_bytes: fragment_range.len(),
            sample_count,
            first_decode_time,
            duration_ticks,
            timeline_gap,
            payload_digest,
            receipt_digest: ContentDigest::sha256(b"unsealed-cmaf-receipt"),
        };
        receipt.receipt_digest = receipt.compute_digest();

        Ok(Self {
            profile,
            sequence,
            styp_range,
            fragment_range,
            bytes,
            receipt,
        })
    }

    /// Track profile (`avc1` or `hev1`).
    #[must_use]
    pub const fn profile(&self) -> CmafTrackProfile {
        self.profile
    }

    /// Movie fragment sequence number.
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Complete serialized CMAF media segment bytes (`styp` + `moof` + `mdat`).
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Byte range of the leading `styp` box.
    #[must_use]
    pub fn styp_range(&self) -> Range<usize> {
        self.styp_range.clone()
    }

    /// Byte range of the verbatim `moof` + `mdat` fragment body.
    #[must_use]
    pub fn fragment_range(&self) -> Range<usize> {
        self.fragment_range.clone()
    }

    /// Canonical segment evidence receipt.
    #[must_use]
    pub const fn receipt(&self) -> &CmafSegmentReceipt {
        &self.receipt
    }
}

fn build_styp(profile: CmafTrackProfile) -> Result<Vec<u8>, Mp4Error> {
    let mut w = Writer::new(MAX_CMAF_STYP_BYTES, 32)?;
    let styp = w.start(b"styp")?;
    w.put(&CMAF_MAJOR_BRAND)?;
    w.u32(0)?;
    for brand in profile.compatible_brands() {
        w.put(&brand)?;
    }
    w.end(styp)?;
    Ok(w.data)
}

/// Transactional, bounded CMAF byte-stream assembler (`init` + ordered `CmafSegment`s).
///
/// Refusals never mutate stream bytes, sequence cursors, or segment receipts.
#[derive(Clone, Debug)]
pub struct CmafStreamAssembler {
    profile: CmafTrackProfile,
    max_segments: usize,
    max_stream_bytes: usize,
    init_len: usize,
    bytes: Vec<u8>,
    last_sequence: Option<u32>,
    next_expected_dts: Option<u64>,
    receipts: Vec<CmafSegmentReceipt>,
}

impl CmafStreamAssembler {
    /// Creates an assembler initialized with an immutable `ftyp` + `moov` header.
    pub fn new(
        profile: CmafTrackProfile,
        initialization_bytes: &[u8],
        max_segments: usize,
        max_stream_bytes: usize,
    ) -> Result<Self, Mp4Error> {
        if initialization_bytes.len() < 16
            || max_segments == 0
            || max_segments > MAX_CMAF_SEGMENTS_PER_STREAM
            || max_stream_bytes < initialization_bytes.len()
            || max_stream_bytes > MAX_CMAF_STREAM_BYTES
        {
            return Err(Mp4Error::Configuration);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(initialization_bytes.len())
            .map_err(|_| Mp4Error::Allocation)?;
        bytes.extend_from_slice(initialization_bytes);
        Ok(Self {
            profile,
            max_segments,
            max_stream_bytes,
            init_len: initialization_bytes.len(),
            bytes,
            last_sequence: None,
            next_expected_dts: None,
            receipts: Vec::new(),
        })
    }

    /// Appends one validated [`CmafSegment`], refusing profile drift, duplicate/rewound sequence,
    /// timeline rewind, or capacity exhaustion transactionally.
    pub fn push_segment(&mut self, segment: &CmafSegment) -> Result<(), Mp4Error> {
        if segment.profile() != self.profile {
            return Err(Mp4Error::StreamMismatch);
        }
        if self.receipts.len() >= self.max_segments {
            return Err(Mp4Error::Limit);
        }
        if let Some(prev_seq) = self.last_sequence
            && segment.sequence() <= prev_seq
        {
            return Err(Mp4Error::SequenceExhausted);
        }
        let r = segment.receipt();
        if let Some(expected_dts) = self.next_expected_dts
            && r.first_decode_time < expected_dts
        {
            return Err(Mp4Error::Timeline);
        }
        let end_dts = r
            .first_decode_time
            .checked_add(r.duration_ticks)
            .ok_or(Mp4Error::Timeline)?;
        let new_len = self
            .bytes
            .len()
            .checked_add(segment.bytes().len())
            .ok_or(Mp4Error::Limit)?;
        if new_len > self.max_stream_bytes {
            return Err(Mp4Error::Limit);
        }

        self.bytes
            .try_reserve(segment.bytes().len())
            .map_err(|_| Mp4Error::Allocation)?;
        self.bytes.extend_from_slice(segment.bytes());
        self.last_sequence = Some(segment.sequence());
        self.next_expected_dts = Some(end_dts);
        self.receipts.push(r.clone());
        Ok(())
    }

    /// Track profile.
    #[must_use]
    pub const fn profile(&self) -> CmafTrackProfile {
        self.profile
    }

    /// Length of the leading initialization header (`ftyp` + `moov`).
    #[must_use]
    pub const fn init_len(&self) -> usize {
        self.init_len
    }

    /// Complete assembled byte stream (`ftyp` + `moov` + ordered `styp`/`moof`/`mdat` segments).
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Exact SHA-256 digest of the complete assembled byte stream.
    #[must_use]
    pub fn stream_digest(&self) -> ContentDigest {
        ContentDigest::sha256(&self.bytes)
    }

    /// Ordered segment receipts admitted into this stream.
    #[must_use]
    pub fn receipts(&self) -> &[CmafSegmentReceipt] {
        &self.receipts
    }

    /// Parses the assembled stream through the native [`AvcMp4`] fragmented reader.
    pub fn parse_reader(&self, limits: DemuxLimits) -> Result<AvcMp4<'_>, DemuxError> {
        AvcMp4::parse(&self.bytes, None, limits)
    }

    /// Parses the assembled stream with cooperative cancellation checkpoints.
    pub fn parse_reader_with_checkpoint<'a>(
        &'a self,
        limits: DemuxLimits,
        check: &mut dyn FnMut() -> Result<(), DemuxError>,
    ) -> Result<AvcMp4<'a>, DemuxError> {
        AvcMp4::parse_with_checkpoint(&self.bytes, None, limits, check)
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}
