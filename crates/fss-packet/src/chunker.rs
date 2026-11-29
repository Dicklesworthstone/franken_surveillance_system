#![forbid(unsafe_code)]
//! Bounded, deterministic keyframe-aware AVC/HEVC streaming chunker (FSS-056).
//!
//! Buffers verified, source-linked AVC (`AvcPictureGroup`) or HEVC (`HevcPictureGroup`) pictures
//! under strict pre-allocation, duration, sample-count, NAL-count, byte, and source-span ceilings,
//! cutting chunks **only** on verified random-access keyframes (AVC IDR; HEVC closed-GOP IDR 19/20)
//! once target duration or chunk-capacity thresholds are reached or a timeline gap occurs.
//!
//! ## Architectural guarantees
//! - **Dependency-free pure Rust:** `#![forbid(unsafe_code)]`, zero external crates, zero ambient
//!   I/O, clocks, locks, or background tasks.
//! - **Transactional refusals:** Every push/flush validates generation lease, cancellation, stream
//!   identity, parameter sets, verified boundaries, timeline monotonicity, source-span ordering,
//!   and resource ceilings before mutating any internal cursor or buffer.
//! - **No silent dropping or mid-GOP splits:** Leading non-keyframe pictures either fail closed
//!   (`LeadingNonKeyframePolicy::Refuse`) or produce an explicit canonical
//!   [`PreKeyframeOmissionReceipt`] (`LeadingNonKeyframePolicy::ExplicitOmissionReceipt`).
//!   Oversized GOPs fail closed with [`ChunkerError::GopBudgetExceeded`] rather than cutting on a
//!   non-keyframe.
//! - **INV-010 provenance guard:** Every [`KeyframeChunk`] and [`KeyframeChunkReceipt`] exposes
//!   `may_claim_source_evidence() == false`: chunking is a derived grouping boundary and never
//!   inherits retained source-evidence custody, decoder certification, or archive publication.

use std::fmt;
use std::ops::Range;

use crate::StreamKey;
use crate::avc::{AvcBoundary, AvcPictureGroup, AvcPps, AvcSps};
use crate::hevc::{HevcBoundary, HevcConfiguration, HevcPictureGroup};

/// Canonical digest domain for keyframe-aware chunk receipts (FSS-056).
pub const KEYFRAME_CHUNK_RECEIPT_DOMAIN: &str = "fss.keyframe_chunk_receipt.v1";

/// Canonical digest domain for explicit pre-keyframe omission receipts (FSS-056).
pub const PRE_KEYFRAME_OMISSION_RECEIPT_DOMAIN: &str = "fss.pre_keyframe_omission_receipt.v1";

/// Canonical digest domain for explicit cancelled-drain receipts (FSS-056).
pub const CANCELLED_DRAIN_RECEIPT_DOMAIN: &str = "fss.chunker_cancelled_drain_receipt.v1";

/// Hard upper bound on samples per emitted chunk (aligned with `Mp4Limits`).
pub const MAX_CHUNK_SAMPLES: usize = 4_096;

/// Hard upper bound on NAL units per emitted chunk (aligned with `Mp4Limits`).
pub const MAX_CHUNK_NALS: usize = 65_536;

/// Hard upper bound on source-copy spans per emitted chunk (aligned with `Mp4Limits`).
pub const MAX_CHUNK_SOURCE_SPANS: usize = 262_144;

/// Hard upper bound on payload bytes per emitted chunk (128 MiB).
pub const MAX_CHUNK_BYTES: usize = 128 * 1_024 * 1_024;

/// Hard upper bound on chunk duration in track ticks (preventing overflow/unbounded buffering).
pub const MAX_CHUNK_DURATION_TICKS: u64 = 3_600 * 90_000;

/// Codec domain chunked by a keyframe-aware chunker.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ChunkerCodec {
    /// H.264 / AVC closed-GOP IDR-led chunks.
    Avc,
    /// H.265 / HEVC closed-GOP IDR (NAL types 19/20) chunks.
    Hevc,
}

impl ChunkerCodec {
    /// Stable lowercase spelling for canonical receipts and structured logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Avc => "h264",
            Self::Hevc => "h265",
        }
    }
}

/// Explicit policy for pictures arriving before the first verified random-access keyframe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeadingNonKeyframePolicy {
    /// Fail closed with [`ChunkerError::RandomAccessRequired`] without advancing state.
    Refuse,
    /// Explicitly refuse inclusion in any chunk while emitting a canonical
    /// [`PreKeyframeOmissionReceipt`] recording the exact omitted interval and source cursor.
    ExplicitOmissionReceipt,
}

/// Hard resource and segmentation policy for a keyframe-aware chunker.
///
/// Invalid policies fail closed rather than silently clamping or widening bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChunkerPolicy {
    /// Desired chunk duration in track ticks; once buffered duration reaches or exceeds this
    /// target, the next verified keyframe cuts and emits the buffered chunk.
    pub target_duration_ticks: u64,
    /// Hard maximum duration in track ticks for a single buffered chunk/GOP.
    pub max_duration_ticks: u64,
    /// Hard maximum pictures buffered in a single chunk, in `1..=MAX_CHUNK_SAMPLES`.
    pub max_samples_per_chunk: usize,
    /// Hard maximum sum of NAL payload bytes in a single chunk, in `1..=MAX_CHUNK_BYTES`.
    pub max_bytes_per_chunk: usize,
    /// Hard maximum NAL units in a single chunk, in `1..=MAX_CHUNK_NALS`.
    pub max_nals_per_chunk: usize,
    /// Hard maximum source-copy spans in a single chunk, in `1..=MAX_CHUNK_SOURCE_SPANS`.
    pub max_source_spans_per_chunk: usize,
    /// Handling of leading non-keyframe pictures prior to the first random-access keyframe.
    pub leading_non_keyframe: LeadingNonKeyframePolicy,
}

impl Default for ChunkerPolicy {
    fn default() -> Self {
        Self {
            target_duration_ticks: 2 * 90_000,
            max_duration_ticks: 10 * 90_000,
            max_samples_per_chunk: 256,
            max_bytes_per_chunk: 32 * 1_024 * 1_024,
            max_nals_per_chunk: 16_384,
            max_source_spans_per_chunk: 16_384,
            leading_non_keyframe: LeadingNonKeyframePolicy::Refuse,
        }
    }
}

impl ChunkerPolicy {
    /// Validates every policy bound fail-closed without clamping.
    ///
    /// # Errors
    /// Returns [`ChunkerError::Configuration`] when any limit is zero, inverted, or exceeds the
    /// hard crate ceiling.
    pub const fn validate(self) -> Result<(), ChunkerError> {
        if self.target_duration_ticks == 0
            || self.max_duration_ticks == 0
            || self.target_duration_ticks > self.max_duration_ticks
            || self.max_duration_ticks > MAX_CHUNK_DURATION_TICKS
            || self.max_samples_per_chunk == 0
            || self.max_samples_per_chunk > MAX_CHUNK_SAMPLES
            || self.max_bytes_per_chunk == 0
            || self.max_bytes_per_chunk > MAX_CHUNK_BYTES
            || self.max_nals_per_chunk == 0
            || self.max_nals_per_chunk > MAX_CHUNK_NALS
            || self.max_source_spans_per_chunk == 0
            || self.max_source_spans_per_chunk > MAX_CHUNK_SOURCE_SPANS
        {
            return Err(ChunkerError::Configuration);
        }
        Ok(())
    }
}

/// Immutable stream/generation lease pinning a chunker to one owner stream epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChunkerGenerationLease {
    stream_key: StreamKey,
}

impl ChunkerGenerationLease {
    /// Constructs a validated generation lease with non-zero ingress and generation identifiers.
    ///
    /// # Errors
    /// Returns [`ChunkerError::Configuration`] if `stream_key.ingress == 0` or
    /// `stream_key.generation == 0`.
    pub const fn new(stream_key: StreamKey) -> Result<Self, ChunkerError> {
        if stream_key.ingress == 0 || stream_key.generation == 0 {
            return Err(ChunkerError::Configuration);
        }
        Ok(Self { stream_key })
    }

    /// Pinned owner stream key (`ingress`, `generation`, `ssrc`).
    #[must_use]
    pub const fn stream_key(self) -> StreamKey {
        self.stream_key
    }

    /// Pinned non-zero stream generation.
    #[must_use]
    pub const fn generation(self) -> u64 {
        self.stream_key.generation
    }
}

/// Explicit lifecycle state of a keyframe-aware chunker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChunkerState {
    /// Accepting timed pictures under policy and generation bounds.
    Active,
    /// Cooperative cancellation was observed; forward pushes are refused until explicit drain.
    Cancelled,
    /// Explicitly flushed at EOS or drained after cancellation; terminal state.
    Drained,
    /// Quarantined due to an explicit operator/invariant fault; terminal fail-closed state.
    Quarantined,
}

impl ChunkerState {
    /// Stable lowercase spelling for structured logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Cancelled => "cancelled",
            Self::Drained => "drained",
            Self::Quarantined => "quarantined",
        }
    }
}

/// Payload-free, retry-safe, fail-closed refusal categories for keyframe-aware chunking.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChunkerError {
    /// Invalid policy, stream key, generation lease, or track configuration.
    Configuration,
    /// Caller's active generation differed from the leased generation before or after an op.
    StaleGeneration {
        /// Generation pinned by the chunker lease.
        leased: u64,
        /// Active generation observed from the caller.
        current: u64,
    },
    /// Cooperative cancellation was requested; explicit drain is required.
    Cancelled,
    /// Chunker is already drained (terminal); open a fresh chunker for new streams.
    AlreadyDrained,
    /// Chunker is quarantined after an invariant failure; no further output may be admitted.
    Quarantined,
    /// Unsupported picture or codec profile/layer syntax (e.g. interlaced AVC or open-GOP HEVC).
    UnsupportedFormat,
    /// Picture parameter sets do not match the pinned stream configuration.
    ParameterSetMismatch,
    /// Input picture belongs to a different owner stream key/SSRC/generation.
    StreamMismatch,
    /// Leading non-keyframe picture refused under `LeadingNonKeyframePolicy::Refuse`.
    RandomAccessRequired,
    /// Picture lacks a verified boundary or first-slice/first-macroblock witness.
    UnverifiedPicture,
    /// Picture declares an upstream ingress discontinuity (`discontinuity_before()`).
    Discontinuity,
    /// Zero duration, backward DTS, PTS underflow/overflow, or duration arithmetic overflow.
    Timeline,
    /// Non-contiguous timeline gap arrived on a non-keyframe (cannot split mid-GOP).
    TimelineGapMidGop,
    /// Original RTP source-copy spans are absent, empty, overlapping, or move backwards.
    SourceOrder,
    /// Single GOP or single sample exceeds configured duration, sample, byte, NAL, or span budget.
    GopBudgetExceeded,
    /// Chunk sequence numbers (`1..=u32::MAX`) are exhausted; never silently wraps to zero.
    SequenceExhausted,
    /// Fallible bounded allocation refused.
    Allocation,
}

impl fmt::Display for ChunkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "keyframe chunker refusal: {self:?}")
    }
}

impl std::error::Error for ChunkerError {}

/// One owned picture paired with explicit owner-supplied track timing.
#[derive(Debug, Eq, PartialEq)]
pub struct ChunkSample<P> {
    /// Source-linked picture group (`AvcPictureGroup` or `HevcPictureGroup`).
    pub picture: P,
    /// Decode time in positive caller-owned track ticks.
    pub decode_time: u64,
    /// Strictly positive sample duration in track ticks.
    pub duration: u32,
    /// Signed presentation-minus-decode offset preserving B-picture reordering.
    pub composition_offset: i32,
}

impl<P> ChunkSample<P> {
    /// Checked presentation time (`decode_time + composition_offset`).
    ///
    /// # Errors
    /// Returns [`ChunkerError::Timeline`] on underflow or overflow.
    pub const fn presentation_time(&self) -> Result<u64, ChunkerError> {
        match self
            .decode_time
            .checked_add_signed(self.composition_offset as i64)
        {
            Some(pts) => Ok(pts),
            None => Err(ChunkerError::Timeline),
        }
    }

    /// Checked end decode time (`decode_time + duration`).
    ///
    /// # Errors
    /// Returns [`ChunkerError::Timeline`] if `duration == 0` or addition overflows.
    pub const fn end_decode_time(&self) -> Result<u64, ChunkerError> {
        if self.duration == 0 {
            return Err(ChunkerError::Timeline);
        }
        match self.decode_time.checked_add(self.duration as u64) {
            Some(end) => Ok(end),
            None => Err(ChunkerError::Timeline),
        }
    }
}

/// Cumulative bounded work and pressure accounting for one chunker instance.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChunkerAccounting {
    /// Total pictures accepted into chunks.
    pub accepted_pictures: u64,
    /// Total keyframe-led chunks emitted.
    pub emitted_chunks: u64,
    /// Total leading non-keyframe pictures explicitly receipted as omitted.
    pub omitted_pre_keyframe_pictures: u64,
    /// Total NAL payload bytes admitted across emitted chunks.
    pub total_emitted_bytes: u64,
    /// Total NAL units admitted across emitted chunks.
    pub total_emitted_nals: u64,
    /// Total RTP source-copy spans preserved across emitted chunks.
    pub total_emitted_source_spans: u64,
    /// Peak simultaneously buffered pictures inside the pending GOP buffer.
    pub peak_buffered_pictures: usize,
    /// Peak simultaneously buffered NAL payload bytes inside the pending GOP buffer.
    pub peak_buffered_bytes: usize,
}

/// Canonical evidence receipt for one emitted keyframe-led chunk (`fss.keyframe_chunk_receipt.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyframeChunkReceipt {
    /// Codec domain (`h264` or `h265`).
    pub codec: ChunkerCodec,
    /// Pinned owner stream key (`ingress`, `generation`, `ssrc`).
    pub stream_key: StreamKey,
    /// Strictly positive monotonically increasing chunk sequence (`1..=u32::MAX`).
    pub sequence: u32,
    /// Number of pictures in this chunk (`>= 1`).
    pub sample_count: usize,
    /// Number of random-access keyframes inside this chunk (`>= 1`; sample 0 is always a keyframe).
    pub keyframe_count: usize,
    /// Total NAL payload bytes across all samples in this chunk.
    pub payload_bytes: usize,
    /// Total NAL units across all samples in this chunk.
    pub nal_count: usize,
    /// Total original source-copy spans preserved across all samples in this chunk.
    pub source_span_count: usize,
    /// First sample decode time in track ticks.
    pub first_decode_time: u64,
    /// Total contiguous decode duration of this chunk in track ticks.
    pub duration_ticks: u64,
    /// Explicit decode-timeline gap skipped between the previous chunk and this chunk.
    pub timeline_gap: Option<Range<u64>>,
    /// True iff this chunk was emitted by an explicit end-of-stream flush rather than a keyframe cut.
    pub end_of_stream: bool,
    /// Exact SHA-256 digest of the canonical ordered NAL stream inside this chunk.
    pub payload_sha256: [u8; 32],
    /// Canonical domain-separated SHA-256 digest over all fields of this receipt.
    pub receipt_sha256: [u8; 32],
}

impl KeyframeChunkReceipt {
    /// Constitutional hard gate (INV-010): chunked derivatives never inherit source-evidence status.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Formats `payload_sha256` as `"sha256:<64-hex>"`.
    #[must_use]
    pub fn payload_digest_text(&self) -> String {
        format_sha256(&self.payload_sha256)
    }

    /// Formats `receipt_sha256` as `"sha256:<64-hex>"`.
    #[must_use]
    pub fn receipt_digest_text(&self) -> String {
        format_sha256(&self.receipt_sha256)
    }

    /// Recomputes the domain-separated SHA-256 receipt digest over all fields.
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        hash_str(&mut h, KEYFRAME_CHUNK_RECEIPT_DOMAIN);
        hash_str(&mut h, self.codec.as_str());
        h.update(&self.stream_key.ingress.to_be_bytes());
        h.update(&self.stream_key.generation.to_be_bytes());
        h.update(&self.stream_key.ssrc.to_be_bytes());
        h.update(&self.sequence.to_be_bytes());
        h.update(&(self.sample_count as u64).to_be_bytes());
        h.update(&(self.keyframe_count as u64).to_be_bytes());
        h.update(&(self.payload_bytes as u64).to_be_bytes());
        h.update(&(self.nal_count as u64).to_be_bytes());
        h.update(&(self.source_span_count as u64).to_be_bytes());
        h.update(&self.first_decode_time.to_be_bytes());
        h.update(&self.duration_ticks.to_be_bytes());
        match &self.timeline_gap {
            Some(gap) => {
                h.update(&[1]);
                h.update(&gap.start.to_be_bytes());
                h.update(&gap.end.to_be_bytes());
            }
            None => h.update(&[0]),
        }
        h.update(&[u8::from(self.end_of_stream)]);
        h.update(&self.payload_sha256);
        h.finalize()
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
                "{{\"schema\":\"{}\",\"scenario\":\"{}\",\"codec\":\"{}\",",
                "\"ingress\":{},\"generation\":{},\"ssrc\":{},\"sequence\":{},",
                "\"sampleCount\":{},\"keyframeCount\":{},\"payloadBytes\":{},",
                "\"nalCount\":{},\"sourceSpanCount\":{},\"firstDecodeTime\":{},",
                "\"durationTicks\":{},\"timelineGap\":{},\"endOfStream\":{},",
                "\"mayClaimSourceEvidence\":false,\"payloadDigest\":\"{}\",",
                "\"receiptDigest\":\"{}\",\"repro\":\"{}\"}}"
            ),
            KEYFRAME_CHUNK_RECEIPT_DOMAIN,
            json_escape(scenario),
            self.codec.as_str(),
            self.stream_key.ingress,
            self.stream_key.generation,
            self.stream_key.ssrc,
            self.sequence,
            self.sample_count,
            self.keyframe_count,
            self.payload_bytes,
            self.nal_count,
            self.source_span_count,
            self.first_decode_time,
            self.duration_ticks,
            gap_json,
            self.end_of_stream,
            self.payload_digest_text(),
            self.receipt_digest_text(),
            json_escape(repro_cmd),
        )
    }
}

/// Explicit receipt for a leading non-keyframe picture omitted prior to random-access lock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreKeyframeOmissionReceipt {
    /// Codec domain.
    pub codec: ChunkerCodec,
    /// Pinned stream key.
    pub stream_key: StreamKey,
    /// One-based ordinal of this omitted pre-keyframe picture.
    pub omission_ordinal: u64,
    /// Decode-time interval of the omitted picture (`decode_time..decode_time + duration`).
    pub omitted_decode_range: Range<u64>,
    /// Original unconverted RTP timestamp.
    pub rtp_timestamp: u32,
    /// NAL payload bytes of the omitted picture.
    pub byte_len: usize,
    /// Domain-separated SHA-256 digest of this omission receipt.
    pub receipt_sha256: [u8; 32],
}

impl PreKeyframeOmissionReceipt {
    /// Formats `receipt_sha256` as `"sha256:<64-hex>"`.
    #[must_use]
    pub fn receipt_digest_text(&self) -> String {
        format_sha256(&self.receipt_sha256)
    }

    /// Recomputes the domain-separated SHA-256 digest.
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        hash_str(&mut h, PRE_KEYFRAME_OMISSION_RECEIPT_DOMAIN);
        hash_str(&mut h, self.codec.as_str());
        h.update(&self.stream_key.ingress.to_be_bytes());
        h.update(&self.stream_key.generation.to_be_bytes());
        h.update(&self.stream_key.ssrc.to_be_bytes());
        h.update(&self.omission_ordinal.to_be_bytes());
        h.update(&self.omitted_decode_range.start.to_be_bytes());
        h.update(&self.omitted_decode_range.end.to_be_bytes());
        h.update(&self.rtp_timestamp.to_be_bytes());
        h.update(&(self.byte_len as u64).to_be_bytes());
        h.finalize()
    }
}

/// Explicit receipt emitted when a cancelled chunker drains buffered partial pictures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CancelledDrainReceipt {
    /// Codec domain.
    pub codec: ChunkerCodec,
    /// Pinned stream key.
    pub stream_key: StreamKey,
    /// Number of previously emitted complete chunks before cancellation.
    pub emitted_chunks: u64,
    /// Number of unemitted buffered pictures returned to the caller.
    pub returned_pending_samples: usize,
    /// Buffered NAL payload bytes returned to the caller.
    pub returned_pending_bytes: usize,
    /// Domain-separated SHA-256 digest of this drain receipt.
    pub receipt_sha256: [u8; 32],
}

impl CancelledDrainReceipt {
    /// Recomputes the domain-separated SHA-256 digest.
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        hash_str(&mut h, CANCELLED_DRAIN_RECEIPT_DOMAIN);
        hash_str(&mut h, self.codec.as_str());
        h.update(&self.stream_key.ingress.to_be_bytes());
        h.update(&self.stream_key.generation.to_be_bytes());
        h.update(&self.stream_key.ssrc.to_be_bytes());
        h.update(&self.emitted_chunks.to_be_bytes());
        h.update(&(self.returned_pending_samples as u64).to_be_bytes());
        h.update(&(self.returned_pending_bytes as u64).to_be_bytes());
        h.finalize()
    }
}

/// Immutable keyframe-led chunk of source-linked pictures plus its canonical receipt.
#[derive(Debug, Eq, PartialEq)]
pub struct KeyframeChunk<P> {
    samples: Vec<ChunkSample<P>>,
    receipt: KeyframeChunkReceipt,
}

impl<P> KeyframeChunk<P> {
    /// Ordered pictures in this chunk; sample 0 is guaranteed to be a verified random-access keyframe.
    #[must_use]
    pub fn samples(&self) -> &[ChunkSample<P>] {
        &self.samples
    }

    /// Consumes the chunk and returns its owned sample list and receipt.
    #[must_use]
    pub fn into_parts(self) -> (Vec<ChunkSample<P>>, KeyframeChunkReceipt) {
        (self.samples, self.receipt)
    }

    /// Canonical receipt binding sequence, timing, gaps, payload digest, and provenance.
    #[must_use]
    pub const fn receipt(&self) -> &KeyframeChunkReceipt {
        &self.receipt
    }

    /// Constitutional hard gate (INV-010): chunked derivatives never inherit source-evidence status.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }
}

/// Explicit outcome of pushing one timed picture into a keyframe-aware chunker.
#[derive(Debug, Eq, PartialEq)]
pub enum ChunkStep<P> {
    /// Picture was buffered into the current pending keyframe-led GOP without emitting yet.
    Buffered {
        /// Current number of pictures buffered in the pending chunk.
        pending_samples: usize,
        /// Current contiguous duration in track ticks buffered in the pending chunk.
        pending_duration_ticks: u64,
        /// Current NAL payload bytes buffered in the pending chunk.
        pending_bytes: usize,
    },
    /// Previous pending chunk was sealed at this keyframe boundary and emitted; the incoming
    /// keyframe is now buffered as sample 0 of the next pending chunk.
    Emitted(Box<KeyframeChunk<P>>),
    /// Leading non-keyframe picture was explicitly excluded under
    /// [`LeadingNonKeyframePolicy::ExplicitOmissionReceipt`].
    OmittedPreKeyframe(PreKeyframeOmissionReceipt),
}

/// Explicit outcome of flushing a keyframe-aware chunker at end-of-stream.
#[derive(Debug, Eq, PartialEq)]
pub enum FlushOutcome<P> {
    /// No pending pictures were buffered; chunker transitioned cleanly to [`ChunkerState::Drained`].
    Empty,
    /// Final keyframe-led pending chunk was sealed with `end_of_stream = true` and emitted.
    Emitted(Box<KeyframeChunk<P>>),
}

/// Explicit result of draining a cancelled chunker, preserving buffered partial evidence.
#[derive(Debug, Eq, PartialEq)]
pub struct CancelledDrain<P> {
    /// Buffered unemitted pictures returned verbatim to the caller.
    pub pending_samples: Vec<ChunkSample<P>>,
    /// Canonical receipt recording exact emitted counts and returned partial state.
    pub receipt: CancelledDrainReceipt,
}

trait PictureProfile {
    const CODEC: ChunkerCodec;
    type Config;

    fn validate_picture(
        &self,
        stream_key: StreamKey,
        config: &Self::Config,
    ) -> Result<PictureMetrics, ChunkerError>;

    fn hash_payload_into(&self, hasher: &mut Sha256);
}

#[derive(Clone, Copy, Debug)]
struct PictureMetrics {
    is_keyframe: bool,
    rtp_timestamp: u32,
    payload_bytes: usize,
    nal_count: usize,
    source_span_count: usize,
    first_source: (u64, usize),
    last_source: (u64, usize),
}

struct AvcProfileConfig {
    sps: AvcSps,
    pps: AvcPps,
}

impl PictureProfile for AvcPictureGroup {
    const CODEC: ChunkerCodec = ChunkerCodec::Avc;
    type Config = AvcProfileConfig;

    fn validate_picture(
        &self,
        stream_key: StreamKey,
        config: &Self::Config,
    ) -> Result<PictureMetrics, ChunkerError> {
        if self.key() != stream_key {
            return Err(ChunkerError::StreamMismatch);
        }
        if self.sps().nal_bytes() != config.sps.nal_bytes()
            || self.pps().nal_bytes() != config.pps.nal_bytes()
        {
            return Err(ChunkerError::ParameterSetMismatch);
        }
        if !self.saw_first_macroblock() || self.boundary() == AvcBoundary::EndOfInputUnverified {
            return Err(ChunkerError::UnverifiedPicture);
        }
        if self.discontinuity_before() {
            return Err(ChunkerError::Discontinuity);
        }
        if self.nals().is_empty() {
            return Err(ChunkerError::UnverifiedPicture);
        }

        let mut payload_bytes = 0usize;
        let mut source_span_count = 0usize;
        let mut first_source: Option<(u64, usize)> = None;
        let mut last_source: Option<(u64, usize)> = None;

        for nal in self.nals() {
            payload_bytes = payload_bytes
                .checked_add(nal.bytes().len())
                .ok_or(ChunkerError::GopBudgetExceeded)?;
            if nal.sources().is_empty() {
                return Err(ChunkerError::SourceOrder);
            }
            for src in nal.sources() {
                let (wire_start, valid_span) = match &src.fragment_header_range {
                    Some(hdr) => (
                        hdr.start,
                        hdr.start < hdr.end
                            && hdr.end == src.wire_range.start
                            && src.wire_range.start <= src.wire_range.end,
                    ),
                    None => (
                        src.wire_range.start,
                        src.wire_range.start < src.wire_range.end,
                    ),
                };
                if !valid_span {
                    return Err(ChunkerError::SourceOrder);
                }
                let start = (src.sequence, wire_start);
                let end = (src.sequence, src.wire_range.end);
                if last_source.is_some_and(|prev| start < prev) {
                    return Err(ChunkerError::SourceOrder);
                }
                if first_source.is_none() {
                    first_source = Some(start);
                }
                last_source = Some(end);
                source_span_count = source_span_count
                    .checked_add(1)
                    .ok_or(ChunkerError::GopBudgetExceeded)?;
            }
        }

        let (Some(first_source), Some(last_source)) = (first_source, last_source) else {
            return Err(ChunkerError::SourceOrder);
        };

        Ok(PictureMetrics {
            is_keyframe: self.identity().idr_pic_id().is_some(),
            rtp_timestamp: self.timestamp(),
            payload_bytes,
            nal_count: self.nals().len(),
            source_span_count,
            first_source,
            last_source,
        })
    }

    fn hash_payload_into(&self, hasher: &mut Sha256) {
        hasher.update(&(self.nals().len() as u64).to_be_bytes());
        for nal in self.nals() {
            hasher.update(&(nal.bytes().len() as u64).to_be_bytes());
            hasher.update(nal.bytes());
        }
    }
}

impl PictureProfile for HevcPictureGroup {
    const CODEC: ChunkerCodec = ChunkerCodec::Hevc;
    type Config = HevcConfiguration;

    fn validate_picture(
        &self,
        stream_key: StreamKey,
        config: &Self::Config,
    ) -> Result<PictureMetrics, ChunkerError> {
        if self.key() != stream_key {
            return Err(ChunkerError::StreamMismatch);
        }
        if self.boundary() == HevcBoundary::EndOfInputUnverified
            || !self.prefix().first_slice
            || self.slice_count() == 0
            || self.nals().is_empty()
        {
            return Err(ChunkerError::UnverifiedPicture);
        }
        if self.discontinuity_before() {
            return Err(ChunkerError::Discontinuity);
        }
        if self.prefix().pps_id != config.pps_id() {
            return Err(ChunkerError::ParameterSetMismatch);
        }
        // Closed-GOP subset aligned with HevcMuxer: trailing pictures 0..=5 and IDR 19/20 only.
        // Open-GOP CRA (21) / BLA (16..=18) and leading RASL/RADL fail explicitly rather than
        // mislabeling open-GOP chunks as independently accessible.
        if !matches!(self.prefix().nal_type, 0..=5 | 19 | 20) {
            return Err(ChunkerError::UnsupportedFormat);
        }

        let mut payload_bytes = 0usize;
        let mut source_span_count = 0usize;
        let mut first_source: Option<(u64, usize)> = None;
        let mut last_source: Option<(u64, usize)> = None;

        for nal in self.nals() {
            if nal.key() != stream_key {
                return Err(ChunkerError::StreamMismatch);
            }
            if nal.layer_id() != 0 || nal.temporal_id_plus_one() > config.temporal_layers() {
                return Err(ChunkerError::UnsupportedFormat);
            }
            let expected = match nal.nal_type() {
                32 => Some(config.vps()),
                33 => Some(config.sps()),
                34 => Some(config.pps()),
                _ => None,
            };
            if expected.is_some_and(|bytes| bytes != nal.bytes()) {
                return Err(ChunkerError::ParameterSetMismatch);
            }
            payload_bytes = payload_bytes
                .checked_add(nal.bytes().len())
                .ok_or(ChunkerError::GopBudgetExceeded)?;
            if nal.sources().is_empty() {
                return Err(ChunkerError::SourceOrder);
            }
            for src in nal.sources() {
                let (wire_start, valid_span) = match &src.fragment_header_range {
                    Some(hdr) => (
                        hdr.start,
                        hdr.start < hdr.end
                            && hdr.end == src.wire_range.start
                            && src.wire_range.start <= src.wire_range.end,
                    ),
                    None => (
                        src.wire_range.start,
                        src.wire_range.start < src.wire_range.end,
                    ),
                };
                if !valid_span {
                    return Err(ChunkerError::SourceOrder);
                }
                let start = (src.sequence, wire_start);
                let end = (src.sequence, src.wire_range.end);
                if last_source.is_some_and(|prev| start < prev) {
                    return Err(ChunkerError::SourceOrder);
                }
                if first_source.is_none() {
                    first_source = Some(start);
                }
                last_source = Some(end);
                source_span_count = source_span_count
                    .checked_add(1)
                    .ok_or(ChunkerError::GopBudgetExceeded)?;
            }
        }

        let (Some(first_source), Some(last_source)) = (first_source, last_source) else {
            return Err(ChunkerError::SourceOrder);
        };

        Ok(PictureMetrics {
            is_keyframe: matches!(self.prefix().nal_type, 19 | 20),
            rtp_timestamp: self.timestamp(),
            payload_bytes,
            nal_count: self.nals().len(),
            source_span_count,
            first_source,
            last_source,
        })
    }

    fn hash_payload_into(&self, hasher: &mut Sha256) {
        hasher.update(&(self.nals().len() as u64).to_be_bytes());
        for nal in self.nals() {
            hasher.update(&(nal.bytes().len() as u64).to_be_bytes());
            hasher.update(nal.bytes());
        }
    }
}

struct PendingChunk<P> {
    samples: Vec<ChunkSample<P>>,
    keyframe_count: usize,
    payload_bytes: usize,
    nal_count: usize,
    source_span_count: usize,
    first_decode_time: u64,
    duration_ticks: u64,
    end_decode_time: u64,
    timeline_gap: Option<Range<u64>>,
}

struct ChunkerCore<P: PictureProfile> {
    lease: ChunkerGenerationLease,
    config: P::Config,
    policy: ChunkerPolicy,
    state: ChunkerState,
    next_sequence: Option<u32>,
    last_emitted_end: Option<u64>,
    last_omitted_end: Option<u64>,
    last_source: Option<(u64, usize)>,
    pending: Option<PendingChunk<P>>,
    accounting: ChunkerAccounting,
}

impl<P: PictureProfile> ChunkerCore<P> {
    fn new(
        lease: ChunkerGenerationLease,
        config: P::Config,
        policy: ChunkerPolicy,
    ) -> Result<Self, ChunkerError> {
        policy.validate()?;
        Ok(Self {
            lease,
            config,
            policy,
            state: ChunkerState::Active,
            next_sequence: Some(1),
            last_emitted_end: None,
            last_omitted_end: None,
            last_source: None,
            pending: None,
            accounting: ChunkerAccounting::default(),
        })
    }

    fn check_state_and_generation(
        &mut self,
        current_generation: &mut impl FnMut() -> u64,
        cancelled: &mut impl FnMut() -> bool,
    ) -> Result<(), ChunkerError> {
        match self.state {
            ChunkerState::Active => {}
            ChunkerState::Cancelled => return Err(ChunkerError::Cancelled),
            ChunkerState::Drained => return Err(ChunkerError::AlreadyDrained),
            ChunkerState::Quarantined => return Err(ChunkerError::Quarantined),
        }
        let observed = current_generation();
        if observed != self.lease.generation() {
            return Err(ChunkerError::StaleGeneration {
                leased: self.lease.generation(),
                current: observed,
            });
        }
        if cancelled() {
            self.state = ChunkerState::Cancelled;
            return Err(ChunkerError::Cancelled);
        }
        Ok(())
    }

    fn validate_single_sample_fits(
        &self,
        metrics: PictureMetrics,
        duration: u64,
    ) -> Result<(), ChunkerError> {
        if duration > self.policy.max_duration_ticks
            || metrics.payload_bytes > self.policy.max_bytes_per_chunk
            || metrics.nal_count > self.policy.max_nals_per_chunk
            || metrics.source_span_count > self.policy.max_source_spans_per_chunk
        {
            return Err(ChunkerError::GopBudgetExceeded);
        }
        Ok(())
    }

    fn can_append_to_pending(
        &self,
        pending: &PendingChunk<P>,
        metrics: PictureMetrics,
        duration: u64,
    ) -> bool {
        let Some(new_duration) = pending.duration_ticks.checked_add(duration) else {
            return false;
        };
        let Some(new_bytes) = pending.payload_bytes.checked_add(metrics.payload_bytes) else {
            return false;
        };
        let Some(new_nals) = pending.nal_count.checked_add(metrics.nal_count) else {
            return false;
        };
        let Some(new_spans) = pending
            .source_span_count
            .checked_add(metrics.source_span_count)
        else {
            return false;
        };
        let Some(new_samples) = pending.samples.len().checked_add(1) else {
            return false;
        };
        new_duration <= self.policy.max_duration_ticks
            && new_samples <= self.policy.max_samples_per_chunk
            && new_bytes <= self.policy.max_bytes_per_chunk
            && new_nals <= self.policy.max_nals_per_chunk
            && new_spans <= self.policy.max_source_spans_per_chunk
    }

    fn push(
        &mut self,
        sample: ChunkSample<P>,
        mut current_generation: impl FnMut() -> u64,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<ChunkStep<P>, ChunkerError> {
        self.check_state_and_generation(&mut current_generation, &mut cancelled)?;

        let _pts = sample.presentation_time()?;
        let end_dts = sample.end_decode_time()?;
        let duration_u64 = u64::from(sample.duration);
        let metrics = sample
            .picture
            .validate_picture(self.lease.stream_key(), &self.config)?;

        // Check source-span monotonicity before mutating anything.
        if self
            .last_source
            .is_some_and(|prev| metrics.first_source < prev)
        {
            return Err(ChunkerError::SourceOrder);
        }

        // Post-validation lease & cancellation recheck before any state mutation.
        let post_gen = current_generation();
        if post_gen != self.lease.generation() {
            return Err(ChunkerError::StaleGeneration {
                leased: self.lease.generation(),
                current: post_gen,
            });
        }
        if cancelled() {
            self.state = ChunkerState::Cancelled;
            return Err(ChunkerError::Cancelled);
        }

        // Case 1: No pending chunk yet (awaiting initial random-access keyframe).
        let Some(pending) = self.pending.as_ref() else {
            let floor_dts = match (self.last_emitted_end, self.last_omitted_end) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            if floor_dts.is_some_and(|floor| sample.decode_time < floor) {
                return Err(ChunkerError::Timeline);
            }
            if !metrics.is_keyframe {
                return match self.policy.leading_non_keyframe {
                    LeadingNonKeyframePolicy::Refuse => Err(ChunkerError::RandomAccessRequired),
                    LeadingNonKeyframePolicy::ExplicitOmissionReceipt => {
                        let ordinal = self
                            .accounting
                            .omitted_pre_keyframe_pictures
                            .checked_add(1)
                            .ok_or(ChunkerError::GopBudgetExceeded)?;
                        self.accounting.omitted_pre_keyframe_pictures = ordinal;
                        self.last_omitted_end = Some(end_dts);
                        self.last_source = Some(metrics.last_source);
                        let mut receipt = PreKeyframeOmissionReceipt {
                            codec: P::CODEC,
                            stream_key: self.lease.stream_key(),
                            omission_ordinal: ordinal,
                            omitted_decode_range: sample.decode_time..end_dts,
                            rtp_timestamp: metrics.rtp_timestamp,
                            byte_len: metrics.payload_bytes,
                            receipt_sha256: [0u8; 32],
                        };
                        receipt.receipt_sha256 = receipt.compute_digest();
                        Ok(ChunkStep::OmittedPreKeyframe(receipt))
                    }
                };
            }

            self.validate_single_sample_fits(metrics, duration_u64)?;
            let mut samples = Vec::new();
            samples
                .try_reserve(1)
                .map_err(|_| ChunkerError::Allocation)?;
            let timeline_gap = self
                .last_emitted_end
                .filter(|&end| end < sample.decode_time)
                .map(|end| end..sample.decode_time);
            let first_decode_time = sample.decode_time;
            samples.push(sample);
            self.pending = Some(PendingChunk {
                samples,
                keyframe_count: 1,
                payload_bytes: metrics.payload_bytes,
                nal_count: metrics.nal_count,
                source_span_count: metrics.source_span_count,
                first_decode_time,
                duration_ticks: duration_u64,
                end_decode_time: end_dts,
                timeline_gap,
            });
            self.last_source = Some(metrics.last_source);
            self.accounting.accepted_pictures = self.accounting.accepted_pictures.saturating_add(1);
            self.accounting.peak_buffered_pictures = self.accounting.peak_buffered_pictures.max(1);
            self.accounting.peak_buffered_bytes = self
                .accounting
                .peak_buffered_bytes
                .max(metrics.payload_bytes);
            return Ok(ChunkStep::Buffered {
                pending_samples: 1,
                pending_duration_ticks: duration_u64,
                pending_bytes: metrics.payload_bytes,
            });
        };

        // Case 2: Pending chunk exists. Check timeline against pending_end.
        if sample.decode_time < pending.end_decode_time {
            return Err(ChunkerError::Timeline);
        }
        let has_timeline_gap = sample.decode_time > pending.end_decode_time;

        if !metrics.is_keyframe {
            if has_timeline_gap {
                return Err(ChunkerError::TimelineGapMidGop);
            }
            if !self.can_append_to_pending(pending, metrics, duration_u64) {
                return Err(ChunkerError::GopBudgetExceeded);
            }
            let Some(pending_mut) = self.pending.as_mut() else {
                self.state = ChunkerState::Quarantined;
                return Err(ChunkerError::Quarantined);
            };
            pending_mut
                .samples
                .try_reserve(1)
                .map_err(|_| ChunkerError::Allocation)?;
            pending_mut.samples.push(sample);
            pending_mut.payload_bytes += metrics.payload_bytes;
            pending_mut.nal_count += metrics.nal_count;
            pending_mut.source_span_count += metrics.source_span_count;
            pending_mut.duration_ticks += duration_u64;
            pending_mut.end_decode_time = end_dts;

            let pending_samples = pending_mut.samples.len();
            let pending_duration_ticks = pending_mut.duration_ticks;
            let pending_bytes = pending_mut.payload_bytes;

            self.last_source = Some(metrics.last_source);
            self.accounting.accepted_pictures = self.accounting.accepted_pictures.saturating_add(1);
            self.accounting.peak_buffered_pictures =
                self.accounting.peak_buffered_pictures.max(pending_samples);
            self.accounting.peak_buffered_bytes =
                self.accounting.peak_buffered_bytes.max(pending_bytes);

            return Ok(ChunkStep::Buffered {
                pending_samples,
                pending_duration_ticks,
                pending_bytes,
            });
        }

        // Case 3: Incoming picture IS a verified keyframe while a pending chunk exists.
        let must_cut = has_timeline_gap
            || pending.duration_ticks >= self.policy.target_duration_ticks
            || !self.can_append_to_pending(pending, metrics, duration_u64);

        if !must_cut {
            // Coalesce consecutive short contiguous GOPs until target_duration_ticks is reached.
            let Some(pending_mut) = self.pending.as_mut() else {
                self.state = ChunkerState::Quarantined;
                return Err(ChunkerError::Quarantined);
            };
            pending_mut
                .samples
                .try_reserve(1)
                .map_err(|_| ChunkerError::Allocation)?;
            pending_mut.samples.push(sample);
            pending_mut.keyframe_count += 1;
            pending_mut.payload_bytes += metrics.payload_bytes;
            pending_mut.nal_count += metrics.nal_count;
            pending_mut.source_span_count += metrics.source_span_count;
            pending_mut.duration_ticks += duration_u64;
            pending_mut.end_decode_time = end_dts;

            let pending_samples = pending_mut.samples.len();
            let pending_duration_ticks = pending_mut.duration_ticks;
            let pending_bytes = pending_mut.payload_bytes;

            self.last_source = Some(metrics.last_source);
            self.accounting.accepted_pictures = self.accounting.accepted_pictures.saturating_add(1);
            self.accounting.peak_buffered_pictures =
                self.accounting.peak_buffered_pictures.max(pending_samples);
            self.accounting.peak_buffered_bytes =
                self.accounting.peak_buffered_bytes.max(pending_bytes);

            return Ok(ChunkStep::Buffered {
                pending_samples,
                pending_duration_ticks,
                pending_bytes,
            });
        }

        // Pre-validate the incoming keyframe AND sequence availability AND allocation BEFORE
        // sealing and replacing the pending chunk (full transactionality).
        self.validate_single_sample_fits(metrics, duration_u64)?;
        let sequence = self.next_sequence.ok_or(ChunkerError::SequenceExhausted)?;
        let mut next_samples = Vec::new();
        next_samples
            .try_reserve(1)
            .map_err(|_| ChunkerError::Allocation)?;

        let Some(completed) = self.pending.take() else {
            self.state = ChunkerState::Quarantined;
            return Err(ChunkerError::Quarantined);
        };
        let prev_end = completed.end_decode_time;
        let next_gap = if sample.decode_time > prev_end {
            Some(prev_end..sample.decode_time)
        } else {
            None
        };
        let chunk = self.seal_pending(completed, sequence, false);

        let next_first_dts = sample.decode_time;
        next_samples.push(sample);
        self.pending = Some(PendingChunk {
            samples: next_samples,
            keyframe_count: 1,
            payload_bytes: metrics.payload_bytes,
            nal_count: metrics.nal_count,
            source_span_count: metrics.source_span_count,
            first_decode_time: next_first_dts,
            duration_ticks: duration_u64,
            end_decode_time: end_dts,
            timeline_gap: next_gap,
        });
        self.next_sequence = sequence.checked_add(1);
        self.last_emitted_end = Some(prev_end);
        self.last_source = Some(metrics.last_source);
        self.accounting.accepted_pictures = self.accounting.accepted_pictures.saturating_add(1);
        self.accounting.peak_buffered_pictures = self.accounting.peak_buffered_pictures.max(1);
        self.accounting.peak_buffered_bytes = self
            .accounting
            .peak_buffered_bytes
            .max(metrics.payload_bytes);

        Ok(ChunkStep::Emitted(Box::new(chunk)))
    }

    fn flush(
        &mut self,
        mut current_generation: impl FnMut() -> u64,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<FlushOutcome<P>, ChunkerError> {
        self.check_state_and_generation(&mut current_generation, &mut cancelled)?;

        let Some(pending) = self.pending.as_ref() else {
            let post_gen = current_generation();
            if post_gen != self.lease.generation() {
                return Err(ChunkerError::StaleGeneration {
                    leased: self.lease.generation(),
                    current: post_gen,
                });
            }
            if cancelled() {
                self.state = ChunkerState::Cancelled;
                return Err(ChunkerError::Cancelled);
            }
            self.state = ChunkerState::Drained;
            return Ok(FlushOutcome::Empty);
        };

        let _ = pending;
        let sequence = self.next_sequence.ok_or(ChunkerError::SequenceExhausted)?;
        let post_gen = current_generation();
        if post_gen != self.lease.generation() {
            return Err(ChunkerError::StaleGeneration {
                leased: self.lease.generation(),
                current: post_gen,
            });
        }
        if cancelled() {
            self.state = ChunkerState::Cancelled;
            return Err(ChunkerError::Cancelled);
        }

        let Some(completed) = self.pending.take() else {
            self.state = ChunkerState::Quarantined;
            return Err(ChunkerError::Quarantined);
        };
        let end = completed.end_decode_time;
        let chunk = self.seal_pending(completed, sequence, true);
        self.next_sequence = sequence.checked_add(1);
        self.last_emitted_end = Some(end);
        self.state = ChunkerState::Drained;
        Ok(FlushOutcome::Emitted(Box::new(chunk)))
    }

    fn request_cancel(&mut self) -> Result<(), ChunkerError> {
        match self.state {
            ChunkerState::Active | ChunkerState::Cancelled => {
                self.state = ChunkerState::Cancelled;
                Ok(())
            }
            ChunkerState::Drained => Err(ChunkerError::AlreadyDrained),
            ChunkerState::Quarantined => Err(ChunkerError::Quarantined),
        }
    }

    fn drain_cancelled(&mut self) -> Result<CancelledDrain<P>, ChunkerError> {
        match self.state {
            ChunkerState::Cancelled => {
                let (pending_samples, pending_bytes) = match self.pending.take() {
                    Some(p) => (p.samples, p.payload_bytes),
                    None => (Vec::new(), 0),
                };
                let mut receipt = CancelledDrainReceipt {
                    codec: P::CODEC,
                    stream_key: self.lease.stream_key(),
                    emitted_chunks: self.accounting.emitted_chunks,
                    returned_pending_samples: pending_samples.len(),
                    returned_pending_bytes: pending_bytes,
                    receipt_sha256: [0u8; 32],
                };
                receipt.receipt_sha256 = receipt.compute_digest();
                self.state = ChunkerState::Drained;
                Ok(CancelledDrain {
                    pending_samples,
                    receipt,
                })
            }
            ChunkerState::Active => Err(ChunkerError::Configuration),
            ChunkerState::Drained => Err(ChunkerError::AlreadyDrained),
            ChunkerState::Quarantined => Err(ChunkerError::Quarantined),
        }
    }

    fn quarantine(&mut self) {
        self.pending = None;
        self.state = ChunkerState::Quarantined;
    }

    fn seal_pending(
        &mut self,
        pending: PendingChunk<P>,
        sequence: u32,
        end_of_stream: bool,
    ) -> KeyframeChunk<P> {
        let mut hasher = Sha256::new();
        hasher.update(&(pending.samples.len() as u64).to_be_bytes());
        for sample in &pending.samples {
            hasher.update(&sample.decode_time.to_be_bytes());
            hasher.update(&sample.duration.to_be_bytes());
            hasher.update(&sample.composition_offset.to_be_bytes());
            sample.picture.hash_payload_into(&mut hasher);
        }
        let payload_sha256 = hasher.finalize();

        let mut receipt = KeyframeChunkReceipt {
            codec: P::CODEC,
            stream_key: self.lease.stream_key(),
            sequence,
            sample_count: pending.samples.len(),
            keyframe_count: pending.keyframe_count,
            payload_bytes: pending.payload_bytes,
            nal_count: pending.nal_count,
            source_span_count: pending.source_span_count,
            first_decode_time: pending.first_decode_time,
            duration_ticks: pending.duration_ticks,
            timeline_gap: pending.timeline_gap,
            end_of_stream,
            payload_sha256,
            receipt_sha256: [0u8; 32],
        };
        receipt.receipt_sha256 = receipt.compute_digest();

        self.accounting.emitted_chunks = self.accounting.emitted_chunks.saturating_add(1);
        self.accounting.total_emitted_bytes = self
            .accounting
            .total_emitted_bytes
            .saturating_add(pending.payload_bytes as u64);
        self.accounting.total_emitted_nals = self
            .accounting
            .total_emitted_nals
            .saturating_add(pending.nal_count as u64);
        self.accounting.total_emitted_source_spans = self
            .accounting
            .total_emitted_source_spans
            .saturating_add(pending.source_span_count as u64);

        KeyframeChunk {
            samples: pending.samples,
            receipt,
        }
    }
}

/// Deterministic, bounded, generation-leased AVC (H.264) keyframe-aware chunker (FSS-056).
pub struct AvcKeyframeChunker {
    inner: ChunkerCore<AvcPictureGroup>,
}

impl AvcKeyframeChunker {
    /// Constructs an AVC keyframe-aware chunker pinned to one immutable stream generation and
    /// SPS/PPS configuration.
    ///
    /// # Errors
    /// Returns [`ChunkerError::Configuration`] on invalid policy, [`ChunkerError::UnsupportedFormat`]
    /// on interlaced SPS (`!frame_mbs_only`), or [`ChunkerError::ParameterSetMismatch`] if `pps`
    /// exceeds configuration bounds.
    pub fn new(
        lease: ChunkerGenerationLease,
        sps: AvcSps,
        pps: AvcPps,
        policy: ChunkerPolicy,
    ) -> Result<Self, ChunkerError> {
        if !sps.frame_mbs_only() {
            return Err(ChunkerError::UnsupportedFormat);
        }
        if sps.nal_bytes().len() > u16::MAX as usize || pps.nal_bytes().len() > u16::MAX as usize {
            return Err(ChunkerError::ParameterSetMismatch);
        }
        Ok(Self {
            inner: ChunkerCore::new(lease, AvcProfileConfig { sps, pps }, policy)?,
        })
    }

    /// Current lifecycle state (`Active`, `Cancelled`, `Drained`, or `Quarantined`).
    #[must_use]
    pub const fn state(&self) -> ChunkerState {
        self.inner.state
    }

    /// Pinned stream/generation lease.
    #[must_use]
    pub const fn lease(&self) -> ChunkerGenerationLease {
        self.inner.lease
    }

    /// Active chunking policy.
    #[must_use]
    pub const fn policy(&self) -> ChunkerPolicy {
        self.inner.policy
    }

    /// Next chunk sequence number (`1..=u32::MAX`), or `None` once exhausted.
    #[must_use]
    pub const fn next_sequence(&self) -> Option<u32> {
        self.inner.next_sequence
    }

    /// Number of pictures currently buffered in the open GOP.
    #[must_use]
    pub fn pending_samples(&self) -> usize {
        self.inner.pending.as_ref().map_or(0, |p| p.samples.len())
    }

    /// Cumulative work and peak-buffer pressure metrics.
    #[must_use]
    pub const fn accounting(&self) -> ChunkerAccounting {
        self.inner.accounting
    }

    /// Pushes one timed AVC picture under generation-lease and cancellation checks.
    ///
    /// # Errors
    /// Returns a typed [`ChunkerError`] without mutating buffered samples or sequence cursors.
    pub fn push(
        &mut self,
        sample: ChunkSample<AvcPictureGroup>,
        current_generation: impl FnMut() -> u64,
        cancelled: impl FnMut() -> bool,
    ) -> Result<ChunkStep<AvcPictureGroup>, ChunkerError> {
        self.inner.push(sample, current_generation, cancelled)
    }

    /// Flushes any buffered keyframe-led tail at end-of-stream and transitions to `Drained`.
    ///
    /// # Errors
    /// Returns a typed [`ChunkerError`] on stale generation, cancellation, or terminal state.
    pub fn flush(
        &mut self,
        current_generation: impl FnMut() -> u64,
        cancelled: impl FnMut() -> bool,
    ) -> Result<FlushOutcome<AvcPictureGroup>, ChunkerError> {
        self.inner.flush(current_generation, cancelled)
    }

    /// Marks the chunker cancelled; buffered partial samples remain recoverable via
    /// [`Self::drain_cancelled`].
    ///
    /// # Errors
    /// Returns [`ChunkerError::AlreadyDrained`] or [`ChunkerError::Quarantined`] if already terminal.
    pub fn request_cancel(&mut self) -> Result<(), ChunkerError> {
        self.inner.request_cancel()
    }

    /// Drains a cancelled chunker, returning any buffered partial samples and an explicit receipt.
    ///
    /// # Errors
    /// Returns [`ChunkerError`] if not currently in [`ChunkerState::Cancelled`].
    pub fn drain_cancelled(&mut self) -> Result<CancelledDrain<AvcPictureGroup>, ChunkerError> {
        self.inner.drain_cancelled()
    }

    /// Permanently quarantines this chunker instance, refusing all future pushes and flushes.
    pub fn quarantine(&mut self) {
        self.inner.quarantine();
    }
}

/// Deterministic, bounded, generation-leased HEVC (H.265) closed-GOP keyframe-aware chunker (FSS-056).
pub struct HevcKeyframeChunker {
    inner: ChunkerCore<HevcPictureGroup>,
}

impl HevcKeyframeChunker {
    /// Constructs an HEVC keyframe-aware chunker pinned to one immutable stream generation and
    /// prefix-screened `HevcConfiguration`.
    ///
    /// # Errors
    /// Returns [`ChunkerError::Configuration`] on invalid policy or
    /// [`ChunkerError::UnsupportedFormat`] if the configuration does not declare progressive
    /// frame-only source constraints.
    pub fn new(
        lease: ChunkerGenerationLease,
        configuration: HevcConfiguration,
        policy: ChunkerPolicy,
    ) -> Result<Self, ChunkerError> {
        // Align with HevcMuxer: progressive_source=1, interlaced_source=0, frame_only=1.
        if configuration.profile_tier_level()[5] & 0xd0 != 0x90 {
            return Err(ChunkerError::UnsupportedFormat);
        }
        Ok(Self {
            inner: ChunkerCore::new(lease, configuration, policy)?,
        })
    }

    /// Current lifecycle state (`Active`, `Cancelled`, `Drained`, or `Quarantined`).
    #[must_use]
    pub const fn state(&self) -> ChunkerState {
        self.inner.state
    }

    /// Pinned stream/generation lease.
    #[must_use]
    pub const fn lease(&self) -> ChunkerGenerationLease {
        self.inner.lease
    }

    /// Active chunking policy.
    #[must_use]
    pub const fn policy(&self) -> ChunkerPolicy {
        self.inner.policy
    }

    /// Next chunk sequence number (`1..=u32::MAX`), or `None` once exhausted.
    #[must_use]
    pub const fn next_sequence(&self) -> Option<u32> {
        self.inner.next_sequence
    }

    /// Number of pictures currently buffered in the open GOP.
    #[must_use]
    pub fn pending_samples(&self) -> usize {
        self.inner.pending.as_ref().map_or(0, |p| p.samples.len())
    }

    /// Cumulative work and peak-buffer pressure metrics.
    #[must_use]
    pub const fn accounting(&self) -> ChunkerAccounting {
        self.inner.accounting
    }

    /// Pushes one timed HEVC picture under generation-lease and cancellation checks.
    ///
    /// # Errors
    /// Returns a typed [`ChunkerError`] without mutating buffered samples or sequence cursors.
    pub fn push(
        &mut self,
        sample: ChunkSample<HevcPictureGroup>,
        current_generation: impl FnMut() -> u64,
        cancelled: impl FnMut() -> bool,
    ) -> Result<ChunkStep<HevcPictureGroup>, ChunkerError> {
        self.inner.push(sample, current_generation, cancelled)
    }

    /// Flushes any buffered keyframe-led tail at end-of-stream and transitions to `Drained`.
    ///
    /// # Errors
    /// Returns a typed [`ChunkerError`] on stale generation, cancellation, or terminal state.
    pub fn flush(
        &mut self,
        current_generation: impl FnMut() -> u64,
        cancelled: impl FnMut() -> bool,
    ) -> Result<FlushOutcome<HevcPictureGroup>, ChunkerError> {
        self.inner.flush(current_generation, cancelled)
    }

    /// Marks the chunker cancelled; buffered partial samples remain recoverable via
    /// [`Self::drain_cancelled`].
    ///
    /// # Errors
    /// Returns [`ChunkerError::AlreadyDrained`] or [`ChunkerError::Quarantined`] if already terminal.
    pub fn request_cancel(&mut self) -> Result<(), ChunkerError> {
        self.inner.request_cancel()
    }

    /// Drains a cancelled chunker, returning any buffered partial samples and an explicit receipt.
    ///
    /// # Errors
    /// Returns [`ChunkerError`] if not currently in [`ChunkerState::Cancelled`].
    pub fn drain_cancelled(&mut self) -> Result<CancelledDrain<HevcPictureGroup>, ChunkerError> {
        self.inner.drain_cancelled()
    }

    /// Permanently quarantines this chunker instance, refusing all future pushes and flushes.
    pub fn quarantine(&mut self) {
        self.inner.quarantine();
    }
}

/// Computes FIPS 180-4 SHA-256 without external dependencies (zero `unsafe`).
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize()
}

/// Formats a 32-byte SHA-256 digest as `"sha256:<64-lowercase-hex>"`.
#[must_use]
pub fn format_sha256(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for &byte in digest {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn hash_str(hasher: &mut Sha256, text: &str) {
    hasher.update(&(text.len() as u64).to_be_bytes());
    hasher.update(text.as_bytes());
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

/// Minimal dependency-free FIPS 180-4 SHA-256 implementation (`#![forbid(unsafe_code)]`).
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const INIT: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    const fn new() -> Self {
        Self {
            state: Self::INIT,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while input.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&input[..64]);
            self.compress(&block);
            input = &input[64..];
        }
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k, &word) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors_and_fss_core() {
        assert_eq!(
            format_sha256(&sha256(b"")),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            format_sha256(&sha256(b"abc")),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            format_sha256(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "sha256:248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Cross-check against fss-core ContentDigest (dev-dependency).
        let msg = b"fss-056-keyframe-chunker-parity-vector-0123456789abcdef";
        assert_eq!(
            format_sha256(&sha256(msg)),
            fss_core::ContentDigest::sha256(msg).to_text()
        );
    }

    #[test]
    fn policy_and_lease_refuse_zero_inverted_and_oversized_bounds() {
        assert_eq!(
            ChunkerGenerationLease::new(StreamKey {
                ingress: 0,
                generation: 1,
                ssrc: 1
            }),
            Err(ChunkerError::Configuration)
        );
        assert_eq!(
            ChunkerGenerationLease::new(StreamKey {
                ingress: 1,
                generation: 0,
                ssrc: 1
            }),
            Err(ChunkerError::Configuration)
        );
        assert!(ChunkerPolicy::default().validate().is_ok());
        for bad in [
            ChunkerPolicy {
                target_duration_ticks: 0,
                ..ChunkerPolicy::default()
            },
            ChunkerPolicy {
                target_duration_ticks: 200,
                max_duration_ticks: 100,
                ..ChunkerPolicy::default()
            },
            ChunkerPolicy {
                max_duration_ticks: MAX_CHUNK_DURATION_TICKS + 1,
                ..ChunkerPolicy::default()
            },
            ChunkerPolicy {
                max_samples_per_chunk: 0,
                ..ChunkerPolicy::default()
            },
            ChunkerPolicy {
                max_samples_per_chunk: MAX_CHUNK_SAMPLES + 1,
                ..ChunkerPolicy::default()
            },
            ChunkerPolicy {
                max_bytes_per_chunk: 0,
                ..ChunkerPolicy::default()
            },
            ChunkerPolicy {
                max_bytes_per_chunk: MAX_CHUNK_BYTES + 1,
                ..ChunkerPolicy::default()
            },
            ChunkerPolicy {
                max_nals_per_chunk: 0,
                ..ChunkerPolicy::default()
            },
            ChunkerPolicy {
                max_source_spans_per_chunk: 0,
                ..ChunkerPolicy::default()
            },
        ] {
            assert_eq!(bad.validate(), Err(ChunkerError::Configuration));
        }
    }
}
