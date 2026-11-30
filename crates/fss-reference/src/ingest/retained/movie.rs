#![forbid(unsafe_code)]
//! Movie-time queries over authenticated retained originals, independent of their former path.

use super::{
    ADP_FILE_GENERATION, ADP_FILE_ROW_ID, FileImportManifest, FileIngestError, RetainedFileImport,
    RetainedReadLimits, checkpoint, invalid, verified_chunk,
};
use crate::ingest::rtsp_import;
use crate::{ReplayCx, RetainedSource};
use fss_container::demux::{
    AvcMp4, DemuxError, MAX_MP4_INPUT_BYTES, MatroskaVideo, MovieSelection, MovieSelectionLimits,
    VideoCodec,
};
use fss_core::{ContentDigest, ContractError, DigestAlgorithm, LedgerAnchor, Sha256Hasher};
use std::ops::Range;

const STAGE_SOURCE: &str = "file_retained:movie_source";
const STAGE_ORIGIN: &str = "file_retained:movie_origin";
const STAGE_PARSE: &str = "file_retained:movie_parse";
const STAGE_INDEX: &str = "file_retained:movie_index";
const STAGE_SELECT: &str = "file_retained:movie_select";
const STAGE_COMPLETE: &str = "file_retained:movie_complete";
const HASH_CHECKPOINT_BYTES: usize = 64 * 1024;

/// Maximum independently reserved native-origin replay bytes for one movie selection.
/// Catalog/page/recorder replay admits at most 128 MiB of originals plus a 4 MiB proof reservation.
/// Single-window closures retain their 32 MiB limit; import-authority metadata is separately bounded.
pub const MAX_MOVIE_ORIGIN_READ_BYTES: u64 = rtsp_import::catalog::MAX_REPLAY_READ_BYTES;

/// A movie-time selection tied to exact completed import custody.
///
/// Sample indices are original retained segment indices, checked against the reparsed source.
/// This is a read-only metadata result: it contains no source bytes or decoded pixels, creates
/// no durable record, and makes no capture-time, live-coverage, or scene-absence claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetainedMovieSelection {
    /// Exact completed import identity.
    pub import_identity: ContentDigest,
    /// Root revalidated before reading and before releasing this result.
    pub import_root: ContentDigest,
    /// Canonical manifest authenticated by the import completion and published root.
    pub manifest_digest: ContentDigest,
    /// Import completion anchor, not an unrelated later ledger anchor.
    pub authority_anchor: LedgerAnchor,
    /// Exact retained source adapter; a native RTSP origin is never relabelled as a file import.
    pub source_adapter_id: String,
    /// Exact adapter generation, including the native origin-proof identity when present.
    pub source_adapter_generation: String,
    /// Exact verified retained format: `mp4avc`, `mp4hevc`, `mkvavc` or `mkvhevc`.
    /// MP4/MOV selections use their original movie timescale; Matroska/WebM uses nanoseconds.
    pub source_format: String,
    /// SHA-256 of the complete retained container, recomputed from ordered custody chunks.
    pub input_sha256: ContentDigest,
    /// Complete retained container length, including unselected tracks, structure and unread tail.
    pub input_bytes: u64,
    /// Retained container payload bytes read, including unselected media; exactly `input_bytes`.
    /// Metadata reads additionally consume any installed cumulative spool read allowance.
    pub source_bytes_read: u64,
    /// Native origin-replay reservations before I/O, independent of the reconstructed MP4.
    /// Zero for ordinary files; single-window replay charges the exact root and four children.
    /// Catalog/page replay also charges every original catalog root/index; recorder replay charges
    /// its exact receipt and complete original closure. Both include a conservative
    /// 4 MiB proof reservation. Other proof/authority reads keep their separately bounded owners.
    pub origin_read_bytes_charged: u64,
    /// Nonrefillable allowance for the separate native-origin replay reservations.
    pub maximum_origin_read_bytes: u64,
    /// The unique selected video track of the authenticated original.
    pub track_id: u64,
    /// Codec reparsed from that track and checked against the retained format.
    pub codec: VideoCodec,
    /// Unchanged import classification (`unknown` or `operator_assumption`).
    pub capture_time_label: String,
    /// Exact half-open movie-tick mapping, source sample indices, gaps and decode prerequisites.
    pub selection: MovieSelection,
}

fn demux_refusal(refusal: DemuxError, stage: &'static str) -> FileIngestError {
    match refusal {
        DemuxError::Cancelled => FileIngestError::CancellationRequested { stage },
        refusal => FileIngestError::Mp4Refused { refusal },
    }
}

fn container_refusal(format: &str, refusal: DemuxError, stage: &'static str) -> FileIngestError {
    match refusal {
        DemuxError::Cancelled => FileIngestError::CancellationRequested { stage },
        refusal if matches!(format, "mkvavc" | "mkvhevc") => {
            FileIngestError::MatroskaRefused { refusal }
        }
        refusal => demux_refusal(refusal, stage),
    }
}

impl RetainedFileImport {
    /// Select an exact half-open container presentation interval after custody checks.
    ///
    /// MP4/MOV requests use the original movie timescale. Matroska/WebM requests use nanoseconds,
    /// with durations taken only from explicit BlockDuration or track DefaultDuration. Neither
    /// timebase is a capture clock, and missing or unsupported timing refuses the whole selection.
    ///
    /// The complete retained container is read once, bounded by `read_limits.max_source_bytes` and the
    /// demuxer's absolute input ceiling **before** source allocation. The independent
    /// `selection_limits.max_source_bytes` bounds the quoted decode samples and their preroll;
    /// a small selection does not authorize an unbounded full-file read. Each chunk, the full
    /// original, every retained sample index/range/digest, and final root/completion authority
    /// are checked before any result is released. Cancellation or any refusal is atomic.
    /// An immutable owner shares its original read allowance across this operation and the
    /// caller's required final revalidation before releasing a report or optional export.
    ///
    /// Supports original `ADP-FILE-001` MP4/MOV or AVC/HEVC Matroska/WebM imports and completed native RTSP window,
    /// catalog, catalog-page and recorder-replay imports. Native origins additionally replay every retained packet,
    /// index, catalog and remux object, then match the complete MP4 byte-for-byte before selection.
    /// Their independent read allowance defaults to [`MAX_MOVIE_ORIGIN_READ_BYTES`]; use
    /// [`Self::select_movie_interval_with_origin_limit`] to narrow it. Native catalog admission
    /// requires identical initialization bytes. Only separately authorized gap-preserving
    /// requests admit decode gaps; selection keeps those gaps and separate decoder runs. No page
    /// boundary rebases the timeline or refills a budget. Movie ticks never imply UTC or a capture origin.
    pub fn select_movie_interval(
        &self,
        deployment: &dyn RetainedSource,
        query: Range<u64>,
        read_limits: RetainedReadLimits,
        selection_limits: MovieSelectionLimits,
        cx: &ReplayCx,
    ) -> Result<RetainedMovieSelection, FileIngestError> {
        self.select_movie_interval_with_origin_limit(
            deployment,
            query,
            read_limits,
            selection_limits,
            MAX_MOVIE_ORIGIN_READ_BYTES,
            cx,
        )
    }

    /// Select with an independently bounded native-origin replay allowance.
    ///
    /// The complete retained container read keeps its existing `read_limits` admission. For a
    /// native origin, every original root/child length is additionally reserved before its I/O,
    /// without refill; catalog/page replay first reserves its maximum proof length. Zero permits
    /// ordinary files but refuses native replay; values above [`MAX_MOVIE_ORIGIN_READ_BYTES`]
    /// refuse before I/O. Other proof/import-authority reads retain their existing separate bounds.
    pub fn select_movie_interval_with_origin_limit(
        &self,
        deployment: &dyn RetainedSource,
        query: Range<u64>,
        read_limits: RetainedReadLimits,
        selection_limits: MovieSelectionLimits,
        maximum_origin_read_bytes: u64,
        cx: &ReplayCx,
    ) -> Result<RetainedMovieSelection, FileIngestError> {
        let refusal = |error, stage| container_refusal(&self.manifest.format, error, stage);
        selection_limits
            .validate()
            .map_err(|error| refusal(error, STAGE_SELECT))?;
        if maximum_origin_read_bytes > MAX_MOVIE_ORIGIN_READ_BYTES {
            return Err(refusal(DemuxError::Limit, STAGE_ORIGIN));
        }
        if query.start >= query.end {
            return Err(refusal(DemuxError::Timeline, STAGE_SELECT));
        }
        let (source, origin_read_bytes_charged) = self.authenticated_movie_source(
            deployment,
            read_limits,
            maximum_origin_read_bytes,
            cx,
        )?;
        let (track_id, codec, selection) =
            select_container(&self.manifest, &source, query, selection_limits, cx)?;

        // Never release cached metadata after its witnessed custody becomes unavailable.
        // Reopening checks deletion, root/part closure and the exact completion binding again.
        self.revalidate(deployment, read_limits, cx)?;
        checkpoint(cx, STAGE_COMPLETE)?;
        Ok(RetainedMovieSelection {
            import_identity: self.import_identity,
            import_root: self.import_root,
            manifest_digest: self.manifest_digest,
            authority_anchor: self.authority_anchor.clone(),
            source_adapter_id: self.manifest.adapter_id.clone(),
            source_adapter_generation: self.manifest.adapter_generation.clone(),
            source_format: self.manifest.format.clone(),
            input_sha256: self.manifest.input_sha256,
            input_bytes: self.manifest.input_bytes,
            source_bytes_read: source.len() as u64,
            origin_read_bytes_charged,
            maximum_origin_read_bytes,
            track_id,
            codec,
            capture_time_label: self.manifest.capture_time_label.clone(),
            selection,
        })
    }
    /// Bound adjacent decoded samples to the retained container's declared media times. A
    /// break with a known hole also restarts tracking. Missing or reordered timing withdraws
    /// the negative bridge without suppressing the frames available for positive detection.
    // Retained from 33d690d5a for the orient coverage reader integration.
    #[allow(dead_code)]
    pub(crate) fn coverage_presentation_breaks(
        &self,
        deployment: &dyn RetainedSource,
        segments: Range<usize>,
        read_limits: RetainedReadLimits,
        cx: &ReplayCx,
    ) -> Result<(Vec<usize>, Vec<usize>), FileIngestError> {
        let format = self.manifest.format.as_str();
        if !matches!(format, "mkvavc" | "mkvhevc" | "mp4avc" | "mp4hevc") || segments.len() < 2 {
            return Ok((Vec::new(), Vec::new()));
        }
        let source = match self.authenticated_movie_source(
            deployment,
            read_limits,
            MAX_MOVIE_ORIGIN_READ_BYTES,
            cx,
        ) {
            Ok((source, _)) => source,
            Err(
                FileIngestError::Mp4Refused {
                    refusal: DemuxError::Unsupported,
                }
                | FileIngestError::MatroskaRefused {
                    refusal: DemuxError::Unsupported,
                },
            ) => return Ok((segments.skip(1).collect(), Vec::new())),
            Err(error) => return Err(error),
        };
        let refuse = |error| container_refusal(format, error, STAGE_PARSE);
        let limits =
            super::super::file_adapter::mp4_demux_limits(self.manifest.segment_spans.len());
        let mut check = || {
            cx.checkpoint(STAGE_PARSE)
                .map_err(|_| DemuxError::Cancelled)
        };
        let mut intervals = Vec::with_capacity(segments.len());
        let presentation_ordered;
        if matches!(format, "mkvavc" | "mkvhevc") {
            let movie = MatroskaVideo::parse_recovering_tail(&source, None, limits, &mut check)
                .map_err(refuse)?;
            verify_matroska_sample_index(&self.manifest, &source, &movie, || {
                checkpoint(cx, STAGE_INDEX)
            })?;
            presentation_ordered = movie
                .samples()
                .windows(2)
                .all(|pair| pair[0].timestamp < pair[1].timestamp);
            for index in segments.clone() {
                intervals.push(movie.declared_sample_interval_ns(index).map_err(refuse)?);
            }
        } else {
            let movie = AvcMp4::parse_inband_recovering_tail(&source, None, limits, &mut check)
                .map_err(refuse)?;
            verify_sample_index(&self.manifest, &source, &movie, || {
                checkpoint(cx, STAGE_INDEX)
            })?;
            presentation_ordered = movie
                .samples()
                .windows(2)
                .all(|pair| pair[0].presentation_time() < pair[1].presentation_time());
            for sample in movie
                .samples()
                .get(segments.clone())
                .ok_or_else(|| invalid("coverage sample range"))?
            {
                // The capture hint used these media PTS, before any movie edit-list mapping.
                let start = sample.presentation_time();
                intervals.push(Some(start..start + i128::from(sample.duration)));
            }
        }
        let mut breaks = Vec::new();
        let mut holes = Vec::new();
        for (pair, segment) in intervals.windows(2).zip(segments.skip(1)) {
            match (&pair[0], &pair[1]) {
                (Some(left), Some(right)) if left.end == right.start => continue,
                (Some(left), Some(right)) if presentation_ordered && left.end < right.start => {
                    holes.push(segment)
                }
                _ => {}
            }
            breaks.push(segment);
        }
        self.revalidate(deployment, read_limits, cx)?;
        Ok((breaks, holes))
    }

    fn authenticated_movie_source(
        &self,
        deployment: &dyn RetainedSource,
        read_limits: RetainedReadLimits,
        maximum_origin_read_bytes: u64,
        cx: &ReplayCx,
    ) -> Result<(Vec<u8>, u64), FileIngestError> {
        let refusal = |error, stage| container_refusal(&self.manifest.format, error, stage);
        let maximum = source_admission(&self.manifest, read_limits)?;
        checkpoint(cx, STAGE_SOURCE)?;
        self.revalidate(deployment, read_limits, cx)?;
        self.admit_media_range(deployment, 0, self.manifest.input_bytes, cx)?;

        // A checked absolute ceiling applies even if the caller supplied an enormous retained
        // source limit. Original-file reads hold this buffer plus at most one bounded chunk.
        // Native replay additionally holds bounded proof/window data and reconstructed media,
        // under the recording owners' existing 32 MiB window and 64 MiB catalog media ceilings.
        let mut source = Vec::new();
        source
            .try_reserve_exact(maximum)
            .map_err(|_| refusal(DemuxError::Limit, STAGE_SOURCE))?;
        let mut source_hash = Sha256Hasher::new();
        for index in 0..self.manifest.ordered_chunks.len() {
            let bytes = verified_chunk(&self.manifest, index, &mut |digest, length| {
                checkpoint(cx, STAGE_SOURCE)?;
                let length = usize::try_from(length)
                    .map_err(|_| invalid("movie source chunk length overflow"))?;
                deployment.read_object_bounded(digest, length)
            })?;
            if source
                .len()
                .checked_add(bytes.len())
                .is_none_or(|n| n > maximum)
            {
                return Err(invalid("movie source exceeds its retained length"));
            }
            for part in bytes.chunks(HASH_CHECKPOINT_BYTES) {
                checkpoint(cx, STAGE_SOURCE)?;
                source_hash.update(part);
                source.extend_from_slice(part);
            }
        }
        let input_sha256 = ContentDigest::new(DigestAlgorithm::Sha256, source_hash.finalize()?);
        if source.len() != maximum || input_sha256 != self.manifest.input_sha256 {
            return Err(ContractError::DigestMismatch.into());
        }

        // Completion membership alone does not authenticate original packets. The existing
        // codec-owned verifier rereads their exact retained closure and reconstructs the native
        // packet -> NAL -> MP4/timing mapping. Comparing offset zero through the complete source
        // also covers configuration, unselected samples and container structure. The cache is
        // local to this call and is dropped immediately after verification, never reused as
        // future on-disk availability or as a substitute for final membership revalidation.
        let mut origin_read_bytes_charged = 0_u64;
        let mut reserve_origin = |bytes| {
            checkpoint(cx, STAGE_ORIGIN)?;
            let required = origin_read_bytes_charged
                .checked_add(bytes)
                .ok_or_else(|| refusal(DemuxError::Limit, STAGE_ORIGIN))?;
            if required > maximum_origin_read_bytes {
                return Err(FileIngestError::SpoolCapacityExceeded {
                    limit: "movie_origin_read_bytes",
                    required,
                    available: maximum_origin_read_bytes,
                });
            }
            origin_read_bytes_charged = required;
            Ok(())
        };
        rtsp_import::verify_range_budgeted(
            deployment,
            &self.manifest,
            0,
            &source,
            cx,
            &mut None,
            &mut reserve_origin,
        )?;
        rtsp_import::verify_catalog_range_budgeted(
            deployment,
            &self.manifest,
            0,
            &source,
            cx,
            &mut None,
            &mut reserve_origin,
        )?;
        rtsp_import::replay::verify_range_budgeted(
            deployment,
            &self.manifest,
            0,
            &source,
            cx,
            &mut None,
            &mut reserve_origin,
        )?;

        Ok((source, origin_read_bytes_charged))
    }
}

fn select_container(
    manifest: &FileImportManifest,
    source: &[u8],
    query: Range<u64>,
    limits: MovieSelectionLimits,
    cx: &ReplayCx,
) -> Result<(u64, VideoCodec, MovieSelection), FileIngestError> {
    let refusal = |error, stage| container_refusal(&manifest.format, error, stage);
    let parse_limits = super::super::file_adapter::mp4_demux_limits(manifest.segment_spans.len());
    let mut parse_check = || {
        cx.checkpoint(STAGE_PARSE)
            .map_err(|_| DemuxError::Cancelled)
    };
    let mut select_check = || {
        cx.checkpoint(STAGE_SELECT)
            .map_err(|_| DemuxError::Cancelled)
    };
    match manifest.format.as_str() {
        "mp4avc" | "mp4hevc" => {
            let movie =
                AvcMp4::parse_inband_recovering_tail(source, None, parse_limits, &mut parse_check)
                    .map_err(|error| refusal(error, STAGE_PARSE))?;
            verify_sample_index(manifest, source, &movie, || checkpoint(cx, STAGE_INDEX))?;
            let selection = movie
                .select_movie_interval_with_checkpoint(query, limits, &mut select_check)
                .map_err(|error| refusal(error, STAGE_SELECT))?;
            Ok((u64::from(movie.track_id()), movie.codec(), selection))
        }
        "mkvavc" | "mkvhevc" => {
            let movie =
                MatroskaVideo::parse_recovering_tail(source, None, parse_limits, &mut parse_check)
                    .map_err(|error| refusal(error, STAGE_PARSE))?;
            verify_matroska_sample_index(manifest, source, &movie, || checkpoint(cx, STAGE_INDEX))?;
            let selection = movie
                .select_movie_interval_with_checkpoint(query, limits, &mut select_check)
                .map_err(|error| refusal(error, STAGE_SELECT))?;
            Ok((movie.track_number(), movie.codec(), selection))
        }
        _ => Err(refusal(DemuxError::Unsupported, STAGE_PARSE)),
    }
}

fn source_admission(
    manifest: &FileImportManifest,
    limits: RetainedReadLimits,
) -> Result<usize, FileIngestError> {
    let file_origin = manifest.adapter_id == ADP_FILE_ROW_ID
        && manifest.adapter_generation == ADP_FILE_GENERATION;
    let native_origin = matches!(
        manifest.adapter_id.as_str(),
        rtsp_import::ADAPTER
            | rtsp_import::catalog::ADAPTER
            | rtsp_import::pages::ADAPTER
            | rtsp_import::gaps::ADAPTER
            | rtsp_import::replay::ADAPTER
    );
    let supported = match manifest.format.as_str() {
        "mp4avc" | "mp4hevc" => file_origin || native_origin,
        // Existing native origins reconstruct an MP4. Their authority cannot be used to
        // authenticate a differently packaged source, even when its sample bytes agree.
        "mkvavc" | "mkvhevc" => file_origin,
        _ => false,
    };
    let refusal = |error| container_refusal(&manifest.format, error, STAGE_SOURCE);
    if !supported {
        return Err(refusal(DemuxError::Unsupported));
    }
    if manifest.input_bytes > MAX_MP4_INPUT_BYTES as u64 {
        return Err(refusal(DemuxError::Limit));
    }
    manifest.validate_structure(limits)?;
    usize::try_from(manifest.input_bytes).map_err(|_| refusal(DemuxError::Limit))
}

/// The import metadata is authenticated, but it is not a substitute for the sample tables.
/// Verify every coding index against the original before exposing any selected segment index.
fn verify_sample_index(
    manifest: &FileImportManifest,
    source: &[u8],
    movie: &AvcMp4<'_>,
    mut check: impl FnMut() -> Result<(), FileIngestError>,
) -> Result<(), FileIngestError> {
    let format = match movie.codec() {
        VideoCodec::Avc => "mp4avc",
        VideoCodec::Hevc => "mp4hevc",
    };
    if manifest.format != format || manifest.segment_spans.len() != movie.samples().len() {
        return Err(invalid(
            "movie track or sample count differs from retained segments",
        ));
    }
    for (index, (sample, segment)) in movie
        .samples()
        .iter()
        .zip(&manifest.segment_spans)
        .enumerate()
    {
        check()?;
        let expected_gap = if matches!(
            manifest.adapter_id.as_str(),
            rtsp_import::gaps::ADAPTER | rtsp_import::replay::ADAPTER
        ) && index > 0
        {
            let previous = &movie.samples()[index - 1];
            let end = previous
                .decode_time
                .checked_add(u64::from(previous.duration))
                .ok_or_else(|| invalid("movie sample decode interval overflow"))?;
            if end > sample.decode_time {
                return Err(invalid("native movie samples overlap in decode time"));
            }
            end < sample.decode_time
        } else {
            false
        };
        if sample.index != index
            || segment.segment_index != index
            || sample.source.start as u64 != segment.offset
            || sample.source.len() as u64 != segment.len
            || segment.gap_before != expected_gap
        {
            return Err(invalid(
                "movie sample index or range differs from retained segment",
            ));
        }
        let bytes = source
            .get(sample.source.clone())
            .ok_or_else(|| invalid("movie sample outside retained source"))?;
        let mut hasher = Sha256Hasher::new();
        for part in bytes.chunks(HASH_CHECKPOINT_BYTES) {
            check()?;
            hasher.update(part);
        }
        let actual = ContentDigest::new(DigestAlgorithm::Sha256, hasher.finalize()?);
        if actual != segment.segment_sha256 {
            return Err(FileIngestError::SegmentDigestMismatch {
                segment_index: index,
                expected: segment.segment_sha256,
                actual,
            });
        }
    }
    verify_tail(manifest, source.len(), movie.truncated_tail())
}

/// Matroska durations augment the transient timeline, never the original import identity.
/// Every ordinal and exact block-payload range must still match the completed import before
/// selecting any interval, including blocks not requested by the caller.
fn verify_matroska_sample_index(
    manifest: &FileImportManifest,
    source: &[u8],
    movie: &MatroskaVideo<'_>,
    mut check: impl FnMut() -> Result<(), FileIngestError>,
) -> Result<(), FileIngestError> {
    let format = match movie.codec() {
        VideoCodec::Avc => "mkvavc",
        VideoCodec::Hevc => "mkvhevc",
    };
    if manifest.format != format || manifest.segment_spans.len() != movie.samples().len() {
        return Err(invalid(
            "movie track or sample count differs from retained segments",
        ));
    }
    for (index, (sample, segment)) in movie
        .samples()
        .iter()
        .zip(&manifest.segment_spans)
        .enumerate()
    {
        check()?;
        if sample.index != index
            || segment.segment_index != index
            || sample.source.start as u64 != segment.offset
            || sample.source.len() as u64 != segment.len
            || segment.gap_before
        {
            return Err(invalid(
                "movie sample index or range differs from retained segment",
            ));
        }
        let bytes = source
            .get(sample.source.clone())
            .ok_or_else(|| invalid("movie sample outside retained source"))?;
        let mut hasher = Sha256Hasher::new();
        for part in bytes.chunks(HASH_CHECKPOINT_BYTES) {
            check()?;
            hasher.update(part);
        }
        let actual = ContentDigest::new(DigestAlgorithm::Sha256, hasher.finalize()?);
        if actual != segment.segment_sha256 {
            return Err(FileIngestError::SegmentDigestMismatch {
                segment_index: index,
                expected: segment.segment_sha256,
                actual,
            });
        }
    }
    verify_tail(manifest, source.len(), movie.truncated_tail())
}

fn verify_tail(
    manifest: &FileImportManifest,
    source_bytes: usize,
    truncated_tail: Option<usize>,
) -> Result<(), FileIngestError> {
    let mut tails = manifest
        .omission_spans
        .iter()
        .filter(|span| span.reason == super::super::CONTAINER_TRUNCATED_TAIL_REASON);
    match (truncated_tail, tails.next(), tails.next()) {
        (None, None, None) => Ok(()),
        (Some(offset), Some(span), None)
            if span.offset == offset as u64
                && span.offset.checked_add(span.len) == Some(source_bytes as u64) =>
        {
            Ok(())
        }
        _ => Err(invalid(
            "movie truncated tail differs from retained omission",
        )),
    }
}

#[cfg(test)]
mod tests;
