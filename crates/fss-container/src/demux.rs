#![forbid(unsafe_code)]
//! Source-preserving AVC/HEVC MP4 demultiplexing (FSS-115).
//!
//! The admitted profile is self-contained ISO BMFF, indexed (`moov` sample tables), fragmented
//! (`mvex` plus `moof`/`trun`), or an indexed prefix followed by fragments, with one selected
//! `avc1` or `hvc1`/`hev1` video sample
//! description. Decode/composition ticks, edit lists and the track matrix are
//! preserved, not interpreted as capture time or silently applied to an elementary stream.
//! Other tracks remain outside the selection. Their bounded extents may be inspected when
//! a selected fragment inherits its byte base; their payloads are not decoded or exported.
//! No decoder, filesystem or effect runs.
//!
//! The historical `parse*` entrypoints preserve that profile. Explicit `parse_inband*`
//! entrypoints additionally admit bounded `avc3`/`hev1` parameter updates, source-linked
//! per-sample configurations and self-contained random-access extraction.

use std::ops::Range;
mod reader;
use reader::{Reader, full, one, optional};
mod tables;
use tables::*;
mod flv;
mod fragments;
pub use flv::{FlvSample, FlvTag, FlvVideo};
mod inband;
pub use inband::{
    InbandBootstrap, InbandConfiguration, InbandSampleEntry, InbandSampleParameters,
    ParameterSetSource, SampleConfiguration,
};
mod matroska;
pub(crate) use matroska::probe_configuration as probe_matroska_configuration;
pub use matroska::{
    MatroskaDecodeSpan, MatroskaDurationSource, MatroskaElement, MatroskaPresentation,
    MatroskaSample, MatroskaSelection, MatroskaSelectionLimits, MatroskaTrack, MatroskaVideo,
};
mod timeline;
pub use timeline::{
    MovieDecodeSpan, MovieEditSelection, MovieGap, MovieGapKind, MovieInterval,
    MovieSampleSelection, MovieSelection, MovieSelectionLimits,
};

/// Hard source byte ceiling, independent of media-decode limits.
pub const MAX_MP4_INPUT_BYTES: usize = 512 * 1024 * 1024;
/// Hard count of samples in the selected track.
pub const MAX_MP4_SAMPLES: usize = 65_536;
/// Hard output ceiling; expansion is checked before allocating Annex-B bytes.
pub const MAX_ANNEX_B_BYTES: usize = 256 * 1024 * 1024;

/// Owner-narrowable aggregate parser and extraction bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DemuxLimits {
    /// Entire source file bytes.
    pub maximum_input_bytes: usize,
    /// Sum of top-level non-mdat boxes, including their headers.
    pub maximum_metadata_bytes: usize,
    /// Box headers visited across the complete parse.
    pub maximum_boxes: usize,
    /// Tracks listed, selected or not.
    pub maximum_tracks: usize,
    /// Selected video samples.
    pub maximum_samples: usize,
    /// Sum of selected sample/configuration/edit and required predecessor table entries.
    pub maximum_table_entries: usize,
    /// Configuration and selected-track NAL units, across the complete parse.
    pub maximum_nals: usize,
    /// Complete extracted elementary stream, including synthesized start codes.
    pub maximum_output_bytes: usize,
}
impl Default for DemuxLimits {
    fn default() -> Self {
        Self {
            maximum_input_bytes: 128 * 1024 * 1024,
            maximum_metadata_bytes: 8 * 1024 * 1024,
            maximum_boxes: 4096,
            maximum_tracks: 16,
            maximum_samples: MAX_MP4_SAMPLES,
            maximum_table_entries: 1_048_576,
            maximum_nals: 262_144,
            maximum_output_bytes: 128 * 1024 * 1024,
        }
    }
}
impl DemuxLimits {
    /// Invalid limits refuse rather than silently widen or clamp the request.
    pub fn validate(self) -> Result<(), DemuxError> {
        if !(8..=MAX_MP4_INPUT_BYTES).contains(&self.maximum_input_bytes)
            || !(8..=32 * 1024 * 1024).contains(&self.maximum_metadata_bytes)
            || !(1..=65_536).contains(&self.maximum_boxes)
            || !(1..=64).contains(&self.maximum_tracks)
            || !(1..=MAX_MP4_SAMPLES).contains(&self.maximum_samples)
            || !(1..=1_048_576).contains(&self.maximum_table_entries)
            || !(1..=262_144).contains(&self.maximum_nals)
            || !(1..=MAX_ANNEX_B_BYTES).contains(&self.maximum_output_bytes)
        {
            return Err(DemuxError::Limit);
        }
        Ok(())
    }
}

/// Non-disclosing refusal. Errors never return a partial index or partial extraction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DemuxError {
    /// A bounded byte field extends beyond its containing box.
    Truncated,
    /// Invalid box, offset, overlap, count, data reference or sample-table relationship.
    Layout,
    /// A required box is missing.
    MissingBox([u8; 4]),
    /// A singleton box was supplied more than once.
    DuplicateBox([u8; 4]),
    /// Unsupported version, codec, encryption, fragmentation or external media reference.
    Unsupported,
    /// A selected track is absent, or more than one video track requires explicit selection.
    TrackSelection,
    /// Invalid time scale, time-table count, duration or arithmetic.
    Timeline,
    /// Invalid configuration or length-prefixed NAL framing, or changed avc1 parameter sets.
    Nal,
    /// Extraction must begin at a declared sync sample containing an IDR NAL.
    RandomAccessRequired,
    /// A caller ceiling, allocation or checked arithmetic bound was exceeded.
    Limit,
    /// Explicit owner checkpoint requested cancellation.
    Cancelled,
}
impl std::fmt::Display for DemuxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "indexed AVC MP4 demux refusal: {self:?}")
    }
}
impl std::error::Error for DemuxError {}

/// Shared video coding identity, preserved at its historical public path.
pub use crate::video_codec::VideoCodec;

/// Reuse the demuxer's exact configuration-record grammar for bounded initialization probes.
/// The supplied range contains an `avcC`/`hvcC` body in the original source, not a reconstructed
/// Annex-B stream. Returned ranges remain in that source; the count includes admitted SEI NALs.
pub(crate) fn probe_parameter_sets(
    source: &[u8],
    codec: VideoCodec,
    body: Range<usize>,
    maximum_nals: usize,
    check: &mut dyn FnMut() -> Result<(), DemuxError>,
) -> Result<(Vec<Range<usize>>, usize), DemuxError> {
    if source.len() > 4096 || !(1..=64).contains(&maximum_nals) {
        return Err(DemuxError::Limit);
    }
    source.get(body.clone()).ok_or(DemuxError::Layout)?;
    let limits = DemuxLimits {
        maximum_input_bytes: 4096,
        maximum_metadata_bytes: 4096,
        maximum_table_entries: 128,
        maximum_nals,
        ..DemuxLimits::default()
    };
    let mut reader = Reader::new(source, limits, check);
    let config = reader::BoxRef {
        kind: if codec == VideoCodec::Avc {
            *b"avcC"
        } else {
            *b"hvcC"
        },
        start: body.start,
        body,
    };
    let (_, parameters) = match codec {
        VideoCodec::Avc => avc_configuration(&mut reader, &config)?,
        VideoCodec::Hevc => hevc_configuration(&mut reader, &config)?,
    };
    Ok((parameters, reader.nals))
}

/// One original media sample in decode order. All offsets address the original MP4 file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvcSample {
    /// Zero-based selected-track sample number, not a physical capture sequence.
    pub index: usize,
    /// Original length-prefixed sample bytes.
    pub source: Range<usize>,
    /// Decode time in the selected media's time scale.
    pub decode_time: u64,
    /// Positive sample duration in media ticks.
    pub duration: u32,
    /// Signed composition offset; version-0 offsets remain unsigned values widened to i64.
    pub composition_offset: i64,
    /// Container sync-table assertion, not proof of a decodable picture.
    pub sync_sample: bool,
    /// A random-access picture NAL was present in the validated length-prefixed sample: an
    /// H.264 IDR slice (type 5) or an H.265 IRAP slice segment (types 16..=21).
    pub contains_idr: bool,
}
impl AvcSample {
    /// Exact media presentation ticks before edit-list mapping, possibly negative.
    pub fn presentation_time(&self) -> i128 {
        i128::from(self.decode_time) + i128::from(self.composition_offset)
    }
}

/// A unit-rate edit; preserved as metadata, never silently applied to extracted NAL bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mp4Edit {
    /// Duration in the movie time scale, not the selected media time scale.
    pub movie_duration: u64,
    /// Media start ticks; -1 denotes an empty edit.
    pub media_time: i64,
}

/// Tracks present in the source. Nonselected tracks are not decoded or exported.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mp4Track {
    /// tkhd identifier.
    pub id: u32,
    /// hdlr media handler, for example `vide` or `soun`.
    pub handler: [u8; 4],
}

/// An immutable, fully checked selection borrowing its exact original source.
#[derive(Debug)]
pub struct AvcMp4<'a> {
    source: &'a [u8],
    codec: VideoCodec,
    track: u32,
    tracks: Vec<Mp4Track>,
    movie_timescale: u32,
    timescale: u32,
    dimensions: [u16; 2],
    matrix: [i32; 9],
    edits: Vec<Mp4Edit>,
    length_bytes: usize,
    parameter_sets: Vec<Range<usize>>,
    samples: Vec<AvcSample>,
    limits: DemuxLimits,
    tail: Option<usize>,
    boxes_visited: usize,
    table_entries: usize,
    nals_inspected: usize,
    sample_entry: [u8; 4],
    sample_entry_range: Range<usize>,
    configuration_record: Range<usize>,
    inband: Option<Vec<SampleConfiguration>>,
    composition_shift: bool,
}

// An unedited extending movie can declare the end of the indexed presentations
// from media time zero. This check never supplies a fragment's decode start.
fn validate_indexed_duration(
    reader: &mut Reader<'_, '_>,
    declared: u64,
    timing: &[(u64, u32)],
    composition: &[i64],
    admit_presentation_end: bool,
) -> Result<(), DemuxError> {
    let decode_end = timing
        .last()
        .and_then(|(time, duration)| time.checked_add(u64::from(*duration)))
        .ok_or(DemuxError::Timeline)?;
    if declared == u64::MAX || declared == decode_end {
        return Ok(());
    }
    if !admit_presentation_end || declared < decode_end {
        return Err(DemuxError::Timeline);
    }
    let mut presentation_end = 0;
    for (&(time, duration), &offset) in timing.iter().zip(composition) {
        reader.checkpoint()?;
        let offset = u64::try_from(offset).map_err(|_| DemuxError::Timeline)?;
        let end = time
            .checked_add(offset)
            .and_then(|pts| pts.checked_add(u64::from(duration)))
            .ok_or(DemuxError::Timeline)?;
        presentation_end = presentation_end.max(end);
    }
    if declared != presentation_end {
        return Err(DemuxError::Timeline);
    }
    Ok(())
}

impl<'a> AvcMp4<'a> {
    /// Parse an exact source buffer. More than one video track requires an explicit track ID.
    pub fn parse(
        source: &'a [u8],
        track: Option<u32>,
        limits: DemuxLimits,
    ) -> Result<Self, DemuxError> {
        Self::parse_with_checkpoint(source, track, limits, &mut || Ok(()))
    }
    /// Same parser with cooperative checkpoints at box, table and NAL boundaries.
    pub fn parse_with_checkpoint(
        source: &'a [u8],
        track: Option<u32>,
        limits: DemuxLimits,
        check: &mut dyn FnMut() -> Result<(), DemuxError>,
    ) -> Result<Self, DemuxError> {
        Self::parse_inner(source, track, limits, check, false, false)
    }
    /// Like [`Self::parse_with_checkpoint`], but a fragmented movie its writer never finished
    /// (power loss, a crashed recorder) is admitted up to its last complete movie fragment: the
    /// top-level boxes end at the first one the bytes run out in, and a final `moof` without a
    /// complete `mdat` after it is dropped. [`Self::truncated_tail`] reports where the unread
    /// tail starts. A complete indexed prefix of a movie declaring fragments also survives,
    /// even if its first fragment was cut. A purely indexed movie cannot be recovered (its
    /// sample tables describe the whole file) and still refuses. Malformations in the retained
    /// prefix also refuse; discarded tail metadata is not validated. Indexed sample bytes must
    /// always be complete.
    pub fn parse_recovering_tail(
        source: &'a [u8],
        track: Option<u32>,
        limits: DemuxLimits,
        check: &mut dyn FnMut() -> Result<(), DemuxError>,
    ) -> Result<Self, DemuxError> {
        Self::parse_inner(source, track, limits, check, true, false)
    }
    /// Admit source-linked `avc3`/`hev1` in-band configuration in addition to the historical
    /// profile. Parameter replacements are identified by their bitstream IDs, each sample's
    /// referenced configuration is bound, and random access must be self-contained against
    /// the sample entry plus that sample. No pixels or capture timestamps are inferred.
    pub fn parse_inband(
        source: &'a [u8],
        track: Option<u32>,
        limits: DemuxLimits,
    ) -> Result<Self, DemuxError> {
        Self::parse_inband_with_checkpoint(source, track, limits, &mut || Ok(()))
    }
    /// In-band-aware parsing with cancellation at bounded syntax and sample boundaries.
    pub fn parse_inband_with_checkpoint(
        source: &'a [u8],
        track: Option<u32>,
        limits: DemuxLimits,
        check: &mut dyn FnMut() -> Result<(), DemuxError>,
    ) -> Result<Self, DemuxError> {
        Self::parse_inner(source, track, limits, check, false, true)
    }
    /// In-band-aware parsing with the same complete-fragment recovery policy as
    /// [`Self::parse_recovering_tail`]. No malformed configuration is recovered or concealed.
    pub fn parse_inband_recovering_tail(
        source: &'a [u8],
        track: Option<u32>,
        limits: DemuxLimits,
        check: &mut dyn FnMut() -> Result<(), DemuxError>,
    ) -> Result<Self, DemuxError> {
        Self::parse_inner(source, track, limits, check, true, true)
    }
    fn parse_inner(
        source: &'a [u8],
        track: Option<u32>,
        limits: DemuxLimits,
        check: &mut dyn FnMut() -> Result<(), DemuxError>,
        recover: bool,
        admit_inband: bool,
    ) -> Result<Self, DemuxError> {
        limits.validate()?;
        if source.len() > limits.maximum_input_bytes {
            return Err(DemuxError::Limit);
        }
        let mut r = Reader::new(source, limits, check);
        let (mut top, mut tail) = if recover {
            r.complete_top_level()?
        } else {
            (r.children(0..source.len(), true)?, None)
        };
        // A final fragment without media is cut even when the cut fell on a box boundary.
        if recover
            && let Some(last) = top.iter().rposition(|b| b.kind == *b"moof")
            && !top[last..].iter().any(|b| b.kind == *b"mdat")
        {
            tail = Some(top[last].start);
            top.truncate(last);
        }
        // A trailing CMAF `styp` segment header with no following complete fragment is cut in
        // recovery mode and refused in strict mode.
        if let Some(last_styp) = top.iter().rposition(|b| b.kind == *b"styp")
            && !top[last_styp..].iter().any(|b| b.kind == *b"moof")
        {
            if recover {
                tail = Some(top[last_styp].start);
                top.truncate(last_styp);
            } else {
                return Err(DemuxError::Truncated);
            }
        }
        // Validate every retained CMAF `styp` segment-type box layout (major brand + minor version +
        // zero or more 4-byte compatible brands).
        for styp in top.iter().filter(|b| b.kind == *b"styp") {
            let styp_body = r.body(styp);
            if styp_body.len() < 8 || !(styp_body.len() - 8).is_multiple_of(4) {
                return Err(DemuxError::Layout);
            }
        }
        let ftyp = one(&top, b"ftyp")?;
        let brands = r.body(&ftyp);
        if brands.len() < 8 || !(brands.len() - 8).is_multiple_of(4) {
            return Err(DemuxError::Layout);
        }
        // These ordinary ISO BMFF brands, ISO/IEC 23000-19 CMAF brands, and QuickTime (`qt  `,
        // read through the same boxes: `mhlr` handlers, self-contained `alis` references), add no
        // unsupported interpretation.
        let supported = |b: &[u8]| {
            matches!(
                b,
                b"isom"
                    | b"iso2"
                    | b"iso3"
                    | b"iso4"
                    | b"iso5"
                    | b"iso6"
                    | b"mp41"
                    | b"mp42"
                    | b"avc1"
                    | b"hev1"
                    | b"hvc1"
                    | b"cmfc"
                    | b"cmf2"
                    | b"cmfs"
                    | b"msdh"
                    | b"msix"
                    | b"qt  "
            ) || (admit_inband && b == b"avc3")
        };
        if !supported(&brands[..4]) && !brands[8..].as_chunks::<4>().0.iter().any(|b| supported(b))
        {
            return Err(DemuxError::Unsupported);
        }
        let has_fragments = top.iter().any(|b| b.kind == *b"moof");
        let media: Vec<_> = top
            .iter()
            .filter(|b| b.kind == *b"mdat")
            .map(|b| b.body.clone())
            .collect();
        if media.is_empty() {
            return Err(DemuxError::MissingBox(*b"mdat"));
        }
        let media_bytes = media.iter().try_fold(0_usize, |n, b| {
            n.checked_add(b.len()).ok_or(DemuxError::Limit)
        })?;
        if tail.unwrap_or(source.len()) - media_bytes > limits.maximum_metadata_bytes {
            return Err(DemuxError::Limit);
        }
        let moov = one(&top, b"moov")?;
        let movie = r.children(moov.body, false)?;
        if movie.iter().any(|b| b.kind == *b"cmov") {
            return Err(DemuxError::Unsupported);
        }
        // Movie fragments require mvex. It may also declare future fragments after a complete
        // indexed prefix: a recorder can stop before writing its first moof.
        let mvex = optional(&movie, b"mvex")?;
        if tail.is_some() && mvex.is_none() {
            return Err(DemuxError::Truncated);
        }
        if has_fragments && mvex.is_none() {
            return Err(DemuxError::Unsupported);
        }
        let mvhd = one(&movie, b"mvhd")?;
        let movie_timescale = time_header(r.body(&mvhd))?.0;
        let mut tracks = Vec::new();
        let mut track_sources = Vec::new();
        let mut selected = None;
        let mut videos = 0;
        for trak in movie.iter().filter(|b| b.kind == *b"trak") {
            if tracks.len() == limits.maximum_tracks {
                return Err(DemuxError::Limit);
            }
            let children = r.children(trak.body.clone(), false)?;
            let tkhd = one(&children, b"tkhd")?;
            let (id, matrix) = track_header(r.body(&tkhd))?;
            if tracks.iter().any(|t: &Mp4Track| t.id == id) {
                return Err(DemuxError::Layout);
            }
            let mdia = one(&children, b"mdia")?;
            let contents = r.children(mdia.body.clone(), false)?;
            let handler = one(&contents, b"hdlr")?;
            let h = r.body(&handler);
            full(h, 0, 0)?;
            if h.len() < 24 {
                return Err(DemuxError::Truncated);
            }
            let handler: [u8; 4] = h[8..12].try_into().map_err(|_| DemuxError::Layout)?;
            tracks.push(Mp4Track { id, handler });
            track_sources.push((id, mdia));
            if handler == *b"vide" {
                videos += 1;
                if track.is_none() || track == Some(id) {
                    selected = Some((id, matrix, children, contents));
                }
            }
        }
        if track.is_none() && videos != 1 {
            return Err(DemuxError::TrackSelection);
        }
        let (track, matrix, track_boxes, media_boxes) =
            selected.ok_or(DemuxError::TrackSelection)?;
        let edits = parse_edits(&mut r, &track_boxes)?;
        let mdhd = one(&media_boxes, b"mdhd")?;
        let mdhd_body = r.body(&mdhd);
        let mdhd_len = match mdhd_body.first() {
            Some(0) => 24,
            Some(1) => 36,
            _ => return Err(DemuxError::Unsupported),
        };
        if mdhd_body.len() != mdhd_len {
            return Err(DemuxError::Layout);
        }
        let (timescale, declared_duration) = time_header(mdhd_body)?;
        let minf = one(&media_boxes, b"minf")?;
        let info = r.children(minf.body, false)?;
        validate_data_reference(&mut r, &info)?;
        let stbl = one(&info, b"stbl")?;
        let tables = r.children(stbl.body, false)?;
        // Historical parsing/extraction preserves this box without interpreting its ISO/QT
        // timeline conventions. The explicit movie-time selector must not silently ignore it.
        let composition_shift = tables.iter().any(|b| b.kind == *b"cslg");
        // Auxiliary encryption and alternate layout tables cannot be ignored.
        if tables
            .iter()
            .any(|b| matches!(&b.kind, b"senc" | b"saiz" | b"saio" | b"sgpd" | b"sbgp"))
        {
            return Err(DemuxError::Unsupported);
        }
        let stsd = one(&tables, b"stsd")?;
        let Configuration {
            codec,
            dimensions,
            length: length_bytes,
            parameters: parameter_sets,
            entry: sample_entry,
            entry_range: sample_entry_range,
            record: configuration_record,
            complete,
        } = configuration(&mut r, &stsd, admit_inband)?;
        let may_change = admit_inband && matches!(&sample_entry, b"avc3" | b"hev1");
        let mut needs_inband = sample_entry == *b"avc3";
        if may_change && codec == VideoCodec::Hevc {
            for kind in 32..=34 {
                needs_inband |= !parameter_sets
                    .iter()
                    .any(|p| hevc_nal_kind(&source[p.clone()]).is_ok_and(|value| value == kind));
            }
        }
        let sizes = sizes(&mut r, &tables)?;
        let mut entries: Vec<fragments::FragmentSample> = if sizes.is_empty() {
            Vec::new()
        } else {
            let offsets = offsets(&mut r, &tables)?;
            let locations = locations(&mut r, &one(&tables, b"stsc")?, &sizes, &offsets, &media)?;
            let timing = timing(&mut r, &one(&tables, b"stts")?, sizes.len())?;
            let composition = composition(&mut r, optional(&tables, b"ctts")?, sizes.len())?;
            validate_indexed_duration(
                &mut r,
                declared_duration,
                &timing,
                &composition,
                mvex.is_some() && edits.is_empty() && !composition_shift,
            )?;
            let sync = sync_samples(&mut r, optional(&tables, b"stss")?, sizes.len())?;
            locations
                .into_iter()
                .zip(timing)
                .zip(composition)
                .zip(sync)
                .map(|(((range, (decode, duration)), offset), sync)| {
                    (range, decode, duration, offset, sync)
                })
                .collect()
        };
        if let Some(mvex) = mvex {
            // ISO BMFF fragments extend the indexed movie. Reuse one sample vector so decode
            // continuity, sample limits and source-range overlap checks include both parts.
            fragments::append(
                &mut r,
                &top,
                &mvex,
                track,
                &track_sources,
                &media,
                &mut entries,
            )?;
        }
        if entries.is_empty() {
            return Err(DemuxError::Layout);
        }
        let mut samples = Vec::with_capacity(entries.len());
        for (index, (range, decode_time, duration, composition_offset, sync_sample)) in
            entries.into_iter().enumerate()
        {
            let (contains_idr, changed) = sample_framing(
                &mut r,
                source,
                codec,
                length_bytes,
                &parameter_sets,
                range.clone(),
                may_change,
            )?;
            needs_inband |= changed;
            samples.push(AvcSample {
                index,
                source: range,
                decode_time,
                duration,
                composition_offset,
                sync_sample,
                contains_idr,
            });
        }
        let inband = if needs_inband {
            Some(inband::index(
                &mut r,
                codec,
                length_bytes,
                &parameter_sets,
                &samples,
                complete,
            )?)
        } else {
            None
        };
        r.checkpoint()?;
        Ok(Self {
            source,
            codec,
            track,
            tracks,
            movie_timescale,
            timescale,
            dimensions,
            matrix,
            edits,
            length_bytes,
            parameter_sets,
            samples,
            limits,
            tail,
            boxes_visited: r.boxes,
            table_entries: r.entries,
            nals_inspected: r.nals,
            sample_entry,
            sample_entry_range,
            configuration_record,
            inband,
            composition_shift,
        })
    }
    /// Exact borrowed original container bytes, not normalized media.
    pub fn source(&self) -> &'a [u8] {
        self.source
    }
    /// Video coding of the selected track.
    pub const fn codec(&self) -> VideoCodec {
        self.codec
    }
    /// Original four-byte video sample-entry type; never normalized from `avc3` to `avc1`.
    pub const fn sample_entry(&self) -> [u8; 4] {
        self.sample_entry
    }
    /// Complete original sample-entry box. A retained in-band importer can preserve this one
    /// metadata span and later validate it through [`InbandSampleEntry`] without reopening a
    /// mutable original file or inventing an initialization NAL.
    pub fn sample_entry_range(&self) -> Range<usize> {
        self.sample_entry_range.clone()
    }
    /// Original `avcC`/`hvcC` payload, including its NAL-length field and completeness flags.
    /// This remains available when all parameter sets occur only in media samples.
    pub fn configuration_record(&self) -> Range<usize> {
        self.configuration_record.clone()
    }
    /// True only when admission used the added in-band reconstruction profile. A historically
    /// admitted `hev1` with unchanged out-of-band parameters retains its original profile.
    pub const fn uses_inband_configuration(&self) -> bool {
        self.inband.is_some()
    }
    /// Source-linked parameter closure actually referenced by an in-band sample. Static legacy
    /// configurations return `None`; use [`Self::parameter_sets`] for those.
    pub fn sample_configuration(&self, index: usize) -> Option<&SampleConfiguration> {
        self.inband.as_ref()?.get(index)
    }
    /// Selected video track identity.
    pub const fn track_id(&self) -> u32 {
        self.track
    }
    /// All source track identities and handler kinds, including unselected tracks.
    pub fn tracks(&self) -> &[Mp4Track] {
        &self.tracks
    }
    /// Movie ticks per second, used by the preserved edit durations.
    pub const fn movie_timescale(&self) -> u32 {
        self.movie_timescale
    }
    /// Media ticks per second; not a UTC or sensor clock.
    pub const fn timescale(&self) -> u32 {
        self.timescale
    }
    /// Sample-entry dimensions, not decoder-verified dimensions.
    pub const fn dimensions(&self) -> [u16; 2] {
        self.dimensions
    }
    /// Raw signed fixed-point tkhd matrix values, not applied by Annex-B extraction.
    pub const fn track_matrix(&self) -> &[i32; 9] {
        &self.matrix
    }
    /// Unit-rate edit-list metadata, not applied by Annex-B extraction.
    pub fn edits(&self) -> &[Mp4Edit] {
        &self.edits
    }
    /// Complete selected-track sample index in decode order.
    pub fn samples(&self) -> &[AvcSample] {
        &self.samples
    }
    /// Bytes of each sample NAL length field (1, 2 or 4), from `avcC` or `hvcC`.
    pub const fn nal_length_bytes(&self) -> usize {
        self.length_bytes
    }
    /// Exact original byte ranges of the configuration's parameter-set NAL units (`avcC`: SPS,
    /// PPS, SPS extension; `hvcC`: VPS, SPS, PPS), in configuration order, which is also
    /// ascending file order. Excludes their length fields.
    pub fn parameter_sets(&self) -> &[Range<usize>] {
        &self.parameter_sets
    }
    /// Start of the unread tail of a fragmented movie its writer never finished: always `None`
    /// from the strict parsers.
    pub const fn truncated_tail(&self) -> Option<usize> {
        self.tail
    }
    /// Exact parser counters: box visits, declared table entries, inspected NALs.
    pub const fn work(&self) -> [usize; 3] {
        [self.boxes_visited, self.table_entries, self.nals_inspected]
    }
    /// Extract a sync/IDR-led sample range. NAL payloads are byte-exact copies, never transcoded.
    pub fn annex_b(&self, first: usize, count: usize) -> Result<AnnexBExtraction, DemuxError> {
        self.annex_b_with_checkpoint(first, count, &mut || Ok(()))
    }
    /// Extraction with cancellation checkpoints; no output escapes a refused operation.
    pub fn annex_b_with_checkpoint(
        &self,
        first: usize,
        count: usize,
        check: &mut dyn FnMut() -> Result<(), DemuxError>,
    ) -> Result<AnnexBExtraction, DemuxError> {
        let mut selected = Vec::new();
        let size = self.visit_annex_b_nals(first, count, check, &mut |sample, source| {
            selected.try_reserve(1).map_err(|_| DemuxError::Limit)?;
            selected.push((sample, source));
            Ok(())
        })?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(size)
            .map_err(|_| DemuxError::Limit)?;
        let mut mappings = Vec::new();
        mappings
            .try_reserve_exact(selected.len())
            .map_err(|_| DemuxError::Limit)?;
        for (sample, source) in selected {
            check()?;
            let prefix = bytes.len();
            bytes.extend_from_slice(&[0, 0, 0, 1]);
            bytes.extend_from_slice(&self.source[source.clone()]);
            mappings.push(NalCopy {
                sample,
                source,
                output_start: prefix + 4,
            });
        }
        check()?;
        Ok(AnnexBExtraction {
            bytes,
            mappings,
            first_sample: first,
            sample_count: count,
        })
    }

    /// Shared bootstrap and NAL walk for extraction and its zero-copy timeline cost quote.
    /// The visitor only sees borrowed source coordinates; it cannot change admission.
    fn visit_annex_b_nals(
        &self,
        first: usize,
        count: usize,
        check: &mut dyn FnMut() -> Result<(), DemuxError>,
        visit: &mut dyn FnMut(Option<usize>, Range<usize>) -> Result<(), DemuxError>,
    ) -> Result<usize, DemuxError> {
        check()?;
        let end = first
            .checked_add(count)
            .filter(|end| *end <= self.samples.len())
            .ok_or(DemuxError::Layout)?;
        if count == 0 {
            return Err(DemuxError::Layout);
        }
        let initial = &self.samples[first];
        if !initial.sync_sample || !initial.contains_idr {
            return Err(DemuxError::RandomAccessRequired);
        }
        let mut nal_count = 0_usize;
        let mut size = 0_usize;
        let mut emit = |sample, source: Range<usize>| {
            check()?;
            nal_count = nal_count
                .checked_add(1)
                .filter(|n| *n <= self.limits.maximum_nals)
                .ok_or(DemuxError::Limit)?;
            size = size
                .checked_add(4)
                .and_then(|n| n.checked_add(source.len()))
                .filter(|n| *n <= self.limits.maximum_output_bytes)
                .ok_or(DemuxError::Limit)?;
            visit(sample, source)
        };
        if self.inband.is_none() {
            for parameter in &self.parameter_sets {
                emit(None, parameter.clone())?;
            }
        }
        let mut generation = None;
        for sample in &self.samples[first..end] {
            if let Some(configuration) = self.sample_configuration(sample.index)
                && generation != Some(configuration.generation())
            {
                for parameter in configuration.parameter_sets() {
                    emit(parameter.sample, parameter.source.clone())?;
                }
                generation = Some(configuration.generation());
            }
            nals(
                self.source,
                sample.source.clone(),
                self.length_bytes,
                &mut |nal| emit(Some(sample.index), nal),
            )?;
        }
        check()?;
        Ok(size)
    }
}

/// Validates one sample's length-prefixed NAL framing and NAL types for `codec`: a picture is
/// required and in-band parameter sets must equal configured ones. Returns whether a
/// random-access picture (H.264 IDR, H.265 IRAP) is present. Shared by the MP4 and Matroska
/// demuxers.
fn validate_sample(
    r: &mut Reader<'_, '_>,
    source: &[u8],
    codec: VideoCodec,
    length_bytes: usize,
    parameter_sets: &[Range<usize>],
    range: Range<usize>,
) -> Result<bool, DemuxError> {
    sample_framing(r, source, codec, length_bytes, parameter_sets, range, false)
        .map(|(random_access, _)| random_access)
}
/// Framing pass shared with the legacy parser. Only the explicitly opted-in profile may
/// retain a changed parameter for the second, ID-aware configuration/picture-identity pass.
fn sample_framing(
    r: &mut Reader<'_, '_>,
    source: &[u8],
    codec: VideoCodec,
    length_bytes: usize,
    parameter_sets: &[Range<usize>],
    range: Range<usize>,
    allow_changes: bool,
) -> Result<(bool, bool), DemuxError> {
    let maximum_nals = r.limits.maximum_nals;
    let mut idr = false;
    let mut vcl = false;
    let mut changed = false;
    nals(source, range, length_bytes, &mut |nal| {
        r.checkpoint()?;
        r.nals = r
            .nals
            .checked_add(1)
            .filter(|n| *n <= maximum_nals)
            .ok_or(DemuxError::Limit)?;
        let (parameter, random_access, picture) = match codec {
            VideoCodec::Avc => {
                let kind = nal_kind(&source[nal.clone()])?;
                (
                    matches!(kind, 7 | 8 | 13),
                    kind == 5,
                    kind == 1 || kind == 5,
                )
            }
            VideoCodec::Hevc => {
                let kind = hevc_nal_kind(&source[nal.clone()])?;
                let irap = (16..=21).contains(&kind);
                (matches!(kind, 32..=34), irap, irap || kind <= 9)
            }
        };
        if parameter
            && !parameter_sets
                .iter()
                .any(|p| source[p.clone()] == source[nal.clone()])
        {
            if !allow_changes {
                return Err(DemuxError::Nal);
            }
            changed = true;
        }
        idr |= random_access;
        vcl |= picture;
        Ok(())
    })?;
    if !vcl {
        return Err(DemuxError::Nal);
    }
    Ok((idr, changed))
}

/// Validated NAL payload ranges of one length-prefixed sample, relative to `sample`.
///
/// Every length field must fit, be non-zero and end inside the sample; the walk covers the
/// sample exactly. `length_bytes` is 1, 2 or 4 ([`AvcMp4::nal_length_bytes`]).
pub fn length_prefixed_nals(
    sample: &[u8],
    length_bytes: usize,
) -> Result<Vec<Range<usize>>, DemuxError> {
    if !matches!(length_bytes, 1 | 2 | 4) {
        return Err(DemuxError::Nal);
    }
    let mut ranges = Vec::new();
    nals(sample, 0..sample.len(), length_bytes, &mut |nal| {
        ranges.push(nal);
        Ok(())
    })?;
    Ok(ranges)
}

/// One copy proof. The four bytes preceding output_start are generated Annex-B start codes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NalCopy {
    /// None for out-of-band parameter sets copied from avcC; otherwise original sample index.
    pub sample: Option<usize>,
    /// Exact original MP4 NAL-payload range, excluding its length field.
    pub source: Range<usize>,
    /// Start of the identical payload in the extracted stream, after its four-byte start code.
    pub output_start: usize,
}
/// Complete extraction and byte-exact source map. No timestamps are embedded in Annex-B bytes.
#[derive(Debug)]
pub struct AnnexBExtraction {
    bytes: Vec<u8>,
    mappings: Vec<NalCopy>,
    first_sample: usize,
    sample_count: usize,
}
impl AnnexBExtraction {
    /// Complete elementary stream.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Complete configuration/sample NAL map in output order.
    pub fn mappings(&self) -> &[NalCopy] {
        &self.mappings
    }
    /// Original sample range as first/count, in decode order.
    pub const fn selection(&self) -> [usize; 2] {
        [self.first_sample, self.sample_count]
    }
}

#[cfg(test)]
mod tests;
