#![forbid(unsafe_code)]
//! Bounded HEVC source/picture association against one immutable selected SDP tuple.
//! Display-order decoder output is joined to original decode-order access units by decode
//! index. RTP timestamps remain media time; they are never promoted to physical capture time.

use std::collections::BTreeMap;

use fss_codec_h265::{Decoder, DecoderLimits, Picture, annex_b_nal_units};
use fss_core::ContentDigest;
use fss_packet::hevc::{HevcConfiguration, HevcPictureGroup};

const MAX_PENDING_PICTURES: usize = 32;
const MAX_PENDING_BYTES: usize = 128 * 1_024 * 1_024;
const MAX_ACCESS_UNIT_BYTES: usize = 32 * 1_024 * 1_024;
const RTP_HALF_CYCLE_NS: i128 = ((1_i128 << 31) * 1_000_000_000 + 89_999) / 90_000;

pub(super) struct SourcePicture {
    pub(super) encoded: Vec<u8>,
    pub(super) digest: ContentDigest,
    pub(super) media_pts_ns: i128,
    pub(super) host_receive_ns: i128,
    pub(super) discontinuity_before: bool,
}

pub(super) struct DecodedSource {
    pub(super) source: SourcePicture,
    pub(super) picture: Picture,
}

pub(super) struct HevcSourceDecoder {
    decoder: Decoder,
    configuration: HevcConfiguration,
    sources: BTreeMap<u64, SourcePicture>,
    pictures: BTreeMap<u64, Picture>,
    pending_bytes: usize,
    sent_parameter_sets: bool,
    last_receive_ns: Option<i128>,
    last_media_timestamp: Option<(u32, i128)>,
    closed: bool,
}

impl HevcSourceDecoder {
    pub(super) fn new(configuration: HevcConfiguration) -> Result<Self, &'static str> {
        let mut decoder = Decoder::new_main10(DecoderLimits::default())
            .map_err(|_| "failed initializing pure-Rust HEVC Main/Main10 decoder")?;
        // The packet configuration parser screens only prefixes. Admit complete native codec
        // syntax now, before SETUP/PLAY, rather than claiming every prefix-screened profile.
        for nal in [
            configuration.vps(),
            configuration.sps(),
            configuration.pps(),
        ] {
            let _ = decoder
                .decode_nal(nal)
                .map_err(|_| "HEVC selected configuration exceeds the native decoder profile")?;
        }
        Ok(Self {
            decoder,
            configuration,
            sources: BTreeMap::new(),
            pictures: BTreeMap::new(),
            pending_bytes: 0,
            sent_parameter_sets: false,
            last_receive_ns: None,
            last_media_timestamp: None,
            closed: false,
        })
    }

    /// Every accepted group must decode exactly one complete picture. A gap, configuration
    /// change, intentionally skipped picture or incomplete picture closes this owner; it never
    /// silently resumes prediction using references from before that refusal.
    pub(super) fn push(
        &mut self,
        group: &HevcPictureGroup,
        host_receive_ns: i128,
    ) -> Result<(), &'static str> {
        let result = self.push_inner(group, host_receive_ns);
        if result.is_err() {
            self.refuse();
        }
        result
    }

    fn push_inner(
        &mut self,
        group: &HevcPictureGroup,
        host_receive_ns: i128,
    ) -> Result<(), &'static str> {
        if self.closed {
            return Err("HEVC source decoder is closed");
        }
        if self
            .last_receive_ns
            .is_some_and(|last| host_receive_ns < last)
        {
            return Err("HEVC source receive time moved backwards");
        }
        if group.discontinuity_before() && self.decoder.pictures_decoded() != 0 {
            return Err("HEVC source discontinuity requires a new decoder generation");
        }
        if self.sources.len() >= MAX_PENDING_PICTURES {
            return Err("HEVC source reorder window exceeded its picture bound");
        }
        if group.prefix().pps_id != self.configuration.pps_id() {
            return Err("HEVC picture does not reference the selected configuration");
        }
        for nal in group.nals() {
            let expected = match nal.nal_type() {
                32 => Some(self.configuration.vps()),
                33 => Some(self.configuration.sps()),
                34 => Some(self.configuration.pps()),
                _ => None,
            };
            if expected.is_some_and(|expected| expected != nal.bytes()) {
                return Err("HEVC configuration changed within a stream generation");
            }
        }
        let media_ticks = self.extend_media_timestamp(group.timestamp(), host_receive_ns)?;
        let media_pts_ns = media_ticks
            .checked_mul(1_000_000_000)
            .ok_or("HEVC source media time exhausted its numeric bound")?
            / 90_000;
        let irap = group
            .nals()
            .iter()
            .any(|nal| (16..=23).contains(&nal.nal_type()));
        let include_parameters = !self.sent_parameter_sets || irap;
        let parameter_bytes = if include_parameters {
            self.configuration.vps().len()
                + self.configuration.sps().len()
                + self.configuration.pps().len()
                + 12
        } else {
            0
        };
        let bytes = group
            .nals()
            .len()
            .checked_mul(4)
            .and_then(|prefixes| group.byte_len().checked_add(prefixes))
            .and_then(|total| total.checked_add(parameter_bytes))
            .filter(|total| *total <= MAX_ACCESS_UNIT_BYTES)
            .ok_or("HEVC access unit exceeded its source byte bound")?;
        let next_bytes = self
            .pending_bytes
            .checked_add(bytes)
            .filter(|total| *total <= MAX_PENDING_BYTES)
            .ok_or("HEVC source reorder window exceeded its byte bound")?;
        let mut encoded = Vec::new();
        encoded
            .try_reserve_exact(bytes)
            .map_err(|_| "HEVC source allocation refused")?;
        if include_parameters {
            for nal in [
                self.configuration.vps(),
                self.configuration.sps(),
                self.configuration.pps(),
            ] {
                append_nal(&mut encoded, nal);
            }
        }
        for nal in group.nals() {
            append_nal(&mut encoded, nal.bytes());
        }
        let index = self.decoder.pictures_decoded();
        let mut output = Vec::new();
        for nal in annex_b_nal_units(&encoded) {
            let picture = self
                .decoder
                .decode_nal(nal)
                .map_err(|_| "HEVC native picture decoding refused the access unit")?;
            if self
                .decoder
                .pictures_decoded()
                .checked_sub(index)
                .is_none_or(|count| count > 1)
            {
                return Err("HEVC access unit contained multiple decoded pictures");
            }
            if let Some(picture) = picture {
                output.push(picture);
            }
            while let Some(picture) = self.decoder.next_output() {
                output.push(picture);
            }
        }
        if self.decoder.pictures_decoded().checked_sub(index) != Some(1)
            || self.decoder.has_incomplete_picture()
        {
            return Err("HEVC access unit did not decode exactly one complete picture");
        }
        self.sources.insert(
            index,
            SourcePicture {
                digest: ContentDigest::sha256(&encoded),
                encoded,
                media_pts_ns,
                host_receive_ns,
                discontinuity_before: group.discontinuity_before(),
            },
        );
        self.pending_bytes = next_bytes;
        self.store_pictures(output)?;
        if irap
            && self
                .sources
                .keys()
                .any(|key| *key < index && !self.pictures.contains_key(key))
        {
            return Err("HEVC random-access reset discarded pending source pictures");
        }
        self.sent_parameter_sets = true;
        self.last_receive_ns = Some(host_receive_ns);
        self.last_media_timestamp = Some((group.timestamp(), media_ticks));
        Ok(())
    }

    fn extend_media_timestamp(
        &self,
        timestamp: u32,
        host_receive_ns: i128,
    ) -> Result<i128, &'static str> {
        let Some((previous, extended)) = self.last_media_timestamp else {
            return Ok(i128::from(timestamp));
        };
        let previous_receive_ns = self
            .last_receive_ns
            .ok_or("HEVC source clock state is incomplete")?;
        let receive_delta = host_receive_ns
            .checked_sub(previous_receive_ns)
            .ok_or("HEVC source receive time exhausted its numeric bound")?;
        let delta = timestamp.wrapping_sub(previous);
        if receive_delta >= RTP_HALF_CYCLE_NS || delta == 0x8000_0000 {
            return Err("HEVC source timestamp epoch is ambiguous; new generation required");
        }
        extended
            .checked_add(i128::from(delta as i32))
            .ok_or("HEVC source media time exhausted its numeric bound")
    }

    fn store_pictures(&mut self, output: Vec<Picture>) -> Result<(), &'static str> {
        for picture in output {
            let index = picture.decode_index();
            if !self.sources.contains_key(&index) || self.pictures.contains_key(&index) {
                return Err("HEVC decoded picture has no unique retained source");
            }
            self.pending_bytes = self
                .pending_bytes
                .checked_add(picture_bytes(&picture))
                .filter(|total| *total <= MAX_PENDING_BYTES)
                .ok_or("HEVC decoded reorder window exceeded its byte bound")?;
            self.pictures.insert(index, picture);
        }
        Ok(())
    }

    pub(super) fn finish(&mut self) -> Result<(), &'static str> {
        let result = self.finish_inner();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    fn finish_inner(&mut self) -> Result<(), &'static str> {
        if self.closed {
            return Err("HEVC source decoder is closed");
        }
        self.closed = true;
        let output = self
            .decoder
            .finish()
            .map_err(|_| "HEVC stream ended with an incomplete picture")?;
        self.store_pictures(output)?;
        if self
            .sources
            .keys()
            .any(|key| !self.pictures.contains_key(key))
        {
            return Err("HEVC stream ended without every retained source picture");
        }
        Ok(())
    }

    fn refuse(&mut self) {
        self.closed = true;
        self.sources.clear();
        self.pictures.clear();
        self.pending_bytes = 0;
    }

    pub(super) fn take_ready(&mut self) -> Option<DecodedSource> {
        let index = *self.sources.first_key_value()?.0;
        let picture = self.pictures.remove(&index)?;
        let source = self.sources.remove(&index)?;
        self.pending_bytes = self
            .pending_bytes
            .saturating_sub(source.encoded.len())
            .saturating_sub(picture_bytes(&picture));
        Some(DecodedSource { source, picture })
    }
}

fn append_nal(encoded: &mut Vec<u8>, nal: &[u8]) {
    encoded.extend_from_slice(&[0, 0, 0, 1]);
    encoded.extend_from_slice(nal);
}

fn picture_bytes(picture: &Picture) -> usize {
    let base_8bit = picture.luma().len() + picture.cb().len() + picture.cr().len();
    let planes_10bit = picture.luma_10bit().map_or(0, |s| s.len() * 2)
        + picture.cb_10bit().map_or(0, |s| s.len() * 2)
        + picture.cr_10bit().map_or(0, |s| s.len() * 2);
    base_8bit.saturating_add(planes_10bit)
}

#[cfg(test)]
pub(super) mod tests;
