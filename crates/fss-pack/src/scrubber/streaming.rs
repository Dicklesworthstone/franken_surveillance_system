#![forbid(unsafe_code)]
//! Resumable physical-record and footer verification without buffering payloads or a full footer.

use fss_core::{ContentDigest, DigestAlgorithm, Sha256Hasher};

use crate::crc32c::Crc32cHasher;
use crate::error::{PackError, PackIoOperation};
use crate::format::{
    DEFAULT_MAX_OBJECT_BYTES, PACK_FOOTER_END_MAGIC, PACK_FOOTER_ENTRY_LEN, PACK_FOOTER_MAGIC,
    PACK_FOOTER_PREFIX_LEN, PACK_FOOTER_TAIL_LEN, PACK_RECORD_HEADER_LEN, PACK_RECORD_MAGIC,
    PACK_RECORD_OVERHEAD_LEN, PACK_RECORD_TRAILER_LEN, PackFooterEntry, PackId, PackRecordHeader,
    decode_record_header,
};

use super::{PassState, ScrubBudget, ScrubFailureKind, ScrubFinding};

/// Bounds retained physical-record metadata independently of per-pass I/O allowances.
pub(super) const MAX_INVENTORY_BYTES: usize = 64 * 1024 * 1024;
const READ_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Magic,
    Header,
    Payload,
    RecordTrailer,
    FooterPrefix,
    FooterEntry,
    FooterTail,
    Done,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WorkUnit {
    Record(u64),
    FooterEntry(usize),
}

/// One pack's streaming verification state; all offsets refer to the same observed file.
#[derive(Clone, Debug)]
pub(super) struct PackScan {
    pack_id: PackId,
    file_len: u64,
    offset: u64,
    phase: Phase,
    fixed: [u8; PACK_FOOTER_ENTRY_LEN],
    filled: usize,
    record_offset: u64,
    record_header: Option<PackRecordHeader>,
    payload_remaining: u64,
    crc: Crc32cHasher,
    payload_hash: Sha256Hasher,
    whole_hash: Sha256Hasher,
    // Physical offsets increase strictly. Exact footer membership, strictly ordered footer
    // entries and equal counts prove a bijection without sorting the physical inventory.
    records: Vec<PackFooterEntry>,
    completed_records: usize,
    footer_offset: u64,
    footer_entry_index: usize,
    last_footer_entry: Option<PackFooterEntry>,
    failed: bool,
}

impl PackScan {
    pub(super) fn new(pack_id: PackId, file_len: u64) -> Self {
        Self {
            pack_id,
            file_len,
            offset: 0,
            phase: Phase::Magic,
            fixed: [0; PACK_FOOTER_ENTRY_LEN],
            filled: 0,
            record_offset: 0,
            record_header: None,
            payload_remaining: 0,
            crc: Crc32cHasher::new(),
            payload_hash: Sha256Hasher::new(),
            whole_hash: Sha256Hasher::new(),
            records: Vec::new(),
            completed_records: 0,
            footer_offset: 0,
            footer_entry_index: 0,
            last_footer_entry: None,
            failed: false,
        }
    }

    pub(super) const fn failed(&self) -> bool {
        self.failed
    }

    pub(super) const fn completed_records(&self) -> usize {
        self.completed_records
    }

    pub(super) const fn offset(&self) -> u64 {
        self.offset
    }

    fn unit(&self) -> Option<WorkUnit> {
        match self.phase {
            Phase::Magic | Phase::Header | Phase::Payload | Phase::RecordTrailer => {
                Some(WorkUnit::Record(self.record_offset))
            }
            Phase::FooterEntry => Some(WorkUnit::FooterEntry(self.footer_entry_index)),
            Phase::FooterPrefix | Phase::FooterTail | Phase::Done => None,
        }
    }

    fn finding(&mut self, pass: &mut PassState, kind: ScrubFailureKind, detail: String) {
        self.failed = true;
        pass.findings.push(ScrubFinding {
            pack_id: self.pack_id,
            digest: self.record_header.map(PackRecordHeader::digest),
            offset: if self.record_header.is_some() {
                self.record_offset
            } else {
                self.offset
            },
            kind,
            detail,
        });
    }

    fn stop(&mut self, pass: &mut PassState, kind: ScrubFailureKind, detail: &str) {
        self.finding(pass, kind, detail.to_owned());
        self.phase = Phase::Done;
    }

    fn framing_failure(&self) -> ScrubFailureKind {
        match self.phase {
            Phase::Magic | Phase::FooterPrefix | Phase::FooterEntry | Phase::FooterTail => {
                ScrubFailureKind::CorruptFooter
            }
            _ => ScrubFailureKind::InvalidRecordHeader,
        }
    }

    /// Charge the requested byte range before I/O, including unsuccessful reads.
    fn read_fixed(
        &mut self,
        read: &mut impl FnMut(u64, &mut [u8]) -> Result<(), PackError>,
        target: usize,
        hash_prefix: usize,
        budget: ScrubBudget,
        pass: &mut PassState,
    ) -> bool {
        let remaining = budget.max_bytes - pass.work.charged_bytes;
        let count = ((target - self.filled) as u64).min(remaining) as usize;
        if count == 0 {
            return false;
        }
        if self.offset > self.file_len || count as u64 > self.file_len - self.offset {
            self.stop(pass, self.framing_failure(), "truncated sealed pack field");
            return true;
        }
        pass.work.charged_bytes += count as u64;
        if let Err(error) = read(
            self.offset,
            &mut self.fixed[self.filled..self.filled + count],
        ) {
            self.finding(pass, ScrubFailureKind::IoError, error.to_string());
            self.phase = Phase::Done;
            return true;
        }
        let hash_end = (self.filled + count).min(hash_prefix);
        if self.filled < hash_end {
            self.whole_hash.update(&self.fixed[self.filled..hash_end]);
        }
        self.filled += count;
        self.offset += count as u64;
        true
    }

    fn remember_record(&mut self, header: PackRecordHeader) -> Result<(), PackError> {
        let entry_bytes = std::mem::size_of::<PackFooterEntry>();
        let maximum_entries = MAX_INVENTORY_BYTES / entry_bytes;
        if self.records.len() >= maximum_entries {
            return Err(PackError::ReadLimitExceeded {
                current: (self.records.len() * entry_bytes) as u64,
                requested: entry_bytes as u64,
                maximum: MAX_INVENTORY_BYTES as u64,
            });
        }
        if self.records.len() == self.records.capacity() {
            let capacity = self
                .records
                .capacity()
                .max(64)
                .saturating_mul(2)
                .min(maximum_entries);
            self.records
                .try_reserve_exact(capacity - self.records.len())
                .map_err(|_| {
                    PackError::io(
                        PackIoOperation::Read,
                        std::io::Error::new(
                            std::io::ErrorKind::OutOfMemory,
                            "scrub physical inventory allocation refused",
                        ),
                    )
                })?;
        }
        self.records.push(PackFooterEntry {
            sha256: header.content_sha256,
            offset: self.record_offset,
            len: header.payload_len,
            kind: header.object_kind,
            flags: header.flags,
        });
        Ok(())
    }

    /// Returns true only when this pack reached a terminal verification result.
    pub(super) fn advance(
        &mut self,
        read: &mut impl FnMut(u64, &mut [u8]) -> Result<(), PackError>,
        budget: ScrubBudget,
        pass: &mut PassState,
        checkpoint: &mut impl FnMut() -> Result<(), PackError>,
    ) -> Result<bool, PackError> {
        let mut charged_unit = None;
        let mut payload = [0; READ_CHUNK_BYTES];
        loop {
            checkpoint()?;
            if self.phase == Phase::Done {
                return Ok(true);
            }
            if let Some(unit) = self.unit()
                && charged_unit != Some(unit)
            {
                if pass.work.charged_objects >= budget.max_objects
                    || pass.work.charged_bytes >= budget.max_bytes
                {
                    return Ok(false);
                }
                pass.work.charged_objects += 1;
                charged_unit = Some(unit);
            }

            match self.phase {
                Phase::Magic => {
                    if self.filled < 4 {
                        if !self.read_fixed(read, 4, 4, budget, pass) {
                            return Ok(false);
                        }
                        continue;
                    }
                    if self.fixed[..4] == PACK_RECORD_MAGIC {
                        self.phase = Phase::Header;
                    } else if self.fixed[..4] == PACK_FOOTER_MAGIC {
                        self.footer_offset = self.record_offset;
                        self.phase = Phase::FooterPrefix;
                    } else {
                        self.stop(
                            pass,
                            ScrubFailureKind::InvalidRecordHeader,
                            "invalid physical record or footer magic",
                        );
                    }
                }
                Phase::Header => {
                    if self.filled < PACK_RECORD_HEADER_LEN {
                        if !self.read_fixed(
                            read,
                            PACK_RECORD_HEADER_LEN,
                            PACK_RECORD_HEADER_LEN,
                            budget,
                            pass,
                        ) {
                            return Ok(false);
                        }
                        continue;
                    }
                    let mut bytes = [0; PACK_RECORD_HEADER_LEN];
                    bytes.copy_from_slice(&self.fixed[..PACK_RECORD_HEADER_LEN]);
                    let header =
                        match decode_record_header(self.pack_id, self.record_offset, &bytes) {
                            Ok(header) => header,
                            Err(error) => {
                                self.finding(
                                    pass,
                                    ScrubFailureKind::InvalidRecordHeader,
                                    error.to_string(),
                                );
                                self.phase = Phase::Done;
                                continue;
                            }
                        };
                    self.record_header = Some(header);
                    if header.payload_len > DEFAULT_MAX_OBJECT_BYTES
                        || header
                            .payload_len
                            .checked_add(PACK_RECORD_TRAILER_LEN as u64)
                            .is_none_or(|bytes| bytes > self.file_len - self.offset)
                    {
                        self.stop(
                            pass,
                            ScrubFailureKind::InvalidRecordHeader,
                            "physical record payload exceeds admitted object or file bounds",
                        );
                        continue;
                    }
                    self.remember_record(header)?;
                    self.crc = Crc32cHasher::new();
                    self.crc.update(&bytes);
                    self.payload_hash = Sha256Hasher::new();
                    self.payload_remaining = header.payload_len;
                    self.filled = 0;
                    self.phase = Phase::Payload;
                }
                Phase::Payload => {
                    if self.payload_remaining == 0 {
                        self.phase = Phase::RecordTrailer;
                        continue;
                    }
                    let count = self
                        .payload_remaining
                        .min(READ_CHUNK_BYTES as u64)
                        .min(budget.max_bytes - pass.work.charged_bytes)
                        as usize;
                    if count == 0 {
                        return Ok(false);
                    }
                    pass.work.charged_bytes += count as u64;
                    if let Err(error) = read(self.offset, &mut payload[..count]) {
                        self.finding(pass, ScrubFailureKind::IoError, error.to_string());
                        self.phase = Phase::Done;
                        continue;
                    }
                    self.crc.update(&payload[..count]);
                    self.payload_hash.update(&payload[..count]);
                    self.whole_hash.update(&payload[..count]);
                    self.offset += count as u64;
                    self.payload_remaining -= count as u64;
                }
                Phase::RecordTrailer => {
                    if self.filled < PACK_RECORD_TRAILER_LEN {
                        if !self.read_fixed(
                            read,
                            PACK_RECORD_TRAILER_LEN,
                            PACK_RECORD_TRAILER_LEN,
                            budget,
                            pass,
                        ) {
                            return Ok(false);
                        }
                        continue;
                    }
                    let header = self.record_header.ok_or(PackError::ArithmeticOverflow)?;
                    let actual_crc = self.crc.finalize();
                    let stored_crc = u32::from_be_bytes(
                        self.fixed[..4]
                            .try_into()
                            .map_err(|_| PackError::ArithmeticOverflow)?,
                    );
                    let actual_digest = ContentDigest::new(
                        DigestAlgorithm::Sha256,
                        self.payload_hash
                            .clone()
                            .finalize()
                            .map_err(|_| PackError::ArithmeticOverflow)?,
                    );
                    if actual_crc != stored_crc {
                        self.finding(
                            pass,
                            ScrubFailureKind::CrcMismatch,
                            "physical record CRC32C mismatch".to_owned(),
                        );
                    }
                    if actual_digest != header.digest() {
                        self.finding(
                            pass,
                            ScrubFailureKind::ObjectDigestMismatch,
                            "physical record payload SHA-256 mismatch".to_owned(),
                        );
                    }
                    if actual_crc == stored_crc && actual_digest == header.digest() {
                        pass.verified_objects += 1;
                        pass.verified_bytes = pass
                            .verified_bytes
                            .checked_add(header.payload_len + PACK_RECORD_OVERHEAD_LEN as u64)
                            .ok_or(PackError::ArithmeticOverflow)?;
                    }
                    self.completed_records += 1;
                    self.record_header = None;
                    self.record_offset = self.offset;
                    self.filled = 0;
                    self.phase = Phase::Magic;
                }
                Phase::FooterPrefix => {
                    if self.filled < PACK_FOOTER_PREFIX_LEN {
                        if !self.read_fixed(
                            read,
                            PACK_FOOTER_PREFIX_LEN,
                            PACK_FOOTER_PREFIX_LEN,
                            budget,
                            pass,
                        ) {
                            return Ok(false);
                        }
                        continue;
                    }
                    let count = u64::from_be_bytes(
                        self.fixed[4..12]
                            .try_into()
                            .map_err(|_| PackError::ArithmeticOverflow)?,
                    );
                    let remaining = count
                        .checked_mul(PACK_FOOTER_ENTRY_LEN as u64)
                        .and_then(|n| n.checked_add(PACK_FOOTER_TAIL_LEN as u64));
                    if count != self.records.len() as u64
                        || remaining != Some(self.file_len - self.offset)
                    {
                        self.stop(
                            pass,
                            ScrubFailureKind::CorruptFooter,
                            "sealed footer count or length differs from physical record inventory",
                        );
                        continue;
                    }
                    self.filled = 0;
                    self.phase = if count == 0 {
                        Phase::FooterTail
                    } else {
                        Phase::FooterEntry
                    };
                }
                Phase::FooterEntry => {
                    if self.filled < PACK_FOOTER_ENTRY_LEN {
                        if !self.read_fixed(
                            read,
                            PACK_FOOTER_ENTRY_LEN,
                            PACK_FOOTER_ENTRY_LEN,
                            budget,
                            pass,
                        ) {
                            return Ok(false);
                        }
                        continue;
                    }
                    let mut sha256 = [0; 32];
                    sha256.copy_from_slice(&self.fixed[..32]);
                    let entry = PackFooterEntry {
                        sha256,
                        offset: u64::from_be_bytes(
                            self.fixed[32..40]
                                .try_into()
                                .map_err(|_| PackError::ArithmeticOverflow)?,
                        ),
                        len: u64::from_be_bytes(
                            self.fixed[40..48]
                                .try_into()
                                .map_err(|_| PackError::ArithmeticOverflow)?,
                        ),
                        kind: u16::from_be_bytes([self.fixed[48], self.fixed[49]]),
                        flags: u16::from_be_bytes([self.fixed[50], self.fixed[51]]),
                    };
                    let matches = self
                        .records
                        .binary_search_by_key(&entry.offset, |record| record.offset)
                        .is_ok_and(|index| self.records[index] == entry);
                    if self
                        .last_footer_entry
                        .is_some_and(|previous| previous >= entry)
                        || !matches
                    {
                        self.finding(
                            pass,
                            ScrubFailureKind::CorruptFooter,
                            "sealed footer is not an exact canonically ordered physical inventory"
                                .to_owned(),
                        );
                    }
                    self.last_footer_entry = Some(entry);
                    self.footer_entry_index += 1;
                    self.filled = 0;
                    if self.footer_entry_index == self.records.len() {
                        self.phase = Phase::FooterTail;
                    }
                }
                Phase::FooterTail => {
                    if self.filled < PACK_FOOTER_TAIL_LEN {
                        if !self.read_fixed(read, PACK_FOOTER_TAIL_LEN, 8, budget, pass) {
                            return Ok(false);
                        }
                        continue;
                    }
                    let recorded_offset = u64::from_be_bytes(
                        self.fixed[..8]
                            .try_into()
                            .map_err(|_| PackError::ArithmeticOverflow)?,
                    );
                    if recorded_offset != self.footer_offset
                        || self.fixed[40..44] != PACK_FOOTER_END_MAGIC
                        || self.offset != self.file_len
                    {
                        self.finding(
                            pass,
                            ScrubFailureKind::CorruptFooter,
                            "sealed footer trailer does not close the physical stream".to_owned(),
                        );
                    }
                    let actual = self
                        .whole_hash
                        .clone()
                        .finalize()
                        .map_err(|_| PackError::ArithmeticOverflow)?;
                    if self.fixed[8..40] != actual {
                        self.finding(
                            pass,
                            ScrubFailureKind::WholePackDigestMismatch,
                            "whole-pack SHA-256 mismatch".to_owned(),
                        );
                    }
                    self.phase = Phase::Done;
                }
                Phase::Done => return Ok(true),
            }
        }
    }
}
