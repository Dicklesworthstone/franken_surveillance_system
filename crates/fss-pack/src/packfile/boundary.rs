#![forbid(unsafe_code)]
//! Versioned durable verified append-boundary record (`FSSB` v1) for active packfiles (`RC-126`).
//!
//! Stored at `<root>/objects/index/pack-boundary.fssb` independently of the derived
//! `pack-index.fssi` cache. Before any active pack append or seal writes bytes to disk,
//! `PackWriter` atomically persists an `IntentInFlight` record binding:
//! - exact `pack_id` (epoch + sequence),
//! - strictly monotonic `generation`,
//! - `committed_offset`, `committed_prefix_sha256`, and `committed_entry_count` of the last
//!   durably acknowledged prefix `[0 .. committed_offset)`,
//! - `intended_end_offset` and `intended_batch_sha256` of the exact in-flight write buffer.
//!
//! After the active packfile `sync_data`/`sync_all` barrier succeeds and before returning
//! acknowledgement to the caller, `PackWriter` atomically advances the record to `Committed`
//! (or `Sealed`).
//!
//! On recovery, only an authenticated `IntentInFlight` record whose `pack_id`, verified prefix
//! SHA-256, verified entry count, and `committed_offset <= file_len <= intended_end_offset`
//! bounds all match can authorize truncating an incomplete unacknowledged append tail back to
//! `committed_offset`. Missing, corrupt, unrelated, reordered, or stale boundary records never
//! authorize repair and preserve fail-closed behavior for ambiguous or damaged media.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::crc32c::crc32c;
use crate::error::{PackError, PackIoOperation};
use crate::format::{DurabilityMode, PackId, sync_dir, write_all_bounded};

/// Canonical filename of the durable active-pack boundary record inside `objects/index/`.
pub const PACK_BOUNDARY_FILE_NAME: &str = "pack-boundary.fssb";
/// Temporary staging filename used during atomic boundary publication.
pub const PACK_BOUNDARY_TMP_NAME: &str = "pack-boundary.fssb.tmp";
/// Opening magic bytes for a durable pack boundary record.
pub const PACK_BOUNDARY_MAGIC: [u8; 4] = *b"FSSB";
/// Closing magic bytes for a durable pack boundary record.
pub const PACK_BOUNDARY_END_MAGIC: [u8; 4] = *b"FSBE";
/// Supported binary format version for durable pack boundary records.
pub const PACK_BOUNDARY_VERSION: u16 = 1;
/// Exact fixed byte length of an encoded `FSSB` v1 boundary record.
pub const PACK_BOUNDARY_RECORD_LEN: usize = 132;
/// Flag bit indicating the in-flight append also includes the deterministic pack seal footer.
pub const PACK_BOUNDARY_FLAG_SEAL_PLANNED: u64 = 1 << 0;

/// Lifecycle state recorded in a durable [`PackBoundaryRecord`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PackBoundaryState {
    /// An unacknowledged append/seal batch `[committed_offset .. intended_end_offset)` is in flight.
    IntentInFlight,
    /// All bytes `[0 .. committed_offset)` are durably synced on the active packfile.
    Committed,
    /// The packfile `[0 .. committed_offset)` was durably sealed with its canonical `FSSF..FSSE` footer.
    Sealed,
}

impl PackBoundaryState {
    /// Encodes the state as a canonical big-endian `u16` tag.
    #[must_use]
    pub const fn to_tag(self) -> u16 {
        match self {
            Self::IntentInFlight => 1,
            Self::Committed => 2,
            Self::Sealed => 3,
        }
    }

    /// Decodes a canonical `u16` tag, rejecting unknown values fail-closed.
    #[must_use]
    pub const fn from_tag(tag: u16) -> Option<Self> {
        match tag {
            1 => Some(Self::IntentInFlight),
            2 => Some(Self::Committed),
            3 => Some(Self::Sealed),
            _ => None,
        }
    }
}

/// Versioned durable append-boundary proof for the active packfile (`FSSB` v1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackBoundaryRecord {
    /// Format version (must be [`PACK_BOUNDARY_VERSION`]).
    pub version: u16,
    /// Lifecycle state (`IntentInFlight`, `Committed`, or `Sealed`).
    pub state: PackBoundaryState,
    /// Target packfile bound by this record.
    pub pack_id: PackId,
    /// Strictly monotonic per-store boundary generation counter (`>= 1`).
    pub generation: u64,
    /// Exact byte length of the last durably verified prefix `[0 .. committed_offset)`.
    pub committed_offset: u64,
    /// Exact SHA-256 of packfile bytes `[0 .. committed_offset)`.
    pub committed_prefix_sha256: [u8; 32],
    /// Exact count of verified `FSSP` records within `[0 .. committed_offset)`.
    pub committed_entry_count: u64,
    /// Exact planned end byte offset of the in-flight append/seal (equals `committed_offset` when not in flight).
    pub intended_end_offset: u64,
    /// Exact SHA-256 of the in-flight write buffer `[committed_offset .. intended_end_offset)`, or `[0; 32]` when not in flight.
    pub intended_batch_sha256: [u8; 32],
    /// Bitflags (`PACK_BOUNDARY_FLAG_SEAL_PLANNED` when sealing is included in the batch).
    pub flags: u64,
}

impl PackBoundaryRecord {
    /// Constructs a new `IntentInFlight` boundary proof for a pending write buffer.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn intent_in_flight(
        pack_id: PackId,
        generation: u64,
        committed_offset: u64,
        committed_prefix_sha256: [u8; 32],
        committed_entry_count: u64,
        intended_end_offset: u64,
        intended_batch_sha256: [u8; 32],
        seal_planned: bool,
    ) -> Self {
        Self {
            version: PACK_BOUNDARY_VERSION,
            state: PackBoundaryState::IntentInFlight,
            pack_id,
            generation,
            committed_offset,
            committed_prefix_sha256,
            committed_entry_count,
            intended_end_offset,
            intended_batch_sha256,
            flags: if seal_planned {
                PACK_BOUNDARY_FLAG_SEAL_PLANNED
            } else {
                0
            },
        }
    }

    /// Constructs a new `Committed` boundary proof for a durably synced active prefix.
    #[must_use]
    pub const fn committed(
        pack_id: PackId,
        generation: u64,
        committed_offset: u64,
        committed_prefix_sha256: [u8; 32],
        committed_entry_count: u64,
    ) -> Self {
        Self {
            version: PACK_BOUNDARY_VERSION,
            state: PackBoundaryState::Committed,
            pack_id,
            generation,
            committed_offset,
            committed_prefix_sha256,
            committed_entry_count,
            intended_end_offset: committed_offset,
            intended_batch_sha256: [0_u8; 32],
            flags: 0,
        }
    }

    /// Constructs a new `Sealed` boundary proof for a durably sealed packfile.
    #[must_use]
    pub const fn sealed(
        pack_id: PackId,
        generation: u64,
        total_len: u64,
        committed_prefix_sha256: [u8; 32],
        committed_entry_count: u64,
    ) -> Self {
        Self {
            version: PACK_BOUNDARY_VERSION,
            state: PackBoundaryState::Sealed,
            pack_id,
            generation,
            committed_offset: total_len,
            committed_prefix_sha256,
            committed_entry_count,
            intended_end_offset: total_len,
            intended_batch_sha256: [0_u8; 32],
            flags: PACK_BOUNDARY_FLAG_SEAL_PLANNED,
        }
    }

    /// Returns `true` iff this record declared a seal footer as part of the batch.
    #[must_use]
    pub const fn seal_planned(&self) -> bool {
        (self.flags & PACK_BOUNDARY_FLAG_SEAL_PLANNED) != 0
    }

    /// Validates all internal structural invariants of the boundary record.
    pub fn validate(&self) -> Result<(), PackError> {
        let corrupt = |detail: &str| PackError::CorruptPack {
            pack_id: self.pack_id,
            offset: self.committed_offset,
            detail: detail.to_owned(),
        };
        if self.version != PACK_BOUNDARY_VERSION {
            return Err(corrupt("unsupported FSSB boundary format version"));
        }
        if self.pack_id.epoch == 0 || self.pack_id.seq == 0 {
            return Err(corrupt(
                "FSSB boundary pack_id must have nonzero epoch and seq",
            ));
        }
        if self.generation == 0 {
            return Err(corrupt("FSSB boundary generation must be >= 1"));
        }
        if (self.flags & !PACK_BOUNDARY_FLAG_SEAL_PLANNED) != 0 {
            return Err(corrupt("FSSB boundary carries unknown flag bits"));
        }
        match self.state {
            PackBoundaryState::IntentInFlight => {
                if self.intended_end_offset <= self.committed_offset {
                    return Err(corrupt(
                        "FSSB IntentInFlight intended_end_offset must exceed committed_offset",
                    ));
                }
            }
            PackBoundaryState::Committed | PackBoundaryState::Sealed => {
                if self.intended_end_offset != self.committed_offset {
                    return Err(corrupt(
                        "FSSB Committed/Sealed intended_end_offset must equal committed_offset",
                    ));
                }
                if self.intended_batch_sha256 != [0_u8; 32] {
                    return Err(corrupt(
                        "FSSB Committed/Sealed intended_batch_sha256 must be zeroed",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Encodes the boundary record into exact 132-byte big-endian `FSSB`..`FSBE` format.
    pub fn encode(&self) -> Result<[u8; PACK_BOUNDARY_RECORD_LEN], PackError> {
        self.validate()?;
        let mut buf = [0_u8; PACK_BOUNDARY_RECORD_LEN];
        buf[0..4].copy_from_slice(&PACK_BOUNDARY_MAGIC);
        buf[4..6].copy_from_slice(&self.version.to_be_bytes());
        buf[6..8].copy_from_slice(&self.state.to_tag().to_be_bytes());
        buf[8..12].copy_from_slice(&self.pack_id.epoch.to_be_bytes());
        buf[12..20].copy_from_slice(&self.pack_id.seq.to_be_bytes());
        buf[20..28].copy_from_slice(&self.generation.to_be_bytes());
        buf[28..36].copy_from_slice(&self.committed_offset.to_be_bytes());
        buf[36..68].copy_from_slice(&self.committed_prefix_sha256);
        buf[68..76].copy_from_slice(&self.committed_entry_count.to_be_bytes());
        buf[76..84].copy_from_slice(&self.intended_end_offset.to_be_bytes());
        buf[84..116].copy_from_slice(&self.intended_batch_sha256);
        buf[116..124].copy_from_slice(&self.flags.to_be_bytes());
        let crc = crc32c(&buf[..124]);
        buf[124..128].copy_from_slice(&crc.to_be_bytes());
        buf[128..132].copy_from_slice(&PACK_BOUNDARY_END_MAGIC);
        Ok(buf)
    }

    /// Decodes and cryptographically validates a 132-byte `FSSB`..`FSBE` boundary record.
    pub fn decode(raw: &[u8]) -> Result<Self, PackError> {
        let fallback_id = PackId::new(1, 1);
        let corrupt = |pack_id: PackId, detail: &str| PackError::CorruptPack {
            pack_id,
            offset: 0,
            detail: detail.to_owned(),
        };
        if raw.len() != PACK_BOUNDARY_RECORD_LEN {
            return Err(corrupt(
                fallback_id,
                "FSSB boundary record has invalid byte length",
            ));
        }
        if raw[0..4] != PACK_BOUNDARY_MAGIC || raw[128..132] != PACK_BOUNDARY_END_MAGIC {
            return Err(corrupt(fallback_id, "FSSB boundary magic mismatch"));
        }
        let version = u16::from_be_bytes([raw[4], raw[5]]);
        let state = PackBoundaryState::from_tag(u16::from_be_bytes([raw[6], raw[7]]))
            .ok_or_else(|| corrupt(fallback_id, "unknown FSSB boundary state tag"))?;
        let epoch = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let seq = u64::from_be_bytes([
            raw[12], raw[13], raw[14], raw[15], raw[16], raw[17], raw[18], raw[19],
        ]);
        let pack_id = PackId::new(epoch, seq);
        let expected_crc = u32::from_be_bytes([raw[124], raw[125], raw[126], raw[127]]);
        let actual_crc = crc32c(&raw[..124]);
        if expected_crc != actual_crc {
            return Err(PackError::CrcMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }
        let generation = u64::from_be_bytes([
            raw[20], raw[21], raw[22], raw[23], raw[24], raw[25], raw[26], raw[27],
        ]);
        let committed_offset = u64::from_be_bytes([
            raw[28], raw[29], raw[30], raw[31], raw[32], raw[33], raw[34], raw[35],
        ]);
        let mut committed_prefix_sha256 = [0_u8; 32];
        committed_prefix_sha256.copy_from_slice(&raw[36..68]);
        let committed_entry_count = u64::from_be_bytes([
            raw[68], raw[69], raw[70], raw[71], raw[72], raw[73], raw[74], raw[75],
        ]);
        let intended_end_offset = u64::from_be_bytes([
            raw[76], raw[77], raw[78], raw[79], raw[80], raw[81], raw[82], raw[83],
        ]);
        let mut intended_batch_sha256 = [0_u8; 32];
        intended_batch_sha256.copy_from_slice(&raw[84..116]);
        let flags = u64::from_be_bytes([
            raw[116], raw[117], raw[118], raw[119], raw[120], raw[121], raw[122], raw[123],
        ]);
        let rec = Self {
            version,
            state,
            pack_id,
            generation,
            committed_offset,
            committed_prefix_sha256,
            committed_entry_count,
            intended_end_offset,
            intended_batch_sha256,
            flags,
        };
        rec.validate()?;
        Ok(rec)
    }

    /// Returns the canonical file path `<index_dir>/pack-boundary.fssb`.
    #[must_use]
    pub fn file_path(index_dir: &Path) -> PathBuf {
        index_dir.join(PACK_BOUNDARY_FILE_NAME)
    }

    /// Loads and verifies `<index_dir>/pack-boundary.fssb` strictly read-only.
    /// Returns `Ok(None)` if the file does not exist (legacy/old media without boundary records).
    /// Returns `Err(...)` if the file exists but is truncated, corrupt, or invalid.
    pub fn load_verified(index_dir: &Path) -> Result<Option<Self>, PackError> {
        let path = Self::file_path(index_dir);
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(PackError::io(PackIoOperation::Open, err)),
        };
        let mut raw = Vec::with_capacity(PACK_BOUNDARY_RECORD_LEN + 1);
        file.take((PACK_BOUNDARY_RECORD_LEN + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|err| PackError::io(PackIoOperation::Read, err))?;
        Self::decode(&raw).map(Some)
    }

    /// Atomically publishes this boundary record to `<index_dir>/pack-boundary.fssb`:
    /// write temp file -> durability sync -> atomic rename -> parent directory sync.
    pub fn save_atomic(
        &self,
        index_dir: &Path,
        durability: DurabilityMode,
    ) -> Result<(), PackError> {
        let encoded = self.encode()?;
        let tmp_path = index_dir.join(PACK_BOUNDARY_TMP_NAME);
        let final_path = Self::file_path(index_dir);
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|err| PackError::io(PackIoOperation::Open, err))?;
        write_all_bounded(&mut file, &encoded)?;
        durability.sync_file(&file)?;
        drop(file);
        fs::rename(&tmp_path, &final_path)
            .map_err(|err| PackError::io(PackIoOperation::Rename, err))?;
        sync_dir(index_dir, durability)?;
        Ok(())
    }

    /// Removes any orphaned `pack-boundary.fssb.tmp` left by an interrupted boundary write.
    /// Must NEVER be called from read-only inspection paths!
    pub fn cleanup_orphan_tmp(
        index_dir: &Path,
        durability: DurabilityMode,
    ) -> Result<bool, PackError> {
        let tmp_path = index_dir.join(PACK_BOUNDARY_TMP_NAME);
        match fs::remove_file(&tmp_path) {
            Ok(()) => {
                sync_dir(index_dir, durability)?;
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(PackError::io(PackIoOperation::Remove, err)),
        }
    }
}
