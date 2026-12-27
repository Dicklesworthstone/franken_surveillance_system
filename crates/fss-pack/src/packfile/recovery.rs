#![forbid(unsafe_code)]
//! Sealed packfile verification, verified object reads, and deterministic crash recovery.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::path::Path;

use fss_core::{ContentDigest, Sha256Hasher, sha256};

use crate::compaction::COMPACT_STAGING_SUFFIX;
use crate::error::{PackError, PackIoOperation};
use crate::fd_pool::FdPool;
use crate::format::{
    PACK_FOOTER_MAGIC, PACK_FOOTER_PREFIX_LEN, PACK_FOOTER_TAIL_LEN, PACK_FORMAT_VERSION,
    PACK_RECORD_HEADER_LEN, PACK_RECORD_MAGIC, PACK_RECORD_OVERHEAD_LEN, PACK_RECORD_TRAILER_LEN,
    PackFooter, PackFooterEntry, PackId, PackLocation, PackObjectState, decode_footer_tail,
    decode_record_header, decode_sealed_footer, encode_sealed_footer, read_exact_at_bounded,
    sync_dir, verify_record_slice, write_all_bounded,
};
use crate::index::{IndexLoadOutcome, IndexRebuildReason, PackIndex, PackInventoryEntry};
use crate::packfile::boundary::{PackBoundaryRecord, PackBoundaryState};
use crate::packfile::{ActivePackState, PackConfig, PackRecoveryReport};

/// Overall pack-store health disposition reported by recovery, telemetry, and read-only inspection.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum PackHealthState {
    /// All sealed packs, active pack prefix, and durable boundary proofs verified cleanly.
    #[default]
    Healthy,
    /// An unacknowledged interrupted tail was cleanly truncated or rolled forward using an
    /// authenticated durable boundary proof (or legacy unambiguous header/footer prefix).
    RecoveredInterruptedTail,
    /// Read-only inspection detected an unacknowledged interrupted tail recoverable on open.
    RecoverableInterruptedTail,
    /// Pack bytes or boundary proof are ambiguous or damaged; fail-closed refusal required.
    AmbiguousOrCorrupt,
}

/// Pure read-only inspection report emitted by [`crate::PackStore::inspect_read_only`].
///
/// Inspecting a store never creates, truncates, renames, seals, or modifies any file on disk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackInspectionReport {
    /// Health disposition of the inspected pack inventory.
    pub health_state: PackHealthState,
    /// Number of completely sealed valid packfiles observed.
    pub sealed_pack_count: usize,
    /// Active (unsealed) packfile identifier, if present.
    pub active_pack_id: Option<PackId>,
    /// Verified prefix byte offset of the active packfile (or `0` when no active pack exists).
    pub verified_prefix_offset: u64,
    /// Trailing unacknowledged bytes recoverable via an authenticated boundary proof (read-only estimate).
    pub recoverable_tail_bytes: u64,
    /// Authenticated durable boundary record observed on disk, if present.
    pub boundary_record: Option<PackBoundaryRecord>,
    /// Cumulative bytes read from disk during this read-only inspection pass.
    pub bytes_inspected: u64,
    /// Bounded human-readable actionable diagnosis (or `"healthy"`).
    pub diagnosis: String,
}

/// Output tuple from packfile and index recovery.
pub(crate) struct PackRecoveryOutput {
    pub(crate) index: PackIndex,
    pub(crate) active_state: Option<ActivePackState>,
    pub(crate) next_seq: u64,
    pub(crate) next_boundary_generation: u64,
    pub(crate) report: PackRecoveryReport,
}

/// Reads and verifies one object payload at `location`, checking bounds, `FSSP` header,
/// Castagnoli CRC32C, and exact SHA-256 content digest.
pub(crate) fn read_verified_location(
    fd_pool: &FdPool,
    expected_digest: ContentDigest,
    location: PackLocation,
    max_object_bytes: u64,
    max_read_bytes: u64,
) -> Result<Vec<u8>, PackError> {
    if location.len > max_object_bytes {
        return Err(PackError::ObjectTooLarge {
            length: location.len,
            maximum: max_object_bytes,
        });
    }
    let record_len_u64 = location.record_len()?;
    if record_len_u64 > max_read_bytes {
        return Err(PackError::ReadLimitExceeded {
            current: 0,
            requested: record_len_u64,
            maximum: max_read_bytes,
        });
    }
    let record_len = usize::try_from(record_len_u64).map_err(|_| PackError::ArithmeticOverflow)?;
    let mut buf = vec![0_u8; record_len];
    fd_pool.read_exact_at(location.pack_id, location.offset, &mut buf)?;
    let (header, payload) = verify_record_slice(
        location.pack_id,
        location.offset,
        &buf,
        Some(expected_digest),
    )?;
    if header.object_kind != location.object_kind || header.flags != location.flags {
        return Err(PackError::CorruptIndex {
            detail: "pack location kind or flags differ from the verified record".to_owned(),
        });
    }
    Ok(payload.to_vec())
}

/// Verifies complete FSSP record inventory, metadata, CRC32C, payload SHA-256s and sealed digest.
pub fn verify_sealed_pack(packs_dir: &Path, pack_id: PackId) -> Result<PackFooter, PackError> {
    verify_sealed_pack_with_digest(packs_dir, pack_id).map(|(footer, _)| footer)
}

/// Also returns the digest of the entire verified file for later encryption or transfer.
pub fn verify_sealed_pack_with_digest(
    packs_dir: &Path,
    pack_id: PackId,
) -> Result<(PackFooter, ContentDigest), PackError> {
    let path = packs_dir.join(pack_id.file_name());
    let mut file = File::open(&path).map_err(|err| PackError::io(PackIoOperation::Open, err))?;
    super::verified::verify(&mut file, pack_id)
}

/// Reads and structurally parses the `FSSF`..`FSSE` footer of a sealed packfile in O(footer_bytes).
pub(crate) fn read_sealed_footer_from_file(
    file: &File,
    pack_id: PackId,
    file_len: u64,
) -> Result<PackFooter, PackError> {
    if file_len < (PACK_FOOTER_PREFIX_LEN + PACK_FOOTER_TAIL_LEN) as u64 {
        return Err(PackError::CorruptPack {
            pack_id,
            offset: 0,
            detail: "pack too small to contain sealed footer".to_owned(),
        });
    }
    let mut tail_buf = [0_u8; PACK_FOOTER_TAIL_LEN];
    read_exact_at_bounded(file, file_len - PACK_FOOTER_TAIL_LEN as u64, &mut tail_buf)?;
    let tail = decode_footer_tail(&tail_buf).ok_or_else(|| PackError::CorruptPack {
        pack_id,
        offset: file_len - PACK_FOOTER_TAIL_LEN as u64,
        detail: "missing FSSE footer end magic".to_owned(),
    })?;
    if tail.footer_offset >= file_len - PACK_FOOTER_TAIL_LEN as u64 {
        return Err(PackError::CorruptPack {
            pack_id,
            offset: tail.footer_offset,
            detail: "footer_offset out of file bounds".to_owned(),
        });
    }
    let footer_len_u64 = file_len - tail.footer_offset;
    let footer_len = usize::try_from(footer_len_u64).map_err(|_| PackError::ArithmeticOverflow)?;
    let mut footer_raw = vec![0_u8; footer_len];
    read_exact_at_bounded(file, tail.footer_offset, &mut footer_raw)?;
    decode_sealed_footer(pack_id, tail.footer_offset, &footer_raw)
}

/// Recovers on-disk packfiles and either loads the verified `pack-index.fssi` cache or
/// deterministically rebuilds it from sealed footers and the active pack tail.
///
/// Automatically cleans up orphaned compaction staging files (`*.pack.compact.tmp`) and orphan
/// boundary staging files (`pack-boundary.fssb.tmp`), verifies any durable `pack-boundary.fssb`
/// proof, and ensures durably tombstoned objects are never resurrected during index rebuilds.
pub(crate) fn recover_packs_and_index(
    packs_dir: &Path,
    index_dir: &Path,
    config: PackConfig,
    tombstoned: &HashMap<[u8; 32], ContentDigest>,
) -> Result<PackRecoveryOutput, PackError> {
    // Load and validate durable boundary BEFORE touching or admitting any packfile.
    let boundary = PackBoundaryRecord::load_verified(index_dir)?;
    let _ = PackBoundaryRecord::cleanup_orphan_tmp(index_dir, config.durability)?;
    let mut next_boundary_generation = boundary.map_or(1, |b| b.generation.saturating_add(1));

    let mut on_disk_packs: BTreeMap<PackId, u64> = BTreeMap::new();
    let mut cleaned_staging_packs = Vec::new();
    let mut foreign_entries = Vec::new();
    for dir_entry in
        fs::read_dir(packs_dir).map_err(|err| PackError::io(PackIoOperation::ReadDir, err))?
    {
        let entry = dir_entry.map_err(|err| PackError::io(PackIoOperation::ReadDir, err))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(COMPACT_STAGING_SUFFIX) {
            let meta = entry
                .metadata()
                .map_err(|err| PackError::io(PackIoOperation::Metadata, err))?;
            if meta.is_file() {
                fs::remove_file(entry.path())
                    .map_err(|err| PackError::io(PackIoOperation::Remove, err))?;
                cleaned_staging_packs.push(name);
                continue;
            }
        }
        if let Some(pack_id) = PackId::parse_file_name(&name) {
            let meta = entry
                .metadata()
                .map_err(|err| PackError::io(PackIoOperation::Metadata, err))?;
            if !meta.is_file() {
                foreign_entries.push(name);
                continue;
            }
            on_disk_packs.insert(pack_id, meta.len());
        } else {
            foreign_entries.push(name);
        }
    }
    cleaned_staging_packs.sort();
    foreign_entries.sort();
    if !cleaned_staging_packs.is_empty() {
        sync_dir(packs_dir, config.durability)?;
    }

    let next_seq = on_disk_packs
        .keys()
        .filter(|id| id.epoch == config.epoch)
        .map(|id| id.seq)
        .max()
        .map_or(1, |s| s.saturating_add(1));

    let index_path = index_dir.join("pack-index.fssi");
    let mut outcome = PackIndex::load_verified(&index_path, &on_disk_packs);
    if let IndexLoadOutcome::Loaded(loaded) = &outcome
        && (loaded.packs().values().rev().skip(1).any(|p| !p.sealed)
            || boundary.is_some_and(|b| {
                b.state != PackBoundaryState::Sealed
                    && loaded.pack_entry(b.pack_id).is_some_and(|p| p.sealed)
            }))
    {
        // A byte-for-byte inventory match does not complete a seal. In
        // particular a previous compactor could leave a nonfinal writer.
        outcome = IndexLoadOutcome::NeedsRebuild(IndexRebuildReason::ActivePackRecovered);
    }
    match outcome {
        IndexLoadOutcome::Loaded(mut loaded) => {
            for sha in tombstoned.keys() {
                let _ = loaded.remove_sha256(sha);
            }
            let tip_unsealed = loaded
                .packs()
                .values()
                .next_back()
                .filter(|entry| !entry.sealed)
                .copied();

            if let Some(active_meta) = tip_unsealed {
                // This verified snapshot accounts for the complete on-disk length.
                // Still validate any matching durable boundary record fail-closed.
                let applicable = boundary.filter(|b| b.pack_id == active_meta.pack_id);
                let tail = recover_active_pack_tail(
                    packs_dir,
                    index_dir,
                    active_meta.pack_id,
                    config,
                    false,
                    applicable.as_ref(),
                    &mut next_boundary_generation,
                )?;
                let report = PackRecoveryReport {
                    sealed_pack_count: loaded.packs().values().filter(|p| p.sealed).count(),
                    active_pack_id: Some(active_meta.pack_id),
                    indexed_objects: loaded.len(),
                    index_rebuild_reason: None,
                    truncated_tail_bytes: tail.truncated_bytes,
                    cleaned_staging_packs,
                    foreign_entries,
                    boundary_state: boundary.map(|b| b.state),
                    boundary_generation: boundary.map(|b| b.generation),
                    boundary_recovery_applied: tail.boundary_recovery_applied,
                    health_state: if tail.truncated_bytes > 0 || tail.boundary_recovery_applied {
                        PackHealthState::RecoveredInterruptedTail
                    } else {
                        PackHealthState::Healthy
                    },
                };
                return Ok(PackRecoveryOutput {
                    index: loaded,
                    active_state: Some(tail.state),
                    next_seq,
                    next_boundary_generation,
                    report,
                });
            }

            let sealed_count = loaded.packs().values().filter(|p| p.sealed).count();
            let report = PackRecoveryReport {
                sealed_pack_count: sealed_count,
                active_pack_id: None,
                indexed_objects: loaded.len(),
                index_rebuild_reason: None,
                truncated_tail_bytes: 0,
                cleaned_staging_packs,
                foreign_entries,
                boundary_state: boundary.map(|b| b.state),
                boundary_generation: boundary.map(|b| b.generation),
                boundary_recovery_applied: false,
                health_state: PackHealthState::Healthy,
            };
            Ok(PackRecoveryOutput {
                index: loaded,
                active_state: None,
                next_seq,
                next_boundary_generation,
                report,
            })
        }
        IndexLoadOutcome::NeedsRebuild(reason) => rebuild_index_from_packs(
            packs_dir,
            index_dir,
            &on_disk_packs,
            config,
            next_seq,
            reason,
            cleaned_staging_packs,
            foreign_entries,
            tombstoned,
            boundary,
            next_boundary_generation,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn rebuild_index_from_packs(
    packs_dir: &Path,
    index_dir: &Path,
    on_disk_packs: &BTreeMap<PackId, u64>,
    config: PackConfig,
    next_seq: u64,
    reason: IndexRebuildReason,
    cleaned_staging_packs: Vec<String>,
    foreign_entries: Vec<String>,
    tombstoned: &HashMap<[u8; 32], ContentDigest>,
    boundary: Option<PackBoundaryRecord>,
    mut next_boundary_generation: u64,
) -> Result<PackRecoveryOutput, PackError> {
    let mut index = PackIndex::new();
    let mut sealed_count = 0_usize;
    let mut active_state: Option<ActivePackState> = None;
    let mut total_truncated = 0_u64;
    let mut boundary_recovery_applied = false;

    let pack_ids: Vec<PackId> = on_disk_packs.keys().copied().collect();
    let last_idx = pack_ids.len().saturating_sub(1);

    for (pos, pack_id) in pack_ids.into_iter().enumerate() {
        let path = packs_dir.join(pack_id.file_name());
        let file = File::open(&path).map_err(|err| PackError::io(PackIoOperation::Open, err))?;
        let current_len = file
            .metadata()
            .map_err(|err| PackError::io(PackIoOperation::Metadata, err))?
            .len();

        let sealed_footer = match read_sealed_footer_from_file(&file, pack_id, current_len) {
            Ok(footer) => Some(footer),
            // An active pack has no complete footer. Its record scan distinguishes
            // incomplete appends from damaged records and damaged seal bytes.
            Err(PackError::CorruptPack { .. }) => None,
            Err(error) => return Err(error),
        };
        if let Some(footer) = sealed_footer {
            if let Some(b) = boundary
                && b.pack_id == pack_id
                && b.state != PackBoundaryState::Sealed
            {
                let digest = verify_finished_seal(&file, &footer, current_len, b, config)?;
                config.durability.sync_file(&file)?;
                let generation = next_boundary_generation;
                next_boundary_generation = next_boundary_generation
                    .checked_add(1)
                    .ok_or(PackError::ArithmeticOverflow)?;
                let sealed_rec = PackBoundaryRecord::sealed(
                    pack_id,
                    generation,
                    current_len,
                    digest,
                    footer.entries.len() as u64,
                );
                sealed_rec.save_atomic(index_dir, config.durability)?;
                boundary_recovery_applied = true;
            }
            for entry in footer.entries {
                if !tombstoned.contains_key(&entry.sha256) {
                    let _ =
                        index.insert_or_replace(entry.sha256, entry.to_sealed_location(pack_id))?;
                }
            }
            index.upsert_pack(PackInventoryEntry {
                pack_id,
                file_len: current_len,
                sealed: true,
            });
            sealed_count += 1;
            continue;
        }

        drop(file);
        let applicable = boundary.filter(|b| b.pack_id == pack_id);
        if let Some(b) = applicable
            && b.state == PackBoundaryState::Committed
            && pos != last_idx
            && current_len > b.committed_offset
        {
            let reader =
                File::open(&path).map_err(|err| PackError::io(PackIoOperation::Open, err))?;
            verify_recovery_footer(&reader, current_len, b, config, false)?;
        }
        let tail = recover_active_pack_tail(
            packs_dir,
            index_dir,
            pack_id,
            config,
            true,
            applicable.as_ref(),
            &mut next_boundary_generation,
        )?;
        let mut recovered = tail.state;
        let entries = tail.entries;
        total_truncated = total_truncated
            .checked_add(tail.truncated_bytes)
            .ok_or(PackError::ArithmeticOverflow)?;
        boundary_recovery_applied |= tail.boundary_recovery_applied;

        if pos == last_idx {
            for entry in &entries {
                if !tombstoned.contains_key(&entry.sha256) {
                    let loc = PackLocation {
                        pack_id,
                        offset: entry.offset,
                        len: entry.len,
                        object_kind: entry.kind,
                        flags: entry.flags,
                        state: PackObjectState::Active,
                    };
                    let _ = index.insert_or_replace(entry.sha256, loc)?;
                }
            }
            index.upsert_pack(PackInventoryEntry {
                pack_id,
                file_len: recovered.offset,
                sealed: false,
            });
            active_state = Some(recovered);
        } else {
            let footer_offset = recovered.offset;
            let (footer_bytes, _whole) =
                encode_sealed_footer(&recovered.entries, footer_offset, recovered.hasher.clone())?;
            let sealed_len = footer_offset
                .checked_add(footer_bytes.len() as u64)
                .ok_or(PackError::ArithmeticOverflow)?;
            if applicable.is_some() {
                let intent = PackBoundaryRecord::intent_in_flight(
                    pack_id,
                    next_boundary_generation,
                    footer_offset,
                    recovered.hasher.clone().finalize()?,
                    recovered.entries.len() as u64,
                    sealed_len,
                    sha256(&footer_bytes),
                    true,
                );
                next_boundary_generation = next_boundary_generation
                    .checked_add(1)
                    .ok_or(PackError::ArithmeticOverflow)?;
                intent.save_atomic(index_dir, config.durability)?;
            }
            write_all_bounded(&mut recovered.file, &footer_bytes)?;
            config.durability.sync_file(&recovered.file)?;
            if applicable.is_some() {
                let mut full_hash = recovered.hasher.clone();
                full_hash.update(&footer_bytes);
                let generation = next_boundary_generation;
                next_boundary_generation = next_boundary_generation
                    .checked_add(1)
                    .ok_or(PackError::ArithmeticOverflow)?;
                let sealed_rec = PackBoundaryRecord::sealed(
                    pack_id,
                    generation,
                    sealed_len,
                    full_hash.finalize()?,
                    recovered.entries.len() as u64,
                );
                sealed_rec.save_atomic(index_dir, config.durability)?;
                boundary_recovery_applied = true;
            }
            for entry in &entries {
                if !tombstoned.contains_key(&entry.sha256) {
                    let _ =
                        index.insert_or_replace(entry.sha256, entry.to_sealed_location(pack_id))?;
                }
            }
            index.upsert_pack(PackInventoryEntry {
                pack_id,
                file_len: sealed_len,
                sealed: true,
            });
            sealed_count += 1;
        }
    }

    let _ = index.save_atomic(index_dir, config.durability)?;

    let report = PackRecoveryReport {
        sealed_pack_count: sealed_count,
        active_pack_id: active_state.as_ref().map(|a| a.pack_id),
        indexed_objects: index.len(),
        index_rebuild_reason: Some(reason),
        truncated_tail_bytes: total_truncated,
        cleaned_staging_packs,
        foreign_entries,
        boundary_state: boundary.map(|b| b.state),
        boundary_generation: boundary.map(|b| b.generation),
        boundary_recovery_applied,
        health_state: if total_truncated > 0 || boundary_recovery_applied {
            PackHealthState::RecoveredInterruptedTail
        } else {
            PackHealthState::Healthy
        },
    };
    Ok(PackRecoveryOutput {
        index,
        active_state,
        next_seq,
        next_boundary_generation,
        report,
    })
}

struct ActiveTailRecovery {
    state: ActivePackState,
    truncated_bytes: u64,
    entries: Vec<PackFooterEntry>,
    boundary_recovery_applied: bool,
}

/// Verifies every `FSSP` record strictly within `[0 .. limit_offset)` without modifying disk.
fn verify_complete_prefix(
    file: &File,
    pack_id: PackId,
    limit_offset: u64,
    max_object_bytes: u64,
) -> Result<(Sha256Hasher, Vec<PackFooterEntry>, u64), PackError> {
    let mut offset = 0_u64;
    let mut hasher = Sha256Hasher::new();
    let mut entries = Vec::new();
    let mut header_buf = [0_u8; PACK_RECORD_HEADER_LEN];
    let mut bytes_read = 0_u64;

    while offset < limit_offset {
        let remaining = limit_offset - offset;
        if remaining < PACK_RECORD_HEADER_LEN as u64 {
            return Err(PackError::CorruptPack {
                pack_id,
                offset,
                detail: "verified prefix ends mid-header before durable boundary committed_offset"
                    .to_owned(),
            });
        }
        read_exact_at_bounded(file, offset, &mut header_buf)?;
        bytes_read = bytes_read.saturating_add(PACK_RECORD_HEADER_LEN as u64);
        let header = decode_record_header(pack_id, offset, &header_buf)?;
        if header.payload_len > max_object_bytes {
            return Err(PackError::ObjectTooLarge {
                length: header.payload_len,
                maximum: max_object_bytes,
            });
        }
        let rec_len_u64 = header
            .payload_len
            .checked_add(PACK_RECORD_OVERHEAD_LEN as u64)
            .ok_or(PackError::ArithmeticOverflow)?;
        if rec_len_u64 > remaining {
            return Err(PackError::CorruptPack {
                pack_id,
                offset,
                detail: "record within durable boundary prefix extends past committed_offset"
                    .to_owned(),
            });
        }
        let rec_len = usize::try_from(rec_len_u64).map_err(|_| PackError::ArithmeticOverflow)?;
        let mut raw_record = vec![0_u8; rec_len];
        read_exact_at_bounded(file, offset, &mut raw_record)?;
        bytes_read = bytes_read.saturating_add(rec_len_u64);
        verify_record_slice(pack_id, offset, &raw_record, None)?;
        hasher.update(&raw_record);
        entries.push(PackFooterEntry {
            sha256: header.content_sha256,
            offset,
            len: header.payload_len,
            kind: header.object_kind,
            flags: header.flags,
        });
        offset = offset
            .checked_add(rec_len_u64)
            .ok_or(PackError::ArithmeticOverflow)?;
    }

    Ok((hasher, entries, bytes_read))
}

fn hash_file_slice(file: &File, start: u64, end: u64) -> Result<[u8; 32], PackError> {
    let mut hasher = Sha256Hasher::new();
    let mut pos = start;
    let mut buf = [0_u8; 8192];
    while pos < end {
        let take = (end - pos).min(buf.len() as u64) as usize;
        read_exact_at_bounded(file, pos, &mut buf[..take])?;
        hasher.update(&buf[..take]);
        pos += take as u64;
    }
    Ok(hasher.finalize()?)
}

/// Older recovery writers emitted a deterministic footer immediately after
/// the committed records. No extra record or different footer is admissible.
fn verify_recovery_footer(
    file: &File,
    file_len: u64,
    b: PackBoundaryRecord,
    config: PackConfig,
    complete: bool,
) -> Result<[u8; 32], PackError> {
    let corrupt = || PackError::CorruptPack {
        pack_id: b.pack_id,
        offset: b.committed_offset,
        detail: "recovery seal disagrees with the committed records".to_owned(),
    };
    let suffix_len = file_len
        .checked_sub(b.committed_offset)
        .ok_or_else(corrupt)?;
    let (mut hasher, entries, _) =
        verify_complete_prefix(file, b.pack_id, b.committed_offset, config.max_object_bytes)?;
    if entries.len() as u64 != b.committed_entry_count
        || hasher.clone().finalize()? != b.committed_prefix_sha256
    {
        return Err(corrupt());
    }
    let (expected, _) = encode_sealed_footer(&entries, b.committed_offset, hasher.clone())?;
    if suffix_len > expected.len() as u64 || complete != (suffix_len == expected.len() as u64) {
        return Err(corrupt());
    }
    let suffix_len = usize::try_from(suffix_len).map_err(|_| PackError::ArithmeticOverflow)?;
    let mut observed = [0_u8; 8192];
    for (i, chunk) in expected[..suffix_len].chunks(observed.len()).enumerate() {
        let at = b.committed_offset + (i * observed.len()) as u64;
        read_exact_at_bounded(file, at, &mut observed[..chunk.len()])?;
        if &observed[..chunk.len()] != chunk {
            return Err(corrupt());
        }
    }
    hasher.update(&expected);
    Ok(hasher.finalize()?)
}

/// An explicit seal intent may also contain new records. Check both halves
/// of the promised write and the full sealed inventory before publication.
fn verify_finished_seal(
    mut file: &File,
    footer: &PackFooter,
    file_len: u64,
    b: PackBoundaryRecord,
    config: PackConfig,
) -> Result<[u8; 32], PackError> {
    if b.state == PackBoundaryState::Committed {
        return verify_recovery_footer(file, file_len, b, config, true);
    }
    let corrupt = || PackError::CorruptPack {
        pack_id: b.pack_id,
        offset: b.committed_offset,
        detail: "sealed pack disagrees with its write intent".to_owned(),
    };
    if !b.seal_planned()
        || b.intended_end_offset != file_len
        || b.committed_offset > footer.footer_offset
    {
        return Err(corrupt());
    }
    let (hasher, entries, _) =
        verify_complete_prefix(file, b.pack_id, b.committed_offset, config.max_object_bytes)?;
    if entries.len() as u64 != b.committed_entry_count
        || hasher.finalize()? != b.committed_prefix_sha256
        || hash_file_slice(file, b.committed_offset, file_len)? != b.intended_batch_sha256
    {
        return Err(corrupt());
    }
    let (_, digest) = super::verified::verify(&mut file, b.pack_id)?;
    Ok(digest.bytes())
}

#[allow(clippy::too_many_arguments)]
fn recover_active_pack_tail(
    packs_dir: &Path,
    index_dir: &Path,
    pack_id: PackId,
    config: PackConfig,
    allow_incomplete_tail: bool,
    boundary: Option<&PackBoundaryRecord>,
    next_boundary_generation: &mut u64,
) -> Result<ActiveTailRecovery, PackError> {
    let path = packs_dir.join(pack_id.file_name());
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|err| PackError::io(PackIoOperation::Open, err))?;
    let file_len = file
        .metadata()
        .map_err(|err| PackError::io(PackIoOperation::Metadata, err))?
        .len();

    // Fast, cryptographically authenticated path for an active `IntentInFlight` durable boundary.
    let mut sealed_footer_prefix_verified = false;
    if let Some(b) = boundary {
        match b.state {
            PackBoundaryState::Sealed => {
                // If a Sealed pack lost bytes from its footer (simulated interrupted seal), only
                // allow recovery when `allow_incomplete_tail` is true AND every preceding record
                // plus the deterministic full footer hash match the Sealed boundary exact digest.
                if !allow_incomplete_tail || file_len >= b.committed_offset {
                    return Err(PackError::CorruptPack {
                        pack_id,
                        offset: file_len,
                        detail: "durable boundary records pack as Sealed but sealed footer is absent or damaged"
                            .to_owned(),
                    });
                }
            }
            PackBoundaryState::IntentInFlight => {
                if file_len < b.committed_offset {
                    return Err(PackError::CorruptPack {
                        pack_id,
                        offset: file_len,
                        detail:
                            "active pack length is shorter than durable boundary committed_offset"
                                .to_owned(),
                    });
                }
                if file_len > b.intended_end_offset {
                    return Err(PackError::CorruptPack {
                        pack_id,
                        offset: b.intended_end_offset,
                        detail: "active pack length exceeds durable boundary intended_end_offset; stale or mismatched boundary cannot authorize repair"
                            .to_owned(),
                    });
                }
                let (mut hasher, mut entries, _) = verify_complete_prefix(
                    &file,
                    pack_id,
                    b.committed_offset,
                    config.max_object_bytes,
                )?;
                if entries.len() as u64 != b.committed_entry_count
                    || hasher.clone().finalize()? != b.committed_prefix_sha256
                {
                    return Err(PackError::CorruptPack {
                        pack_id,
                        offset: b.committed_offset,
                        detail: "verified pack prefix disagrees with durable boundary digest or entry count"
                            .to_owned(),
                    });
                }

                // Case A: Exact full write landed intact (`file_len == intended_end_offset` and
                // `!seal_planned`). Verify exact `intended_batch_sha256` and every record before
                // rolling forward; refuse tampered full-length bytes fail-closed.
                if file_len == b.intended_end_offset && !b.seal_planned() {
                    let observed_batch_sha =
                        hash_file_slice(&file, b.committed_offset, b.intended_end_offset)?;
                    if observed_batch_sha != b.intended_batch_sha256 {
                        return Err(PackError::CorruptPack {
                            pack_id,
                            offset: b.committed_offset,
                            detail: "in-flight append reached intended_end_offset with mismatched batch digest"
                                .to_owned(),
                        });
                    }
                    // Verify every newly landed FSSP record in [committed_offset .. intended_end_offset).
                    let mut pos = b.committed_offset;
                    let mut hdr_buf = [0_u8; PACK_RECORD_HEADER_LEN];
                    while pos < b.intended_end_offset {
                        let rem = b.intended_end_offset - pos;
                        if rem < PACK_RECORD_HEADER_LEN as u64 {
                            return Err(PackError::CorruptPack {
                                pack_id,
                                offset: pos,
                                detail: "in-flight batch ends mid-header".to_owned(),
                            });
                        }
                        read_exact_at_bounded(&file, pos, &mut hdr_buf)?;
                        let header = decode_record_header(pack_id, pos, &hdr_buf)?;
                        if header.payload_len > config.max_object_bytes {
                            return Err(PackError::ObjectTooLarge {
                                length: header.payload_len,
                                maximum: config.max_object_bytes,
                            });
                        }
                        let rec_len_u64 = header
                            .payload_len
                            .checked_add(PACK_RECORD_OVERHEAD_LEN as u64)
                            .ok_or(PackError::ArithmeticOverflow)?;
                        if rec_len_u64 > rem {
                            return Err(PackError::CorruptPack {
                                pack_id,
                                offset: pos,
                                detail: "in-flight batch record exceeds intended_end_offset"
                                    .to_owned(),
                            });
                        }
                        let rec_len = usize::try_from(rec_len_u64)
                            .map_err(|_| PackError::ArithmeticOverflow)?;
                        let mut raw_rec = vec![0_u8; rec_len];
                        read_exact_at_bounded(&file, pos, &mut raw_rec)?;
                        verify_record_slice(pack_id, pos, &raw_rec, None)?;
                        hasher.update(&raw_rec);
                        entries.push(PackFooterEntry {
                            sha256: header.content_sha256,
                            offset: pos,
                            len: header.payload_len,
                            kind: header.object_kind,
                            flags: header.flags,
                        });
                        pos = pos
                            .checked_add(rec_len_u64)
                            .ok_or(PackError::ArithmeticOverflow)?;
                    }
                    config.durability.sync_file(&file)?;
                    let generation = *next_boundary_generation;
                    *next_boundary_generation = next_boundary_generation
                        .checked_add(1)
                        .ok_or(PackError::ArithmeticOverflow)?;
                    let committed = PackBoundaryRecord::committed(
                        pack_id,
                        generation,
                        pos,
                        hasher.clone().finalize()?,
                        entries.len() as u64,
                    );
                    committed.save_atomic(index_dir, config.durability)?;
                    file.seek(SeekFrom::Start(pos))
                        .map_err(|err| PackError::io(PackIoOperation::Write, err))?;
                    let state = ActivePackState {
                        pack_id,
                        file,
                        offset: pos,
                        hasher,
                        entries: entries.clone(),
                    };
                    return Ok(ActiveTailRecovery {
                        state,
                        truncated_bytes: 0,
                        entries,
                        boundary_recovery_applied: true,
                    });
                }

                // Case B: Interrupted in-flight append (`committed_offset <= file_len < intended_end_offset`,
                // or `seal_planned` reached `intended_end_offset` without a valid sealed footer).
                if !allow_incomplete_tail && file_len > b.committed_offset {
                    return Err(PackError::CorruptPack {
                        pack_id,
                        offset: b.committed_offset,
                        detail: "unexpected in-flight tail bytes under loaded snapshot".to_owned(),
                    });
                }
                if file_len == b.intended_end_offset && b.seal_planned() {
                    return Err(PackError::CorruptPack {
                        pack_id,
                        offset: b.committed_offset,
                        detail: "in-flight sealed pack reached intended_end_offset but sealed footer failed verification"
                            .to_owned(),
                    });
                }
                let truncated_bytes = file_len.saturating_sub(b.committed_offset);
                if truncated_bytes > 0 {
                    file.set_len(b.committed_offset)
                        .map_err(|err| PackError::io(PackIoOperation::Truncate, err))?;
                    config.durability.sync_file(&file)?;
                }
                let generation = *next_boundary_generation;
                *next_boundary_generation = next_boundary_generation
                    .checked_add(1)
                    .ok_or(PackError::ArithmeticOverflow)?;
                let committed = PackBoundaryRecord::committed(
                    pack_id,
                    generation,
                    b.committed_offset,
                    b.committed_prefix_sha256,
                    b.committed_entry_count,
                );
                committed.save_atomic(index_dir, config.durability)?;
                file.seek(SeekFrom::Start(b.committed_offset))
                    .map_err(|err| PackError::io(PackIoOperation::Write, err))?;
                let state = ActivePackState {
                    pack_id,
                    file,
                    offset: b.committed_offset,
                    hasher,
                    entries: entries.clone(),
                };
                return Ok(ActiveTailRecovery {
                    state,
                    truncated_bytes,
                    entries,
                    boundary_recovery_applied: true,
                });
            }
            PackBoundaryState::Committed => {
                // An already-committed boundary must never shrink beyond a 4-byte CRC trailer.
                if file_len
                    < b.committed_offset
                        .saturating_sub(PACK_RECORD_TRAILER_LEN as u64)
                {
                    return Err(PackError::CorruptPack {
                        pack_id,
                        offset: file_len,
                        detail: "active pack truncated below committed durable boundary".to_owned(),
                    });
                }
            }
        }
    }

    let mut offset = 0_u64;
    let mut hasher = Sha256Hasher::new();
    let mut entries = Vec::new();
    let mut header_buf = [0_u8; PACK_RECORD_HEADER_LEN];

    while offset < file_len {
        let remaining = file_len - offset;
        let corrupt = |detail: &'static str| PackError::CorruptPack {
            pack_id,
            offset,
            detail: detail.to_owned(),
        };
        let available = remaining.min(PACK_RECORD_HEADER_LEN as u64) as usize;
        let prefix = &mut header_buf[..available];
        read_exact_at_bounded(&file, offset, prefix)?;
        if prefix.starts_with(&PACK_FOOTER_MAGIC) {
            // Sealing is deterministic. Only a strict prefix of the exact footer for
            // the preceding verified records can be an interrupted footer write.
            let (expected, _) = encode_sealed_footer(&entries, offset, hasher.clone())?;
            if !allow_incomplete_tail || remaining >= expected.len() as u64 {
                return Err(corrupt("unexpected complete or oversized pack footer"));
            }
            let mut observed = [0_u8; 8192];
            for (i, chunk) in expected[..remaining as usize]
                .chunks(observed.len())
                .enumerate()
            {
                let at = offset + (i * observed.len()) as u64;
                let read = &mut observed[..chunk.len()];
                read_exact_at_bounded(&file, at, read)?;
                if read != chunk {
                    return Err(corrupt("incomplete footer disagrees with verified records"));
                }
            }
            if let Some(b) = boundary
                && b.state == PackBoundaryState::Sealed
            {
                let full_len = offset
                    .checked_add(expected.len() as u64)
                    .ok_or(PackError::ArithmeticOverflow)?;
                let mut sealed_hasher = hasher.clone();
                sealed_hasher.update(&expected);
                if entries.len() as u64 != b.committed_entry_count
                    || full_len != b.committed_offset
                    || sealed_hasher.finalize()? != b.committed_prefix_sha256
                {
                    return Err(corrupt(
                        "incomplete footer disagrees with sealed durable boundary",
                    ));
                }
                sealed_footer_prefix_verified = true;
            }
            break;
        }
        if available < PACK_RECORD_HEADER_LEN {
            let magic_bytes = available.min(PACK_RECORD_MAGIC.len());
            let version_bytes = available.saturating_sub(4).min(2);
            if allow_incomplete_tail
                && prefix[..magic_bytes] == PACK_RECORD_MAGIC[..magic_bytes]
                && prefix[magic_bytes..magic_bytes + version_bytes]
                    == PACK_FORMAT_VERSION.to_be_bytes()[..version_bytes]
            {
                break;
            }
            return Err(corrupt("unexpected bytes after verified pack records"));
        }
        let header = decode_record_header(pack_id, offset, &header_buf)?;
        if header.payload_len > config.max_object_bytes {
            return Err(PackError::ObjectTooLarge {
                length: header.payload_len,
                maximum: config.max_object_bytes,
            });
        }
        let rec_len_u64 = header
            .payload_len
            .checked_add(PACK_RECORD_OVERHEAD_LEN as u64)
            .ok_or(PackError::ArithmeticOverflow)?;
        let missing = rec_len_u64.saturating_sub(remaining);
        if missing > PACK_RECORD_TRAILER_LEN as u64 || (missing != 0 && !allow_incomplete_tail) {
            // A damaged length can span other acknowledged objects. Without a complete
            // payload or an authenticated IntentInFlight durable boundary, refuse fail-closed.
            return Err(corrupt(
                "record length extends beyond the available pack bytes",
            ));
        }
        let rec_len = usize::try_from(rec_len_u64).map_err(|_| PackError::ArithmeticOverflow)?;
        let observed_len = rec_len - missing as usize;
        let mut raw_record = vec![0_u8; rec_len];
        read_exact_at_bounded(&file, offset, &mut raw_record[..observed_len])?;
        if missing != 0 {
            // The payload is complete. Reconstruct only the missing checksum suffix;
            // verify the stored checksum prefix and payload SHA before writing anything.
            let crc_at = rec_len - PACK_RECORD_TRAILER_LEN;
            let crc = crate::crc32c::crc32c(&raw_record[..crc_at]).to_be_bytes();
            raw_record[observed_len..].copy_from_slice(&crc[observed_len - crc_at..]);
        }
        verify_record_slice(pack_id, offset, &raw_record, None)?;
        if missing != 0 {
            if let Some(b) = boundary
                && b.state == PackBoundaryState::Committed
            {
                let mut check_hash = hasher.clone();
                check_hash.update(&raw_record);
                let next_off = offset
                    .checked_add(rec_len_u64)
                    .ok_or(PackError::ArithmeticOverflow)?;
                if next_off == b.committed_offset
                    && check_hash.finalize()? != b.committed_prefix_sha256
                {
                    return Err(corrupt(
                        "reconstructed CRC trailer disagrees with committed durable boundary",
                    ));
                }
            }
            file.seek(SeekFrom::Start(file_len))
                .map_err(|err| PackError::io(PackIoOperation::Write, err))?;
            write_all_bounded(&mut file, &raw_record[observed_len..])?;
            config.durability.sync_file(&file)?;
        }
        hasher.update(&raw_record);
        entries.push(PackFooterEntry {
            sha256: header.content_sha256,
            offset,
            len: header.payload_len,
            kind: header.object_kind,
            flags: header.flags,
        });
        offset = offset
            .checked_add(rec_len_u64)
            .ok_or(PackError::ArithmeticOverflow)?;
    }

    if let Some(b) = boundary {
        match b.state {
            PackBoundaryState::Sealed => {
                if !sealed_footer_prefix_verified {
                    return Err(PackError::CorruptPack {
                        pack_id,
                        offset,
                        detail: "durable boundary records pack as Sealed but sealed footer is absent or damaged"
                            .to_owned(),
                    });
                }
            }
            PackBoundaryState::Committed => {
                if offset < b.committed_offset {
                    return Err(PackError::CorruptPack {
                        pack_id,
                        offset,
                        detail:
                            "verified active pack prefix ended before committed durable boundary"
                                .to_owned(),
                    });
                }
                if offset == b.committed_offset
                    && (entries.len() as u64 != b.committed_entry_count
                        || hasher.clone().finalize()? != b.committed_prefix_sha256)
                {
                    return Err(PackError::CorruptPack {
                        pack_id,
                        offset,
                        detail:
                            "verified active pack prefix disagrees with committed durable boundary"
                                .to_owned(),
                    });
                }
            }
            PackBoundaryState::IntentInFlight => {}
        }
    }

    let truncated_bytes = file_len.saturating_sub(offset);
    if truncated_bytes > 0 {
        file.set_len(offset)
            .map_err(|err| PackError::io(PackIoOperation::Truncate, err))?;
        config.durability.sync_file(&file)?;
    }
    if sealed_footer_prefix_verified {
        let generation = *next_boundary_generation;
        *next_boundary_generation = next_boundary_generation
            .checked_add(1)
            .ok_or(PackError::ArithmeticOverflow)?;
        let reverted = PackBoundaryRecord::committed(
            pack_id,
            generation,
            offset,
            hasher.clone().finalize()?,
            entries.len() as u64,
        );
        reverted.save_atomic(index_dir, config.durability)?;
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|err| PackError::io(PackIoOperation::Write, err))?;

    let state = ActivePackState {
        pack_id,
        file,
        offset,
        hasher,
        entries: entries.clone(),
    };
    Ok(ActiveTailRecovery {
        state,
        truncated_bytes,
        entries,
        boundary_recovery_applied: false,
    })
}

/// Strictly read-only pack & boundary diagnostic inspection (`RC-126`).
///
/// Opens files exclusively with `File::open`; never creates directories, acquires write handles,
/// removes temporary files, truncates packs, or updates index/boundary snapshots.
pub(crate) fn inspect_packs_read_only(
    packs_dir: &Path,
    index_dir: &Path,
    config: PackConfig,
) -> Result<PackInspectionReport, PackError> {
    let mut bytes_inspected = 0_u64;
    let boundary = match PackBoundaryRecord::load_verified(index_dir) {
        Ok(b) => {
            if b.is_some() {
                bytes_inspected = bytes_inspected
                    .saturating_add(crate::packfile::boundary::PACK_BOUNDARY_RECORD_LEN as u64);
            }
            b
        }
        Err(err) => {
            return Ok(PackInspectionReport {
                health_state: PackHealthState::AmbiguousOrCorrupt,
                sealed_pack_count: 0,
                active_pack_id: None,
                verified_prefix_offset: 0,
                recoverable_tail_bytes: 0,
                boundary_record: None,
                bytes_inspected,
                diagnosis: format!("corrupt durable boundary record: {err}"),
            });
        }
    };

    let mut on_disk_packs: BTreeMap<PackId, u64> = BTreeMap::new();
    if packs_dir.exists() {
        for dir_entry in
            fs::read_dir(packs_dir).map_err(|err| PackError::io(PackIoOperation::ReadDir, err))?
        {
            let entry = dir_entry.map_err(|err| PackError::io(PackIoOperation::ReadDir, err))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(pack_id) = PackId::parse_file_name(&name) {
                let meta = entry
                    .metadata()
                    .map_err(|err| PackError::io(PackIoOperation::Metadata, err))?;
                if meta.is_file() {
                    on_disk_packs.insert(pack_id, meta.len());
                }
            }
        }
    }

    let mut sealed_pack_count = 0_usize;
    let mut active_pack_id = None;
    let mut verified_prefix_offset = 0_u64;
    let mut recoverable_tail_bytes = 0_u64;

    let final_id = on_disk_packs.keys().next_back().copied();
    let mut interrupted_seal = false;
    for (pack_id, file_len) in on_disk_packs {
        let path = packs_dir.join(pack_id.file_name());
        let file = File::open(&path).map_err(|err| PackError::io(PackIoOperation::Open, err))?;
        match read_sealed_footer_from_file(&file, pack_id, file_len) {
            Ok(footer) => {
                if let Some(b) = boundary
                    && b.pack_id == pack_id
                    && b.state != PackBoundaryState::Sealed
                {
                    if let Err(err) = verify_finished_seal(&file, &footer, file_len, b, config) {
                        return Ok(PackInspectionReport {
                            health_state: PackHealthState::AmbiguousOrCorrupt,
                            sealed_pack_count,
                            active_pack_id,
                            verified_prefix_offset,
                            recoverable_tail_bytes,
                            boundary_record: boundary,
                            bytes_inspected: bytes_inspected.saturating_add(file_len),
                            diagnosis: format!("seal verification failed on {pack_id}: {err}"),
                        });
                    }
                    interrupted_seal = true;
                }
                sealed_pack_count += 1;
                bytes_inspected = bytes_inspected.saturating_add(file_len);
                continue;
            }
            Err(PackError::CorruptPack { .. }) => {}
            Err(err) => return Err(err),
        }

        active_pack_id = Some(pack_id);
        if let Some(b) = boundary
            && b.pack_id == pack_id
            && b.state == PackBoundaryState::Committed
            && (Some(pack_id) != final_id || file_len > b.committed_offset)
        {
            bytes_inspected = bytes_inspected.saturating_add(file_len);
            if let Err(err) = verify_recovery_footer(&file, file_len, b, config, false) {
                return Ok(PackInspectionReport {
                    health_state: PackHealthState::AmbiguousOrCorrupt,
                    sealed_pack_count,
                    active_pack_id,
                    verified_prefix_offset: 0,
                    recoverable_tail_bytes: 0,
                    boundary_record: boundary,
                    bytes_inspected,
                    diagnosis: format!("recovery footer verification failed on {pack_id}: {err}"),
                });
            }
            verified_prefix_offset = b.committed_offset;
            recoverable_tail_bytes = file_len - b.committed_offset;
            interrupted_seal = true;
            continue;
        }
        if let Some(b) = boundary
            && b.pack_id == pack_id
            && b.state == PackBoundaryState::IntentInFlight
        {
            if file_len < b.committed_offset || file_len > b.intended_end_offset {
                return Ok(PackInspectionReport {
                    health_state: PackHealthState::AmbiguousOrCorrupt,
                    sealed_pack_count,
                    active_pack_id: Some(pack_id),
                    verified_prefix_offset: 0,
                    recoverable_tail_bytes: 0,
                    boundary_record: Some(b),
                    bytes_inspected,
                    diagnosis: format!(
                        "active pack {pack_id} length {file_len} outside in-flight boundary [{}..={}]",
                        b.committed_offset, b.intended_end_offset
                    ),
                });
            }
            match verify_complete_prefix(
                &file,
                pack_id,
                b.committed_offset,
                config.max_object_bytes,
            ) {
                Ok((hasher, entries, read_n)) => {
                    bytes_inspected = bytes_inspected.saturating_add(read_n);
                    if entries.len() as u64 != b.committed_entry_count
                        || hasher.finalize()? != b.committed_prefix_sha256
                    {
                        return Ok(PackInspectionReport {
                            health_state: PackHealthState::AmbiguousOrCorrupt,
                            sealed_pack_count,
                            active_pack_id: Some(pack_id),
                            verified_prefix_offset: 0,
                            recoverable_tail_bytes: 0,
                            boundary_record: Some(b),
                            bytes_inspected,
                            diagnosis: format!(
                                "active pack {pack_id} prefix [0..{}) disagrees with durable boundary digest",
                                b.committed_offset
                            ),
                        });
                    }
                    verified_prefix_offset = b.committed_offset;
                    recoverable_tail_bytes = file_len.saturating_sub(b.committed_offset);
                    return Ok(PackInspectionReport {
                        health_state: PackHealthState::RecoverableInterruptedTail,
                        sealed_pack_count,
                        active_pack_id: Some(pack_id),
                        verified_prefix_offset,
                        recoverable_tail_bytes,
                        boundary_record: Some(b),
                        bytes_inspected,
                        diagnosis: format!(
                            "authenticated in-flight boundary permits recovering {recoverable_tail_bytes} trailing bytes back to offset {verified_prefix_offset}"
                        ),
                    });
                }
                Err(err) => {
                    return Ok(PackInspectionReport {
                        health_state: PackHealthState::AmbiguousOrCorrupt,
                        sealed_pack_count,
                        active_pack_id: Some(pack_id),
                        verified_prefix_offset: 0,
                        recoverable_tail_bytes: 0,
                        boundary_record: Some(b),
                        bytes_inspected,
                        diagnosis: format!("prefix verification failed on {pack_id}: {err}"),
                    });
                }
            }
        }

        match verify_complete_prefix(&file, pack_id, file_len, config.max_object_bytes) {
            Ok((hasher, entries, read_n)) => {
                bytes_inspected = bytes_inspected.saturating_add(read_n);
                if let Some(b) = boundary
                    && b.pack_id == pack_id
                    && b.state == PackBoundaryState::Committed
                    && (file_len != b.committed_offset
                        || entries.len() as u64 != b.committed_entry_count
                        || hasher.finalize()? != b.committed_prefix_sha256)
                {
                    return Ok(PackInspectionReport {
                        health_state: PackHealthState::AmbiguousOrCorrupt,
                        sealed_pack_count,
                        active_pack_id: Some(pack_id),
                        verified_prefix_offset: 0,
                        recoverable_tail_bytes: 0,
                        boundary_record: Some(b),
                        bytes_inspected,
                        diagnosis: format!(
                            "active pack {pack_id} disagrees with committed durable boundary"
                        ),
                    });
                }
                verified_prefix_offset = file_len;
            }
            Err(err) => {
                return Ok(PackInspectionReport {
                    health_state: PackHealthState::AmbiguousOrCorrupt,
                    sealed_pack_count,
                    active_pack_id: Some(pack_id),
                    verified_prefix_offset: 0,
                    recoverable_tail_bytes: 0,
                    boundary_record: boundary,
                    bytes_inspected,
                    diagnosis: format!(
                        "active pack {pack_id} has incomplete or corrupt bytes without matching in-flight boundary: {err}"
                    ),
                });
            }
        }
    }

    Ok(PackInspectionReport {
        health_state: if interrupted_seal {
            PackHealthState::RecoverableInterruptedTail
        } else {
            PackHealthState::Healthy
        },
        sealed_pack_count,
        active_pack_id,
        verified_prefix_offset,
        recoverable_tail_bytes,
        boundary_record: boundary,
        bytes_inspected,
        diagnosis: if interrupted_seal {
            "verified interrupted seal requires writer recovery".to_owned()
        } else {
            "healthy".to_owned()
        },
    })
}
