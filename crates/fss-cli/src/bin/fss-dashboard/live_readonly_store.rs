#![forbid(unsafe_code)]
//! Lock-free, strictly read-only MVCC snapshot, WAL, packfile, and v1 deployment loader.
//!
//! Semantic plane: `"projection"`.
//!
//! NEVER acquires `<root>/LOCK`, NEVER writes, creates, truncates, or repairs any file.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use fss_core::{CanonicalDecode, EvidenceDeltaBatch};
use fss_ledger::decode_batch;
use fss_pack::{
    PACK_FOOTER_END_MAGIC, PACK_KIND_METADATA, PACK_RECORD_HEADER_LEN, PACK_RECORD_MAGIC,
    PACK_RECORD_TRAILER_LEN, PackId, crc32c, decode_record_header, verify_record_slice,
};
use fss_projection_store::{
    DoctorScrubReceipt, HistoryChainMode, InMemoryPayloadResolver, ProjectionSnapshot,
    replay_from_batches, replay_valid_prefix_onto_snapshot,
};
use fss_reference::agent_orient::{
    DeploymentHistory, DeploymentSnapshot, MetadataReadBudget, OrientLimits,
};

const MAX_WAL_READ_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SNAP_READ_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PACK_METADATA_RECORDS: usize = 16_384;
const MAX_PACK_METADATA_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_SINGLE_METADATA_BYTES: u64 = 1024 * 1024;
const WAL_FRAME_HEADER_LEN: usize = 20;
const WAL_FRAME_TRAILER_LEN: usize = 4;
const WAL_OP_APPLY_BATCH: u16 = 1;
const WAL_OP_SCRUB_RECEIPT: u16 = 2;

/// Read-only on-disk packfile inventory scanned without acquiring `PackStore` locks.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PackDiskScan {
    /// Total `.fssp` packfiles discovered under `objects/packs/`.
    pub pack_count: u64,
    /// Number of sealed packfiles ending with `FSSE`.
    pub sealed_pack_count: u64,
    /// Cumulative on-disk bytes across all packfiles.
    pub on_disk_pack_bytes: u64,
}

/// Loaded read-only projection state from either a v2 MVCC deployment or a v1 deployment.
pub enum ReadonlyStoreState {
    /// Materialized v2 MVCC snapshot plus packfile disk telemetry.
    Mvcc {
        /// Reconstructed or decoded immutable projection snapshot.
        snapshot: Box<ProjectionSnapshot>,
        /// Read-only packfile disk telemetry.
        packs: PackDiskScan,
        /// Canonical obligations, including the independently committed standing journal.
        deployment: Box<DeploymentSnapshot>,
        /// Portion of the frame grant spent on MVCC before canonical replay.
        projection_cost: (u64, u64),
    },
    /// Legacy v1 reference deployment read-only snapshot.
    V1 {
        /// Verified read-only v1 snapshot.
        snapshot: Box<DeploymentSnapshot>,
    },
}

struct ProjectionReader<'a> {
    budget: &'a MetadataReadBudget,
    cancelled: &'a dyn Fn() -> bool,
}

impl ProjectionReader<'_> {
    fn check(&self) -> io::Result<()> {
        if (self.cancelled)() {
            return Err(io::Error::other("live projection read cancelled"));
        }
        Ok(())
    }

    fn reserve(&self, bytes: usize) -> io::Result<()> {
        self.check()?;
        self.budget.reserve_read(bytes)
    }

    /// Read exactly the admitted extent. A concurrent append cannot turn a
    /// successful metadata check into an unbounded read through EOF.
    fn read_file(&self, path: &Path, maximum: u64) -> io::Result<Option<Vec<u8>>> {
        self.check()?;
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() && meta.len() <= maximum => meta,
            Ok(_) => return Err(io::Error::other("invalid or oversized projection file")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.reserve(0)?;
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let length = usize::try_from(meta.len())
            .map_err(|_| io::Error::other("projection file length overflow"))?;
        self.reserve(length)?;
        let mut file = File::open(path)?;
        let mut bytes = vec![0; length];
        for chunk in bytes.chunks_mut(64 * 1024) {
            self.check()?;
            file.read_exact(chunk)?;
        }
        self.check()?;
        if file.metadata()?.len() != meta.len() {
            return Err(io::Error::other("projection changed during read"));
        }
        Ok(Some(bytes))
    }
}

fn scan_packs_readonly(
    root: &Path,
    resolver: &InMemoryPayloadResolver,
    reader: &ProjectionReader<'_>,
) -> io::Result<PackDiskScan> {
    let mut scan = PackDiskScan::default();
    let objects = root.join("objects");
    let packs_dir = objects.join("packs");
    for dir in [&objects, &packs_dir] {
        reader.check()?;
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(scan),
            _ => return Err(io::Error::other("invalid pack directory")),
        }
    }
    reader.check()?;
    let mut paths = Vec::new();
    for entry in fs::read_dir(&packs_dir)? {
        reader.reserve(0)?;
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "fssp") {
            paths.push(path);
        }
    }
    paths.sort();

    let (mut meta_records, mut meta_bytes) = (0usize, 0usize);
    for (idx, path) in paths.into_iter().enumerate() {
        let pack_id = PackId::new(0, u64::try_from(idx).unwrap_or(0));
        reader.check()?;
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_file() {
            return Err(io::Error::other("invalid projection pack"));
        }
        let file_len = meta.len();
        scan.pack_count = scan.pack_count.saturating_add(1);
        scan.on_disk_pack_bytes = scan.on_disk_pack_bytes.saturating_add(file_len);

        reader.check()?;
        let mut file = File::open(&path)?;
        if file_len >= 4 {
            reader.reserve(4)?;
            file.seek(SeekFrom::Start(file_len - 4))?;
            let mut tail = [0u8; 4];
            file.read_exact(&mut tail)?;
            if tail == PACK_FOOTER_END_MAGIC {
                scan.sealed_pack_count = scan.sealed_pack_count.saturating_add(1);
            }
        }
        file.seek(SeekFrom::Start(0))?;
        let mut offset = 0u64;
        while offset.saturating_add(PACK_RECORD_HEADER_LEN as u64) <= file_len {
            reader.reserve(PACK_RECORD_HEADER_LEN)?;
            let mut hdr_bytes = [0u8; PACK_RECORD_HEADER_LEN];
            file.read_exact(&mut hdr_bytes)?;
            if hdr_bytes[0..4] != PACK_RECORD_MAGIC {
                break;
            }
            let Ok(hdr) = decode_record_header(pack_id, offset, &hdr_bytes) else {
                break;
            };
            let rest_len = hdr
                .payload_len
                .saturating_add(PACK_RECORD_TRAILER_LEN as u64);
            let next_offset = offset
                .saturating_add(PACK_RECORD_HEADER_LEN as u64)
                .saturating_add(rest_len);
            if next_offset > file_len {
                break;
            }
            if hdr.object_kind == PACK_KIND_METADATA
                && hdr.payload_len <= MAX_SINGLE_METADATA_BYTES
                && meta_records < MAX_PACK_METADATA_RECORDS
                && meta_bytes.saturating_add(hdr.payload_len as usize)
                    <= MAX_PACK_METADATA_TOTAL_BYTES
            {
                reader.reserve(rest_len as usize)?;
                meta_records += 1;
                meta_bytes += hdr.payload_len as usize;
                let mut rec = vec![0; PACK_RECORD_HEADER_LEN + rest_len as usize];
                rec[..PACK_RECORD_HEADER_LEN].copy_from_slice(&hdr_bytes);
                file.read_exact(&mut rec[PACK_RECORD_HEADER_LEN..])?;
                if let Ok((_, payload)) = verify_record_slice(pack_id, offset, &rec, None) {
                    resolver
                        .insert(payload.to_vec())
                        .map_err(|_| io::Error::other("projection resolver unavailable"))?;
                }
            } else {
                file.seek(SeekFrom::Start(next_offset))?;
            }
            offset = next_offset;
        }
    }
    Ok(scan)
}

fn read_wal_readonly(
    path: &Path,
    reader: &ProjectionReader<'_>,
) -> io::Result<(Vec<EvidenceDeltaBatch>, Option<DoctorScrubReceipt>)> {
    let (mut batches, mut latest_scrub) = (Vec::new(), None);
    let Some(raw) = reader.read_file(path, MAX_WAL_READ_BYTES)? else {
        return Ok((batches, latest_scrub));
    };
    let mut offset = 0usize;
    while offset < raw.len() {
        reader.check()?;
        let remaining = raw.len().saturating_sub(offset);
        if remaining < WAL_FRAME_HEADER_LEN + WAL_FRAME_TRAILER_LEN {
            break;
        }
        let hdr = &raw[offset..offset + WAL_FRAME_HEADER_LEN];
        if &hdr[0..4] != b"FMVW" || u16::from_be_bytes([hdr[4], hdr[5]]) != 1 {
            break;
        }
        let op_tag = u16::from_be_bytes([hdr[6], hdr[7]]);
        let body_len = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
        let Some(frame_len) = WAL_FRAME_HEADER_LEN
            .checked_add(body_len)
            .and_then(|v| v.checked_add(WAL_FRAME_TRAILER_LEN))
        else {
            break;
        };
        if frame_len > remaining {
            break;
        }
        let frame = &raw[offset..offset + frame_len];
        let crc_pos = frame_len - WAL_FRAME_TRAILER_LEN;
        let stored_crc = u32::from_be_bytes([
            frame[crc_pos],
            frame[crc_pos + 1],
            frame[crc_pos + 2],
            frame[crc_pos + 3],
        ]);
        if crc32c(&frame[..crc_pos]) != stored_crc {
            break;
        }
        let body = &frame[WAL_FRAME_HEADER_LEN..crc_pos];
        match op_tag {
            WAL_OP_APPLY_BATCH => match decode_batch(body) {
                Ok(batch) => batches.push(batch),
                Err(_) => break,
            },
            WAL_OP_SCRUB_RECEIPT => {
                if let Ok(receipt) = DoctorScrubReceipt::from_canonical_bytes(body) {
                    latest_scrub = Some(receipt);
                }
            }
            _ => break,
        }
        offset = offset.saturating_add(frame_len);
    }
    Ok((batches, latest_scrub))
}

fn find_projection_dir(root: &Path) -> Option<PathBuf> {
    [
        root.join("projections").join("mvcc"),
        root.join("projection"),
    ]
    .into_iter()
    .find(|candidate| candidate.join("mvcc.snap").is_file() || candidate.join("mvcc.wal").is_file())
}

/// Loads deployment projection state strictly read-only without acquiring locks or writing files.
pub fn load_readonly_store(
    root: &Path,
    site: &str,
    budget: &MetadataReadBudget,
    cancelled: &dyn Fn() -> bool,
) -> io::Result<ReadonlyStoreState> {
    let read_head = || -> io::Result<Box<DeploymentSnapshot>> {
        // One non-replenishing metadata budget covers replay and the standing
        // journal recheck. The full deployment doctor would also read media.
        let deployment = DeploymentHistory::read_metadata_cancellable(
            root,
            &OrientLimits::default(),
            budget,
            cancelled,
        )
        .and_then(|history| history.snapshot_at_cancellable(history.head(), cancelled))
        .map_err(|_| io::Error::other("cannot verify the retained effect inventory"))?;
        if deployment.site_lineage != site || deployment.anchor.site_lineage != site {
            return Err(io::Error::other("deployment site lineage mismatch"));
        }
        if deployment.ledger_tail_uncommitted || deployment.effect_tail_uncommitted || cancelled() {
            return Err(io::Error::other("incomplete deployment history"));
        }
        Ok(Box::new(deployment))
    };
    if cancelled() {
        return Err(io::Error::other("live read cancelled"));
    }
    if let Some(proj_dir) = find_projection_dir(root) {
        let reader = ProjectionReader { budget, cancelled };
        let resolver = InMemoryPayloadResolver::new();
        let packs = scan_packs_readonly(root, &resolver, &reader)?;
        let snap_path = proj_dir.join("mvcc.snap");
        let base_snap = reader
            .read_file(&snap_path, MAX_SNAP_READ_BYTES)?
            .and_then(|bytes| ProjectionSnapshot::decode_snapshot_bytes(&bytes).ok());
        let (wal_batches, wal_scrub) = read_wal_readonly(&proj_dir.join("mvcc.wal"), &reader)?;
        reader.check()?;
        let projection_cost = budget.consumed();
        let snapshot = if let Some(snap) = base_snap {
            let (mut updated, _) = if wal_batches.is_empty() {
                (snap, 0)
            } else {
                replay_valid_prefix_onto_snapshot(snap, &wal_batches, &resolver)
            };
            if let Some(scrub) = wal_scrub
                && scrub.anchor.commit_sequence <= updated.anchor.commit_sequence
            {
                updated.scrub_receipt = Some(scrub);
            }
            updated
        } else if let Some(first) = wal_batches.first() {
            let mut replayed = replay_from_batches(
                &first.basis_anchor,
                HistoryChainMode::V2MerkleEpoch,
                &wal_batches,
                &resolver,
            )
            .map_err(|err| io::Error::other(format!("readonly mvcc replay failed: {err}")))?;
            if let Some(scrub) = wal_scrub
                && scrub.anchor.commit_sequence <= replayed.anchor.commit_sequence
            {
                replayed.scrub_receipt = Some(scrub);
            }
            replayed
        } else {
            return Err(io::Error::other(
                "projection directory has no readable mvcc.snap or mvcc.wal",
            ));
        };
        let deployment = read_head()?;
        // The agent's empty prefix has no record root. MVCC already binds
        // the native genesis at sequence zero.
        let history_root = if deployment.anchor.commit_sequence == 0 {
            HistoryChainMode::V2MerkleEpoch
                .genesis_root(&deployment.anchor)
                .map_err(|_| io::Error::other("invalid deployment genesis"))?
        } else {
            deployment.ledger_root
        };
        if deployment.anchor.commit_sequence != snapshot.anchor.commit_sequence
            || deployment.anchor.state_root != snapshot.anchor.authority_root
            || history_root != snapshot.anchor.history_root
        {
            return Err(io::Error::other("projection and journal anchors differ"));
        }
        return Ok(ReadonlyStoreState::Mvcc {
            snapshot: Box::new(snapshot),
            packs,
            deployment,
            projection_cost,
        });
    }
    Ok(ReadonlyStoreState::V1 {
        snapshot: read_head()?,
    })
}

#[cfg(test)]
#[test]
fn projection_file_admission_bounds_length_and_interrupted_reads() -> io::Result<()> {
    use std::cell::Cell;

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let expected = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
    let len = expected.len() as u64;
    let budget = MetadataReadBudget::default();
    let reader = ProjectionReader {
        budget: &budget,
        cancelled: &|| false,
    };
    assert!(reader.read_file(&path, len - 1).is_err());
    assert_eq!(budget.consumed(), (0, 0));
    assert_eq!(
        reader.read_file(&path, len)?.as_deref(),
        Some(expected.as_slice())
    );
    assert_eq!(budget.consumed(), (len, 1));
    let polls = Cell::new(0);
    let interrupted = ProjectionReader {
        budget: &budget,
        cancelled: &|| {
            polls.set(polls.get() + 1);
            polls.get() == 3
        },
    };
    assert!(interrupted.read_file(&path, len).is_err());
    assert_eq!(polls.get(), 3);
    assert_eq!(budget.consumed(), (len * 2, 2));
    Ok(())
}
