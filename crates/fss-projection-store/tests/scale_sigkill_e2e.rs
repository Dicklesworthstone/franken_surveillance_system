#![forbid(unsafe_code)]
//! Real OS `SIGKILL` crash-cut recovery campaign (`>= 50` genuine POSIX `SIGKILL` child kills)
//! across all 5 critical FSS v2 persistence phases (`QL-SCALE-001`):
//!
//! 1. Mid-pack payload write & rotation (`PackStore::append_batch`) — 10 cuts
//! 2. Post-pack-sync / pre-virtual-root-publish (`PackStore::publish_graph` / `VirtualRootCatalog`) — 10 cuts
//! 3. Mid-ledger epoch rollover & `FSSC` checkpoint write (`MerkleEpochLedger`) — 10 cuts
//! 4. Mid-pack compaction copy & post-index-swap/pre-old-pack-unlink (`compact_sealed_packs`) — 10 cuts
//! 5. Mid-MVCC projection WAL write & atomic snapshot replace (`MvccProjectionStore`) — 10 cuts
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`): spawns child copies of this exact test binary
//! via `std::env::current_exe()` and terminates them mid-I/O with `std::process::Child::kill()`
//! (POSIX `SIGKILL`), then verifies zero data loss, zero partial/unbacked roots, zero orphans,
//! clean `BackgroundScrubber` sweeps, and bit-exact MVCC projection equivalence against the
//! canonical ledger!

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use fss_core::{
    BatchId, CaptureInterval, ContentDigest, EvidenceDelta, ObjectId, Plane, SensorId, TimestampNs,
};
use fss_ledger::{EpochLedgerConfig, IncompleteTailPolicy, MerkleEpochLedger};
use fss_pack::{
    BackgroundScrubber, CompactionPolicy, DurabilityMode, PACK_KIND_MEDIA_CHUNK,
    PACK_KIND_METADATA, PACK_KIND_RAW_PAYLOAD, PackConfig, PackObjectInput, PackStore, QuotaPolicy,
    RetentionCandidate, RetentionPlanOutcome, RetentionRingConfig, RootStatus, ScrubBudget,
    ScrubVerdict as PackScrubVerdict, VirtualRootRecord, plan_retention,
};
use fss_projection_store::{
    CanonicalBatchSource, HistoryChainMode, MvccProjectionStore, PackStorePayloadResolver,
    ProjectionRecordPayload, ProjectionStore, ProjectionStoreConfig, SensorLivenessPayload,
    SensorLivenessStatus, WalSyncPolicy, replay_from_batches,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[path = "support/scale_evidence.rs"]
mod scale_evidence;
#[path = "support/scale_run.rs"]
mod scale_run;

const CUTS_PER_CATEGORY: usize = 10;
const PHASE_PACK_APPEND: &str = "pack_append_rotation";
const PHASE_ROOT_PUBLISH: &str = "post_pack_pre_root_publish";
const PHASE_LEDGER_EPOCH: &str = "ledger_epoch_checkpoint";
const PHASE_PACK_COMPACT: &str = "pack_compaction_unlink";
const PHASE_MVCC_WAL_SNAP: &str = "mvcc_wal_snapshot";

static SIGKILL_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempCrashDir {
    root: PathBuf,
}

impl TempCrashDir {
    fn new(label: &str) -> TestResult<Self> {
        let id = SIGKILL_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("fss-sigkill-{label}-{}-{id}", std::process::id()));
        fs::create_dir(&root)?;
        Ok(Self { root })
    }
}

impl Drop for TempCrashDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn log_output_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("FSS_SCALE_LOG_DIR")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("target/test-logs/scale-benchmark")
}

fn deterministic_payload(phase: &str, cut_id: usize, idx: u64, len: usize) -> Vec<u8> {
    let seed = format!("{phase}:{cut_id:03}:{idx:08}");
    let sb = seed.as_bytes();
    (0..len)
        .map(|i| sb[i % sb.len()].wrapping_add(((i as u64).wrapping_mul(31) ^ idx) as u8))
        .collect()
}

fn pack_cfg_for_sigkill(target_pack_bytes: u64) -> PackConfig {
    PackConfig {
        target_pack_bytes,
        durability: DurabilityMode::Fsync,
        max_open_packs: 12,
        quota: QuotaPolicy {
            auto_compact_every: 32,
            ..QuotaPolicy::default()
        },
        auto_save_index_on_seal: true,
        ..PackConfig::default()
    }
}

fn ledger_cfg_for_sigkill() -> EpochLedgerConfig {
    EpochLedgerConfig {
        max_epoch_bytes: 64 * 1024,
        max_batches_per_epoch: 6,
        checkpoint_stride: 3,
        max_objects: None,
    }
}

fn proj_cfg_for_sigkill() -> ProjectionStoreConfig {
    ProjectionStoreConfig {
        durability: DurabilityMode::Fsync,
        wal_sync: WalSyncPolicy::FlushOnly,
        snapshot_stride: 4,
        max_retained_snapshots: 8,
        history_mode: HistoryChainMode::V2MerkleEpoch,
    }
}

fn emit_line(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "\n{line}");
    let _ = out.flush();
}

// ---------------------------------------------------------------------------
// Child worker routines (terminated abruptly via real OS `SIGKILL`!)
// ---------------------------------------------------------------------------

fn child_pack_append_rotation(dir: &Path, cut_id: usize) -> TestResult {
    let store = PackStore::open(dir, pack_cfg_for_sigkill(8 * 1024))?;
    for iter in 0_u64..50_000 {
        let mut batch_bufs: Vec<(Vec<u8>, ContentDigest)> = Vec::with_capacity(4);
        for k in 0_u64..4 {
            let idx = iter * 4 + k;
            let bytes = deterministic_payload(PHASE_PACK_APPEND, cut_id, idx, 2_048);
            let digest = ContentDigest::sha256(&bytes);
            batch_bufs.push((bytes, digest));
        }
        let inputs: Vec<PackObjectInput<'_>> = batch_bufs
            .iter()
            .map(|(b, d)| PackObjectInput::with_digest(PACK_KIND_RAW_PAYLOAD, 0, b, *d))
            .collect();
        let _locs = store.append_batch(&inputs)?;
        for (k, (_, digest)) in batch_bufs.iter().enumerate() {
            let idx = iter * 4 + k as u64;
            emit_line(&format!("ACK_OBJ:{idx}:{}", digest.to_text()));
        }
        if iter == 1 {
            emit_line("READY");
        }
    }
    Ok(())
}

fn child_post_pack_pre_root_publish(dir: &Path, cut_id: usize) -> TestResult {
    let store = PackStore::open(dir, pack_cfg_for_sigkill(12 * 1024))?;
    for iter in 0_u64..50_000 {
        let payload = deterministic_payload(PHASE_ROOT_PUBLISH, cut_id, iter, 2_048);
        let digest = ContentDigest::sha256(&payload);
        let root_id = format!("sigkill-cut-{cut_id:02}:root:{iter:06}");
        let rec = VirtualRootRecord::new(
            root_id.clone(),
            digest,
            "media-gop-v1",
            1,
            payload.len() as u64,
            1,
            TimestampNs(1_700_000_000 + i128::from(iter)),
            None,
        )?;
        // Alternate publish_graph and explicit two-step append_batch -> pause -> publish_root
        // so SIGKILL strikes right in the post-pack-sync / pre-virtual-root-publish window!
        if iter.is_multiple_of(2) {
            let _ = store.publish_graph(
                &[PackObjectInput::with_digest(
                    PACK_KIND_MEDIA_CHUNK,
                    0,
                    &payload,
                    digest,
                )],
                rec,
            )?;
        } else {
            let _ = store.append_batch(&[PackObjectInput::with_digest(
                PACK_KIND_MEDIA_CHUNK,
                0,
                &payload,
                digest,
            )])?;
            thread::sleep(Duration::from_micros(300));
            let _ = store.publish_root(rec)?;
        }
        emit_line(&format!("ACK_ROOT:{iter}:{root_id}:{}", digest.to_text()));
        if iter == 7 {
            emit_line("READY");
        }
    }
    Ok(())
}

fn child_ledger_epoch_checkpoint(dir: &Path, cut_id: usize) -> TestResult {
    let mut ledger = MerkleEpochLedger::open(
        dir,
        "site:sigkill-ledger",
        ledger_cfg_for_sigkill(),
        IncompleteTailPolicy::Truncate,
    )?;
    let mut gens: BTreeMap<ObjectId, u64> = BTreeMap::new();
    for iter in 1_u64..=50_000 {
        let slot = iter % 16;
        let obj_id = ObjectId::parse(format!("obj:sk:{cut_id:02}:{slot:02}"))?;
        let prior = gens.get(&obj_id).copied();
        let next_gen = prior.map_or(1, |g| g + 1);
        gens.insert(obj_id.clone(), next_gen);
        let digest = ContentDigest::sha256(format!("sk-ledger-{cut_id}-{iter}").as_bytes());
        let interval = CaptureInterval::new(
            TimestampNs(i128::from(iter) * 1_000),
            TimestampNs(i128::from(iter) * 1_000 + 500),
        )?;
        let delta = EvidenceDelta {
            delta_id: format!("skd-{iter:06}"),
            family: "sensor_liveness".to_owned(),
            object_id: obj_id,
            prior_generation: prior,
            new_generation: next_gen,
            validity: interval,
            plane: Plane::Authority,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        };
        let batch = ledger.prepare_batch(
            BatchId::parse(format!("skb-{cut_id:02}-{iter:06}"))?,
            vec![delta],
            [digest],
        )?;
        let receipt = ledger.append_batch(batch)?;
        emit_line(&format!(
            "ACK_SEQ:{}:{}:{}",
            receipt.sequence,
            receipt.anchor.state_root.to_text(),
            receipt.history_root.to_text()
        ));
        if iter == 7 {
            emit_line("READY");
        }
    }
    Ok(())
}

fn child_pack_compaction_unlink(dir: &Path, cut_id: usize) -> TestResult {
    let store = PackStore::open(dir, pack_cfg_for_sigkill(8 * 1024))?;
    let ring_cfg = RetentionRingConfig::new(1_000, 12 * 1024, 12 * 1024, 75, 95)?;
    let mut candidates: Vec<RetentionCandidate> = Vec::new();
    let mut seq = 0_u64;

    // Start the cut timer only after real pack retirement, never on held rows alone.
    let mut ready = false;
    for round in 0_u64..10_000 {
        for k in 0_u64..12 {
            seq += 1;
            let is_held = k.is_multiple_of(4) && round < 4;
            let payload = deterministic_payload(PHASE_PACK_COMPACT, cut_id, seq, 2_048);
            let digest = ContentDigest::sha256(&payload);
            let import_id = format!("cmp-cut-{cut_id:02}:win:{seq:06}");
            let now_ns = TimestampNs(1_700_000_000_000 + i128::from(seq) * 10_000);
            let rec = VirtualRootRecord::new(
                import_id.clone(),
                digest,
                "gop-v1",
                1,
                payload.len() as u64,
                1,
                now_ns,
                None,
            )?;
            let _ = store.publish_graph(
                &[PackObjectInput::with_digest(
                    PACK_KIND_MEDIA_CHUNK,
                    0,
                    &payload,
                    digest,
                )],
                rec,
            )?;
            if is_held {
                emit_line(&format!("ACK_HELD:{seq}:{}", digest.to_text()));
            }
            candidates.push(RetentionCandidate {
                import_id,
                sensor_id: "sensor:cam-compact".to_owned(),
                capture_end_ns: now_ns,
                byte_size: payload.len() as u64,
                object_digests: vec![digest],
                is_derived_proxy: false,
                held_by: if is_held {
                    vec![format!("hold:cmp:{seq}")]
                } else {
                    Vec::new()
                },
                active_obligation_ids: Vec::new(),
                active_event_ids: Vec::new(),
            });
        }
        let _ = store.seal_active_pack()?;
        let eval_now = TimestampNs(1_700_000_000_000 + i128::from(seq + 100) * 10_000);
        if let RetentionPlanOutcome::Evict(batch) =
            plan_retention(&ring_cfg, &candidates, eval_now)?
        {
            let proof = store.commit_eviction_tombstones(&batch, Some(round + 1))?;
            let evicted_ids: BTreeSet<String> = batch
                .tombstones
                .iter()
                .map(|t| t.import_id.clone())
                .collect();
            candidates.retain(|c| !evicted_ids.contains(&c.import_id));
            let report = store.compact_sealed_packs(
                &proof,
                CompactionPolicy {
                    min_live_ratio_ppm: 800_000,
                    reader_drain_timeout_ms: 2_000,
                    max_packs_per_pass: None,
                },
            )?;
            if report.packs_unlinked_empty > 0 || report.packs_rewritten > 0 {
                emit_line(&format!(
                    "ACK_COMPACT:{}:{}:{}:{}",
                    round + 1,
                    report.packs_scanned,
                    report.packs_unlinked_empty,
                    report.packs_rewritten
                ));
                if !ready {
                    emit_line("READY");
                    ready = true;
                }
            }
        }
    }
    Ok(())
}

fn child_mvcc_wal_snapshot(dir: &Path, cut_id: usize) -> TestResult {
    let ledger_dir = dir.join("ledger");
    let packs_dir = dir.join("packs");
    let proj_dir = dir.join("projections/mvcc");

    let mut ledger = MerkleEpochLedger::open(
        &ledger_dir,
        "site:sigkill-mvcc",
        ledger_cfg_for_sigkill(),
        IncompleteTailPolicy::Truncate,
    )?;
    let packs = PackStore::open(&packs_dir, pack_cfg_for_sigkill(16 * 1024))?;
    let proj = MvccProjectionStore::open_empty(
        &proj_dir,
        ledger.genesis_anchor(),
        proj_cfg_for_sigkill(),
    )?;
    let mut gens: BTreeMap<ObjectId, u64> = BTreeMap::new();
    for iter in 1_u64..=50_000 {
        let cam = iter % 10;
        let sensor = SensorId::parse(format!("sensor:cam-{cam:03}"))?;
        let obj_id = ObjectId::parse(format!("obj:mvcc:live:{cam:03}"))?;
        let prior = gens.get(&obj_id).copied();
        let next_gen = prior.map_or(1, |g| g + 1);
        gens.insert(obj_id.clone(), next_gen);
        let interval = CaptureInterval::new(
            TimestampNs(i128::from(iter) * 1_000),
            TimestampNs(i128::from(iter) * 1_000 + 400),
        )?;
        let payload = ProjectionRecordPayload::SensorLiveness(SensorLivenessPayload {
            sensor_id: sensor,
            state: if iter.is_multiple_of(7) {
                SensorLivenessStatus::Degraded
            } else {
                SensorLivenessStatus::Online
            },
            last_seen_ns: interval.earliest,
            observed_at_ns: interval.latest,
        });
        let raw = payload.encode_bytes()?;
        let digest = ContentDigest::sha256(&raw);
        let _ = packs.append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_METADATA,
            0,
            &raw,
            digest,
        )])?;
        let delta = EvidenceDelta {
            delta_id: format!("mvcc-d-{cut_id:02}-{iter:06}"),
            family: "sensor_liveness".to_owned(),
            object_id: obj_id,
            prior_generation: prior,
            new_generation: next_gen,
            validity: interval,
            plane: Plane::Authority,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        };
        let batch = ledger.prepare_batch(
            BatchId::parse(format!("mvcc-b-{cut_id:02}-{iter:06}"))?,
            vec![delta],
            [digest],
        )?;
        let receipt = ledger.append_batch(batch.clone())?;
        let resolver = PackStorePayloadResolver::new(&packs);
        let anchor = proj.apply_delta_batch(&batch, &resolver)?;
        assert_eq!(anchor.commit_sequence, receipt.sequence);
        emit_line(&format!(
            "ACK_TRIPLE:{}:{}:{}",
            receipt.sequence,
            receipt.anchor.state_root.to_text(),
            receipt.history_root.to_text()
        ));
        if iter == 4 {
            let _ = packs.seal_active_pack()?;
            emit_line("READY");
        }
    }
    Ok(())
}

/// Child entrypoint executed ONLY when `FSS_SIGKILL_CHILD=1` is set by the parent harness.
#[test]
fn sigkill_child_worker_entrypoint() -> TestResult {
    if std::env::var("FSS_SIGKILL_CHILD").as_deref() != Ok("1") {
        return Ok(());
    }
    let phase = std::env::var("FSS_SIGKILL_PHASE")?;
    let dir = PathBuf::from(std::env::var("FSS_SIGKILL_DIR")?);
    let cut_id = std::env::var("FSS_SIGKILL_CUT_ID")?.parse::<usize>()?;
    match phase.as_str() {
        PHASE_PACK_APPEND => child_pack_append_rotation(&dir, cut_id),
        PHASE_ROOT_PUBLISH => child_post_pack_pre_root_publish(&dir, cut_id),
        PHASE_LEDGER_EPOCH => child_ledger_epoch_checkpoint(&dir, cut_id),
        PHASE_PACK_COMPACT => child_pack_compaction_unlink(&dir, cut_id),
        PHASE_MVCC_WAL_SNAP => child_mvcc_wal_snapshot(&dir, cut_id),
        other => Err(format!("unknown FSS_SIGKILL_PHASE: {other}").into()),
    }
}

// ---------------------------------------------------------------------------
// Parent orchestrator & strict cold-disk post-SIGKILL verifiers
// ---------------------------------------------------------------------------

fn verify_full_scrubber_clean(store: &PackStore) -> TestResult<u64> {
    if store.sealed_pack_ids()?.is_empty() {
        return Err("no sealed packs eligible for scrub".into());
    }
    let mut scrubber = BackgroundScrubber::new();
    let mut total_verified_objects = 0_u64;
    let mut passes = 0_u64;
    loop {
        passes += 1;
        let report = scrubber.scrub_pass(
            store,
            ScrubBudget {
                max_bytes: 16 * 1024 * 1024,
                max_packs: 16,
                max_objects: 16_384,
            },
            TimestampNs(1_700_100_000_000 + i128::from(passes)),
        )?;
        assert!(
            report.findings.is_empty()
                && report.corrupt_digests.is_empty()
                && report.missing_packs.is_empty(),
            "scrubber reported corruption after SIGKILL: {:?}",
            report.findings
        );
        total_verified_objects += report.verified_objects;
        if report.cycle_completed {
            assert_eq!(report.verdict, PackScrubVerdict::Clean);
            assert!(total_verified_objects > 0, "no objects verified by scrub");
            return Ok(total_verified_objects);
        }
        assert!(passes < 256, "scrubber did not complete cycle");
    }
}

// A cut directory contains only worker-generated names. Capture every
// staging namespace, including files that recovery may subsequently move.
// Never follow a link, emit an absolute path or interpret a failed scan as zero.
#[derive(Debug, Eq, PartialEq, Clone, Copy)]
struct Stage {
    bytes: u64,
    digest: ContentDigest,
}

#[derive(Default)]
struct Inventory {
    directories: BTreeSet<String>,
    files: usize,
    stages: BTreeMap<String, Stage>,
}

impl Inventory {
    fn scan(root: &Path) -> TestResult<Self> {
        use fss_core::{DigestAlgorithm, Sha256Hasher};
        use std::io::Read;
        if !fs::symlink_metadata(root)?.is_dir() {
            return Err("cut root is not a directory".into());
        }
        let mut snapshot = Self::default();
        let mut dirs = vec![String::new()];
        let mut budget = 512_u64 * 1024 * 1024;
        let mut buf = [0; 8192];
        while let Some(prefix) = dirs.pop() {
            for item in fs::read_dir(root.join(&prefix))? {
                let item = item?;
                let raw = item.file_name();
                let name = raw.to_str().ok_or("non-text worker entry")?;
                let relative = if prefix.is_empty() {
                    name.to_owned()
                } else {
                    format!("{prefix}/{name}")
                };
                if relative.len() > 512
                    || !name
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || b"._-".contains(&ch))
                    || snapshot.directories.len() + snapshot.files >= 65_536
                {
                    return Err("invalid or oversized cut inventory".into());
                }
                let kind = item.file_type()?;
                if kind.is_dir() {
                    snapshot.directories.insert(relative.clone());
                    dirs.push(relative);
                    continue;
                }
                if !kind.is_file() {
                    return Err("nonregular entry in cut inventory".into());
                }
                snapshot.files += 1;
                if !name.ends_with(".tmp") && !name.contains(".tmp.interrupted") {
                    continue;
                }
                if snapshot.stages.len() >= 256 {
                    return Err("too many staged files in one cut".into());
                }
                let mut file = fs::File::open(item.path())?;
                let meta = file.metadata()?;
                #[cfg(unix)]
                if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 {
                    return Err("aliased staging file".into());
                }
                let bytes = meta.len();
                budget = budget.checked_sub(bytes).ok_or("staging byte budget")?;
                let mut source = (&mut file).take(bytes + 1);
                let mut hash = Sha256Hasher::new();
                loop {
                    let n = source.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hash.update(&buf[..n]);
                }
                if hash.total_bytes() != bytes {
                    return Err("staging length changed during observation".into());
                }
                let digest = ContentDigest::new(DigestAlgorithm::Sha256, hash.finalize()?);
                snapshot.stages.insert(relative, Stage { bytes, digest });
            }
        }
        if snapshot.files == 0 {
            return Err("empty cut inventory".into());
        }
        Ok(snapshot)
    }

    fn observe(
        attempt: &mut scale_evidence::Attempt<'_>,
        root: &Path,
        point: &str,
    ) -> TestResult<Self> {
        let state = match Self::scan(root) {
            Ok(state) => state,
            Err(err) => {
                attempt.log("unmeasured", &format!("\"point\":\"{point}\""))?;
                return Err(err);
            }
        };
        let dirs = state
            .directories
            .iter()
            .map(|dir| format!("\"{dir}\""))
            .collect::<Vec<_>>()
            .join(",");
        let stages = state
            .stages
            .iter()
            .map(|(path, file)| {
                format!(
                    "{{\"path\":\"{path}\",\"bytes\":{},\"digest\":\"{}\"}}",
                    file.bytes, file.digest
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        attempt.log(
            point,
            &format!(
                "\"directories\":[{dirs}],\"files\":{},\"stages\":[{stages}]",
                state.files
            ),
        )?;
        Ok(state)
    }

    fn orphans(&self) -> usize {
        self.stages.keys().filter(|p| p.ends_with(".tmp")).count()
    }

    fn verify_recovery(&self, recovered: &Self) -> TestResult {
        // A fresh campaign has no pre-existing quarantine collisions.
        // Pack stages are disposable after the pack owner's recovery.
        let mut expected = BTreeMap::new();
        for (path, id) in &self.stages {
            let retained = if let Some((base, name)) = path.split_once("epochs/.") {
                format!("{base}quarantine/.{name}.interrupted")
            } else if let Some((base, name)) = path.split_once("checkpoints/.") {
                format!("{base}checkpoints/quarantine/.{name}.interrupted")
            } else if path == "projections/mvcc/.mvcc.snap.tmp" {
                "projections/mvcc/quarantine/.mvcc.snap.tmp.interrupted-0001".to_owned()
            } else if path.contains("objects/") && path.ends_with(".tmp") {
                continue;
            } else {
                return Err("unexpected stage before reopening a fresh cut".into());
            };
            expected.insert(retained, *id);
        }
        if recovered.stages != expected {
            return Err("unrecovered stage or changed quarantine bytes".into());
        }
        Ok(())
    }
}

struct StorageCut<'a> {
    attempt: scale_evidence::Attempt<'a>,
    root: PathBuf,
    before: Inventory,
}

impl StorageCut<'_> {
    fn check(&mut self, point: &str) -> TestResult<usize> {
        let after = Inventory::observe(&mut self.attempt, &self.root, point)?;
        if !self.before.directories.is_subset(&after.directories) {
            return Err("part of cut inventory disappeared".into());
        }
        self.before.verify_recovery(&after)?;
        Ok(after.orphans())
    }

    fn finish(mut self, row: &str) -> TestResult {
        self.check("after_verification")?;
        self.attempt.finish(row)
    }
}

#[test]
fn whole_cut_counts_the_epoch_checkpoint_index_and_mvcc_stages() -> TestResult {
    let dir = TempCrashDir::new("missed-stages")?;
    for path in [
        "ledger/epochs/.0000000000000002.fssj.tmp",
        "ledger/checkpoints/.seq-00000000000000000007.fssc.tmp",
        "projections/mvcc/.mvcc.snap.tmp",
        "packs/objects/index/pack-index.fssi.tmp",
        "packs/objects/index/pack-boundary.fssb.tmp",
        "packs/objects/roots/catalog.snap.tmp",
        "packs/objects/packs/pack-00000001-000000000002.pack.compact.tmp",
    ] {
        let stage = dir.root.join(path);
        fs::create_dir_all(stage.parent().ok_or("stage without parent")?)?;
        fs::write(stage, path.as_bytes())?;
    }
    fs::write(dir.root.join("LOCK"), b"")?;
    let before = Inventory::scan(&dir.root)?;
    assert_eq!(before.orphans(), 7);
    assert_eq!(before.files, 8);
    assert!(before.verify_recovery(&before).is_err());
    assert!(Inventory::scan(&dir.root.join("absent")).is_err());
    let after = TempCrashDir::new("observed-stages")?;
    for (path, retained) in [
        (
            "ledger/epochs/.0000000000000002.fssj.tmp",
            "ledger/quarantine/.0000000000000002.fssj.tmp.interrupted",
        ),
        (
            "ledger/checkpoints/.seq-00000000000000000007.fssc.tmp",
            "ledger/checkpoints/quarantine/.seq-00000000000000000007.fssc.tmp.interrupted",
        ),
        (
            "projections/mvcc/.mvcc.snap.tmp",
            "projections/mvcc/quarantine/.mvcc.snap.tmp.interrupted-0001",
        ),
    ] {
        let destination = after.root.join(retained);
        fs::create_dir_all(destination.parent().ok_or("bad quarantine")?)?;
        fs::write(destination, path.as_bytes())?;
    }
    let preserved = Inventory::scan(&after.root)?;
    assert_eq!(preserved.orphans(), 0);
    before.verify_recovery(&preserved)?;
    let file = after
        .root
        .join("projections/mvcc/quarantine/.mvcc.snap.tmp.interrupted-0001");
    fs::write(&file, "projections/mvcc/.mvcc.snap.tmX")?;
    assert!(
        before
            .verify_recovery(&Inventory::scan(&after.root)?)
            .is_err()
    );
    #[cfg(unix)]
    {
        fs::hard_link(&file, after.root.join("alias"))?;
        assert!(Inventory::scan(&after.root).is_err());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn an_unmeasured_inventory_records_its_failure_and_never_contributes_a_result() -> TestResult {
    let evidence = TempCrashDir::new("inventory-failure-proof")?;
    let data = TempCrashDir::new("inventory-failure-data")?;
    let mut producer = scale_run::Producer::new(log_output_dir())?;
    producer.directory.clone_from(&evidence.root);
    let mut campaign = scale_evidence::Campaign::new(producer, "alias")?;
    let mut attempt = campaign.begin(21, PHASE_LEDGER_EPOCH, 1, ContentDigest::sha256(b"alias"))?;
    std::os::unix::fs::symlink(&data.root, data.root.join("link"))?;
    assert!(Inventory::observe(&mut attempt, &data.root, "before_open").is_err());
    drop(attempt);
    drop(campaign);
    let observed = fs::read_to_string(evidence.root.join("alias_attempts.jsonl"))?;
    assert!(observed.contains("\"event\":\"unmeasured\""));
    assert!(observed.contains("\"point\":\"before_open\""));
    assert!(observed.contains("\"event\":\"failed\""));
    assert_eq!(fs::metadata(evidence.root.join("alias.jsonl"))?.len(), 0);
    Ok(())
}

struct CutRecord {
    cut_index: usize,
    category: &'static str,
    delay_us: u64,
    killed_by_sigkill: bool,
    pre_kill_acks: usize,
    recovered_commits_or_objects: Option<u64>,
    truncated_tail_bytes: Option<u64>,
    elapsed_ms: u64,
    status: &'static str,
    failure_disposition: Option<String>,
    data_loss_count: u64,
    partial_roots_count: u64,
    orphan_files_after_recovery: usize,
    scrubber_clean: Option<bool>,
    scrubbed_objects: Option<u64>,
    completed_compactions: Option<u64>,
    projection_equivalent: Option<bool>,
}

fn json_opt_u64(v: Option<u64>) -> String {
    v.map_or_else(|| "null".to_owned(), |x| x.to_string())
}

fn json_opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    }
}

fn json_opt_str(v: Option<&str>) -> String {
    match v {
        None => "null".to_owned(),
        Some(s) => {
            let escaped = s
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r");
            format!("\"{escaped}\"")
        }
    }
}

impl CutRecord {
    fn to_jsonl(&self) -> String {
        format!(
            concat!(
                "{{\"schema\":\"fss.sigkill_campaign.v2\",\"record_type\":\"cut\",",
                "\"cut_index\":{},\"category\":\"{}\",\"delay_us\":{},",
                "\"killed_by_sigkill\":{},\"pre_kill_acks\":{},",
                "\"status\":\"{}\",\"failure_disposition\":{},",
                "\"elapsed_ms\":{},\"recovered_count\":{},",
                "\"truncated_tail_bytes\":{},\"data_loss_count\":{},",
                "\"partial_roots_count\":{},\"orphan_files_after_recovery\":{},",
                "\"scrubbed_objects\":{},\"completed_compactions\":{},",
                "\"scrubber_clean\":{},\"projection_equivalent\":{}}}"
            ),
            self.cut_index,
            self.category,
            self.delay_us,
            self.killed_by_sigkill,
            self.pre_kill_acks,
            self.status,
            json_opt_str(self.failure_disposition.as_deref()),
            self.elapsed_ms,
            json_opt_u64(self.recovered_commits_or_objects),
            json_opt_u64(self.truncated_tail_bytes),
            self.data_loss_count,
            self.partial_roots_count,
            self.orphan_files_after_recovery,
            json_opt_u64(self.scrubbed_objects),
            json_opt_u64(self.completed_compactions),
            json_opt_bool(self.scrubber_clean),
            json_opt_bool(self.projection_equivalent),
        )
    }
}

fn interrupt<'a>(
    campaign: &'a mut scale_evidence::Campaign,
    phase: &'static str,
    dir: &Path,
    index: usize,
    c: usize,
    delay_us: u64,
) -> TestResult<(StorageCut<'a>, scale_evidence::Interruption)> {
    let recipe = format!("fss.storage_cut_input.v1:{phase}:{c}:{delay_us}");
    let mut attempt = campaign.begin(
        index,
        phase,
        delay_us,
        ContentDigest::sha256(recipe.as_bytes()),
    )?;
    let mut worker = Command::new(std::env::current_exe()?);
    worker
        .args(["--exact", "sigkill_child_worker_entrypoint", "--nocapture"])
        .env("FSS_SIGKILL_CHILD", "1")
        .env("FSS_SIGKILL_PHASE", phase)
        .env("FSS_SIGKILL_DIR", dir)
        .env("FSS_SIGKILL_CUT_ID", c.to_string());
    let outcome = attempt.run(
        &mut worker,
        "READY",
        Duration::from_secs(30),
        Duration::from_micros(delay_us),
    )?;
    let before = Inventory::observe(&mut attempt, dir, "before_open")?;
    Ok((
        StorageCut {
            attempt,
            root: dir.to_owned(),
            before,
        },
        outcome,
    ))
}

/// An unacknowledged commit may also have survived. Compare every
/// acknowledged pair at its actual sequence, including nonterminal pairs.
fn verify_acknowledged_prefix(
    dir: &Path,
    site: &str,
    token: &str,
    acks: &[String],
    opened: &MerkleEpochLedger,
) -> TestResult {
    let observed = fss_ledger::inspect_epochs_readonly(dir, site)?;
    assert!(!observed.incomplete_tail);
    assert!(observed.positions.len() >= acks.len());
    assert_eq!(observed.positions.len() as u64, opened.commit_sequence());
    assert_eq!(observed.head_anchor.state_root, opened.state_root());
    assert_eq!(observed.history_root, opened.history_root());
    for (i, ack) in acks.iter().enumerate() {
        let position = &observed.positions[i];
        let anchor = observed
            .batches
            .get(i + 1)
            .map_or(&observed.head_anchor, |batch| &batch.basis_anchor);
        assert_eq!(position.commit_sequence, i as u64 + 1);
        assert_eq!(
            ack,
            &format!(
                "{token}:{}:{}:{}",
                position.commit_sequence, anchor.state_root, position.record_root
            )
        );
    }
    Ok(())
}

#[test]
fn interrupted_ledger_retains_preopen_progress_when_the_writer_is_busy() -> TestResult {
    let evidence = TempCrashDir::new("writer-refusal-proof")?;
    let data = TempCrashDir::new("writer-refusal-data")?;
    let mut producer = scale_run::Producer::new(log_output_dir())?;
    producer.directory.clone_from(&evidence.root);
    let mut campaign = scale_evidence::Campaign::new(producer, "locked")?;
    let (cut, outcome) = interrupt(&mut campaign, PHASE_LEDGER_EPOCH, &data.root, 21, 0, 12_000)?;
    let evidence_file = evidence.root.join("locked_attempts.jsonl");
    let observed = fs::read_to_string(&evidence_file)?;
    assert_eq!(observed.lines().count(), 3);
    assert!(observed.contains("\"event\":\"before_open\""));
    assert!(observed.contains("\"epochs\""));
    assert!(observed.contains("\"signal\":9"));
    assert!(observed.contains(outcome.ack_lines.last().ok_or("missing ACK")?));
    let open = || {
        MerkleEpochLedger::open(
            &data.root,
            "site:sigkill-ledger",
            ledger_cfg_for_sigkill(),
            IncompleteTailPolicy::Truncate,
        )
    };
    let competing = fs::File::open(data.root.join("LOCK"))?;
    competing.try_lock()?;
    assert!(matches!(
        open(),
        Err(fss_ledger::EpochLedgerError::WriterLocked)
    ));
    drop(cut);
    drop(campaign);
    let failed = fs::read_to_string(&evidence_file)?;
    assert!(failed.starts_with(&observed));
    assert!(failed.contains("\"failure_disposition\":\"reopen\""));
    assert!(!failed.contains("\"prefix\":"));
    assert_eq!(fs::metadata(evidence.root.join("locked.jsonl"))?.len(), 0);
    drop(competing);
    let reopened = open()?;
    assert!(reopened.commit_sequence() >= outcome.ack_lines.len() as u64);
    verify_acknowledged_prefix(
        &data.root,
        "site:sigkill-ledger",
        "ACK_SEQ",
        &outcome.ack_lines,
        &reopened,
    )?;
    assert_eq!(fs::read_to_string(evidence_file)?, failed);
    Ok(())
}

#[test]
fn sigkill_crash_cut_recovery_campaign_50_cuts() -> TestResult {
    let producer = scale_run::Producer::new(log_output_dir())?;
    let log_path = producer.directory.join("sigkill_campaign.jsonl");
    let mut campaign = scale_evidence::Campaign::new(producer, "sigkill_campaign")?;

    let mut rng = XorShift64::new(0x516B_1111_CAFE_BEEF);
    let mut records: Vec<CutRecord> = Vec::with_capacity(CUTS_PER_CATEGORY * 5);
    let mut cut_index = 0_usize;

    // -----------------------------------------------------------------------
    // Category 1: Mid-pack payload write & rotation (`PackStore::append_batch`) — 10 cuts
    // -----------------------------------------------------------------------
    for c in 0..CUTS_PER_CATEGORY {
        cut_index += 1;
        let cut_started = Instant::now();
        let dir = TempCrashDir::new(&format!("cat1-{c:02}"))?;
        let delay_us = if c < 2 {
            4_000 + (rng.next_u64() % 12_000)
        } else {
            25_000 + (rng.next_u64() % 55_000)
        };
        let (mut cut, outcome) = interrupt(
            &mut campaign,
            PHASE_PACK_APPEND,
            &dir.root,
            cut_index,
            c,
            delay_us,
        )?;

        let mut acked: Vec<(u64, ContentDigest)> = Vec::new();
        for line in &outcome.ack_lines {
            let parts: Vec<&str> = line.splitn(3, ':').collect();
            if parts.len() == 3 && parts[0] == "ACK_OBJ" {
                let idx = parts[1].parse::<u64>()?;
                let digest = ContentDigest::parse(parts[2])?;
                acked.push((idx, digest));
            }
        }

        let reopened = PackStore::open(&dir.root, pack_cfg_for_sigkill(8 * 1024))?;
        let orphans = cut.check("after_open")?;
        // Capture recovered prefix & object count BEFORE any post-recovery append!
        let recovered_before_write = reopened.telemetry_snapshot()?.indexed_objects as u64;
        cut.attempt.recovered(recovered_before_write)?;
        assert_eq!(acked.len(), outcome.ack_lines.len());
        assert!(recovered_before_write >= acked.len() as u64);
        let truncated_tail = reopened.recovery_report().packs.truncated_tail_bytes;

        for (i, &(idx, digest)) in acked.iter().enumerate() {
            assert_eq!(idx, i as u64);
            let expected = deterministic_payload(PHASE_PACK_APPEND, c, idx, 2_048);
            assert_eq!(digest, ContentDigest::sha256(&expected));
            let got = reopened.read_verified(&digest)?;
            assert_eq!(
                got, expected,
                "acknowledged pack object {idx} lost or corrupted"
            );
        }
        let scrubbed = verify_full_scrubber_clean(&reopened)?;
        // Confirm post-recovery append works cleanly.
        let post = deterministic_payload("post-recovery", c, 999_999, 512);
        let post_digest = ContentDigest::sha256(&post);
        let _ = reopened.append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_RAW_PAYLOAD,
            0,
            &post,
            post_digest,
        )])?;
        assert_eq!(reopened.read_verified(&post_digest)?, post);

        let rec = CutRecord {
            cut_index,
            category: PHASE_PACK_APPEND,
            delay_us,
            killed_by_sigkill: outcome.signal == Some(9),
            pre_kill_acks: acked.len(),
            recovered_commits_or_objects: Some(recovered_before_write),
            truncated_tail_bytes: Some(truncated_tail),
            elapsed_ms: u64::try_from(cut_started.elapsed().as_millis()).unwrap_or(u64::MAX),
            status: "pass",
            failure_disposition: None,
            data_loss_count: 0,
            partial_roots_count: 0,
            orphan_files_after_recovery: orphans,
            scrubber_clean: Some(true),
            scrubbed_objects: Some(scrubbed),
            completed_compactions: None,
            projection_equivalent: None,
        };
        cut.finish(&rec.to_jsonl())?;
        records.push(rec);
    }

    // -----------------------------------------------------------------------
    // Category 2: Post-pack-sync / pre-virtual-root-publish — 10 cuts
    // -----------------------------------------------------------------------
    for c in 0..CUTS_PER_CATEGORY {
        cut_index += 1;
        let cut_started = Instant::now();
        let dir = TempCrashDir::new(&format!("cat2-{c:02}"))?;
        let delay_us = if c < 2 {
            4_000 + (rng.next_u64() % 12_000)
        } else {
            25_000 + (rng.next_u64() % 55_000)
        };
        let (mut cut, outcome) = interrupt(
            &mut campaign,
            PHASE_ROOT_PUBLISH,
            &dir.root,
            cut_index,
            c,
            delay_us,
        )?;

        let mut ack_roots = Vec::new();
        for line in &outcome.ack_lines {
            // Format: ACK_ROOT:<iter>:<root_id>:sha256:<hex>
            if let Some(rest) = line.strip_prefix("ACK_ROOT:") {
                let mut parts = rest.splitn(2, ':');
                let iter_str = parts.next().ok_or("missing iter")?;
                let remainder = parts.next().ok_or("missing remainder")?;
                let sha_pos = remainder
                    .rfind(":sha256:")
                    .ok_or("missing sha256 separator")?;
                let root_id = &remainder[..sha_pos];
                let digest = ContentDigest::parse(&remainder[sha_pos + 1..])?;
                let iter = iter_str.parse::<u64>()?;
                ack_roots.push((iter, root_id.to_owned(), digest));
            }
        }

        let reopened = PackStore::open(&dir.root, pack_cfg_for_sigkill(12 * 1024))?;
        let orphans = cut.check("after_open")?;
        let truncated_tail = reopened.recovery_report().packs.truncated_tail_bytes;
        // Every pre-kill acknowledged root MUST be Live and backed by verified bytes.
        assert_eq!(ack_roots.len(), outcome.ack_lines.len());
        for (i, (iter, root_id, digest)) in ack_roots.iter().enumerate() {
            assert_eq!(*iter, i as u64);
            assert_eq!(root_id, &format!("sigkill-cut-{c:02}:root:{i:06}"));
            let entry = reopened
                .get_root(root_id)?
                .ok_or_else(|| format!("acknowledged root {root_id} lost after SIGKILL"))?;
            assert_eq!(entry.status, RootStatus::Live);
            assert_eq!(entry.record.root_digest, *digest);
            let expected = deterministic_payload(PHASE_ROOT_PUBLISH, c, *iter, 2_048);
            assert_eq!(ContentDigest::sha256(&expected), *digest);
            assert_eq!(reopened.read_verified(digest)?, expected);
        }
        // ZERO visible partial/unbacked roots across the ENTIRE catalog!
        let mut cursor: Option<String> = None;
        let mut total_visible_roots = 0_u64;
        loop {
            let page = reopened.list_roots(cursor.as_deref(), 256)?;
            for entry in &page.entries {
                total_visible_roots += 1;
                let _verified = reopened.read_verified(&entry.record.root_digest)?;
            }
            if !page.has_more {
                break;
            }
            cursor = page.next_cursor;
        }
        cut.attempt.recovered(total_visible_roots)?;
        assert!(total_visible_roots >= ack_roots.len() as u64);
        let scrubbed = verify_full_scrubber_clean(&reopened)?;

        let rec = CutRecord {
            cut_index,
            category: PHASE_ROOT_PUBLISH,
            delay_us,
            killed_by_sigkill: outcome.signal == Some(9),
            pre_kill_acks: ack_roots.len(),
            recovered_commits_or_objects: Some(total_visible_roots),
            truncated_tail_bytes: Some(truncated_tail),
            elapsed_ms: u64::try_from(cut_started.elapsed().as_millis()).unwrap_or(u64::MAX),
            status: "pass",
            failure_disposition: None,
            data_loss_count: 0,
            partial_roots_count: 0,
            orphan_files_after_recovery: orphans,
            scrubber_clean: Some(true),
            scrubbed_objects: Some(scrubbed),
            completed_compactions: None,
            projection_equivalent: None,
        };
        cut.finish(&rec.to_jsonl())?;
        records.push(rec);
    }

    // -----------------------------------------------------------------------
    // Category 3: Mid-ledger epoch rollover & FSSC checkpoint write — 10 cuts
    // -----------------------------------------------------------------------
    for c in 0..CUTS_PER_CATEGORY {
        cut_index += 1;
        let cut_started = Instant::now();
        let dir = TempCrashDir::new(&format!("cat3-{c:02}"))?;
        let delay_us = 10_000 + (rng.next_u64() % 35_000);
        let (mut cut, outcome) = interrupt(
            &mut campaign,
            PHASE_LEDGER_EPOCH,
            &dir.root,
            cut_index,
            c,
            delay_us,
        )?;

        let mut reopened = MerkleEpochLedger::open(
            &dir.root,
            "site:sigkill-ledger",
            ledger_cfg_for_sigkill(),
            IncompleteTailPolicy::Truncate,
        )?;
        let orphans = cut.check("after_open")?;
        cut.attempt.recovered(reopened.commit_sequence())?;
        verify_acknowledged_prefix(
            &dir.root,
            "site:sigkill-ledger",
            "ACK_SEQ",
            &outcome.ack_lines,
            &reopened,
        )?;
        let report = reopened.verify_full_chain()?;
        assert_eq!(report.batches_verified, reopened.commit_sequence());

        // Verify post-recovery append + full chain check still passes cleanly.
        let post_seq = reopened.commit_sequence() + 1;
        let post_obj = ObjectId::parse(format!("obj:post-sk:{c:02}"))?;
        let post_digest = ContentDigest::sha256(format!("post-sk-{c}").as_bytes());
        let post_batch = reopened.prepare_batch(
            BatchId::parse(format!("post-sk-b-{c:02}-{post_seq}"))?,
            vec![EvidenceDelta {
                delta_id: format!("post-sk-d-{post_seq}"),
                family: "sensor_liveness".to_owned(),
                object_id: post_obj,
                prior_generation: None,
                new_generation: 1,
                validity: CaptureInterval::new(TimestampNs(10_000_000), TimestampNs(10_001_000))?,
                plane: Plane::Authority,
                payload_digest: post_digest,
                witness_digest: None,
                operation_id: None,
            }],
            [post_digest],
        )?;
        let _ = reopened.append_batch(post_batch)?;
        let post_report = reopened.verify_full_chain()?;
        assert_eq!(post_report.batches_verified, post_seq);

        let rec = CutRecord {
            cut_index,
            category: PHASE_LEDGER_EPOCH,
            delay_us,
            killed_by_sigkill: outcome.signal == Some(9),
            pre_kill_acks: outcome.ack_lines.len(),
            recovered_commits_or_objects: Some(report.batches_verified),
            truncated_tail_bytes: None,
            elapsed_ms: u64::try_from(cut_started.elapsed().as_millis()).unwrap_or(u64::MAX),
            status: "pass",
            failure_disposition: None,
            data_loss_count: 0,
            partial_roots_count: 0,
            orphan_files_after_recovery: orphans,
            scrubber_clean: None,
            scrubbed_objects: None,
            completed_compactions: None,
            projection_equivalent: None,
        };
        cut.finish(&rec.to_jsonl())?;
        records.push(rec);
    }

    // -----------------------------------------------------------------------
    // Category 4: Mid-pack compaction copy & post-index-swap/pre-unlink — 10 cuts
    // -----------------------------------------------------------------------
    for c in 0..CUTS_PER_CATEGORY {
        cut_index += 1;
        let cut_started = Instant::now();
        let dir = TempCrashDir::new(&format!("cat4-{c:02}"))?;
        let delay_us = 2_000 + (rng.next_u64() % 22_000);
        let (mut cut, outcome) = interrupt(
            &mut campaign,
            PHASE_PACK_COMPACT,
            &dir.root,
            cut_index,
            c,
            delay_us,
        )?;

        let mut held_items: Vec<(u64, ContentDigest)> = Vec::new();
        let mut compactions = 0;
        let mut last_round = 0;
        for line in &outcome.ack_lines {
            if let Some(rest) = line.strip_prefix("ACK_HELD:") {
                let first_colon = rest.find(':').ok_or("missing held colon")?;
                let seq = rest[..first_colon].parse::<u64>()?;
                let digest = ContentDigest::parse(&rest[first_colon + 1..])?;
                held_items.push((seq, digest));
            } else if let Some(rest) = line.strip_prefix("ACK_COMPACT:") {
                let parts = rest
                    .split(':')
                    .map(str::parse::<u64>)
                    .collect::<Result<Vec<_>, _>>()?;
                let [round, scanned, unlinked, rewritten] = parts[..] else {
                    return Err("invalid compaction receipt".into());
                };
                assert!(round > last_round);
                assert!((1..=scanned).contains(&(unlinked + rewritten)));
                compactions += 1;
                last_round = round;
            } else {
                return Err("unrecognized compaction progress".into());
            }
        }
        assert!(compactions > 0);
        assert!(
            !held_items.is_empty(),
            "expected held items prior to compaction SIGKILL"
        );

        let reopened = PackStore::open(&dir.root, pack_cfg_for_sigkill(8 * 1024))?;
        let orphans = cut.check("after_open")?;
        let recovered = reopened.telemetry_snapshot()?.indexed_objects as u64;
        cut.attempt.recovered(recovered)?;
        assert!(recovered >= held_items.len() as u64);
        let truncated_tail = reopened.recovery_report().packs.truncated_tail_bytes;

        // Reclaim any superseded old packs left by post-index-swap/pre-unlink SIGKILL.
        let _reclaim = reopened.reclaim_superseded_packs(CompactionPolicy::default())?;

        // 100% of acknowledged held objects MUST verify bit-for-bit!
        for (i, &(seq, digest)) in held_items.iter().enumerate() {
            assert_eq!(seq, 4 * i as u64 + 1);
            let expected = deterministic_payload(PHASE_PACK_COMPACT, c, seq, 2_048);
            assert_eq!(digest, ContentDigest::sha256(&expected));
            let got = reopened.read_verified(&digest)?;
            assert_eq!(
                got, expected,
                "held object {seq} lost or corrupted during compaction SIGKILL"
            );
        }
        let scrubbed = verify_full_scrubber_clean(&reopened)?;

        let rec = CutRecord {
            cut_index,
            category: PHASE_PACK_COMPACT,
            delay_us,
            killed_by_sigkill: outcome.signal == Some(9),
            pre_kill_acks: held_items.len(),
            recovered_commits_or_objects: Some(recovered),
            truncated_tail_bytes: Some(truncated_tail),
            elapsed_ms: u64::try_from(cut_started.elapsed().as_millis()).unwrap_or(u64::MAX),
            status: "pass",
            failure_disposition: None,
            data_loss_count: 0,
            partial_roots_count: 0,
            orphan_files_after_recovery: orphans,
            scrubber_clean: Some(true),
            scrubbed_objects: Some(scrubbed),
            completed_compactions: Some(compactions),
            projection_equivalent: None,
        };
        cut.finish(&rec.to_jsonl())?;
        records.push(rec);
    }

    // -----------------------------------------------------------------------
    // Category 5: Mid-MVCC projection WAL write & atomic snapshot replace — 10 cuts
    // -----------------------------------------------------------------------
    for c in 0..CUTS_PER_CATEGORY {
        cut_index += 1;
        let cut_started = Instant::now();
        let dir = TempCrashDir::new(&format!("cat5-{c:02}"))?;
        let delay_us = if c < 2 {
            8_000 + (rng.next_u64() % 15_000)
        } else {
            35_000 + (rng.next_u64() % 65_000)
        };
        let (mut cut, outcome) = interrupt(
            &mut campaign,
            PHASE_MVCC_WAL_SNAP,
            &dir.root,
            cut_index,
            c,
            delay_us,
        )?;

        let ledger = MerkleEpochLedger::open(
            dir.root.join("ledger"),
            "site:sigkill-mvcc",
            ledger_cfg_for_sigkill(),
            IncompleteTailPolicy::Truncate,
        )?;
        let packs = PackStore::open(dir.root.join("packs"), pack_cfg_for_sigkill(16 * 1024))?;
        let truncated_tail = packs.recovery_report().packs.truncated_tail_bytes;
        let resolver = PackStorePayloadResolver::new(&packs);
        let proj = MvccProjectionStore::open_or_rebuild_with_config(
            dir.root.join("projections/mvcc"),
            &ledger,
            &resolver,
            proj_cfg_for_sigkill(),
        )?;
        let orphans = cut.check("after_open")?;
        cut.attempt.recovered(ledger.commit_sequence())?;
        verify_acknowledged_prefix(
            &dir.root.join("ledger"),
            "site:sigkill-mvcc",
            "ACK_TRIPLE",
            &outcome.ack_lines,
            &ledger,
        )?;

        assert_eq!(proj.head_anchor().commit_sequence, ledger.commit_sequence());
        assert_eq!(proj.head_anchor().authority_root, ledger.state_root());
        assert_eq!(proj.head_anchor().history_root, ledger.history_root());

        // Independent bit-exact full-history replay oracle equivalence check!
        let all_batches = if ledger.commit_sequence() > 0 {
            ledger.read_batches_range(1, ledger.commit_sequence())?
        } else {
            Vec::new()
        };
        let oracle_snap = replay_from_batches(
            ledger.genesis_anchor(),
            HistoryChainMode::V2MerkleEpoch,
            &all_batches,
            &resolver,
        )?;
        assert_eq!(
            proj.snapshot_latest().state_digest(),
            oracle_snap.state_digest(),
            "MVCC projection diverged from canonical ledger oracle after SIGKILL"
        );
        let scrubbed = verify_full_scrubber_clean(&packs)?;

        let rec = CutRecord {
            cut_index,
            category: PHASE_MVCC_WAL_SNAP,
            delay_us,
            killed_by_sigkill: outcome.signal == Some(9),
            pre_kill_acks: outcome.ack_lines.len(),
            recovered_commits_or_objects: Some(ledger.commit_sequence()),
            truncated_tail_bytes: Some(truncated_tail),
            elapsed_ms: u64::try_from(cut_started.elapsed().as_millis()).unwrap_or(u64::MAX),
            status: "pass",
            failure_disposition: None,
            data_loss_count: 0,
            partial_roots_count: 0,
            orphan_files_after_recovery: orphans,
            scrubber_clean: Some(true),
            scrubbed_objects: Some(scrubbed),
            completed_compactions: None,
            projection_equivalent: Some(true),
        };
        cut.finish(&rec.to_jsonl())?;
        records.push(rec);
    }

    // Recompute summary strictly from eligible passed cut rows.
    let expected_total = CUTS_PER_CATEGORY * 5;
    assert_eq!(records.len(), expected_total);
    assert!(records.iter().all(|r| r.status == "pass"));
    assert!(records.iter().all(|r| r.killed_by_sigkill));
    let data_loss_total: u64 = records.iter().map(|r| r.data_loss_count).sum();
    let partial_roots_total: u64 = records.iter().map(|r| r.partial_roots_count).sum();
    let orphans_total: usize = records.iter().map(|r| r.orphan_files_after_recovery).sum();
    let all_scrubber_clean = records.iter().filter_map(|r| r.scrubber_clean).all(|ok| ok);
    let all_projection_equivalent = records
        .iter()
        .filter_map(|r| r.projection_equivalent)
        .all(|ok| ok);
    assert_eq!(data_loss_total, 0);
    assert_eq!(partial_roots_total, 0);
    assert_eq!(orphans_total, 0);
    assert!(all_scrubber_clean && all_projection_equivalent);
    for phase in [
        PHASE_PACK_APPEND,
        PHASE_ROOT_PUBLISH,
        PHASE_LEDGER_EPOCH,
        PHASE_PACK_COMPACT,
        PHASE_MVCC_WAL_SNAP,
    ] {
        let phase_count = records.iter().filter(|r| r.category == phase).count();
        assert_eq!(phase_count, CUTS_PER_CATEGORY);
        let phase_acks: usize = records
            .iter()
            .filter(|r| r.category == phase)
            .map(|r| r.pre_kill_acks)
            .sum();
        assert!(
            phase_acks > 0,
            "expected positive pre-kill acknowledged commits/objects in phase {phase}"
        );
    }

    assert_eq!(
        records
            .iter()
            .filter(|r| r.projection_equivalent.is_some())
            .count(),
        10
    );
    assert_eq!(
        records
            .iter()
            .filter(|r| r.scrubber_clean.is_some())
            .count(),
        40
    );
    campaign.summary(&format!(
        "{{\"schema\":\"fss.sigkill_campaign.v2\",\"record_type\":\"summary\",\"total_cuts\":{},\"categories\":5,\"cuts_per_category\":{},\"data_loss_total\":{},\"partial_roots_total\":{},\"orphans_total\":{},\"all_scrubber_clean\":{},\"all_projection_equivalent\":{}}}",
        records.len(),
        CUTS_PER_CATEGORY,
        data_loss_total,
        partial_roots_total,
        orphans_total,
        all_scrubber_clean,
        all_projection_equivalent,
    ))?;

    println!(
        "{{\"event\":\"sigkill_campaign_complete\",\"total_cuts\":{},\"categories\":5,\"data_loss\":{},\"partial_roots\":{},\"orphans\":{},\"log_path\":\"{}\"}}",
        records.len(),
        data_loss_total,
        partial_roots_total,
        orphans_total,
        log_path.display()
    );

    Ok(())
}
