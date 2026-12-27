#![forbid(unsafe_code)]
//! Independent byte-prefix crash-cut & adversarial boundary oracle for `RC-126` / `RC-T118`.
//!
//! Exercises REAL `PackWriter` bytes (zero mocked framing) across:
//! 1. Exhaustive byte prefixes of an unsealed append `B` after acknowledged `A` (including
//!    header, body, exact file length `4,096`, CRC trailer, and complete record) WITH and
//!    WITHOUT an admitted `pack-boundary.fssb` (`IntentInFlight`), under both `Fsync` and
//!    `FullSync`, verified through read-only inspection, two cold reopens, and a subsequent write.
//! 2. Sealed pack append (`B + FSSF..FSSE` footer) prefix cuts across header, body (`4,096`),
//!    checksum, partial footer, and complete seal.
//! 3. Corrupted middle record followed by valid acknowledged media vs missing, corrupt,
//!    unrelated, reordered, stale, and tampered-digest boundary proofs — proving ambiguous/damaged
//!    cases fail closed without mutating a single byte or publishing a root.
//! 4. Snapshot omission, exclusive writer lock, authority cancellation, hard quota refusal,
//!    live concurrent readers during active appends, hold/compaction survival, and full telemetry.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

use fss_core::{
    BudgetVector, ContentDigest, OperationId, RegionId, RegionKind, RootAuthoritySpec, TimestampNs,
    sha256,
};
use fss_pack::{
    CompactionPolicy, DurabilityMode, PACK_BOUNDARY_FILE_NAME, PACK_KIND_MEDIA_CHUNK,
    PACK_KIND_RAW_PAYLOAD, PACK_RECORD_HEADER_LEN, PackBoundaryRecord, PackConfig, PackError,
    PackHealthState, PackId, PackObjectInput, PackStore, QuotaPolicy, RetentionCandidate,
    RetentionRingConfig, RootStatus, VirtualRootRecord, plan_retention,
};
use fss_runtime::authority::AuthorityCx;

#[path = "rc_t118_pack_boundary_recovery/exhaustive.rs"]
mod exhaustive;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fss-rc-t118-{label}-{}-{id}", std::process::id()));
        if path.exists() {
            fs::remove_dir_all(&path)?;
        }
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cfg(target_pack_bytes: u64, durability: DurabilityMode) -> PackConfig {
    PackConfig {
        target_pack_bytes,
        durability,
        max_open_packs: 8,
        ..PackConfig::default()
    }
}

fn snapshot_tree(root: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>, Box<dyn std::error::Error>> {
    fn walk(
        base: &Path,
        cur: &Path,
        out: &mut BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if !cur.exists() {
            return Ok(());
        }
        for entry in fs::read_dir(cur)? {
            let entry = entry?;
            let path = entry.path();
            let meta = entry.metadata()?;
            if meta.is_dir() {
                walk(base, &path, out)?;
            } else if meta.is_file() {
                let rel = path.strip_prefix(base)?.to_path_buf();
                out.insert(rel, fs::read(&path)?);
            }
        }
        Ok(())
    }
    let mut map = BTreeMap::new();
    walk(root, root, &mut map)?;
    Ok(map)
}

fn deterministic_media(tag: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let seed = sha256(tag.as_bytes());
    for i in 0..len {
        let b = seed[i % 32] ^ ((i.wrapping_mul(37).wrapping_add(11)) as u8);
        out.push(b);
    }
    out
}

/// Captures real writer bytes of `A` (acknowledged + rooted) and `B` (real appended bytes)
/// from two clean fixtures.
struct FixtureAB {
    pack_id: PackId,
    payload_a: Vec<u8>,
    digest_a: ContentDigest,
    payload_b: Vec<u8>,
    digest_b: ContentDigest,
    pack_bytes_a: Vec<u8>,
    pack_bytes_ab: Vec<u8>,
    intent_b: PackBoundaryRecord,
}

fn build_fixture_ab(
    target_pack_bytes: u64,
    durability: DurabilityMode,
    seal_planned: bool,
) -> Result<FixtureAB, Box<dyn std::error::Error>> {
    let payload_a = deterministic_media("rc-t118-media-A", 2_048);
    let digest_a = ContentDigest::sha256(&payload_a);
    let payload_b = deterministic_media("rc-t118-media-B", 2_048);
    let digest_b = ContentDigest::sha256(&payload_b);

    let dir = TempDir::new("fixture-ab")?;
    let c = cfg(target_pack_bytes, durability);
    let store = PackStore::open(&dir.path, c)?;
    let loc_a = store.append_batch(&[PackObjectInput::with_digest(
        PACK_KIND_MEDIA_CHUNK,
        0,
        &payload_a,
        digest_a,
    )])?[0];
    let _ = store.publish_root(VirtualRootRecord::new(
        "cam:front:gop:A",
        digest_a,
        "media-gop-v2",
        1,
        payload_a.len() as u64,
        1,
        TimestampNs(1_700_000_001),
        None,
    )?)?;
    drop(store);

    let pack_path = dir
        .path
        .join("objects/packs")
        .join(loc_a.pack_id.file_name());
    let pack_bytes_a = fs::read(&pack_path)?;
    assert_eq!(pack_bytes_a.len(), 2_102);

    // Append B in the real writer to capture exact authentic B (+ optional seal footer) bytes.
    let store2 = PackStore::open(&dir.path, c)?;
    let loc_b = store2.append_batch(&[PackObjectInput::with_digest(
        PACK_KIND_MEDIA_CHUNK,
        0,
        &payload_b,
        digest_b,
    )])?[0];
    assert_eq!(loc_b.pack_id, loc_a.pack_id);
    drop(store2);

    let pack_bytes_ab = fs::read(&pack_path)?;
    let delta_b = &pack_bytes_ab[pack_bytes_a.len()..];
    let intent_b = PackBoundaryRecord::intent_in_flight(
        loc_a.pack_id,
        10,
        pack_bytes_a.len() as u64,
        sha256(&pack_bytes_a),
        1,
        pack_bytes_ab.len() as u64,
        sha256(delta_b),
        seal_planned,
    );

    Ok(FixtureAB {
        pack_id: loc_a.pack_id,
        payload_a,
        digest_a,
        payload_b,
        digest_b,
        pack_bytes_a,
        pack_bytes_ab,
        intent_b,
    })
}

fn prepare_acknowledged_a_store(
    root: &Path,
    fx: &FixtureAB,
    c: PackConfig,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let store = PackStore::open(root, c)?;
    let loc_a = store.append_batch(&[PackObjectInput::with_digest(
        PACK_KIND_MEDIA_CHUNK,
        0,
        &fx.payload_a,
        fx.digest_a,
    )])?[0];
    assert_eq!(loc_a.pack_id, fx.pack_id);
    let _ = store.publish_root(VirtualRootRecord::new(
        "cam:front:gop:A",
        fx.digest_a,
        "media-gop-v2",
        1,
        fx.payload_a.len() as u64,
        1,
        TimestampNs(1_700_000_001),
        None,
    )?)?;
    drop(store);
    let pack_path = root.join("objects/packs").join(fx.pack_id.file_name());
    assert_eq!(fs::read(&pack_path)?, fx.pack_bytes_a);
    Ok(pack_path)
}

#[test]
fn case_1_exact_prefix_sweep_with_and_without_boundary_including_4096() -> TestResult {
    for durability in [DurabilityMode::Fsync, DurabilityMode::FullSync] {
        let c = cfg(1024 * 1024, durability);
        let fx = build_fixture_ab(1024 * 1024, durability, false)?;
        assert_eq!(fx.pack_bytes_a.len(), 2_102);
        assert_eq!(fx.pack_bytes_ab.len(), 4_204);

        let b_len = fx.pack_bytes_ab.len() - fx.pack_bytes_a.len();
        // Exact prefix offsets within B covering header, body, file length 4,096 (k=1994),
        // CRC trailer, and complete B!
        let prefixes: &[usize] = &[
            0,
            1,
            3,
            4,
            5,
            6,
            PACK_RECORD_HEADER_LEN - 1,
            PACK_RECORD_HEADER_LEN,
            PACK_RECORD_HEADER_LEN + 1,
            512,
            4_096 - fx.pack_bytes_a.len(), // exact file length 4,096!
            b_len - 5,
            b_len - 4,
            b_len - 3,
            b_len - 2,
            b_len - 1,
            b_len,
        ];

        for &k in prefixes {
            let simulated_len = fx.pack_bytes_a.len() + k;
            let simulated_bytes = &fx.pack_bytes_ab[..simulated_len];

            // --- ARM 1: WITH admitted durable IntentInFlight boundary ---
            {
                let dir = TempDir::new(&format!("with-b-{durability:?}-{k}"))?;
                let pack_path = prepare_acknowledged_a_store(&dir.path, &fx, c)?;
                let index_dir = dir.path.join("objects/index");
                fx.intent_b.save_atomic(&index_dir, durability)?;
                fs::write(&pack_path, simulated_bytes)?;

                // Read-only inspection MUST NOT write or mutate a single byte!
                let before_ro = snapshot_tree(&dir.path)?;
                let insp = PackStore::inspect_read_only(&dir.path, c)?;
                let after_ro = snapshot_tree(&dir.path)?;
                assert_eq!(
                    before_ro, after_ro,
                    "read-only inspect mutated disk at k={k}"
                );
                assert_eq!(
                    insp.health_state,
                    PackHealthState::RecoverableInterruptedTail
                );
                assert_eq!(insp.verified_prefix_offset, fx.pack_bytes_a.len() as u64);
                assert_eq!(insp.recoverable_tail_bytes, k as u64);

                // Reopen #1 recovers cleanly.
                let reopened1 = PackStore::open(&dir.path, c)?;
                assert!(reopened1.recovery_report().packs.boundary_recovery_applied);
                assert_eq!(reopened1.read_verified(&fx.digest_a)?, fx.payload_a);
                assert_eq!(reopened1.live_root_count()?, 1);
                assert_eq!(
                    reopened1
                        .get_root("cam:front:gop:A")?
                        .ok_or("missing root A")?
                        .record
                        .root_digest,
                    fx.digest_a
                );
                if k < b_len {
                    assert_eq!(
                        reopened1.recovery_report().packs.truncated_tail_bytes,
                        k as u64
                    );
                    assert_eq!(reopened1.lookup(&fx.digest_b)?, None);
                    assert_eq!(
                        fs::metadata(&pack_path)?.len(),
                        fx.pack_bytes_a.len() as u64
                    );
                } else {
                    // Complete verified B rolled forward with ZERO unwitnessed root!
                    assert_eq!(reopened1.recovery_report().packs.truncated_tail_bytes, 0);
                    assert_eq!(reopened1.read_verified(&fx.digest_b)?, fx.payload_b);
                    assert_eq!(
                        fs::metadata(&pack_path)?.len(),
                        fx.pack_bytes_ab.len() as u64
                    );
                }
                drop(reopened1);

                // Reopen #2 is idempotent and healthy.
                let reopened2 = PackStore::open(&dir.path, c)?;
                assert_eq!(reopened2.recovery_report().packs.truncated_tail_bytes, 0);
                assert_eq!(
                    reopened2.recovery_report().packs.health_state,
                    PackHealthState::Healthy
                );
                assert_eq!(reopened2.read_verified(&fx.digest_a)?, fx.payload_a);
                if k < b_len {
                    assert_eq!(reopened2.lookup(&fx.digest_b)?, None);
                } else {
                    assert_eq!(reopened2.read_verified(&fx.digest_b)?, fx.payload_b);
                }

                // Subsequent write C + root C succeeds cleanly and survives Reopen #3.
                let payload_c = deterministic_media(&format!("rc-t118-C-{k}"), 1_024);
                let digest_c = ContentDigest::sha256(&payload_c);
                let _ = reopened2.publish_graph(
                    &[PackObjectInput::with_digest(
                        PACK_KIND_MEDIA_CHUNK,
                        0,
                        &payload_c,
                        digest_c,
                    )],
                    VirtualRootRecord::new(
                        "cam:front:gop:C",
                        digest_c,
                        "media-gop-v2",
                        1,
                        payload_c.len() as u64,
                        1,
                        TimestampNs(1_700_000_003),
                        None,
                    )?,
                )?;
                drop(reopened2);

                let reopened3 = PackStore::open(&dir.path, c)?;
                assert_eq!(reopened3.read_verified(&fx.digest_a)?, fx.payload_a);
                assert_eq!(reopened3.read_verified(&digest_c)?, payload_c);
                assert_eq!(reopened3.live_root_count()?, 2);
            }

            // --- ARM 2: WITHOUT admitted boundary (ambiguous old media) ---
            if (PACK_RECORD_HEADER_LEN..=(b_len - 5)).contains(&k) {
                let dir = TempDir::new(&format!("no-b-{durability:?}-{k}"))?;
                let pack_path = prepare_acknowledged_a_store(&dir.path, &fx, c)?;
                let boundary_path = dir.path.join("objects/index").join(PACK_BOUNDARY_FILE_NAME);
                if boundary_path.exists() {
                    fs::remove_file(&boundary_path)?;
                }
                fs::write(&pack_path, simulated_bytes)?;

                let before = snapshot_tree(&dir.path)?;
                let insp = PackStore::inspect_read_only(&dir.path, c)?;
                assert_eq!(insp.health_state, PackHealthState::AmbiguousOrCorrupt);
                assert_eq!(before, snapshot_tree(&dir.path)?);

                // Must fail closed across two consecutive open attempts without deleting a single byte!
                for _ in 0..2 {
                    let err = PackStore::open(&dir.path, c)
                        .err()
                        .ok_or("ambiguous short payload without boundary must fail closed")?;
                    assert!(matches!(err, PackError::CorruptPack { .. }), "got {err}");
                    assert_eq!(
                        fs::read(&pack_path)?,
                        simulated_bytes,
                        "ambiguous refusal mutated pack bytes at k={k}"
                    );
                }
            }
        }
    }
    Ok(())
}

#[test]
fn case_2_sealed_pack_prefix_sweep_with_and_without_boundary() -> TestResult {
    // target_pack_bytes = 4_204 (= 2 * 2_102) so A (2102) stays active and B (2102) fills
    // pack 1 to exact target_pack_bytes and atomically seals pack 1 in the same write!
    let c = cfg(4_204, DurabilityMode::Fsync);
    let fx = build_fixture_ab(4_204, DurabilityMode::Fsync, true)?;
    let unsealed_ab_len = 2_102 * 2;
    assert!(fx.pack_bytes_ab.len() > unsealed_ab_len);

    let total_b_and_footer = fx.pack_bytes_ab.len() - fx.pack_bytes_a.len();
    let seal_prefixes: &[usize] = &[
        PACK_RECORD_HEADER_LEN,
        4_096 - fx.pack_bytes_a.len(), // exact 4,096 inside B before footer
        (unsealed_ab_len - fx.pack_bytes_a.len()) - 2, // partial B CRC
        (unsealed_ab_len - fx.pack_bytes_a.len()) + 1, // 1 byte of FSSF footer
        (unsealed_ab_len - fx.pack_bytes_a.len()) + 20, // mid footer
        total_b_and_footer - 1,        // 1 byte short of FSSE end magic
        total_b_and_footer,            // complete sealed pack!
    ];

    for &k in seal_prefixes {
        let dir = TempDir::new(&format!("seal-cut-{k}"))?;
        let pack_path = prepare_acknowledged_a_store(&dir.path, &fx, c)?;
        let index_dir = dir.path.join("objects/index");
        fx.intent_b.save_atomic(&index_dir, DurabilityMode::Fsync)?;
        fs::write(&pack_path, &fx.pack_bytes_ab[..fx.pack_bytes_a.len() + k])?;

        let reopened = PackStore::open(&dir.path, c)?;
        assert_eq!(reopened.read_verified(&fx.digest_a)?, fx.payload_a);
        assert_eq!(reopened.live_root_count()?, 1);
        if k < total_b_and_footer {
            assert_eq!(reopened.lookup(&fx.digest_b)?, None);
            assert_eq!(
                fs::metadata(&pack_path)?.len(),
                fx.pack_bytes_a.len() as u64
            );
        } else {
            assert_eq!(reopened.read_verified(&fx.digest_b)?, fx.payload_b);
            assert!(reopened.sealed_pack_ids()?.contains(&fx.pack_id));
        }
        drop(reopened);

        // Cold second reopen stays consistent.
        let reopened2 = PackStore::open(&dir.path, c)?;
        assert_eq!(reopened2.read_verified(&fx.digest_a)?, fx.payload_a);
        assert_eq!(reopened2.recovery_report().packs.truncated_tail_bytes, 0);
    }
    Ok(())
}

#[test]
fn case_3_adversarial_middle_corruption_and_invalid_stale_unrelated_reordered_boundaries()
-> TestResult {
    let c = cfg(1024 * 1024, DurabilityMode::Fsync);
    let fx = build_fixture_ab(1024 * 1024, DurabilityMode::Fsync, false)?;
    let sim_4096 = &fx.pack_bytes_ab[..4_096];

    // 1. Corrupted middle record B followed by valid acknowledged record C + root C MUST refuse
    //    and preserve every byte of C and root C (never silently truncate!).
    {
        let dir = TempDir::new("middle-corrupt")?;
        let store = PackStore::open(&dir.path, c)?;
        let p_c = deterministic_media("rc-t118-media-C-later", 2_048);
        let d_c = ContentDigest::sha256(&p_c);
        let locs = store.append_batch(&[
            PackObjectInput::with_digest(PACK_KIND_MEDIA_CHUNK, 0, &fx.payload_a, fx.digest_a),
            PackObjectInput::with_digest(PACK_KIND_MEDIA_CHUNK, 0, &fx.payload_b, fx.digest_b),
            PackObjectInput::with_digest(PACK_KIND_MEDIA_CHUNK, 0, &p_c, d_c),
        ])?;
        let _ = store.publish_root(VirtualRootRecord::new(
            "cam:front:gop:C",
            d_c,
            "media-gop-v2",
            1,
            p_c.len() as u64,
            1,
            TimestampNs(1_700_000_009),
            None,
        )?)?;
        let pack_path = dir
            .path
            .join("objects/packs")
            .join(locs[0].pack_id.file_name());
        drop(store);

        let intact = fs::read(&pack_path)?;
        let b_off = locs[1].offset as usize;
        // Mutate length byte of B so it appears to extend beyond file end, plus body & CRC flips!
        for mutate_at in [
            b_off + 16,
            b_off + PACK_RECORD_HEADER_LEN + 5,
            b_off + 2_101,
        ] {
            let mut damaged = intact.clone();
            damaged[mutate_at] ^= 0x40;
            fs::write(&pack_path, &damaged)?;
            assert!(PackStore::open(&dir.path, c).is_err());
            assert_eq!(
                fs::read(&pack_path)?,
                damaged,
                "middle corruption must never truncate later acknowledged media"
            );
        }
        // Restoring intact bytes recovers C and root C cleanly.
        fs::write(&pack_path, &intact)?;
        let restored = PackStore::open(&dir.path, c)?;
        assert_eq!(restored.read_verified(&d_c)?, p_c);
        assert_eq!(
            restored
                .get_root("cam:front:gop:C")?
                .ok_or("root C missing")?
                .status,
            RootStatus::Live
        );
    }

    // 2. Every invalid / stale / unrelated / reordered / tampered boundary MUST refuse on 4,096 bytes
    //    with ZERO packfile mutation!
    let bad_boundaries: Vec<(&str, Vec<u8>)> = vec![
        ("corrupt_magic", vec![0xDE, 0xAD, 0xBE, 0xEF]),
        ("corrupt_crc", {
            let mut raw = fx.intent_b.encode()?.to_vec();
            raw[125] ^= 0xFF;
            raw
        }),
        ("unrelated_pack_id", {
            let mut b = fx.intent_b;
            b.pack_id = PackId::new(1, 999);
            b.encode()?.to_vec()
        }),
        ("stale_intended_end_below_file_len", {
            let mut b = fx.intent_b;
            b.intended_end_offset = 3_000; // < 4,096!
            b.encode()?.to_vec()
        }),
        ("stale_committed_without_intent", {
            PackBoundaryRecord::committed(
                fx.pack_id,
                9,
                fx.pack_bytes_a.len() as u64,
                sha256(&fx.pack_bytes_a),
                1,
            )
            .encode()?
            .to_vec()
        }),
        ("tampered_prefix_sha256", {
            let mut b = fx.intent_b;
            b.committed_prefix_sha256[0] ^= 0x01;
            b.encode()?.to_vec()
        }),
        ("sealed_state_on_unsealed_pack", {
            PackBoundaryRecord::sealed(
                fx.pack_id,
                11,
                fx.pack_bytes_a.len() as u64,
                sha256(&fx.pack_bytes_a),
                1,
            )
            .encode()?
            .to_vec()
        }),
    ];

    for (label, raw_boundary) in bad_boundaries {
        let dir = TempDir::new(&format!("bad-boundary-{label}"))?;
        let pack_path = prepare_acknowledged_a_store(&dir.path, &fx, c)?;
        fs::write(
            dir.path.join("objects/index").join(PACK_BOUNDARY_FILE_NAME),
            &raw_boundary,
        )?;
        fs::write(&pack_path, sim_4096)?;

        let err = PackStore::open(&dir.path, c)
            .err()
            .ok_or_else(|| format!("bad boundary `{label}` must refuse fail-closed"))?;
        assert!(
            matches!(
                err,
                PackError::CorruptPack { .. } | PackError::CrcMismatch { .. }
            ),
            "{label}: unexpected error {err}"
        );
        assert_eq!(
            fs::read(&pack_path)?,
            sim_4096,
            "bad boundary `{label}` mutated packfile"
        );
    }

    // 3. Full-length 4,204 bytes under IntentInFlight with 1 flipped byte in B MUST refuse fail-closed
    //    because SHA256(B_damaged) != intended_batch_sha256!
    {
        let dir = TempDir::new("tampered-full-inflight")?;
        let pack_path = prepare_acknowledged_a_store(&dir.path, &fx, c)?;
        fx.intent_b
            .save_atomic(&dir.path.join("objects/index"), DurabilityMode::Fsync)?;
        let mut damaged_full = fx.pack_bytes_ab.clone();
        damaged_full[fx.pack_bytes_a.len() + PACK_RECORD_HEADER_LEN + 10] ^= 0x80;
        fs::write(&pack_path, &damaged_full)?;
        assert!(PackStore::open(&dir.path, c).is_err());
        assert_eq!(fs::read(&pack_path)?, damaged_full);
    }

    // 4. Snapshot omission (deleting pack-index.fssi) STILL recovers cleanly from pack-boundary.fssb!
    {
        let dir = TempDir::new("snapshot-omission")?;
        let pack_path = prepare_acknowledged_a_store(&dir.path, &fx, c)?;
        let idx_file = dir.path.join("objects/index/pack-index.fssi");
        if idx_file.exists() {
            fs::remove_file(&idx_file)?;
        }
        fx.intent_b
            .save_atomic(&dir.path.join("objects/index"), DurabilityMode::Fsync)?;
        fs::write(&pack_path, sim_4096)?;

        let reopened = PackStore::open(&dir.path, c)?;
        assert_eq!(reopened.read_verified(&fx.digest_a)?, fx.payload_a);
        assert_eq!(reopened.lookup(&fx.digest_b)?, None);
        assert_eq!(
            fs::metadata(&pack_path)?.len(),
            fx.pack_bytes_a.len() as u64
        );
    }
    Ok(())
}

#[test]
fn case_4_lock_cancellation_quota_live_readers_hold_compaction_and_telemetry() -> TestResult {
    let dir = TempDir::new("ops-and-telemetry")?;
    let c = PackConfig {
        target_pack_bytes: 1_024,
        durability: DurabilityMode::Fsync,
        max_open_packs: 6,
        quota: QuotaPolicy {
            hard_max_total_bytes: Some(8_192),
            ..QuotaPolicy::default()
        },
        ..PackConfig::default()
    };
    let store = Arc::new(PackStore::open(&dir.path, c)?);

    // 1. Exclusive writer lock refused for second handle.
    assert!(matches!(
        PackStore::open(&dir.path, c),
        Err(PackError::StoreLocked)
    ));

    // 2. Cancelled AuthorityCx writes zero bytes and advances zero barriers.
    let budgets = BudgetVector::builder().tokens(32).bytes(4096).build()?;
    let spec = RootAuthoritySpec {
        trace_id: "trace:rc-t118".to_owned(),
        operation_id: OperationId::parse("op:rc-t118:cancel")?,
        principal: "operator:local".to_owned(),
        capabilities: vec!["CAP-MEDIA-DECODE-001".to_owned()],
        deadline: Some(TimestampNs(1_000_000)),
        priority: 10,
        budgets,
        privacy_scope: "owner-private".to_owned(),
        retention_scope: "standard".to_owned(),
        anchor_universe: ContentDigest::sha256(b"rc-t118-universe"),
        generation: 1,
    };
    let (cx, mut tree) = AuthorityCx::root(
        spec,
        RegionId::new("region:rc-t118")?,
        RegionKind::Process,
        budgets,
        TimestampNs(1),
    )?;
    cx.request_cancellation(&mut tree, TimestampNs(2))?;
    let cancel_payload = deterministic_media("cancel-me", 512);
    assert!(matches!(
        store.append_batch_with_authority(
            &cx,
            &tree,
            &[PackObjectInput::new(
                PACK_KIND_RAW_PAYLOAD,
                0,
                &cancel_payload
            )]
        ),
        Err(PackError::Cancelled)
    ));
    assert_eq!(store.telemetry_snapshot()?.boundary_fsync_count, 0);

    // 3. Concurrent live readers during active appends & pack rotations.
    let held_payload = deterministic_media("rc-t118-held", 600);
    let held_digest = ContentDigest::sha256(&held_payload);
    let _ = store.publish_graph(
        &[PackObjectInput::with_digest(
            PACK_KIND_MEDIA_CHUNK,
            0,
            &held_payload,
            held_digest,
        )],
        VirtualRootRecord::new(
            "cam:held:01",
            held_digest,
            "media-gop-v2",
            1,
            held_payload.len() as u64,
            1,
            TimestampNs(10),
            None,
        )?,
    )?;
    let drop_payload = deterministic_media("rc-t118-drop", 600);
    let drop_digest = ContentDigest::sha256(&drop_payload);
    let _ = store.publish_graph(
        &[PackObjectInput::with_digest(
            PACK_KIND_MEDIA_CHUNK,
            0,
            &drop_payload,
            drop_digest,
        )],
        VirtualRootRecord::new(
            "cam:drop:01",
            drop_digest,
            "media-gop-v2",
            1,
            drop_payload.len() as u64,
            1,
            TimestampNs(20),
            None,
        )?,
    )?;

    let stop = Arc::new(AtomicBool::new(false));
    let reader = store.reader();
    let stop_r = Arc::clone(&stop);
    let held_expected = held_payload.clone();
    let r_handle = thread::spawn(move || -> Result<u64, String> {
        let mut n = 0_u64;
        while !stop_r.load(Ordering::Relaxed) {
            let got = reader
                .read_verified(&held_digest)
                .map_err(|e| format!("reader error: {e}"))?;
            if got != held_expected {
                return Err("held payload mismatch".to_owned());
            }
            n += 1;
        }
        Ok(n)
    });

    for i in 0..4_u32 {
        let extra = deterministic_media(&format!("rc-t118-extra-{i}"), 600);
        let _ = store.append_batch(&[PackObjectInput::new(PACK_KIND_RAW_PAYLOAD, 0, &extra)])?;
    }
    let _ = store.seal_active_pack()?;
    stop.store(true, Ordering::Relaxed);
    let reads = r_handle.join().map_err(|_| "reader panicked")??;
    assert!(reads > 0);

    // 4. Hard quota refusal leaves store clean.
    let huge = deterministic_media("rc-t118-over-quota", 7_000);
    assert!(matches!(
        store.append_batch(&[PackObjectInput::new(PACK_KIND_RAW_PAYLOAD, 0, &huge)]),
        Err(PackError::QuotaExceeded { .. })
    ));

    // 5. Hold & compaction preserve held object while evicting unheld object.
    // Total = 1_200 B > 90% of 1_000 B (900 B); evicting unheld 600 B leaves held 600 B <= 70% (700 B).
    let ring = RetentionRingConfig::new(10, 1_000, 1_000, 70, 90)?;
    let candidates = vec![
        RetentionCandidate {
            import_id: "cam:held:01".to_owned(),
            sensor_id: "cam:1".to_owned(),
            capture_end_ns: TimestampNs(10),
            byte_size: held_payload.len() as u64,
            object_digests: vec![held_digest],
            is_derived_proxy: false,
            held_by: vec!["hold:legal:rc-t118".to_owned()],
            active_obligation_ids: Vec::new(),
            active_event_ids: Vec::new(),
        },
        RetentionCandidate {
            import_id: "cam:drop:01".to_owned(),
            sensor_id: "cam:1".to_owned(),
            capture_end_ns: TimestampNs(20),
            byte_size: drop_payload.len() as u64,
            object_digests: vec![drop_digest],
            is_derived_proxy: false,
            held_by: Vec::new(),
            active_obligation_ids: Vec::new(),
            active_event_ids: Vec::new(),
        },
    ];
    let plan = plan_retention(&ring, &candidates, TimestampNs(50))?;
    let fss_pack::RetentionPlanOutcome::Evict(batch) = plan else {
        return Err(format!("expected Evict plan for unheld object, got {plan:?}").into());
    };
    let proof = store.commit_eviction_tombstones(&batch, Some(1))?;
    let _ = store.compact_sealed_packs(&proof, CompactionPolicy::default())?;
    assert_eq!(store.read_verified(&held_digest)?, held_payload);
    assert!(
        store.read_verified(&drop_digest).is_err(),
        "evicted unheld object must no longer be readable after tombstone + compaction"
    );

    // 6. Telemetry snapshot exposes I/O, FDs, latency, barrier counts, and health state.
    let snap = store.telemetry_snapshot()?;
    assert!(snap.pack_fsync_count > 0);
    assert!(snap.boundary_fsync_count >= snap.pack_fsync_count * 2);
    assert!(snap.cumulative_write_bytes > 0);
    assert!(snap.cumulative_read_bytes > 0);
    assert!(snap.fd_pool.open_count <= 6);
    assert_eq!(snap.health_state, PackHealthState::Healthy);

    let jsonl = format!(
        "{{\"bead_id\":\"RC-T118\",\"pack_fsyncs\":{},\"boundary_fsyncs\":{},\"write_bytes\":{},\"read_bytes\":{},\"last_append_us\":{},\"open_fds\":{},\"health\":\"{:?}\"}}",
        snap.pack_fsync_count,
        snap.boundary_fsync_count,
        snap.cumulative_write_bytes,
        snap.cumulative_read_bytes,
        snap.last_append_latency_us,
        snap.fd_pool.open_count,
        snap.health_state,
    );
    assert!(jsonl.contains("RC-T118"));
    Ok(())
}
