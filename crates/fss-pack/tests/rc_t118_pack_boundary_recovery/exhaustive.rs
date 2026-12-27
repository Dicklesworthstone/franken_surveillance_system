#![forbid(unsafe_code)]
//! RC-T118. Enumerate every persisted byte count with two independent
//! oracles, the exact intended batch and legacy verified record framing.

use super::*;

fn freeze(root: &Path, fx: &FixtureAB, c: PackConfig, k: usize, intent: bool) -> TestResult {
    let path = prepare_acknowledged_a_store(root, fx, c)?;
    let index = root.join("objects/index");
    if intent {
        fx.intent_b.save_atomic(&index, c.durability)?;
    } else {
        fs::rename(
            index.join(PACK_BOUNDARY_FILE_NAME),
            root.join("withheld.fssb"),
        )?;
    }
    fs::write(path, &fx.pack_bytes_ab[..fx.pack_bytes_a.len() + k])?;
    Ok(())
}

fn compare(store: &PackStore, fx: &FixtureAB, has_b: bool, roots: u64) -> TestResult {
    assert_eq!(store.live_root_count()?, roots);
    let root = store.get_root("cam:front:gop:A")?.ok_or("missing A")?;
    assert_eq!(
        root.record.root_digest,
        ContentDigest::sha256(&fx.payload_a)
    );
    assert_eq!(store.read_verified(&fx.digest_a)?, fx.payload_a);
    assert!(store.get_root("cam:front:gop:B")?.is_none());
    if has_b {
        assert_eq!(store.read_verified(&fx.digest_b)?, fx.payload_b);
    } else {
        assert!(store.lookup(&fx.digest_b)?.is_none());
    }
    Ok(())
}

fn recover(root: &Path, fx: &FixtureAB, c: PackConfig, k: usize, intent: bool) -> TestResult {
    let first_len = fx.pack_bytes_a.len();
    let end_payload = PACK_RECORD_HEADER_LEN + fx.payload_b.len();
    let record = end_payload + fss_pack::PACK_RECORD_TRAILER_LEN;
    let extent = fx.pack_bytes_ab.len() - first_len;
    let sealed = k == extent && extent > record;
    let path = root.join("objects/packs").join(fx.pack_id.file_name());
    assert_eq!(fs::read(&path)?, &fx.pack_bytes_ab[..first_len + k]);
    let before = snapshot_tree(root)?;
    let inspection = PackStore::inspect_read_only(root, c)?;
    assert_eq!(before, snapshot_tree(root)?, "inspection wrote at {k}");
    let expected_health = if intent {
        if !sealed {
            assert_eq!(inspection.verified_prefix_offset, first_len as u64);
            assert_eq!(inspection.recoverable_tail_bytes, k as u64);
        }
        PackHealthState::RecoverableInterruptedTail
    } else if k == 0 || k == record || sealed {
        PackHealthState::Healthy
    } else {
        PackHealthState::AmbiguousOrCorrupt
    };
    assert_eq!(inspection.health_state, expected_health, "prefix {k}");

    // Without an intent, this could equally well be a corrupt length
    // obscuring later retained bytes. Neither open may change anything.
    if !intent && (PACK_RECORD_HEADER_LEN..end_payload).contains(&k) {
        for _ in 0..2 {
            assert!(
                matches!(PackStore::open(root, c), Err(PackError::CorruptPack { .. })),
                "prefix {k}"
            );
            assert_eq!(snapshot_tree(root)?, before);
        }
        return Ok(());
    }
    let has_b = if intent {
        k == extent
    } else {
        k >= end_payload
    };
    let kept = if sealed {
        extent
    } else if has_b {
        record
    } else {
        0
    };
    let expected = &fx.pack_bytes_ab[..first_len + kept];
    let first = PackStore::open(root, c)?;
    let report = &first.recovery_report().packs;
    assert_eq!(report.boundary_recovery_applied, intent);
    assert_eq!(report.truncated_tail_bytes, k.saturating_sub(kept) as u64);
    assert_eq!(first.sealed_pack_ids()?.contains(&fx.pack_id), sealed);
    assert_eq!(fs::read(&path)?, expected);
    compare(&first, fx, has_b, 1)?;
    drop(first);
    let second = PackStore::open(root, c)?;
    let report = &second.recovery_report().packs;
    assert_eq!(report.truncated_tail_bytes, 0);
    assert_eq!(report.health_state, PackHealthState::Healthy);
    assert_eq!(fs::read(&path)?, expected);
    compare(&second, fx, has_b, 1)?;

    let payload = deterministic_media(&format!("rc-t118:C:{k}"), 1024);
    let digest = ContentDigest::sha256(&payload);
    second.publish_graph(
        &[PackObjectInput::new(PACK_KIND_MEDIA_CHUNK, 0, &payload)],
        VirtualRootRecord::new(
            "cam:front:gop:C",
            digest,
            "media-gop-v2",
            1,
            payload.len() as u64,
            1,
            TimestampNs(1_700_000_003),
            None,
        )?,
    )?;
    drop(second);
    let third = PackStore::open(root, c)?;
    compare(&third, fx, has_b, 2)?;
    let added = third.get_root("cam:front:gop:C")?.ok_or("missing C")?;
    assert_eq!(added.record.root_digest, digest);
    assert_eq!(third.read_verified(&digest)?, payload);
    assert!(fs::read(path)?.starts_with(expected));
    Ok(())
}

fn sweep(target: u64, seal: bool) -> TestResult {
    for durability in [DurabilityMode::Fsync, DurabilityMode::FullSync] {
        let c = cfg(target, durability);
        let fx = build_fixture_ab(target, durability, seal)?;
        assert_eq!(fx.pack_bytes_a.len(), 2102);
        assert_eq!(fx.pack_bytes_ab.len(), if seal { 4364 } else { 4204 });
        assert!(fx.pack_bytes_ab.starts_with(&fx.pack_bytes_a));
        let extent = fx.pack_bytes_ab.len() - fx.pack_bytes_a.len();
        let mut cases = 0;
        for k in 0..=extent {
            for intent in [true, false] {
                let dir = TempDir::new("prefix")?;
                freeze(&dir.path, &fx, c, k, intent)?;
                recover(&dir.path, &fx, c, k, intent).map_err(|e| {
                    format!("{durability:?} seal={seal} prefix={k} intent={intent} {e}")
                })?;
                cases += 1;
            }
        }
        assert_eq!(cases, if seal { 4526 } else { 4206 });
        println!(
            "RC-T118 {durability:?} seal={seal} prefixes=0..={extent} cases={cases} writer={}",
            ContentDigest::sha256(&fx.pack_bytes_ab)
        );
    }
    Ok(())
}

#[test]
fn damaged_full_intent_is_not_a_recoverable_prefix() -> TestResult {
    for durability in [DurabilityMode::Fsync, DurabilityMode::FullSync] {
        for (target, seal) in [(1024 * 1024, false), (4204, true)] {
            let c = cfg(target, durability);
            let fx = build_fixture_ab(target, durability, seal)?;
            for (bad_record, matched_digest) in [(false, false), (true, false), (true, true)] {
                let dir = TempDir::new("damaged-full")?;
                let path = prepare_acknowledged_a_store(&dir.path, &fx, c)?;
                let mut bytes = fx.pack_bytes_ab.clone();
                let prefix = fx.pack_bytes_a.len();
                if bad_record {
                    bytes[prefix + PACK_RECORD_HEADER_LEN] ^= 1;
                }
                let digest = if matched_digest {
                    sha256(&bytes[prefix..])
                } else {
                    sha256(b"a different write")
                };
                let intent = PackBoundaryRecord::intent_in_flight(
                    fx.pack_id,
                    10,
                    prefix as u64,
                    sha256(&fx.pack_bytes_a),
                    1,
                    bytes.len() as u64,
                    digest,
                    seal,
                );
                intent.save_atomic(&dir.path.join("objects/index"), durability)?;
                fs::write(&path, &bytes)?;
                let before = snapshot_tree(&dir.path)?;
                let report = PackStore::inspect_read_only(&dir.path, c)?;
                assert_eq!(before, snapshot_tree(&dir.path)?);
                assert_eq!(
                    report.health_state,
                    PackHealthState::AmbiguousOrCorrupt,
                    "{durability:?} seal={seal} bad_record={bad_record} matched_digest={matched_digest}"
                );
                assert_eq!(report.recoverable_tail_bytes, 0);
                for _ in 0..2 {
                    assert!(PackStore::open(&dir.path, c).is_err());
                    assert_eq!(before, snapshot_tree(&dir.path)?);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn every_record_prefix() -> TestResult {
    sweep(1024 * 1024, false)
}

#[test]
fn every_record_and_seal_prefix() -> TestResult {
    sweep(4204, true)
}

/// Separate the reproducing process from the recovery process at the
/// observed 4096-byte cut. The SIGKILL lane checks the actual signals.
#[test]
fn another_process_persisted_4096_bytes() -> TestResult {
    const CHILD: &str = "FSS_RC_T118_4096_WRITER";
    let writing = std::env::var_os(CHILD).is_some();
    let dir;
    let root = if writing {
        let cwd = Path::new(".");
        assert!(fs::read_dir(cwd)?.next().is_none());
        cwd
    } else {
        dir = TempDir::new("handoff")?;
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "exhaustive::another_process_persisted_4096_bytes",
            ])
            .current_dir(&dir.path)
            .env(CHILD, "1")
            .output()?;
        assert!(output.status.success(), "{output:?}");
        &dir.path
    };
    for (target, seal) in [(1024 * 1024, false), (4204, true)] {
        for durability in [DurabilityMode::Fsync, DurabilityMode::FullSync] {
            let c = cfg(target, durability);
            let fx = build_fixture_ab(target, durability, seal)?;
            let k = 4096 - fx.pack_bytes_a.len();
            for intent in [true, false] {
                let path = root.join(format!("{durability:?}-{seal}-{intent}"));
                if writing {
                    fs::create_dir(&path)?;
                    freeze(&path, &fx, c, k, intent)?;
                } else {
                    recover(&path, &fx, c, k, intent)?;
                }
            }
        }
    }
    assert_eq!(fs::read_dir(root)?.count(), 8);
    Ok(())
}
