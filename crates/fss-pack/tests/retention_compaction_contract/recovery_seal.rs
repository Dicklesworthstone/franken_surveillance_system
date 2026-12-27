#![forbid(unsafe_code)]
//! RC-T165. A previous release could leave a committed writer below a newer
//! sealed replacement. Recovery of that writer can itself be interrupted.

use super::*;
use fss_core::sha256;
use fss_pack::{PackBoundaryRecord, PackBoundaryState, PackId};

const PREFIXES: [usize; 27] = [
    0, 1, 2, 3, 4, 5, 11, 12, 13, 63, 64, 65, 4095, 4096, 4097, 8191, 8192, 8193, 14_363, 14_364,
    14_365, 14_403, 14_404, 14_405, 14_406, 14_407, 14_408,
];
const DAMAGED: [usize; 14] = [
    1, 2, 3, 4, 5, 12, 13, 4095, 4096, 8192, 8193, 14_403, 14_407, 14_408,
];

struct Pair {
    boundary: PackBoundaryRecord,
    sealed: Vec<u8>,
    later: Vec<u8>,
}

impl Pair {
    fn generate(cfg: PackConfig) -> Result<Self, Box<dyn std::error::Error>> {
        let tmp = TempTestDir::new("generate-seal")?;
        let store = PackStore::open(&tmp.path, cfg)?;
        let data: Vec<_> = (0..276_u16).map(u16::to_be_bytes).collect();
        let records: Vec<_> = data
            .iter()
            .map(|bytes| PackObjectInput::new(PACK_KIND_RAW_PAYLOAD, 0, bytes))
            .collect();
        store.append_batch(&records)?;
        let boundary = PackBoundaryRecord::load_verified(&tmp.path.join("objects/index"))?
            .ok_or("no committed prefix")?;
        store.seal_active_pack()?;
        let sealed = fs::read(store.packs_dir().join(boundary.pack_id.file_name()))?;
        let next = store.append_batch(&[PackObjectInput::new(
            PACK_KIND_RAW_PAYLOAD,
            0,
            b"independent",
        )])?[0]
            .pack_id;
        store.seal_active_pack()?;
        let later = fs::read(store.packs_dir().join(next.file_name()))?;
        Ok(Self {
            boundary,
            sealed,
            later,
        })
    }

    // The optional original files are read as bytes only. Every writer runs
    // on its own private copy, including under both durability modes.
    fn captured(path: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        let boundary = PackBoundaryRecord::load_verified(&path.join("index"))?
            .ok_or("no original committed prefix")?;
        assert_eq!(boundary.pack_id, PackId::new(1, 104));
        let sealed = fs::read(path.join("packs").join(boundary.pack_id.file_name()))?;
        assert_eq!(
            ContentDigest::sha256(&sealed).to_text(),
            "sha256:94c733f9169a112297d62f17e6fba68e3a97ba3908650c242bef47bdbb027046"
        );
        let later = fs::read(path.join("packs").join(PackId::new(1, 105).file_name()))?;
        assert_eq!(
            ContentDigest::sha256(&later).to_text(),
            "sha256:4ea0d03e64b00e2d7a9c462147f7ea2e1731c4f02852d7c83c46d54e37518267"
        );
        assert_eq!(
            ContentDigest::sha256(&boundary.encode()?).to_text(),
            "sha256:f63e488ee4d26e3ddba17c4251894639f07806f8c199e1d371b3db4e4f4eefd1"
        );
        Ok(Self {
            boundary,
            sealed,
            later,
        })
    }

    fn check_cut(&self, cfg: PackConfig, cut: usize, damaged: bool) -> TestResult {
        let dir = TempTestDir::new("recovery-cut")?;
        let id = self.boundary.pack_id;
        let next_id = PackId::new(id.epoch, id.seq + 1);
        let index = dir.path.join("objects/index");
        let paths = dir.path.join("objects/packs");
        let path = paths.join(id.file_name());
        drop(PackStore::open(&dir.path, cfg)?);
        let start = usize::try_from(self.boundary.committed_offset)?;
        assert_eq!(self.sealed.len() - start, 14_408);
        let mut original = self.sealed[..start + cut].to_vec();
        if damaged {
            original[start + cut - 1] ^= 0x80;
        }
        fs::write(&path, &original)?;
        fs::write(paths.join(next_id.file_name()), &self.later)?;
        self.boundary.save_atomic(&index, cfg.durability)?;
        let before = PackStore::inspect_read_only(&dir.path, cfg)?;
        assert_eq!(fs::read(&path)?, original);
        assert_eq!(
            PackBoundaryRecord::load_verified(&index)?,
            Some(self.boundary)
        );
        if damaged {
            assert_eq!(
                before.health_state,
                fss_pack::PackHealthState::AmbiguousOrCorrupt,
                "cut={cut}"
            );
        } else {
            assert_eq!(
                before.health_state,
                fss_pack::PackHealthState::RecoverableInterruptedTail,
                "cut={cut}"
            );
        }
        let mut saved = None;
        for pass in 0..2 {
            let result = PackStore::open(&dir.path, cfg);
            if damaged {
                assert!(
                    matches!(result, Err(PackError::CorruptPack { .. })),
                    "cut={cut}"
                );
                assert_eq!(fs::read(&path)?, original);
                assert_eq!(
                    PackBoundaryRecord::load_verified(&index)?,
                    Some(self.boundary)
                );
                continue;
            }
            let store = result?;
            let b = PackBoundaryRecord::load_verified(&index)?.ok_or("missing recovery receipt")?;
            assert_eq!(b.state, PackBoundaryState::Sealed, "cut={cut}");
            assert_eq!(b.pack_id, id, "no transfer to the later file");
            assert!(b.generation > self.boundary.generation);
            assert_eq!(b.committed_entry_count, 276);
            assert_eq!(b.committed_offset, self.sealed.len() as u64);
            assert_eq!(b.committed_prefix_sha256, sha256(&self.sealed));
            assert_eq!(fs::read(&path)?, self.sealed);
            assert_eq!(fs::read(paths.join(next_id.file_name()))?, self.later);
            assert_eq!(
                store.recovery_report().packs.boundary_recovery_applied,
                pass == 0
            );
            if pass == 0 {
                saved = Some(b);
            } else {
                assert_eq!(Some(b), saved);
                let appended = store.append_batch(&[PackObjectInput::new(
                    PACK_KIND_RAW_PAYLOAD,
                    0,
                    b"after",
                )])?;
                assert!(appended[0].pack_id > next_id);
                assert_eq!(
                    store.read_verified(&ContentDigest::sha256(b"after"))?,
                    b"after"
                );
            }
        }
        Ok(())
    }
}

#[test]
fn exact_footers_and_corruption_at_the_million_change_offsets() -> TestResult {
    for durability in [DurabilityMode::Fsync, DurabilityMode::FullSync] {
        let cfg = PackConfig {
            durability,
            ..pack_cfg(1024 * 1024)
        };
        let mut fixtures = vec![Pair::generate(cfg)?];
        if let Some(path) = std::env::var_os("FSS_RC_T165_CAPTURE") {
            fixtures.push(Pair::captured(path.into())?);
        }
        for pair in fixtures {
            for cut in PREFIXES {
                pair.check_cut(cfg, cut, false)?;
            }
            for cut in DAMAGED {
                pair.check_cut(cfg, cut, true)?;
            }
        }
    }
    Ok(())
}

#[test]
fn seal_completion_requires_the_exact_boundary_even_on_a_cache_hit() -> TestResult {
    for durability in [DurabilityMode::Fsync, DurabilityMode::FullSync] {
        let cfg = PackConfig {
            durability,
            ..pack_cfg(1024 * 1024)
        };
        let pair = Pair::generate(cfg)?;
        for present in [true, false] {
            for case in [
                "committed",
                "intent",
                "wrong-prefix",
                "wrong-count",
                "wrong-offset",
                "damaged",
                "wrong-intent",
                "no-seal",
            ] {
                let tmp = TempTestDir::new(case)?;
                let mut b = pair.boundary;
                let path = tmp.path.join("objects/packs").join(b.pack_id.file_name());
                let index = tmp.path.join("objects/index");
                drop(PackStore::open(&tmp.path, cfg)?);
                fs::write(&path, &pair.sealed)?;
                if present {
                    PackStore::open(&tmp.path, cfg)?.save_index_snapshot()?;
                }
                let mut bytes = pair.sealed.clone();
                match case {
                    "wrong-prefix" => b.committed_prefix_sha256[0] ^= 1,
                    "wrong-count" => b.committed_entry_count += 1,
                    "wrong-offset" => {
                        b.committed_offset -= 1;
                        b.intended_end_offset -= 1;
                    }
                    "damaged" => {
                        bytes[PACK_RECORD_HEADER_LEN] ^= 1;
                        fs::write(&path, &bytes)?;
                    }
                    "intent" | "wrong-intent" | "no-seal" => {
                        let mut digest = sha256(&bytes[usize::try_from(b.committed_offset)?..]);
                        if case == "wrong-intent" {
                            digest[0] ^= 1;
                        }
                        b = PackBoundaryRecord::intent_in_flight(
                            b.pack_id,
                            b.generation,
                            b.committed_offset,
                            b.committed_prefix_sha256,
                            b.committed_entry_count,
                            bytes.len() as u64,
                            digest,
                            case != "no-seal",
                        );
                    }
                    _ => {}
                }
                b.save_atomic(&index, durability)?;
                let cache = index.join("pack-index.fssi");
                let original = fs::read(&cache).ok();
                let allow = matches!(case, "committed" | "intent");
                let report = PackStore::inspect_read_only(&tmp.path, cfg)?;
                assert_eq!(
                    report.health_state,
                    if allow {
                        fss_pack::PackHealthState::RecoverableInterruptedTail
                    } else {
                        fss_pack::PackHealthState::AmbiguousOrCorrupt
                    },
                    "{case} indexed={present}"
                );
                assert_eq!(fs::read(&cache).ok(), original);
                assert_eq!(PackBoundaryRecord::load_verified(&index)?, Some(b));
                for pass in 0..2 {
                    let result = PackStore::open(&tmp.path, cfg);
                    if allow {
                        let store = result?;
                        assert_eq!(
                            store.recovery_report().packs.boundary_recovery_applied,
                            pass == 0
                        );
                        let expected = PackBoundaryRecord::sealed(
                            b.pack_id,
                            b.generation + 1,
                            bytes.len() as u64,
                            sha256(&bytes),
                            276,
                        );
                        assert_eq!(PackBoundaryRecord::load_verified(&index)?, Some(expected));
                    } else {
                        assert!(result.is_err(), "{case} indexed={present}");
                        assert_eq!(fs::read(&cache).ok(), original);
                        assert_eq!(PackBoundaryRecord::load_verified(&index)?, Some(b));
                    }
                    assert_eq!(fs::read(&path)?, bytes);
                }
            }
        }
    }
    Ok(())
}
