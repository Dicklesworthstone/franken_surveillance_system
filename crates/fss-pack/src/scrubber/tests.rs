#![forbid(unsafe_code)]
//! Streaming scrubber regressions: bounded I/O, independent format oracle, corruption,
//! resumable cancellation, stable file identity, and final inventory observations.

use std::cell::Cell;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{Sha256Hasher, TimestampNs};

use super::{BackgroundScrubber, PackScan, PassState, ScrubBudget, ScrubFailureKind, ScrubVerdict};
use crate::error::{PackError, PackIoOperation};
use crate::format::{
    PACK_FOOTER_ENTRY_LEN, PACK_FOOTER_PREFIX_LEN, PACK_KIND_RAW_PAYLOAD, PACK_RECORD_HEADER_LEN,
    PACK_RECORD_OVERHEAD_LEN, PackFooterEntry, PackId, PackObjectInput, encode_record_into,
    encode_sealed_footer,
};
use crate::packfile::{PackConfig, verify_sealed_pack_bytes};
use crate::store::PackStore;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const TEST_PACK: PackId = PackId::new(1, 1);
static DIRECTORY_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> TestResult<Self> {
        let ordinal = DIRECTORY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fss-streaming-scrub-{label}-{}-{ordinal}",
            std::process::id(),
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn store(label: &str) -> TestResult<(TestDirectory, PackStore)> {
    let directory = TestDirectory::new(label)?;
    let store = PackStore::open(
        &directory.0,
        PackConfig {
            target_pack_bytes: 1024 * 1024,
            max_open_packs: 4,
            ..PackConfig::default()
        },
    )?;
    Ok((directory, store))
}

fn append_sealed(store: &PackStore, payload: &[u8]) -> TestResult<PackId> {
    let locations =
        store.append_batch(&[PackObjectInput::new(PACK_KIND_RAW_PAYLOAD, 0, payload)])?;
    let pack_id = locations
        .first()
        .ok_or("append produced no location")?
        .pack_id;
    assert!(store.seal_active_pack()?.is_some());
    Ok(pack_id)
}

fn full_budget() -> ScrubBudget {
    ScrubBudget {
        max_bytes: 1024 * 1024,
        max_packs: 8,
        max_objects: 128,
    }
}

fn fixture(payloads: &[Vec<u8>]) -> TestResult<(Vec<u8>, Vec<PackFooterEntry>, usize)> {
    let mut bytes = Vec::new();
    let mut entries = Vec::new();
    for (index, payload) in payloads.iter().enumerate() {
        let mut payload_hash = Sha256Hasher::new();
        payload_hash.update(payload);
        let sha256 = payload_hash.finalize()?;
        let entry = PackFooterEntry {
            sha256,
            offset: bytes.len() as u64,
            len: payload.len() as u64,
            kind: PACK_KIND_RAW_PAYLOAD,
            flags: index as u16,
        };
        encode_record_into(entry.flags, entry.kind, sha256, payload, &mut bytes);
        entries.push(entry);
    }
    let footer_offset = bytes.len();
    let mut whole_hash = Sha256Hasher::new();
    whole_hash.update(&bytes);
    let (footer, _) = encode_sealed_footer(&entries, footer_offset as u64, whole_hash)?;
    bytes.extend_from_slice(&footer);
    Ok((bytes, entries, footer_offset))
}

fn rehash(bytes: &mut [u8]) -> TestResult {
    let digest_offset = bytes.len().checked_sub(36).ok_or("missing pack tail")?;
    let mut hasher = Sha256Hasher::new();
    hasher.update(&bytes[..digest_offset]);
    let digest = hasher.finalize()?;
    bytes[digest_offset..digest_offset + 32].copy_from_slice(&digest);
    Ok(())
}

struct ScanResult {
    failed: bool,
    charged_bytes: u64,
    verified_objects: u64,
    verified_bytes: u64,
    findings: Vec<super::ScrubFinding>,
}

fn scan_bytes(bytes: &[u8], max_bytes: u64, max_objects: u64) -> TestResult<ScanResult> {
    let budget = ScrubBudget {
        max_bytes,
        max_packs: 1,
        max_objects,
    };
    let mut scan = PackScan::new(TEST_PACK, bytes.len() as u64);
    let mut requested_bytes = 0_u64;
    let mut verified_objects = 0;
    let mut verified_bytes = 0;
    let mut findings = Vec::new();
    // One-byte budgets must still finish: the bound also allows metadata-only transitions.
    for _ in 0..bytes.len().saturating_mul(3).saturating_add(32) {
        let mut pass = PassState::default();
        let before = requested_bytes;
        let complete = scan.advance(
            &mut |offset, output| {
                assert_eq!(
                    offset, requested_bytes,
                    "scrubber reread or skipped physical bytes"
                );
                let offset = usize::try_from(offset).map_err(|_| PackError::ArithmeticOverflow)?;
                let end = offset
                    .checked_add(output.len())
                    .ok_or(PackError::ArithmeticOverflow)?;
                let input = bytes
                    .get(offset..end)
                    .ok_or(PackError::ArithmeticOverflow)?;
                output.copy_from_slice(input);
                requested_bytes += output.len() as u64;
                Ok(())
            },
            budget,
            &mut pass,
            &mut || Ok(()),
        )?;
        assert_eq!(pass.work.charged_bytes, requested_bytes - before);
        assert!(pass.work.charged_bytes <= max_bytes);
        assert!(pass.work.charged_objects <= max_objects);
        verified_objects += pass.verified_objects;
        verified_bytes += pass.verified_bytes;
        findings.extend(pass.findings);
        if complete {
            return Ok(ScanResult {
                failed: scan.failed(),
                charged_bytes: requested_bytes,
                verified_objects,
                verified_bytes,
                findings,
            });
        }
    }
    Err("streaming scrubber did not make bounded progress".into())
}

#[test]
fn every_record_and_footer_boundary_resumes_under_tiny_budgets() -> TestResult {
    let payloads = vec![Vec::new(), vec![0x5a; 513], vec![0x41; 5], vec![0xe1; 128]];
    let (bytes, entries, _) = fixture(&payloads)?;
    assert_eq!(
        verify_sealed_pack_bytes(TEST_PACK, &bytes)?.entries.len(),
        entries.len()
    );
    let object_bytes: u64 = entries
        .iter()
        .map(|entry| entry.len + PACK_RECORD_OVERHEAD_LEN as u64)
        .sum();
    for max_bytes in [
        1,
        2,
        3,
        4,
        7,
        43,
        49,
        50,
        51,
        52,
        53,
        54,
        55,
        64,
        255,
        4096,
        u64::MAX,
    ] {
        for max_objects in [1, 2, 64] {
            let result = scan_bytes(&bytes, max_bytes, max_objects)?;
            assert!(
                !result.failed,
                "budgets {max_bytes}/{max_objects}: {:?}",
                result.findings
            );
            assert!(result.findings.is_empty());
            assert_eq!(result.charged_bytes, bytes.len() as u64);
            assert_eq!(result.verified_objects, entries.len() as u64);
            assert_eq!(result.verified_bytes, object_bytes);
        }
    }
    Ok(())
}

#[test]
fn footer_metadata_must_match_physical_records_even_with_valid_whole_pack_hash() -> TestResult {
    let (original, _, footer_offset) = fixture(&[vec![0x11; 17], vec![0x22; 19]])?;
    let entry = footer_offset + PACK_FOOTER_PREFIX_LEN;
    // Independently change digest, offset, payload length, kind, and flags, then recompute
    // the whole-pack hash. Cryptographic self-consistency cannot excuse a false inventory.
    for field in [0, 32, 40, 48, 50] {
        let mut bytes = original.clone();
        bytes[entry + field] ^= 1;
        rehash(&mut bytes)?;
        assert!(verify_sealed_pack_bytes(TEST_PACK, &bytes).is_err());
        let result = scan_bytes(&bytes, 7, 1)?;
        assert!(result.failed);
        assert!(
            result
                .findings
                .iter()
                .any(|finding| finding.kind == ScrubFailureKind::CorruptFooter)
        );
        assert!(
            !result
                .findings
                .iter()
                .any(|finding| finding.kind == ScrubFailureKind::WholePackDigestMismatch)
        );
    }
    Ok(())
}

#[test]
fn footer_inventory_rejects_duplicates_reordering_and_omitted_records() -> TestResult {
    let (original, _, footer_offset) = fixture(&[vec![0x11; 17], vec![0x22; 19]])?;
    let first = footer_offset + PACK_FOOTER_PREFIX_LEN;
    for mutation in 0..4 {
        let mut bytes = original.clone();
        match mutation {
            0 => bytes.copy_within(
                first..first + PACK_FOOTER_ENTRY_LEN,
                first + PACK_FOOTER_ENTRY_LEN,
            ),
            1 => {
                for index in 0..PACK_FOOTER_ENTRY_LEN {
                    bytes.swap(first + index, first + PACK_FOOTER_ENTRY_LEN + index);
                }
            }
            2 => {
                drop(bytes.drain(first..first + PACK_FOOTER_ENTRY_LEN));
                bytes[footer_offset + 4..footer_offset + 12].copy_from_slice(&1_u64.to_be_bytes());
            }
            _ => bytes[footer_offset + 4..footer_offset + 12]
                .copy_from_slice(&u64::MAX.to_be_bytes()),
        }
        rehash(&mut bytes)?;
        assert!(verify_sealed_pack_bytes(TEST_PACK, &bytes).is_err());
        let result = scan_bytes(&bytes, 13, 1)?;
        assert!(result.failed);
        assert!(
            result
                .findings
                .iter()
                .any(|finding| finding.kind == ScrubFailureKind::CorruptFooter)
        );
    }
    Ok(())
}

#[test]
fn footer_tail_and_whole_pack_hash_are_verified_across_one_byte_passes() -> TestResult {
    let (original, _, _) = fixture(&[vec![0x37; 83]])?;
    for (offset, expected) in [
        (original.len() - 1, ScrubFailureKind::CorruptFooter),
        (original.len() - 44, ScrubFailureKind::CorruptFooter),
        (
            original.len() - 36,
            ScrubFailureKind::WholePackDigestMismatch,
        ),
    ] {
        let mut bytes = original.clone();
        bytes[offset] ^= 1;
        let result = scan_bytes(&bytes, 1, 1)?;
        assert!(result.failed);
        assert!(
            result
                .findings
                .iter()
                .any(|finding| finding.kind == expected)
        );
    }
    let mut bytes = original;
    bytes[PACK_RECORD_HEADER_LEN + 3] ^= 1;
    let result = scan_bytes(&bytes, 1, 1)?;
    assert!(result.failed);
    assert_eq!(result.verified_objects, 0);
    assert_eq!(result.charged_bytes, bytes.len() as u64);
    for kind in [
        ScrubFailureKind::CrcMismatch,
        ScrubFailureKind::ObjectDigestMismatch,
        ScrubFailureKind::WholePackDigestMismatch,
    ] {
        assert!(result.findings.iter().any(|finding| finding.kind == kind));
    }
    Ok(())
}

#[test]
fn every_truncation_fails_closed_without_out_of_bounds_reads() -> TestResult {
    let (bytes, _, _) = fixture(&[vec![0x13; 9], vec![0x24; 11]])?;
    for length in 0..bytes.len() {
        let truncated = &bytes[..length];
        assert!(verify_sealed_pack_bytes(TEST_PACK, truncated).is_err());
        let result = scan_bytes(truncated, 7, 1)?;
        assert!(result.failed, "accepted truncation at {length}");
        assert!(!result.findings.is_empty());
        assert!(result.charged_bytes <= length as u64);
    }
    Ok(())
}

#[test]
fn unsuccessful_reads_spend_their_entire_reserved_allowance() -> TestResult {
    let (bytes, _, _) = fixture(&[vec![0x71; 4096]])?;
    for (failed_call, expected_charge) in [(0, 4), (1, 50), (2, 101)] {
        let mut scan = PackScan::new(TEST_PACK, bytes.len() as u64);
        let mut pass = PassState::default();
        let mut calls = 0;
        let complete = scan.advance(
            &mut |offset, output| {
                let current = calls;
                calls += 1;
                if current == failed_call {
                    return Err(PackError::io(
                        PackIoOperation::Read,
                        std::io::Error::other("injected read failure"),
                    ));
                }
                let start = offset as usize;
                output.copy_from_slice(&bytes[start..start + output.len()]);
                Ok(())
            },
            ScrubBudget {
                max_bytes: 101,
                max_packs: 1,
                max_objects: 1,
            },
            &mut pass,
            &mut || Ok(()),
        )?;
        assert!(complete);
        assert!(scan.failed());
        assert_eq!(pass.work.charged_bytes, expected_charge);
        assert_eq!(pass.work.charged_objects, 1);
        assert_eq!(pass.verified_objects, 0);
        assert_eq!(calls, failed_call + 1);
        assert_eq!(pass.findings.len(), 1);
        assert_eq!(pass.findings[0].kind, ScrubFailureKind::IoError);
    }
    Ok(())
}

#[test]
fn cancellation_preserves_partial_header_and_hash_progress() -> TestResult {
    let (bytes, _, _) = fixture(&[vec![0x53; 4096]])?;
    let mut scan = PackScan::new(TEST_PACK, bytes.len() as u64);
    let mut pass = PassState::default();
    let mut checkpoints = 0;
    let mut read_bytes = 0;
    let result = scan.advance(
        &mut |offset, output| {
            assert_eq!(offset, read_bytes);
            output.copy_from_slice(&bytes[offset as usize..offset as usize + output.len()]);
            read_bytes += output.len() as u64;
            Ok(())
        },
        full_budget(),
        &mut pass,
        &mut || {
            checkpoints += 1;
            if checkpoints == 3 {
                Err(PackError::Cancelled)
            } else {
                Ok(())
            }
        },
    );
    assert!(matches!(result, Err(PackError::Cancelled)));
    assert_eq!(read_bytes, 4);
    assert_eq!(pass.work.charged_bytes, 4);
    let mut resumed = PassState::default();
    assert!(scan.advance(
        &mut |offset, output| {
            assert_eq!(offset, read_bytes);
            output.copy_from_slice(&bytes[offset as usize..offset as usize + output.len()]);
            read_bytes += output.len() as u64;
            Ok(())
        },
        full_budget(),
        &mut resumed,
        &mut || Ok(()),
    )?);
    assert!(!scan.failed());
    assert_eq!(read_bytes, bytes.len() as u64);
    assert_eq!(
        pass.work.charged_bytes + resumed.work.charged_bytes,
        read_bytes
    );
    assert_eq!(resumed.verified_objects, 1);
    Ok(())
}

#[test]
fn store_passes_finish_large_objects_and_footer_without_hidden_reads() -> TestResult {
    let (_directory, store) = store("bounded")?;
    let payloads: Vec<Vec<u8>> = (0_u8..10)
        .map(|tag| vec![tag; if tag == 0 { 4097 } else { 17 }])
        .collect();
    let inputs: Vec<_> = payloads
        .iter()
        .map(|payload| PackObjectInput::new(PACK_KIND_RAW_PAYLOAD, 0, payload))
        .collect();
    let locations = store.append_batch(&inputs)?;
    assert!(store.seal_active_pack()?.is_some());
    let pack_id = locations[0].pack_id;
    let file_len = fs::metadata(store.packs_dir().join(pack_id.file_name()))?.len();
    let budget = ScrubBudget {
        max_bytes: 127,
        max_packs: 1,
        max_objects: 1,
    };
    let mut scrubber = BackgroundScrubber::new();
    let mut bytes = 0;
    let mut objects = 0;
    for tick in 0..512 {
        let report = scrubber.scrub_pass(&store, budget, TimestampNs(tick))?;
        report.verify_digest()?;
        let work = scrubber.last_pass_work();
        assert!(work.charged_bytes <= budget.max_bytes);
        assert!(work.charged_objects <= budget.max_objects);
        assert_eq!(work.examined_packs, 1);
        bytes += work.charged_bytes;
        objects += report.verified_objects;
        if report.cycle_completed {
            assert_eq!(report.verdict, ScrubVerdict::Clean);
            assert_eq!(report.verified_packs, 1);
            assert_eq!(report.verified_fraction_ppm, 1_000_000);
            assert_eq!(bytes, file_len);
            assert_eq!(objects, payloads.len() as u64);
            return Ok(());
        }
        assert_eq!(report.verdict, ScrubVerdict::Degraded);
    }
    Err("large record or footer stalled despite a nonzero budget".into())
}

#[test]
fn corruption_remains_failed_after_yields_and_later_clean_packs() -> TestResult {
    let (_directory, store) = store("persistent-defect")?;
    let corrupt = append_sealed(&store, &[0x11; 64])?;
    append_sealed(&store, &[0x22; 64])?;
    let path = store.packs_dir().join(corrupt.file_name());
    let mut bytes = fs::read(&path)?;
    bytes[PACK_RECORD_HEADER_LEN + 1] ^= 1;
    fs::write(path, bytes)?;
    let mut scrubber = BackgroundScrubber::new();
    let first = scrubber.scrub_pass(
        &store,
        ScrubBudget {
            max_bytes: (64 + PACK_RECORD_OVERHEAD_LEN) as u64,
            max_packs: 1,
            max_objects: 1,
        },
        TimestampNs(1),
    )?;
    assert_eq!(first.verdict, ScrubVerdict::Failed);
    assert!(!first.cycle_completed);
    for tick in 2..128 {
        let report = scrubber.scrub_pass(
            &store,
            ScrubBudget {
                max_bytes: 71,
                max_packs: 1,
                max_objects: 1,
            },
            TimestampNs(tick),
        )?;
        report.verify_digest()?;
        assert_eq!(report.verdict, ScrubVerdict::Failed);
        assert!(report.requires_obligation);
        assert!(!report.findings.is_empty());
        if report.cycle_completed {
            assert_eq!(report.verified_fraction_ppm, 500_000);
            assert_eq!(scrubber.cursor().completed_cycles, 1);
            return Ok(());
        }
    }
    Err("failed sweep did not finish".into())
}

#[test]
fn missing_packs_consume_pack_budget_and_remain_visible_at_sweep_completion() -> TestResult {
    let (_directory, store) = store("missing")?;
    let first = append_sealed(&store, &[0x11; 64])?;
    let second = append_sealed(&store, &[0x22; 64])?;
    append_sealed(&store, &[0x33; 64])?;
    fs::remove_file(store.packs_dir().join(first.file_name()))?;
    fs::remove_file(store.packs_dir().join(second.file_name()))?;
    let mut scrubber = BackgroundScrubber::new();
    let budget = ScrubBudget {
        max_packs: 1,
        ..full_budget()
    };
    for (tick, expected_missing) in [(1, first), (2, second)] {
        let report = scrubber.scrub_pass(&store, budget, TimestampNs(tick))?;
        assert_eq!(report.verdict, ScrubVerdict::Failed);
        assert!(!report.cycle_completed);
        assert_eq!(report.missing_packs, vec![expected_missing]);
        assert_eq!(scrubber.last_pass_work().examined_packs, 1);
        assert_eq!(scrubber.last_pass_work().charged_bytes, 0);
    }
    let last = scrubber.scrub_pass(&store, budget, TimestampNs(3))?;
    assert!(last.cycle_completed);
    assert_eq!(last.verdict, ScrubVerdict::Failed);
    assert_eq!(last.missing_packs, vec![first]);
    assert_eq!(last.verified_packs, 1);
    last.verify_digest()?;
    Ok(())
}

#[test]
fn inventory_growth_degrades_the_current_sweep_then_verifies_on_the_next() -> TestResult {
    let (_directory, store) = store("inventory-growth")?;
    append_sealed(&store, &[0x11; 64])?;
    append_sealed(&store, &[0x22; 64])?;
    let mut scrubber = BackgroundScrubber::new();
    let budget = ScrubBudget {
        max_packs: 1,
        ..full_budget()
    };
    let first = scrubber.scrub_pass(&store, budget, TimestampNs(1))?;
    assert_eq!(first.verified_fraction_ppm, 500_000);
    append_sealed(&store, &[0x33; 64])?;
    let last = scrubber.scrub_pass(&store, budget, TimestampNs(2))?;
    assert!(last.cycle_completed);
    assert_eq!(last.verdict, ScrubVerdict::Degraded);
    assert_eq!(last.verified_fraction_ppm, 0);
    assert_eq!(last.total_sealed_packs, 3);
    let next = scrubber.scrub_pass(&store, full_budget(), TimestampNs(3))?;
    assert_eq!(next.cycle_number, 2);
    assert_eq!(next.verdict, ScrubVerdict::Clean);
    assert_eq!(next.verified_packs, 3);
    Ok(())
}

fn completion_checkpoint_count(store: &PackStore) -> TestResult<usize> {
    let mut count = 0;
    let report = BackgroundScrubber::new().scrub_pass_inner(
        store,
        full_budget(),
        TimestampNs(1),
        &mut || {
            count += 1;
            Ok(())
        },
    )?;
    assert_eq!(report.verdict, ScrubVerdict::Clean);
    assert!(count >= 4);
    Ok(count)
}

#[test]
fn inventory_drift_at_the_final_observation_cannot_publish_clean() -> TestResult {
    let (_directory, store) = store("final-inventory")?;
    append_sealed(&store, &[0x11; 64])?;
    let checkpoints = completion_checkpoint_count(&store)?;
    let mut count = 0;
    let report = BackgroundScrubber::new().scrub_pass_inner(
        &store,
        full_budget(),
        TimestampNs(2),
        &mut || {
            count += 1;
            if count == checkpoints - 1 {
                store.append_batch(&[PackObjectInput::new(
                    PACK_KIND_RAW_PAYLOAD,
                    0,
                    &[0x22; 64],
                )])?;
                store.seal_active_pack()?;
            }
            Ok(())
        },
    )?;
    assert_eq!(count, checkpoints);
    assert!(report.cycle_completed);
    assert_eq!(report.verdict, ScrubVerdict::Degraded);
    assert_eq!(report.total_sealed_packs, 2);
    assert_eq!(report.verified_fraction_ppm, 0);
    report.verify_digest()?;
    Ok(())
}

#[test]
fn final_cancellation_refuses_receipt_and_preserves_completed_work() -> TestResult {
    let (_directory, store) = store("final-cancel")?;
    let pack_id = append_sealed(&store, &[0x11; 64])?;
    let file_len = fs::metadata(store.packs_dir().join(pack_id.file_name()))?.len();
    let checkpoints = completion_checkpoint_count(&store)?;
    let mut count = 0;
    let mut scrubber = BackgroundScrubber::new();
    let result = scrubber.scrub_pass_inner(&store, full_budget(), TimestampNs(2), &mut || {
        count += 1;
        if count == checkpoints {
            Err(PackError::Cancelled)
        } else {
            Ok(())
        }
    });
    assert!(matches!(result, Err(PackError::Cancelled)));
    assert_eq!(scrubber.last_pass_work().charged_bytes, file_len);
    assert_eq!(scrubber.cursor().completed_cycles, 0);
    let resumed = scrubber.scrub_pass(&store, full_budget(), TimestampNs(3))?;
    assert_eq!(resumed.verdict, ScrubVerdict::Clean);
    assert_eq!(scrubber.last_pass_work().charged_bytes, 0);
    assert_eq!(scrubber.cursor().completed_cycles, 1);
    Ok(())
}

#[test]
fn changed_file_between_passes_cannot_mix_old_and_new_hash_state() -> TestResult {
    let (_directory, store) = store("changed-file")?;
    let pack_id = append_sealed(&store, &[0x11; 64])?;
    let path = store.packs_dir().join(pack_id.file_name());
    let mut scrubber = BackgroundScrubber::new();
    let first = scrubber.scrub_pass(
        &store,
        ScrubBudget {
            max_bytes: 7,
            ..full_budget()
        },
        TimestampNs(1),
    )?;
    assert_eq!(first.verdict, ScrubVerdict::Degraded);
    let replacement = path.with_extension("replacement");
    fs::copy(&path, &replacement)?;
    fs::rename(&replacement, &path)?;
    let report = scrubber.scrub_pass(&store, full_budget(), TimestampNs(2))?;
    assert_eq!(report.verdict, ScrubVerdict::Failed);
    assert_eq!(report.verified_packs, 0);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.kind == ScrubFailureKind::IoError)
    );
    Ok(())
}

#[test]
fn unlink_at_the_final_file_observation_cannot_publish_clean() -> TestResult {
    let (_directory, store) = store("final-unlink")?;
    let pack_id = append_sealed(&store, &[0x11; 64])?;
    let checkpoints = completion_checkpoint_count(&store)?;
    let path = store.packs_dir().join(pack_id.file_name());
    let mut count = 0;
    let report = BackgroundScrubber::new().scrub_pass_inner(
        &store,
        full_budget(),
        TimestampNs(2),
        &mut || {
            count += 1;
            if count == checkpoints - 3 {
                fs::remove_file(&path)
                    .map_err(|error| PackError::io(PackIoOperation::Metadata, error))?;
            }
            Ok(())
        },
    )?;
    assert_eq!(report.verdict, ScrubVerdict::Failed);
    assert_eq!(report.verified_packs, 0);
    assert!(report.requires_obligation);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.kind == ScrubFailureKind::IoError)
    );
    Ok(())
}

#[test]
fn cursor_cannot_resume_against_another_store_without_reset() -> TestResult {
    let (_first_directory, first_store) = store("scope-first")?;
    let (_second_directory, second_store) = store("scope-second")?;
    append_sealed(&first_store, &[0x11; 64])?;
    append_sealed(&second_store, &[0x22; 64])?;
    let mut scrubber = BackgroundScrubber::new();
    scrubber.scrub_pass(
        &first_store,
        ScrubBudget {
            max_bytes: 1,
            ..full_budget()
        },
        TimestampNs(1),
    )?;
    assert!(matches!(
        scrubber.scrub_pass(&second_store, full_budget(), TimestampNs(2)),
        Err(PackError::InvalidConfig { .. }),
    ));
    scrubber.reset_cycle();
    assert_eq!(
        scrubber
            .scrub_pass(&second_store, full_budget(), TimestampNs(3))?
            .verdict,
        ScrubVerdict::Clean
    );
    Ok(())
}

#[test]
fn payload_cancellation_stops_at_a_bounded_chunk_and_resumes_without_rereads() -> TestResult {
    let (bytes, _, _) = fixture(&[vec![0x39; 3 * 64 * 1024]])?;
    let mut scan = PackScan::new(TEST_PACK, bytes.len() as u64);
    let read_bytes = Cell::new(0_u64);
    let cancellation_boundary = PACK_RECORD_HEADER_LEN as u64 + 64 * 1024;
    let mut pass = PassState::default();
    let result = scan.advance(
        &mut |offset, output| {
            assert_eq!(offset, read_bytes.get());
            output.copy_from_slice(&bytes[offset as usize..offset as usize + output.len()]);
            read_bytes.set(read_bytes.get() + output.len() as u64);
            Ok(())
        },
        full_budget(),
        &mut pass,
        &mut || {
            if read_bytes.get() >= cancellation_boundary {
                Err(PackError::Cancelled)
            } else {
                Ok(())
            }
        },
    );
    assert!(matches!(result, Err(PackError::Cancelled)));
    assert_eq!(read_bytes.get(), cancellation_boundary);
    assert_eq!(pass.work.charged_bytes, cancellation_boundary);
    assert_eq!(pass.verified_objects, 0);
    let mut resumed = PassState::default();
    assert!(scan.advance(
        &mut |offset, output| {
            assert_eq!(offset, read_bytes.get());
            output.copy_from_slice(&bytes[offset as usize..offset as usize + output.len()]);
            read_bytes.set(read_bytes.get() + output.len() as u64);
            Ok(())
        },
        full_budget(),
        &mut resumed,
        &mut || Ok(()),
    )?);
    assert!(!scan.failed());
    assert_eq!(read_bytes.get(), bytes.len() as u64);
    assert_eq!(
        pass.work.charged_bytes + resumed.work.charged_bytes,
        read_bytes.get()
    );
    assert_eq!(resumed.verified_objects, 1);
    Ok(())
}
