#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier};

use fss_projection_store::CombinerError;

use super::super::tests::{TempDir, TestResult, assert_refused, digest, receipt};
use super::super::{Record, write_new_record};
use super::*;
use crate::storage_types::ForwardBatchFailure;

fn claim(
    store: &ForwardRequestStore,
    key: ContentDigest,
    request: ContentDigest,
) -> Result<ForwardRequestClaim<'_>, DaemonError> {
    match store.reserve(key, request)? {
        ForwardRequestReservation::Fresh(claim) => Ok(claim),
        other => panic!("expected a unique fresh attempt, received {other:?}"),
    }
}

fn before_append() -> ForwardBatchFailure {
    ForwardBatchFailure::from_combiner(CombinerError::RejectedBeforeAppend {
        source: Box::new(CombinerError::InvalidProposal("fixture missing child")),
    })
}

fn record(
    key: ContentDigest,
    request: ContentDigest,
    ordinal: u8,
    status: Status,
) -> AttemptRecord {
    AttemptRecord {
        key,
        request,
        ordinal,
        status,
    }
}

fn write_attempt(base: &Path, record: &AttemptRecord) -> Result<(), DaemonError> {
    write_new_bytes(
        &path(base, record.ordinal, record.status),
        &record.encode()?,
    )
}

#[test]
fn durable_rejection_survives_reopen_and_preserves_original_v1_records() -> TestResult {
    let dir = TempDir::new()?;
    let key = digest("retry-after-reopen");
    let request = digest("request");
    let store = ForwardRequestStore::open(&dir.0)?;
    let first = claim(&store, key, request)?;
    assert_eq!(first.ordinal, 0);
    let (base, completed) = store.paths(key)?;
    let original = fs::read(&base)?;
    first.reject_before_append(&before_append())?;
    assert_eq!(fs::read(&base)?, original);
    drop(store);

    let reopened = ForwardRequestStore::open(&dir.0)?;
    {
        let retry = claim(&reopened, key, request)?;
        assert_eq!(retry.ordinal, 1);
        // Abandoning this unique claim must not release it for a third invocation.
    }
    assert!(matches!(
        reopened.reserve(key, request)?,
        ForwardRequestReservation::Pending
    ));
    reopened.complete(key, request, receipt())?;
    assert_eq!(fs::read(&base)?, original);
    let legacy = Record::decode(&fs::read(completed)?)?;
    assert_eq!(legacy.receipt, Some(receipt()));
    drop(reopened);

    let reopened = ForwardRequestStore::open(&dir.0)?;
    let ForwardRequestReservation::Completed(replay) = reopened.reserve(key, request)? else {
        return Err("completed retry did not replay".into());
    };
    assert_eq!(
        replay,
        crate::control::ForwardBatchReceipt {
            replayed: true,
            ..receipt()
        }
    );
    assert_refused(reopened.reserve(key, digest("changed body")), CONFLICT);
    Ok(())
}

#[test]
fn unmarked_errors_never_release_a_pending_attempt() -> TestResult {
    let dir = TempDir::new()?;
    let store = ForwardRequestStore::open(&dir.0)?;
    let request = digest("request");
    for (index, error) in [
        CombinerError::InvalidProposal("not a phase proof"),
        CombinerError::QueueFull { max_pending: 1 },
        CombinerError::Cancelled,
        CombinerError::Shutdown,
        CombinerError::LockPoisoned,
        CombinerError::SinkFailure("append acknowledgement lost".to_owned()),
    ]
    .into_iter()
    .enumerate()
    {
        let key = digest(&format!("unmarked-{index}"));
        let first = claim(&store, key, request)?;
        let (base, _) = store.paths(key)?;
        let original = fs::read(&base)?;
        assert_refused(
            first.reject_before_append(&ForwardBatchFailure::from_combiner(error)),
            RECONCILE,
        );
        assert!(!path(&base, 0, Status::RejectedBeforeAppend).exists());
        let reopened = ForwardRequestStore::open(&dir.0)?;
        assert!(matches!(
            reopened.reserve(key, request)?,
            ForwardRequestReservation::Pending
        ));
        assert_eq!(fs::read(&base)?, original);
    }
    Ok(())
}

#[test]
fn concurrent_retries_have_exactly_one_dispatch_owner() -> TestResult {
    let dir = TempDir::new()?;
    let store = Arc::new(ForwardRequestStore::open(&dir.0)?);
    let key = digest("concurrent-retry");
    let request = digest("request");
    claim(&store, key, request)?.reject_before_append(&before_append())?;
    let barrier = Arc::new(Barrier::new(8));
    let owners = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    barrier.wait();
                    matches!(
                        store.reserve(key, request),
                        Ok(ForwardRequestReservation::Fresh(_))
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| usize::from(handle.join().expect("retry worker panicked")))
            .sum::<usize>()
    });
    assert_eq!(owners, 1);
    assert!(matches!(
        store.reserve(key, request)?,
        ForwardRequestReservation::Pending
    ));
    Ok(())
}

#[test]
fn stale_claim_settlement_cannot_release_a_newer_attempt() -> TestResult {
    let dir = TempDir::new()?;
    let store = ForwardRequestStore::open(&dir.0)?;
    let key = digest("stale-claim");
    let request = digest("request");
    let first = claim(&store, key, request)?;
    let (base, _) = store.paths(key)?;
    // Model a complete rejection marker whose write acknowledgement was lost.
    write_attempt(
        &base,
        &record(key, request, 0, Status::RejectedBeforeAppend),
    )?;
    let rejection = fs::read(path(&base, 0, Status::RejectedBeforeAppend))?;
    {
        let next = claim(&store, key, request)?;
        assert_eq!(next.ordinal, 1);
    }
    let pending = fs::read(path(&base, 1, Status::Reserved))?;
    first.reject_before_append(&before_append())?;
    assert_eq!(
        fs::read(path(&base, 0, Status::RejectedBeforeAppend))?,
        rejection
    );
    assert_eq!(fs::read(path(&base, 1, Status::Reserved))?, pending);
    assert!(!path(&base, 1, Status::RejectedBeforeAppend).exists());
    assert!(matches!(
        store.reserve(key, request)?,
        ForwardRequestReservation::Pending
    ));
    Ok(())
}

#[test]
fn partial_attempt_records_are_preserved_and_never_skipped() -> TestResult {
    let dir = TempDir::new()?;
    let store = ForwardRequestStore::open(&dir.0)?;
    let request = digest("request");
    for status in [Status::Reserved, Status::RejectedBeforeAppend] {
        let key = digest(&format!("partial-{status:?}"));
        let ordinal = u8::from(status == Status::Reserved);
        let bytes = record(key, request, ordinal, status).encode()?;
        let (base, _) = store.paths(key)?;
        claim(&store, key, request)?.reject_before_append(&before_append())?;
        let target = path(&base, ordinal, status);
        if status == Status::RejectedBeforeAppend {
            // Replace only test fixture bytes to explore every torn-write cut.
            fs::remove_file(&target)?;
        }
        for len in 0..bytes.len() {
            if target.exists() {
                fs::remove_file(&target)?;
            }
            write_new_bytes(&target, &bytes[..len])?;
            assert_refused(store.reserve(key, request), RECONCILE);
            assert_eq!(fs::read(&target)?, bytes[..len]);
        }
    }
    Ok(())
}

#[test]
fn rejection_preserves_partial_or_corrupt_marker_bytes() -> TestResult {
    let dir = TempDir::new()?;
    let store = ForwardRequestStore::open(&dir.0)?;
    let request = digest("request");
    for corrupted in [false, true] {
        let key = digest(&format!("rejection-corruption-{corrupted}"));
        let first = claim(&store, key, request)?;
        let (base, _) = store.paths(key)?;
        let target = path(&base, 0, Status::RejectedBeforeAppend);
        let mut bytes = record(key, request, 0, Status::RejectedBeforeAppend).encode()?;
        if corrupted {
            bytes[20] ^= 0x80;
        } else {
            bytes.truncate(17);
        }
        write_new_bytes(&target, &bytes)?;
        assert_refused(first.reject_before_append(&before_append()), RECONCILE);
        assert_refused(store.reserve(key, request), RECONCILE);
        assert_eq!(fs::read(&target)?, bytes);
        assert!(!path(&base, 1, Status::Reserved).exists());
    }
    Ok(())
}

#[test]
fn holes_and_orphans_never_mint_fresh_ownership() -> TestResult {
    let dir = TempDir::new()?;
    let store = ForwardRequestStore::open(&dir.0)?;
    let request = digest("request");
    for (index, (base_exists, base_rejected, ordinal, status)) in [
        (false, false, 0, Status::RejectedBeforeAppend),
        (false, false, 31, Status::Reserved),
        (true, true, 2, Status::Reserved),
        (true, false, 31, Status::RejectedBeforeAppend),
        (true, true, 1, Status::RejectedBeforeAppend),
    ]
    .into_iter()
    .enumerate()
    {
        let key = digest(&format!("orphan-{index}"));
        if base_exists {
            let first = claim(&store, key, request)?;
            if base_rejected {
                first.reject_before_append(&before_append())?;
            }
        }
        let (base, _) = store.paths(key)?;
        let orphan = record(key, request, ordinal, status);
        write_attempt(&base, &orphan)?;
        let target = path(&base, ordinal, status);
        let before = fs::read(&target)?;
        assert_refused(store.reserve(key, request), RECONCILE);
        assert_eq!(base.exists(), base_exists);
        assert!(!path(&base, 1, Status::Reserved).exists());
        assert_eq!(fs::read(target)?, before);
    }
    Ok(())
}

#[test]
fn retry_limit_survives_reopen_without_reset_or_wrap() -> TestResult {
    let dir = TempDir::new()?;
    let store = ForwardRequestStore::open(&dir.0)?;
    let key = digest("bounded-retries");
    let request = digest("request");
    for ordinal in 0..MAX_ATTEMPTS {
        let next = claim(&store, key, request)?;
        assert_eq!(next.ordinal, ordinal);
        next.reject_before_append(&before_append())?;
    }
    let (base, _) = store.paths(key)?;
    let first = fs::read(&base)?;
    let last = fs::read(path(&base, MAX_ATTEMPTS - 1, Status::RejectedBeforeAppend))?;
    assert!(matches!(
        store.reserve(key, request)?,
        ForwardRequestReservation::Pending
    ));
    drop(store);
    let reopened = ForwardRequestStore::open(&dir.0)?;
    assert!(matches!(
        reopened.reserve(key, request)?,
        ForwardRequestReservation::Pending
    ));
    assert_refused(reopened.reserve(key, digest("new request")), CONFLICT);
    assert_eq!(fs::read(&base)?, first);
    assert_eq!(
        fs::read(path(&base, MAX_ATTEMPTS - 1, Status::RejectedBeforeAppend))?,
        last
    );
    assert!(!path(&base, MAX_ATTEMPTS, Status::Reserved).exists());
    // An exact proven canonical receipt can still settle a fully exhausted request.
    reopened.complete(key, request, receipt())?;
    assert!(matches!(
        reopened.reserve(key, request)?,
        ForwardRequestReservation::Completed(_)
    ));
    Ok(())
}

#[test]
fn attempt_identity_position_and_lifecycle_cannot_be_rebound() -> TestResult {
    let dir = TempDir::new()?;
    let store = ForwardRequestStore::open(&dir.0)?;
    let request = digest("request");
    for index in 0..4 {
        let key = digest(&format!("wrong-attempt-{index}"));
        claim(&store, key, request)?.reject_before_append(&before_append())?;
        let (base, _) = store.paths(key)?;
        let mut wrong = record(key, request, 1, Status::Reserved);
        let expected = match index {
            0 => {
                wrong.key = digest("another key");
                CONFLICT
            }
            1 => {
                wrong.request = digest("another request");
                CONFLICT
            }
            2 => {
                wrong.ordinal = 2;
                RECONCILE
            }
            _ => {
                wrong.status = Status::RejectedBeforeAppend;
                RECONCILE
            }
        };
        let target = path(&base, 1, Status::Reserved);
        let bytes = wrong.encode()?;
        write_new_bytes(&target, &bytes)?;
        assert_refused(store.reserve(key, request), expected);
        assert_eq!(fs::read(&target)?, bytes);
    }
    Ok(())
}

#[test]
fn rejection_revalidates_its_reservation_and_closed_prefix() -> TestResult {
    let dir = TempDir::new()?;
    let store = ForwardRequestStore::open(&dir.0)?;
    let request = digest("request");
    for remove_predecessor in [false, true] {
        let key = digest(&format!("lost-reservation-{remove_predecessor}"));
        claim(&store, key, request)?.reject_before_append(&before_append())?;
        let second = claim(&store, key, request)?;
        let (base, _) = store.paths(key)?;
        let lost = if remove_predecessor {
            path(&base, 0, Status::RejectedBeforeAppend)
        } else {
            path(&base, 1, Status::Reserved)
        };
        fs::remove_file(lost)?;
        assert_refused(second.reject_before_append(&before_append()), RECONCILE);
        assert!(!path(&base, 1, Status::RejectedBeforeAppend).exists());
    }
    let key = digest("changed-original");
    let first = claim(&store, key, request)?;
    let (base, _) = store.paths(key)?;
    fs::remove_file(&base)?;
    write_new_record(
        &base,
        &Record {
            key,
            request: digest("different"),
            receipt: None,
        },
    )?;
    assert_refused(first.reject_before_append(&before_append()), CONFLICT);
    assert!(!path(&base, 0, Status::RejectedBeforeAppend).exists());
    Ok(())
}

#[test]
fn completion_uncertainty_prevents_rejection_and_preserves_bytes() -> TestResult {
    let dir = TempDir::new()?;
    let store = ForwardRequestStore::open(&dir.0)?;
    let request = digest("request");
    for cut in [0, 1, 17, usize::MAX] {
        let key = digest(&format!("completion-cut-{cut}"));
        let first = claim(&store, key, request)?;
        let (base, completed) = store.paths(key)?;
        let mut bytes = Record {
            key,
            request,
            receipt: Some(receipt()),
        }
        .encode()?;
        if cut == usize::MAX {
            bytes[20] ^= 0x80;
        } else {
            bytes.truncate(cut);
        }
        write_new_bytes(&completed, &bytes)?;
        assert_refused(first.reject_before_append(&before_append()), RECONCILE);
        assert_refused(store.reserve(key, request), RECONCILE);
        assert!(!path(&base, 0, Status::RejectedBeforeAppend).exists());
        assert_eq!(fs::read(completed)?, bytes);
    }
    Ok(())
}

#[test]
fn valid_completion_wins_before_after_and_during_rejection() -> TestResult {
    let dir = TempDir::new()?;
    let store = ForwardRequestStore::open(&dir.0)?;
    let request = digest("request");
    for complete_first in [false, true] {
        let key = digest(&format!("complete-first-{complete_first}"));
        let first = claim(&store, key, request)?;
        if complete_first {
            store.complete(key, request, receipt())?;
            assert_refused(first.reject_before_append(&before_append()), RECONCILE);
        } else {
            first.reject_before_append(&before_append())?;
            store.complete(key, request, receipt())?;
        }
        let (base, _) = store.paths(key)?;
        // The exact terminal receipt takes precedence over even an unusable retry suffix.
        write_new_bytes(&path(&base, 31, Status::Reserved), b"torn future record")?;
        assert!(matches!(
            store.reserve(key, request)?,
            ForwardRequestReservation::Completed(_)
        ));
        assert!(!path(&base, 1, Status::Reserved).exists());
    }
    let key = digest("concurrent-completion");
    let first = claim(&store, key, request)?;
    let barrier = Barrier::new(2);
    std::thread::scope(|scope| {
        let rejection = scope.spawn(|| {
            barrier.wait();
            first.reject_before_append(&before_append())
        });
        barrier.wait();
        store.complete(key, request, receipt())?;
        // Either order is safe: a completed reservation cannot become a new dispatch.
        let _ = rejection.join().expect("rejection worker panicked");
        Ok::<(), DaemonError>(())
    })?;
    let ForwardRequestReservation::Completed(replay) = store.reserve(key, request)? else {
        return Err("racing completion lost its exact receipt".into());
    };
    assert_eq!(replay.commit_sequence, receipt().commit_sequence);
    assert_eq!(replay.history_root, receipt().history_root);
    assert_eq!(replay.state_root, receipt().state_root);
    Ok(())
}

#[test]
fn canonical_attempt_decoder_checks_tags_bounds_and_trailing_bytes() -> TestResult {
    let canonical = record(digest("codec-key"), digest("request"), 1, Status::Reserved).encode()?;
    assert_eq!(AttemptRecord::decode(&canonical)?.encode()?, canonical);
    let body = &canonical[..canonical.len() - 32];
    for (ordinal, tag, trailing) in [(32, 1, false), (0, 1, false), (1, 0, false), (1, 2, true)] {
        let mut mutated = body.to_vec();
        let len = mutated.len();
        mutated[len - 2] = ordinal;
        mutated[len - 1] = tag;
        if trailing {
            mutated.push(0);
        }
        let checksum = ContentDigest::sha256(&mutated);
        mutated.extend_from_slice(&checksum.bytes());
        assert_refused(AttemptRecord::decode(&mutated), RECONCILE);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn attempt_files_reject_symlinks_and_public_permissions() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = TempDir::new()?;
    let store = ForwardRequestStore::open(&dir.0)?;
    let key = digest("private-attempt");
    let request = digest("request");
    claim(&store, key, request)?.reject_before_append(&before_append())?;
    let second = claim(&store, key, request)?;
    let (base, _) = store.paths(key)?;
    let pending = path(&base, 1, Status::Reserved);
    fs::set_permissions(&pending, fs::Permissions::from_mode(0o644))?;
    assert_refused(second.reject_before_append(&before_append()), RECONCILE);
    assert_refused(store.reserve(key, request), RECONCILE);

    let key = digest("symlink-rejection");
    let first = claim(&store, key, request)?;
    let (base, _) = store.paths(key)?;
    let outside = dir.0.join("outside-marker");
    let bytes = record(key, request, 0, Status::RejectedBeforeAppend).encode()?;
    write_new_bytes(&outside, &bytes)?;
    symlink(&outside, path(&base, 0, Status::RejectedBeforeAppend))?;
    assert_refused(first.reject_before_append(&before_append()), RECONCILE);
    assert_refused(store.reserve(key, request), RECONCILE);
    assert_eq!(fs::read(outside)?, bytes);
    Ok(())
}
