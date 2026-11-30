#![forbid(unsafe_code)]
//! Selecting retained bytes by sequence must preserve the bounded receipt-proof contract.

use super::*;

use fss_ledger::{
    EPOCH_HEADER_LEN, EPOCH_RECORD_HEADER_LEN, ReceiptProofBudget, ReceiptProofResource,
    epoch_file_path,
};

fn open_segmented(dir: &TempDir, batches: u64) -> Result<MerkleEpochLedger, EpochLedgerError> {
    MerkleEpochLedger::open(
        dir.0.join("ledger"),
        "site:exact-batch",
        EpochLedgerConfig {
            max_batches_per_epoch: batches,
            checkpoint_stride: 1,
            ..EpochLedgerConfig::default()
        },
        IncompleteTailPolicy::Reject,
    )
}

fn epoch_path(dir: &TempDir, epoch: u64) -> PathBuf {
    epoch_file_path(&dir.0.join("ledger/epochs"), epoch)
}

#[test]
fn lookup_returns_original_batch_after_rollover_reopen_and_supersession() -> TestResult {
    let dir = TempDir::new()?;
    let mut ledger = open_segmented(&dir, 1)?;
    let prefix = prepare(&ledger, "lookup-prefix")?;
    ledger.append_batch(prefix)?;
    let target = prepare(&ledger, "lookup-original")?;
    let original = ledger.append_batch(target.clone())?;

    // The same payload now belongs to a newer generation. Selecting sequence two
    // must retain the original object identity and generation instead of synthesizing it.
    let mut replacement = target.deltas[0].clone();
    replacement.delta_id = "delta:exact:lookup-replacement".to_owned();
    replacement.prior_generation = Some(1);
    replacement.new_generation = 2;
    let head = ledger.prepare_batch(
        BatchId::parse("batch:exact:lookup-replacement")?,
        vec![replacement.clone()],
        [replacement.payload_digest],
    )?;
    let latest = ledger.append_batch(head.clone())?;
    drop(ledger);
    fs::remove_file(epoch_path(&dir, 0))?;
    let reopened = open_segmented(&dir, 1)?;
    let before = [
        fs::read(epoch_path(&dir, 1))?,
        fs::read(epoch_path(&dir, 2))?,
    ];
    let found = reopened
        .verified_batch_at(2, ReceiptProofBudget::default())?
        .ok_or("missing retained sequence")?;
    assert_eq!(found.batch, target);
    assert_eq!(found.proof.receipt, original);
    assert_eq!(found.proof.head_anchor, latest.anchor);
    assert_eq!(found.proof.head_history_root, latest.history_root);
    assert_eq!(found.proof.head_batch_digest, head.batch_digest);
    assert_eq!(found.proof.usage.epochs_scanned, 2);
    assert_eq!(found.proof.usage.records_verified, 2);
    assert!(found.proof.usage.bytes_read > 0);
    assert_eq!(
        reopened
            .get_object(&target.deltas[0].object_id)
            .map(|revision| revision.generation),
        Some(2)
    );
    assert_eq!(fs::read(epoch_path(&dir, 1))?, before[0]);
    assert_eq!(fs::read(epoch_path(&dir, 2))?, before[1]);
    assert!(!epoch_path(&dir, 0).exists());
    assert_eq!(reopened.commit_sequence(), 3);
    Ok(())
}

#[test]
fn selection_and_suffix_share_one_budget_including_head_and_pre_target_records() -> TestResult {
    let dir = TempDir::new()?;
    let mut ledger = open_segmented(&dir, 4)?;
    let mut target = None;
    for index in 1..=5 {
        let batch = prepare(&ledger, &format!("lookup-budget-{index}"))?;
        ledger.append_batch(batch.clone())?;
        if index == 3 {
            target = Some(batch);
        }
    }
    let found = ledger
        .verified_batch_at(3, ReceiptProofBudget::default())?
        .ok_or("missing target")?;
    assert_eq!(found.batch, target.ok_or("missing fixture batch")?);
    assert_eq!(found.proof.usage.epochs_scanned, 2);
    assert_eq!(found.proof.usage.records_verified, 5);
    let file_bytes =
        fs::metadata(epoch_path(&dir, 0))?.len() + fs::metadata(epoch_path(&dir, 1))?.len();
    assert_eq!(
        found.proof.usage.bytes_read,
        file_bytes + 2 * EPOCH_HEADER_LEN as u64
    );
    let exact = ReceiptProofBudget {
        max_epochs: found.proof.usage.epochs_scanned,
        max_records: found.proof.usage.records_verified,
        max_bytes: found.proof.usage.bytes_read,
    };
    assert_eq!(ledger.verified_batch_at(3, exact)?, Some(found));
    for (budget, expected) in [
        (
            ReceiptProofBudget {
                max_epochs: 1,
                ..exact
            },
            ReceiptProofResource::Epochs,
        ),
        (
            ReceiptProofBudget {
                max_records: 4,
                ..exact
            },
            ReceiptProofResource::Records,
        ),
        (
            ReceiptProofBudget {
                max_bytes: exact.max_bytes - 1,
                ..exact
            },
            ReceiptProofResource::Bytes,
        ),
    ] {
        match ledger.verified_batch_at(3, budget) {
            Err(EpochLedgerError::ReceiptProofLimitExceeded { resource, .. }) => {
                assert_eq!(resource, expected);
            }
            other => return Err(format!("expected bounded lookup refusal, got {other:?}").into()),
        }
    }
    let zero = ReceiptProofBudget {
        max_epochs: 0,
        max_records: 0,
        max_bytes: 0,
    };
    // A head receipt can be cached, but reading its original body cannot bypass the budget.
    assert!(matches!(
        ledger.verified_batch_at(5, zero),
        Err(EpochLedgerError::ReceiptProofLimitExceeded {
            resource: ReceiptProofResource::Epochs,
            ..
        })
    ));
    assert!(ledger.verified_batch_at(0, zero)?.is_none());
    assert!(ledger.verified_batch_at(6, zero)?.is_none());
    assert_eq!(ledger.commit_sequence(), 5);
    Ok(())
}

#[test]
fn missing_corrupt_and_valid_alternate_history_are_refused_without_repair() -> TestResult {
    let left_dir = TempDir::new()?;
    let right_dir = TempDir::new()?;
    let mut left = open_segmented(&left_dir, 1)?;
    let mut right = open_segmented(&right_dir, 1)?;
    let prefix = prepare(&left, "lookup-fork-prefix")?;
    let mut fork = prefix.clone();
    fork.batch_id = BatchId::parse("batch:exact:lookup-fork")?;
    fork.batch_digest = fork.computed_digest();
    left.append_batch(prefix)?;
    right.append_batch(fork)?;
    let target = prepare(&left, "lookup-shared-target")?;
    left.append_batch(target.clone())?;
    right.append_batch(target)?;
    let head = prepare(&left, "lookup-shared-head")?;
    left.append_batch(head.clone())?;
    right.append_batch(head)?;
    assert_eq!(left.head_anchor(), right.head_anchor());
    assert_ne!(left.history_root(), right.history_root());

    let target_path = epoch_path(&left_dir, 1);
    let original = fs::read(&target_path)?;
    fs::remove_file(&target_path)?;
    assert!(matches!(
        left.verified_batch_at(2, ReceiptProofBudget::default()),
        Err(EpochLedgerError::MissingEpoch {
            expected_epoch_id: 1
        })
    ));
    assert!(!target_path.exists());

    let mut corrupt = original.clone();
    corrupt[EPOCH_HEADER_LEN + EPOCH_RECORD_HEADER_LEN + 5] ^= 0x80;
    fs::write(&target_path, &corrupt)?;
    assert!(matches!(
        left.verified_batch_at(2, ReceiptProofBudget::default()),
        Err(EpochLedgerError::CorruptEpoch { .. })
    ));
    assert_eq!(fs::read(&target_path)?, corrupt);
    fs::write(&target_path, original)?;

    // Both replacement epochs are internally valid and contain identical batch bodies.
    // Their history roots belong to another prefix and cannot authenticate this owner.
    for epoch in [1, 2] {
        fs::write(
            epoch_path(&left_dir, epoch),
            fs::read(epoch_path(&right_dir, epoch))?,
        )?;
    }
    let before = left.history_root();
    assert!(matches!(
        left.verified_batch_at(2, ReceiptProofBudget::default()),
        Err(EpochLedgerError::LiveStateDivergence(_))
    ));
    for epoch in [1, 2] {
        assert_eq!(
            fs::read(epoch_path(&left_dir, epoch))?,
            fs::read(epoch_path(&right_dir, epoch))?
        );
    }
    assert_eq!(left.history_root(), before);
    assert_eq!(left.commit_sequence(), 3);
    Ok(())
}

#[test]
fn unresolved_append_fences_even_unknown_sequence_lookups() -> TestResult {
    let dir = TempDir::new()?;
    let mut ledger = open_ledger(&dir)?;
    let first = prepare(&ledger, "lookup-before-fence")?;
    ledger.append_batch(first.clone())?;
    let pending = prepare(&ledger, "lookup-fenced")?;
    ledger.fail_journal_after_phase(AppendPhase::CommitSync);
    assert!(matches!(
        ledger.append_batch(pending.clone()),
        Err(EpochLedgerError::AppendIndeterminate { sequence: 2, .. })
    ));
    for sequence in [0, 1, 2, 3] {
        assert!(matches!(
            ledger.verified_batch_at(sequence, ReceiptProofBudget::default()),
            Err(EpochLedgerError::ReconciliationRequired { sequence: 2 })
        ));
    }
    let EpochAppendReconciliation::Committed(receipt) =
        ledger.reconcile_pending(IncompleteTailPolicy::Reject)?
    else {
        return Err("complete pending append did not reconcile".into());
    };
    let found = ledger
        .verified_batch_at(2, ReceiptProofBudget::default())?
        .ok_or("reconciled batch is absent")?;
    assert_eq!(found.batch, pending);
    assert_eq!(found.proof.receipt, *receipt);
    assert_eq!(
        ledger
            .verified_batch_at(1, ReceiptProofBudget::default())?
            .map(|found| found.batch),
        Some(first)
    );
    Ok(())
}

#[test]
fn selection_set_returns_original_receipts_with_one_suffix_budget() -> TestResult {
    let dir = TempDir::new()?;
    let mut ledger = open_segmented(&dir, 4)?;
    let mut originals = Vec::new();
    for index in 1..=5 {
        let batch = prepare(&ledger, &format!("set-budget-{index}"))?;
        let receipt = ledger.append_batch(batch.clone())?;
        originals.push((batch, receipt));
    }
    let oldest = ledger
        .verified_batch_at(1, ReceiptProofBudget::default())?
        .ok_or("missing oldest selected batch")?;
    let exact = ReceiptProofBudget {
        max_epochs: oldest.proof.usage.epochs_scanned,
        max_records: oldest.proof.usage.records_verified,
        max_bytes: oldest.proof.usage.bytes_read,
    };
    let selection = ledger
        .verified_batches_at(&[1, 3, 5], exact)?
        .ok_or("missing selected batches")?;
    assert_eq!(
        selection.batches,
        vec![
            originals[0].clone(),
            originals[2].clone(),
            originals[4].clone()
        ]
    );
    assert_eq!(selection.usage, oldest.proof.usage);
    assert_eq!(selection.usage.records_verified, 5);
    assert_eq!(selection.head_anchor, oldest.proof.head_anchor);
    assert_eq!(selection.head_history_root, oldest.proof.head_history_root);
    assert_eq!(selection.head_batch_digest, oldest.proof.head_batch_digest);
    assert_eq!(ledger.verified_batch_at(1, exact)?, Some(oldest));
    // Adding selections must not charge repeated suffix scans or receive a fresh allowance.
    for budget in [
        ReceiptProofBudget {
            max_epochs: exact.max_epochs - 1,
            ..exact
        },
        ReceiptProofBudget {
            max_records: exact.max_records - 1,
            ..exact
        },
        ReceiptProofBudget {
            max_bytes: exact.max_bytes - 1,
            ..exact
        },
    ] {
        assert!(matches!(
            ledger.verified_batches_at(&[1, 3, 5], budget),
            Err(EpochLedgerError::ReceiptProofLimitExceeded { .. })
        ));
    }
    drop(ledger);
    let reopened = open_segmented(&dir, 4)?;
    assert_eq!(
        reopened.verified_batches_at(&[1, 3, 5], exact)?,
        Some(selection)
    );
    Ok(())
}

#[test]
fn selection_set_refuses_invalid_unknown_and_incomplete_history() -> TestResult {
    let dir = TempDir::new()?;
    let mut ledger = open_segmented(&dir, 1)?;
    for index in 1..=3 {
        let batch = prepare(&ledger, &format!("set-refusal-{index}"))?;
        ledger.append_batch(batch)?;
    }
    let before_anchor = ledger.head_anchor().clone();
    let before_history = ledger.history_root();
    let budget = ReceiptProofBudget::default();
    for sequences in [&[][..], &[0][..], &[1, 1][..], &[2, 1][..], &[1, 0, 3][..]] {
        assert!(matches!(
            ledger.verified_batches_at(sequences, budget),
            Err(EpochLedgerError::InvalidConfig(_))
        ));
    }
    let excessive: Vec<u64> = (1..=(fss_ledger::MAX_RECEIPT_BATCH_SELECTION as u64 + 1)).collect();
    assert!(matches!(
        ledger.verified_batches_at(&excessive, budget),
        Err(EpochLedgerError::InvalidConfig(_))
    ));
    // An unknown selection produces no partial success for the known entries.
    assert!(ledger.verified_batches_at(&[1, 4], budget)?.is_none());
    let suffix = epoch_path(&dir, 2);
    let bytes = fs::read(&suffix)?;
    fs::remove_file(&suffix)?;
    assert!(matches!(
        ledger.verified_batches_at(&[1, 2], budget),
        Err(EpochLedgerError::MissingEpoch {
            expected_epoch_id: 2
        })
    ));
    assert!(!suffix.exists());
    let mut corrupt = bytes.clone();
    corrupt[EPOCH_HEADER_LEN + EPOCH_RECORD_HEADER_LEN + 5] ^= 0x80;
    fs::write(&suffix, &corrupt)?;
    assert!(matches!(
        ledger.verified_batches_at(&[1, 2], budget),
        Err(EpochLedgerError::CorruptEpoch { .. })
    ));
    assert_eq!(fs::read(&suffix)?, corrupt);
    assert_eq!(ledger.head_anchor(), &before_anchor);
    assert_eq!(ledger.history_root(), before_history);
    fs::write(&suffix, bytes)?;

    let pending = prepare(&ledger, "set-refusal-pending")?;
    ledger.fail_journal_after_phase(AppendPhase::CommitSync);
    assert!(matches!(
        ledger.append_batch(pending),
        Err(EpochLedgerError::AppendIndeterminate { sequence: 4, .. })
    ));
    for sequences in [&[1, 3][..], &[1, 5][..], &[0][..]] {
        assert!(matches!(
            ledger.verified_batches_at(sequences, budget),
            Err(EpochLedgerError::ReconciliationRequired { sequence: 4 })
        ));
    }
    Ok(())
}
