#![forbid(unsafe_code)]
//! Negative authority checks require an entire proven history, including superseded objects.

use super::*;
use fss_ledger::{ReceiptProofBudget, ReceiptProofResource, epoch_file_path};

#[test]
fn complete_history_retains_more_than_selected_limit_with_one_exact_budget() -> TestResult {
    let dir = TempDir::new()?;
    let mut ledger = open_ledger(&dir)?;
    assert!(
        ledger
            .verified_history(ReceiptProofBudget::default())?
            .is_none()
    );
    let mut originals = Vec::new();
    for index in 0..=fss_ledger::MAX_RECEIPT_BATCH_SELECTION {
        let batch = prepare(&ledger, &format!("complete-{index}"))?;
        let receipt = ledger.append_batch(batch.clone())?;
        originals.push((batch, receipt));
    }
    let found = ledger
        .verified_history(ReceiptProofBudget::default())?
        .ok_or("complete history was omitted")?;
    assert_eq!(found.batches, originals);
    assert_eq!(found.batches[0].0.basis_anchor, *ledger.genesis_anchor());
    assert_eq!(found.head_anchor, *ledger.head_anchor());
    assert_eq!(found.head_history_root, ledger.history_root());
    assert_eq!(found.usage.records_verified, originals.len() as u64);
    let exact = ReceiptProofBudget {
        max_epochs: found.usage.epochs_scanned,
        max_records: found.usage.records_verified,
        max_bytes: found.usage.bytes_read,
    };
    assert_eq!(ledger.verified_history(exact)?, Some(found.clone()));
    for (budget, resource) in [
        (
            ReceiptProofBudget {
                max_epochs: exact.max_epochs - 1,
                ..exact
            },
            ReceiptProofResource::Epochs,
        ),
        (
            ReceiptProofBudget {
                max_records: exact.max_records - 1,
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
        assert!(matches!(ledger.verified_history(budget),
            Err(EpochLedgerError::ReceiptProofLimitExceeded { resource: observed, .. }) if observed == resource));
    }
    drop(ledger);
    assert_eq!(open_ledger(&dir)?.verified_history(exact)?, Some(found));
    Ok(())
}

#[test]
fn complete_history_refuses_archived_prefix_even_when_checkpoint_and_suffix_are_valid() -> TestResult
{
    let dir = TempDir::new()?;
    let config = EpochLedgerConfig {
        max_batches_per_epoch: 1,
        checkpoint_stride: 1,
        ..EpochLedgerConfig::default()
    };
    let mut ledger = MerkleEpochLedger::open(
        dir.0.join("ledger"),
        "site:exact-batch",
        config,
        IncompleteTailPolicy::Reject,
    )?;
    for index in 1..=3 {
        let batch = prepare(&ledger, &format!("complete-pruned-{index}"))?;
        ledger.append_batch(batch)?;
    }
    drop(ledger);
    let prefix = epoch_file_path(&dir.0.join("ledger/epochs"), 0);
    fs::remove_file(&prefix)?;
    let reopened = MerkleEpochLedger::open(
        dir.0.join("ledger"),
        "site:exact-batch",
        config,
        IncompleteTailPolicy::Reject,
    )?;
    assert!(
        reopened
            .verified_batch_at(2, ReceiptProofBudget::default())?
            .is_some()
    );
    assert!(matches!(
        reopened.verified_history(ReceiptProofBudget::default()),
        Err(EpochLedgerError::MissingEpoch {
            expected_epoch_id: 0
        })
    ));
    assert!(!prefix.exists());
    assert_eq!(reopened.commit_sequence(), 3);
    Ok(())
}

#[test]
fn complete_history_refuses_pending_append_before_returning_a_prefix() -> TestResult {
    let dir = TempDir::new()?;
    let mut ledger = open_ledger(&dir)?;
    let first = prepare(&ledger, "complete-before-fence")?;
    ledger.append_batch(first.clone())?;
    let pending = prepare(&ledger, "complete-fenced")?;
    ledger.fail_journal_after_phase(AppendPhase::CommitSync);
    assert!(matches!(
        ledger.append_batch(pending.clone()),
        Err(EpochLedgerError::AppendIndeterminate { sequence: 2, .. })
    ));
    assert!(matches!(
        ledger.verified_history(ReceiptProofBudget::default()),
        Err(EpochLedgerError::ReconciliationRequired { sequence: 2 })
    ));
    ledger.reconcile_pending(IncompleteTailPolicy::Reject)?;
    let found = ledger
        .verified_history(ReceiptProofBudget::default())?
        .ok_or("missing reconciled history")?;
    assert_eq!(
        found
            .batches
            .iter()
            .map(|(batch, _)| batch)
            .collect::<Vec<_>>(),
        vec![&first, &pending]
    );
    Ok(())
}
