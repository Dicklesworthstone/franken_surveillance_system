#![forbid(unsafe_code)]
//! Writer ownership and ambiguous-append recovery for the production v2 ledger.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use fss_core::{
    BatchId, CaptureInterval, ContentDigest, EvidenceDelta, EvidenceDeltaBatch, ObjectId, Plane,
    TimestampNs,
};
use fss_ledger::storage_adapter::{
    FrankenSqliteStorageAdapter, MerkleEpochStorage, StorageAuthorityScope, StorageCommitState,
    StorageError, StorageGuidance, StorageMigrationPlan, StorageRecoveryOutcome,
    StorageSchemaVersion,
};
use fss_ledger::{
    AppendPhase, EpochAppendReconciliation, EpochLedgerConfig, EpochLedgerError,
    IncompleteTailPolicy, MerkleEpochLedger, epoch_file_path, inspect_epochs_readonly,
};

type TestResult = Result<(), Box<dyn Error>>;
const SITE: &str = "site:merkle-writer-recovery";

fn config() -> EpochLedgerConfig {
    EpochLedgerConfig {
        checkpoint_stride: 0,
        ..EpochLedgerConfig::default()
    }
}

fn fresh_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("fss-merkle-writer-recovery-{}", std::process::id()))
        .join(label);
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn open(dir: &Path) -> Result<MerkleEpochLedger, EpochLedgerError> {
    MerkleEpochLedger::open(dir, SITE, config(), IncompleteTailPolicy::Reject)
}

fn prepare(
    ledger: &MerkleEpochLedger,
    sequence: u64,
) -> Result<EvidenceDeltaBatch, Box<dyn Error>> {
    Ok(ledger.prepare_batch(
        BatchId::parse(format!("batch:{sequence}"))?,
        vec![EvidenceDelta {
            delta_id: format!("delta:{sequence}"),
            family: "sensor_capsule".to_owned(),
            object_id: ObjectId::parse(format!("object:{sequence}"))?,
            prior_generation: None,
            new_generation: 1,
            validity: CaptureInterval::new(TimestampNs(100), TimestampNs(200))?,
            plane: Plane::Authority,
            payload_digest: ContentDigest::sha256(format!("payload:{sequence}").as_bytes()),
            witness_digest: None,
            operation_id: None,
        }],
        [],
    )?)
}

fn epoch_path(dir: &Path, ledger: &MerkleEpochLedger) -> PathBuf {
    epoch_file_path(&dir.join("epochs"), ledger.active_epoch_id())
}

fn authority() -> StorageAuthorityScope {
    StorageAuthorityScope::active(
        ContentDigest::sha256(b"contract-basis:epoch-recovery"),
        1,
        1,
        [Plane::Authority],
    )
}

fn block_checkpoint(dir: &Path, sequence: u64) -> Result<PathBuf, Box<dyn Error>> {
    let path = dir
        .join("checkpoints")
        .join(format!(".seq-{sequence:020}.fssc.tmp"));
    fs::create_dir(&path)?;
    Ok(path)
}

fn open_single_batch_epochs(dir: &Path) -> Result<MerkleEpochLedger, EpochLedgerError> {
    let settings = EpochLedgerConfig {
        max_batches_per_epoch: 1,
        ..config()
    };
    MerkleEpochLedger::open(dir, SITE, settings, IncompleteTailPolicy::Reject)
}

#[test]
fn existing_only_recovery_cannot_replace_missing_authority() -> TestResult {
    let dir = fresh_dir("existing-only")?.join("ledger");
    let reopen =
        || MerkleEpochLedger::open_existing(&dir, SITE, config(), IncompleteTailPolicy::Reject);
    assert!(matches!(
        reopen(),
        Err(EpochLedgerError::MissingEpoch {
            expected_epoch_id: 0
        })
    ));
    assert!(!dir.try_exists()?);
    let epochs = dir.join("epochs");
    fs::create_dir_all(&epochs)?;
    assert!(matches!(
        reopen(),
        Err(EpochLedgerError::MissingEpoch {
            expected_epoch_id: 0
        })
    ));
    assert!(fs::read_dir(&epochs)?.next().is_none());
    assert!(!dir.join("checkpoints").try_exists()?);
    let mut owner = open(&dir)?;
    assert!(matches!(reopen(), Err(EpochLedgerError::WriterLocked)));
    let committed = owner.append_batch(prepare(&owner, 1)?)?;
    drop(owner);
    let recovered = reopen()?;
    assert_eq!(recovered.head_anchor(), &committed.anchor);
    assert_eq!(recovered.verify_full_chain()?.batches_verified, 1);
    Ok(())
}

#[test]
fn missing_epochs_with_checkpoint_evidence_cannot_reinitialize_as_genesis() -> TestResult {
    for staged in [false, true] {
        let dir = fresh_dir(&format!("missing-epoch-with-checkpoint-{staged}"))?;
        let mut owner = open(&dir)?;
        let committed = owner.append_batch(prepare(&owner, 1)?)?;
        let checkpoint = owner.force_checkpoint()?.path;
        let prior_epoch = epoch_path(&dir, &owner);
        drop(owner);
        let checkpoint = if staged {
            let stage = dir.join("checkpoints/.seq-00000000000000000001.fssc.tmp");
            fs::rename(checkpoint, &stage)?;
            stage
        } else {
            checkpoint
        };
        let before = fs::read(&checkpoint)?;
        fs::rename(&prior_epoch, dir.join("epoch-aside"))?;
        let header = dir.join("epochs/.0000000000000000.fssj.tmp");
        fs::write(&header, [])?;
        assert!(matches!(
            open(&dir),
            Err(EpochLedgerError::MissingEpoch {
                expected_epoch_id: 0
            })
        ));
        assert!(!prior_epoch.try_exists()?);
        assert!(header.is_file());
        assert_eq!(fs::read(&checkpoint)?, before);
        fs::rename(header, dir.join("header-aside"))?;
        fs::rename(dir.join("epoch-aside"), &prior_epoch)?;
        let recovered = open(&dir)?;
        assert_eq!(recovered.head_anchor(), &committed.anchor);
        assert_eq!(recovered.verify_full_chain()?.batches_verified, 1);
    }
    Ok(())
}

#[test]
fn rollover_never_replaces_an_occupied_final_epoch_path() -> TestResult {
    let dir = fresh_dir("occupied-next-epoch")?;
    let mut owner = open_single_batch_epochs(&dir)?;
    let first = owner.append_batch(prepare(&owner, 1)?)?;
    let occupied = epoch_file_path(&dir.join("epochs"), 1);
    fs::write(&occupied, b"earlier attempt")?;
    assert!(owner.append_batch(prepare(&owner, 2)?).is_err());
    assert_eq!(owner.head_anchor(), &first.anchor);
    assert_eq!(fs::read(&occupied)?, b"earlier attempt");
    assert!(!dir.join("epochs/.0000000000000001.fssj.tmp").try_exists()?);
    fs::rename(occupied, dir.join("earlier-attempt"))?;
    drop(owner);
    let mut resumed = open_single_batch_epochs(&dir)?;
    resumed.append_batch(prepare(&resumed, 2)?)?;
    assert_eq!(resumed.verify_full_chain()?.batches_verified, 2);
    Ok(())
}

#[cfg(unix)]
#[test]
fn hard_linked_stages_are_never_treated_as_retained_private_files() -> TestResult {
    for (label, name) in [
        (
            "checkpoint",
            "checkpoints/.seq-00000000000000000000.fssc.tmp",
        ),
        ("header", "epochs/.0000000000000001.fssj.tmp"),
    ] {
        let dir = fresh_dir(&format!("aliased-{label}"))?;
        drop(open(&dir)?);
        let stage = dir.join(name);
        let alias = dir.join("alias");
        fs::write(&alias, [])?;
        fs::hard_link(&alias, &stage)?;
        inspect_epochs_readonly(&dir, SITE)?;
        assert!(matches!(open(&dir), Err(EpochLedgerError::Io(_))));
        assert!(stage.is_file());
        assert!(alias.is_file());
        assert!(!dir.join("quarantine").try_exists()?);
        assert!(!dir.join("checkpoints/quarantine").try_exists()?);
    }
    Ok(())
}

#[test]
fn every_prefix_of_the_first_and_next_real_epoch_header_is_preserved() -> TestResult {
    let template = fresh_dir("header-template")?;
    let mut ledger = open_single_batch_epochs(&template)?;
    let genesis = fs::read(epoch_path(&template, &ledger))?;
    let first = ledger.append_batch(prepare(&ledger, 1)?)?;
    let second = ledger.append_batch(prepare(&ledger, 2)?)?;
    let epoch = fs::read(epoch_path(&template, &ledger))?;
    drop(ledger);
    assert_eq!(genesis.len(), fss_ledger::EPOCH_HEADER_LEN);
    let next = &epoch[..genesis.len()];

    for (id, header) in [(0, genesis.as_slice()), (1, next)] {
        for len in 0..=header.len() {
            let dir = fresh_dir(&format!("header-{id}-{len}"))?;
            let epochs = dir.join("epochs");
            fs::create_dir(&epochs)?;
            let name = format!(".{id:016}.fssj.tmp");
            let stage = epochs.join(&name);
            if id == 1 {
                let mut owner = open_single_batch_epochs(&dir)?;
                assert_eq!(
                    owner.append_batch(prepare(&owner, 1)?)?.anchor,
                    first.anchor
                );
                owner.force_checkpoint()?;
                fs::write(&stage, &header[..len])?;
                inspect_epochs_readonly(&dir, SITE)?;
                assert!(matches!(
                    open_single_batch_epochs(&dir),
                    Err(EpochLedgerError::WriterLocked)
                ));
                assert_eq!(fs::read(&stage)?, &header[..len]);
            } else {
                fs::write(&stage, &header[..len])?;
            }
            let quarantine = dir.join("quarantine");
            fs::create_dir(&quarantine)?;
            let occupied = quarantine.join(format!("{name}.interrupted"));
            fs::write(&occupied, b"prior")?;
            let saved = quarantine.join(format!("{name}.interrupted.1"));
            let mut recovered = open_single_batch_epochs(&dir)?;
            assert!(!stage.try_exists()?, "staging survived at {id}/{len}");
            assert_eq!(recovered.interrupted_epoch_header(), Some(saved.as_path()));
            assert_eq!(fs::read(&occupied)?, b"prior");
            assert_eq!(fs::read(&saved)?, &header[..len]);
            assert_eq!(recovered.commit_sequence(), id);
            assert_eq!(recovered.active_epoch_id(), 0);
            if id == 0 {
                assert_eq!(fs::read(epoch_path(&dir, &recovered))?, genesis);
                recovered.append_batch(prepare(&recovered, 1)?)?;
            }
            assert_eq!(recovered.head_anchor(), &first.anchor);
            assert_eq!(recovered.history_root(), first.history_root);
            let receipt = recovered.append_batch(prepare(&recovered, 2)?)?;
            assert_eq!(receipt.anchor, second.anchor);
            assert_eq!(receipt.history_root, second.history_root);
            assert_eq!(fs::read(epoch_path(&dir, &recovered))?, epoch);
            drop(recovered);

            let reopened = open_single_batch_epochs(&dir)?;
            assert_eq!(reopened.interrupted_epoch_header(), None);
            assert_eq!(reopened.head_anchor(), &second.anchor);
            assert_eq!(reopened.verify_full_chain()?.batches_verified, 2);
            assert_eq!(fs::read(saved)?, &header[..len]);
            assert_eq!(fs::read_dir(quarantine)?.count(), 2);
        }
    }
    Ok(())
}

#[test]
fn an_unexpected_epoch_header_never_authorizes_recovery_or_rotation() -> TestResult {
    let dir = fresh_dir("ambiguous-epoch-header")?;
    let mut owner = open_single_batch_epochs(&dir)?;
    let first = owner.append_batch(prepare(&owner, 1)?)?;
    let stage = dir.join("epochs/.0000000000000001.fssj.tmp");
    fs::write(&stage, b"unclassified bytes")?;
    assert!(owner.append_batch(prepare(&owner, 2)?).is_err());
    assert_eq!(owner.head_anchor(), &first.anchor);
    assert_eq!(fs::read(&stage)?, b"unclassified bytes");
    drop(owner);
    assert!(open_single_batch_epochs(&dir).is_err());
    assert_eq!(fs::read(&stage)?, b"unclassified bytes");

    let future = dir.join("epochs/.0000000000000002.fssj.tmp");
    fs::rename(&stage, &future)?;
    fs::write(&future, b"")?;
    assert!(open_single_batch_epochs(&dir).is_err());
    assert!(future.is_file());
    fs::rename(&future, &stage)?;
    let mut foreign = fss_ledger::EpochHeader {
        epoch_id: 1,
        first_commit_seq: 2,
        prev_history_root: ContentDigest::sha256(b"another history"),
    };
    fs::write(&stage, foreign.encode())?;
    assert!(open_single_batch_epochs(&dir).is_err());
    assert_eq!(fs::read(&stage)?, foreign.encode());
    foreign.prev_history_root = first.history_root;
    let with_data = [foreign.encode().as_slice(), b"FSSR"].concat();
    fs::write(&stage, &with_data)?;
    assert!(open_single_batch_epochs(&dir).is_err());
    assert_eq!(fs::read(&stage)?, with_data);

    fs::write(&stage, foreign.encode())?;
    let blocked = dir.join("quarantine");
    fs::write(&blocked, b"unavailable")?;
    assert!(open_single_batch_epochs(&dir).is_err());
    assert_eq!(fs::read(&stage)?, foreign.encode());
    assert_eq!(fs::read(&blocked)?, b"unavailable");
    fs::rename(blocked, dir.join("aside"))?;
    let mut resumed = open_single_batch_epochs(&dir)?;
    assert_eq!(resumed.head_anchor(), &first.anchor);
    resumed.append_batch(prepare(&resumed, 2)?)?;
    assert_eq!(resumed.verify_full_chain()?.batches_verified, 2);
    Ok(())
}

#[test]
fn competing_header_stages_or_an_incomplete_tail_need_reconciliation() -> TestResult {
    let dir = fresh_dir("competing-header-stages")?;
    let mut owner = open(&dir)?;
    let first = owner.append_batch(prepare(&owner, 1)?)?;
    let path = epoch_path(&dir, &owner);
    drop(owner);
    let good = fs::read(&path)?;
    let stage = dir.join("epochs/.0000000000000001.fssj.tmp");
    let future = dir.join("epochs/.0000000000000002.fssj.tmp");
    let unrelated = dir.join("epochs/.1.fssj.tmp");
    fs::write(&stage, b"FSSE")?;
    fs::write(&future, b"")?;
    fs::write(&unrelated, b"other")?;
    assert!(open(&dir).is_err());
    assert_eq!(fs::read(&stage)?, b"FSSE");
    assert_eq!(fs::read(&future)?, b"");
    fs::rename(future, dir.join("future-aside"))?;
    let torn = [good.as_slice(), b"FSSR"].concat();
    fs::write(&path, &torn)?;
    for policy in [IncompleteTailPolicy::Reject, IncompleteTailPolicy::Truncate] {
        assert!(MerkleEpochLedger::open(&dir, SITE, config(), policy).is_err());
        assert_eq!(fs::read(&path)?, torn);
        assert_eq!(fs::read(&stage)?, b"FSSE");
        assert!(!dir.join("quarantine").try_exists()?);
    }
    fs::write(path, good)?;
    let resumed = open(&dir)?;
    assert_eq!(resumed.head_anchor(), &first.anchor);
    assert_eq!(fs::read(unrelated)?, b"other");
    assert!(!stage.try_exists()?);
    Ok(())
}

#[test]
fn failed_epoch_replay_cannot_consume_a_candidate_header() -> TestResult {
    let dir = fresh_dir("header-bad-history")?;
    let mut owner = open(&dir)?;
    owner.append_batch(prepare(&owner, 1)?)?;
    let path = epoch_path(&dir, &owner);
    drop(owner);
    let original = fs::read(&path)?;
    let stage = dir.join("epochs/.0000000000000001.fssj.tmp");
    fs::write(&stage, b"FSSE")?;
    fs::write(&path, b"truncated")?;
    assert!(open(&dir).is_err());
    assert_eq!(fs::read(&stage)?, b"FSSE");
    fs::write(&path, original)?;
    assert_eq!(open(&dir)?.verify_full_chain()?.batches_verified, 1);
    assert!(!stage.try_exists()?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn epoch_staging_refuses_links_before_any_creation_or_rename() -> TestResult {
    use std::os::unix::fs::symlink;
    for id in [0, 1] {
        let dir = fresh_dir(&format!("header-link-{id}"))?;
        if id == 1 {
            drop(open(&dir)?);
        } else {
            fs::create_dir(dir.join("epochs"))?;
        }
        let external = dir.join("owner");
        fs::write(&external, b"FSSE")?;
        let stage = dir.join(format!("epochs/.{id:016}.fssj.tmp"));
        symlink(&external, &stage)?;
        assert!(open(&dir).is_err());
        assert!(stage.is_symlink());
        assert_eq!(fs::read(&external)?, b"FSSE");
        fs::rename(&stage, dir.join("link-aside"))?;
        fs::write(&stage, b"FSSE")?;
        let other = dir.join("elsewhere");
        fs::create_dir(&other)?;
        symlink(&other, dir.join("quarantine"))?;
        assert!(open(&dir).is_err());
        assert_eq!(fs::read(&stage)?, b"FSSE");
        assert_eq!(fs::read_dir(other)?.count(), 0);
    }
    let dir = fresh_dir("epochs-directory-link")?;
    let other = dir.join("elsewhere");
    fs::create_dir(&other)?;
    symlink(&other, dir.join("epochs"))?;
    assert!(open(&dir).is_err());
    assert_eq!(fs::read_dir(other)?.count(), 0);
    Ok(())
}

#[test]
fn live_checkpoint_retry_must_preserve_the_existing_attempt() -> TestResult {
    let dir = fresh_dir("live-checkpoint-stage")?;
    let mut owner = open(&dir)?;
    let first = owner.append_batch(prepare(&owner, 1)?)?;
    let staged = dir.join("checkpoints/.seq-00000000000000000001.fssc.tmp");
    fs::write(&staged, b"earlier attempt")?;
    assert!(owner.force_checkpoint().is_err());
    assert_eq!(fs::read(&staged)?, b"earlier attempt");
    assert_eq!(owner.head_anchor(), &first.anchor);
    drop(owner);
    let mut resumed = open(&dir)?;
    assert_eq!(resumed.interrupted_checkpoints().len(), 1);
    assert_eq!(
        fs::read(&resumed.interrupted_checkpoints()[0])?,
        b"earlier attempt"
    );
    resumed.force_checkpoint()?;
    assert_eq!(resumed.verify_full_chain()?.batches_verified, 1);
    Ok(())
}

#[test]
fn a_staged_checkpoint_is_preserved_only_by_the_next_exclusive_writer() -> TestResult {
    let dir = fresh_dir("interrupted-checkpoint")?;
    let mut owner = open(&dir)?;
    owner.append_batch(prepare(&owner, 1)?)?;
    let first = owner.force_checkpoint()?;
    let committed = owner.append_batch(prepare(&owner, 2)?)?;
    let second = owner.force_checkpoint()?;
    let bytes = fs::read(&second.path)?;

    // Model interruption after sync but before the atomic publication.
    let checkpoints = dir.join("checkpoints");
    let stage = checkpoints.join(format!(".seq-{:020}.fssc.tmp", 2));
    fs::rename(&second.path, &stage)?;
    let quarantine = checkpoints.join("quarantine");
    fs::create_dir(&quarantine)?;
    let earlier = quarantine.join(".seq-00000000000000000002.fssc.tmp.interrupted");
    fs::write(&earlier, b"earlier interruption")?;
    let other = checkpoints.join(".seq-2.fssc.tmp");
    fs::write(&other, b"unrelated")?;
    assert!(inspect_epochs_readonly(&dir, SITE).is_ok());
    assert!(matches!(open(&dir), Err(EpochLedgerError::WriterLocked)));
    assert_eq!(fs::read(&stage)?, bytes);
    drop(owner);

    let mut recovered = open(&dir)?;
    assert!(!stage.try_exists()?);
    let retained = quarantine.join(".seq-00000000000000000002.fssc.tmp.interrupted.1");
    assert_eq!(
        recovered.interrupted_checkpoints(),
        std::slice::from_ref(&retained)
    );
    assert_eq!(fs::read(&retained)?, bytes);
    assert_eq!(fs::read(&earlier)?, b"earlier interruption");
    assert_eq!(fs::read(&other)?, b"unrelated");
    assert!(
        recovered
            .recovery_summary()
            .quarantined_checkpoints
            .is_empty()
    );
    assert_eq!(recovered.recovery_summary().loaded_checkpoint, Some(first));
    assert_eq!(recovered.recovery_summary().replayed_tail_batches, 1);
    assert_eq!(recovered.head_anchor(), &committed.anchor);
    assert_eq!(recovered.history_root(), committed.history_root);
    assert_eq!(recovered.verify_full_chain()?.batches_verified, 2);
    let next = recovered.append_batch(prepare(&recovered, 3)?)?;
    recovered.force_checkpoint()?;
    drop(recovered);

    let reopened = open(&dir)?;
    assert!(reopened.interrupted_checkpoints().is_empty());
    assert_eq!(reopened.head_anchor(), &next.anchor);
    assert_eq!(reopened.verify_full_chain()?.batches_verified, 3);
    assert_eq!(fs::read(retained)?, bytes);
    assert_eq!(fs::read_dir(quarantine)?.count(), 2);
    Ok(())
}

#[test]
fn checkpoint_staging_survives_a_failed_quarantine_and_can_resume() -> TestResult {
    let dir = fresh_dir("blocked-checkpoint-quarantine")?;
    let mut owner = open(&dir)?;
    let receipt = owner.append_batch(prepare(&owner, 1)?)?;
    let checkpoint = owner.force_checkpoint()?;
    let bytes = fs::read(&checkpoint.path)?;
    drop(owner);
    let checkpoints = dir.join("checkpoints");
    let stage = checkpoints.join(".seq-00000000000000000001.fssc.tmp");
    let quarantine = checkpoints.join("quarantine");
    fs::write(&stage, &bytes[..bytes.len() / 2])?;
    fs::write(&quarantine, b"occupied")?;
    assert!(matches!(open(&dir), Err(EpochLedgerError::Io(_))));
    assert_eq!(fs::read(&quarantine)?, b"occupied");
    assert_eq!(fs::read(&stage)?, &bytes[..bytes.len() / 2]);
    assert_eq!(fs::read(&checkpoint.path)?, bytes);

    fs::rename(&quarantine, dir.join("occupied-aside"))?;
    let resumed = open(&dir)?;
    assert_eq!(resumed.head_anchor(), &receipt.anchor);
    assert_eq!(
        resumed.recovery_summary().loaded_checkpoint,
        Some(checkpoint)
    );
    assert!(!stage.try_exists()?);
    let retained = quarantine.join(".seq-00000000000000000001.fssc.tmp.interrupted");
    assert_eq!(
        resumed.interrupted_checkpoints(),
        std::slice::from_ref(&retained)
    );
    assert_eq!(fs::read(retained)?, &bytes[..bytes.len() / 2]);
    Ok(())
}

#[test]
fn an_unreplayable_epoch_never_disposes_of_a_staged_checkpoint() -> TestResult {
    let dir = fresh_dir("unreplayable-with-stage")?;
    let mut ledger = open(&dir)?;
    let receipt = ledger.append_batch(prepare(&ledger, 1)?)?;
    let epoch = epoch_path(&dir, &ledger);
    drop(ledger);
    let mut file = OpenOptions::new().append(true).open(&epoch)?;
    file.write_all(b"FSSR")?;
    file.sync_all()?;
    drop(file);
    let before = fs::read(&epoch)?;
    let checkpoints = dir.join("checkpoints");
    let stage = checkpoints.join(".seq-00000000000000000001.fssc.tmp");
    fs::write(&stage, b"partial checkpoint")?;
    assert!(matches!(
        open(&dir),
        Err(EpochLedgerError::IncompleteTail { .. })
    ));
    assert_eq!(fs::read(&epoch)?, before);
    assert_eq!(fs::read(&stage)?, b"partial checkpoint");
    assert!(!checkpoints.join("quarantine").try_exists()?);

    let recovered = MerkleEpochLedger::open(&dir, SITE, config(), IncompleteTailPolicy::Truncate)?;
    assert_eq!(recovered.head_anchor(), &receipt.anchor);
    assert_eq!(recovered.interrupted_checkpoints().len(), 1);
    assert_eq!(
        fs::read(&recovered.interrupted_checkpoints()[0])?,
        b"partial checkpoint"
    );
    assert!(
        recovered
            .recovery_summary()
            .truncated_tail_quarantine
            .is_some()
    );
    Ok(())
}

#[test]
fn invalid_staging_entries_block_the_entire_staging_sweep() -> TestResult {
    let dir = fresh_dir("invalid-staging-entry")?;
    drop(open(&dir)?);
    let checkpoints = dir.join("checkpoints");
    let stage = checkpoints.join(".seq-00000000000000000001.fssc.tmp");
    let blocked = block_checkpoint(&dir, 2)?;
    fs::write(&stage, b"first")?;
    assert!(matches!(open(&dir), Err(EpochLedgerError::Io(_))));
    assert_eq!(fs::read(&stage)?, b"first");
    assert!(blocked.is_dir());
    assert!(!checkpoints.join("quarantine").try_exists()?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn the_writer_never_moves_checkpoint_staging_through_links() -> TestResult {
    use std::os::unix::fs::symlink;
    let dir = fresh_dir("linked-checkpoint-staging")?;
    let other = fresh_dir("other-checkpoint-staging")?;
    let checkpoints = dir.join("checkpoints");
    let name = ".seq-00000000000000000001.fssc.tmp";
    fs::write(other.join(name), b"other")?;
    symlink(&other, &checkpoints)?;
    assert!(matches!(open(&dir), Err(EpochLedgerError::Io(_))));
    assert_eq!(fs::read(other.join(name))?, b"other");
    fs::rename(&checkpoints, dir.join("checkpoints-link-aside"))?;
    // Establish a real epoch so neither following check can terminate
    // early solely because a checkpoint has no source history.
    drop(open(&dir)?);

    let stage = checkpoints.join(name);
    symlink(other.join(name), &stage)?;
    assert!(matches!(open(&dir), Err(EpochLedgerError::Io(_))));
    assert!(fs::symlink_metadata(&stage)?.is_symlink());
    fs::rename(&stage, dir.join("stage-link-aside"))?;
    fs::write(&stage, b"own")?;
    symlink(&other, checkpoints.join("quarantine"))?;
    assert!(matches!(open(&dir), Err(EpochLedgerError::Io(_))));
    assert_eq!(fs::read(&stage)?, b"own");
    assert_eq!(fs::read(other.join(name))?, b"other");
    assert_eq!(fs::read_dir(other)?.count(), 1);
    Ok(())
}

#[test]
fn exclusive_writer_rejects_competing_recovery_without_mutating_tail() -> TestResult {
    let dir = fresh_dir("writer-before-recovery")?;
    let mut owner = open(&dir)?;
    let committed = owner.append_batch(prepare(&owner, 1)?)?;
    assert!(inspect_epochs_readonly(&dir, SITE).is_ok());
    let epoch = epoch_path(&dir, &owner);
    let mut raw = OpenOptions::new().append(true).open(&epoch)?;
    raw.write_all(b"FSSR")?;
    raw.sync_all()?;
    drop(raw);
    let before = fs::read(&epoch)?;

    assert!(matches!(
        MerkleEpochLedger::open(&dir, SITE, config(), IncompleteTailPolicy::Truncate),
        Err(EpochLedgerError::WriterLocked)
    ));
    assert_eq!(fs::read(&epoch)?, before);
    assert!(!dir.join("quarantine").exists());
    assert!(matches!(
        owner.append_batch(prepare(&owner, 2)?),
        Err(EpochLedgerError::LiveStateDivergence(_))
    ));
    assert_eq!(owner.head_anchor(), &committed.anchor);
    drop(owner);

    let mut recovered =
        MerkleEpochLedger::open(&dir, SITE, config(), IncompleteTailPolicy::Truncate)?;
    assert_eq!(recovered.head_anchor(), &committed.anchor);
    assert!(
        recovered
            .recovery_summary()
            .truncated_tail_quarantine
            .is_some()
    );
    assert_eq!(recovered.append_batch(prepare(&recovered, 2)?)?.sequence, 2);
    assert_eq!(recovered.verify_full_chain()?.batches_verified, 2);
    drop(recovered);
    assert!(
        dir.join("LOCK").is_file(),
        "the shared lock inode must remain stable"
    );
    assert_eq!(open(&dir)?.commit_sequence(), 2);
    Ok(())
}

#[test]
fn writer_lock_child() -> TestResult {
    let Some(dir) = std::env::var_os("FSS_MERKLE_LOCK_TEST_ROOT") else {
        return Ok(());
    };
    if std::env::var_os("FSS_MERKLE_LOCK_EXPECT_BLOCKED").is_some() {
        assert!(matches!(
            open(Path::new(&dir)),
            Err(EpochLedgerError::WriterLocked)
        ));
    } else {
        let mut ledger = open(Path::new(&dir))?;
        assert_eq!(ledger.append_batch(prepare(&ledger, 2)?)?.sequence, 2);
    }
    Ok(())
}

#[test]
fn writer_lock_is_cross_process_and_released_on_drop() -> TestResult {
    let dir = fresh_dir("cross-process-lock")?;
    let mut owner = open(&dir)?;
    owner.append_batch(prepare(&owner, 1)?)?;
    let child = std::env::current_exe()?;
    let blocked = Command::new(&child)
        .args(["--exact", "writer_lock_child", "--nocapture"])
        .env("FSS_MERKLE_LOCK_TEST_ROOT", &dir)
        .env("FSS_MERKLE_LOCK_EXPECT_BLOCKED", "1")
        .output()?;
    assert!(
        blocked.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&blocked.stdout),
        String::from_utf8_lossy(&blocked.stderr)
    );
    assert_eq!(owner.verify_full_chain()?.batches_verified, 1);
    drop(owner);
    let admitted = Command::new(child)
        .args(["--exact", "writer_lock_child", "--nocapture"])
        .env("FSS_MERKLE_LOCK_TEST_ROOT", &dir)
        .env_remove("FSS_MERKLE_LOCK_EXPECT_BLOCKED")
        .output()?;
    assert!(
        admitted.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&admitted.stdout),
        String::from_utf8_lossy(&admitted.stderr)
    );
    assert_eq!(open(&dir)?.verify_full_chain()?.batches_verified, 2);
    Ok(())
}

#[test]
fn every_append_phase_preserves_exact_candidate_and_blocks_blind_retry() -> TestResult {
    for (phase, committed) in [
        (AppendPhase::BodyWrite, false),
        (AppendPhase::BodySync, false),
        (AppendPhase::CommitWrite, true),
        (AppendPhase::CommitSync, true),
    ] {
        let dir = fresh_dir(&format!("phase-{phase:?}"))?;
        let mut ledger = open(&dir)?;
        let first = ledger.append_batch(prepare(&ledger, 1)?)?;
        let pending = prepare(&ledger, 2)?;
        ledger.fail_journal_after_phase(phase);
        assert!(matches!(
            ledger.append_batch(pending.clone()),
            Err(EpochLedgerError::AppendIndeterminate {
                sequence: 2, phase: observed, ..
            }) if observed == phase
        ));
        assert_eq!(ledger.pending_append_sequence(), Some(2));
        assert_eq!(ledger.head_anchor(), &first.anchor);
        assert!(ledger.get_object(&ObjectId::parse("object:2")?).is_none());
        let epoch = epoch_path(&dir, &ledger);
        let attempted_bytes = fs::read(&epoch)?;
        assert!(matches!(
            ledger.prepare_batch(BatchId::parse("batch:other")?, vec![], []),
            Err(EpochLedgerError::ReconciliationRequired { sequence: 2 })
        ));
        assert!(matches!(
            ledger.append_batch(pending.clone()),
            Err(EpochLedgerError::ReconciliationRequired { sequence: 2 })
        ));
        assert!(matches!(
            ledger.force_checkpoint(),
            Err(EpochLedgerError::ReconciliationRequired { sequence: 2 })
        ));
        assert!(matches!(
            ledger.verify_full_chain(),
            Err(EpochLedgerError::ReconciliationRequired { sequence: 2 })
        ));
        assert!(matches!(open(&dir), Err(EpochLedgerError::WriterLocked)));
        assert_eq!(fs::read(&epoch)?, attempted_bytes);

        if committed {
            let EpochAppendReconciliation::Committed(receipt) =
                ledger.reconcile_pending(IncompleteTailPolicy::Reject)?
            else {
                return Err("complete attempted record was not reconciled as committed".into());
            };
            assert_eq!(receipt.batch_id, pending.batch_id);
            assert_eq!(receipt.batch_digest, pending.batch_digest);
            assert_eq!(receipt.anchor, pending.new_anchor);
        } else {
            assert!(matches!(
                ledger.reconcile_pending(IncompleteTailPolicy::Reject),
                Err(EpochLedgerError::IncompleteTail { .. })
            ));
            assert_eq!(fs::read(&epoch)?, attempted_bytes);
            assert_eq!(ledger.pending_append_sequence(), Some(2));
            assert_eq!(
                ledger.reconcile_pending(IncompleteTailPolicy::Truncate)?,
                EpochAppendReconciliation::NotCommitted { sequence: 2 }
            );
            let entries: Vec<_> = fs::read_dir(dir.join("quarantine"))?.collect();
            assert_eq!(entries.len(), 1);
            assert_eq!(ledger.head_anchor(), &first.anchor);
            assert_eq!(ledger.append_batch(pending.clone())?.sequence, 2);
        }
        assert_eq!(ledger.pending_append_sequence(), None);
        assert!(matches!(
            ledger.append_batch(pending),
            Err(EpochLedgerError::DuplicateBatch {
                committed_sequence: 2,
                ..
            })
        ));
        assert_eq!(ledger.verify_full_chain()?.batches_verified, 2);
        let root = ledger.history_root();
        drop(ledger);
        let reopened = open(&dir)?;
        assert_eq!(reopened.commit_sequence(), 2);
        assert_eq!(reopened.history_root(), root);
    }
    Ok(())
}

#[test]
fn torn_attempt_prefixes_preserve_history_and_quarantine_exact_bytes() -> TestResult {
    for cut_kind in 0..6 {
        let dir = fresh_dir(&format!("torn-prefix-{cut_kind}"))?;
        let mut ledger = open(&dir)?;
        let first = ledger.append_batch(prepare(&ledger, 1)?)?;
        let committed_len = ledger.active_epoch_bytes() as usize;
        let batch = prepare(&ledger, 2)?;
        ledger.fail_journal_after_phase(AppendPhase::CommitWrite);
        assert!(matches!(
            ledger.append_batch(batch.clone()),
            Err(EpochLedgerError::AppendIndeterminate { .. })
        ));
        let path = epoch_path(&dir, &ledger);
        let attempted = fs::read(&path)?;
        let framed_len = attempted.len() - committed_len;
        let suffix_len = match cut_kind {
            0 => 0,
            1 => 1,
            2 => fss_ledger::EPOCH_RECORD_HEADER_LEN - 1,
            3 => fss_ledger::EPOCH_RECORD_HEADER_LEN + 1,
            4 => framed_len - fss_ledger::EPOCH_RECORD_TRAILER_LEN,
            _ => framed_len - 1,
        };
        // The failed commit write has no successful durability acknowledgement. Model the
        // surviving prefix after a torn write while retaining the exact attempted identity.
        fs::write(&path, &attempted[..committed_len + suffix_len])?;
        assert_eq!(
            ledger.reconcile_pending(IncompleteTailPolicy::Truncate)?,
            EpochAppendReconciliation::NotCommitted { sequence: 2 }
        );
        assert_eq!(ledger.head_anchor(), &first.anchor);
        assert_eq!(fs::read(&path)?, attempted[..committed_len]);
        if suffix_len == 0 {
            assert!(!dir.join("quarantine").exists());
        } else {
            let entries = fs::read_dir(dir.join("quarantine"))?.collect::<Result<Vec<_>, _>>()?;
            assert_eq!(entries.len(), 1);
            assert_eq!(
                fs::read(entries[0].path())?,
                attempted[committed_len..committed_len + suffix_len]
            );
        }
        ledger.append_batch(batch)?;
        assert_eq!(ledger.verify_full_chain()?.batches_verified, 2);
    }
    Ok(())
}

#[test]
fn every_reconciliation_phase_retains_fence_until_resolution() -> TestResult {
    for append_phase in [AppendPhase::BodySync, AppendPhase::CommitSync] {
        for reconcile_phase in [
            AppendPhase::ReconcileRead,
            AppendPhase::ReconcileTruncate,
            AppendPhase::ReconcileSync,
            AppendPhase::ReconcileSeek,
        ] {
            if append_phase == AppendPhase::CommitSync
                && reconcile_phase == AppendPhase::ReconcileTruncate
            {
                continue;
            }
            let dir = fresh_dir(&format!("reconcile-{append_phase:?}-{reconcile_phase:?}"))?;
            let mut ledger = open(&dir)?;
            let pending = prepare(&ledger, 1)?;
            ledger.fail_journal_after_phase(append_phase);
            assert!(matches!(
                ledger.append_batch(pending.clone()),
                Err(EpochLedgerError::AppendIndeterminate { .. })
            ));
            ledger.fail_journal_after_phase(reconcile_phase);
            assert!(matches!(
                ledger.reconcile_pending(IncompleteTailPolicy::Truncate),
                Err(EpochLedgerError::AppendIndeterminate {
                    sequence: 1, phase, ..
                }) if phase == reconcile_phase
            ));
            assert_eq!(ledger.commit_sequence(), 0);
            assert_eq!(ledger.pending_append_sequence(), Some(1));
            assert!(matches!(
                ledger.force_checkpoint(),
                Err(EpochLedgerError::ReconciliationRequired { sequence: 1 })
            ));
            let outcome = ledger.reconcile_pending(IncompleteTailPolicy::Truncate)?;
            if append_phase == AppendPhase::CommitSync {
                assert!(matches!(outcome, EpochAppendReconciliation::Committed(_)));
            } else {
                assert_eq!(
                    outcome,
                    EpochAppendReconciliation::NotCommitted { sequence: 1 }
                );
                assert_eq!(fs::read_dir(dir.join("quarantine"))?.count(), 1);
                ledger.append_batch(pending)?;
            }
            assert_eq!(ledger.verify_full_chain()?.batches_verified, 1);
        }
    }
    Ok(())
}

#[test]
fn divergent_pending_bytes_are_never_truncated_or_published() -> TestResult {
    let dir = fresh_dir("pending-content-drift")?;
    let mut ledger = open(&dir)?;
    let batch = prepare(&ledger, 1)?;
    ledger.fail_journal_after_phase(AppendPhase::BodySync);
    assert!(matches!(
        ledger.append_batch(batch),
        Err(EpochLedgerError::AppendIndeterminate { .. })
    ));
    let epoch = epoch_path(&dir, &ledger);
    let exact = fs::read(&epoch)?;
    let mut corrupt = exact.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    fs::write(&epoch, &corrupt)?;
    assert!(matches!(
        ledger.reconcile_pending(IncompleteTailPolicy::Truncate),
        Err(EpochLedgerError::LiveStateDivergence(_))
    ));
    assert_eq!(ledger.commit_sequence(), 0);
    assert_eq!(ledger.pending_append_sequence(), Some(1));
    assert_eq!(fs::read(&epoch)?, corrupt);
    assert!(!dir.join("quarantine").exists());
    fs::write(&epoch, &exact)?;
    assert_eq!(
        ledger.reconcile_pending(IncompleteTailPolicy::Truncate)?,
        EpochAppendReconciliation::NotCommitted { sequence: 1 }
    );
    Ok(())
}

#[test]
fn handle_loss_recovers_acknowledged_records_and_explicit_incomplete_tails() -> TestResult {
    for (phase, expected_sequence) in [(AppendPhase::BodyWrite, 1), (AppendPhase::CommitSync, 2)] {
        let dir = fresh_dir(&format!("lost-handle-{phase:?}"))?;
        let mut ledger = open(&dir)?;
        ledger.append_batch(prepare(&ledger, 1)?)?;
        let attempted = prepare(&ledger, 2)?;
        ledger.fail_journal_after_phase(phase);
        assert!(matches!(
            ledger.append_batch(attempted.clone()),
            Err(EpochLedgerError::AppendIndeterminate { .. })
        ));
        drop(ledger);
        if phase == AppendPhase::BodyWrite {
            assert!(matches!(
                open(&dir),
                Err(EpochLedgerError::IncompleteTail { .. })
            ));
        }
        let mut recovered =
            MerkleEpochLedger::open(&dir, SITE, config(), IncompleteTailPolicy::Truncate)?;
        assert_eq!(recovered.commit_sequence(), expected_sequence);
        if phase == AppendPhase::BodyWrite {
            recovered.append_batch(attempted)?;
        } else {
            assert!(matches!(
                recovered.append_batch(attempted),
                Err(EpochLedgerError::DuplicateBatch {
                    committed_sequence: 2,
                    ..
                })
            ));
        }
        assert_eq!(recovered.verify_full_chain()?.batches_verified, 2);
    }
    Ok(())
}

#[test]
fn storage_adapter_reconciles_exact_epoch_append_and_preserves_duplicate_identity() -> TestResult {
    let authority = authority();
    for phase in [AppendPhase::BodySync, AppendPhase::CommitSync] {
        let dir = fresh_dir(&format!("adapter-{phase:?}"))?;
        let mut ledger = open(&dir)?;
        let batch = prepare(&ledger, 1)?;
        ledger.fail_journal_after_phase(phase);
        let mut storage = MerkleEpochStorage::new(ledger);
        assert!(matches!(
            storage.commit_witnessed_batch(&authority, batch.clone(), &[], TimestampNs(1), false),
            Err(StorageError::IndeterminateAppend { sequence: 1, .. })
        ));
        assert!(matches!(
            storage.commit_witnessed_batch(&authority, batch.clone(), &[], TimestampNs(2), false),
            Err(StorageError::IndeterminateAppend { sequence: 1, .. })
        ));
        let mut migration_authority = authority.clone();
        migration_authority.allows_migration = true;
        let migration = StorageMigrationPlan {
            migration_id: "migration:pending-epoch".to_owned(),
            from_version: StorageSchemaVersion::V2_0,
            to_version: StorageSchemaVersion::V2_1,
            description: "Must not cross an unresolved append".to_owned(),
        };
        assert!(matches!(
            storage.migrate_schema(&migration_authority, &migration, TimestampNs(3), false),
            Err(StorageError::IndeterminateAppend { sequence: 1, .. })
        ));
        assert_eq!(storage.schema_version(), StorageSchemaVersion::V2_0);
        assert!(matches!(
            storage.force_checkpoint(&authority, false),
            Err(StorageError::IndeterminateAppend { sequence: 1, .. })
        ));
        assert!(matches!(
            storage.reconcile_after_crash(&authority, TimestampNs(3), true),
            Err(StorageError::Cancelled)
        ));
        let mut revoked = authority.clone();
        revoked.capability_active = false;
        assert!(matches!(
            storage.reconcile_after_crash(&revoked, TimestampNs(3), false),
            Err(StorageError::AuthorityRefused(_))
        ));
        assert_eq!(storage.ledger().pending_append_sequence(), Some(1));
        let outcome = storage.reconcile_after_crash(&authority, TimestampNs(4), false)?;
        assert_eq!(
            outcome.outcome,
            if phase == AppendPhase::CommitSync {
                StorageRecoveryOutcome::PendingCommitted
            } else {
                StorageRecoveryOutcome::PendingNotCommitted
            }
        );
        let receipt =
            storage.commit_witnessed_batch(&authority, batch, &[], TimestampNs(5), false)?;
        assert_eq!(
            receipt.commit_state,
            if phase == AppendPhase::CommitSync {
                StorageCommitState::ReconciledDuplicate
            } else {
                StorageCommitState::Durable
            }
        );
        assert_eq!(storage.ledger().verify_full_chain()?.batches_verified, 1);
    }
    Ok(())
}

#[test]
fn append_failure_after_epoch_rollover_preserves_both_epoch_boundaries() -> TestResult {
    let dir = fresh_dir("rollover-uncertain")?;
    let cfg = EpochLedgerConfig {
        max_batches_per_epoch: 1,
        ..config()
    };
    let mut ledger = MerkleEpochLedger::open(&dir, SITE, cfg, IncompleteTailPolicy::Reject)?;
    ledger.append_batch(prepare(&ledger, 1)?)?;
    let sealed_epoch = epoch_file_path(&dir.join("epochs"), 0);
    let sealed_bytes = fs::read(&sealed_epoch)?;
    let second = prepare(&ledger, 2)?;
    ledger.fail_journal_after_phase(AppendPhase::CommitSync);
    assert!(matches!(
        ledger.append_batch(second),
        Err(EpochLedgerError::AppendIndeterminate {
            epoch_id: 1,
            sequence: 2,
            ..
        })
    ));
    assert_eq!(ledger.commit_sequence(), 1);
    assert_eq!(fs::read(&sealed_epoch)?, sealed_bytes);
    assert!(matches!(
        ledger.reconcile_pending(IncompleteTailPolicy::Reject)?,
        EpochAppendReconciliation::Committed(_)
    ));
    assert_eq!(ledger.verify_full_chain()?.batches_verified, 2);
    drop(ledger);
    let reopened = MerkleEpochLedger::open(&dir, SITE, cfg, IncompleteTailPolicy::Reject)?;
    assert_eq!(reopened.active_epoch_id(), 1);
    assert_eq!(reopened.commit_sequence(), 2);
    Ok(())
}

#[test]
fn periodic_checkpoint_failure_returns_durable_receipt_and_can_be_repaired() -> TestResult {
    let dir = fresh_dir("checkpoint-after-commit")?;
    let cfg = EpochLedgerConfig {
        checkpoint_stride: 1,
        ..config()
    };
    let mut ledger = MerkleEpochLedger::open(&dir, SITE, cfg, IncompleteTailPolicy::Reject)?;
    let blocked = block_checkpoint(&dir, 1)?;
    let batch = prepare(&ledger, 1)?;
    let EpochLedgerError::CommittedCheckpointFailed { receipt, source } = ledger
        .append_batch(batch.clone())
        .expect_err("checkpoint path is blocked")
    else {
        return Err("durable append must not become a generic checkpoint error".into());
    };
    assert!(matches!(*source, EpochLedgerError::Io(_)));
    assert_eq!(receipt.batch_digest, batch.batch_digest);
    assert_eq!(ledger.head_anchor(), &receipt.anchor);
    assert_eq!(ledger.pending_append_sequence(), None);
    assert_eq!(ledger.verify_full_chain()?.batches_verified, 1);
    assert!(matches!(
        ledger.append_batch(batch),
        Err(EpochLedgerError::DuplicateBatch {
            committed_sequence: 1,
            ..
        })
    ));
    fs::remove_dir(&blocked)?;
    assert_eq!(ledger.force_checkpoint()?.commit_sequence, 1);
    drop(ledger);
    let reopened = MerkleEpochLedger::open(&dir, SITE, cfg, IncompleteTailPolicy::Reject)?;
    assert_eq!(reopened.commit_sequence(), 1);
    assert_eq!(reopened.history_root(), receipt.history_root);
    Ok(())
}

#[test]
fn rollover_checkpoint_failure_does_not_claim_the_next_batch_committed() -> TestResult {
    let dir = fresh_dir("checkpoint-before-rollover")?;
    let cfg = EpochLedgerConfig {
        max_batches_per_epoch: 1,
        ..config()
    };
    let mut ledger = MerkleEpochLedger::open(&dir, SITE, cfg, IncompleteTailPolicy::Reject)?;
    ledger.append_batch(prepare(&ledger, 1)?)?;
    let second = prepare(&ledger, 2)?;
    let blocked = block_checkpoint(&dir, 1)?;
    assert!(matches!(
        ledger.append_batch(second.clone()),
        Err(EpochLedgerError::Io(_))
    ));
    assert_eq!(ledger.commit_sequence(), 1);
    assert_eq!(ledger.pending_append_sequence(), None);
    fs::remove_dir(&blocked)?;
    assert_eq!(ledger.append_batch(second)?.sequence, 2);
    assert_eq!(ledger.verify_full_chain()?.batches_verified, 2);
    Ok(())
}

#[test]
fn storage_checkpoint_failure_preserves_receipt_and_idempotent_retry() -> TestResult {
    let dir = fresh_dir("adapter-checkpoint")?;
    let cfg = EpochLedgerConfig {
        checkpoint_stride: 1,
        ..config()
    };
    let ledger = MerkleEpochLedger::open(&dir, SITE, cfg, IncompleteTailPolicy::Reject)?;
    let batch = prepare(&ledger, 1)?;
    let blocked = block_checkpoint(&dir, 1)?;
    let authority = authority();
    let mut storage = MerkleEpochStorage::new(ledger);
    let error = storage
        .commit_witnessed_batch(&authority, batch.clone(), &[], TimestampNs(1), false)
        .expect_err("checkpoint path is blocked");
    assert_eq!(error.guidance(), StorageGuidance::RetryCheckpoint);
    let StorageError::CommittedCheckpointFailed { receipt, .. } = error else {
        return Err("adapter lost the committed checkpoint-failure receipt".into());
    };
    assert_eq!(receipt.batch_digest, batch.batch_digest);
    assert_eq!(receipt.sequence, 1);
    fs::remove_dir(&blocked)?;
    assert!(matches!(
        storage.force_checkpoint(&authority, true),
        Err(StorageError::Cancelled)
    ));
    assert_eq!(
        storage.force_checkpoint(&authority, false)?.commit_sequence,
        1
    );
    let duplicate =
        storage.commit_witnessed_batch(&authority, batch, &[], TimestampNs(2), false)?;
    assert_eq!(
        duplicate.commit_state,
        StorageCommitState::ReconciledDuplicate
    );
    assert_eq!(duplicate.committed_anchor, receipt.anchor);
    assert_eq!(duplicate.history_root, receipt.history_root);
    assert_eq!(storage.ledger().verify_full_chain()?.batches_verified, 1);
    drop(storage);
    let reopened = MerkleEpochLedger::open(&dir, SITE, cfg, IncompleteTailPolicy::Reject)?;
    assert_eq!(
        reopened
            .recovery_summary()
            .loaded_checkpoint
            .as_ref()
            .map(|checkpoint| checkpoint.commit_sequence),
        Some(1)
    );
    Ok(())
}
