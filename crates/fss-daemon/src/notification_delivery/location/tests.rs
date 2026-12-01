#![forbid(unsafe_code)]
//! Real fixed effect-journal custody: moving or erasing a fence cannot reset dispatch.

use fss_core::effect::EffectAuthority;
use fss_core::{
    EffectIntent, IdempotencyKey, ObligationId, OperationId, RuntimeGrant, TimestampNs,
};

use super::*;
use crate::storage::notification_authority::tests::NativeAlertFixture;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn prepare(owner: &mut NativeNotificationDelivery<'_>, label: &str) -> TestResult<OperationId> {
    let identity = ContentDigest::sha256(label.as_bytes()).to_text();
    let suffix = identity.strip_prefix("sha256:").ok_or("invalid identity")?;
    let operation = OperationId::parse(format!("{OPERATION_PREFIX}{suffix}"))?;
    let intent = EffectIntent::new(
        operation.clone(),
        IdempotencyKey::parse(format!("idempotency:native-alert:{suffix}"))?,
        NATIVE_NOTIFICATION_EFFECT_CLASS,
        ContentDigest::sha256(b"native location request"),
        ContentDigest::sha256(b"native location precondition"),
    )?;
    owner.journal.prepare_with_authority(
        intent,
        ObligationId::parse(format!("obligation:native-alert:{suffix}"))?,
        super::super::TERMINAL_PREDICATE,
        EffectAuthority::new(
            "principal:native-alert-test",
            RuntimeGrant::AlertCommit.as_str(),
            None,
        )?,
        TimestampNs(10),
    )?;
    Ok(operation)
}

fn commit(owner: &mut NativeNotificationDelivery<'_>, operation: &OperationId) -> TestResult {
    owner.journal.transition(
        operation,
        EffectState::Committed,
        TimestampNs(11),
        None,
        None,
    )?;
    Ok(())
}

#[test]
fn clean_dispatch_location_preview_does_not_write_and_binding_survives_reopen() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let mut owner = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let path = fixture.root().join("effects").join(FILENAME);
    let journal = fixture
        .root()
        .join(super::super::NATIVE_NOTIFICATION_JOURNAL);
    let before = fs::read(&journal)?;
    check(&owner)?;
    assert!(!path.exists(), "credential preflight must remain read-only");
    bind(&mut owner)?;
    let bytes = fs::read(&path)?;
    let bound_journal = fs::read(&journal)?;
    assert_ne!(
        bound_journal, before,
        "binding must travel with the journal"
    );
    assert_eq!(Binding::decode(&bytes)?, expected(&owner)?);
    assert!(bytes.len() <= MAX_BYTES);
    assert!(owner.journal.custody_binding().is_some());
    assert_eq!(owner.journal.operations().count(), 0);
    assert_eq!(owner.journal.obligations().count(), 0);
    bind(&mut owner)?;
    assert_eq!(fs::read(&path)?, bytes);
    assert_eq!(
        fs::read(&journal)?,
        bound_journal,
        "an exact binding retry must not append another record"
    );
    drop(owner);
    let reopened = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    check(&reopened)?;
    assert_eq!(fs::read(&path)?, bytes);
    Ok(())
}

#[test]
fn prepared_only_history_can_bind_without_replacing_its_original_intent() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let mut owner = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let operation = prepare(&mut owner, "prepared-only")?;
    let before = owner
        .journal
        .operation(&operation)
        .ok_or("missing prepared receipt")?
        .clone();
    check(&owner)?;
    bind(&mut owner)?;
    assert_eq!(owner.journal.operation(&operation), Some(&before));
    assert_eq!(
        owner
            .status(&operation)?
            .ok_or("missing status")?
            .operation
            .state,
        EffectState::Prepared
    );
    Ok(())
}

#[test]
fn absent_location_after_legacy_or_current_commit_never_bootstraps_dispatch() -> TestResult {
    for had_binding in [false, true] {
        let fixture = NativeAlertFixture::new()?;
        let mut owner =
            NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
        let path = fixture.root().join("effects").join(FILENAME);
        if had_binding {
            bind(&mut owner)?;
        }
        let operation = prepare(&mut owner, "committed-before-fence-loss")?;
        commit(&mut owner, &operation)?;
        if had_binding {
            fs::remove_file(&path)?;
        }
        assert!(check(&owner).is_err());
        assert!(bind(&mut owner).is_err());
        assert!(!path.exists());
        let status = owner
            .status(&operation)?
            .ok_or("committed status disappeared")?;
        assert_eq!(status.operation.state, EffectState::Committed);
        assert!(status.reconciliation_required);
    }
    Ok(())
}

struct RelocatedRoot {
    original: PathBuf,
    relocated: PathBuf,
}
impl Drop for RelocatedRoot {
    fn drop(&mut self) {
        let _ = fs::rename(&self.relocated, &self.original);
    }
}

#[test]
fn moving_the_same_deployment_preserves_status_but_cannot_authorize_another_dispatch() -> TestResult
{
    let fixture = NativeAlertFixture::new()?;
    let mut owner = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    bind(&mut owner)?;
    let operation = prepare(&mut owner, "relocated-committed-operation")?;
    commit(&mut owner, &operation)?;
    let before = fs::read(fixture.root().join("effects").join(FILENAME))?;
    let old_pin = owner.journal.store_pin();
    drop(owner);
    let moved = RelocatedRoot {
        original: fixture.root().to_path_buf(),
        relocated: fixture.root().with_extension("relocated"),
    };
    fs::rename(&moved.original, &moved.relocated)?;
    let mut relocated =
        NativeNotificationDelivery::open(&moved.relocated, &fixture.cx, &fixture.tree)?;
    assert_eq!(
        relocated.journal.store_pin(),
        old_pin,
        "this is the same physical journal"
    );
    assert!(check(&relocated).is_err());
    assert!(bind(&mut relocated).is_err());
    assert_eq!(
        relocated
            .status(&operation)?
            .ok_or("relocated status absent")?
            .operation
            .state,
        EffectState::Committed
    );
    assert_eq!(
        fs::read(moved.relocated.join("effects").join(FILENAME))?,
        before
    );
    drop(relocated);
    drop(moved);
    Ok(())
}

#[test]
fn a_byte_identical_effect_journal_replacement_cannot_reuse_location_authority() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let mut owner = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    bind(&mut owner)?;
    let operation = prepare(&mut owner, "copied-journal-operation")?;
    commit(&mut owner, &operation)?;
    let old_pin = owner.journal.store_pin();
    drop(owner);
    let path = fixture
        .root()
        .join(super::super::NATIVE_NOTIFICATION_JOURNAL);
    let original = path.with_extension("retained");
    fs::rename(&path, &original)?;
    fs::copy(&original, &path)?;
    let mut copied = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    assert_ne!(copied.journal.store_pin(), old_pin);
    assert!(check(&copied).is_err());
    assert!(bind(&mut copied).is_err());
    assert_eq!(
        copied
            .status(&operation)?
            .ok_or("copied status absent")?
            .operation
            .state,
        EffectState::Committed
    );
    Ok(())
}

#[test]
fn malformed_oversized_or_symlinked_location_is_preserved_and_refused() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let mut owner = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    bind(&mut owner)?;
    let path = fixture.root().join("effects").join(FILENAME);
    let valid = fs::read(&path)?;
    let mut trailing = valid.clone();
    trailing.push(0);
    for bytes in [b"incomplete".to_vec(), trailing, vec![0; MAX_BYTES + 1]] {
        fs::write(&path, &bytes)?;
        assert!(check(&owner).is_err());
        assert!(bind(&mut owner).is_err());
        assert_eq!(fs::read(&path)?, bytes);
    }
    fs::remove_file(&path)?;
    let target = fixture
        .root()
        .join("effects")
        .join("test-location-link-target");
    fs::write(&target, &valid)?;
    std::os::unix::fs::symlink(&target, &path)?;
    assert!(check(&owner).is_err());
    assert!(bind(&mut owner).is_err());
    assert_eq!(fs::read_link(&path)?, target);
    assert_eq!(fs::read(&target)?, valid);
    Ok(())
}

#[test]
fn fully_staged_binding_recovers_but_partial_stage_is_never_rewritten() -> TestResult {
    for complete in [false, true] {
        let fixture = NativeAlertFixture::new()?;
        let mut owner =
            NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
        let bytes = expected(&owner)?.bytes();
        let directory = directory(&owner)?;
        let staged = directory.join(format!(
            ".native-notification-location.{}.staged",
            ContentDigest::sha256(&bytes).to_text().replace(':', "-"),
        ));
        let retained = if complete {
            bytes.clone()
        } else {
            bytes[..bytes.len() / 2].to_vec()
        };
        fs::write(&staged, &retained)?;
        let result = bind(&mut owner);
        assert_eq!(result.is_ok(), complete);
        assert!(owner.journal.custody_binding().is_some());
        assert!(
            !owner.poisoned,
            "sidecar failure must not hide readable history"
        );
        assert_eq!(fs::read(&staged)?, retained);
        if complete {
            assert_eq!(fs::read(directory.join(FILENAME))?, bytes);
            check(&owner)?;
        } else {
            assert!(!directory.join(FILENAME).exists());
        }
    }
    Ok(())
}

#[test]
fn journal_binding_survives_crash_before_sidecar_without_fabricating_an_effect() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let mut owner = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let binding = expected(&owner)?;
    owner
        .journal
        .bind_custody(EffectJournalCustodyBinding::new(
            binding.root_digest,
            binding.journal_pin,
        )?)?;
    let journal_root = owner.journal.last_root();
    let path = fixture.root().join("effects").join(FILENAME);
    assert!(!path.exists());
    drop(owner);
    let mut reopened =
        NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    check(&reopened)?;
    assert!(
        !path.exists(),
        "read-only preflight cannot finish a publication"
    );
    bind(&mut reopened)?;
    assert_eq!(reopened.journal.last_root(), journal_root);
    assert_eq!(reopened.journal.operations().count(), 0);
    assert_eq!(reopened.journal.obligations().count(), 0);
    check(&reopened)?;
    Ok(())
}

#[test]
fn a_sidecar_cannot_restore_a_missing_immutable_journal_binding() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let mut owner = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let path = fixture.root().join("effects").join(FILENAME);
    let bytes = expected(&owner)?.bytes();
    fs::write(&path, &bytes)?;
    let journal_root = owner.journal.last_root();
    assert!(check(&owner).is_err());
    assert!(bind(&mut owner).is_err());
    assert_eq!(owner.journal.last_root(), journal_root);
    assert!(owner.journal.custody_binding().is_none());
    assert_eq!(fs::read(&path)?, bytes);
    Ok(())
}

#[test]
fn moving_only_the_journal_cannot_bootstrap_b_or_revive_a_stale_sidecar_at_a() -> TestResult {
    for has_preparation in [false, true] {
        for stale_sidecar_at_b in [false, true] {
            let fixture = NativeAlertFixture::new()?;
            let mut owner =
                NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
            bind(&mut owner)?;
            let operation = if has_preparation {
                Some(prepare(&mut owner, "prepared-at-original-location")?)
            } else {
                None
            };
            let binding = expected(&owner)?;
            let original_sidecar = fs::read(fixture.root().join("effects").join(FILENAME))?;
            let journal_root = owner.journal.last_root();
            drop(owner);
            let alternate = fixture.root().join("journal-relocation-target");
            fs::create_dir_all(alternate.join("effects"))?;
            let moved = RelocatedRoot {
                original: fixture
                    .root()
                    .join(super::super::NATIVE_NOTIFICATION_JOURNAL),
                relocated: alternate.join(super::super::NATIVE_NOTIFICATION_JOURNAL),
            };
            fs::rename(&moved.original, &moved.relocated)?;
            let alternate_sidecar = alternate.join("effects").join(FILENAME);
            if stale_sidecar_at_b {
                // This models a sidecar retained by the former sidecar-only scheme. Its
                // root and physical pin look valid at B; the journal's binding must prevail.
                fs::write(
                    &alternate_sidecar,
                    Binding {
                        root_digest: fss_ipc::deployment_root_digest(&alternate),
                        journal_pin: binding.journal_pin,
                    }
                    .bytes(),
                )?;
            }
            let before = fs::read(&moved.relocated)?;
            let mut relocated =
                NativeNotificationDelivery::open(&alternate, &fixture.cx, &fixture.tree)?;
            assert_eq!(relocated.journal.store_pin(), Some(binding.journal_pin));
            assert!(check(&relocated).is_err());
            assert!(bind(&mut relocated).is_err());
            assert_eq!(fs::read(&moved.relocated)?, before);
            assert_eq!(alternate_sidecar.exists(), stale_sidecar_at_b);
            if let Some(operation) = &operation {
                assert_eq!(
                    relocated
                        .status(operation)?
                        .ok_or("historical status absent at B")?
                        .operation
                        .state,
                    EffectState::Prepared,
                );
            }
            drop(relocated);
            drop(moved);
            let mut original =
                NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
            check(&original)?;
            bind(&mut original)?;
            assert_eq!(original.journal.last_root(), journal_root);
            assert_eq!(
                fs::read(fixture.root().join("effects").join(FILENAME))?,
                original_sidecar,
            );
            // Only A ever had dispatch custody. B could not add a second native operation
            // while the journal was empty or Prepared, so returning to A cannot resend B.
            assert_eq!(
                original.journal.operations().count(),
                if has_preparation { 1 } else { 0 },
            );
        }
    }
    Ok(())
}

#[test]
fn hardlinked_journal_alias_cannot_bind_another_dispatch_location() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let mut owner = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    bind(&mut owner)?;
    let operation = prepare(&mut owner, "hardlinked-original-preparation")?;
    let original_pin = owner.journal.store_pin();
    let original_root = owner.journal.last_root();
    let alias = fixture.root().join("hardlinked-custody-target");
    fs::create_dir_all(alias.join("effects"))?;
    fs::hard_link(
        fixture
            .root()
            .join(super::super::NATIVE_NOTIFICATION_JOURNAL),
        alias.join(super::super::NATIVE_NOTIFICATION_JOURNAL),
    )?;
    drop(owner);
    let mut aliased = NativeNotificationDelivery::open(&alias, &fixture.cx, &fixture.tree)?;
    assert_eq!(aliased.journal.store_pin(), original_pin);
    assert!(check(&aliased).is_err());
    assert!(bind(&mut aliased).is_err());
    assert!(!alias.join("effects").join(FILENAME).exists());
    assert_eq!(aliased.journal.last_root(), original_root);
    assert_eq!(
        aliased
            .status(&operation)?
            .ok_or("alias status absent")?
            .operation
            .state,
        EffectState::Prepared,
    );
    drop(aliased);
    let original = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    check(&original)?;
    Ok(())
}
