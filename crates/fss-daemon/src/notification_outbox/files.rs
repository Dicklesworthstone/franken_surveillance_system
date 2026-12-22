#![forbid(unsafe_code)]
//! Exclusive local review custody using the existing file journal and trusted pin retainer.

use std::path::Path;
use std::sync::Arc;

use fss_core::reference_contract_basis;
use fss_object::{
    SpoolIo,
    effect_journal::{EffectJournalLimits, FileEffectJournal, FileTrustedRootPinRetainer},
};
use fss_runtime::effect_journal::{
    EffectJournalStore, EffectPersistenceError, EffectPinRetainer, PinRetainedEffectJournal,
};

use super::{
    DurableNotificationOutbox, MAX_NOTIFICATION_HISTORY_RECORDS, MAX_NOTIFICATION_RECORD_BYTES,
    NotificationOutboxReport, Scope, codec, invalid,
};

const JOURNAL_DIR: &str = "notification-outbox";
const CUSTODY_DIR: &str = "notification-outbox-pins";

fn exists(io: &dyn SpoolIo, path: &Path) -> Result<bool, EffectPersistenceError> {
    match io.symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => Ok(true),
        Ok(_) => Err(invalid("notification custody path is not a real directory")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(EffectPersistenceError::Storage(error.to_string())),
    }
}

pub(super) fn open_store(
    root: &Path,
    deployment_id: &str,
    io: Arc<dyn SpoolIo>,
    allow_create: bool,
) -> Result<(Scope, Box<dyn EffectJournalStore>, bool), EffectPersistenceError> {
    let root = std::path::absolute(root)
        .map_err(|error| EffectPersistenceError::Storage(error.to_string()))?;
    let scope = Scope {
        deployment_id: deployment_id.to_owned(),
        root_digest: fss_ipc::deployment_root_digest(&root),
        basis_digest: reference_contract_basis().basis_digest(),
    };
    let custody_scope = codec::scope_digest(&scope)?;
    let journal_root = root.join(JOURNAL_DIR);
    let custody_root = root.join(CUSTODY_DIR);
    let journal_exists = exists(io.as_ref(), &journal_root)?;
    let custody_exists = exists(io.as_ref(), &custody_root)?;
    let limits = EffectJournalLimits {
        max_records: MAX_NOTIFICATION_HISTORY_RECORDS,
        max_record_bytes: MAX_NOTIFICATION_RECORD_BYTES,
        max_total_bytes: 64 * 1024 * 1024,
        // This is cumulative I/O work, not an allocation. Full-prefix revalidation before
        // each append can exhaust it before the record bound; that storage error fences
        // the owner until an explicit cold reopen. No automatic eviction or retry occurs.
        max_read_bytes: 16 * 1024 * 1024 * 1024,
    };
    let custody_limits = EffectJournalLimits {
        max_records: MAX_NOTIFICATION_HISTORY_RECORDS + 1,
        ..limits
    };
    let (store, fresh) = match (journal_exists, custody_exists) {
        (false, false) if allow_create => {
            let journal = FileEffectJournal::create(&journal_root, limits, Arc::clone(&io))?;
            let keeper = FileTrustedRootPinRetainer::create(
                &custody_root,
                custody_limits,
                io,
                custody_scope,
            )?;
            (
                PinRetainedEffectJournal::new(Box::new(journal), Box::new(keeper))?,
                true,
            )
        }
        (true, true) => {
            let mut keeper = FileTrustedRootPinRetainer::open_trusting_storage(
                &custody_root,
                custody_limits,
                Arc::clone(&io),
                custody_scope,
            )?;
            let minimum = keeper
                .retained_pin()?
                .ok_or_else(|| invalid("notification bootstrap pin is missing"))?;
            let journal = FileEffectJournal::open(&journal_root, limits, io, minimum)?;
            // An ahead-of-pin head is ambiguous. Do not adopt it or reinitialize either
            // custodian. The root-pin directory is an explicit local-storage trust boundary.
            (
                PinRetainedEffectJournal::for_reconciliation(Box::new(journal), Box::new(keeper))?,
                false,
            )
        }
        _ => {
            return Err(invalid(
                "notification history or pin custody is missing or partially initialized",
            ));
        }
    };
    Ok((scope, Box::new(store), fresh))
}

/// Inspects existing custody while the daemon is stopped, without starting cameras or effects.
/// This takes exclusive locks and syncs recovered names, but creates no history and appends
/// no records. Missing, corrupt, or ambiguous custody is refused.
pub fn inspect_notification_outbox(
    root: &Path,
    deployment_id: &str,
    io: Arc<dyn SpoolIo>,
    maximum: usize,
) -> Result<NotificationOutboxReport, EffectPersistenceError> {
    DurableNotificationOutbox::open_existing(root, deployment_id, io)?.inspect(maximum)
}
