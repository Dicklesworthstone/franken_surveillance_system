#![forbid(unsafe_code)]
//! Immutable dispatch-location custody; historical status and reconciliation never use it.
//!
//! Operation IDs retain their published encoding, which includes the canonical root path.
//! This fence prevents moving the same effect journal from manufacturing a new dispatch
//! lineage. Relocation requires a future retained migration contract, never fence removal.

#[cfg(all(test, unix))]
mod tests;

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use fss_core::{CanonicalDecoder, CanonicalEncoder, ContentDigest, EffectState};
use fss_reference::{EffectJournalCustodyBinding, MAX_EFFECT_CUSTODY_BINDING_BYTES};

use super::{
    JOURNAL_APPEND_RESERVE, MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES,
    NATIVE_NOTIFICATION_EFFECT_CLASS, NativeNotificationDelivery, NativeNotificationError,
    OPERATION_PREFIX,
};

const DOMAIN: &str = "fss.daemon.native_notification_location.v1";
const FILE_ROLE: &str = "native_notification_location";
const FILENAME: &str = "native-notification-location.fssl";
const MAX_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Binding {
    root_digest: ContentDigest,
    journal_pin: ContentDigest,
}

impl Binding {
    fn bytes(self) -> Vec<u8> {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(DOMAIN);
        encoder.digest(self.root_digest);
        encoder.digest(self.journal_pin);
        encoder.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, NativeNotificationError> {
        let mut decoder = CanonicalDecoder::new(bytes);
        if decoder.text().map_err(|_| malformed())? != DOMAIN {
            return Err(malformed());
        }
        let binding = Self {
            root_digest: decoder.digest().map_err(|_| malformed())?,
            journal_pin: decoder.digest().map_err(|_| malformed())?,
        };
        decoder.ensure_finished().map_err(|_| malformed())?;
        if binding.bytes() != bytes {
            return Err(malformed());
        }
        Ok(binding)
    }
}

fn malformed() -> NativeNotificationError {
    NativeNotificationError::Custody("native dispatch location has malformed canonical custody")
}

fn refused(detail: &'static str) -> NativeNotificationError {
    NativeNotificationError::Custody(detail)
}

fn expected(owner: &NativeNotificationDelivery<'_>) -> Result<Binding, NativeNotificationError> {
    owner.require_custody()?;
    Ok(Binding {
        root_digest: owner.root_digest,
        journal_pin: owner.journal.store_pin().ok_or_else(|| {
            refused("native dispatch location requires physical effect-journal identity")
        })?,
    })
}

fn directory(owner: &NativeNotificationDelivery<'_>) -> Result<PathBuf, NativeNotificationError> {
    owner.require_custody()?;
    let directory = owner.root.join("effects");
    let metadata = fs::symlink_metadata(&directory)
        .map_err(|_| refused("native dispatch location directory is unavailable"))?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(refused(
            "native dispatch location requires a regular effects directory",
        ));
    }
    Ok(directory)
}

fn file_pin(metadata: &Metadata) -> Result<ContentDigest, NativeNotificationError> {
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > MAX_BYTES as u64
    {
        return Err(refused(
            "native dispatch location is not a bounded regular file",
        ));
    }
    fss_ledger::store_pin_of(FILE_ROLE, metadata)
        .ok_or_else(|| refused("native dispatch location lacks physical file identity"))
}

/// Reads at most MAX_BYTES + 1 through one descriptor, checking path identity on both sides.
fn read(
    owner: &NativeNotificationDelivery<'_>,
    path: &Path,
) -> Result<Option<(Binding, File)>, NativeNotificationError> {
    owner.require_custody()?;
    let before = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(refused("cannot inspect native dispatch location custody")),
    };
    let pin = file_pin(&before)?;
    let mut file =
        File::open(path).map_err(|_| refused("cannot open native dispatch location custody"))?;
    let opened = file
        .metadata()
        .map_err(|_| refused("cannot identify native dispatch location descriptor"))?;
    if file_pin(&opened)? != pin {
        return Err(refused(
            "native dispatch location identity changed during open",
        ));
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    (&mut file)
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| refused("cannot read native dispatch location custody"))?;
    if bytes.len() > MAX_BYTES {
        return Err(refused(
            "native dispatch location exceeds its complete-read bound",
        ));
    }
    let after = fs::symlink_metadata(path)
        .map_err(|_| refused("native dispatch location disappeared during read"))?;
    if file_pin(&after)? != pin || after.len() != bytes.len() as u64 {
        return Err(refused(
            "native dispatch location identity or length changed during read",
        ));
    }
    owner.require_custody()?;
    Ok(Some((Binding::decode(&bytes)?, file)))
}

fn require_bootstrap_history(
    owner: &NativeNotificationDelivery<'_>,
) -> Result<(), NativeNotificationError> {
    // The exclusive owner already replayed the entire bounded journal. A missing fence
    // cannot establish the original location of a legacy or previously committed effect.
    if owner.journal.operations().any(|operation| {
        (operation.intent.effect_class == NATIVE_NOTIFICATION_EFFECT_CLASS
            || operation
                .intent
                .operation_id
                .as_str()
                .starts_with(OPERATION_PREFIX))
            && operation.state != EffectState::Prepared
    }) {
        return Err(refused(
            "native dispatch location is missing after non-Prepared history; inspect status or reconcile, never recreate dispatch lineage",
        ));
    }
    Ok(())
}

fn require_same(actual: Binding, expected: Binding) -> Result<(), NativeNotificationError> {
    if actual != expected {
        return Err(refused(
            "native dispatch location or effect owner changed; relocation requires a retained migration and cannot authorize another attempt",
        ));
    }
    Ok(())
}

/// The hash-chained journal owns the binding. A directory-local sidecar alone could survive
/// an A -> B -> A journal move and revive an obsolete operation-ID namespace at A.
fn journal_binding_matches(
    owner: &NativeNotificationDelivery<'_>,
    expected: Binding,
) -> Result<bool, NativeNotificationError> {
    let Some(binding) = owner.journal.custody_binding() else {
        require_bootstrap_history(owner)?;
        return Ok(false);
    };
    require_same(
        Binding {
            root_digest: binding.deployment_root_digest(),
            journal_pin: binding.effect_store_pin(),
        },
        expected,
    )?;
    Ok(true)
}

/// Read-only admission before credentials. Empty and Prepared-only journals may bind later,
/// under fresh dispatch authority; every other missing binding refuses new dispatch.
pub(super) fn check(owner: &NativeNotificationDelivery<'_>) -> Result<(), NativeNotificationError> {
    let expected = expected(owner)?;
    let journal_bound = journal_binding_matches(owner, expected)?;
    let path = directory(owner)?.join(FILENAME);
    match read(owner, &path)? {
        Some((actual, _)) => {
            require_same(actual, expected)?;
            if !journal_bound {
                return Err(refused(
                    "native dispatch sidecar has no immutable journal custody binding",
                ));
            }
        }
        None => require_bootstrap_history(owner)?,
    }
    owner.require_custody()
}

/// Retains the journal binding, then its sidecar, inside the fresh dispatch authority gate.
/// The binding travels with the same physical journal across moves and hardlink aliases.
/// Atomic sidecar publication never overwrites an existing binding; an exact interrupted
/// publication can finish only while no native effect has crossed preparation.
pub(super) fn bind(
    owner: &mut NativeNotificationDelivery<'_>,
) -> Result<(), NativeNotificationError> {
    let expected = expected(owner)?;
    let journal_bound = journal_binding_matches(owner, expected)?;
    let directory = directory(owner)?;
    let path = directory.join(FILENAME);
    if let Some((actual, file)) = read(owner, &path)? {
        require_same(actual, expected)?;
        if !journal_bound {
            return Err(refused(
                "native dispatch sidecar has no immutable journal custody binding",
            ));
        }
        file.sync_all()
            .map_err(|_| refused("cannot synchronize native dispatch location"))?;
        sync_directory(&directory)?;
        return check(owner);
    }
    require_bootstrap_history(owner)?;
    if !journal_bound {
        // Keep the full effect append reserve after adding the metadata payload and a
        // conservative framing allowance (the current journal framing uses 128 bytes).
        if owner
            .journal
            .committed_len()
            .saturating_add(JOURNAL_APPEND_RESERVE)
            .saturating_add(MAX_EFFECT_CUSTODY_BINDING_BYTES as u64)
            .saturating_add(1024)
            > MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES as u64
        {
            return Err(refused(
                "native dispatch custody binding lacks bounded journal append capacity",
            ));
        }
        let binding = EffectJournalCustodyBinding::new(expected.root_digest, expected.journal_pin)
            .map_err(|_| refused("native dispatch journal custody binding is invalid"))?;
        owner
            .journal
            .bind_custody(binding)
            .map_err(|error| owner.poison_journal(error))?;
        // An ambiguous journal append poisons this owner above. Later sidecar failures do
        // not poison a successful binding: exact status/reconciliation remains available.
        if !journal_binding_matches(owner, expected)? {
            return Err(refused(
                "native dispatch journal custody binding was not retained",
            ));
        }
        owner.require_custody()?;
    }
    let bytes = expected.bytes();
    let staged = directory.join(format!(
        ".native-notification-location.{}.staged",
        ContentDigest::sha256(&bytes).to_text().replace(':', "-"),
    ));
    match read(owner, &staged)? {
        Some((actual, file)) => {
            require_same(actual, expected)?;
            file.sync_all()
                .map_err(|_| refused("cannot synchronize staged native dispatch location"))?;
        }
        None => {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&staged)
                .map_err(|_| refused("cannot create staged native dispatch location"))?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|_| refused("cannot durably stage native dispatch location"))?;
        }
    }
    owner.require_custody()?;
    let (actual, _) = read(owner, &staged)?
        .ok_or_else(|| refused("staged native dispatch location disappeared"))?;
    require_same(actual, expected)?;
    match fs::hard_link(&staged, &path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => {
            return Err(refused(
                "cannot atomically publish native dispatch location",
            ));
        }
    }
    let (actual, file) = read(owner, &path)?
        .ok_or_else(|| refused("published native dispatch location disappeared"))?;
    require_same(actual, expected)?;
    file.sync_all()
        .map_err(|_| refused("cannot synchronize published native dispatch location"))?;
    sync_directory(&directory)?;
    owner.require_custody()?;
    // Keep harmless staged bytes. They are immutable and at most one bounded record for
    // this binding; retaining them makes a crash before/after publication deterministic.
    check(owner)
}

fn sync_directory(directory: &Path) -> Result<(), NativeNotificationError> {
    File::open(directory)
        .and_then(|file| file.sync_all())
        .map_err(|_| refused("cannot synchronize native dispatch location directory"))
}
