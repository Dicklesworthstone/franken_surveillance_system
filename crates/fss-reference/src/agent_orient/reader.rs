#![forbid(unsafe_code)]
//! Read-only deployment history reader, metadata read budget, and cancellable journal I/O.

use std::fs;
use std::io;
use std::path::Path;

use fss_core::semantic_observer::{
    MAX_OBSERVER_OUTCOMES_FILE_BYTES, MAX_OBSERVER_OUTCOMES_STAGING_BYTES,
    OBSERVER_OUTCOMES_FILENAME, OBSERVER_OUTCOMES_STAGING_FILENAME, ObserverOutcomeLedger,
    ObserverOutcomeStageRecord,
};
use fss_core::{ContentDigest, EvidenceDeltaBatch, LedgerAnchor};

pub use super::io_budget::MetadataReadBudget;
pub(super) use super::io_budget::{CancellableHistoryJournal, Reader, ReadonlyPackCatalog};
use super::standing::Standing;
use super::types::{
    DeploymentReadError, DeploymentSnapshot, HistoryPosition, OrientLimits, corrupt,
};
use crate::doctor::{self, DoctorIo, DoctorLimits, DoctorVerdict};
use crate::migration::basis::ReplayedEpochs;
use crate::migration::{
    DeploymentLayoutV2, MIGRATION_RECEIPT_FILENAME, MigrationEquivalenceReceipt,
    VerifiedMigrationBasis,
};
use crate::reference_deployment::{DEPLOYMENT_LAYOUT_FILENAME, DeploymentLayout};

#[derive(Clone, Copy)]
enum JournalScope {
    Agent,
    SeparateStatus,
}

/// A single request owns this proof. No subsequent operation can borrow
/// the doctor's earlier observation of the authority journal.
struct CheckedEpochs {
    layout: ContentDigest,
    bytes: u64,
    replay: ReplayedEpochs,
}

struct EpochRead<'a> {
    maximum: usize,
    cancelled: Option<&'a dyn Fn() -> bool>,
    checked: Option<Result<CheckedEpochs, DeploymentReadError>>,
}

impl doctor::EpochInspector for EpochRead<'_> {
    fn inspect(
        &mut self,
        directory: &Path,
        site: &str,
        layout: ContentDigest,
    ) -> Result<&fss_ledger::EpochLedgerInspection, String> {
        let mut reader = Reader {
            files_read: 0,
            bytes_read: 0,
            budget: None,
            cancelled: self.cancelled,
            pack_catalog: None,
        };
        let result = reader
            .read_epochs(directory, site, self.maximum)
            .map(|replay| CheckedEpochs {
                layout,
                bytes: reader.bytes_read,
                replay,
            });
        self.checked
            .insert(result)
            .as_ref()
            .map(|proof| proof.replay.inspection())
            .map_err(ToString::to_string)
    }
}

struct HistoryHealth {
    verdict: DoctorVerdict,
    inspected: bool,
    checked: Option<CheckedEpochs>,
}

impl HistoryHealth {
    fn inspect(
        root: &Path,
        limits: &OrientLimits,
        cancelled: Option<&(dyn Fn() -> bool + Sync)>,
    ) -> Result<Self, DeploymentReadError> {
        let mut epochs = EpochRead {
            maximum: limits.max_journal_bytes,
            cancelled: cancelled.map(|probe| probe as &dyn Fn() -> bool),
            checked: None,
        };
        let io = DoctorIo::host();
        let bounds = DoctorLimits::default();
        let report = match cancelled {
            Some(probe) => {
                doctor::inspect_cancellable_with_epochs(root, io, bounds, probe, Some(&mut epochs))
                    .ok_or_else(|| corrupt("retained read authority cancelled"))?
            }
            None => doctor::inspect_with_epochs(root, io, bounds, Some(&mut epochs)),
        };
        match report.verdict {
            DoctorVerdict::NotADeployment => {
                return Err(DeploymentReadError::NotADeployment {
                    reason: "the root is missing, is not a directory, or has no valid LAYOUT \
                             (see `fss doctor --json --root <dir>`)"
                        .to_owned(),
                });
            }
            DoctorVerdict::Unreadable => {
                return Err(DeploymentReadError::Unreadable {
                    reason: "the deployment root or its LAYOUT cannot be read".to_owned(),
                });
            }
            DoctorVerdict::Healthy | DoctorVerdict::AttentionRequired => {}
        }
        // Never reuse a possibly stale prefix. A failed bounded read is
        // terminal even if a later opening of the deployment might succeed.
        let checked = epochs
            .checked
            .transpose()?
            .filter(|_| !report.possibly_stale);
        Ok(Self {
            verdict: report.verdict,
            inspected: true,
            checked,
        })
    }
}

/// Every committed prefix of one deployment root, read once without writing anything under it.
///
/// [`Self::read`] classifies the root with the read-only doctor, parses `LAYOUT` with a bound,
/// replays the committed authority ledger through [`fss_ledger::inspect_durable`] (and recomputes
/// the committed position of every batch with [`fss_ledger::committed_batch_positions`], refusing
/// a ledger whose records do not reproduce), and reads the durable effect journal once with a
/// bound, replaying its committed records. [`Self::snapshot_at`] then compiles the snapshot of any
/// committed position from the ledger batches through its commit sequence, the effect records
/// through its record count, and the spool objects those batches name. Observer disclosure
/// also requires current deletion, policy and ledger checks, even for a cached position. Both
/// journals are append-only, so the snapshot of an earlier position is the state the root held
/// when that position was its head (the doctor verdict and tail flags describe the files as read
/// now).
#[derive(Clone, Debug)]
pub struct DeploymentHistory {
    pub(super) site_lineage: String,
    pub(super) root: std::path::PathBuf,
    pub(super) standing: Standing,
    pub(super) objects: std::path::PathBuf,
    pub(super) doctor_verdict: DoctorVerdict,
    pub(super) doctor_inspected: bool,
    pub(super) unrooted_spool: bool,
    pub(super) layout_bytes: u64,
    pub(super) layout_digest: ContentDigest,
    pub(super) genesis_anchor: LedgerAnchor,
    // Only V1 inspection already materializes the current object map. Native
    // inspection verifies a trie and returns its count, never an empty map.
    reference_snapshot: Option<fss_core::LedgerSnapshot>,
    verified_live_objects: u64,
    pub(super) batches: Vec<EvidenceDeltaBatch>,
    pub(super) ledger_positions: Vec<fss_ledger::CommittedBatchPosition>,
    pub(super) ledger_tail_uncommitted: bool,
    /// Committed effect-journal bytes (tail excluded), or `None` when the journal is absent.
    pub(super) effect_bytes: Option<Vec<u8>>,
    pub(super) effect_records: Vec<fss_ledger::JournalRecord>,
    pub(super) effect_tail_uncommitted: bool,
    pub(super) limits: OrientLimits,
    pub(super) metadata_budget: Option<MetadataReadBudget>,
    // Payloads actually read by this history, independent of concurrent
    // users of the same allowance and probes of absent optional files.
    metadata_files_read: u64,
    metadata_bytes_read: u64,
    pub(super) pack_catalog: Option<ReadonlyPackCatalog>,
    /// Exact legacy interpretation admitted from a verified canonical migration prefix.
    pub(super) migration: Option<VerifiedMigrationBasis>,
    /// Verified read-only durable observer outcome ledger (`state/observer_outcomes.bin`), if any.
    pub(super) observer_outcomes: Option<ObserverOutcomeLedger>,
    /// Uncommitted pre-publication observer staging receipt (`state/observer_outcomes.staging.bin`), if any.
    pub(super) observer_pending_stage: Option<ObserverOutcomeStageRecord>,
}

impl DeploymentHistory {
    /// Compare the committed authority and effect prefixes and their interpretation.
    /// A caller requiring clean journals must check uncommitted tails separately.
    pub(crate) fn same_committed_basis(&self, other: &Self) -> bool {
        self.layout_digest == other.layout_digest
            && self.site_lineage == other.site_lineage
            && self.migration == other.migration
            && self.head() == other.head()
            && self.roots_at(self.head()) == other.roots_at(other.head())
            && self.observer_outcomes == other.observer_outcomes
    }

    /// A cached prefix cannot confer continuing disclosure rights. Require
    /// a fresh history if its observer policy or outcome ledger changed. A crash
    /// can leave the sidecar unchanged after a native mask commit, so verify the
    /// same authority roots as an immutable retained read before releasing detail.
    pub(super) fn revalidate_observer_outcomes(
        &self,
        reader: &mut Reader<'_>,
    ) -> Result<(), DeploymentReadError> {
        // Share the caller's non-replenishing allowance. This reads metadata
        // only, without running the doctor or recursively building a snapshot.
        let budget = reader.budget.clone().unwrap_or_default();
        let scope = if matches!(self.standing, Standing::Separate) {
            JournalScope::SeparateStatus
        } else {
            JournalScope::Agent
        };
        let current =
            Self::read_metadata_with_scope(&self.root, &self.limits, &budget, scope, &|| {
                reader.cancelled.is_some_and(|cancel| cancel())
            })?;
        if !self.same_committed_basis(&current) {
            return Err(DeploymentReadError::Unreadable {
                reason: "observer disclosure basis changed, reopen the deployment history"
                    .to_owned(),
            });
        }
        // The metadata reader already counted the native epoch files and all
        // their bytes. A logical committed prefix is not another physical read.
        reader.bytes_read += current.metadata_bytes_read;
        reader.files_read += current.metadata_files_read;
        Ok(())
    }

    /// Reads the committed history of one deployment root without writing anything under it.
    ///
    /// A missing root, a non-directory, or a root without a parseable `LAYOUT` is
    /// [`DeploymentReadError::NotADeployment`]; an access failure is
    /// [`DeploymentReadError::Unreadable`]; history that fails replay or rehash is
    /// [`DeploymentReadError::Corrupt`]. An incomplete journal tail is not an error: only the
    /// committed prefix is read, and the history records that the tail exists.
    pub fn read(root: &Path, limits: &OrientLimits) -> Result<Self, DeploymentReadError> {
        Self::read_with_scope(root, limits, JournalScope::Agent)
    }

    /// Status opens and verifies the separate journal under its own inventory limits.
    pub(crate) fn read_for_status(
        root: &Path,
        limits: &OrientLimits,
    ) -> Result<Self, DeploymentReadError> {
        Self::read_with_scope(root, limits, JournalScope::SeparateStatus)
    }

    fn read_with_scope(
        root: &Path,
        limits: &OrientLimits,
        scope: JournalScope,
    ) -> Result<Self, DeploymentReadError> {
        Self::read_inner(
            root,
            limits,
            HistoryHealth::inspect(root, limits, None)?,
            scope,
            None,
            None,
            None,
        )
    }

    /// Reads committed history under a request-owned cancellation probe.
    ///
    /// The doctor and journal capabilities check cancellation before and after each admitted
    /// call. Cancellation is sticky for this read and never produces a successful partial
    /// history. A bounded host call already in progress cannot be preempted. The caller must
    /// classify a stopped request from its cancellation authority, rather than from a health
    /// verdict or an integrity error.
    pub fn read_cancellable(
        root: &Path,
        limits: &OrientLimits,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<Self, DeploymentReadError> {
        use std::sync::atomic::{AtomicBool, Ordering};

        let observed = AtomicBool::new(false);
        let stopped = || {
            if observed.load(Ordering::Acquire) || cancelled() {
                observed.store(true, Ordering::Release);
                true
            } else {
                false
            }
        };
        let journal = CancellableHistoryJournal {
            cancelled: &stopped,
        };
        Self::read_inner(
            root,
            limits,
            HistoryHealth::inspect(root, limits, Some(&stopped))?,
            JournalScope::Agent,
            None,
            Some(&stopped),
            Some(&journal),
        )
    }

    /// Reads committed history without performing a full-spool `fss doctor` directory scan,
    /// using an explicit externally supplied `(doctor_verdict, doctor_inspected)` state derived
    /// from an anchor-bound [`fss_projection_store::DoctorScrubReceipt`] (or conservative
    /// `(DoctorVerdict::AttentionRequired, false)` when no current scrub receipt exists).
    pub fn read_decoupled_cancellable(
        root: &Path,
        limits: &OrientLimits,
        doctor_verdict: DoctorVerdict,
        doctor_inspected: bool,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<Self, DeploymentReadError> {
        use std::sync::atomic::{AtomicBool, Ordering};

        let observed = AtomicBool::new(false);
        let stopped = || {
            if observed.load(Ordering::Acquire) || cancelled() {
                observed.store(true, Ordering::Release);
                true
            } else {
                false
            }
        };
        if stopped() {
            return Err(corrupt("retained read authority cancelled"));
        }
        let metadata = fs::symlink_metadata(root);
        if stopped() {
            return Err(corrupt("retained read authority cancelled"));
        }
        if !metadata
            .map_err(|_| DeploymentReadError::NotADeployment {
                reason: "the root is missing, is not a directory, or has no valid LAYOUT \
                         (see `fss doctor --json --root <dir>`)"
                    .to_owned(),
            })?
            .file_type()
            .is_dir()
        {
            return Err(DeploymentReadError::NotADeployment {
                reason: "deployment root is not a non-symlink directory".to_owned(),
            });
        }
        let journal = CancellableHistoryJournal {
            cancelled: &stopped,
        };
        Self::read_inner(
            root,
            limits,
            HistoryHealth {
                verdict: doctor_verdict,
                inspected: doctor_inspected,
                checked: None,
            },
            JournalScope::Agent,
            None,
            Some(&stopped),
            Some(&journal),
        )
    }

    /// Read committed metadata without opening original media or inspecting full spool health.
    /// This history and all snapshots derived from it share one cumulative payload allowance.
    pub fn read_metadata_bounded(
        root: &Path,
        limits: &OrientLimits,
    ) -> Result<Self, DeploymentReadError> {
        Self::read_metadata(root, limits, &MetadataReadBudget::default())
    }

    /// AOP-003 uses the same bounded metadata authority on both CLI spellings
    /// and bound sessions. A positive directory finding cannot promote an
    /// otherwise uninspected spool to healthy. Other metadata grants (including
    /// hydration) never acquire this directory inspection implicitly.
    pub fn read_orientation_cancellable(
        root: &Path,
        limits: &OrientLimits,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, DeploymentReadError> {
        let budget = MetadataReadBudget::default();
        let mut history = Self::read_metadata_cancellable(root, limits, &budget, cancelled)?;
        if !history.has_native_packs() {
            history.unrooted_spool = crate::doctor::unrooted_spool(&history.objects, || {
                if cancelled() {
                    return Err(io::Error::other("orientation cancelled"));
                }
                budget.allowance(0).map(|_| ())
            })
            .map_err(|_| corrupt("publication custody metadata unavailable"))?;
        }
        if cancelled() {
            return Err(corrupt("retained read authority cancelled"));
        }
        Ok(history)
    }

    /// Bounded metadata-only history. Skips the global spool doctor (which hydrates media).
    /// The conservative doctor verdict deliberately does not claim a full health inspection.
    pub(crate) fn read_metadata(
        root: &Path,
        limits: &OrientLimits,
        budget: &MetadataReadBudget,
    ) -> Result<Self, DeploymentReadError> {
        Self::read_metadata_cancellable(root, limits, budget, &|| false)
    }

    /// The borrowed admission is checked before every payload read, including history metadata.
    pub fn read_metadata_cancellable(
        root: &Path,
        limits: &OrientLimits,
        budget: &MetadataReadBudget,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, DeploymentReadError> {
        Self::read_metadata_with_scope(root, limits, budget, JournalScope::Agent, cancelled)
    }

    fn read_metadata_with_scope(
        root: &Path,
        limits: &OrientLimits,
        budget: &MetadataReadBudget,
        scope: JournalScope,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, DeploymentReadError> {
        if cancelled() {
            budget.fail();
            return Err(corrupt("retained read authority cancelled"));
        }
        let metadata = fs::symlink_metadata(root);
        if cancelled() {
            budget.fail();
            return Err(corrupt("retained read authority cancelled"));
        }
        if !metadata
            .map_err(|_| DeploymentReadError::NotADeployment {
                reason: "missing deployment root".to_owned(),
            })?
            .file_type()
            .is_dir()
        {
            return Err(DeploymentReadError::NotADeployment {
                reason: "deployment root is not a non-symlink directory".to_owned(),
            });
        }
        Self::read_inner(
            root,
            limits,
            HistoryHealth {
                verdict: DoctorVerdict::AttentionRequired,
                inspected: false,
                checked: None,
            },
            scope,
            Some(budget.clone()),
            Some(cancelled),
            None,
        )
    }

    fn read_inner(
        root: &Path,
        limits: &OrientLimits,
        health: HistoryHealth,
        scope: JournalScope,
        budget: Option<MetadataReadBudget>,
        cancelled: Option<&dyn Fn() -> bool>,
        journal_io: Option<&dyn fss_ledger::JournalReadIo>,
    ) -> Result<Self, DeploymentReadError> {
        let mut reader = Reader {
            files_read: 0,
            bytes_read: 0,
            budget: budget.clone(),
            cancelled,
            pack_catalog: None,
        };
        let layout_bytes = reader
            .read_file(
                &root.join(DEPLOYMENT_LAYOUT_FILENAME),
                limits.max_layout_bytes,
            )
            .map_err(|error| DeploymentReadError::Unreadable {
                reason: format!("LAYOUT: {error}"),
            })?
            .ok_or_else(|| DeploymentReadError::NotADeployment {
                reason: crate::doctor::missing_layout_reason(|name| {
                    reader.admit().is_ok() && fs::symlink_metadata(root.join(name)).is_ok()
                })
                .to_owned(),
            })?;
        let layout_len = layout_bytes.len() as u64;
        let layout_digest = ContentDigest::sha256(&layout_bytes);
        if health
            .checked
            .as_ref()
            .is_some_and(|proof| proof.layout != layout_digest)
        {
            return Err(corrupt("LAYOUT changed during the verified epoch read"));
        }
        let layout_text =
            String::from_utf8(layout_bytes).map_err(|_| DeploymentReadError::NotADeployment {
                reason: "LAYOUT is not UTF-8".to_owned(),
            })?;
        if let Ok(layout_v2) = DeploymentLayoutV2::parse_canonical_text(&layout_text) {
            return Self::read_inner_v2(
                root,
                layout_v2,
                scope,
                layout_len,
                layout_digest,
                limits,
                health,
                budget,
                cancelled,
                &mut reader,
            );
        }
        let doctor_verdict = health.verdict;
        let doctor_inspected = health.inspected;
        let layout = DeploymentLayout::parse_canonical_text(&layout_text).map_err(|error| {
            DeploymentReadError::NotADeployment {
                reason: format!("LAYOUT does not parse: {error}"),
            }
        })?;
        let site = layout.site_lineage.clone();

        // Metadata-only callers admit all path components before following the descriptor.
        if budget.is_some() {
            for relative in [
                &layout.objects_relpath,
                &layout.ledger_relpath,
                &layout.effects_relpath,
            ] {
                let mut path = root.to_path_buf();
                let components: Vec<_> = Path::new(relative).components().collect();
                for (index, component) in components.iter().enumerate() {
                    path.push(component.as_os_str());
                    let directory =
                        index + 1 < components.len() || relative == &layout.objects_relpath;
                    reader
                        .admit()
                        .map_err(|_| corrupt("retained read authority cancelled"))?;
                    let metadata = fs::symlink_metadata(&path);
                    reader
                        .admit()
                        .map_err(|_| corrupt("retained read authority cancelled"))?;
                    match metadata {
                        Ok(meta)
                            if !meta.file_type().is_symlink()
                                && (!directory || meta.file_type().is_dir()) => {}
                        Err(error) if !directory && error.kind() == io::ErrorKind::NotFound => {}
                        _ => {
                            return Err(corrupt(
                                "deployment metadata path is unavailable or symlinked",
                            ));
                        }
                    }
                }
            }
        }
        let ledger = if budget.is_some() {
            let path = root.join(&layout.ledger_relpath);
            let bytes = reader
                .read_file(&path, limits.max_journal_bytes)
                .map_err(|error| corrupt(format!("authority ledger: {error}")))?
                .ok_or_else(|| corrupt("authority ledger is absent"))?;
            // Replay through the native inspector using the already metered immutable bytes.
            struct BufferedJournal<'a>(&'a [u8]);
            impl fss_ledger::JournalReadIo for BufferedJournal<'_> {
                fn symlink_metadata(
                    &self,
                    _: &Path,
                ) -> io::Result<fss_ledger::JournalFileMetadata> {
                    Ok(fss_ledger::JournalFileMetadata {
                        is_file: true,
                        is_symlink: false,
                        len: self.0.len() as u64,
                    })
                }
                fn read_bounded(&self, _: &Path, maximum: usize) -> io::Result<Vec<u8>> {
                    Ok(self.0[..self.0.len().min(maximum)].to_vec())
                }
            }
            fss_ledger::inspect_durable_with_io(
                &BufferedJournal(&bytes),
                &path,
                site.clone(),
                limits.max_journal_bytes,
            )
        } else if let Some(journal_io) = journal_io {
            fss_ledger::inspect_durable_with_io(
                journal_io,
                root.join(&layout.ledger_relpath),
                site.clone(),
                limits.max_journal_bytes,
            )
        } else {
            fss_ledger::inspect_durable(
                root.join(&layout.ledger_relpath),
                site.clone(),
                limits.max_journal_bytes,
            )
        }
        .map_err(|error| corrupt(format!("authority ledger replay failed: {error}")))?;
        reader
            .admit()
            .map_err(|_| corrupt("retained read authority cancelled"))?;
        if ledger.status == fss_ledger::DurableLedgerStatus::Absent {
            return Err(DeploymentReadError::Unreadable {
                reason: "the authority ledger is missing; retained history cannot be reconstructed from an empty replacement"
                    .to_owned(),
            });
        }
        let ledger_positions = fss_ledger::committed_batch_positions(&ledger).ok_or_else(|| {
            corrupt("authority ledger records do not reproduce their committed positions")
        })?;
        let genesis_anchor = ledger.batches.first().map_or_else(
            || ledger.snapshot.anchor.clone(),
            |batch| batch.basis_anchor.clone(),
        );

        let effects_path = root.join(&layout.effects_relpath);
        let effect_file = reader
            .read_file(&effects_path, limits.max_journal_bytes)
            .map_err(|error| DeploymentReadError::Unreadable {
                reason: format!("effect journal: {error}"),
            })?;
        let (effect_bytes, effect_records, effect_tail_uncommitted) = match effect_file {
            None => (None, Vec::new(), false),
            Some(mut bytes) => {
                let report = fss_ledger::doctor(&bytes).map_err(|error| {
                    corrupt(format!("durable effect journal replay failed: {error}"))
                })?;
                let committed = usize::try_from(report.committed_len())
                    .ok()
                    .filter(|len| *len <= bytes.len())
                    .ok_or_else(|| corrupt("durable effect journal committed length overflows"))?;
                bytes.truncate(committed);
                let recovery = fss_ledger::recover_bytes(&bytes).map_err(|error| {
                    corrupt(format!("durable effect journal replay failed: {error}"))
                })?;
                // Replaying the complete committed history once validates every record, so every
                // prefix replayed later is a prefix of a valid history.
                crate::durable_effect::replay_records(recovery.records()).map_err(|error| {
                    corrupt(format!("durable effect journal replay failed: {error}"))
                })?;
                let tail = report.incomplete_tail().is_some() || report.foreign_range().is_some();
                (Some(bytes), recovery.records().to_vec(), tail)
            }
        };
        let (observer_outcomes, observer_pending_stage) =
            read_observer_outcomes_readonly(root, &mut reader)?;
        reader
            .admit()
            .map_err(|_| corrupt("retained read authority cancelled"))?;
        let ledger_tail_uncommitted = !ledger.is_clean();
        Ok(Self {
            site_lineage: site,
            root: root.to_owned(),
            objects: root.join(&layout.objects_relpath),
            doctor_verdict,
            doctor_inspected,
            unrooted_spool: false,
            layout_bytes: layout_len,
            layout_digest,
            genesis_anchor,
            verified_live_objects: ledger.snapshot.objects.len() as u64,
            reference_snapshot: Some(ledger.snapshot),
            batches: ledger.batches,
            ledger_positions,
            ledger_tail_uncommitted,
            standing: Standing::Separate,
            effect_bytes,
            effect_records,
            effect_tail_uncommitted,
            limits: *limits,
            metadata_budget: budget,
            metadata_files_read: reader.files_read,
            metadata_bytes_read: reader.bytes_read,
            pack_catalog: None,
            migration: None,
            observer_outcomes,
            observer_pending_stage,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn read_inner_v2(
        root: &Path,
        layout: DeploymentLayoutV2,
        scope: JournalScope,
        layout_len: u64,
        layout_digest: ContentDigest,
        limits: &OrientLimits,
        health: HistoryHealth,
        budget: Option<MetadataReadBudget>,
        cancelled: Option<&dyn Fn() -> bool>,
        reader: &mut Reader<'_>,
    ) -> Result<Self, DeploymentReadError> {
        let site = layout.site_lineage.clone();
        let ledger_dir = root.join(&layout.ledger_relpath);
        let objects_dir = root.join(&layout.objects_relpath);
        reader
            .admit()
            .map_err(|_| corrupt("retained read authority cancelled"))?;
        let doctor_verdict = health.verdict;
        let doctor_inspected = health.inspected;
        let inspected = match health.checked {
            Some(proof) if reader.budget.is_none() => {
                reader.files_read += proof.replay.epochs_verified();
                reader.bytes_read += proof.bytes;
                proof.replay
            }
            _ => reader.read_epochs(&ledger_dir, &site, limits.max_journal_bytes)?,
        };
        reader
            .admit()
            .map_err(|_| corrupt("retained read authority cancelled"))?;
        let pack_catalog = ReadonlyPackCatalog::scan(&objects_dir, reader).map_err(|_| {
            DeploymentReadError::Unreadable {
                reason: "native pack catalog unavailable or over budget".to_owned(),
            }
        })?;

        // Compatibility is a retained metadata dependency, not a permissive retry after a
        // native decoder fails. Read it under the same owner/budget as LAYOUT and require
        // its complete named prefix to match both v2 and original v1 commitments.
        let migration = reader
            .read_file(
                &root.join(MIGRATION_RECEIPT_FILENAME),
                limits.max_object_bytes,
            )
            .map_err(|error| corrupt(format!("migration receipt read failed: {error}")))?
            .map(|bytes| {
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| corrupt("migration receipt is not UTF-8"))?;
                let receipt =
                    MigrationEquivalenceReceipt::from_canonical_json(text, limits.max_object_bytes)
                        .map_err(|error| {
                            corrupt(format!("migration receipt failed verification: {error}"))
                        })?;
                inspected
                    .verify_prefix(&receipt, &|| cancelled.is_some_and(|probe| probe()))
                    .map_err(|error| {
                        corrupt(format!("migration prefix failed verification: {error}"))
                    })
            })
            .transpose()?;
        let inspected = inspected.into_history();

        let effects_path = root.join(&layout.effects_relpath);
        let effect_file = reader
            .read_file(&effects_path, limits.max_journal_bytes)
            .map_err(|error| DeploymentReadError::Unreadable {
                reason: format!("effect journal: {error}"),
            })?;
        let (effect_bytes, effect_records, effect_tail_uncommitted) = match effect_file {
            None => (None, Vec::new(), false),
            Some(mut bytes) => {
                let report = fss_ledger::doctor(&bytes).map_err(|error| {
                    corrupt(format!("durable effect journal replay failed: {error}"))
                })?;
                let committed = usize::try_from(report.committed_len())
                    .ok()
                    .filter(|len| *len <= bytes.len())
                    .ok_or_else(|| corrupt("durable effect journal committed length overflows"))?;
                bytes.truncate(committed);
                let recovery = fss_ledger::recover_bytes(&bytes).map_err(|error| {
                    corrupt(format!("durable effect journal replay failed: {error}"))
                })?;
                crate::durable_effect::replay_records(recovery.records()).map_err(|error| {
                    corrupt(format!("durable effect journal replay failed: {error}"))
                })?;
                let tail = report.incomplete_tail().is_some() || report.foreign_range().is_some();
                (Some(bytes), recovery.records().to_vec(), tail)
            }
        };
        let standing = match scope {
            JournalScope::SeparateStatus => Standing::Separate,
            JournalScope::Agent => Standing::read(root, reader, limits.max_journal_bytes)?,
        };
        if effect_bytes.is_none() && matches!(standing, Standing::Verified { .. }) {
            return Err(DeploymentReadError::Unreadable {
                reason: "standing history requires the primary effects journal".to_owned(),
            });
        }
        let (observer_outcomes, observer_pending_stage) =
            read_observer_outcomes_readonly(root, reader)?;
        if cancelled.is_some_and(|c| c()) {
            return Err(corrupt("retained read authority cancelled"));
        }
        let last = inspected
            .batches
            .last()
            .map_or(&inspected.genesis_anchor, |batch| &batch.new_anchor);
        if last != &inspected.head_anchor {
            return Err(corrupt(
                "native epoch head differs from the last verified batch",
            ));
        }
        Ok(Self {
            site_lineage: site,
            root: root.to_owned(),
            objects: objects_dir,
            doctor_verdict,
            doctor_inspected,
            unrooted_spool: false,
            layout_bytes: layout_len,
            layout_digest,
            genesis_anchor: inspected.genesis_anchor,
            verified_live_objects: inspected.live_objects,
            reference_snapshot: None,
            batches: inspected.batches,
            ledger_positions: inspected.positions,
            ledger_tail_uncommitted: inspected.incomplete_tail,
            standing,
            effect_bytes,
            effect_records,
            effect_tail_uncommitted,
            limits: *limits,
            metadata_budget: budget,
            metadata_files_read: reader.files_read,
            metadata_bytes_read: reader.bytes_read,
            pack_catalog: Some(pack_catalog),
            migration,
            observer_outcomes,
            observer_pending_stage,
        })
    }

    /// Transfer the V1 materialization or derive the V2 one exactly once for an
    /// immutable owner. Metadata-only orientation and revalidation need no map.
    /// Each native revision (including tombstones) replaces the prior generation.
    /// Epoch verification already checked the order, generations and head root.
    pub(crate) fn take_retained_snapshot(
        &mut self,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<fss_core::LedgerSnapshot, DeploymentReadError> {
        if cancelled() {
            return Err(corrupt("retained read authority cancelled"));
        }
        if self.pack_catalog.is_none() {
            return self
                .reference_snapshot
                .take()
                .ok_or_else(|| corrupt("missing reference ledger head"));
        }
        let mut objects = std::collections::BTreeMap::new();
        for batch in &self.batches {
            if cancelled() {
                return Err(corrupt("retained read authority cancelled"));
            }
            for delta in &batch.deltas {
                if cancelled() {
                    return Err(corrupt("retained read authority cancelled"));
                }
                objects.insert(
                    delta.object_id.clone(),
                    fss_core::ObjectRevision::from(delta),
                );
            }
        }
        if objects.len() as u64 != self.verified_live_objects {
            return Err(corrupt(
                "native revision count differs from the verified ledger",
            ));
        }
        let anchor = self
            .batches
            .last()
            .map_or(&self.genesis_anchor, |batch| &batch.new_anchor);
        Ok(fss_core::LedgerSnapshot {
            anchor: anchor.clone(),
            objects,
        })
    }

    pub(crate) fn has_uncommitted_tail(&self) -> bool {
        self.ledger_tail_uncommitted || self.effect_tail_uncommitted
    }

    pub(crate) fn metadata_layout_digest(&self) -> ContentDigest {
        self.layout_digest
    }

    /// Site lineage from `LAYOUT`.
    #[must_use]
    pub fn site_lineage(&self) -> &str {
        &self.site_lineage
    }

    /// Bounds the history was read under; every snapshot applies them too.
    #[must_use]
    pub const fn limits(&self) -> &OrientLimits {
        &self.limits
    }

    /// Exact source namespace offered to an adjacent-replay caller's I/O authority.
    pub fn replay_objects_root(&self) -> &Path {
        &self.objects
    }

    /// The next retained ledger commit, without hydrating any intervening or future object.
    pub(crate) fn next_ledger_commit(&self, after: u64, through: u64) -> Option<u64> {
        self.batches
            .iter()
            .map(|batch| batch.new_anchor.commit_sequence)
            .find(|sequence| *sequence > after && *sequence <= through)
    }

    /// Exact committed head history for the optional wait's typed custody verification.
    pub(crate) fn batches_through_head(&self) -> &[EvidenceDeltaBatch] {
        &self.batches
    }

    pub(crate) fn has_native_packs(&self) -> bool {
        self.pack_catalog.is_some()
    }

    /// Exact immutable compatibility admitted from the receipt-named canonical prefix.
    /// This grants no read or effect authority and never extends to a later native delta.
    #[must_use]
    pub fn verified_migration_basis(&self) -> Option<&VerifiedMigrationBasis> {
        self.migration.as_ref()
    }

    /// Native source consumers meter complete pack records before I/O, including framing.
    /// Never falls back to a loose object when native custody is absent or corrupt.
    pub(crate) fn read_native_pack_object(
        &self,
        digest: ContentDigest,
        maximum: usize,
        budget: &MetadataReadBudget,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(u16, Vec<u8>), DeploymentReadError> {
        if cancelled() {
            return Err(corrupt("native pack read cancelled"));
        }
        let catalog = self
            .pack_catalog
            .as_ref()
            .ok_or_else(|| corrupt("native pack custody absent"))?;
        let result = catalog
            .read_verified_record(digest, maximum, Some(budget))?
            .ok_or_else(|| corrupt("native pack object is absent"))?;
        if cancelled() {
            return Err(corrupt("native pack read cancelled"));
        }
        Ok(result)
    }

    /// One bounded source object for the separately admitted wait custody read. The caller
    /// checks live authority/deadline, committed deletions, and local tombstones at its boundary.
    pub(crate) fn wait_read_object(
        &self,
        digest: ContentDigest,
        maximum: usize,
    ) -> Result<Vec<u8>, fss_publication::LocalPublicationError> {
        // Preserve the owner's typed over-limit distinction for the wait budget response.
        fss_publication::read_verified(
            &self.objects,
            digest,
            maximum.min(self.limits.max_object_bytes),
        )
    }

    /// Targeted availability check: no catalogue scan, lock, hold, or repair. Even malformed
    /// local tombstone markers deny this exact object; they never authorize raw payload reuse.
    pub(crate) fn wait_check_tombstone(
        &self,
        digest: ContentDigest,
    ) -> Result<(), DeploymentReadError> {
        let directory = self.objects.join(fss_publication::LOCAL_TOMBSTONES_DIR);
        match fs::symlink_metadata(&directory) {
            Ok(meta) if meta.file_type().is_dir() => {}
            _ => {
                return Err(corrupt(
                    "source custody tombstone directory is unverifiable",
                ));
            }
        }
        let stem = digest.to_text().replacen(':', "-", 1);
        for suffix in ["", fss_publication::ROOT_INDETERMINATE_SUFFIX] {
            let path = directory.join(format!(
                "{stem}{}{suffix}",
                fss_publication::TOMBSTONE_RECORD_SUFFIX
            ));
            match fs::symlink_metadata(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => {
                    return Err(corrupt(format!(
                        "source custody object {digest} is tombstoned or its tombstone state is unverifiable"
                    )));
                }
            }
        }
        Ok(())
    }

    /// One exact publication record under the wait caller's read admission. Pending or
    /// indeterminate replacement of the selected slot cannot be treated as durable custody.
    pub(crate) fn wait_read_publication(
        &self,
        slot: &fss_publication::SlotName,
        maximum: usize,
    ) -> Result<Vec<u8>, DeploymentReadError> {
        self.wait_read_publication_cancellable(slot, maximum, &|| false)
    }

    pub(crate) fn wait_read_publication_cancellable(
        &self,
        slot: &fss_publication::SlotName,
        maximum: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, DeploymentReadError> {
        let directory = self.objects.join(fss_publication::LOCAL_ROOTS_DIR);
        if !fs::symlink_metadata(&directory)
            .map_err(|_| corrupt("source custody root directory is unavailable"))?
            .file_type()
            .is_dir()
        {
            return Err(corrupt("source custody root directory is not a directory"));
        }
        let name = format!("{slot}{}", fss_publication::ROOT_RECORD_SUFFIX);
        for suffix in [
            fss_publication::ROOT_TEMP_SUFFIX,
            fss_publication::ROOT_INDETERMINATE_SUFFIX,
        ] {
            match fs::symlink_metadata(directory.join(format!("{name}{suffix}"))) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => {
                    return Err(corrupt(format!(
                        "source custody publication {slot} is in flight or unverifiable"
                    )));
                }
            }
        }
        Reader {
            files_read: 0,
            bytes_read: 0,
            budget: self.metadata_budget.clone(),
            cancelled: Some(cancelled),
            pack_catalog: self.pack_catalog.as_ref(),
        }
        .read_file(&directory.join(name), maximum)
        .map_err(|error| {
            if let Some(budget) = &self.metadata_budget {
                budget.fail();
            }
            corrupt(format!(
                "source custody publication {slot} cannot be read: {error}"
            ))
        })?
        .ok_or_else(|| corrupt(format!("source custody publication {slot} is missing")))
    }

    /// The committed head: the last ledger batch and every committed effect record.
    #[must_use]
    pub fn head(&self) -> HistoryPosition {
        HistoryPosition {
            commit_sequence: self
                .batches
                .last()
                .map_or(self.genesis_anchor.commit_sequence, |batch| {
                    batch.new_anchor.commit_sequence
                }),
            effect_records: self
                .effect_bytes
                .as_ref()
                .map(|_| self.effect_records.len() as u64),
        }
    }

    /// Ledger batches committed through `commit_sequence`, or `None` when no committed prefix ends
    /// there.
    pub(super) fn ledger_prefix(&self, commit_sequence: u64) -> Option<usize> {
        if commit_sequence == self.genesis_anchor.commit_sequence {
            return Some(0);
        }
        self.batches
            .iter()
            .position(|batch| batch.new_anchor.commit_sequence == commit_sequence)
            .map(|index| index + 1)
    }

    /// Effect records committed in `position`, or `None` when the position names more records
    /// than the journal holds (or a journal that no longer exists).
    pub(super) fn effect_prefix(&self, effect_records: Option<u64>) -> Option<Option<usize>> {
        match effect_records {
            None => Some(None),
            Some(count) => {
                let count = usize::try_from(count).ok()?;
                (self.effect_bytes.is_some() && count <= self.effect_records.len())
                    .then_some(Some(count))
            }
        }
    }

    /// Whether the full effect projection is available at this committed position.
    /// The standing file has no cross-journal sequence. Only the head can pin it.
    #[must_use]
    pub fn contains(&self, position: HistoryPosition) -> bool {
        (position == self.head() || !matches!(self.standing, Standing::Verified { .. }))
            && self.ledger_prefix(position.commit_sequence).is_some()
            && self.effect_prefix(position.effect_records).is_some()
    }

    /// The authority anchor, ledger record root, and effect-journal record root at `position`;
    /// `None` when the position is not a committed prefix. Reads nothing.
    /// A ledger-only lookup can still verify a past import. The effect commitment
    /// binds the current standing file. Check `contains` before issuing an agent token.
    #[must_use]
    pub fn roots_at(
        &self,
        position: HistoryPosition,
    ) -> Option<(LedgerAnchor, ContentDigest, ContentDigest)> {
        let (anchor, ledger, primary) = self.primary_roots_at(position)?;
        Some((anchor, ledger, self.standing.bind(primary)))
    }

    // Only the primary journals have a common HistoryPosition. For a
    // sequence of receipt observations, prove the standing prefix separately.
    pub(super) fn primary_roots_at(
        &self,
        position: HistoryPosition,
    ) -> Option<(LedgerAnchor, ContentDigest, ContentDigest)> {
        let batches = self.ledger_prefix(position.commit_sequence)?;
        let effects = self.effect_prefix(position.effect_records)?;
        let zero = ContentDigest::new(fss_core::DigestAlgorithm::Sha256, [0_u8; 32]);
        let anchor = match batches.checked_sub(1) {
            None => self.genesis_anchor.clone(),
            Some(last) => self.batches.get(last)?.new_anchor.clone(),
        };
        let ledger_root = match batches.checked_sub(1) {
            None => zero,
            Some(last) => self.ledger_positions.get(last)?.record_root,
        };
        let effect_root = match effects.and_then(|count| count.checked_sub(1)) {
            None => zero,
            Some(last) => self.effect_records.get(last)?.root(),
        };
        Some((anchor, ledger_root, effect_root))
    }
}

/// Reads `<root>/state/observer_outcomes.bin` and `<root>/state/observer_outcomes.staging.bin`
/// strictly read-only, refusing symlinks or corrupted/unsupported-version payloads (`RC-26`).
fn read_observer_outcomes_readonly(
    root: &Path,
    reader: &mut Reader<'_>,
) -> Result<
    (
        Option<ObserverOutcomeLedger>,
        Option<ObserverOutcomeStageRecord>,
    ),
    DeploymentReadError,
> {
    read_observer_files(root, reader, |ledger, _| ledger, |stage, _| stage)
}

/// Bind a deletion inventory to the exact frames that passed the retained
/// reader's bounds and decoding. Do not reopen, re-encode or upgrade a V1 file.
pub(crate) fn read_observer_inventory<L, S>(
    root: &Path,
    cancelled: &dyn Fn() -> bool,
    ledger: impl FnOnce(ObserverOutcomeLedger, &[u8]) -> L,
    stage: impl FnOnce(ObserverOutcomeStageRecord, &[u8]) -> S,
) -> Result<(Option<L>, Option<S>), DeploymentReadError> {
    let mut reader = Reader {
        files_read: 0,
        bytes_read: 0,
        budget: None,
        cancelled: Some(cancelled),
        pack_catalog: None,
    };
    read_observer_files(root, &mut reader, ledger, stage)
}

fn read_observer_files<L, S>(
    root: &Path,
    reader: &mut Reader<'_>,
    ledger_entry: impl FnOnce(ObserverOutcomeLedger, &[u8]) -> L,
    stage_entry: impl FnOnce(ObserverOutcomeStageRecord, &[u8]) -> S,
) -> Result<(Option<L>, Option<S>), DeploymentReadError> {
    let state_dir = root.join("state");
    reader
        .admit()
        .map_err(|_| corrupt("retained read authority cancelled"))?;
    match fs::symlink_metadata(&state_dir) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((None, None)),
        Ok(_) => {
            return Err(corrupt(
                "deployment state directory is symlinked or not a directory",
            ));
        }
        Err(err) => {
            return Err(DeploymentReadError::Unreadable {
                reason: format!("observer state dir: {err}"),
            });
        }
    }
    let ledger = match reader
        .read_file(
            &state_dir.join(OBSERVER_OUTCOMES_FILENAME),
            MAX_OBSERVER_OUTCOMES_FILE_BYTES,
        )
        .map_err(|err| DeploymentReadError::Unreadable {
            reason: format!("observer outcomes ledger: {err}"),
        })? {
        None => None,
        Some(bytes) => {
            let (_ver, parsed) = ObserverOutcomeLedger::decode_framed(&bytes)
                .map_err(|err| corrupt(format!("observer_outcomes.bin: {err}")))?;
            Some(ledger_entry(parsed, &bytes))
        }
    };
    let stage = match reader
        .read_file(
            &state_dir.join(OBSERVER_OUTCOMES_STAGING_FILENAME),
            MAX_OBSERVER_OUTCOMES_STAGING_BYTES,
        )
        .map_err(|err| DeploymentReadError::Unreadable {
            reason: format!("observer outcomes staging: {err}"),
        })? {
        None => None,
        Some(bytes) => {
            let parsed = ObserverOutcomeStageRecord::decode_framed(&bytes)
                .map_err(|err| corrupt(format!("observer_outcomes.staging.bin: {err}")))?;
            Some(stage_entry(parsed, &bytes))
        }
    };
    Ok((ledger, stage))
}

/// Reads one deployment root at its committed head without writing anything under it.
///
/// A missing root, a non-directory, or a root without a parseable `LAYOUT` is
/// [`DeploymentReadError::NotADeployment`]; an access failure is
/// [`DeploymentReadError::Unreadable`]; history that fails replay or rehash is
/// [`DeploymentReadError::Corrupt`]. An incomplete journal tail is not an error: only the
/// committed prefix is read, and the snapshot records that the tail exists. This is exactly
/// [`DeploymentHistory::snapshot_at`] of [`DeploymentHistory::head`].
pub fn read_deployment(
    root: &Path,
    limits: &OrientLimits,
) -> Result<DeploymentSnapshot, DeploymentReadError> {
    let history = DeploymentHistory::read(root, limits)?;
    history.snapshot_at(history.head())
}

/// Reads the committed head under a request-owned cancellation probe.
///
/// This is the cancellable counterpart of [`read_deployment`], with the same successful
/// snapshot, history position, byte accounting, and semantic identities. A cancellation
/// refusal must be classified by the caller's cancellation authority, not as a corrupt root.
pub fn read_deployment_cancellable(
    root: &Path,
    limits: &OrientLimits,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<DeploymentSnapshot, DeploymentReadError> {
    let history = DeploymentHistory::read_cancellable(root, limits, cancelled)?;
    history.snapshot_at_cancellable(history.head(), cancelled)
}
