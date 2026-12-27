#![forbid(unsafe_code)]
//! Rate-limited incremental background doctor scrubber for sealed packfiles
//! (COMPREHENSIVE_PLAN §13.9).
//!
//! Every physical record and footer byte is read once per sweep, with resumable hash state
//! across passes. Charged work includes unsuccessful reads; verified counts describe completed
//! integrity checks. A clean receipt requires a complete, stable inventory and no earlier defect.

mod report;
mod streaming;

use std::collections::BTreeSet;
use std::fs::{File, Metadata};
use std::path::PathBuf;
use std::time::SystemTime;

use fss_core::{ContentDigest, RegionTree, TimestampNs};
use fss_runtime::authority::AuthorityCx;

use crate::error::{PackError, PackIoOperation};
use crate::format::{PackId, read_exact_at_bounded};
use crate::store::PackStore;

use report::finalize_report;
pub use report::{PackScrubReport, ScrubFailureKind, ScrubFinding, ScrubVerdict};
use streaming::PackScan;

/// Canonical digest domain for [PackScrubReport::report_digest].
pub const PACK_SCRUB_REPORT_DOMAIN: &str = "fss.pack.scrub_report.v1";
/// Maximum verified fraction in parts per million (100% = 1_000_000).
pub const MAX_VERIFIED_FRACTION_PPM: u32 = 1_000_000;

/// Per-pass resource ceilings bounding I/O and CPU consumption during incremental scrubbing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScrubBudget {
    /// Maximum requested file bytes, including framing, footer, and unsuccessful reads.
    pub max_bytes: u64,
    /// Maximum sealed packfiles to inspect during one scrub pass.
    pub max_packs: usize,
    /// Maximum record or footer-entry work units, including partially processed continuations.
    pub max_objects: u64,
}

impl Default for ScrubBudget {
    fn default() -> Self {
        Self {
            max_bytes: 64 * 1024 * 1024,
            max_packs: 8,
            max_objects: 4_096,
        }
    }
}

impl ScrubBudget {
    /// Validates that every budget dimension permits bounded forward progress.
    pub fn validate(self) -> Result<Self, PackError> {
        if self.max_bytes == 0 || self.max_packs == 0 || self.max_objects == 0 {
            return Err(PackError::InvalidConfig {
                detail: "ScrubBudget max_bytes, max_packs, and max_objects must all be >= 1"
                    .to_owned(),
            });
        }
        Ok(self)
    }
}

/// Deterministic resume position maintained across incremental scrub passes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScrubCursor {
    /// Next sealed packfile to inspect, or None when positioned at the start of a new sweep.
    pub next_pack_id: Option<PackId>,
    /// Completed physical records within next_pack_id; partial field/hash state is retained internally.
    pub next_entry_index: usize,
    /// Completed full-corpus sweep counter.
    pub completed_cycles: u64,
    /// Sealed packs fully verified so far in the active sweep cycle.
    pub cycle_verified_packs: u64,
    /// Objects verified so far in the active sweep cycle.
    pub cycle_verified_objects: u64,
    /// Bytes verified so far in the active sweep cycle.
    pub cycle_verified_bytes: u64,
}

/// Actual resource reservations for the latest pass, distinct from successfully verified bytes.
/// Available even when cancellation or a resource error prevents issuing a report.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScrubWork {
    /// File bytes requested, charged before I/O so failed reads cannot bypass the limit.
    pub charged_bytes: u64,
    /// Record/footer-entry work units attempted, including continuations and failures.
    pub charged_objects: u64,
    /// Packfiles examined, including missing or unreadable files.
    pub examined_packs: usize,
}

#[derive(Default)]
struct PassState {
    work: ScrubWork,
    verified_packs: u64,
    verified_objects: u64,
    verified_bytes: u64,
    findings: Vec<ScrubFinding>,
}

/// Bind a resumable hash to the same immutable file, including same-length replacements.
#[derive(Clone, Debug, Eq, PartialEq)]
struct FileObservation {
    len: u64,
    modified: SystemTime,
    created: Option<SystemTime>,
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(unix)]
    changed: (i64, i64),
}

impl FileObservation {
    fn from_metadata(metadata: Metadata) -> Result<Self, PackError> {
        if !metadata.is_file() {
            return Err(PackError::io(
                PackIoOperation::Metadata,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "sealed pack is not a regular file",
                ),
            ));
        }
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Ok(Self {
            len: metadata.len(),
            modified: metadata
                .modified()
                .map_err(|error| PackError::io(PackIoOperation::Metadata, error))?,
            created: metadata.created().ok(),
            #[cfg(unix)]
            identity: (metadata.dev(), metadata.ino()),
            #[cfg(unix)]
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
}

#[derive(Clone, Debug)]
struct ActiveScan {
    observation: FileObservation,
    scan: PackScan,
}

/// Deterministic, rate-limited incremental background doctor scrubber over sealed packfiles.
#[derive(Clone, Debug, Default)]
pub struct BackgroundScrubber {
    cursor: ScrubCursor,
    store_root: Option<PathBuf>,
    inventory: Option<Vec<PackId>>,
    next_pack: usize,
    active: Option<ActiveScan>,
    // A single bounded witness keeps an earlier failure visible without accumulating every
    // failed object in an arbitrarily large corpus.
    cycle_failure: Option<ScrubFinding>,
    inventory_changed: bool,
    last_work: ScrubWork,
}

impl BackgroundScrubber {
    /// Creates a new scrubber positioned at the beginning of cycle 1.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current deterministic scrub cursor.
    #[must_use]
    pub const fn cursor(&self) -> ScrubCursor {
        self.cursor
    }

    /// Returns charged work from the latest attempted pass, including a cancelled pass.
    #[must_use]
    pub const fn last_pass_work(&self) -> ScrubWork {
        self.last_work
    }

    /// Resets the current sweep and streaming hashes without changing completed_cycles.
    pub fn reset_cycle(&mut self) {
        self.cursor.next_pack_id = None;
        self.cursor.next_entry_index = 0;
        self.cursor.cycle_verified_packs = 0;
        self.cursor.cycle_verified_objects = 0;
        self.cursor.cycle_verified_bytes = 0;
        self.store_root = None;
        self.inventory = None;
        self.next_pack = 0;
        self.active = None;
        self.cycle_failure = None;
        self.inventory_changed = false;
    }

    /// Executes one bounded pass, checking authority cancellation at each streaming boundary
    /// and again after the final file and corpus observations before publishing a receipt.
    pub fn scrub_pass_with_authority(
        &mut self,
        store: &PackStore,
        cx: &AuthorityCx,
        tree: &RegionTree,
        budget: ScrubBudget,
        now_ns: TimestampNs,
    ) -> Result<PackScrubReport, PackError> {
        self.scrub_pass_inner(store, budget, now_ns, &mut || {
            if cx.is_cancel_requested(tree)? {
                Err(PackError::Cancelled)
            } else {
                Ok(())
            }
        })
    }

    /// Executes one bounded pass under the store's already-admitted filesystem authority.
    pub fn scrub_pass(
        &mut self,
        store: &PackStore,
        budget: ScrubBudget,
        now_ns: TimestampNs,
    ) -> Result<PackScrubReport, PackError> {
        self.scrub_pass_inner(store, budget, now_ns, &mut || Ok(()))
    }

    fn retain_failure_and_work(&mut self, pass: &PassState) {
        if self.cycle_failure.is_none() {
            self.cycle_failure = pass.findings.first().cloned();
        }
        self.last_work = pass.work;
    }

    fn advance_pack(&mut self) {
        self.active = None;
        self.next_pack += 1;
        self.cursor.next_entry_index = 0;
    }

    fn scrub_pass_inner(
        &mut self,
        store: &PackStore,
        budget: ScrubBudget,
        now_ns: TimestampNs,
        checkpoint: &mut impl FnMut() -> Result<(), PackError>,
    ) -> Result<PackScrubReport, PackError> {
        self.last_work = ScrubWork::default();
        checkpoint()?;
        let budget = budget.validate()?;
        if self
            .store_root
            .as_deref()
            .is_some_and(|root| root != store.root_dir())
        {
            return Err(PackError::InvalidConfig {
                detail: "reset the scrub cycle before using a different pack store".to_owned(),
            });
        }
        let _epoch_guard = store.pin_reader_epoch()?;
        checkpoint()?;
        let observed = store.sealed_pack_ids()?;
        checkpoint()?;
        if self.inventory.is_none() {
            self.store_root = Some(store.root_dir().to_owned());
            self.inventory = Some(observed.clone());
        }
        if self.inventory.as_ref() != Some(&observed) {
            self.inventory_changed = true;
        }
        let cycle_number = self.cursor.completed_cycles.saturating_add(1);
        let mut pass = PassState::default();

        while let Some(pack_id) = self
            .inventory
            .as_ref()
            .and_then(|ids| ids.get(self.next_pack))
            .copied()
        {
            checkpoint()?;
            if pass.work.examined_packs >= budget.max_packs
                || pass.work.charged_bytes >= budget.max_bytes
                || pass.work.charged_objects >= budget.max_objects
            {
                break;
            }
            self.cursor.next_pack_id = Some(pack_id);
            pass.work.examined_packs += 1;
            self.last_work = pass.work;

            // Compaction may retire a pack between passes. Inventory drift forbids a clean
            // verdict; it does not misclassify an intentionally retired pack as missing.
            if observed.binary_search(&pack_id).is_err() {
                self.advance_pack();
                continue;
            }
            let path = store.packs_dir().join(pack_id.file_name());
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(error) => {
                    pass.findings.push(ScrubFinding {
                        pack_id,
                        digest: None,
                        offset: 0,
                        kind: if error.kind() == std::io::ErrorKind::NotFound {
                            ScrubFailureKind::MissingPackFile
                        } else {
                            ScrubFailureKind::IoError
                        },
                        detail: format!("failed to open sealed pack {pack_id}: {error}"),
                    });
                    self.retain_failure_and_work(&pass);
                    self.advance_pack();
                    continue;
                }
            };
            let observation = match file
                .metadata()
                .map_err(|error| PackError::io(PackIoOperation::Metadata, error))
                .and_then(FileObservation::from_metadata)
            {
                Ok(observation) => observation,
                Err(error) => {
                    pass.findings.push(ScrubFinding {
                        pack_id,
                        digest: None,
                        offset: 0,
                        kind: ScrubFailureKind::IoError,
                        detail: error.to_string(),
                    });
                    self.retain_failure_and_work(&pass);
                    self.advance_pack();
                    continue;
                }
            };
            if self
                .active
                .as_ref()
                .is_some_and(|active| active.observation != observation)
            {
                pass.findings.push(ScrubFinding {
                    pack_id,
                    digest: None,
                    offset: self
                        .active
                        .as_ref()
                        .map_or(0, |active| active.scan.offset()),
                    kind: ScrubFailureKind::IoError,
                    detail: "sealed pack changed between incremental observations".to_owned(),
                });
                self.retain_failure_and_work(&pass);
                self.advance_pack();
                continue;
            }
            let active = self.active.get_or_insert_with(|| ActiveScan {
                scan: PackScan::new(pack_id, observation.len),
                observation: observation.clone(),
            });
            let previous_objects = pass.verified_objects;
            let previous_bytes = pass.verified_bytes;
            let advanced = active.scan.advance(
                &mut |offset, bytes| read_exact_at_bounded(&file, offset, bytes),
                budget,
                &mut pass,
                checkpoint,
            );
            self.cursor.next_entry_index = active.scan.completed_records();
            self.cursor.cycle_verified_objects = self
                .cursor
                .cycle_verified_objects
                .saturating_add(pass.verified_objects - previous_objects);
            self.cursor.cycle_verified_bytes = self
                .cursor
                .cycle_verified_bytes
                .saturating_add(pass.verified_bytes - previous_bytes);
            self.retain_failure_and_work(&pass);
            let mut complete = advanced?;
            checkpoint()?;

            // Check both the open handle and the current pathname so replacement/unlink
            // during this pass cannot leave a clean claim about a stale file descriptor.
            let final_handle = file
                .metadata()
                .map_err(|error| PackError::io(PackIoOperation::Metadata, error))
                .and_then(FileObservation::from_metadata);
            let final_path = std::fs::metadata(&path)
                .map_err(|error| PackError::io(PackIoOperation::Metadata, error))
                .and_then(FileObservation::from_metadata);
            let stable = matches!((&final_handle, &final_path), (Ok(handle), Ok(path))
                if handle == &observation && path == &observation);
            if !stable {
                pass.findings.push(ScrubFinding {
                    pack_id,
                    digest: None,
                    offset: self
                        .active
                        .as_ref()
                        .map_or(0, |active| active.scan.offset()),
                    kind: ScrubFailureKind::IoError,
                    detail: "sealed pack changed or became unavailable during verification"
                        .to_owned(),
                });
                self.retain_failure_and_work(&pass);
                complete = true;
            }
            checkpoint()?;
            if !complete {
                break;
            }
            if stable
                && self
                    .active
                    .as_ref()
                    .is_some_and(|active| !active.scan.failed())
            {
                pass.verified_packs += 1;
                self.cursor.cycle_verified_packs += 1;
            }
            self.advance_pack();
        }

        self.retain_failure_and_work(&pass);
        checkpoint()?;
        let final_inventory = store.sealed_pack_ids()?;
        checkpoint()?;
        if self.inventory.as_ref() != Some(&final_inventory) {
            self.inventory_changed = true;
        }
        let inventory_len = self.inventory.as_ref().map_or(0, Vec::len);
        let cycle_completed = inventory_len != 0 && self.next_pack >= inventory_len;
        let verified_fraction_ppm = if inventory_len == 0 || self.inventory_changed {
            0
        } else {
            ((u128::from(self.cursor.cycle_verified_packs) * u128::from(MAX_VERIFIED_FRACTION_PPM))
                / inventory_len as u128) as u32
        };
        self.cursor.next_pack_id = self
            .inventory
            .as_ref()
            .and_then(|ids| ids.get(self.next_pack))
            .copied();
        let verdict = if self.cycle_failure.is_some() {
            ScrubVerdict::Failed
        } else if cycle_completed
            && !self.inventory_changed
            && verified_fraction_ppm == MAX_VERIFIED_FRACTION_PPM
        {
            ScrubVerdict::Clean
        } else {
            ScrubVerdict::Degraded
        };
        if pass.findings.is_empty()
            && let Some(finding) = &self.cycle_failure
        {
            pass.findings.push(finding.clone());
        }
        let corrupt_digests: BTreeSet<ContentDigest> = pass
            .findings
            .iter()
            .filter_map(|finding| finding.digest)
            .collect();
        let missing_packs: BTreeSet<PackId> = pass
            .findings
            .iter()
            .filter(|finding| finding.kind == ScrubFailureKind::MissingPackFile)
            .map(|finding| finding.pack_id)
            .collect();
        if cycle_completed {
            self.cursor.completed_cycles = self.cursor.completed_cycles.saturating_add(1);
            self.reset_cycle();
        } else if inventory_len == 0 {
            self.reset_cycle();
        }

        finalize_report(
            now_ns,
            cycle_number,
            cycle_completed,
            pass.verified_packs,
            pass.verified_objects,
            pass.verified_bytes,
            final_inventory.len() as u64,
            verified_fraction_ppm,
            corrupt_digests.into_iter().collect(),
            missing_packs.into_iter().collect(),
            pass.findings,
            verdict,
        )
    }
}

#[cfg(test)]
mod tests;
