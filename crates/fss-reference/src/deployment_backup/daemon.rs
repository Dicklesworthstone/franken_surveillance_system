#![forbid(unsafe_code)]
//! The daemon owns inner replay. This layer verifies the two physical
//! namespaces per history and binds their complete immutable prefixes.

use std::collections::BTreeSet;
use std::fs::File;
use std::path::Path;

use fss_core::{CanonicalDecoder, CanonicalEncoder, ContentDigest, DigestAlgorithm};
use fss_object::effect_journal::{ArchivedEffectJournal, EffectJournalLimits};
use fss_runtime::effect_journal::{EffectJournalPin, EffectJournalStore, EffectPersistenceError};

use super::io::ReadIo;
use super::{BackupAuthority, BackupError, BackupLimits, Result};

pub(super) const ROOTS: [&str; 4] = [
    "control-history",
    "control-history-pins",
    "notification-outbox",
    "notification-outbox-pins",
];

/// The owner verifies either the locked original path or its approved
/// commitment. A restore path can never replace the latter.
#[derive(Clone, Copy, Debug)]
pub enum DaemonOrigin<'a> {
    /// Exclusive writer locks are held at the original site.
    Source(&'a Path),
    /// The pinned manifest carries evidence of earlier custody.
    Historical(ContentDigest),
}

/// Results of replay with the original daemon codecs, without live grants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaemonHistorySummary {
    /// Original daemon scope. No original path is exported.
    pub origin: ContentDigest,
    /// Accepted controls, across the entire retained history.
    pub controls: u64,
    /// Controls lacking an immutable postcondition.
    pub controls_without_outcome: u64,
    /// All retained incident identities, including terminal incidents.
    pub notifications: u64,
    /// Candidates whose retained decision calls for review.
    pub review_required: u64,
}

/// Pure replay supplied by the semantic owner. This interface cannot
/// enqueue work, confer permission or produce a new history transition.
pub trait DaemonHistoryReader: Sync {
    /// Check both bootstraps, the complete transitions and their scopes.
    fn verify(
        &self,
        origin: DaemonOrigin<'_>,
        site: &str,
        control: &ArchivedEffectJournal,
        outbox: &ArchivedEffectJournal,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<DaemonHistorySummary>;
}

/// Approved immutable daemon history. Its inner control arguments and event
/// details are never expanded into operator output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonHistory {
    prior: Vec<Generation>,
    latest: Generation,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Generation {
    journals: [ArchivedEffectJournal; 4],
    summary: DaemonHistorySummary,
}

fn storage(error: EffectPersistenceError) -> BackupError {
    match error {
        EffectPersistenceError::Capacity => BackupError::Limit("daemon_history"),
        _ => BackupError::Corrupt("daemon_history"),
    }
}

struct Budget {
    bytes: u64,
    files: usize,
    maximum: u64,
}

impl Budget {
    fn new(limits: BackupLimits) -> Self {
        Self {
            bytes: limits
                .max_total_bytes
                .min(limits.max_journal_bytes as u64)
                .min(limits.max_manifest_bytes as u64),
            files: limits.max_files,
            maximum: limits.max_file_bytes,
        }
    }

    fn limits(&self, index: usize) -> Result<EffectJournalLimits> {
        // Include one empty lock and the verification marker for every object.
        let max_records = ((self.files.saturating_sub(1)) / 2).min(16_384 + index % 2);
        if max_records == 0 || self.bytes == 0 || self.maximum == 0 {
            return Err(BackupError::Limit("daemon_history"));
        }
        Ok(EffectJournalLimits {
            max_records,
            max_record_bytes: if index < 2 { 16 * 1024 } else { 2 * 1024 },
            max_total_bytes: self.bytes,
            max_read_bytes: self.bytes,
        })
    }

    fn admit(&mut self, journal: &ArchivedEffectJournal) -> Result<()> {
        if journal.largest_source_file() > self.maximum {
            return Err(BackupError::Limit("daemon_history_file"));
        }
        self.bytes = self
            .bytes
            .checked_sub(journal.source_bytes())
            .ok_or(BackupError::Limit("daemon_history_bytes"))?;
        self.files = self
            .files
            .checked_sub(journal.records().len() * 2 + 1)
            .ok_or(BackupError::Limit("daemon_history_files"))?;
        Ok(())
    }
}

impl DaemonHistory {
    /// Number of independent sets of physical custodians across restores.
    pub fn generations(&self) -> usize {
        self.prior.len() + 1
    }

    /// Commitment to every ordered original namespace and terminal pin.
    pub fn history_digest(&self) -> ContentDigest {
        self.commitment(true)
    }

    /// Exact history commitment before this generation of daemon writers.
    pub fn previous_digest(&self) -> Option<ContentDigest> {
        (!self.prior.is_empty()).then(|| self.commitment(false))
    }

    fn commitment(&self, include_latest: bool) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text("fss.daemon_archive_heads.v1");
        e.u64(self.prior.len() as u64 + u64::from(include_latest));
        for generation in self
            .prior
            .iter()
            .chain(include_latest.then_some(&self.latest))
        {
            generation.encode_summary(&mut e);
            for journal in &generation.journals {
                e.digest(journal.namespace_binding());
                e.u64(journal.source_bytes());
                if let Some(head) = journal.head() {
                    e.u64(head.sequence);
                    e.digest(head.root);
                }
            }
        }
        ContentDigest::sha256(&e.finish())
    }

    /// Complete replay totals of the latest generation, before display limits.
    pub const fn summary(&self) -> DaemonHistorySummary {
        self.latest.summary
    }

    /// Independent original namespace, last pin and source bytes of each
    /// custodian in canonical order.
    pub fn journals(
        &self,
    ) -> impl Iterator<Item = (&'static str, ContentDigest, EffectJournalPin, u64)> + '_ {
        ROOTS
            .into_iter()
            .zip(&self.latest.journals)
            .filter_map(|(name, journal)| {
                Some((
                    name,
                    journal.namespace_binding(),
                    journal.head()?,
                    journal.source_bytes(),
                ))
            })
    }

    fn assemble(
        budget: &mut Budget,
        mut read: impl FnMut(usize, EffectJournalLimits) -> Result<ArchivedEffectJournal>,
    ) -> Result<[ArchivedEffectJournal; 4]> {
        let mut next = |i| {
            let journal = read(i, budget.limits(i)?)?;
            budget.admit(&journal)?;
            Ok::<_, BackupError>(journal)
        };
        let journals = [next(0)?, next(1)?, next(2)?, next(3)?];
        journals[0].verify_keeper(&journals[1]).map_err(storage)?;
        journals[2].verify_keeper(&journals[3]).map_err(storage)?;
        Ok(journals)
    }

    pub(super) fn capture(
        root: &Path,
        site: &str,
        locks: &[File; 4],
        limits: BackupLimits,
        authority: &dyn BackupAuthority,
        io: &ReadIo<'_>,
    ) -> Result<Self> {
        let reader = authority
            .daemon_history_reader()
            .ok_or(BackupError::Unsupported("daemon_history_reader"))?;
        let captured = Self::assemble(&mut Budget::new(limits), |i, bound| {
            io.check()?;
            let observed =
                ArchivedEffectJournal::capture_locked(&root.join(ROOTS[i]), &locks[i], io, bound);
            io.check()?;
            observed.map_err(storage)
        });
        io.check()?;
        let journals = captured?;
        let summary = reader.verify(
            DaemonOrigin::Source(root),
            site,
            &journals[0],
            &journals[2],
            &|| io.check(),
        )?;
        io.check()?;
        Ok(Self {
            prior: Vec::new(),
            latest: Generation { journals, summary },
        })
    }

    /// A new writer set cannot take over any old physical pin. A restore
    /// without a new daemon run retains the earlier byte-exact prefix.
    pub(super) fn append_to(mut self, inherited: Option<Self>) -> Result<Self> {
        if !self.prior.is_empty() {
            return Err(BackupError::Corrupt("unexpected_daemon_prefix"));
        }
        if let Some(previous) = inherited {
            self.prior = previous.prior;
            self.prior.push(previous.latest);
        }
        Ok(self)
    }

    pub(super) fn follows(&self, inherited: Option<&Self>) -> bool {
        match (inherited, self.prior.split_last()) {
            (None, None) => true,
            (Some(old), Some((latest, prior))) => old.prior == prior && old.latest == *latest,
            _ => false,
        }
    }

    pub(super) fn replay(
        &self,
        site: &str,
        authority: &dyn BackupAuthority,
        io: &ReadIo<'_>,
    ) -> Result<()> {
        io.check()?;
        let reader = authority
            .daemon_history_reader()
            .ok_or(BackupError::Unsupported("daemon_history_reader"))?;
        for generation in self.prior.iter().chain([&self.latest]) {
            let summary = reader.verify(
                DaemonOrigin::Historical(generation.summary.origin),
                site,
                &generation.journals[0],
                &generation.journals[2],
                &|| io.check(),
            )?;
            io.check()?;
            if summary != generation.summary {
                return Err(BackupError::Corrupt("daemon_history_summary"));
            }
        }
        Ok(())
    }

    pub(super) fn check_inventory(
        &self,
        files: usize,
        bytes: u64,
        limits: BackupLimits,
    ) -> Result<()> {
        let mut budget = Budget::new(limits);
        let mut namespaces = BTreeSet::new();
        for journal in self
            .prior
            .iter()
            .chain([&self.latest])
            .flat_map(|g| &g.journals)
        {
            budget.admit(journal)?;
            if !namespaces.insert(journal.namespace_binding()) {
                return Err(BackupError::Corrupt("duplicate_daemon_namespace"));
            }
        }
        let used = Budget::new(limits).bytes - budget.bytes;
        if files > budget.files || bytes > limits.max_total_bytes.saturating_sub(used) {
            return Err(BackupError::Limit("daemon_inventory"));
        }
        Ok(())
    }

    pub(super) fn encode(&self, e: &mut CanonicalEncoder) {
        e.u64(self.generations() as u64);
        for generation in self.prior.iter().chain([&self.latest]) {
            generation.encode_summary(e);
            for journal in &generation.journals {
                journal.encode(e);
            }
        }
    }

    pub(super) fn decode(d: &mut CanonicalDecoder<'_>, limits: BackupLimits) -> Result<Self> {
        let mut budget = Budget::new(limits);
        let count = d.u64()?;
        // At least four locks, four objects and four verification markers.
        if count == 0 || count > (budget.files / 12) as u64 {
            return Err(BackupError::Limit("daemon_generations"));
        }
        let mut prior = Vec::new();
        for _ in 1..count {
            prior.push(Generation::decode(d, &mut budget)?);
        }
        Ok(Self {
            prior,
            latest: Generation::decode(d, &mut budget)?,
        })
    }
}

impl Generation {
    fn encode_summary(&self, e: &mut CanonicalEncoder) {
        e.digest(self.summary.origin);
        e.u64(self.summary.controls);
        e.u64(self.summary.controls_without_outcome);
        e.u64(self.summary.notifications);
        e.u64(self.summary.review_required);
    }

    fn decode(d: &mut CanonicalDecoder<'_>, budget: &mut Budget) -> Result<Self> {
        let summary = DaemonHistorySummary {
            origin: d.digest()?,
            controls: d.u64()?,
            controls_without_outcome: d.u64()?,
            notifications: d.u64()?,
            review_required: d.u64()?,
        };
        let journals = DaemonHistory::assemble(budget, |_, bound| {
            ArchivedEffectJournal::decode(d, bound).map_err(storage)
        })?;
        if summary.origin.algorithm() != DigestAlgorithm::Sha256
            || summary.origin.bytes() == [0; 32]
            || summary.origin.is_laboratory()
            || summary.controls_without_outcome > summary.controls
            || summary.review_required > summary.notifications
            || summary.controls >= journals[0].records().len() as u64
            || summary.notifications >= journals[2].records().len() as u64
        {
            return Err(BackupError::Corrupt("daemon_history_summary"));
        }
        Ok(Self { journals, summary })
    }
}
