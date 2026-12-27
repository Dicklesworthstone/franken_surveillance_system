#![forbid(unsafe_code)]
//! Exact, bounded translation witnesses for a sealed v1 prefix retained in a v2 ledger.
//!
//! A receipt checksum alone grants no compatibility. The complete named prefix must
//! reproduce both the destination history commitment and the source v1 object state.
//! Legacy interpretation remains scoped to the exact deltas of that verified prefix.
//!
//! The receipt's `source_v1_ledger_root` remains provenance, not independently replayed
//! authority here. V2 batches do not retain their original v1 batch digests; reconstructing
//! that journal chain would require rehashing the complete flat v1 object map at every
//! commit. This witness verifies the full destination history and reconstructs original
//! v1 state only at the final head and at deletion or retention decisions that require it.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{
    CanonicalEncode, ContentDigest, EvidenceDelta, EvidenceDeltaBatch, LedgerAnchor, ObjectId,
    ObjectRevision,
};
use fss_ledger::{
    EpochLedgerError, EpochLedgerInspection, RadixMerkleTrie, ReceiptProofBudget, ReceiptProofUsage,
};
use fss_projection_store::{
    CanonicalBatchSource, HistoryChainMode, ProjectionError, is_projected_family,
};

use super::{MigrationEquivalenceReceipt, MigrationError};
use crate::deletion::{holds, retention::policy};
use crate::reference_deployment::{
    FAMILY_DELETION_COMPLETION, FAMILY_DELETION_RECORD, FAMILY_EVIDENCE_HOLD,
    FAMILY_RETENTION_POLICY,
};

/// Maximum committed batches in one admitted migration-prefix verification.
pub const MAX_MIGRATION_BASIS_BATCHES: u64 = 65_536;
/// Maximum distinct canonical objects reconstructed by a migration-prefix verification.
pub const MAX_MIGRATION_BASIS_OBJECTS: usize = 1_000_000;
/// Maximum total delta rows inspected by a migration-prefix verification.
pub const MAX_MIGRATION_BASIS_DELTAS: usize = 1_000_000;

/// Own the exact output of a single bounded epoch replay until its migration
/// receipt is checked. An arbitrary EpochLedgerInspection is mutable and cannot
/// be promoted to this type. Moving the history out consumes the proof.
pub(crate) struct ReplayedEpochs(EpochLedgerInspection);

impl ReplayedEpochs {
    pub(crate) fn read_bounded(
        ledger_dir: &std::path::Path,
        site: &str,
        limits: ReceiptProofBudget,
        admit: &dyn Fn(ReceiptProofUsage) -> std::io::Result<()>,
    ) -> Result<Self, EpochLedgerError> {
        EpochLedgerInspection::read_bounded(ledger_dir, site, limits, admit).map(Self)
    }

    pub(crate) fn epochs_verified(&self) -> u64 {
        self.0.epochs_verified
    }

    pub(crate) fn inspection(&self) -> &EpochLedgerInspection {
        &self.0
    }

    pub(crate) fn into_history(self) -> EpochLedgerInspection {
        self.0
    }

    pub(crate) fn verify_prefix(
        &self,
        receipt: &MigrationEquivalenceReceipt,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<VerifiedMigrationBasis, MigrationError> {
        let history = &self.0;
        let mut verifier = PrefixVerifier::new(history.genesis_anchor.clone(), receipt, cancelled)?;
        let count = usize::try_from(receipt.batches_migrated)
            .map_err(|_| invalid("migration prefix count is not addressable"))?;
        let prefix = history
            .batches
            .get(..count)
            .ok_or_else(|| invalid("migration prefix is incomplete"))?;
        let positions = history
            .positions
            .get(..count)
            .ok_or_else(|| invalid("migration prefix positions are incomplete"))?;
        for (batch, position) in prefix.iter().zip(positions) {
            // The destination may have newer native commits. Bind each step to
            // the root verified for this record, never the current tip.
            if position.commit_sequence != batch.new_anchor.commit_sequence {
                return Err(invalid("migration prefix position differs from its batch"));
            }
            verifier.observe(
                batch,
                Destination::Replayed(position.record_root),
                cancelled,
            )?;
        }
        verifier.finish(receipt, cancelled)
    }
}

enum Destination {
    Rebuild,
    Replayed(ContentDigest),
}

/// Verified compatibility for exact historical v1 deletion bases and projected metadata.
///
/// This is not effect authority or a general permission to interpret legacy bytes. It is
/// constructed only after a canonical migration receipt matches a complete v2 prefix and
/// the independently reconstructed v1 state. Later native rows cannot inherit admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedMigrationBasis {
    receipt_digest: ContentDigest,
    migration_anchor: LedgerAnchor,
    // A migrated site can omit the flat tombstone directory only when
    // migration reported no denials. This never grants access to an object.
    pub(crate) tombstones_migrated: u64,
    bases: BTreeMap<u64, (LedgerAnchor, LedgerAnchor)>,
    retention: BTreeMap<u64, (ContentDigest, LedgerAnchor)>,
    deltas: BTreeSet<ContentDigest>,
    metadata: BTreeSet<ContentDigest>,
}

impl VerifiedMigrationBasis {
    /// Verifies a sealed prefix through a canonical source without collecting its history.
    /// The caller owns the source and the receipt read; this function performs no filesystem
    /// access of its own. Cancellation and all hard limits refuse the complete witness.
    pub fn verify(
        source: &impl CanonicalBatchSource,
        receipt: &MigrationEquivalenceReceipt,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, MigrationError> {
        checkpoint(cancelled)?;
        if source.history_mode() != HistoryChainMode::V2MerkleEpoch
            || source.head_ledger_anchor().site_lineage != receipt.site_lineage
            || source.head_ledger_anchor().commit_sequence < receipt.batches_migrated
        {
            return Err(invalid(
                "migration prefix is not present in this v2 history",
            ));
        }
        let mut verifier = PrefixVerifier::new(source.genesis_anchor(), receipt, cancelled)?;
        let mut failure = None;
        source
            .visit_batches_range(1, receipt.batches_migrated, &mut |batch| {
                if let Err(error) = verifier.observe(batch, Destination::Rebuild, cancelled) {
                    failure = Some(error);
                    return Err(ProjectionError::InvalidRequest(
                        "migration prefix verification refused",
                    ));
                }
                Ok(())
            })
            .map_err(|error| {
                failure
                    .unwrap_or_else(|| invalid(format!("migration history read failed: {error}")))
            })?;
        verifier.finish(receipt, cancelled)
    }

    /// Verifies an already retained v2 history without cloning its batches or acquiring a
    /// mutable ledger. The supplied history must contain the entire receipt-named prefix.
    pub fn verify_batches(
        genesis: &LedgerAnchor,
        batches: &[EvidenceDeltaBatch],
        receipt: &MigrationEquivalenceReceipt,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, MigrationError> {
        let count = usize::try_from(receipt.batches_migrated)
            .map_err(|_| invalid("migration prefix count is not addressable"))?;
        let prefix = batches
            .get(..count)
            .ok_or_else(|| invalid("migration prefix is incomplete"))?;
        let mut verifier = PrefixVerifier::new(genesis.clone(), receipt, cancelled)?;
        for batch in prefix {
            verifier.observe(batch, Destination::Rebuild, cancelled)?;
        }
        verifier.finish(receipt, cancelled)
    }

    /// Exact current bases always match. A legacy basis additionally requires both the
    /// original v1 anchor and its paired v2 anchor from an admitted deletion header.
    #[must_use]
    pub fn matches_basis(&self, current: &LedgerAnchor, plan: &LedgerAnchor) -> bool {
        current == plan
            || self
                .bases
                .get(&current.commit_sequence)
                .is_some_and(|(v2, v1)| current == v2 && plan == v1)
    }

    /// Permit the original decision anchor only for its exact verified singleton.
    /// This does not extend the set of legal bases for a deletion or a new writer.
    pub(crate) fn matches_retention_basis(
        migration: Option<&Self>,
        batch: &EvidenceDeltaBatch,
        recorded: &LedgerAnchor,
    ) -> bool {
        let Some(prefix) =
            migration.filter(|p| batch.new_anchor.commit_sequence <= p.migrated_through())
        else {
            return &batch.basis_anchor == recorded;
        };
        prefix
            .retention
            .get(&batch.new_anchor.commit_sequence)
            .is_some_and(|(verified, original)| {
                original == recorded
                    && *verified == batch.batch_digest
                    && *verified == batch.computed_digest()
            })
    }

    /// Whether this exact projected delta belongs to the receipt-named migration prefix.
    #[must_use]
    pub fn admits_delta(&self, delta: &EvidenceDelta) -> bool {
        self.deltas
            .contains(&ContentDigest::sha256(&delta.canonical_bytes()))
    }

    /// Whether the prefix names this exact projected or reference-deletion metadata payload.
    /// Children are not admitted by this method: their owning manifest must verify them.
    #[must_use]
    pub fn admits_metadata(&self, digest: ContentDigest) -> bool {
        self.metadata.contains(&digest)
    }

    /// Last commit sequence whose legacy interpretation was verified.
    #[must_use]
    pub const fn migrated_through(&self) -> u64 {
        self.migration_anchor.commit_sequence
    }

    /// Exact destination anchor pinned by this migration.
    #[must_use]
    pub const fn migration_anchor(&self) -> &LedgerAnchor {
        &self.migration_anchor
    }

    /// Canonical receipt identity to retain and revalidate at the caller's I/O boundary.
    #[must_use]
    pub const fn receipt_digest(&self) -> ContentDigest {
        self.receipt_digest
    }
}

struct PrefixVerifier {
    through: u64,
    previous: LedgerAnchor,
    history: ContentDigest,
    objects: BTreeMap<ObjectId, ObjectRevision>,
    merkle: RadixMerkleTrie,
    bases: BTreeMap<u64, (LedgerAnchor, LedgerAnchor)>,
    retention: BTreeMap<u64, (ContentDigest, LedgerAnchor)>,
    deltas: BTreeSet<ContentDigest>,
    metadata: BTreeSet<ContentDigest>,
    delta_count: usize,
}

impl PrefixVerifier {
    fn new(
        genesis: LedgerAnchor,
        receipt: &MigrationEquivalenceReceipt,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, MigrationError> {
        checkpoint(cancelled)?;
        receipt.verify_self_digest()?;
        if receipt.batches_migrated > MAX_MIGRATION_BASIS_BATCHES
            || genesis != fss_ledger::merkle_genesis_anchor(&receipt.site_lineage)
        {
            return Err(invalid(
                "migration prefix exceeds its bound or has the wrong genesis",
            ));
        }
        let history = HistoryChainMode::V2MerkleEpoch
            .genesis_root(&genesis)
            .map_err(|error| invalid(format!("migration genesis verification failed: {error}")))?;
        Ok(Self {
            through: receipt.batches_migrated,
            previous: genesis,
            history,
            objects: BTreeMap::new(),
            merkle: RadixMerkleTrie::default(),
            bases: BTreeMap::new(),
            retention: BTreeMap::new(),
            deltas: BTreeSet::new(),
            metadata: BTreeSet::new(),
            delta_count: 0,
        })
    }

    fn observe(
        &mut self,
        batch: &EvidenceDeltaBatch,
        destination: Destination,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), MigrationError> {
        checkpoint(cancelled)?;
        self.delta_count = self
            .delta_count
            .checked_add(batch.deltas.len())
            .filter(|count| *count <= MAX_MIGRATION_BASIS_DELTAS)
            .ok_or_else(|| invalid("migration prefix delta bound exceeded"))?;
        if batch.new_anchor.commit_sequence > self.through
            || batch.basis_anchor != self.previous
            || self.previous.commit_sequence.checked_add(1)
                != Some(batch.new_anchor.commit_sequence)
            || batch.new_anchor.site_lineage != self.previous.site_lineage
            || (matches!(destination, Destination::Rebuild)
                && (!batch.is_canonically_ordered()
                    || batch.computed_digest() != batch.batch_digest))
        {
            return Err(invalid(
                "migration prefix contains a reordered or changed canonical batch",
            ));
        }
        if batch
            .deltas
            .iter()
            .any(|delta| delta.family == FAMILY_DELETION_RECORD)
        {
            let mut legacy = self.previous.clone();
            legacy.state_root = fss_core::reference_state_root(&self.objects);
            self.bases.insert(
                self.previous.commit_sequence,
                (self.previous.clone(), legacy),
            );
        } else if let [delta] = batch.deltas.as_slice()
            && ((delta.family == FAMILY_EVIDENCE_HOLD
                && delta
                    .object_id
                    .as_str()
                    .starts_with(holds::HOLD_OBJECT_PREFIX))
                || (delta.family == FAMILY_RETENTION_POLICY
                    && delta
                        .object_id
                        .as_str()
                        .starts_with(policy::POLICY_OBJECT_PREFIX)))
        {
            if self.retention.len() >= holds::MAX_HOLDS * 2 + policy::MAX_POLICY_RECORDS {
                return Err(invalid("migration retention history exceeds owner bounds"));
            }
            let mut legacy = self.previous.clone();
            legacy.state_root = fss_core::reference_state_root(&self.objects);
            self.retention.insert(
                batch.new_anchor.commit_sequence,
                (batch.batch_digest, legacy),
            );
        }
        for delta in &batch.deltas {
            checkpoint(cancelled)?;
            if !self.objects.contains_key(&delta.object_id)
                && self.objects.len() >= MAX_MIGRATION_BASIS_OBJECTS
            {
                return Err(invalid("migration prefix object bound exceeded"));
            }
            let prior = self
                .objects
                .get(&delta.object_id)
                .map(|object| object.generation);
            if prior != delta.prior_generation
                || prior.unwrap_or(0).checked_add(1) != Some(delta.new_generation)
            {
                return Err(invalid(
                    "migration prefix object generation does not match its history",
                ));
            }
            let revision = ObjectRevision::from(delta);
            if matches!(destination, Destination::Rebuild) {
                let _ = self
                    .merkle
                    .insert(delta.object_id.clone(), revision.clone())
                    .map_err(|error| {
                        invalid(format!("migration state reconstruction failed: {error}"))
                    })?;
            }
            self.objects.insert(delta.object_id.clone(), revision);
            if is_projected_family(&delta.family) {
                self.deltas
                    .insert(ContentDigest::sha256(&delta.canonical_bytes()));
                self.metadata.insert(delta.payload_digest);
            } else if matches!(
                delta.family.as_str(),
                FAMILY_DELETION_RECORD | FAMILY_DELETION_COMPLETION
            ) {
                self.metadata.insert(delta.payload_digest);
            }
        }
        self.history = match destination {
            Destination::Replayed(root) => root,
            Destination::Rebuild => {
                if self.merkle.root() != batch.new_anchor.state_root {
                    return Err(invalid(
                        "migration prefix state root does not match its deltas",
                    ));
                }
                HistoryChainMode::V2MerkleEpoch
                    .successor_root(
                        self.history,
                        batch.new_anchor.commit_sequence,
                        batch.batch_digest,
                        &batch.new_anchor,
                    )
                    .map_err(|error| {
                        invalid(format!("migration history commitment failed: {error}"))
                    })?
            }
        };
        self.previous = batch.new_anchor.clone();
        checkpoint(cancelled)
    }

    fn finish(
        self,
        receipt: &MigrationEquivalenceReceipt,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<VerifiedMigrationBasis, MigrationError> {
        checkpoint(cancelled)?;
        let mut legacy = self.previous.clone();
        legacy.state_root = fss_core::reference_state_root(&self.objects);
        if self.previous != receipt.dest_v2_anchor
            || self.history != receipt.dest_v2_history_root
            || legacy != receipt.source_v1_anchor
        {
            return Err(invalid(
                "canonical history does not match the sealed migration prefix",
            ));
        }
        checkpoint(cancelled)?;
        Ok(VerifiedMigrationBasis {
            receipt_digest: receipt.receipt_digest,
            migration_anchor: self.previous,
            tombstones_migrated: receipt.tombstones_migrated,
            bases: self.bases,
            retention: self.retention,
            deltas: self.deltas,
            metadata: self.metadata,
        })
    }
}

fn invalid(detail: impl Into<String>) -> MigrationError {
    MigrationError::VerificationFailed {
        detail: detail.into(),
    }
}

fn checkpoint(cancelled: &dyn Fn() -> bool) -> Result<(), MigrationError> {
    if cancelled() {
        Err(MigrationError::Cancelled {
            stage: "migration_prefix",
        })
    } else {
        Ok(())
    }
}
