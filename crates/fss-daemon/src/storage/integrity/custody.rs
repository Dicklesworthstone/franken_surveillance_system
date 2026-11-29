#![forbid(unsafe_code)]
//! Exact repair custody from canonical diagnoses, never from predicate prose.

use std::collections::{BTreeMap, BTreeSet};

use fss_pack::{PackId, PackReadBudget, PackStore};
use fss_projection_store::PublishedCanonicalBatch;

use super::*;

mod recovery;
pub(in crate::storage) use recovery::recover_repair_obligations;
use recovery::{MAX_RECOVERY_METADATA_BYTES, charge_proof, proof_budget, verify_binding};

const OBJECT_PREFIX: &str = "obj:storage-integrity:";
pub(super) const MAX_REPAIR_BINDINGS: usize = 65_536;

pub(in crate::storage) struct RepairBinding {
    pub(super) finding: ScrubFinding,
    pub(super) committed_sequence: u64,
}

pub(in crate::storage) type RepairObligations = BTreeMap<ObligationId, RepairBinding>;

fn invalid_binding(detail: &'static str) -> DaemonError {
    DaemonError::InvalidConfig {
        detail: detail.to_owned(),
    }
}

/// Attributed defects pin exact media/import metadata. Unattributed defects pin only
/// closures indexed in that pack. Every diagnosed pack remains physically preserved.
#[derive(Default)]
pub(in crate::storage) struct RepairProtection {
    objects: BTreeMap<ContentDigest, Vec<String>>,
    unattributed_packs: BTreeMap<PackId, Vec<String>>,
    pub(in crate::storage) pack_ids: BTreeSet<PackId>,
}

impl RepairProtection {
    pub(in crate::storage) fn obligations_for(
        &self,
        packs: &PackStore,
        digests: impl IntoIterator<Item = ContentDigest>,
    ) -> Result<Vec<String>, DaemonError> {
        let mut obligations = BTreeSet::new();
        for digest in digests {
            if let Some(ids) = self.objects.get(&digest) {
                obligations.extend(ids.iter().cloned());
            }
            if !self.unattributed_packs.is_empty()
                && let Some(location) = packs.lookup(&digest)?
                && let Some(ids) = self.unattributed_packs.get(&location.pack_id)
            {
                obligations.extend(ids.iter().cloned());
            }
        }
        Ok(obligations.into_iter().collect())
    }

    pub(in crate::storage) fn protects(
        &self,
        packs: &PackStore,
        digests: impl IntoIterator<Item = ContentDigest>,
    ) -> Result<bool, DaemonError> {
        Ok(!self.obligations_for(packs, digests)?.is_empty())
    }
}

impl StorageEngine {
    pub(in crate::storage) fn repair_protection(
        &mut self,
    ) -> Result<RepairProtection, DaemonError> {
        if self.integrity_reopen_required {
            return Err(invalid_binding(
                "repair custody publication is indeterminate; reopen storage before further retention",
            ));
        }
        // Forwarded canonical writes share this inventory and the retention gate. An
        // unknown diagnosis must be verified on reopen before any further retention.
        let generations =
            self.object_generations
                .lock()
                .map_err(|_| DaemonError::LockPoisoned {
                    component: "object_generations",
                })?;
        let canonical_count = generations
            .range(ObjectId::parse(OBJECT_PREFIX)?..)
            .take_while(|(id, _)| id.as_str().starts_with(OBJECT_PREFIX))
            .take(MAX_REPAIR_BINDINGS + 1)
            .count();
        if canonical_count != self.repair_obligations.len() {
            return Err(invalid_binding(
                "canonical repair custody inventory changed; reopen storage to verify its typed witnesses",
            ));
        }
        drop(generations);
        let snapshot = self.projection.snapshot_latest();
        let mut batches = BTreeMap::<u64, PublishedCanonicalBatch>::new();
        let mut proof_budget = proof_budget();
        let metadata_budget = PackReadBudget::new(MAX_RECOVERY_METADATA_BYTES);
        let mut protection = RepairProtection::default();
        for (id, binding) in &mut self.repair_obligations {
            let obligation = snapshot.get_obligation(id).ok_or_else(|| {
                invalid_binding("repair custody obligation is missing from the projection")
            })?;
            if binding.committed_sequence != obligation.committed_sequence {
                let sequence = obligation.committed_sequence;
                if let std::collections::btree_map::Entry::Vacant(entry) = batches.entry(sequence) {
                    let verified = self
                        .combiner
                        .verified_batch_at(sequence, proof_budget)?
                        .ok_or_else(|| {
                            invalid_binding(
                                "changed repair custody has no retained canonical batch",
                            )
                        })?;
                    if verified.anchor != snapshot.anchor {
                        return Err(invalid_binding(
                            "repair custody changed during canonical verification",
                        ));
                    }
                    charge_proof(&mut proof_budget, verified.proof.usage);
                    entry.insert(verified);
                }
                let verified = batches.get(&sequence).ok_or_else(|| {
                    invalid_binding("repair custody batch verification is missing")
                })?;
                let (object_id, _, _) = finding_identity(&self.site_id, &binding.finding)?;
                let delta = verified
                    .batch
                    .deltas
                    .iter()
                    .find(|delta| delta.object_id == object_id)
                    .ok_or_else(|| {
                        invalid_binding(
                            "changed repair custody row is not owned by its diagnosis object",
                        )
                    })?;
                let revision = verified.current_revisions.get(&object_id).ok_or_else(|| {
                    invalid_binding("changed repair custody object has no canonical revision")
                })?;
                binding.finding = verify_binding(
                    &self.pack_store,
                    &self.site_id,
                    delta,
                    revision,
                    obligation,
                    &metadata_budget,
                )?;
                binding.committed_sequence = sequence;
            }
            let finding = &binding.finding;
            let (_, expected_id, operation) = finding_identity(&self.site_id, finding)?;
            if &expected_id != id
                || operation != obligation.operation_id
                || repair_predicate(finding) != obligation.terminal_predicate
            {
                return Err(invalid_binding(
                    "repair custody obligation identity was changed",
                ));
            }
            // Failure/cancellation and clean scrubs prove no repair. Only explicit proof
            // of the original repair/disposition predicate can release source custody.
            if obligation.state == ObligationState::Verified && obligation.proof_digest.is_some() {
                continue;
            }
            protection.pack_ids.insert(finding.pack_id);
            let ids = if let Some(digest) = finding.digest {
                protection.objects.entry(digest).or_default()
            } else {
                protection
                    .unattributed_packs
                    .entry(finding.pack_id)
                    .or_default()
            };
            ids.push(id.as_str().to_owned());
        }
        Ok(protection)
    }
}
