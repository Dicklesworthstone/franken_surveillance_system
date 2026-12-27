#![forbid(unsafe_code)]
//! Input to the same V1 retention dependency walk for both the checked
//! reader and a writer that already owns the deployment. No prospective
//! approval may ignore loose references or unattached proposals.

use super::{ContentDigest, DeletionError, ObjectManifest, OperationReceipt, SlotName};
use crate::deletion::inspection::Preparation;
use crate::reference_deployment::DeploymentLimits;
use fss_publication::LocalInspection;
use std::collections::BTreeSet;

pub(super) struct Inventory {
    pub(super) broken: Vec<String>,
    pub(super) visible: Vec<(SlotName, ContentDigest, BTreeSet<ContentDigest>)>,
    pub(super) objects: Vec<ContentDigest>,
    pub(super) staging: (u64, u64),
    pub(super) journal: ContentDigest,
    pub(super) operations: Vec<OperationReceipt>,
    pub(super) batch_limit: usize,
    observation: Option<Box<LocalInspection>>,
}

impl Inventory {
    pub(super) fn open(owner: Preparation<'_, '_>) -> Result<Self, DeletionError> {
        match owner {
            Preparation::Writer(site) => {
                let publisher = site.publisher();
                let spool = publisher.spool();
                Ok(Self {
                    broken: publisher
                        .broken_slots()
                        .map(|s| s.as_str().to_owned())
                        .collect(),
                    visible: publisher
                        .visible_roots()
                        .map(|entry| {
                            let children = publisher
                                .root_children(&entry.slot)
                                .unwrap_or_default()
                                .iter()
                                .copied()
                                .collect();
                            (entry.slot.clone(), entry.root, children)
                        })
                        .collect(),
                    objects: spool.digests().collect(),
                    staging: spool
                        .orphaned_staging()
                        .fold((0_u64, 0_u64), |(n, b), item| {
                            (n.saturating_add(1), b.saturating_add(item.bytes))
                        }),
                    journal: site.effects().last_root(),
                    operations: site.effects().operations().cloned().collect(),
                    batch_limit: site.limits().batch_entries_max,
                    observation: None,
                })
            }
            Preparation::Retained(view) => {
                let snapshot = view.snapshot();
                if !snapshot.effect_journal_present || snapshot.effect_tail_uncommitted {
                    return Err(DeletionError::RecordMismatch);
                }
                let observed = view
                    .inspect_v1_publication()
                    .map_err(|_| DeletionError::RecordMismatch)?;
                if observed.missing_layout
                    || observed.spool_over_capacity
                    || observed.holds_migration_pending
                    || !observed.report.spool.corrupt.is_empty()
                    || !observed.broken_slots.is_empty()
                    || !observed.report.broken_roots.is_empty()
                {
                    return Err(DeletionError::RecordMismatch);
                }
                let mut visible = Vec::new();
                for entry in &observed.report.roots {
                    // root_closures includes transitive children. The writer
                    // uses immediate edges, which must come from the manifest.
                    let bytes = owner.read(entry.root)?;
                    let manifest = ObjectManifest::from_canonical_bytes(&bytes)
                        .map_err(|_| DeletionError::RecordMismatch)?;
                    if manifest.children().len() != entry.child_count {
                        return Err(DeletionError::RecordMismatch);
                    }
                    visible.push((
                        entry.slot.clone(),
                        entry.root,
                        manifest.children().iter().copied().collect(),
                    ));
                }
                let mut objects = observed.report.spool.admitted.clone();
                objects.sort_unstable();
                Ok(Self {
                    broken: Vec::new(),
                    visible,
                    objects,
                    staging: observed
                        .report
                        .spool
                        .orphaned_staging
                        .iter()
                        .fold((0_u64, 0_u64), |(n, b), item| {
                            (n.saturating_add(1), b.saturating_add(item.bytes))
                        }),
                    journal: snapshot.effect_journal_root,
                    operations: snapshot.operations.clone(),
                    batch_limit: DeploymentLimits::standard().batch_entries_max,
                    observation: Some(Box::new(observed)),
                })
            }
        }
    }

    pub(super) fn verify(
        owner: Preparation<'_, '_>,
        observed: Option<&LocalInspection>,
    ) -> Result<(), DeletionError> {
        match (owner, observed) {
            (Preparation::Writer(_), None) => Ok(()),
            (Preparation::Retained(view), Some(before)) => {
                let after = view
                    .inspect_v1_publication()
                    .map_err(|_| DeletionError::RecordMismatch)?;
                // A concurrent reader or the lock state alone conveys
                // no new reference. Compare the inventory itself.
                if before.report != after.report
                    || before.broken_slots != after.broken_slots
                    || before.root_closures != after.root_closures
                    || before.redundant_temps != after.redundant_temps
                    || after.missing_layout
                    || after.spool_over_capacity
                    || after.holds_migration_pending
                {
                    return Err(DeletionError::RecordMismatch);
                }
                Ok(())
            }
            _ => Err(DeletionError::RecordMismatch),
        }
    }

    pub(super) fn take_observation(&mut self) -> Option<Box<LocalInspection>> {
        self.observation.take()
    }
}

impl Preparation<'_, '_> {
    pub(super) fn read(self, digest: ContentDigest) -> Result<Vec<u8>, DeletionError> {
        match self {
            Self::Writer(site) => Ok(site.publisher().spool().read(digest)?),
            Self::Retained(_) => self
                .source()
                .read_object(digest)
                .map_err(|_| DeletionError::RecordMismatch),
        }
    }
    pub(super) fn bounded(
        self,
        digest: ContentDigest,
        limit: usize,
    ) -> Result<Vec<u8>, DeletionError> {
        match self {
            Self::Writer(site) => Ok(site.publisher().spool().read_bounded(digest, limit)?),
            Self::Retained(_) => self
                .source()
                .read_object_bounded(digest, limit)
                .map_err(|_| DeletionError::RecordMismatch),
        }
    }
}
