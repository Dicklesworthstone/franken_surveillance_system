#![forbid(unsafe_code)]
//! Bounded immutable access to retained import custody.
//!
//! Opening this owner reads existing metadata through native journal inspectors. It never
//! constructs a publisher, acquires a writer lock, repairs a tail, or creates a filesystem
//! entry. Source bytes are read only by an explicitly admitted consumer, through the native
//! content-addressed verifier, under the same non-replenishing allowance as metadata and
//! final revalidation. Read authority is not inferred from the presence of a deployment.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use fss_core::{
    CanonicalEncode, ContentDigest, EffectState, EventHypothesis, EvidenceDeltaBatch, LedgerAnchor,
    LedgerSnapshot, Plane,
};
use fss_object::ObjectManifest;
use fss_publication::{LocalPublicationState, SlotName, root_record_bytes};

use crate::agent_orient::{
    DeploymentHistory, DeploymentReadError, DeploymentSnapshot, HistoryPosition,
    MetadataReadBudget, OrientLimits,
};
use crate::ingest::privacy_mask::MAX_MASK_POLICY_BYTES;
use crate::ingest::{FileIngestError, retained::MAX_RETAINED_PAYLOAD_BYTES};
use crate::{ReferenceDeployment, ReplayCx};

/// Immutable daemon GOP custody and privacy-screened native keyframe decoding.
pub mod native;

/// Existing custody borrowed for read-only reconstruction. Lifecycle
/// previews use the immutable owner even if a writer happens to be open.
#[derive(Clone, Copy)]
pub(crate) enum RetainedSite<'a, 'io> {
    Writer(&'a ReferenceDeployment),
    Retained(&'a ImmutableRetainedSource<'io>),
}

impl<'a> RetainedSite<'a, '_> {
    pub(crate) fn source(self) -> &'a dyn RetainedSource {
        match self {
            Self::Writer(site) => site,
            Self::Retained(view) => view,
        }
    }

    pub(crate) fn deletions(
        self,
    ) -> Result<std::borrow::Cow<'a, crate::deletion::DeletionIndex>, crate::deletion::DeletionError>
    {
        use crate::deletion::DeletionIndex;
        use std::borrow::Cow;
        match self {
            Self::Writer(site) => DeletionIndex::read(site).map(Cow::Owned),
            Self::Retained(view) => Ok(Cow::Borrowed(&view.snapshot().deletions)),
        }
    }
}

pub(crate) const STAGE: &str = "retained_source:read";
static NEVER_CANCEL: fn() -> bool = || false;

mod sealed {
    use super::{ContentDigest, FileIngestError};
    use fss_core::EvidenceDelta;

    pub trait Sealed {
        /// A native suffix must not create new completions for legacy recordings.
        fn check_recorded_completion(&self, _sequence: u64) -> Result<(), FileIngestError> {
            Ok(())
        }

        /// Compare earlier declarations without disclosing their policy geometry.
        fn mask_policy_digest(
            &self,
            declaration: &EvidenceDelta,
        ) -> Result<ContentDigest, FileIngestError> {
            Ok(declaration.payload_digest)
        }

        /// Load a declared policy under its storage owner, without allowing
        /// other loose-object consumers to interpret arbitrary pack records.
        fn read_mask_bytes(
            &self,
            declaration: &EvidenceDelta,
        ) -> Result<(ContentDigest, Vec<u8>), FileIngestError>;
    }
}

/// Exact snapshot bounds and the aggregate allowance for one immutable source owner.
///
/// `max_read_objects` bounds two quantities independently. It limits attempted payload reads,
/// including metadata files and publication records, and also the number of distinct objects
/// retained for final custody checks. To repeat an identical read, allow the larger of
/// `usage().read_objects` and `custody_objects()` after successful revalidation.
/// Filesystem stat/open syscalls are excluded from the payload count. Byte accounting is
/// payload bytes and prepaid checks, including authority reads for clock settlement.
/// A failed payload read permanently stops the allowance. Unused reserves are not refunded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImmutableRetainedReadLimits {
    /// Native metadata reconstruction bounds.
    pub snapshot: OrientLimits,
    /// Aggregate payload byte allowance, shared through final revalidation.
    pub max_read_bytes: usize,
    /// Ceiling on both aggregate payload attempts and distinct retained custody keys.
    pub max_read_objects: usize,
}

impl ImmutableRetainedReadLimits {
    /// Start the cumulative allowance before deriving a site-specific read context.
    /// Pass this same budget into the retained source after reading the initial basis.
    #[must_use]
    pub fn metadata_budget(&self) -> MetadataReadBudget {
        MetadataReadBudget::new(self.max_read_bytes, self.max_read_objects)
    }
}

/// Payload I/O consumed by an immutable owner, without filesystem framing or syscall claims.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RetainedReadUsage {
    /// Payload bytes debited, including reservations for bounded clock settlement.
    pub read_bytes: u64,
    /// Attempted payload reads, including metadata and final revalidation.
    pub read_objects: u64,
}

/// Exact existing-session authority for read-only grants and event descriptor preconditions.
/// Canonical deployment, session-journal and root-pin payloads share the source owner's
/// cumulative allowance, including both admission and final verification reads.
/// This internal-basis projection does not replace the protected session-orientation response.
#[derive(Clone, Debug, PartialEq)]
pub struct RetainedSessionObservation {
    /// Unchanged admitted session, including principal, generation, expiry and exact anchor.
    pub session: fss_core::AgentSession,
    /// Exact immutable workspace revision admitted alongside the session.
    pub workspace_revision: ContentDigest,
    /// Verified current session-journal root.
    pub journal_root: ContentDigest,
    /// Independently pinned ROOT value, including an admitted ancestor of the journal tip.
    pub pinned_root: ContentDigest,
    /// Pure deployment basis used by the native H0 descriptor compiler.
    pub orientation: crate::agent_orient::DeploymentOrientation,
    /// Whether the admitted workspace has moved relative to the current complete anchor.
    pub anchor_moved: bool,
    /// Session-journal and root-pin portion of the owner's already charged payload I/O.
    pub journal_read_usage: RetainedReadUsage,
}

/// Borrowed committed authority. No journal handle or mutation method escapes this facade.
#[derive(Clone, Copy, Debug)]
pub struct RetainedLedger<'a> {
    current: &'a LedgerSnapshot,
    batches: &'a [EvidenceDeltaBatch],
}
impl<'a> RetainedLedger<'a> {
    /// Native replayed authority state.
    #[must_use]
    pub fn current(self) -> &'a LedgerSnapshot {
        self.current
    }

    /// Canonical committed batches in their original order.
    #[must_use]
    pub fn batches(self) -> &'a [EvidenceDeltaBatch] {
        self.batches
    }
}

/// Pure history view. It cannot reopen metadata, hydrate objects or replenish read authority.
#[derive(Clone, Copy, Debug)]
pub struct RetainedHistory<'a>(&'a DeploymentHistory);

impl<'a> RetainedHistory<'a> {
    /// Exact committed head observed by this owner.
    #[must_use]
    pub fn head(&self) -> HistoryPosition {
        self.0.head()
    }

    /// The exact authority and both journal roots at a committed position.
    #[must_use]
    pub fn roots_at(
        &self,
        position: HistoryPosition,
    ) -> Option<(fss_core::LedgerAnchor, ContentDigest, ContentDigest)> {
        self.0.roots_at(position)
    }

    /// Whether the opening history contains this committed position.
    #[must_use]
    pub fn contains(&self, position: HistoryPosition) -> bool {
        self.0.contains(position)
    }

    /// Site lineage retained in the canonical deployment layout.
    #[must_use]
    pub fn site_lineage(&self) -> &'a str {
        self.0.site_lineage()
    }

    /// Exact content-addressed namespace from the verified deployment layout.
    #[must_use]
    pub fn replay_objects_root(&self) -> &'a Path {
        self.0.replay_objects_root()
    }

    /// Metadata limits used to reconstruct this owner.
    #[must_use]
    pub fn limits(&self) -> &'a OrientLimits {
        self.0.limits()
    }

    /// Digest of the exact deployment layout observed at open.
    #[must_use]
    pub fn layout_digest(&self) -> ContentDigest {
        self.0.metadata_layout_digest()
    }
}

/// Shared sealed read contract used by operational and immutable retained-source consumers.
///
/// Implementations expose exact native authority and bounded verified object reads. This
/// interface deliberately contains no publisher, staging spool, recovery, or writer handle.
pub trait RetainedSource: sealed::Sealed {
    /// A known storage incompatibility with the recorded publisher. Absence
    /// of a refusal grants no authority and makes no claim about writer locks.
    fn recorded_publication_refusal(&self) -> Option<&'static str> {
        None
    }

    /// Exact deployment namespace bound to the read authority.
    fn root(&self) -> &Path;
    /// Committed authority supplied by the native ledger owner.
    fn ledger(&self) -> RetainedLedger<'_>;
    /// Read-only operation states from this owner's exact effect-journal basis.
    /// This exposes neither effect receipts nor dispatch, reconciliation or mutation authority.
    /// Missing effect history is unknown, never an empty set of operations.
    fn effect_states(&self) -> Result<Box<dyn Iterator<Item = EffectState> + '_>, FileIngestError>;
    /// Site lineage from the exact committed authority snapshot.
    fn site_lineage(&self) -> &str {
        &self.current_anchor().site_lineage
    }
    /// Exact opening authority anchor; this method performs no I/O.
    fn current_anchor(&self) -> &LedgerAnchor {
        &self.ledger().current().anchor
    }
    /// Refuse an authority change using this owner's original read allowance.
    fn verify_read_head(&self) -> Result<(), FileIngestError>;
    /// Maximum native tombstone entries inspected by one custody lookup.
    fn tombstone_lookup_work(&self) -> u64;
    /// Read one content-addressed payload within an explicit allocation bound.
    fn read_object_bounded(
        &self,
        digest: ContentDigest,
        maximum: usize,
    ) -> Result<Vec<u8>, FileIngestError>;
    /// Refuse deleted, tombstoned or unverifiable source custody.
    fn check_object_available(&self, digest: ContentDigest) -> Result<(), FileIngestError>;
    /// Admit logical media members and their physical backing against current deletion authority.
    /// A verified byte cache never supplies this authority.
    fn check_file_media_members(
        &self,
        digests: &mut dyn Iterator<Item = ContentDigest>,
    ) -> Result<(), FileIngestError>;

    /// Verify one exact current publication record, including its child count.
    fn check_publication(
        &self,
        slot: &SlotName,
        root: ContentDigest,
        children: usize,
    ) -> Result<(), FileIngestError>;
    /// Resolve committed deletion authority before interpreting import metadata.
    fn refuse_deleted_import(&self, identity: ContentDigest) -> Result<(), FileIngestError>;

    /// Read an existing bounded retained payload. Callers with a narrower native bound use
    /// `read_object_bounded` instead.
    fn read_object(&self, digest: ContentDigest) -> Result<Vec<u8>, FileIngestError> {
        self.read_object_bounded(digest, MAX_RETAINED_PAYLOAD_BYTES as usize)
    }
}

impl sealed::Sealed for ReferenceDeployment {
    fn read_mask_bytes(
        &self,
        declaration: &fss_core::EvidenceDelta,
    ) -> Result<(ContentDigest, Vec<u8>), FileIngestError> {
        let digest = declaration.payload_digest;
        Ok((
            digest,
            self.read_object_bounded(digest, MAX_MASK_POLICY_BYTES)?,
        ))
    }
}
impl RetainedSource for ReferenceDeployment {
    fn root(&self) -> &Path {
        ReferenceDeployment::root(self)
    }

    fn ledger(&self) -> RetainedLedger<'_> {
        RetainedLedger {
            current: ReferenceDeployment::ledger(self).current(),
            batches: ReferenceDeployment::ledger(self).batches(),
        }
    }

    fn effect_states(&self) -> Result<Box<dyn Iterator<Item = EffectState> + '_>, FileIngestError> {
        Ok(Box::new(
            self.effects().operations().map(|operation| operation.state),
        ))
    }

    fn verify_read_head(&self) -> Result<(), FileIngestError> {
        self.ledger()
            .verify_durable_head()
            .map_err(crate::ReferenceError::from)?;
        Ok(())
    }

    fn tombstone_lookup_work(&self) -> u64 {
        self.publisher().limits().max_tombstones as u64
    }

    fn read_object_bounded(
        &self,
        digest: ContentDigest,
        maximum: usize,
    ) -> Result<Vec<u8>, FileIngestError> {
        self.check_object_available(digest)?;
        Ok(self.publisher().spool().read_bounded(digest, maximum)?)
    }

    fn check_object_available(&self, digest: ContentDigest) -> Result<(), FileIngestError> {
        if self.publisher().is_tombstoned(digest) {
            return Err(corrupt("retained object is tombstoned"));
        }
        Ok(())
    }

    fn check_file_media_members(
        &self,
        digests: &mut dyn Iterator<Item = ContentDigest>,
    ) -> Result<(), FileIngestError> {
        let deletions = crate::ingest::retained::file_deletion_index(self)?;
        for digest in digests {
            if self.publisher().is_tombstoned(digest)
                || deletions
                    .as_ref()
                    .is_some_and(|index| index.object(digest).is_some())
            {
                return Err(FileIngestError::DeletedMediaMember { digest });
            }
        }
        Ok(())
    }

    fn check_publication(
        &self,
        slot: &SlotName,
        root: ContentDigest,
        children: usize,
    ) -> Result<(), FileIngestError> {
        let visible = self
            .publisher()
            .root(slot)
            .ok_or_else(|| corrupt("retained publication is absent"))?;
        if visible.state != LocalPublicationState::Durable
            || visible.root != root
            || visible.child_count != children
        {
            return Err(corrupt("retained publication differs from its authority"));
        }
        Ok(())
    }

    fn refuse_deleted_import(&self, identity: ContentDigest) -> Result<(), FileIngestError> {
        crate::ingest::retained::refuse_deleted(self, identity)
    }
}

/// One root-bound immutable read session with one shared, non-replenishing allowance.
///
/// The borrowed cancellation probe may bind a canonical query permit's principal, request,
/// capabilities and deadline. It is checked before every payload read. `revalidate` ends
/// with a pure comparison against the final native authority observation; it does not invoke
/// caller code after that observation.
pub struct ImmutableRetainedSource<'a> {
    root: PathBuf,
    limits: ImmutableRetainedReadLimits,
    cx: &'a ReplayCx,
    cancelled: &'a (dyn Fn() -> bool + Sync),
    history: DeploymentHistory,
    current: LedgerSnapshot,
    snapshot: DeploymentSnapshot,
    budget: MetadataReadBudget,
    objects: RefCell<BTreeMap<ContentDigest, usize>>,
    custody: RefCell<BTreeSet<ContentDigest>>,
    publications: RefCell<BTreeMap<SlotName, (ContentDigest, usize)>>,
    native: native::NativeReadState,
}

impl<'a> ImmutableRetainedSource<'a> {
    /// Opens existing retained custody under an explicit replay authority.
    pub fn open(
        root: &Path,
        limits: ImmutableRetainedReadLimits,
        cx: &'a ReplayCx,
    ) -> Result<Self, FileIngestError> {
        Self::open_cancellable(root, limits, cx, &NEVER_CANCEL)
    }

    /// Opens with the caller's live cancellation/admission probe, before any filesystem read.
    pub fn open_cancellable(
        root: &Path,
        limits: ImmutableRetainedReadLimits,
        cx: &'a ReplayCx,
        cancelled: &'a (dyn Fn() -> bool + Sync),
    ) -> Result<Self, FileIngestError> {
        let budget = limits.metadata_budget();
        Self::open_with_metadata_budget(root, limits, cx, cancelled, budget)
    }

    /// Continue a metadata read without replenishing its allowance. The budget
    /// must carry the same byte and attempt limits. Sharing it grants no authority.
    pub fn open_with_metadata_budget(
        root: &Path,
        limits: ImmutableRetainedReadLimits,
        cx: &'a ReplayCx,
        cancelled: &'a (dyn Fn() -> bool + Sync),
        budget: MetadataReadBudget,
    ) -> Result<Self, FileIngestError> {
        if root != cx.root_dir() {
            return Err(corrupt(
                "immutable retained root differs from read authority",
            ));
        }
        if !budget.matches_limits(limits.max_read_bytes, limits.max_read_objects) {
            return Err(FileIngestError::InvalidLimits {
                detail: "retained metadata allowance differs from source limits".to_owned(),
            });
        }
        budget.ensure_valid().map_err(|_| budget_failure(&budget))?;
        if limits.max_read_bytes == 0
            || limits.max_read_objects == 0
            || limits.snapshot.max_layout_bytes == 0
            || limits.snapshot.max_journal_bytes == 0
            || limits.snapshot.max_object_bytes == 0
        {
            return Err(FileIngestError::InvalidLimits {
                detail: "immutable retained read allowances must be positive".to_owned(),
            });
        }
        let admission =
            || budget.observe_cancellation(cancelled() || cx.checkpoint(STAGE).is_err());
        if admission() {
            return Err(cancelled_error());
        }
        let mut history = DeploymentHistory::read_metadata_cancellable(
            root,
            &limits.snapshot,
            &budget,
            &admission,
        )
        .map_err(|error| read_error(&budget, error))?;
        if history.has_uncommitted_tail() {
            budget.fail();
            return Err(corrupt(
                "immutable retained history has an uncommitted tail",
            ));
        }
        let snapshot = history
            .snapshot_at_cancellable(history.head(), &admission)
            .map_err(|error| read_error(&budget, error))?;
        let current = history
            .take_retained_snapshot(&admission)
            .map_err(|error| read_error(&budget, error))?;
        Ok(Self {
            root: root.to_path_buf(),
            limits,
            cx,
            cancelled,
            history,
            current,
            snapshot,
            budget,
            objects: RefCell::new(BTreeMap::new()),
            custody: RefCell::new(BTreeSet::new()),
            publications: RefCell::new(BTreeMap::new()),
            native: native::NativeReadState::default(),
        })
    }

    /// Immutable native history observed when the owner opened.
    #[must_use]
    pub fn history(&self) -> RetainedHistory<'_> {
        RetainedHistory(&self.history)
    }

    pub(crate) fn migration_basis(&self) -> Option<&crate::migration::VerifiedMigrationBasis> {
        self.history.verified_migration_basis()
    }

    /// Metadata snapshot at the exact opening authority position.
    #[must_use]
    pub fn snapshot(&self) -> &DeploymentSnapshot {
        &self.snapshot
    }

    /// Rehash every metadata dependency of the opening snapshot under the original allowance.
    ///
    /// This repeats the metadata-only native projection, including non-event coverage, health,
    /// liveness and calibration records. Model receipts and media children remain unopened.
    /// It neither observes a new authority head nor renews read authority: callers must still
    /// withhold their complete output until `revalidate()` performs final custody/head checks.
    pub fn revalidate_snapshot_metadata(&self) -> Result<(), FileIngestError> {
        self.admit()?;
        let mut current = self
            .history
            .snapshot_at_cancellable(self.history.head(), &|| self.admission_cancelled())
            .map_err(|error| read_error(&self.budget, error))?;
        // Counter fields measure individual passes; equality concerns their complete metadata.
        current.bytes_read = self.snapshot.bytes_read;
        current.files_read = self.snapshot.files_read;
        if current != self.snapshot {
            self.budget.fail();
            return Err(corrupt(
                "immutable retained snapshot metadata changed during the read",
            ));
        }
        Ok(())
    }

    /// Observe an existing session through metadata-only native admission without writing.
    ///
    /// Canonical deployment, session-journal and root-pin payloads share this owner's
    /// non-replenishing byte/object allowance. The existing session lock covers admission
    /// and final journal verification, but does not escape this method.
    /// Only this retained context's cancellation state is consulted: no caller callback runs,
    /// so this observation can follow final source-custody revalidation without reopening it.
    /// Evidence-clock admission refuses sessions that cannot be reconstructed in that domain.
    pub fn observe_session_metadata(
        &self,
        principal: &fss_core::PrincipalId,
        session_id: &fss_core::SessionId,
    ) -> Result<RetainedSessionObservation, crate::deployment_session::DeploymentSessionError> {
        self.observe_session_metadata_at_revision(principal, session_id, None)
    }

    /// Apply an optional workspace precondition under the same retained lock
    /// and cumulative I/O budget that supplies the session and workspace digest.
    pub fn observe_session_metadata_at_revision(
        &self,
        principal: &fss_core::PrincipalId,
        session_id: &fss_core::SessionId,
        expected_revision: Option<u64>,
    ) -> Result<RetainedSessionObservation, crate::deployment_session::DeploymentSessionError> {
        use crate::deployment_session::{DeploymentSessionError, SessionTimeError};
        if self.cx.checkpoint(STAGE).is_err() {
            self.budget.fail();
            return Err(SessionTimeError::Cancelled.into());
        }
        self.budget.ensure_valid().map_err(|_| {
            DeploymentSessionError::StoreInvalid(
                "immutable retained read allowance is no longer usable".to_owned(),
            )
        })?;
        let observed = crate::deployment_session::orient::observe_session_metadata(
            self,
            principal,
            session_id,
            expected_revision,
        );
        if observed.is_err() {
            self.budget.fail();
        }
        observed
    }

    /// Aggregate debited payload bytes and attempts, including clock reservations.
    #[must_use]
    pub fn usage(&self) -> RetainedReadUsage {
        let (read_bytes, read_objects) = self.budget.consumed();
        RetainedReadUsage {
            read_bytes,
            read_objects,
        }
    }

    /// Distinct objects whose deletion status must be checked again before release.
    /// A metadata-only check can add a key without consuming a payload read.
    #[must_use]
    pub fn custody_objects(&self) -> usize {
        self.custody.borrow().len()
    }

    fn admit(&self) -> Result<(), FileIngestError> {
        if self.admission_cancelled() {
            return Err(budget_failure(&self.budget));
        }
        self.budget
            .ensure_valid()
            .map_err(|_| budget_failure(&self.budget))
    }

    pub(crate) fn metadata_budget(&self) -> &MetadataReadBudget {
        &self.budget
    }

    pub(crate) fn principal(&self) -> &str {
        self.cx.io_authority().principal()
    }

    /// Inspect the existing V1 spool, including staged objects, without
    /// opening its publisher. An incompatible layout has no such view.
    pub(crate) fn inspect_v1_publication(
        &self,
    ) -> Result<fss_publication::LocalInspection, FileIngestError> {
        self.admit()?;
        let limits = crate::reference_deployment::DeploymentLimits::standard();
        let layout = crate::reference_deployment::DeploymentLayout::new(
            self.site_lineage(),
            limits
                .canonical_digest()
                .map_err(|_| corrupt("invalid publication limits"))?,
        );
        if self.history.has_native_packs()
            || self.history.metadata_layout_digest()
                != ContentDigest::sha256(layout.to_canonical_text().as_bytes())
        {
            return Err(corrupt(
                "publication layout has no exact retained inventory",
            ));
        }
        let observed = crate::doctor::inspect_publication(
            self.history.replay_objects_root(),
            limits.to_publication_limits(),
            &self.budget,
            self.cancelled,
        );
        self.admit()?;
        observed.ok_or_else(|| corrupt("publication inventory refused"))
    }

    pub(crate) fn admission_cancelled(&self) -> bool {
        self.budget
            .observe_cancellation((self.cancelled)() || self.cx.checkpoint(STAGE).is_err())
    }

    pub(crate) fn context_cancelled(&self) -> bool {
        self.budget
            .observe_cancellation(self.cx.checkpoint(STAGE).is_err())
    }

    /// Rehash selected source payloads, recheck custody/publications, then observe authority.
    ///
    /// The same allowance covers this entire pass. A changed root, journal tail, authority
    /// position, publication, object, deletion or cancellation refuses the complete result.
    pub fn revalidate(&self) -> Result<(), FileIngestError> {
        self.admit()?;
        let objects = self.objects.borrow().clone();
        let custody = self.custody.borrow().clone();
        let publications = self.publications.borrow().clone();
        for (digest, length) in objects {
            let _ = self.read_object_bounded(digest, length)?;
        }
        for digest in custody {
            self.check_object_available(digest)?;
        }
        for (slot, (root, children)) in publications {
            self.check_publication(&slot, root, children)?;
        }
        self.verify_read_head()?;
        // Native closure finishes after the last caller-supplied admission callback.
        // Its final bounded reads use only the retained context's cancellation state.
        self.revalidate_native()
    }

    fn revalidate_authority(&self) -> Result<(), FileIngestError> {
        self.admit()?;
        let current = DeploymentHistory::read_metadata_cancellable(
            &self.root,
            &self.limits.snapshot,
            &self.budget,
            // The final caller probe was evaluated by admit() above. Do not invoke
            // it during or after the final authority observation: it can mutate a
            // privacy declaration after the epoch inspector has captured its head.
            &|| self.context_cancelled(),
        )
        .map_err(|error| read_error(&self.budget, error))?;
        // No caller callback follows the final authority observation.
        if current.has_uncommitted_tail()
            || current.metadata_layout_digest() != self.history.metadata_layout_digest()
            || current.verified_migration_basis() != self.history.verified_migration_basis()
            || current.site_lineage() != self.history.site_lineage()
            || current.replay_objects_root() != self.history.replay_objects_root()
            || current.head() != self.history.head()
            || current.roots_at(current.head()) != self.history.roots_at(self.history.head())
        {
            self.budget.fail();
            return Err(corrupt(
                "immutable retained authority changed during the read",
            ));
        }
        self.budget
            .ensure_valid()
            .map_err(|_| budget_failure(&self.budget))
    }
}

impl sealed::Sealed for ImmutableRetainedSource<'_> {
    fn check_recorded_completion(&self, sequence: u64) -> Result<(), FileIngestError> {
        if self.history.has_native_packs() && sequence > self.migrated_through()? {
            self.budget.fail();
            return Err(corrupt(
                "recorded completion is outside the migrated prefix",
            ));
        }
        Ok(())
    }

    fn mask_policy_digest(
        &self,
        declaration: &fss_core::EvidenceDelta,
    ) -> Result<ContentDigest, FileIngestError> {
        self.admit()?;
        if self.history.has_native_packs() {
            self.native_mask_policy_digest(declaration)
        } else {
            Ok(declaration.payload_digest)
        }
    }

    fn read_mask_bytes(
        &self,
        declaration: &fss_core::EvidenceDelta,
    ) -> Result<(ContentDigest, Vec<u8>), FileIngestError> {
        self.admit()?;
        if declaration.family != crate::reference_deployment::FAMILY_PRIVACY_MASK_POLICY
            || declaration.plane != Plane::Authority
            || self.current.objects.get(&declaration.object_id)
                != Some(&fss_core::ObjectRevision::from(declaration))
        {
            self.budget.fail();
            return Err(corrupt(
                "mask metadata does not match the current authority",
            ));
        }
        if !self.history.has_native_packs() {
            let digest = declaration.payload_digest;
            return Ok((
                digest,
                self.read_object_bounded(digest, MAX_MASK_POLICY_BYTES)?,
            ));
        }
        self.read_native_mask(declaration)
    }
}
impl RetainedSource for ImmutableRetainedSource<'_> {
    fn recorded_publication_refusal(&self) -> Option<&'static str> {
        self.history
            .has_native_packs()
            .then_some(crate::ReferenceError::ERR_INGEST_RECORDED_LAYOUT)
    }

    fn root(&self) -> &Path {
        &self.root
    }

    fn ledger(&self) -> RetainedLedger<'_> {
        RetainedLedger {
            current: &self.current,
            batches: self.history.batches_through_head(),
        }
    }

    fn effect_states(&self) -> Result<Box<dyn Iterator<Item = EffectState> + '_>, FileIngestError> {
        self.admit()?;
        if !self.snapshot.effect_journal_present || self.snapshot.effect_tail_uncommitted {
            self.budget.fail();
            return Err(corrupt("retained effect history is absent or incomplete"));
        }
        Ok(Box::new(
            self.snapshot
                .operations
                .iter()
                .map(|operation| operation.state),
        ))
    }

    fn verify_read_head(&self) -> Result<(), FileIngestError> {
        self.revalidate_authority()
    }

    fn tombstone_lookup_work(&self) -> u64 {
        // One exact legacy path. Packed reads also consult the native deletion
        // index at custody admission and immediately before reading the payload.
        if self.history.has_native_packs() {
            3
        } else {
            1
        }
    }

    fn read_object_bounded(
        &self,
        digest: ContentDigest,
        maximum: usize,
    ) -> Result<Vec<u8>, FileIngestError> {
        self.check_object_available(digest)?;
        if self.history.has_native_packs() {
            return self
                .read_migrated_payload(digest, maximum.min(MAX_RETAINED_PAYLOAD_BYTES as usize));
        }
        let maximum = self
            .budget
            .allowance(maximum.min(MAX_RETAINED_PAYLOAD_BYTES as usize))
            .map_err(|_| budget_failure(&self.budget))?;
        let bytes =
            fss_publication::read_verified(self.history.replay_objects_root(), digest, maximum)
                .map_err(|error| {
                    if crate::agent_orient::is_spool_size_limit(&error) {
                        self.budget.exhaust();
                        return FileIngestError::RetainedReadLimit;
                    }
                    self.budget.fail();
                    FileIngestError::from(error)
                })?;
        self.budget
            .charge(bytes.len())
            .map_err(|_| budget_failure(&self.budget))?;
        self.objects.borrow_mut().insert(digest, bytes.len());
        Ok(bytes)
    }

    fn check_file_media_members(
        &self,
        digests: &mut dyn Iterator<Item = ContentDigest>,
    ) -> Result<(), FileIngestError> {
        for digest in digests {
            if self.snapshot.deletions.object(digest).is_some() {
                self.budget.fail();
                return Err(FileIngestError::DeletedMediaMember { digest });
            }
            self.check_object_available(digest)?;
        }
        Ok(())
    }

    fn check_object_available(&self, digest: ContentDigest) -> Result<(), FileIngestError> {
        self.admit()?;
        if self.snapshot.deletions.object(digest).is_some() {
            self.budget.fail();
            return Err(corrupt("retained object has committed deletion authority"));
        }
        if self.history.has_native_packs() {
            self.check_migrated_custody(digest, true)?;
        } else {
            self.history
                .wait_check_tombstone(digest)
                .map_err(|error| read_error(&self.budget, error))?;
        }
        let mut custody = self.custody.borrow_mut();
        if !custody.contains(&digest) && custody.len() >= self.limits.max_read_objects {
            self.budget.exhaust();
            return Err(FileIngestError::RetainedReadLimit);
        }
        custody.insert(digest);
        Ok(())
    }

    fn check_publication(
        &self,
        slot: &SlotName,
        root: ContentDigest,
        children: usize,
    ) -> Result<(), FileIngestError> {
        self.admit()?;
        if self
            .snapshot
            .deletions
            .unit_deleted(&format!("slot:{slot}"))
        {
            self.budget.fail();
            return Err(corrupt(
                "retained publication has committed deletion authority",
            ));
        }
        if self.history.has_native_packs() {
            return self.check_migrated_publication(slot, root, children);
        }
        let expected = root_record_bytes(slot, root, children)?;
        let actual = self
            .history
            .wait_read_publication_cancellable(slot, expected.len(), &|| self.admission_cancelled())
            .map_err(|error| read_error(&self.budget, error))?;
        if actual != expected {
            self.budget.fail();
            return Err(corrupt("retained publication differs from its authority"));
        }
        self.publications
            .borrow_mut()
            .insert(slot.clone(), (root, children));
        Ok(())
    }

    fn refuse_deleted_import(&self, identity: ContentDigest) -> Result<(), FileIngestError> {
        self.admit()?;
        match self.snapshot.deletions.import(identity) {
            Some(entry) => {
                self.budget.fail();
                Err(FileIngestError::EvidenceDeleted {
                    import_identity: identity,
                    plan_digest: entry.plan_digest,
                })
            }
            None => Ok(()),
        }
    }
}

/// Verify and retain one complete committed event lineage under this owner's read allowance.
///
/// Only event manifests, canonical revision metadata and their exact canonical witnesses are
/// opened. Declared model, evidence and source children remain metadata handles, without new
/// read authority.
/// On an immutable owner, every selected payload and witness is registered for the caller's
/// final `revalidate` pass; operational readers use the same canonical lineage checks.
/// Returned rows are publication-root/commit-sequence pairs in canonical revision order.
///
/// # Errors
///
/// Refuses empty or invalid chains, unmatched committed declarations, changed canonical
/// metadata, unavailable custody and exhausted read allowances. The caller must withhold
/// derived output until the immutable owner's final revalidation succeeds under the same
/// authority.
pub fn verify_event_lineage(
    owner: &dyn RetainedSource,
    revisions: &[EventHypothesis],
    maximum: usize,
) -> Result<Vec<(ContentDigest, u64)>, FileIngestError> {
    let first = revisions
        .first()
        .ok_or_else(|| corrupt("event lineage is empty"))?;
    EventHypothesis::verify_chain(revisions)
        .map_err(|_| corrupt("event lineage chain is invalid"))?;
    let object = format!("object:event:{}", first.event_id.as_str());
    let mut publications = Vec::with_capacity(revisions.len());
    for batch in owner.ledger().batches() {
        for delta in &batch.deltas {
            if delta.family != "event_revision" || delta.object_id.as_str() != object {
                continue;
            }
            let revision = revisions
                .get(publications.len())
                .ok_or_else(|| corrupt("event lineage has additional committed revisions"))?;
            if delta.plane != Plane::Authority
                || delta.new_generation != revision.revision
                || delta.prior_generation
                    != revision.revision.checked_sub(1).filter(|prior| *prior != 0)
                || delta.witness_digest != Some(revision.revision_digest())
                || delta.validity != revision.interval
                || delta.operation_id.is_some()
            {
                return Err(corrupt("event lineage differs from committed authority"));
            }
            let bytes = owner.read_object_bounded(delta.payload_digest, maximum)?;
            let manifest = ObjectManifest::from_canonical_bytes(&bytes)
                .map_err(|_| corrupt("event lineage manifest is invalid"))?;
            let payload = manifest
                .metadata_digest()
                .ok_or_else(|| corrupt("event lineage manifest has no metadata"))?;
            let mut receipts = revision.model_receipts.clone();
            receipts.push(payload);
            receipts.sort_unstable();
            receipts.dedup();
            if manifest.kind() != "event-revision" || manifest.children() != receipts {
                return Err(corrupt(
                    "event lineage manifest differs from declared metadata",
                ));
            }
            let retained = owner.read_object_bounded(payload, maximum)?;
            if retained != revision.canonical_bytes() {
                return Err(corrupt("event lineage canonical metadata differs"));
            }
            // Publication retains a distinct domain-bound canonical witness. Checking only its
            // tombstone would not verify those bytes or register them for immutable final reads.
            // This remains event metadata; model and source children are never followed.
            let expected_witness = crate::alert::event_revision_encoding(revision);
            let witness = owner.read_object_bounded(
                revision.revision_digest(),
                maximum.min(expected_witness.len()),
            )?;
            if witness != expected_witness {
                return Err(corrupt("event lineage canonical witness differs"));
            }
            publications.push((delta.payload_digest, batch.new_anchor.commit_sequence));
        }
    }
    if publications.len() != revisions.len() {
        return Err(corrupt("event lineage lacks a committed revision"));
    }
    Ok(publications)
}

fn cancelled_error() -> FileIngestError {
    FileIngestError::CancellationRequested { stage: STAGE }
}

fn corrupt(detail: &str) -> FileIngestError {
    FileIngestError::CorruptSegment {
        detail: detail.to_owned(),
    }
}

fn budget_failure(budget: &MetadataReadBudget) -> FileIngestError {
    if budget.exhausted() {
        FileIngestError::RetainedReadLimit
    } else if budget.was_cancelled() {
        cancelled_error()
    } else {
        corrupt("immutable retained read allowance is no longer usable")
    }
}

fn read_error(budget: &MetadataReadBudget, _error: DeploymentReadError) -> FileIngestError {
    // Never call back into an arbitrary reader from error handling, especially
    // after the final authority observation. The first stop is already pinned.
    budget.fail();
    if budget.was_cancelled() || budget.exhausted() {
        budget_failure(budget)
    } else {
        corrupt("immutable retained metadata or custody could not be verified")
    }
}
