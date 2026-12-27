#![forbid(unsafe_code)]
//! Durable, inert notification candidates derived from already committed canonical events.
//!
//! Entries retain review references only. They are not grants, routes, prepared effects, or
//! dispatch permits. Recovery never sends notifications. Every dispatch owner must
//! revalidate the exact current canonical event and policy, then obtain explicit authority.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use fss_core::{ContentDigest, EventId, EventState};
use fss_object::SpoolIo;
use fss_runtime::effect_journal::{EffectJournalPin, EffectJournalStore, EffectPersistenceError};

use crate::telemetry::escape_json;

mod admission;
mod codec;
mod files;
mod live_filter;
mod render;
mod selection;
mod snapshot;

#[cfg(test)]
mod tests;

pub use admission::StandingReview;
pub use files::inspect_notification_outbox;
pub use live_filter::{FilteredAdmissions, LiveAdmissionFilter, query_filtered_admissions};
pub use render::{
    render_notification_admission_page, render_notification_outbox_page_json,
    render_notification_outbox_page_text,
};
pub use selection::{
    NotificationHistoryError, NotificationHistoryMode, NotificationHistoryObservation,
    NotificationHistoryPage, NotificationOutboxSelection, NotificationSiteHistoryPage,
    NotificationSiteHistoryRow, inspect_notification_history, inspect_notification_site_history,
};
pub(crate) use snapshot::NotificationOutboxSnapshot;

/// A missing successor remains a refusal. Only the live owner can resume it.
pub(crate) fn archived_counts(
    site: &str,
    root_digest: ContentDigest,
    history: &fss_object::effect_journal::ArchivedEffectJournal,
) -> Result<(u64, u64), EffectPersistenceError> {
    let scope = Scope {
        deployment_id: site.to_owned(),
        root_digest,
        basis_digest: fss_core::reference_contract_basis().basis_digest(),
    };
    let outbox = DurableNotificationOutbox::replay(
        scope,
        Box::new(history.clone()),
        ReplayAccess::Inspect,
        |_, _, _, _, _| {},
    )?;
    Ok((outbox.len() as u64, outbox.review_required_count() as u64))
}

/// Versioned canonical notification bookkeeping domain, separate from evidence and effects.
pub const NOTIFICATION_OUTBOX_DOMAIN: &str = "fss.daemon.notification_outbox.v1";
/// Complete history bound, including the bootstrap and every meaningful event update.
pub const MAX_NOTIFICATION_HISTORY_RECORDS: usize = 16_384;
/// Maximum canonical observation payload before the storage envelope.
pub const MAX_NOTIFICATION_RECORD_BYTES: usize = 2 * 1024;
/// Distinct incident identities retained without eviction.
pub const MAX_NOTIFICATION_CANDIDATES: usize = 4_096;
/// Maximum entries copied into one operator inspection.
pub const MAX_NOTIFICATION_INSPECTION_ENTRIES: usize = 256;

/// Exact immutable event revision and its original canonical commit receipt.
///
/// The canonical storage owner verifies these references before observation. In particular,
/// the roots belong to this event's commit, not the later anchor used to scan a projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationCandidate {
    /// Stable incident identity; later revisions update the same candidate.
    pub event_id: EventId,
    /// Exact canonical revision number.
    pub event_revision: u64,
    /// Digest of the canonical event revision bytes.
    pub event_digest: ContentDigest,
    /// Original policy decision path fingerprint.
    pub decision_fingerprint: ContentDigest,
    /// Current lifecycle state of this exact observed revision.
    pub state: EventState,
    /// Whether the exact committed reference decision requested PrepareAlert.
    /// This retained policy result is not a grant and must be revalidated before dispatch.
    pub prepare_alert: bool,
    /// Canonical commit that originally admitted this revision.
    pub commit_sequence: u64,
    /// History root from that original commit receipt.
    pub history_root: ContentDigest,
    /// State root from that original commit receipt.
    pub state_root: ContentDigest,
}

impl NotificationCandidate {
    /// Whether the last verified observation qualifies for review, without dispatch authority.
    #[must_use]
    pub fn is_review_required(&self) -> bool {
        self.state == EventState::Corroborated && self.prepare_alert
    }

    /// Describes the retained event state without asserting notification authority or success.
    #[must_use]
    pub const fn review_status(&self) -> &'static str {
        match self.state {
            EventState::Corroborated if self.prepare_alert => "review_required",
            EventState::Corroborated => "withheld_by_policy",
            EventState::Adjudicated => "policy_review_required",
            EventState::AlertDelivered => "event_reports_delivery",
            EventState::Resolved | EventState::Rejected => "terminal_event",
            EventState::Hypothesized | EventState::Witnessed | EventState::Indeterminate => {
                "withheld"
            }
        }
    }

    fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"event_id\":\"{}\",\"event_revision\":{},\"event_digest\":\"{}\",",
                "\"decision_fingerprint\":\"{}\",\"state\":\"{}\",\"review_status\":\"{}\",",
                "\"prepare_alert\":{},\"commit_sequence\":{},\"history_root\":\"{}\",\"state_root\":\"{}\"}}"
            ),
            escape_json(self.event_id.as_str()),
            self.event_revision,
            self.event_digest.to_text(),
            self.decision_fingerprint.to_text(),
            self.state.as_str(),
            self.review_status(),
            self.prepare_alert,
            self.commit_sequence,
            self.history_root.to_text(),
            self.state_root.to_text(),
        )
    }
}

/// One incident's first qualifying observation and latest verified revision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationOutboxEntry {
    /// Deterministic identity bound to deployment, root, contract basis, and event.
    pub candidate_id: ContentDigest,
    /// Original qualifying event; immutable across all later observations.
    pub first: NotificationCandidate,
    /// Historical admission paired with the first qualifying observation.
    pub first_standing: Option<Arc<StandingReview>>,
    /// Latest observed revision, including withholding, retraction, and terminal states.
    pub latest: NotificationCandidate,
    /// Standing decision for the latest revision only. Absence is an evidence gap.
    /// Never carry a reason or queued state forward across revisions.
    pub latest_standing: Option<Arc<StandingReview>>,
    /// Number of distinct revisions retained in complete history.
    pub observed_revisions: usize,
    /// True when this candidate existed before the current owner opened custody.
    pub recovered: bool,
}

impl NotificationOutboxEntry {
    /// Compact operator hint. Missing evidence covers legacy and scan-only observations.
    #[must_use]
    pub fn standing_status(&self) -> &'static str {
        self.latest_standing
            .as_deref()
            .map_or("unknown", StandingReview::status)
    }
}

/// Aggregate counts of latest review-eligible revisions. No route or incident identity.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StandingReviewCounts {
    /// At least one evaluated rule reported a pressure or evidence hold.
    pub attention_required: usize,
    /// No retained evaluation, including old records and recovered commit gaps.
    pub unknown: usize,
}

#[derive(Default)]
pub(crate) struct ReviewCounts {
    pub(crate) required: usize,
    pub(crate) standing: StandingReviewCounts,
    /// All incidents, including those whose latest observation is terminal.
    pub(crate) with_revision_gaps: usize,
}

/// Bounded review view with explicit omission counts and no dispatch authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationOutboxReport {
    /// Deployment to which the complete history is bound.
    pub deployment_id: String,
    /// Exact contract basis of the retained history.
    pub contract_basis_digest: ContentDigest,
    /// Verified journal head.
    pub head: EffectJournalPin,
    /// Total incident identities in complete history.
    pub total_entries: usize,
    /// Older entries omitted from this bounded view.
    pub omitted_entries: usize,
    /// Latest observed corroborated entries with a retained PrepareAlert decision, including
    /// omitted entries. Current policy and explicit delivery authority still need revalidation.
    pub review_required_entries: usize,
    /// Most recently changed entries, in original commit order with deterministic ties.
    pub entries: Vec<NotificationOutboxEntry>,
}

fn standing_json(review: Option<&StandingReview>) -> String {
    review.map_or_else(
        || r#"{"status":"unknown","severity":"unknown","delivery":"unknown"}"#.to_owned(),
        StandingReview::to_json,
    )
}

impl NotificationOutboxReport {
    /// Renders inert diagnostics; a retained event cannot prove an external delivery.
    #[must_use]
    pub fn to_json(&self) -> String {
        let entries = self
            .entries
            .iter()
            .map(|entry| {
                let first = if entry.observed_revisions > 1 {
                    format!(
                        r#","first_standing_admission":{}"#,
                        standing_json(entry.first_standing.as_deref())
                    )
                } else {
                    String::new()
                };
                format!(
                    concat!(
                        "{{\"candidate_id\":\"{}\",\"observed_revisions\":{},",
                        "\"recovered\":{},\"first\":{},\"latest\":{},\"standing_admission\":{}{}}}"
                    ),
                    entry.candidate_id.to_text(),
                    entry.observed_revisions,
                    entry.recovered,
                    entry.first.to_json(),
                    entry.latest.to_json(),
                    standing_json(entry.latest_standing.as_deref()),
                    first,
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            concat!(
                "{{\"schema\":\"fss.daemon_notification_outbox.v1\",\"deployment_id\":\"{}\",",
                "\"contract_basis_digest\":\"{}\",\"head_sequence\":{},\"head_root\":\"{}\",",
                "\"total_entries\":{},\"omitted_entries\":{},\"review_required_entries\":{},",
                "\"automatic_dispatch\":false,\"dispatch_authority\":false,",
                "\"exact_current_event_revalidation_required\":true,\"entries\":[{}]}}"
            ),
            escape_json(&self.deployment_id),
            self.contract_basis_digest.to_text(),
            self.head.sequence,
            self.head.root.to_text(),
            self.total_entries,
            self.omitted_entries,
            self.review_required_entries,
            entries,
        )
    }
}

/// Result of observing one already committed canonical event revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NotificationObserveOutcome {
    /// First corroborated observation for this incident was retained.
    Added,
    /// A strictly newer revision changed this incident's retained review state.
    Updated,
    /// This exact revision and its original receipt were already retained; no write occurred.
    Duplicate,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Scope {
    deployment_id: String,
    root_digest: ContentDigest,
    basis_digest: ContentDigest,
}

/// Exclusive durable review owner; reopening never restores effect execution authority.
#[derive(Debug)]
pub struct DurableNotificationOutbox {
    scope: Scope,
    store: Box<dyn EffectJournalStore>,
    entries: BTreeMap<EventId, Arc<NotificationOutboxEntry>>,
    // Bounded by complete history. Retaining compact commitments permits exact historical
    // retries without accepting changed bytes or regressing the latest incident state.
    revisions: BTreeMap<(EventId, u64), RevisionBinding>,
    poisoned: bool,
}

// Recovery only knows the canonical event. Bind retries of the original live
// observation more strictly, without inventing an admission on a scan.
#[derive(Debug, Clone, Copy)]
struct RevisionBinding {
    event: ContentDigest,
    live_record: Option<ContentDigest>,
}

impl RevisionBinding {
    fn new(
        scope: &Scope,
        candidate: &NotificationCandidate,
        bytes: &[u8],
        enriched: bool,
    ) -> Result<Self, EffectPersistenceError> {
        let record = ContentDigest::sha256(bytes);
        let event = if enriched {
            ContentDigest::sha256(&codec::encode(scope, candidate)?)
        } else {
            record
        };
        Ok(Self {
            event,
            live_record: enriched.then_some(record),
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ReplayAccess {
    Initialize,
    Resume,
    Inspect,
}

impl DurableNotificationOutbox {
    /// Opens deployment-root-backed journal and trusted local pins, or creates both fresh.
    /// Partial initialization, missing pins, and unequal custody heads are refused.
    /// Only this owner path can finish an exactly pinned recovery pair.
    pub fn open(
        root: &Path,
        deployment_id: &str,
        io: Arc<dyn SpoolIo>,
    ) -> Result<Self, EffectPersistenceError> {
        let (scope, store, fresh) = files::open_store(root, deployment_id, io, true)?;
        Self::from_store(scope, store, fresh)
    }

    /// Exclusively opens an existing review journal and its retained pins without creating
    /// history or recovering permission to send. Missing or partial custody is refused.
    ///
    /// The owner retains replayed membership for bounded selection. Neither selection nor a
    /// retained head continually verifies physical paths or grants fresh event authority.
    pub fn open_existing(
        root: &Path,
        deployment_id: &str,
        io: Arc<dyn SpoolIo>,
    ) -> Result<Self, EffectPersistenceError> {
        let (scope, store, _) = files::open_store(root, deployment_id, io, false)?;
        Self::replay(scope, store, ReplayAccess::Inspect, |_, _, _, _, _| {})
    }

    fn from_store(
        scope: Scope,
        store: Box<dyn EffectJournalStore>,
        fresh: bool,
    ) -> Result<Self, EffectPersistenceError> {
        let access = if fresh {
            ReplayAccess::Initialize
        } else {
            ReplayAccess::Resume
        };
        Self::replay(scope, store, access, |_, _, _, _, _| {})
    }

    // Only the stopped history selector collects rows. No second decode or
    // permanent index. Never expose the collected page before replay succeeds.
    fn replay(
        scope: Scope,
        mut store: Box<dyn EffectJournalStore>,
        access: ReplayAccess,
        mut collect: impl FnMut(
            u64,
            ContentDigest,
            &NotificationCandidate,
            Option<&StandingReview>,
            u64,
        ),
    ) -> Result<Self, EffectPersistenceError> {
        let header = codec::header(&scope)?;
        if access == ReplayAccess::Initialize {
            if store.head().is_some() || !store.records().is_empty() {
                return Err(invalid("fresh notification outbox is not empty"));
            }
            store.reserve_capacity(1, header.len())?;
            let pin = store.append(None, &header)?;
            if store.head() != Some(pin) || pin.sequence != 1 || !store.contains(pin) {
                return Err(invalid("notification bootstrap append receipt mismatch"));
            }
        }
        let head = store
            .head()
            .ok_or_else(|| invalid("notification bootstrap is missing"))?;
        if head.sequence as u128 != store.records().len() as u128
            || !store.contains(head)
            || store.records().len() > MAX_NOTIFICATION_HISTORY_RECORDS
            || store.records().first() != Some(&header)
        {
            return Err(invalid(
                "notification outbox scope or complete history does not match",
            ));
        }
        let mut entries = BTreeMap::new();
        let mut revisions = BTreeMap::new();
        let mut pending = None;
        for (index, bytes) in store.records().iter().enumerate().skip(1) {
            if let Some(expected) = pending.take()
                && codec::encode(&scope, &expected)? != *bytes
            {
                return Err(invalid("notification recovery successor mismatch"));
            }
            let codec::ReplayRecord {
                candidate,
                admission,
                observation_bytes,
                required_next,
            } = codec::decode_record(&scope, bytes)?;
            let commitment =
                RevisionBinding::new(&scope, &candidate, observation_bytes, admission.is_some())?;
            let outcome = classify(&entries, &revisions, &candidate, commitment)?;
            if outcome == NotificationObserveOutcome::Duplicate {
                return Err(invalid("duplicate retained notification observation"));
            }
            if required_next.is_some() && outcome != NotificationObserveOutcome::Added {
                return Err(invalid(
                    "notification recovery prefix requires a new incident",
                ));
            }
            pending = required_next;
            let candidate_id = codec::candidate_id(&scope, &candidate.event_id)?;
            // Use the preceding observation of this event, even if the
            // reader skipped that record or selected a different page.
            let previous = entries
                .get(&candidate.event_id)
                .map_or(0, |entry| entry.latest.event_revision);
            let gap = candidate.event_revision - previous - 1;
            collect(
                index as u64 + 1,
                candidate_id,
                &candidate,
                admission.as_ref(),
                gap,
            );
            apply(
                candidate_id,
                &mut entries,
                &mut revisions,
                candidate,
                admission,
                commitment,
                true,
            );
        }
        let mut owner = Self {
            scope,
            store,
            entries,
            revisions,
            poisoned: false,
        };
        if let Some(withdrawn) = pending {
            if access != ReplayAccess::Resume {
                return Err(invalid(
                    "incomplete notification recovery pair; resume the daemon owner",
                ));
            }
            // A valid, pinned final prefix binds one exact inert successor.
            // Leave all other incomplete or conflicting histories untouched.
            owner.observe(withdrawn)?;
        }
        Ok(owner)
    }

    /// Restore an unseen incident whose eligibility ended before observation.
    /// Never expose the eligible prefix as a standalone review candidate.
    pub(crate) fn recover_withdrawn(
        &mut self,
        first: NotificationCandidate,
        withdrawn: NotificationCandidate,
    ) -> Result<(), EffectPersistenceError> {
        if self.poisoned {
            return Err(EffectPersistenceError::Poisoned);
        }
        let prefix = codec::encode_recovery_start(&self.scope, &first, &withdrawn)?;
        let close = codec::encode(&self.scope, &withdrawn)?;
        let initial = RevisionBinding::new(
            &self.scope,
            &first,
            &codec::encode(&self.scope, &first)?,
            false,
        )?;
        let final_binding = RevisionBinding::new(&self.scope, &withdrawn, &close, false)?;
        if classify(&self.entries, &self.revisions, &first, initial)?
            != NotificationObserveOutcome::Added
        {
            return Err(invalid("notification recovery requires an unseen incident"));
        }
        let id = codec::candidate_id(&self.scope, &first.event_id)?;
        if self.store.records().len() > MAX_NOTIFICATION_HISTORY_RECORDS - 2 {
            return Err(EffectPersistenceError::Capacity);
        }
        self.store
            .reserve_capacity(2, prefix.len().max(close.len()))?;
        self.append(&prefix)?;
        self.append(&close)?;
        for (candidate, binding) in [(first, initial), (withdrawn, final_binding)] {
            apply(
                id,
                &mut self.entries,
                &mut self.revisions,
                candidate,
                None,
                binding,
                false,
            );
        }
        Ok(())
    }

    /// Retains meaningful event progression once; repeated scans append no history.
    ///
    /// New candidates require a corroborated event with a verified PrepareAlert decision.
    /// Existing candidates accept later withholding or
    /// terminal revisions so an old corroborated revision does not remain the displayed latest.
    /// Exact historical retries are inert; conflicting or previously unseen older observations
    /// are refused. A failure after append begins fences this owner until cold recovery.
    pub fn observe(
        &mut self,
        candidate: NotificationCandidate,
    ) -> Result<NotificationObserveOutcome, EffectPersistenceError> {
        self.observe_with_standing(candidate, None)
    }

    /// One pinned append covers the exact candidate and its original live disposition.
    pub(crate) fn observe_with_standing(
        &mut self,
        candidate: NotificationCandidate,
        admission: Option<StandingReview>,
    ) -> Result<NotificationObserveOutcome, EffectPersistenceError> {
        if self.poisoned {
            return Err(EffectPersistenceError::Poisoned);
        }
        let bytes = codec::encode_record(&self.scope, &candidate, admission.as_ref())?;
        let commitment =
            RevisionBinding::new(&self.scope, &candidate, &bytes, admission.is_some())?;
        let outcome = classify(&self.entries, &self.revisions, &candidate, commitment)?;
        if outcome == NotificationObserveOutcome::Duplicate {
            return Ok(outcome);
        }
        // Complete every fallible semantic check before any persistence begins.
        let candidate_id = codec::candidate_id(&self.scope, &candidate.event_id)?;
        if self.store.records().len() >= MAX_NOTIFICATION_HISTORY_RECORDS {
            return Err(EffectPersistenceError::Capacity);
        }
        self.store.reserve_capacity(1, bytes.len())?;
        self.append(&bytes)?;
        apply(
            candidate_id,
            &mut self.entries,
            &mut self.revisions,
            candidate,
            admission,
            commitment,
            false,
        );
        Ok(outcome)
    }

    /// Copies the latest bounded review entries; omitted and withdrawn entries remain retained.
    pub fn inspect(
        &self,
        maximum: usize,
    ) -> Result<NotificationOutboxReport, EffectPersistenceError> {
        if self.poisoned {
            return Err(EffectPersistenceError::Poisoned);
        }
        if maximum == 0 || maximum > MAX_NOTIFICATION_INSPECTION_ENTRIES {
            return Err(EffectPersistenceError::Capacity);
        }
        let mut entries: Vec<_> = self.entries.values().collect();
        entries.sort_by_key(|entry| (entry.latest.commit_sequence, entry.candidate_id));
        let omitted = entries.len().saturating_sub(maximum);
        Ok(NotificationOutboxReport {
            deployment_id: self.scope.deployment_id.clone(),
            contract_basis_digest: self.scope.basis_digest,
            head: self
                .store
                .head()
                .ok_or_else(|| invalid("notification bootstrap is missing"))?,
            total_entries: entries.len(),
            omitted_entries: omitted,
            review_required_entries: self.review_required_count(),
            entries: entries[omitted..]
                .iter()
                .map(|entry| entry.as_ref().clone())
                .collect(),
        })
    }

    /// Returns an inert retained entry by incident identity.
    #[must_use]
    pub fn entry_for_event(&self, event_id: &EventId) -> Option<&NotificationOutboxEntry> {
        self.entries.get(event_id).map(Arc::as_ref)
    }

    /// Returns an inert retained entry by its deployment-scoped candidate identity.
    #[must_use]
    pub fn candidate(&self, candidate_id: &ContentDigest) -> Option<&NotificationOutboxEntry> {
        self.entries
            .values()
            .find(|entry| &entry.candidate_id == candidate_id)
            .map(Arc::as_ref)
    }

    /// Number of distinct retained incident identities, including withdrawn and terminal ones.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no incident identity has been retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Count of latest corroborated PrepareAlert observations, without a current authority claim.
    #[must_use]
    pub fn review_required_count(&self) -> usize {
        self.review_counts().required
    }

    pub(crate) fn review_counts(&self) -> ReviewCounts {
        let mut counts = ReviewCounts::default();
        for entry in self.entries.values() {
            // Revisions start at one. Withdrawals count as observations,
            // and exact retries never increase the observed count.
            if entry.latest.event_revision > entry.observed_revisions as u64 {
                counts.with_revision_gaps += 1;
            }
            if !entry.latest.is_review_required() {
                continue;
            }
            counts.required += 1;
            match entry
                .latest_standing
                .as_deref()
                .and_then(StandingReview::observed_attention)
            {
                Some(true) => counts.standing.attention_required += 1,
                Some(false) => {}
                None => counts.standing.unknown += 1,
            }
        }
        counts
    }

    /// Whether ambiguous persistence requires cold recovery before further work.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    fn append(&mut self, bytes: &[u8]) -> Result<(), EffectPersistenceError> {
        let expected = self.store.head();
        match self.store.append(expected, bytes) {
            Ok(pin)
                if self.store.head() == Some(pin)
                    && self.store.contains(pin)
                    && Some(pin.sequence)
                        == expected.and_then(|prior| prior.sequence.checked_add(1))
                    && pin.sequence as u128 == self.store.records().len() as u128
                    && self.store.records().last().map(Vec::as_slice) == Some(bytes) =>
            {
                Ok(())
            }
            Ok(_) => {
                self.poisoned = true;
                Err(invalid("notification append receipt mismatch"))
            }
            Err(error) => {
                self.poisoned = true;
                Err(error)
            }
        }
    }
}

fn classify(
    entries: &BTreeMap<EventId, Arc<NotificationOutboxEntry>>,
    revisions: &BTreeMap<(EventId, u64), RevisionBinding>,
    candidate: &NotificationCandidate,
    commitment: RevisionBinding,
) -> Result<NotificationObserveOutcome, EffectPersistenceError> {
    if let Some(retained) = revisions.get(&(candidate.event_id.clone(), candidate.event_revision)) {
        return if retained.event == commitment.event
            && (commitment.live_record.is_none() || retained.live_record == commitment.live_record)
        {
            Ok(NotificationObserveOutcome::Duplicate)
        } else {
            Err(invalid(
                "notification event revision changed immutable bindings",
            ))
        };
    }
    if let Some(entry) = entries.get(&candidate.event_id) {
        if candidate.event_revision <= entry.latest.event_revision
            || candidate.commit_sequence <= entry.latest.commit_sequence
        {
            return Err(invalid(
                "notification observation regresses canonical revision",
            ));
        }
        return Ok(NotificationObserveOutcome::Updated);
    }
    if !candidate.is_review_required() {
        return Err(invalid(
            "initial notification observation is not review eligible",
        ));
    }
    if entries.len() >= MAX_NOTIFICATION_CANDIDATES {
        return Err(EffectPersistenceError::Capacity);
    }
    Ok(NotificationObserveOutcome::Added)
}

fn apply(
    candidate_id: ContentDigest,
    entries: &mut BTreeMap<EventId, Arc<NotificationOutboxEntry>>,
    revisions: &mut BTreeMap<(EventId, u64), RevisionBinding>,
    candidate: NotificationCandidate,
    admission: Option<StandingReview>,
    commitment: RevisionBinding,
    recovered: bool,
) {
    revisions.insert(
        (candidate.event_id.clone(), candidate.event_revision),
        commitment,
    );
    let admission = admission.map(Arc::new);
    if let Some(entry) = entries.get_mut(&candidate.event_id) {
        let entry = Arc::make_mut(entry);
        entry.latest = candidate;
        entry.latest_standing = admission;
        entry.observed_revisions += 1;
    } else {
        entries.insert(
            candidate.event_id.clone(),
            Arc::new(NotificationOutboxEntry {
                candidate_id,
                first: candidate.clone(),
                latest: candidate,
                first_standing: admission.clone(),
                latest_standing: admission,
                observed_revisions: 1,
                recovered,
            }),
        );
    }
}

fn invalid(message: &'static str) -> EffectPersistenceError {
    EffectPersistenceError::InvalidHistory(message)
}
