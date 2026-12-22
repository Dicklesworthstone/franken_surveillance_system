#![forbid(unsafe_code)]
//! Crash, retry, lifecycle, custody and bound contracts without cameras or network effects.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{DigestAlgorithm, reference_contract_basis};
use fss_object::{
    HostSpoolIo, SPOOL_OBJECTS_DIR,
    effect_journal::{EffectJournalLimits, FileEffectJournal},
};

use super::*;

type Test = Result<(), Box<dyn std::error::Error>>;
const SITE: &str = "site-notification-review";

#[test]
fn revision_gaps_cover_all_incidents_even_when_the_page_or_latest_status_hides_them() -> Test {
    let mut owner =
        DurableNotificationOutbox::from_store(scope(), Box::new(MemoryStore::new(16, None)), true)?;
    owner.observe(candidate("event:a", 2, EventState::Corroborated)?)?;
    owner.observe(candidate("event:b", 1, EventState::Corroborated)?)?;
    owner.observe(candidate("event:b", 4, EventState::Rejected)?)?;
    owner.observe(candidate("event:c", 1, EventState::Corroborated)?)?;
    owner.observe(candidate("event:c", 2, EventState::Rejected)?)?;
    let counts = owner.review_counts();
    assert_eq!(counts.required, 1);
    assert_eq!(counts.standing.unknown, 1);
    assert_eq!(counts.with_revision_gaps, 2);
    assert_eq!(owner.inspect(1)?.omitted_entries, 2);
    owner.observe(candidate("event:b", 4, EventState::Rejected)?)?;
    assert_eq!(owner.review_counts().with_revision_gaps, 2);
    Ok(())
}

#[test]
fn immutable_review_snapshots_share_unchanged_entries_and_keep_exact_old_revisions() -> Test {
    let mut outbox =
        DurableNotificationOutbox::from_store(scope(), Box::new(MemoryStore::new(16, None)), true)?;
    outbox.observe(candidate("event:z", 1, EventState::Corroborated)?)?;
    outbox.observe(candidate("event:a", 1, EventState::Corroborated)?)?;
    let first = outbox.retained_snapshot()?;
    assert_eq!(first.entries[0].latest.event_id.as_str(), "event:a");
    assert_eq!(first.entries[1].latest.event_id.as_str(), "event:z");
    assert_eq!(first.review_required_entries, 2);
    assert_eq!(first.head, outbox.retained_head()?);
    outbox.observe(candidate("event:a", 2, EventState::Rejected)?)?;
    let latest = outbox.retained_snapshot()?;
    assert_ne!(latest.head, first.head);
    assert_eq!(latest.review_required_entries, 1);
    assert_eq!(first.entries[0].latest.event_revision, 1);
    assert_eq!(latest.entries[0].latest.event_revision, 2);
    assert!(!Arc::ptr_eq(&first.entries[0], &latest.entries[0]));
    assert!(Arc::ptr_eq(&first.entries[1], &latest.entries[1]));
    assert_eq!(first.entries[0].first, latest.entries[0].first);
    assert_eq!(outbox.inspect(2)?.entries.len(), 2);
    Ok(())
}

#[test]
fn poisoned_custody_cannot_publish_an_apparently_current_review_snapshot() -> Test {
    let mut outbox = DurableNotificationOutbox::from_store(
        scope(),
        Box::new(MemoryStore::new(16, Some((2, Fault::LostAcknowledgement)))),
        true,
    )?;
    let healthy = outbox.retained_snapshot()?;
    assert!(healthy.entries.is_empty());
    assert!(
        outbox
            .observe(candidate("event:a", 1, EventState::Corroborated)?)
            .is_err()
    );
    assert_eq!(
        outbox.retained_head(),
        Err(EffectPersistenceError::Poisoned)
    );
    assert!(matches!(
        outbox.retained_snapshot(),
        Err(EffectPersistenceError::Poisoned)
    ));
    assert!(matches!(
        outbox.select(1, None, None),
        Err(EffectPersistenceError::Poisoned)
    ));
    assert!(healthy.entries.is_empty());
    Ok(())
}

#[test]
fn existing_only_selection_reaches_every_incident_after_durable_reopen() -> Test {
    let root = TempRoot::new()?;
    let mut owner = DurableNotificationOutbox::open(&root.0, SITE, Arc::new(HostSpoolIo))?;
    for id in ["event:z", "event:c", "event:a", "event:d", "event:b"] {
        owner.observe(candidate(id, 1, EventState::Corroborated)?)?;
    }
    owner.observe(candidate("event:b", 2, EventState::Rejected)?)?;
    let first = owner.select(2, None, None)?;
    assert_eq!(first.deployment_id(), SITE);
    assert_eq!(
        first.deployment_root_digest(),
        fss_ipc::deployment_root_digest(&root.0)
    );
    assert_eq!(
        first.contract_basis_digest(),
        reference_contract_basis().basis_digest()
    );
    assert_eq!(first.maximum(), 2);
    assert!(first.after_event_id().is_none());
    assert_eq!(first.total_entries(), 5);
    assert_eq!(first.review_required_entries(), 4);
    assert_eq!(first.entries()[0].latest.event_id.as_str(), "event:a");
    assert_eq!(first.entries()[1].latest.event_id.as_str(), "event:b");
    // A withdrawal consumes its original page slot. It must not refill from later work.
    assert_eq!(first.entries()[1].latest.state, EventState::Rejected);
    assert_eq!(first.next_cursor().map(EventId::as_str), Some("event:b"));
    let head = first.head();
    assert!(
        DurableNotificationOutbox::open_existing(&root.0, SITE, Arc::new(HostSpoolIo)).is_err()
    );
    drop(owner);

    let reopened = DurableNotificationOutbox::open_existing(&root.0, SITE, Arc::new(HostSpoolIo))?;
    let repeated = reopened.select(2, None, Some(head))?;
    assert_eq!(repeated.head(), head);
    for (original, recovered) in first.entries().iter().zip(repeated.entries()) {
        assert_eq!(original.candidate_id, recovered.candidate_id);
        assert_eq!(original.first, recovered.first);
        assert_eq!(original.latest, recovered.latest);
        assert_eq!(original.observed_revisions, recovered.observed_revisions);
        assert!(recovered.recovered);
    }
    let second = reopened.select(2, first.next_cursor(), Some(head))?;
    assert_eq!(second.after_event_id(), first.next_cursor());
    assert_eq!(second.entries()[0].latest.event_id.as_str(), "event:c");
    assert_eq!(second.entries()[1].latest.event_id.as_str(), "event:d");
    assert_eq!(second.next_cursor().map(EventId::as_str), Some("event:d"));
    let last = reopened.select(2, second.next_cursor(), Some(head))?;
    assert_eq!(last.entries().len(), 1);
    assert_eq!(last.entries()[0].latest.event_id.as_str(), "event:z");
    assert!(last.next_cursor().is_none());
    assert_eq!(reopened.retained_head()?, head);
    Ok(())
}

#[test]
fn selection_preserves_exact_membership_after_owner_advances_and_closes() -> Test {
    let root = TempRoot::new()?;
    let mut owner = DurableNotificationOutbox::open(&root.0, SITE, Arc::new(HostSpoolIo))?;
    owner.observe(candidate("event:a", 1, EventState::Corroborated)?)?;
    owner.observe(candidate("event:z", 1, EventState::Corroborated)?)?;
    let original = owner.select(1, None, None)?;
    let retained = original.clone();
    owner.observe(candidate("event:a", 2, EventState::Rejected)?)?;
    owner.observe(candidate("event:b", 1, EventState::Corroborated)?)?;
    for after in [None, original.next_cursor()] {
        assert_eq!(
            owner.select(1, after, Some(original.head())),
            Err(EffectPersistenceError::PinMismatch)
        );
    }
    let current = owner.select(1, None, None)?;
    assert_ne!(current.head(), original.head());
    assert_eq!(current.total_entries(), 3);
    assert_eq!(current.entries()[0].latest.event_revision, 2);
    drop(owner);
    assert_eq!(original, retained);
    assert_eq!(original.total_entries(), 2);
    assert_eq!(original.entries()[0].latest.event_revision, 1);
    assert_eq!(original.entries()[0].latest.state, EventState::Corroborated);
    Ok(())
}

#[test]
fn selection_requires_exact_cursor_head_and_bounds_without_mutating_history() -> Test {
    let mut owner =
        DurableNotificationOutbox::from_store(scope(), Box::new(MemoryStore::new(16, None)), true)?;
    for id in ["event:c", "event:a"] {
        owner.observe(candidate(id, 1, EventState::Corroborated)?)?;
    }
    let first = owner.select(1, None, None)?;
    let head = first.head();
    let cursor = first.next_cursor().ok_or("first page lacks continuation")?;
    let unknown = EventId::parse("event:b")?;
    let wrong_root = EffectJournalPin {
        sequence: head.sequence,
        root: ContentDigest::sha256(b"different outbox history"),
    };
    let wrong_sequence = EffectJournalPin {
        sequence: head.sequence + 1,
        root: head.root,
    };
    for (after, expected) in [
        (Some(cursor), None),
        (Some(cursor), Some(wrong_root)),
        (Some(cursor), Some(wrong_sequence)),
        (Some(&unknown), Some(head)),
        (None, Some(wrong_root)),
    ] {
        assert_eq!(
            owner.select(1, after, expected),
            Err(EffectPersistenceError::PinMismatch)
        );
    }
    for maximum in [0, MAX_NOTIFICATION_INSPECTION_ENTRIES + 1, usize::MAX] {
        assert_eq!(
            owner.select(maximum, None, None),
            Err(EffectPersistenceError::Capacity)
        );
    }
    let last = EventId::parse("event:c")?;
    let exhausted = owner.select(1, Some(&last), Some(head))?;
    assert!(exhausted.entries().is_empty());
    assert!(exhausted.next_cursor().is_none());
    assert_eq!(exhausted.total_entries(), 2);
    assert_eq!(owner.retained_head()?, head);
    assert!(!owner.is_poisoned());
    Ok(())
}

#[test]
fn existing_only_open_never_initializes_missing_or_partial_custody() -> Test {
    let root = TempRoot::new()?;
    assert!(
        DurableNotificationOutbox::open_existing(&root.0, SITE, Arc::new(HostSpoolIo)).is_err()
    );
    assert_eq!(fs::read_dir(&root.0)?.count(), 0);
    let owner = DurableNotificationOutbox::open(&root.0, SITE, Arc::new(HostSpoolIo))?;
    drop(owner);
    fs::rename(
        root.0.join("notification-outbox-pins"),
        root.0.join("retained-original-pins"),
    )?;
    assert!(
        DurableNotificationOutbox::open_existing(&root.0, SITE, Arc::new(HostSpoolIo)).is_err()
    );
    assert!(!root.0.join("notification-outbox-pins").exists());
    assert!(root.0.join("notification-outbox").is_dir());
    assert!(root.0.join("retained-original-pins").is_dir());
    Ok(())
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let root = std::env::temp_dir().join(format!(
            "fss-notification-outbox-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&root)?;
        Ok(Self(root.canonicalize()?))
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn scope() -> Scope {
    Scope {
        deployment_id: SITE.to_owned(),
        root_digest: ContentDigest::sha256(b"notification test deployment"),
        basis_digest: reference_contract_basis().basis_digest(),
    }
}

fn unavailable(
    candidate: &NotificationCandidate,
    pending: usize,
) -> Result<StandingReview, EffectPersistenceError> {
    StandingReview::capture(
        candidate,
        ContentDigest::sha256(b"original manifest"),
        pending,
        &[],
        &crate::supervisor_notifications::StandingAdmission::SnapshotUnavailable,
    )
}

#[test]
fn mixed_history_never_backfills_live_decisions_or_inherits_a_prior_revision() -> Test {
    let root = TempRoot::new()?;
    let mut owner = DurableNotificationOutbox::open(&root.0, SITE, Arc::new(HostSpoolIo))?;
    let legacy = candidate("event:legacy", 1, EventState::Corroborated)?;
    let live = candidate("event:live", 1, EventState::Corroborated)?;
    let next = candidate("event:live", 2, EventState::Corroborated)?;
    let review = unavailable(&live, 3)?;
    owner.observe(legacy.clone())?;
    owner.observe_with_standing(live.clone(), Some(review.clone()))?;
    let frozen = owner.inspect(2)?;
    assert_eq!(frozen.head.sequence, 3);
    assert_eq!(owner.review_counts().standing.unknown, 2);
    drop(owner);
    let mut owner = DurableNotificationOutbox::open_existing(&root.0, SITE, Arc::new(HostSpoolIo))?;
    assert_eq!(
        owner.observe(live.clone())?,
        NotificationObserveOutcome::Duplicate
    );
    assert_eq!(
        owner.observe_with_standing(live.clone(), Some(review.clone()))?,
        NotificationObserveOutcome::Duplicate
    );
    assert!(
        owner
            .observe_with_standing(live.clone(), Some(unavailable(&live, 4)?))
            .is_err()
    );
    assert!(
        owner
            .observe_with_standing(legacy.clone(), Some(unavailable(&legacy, 3)?))
            .is_err()
    );
    assert_eq!(owner.inspect(2)?.head, frozen.head);
    assert_eq!(
        owner
            .entry_for_event(&live.event_id)
            .ok_or("live")?
            .standing_status(),
        "snapshot_unavailable"
    );
    assert_eq!(
        owner
            .entry_for_event(&legacy.event_id)
            .ok_or("legacy")?
            .standing_status(),
        "unknown"
    );
    assert_eq!(
        owner.observe(next.clone())?,
        NotificationObserveOutcome::Updated
    );
    assert_eq!(
        owner.observe_with_standing(live, Some(review.clone()))?,
        NotificationObserveOutcome::Duplicate
    );
    let entry = owner.entry_for_event(&next.event_id).ok_or("updated")?;
    assert_eq!(entry.latest, next);
    assert_eq!(entry.observed_revisions, 2);
    assert_eq!(entry.standing_status(), "unknown");
    assert_eq!(entry.first_standing.as_deref(), Some(&review));
    assert_eq!(owner.inspect(2)?.head.sequence, 4);
    drop(owner);
    let cold = DurableNotificationOutbox::open_existing(&root.0, SITE, Arc::new(HostSpoolIo))?;
    let entry = cold
        .entry_for_event(&next.event_id)
        .ok_or("cold revision")?;
    assert_eq!(entry.first_standing.as_deref(), Some(&review));
    assert_eq!(entry.latest_standing, None);
    let report = cold.inspect(1)?.to_json();
    fss_core::json_input::parse(&report)?;
    assert!(report.contains(r#""first_standing_admission":{"status":"snapshot_unavailable""#));
    assert!(report.contains(r#""standing_admission":{"status":"unknown""#));
    Ok(())
}

#[test]
fn history_pages_bind_the_exact_incident_position_and_keep_intermediate_admission() -> Test {
    let root = TempRoot::new()?;
    let mut owner = DurableNotificationOutbox::open(&root.0, SITE, Arc::new(HostSpoolIo))?;
    let first = candidate("event:a", 2, EventState::Corroborated)?;
    let other = candidate("event:b", 2, EventState::Corroborated)?;
    let held = candidate("event:a", 4, EventState::Corroborated)?;
    let last = candidate("event:a", 5, EventState::Rejected)?;
    let admission = unavailable(&held, 12)?;
    owner.observe(first.clone())?;
    owner.observe(other.clone())?;
    owner.observe_with_standing(held.clone(), Some(admission.clone()))?;
    owner.observe(last.clone())?;
    let head = owner.retained_head()?;
    drop(owner);
    let page = |id, max, after, pin| {
        inspect_notification_history(&root.0, SITE, Arc::new(HostSpoolIo), id, max, after, pin)
    };
    let id = &first.event_id;
    let all = page(id, 256, None, Some(head))?;
    assert_eq!(all.total_observations, 3);
    assert_eq!(all.observations.len(), 3);
    assert_eq!(all.observations[0].unobserved_revisions_before, 1);
    assert_eq!(all.observations[1].unobserved_revisions_before, 1);
    assert_eq!(all.observations[1].event, held);
    assert_eq!(all.observations[1].standing_admission, Some(admission));
    assert_eq!(all.observations[2].standing_admission, None);
    assert_eq!(all.observations[2].event, last);
    assert!(!all.to_json().contains(&other.event_digest.to_text()));
    let mut cursor = None;
    for (i, row) in all.observations.iter().enumerate() {
        let one = page(id, 1, cursor, Some(head))?;
        assert_eq!(one.skipped, i);
        assert_eq!(one.observations, std::slice::from_ref(row));
        assert_eq!(one.next_cursor, (i < 2).then_some(row.record));
        assert_eq!(one.candidate_id, all.candidate_id);
        fss_core::json_input::parse(&one.to_json())?;
        cursor = one.next_cursor;
    }
    let end = page(id, 1, Some(5), Some(head))?;
    assert!(end.observations.is_empty() && end.next_cursor.is_none());
    assert_eq!(end.skipped, 3);
    assert!(end.to_json().contains(r#""status":"retained""#));
    let absent_id = EventId::parse("event:unobserved")?;
    let unknown = page(&absent_id, 1, None, None)?;
    assert_eq!(unknown.candidate_id, None);
    assert!(unknown.to_json().contains(r#""status":"unknown""#));
    assert!(unknown.observations.is_empty());
    for max in [0, 257] {
        assert_eq!(
            page(id, max, None, None),
            Err(NotificationHistoryError::Persistence(
                EffectPersistenceError::Capacity
            ))
        );
    }
    let wrong_root = EffectJournalPin {
        root: ContentDigest::sha256(b"other"),
        ..head
    };
    for (after, pin) in [
        (Some(1), Some(head)),
        (Some(2), None),
        (Some(3), Some(head)),
        (Some(6), Some(head)),
        (None, Some(wrong_root)),
    ] {
        assert_eq!(
            page(id, 1, after, pin),
            Err(NotificationHistoryError::Stale)
        );
    }
    assert_eq!(page(id, 256, None, None)?, all);
    let site = |mode, maximum, after, pin| {
        inspect_notification_site_history(
            &root.0,
            SITE,
            Arc::new(HostSpoolIo),
            mode,
            maximum,
            after,
            pin,
        )
    };
    use NotificationHistoryMode::{All, GapsAndHolds};
    let first_page = site(All, 2, None, None)?;
    assert_eq!(first_page.next_cursor, Some(3));
    assert_eq!(first_page.total_entries, 2);
    assert_eq!(first_page.matched_observations, 4);
    assert_eq!(first_page.observations[1].event, other);
    assert_eq!(first_page.observations[1].unobserved_revisions_before, 1);
    let rest = site(All, 2, first_page.next_cursor, Some(head))?;
    assert_eq!(rest.skipped, 2);
    assert_eq!(rest.next_cursor, None);
    assert_eq!(rest.observations[0].event, held);
    assert_eq!(rest.observations[0].unobserved_revisions_before, 1);
    assert_eq!(
        rest.observations[0].candidate_id,
        first_page.observations[0].candidate_id
    );
    assert_eq!(
        rest.observations[0].standing_admission,
        fss_ipc::NotificationAdmission::SnapshotUnavailable
    );
    assert_eq!(site(GapsAndHolds, 256, None, None)?.matched_observations, 4);
    assert_eq!(site(All, 1, Some(5), Some(head))?.observations.len(), 0);
    for (cursor, pin) in [
        (1, Some(head)),
        (2, None),
        (3, Some(wrong_root)),
        (6, Some(head)),
    ] {
        assert_eq!(
            site(All, 1, Some(cursor), pin),
            Err(NotificationHistoryError::Stale)
        );
    }
    for maximum in [0, 257] {
        assert!(matches!(
            site(All, maximum, None, None),
            Err(NotificationHistoryError::Persistence(
                EffectPersistenceError::Capacity
            ))
        ));
    }
    Ok(())
}

#[test]
fn standing_admission_and_candidate_share_one_fault_boundary() -> Test {
    for fault in [
        Fault::BeforeAppend,
        Fault::LostAcknowledgement,
        Fault::WrongReceipt,
    ] {
        let mut owner = DurableNotificationOutbox::from_store(
            scope(),
            Box::new(MemoryStore::new(2, Some((2, fault)))),
            true,
        )?;
        let live = candidate("event:power-cut", 1, EventState::Corroborated)?;
        let review = unavailable(&live, 1)?;
        assert!(
            owner
                .observe_with_standing(live.clone(), Some(review.clone()))
                .is_err()
        );
        assert!(owner.is_poisoned());
        assert!(owner.retained_snapshot().is_err());
        let DurableNotificationOutbox { scope, store, .. } = owner;
        let mut cold = DurableNotificationOutbox::from_store(scope, store, false)?;
        if fault == Fault::BeforeAppend {
            assert!(cold.is_empty());
            // Reopening the same failed device does not repair it. Prove
            // repeated refusal before restoring just the durable prefix.
            let head = cold.retained_head()?;
            assert!(matches!(
                cold.observe(live.clone()),
                Err(EffectPersistenceError::Storage(_))
            ));
            assert!(cold.is_poisoned());
            let DurableNotificationOutbox { scope, store, .. } = cold;
            assert_eq!(store.records().len(), 1);
            let mut repaired = MemoryStore::new(2, None);
            assert_eq!(repaired.append(None, &store.records()[0])?, head);
            cold = DurableNotificationOutbox::from_store(scope, Box::new(repaired), false)?;
            cold.observe(live.clone())?;
            assert_eq!(cold.inspect(1)?.entries[0].standing_status(), "unknown");
        } else {
            assert_eq!(
                cold.inspect(1)?.entries[0].latest_standing.as_deref(),
                Some(&review)
            );
            assert_eq!(
                cold.observe(live.clone())?,
                NotificationObserveOutcome::Duplicate
            );
        }
        let before = cold.inspect(1)?;
        let another = candidate("event:capacity", 1, EventState::Corroborated)?;
        assert!(matches!(
            cold.observe_with_standing(another.clone(), Some(unavailable(&another, 1)?)),
            Err(EffectPersistenceError::Capacity)
        ));
        assert_eq!(cold.inspect(1)?, before);
        assert_eq!(cold.observe(live)?, NotificationObserveOutcome::Duplicate);
    }
    Ok(())
}

pub(super) fn candidate(
    event: &str,
    revision: u64,
    state: EventState,
) -> Result<NotificationCandidate, fss_core::ContractError> {
    Ok(NotificationCandidate {
        event_id: EventId::parse(event)?,
        event_revision: revision,
        event_digest: ContentDigest::sha256(format!("{event}:{revision}:event").as_bytes()),
        decision_fingerprint: ContentDigest::sha256(
            format!("{event}:{revision}:policy").as_bytes(),
        ),
        state,
        prepare_alert: state == EventState::Corroborated,
        commit_sequence: revision + 10,
        history_root: ContentDigest::sha256(format!("{event}:{revision}:history").as_bytes()),
        state_root: ContentDigest::sha256(format!("{event}:{revision}:state").as_bytes()),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    BeforeAppend,
    LostAcknowledgement,
    WrongReceipt,
}

#[derive(Debug)]
struct MemoryStore {
    records: Vec<Vec<u8>>,
    pins: Vec<EffectJournalPin>,
    maximum: usize,
    fault: Option<(usize, Fault)>,
}

impl MemoryStore {
    fn new(maximum: usize, fault: Option<(usize, Fault)>) -> Self {
        Self {
            records: Vec::new(),
            pins: Vec::new(),
            maximum,
            fault,
        }
    }
}

impl EffectJournalStore for MemoryStore {
    fn head(&self) -> Option<EffectJournalPin> {
        self.pins.last().copied()
    }

    fn records(&self) -> &[Vec<u8>] {
        &self.records
    }

    fn contains(&self, pin: EffectJournalPin) -> bool {
        usize::try_from(pin.sequence)
            .ok()
            .and_then(|sequence| sequence.checked_sub(1))
            .and_then(|index| self.pins.get(index))
            == Some(&pin)
    }

    fn reserve_capacity(
        &mut self,
        count: usize,
        bytes: usize,
    ) -> Result<(), EffectPersistenceError> {
        if self.records.len().saturating_add(count) > self.maximum
            || bytes > MAX_NOTIFICATION_RECORD_BYTES
        {
            return Err(EffectPersistenceError::Capacity);
        }
        Ok(())
    }

    fn append(
        &mut self,
        expected: Option<EffectJournalPin>,
        record: &[u8],
    ) -> Result<EffectJournalPin, EffectPersistenceError> {
        if self.head() != expected {
            return Err(EffectPersistenceError::PinMismatch);
        }
        self.reserve_capacity(1, record.len())?;
        let next = self.records.len() + 1;
        if self.fault == Some((next, Fault::BeforeAppend)) {
            return Err(EffectPersistenceError::Storage(
                "injected failure before persistence".to_owned(),
            ));
        }
        let sequence = next as u64;
        let mut bytes = sequence.to_be_bytes().to_vec();
        if let Some(prior) = expected {
            bytes.extend_from_slice(&prior.root.bytes());
        }
        bytes.extend_from_slice(record);
        let pin = EffectJournalPin {
            sequence,
            root: ContentDigest::sha256(&bytes),
        };
        self.records.push(record.to_vec());
        self.pins.push(pin);
        if self.fault == Some((next, Fault::LostAcknowledgement)) {
            return Err(EffectPersistenceError::Storage(
                "injected lost append acknowledgement".to_owned(),
            ));
        }
        if self.fault == Some((next, Fault::WrongReceipt)) {
            return Ok(EffectJournalPin {
                sequence,
                root: ContentDigest::sha256(b"incorrect receipt"),
            });
        }
        Ok(pin)
    }
}

fn replay_copy(records: &[Vec<u8>]) -> Result<Box<dyn EffectJournalStore>, EffectPersistenceError> {
    let mut store = MemoryStore::new(16, None);
    for record in records {
        store.append(store.head(), record)?;
    }
    Ok(Box::new(store))
}

#[test]
fn missed_incident_reserves_both_slots_and_never_publishes_an_eligible_prefix() -> Test {
    let first = candidate("event:missed", 1, EventState::Corroborated)?;
    let withdrawn = candidate("event:missed", 3, EventState::Indeterminate)?;
    let mut limited =
        DurableNotificationOutbox::from_store(scope(), Box::new(MemoryStore::new(2, None)), true)?;
    let empty = limited.inspect(1)?;
    assert_eq!(
        limited.recover_withdrawn(first.clone(), withdrawn.clone()),
        Err(EffectPersistenceError::Capacity)
    );
    assert_eq!(limited.inspect(1)?, empty);
    for slot in [2, 3] {
        for fault in [
            Fault::BeforeAppend,
            Fault::LostAcknowledgement,
            Fault::WrongReceipt,
        ] {
            let mut owner = DurableNotificationOutbox::from_store(
                scope(),
                Box::new(MemoryStore::new(16, Some((slot, fault)))),
                true,
            )?;
            assert!(
                owner
                    .recover_withdrawn(first.clone(), withdrawn.clone())
                    .is_err()
            );
            assert_eq!(owner.inspect(1), Err(EffectPersistenceError::Poisoned));
            assert!(owner.entry_for_event(&first.event_id).is_none());
            let records = owner.store.records();
            assert_eq!(
                records.len(),
                slot - usize::from(fault == Fault::BeforeAppend)
            );
            let read = DurableNotificationOutbox::replay(
                scope(),
                replay_copy(records)?,
                ReplayAccess::Inspect,
                |_, _, _, _, _| {},
            );
            assert_eq!(read.is_err(), records.len() == 2);
            let mut resumed =
                DurableNotificationOutbox::from_store(scope(), replay_copy(records)?, false)?;
            if records.len() == 1 {
                assert_eq!(resumed.inspect(1)?, empty);
                resumed.recover_withdrawn(first.clone(), withdrawn.clone())?;
            }
            let report = resumed.inspect(1)?;
            assert_eq!(report.head.sequence, 3);
            assert_eq!(report.review_required_entries, 0);
            assert_eq!(report.entries[0].first, first);
            assert_eq!(report.entries[0].latest, withdrawn);
            assert_eq!(report.entries[0].observed_revisions, 2);
            for retry in [&first, &withdrawn] {
                assert_eq!(
                    resumed.observe(retry.clone())?,
                    NotificationObserveOutcome::Duplicate
                );
            }
            assert!(
                resumed
                    .recover_withdrawn(first.clone(), withdrawn.clone())
                    .is_err()
            );
            assert_eq!(resumed.inspect(1)?, report);
        }
    }
    Ok(())
}

#[test]
fn missed_incident_refuses_malformed_prefixes_and_conflicting_successors() -> Test {
    let first = candidate("event:door", 2, EventState::Corroborated)?;
    let last = candidate("event:door", 4, EventState::Rejected)?;
    let prefix = codec::encode_recovery_start(&scope(), &first, &last)?;
    for length in 0..prefix.len() {
        assert!(codec::decode_record(&scope(), &prefix[..length]).is_err());
    }
    let mut trailing = prefix.clone();
    trailing.push(0);
    assert!(codec::decode_record(&scope(), &trailing).is_err());
    assert!(codec::encode_recovery_start(&scope(), &last, &last).is_err());
    let mut earlier_commit = last.clone();
    earlier_commit.commit_sequence = first.commit_sequence;
    for bad in [
        earlier_commit,
        candidate("event:door", 1, EventState::Rejected)?,
        candidate("event:door", 3, EventState::Corroborated)?,
        candidate("event:other", 4, EventState::Rejected)?,
    ] {
        assert!(codec::encode_recovery_start(&scope(), &first, &bad).is_err());
    }
    let mut altered = last.clone();
    altered.history_root = ContentDigest::sha256(b"different commitment");
    let header = codec::header(&scope())?;
    let previous = candidate("event:door", 1, EventState::Corroborated)?;
    for records in [
        vec![
            header.clone(),
            prefix.clone(),
            codec::encode(&scope(), &altered)?,
        ],
        vec![header.clone(), prefix.clone(), prefix.clone()],
        vec![header, codec::encode(&scope(), &previous)?, prefix],
    ] {
        assert!(
            DurableNotificationOutbox::from_store(scope(), replay_copy(&records)?, false).is_err()
        );
    }
    Ok(())
}

#[test]
fn only_the_daemon_owner_can_finish_an_exact_pinned_recovery_prefix() -> Test {
    let root = TempRoot::new()?;
    let first = candidate("event:missed", 1, EventState::Corroborated)?;
    let withdrawn = candidate("event:missed", 3, EventState::Rejected)?;
    let open = || DurableNotificationOutbox::open(&root.0, SITE, Arc::new(HostSpoolIo));
    let mut owner = open()?;
    let prefix = codec::encode_recovery_start(&owner.scope, &first, &withdrawn)?;
    owner.store.reserve_capacity(2, prefix.len())?;
    owner.append(&prefix)?;
    let before = owner.store.head();
    drop(owner);
    let history = || {
        inspect_notification_site_history(
            &root.0,
            SITE,
            Arc::new(HostSpoolIo),
            NotificationHistoryMode::GapsAndHolds,
            2,
            None,
            None,
        )
    };
    assert!(inspect_notification_outbox(&root.0, SITE, Arc::new(HostSpoolIo), 1).is_err());
    assert!(
        inspect_notification_history(
            &root.0,
            SITE,
            Arc::new(HostSpoolIo),
            &first.event_id,
            2,
            None,
            None,
        )
        .is_err()
    );
    assert!(history().is_err());
    let (_, store, _) = files::open_store(&root.0, SITE, Arc::new(HostSpoolIo), false)?;
    assert_eq!(store.head(), before);
    assert_eq!(store.records().len(), 2);
    drop(store);
    let report = open()?.inspect(1)?;
    assert_eq!(report.head.sequence, 3);
    assert_eq!(report.review_required_entries, 0);
    assert_eq!(report.entries[0].latest, withdrawn);
    assert!(report.entries[0].recovered);
    assert_eq!(open()?.inspect(1)?, report);
    let page = history()?;
    assert_eq!(page.matched_observations, 2);
    assert_eq!(page.observations[0].event, first);
    assert_eq!(page.observations[1].event, withdrawn);
    assert_eq!(page.observations[1].unobserved_revisions_before, 1);
    assert!(
        page.observations
            .iter()
            .all(|row| row.standing_admission == fss_ipc::NotificationAdmission::Unknown)
    );
    Ok(())
}

#[test]
fn real_file_recovery_preserves_first_latest_and_historical_retry_identity() -> Test {
    let root = TempRoot::new()?;
    let first = candidate("event:door", 1, EventState::Corroborated)?;
    let held = candidate("event:door", 2, EventState::Indeterminate)?;
    let latest = candidate("event:door", 3, EventState::Corroborated)?;
    let mut outbox = DurableNotificationOutbox::open(&root.0, SITE, Arc::new(HostSpoolIo))?;
    assert_eq!(
        outbox.observe(first.clone())?,
        NotificationObserveOutcome::Added
    );
    let id = outbox.inspect(1)?.entries[0].candidate_id;
    assert_eq!(
        outbox.observe(held.clone())?,
        NotificationObserveOutcome::Updated
    );
    assert_eq!(outbox.review_required_count(), 0);
    assert_eq!(
        outbox.observe(latest.clone())?,
        NotificationObserveOutcome::Updated
    );
    let before = outbox.inspect(1)?;
    assert_eq!(before.head.sequence, 4);
    assert_eq!(before.entries[0].first, first);
    assert_eq!(before.entries[0].latest, latest);
    assert_eq!(before.entries[0].observed_revisions, 3);
    assert!(!before.entries[0].recovered);
    drop(outbox);

    let mut reopened = DurableNotificationOutbox::open(&root.0, SITE, Arc::new(HostSpoolIo))?;
    for observation in [first.clone(), held, latest.clone()] {
        assert_eq!(
            reopened.observe(observation)?,
            NotificationObserveOutcome::Duplicate
        );
    }
    let after = reopened.inspect(1)?;
    assert_eq!(after.head, before.head);
    assert_eq!(after.total_entries, 1);
    assert_eq!(after.review_required_entries, 1);
    let entry = reopened.candidate(&id).ok_or("candidate missing")?;
    assert_eq!(entry.first, first);
    assert_eq!(entry.latest, latest);
    assert!(entry.recovered);
    assert_eq!(after.entries[0].candidate_id, id);
    let json = after.to_json();
    assert!(json.contains("\"automatic_dispatch\":false"));
    assert!(json.contains("\"dispatch_authority\":false"));
    assert!(json.contains("\"exact_current_event_revalidation_required\":true"));
    drop(reopened);
    let offline = inspect_notification_outbox(&root.0, SITE, Arc::new(HostSpoolIo), 1)?;
    assert_eq!(offline, after);
    Ok(())
}

#[test]
fn conflicts_and_unseen_older_revisions_preserve_acknowledged_history() -> Test {
    let mut outbox =
        DurableNotificationOutbox::from_store(scope(), Box::new(MemoryStore::new(16, None)), true)?;
    let first = candidate("event:door", 1, EventState::Corroborated)?;
    let latest = candidate("event:door", 4, EventState::Corroborated)?;
    outbox.observe(first.clone())?;
    outbox.observe(latest.clone())?;
    let before = outbox.inspect(1)?;
    let mut changed_digest = latest.clone();
    changed_digest.event_digest = ContentDigest::sha256(b"different event bytes");
    let mut changed_policy = latest.clone();
    changed_policy.decision_fingerprint = ContentDigest::sha256(b"different policy");
    let mut changed_eligibility = latest.clone();
    changed_eligibility.prepare_alert = false;
    let mut changed_state = latest.clone();
    changed_state.state = EventState::Rejected;
    let mut changed_receipt = latest.clone();
    changed_receipt.history_root = ContentDigest::sha256(b"later unrelated scan anchor");
    let mut regressing_commit = candidate("event:door", 5, EventState::Corroborated)?;
    regressing_commit.commit_sequence = latest.commit_sequence;
    let unseen_old = candidate("event:door", 2, EventState::Corroborated)?;
    for invalid in [
        changed_digest,
        changed_policy,
        changed_eligibility,
        changed_state,
        changed_receipt,
        regressing_commit,
        unseen_old,
    ] {
        assert!(outbox.observe(invalid).is_err());
        assert_eq!(outbox.inspect(1)?, before);
        assert!(!outbox.is_poisoned());
    }
    assert_eq!(
        outbox.observe(first)?,
        NotificationObserveOutcome::Duplicate
    );
    assert_eq!(
        outbox.observe(latest)?,
        NotificationObserveOutcome::Duplicate
    );
    assert_eq!(outbox.inspect(1)?, before);
    Ok(())
}

#[test]
fn policy_holds_and_terminal_updates_withdraw_review_without_replacing_identity() -> Test {
    let mut outbox =
        DurableNotificationOutbox::from_store(scope(), Box::new(MemoryStore::new(16, None)), true)?;
    for state in [
        EventState::Hypothesized,
        EventState::Witnessed,
        EventState::Adjudicated,
        EventState::AlertDelivered,
        EventState::Resolved,
        EventState::Indeterminate,
        EventState::Rejected,
    ] {
        assert!(outbox.observe(candidate("event:door", 1, state)?).is_err());
        assert!(outbox.is_empty());
    }
    let first = candidate("event:door", 1, EventState::Corroborated)?;
    let mut held_first = first.clone();
    held_first.prepare_alert = false;
    assert!(outbox.observe(held_first).is_err());
    outbox.observe(first.clone())?;
    let id = outbox.inspect(1)?.entries[0].candidate_id;

    let mut held = candidate("event:door", 2, EventState::Corroborated)?;
    held.prepare_alert = false;
    outbox.observe(held.clone())?;
    assert_eq!(outbox.review_required_count(), 0);
    assert_eq!(
        outbox.inspect(1)?.entries[0].latest.review_status(),
        "withheld_by_policy"
    );
    outbox.observe(candidate("event:door", 3, EventState::Indeterminate)?)?;
    assert_eq!(outbox.review_required_count(), 0);
    outbox.observe(candidate("event:door", 4, EventState::Corroborated)?)?;
    assert_eq!(outbox.review_required_count(), 1);
    outbox.observe(candidate("event:door", 5, EventState::Rejected)?)?;
    assert_eq!(outbox.review_required_count(), 0);
    assert_eq!(outbox.len(), 1);
    let entry = outbox.candidate(&id).ok_or("candidate missing")?;
    assert_eq!(entry.first, first);
    assert_eq!(entry.latest.review_status(), "terminal_event");
    let DurableNotificationOutbox { scope, store, .. } = outbox;
    let mut recovered = DurableNotificationOutbox::from_store(scope, store, false)?;
    assert_eq!(
        recovered.observe(held)?,
        NotificationObserveOutcome::Duplicate
    );
    assert_eq!(
        recovered
            .candidate(&id)
            .ok_or("candidate missing")?
            .latest
            .state,
        EventState::Rejected
    );
    assert_eq!(recovered.inspect(1)?.review_required_entries, 0);
    Ok(())
}

#[test]
fn append_faults_fence_inspection_and_recover_only_the_durable_prefix() -> Test {
    for fault in [
        Fault::BeforeAppend,
        Fault::LostAcknowledgement,
        Fault::WrongReceipt,
    ] {
        for failure_record in [2, 3] {
            let mut outbox = DurableNotificationOutbox::from_store(
                scope(),
                Box::new(MemoryStore::new(8, Some((failure_record, fault)))),
                true,
            )?;
            let first = candidate("event:door", 1, EventState::Corroborated)?;
            let attempted = if failure_record == 2 {
                first.clone()
            } else {
                outbox.observe(first.clone())?;
                candidate("event:door", 2, EventState::Rejected)?
            };
            assert!(outbox.observe(attempted.clone()).is_err());
            assert!(outbox.is_poisoned());
            assert!(matches!(
                outbox.inspect(1),
                Err(EffectPersistenceError::Poisoned)
            ));
            assert!(matches!(
                outbox.observe(first.clone()),
                Err(EffectPersistenceError::Poisoned)
            ));
            let DurableNotificationOutbox { scope, store, .. } = outbox;
            let mut recovered = DurableNotificationOutbox::from_store(scope, store, false)?;
            assert!(!recovered.is_poisoned());
            if fault == Fault::BeforeAppend {
                assert_eq!(recovered.len(), failure_record - 2);
                if failure_record == 3 {
                    assert_eq!(recovered.inspect(1)?.entries[0].latest, first);
                }
            } else {
                assert_eq!(recovered.len(), 1);
                assert_eq!(recovered.inspect(1)?.entries[0].latest, attempted);
                assert_eq!(
                    recovered.observe(attempted)?,
                    NotificationObserveOutcome::Duplicate
                );
                assert!(recovered.inspect(1)?.entries[0].recovered);
            }
        }
    }
    Ok(())
}

#[test]
fn capacity_refusal_keeps_exact_retries_available_without_poisoning_or_eviction() -> Test {
    let mut outbox =
        DurableNotificationOutbox::from_store(scope(), Box::new(MemoryStore::new(2, None)), true)?;
    let first = candidate("event:door", 1, EventState::Corroborated)?;
    outbox.observe(first.clone())?;
    let before = outbox.inspect(1)?;
    for full in [
        candidate("event:door", 2, EventState::Rejected)?,
        candidate("event:window", 1, EventState::Corroborated)?,
    ] {
        assert!(matches!(
            outbox.observe(full),
            Err(EffectPersistenceError::Capacity)
        ));
        assert_eq!(outbox.inspect(1)?, before);
        assert!(!outbox.is_poisoned());
    }
    assert_eq!(
        outbox.observe(first)?,
        NotificationObserveOutcome::Duplicate
    );
    assert_eq!(outbox.inspect(1)?, before);
    Ok(())
}

#[test]
fn distinct_event_capacity_and_bounded_inspection_preserve_omitted_entries() -> Test {
    let mut outbox = DurableNotificationOutbox::from_store(
        scope(),
        Box::new(MemoryStore::new(MAX_NOTIFICATION_HISTORY_RECORDS, None)),
        true,
    )?;
    let oldest = candidate("event:0", 1, EventState::Corroborated)?;
    for index in 0..MAX_NOTIFICATION_CANDIDATES {
        let mut next = candidate(&format!("event:{index}"), 1, EventState::Corroborated)?;
        next.commit_sequence += index as u64;
        outbox.observe(next)?;
    }
    let before = outbox.inspect(2)?;
    assert_eq!(before.total_entries, MAX_NOTIFICATION_CANDIDATES);
    assert_eq!(before.omitted_entries, MAX_NOTIFICATION_CANDIDATES - 2);
    assert_eq!(before.review_required_entries, MAX_NOTIFICATION_CANDIDATES);
    assert!(before.entries[0].latest.commit_sequence < before.entries[1].latest.commit_sequence);
    assert!(outbox.entry_for_event(&oldest.event_id).is_some());
    assert_eq!(
        outbox.observe(oldest)?,
        NotificationObserveOutcome::Duplicate
    );
    assert!(matches!(
        outbox.observe(candidate("event:overflow", 1, EventState::Corroborated)?),
        Err(EffectPersistenceError::Capacity)
    ));
    assert_eq!(outbox.inspect(2)?, before);
    assert!(outbox.inspect(0).is_err());
    assert!(
        outbox
            .inspect(MAX_NOTIFICATION_INSPECTION_ENTRIES + 1)
            .is_err()
    );
    Ok(())
}

#[test]
fn complete_history_bound_refuses_new_revisions_but_preserves_old_retry_commitments() -> Test {
    let mut outbox = DurableNotificationOutbox::from_store(
        scope(),
        Box::new(MemoryStore::new(MAX_NOTIFICATION_HISTORY_RECORDS + 1, None)),
        true,
    )?;
    let first = candidate("event:door", 1, EventState::Corroborated)?;
    for revision in 1..MAX_NOTIFICATION_HISTORY_RECORDS as u64 {
        outbox.observe(candidate("event:door", revision, EventState::Corroborated)?)?;
    }
    let before = outbox.inspect(1)?;
    assert_eq!(
        before.head.sequence as usize,
        MAX_NOTIFICATION_HISTORY_RECORDS
    );
    assert!(matches!(
        outbox.observe(candidate(
            "event:door",
            MAX_NOTIFICATION_HISTORY_RECORDS as u64,
            EventState::Rejected,
        )?),
        Err(EffectPersistenceError::Capacity)
    ));
    assert!(!outbox.is_poisoned());
    assert_eq!(
        outbox.observe(first)?,
        NotificationObserveOutcome::Duplicate
    );
    assert_eq!(outbox.inspect(1)?, before);
    Ok(())
}

#[test]
fn scope_identity_and_canonical_corruption_fail_closed() -> Test {
    let original = scope();
    let first = candidate("event:door", 1, EventState::Corroborated)?;
    let bytes = codec::encode(&original, &first)?;
    let (decoded, standing) = codec::decode(&original, &bytes)?;
    assert_eq!(decoded, first);
    assert_eq!(standing, None);
    let id = codec::candidate_id(&original, &first.event_id)?;
    for variant in 0..3 {
        let mut changed = original.clone();
        match variant {
            0 => changed.deployment_id = "another-site".to_owned(),
            1 => changed.root_digest = ContentDigest::sha256(b"another root"),
            _ => changed.basis_digest = ContentDigest::sha256(b"another contract basis"),
        }
        assert_ne!(codec::candidate_id(&changed, &first.event_id)?, id);
        assert!(codec::decode(&changed, &bytes).is_err());
        let outbox = DurableNotificationOutbox::from_store(
            original.clone(),
            Box::new(MemoryStore::new(8, None)),
            true,
        )?;
        let DurableNotificationOutbox { store, .. } = outbox;
        assert!(DurableNotificationOutbox::from_store(changed, store, false).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(codec::decode(&original, &trailing).is_err());
    for end in 0..bytes.len() {
        assert!(codec::decode(&original, &bytes[..end]).is_err());
    }
    for digest in [
        ContentDigest::new(DigestAlgorithm::Sha256, [0; 32]),
        ContentDigest::new(DigestAlgorithm::Blake3, [1; 32]),
        ContentDigest::sha256(b"laboratory").with_laboratory(true),
    ] {
        let mut malformed = first.clone();
        malformed.event_digest = digest;
        assert!(codec::encode(&original, &malformed).is_err());
    }
    let mut zero_revision = first;
    zero_revision.event_revision = 0;
    assert!(codec::encode(&original, &zero_revision).is_err());
    Ok(())
}

#[test]
fn retained_duplicate_or_nonqualifying_genesis_is_invalid_history() -> Test {
    for duplicate in [false, true] {
        let scope = scope();
        let mut store = MemoryStore::new(8, None);
        let header = codec::header(&scope)?;
        store.append(None, &header)?;
        let first = candidate(
            "event:door",
            1,
            if duplicate {
                EventState::Corroborated
            } else {
                EventState::Indeterminate
            },
        )?;
        let bytes = codec::encode(&scope, &first)?;
        let head = store.head();
        store.append(head, &bytes)?;
        if duplicate {
            let head = store.head();
            store.append(head, &bytes)?;
        }
        assert!(DurableNotificationOutbox::from_store(scope, Box::new(store), false).is_err());
    }
    Ok(())
}

#[test]
fn partial_files_wrong_site_and_competing_writers_do_not_reinitialize_custody() -> Test {
    let root = TempRoot::new()?;
    assert!(inspect_notification_outbox(&root.0, SITE, Arc::new(HostSpoolIo), 1).is_err());
    assert!(!root.0.join("notification-outbox").exists());
    assert!(!root.0.join("notification-outbox-pins").exists());
    let mut outbox = DurableNotificationOutbox::open(&root.0, SITE, Arc::new(HostSpoolIo))?;
    outbox.observe(candidate("event:door", 1, EventState::Corroborated)?)?;
    let before = outbox.inspect(1)?;
    assert!(DurableNotificationOutbox::open(&root.0, SITE, Arc::new(HostSpoolIo)).is_err());
    drop(outbox);
    assert!(DurableNotificationOutbox::open(&root.0, "wrong-site", Arc::new(HostSpoolIo)).is_err());
    assert_eq!(
        inspect_notification_outbox(&root.0, SITE, Arc::new(HostSpoolIo), 1)?.head,
        before.head,
    );
    fs::rename(
        root.0.join("notification-outbox-pins"),
        root.0.join("saved-notification-pins"),
    )?;
    assert!(DurableNotificationOutbox::open(&root.0, SITE, Arc::new(HostSpoolIo)).is_err());
    assert!(!root.0.join("notification-outbox-pins").exists());
    Ok(())
}

#[test]
fn changed_committed_object_and_ahead_of_pin_history_require_reconciliation() -> Test {
    for corrupt in [false, true] {
        let root = TempRoot::new()?;
        let mut outbox = DurableNotificationOutbox::open(&root.0, SITE, Arc::new(HostSpoolIo))?;
        outbox.observe(candidate("event:door", 1, EventState::Corroborated)?)?;
        let head = outbox.inspect(1)?.head;
        drop(outbox);
        let journal_root = root.0.join("notification-outbox");
        if corrupt {
            let object = fs::read_dir(journal_root.join(SPOOL_OBJECTS_DIR))?
                .next()
                .ok_or("missing journal object")??;
            fs::write(object.path(), b"corrupted committed record")?;
        } else {
            let limits = EffectJournalLimits {
                max_records: MAX_NOTIFICATION_HISTORY_RECORDS,
                max_record_bytes: MAX_NOTIFICATION_RECORD_BYTES,
                max_total_bytes: 64 * 1024 * 1024,
                max_read_bytes: 64 * 1024 * 1024,
            };
            let mut journal =
                FileEffectJournal::open(&journal_root, limits, Arc::new(HostSpoolIo), head)?;
            let scope = Scope {
                deployment_id: SITE.to_owned(),
                root_digest: fss_ipc::deployment_root_digest(&root.0),
                basis_digest: reference_contract_basis().basis_digest(),
            };
            let update = candidate("event:door", 2, EventState::Rejected)?;
            journal.append(Some(head), &codec::encode(&scope, &update)?)?;
        }
        assert!(DurableNotificationOutbox::open(&root.0, SITE, Arc::new(HostSpoolIo)).is_err());
        assert!(inspect_notification_outbox(&root.0, SITE, Arc::new(HostSpoolIo), 1).is_err());
        assert!(
            inspect_notification_history(
                &root.0,
                SITE,
                Arc::new(HostSpoolIo),
                &EventId::parse("event:door")?,
                1,
                None,
                None,
            )
            .is_err()
        );
    }
    Ok(())
}
