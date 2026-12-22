#![forbid(unsafe_code)]

use super::*;
use fss_core::{ContentDigest, ErrorId, EventState};
use fss_ipc::{
    IpcError, NotificationAdmissionRow, NotificationOutboxPage, NotificationReviewObservation,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn site() -> Scope {
    Scope {
        deployment_id: "site:filter".to_owned(),
        root_digest: ContentDigest::sha256(b"root"),
        basis_digest: ContentDigest::sha256(b"basis"),
    }
}

fn source_page(start: u32, total: u32) -> Result<NotificationAdmissionPage, DaemonError> {
    let scope = site();
    let digest = ContentDigest::sha256(b"pinned");
    let stop = total.min(start + MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES as u32);
    let mut entries = Vec::new();
    let mut admissions = Vec::new();
    for index in start..stop {
        let event_id = EventId::parse(&format!("event:{index:04}"))?;
        let candidate_id =
            codec::candidate_id(&scope, &event_id).map_err(|_| invalid_notification_reply())?;
        let latest = NotificationReviewObservation {
            event_id,
            event_revision: 1,
            event_digest: digest,
            decision_fingerprint: digest,
            state: EventState::Corroborated,
            prepare_alert: true,
            commit_sequence: u64::from(index) + 1,
            history_root: digest,
            state_root: digest,
        };
        entries.push(NotificationReviewEntry {
            candidate_id,
            first: latest.clone(),
            latest,
            observed_revisions: 1,
            recovered: true,
        });
        let mut counts = [0; 16];
        counts[0] = 1;
        counts[12] = u8::from(index + 1 == total);
        admissions.push(NotificationAdmissionRow {
            candidate_id,
            event_revision: 1,
            event_digest: digest,
            decision: NotificationAdmission::Evaluated(counts),
        });
    }
    let next_cursor = entries
        .last()
        .filter(|_| stop < total)
        .map(|e| e.latest.event_id.clone());
    let inventory = NotificationOutboxPage {
        deployment_id: scope.deployment_id,
        contract_basis_digest: scope.basis_digest,
        head: EffectJournalPin {
            sequence: u64::from(total) + 1,
            root: digest,
        },
        total_entries: total,
        review_required_entries: total,
        entries,
        next_cursor,
        scanned_through_sequence: 67,
        scan_in_progress: false,
        refusal: None,
    };
    let page = NotificationAdmissionPage {
        inventory,
        admissions,
    };
    page.validate()?;
    Ok(page)
}

#[test]
fn mixed_hold_on_last_possible_page_survives_an_output_limit_of_one() -> TestResult {
    let mut next = None;
    let mut expected = None;
    let mut offset = 0;
    let page = collect(
        &site(),
        LiveAdmissionFilter::Attention,
        1,
        None,
        None,
        |cursor, pin| {
            assert_eq!(cursor, next.as_ref());
            assert_eq!(pin, expected);
            let mut source = source_page(offset, MAX_NOTIFICATION_OUTBOX_TOTAL_ENTRIES)?;
            if offset == 256 {
                source.inventory.scan_in_progress = true;
                source.inventory.scanned_through_sequence = 12;
                source.inventory.refusal = Some(ErrorId::parse("ERR-BUDGET-EXHAUSTED-001")?);
            }
            offset += source.inventory.entries.len() as u32;
            next = source.inventory.next_cursor.clone();
            expected = Some(source.inventory.head);
            Ok(source)
        },
    )?
    .ok_or("unexpected stale cursor")?;
    assert_eq!(
        (offset, page.summary.pages, page.summary.matched),
        (4096, 16, 1)
    );
    let inventory = &page.page.inventory;
    assert!(inventory.scan_in_progress && inventory.refusal.is_some());
    assert_eq!(inventory.scanned_through_sequence, 12);
    assert!(inventory.next_cursor.is_none());
    assert_eq!(inventory.entries[0].latest.event_id.as_str(), "event:4095");
    assert!(page.render(false).contains("queued=1 rate_limited=1"));
    Ok(())
}

#[test]
fn continuation_skips_matching_incidents_only_and_cannot_start_on_a_nonmatch() -> TestResult {
    let mut source = source_page(0, 6)?;
    let head = source.inventory.head;
    for (row, decision) in source.admissions.iter_mut().zip([
        NotificationAdmission::Unknown,
        NotificationAdmission::SnapshotUnavailable,
        NotificationAdmission::MissingEvent,
        NotificationAdmission::Superseded(2),
    ]) {
        row.decision = decision;
    }
    let query = |after: Option<&EventId>| {
        collect(
            &site(),
            LiveAdmissionFilter::Unknown,
            2,
            after,
            Some(head),
            |_, _| Ok(source.clone()),
        )
    };
    let first = query(None)?.ok_or("missing first page")?;
    let cursor = first
        .page
        .inventory
        .next_cursor
        .as_ref()
        .ok_or("missing cursor")?;
    assert_eq!(cursor.as_str(), "event:0001");
    assert_eq!(
        (
            first.summary.unknown,
            first.summary.attention,
            first.summary.matched
        ),
        (4, 1, 4)
    );
    let second = query(Some(cursor))?.ok_or("missing continuation")?;
    assert_eq!(second.summary.skipped, 2);
    assert_eq!(
        second.page.inventory.entries[0].latest.event_id.as_str(),
        "event:0002"
    );
    assert!(second.page.inventory.next_cursor.is_none());
    for id in ["event:0004", "event:0005", "event:9999"] {
        let id = EventId::parse(id)?;
        assert!(query(Some(&id))?.is_none());
    }
    Ok(())
}

#[test]
fn incomplete_or_inconsistent_tail_withholds_a_full_output_page() -> TestResult {
    let mut first = source_page(0, 257)?;
    first.admissions[0].decision = NotificationAdmission::Unknown;
    let tail = source_page(256, 257)?;
    let read = |first: &NotificationAdmissionPage,
                tail: Result<NotificationAdmissionPage, DaemonError>| {
        let mut pages = [Ok(first.clone()), tail].into_iter();
        collect(
            &site(),
            LiveAdmissionFilter::Unknown,
            1,
            None,
            None,
            |_, _| pages.next().ok_or_else(invalid_notification_reply)?,
        )
    };
    let cancelled = DaemonError::Ipc(IpcError::Cancelled { request_id: 2 });
    assert!(matches!(
        read(&first, Err(cancelled)),
        Err(DaemonError::Ipc(IpcError::Cancelled { .. }))
    ));
    let mut wrong_head = tail.clone();
    wrong_head.inventory.head.root = ContentDigest::sha256(b"other");
    let mut duplicate = tail.clone();
    duplicate.inventory.entries[0] = first.inventory.entries[255].clone();
    duplicate.admissions[0] = first.admissions[255].clone();
    let mut wrong_id = tail.clone();
    wrong_id.inventory.entries[0].candidate_id = first.inventory.entries[0].candidate_id;
    wrong_id.admissions[0].candidate_id = first.inventory.entries[0].candidate_id;
    let mut wrong_total = tail.clone();
    wrong_total.inventory.review_required_entries -= 1;
    for invalid in [wrong_head, duplicate, wrong_id, wrong_total] {
        invalid.validate()?;
        assert!(read(&first, Ok(invalid)).is_err());
    }
    let mut incomplete = first.clone();
    incomplete.inventory.next_cursor = None;
    incomplete.validate()?;
    assert!(read(&incomplete, Ok(tail.clone())).is_err());
    let mut earlier = first.clone();
    earlier.inventory.refusal = Some(ErrorId::parse("ERR-BUDGET-EXHAUSTED-001")?);
    let mut later = tail.clone();
    later.inventory.refusal = Some(ErrorId::parse("ERR-PRECONDITION-STALE-001")?);
    assert!(read(&earlier, Ok(later))?.is_none());
    // Individually valid pages cannot account for an extra record in the joined head.
    first.inventory.head.sequence += 1;
    let mut longer = tail;
    longer.inventory.head = first.inventory.head;
    first.validate()?;
    longer.validate()?;
    assert!(read(&first, Ok(longer)).is_err());
    Ok(())
}
