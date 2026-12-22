#![forbid(unsafe_code)]
//! Bounded canonical wire contract for inert, generation-pinned notification review pages.

use fss_core::{
    CanonicalDecode, CanonicalEncode, CanonicalEncoder, ContentDigest, DigestAlgorithm, ErrorId,
    EventId, EventState,
};
use fss_ipc::{
    IpcRequest, IpcResponse, MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES, MAX_RESPONSE_PAYLOAD_BYTES,
    NotificationAdmission, NotificationAdmissionPage, NotificationAdmissionRow,
    NotificationOutboxPage, NotificationReviewEntry, NotificationReviewObservation,
};
use fss_runtime::effect_journal::EffectJournalPin;

type TestResult = Result<(), Box<dyn std::error::Error>>;

// Deliberately bypass outgoing validation to exercise the receiver independently.
fn raw(value: &impl CanonicalEncode) -> Vec<u8> {
    let mut encoder = CanonicalEncoder::new();
    value.encode_canonical(&mut encoder);
    encoder.finish()
}

fn observation(
    id: &str,
    revision: u64,
) -> Result<NotificationReviewObservation, fss_core::ContractError> {
    let digest = ContentDigest::sha256(format!("{id}:{revision}").as_bytes());
    Ok(NotificationReviewObservation {
        event_id: EventId::parse(id)?,
        event_revision: revision,
        event_digest: digest,
        decision_fingerprint: ContentDigest::sha256(format!("policy:{id}:{revision}").as_bytes()),
        state: EventState::Corroborated,
        prepare_alert: true,
        commit_sequence: 100 + revision,
        history_root: ContentDigest::sha256(format!("history:{id}:{revision}").as_bytes()),
        state_root: ContentDigest::sha256(format!("state:{id}:{revision}").as_bytes()),
    })
}

fn entry(id: &str) -> Result<NotificationReviewEntry, fss_core::ContractError> {
    let first = observation(id, 1)?;
    Ok(NotificationReviewEntry {
        candidate_id: ContentDigest::sha256(format!("candidate:{id}").as_bytes()),
        latest: first.clone(),
        first,
        observed_revisions: 1,
        recovered: true,
    })
}

fn page() -> Result<NotificationOutboxPage, fss_core::ContractError> {
    let mut later = entry("event:b")?;
    later.latest = observation("event:b", 2)?;
    later.latest.prepare_alert = false;
    later.observed_revisions = 2;
    Ok(NotificationOutboxPage {
        deployment_id: "site:notification-review".to_owned(),
        contract_basis_digest: ContentDigest::sha256(b"basis"),
        head: EffectJournalPin {
            sequence: 5,
            root: ContentDigest::sha256(b"outbox-head"),
        },
        total_entries: 3,
        review_required_entries: 2,
        entries: vec![entry("event:a")?, later],
        next_cursor: Some(EventId::parse("event:b")?),
        scanned_through_sequence: 80,
        scan_in_progress: true,
        refusal: Some(ErrorId::parse("ERR-BUDGET-EXHAUSTED-001")?),
    })
}

#[test]
fn notification_requests_bind_the_exact_inventory_generation() -> TestResult {
    let page = page()?;
    for max_entries in [1, MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES as u32] {
        for (after_event_id, expected_head) in [
            (None, None),
            (None, Some(page.head)),
            (page.next_cursor.clone(), Some(page.head)),
        ] {
            let request = IpcRequest::QueryNotificationOutbox {
                request_id: 73,
                max_entries,
                after_event_id,
                expected_head,
            };
            assert_eq!(request.op_name(), "query_notification_outbox");
            assert_eq!(request.request_id(), 73);
            let bytes = request.try_canonical_bytes()?;
            assert_eq!(IpcRequest::from_canonical_bytes(&bytes)?, request);
            assert_eq!(bytes[0], 10, "new operation must use its additive wire tag");
        }
    }
    Ok(())
}

#[test]
fn malformed_page_requests_refuse_unbounded_or_unpinned_cursors() -> TestResult {
    let page = page()?;
    let mut cases = Vec::new();
    for maximum in [0, 257, u32::MAX] {
        cases.push((maximum, None, None));
    }
    cases.push((1, page.next_cursor.clone(), None));
    cases.push((
        1,
        None,
        Some(EffectJournalPin {
            sequence: 0,
            ..page.head
        }),
    ));
    cases.push((
        1,
        None,
        Some(EffectJournalPin {
            sequence: 16_385,
            ..page.head
        }),
    ));
    cases.push((
        1,
        None,
        Some(EffectJournalPin {
            sequence: 1,
            root: ContentDigest::new(DigestAlgorithm::Sha256, [0; 32]),
        }),
    ));
    for (max_entries, after_event_id, expected_head) in cases {
        let extended = IpcRequest::QueryNotificationAdmissions {
            request_id: 1,
            max_entries,
            after_event_id: after_event_id.clone(),
            expected_head,
        };
        assert!(extended.try_canonical_bytes().is_err());
        assert!(IpcRequest::from_canonical_bytes(&raw(&extended)).is_err());
        let request = IpcRequest::QueryNotificationOutbox {
            request_id: 1,
            max_entries,
            after_event_id,
            expected_head,
        };
        assert!(IpcRequest::from_canonical_bytes(&raw(&request)).is_err());
        assert!(request.try_canonical_bytes().is_err());
    }
    Ok(())
}

#[test]
fn notification_page_round_trip_preserves_withheld_progression_and_recovery_refusal() -> TestResult
{
    let page = page()?;
    page.validate()?;
    assert!(page.entries[0].latest.is_review_required());
    assert!(!page.entries[1].latest.is_review_required());
    let response = IpcResponse::NotificationOutbox {
        request_id: 74,
        page,
    };
    let bytes = response.try_canonical_bytes()?;
    assert_eq!(
        bytes[0], 13,
        "new response must preserve existing variant tags"
    );
    assert_eq!(IpcResponse::from_canonical_bytes(&bytes)?, response);
    assert_eq!(response.request_id(), 74);
    assert!(IpcResponse::from_canonical_bytes(&bytes[..bytes.len() - 1]).is_err());
    let mut trailing = bytes;
    trailing.push(0);
    assert!(IpcResponse::from_canonical_bytes(&trailing).is_err());
    Ok(())
}

#[test]
fn notification_page_refuses_mixed_identities_order_counts_and_revision_regression() -> TestResult {
    let original = page()?;
    let mut cases = Vec::new();
    let mut bad = original.clone();
    bad.entries.reverse();
    cases.push(bad);
    let mut bad = original.clone();
    bad.entries[1].candidate_id = bad.entries[0].candidate_id;
    cases.push(bad);
    let mut bad = original.clone();
    bad.entries[1].latest.event_id = EventId::parse("event:c")?;
    cases.push(bad);
    let mut bad = original.clone();
    bad.entries[0].first.prepare_alert = false;
    cases.push(bad);
    let mut bad = original.clone();
    bad.entries[1].latest.commit_sequence = bad.entries[1].first.commit_sequence;
    cases.push(bad);
    let mut bad = original.clone();
    bad.entries[0].observed_revisions = 2;
    cases.push(bad);
    let mut bad = original.clone();
    bad.total_entries = 4_097;
    cases.push(bad);
    let mut bad = original.clone();
    bad.total_entries = 1;
    cases.push(bad);
    let mut bad = original.clone();
    bad.review_required_entries = 0;
    cases.push(bad);
    let mut bad = original.clone();
    bad.next_cursor = Some(EventId::parse("event:c")?);
    cases.push(bad);
    let mut bad = original.clone();
    bad.head.sequence = 3;
    cases.push(bad);
    let mut bad = original.clone();
    bad.entries[0].latest.event_digest =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [1; 32]);
    cases.push(bad);
    for bad in cases {
        assert!(bad.validate().is_err());
        assert!(NotificationOutboxPage::from_canonical_bytes(&raw(&bad)).is_err());
        assert!(bad.try_canonical_bytes().is_err());
    }
    Ok(())
}

#[test]
fn declared_entry_count_is_bounded_before_allocating_or_reading_entries() -> TestResult {
    for declared_count in [257, u32::MAX] {
        let mut e = CanonicalEncoder::new();
        e.text("site:notification-review");
        e.digest(ContentDigest::sha256(b"basis"));
        e.u64(16_384);
        e.digest(ContentDigest::sha256(b"outbox-head"));
        e.u32(4_096);
        e.u32(4_096);
        e.u32(declared_count);
        // There are no entries or trailing fields: the count must fail before consuming them.
        assert!(NotificationOutboxPage::from_canonical_bytes(&e.finish_checked()?).is_err());
    }
    Ok(())
}

#[test]
fn maximum_review_page_fits_the_existing_ipc_response_budget() -> TestResult {
    let entries = (0..MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES)
        .map(|i| entry(&format!("event:{i:04}:{}", "x".repeat(117))))
        .collect::<Result<Vec<_>, _>>()?;
    let page = NotificationOutboxPage {
        deployment_id: "s".repeat(256),
        contract_basis_digest: ContentDigest::sha256(b"basis"),
        head: EffectJournalPin {
            sequence: 257,
            root: ContentDigest::sha256(b"head"),
        },
        total_entries: 256,
        review_required_entries: 256,
        entries,
        next_cursor: None,
        scanned_through_sequence: 100,
        scan_in_progress: false,
        refusal: None,
    };
    page.validate()?;
    let extended = IpcResponse::NotificationAdmissions {
        request_id: 75,
        page: with_admissions(page.clone()),
    };
    let full = extended.try_canonical_bytes()?;
    assert!(full.len() <= MAX_RESPONSE_PAYLOAD_BYTES);
    assert_eq!(IpcResponse::from_canonical_bytes(&full)?, extended);
    let response = IpcResponse::NotificationOutbox {
        request_id: 75,
        page,
    };
    let bytes = response.try_canonical_bytes()?;
    assert_eq!(full.len() - bytes.len(), 4 + 91 * 256);
    assert!(bytes.len() <= MAX_RESPONSE_PAYLOAD_BYTES);
    assert_eq!(IpcResponse::from_canonical_bytes(&bytes)?, response);
    Ok(())
}

fn with_admissions(inventory: NotificationOutboxPage) -> NotificationAdmissionPage {
    let admissions = inventory
        .entries
        .iter()
        .map(|entry| NotificationAdmissionRow {
            candidate_id: entry.candidate_id,
            event_digest: entry.latest.event_digest,
            event_revision: entry.latest.event_revision,
            decision: NotificationAdmission::Evaluated([
                32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ]),
        })
        .collect();
    NotificationAdmissionPage {
        inventory,
        admissions,
    }
}

#[test]
fn standing_counts_require_exact_order_generation_and_bounded_observations() -> TestResult {
    let original = with_admissions(page()?);
    let request = IpcRequest::QueryNotificationAdmissions {
        request_id: 101,
        max_entries: 2,
        after_event_id: original.inventory.next_cursor.clone(),
        expected_head: Some(original.inventory.head),
    };
    let bytes = request.try_canonical_bytes()?;
    assert_eq!(bytes[0], 13);
    assert_eq!(request.op_name(), "query_notification_admissions");
    assert_eq!(IpcRequest::from_canonical_bytes(&bytes)?, request);
    let reply = |page| IpcResponse::NotificationAdmissions {
        request_id: 101,
        page,
    };
    let wire = reply(original.clone()).try_canonical_bytes()?;
    assert_eq!(wire[0], 16);
    assert_eq!(
        IpcResponse::from_canonical_bytes(&wire)?,
        reply(original.clone())
    );
    let mut wrong = wire.clone();
    *wrong.last_mut().ok_or("empty wire")? = 3;
    assert!(IpcResponse::from_canonical_bytes(&wrong).is_err());
    assert!(IpcResponse::from_canonical_bytes(&wire[..wire.len() - 1]).is_err());
    for change in 0..7 {
        let mut bad = original.clone();
        match change {
            0 => bad.admissions.swap(0, 1),
            1 => {
                bad.admissions.pop();
            }
            2 => bad.admissions[1].event_revision -= 1,
            3 => bad.admissions[1].event_digest = bad.inventory.entries[1].first.event_digest,
            4 => bad.admissions[0].decision = NotificationAdmission::Evaluated([0; 16]),
            5 => bad.admissions[0].decision = NotificationAdmission::Evaluated([255; 16]),
            _ => bad.admissions[1].decision = NotificationAdmission::Superseded(2),
        }
        assert!(bad.validate().is_err());
        assert!(reply(bad).try_canonical_bytes().is_err());
    }
    for decision in [
        NotificationAdmission::Unknown,
        NotificationAdmission::SnapshotUnavailable,
        NotificationAdmission::MissingEvent,
        NotificationAdmission::Superseded(3),
    ] {
        let mut mixed = original.clone();
        mixed.admissions[1].decision = decision;
        let expected = reply(mixed);
        let mut bytes = expected.try_canonical_bytes()?;
        assert_eq!(IpcResponse::from_canonical_bytes(&bytes)?, expected);
        if decision == NotificationAdmission::Unknown {
            *bytes.last_mut().ok_or("empty wire")? = 255;
            assert!(IpcResponse::from_canonical_bytes(&bytes).is_err());
        }
    }
    Ok(())
}

#[test]
fn empty_bootstrap_inventory_is_valid_and_cannot_advertise_a_continuation() -> TestResult {
    let mut page = NotificationOutboxPage {
        deployment_id: "site:notification-review".to_owned(),
        contract_basis_digest: ContentDigest::sha256(b"basis"),
        head: EffectJournalPin {
            sequence: 1,
            root: ContentDigest::sha256(b"bootstrap"),
        },
        total_entries: 0,
        review_required_entries: 0,
        entries: Vec::new(),
        next_cursor: None,
        scanned_through_sequence: 0,
        scan_in_progress: false,
        refusal: None,
    };
    page.validate()?;
    assert_eq!(
        NotificationOutboxPage::from_canonical_bytes(&page.try_canonical_bytes()?)?,
        page
    );
    page.next_cursor = Some(EventId::parse("event:a")?);
    assert!(page.validate().is_err());
    Ok(())
}

#[test]
fn page_totals_account_for_unseen_incidents_and_complete_history() -> TestResult {
    let mut entire = page()?;
    entire.total_entries = 2;
    entire.review_required_entries = 1;
    entire.head.sequence = 4;
    entire.next_cursor = None;
    entire.validate()?;
    let mut inflated_review = entire.clone();
    inflated_review.review_required_entries = 2;
    assert!(inflated_review.validate().is_err());
    let mut invented_history = entire.clone();
    invented_history.head.sequence = 5;
    assert!(invented_history.validate().is_err());

    let mut omitted_without_history = entire;
    omitted_without_history.total_entries = 100;
    omitted_without_history.review_required_entries = 1;
    omitted_without_history.head.sequence = 101;
    omitted_without_history.entries.truncate(1);
    omitted_without_history.entries[0].latest = observation("event:a", 100)?;
    omitted_without_history.entries[0].observed_revisions = 100;
    omitted_without_history.next_cursor = Some(EventId::parse("event:a")?);
    // The returned incident accounts for 100 records, but 99 omitted incidents each
    // require another retained first observation beyond the bootstrap record.
    assert!(omitted_without_history.validate().is_err());
    for invalid in [inflated_review, invented_history, omitted_without_history] {
        assert!(NotificationOutboxPage::from_canonical_bytes(&raw(&invalid)).is_err());
        assert!(invalid.try_canonical_bytes().is_err());
    }
    Ok(())
}

#[test]
fn checked_notification_encoders_never_strip_laboratory_provenance() -> TestResult {
    let mut inventory = page()?;
    let pin = EffectJournalPin {
        root: inventory.head.root.with_laboratory(true),
        ..inventory.head
    };
    let requests = [
        IpcRequest::QueryNotificationOutbox {
            request_id: 77,
            max_entries: 1,
            after_event_id: None,
            expected_head: Some(pin),
        },
        IpcRequest::QueryNotificationAdmissions {
            request_id: 78,
            max_entries: 1,
            after_event_id: None,
            expected_head: Some(pin),
        },
    ];
    for request in requests {
        // Nothing in the unchecked bytes distinguishes this from a production pin.
        assert!(IpcRequest::from_canonical_bytes(&raw(&request)).is_ok());
        assert!(request.try_canonical_bytes().is_err());
    }
    let entry = &mut inventory.entries[0];
    entry.latest.history_root = entry.latest.history_root.with_laboratory(true);
    entry.first = entry.latest.clone();
    assert!(entry.latest.try_canonical_bytes().is_err());
    assert!(entry.try_canonical_bytes().is_err());
    assert!(inventory.try_canonical_bytes().is_err());
    let page = with_admissions(inventory.clone());
    assert!(page.try_canonical_bytes().is_err());
    assert!(
        IpcResponse::NotificationAdmissions {
            request_id: 1,
            page
        }
        .try_canonical_bytes()
        .is_err()
    );
    assert!(
        IpcResponse::NotificationOutbox {
            request_id: 1,
            page: inventory
        }
        .try_canonical_bytes()
        .is_err()
    );
    Ok(())
}

#[test]
fn impossible_revision_and_commit_ranges_cannot_inflate_the_count() -> TestResult {
    let mut inventory = page()?;
    inventory.head.sequence += 1;
    let entry = &mut inventory.entries[1];
    entry.latest.event_revision = u64::MAX;
    entry.observed_revisions = 3;
    // Two adjacent commit numbers cannot contain three retained observations.
    assert!(inventory.validate().is_err());
    assert!(NotificationOutboxPage::from_canonical_bytes(&raw(&inventory)).is_err());
    inventory.entries[1].latest.commit_sequence = u64::MAX;
    inventory.validate()?;
    Ok(())
}

#[test]
fn impossible_standing_results_are_rejected_in_both_directions() -> TestResult {
    for other in [0, 1, 9, 10, 11, 12, 13, 14] {
        let mut page = with_admissions(page()?);
        let mut counts = [0; 16];
        counts[15] = 1;
        counts[other] = 1;
        page.admissions[1].decision = NotificationAdmission::Evaluated(counts);
        let bytes = raw(&page);
        let possible = matches!(other, 1 | 9);
        assert_eq!(page.try_canonical_bytes().is_ok(), possible, "{other}");
        assert_eq!(
            NotificationAdmissionPage::from_canonical_bytes(&bytes).is_ok(),
            possible,
            "{other}"
        );
    }
    for tag in [1, 2, 3, 4, 6] {
        let mut page = with_admissions(page()?);
        page.inventory.entries[1].latest.state = EventState::Resolved;
        let mut counts = [0; 16];
        counts[tag] = 32;
        page.admissions[1].decision = NotificationAdmission::Evaluated(counts);
        let bytes = page.try_canonical_bytes()?;
        assert_eq!(
            NotificationAdmissionPage::from_canonical_bytes(&bytes)?,
            page
        );
    }
    for (state, tag) in [
        (EventState::Resolved, 0),
        (EventState::Rejected, 14),
        (EventState::AlertDelivered, 11),
        (EventState::Indeterminate, 12),
        (EventState::Corroborated, 6),
        (EventState::Corroborated, 4),
    ] {
        let mut page = with_admissions(page()?);
        page.inventory.entries[1].latest.state = state;
        let mut counts = [0; 16];
        counts[1] = 1;
        counts[tag] = 1;
        page.admissions[1].decision = NotificationAdmission::Evaluated(counts);
        let response = IpcResponse::NotificationAdmissions {
            request_id: 9,
            page,
        };
        assert!(
            IpcResponse::from_canonical_bytes(&raw(&response)).is_err(),
            "{state:?} {tag}"
        );
        assert!(response.try_canonical_bytes().is_err());
    }
    Ok(())
}
