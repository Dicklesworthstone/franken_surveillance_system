#![forbid(unsafe_code)]
//! Real native publication, outbox recovery and effect custody without network dispatch.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::sync::Arc;
use std::time::Duration;

use fss_core::{EffectState, EventHypothesis, EventState, SensorId, TimestampNs};
use fss_object::HostSpoolIo;
use fss_pack::PACK_RECORD_HEADER_LEN;
use fss_projection_store::{CoverageStatus, SensorLivenessStatus};
use fss_reference::{ReferencePolicyAction, policy_decision_path};
use fss_vault::SecretId;

use super::*;
use crate::DaemonRegionTree;
use crate::notification_delivery::{NATIVE_NOTIFICATION_JOURNAL, location};
use crate::notification_outbox::DurableNotificationOutbox;
use crate::storage::notification_authority::tests::NativeAlertFixture;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn route(timeout_ms: u64) -> TestResult<NativeWebhookRoute> {
    Ok(NativeWebhookRoute::new(
        "native-batch-owner",
        "https://relay.example.invalid/owner-alerts",
        SecretId::parse("secret:native-batch:owner")?,
        ContentDigest::sha256(b"native batch explicit test pin"),
        Duration::from_millis(timeout_ms),
    )?)
}

fn outbox(fixture: &NativeAlertFixture) -> TestResult<DurableNotificationOutbox> {
    let mut outbox = DurableNotificationOutbox::open(
        fixture.root(),
        fixture.storage.site_id(),
        Arc::new(HostSpoolIo),
    )?;
    refresh_outbox(fixture, &mut outbox)?;
    Ok(outbox)
}

fn refresh_outbox(
    fixture: &NativeAlertFixture,
    outbox: &mut DurableNotificationOutbox,
) -> TestResult {
    let page = fixture.storage.verified_notification_candidates(
        None,
        0,
        None,
        32,
        &fixture.cx,
        &fixture.tree,
    )?;
    assert!(page.refusals.is_empty());
    assert!(page.next_cursor.is_none());
    for entry in page.entries {
        outbox.observe(entry.candidate)?;
    }
    Ok(())
}

fn add_event(fixture: &mut NativeAlertFixture, id: &str) -> TestResult<EventHypothesis> {
    let mut event = fixture.event.clone();
    event.event_id = EventId::parse(id)?;
    event.revision = 1;
    event.supersedes = None;
    event.state = EventState::Corroborated;
    event.decision_path = policy_decision_path(
        &event.event_id,
        &event.evidence,
        event.state,
        ReferencePolicyAction::PrepareAlert,
    );
    publish(fixture, &event)?;
    Ok(event)
}

fn publish(fixture: &mut NativeAlertFixture, event: &EventHypothesis) -> TestResult {
    fixture.storage.commit_event_hypothesis(
        event,
        sensors()?,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    Ok(())
}

fn sensors() -> Result<Vec<SensorId>, fss_core::ContractError> {
    Ok(vec![
        SensorId::parse("sensor:alert-a")?,
        SensorId::parse("sensor:alert-b")?,
    ])
}

fn bump_head(storage: &mut StorageEngine, regions: &DaemonRegionTree) -> TestResult {
    storage.commit_coverage_and_liveness(
        &SensorId::parse("sensor:alert-a")?,
        "yard",
        CoverageStatus::Covered,
        SensorLivenessStatus::Online,
        0,
        TimestampNs(30),
        TimestampNs(31),
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    Ok(())
}

fn batch(
    fixture: &NativeAlertFixture,
    delivery: &NativeNotificationDelivery<'_>,
    outbox: &DurableNotificationOutbox,
) -> TestResult<NativeNotificationBatchPlan> {
    Ok(NativeNotificationBatchPlan::new(
        &fixture.storage,
        delivery,
        outbox.select(16, None, None)?,
        route(1_000)?,
        &fixture.cx,
        &fixture.tree,
    )?)
}

fn retain_preparation(
    delivery: &mut NativeNotificationDelivery<'_>,
    plan: &NativeNotificationPlan,
) -> TestResult {
    location::bind(delivery)?;
    delivery.journal.prepare_with_authority(
        plan.intent.clone(),
        plan.obligation_id.clone(),
        TERMINAL_PREDICATE,
        EffectAuthority::new(
            plan.authority().principal_id(),
            RuntimeGrant::AlertCommit.as_str(),
            None,
        )?,
        TimestampNs(100),
    )?;
    Ok(())
}

#[test]
fn exact_page_survives_partial_attempt_and_cold_outbox_recovery() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    add_event(&mut fixture, "event:z-second")?;
    let outbox = outbox(&fixture)?;
    let mut delivery =
        NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let before_bytes = fs::read(fixture.root().join(NATIVE_NOTIFICATION_JOURNAL))?;
    let approved = batch(&fixture, &delivery, &outbox)?;
    assert_eq!(approved.entries().len(), 2);
    assert_eq!(approved.eligible_count(), 2);
    assert_eq!(approved.maximum_transport_budget_ms(), 2_000);
    assert_eq!(
        before_bytes,
        fs::read(fixture.root().join(NATIVE_NOTIFICATION_JOURNAL))?
    );
    assert!(
        approved
            .entries()
            .iter()
            .all(|entry| !entry.candidate().recovered)
    );
    fss_core::json_input::parse(&approved.to_json())?;
    let first = approved.entries()[0].plan().ok_or("first plan missing")?;
    delivery.validate_batch_prepared(first)?;
    retain_preparation(&mut delivery, first)?;
    delivery.journal.transition(
        first.operation_id(),
        EffectState::Committed,
        TimestampNs(101),
        None,
        None,
    )?;
    delivery.journal.transition(
        first.operation_id(),
        EffectState::Indeterminate,
        TimestampNs(102),
        None,
        Some("ERR-BATCH-TEST-LOST-ACK".to_owned()),
    )?;
    approved.validate_current(
        &fixture.storage,
        &delivery,
        approved.approval_digest(),
        &fixture.cx,
        &fixture.tree,
    )?;
    assert_eq!(
        approved.approval_digest(),
        batch(&fixture, &delivery, &outbox)?.approval_digest()
    );
    drop(delivery);
    drop(outbox);
    let recovered = DurableNotificationOutbox::open_existing(
        fixture.root(),
        fixture.storage.site_id(),
        Arc::new(HostSpoolIo),
    )?;
    let delivery = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let resumed = batch(&fixture, &delivery, &recovered)?;
    assert!(
        resumed
            .entries()
            .iter()
            .all(|entry| entry.candidate().recovered)
    );
    assert_eq!(resumed.approval_digest(), approved.approval_digest());
    assert_eq!(resumed.to_json(), approved.to_json());
    let first = resumed.entries()[0].plan().ok_or("first plan missing")?;
    let status = delivery
        .status_with_storage(&fixture.storage, first.operation_id())?
        .ok_or("attempted status missing")?;
    assert_eq!(status.operation.state, EffectState::Indeterminate);
    assert!(matches!(
        delivery.validate_batch_prepared(first),
        Err(NativeNotificationError::RedispatchRefused(
            EffectState::Indeterminate
        ))
    ));
    delivery.validate_batch_prepared(resumed.entries()[1].plan().ok_or("second plan missing")?)?;
    Ok(())
}

#[test]
fn retained_revision_is_never_replaced_with_newer_eligible_native_event() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let outbox = outbox(&fixture)?;
    let mut successor = fixture.event.clone();
    successor.supersedes = Some(successor.revision_digest());
    successor.revision += 1;
    publish(&mut fixture, &successor)?;
    fixture.event = successor;
    assert_eq!(fixture.proof()?.event_revision(), 2);
    let delivery = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let reviewed = batch(&fixture, &delivery, &outbox)?;
    assert_eq!(reviewed.eligible_count(), 0);
    assert_eq!(reviewed.entries()[0].candidate().latest.event_revision, 1);
    assert_eq!(
        reviewed.entries()[0].refusal(),
        Some(&NativeNotificationBatchRefusal::RetainedCandidateChanged),
    );
    assert!(reviewed.entries()[0].plan().is_none());
    Ok(())
}

#[test]
fn withheld_members_consume_page_budget_and_retain_exact_continuation() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    add_event(&mut fixture, "event:z-second")?;
    let mut outbox = outbox(&fixture)?;
    let mut rejected = fixture.event.clone();
    rejected.supersedes = Some(rejected.revision_digest());
    rejected.revision += 1;
    rejected.state = EventState::Rejected;
    rejected.decision_path = policy_decision_path(
        &rejected.event_id,
        &rejected.evidence,
        rejected.state,
        ReferencePolicyAction::Hold,
    );
    publish(&mut fixture, &rejected)?;
    fixture.event = rejected;
    refresh_outbox(&fixture, &mut outbox)?;
    let delivery = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let first = NativeNotificationBatchPlan::new(
        &fixture.storage,
        &delivery,
        outbox.select(1, None, None)?,
        route(1_000)?,
        &fixture.cx,
        &fixture.tree,
    )?;
    assert_eq!(first.entries().len(), 1);
    assert_eq!(first.eligible_count(), 0);
    assert_eq!(
        first.entries()[0].refusal(),
        Some(&NativeNotificationBatchRefusal::RetainedPolicyWithheld),
    );
    assert_eq!(
        first.selection().next_cursor(),
        Some(&fixture.event.event_id)
    );
    let second = NativeNotificationBatchPlan::new(
        &fixture.storage,
        &delivery,
        outbox.select(
            1,
            first.selection().next_cursor(),
            Some(first.selection().head()),
        )?,
        route(1_000)?,
        &fixture.cx,
        &fixture.tree,
    )?;
    assert_eq!(second.eligible_count(), 1);
    assert_eq!(
        second.entries()[0].candidate().latest.event_id.as_str(),
        "event:z-second"
    );
    assert!(second.selection().next_cursor().is_none());
    assert_ne!(first.approval_digest(), second.approval_digest());
    assert!(
        NativeNotificationBatchPlan::new(
            &fixture.storage,
            &delivery,
            outbox.select(17, None, None)?,
            route(1_000)?,
            &fixture.cx,
            &fixture.tree,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn empty_page_approval_still_binds_canonical_anchor_and_exact_owner() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let outbox = DurableNotificationOutbox::open(
        fixture.root(),
        fixture.storage.site_id(),
        Arc::new(HostSpoolIo),
    )?;
    let delivery = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let empty = batch(&fixture, &delivery, &outbox)?;
    assert!(empty.entries().is_empty());
    assert_eq!(empty.eligible_count(), 0);
    assert!(empty.head().commit_sequence > 0);
    assert!(matches!(
        empty.validate_current(
            &fixture.storage,
            &delivery,
            ContentDigest::sha256(b"wrong batch approval"),
            &fixture.cx,
            &fixture.tree,
        ),
        Err(NativeNotificationError::ApprovalMismatch)
    ));
    bump_head(&mut fixture.storage, &fixture.regions)?;
    assert!(
        empty
            .validate_current(
                &fixture.storage,
                &delivery,
                empty.approval_digest(),
                &fixture.cx,
                &fixture.tree,
            )
            .is_err()
    );
    let refreshed = batch(&fixture, &delivery, &outbox)?;
    assert_ne!(refreshed.approval_digest(), empty.approval_digest());
    let another = NativeAlertFixture::new()?;
    let other_outbox = self::outbox(&another)?;
    assert!(
        NativeNotificationBatchPlan::new(
            &fixture.storage,
            &delivery,
            other_outbox.select(16, None, None)?,
            route(1_000)?,
            &fixture.cx,
            &fixture.tree,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn changed_route_bounds_require_approval_but_cannot_create_another_operation() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let outbox = outbox(&fixture)?;
    let delivery = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let before = batch(&fixture, &delivery, &outbox)?;
    let after = NativeNotificationBatchPlan::new(
        &fixture.storage,
        &delivery,
        outbox.select(16, None, None)?,
        route(2_000)?,
        &fixture.cx,
        &fixture.tree,
    )?;
    assert_ne!(before.approval_digest(), after.approval_digest());
    assert_eq!(
        before.entries()[0]
            .plan()
            .ok_or("before plan missing")?
            .operation_id(),
        after.entries()[0]
            .plan()
            .ok_or("after plan missing")?
            .operation_id(),
    );
    assert!(matches!(
        after.validate_current(
            &fixture.storage,
            &delivery,
            before.approval_digest(),
            &fixture.cx,
            &fixture.tree,
        ),
        Err(NativeNotificationError::ApprovalMismatch)
    ));
    Ok(())
}

#[test]
fn stale_preparation_is_refused_before_any_new_journal_record() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let outbox = outbox(&fixture)?;
    let mut delivery =
        NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let original = batch(&fixture, &delivery, &outbox)?;
    let original_plan = original.entries()[0]
        .plan()
        .ok_or("original plan missing")?;
    retain_preparation(&mut delivery, original_plan)?;
    delivery.validate_batch_prepared(original_plan)?;
    bump_head(&mut fixture.storage, &fixture.regions)?;
    let refreshed = batch(&fixture, &delivery, &outbox)?;
    let current_plan = refreshed.entries()[0]
        .plan()
        .ok_or("current plan missing")?;
    assert_eq!(original_plan.operation_id(), current_plan.operation_id());
    assert_ne!(
        original_plan.approval_digest(),
        current_plan.approval_digest()
    );
    let before = fs::read(fixture.root().join(NATIVE_NOTIFICATION_JOURNAL))?;
    assert!(delivery.validate_batch_prepared(current_plan).is_err());
    assert_eq!(
        before,
        fs::read(fixture.root().join(NATIVE_NOTIFICATION_JOURNAL))?
    );
    Ok(())
}

#[test]
fn missing_source_custody_is_an_explicit_refusal_without_raw_error_details() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let outbox = outbox(&fixture)?;
    let proof = fixture.proof()?;
    let location = fixture
        .storage
        .pack_store()
        .lookup(&proof.source_digests()[0])?
        .ok_or("source fixture missing")?;
    let mut file = OpenOptions::new().write(true).open(
        fixture
            .storage
            .pack_store()
            .packs_dir()
            .join(location.pack_id.file_name()),
    )?;
    file.seek(SeekFrom::Start(
        location.offset + PACK_RECORD_HEADER_LEN as u64,
    ))?;
    file.write_all(&[0xff])?;
    file.sync_all()?;
    let delivery = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let refused = batch(&fixture, &delivery, &outbox)?;
    assert_eq!(refused.eligible_count(), 0);
    assert!(matches!(
        refused.entries()[0].refusal(),
        Some(NativeNotificationBatchRefusal::CurrentAuthorityRefused { .. })
    ));
    let json = refused.to_json();
    fss_core::json_input::parse(&json)?;
    assert!(!json.contains(&fixture.root().display().to_string()));
    assert!(json.contains("current_authority_refused"));
    Ok(())
}

#[test]
fn copied_unattempted_effect_journal_requires_fresh_physical_owner_approval() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let outbox = outbox(&fixture)?;
    let delivery = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let original = batch(&fixture, &delivery, &outbox)?;
    drop(delivery);
    let journal = fixture.root().join(NATIVE_NOTIFICATION_JOURNAL);
    let retained = fixture.root().join("effects/unattempted-original.fssj");
    fs::rename(&journal, &retained)?;
    fs::copy(&retained, &journal)?;
    let delivery = NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let copied = batch(&fixture, &delivery, &outbox)?;
    assert_ne!(original.store_pin(), copied.store_pin());
    assert_ne!(original.approval_digest(), copied.approval_digest());
    assert!(
        original
            .validate_current(
                &fixture.storage,
                &delivery,
                original.approval_digest(),
                &fixture.cx,
                &fixture.tree,
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn pending_canonical_cancellation_blocks_both_old_and_refreshed_batch_preparations() -> TestResult {
    use std::collections::BTreeSet;
    use std::time::Instant;

    use fss_core::{BudgetVector, ObligationState, RegionId, RegionKind, RootAuthoritySpec};

    let mut fixture = NativeAlertFixture::new()?;
    let outbox = outbox(&fixture)?;
    let mut delivery =
        NativeNotificationDelivery::open(fixture.root(), &fixture.cx, &fixture.tree)?;
    let approved = batch(&fixture, &delivery, &outbox)?;
    let plan = approved.entries()[0].plan().ok_or("batch plan missing")?;
    retain_preparation(&mut delivery, plan)?;
    let operation = plan.operation_id().clone();
    drop(delivery);

    let grants = [
        RuntimeGrant::ObserveStatus,
        RuntimeGrant::AgentCancel,
        RuntimeGrant::LedgerAppend,
        RuntimeGrant::ObjectStage,
        RuntimeGrant::ObjectPublish,
    ];
    let budget = BudgetVector::builder()
        .bytes(512 * 1024 * 1024)
        .storage_operations(524_288)
        .cpu_millis(120_000)
        .build()?;
    let (mut cancel_cx, cancel_tree) = AuthorityCx::root(
        RootAuthoritySpec {
            trace_id: "trace:native-batch-cancel-test".to_owned(),
            operation_id: operation.clone(),
            principal: "principal:native-batch-cancel-test".to_owned(),
            capabilities: grants
                .iter()
                .map(|grant| grant.as_str().to_owned())
                .collect(),
            deadline: None,
            priority: 0,
            budgets: budget,
            privacy_scope: "privacy:native-alert-references-v1".to_owned(),
            retention_scope: "retention:native-alert-cancellation".to_owned(),
            anchor_universe: reference_contract_basis().basis_digest(),
            generation: 1,
        },
        RegionId::new("region:native-batch-cancel-test")?,
        RegionKind::Process,
        budget,
        TimestampNs(0),
    )?;
    let mut narrowed = cancel_cx.grants().clone();
    for grant in grants {
        let mut resources = BTreeSet::from([operation.as_str().to_owned()]);
        if grant == RuntimeGrant::ObserveStatus {
            resources.insert(approved.selection().deployment_root_digest().to_text());
        }
        narrowed = narrowed.with_scope(grant, resources);
    }
    cancel_cx.narrow_grants(narrowed)?;
    let root = fixture.root().to_path_buf();
    let owner = NativeNotificationDelivery::open(&root, &cancel_cx, &cancel_tree)?;
    let cancellation =
        owner.preview_cancellation(&fixture.storage, &operation, TimestampNs(10_000))?;
    let journal_before = fs::read(root.join(NATIVE_NOTIFICATION_JOURNAL))?;
    let interrupted: Result<(), NativeNotificationError> =
        fixture.storage.with_notification_cancellation(
            &cancellation,
            &cancel_cx,
            &cancel_tree,
            TimestampNs(10_000),
            Instant::now(),
            || {
                Err(NativeNotificationError::Invalid(
                    "fixture stops before journal cancellation",
                ))
            },
        );
    assert!(interrupted.is_err());
    assert_eq!(
        journal_before,
        fs::read(root.join(NATIVE_NOTIFICATION_JOURNAL))?
    );
    drop(owner);

    let delivery = NativeNotificationDelivery::open(&root, &fixture.cx, &fixture.tree)?;
    let status = delivery
        .status_with_storage(&fixture.storage, &operation)?
        .ok_or("prepared cancellation status missing")?;
    assert!(status.canonical_status_checked);
    assert_eq!(status.operation.state, EffectState::Prepared);
    assert_eq!(status.obligation.state, ObligationState::Pending);
    assert_eq!(status.cancellation, Some(cancellation.clone()));
    assert!(
        approved
            .validate_current(
                &fixture.storage,
                &delivery,
                approved.approval_digest(),
                &fixture.cx,
                &fixture.tree,
            )
            .is_err()
    );
    let refreshed = batch(&fixture, &delivery, &outbox)?;
    let refreshed_plan = refreshed.entries()[0]
        .plan()
        .ok_or("refreshed plan missing")?;
    assert_eq!(refreshed_plan.operation_id(), &operation);
    assert_ne!(refreshed.approval_digest(), approved.approval_digest());
    // A refreshed approval cannot replace the original immutable Prepared intent.
    // The ordinary offline per-event recheck remains in force after status discovers
    // a canonical cancellation, independently of the CLI's explicit pre-vault refusal.
    assert!(delivery.validate_batch_prepared(refreshed_plan).is_err());
    assert_eq!(
        journal_before,
        fs::read(root.join(NATIVE_NOTIFICATION_JOURNAL))?
    );
    drop(delivery);

    let mut owner = NativeNotificationDelivery::open(&root, &cancel_cx, &cancel_tree)?;
    let result = owner.cancel(
        &mut fixture.storage,
        &cancellation,
        cancellation.approval_digest(),
        TimestampNs(20_000),
    )?;
    assert_eq!(result.status.operation.state, EffectState::Cancelled);
    assert_eq!(result.status.obligation.state, ObligationState::Cancelled);
    drop(owner);
    let delivery = NativeNotificationDelivery::open(&root, &fixture.cx, &fixture.tree)?;
    assert_eq!(
        batch(&fixture, &delivery, &outbox)?.approval_digest(),
        refreshed.approval_digest()
    );
    assert!(matches!(
        delivery.validate_batch_prepared(refreshed_plan),
        Err(NativeNotificationError::RedispatchRefused(
            EffectState::Cancelled
        ))
    ));
    Ok(())
}
