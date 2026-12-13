#![forbid(unsafe_code)]
//! Real native publication authority and immutable attestation custody regressions.

use std::collections::BTreeSet;
use std::fs;

use fss_core::effect::EffectAuthority;
use fss_core::{
    BudgetVector, EffectIntent, EffectState, EventState, IdempotencyKey, ObligationId, RegionId,
    RegionKind, RootAuthoritySpec, SensorId, TimestampNs,
};
use fss_projection_store::{CoverageStatus, SensorLivenessStatus};
use fss_reference::alert_reconcile::{AlertAttestation, AlertReconciliationOutcome};
use fss_reference::{DurableEffectJournal, ReferencePolicyAction, policy_decision_path};

use super::*;
use crate::notification_delivery::{
    MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES, NATIVE_NOTIFICATION_EFFECT_CLASS,
    NATIVE_NOTIFICATION_JOURNAL, NativeNotificationAttestation,
};
use crate::storage::notification_authority::tests::NativeAlertFixture;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn authority(
    operation: &OperationId,
    grants: &[RuntimeGrant],
    principal: &str,
) -> TestResult<(AuthorityCx, RegionTree)> {
    authority_with_deadline(operation, grants, principal, None)
}

fn authority_with_deadline(
    operation: &OperationId,
    grants: &[RuntimeGrant],
    principal: &str,
    deadline: Option<TimestampNs>,
) -> TestResult<(AuthorityCx, RegionTree)> {
    let budget = BudgetVector::builder()
        .bytes(512 * 1024 * 1024)
        .storage_operations(524_288)
        .cpu_millis(120_000)
        .build()?;
    let (mut cx, tree) = AuthorityCx::root(
        RootAuthoritySpec {
            trace_id: "trace:native-reconciliation-test".to_owned(),
            operation_id: operation.clone(),
            principal: principal.to_owned(),
            capabilities: grants
                .iter()
                .map(|grant| grant.as_str().to_owned())
                .collect(),
            deadline,
            priority: 0,
            budgets: budget,
            privacy_scope: "privacy:native-alert-references-v1".to_owned(),
            retention_scope: "retention:native-alert-attestations".to_owned(),
            anchor_universe: reference_contract_basis().basis_digest(),
            generation: 1,
        },
        RegionId::new("region:native-reconciliation-test")?,
        RegionKind::Process,
        budget,
        TimestampNs(0),
    )?;
    let mut narrowed = cx.grants().clone();
    for grant in grants {
        narrowed = narrowed.with_scope(*grant, BTreeSet::from([operation.as_str().to_owned()]));
    }
    cx.narrow_grants(narrowed).map_err(AuthorityError::Grant)?;
    Ok((cx, tree))
}

fn prepare_authority(operation: &OperationId) -> TestResult<(AuthorityCx, RegionTree)> {
    authority(
        operation,
        &[RuntimeGrant::ObserveStatus, RuntimeGrant::AgentPlanPrepare],
        "principal:attester",
    )
}

fn durable_record(
    fixture: &NativeAlertFixture,
    attestation: NativeNotificationAttestation,
) -> TestResult<(DurableEffectJournal, NativeNotificationReconciliationRecord)> {
    let event = fixture.proof()?;
    let digest =
        ContentDigest::sha256(b"native storage reconciliation operation fixture").to_text();
    let suffix = digest
        .strip_prefix("sha256:")
        .ok_or("operation digest is not SHA-256")?;
    let operation = OperationId::parse(format!("op:native-alert:{suffix}"))?;
    let intent = EffectIntent::new(
        operation.clone(),
        IdempotencyKey::parse(format!("idempotency:native-alert:{suffix}"))?,
        NATIVE_NOTIFICATION_EFFECT_CLASS,
        ContentDigest::sha256(b"bounded native storage-only notification fixture request"),
        event.proof_digest(),
    )?;
    let mut journal = DurableEffectJournal::open_existing_exclusive_bounded(
        fixture.root().join(NATIVE_NOTIFICATION_JOURNAL),
        MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES,
    )?;
    journal.prepare_with_authority(
        intent,
        ObligationId::parse(format!("obligation:native-alert:{suffix}"))?,
        "native notification independently reconciled; HTTPS acceptance is not verified delivery",
        EffectAuthority::new(
            event.principal_id(),
            RuntimeGrant::AlertCommit.as_str(),
            None,
        )?,
        TimestampNs(50),
    )?;
    journal.transition(
        &operation,
        EffectState::Committed,
        TimestampNs(51),
        None,
        None,
    )?;
    let observed = journal
        .mark_indeterminate(
            &operation,
            TimestampNs(52),
            "storage contract fixture models an interrupted attempt; no network is performed",
        )?
        .clone();
    let prepared = journal.effect_journal().prepared_record(&operation)?;
    let basis = fixture.storage.notification_reconciliation_basis(
        &operation,
        &fixture.cx,
        &fixture.tree,
    )?;
    let record = NativeNotificationReconciliationRecord::new(
        basis,
        prepared,
        observed,
        journal
            .store_pin()
            .ok_or("native fixture journal has no physical pin")?,
        attestation,
    )?;
    Ok((journal, record))
}

fn delivered() -> NativeNotificationAttestation {
    NativeNotificationAttestation::Delivery(AlertAttestation {
        outcome: AlertReconciliationOutcome::Delivered,
        evidence: ContentDigest::sha256(b"synthetic external operator observation"),
        statement: "Owner observed the exact operation in the receiving application".to_owned(),
    })
}

fn reject_current_event(fixture: &mut NativeAlertFixture) -> TestResult {
    fixture.event.supersedes = Some(fixture.event.revision_digest());
    fixture.event.revision += 1;
    fixture.event.state = EventState::Rejected;
    fixture.event.decision_path = policy_decision_path(
        &fixture.event.event_id,
        &fixture.event.evidence,
        fixture.event.state,
        ReferencePolicyAction::Hold,
    );
    fixture.storage.commit_event_hypothesis(
        &fixture.event,
        vec![
            SensorId::parse("sensor:alert-a")?,
            SensorId::parse("sensor:alert-b")?,
        ],
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    Ok(())
}

#[test]
fn preview_is_exactly_scoped_and_does_not_require_current_source_eligibility() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let operation = OperationId::parse("op:native-alert:reconciliation-storage")?;
    let (cx, tree) = prepare_authority(&operation)?;
    assert!(fixture.proof().is_ok());
    // A clean recorder stop preserves historical evidence. A canonical rejection actually
    // withdraws current alert eligibility while leaving reconciliation authority available.
    reject_current_event(&mut fixture)?;
    assert!(fixture.proof().is_err());
    let basis = fixture
        .storage
        .notification_reconciliation_basis(&operation, &cx, &tree)?;
    assert_eq!(basis.operation_id(), &operation);
    assert_eq!(basis.principal_id(), "principal:attester");
    assert_eq!(
        basis.head(),
        fixture.storage.projection.try_snapshot_latest()?.anchor()
    );
    let other = OperationId::parse("op:native-alert:other")?;
    assert!(
        fixture
            .storage
            .notification_reconciliation_basis(&other, &cx, &tree)
            .is_err()
    );
    assert!(
        cx.require_grant_for(RuntimeGrant::AgentPlanCommit, operation.as_str())
            .is_err()
    );
    let mut encoded = CanonicalEncoder::new();
    basis.encode_canonical(&mut encoded);
    let bytes = encoded.finish_checked()?;
    let mut decoder = CanonicalDecoder::new(&bytes);
    assert_eq!(
        NativeNotificationReconciliationBasis::decode_canonical(&mut decoder)?,
        basis
    );
    decoder.ensure_finished()?;
    Ok(())
}

#[test]
fn status_reader_can_prove_absence_but_cannot_prepare_attestation_authority() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let operation = OperationId::parse("op:native-alert:read-only")?;
    let (cx, tree) = authority(
        &operation,
        &[RuntimeGrant::ObserveStatus],
        "principal:reader",
    )?;
    assert!(
        fixture
            .storage
            .read_notification_reconciliation(
                &operation,
                NativeNotificationReconciliationSlot::Delivery,
                &cx,
                &tree,
            )?
            .is_none()
    );
    assert!(
        fixture
            .storage
            .notification_reconciliation_basis(&operation, &cx, &tree)
            .is_err()
    );
    Ok(())
}

#[test]
fn replacement_native_owner_refuses_a_preview_even_with_matching_history() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let operation = OperationId::parse("op:native-alert:owner-replaced")?;
    let (cx, tree) = prepare_authority(&operation)?;
    let _basis = fixture
        .storage
        .notification_reconciliation_basis(&operation, &cx, &tree)?;
    let lock = fixture.root().join("ledger/LOCK");
    let retained = fixture.root().join("ledger/LOCK.retained-test");
    fs::rename(&lock, &retained)?;
    fs::copy(&retained, &lock)?;
    assert!(
        fixture
            .storage
            .notification_reconciliation_basis(&operation, &cx, &tree)
            .is_err()
    );
    // Read-only inspection still reports the canonical record history, without conferring
    // mutation authority from the displaced physical owner.
    assert!(
        fixture
            .storage
            .read_notification_reconciliation(
                &operation,
                NativeNotificationReconciliationSlot::Delivery,
                &cx,
                &tree,
            )?
            .is_none()
    );
    Ok(())
}

#[test]
fn pressure_restart_preserves_held_alert_expired_lease_and_unresolved_delivery() -> TestResult {
    use crate::CameraAdapterKind;
    use fss_core::{
        AgentSessionParams, CaseId, LedgerAnchor, MissionId, ObligationState, PrincipalId,
        SessionId,
    };
    use fss_reference::agent_session::checkpoint::journal::{
        DurableSessionLimits, DurableSessionStore, coordination::CoordinationCommand,
    };
    use fss_reference::agent_session::work_claims::{
        CAPABILITY_WORK_CLAIM, WorkClaimLimits, WorkClaimRecovery, WorkClaimRequest,
    };

    let mut f = NativeAlertFixture::new()?;
    let root = f.root().to_path_buf();
    f.storage.shutdown_and_flush()?;
    f.manifest.ring_cap_bytes = 4_194_304;
    f.storage = StorageEngine::open(&f.manifest, Some(&root))?;
    let (journal, record) = durable_record(&f, delivered())?;
    let effect_root = journal.last_root();
    let obligation = journal
        .obligations()
        .next()
        .ok_or("missing delivery obligation")?
        .clone();
    assert_eq!(obligation.state, ObligationState::Indeterminate);
    assert_eq!(&obligation.operation_id, record.operation_id());
    let alert_roots: Vec<_> = f
        .storage
        .retention_candidates()
        .values()
        .filter(|c| c.active_event_ids.contains(&f.event.event_id.to_string()))
        .cloned()
        .collect();
    assert_eq!(alert_roots.len(), 2);

    // A competing session owns the exact investigation work, never the delivery.
    let path = root.join("pressure-session.fssj");
    let mut sessions = DurableSessionStore::create(&path, DurableSessionLimits::default())?;
    sessions.enable_coordination(WorkClaimLimits::default())?;
    let owner = PrincipalId::parse(record.basis().principal_id())?;
    let head = f.storage.projection.try_snapshot_latest()?.anchor();
    let mut anchor = LedgerAnchor::genesis(f.manifest.site_id.clone());
    anchor.commit_sequence = head.commit_sequence;
    anchor.state_root = head.authority_root;
    let first = SessionId::parse("session:incident-first")?;
    let second = SessionId::parse("session:incident-second")?;
    for session_id in [&first, &second] {
        sessions.open(
            AgentSessionParams {
                session_id: session_id.clone(),
                mission_id: MissionId::parse("mission:incident")?,
                principal_id: owner.clone(),
                capabilities: BTreeSet::from([CAPABILITY_WORK_CLAIM.to_owned()]),
                privacy_scope: BTreeSet::from(["private:property".to_owned()]),
                current_anchor: anchor.clone(),
                view_id: "AVIEW-001".to_owned(),
                token_budget: 300,
                symbol_table_generation: 0,
                last_acknowledged_situation_fingerprint: None,
                created_at_ns: 60,
                expires_at_ns: 1_000,
            },
            reference_contract_basis(),
            TimestampNs(60),
        )?;
    }
    let claim = sessions.coordinate(
        &owner,
        &first,
        CoordinationCommand::Acquire(WorkClaimRequest {
            claim_id: "claim:incident".to_owned(),
            case_id: CaseId::parse("case:incident")?,
            work_root: record.record_digest(),
            privacy_class: "private:property".to_owned(),
            expires_at: TimestampNs(100),
            dependencies: BTreeSet::new(),
        }),
        TimestampNs(61),
    )?;

    // A partial window is accepted before the last durable hold crosses the cap.
    for (index, sequence, buffered) in [(0, 2_u64, false), (0, 3, true), (1, 2, false)] {
        let mut frame = (*f.frames[index]).clone();
        frame.sequence = sequence;
        frame.host_receive_ns = 70 + i128::from(sequence);
        frame.media_pts_ns = frame.host_receive_ns;
        frame.encoded_payload[12..20].copy_from_slice(&sequence.to_be_bytes());
        if !buffered {
            frame.encoded_payload.resize(2_097_152, 0);
        }
        frame.source_digest = ContentDigest::sha256(&frame.encoded_payload);
        let sensor = frame.sensor_id.clone();
        let receipt = f.storage.ingest_frame(
            Arc::new(frame),
            CameraAdapterKind::Synthetic,
            if buffered { 3 } else { 1 },
            f.regions.storage_ledger_cx(),
            f.regions.region_tree(),
        )?;
        assert_eq!(receipt.is_none(), buffered);
        if !buffered {
            let id = f
                .storage
                .retention_candidates()
                .values()
                .find(|c| c.sensor_id == sensor.as_str() && !c.is_pinned())
                .ok_or("new unheld window")?
                .import_id
                .clone();
            assert!(f.storage.set_candidate_hold(
                &id,
                format!("hold:pressure-{index}"),
                true,
                f.regions.storage_ledger_cx(),
                f.regions.region_tree()
            )?);
        }
    }
    let pinned = f.storage.head_snapshot()?;
    assert!(pinned.quota_pinned);
    let inventory = f.storage.retention_candidates().clone();
    assert_eq!(inventory.len(), 4);
    assert!(inventory.values().all(|c| c.is_pinned()));
    f.regions.request_shutdown(TimestampNs(90))?;
    assert!(matches!(
        f.storage.flush_camera_gop(
            &f.frames[0].sensor_id,
            CameraAdapterKind::Synthetic,
            f.regions.storage_ledger_cx(),
            f.regions.region_tree()
        ),
        Err(DaemonError::Combiner(
            fss_projection_store::CombinerError::Cancelled
        ))
    ));
    let proof = f.regions.drain_and_finalize(TimestampNs(91))?;
    assert_eq!((proof.active_tasks, proof.leaked_obligations), (0, 0));
    let expired = sessions.coordinate(
        &owner,
        &second,
        CoordinationCommand::Recover {
            claim_id: claim.claim().claim_id.clone(),
            expected: claim.digest(),
            recovery: WorkClaimRecovery::Expire,
        },
        TimestampNs(100),
    )?;
    let session_root = sessions.committed_root();
    drop(sessions);
    drop(journal);
    assert!(matches!(
        f.storage.shutdown_and_flush(),
        Err(DaemonError::ShutdownViolation { .. })
    ));
    let storage = StorageEngine::open(&f.manifest, Some(&root))?;
    let cold = storage.head_snapshot()?;
    assert!(cold.quota_pinned);
    assert_eq!(cold.history_root, pinned.history_root);
    assert_eq!(storage.retention_candidates(), &inventory);
    for original in &alert_roots {
        assert_eq!(&inventory[&original.import_id], original);
    }
    for window in inventory.values() {
        for digest in &window.object_digests {
            storage.pack_store().read_verified(digest)?;
        }
    }
    let sessions = DurableSessionStore::open_existing_with_coordination(
        &path,
        session_root,
        DurableSessionLimits::default(),
        WorkClaimLimits::default(),
    )?;
    assert!(!expired.lease_covers(TimestampNs(100)));
    assert_eq!(sessions.work_claim_heads(), vec![expired]);
    let journal = DurableEffectJournal::open_existing_exclusive_bounded(
        root.join(NATIVE_NOTIFICATION_JOURNAL),
        MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES,
    )?;
    assert_eq!(journal.last_root(), effect_root);
    assert_eq!(journal.operations().count(), 1);
    assert_eq!(journal.obligations().collect::<Vec<_>>(), [&obligation]);
    assert!(
        storage
            .read_notification_reconciliation(record.operation_id(), record.slot(), &f.cx, &f.tree)?
            .is_none()
    );
    drop(journal);
    assert_eq!(
        storage.shutdown_and_flush()?.history_root,
        pinned.history_root
    );
    Ok(())
}

#[test]
fn interrupted_after_publication_resumes_exact_record_after_reopen_and_later_head() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let (journal, record) = durable_record(&fixture, delivered())?;
    let before_effect = journal
        .operation(record.operation_id())
        .ok_or("operation absent")?
        .clone();
    let mut entered = false;
    let interrupted: Result<(), DaemonError> = fixture.storage.with_notification_reconciliation(
        &record,
        &fixture.cx,
        &fixture.tree,
        TimestampNs(100),
        Instant::now(),
        |publication| {
            entered = true;
            assert!(!publication.already_published());
            assert_eq!(publication.record().record_digest(), record.record_digest());
            assert_eq!(
                publication.head().commit_sequence,
                record.basis().head().commit_sequence + 1
            );
            Err(invalid(
                "injected interruption after canonical attestation before journal change",
            ))
        },
    );
    assert!(interrupted.is_err());
    assert!(entered);
    assert_eq!(
        journal.operation(record.operation_id()),
        Some(&before_effect)
    );
    let published = fixture
        .storage
        .read_notification_reconciliation(
            record.operation_id(),
            record.slot(),
            &fixture.cx,
            &fixture.tree,
        )?
        .ok_or("canonical attestation missing after interrupted callback")?;
    assert!(published.already_published());
    assert_eq!(
        published.record().canonical_bytes(),
        record.canonical_bytes()
    );
    drop(journal);
    let root = fixture.root().to_path_buf();
    fixture.storage.shutdown_and_flush()?;
    fixture.storage = StorageEngine::open_for_native_notification(&fixture.manifest, Some(&root))?;
    assert!(fixture.proof().is_ok());
    // Rejecting the incident after restart must not erase its historical attempt or block
    // completion of the exact operator attestation already published before interruption.
    reject_current_event(&mut fixture)?;
    assert!(fixture.proof().is_err());
    let before_retry = fixture.storage.projection.try_snapshot_latest()?.anchor();
    let resumed: Result<_, DaemonError> = fixture.storage.with_notification_reconciliation(
        &record,
        &fixture.cx,
        &fixture.tree,
        TimestampNs(100),
        Instant::now(),
        |publication| {
            assert!(publication.already_published());
            assert_eq!(publication.head(), published.head());
            Ok(publication.record().record_digest())
        },
    );
    assert_eq!(resumed?, record.record_digest());
    assert_eq!(
        fixture.storage.projection.try_snapshot_latest()?.anchor(),
        before_retry
    );
    Ok(())
}

#[test]
fn stale_preview_never_publishes_or_enters_journal_callback() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let (_journal, record) = durable_record(&fixture, delivered())?;
    fixture.storage.commit_coverage_and_liveness(
        &SensorId::parse("sensor:alert-a")?,
        "yard",
        CoverageStatus::Covered,
        SensorLivenessStatus::Online,
        0,
        TimestampNs(60),
        TimestampNs(61),
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    let before = fixture.storage.projection.try_snapshot_latest()?.anchor();
    let mut entered = false;
    let result: Result<(), DaemonError> = fixture.storage.with_notification_reconciliation(
        &record,
        &fixture.cx,
        &fixture.tree,
        TimestampNs(100),
        Instant::now(),
        |_| {
            entered = true;
            Ok(())
        },
    );
    assert!(result.is_err());
    assert!(!entered);
    assert_eq!(
        fixture.storage.projection.try_snapshot_latest()?.anchor(),
        before
    );
    assert!(
        fixture
            .storage
            .read_notification_reconciliation(
                record.operation_id(),
                record.slot(),
                &fixture.cx,
                &fixture.tree,
            )?
            .is_none()
    );
    Ok(())
}

#[test]
fn delivery_outcome_is_immutable_while_acknowledgement_has_a_separate_slot() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let (journal, record) = durable_record(&fixture, delivered())?;
    let effect_before = journal
        .operation(record.operation_id())
        .ok_or("operation missing")?
        .clone();
    let published: Result<(), DaemonError> = fixture.storage.with_notification_reconciliation(
        &record,
        &fixture.cx,
        &fixture.tree,
        TimestampNs(100),
        Instant::now(),
        |_| Ok(()),
    );
    published?;
    let conflicting = NativeNotificationReconciliationRecord::new(
        record.basis().clone(),
        record.prepared().clone(),
        record.observed_operation().clone(),
        record.effect_store_pin(),
        NativeNotificationAttestation::Delivery(AlertAttestation {
            outcome: AlertReconciliationOutcome::NotDelivered,
            evidence: ContentDigest::sha256(b"conflicting external assertion"),
            statement: "Contradictory delivery outcome".to_owned(),
        }),
    )?;
    let mut entered = false;
    let rejected: Result<(), DaemonError> = fixture.storage.with_notification_reconciliation(
        &conflicting,
        &fixture.cx,
        &fixture.tree,
        TimestampNs(100),
        Instant::now(),
        |_| {
            entered = true;
            Ok(())
        },
    );
    assert!(rejected.is_err());
    assert!(!entered);
    let acknowledgement = NativeNotificationReconciliationRecord::new(
        fixture.storage.notification_reconciliation_basis(
            record.operation_id(),
            &fixture.cx,
            &fixture.tree,
        )?,
        record.prepared().clone(),
        record.observed_operation().clone(),
        record.effect_store_pin(),
        NativeNotificationAttestation::Acknowledged {
            evidence: ContentDigest::sha256(b"operator acknowledgement evidence"),
            statement: "Owner reviewed the incident notification".to_owned(),
        },
    )?;
    assert_ne!(acknowledgement.slot(), record.slot());
    let ack_published: Result<(), DaemonError> = fixture.storage.with_notification_reconciliation(
        &acknowledgement,
        &fixture.cx,
        &fixture.tree,
        TimestampNs(100),
        Instant::now(),
        |_| Ok(()),
    );
    ack_published?;
    assert_eq!(
        journal.operation(record.operation_id()),
        Some(&effect_before)
    );
    let (reader, reader_tree) = authority(
        record.operation_id(),
        &[RuntimeGrant::ObserveStatus],
        "principal:other-reader",
    )?;
    for expected in [&record, &acknowledgement] {
        let actual = fixture
            .storage
            .read_notification_reconciliation(
                expected.operation_id(),
                expected.slot(),
                &reader,
                &reader_tree,
            )?
            .ok_or("separate canonical attestation missing")?;
        assert_eq!(actual.record().record_digest(), expected.record_digest());
    }
    let (delivery, ack, cancellation) = fixture.storage.read_notification_reconciliations(
        record.operation_id(),
        &reader,
        &reader_tree,
    )?;
    assert_eq!(
        delivery
            .ok_or("delivery absent at paired cut")?
            .record()
            .record_digest(),
        record.record_digest()
    );
    assert_eq!(
        ack.ok_or("acknowledgement absent at paired cut")?
            .record()
            .record_digest(),
        acknowledgement.record_digest()
    );
    assert!(cancellation.is_none());
    Ok(())
}

#[test]
fn publication_requires_every_operation_scoped_grant_and_original_principal() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let (_journal, record) = durable_record(&fixture, delivered())?;
    let all = [
        RuntimeGrant::AgentPlanCommit,
        RuntimeGrant::LedgerAppend,
        RuntimeGrant::ObjectStage,
        RuntimeGrant::ObjectPublish,
    ];
    let before = fixture.storage.projection.try_snapshot_latest()?.anchor();
    for excluded in all {
        let grants = all
            .into_iter()
            .filter(|grant| *grant != excluded)
            .collect::<Vec<_>>();
        let (cx, tree) = authority(
            record.operation_id(),
            &grants,
            record.basis().principal_id(),
        )?;
        let mut entered = false;
        let result: Result<(), DaemonError> = fixture.storage.with_notification_reconciliation(
            &record,
            &cx,
            &tree,
            TimestampNs(100),
            Instant::now(),
            |_| {
                entered = true;
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(!entered);
    }
    for (operation, principal) in [
        (
            OperationId::parse("op:native-alert:wrong-scope")?,
            record.basis().principal_id(),
        ),
        (record.operation_id().clone(), "principal:other-committer"),
    ] {
        let (cx, tree) = authority(&operation, &all, principal)?;
        let mut entered = false;
        let result: Result<(), DaemonError> = fixture.storage.with_notification_reconciliation(
            &record,
            &cx,
            &tree,
            TimestampNs(100),
            Instant::now(),
            |_| {
                entered = true;
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(!entered);
    }
    assert_eq!(
        fixture.storage.projection.try_snapshot_latest()?.anchor(),
        before
    );
    Ok(())
}

#[test]
fn elapsed_deadline_refuses_at_the_write_boundary_and_on_exact_retained_retry() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let (journal, record) = durable_record(&fixture, delivered())?;
    let now = TimestampNs(100);
    let deadline = TimestampNs(1_000_000_000);
    assert!(
        now < deadline,
        "the caller's original timestamp is still admissible"
    );
    let began = Instant::now()
        .checked_sub(std::time::Duration::from_secs(2))
        .ok_or("cannot represent elapsed test clock")?;
    let (cx, tree) = authority_with_deadline(
        record.operation_id(),
        &[
            RuntimeGrant::AgentPlanCommit,
            RuntimeGrant::LedgerAppend,
            RuntimeGrant::ObjectStage,
            RuntimeGrant::ObjectPublish,
        ],
        record.basis().principal_id(),
        Some(deadline),
    )?;
    let before = fixture.storage.projection.try_snapshot_latest()?.anchor();
    let journal_before = journal.last_root();
    // Exercise the exact write boundary after all preview/history work is assumed complete.
    // A check only at the public entry point would let this helper publish expired authority.
    {
        let gate = Arc::clone(&fixture.storage.retention_gate);
        let _guard = gate.lock().map_err(|_| "test retention gate poisoned")?;
        let error = fixture
            .storage
            .publish_reconciliation_locked(&record, &cx, &tree, now, began)
            .err()
            .ok_or("expired authority reached canonical publication")?;
        assert!(
            matches!(error, DaemonError::InvalidConfig { detail } if detail.contains("expired"))
        );
    }
    assert_eq!(
        fixture.storage.projection.try_snapshot_latest()?.anchor(),
        before
    );
    assert!(
        fixture
            .storage
            .read_notification_reconciliation(
                record.operation_id(),
                record.slot(),
                &fixture.cx,
                &fixture.tree,
            )?
            .is_none()
    );
    let mut entered = false;
    let expired: Result<(), DaemonError> =
        fixture
            .storage
            .with_notification_reconciliation(&record, &cx, &tree, now, began, |_| {
                entered = true;
                Ok(())
            });
    assert!(expired.is_err());
    assert!(!entered);
    assert_eq!(
        fixture.storage.projection.try_snapshot_latest()?.anchor(),
        before
    );
    let published: Result<(), DaemonError> = fixture.storage.with_notification_reconciliation(
        &record,
        &fixture.cx,
        &fixture.tree,
        now,
        Instant::now(),
        |_| Ok(()),
    );
    published?;
    let retained = fixture.storage.projection.try_snapshot_latest()?.anchor();
    let expired_retry: Result<(), DaemonError> =
        fixture
            .storage
            .with_notification_reconciliation(&record, &cx, &tree, now, began, |_| {
                entered = true;
                Ok(())
            });
    assert!(expired_retry.is_err());
    assert!(!entered);
    assert_eq!(
        fixture.storage.projection.try_snapshot_latest()?.anchor(),
        retained
    );
    assert_eq!(journal.last_root(), journal_before);
    Ok(())
}

#[test]
fn corrupted_retained_record_never_authorizes_an_interrupted_continuation() -> TestResult {
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};

    let mut fixture = NativeAlertFixture::new()?;
    let (_journal, record) = durable_record(&fixture, delivered())?;
    let published: Result<(), DaemonError> = fixture.storage.with_notification_reconciliation(
        &record,
        &fixture.cx,
        &fixture.tree,
        TimestampNs(100),
        Instant::now(),
        |_| Ok(()),
    );
    published?;
    let location = fixture
        .storage
        .pack_store
        .lookup(&record.record_digest())?
        .ok_or("record not indexed")?;
    let mut file = OpenOptions::new().write(true).open(
        fixture
            .storage
            .pack_store
            .packs_dir()
            .join(location.pack_id.file_name()),
    )?;
    file.seek(SeekFrom::Start(
        location.offset + fss_pack::PACK_RECORD_HEADER_LEN as u64,
    ))?;
    file.write_all(&[0xff])?;
    file.sync_all()?;
    let mut entered = false;
    let resumed: Result<(), DaemonError> = fixture.storage.with_notification_reconciliation(
        &record,
        &fixture.cx,
        &fixture.tree,
        TimestampNs(100),
        Instant::now(),
        |_| {
            entered = true;
            Ok(())
        },
    );
    assert!(resumed.is_err());
    assert!(!entered);
    assert!(
        fixture
            .storage
            .read_notification_reconciliation(
                record.operation_id(),
                record.slot(),
                &fixture.cx,
                &fixture.tree,
            )
            .is_err()
    );
    Ok(())
}
