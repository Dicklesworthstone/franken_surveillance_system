#![forbid(unsafe_code)]
//! Real native publication and retained journal recovery, with no transport or secret access.

use std::collections::BTreeSet;
use std::time::Duration;

use fss_core::effect::EffectAuthority;
use fss_core::{
    BudgetVector, EventState, ObligationState, RegionId, RegionKind, RegionTree, RootAuthoritySpec,
    SensorId, reference_contract_basis,
};
use fss_projection_store::ProjectionStore;
use fss_reference::alert_reconcile::AlertAttestation;
use fss_reference::{ReferencePolicyAction, policy_decision_path};
use fss_runtime::authority::AuthorityCx;
use fss_vault::SecretId;

use super::*;
use crate::notification_delivery::{
    NativeNotificationPlan, NativeWebhookRoute, TERMINAL_PREDICATE,
};
use crate::storage::notification_authority::tests::NativeAlertFixture;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const NOW: TimestampNs = TimestampNs(10_000);

fn alert(fixture: &NativeAlertFixture) -> TestResult<NativeNotificationPlan> {
    Ok(NativeNotificationPlan::new(
        fixture.proof()?,
        NativeWebhookRoute::new(
            "operator-attestation-fixture",
            "https://127.0.0.1:9/never-contacted",
            SecretId::parse("secret:native-alert:never-read")?,
            ContentDigest::sha256(b"fixture-only TLS identity; no socket is used"),
            Duration::from_secs(5),
        )?,
    )?)
}

fn seed(
    owner: &mut NativeNotificationDelivery<'_>,
    plan: &NativeNotificationPlan,
    state: EffectState,
) -> TestResult {
    owner.journal.prepare_with_authority(
        plan.intent.clone(),
        plan.obligation_id().clone(),
        TERMINAL_PREDICATE,
        EffectAuthority::new(
            plan.authority().principal_id(),
            RuntimeGrant::AlertCommit.as_str(),
            None,
        )?,
        TimestampNs(100),
    )?;
    if state != EffectState::Prepared {
        owner.journal.transition(
            plan.operation_id(),
            EffectState::Committed,
            TimestampNs(101),
            None,
            None,
        )?;
    }
    if state == EffectState::Indeterminate {
        owner.journal.mark_indeterminate(
            plan.operation_id(),
            TimestampNs(102),
            "fixture models a lost acknowledgement; it performs no network operation",
        )?;
    }
    Ok(())
}

fn delivery(outcome: AlertReconciliationOutcome) -> NativeNotificationAttestation {
    NativeNotificationAttestation::Delivery(AlertAttestation {
        outcome,
        evidence: ContentDigest::sha256(b"synthetic independent recipient observation"),
        statement: "Owner checked the exact operation with the recipient".to_owned(),
    })
}

fn acknowledged() -> NativeNotificationAttestation {
    NativeNotificationAttestation::Acknowledged {
        evidence: ContentDigest::sha256(b"synthetic operator acknowledgement"),
        statement: "Owner acknowledged the incident; delivery is not asserted".to_owned(),
    }
}

fn context(
    operation: &OperationId,
    root_digest: ContentDigest,
    commit: bool,
) -> TestResult<(AuthorityCx, RegionTree)> {
    let mut grants = vec![RuntimeGrant::ObserveStatus, RuntimeGrant::AgentPlanPrepare];
    if commit {
        grants.extend([
            RuntimeGrant::AgentPlanCommit,
            RuntimeGrant::LedgerAppend,
            RuntimeGrant::ObjectStage,
            RuntimeGrant::ObjectPublish,
        ]);
    }
    let budget = BudgetVector::builder()
        .bytes(512 * 1024 * 1024)
        .storage_operations(524_288)
        .cpu_millis(120_000)
        .build()?;
    let (mut cx, tree) = AuthorityCx::root(
        RootAuthoritySpec {
            trace_id: "trace:native-reconciliation-contract".to_owned(),
            operation_id: operation.clone(),
            principal: "principal:native-reconciliation-operator".to_owned(),
            capabilities: grants
                .iter()
                .map(|grant| grant.as_str().to_owned())
                .collect(),
            deadline: None,
            priority: 0,
            budgets: budget,
            privacy_scope: "privacy:native-alert-references-v1".to_owned(),
            retention_scope: "retention:native-alert-attestations".to_owned(),
            anchor_universe: reference_contract_basis().basis_digest(),
            generation: 1,
        },
        RegionId::new("region:native-reconciliation-contract")?,
        RegionKind::Process,
        budget,
        TimestampNs(0),
    )?;
    let mut narrowed = cx.grants().clone();
    for grant in grants {
        let mut resources = BTreeSet::from([operation.as_str().to_owned()]);
        if grant == RuntimeGrant::ObserveStatus {
            resources.insert(root_digest.to_text());
        }
        narrowed = narrowed.with_scope(grant, resources);
    }
    cx.narrow_grants(narrowed)?;
    Ok((cx, tree))
}

#[test]
fn lost_ack_delivery_uses_canonical_operator_proof_and_exact_restart_is_idempotent() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let plan = alert(&fixture)?;
    let root = fixture.root().to_path_buf();
    let (cx, tree) = context(
        plan.operation_id(),
        plan.authority().deployment_root_digest(),
        true,
    )?;
    assert!(cx.require_grant(RuntimeGrant::AdapterNet).is_err());
    assert!(cx.require_grant(RuntimeGrant::AdapterAuth).is_err());
    let mut owner = NativeNotificationDelivery::open(&root, &cx, &tree)?;
    seed(&mut owner, &plan, EffectState::Indeterminate)?;
    let attestation = delivery(AlertReconciliationOutcome::Delivered);
    let preview =
        owner.preview_reconciliation(&fixture.storage, plan.operation_id(), &attestation, NOW)?;
    assert_eq!(
        preview,
        owner.preview_reconciliation(
            &fixture.storage,
            plan.operation_id(),
            &attestation,
            TimestampNs(20_000)
        )?
    );
    assert!(preview.to_json().contains("operator_asserted"));
    let result = owner.reconcile(
        &mut fixture.storage,
        &preview,
        preview.approval_digest(),
        TimestampNs(30_000),
    )?;
    assert_eq!(
        result.disposition,
        NativeNotificationReconcileDisposition::Reconciled
    );
    assert_eq!(result.status.operation.state, EffectState::Verified);
    assert_eq!(result.status.obligation.state, ObligationState::Verified);
    assert!(result.status.verified_delivery());
    assert!(!result.status.operator_acknowledged());
    assert!(
        result
            .status
            .to_json()
            .contains("\"provider_delivery_verified\":false")
    );
    assert!(owner.status(plan.operation_id()).is_err());
    let journal_root = result.status.journal_root;
    let published = fixture.storage.projection().try_snapshot_latest()?.anchor();
    drop(owner);
    let mut recovered = NativeNotificationDelivery::open(&root, &cx, &tree)?;
    let retry = recovered.preview_reconciliation(
        &fixture.storage,
        plan.operation_id(),
        &attestation,
        TimestampNs(40_000),
    )?;
    assert_eq!(retry.approval_digest(), preview.approval_digest());
    let result = recovered.reconcile(
        &mut fixture.storage,
        &retry,
        retry.approval_digest(),
        TimestampNs(50_000),
    )?;
    assert_eq!(
        result.disposition,
        NativeNotificationReconcileDisposition::AlreadyReconciled
    );
    assert_eq!(result.status.journal_root, journal_root);
    assert_eq!(
        fixture.storage.projection().try_snapshot_latest()?.anchor(),
        published
    );
    let ack = recovered.preview_reconciliation(
        &fixture.storage,
        plan.operation_id(),
        &acknowledged(),
        TimestampNs(60_000),
    )?;
    let result = recovered.reconcile(
        &mut fixture.storage,
        &ack,
        ack.approval_digest(),
        TimestampNs(60_000),
    )?;
    assert!(result.status.verified_delivery());
    assert!(result.status.operator_acknowledged());
    assert_eq!(result.status.journal_root, journal_root);
    Ok(())
}

#[test]
fn committed_delivery_recovery_resumes_publication_marker_and_observed_crash_boundaries()
-> TestResult {
    for interrupted_stage in 0..=2 {
        let mut fixture = NativeAlertFixture::new()?;
        let plan = alert(&fixture)?;
        let root = fixture.root().to_path_buf();
        let mut owner = NativeNotificationDelivery::open(&root, &fixture.cx, &fixture.tree)?;
        seed(&mut owner, &plan, EffectState::Committed)?;
        let attestation = delivery(AlertReconciliationOutcome::Delivered);
        let preview = owner.preview_reconciliation(
            &fixture.storage,
            plan.operation_id(),
            &attestation,
            NOW,
        )?;
        fixture.storage.with_notification_reconciliation(
            &preview.record,
            &fixture.cx,
            &fixture.tree,
            NOW,
            Instant::now(),
            |_| Ok::<(), NativeNotificationError>(()),
        )?;
        if interrupted_stage >= 1 {
            owner.journal.mark_indeterminate(
                plan.operation_id(),
                TimestampNs(103),
                pending_reason(&preview.record),
            )?;
        }
        if interrupted_stage >= 2 {
            owner.journal.transition(
                plan.operation_id(),
                EffectState::Observed,
                TimestampNs(104),
                Some(preview.record_digest()),
                None,
            )?;
        }
        let before = owner
            .status_with_storage(&fixture.storage, plan.operation_id())?
            .ok_or("missing interrupted status")?;
        assert!(!before.verified_delivery());
        assert!(before.reconciliation_required);
        assert!(before.reconciliation.is_some());
        let mut changed = attestation.clone();
        if let NativeNotificationAttestation::Delivery(assertion) = &mut changed {
            assertion.statement.push_str(" with a different statement");
        }
        assert!(
            owner
                .preview_reconciliation(&fixture.storage, plan.operation_id(), &changed, NOW)
                .is_err()
        );
        drop(owner);
        let mut owner = NativeNotificationDelivery::open(&root, &fixture.cx, &fixture.tree)?;
        let resumed = owner.preview_reconciliation(
            &fixture.storage,
            plan.operation_id(),
            &attestation,
            NOW,
        )?;
        assert_eq!(resumed, preview);
        let result = owner.reconcile(
            &mut fixture.storage,
            &resumed,
            resumed.approval_digest(),
            NOW,
        )?;
        assert!(result.status.verified_delivery());
        assert_eq!(
            result.status.operation.error_code.as_deref(),
            Some(pending_reason(&preview.record).as_str())
        );
    }
    Ok(())
}

#[test]
fn acknowledgement_is_canonical_but_never_changes_effect_or_delivery_obligation() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let plan = alert(&fixture)?;
    let root = fixture.root().to_path_buf();
    let mut owner = NativeNotificationDelivery::open(&root, &fixture.cx, &fixture.tree)?;
    seed(&mut owner, &plan, EffectState::Indeterminate)?;
    let before = owner
        .status(plan.operation_id())?
        .ok_or("missing original status")?;
    assert!(!before.canonical_status_checked);
    assert!(before.to_json().contains("\"operator_acknowledged\":null"));
    let ack = owner.preview_reconciliation(
        &fixture.storage,
        plan.operation_id(),
        &acknowledged(),
        NOW,
    )?;
    let acknowledged = owner.reconcile(&mut fixture.storage, &ack, ack.approval_digest(), NOW)?;
    assert_eq!(
        acknowledged.disposition,
        NativeNotificationReconcileDisposition::Acknowledged
    );
    assert_eq!(acknowledged.status.operation, before.operation);
    assert_eq!(acknowledged.status.obligation, before.obligation);
    assert_eq!(acknowledged.status.journal_root, before.journal_root);
    assert!(acknowledged.status.operator_acknowledged());
    assert!(!acknowledged.status.verified_delivery());
    assert!(acknowledged.status.reconciliation_required);
    assert!(acknowledged.status.reconciliation.is_none());
    let not_delivered = owner.preview_reconciliation(
        &fixture.storage,
        plan.operation_id(),
        &delivery(AlertReconciliationOutcome::NotDelivered),
        TimestampNs(20_000),
    )?;
    let failed = owner.reconcile(
        &mut fixture.storage,
        &not_delivered,
        not_delivered.approval_digest(),
        TimestampNs(20_000),
    )?;
    assert_eq!(failed.status.operation.state, EffectState::Failed);
    assert_eq!(failed.status.obligation.state, ObligationState::Failed);
    assert!(failed.status.operator_acknowledged());
    assert!(!failed.status.verified_delivery());
    assert!(!failed.status.reconciliation_required);
    let journal_root = failed.status.journal_root;
    let repeated = owner.reconcile(
        &mut fixture.storage,
        &ack,
        ack.approval_digest(),
        TimestampNs(30_000),
    )?;
    assert_eq!(
        repeated.disposition,
        NativeNotificationReconcileDisposition::AlreadyAcknowledged
    );
    assert_eq!(repeated.status.journal_root, journal_root);
    assert!(
        owner
            .preview_reconciliation(
                &fixture.storage,
                plan.operation_id(),
                &delivery(AlertReconciliationOutcome::Delivered),
                TimestampNs(40_000)
            )
            .is_err()
    );
    assert!(owner.status(plan.operation_id()).is_err());
    Ok(())
}

#[test]
fn stale_head_approval_refuses_then_current_historical_reconciliation_ignores_event_eligibility()
-> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let plan = alert(&fixture)?;
    let root = fixture.root().to_path_buf();
    let mut owner = NativeNotificationDelivery::open(&root, &fixture.cx, &fixture.tree)?;
    seed(&mut owner, &plan, EffectState::Indeterminate)?;
    let attestation = delivery(AlertReconciliationOutcome::NotDelivered);
    let stale =
        owner.preview_reconciliation(&fixture.storage, plan.operation_id(), &attestation, NOW)?;
    let original_journal = owner.journal.last_root();
    // A clean stop preserves historical source authority. Publish a real rejection to
    // withdraw current alert eligibility without rewriting the earlier attempted effect.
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
    assert!(
        fixture
            .storage
            .notification_authority(&fixture.event.event_id, &fixture.cx, &fixture.tree)
            .is_err()
    );
    let head = fixture.storage.projection().try_snapshot_latest()?.anchor();
    assert!(matches!(
        owner.reconcile(&mut fixture.storage, &stale, stale.approval_digest(), NOW),
        Err(NativeNotificationError::ApprovalMismatch)
    ));
    assert_eq!(owner.journal.last_root(), original_journal);
    assert_eq!(
        fixture.storage.projection().try_snapshot_latest()?.anchor(),
        head
    );
    let fresh =
        owner.preview_reconciliation(&fixture.storage, plan.operation_id(), &attestation, NOW)?;
    assert_ne!(fresh.approval_digest(), stale.approval_digest());
    let result = owner.reconcile(&mut fixture.storage, &fresh, fresh.approval_digest(), NOW)?;
    assert_eq!(result.status.operation.state, EffectState::Failed);
    assert_eq!(
        result.status.obligation.proof_digest,
        Some(fresh.record_digest())
    );
    Ok(())
}

#[test]
fn preview_requires_no_write_grants_and_commit_refuses_without_them_before_publication()
-> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let plan = alert(&fixture)?;
    let root = fixture.root().to_path_buf();
    {
        let mut owner = NativeNotificationDelivery::open(&root, &fixture.cx, &fixture.tree)?;
        seed(&mut owner, &plan, EffectState::Committed)?;
    }
    let (cx, tree) = context(
        plan.operation_id(),
        plan.authority().deployment_root_digest(),
        false,
    )?;
    let mut owner = NativeNotificationDelivery::open(&root, &cx, &tree)?;
    let preview = owner.preview_reconciliation(
        &fixture.storage,
        plan.operation_id(),
        &delivery(AlertReconciliationOutcome::Delivered),
        NOW,
    )?;
    let head = fixture.storage.projection().try_snapshot_latest()?.anchor();
    let journal = owner.journal.last_root();
    assert!(
        owner
            .reconcile(
                &mut fixture.storage,
                &preview,
                preview.approval_digest(),
                NOW
            )
            .is_err()
    );
    assert_eq!(
        fixture.storage.projection().try_snapshot_latest()?.anchor(),
        head
    );
    assert_eq!(owner.journal.last_root(), journal);
    let other = OperationId::parse("op:native-alert:another-operation")?;
    assert!(owner.status_with_storage(&fixture.storage, &other).is_err());
    Ok(())
}

#[test]
fn arbitrary_generic_journal_proof_never_becomes_native_verified_delivery() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let plan = alert(&fixture)?;
    let root = fixture.root().to_path_buf();
    let mut owner = NativeNotificationDelivery::open(&root, &fixture.cx, &fixture.tree)?;
    seed(&mut owner, &plan, EffectState::Indeterminate)?;
    let digest = ContentDigest::sha256(b"arbitrary digest without a canonical assertion");
    owner.journal.transition(
        plan.operation_id(),
        EffectState::Observed,
        TimestampNs(103),
        Some(digest),
        None,
    )?;
    owner
        .journal
        .reconcile_verified(plan.operation_id(), digest, TimestampNs(104))?;
    assert!(owner.status(plan.operation_id()).is_err());
    assert!(
        owner
            .status_with_storage(&fixture.storage, plan.operation_id())
            .is_err()
    );
    assert!(
        owner
            .preview_reconciliation(&fixture.storage, plan.operation_id(), &acknowledged(), NOW)
            .is_err()
    );
    assert!(
        owner
            .preview_reconciliation(
                &fixture.storage,
                plan.operation_id(),
                &delivery(AlertReconciliationOutcome::Delivered),
                NOW
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn attestation_codec_bounds_exact_approval_and_never_dispatched_refusals_are_write_free()
-> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let plan = alert(&fixture)?;
    let root = fixture.root().to_path_buf();
    let mut owner = NativeNotificationDelivery::open(&root, &fixture.cx, &fixture.tree)?;
    seed(&mut owner, &plan, EffectState::Prepared)?;
    for attestation in [
        delivery(AlertReconciliationOutcome::Delivered),
        acknowledged(),
    ] {
        assert!(
            owner
                .preview_reconciliation(&fixture.storage, plan.operation_id(), &attestation, NOW)
                .is_err()
        );
    }
    owner.journal.transition(
        plan.operation_id(),
        EffectState::Committed,
        TimestampNs(101),
        None,
        None,
    )?;
    let valid = delivery(AlertReconciliationOutcome::Delivered);
    let preview =
        owner.preview_reconciliation(&fixture.storage, plan.operation_id(), &valid, NOW)?;
    let decoded = NativeNotificationReconciliationRecord::from_canonical_bytes(
        preview.record.canonical_bytes(),
    )?;
    assert_eq!(decoded, preview.record);
    let mut trailing = preview.record.canonical_bytes().to_vec();
    trailing.push(0);
    assert!(NativeNotificationReconciliationRecord::from_canonical_bytes(&trailing).is_err());
    let head = fixture.storage.projection().try_snapshot_latest()?.anchor();
    let journal = owner.journal.last_root();
    assert!(matches!(
        owner.reconcile(
            &mut fixture.storage,
            &preview,
            ContentDigest::sha256(b"wrong approval"),
            NOW
        ),
        Err(NativeNotificationError::ApprovalMismatch)
    ));
    for statement in ["".to_owned(), "\n".to_owned(), "x".repeat(1025)] {
        let bad = NativeNotificationAttestation::Acknowledged {
            evidence: ContentDigest::sha256(b"evidence"),
            statement,
        };
        assert!(
            owner
                .preview_reconciliation(&fixture.storage, plan.operation_id(), &bad, NOW)
                .is_err()
        );
    }
    let bad = NativeNotificationAttestation::Acknowledged {
        evidence: ContentDigest::sha256(b"laboratory evidence").with_laboratory(true),
        statement: "Lab cannot attest a live operation".to_owned(),
    };
    assert!(
        owner
            .preview_reconciliation(&fixture.storage, plan.operation_id(), &bad, NOW)
            .is_err()
    );
    assert_eq!(
        fixture.storage.projection().try_snapshot_latest()?.anchor(),
        head
    );
    assert_eq!(owner.journal.last_root(), journal);
    Ok(())
}
