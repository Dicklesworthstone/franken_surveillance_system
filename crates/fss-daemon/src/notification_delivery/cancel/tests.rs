#![forbid(unsafe_code)]
//! Native owner, canonical publication and durable journal tests; no transport or vault is used.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::time::Duration;

use fss_core::{
    BudgetVector, RegionId, RegionKind, RegionTree, RootAuthoritySpec, SensorId,
    reference_contract_basis,
};
use fss_pack::PACK_RECORD_HEADER_LEN;
use fss_projection_store::{CoverageStatus, ProjectionStore, SensorLivenessStatus};
use fss_runtime::authority::AuthorityCx;
use fss_vault::SecretId;

use super::*;
use crate::notification_delivery::{NativeNotificationPlan, NativeWebhookRoute};
use crate::storage::notification_authority::tests::NativeAlertFixture;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const NOW: TimestampNs = TimestampNs(10_000);
const PRINCIPAL: &str = "principal:native-cancellation-operator";

fn alert(fixture: &NativeAlertFixture) -> TestResult<NativeNotificationPlan> {
    Ok(NativeNotificationPlan::new(
        fixture.proof()?,
        NativeWebhookRoute::new(
            "native-cancellation-fixture",
            "https://127.0.0.1:9/never-contacted",
            SecretId::parse("secret:native-alert:never-read")?,
            ContentDigest::sha256(b"fixture-only TLS identity; no socket is used"),
            Duration::from_secs(5),
        )?,
    )?)
}

fn seed(owner: &mut NativeNotificationDelivery<'_>, plan: &NativeNotificationPlan) -> TestResult {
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
    Ok(())
}

fn context(
    operation: &OperationId,
    root: ContentDigest,
    principal: &str,
    commit: bool,
    deadline: Option<TimestampNs>,
) -> TestResult<(AuthorityCx, RegionTree)> {
    let mut grants = vec![RuntimeGrant::ObserveStatus, RuntimeGrant::AgentCancel];
    if commit {
        grants.extend([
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
            trace_id: "trace:native-cancellation-contract".to_owned(),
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
            retention_scope: "retention:native-alert-cancellation".to_owned(),
            anchor_universe: reference_contract_basis().basis_digest(),
            generation: 1,
        },
        RegionId::new("region:native-cancellation-contract")?,
        RegionKind::Process,
        budget,
        TimestampNs(0),
    )?;
    let mut narrowed = cx.grants().clone();
    for grant in grants {
        let mut resources = BTreeSet::from([operation.as_str().to_owned()]);
        if grant == RuntimeGrant::ObserveStatus {
            resources.insert(root.to_text());
        }
        narrowed = narrowed.with_scope(grant, resources);
    }
    cx.narrow_grants(narrowed)?;
    Ok((cx, tree))
}

#[test]
fn cancellation_is_canonical_terminal_and_exactly_idempotent_after_reopen() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let alert = alert(&fixture)?;
    let root = fixture.root().to_path_buf();
    let (cx, tree) = context(
        alert.operation_id(),
        alert.authority().deployment_root_digest(),
        PRINCIPAL,
        true,
        None,
    )?;
    assert!(cx.require_grant(RuntimeGrant::AdapterNet).is_err());
    assert!(cx.require_grant(RuntimeGrant::AdapterAuth).is_err());
    assert!(cx.require_grant(RuntimeGrant::AgentPlanCommit).is_err());
    let mut owner = NativeNotificationDelivery::open(&root, &cx, &tree)?;
    seed(&mut owner, &alert)?;
    let journal_before = owner.journal.last_root();
    let preview = owner.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?;
    assert_eq!(owner.journal.last_root(), journal_before);
    assert_eq!(
        preview,
        owner.preview_cancellation(&fixture.storage, alert.operation_id(), TimestampNs(20_000))?
    );
    assert!(preview.to_json().contains("\"prepared_only\":true"));
    assert!(
        owner
            .cancel(
                &mut fixture.storage,
                &preview,
                ContentDigest::sha256(b"wrong approval"),
                NOW
            )
            .is_err()
    );
    assert_eq!(owner.journal.last_root(), journal_before);
    let result = owner.cancel(
        &mut fixture.storage,
        &preview,
        preview.approval_digest(),
        NOW,
    )?;
    assert_eq!(
        result.disposition,
        NativeNotificationCancellationDisposition::Cancelled
    );
    assert_eq!(result.status.operation.state, EffectState::Cancelled);
    assert_eq!(result.status.operation.committed_at, None);
    assert_eq!(
        result.status.operation.result_digest,
        Some(preview.proof_digest())
    );
    assert_eq!(result.status.obligation.state, ObligationState::Cancelled);
    assert_eq!(
        result.status.obligation.proof_digest,
        Some(preview.proof_digest())
    );
    assert!(result.status.canonical_status_checked);
    assert_eq!(result.status.cancellation, Some(preview.clone()));
    assert!(!result.status.verified_delivery());
    assert!(!result.status.reconciliation_required);
    assert!(owner.status(alert.operation_id()).is_err());
    let journal_after = owner.journal.last_root();
    drop(owner);
    let mut reopened = NativeNotificationDelivery::open(&root, &cx, &tree)?;
    assert_eq!(
        reopened.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?,
        preview
    );
    let retry = reopened.cancel(
        &mut fixture.storage,
        &preview,
        preview.approval_digest(),
        NOW,
    )?;
    assert_eq!(
        retry.disposition,
        NativeNotificationCancellationDisposition::AlreadyCancelled
    );
    assert_eq!(reopened.journal.last_root(), journal_after);
    assert!(
        reopened
            .status_with_storage(&fixture.storage, alert.operation_id())?
            .is_some()
    );
    Ok(())
}

#[test]
fn newer_head_and_unavailable_source_do_not_trap_an_unsent_preparation() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let alert = alert(&fixture)?;
    let (cx, tree) = context(
        alert.operation_id(),
        alert.authority().deployment_root_digest(),
        PRINCIPAL,
        true,
        None,
    )?;
    let mut owner = NativeNotificationDelivery::open(fixture.root(), &cx, &tree)?;
    seed(&mut owner, &alert)?;
    let preview = owner.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?;
    fixture.storage.commit_coverage_and_liveness(
        &SensorId::parse("sensor:alert-a")?,
        "yard",
        CoverageStatus::NotObservable,
        SensorLivenessStatus::Offline,
        1,
        TimestampNs(20),
        TimestampNs(21),
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    // A clean recorder stop advances the head without invalidating retained positive evidence.
    // Corrupt only one retained source record so cancellation must use its canonical intent
    // and owner request without depending on media that can no longer authorize a new send.
    assert!(fixture.proof().is_ok());
    let location = fixture
        .storage
        .pack_store()
        .lookup(&alert.authority().source_digests()[0])?
        .ok_or("cancellation fixture source missing")?;
    let mut source = OpenOptions::new().write(true).open(
        fixture
            .storage
            .pack_store()
            .packs_dir()
            .join(location.pack_id.file_name()),
    )?;
    source.seek(SeekFrom::Start(
        location.offset + PACK_RECORD_HEADER_LEN as u64,
    ))?;
    source.write_all(&[0xff])?;
    source.sync_all()?;
    assert!(fixture.proof().is_err());
    assert_eq!(
        fixture
            .storage
            .pack_store()
            .read_verified(&fixture.event.revision_digest())?,
        fixture.event.to_revision_bytes()?
    );
    assert_eq!(
        owner.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?,
        preview
    );
    let result = owner.cancel(
        &mut fixture.storage,
        &preview,
        preview.approval_digest(),
        NOW,
    )?;
    assert_eq!(result.status.operation.state, EffectState::Cancelled);
    Ok(())
}

#[test]
fn a_commit_after_preview_cannot_be_relabelled_as_unsent() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let alert = alert(&fixture)?;
    let (cx, tree) = context(
        alert.operation_id(),
        alert.authority().deployment_root_digest(),
        PRINCIPAL,
        true,
        None,
    )?;
    let mut owner = NativeNotificationDelivery::open(fixture.root(), &cx, &tree)?;
    seed(&mut owner, &alert)?;
    let preview = owner.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?;
    owner.journal.transition(
        alert.operation_id(),
        EffectState::Committed,
        TimestampNs(101),
        None,
        None,
    )?;
    let committed_root = owner.journal.last_root();
    assert!(
        owner
            .cancel(
                &mut fixture.storage,
                &preview,
                preview.approval_digest(),
                NOW
            )
            .is_err()
    );
    assert_eq!(owner.journal.last_root(), committed_root);
    assert!(
        owner
            .preview_cancellation(&fixture.storage, alert.operation_id(), NOW)
            .is_err()
    );
    let status = owner
        .status_with_storage(&fixture.storage, alert.operation_id())?
        .ok_or("missing operation")?;
    assert_eq!(status.operation.state, EffectState::Committed);
    assert_eq!(status.obligation.state, ObligationState::Pending);
    assert!(status.cancellation.is_none());
    owner.journal.mark_indeterminate(
        alert.operation_id(),
        TimestampNs(102),
        "fixture lost acknowledgement",
    )?;
    assert!(
        owner
            .cancel(
                &mut fixture.storage,
                &preview,
                preview.approval_digest(),
                NOW
            )
            .is_err()
    );
    assert_eq!(
        owner
            .journal
            .operation(alert.operation_id())
            .ok_or("missing operation")?
            .state,
        EffectState::Indeterminate
    );
    Ok(())
}

#[test]
fn published_request_alone_is_pending_and_exact_retry_completes_it_without_republication()
-> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let alert = alert(&fixture)?;
    let root = fixture.root().to_path_buf();
    let (cx, tree) = context(
        alert.operation_id(),
        alert.authority().deployment_root_digest(),
        PRINCIPAL,
        true,
        None,
    )?;
    let mut owner = NativeNotificationDelivery::open(&root, &cx, &tree)?;
    seed(&mut owner, &alert)?;
    let preview = owner.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?;
    let before = owner.journal.last_root();
    let interrupted: Result<(), NativeNotificationError> = fixture
        .storage
        .with_notification_cancellation(&preview, &cx, &tree, NOW, Instant::now(), || {
            Err(NativeNotificationError::Invalid(
                "fixture stops after canonical publication",
            ))
        });
    assert!(interrupted.is_err());
    assert_eq!(owner.journal.last_root(), before);
    let status = owner
        .status_with_storage(&fixture.storage, alert.operation_id())?
        .ok_or("missing operation")?;
    assert_eq!(status.operation.state, EffectState::Prepared);
    assert_eq!(status.obligation.state, ObligationState::Pending);
    assert_eq!(status.cancellation, Some(preview.clone()));
    drop(owner);
    let mut reopened = NativeNotificationDelivery::open(&root, &cx, &tree)?;
    assert_eq!(
        reopened.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?,
        preview
    );
    let result = reopened.cancel(
        &mut fixture.storage,
        &preview,
        preview.approval_digest(),
        NOW,
    )?;
    assert_eq!(
        result.disposition,
        NativeNotificationCancellationDisposition::Cancelled
    );
    let after = reopened.journal.last_root();
    assert_eq!(
        reopened
            .cancel(
                &mut fixture.storage,
                &preview,
                preview.approval_digest(),
                NOW
            )?
            .disposition,
        NativeNotificationCancellationDisposition::AlreadyCancelled
    );
    assert_eq!(reopened.journal.last_root(), after);
    Ok(())
}

#[test]
fn a_generic_journal_proof_without_canonical_request_cannot_claim_native_cancellation() -> TestResult
{
    let mut fixture = NativeAlertFixture::new()?;
    let alert = alert(&fixture)?;
    let (cx, tree) = context(
        alert.operation_id(),
        alert.authority().deployment_root_digest(),
        PRINCIPAL,
        true,
        None,
    )?;
    let mut owner = NativeNotificationDelivery::open(fixture.root(), &cx, &tree)?;
    seed(&mut owner, &alert)?;
    let preview = owner.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?;
    owner.journal.cancel(
        alert.operation_id(),
        TimestampNs(101),
        preview.evidence_digest(),
        Some(preview.reason()),
    )?;
    assert!(
        owner
            .status_with_storage(&fixture.storage, alert.operation_id())
            .is_err()
    );
    assert!(
        owner
            .preview_cancellation(&fixture.storage, alert.operation_id(), NOW)
            .is_err()
    );
    assert!(
        owner
            .cancel(
                &mut fixture.storage,
                &preview,
                preview.approval_digest(),
                NOW
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn previews_cannot_commit_and_scopes_deadlines_and_actors_remain_exact() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let alert = alert(&fixture)?;
    let root = fixture.root().to_path_buf();
    let digest = alert.authority().deployment_root_digest();
    let (read_cx, read_tree) = context(alert.operation_id(), digest, PRINCIPAL, false, None)?;
    let mut owner = NativeNotificationDelivery::open(&root, &read_cx, &read_tree)?;
    seed(&mut owner, &alert)?;
    let preview = owner.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?;
    let before = owner.journal.last_root();
    assert!(
        owner
            .cancel(
                &mut fixture.storage,
                &preview,
                preview.approval_digest(),
                NOW
            )
            .is_err()
    );
    assert_eq!(owner.journal.last_root(), before);
    drop(owner);
    let (foreign_cx, foreign_tree) = context(
        alert.operation_id(),
        digest,
        "principal:another-owner",
        true,
        None,
    )?;
    let mut foreign = NativeNotificationDelivery::open(&root, &foreign_cx, &foreign_tree)?;
    let other = foreign.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?;
    assert_ne!(other.approval_digest(), preview.approval_digest());
    assert!(
        foreign
            .cancel(
                &mut fixture.storage,
                &preview,
                preview.approval_digest(),
                NOW
            )
            .is_err()
    );
    assert_eq!(foreign.journal.last_root(), before);
    drop(foreign);
    let (expired_cx, expired_tree) = context(
        alert.operation_id(),
        digest,
        PRINCIPAL,
        true,
        Some(TimestampNs(1)),
    )?;
    let expired = NativeNotificationDelivery::open(&root, &expired_cx, &expired_tree)?;
    assert!(
        expired
            .preview_cancellation(&fixture.storage, alert.operation_id(), NOW)
            .is_err()
    );
    drop(expired);
    let wrong = OperationId::parse("op:native-alert:wrong-scope")?;
    let (wrong_cx, wrong_tree) = context(&wrong, digest, PRINCIPAL, true, None)?;
    let wrong_owner = NativeNotificationDelivery::open(&root, &wrong_cx, &wrong_tree)?;
    assert!(
        wrong_owner
            .preview_cancellation(&fixture.storage, alert.operation_id(), NOW)
            .is_err()
    );
    Ok(())
}

#[test]
fn exact_preparation_and_both_physical_pins_are_bound_and_all_dispatched_states_refuse()
-> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let alert = alert(&fixture)?;
    let (cx, tree) = context(
        alert.operation_id(),
        alert.authority().deployment_root_digest(),
        PRINCIPAL,
        true,
        None,
    )?;
    let mut owner = NativeNotificationDelivery::open(fixture.root(), &cx, &tree)?;
    seed(&mut owner, &alert)?;
    let plan = owner.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?;
    assert_eq!(
        NativeNotificationCancellationPlan::from_canonical_bytes(plan.canonical_bytes())?,
        plan
    );
    let mut trailing = plan.canonical_bytes().to_vec();
    trailing.push(0);
    assert!(NativeNotificationCancellationPlan::from_canonical_bytes(&trailing).is_err());
    let mut changed_owner = plan.owner.clone();
    changed_owner.publication_store_pin = ContentDigest::sha256(b"replacement canonical owner");
    let changed = NativeNotificationCancellationPlan::new(
        changed_owner,
        plan.prepared.clone(),
        plan.effect_authority.clone(),
        plan.effect_store_pin,
    )?;
    assert_ne!(changed.approval_digest(), plan.approval_digest());
    let changed = NativeNotificationCancellationPlan::new(
        plan.owner.clone(),
        plan.prepared.clone(),
        plan.effect_authority.clone(),
        ContentDigest::sha256(b"replacement effect owner"),
    )?;
    assert_ne!(changed.approval_digest(), plan.approval_digest());
    let mut prepared = plan.prepared.clone();
    prepared.prepared_at = TimestampNs(99);
    let changed = NativeNotificationCancellationPlan::new(
        plan.owner.clone(),
        prepared,
        plan.effect_authority.clone(),
        plan.effect_store_pin,
    )?;
    assert_ne!(changed.proof_digest(), plan.proof_digest());
    let original = owner
        .status_with_storage(&fixture.storage, alert.operation_id())?
        .ok_or("missing operation")?;
    for state in [
        EffectState::Committed,
        EffectState::AdapterAccepted,
        EffectState::Observed,
        EffectState::Verified,
        EffectState::Failed,
        EffectState::Indeterminate,
    ] {
        let mut changed = original.clone();
        changed.operation.state = state;
        assert!(plan.check_status(&changed).is_err(), "accepted {state:?}");
    }
    let mut changed = original;
    changed.operation.committed_at = Some(TimestampNs(101));
    assert!(plan.check_status(&changed).is_err());
    Ok(())
}

#[test]
fn a_copied_prepared_journal_cannot_claim_the_original_never_dispatched() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let alert = alert(&fixture)?;
    let root = fixture.root().to_path_buf();
    let (cx, tree) = context(
        alert.operation_id(),
        alert.authority().deployment_root_digest(),
        PRINCIPAL,
        true,
        None,
    )?;
    let mut owner = NativeNotificationDelivery::open(&root, &cx, &tree)?;
    seed(&mut owner, &alert)?;
    location::bind(&mut owner)?;
    let _plan = owner.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?;
    let path = root.join(crate::notification_delivery::NATIVE_NOTIFICATION_JOURNAL);
    let replacement = root.join("effects/copied-prepared-test.fssj");
    std::fs::copy(&path, &replacement)?;
    std::fs::rename(&replacement, &path)?;
    assert!(
        owner
            .preview_cancellation(&fixture.storage, alert.operation_id(), NOW)
            .is_err()
    );
    drop(owner);
    let copied = NativeNotificationDelivery::open(&root, &cx, &tree)?;
    // Exact bytes still permit read-only history inspection. The immutable custody binding
    // proves this descriptor is not the one which owned the unsent preparation.
    assert!(
        copied
            .status_with_storage(&fixture.storage, alert.operation_id())?
            .is_some()
    );
    assert!(
        copied
            .preview_cancellation(&fixture.storage, alert.operation_id(), NOW)
            .is_err()
    );
    Ok(())
}

#[test]
fn elapsed_deadline_cannot_publish_a_request_or_enter_the_journal_callback() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let alert = alert(&fixture)?;
    let root = fixture.root().to_path_buf();
    let digest = alert.authority().deployment_root_digest();
    let (cx, tree) = context(alert.operation_id(), digest, PRINCIPAL, true, None)?;
    let mut owner = NativeNotificationDelivery::open(&root, &cx, &tree)?;
    seed(&mut owner, &alert)?;
    let plan = owner.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?;
    let before = fixture.storage.projection().try_snapshot_latest()?.anchor();
    let journal = owner.journal.last_root();
    let (expired_cx, expired_tree) = context(
        alert.operation_id(),
        digest,
        PRINCIPAL,
        true,
        Some(TimestampNs(1_000_000_000)),
    )?;
    let began = Instant::now()
        .checked_sub(Duration::from_secs(2))
        .ok_or("invalid fixture clock")?;
    let mut entered = false;
    let result: Result<(), NativeNotificationError> = fixture
        .storage
        .with_notification_cancellation(&plan, &expired_cx, &expired_tree, NOW, began, || {
            entered = true;
            Ok(())
        });
    assert!(result.is_err());
    assert!(!entered);
    assert_eq!(
        fixture.storage.projection().try_snapshot_latest()?.anchor(),
        before
    );
    assert_eq!(owner.journal.last_root(), journal);
    Ok(())
}

#[test]
fn corrupted_published_request_never_authorizes_a_terminal_continuation() -> TestResult {
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};

    let mut fixture = NativeAlertFixture::new()?;
    let alert = alert(&fixture)?;
    let (cx, tree) = context(
        alert.operation_id(),
        alert.authority().deployment_root_digest(),
        PRINCIPAL,
        true,
        None,
    )?;
    let mut owner = NativeNotificationDelivery::open(fixture.root(), &cx, &tree)?;
    seed(&mut owner, &alert)?;
    let plan = owner.preview_cancellation(&fixture.storage, alert.operation_id(), NOW)?;
    let published: Result<(), NativeNotificationError> = fixture
        .storage
        .with_notification_cancellation(&plan, &cx, &tree, NOW, Instant::now(), || Ok(()));
    published?;
    let location = fixture
        .storage
        .pack_store()
        .lookup(&plan.evidence_digest())?
        .ok_or("request not indexed")?;
    let mut file = OpenOptions::new().write(true).open(
        fixture
            .storage
            .pack_store()
            .packs_dir()
            .join(location.pack_id.file_name()),
    )?;
    file.seek(SeekFrom::Start(
        location.offset + fss_pack::PACK_RECORD_HEADER_LEN as u64,
    ))?;
    file.write_all(&[0xff])?;
    file.sync_all()?;
    let before = owner.journal.last_root();
    assert!(
        owner
            .status_with_storage(&fixture.storage, alert.operation_id())
            .is_err()
    );
    assert!(
        owner
            .cancel(&mut fixture.storage, &plan, plan.approval_digest(), NOW)
            .is_err()
    );
    assert_eq!(owner.journal.last_root(), before);
    assert_eq!(
        owner
            .journal
            .operation(alert.operation_id())
            .ok_or("missing operation")?
            .state,
        EffectState::Prepared
    );
    Ok(())
}
