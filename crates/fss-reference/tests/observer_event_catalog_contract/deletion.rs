#![forbid(unsafe_code)]
//! Real retained declarations precede deletion. No external provider is contacted.

use super::*;
use fss_reference::deletion::{
    CommitOutcome, DeletionError, DeletionIndex, STAGE_DELETION_RECORD_APPENDED, commit_deletion,
    plan_deletion,
};

const PRINCIPAL: &str = "principal:observer-delete";

fn accepted(
    deployment: &ReferenceDeployment,
    receipt: &ObserverBeatReceipt,
) -> TestResult<RetainedObserverEvent> {
    record(
        deployment,
        RetainedObserverEventKind::BeatAccepted(RetainedObserverBeatMetadata::from_receipt(
            receipt,
        )?),
        20,
    )
}

#[test]
fn egress_is_sealed_before_deletion_and_survives_resume() -> TestResult {
    let root = directory("observer-egress")?;
    let writer = cx("observer-egress")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let import =
        fss_reference::FileIngestAdapter::ingest(support::request()?, &writer, &mut deployment)?;
    assert_eq!(import.chunk_count, 1);
    let old = plan_deletion(&deployment, import.import_identity, &writer)?;
    let mut receipt = beat()?;
    receipt.source_frame_digest = import.input_sha256;
    let event = accepted(&deployment, &receipt)?;
    let target = event.digest()?;
    retain(&mut deployment, &[event], &writer)?;
    let other = accepted(&deployment, &beat()?)?;
    let survivor = other.digest()?;
    retain(&mut deployment, &[other], &writer)?;
    let before = snapshot(&root)?;
    let plan = plan_deletion(&deployment, import.import_identity, &writer)?;
    assert!(plan.blockers.is_empty(), "{:?}", plan.blockers);
    assert_eq!(
        plan,
        plan_deletion(&deployment, import.import_identity, &writer)?
    );
    assert_ne!(old.digest()?, plan.digest()?);
    assert!(matches!(
        commit_deletion(
            &mut deployment,
            old.digest()?,
            old.approval_digest(PRINCIPAL)?,
            PRINCIPAL,
            &writer
        ),
        Err(DeletionError::StalePlan(_))
    ));
    assert_eq!(snapshot(&root)?, before);
    let findings: Vec<_> = plan
        .unknown_copies
        .iter()
        .filter(|finding| finding.kind == "external_observer_egress")
        .collect();
    assert_eq!(
        findings.len(),
        1,
        "unknown={:?}, removed_source={}, removed_receipt={}",
        plan.unknown_copies,
        plan.deleted_set().contains(&import.input_sha256),
        plan.deleted_set().contains(&target)
    );
    let finding = findings[0];
    assert_eq!(finding.subject, target.to_text());
    for term in [
        "provider_id=provider:fixture",
        "session_id=session:before-reset",
        "memory_epoch=1",
        "provider_logging_opt_out_requested=true",
        "provider_retention_contract=external_opt_out_requested_no_zdr",
        "endpoint=not_retained",
        "provider_log_id=not_retained",
    ] {
        assert!(finding.detail.contains(term), "missing {term}");
    }
    for private in [
        PRIVATE_ANSWER,
        "provider-secret-log-id",
        "transcript-not-opened",
    ] {
        assert!(!String::from_utf8_lossy(&plan.canonical_bytes()?).contains(private));
    }
    assert!(plan.deleted_set().contains(&import.input_sha256));
    assert!(plan.deleted_set().contains(&target));
    assert!(!plan.deleted_set().contains(&survivor));
    let digest = plan.digest()?;
    let approval = plan.approval_digest(PRINCIPAL)?;
    writer.set_cancel_at_checkpoint_occurrence(STAGE_DELETION_RECORD_APPENDED, 1);
    assert!(matches!(
        commit_deletion(&mut deployment, digest, approval, PRINCIPAL, &writer),
        Err(DeletionError::Cancelled {
            stage: STAGE_DELETION_RECORD_APPENDED
        })
    ));
    drop(deployment);
    writer.drain_and_finalize();

    // Read from a fresh owner while the approved bytes still exist. Neither
    // catalog may rediscover the withdrawn receipt or drop the unrelated beat.
    let cut = snapshot(&root)?;
    assert_withdrawn(&root, survivor, target, false)?;
    assert_eq!(snapshot(&root)?, cut);
    let resume = cx("observer-resume")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &resume)?;
    let index = DeletionIndex::read(&deployment)?;
    let entry = index.object(target).ok_or("no durable withdrawal")?;
    assert!(!entry.is_complete());
    assert_eq!(entry.plan.unknown_copies, plan.unknown_copies);
    assert!(deployment.publisher().object_name_present(target));
    let applied = commit_deletion(&mut deployment, digest, approval, PRINCIPAL, &resume)?;
    assert_eq!(applied.outcome, CommitOutcome::Resumed);
    assert_eq!(applied.completion.not_proven, plan.unknown_copies);
    for removed in [target, import.input_sha256] {
        assert!(!deployment.publisher().object_name_present(removed));
    }
    assert!(deployment.publisher().object_name_present(survivor));
    let after = snapshot(&root)?;
    let again = commit_deletion(&mut deployment, digest, approval, PRINCIPAL, &resume)?;
    assert_eq!(again.outcome, CommitOutcome::AlreadyComplete);
    assert_eq!(again.completion, applied.completion);
    drop(deployment);
    resume.drain_and_finalize();
    assert_withdrawn(&root, survivor, target, true)?;
    assert_eq!(snapshot(&root)?, after);
    Ok(())
}

fn assert_withdrawn(
    root: &Path,
    survivor: ContentDigest,
    target: ContentDigest,
    complete: bool,
) -> TestResult {
    use fss_reference::RetainedSource;
    use fss_reference::agent_orient::{OrientLimits, OrientRequest, orient_deployment};
    use fss_reference::retained_source::ImmutableRetainedSource;

    let req = request()?;
    let read = reader(root, &req)?;
    let limits = ReportCatalogLimits::default();
    let source = ImmutableRetainedSource::open(root, limits.read, &read)?;
    assert!(source.snapshot().deletions.object(target).is_some());
    for view in [
        fss_core::AgentView::Brief,
        fss_core::AgentView::EpistemicMap,
    ] {
        let orient = orient_deployment(
            source.snapshot(),
            &OrientRequest {
                view,
                principal: req.principal.clone(),
                budget_tokens: None,
            },
            &OrientLimits::default(),
        )?;
        let warnings = orient.warnings.join(" ");
        assert_eq!(
            warnings.contains("unlinked from local custody"),
            complete,
            "{warnings}"
        );
        assert_eq!(
            warnings.contains("cleanup pending"),
            !complete,
            "{warnings}"
        );
        assert!(
            warnings.contains("1 off-host observer receipt"),
            "{warnings}"
        );
        assert!(!warnings.contains("provider:fixture"));
        assert!(!warnings.contains("session:before-reset"));
    }
    let kept = source.read_object_bounded(survivor, 256 * 1024)?;
    assert_eq!(ContentDigest::sha256(&kept), survivor);
    assert!(matches!(
        source.read_object_bounded(target, 256 * 1024),
        Err(fss_reference::ingest::FileIngestError::CorruptSegment { detail })
            if detail == "retained object has committed deletion authority"
    ));
    drop(source);
    let page = query_observer_catalog_window(root, &req, limits, &read, &|| false)?;
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0].record_digest, survivor);
    let legacy = query_report_catalog(root, &req, limits, &read, &|| false)?;
    assert_eq!(legacy.rows, page.rows);
    for result in [legacy, page] {
        assert_eq!((result.scanned_reports, result.matched_reports), (1, 1));
        let view = result.epistemic();
        assert!(
            view.propositions
                .iter()
                .any(|p| p.statement.contains("1 observer beat withdrawn"))
        );
        assert!(!format!("{view:?}").contains(&target.to_text()));
    }
    read.drain_and_finalize();
    Ok(())
}

#[test]
fn a_coalesced_unrelated_beat_blocks_collateral_deletion() -> TestResult {
    let root = directory("observer-mixed")?;
    let writer = cx("observer-mixed")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let import =
        fss_reference::FileIngestAdapter::ingest(support::request()?, &writer, &mut deployment)?;
    let mut receipt = beat()?;
    receipt.source_frame_digest = import.input_sha256;
    let target = accepted(&deployment, &receipt)?;
    let other = accepted(&deployment, &beat()?)?;
    let expected = target.digest()?.to_text();
    let unrelated = other.digest()?;
    retain(&mut deployment, &[target, other], &writer)?;
    let before = snapshot(&root)?;
    let plan = plan_deletion(&deployment, import.import_identity, &writer)?;
    assert!(!plan.deleted_set().contains(&unrelated));
    assert!(
        plan.blockers
            .iter()
            .any(|f| f.kind == "shared_observer_batch")
    );
    let subjects: Vec<_> = plan
        .unknown_copies
        .iter()
        .filter(|f| f.kind == "external_observer_egress")
        .map(|f| &f.subject)
        .collect();
    assert_eq!(subjects, [&expected]);
    assert!(matches!(
        commit_deletion(
            &mut deployment,
            plan.digest()?,
            plan.approval_digest(PRINCIPAL)?,
            PRINCIPAL,
            &writer
        ),
        Err(DeletionError::Blocked(_))
    ));
    assert_eq!(snapshot(&root)?, before);
    drop(deployment);
    writer.drain_and_finalize();
    Ok(())
}

#[test]
fn execution_boundary_and_exact_source_determine_residuals() -> TestResult {
    let root = directory("observer-tiers")?;
    let writer = cx("observer-tiers")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let import =
        fss_reference::FileIngestAdapter::ingest(support::request()?, &writer, &mut deployment)?;
    let mut records = Vec::new();
    for (tier, retention) in [
        (
            ObserverExecutionTier::LocalPureRustFmpk,
            ProviderRetentionClass::LocalInProcessNone,
        ),
        (
            ObserverExecutionTier::OwnerHostedLanSidecar,
            ProviderRetentionClass::OwnerLanNoThirdParty,
        ),
        (
            ObserverExecutionTier::ExternalCloudApi,
            ProviderRetentionClass::ExternalContractualZdr,
        ),
        (
            ObserverExecutionTier::ExternalCloudApi,
            ProviderRetentionClass::ExternalLoggingEnabled,
        ),
    ] {
        let mut receipt = beat()?;
        receipt.source_frame_digest = import.input_sha256;
        receipt.lineage.tier = tier;
        receipt.provenance = tier.provenance_class();
        receipt.provider_retention_contract = retention;
        receipt.provider_logging_opt_out_requested =
            retention != ProviderRetentionClass::ExternalLoggingEnabled;
        records.push(accepted(&deployment, &receipt)?);
    }
    let digests = retain(&mut deployment, &records, &writer)?;
    let before = snapshot(&root)?;
    let plan = plan_deletion(&deployment, import.import_identity, &writer)?;
    assert!(plan.blockers.is_empty(), "{:?}", plan.blockers);
    for digest in &digests {
        assert!(plan.deleted_set().contains(digest));
    }
    let egress: Vec<_> = plan
        .unknown_copies
        .iter()
        .filter(|f| f.kind == "external_observer_egress")
        .collect();
    assert_eq!(egress.len(), 2);
    for digest in &digests[2..] {
        assert!(egress.iter().any(|f| f.subject == digest.to_text()));
    }
    assert!(
        plan.unknown_copies
            .iter()
            .any(|f| f.kind == "owner_lan_observer" && f.subject == digests[1].to_text())
    );
    assert!(
        !plan
            .unknown_copies
            .iter()
            .any(|f| f.subject == digests[0].to_text())
    );
    assert_eq!(snapshot(&root)?, before);
    drop(deployment);
    writer.drain_and_finalize();
    Ok(())
}

#[test]
fn foreign_basis_cannot_authorize_a_deletion_edge() -> TestResult {
    let root = directory("observer-basis-deletion")?;
    let writer = cx("observer-basis-deletion")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let import =
        fss_reference::FileIngestAdapter::ingest(support::request()?, &writer, &mut deployment)?;
    let mut receipt = beat()?;
    receipt.source_frame_digest = import.input_sha256;
    let mut event = accepted(&deployment, &receipt)?;
    event.evidence_basis.history_root = ContentDigest::sha256(b"foreign-prefix");
    retain(&mut deployment, &[event], &writer)?;
    let before = snapshot(&root)?;
    assert!(matches!(
        plan_deletion(&deployment, import.import_identity, &writer),
        Err(DeletionError::RecordMismatch)
    ));
    assert_eq!(snapshot(&root)?, before);
    drop(deployment);
    writer.drain_and_finalize();
    Ok(())
}

#[test]
fn an_active_hold_keeps_source_and_beat_then_release_requires_fresh_approval() -> TestResult {
    use fss_reference::deletion::holds::{
        CAP_HOLD_COMMIT, CAP_HOLD_PREPARE, HoldRequest, HoldState, commit_hold, preview_hold,
    };
    let root = directory("observer-held")?;
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:observer-hold".into(),
        operation_id: OperationId::parse("operation:observer-hold")?,
        principal: PRINCIPAL.into(),
        capabilities: ["ADP-REPLAY-001", CAP_HOLD_PREPARE, CAP_HOLD_COMMIT]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        deadline: None,
        priority: 10,
        budgets: fss_core::BudgetVector::builder()
            .bytes(64 * 1024 * 1024)
            .storage_operations(8192)
            .build()?,
        privacy_scope: "privacy:test".into(),
        retention_scope: "retention:test".into(),
        anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
        generation: 1,
    })?;
    let writer = ReplayCx::from_context_authority(&authority, root.clone())?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let import =
        fss_reference::FileIngestAdapter::ingest(support::request()?, &writer, &mut deployment)?;
    let mut receipt = beat()?;
    receipt.source_frame_digest = import.input_sha256;
    receipt.lineage.provider_id = "https://private.example/token".to_owned();
    let target = accepted(&deployment, &receipt)?;
    let digest = target.digest()?;
    retain(&mut deployment, &[target], &writer)?;
    let proposed = plan_deletion(&deployment, import.import_identity, &writer)?;
    let hold = |deployment: &mut ReferenceDeployment, state| -> TestResult {
        let request = HoldRequest {
            hold_id: "hold-observer".into(),
            import_identity: import.import_identity,
            state,
            reason: "Synthetic incident review".into(),
        };
        let approval = preview_hold(deployment, &request, &authority, &writer)?
            .record
            .approval();
        commit_hold(deployment, &request, approval, &authority, &writer)?;
        Ok(())
    };
    hold(&mut deployment, HoldState::Held)?;
    let held = plan_deletion(&deployment, import.import_identity, &writer)?;
    assert!(held.blockers.iter().any(|b| b.kind == "evidence_hold"));
    assert!(
        held.unknown_copies
            .iter()
            .any(|f| f.kind == "external_observer_egress")
    );
    assert!(!String::from_utf8_lossy(&held.canonical_bytes()?).contains("private.example"));
    let before = snapshot(&root)?;
    for plan in [&proposed, &held] {
        let refusal = commit_deletion(
            &mut deployment,
            plan.digest()?,
            plan.approval_digest(PRINCIPAL)?,
            PRINCIPAL,
            &writer,
        );
        if plan == &held {
            assert!(matches!(refusal, Err(DeletionError::Blocked(_))));
        } else {
            assert!(matches!(refusal, Err(DeletionError::StalePlan(_))));
        }
    }
    assert_eq!(snapshot(&root)?, before);
    hold(&mut deployment, HoldState::Released)?;
    let fresh = plan_deletion(&deployment, import.import_identity, &writer)?;
    assert!(fresh.blockers.is_empty());
    assert_ne!(
        fresh.approval_digest(PRINCIPAL)?,
        proposed.approval_digest(PRINCIPAL)?
    );
    let result = commit_deletion(
        &mut deployment,
        fresh.digest()?,
        fresh.approval_digest(PRINCIPAL)?,
        PRINCIPAL,
        &writer,
    )?;
    assert_eq!(result.completion.not_proven, held.unknown_copies);
    assert!(!deployment.publisher().object_name_present(digest));
    assert!(
        !deployment
            .publisher()
            .object_name_present(import.input_sha256)
    );
    drop(deployment);
    writer.drain_and_finalize();
    Ok(())
}

#[test]
fn shared_source_content_does_not_transfer_ownership_to_an_observer() -> TestResult {
    let root = directory("observer-shared")?;
    let writer = cx("observer-shared")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let first =
        fss_reference::FileIngestAdapter::ingest(support::request()?, &writer, &mut deployment)?;
    let mut input = support::request()?;
    input.sensor_id = SensorId::parse("sensor:other-source")?;
    let other = fss_reference::FileIngestAdapter::ingest(input, &writer, &mut deployment)?;
    assert_ne!(first.import_identity, other.import_identity);
    assert_eq!(first.input_sha256, other.input_sha256);
    let mut receipt = beat()?;
    receipt.source_frame_digest = first.input_sha256;
    let target = accepted(&deployment, &receipt)?;
    let digest = target.digest()?;
    retain(&mut deployment, &[target], &writer)?;
    let before = snapshot(&root)?;
    let plan = plan_deletion(&deployment, first.import_identity, &writer)?;
    assert!(
        plan.unknown_copies
            .iter()
            .any(|f| f.kind == "external_observer_egress" && f.subject == digest.to_text())
    );
    assert!(
        plan.retained
            .iter()
            .any(|item| item.digest == first.input_sha256
                && item.reason == "shared_with_retained_authority")
    );
    assert!(!plan.deleted_set().contains(&digest));
    assert!(!plan.deleted_set().contains(&first.input_sha256));
    assert_eq!(snapshot(&root)?, before);
    drop(deployment);
    writer.drain_and_finalize();
    Ok(())
}

#[test]
fn a_coalesced_reset_cannot_be_consumed_as_disposable_beat_metadata() -> TestResult {
    let root = directory("observer-reset-hold")?;
    let writer = cx("observer-reset-hold")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let import =
        fss_reference::FileIngestAdapter::ingest(support::request()?, &writer, &mut deployment)?;
    let mut receipt = beat()?;
    receipt.source_frame_digest = import.input_sha256;
    let target = accepted(&deployment, &receipt)?;
    let reset = record(
        &deployment,
        RetainedObserverEventKind::CameraReset {
            sensor_id: sensor()?,
            reason: ObserverResetReason::PrivacyMaskChanged,
            memory_epoch: 2,
            mask_epoch: 3,
        },
        30,
    )?;
    let digests = retain(&mut deployment, &[target, reset], &writer)?;
    let before = snapshot(&root)?;
    let plan = plan_deletion(&deployment, import.import_identity, &writer)?;
    assert!(
        plan.blockers
            .iter()
            .any(|b| b.kind == "shared_observer_batch")
    );
    assert!(
        digests
            .iter()
            .all(|digest| !plan.deleted_set().contains(digest))
    );
    assert!(matches!(
        commit_deletion(
            &mut deployment,
            plan.digest()?,
            plan.approval_digest(PRINCIPAL)?,
            PRINCIPAL,
            &writer
        ),
        Err(DeletionError::Blocked(_))
    ));
    assert_eq!(snapshot(&root)?, before);
    drop(deployment);
    writer.drain_and_finalize();
    Ok(())
}
