#![forbid(unsafe_code)]
//! Real retained declarations precede deletion. No external provider is contacted.

use super::*;
use fss_core::semantic_observer::{
    MAX_OBSERVER_OUTCOMES_FILE_BYTES, OBSERVER_OUTCOMES_FILENAME,
    OBSERVER_OUTCOMES_STAGING_FILENAME, ObserverOutcomeKind, ObserverOutcomeLedger,
    ObserverOutcomeRecord, ObserverOutcomeStageRecord, ObserverTranscriptDisposition,
};
use fss_reference::deletion::{
    CommitOutcome, DeletionError, DeletionIndex, STAGE_DELETION_RECORD_APPENDED, commit_deletion,
    plan_deletion,
};

const PRINCIPAL: &str = "principal:observer-delete";

fn journal_beat(
    deployment: &ReferenceDeployment,
    source: ContentDigest,
) -> TestResult<ObserverOutcomeRecord> {
    let anchor = deployment.current_anchor();
    Ok(ObserverOutcomeRecord {
        record_seq: 1,
        recorded_at_ns: 10,
        kind: ObserverOutcomeKind::BeatDerived,
        idempotency_key: "beat:private-before-reset".to_owned(),
        sensor_id: sensor()?,
        source_frame_digest: Some(source),
        stream_generation: Some(1),
        world_id: "world:observer:sensor:front".to_owned(),
        case_id: None,
        case_witness_digest: None,
        provider_id: Some("provider:private".to_owned()),
        session_id: "obs:private".to_owned(),
        memory_epoch: 1,
        mask_epoch: 1,
        question_epoch: 1,
        beat_seq: 1,
        mask_binding_digest: ContentDigest::sha256(b"mask"),
        provenance: ProvenanceClass::Derived,
        knowledge_state: KnowledgeState::Estimated,
        budget_rung: 0,
        cost_micro_usd: 0,
        input_tokens: 10,
        output_tokens: 2,
        reasoning_tokens_unbilled: 0,
        receipt_digest: Some(ContentDigest::sha256(b"observer receipt")),
        transcript_disposition: ObserverTranscriptDisposition::default_omission(),
        shared_provenance_domain: "observer:shared:sensor:front".to_owned(),
        anchor_commit_sequence: anchor.commit_sequence,
        anchor_state_root: anchor.state_root,
        linked_event_id: None,
        summary_tag: PRIVATE_ANSWER.to_owned(),
        observer_recommended_action: None,
        terminal_disposition: false,
        invalidator: None,
        plane_locks: ObserverPlaneLocks::all_locked(),
    })
}

fn write_journal(
    root: &Path,
    record: ObserverOutcomeRecord,
    legacy: bool,
    allow: bool,
) -> TestResult<Vec<u8>> {
    let mut ledger = ObserverOutcomeLedger::new();
    ledger.set_authorized_principals(if allow {
        vec![request()?.principal.as_str().to_owned()]
    } else {
        Vec::new()
    })?;
    ledger.append_record(record)?;
    let bytes = if legacy {
        ledger.rollback_to_v1_checked()?
    } else {
        ledger.encode_v2_framed()?
    };
    std::fs::create_dir_all(root.join("state"))?;
    std::fs::write(root.join("state").join(OBSERVER_OUTCOMES_FILENAME), &bytes)?;
    Ok(bytes)
}

#[test]
fn journal_only_outcomes_bind_rights_and_survive_interrupted_withdrawal() -> TestResult {
    for legacy in [true, false] {
        let root = directory("observer-journal")?;
        let writer = cx("observer-journal")?;
        let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
        let import = fss_reference::FileIngestAdapter::ingest(
            support::request()?,
            &writer,
            &mut deployment,
        )?;
        let id = import.import_identity;
        let baseline = plan_deletion(&deployment, id, &writer)?;
        let other = journal_beat(&deployment, ContentDigest::sha256(b"unrelated"))?;
        write_journal(&root, other, legacy, true)?;
        assert_eq!(baseline, plan_deletion(&deployment, id, &writer)?);
        let record = journal_beat(&deployment, import.input_sha256)?;
        let bytes = write_journal(&root, record.clone(), legacy, true)?;
        let plan = plan_deletion(&deployment, id, &writer)?;
        assert!(plan.blockers.is_empty());
        let found: Vec<_> = plan
            .unknown_copies
            .iter()
            .filter(|f| f.kind == "observer_outcome_journal")
            .collect();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].subject, record.record_digest().to_text());
        for term in [
            ContentDigest::sha256(&bytes).to_text(),
            format!("bytes={}", bytes.len()),
            import.input_sha256.to_text(),
            "remote_erasure=not_proven".to_owned(),
            "transcript=explicit_omission".to_owned(),
        ] {
            assert!(found[0].detail.contains(&term), "missing {term}");
        }
        for private in [
            PRIVATE_ANSWER,
            "provider:private",
            "obs:private",
            "private-before-reset",
        ] {
            assert!(!String::from_utf8_lossy(&plan.canonical_bytes()?).contains(private));
        }
        let revoked = write_journal(&root, record, legacy, false)?;
        let before = snapshot(&root)?;
        assert!(matches!(
            commit_deletion(
                &mut deployment,
                plan.digest()?,
                plan.approval_digest(PRINCIPAL)?,
                PRINCIPAL,
                &writer
            ),
            Err(DeletionError::StalePlan(_))
        ));
        assert_eq!(snapshot(&root)?, before);
        let rechecked = plan_deletion(&deployment, id, &writer)?;
        assert_ne!(plan.digest()?, rechecked.digest()?);
        writer.set_cancel_at_checkpoint_occurrence(STAGE_DELETION_RECORD_APPENDED, 1);
        assert!(matches!(
            commit_deletion(
                &mut deployment,
                rechecked.digest()?,
                rechecked.approval_digest(PRINCIPAL)?,
                PRINCIPAL,
                &writer
            ),
            Err(DeletionError::Cancelled {
                stage: STAGE_DELETION_RECORD_APPENDED
            })
        ));
        drop(deployment);
        writer.drain_and_finalize();
        let fresh = cx("observer-journal-fresh")?;
        let deployment = ReferenceDeployment::open(&root, SITE, &fresh)?;
        let index = DeletionIndex::read(&deployment)?;
        let entry = index
            .object(import.input_sha256)
            .ok_or("missing withdrawal")?;
        assert!(!entry.is_complete());
        assert_eq!(entry.plan.unknown_copies, rechecked.unknown_copies);
        assert!(
            deployment
                .publisher()
                .object_name_present(import.input_sha256)
        );
        assert_eq!(
            std::fs::read(root.join("state").join(OBSERVER_OUTCOMES_FILENAME))?,
            revoked
        );
        drop(deployment);
        fresh.drain_and_finalize();
    }
    Ok(())
}

#[test]
fn journal_sealed_and_pending_outcomes_block_without_disclosing_or_touching_content() -> TestResult
{
    let root = directory("observer-sealed")?;
    let writer = cx("observer-sealed")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let import =
        fss_reference::FileIngestAdapter::ingest(support::request()?, &writer, &mut deployment)?;
    let mut record = journal_beat(&deployment, import.input_sha256)?;
    let sealed = ContentDigest::sha256(b"unopened-sealed-capsule");
    record.transcript_disposition = ObserverTranscriptDisposition::SealedCapsule(sealed);
    write_journal(&root, record.clone(), false, true)?;
    let stage = ObserverOutcomeStageRecord {
        staged_at_ns: 11,
        kind: record.kind,
        idempotency_key: "beat:private-pending".to_owned(),
        sensor_id: sensor()?,
        source_frame_digest: record.source_frame_digest,
        session_id: record.session_id,
        memory_epoch: 1,
        mask_epoch: 1,
        beat_seq: 2,
        pre_commit_sequence: record.anchor_commit_sequence,
        receipt_digest: None,
    };
    let bytes = stage.encode_framed()?;
    std::fs::write(
        root.join("state").join(OBSERVER_OUTCOMES_STAGING_FILENAME),
        &bytes,
    )?;
    let before = snapshot(&root)?;
    let plan = plan_deletion(&deployment, import.import_identity, &writer)?;
    for (kind, subject) in [
        ("sealed_observer_transcript", sealed),
        ("pending_observer_outcome", ContentDigest::sha256(&bytes)),
    ] {
        assert!(
            plan.blockers
                .iter()
                .any(|f| f.kind == kind && f.subject == subject.to_text()),
            "missing {kind}"
        );
    }
    for private in [
        PRIVATE_ANSWER,
        "provider:private",
        "obs:private",
        "private-pending",
    ] {
        assert!(!String::from_utf8_lossy(&plan.canonical_bytes()?).contains(private));
    }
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
fn journal_inventory_refuses_unverifiable_authority() -> TestResult {
    let root = directory("observer-unreadable")?;
    let writer = cx("observer-unreadable")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let import =
        fss_reference::FileIngestAdapter::ingest(support::request()?, &writer, &mut deployment)?;
    let mut wrong = journal_beat(&deployment, import.input_sha256)?;
    wrong.anchor_state_root = ContentDigest::sha256(b"wrong-root");
    let bytes = write_journal(&root, wrong, false, true)?;
    let path = root.join("state").join(OBSERVER_OUTCOMES_FILENAME);
    for invalid in [
        bytes,
        vec![0; 3],
        vec![0; MAX_OBSERVER_OUTCOMES_FILE_BYTES + 1],
    ] {
        std::fs::write(&path, invalid)?;
        assert!(matches!(
            plan_deletion(&deployment, import.import_identity, &writer),
            Err(DeletionError::RecordMismatch)
        ));
    }
    #[cfg(unix)]
    {
        let valid = journal_beat(&deployment, import.input_sha256)?;
        write_journal(&root, valid, false, true)?;
        std::os::unix::fs::symlink(
            &path,
            root.join("state").join(OBSERVER_OUTCOMES_STAGING_FILENAME),
        )?;
        assert!(matches!(
            plan_deletion(&deployment, import.import_identity, &writer),
            Err(DeletionError::RecordMismatch)
        ));
    }
    drop(deployment);
    writer.drain_and_finalize();
    Ok(())
}

fn check_journal_view(
    snap: &fss_reference::agent_orient::DeploymentSnapshot,
    withdrawn: bool,
) -> TestResult {
    use fss_reference::agent_orient::{OrientLimits, OrientRequest, orient_deployment};
    for principal in [
        request()?.principal,
        PrincipalId::parse("principal:without-detail")?,
    ] {
        let authorized = principal == request()?.principal;
        for view in [
            fss_core::AgentView::Brief,
            fss_core::AgentView::EpistemicMap,
        ] {
            let orientation = orient_deployment(
                snap,
                &OrientRequest {
                    view,
                    principal: principal.clone(),
                    budget_tokens: None,
                },
                &OrientLimits::default(),
            )?;
            let cells = &orientation.capsule().frame.knowledge_cells;
            let beat = cells
                .iter()
                .find(|c| c.claim_id() == "claim:observer:sensor:front:s1")
                .ok_or("observer cell missing")?;
            let visible = authorized && !withdrawn;
            assert_eq!(
                cells
                    .iter()
                    .any(|c| c.disclosable_statement().contains(PRIVATE_ANSWER)),
                visible
            );
            if !visible {
                assert_eq!(beat.knowledge_state(), KnowledgeState::Redacted);
                assert!(beat.evidence_digests().is_empty());
            }
            let warning = orientation.warnings.join(" ");
            assert_eq!(warning.contains("retained observer outcome"), withdrawn);
            for private in [PRIVATE_ANSWER, "provider:private", "obs:private"] {
                assert!(!warning.contains(private));
            }
        }
    }
    Ok(())
}

#[test]
fn journal_withdrawal_revalidates_old_positions_and_refuses_additional_copies() -> TestResult {
    use fss_reference::agent_orient::{DeploymentHistory, OrientLimits};
    for linked in [false, true] {
        let root = directory("observer-reconcile")?;
        let writer = cx("observer-reconcile")?;
        let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
        let import = fss_reference::FileIngestAdapter::ingest(
            support::request()?,
            &writer,
            &mut deployment,
        )?;
        let mut record = journal_beat(&deployment, import.input_sha256)?;
        if !linked {
            record.source_frame_digest = None;
        }
        write_journal(&root, record.clone(), false, true)?;
        let history = DeploymentHistory::read(&root, &OrientLimits::default())?;
        let prior = history.head();
        check_journal_view(&history.snapshot_at(prior)?, false)?;
        let stop = cx("observer-stop")?;
        use fss_reference::deletion::STAGE_DELETION_OBSERVER;
        stop.set_cancel_at_checkpoint_occurrence(STAGE_DELETION_OBSERVER, 2);
        let before = snapshot(&root)?;
        assert!(matches!(
            plan_deletion(&deployment, import.import_identity, &stop),
            Err(DeletionError::Cancelled {
                stage: STAGE_DELETION_OBSERVER
            })
        ));
        assert_eq!(snapshot(&root)?, before);
        stop.drain_and_finalize();
        let plan = plan_deletion(&deployment, import.import_identity, &writer)?;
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
        assert!(history.snapshot_at(prior).is_err());
        let fresh = DeploymentHistory::read(&root, &OrientLimits::default())?;
        for pos in [prior, fresh.head()] {
            check_journal_view(&fresh.snapshot_at(pos)?, true)?;
        }
        let resume = cx("observer-late")?;
        let mut deployment = ReferenceDeployment::open(&root, SITE, &resume)?;
        record.beat_seq = 2;
        record.idempotency_key = "beat:late".to_owned();
        write_journal(&root, record, false, false)?;
        let before = snapshot(&root)?;
        assert!(matches!(
            commit_deletion(&mut deployment, digest, approval, PRINCIPAL, &resume),
            Err(DeletionError::Incomplete { .. })
        ));
        assert_eq!(snapshot(&root)?, before);
        assert!(
            deployment
                .publisher()
                .object_name_present(import.input_sha256)
        );
        drop(deployment);
        resume.drain_and_finalize();
    }
    Ok(())
}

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
