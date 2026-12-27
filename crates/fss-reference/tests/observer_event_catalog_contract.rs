#![forbid(unsafe_code)]
//! Observer outcomes share native metadata discovery, exact continuation and current invalidation.

#[allow(dead_code)]
#[path = "support/import_integrity.rs"]
mod support;

#[path = "observer_event_catalog_contract/window_digests.rs"]
mod window_digests;

#[path = "observer_event_catalog_contract/deletion.rs"]
mod deletion;

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use fss_core::{
    BatchId, BoundAnswer, CanonicalEncode, CanonicalEncoder, CaptureInterval, ClockBasis,
    ContentDigest, ContextAuthority, EvidenceDelta, KnowledgeState, LedgerAnchor, ObjectId,
    ObserverAnswerValue, ObserverBeatReceipt, ObserverExecutionTier, ObserverLineage,
    ObserverPlaneLocks, ObserverResetReason, OperationId, Plane, PrincipalId, ProvenanceClass,
    ProviderRetentionClass, RootAuthoritySpec, RuntimeGrant, SensorId, TimestampNs,
};
use fss_projection_store::{HistoryChainMode, ProjectionAnchor};
use fss_reference::agent_follow::AnchorToken;
use fss_reference::agent_report_catalog::{
    MAX_REPORT_CATALOG_REPORTS, ObserverCatalogCurrentness, ObserverCatalogGap, ReportCatalogError,
    ReportCatalogFamily, ReportCatalogFilter, ReportCatalogLimits, ReportCatalogRequest,
    query_observer_catalog_window, query_report_catalog,
};
use fss_reference::ingest::privacy_mask::{
    PrivacyMaskPolicy, binding_digest, declare_mask, preview_mask,
};
use fss_reference::observer_cognition::retained::{
    OBSERVER_EVENT_DOMAIN, OBSERVER_EVENT_FAMILY, RetainedObserverBeatMetadata,
    RetainedObserverEvent, RetainedObserverEventKind,
};
use fss_reference::{ReferenceDeployment, ReplayCx};
use support::{TestResult, cx, directory, snapshot};

const SITE: &str = "site:observer-catalog-contract";
const PRIVATE_ANSWER: &str = "provider-private-answer-never-return-this";

fn sensor() -> TestResult<SensorId> {
    Ok(SensorId::parse("sensor:front")?)
}

fn basis(deployment: &ReferenceDeployment) -> TestResult<ProjectionAnchor> {
    let mode = HistoryChainMode::V2MerkleEpoch;
    let mut result = ProjectionAnchor::genesis(&LedgerAnchor::genesis(SITE), mode)?;
    for batch in deployment.ledger().batches() {
        result = ProjectionAnchor {
            commit_sequence: batch.new_anchor.commit_sequence,
            authority_root: batch.new_anchor.state_root,
            history_root: mode.successor_root(
                result.history_root,
                batch.new_anchor.commit_sequence,
                batch.batch_digest,
                &batch.new_anchor,
            )?,
            high_water_digest: batch.batch_digest,
        };
    }
    Ok(result)
}

fn record(
    deployment: &ReferenceDeployment,
    event: RetainedObserverEventKind,
    recorded_at: i128,
) -> TestResult<RetainedObserverEvent> {
    Ok(RetainedObserverEvent {
        site_id: SITE.to_owned(),
        daemon_id: "daemon:observer-catalog".to_owned(),
        evidence_basis: basis(deployment)?,
        recorded_at_ns: TimestampNs(recorded_at),
        event,
    })
}

fn beat() -> TestResult<ObserverBeatReceipt> {
    Ok(ObserverBeatReceipt {
        session_id: "session:before-reset".to_owned(),
        memory_epoch: 1,
        question_epoch: 2,
        beat_seq: 3,
        sensor_id: sensor()?,
        frame_anchor_start: 10,
        frame_anchor_end: 11,
        source_frame_digest: ContentDigest::sha256(b"source-not-opened-by-metadata-reader"),
        redaction_receipt_digest: ContentDigest::sha256(b"lazy-firewall-proof-not-reconstructed"),
        mask_binding_digest: binding_digest(None),
        egress_extra_mask_digest: ContentDigest::sha256(b"extra-mask"),
        osd_ignore_digest: ContentDigest::sha256(b"osd"),
        question_contract_digest: ContentDigest::sha256(b"question-contract"),
        lineage: ObserverLineage {
            tier: ObserverExecutionTier::ExternalCloudApi,
            provider_id: "provider:fixture".to_owned(),
            requested_model: "model-v1".to_owned(),
            resolved_model: "model-v1".to_owned(),
            model_family: "family-v1".to_owned(),
            backbone_family: "backbone-v1".to_owned(),
            training_lineage: "training-v1".to_owned(),
            preprocess_id: "preprocess-v1".to_owned(),
            license_id: "fixture-terms".to_owned(),
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: ContentDigest::sha256(b"terms"),
            unpinned_lab_alias: false,
        },
        provenance: ProvenanceClass::VendorClaimed,
        knowledge_state: KnowledgeState::Estimated,
        stateful_memory_active: true,
        frames_in_memory_epoch: 11,
        capture: CaptureInterval::new(TimestampNs(10), TimestampNs(11))?,
        clock_basis: ClockBasis::Estimated,
        source_media_pts_ns: Some(10),
        capture_monotonic_ns: TimestampNs(10),
        answered_monotonic_ns: TimestampNs(15),
        observation_lag_ns: 5,
        reasoning_budget_ms: Some(20),
        provider_latency_ms: Some(2),
        provider_log_id: Some("provider-secret-log-id".to_owned()),
        provider_logging_opt_out_requested: true,
        provider_cache_opt_out_requested: true,
        provider_retention_contract: ProviderRetentionClass::ExternalOptOutRequestedNoZdr,
        cost_micro_usd: 123,
        input_tokens: 17,
        output_tokens: 5,
        reasoning_tokens: Some(9),
        answers: vec![BoundAnswer {
            question_id: "question:count".to_owned(),
            value: ObserverAnswerValue::number(None, PRIVATE_ANSWER, None)?,
        }],
        transcript_capsule_digest: Some(ContentDigest::sha256(b"transcript-not-opened")),
        plane_locks: ObserverPlaneLocks::all_locked(),
    })
}

fn retain(
    deployment: &mut ReferenceDeployment,
    records: &[RetainedObserverEvent],
    writer: &ReplayCx,
) -> TestResult<Vec<ContentDigest>> {
    let mut digests = Vec::new();
    let mut deltas = Vec::new();
    for record in records {
        let digest = deployment.stage_payload(&record.encode()?)?;
        assert_eq!(digest, record.digest()?);
        digests.push(digest);
        deltas.push(EvidenceDelta {
            delta_id: format!("delta:observer-event:{}", digest.to_text()),
            family: OBSERVER_EVENT_FAMILY.to_owned(),
            object_id: ObjectId::parse(format!("obj:observer-event:{}", digest.to_text()))?,
            prior_generation: None,
            new_generation: 1,
            validity: record.validity(),
            plane: Plane::Cognition,
            payload_digest: digest,
            witness_digest: Some(digest),
            operation_id: None,
        });
    }
    let next = deployment.ledger().current().anchor.commit_sequence + 1;
    deployment.append_batch(
        BatchId::parse(format!("batch:coalesced-fixture:{next}"))?,
        deltas,
        digests.clone(),
        writer,
    )?;
    Ok(digests)
}

fn request() -> TestResult<ReportCatalogRequest> {
    Ok(ReportCatalogRequest {
        filter: ReportCatalogFilter {
            family: Some(ReportCatalogFamily::ObserverEvent),
            ..ReportCatalogFilter::default()
        },
        principal: PrincipalId::parse("principal:observer-catalog")?,
        max_entries: 16,
        expected_anchor: None,
        continuation: None,
    })
}

fn reader(root: &Path, request: &ReportCatalogRequest) -> TestResult<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:observer-catalog".to_owned(),
        operation_id: OperationId::parse("operation:observer-catalog")?,
        principal: request.principal.as_str().to_owned(),
        capabilities: vec![
            "ADP-REPLAY-001".to_owned(),
            RuntimeGrant::AgentQuery.as_str().to_owned(),
        ],
        deadline: None,
        priority: 10,
        budgets: ReportCatalogLimits::default().allowance()?,
        privacy_scope: "privacy:internal".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
        generation: 1,
    })?;
    assert!(!authority.has_capability(RuntimeGrant::ReadMedia.as_str()));
    Ok(ReplayCx::from_context_authority_read_only(
        &authority, root,
    )?)
}

#[test]
fn reopened_history_exposes_bounded_outcomes_and_keeps_hidden_resets_effective() -> TestResult {
    let root = directory("observer-catalog-history")?;
    let writer = cx("observer-catalog-history")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let opened = record(
        &deployment,
        RetainedObserverEventKind::SessionOpened {
            sensor_id: sensor()?,
            provider_id: "provider:fixture".to_owned(),
            session_id: "session:before-reset".to_owned(),
            memory_epoch: 1,
        },
        0,
    )?;
    let gap = record(
        &deployment,
        RetainedObserverEventKind::Gap {
            sensor_id: None,
            reason: "process_start_continuity_unknown".to_owned(),
            dropped_count: 0,
        },
        1,
    )?;
    retain(&mut deployment, &[opened, gap], &writer)?;
    let accepted = record(
        &deployment,
        RetainedObserverEventKind::BeatAccepted(RetainedObserverBeatMetadata::from_receipt(
            &beat()?,
        )?),
        20,
    )?;
    let accepted_digest = retain(&mut deployment, &[accepted], &writer)?[0];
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
    retain(&mut deployment, &[reset], &writer)?;
    drop(deployment);
    writer.drain_and_finalize();

    let before = snapshot(&root)?;
    let mut request = request()?;
    request.filter.through_ns = Some(20); // Later reset is intentionally outside the selected interval.
    let reader = reader(&root, &request)?;
    let query = query_report_catalog(
        &root,
        &request,
        ReportCatalogLimits::default(),
        &reader,
        &|| false,
    )?;
    assert_eq!(query.scanned_reports, 4);
    assert_eq!(query.matched_reports, 3);
    let row = query
        .rows
        .iter()
        .find(|row| row.record_digest == accepted_digest)
        .ok_or("accepted receipt metadata")?;
    let metadata = row.observer_event.as_ref().ok_or("observer metadata")?;
    assert_eq!(
        metadata.currentness,
        ObserverCatalogCurrentness::SupersededByLifecycle
    );
    assert!(
        metadata
            .gaps
            .contains(&ObserverCatalogGap::SupersededByLifecycle)
    );
    assert!(
        metadata
            .gaps
            .contains(&ObserverCatalogGap::SourceCustodyNotRevalidated)
    );
    assert!(
        metadata
            .gaps
            .contains(&ObserverCatalogGap::AnswerContentNotRetained)
    );
    assert!(
        metadata
            .gaps
            .contains(&ObserverCatalogGap::RedactionProofNotRevalidated)
    );
    assert!(
        metadata
            .details_json
            .contains("\"provenance\":\"vendor_claimed\"")
    );
    assert!(
        metadata
            .details_json
            .contains("\"declared_knowledge_state\":\"estimated\"")
    );
    assert!(metadata.details_json.contains("\"cost_micro_usd\":\"123\""));
    let statements = query
        .epistemic()
        .propositions
        .into_iter()
        .map(|claim| claim.statement)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!statements.contains(PRIVATE_ANSWER));
    assert!(!statements.contains("provider-secret-log-id"));
    assert!(statements.contains("\"answer_content\":\"not_retained\""));
    assert!(statements.contains("\"absence_evidence\":false"));
    assert!(statements.contains("source_custody_not_revalidated"));

    request.max_entries = 1;
    let first = query_report_catalog(
        &root,
        &request,
        ReportCatalogLimits::default(),
        &reader,
        &|| false,
    )?;
    request.continuation = Some(
        first
            .page
            .next_cursor
            .as_ref()
            .ok_or("continuation")?
            .token()
            .to_owned(),
    );
    request.expected_anchor = Some(AnchorToken::parse(&first.anchor_token).ok_or("anchor")?);
    let second = query_report_catalog(
        &root,
        &request,
        ReportCatalogLimits::default(),
        &reader,
        &|| false,
    )?;
    assert_ne!(first.rows[0].record_digest, second.rows[0].record_digest);
    assert_eq!(first.selection_witness, second.selection_witness);
    assert_eq!(snapshot(&root)?, before);
    reader.drain_and_finalize();
    Ok(())
}

#[test]
fn changed_daemon_restart_gap_supersedes_prior_beats_even_when_hidden() -> TestResult {
    let root = directory("observer-catalog-restart")?;
    let writer = cx("observer-catalog-restart-before")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let accepted = record(
        &deployment,
        RetainedObserverEventKind::BeatAccepted(RetainedObserverBeatMetadata::from_receipt(
            &beat()?,
        )?),
        20,
    )?;
    let prior_daemon_id = accepted.daemon_id.clone();
    let prior_digest = retain(&mut deployment, &[accepted], &writer)?[0];
    drop(deployment);
    writer.drain_and_finalize();

    let writer = cx("observer-catalog-restart-after")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let restarted_daemon_id = "daemon:observer-catalog-restarted";
    assert_ne!(prior_daemon_id, restarted_daemon_id);
    let mut gap = record(
        &deployment,
        RetainedObserverEventKind::Gap {
            sensor_id: None,
            reason: "process_start_continuity_unknown".to_owned(),
            dropped_count: 0,
        },
        30,
    )?;
    gap.daemon_id = restarted_daemon_id.to_owned();
    retain(&mut deployment, &[gap], &writer)?;

    let mut resumed_receipt = beat()?;
    resumed_receipt.session_id = "session:after-restart".to_owned();
    resumed_receipt.beat_seq = 1;
    resumed_receipt.frame_anchor_start = 40;
    resumed_receipt.frame_anchor_end = 41;
    resumed_receipt.capture = CaptureInterval::new(TimestampNs(40), TimestampNs(41))?;
    resumed_receipt.source_media_pts_ns = Some(40);
    resumed_receipt.capture_monotonic_ns = TimestampNs(40);
    resumed_receipt.answered_monotonic_ns = TimestampNs(45);
    let mut resumed = record(
        &deployment,
        RetainedObserverEventKind::BeatAccepted(RetainedObserverBeatMetadata::from_receipt(
            &resumed_receipt,
        )?),
        50,
    )?;
    resumed.daemon_id = restarted_daemon_id.to_owned();
    let resumed_digest = retain(&mut deployment, &[resumed], &writer)?[0];
    drop(deployment);
    writer.drain_and_finalize();

    let before = snapshot(&root)?;
    let mut request = request()?;
    request.filter.through_ns = Some(20); // Hide the restarted process's gap and new beat.
    let reader = reader(&root, &request)?;
    let query = query_report_catalog(
        &root,
        &request,
        ReportCatalogLimits::default(),
        &reader,
        &|| false,
    )?;
    assert_eq!(query.scanned_reports, 3);
    assert_eq!(query.matched_reports, 1);
    assert_eq!(query.rows.len(), 1);
    assert_eq!(query.rows[0].record_digest, prior_digest);
    let prior = query.rows[0]
        .observer_event
        .as_ref()
        .ok_or("prior daemon observer metadata")?;
    assert_eq!(prior.daemon_id, prior_daemon_id);
    assert_eq!(
        prior.currentness,
        ObserverCatalogCurrentness::SupersededByLifecycle
    );
    assert!(
        prior
            .gaps
            .contains(&ObserverCatalogGap::SupersededByLifecycle)
    );

    request.filter.through_ns = None;
    let query = query_report_catalog(
        &root,
        &request,
        ReportCatalogLimits::default(),
        &reader,
        &|| false,
    )?;
    let resumed = query
        .rows
        .iter()
        .find(|row| row.record_digest == resumed_digest)
        .and_then(|row| row.observer_event.as_ref())
        .ok_or("restarted daemon observer metadata")?;
    assert_eq!(resumed.daemon_id, restarted_daemon_id);
    assert_eq!(
        resumed.currentness,
        ObserverCatalogCurrentness::HistoricalReceiptUnrevalidated
    );
    assert!(
        !resumed
            .gaps
            .contains(&ObserverCatalogGap::SupersededByLifecycle)
    );
    assert_eq!(snapshot(&root)?, before);
    reader.drain_and_finalize();
    Ok(())
}

#[test]
fn current_privacy_change_withholds_historical_content_and_reports_a_typed_gap() -> TestResult {
    let root = directory("observer-catalog-mask")?;
    let writer = cx("observer-catalog-mask")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let accepted = record(
        &deployment,
        RetainedObserverEventKind::BeatAccepted(RetainedObserverBeatMetadata::from_receipt(
            &beat()?,
        )?),
        20,
    )?;
    retain(&mut deployment, &[accepted], &writer)?;
    let policy = PrivacyMaskPolicy::new(sensor()?, [4, 4], &[[0, 0, 1, 1]])?;
    let approval = preview_mask(&deployment, &policy)?.approval;
    declare_mask(&mut deployment, &policy, approval, &writer)?;
    drop(deployment);
    writer.drain_and_finalize();
    let request = request()?;
    let reader = reader(&root, &request)?;
    let query = query_report_catalog(
        &root,
        &request,
        ReportCatalogLimits::default(),
        &reader,
        &|| false,
    )?;
    assert_eq!(query.rows.len(), 1);
    let metadata = query.rows[0]
        .observer_event
        .as_ref()
        .ok_or("observer metadata")?;
    assert_eq!(
        metadata.currentness,
        ObserverCatalogCurrentness::PrivacyBindingChanged
    );
    assert!(
        metadata
            .gaps
            .contains(&ObserverCatalogGap::PrivacyBindingChanged)
    );
    assert!(!metadata.to_json().contains(PRIVATE_ANSWER));
    let window = query_observer_catalog_window(
        &root,
        &request,
        ReportCatalogLimits::default(),
        &reader,
        &|| false,
    )?;
    assert_eq!(
        window.rows, query.rows,
        "windowed projection must retain the same current privacy invalidator"
    );
    reader.drain_and_finalize();
    Ok(())
}

#[test]
fn a_forged_prior_projection_anchor_is_refused_even_when_the_time_filter_hides_it() -> TestResult {
    let root = directory("observer-catalog-basis")?;
    let writer = cx("observer-catalog-basis")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let mut forged = record(
        &deployment,
        RetainedObserverEventKind::Gap {
            sensor_id: None,
            reason: "process_start_continuity_unknown".to_owned(),
            dropped_count: 0,
        },
        1,
    )?;
    forged.evidence_basis.history_root = ContentDigest::sha256(b"forged-prior-history");
    retain(&mut deployment, &[forged], &writer)?;
    drop(deployment);
    writer.drain_and_finalize();
    let mut request = request()?;
    request.filter.from_ns = Some(1000);
    let reader = reader(&root, &request)?;
    assert!(matches!(
        query_report_catalog(
            &root,
            &request,
            ReportCatalogLimits::default(),
            &reader,
            &|| false
        ),
        Err(ReportCatalogError::InvalidRecord),
    ));
    assert!(matches!(
        query_observer_catalog_window(
            &root,
            &request,
            ReportCatalogLimits::default(),
            &reader,
            &|| false,
        ),
        Err(ReportCatalogError::InvalidRecord),
    ));
    reader.drain_and_finalize();
    Ok(())
}

#[test]
fn accepted_metadata_omits_private_content_and_preserves_the_original_plane_fences() -> TestResult {
    let root = directory("observer-catalog-codec")?;
    let writer = cx("observer-catalog-codec")?;
    let deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let accepted = record(
        &deployment,
        RetainedObserverEventKind::BeatAccepted(RetainedObserverBeatMetadata::from_receipt(
            &beat()?,
        )?),
        20,
    )?;
    let bytes = accepted.encode()?;
    assert_eq!(RetainedObserverEvent::decode(&bytes)?, accepted);
    assert!(
        !bytes
            .windows(PRIVATE_ANSWER.len())
            .any(|window| window == PRIVATE_ANSWER.as_bytes())
    );
    assert!(
        !bytes
            .windows("provider-secret-log-id".len())
            .any(|window| window == b"provider-secret-log-id")
    );
    let transcript = ContentDigest::sha256(b"transcript-not-opened").bytes();
    assert!(
        !bytes
            .windows(transcript.len())
            .any(|window| window == transcript)
    );
    let original = beat()?;
    let metadata = accepted.event.receipt().ok_or("receipt metadata")?;
    assert_eq!(metadata.original_receipt_digest, original.receipt_digest());
    assert_eq!(metadata.omitted_answer_count, original.answers.len() as u32);
    // A forged on-disk header must fail instead of silently dropping private content at read.
    let mut forged = CanonicalEncoder::new();
    forged.text(OBSERVER_EVENT_DOMAIN);
    forged.u32(1);
    forged.text(&accepted.site_id);
    forged.text(&accepted.daemon_id);
    accepted.evidence_basis.encode_canonical(&mut forged);
    forged.i128(accepted.recorded_at_ns.0);
    forged.u8(3);
    forged.digest(original.receipt_digest());
    forged.u32(original.answers.len() as u32);
    original.encode_canonical(&mut forged);
    assert!(RetainedObserverEvent::decode(&forged.finish_checked()?).is_err());
    let mut original_bad_lock = original;
    original_bad_lock.plane_locks.grants_effect_authority = true;
    assert!(RetainedObserverBeatMetadata::from_receipt(&original_bad_lock).is_err());
    let mut bad_lock = accepted.clone();
    let RetainedObserverEventKind::BeatAccepted(receipt) = &mut bad_lock.event else {
        return Err("accepted receipt".into());
    };
    receipt.plane_locks.grants_effect_authority = true;
    assert!(bad_lock.encode().is_err());
    let mut corrupt = bytes;
    *corrupt.last_mut().ok_or("last plane lock")? = 1;
    assert!(RetainedObserverEvent::decode(&corrupt).is_err());
    drop(deployment);
    writer.drain_and_finalize();
    Ok(())
}

#[test]
fn observer_growth_does_not_consume_legacy_catalog_capacity() -> TestResult {
    let root = directory("observer-catalog-independent-capacity")?;
    let writer = cx("observer-catalog-independent-capacity")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let first = record(
        &deployment,
        RetainedObserverEventKind::Gap {
            sensor_id: None,
            reason: "process_start_continuity_unknown".to_owned(),
            dropped_count: 0,
        },
        1,
    )?;
    let second = record(
        &deployment,
        RetainedObserverEventKind::BudgetExceeded {
            sensor_id: sensor()?,
            error_id: "observer.budget_exceeded".to_owned(),
            rung: 1,
        },
        2,
    )?;
    retain(&mut deployment, &[first, second], &writer)?;
    drop(deployment);
    writer.drain_and_finalize();
    let mut request = request()?;
    request.filter.family = None;
    request.max_entries = 1;
    let reader = reader(&root, &request)?;
    let limits = ReportCatalogLimits {
        max_reports: 1,
        ..ReportCatalogLimits::default()
    };
    let default_query = query_report_catalog(&root, &request, limits, &reader, &|| false)?;
    assert_eq!(default_query.scanned_reports, 0);
    assert!(default_query.rows.is_empty());
    request.filter.family = Some(ReportCatalogFamily::PackageDetectionRecord);
    let legacy_query = query_report_catalog(&root, &request, limits, &reader, &|| false)?;
    assert_eq!(legacy_query.scanned_reports, 0);
    assert!(legacy_query.rows.is_empty());
    request.filter.family = Some(ReportCatalogFamily::ObserverEvent);
    assert!(matches!(
        query_report_catalog(&root, &request, limits, &reader, &|| false),
        Err(ReportCatalogError::OverBudget),
    ));
    reader.drain_and_finalize();
    Ok(())
}

#[test]
fn windowed_history_passes_4096_records_with_one_row_and_hidden_lifecycle_invalidators()
-> TestResult {
    let root = directory("observer-window-large-history")?;
    let writer = cx("observer-window-large-history")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let first = record(
        &deployment,
        RetainedObserverEventKind::BeatAccepted(RetainedObserverBeatMetadata::from_receipt(
            &beat()?,
        )?),
        20,
    )?;
    let mut other_receipt = beat()?;
    other_receipt.sensor_id = SensorId::parse("sensor:side")?;
    let second = record(
        &deployment,
        RetainedObserverEventKind::BeatAccepted(RetainedObserverBeatMetadata::from_receipt(
            &other_receipt,
        )?),
        20,
    )?;
    let beats = retain(&mut deployment, &[first, second], &writer)?;
    let mut filler = Vec::with_capacity(MAX_REPORT_CATALOG_REPORTS + 1);
    for ordinal in 0..=MAX_REPORT_CATALOG_REPORTS {
        filler.push(record(
            &deployment,
            RetainedObserverEventKind::BudgetExceeded {
                sensor_id: sensor()?,
                error_id: "observer.budget_exceeded".to_owned(),
                rung: 1,
            },
            100 + ordinal as i128,
        )?);
    }
    retain(&mut deployment, &filler, &writer)?;
    let reset = record(
        &deployment,
        RetainedObserverEventKind::CameraReset {
            sensor_id: sensor()?,
            reason: ObserverResetReason::PrivacyMaskChanged,
            memory_epoch: 2,
            mask_epoch: 3,
        },
        10_000,
    )?;
    retain(&mut deployment, &[reset], &writer)?;
    drop(deployment);

    let before = snapshot(&root)?;
    let mut request = request()?;
    request.max_entries = 1;
    request.filter.through_ns = Some(20);
    let reader = reader(&root, &request)?;
    assert!(
        matches!(
            query_report_catalog(
                &root,
                &request,
                ReportCatalogLimits::default(),
                &reader,
                &|| false
            ),
            Err(ReportCatalogError::OverBudget),
        ),
        "the old complete-index contract must retain its original ceiling"
    );
    let mut limits = ReportCatalogLimits {
        max_reports: 1,
        ..ReportCatalogLimits::default()
    };
    let first = query_observer_catalog_window(&root, &request, limits, &reader, &|| false)?;
    assert_eq!(first.scanned_reports, MAX_REPORT_CATALOG_REPORTS + 4);
    assert_eq!(first.matched_reports, 2);
    assert_eq!(first.rows.len(), 1);
    assert_eq!(first.remaining_reports(), 1);
    assert!(first.read_usage.read_bytes <= limits.read.max_read_bytes as u64);
    assert!(first.read_usage.read_objects <= limits.read.max_read_objects as u64);
    let next = first
        .page
        .next_cursor
        .as_ref()
        .ok_or("window continuation")?
        .token()
        .to_owned();
    request.continuation = Some(next.clone());
    request.expected_anchor = Some(AnchorToken::parse(&first.anchor_token).ok_or("anchor")?);
    let second = query_observer_catalog_window(&root, &request, limits, &reader, &|| false)?;
    assert_eq!(second.rows.len(), 1);
    assert_eq!(second.remaining_reports(), 0);
    assert!(second.page.next_cursor.is_none());
    assert_eq!(first.selection_witness, second.selection_witness);
    assert_eq!(
        second.cursor.predecessor_digest,
        Some(first.cursor.cursor_digest)
    );
    assert_ne!(first.rows[0].report_digest, second.rows[0].report_digest);
    let all = first.rows.iter().chain(&second.rows).collect::<Vec<_>>();
    for (digest, expected) in [
        (beats[0], ObserverCatalogCurrentness::SupersededByLifecycle),
        (
            beats[1],
            ObserverCatalogCurrentness::HistoricalReceiptUnrevalidated,
        ),
    ] {
        let metadata = all
            .iter()
            .find(|row| row.report_digest == digest)
            .and_then(|row| row.observer_event.as_ref())
            .ok_or("selected beat")?;
        assert_eq!(metadata.currentness, expected);
        assert!(!metadata.to_json().contains(PRIVATE_ANSWER));
    }
    assert!(
        first
            .epistemic()
            .assumptions
            .iter()
            .any(|value| value.contains("max_reports is the page-row allowance"))
    );
    assert_eq!(
        snapshot(&root)?,
        before,
        "window reads must not publish a cache or repair state"
    );

    // A later unscoped restart gap is outside the interval but invalidates both cameras.
    // An old exact-anchor continuation must refuse rather than silently follow new history.
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let gap = record(
        &deployment,
        RetainedObserverEventKind::Gap {
            sensor_id: None,
            reason: "process_start_continuity_unknown".to_owned(),
            dropped_count: 0,
        },
        20_000,
    )?;
    retain(&mut deployment, &[gap], &writer)?;
    drop(deployment);
    assert!(matches!(
        query_observer_catalog_window(&root, &request, limits, &reader, &|| false),
        Err(ReportCatalogError::AnchorChanged),
    ));
    request.expected_anchor = None;
    assert!(matches!(
        query_observer_catalog_window(&root, &request, limits, &reader, &|| false),
        Err(ReportCatalogError::Continuation(_)),
    ));
    request.continuation = None;
    request.max_entries = 2;
    limits.max_reports = 2;
    let current = query_observer_catalog_window(&root, &request, limits, &reader, &|| false)?;
    assert_eq!(current.rows.len(), 2);
    assert_eq!(current.scanned_reports, MAX_REPORT_CATALOG_REPORTS + 5);
    assert!(
        current
            .rows
            .iter()
            .all(|row| row.observer_event.as_ref().is_some_and(|metadata| {
                metadata.currentness == ObserverCatalogCurrentness::SupersededByLifecycle
                    && metadata
                        .gaps
                        .contains(&ObserverCatalogGap::SupersededByLifecycle)
            }))
    );
    reader.drain_and_finalize();
    writer.drain_and_finalize();
    Ok(())
}

#[test]
fn window_cursors_are_exact_and_isolated_from_complete_index_tokens() -> TestResult {
    let root = directory("observer-window-cursor-contract")?;
    let writer = cx("observer-window-cursor-contract")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let records = (0..3)
        .map(|ordinal| {
            record(
                &deployment,
                RetainedObserverEventKind::BudgetExceeded {
                    sensor_id: sensor()?,
                    error_id: "observer.budget_exceeded".to_owned(),
                    rung: 1,
                },
                1 + ordinal,
            )
        })
        .collect::<TestResult<Vec<_>>>()?;
    retain(&mut deployment, &records, &writer)?;
    drop(deployment);
    writer.drain_and_finalize();
    let mut request = request()?;
    request.max_entries = 1;
    let limits = ReportCatalogLimits::default();
    let reader = reader(&root, &request)?;
    let legacy = query_report_catalog(&root, &request, limits, &reader, &|| false)?;
    let window = query_observer_catalog_window(&root, &request, limits, &reader, &|| false)?;
    assert_eq!(window.rows, legacy.rows);
    assert!(request.filter.matches(&window.rows[0]));
    assert!(!ReportCatalogFilter::default().matches(&window.rows[0]));
    // Exact complete-mode tokens captured from the published three-record fixture.
    assert_eq!(
        legacy.cursor.token(),
        "continuation:sha256:98a8c27ae6a85b78733e0923fc3f53d1396f5dd29db2ddcbc51fe79a5cfe4613"
    );
    assert_eq!(
        legacy
            .page
            .next_cursor
            .as_ref()
            .ok_or("complete next")?
            .token(),
        "continuation:sha256:517b49b3981e92d63f2fdf456cc3c5563ae04dac56086fcfa9652384b238ed68"
    );
    assert_eq!(window.scanned_reports, legacy.scanned_reports);
    assert_ne!(window.selection_witness, legacy.selection_witness);
    let token = window
        .page
        .next_cursor
        .as_ref()
        .ok_or("window continuation")?
        .token()
        .to_owned();
    request.continuation = Some(token.clone());
    assert!(matches!(
        query_report_catalog(&root, &request, limits, &reader, &|| false),
        Err(ReportCatalogError::Continuation(_))
    ));
    request.continuation = Some(
        legacy
            .page
            .next_cursor
            .as_ref()
            .ok_or("legacy continuation")?
            .token()
            .to_owned(),
    );
    assert!(matches!(
        query_observer_catalog_window(&root, &request, limits, &reader, &|| false),
        Err(ReportCatalogError::Continuation(
            fss_core::ContinuationError::WrongStream
        ))
    ));
    request.continuation = Some(token);
    let second = query_observer_catalog_window(&root, &request, limits, &reader, &|| false)?;
    assert_eq!(second.cursor.position, 1);
    assert_eq!(second.page.entries[0].sequence, 1);
    assert_eq!(
        second.page.entries[0].payload_digest,
        second.rows[0].row_digest()
    );
    assert_eq!(second.selection_witness, window.selection_witness);
    assert_eq!(
        second.cursor.predecessor_digest,
        Some(window.cursor.cursor_digest)
    );
    let repeated = query_observer_catalog_window(&root, &request, limits, &reader, &|| false)?;
    assert_eq!(repeated.decision_digest, second.decision_digest);
    request.continuation = Some(
        second
            .page
            .next_cursor
            .as_ref()
            .ok_or("last continuation")?
            .token()
            .to_owned(),
    );
    let third = query_observer_catalog_window(&root, &request, limits, &reader, &|| false)?;
    assert_eq!(third.cursor.position, 2);
    assert_eq!(
        third.cursor.predecessor_digest,
        Some(second.cursor.cursor_digest)
    );
    assert!(third.page.next_cursor.is_none());
    assert_eq!(third.remaining_reports(), 0);

    for change in 0..3 {
        let mut altered = request.clone();
        let mut bounded = limits;
        match change {
            0 => altered.max_entries = 2,
            1 => altered.filter.from_ns = Some(0),
            _ => bounded.read.max_read_bytes -= 1,
        }
        assert!(matches!(
            query_observer_catalog_window(&root, &altered, bounded, &reader, &|| false),
            Err(ReportCatalogError::Continuation(_)),
        ));
    }
    let mut other = request.clone();
    other.principal = PrincipalId::parse("principal:other-window-reader")?;
    let other_reader = self::reader(&root, &other)?;
    assert!(matches!(
        query_observer_catalog_window(&root, &other, limits, &other_reader, &|| false),
        Err(ReportCatalogError::Continuation(_)),
    ));
    other_reader.drain_and_finalize();
    request.continuation = None;
    request.filter.from_ns = Some(1000);
    let empty = query_observer_catalog_window(&root, &request, limits, &reader, &|| false)?;
    assert_eq!(empty.scanned_reports, 3);
    assert_eq!(empty.matched_reports, 0);
    assert!(empty.rows.is_empty());
    assert!(empty.page.next_cursor.is_none());
    assert_eq!(empty.coverage().stop_reason, "committed_index_exhausted");
    assert!(
        empty
            .epistemic()
            .propositions
            .iter()
            .any(|claim| claim.state == KnowledgeState::Unknown)
    );
    reader.drain_and_finalize();
    Ok(())
}

#[test]
fn windowed_empty_matches_still_require_complete_bytes_budget_and_live_admission() -> TestResult {
    let root = directory("observer-window-refusal-contract")?;
    let writer = cx("observer-window-refusal-contract")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let records = (0..3)
        .map(|ordinal| {
            record(
                &deployment,
                RetainedObserverEventKind::BudgetExceeded {
                    sensor_id: sensor()?,
                    error_id: "observer.budget_exceeded".to_owned(),
                    rung: 1,
                },
                1 + ordinal,
            )
        })
        .collect::<TestResult<Vec<_>>>()?;
    let hidden_bytes = records[1].encode()?;
    retain(&mut deployment, &records, &writer)?;
    drop(deployment);
    writer.drain_and_finalize();
    let mut request = request()?;
    request.max_entries = 1;
    request.filter.from_ns = Some(1000);
    let limits = ReportCatalogLimits::default();
    let reader = reader(&root, &request)?;
    let before = snapshot(&root)?;
    let calls = AtomicUsize::new(0);
    let empty = query_observer_catalog_window(&root, &request, limits, &reader, &|| {
        calls.fetch_add(1, Ordering::SeqCst);
        false
    })?;
    assert_eq!(empty.scanned_reports, 3);
    assert!(empty.rows.is_empty());
    assert!(empty.read_usage.read_bytes > 1 && empty.read_usage.read_objects > 1);
    for change in 0..3 {
        let mut bounded = limits;
        match change {
            0 => bounded.max_objects = 2,
            1 => bounded.read.max_read_bytes = usize::try_from(empty.read_usage.read_bytes)? - 1,
            _ => {
                bounded.read.max_read_objects = usize::try_from(empty.read_usage.read_objects)? - 1
            }
        }
        assert!(
            query_observer_catalog_window(&root, &request, bounded, &reader, &|| false).is_err(),
            "budget exhaustion must not become a successful empty match"
        );
    }
    let mut narrow = limits;
    narrow.max_reports = 1;
    let mut widened_page = request.clone();
    widened_page.max_entries = 2;
    assert!(matches!(
        query_observer_catalog_window(&root, &widened_page, narrow, &reader, &|| false),
        Err(ReportCatalogError::OverBudget),
    ));
    let mut wrong_family = request.clone();
    wrong_family.filter.family = None;
    assert!(matches!(
        query_observer_catalog_window(&root, &wrong_family, limits, &reader, &|| false),
        Err(ReportCatalogError::InvalidRequest(_)),
    ));
    assert!(matches!(
        query_observer_catalog_window(&root, &request, limits, &reader, &|| true),
        Err(ReportCatalogError::Cancelled),
    ));
    let cancel_at = calls.load(Ordering::SeqCst) / 2;
    assert!(cancel_at > 1);
    let cancellation_calls = AtomicUsize::new(0);
    assert!(
        query_observer_catalog_window(&root, &request, limits, &reader, &|| {
            cancellation_calls.fetch_add(1, Ordering::SeqCst) >= cancel_at
        })
        .is_err()
    );
    assert!(cancellation_calls.load(Ordering::SeqCst) > cancel_at);
    assert_eq!(snapshot(&root)?, before);

    // This record is excluded by the interval. Its missing/corrupt bytes still make
    // the complete index unavailable rather than proving an empty selected interval.
    let hidden_path = support::object_file(&root, &hidden_bytes)?;
    let original = std::fs::read(&hidden_path)?;
    std::fs::write(&hidden_path, b"corrupted excluded observer metadata")?;
    let damaged = snapshot(&root)?;
    assert!(query_observer_catalog_window(&root, &request, limits, &reader, &|| false).is_err());
    assert_eq!(snapshot(&root)?, damaged);
    std::fs::write(hidden_path, original)?;
    assert_eq!(snapshot(&root)?, before);
    reader.drain_and_finalize();
    Ok(())
}

#[test]
fn windowed_historical_receipt_preserves_source_deletion_and_privacy_gaps() -> TestResult {
    let root = directory("observer-window-deletion")?;
    let writer = cx("observer-window-deletion")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    let imported =
        fss_reference::FileIngestAdapter::ingest(support::request()?, &writer, &mut deployment)?;
    assert_eq!(
        imported.chunk_count, 1,
        "this small fixture uses one exact source object"
    );
    let mut receipt = beat()?;
    receipt.source_frame_digest = imported.input_sha256;
    let historical = record(
        &deployment,
        RetainedObserverEventKind::BeatAccepted(RetainedObserverBeatMetadata::from_receipt(
            &receipt,
        )?),
        20,
    )?;
    let plan =
        fss_reference::deletion::plan_deletion(&deployment, imported.import_identity, &writer)?;
    assert!(plan.blockers.is_empty(), "{:?}", plan.blockers);
    assert!(
        plan.deletable
            .iter()
            .any(|object| object.digest == receipt.source_frame_digest)
    );
    let digest = plan.digest()?;
    let principal = "principal:observer-window-deletion";
    fss_reference::deletion::commit_deletion(
        &mut deployment,
        digest,
        plan.approval_digest(principal)?,
        principal,
        &writer,
    )?;
    assert!(
        !deployment
            .publisher()
            .object_name_present(receipt.source_frame_digest)
    );

    // Preserve an explicitly historical receipt after its source has been withdrawn. This
    // uses the original prior prefix; it is not a production admission or fresh observation.
    retain(&mut deployment, &[historical], &writer)?;
    let policy = PrivacyMaskPolicy::new(sensor()?, [4, 4], &[[0, 0, 1, 1]])?;
    let approval = preview_mask(&deployment, &policy)?.approval;
    declare_mask(&mut deployment, &policy, approval, &writer)?;
    drop(deployment);
    writer.drain_and_finalize();
    let before = snapshot(&root)?;
    let mut request = request()?;
    request.max_entries = 1;
    let reader = reader(&root, &request)?;
    let limits = ReportCatalogLimits {
        max_reports: 1,
        ..ReportCatalogLimits::default()
    };
    let query = query_observer_catalog_window(&root, &request, limits, &reader, &|| false)?;
    assert_eq!(query.rows.len(), 1);
    let metadata = query.rows[0]
        .observer_event
        .as_ref()
        .ok_or("historical metadata")?;
    assert_eq!(
        metadata.currentness,
        ObserverCatalogCurrentness::SourceDeleted
    );
    assert!(metadata.gaps.contains(&ObserverCatalogGap::SourceDeleted));
    assert!(
        metadata
            .gaps
            .contains(&ObserverCatalogGap::PrivacyBindingChanged)
    );
    assert!(
        metadata
            .gaps
            .contains(&ObserverCatalogGap::AnswerContentNotRetained)
    );
    assert!(!metadata.to_json().contains(PRIVATE_ANSWER));
    let legacy = query_report_catalog(&root, &request, limits, &reader, &|| false)?;
    assert_eq!(query.rows, legacy.rows);
    assert_eq!(snapshot(&root)?, before);
    reader.drain_and_finalize();
    Ok(())
}
