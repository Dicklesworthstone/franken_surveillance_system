#![forbid(unsafe_code)]
//! Real native packs, canonical ledger, effect custody and projected event/hold lifecycle.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    BudgetVector, CaptureInterval, DecisionPath, EffectIntent, EventEvidence, EventKind,
    EventState, EvidenceClass, EvidenceEdgeRelation, IdempotencyKey, ObligationId, OperationId,
    ProbabilityInterval, RegionId, RegionKind, RootAuthoritySpec, StreamId,
};
use fss_pack::{MediaCodec, PACK_RECORD_HEADER_LEN};
use fss_projection_store::ProjectionStore;
use fss_reference::event_review::ReviewDisposition;
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::{ReferencePolicyAction, policy_decision_path};
use fss_runtime::authority::AuthorityError;

use super::*;
use crate::sensor::CameraFrame;
use crate::{CameraAdapterKind, DaemonRegionTree, SiteManifest};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const SENSOR: &str = "sensor:review";
const PRINCIPAL: &str = "principal:review-owner";

struct Directory(PathBuf);
impl Directory {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fss-native-event-review-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn manifest() -> Result<SiteManifest, DaemonError> {
    SiteManifest::parse_json(
        r#"{
        "schema":"fss.site_manifest.v1", "site_id":"site-native-review",
        "ring_cap_bytes":1048576, "retain_hot_ns":1000, "soft_watermark_pct":75,
        "hard_watermark_pct":95, "pack_target_bytes":65536, "scrub_budget_bytes_per_tick":1048576,
        "cameras":[{"sensor_id":"sensor:review", "adapter":"synthetic",
            "endpoint":"synthetic://review", "secret_id":"secret:review:a",
            "priority_tier":"standard", "zone_id":"yard", "dimensions":[32,32],
            "failure_domains":["power:a"], "gop_frames":1}]
    }"#,
    )
}

fn operator(
    config: &SiteManifest,
    event: &EventId,
    principal: &str,
    commit: bool,
) -> TestResult<(AuthorityCx, RegionTree)> {
    operator_with_deadline(config, event, principal, commit, None)
}

fn operator_with_deadline(
    config: &SiteManifest,
    event: &EventId,
    principal: &str,
    commit: bool,
    deadline: Option<TimestampNs>,
) -> TestResult<(AuthorityCx, RegionTree)> {
    let mut grants = vec![RuntimeGrant::EventReviewPrepare];
    if commit {
        grants.extend([
            RuntimeGrant::EventReviewCommit,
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
            trace_id: "trace:review-test".to_owned(),
            operation_id: OperationId::parse("op:review-test")?,
            principal: principal.to_owned(),
            capabilities: grants
                .iter()
                .map(|grant| grant.as_str().to_owned())
                .collect(),
            deadline,
            priority: 1,
            budgets: budget,
            privacy_scope: "privacy:test".to_owned(),
            retention_scope: "retention:preserve-source".to_owned(),
            anchor_universe: config.digest(),
            generation: 1,
        },
        RegionId::new("region:review-test")?,
        RegionKind::Process,
        budget,
        TimestampNs(0),
    )?;
    let resources = BTreeSet::from([event.as_str().to_owned()]);
    let mut narrowed = cx.grants().clone();
    for grant in grants {
        narrowed = narrowed.with_scope(grant, resources.clone());
    }
    cx.narrow_grants(narrowed).map_err(AuthorityError::Grant)?;
    Ok((cx, tree))
}

fn event(id: &str, corroborated: bool, tamper: bool) -> TestResult<EventHypothesis> {
    let event_id = EventId::parse(id)?;
    let state = if corroborated {
        EventState::Corroborated
    } else {
        EventState::Indeterminate
    };
    let mut evidence: Vec<_> = ["power:a", "power:b"]
        .into_iter()
        .map(|domain| EventEvidence {
            digest: ContentDigest::sha256(format!("{id}:{domain}").as_bytes()),
            class: EvidenceClass::Derived,
            failure_domain: domain.to_owned(),
            supports: corroborated,
            relation: if corroborated {
                EvidenceEdgeRelation::Supports
            } else {
                EvidenceEdgeRelation::DerivedFrom
            },
            capsule_digest: None,
            identity_digest: None,
        })
        .collect();
    if tamper {
        evidence.push(EventEvidence {
            digest: ContentDigest::sha256(b"unresolved sensor-integrity concern"),
            class: EvidenceClass::Assertion,
            failure_domain: "sensor:review".to_owned(),
            supports: false,
            relation: EvidenceEdgeRelation::SensorTamper,
            capsule_digest: None,
            identity_digest: Some(ContentDigest::sha256(SENSOR.as_bytes())),
        });
    }
    let decision_path = if corroborated {
        policy_decision_path(
            &event_id,
            &evidence,
            state,
            ReferencePolicyAction::PrepareAlert,
        )
    } else {
        DecisionPath {
            policy_generation: ContentDigest::sha256(b"synthetic test policy"),
            fingerprint: ContentDigest::sha256(b"unclassified test decision"),
            abstained: true,
            abstention_reason: Some("synthetic test; no classified scene claim".to_owned()),
        }
    };
    Ok(EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id,
        revision: 1,
        supersedes: None,
        state,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::point(TimestampNs(10)),
        uncertainty_reason: None,
        zone_ids: vec!["yard".to_owned()],
        track_ids: Vec::new(),
        probability: ProbabilityInterval::new(0.0, 1.0)?,
        evidence,
        model_receipts: Vec::new(),
        decision_path,
    })
}

fn ingest(storage: &mut StorageEngine, regions: &DaemonRegionTree) -> TestResult {
    let pixels = vec![12_u8; 32 * 32];
    let mut encoded_payload = b"FSSA".to_vec();
    encoded_payload.extend_from_slice(&1_u64.to_be_bytes());
    encoded_payload.extend_from_slice(&1_u64.to_be_bytes());
    encoded_payload.extend_from_slice(&pixels);
    let source_digest = ContentDigest::sha256(&encoded_payload);
    let frame = CameraFrame {
        sensor_id: SensorId::parse(SENSOR)?,
        stream_generation: 1,
        stream_id: StreamId::parse("stream:review:g1")?,
        sequence: 1,
        media_pts_ns: 10,
        host_receive_ns: 10,
        rtt_jitter_ns: 0,
        node_clock_uncertainty_ns: 0,
        codec: MediaCodec::H264,
        is_keyframe: true,
        discontinuity_before: false,
        dimensions: [32, 32],
        encoded_payload,
        pixels: FramePixelInput::Luma { pixels },
        source_digest,
        zone_id: "yard".to_owned(),
        synthetic_detections: Vec::new(),
    };
    assert!(
        storage
            .ingest_frame(
                Arc::new(frame),
                CameraAdapterKind::Synthetic,
                1,
                regions.storage_ledger_cx(),
                regions.region_tree()
            )?
            .is_some()
    );
    Ok(())
}

fn publish(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    event: &EventHypothesis,
) -> TestResult<StorageCommitReceipt> {
    Ok(storage.commit_event_hypothesis(
        event,
        vec![SensorId::parse(SENSOR)?],
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?)
}

fn request(event: &EventHypothesis, disposition: ReviewDisposition) -> ReviewRequest {
    ReviewRequest {
        event_id: event.event_id.clone(),
        expected_revision: event.revision_digest(),
        disposition,
        reason: "Owner reviewed the incident and records this lifecycle decision".to_owned(),
    }
}

fn pending_effect(storage: &StorageEngine) -> TestResult {
    let mut effects = storage.review_effect_owner()?;
    effects.prepare(
        EffectIntent::new(
            OperationId::parse("op:unrelated-review-effect")?,
            IdempotencyKey::parse("idem:unrelated-review-effect")?,
            "test.review-boundary",
            ContentDigest::sha256(b"request"),
            ContentDigest::sha256(b"precondition"),
        )?,
        ObligationId::parse("obligation:unrelated-review-effect")?,
        "pending fixture; no network",
        TimestampNs(20),
    )?;
    Ok(())
}

#[test]
fn rejection_is_atomic_preserves_evidence_and_holds_then_enables_explicit_release() -> TestResult {
    let dir = Directory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, PRINCIPAL, TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest(&mut storage, &regions)?;
    // A Corroborated revision cannot carry SensorTamper directly (SensorIntegrityRisk veto).
    // Publish a clean Corroborated rev 1 to pin active holds, then supersede with an
    // Indeterminate rev 2 carrying SensorTamper so rejection verifies both holds and tamper_open.
    let corroborated = event("event:held", true, false)?;
    publish(&mut storage, &regions, &corroborated)?;
    let mut first = event("event:held", false, true)?;
    first.revision = 2;
    first.supersedes = Some(corroborated.revision_digest());
    publish(&mut storage, &regions, &first)?;
    let initial_history = storage.review_history()?;
    let (initial_batch, _) = initial_history
        .selection
        .batches
        .last()
        .ok_or("missing initial native event publication")?;
    let event_delta = initial_batch
        .deltas
        .iter()
        .find(|delta| delta.family == FAMILY_EVENT_REVISION)
        .ok_or("missing native event delta")?;
    assert!(initial_batch.children.contains(&event_delta.payload_digest));
    assert_eq!(event_delta.witness_digest, Some(first.revision_digest()));
    assert!(!initial_batch.children.contains(&first.revision_digest()));
    let (cx, tree) = operator(&config, &first.event_id, PRINCIPAL, true)?;
    let request = request(&first, ReviewDisposition::Reject);
    let head = storage.projection.head_anchor();
    let effects_path = dir
        .0
        .join(fss_reference::reference_deployment::RELATIVE_PATH_EFFECTS);
    let effects_before = fs::read(&effects_path)?;
    let before = storage.pack_store.read_verified_with_budget(
        &first.revision_digest(),
        &PackReadBudget::new(MAX_EVENT_BYTES),
    )?;
    let holds_before: Vec<_> = storage
        .projection
        .try_snapshot_latest()?
        .holds()
        .cloned()
        .collect();
    assert!(!holds_before.is_empty());
    assert!(holds_before.iter().all(|hold| hold.active));
    let preview = storage.preview_event_review(&request, &cx, &tree, TimestampNs(1))?;
    assert_eq!(storage.projection.head_anchor(), head);
    let report =
        storage.commit_event_review(&request, preview.approval(), &cx, &tree, TimestampNs(1))?;
    assert!(report.published);
    assert_eq!(report.receipt.commit_sequence, head.commit_sequence + 1);
    assert!(report.retention_refresh_failure.is_none());
    let successor = report.preview.review().event();
    assert_eq!(successor.state, EventState::Rejected);
    assert_eq!(successor.kind, first.kind);
    assert_eq!(successor.interval, first.interval);
    assert_eq!(successor.probability, first.probability);
    assert_eq!(successor.model_receipts, first.model_receipts);
    assert!(
        first
            .evidence
            .iter()
            .all(|original| successor.evidence.contains(original))
    );
    let assertion = successor
        .evidence
        .iter()
        .find(|item| item.digest == report.preview.review().record().digest())
        .ok_or("missing assertion")?;
    assert_eq!(assertion.class, EvidenceClass::Assertion);
    assert_eq!(assertion.relation, EvidenceEdgeRelation::Contradicts);
    assert!(!assertion.supports);
    assert!(successor.decision_path.abstained);
    let snapshot = storage.projection.try_snapshot_latest()?;
    assert!(
        snapshot
            .get_event(&first.event_id)
            .ok_or("missing event")?
            .tamper_open
    );
    assert_eq!(snapshot.holds().cloned().collect::<Vec<_>>(), holds_before);
    assert_eq!(fs::read(&effects_path)?, effects_before);
    assert_eq!(
        storage.pack_store.read_verified_with_budget(
            &first.revision_digest(),
            &PackReadBudget::new(MAX_EVENT_BYTES)
        )?,
        before
    );
    let history = storage.review_history()?;
    let (batch, _) = history
        .selection
        .batches
        .last()
        .ok_or("missing review batch")?;
    assert_eq!(batch.deltas.len(), 2);
    assert_eq!(
        batch
            .deltas
            .iter()
            .filter(|delta| delta.family == FAMILY_EVENT_REVISION)
            .count(),
        1
    );
    assert_eq!(
        batch
            .deltas
            .iter()
            .filter(|delta| delta.family == ROOT_REACHABILITY_FAMILY)
            .count(),
        1
    );
    drop(snapshot);
    let release = storage.preview_event_hold_release(
        &first.event_id,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert_eq!(release.holds.len(), holds_before.len());
    let released = storage.release_event_holds(
        &first.event_id,
        release.approval_digest,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert_eq!(released.released_holds, holds_before.len());
    assert!(
        storage
            .projection
            .try_snapshot_latest()?
            .holds()
            .all(|hold| !hold.active)
    );
    assert_eq!(fs::read(&effects_path)?, effects_before);
    Ok(())
}

#[test]
fn investigate_resolve_reopen_and_exact_retry_verify_complete_original_provenance() -> TestResult {
    let dir = Directory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, PRINCIPAL, TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let first = event("event:investigation", false, true)?;
    publish(&mut storage, &regions, &first)?;
    let (cx, tree) = operator(&config, &first.event_id, PRINCIPAL, true)?;
    let investigate = request(&first, ReviewDisposition::Investigate);
    let preview = storage.preview_event_review(&investigate, &cx, &tree, TimestampNs(1))?;
    let report = storage.commit_event_review(
        &investigate,
        preview.approval(),
        &cx,
        &tree,
        TimestampNs(1),
    )?;
    let resolve = request(report.preview.review().event(), ReviewDisposition::Resolve);
    let preview = storage.preview_event_review(&resolve, &cx, &tree, TimestampNs(1))?;
    let resolved =
        storage.commit_event_review(&resolve, preview.approval(), &cx, &tree, TimestampNs(1))?;
    assert_eq!(resolved.preview.review().event().revision, 3);
    storage.shutdown_and_flush()?;
    let mut storage = StorageEngine::open_for_event_review(&config, Some(&dir.0))?;
    let view = storage.inspect_event_review(&first.event_id, &cx, &tree, TimestampNs(1))?;
    assert_eq!(view.event.state, EventState::Resolved);
    assert_eq!(
        view.review.as_ref(),
        Some(resolved.preview.review().record())
    );
    assert!(
        storage
            .projection
            .try_snapshot_latest()?
            .get_event(&first.event_id)
            .ok_or("missing event")?
            .tamper_open
    );
    // Later unrelated canonical work and pending effects cannot turn an exact readback into
    // a new review or require automatic effect cancellation.
    publish(
        &mut storage,
        &regions,
        &event("event:unrelated", false, false)?,
    )?;
    pending_effect(&storage)?;
    let head = storage.projection.head_anchor();
    let journal = storage.review_effect_owner()?;
    let effect_root = journal.last_root();
    drop(journal);
    let replay =
        storage.commit_event_review(&resolve, preview.approval(), &cx, &tree, TimestampNs(1))?;
    assert!(!replay.published);
    assert!(replay.preview.already_published());
    assert_eq!(
        replay.receipt.commit_sequence,
        resolved.receipt.commit_sequence
    );
    assert_eq!(storage.projection.head_anchor(), head);
    assert_eq!(storage.review_effect_owner()?.last_root(), effect_root);
    let terminal_request = request(&view.event, ReviewDisposition::Investigate);
    assert!(
        storage
            .preview_event_review(&terminal_request, &cx, &tree, TimestampNs(1))
            .is_err()
    );
    assert!(
        storage
            .commit_event_review(
                &investigate,
                report.preview.approval(),
                &cx,
                &tree,
                TimestampNs(1)
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn stale_head_conflicting_statement_scope_and_cancel_refuse_without_append() -> TestResult {
    let dir = Directory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, PRINCIPAL, TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let first = event("event:stale", false, false)?;
    publish(&mut storage, &regions, &first)?;
    let (cx, tree) = operator(&config, &first.event_id, PRINCIPAL, true)?;
    let request = request(&first, ReviewDisposition::Resolve);
    let preview = storage.preview_event_review(&request, &cx, &tree, TimestampNs(1))?;
    publish(
        &mut storage,
        &regions,
        &event("event:other-head", false, false)?,
    )?;
    let head = storage.projection.head_anchor();
    assert!(matches!(
        storage.commit_event_review(&request, preview.approval(), &cx, &tree, TimestampNs(1)),
        Err(NativeEventReviewError::Review(ReviewError::StaleApproval))
    ));
    assert_eq!(storage.projection.head_anchor(), head);
    let (read_cx, read_tree) = operator(&config, &first.event_id, PRINCIPAL, false)?;
    assert!(
        storage
            .commit_event_review(
                &request,
                preview.approval(),
                &read_cx,
                &read_tree,
                TimestampNs(1)
            )
            .is_err()
    );
    let (expired, expired_tree) = operator_with_deadline(
        &config,
        &first.event_id,
        PRINCIPAL,
        true,
        Some(TimestampNs(1)),
    )?;
    assert!(matches!(
        storage.preview_event_review(&request, &expired, &expired_tree, TimestampNs(2)),
        Err(NativeEventReviewError::Review(ReviewError::Unauthorized))
    ));
    let (wrong_cx, wrong_tree) =
        operator(&config, &EventId::parse("event:another")?, PRINCIPAL, true)?;
    assert!(
        storage
            .preview_event_review(&request, &wrong_cx, &wrong_tree, TimestampNs(1))
            .is_err()
    );
    let (cancel_cx, mut cancel_tree) = operator(&config, &first.event_id, PRINCIPAL, true)?;
    cancel_cx.request_cancellation(&mut cancel_tree, TimestampNs(1))?;
    assert!(matches!(
        storage.preview_event_review(&request, &cancel_cx, &cancel_tree, TimestampNs(1)),
        Err(NativeEventReviewError::Review(ReviewError::Cancelled))
    ));
    let fresh = storage.preview_event_review(&request, &cx, &tree, TimestampNs(1))?;
    let committed =
        storage.commit_event_review(&request, fresh.approval(), &cx, &tree, TimestampNs(1))?;
    let head = storage.projection.head_anchor();
    let mut conflict = request.clone();
    conflict.reason.push_str(" with a different statement");
    assert!(
        storage
            .commit_event_review(&conflict, fresh.approval(), &cx, &tree, TimestampNs(1))
            .is_err()
    );
    let (other, other_tree) = operator(&config, &first.event_id, "principal:other-reviewer", true)?;
    assert!(
        storage
            .commit_event_review(
                &request,
                committed.preview.approval(),
                &other,
                &other_tree,
                TimestampNs(1)
            )
            .is_err()
    );
    assert_eq!(storage.projection.head_anchor(), head);
    Ok(())
}

#[test]
fn outstanding_or_missing_effect_custody_never_becomes_permission_to_review() -> TestResult {
    let dir = Directory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, PRINCIPAL, TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let first = event("event:pending", false, false)?;
    publish(&mut storage, &regions, &first)?;
    let (cx, tree) = operator(&config, &first.event_id, PRINCIPAL, true)?;
    let request = request(&first, ReviewDisposition::Resolve);
    let preview = storage.preview_event_review(&request, &cx, &tree, TimestampNs(1))?;
    pending_effect(&storage)?;
    let head = storage.projection.head_anchor();
    assert!(matches!(
        storage.commit_event_review(&request, preview.approval(), &cx, &tree, TimestampNs(1)),
        Err(NativeEventReviewError::Review(ReviewError::OpenEffects))
    ));
    assert_eq!(storage.projection.head_anchor(), head);
    storage.shutdown_and_flush()?;
    let path = dir
        .0
        .join(fss_reference::reference_deployment::RELATIVE_PATH_EFFECTS);
    fs::rename(&path, path.with_extension("retained-original"))?;
    assert!(StorageEngine::open_for_event_review(&config, Some(&dir.0)).is_err());
    assert!(
        !path.exists(),
        "review opener must never initialize a missing effect history"
    );
    Ok(())
}

#[test]
fn corrupt_statement_or_replaced_effect_owner_refuses_exact_retry_without_repair() -> TestResult {
    for corrupt in [true, false] {
        let dir = Directory::new()?;
        let config = manifest()?;
        let regions = DaemonRegionTree::initialize(&config, PRINCIPAL, TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        let first = event("event:tamper", false, false)?;
        publish(&mut storage, &regions, &first)?;
        let (cx, tree) = operator(&config, &first.event_id, PRINCIPAL, true)?;
        let request = request(&first, ReviewDisposition::Reject);
        let preview = storage.preview_event_review(&request, &cx, &tree, TimestampNs(1))?;
        let report = storage.commit_event_review(
            &request,
            preview.approval(),
            &cx,
            &tree,
            TimestampNs(1),
        )?;
        let head = storage.projection.head_anchor();
        if corrupt {
            let digest = report.preview.review().record().digest();
            let location = storage
                .pack_store
                .lookup(&digest)?
                .ok_or("statement disappeared")?;
            let mut file = OpenOptions::new().write(true).open(
                storage
                    .pack_store
                    .packs_dir()
                    .join(location.pack_id.file_name()),
            )?;
            file.seek(SeekFrom::Start(
                location.offset + PACK_RECORD_HEADER_LEN as u64,
            ))?;
            file.write_all(&[0xff])?;
            file.sync_all()?;
            assert!(
                storage
                    .inspect_event_review(&first.event_id, &cx, &tree, TimestampNs(1))
                    .is_err()
            );
        } else {
            let path = dir
                .0
                .join(fss_reference::reference_deployment::RELATIVE_PATH_EFFECTS);
            let bytes = fs::read(&path)?;
            fs::rename(&path, path.with_extension("retained-original"))?;
            fs::write(&path, bytes)?;
        }
        assert!(
            storage
                .commit_event_review(&request, preview.approval(), &cx, &tree, TimestampNs(1))
                .is_err()
        );
        assert_eq!(storage.projection.head_anchor(), head);
    }
    Ok(())
}

#[test]
fn same_inode_effect_rollback_blocks_retry_and_new_successor_but_allows_historical_inspection()
-> TestResult {
    let dir = Directory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, PRINCIPAL, TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let first = event("event:effect-ancestry", false, false)?;
    publish(&mut storage, &regions, &first)?;
    let (cx, tree) = operator(&config, &first.event_id, PRINCIPAL, true)?;
    pending_effect(&storage)?;
    {
        let mut effects = storage.review_effect_owner()?;
        effects.transition(
            &OperationId::parse("op:unrelated-review-effect")?,
            EffectState::Failed,
            TimestampNs(21),
            Some(ContentDigest::sha256(b"failed-effect-evidence")),
            Some("ERR-TEST-FAILURE-001".to_owned()),
        )?;
    }
    let investigate = request(&first, ReviewDisposition::Investigate);
    let preview = storage.preview_event_review(&investigate, &cx, &tree, TimestampNs(1))?;
    let committed = storage.commit_event_review(
        &investigate,
        preview.approval(),
        &cx,
        &tree,
        TimestampNs(1),
    )?;
    let original_pin = storage.review_effect_owner()?.store_pin();
    let path = dir
        .0
        .join(fss_reference::reference_deployment::RELATIVE_PATH_EFFECTS);
    fs::write(&path, [])?; // Preserve the inode while removing its approved historical prefix.
    assert_eq!(storage.review_effect_owner()?.store_pin(), original_pin);
    let head = storage.projection.head_anchor();
    assert!(
        storage
            .inspect_event_review(&first.event_id, &cx, &tree, TimestampNs(1))
            .is_ok()
    );
    assert!(matches!(
        storage.commit_event_review(&investigate, preview.approval(), &cx, &tree, TimestampNs(1)),
        Err(NativeEventReviewError::Review(ReviewError::CustodyMismatch))
    ));
    let resolve = request(
        committed.preview.review().event(),
        ReviewDisposition::Resolve,
    );
    assert!(matches!(
        storage.preview_event_review(&resolve, &cx, &tree, TimestampNs(1)),
        Err(NativeEventReviewError::Review(ReviewError::CustodyMismatch))
    ));
    assert_eq!(storage.projection.head_anchor(), head);
    Ok(())
}
