#![forbid(unsafe_code)]
//! Native observer metadata custody, exact retries, and conservative cold readback.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    BoundAnswer, CaptureInterval, ClockBasis, ContextAuthority, KnowledgeState,
    ObserverAnswerValue, ObserverBeatReceipt, ObserverExecutionTier, ObserverLineage,
    ObserverPlaneLocks, OperationId, PrincipalId, ProvenanceClass, ProviderRetentionClass,
    RootAuthoritySpec, RuntimeGrant, SensorId, TimestampNs,
};
use fss_pack::{PACK_KIND_RAW_PAYLOAD, PACK_RECORD_HEADER_LEN};
use fss_projection_store::{CoverageStatus, ProjectionStore, SensorLivenessStatus};
use fss_reference::ReplayCx;
use fss_reference::agent_report_catalog::{
    ObserverCatalogCurrentness, ObserverCatalogGap, ReportCatalogFamily, ReportCatalogFilter,
    ReportCatalogLimits, ReportCatalogRequest, query_report_catalog,
};
use fss_reference::ingest::privacy_mask::binding_digest;
use fss_reference::observer_cognition::retained::{
    RetainedObserverBeatMetadata, RetainedObserverEventKind,
};

use super::*;
use crate::{DaemonRegionTree, SiteManifest};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SITE: &str = "site-observer-publication";
const PRIVATE_ANSWER: &str = "private-answer-must-not-be-retained";
const PRIVATE_LOG: &str = "private-provider-log-must-not-be-retained";

struct Directory(PathBuf);

impl Directory {
    fn new(label: &str) -> Test<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fss-observer-publication-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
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

struct Fixture {
    manifest: SiteManifest,
    regions: DaemonRegionTree,
    storage: StorageEngine,
    directory: Directory,
}

impl Fixture {
    fn new(label: &str) -> Test<Self> {
        let directory = Directory::new(label)?;
        let manifest = SiteManifest::parse_json(
            r#"{
                "schema":"fss.site_manifest.v1", "site_id":"site-observer-publication",
                "ring_cap_bytes":67108864, "retain_hot_ns":86400000000000,
                "soft_watermark_pct":75, "hard_watermark_pct":95,
                "pack_target_bytes":65536, "scrub_budget_bytes_per_tick":1048576,
                "cameras":[{
                    "sensor_id":"sensor:observer", "adapter":"synthetic",
                    "endpoint":"synthetic://observer", "zone_id":"yard",
                    "dimensions":[32,32], "failure_domains":["power:observer"]
                }]
            }"#,
        )?;
        let regions = DaemonRegionTree::initialize(
            &manifest,
            "principal:observer-publication",
            TimestampNs(0),
        )?;
        let storage = StorageEngine::open(&manifest, Some(&directory.0))?;
        Ok(Self { manifest, regions, storage, directory })
    }

    fn gap(&self, recorded_at: i128) -> RetainedObserverEvent {
        RetainedObserverEvent {
            site_id: SITE.to_owned(),
            daemon_id: "daemon:observer-publication".to_owned(),
            evidence_basis: self.storage.projection.head_anchor(),
            recorded_at_ns: TimestampNs(recorded_at),
            event: RetainedObserverEventKind::Gap {
                sensor_id: None,
                reason: "fixture_continuity_unknown".to_owned(),
                dropped_count: 0,
            },
        }
    }

    fn publish(
        &mut self,
        records: &[RetainedObserverEvent],
    ) -> Result<StorageCommitReceipt, DaemonError> {
        self.storage.publish_observer_events_with_authority(
            records,
            self.regions.storage_ledger_cx(),
            self.regions.region_tree(),
        )
    }

    fn coverage(&mut self, now: i128) -> Test<StorageCommitReceipt> {
        Ok(self.storage.commit_coverage_and_liveness(
            &SensorId::parse("sensor:observer")?,
            "yard",
            CoverageStatus::NotObservable,
            SensorLivenessStatus::Degraded,
            1,
            TimestampNs(now),
            TimestampNs(now),
            self.regions.storage_ledger_cx(),
            self.regions.region_tree(),
        )?)
    }

    fn reopen(self) -> Test<Self> {
        let Self { manifest, regions, storage, directory } = self;
        drop(storage);
        let storage = StorageEngine::open(&manifest, Some(&directory.0))?;
        Ok(Self { manifest, regions, storage, directory })
    }
}

fn assert_original_receipt(actual: &StorageCommitReceipt, original: &StorageCommitReceipt) {
    assert_eq!(actual.commit_sequence, original.commit_sequence);
    assert_eq!(actual.batch_id, original.batch_id);
    assert_eq!(actual.batch_digest, original.batch_digest);
    assert_eq!(actual.authority_root, original.authority_root);
    assert_eq!(actual.history_root, original.history_root);
    assert_eq!(actual.fsyncs_executed, 0);
}

fn request_digest(records: &[RetainedObserverEvent]) -> Test<ContentDigest> {
    let digests = records.iter()
        .map(RetainedObserverEvent::digest)
        .collect::<Result<BTreeSet<_>, _>>()?;
    let mut encoder = CanonicalEncoder::new();
    encoder.text(OBSERVER_PUBLICATION_DOMAIN);
    encoder.u32(digests.len() as u32);
    for digest in digests {
        encoder.digest(digest);
    }
    Ok(ContentDigest::sha256(&encoder.finish_checked()?))
}

fn event_delta(record: &RetainedObserverEvent) -> Test<EvidenceDelta> {
    let digest = record.digest()?;
    Ok(EvidenceDelta {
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
    })
}

#[test]
fn exact_set_retries_preserve_original_receipts_across_reopen() -> Test {
    let mut fixture = Fixture::new("retry")?;
    let first = fixture.gap(10);
    let second = fixture.gap(11);
    let records = [first.clone(), second.clone()];
    let original = fixture.publish(&records)?;
    fixture.coverage(20)?;
    let head = fixture.storage.projection.head_anchor();
    let reordered = [second, first.clone(), first];

    assert!(fixture.publish(&records[..1]).is_err());
    assert_eq!(fixture.storage.projection.head_anchor(), head);
    assert!(fixture.storage.pending_observer_request.is_none());
    let replay = fixture.publish(&reordered)?;
    assert_original_receipt(&replay, &original);
    assert_eq!(fixture.storage.projection.head_anchor(), head);

    fixture = fixture.reopen()?;
    assert!(fixture.publish(&records[..1]).is_err());
    assert_eq!(fixture.storage.projection.head_anchor(), head);
    assert!(fixture.storage.pending_observer_request.is_none());
    let cold = fixture.publish(&records)?;
    assert_original_receipt(&cold, &original);
    assert_eq!(fixture.storage.projection.head_anchor(), head);

    for record in records {
        let bytes = fixture.storage.pack_store.read_verified(&record.digest()?)?;
        assert_eq!(RetainedObserverEvent::decode(&bytes)?, record);
    }
    Ok(())
}

#[test]
fn preflight_refusal_can_retry_original_basis_after_coverage_progress() -> Test {
    let mut fixture = Fixture::new("old-basis")?;
    fixture.coverage(1)?;
    let record = fixture.gap(2);
    let original_basis = record.evidence_basis;
    fixture.storage.quota_pinned.store(true, Ordering::Release);
    assert!(matches!(
        fixture.publish(std::slice::from_ref(&record)),
        Err(DaemonError::StorageQuotaPinned { .. })
    ));
    assert_eq!(fixture.storage.projection.head_anchor(), original_basis);
    assert!(fixture.storage.pending_observer_request.is_none());
    assert!(fixture.storage.pack_store.lookup(&record.digest()?)?.is_none());

    fixture.storage.quota_pinned.store(false, Ordering::Release);
    fixture.coverage(3)?;
    let intervening = fixture.storage.projection.head_anchor();
    assert!(intervening.commit_sequence > original_basis.commit_sequence);
    let committed = fixture.publish(std::slice::from_ref(&record))?;
    assert!(committed.commit_sequence > intervening.commit_sequence);
    let decoded = RetainedObserverEvent::decode(
        &fixture.storage.pack_store.read_verified(&record.digest()?)?,
    )?;
    assert_eq!(decoded.evidence_basis, original_basis);
    Ok(())
}

#[test]
fn invalid_site_basis_count_and_metadata_never_partially_publish() -> Test {
    let mut fixture = Fixture::new("admission")?;
    let genesis = fixture.gap(0).evidence_basis;
    fixture.coverage(1)?;
    let valid = fixture.gap(2);
    fixture.coverage(3)?;
    let head = fixture.storage.projection.head_anchor();

    let mut foreign = valid.clone();
    foreign.site_id = "another-site".to_owned();
    let mut forged = valid.clone();
    forged.evidence_basis.history_root = ContentDigest::sha256(b"forged historical prefix");
    let mut future = valid.clone();
    future.evidence_basis.commit_sequence = head.commit_sequence + 1;
    let mut forged_genesis = valid.clone();
    forged_genesis.evidence_basis = genesis;
    forged_genesis.evidence_basis.authority_root = ContentDigest::sha256(b"foreign genesis");
    let mut malformed = valid.clone();
    malformed.recorded_at_ns = TimestampNs(-1);

    for invalid_record in [foreign, forged, future, forged_genesis, malformed] {
        assert!(fixture.publish(&[valid.clone(), invalid_record]).is_err());
        assert_eq!(fixture.storage.projection.head_anchor(), head);
        assert!(fixture.storage.pending_observer_request.is_none());
        assert!(fixture.storage.pack_store.lookup(&valid.digest()?)?.is_none());
    }
    assert!(fixture.publish(&[]).is_err());
    assert!(fixture.publish(&vec![valid; MAX_OBSERVER_PUBLICATION_EVENTS + 1]).is_err());
    assert_eq!(fixture.storage.projection.head_anchor(), head);
    Ok(())
}

#[test]
fn mixed_prior_and_new_groups_never_append_the_uncommitted_subset() -> Test {
    let mut fixture = Fixture::new("mixed")?;
    let old = fixture.gap(1);
    let new = fixture.gap(2);
    let original = fixture.publish(std::slice::from_ref(&old))?;
    let head = fixture.storage.projection.head_anchor();

    assert!(fixture.publish(&[old.clone(), new.clone()]).is_err());
    assert_eq!(fixture.storage.projection.head_anchor(), head);
    assert!(fixture.storage.pack_store.lookup(&new.digest()?)?.is_none());
    assert!(fixture.storage.pending_observer_request.is_none());
    assert_original_receipt(
        &fixture.publish(std::slice::from_ref(&old))?,
        &original,
    );

    let next = fixture.publish(std::slice::from_ref(&new))?;
    assert!(next.commit_sequence > original.commit_sequence);
    let latest = fixture.storage.projection.head_anchor();
    assert!(fixture.publish(&[old, new]).is_err());
    assert_eq!(fixture.storage.projection.head_anchor(), latest);
    Ok(())
}

#[test]
fn pending_lost_result_reconciles_without_trusting_the_generation_cache() -> Test {
    let mut fixture = Fixture::new("lost-result")?;
    let record = fixture.gap(1);
    let original = fixture.publish(std::slice::from_ref(&record))?;
    let head = fixture.storage.projection.head_anchor();

    // Model the state cut after durable publication but before the writer records success.
    fixture.storage.pending_observer_request = Some(request_digest(std::slice::from_ref(&record))?);
    fixture.storage.object_generations.lock()
        .map_err(|_| "generation cache poisoned")?
        .remove(&event_delta(&record)?.object_id);
    let different = fixture.gap(2);
    assert!(fixture.publish(&[different]).is_err());
    assert_eq!(fixture.storage.projection.head_anchor(), head);
    assert!(fixture.storage.pending_observer_request.is_some());

    let reconciled = fixture.publish(std::slice::from_ref(&record))?;
    assert_original_receipt(&reconciled, &original);
    assert_eq!(fixture.storage.projection.head_anchor(), head);
    assert!(fixture.storage.pending_observer_request.is_none());
    assert_eq!(
        fixture.storage.object_generations.lock()
            .map_err(|_| "generation cache poisoned")?
            .get(&event_delta(&record)?.object_id),
        Some(&1),
    );
    Ok(())
}

#[test]
fn ambiguous_unpublished_request_requires_reopen_and_leaves_coverage_available() -> Test {
    let mut fixture = Fixture::new("unknown-outcome")?;
    let record = fixture.gap(1);
    let pending = request_digest(std::slice::from_ref(&record))?;
    fixture.storage.pending_observer_request = Some(pending);
    let head = fixture.storage.projection.head_anchor();

    assert!(fixture.publish(std::slice::from_ref(&record)).is_err());
    assert_eq!(fixture.storage.projection.head_anchor(), head);
    assert_eq!(fixture.storage.pending_observer_request, Some(pending));
    assert!(fixture.storage.pack_store.lookup(&record.digest()?)?.is_none());

    fixture.coverage(2)?;
    let progressed = fixture.storage.projection.head_anchor();
    assert!(progressed.commit_sequence > head.commit_sequence);
    assert!(fixture.publish(std::slice::from_ref(&record)).is_err());
    assert_eq!(fixture.storage.projection.head_anchor(), progressed);
    assert_eq!(fixture.storage.pending_observer_request, Some(pending));

    fixture = fixture.reopen()?;
    assert!(fixture.storage.pending_observer_request.is_none());
    let committed = fixture.publish(std::slice::from_ref(&record))?;
    assert!(committed.commit_sequence > progressed.commit_sequence);
    assert_eq!(
        RetainedObserverEvent::decode(
            &fixture.storage.pack_store.read_verified(&record.digest()?)?,
        )?.evidence_basis,
        head,
    );
    Ok(())
}

#[test]
fn corrupt_retained_metadata_refuses_exact_retry_without_another_commit() -> Test {
    let mut fixture = Fixture::new("corruption")?;
    let record = fixture.gap(1);
    fixture.publish(std::slice::from_ref(&record))?;
    let head = fixture.storage.projection.head_anchor();
    let digest = record.digest()?;
    let location = fixture.storage.pack_store.lookup(&digest)?.ok_or("metadata location")?;
    let path = fixture.storage.pack_store.packs_dir().join(location.pack_id.file_name());
    let first_byte = *record.encode()?.first().ok_or("empty metadata")?;
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.seek(SeekFrom::Start(location.offset + PACK_RECORD_HEADER_LEN as u64))?;
    file.write_all(&[first_byte ^ 0xff])?;
    file.sync_all()?;

    assert!(fixture.publish(std::slice::from_ref(&record)).is_err());
    assert_eq!(fixture.storage.projection.head_anchor(), head);
    Ok(())
}

#[test]
fn valid_checksum_with_wrong_pack_kind_cannot_reconcile_a_canonical_declaration() -> Test {
    let mut fixture = Fixture::new("wrong-kind")?;
    let record = fixture.gap(1);
    let digest = record.digest()?;
    let proposal = CommitProposal {
        request_digest: ContentDigest::sha256(b"fixture-wrong-kind"),
        sensor_scope: "observer:fixture".to_owned(),
        objects: vec![OwnedPackObject::with_digest(
            PACK_KIND_RAW_PAYLOAD, 0, record.encode()?, digest,
        )],
        deltas: vec![event_delta(&record)?],
        batch_id_prefix: "observer-fixture".to_owned(),
    };
    fixture.storage.combiner.submit_with_authority(
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
        proposal,
    )?;
    fixture = fixture.reopen()?;
    let head = fixture.storage.projection.head_anchor();
    assert_eq!(fixture.storage.pack_store.read_verified(&digest)?, record.encode()?);
    assert_eq!(
        fixture.storage.pack_store.lookup(&digest)?.ok_or("retained object")?.object_kind,
        PACK_KIND_RAW_PAYLOAD,
    );
    assert!(fixture.publish(std::slice::from_ref(&record)).is_err());
    assert_eq!(fixture.storage.projection.head_anchor(), head);
    Ok(())
}

fn beat() -> Test<ObserverBeatReceipt> {
    Ok(ObserverBeatReceipt {
        session_id: "session:observer-publication".to_owned(),
        memory_epoch: 1,
        question_epoch: 2,
        beat_seq: 3,
        sensor_id: SensorId::parse("sensor:observer")?,
        frame_anchor_start: 10,
        frame_anchor_end: 11,
        source_frame_digest: ContentDigest::sha256(b"source-metadata-does-not-retain"),
        redaction_receipt_digest: ContentDigest::sha256(b"redaction-proof-not-reconstructed"),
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
        provider_log_id: Some(PRIVATE_LOG.to_owned()),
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
        transcript_capsule_digest: Some(ContentDigest::sha256(b"private-transcript-reference")),
        plane_locks: ObserverPlaneLocks::all_locked(),
    })
}

fn reader(root: &Path, request: &ReportCatalogRequest) -> Test<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:observer-publication".to_owned(),
        operation_id: OperationId::parse("operation:observer-publication")?,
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
    Ok(ReplayCx::from_context_authority_read_only(&authority, root)?)
}

#[test]
fn cold_native_catalog_retains_original_identity_without_source_or_effect_authority() -> Test {
    let mut fixture = Fixture::new("catalog")?;
    let original = beat()?;
    let mut record = fixture.gap(20);
    record.event = RetainedObserverEventKind::BeatAccepted(
        RetainedObserverBeatMetadata::from_receipt(&original)?,
    );
    let committed = fixture.publish(std::slice::from_ref(&record))?;
    let digest = record.digest()?;
    let bytes = fixture.storage.pack_store.read_verified(&digest)?;
    for secret in [PRIVATE_ANSWER, PRIVATE_LOG] {
        assert!(!bytes.windows(secret.len()).any(|window| window == secret.as_bytes()));
    }
    assert!(fixture.storage.pack_store.lookup(&original.source_frame_digest)?.is_none());
    assert!(fixture.storage.pack_store.lookup(&original.redaction_receipt_digest)?.is_none());
    assert!(fixture.storage.pack_store.lookup(&original.receipt_digest())?.is_none());

    let publication = fixture.storage.combiner.verified_batches_at(
        &[committed.commit_sequence], ReceiptProofBudget::default(),
    )?.ok_or("canonical publication")?;
    let (batch, _) = publication.selection.batches.first().ok_or("publication batch")?;
    assert_eq!(batch.deltas, vec![event_delta(&record)?]);
    assert_eq!(batch.children.len(), 1);
    assert!(batch.children.contains(&digest));

    // The read opens the durable native layout after all writable owners have gone away.
    let Fixture { storage, directory, .. } = fixture;
    drop(storage);
    let request = ReportCatalogRequest {
        filter: ReportCatalogFilter {
            family: Some(ReportCatalogFamily::ObserverEvent),
            ..ReportCatalogFilter::default()
        },
        principal: PrincipalId::parse("principal:observer-publication")?,
        max_entries: 16,
        expected_anchor: None,
        continuation: None,
    };
    let cx = reader(&directory.0, &request)?;
    let query = query_report_catalog(
        &directory.0, &request, ReportCatalogLimits::default(), &cx, &|| false,
    )?;
    assert_eq!(query.scanned_reports, 1);
    assert_eq!(query.rows.len(), 1);
    let row = query.rows.first().ok_or("observer row")?;
    assert_eq!(row.record_digest, digest);
    assert_eq!(row.committed_sequence, committed.commit_sequence);
    let metadata = row.observer_event.as_ref().ok_or("observer metadata")?;
    assert_eq!(metadata.evidence_basis, record.evidence_basis);
    assert_eq!(metadata.currentness, ObserverCatalogCurrentness::HistoricalReceiptUnrevalidated);
    for gap in [
        ObserverCatalogGap::AnswerContentNotRetained,
        ObserverCatalogGap::SourceCustodyNotRevalidated,
        ObserverCatalogGap::CurrentPrivacyNotRevalidated,
        ObserverCatalogGap::RedactionProofNotRevalidated,
    ] {
        assert!(metadata.gaps.contains(&gap));
    }
    let json = metadata.to_json();
    assert!(json.contains(&original.receipt_digest().to_text()));
    assert!(json.contains("\"provenance\":\"vendor_claimed\""));
    assert!(json.contains("\"declared_knowledge_state\":\"estimated\""));
    assert!(json.contains("\"answer_content\":\"not_retained\""));
    assert!(json.contains("\"effect_authority\":false"));
    assert!(!json.contains(PRIVATE_ANSWER));
    assert!(!json.contains(PRIVATE_LOG));
    assert!(
        !json.contains(
            &original
                .transcript_capsule_digest
                .ok_or("transcript digest")?
                .to_text()
        )
    );
    cx.drain_and_finalize();
    Ok(())
}
