#![forbid(unsafe_code)]
//! `StorageRegion` orchestrating `PackStore` (`A1`), `MerkleEpochLedger` (`A2`),
//! `MvccProjectionStore` + `CommitCombiner` (`A3`), hold-safe retention ring compaction, and
//! incremental `BackgroundScrubber` (`A4`).
//!
//! Semantic plane: `"authority"`.

mod event_review;
mod events;
pub(crate) mod forward_requests;
mod gop;
mod integrity;
mod live_evidence;
pub(crate) mod notification_authority;
pub(crate) mod notification_cancellation;
pub(crate) mod notification_candidates;
pub(crate) mod notification_reconciliation;
pub(crate) mod privacy;
pub(crate) mod reference_deletions;
mod retention;
mod snapshot;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use fss_core::{
    CanonicalEncode, CanonicalEncoder, CaptureInterval, ContentDigest, EventHypothesis, EventState,
    EvidenceDelta, ObjectId, Plane, RegionTree, SensorId, TimestampNs,
};
use fss_ipc::ActiveScrubStatus;
use fss_ledger::{EpochLedgerConfig, IncompleteTailPolicy, MerkleEpochLedger};
use fss_pack::{
    BackgroundScrubber, CapacityPressure, CompactionPolicy, PACK_KIND_MEDIA_CHUNK,
    PACK_KIND_METADATA, PackConfig, PackStore, RetentionCandidate, RetentionEvictionBatch,
    RetentionPlanOutcome, RetentionRingConfig, ScrubBudget, SensorRetentionPolicy, plan_retention,
};
use fss_projection_store::{
    CanonicalBatchSource, CommitCombiner, CommitCombinerConfig, CommitProposal, CoverageStatus,
    CoverageWitnessPayload, DoctorScrubReceipt, EventRevisionPayload, FAMILY_COVERAGE_WITNESS,
    FAMILY_EVENT_REVISION, FAMILY_SENSOR_LIVENESS, LedgerPackProjectionSink, MvccProjectionStore,
    OwnedPackObject, PackStorePayloadResolver, ProjectionRecordPayload, ProjectionStore,
    SensorLivenessPayload, SensorLivenessStatus,
};
use fss_reference::agent_orient::projection_bridge::PROJECTION_SUBDIR;
use fss_reference::deletion::{
    DeletionPublicationLimits, ReferenceDeletionAuthority, ReferenceDeletionPayloadResolver,
};
use fss_reference::migration::{
    DeploymentLayoutV2, MIGRATE_INCOMPLETE_FILENAME, VerifiedMigrationBasis,
    VerifiedMigrationPayloadResolver,
};
use fss_reference::reference_deployment::{
    DEPLOYMENT_LAYOUT_FILENAME, DeploymentLayout, DeploymentLimits,
};
use fss_runtime::authority::AuthorityCx;

use crate::control::ForwardBatchWriter;
use crate::error::DaemonError;
use crate::manifest::{CameraAdapterKind, SiteManifest};
use crate::sensor::CameraFrame;
use crate::storage_types::{
    CombinerForwardWriter, map_scrub_verdict, sanitize_object_part, scrub_report_to_ipc_status,
};
use forward_requests::ForwardRequestStore;
use gop::{GopBuffer, PendingGopPublication, recover_unpublished_gops};
use integrity::{RepairObligations, recover_repair_obligations};
use retention::{
    RetainedRoot, RetentionIntent, RetiredRoot, recover_retained_roots, recover_retention_intents,
};

pub use crate::storage_types::{
    MaintenanceTickReport, StorageCommitReceipt, StorageHeadSnapshot, StorageShutdownSummary,
};
pub use event_review::{
    NativeEventReviewError, NativeEventReviewInspection, NativeEventReviewPreview,
    NativeEventReviewReport,
};
pub(crate) use live_evidence::RetainedPerceptionEvidence;
pub use notification_authority::NativeNotificationAuthority;
pub use notification_reconciliation::NativeNotificationReconciliationBasis;
pub use retention::{EventHoldReleaseEntry, EventHoldReleasePreview, EventHoldReleaseReport};

/// Authority-plane storage engine owning v2 packs, segmented Merkle epochs, MVCC projections,
/// group-commit coalescing, hold-safe ring compaction, and incremental scrubbing.
pub struct StorageEngine {
    root_dir: PathBuf,
    site_id: String,
    manifest_digest: ContentDigest,
    pack_store: Arc<PackStore>,
    projection: Arc<MvccProjectionStore>,
    combiner: Arc<CommitCombiner<LedgerPackProjectionSink>>,
    forward_requests: Arc<ForwardRequestStore>,
    object_generations: Arc<Mutex<BTreeMap<ObjectId, u64>>>,
    // The existing publication gate also owns the verified reference deletion closure.
    // Native pack tombstones remain an independent, mandatory denial authority.
    retention_gate: Arc<Mutex<ReferenceDeletionAuthority>>,
    // Immutable compatibility is shared separately so privacy reads under the publication
    // gate never need to relock it merely to verify an original metadata kind.
    migration_basis: Option<Arc<VerifiedMigrationBasis>>,
    quota_pinned: Arc<AtomicBool>,
    pinned_bytes: Arc<AtomicU64>,
    sensor_pinned_bytes: BTreeMap<String, u64>,
    retention_config: RetentionRingConfig,
    candidates: BTreeMap<String, RetentionCandidate>,
    candidate_roots: BTreeMap<String, RetainedRoot>,
    pending_deletions: Vec<RetiredRoot>,
    retention_intents: BTreeMap<ContentDigest, RetentionIntent>,
    retention_reopen_required: bool,
    repair_obligations: RepairObligations,
    integrity_reopen_required: bool,
    camera_gop_byte_limits: BTreeMap<SensorId, usize>,
    gop_buffers: BTreeMap<SensorId, GopBuffer>,
    gop_adapters: BTreeMap<SensorId, CameraAdapterKind>,
    pending_gop_publications: BTreeMap<SensorId, PendingGopPublication>,
    indeterminate_gop_commits: BTreeSet<SensorId>,
    scrubber: BackgroundScrubber,
    scrub_budget_bytes: u64,
    last_scrub_status: ActiveScrubStatus,
    pressure: CapacityPressure,
    next_delta_seq: u64,
    next_chunk_seq: u64,
    ingest_paused_reason: Option<&'static str>,
    live_search: crate::live_search::DaemonLiveSearchEngine,
}

impl StorageEngine {
    /// Open existing native review custody without creating a missing effect journal or
    /// resuming unrelated footage retirements. The same exclusive native storage owners as
    /// daemon publication are required; a running daemon therefore refuses this offline tool.
    pub fn open_for_event_review(
        manifest: &SiteManifest,
        root_override: Option<&Path>,
    ) -> Result<Self, DaemonError> {
        Self::open_for_native_notification(manifest, root_override)
    }

    /// Opens or initializes v2 storage directories (`objects/`, `ledger/`, `projections/mvcc/`,
    /// and canonical v2 `LAYOUT`) under `root_override` (or `manifest.deployment_root`).
    pub fn open(
        manifest: &SiteManifest,
        root_override: Option<&Path>,
    ) -> Result<Self, DaemonError> {
        Self::open_with_retirement_recovery(manifest, root_override, true, None)
    }

    /// Exclusively opens an existing deployment for terminal incident hold management.
    ///
    /// Canonical verification and projection recovery still run, but previously committed
    /// footage retirements are deferred. A preview or approved hold release therefore cannot
    /// retire unrelated source bytes as a side effect of opening storage. Normal daemon open
    /// and authorized retention maintenance retain their existing retirement recovery path.
    pub fn open_for_event_hold_management(
        manifest: &SiteManifest,
        root_override: Option<&Path>,
    ) -> Result<Self, DaemonError> {
        let root = root_override.unwrap_or(&manifest.deployment_root);
        let layout = fs::symlink_metadata(root.join(DEPLOYMENT_LAYOUT_FILENAME))
            .map_err(|error| DaemonError::io("event_hold_existing_layout", error))?;
        if !layout.file_type().is_file() || layout.file_type().is_symlink() {
            return Err(DaemonError::InvalidConfig {
                detail: "event hold management requires an existing regular deployment LAYOUT"
                    .to_owned(),
            });
        }
        Self::open_with_retirement_recovery(manifest, root_override, false, None)
    }

    /// Exclusively opens native alert authority without initializing lost effect custody.
    ///
    /// Source retirements remain deferred. Unlike ordinary daemon initialization, the effect
    /// journal must already exist and pass bounded exclusive replay even if it disappears
    /// after the caller's preflight. A deleted journal can never become a fresh dispatch ledger.
    pub fn open_for_native_notification(
        manifest: &SiteManifest,
        root_override: Option<&Path>,
    ) -> Result<Self, DaemonError> {
        let root = root_override.unwrap_or(&manifest.deployment_root);
        let layout = fs::symlink_metadata(root.join(DEPLOYMENT_LAYOUT_FILENAME))
            .map_err(|error| DaemonError::io("native_alert_existing_layout", error))?;
        if !layout.file_type().is_file() || layout.file_type().is_symlink() {
            return Err(DaemonError::InvalidConfig {
                detail: "native notifications require an existing regular deployment LAYOUT"
                    .to_owned(),
            });
        }
        Self::open_with_retirement_recovery(
            manifest,
            root_override,
            false,
            Some(crate::notification_delivery::MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES),
        )
    }

    fn open_with_retirement_recovery(
        manifest: &SiteManifest,
        root_override: Option<&Path>,
        resume_retirements: bool,
        existing_effect_journal_limit: Option<usize>,
    ) -> Result<Self, DaemonError> {
        let mut retention_config = RetentionRingConfig::new(
            manifest.retain_hot_ns,
            manifest.ring_cap_bytes,
            manifest.ring_cap_bytes,
            manifest.soft_watermark_pct,
            manifest.hard_watermark_pct,
        )?;
        for camera in &manifest.cameras {
            if camera.retain_hot_ns.is_some() || camera.max_sensor_bytes.is_some() {
                let policy = SensorRetentionPolicy::new(
                    camera.sensor_id.as_str(),
                    camera.retain_hot_ns.unwrap_or(manifest.retain_hot_ns),
                    camera.max_sensor_bytes.unwrap_or(manifest.ring_cap_bytes),
                )?;
                retention_config = retention_config.with_sensor_policy(policy)?;
            }
        }
        let root_dir = root_override
            .unwrap_or(&manifest.deployment_root)
            .to_path_buf();
        fs::create_dir_all(&root_dir).map_err(|err| DaemonError::io("create_deploy_root", err))?;

        // A service unit may be visible before commissioning is complete.
        // Never let a service start adopt a partial vault or a staged manifest.
        for marker in [
            fss_reference::doctor::QUICKSTART_PENDING_FILENAME,
            fss_reference::deployment_backup::RESTORE_INCOMPLETE_FILENAME,
        ] {
            match fs::symlink_metadata(root_dir.join(marker)) {
                Ok(_) => {
                    return Err(DaemonError::InvalidConfig {
                        detail: format!(
                            "deployment has an incomplete commissioning or restore marker {marker}"
                        ),
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(DaemonError::io("stat_deployment_marker", error)),
            }
        }
        // Migration activation is root-last. A present sentinel must remain a refusal even
        // when its interrupted destination already contains a syntactically valid LAYOUT.
        match fs::symlink_metadata(root_dir.join(MIGRATE_INCOMPLETE_FILENAME)) {
            Ok(_) => {
                return Err(DaemonError::InvalidConfig {
                    detail:
                        "ERR-DEPLOYMENT-MIGRATE-INCOMPLETE-001: deployment migration is incomplete"
                            .to_owned(),
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(DaemonError::io("stat_migration_sentinel", error)),
        }

        let layout_path = root_dir.join(DEPLOYMENT_LAYOUT_FILENAME);
        let needs_layout_write = match fs::symlink_metadata(&layout_path) {
            Ok(meta) => {
                if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                    return Err(DaemonError::InvalidConfig {
                        detail: "LAYOUT path exists but is not a regular file".to_owned(),
                    });
                }
                let text = fs::read_to_string(&layout_path)
                    .map_err(|err| DaemonError::io("read_layout", err))?;
                if let Ok(v2) = DeploymentLayoutV2::parse_canonical_text(&text) {
                    if v2.site_lineage != manifest.site_id {
                        return Err(DaemonError::InvalidConfig {
                            detail: format!(
                                "existing v2 LAYOUT site_lineage `{}` does not match manifest site_id `{}`",
                                v2.site_lineage, manifest.site_id
                            ),
                        });
                    }
                    false
                } else if DeploymentLayout::parse_canonical_text(&text).is_ok() {
                    return Err(DaemonError::InvalidConfig {
                        detail: format!(
                            "ERR-DEPLOYMENT-FORMAT-V1-001: deployment root `{}` uses legacy v1 layout; run `fss migrate --from {} --to <new-v2-root>` first",
                            root_dir.display(),
                            root_dir.display()
                        ),
                    });
                } else {
                    return Err(DaemonError::InvalidConfig {
                        detail:
                            "existing LAYOUT matches neither canonical v1 nor canonical v2 schema"
                                .to_owned(),
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Err(err) => return Err(DaemonError::io("stat_layout", err)),
        };

        let pack_cfg = PackConfig {
            target_pack_bytes: manifest.pack_target_bytes,
            ..PackConfig::default()
        };
        let pack_store = Arc::new(PackStore::open(&root_dir, pack_cfg)?);
        let ledger = MerkleEpochLedger::open(
            root_dir.join("ledger"),
            &manifest.site_id,
            EpochLedgerConfig::default(),
            IncompleteTailPolicy::Reject,
        )?;
        let canonical_objects = ledger.snapshot_objects();
        // Replay the exact deletion owner over verified historical batches. Current object
        // aliases cannot erase denial. Only deletion metadata is hydrated; source bytes
        // intentionally removed by a plan are neither required nor resurrected.
        let migration = reference_deletions::migration_basis(&root_dir, &ledger)?;
        let mut reference_deletions = match &migration {
            Some(basis) => ReferenceDeletionAuthority::with_migration_basis(
                DeletionPublicationLimits::default(),
                Arc::clone(basis),
            ),
            None => ReferenceDeletionAuthority::new(DeletionPublicationLimits::default()),
        };
        if ledger.head_anchor().commit_sequence > 0 {
            ledger.visit_batches_range(1, ledger.head_anchor().commit_sequence, &mut |batch| {
                reference_deletions::observe(&mut reference_deletions, batch, &pack_store);
                Ok(())
            })?;
        }

        let native_resolver = PackStorePayloadResolver::new(&pack_store);
        let migration_resolver = VerifiedMigrationPayloadResolver::new(
            &native_resolver,
            migration.as_deref(),
            reference_deletions.deleted_objects().clone(),
        );
        let resolver = ReferenceDeletionPayloadResolver::from_authority(
            &migration_resolver,
            &reference_deletions,
        );
        let projection = Arc::new(MvccProjectionStore::open_or_rebuild(
            root_dir.join(PROJECTION_SUBDIR),
            &ledger,
            &resolver,
        )?);
        recover_unpublished_gops(&pack_store, &canonical_objects, &projection, &ledger)?;
        let retention_intents = recover_retention_intents(&pack_store, &canonical_objects)?;
        let repair_obligations = recover_repair_obligations(
            &pack_store,
            &ledger,
            &canonical_objects,
            &projection,
            &manifest.site_id,
        )?;
        let initial_gens: BTreeMap<ObjectId, u64> = canonical_objects
            .into_iter()
            .map(|(id, rev)| (id, rev.generation))
            .collect();
        let effects_path =
            root_dir.join(fss_reference::reference_deployment::RELATIVE_PATH_EFFECTS);
        if existing_effect_journal_limit.is_none()
            && let Some(effects_parent) = effects_path.parent()
        {
            fs::create_dir_all(effects_parent)
                .map_err(|err| DaemonError::io("create_effects_dir", err))?;
        }
        let _effects_journal = match existing_effect_journal_limit {
            Some(maximum_bytes) => {
                fss_reference::DurableEffectJournal::open_existing_exclusive_bounded(
                    &effects_path,
                    maximum_bytes,
                )
            }
            None => fss_reference::DurableEffectJournal::open(
                &effects_path,
                IncompleteTailPolicy::Reject,
            ),
        }
        .map_err(|err| DaemonError::InvalidConfig {
            detail: format!("failed to open v2 effects journal: {err}"),
        })?;
        let (mut live_search, search_needs_rebuild) =
            crate::live_search::DaemonLiveSearchEngine::open_durable(
                &root_dir,
                crate::live_search::DaemonLiveSearchEngine::default_model_generation(),
                fss_search::dbsp_provenance::ProvenanceBudget::default(),
            )
            .map_err(|err| DaemonError::InvalidConfig {
                detail: format!("failed to open live search index: {err:?}"),
            })?;
        let head_anchor_at_open = projection.head_anchor();
        let head_seq = head_anchor_at_open.commit_sequence;
        if search_needs_rebuild
            || (live_search.durable_dir().is_some_and(|d| d.exists())
                && live_search.index().search_high_water() < head_seq)
        {
            let mut committed_events: Vec<(u64, EventHypothesis)> = Vec::new();
            let mut tombstoned_digests: BTreeSet<ContentDigest> =
                reference_deletions.deleted_objects().clone();
            if head_seq > 0 {
                let mut seq = 0u64;
                ledger.visit_batches_range(1, head_seq, &mut |batch| {
                    seq = seq.saturating_add(1);
                    for delta in &batch.deltas {
                        if delta.family == FAMILY_EVENT_REVISION
                            && let Ok(proj_raw) = pack_store.read_verified(&delta.payload_digest)
                            && let Ok(ProjectionRecordPayload::EventRevision(ev_payload)) =
                                ProjectionRecordPayload::decode_bytes(&proj_raw)
                            && let Ok(ev_raw) = pack_store.read_verified(&ev_payload.event_root)
                            && let Ok(event) = EventHypothesis::from_revision_bytes(&ev_raw)
                        {
                            for edge in &event.evidence {
                                if pack_store
                                    .object_tombstone(&edge.digest)
                                    .ok()
                                    .flatten()
                                    .is_some()
                                {
                                    tombstoned_digests.insert(edge.digest);
                                }
                                if let Some(cap) = edge.capsule_digest
                                    && pack_store.object_tombstone(&cap).ok().flatten().is_some()
                                {
                                    tombstoned_digests.insert(cap);
                                }
                            }
                            committed_events.push((seq, event));
                        }
                    }
                    Ok(())
                })?;
            }
            let _ = live_search.rebuild_from_committed_events(
                &committed_events,
                &tombstoned_digests,
                head_seq,
                head_anchor_at_open.authority_root,
                1,
                1,
            );
        }
        let sink =
            LedgerPackProjectionSink::new(ledger, Arc::clone(&pack_store), Arc::clone(&projection));
        let combiner = Arc::new(CommitCombiner::new(sink, CommitCombinerConfig::default())?);
        let forward_requests = Arc::new(ForwardRequestStore::open(&root_dir)?);

        // Seed monotonic chunk & delta sequences strictly past any prior daemon run's
        // committed sequence and published `gop:` root IDs so daemon restarts never collide
        // with existing PackStore virtual roots or ledger delta IDs.
        let (candidates, candidate_roots, pending_deletions, seed_seq) =
            recover_retained_roots(&pack_store, head_seq)?;

        let mut engine = Self {
            root_dir,
            site_id: manifest.site_id.clone(),
            manifest_digest: manifest.digest(),
            pack_store,
            projection,
            combiner,
            forward_requests,
            object_generations: Arc::new(Mutex::new(initial_gens)),
            retention_gate: Arc::new(Mutex::new(reference_deletions)),
            migration_basis: migration,
            quota_pinned: Arc::new(AtomicBool::new(false)),
            pinned_bytes: Arc::new(AtomicU64::new(0)),
            sensor_pinned_bytes: BTreeMap::new(),
            retention_config,
            candidates,
            candidate_roots,
            pending_deletions,
            retention_intents,
            retention_reopen_required: false,
            repair_obligations,
            integrity_reopen_required: false,
            camera_gop_byte_limits: manifest
                .cameras
                .iter()
                .map(|cam| (cam.sensor_id.clone(), cam.ring_max_bytes))
                .collect(),
            gop_buffers: BTreeMap::new(),
            gop_adapters: BTreeMap::new(),
            pending_gop_publications: BTreeMap::new(),
            indeterminate_gop_commits: BTreeSet::new(),
            scrubber: BackgroundScrubber::new(),
            scrub_budget_bytes: manifest.scrub_budget_bytes_per_tick,
            last_scrub_status: ActiveScrubStatus::Idle,
            pressure: CapacityPressure::Nominal,
            next_delta_seq: seed_seq,
            next_chunk_seq: seed_seq,
            ingest_paused_reason: None,
            live_search,
        };
        engine.refresh_retention_pins()?;
        engine.refresh_catalog_reference_pins()?;
        if resume_retirements {
            engine.resume_committed_retention_intents()?;
            engine.resume_pending_retention_deletions()?;
        }
        let current = engine.retention_plan_candidates()?;
        engine.assess_retention_pressure(&current);
        // This is the discovery point for offline readers. Even the forward
        // journal and retention recovery must be usable before it appears.
        if needs_layout_write {
            let limits_digest = DeploymentLimits::standard()
                .canonical_digest()
                .map_err(|err| DaemonError::InvalidConfig {
                    detail: format!("deployment limits canonical digest failed: {err}"),
                })?;
            let layout_v2 = DeploymentLayoutV2::new(&manifest.site_id, limits_digest);
            write_layout_v2_atomic(&engine.root_dir, &layout_v2)?;
        }
        Ok(engine)
    }

    /// Creates a [`ForwardBatchWriter`] sharing this engine's `CommitCombiner` for IPC forwarding.
    #[must_use]
    pub fn forward_writer(&self) -> Arc<dyn ForwardBatchWriter> {
        Arc::new(CombinerForwardWriter {
            combiner: Arc::clone(&self.combiner),
            forward_requests: Arc::clone(&self.forward_requests),
            projection: Arc::clone(&self.projection),
            object_generations: Arc::clone(&self.object_generations),
            retention_gate: Arc::clone(&self.retention_gate),
            pack_store: Arc::clone(&self.pack_store),
            quota_pinned: Arc::clone(&self.quota_pinned),
            pinned_bytes: Arc::clone(&self.pinned_bytes),
            cap_bytes: self.retention_config.max_total_deployment_bytes,
        })
    }

    /// Returns the active deployment root directory.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Returns the site lineage identifier owned by this storage engine.
    #[must_use]
    pub fn site_id(&self) -> &str {
        &self.site_id
    }

    /// Returns the shared MVCC projection store for read-only anchor-pinned inspection.
    #[must_use]
    pub fn projection(&self) -> &Arc<MvccProjectionStore> {
        &self.projection
    }

    /// Returns a read-only view of the live DBSP search engine bound to this storage owner (`RC-92`).
    #[must_use]
    pub const fn live_search(&self) -> &crate::live_search::DaemonLiveSearchEngine {
        &self.live_search
    }

    /// Returns a mutable handle to the live DBSP search engine owned by this storage engine (`RC-92`).
    pub fn live_search_mut(&mut self) -> &mut crate::live_search::DaemonLiveSearchEngine {
        &mut self.live_search
    }

    /// Certifies the Cross-Plane Retraction Invariant for `retracted_source` at `deletion_anchor_seq` (`RC-92`).
    pub fn certify_search_deletion_closure(
        &self,
        retracted_source: &str,
        deletion_anchor_seq: u64,
    ) -> Result<
        fss_search::dbsp_provenance::DeletionClosureWitness,
        fss_search::dbsp_provenance::ProvenanceError,
    > {
        self.live_search
            .certify_deletion_closure(retracted_source, deletion_anchor_seq)
    }

    /// Retracts a deleted or privacy-redacted source indeterminate from live search and publishes
    /// the updated checkpoint at the current authority head (`RC-92`).
    pub fn retract_live_search_source(
        &mut self,
        source_var: impl Into<String>,
        reason: impl Into<String>,
        privacy_epoch: u64,
    ) -> Result<(), fss_search::dbsp_provenance::ProvenanceError> {
        let head = self.projection.head_anchor();
        self.live_search.retract_source_and_checkpoint(
            head.commit_sequence,
            head.authority_root,
            1,
            privacy_epoch,
            source_var,
            reason,
        )
    }

    /// Returns the shared sealed packfile store for read-only verification.
    #[must_use]
    pub fn pack_store(&self) -> &Arc<PackStore> {
        &self.pack_store
    }

    /// Returns `true` when critical capacity is 100% pinned and new ingest is paused.
    #[must_use]
    pub fn is_quota_pinned(&self) -> bool {
        self.quota_pinned.load(Ordering::Acquire)
    }

    /// Returns the stable pause error identifier (`ERR-STORAGE-QUOTA-PINNED-001`) if ingest is paused.
    #[must_use]
    pub const fn ingest_paused_reason(&self) -> Option<&'static str> {
        self.ingest_paused_reason
    }

    /// Returns all currently tracked retention candidates in canonical `import_id` order.
    #[must_use]
    pub fn retention_candidates(&self) -> &BTreeMap<String, RetentionCandidate> {
        &self.candidates
    }

    /// Extends a restart gap only from a paired, previously committed offline witness
    /// for the same sensor and zone. An unclean stop has no proven shutdown time.
    pub(crate) fn recorder_open_window(
        &self,
        sensor_id: &SensorId,
        zone_id: &str,
        now: TimestampNs,
    ) -> CaptureInterval {
        let snapshot = self.projection.snapshot_latest();
        if let (Some(coverage), Some(live)) = (
            snapshot.get_coverage(sensor_id, zone_id),
            snapshot.get_sensor_liveness(sensor_id),
        ) && live.state == SensorLivenessStatus::Offline
            && coverage.status == CoverageStatus::NotObservable
            && coverage.committed_sequence == live.committed_sequence
            && live.observed_at_ns <= now
        {
            return CaptureInterval {
                earliest: live.observed_at_ns,
                latest: now,
            };
        }
        CaptureInterval::point(now)
    }

    /// Records the loss or reopening of recorder custody without advancing the source's
    /// last observation to the time of a lifecycle event.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_recorder_boundary(
        &mut self,
        sensor_id: &SensorId,
        zone_id: &str,
        liveness: SensorLivenessStatus,
        active_gaps: u32,
        window: CaptureInterval,
        last_frame: Option<TimestampNs>,
        open_hold: Option<CaptureInterval>,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<StorageCommitReceipt, DaemonError> {
        let snapshot = self.projection.snapshot_latest();
        let last_seen = last_frame
            .or_else(|| {
                snapshot
                    .get_sensor_liveness(sensor_id)
                    .map(|live| live.last_seen_ns)
            })
            .unwrap_or(window.latest)
            .min(window.latest);
        let previous = snapshot.get_coverage(sensor_id, zone_id);
        let health_conflicts = previous
            .map_or(0, |coverage| coverage.health_conflicts)
            .max(u32::from(open_hold.is_some()));
        let observed_at = window.latest;
        let window = open_hold.map_or(window, |hold| hold.hull(window));
        // If capture ends mid-hold, seal the visual loss through the recorder boundary.
        // Clock uncertainty can extend beyond the stop without advancing liveness.
        let window = if let Some(prior) = previous
            && prior.status == CoverageStatus::NotObservable
            && prior.health_conflicts > 0
            && prior.window.earliest <= observed_at
        {
            prior.window.hull(window)
        } else {
            window
        };
        self.commit_coverage_and_liveness_with_evidence(
            sensor_id,
            zone_id,
            CoverageStatus::NotObservable,
            liveness,
            active_gaps,
            health_conflicts,
            last_seen,
            observed_at,
            window,
            None,
            cx,
            tree,
        )
    }

    /// Atomically commits paired `coverage_witness` and `sensor_liveness` authority deltas.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_coverage_and_liveness(
        &mut self,
        sensor_id: &SensorId,
        zone_id: &str,
        status: CoverageStatus,
        liveness: SensorLivenessStatus,
        active_gaps: u32,
        last_seen_ns: TimestampNs,
        now_ns: TimestampNs,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<StorageCommitReceipt, DaemonError> {
        self.commit_coverage_and_liveness_with_evidence(
            sensor_id,
            zone_id,
            status,
            liveness,
            active_gaps,
            0,
            last_seen_ns,
            now_ns,
            CaptureInterval::new(last_seen_ns.min(now_ns), now_ns)?,
            None,
            cx,
            tree,
        )
    }

    /// Atomically commits paired `coverage_witness` and `sensor_liveness` authority deltas
    /// over an explicit validity window (e.g. a point recovery window after perception refusal).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_coverage_window(
        &mut self,
        sensor_id: &SensorId,
        zone_id: &str,
        status: CoverageStatus,
        liveness: SensorLivenessStatus,
        active_gaps: u32,
        last_seen_ns: TimestampNs,
        window: CaptureInterval,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<StorageCommitReceipt, DaemonError> {
        self.commit_coverage_and_liveness_with_evidence(
            sensor_id,
            zone_id,
            status,
            liveness,
            active_gaps,
            0,
            last_seen_ns,
            window.latest,
            window,
            None,
            cx,
            tree,
        )
    }

    /// Commits a source-bound health-screen transition and its paired coverage/liveness state.
    ///
    /// The bounded canonical receipt is retained in the same publication as the state change.
    /// Both deltas name its exact digest as their witness; a clear screen only removes the
    /// declared health conflict and does not itself certify continuity or physical coverage.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_health_coverage_and_liveness(
        &mut self,
        sensor_id: &SensorId,
        zone_id: &str,
        status: CoverageStatus,
        liveness: SensorLivenessStatus,
        active_gaps: u32,
        health_conflicts: u32,
        last_seen_ns: TimestampNs,
        now_ns: TimestampNs,
        evidence: &[u8],
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<StorageCommitReceipt, DaemonError> {
        self.commit_health_window(
            sensor_id,
            zone_id,
            status,
            liveness,
            active_gaps,
            health_conflicts,
            last_seen_ns,
            CaptureInterval::new(last_seen_ns.min(now_ns), now_ns)?,
            evidence,
            cx,
            tree,
        )
    }

    /// Retains a coverage interval independently of the latest actual source arrival.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_health_window(
        &mut self,
        sensor_id: &SensorId,
        zone_id: &str,
        status: CoverageStatus,
        liveness: SensorLivenessStatus,
        active_gaps: u32,
        health_conflicts: u32,
        last_seen_ns: TimestampNs,
        window: CaptureInterval,
        evidence: &[u8],
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<StorageCommitReceipt, DaemonError> {
        if evidence.is_empty() || evidence.len() > 64 * 1024 {
            return Err(DaemonError::InvalidConfig {
                detail: "health transition evidence must contain 1..=65536 canonical bytes"
                    .to_owned(),
            });
        }
        self.commit_coverage_and_liveness_with_evidence(
            sensor_id,
            zone_id,
            status,
            liveness,
            active_gaps,
            health_conflicts,
            last_seen_ns,
            window.latest,
            window,
            Some(evidence),
            cx,
            tree,
        )
    }

    /// Retains source or retention loss without treating its validity window as a new arrival.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_observation_loss(
        &mut self,
        sensor_id: &SensorId,
        zone_id: &str,
        status: CoverageStatus,
        active_gaps: u32,
        health_conflicts: u32,
        received_at: TimestampNs,
        window: CaptureInterval,
        evidence: &[u8],
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<StorageCommitReceipt, DaemonError> {
        if evidence.is_empty() || evidence.len() > 64 * 1024 {
            return Err(DaemonError::InvalidConfig {
                detail: "observation loss evidence must contain 1..=65536 canonical bytes"
                    .to_owned(),
            });
        }
        self.commit_coverage_and_liveness_with_evidence(
            sensor_id,
            zone_id,
            status,
            SensorLivenessStatus::Degraded,
            active_gaps,
            health_conflicts,
            received_at,
            received_at,
            window,
            Some(evidence),
            cx,
            tree,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_coverage_and_liveness_with_evidence(
        &mut self,
        sensor_id: &SensorId,
        zone_id: &str,
        status: CoverageStatus,
        liveness: SensorLivenessStatus,
        active_gaps: u32,
        health_conflicts: u32,
        last_seen_ns: TimestampNs,
        observed_at_ns: TimestampNs,
        window: CaptureInterval,
        evidence: Option<&[u8]>,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<StorageCommitReceipt, DaemonError> {
        let gate = Arc::clone(&self.retention_gate);
        let _guard = gate.lock().map_err(|_| DaemonError::LockPoisoned {
            component: "retention_gate",
        })?;
        // Primary zones have no pixel geometry proving that a declared mask is disjoint.
        // Preserve physical liveness while refusing a whole-zone negative-absence claim.
        let status = if status == CoverageStatus::Covered
            && self
                .projection
                .try_snapshot_latest()?
                .get_privacy_mask(sensor_id)
                .is_some()
        {
            CoverageStatus::NotObservable
        } else {
            status
        };
        let cov_bytes = ProjectionRecordPayload::CoverageWitness(CoverageWitnessPayload {
            sensor_id: sensor_id.clone(),
            zone_id: zone_id.to_owned(),
            window,
            status,
            active_gaps,
            health_conflicts,
        })
        .encode_bytes()?;
        let cov_digest = ContentDigest::sha256(&cov_bytes);
        let live_bytes = ProjectionRecordPayload::SensorLiveness(SensorLivenessPayload {
            sensor_id: sensor_id.clone(),
            state: liveness,
            last_seen_ns,
            observed_at_ns,
        })
        .encode_bytes()?;
        let live_digest = ContentDigest::sha256(&live_bytes);

        let s_part = fss_reference::retained_source::native::native_sensor_component(sensor_id);
        let cov_obj = crate::storage_types::coverage_object_id(sensor_id, zone_id)?;
        let live_obj = ObjectId::parse(format!("obj:liveness:{s_part}"))?;
        let (cov_prior, cov_new) = self.next_object_generation(&cov_obj)?;
        let (live_prior, live_new) = self.next_object_generation(&live_obj)?;
        let seq = self.alloc_delta_seq();
        let witness_digest = evidence.map(ContentDigest::sha256);
        let mut objects = vec![
            OwnedPackObject::with_digest(PACK_KIND_METADATA, 0, cov_bytes, cov_digest),
            OwnedPackObject::with_digest(PACK_KIND_METADATA, 0, live_bytes, live_digest),
        ];
        let request = format!("{}:{}:{seq}", cov_digest.to_text(), live_digest.to_text());
        let req_digest = if let Some((bytes, digest)) = evidence.zip(witness_digest) {
            objects.push(OwnedPackObject::with_digest(
                PACK_KIND_METADATA,
                0,
                bytes.to_vec(),
                digest,
            ));
            ContentDigest::sha256(format!("{request}:{}", digest.to_text()).as_bytes())
        } else {
            // Preserve the identity of existing unscreened coverage publications.
            ContentDigest::sha256(request.as_bytes())
        };
        let proposal = CommitProposal {
            request_digest: req_digest,
            sensor_scope: sensor_id.as_str().to_owned(),
            objects,
            deltas: vec![
                EvidenceDelta {
                    delta_id: format!("delta:cov:{seq}"),
                    family: FAMILY_COVERAGE_WITNESS.to_owned(),
                    object_id: cov_obj.clone(),
                    prior_generation: cov_prior,
                    new_generation: cov_new,
                    validity: window,
                    plane: Plane::Authority,
                    payload_digest: cov_digest,
                    witness_digest,
                    operation_id: None,
                },
                EvidenceDelta {
                    delta_id: format!("delta:live:{seq}"),
                    family: FAMILY_SENSOR_LIVENESS.to_owned(),
                    object_id: live_obj.clone(),
                    prior_generation: live_prior,
                    new_generation: live_new,
                    validity: window,
                    plane: Plane::Authority,
                    payload_digest: live_digest,
                    witness_digest,
                    operation_id: None,
                },
            ],
            batch_id_prefix: format!("cov-{seq}"),
        };
        let committed = self.combiner.submit_with_authority(cx, tree, proposal)?;
        self.record_object_generation(cov_obj, cov_new)?;
        self.record_object_generation(live_obj, live_new)?;
        Ok(receipt_from_coalesced(committed))
    }

    /// Commits a cognition-plane [`EventHypothesis`] revision (`Plane::Cognition`, preserving
    /// Cognition != Authority) and pins verified source closures for corroborated events.
    pub fn commit_event_hypothesis(
        &mut self,
        event: &EventHypothesis,
        sensor_ids: Vec<SensorId>,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<StorageCommitReceipt, DaemonError> {
        let gate = Arc::clone(&self.retention_gate);
        let _guard = gate.lock().map_err(|_| DaemonError::LockPoisoned {
            component: "retention_gate",
        })?;
        self.commit_event_hypothesis_checked(event, sensor_ids, None, cx, tree)
    }

    /// Check the source of a queued observer beat under the same retention
    /// gate as publication. Only a verified deletion returns `Ok(None)`.
    pub(crate) fn commit_observer_beat(
        &mut self,
        event: &EventHypothesis,
        sensor: SensorId,
        source: Option<ContentDigest>,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<Option<StorageCommitReceipt>, DaemonError> {
        let gate = Arc::clone(&self.retention_gate);
        let deletions = gate.lock().map_err(|_| DaemonError::LockPoisoned {
            component: "retention_gate",
        })?;
        if cx.is_cancel_requested(tree)? {
            return Err(fss_projection_store::CombinerError::Cancelled.into());
        }
        if !deletions.is_verified() {
            return Err(DaemonError::InvalidConfig {
                detail: "observer source deletion authority is unverified".to_owned(),
            });
        }
        if let Some(digest) = source
            && (!deletions.is_available(digest)
                || self.pack_store.object_tombstone(&digest)?.is_some())
        {
            return Ok(None);
        }
        self.commit_event_hypothesis_checked(event, vec![sensor], None, cx, tree)
            .map(Some)
    }

    /// Publishes one admitted perception epoch under the same gate as forwarded privacy
    /// declarations. A policy update cannot split its event publications across generations.
    pub(crate) fn commit_event_hypotheses_with_privacy(
        &mut self,
        events: &[(&EventHypothesis, Vec<SensorId>)],
        bindings: &BTreeMap<SensorId, fss_reference::ingest::privacy_mask::MaskBinding>,
        evidence: &RetainedPerceptionEvidence,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<Vec<StorageCommitReceipt>, DaemonError> {
        if events.len() > 8_192
            || events
                .iter()
                .any(|(_, sensors)| sensors.iter().any(|sensor| !bindings.contains_key(sensor)))
        {
            return Err(
                fss_reference::ingest::privacy_mask::PrivacyMaskError::InvalidRecord.into(),
            );
        }
        let gate = Arc::clone(&self.retention_gate);
        let _guard = gate.lock().map_err(|_| DaemonError::LockPoisoned {
            component: "retention_gate",
        })?;
        self.require_current_privacy_bindings(bindings)?;
        self.require_current_live_evidence(evidence, events, bindings, &_guard, cx, tree)?;
        events
            .iter()
            .map(|(event, sensors)| {
                self.commit_event_hypothesis_checked(
                    event,
                    sensors.clone(),
                    Some(bindings),
                    cx,
                    tree,
                )
            })
            .collect()
    }

    fn commit_event_hypothesis_checked(
        &mut self,
        event: &EventHypothesis,
        sensor_ids: Vec<SensorId>,
        bindings: Option<&BTreeMap<SensorId, fss_reference::ingest::privacy_mask::MaskBinding>>,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<StorageCommitReceipt, DaemonError> {
        if cx.is_cancel_requested(tree)? {
            return Err(fss_projection_store::CombinerError::Cancelled.into());
        }
        event.validate()?;
        if bindings.is_none()
            && event
                .evidence
                .iter()
                .any(|edge| edge.failure_domain == "live-corroborate:explanation")
        {
            return Err(fss_projection_store::CombinerError::InvalidProposal(
                "native live explanations require the checked perception publication owner",
            )
            .into());
        }
        // Pack keys hash the stored bytes. Preserve the domain-separated revision identity
        // already used by ledger witnesses and supersession links.
        let revision_bytes = event.to_revision_bytes()?;
        let event_root = ContentDigest::sha256(&revision_bytes);
        let mut sensor_ids = sensor_ids;
        sensor_ids.sort();
        sensor_ids.dedup();
        let tamper_open = match self.admit_event_revision(event, &sensor_ids, cx, tree)? {
            events::EventAdmission::AlreadyCommitted(receipt) => return Ok(receipt),
            events::EventAdmission::Append { tamper_open } => tamper_open,
        };
        self.flush_event_sources(event, &sensor_ids, cx, tree)?;
        if let Some(bindings) = bindings {
            self.require_current_privacy_bindings(bindings)?;
        }
        let proj_bytes = ProjectionRecordPayload::EventRevision(EventRevisionPayload {
            event_id: event.event_id.clone(),
            revision: event.revision,
            state: event.state,
            kind: event.kind,
            zones: event.zone_ids.clone(),
            sensor_ids: sensor_ids.clone(),
            interval: event.interval,
            event_root,
            supersedes: event.supersedes,
            corroborated: event.state == EventState::Corroborated,
            tamper_open,
        })
        .encode_bytes()?;
        let proj_digest = ContentDigest::sha256(&proj_bytes);

        let obj_id = ObjectId::parse(format!(
            "obj:event:{}",
            sanitize_object_part(event.event_id.as_str())
        ))?;
        let (prior_gen, new_gen) = self.next_object_generation(&obj_id)?;
        let seq = self.alloc_delta_seq();
        let mut proposal = CommitProposal {
            request_digest: proj_digest,
            sensor_scope: format!("event:{}", event.event_id.as_str()),
            objects: vec![
                OwnedPackObject::with_digest(PACK_KIND_METADATA, 0, revision_bytes, event_root),
                OwnedPackObject::with_digest(PACK_KIND_METADATA, 0, proj_bytes, proj_digest),
            ],
            deltas: vec![EvidenceDelta {
                delta_id: format!("delta:event:{seq}"),
                family: FAMILY_EVENT_REVISION.to_owned(),
                object_id: obj_id.clone(),
                prior_generation: prior_gen,
                new_generation: new_gen,
                validity: event.interval,
                plane: Plane::Cognition,
                payload_digest: proj_digest,
                witness_digest: Some(event_root),
                operation_id: None,
            }],
            batch_id_prefix: format!("evt-{seq}"),
        };
        let hold_generations = self.append_event_pins(event, &sensor_ids, &mut proposal)?;
        let added_holds = !hold_generations.is_empty();
        let committed = self.combiner.submit_with_authority(cx, tree, proposal)?;
        self.record_object_generation(obj_id, new_gen)?;

        for (id, generation) in hold_generations {
            self.record_object_generation(id, generation)?;
        }
        if added_holds {
            self.refresh_hold_admission()?;
        } else {
            self.refresh_retention_pins()?;
        }
        let receipt = receipt_from_coalesced(committed);
        // Feed the committed cognition-plane event revision into the live DBSP search index
        // (`RC-92`). Derived search overflow marks degraded status cleanly without rolling back
        // the already-committed canonical authority ledger batch.
        let _ = self.live_search.ingest_committed_event(
            receipt.commit_sequence,
            receipt.authority_root,
            1,
            1,
            event,
        );
        Ok(receipt)
    }

    /// Durably attaches a hold through this exclusively owned storage writer.
    /// Returns false for an unknown closure or a refused/failed canonical commit.
    /// Use `set_candidate_hold` for an explicit authority context and typed errors.
    pub fn pin_candidate_hold(&mut self, import_id: &str, hold_id: impl Into<String>) -> bool {
        self.change_candidate_hold(import_id, hold_id.into(), true, None)
            .unwrap_or(false)
    }

    /// Registers an explicit retention candidate (e.g., pinned hold closure) into the ring catalog.
    pub fn register_retention_candidate(
        &mut self,
        candidate: RetentionCandidate,
    ) -> Result<(), DaemonError> {
        candidate.validate()?;
        if self.candidate_roots.contains_key(&candidate.import_id)
            || candidate.import_id == "retention:canonical-history"
        {
            return Err(DaemonError::InvalidConfig {
                detail:
                    "cannot replace a committed media root with an explicit retention candidate"
                        .to_owned(),
            });
        }
        self.candidates
            .insert(candidate.import_id.clone(), candidate);
        Ok(())
    }

    /// Starts the next requested sweep at a fresh inventory boundary.
    pub(crate) fn start_requested_scrub(&mut self) {
        self.scrubber.reset_cycle();
    }

    /// Executes one hold-safe retention ring compaction tick and one bounded incremental
    /// `BackgroundScrubber` pass (`A4`).
    pub fn run_maintenance_tick(
        &mut self,
        cx: &AuthorityCx,
        tree: &RegionTree,
        now_ns: TimestampNs,
        force_scrub: bool,
    ) -> Result<MaintenanceTickReport, DaemonError> {
        let gate = Arc::clone(&self.retention_gate);
        let _guard = gate.lock().map_err(|_| DaemonError::LockPoisoned {
            component: "retention_gate",
        })?;
        if cx.is_cancel_requested(tree)? {
            return Err(fss_projection_store::CombinerError::Cancelled.into());
        }
        // Diagnose and retain repair debt before retention or compaction can fail while
        // reading a missing/corrupt sealed pack. This is one bounded historical observation,
        // anchored before any diagnosis/retention commits; it is not a post-compaction audit.
        let sealed_count = self.pack_store.sealed_pack_ids()?.len();
        let (scrub_report, scrub_status) = if sealed_count > 0 || force_scrub {
            let budget = ScrubBudget {
                max_bytes: self.scrub_budget_bytes.max(1),
                max_packs: 4,
                max_objects: 2_048,
            };
            let report = self.scrubber.scrub_pass_with_authority(
                &self.pack_store,
                cx,
                tree,
                budget,
                now_ns,
            )?;
            let status = scrub_report_to_ipc_status(&report);
            let anchor = self.projection.head_anchor();
            // Expose the detected failure even if durable diagnosis admission later fails.
            self.last_scrub_status = status.clone();
            self.record_scrub_obligations(&report, cx, tree)?;
            if report.total_sealed_packs > 0 {
                let _ = self.projection.record_scrub_receipt(DoctorScrubReceipt {
                    scrubbed_at_ns: report.scrubbed_at_ns,
                    anchor,
                    first_seq: 0,
                    last_seq: anchor.commit_sequence,
                    verified_objects: report.verified_objects,
                    verified_packs: report.verified_packs,
                    verified_fraction_ppm: report.verified_fraction_ppm,
                    verdict: map_scrub_verdict(report.verdict),
                });
            }
            (Some(report), status)
        } else {
            (None, ActiveScrubStatus::Idle)
        };
        self.last_scrub_status = scrub_status.clone();

        self.synchronize_retired_roots()?;
        self.clear_decode_dependency_pins();
        self.refresh_retention_pins()?;
        self.resume_committed_retention_intents()?;
        self.resume_pending_retention_deletions()?;
        let candidates_vec = self.retention_plan_candidates_for_eviction()?;
        let mut outcome = plan_retention(&self.retention_config, &candidates_vec, now_ns)?;
        if matches!(
            &outcome,
            RetentionPlanOutcome::Evict(_)
                | RetentionPlanOutcome::QuotaPinned {
                    partial_eviction: Some(_),
                    ..
                }
        ) || self.camera_at_retention_cap()
        {
            self.refresh_catalog_reference_pins()?;
            outcome = plan_retention(
                &self.retention_config,
                &self.retention_plan_candidates_for_eviction()?,
                now_ns,
            )?;
        }

        outcome = self.replan_with_decode_dependencies(outcome, now_ns)?;

        let (mut evicted_imports, mut bytes_reclaimed, mut packs_compacted) = (0_u64, 0_u64, 0_u64);
        match outcome {
            RetentionPlanOutcome::NoAction { .. } => {}
            RetentionPlanOutcome::Evict(batch) => {
                (evicted_imports, bytes_reclaimed, packs_compacted) =
                    self.execute_eviction_and_compaction(&batch, cx, tree)?;
            }
            RetentionPlanOutcome::QuotaPinned {
                partial_eviction, ..
            } => {
                if let Some(batch) = partial_eviction {
                    (evicted_imports, bytes_reclaimed, packs_compacted) =
                        self.execute_eviction_and_compaction(&batch, cx, tree)?;
                }
            }
        }

        // Resume a prior committed compaction even when this tick selects no new eviction.
        if evicted_imports == 0 {
            if cx.is_cancel_requested(tree)? {
                return Err(fss_projection_store::CombinerError::Cancelled.into());
            }
            let policy = self.compaction_policy_for_current_usage()?;
            if self.should_seal_active_pack_for_reclaim()? {
                let _ = self.pack_store.seal_active_pack()?;
            }
            let protected_packs = self.repair_protection()?.pack_ids;
            let resumed = self
                .pack_store
                .reclaim_superseded_packs_excluding(policy, &protected_packs)?;
            bytes_reclaimed = bytes_reclaimed.saturating_add(resumed.total_bytes_reclaimed);
            packs_compacted = packs_compacted.saturating_add(
                resumed
                    .packs_unlinked_empty
                    .saturating_add(resumed.packs_rewritten),
            );
        }

        // Canonical retirement adds protected metadata. Report measured logical occupancy
        // after that commit, not the planner's pre-commit estimate.
        let current = self.retention_plan_candidates()?;
        let pinned_bytes = self.assess_retention_pressure(&current);

        Ok(MaintenanceTickReport {
            pressure: self.pressure,
            quota_pinned: self.is_quota_pinned(),
            pinned_bytes,
            cap_bytes: self.retention_config.max_total_deployment_bytes,
            evicted_imports,
            bytes_reclaimed,
            packs_compacted,
            scrub_report,
            scrub_status,
        })
    }

    /// Captures a point-in-time read-only snapshot of head anchors, pack size, and ring occupancy.
    pub fn head_snapshot(&self) -> Result<StorageHeadSnapshot, DaemonError> {
        let anchor = self.projection.head_anchor();
        Ok(StorageHeadSnapshot {
            commit_sequence: anchor.commit_sequence,
            history_root: anchor.history_root,
            state_root: anchor.authority_root,
            on_disk_pack_bytes: self.pack_store.on_disk_pack_bytes()?,
            ring_used_bytes: self.accounted_ring_bytes()?,
            ring_cap_bytes: self.retention_config.max_total_deployment_bytes,
            pressure: self.pressure,
            quota_pinned: self.is_quota_pinned(),
            scrub_status: self.last_scrub_status.clone(),
        })
    }

    /// Cleanly drains `CommitCombiner`, seals the active packfile, saves the derived index,
    /// emits a verified ledger checkpoint, verifies the full Merkle chain from genesis, and
    /// compacts the MVCC projection snapshot.
    pub fn shutdown_and_flush(self) -> Result<StorageShutdownSummary, DaemonError> {
        let buffered = self.gop_buffers.len();
        if buffered != 0
            || !self.pending_gop_publications.is_empty()
            || !self.indeterminate_gop_commits.is_empty()
        {
            return Err(DaemonError::ShutdownViolation {
                detail: format!(
                    "unresolved source publication: buffered_cameras={buffered} pending_roots={} indeterminate_commits={}; flush or reconcile before shutdown",
                    self.pending_gop_publications.len(),
                    self.indeterminate_gop_commits.len()
                ),
            });
        }
        let mut live_search = self.live_search;
        let _ = self.combiner.shutdown()?;
        let combiner = Arc::try_unwrap(self.combiner).map_err(|_| DaemonError::ShutdownViolation {
            detail: "CommitCombiner still referenced during storage shutdown (stop ControlPlaneServer first)".to_owned(),
        })?;
        let (mut ledger, pack_store, projection) = combiner.into_sink()?.into_parts();
        let sealed_pack_on_shutdown = pack_store.seal_active_pack()?.is_some();
        let _ = pack_store.save_index_snapshot()?;
        let _ = ledger.force_checkpoint()?;
        let verify = ledger.verify_full_chain()?;
        let projection_snapshot_bytes = projection.compact_snapshot()?;
        if live_search.durable_dir().is_some_and(|d| d.exists()) {
            let _ = live_search.publish_checkpoint_now();
        }

        Ok(StorageShutdownSummary {
            head_commit_sequence: verify.head_commit_sequence,
            history_root: verify.history_root,
            state_root: verify.state_root,
            sealed_pack_on_shutdown,
            verified_epochs: verify.epochs_verified,
            verified_batches: verify.batches_verified,
            verified_live_objects: verify.live_objects,
            projection_snapshot_bytes,
        })
    }

    fn compaction_policy_for_current_usage(&self) -> Result<CompactionPolicy, DaemonError> {
        let on_disk = self.pack_store.on_disk_pack_bytes()?;
        let soft_bytes = self
            .retention_config
            .max_total_deployment_bytes
            .saturating_mul(u64::from(self.retention_config.watermark_soft_pct))
            / 100;
        if on_disk >= soft_bytes {
            // Once physical pack bytes reach the soft watermark, reclaim every sealed pack
            // containing any tombstoned bytes (`live_ratio_ppm < 1_000_000`) while leaving
            // 100%-live packs untouched.
            Ok(CompactionPolicy {
                min_live_ratio_ppm: 1_000_000,
                ..CompactionPolicy::default()
            })
        } else {
            Ok(CompactionPolicy::default())
        }
    }

    fn should_seal_active_pack_for_reclaim(&self) -> Result<bool, DaemonError> {
        let on_disk = self.pack_store.on_disk_pack_bytes()?;
        let seal_threshold = self
            .retention_config
            .max_total_deployment_bytes
            .saturating_add(24_576);
        Ok(on_disk > seal_threshold)
    }

    fn execute_eviction_and_compaction(
        &mut self,
        batch: &RetentionEvictionBatch,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<(u64, u64, u64), DaemonError> {
        if batch.tombstones.is_empty() {
            return Ok((0, 0, 0));
        }
        // Fence catalog publications and reject stale plans before retiring query rows.
        // The separate mutation guard still permits the combiner's metadata appends.
        let packs = Arc::clone(&self.pack_store);
        let prepared = packs.prepare_eviction(batch)?;
        // Import metadata remains canonical history rather than a deleting digest, but
        // a new reference to it still pins its source media closure. Recheck those pins
        // while publication is fenced; this path only reads the catalog.
        self.refresh_retention_pins()?;
        self.refresh_catalog_reference_pins()?;
        let removing = batch
            .tombstones
            .iter()
            .map(|tomb| tomb.import_id.clone())
            .collect();
        if !self.decode_eviction_blockers(&removing)?.is_empty() {
            return Err(fss_pack::PackError::RetentionPolicyViolation {
                detail: "eviction would remove a surviving media decode dependency".to_owned(),
            }
            .into());
        }
        if batch.tombstones.iter().any(|tomb| {
            self.candidates
                .get(&tomb.import_id)
                .is_some_and(RetentionCandidate::is_pinned)
        }) {
            return Err(fss_pack::PackError::RetentionPolicyViolation {
                detail: "eviction plan is no longer unpinned at the catalog publication boundary"
                    .to_owned(),
            }
            .into());
        }
        // Query retirement is canonical before catalog tombstones or physical reclamation.
        // Historical projection metadata stays readable for replay from genesis.
        let head_seq = self.commit_retention_deletions(batch, cx, tree)?;
        if cx.is_cancel_requested(tree)? {
            return Err(fss_projection_store::CombinerError::Cancelled.into());
        }
        let proof = prepared.commit(Some(head_seq))?;
        let evicted = batch.tombstones.len() as u64;
        let completed: BTreeSet<_> = batch
            .tombstones
            .iter()
            .map(|tomb| tomb.import_id.as_str())
            .collect();
        self.retention_intents
            .retain(|_, intent| !intent.root_ids().all(|id| completed.contains(id)));
        for tomb in &batch.tombstones {
            self.candidates.remove(&tomb.import_id);
            self.candidate_roots.remove(&tomb.import_id);
        }
        let policy = self.compaction_policy_for_current_usage()?;
        if self.should_seal_active_pack_for_reclaim()? {
            // Only force-seal the active pack when physical bytes rise past ring_cap + headroom,
            // avoiding tiny-pack header fragmentation during normal ring wraparound.
            let _ = self.pack_store.seal_active_pack()?;
        }
        let protected_packs = self.repair_protection()?.pack_ids;
        let compact =
            self.pack_store
                .compact_sealed_packs_excluding(&proof, policy, &protected_packs)?;
        Ok((
            evicted,
            compact.total_bytes_reclaimed,
            compact
                .packs_unlinked_empty
                .saturating_add(compact.packs_rewritten),
        ))
    }

    fn next_object_generation(
        &self,
        object_id: &ObjectId,
    ) -> Result<(Option<u64>, u64), DaemonError> {
        let gens = self
            .object_generations
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "object_generations",
            })?;
        let prior = gens.get(object_id).copied();
        Ok((prior, prior.map_or(1, |g| g.saturating_add(1))))
    }

    fn record_object_generation(
        &self,
        object_id: ObjectId,
        generation: u64,
    ) -> Result<(), DaemonError> {
        let mut gens = self
            .object_generations
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "object_generations",
            })?;
        gens.entry(object_id)
            .and_modify(|current| *current = (*current).max(generation))
            .or_insert(generation);
        Ok(())
    }

    fn alloc_delta_seq(&mut self) -> u64 {
        let s = self.next_delta_seq;
        self.next_delta_seq = s.saturating_add(1);
        s
    }
    fn alloc_chunk_seq(&mut self) -> u64 {
        let s = self.next_chunk_seq;
        self.next_chunk_seq = s.saturating_add(1);
        s
    }
}

fn receipt_from_coalesced(c: fss_projection_store::CoalescedCommitReceipt) -> StorageCommitReceipt {
    StorageCommitReceipt {
        commit_sequence: c.commit_sequence,
        batch_id: c.batch_id,
        authority_root: c.authority_root,
        history_root: c.history_root,
        batch_digest: c.batch_digest,
        fsyncs_executed: c.fsyncs_executed,
        checkpoint_failure: c.checkpoint_failure,
        projection_snapshot_failure: c.projection_snapshot_failure,
    }
}

fn write_layout_v2_atomic(root_dir: &Path, layout: &DeploymentLayoutV2) -> Result<(), DaemonError> {
    let text = layout.to_canonical_text();
    let final_path = root_dir.join(DEPLOYMENT_LAYOUT_FILENAME);
    let tmp_path = root_dir.join(format!(
        "{DEPLOYMENT_LAYOUT_FILENAME}.tmp.{}",
        std::process::id()
    ));
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp_path)
        .map_err(|err| DaemonError::io("create_layout_tmp", err))?;
    file.write_all(text.as_bytes())
        .map_err(|err| DaemonError::io("write_layout_tmp", err))?;
    file.sync_all()
        .map_err(|err| DaemonError::io("sync_layout_tmp", err))?;
    drop(file);
    // Never replace an intervening descriptor. A stale temporary name is
    // recoverable and must not permit truncation of another writer's file.
    fs::hard_link(&tmp_path, &final_path).map_err(|err| DaemonError::io("publish_layout", err))?;
    fs::remove_file(&tmp_path).map_err(|err| DaemonError::io("unlink_layout_tmp", err))?;
    fss_pack::format::sync_dir(root_dir, fss_pack::DurabilityMode::FullSync)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// RC-17 Island 5: Immutable ATP Object-Graph Replication, RaptorQ GF(256)
// Repair Gate, Proof-of-Retrievability (PoR), and Graph-Complete Deletion
// Closure over Unified Pure-Rust RFC 8446 TLS 1.3 (`fss-object` + `tls13`).
//
// Strictly immutable content-addressed object-graph transport: carries ZERO
// effect authority (`AGENTS.md` §Non-negotiable architecture).
// ---------------------------------------------------------------------------

/// ALPN token negotiated for immutable ATP archive object-graph transfers over TLS 1.3.
pub const ATP_ARCHIVE_TLS_ALPN: &[u8] = b"fss-atp/1";

/// Wire opcode: stage one systematic or Cauchy RaptorQ repair symbol (`[esi:u32be][bytes]`).
pub const ATP_OP_PUT_SYMBOL: u8 = 1;
/// Wire opcode: stage encrypted `.fssp` chunk bytes (`[bytes]`).
pub const ATP_OP_PUT_CHUNK: u8 = 2;
/// Wire opcode: publish immutable manifest root last (`[root_digest:32]`).
pub const ATP_OP_COMMIT_ROOT: u8 = 3;
/// Wire opcode: Proof-of-Retrievability byte-range challenge (`[offset:u64be][len:u64be]`).
pub const ATP_OP_POR_CHALLENGE: u8 = 4;
/// Wire opcode: fetch surviving RaptorQ symbol envelopes for GF(256) reconstruction.
pub const ATP_OP_GET_SYMBOLS: u8 = 5;
/// Wire opcode: fetch full `.fssp` chunk bytes for cold-host restore.
pub const ATP_OP_GET_CHUNK: u8 = 6;
/// Wire opcode: delete remote object graph & symbols (`[root_digest:32]`).
pub const ATP_OP_DELETE_OBJECT: u8 = 7;

const MAX_ATP_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Writes one length-prefixed ATP object-graph frame onto an authenticated stream.
pub fn write_atp_frame<W: std::io::Write>(
    stream: &mut W,
    opcode: u8,
    payload: &[u8],
) -> Result<(), DaemonError> {
    if payload.len() > MAX_ATP_FRAME_BYTES {
        return Err(DaemonError::InvalidConfig {
            detail: format!("ATP frame payload {} exceeds ceiling", payload.len()),
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| DaemonError::InvalidConfig {
        detail: "ATP frame length overflow".to_owned(),
    })?;
    let mut header = [0_u8; 5];
    header[0] = opcode;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    stream
        .write_all(&header)
        .map_err(|e| DaemonError::io("atp_write_header", e))?;
    if !payload.is_empty() {
        stream
            .write_all(payload)
            .map_err(|e| DaemonError::io("atp_write_payload", e))?;
    }
    stream
        .flush()
        .map_err(|e| DaemonError::io("atp_flush", e))?;
    Ok(())
}

/// Reads one length-prefixed ATP object-graph frame from an authenticated stream.
pub fn read_atp_frame<R: std::io::Read>(stream: &mut R) -> Result<(u8, Vec<u8>), DaemonError> {
    let mut header = [0_u8; 5];
    stream
        .read_exact(&mut header)
        .map_err(|e| DaemonError::io("atp_read_header", e))?;
    let opcode = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_ATP_FRAME_BYTES {
        return Err(DaemonError::InvalidConfig {
            detail: format!("ATP inbound frame length {len} exceeds ceiling"),
        });
    }
    let mut payload = vec![0_u8; len];
    if len > 0 {
        stream
            .read_exact(&mut payload)
            .map_err(|e| DaemonError::io("atp_read_payload", e))?;
    }
    Ok((opcode, payload))
}

/// Coordinates immutable `.fssp` chunk + RaptorQ GF(256) parity replication, root-last publication
/// custody (`ArchiveReplicationLedger`), Proof-of-Retrievability (PoR) eviction gating, GF(256)
/// post-repair canonical digest verification (`PostRepairDigestGate`), cold-host restore, and
/// graph-complete deletion closure (`DeletionClosureExecutor`) over unified pure-Rust TLS 1.3.
pub struct AtpArchiveReplicationCoordinator {
    root_digest: ContentDigest,
    chunk_digest: ContentDigest,
    repair_plan: fss_object::repair_gate::RepairPlan,
    repair_auth: fss_object::repair_gate::RepairAuthorityContext,
    repl_auth: fss_object::replication::ReplicationAuthorityContext,
    ledger: fss_object::replication::ArchiveReplicationLedger,
}

impl AtpArchiveReplicationCoordinator {
    /// Initializes a new immutable ATP replication coordinator for one sealed `.fssp` chunk.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        root_digest: ContentDigest,
        chunk_bytes: &[u8],
        basis_digest: ContentDigest,
        authority_generation: u64,
        symbol_size: u32,
        repair_symbol_count: u32,
        policy: fss_object::replication::ReplicationPolicy,
    ) -> Result<Self, DaemonError> {
        let chunk_digest = ContentDigest::sha256(chunk_bytes);
        let repair_plan = fss_object::repair_gate::RepairPlan::seal(
            root_digest,
            chunk_digest,
            chunk_bytes.len() as u64,
            1,
            basis_digest,
            authority_generation,
            symbol_size,
            repair_symbol_count,
        )
        .map_err(|e| DaemonError::InvalidConfig {
            detail: format!("ATP RepairPlan::seal failed: {e}"),
        })?;
        let repair_auth = fss_object::repair_gate::RepairAuthorityContext::active(
            basis_digest,
            authority_generation,
            1,
        );
        let repl_auth = fss_object::replication::ReplicationAuthorityContext::active(
            basis_digest,
            authority_generation,
            1,
        );
        let ledger = fss_object::replication::ArchiveReplicationLedger::new(
            root_digest,
            basis_digest,
            policy,
        )
        .map_err(|e| DaemonError::InvalidConfig {
            detail: format!("ArchiveReplicationLedger::new failed: {e}"),
        })?;
        Ok(Self {
            root_digest,
            chunk_digest,
            repair_plan,
            repair_auth,
            repl_auth,
            ledger,
        })
    }

    /// Returns the sealed GF(256) repair plan.
    #[must_use]
    pub const fn repair_plan(&self) -> &fss_object::repair_gate::RepairPlan {
        &self.repair_plan
    }

    /// Returns a read-only view of the replication custody & PoR ledger.
    #[must_use]
    pub const fn ledger(&self) -> &fss_object::replication::ArchiveReplicationLedger {
        &self.ledger
    }

    /// Returns `true` ONLY when all replication domains hold fresh passing Proofs of
    /// Retrievability and ZERO repair obligations are open — blocking local eviction on any
    /// degraded/quarantined replica.
    #[must_use]
    pub fn can_evict_local_source(&self, now: TimestampNs) -> bool {
        let eval = self.ledger.evaluate_readiness(now);
        eval.state == fss_object::replication::ArchiveReadinessState::RetrievableFresh
            && eval.open_repair_obligations == 0
    }

    /// Encodes the `.fssp` chunk into systematic GF(256) source + Cauchy repair symbol envelopes.
    pub fn encode_raptorq_symbols(
        &self,
        chunk_bytes: &[u8],
    ) -> Result<Vec<fss_object::repair_gate::RepairSymbolEnvelope>, DaemonError> {
        self.repair_plan
            .encode_symbols(chunk_bytes)
            .map_err(|e| DaemonError::InvalidConfig {
                detail: format!("RaptorQ GF(256) encode_symbols failed: {e}"),
            })
    }

    /// Registers one remote replica and uploads the immutable `.fssp` chunk + RaptorQ parity
    /// symbols over verified RFC 8446 TLS 1.3, advancing root-last custody strictly in order
    /// (`LocalDurable -> RemoteStaged -> RemoteChildrenVerified -> RemoteRootPublished`).
    #[allow(clippy::too_many_arguments)]
    pub fn replicate_over_tls13(
        &mut self,
        peer: std::net::SocketAddr,
        tls_cfg: &fss_reference::net::tls13::Tls13ClientConfig<'_>,
        entropy: &mut dyn fss_vault::EntropySource,
        replica_id: &str,
        provider_id: &str,
        failure_domain: &str,
        residency_region: &str,
        chunk_bytes: &[u8],
        symbols: &[fss_object::repair_gate::RepairSymbolEnvelope],
        base_ts_ns: i128,
    ) -> Result<(), DaemonError> {
        use fss_object::atp_lifecycle::ArchiveObjectState;

        self.ledger
            .register_replica(
                &self.repl_auth,
                replica_id,
                provider_id,
                failure_domain,
                residency_region,
                TimestampNs(base_ts_ns),
                false,
            )
            .map_err(|e| DaemonError::InvalidConfig {
                detail: format!("register_replica failed: {e}"),
            })?;
        self.ledger
            .advance_replica_custody(
                &self.repl_auth,
                replica_id,
                ArchiveObjectState::LocalDurable,
                TimestampNs(base_ts_ns + 1_000),
                false,
            )
            .map_err(|e| DaemonError::InvalidConfig {
                detail: format!("advance LocalDurable failed: {e}"),
            })?;

        let mut tls = fss_reference::net::tls13::connect_tls13_tcp(peer, tls_cfg, entropy)
            .map_err(|e| DaemonError::InvalidConfig {
                detail: format!("ATP TLS 1.3 connect failed: {e}"),
            })?;

        // Stage children (RaptorQ symbols + encrypted chunk) BEFORE committing root!
        for sym in symbols {
            let mut body = Vec::with_capacity(4 + sym.payload.len());
            body.extend_from_slice(&sym.esi.to_be_bytes());
            body.extend_from_slice(&sym.payload);
            write_atp_frame(&mut tls, ATP_OP_PUT_SYMBOL, &body)?;
            let (status, ack) = read_atp_frame(&mut tls)?;
            if status != 0
                || ack.as_slice() != ContentDigest::sha256(&sym.payload).bytes().as_slice()
            {
                return Err(DaemonError::InvalidConfig {
                    detail: format!("ATP symbol {} staging digest mismatch", sym.esi),
                });
            }
        }
        write_atp_frame(&mut tls, ATP_OP_PUT_CHUNK, chunk_bytes)?;
        let (chunk_status, chunk_ack) = read_atp_frame(&mut tls)?;
        if chunk_status != 0 || chunk_ack.as_slice() != self.chunk_digest.bytes().as_slice() {
            return Err(DaemonError::InvalidConfig {
                detail: "ATP chunk staging digest mismatch".to_owned(),
            });
        }

        self.ledger
            .advance_replica_custody(
                &self.repl_auth,
                replica_id,
                ArchiveObjectState::RemoteStaged,
                TimestampNs(base_ts_ns + 2_000),
                false,
            )
            .map_err(|e| DaemonError::InvalidConfig {
                detail: format!("advance RemoteStaged failed: {e}"),
            })?;
        self.ledger
            .advance_replica_custody(
                &self.repl_auth,
                replica_id,
                ArchiveObjectState::RemoteChildrenVerified,
                TimestampNs(base_ts_ns + 3_000),
                false,
            )
            .map_err(|e| DaemonError::InvalidConfig {
                detail: format!("advance RemoteChildrenVerified failed: {e}"),
            })?;

        // Root-last publication!
        write_atp_frame(&mut tls, ATP_OP_COMMIT_ROOT, &self.root_digest.bytes())?;
        let (root_status, root_ack) = read_atp_frame(&mut tls)?;
        if root_status != 0 || root_ack.as_slice() != self.root_digest.bytes().as_slice() {
            return Err(DaemonError::InvalidConfig {
                detail: "ATP root-last publication verification failed".to_owned(),
            });
        }
        let _ = tls.close_notify();

        self.ledger
            .advance_replica_custody(
                &self.repl_auth,
                replica_id,
                ArchiveObjectState::RemoteRootPublished,
                TimestampNs(base_ts_ns + 4_000),
                false,
            )
            .map_err(|e| DaemonError::InvalidConfig {
                detail: format!("advance RemoteRootPublished failed: {e}"),
            })?;
        Ok(())
    }

    /// Advances all registered replicas to `ReplicationPolicySatisfied` once multi-domain
    /// root-last publication completes.
    pub fn mark_policy_satisfied(
        &mut self,
        replica_ids: &[&str],
        ts: TimestampNs,
    ) -> Result<(), DaemonError> {
        for &rep in replica_ids {
            self.ledger
                .advance_replica_custody(
                    &self.repl_auth,
                    rep,
                    fss_object::atp_lifecycle::ArchiveObjectState::ReplicationPolicySatisfied,
                    ts,
                    false,
                )
                .map_err(|e| DaemonError::InvalidConfig {
                    detail: format!("advance ReplicationPolicySatisfied for {rep} failed: {e}"),
                })?;
        }
        Ok(())
    }

    /// Executes a live Proof-of-Retrievability (PoR) byte-range challenge against a remote TLS 1.3
    /// replica and records the cryptographic verdict (`Passed` or `DigestMismatch`) in
    /// `ArchiveReplicationLedger`.
    #[allow(clippy::too_many_arguments)]
    pub fn challenge_retrievability_over_tls13(
        &mut self,
        peer: std::net::SocketAddr,
        tls_cfg: &fss_reference::net::tls13::Tls13ClientConfig<'_>,
        entropy: &mut dyn fss_vault::EntropySource,
        challenge_id: &str,
        replica_id: &str,
        offset: u64,
        length: u64,
        expected_range_digest: ContentDigest,
        challenged_at: TimestampNs,
    ) -> Result<fss_object::replication::RetrievabilityChallengeReceipt, DaemonError> {
        let replica_generation = self
            .ledger
            .replicas()
            .get(replica_id)
            .map(|r| r.replica_generation)
            .ok_or_else(|| DaemonError::InvalidConfig {
                detail: format!("unknown replica {replica_id}"),
            })?;

        let started = std::time::Instant::now();
        let mut tls = fss_reference::net::tls13::connect_tls13_tcp(peer, tls_cfg, entropy)
            .map_err(|e| DaemonError::InvalidConfig {
                detail: format!("ATP PoR TLS 1.3 connect failed: {e}"),
            })?;
        let mut req = [0_u8; 16];
        req[0..8].copy_from_slice(&offset.to_be_bytes());
        req[8..16].copy_from_slice(&length.to_be_bytes());
        write_atp_frame(&mut tls, ATP_OP_POR_CHALLENGE, &req)?;
        let (status, range_bytes) = read_atp_frame(&mut tls)?;
        let _ = tls.close_notify();

        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (observed_digest, outcome) = if status == 0 && range_bytes.len() as u64 == length {
            let range_digest = ContentDigest::sha256(&range_bytes);
            if range_digest == expected_range_digest {
                (
                    Some(self.root_digest),
                    fss_object::replication::ChallengeOutcome::Passed,
                )
            } else {
                let mismatch_digest = if range_digest == self.root_digest {
                    ContentDigest::sha256(b"por-range-mismatch-domain-separator")
                } else {
                    range_digest
                };
                (
                    Some(mismatch_digest),
                    fss_object::replication::ChallengeOutcome::DigestMismatch,
                )
            }
        } else if status == 0 {
            (
                None,
                fss_object::replication::ChallengeOutcome::MissingOrTruncated,
            )
        } else {
            (
                None,
                fss_object::replication::ChallengeOutcome::TimeoutOrIndeterminate,
            )
        };
        let input = fss_object::replication::RetrievabilityChallengeInput {
            challenge_id: challenge_id.to_owned(),
            replica_id: replica_id.to_owned(),
            replica_generation,
            ranges: vec![fss_object::replication::ChallengeRange { offset, length }],
            expected_digest: self.root_digest,
            observed_digest,
            latency_ms,
            egress_bytes: range_bytes.len() as u64,
            class_b_ops: 1,
            outcome,
            challenged_at,
        };
        self.ledger
            .record_challenge(&self.repl_auth, input, false)
            .map_err(|e| DaemonError::InvalidConfig {
                detail: format!("record_challenge failed: {e}"),
            })
    }

    /// Pulls surviving RaptorQ symbols from a degraded TLS 1.3 replica, reconstructs exact
    /// verified bytes via GF(256) `PostRepairDigestGate`, republishes the repaired chunk back over
    /// TLS 1.3, and rotates the replica to a clean repaired generation so fresh PoR can clear
    /// quarantine.
    #[allow(clippy::too_many_arguments)]
    pub fn repair_replica_from_raptorq_over_tls13(
        &mut self,
        peer: std::net::SocketAddr,
        tls_cfg: &fss_reference::net::tls13::Tls13ClientConfig<'_>,
        entropy: &mut dyn fss_vault::EntropySource,
        replica_id: &str,
        lease: &fss_object::repair_gate::RepairLease,
        ts: TimestampNs,
    ) -> Result<(Vec<u8>, fss_object::repair_gate::PostRepairReceipt), DaemonError> {
        use fss_object::atp_lifecycle::ArchiveObjectState;
        use fss_object::repair_gate::{
            PostRepairDigestGate, RepairGateState, RepairSymbolEnvelope,
        };

        let mut tls = fss_reference::net::tls13::connect_tls13_tcp(peer, tls_cfg, entropy)
            .map_err(|e| DaemonError::InvalidConfig {
                detail: format!("ATP repair TLS 1.3 connect failed: {e}"),
            })?;
        write_atp_frame(&mut tls, ATP_OP_GET_SYMBOLS, &[])?;
        let (status, payload) = read_atp_frame(&mut tls)?;
        if status != 0 || payload.len() < 4 {
            return Err(DaemonError::InvalidConfig {
                detail: "ATP GET_SYMBOLS failed".to_owned(),
            });
        }
        let count = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
        let mut cursor = 4_usize;
        let mut envelopes = Vec::with_capacity(count);
        for _ in 0..count {
            if cursor + 8 > payload.len() {
                return Err(DaemonError::InvalidConfig {
                    detail: "truncated ATP symbol stream".to_owned(),
                });
            }
            let esi = u32::from_be_bytes([
                payload[cursor],
                payload[cursor + 1],
                payload[cursor + 2],
                payload[cursor + 3],
            ]);
            let sym_len = u32::from_be_bytes([
                payload[cursor + 4],
                payload[cursor + 5],
                payload[cursor + 6],
                payload[cursor + 7],
            ]) as usize;
            cursor += 8;
            if cursor + sym_len > payload.len() {
                return Err(DaemonError::InvalidConfig {
                    detail: "truncated ATP symbol payload".to_owned(),
                });
            }
            let sym_bytes = payload[cursor..cursor + sym_len].to_vec();
            cursor += sym_len;
            let env =
                RepairSymbolEnvelope::seal(&self.repair_plan, esi, sym_bytes).map_err(|e| {
                    DaemonError::InvalidConfig {
                        detail: format!("seal fetched symbol {esi} failed: {e}"),
                    }
                })?;
            envelopes.push(env);
        }

        let res = PostRepairDigestGate::reconstruct_and_verify(
            &self.repair_plan,
            &self.repair_auth,
            lease,
            lease.fence,
            &envelopes,
            ts,
            false,
            false,
        )
        .map_err(|e| DaemonError::InvalidConfig {
            detail: format!("PostRepairDigestGate failed: {e}"),
        })?;
        if res.receipt.state != RepairGateState::VerifiedCanonicalMatch {
            return Err(DaemonError::InvalidConfig {
                detail: format!(
                    "repair did not reach VerifiedCanonicalMatch: {:?}",
                    res.receipt.state
                ),
            });
        }
        let repaired_bytes = res
            .verified_bytes
            .ok_or_else(|| DaemonError::InvalidConfig {
                detail: "verified repair missing reconstructed bytes".to_owned(),
            })?;

        // Push verified repaired chunk + refreshed full symbol set back to replica before rotating gen.
        let fresh_symbols = self.encode_raptorq_symbols(&repaired_bytes)?;
        for sym in &fresh_symbols {
            let mut body = Vec::with_capacity(4 + sym.payload.len());
            body.extend_from_slice(&sym.esi.to_be_bytes());
            body.extend_from_slice(&sym.payload);
            write_atp_frame(&mut tls, ATP_OP_PUT_SYMBOL, &body)?;
            let (st, _) = read_atp_frame(&mut tls)?;
            if st != 0 {
                return Err(DaemonError::InvalidConfig {
                    detail: "repaired symbol refresh failed".to_owned(),
                });
            }
        }
        write_atp_frame(&mut tls, ATP_OP_PUT_CHUNK, &repaired_bytes)?;
        let (cst, cack) = read_atp_frame(&mut tls)?;
        if cst != 0 || cack.as_slice() != self.chunk_digest.bytes().as_slice() {
            return Err(DaemonError::InvalidConfig {
                detail: "repaired chunk upload verification failed".to_owned(),
            });
        }
        write_atp_frame(&mut tls, ATP_OP_COMMIT_ROOT, &self.root_digest.bytes())?;
        let (rst, _) = read_atp_frame(&mut tls)?;
        if rst != 0 {
            return Err(DaemonError::InvalidConfig {
                detail: "repaired root commit failed".to_owned(),
            });
        }
        let _ = tls.close_notify();

        let published = res
            .receipt
            .mark_published(
                &self.repair_plan,
                &self.repair_auth,
                lease,
                lease.fence,
                TimestampNs(ts.0 + 1_000),
                false,
            )
            .map_err(|e| DaemonError::InvalidConfig {
                detail: format!("mark_published failed: {e}"),
            })?;

        self.ledger
            .begin_replica_repair_generation(&self.repl_auth, replica_id, ts, false)
            .map_err(|e| DaemonError::InvalidConfig {
                detail: format!("begin_replica_repair_generation failed: {e}"),
            })?;
        for state in [
            ArchiveObjectState::RemoteChildrenVerified,
            ArchiveObjectState::RemoteRootPublished,
            ArchiveObjectState::ReplicationPolicySatisfied,
        ] {
            self.ledger
                .advance_replica_custody(
                    &self.repl_auth,
                    replica_id,
                    state,
                    TimestampNs(ts.0 + 2_000),
                    false,
                )
                .map_err(|e| DaemonError::InvalidConfig {
                    detail: format!("repaired replica custody advance failed: {e}"),
                })?;
        }
        Ok((repaired_bytes, published))
    }

    /// Cold-host restore over unified TLS 1.3 requiring zero local source bytes, failing closed
    /// unless reconstructed/fetched bytes match `expected_digest` bit-for-bit.
    pub fn cold_host_restore_over_tls13(
        peer: std::net::SocketAddr,
        tls_cfg: &fss_reference::net::tls13::Tls13ClientConfig<'_>,
        entropy: &mut dyn fss_vault::EntropySource,
        expected_digest: ContentDigest,
    ) -> Result<Vec<u8>, DaemonError> {
        let mut tls = fss_reference::net::tls13::connect_tls13_tcp(peer, tls_cfg, entropy)
            .map_err(|e| DaemonError::InvalidConfig {
                detail: format!("ATP cold-host restore TLS 1.3 connect failed: {e}"),
            })?;
        write_atp_frame(&mut tls, ATP_OP_GET_CHUNK, &[])?;
        let (status, bytes) = read_atp_frame(&mut tls)?;
        let _ = tls.close_notify();
        if status != 0 {
            return Err(DaemonError::InvalidConfig {
                detail: "remote replica failed GET_CHUNK during cold restore".to_owned(),
            });
        }
        let actual = ContentDigest::sha256(&bytes);
        if actual != expected_digest {
            return Err(DaemonError::InvalidConfig {
                detail: format!(
                    "cold-host restore digest mismatch: expected {expected_digest}, got {actual}"
                ),
            });
        }
        Ok(bytes)
    }

    /// Executes graph-complete remote + local deletion closure over TLS 1.3 via
    /// `fss_object::deletion_closure::DeletionClosureExecutor`, refusing completion until EVERY
    /// remote replica confirms deletion and ZERO legal holds remain.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_remote_deletion_closure_over_tls13(
        &self,
        replicas: &[(std::net::SocketAddr, ContentDigest)],
        tls_cfg: &fss_reference::net::tls13::Tls13ClientConfig<'_>,
        entropy: &mut dyn fss_vault::EntropySource,
        catalog: &mut fss_object::deletion_closure::ArchiveDeletionCatalog,
        del_auth: &fss_object::deletion_closure::DeletionAuthorityContext,
        now: TimestampNs,
    ) -> Result<fss_object::deletion_closure::DeletionClosureReceipt, DaemonError> {
        use fss_object::deletion_closure::DeletionClosureExecutor;

        let plan = DeletionClosureExecutor::plan_closure(
            catalog,
            self.root_digest,
            del_auth,
            Vec::new(),
            now,
            false,
        )
        .map_err(|e| DaemonError::InvalidConfig {
            detail: format!("deletion closure plan failed: {e}"),
        })?;
        if plan.is_blocked() {
            return Err(DaemonError::InvalidConfig {
                detail: "deletion closure blocked by active hold or custody guard".to_owned(),
            });
        }

        let mut failed_remote = BTreeSet::new();
        for &(peer, replica_node_digest) in replicas {
            let remote_ok = (|| -> Result<bool, DaemonError> {
                let mut tls = fss_reference::net::tls13::connect_tls13_tcp(peer, tls_cfg, entropy)
                    .map_err(|e| DaemonError::InvalidConfig {
                        detail: format!("ATP delete TLS 1.3 connect failed: {e}"),
                    })?;
                write_atp_frame(&mut tls, ATP_OP_DELETE_OBJECT, &self.root_digest.bytes())?;
                let (st, ack) = read_atp_frame(&mut tls)?;
                let _ = tls.close_notify();
                Ok(st == 0 && ack.as_slice() == self.root_digest.bytes().as_slice())
            })()
            .unwrap_or(false);
            if !remote_ok {
                failed_remote.insert(replica_node_digest);
            }
        }

        DeletionClosureExecutor::execute_and_verify(
            catalog,
            &plan,
            del_auth,
            &failed_remote,
            TimestampNs(now.0 + 1_000),
            false,
        )
        .map_err(|e| DaemonError::InvalidConfig {
            detail: format!("deletion closure execute_and_verify failed: {e}"),
        })
    }
}
