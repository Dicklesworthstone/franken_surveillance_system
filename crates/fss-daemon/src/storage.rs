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
mod observer_events;
mod observer_source;
pub(crate) mod privacy;
pub(crate) mod reference_deletions;
mod retention;
mod snapshot;
mod source_custody;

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
pub(crate) use source_custody::{SourceCustodyHandle, SourceCustodyToken};
#[cfg(test)]
pub(crate) use source_custody::{SourceCustodyTestOwner, source_custody_test_token};
use source_custody::SourceCustodyFence;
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
    // Canonical deletion/privacy revocation, composed with PackStore's native epoch.
    source_custody: SourceCustodyFence,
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
    // Exact observer request whose canonical append outcome still requires proof.
    pending_observer_request: Option<ContentDigest>,
    scrubber: BackgroundScrubber,
    scrub_budget_bytes: u64,
    last_scrub_status: ActiveScrubStatus,
    pressure: CapacityPressure,
    next_delta_seq: u64,
    next_chunk_seq: u64,
    ingest_paused_reason: Option<&'static str>,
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
        let sink =
            LedgerPackProjectionSink::new(ledger, Arc::clone(&pack_store), Arc::clone(&projection));
        let combiner = Arc::new(CommitCombiner::new(sink, CommitCombinerConfig::default())?);
        let forward_requests = Arc::new(ForwardRequestStore::open(&root_dir)?);

        // Seed monotonic chunk & delta sequences strictly past any prior daemon run's
        // committed sequence and published `gop:` root IDs so daemon restarts never collide
        // with existing PackStore virtual roots or ledger delta IDs.
        let head_seq = projection.head_anchor().commit_sequence;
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
            source_custody: SourceCustodyFence::new(),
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
            pending_observer_request: None,
            scrubber: BackgroundScrubber::new(),
            scrub_budget_bytes: manifest.scrub_budget_bytes_per_tick,
            last_scrub_status: ActiveScrubStatus::Idle,
            pressure: CapacityPressure::Nominal,
            next_delta_seq: seed_seq,
            next_chunk_seq: seed_seq,
            ingest_paused_reason: None,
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
            source_custody: self.source_custody.handle(),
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
        let health_conflicts = previous.map_or(0, |coverage| coverage.health_conflicts);
        // If capture ends mid-hold, seal the visual loss through the recorder boundary.
        let window = if let Some(prior) = previous
            && prior.status == CoverageStatus::NotObservable
            && prior.health_conflicts > 0
            && prior.window.latest <= window.latest
        {
            CaptureInterval::new(prior.window.earliest.min(window.earliest), window.latest)?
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
            window.latest,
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
        Ok(receipt_from_coalesced(committed))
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
