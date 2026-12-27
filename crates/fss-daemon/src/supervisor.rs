#![forbid(unsafe_code)]
//! Always-on `DaemonSupervisor` coordinating `ProcessRegion -> PropertyRegion -> {StorageRegion,
//! PerceptionRegion, SensorRegion x N, ControlPlaneRegion}` end-to-end.
//!
//! Semantic plane: `"authority"`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fss_core::semantic_observer::{
    ObserverAnswerValue, ObserverBeatReceipt, ObserverOutcomeInvalidator, ObserverOutcomeKind,
    ObserverOutcomeLedger, ObserverOutcomeRecord, ObserverOutcomeStageRecord, ObserverPlaneLocks,
    ObserverResetReason, ObserverTranscriptDisposition,
};
use fss_core::{
    BudgetVector, CaptureInterval, ContentDigest, ContextAuthority, DeltaPriority, EventId,
    EventState, KnowledgeState, MeaningfulDeltaClass, OperationId, ProvenanceClass,
    RootAuthoritySpec, SensorId, TimestampNs,
};
use fss_pack::ERR_STORAGE_QUOTA_PINNED_001;
use fss_projection_store::SensorLivenessStatus;
use fss_runtime::effect_journal::EffectPersistenceError;
use fss_vault::{
    AdapterFamily, CAP_SECRET_READ_001, HostOsKekCustodian, KdfParams, MAX_SECRET_BYTES, OsEntropy,
    SecretAccessCx, SecretBytes, SecretError, SecretId, SecretScope, SecretStore,
    VaultBackendPolicy, VaultManager, canonicalize_observer_endpoint_scope,
};
use zeroize::Zeroizing;

use crate::control::journal::{ControlHistoryReport, ControlProgress, DurableControlJournal};
use crate::control::{ControlPlaneServer, ControlPlaneShared};
use crate::error::DaemonError;
use crate::manifest::{CameraAdapterKind, CameraManifestEntry, SiteManifest};
use crate::notification_outbox::DurableNotificationOutbox;
use crate::observer_supervisor::{
    LiveObserverBackendConfig, LocalObserverObservation, MAX_OBSERVER_LEASE_TTL_NS,
    ObserverAdjudicationRequest, ObserverCameraRoutingMetrics, ObserverResetHandle,
    ObserverSessionManager, ObserverSupervisorEvent, clear_observer_outcome_stage,
    load_observer_outcome_ledger, load_observer_outcome_stage, save_observer_outcome_ledger_atomic,
    save_observer_outcome_stage_atomic,
};
use crate::perception::{
    CoverageTopologyFault, CoverageTopologyReadState, LiveCoverageTopologySnapshot,
    LiveCoverageTopologyStatus, LiveCoverageTopologyTracker, PerceptionEngine,
};
use crate::regions::DaemonRegionTree;
use crate::ring::{BoundedFrameRing, RingConsumerCursor};
use crate::sensor::{
    BackoffSchedule, NetworkAdapterDriver, SensorDriver, SensorState, default_driver_for_camera,
};
use crate::storage::{StorageEngine, StorageHeadSnapshot};
use crate::supervisor_notifications::NotificationScanState;
pub use crate::supervisor_types::{
    CameraRuntimeView, DAEMON_CONTROL_DISPOSITION_DOMAIN, DAEMON_SHUTDOWN_RECEIPT_DOMAIN,
    DaemonControlDisposition, DaemonShutdownReport, DaemonStartConfig, TickReport,
};
use crate::supervisor_types::{
    CameraSlot, build_camera_health, build_control_status, combined_pressure_label,
    compute_shutdown_digest,
};
use crate::telemetry::{
    DaemonTelemetrySnapshot, FlightRecordEntry, HindsightFlightRecorder,
    MAX_FLIGHT_RECORDER_ENTRIES, SensorTelemetryRecord,
};

const MAX_TELEMETRY_LINES: usize = 512;

pub(crate) fn next_stream_generation(previous: u64) -> Result<u64, DaemonError> {
    previous
        .checked_add(1)
        .ok_or_else(|| DaemonError::InvalidConfig {
            detail: "stream generation space exhausted".to_owned(),
        })
}

#[path = "supervisor_scrub.rs"]
mod scrub;

#[cfg(test)]
#[path = "supervisor_failure_tests.rs"]
mod failure_tests;

/// Always-on multi-camera supervisor owning regions, storage, perception, sensors, and IPC.
pub struct DaemonSupervisor {
    pub(crate) manifest: SiteManifest,
    pub(crate) manifest_path: Option<PathBuf>,
    pub(crate) daemon_instance_id: String,
    pub(crate) started_instant: Instant,
    pub(crate) last_now_ns: i128,
    pub(crate) tick_count: u64,
    pub(crate) regions: DaemonRegionTree,
    pub(crate) storage: StorageEngine,
    pub(crate) notification_outbox: Option<DurableNotificationOutbox>,
    // Failed custody stays unavailable for this process, even if its files are later repaired.
    pub(crate) notification_outbox_open_error: Option<EffectPersistenceError>,
    pub(crate) notification_scan: NotificationScanState,
    pub(crate) standing_alerts: crate::standing_alerts::StandingAlertEngine,
    pub(crate) first_model_witness: Option<crate::supervisor_types::StandingModelWitness>,
    pub(crate) observer_manager: ObserverSessionManager,
    pub(crate) observer_investigations_active: BTreeSet<SensorId>,
    pub(crate) observer_outcomes: ObserverOutcomeLedger,
    /// Worker epochs restart with the manager. Bind their reset identities to
    /// the generation allocated from the replayed deployment head at startup.
    observer_reset_generation: u64,
    /// First unprocessed watch deadline. Idle cameras may have no worker state to reset.
    next_observer_expiry_ns: Option<i128>,
    /// (Camera, reset epoch) to committed deletion marker. The reset reason is
    /// shared with policy revocations, which must still withdraw the whole watch.
    source_deletion_resets: BTreeMap<(SensorId, u64), u64>,
    pub(crate) last_observer_dropped_events: u64,
    pub(crate) last_observer_dropped_priority: u64,
    pub(crate) last_observer_dropped_beats: u64,
    pub(crate) observer_deduplicated_retries: u64,
    pub(crate) inject_next_observer_publish_crash: bool,
    pub(crate) perception: PerceptionEngine,
    pub(crate) coverage_topology: LiveCoverageTopologyTracker,
    pub(crate) perception_privacy_refusal: Option<&'static str>,
    pub(crate) perception_event_history_refusal: Option<&'static str>,
    pub(crate) pending_coverage_recovery: BTreeSet<SensorId>,
    pub(crate) sensors: BTreeMap<SensorId, CameraSlot>,
    pub(crate) control: Option<ControlPlaneServer>,
    pub(crate) control_shared: Option<Arc<ControlPlaneShared>>,
    // Requests admitted after a sweep starts wait for a fresh inventory.
    pub(crate) pending_scrub_operations: Vec<OperationId>,
    active_scrub_operations: Vec<OperationId>,
    pub(crate) indeterminate_control_operations: Vec<OperationId>,
    pub(crate) corroborated_events: u64,
    pub(crate) shared_domain_held_events: u64,
    pub(crate) coverage_gaps: u64,
    pub(crate) regime_shifts_detected: u64,
    pub(crate) root_dir: PathBuf,
    pub(crate) flight_recorder: HindsightFlightRecorder,
    pub(crate) handle_os_signals: bool,
    pub(crate) telemetry_jsonl: VecDeque<String>,
}

impl DaemonSupervisor {
    /// Starts an always-on [`DaemonSupervisor`] owning the full Asupersync/canonical region tree.
    pub fn start(mut config: DaemonStartConfig) -> Result<Self, DaemonError> {
        let tick_start = Instant::now();
        let now_ns = config.started_at_ns;
        let now = TimestampNs(now_ns);
        let root_dir = config
            .root_override
            .clone()
            .unwrap_or_else(|| config.manifest.deployment_root.clone());
        let daemon_instance_id = config.daemon_instance_id.unwrap_or_else(|| {
            format!("daemon:{}:{}", config.manifest.site_id, std::process::id())
        });

        let mut storage = StorageEngine::open(&config.manifest, Some(&root_dir))?;
        // Establish control custody before any driver connects. Recovery never recreates
        // an execution queue, grant, or permission to redispatch a previous request.
        let control_journal = DurableControlJournal::open(
            &root_dir,
            &config.manifest.site_id,
            Arc::new(fss_object::HostSpoolIo),
        )
        .map_err(DaemonError::ControlHistory)?;
        // Notification review custody is independent of source recording. Preserve the
        // original refusal and quarantine this owner without recreating or retrying it.
        let (notification_outbox, notification_outbox_open_error) =
            match DurableNotificationOutbox::open(
                &root_dir,
                &config.manifest.site_id,
                Arc::new(fss_object::HostSpoolIo),
            ) {
                Ok(outbox) => (Some(outbox), None),
                Err(error) => (None, Some(error)),
            };
        // Every admitted generation publishes at least one canonical transition. A
        // verified, replayed head therefore bounds earlier stream ordinals, including
        // generations whose GOPs never filled or whose footage has since expired.
        let first_generation = next_stream_generation(storage.head_snapshot()?.commit_sequence)?;
        let mut regions = DaemonRegionTree::initialize_at_generation(
            &config.manifest,
            &config.principal,
            now,
            first_generation,
        )?;
        let perception = PerceptionEngine::new(&config.manifest, config.perception_config)?;
        let observer_state_dir = root_dir.join("state");
        let observer_outcomes = load_observer_outcome_ledger(&observer_state_dir)?
            .map_or_else(ObserverOutcomeLedger::new, |(_ver, ledger)| ledger);
        let observer_backend_cfg = config
            .observer_backend_config
            .take()
            .unwrap_or_else(|| LiveObserverBackendConfig::for_clock(now_ns));
        let mut observer_manager = ObserverSessionManager::start_live(
            None,
            root_dir.clone(),
            config.manifest.semantic_observer.clone(),
            now_ns,
            observer_backend_cfg,
        )?
        .bind_recorder(
            regions.observer_region_id().clone(),
            first_generation,
            &observer_outcomes,
        )?;
        // Only use verified daemon time, never a capture or provider timestamp.
        // Restarting with a regressed clock cannot undo a recorded expiry.
        if let Some(floor) = observer_outcomes
            .records
            .iter()
            .filter(|r| r.invalidator == Some(ObserverOutcomeInvalidator::LeaseExpired))
            .map(|r| r.recorded_at_ns)
            .max()
        {
            observer_manager.observe_time(floor);
        }
        stage_observer_provider_leases_from_vault(
            &mut observer_manager,
            config.manifest.semantic_observer.as_ref(),
            &config.principal,
            config.vault_dir.as_deref(),
            config.vault_passphrase_file.as_deref(),
            now,
        )?;

        let mut resolved_vault_creds = resolve_camera_credentials_from_vault(
            &config.manifest,
            &config.custom_drivers,
            &config.principal,
            config.vault_dir.as_deref(),
            config.vault_passphrase_file.as_deref(),
            now,
        )?;

        let mut sensors = BTreeMap::new();
        let mut coverage_gaps = 0_u64;
        for entry in &config.manifest.cameras {
            let mut driver = if let Some(custom) = config.custom_drivers.remove(&entry.sensor_id) {
                custom
            } else if let Some((username, password)) = resolved_vault_creds.remove(&entry.sensor_id)
            {
                Box::new(
                    NetworkAdapterDriver::new(entry).with_vault_credentials(username, password),
                )
            } else {
                default_driver_for_camera(entry)
            };
            let mut ring = BoundedFrameRing::new(entry.ring_max_frames, entry.ring_max_bytes)?;
            ring.start_generation(first_generation);
            let mut backoff = BackoffSchedule::new(
                entry.sensor_id.as_str(),
                entry.reconnect_min_ms,
                entry.reconnect_max_ms,
            );
            // Advance the durable head before opening the driver. Even a process
            // loss during connect leaves this lifetime's first generation reserved.
            let open_window =
                storage.recorder_open_window(&entry.sensor_id, &entry.primary_zone, now);
            storage.commit_recorder_boundary(
                &entry.sensor_id,
                &entry.primary_zone,
                SensorLivenessStatus::Unknown,
                1,
                open_window,
                None,
                None,
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )?;
            let (state, next_reconnect_ns, peak_sessions, active_gaps) =
                match driver.connect(first_generation) {
                    Ok(()) => (SensorState::Connecting, 0, driver.active_session_count(), 1),
                    Err(reason) => {
                        let _ = regions.drain_failed_sensor_region(
                            &entry.sensor_id,
                            reason.as_str(),
                            now,
                        )?;
                        let delay_ms = backoff.next_delay_ms();
                        storage.commit_recorder_boundary(
                            &entry.sensor_id,
                            &entry.primary_zone,
                            SensorLivenessStatus::Offline,
                            1,
                            open_window,
                            None,
                            None,
                            regions.storage_ledger_cx(),
                            regions.region_tree(),
                        )?;
                        coverage_gaps = coverage_gaps.saturating_add(1);
                        (
                            SensorState::GapBackoff,
                            now_ns.saturating_add(i128::from(delay_ms) * 1_000_000),
                            0,
                            1,
                        )
                    }
                };

            let initial_connection_at = (state == SensorState::Connecting).then(Instant::now);
            sensors.insert(
                entry.sensor_id.clone(),
                CameraSlot {
                    entry: entry.clone(),
                    driver,
                    ring,
                    ingest_cursor: RingConsumerCursor::new(first_generation),
                    perception_cursor: RingConsumerCursor::new(first_generation),
                    preview_cursor: RingConsumerCursor::new(first_generation),
                    backoff,
                    state,
                    stream_generation: first_generation,
                    previous_frame: None,
                    continuity_frames: 0,
                    input_rate: Default::default(),
                    sender_clock: Default::default(),
                    health: config
                        .sensor_health_policy
                        .map(|policy| crate::health::CameraHealth::new(policy, entry.dimensions)),
                    regime_monitor: crate::health::SensorRegimeMonitor::new(&entry.sensor_id)?,
                    initial_connection_at,
                    session_progress_ns: now_ns,
                    last_observation: None,
                    next_reconnect_ns,
                    reconnects: u64::from(state == SensorState::GapBackoff),
                    frames_ingested: 0,
                    frames_decoded: 0,
                    last_ingest_lag_ms: 0,
                    active_gaps,
                    ingest_paused: false,
                    retention_blocked: false,
                    peak_concurrent_sessions: peak_sessions,
                },
            );
        }

        let head = storage.head_snapshot()?;
        let initial_status = build_control_status(&head, &sensors, now_ns);
        let ipc_root = config
            .manifest
            .ipc_socket_override
            .clone()
            .unwrap_or_else(|| root_dir.clone());
        let known_cameras: Vec<String> = config
            .manifest
            .cameras
            .iter()
            .map(|c| c.sensor_id.as_str().to_owned())
            .collect();
        let shared = ControlPlaneShared::new_durable(
            config.manifest.site_id.clone(),
            fss_ipc::deployment_root_digest(&ipc_root),
            fss_ipc::deployment_root_digest(&root_dir),
            known_cameras,
            initial_status.clone(),
            storage.forward_writer(),
            control_journal,
        );
        shared.configure_manifest_reload(config.manifest_path.clone(), config.manifest.digest())?;
        shared.set_observer_status(observer_manager.status_snapshot(0, true, None));
        shared.set_observer_reset_handle(Some(observer_manager.reset_handle()));
        let control = if config.enable_ipc {
            shared.publish_camera_assessments(
                initial_status,
                storage.camera_retention_forecasts(sensors.keys(), now),
                build_camera_health(tick_start, &head, &sensors, now_ns),
            );
            Some(ControlPlaneServer::start(
                ipc_root,
                config.manifest.site_id.clone(),
                daemon_instance_id.clone(),
                config.manifest.digest(),
                now_ns,
                Arc::clone(&shared),
            )?)
        } else {
            None
        };

        let standing_alerts =
            crate::standing_alerts::StandingAlertEngine::new(config.manifest.alert_rules.clone());
        let coverage_topology = LiveCoverageTopologyTracker::new(config.manifest.site_id.clone());
        let mut supervisor = Self {
            manifest: config.manifest,
            manifest_path: config.manifest_path,
            daemon_instance_id,
            started_instant: Instant::now(),
            last_now_ns: now_ns,
            tick_count: 0,
            regions,
            storage,
            notification_outbox,
            notification_outbox_open_error,
            notification_scan: NotificationScanState::default(),
            standing_alerts,
            first_model_witness: None,
            observer_manager,
            observer_investigations_active: BTreeSet::new(),
            observer_outcomes,
            observer_reset_generation: first_generation,
            next_observer_expiry_ns: None,
            source_deletion_resets: BTreeMap::new(),
            last_observer_dropped_events: 0,
            last_observer_dropped_priority: 0,
            last_observer_dropped_beats: 0,
            observer_deduplicated_retries: 0,
            inject_next_observer_publish_crash: false,
            perception,
            coverage_topology,
            perception_privacy_refusal: None,
            perception_event_history_refusal: None,
            pending_coverage_recovery: BTreeSet::new(),
            sensors,
            control,
            control_shared: Some(shared),
            pending_scrub_operations: Vec::new(),
            active_scrub_operations: Vec::new(),
            indeterminate_control_operations: Vec::new(),
            corroborated_events: 0,
            shared_domain_held_events: 0,
            coverage_gaps,
            regime_shifts_detected: 0,
            root_dir,
            flight_recorder: HindsightFlightRecorder::new(MAX_FLIGHT_RECORDER_ENTRIES),
            handle_os_signals: config.handle_os_signals,
            telemetry_jsonl: VecDeque::with_capacity(64),
        };
        // Reconcile any pre-publication staged observer receipt left behind by a crash between
        // receipt and canonical publication before admitting new work (`RC-26`, `RC-T19`).
        supervisor.reconcile_observer_outcome_stage_on_startup(now_ns)?;
        if !supervisor.observer_outcomes.records.is_empty() {
            supervisor.refresh_observer_privacy(now_ns);
        }
        supervisor.reconcile_observer_rights(now_ns)?;
        // Recovery is incremental and inert. A blocked review backlog is reported separately
        // from source custody; it does not authorize a send or stop camera acquisition.
        let _ = supervisor.catch_up_notification_outbox();
        supervisor.publish_notification_outbox_view();
        supervisor.refresh_live_coverage_topology();
        Ok(supervisor)
    }

    /// Returns the latest valid live DBSP (`ALG-ZSET-001`) + `ALG-BRIDGE-001` property coverage
    /// topology snapshot, or `None` whenever uninitialized or invalidated (`RC-27`).
    #[must_use]
    pub const fn live_coverage_topology(&self) -> Option<&LiveCoverageTopologySnapshot> {
        self.coverage_topology.latest()
    }

    /// Returns topology freshness and any stable reconciliation error identity.
    #[must_use]
    pub const fn live_coverage_topology_status(&self) -> &LiveCoverageTopologyStatus {
        self.coverage_topology.status()
    }

    /// Returns the explicit epistemic read state (`Valid`, `Unknown`, or `Stale`) of the live
    /// coverage topology view (`RC-27`, `GOAL-004`).
    #[must_use]
    pub fn live_coverage_topology_state(&self) -> CoverageTopologyReadState<'_> {
        self.coverage_topology.read_state()
    }

    /// Returns `true` ONLY when the live coverage topology is `Valid` and `zone_scope` holds an
    /// active witnessed observer backed by a current canonical `CoverageWitness` (`RC-27`).
    #[must_use]
    pub fn live_coverage_allows_negative_read(&self, zone_scope: &str) -> bool {
        self.coverage_topology.allows_negative_read(zone_scope)
    }

    /// Arms a one-shot deterministic fault on the next live coverage topology reconciliation
    /// inside [`Self::step_tick`] for atomic commit / stale-invalidation contract verification.
    pub fn inject_next_coverage_topology_fault(&mut self, fault: CoverageTopologyFault) {
        self.coverage_topology.inject_next_fault(fault);
    }

    /// Borrows the live coverage topology tracker read-only for differential witness inspection.
    #[must_use]
    pub const fn coverage_topology_tracker(&self) -> &LiveCoverageTopologyTracker {
        &self.coverage_topology
    }

    /// Returns live per-camera observer routing, queue-isolation, peak-byte, and delivery-age
    /// telemetry (`RC-25`, `RC-T18`).
    #[must_use]
    pub fn observer_routing_metrics(
        &self,
        sensor_id: &SensorId,
    ) -> Option<ObserverCameraRoutingMetrics> {
        self.observer_manager
            .camera_routing_metrics(sensor_id.as_str())
    }

    /// Returns bounded local observations admitted for an opted-in `LocalOnly` camera.
    #[must_use]
    pub fn observer_local_observations(
        &self,
        sensor_id: &SensorId,
    ) -> Vec<LocalObserverObservation> {
        self.observer_manager
            .local_session_observations(sensor_id.as_str())
    }

    /// Returns a cloneable [`ObserverResetHandle`] bound to the supervisor's observer manager.
    #[must_use]
    pub fn observer_reset_handle(&self) -> ObserverResetHandle {
        self.observer_manager.reset_handle()
    }

    /// Returns whether the supervisor's observer manager spawned a background worker thread.
    #[must_use]
    pub fn observer_has_background_worker(&self) -> bool {
        self.observer_manager.has_background_worker()
    }

    /// Marks or clears an explicit operator investigation for `sensor_id`, governing
    /// `ObserverOperatingMode::InvestigationOnDemand` admission.
    pub fn set_observer_investigation_active(&mut self, sensor_id: &SensorId, active: bool) {
        if active {
            self.observer_investigations_active
                .insert(sensor_id.clone());
        } else {
            self.observer_investigations_active.remove(sensor_id);
        }
    }

    /// Stages a scoped vault lease for a configured observer provider without bypassing supervisor
    /// ownership.
    pub fn install_observer_vault_lease(
        &mut self,
        provider_id: &str,
        secret: Zeroizing<Vec<u8>>,
        generation: u64,
        issued_at_ns: i128,
        ttl_ns: i128,
    ) -> bool {
        self.observer_manager.install_vault_lease(
            provider_id,
            secret,
            generation,
            issued_at_ns,
            ttl_ns,
        )
    }

    /// Revokes a configured observer provider secret immediately, bumps affected camera epochs,
    /// and records a durable terminal invalidation marker (`RC-26`, `RC-T19`).
    pub fn revoke_observer_provider_secret(&mut self, provider_id: &str, now_ns: i128) {
        self.observer_manager
            .on_secret_rotated_or_revoked(provider_id, now_ns);
        let affected_sensors: Vec<SensorId> = self
            .manifest
            .semantic_observer
            .as_ref()
            .map(|cfg| {
                cfg.watch_contracts
                    .iter()
                    .filter(|wc| wc.provider_chain.iter().any(|pid| pid == provider_id))
                    .filter_map(|wc| SensorId::parse(&wc.sensor_id).ok())
                    .collect()
            })
            .unwrap_or_default();
        for sensor_id in affected_sensors {
            let _ = self.record_observer_invalidation_marker(
                &sensor_id,
                None,
                ObserverOutcomeInvalidator::PrivacyRevoked,
                format!("provider_secret_revoked:{provider_id}"),
                now_ns,
            );
        }
        self.publish_observer_status_view();
    }

    /// Commits a canonical [`fss_reference::ingest::privacy_mask::PrivacyMaskPolicy`] for a
    /// supervised sensor through storage authority and immediately propagates the resolved
    /// privacy binding into `observer_manager` (rotating `mask_epoch` whenever the mask changes).
    pub fn declare_privacy_mask(
        &mut self,
        policy: &fss_reference::ingest::privacy_mask::PrivacyMaskPolicy,
        now_ns: i128,
    ) -> Result<u64, DaemonError> {
        let sensor_id = policy.sensor_id().clone();
        if !self.sensors.contains_key(&sensor_id) {
            return Err(DaemonError::InvalidConfig {
                detail: format!("unknown supervised camera `{}`", sensor_id.as_str()),
            });
        }
        let prior_binding = self
            .observer_manager
            .current_mask_binding_digest(sensor_id.as_str());
        let generation = self.storage.declare_privacy_mask(
            policy,
            TimestampNs(now_ns),
            self.regions.storage_ledger_cx(),
            self.regions.region_tree(),
        )?;
        let sensors: Vec<SensorId> = self.sensors.keys().cloned().collect();
        let budget = fss_pack::PackReadBudget::new(crate::storage::privacy::MAX_PRIVACY_READ_BYTES);
        let bindings = self.storage.resolve_privacy_bindings(
            &sensors,
            &budget,
            self.regions.storage_pack_cx(),
            self.regions.region_tree(),
        )?;
        self.observer_manager
            .on_privacy_bindings_resolved(&bindings, now_ns);
        let new_binding = bindings.get(&sensor_id).map(|b| b.digest());
        if prior_binding.is_some_and(|old| Some(old) != new_binding)
            && self
                .observer_outcomes
                .records
                .iter()
                .any(|rec| rec.sensor_id == sensor_id)
        {
            self.record_observer_invalidation_marker(
                &sensor_id,
                None,
                ObserverOutcomeInvalidator::PrivacyMaskRotated,
                format!("privacy_mask_rotated:gen={generation}"),
                now_ns,
            )?;
        }
        self.publish_observer_status_view();
        Ok(generation)
    }

    /// Records an explicit source-evidence deletion invalidation for `sensor_id`, resets resident
    /// observer state under [`ObserverResetReason::PolicyRevokedOrDeleted`], and commits an
    /// anchored terminal invalidation marker (`RC-26`, `RC-T19`).
    pub fn record_observer_source_deletion(
        &mut self,
        sensor_id: &SensorId,
        deleted_source_digest: ContentDigest,
        now_ns: i128,
    ) -> Result<crate::storage::StorageCommitReceipt, DaemonError> {
        let reset = self.observer_manager.trigger_camera_reset(
            sensor_id.as_str(),
            ObserverResetReason::PolicyRevokedOrDeleted,
            now_ns,
        );
        let marker = self.observer_outcomes.next_seq;
        let receipt = self.record_observer_invalidation_marker(
            sensor_id,
            Some(deleted_source_digest),
            ObserverOutcomeInvalidator::SourceDeleted,
            "source_deleted".to_owned(),
            now_ns,
        )?;
        if let Some((memory_epoch, _)) = reset
            && let Some(oldest) = self.observer_outcomes.records.first()
        {
            // Keep only this process's pending resets, bounded by retained
            // markers even if a worker is disconnected or its queue overflows.
            self.source_deletion_resets
                .retain(|_, seq| *seq >= oldest.record_seq);
            self.source_deletion_resets
                .insert((sensor_id.clone(), memory_epoch), marker);
        }
        Ok(receipt)
    }

    /// Returns the authoritative current observer `memory_epoch` for `sensor_id`.
    #[must_use]
    pub fn observer_memory_epoch(&self, sensor_id: &SensorId) -> Option<u64> {
        self.observer_manager
            .current_memory_epoch(sensor_id.as_str())
    }

    /// Returns the durable observer outcome ledger retained by this supervisor (`RC-26`).
    #[must_use]
    pub const fn observer_outcomes(&self) -> &ObserverOutcomeLedger {
        &self.observer_outcomes
    }

    /// Returns the cumulative count of duplicate observer retries suppressed via idempotency keys.
    #[must_use]
    pub const fn observer_deduplicated_retries(&self) -> u64 {
        self.observer_deduplicated_retries
    }

    /// Returns the cumulative count of observer worker events dropped under queue saturation.
    #[must_use]
    pub fn observer_dropped_event_count(&self) -> u64 {
        self.observer_manager.dropped_event_count()
    }

    /// Steps the synchronous observer worker without running the supervisor drain phase (for
    /// deterministic priority-saturation and backpressure testing).
    pub fn step_observer_worker_only(&mut self, now_ns: i128) -> usize {
        self.observer_manager.try_step_nonblocking(now_ns)
    }

    /// Updates and persists the set of principals authorized to read unredacted observer detail.
    pub fn set_observer_authorized_principals(
        &mut self,
        principals: Vec<String>,
    ) -> Result<(), DaemonError> {
        self.observer_outcomes
            .set_authorized_principals(principals)
            .map_err(|err| DaemonError::InvalidConfig {
                detail: err.to_string(),
            })?;
        save_observer_outcome_ledger_atomic(&self.root_dir.join("state"), &self.observer_outcomes)
    }

    /// Arms a one-shot deterministic crash cutpoint between staging a received observer outcome
    /// and committing canonical publication (`RC-26`, `RC-T19`).
    pub fn inject_next_observer_publish_crash(&mut self) {
        self.inject_next_observer_publish_crash = true;
    }

    /// Enqueues a witnessed-case advisory adjudication request onto the supervisor's observer manager.
    pub fn submit_observer_adjudication(&mut self, req: ObserverAdjudicationRequest) -> bool {
        self.observer_manager.submit_adjudication_nonblocking(req)
    }

    /// Runs the exact supervisor observer-event consumption pipeline on an explicit event slice
    /// (for deterministic fault, duplicate, reorder, reset, and late-output contract tests).
    pub fn consume_observer_events(
        &mut self,
        events: Vec<ObserverSupervisorEvent>,
        now_ns: i128,
    ) -> Result<usize, DaemonError> {
        // The ordinary tick resolves these bindings in run_privacy_perception.
        // An explicit drain can precede the first frame, including after a restart.
        if !events.is_empty() {
            self.refresh_observer_privacy(now_ns);
        }
        self.consume_observer_events_inner(events, now_ns)
    }

    /// Cumulative live BOCPD regime shifts detected across all cameras (`RC-07`).
    #[must_use]
    pub const fn regime_shifts_detected(&self) -> u64 {
        self.regime_shifts_detected
    }

    /// Returns latest `(cadence, luminance)` BOCPD hypotheses for `sensor_id`.
    #[must_use]
    pub fn sensor_regime_hypotheses(
        &self,
        sensor_id: &SensorId,
    ) -> Option<(
        Option<&fss_runtime::bocpd_regime::RegimeHypothesis>,
        Option<&fss_runtime::bocpd_regime::RegimeHypothesis>,
    )> {
        self.sensors.get(sensor_id).map(|slot| {
            (
                slot.regime_monitor.last_cadence_hypothesis(),
                slot.regime_monitor.last_luminance_hypothesis(),
            )
        })
    }

    /// Number of bounded trace entries currently buffered in the in-memory hindsight flight recorder.
    #[must_use]
    pub fn flight_recorder_len(&self) -> usize {
        self.flight_recorder.len()
    }

    /// Flushes the bounded in-memory hindsight flight recorder to `<root>/diagnostics/*.jsonl`.
    pub fn flush_flight_recorder(&mut self, reason: &str) -> Result<PathBuf, DaemonError> {
        let diag_dir = self.root_dir.join("diagnostics");
        self.flight_recorder.flush_to_jsonl(&diag_dir, reason)
    }

    pub(crate) fn refresh_live_coverage_topology(&mut self) {
        let cancelled = self
            .regions
            .storage_pack_cx()
            .is_cancel_requested(self.regions.region_tree())
            .unwrap_or(true);
        if cancelled {
            self.coverage_topology.mark_invalidated("region_cancelled");
            self.flight_recorder
                .record(crate::telemetry::FlightRecordEntry {
                    ts_ns: self.last_now_ns,
                    tick: self.tick_count,
                    region: "cognition",
                    event_kind: "fault",
                    obligations_open: self.leaked_obligations() as u64,
                    detail: "coverage_topology_invalidated: region cancellation active".to_owned(),
                });
            return;
        }
        let projection = match self.storage.projection().try_snapshot_latest() {
            Ok(snapshot) => snapshot,
            Err(_) => {
                self.coverage_topology
                    .mark_invalidated("storage_projection_unavailable");
                self.flight_recorder
                    .record(crate::telemetry::FlightRecordEntry {
                    ts_ns: self.last_now_ns,
                    tick: self.tick_count,
                    region: "cognition",
                    event_kind: "fault",
                    obligations_open: self.leaked_obligations() as u64,
                    detail:
                        "coverage_topology_invalidated: canonical storage projection unavailable"
                            .to_owned(),
                });
                return;
            }
        };
        let privacy_ok = self.perception_privacy_refusal.is_none();
        let observations: Vec<(String, String, bool)> =
            self.sensors
                .values()
                .map(|slot| {
                    let health_held = slot.health.as_ref().is_some_and(|h| {
                        h.status().state == crate::health::SensorHealthState::Held
                    });
                    // RC-27 / GOAL-004: an active declared primary zone alone proves zero physical
                    // coverage; require a current canonical CoverageWitness (`CoverageStatus::Covered`,
                    // zero active gaps, zero health conflicts) alongside live liveness/health/privacy.
                    let witness_covered = projection
                        .get_coverage(&slot.entry.sensor_id, &slot.entry.primary_zone)
                        .is_some_and(|cov| {
                            cov.status == fss_projection_store::CoverageStatus::Covered
                                && cov.active_gaps == 0
                                && cov.health_conflicts == 0
                        });
                    let active = slot.state == SensorState::Streaming
                        && !slot.ingest_paused
                        && !slot.retention_blocked
                        && !health_held
                        && privacy_ok
                        && witness_covered;
                    (
                        slot.entry.sensor_id.as_str().to_owned(),
                        slot.entry.primary_zone.clone(),
                        active,
                    )
                })
                .collect();
        drop(projection);
        let cancel_probe = || {
            self.regions
                .storage_pack_cx()
                .is_cancel_requested(self.regions.region_tree())
                .unwrap_or(true)
        };
        match self
            .coverage_topology
            .reconcile_with_drift_guard_and_cancel(&observations, None, &cancel_probe)
        {
            Ok((drift_detected, _)) => {
                if drift_detected {
                    self.flight_recorder.record(crate::telemetry::FlightRecordEntry {
                        ts_ns: self.last_now_ns,
                        tick: self.tick_count,
                        region: "cognition",
                        event_kind: "fault",
                        obligations_open: self.leaked_obligations() as u64,
                        detail: "dbsp_coverage_topology_drift_fallback: auto-recomputed from full observation batch".to_owned(),
                    });
                }
            }
            Err(err) => {
                self.flight_recorder
                    .record(crate::telemetry::FlightRecordEntry {
                        ts_ns: self.last_now_ns,
                        tick: self.tick_count,
                        region: "cognition",
                        event_kind: "fault",
                        obligations_open: self.leaked_obligations() as u64,
                        detail: format!(
                            "dbsp_coverage_topology_reconcile_failed: error_id={} state=stale",
                            err.error_id()
                        ),
                    });
            }
        }
    }

    pub(crate) fn has_requested_scrub(&self) -> bool {
        !self.pending_scrub_operations.is_empty() || !self.active_scrub_operations.is_empty()
    }

    pub(crate) fn publish_observer_status_view(&self) {
        if let Some(shared) = &self.control_shared {
            shared.set_observer_status(self.observer_manager.status_snapshot(0, true, None));
        }
    }

    /// Executes one deterministic supervision tick across control commands, all cameras,
    /// storage group-commit, perception cascade + live corroboration, retention compaction,
    /// incremental scrubbing, and telemetry publication.
    pub fn step_tick(&mut self, now_ns: i128) -> Result<TickReport, DaemonError> {
        if self.is_shutdown_requested() {
            return Err(DaemonError::ShutdownRequested);
        }
        let result = self.step_tick_inner(now_ns);
        if result.is_err() {
            // A probe may retain an event (or poison custody) before a later tick step
            // fails. Readers must see that state even when normal publication is skipped.
            self.publish_notification_outbox_view();
        }
        self.publish_observer_status_view();
        if result.is_err() && self.has_requested_scrub() {
            self.request_shutdown();
        }
        result
    }

    fn refresh_retention_blocks(&mut self, now_ns: i128) -> Result<(), DaemonError> {
        // Probes and live inference must both forget observations whose camera can
        // no longer take custody of new source frames.
        let deployment_blocked = self.storage.is_quota_pinned();
        for slot in self.sensors.values_mut() {
            let blocked =
                deployment_blocked || self.storage.is_camera_quota_pinned(&slot.entry.sensor_id);
            if blocked && !slot.retention_blocked {
                self.observer_manager
                    .on_coverage_gap_or_hold(slot.entry.sensor_id.as_str(), now_ns);
                self.perception.invalidate_sensor(&slot.entry)?;
            }
            slot.retention_blocked = blocked;
        }
        Ok(())
    }

    fn step_tick_inner(&mut self, now_ns: i128) -> Result<TickReport, DaemonError> {
        let tick_start = Instant::now();
        self.tick_count = self.tick_count.saturating_add(1);
        self.last_now_ns = now_ns;
        let now = TimestampNs(now_ns);
        let sensor_ids: Vec<SensorId> = self.sensors.keys().cloned().collect();

        self.refresh_retention_blocks(now_ns)?;
        let (force_scrub, cmd_gaps) = self.process_control_commands_step(now_ns, now)?;
        let poll = self.poll_all_cameras_step(&sensor_ids, now_ns, now)?;
        let (perception_batch, fanout_frames_committed) =
            self.fanout_rings_step(&sensor_ids, now_ns)?;
        let frames_committed = poll
            .frames_handed_off
            .saturating_add(fanout_frames_committed);
        let (tick_corroborated, tick_shared_held, decisions) =
            self.run_perception_step(&perception_batch)?;
        let _ = self.observer_manager.try_step_nonblocking(now_ns);
        self.process_observer_events_step(now_ns)?;
        self.refresh_live_coverage_topology();

        let coverage_gaps_emitted = cmd_gaps.saturating_add(poll.coverage_gaps_emitted);
        if poll.regime_shifts > 0 {
            self.regime_shifts_detected = self
                .regime_shifts_detected
                .saturating_add(poll.regime_shifts);
            let head_seq = self.storage.head_snapshot()?.commit_sequence;
            for (sid, kind, hyp) in &poll.regime_shift_notes {
                let detail = format!(
                    "bocpd_regime_shift sensor={} stream={} prob_bps={} run_len={} is_event_evidence={}",
                    sid.as_str(),
                    kind.as_str(),
                    hyp.change_point_prob_bps,
                    hyp.map_run_length,
                    hyp.is_event_evidence,
                );
                self.broadcast_delta(
                    head_seq,
                    hyp.hypothesis_digest,
                    MeaningfulDeltaClass::SensorHealth,
                    DeltaPriority::High,
                    detail.clone(),
                );
                self.flight_recorder.record(FlightRecordEntry {
                    ts_ns: now_ns,
                    tick: self.tick_count,
                    region: "sensor_bocpd",
                    event_kind: "regime_shift",
                    obligations_open: self.regions.affine_obligations_unsettled(),
                    detail,
                });
            }
        }
        self.corroborated_events = self.corroborated_events.saturating_add(tick_corroborated);
        self.shared_domain_held_events = self
            .shared_domain_held_events
            .saturating_add(tick_shared_held);
        self.coverage_gaps = self.coverage_gaps.saturating_add(coverage_gaps_emitted);

        // Complete at most one event-head recovery step per tick. This method retains any
        // refusal in telemetry without retracting events or changing delta-stream order.
        let _ = self.catch_up_notification_outbox();
        self.publish_notification_outbox_view();

        self.start_requested_sweep()?;
        let maint = self.storage.run_maintenance_tick(
            self.regions.storage_pack_cx(),
            self.regions.region_tree(),
            now,
            force_scrub,
        )?;
        self.observe_requested_sweep(maint.scrub_report.as_ref())?;
        if maint.quota_pinned {
            // A new deployment-wide pin also changes what readers may rely on
            // between this tick's publication and the next poll.
            if self.sensors.values().any(|slot| !slot.retention_blocked) {
                self.refresh_retention_blocks(now_ns)?;
                self.refresh_live_coverage_topology();
            }
            let head_seq = self.storage.head_snapshot()?.commit_sequence;
            self.broadcast_delta(
                head_seq,
                ContentDigest::sha256(ERR_STORAGE_QUOTA_PINNED_001.as_bytes()),
                MeaningfulDeltaClass::BudgetPressure,
                DeltaPriority::Critical,
                format!(
                    "{ERR_STORAGE_QUOTA_PINNED_001} pinned={}/{}",
                    maint.pinned_bytes, maint.cap_bytes
                ),
            );
        }

        let head = self.storage.head_snapshot()?;
        if let Some(shared) = &self.control_shared {
            let live = build_control_status(&head, &self.sensors, now_ns);
            if self.control.is_some() {
                shared.publish_camera_assessments(
                    live,
                    self.storage
                        .camera_retention_forecasts(self.sensors.keys(), now),
                    build_camera_health(tick_start, &head, &self.sensors, now_ns),
                );
            } else {
                shared.publish_status(live);
            }
        }
        let telemetry = self.build_telemetry_snapshot(&head);
        self.record_telemetry_lines(&telemetry);
        self.flight_recorder.record(FlightRecordEntry {
            ts_ns: now_ns,
            tick: self.tick_count,
            region: "supervisor",
            event_kind: if coverage_gaps_emitted > 0 {
                "coverage_gap"
            } else {
                "tick_ok"
            },
            obligations_open: self.regions.affine_obligations_unsettled(),
            detail: format!(
                "rx={} shed={} committed={} gaps={} shifts={}",
                poll.frames_received,
                poll.frames_shed,
                frames_committed,
                coverage_gaps_emitted,
                poll.regime_shifts
            ),
        });

        Ok(TickReport {
            notification_outbox: self.notification_outbox_status(),
            perception_privacy_refusal: self.perception_privacy_refusal.map(str::to_owned),
            perception_event_history_refusal: self
                .perception_event_history_refusal
                .map(str::to_owned),
            tick: self.tick_count,
            frames_received: poll.frames_received,
            frames_shed: poll.frames_shed,
            frames_committed,
            coverage_gaps_emitted,
            reconnects_completed: poll.reconnects_completed,
            corroborated_events: tick_corroborated,
            shared_domain_held_events: tick_shared_held,
            quota_pinned: maint.quota_pinned,
            pressure: maint.pressure,
            decisions,
            telemetry,
        })
    }

    /// Runs the supervision loop cooperatively inside an `asupersync 0.7.0` runtime context (`Cx`),
    /// driving virtual or monotonic time strictly from `CxTimerBoundary`, settling every tick's
    /// linear [`crate::regions::AffineObligationToken`] before advancing, flushing the hindsight
    /// flight recorder ONLY on fault, and completing `request -> drain -> finalize` quiescence.
    ///
    /// Executes identically under production `asupersync::runtime::Runtime` and deterministic
    /// virtual-clock Asupersync `LabRuntime` (`RC-07`).
    pub async fn run_until_stopped_async(
        mut self,
        cx: &asupersync::Cx,
        max_ticks: Option<u64>,
        tick_interval: Duration,
    ) -> Result<DaemonShutdownReport, DaemonError> {
        let cx_origin_ns = i128::from(fss_runtime::asupersync_ops::CxTimerBoundary::now_ns(cx));
        let anchor_origin_ns = self.last_now_ns;
        let step_slice = Duration::from_millis(10);

        let run_result = loop {
            if cx.is_cancel_requested()
                || cx.is_cancelled()
                || self.is_shutdown_requested()
                || max_ticks.is_some_and(|lim| self.tick_count >= lim)
            {
                break Ok(());
            }
            let elapsed_cx_ns =
                i128::from(fss_runtime::asupersync_ops::CxTimerBoundary::now_ns(cx))
                    .saturating_sub(cx_origin_ns);
            let now_ns = anchor_origin_ns
                .saturating_add(elapsed_cx_ns)
                .max(self.last_now_ns.saturating_add(1_000_000));

            let prepared_ob = self
                .regions
                .prepare_affine_obligation(format!("tick:{}", self.tick_count.saturating_add(1)));
            let revalidated_ob = match prepared_ob.revalidate(cx) {
                Ok(tok) => tok,
                Err((prep, _)) => {
                    let _ = prep.cancel();
                    break Ok(());
                }
            };

            match self.step_tick(now_ns) {
                Ok(_) => {
                    let head_root = self
                        .storage
                        .head_snapshot()
                        .map_or_else(|_| ContentDigest::sha256(b"tick"), |h| h.state_root);
                    let _ = revalidated_ob.commit(head_root);
                }
                Err(DaemonError::ShutdownRequested) => {
                    let _ = revalidated_ob.cancel();
                    break Ok(());
                }
                Err(error) => {
                    let _ = revalidated_ob.mark_indeterminate();
                    self.flight_recorder.record(FlightRecordEntry {
                        ts_ns: now_ns,
                        tick: self.tick_count,
                        region: "supervisor",
                        event_kind: "fault",
                        obligations_open: self.regions.affine_obligations_unsettled(),
                        detail: format!("tick_error={}", error.error_id()),
                    });
                    let _ = self.flush_flight_recorder("tick_fault");
                    break Err(error);
                }
            }

            if cx.is_cancel_requested()
                || cx.is_cancelled()
                || self.is_shutdown_requested()
                || max_ticks.is_some_and(|lim| self.tick_count >= lim)
            {
                break Ok(());
            }

            if !tick_interval.is_zero() {
                let mut remaining = tick_interval;
                while !remaining.is_zero() {
                    if cx.is_cancel_requested() || cx.is_cancelled() || self.is_shutdown_requested()
                    {
                        break;
                    }
                    let wait = remaining.min(step_slice);
                    if fss_runtime::asupersync_ops::CxTimerBoundary::sleep(cx, wait)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    remaining = remaining.saturating_sub(wait);
                }
            } else {
                let _ =
                    fss_runtime::asupersync_ops::CxTimerBoundary::sleep(cx, Duration::ZERO).await;
            }
        };

        let shutdown_result = self.shutdown_graceful();
        match (run_result, shutdown_result) {
            (Ok(()), result) => result,
            (Err(run), Ok(report)) => {
                if report
                    .control_disposition
                    .cancelled_before_execution
                    .is_empty()
                    && report.control_disposition.indeterminate.is_empty()
                {
                    Err(run)
                } else {
                    Err(DaemonError::RunWithControlDisposition {
                        run: Box::new(run),
                        shutdown: Box::new(report),
                    })
                }
            }
            (Err(run), Err(shutdown)) => Err(DaemonError::RunAndShutdown {
                run: Box::new(run),
                shutdown: Box::new(shutdown),
            }),
        }
    }

    /// Runs the supervision loop on an owned `asupersync 0.7.0` current-thread runtime until
    /// shutdown is requested (via IPC `Stop`, caller signal, or `max_ticks` completion), then
    /// executes strict `request -> drain -> finalize` shutdown with zero `std::thread::sleep`.
    pub fn run_until_stopped(
        self,
        max_ticks: Option<u64>,
        tick_interval: Duration,
    ) -> Result<DaemonShutdownReport, DaemonError> {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .map_err(|err| DaemonError::InvalidConfig {
                detail: format!("failed initializing asupersync daemon runtime: {err}"),
            })?;
        runtime.block_on(async move {
            let cx = asupersync::Cx::current().ok_or_else(|| DaemonError::InvalidConfig {
                detail: "asupersync runtime missing active Cx".to_owned(),
            })?;
            self.run_until_stopped_async(&cx, max_ticks, tick_interval)
                .await
        })
    }

    /// Executes strict `request -> drain -> finalize` quiescence across all regions and stores.
    pub fn shutdown_graceful(mut self) -> Result<DaemonShutdownReport, DaemonError> {
        // Close control admission before draining. Storage authority stays live until every
        // already admitted source frame has been handed off and its GOP flush attempted.
        self.request_shutdown();
        let drain_start = Instant::now();
        let now = TimestampNs(self.last_now_ns.saturating_add(1_000));

        // Transfer accepted work before the first blocking source drain. Deferred
        // scrub requests have not entered maintenance and are cancelled as unstarted.
        let (cancelled_commands, mut first_error) = self.control_shared.as_ref().map_or_else(
            || (Vec::new(), None),
            |shared| shared.cancel_unstarted_controls(),
        );
        let mut cancelled_before_execution = std::mem::take(&mut self.pending_scrub_operations);
        if let Some(shared) = &self.control_shared {
            for operation in &cancelled_before_execution {
                if let Err(cause) = shared
                    .record_control_progress(operation, ControlProgress::CancelledBeforeExecution)
                {
                    first_error.get_or_insert(cause);
                }
            }
        }
        cancelled_before_execution.extend(
            cancelled_commands
                .into_iter()
                .map(|command| command.operation_id),
        );
        let mut indeterminate = std::mem::take(&mut self.indeterminate_control_operations);
        indeterminate.append(&mut self.active_scrub_operations);
        let cameras: Vec<(SensorId, CameraAdapterKind, usize)> = self
            .sensors
            .iter()
            .map(|(id, slot)| (id.clone(), slot.entry.adapter, slot.entry.ring_max_frames))
            .collect();
        // Drain only already admitted frames, including a manually paused ingest cursor.
        // Storage authority must remain live until the bounded drain and GOP flush finish.
        for (sid, adapter, max_frames) in cameras {
            let (_, drain_error) = self.ingest_camera_ring_step(&sid, max_frames);
            if first_error.is_none() {
                first_error = drain_error;
            }
            if let Err(err) = self.storage.flush_camera_gop(
                &sid,
                adapter,
                self.regions.storage_ledger_cx(),
                self.regions.region_tree(),
            ) {
                first_error.get_or_insert(err);
            }
        }

        // Close the source after draining admitted bytes, then publish its offline
        // boundary while storage authority is still alive. Keep draining other cameras
        // if a publication fails.
        for (sid, slot) in &mut self.sensors {
            slot.driver.disconnect();
            slot.state = SensorState::Draining;
            if let Err(err) = self.storage.commit_recorder_boundary(
                sid,
                &slot.entry.primary_zone,
                SensorLivenessStatus::Offline,
                slot.active_gaps.max(1),
                CaptureInterval::point(now),
                slot.last_observation,
                slot.open_health_window(),
                self.regions.storage_ledger_cx(),
                self.regions.region_tree(),
            ) {
                first_error.get_or_insert(err);
            } else if slot.active_gaps == 0 {
                self.coverage_gaps = self.coverage_gaps.saturating_add(1);
            }
        }
        if let Err(err) = self.regions.request_shutdown(now) {
            first_error.get_or_insert(err);
        }
        self.perception.request_cancellation();
        let observer_root = self.observer_manager.deployment_root().to_path_buf();
        let previous_observer = std::mem::replace(
            &mut self.observer_manager,
            ObserverSessionManager::disabled(observer_root),
        );
        if let Some(shared) = &self.control_shared {
            shared.set_observer_reset_handle(None);
        }
        self.publish_observer_status_view();
        previous_observer.shutdown();

        if let Some(server) = self.control.take()
            && let Err(err) = server.shutdown()
        {
            first_error.get_or_insert(err);
        }
        if let Some(shared) = self.control_shared.take() {
            shared.request_shutdown();
            drop(shared);
        }

        // Attempt every cleanup phase before returning the earliest failure. Neither an
        // ingest error nor a storage shutdown error may bypass region finalization.
        let storage_result = self.storage.shutdown_and_flush();
        let region_result = self.regions.drain_and_finalize(now);
        let cleanup = (|| {
            if let Some(err) = first_error {
                return Err(err);
            }
            Ok((storage_result?, region_result?))
        })();
        let (storage_summary, region_proof) = match cleanup {
            Ok(summary) => summary,
            Err(cause) => {
                if cancelled_before_execution.is_empty() && indeterminate.is_empty() {
                    return Err(cause);
                }
                return Err(DaemonError::ShutdownWithControlDisposition {
                    cause: Box::new(cause),
                    cancelled_before_execution,
                    indeterminate,
                });
            }
        };
        let drain_duration_ms =
            u64::try_from(drain_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let receipt_digest = compute_shutdown_digest(
            &self.manifest.site_id,
            &self.daemon_instance_id,
            self.tick_count,
            &storage_summary,
            &region_proof,
        );
        let control_disposition = DaemonControlDisposition::new(
            receipt_digest,
            cancelled_before_execution,
            indeterminate,
        );

        Ok(DaemonShutdownReport {
            site_id: self.manifest.site_id,
            daemon_instance_id: self.daemon_instance_id,
            ticks_executed: self.tick_count,
            drain_duration_ms,
            active_tasks: region_proof.active_tasks,
            leaked_obligations: region_proof.leaked_obligations,
            closed_regions: region_proof.closed_regions,
            head_commit_sequence: storage_summary.head_commit_sequence,
            history_root: storage_summary.history_root,
            state_root: storage_summary.state_root,
            verified_epochs: storage_summary.verified_epochs,
            verified_batches: storage_summary.verified_batches,
            corroborated_events: self.corroborated_events,
            shared_domain_held_events: self.shared_domain_held_events,
            coverage_gaps: self.coverage_gaps,
            first_model_witness: self.first_model_witness,
            region_proof,
            storage_summary,
            control_disposition,
            receipt_digest,
        })
    }

    /// Requests graceful shutdown programmatically (equivalent to `SIGINT`/`SIGTERM` or IPC stop).
    pub fn request_shutdown(&self) {
        if let Some(shared) = &self.control_shared {
            shared.request_shutdown();
        }
    }

    /// Returns `true` if graceful shutdown has been requested.
    #[must_use]
    pub fn is_shutdown_requested(&self) -> bool {
        self.control_shared
            .as_ref()
            .is_some_and(|s| s.is_shutdown_requested())
    }

    /// Returns the bound UDS socket path if IPC is enabled.
    #[must_use]
    pub fn ipc_socket_path(&self) -> Option<&Path> {
        self.control.as_ref().map(ControlPlaneServer::socket_path)
    }

    /// Inspects bounded live/recovered control history without transferring command ownership.
    pub fn control_history(
        &self,
        maximum: usize,
    ) -> Result<Option<ControlHistoryReport>, DaemonError> {
        self.control_shared
            .as_ref()
            .map_or(Ok(None), |shared| shared.control_history(maximum))
    }

    /// Returns the active region-owned task count across `ProcessRegion`.
    #[must_use]
    pub fn active_tasks(&self) -> usize {
        self.regions.active_tasks()
    }

    /// Returns the non-terminal leaked obligation count across `ProcessRegion`.
    #[must_use]
    pub fn leaked_obligations(&self) -> usize {
        self.regions.leaked_obligations()
    }

    /// Pauses or resumes the storage ingest consumer cursor for `sensor_id`.
    pub fn set_ingest_consumer_paused(&mut self, sensor_id: &SensorId, paused: bool) -> bool {
        if let Some(slot) = self.sensors.get_mut(sensor_id) {
            slot.ingest_paused = paused;
            true
        } else {
            false
        }
    }

    /// Returns a read-only view of every supervised camera's session, generation, and ring metrics.
    #[must_use]
    pub fn camera_views(&self) -> BTreeMap<SensorId, CameraRuntimeView> {
        self.sensors
            .iter()
            .map(|(id, slot)| {
                (
                    id.clone(),
                    CameraRuntimeView {
                        sensor_id: id.clone(),
                        state: slot.state,
                        stream_generation: slot.stream_generation,
                        active_sessions: slot.driver.active_session_count(),
                        peak_concurrent_sessions: slot.peak_concurrent_sessions,
                        total_connections: slot.driver.total_connections(),
                        reconnects: slot.reconnects,
                        frames_ingested: slot.frames_ingested,
                        frames_decoded: slot.frames_decoded,
                        ring: slot.ring.stats(),
                        sensor_health: slot
                            .health
                            .as_ref()
                            .map(crate::health::CameraHealth::status),
                    },
                )
            })
            .collect()
    }

    /// Borrows the storage engine for hold pinning and projection verification.
    #[must_use]
    pub fn storage_mut(&mut self) -> &mut StorageEngine {
        &mut self.storage
    }

    /// Borrows the storage engine read-only.
    #[must_use]
    pub const fn storage(&self) -> &StorageEngine {
        &self.storage
    }

    /// Borrows the perception engine read-only.
    #[must_use]
    pub const fn perception(&self) -> &PerceptionEngine {
        &self.perception
    }

    /// Returns the latest secret-free semantic observer status and optional bounded egress audit
    /// snapshot.
    #[must_use]
    pub fn observer_status_snapshot(
        &self,
        request_id: u64,
        include_audit: bool,
        since_unix_ns: Option<i128>,
    ) -> fss_ipc::ObserverStatusSnapshot {
        self.observer_manager
            .status_snapshot(request_id, include_audit, since_unix_ns)
    }

    /// Synchronously advances the mask-epoch abort barrier and queues a non-droppable reset for
    /// one tracked sensor, returning `Some((new_memory_epoch, new_mask_epoch))` when tracked.
    pub fn trigger_observer_reset(
        &mut self,
        sensor_id: &str,
        reason: fss_core::semantic_observer::ObserverResetReason,
        now_ns: i128,
    ) -> Option<(u64, u64)> {
        let epochs = self
            .observer_manager
            .trigger_camera_reset(sensor_id, reason, now_ns);
        self.publish_observer_status_view();
        epochs
    }

    /// Returns recent structured JSONL telemetry lines (strictly non-secret).
    #[must_use]
    pub fn telemetry_jsonl(&self) -> &VecDeque<String> {
        &self.telemetry_jsonl
    }

    pub(crate) fn broadcast_delta(
        &self,
        commit_sequence: u64,
        delta_digest: ContentDigest,
        delta_class: MeaningfulDeltaClass,
        priority: DeltaPriority,
        summary: String,
    ) {
        if let Some(shared) = &self.control_shared {
            shared.publish_delta_summary(
                commit_sequence,
                delta_digest,
                delta_class,
                priority,
                summary,
            );
        }
    }

    fn build_telemetry_snapshot(&self, head: &StorageHeadSnapshot) -> DaemonTelemetrySnapshot {
        let elapsed_secs = self.started_instant.elapsed().as_secs_f64().max(0.001);
        let uptime_ms =
            u64::try_from(self.started_instant.elapsed().as_millis()).unwrap_or(u64::MAX);
        let pack_mb = (head.on_disk_pack_bytes as f64) / (1024.0 * 1024.0);
        let active_tasks = self.regions.active_tasks();
        let leaked_obligations = self.regions.leaked_obligations();

        let sensors = self
            .sensors
            .values()
            .map(|slot| {
                let stats = slot.ring.stats();
                let (retention_pinned_bytes, retention_cap_bytes) =
                    self.storage.camera_retention_quota(&slot.entry.sensor_id);
                SensorTelemetryRecord {
                    sensor_id: slot.entry.sensor_id.as_str().to_owned(),
                    state: slot.state.as_str().to_owned(),
                    stream_generation: slot.stream_generation,
                    fps_in: f64::from(slot.input_fps_milli(self.last_now_ns)) / 1_000.0,
                    fps_decode: (slot.frames_decoded as f64) / elapsed_secs,
                    ingest_lag_ms: slot.last_ingest_lag_ms,
                    queue_depth: stats.current_frames,
                    dropped_frames: stats.dropped_frames,
                    retention_pinned_bytes,
                    retention_cap_bytes,
                    reconnects: slot.reconnects,
                    pack_mb,
                    pressure: combined_pressure_label(head.pressure, stats.pressure).to_owned(),
                    corroborated_events: self.corroborated_events,
                    active_tasks,
                }
            })
            .collect();

        DaemonTelemetrySnapshot {
            notification_outbox: self.notification_outbox_status(),
            site_id: self.manifest.site_id.clone(),
            daemon_instance_id: self.daemon_instance_id.clone(),
            tick: self.tick_count,
            uptime_ms,
            head_commit_sequence: head.commit_sequence,
            pack_mb,
            ring_used_bytes: head.ring_used_bytes,
            ring_cap_bytes: head.ring_cap_bytes,
            pressure: head.pressure.as_str().to_owned(),
            quota_pinned: head.quota_pinned,
            corroborated_events: self.corroborated_events,
            shared_domain_held_events: self.shared_domain_held_events,
            coverage_gaps: self.coverage_gaps,
            active_tasks,
            leaked_obligations,
            sensors,
        }
    }

    fn record_telemetry_lines(&mut self, snapshot: &DaemonTelemetrySnapshot) {
        self.push_jsonl(snapshot.to_jsonl());
        for sensor in &snapshot.sensors {
            self.push_jsonl(sensor.to_jsonl());
        }
    }

    fn push_jsonl(&mut self, line: String) {
        if self.telemetry_jsonl.len() >= MAX_TELEMETRY_LINES {
            self.telemetry_jsonl.pop_front();
        }
        self.telemetry_jsonl.push_back(line);
    }
}

fn resolve_camera_credentials_from_vault(
    manifest: &SiteManifest,
    custom_drivers: &BTreeMap<SensorId, Box<dyn SensorDriver>>,
    principal: &str,
    vault_dir: Option<&Path>,
    passphrase_file: Option<&Path>,
    now: TimestampNs,
) -> Result<BTreeMap<SensorId, (String, SecretBytes)>, DaemonError> {
    let (vault_dir, passphrase_file) = match (vault_dir, passphrase_file) {
        (None, None) => return Ok(BTreeMap::new()),
        (Some(_), None) => {
            return Err(DaemonError::InvalidConfig {
                detail: "`--vault-dir` requires `--passphrase-file <0600-file>`".to_owned(),
            });
        }
        (None, Some(_)) => {
            return Err(DaemonError::InvalidConfig {
                detail: "`--passphrase-file` requires `--vault-dir <dir>`".to_owned(),
            });
        }
        (Some(v), Some(p)) => (v, p),
    };

    let passphrase = read_vault_passphrase_file_0600(passphrase_file)?;
    let custodian = HostOsKekCustodian::new("com.fss.vault")?;
    let mut vault = VaultManager::open_with_policy(
        vault_dir,
        "daemon-vault",
        VaultBackendPolicy::LocalEncrypted,
        &custodian,
        Some(&passphrase),
        false,
        KdfParams::default(),
        OsEntropy::new(),
    )?;

    let mut resolved = BTreeMap::new();
    for entry in &manifest.cameras {
        if custom_drivers.contains_key(&entry.sensor_id)
            || entry.adapter == CameraAdapterKind::Synthetic
        {
            continue;
        }
        let Some(secret_id) = &entry.secret_id else {
            continue;
        };
        let creds = resolve_one_camera_secret(&vault, entry, secret_id, principal, now);
        match creds {
            Ok(pair) => {
                resolved.insert(entry.sensor_id.clone(), pair);
            }
            Err(err) => {
                vault.lock();
                return Err(err);
            }
        }
    }
    vault.lock();
    Ok(resolved)
}

fn resolve_one_camera_secret(
    vault: &dyn SecretStore,
    entry: &CameraManifestEntry,
    secret_id: &fss_vault::SecretId,
    principal: &str,
    now: TimestampNs,
) -> Result<(String, SecretBytes), DaemonError> {
    let scope = SecretScope::new(
        entry.adapter.vault_adapter_family(),
        entry.sensor_id.as_str(),
        &entry.endpoint,
    )?;
    let op_id = OperationId::parse(format!(
        "op:daemon:vault:{}",
        entry.sensor_id.as_str().replace(':', "-")
    ))
    .or_else(|_| OperationId::parse("op:daemon:vault:read"))?;
    let budgets = BudgetVector::builder()
        .bytes(65_536)
        .build()
        .map_err(|err| DaemonError::InvalidConfig {
            detail: format!("failed constructing vault read budget: {err}"),
        })?;
    let auth = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: format!("trace:daemon:vault:{}", entry.sensor_id.as_str()),
        operation_id: op_id,
        principal: principal.to_owned(),
        capabilities: vec![CAP_SECRET_READ_001.to_owned()],
        deadline: None,
        priority: 1,
        budgets,
        privacy_scope: "privacy:daemon-camera-credentials".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: scope.scope_digest(),
        generation: 1,
    })?;
    let cx = SecretAccessCx::new(auth, scope, now)?;
    let (_, secret) = vault.fetch(&cx, secret_id)?.into_parts();
    split_vault_camera_secret(secret)
}

fn split_vault_camera_secret(secret: SecretBytes) -> Result<(String, SecretBytes), DaemonError> {
    if let Some(colon) = secret.as_slice().iter().position(|&b| b == b':')
        && colon > 0
        && colon + 1 < secret.as_slice().len()
        && let Ok(user) = std::str::from_utf8(&secret.as_slice()[..colon])
    {
        let username = user.to_owned();
        let password = SecretBytes::new(secret.as_slice()[colon + 1..].to_vec())?;
        return Ok((username, password));
    }
    Ok(("admin".to_owned(), secret))
}

fn read_vault_passphrase_file_0600(path: &Path) -> Result<SecretBytes, DaemonError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| DaemonError::io("stat_vault_passphrase_file", err))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DaemonError::Vault(SecretError::InsecurePermissions {
            detail: "vault passphrase file must be a regular non-symlink file".to_owned(),
        }));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(DaemonError::Vault(SecretError::InsecurePermissions {
                detail: "vault passphrase file must have owner-only 0600 permissions".to_owned(),
            }));
        }
    }
    if meta.len() > MAX_SECRET_BYTES as u64 {
        return Err(DaemonError::Vault(SecretError::InvalidInput {
            detail: "vault passphrase file exceeds maximum allowed secret size".to_owned(),
        }));
    }
    let file =
        File::open(path).map_err(|err| DaemonError::io("open_vault_passphrase_file", err))?;
    let mut buf = Vec::new();
    file.take((MAX_SECRET_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| DaemonError::io("read_vault_passphrase_file", err))?;
    if buf.ends_with(b"\r\n") {
        buf.truncate(buf.len().saturating_sub(2));
    } else if buf.ends_with(b"\n") {
        buf.truncate(buf.len().saturating_sub(1));
    }
    if buf.is_empty() || buf.len() > MAX_SECRET_BYTES {
        buf.fill(0);
    }
    Ok(SecretBytes::new(buf)?)
}

fn stage_observer_provider_leases_from_vault(
    observer_manager: &mut ObserverSessionManager,
    observer_cfg: Option<&crate::observer_manifest::ObserverSiteConfig>,
    principal: &str,
    vault_dir: Option<&Path>,
    vault_passphrase_file: Option<&Path>,
    now: TimestampNs,
) -> Result<(), DaemonError> {
    let Some(cfg) = observer_cfg else {
        return Ok(());
    };
    let providers_needing_secrets: Vec<_> = cfg
        .providers
        .iter()
        .filter(|p| !p.revoked && p.secret_ref.is_some())
        .collect();
    if providers_needing_secrets.is_empty() {
        return Ok(());
    }
    let (Some(vdir), Some(pass_file)) = (vault_dir, vault_passphrase_file) else {
        return Ok(());
    };
    let passphrase = read_vault_passphrase_file_0600(pass_file)?;
    let custodian = HostOsKekCustodian::new("com.fss.vault")?;
    let mut vault = VaultManager::open_with_policy(
        vdir,
        "daemon-vault",
        VaultBackendPolicy::LocalEncrypted,
        &custodian,
        Some(&passphrase),
        false,
        KdfParams::default(),
        OsEntropy::new(),
    )?;
    for provider in providers_needing_secrets {
        let Some(raw_ref) = provider.secret_ref.as_deref() else {
            continue;
        };
        let Ok(secret_id) = SecretId::parse(raw_ref.to_owned()) else {
            continue;
        };
        let Ok(canonical_scope) = canonicalize_observer_endpoint_scope(&provider.endpoint) else {
            continue;
        };
        let Ok(scope) = SecretScope::new(
            AdapterFamily::SemanticObserver,
            format!("observer:{}", provider.provider_id),
            canonical_scope,
        ) else {
            continue;
        };
        let op_id = OperationId::parse(format!(
            "op:daemon:observer-vault:{}",
            provider.provider_id.replace(':', "-")
        ))
        .or_else(|_| OperationId::parse("op:daemon:observer-vault:read"))?;
        let budgets = BudgetVector::builder()
            .bytes(65_536)
            .build()
            .map_err(|err| DaemonError::InvalidConfig {
                detail: format!("failed constructing observer vault read budget: {err}"),
            })?;
        let auth = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: format!("trace:daemon:observer-vault:{}", provider.provider_id),
            operation_id: op_id,
            principal: principal.to_owned(),
            capabilities: vec![CAP_SECRET_READ_001.to_owned()],
            deadline: None,
            priority: 1,
            budgets,
            privacy_scope: "privacy:daemon-observer-credentials".to_owned(),
            retention_scope: "retention:ephemeral".to_owned(),
            anchor_universe: scope.scope_digest(),
            generation: 1,
        })?;
        let cx = SecretAccessCx::new(auth, scope, now)?;
        if let Ok(leased) = vault.fetch(&cx, &secret_id) {
            let (handle, secret_bytes) = leased.into_parts();
            let raw = Zeroizing::new(secret_bytes.as_slice().to_vec());
            let _ = observer_manager.install_vault_lease(
                &provider.provider_id,
                raw,
                handle.generation.max(1),
                now.0,
                MAX_OBSERVER_LEASE_TTL_NS,
            );
        }
    }
    vault.lock();
    Ok(())
}

impl DaemonSupervisor {
    fn observer_state_dir(&self) -> PathBuf {
        self.root_dir.join("state")
    }

    fn observer_sensor_zones(&self, sensor_id: &SensorId) -> Vec<String> {
        self.sensors
            .get(sensor_id)
            .map(|slot| vec![slot.entry.primary_zone.clone()])
            .unwrap_or_else(|| vec!["zone:unassigned".to_owned()])
    }

    fn observer_stream_generation(&self, sensor_id: &SensorId) -> Option<u64> {
        self.sensors
            .get(sensor_id)
            .map(|slot| slot.stream_generation)
    }

    fn reconcile_observer_outcome_stage_on_startup(
        &mut self,
        now_ns: i128,
    ) -> Result<(), DaemonError> {
        let state_dir = self.observer_state_dir();
        let Some(stage) = load_observer_outcome_stage(&state_dir)? else {
            return Ok(());
        };
        if self
            .observer_outcomes
            .contains_idempotency_key(&stage.idempotency_key)
        {
            clear_observer_outcome_stage(&state_dir)?;
            return Ok(());
        }
        let gap_key = format!("crash-gap:{}", stage.idempotency_key);
        let mask_binding_digest = self
            .observer_manager
            .current_mask_binding_digest(stage.sensor_id.as_str())
            .unwrap_or_else(zero_digest);
        let world_id = format!("world:observer:{}", stage.sensor_id.as_str());
        let shared_domain = format!("observer:crash-recovery:{}", stage.sensor_id.as_str());
        let mut record = ObserverOutcomeRecord {
            record_seq: self.observer_outcomes.next_seq.max(1),
            recorded_at_ns: now_ns,
            kind: ObserverOutcomeKind::CrashRecoveryGap,
            idempotency_key: gap_key,
            sensor_id: stage.sensor_id.clone(),
            source_frame_digest: stage.source_frame_digest,
            stream_generation: self.observer_stream_generation(&stage.sensor_id),
            world_id,
            case_id: None,
            case_witness_digest: None,
            provider_id: self
                .observer_manager
                .active_provider_id(stage.sensor_id.as_str()),
            session_id: stage.session_id.clone(),
            memory_epoch: stage.memory_epoch,
            mask_epoch: stage.mask_epoch,
            question_epoch: 0,
            beat_seq: stage.beat_seq,
            mask_binding_digest,
            provenance: ProvenanceClass::Derived,
            knowledge_state: KnowledgeState::Unknown,
            budget_rung: self.observer_manager.current_budget_rung(),
            cost_micro_usd: 0,
            input_tokens: 0,
            output_tokens: 0,
            reasoning_tokens_unbilled: 0,
            receipt_digest: stage.receipt_digest,
            transcript_disposition: ObserverTranscriptDisposition::ExplicitOmission(
                "crash_between_receipt_and_publication_transcript_uncommitted".to_owned(),
            ),
            shared_provenance_domain: shared_domain,
            anchor_commit_sequence: self.storage.head_snapshot()?.commit_sequence,
            anchor_state_root: self.storage.head_snapshot()?.state_root,
            linked_event_id: None,
            summary_tag: format!(
                "crash_recovery_gap:staged_kind={}:pre_commit={}",
                stage.kind.as_str(),
                stage.pre_commit_sequence
            ),
            observer_recommended_action: None,
            terminal_disposition: true,
            invalidator: Some(ObserverOutcomeInvalidator::CrashBetweenReceiptAndPublication),
            plane_locks: ObserverPlaneLocks::all_locked(),
        };
        let (receipt, event_id) =
            self.commit_observer_derived_event(&record, EventState::Indeterminate, now_ns)?;
        record.anchor_commit_sequence = receipt.commit_sequence;
        record.anchor_state_root = receipt.authority_root;
        record.linked_event_id = Some(event_id);
        self.observer_outcomes
            .append_record(record)
            .map_err(|err| DaemonError::InvalidConfig {
                detail: err.to_string(),
            })?;
        save_observer_outcome_ledger_atomic(&state_dir, &self.observer_outcomes)?;
        clear_observer_outcome_stage(&state_dir)?;
        self.flight_recorder.record(FlightRecordEntry {
            ts_ns: now_ns,
            tick: self.tick_count,
            region: "observer",
            event_kind: "crash_recovery_gap",
            obligations_open: self.regions.affine_obligations_unsettled(),
            detail: format!(
                "observer crash recovery gap committed for sensor={} pre_commit={}",
                stage.sensor_id.as_str(),
                stage.pre_commit_sequence
            ),
        });
        Ok(())
    }

    pub(crate) fn process_observer_events_step(&mut self, now_ns: i128) -> Result<(), DaemonError> {
        let dropped_total = self.observer_manager.dropped_event_count();
        if dropped_total > self.last_observer_dropped_events {
            let (dropped_pri, dropped_beat) = self.observer_manager.dropped_event_breakdown();
            let delta_pri = dropped_pri.saturating_sub(self.last_observer_dropped_priority);
            let delta_beat = dropped_beat.saturating_sub(self.last_observer_dropped_beats);
            self.last_observer_dropped_events = dropped_total;
            self.last_observer_dropped_priority = dropped_pri;
            self.last_observer_dropped_beats = dropped_beat;
            let sensor_id = match self.sensors.keys().next().cloned() {
                Some(sid) => sid,
                None => SensorId::parse("sensor:site-observer").map_err(|_| {
                    DaemonError::InvalidConfig {
                        detail: "invalid fallback observer sensor id".to_owned(),
                    }
                })?,
            };
            self.record_observer_priority_saturation_gap(
                &sensor_id,
                delta_pri,
                delta_beat,
                dropped_total,
                now_ns,
            )?;
        }
        let drained = self.observer_manager.drain_events_nonblocking();
        if !drained.is_empty() {
            let _ = self.consume_observer_events_inner(drained, now_ns)?;
        }
        if self
            .next_observer_expiry_ns
            .is_some_and(|deadline| self.observer_manager.observe_time(now_ns) >= deadline)
        {
            self.reconcile_observer_rights(now_ns)?;
        }
        Ok(())
    }

    /// A watch can disappear or expire while disconnected, with no session, queued
    /// frame or incoming beat. Persist the boundary for cold and historical readers.
    /// Scan retained detail only on startup, manifest change or a due deadline.
    pub(crate) fn reconcile_observer_rights(&mut self, now_ns: i128) -> Result<(), DaemonError> {
        let now_ns = self.observer_manager.observe_time(now_ns);
        let next_expiry = self.observer_manager.reconcile_lease_deadlines(now_ns);
        let withdrawn =
            fss_reference::agent_orient::RetainedObserverOutcomes::privacy_withheld_sequences(
                &self.observer_outcomes,
            );
        // The policy commit can survive a crash that lost the companion
        // observer marker. Reconcile against current authority before returning
        // retained detail. NoPolicy has a real digest. None means unresolved.
        let mut invalidations = BTreeMap::new();
        for record in &self.observer_outcomes.records {
            if !record.kind.carries_redactable_detail() || withdrawn.contains(&record.record_seq) {
                continue;
            }
            let sid = record.sensor_id.as_str();
            let reason = self
                .observer_manager
                .watch_contract_invalidator(sid, now_ns)
                .or_else(
                    || match self.observer_manager.current_mask_binding_digest(sid) {
                        None => Some(ObserverOutcomeInvalidator::PrivacyRevoked),
                        Some(digest) if digest != record.mask_binding_digest => {
                            Some(ObserverOutcomeInvalidator::PrivacyMaskRotated)
                        }
                        Some(_) => None,
                    },
                );
            if let Some(reason) = reason {
                invalidations.insert(record.sensor_id.clone(), reason);
            }
        }
        for (sensor, reason) in invalidations {
            self.record_observer_invalidation_marker(
                &sensor,
                None,
                reason,
                format!("watch_inactive:{}", reason.as_str()),
                now_ns,
            )?;
        }
        self.next_observer_expiry_ns = next_expiry;
        Ok(())
    }

    fn record_observer_priority_saturation_gap(
        &mut self,
        sensor_id: &SensorId,
        delta_pri: u64,
        delta_beat: u64,
        total_dropped: u64,
        now_ns: i128,
    ) -> Result<(), DaemonError> {
        let head = self.storage.head_snapshot()?;
        let mask_binding_digest = self
            .observer_manager
            .current_mask_binding_digest(sensor_id.as_str())
            .unwrap_or_else(zero_digest);
        let mut record = ObserverOutcomeRecord {
            record_seq: self.observer_outcomes.next_seq.max(1),
            recorded_at_ns: now_ns,
            kind: ObserverOutcomeKind::PrioritySaturationGap,
            idempotency_key: format!("sat-gap:{}:{total_dropped}", sensor_id.as_str()),
            sensor_id: sensor_id.clone(),
            source_frame_digest: None,
            stream_generation: self.observer_stream_generation(sensor_id),
            world_id: format!("world:observer:{}", sensor_id.as_str()),
            case_id: None,
            case_witness_digest: None,
            provider_id: self.observer_manager.active_provider_id(sensor_id.as_str()),
            session_id: String::new(),
            memory_epoch: self
                .observer_manager
                .current_memory_epoch(sensor_id.as_str())
                .unwrap_or(0),
            mask_epoch: self
                .observer_manager
                .current_mask_epoch(sensor_id.as_str())
                .unwrap_or(0),
            question_epoch: 0,
            beat_seq: 0,
            mask_binding_digest,
            provenance: ProvenanceClass::Derived,
            knowledge_state: KnowledgeState::Unknown,
            budget_rung: self.observer_manager.current_budget_rung(),
            cost_micro_usd: 0,
            input_tokens: 0,
            output_tokens: 0,
            reasoning_tokens_unbilled: 0,
            receipt_digest: None,
            transcript_disposition: ObserverTranscriptDisposition::ExplicitOmission(
                "priority_queue_saturated_events_dropped".to_owned(),
            ),
            shared_provenance_domain: format!("observer:queue:{}", sensor_id.as_str()),
            anchor_commit_sequence: head.commit_sequence,
            anchor_state_root: head.state_root,
            linked_event_id: None,
            summary_tag: format!(
                "priority_saturation_gap:pri_dropped={delta_pri}:beat_dropped={delta_beat}:total={total_dropped}"
            ),
            observer_recommended_action: None,
            terminal_disposition: false,
            invalidator: Some(ObserverOutcomeInvalidator::PriorityQueueSaturated),
            plane_locks: ObserverPlaneLocks::all_locked(),
        };
        let (receipt, event_id) =
            self.commit_observer_derived_event(&record, EventState::Indeterminate, now_ns)?;
        record.anchor_commit_sequence = receipt.commit_sequence;
        record.anchor_state_root = receipt.authority_root;
        record.linked_event_id = Some(event_id);
        let rec_digest = record.record_digest();
        self.observer_outcomes
            .append_record(record)
            .map_err(|err| DaemonError::InvalidConfig {
                detail: err.to_string(),
            })?;
        save_observer_outcome_ledger_atomic(&self.observer_state_dir(), &self.observer_outcomes)?;
        self.broadcast_delta(
            receipt.commit_sequence,
            rec_digest,
            MeaningfulDeltaClass::CoverageLoss,
            DeltaPriority::High,
            format!("observer_priority_saturation_gap total_dropped={total_dropped}"),
        );
        Ok(())
    }

    fn record_observer_invalidation_marker(
        &mut self,
        sensor_id: &SensorId,
        deleted_source_digest: Option<ContentDigest>,
        invalidator: ObserverOutcomeInvalidator,
        summary_tag: String,
        now_ns: i128,
    ) -> Result<crate::storage::StorageCommitReceipt, DaemonError> {
        let head = self.storage.head_snapshot()?;
        let mem_epoch = self
            .observer_manager
            .current_memory_epoch(sensor_id.as_str())
            .unwrap_or(0);
        let mask_epoch = self
            .observer_manager
            .current_mask_epoch(sensor_id.as_str())
            .unwrap_or(0);
        let mask_binding_digest = self
            .observer_manager
            .current_mask_binding_digest(sensor_id.as_str())
            .unwrap_or_else(zero_digest);
        let seq = self.observer_outcomes.next_seq.max(1);
        let marker_key = |n| format!("inv:{}:{}:s{n}", sensor_id.as_str(), invalidator.as_str());
        let mut record = ObserverOutcomeRecord {
            record_seq: seq,
            recorded_at_ns: now_ns,
            kind: ObserverOutcomeKind::InvalidationMarker,
            idempotency_key: marker_key(seq),
            sensor_id: sensor_id.clone(),
            source_frame_digest: deleted_source_digest,
            stream_generation: self.observer_stream_generation(sensor_id),
            world_id: format!("world:observer:{}", sensor_id.as_str()),
            case_id: None,
            case_witness_digest: None,
            provider_id: self.observer_manager.active_provider_id(sensor_id.as_str()),
            session_id: String::new(),
            memory_epoch: mem_epoch,
            mask_epoch,
            question_epoch: 0,
            beat_seq: 0,
            mask_binding_digest,
            provenance: ProvenanceClass::Derived,
            knowledge_state: KnowledgeState::NotObservable,
            budget_rung: self.observer_manager.current_budget_rung(),
            cost_micro_usd: 0,
            input_tokens: 0,
            output_tokens: 0,
            reasoning_tokens_unbilled: 0,
            receipt_digest: None,
            transcript_disposition: ObserverTranscriptDisposition::ExplicitOmission(format!(
                "invalidated_{}",
                invalidator.as_str()
            )),
            shared_provenance_domain: format!("observer:authority:{}", sensor_id.as_str()),
            anchor_commit_sequence: head.commit_sequence,
            anchor_state_root: head.state_root,
            linked_event_id: None,
            summary_tag: sanitize_observer_tag(&summary_tag, 256),
            observer_recommended_action: None,
            terminal_disposition: true,
            invalidator: Some(invalidator),
            plane_locks: ObserverPlaneLocks::all_locked(),
        };
        // A crash after canonical publication but before the sidecar rename
        // can leave this sequence occupied. Never overwrite that event or
        // infer its missing detail. Reserve a fresh marker for current authority.
        let snapshot = self.storage.projection().try_snapshot_latest()?;
        let mut remaining = fss_core::semantic_observer::MAX_OBSERVER_OUTCOME_RECORDS;
        let event = loop {
            if remaining == 0 || record.record_seq == u64::MAX {
                return Err(DaemonError::InvalidConfig {
                    detail: "observer invalidation sequence recovery exhausted".to_owned(),
                });
            }
            let candidate = fss_core::EventHypothesis::from_observer_outcome(
                &record,
                EventState::Indeterminate,
                self.observer_sensor_zones(sensor_id),
                now_ns,
            )?;
            if snapshot.get_event(&candidate.event_id).is_none() {
                break candidate;
            }
            remaining -= 1;
            record.record_seq += 1;
            record.idempotency_key = marker_key(record.record_seq);
            record.summary_tag = sanitize_observer_tag(
                &format!("recovered_after_occupied_sequence={seq}:{summary_tag}"),
                256,
            );
        };
        drop(snapshot);
        let receipt = self.storage.commit_event_hypothesis(
            &event,
            vec![sensor_id.clone()],
            self.regions.storage_ledger_cx(),
            self.regions.region_tree(),
        )?;
        record.anchor_commit_sequence = receipt.commit_sequence;
        record.anchor_state_root = receipt.authority_root;
        record.linked_event_id = Some(event.event_id);
        let rec_digest = record.record_digest();
        self.observer_outcomes.next_seq = record.record_seq;
        self.observer_outcomes
            .append_record(record)
            .map_err(|err| DaemonError::InvalidConfig {
                detail: err.to_string(),
            })?;
        save_observer_outcome_ledger_atomic(&self.observer_state_dir(), &self.observer_outcomes)?;
        self.broadcast_delta(
            receipt.commit_sequence,
            rec_digest,
            MeaningfulDeltaClass::PlanInvalidation,
            DeltaPriority::High,
            format!(
                "observer_invalidated sensor={} reason={}",
                sensor_id.as_str(),
                invalidator.as_str()
            ),
        );
        Ok(receipt)
    }

    fn consume_observer_events_inner(
        &mut self,
        events: Vec<ObserverSupervisorEvent>,
        now_ns: i128,
    ) -> Result<usize, DaemonError> {
        let now_ns = self.observer_manager.observe_time(now_ns);
        let mut persisted = 0_usize;
        for event in events {
            if self.consume_single_observer_event(event, now_ns)? {
                persisted = persisted.saturating_add(1);
            }
        }
        Ok(persisted)
    }

    fn consume_single_observer_event(
        &mut self,
        event: ObserverSupervisorEvent,
        now_ns: i128,
    ) -> Result<bool, DaemonError> {
        let state_dir = self.observer_state_dir();
        let budget_rung = self.observer_manager.current_budget_rung();
        match event {
            ObserverSupervisorEvent::BeatAccepted { sensor_id, beat } => {
                let sid = SensorId::parse(sensor_id).map_err(|_| DaemonError::InvalidConfig {
                    detail: "observer beat carried invalid sensor_id".to_owned(),
                })?;
                if let Some(ref receipt) = beat.receipt
                    && (receipt.validate().is_err()
                        || receipt.sensor_id != sid
                        || receipt.session_id != beat.session_id
                        || receipt.memory_epoch != beat.memory_epoch
                        || receipt.mask_binding_digest != beat.mask_binding_digest
                        || receipt.egress_extra_mask_digest != beat.egress_extra_mask_digest
                        || receipt.osd_ignore_digest != beat.osd_ignore_digest
                        || receipt.provenance == ProvenanceClass::Observed
                        || !receipt.plane_locks.is_all_locked())
                {
                    return self.record_rejected_observer_output(
                        &sid,
                        &beat.session_id,
                        beat.memory_epoch,
                        beat.mask_binding_digest,
                        ObserverOutcomeInvalidator::SessionReset,
                        "rejected_invalid_beat_receipt".to_owned(),
                        now_ns,
                    );
                }
                let beat_seq = beat.receipt.as_ref().map_or(0, |r| r.beat_seq);
                let question_epoch = beat.receipt.as_ref().map_or(1, |r| r.question_epoch);
                let source_frame_digest = beat.receipt.as_ref().map(|r| r.source_frame_digest);
                let receipt_digest = beat
                    .receipt
                    .as_ref()
                    .map(ObserverBeatReceipt::receipt_digest);
                let provenance = beat
                    .receipt
                    .as_ref()
                    .map_or(ProvenanceClass::Derived, |r| r.provenance);
                if provenance == ProvenanceClass::Observed {
                    return self.record_rejected_observer_output(
                        &sid,
                        &beat.session_id,
                        beat.memory_epoch,
                        beat.mask_binding_digest,
                        ObserverOutcomeInvalidator::SessionReset,
                        "rejected_observed_provenance_laundering".to_owned(),
                        now_ns,
                    );
                }
                let idempotency_key = format!(
                    "beat:{}:{}:{}:{}",
                    sid.as_str(),
                    beat.session_id,
                    beat.memory_epoch,
                    beat_seq
                );
                if self
                    .observer_outcomes
                    .contains_idempotency_key(&idempotency_key)
                {
                    self.observer_deduplicated_retries =
                        self.observer_deduplicated_retries.saturating_add(1);
                    return Ok(false);
                }
                // Revalidate terminal epoch closure, epoch freshness, monotonic beat order,
                // watch contract revocation/lease expiry, privacy mask binding, and deletions.
                if self.observer_outcomes.is_epoch_terminally_closed(
                    &sid,
                    &beat.session_id,
                    beat.memory_epoch,
                ) {
                    return self.record_rejected_observer_output(
                        &sid,
                        &beat.session_id,
                        beat.memory_epoch,
                        beat.mask_binding_digest,
                        ObserverOutcomeInvalidator::SessionReset,
                        format!("late_beat_after_terminal_epoch:seq={beat_seq}"),
                        now_ns,
                    );
                }
                if !self
                    .observer_manager
                    .accepts_beat_epoch(sid.as_str(), beat.memory_epoch)
                {
                    return self.record_rejected_observer_output(
                        &sid,
                        &beat.session_id,
                        beat.memory_epoch,
                        beat.mask_binding_digest,
                        ObserverOutcomeInvalidator::SessionReset,
                        format!("stale_epoch_beat:seq={beat_seq}"),
                        now_ns,
                    );
                }
                if beat_seq > 0
                    && self
                        .observer_outcomes
                        .last_accepted_beat_seq(&sid, &beat.session_id, beat.memory_epoch)
                        .is_some_and(|last| beat_seq <= last)
                {
                    return self.record_rejected_observer_output(
                        &sid,
                        &beat.session_id,
                        beat.memory_epoch,
                        beat.mask_binding_digest,
                        ObserverOutcomeInvalidator::SessionReset,
                        format!("reordered_beat_rejected:seq={beat_seq}"),
                        now_ns,
                    );
                }
                if let Some(inv) = self
                    .observer_manager
                    .watch_contract_invalidator(sid.as_str(), now_ns)
                {
                    return self.record_rejected_observer_output(
                        &sid,
                        &beat.session_id,
                        beat.memory_epoch,
                        beat.mask_binding_digest,
                        inv,
                        format!("contract_inactive_beat_rejected:{}", inv.as_str()),
                        now_ns,
                    );
                }
                let current_mask = self
                    .observer_manager
                    .current_mask_binding_digest(sid.as_str());
                if current_mask != Some(beat.mask_binding_digest) {
                    // A mismatched candidate is stale. It cannot establish a
                    // policy rotation and thereby revoke unrelated valid detail.
                    return self.record_rejected_observer_output(
                        &sid,
                        &beat.session_id,
                        beat.memory_epoch,
                        beat.mask_binding_digest,
                        if current_mask.is_none() {
                            ObserverOutcomeInvalidator::PrivacyRevoked
                        } else {
                            ObserverOutcomeInvalidator::SessionReset
                        },
                        format!("stale_mask_binding_beat_rejected:seq={beat_seq}"),
                        now_ns,
                    );
                }
                if let Some(src_digest) = source_frame_digest
                    && self.observer_outcomes.records.iter().any(|rec| {
                        rec.invalidator == Some(ObserverOutcomeInvalidator::SourceDeleted)
                            && rec.source_frame_digest == Some(src_digest)
                    })
                {
                    return self.record_rejected_observer_output(
                        &sid,
                        &beat.session_id,
                        beat.memory_epoch,
                        beat.mask_binding_digest,
                        ObserverOutcomeInvalidator::SourceDeleted,
                        format!("deleted_source_beat_rejected:seq={beat_seq}"),
                        now_ns,
                    );
                }

                let mask_epoch = self
                    .observer_manager
                    .current_mask_epoch(sid.as_str())
                    .unwrap_or(0);
                let pre_head = self.storage.head_snapshot()?;
                let stage = ObserverOutcomeStageRecord {
                    staged_at_ns: now_ns,
                    kind: ObserverOutcomeKind::BeatDerived,
                    idempotency_key: idempotency_key.clone(),
                    sensor_id: sid.clone(),
                    source_frame_digest,
                    session_id: beat.session_id.clone(),
                    memory_epoch: beat.memory_epoch,
                    mask_epoch,
                    beat_seq,
                    pre_commit_sequence: pre_head.commit_sequence,
                    receipt_digest,
                };
                save_observer_outcome_stage_atomic(&state_dir, &stage)?;
                if self.inject_next_observer_publish_crash {
                    self.inject_next_observer_publish_crash = false;
                    return Err(DaemonError::InvalidConfig {
                        detail: "observer_publish_crash_injected".to_owned(),
                    });
                }

                let provider_id = beat
                    .receipt
                    .as_ref()
                    .map(|r| r.lineage.provider_id.clone())
                    .or_else(|| self.observer_manager.active_provider_id(sid.as_str()));
                let shared_domain = format!(
                    "observer:{}:{}",
                    provider_id.as_deref().unwrap_or("local"),
                    sid.as_str()
                );
                let transcript_disposition = beat
                    .receipt
                    .as_ref()
                    .and_then(|r| r.transcript_capsule_digest)
                    .filter(|d| d.bytes() != [0_u8; 32] && !d.is_laboratory())
                    .map(ObserverTranscriptDisposition::SealedCapsule)
                    .unwrap_or_else(ObserverTranscriptDisposition::default_omission);
                let knowledge_state = match beat.receipt.as_ref().map(|r| r.knowledge_state) {
                    Some(KnowledgeState::Known) | None => KnowledgeState::Estimated,
                    Some(other) => other,
                };
                let summary_tag = beat
                    .receipt
                    .as_ref()
                    .map(summarize_beat_receipt)
                    .unwrap_or_else(|| format!("beat_accepted:seq={beat_seq}"));
                let advisory_action = beat
                    .advisory_recommended_action
                    .as_deref()
                    .map(|a| sanitize_observer_tag(a, 128));
                let mut record = ObserverOutcomeRecord {
                    record_seq: self.observer_outcomes.next_seq.max(1),
                    recorded_at_ns: now_ns,
                    kind: ObserverOutcomeKind::BeatDerived,
                    idempotency_key,
                    sensor_id: sid.clone(),
                    source_frame_digest,
                    stream_generation: self.observer_stream_generation(&sid),
                    world_id: format!("world:observer:{}", sid.as_str()),
                    case_id: None,
                    case_witness_digest: None,
                    provider_id,
                    session_id: beat.session_id,
                    memory_epoch: beat.memory_epoch,
                    mask_epoch,
                    question_epoch,
                    beat_seq,
                    mask_binding_digest: beat.mask_binding_digest,
                    provenance,
                    knowledge_state,
                    budget_rung,
                    cost_micro_usd: beat.billable_micro_usd,
                    input_tokens: beat
                        .receipt
                        .as_ref()
                        .map_or(beat.billable_tokens, |r| r.input_tokens),
                    output_tokens: beat.receipt.as_ref().map_or(0, |r| r.output_tokens),
                    reasoning_tokens_unbilled: beat.reasoning_tokens_unbilled,
                    receipt_digest,
                    transcript_disposition,
                    shared_provenance_domain: shared_domain,
                    anchor_commit_sequence: pre_head.commit_sequence,
                    anchor_state_root: pre_head.state_root,
                    linked_event_id: None,
                    summary_tag: sanitize_observer_tag(&summary_tag, 256),
                    observer_recommended_action: advisory_action,
                    terminal_disposition: false,
                    invalidator: None,
                    plane_locks: ObserverPlaneLocks::all_locked(),
                };
                // Derived observer beat commits strictly as EventState::Hypothesized with zero
                // corroboration and zero effect authority — NEVER triggers alerts or effects.
                let event = fss_core::EventHypothesis::from_observer_outcome(
                    &record,
                    EventState::Hypothesized,
                    self.observer_sensor_zones(&sid),
                    now_ns,
                )?;
                let Some(receipt) = self.storage.commit_observer_beat(
                    &event,
                    sid.clone(),
                    record.source_frame_digest,
                    self.regions.storage_ledger_cx(),
                    self.regions.region_tree(),
                )?
                else {
                    let rejected = self.record_rejected_observer_output(
                        &sid,
                        &record.session_id,
                        record.memory_epoch,
                        record.mask_binding_digest,
                        ObserverOutcomeInvalidator::SourceDeleted,
                        format!("deleted_source_beat_rejected:seq={beat_seq}"),
                        now_ns,
                    )?;
                    clear_observer_outcome_stage(&state_dir)?;
                    return Ok(rejected);
                };
                let event_id = event.event_id;
                record.anchor_commit_sequence = receipt.commit_sequence;
                record.anchor_state_root = receipt.authority_root;
                record.linked_event_id = Some(event_id.clone());
                let rec_digest = record.record_digest();
                self.observer_outcomes
                    .append_record(record)
                    .map_err(|err| DaemonError::InvalidConfig {
                        detail: err.to_string(),
                    })?;
                save_observer_outcome_ledger_atomic(&state_dir, &self.observer_outcomes)?;
                clear_observer_outcome_stage(&state_dir)?;
                self.broadcast_delta(
                    receipt.commit_sequence,
                    rec_digest,
                    MeaningfulDeltaClass::Hypothesis,
                    DeltaPriority::Normal,
                    format!(
                        "observer_beat_derived sensor={} event={} beat_seq={beat_seq}",
                        sid.as_str(),
                        event_id.as_str()
                    ),
                );
                Ok(true)
            }
            ObserverSupervisorEvent::AdjudicationCompleted(res) => {
                let sid = SensorId::parse(res.sensor_id.clone()).map_err(|_| {
                    DaemonError::InvalidConfig {
                        detail: "observer adjudication carried invalid sensor_id".to_owned(),
                    }
                })?;
                let idempotency_key = format!("adj:{}:{}", sid.as_str(), res.request_id);
                if self
                    .observer_outcomes
                    .contains_idempotency_key(&idempotency_key)
                {
                    self.observer_deduplicated_retries =
                        self.observer_deduplicated_retries.saturating_add(1);
                    return Ok(false);
                }
                let mask_binding_digest = self
                    .observer_manager
                    .current_mask_binding_digest(sid.as_str())
                    .unwrap_or_else(zero_digest);
                let mem_epoch = res.memory_epoch;
                let mask_epoch = self
                    .observer_manager
                    .current_mask_epoch(sid.as_str())
                    .unwrap_or(0);
                if !res.accepted
                    || res.case_id.is_empty()
                    || res.world_id.is_empty()
                    || res.case_witness_digest.bytes() == [0_u8; 32]
                    || res.case_witness_digest.is_laboratory()
                {
                    let reason = res
                        .error_id
                        .unwrap_or_else(|| "adjudication_refused_or_unwitnessed".to_owned());
                    return self.record_rejected_observer_output(
                        &sid,
                        "",
                        mem_epoch,
                        mask_binding_digest,
                        if reason == fss_ipc::ERR_OBSERVER_BUDGET_EXCEEDED_001 {
                            ObserverOutcomeInvalidator::BudgetExhausted
                        } else {
                            ObserverOutcomeInvalidator::SessionReset
                        },
                        format!("adjudication_not_accepted:{reason}"),
                        now_ns,
                    );
                }
                if let Some(inv) = self
                    .observer_manager
                    .watch_contract_invalidator(sid.as_str(), now_ns)
                {
                    return self.record_rejected_observer_output(
                        &sid,
                        &res.request_id,
                        mem_epoch,
                        mask_binding_digest,
                        inv,
                        format!("contract_inactive_adjudication_rejected:{}", inv.as_str()),
                        now_ns,
                    );
                }
                if self.observer_manager.current_memory_epoch(sid.as_str()) != Some(mem_epoch) {
                    return self.record_rejected_observer_output(
                        &sid,
                        &res.request_id,
                        mem_epoch,
                        mask_binding_digest,
                        ObserverOutcomeInvalidator::SessionReset,
                        "stale_epoch_adjudication_rejected".to_owned(),
                        now_ns,
                    );
                }
                if self
                    .observer_manager
                    .current_mask_binding_digest(sid.as_str())
                    .is_none()
                {
                    return self.record_rejected_observer_output(
                        &sid,
                        &res.request_id,
                        mem_epoch,
                        mask_binding_digest,
                        ObserverOutcomeInvalidator::PrivacyRevoked,
                        "unresolved_mask_adjudication_rejected".to_owned(),
                        now_ns,
                    );
                }
                if self.observer_outcomes.is_epoch_terminally_closed(
                    &sid,
                    &res.request_id,
                    mem_epoch,
                ) {
                    return self.record_rejected_observer_output(
                        &sid,
                        &res.request_id,
                        mem_epoch,
                        mask_binding_digest,
                        ObserverOutcomeInvalidator::SessionReset,
                        format!(
                            "late_adjudication_after_terminal_epoch:req={}",
                            res.request_id
                        ),
                        now_ns,
                    );
                }
                let pre_head = self.storage.head_snapshot()?;
                let stage = ObserverOutcomeStageRecord {
                    staged_at_ns: now_ns,
                    kind: ObserverOutcomeKind::AdjudicationDerived,
                    idempotency_key: idempotency_key.clone(),
                    sensor_id: sid.clone(),
                    source_frame_digest: None,
                    session_id: res.request_id.clone(),
                    memory_epoch: mem_epoch,
                    mask_epoch,
                    beat_seq: 0,
                    pre_commit_sequence: pre_head.commit_sequence,
                    receipt_digest: Some(res.case_witness_digest),
                };
                save_observer_outcome_stage_atomic(&state_dir, &stage)?;
                if self.inject_next_observer_publish_crash {
                    self.inject_next_observer_publish_crash = false;
                    return Err(DaemonError::InvalidConfig {
                        detail: "observer_publish_crash_injected".to_owned(),
                    });
                }
                let transcript_disposition = res
                    .transcript_capsule_digest
                    .filter(|d| d.bytes() != [0_u8; 32] && !d.is_laboratory())
                    .map(ObserverTranscriptDisposition::SealedCapsule)
                    .unwrap_or_else(|| {
                        res.transcript_omission_reason
                            .as_deref()
                            .map(|r| {
                                ObserverTranscriptDisposition::ExplicitOmission(
                                    sanitize_observer_tag(r, 128),
                                )
                            })
                            .unwrap_or_else(ObserverTranscriptDisposition::default_omission)
                    });
                let provider_id = self.observer_manager.active_provider_id(sid.as_str());
                let shared_domain = format!(
                    "observer:adjudicator:{}:{}",
                    provider_id.as_deref().unwrap_or("span02"),
                    sid.as_str()
                );
                let advisory_action = res
                    .recommended_action
                    .as_deref()
                    .map(|a| sanitize_observer_tag(a, 128));
                let mut record = ObserverOutcomeRecord {
                    record_seq: self.observer_outcomes.next_seq.max(1),
                    recorded_at_ns: now_ns,
                    kind: ObserverOutcomeKind::AdjudicationDerived,
                    idempotency_key,
                    sensor_id: sid.clone(),
                    source_frame_digest: None,
                    stream_generation: self.observer_stream_generation(&sid),
                    world_id: sanitize_observer_tag(&res.world_id, 128),
                    case_id: Some(sanitize_observer_tag(&res.case_id, 128)),
                    case_witness_digest: Some(res.case_witness_digest),
                    provider_id,
                    session_id: sanitize_observer_tag(&res.request_id, 128),
                    memory_epoch: mem_epoch,
                    mask_epoch,
                    question_epoch: 0,
                    beat_seq: 0,
                    mask_binding_digest,
                    // Adjudicator output is explicitly untrusted derived/vendor-claimed evidence (PROV-006).
                    provenance: ProvenanceClass::VendorClaimed,
                    knowledge_state: KnowledgeState::Estimated,
                    budget_rung,
                    cost_micro_usd: res.billable_micro_usd,
                    input_tokens: res.billable_tokens,
                    output_tokens: 0,
                    reasoning_tokens_unbilled: res.reasoning_tokens_unbilled,
                    receipt_digest: Some(res.case_witness_digest),
                    transcript_disposition,
                    shared_provenance_domain: shared_domain,
                    anchor_commit_sequence: pre_head.commit_sequence,
                    anchor_state_root: pre_head.state_root,
                    linked_event_id: None,
                    summary_tag: sanitize_observer_tag(
                        &format!("adjudication_advisory:case={}", res.case_id),
                        256,
                    ),
                    observer_recommended_action: advisory_action,
                    terminal_disposition: false,
                    invalidator: None,
                    plane_locks: ObserverPlaneLocks::all_locked(),
                };
                let (receipt, event_id) =
                    self.commit_observer_derived_event(&record, EventState::Hypothesized, now_ns)?;
                record.anchor_commit_sequence = receipt.commit_sequence;
                record.anchor_state_root = receipt.authority_root;
                record.linked_event_id = Some(event_id);
                let rec_digest = record.record_digest();
                self.observer_outcomes
                    .append_record(record)
                    .map_err(|err| DaemonError::InvalidConfig {
                        detail: err.to_string(),
                    })?;
                save_observer_outcome_ledger_atomic(&state_dir, &self.observer_outcomes)?;
                clear_observer_outcome_stage(&state_dir)?;
                self.broadcast_delta(
                    receipt.commit_sequence,
                    rec_digest,
                    MeaningfulDeltaClass::Hypothesis,
                    DeltaPriority::Normal,
                    format!(
                        "observer_adjudication_derived sensor={} case={}",
                        sid.as_str(),
                        res.case_id
                    ),
                );
                Ok(true)
            }
            ObserverSupervisorEvent::CameraReset {
                sensor_id,
                reason,
                memory_epoch,
                mask_epoch,
            } => {
                let sid = SensorId::parse(sensor_id).map_err(|_| DaemonError::InvalidConfig {
                    detail: "observer reset carried invalid sensor_id".to_owned(),
                })?;
                let reset_identity = format!(
                    "{}:{}:{}:{}:{}",
                    self.observer_reset_generation,
                    sid.as_str(),
                    reason.as_str(),
                    memory_epoch,
                    mask_epoch
                );
                // The fixed length also leaves room for the crash-gap prefix.
                let idempotency_key = format!(
                    "reset:{}",
                    ContentDigest::sha256(reset_identity.as_bytes()).to_text()
                );
                if self
                    .observer_outcomes
                    .contains_idempotency_key(&idempotency_key)
                {
                    self.observer_deduplicated_retries =
                        self.observer_deduplicated_retries.saturating_add(1);
                    return Ok(false);
                }
                let invalidator = if reason == ObserverResetReason::PolicyRevokedOrDeleted
                    && self
                        .source_deletion_resets
                        .remove(&(sid.clone(), memory_epoch))
                        .is_some_and(|seq| {
                            self.observer_outcomes
                                .records
                                .first()
                                .is_some_and(|oldest| oldest.record_seq <= seq)
                        }) {
                    // The exact digest was withdrawn by the committed marker.
                    // This companion reset closes the old memory epoch only.
                    ObserverOutcomeInvalidator::SessionReset
                } else {
                    map_reset_reason_to_invalidator(reason)
                };
                let mask_binding_digest = self
                    .observer_manager
                    .current_mask_binding_digest(sid.as_str())
                    .unwrap_or_else(zero_digest);
                let pre_head = self.storage.head_snapshot()?;
                let stage = ObserverOutcomeStageRecord {
                    staged_at_ns: now_ns,
                    kind: ObserverOutcomeKind::CameraReset,
                    idempotency_key: idempotency_key.clone(),
                    sensor_id: sid.clone(),
                    source_frame_digest: None,
                    session_id: String::new(),
                    memory_epoch,
                    mask_epoch,
                    beat_seq: 0,
                    pre_commit_sequence: pre_head.commit_sequence,
                    receipt_digest: None,
                };
                save_observer_outcome_stage_atomic(&state_dir, &stage)?;
                if self.inject_next_observer_publish_crash {
                    self.inject_next_observer_publish_crash = false;
                    return Err(DaemonError::InvalidConfig {
                        detail: "observer_publish_crash_injected".to_owned(),
                    });
                }
                let mut record = ObserverOutcomeRecord {
                    record_seq: self.observer_outcomes.next_seq.max(1),
                    recorded_at_ns: now_ns,
                    kind: ObserverOutcomeKind::CameraReset,
                    idempotency_key,
                    sensor_id: sid.clone(),
                    source_frame_digest: None,
                    stream_generation: self.observer_stream_generation(&sid),
                    world_id: format!("world:observer:{}", sid.as_str()),
                    case_id: None,
                    case_witness_digest: None,
                    provider_id: self.observer_manager.active_provider_id(sid.as_str()),
                    session_id: String::new(),
                    memory_epoch,
                    mask_epoch,
                    question_epoch: 0,
                    beat_seq: 0,
                    mask_binding_digest,
                    provenance: ProvenanceClass::Derived,
                    knowledge_state: KnowledgeState::NotObservable,
                    budget_rung,
                    cost_micro_usd: 0,
                    input_tokens: 0,
                    output_tokens: 0,
                    reasoning_tokens_unbilled: 0,
                    receipt_digest: None,
                    transcript_disposition: ObserverTranscriptDisposition::ExplicitOmission(
                        format!("reset_{}", reason.as_str()),
                    ),
                    shared_provenance_domain: format!("observer:lifecycle:{}", sid.as_str()),
                    anchor_commit_sequence: pre_head.commit_sequence,
                    anchor_state_root: pre_head.state_root,
                    linked_event_id: None,
                    summary_tag: sanitize_observer_tag(
                        &format!(
                            "camera_reset:reason={}:mem={memory_epoch}:mask={mask_epoch}",
                            reason.as_str()
                        ),
                        256,
                    ),
                    observer_recommended_action: None,
                    terminal_disposition: true,
                    invalidator: Some(invalidator),
                    plane_locks: ObserverPlaneLocks::all_locked(),
                };
                let (receipt, event_id) =
                    self.commit_observer_derived_event(&record, EventState::Indeterminate, now_ns)?;
                record.anchor_commit_sequence = receipt.commit_sequence;
                record.anchor_state_root = receipt.authority_root;
                record.linked_event_id = Some(event_id);
                let rec_digest = record.record_digest();
                self.observer_outcomes
                    .append_record(record)
                    .map_err(|err| DaemonError::InvalidConfig {
                        detail: err.to_string(),
                    })?;
                save_observer_outcome_ledger_atomic(&state_dir, &self.observer_outcomes)?;
                clear_observer_outcome_stage(&state_dir)?;
                self.broadcast_delta(
                    receipt.commit_sequence,
                    rec_digest,
                    MeaningfulDeltaClass::CoverageLoss,
                    DeltaPriority::High,
                    format!(
                        "observer_camera_reset sensor={} reason={}",
                        sid.as_str(),
                        reason.as_str()
                    ),
                );
                Ok(true)
            }
            ObserverSupervisorEvent::BudgetExceeded {
                sensor_id,
                error_id,
                rung,
            } => {
                let sid = SensorId::parse(sensor_id).map_err(|_| DaemonError::InvalidConfig {
                    detail: "observer budget event carried invalid sensor_id".to_owned(),
                })?;
                let mem_epoch = self
                    .observer_manager
                    .current_memory_epoch(sid.as_str())
                    .unwrap_or(0);
                let mask_epoch = self
                    .observer_manager
                    .current_mask_epoch(sid.as_str())
                    .unwrap_or(0);
                let idempotency_key = format!(
                    "budget:{}:{}:e{}:r{}",
                    sid.as_str(),
                    error_id,
                    mem_epoch,
                    rung
                );
                if self
                    .observer_outcomes
                    .contains_idempotency_key(&idempotency_key)
                {
                    self.observer_deduplicated_retries =
                        self.observer_deduplicated_retries.saturating_add(1);
                    return Ok(false);
                }
                let mask_binding_digest = self
                    .observer_manager
                    .current_mask_binding_digest(sid.as_str())
                    .unwrap_or_else(zero_digest);
                let pre_head = self.storage.head_snapshot()?;
                let mut record = ObserverOutcomeRecord {
                    record_seq: self.observer_outcomes.next_seq.max(1),
                    recorded_at_ns: now_ns,
                    kind: ObserverOutcomeKind::BudgetExhausted,
                    idempotency_key,
                    sensor_id: sid.clone(),
                    source_frame_digest: None,
                    stream_generation: self.observer_stream_generation(&sid),
                    world_id: format!("world:observer:{}", sid.as_str()),
                    case_id: None,
                    case_witness_digest: None,
                    provider_id: self.observer_manager.active_provider_id(sid.as_str()),
                    session_id: String::new(),
                    memory_epoch: mem_epoch,
                    mask_epoch,
                    question_epoch: 0,
                    beat_seq: 0,
                    mask_binding_digest,
                    provenance: ProvenanceClass::Derived,
                    knowledge_state: KnowledgeState::Unknown,
                    budget_rung: rung.min(4),
                    cost_micro_usd: 0,
                    input_tokens: 0,
                    output_tokens: 0,
                    reasoning_tokens_unbilled: 0,
                    receipt_digest: None,
                    transcript_disposition: ObserverTranscriptDisposition::ExplicitOmission(
                        "budget_exhausted_no_egress".to_owned(),
                    ),
                    shared_provenance_domain: format!("observer:budget:{}", sid.as_str()),
                    anchor_commit_sequence: pre_head.commit_sequence,
                    anchor_state_root: pre_head.state_root,
                    linked_event_id: None,
                    summary_tag: sanitize_observer_tag(
                        &format!("budget_exhausted:error={error_id}:rung={rung}"),
                        256,
                    ),
                    observer_recommended_action: None,
                    terminal_disposition: true,
                    invalidator: Some(ObserverOutcomeInvalidator::BudgetExhausted),
                    plane_locks: ObserverPlaneLocks::all_locked(),
                };
                let (receipt, event_id) =
                    self.commit_observer_derived_event(&record, EventState::Indeterminate, now_ns)?;
                record.anchor_commit_sequence = receipt.commit_sequence;
                record.anchor_state_root = receipt.authority_root;
                record.linked_event_id = Some(event_id);
                let rec_digest = record.record_digest();
                self.observer_outcomes
                    .append_record(record)
                    .map_err(|err| DaemonError::InvalidConfig {
                        detail: err.to_string(),
                    })?;
                save_observer_outcome_ledger_atomic(&state_dir, &self.observer_outcomes)?;
                self.broadcast_delta(
                    receipt.commit_sequence,
                    rec_digest,
                    MeaningfulDeltaClass::CoverageLoss,
                    DeltaPriority::High,
                    format!(
                        "observer_budget_exhausted sensor={} rung={rung}",
                        sid.as_str()
                    ),
                );
                Ok(true)
            }
            ObserverSupervisorEvent::StaleBeatDropped {
                sensor_id,
                beat_session_id,
                beat_memory_epoch,
                expected_memory_epoch,
            } => {
                let sid = SensorId::parse(sensor_id).map_err(|_| DaemonError::InvalidConfig {
                    detail: "observer stale beat carried invalid sensor_id".to_owned(),
                })?;
                let mask_binding_digest = self
                    .observer_manager
                    .current_mask_binding_digest(sid.as_str())
                    .unwrap_or_else(zero_digest);
                self.record_rejected_observer_output(
                    &sid,
                    &beat_session_id,
                    beat_memory_epoch,
                    mask_binding_digest,
                    ObserverOutcomeInvalidator::SessionReset,
                    format!(
                        "stale_beat_dropped:beat_mem={beat_memory_epoch}:expected_mem={expected_memory_epoch}"
                    ),
                    now_ns,
                )
            }
            ObserverSupervisorEvent::SessionOpened {
                sensor_id,
                provider_id,
                session_id,
                memory_epoch,
            } => {
                let sid = SensorId::parse(sensor_id).map_err(|_| DaemonError::InvalidConfig {
                    detail: "observer session_opened carried invalid sensor_id".to_owned(),
                })?;
                let idempotency_key =
                    format!("open:{}:{}:{}", sid.as_str(), session_id, memory_epoch);
                if self
                    .observer_outcomes
                    .contains_idempotency_key(&idempotency_key)
                {
                    self.observer_deduplicated_retries =
                        self.observer_deduplicated_retries.saturating_add(1);
                    return Ok(false);
                }
                let head = self.storage.head_snapshot()?;
                let record = ObserverOutcomeRecord {
                    record_seq: self.observer_outcomes.next_seq.max(1),
                    recorded_at_ns: now_ns,
                    kind: ObserverOutcomeKind::SessionOpened,
                    idempotency_key,
                    sensor_id: sid.clone(),
                    source_frame_digest: None,
                    stream_generation: self.observer_stream_generation(&sid),
                    world_id: format!("world:observer:{}", sid.as_str()),
                    case_id: None,
                    case_witness_digest: None,
                    provider_id: Some(sanitize_observer_tag(&provider_id, 128)),
                    session_id: sanitize_observer_tag(&session_id, 128),
                    memory_epoch,
                    mask_epoch: self
                        .observer_manager
                        .current_mask_epoch(sid.as_str())
                        .unwrap_or(0),
                    question_epoch: 1,
                    beat_seq: 0,
                    mask_binding_digest: self
                        .observer_manager
                        .current_mask_binding_digest(sid.as_str())
                        .unwrap_or_else(zero_digest),
                    provenance: ProvenanceClass::Derived,
                    knowledge_state: KnowledgeState::Unknown,
                    budget_rung,
                    cost_micro_usd: 0,
                    input_tokens: 0,
                    output_tokens: 0,
                    reasoning_tokens_unbilled: 0,
                    receipt_digest: None,
                    transcript_disposition: ObserverTranscriptDisposition::ExplicitOmission(
                        "session_opened_metadata_only".to_owned(),
                    ),
                    shared_provenance_domain: format!(
                        "observer:{}:{}",
                        sanitize_observer_tag(&provider_id, 64),
                        sid.as_str()
                    ),
                    anchor_commit_sequence: head.commit_sequence,
                    anchor_state_root: head.state_root,
                    linked_event_id: None,
                    summary_tag: sanitize_observer_tag(
                        &format!("session_opened:provider={provider_id}:mem={memory_epoch}"),
                        256,
                    ),
                    observer_recommended_action: None,
                    terminal_disposition: false,
                    invalidator: None,
                    plane_locks: ObserverPlaneLocks::all_locked(),
                };
                self.observer_outcomes
                    .append_record(record)
                    .map_err(|err| DaemonError::InvalidConfig {
                        detail: err.to_string(),
                    })?;
                save_observer_outcome_ledger_atomic(&state_dir, &self.observer_outcomes)?;
                Ok(true)
            }
            ObserverSupervisorEvent::ProviderSwitched {
                sensor_id,
                provider_id,
            } => {
                let sid = SensorId::parse(sensor_id).map_err(|_| DaemonError::InvalidConfig {
                    detail: "observer provider_switched carried invalid sensor_id".to_owned(),
                })?;
                let head = self.storage.head_snapshot()?;
                let seq = self.observer_outcomes.next_seq.max(1);
                let record = ObserverOutcomeRecord {
                    record_seq: seq,
                    recorded_at_ns: now_ns,
                    kind: ObserverOutcomeKind::ProviderSwitched,
                    idempotency_key: format!("switch:{}:{}:s{}", sid.as_str(), provider_id, seq),
                    sensor_id: sid.clone(),
                    source_frame_digest: None,
                    stream_generation: self.observer_stream_generation(&sid),
                    world_id: format!("world:observer:{}", sid.as_str()),
                    case_id: None,
                    case_witness_digest: None,
                    provider_id: Some(sanitize_observer_tag(&provider_id, 128)),
                    session_id: String::new(),
                    memory_epoch: self
                        .observer_manager
                        .current_memory_epoch(sid.as_str())
                        .unwrap_or(0),
                    mask_epoch: self
                        .observer_manager
                        .current_mask_epoch(sid.as_str())
                        .unwrap_or(0),
                    question_epoch: 0,
                    beat_seq: 0,
                    mask_binding_digest: self
                        .observer_manager
                        .current_mask_binding_digest(sid.as_str())
                        .unwrap_or_else(zero_digest),
                    provenance: ProvenanceClass::Derived,
                    knowledge_state: KnowledgeState::Unknown,
                    budget_rung,
                    cost_micro_usd: 0,
                    input_tokens: 0,
                    output_tokens: 0,
                    reasoning_tokens_unbilled: 0,
                    receipt_digest: None,
                    transcript_disposition: ObserverTranscriptDisposition::ExplicitOmission(
                        "provider_switched_metadata_only".to_owned(),
                    ),
                    shared_provenance_domain: format!(
                        "observer:{}:{}",
                        sanitize_observer_tag(&provider_id, 64),
                        sid.as_str()
                    ),
                    anchor_commit_sequence: head.commit_sequence,
                    anchor_state_root: head.state_root,
                    linked_event_id: None,
                    summary_tag: sanitize_observer_tag(
                        &format!("provider_switched:provider={provider_id}"),
                        256,
                    ),
                    observer_recommended_action: None,
                    terminal_disposition: false,
                    invalidator: None,
                    plane_locks: ObserverPlaneLocks::all_locked(),
                };
                self.observer_outcomes
                    .append_record(record)
                    .map_err(|err| DaemonError::InvalidConfig {
                        detail: err.to_string(),
                    })?;
                save_observer_outcome_ledger_atomic(&state_dir, &self.observer_outcomes)?;
                Ok(true)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_rejected_observer_output(
        &mut self,
        sensor_id: &SensorId,
        session_id: &str,
        memory_epoch: u64,
        mask_binding_digest: ContentDigest,
        invalidator: ObserverOutcomeInvalidator,
        summary_tag: String,
        now_ns: i128,
    ) -> Result<bool, DaemonError> {
        let head = self.storage.head_snapshot()?;
        let seq = self.observer_outcomes.next_seq.max(1);
        let record = ObserverOutcomeRecord {
            record_seq: seq,
            recorded_at_ns: now_ns,
            kind: ObserverOutcomeKind::StaleOrLateOutputRejected,
            idempotency_key: format!(
                "rej:{}:{}:{}:s{}",
                sensor_id.as_str(),
                invalidator.as_str(),
                memory_epoch,
                seq
            ),
            sensor_id: sensor_id.clone(),
            source_frame_digest: None,
            stream_generation: self.observer_stream_generation(sensor_id),
            world_id: format!("world:observer:{}", sensor_id.as_str()),
            case_id: None,
            case_witness_digest: None,
            provider_id: self.observer_manager.active_provider_id(sensor_id.as_str()),
            session_id: sanitize_observer_tag_allow_empty(session_id, 128),
            memory_epoch,
            mask_epoch: self
                .observer_manager
                .current_mask_epoch(sensor_id.as_str())
                .unwrap_or(0),
            question_epoch: 0,
            beat_seq: 0,
            mask_binding_digest,
            provenance: ProvenanceClass::Derived,
            knowledge_state: KnowledgeState::Stale,
            budget_rung: self.observer_manager.current_budget_rung(),
            cost_micro_usd: 0,
            input_tokens: 0,
            output_tokens: 0,
            reasoning_tokens_unbilled: 0,
            receipt_digest: None,
            transcript_disposition: ObserverTranscriptDisposition::ExplicitOmission(
                "stale_or_late_output_rejected".to_owned(),
            ),
            shared_provenance_domain: format!("observer:guard:{}", sensor_id.as_str()),
            anchor_commit_sequence: head.commit_sequence,
            anchor_state_root: head.state_root,
            linked_event_id: None,
            summary_tag: sanitize_observer_tag(&summary_tag, 256),
            observer_recommended_action: None,
            terminal_disposition: false,
            invalidator: Some(invalidator),
            plane_locks: ObserverPlaneLocks::all_locked(),
        };
        self.observer_outcomes
            .append_record(record)
            .map_err(|err| DaemonError::InvalidConfig {
                detail: err.to_string(),
            })?;
        save_observer_outcome_ledger_atomic(&self.observer_state_dir(), &self.observer_outcomes)?;
        Ok(true)
    }

    fn commit_observer_derived_event(
        &mut self,
        record: &ObserverOutcomeRecord,
        state: EventState,
        now_ns: i128,
    ) -> Result<(crate::storage::StorageCommitReceipt, EventId), DaemonError> {
        let event = fss_core::EventHypothesis::from_observer_outcome(
            record,
            state,
            self.observer_sensor_zones(&record.sensor_id),
            now_ns,
        )?;
        let event_id = event.event_id.clone();
        let receipt = self.storage.commit_event_hypothesis(
            &event,
            vec![record.sensor_id.clone()],
            self.regions.storage_ledger_cx(),
            self.regions.region_tree(),
        )?;
        Ok((receipt, event_id))
    }
}

fn map_reset_reason_to_invalidator(reason: ObserverResetReason) -> ObserverOutcomeInvalidator {
    match reason {
        ObserverResetReason::PrivacyMaskChanged => ObserverOutcomeInvalidator::PrivacyMaskRotated,
        ObserverResetReason::PrivacyRefusalActive
        | ObserverResetReason::OperatorPrivacyPause
        | ObserverResetReason::SecretRotatedOrRevoked
        | ObserverResetReason::PolicyRevokedOrDeleted => ObserverOutcomeInvalidator::PrivacyRevoked,
        ObserverResetReason::FootageRightsExpired => ObserverOutcomeInvalidator::LeaseExpired,
        _ => ObserverOutcomeInvalidator::SessionReset,
    }
}

fn summarize_beat_receipt(receipt: &ObserverBeatReceipt) -> String {
    if receipt.answers.is_empty() {
        return format!("beat:seq={}:answers=0", receipt.beat_seq);
    }
    let mut parts = Vec::with_capacity(receipt.answers.len().min(3));
    for ans in receipt.answers.iter().take(3) {
        let piece = match &ans.value {
            ObserverAnswerValue::Noul { yes_ppm, no_ppm } => {
                format!("{}:yes={yes_ppm}:no={no_ppm}", ans.question_id)
            }
            ObserverAnswerValue::Choice { selected, .. } => {
                format!("{}:choice={selected}", ans.question_id)
            }
            ObserverAnswerValue::Score { selected_level, .. } => {
                format!("{}:score={selected_level}", ans.question_id)
            }
            ObserverAnswerValue::Number {
                value_milli,
                tainted,
                ..
            } => {
                if *tainted {
                    format!("{}:num=tainted_redacted", ans.question_id)
                } else {
                    format!(
                        "{}:num={}",
                        ans.question_id,
                        value_milli.map_or_else(|| "none".to_owned(), |v| v.to_string())
                    )
                }
            }
            ObserverAnswerValue::Boxes2d { boxes } => {
                format!("{}:boxes={}", ans.question_id, boxes.len())
            }
            ObserverAnswerValue::Heatmap2d(hm) => {
                format!("{}:heatmap={}x{}", ans.question_id, hm.width, hm.height)
            }
            ObserverAnswerValue::Abstained { reason_code } => {
                format!("{}:abstain={reason_code}", ans.question_id)
            }
        };
        parts.push(piece);
    }
    sanitize_observer_tag(
        &format!("beat:seq={}:{}", receipt.beat_seq, parts.join(";")),
        256,
    )
}

fn sanitize_observer_tag_allow_empty(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if !ch.is_ascii() || ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

fn sanitize_observer_tag(raw: &str, max_bytes: usize) -> String {
    let out = sanitize_observer_tag_allow_empty(raw, max_bytes);
    if out.is_empty() {
        "observer_tag".to_owned()
    } else {
        out
    }
}

fn zero_digest() -> ContentDigest {
    ContentDigest::new(fss_core::DigestAlgorithm::Sha256, [0_u8; 32])
}
