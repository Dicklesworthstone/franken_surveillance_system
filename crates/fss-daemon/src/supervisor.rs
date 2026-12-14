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

use fss_core::{
    BudgetVector, CaptureInterval, ContentDigest, ContextAuthority, DeltaPriority,
    MeaningfulDeltaClass, OperationId, RootAuthoritySpec, SensorId, TimestampNs,
};
use fss_pack::ERR_STORAGE_QUOTA_PINNED_001;
use fss_projection_store::{ProjectionStore, SensorLivenessStatus};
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
use crate::observer_retention::{
    MAX_PENDING_OBSERVER_GROUPS, ObserverRetentionContext, ObserverRetentionState,
    ObserverRetentionStatus,
};
use crate::observer_supervisor::{
    LiveObserverBackendConfig, MAX_OBSERVER_EVENTS_PER_TICK, MAX_OBSERVER_LEASE_TTL_NS,
    ObserverSessionManager,
};
use crate::perception::{
    LiveCoverageTopologySnapshot, LiveCoverageTopologyStatus, LiveCoverageTopologyTracker,
    PerceptionEngine,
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
    compute_shutdown_digest, monotonic_wall_ns,
};
use crate::telemetry::{DaemonTelemetrySnapshot, SensorTelemetryRecord};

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
    pub(crate) observer_retention: ObserverRetentionState,
    pub(crate) observer_inputs: crate::supervisor_observer_input::ObserverInputQueue,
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
        let mut observer_manager = ObserverSessionManager::start_live(
            Some(regions.observer_region_id().clone()),
            root_dir.clone(),
            config.manifest.semantic_observer.clone(),
            now_ns,
            perception.configure_local_observers(
                LiveObserverBackendConfig::for_clock(now_ns)
                    .with_manifest_pricing(config.manifest.semantic_observer.as_ref()),
                config.manifest.semantic_observer.as_ref(),
            ),
        )?;
        if !observer_manager.bind_source_cancellation(regions.observer_cancel_signal()) {
            return Err(DaemonError::InvalidConfig {
                detail: "observer source cancellation owner could not be bound".to_owned(),
            });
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

        // Process boundaries invalidate old observer context even when this manifest disables
        // every observer. Metadata failure remains independent of already admitted source custody.
        let mut observer_retention = ObserverRetentionState::default();
        observer_retention.retain_startup(&ObserverRetentionContext {
            site_id: &config.manifest.site_id,
            daemon_id: &daemon_instance_id,
            evidence_basis: storage.projection().head_anchor(),
            recorded_at_ns: now,
        });
        let _ = observer_retention.flush_one(|events| {
            storage
                .publish_observer_events_with_authority(
                    events,
                    regions.storage_ledger_cx(),
                    regions.region_tree(),
                )
                .map(|_| ())
        });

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
            observer_retention,
            observer_inputs: Default::default(),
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
            telemetry_jsonl: VecDeque::with_capacity(64),
        };
        // Recovery is incremental and inert. A blocked review backlog is reported separately
        // from source custody; it does not authorize a send or stop camera acquisition.
        let _ = supervisor.catch_up_notification_outbox();
        supervisor.publish_notification_outbox_view();
        supervisor.refresh_live_coverage_topology();
        supervisor.push_jsonl(supervisor.observer_retention_status().to_json());
        Ok(supervisor)
    }

    /// Returns the current derived DBSP (`ALG-ZSET-001`) + `ALG-BRIDGE-001` topology.
    ///
    /// Failed reconciliation withholds the previous graph until a successful rebuild. Consult
    /// [`Self::live_coverage_topology_status`] to distinguish stale, empty and uninitialized
    /// state. Declared sensor-zone links do not provide physical coverage or absence authority.
    #[must_use]
    pub const fn live_coverage_topology(&self) -> Option<&LiveCoverageTopologySnapshot> {
        self.coverage_topology.latest()
    }

    /// Returns topology freshness and any stable reconciliation error identity.
    #[must_use]
    pub const fn live_coverage_topology_status(&self) -> &LiveCoverageTopologyStatus {
        self.coverage_topology.status()
    }

    pub(crate) fn refresh_live_coverage_topology(&mut self) {
        let privacy_ok = self.perception_privacy_refusal.is_none();
        let observations: Vec<(String, String, bool)> = self
            .sensors
            .values()
            .map(|slot| {
                let health_held = slot
                    .health
                    .as_ref()
                    .is_some_and(|h| h.status().state == crate::health::SensorHealthState::Held);
                let active = slot.state == SensorState::Streaming
                    && !slot.ingest_paused
                    && !slot.retention_blocked
                    && !health_held
                    && privacy_ok;
                (
                    slot.entry.sensor_id.as_str().to_owned(),
                    slot.entry.primary_zone.clone(),
                    active,
                )
            })
            .collect();
        // Capture continues if derived topology fails. The tracker retains the stable error in
        // its public status, withholds stale snapshots and retries from committed inputs next tick.
        let _ = self.coverage_topology.reconcile_live_sensors(&observations);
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
        let (perception_batch, fanout_frames_committed) = self.fanout_rings_step(&sensor_ids, now_ns)?;
        let frames_committed = poll
            .frames_handed_off
            .saturating_add(fanout_frames_committed);
        let (tick_corroborated, tick_shared_held, decisions) =
            self.run_perception_step(&perception_batch)?;
        self.retry_pending_observer_frames();
        let _ = self.observer_manager.try_step_nonblocking(now_ns);
        let _ = self.retain_observer_events(now_ns);
        let _ = self.flush_observer_retention();
        self.push_jsonl(self.observer_retention_status().to_json());
        self.refresh_live_coverage_topology();

        let coverage_gaps_emitted = cmd_gaps.saturating_add(poll.coverage_gaps_emitted);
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

        Ok(TickReport {
            observer_retention: self.observer_retention_status(),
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

    /// Runs the supervision loop until shutdown is requested (via IPC `Stop`, caller signal, or
    /// `max_ticks` completion), then executes strict `request -> drain -> finalize` shutdown.
    /// A failed tick also drains admitted source frames and finalizes owned resources. If
    /// shutdown fails as well, both failures remain available in the returned error.
    pub fn run_until_stopped(
        mut self,
        max_ticks: Option<u64>,
        tick_interval: Duration,
    ) -> Result<DaemonShutdownReport, DaemonError> {
        let run_result = loop {
            if self.is_shutdown_requested() || max_ticks.is_some_and(|lim| self.tick_count >= lim) {
                break Ok(());
            }
            let now_ns = monotonic_wall_ns().max(self.last_now_ns.saturating_add(1_000_000));
            match self.step_tick(now_ns) {
                Ok(_) => {}
                // IPC stop can race the loop check and the tick admission check.
                Err(DaemonError::ShutdownRequested) => break Ok(()),
                Err(error) => break Err(error),
            }
            if self.is_shutdown_requested() || max_ticks.is_some_and(|lim| self.tick_count >= lim) {
                break Ok(());
            }
            if !tick_interval.is_zero() {
                let slice = Duration::from_millis(10);
                if let Some(shared) = &self.control_shared {
                    let _ = fss_runtime::asupersync_ops::CxTimerBoundary::sleep_cooperative_flag(
                        shared.shutdown_flag(),
                        tick_interval,
                        slice,
                    );
                } else {
                    let never = std::sync::atomic::AtomicBool::new(false);
                    let _ = fss_runtime::asupersync_ops::CxTimerBoundary::sleep_cooperative_flag(
                        &never,
                        tick_interval,
                        slice,
                    );
                }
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

    /// Executes strict `request -> drain -> finalize` quiescence across all regions and stores.
    pub fn shutdown_graceful(mut self) -> Result<DaemonShutdownReport, DaemonError> {
        // Close control admission before draining. Storage authority stays live until every
        // already admitted source frame has been handed off and its GOP flush attempted.
        self.request_shutdown();
        // The terminal observer continuity gap accounts for canceled pending input.
        self.observer_inputs.clear();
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
                self.regions.storage_ledger_cx(),
                self.regions.region_tree(),
            ) {
                first_error.get_or_insert(err);
            } else if slot.active_gaps == 0 {
                self.coverage_gaps = self.coverage_gaps.saturating_add(1);
            }
        }
        // Drain current observer metadata before cancellation. The following site gap
        // reports unknown input continuity, including any frame canceled before inference.
        let mut observer_publication_ready = true;
        for _ in 0..MAX_PENDING_OBSERVER_GROUPS {
            if self.observer_retention_status().pending_groups == 0 {
                break;
            }
            if !self.flush_observer_retention() {
                observer_publication_ready = false;
                break;
            }
        }
        for _ in 0..MAX_PENDING_OBSERVER_GROUPS {
            let drained = self.retain_observer_events(now.0);
            // Publish each fresh group before sampling the next basis. Identical order-gap
            // metadata from separate drains must not become a mixed committed/new retry set.
            if !observer_publication_ready
                || !self.flush_observer_retention()
                || drained < MAX_OBSERVER_EVENTS_PER_TICK
            {
                break;
            }
        }
        // Stop the worker before taking its final bounded output tail. The consumption
        // fence converts post-cancellation beats to gaps; no old session becomes current.
        let mut terminal_events = self.observer_manager.shutdown_and_drain().into_iter();
        loop {
            let events: Vec<_> = terminal_events.by_ref()
                .take(MAX_OBSERVER_EVENTS_PER_TICK)
                .collect();
            if events.is_empty() {
                break;
            }
            self.retain_observer_event_group(events, now.0);
            if observer_publication_ready && !self.flush_observer_retention() {
                observer_publication_ready = false;
            }
        }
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
        self.observer_retention.retain_shutdown(&ObserverRetentionContext {
            site_id: &self.manifest.site_id,
            daemon_id: &self.daemon_instance_id,
            evidence_basis: self.storage.projection().head_anchor(),
            recorded_at_ns: now,
        });
        for _ in 0..MAX_PENDING_OBSERVER_GROUPS {
            if !self.flush_observer_retention() {
                break;
            }
        }
        let observer_retention = self.observer_retention_status();
        self.push_jsonl(observer_retention.to_json());

        if let Err(err) = self.regions.request_shutdown(now) {
            first_error.get_or_insert(err);
        }
        self.perception.request_cancellation();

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
            observer_retention,
            first_model_witness: self.first_model_witness,
            region_proof,
            storage_summary,
            control_disposition,
            receipt_digest,
        })
    }

    /// Requests graceful shutdown programmatically (equivalent to `SIGINT`/`SIGTERM` or IPC stop).
    pub fn request_shutdown(&self) {
        self.regions
            .observer_cancel_signal()
            .store(true, std::sync::atomic::Ordering::Release);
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

    /// Returns process-local observer publication progress and fixed failure diagnostics.
    /// Pending metadata and known omissions never imply answer or source-media custody.
    #[must_use]
    pub fn observer_retention_status(&self) -> ObserverRetentionStatus {
        self.observer_retention.status()
    }

    /// Process-local admission and refusal counts for retained masked observer input.
    /// Submission counts describe bounded queue admission, not provider acceptance.
    #[must_use]
    pub fn observer_producer_status(&self) -> crate::observer_supervisor::ObserverProducerStatus {
        self.observer_manager.producer_status()
    }

    fn retain_observer_events(&mut self, now_ns: i128) -> usize {
        let events = self.observer_manager.drain_events_nonblocking();
        self.retain_observer_event_group(events, now_ns)
    }

    fn retain_observer_event_group(
        &mut self,
        events: Vec<crate::observer_supervisor::ObserverSupervisorEvent>,
        now_ns: i128,
    ) -> usize {
        let drained = events.len();
        let manager = &self.observer_manager;
        self.observer_retention.retain_drain_checked(
            &ObserverRetentionContext {
                site_id: &self.manifest.site_id,
                daemon_id: &self.daemon_instance_id,
                evidence_basis: self.storage.projection().head_anchor(),
                recorded_at_ns: TimestampNs(now_ns),
            },
            events,
            manager.dropped_event_count(),
            |sensor_id, beat| manager.retained_beat_is_current(sensor_id, beat, now_ns),
        );
        drained
    }

    fn flush_observer_retention(&mut self) -> bool {
        let storage = &mut self.storage;
        let regions = &self.regions;
        self.observer_retention.flush_one(|events| {
            storage
                .publish_observer_events_with_authority(
                    events,
                    regions.storage_ledger_cx(),
                    regions.region_tree(),
                )
                .map(|_| ())
        })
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
