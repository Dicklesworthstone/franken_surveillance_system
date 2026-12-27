#![forbid(unsafe_code)]
//! Configuration, tick report, shutdown receipt, and camera slot types for [`crate::supervisor::DaemonSupervisor`].
//!
//! Semantic plane: `"authority"`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::{CanonicalEncoder, ContentDigest, OperationId, ResourcePressure, SensorId};
use fss_ipc::{CameraLiveStatus, RingWatermarkStatus};
use fss_pack::CapacityPressure;
use fss_reference::ingest::live_corroborate::LiveCorroborationDecision;

use crate::control::ControlStatusSnapshot;
use crate::health::{CameraHealth, CameraHealthStatus, SensorHealthPolicy};
use crate::manifest::{CameraAdapterKind, CameraManifestEntry, SiteManifest};
use crate::observer_supervisor::LiveObserverBackendConfig;
use crate::perception::PerceptionConfig;
use crate::regions::RegionShutdownProof;
use crate::ring::{BoundedFrameRing, RingConsumerCursor, RingStats};
use crate::sensor::{BackoffSchedule, CameraFrame, SensorDriver, SensorState};
use crate::storage::{StorageHeadSnapshot, StorageShutdownSummary};
use crate::telemetry::{DaemonTelemetrySnapshot, escape_json};

/// Canonical digest domain for [`DaemonShutdownReport::receipt_digest`].
pub const DAEMON_SHUTDOWN_RECEIPT_DOMAIN: &str = "fss.daemon.shutdown_receipt.v1";
/// Digest domain for process-local control disposition bound to a shutdown receipt.
pub const DAEMON_CONTROL_DISPOSITION_DOMAIN: &str = "fss.daemon.control_disposition.v1";

/// Configuration bundle for launching a [`crate::supervisor::DaemonSupervisor`].
pub struct DaemonStartConfig {
    /// Validated secret-free site manifest (`fss.site_manifest.v1`).
    pub manifest: SiteManifest,
    /// Optional on-disk path of `site.json` enabling live `BoundedControlOp::ReloadManifest`.
    pub manifest_path: Option<PathBuf>,
    /// Optional deployment root override (takes precedence over `manifest.deployment_root`).
    pub root_override: Option<PathBuf>,
    /// Owner/operator principal recorded on the root `AuthorityCx`.
    pub principal: String,
    /// Live perception (`C3` + `C5` + `C8`) configuration.
    pub perception_config: PerceptionConfig,
    /// Optional visual-degradation screen, independent of model inference.
    pub sensor_health_policy: Option<SensorHealthPolicy>,
    /// Optional custom camera drivers keyed by `SensorId` (e.g., synthetic fault-injection drivers).
    pub custom_drivers: BTreeMap<SensorId, Box<dyn SensorDriver>>,
    /// Deterministic start timestamp in nanoseconds.
    pub started_at_ns: i128,
    /// Whether to bind the local UDS `fss-ipc` server (`ControlPlaneRegion`).
    pub enable_ipc: bool,
    /// Optional explicit daemon instance identifier.
    pub daemon_instance_id: Option<String>,
    /// Optional `fss-vault` directory for scoped camera credential resolution at startup.
    pub vault_dir: Option<PathBuf>,
    /// Optional owner-only (`0600`) passphrase file unlocking `vault_dir` once during startup.
    pub vault_passphrase_file: Option<PathBuf>,
    /// Whether `run_until_stopped_with_standing_alerts*` installs safe `asupersync::signal`
    /// `SIGTERM`/`SIGINT` handlers for clean `request -> drain -> finalize` shutdown (`RC-07`).
    pub handle_os_signals: bool,
    /// Optional explicit [`LiveObserverBackendConfig`] overriding the default clock-anchored live
    /// observer backend configuration (for example TLS trust pins, explicit rate cards, or
    /// loopback LAN sidecar policy in integration tests).
    pub observer_backend_config: Option<LiveObserverBackendConfig>,
}

impl DaemonStartConfig {
    /// Creates a default [`DaemonStartConfig`] for `manifest` with IPC enabled.
    #[must_use]
    pub fn new(manifest: SiteManifest) -> Self {
        Self {
            manifest,
            manifest_path: None,
            root_override: None,
            principal: "principal:local-daemon".to_owned(),
            perception_config: PerceptionConfig::default(),
            sensor_health_policy: None,
            custom_drivers: BTreeMap::new(),
            started_at_ns: monotonic_wall_ns(),
            enable_ipc: true,
            daemon_instance_id: None,
            vault_dir: None,
            vault_passphrase_file: None,
            handle_os_signals: false,
            observer_backend_config: None,
        }
    }
}

/// Complete output of one supervision tick.
#[derive(Clone, Debug)]
pub struct TickReport {
    /// Durable notification review backlog and independent canonical recovery progress.
    /// A refusal here does not retract published events or claim external delivery.
    pub notification_outbox: crate::NotificationOutboxStatus,
    /// Privacy-admission failure withholding analytics while source custody continues.
    /// A later successful admission clears this diagnostic, without certifying zone coverage.
    pub perception_privacy_refusal: Option<String>,
    /// Event history verification exceeded its declared budget while source custody continued.
    /// A later successful perception admission clears this diagnostic; refused observations
    /// never carry over into the next incident lineage.
    pub perception_event_history_refusal: Option<String>,
    /// Monotonic tick ordinal (`1`-based).
    pub tick: u64,
    /// Total upstream frames received across all cameras during this tick.
    pub frames_received: u64,
    /// Total frames deterministically shed by bounded per-camera rings during this tick.
    pub frames_shed: u64,
    /// Total frames committed into `FSMC` media chunks during this tick.
    pub frames_committed: u64,
    /// Explicit coverage gaps emitted during this tick.
    pub coverage_gaps_emitted: u64,
    /// Camera reconnects completed with fresh stream generations during this tick.
    pub reconnects_completed: u64,
    /// Corroborated multi-camera events emitted during this tick.
    pub corroborated_events: u64,
    /// Shared-failure-domain events honestly withheld during this tick.
    pub shared_domain_held_events: u64,
    /// True if storage capacity is 100%-pinned (`ERR-STORAGE-QUOTA-PINNED-001`).
    pub quota_pinned: bool,
    /// Current capacity pressure classification.
    pub pressure: CapacityPressure,
    /// All live corroboration decisions produced during this tick.
    pub decisions: Vec<LiveCorroborationDecision>,
    /// Structured telemetry snapshot for this tick.
    pub telemetry: DaemonTelemetrySnapshot,
}

/// Correlation material for the first admitted model-backed, single-camera
/// standing alert. This carries no delivery claim or authority. It preserves
/// the existing single_sensor_witness preimage without copying source media,
/// operator routes, labels, scores or credential handles into the report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StandingModelWitness {
    pub(crate) stream_generation: u64,
    pub(crate) frame_sequence: u64,
    pub(crate) received_ns: i128,
    pub(crate) source_digest: ContentDigest,
    pub(crate) package_digest: ContentDigest,
    pub(crate) model_generation_digest: ContentDigest,
    pub(crate) inference_digest: ContentDigest,
    pub(crate) frame_receipt: ContentDigest,
    pub(crate) epoch_receipt: ContentDigest,
    pub(crate) witness_digest: ContentDigest,
}

impl StandingModelWitness {
    fn json_field(&self) -> String {
        format!(
            concat!(
                ",\"first_admitted_single_sensor_model_witness\":{{",
                "\"stream_generation\":{},\"frame_sequence\":{},\"received_ns\":\"{}\",",
                "\"source_digest\":\"{}\",\"package_digest\":\"{}\",",
                "\"model_generation_digest\":\"{}\",\"inference_digest\":\"{}\",",
                "\"frame_receipt\":\"{}\",\"epoch_receipt\":\"{}\",\"witness_digest\":\"{}\"}}"
            ),
            self.stream_generation,
            self.frame_sequence,
            self.received_ns,
            self.source_digest,
            self.package_digest,
            self.model_generation_digest,
            self.inference_digest,
            self.frame_receipt,
            self.epoch_receipt,
            self.witness_digest,
        )
    }
}

/// Complete verified shutdown receipt produced by [`crate::supervisor::DaemonSupervisor::shutdown_graceful`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonShutdownReport {
    /// Supervised site identifier.
    pub site_id: String,
    /// Terminated daemon instance identifier.
    pub daemon_instance_id: String,
    /// Total supervision ticks executed before graceful shutdown.
    pub ticks_executed: u64,
    /// Measured wall-clock drain duration in milliseconds.
    pub drain_duration_ms: u64,
    /// Remaining active tasks across `ProcessRegion` (MUST be `0`).
    pub active_tasks: usize,
    /// Remaining leaked obligations across `ProcessRegion` (MUST be `0`).
    pub leaked_obligations: usize,
    /// Total regions finalized bottom-up.
    pub closed_regions: usize,
    /// Final verified ledger head commit sequence.
    pub head_commit_sequence: u64,
    /// Final verified history-chain root digest.
    pub history_root: ContentDigest,
    /// Final verified Merkle state root digest.
    pub state_root: ContentDigest,
    /// Total epochs verified by `verify_full_chain()`.
    pub verified_epochs: u64,
    /// Total batches verified by `verify_full_chain()`.
    pub verified_batches: u64,
    /// Cumulative corroborated events emitted across daemon lifetime.
    pub corroborated_events: u64,
    /// Cumulative shared-failure-domain events held across daemon lifetime.
    pub shared_domain_held_events: u64,
    /// Cumulative explicit coverage gaps emitted across daemon lifetime.
    pub coverage_gaps: u64,
    // Optional correlation with the signed alert. The original shutdown
    // digest still binds only storage and region quiescence.
    pub(crate) first_model_witness: Option<StandingModelWitness>,
    /// Verified root `QuiescenceProof` summary and storage flush summary.
    pub region_proof: RegionShutdownProof,
    /// Verified storage flush and chain verification summary.
    pub storage_summary: StorageShutdownSummary,
    /// Separately digested disposition of unstarted or indeterminate controls. This
    /// does not establish durable command recovery or completion of other controls.
    pub control_disposition: DaemonControlDisposition,
    /// Domain-separated canonical SHA-256 digest under [`DAEMON_SHUTDOWN_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl DaemonShutdownReport {
    /// Renders a deterministic non-secret JSON shutdown summary.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"schema\":\"fss.daemon_shutdown.v1\",\"site_id\":\"{}\",",
                "\"daemon_instance_id\":\"{}\",\"ticks_executed\":{},\"drain_duration_ms\":{},",
                "\"active_tasks\":{},\"leaked_obligations\":{},\"closed_regions\":{},",
                "\"head_commit_sequence\":{},\"history_root\":\"{}\",\"state_root\":\"{}\",",
                "\"verified_epochs\":{},\"verified_batches\":{},\"corroborated_events\":{},",
                "\"shared_domain_held_events\":{},\"coverage_gaps\":{},",
                "\"receipt_digest\":\"{}\",\"control_disposition\":{}{}}}"
            ),
            escape_json(&self.site_id),
            escape_json(&self.daemon_instance_id),
            self.ticks_executed,
            self.drain_duration_ms,
            self.active_tasks,
            self.leaked_obligations,
            self.closed_regions,
            self.head_commit_sequence,
            self.history_root.to_text(),
            self.state_root.to_text(),
            self.verified_epochs,
            self.verified_batches,
            self.corroborated_events,
            self.shared_domain_held_events,
            self.coverage_gaps,
            self.receipt_digest.to_text(),
            self.control_disposition.to_json(),
            self.first_model_witness
                .as_ref()
                .map_or_else(String::new, StandingModelWitness::json_field),
        )
    }
}

/// Process-local control ownership settled during shutdown. Successfully dispatched
/// controls are outside this receipt: dispatch alone never proves semantic completion.
/// This child receipt preserves the existing shutdown v1 digest encoding unchanged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonControlDisposition {
    /// Exact verified storage/region shutdown receipt this disposition accompanies.
    pub shutdown_receipt_digest: ContentDigest,
    /// Accepted operations cancelled before their subsystem began execution.
    pub cancelled_before_execution: Vec<OperationId>,
    /// Operations that may have changed state and require inspection or reconciliation.
    pub indeterminate: Vec<OperationId>,
    /// Canonical digest under the daemon control disposition domain.
    pub receipt_digest: ContentDigest,
}

pub(crate) fn operation_ids_json(operations: &[OperationId]) -> String {
    let ids = operations
        .iter()
        .map(|operation| format!("\"{}\"", escape_json(operation.as_str())))
        .collect::<Vec<_>>()
        .join(",");
    format!("[{ids}]")
}

impl DaemonControlDisposition {
    pub(crate) fn new(
        shutdown_receipt_digest: ContentDigest,
        mut cancelled_before_execution: Vec<OperationId>,
        mut indeterminate: Vec<OperationId>,
    ) -> Self {
        cancelled_before_execution.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        indeterminate.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        let receipt_digest = Self::compute_digest(
            shutdown_receipt_digest,
            &cancelled_before_execution,
            &indeterminate,
        );
        Self {
            shutdown_receipt_digest,
            cancelled_before_execution,
            indeterminate,
            receipt_digest,
        }
    }

    /// Checks the shutdown binding, canonical unique/disjoint ID lists, and digest.
    /// Verification does not claim these process-local records survived a crash.
    #[must_use]
    pub fn verify(&self, shutdown_receipt_digest: ContentDigest) -> bool {
        let strictly_ordered = |operations: &[OperationId]| {
            operations
                .windows(2)
                .all(|pair| pair[0].as_str() < pair[1].as_str())
        };
        if self.shutdown_receipt_digest != shutdown_receipt_digest
            || !strictly_ordered(&self.cancelled_before_execution)
            || !strictly_ordered(&self.indeterminate)
        {
            return false;
        }
        if self.cancelled_before_execution.iter().any(|operation| {
            self.indeterminate
                .binary_search_by(|other| other.as_str().cmp(operation.as_str()))
                .is_ok()
        }) {
            return false;
        }
        self.receipt_digest
            == Self::compute_digest(
                self.shutdown_receipt_digest,
                &self.cancelled_before_execution,
                &self.indeterminate,
            )
    }

    fn compute_digest(
        shutdown_receipt_digest: ContentDigest,
        cancelled_before_execution: &[OperationId],
        indeterminate: &[OperationId],
    ) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.canonical.v1");
        enc.text(DAEMON_CONTROL_DISPOSITION_DOMAIN);
        enc.digest(shutdown_receipt_digest);
        enc.u64(cancelled_before_execution.len() as u64);
        for operation in cancelled_before_execution {
            enc.text(operation.as_str());
        }
        enc.u64(indeterminate.len() as u64);
        for operation in indeterminate {
            enc.text(operation.as_str());
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Renders bounded operation IDs, terminal reasons, and the child proof identity.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"schema\":\"fss.daemon_control_disposition.v1\",\"durable\":false,",
                "\"shutdown_receipt_digest\":\"{}\",",
                "\"cancellation_reason\":\"shutdown_before_execution\",",
                "\"cancelled_before_execution\":{},\"indeterminate\":{},",
                "\"indeterminate_retry\":\"reconcile_before_retry\",",
                "\"receipt_digest\":\"{}\"}}"
            ),
            self.shutdown_receipt_digest.to_text(),
            operation_ids_json(&self.cancelled_before_execution),
            operation_ids_json(&self.indeterminate),
            self.receipt_digest.to_text(),
        )
    }
}

/// Read-only inspection view of one supervised camera's state and ring telemetry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CameraRuntimeView {
    /// Camera sensor identifier.
    pub sensor_id: SensorId,
    /// Current lifecycle state.
    pub state: SensorState,
    /// Active stream generation (`1`-based).
    pub stream_generation: u64,
    /// Active upstream sessions right now (`0` or `1`).
    pub active_sessions: u32,
    /// Peak concurrent upstream sessions observed (MUST be `<= 1`).
    pub peak_concurrent_sessions: u32,
    /// Cumulative upstream connections opened.
    pub total_connections: u64,
    /// Cumulative reconnect attempts.
    pub reconnects: u64,
    /// Cumulative frames committed to storage.
    pub frames_ingested: u64,
    /// Cumulative frames forwarded to perception.
    pub frames_decoded: u64,
    /// Current ring accounting stats.
    pub ring: RingStats,
    /// Optional visual-screen state; clear does not independently certify coverage.
    pub sensor_health: Option<CameraHealthStatus>,
}

/// Small source high-water retained even when the corresponding ring frame is shed.
#[derive(Clone)]
pub(crate) struct SourceFramePoint {
    pub(crate) stream_id: fss_core::StreamId,
    pub(crate) stream_generation: u64,
    pub(crate) sequence: u64,
    pub(crate) media_pts_ns: i128,
    pub(crate) received: fss_core::TimestampNs,
    pub(crate) capture: fss_core::CaptureInterval,
    pub(crate) digest: ContentDigest,
}

pub(crate) struct CameraSlot {
    pub(crate) entry: CameraManifestEntry,
    pub(crate) driver: Box<dyn SensorDriver>,
    pub(crate) ring: BoundedFrameRing<CameraFrame>,
    pub(crate) ingest_cursor: RingConsumerCursor,
    pub(crate) perception_cursor: RingConsumerCursor,
    pub(crate) preview_cursor: RingConsumerCursor,
    pub(crate) backoff: BackoffSchedule,
    pub(crate) state: SensorState,
    pub(crate) stream_generation: u64,
    // Source identity, sequence, and receive high-water for this generation, including
    // valid frames shed locally. Retention loss must never permit source identity replay.
    pub(crate) previous_frame: Option<SourceFramePoint>,
    // Contiguous admitted samples since the latest source or retention gap, capped at two.
    pub(crate) continuity_frames: u8,
    pub(crate) input_rate: crate::frame_rate::RecentFrameRate,
    pub(crate) health: Option<CameraHealth>,
    pub(crate) regime_monitor: crate::health::SensorRegimeMonitor,
    pub(crate) sender_clock: crate::source_clock::SenderClock,
    // Only the transition to the host clock consumes this sample. Explicit
    // virtual-clock ticks retain the caller's deterministic session origin.
    pub(crate) initial_connection_at: Option<Instant>,
    // Starts at session admission to bound idle acquisition and reject older frames.
    pub(crate) session_progress_ns: i128,
    // Actual receive time survives reconnects. None defers to durable liveness on restart.
    pub(crate) last_observation: Option<fss_core::TimestampNs>,
    pub(crate) next_reconnect_ns: i128,
    pub(crate) reconnects: u64,
    pub(crate) frames_ingested: u64,
    pub(crate) frames_decoded: u64,
    pub(crate) last_ingest_lag_ms: u64,
    pub(crate) active_gaps: u32,
    pub(crate) ingest_paused: bool,
    pub(crate) retention_blocked: bool,
    pub(crate) peak_concurrent_sessions: u32,
}

impl CameraSlot {
    /// Both pending holds cover the latest source observation. Seal their
    /// combined bounds before disconnect or reset discards either screen.
    pub(crate) fn open_health_window(&self) -> Option<fss_core::CaptureInterval> {
        let visual = self.health.as_ref().and_then(CameraHealth::open_hold);
        let clock = self.sender_clock.open_hold();
        match (visual, clock) {
            (Some(a), Some(b)) => Some(a.hull(b)),
            _ => visual.or(clock),
        }
    }

    pub(crate) fn has_sender_timestamps(&self) -> bool {
        matches!(
            self.entry.adapter,
            CameraAdapterKind::Rtsp | CameraAdapterKind::RtspHevc
        )
    }

    pub(crate) fn freshness_progress_ns(&self) -> i128 {
        if self.state == SensorState::Streaming && self.has_sender_timestamps() {
            self.sender_clock
                .progress_ns()
                .unwrap_or(self.session_progress_ns)
                .min(self.session_progress_ns)
        } else {
            self.session_progress_ns
        }
    }

    pub(crate) fn admits_sender_frame(&self, frame: &CameraFrame) -> bool {
        !self.has_sender_timestamps()
            || (self.state == SensorState::Streaming && self.sender_clock.admits_frame(frame))
    }

    pub(crate) fn input_fps_milli(&self, now_ns: i128) -> u32 {
        match self.state {
            SensorState::Connecting | SensorState::Streaming => self.input_rate.milli_fps(now_ns),
            SensorState::Stopped | SensorState::GapBackoff | SensorState::Draining => 0,
        }
    }
}

pub(crate) fn build_camera_health(
    tick_start: std::time::Instant,
    head: &StorageHeadSnapshot,
    sensors: &BTreeMap<SensorId, CameraSlot>,
    now_ns: i128,
) -> BTreeMap<String, crate::control::TimedCameraHealth> {
    sensors
        .iter()
        .map(|(id, slot)| {
            let camera_id = id.as_str().to_owned();
            let screen = slot.health.as_ref().map(|health| {
                let row = health.status();
                let findings = row
                    .findings
                    .iter()
                    .map(|f| f.as_str().to_owned())
                    .chain(row.optical_findings.iter().map(|f| f.as_str().to_owned()))
                    .collect();
                fss_ipc::VisualScreenSnapshot {
                    policy: row.policy.as_str().to_owned(),
                    state: row.state.as_str().to_owned(),
                    consecutive_clear_frames: row.consecutive_clear_frames,
                    findings,
                    refusal: row.refusal.map(str::to_owned),
                    observation_digest: row.observation_digest,
                }
            });
            let progress_ns =
                matches!(slot.state, SensorState::Connecting | SensorState::Streaming)
                    .then_some(slot.freshness_progress_ns());
            let freshness = crate::observation_freshness::ObservationFreshness::new(
                tick_start,
                now_ns,
                progress_ns,
                slot.entry.stall_timeout_ms,
            );
            let snapshot = fss_ipc::CameraHealthSnapshot {
                camera_id,
                assessed_at_ns: now_ns,
                head_commit_sequence: head.commit_sequence,
                stream_generation: slot.stream_generation,
                transport_state: slot.state.as_str().to_owned(),
                screen,
            };
            (
                id.as_str().to_owned(),
                crate::control::TimedCameraHealth {
                    snapshot,
                    freshness,
                },
            )
        })
        .collect()
}

pub(crate) fn build_control_status(
    head: &StorageHeadSnapshot,
    sensors: &BTreeMap<SensorId, CameraSlot>,
    now_ns: i128,
) -> ControlStatusSnapshot {
    let cameras = sensors
        .values()
        .map(|slot| {
            let stats = slot.ring.stats();
            CameraLiveStatus {
                camera_id: slot.entry.sensor_id.as_str().to_owned(),
                running: slot.state == SensorState::Streaming,
                fps_milli: slot.input_fps_milli(now_ns),
                reconnect_count: slot.reconnects,
                queue_depth: u32::try_from(stats.current_frames).unwrap_or(u32::MAX),
                frames_ingested: slot.frames_ingested,
            }
        })
        .collect();
    let pct = if head.ring_cap_bytes == 0 {
        0
    } else {
        let raw = (u128::from(head.ring_used_bytes) * 100) / u128::from(head.ring_cap_bytes);
        u8::try_from(raw.min(100)).unwrap_or(100)
    };
    ControlStatusSnapshot {
        head_commit_sequence: head.commit_sequence,
        history_root: head.history_root,
        state_root: head.state_root,
        cameras,
        ring: RingWatermarkStatus {
            used_bytes: head.ring_used_bytes,
            capacity_bytes: head.ring_cap_bytes,
            watermark_percent: pct,
        },
        scrub: head.scrub_status.clone(),
    }
}

pub(crate) const fn combined_pressure_label(
    cap: CapacityPressure,
    ring: ResourcePressure,
) -> &'static str {
    if matches!(cap, CapacityPressure::Critical) || matches!(ring, ResourcePressure::Critical) {
        "critical"
    } else if matches!(cap, CapacityPressure::Constrained)
        || matches!(ring, ResourcePressure::Constrained)
    {
        "constrained"
    } else if matches!(cap, CapacityPressure::Elevated)
        || matches!(ring, ResourcePressure::Elevated)
    {
        "elevated"
    } else {
        "nominal"
    }
}

pub(crate) fn compute_shutdown_digest(
    site_id: &str,
    instance_id: &str,
    ticks_executed: u64,
    storage: &StorageShutdownSummary,
    region: &RegionShutdownProof,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.canonical.v1");
    enc.text(DAEMON_SHUTDOWN_RECEIPT_DOMAIN);
    enc.text(site_id);
    enc.text(instance_id);
    enc.u64(ticks_executed);
    enc.u64(storage.head_commit_sequence);
    enc.digest(storage.history_root);
    enc.digest(storage.state_root);
    enc.u64(storage.verified_batches);
    enc.u64(region.active_tasks as u64);
    enc.u64(region.leaked_obligations as u64);
    ContentDigest::sha256(&enc.finish())
}

pub(crate) fn monotonic_wall_ns() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_700_000_000_000_000_000, |d| {
            i128::try_from(d.as_nanos()).unwrap_or(1_700_000_000_000_000_000)
        })
}
