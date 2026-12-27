#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable, clippy::disallowed_methods))]
//! Always-on Asupersync-owned multi-camera supervisor (`fss-daemon` / `fss site run`).
//!
//! Semantic plane: `"authority"`.

pub mod calibration;
/// Typed 5-layer configuration resolution, startup equivalence, and redacted explanation (`RC-28`).
pub mod config_explain;
pub mod control;
mod control_client;
pub mod deployment_backup;
mod diagnostic;
pub mod error;
mod frame_rate;
pub mod health;
/// Opt-in, strictly outbound read-only Home Assistant state publisher (`RC-08`).
pub mod home_assistant;
/// Live daemon DBSP Z-set search & operational memory maintenance (`RC-92`, `RC-T85`).
pub mod live_search;
pub mod manifest;
mod manifest_parse;
mod manifest_reload;
/// Read-only loopback Prometheus `/metrics` (`0.0.4`) HTTP exporter (`RC-08`).
pub mod metrics;
pub mod notification_delivery;
pub mod notification_outbox;
mod observation_freshness;
pub mod observer_manifest;
pub mod observer_supervisor;
pub mod perception;
pub mod regions;
/// Opt-in mutually authenticated pure-Rust RFC 8446 TLS 1.3 remote `fss/1` + MCP transport (`RC-96`, `RC-T89`).
pub mod remote_agent;
pub mod ring;
pub mod sensor;
mod sensor_network;
mod sensor_synthetic;
/// Cross-platform service and daemon lifecycle management (`DOC-019`).
pub mod service_lifecycle;
mod source_clock;
pub mod standing_alerts;
pub mod storage;
mod storage_types;
pub mod supervisor;
mod supervisor_notifications;
mod supervisor_tick;
mod supervisor_types;
pub mod telemetry;
/// Live `BTI-008` `fss-twin` monitored cross-camera handoff supervisor (`RC-11` / `GATE-070`).
pub mod twin_handoff;

pub use calibration::DetectorCalibrationProfile;
pub use control::{
    ControlPlaneServer, ControlPlaneShared, ControlStatusSnapshot,
    DAEMON_RUNTIME_DESCRIPTOR_DOMAIN, DAEMON_RUNTIME_DESCRIPTOR_SCHEMA,
    DAEMON_RUNTIME_META_FILENAME, DAEMON_SHUTDOWN_APPROVAL_DOMAIN, DAEMON_STOP_TARGET,
    DaemonRuntimeDescriptor, ForwardBatchReceipt, ForwardBatchWriter, PendingControlCommand,
    control_op_approval_digest, daemon_stop_approval_digest, query_camera_health,
    query_camera_retention_forecast, query_live_daemon_status, request_live_daemon_stop,
};
pub use control_client::{query_live_notification_admissions, query_live_notification_outbox};
pub use error::{
    DaemonError, ERR_DAEMON_CONTROL_APPROVAL_001, ERR_DAEMON_IO_001, ERR_DAEMON_IPC_001,
    ERR_DAEMON_MANIFEST_INVALID_001, ERR_DAEMON_PERCEPTION_001, ERR_DAEMON_REGION_ERROR_001,
    ERR_DAEMON_SECRET_IN_MANIFEST_001, ERR_DAEMON_SHUTDOWN_001, ERR_DAEMON_STORAGE_001,
    ERR_DAEMON_UNKNOWN_CAMERA_001, ERR_DAEMON_VAULT_001,
};
pub use fss_reference::ingest::privacy_mask::{
    ColorimetrySpec, MaskEpochGuard, MaskedFrameMetadata, MaskedFramePushOutcome, MaskedFrameRing,
    MaskedFrameView, SealedRawFrame,
};
pub use health::{
    CameraHealthStatus, RegimeShiftEvent, SENSOR_HEALTH_CLEAR_FRAMES, SensorHealthPolicy,
    SensorHealthState, SensorRegimeKind, SensorRegimeMonitor,
};
pub use home_assistant::{
    DEFAULT_HA_PUBLISH_TIMEOUT, HomeAssistantConfig, HomeAssistantEntityState, HomeAssistantError,
    HomeAssistantPublishReceipt, HomeAssistantPublisher, HomeAssistantTransport,
};
pub use manifest::{
    CameraAdapterKind, CameraManifestEntry, DAEMON_SITE_MANIFEST_DOMAIN, DEFAULT_CAMERA_DIMENSIONS,
    DEFAULT_GOP_FRAMES, DEFAULT_RECONNECT_MAX_MS, DEFAULT_RECONNECT_MIN_MS, DEFAULT_RETAIN_HOT_NS,
    DEFAULT_RING_MAX_BYTES, DEFAULT_RING_MAX_FRAMES, DEFAULT_SCRUB_BUDGET_BYTES_PER_TICK,
    DEFAULT_SITE_RING_CAP_BYTES, DEFAULT_STALL_TIMEOUT_MS, ManifestHomography,
    SITE_MANIFEST_SCHEMA, SITE_MANIFEST_V2_SCHEMA, SiteManifest, SiteTopologyManifest,
    reject_secret_in_endpoint,
};
pub use metrics::{
    CameraOpticalMetrics, DEFAULT_METRICS_SOCKET_TIMEOUT, MAX_METRICS_HTTP_REQUEST_BYTES,
    MetricsSnapshot, MetricsStore, PrometheusMetricsConfig, PrometheusMetricsError,
    PrometheusMetricsServer, escape_prometheus_label, read_process_rss_bytes,
    render_prometheus_text,
};
pub use perception::{
    CoverageTopologyFault, CoverageTopologyInvalidation, CoverageTopologyReadState,
    DEFAULT_MAX_TOPOLOGY_OBSERVATIONS, LiveCoverageTopologySnapshot, LiveCoverageTopologyTracker,
    MotionSamplingPolicy, PerceptionConfig, PerceptionEngine, PerceptionSamplingReceipt,
    PerceptionTickOutcome,
};
pub use regions::{
    AffineObligationToken, DaemonRegionTree, Prepared, RegionShutdownProof, Revalidated,
    SensorRegionDrainReceipt, SettledObligation,
};
pub use ring::{
    BoundedFrameRing, ConsumerLagGap, RingConsumerCursor, RingMetered, RingPushOutcome, RingStats,
};
pub use sensor::{
    BackoffSchedule, CameraFrame, DAEMON_BACKOFF_JITTER_DOMAIN, NetworkAdapterDriver,
    SensorDisconnectReason, SensorDriver, SensorDriverEvent, SensorState, SyntheticCameraControl,
    SyntheticCameraDriver, SyntheticDetectionHint, SyntheticFrameSpec, default_driver_for_camera,
    draw_rect_luma,
};
pub use sensor_network::onvif_network::{
    DEFAULT_ONVIF_SOAP_TIMEOUT, OnvifLiveError, OnvifLivePtzController, OnvifMediaDiscoveryResult,
    OnvifSoapTransport, OnvifVendorClaimedEvent, discover_onvif_media_stream, execute_onvif_soap,
    poll_onvif_pullpoint_vendor_events,
};
pub use sensor_network::tutk_network::{TutkEnrollmentConfig, TutkVerifiedFirmwareIdentity};
pub use sensor_network::tuya_network::{
    ERR_TUYA_DISCONNECTED_001, ERR_TUYA_QUARANTINED_001, MAX_TUYA_WIRE_FRAME_BYTES,
    TuyaCoverageGapReceipt, TuyaDaemonDriver, TuyaDaemonError, TuyaEnrollmentConfig,
    TuyaLoopbackSimServer, TuyaSessionHealth, TuyaTelemetryObservation,
};
pub use sensor_network::unifi_network::{UniFiBootstrapOutcome, bootstrap_unifi_protect_https};
pub use sensor_network::uvc_v4l2_handoff::{
    UvcSupervisionConfig, open_live_v4l2_supervision_session,
};
pub use standing_alerts::{
    AlertPolicyBasis, DAEMON_STANDING_ALERT_RULE_DOMAIN, FeedbackActionPayload,
    SINGLE_SENSOR_ALERT_PREFIX, StandingAlertDecision, StandingAlertEngine, StandingAlertIntent,
    StandingAlertRule, StandingDeliveryOutcome, SuppressionReason, compute_retry_delay_ns,
    dispatch_standing_alert_webhook,
};
pub use storage::{
    ATP_ARCHIVE_TLS_ALPN, ATP_OP_COMMIT_ROOT, ATP_OP_DELETE_OBJECT, ATP_OP_GET_CHUNK,
    ATP_OP_GET_SYMBOLS, ATP_OP_POR_CHALLENGE, ATP_OP_PUT_CHUNK, ATP_OP_PUT_SYMBOL,
    AtpArchiveReplicationCoordinator, MaintenanceTickReport, StorageCommitReceipt, StorageEngine,
    StorageHeadSnapshot, StorageShutdownSummary, read_atp_frame, write_atp_frame,
};
pub use supervisor::{
    CameraRuntimeView, DAEMON_CONTROL_DISPOSITION_DOMAIN, DAEMON_SHUTDOWN_RECEIPT_DOMAIN,
    DaemonControlDisposition, DaemonShutdownReport, DaemonStartConfig, DaemonSupervisor,
    TickReport,
};
pub use supervisor_notifications::NotificationOutboxStatus;
pub use telemetry::{
    DaemonTelemetrySnapshot, FlightRecordEntry, HindsightFlightRecorder,
    MAX_FLIGHT_RECORDER_ENTRIES, SensorTelemetryRecord, escape_json, render_camera_health,
    render_live_status_json, render_live_status_text, render_stop_accepted_json,
};
