#![forbid(unsafe_code)]
//! Strictly typed canonical IPC request and response envelopes (zero Serde).

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, DigestAlgorithm, ErrorId, EventId, OperationId,
};

pub use crate::control::{
    BoundedControlOp, ControlOperationState, DeltaEventSummary, IPC_DELTA_SUMMARY_DIGEST_DOMAIN,
    RetainedControlProgress, StreamEndReason,
};
pub use crate::handshake::{
    HandshakeAccepted, HandshakeRejected, HandshakeRequest, HandshakeResponse,
    IPC_HANDSHAKE_DIGEST_DOMAIN, MAX_DEPLOYMENT_ID_BYTES, MAX_REASON_BYTES,
};
pub use crate::status::{
    ActiveScrubStatus, CameraLiveStatus, CameraRetentionForecast, LiveDaemonStatus,
    MAX_CAMERA_ID_BYTES, MAX_CAMERAS_IN_STATUS, OldestRetentionWindow, RingWatermarkStatus,
};
use fss_runtime::effect_journal::EffectJournalPin;

use crate::control_outcome::ControlOutcomeReceipt;
use crate::notification_outbox::{NotificationOutboxPage, decode_event_id, validate_query};
use crate::observer::{ObserverStatusSnapshot, validate_reset_request, validate_sensor_id};
use crate::transport::MAX_REQUEST_PAYLOAD_BYTES;

/// Canonical digest domain for [`IpcRequest`].
pub const IPC_REQUEST_DIGEST_DOMAIN: &str = "fss.ipc.request.v1";

/// Canonical digest domain for [`IpcResponse`].
pub const IPC_RESPONSE_DIGEST_DOMAIN: &str = "fss.ipc.response.v1";

/// Maximum encoded delta batch bytes carried in [`IpcRequest::SubmitDeltaBatch`].
pub const MAX_DELTA_BATCH_WIRE_BYTES: usize = MAX_REQUEST_PAYLOAD_BYTES;

/// Maximum canonical summary bytes carried in a single [`IpcResponse::DeltaEvent`].
pub const MAX_DELTA_SUMMARY_BYTES: usize = 256 * 1024;

/// Strictly narrow, capability-scoped typed requests accepted over the local UDS channel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IpcRequest {
    /// Forward a canonical `EvidenceDeltaBatch` write to the owning single-writer daemon.
    SubmitDeltaBatch {
        /// Client-assigned correlation identifier.
        request_id: u64,
        /// Replay-safe idempotency digest.
        idempotency_key: ContentDigest,
        /// Canonical encoded `EvidenceDeltaBatch` payload bytes.
        batch_bytes: Vec<u8>,
        /// Optional operator approval digest when required by policy.
        approval_digest: Option<ContentDigest>,
    },
    /// Read one configured camera's acquisition and visual screen assessment.
    QueryCameraHealth {
        /// Client-assigned correlation identifier.
        request_id: u64,
        /// Configured camera identifier.
        camera_id: String,
    },
    /// Query the last assessed time-policy forecast for one configured camera.
    QueryRetentionForecast {
        /// Client-assigned correlation identifier.
        request_id: u64,
        /// Configured source identifier.
        camera_id: String,
    },
    /// Inspect the configured reload candidate without changing the active generation.
    PreviewManifestReload {
        /// Client-assigned correlation identifier.
        request_id: u64,
    },
    /// Read a bounded page of inert notification review references from the live owner.
    QueryNotificationOutbox {
        /// Client-assigned correlation identifier.
        request_id: u64,
        /// Maximum returned entries, in 1..=256.
        max_entries: u32,
        /// Exclusive lower event-ID bound; requires the previous page's exact head.
        after_event_id: Option<EventId>,
        /// Exact retained journal generation; a mismatch requires a fresh first page.
        expected_head: Option<EffectJournalPin>,
    },
    /// Read an inventory page with bounded historical standing counts.
    QueryNotificationAdmissions {
        /// Client-assigned correlation identifier.
        request_id: u64,
        /// Maximum returned entries, in 1..=256.
        max_entries: u32,
        /// Exclusive event cursor, pinned to the preceding head.
        after_event_id: Option<EventId>,
        /// Exact journal generation for continuation.
        expected_head: Option<EffectJournalPin>,
    },
    /// Query live semantic observer telemetry, budget rung, and optional bounded egress audit rows.
    QueryObserverStatus {
        /// Client-assigned correlation identifier.
        request_id: u64,
        /// Include bounded recent egress audit records in the response snapshot.
        include_audit: bool,
        /// Optional inclusive lower Unix-nanosecond filter for returned egress audit rows.
        since_unix_ns: Option<i128>,
    },
    /// Request teardown and epoch reset for one sensor's semantic observer session.
    ResetObserverSession {
        /// Client-assigned correlation identifier.
        request_id: u64,
        /// Stable configured sensor identifier to reset.
        sensor_id: String,
        /// Non-empty, non-secret operator or runtime reset reason.
        reason: String,
    },
    /// Query live supervisor telemetry and ledger head state.
    QueryLiveStatus {
        /// Client-assigned correlation identifier.
        request_id: u64,
        /// Include per-camera FPS, reconnect counts, and queue depths.
        include_cameras: bool,
        /// Include retention ring byte watermark and percentage.
        include_ring: bool,
    },
    /// Subscribe to committed deltas after `since_commit_seq`, bounded by `max_batch`.
    SubscribeDeltas {
        /// Client-assigned correlation identifier.
        request_id: u64,
        /// Exclusive lower bound commit sequence.
        since_commit_seq: u64,
        /// Maximum number of `DeltaEvent` frames to deliver in this batch.
        max_batch: u32,
    },
    /// Submit one closed-enum bounded supervisor control operation with explicit approval digest.
    SubmitBoundedControl {
        /// Client-assigned correlation identifier.
        request_id: u64,
        /// Strictly closed bounded control operation.
        op: BoundedControlOp,
        /// Optional target camera identifier (required for camera-scoped ops).
        target_camera_id: Option<String>,
        /// Explicit approval digest pinning the planned control action.
        approval_digest: ContentDigest,
    },
    /// Admit or inspect the exact durable request bound to a caller-assigned retry key.
    /// Repeating a key never queues or dispatches the original operation again.
    SubmitIdempotentControl {
        /// Client-assigned correlation identifier, independent of retry identity.
        request_id: u64,
        /// Nonzero SHA-256 key reused only for this exact intended action.
        idempotency_key: ContentDigest,
        /// Strictly closed bounded control operation.
        op: BoundedControlOp,
        /// Optional target camera identifier (required for camera-scoped ops).
        target_camera_id: Option<String>,
        /// Explicit approval digest pinning the planned control action.
        approval_digest: ContentDigest,
    },
    /// Cooperatively cancel an in-flight request by its target request identifier.
    CancelRequest {
        /// Identifier of the in-flight request to cancel.
        target_request_id: u64,
    },
}

impl IpcRequest {
    /// Returns the correlation identifier of this request.
    #[must_use]
    pub const fn request_id(&self) -> u64 {
        match self {
            Self::SubmitDeltaBatch { request_id, .. }
            | Self::QueryCameraHealth { request_id, .. }
            | Self::QueryRetentionForecast { request_id, .. }
            | Self::PreviewManifestReload { request_id }
            | Self::QueryLiveStatus { request_id, .. }
            | Self::QueryNotificationOutbox { request_id, .. }
            | Self::QueryNotificationAdmissions { request_id, .. }
            | Self::QueryObserverStatus { request_id, .. }
            | Self::ResetObserverSession { request_id, .. }
            | Self::SubscribeDeltas { request_id, .. }
            | Self::SubmitBoundedControl { request_id, .. }
            | Self::SubmitIdempotentControl { request_id, .. } => *request_id,
            Self::CancelRequest { target_request_id } => *target_request_id,
        }
    }

    /// Returns a stable operation label for JSONL tracing.
    #[must_use]
    pub const fn op_name(&self) -> &'static str {
        match self {
            Self::SubmitDeltaBatch { .. } => "submit_delta_batch",
            Self::QueryCameraHealth { .. } => "query_camera_health",
            Self::QueryRetentionForecast { .. } => "query_retention_forecast",
            Self::PreviewManifestReload { .. } => "preview_manifest_reload",
            Self::QueryLiveStatus { .. } => "query_live_status",
            Self::QueryNotificationOutbox { .. } => "query_notification_outbox",
            Self::QueryNotificationAdmissions { .. } => "query_notification_admissions",
            Self::QueryObserverStatus { .. } => "query_observer_status",
            Self::ResetObserverSession { .. } => "reset_observer_session",
            Self::SubscribeDeltas { .. } => "subscribe_deltas",
            Self::SubmitBoundedControl { .. } => "submit_bounded_control",
            Self::SubmitIdempotentControl { .. } => "submit_idempotent_control",
            Self::CancelRequest { .. } => "cancel_request",
        }
    }

    /// Computes the canonical domain-separated digest of this request.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        self.canonical_digest(IPC_REQUEST_DIGEST_DOMAIN)
    }
}

impl CanonicalEncode for IpcRequest {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self {
            Self::SubmitDeltaBatch {
                request_id,
                idempotency_key,
                batch_bytes,
                approval_digest,
            } => {
                encoder.tag(1);
                encoder.u64(*request_id);
                encoder.digest(*idempotency_key);
                encoder.bytes(batch_bytes);
                match approval_digest {
                    Some(digest) => {
                        encoder.bool(true);
                        encoder.digest(*digest);
                    }
                    None => encoder.bool(false),
                }
            }
            Self::QueryCameraHealth {
                request_id,
                camera_id,
            } => {
                encoder.tag(9);
                encoder.u64(*request_id);
                encoder.text(camera_id);
            }
            Self::QueryRetentionForecast {
                request_id,
                camera_id,
            } => {
                encoder.tag(6);
                encoder.u64(*request_id);
                encoder.text(camera_id);
            }
            Self::PreviewManifestReload { request_id } => {
                encoder.tag(8);
                encoder.u64(*request_id);
            }
            Self::QueryNotificationOutbox {
                request_id,
                max_entries,
                after_event_id,
                expected_head,
            }
            | Self::QueryNotificationAdmissions {
                request_id,
                max_entries,
                after_event_id,
                expected_head,
            } => {
                encoder.tag(
                    if matches!(self, Self::QueryNotificationAdmissions { .. }) {
                        13
                    } else {
                        10
                    },
                );
                encoder.u64(*request_id);
                encoder.u32(*max_entries);
                encoder.bool(after_event_id.is_some());
                if let Some(id) = after_event_id {
                    encoder.text(id.as_str());
                }
                encoder.bool(expected_head.is_some());
                if let Some(pin) = expected_head {
                    encoder.u64(pin.sequence);
                    encoder.digest(pin.root);
                }
            }
            Self::QueryObserverStatus {
                request_id,
                include_audit,
                since_unix_ns,
            } => {
                encoder.tag(11);
                encoder.u64(*request_id);
                encoder.bool(*include_audit);
                encoder.bool(since_unix_ns.is_some());
                if let Some(ts) = since_unix_ns {
                    encoder.i128(*ts);
                }
            }
            Self::ResetObserverSession {
                request_id,
                sensor_id,
                reason,
            } => {
                encoder.tag(12);
                encoder.u64(*request_id);
                encoder.text(sensor_id);
                encoder.text(reason);
            }
            Self::QueryLiveStatus {
                request_id,
                include_cameras,
                include_ring,
            } => {
                encoder.tag(2);
                encoder.u64(*request_id);
                encoder.bool(*include_cameras);
                encoder.bool(*include_ring);
            }
            Self::SubscribeDeltas {
                request_id,
                since_commit_seq,
                max_batch,
            } => {
                encoder.tag(3);
                encoder.u64(*request_id);
                encoder.u64(*since_commit_seq);
                encoder.u32(*max_batch);
            }
            Self::SubmitBoundedControl {
                request_id,
                op,
                target_camera_id,
                approval_digest,
            } => {
                encoder.tag(4);
                encoder.u64(*request_id);
                op.encode_canonical(encoder);
                match target_camera_id {
                    Some(cam) => {
                        encoder.bool(true);
                        encoder.text(cam);
                    }
                    None => encoder.bool(false),
                }
                encoder.digest(*approval_digest);
            }
            Self::SubmitIdempotentControl {
                request_id,
                idempotency_key,
                op,
                target_camera_id,
                approval_digest,
            } => {
                encoder.tag(7);
                encoder.u64(*request_id);
                encoder.digest(*idempotency_key);
                op.encode_canonical(encoder);
                encoder.bool(target_camera_id.is_some());
                if let Some(camera) = target_camera_id {
                    encoder.text(camera);
                }
                encoder.digest(*approval_digest);
            }
            Self::CancelRequest { target_request_id } => {
                encoder.tag(5);
                encoder.u64(*target_request_id);
            }
        }
    }
    fn try_canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        // Core digest bytes do not carry the process-local laboratory marker.
        // Validate it before checked serialization can erase that distinction.
        if let Self::SubmitIdempotentControl {
            idempotency_key, ..
        } = self
            && (idempotency_key.algorithm() != DigestAlgorithm::Sha256
                || idempotency_key.is_laboratory()
                || idempotency_key.bytes() == [0; 32])
        {
            return Err(ContractError::InvalidDigest);
        }
        if let Self::QueryNotificationOutbox {
            max_entries,
            after_event_id,
            expected_head,
            ..
        }
        | Self::QueryNotificationAdmissions {
            max_entries,
            after_event_id,
            expected_head,
            ..
        } = self
        {
            validate_query(*max_entries, after_event_id.as_ref(), *expected_head)?;
        }
        if let Self::ResetObserverSession {
            sensor_id, reason, ..
        } = self
        {
            validate_reset_request(sensor_id, reason)?;
        }
        let mut encoder = CanonicalEncoder::new();
        self.encode_canonical(&mut encoder);
        encoder.finish_checked()
    }
}

impl CanonicalDecode for IpcRequest {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match decoder.tag()? {
            1 => {
                let request_id = decoder.u64()?;
                let idempotency_key = decoder.digest()?;
                let raw_batch = decoder.bytes()?;
                if raw_batch.len() > MAX_DELTA_BATCH_WIRE_BYTES {
                    return Err(ContractError::InvalidDigest);
                }
                let approval_digest = if decoder.bool()? {
                    Some(decoder.digest()?)
                } else {
                    None
                };
                Ok(Self::SubmitDeltaBatch {
                    request_id,
                    idempotency_key,
                    batch_bytes: raw_batch.to_vec(),
                    approval_digest,
                })
            }
            tag @ (6 | 9) => {
                let request_id = decoder.u64()?;
                let camera_id = decoder.text()?;
                if camera_id.is_empty() || camera_id.len() > MAX_CAMERA_ID_BYTES {
                    return Err(ContractError::InvalidIdentifier);
                }
                let camera_id = camera_id.to_owned();
                Ok(if tag == 9 {
                    Self::QueryCameraHealth {
                        request_id,
                        camera_id,
                    }
                } else {
                    Self::QueryRetentionForecast {
                        request_id,
                        camera_id,
                    }
                })
            }
            8 => Ok(Self::PreviewManifestReload {
                request_id: decoder.u64()?,
            }),
            tag @ (10 | 13) => {
                let request_id = decoder.u64()?;
                let max_entries = decoder.u32()?;
                let after_event_id = if decoder.bool()? {
                    Some(decode_event_id(decoder)?)
                } else {
                    None
                };
                let expected_head = if decoder.bool()? {
                    Some(EffectJournalPin {
                        sequence: decoder.u64()?,
                        root: decoder.digest()?,
                    })
                } else {
                    None
                };
                validate_query(max_entries, after_event_id.as_ref(), expected_head)?;
                if tag == 13 {
                    return Ok(Self::QueryNotificationAdmissions {
                        request_id,
                        max_entries,
                        after_event_id,
                        expected_head,
                    });
                }
                Ok(Self::QueryNotificationOutbox {
                    request_id,
                    max_entries,
                    after_event_id,
                    expected_head,
                })
            }
            11 => {
                let request_id = decoder.u64()?;
                let include_audit = decoder.bool()?;
                let since_unix_ns = if decoder.bool()? {
                    Some(decoder.i128()?)
                } else {
                    None
                };
                Ok(Self::QueryObserverStatus {
                    request_id,
                    include_audit,
                    since_unix_ns,
                })
            }
            12 => {
                let request_id = decoder.u64()?;
                let sensor_id = decoder.text()?;
                validate_sensor_id(sensor_id)?;
                let reason = decoder.text()?;
                validate_reset_request(sensor_id, reason)?;
                Ok(Self::ResetObserverSession {
                    request_id,
                    sensor_id: sensor_id.to_owned(),
                    reason: reason.to_owned(),
                })
            }
            2 => Ok(Self::QueryLiveStatus {
                request_id: decoder.u64()?,
                include_cameras: decoder.bool()?,
                include_ring: decoder.bool()?,
            }),
            3 => Ok(Self::SubscribeDeltas {
                request_id: decoder.u64()?,
                since_commit_seq: decoder.u64()?,
                max_batch: decoder.u32()?,
            }),
            tag @ (4 | 7) => {
                let request_id = decoder.u64()?;
                let idempotency_key = if tag == 7 {
                    let key = decoder.digest()?;
                    if key.algorithm() != DigestAlgorithm::Sha256
                        || key.is_laboratory()
                        || key.bytes() == [0; 32]
                    {
                        return Err(ContractError::InvalidDigest);
                    }
                    Some(key)
                } else {
                    None
                };
                let op = BoundedControlOp::decode_canonical(decoder)?;
                let target_camera_id = if decoder.bool()? {
                    let cam = decoder.text()?.to_owned();
                    if cam.is_empty() || cam.len() > MAX_CAMERA_ID_BYTES {
                        return Err(ContractError::InvalidIdentifier);
                    }
                    Some(cam)
                } else {
                    None
                };
                let approval_digest = decoder.digest()?;
                Ok(match idempotency_key {
                    Some(idempotency_key) => Self::SubmitIdempotentControl {
                        request_id,
                        idempotency_key,
                        op,
                        target_camera_id,
                        approval_digest,
                    },
                    None => Self::SubmitBoundedControl {
                        request_id,
                        op,
                        target_camera_id,
                        approval_digest,
                    },
                })
            }
            5 => Ok(Self::CancelRequest {
                target_request_id: decoder.u64()?,
            }),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Strictly typed responses emitted by the local daemon over the UDS channel.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum IpcResponse {
    /// Confirms root-last commit of a forwarded `EvidenceDeltaBatch`.
    DeltaBatchCommitted {
        /// Correlated client request identifier.
        request_id: u64,
        /// Monotonic authoritative commit sequence assigned by the ledger.
        commit_sequence: u64,
        /// Updated canonical history root digest.
        history_root: ContentDigest,
        /// Updated canonical state root digest.
        state_root: ContentDigest,
    },
    /// Returns the requested camera's acquisition and visual screen assessment.
    CameraHealth {
        /// Correlated client request identifier.
        request_id: u64,
        /// Latest published assessment.
        snapshot: crate::CameraHealthSnapshot,
    },
    /// Returns the requested camera's retention assessment.
    RetentionForecast {
        /// Correlated client request identifier.
        request_id: u64,
        /// Latest published assessment for this camera.
        forecast: CameraRetentionForecast,
    },
    /// Binds an inspected candidate to the exact active generation and deployment.
    /// This is read-only preparation, not admission or activation.
    ManifestReloadPreview {
        /// Correlated client request identifier.
        request_id: u64,
        /// Canonical generation currently active in the supervisor.
        active_manifest_digest: ContentDigest,
        /// Canonical generation read from the configured bounded manifest source.
        candidate_manifest_digest: ContentDigest,
        /// Exact approval required with a durable retry key for reload admission.
        approval_digest: ContentDigest,
    },
    /// Returns one retained, ordered notification review page without effect authority.
    NotificationOutbox {
        /// Correlated client request identifier.
        request_id: u64,
        /// Bounded retained observations and canonical recovery progress.
        page: NotificationOutboxPage,
    },
    /// Pinned live review page including latest standing admission counts.
    NotificationAdmissions {
        /// Echo of the client's query identifier.
        request_id: u64,
        /// Bounded status-only projection.
        page: crate::NotificationAdmissionPage,
    },
    /// Returns live semantic observer telemetry and optional bounded egress audit rows.
    ObserverStatus(ObserverStatusSnapshot),
    /// Confirms teardown and epoch advancement for a sensor's semantic observer session.
    ObserverResetAccepted {
        /// Correlated client request identifier.
        request_id: u64,
        /// Reset sensor identifier.
        sensor_id: String,
        /// Updated monotonic privacy-mask epoch.
        new_mask_epoch: u64,
        /// Updated monotonic semantic observer memory epoch.
        new_memory_epoch: u64,
    },
    /// Returns live daemon telemetry for `QueryLiveStatus`.
    LiveStatus(LiveDaemonStatus),
    /// Emits one committed delta event inside a `SubscribeDeltas` stream.
    DeltaEvent {
        /// Correlated subscription request identifier.
        request_id: u64,
        /// Commit sequence of the delivered delta.
        commit_sequence: u64,
        /// Content digest of the committed delta batch.
        delta_digest: ContentDigest,
        /// Canonical summary bytes (for example, an encoded [`DeltaEventSummary`]).
        summary_canonical: Vec<u8>,
    },
    /// Marks the deterministic end of a `SubscribeDeltas` stream.
    StreamEnd {
        /// Correlated subscription request identifier.
        request_id: u64,
        /// Terminal reason closing the stream.
        reason: StreamEndReason,
    },
    /// Confirms admission of a bounded control operation.
    ControlAccepted {
        /// Correlated client request identifier.
        request_id: u64,
        /// Stable operation identifier assigned by the supervisor.
        operation_id: OperationId,
        /// Current lifecycle state of the admitted operation.
        state: ControlOperationState,
    },
    /// Returns the original operation's retained boundary without admitting new work.
    ControlReplayed {
        /// Correlated retry request identifier; independent of the original correlation.
        request_id: u64,
        /// Stable identity assigned when the original request was durably admitted.
        operation_id: OperationId,
        /// Most recent retained execution boundary, not a semantic completion claim.
        progress: RetainedControlProgress,
        /// The operation predates this daemon owner and remains inert after recovery.
        recovered: bool,
    },
    /// Returns an immutable original-owner observation without admitting new work.
    /// Uses an additive wire tag; legacy replay receipts retain their exact encoding.
    ControlReplayedWithOutcome {
        /// Correlated retry request identifier.
        request_id: u64,
        /// Original stable operation identity.
        operation_id: OperationId,
        /// Retained execution boundary, separate from the postcondition.
        progress: RetainedControlProgress,
        /// True for inert history restored by a later daemon owner.
        recovered: bool,
        /// Historical readback retained by the executing owner.
        outcome: ControlOutcomeReceipt,
    },
    /// Confirms cooperative cancellation of a request.
    Cancelled {
        /// Cancelled request identifier.
        request_id: u64,
    },
    /// Typed fail-closed refusal carrying a stable `ERR-...-NNN` error identity.
    Refused {
        /// Correlated client request identifier.
        request_id: u64,
        /// Stable machine-readable error identity.
        error_id: ErrorId,
        /// Non-secret diagnostic explanation.
        reason: String,
        /// Whether retry may succeed after backoff or state refresh.
        retryable: bool,
    },
}

impl IpcResponse {
    /// Returns the correlation identifier of this response.
    #[must_use]
    pub const fn request_id(&self) -> u64 {
        match self {
            Self::DeltaBatchCommitted { request_id, .. }
            | Self::DeltaEvent { request_id, .. }
            | Self::StreamEnd { request_id, .. }
            | Self::ControlAccepted { request_id, .. }
            | Self::ControlReplayed { request_id, .. }
            | Self::ControlReplayedWithOutcome { request_id, .. }
            | Self::Cancelled { request_id }
            | Self::CameraHealth { request_id, .. }
            | Self::RetentionForecast { request_id, .. }
            | Self::ManifestReloadPreview { request_id, .. }
            | Self::NotificationOutbox { request_id, .. }
            | Self::NotificationAdmissions { request_id, .. }
            | Self::ObserverResetAccepted { request_id, .. }
            | Self::Refused { request_id, .. } => *request_id,
            Self::LiveStatus(status) => status.request_id,
            Self::ObserverStatus(status) => status.request_id,
        }
    }

    /// Computes the canonical domain-separated digest of this response.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        self.canonical_digest(IPC_RESPONSE_DIGEST_DOMAIN)
    }
}

impl CanonicalEncode for IpcResponse {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self {
            Self::DeltaBatchCommitted {
                request_id,
                commit_sequence,
                history_root,
                state_root,
            } => {
                encoder.tag(1);
                encoder.u64(*request_id);
                encoder.u64(*commit_sequence);
                encoder.digest(*history_root);
                encoder.digest(*state_root);
            }
            Self::CameraHealth {
                request_id,
                snapshot,
            } => {
                encoder.tag(12);
                encoder.u64(*request_id);
                snapshot.encode_canonical(encoder);
            }
            Self::RetentionForecast {
                request_id,
                forecast,
            } => {
                encoder.tag(8);
                encoder.u64(*request_id);
                forecast.encode_canonical(encoder);
            }
            Self::ManifestReloadPreview {
                request_id,
                active_manifest_digest,
                candidate_manifest_digest,
                approval_digest,
            } => {
                encoder.tag(10);
                encoder.u64(*request_id);
                encoder.digest(*active_manifest_digest);
                encoder.digest(*candidate_manifest_digest);
                encoder.digest(*approval_digest);
            }
            Self::NotificationOutbox { request_id, page } => {
                encoder.tag(13);
                encoder.u64(*request_id);
                page.encode_canonical(encoder);
            }
            Self::NotificationAdmissions { request_id, page } => {
                encoder.tag(16);
                encoder.u64(*request_id);
                page.encode_canonical(encoder);
            }
            Self::ObserverStatus(status) => {
                encoder.tag(14);
                status.encode_canonical(encoder);
            }
            Self::ObserverResetAccepted {
                request_id,
                sensor_id,
                new_mask_epoch,
                new_memory_epoch,
            } => {
                encoder.tag(15);
                encoder.u64(*request_id);
                encoder.text(sensor_id);
                encoder.u64(*new_mask_epoch);
                encoder.u64(*new_memory_epoch);
            }
            Self::LiveStatus(status) => {
                encoder.tag(2);
                status.encode_canonical(encoder);
            }
            Self::DeltaEvent {
                request_id,
                commit_sequence,
                delta_digest,
                summary_canonical,
            } => {
                encoder.tag(3);
                encoder.u64(*request_id);
                encoder.u64(*commit_sequence);
                encoder.digest(*delta_digest);
                encoder.bytes(summary_canonical);
            }
            Self::StreamEnd { request_id, reason } => {
                encoder.tag(4);
                encoder.u64(*request_id);
                reason.encode_canonical(encoder);
            }
            Self::ControlAccepted {
                request_id,
                operation_id,
                state,
            } => {
                encoder.tag(5);
                encoder.u64(*request_id);
                operation_id.encode_canonical(encoder);
                state.encode_canonical(encoder);
            }
            Self::ControlReplayed {
                request_id,
                operation_id,
                progress,
                recovered,
            } => {
                encoder.tag(9);
                encoder.u64(*request_id);
                operation_id.encode_canonical(encoder);
                progress.encode_canonical(encoder);
                encoder.bool(*recovered);
            }
            Self::ControlReplayedWithOutcome {
                request_id,
                operation_id,
                progress,
                recovered,
                outcome,
            } => {
                encoder.tag(11);
                encoder.u64(*request_id);
                operation_id.encode_canonical(encoder);
                progress.encode_canonical(encoder);
                encoder.bool(*recovered);
                outcome.encode_canonical(encoder);
            }
            Self::Cancelled { request_id } => {
                encoder.tag(6);
                encoder.u64(*request_id);
            }
            Self::Refused {
                request_id,
                error_id,
                reason,
                retryable,
            } => {
                encoder.tag(7);
                encoder.u64(*request_id);
                error_id.encode_canonical(encoder);
                encoder.text(reason);
                encoder.bool(*retryable);
            }
        }
    }

    fn try_canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        match self {
            Self::ControlReplayedWithOutcome {
                operation_id,
                progress,
                outcome,
                ..
            } => {
                validate_outcome_replay(operation_id, *progress, outcome)?;
            }
            Self::ObserverStatus(status) => {
                status.validate()?;
            }
            Self::NotificationOutbox { page, .. } => page.validate()?,
            Self::NotificationAdmissions { page, .. } => page.validate()?,
            Self::ObserverResetAccepted { sensor_id, .. } => {
                validate_sensor_id(sensor_id)?;
            }
            _ => {}
        }
        let mut encoder = CanonicalEncoder::new();
        self.encode_canonical(&mut encoder);
        encoder.finish_checked()
    }
}

impl CanonicalDecode for IpcResponse {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match decoder.tag()? {
            1 => Ok(Self::DeltaBatchCommitted {
                request_id: decoder.u64()?,
                commit_sequence: decoder.u64()?,
                history_root: decoder.digest()?,
                state_root: decoder.digest()?,
            }),
            12 => Ok(Self::CameraHealth {
                request_id: decoder.u64()?,
                snapshot: crate::CameraHealthSnapshot::decode_canonical(decoder)?,
            }),
            8 => Ok(Self::RetentionForecast {
                request_id: decoder.u64()?,
                forecast: CameraRetentionForecast::decode_canonical(decoder)?,
            }),
            10 => Ok(Self::ManifestReloadPreview {
                request_id: decoder.u64()?,
                active_manifest_digest: decoder.digest()?,
                candidate_manifest_digest: decoder.digest()?,
                approval_digest: decoder.digest()?,
            }),
            13 => Ok(Self::NotificationOutbox {
                request_id: decoder.u64()?,
                page: NotificationOutboxPage::decode_canonical(decoder)?,
            }),
            16 => Ok(Self::NotificationAdmissions {
                request_id: decoder.u64()?,
                page: crate::NotificationAdmissionPage::decode_canonical(decoder)?,
            }),
            14 => Ok(Self::ObserverStatus(
                ObserverStatusSnapshot::decode_canonical(decoder)?,
            )),
            15 => {
                let request_id = decoder.u64()?;
                let sensor_id = decoder.text()?;
                validate_sensor_id(sensor_id)?;
                Ok(Self::ObserverResetAccepted {
                    request_id,
                    sensor_id: sensor_id.to_owned(),
                    new_mask_epoch: decoder.u64()?,
                    new_memory_epoch: decoder.u64()?,
                })
            }
            2 => Ok(Self::LiveStatus(LiveDaemonStatus::decode_canonical(
                decoder,
            )?)),
            3 => {
                let request_id = decoder.u64()?;
                let commit_sequence = decoder.u64()?;
                let delta_digest = decoder.digest()?;
                let summary_bytes = decoder.bytes()?;
                if summary_bytes.len() > MAX_DELTA_SUMMARY_BYTES {
                    return Err(ContractError::InvalidDigest);
                }
                Ok(Self::DeltaEvent {
                    request_id,
                    commit_sequence,
                    delta_digest,
                    summary_canonical: summary_bytes.to_vec(),
                })
            }
            4 => Ok(Self::StreamEnd {
                request_id: decoder.u64()?,
                reason: StreamEndReason::decode_canonical(decoder)?,
            }),
            5 => Ok(Self::ControlAccepted {
                request_id: decoder.u64()?,
                operation_id: OperationId::decode_canonical(decoder)?,
                state: ControlOperationState::decode_canonical(decoder)?,
            }),
            9 => Ok(Self::ControlReplayed {
                request_id: decoder.u64()?,
                operation_id: OperationId::decode_canonical(decoder)?,
                progress: RetainedControlProgress::decode_canonical(decoder)?,
                recovered: decoder.bool()?,
            }),
            11 => {
                let request_id = decoder.u64()?;
                let operation_id = OperationId::decode_canonical(decoder)?;
                let progress = RetainedControlProgress::decode_canonical(decoder)?;
                let recovered = decoder.bool()?;
                let outcome = ControlOutcomeReceipt::decode_canonical(decoder)?;
                validate_outcome_replay(&operation_id, progress, &outcome)?;
                Ok(Self::ControlReplayedWithOutcome {
                    request_id,
                    operation_id,
                    progress,
                    recovered,
                    outcome,
                })
            }
            6 => Ok(Self::Cancelled {
                request_id: decoder.u64()?,
            }),
            7 => {
                let request_id = decoder.u64()?;
                let error_id = ErrorId::decode_canonical(decoder)?;
                let reason = decoder.text()?.to_owned();
                if reason.len() > MAX_REASON_BYTES {
                    return Err(ContractError::InvalidIdentifier);
                }
                let retryable = decoder.bool()?;
                Ok(Self::Refused {
                    request_id,
                    error_id,
                    reason,
                    retryable,
                })
            }
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

fn validate_outcome_replay(
    operation_id: &OperationId,
    progress: RetainedControlProgress,
    outcome: &ControlOutcomeReceipt,
) -> Result<(), ContractError> {
    outcome.validate()?;
    if &outcome.operation_id != operation_id
        || !matches!(
            progress,
            RetainedControlProgress::DispatchStarted | RetainedControlProgress::SubsystemReturned
        )
    {
        return Err(ContractError::InvalidIdentifier);
    }
    Ok(())
}
