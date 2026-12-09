#![forbid(unsafe_code)]
//! Bounded semantic observer status and egress-audit IPC payload types (zero Serde).

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, is_forbidden_control_or_format, validate_id,
};

use crate::status::MAX_CAMERA_ID_BYTES;

/// Stable capability identifier required to reset a live semantic observer session.
pub const CAP_AGENT_CAMERA_CONTROL: &str = "CAP-AGENT-CAMERA-CONTROL-001";

/// Stable error identifier emitted when semantic observer monetary budget or egress quota is exhausted.
pub const ERR_OBSERVER_BUDGET_EXCEEDED_001: &str = "ERR-OBSERVER-BUDGET-EXCEEDED-001";

/// Maximum per-camera observer status snapshots permitted inside one [`ObserverStatusSnapshot`].
pub const MAX_IPC_OBSERVER_CAMERAS: usize = 256;

/// Maximum egress audit records permitted inside one [`ObserverStatusSnapshot`].
pub const MAX_IPC_OBSERVER_AUDIT_RECORDS: usize = 256;

/// Maximum byte length of an observer session reset reason string on the wire.
pub const MAX_IPC_OBSERVER_REASON_BYTES: usize = 256;

/// Maximum byte length of identifier and status label fields on observer IPC payloads.
pub const MAX_IPC_OBSERVER_ID_BYTES: usize = MAX_CAMERA_ID_BYTES;

/// Maximum valid adaptive observer budget rung (`0..=4`).
pub const MAX_IPC_OBSERVER_BUDGET_RUNG: u8 = 4;

/// Bounded per-transmission egress audit row returned inside [`ObserverStatusSnapshot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverEgressAuditRecord {
    /// Host timestamp in Unix nanoseconds when egress accounting recorded the dispatch.
    pub timestamp_ns: i128,
    /// Stable sensor identifier whose masked frame was transmitted.
    pub sensor_id: String,
    /// Configured semantic observer provider route identifier.
    pub provider_id: String,
    /// Ephemeral observer session identifier active at egress time.
    pub session_id: String,
    /// Monotonic observer memory epoch active at egress time.
    pub memory_epoch: u64,
    /// Canonical privacy-mask binding digest enforced before egress.
    pub mask_binding_digest: ContentDigest,
    /// Payload bytes transmitted for this accounted egress record.
    pub bytes_sent: u64,
    /// Estimated or billed cost in micro-USD.
    pub cost_micro_usd: u64,
    /// Whether provider training/logging opt-out was requested on egress.
    pub opt_out_requested: bool,
    /// Whether this egress drew from the protected high-loss budget lane.
    pub high_loss: bool,
}

impl ObserverEgressAuditRecord {
    /// Validates bounded string lengths and forbids NUL/control characters.
    pub fn validate(&self) -> Result<(), ContractError> {
        validate_bounded_text(&self.sensor_id, MAX_IPC_OBSERVER_ID_BYTES, true)?;
        validate_bounded_text(&self.provider_id, MAX_IPC_OBSERVER_ID_BYTES, true)?;
        validate_bounded_text(&self.session_id, MAX_IPC_OBSERVER_ID_BYTES, true)?;
        Ok(())
    }
}

impl CanonicalEncode for ObserverEgressAuditRecord {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.i128(self.timestamp_ns);
        encoder.text(&self.sensor_id);
        encoder.text(&self.provider_id);
        encoder.text(&self.session_id);
        encoder.u64(self.memory_epoch);
        encoder.digest(self.mask_binding_digest);
        encoder.u64(self.bytes_sent);
        encoder.u64(self.cost_micro_usd);
        encoder.bool(self.opt_out_requested);
        encoder.bool(self.high_loss);
    }

    fn try_canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        self.validate()?;
        let mut encoder = CanonicalEncoder::new();
        self.encode_canonical(&mut encoder);
        encoder.finish_checked()
    }
}

impl CanonicalDecode for ObserverEgressAuditRecord {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let record = Self {
            timestamp_ns: decoder.i128()?,
            sensor_id: decode_bounded_text(decoder, MAX_IPC_OBSERVER_ID_BYTES, true)?,
            provider_id: decode_bounded_text(decoder, MAX_IPC_OBSERVER_ID_BYTES, true)?,
            session_id: decode_bounded_text(decoder, MAX_IPC_OBSERVER_ID_BYTES, true)?,
            memory_epoch: decoder.u64()?,
            mask_binding_digest: decoder.digest()?,
            bytes_sent: decoder.u64()?,
            cost_micro_usd: decoder.u64()?,
            opt_out_requested: decoder.bool()?,
            high_loss: decoder.bool()?,
        };
        record.validate()?;
        Ok(record)
    }
}

/// Live per-camera semantic observer telemetry returned inside [`ObserverStatusSnapshot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverCameraStatusSnapshot {
    /// Stable configured sensor identifier.
    pub sensor_id: String,
    /// Active observer operating mode label.
    pub mode: String,
    /// Currently selected provider route identifier, empty when local-only or unassigned.
    pub active_provider_id: String,
    /// Currently selected endpoint tier label, empty when local-only or unassigned.
    pub active_tier: String,
    /// Ephemeral session identifier when an observer session is active.
    pub session_id: Option<String>,
    /// Current monotonic observer memory epoch for this sensor.
    pub memory_epoch: u64,
    /// Current monotonic privacy-mask epoch bound to this sensor.
    pub mask_epoch: u64,
    /// Active privacy-mask binding digest when bound.
    pub mask_binding_digest: Option<ContentDigest>,
    /// Whether the observer session transport is currently connected.
    pub connected: bool,
    /// Cumulative masked frames dispatched to the active observer transport.
    pub frames_sent: u64,
    /// Cumulative frames admitted by the observer gate for scheduling.
    pub frames_admitted: u64,
    /// Cumulative frames dropped due to bounded queue saturation.
    pub frames_dropped_queue: u64,
    /// Cumulative frames dropped by the site egress bandwidth shaper.
    pub frames_dropped_shaper: u64,
    /// Cumulative frames dropped because their `mask_epoch` became stale before send.
    pub frames_dropped_stale_mask: u64,
    /// Cumulative masked payload bytes transmitted for this sensor.
    pub bytes_sent: u64,
    /// Cumulative semantic observer beats received for this sensor.
    pub beats_received: u64,
    /// Cumulative semantic observer beats discarded due to stale session or memory epoch.
    pub beats_dropped_stale: u64,
    /// Cumulative session resets executed for this sensor.
    pub reset_count: u64,
    /// Non-secret reason label recorded for the most recent session reset, if any.
    pub last_reset_reason: Option<String>,
    /// Accumulated daily spend attributed to this sensor in micro-USD.
    pub daily_spend_micro_usd: u64,
    /// Configured daily spend sub-quota for this sensor in micro-USD.
    pub daily_cap_micro_usd: u64,
    /// Current buffered pre-roll frame count awaiting trigger or paced flush.
    pub pre_roll_len: u32,
    /// Cumulative dispatched frames carrying provider logging/training opt-out.
    pub opt_out_frames_sent: u64,
    /// Expiration timestamp (Unix nanoseconds) of the current scoped vault secret lease.
    pub lease_expires_at_ns: Option<i128>,
    /// Most recent stable `ERR-...-NNN` failure identifier observed for this sensor, if any.
    pub last_error_id: Option<String>,
}

impl ObserverCameraStatusSnapshot {
    /// Validates bounded string lengths and forbids NUL/control characters.
    pub fn validate(&self) -> Result<(), ContractError> {
        validate_bounded_text(&self.sensor_id, MAX_IPC_OBSERVER_ID_BYTES, true)?;
        validate_bounded_text(&self.mode, MAX_IPC_OBSERVER_ID_BYTES, true)?;
        validate_bounded_text(&self.active_provider_id, MAX_IPC_OBSERVER_ID_BYTES, false)?;
        validate_bounded_text(&self.active_tier, MAX_IPC_OBSERVER_ID_BYTES, false)?;
        validate_optional_text(self.session_id.as_deref(), MAX_IPC_OBSERVER_ID_BYTES)?;
        validate_optional_text(
            self.last_reset_reason.as_deref(),
            MAX_IPC_OBSERVER_REASON_BYTES,
        )?;
        validate_optional_text(self.last_error_id.as_deref(), MAX_IPC_OBSERVER_ID_BYTES)?;
        Ok(())
    }
}

impl CanonicalEncode for ObserverCameraStatusSnapshot {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.sensor_id);
        encoder.text(&self.mode);
        encoder.text(&self.active_provider_id);
        encoder.text(&self.active_tier);
        encode_optional_text(encoder, self.session_id.as_deref());
        encoder.u64(self.memory_epoch);
        encoder.u64(self.mask_epoch);
        encoder.bool(self.mask_binding_digest.is_some());
        if let Some(digest) = self.mask_binding_digest {
            encoder.digest(digest);
        }
        encoder.bool(self.connected);
        encoder.u64(self.frames_sent);
        encoder.u64(self.frames_admitted);
        encoder.u64(self.frames_dropped_queue);
        encoder.u64(self.frames_dropped_shaper);
        encoder.u64(self.frames_dropped_stale_mask);
        encoder.u64(self.bytes_sent);
        encoder.u64(self.beats_received);
        encoder.u64(self.beats_dropped_stale);
        encoder.u64(self.reset_count);
        encode_optional_text(encoder, self.last_reset_reason.as_deref());
        encoder.u64(self.daily_spend_micro_usd);
        encoder.u64(self.daily_cap_micro_usd);
        encoder.u32(self.pre_roll_len);
        encoder.u64(self.opt_out_frames_sent);
        encoder.bool(self.lease_expires_at_ns.is_some());
        if let Some(expires_at_ns) = self.lease_expires_at_ns {
            encoder.i128(expires_at_ns);
        }
        encode_optional_text(encoder, self.last_error_id.as_deref());
    }

    fn try_canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        self.validate()?;
        let mut encoder = CanonicalEncoder::new();
        self.encode_canonical(&mut encoder);
        encoder.finish_checked()
    }
}

impl CanonicalDecode for ObserverCameraStatusSnapshot {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let snapshot = Self {
            sensor_id: decode_bounded_text(decoder, MAX_IPC_OBSERVER_ID_BYTES, true)?,
            mode: decode_bounded_text(decoder, MAX_IPC_OBSERVER_ID_BYTES, true)?,
            active_provider_id: decode_bounded_text(decoder, MAX_IPC_OBSERVER_ID_BYTES, false)?,
            active_tier: decode_bounded_text(decoder, MAX_IPC_OBSERVER_ID_BYTES, false)?,
            session_id: decode_optional_text(decoder, MAX_IPC_OBSERVER_ID_BYTES)?,
            memory_epoch: decoder.u64()?,
            mask_epoch: decoder.u64()?,
            mask_binding_digest: if decoder.bool()? {
                Some(decoder.digest()?)
            } else {
                None
            },
            connected: decoder.bool()?,
            frames_sent: decoder.u64()?,
            frames_admitted: decoder.u64()?,
            frames_dropped_queue: decoder.u64()?,
            frames_dropped_shaper: decoder.u64()?,
            frames_dropped_stale_mask: decoder.u64()?,
            bytes_sent: decoder.u64()?,
            beats_received: decoder.u64()?,
            beats_dropped_stale: decoder.u64()?,
            reset_count: decoder.u64()?,
            last_reset_reason: decode_optional_text(decoder, MAX_IPC_OBSERVER_REASON_BYTES)?,
            daily_spend_micro_usd: decoder.u64()?,
            daily_cap_micro_usd: decoder.u64()?,
            pre_roll_len: decoder.u32()?,
            opt_out_frames_sent: decoder.u64()?,
            lease_expires_at_ns: if decoder.bool()? {
                Some(decoder.i128()?)
            } else {
                None
            },
            last_error_id: decode_optional_text(decoder, MAX_IPC_OBSERVER_ID_BYTES)?,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }
}

/// Site-wide live semantic observer budget, telemetry, and bounded audit snapshot.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObserverStatusSnapshot {
    /// Correlated client request identifier matching `IpcRequest::request_id`.
    pub request_id: u64,
    /// Whether semantic observers are configured on the active daemon generation.
    pub configured: bool,
    /// Current adaptive budget ladder rung (`0..=4`).
    pub budget_rung: u8,
    /// Human-readable label for [`Self::budget_rung`].
    pub budget_rung_label: String,
    /// Cumulative spend during the current daemon session in micro-USD.
    pub session_spend_micro_usd: u64,
    /// Configured session spend ceiling in micro-USD.
    pub session_cap_micro_usd: u64,
    /// Cumulative spend during the active daily window in micro-USD.
    pub daily_spend_micro_usd: u64,
    /// Configured daily spend ceiling in micro-USD.
    pub daily_cap_micro_usd: u64,
    /// Cumulative spend during the active monthly window in micro-USD.
    pub monthly_spend_micro_usd: u64,
    /// Configured monthly spend ceiling in micro-USD.
    pub monthly_cap_micro_usd: u64,
    /// Percentage (`0..=100`) of budget reserved for protected high-loss worlds.
    pub high_loss_reserve_pct: u8,
    /// Whether the configured daily cap exceeds the configured monthly cap.
    pub daily_exceeds_monthly_warning: bool,
    /// Site-wide semantic observer egress bandwidth ceiling in kilobits per second.
    pub max_egress_kbps: u32,
    /// Cumulative frames dispatched across all configured observer sensors.
    pub total_frames_sent: u64,
    /// Cumulative frames admitted across all configured observer sensors.
    pub total_frames_admitted: u64,
    /// Cumulative masked payload bytes dispatched across all configured observer sensors.
    pub total_bytes_sent: u64,
    /// Cumulative frames dispatched with verified pre-egress privacy masks.
    pub total_masked_frames_sent: u64,
    /// Cumulative dispatched frames carrying provider logging/training opt-out.
    pub total_opt_out_frames_sent: u64,
    /// Cumulative biometric/identity queries dispatched (invariant: always `0`).
    pub biometric_queries_sent: u64,
    /// Bounded recent egress audit rows populated when requested via `include_audit`.
    pub egress_audit_records: Vec<ObserverEgressAuditRecord>,
    /// Bounded per-camera observer runtime snapshots.
    pub cameras: Vec<ObserverCameraStatusSnapshot>,
}

impl ObserverStatusSnapshot {
    /// Validates budget rung, reserve percentage, zero-biometric invariant, vector caps, and text bounds.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.budget_rung > MAX_IPC_OBSERVER_BUDGET_RUNG
            || self.high_loss_reserve_pct > 100
            || self.biometric_queries_sent != 0
            || self.egress_audit_records.len() > MAX_IPC_OBSERVER_AUDIT_RECORDS
            || self.cameras.len() > MAX_IPC_OBSERVER_CAMERAS
        {
            return Err(ContractError::InvalidIdentifier);
        }
        validate_bounded_text(&self.budget_rung_label, MAX_IPC_OBSERVER_ID_BYTES, false)?;
        for record in &self.egress_audit_records {
            record.validate()?;
        }
        for camera in &self.cameras {
            camera.validate()?;
        }
        Ok(())
    }
}

impl CanonicalEncode for ObserverStatusSnapshot {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.request_id);
        encoder.bool(self.configured);
        encoder.u8(self.budget_rung);
        encoder.text(&self.budget_rung_label);
        encoder.u64(self.session_spend_micro_usd);
        encoder.u64(self.session_cap_micro_usd);
        encoder.u64(self.daily_spend_micro_usd);
        encoder.u64(self.daily_cap_micro_usd);
        encoder.u64(self.monthly_spend_micro_usd);
        encoder.u64(self.monthly_cap_micro_usd);
        encoder.u8(self.high_loss_reserve_pct);
        encoder.bool(self.daily_exceeds_monthly_warning);
        encoder.u32(self.max_egress_kbps);
        encoder.u64(self.total_frames_sent);
        encoder.u64(self.total_frames_admitted);
        encoder.u64(self.total_bytes_sent);
        encoder.u64(self.total_masked_frames_sent);
        encoder.u64(self.total_opt_out_frames_sent);
        encoder.u64(self.biometric_queries_sent);
        encoder.u32(u32::try_from(self.egress_audit_records.len()).unwrap_or(u32::MAX));
        for record in &self.egress_audit_records {
            record.encode_canonical(encoder);
        }
        encoder.u32(u32::try_from(self.cameras.len()).unwrap_or(u32::MAX));
        for camera in &self.cameras {
            camera.encode_canonical(encoder);
        }
    }

    fn try_canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        self.validate()?;
        let mut encoder = CanonicalEncoder::new();
        self.encode_canonical(&mut encoder);
        encoder.finish_checked()
    }
}

impl CanonicalDecode for ObserverStatusSnapshot {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let request_id = decoder.u64()?;
        let configured = decoder.bool()?;
        let budget_rung = decoder.u8()?;
        if budget_rung > MAX_IPC_OBSERVER_BUDGET_RUNG {
            return Err(ContractError::InvalidIdentifier);
        }
        let budget_rung_label = decode_bounded_text(decoder, MAX_IPC_OBSERVER_ID_BYTES, false)?;
        let session_spend_micro_usd = decoder.u64()?;
        let session_cap_micro_usd = decoder.u64()?;
        let daily_spend_micro_usd = decoder.u64()?;
        let daily_cap_micro_usd = decoder.u64()?;
        let monthly_spend_micro_usd = decoder.u64()?;
        let monthly_cap_micro_usd = decoder.u64()?;
        let high_loss_reserve_pct = decoder.u8()?;
        if high_loss_reserve_pct > 100 {
            return Err(ContractError::InvalidIdentifier);
        }
        let daily_exceeds_monthly_warning = decoder.bool()?;
        let max_egress_kbps = decoder.u32()?;
        let total_frames_sent = decoder.u64()?;
        let total_frames_admitted = decoder.u64()?;
        let total_bytes_sent = decoder.u64()?;
        let total_masked_frames_sent = decoder.u64()?;
        let total_opt_out_frames_sent = decoder.u64()?;
        let biometric_queries_sent = decoder.u64()?;
        if biometric_queries_sent != 0 {
            return Err(ContractError::InvalidIdentifier);
        }
        let Ok(audit_count) = usize::try_from(decoder.u32()?) else {
            return Err(ContractError::InvalidIdentifier);
        };
        if audit_count > MAX_IPC_OBSERVER_AUDIT_RECORDS {
            return Err(ContractError::InvalidIdentifier);
        }
        let mut egress_audit_records = Vec::with_capacity(audit_count);
        for _ in 0..audit_count {
            egress_audit_records.push(ObserverEgressAuditRecord::decode_canonical(decoder)?);
        }
        let Ok(camera_count) = usize::try_from(decoder.u32()?) else {
            return Err(ContractError::InvalidIdentifier);
        };
        if camera_count > MAX_IPC_OBSERVER_CAMERAS {
            return Err(ContractError::InvalidIdentifier);
        }
        let mut cameras = Vec::with_capacity(camera_count);
        for _ in 0..camera_count {
            cameras.push(ObserverCameraStatusSnapshot::decode_canonical(decoder)?);
        }
        let snapshot = Self {
            request_id,
            configured,
            budget_rung,
            budget_rung_label,
            session_spend_micro_usd,
            session_cap_micro_usd,
            daily_spend_micro_usd,
            daily_cap_micro_usd,
            monthly_spend_micro_usd,
            monthly_cap_micro_usd,
            high_loss_reserve_pct,
            daily_exceeds_monthly_warning,
            max_egress_kbps,
            total_frames_sent,
            total_frames_admitted,
            total_bytes_sent,
            total_masked_frames_sent,
            total_opt_out_frames_sent,
            biometric_queries_sent,
            egress_audit_records,
            cameras,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }
}

/// Validates a non-empty observer `sensor_id` against the canonical portable identifier alphabet
/// and IPC byte length bound.
pub fn validate_sensor_id(sensor_id: &str) -> Result<(), ContractError> {
    validate_bounded_text(sensor_id, MAX_IPC_OBSERVER_ID_BYTES, true)?;
    validate_id(sensor_id)
}

/// Validates `IpcRequest::ResetObserverSession` operands before framing or dispatch.
pub fn validate_reset_request(sensor_id: &str, reason: &str) -> Result<(), ContractError> {
    validate_sensor_id(sensor_id)?;
    validate_bounded_text(reason, MAX_IPC_OBSERVER_REASON_BYTES, true)
}

fn validate_bounded_text(
    value: &str,
    max_bytes: usize,
    required: bool,
) -> Result<(), ContractError> {
    if (required && value.is_empty())
        || value.len() > max_bytes
        || value
            .chars()
            .any(|ch| ch.is_control() || is_forbidden_control_or_format(ch))
    {
        return Err(ContractError::InvalidIdentifier);
    }
    Ok(())
}

fn validate_optional_text(value: Option<&str>, max_bytes: usize) -> Result<(), ContractError> {
    if let Some(text) = value {
        validate_bounded_text(text, max_bytes, true)?;
    }
    Ok(())
}

fn encode_optional_text(encoder: &mut CanonicalEncoder, value: Option<&str>) {
    encoder.bool(value.is_some());
    if let Some(text) = value {
        encoder.text(text);
    }
}

fn decode_bounded_text(
    decoder: &mut CanonicalDecoder<'_>,
    max_bytes: usize,
    required: bool,
) -> Result<String, ContractError> {
    let text = decoder.text()?;
    validate_bounded_text(text, max_bytes, required)?;
    Ok(text.to_owned())
}

fn decode_optional_text(
    decoder: &mut CanonicalDecoder<'_>,
    max_bytes: usize,
) -> Result<Option<String>, ContractError> {
    if decoder.bool()? {
        Ok(Some(decode_bounded_text(decoder, max_bytes, true)?))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{IpcRequest, IpcResponse};

    type TestResult = Result<(), ContractError>;

    fn sample_audit_record() -> ObserverEgressAuditRecord {
        ObserverEgressAuditRecord {
            timestamp_ns: 1_700_000_000_123_456_789,
            sensor_id: "cam:front".to_owned(),
            provider_id: "lan-dllm".to_owned(),
            session_id: "sess-01".to_owned(),
            memory_epoch: 3,
            mask_binding_digest: ContentDigest::sha256(b"mask-front-v3"),
            bytes_sent: 16_384,
            cost_micro_usd: 250,
            opt_out_requested: true,
            high_loss: false,
        }
    }

    fn sample_camera_status() -> ObserverCameraStatusSnapshot {
        ObserverCameraStatusSnapshot {
            sensor_id: "cam:front".to_owned(),
            mode: "triggered".to_owned(),
            active_provider_id: "lan-dllm".to_owned(),
            active_tier: "lan_sidecar".to_owned(),
            session_id: Some("sess-01".to_owned()),
            memory_epoch: 3,
            mask_epoch: 2,
            mask_binding_digest: Some(ContentDigest::sha256(b"mask-front-v3")),
            connected: true,
            frames_sent: 10,
            frames_admitted: 12,
            frames_dropped_queue: 1,
            frames_dropped_shaper: 1,
            frames_dropped_stale_mask: 0,
            bytes_sent: 163_840,
            beats_received: 5,
            beats_dropped_stale: 1,
            reset_count: 2,
            last_reset_reason: Some("mask_epoch_changed".to_owned()),
            daily_spend_micro_usd: 2_500,
            daily_cap_micro_usd: 100_000,
            pre_roll_len: 4,
            opt_out_frames_sent: 10,
            lease_expires_at_ns: Some(1_700_000_900_000_000_000),
            last_error_id: Some(ERR_OBSERVER_BUDGET_EXCEEDED_001.to_owned()),
        }
    }

    fn sample_snapshot() -> ObserverStatusSnapshot {
        ObserverStatusSnapshot {
            request_id: 42,
            configured: true,
            budget_rung: 2,
            budget_rung_label: "conserve".to_owned(),
            session_spend_micro_usd: 2_500,
            session_cap_micro_usd: 50_000,
            daily_spend_micro_usd: 2_500,
            daily_cap_micro_usd: 100_000,
            monthly_spend_micro_usd: 12_000,
            monthly_cap_micro_usd: 1_000_000,
            high_loss_reserve_pct: 20,
            daily_exceeds_monthly_warning: false,
            max_egress_kbps: 512,
            total_frames_sent: 10,
            total_frames_admitted: 12,
            total_bytes_sent: 163_840,
            total_masked_frames_sent: 10,
            total_opt_out_frames_sent: 10,
            biometric_queries_sent: 0,
            egress_audit_records: vec![sample_audit_record()],
            cameras: vec![sample_camera_status()],
        }
    }

    #[test]
    fn observer_payloads_and_ipc_variants_round_trip() -> TestResult {
        assert!(crate::parse_error_id(ERR_OBSERVER_BUDGET_EXCEEDED_001).is_ok());

        let default_snapshot = ObserverStatusSnapshot::default();
        let default_bytes = default_snapshot.try_canonical_bytes()?;
        assert_eq!(
            ObserverStatusSnapshot::from_canonical_bytes(&default_bytes)?,
            default_snapshot
        );

        let query_req = IpcRequest::QueryObserverStatus {
            request_id: 42,
            include_audit: true,
            since_unix_ns: Some(1_700_000_000_000_000_000),
        };
        assert_eq!(query_req.request_id(), 42);
        assert_eq!(query_req.op_name(), "query_observer_status");
        let query_bytes = query_req.try_canonical_bytes()?;
        assert_eq!(query_bytes.first().copied(), Some(11));
        assert_eq!(IpcRequest::from_canonical_bytes(&query_bytes)?, query_req);

        let query_no_since = IpcRequest::QueryObserverStatus {
            request_id: 43,
            include_audit: false,
            since_unix_ns: None,
        };
        assert_eq!(
            IpcRequest::from_canonical_bytes(&query_no_since.try_canonical_bytes()?)?,
            query_no_since
        );

        let reset_req = IpcRequest::ResetObserverSession {
            request_id: 44,
            sensor_id: "cam:front".to_owned(),
            reason: "operator_requested".to_owned(),
        };
        assert_eq!(reset_req.request_id(), 44);
        assert_eq!(reset_req.op_name(), "reset_observer_session");
        let reset_bytes = reset_req.try_canonical_bytes()?;
        assert_eq!(reset_bytes.first().copied(), Some(12));
        assert_eq!(IpcRequest::from_canonical_bytes(&reset_bytes)?, reset_req);

        let status_resp = IpcResponse::ObserverStatus(sample_snapshot());
        assert_eq!(status_resp.request_id(), 42);
        let status_bytes = status_resp.try_canonical_bytes()?;
        assert_eq!(status_bytes.first().copied(), Some(14));
        assert_eq!(
            IpcResponse::from_canonical_bytes(&status_bytes)?,
            status_resp
        );

        let reset_resp = IpcResponse::ObserverResetAccepted {
            request_id: 44,
            sensor_id: "cam:front".to_owned(),
            new_mask_epoch: 5,
            new_memory_epoch: 9,
        };
        assert_eq!(reset_resp.request_id(), 44);
        let reset_resp_bytes = reset_resp.try_canonical_bytes()?;
        assert_eq!(reset_resp_bytes.first().copied(), Some(15));
        assert_eq!(
            IpcResponse::from_canonical_bytes(&reset_resp_bytes)?,
            reset_resp
        );
        Ok(())
    }

    #[test]
    fn observer_payloads_reject_invariant_and_bound_violations() {
        let mut bad_rung = sample_snapshot();
        bad_rung.budget_rung = 5;
        assert_eq!(
            bad_rung.try_canonical_bytes(),
            Err(ContractError::InvalidIdentifier)
        );
        assert_eq!(
            ObserverStatusSnapshot::from_canonical_bytes(&bad_rung.canonical_bytes()),
            Err(ContractError::InvalidIdentifier)
        );

        let mut bad_reserve = sample_snapshot();
        bad_reserve.high_loss_reserve_pct = 101;
        assert_eq!(
            ObserverStatusSnapshot::from_canonical_bytes(&bad_reserve.canonical_bytes()),
            Err(ContractError::InvalidIdentifier)
        );

        let mut bad_biometric = sample_snapshot();
        bad_biometric.biometric_queries_sent = 1;
        assert_eq!(
            ObserverStatusSnapshot::from_canonical_bytes(&bad_biometric.canonical_bytes()),
            Err(ContractError::InvalidIdentifier)
        );

        let mut too_many_audits = sample_snapshot();
        too_many_audits.egress_audit_records =
            vec![sample_audit_record(); MAX_IPC_OBSERVER_AUDIT_RECORDS + 1];
        assert_eq!(
            ObserverStatusSnapshot::from_canonical_bytes(&too_many_audits.canonical_bytes()),
            Err(ContractError::InvalidIdentifier)
        );

        let mut too_many_cameras = sample_snapshot();
        too_many_cameras.cameras = vec![sample_camera_status(); MAX_IPC_OBSERVER_CAMERAS + 1];
        assert_eq!(
            ObserverStatusSnapshot::from_canonical_bytes(&too_many_cameras.canonical_bytes()),
            Err(ContractError::InvalidIdentifier)
        );

        let mut nul_label = sample_snapshot();
        nul_label.budget_rung_label = "bad\0label".to_owned();
        assert_eq!(
            ObserverStatusSnapshot::from_canonical_bytes(&nul_label.canonical_bytes()),
            Err(ContractError::InvalidIdentifier)
        );

        let mut empty_optional = sample_camera_status();
        empty_optional.session_id = Some(String::new());
        assert_eq!(
            ObserverCameraStatusSnapshot::from_canonical_bytes(&empty_optional.canonical_bytes()),
            Err(ContractError::InvalidIdentifier)
        );

        let oversized_reason = "r".repeat(MAX_IPC_OBSERVER_REASON_BYTES + 1);
        for (sensor_id, reason) in [
            ("", "valid"),
            ("cam:front", ""),
            ("cam\0front", "valid"),
            ("cam:front", "line\nbreak"),
            ("cam:front", "\u{202e}reset"),
            ("cam\u{200b}front", "valid"),
            ("cam:front", oversized_reason.as_str()),
        ] {
            let req = IpcRequest::ResetObserverSession {
                request_id: 9,
                sensor_id: sensor_id.to_owned(),
                reason: reason.to_owned(),
            };
            assert_eq!(
                req.try_canonical_bytes(),
                Err(ContractError::InvalidIdentifier)
            );
            assert_eq!(
                IpcRequest::from_canonical_bytes(&req.canonical_bytes()),
                Err(ContractError::InvalidIdentifier)
            );
        }

        // Declared u32::MAX audit record count is rejected before vector allocation.
        let mut enc = CanonicalEncoder::new();
        enc.u64(1);
        enc.bool(true);
        enc.u8(0);
        enc.text("normal");
        for _ in 0..6 {
            enc.u64(0);
        }
        enc.u8(20);
        enc.bool(false);
        enc.u32(256);
        for _ in 0..6 {
            enc.u64(0);
        }
        enc.u32(u32::MAX);
        assert_eq!(
            ObserverStatusSnapshot::from_canonical_bytes(&enc.finish()),
            Err(ContractError::InvalidIdentifier)
        );
    }
}
