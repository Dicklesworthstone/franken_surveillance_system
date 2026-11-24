#![forbid(unsafe_code)]
//! Two-phase, leased, immutable-generation ONVIF Profile T Media2 configuration engine
//! (`FSS-045` / `fss-x4a.11.3`; `INV-005`, `INV-007`, `INV-008`, `INV-016`, `INV-024`, `INV-062`).
//!
//! ## Architectural guarantees
//!
//! - **Canonical runtime wiring:** Directly composes with [`fss_runtime::lease::LeaseRegistry`]
//!   and [`fss_runtime::effect::EffectCoordinator`] using registered grants
//!   `(RuntimeGrant::CameraSettingPrepare, RuntimeGrant::CameraSettingCommit)`
//!   (`EFFECT-CAMERA-SETTING-001`).
//! - **Anti-codec-downgrade & bandwidth ceiling:** Rejects unauthorized codec downgrades
//!   (e.g., H.265/H.264 -> JPEG/MPEG4/Unsupported) and enforces bitrate ceilings within
//!   `ADP_ONVIF_T_MAX_BANDWIDTH_BYTES_PER_SEC` (16 MiB/s).
//! - **`INV-008` hard audio-off enforcement:** Rejects any Profile T configuration carrying
//!   an audio encoder binding while `require_audio_off = true`.
//! - **Read-back verification & anti-clamp drift detection:** `SetVideoEncoderConfigurationResponse`
//!   only reaches `EffectState::AdapterAccepted`; terminal `EffectState::Verified` requires an
//!   independent `GetVideoEncoderConfigurationsResponse` matching target codec, resolution,
//!   FPS, bitrate, and GOV bounds (and seals a new immutable `config_generation` digest).

use std::fmt;

use fss_core::{
    CanonicalEncoder, ContentDigest, EffectState, IdempotencyKey, OperationId, RegionTree,
    ResourcePressure, RuntimeGrant, TimestampNs,
};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::effect::{
    CommitApproval, CommittedEffect, EffectCoordError, EffectCoordinator, PrepareSpec,
    PreparedEffect, Reconciliation,
};
use fss_runtime::lease::{Lease, LeaseError, LeaseRegistry};

use crate::adapter_onvif_t::{
    ADP_ONVIF_T_GENERATION, ADP_ONVIF_T_MAX_BANDWIDTH_BYTES_PER_SEC, ADP_ONVIF_T_ROW_ID,
};

use super::wire::{
    ProfileTVideoEncoderConfig, SoapRequest, VideoEncoding, WireError,
    parse_media2_video_encoder_configurations,
    parse_set_media2_video_encoder_configuration_response,
    set_media2_video_encoder_configuration_request,
};

/// Registered digest domain for owner ONVIF Profile T media policies
/// (`SCHEMA-DOMAIN-ONVIF-PROFILE-T-POLICY-001`).
pub const ONVIF_PROFILE_T_POLICY_DOMAIN: &str = "fss.onvif.profile_t_policy.v1";

/// Registered digest domain for ONVIF Profile T media configuration receipts
/// (`SCHEMA-DOMAIN-ONVIF-PROFILE-T-CONFIG-001`).
pub const ONVIF_PROFILE_T_CONFIG_RECEIPT_DOMAIN: &str = "fss.onvif.profile_t_config_receipt.v1";

/// Maximum kbps equivalent of `ADP_ONVIF_T_MAX_BANDWIDTH_BYTES_PER_SEC` (16 MiB/s = 134_217 kbps).
pub const MAX_PROFILE_T_BITRATE_KBPS: u32 =
    ((ADP_ONVIF_T_MAX_BANDWIDTH_BYTES_PER_SEC * 8) / 1000) as u32;

/// Hard upper bound on exclusive Profile T configuration lease TTL (5 minutes).
pub const MAX_PROFILE_T_LEASE_TTL_NS: u64 = 300_000_000_000;

/// Owner-declared immutable ONVIF Profile T media configuration policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileTMediaPolicy {
    /// Non-zero immutable policy generation.
    pub policy_generation: u64,
    /// Stable enrolled sensor identifier.
    pub sensor_id: String,
    /// Exact ONVIF Media2 profile token.
    pub profile_token: String,
    /// Permitted video codecs (non-empty; typically `[H265, H264]`).
    pub allowed_encodings: Vec<VideoEncoding>,
    /// Inclusive resolution width bounds.
    pub width_range: (u32, u32),
    /// Inclusive resolution height bounds.
    pub height_range: (u32, u32),
    /// Inclusive frame-rate bounds in millifps (e.g. `10_000..=30_000` for 10..30 fps).
    pub fps_millifps_range: (u32, u32),
    /// Hard bitrate ceiling in kbps (`64..=MAX_PROFILE_T_BITRATE_KBPS`).
    pub max_bitrate_kbps: u32,
    /// Inclusive GOV length bounds (`1..=600`).
    pub gov_length_range: (u32, u32),
    /// Maximum exclusive configuration lease TTL in nanoseconds.
    pub max_lease_ttl_ns: u64,
    /// `INV-008`: MUST be `true` for video-only Profile T configuration.
    pub require_audio_off: bool,
}

impl ProfileTMediaPolicy {
    /// Canonical leased resource key (`profile_t:<sensor_id>`).
    #[must_use]
    pub fn resource_id(&self) -> String {
        format!("profile_t:{}", self.sensor_id)
    }

    /// Validates every policy bound fail-closed.
    pub fn validate(&self) -> Result<(), ProfileTConfigError> {
        if self.policy_generation == 0 {
            return Err(ProfileTConfigError::InvalidGeneration);
        }
        if !self.require_audio_off {
            return Err(ProfileTConfigError::AudioOptInRequired);
        }
        if self.sensor_id.is_empty()
            || self.sensor_id.len() > 128
            || self.sensor_id.chars().any(char::is_control)
        {
            return Err(ProfileTConfigError::InvalidPolicy("invalid sensor_id"));
        }
        if self.profile_token.is_empty()
            || self.profile_token.len() > 64
            || self.profile_token.chars().any(char::is_control)
        {
            return Err(ProfileTConfigError::InvalidPolicy("invalid profile_token"));
        }
        if self.allowed_encodings.is_empty()
            || self.allowed_encodings.len() > 4
            || self.allowed_encodings.contains(&VideoEncoding::Unsupported)
        {
            return Err(ProfileTConfigError::InvalidPolicy(
                "allowed_encodings must contain 1..=4 supported codecs",
            ));
        }
        if self.width_range.0 < 16
            || self.width_range.1 > 7680
            || self.width_range.0 > self.width_range.1
            || self.height_range.0 < 16
            || self.height_range.1 > 4320
            || self.height_range.0 > self.height_range.1
        {
            return Err(ProfileTConfigError::InvalidPolicy(
                "resolution range out of 16..=7680 x 16..=4320",
            ));
        }
        if self.fps_millifps_range.0 < 1_000
            || self.fps_millifps_range.1 > 240_000
            || self.fps_millifps_range.0 > self.fps_millifps_range.1
        {
            return Err(ProfileTConfigError::InvalidPolicy(
                "fps_millifps_range out of 1..=240 fps",
            ));
        }
        if self.max_bitrate_kbps < 64 || self.max_bitrate_kbps > MAX_PROFILE_T_BITRATE_KBPS {
            return Err(ProfileTConfigError::InvalidPolicy(
                "max_bitrate_kbps outside 64..=MAX_PROFILE_T_BITRATE_KBPS",
            ));
        }
        if self.gov_length_range.0 == 0
            || self.gov_length_range.1 > 600
            || self.gov_length_range.0 > self.gov_length_range.1
        {
            return Err(ProfileTConfigError::InvalidPolicy(
                "gov_length_range outside 1..=600",
            ));
        }
        if self.max_lease_ttl_ns == 0 || self.max_lease_ttl_ns > MAX_PROFILE_T_LEASE_TTL_NS {
            return Err(ProfileTConfigError::InvalidPolicy(
                "max_lease_ttl_ns outside 1..=300s",
            ));
        }
        Ok(())
    }

    /// Validates a candidate or read-back [`ProfileTVideoEncoderConfig`] against policy.
    pub fn check_config(
        &self,
        cfg: &ProfileTVideoEncoderConfig,
    ) -> Result<(), ProfileTConfigError> {
        if cfg.audio_encoder_present && self.require_audio_off {
            return Err(ProfileTConfigError::AudioOptInRequired);
        }
        if !self.allowed_encodings.contains(&cfg.encoding) {
            return Err(ProfileTConfigError::CodecNotAdmitted(cfg.encoding));
        }
        if cfg.width < self.width_range.0
            || cfg.width > self.width_range.1
            || cfg.height < self.height_range.0
            || cfg.height > self.height_range.1
        {
            return Err(ProfileTConfigError::ConfigOutOfPolicy(
                "resolution outside policy bounds",
            ));
        }
        if cfg.frame_rate_limit_millifps < self.fps_millifps_range.0
            || cfg.frame_rate_limit_millifps > self.fps_millifps_range.1
        {
            return Err(ProfileTConfigError::ConfigOutOfPolicy(
                "frame_rate_limit outside policy bounds",
            ));
        }
        if cfg.bitrate_limit_kbps == 0 || cfg.bitrate_limit_kbps > self.max_bitrate_kbps {
            return Err(ProfileTConfigError::ConfigOutOfPolicy(
                "bitrate_limit_kbps exceeds policy ceiling",
            ));
        }
        if let Some(gov) = cfg.gov_length
            && (gov < self.gov_length_range.0 || gov > self.gov_length_range.1)
        {
            return Err(ProfileTConfigError::ConfigOutOfPolicy(
                "gov_length outside policy bounds",
            ));
        }
        Ok(())
    }

    /// Canonical SHA-256 policy digest (`SCHEMA-DOMAIN-ONVIF-PROFILE-T-POLICY-001`).
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text(ONVIF_PROFILE_T_POLICY_DOMAIN);
        e.u64(self.policy_generation);
        e.text(&self.sensor_id);
        e.text(&self.profile_token);
        e.u64(self.allowed_encodings.len() as u64);
        for enc in &self.allowed_encodings {
            e.u8(encoding_tag(*enc));
        }
        e.u32(self.width_range.0);
        e.u32(self.width_range.1);
        e.u32(self.height_range.0);
        e.u32(self.height_range.1);
        e.u32(self.fps_millifps_range.0);
        e.u32(self.fps_millifps_range.1);
        e.u32(self.max_bitrate_kbps);
        e.u32(self.gov_length_range.0);
        e.u32(self.gov_length_range.1);
        e.u64(self.max_lease_ttl_ns);
        e.bool(self.require_audio_off);
        ContentDigest::sha256(&e.finish())
    }
}

/// Canonical immutable digest of one [`ProfileTVideoEncoderConfig`] generation.
#[must_use]
pub fn encoder_config_generation_digest(cfg: &ProfileTVideoEncoderConfig) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text("fss.onvif.profile_t_encoder_config_gen.v1");
    e.text(&cfg.token);
    e.text(&cfg.name);
    e.u8(encoding_tag(cfg.encoding));
    e.u32(cfg.width);
    e.u32(cfg.height);
    e.u32(cfg.quality_milli);
    match cfg.gov_length {
        Some(g) => {
            e.bool(true);
            e.u32(g);
        }
        None => e.bool(false),
    }
    match cfg.profile_name.as_deref() {
        Some(p) => {
            e.bool(true);
            e.text(p);
        }
        None => e.bool(false),
    }
    e.u32(cfg.frame_rate_limit_millifps);
    e.u32(cfg.bitrate_limit_kbps);
    match cfg.constant_bitrate {
        Some(b) => {
            e.bool(true);
            e.bool(b);
        }
        None => e.bool(false),
    }
    e.bool(cfg.audio_encoder_present);
    ContentDigest::sha256(&e.finish())
}

/// Phase 1 handle returned by [`prepare_profile_t_config`]. Grants ZERO dispatch authority.
#[derive(Clone)]
pub struct PreparedProfileTConfig {
    /// Inert runtime effect preparation handle (`EFFECT-CAMERA-SETTING-001`).
    pub prepared: PreparedEffect,
    /// Governing policy generation.
    pub policy_generation: u64,
    /// Governing policy digest (`precondition_digest`).
    pub policy_digest: ContentDigest,
    /// Sensor identifier.
    pub sensor_id: String,
    /// Prior observed encoder configuration generation digest (for rollback/lineage!).
    pub prior_config_generation: ContentDigest,
    /// Desired target encoder configuration.
    pub target_config: ProfileTVideoEncoderConfig,
    /// Immutable digest of the desired target configuration generation.
    pub target_config_generation: ContentDigest,
    /// Exact SOAP 1.2 `SetVideoEncoderConfiguration` request.
    pub soap_request: SoapRequest,
    /// SHA-256 of the SOAP request body.
    pub request_digest: ContentDigest,
    /// Exclusive lease fence bound at prepare.
    pub fence: u64,
}

/// Phase 2 dispatch permit returned ONLY by [`commit_profile_t_config`].
pub struct CommittedProfileTConfig {
    /// Single-use runtime dispatch permit.
    pub committed: CommittedEffect,
    /// Governing policy generation.
    pub policy_generation: u64,
    /// Governing policy digest.
    pub policy_digest: ContentDigest,
    /// Sensor identifier.
    pub sensor_id: String,
    /// Prior configuration generation digest.
    pub prior_config_generation: ContentDigest,
    /// Desired target configuration.
    pub target_config: ProfileTVideoEncoderConfig,
    /// Desired target configuration generation digest.
    pub target_config_generation: ContentDigest,
    /// Exact SOAP 1.2 `SetVideoEncoderConfiguration` request.
    pub soap_request: SoapRequest,
    /// SHA-256 of the SOAP request body.
    pub request_digest: ContentDigest,
    /// Exclusive lease fence verified at commit.
    pub fence: u64,
}

/// Immutable, tamper-evident Profile T media configuration receipt
/// (`SCHEMA-DOMAIN-ONVIF-PROFILE-T-CONFIG-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileTConfigReceipt {
    /// Adapter row ID (`ADP-ONVIF-T-001`).
    pub adapter_row_id: String,
    /// Adapter generation (`gen:fss1:adapters-v1`).
    pub adapter_generation: String,
    /// Operation identifier.
    pub operation_id: String,
    /// Sensor identifier.
    pub sensor_id: String,
    /// Governing policy generation.
    pub policy_generation: u64,
    /// Governing policy digest.
    pub policy_digest: ContentDigest,
    /// Exclusive lease fence.
    pub fence: u64,
    /// Prior observed encoder configuration generation digest.
    pub prior_config_generation: ContentDigest,
    /// Target encoder configuration generation digest.
    pub target_config_generation: ContentDigest,
    /// Read-back verified configuration generation digest (ONLY `Some` if verified/observed).
    pub observed_config_generation: Option<ContentDigest>,
    /// SHA-256 of the exact `SetVideoEncoderConfiguration` SOAP body.
    pub request_digest: ContentDigest,
    /// Exact canonical runtime `EffectState`.
    pub final_state: EffectState,
    /// Evidence digest (read-back XML / cancel / failure evidence).
    pub evidence_digest: Option<ContentDigest>,
    /// Optional secret-free reconciliation or failure note.
    pub note: Option<String>,
    /// Always `true`: `INV-008` hard audio-off verified.
    pub audio_off_verified: bool,
    /// Timestamp when sealed.
    pub sealed_at: TimestampNs,
    /// Canonical SHA-256 receipt digest under [`ONVIF_PROFILE_T_CONFIG_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl ProfileTConfigReceipt {
    /// Independently verifies receipt digest integrity, state consistency, and `INV-008` audio-off.
    pub fn verify(&self) -> Result<(), ProfileTConfigError> {
        if !self.audio_off_verified || self.fence == 0 || self.policy_generation == 0 {
            return Err(ProfileTConfigError::ReceiptTampered);
        }
        if self.final_state == EffectState::Verified
            && (self.observed_config_generation.is_none() || self.evidence_digest.is_none())
        {
            return Err(ProfileTConfigError::ReceiptTampered);
        }
        if self.final_state == EffectState::Indeterminate && self.note.is_none() {
            return Err(ProfileTConfigError::ReceiptTampered);
        }
        if compute_profile_t_receipt_digest(self) != self.receipt_digest {
            return Err(ProfileTConfigError::ReceiptTampered);
        }
        Ok(())
    }
}

/// Typed fail-closed errors for ONVIF Profile T media configuration.
#[derive(Clone, Debug, PartialEq)]
pub enum ProfileTConfigError {
    /// Policy generation is zero or stale.
    InvalidGeneration,
    /// `INV-008`: audio encoder configuration cannot be enabled via video-only Profile T path.
    AudioOptInRequired,
    /// Codec is outside owner `allowed_encodings`.
    CodecNotAdmitted(VideoEncoding),
    /// Encoder parameter violates owner policy bounds.
    ConfigOutOfPolicy(&'static str),
    /// Invalid policy configuration.
    InvalidPolicy(&'static str),
    /// Requested lease TTL exceeds policy limit or is zero.
    LeaseTtlExceeded {
        /// Requested TTL.
        requested_ns: u64,
        /// Policy maximum.
        max_ns: u64,
    },
    /// Critical host resource pressure refused configuration change.
    ResourcePressureRefused,
    /// Underlying `LeaseRegistry` error.
    Lease(LeaseError),
    /// Underlying `EffectCoordinator` error.
    Coordinator(EffectCoordError),
    /// ONVIF Media2 SOAP wire error.
    Wire(WireError),
    /// Camera read-back configuration drifted/clamped outside owner policy or dropped target token.
    DeviceConfigDriftRejected(String),
    /// Receipt digest or state invariant check failed.
    ReceiptTampered,
}

impl ProfileTConfigError {
    /// Stable registered error ID.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::InvalidGeneration
            | Self::Lease(LeaseError::StaleFence { .. } | LeaseError::LeaseExpired { .. })
            | Self::Coordinator(
                EffectCoordError::PreconditionMismatch { .. }
                | EffectCoordError::Fence { .. }
                | EffectCoordError::ApprovalMismatch { .. },
            ) => "ERR-PRECONDITION-STALE-001",
            Self::AudioOptInRequired | Self::Coordinator(EffectCoordError::Grant { .. }) => {
                "ERR-AUTH-DENIED-001"
            }
            Self::ResourcePressureRefused => "ERR-BUDGET-EXHAUSTED-001",
            _ => "ERR-OP-EXECUTION-FAILED-001",
        }
    }
}

impl fmt::Display for ProfileTConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.stable_id(), self)
    }
}

impl std::error::Error for ProfileTConfigError {}

/// Acquires an exclusive Profile T camera-setting lease in `LeaseRegistry`.
pub fn acquire_profile_t_lease(
    leases: &mut LeaseRegistry,
    policy: &ProfileTMediaPolicy,
    holder_region: &str,
    ttl_ns: u64,
    now: TimestampNs,
) -> Result<Lease, ProfileTConfigError> {
    policy.validate()?;
    if ttl_ns == 0 || ttl_ns > policy.max_lease_ttl_ns {
        return Err(ProfileTConfigError::LeaseTtlExceeded {
            requested_ns: ttl_ns,
            max_ns: policy.max_lease_ttl_ns,
        });
    }
    leases
        .acquire(&policy.resource_id(), holder_region, Some(ttl_ns), now)
        .map_err(ProfileTConfigError::Lease)
}

/// Phase 1: validates target Profile T encoder configuration against owner policy and `INV-008`,
/// builds exact Media2 `SetVideoEncoderConfiguration` SOAP XML, and prepares the effect under
/// `(RuntimeGrant::CameraSettingPrepare, RuntimeGrant::CameraSettingCommit)`.
#[allow(clippy::too_many_arguments)]
pub fn prepare_profile_t_config(
    coordinator: &mut EffectCoordinator,
    authority: &AuthorityCx,
    tree: &mut RegionTree,
    leases: &mut LeaseRegistry,
    policy: &ProfileTMediaPolicy,
    operation: &OperationId,
    idempotency_key: IdempotencyKey,
    prior_config: &ProfileTVideoEncoderConfig,
    target_config: ProfileTVideoEncoderConfig,
    fence: u64,
    now: TimestampNs,
    pressure: ResourcePressure,
) -> Result<PreparedProfileTConfig, ProfileTConfigError> {
    policy.validate()?;
    policy.check_config(&target_config)?;
    if pressure == ResourcePressure::Critical {
        return Err(ProfileTConfigError::ResourcePressureRefused);
    }

    let soap_request = set_media2_video_encoder_configuration_request(&target_config)
        .map_err(ProfileTConfigError::Wire)?;
    let request_digest = ContentDigest::sha256(soap_request.body());
    let policy_digest = policy.digest();
    let prior_gen = encoder_config_generation_digest(prior_config);
    let target_gen = encoder_config_generation_digest(&target_config);
    let resource = policy.resource_id();
    let predicate = format!(
        "profile_t:{}:token={}:{}x{}@{}kbps",
        policy.sensor_id,
        target_config.token,
        target_config.width,
        target_config.height,
        target_config.bitrate_limit_kbps
    );

    let prepared = coordinator
        .prepare(
            authority,
            tree,
            leases,
            PrepareSpec {
                operation,
                idempotency_key,
                request_digest,
                precondition_digest: policy_digest,
                resource: &resource,
                fence,
                prepare_grant: RuntimeGrant::CameraSettingPrepare,
                commit_grant: RuntimeGrant::CameraSettingCommit,
                terminal_predicate: &predicate,
            },
            now,
        )
        .map_err(ProfileTConfigError::Coordinator)?;

    Ok(PreparedProfileTConfig {
        prepared,
        policy_generation: policy.policy_generation,
        policy_digest,
        sensor_id: policy.sensor_id.clone(),
        prior_config_generation: prior_gen,
        target_config,
        target_config_generation: target_gen,
        soap_request,
        request_digest,
        fence,
    })
}

/// Phase 2: revalidates policy, audio-off lock, approval, active lease, and monotone fence,
/// committing the prepared Profile T configuration into a single-use dispatch permit.
#[allow(clippy::too_many_arguments)]
pub fn commit_profile_t_config(
    coordinator: &mut EffectCoordinator,
    authority: &AuthorityCx,
    tree: &RegionTree,
    leases: &mut LeaseRegistry,
    current_policy: &ProfileTMediaPolicy,
    prepared: PreparedProfileTConfig,
    now: TimestampNs,
    pressure: ResourcePressure,
) -> Result<CommittedProfileTConfig, ProfileTConfigError> {
    current_policy.validate()?;
    current_policy.check_config(&prepared.target_config)?;
    if pressure == ResourcePressure::Critical {
        return Err(ProfileTConfigError::ResourcePressureRefused);
    }

    let approval = CommitApproval {
        prepared_digest: prepared.prepared.digest(),
        current_precondition_digest: current_policy.digest(),
    };
    let committed = coordinator
        .commit(authority, tree, leases, prepared.prepared, now, approval)
        .map_err(|err| ProfileTConfigError::Coordinator(err.error().clone()))?;

    Ok(CommittedProfileTConfig {
        committed,
        policy_generation: prepared.policy_generation,
        policy_digest: prepared.policy_digest,
        sensor_id: prepared.sensor_id,
        prior_config_generation: prepared.prior_config_generation,
        target_config: prepared.target_config,
        target_config_generation: prepared.target_config_generation,
        soap_request: prepared.soap_request,
        request_digest: prepared.request_digest,
        fence: prepared.fence,
    })
}

/// Cooperatively cancels an uncommitted Profile T configuration preparation.
pub fn cancel_prepared_profile_t_config(
    coordinator: &mut EffectCoordinator,
    tree: &mut RegionTree,
    authority: &AuthorityCx,
    prepared: PreparedProfileTConfig,
    cancel_evidence: ContentDigest,
    note: &str,
    now: TimestampNs,
) -> Result<ProfileTConfigReceipt, ProfileTConfigError> {
    let op_id = prepared.prepared.operation().to_string();
    coordinator
        .cancel_prepared(tree, authority, prepared.prepared, cancel_evidence, now)
        .map_err(|err| ProfileTConfigError::Coordinator(err.error().clone()))?;

    Ok(seal_profile_t_receipt(
        op_id,
        prepared.sensor_id,
        prepared.policy_generation,
        prepared.policy_digest,
        prepared.fence,
        prepared.prior_config_generation,
        prepared.target_config_generation,
        None,
        prepared.request_digest,
        EffectState::Cancelled,
        Some(cancel_evidence),
        Some(note.to_owned()),
        now,
    ))
}

/// Phase 3a: parses camera `SetVideoEncoderConfigurationResponse` and transitions ONLY to
/// `EffectState::AdapterAccepted` (never terminal `Verified`).
pub fn record_profile_t_adapter_accepted(
    coordinator: &mut EffectCoordinator,
    committed: &mut CommittedProfileTConfig,
    raw_set_response_xml: &[u8],
    now: TimestampNs,
) -> Result<ContentDigest, ProfileTConfigError> {
    parse_set_media2_video_encoder_configuration_response(raw_set_response_xml)
        .map_err(ProfileTConfigError::Wire)?;
    let digest = ContentDigest::sha256(raw_set_response_xml);
    coordinator
        .adapter_accepted(&mut committed.committed, Some(digest), now)
        .map_err(ProfileTConfigError::Coordinator)?;
    Ok(digest)
}

/// Phase 3b: preserves explicit `EffectState::Indeterminate` on timeout / lost ACK after dispatch.
pub fn record_profile_t_indeterminate(
    coordinator: &mut EffectCoordinator,
    tree: &mut RegionTree,
    authority: &AuthorityCx,
    committed: CommittedProfileTConfig,
    note: &str,
    now: TimestampNs,
) -> Result<(CommittedProfileTConfig, ProfileTConfigReceipt), ProfileTConfigError> {
    let op_id = committed.committed.operation().to_string();
    let retained = coordinator
        .indeterminate(tree, authority, committed.committed, Some(note), now)
        .map_err(|err| ProfileTConfigError::Coordinator(err.error().clone()))?;

    let receipt = seal_profile_t_receipt(
        op_id,
        committed.sensor_id.clone(),
        committed.policy_generation,
        committed.policy_digest,
        committed.fence,
        committed.prior_config_generation,
        committed.target_config_generation,
        None,
        committed.request_digest,
        EffectState::Indeterminate,
        None,
        Some(note.to_owned()),
        now,
    );
    Ok((
        CommittedProfileTConfig {
            committed: retained,
            ..committed
        },
        receipt,
    ))
}

/// Phase 4: independently verifies camera state against a raw `GetVideoEncoderConfigurationsResponse`
/// XML read-back, refusing silent codec downgrades, audio activation, or bitrate/resolution drift.
#[allow(clippy::too_many_arguments)]
pub fn verify_profile_t_readback(
    coordinator: &mut EffectCoordinator,
    tree: &mut RegionTree,
    authority: &AuthorityCx,
    policy: &ProfileTMediaPolicy,
    mut committed: CommittedProfileTConfig,
    raw_get_configs_xml: &[u8],
    now: TimestampNs,
) -> Result<ProfileTConfigReceipt, ProfileTConfigError> {
    policy.validate()?;
    let configs = parse_media2_video_encoder_configurations(raw_get_configs_xml)
        .map_err(ProfileTConfigError::Wire)?;
    let evidence_digest = ContentDigest::sha256(raw_get_configs_xml);
    let op_id = committed.committed.operation().to_string();

    let Some(observed) = configs
        .iter()
        .find(|c| c.token == committed.target_config.token)
    else {
        coordinator
            .failed(
                tree,
                authority,
                committed.committed,
                Some(evidence_digest),
                "target encoder token absent from read-back",
                now,
            )
            .map_err(|err| ProfileTConfigError::Coordinator(err.error().clone()))?;
        return Err(ProfileTConfigError::DeviceConfigDriftRejected(
            "target encoder token absent from read-back".to_owned(),
        ));
    };

    // Enforce policy compliance AND exact codec + resolution agreement (no silent downgrade!).
    if let Err(err) = policy.check_config(observed) {
        coordinator
            .failed(
                tree,
                authority,
                committed.committed,
                Some(evidence_digest),
                "read-back encoder configuration violates Profile T policy",
                now,
            )
            .map_err(|e| ProfileTConfigError::Coordinator(e.error().clone()))?;
        return Err(err);
    }

    if observed.encoding != committed.target_config.encoding
        || observed.width != committed.target_config.width
        || observed.height != committed.target_config.height
    {
        let msg = format!(
            "camera silently mutated codec/resolution: expected {:?} {}x{}, observed {:?} {}x{}",
            committed.target_config.encoding,
            committed.target_config.width,
            committed.target_config.height,
            observed.encoding,
            observed.width,
            observed.height
        );
        coordinator
            .failed(
                tree,
                authority,
                committed.committed,
                Some(evidence_digest),
                &msg,
                now,
            )
            .map_err(|e| ProfileTConfigError::Coordinator(e.error().clone()))?;
        return Err(ProfileTConfigError::DeviceConfigDriftRejected(msg));
    }

    let observed_gen = encoder_config_generation_digest(observed);
    let verified_at = TimestampNs(
        now.0
            .checked_add(1)
            .ok_or(ProfileTConfigError::InvalidPolicy("timestamp overflow"))?,
    );
    let current_state = coordinator
        .state(&committed.committed)
        .map_err(ProfileTConfigError::Coordinator)?;
    if current_state == EffectState::Indeterminate {
        coordinator
            .reconcile(
                tree,
                authority,
                committed.committed.as_ref(),
                Reconciliation::Observed(evidence_digest),
                now,
            )
            .map_err(ProfileTConfigError::Coordinator)?;
        coordinator
            .reconcile(
                tree,
                authority,
                committed.committed.as_ref(),
                Reconciliation::Verified(evidence_digest),
                verified_at,
            )
            .map_err(ProfileTConfigError::Coordinator)?;
    } else {
        coordinator
            .observed(&mut committed.committed, evidence_digest, now)
            .map_err(ProfileTConfigError::Coordinator)?;
        coordinator
            .verified(
                tree,
                authority,
                committed.committed,
                evidence_digest,
                verified_at,
            )
            .map_err(|err| ProfileTConfigError::Coordinator(err.error().clone()))?;
    }

    Ok(seal_profile_t_receipt(
        op_id,
        committed.sensor_id,
        committed.policy_generation,
        committed.policy_digest,
        committed.fence,
        committed.prior_config_generation,
        committed.target_config_generation,
        Some(observed_gen),
        committed.request_digest,
        EffectState::Verified,
        Some(evidence_digest),
        None,
        verified_at,
    ))
}

const fn encoding_tag(enc: VideoEncoding) -> u8 {
    match enc {
        VideoEncoding::H264 => 1,
        VideoEncoding::H265 => 2,
        VideoEncoding::Jpeg => 3,
        VideoEncoding::Mpeg4 => 4,
        VideoEncoding::Unsupported => 5,
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_profile_t_receipt(
    operation_id: String,
    sensor_id: String,
    policy_generation: u64,
    policy_digest: ContentDigest,
    fence: u64,
    prior_config_generation: ContentDigest,
    target_config_generation: ContentDigest,
    observed_config_generation: Option<ContentDigest>,
    request_digest: ContentDigest,
    final_state: EffectState,
    evidence_digest: Option<ContentDigest>,
    note: Option<String>,
    sealed_at: TimestampNs,
) -> ProfileTConfigReceipt {
    let mut receipt = ProfileTConfigReceipt {
        adapter_row_id: ADP_ONVIF_T_ROW_ID.to_owned(),
        adapter_generation: ADP_ONVIF_T_GENERATION.to_owned(),
        operation_id,
        sensor_id,
        policy_generation,
        policy_digest,
        fence,
        prior_config_generation,
        target_config_generation,
        observed_config_generation,
        request_digest,
        final_state,
        evidence_digest,
        note,
        audio_off_verified: true,
        sealed_at,
        receipt_digest: ContentDigest::sha256(b""),
    };
    receipt.receipt_digest = compute_profile_t_receipt_digest(&receipt);
    receipt
}

fn compute_profile_t_receipt_digest(r: &ProfileTConfigReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(ONVIF_PROFILE_T_CONFIG_RECEIPT_DOMAIN);
    e.text(&r.adapter_row_id);
    e.text(&r.adapter_generation);
    e.text(&r.operation_id);
    e.text(&r.sensor_id);
    e.u64(r.policy_generation);
    e.digest(r.policy_digest);
    e.u64(r.fence);
    e.digest(r.prior_config_generation);
    e.digest(r.target_config_generation);
    encode_opt_digest(&mut e, r.observed_config_generation);
    e.digest(r.request_digest);
    e.text(r.final_state.as_str());
    encode_opt_digest(&mut e, r.evidence_digest);
    match r.note.as_deref() {
        Some(n) => {
            e.bool(true);
            e.text(n);
        }
        None => e.bool(false),
    }
    e.bool(r.audio_off_verified);
    e.i128(r.sealed_at.0);
    ContentDigest::sha256(&e.finish())
}

fn encode_opt_digest(e: &mut CanonicalEncoder, d: Option<ContentDigest>) {
    match d {
        Some(v) => {
            e.bool(true);
            e.digest(v);
        }
        None => e.bool(false),
    }
}
