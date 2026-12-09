#![forbid(unsafe_code)]
//! Canonical memory-reset reason taxonomy for stateful streaming semantic observers (`SSO-02`).
//!
//! Semantic plane: `"cognition"`.
//!
//! Kept in `fss-core` so `fss-fusion::RegimeResetReason` v1 wire tags remain untouched while
//! every observer layer shares one closed, deterministically tagged reset reason enum.

use core::fmt;
use core::str::FromStr;

use crate::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContractError};

/// Closed taxonomy of reasons a stateful semantic observer MUST increment `memory_epoch`,
/// zero/clear buffered pre-roll frames, allocate a fresh CSPRNG `session_id`, and drop
/// in-flight responses bound to the superseded epoch (`SSO-02`, §7.3).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum ObserverResetReason {
    /// Active privacy `MaskBinding` was added, modified, or removed.
    PrivacyMaskChanged = 1,
    /// Manifest `egress_extra_mask_rects` or egress policy changed on reload.
    EgressPolicyChanged = 2,
    /// Sensor OSD ignore rectangles changed.
    OsdMaskChanged = 3,
    /// Camera moved via an authorized `CAP-PTZ-COMMIT-001` PTZ transition.
    PtzMoved = 4,
    /// Stream generation reconnected or decoded frame resolution changed.
    StreamResolutionOrGenerationChanged = 5,
    /// Global or per-sensor perception privacy refusal is active.
    PrivacyRefusalActive = 6,
    /// Operator activated a privacy pause (`PRIVACY.md` §11).
    OperatorPrivacyPause = 7,
    /// `FootageRightsProfile` lease expired or was revoked (`VIT-010`).
    FootageRightsExpired = 8,
    /// Vault secret was rotated/revoked or hit the `<= 900s` lease TTL fence.
    SecretRotatedOrRevoked = 9,
    /// Source coverage gap exceeded `max_gap_for_memory_ns`.
    CoverageGap = 10,
    /// Optical health hold engaged or sensor calibration drifted.
    SensorDegraded = 11,
    /// Watch contract was revoked or a `CAP-DELETE-COMMIT-001` deletion committed.
    PolicyRevokedOrDeleted = 12,
    /// Sustained conflict against stateless drift cross-check (`>= 2` consecutive eligible beats).
    RecurrentDriftDetected = 13,
    /// Active observer backend failed over or switched to a different provider/model.
    ProviderSwitched = 14,
    /// Periodic memory-hygiene ceiling reached (e.g., max session or memory age).
    PeriodicMemoryHygiene = 15,
    /// Observer session closed normally or drained on shutdown/cancellation.
    SessionClosed = 16,
    /// Operator adjudicated a prior alert as a false alarm, requiring fresh observer memory.
    OperatorAdjudicatedFalseAlarm = 17,
}

impl ObserverResetReason {
    /// All 17 canonical [`ObserverResetReason`] variants in ascending tag order (`1..=17`).
    pub const ALL: [Self; 17] = [
        Self::PrivacyMaskChanged,
        Self::EgressPolicyChanged,
        Self::OsdMaskChanged,
        Self::PtzMoved,
        Self::StreamResolutionOrGenerationChanged,
        Self::PrivacyRefusalActive,
        Self::OperatorPrivacyPause,
        Self::FootageRightsExpired,
        Self::SecretRotatedOrRevoked,
        Self::CoverageGap,
        Self::SensorDegraded,
        Self::PolicyRevokedOrDeleted,
        Self::RecurrentDriftDetected,
        Self::ProviderSwitched,
        Self::PeriodicMemoryHygiene,
        Self::SessionClosed,
        Self::OperatorAdjudicatedFalseAlarm,
    ];

    /// Stable canonical 1-based binary wire tag (`1..=17`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Decodes a canonical 1-based binary wire tag (`1..=17`), failing closed on unknown tags.
    ///
    /// # Errors
    /// Returns [`ContractError::UnknownEntryTag`] for `0` or `> 17`.
    pub const fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::PrivacyMaskChanged),
            2 => Ok(Self::EgressPolicyChanged),
            3 => Ok(Self::OsdMaskChanged),
            4 => Ok(Self::PtzMoved),
            5 => Ok(Self::StreamResolutionOrGenerationChanged),
            6 => Ok(Self::PrivacyRefusalActive),
            7 => Ok(Self::OperatorPrivacyPause),
            8 => Ok(Self::FootageRightsExpired),
            9 => Ok(Self::SecretRotatedOrRevoked),
            10 => Ok(Self::CoverageGap),
            11 => Ok(Self::SensorDegraded),
            12 => Ok(Self::PolicyRevokedOrDeleted),
            13 => Ok(Self::RecurrentDriftDetected),
            14 => Ok(Self::ProviderSwitched),
            15 => Ok(Self::PeriodicMemoryHygiene),
            16 => Ok(Self::SessionClosed),
            17 => Ok(Self::OperatorAdjudicatedFalseAlarm),
            other => Err(ContractError::UnknownEntryTag(other)),
        }
    }

    /// Returns the stable lowercase snake_case spelling of this reset reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrivacyMaskChanged => "privacy_mask_changed",
            Self::EgressPolicyChanged => "egress_policy_changed",
            Self::OsdMaskChanged => "osd_mask_changed",
            Self::PtzMoved => "ptz_moved",
            Self::StreamResolutionOrGenerationChanged => "stream_resolution_or_generation_changed",
            Self::PrivacyRefusalActive => "privacy_refusal_active",
            Self::OperatorPrivacyPause => "operator_privacy_pause",
            Self::FootageRightsExpired => "footage_rights_expired",
            Self::SecretRotatedOrRevoked => "secret_rotated_or_revoked",
            Self::CoverageGap => "coverage_gap",
            Self::SensorDegraded => "sensor_degraded",
            Self::PolicyRevokedOrDeleted => "policy_revoked_or_deleted",
            Self::RecurrentDriftDetected => "recurrent_drift_detected",
            Self::ProviderSwitched => "provider_switched",
            Self::PeriodicMemoryHygiene => "periodic_memory_hygiene",
            Self::SessionClosed => "session_closed",
            Self::OperatorAdjudicatedFalseAlarm => "operator_adjudicated_false_alarm",
        }
    }

    /// Parses a reset reason from its canonical lowercase snake_case spelling.
    ///
    /// # Errors
    /// Returns [`ContractError::InvalidIdentifier`] if `value` does not match a known reason.
    pub fn parse(value: &str) -> Result<Self, ContractError> {
        match value {
            "privacy_mask_changed" => Ok(Self::PrivacyMaskChanged),
            "egress_policy_changed" => Ok(Self::EgressPolicyChanged),
            "osd_mask_changed" => Ok(Self::OsdMaskChanged),
            "ptz_moved" => Ok(Self::PtzMoved),
            "stream_resolution_or_generation_changed" => {
                Ok(Self::StreamResolutionOrGenerationChanged)
            }
            "privacy_refusal_active" => Ok(Self::PrivacyRefusalActive),
            "operator_privacy_pause" => Ok(Self::OperatorPrivacyPause),
            "footage_rights_expired" => Ok(Self::FootageRightsExpired),
            "secret_rotated_or_revoked" => Ok(Self::SecretRotatedOrRevoked),
            "coverage_gap" => Ok(Self::CoverageGap),
            "sensor_degraded" => Ok(Self::SensorDegraded),
            "policy_revoked_or_deleted" => Ok(Self::PolicyRevokedOrDeleted),
            "recurrent_drift_detected" => Ok(Self::RecurrentDriftDetected),
            "provider_switched" => Ok(Self::ProviderSwitched),
            "periodic_memory_hygiene" => Ok(Self::PeriodicMemoryHygiene),
            "session_closed" => Ok(Self::SessionClosed),
            "operator_adjudicated_false_alarm" => Ok(Self::OperatorAdjudicatedFalseAlarm),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

impl fmt::Display for ObserverResetReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ObserverResetReason {
    type Err = ContractError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl CanonicalEncode for ObserverResetReason {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(self.tag());
    }
}

impl CanonicalDecode for ObserverResetReason {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::from_tag(decoder.u8()?)
    }
}
