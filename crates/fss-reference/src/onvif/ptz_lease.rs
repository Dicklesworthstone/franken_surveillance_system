#![forbid(unsafe_code)]
//! Leased, two-phase ONVIF PTZ prepare -> approve -> commit -> observe -> verify/reconcile
//! effect vertical contract (`FSS-050` / `fss-x4a.11.8`; `INV-005`, `INV-007`, `INV-016`,
//! `INV-024`, `INV-054`, `INV-062`).
//!
//! ## Architectural guarantees
//!
//! - **Canonical runtime wiring:** Directly composes with [`fss_runtime::lease::LeaseRegistry`]
//!   (`FSS-026`) and [`fss_runtime::effect::EffectCoordinator`] (`FSS-027`) using registered
//!   grants `(RuntimeGrant::PtzPrepare, RuntimeGrant::PtzCommit)` (`EFFECT-PTZ-001`).
//! - **Exclusive single-writer lease + monotone fencing:** Zombie holders presenting a stale,
//!   expired, released, or revoked fence are refused fail-closed at both prepare and commit.
//! - **`INV-054` privacy keepout zones:** Target pan/tilt coordinates inside any owner-declared
//!   privacy exclusion rectangle (e.g., neighbor windows) are refused BEFORE prepare and
//!   revalidated BEFORE commit.
//! - **Adapter acceptance != verification:** `AbsoluteMoveResponse` transitions to
//!   `EffectState::AdapterAccepted` ONLY; terminal `EffectState::Verified` requires an
//!   independent `GetStatusResponse` confirming `IDLE` within `position_tolerance_ppm`.
//! - **Lost ACK / timeout stays `Indeterminate`:** Timeout after dispatch records explicit
//!   `EffectState::Indeterminate` with reconciliation guidance and NEVER blindly resends.
//! - **Idempotency protection:** Reusing an `IdempotencyKey` with a different PTZ target or
//!   precondition fails closed via the canonical `EffectJournal`.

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

use super::wire::{
    PtzPositionPpm, PtzStatusSnapshot, SoapRequest, WireError, parse_ptz_absolute_move_response,
    parse_ptz_get_status_response, ptz_absolute_move_request,
};

/// Registered digest domain for owner PTZ safety & keepout policies
/// (`SCHEMA-DOMAIN-ONVIF-PTZ-POLICY-001`).
pub const ONVIF_PTZ_POLICY_DOMAIN: &str = "fss.onvif.ptz_policy.v1";

/// Registered digest domain for PTZ leased effect receipts
/// (`SCHEMA-DOMAIN-ONVIF-PTZ-EFFECT-001`).
pub const ONVIF_PTZ_EFFECT_RECEIPT_DOMAIN: &str = "fss.onvif.ptz_effect_receipt.v1";

/// Hard upper bound on privacy-exclusion keepout zones per PTZ camera policy.
pub const MAX_PTZ_KEEPOUT_ZONES: usize = 32;

/// Hard upper bound on a single PTZ exclusive lease duration (5 minutes).
pub const MAX_PTZ_LEASE_TTL_NS: u64 = 300_000_000_000;

/// Hard upper bound on post-move position verification tolerance (5% of full range).
pub const MAX_PTZ_TOLERANCE_PPM: i32 = 50_000;

/// Owner-declared privacy keepout rectangle in normalized pan/tilt ppm (`INV-054`).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PtzKeepoutZone {
    /// Stable keepout zone identifier (e.g., `"keepout:neighbor-window-east"`).
    pub zone_id: String,
    /// Inclusive lower pan bound in `[-1_000_000..=1_000_000]`.
    pub pan_min_ppm: i32,
    /// Inclusive upper pan bound in `[pan_min_ppm..=1_000_000]`.
    pub pan_max_ppm: i32,
    /// Inclusive lower tilt bound in `[-1_000_000..=1_000_000]`.
    pub tilt_min_ppm: i32,
    /// Inclusive upper tilt bound in `[tilt_min_ppm..=1_000_000]`.
    pub tilt_max_ppm: i32,
}

impl PtzKeepoutZone {
    /// Validates zone identifier and pan/tilt ordering.
    pub fn validate(&self) -> Result<(), PtzLeaseError> {
        if self.zone_id.is_empty()
            || self.zone_id.len() > 128
            || self.zone_id.chars().any(char::is_control)
        {
            return Err(PtzLeaseError::InvalidPolicy("invalid keepout zone_id"));
        }
        if self.pan_min_ppm < -1_000_000
            || self.pan_max_ppm > 1_000_000
            || self.pan_min_ppm > self.pan_max_ppm
            || self.tilt_min_ppm < -1_000_000
            || self.tilt_max_ppm > 1_000_000
            || self.tilt_min_ppm > self.tilt_max_ppm
        {
            return Err(PtzLeaseError::InvalidPolicy(
                "keepout zone pan/tilt bounds out of range",
            ));
        }
        Ok(())
    }

    /// True iff `pos` falls inside (including boundary) this privacy exclusion zone.
    #[must_use]
    pub const fn contains(&self, pos: PtzPositionPpm) -> bool {
        pos.pan_ppm >= self.pan_min_ppm
            && pos.pan_ppm <= self.pan_max_ppm
            && pos.tilt_ppm >= self.tilt_min_ppm
            && pos.tilt_ppm <= self.tilt_max_ppm
    }
}

/// Owner-declared immutable PTZ safety, soft-limit, lease, and privacy-keepout policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PtzSafetyPolicy {
    /// Non-zero immutable policy generation.
    pub policy_generation: u64,
    /// Stable enrolled sensor identifier (e.g., `"sensor:driveway-ptz"`).
    pub sensor_id: String,
    /// Exact ONVIF profile token bound to this PTZ resource.
    pub profile_token: String,
    /// Soft pan limits `[min..=max]` within `[-1_000_000..=1_000_000]`.
    pub pan_range_ppm: (i32, i32),
    /// Soft tilt limits `[min..=max]` within `[-1_000_000..=1_000_000]`.
    pub tilt_range_ppm: (i32, i32),
    /// Soft zoom limits `[min..=max]` within `[0..=1_000_000]`.
    pub zoom_range_ppm: (i32, i32),
    /// Post-move verification tolerance in ppm (`1..=MAX_PTZ_TOLERANCE_PPM`).
    pub position_tolerance_ppm: i32,
    /// Maximum exclusive PTZ lease TTL in nanoseconds (`1..=MAX_PTZ_LEASE_TTL_NS`).
    pub max_lease_ttl_ns: u64,
    /// Canonically sorted privacy-exclusion keepout zones (`INV-054`).
    pub keepout_zones: Vec<PtzKeepoutZone>,
}

impl PtzSafetyPolicy {
    /// Returns the canonical leased resource identity (`ptz:<sensor_id>`).
    #[must_use]
    pub fn resource_id(&self) -> String {
        format!("ptz:{}", self.sensor_id)
    }

    /// Validates all safety bounds, lease TTL limits, and keepout zones fail-closed.
    pub fn validate(&self) -> Result<(), PtzLeaseError> {
        if self.policy_generation == 0 {
            return Err(PtzLeaseError::InvalidGeneration);
        }
        if self.sensor_id.is_empty()
            || self.sensor_id.len() > 128
            || self.sensor_id.chars().any(char::is_control)
        {
            return Err(PtzLeaseError::InvalidPolicy("invalid sensor_id"));
        }
        if self.profile_token.is_empty()
            || self.profile_token.len() > 64
            || self.profile_token.chars().any(char::is_control)
        {
            return Err(PtzLeaseError::InvalidPolicy("invalid profile_token"));
        }
        if self.pan_range_ppm.0 < -1_000_000
            || self.pan_range_ppm.1 > 1_000_000
            || self.pan_range_ppm.0 > self.pan_range_ppm.1
            || self.tilt_range_ppm.0 < -1_000_000
            || self.tilt_range_ppm.1 > 1_000_000
            || self.tilt_range_ppm.0 > self.tilt_range_ppm.1
            || self.zoom_range_ppm.0 < 0
            || self.zoom_range_ppm.1 > 1_000_000
            || self.zoom_range_ppm.0 > self.zoom_range_ppm.1
        {
            return Err(PtzLeaseError::InvalidPolicy(
                "pan/tilt/zoom soft limits out of valid normalized range",
            ));
        }
        if !(1..=MAX_PTZ_TOLERANCE_PPM).contains(&self.position_tolerance_ppm) {
            return Err(PtzLeaseError::InvalidPolicy(
                "position_tolerance_ppm outside 1..=50_000",
            ));
        }
        if self.max_lease_ttl_ns == 0 || self.max_lease_ttl_ns > MAX_PTZ_LEASE_TTL_NS {
            return Err(PtzLeaseError::InvalidPolicy(
                "max_lease_ttl_ns outside 1..=300s",
            ));
        }
        if self.keepout_zones.len() > MAX_PTZ_KEEPOUT_ZONES {
            return Err(PtzLeaseError::InvalidPolicy(
                "keepout_zones exceeds MAX_PTZ_KEEPOUT_ZONES",
            ));
        }
        for z in &self.keepout_zones {
            z.validate()?;
        }
        Ok(())
    }

    /// Checks a target PTZ position against soft mechanical limits and every privacy keepout zone.
    pub fn check_target(&self, target: PtzPositionPpm) -> Result<(), PtzLeaseError> {
        target.validate().map_err(PtzLeaseError::Wire)?;
        if target.pan_ppm < self.pan_range_ppm.0
            || target.pan_ppm > self.pan_range_ppm.1
            || target.tilt_ppm < self.tilt_range_ppm.0
            || target.tilt_ppm > self.tilt_range_ppm.1
            || target.zoom_ppm < self.zoom_range_ppm.0
            || target.zoom_ppm > self.zoom_range_ppm.1
        {
            return Err(PtzLeaseError::TargetOutOfSoftLimits(target));
        }
        for zone in &self.keepout_zones {
            if zone.contains(target) {
                return Err(PtzLeaseError::PrivacyKeepoutViolation {
                    zone_id: zone.zone_id.clone(),
                    target,
                });
            }
        }
        Ok(())
    }

    /// Canonical SHA-256 policy digest (`SCHEMA-DOMAIN-ONVIF-PTZ-POLICY-001`), used as the
    /// two-phase precondition digest so any policy/keepout drift between prepare and commit
    /// invalidates the prepared move fail-closed.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut sorted_zones = self.keepout_zones.clone();
        sorted_zones.sort();

        let mut e = CanonicalEncoder::new();
        e.text(ONVIF_PTZ_POLICY_DOMAIN);
        e.u64(self.policy_generation);
        e.text(&self.sensor_id);
        e.text(&self.profile_token);
        e.i128(i128::from(self.pan_range_ppm.0));
        e.i128(i128::from(self.pan_range_ppm.1));
        e.i128(i128::from(self.tilt_range_ppm.0));
        e.i128(i128::from(self.tilt_range_ppm.1));
        e.i128(i128::from(self.zoom_range_ppm.0));
        e.i128(i128::from(self.zoom_range_ppm.1));
        e.i128(i128::from(self.position_tolerance_ppm));
        e.u64(self.max_lease_ttl_ns);
        e.u64(sorted_zones.len() as u64);
        for z in &sorted_zones {
            e.text(&z.zone_id);
            e.i128(i128::from(z.pan_min_ppm));
            e.i128(i128::from(z.pan_max_ppm));
            e.i128(i128::from(z.tilt_min_ppm));
            e.i128(i128::from(z.tilt_max_ppm));
        }
        ContentDigest::sha256(&e.finish())
    }
}

/// Phase 1 handle returned by [`prepare_ptz_move`]. Holding this grants ZERO dispatch authority.
#[derive(Clone)]
pub struct PreparedPtzMove {
    /// Inert runtime effect preparation handle (from `fss_runtime::EffectCoordinator`).
    pub prepared: PreparedEffect,
    /// Governing policy generation at prepare time.
    pub policy_generation: u64,
    /// Governing policy digest at prepare time (`precondition_digest`).
    pub policy_digest: ContentDigest,
    /// Sensor identifier.
    pub sensor_id: String,
    /// Bound profile token.
    pub profile_token: String,
    /// Requested target position.
    pub target: PtzPositionPpm,
    /// Exact immutable ONVIF `AbsoluteMove` SOAP request.
    pub soap_request: SoapRequest,
    /// SHA-256 digest of the canonical SOAP request body.
    pub request_digest: ContentDigest,
    /// Exclusive lease fence bound at prepare time.
    pub fence: u64,
}

impl fmt::Debug for PreparedPtzMove {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedPtzMove")
            .field("operation", self.prepared.operation())
            .field("sensor_id", &self.sensor_id)
            .field("target", &self.target)
            .field("fence", &self.fence)
            .field("policy_generation", &self.policy_generation)
            .finish()
    }
}

/// Phase 2 dispatch permit returned ONLY by [`commit_ptz_move`] after revalidating approval,
/// active exclusive lease, non-stale fence, authority, and keepout policy.
pub struct CommittedPtzMove {
    /// Single-use runtime dispatch permit (from `fss_runtime::EffectCoordinator::commit`).
    pub committed: CommittedEffect,
    /// Governing policy generation.
    pub policy_generation: u64,
    /// Governing policy digest.
    pub policy_digest: ContentDigest,
    /// Sensor identifier.
    pub sensor_id: String,
    /// Target PTZ position.
    pub target: PtzPositionPpm,
    /// Exact immutable ONVIF `AbsoluteMove` SOAP request authorized for single dispatch.
    pub soap_request: SoapRequest,
    /// SHA-256 digest of the canonical SOAP request body.
    pub request_digest: ContentDigest,
    /// Exclusive lease fence verified at commit.
    pub fence: u64,
}

impl fmt::Debug for CommittedPtzMove {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommittedPtzMove")
            .field("operation", self.committed.operation())
            .field("sensor_id", &self.sensor_id)
            .field("target", &self.target)
            .field("fence", &self.fence)
            .finish()
    }
}

/// Immutable, tamper-evident PTZ effect lifecycle receipt
/// (`SCHEMA-DOMAIN-ONVIF-PTZ-EFFECT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PtzEffectReceipt {
    /// Operation identity.
    pub operation_id: String,
    /// Sensor identifier.
    pub sensor_id: String,
    /// Governing policy generation.
    pub policy_generation: u64,
    /// Governing policy digest.
    pub policy_digest: ContentDigest,
    /// Exclusive lease fence that governed this PTZ operation.
    pub fence: u64,
    /// Target pan/tilt/zoom position in ppm.
    pub target: PtzPositionPpm,
    /// SHA-256 of the exact ONVIF `AbsoluteMove` SOAP payload.
    pub request_digest: ContentDigest,
    /// Exact canonical runtime `EffectState` (`Verified`, `Failed`, `Cancelled`, `Indeterminate`).
    pub final_state: EffectState,
    /// Independently observed camera position from `GetStatusResponse` (if observed).
    pub observed_position: Option<PtzPositionPpm>,
    /// SHA-256 of raw `GetStatusResponse` / cancel / failure evidence bytes.
    pub evidence_digest: Option<ContentDigest>,
    /// Optional secret-free reconciliation or failure note.
    pub note: Option<String>,
    /// Timestamp when this receipt was sealed.
    pub sealed_at: TimestampNs,
    /// Canonical SHA-256 digest under [`ONVIF_PTZ_EFFECT_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl PtzEffectReceipt {
    /// Independently verifies receipt digest integrity and terminal state invariants.
    pub fn verify(&self) -> Result<(), PtzLeaseError> {
        if self.fence == 0 || self.policy_generation == 0 {
            return Err(PtzLeaseError::ReceiptTampered);
        }
        if self.final_state == EffectState::Verified
            && (self.observed_position.is_none() || self.evidence_digest.is_none())
        {
            return Err(PtzLeaseError::ReceiptTampered);
        }
        if self.final_state == EffectState::Indeterminate && self.note.is_none() {
            return Err(PtzLeaseError::ReceiptTampered);
        }
        if compute_ptz_receipt_digest(self) != self.receipt_digest {
            return Err(PtzLeaseError::ReceiptTampered);
        }
        Ok(())
    }
}

/// Typed fail-closed errors for leased PTZ operations.
#[derive(Clone, Debug, PartialEq)]
pub enum PtzLeaseError {
    /// Policy generation is zero or stale.
    InvalidGeneration,
    /// Policy specification failed validation.
    InvalidPolicy(&'static str),
    /// Requested lease TTL exceeds policy ceiling or is zero.
    LeaseTtlExceeded {
        /// Requested TTL in nanoseconds.
        requested_ns: u64,
        /// Policy maximum in nanoseconds.
        max_ns: u64,
    },
    /// Target pan/tilt/zoom exceeds soft mechanical limits.
    TargetOutOfSoftLimits(PtzPositionPpm),
    /// `INV-054`: target or observed position violates an owner privacy keepout zone.
    PrivacyKeepoutViolation {
        /// Violated keepout zone identifier.
        zone_id: String,
        /// Violating coordinates.
        target: PtzPositionPpm,
    },
    /// Critical host resource pressure refused PTZ prepare/commit.
    ResourcePressureRefused,
    /// Underlying `fss_runtime::lease::LeaseRegistry` refusal (e.g., `Held`, `StaleFence`, `LeaseExpired`).
    Lease(LeaseError),
    /// Underlying `fss_runtime::effect::EffectCoordinator` refusal (e.g., idempotency conflict,
    /// missing `CAP-PTZ-PREPARE-001` / `CAP-PTZ-COMMIT-001`, precondition mismatch, stale fence).
    Coordinator(EffectCoordError),
    /// ONVIF PTZ v2.0 SOAP wire parse/build refusal.
    Wire(WireError),
    /// Camera `GetStatusResponse` reports the axis is still moving (`Observed`, NOT yet `Verified`).
    StillMoving {
        /// Parsed status snapshot from camera.
        status: PtzStatusSnapshot,
    },
    /// Camera settled (`IDLE`) outside `position_tolerance_ppm` or without reporting coordinates.
    PositionVerificationMismatch {
        /// Target coordinates.
        target: PtzPositionPpm,
        /// Camera-reported coordinates (if any).
        observed: Option<PtzPositionPpm>,
        /// Allowed tolerance in ppm.
        tolerance_ppm: i32,
    },
    /// Receipt digest or state invariant check failed.
    ReceiptTampered,
}

impl PtzLeaseError {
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
            Self::Coordinator(EffectCoordError::Grant { .. })
            | Self::PrivacyKeepoutViolation { .. } => "ERR-AUTH-DENIED-001",
            Self::ResourcePressureRefused => "ERR-BUDGET-EXHAUSTED-001",
            Self::StillMoving { .. } => "ERR-EFFECT-INDETERMINATE-001",
            _ => "ERR-OP-EXECUTION-FAILED-001",
        }
    }
}

impl fmt::Display for PtzLeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.stable_id(), self)
    }
}

impl std::error::Error for PtzLeaseError {}

/// Acquires an exclusive single-writer PTZ lease with a fresh monotone fence in `LeaseRegistry`.
pub fn acquire_ptz_lease(
    leases: &mut LeaseRegistry,
    policy: &PtzSafetyPolicy,
    holder_region: &str,
    ttl_ns: u64,
    now: TimestampNs,
) -> Result<Lease, PtzLeaseError> {
    policy.validate()?;
    if ttl_ns == 0 || ttl_ns > policy.max_lease_ttl_ns {
        return Err(PtzLeaseError::LeaseTtlExceeded {
            requested_ns: ttl_ns,
            max_ns: policy.max_lease_ttl_ns,
        });
    }
    leases
        .acquire(&policy.resource_id(), holder_region, Some(ttl_ns), now)
        .map_err(PtzLeaseError::Lease)
}

/// Phase 1: validates target limits & privacy keepout zones, builds exact ONVIF `AbsoluteMove`
/// SOAP XML, checks active lease/fence, and prepares the effect + region obligation inside
/// `fss_runtime::EffectCoordinator` under `(PtzPrepare, PtzCommit)`.
#[allow(clippy::too_many_arguments)]
pub fn prepare_ptz_move(
    coordinator: &mut EffectCoordinator,
    authority: &AuthorityCx,
    tree: &mut RegionTree,
    leases: &mut LeaseRegistry,
    policy: &PtzSafetyPolicy,
    operation: &OperationId,
    idempotency_key: IdempotencyKey,
    target: PtzPositionPpm,
    fence: u64,
    now: TimestampNs,
    pressure: ResourcePressure,
) -> Result<PreparedPtzMove, PtzLeaseError> {
    policy.validate()?;
    policy.check_target(target)?;
    if pressure == ResourcePressure::Critical {
        return Err(PtzLeaseError::ResourcePressureRefused);
    }

    let soap_request =
        ptz_absolute_move_request(&policy.profile_token, target).map_err(PtzLeaseError::Wire)?;
    let request_digest = ContentDigest::sha256(soap_request.body());
    let policy_digest = policy.digest();
    let resource = policy.resource_id();
    let predicate = format!(
        "ptz:{}:reached({},{},{},tol={})",
        policy.sensor_id,
        target.pan_ppm,
        target.tilt_ppm,
        target.zoom_ppm,
        policy.position_tolerance_ppm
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
                prepare_grant: RuntimeGrant::PtzPrepare,
                commit_grant: RuntimeGrant::PtzCommit,
                terminal_predicate: &predicate,
            },
            now,
        )
        .map_err(PtzLeaseError::Coordinator)?;

    Ok(PreparedPtzMove {
        prepared,
        policy_generation: policy.policy_generation,
        policy_digest,
        sensor_id: policy.sensor_id.clone(),
        profile_token: policy.profile_token.clone(),
        target,
        soap_request,
        request_digest,
        fence,
    })
}

/// Phase 2: revalidates keepout zones, policy digest, approval, authority, active exclusive
/// lease, and monotone fence, committing the prepared PTZ move into a single-use dispatch permit.
#[allow(clippy::too_many_arguments)]
pub fn commit_ptz_move(
    coordinator: &mut EffectCoordinator,
    authority: &AuthorityCx,
    tree: &RegionTree,
    leases: &mut LeaseRegistry,
    current_policy: &PtzSafetyPolicy,
    prepared: PreparedPtzMove,
    now: TimestampNs,
    pressure: ResourcePressure,
) -> Result<CommittedPtzMove, PtzLeaseError> {
    current_policy.validate()?;
    current_policy.check_target(prepared.target)?;
    if pressure == ResourcePressure::Critical {
        return Err(PtzLeaseError::ResourcePressureRefused);
    }
    let approval = CommitApproval {
        prepared_digest: prepared.prepared.digest(),
        current_precondition_digest: current_policy.digest(),
    };
    let committed = coordinator
        .commit(authority, tree, leases, prepared.prepared, now, approval)
        .map_err(|err| PtzLeaseError::Coordinator(err.error().clone()))?;

    Ok(CommittedPtzMove {
        committed,
        policy_generation: prepared.policy_generation,
        policy_digest: prepared.policy_digest,
        sensor_id: prepared.sensor_id,
        target: prepared.target,
        soap_request: prepared.soap_request,
        request_digest: prepared.request_digest,
        fence: prepared.fence,
    })
}

/// Cooperatively cancels an uncommitted [`PreparedPtzMove`], settling the region obligation
/// cleanly with zero wire dispatch.
pub fn cancel_prepared_ptz_move(
    coordinator: &mut EffectCoordinator,
    tree: &mut RegionTree,
    authority: &AuthorityCx,
    prepared: PreparedPtzMove,
    cancel_evidence: ContentDigest,
    note: &str,
    now: TimestampNs,
) -> Result<PtzEffectReceipt, PtzLeaseError> {
    let op_id = prepared.prepared.operation().to_string();
    coordinator
        .cancel_prepared(tree, authority, prepared.prepared, cancel_evidence, now)
        .map_err(|err| PtzLeaseError::Coordinator(err.error().clone()))?;

    Ok(seal_ptz_receipt(
        op_id,
        prepared.sensor_id,
        prepared.policy_generation,
        prepared.policy_digest,
        prepared.fence,
        prepared.target,
        prepared.request_digest,
        EffectState::Cancelled,
        None,
        Some(cancel_evidence),
        Some(note.to_owned()),
        now,
    ))
}

/// Phase 3a: parses a camera `AbsoluteMoveResponse` SOAP reply and advances the effect state
/// ONLY to `EffectState::AdapterAccepted` (never terminal `Verified`).
pub fn record_ptz_adapter_accepted(
    coordinator: &mut EffectCoordinator,
    committed: &mut CommittedPtzMove,
    raw_move_response_xml: &[u8],
    now: TimestampNs,
) -> Result<ContentDigest, PtzLeaseError> {
    parse_ptz_absolute_move_response(raw_move_response_xml).map_err(PtzLeaseError::Wire)?;
    let acceptance_digest = ContentDigest::sha256(raw_move_response_xml);
    coordinator
        .adapter_accepted(&mut committed.committed, Some(acceptance_digest), now)
        .map_err(PtzLeaseError::Coordinator)?;
    Ok(acceptance_digest)
}

/// Phase 3b (lost ACK / timeout): preserves explicit `EffectState::Indeterminate` with a
/// mandatory reconciliation note, returning the retained dispatch permit + indeterminate receipt
/// so the operator/reconciler can inspect via `GetStatus` without blindly resending `AbsoluteMove`.
pub fn record_ptz_indeterminate(
    coordinator: &mut EffectCoordinator,
    tree: &mut RegionTree,
    authority: &AuthorityCx,
    committed: CommittedPtzMove,
    reconciliation_note: &str,
    now: TimestampNs,
) -> Result<(CommittedPtzMove, PtzEffectReceipt), PtzLeaseError> {
    let op_id = committed.committed.operation().to_string();
    let retained = coordinator
        .indeterminate(
            tree,
            authority,
            committed.committed,
            Some(reconciliation_note),
            now,
        )
        .map_err(|err| PtzLeaseError::Coordinator(err.error().clone()))?;

    let receipt = seal_ptz_receipt(
        op_id,
        committed.sensor_id.clone(),
        committed.policy_generation,
        committed.policy_digest,
        committed.fence,
        committed.target,
        committed.request_digest,
        EffectState::Indeterminate,
        None,
        None,
        Some(reconciliation_note.to_owned()),
        now,
    );

    Ok((
        CommittedPtzMove {
            committed: retained,
            ..committed
        },
        receipt,
    ))
}

/// Phase 4: independently verifies physical completion against a raw ONVIF `GetStatusResponse`
/// XML reply.
///
/// - If camera reports `MOVING` -> records observation digest and returns `Err(StillMoving)`
///   without prematurely marking `Verified`.
/// - If camera is `IDLE` inside a privacy keepout zone or outside `position_tolerance_ppm` ->
///   settles the effect as `Failed` with evidence and returns an error.
/// - If camera is `IDLE` within `position_tolerance_ppm` and clear of all keepout zones ->
///   advances `Observed -> Verified`, discharges the region obligation, and returns the sealed
///   [`PtzEffectReceipt`].
#[allow(clippy::too_many_arguments)]
pub fn observe_and_verify_ptz_status(
    coordinator: &mut EffectCoordinator,
    tree: &mut RegionTree,
    authority: &AuthorityCx,
    policy: &PtzSafetyPolicy,
    mut committed: CommittedPtzMove,
    raw_get_status_xml: &[u8],
    now: TimestampNs,
) -> Result<PtzEffectReceipt, PtzLeaseError> {
    policy.validate()?;
    let status = parse_ptz_get_status_response(raw_get_status_xml).map_err(PtzLeaseError::Wire)?;
    let status_digest = ContentDigest::sha256(raw_get_status_xml);
    let op_id = committed.committed.operation().to_string();

    if status.is_moving() {
        let _ = coordinator.observed(&mut committed.committed, status_digest, now);
        return Err(PtzLeaseError::StillMoving { status });
    }

    let Some(observed_pos) = status.position else {
        coordinator
            .failed(
                tree,
                authority,
                committed.committed,
                Some(status_digest),
                "GetStatusResponse omitted PTZ position",
                now,
            )
            .map_err(|err| PtzLeaseError::Coordinator(err.error().clone()))?;
        return Err(PtzLeaseError::PositionVerificationMismatch {
            target: committed.target,
            observed: None,
            tolerance_ppm: policy.position_tolerance_ppm,
        });
    };

    // Privacy check on observed camera resting position as defense in depth.
    for zone in &policy.keepout_zones {
        if zone.contains(observed_pos) {
            coordinator
                .failed(
                    tree,
                    authority,
                    committed.committed,
                    Some(status_digest),
                    "observed PTZ position inside privacy keepout zone",
                    now,
                )
                .map_err(|err| PtzLeaseError::Coordinator(err.error().clone()))?;
            return Err(PtzLeaseError::PrivacyKeepoutViolation {
                zone_id: zone.zone_id.clone(),
                target: observed_pos,
            });
        }
    }

    if !status.is_idle()
        || observed_pos.max_axis_diff_ppm(committed.target) > policy.position_tolerance_ppm
    {
        coordinator
            .failed(
                tree,
                authority,
                committed.committed,
                Some(status_digest),
                "observed PTZ position outside tolerance or non-idle",
                now,
            )
            .map_err(|err| PtzLeaseError::Coordinator(err.error().clone()))?;
        return Err(PtzLeaseError::PositionVerificationMismatch {
            target: committed.target,
            observed: Some(observed_pos),
            tolerance_ppm: policy.position_tolerance_ppm,
        });
    }

    // Reconcile Observed -> Verified (works from Committed, AdapterAccepted, or Indeterminate!).
    let verified_at = TimestampNs(
        now.0
            .checked_add(1)
            .ok_or(PtzLeaseError::InvalidPolicy("timestamp overflow"))?,
    );
    let current_state = coordinator
        .state(&committed.committed)
        .map_err(PtzLeaseError::Coordinator)?;
    if current_state == EffectState::Indeterminate {
        coordinator
            .reconcile(
                tree,
                authority,
                committed.committed.as_ref(),
                Reconciliation::Observed(status_digest),
                now,
            )
            .map_err(PtzLeaseError::Coordinator)?;
        coordinator
            .reconcile(
                tree,
                authority,
                committed.committed.as_ref(),
                Reconciliation::Verified(status_digest),
                verified_at,
            )
            .map_err(PtzLeaseError::Coordinator)?;
    } else {
        coordinator
            .observed(&mut committed.committed, status_digest, now)
            .map_err(PtzLeaseError::Coordinator)?;
        coordinator
            .verified(
                tree,
                authority,
                committed.committed,
                status_digest,
                verified_at,
            )
            .map_err(|err| PtzLeaseError::Coordinator(err.error().clone()))?;
    }

    Ok(seal_ptz_receipt(
        op_id,
        committed.sensor_id,
        committed.policy_generation,
        committed.policy_digest,
        committed.fence,
        committed.target,
        committed.request_digest,
        EffectState::Verified,
        Some(observed_pos),
        Some(status_digest),
        None,
        verified_at,
    ))
}

#[allow(clippy::too_many_arguments)]
fn seal_ptz_receipt(
    operation_id: String,
    sensor_id: String,
    policy_generation: u64,
    policy_digest: ContentDigest,
    fence: u64,
    target: PtzPositionPpm,
    request_digest: ContentDigest,
    final_state: EffectState,
    observed_position: Option<PtzPositionPpm>,
    evidence_digest: Option<ContentDigest>,
    note: Option<String>,
    sealed_at: TimestampNs,
) -> PtzEffectReceipt {
    let mut receipt = PtzEffectReceipt {
        operation_id,
        sensor_id,
        policy_generation,
        policy_digest,
        fence,
        target,
        request_digest,
        final_state,
        observed_position,
        evidence_digest,
        note,
        sealed_at,
        receipt_digest: ContentDigest::sha256(b""),
    };
    receipt.receipt_digest = compute_ptz_receipt_digest(&receipt);
    receipt
}

fn compute_ptz_receipt_digest(r: &PtzEffectReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(ONVIF_PTZ_EFFECT_RECEIPT_DOMAIN);
    e.text(&r.operation_id);
    e.text(&r.sensor_id);
    e.u64(r.policy_generation);
    e.digest(r.policy_digest);
    e.u64(r.fence);
    e.i128(i128::from(r.target.pan_ppm));
    e.i128(i128::from(r.target.tilt_ppm));
    e.i128(i128::from(r.target.zoom_ppm));
    e.digest(r.request_digest);
    e.text(r.final_state.as_str());
    match r.observed_position {
        Some(p) => {
            e.bool(true);
            e.i128(i128::from(p.pan_ppm));
            e.i128(i128::from(p.tilt_ppm));
            e.i128(i128::from(p.zoom_ppm));
        }
        None => e.bool(false),
    }
    match r.evidence_digest {
        Some(d) => {
            e.bool(true);
            e.digest(d);
        }
        None => e.bool(false),
    }
    match r.note.as_deref() {
        Some(n) => {
            e.bool(true);
            e.text(n);
        }
        None => e.bool(false),
    }
    e.i128(r.sealed_at.0);
    ContentDigest::sha256(&e.finish())
}
