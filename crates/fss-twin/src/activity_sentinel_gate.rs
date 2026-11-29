#![forbid(unsafe_code)]
//! Deterministic activity and sentinel gate (`FSS-078` / `fss-x4a.15.3`, `WP-090`).
//!
//! Composes the always-on luma health & acknowledgement monitor ([`crate::screening::ScreeningMonitor`])
//! and frozen pixel-envelope foreground detector ([`crate::foreground::BackgroundModel`]) with:
//! - **Dual non-suppressible sentinel floor (`RISK-007`, `OPEN-006`):** fixed-phase frame-ordinal
//!   sentinel (`ordinal % sentinel_frame_stride == 0`, immune to motion phase-shift) AND
//!   monotonic time-interval sentinel (`elapsed >= sentinel_interval_ns`), ensuring quiet scenes
//!   and slow/low-contrast/camouflaged targets below foreground threshold are still sampled;
//! - **One-sided recall bias & conservative budget fallback:** ANY changed pixel (including
//!   size-filtered small components), post-activity burst frames, activity hold, health state
//!   changes, owner-requested floors, and foreground comparison-budget exhaustion all force
//!   conservative cascade admission rather than fabricating zero motion;
//! - **Explicit omission semantics (`INV-002`, `INV-010`, `INV-013`, `INV-016`):** every skipped
//!   frame emits an immutable, hash-chained `ActivitySentinelDecision` marked
//!   `ExplicitSkipOmission` or `PressureShedBurstOmission` with `certifies_scene_absence == false`,
//!   `may_claim_source_evidence == false`, and `grants_effect_authority == false`;
//! - **`FSS-121` media pressure integration (`INV-040`):** sheds non-incident post-activity burst
//!   tails under `Rung5`/`Rung6` while protecting incident-critical frames, owner floors, health
//!   changes, and the sentinel floor;
//! - **Full contract discipline:** explicit authority + pre-gate privacy-mask assertion (`INV-054`),
//!   `INV-032` laboratory-digest refusal, downstream acknowledgement tracking, idempotent replay
//!   vs conflict, monotonic sequence/clock fencing, stale-generation fencing, cooperative
//!   cancellation drain, canonical SHA-256-sealed crash/restart checkpoints, quarantine, and
//!   indeterminate state fencing. Zero floats, zero ambient I/O, zero wall clocks.

use core::fmt;
use std::collections::BTreeMap;
use std::error::Error;
use std::sync::atomic::AtomicBool;

use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{
    CanonicalDecoder, CanonicalEncoder, Completeness, ContentDigest, DigestAlgorithm, Generation,
    KnowledgeState, ProvenanceClass, ResourcePressure, TimestampNs,
};
use fss_geometry::{GeometryError, WorkBudget};

use crate::foreground::{
    BackgroundModel, ForegroundError, ForegroundFrame, ForegroundPolicy, ForegroundReport,
    ForegroundSource, FrameAssessment,
};
use crate::screening::{
    AnalysisReason, HealthFlags, ScreeningError, ScreeningHealth, ScreeningMonitor,
    ScreeningPolicy, ScreeningStamp,
};

/// Canonical digest domain for deterministic activity/sentinel gate policies (`FSS-078`).
pub const ACTIVITY_SENTINEL_POLICY_DOMAIN: &str = "fss.activity_sentinel_gate_policy.v1";

/// Canonical digest domain for hash-chained activity/sentinel decisions (`FSS-078`).
pub const ACTIVITY_SENTINEL_DECISION_DOMAIN: &str = "fss.activity_sentinel_gate_decision.v1";

/// Canonical digest domain for terminal activity/sentinel drain audits (`FSS-078`).
pub const ACTIVITY_SENTINEL_AUDIT_DOMAIN: &str = "fss.activity_sentinel_gate_audit.v1";

/// Immutable generation identity for this deterministic activity/sentinel gate (`FSS-078`).
pub const ACTIVITY_SENTINEL_GATE_GENERATION: &str = "fss-twin:activity-sentinel-gate:v1";

/// Binary checkpoint wire magic (`FSS-078`).
pub const ACTIVITY_GATE_CHECKPOINT_MAGIC: [u8; 4] = *b"ACTV";

/// Supported binary checkpoint format version.
pub const ACTIVITY_GATE_CHECKPOINT_VERSION: u16 = 1;

/// Maximum fixed-phase sentinel stride in frames (`RECORDED_ACTIVITY_SAMPLING.md`).
pub const MAX_SENTINEL_FRAME_STRIDE: u32 = 256;

/// Maximum post-activity burst frames following detected foreground motion.
pub const MAX_POST_ACTIVITY_BURST_FRAMES: u32 = 256;

/// Maximum UTF-8 bytes permitted for bounded principal identifiers.
pub const MAX_ACTIVITY_GATE_ID_BYTES: usize = 128;

/// Maximum idempotency entries cached in memory per gate session.
pub const MAX_ACTIVITY_IDEMPOTENCY_ENTRIES: usize = 512;

/// Non-collapsed admission reasons (simultaneous reasons are all retained as bit flags).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum GateAdmissionReason {
    /// First inspected frame in this gate generation.
    InitialFrame = 0,
    /// Fixed-phase frame-ordinal sentinel (`ordinal % sentinel_frame_stride == 0`).
    FixedStrideSentinel = 1,
    /// Monotonic time-interval sentinel elapsed since last acknowledged analysis.
    TimeIntervalSentinel = 2,
    /// Foreground detector observed changed pixels (including size-filtered small components).
    ForegroundActivity = 3,
    /// Post-activity follow-up burst frame after recent foreground motion.
    PostActivityBurst = 4,
    /// Screening monitor activity-hold window still active.
    ActivityHoldWindow = 5,
    /// Sensor health state or diagnostic flags changed (e.g., dark, freeze, mask change, gap).
    HealthStateChanged = 6,
    /// Explicit owner-requested analysis floor (e.g., active track continuation).
    OwnerRequiredFloor = 7,
    /// Incident-critical stream protection (`INV-003`/`INV-040`).
    IncidentCritical = 8,
    /// Conservative fallback when foreground comparison budget exhausted (never fabricates quiet!).
    ComparisonBudgetFallback = 9,
}

/// Bitmask retaining every simultaneous [`GateAdmissionReason`] that applied to one frame.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GateAdmissionReasons(u32);

impl GateAdmissionReasons {
    /// Adds a reason bit.
    pub fn insert(&mut self, reason: GateAdmissionReason) {
        self.0 |= 1 << (reason as u8);
    }

    /// Returns whether `reason` contributed to this decision.
    #[must_use]
    pub const fn contains(self, reason: GateAdmissionReason) -> bool {
        (self.0 & (1 << (reason as u8))) != 0
    }

    /// Returns `true` when zero admission reasons fired (explicit skip omission).
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Raw deterministic bitmask.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Number of simultaneous reasons recorded.
    #[must_use]
    pub const fn count(self) -> u32 {
        self.0.count_ones()
    }
}

/// Complete, digest-pinned policy governing [`ActivitySentinelGate`] (`FSS-078`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivitySentinelPolicy {
    /// Underlying always-on health and time-sentinel screening policy.
    pub screening: ScreeningPolicy,
    /// Underlying pixel-change foreground policy.
    pub foreground: ForegroundPolicy,
    /// Positive fixed-phase frame sentinel stride (`1..=MAX_SENTINEL_FRAME_STRIDE`).
    pub sentinel_frame_stride: u32,
    /// Post-activity follow-up burst length (`0..=MAX_POST_ACTIVITY_BURST_FRAMES`).
    pub post_activity_burst_frames: u32,
    /// Per-frame foreground comparison work allowance (exhaustion triggers conservative fallback).
    pub per_frame_comparison_budget: u64,
    /// Per-frame health-screening work allowance.
    pub per_frame_screening_budget: u64,
    /// Scheduling lane for `FSS-121` pressure integration.
    pub scheduling_lane: MediaSchedulingLane,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest (`INV-054`).
    pub privacy_policy_digest: ContentDigest,
    /// Maximum tolerated backward monotonic clock skew (nanoseconds).
    pub max_clock_skew_ns: i128,
}

impl ActivitySentinelPolicy {
    /// Validates every threshold, bound, and non-laboratory digest invariant.
    ///
    /// # Errors
    /// Returns [`ActivityGateError::InvalidPolicy`] or [`ActivityGateError::LabDigestRefused`].
    pub fn validate(&self) -> Result<(), ActivityGateError> {
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(ActivityGateError::LabDigestRefused);
        }
        self.screening
            .validate()
            .map_err(|_| ActivityGateError::InvalidPolicy("invalid screening policy"))?;
        if self.foreground.minimum_change == 0
            || self.foreground.minimum_change == 255
            || self.foreground.minimum_area == 0
            || self.foreground.maximum_regions == 0
            || !(1..=1000).contains(&self.foreground.widespread_per_mille)
        {
            return Err(ActivityGateError::InvalidPolicy(
                "invalid foreground policy",
            ));
        }
        if self.sentinel_frame_stride == 0 || self.sentinel_frame_stride > MAX_SENTINEL_FRAME_STRIDE
        {
            return Err(ActivityGateError::InvalidPolicy(
                "sentinel_frame_stride must lie within 1..=256",
            ));
        }
        if self.post_activity_burst_frames > MAX_POST_ACTIVITY_BURST_FRAMES {
            return Err(ActivityGateError::InvalidPolicy(
                "post_activity_burst_frames exceeds 256",
            ));
        }
        if self.per_frame_comparison_budget == 0 || self.per_frame_screening_budget == 0 {
            return Err(ActivityGateError::InvalidPolicy(
                "per-frame comparison and screening budgets must be positive",
            ));
        }
        if self.max_clock_skew_ns < 0 {
            return Err(ActivityGateError::InvalidPolicy(
                "max_clock_skew_ns must be non-negative",
            ));
        }
        Ok(())
    }

    /// Canonical SHA-256 policy digest (`SCHEMA-DOMAIN-ACTIVITY-SENTINEL-POLICY-001`).
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(ACTIVITY_SENTINEL_POLICY_DOMAIN);
        enc.text(ACTIVITY_SENTINEL_GATE_GENERATION);
        enc.bytes(&self.screening.digest());
        enc.u8(self.foreground.minimum_change);
        enc.u64(self.foreground.minimum_area as u64);
        enc.u64(self.foreground.maximum_regions as u64);
        enc.u32(u32::from(self.foreground.widespread_per_mille));
        enc.u32(self.sentinel_frame_stride);
        enc.u32(self.post_activity_burst_frames);
        enc.u64(self.per_frame_comparison_budget);
        enc.u64(self.per_frame_screening_budget);
        enc.text(self.scheduling_lane.as_str());
        enc.digest(self.contract_basis_digest);
        enc.digest(self.privacy_policy_digest);
        enc.bytes(&self.max_clock_skew_ns.to_be_bytes());
        // Mandatory non-authority and non-absence locks.
        enc.bool(false); // grants_effect_authority
        enc.bool(false); // certifies_scene_absence
        ContentDigest::sha256(&enc.finish())
    }
}

/// Explicit per-call capability and pre-gate privacy mask authority (`INV-054`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivityGateAuthority {
    /// Explicit permission to run activity/sentinel screening on this sensor stream.
    pub authorized: bool,
    /// Non-empty bounded principal identity.
    pub principal: String,
    /// Must be `true`: privacy mask applied before pixels entered the activity/sentinel gate.
    pub privacy_mask_applied_before_gate: bool,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
}

impl ActivityGateAuthority {
    /// Validates authority, privacy mask precondition, and pinned digests.
    ///
    /// # Errors
    /// Returns [`ActivityGateError::Unauthorized`], [`ActivityGateError::PrivacyMaskNotApplied`],
    /// [`ActivityGateError::ContractBasisMismatch`], or [`ActivityGateError::LabDigestRefused`].
    pub fn validate_against(
        &self,
        policy: &ActivitySentinelPolicy,
    ) -> Result<(), ActivityGateError> {
        if !self.authorized
            || self.principal.trim().is_empty()
            || self.principal.len() > MAX_ACTIVITY_GATE_ID_BYTES
        {
            return Err(ActivityGateError::Unauthorized);
        }
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(ActivityGateError::LabDigestRefused);
        }
        if self.contract_basis_digest != policy.contract_basis_digest {
            return Err(ActivityGateError::ContractBasisMismatch);
        }
        if !self.privacy_mask_applied_before_gate
            || self.privacy_policy_digest != policy.privacy_policy_digest
        {
            return Err(ActivityGateError::PrivacyMaskNotApplied);
        }
        Ok(())
    }
}

/// Lifecycle state of [`ActivitySentinelGate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActivityGateState {
    /// Accepting bounded frames under active generation lease.
    Active = 1,
    /// Cooperatively cancelled; awaiting terminal drain.
    Cancelled = 2,
    /// Cleanly drained and terminal.
    Drained = 3,
    /// Permanently quarantined fail-closed.
    Quarantined = 4,
    /// Ambiguous downstream handoff; reconciliation required before reuse.
    Indeterminate = 5,
}

impl ActivityGateState {
    /// Numeric tag for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Cancelled => "cancelled",
            Self::Drained => "drained",
            Self::Quarantined => "quarantined",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// Non-collapsed per-frame decision outcome (`FSS-078`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActivityGateOutcome {
    /// Frame admitted to the downstream detector/segmenter/tracker cascade with retained reasons.
    AdmitForCascade,
    /// Quiet frame explicitly omitted from downstream inference (`certifies_scene_absence == false`).
    ExplicitSkipOmission,
    /// Optional non-incident burst frame omitted under `FSS-121` critical pressure while
    /// preserving sentinel, health-change, owner-floor, and incident frames.
    PressureShedBurstOmission {
        /// Active degradation rung that shed the optional burst tail.
        rung: MediaDegradationRung,
    },
    /// Exact duplicate frame delivery replayed idempotently without double-counting.
    IdempotentReplay,
}

impl ActivityGateOutcome {
    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdmitForCascade => "admit_for_cascade",
            Self::ExplicitSkipOmission => "explicit_skip_omission",
            Self::PressureShedBurstOmission { .. } => "pressure_shed_burst_omission",
            Self::IdempotentReplay => "idempotent_replay",
        }
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(self.as_str());
        if let Self::PressureShedBurstOmission { rung } = self {
            enc.u8(rung.level());
        }
    }
}

/// One source-bound masked frame submitted to [`ActivitySentinelGate`].
#[derive(Clone, Debug)]
pub struct ActivityFrameInput<'a> {
    /// Strictly increasing per-session frame sequence (1-based).
    pub sequence: u64,
    /// Caller idempotency key for duplicate-delivery deduplication.
    pub idempotency_key: u64,
    /// Monotonic receive timestamp in nanoseconds (`>= 0`).
    pub received_at_ns: TimestampNs,
    /// Verified source/calibration/capture identity.
    pub source: ForegroundSource,
    /// Full-range luma bytes matching `source.image.pixels`.
    pub pixels: &'a [u8],
    /// Pre-gate privacy mask bytes (`0` = denied/masked, `1` = permitted).
    pub allowed_mask: &'a [u8],
    /// Explicit owner-required inclusion floor (e.g., active track continuation).
    pub owner_requests_analysis: bool,
    /// Whether this frame belongs to an active incident-critical custody window.
    pub is_incident_critical: bool,
    /// Active `FSS-121` media pressure degradation rung.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure signal.
    pub resource_pressure: ResourcePressure,
    /// Optional explicit comparison-budget override for this frame (defaults to policy budget).
    pub comparison_budget_override: Option<u64>,
}

/// Immutable, hash-chained per-frame decision emitted by [`ActivitySentinelGate`] (`FSS-078`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivitySentinelDecision {
    /// Monotonic frame sequence number.
    pub sequence: u64,
    /// Zero-based inspected frame ordinal within this gate session (governs fixed sentinel phase).
    pub inspected_ordinal: u64,
    /// Caller idempotency key.
    pub idempotency_key: u64,
    /// Bound stream generation.
    pub stream_generation: Generation,
    /// Authorized principal identity.
    pub principal: String,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned [`ActivitySentinelPolicy`] digest.
    pub policy_digest: ContentDigest,
    /// Pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
    /// Previous decision digest in the immutable chain (zero digest on ordinal 0).
    pub predecessor_decision_digest: ContentDigest,
    /// Exact source pixel digest (`source.image.pixels`).
    pub source_pixel_digest: ContentDigest,
    /// Exact privacy mask digest (`SHA-256(allowed_mask)`).
    pub mask_digest: ContentDigest,
    /// Underlying `ScreeningReport` digest (also the acknowledgement token when admitted).
    pub screening_report_digest: ContentDigest,
    /// Underlying `ForegroundReport` digest, if comparison succeeded within budget.
    pub foreground_report_digest: Option<ContentDigest>,
    /// Monotonic receive timestamp in nanoseconds.
    pub received_at_ns: TimestampNs,
    /// Underlying screening health classification.
    pub health: ScreeningHealth,
    /// Bitmask of explicit [`HealthFlags`].
    pub health_flags_bits: u32,
    /// Count of changed permitted pixels observed by foreground stage (`0` if unavailable).
    pub changed_pixels: u64,
    /// Count of retained four-connected foreground regions (`0` if unavailable).
    pub foreground_regions: u32,
    /// Remaining post-activity burst frames after this decision.
    pub remaining_burst_frames: u32,
    /// Simultaneous admission reasons retained without collapsing.
    pub reasons: GateAdmissionReasons,
    /// Non-collapsed decision outcome.
    pub outcome: ActivityGateOutcome,
    /// Whether downstream detector/segmenter/tracker cascade must run on this frame.
    pub admit_for_cascade: bool,
    /// Work units charged by foreground comparison + health screening on this frame.
    pub work_units_charged: u64,
    /// Active `FSS-121` pressure rung.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure signal.
    pub resource_pressure: ResourcePressure,
    /// Orthogonal knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (always [`ProvenanceClass::Derived`]).
    pub provenance_class: ProvenanceClass,
    /// Orthogonal completeness indicator.
    pub completeness: Completeness,
    /// INV-010 lock: gate decision NEVER claims source-evidence custody (`false`).
    pub may_claim_source_evidence: bool,
    /// Plane-separation lock: gate decision NEVER grants effect authority (`false`).
    pub grants_effect_authority: bool,
    /// Non-absence lock: skip/quiet NEVER certifies physical scene absence (`false`).
    pub certifies_scene_absence: bool,
}

impl ActivitySentinelDecision {
    /// Canonical SHA-256 decision digest (`SCHEMA-DOMAIN-ACTIVITY-SENTINEL-DECISION-001`).
    #[must_use]
    pub fn decision_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(ACTIVITY_SENTINEL_DECISION_DOMAIN);
        enc.text(ACTIVITY_SENTINEL_GATE_GENERATION);
        enc.u64(self.sequence);
        enc.u64(self.inspected_ordinal);
        enc.u64(self.idempotency_key);
        enc.u64(self.stream_generation.0);
        enc.text(&self.principal);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.policy_digest);
        enc.digest(self.privacy_policy_digest);
        enc.digest(self.predecessor_decision_digest);
        enc.digest(self.source_pixel_digest);
        enc.digest(self.mask_digest);
        enc.digest(self.screening_report_digest);
        match self.foreground_report_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.bytes(&self.received_at_ns.0.to_be_bytes());
        enc.u8(self.health as u8);
        enc.u32(self.health_flags_bits);
        enc.u64(self.changed_pixels);
        enc.u32(self.foreground_regions);
        enc.u32(self.remaining_burst_frames);
        enc.u32(self.reasons.bits());
        self.outcome.encode_into(&mut enc);
        enc.bool(self.admit_for_cascade);
        enc.u64(self.work_units_charged);
        enc.u8(self.pressure_rung.level());
        enc.text(self.resource_pressure.as_str());
        enc.text(self.knowledge_state.as_str());
        enc.text(self.provenance_class.as_str());
        enc.text(self.completeness.as_str());
        enc.bool(self.may_claim_source_evidence);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_scene_absence);
        ContentDigest::sha256(&enc.finish())
    }

    /// Bounded, secret-free and raw-pixel-free structured JSONL log line (`FSS-078`).
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro_cmd: &str) -> String {
        format!(
            concat!(
                "{{\"schema_version\":\"1.0\",",
                "\"requirement\":\"FSS-078\",",
                "\"scenario\":\"{}\",",
                "\"sequence\":{},",
                "\"ordinal\":{},",
                "\"generation\":{},",
                "\"outcome\":\"{}\",",
                "\"admit_for_cascade\":{},",
                "\"reasons_bits\":{},",
                "\"changed_pixels\":{},",
                "\"foreground_regions\":{},",
                "\"remaining_burst_frames\":{},",
                "\"health_flags_bits\":{},",
                "\"work_units_charged\":{},",
                "\"pressure_rung\":\"{}\",",
                "\"knowledge_state\":\"{}\",",
                "\"provenance_class\":\"{}\",",
                "\"completeness\":\"{}\",",
                "\"may_claim_source_evidence\":{},",
                "\"grants_effect_authority\":{},",
                "\"certifies_scene_absence\":{},",
                "\"policy_digest\":\"{}\",",
                "\"decision_digest\":\"{}\",",
                "\"repro\":\"{}\"}}"
            ),
            escape_json(scenario),
            self.sequence,
            self.inspected_ordinal,
            self.stream_generation.0,
            self.outcome.as_str(),
            self.admit_for_cascade,
            self.reasons.bits(),
            self.changed_pixels,
            self.foreground_regions,
            self.remaining_burst_frames,
            self.health_flags_bits,
            self.work_units_charged,
            self.pressure_rung.as_str(),
            self.knowledge_state.as_str(),
            self.provenance_class.as_str(),
            self.completeness.as_str(),
            self.may_claim_source_evidence,
            self.grants_effect_authority,
            self.certifies_scene_absence,
            self.policy_digest.to_text(),
            self.decision_digest().to_text(),
            escape_json(repro_cmd),
        )
    }
}

/// Terminal drain/cancel/audit receipt over one activity/sentinel gate session (`FSS-078`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivityGateDrainAudit {
    /// Bound stream generation.
    pub stream_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Terminal lifecycle state.
    pub terminal_state: ActivityGateState,
    /// Total distinct frames inspected.
    pub frames_inspected: u64,
    /// Total frames admitted to downstream cascade.
    pub frames_admitted: u64,
    /// Total quiet frames explicitly skipped (`certifies_scene_absence == false`).
    pub frames_explicitly_skipped: u64,
    /// Total frames admitted specifically by fixed-stride or time-interval sentinel.
    pub sentinel_admissions: u64,
    /// Total frames admitted conservatively due to comparison-budget fallback.
    pub budget_fallback_admissions: u64,
    /// Total optional burst frames shed under `FSS-121` pressure.
    pub pressure_shed_bursts: u64,
    /// Total idempotent replays served without double-counting.
    pub idempotent_replays: u64,
    /// Total acknowledged downstream cascade completions.
    pub analyses_acknowledged: u64,
    /// Cumulative gate work units charged.
    pub total_work_units: u64,
    /// Last accepted sequence number.
    pub last_sequence: u64,
    /// Final hash-chained decision digest.
    pub last_decision_digest: ContentDigest,
    /// INV-010 lock: always `false`.
    pub may_claim_source_evidence: bool,
    /// Plane-separation lock: always `false`.
    pub grants_effect_authority: bool,
    /// Non-absence lock: always `false`.
    pub certifies_scene_absence: bool,
}

impl ActivityGateDrainAudit {
    /// Canonical SHA-256 audit digest (`SCHEMA-DOMAIN-ACTIVITY-SENTINEL-AUDIT-001`).
    #[must_use]
    pub fn audit_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(ACTIVITY_SENTINEL_AUDIT_DOMAIN);
        enc.text(ACTIVITY_SENTINEL_GATE_GENERATION);
        enc.u64(self.stream_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u8(self.terminal_state.code());
        enc.u64(self.frames_inspected);
        enc.u64(self.frames_admitted);
        enc.u64(self.frames_explicitly_skipped);
        enc.u64(self.sentinel_admissions);
        enc.u64(self.budget_fallback_admissions);
        enc.u64(self.pressure_shed_bursts);
        enc.u64(self.idempotent_replays);
        enc.u64(self.analyses_acknowledged);
        enc.u64(self.total_work_units);
        enc.u64(self.last_sequence);
        enc.digest(self.last_decision_digest);
        enc.bool(self.may_claim_source_evidence);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_scene_absence);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Canonical crash/restart checkpoint preserving sequence, fixed sentinel ordinal phase, burst
/// state, counters, hash-chain head, and idempotency digests without storing raw pixels.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivityGateCheckpoint {
    /// Wire format version (`ACTIVITY_GATE_CHECKPOINT_VERSION`).
    pub version: u16,
    /// Bound stream generation.
    pub stream_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Last accepted frame sequence.
    pub last_sequence: u64,
    /// Next inspected frame ordinal (preserves fixed sentinel phase across restart!).
    pub next_ordinal: u64,
    /// Last accepted receive timestamp (nanoseconds).
    pub last_received_at_ns: TimestampNs,
    /// Remaining post-activity burst frames carried across restart.
    pub remaining_burst_frames: u32,
    /// Counters preserved across restart.
    pub frames_admitted: u64,
    /// Explicitly skipped frames before checkpoint.
    pub frames_explicitly_skipped: u64,
    /// Sentinel admissions before checkpoint.
    pub sentinel_admissions: u64,
    /// Budget-fallback admissions before checkpoint.
    pub budget_fallback_admissions: u64,
    /// Pressure-shed burst omissions before checkpoint.
    pub pressure_shed_bursts: u64,
    /// Idempotent replays before checkpoint.
    pub idempotent_replays: u64,
    /// Acknowledged downstream analyses before checkpoint.
    pub analyses_acknowledged: u64,
    /// Cumulative work units before checkpoint.
    pub total_work_units: u64,
    /// Head of the hash-chained decision log.
    pub last_decision_digest: ContentDigest,
    /// Bounded idempotency table: `(idempotency_key, source_pixel_digest, decision_digest)`.
    pub idempotency_entries: Vec<(u64, ContentDigest, ContentDigest)>,
}

impl ActivityGateCheckpoint {
    /// Canonical SHA-256 integrity seal.
    #[must_use]
    pub fn integrity_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.bytes(&ACTIVITY_GATE_CHECKPOINT_MAGIC);
        enc.u32(u32::from(self.version));
        enc.u64(self.stream_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u64(self.last_sequence);
        enc.u64(self.next_ordinal);
        enc.bytes(&self.last_received_at_ns.0.to_be_bytes());
        enc.u32(self.remaining_burst_frames);
        enc.u64(self.frames_admitted);
        enc.u64(self.frames_explicitly_skipped);
        enc.u64(self.sentinel_admissions);
        enc.u64(self.budget_fallback_admissions);
        enc.u64(self.pressure_shed_bursts);
        enc.u64(self.idempotent_replays);
        enc.u64(self.analyses_acknowledged);
        enc.u64(self.total_work_units);
        enc.digest(self.last_decision_digest);
        enc.u32(self.idempotency_entries.len() as u32);
        for &(key, pix, dec_d) in &self.idempotency_entries {
            enc.u64(key);
            enc.digest(pix);
            enc.digest(dec_d);
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Serializes this checkpoint with trailing SHA-256 seal.
    #[must_use]
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        enc.bytes(&ACTIVITY_GATE_CHECKPOINT_MAGIC);
        enc.u32(u32::from(self.version));
        enc.u64(self.stream_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u64(self.last_sequence);
        enc.u64(self.next_ordinal);
        enc.bytes(&self.last_received_at_ns.0.to_be_bytes());
        enc.u32(self.remaining_burst_frames);
        enc.u64(self.frames_admitted);
        enc.u64(self.frames_explicitly_skipped);
        enc.u64(self.sentinel_admissions);
        enc.u64(self.budget_fallback_admissions);
        enc.u64(self.pressure_shed_bursts);
        enc.u64(self.idempotent_replays);
        enc.u64(self.analyses_acknowledged);
        enc.u64(self.total_work_units);
        enc.digest(self.last_decision_digest);
        enc.u32(self.idempotency_entries.len() as u32);
        for &(key, pix, dec_d) in &self.idempotency_entries {
            enc.u64(key);
            enc.digest(pix);
            enc.digest(dec_d);
        }
        enc.digest(self.integrity_digest());
        enc.finish()
    }

    /// Decodes and cryptographically verifies a canonical checkpoint byte slice.
    ///
    /// # Errors
    /// Returns [`ActivityGateError::IncompatibleCheckpointVersion`] or
    /// [`ActivityGateError::CorruptCheckpoint`].
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, ActivityGateError> {
        let mut dec = CanonicalDecoder::new(bytes);
        let magic = dec
            .bytes()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        if magic != ACTIVITY_GATE_CHECKPOINT_MAGIC {
            return Err(ActivityGateError::CorruptCheckpoint);
        }
        let ver_u32 = dec
            .u32()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let version = u16::try_from(ver_u32).map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        if version != ACTIVITY_GATE_CHECKPOINT_VERSION {
            return Err(ActivityGateError::IncompatibleCheckpointVersion {
                found: version,
                expected: ACTIVITY_GATE_CHECKPOINT_VERSION,
            });
        }
        let stream_generation = Generation(
            dec.u64()
                .map_err(|_| ActivityGateError::CorruptCheckpoint)?,
        );
        let policy_digest = dec
            .digest()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let contract_basis_digest = dec
            .digest()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let last_sequence = dec
            .u64()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let next_ordinal = dec
            .u64()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let ts_bytes = dec
            .bytes()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let ts_arr: [u8; 16] = ts_bytes
            .try_into()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let last_received_at_ns = TimestampNs(i128::from_be_bytes(ts_arr));
        let remaining_burst_frames = dec
            .u32()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let frames_admitted = dec
            .u64()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let frames_explicitly_skipped = dec
            .u64()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let sentinel_admissions = dec
            .u64()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let budget_fallback_admissions = dec
            .u64()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let pressure_shed_bursts = dec
            .u64()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let idempotent_replays = dec
            .u64()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let analyses_acknowledged = dec
            .u64()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let total_work_units = dec
            .u64()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let last_decision_digest = dec
            .digest()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let count = dec
            .u32()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)? as usize;
        if count > MAX_ACTIVITY_IDEMPOTENCY_ENTRIES {
            return Err(ActivityGateError::CorruptCheckpoint);
        }
        let mut idempotency_entries = Vec::with_capacity(count.min(dec.remaining() / 74));
        for _ in 0..count {
            let key = dec
                .u64()
                .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
            let pix = dec
                .digest()
                .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
            let dec_d = dec
                .digest()
                .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
            idempotency_entries.push((key, pix, dec_d));
        }
        let stored_seal = dec
            .digest()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        dec.ensure_finished()
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let cp = Self {
            version,
            stream_generation,
            policy_digest,
            contract_basis_digest,
            last_sequence,
            next_ordinal,
            last_received_at_ns,
            remaining_burst_frames,
            frames_admitted,
            frames_explicitly_skipped,
            sentinel_admissions,
            budget_fallback_admissions,
            pressure_shed_bursts,
            idempotent_replays,
            analyses_acknowledged,
            total_work_units,
            last_decision_digest,
            idempotency_entries,
        };
        if cp.integrity_digest() != stored_seal {
            return Err(ActivityGateError::CorruptCheckpoint);
        }
        Ok(cp)
    }
}

/// Safe caller remediation guidance for [`ActivityGateError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActivityGateRecoveryGuidance {
    /// Reauthorize or apply required privacy mask before retrying.
    ReauthorizeOrMaskFirst,
    /// Rebase to current stream generation or ContractBasis.
    RebaseGeneration,
    /// Inspect quarantine cause before constructing a fresh gate.
    InspectQuarantine,
    /// Reconcile downstream state explicitly; never assume analysis completed.
    ReconcileIndeterminate,
    /// Structural/permanent error; do not retry unchanged.
    PermanentRefusal,
}

/// Typed structured errors for [`ActivitySentinelGate`] (`FSS-078`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ActivityGateError {
    /// Policy violated hard bounds or threshold ordering.
    InvalidPolicy(&'static str),
    /// Caller lacked explicit screening authorization.
    Unauthorized,
    /// Privacy mask was not applied prior to entering the gate (`INV-054`).
    PrivacyMaskNotApplied,
    /// Caller `ContractBasis` digest diverged from policy.
    ContractBasisMismatch,
    /// INV-032: laboratory placeholder digest refused on production path.
    LabDigestRefused,
    /// Sequence did not strictly increase.
    OutOfOrderSequence {
        /// Last accepted sequence.
        last_sequence: u64,
        /// Rejected sequence.
        received_sequence: u64,
    },
    /// Same idempotency key reused with a different pixel digest.
    DuplicateIdempotencyConflict {
        /// Conflicting idempotency key.
        idempotency_key: u64,
    },
    /// Monotonic timestamp was negative, exceeded `u64::MAX`, or regressed beyond skew bound.
    ClockSkewExceeded,
    /// Generation lease rotated away from bound generation.
    StaleGeneration {
        /// Bound generation.
        leased: Generation,
        /// Observed generation.
        current: Generation,
    },
    /// Cooperative cancellation observed.
    Cancelled,
    /// Underlying health screening error (malformed frame, pixel digest mismatch, basis mismatch).
    Screening(ScreeningError),
    /// Downstream acknowledgement token was stale, forged, or zero.
    StaleAcknowledgement,
    /// Gate already drained terminally.
    AlreadyDrained,
    /// Gate permanently quarantined fail-closed.
    Quarantined,
    /// Gate fenced in indeterminate state awaiting reconciliation.
    Indeterminate,
    /// Checkpoint format version incompatible.
    IncompatibleCheckpointVersion {
        /// Found wire version.
        found: u16,
        /// Supported wire version.
        expected: u16,
    },
    /// Checkpoint failed canonical decoding, SHA-256 seal, or policy/generation binding.
    CorruptCheckpoint,
}

impl ActivityGateError {
    /// Stable canonical error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy(_) => "ERR-ACTIVITY-POLICY-001",
            Self::Unauthorized => "ERR-ACTIVITY-AUTH-001",
            Self::PrivacyMaskNotApplied => "ERR-ACTIVITY-PRIVACY-MASK-001",
            Self::ContractBasisMismatch => "ERR-ACTIVITY-BASIS-001",
            Self::LabDigestRefused => "ERR-ACTIVITY-LAB-DIGEST-001",
            Self::OutOfOrderSequence { .. } => "ERR-ACTIVITY-SEQUENCE-001",
            Self::DuplicateIdempotencyConflict { .. } => "ERR-ACTIVITY-IDEMPOTENCY-001",
            Self::ClockSkewExceeded => "ERR-ACTIVITY-CLOCK-001",
            Self::StaleGeneration { .. } => "ERR-ACTIVITY-STALE-GEN-001",
            Self::Cancelled => "ERR-ACTIVITY-CANCELLED-001",
            Self::Screening(_) => "ERR-ACTIVITY-SCREENING-001",
            Self::StaleAcknowledgement => "ERR-ACTIVITY-STALE-ACK-001",
            Self::AlreadyDrained => "ERR-ACTIVITY-DRAINED-001",
            Self::Quarantined => "ERR-ACTIVITY-QUARANTINED-001",
            Self::Indeterminate => "ERR-ACTIVITY-INDETERMINATE-001",
            Self::IncompatibleCheckpointVersion { .. } => "ERR-ACTIVITY-CHECKPOINT-VER-001",
            Self::CorruptCheckpoint => "ERR-ACTIVITY-CHECKPOINT-CORRUPT-001",
        }
    }

    /// Actionable safe remediation guidance.
    #[must_use]
    pub const fn recovery_guidance(&self) -> ActivityGateRecoveryGuidance {
        match self {
            Self::Unauthorized | Self::PrivacyMaskNotApplied => {
                ActivityGateRecoveryGuidance::ReauthorizeOrMaskFirst
            }
            Self::ContractBasisMismatch
            | Self::OutOfOrderSequence { .. }
            | Self::ClockSkewExceeded
            | Self::StaleGeneration { .. }
            | Self::StaleAcknowledgement => ActivityGateRecoveryGuidance::RebaseGeneration,
            Self::Quarantined => ActivityGateRecoveryGuidance::InspectQuarantine,
            Self::Indeterminate => ActivityGateRecoveryGuidance::ReconcileIndeterminate,
            Self::InvalidPolicy(_)
            | Self::LabDigestRefused
            | Self::DuplicateIdempotencyConflict { .. }
            | Self::Cancelled
            | Self::Screening(_)
            | Self::AlreadyDrained
            | Self::IncompatibleCheckpointVersion { .. }
            | Self::CorruptCheckpoint => ActivityGateRecoveryGuidance::PermanentRefusal,
        }
    }
}

impl fmt::Display for ActivityGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl Error for ActivityGateError {}

/// Complete vertical deterministic activity and sentinel gate (`FSS-078`).
#[derive(Debug)]
pub struct ActivitySentinelGate {
    policy: ActivitySentinelPolicy,
    policy_digest: ContentDigest,
    stream_generation: Generation,
    monitor: ScreeningMonitor,
    state: ActivityGateState,
    last_sequence: u64,
    next_ordinal: u64,
    last_received_at_ns: Option<TimestampNs>,
    remaining_burst_frames: u32,
    frames_admitted: u64,
    frames_explicitly_skipped: u64,
    sentinel_admissions: u64,
    budget_fallback_admissions: u64,
    pressure_shed_bursts: u64,
    idempotent_replays: u64,
    analyses_acknowledged: u64,
    total_work_units: u64,
    last_decision_digest: ContentDigest,
    idempotency_cache: BTreeMap<u64, (ContentDigest, ActivitySentinelDecision)>,
    resumed_idempotency: BTreeMap<u64, (ContentDigest, ContentDigest)>,
}

impl ActivitySentinelGate {
    /// Creates a new deterministic activity/sentinel gate for one explicit stream generation.
    ///
    /// # Errors
    /// Returns [`ActivityGateError`] if policy, authority, or generation validation fails.
    pub fn new(
        authority: &ActivityGateAuthority,
        stream_generation: Generation,
        started_at_ns: u64,
        policy: ActivitySentinelPolicy,
    ) -> Result<Self, ActivityGateError> {
        policy.validate()?;
        authority.validate_against(&policy)?;
        if stream_generation.0 == 0 {
            return Err(ActivityGateError::InvalidPolicy(
                "stream_generation must be nonzero",
            ));
        }
        let monitor = ScreeningMonitor::new(policy.screening, stream_generation.0, started_at_ns)
            .map_err(ActivityGateError::Screening)?;
        let policy_digest = policy.policy_digest();
        Ok(Self {
            policy,
            policy_digest,
            stream_generation,
            monitor,
            state: ActivityGateState::Active,
            last_sequence: 0,
            next_ordinal: 0,
            last_received_at_ns: None,
            remaining_burst_frames: 0,
            frames_admitted: 0,
            frames_explicitly_skipped: 0,
            sentinel_admissions: 0,
            budget_fallback_admissions: 0,
            pressure_shed_bursts: 0,
            idempotent_replays: 0,
            analyses_acknowledged: 0,
            total_work_units: 0,
            last_decision_digest: ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]),
            idempotency_cache: BTreeMap::new(),
            resumed_idempotency: BTreeMap::new(),
        })
    }

    /// Resumes an activity/sentinel gate from a verified canonical [`ActivityGateCheckpoint`].
    ///
    /// Restarting safely preserves fixed-phase sentinel ordinal, sequence monotonicity, burst
    /// counter, hash-chain head, and idempotency cache, while the fresh [`ScreeningMonitor`]
    /// requires safe initial health/sentinel verification without inheriting stale pixel planes.
    ///
    /// # Errors
    /// Returns [`ActivityGateError::CorruptCheckpoint`] or version mismatch on divergence.
    pub fn resume_from_checkpoint(
        authority: &ActivityGateAuthority,
        policy: ActivitySentinelPolicy,
        checkpoint: &ActivityGateCheckpoint,
    ) -> Result<Self, ActivityGateError> {
        policy.validate()?;
        authority.validate_against(&policy)?;
        if checkpoint.version != ACTIVITY_GATE_CHECKPOINT_VERSION {
            return Err(ActivityGateError::IncompatibleCheckpointVersion {
                found: checkpoint.version,
                expected: ACTIVITY_GATE_CHECKPOINT_VERSION,
            });
        }
        let expected_digest = policy.policy_digest();
        if checkpoint.policy_digest != expected_digest
            || checkpoint.contract_basis_digest != policy.contract_basis_digest
        {
            return Err(ActivityGateError::CorruptCheckpoint);
        }
        let started_u64 = u64::try_from(checkpoint.last_received_at_ns.0)
            .map_err(|_| ActivityGateError::CorruptCheckpoint)?;
        let mut gate = Self::new(authority, checkpoint.stream_generation, started_u64, policy)?;
        gate.last_sequence = checkpoint.last_sequence;
        gate.next_ordinal = checkpoint.next_ordinal;
        if checkpoint.last_sequence > 0 {
            gate.last_received_at_ns = Some(checkpoint.last_received_at_ns);
        }
        gate.remaining_burst_frames = checkpoint.remaining_burst_frames;
        gate.frames_admitted = checkpoint.frames_admitted;
        gate.frames_explicitly_skipped = checkpoint.frames_explicitly_skipped;
        gate.sentinel_admissions = checkpoint.sentinel_admissions;
        gate.budget_fallback_admissions = checkpoint.budget_fallback_admissions;
        gate.pressure_shed_bursts = checkpoint.pressure_shed_bursts;
        gate.idempotent_replays = checkpoint.idempotent_replays;
        gate.analyses_acknowledged = checkpoint.analyses_acknowledged;
        gate.total_work_units = checkpoint.total_work_units;
        gate.last_decision_digest = checkpoint.last_decision_digest;
        for &(key, pix, dec_d) in &checkpoint.idempotency_entries {
            gate.resumed_idempotency.insert(key, (pix, dec_d));
        }
        Ok(gate)
    }

    /// Current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> ActivityGateState {
        self.state
    }

    /// Pinned policy digest.
    #[must_use]
    pub const fn policy_digest(&self) -> ContentDigest {
        self.policy_digest
    }

    /// Permanently quarantines the gate fail-closed.
    pub fn quarantine(&mut self) {
        self.state = ActivityGateState::Quarantined;
    }

    /// Marks the gate indeterminate pending explicit reconciliation.
    pub fn mark_indeterminate(&mut self) {
        if self.state == ActivityGateState::Active {
            self.state = ActivityGateState::Indeterminate;
        }
    }

    /// Captures a canonical SHA-256-sealed crash/restart checkpoint without raw pixel data.
    #[must_use]
    pub fn checkpoint(&self) -> ActivityGateCheckpoint {
        let mut entries = Vec::new();
        for (&key, &(pix, dec_d)) in &self.resumed_idempotency {
            entries.push((key, pix, dec_d));
        }
        for (&key, (pix, dec)) in &self.idempotency_cache {
            if !self.resumed_idempotency.contains_key(&key) {
                entries.push((key, *pix, dec.decision_digest()));
            }
        }
        if entries.len() > MAX_ACTIVITY_IDEMPOTENCY_ENTRIES {
            let drain = entries.len() - MAX_ACTIVITY_IDEMPOTENCY_ENTRIES;
            entries.drain(..drain);
        }
        ActivityGateCheckpoint {
            version: ACTIVITY_GATE_CHECKPOINT_VERSION,
            stream_generation: self.stream_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            last_sequence: self.last_sequence,
            next_ordinal: self.next_ordinal,
            last_received_at_ns: self.last_received_at_ns.unwrap_or(TimestampNs(0)),
            remaining_burst_frames: self.remaining_burst_frames,
            frames_admitted: self.frames_admitted,
            frames_explicitly_skipped: self.frames_explicitly_skipped,
            sentinel_admissions: self.sentinel_admissions,
            budget_fallback_admissions: self.budget_fallback_admissions,
            pressure_shed_bursts: self.pressure_shed_bursts,
            idempotent_replays: self.idempotent_replays,
            analyses_acknowledged: self.analyses_acknowledged,
            total_work_units: self.total_work_units,
            last_decision_digest: self.last_decision_digest,
            idempotency_entries: entries,
        }
    }

    /// Evaluates one privacy-masked luma frame against optional frozen [`BackgroundModel`],
    /// always-on health [`ScreeningMonitor`], fixed-phase frame sentinel, monotonic time sentinel,
    /// post-activity burst, conservative comparison-budget fallback, and `FSS-121` pressure ladder.
    ///
    /// # Errors
    /// Returns [`ActivityGateError`] without advancing sequence/ordinal state on refusal.
    pub fn evaluate_frame(
        &mut self,
        authority: &ActivityGateAuthority,
        background: Option<&BackgroundModel>,
        input: &ActivityFrameInput<'_>,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<ActivitySentinelDecision, ActivityGateError> {
        self.ensure_active()?;
        authority.validate_against(&self.policy)?;

        let pixel_digest = ContentDigest::new(DigestAlgorithm::Sha256, input.source.image.pixels);
        let received_u64 = u64::try_from(input.received_at_ns.0)
            .map_err(|_| ActivityGateError::ClockSkewExceeded)?;

        // Generation lease & cooperative cancellation checks before work.
        let obs_gen = current_generation();
        if obs_gen != self.stream_generation {
            return Err(ActivityGateError::StaleGeneration {
                leased: self.stream_generation,
                current: obs_gen,
            });
        }
        if is_cancelled() {
            self.state = ActivityGateState::Cancelled;
            return Err(ActivityGateError::Cancelled);
        }

        // Idempotency replay & conflict check before sequence validation.
        if let Some((orig_pix, cached)) = self.idempotency_cache.get(&input.idempotency_key) {
            if *orig_pix != pixel_digest {
                return Err(ActivityGateError::DuplicateIdempotencyConflict {
                    idempotency_key: input.idempotency_key,
                });
            }
            self.idempotent_replays = self.idempotent_replays.saturating_add(1);
            let mut replay = cached.clone();
            replay.outcome = ActivityGateOutcome::IdempotentReplay;
            replay.work_units_charged = 0;
            return Ok(replay);
        }
        if let Some(&(orig_pix, _)) = self.resumed_idempotency.get(&input.idempotency_key) {
            if orig_pix != pixel_digest {
                return Err(ActivityGateError::DuplicateIdempotencyConflict {
                    idempotency_key: input.idempotency_key,
                });
            }
            self.idempotent_replays = self.idempotent_replays.saturating_add(1);
            return Ok(ActivitySentinelDecision {
                sequence: input.sequence,
                inspected_ordinal: self.next_ordinal,
                idempotency_key: input.idempotency_key,
                stream_generation: self.stream_generation,
                principal: authority.principal.clone(),
                contract_basis_digest: self.policy.contract_basis_digest,
                policy_digest: self.policy_digest,
                privacy_policy_digest: self.policy.privacy_policy_digest,
                predecessor_decision_digest: self.last_decision_digest,
                source_pixel_digest: pixel_digest,
                mask_digest: ContentDigest::sha256(input.allowed_mask),
                screening_report_digest: ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]),
                foreground_report_digest: None,
                received_at_ns: input.received_at_ns,
                health: ScreeningHealth::NoFaultObserved,
                health_flags_bits: 0,
                changed_pixels: 0,
                foreground_regions: 0,
                remaining_burst_frames: self.remaining_burst_frames,
                reasons: GateAdmissionReasons::default(),
                outcome: ActivityGateOutcome::IdempotentReplay,
                admit_for_cascade: false,
                work_units_charged: 0,
                pressure_rung: input.pressure_rung,
                resource_pressure: input.resource_pressure,
                knowledge_state: KnowledgeState::Known,
                provenance_class: ProvenanceClass::Derived,
                completeness: Completeness::Complete,
                may_claim_source_evidence: false,
                grants_effect_authority: false,
                certifies_scene_absence: false,
            });
        }

        // Strict sequence monotonicity & bounded clock skew.
        if input.sequence <= self.last_sequence {
            return Err(ActivityGateError::OutOfOrderSequence {
                last_sequence: self.last_sequence,
                received_sequence: input.sequence,
            });
        }
        if let Some(prev_ts) = self.last_received_at_ns
            && input.received_at_ns.0 < prev_ts.0
        {
            return Err(ActivityGateError::ClockSkewExceeded);
        }

        // 1. Run bounded pixel-change foreground comparison (if baseline provided).
        //    Comparison-budget exhaustion NEVER fabricates zero motion: it sets conservative
        //    `comparison_budget_exhausted = true` so the frame is admitted!
        let cmp_limit = input
            .comparison_budget_override
            .unwrap_or(self.policy.per_frame_comparison_budget);
        let cancel_flag = AtomicBool::new(false);
        let mut cmp_budget = WorkBudget::cancellable(cmp_limit, &cancel_flag);
        let mut foreground_report: Option<ForegroundReport> = None;
        let mut comparison_budget_fallback = false;

        if let Some(bg) = background {
            match ForegroundFrame::new(
                input.source,
                input.pixels,
                input.allowed_mask,
                &mut cmp_budget,
            )
            .and_then(|frame| bg.detect(&frame, self.policy.foreground, &mut cmp_budget))
            {
                Ok(report) => foreground_report = Some(report),
                Err(ForegroundError::Geometry(GeometryError::BudgetExhausted)) => {
                    comparison_budget_fallback = true;
                }
                Err(ForegroundError::Geometry(GeometryError::Cancelled)) => {
                    self.state = ActivityGateState::Cancelled;
                    return Err(ActivityGateError::Cancelled);
                }
                Err(other) => {
                    return Err(ActivityGateError::Screening(ScreeningError::Frame(other)));
                }
            }
        }

        // 2. Run always-on health & monotonic time-sentinel monitor over permitted pixels.
        //    Propagate gate-level admission triggers (fixed-stride sentinel, incident-critical,
        //    conservative budget fallback, and non-shed post-activity burst) into the monitor's
        //    analysis-request flag so EVERY gate-admitted frame carries an exact verifiable
        //    pending completion token for `acknowledge_cascade_result`, while preserving
        //    `input.owner_requests_analysis` separately for `GateAdmissionReason::OwnerRequiredFloor`.
        let ordinal = self.next_ordinal;
        let fixed_sentinel_due =
            is_fixed_sentinel_ordinal(ordinal, self.policy.sentinel_frame_stride);
        let changed_pixels = foreground_report
            .as_ref()
            .map_or(0, |r| r.changed_pixels() as u64);
        let foreground_regions = foreground_report
            .as_ref()
            .map_or(0, |r| r.regions().len() as u32);
        let has_foreground_change = changed_pixels > 0
            || foreground_report.as_ref().is_some_and(|r| {
                matches!(
                    r.assessment(),
                    FrameAssessment::LocalChange | FrameAssessment::WidespreadChange
                )
            });
        let burst_will_admit = !has_foreground_change
            && self.remaining_burst_frames > 0
            && (input.is_incident_critical
                || !matches!(
                    input.pressure_rung,
                    MediaDegradationRung::Rung5RejectNewOptionalWork
                        | MediaDegradationRung::Rung6MarkObservabilityDegraded
                ));
        let gate_requests_monitor_token = input.owner_requests_analysis
            || fixed_sentinel_due
            || input.is_incident_critical
            || comparison_budget_fallback
            || burst_will_admit;

        let mut screen_budget = WorkBudget::new(self.policy.per_frame_screening_budget);
        let stamp = ScreeningStamp {
            stream_generation: self.stream_generation.0,
            sequence: input.sequence,
            received_at_ns: received_u64,
            owner_requests_analysis: gate_requests_monitor_token,
        };
        let screen_report = self
            .monitor
            .observe(
                input.source,
                input.pixels,
                input.allowed_mask,
                foreground_report.as_ref(),
                stamp,
                &mut screen_budget,
            )
            .map_err(ActivityGateError::Screening)?;

        // Post-compute generation fence & cancellation check.
        let post_gen = current_generation();
        if post_gen != self.stream_generation {
            return Err(ActivityGateError::StaleGeneration {
                leased: self.stream_generation,
                current: post_gen,
            });
        }
        if is_cancelled() {
            self.state = ActivityGateState::Cancelled;
            return Err(ActivityGateError::Cancelled);
        }

        // 3. Combine simultaneous recall-biased admission reasons without collapsing!
        let mut reasons = GateAdmissionReasons::default();
        let screen_reasons = screen_report.reasons();

        if screen_reasons.contains(AnalysisReason::Initial) {
            reasons.insert(GateAdmissionReason::InitialFrame);
        }
        if fixed_sentinel_due {
            reasons.insert(GateAdmissionReason::FixedStrideSentinel);
        }
        if screen_reasons.contains(AnalysisReason::Sentinel) {
            reasons.insert(GateAdmissionReason::TimeIntervalSentinel);
        }

        if has_foreground_change || screen_reasons.contains(AnalysisReason::Foreground) {
            reasons.insert(GateAdmissionReason::ForegroundActivity);
            self.remaining_burst_frames = self.policy.post_activity_burst_frames;
        } else if self.remaining_burst_frames > 0 {
            reasons.insert(GateAdmissionReason::PostActivityBurst);
            self.remaining_burst_frames -= 1;
        }

        if screen_reasons.contains(AnalysisReason::ActivityHold) {
            reasons.insert(GateAdmissionReason::ActivityHoldWindow);
        }
        if screen_reasons.contains(AnalysisReason::HealthChanged) {
            reasons.insert(GateAdmissionReason::HealthStateChanged);
        }
        if input.owner_requests_analysis {
            reasons.insert(GateAdmissionReason::OwnerRequiredFloor);
        }
        if input.is_incident_critical {
            reasons.insert(GateAdmissionReason::IncidentCritical);
        }
        if comparison_budget_fallback {
            reasons.insert(GateAdmissionReason::ComparisonBudgetFallback);
        }

        // 4. FSS-121 media pressure ladder: at Rung5/Rung6, non-incident frames whose ONLY
        //    admission reasons are optional burst/activity-hold tails are shed explicitly with
        //    `PressureShedBurstOmission` (NEVER suppressing sentinel, foreground, health-change,
        //    owner floor, incident-critical, or budget-fallback!).
        let has_protected_reason = reasons.contains(GateAdmissionReason::InitialFrame)
            || reasons.contains(GateAdmissionReason::FixedStrideSentinel)
            || reasons.contains(GateAdmissionReason::TimeIntervalSentinel)
            || reasons.contains(GateAdmissionReason::ForegroundActivity)
            || reasons.contains(GateAdmissionReason::HealthStateChanged)
            || reasons.contains(GateAdmissionReason::OwnerRequiredFloor)
            || reasons.contains(GateAdmissionReason::IncidentCritical)
            || reasons.contains(GateAdmissionReason::ComparisonBudgetFallback);

        let pressure_shed_optional_burst = !input.is_incident_critical
            && !has_protected_reason
            && !reasons.is_empty()
            && matches!(
                input.pressure_rung,
                MediaDegradationRung::Rung5RejectNewOptionalWork
                    | MediaDegradationRung::Rung6MarkObservabilityDegraded
            );

        let (outcome, admit_for_cascade, knowledge_state, completeness) =
            if pressure_shed_optional_burst {
                self.pressure_shed_bursts = self.pressure_shed_bursts.saturating_add(1);
                (
                    ActivityGateOutcome::PressureShedBurstOmission {
                        rung: input.pressure_rung,
                    },
                    false,
                    KnowledgeState::NotObservable,
                    Completeness::Partial,
                )
            } else if reasons.is_empty() {
                self.frames_explicitly_skipped = self.frames_explicitly_skipped.saturating_add(1);
                (
                    ActivityGateOutcome::ExplicitSkipOmission,
                    false,
                    KnowledgeState::NotObservable,
                    Completeness::Partial,
                )
            } else {
                self.frames_admitted = self.frames_admitted.saturating_add(1);
                if reasons.contains(GateAdmissionReason::FixedStrideSentinel)
                    || reasons.contains(GateAdmissionReason::TimeIntervalSentinel)
                {
                    self.sentinel_admissions = self.sentinel_admissions.saturating_add(1);
                }
                if comparison_budget_fallback {
                    self.budget_fallback_admissions =
                        self.budget_fallback_admissions.saturating_add(1);
                }
                let ks = match screen_report.health() {
                    ScreeningHealth::NotObservable => KnowledgeState::NotObservable,
                    ScreeningHealth::Degraded | ScreeningHealth::Recovering => {
                        KnowledgeState::Estimated
                    }
                    ScreeningHealth::NoFaultObserved => KnowledgeState::Known,
                };
                let comp = if comparison_budget_fallback
                    || screen_report.health() == ScreeningHealth::NotObservable
                {
                    Completeness::Partial
                } else {
                    Completeness::Complete
                };
                (ActivityGateOutcome::AdmitForCascade, true, ks, comp)
            };

        let work_charged = cmp_budget.used().saturating_add(screen_budget.used());
        self.total_work_units = self.total_work_units.saturating_add(work_charged);
        self.last_sequence = input.sequence;
        self.next_ordinal = self.next_ordinal.saturating_add(1);
        self.last_received_at_ns = Some(input.received_at_ns);

        let decision = ActivitySentinelDecision {
            sequence: input.sequence,
            inspected_ordinal: ordinal,
            idempotency_key: input.idempotency_key,
            stream_generation: self.stream_generation,
            principal: authority.principal.clone(),
            contract_basis_digest: self.policy.contract_basis_digest,
            policy_digest: self.policy_digest,
            privacy_policy_digest: self.policy.privacy_policy_digest,
            predecessor_decision_digest: self.last_decision_digest,
            source_pixel_digest: pixel_digest,
            mask_digest: ContentDigest::sha256(input.allowed_mask),
            screening_report_digest: ContentDigest::new(
                DigestAlgorithm::Sha256,
                screen_report.digest(),
            ),
            foreground_report_digest: foreground_report
                .as_ref()
                .map(|r| ContentDigest::new(DigestAlgorithm::Sha256, r.digest())),
            received_at_ns: input.received_at_ns,
            health: screen_report.health(),
            health_flags_bits: screen_report.flags().bits(),
            changed_pixels,
            foreground_regions,
            remaining_burst_frames: self.remaining_burst_frames,
            reasons,
            outcome,
            admit_for_cascade,
            work_units_charged: work_charged,
            pressure_rung: input.pressure_rung,
            resource_pressure: input.resource_pressure,
            knowledge_state,
            provenance_class: ProvenanceClass::Derived,
            completeness,
            may_claim_source_evidence: false,
            grants_effect_authority: false,
            certifies_scene_absence: false,
        };

        let dec_digest = decision.decision_digest();
        self.last_decision_digest = dec_digest;
        if self.idempotency_cache.len() >= MAX_ACTIVITY_IDEMPOTENCY_ENTRIES
            && let Some(oldest) = self.idempotency_cache.keys().next().copied()
        {
            self.idempotency_cache.remove(&oldest);
        }
        self.idempotency_cache
            .insert(input.idempotency_key, (pixel_digest, decision.clone()));

        Ok(decision)
    }

    /// Acknowledges successful downstream cascade execution for the current pending screening
    /// report, advancing the time-sentinel baseline. Stale or forged tokens fail closed!
    ///
    /// # Errors
    /// Returns [`ActivityGateError::StaleAcknowledgement`] or [`ActivityGateError::LabDigestRefused`].
    pub fn acknowledge_cascade_result(
        &mut self,
        screening_report_digest: ContentDigest,
        result_root: ContentDigest,
    ) -> Result<(), ActivityGateError> {
        self.ensure_active()?;
        if screening_report_digest.is_laboratory() || result_root.is_laboratory() {
            return Err(ActivityGateError::LabDigestRefused);
        }
        self.monitor
            .acknowledge_analysis(screening_report_digest.bytes(), result_root.bytes())
            .map_err(|_| ActivityGateError::StaleAcknowledgement)?;
        self.analyses_acknowledged = self.analyses_acknowledged.saturating_add(1);
        Ok(())
    }

    /// Cleanly drains the gate session and emits a sealed [`ActivityGateDrainAudit`].
    ///
    /// # Errors
    /// Returns [`ActivityGateError`] if already drained, quarantined, or indeterminate.
    pub fn finish(&mut self) -> Result<ActivityGateDrainAudit, ActivityGateError> {
        match self.state {
            ActivityGateState::Active | ActivityGateState::Cancelled => {}
            ActivityGateState::Drained => return Err(ActivityGateError::AlreadyDrained),
            ActivityGateState::Quarantined => return Err(ActivityGateError::Quarantined),
            ActivityGateState::Indeterminate => return Err(ActivityGateError::Indeterminate),
        }
        let terminal = if self.state == ActivityGateState::Cancelled {
            ActivityGateState::Cancelled
        } else {
            ActivityGateState::Drained
        };
        self.state = ActivityGateState::Drained;
        Ok(ActivityGateDrainAudit {
            stream_generation: self.stream_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            terminal_state: terminal,
            frames_inspected: self.next_ordinal,
            frames_admitted: self.frames_admitted,
            frames_explicitly_skipped: self.frames_explicitly_skipped,
            sentinel_admissions: self.sentinel_admissions,
            budget_fallback_admissions: self.budget_fallback_admissions,
            pressure_shed_bursts: self.pressure_shed_bursts,
            idempotent_replays: self.idempotent_replays,
            analyses_acknowledged: self.analyses_acknowledged,
            total_work_units: self.total_work_units,
            last_sequence: self.last_sequence,
            last_decision_digest: self.last_decision_digest,
            may_claim_source_evidence: false,
            grants_effect_authority: false,
            certifies_scene_absence: false,
        })
    }

    fn ensure_active(&self) -> Result<(), ActivityGateError> {
        match self.state {
            ActivityGateState::Active => Ok(()),
            ActivityGateState::Cancelled => Err(ActivityGateError::Cancelled),
            ActivityGateState::Drained => Err(ActivityGateError::AlreadyDrained),
            ActivityGateState::Quarantined => Err(ActivityGateError::Quarantined),
            ActivityGateState::Indeterminate => Err(ActivityGateError::Indeterminate),
        }
    }
}

/// Pure stateless reference oracle for fixed-phase frame sentinel membership (`FSS-078`).
///
/// Motion NEVER shifts fixed-phase sentinels: ordinals `0, stride, 2*stride, ...` are ALWAYS
/// sentinel frames regardless of preceding activity.
#[must_use]
pub const fn is_fixed_sentinel_ordinal(ordinal: u64, stride: u32) -> bool {
    if stride == 0 {
        return false;
    }
    ordinal.is_multiple_of(stride as u64)
}

/// Inspects whether a screening [`HealthFlags`] bitmask reports any image/clock/mask fault.
#[must_use]
pub fn has_health_concerns(flags: HealthFlags) -> bool {
    flags.bits() != 0
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}
