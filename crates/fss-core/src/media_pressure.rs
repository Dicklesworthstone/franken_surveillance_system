#![forbid(unsafe_code)]
//! Registered media pressure degradation ladder (`FSS-121` / `fss-x4a.12.20`, `INV-040`).
//!
//! Implements the deterministic, pure-Rust, generation-fenced backpressure and degradation
//! ladder governing the media and live plane (`docs/STREAMING_AND_MEDIA_KERNEL.md` §12 and
//! `docs/PERFORMANCE_AND_MECHANICAL_SYMPATHY.md` §§12–13, 19.8):
//!
//! 1. **Registered ordered degradation rungs (`Rung0Nominal` ..= `Rung6MarkObservabilityDegraded`):**
//!    - Rung 0: Nominal full-fidelity operation.
//!    - Rung 1: Reduce optional UI thumbnails and live preview refresh rate.
//!    - Rung 2: Reduce expensive semantic refinement and secondary model cascades.
//!    - Rung 3: Reduce analysis sample rate and resolution strictly within owner-declared policy floor.
//!    - Rung 4: Delay non-urgent remote archive replication while preserving local spool custody.
//!    - Rung 5: Reject new optional work (background compaction/embeddings/speculative queries).
//!    - Rung 6: Mark observability degraded with an explicit non-absence-certifying coverage witness.
//! 2. **Non-droppable protected custody classes (`INV-003`, `INV-040`):**
//!    `SourceEvidenceCustody`, `ContinuityRecord`, `AuthorityDelta`, `CommittedEffect`, and
//!    `RequiredDeletionObligation` are NEVER shed, dropped, or downgraded at any pressure rung.
//! 3. **Deterministic integer basis-point arithmetic & hysteresis:**
//!    Zero floats, zero ambient I/O, zero wall clocks, zero global mutable state. Escalation is
//!    immediate on bounded pressure breach; de-escalation steps down one rung at a time only after
//!    sustained readings below `escalation_bps - hysteresis_bps` for `min_dwell_steps_before_recovery`.
//! 4. **Staleness and unavailability fail-closed (`DEP-INV-009`):**
//!    Stale telemetry never relaxes an active degradation rung; prolonged staleness escalates to
//!    `Rung6MarkObservabilityDegraded` with explicit `KnowledgeState::Stale` / `NotObservable`.
//! 5. **Strict plane separation (`INV-010`):**
//!    Every receipt carries `may_claim_source_evidence() == false`,
//!    `grants_effect_authority() == false`, and `certifies_physical_absence() == false`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;

use crate::media_kernel::{MediaKernelContract, MediaKernelId};
use crate::{
    CanonicalEncoder, Completeness, ContentDigest, DigestAlgorithm, Generation, KnowledgeState,
    ProvenanceClass, ResourcePressure, TimestampNs,
};

/// Canonical digest domain for registered media pressure ladder policies (`FSS-121`).
pub const MEDIA_PRESSURE_LADDER_POLICY_DOMAIN: &str = "fss.media_pressure_ladder_policy.v1";

/// Canonical digest domain for per-evaluation media pressure decision receipts (`FSS-121`).
pub const MEDIA_PRESSURE_DECISION_RECEIPT_DOMAIN: &str = "fss.media_pressure_decision_receipt.v1";

/// Canonical digest domain for bounded transition audit and drain proofs (`FSS-121`).
pub const MEDIA_PRESSURE_TRANSITION_AUDIT_DOMAIN: &str = "fss.media_pressure_transition_audit.v1";

/// Exact basis-point denominator (`100.00% == 10_000 bps`).
pub const MEDIA_PRESSURE_BPS_DENOMINATOR: u32 = 10_000;

/// Hard upper bound on transition history records retained in memory by one ladder engine.
pub const MAX_TRANSITION_AUDIT_HISTORY: usize = 512;

/// Hard upper bound on idempotency decision receipts cached in memory by one ladder engine.
pub const MAX_IDEMPOTENCY_CACHE_ENTRIES: usize = 512;

/// Hard upper bound on evaluations permitted under a single generation lease.
pub const MAX_EVALUATIONS_PER_LEASE: u64 = 1_000_000;

/// Maximum UTF-8 byte length for bounded identifiers (principal, stream label, reason tag).
pub const MAX_PRESSURE_ID_BYTES: usize = 128;

/// Normative 6-step registered media pressure degradation ladder (`docs/STREAMING_AND_MEDIA_KERNEL.md` §12).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum MediaDegradationRung {
    /// Rung 0: Nominal full-fidelity operation; no degradation measures active.
    Rung0Nominal = 0,
    /// Rung 1: Reduce optional UI thumbnails and live preview refresh rate.
    Rung1ReduceUiThumbnails = 1,
    /// Rung 2: Reduce expensive semantic refinement and secondary model stages.
    Rung2ReduceSemanticRefinement = 2,
    /// Rung 3: Reduce analysis sample rate and resolution strictly within owner policy floor.
    Rung3ReduceAnalysisSampling = 3,
    /// Rung 4: Delay non-urgent remote archive replication while preserving local spool custody.
    Rung4DelayNonUrgentArchive = 4,
    /// Rung 5: Reject new optional queries, compaction, embeddings, and speculative work.
    Rung5RejectNewOptionalWork = 5,
    /// Rung 6: Mark observability degraded with explicit non-absence-certifying coverage witness.
    Rung6MarkObservabilityDegraded = 6,
}

impl MediaDegradationRung {
    /// All seven rungs in strict registered order.
    pub const ALL: [Self; 7] = [
        Self::Rung0Nominal,
        Self::Rung1ReduceUiThumbnails,
        Self::Rung2ReduceSemanticRefinement,
        Self::Rung3ReduceAnalysisSampling,
        Self::Rung4DelayNonUrgentArchive,
        Self::Rung5RejectNewOptionalWork,
        Self::Rung6MarkObservabilityDegraded,
    ];

    /// Numeric rank (`0..=6`).
    #[must_use]
    pub const fn level(self) -> u8 {
        self as u8
    }

    /// Parses a rung from its numeric rank (`0..=6`).
    #[must_use]
    pub const fn from_level(level: u8) -> Option<Self> {
        match level {
            0 => Some(Self::Rung0Nominal),
            1 => Some(Self::Rung1ReduceUiThumbnails),
            2 => Some(Self::Rung2ReduceSemanticRefinement),
            3 => Some(Self::Rung3ReduceAnalysisSampling),
            4 => Some(Self::Rung4DelayNonUrgentArchive),
            5 => Some(Self::Rung5RejectNewOptionalWork),
            6 => Some(Self::Rung6MarkObservabilityDegraded),
            _ => None,
        }
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rung0Nominal => "rung_0_nominal",
            Self::Rung1ReduceUiThumbnails => "rung_1_reduce_ui_thumbnails",
            Self::Rung2ReduceSemanticRefinement => "rung_2_reduce_semantic_refinement",
            Self::Rung3ReduceAnalysisSampling => "rung_3_reduce_analysis_sampling",
            Self::Rung4DelayNonUrgentArchive => "rung_4_delay_non_urgent_archive",
            Self::Rung5RejectNewOptionalWork => "rung_5_reject_new_optional_work",
            Self::Rung6MarkObservabilityDegraded => "rung_6_mark_observability_degraded",
        }
    }

    /// Maps this registered media rung onto the canonical `ResourcePressure` class (`FSS-022`).
    #[must_use]
    pub const fn resource_pressure(self) -> ResourcePressure {
        match self {
            Self::Rung0Nominal => ResourcePressure::Nominal,
            Self::Rung1ReduceUiThumbnails | Self::Rung2ReduceSemanticRefinement => {
                ResourcePressure::Elevated
            }
            Self::Rung3ReduceAnalysisSampling
            | Self::Rung4DelayNonUrgentArchive
            | Self::Rung5RejectNewOptionalWork => ResourcePressure::Constrained,
            Self::Rung6MarkObservabilityDegraded => ResourcePressure::Critical,
        }
    }

    /// Steps one rung closer to nominal, saturating at `Rung0Nominal`.
    #[must_use]
    pub const fn step_down_one(self) -> Self {
        match self {
            Self::Rung0Nominal | Self::Rung1ReduceUiThumbnails => Self::Rung0Nominal,
            Self::Rung2ReduceSemanticRefinement => Self::Rung1ReduceUiThumbnails,
            Self::Rung3ReduceAnalysisSampling => Self::Rung2ReduceSemanticRefinement,
            Self::Rung4DelayNonUrgentArchive => Self::Rung3ReduceAnalysisSampling,
            Self::Rung5RejectNewOptionalWork => Self::Rung4DelayNonUrgentArchive,
            Self::Rung6MarkObservabilityDegraded => Self::Rung5RejectNewOptionalWork,
        }
    }

    /// Returns the cumulative ordered prefix of active degradation rungs (`1..=self.level()`).
    #[must_use]
    pub fn cumulative_active_measures(self) -> Vec<Self> {
        let mut measures = Vec::with_capacity(usize::from(self.level()));
        for lvl in 1..=self.level() {
            if let Some(rung) = Self::from_level(lvl) {
                measures.push(rung);
            }
        }
        measures
    }
}

/// Normative scheduling lanes (`docs/PERFORMANCE_AND_MECHANICAL_SYMPATHY.md` §12).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum MediaSchedulingLane {
    /// Source packet custody, clock, health; never starved by derived work.
    CriticalCapture,
    /// Live operator view and interactive agent queries; bounded latency.
    Interactive,
    /// Active incident verification and alert evidence; preempts background.
    Incident,
    /// Archive and root replication plus held evidence.
    Durability,
    /// Compaction, embeddings, graph rebuild, background scrub; shed first.
    Background,
    /// Isolated local qualification and deterministic benchmark envelope.
    Qualification,
}

impl MediaSchedulingLane {
    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CriticalCapture => "critical_capture",
            Self::Interactive => "interactive",
            Self::Incident => "incident",
            Self::Durability => "durability",
            Self::Background => "background",
            Self::Qualification => "qualification",
        }
    }
}

/// The five non-droppable protected custody classes (`INV-003`, `INV-040`,
/// `docs/STREAMING_AND_MEDIA_KERNEL.md` §12).
///
/// No rung of the degradation ladder may ever shed, drop, or silently discard any item in these
/// five classes.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ProtectedCustodyClass {
    /// Immutable source media packets, frames, and local spool custody (`INV-003`).
    SourceEvidenceCustody,
    /// Evidence continuity records, coverage gap witnesses, and sequence chains (`INV-005`).
    ContinuityRecord,
    /// Authority, capability, policy, revocation, and generation ledger deltas.
    AuthorityDelta,
    /// Committed effect journal records and pending reconciliation obligations.
    CommittedEffect,
    /// Required retention, privacy, redaction, or legal-hold deletion obligations.
    RequiredDeletionObligation,
}

impl ProtectedCustodyClass {
    /// All five protected classes in canonical order.
    pub const ALL: [Self; 5] = [
        Self::SourceEvidenceCustody,
        Self::ContinuityRecord,
        Self::AuthorityDelta,
        Self::CommittedEffect,
        Self::RequiredDeletionObligation,
    ];

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceEvidenceCustody => "source_evidence_custody",
            Self::ContinuityRecord => "continuity_record",
            Self::AuthorityDelta => "authority_delta",
            Self::CommittedEffect => "committed_effect",
            Self::RequiredDeletionObligation => "required_deletion_obligation",
        }
    }
}

/// Classification of a candidate media or analysis work unit evaluated against the ladder.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum MediaWorkClass {
    /// Non-droppable protected custody work (NEVER shed at any rung).
    Protected(ProtectedCustodyClass),
    /// Optional UI thumbnails, high-FPS preview refresh, and decorative preview proxies.
    OptionalUiThumbnail,
    /// Expensive semantic refinement, secondary model passes, and VLM enrichment.
    ExpensiveSemanticRefinement,
    /// Routine periodic analysis decode/sampling (reducible down to policy floor, never below).
    RoutineAnalysisSampling,
    /// Active incident verification work (preempts background, preserves policy floor).
    ActiveIncidentVerification,
    /// Non-urgent remote archive replication (delayable while local spool custody stays intact).
    NonUrgentArchiveReplication,
    /// New optional queries, background compaction, embeddings, or speculative prefetches.
    NewOptionalWork,
    /// Isolated qualification workload.
    QualificationWork,
}

impl MediaWorkClass {
    /// Returns whether this work unit belongs to a non-droppable protected custody class.
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::Protected(_))
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Protected(p) => p.as_str(),
            Self::OptionalUiThumbnail => "optional_ui_thumbnail",
            Self::ExpensiveSemanticRefinement => "expensive_semantic_refinement",
            Self::RoutineAnalysisSampling => "routine_analysis_sampling",
            Self::ActiveIncidentVerification => "active_incident_verification",
            Self::NonUrgentArchiveReplication => "non_urgent_archive_replication",
            Self::NewOptionalWork => "new_optional_work",
            Self::QualificationWork => "qualification_work",
        }
    }
}

/// Explicit typed admission outcome for one work unit under the active ladder rung.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkAdmissionDecision {
    /// Non-droppable protected custody class; MUST be admitted regardless of pressure rung.
    MustAdmitProtected {
        /// Exact protected class preserved by `INV-040`.
        class: ProtectedCustodyClass,
    },
    /// Admitted at full registered fidelity.
    AdmitFullFidelity,
    /// Admitted at reduced fidelity/rate strictly bounded above the owner policy floor.
    AdmitDegraded {
        /// Governing rung requiring reduced fidelity.
        governing_rung: MediaDegradationRung,
        /// Admitted sample/refresh rate in basis points (`min_floor ..= 10_000`).
        effective_rate_bps: u32,
        /// Admitted resolution scale in basis points (`min_floor ..= 10_000`).
        effective_resolution_bps: u32,
    },
    /// Deferred while preserving local spool custody and replayable obligation.
    DeferPreservingLocalSpool {
        /// Governing rung requiring deferral.
        governing_rung: MediaDegradationRung,
    },
    /// Explicitly rejected under registered pressure shedding (never silently dropped).
    RejectUnderPressure {
        /// Governing rung enforcing rejection.
        governing_rung: MediaDegradationRung,
        /// Structured recovery guidance for caller/agent.
        guidance: MediaPressureRecoveryGuidance,
    },
}

impl WorkAdmissionDecision {
    /// Returns whether this decision admits the work (either full, protected, or degraded).
    #[must_use]
    pub const fn is_admitted(self) -> bool {
        matches!(
            self,
            Self::MustAdmitProtected { .. } | Self::AdmitFullFidelity | Self::AdmitDegraded { .. }
        )
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MustAdmitProtected { .. } => "must_admit_protected",
            Self::AdmitFullFidelity => "admit_full_fidelity",
            Self::AdmitDegraded { .. } => "admit_degraded",
            Self::DeferPreservingLocalSpool { .. } => "defer_preserving_local_spool",
            Self::RejectUnderPressure { .. } => "reject_under_pressure",
        }
    }
}

/// Specific resource dimension driving media pressure.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum MediaPressureDimension {
    /// Decoded frame and tensor pool utilization (`FSS-058`).
    MemoryBufferPool,
    /// Decode engine bounded unit/work queue utilization (`FSS-054`).
    DecodeQueue,
    /// CPU compute saturation.
    CpuCompute,
    /// Host thermal envelope pressure.
    ThermalEnvelope,
    /// Local source spool capacity utilization (protects `INV-003`).
    LocalSpoolCapacity,
    /// Non-urgent remote archive replication backlog.
    ArchiveBacklog,
    /// Optional hardware accelerator pressure or explicit unavailability (`DEP-INV-009`).
    AcceleratorAvailability,
    /// Telemetry freshness horizon exceeded (fail-closed staleness).
    TelemetryFreshness,
}

impl MediaPressureDimension {
    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MemoryBufferPool => "memory_buffer_pool",
            Self::DecodeQueue => "decode_queue",
            Self::CpuCompute => "cpu_compute",
            Self::ThermalEnvelope => "thermal_envelope",
            Self::LocalSpoolCapacity => "local_spool_capacity",
            Self::ArchiveBacklog => "archive_backlog",
            Self::AcceleratorAvailability => "accelerator_availability",
            Self::TelemetryFreshness => "telemetry_freshness",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::MemoryBufferPool => 1,
            Self::DecodeQueue => 2,
            Self::CpuCompute => 3,
            Self::ThermalEnvelope => 4,
            Self::LocalSpoolCapacity => 5,
            Self::ArchiveBacklog => 6,
            Self::AcceleratorAvailability => 7,
            Self::TelemetryFreshness => 8,
        }
    }
}

/// Explicit lifecycle state of [`MediaPressureLadderEngine`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaPressureEngineState {
    /// Accepting telemetry evaluations and work-admission queries under an active lease.
    Active,
    /// Cooperatively cancelled; no further evaluations admitted until drained.
    Cancelled,
    /// Cleanly drained and terminal with sealed audit proof.
    Drained,
    /// Permanently fenced fail-closed after invariant breach or explicit quarantine.
    Quarantined,
    /// Ambiguous downstream handoff or checkpoint state; reconciliation required before reuse.
    Indeterminate,
}

impl MediaPressureEngineState {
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

    const fn tag(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Cancelled => 2,
            Self::Drained => 3,
            Self::Quarantined => 4,
            Self::Indeterminate => 5,
        }
    }
}

/// Non-collapsed outcome category for machine consumers (`FSS-121`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaPressureOutcomeKind {
    /// Evaluation or admission completed deterministically.
    Success,
    /// Deterministic typed input, policy, sequence, or clock refusal.
    ExpectedError,
    /// Cooperative cancellation observed before mutating state.
    Cancelled,
    /// Engine permanently fenced fail-closed.
    Quarantined,
    /// Caller generation drifted from the active lease.
    StaleGeneration,
    /// Evaluation budget under this lease was exhausted.
    BudgetExhausted,
    /// Caller lacked valid explicit authority or capability.
    Unauthorized,
    /// Boundary state is indeterminate and requires reconciliation.
    Indeterminate,
}

impl MediaPressureOutcomeKind {
    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::ExpectedError => "expected_error",
            Self::Cancelled => "cancelled",
            Self::Quarantined => "quarantined",
            Self::StaleGeneration => "stale_generation",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Unauthorized => "unauthorized",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// Safe caller/agent recovery guidance paired with every [`MediaPressureError`] and rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaPressureRecoveryGuidance {
    /// shed/defer optional load and retry once pressure drops below hysteresis threshold.
    WaitForPressureRecovery,
    /// Refresh authority/source anchor and re-lease against the current generation.
    RebaseGeneration,
    /// Supply fresh monotonic telemetry within the configured freshness horizon.
    RefreshTelemetryAndRetry,
    /// Obtain or renew explicit media-pressure control capability.
    ObtainAuthority,
    /// Inspect quarantine evidence before constructing a fresh engine.
    InspectQuarantine,
    /// Reconcile ambiguous state explicitly before resuming.
    ReconcileIndeterminate,
    /// Renew evaluation lease or split into bounded windows.
    RenewEvaluationLease,
    /// Request violated an immutable invariant or policy floor; do not retry unchanged.
    PermanentRefusal,
}

impl MediaPressureRecoveryGuidance {
    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WaitForPressureRecovery => "wait_for_pressure_recovery",
            Self::RebaseGeneration => "rebase_generation",
            Self::RefreshTelemetryAndRetry => "refresh_telemetry_and_retry",
            Self::ObtainAuthority => "obtain_authority",
            Self::InspectQuarantine => "inspect_quarantine",
            Self::ReconcileIndeterminate => "reconcile_indeterminate",
            Self::RenewEvaluationLease => "renew_evaluation_lease",
            Self::PermanentRefusal => "permanent_refusal",
        }
    }
}

/// Typed, non-disclosing refusal emitted by the media pressure degradation ladder (`FSS-121`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MediaPressureError {
    /// Policy bounds, thresholds, hysteresis, or policy floor failed validation.
    InvalidPolicy {
        /// Failing field name.
        field: &'static str,
    },
    /// Policy or caller attempted to permit shedding of a protected custody class (`INV-040`).
    ProtectedClassShedForbidden {
        /// Protected class that cannot be shed.
        class: ProtectedCustodyClass,
    },
    /// Telemetry sample had out-of-range basis points (> 10_000) or invalid identifiers.
    MalformedTelemetry {
        /// Failing field name.
        field: &'static str,
    },
    /// Laboratory-domain digest attempted to cross into production media pressure state (`INV-032`).
    LaboratoryDigestRefused,
    /// Caller lacked explicit valid authority or capability.
    Unauthorized,
    /// Caller generation drifted from the leased generation.
    StaleGeneration {
        /// Pinned generation in the active lease.
        leased: Generation,
        /// Observed current generation.
        current: Generation,
    },
    /// Contract basis digest or media kernel contract digest mismatched the active lease.
    IncompatibleContract {
        /// Mismatched contract field.
        field: &'static str,
    },
    /// Cooperative cancellation observed before state transition.
    Cancelled,
    /// Evaluation budget for the active lease was exhausted.
    BudgetExhausted {
        /// Maximum evaluations admitted by the lease.
        max_evaluations: u64,
    },
    /// Monotonic evaluation timestamp regressed relative to last sealed step.
    ClockRegression {
        /// Previously sealed evaluation timestamp.
        previous: TimestampNs,
        /// Attempted regressed evaluation timestamp.
        observed: TimestampNs,
    },
    /// Sequence identifier was zero, skipped, or reordered (non-duplicate).
    OutOfOrderSequence {
        /// Next strictly expected sequence number.
        expected: u64,
        /// Observed out-of-order sequence number.
        observed: u64,
    },
    /// Duplicate sequence identifier carried a different telemetry digest (conflict!).
    IdempotencyConflict {
        /// Conflicting sequence identifier.
        sequence: u64,
    },
    /// Engine was permanently quarantined fail-closed.
    Quarantined,
    /// Engine state is indeterminate pending explicit reconciliation.
    Indeterminate,
    /// Engine was already drained terminally.
    AlreadyDrained,
    /// Restored checkpoint digest or invariant verification failed.
    CorruptCheckpoint,
}

impl MediaPressureError {
    /// Non-collapsed machine outcome category.
    #[must_use]
    pub const fn outcome_kind(&self) -> MediaPressureOutcomeKind {
        match self {
            Self::Unauthorized => MediaPressureOutcomeKind::Unauthorized,
            Self::StaleGeneration { .. } => MediaPressureOutcomeKind::StaleGeneration,
            Self::Cancelled => MediaPressureOutcomeKind::Cancelled,
            Self::BudgetExhausted { .. } => MediaPressureOutcomeKind::BudgetExhausted,
            Self::Quarantined => MediaPressureOutcomeKind::Quarantined,
            Self::Indeterminate => MediaPressureOutcomeKind::Indeterminate,
            Self::InvalidPolicy { .. }
            | Self::ProtectedClassShedForbidden { .. }
            | Self::MalformedTelemetry { .. }
            | Self::LaboratoryDigestRefused
            | Self::IncompatibleContract { .. }
            | Self::ClockRegression { .. }
            | Self::OutOfOrderSequence { .. }
            | Self::IdempotencyConflict { .. }
            | Self::AlreadyDrained
            | Self::CorruptCheckpoint => MediaPressureOutcomeKind::ExpectedError,
        }
    }

    /// Safe recovery guidance paired with this error.
    #[must_use]
    pub const fn recovery_guidance(&self) -> MediaPressureRecoveryGuidance {
        match self {
            Self::Unauthorized => MediaPressureRecoveryGuidance::ObtainAuthority,
            Self::StaleGeneration { .. } | Self::IncompatibleContract { .. } => {
                MediaPressureRecoveryGuidance::RebaseGeneration
            }
            Self::BudgetExhausted { .. } => MediaPressureRecoveryGuidance::RenewEvaluationLease,
            Self::Quarantined => MediaPressureRecoveryGuidance::InspectQuarantine,
            Self::Indeterminate => MediaPressureRecoveryGuidance::ReconcileIndeterminate,
            Self::Cancelled | Self::ClockRegression { .. } | Self::OutOfOrderSequence { .. } => {
                MediaPressureRecoveryGuidance::RefreshTelemetryAndRetry
            }
            Self::InvalidPolicy { .. }
            | Self::ProtectedClassShedForbidden { .. }
            | Self::MalformedTelemetry { .. }
            | Self::LaboratoryDigestRefused
            | Self::IdempotencyConflict { .. }
            | Self::AlreadyDrained
            | Self::CorruptCheckpoint => MediaPressureRecoveryGuidance::PermanentRefusal,
        }
    }

    /// Stable machine-readable error identity.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy { .. } => "ERR-MEDIA-PRESSURE-POLICY-001",
            Self::ProtectedClassShedForbidden { .. } => "ERR-MEDIA-PRESSURE-PROTECTED-001",
            Self::MalformedTelemetry { .. } => "ERR-MEDIA-PRESSURE-TELEMETRY-001",
            Self::LaboratoryDigestRefused => "ERR-MEDIA-PRESSURE-LAB-DIGEST-001",
            Self::Unauthorized => "ERR-AUTH-DENIED-001",
            Self::StaleGeneration { .. } => "ERR-MEDIA-PRESSURE-STALE-GEN-001",
            Self::IncompatibleContract { .. } => "ERR-MEDIA-PRESSURE-CONTRACT-001",
            Self::Cancelled => "ERR-MEDIA-PRESSURE-CANCELLED-001",
            Self::BudgetExhausted { .. } => "ERR-MEDIA-PRESSURE-BUDGET-001",
            Self::ClockRegression { .. } => "ERR-MEDIA-PRESSURE-CLOCK-001",
            Self::OutOfOrderSequence { .. } => "ERR-MEDIA-PRESSURE-ORDER-001",
            Self::IdempotencyConflict { .. } => "ERR-MEDIA-PRESSURE-CONFLICT-001",
            Self::Quarantined => "ERR-MEDIA-PRESSURE-QUARANTINED-001",
            Self::Indeterminate => "ERR-MEDIA-PRESSURE-INDETERMINATE-001",
            Self::AlreadyDrained => "ERR-MEDIA-PRESSURE-DRAINED-001",
            Self::CorruptCheckpoint => "ERR-MEDIA-PRESSURE-CHECKPOINT-001",
        }
    }
}

impl fmt::Display for MediaPressureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy { field } => {
                write!(f, "media pressure ladder policy invalid: {field}")
            }
            Self::ProtectedClassShedForbidden { class } => {
                write!(
                    f,
                    "protected custody class '{}' cannot be shed under pressure (INV-040)",
                    class.as_str()
                )
            }
            Self::MalformedTelemetry { field } => {
                write!(f, "media pressure telemetry malformed: {field}")
            }
            Self::LaboratoryDigestRefused => {
                write!(f, "laboratory digest refused in production pressure ladder")
            }
            Self::Unauthorized => write!(f, "media pressure ladder authority refused"),
            Self::StaleGeneration { leased, current } => write!(
                f,
                "media pressure generation stale: leased {}, current {}",
                leased.get(),
                current.get()
            ),
            Self::IncompatibleContract { field } => {
                write!(f, "media pressure incompatible contract pin: {field}")
            }
            Self::Cancelled => write!(f, "media pressure evaluation cancelled cooperatively"),
            Self::BudgetExhausted { max_evaluations } => {
                write!(
                    f,
                    "media pressure lease budget exhausted ({max_evaluations} evaluations)"
                )
            }
            Self::ClockRegression { previous, observed } => write!(
                f,
                "media pressure clock regression: previous {}, observed {}",
                previous.0, observed.0
            ),
            Self::OutOfOrderSequence { expected, observed } => write!(
                f,
                "media pressure sequence out of order: expected {expected}, observed {observed}"
            ),
            Self::IdempotencyConflict { sequence } => {
                write!(
                    f,
                    "media pressure idempotency conflict at sequence {sequence}"
                )
            }
            Self::Quarantined => write!(f, "media pressure engine permanently quarantined"),
            Self::Indeterminate => {
                write!(
                    f,
                    "media pressure engine indeterminate pending reconciliation"
                )
            }
            Self::AlreadyDrained => write!(f, "media pressure engine already drained"),
            Self::CorruptCheckpoint => write!(f, "media pressure checkpoint failed verification"),
        }
    }
}

impl Error for MediaPressureError {}

/// Owner-declared minimum safety and fidelity floors that pressure degradation may NEVER cross.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnalysisPolicyFloor {
    /// Minimum analysis sample rate retained at Rung 3+ (`1..=10_000` bps).
    pub min_analysis_sample_bps: u32,
    /// Minimum analysis spatial resolution retained at Rung 3+ (`1..=10_000` bps).
    pub min_analysis_resolution_bps: u32,
    /// Reduced UI thumbnail refresh rate at Rung 1+ (`0..=10_000` bps; strictly `< 10_000`).
    pub degraded_ui_refresh_bps: u32,
    /// Minimum reserved execution slots for active incident verification (`>= 1`).
    pub min_incident_reserved_slots: u32,
    /// Must always remain `true`: local source spool custody is NEVER traded away (`INV-003`).
    pub preserve_local_spool_always: bool,
    /// Explicit invariant lock: protected custody classes (`INV-040`) are never sheddable.
    pub forbid_dropping_protected_classes: bool,
}

impl AnalysisPolicyFloor {
    /// Conservative registered reference floor.
    #[must_use]
    pub const fn reference_default() -> Self {
        Self {
            min_analysis_sample_bps: 2_500,
            min_analysis_resolution_bps: 5_000,
            degraded_ui_refresh_bps: 2_000,
            min_incident_reserved_slots: 2,
            preserve_local_spool_always: true,
            forbid_dropping_protected_classes: true,
        }
    }

    /// Validates all floor bounds and non-negotiable custody locks.
    ///
    /// # Errors
    /// Returns [`MediaPressureError::ProtectedClassShedForbidden`] if protected custody locks are
    /// disabled, or [`MediaPressureError::InvalidPolicy`] when numeric bounds are invalid.
    pub fn validate(&self) -> Result<(), MediaPressureError> {
        if !self.preserve_local_spool_always {
            return Err(MediaPressureError::ProtectedClassShedForbidden {
                class: ProtectedCustodyClass::SourceEvidenceCustody,
            });
        }
        if !self.forbid_dropping_protected_classes {
            return Err(MediaPressureError::ProtectedClassShedForbidden {
                class: ProtectedCustodyClass::ContinuityRecord,
            });
        }
        if self.min_analysis_sample_bps == 0
            || self.min_analysis_sample_bps > MEDIA_PRESSURE_BPS_DENOMINATOR
        {
            return Err(MediaPressureError::InvalidPolicy {
                field: "min_analysis_sample_bps",
            });
        }
        if self.min_analysis_resolution_bps == 0
            || self.min_analysis_resolution_bps > MEDIA_PRESSURE_BPS_DENOMINATOR
        {
            return Err(MediaPressureError::InvalidPolicy {
                field: "min_analysis_resolution_bps",
            });
        }
        if self.degraded_ui_refresh_bps >= MEDIA_PRESSURE_BPS_DENOMINATOR {
            return Err(MediaPressureError::InvalidPolicy {
                field: "degraded_ui_refresh_bps",
            });
        }
        if self.min_incident_reserved_slots == 0 {
            return Err(MediaPressureError::InvalidPolicy {
                field: "min_incident_reserved_slots",
            });
        }
        Ok(())
    }
}

/// Immutable, versioned, digest-pinned policy governing one registered media pressure ladder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MediaPressureLadderPolicy {
    /// Positive schema/policy version (`>= 1`).
    pub policy_version: u32,
    /// Immutable generation tag (never `"latest"`).
    pub policy_generation_id: String,
    /// Target pure-Rust media kernel identity.
    pub kernel: MediaKernelId,
    /// Canonical [`MediaKernelContract::digest`] bound to this ladder.
    pub kernel_contract_digest: ContentDigest,
    /// Strictly ascending escalation thresholds in basis points for rungs `1..=6`.
    /// Index `0` -> Rung 1, ..., Index `5` -> Rung 6.
    pub escalation_bps: [u32; 6],
    /// Positive hysteresis margin in basis points preventing rung flapping on recovery.
    pub hysteresis_bps: u32,
    /// Consecutive below-deescalation readings required before stepping down ONE rung.
    pub min_dwell_steps_before_recovery: u32,
    /// Maximum telemetry age in nanoseconds before telemetry is classified `Stale` (refuses relaxation).
    pub max_telemetry_age_ns: u64,
    /// Telemetry age ceiling at which observability fails closed to `Rung6MarkObservabilityDegraded`.
    pub stale_fail_closed_age_ns: u64,
    /// Whether missing optional accelerator telemetry (`None`) engages at least Rung 2 (`DEP-INV-009`).
    pub degrade_on_missing_accelerator: bool,
    /// Owner-declared minimum safety and analysis fidelity floor.
    pub policy_floor: AnalysisPolicyFloor,
    /// Maximum evaluations admitted under one engine lease (`1..=MAX_EVALUATIONS_PER_LEASE`).
    pub max_evaluations_per_lease: u64,
    /// Explicit negative-claims set invalidated whenever observability degrades at Rung 6.
    pub invalidated_negative_claims_at_rung6: BTreeSet<String>,
}

impl MediaPressureLadderPolicy {
    /// Constructs a canonical reference ladder policy bound to `contract`.
    ///
    /// Thresholds (basis points of worst active pressure dimension):
    /// - Rung 1 (UI thumbnails): `5_500` (55.00%)
    /// - Rung 2 (Semantic refinement): `6_500` (65.00%)
    /// - Rung 3 (Analysis sampling floor): `7_500` (75.00%)
    /// - Rung 4 (Non-urgent archive delay): `8_250` (82.50%)
    /// - Rung 5 (Reject new optional work): `9_000` (90.00%)
    /// - Rung 6 (Observability degraded): `9_500` (95.00%)
    /// - Hysteresis: `500` bps (5.00%), dwell: `2` consecutive readings.
    ///
    /// # Errors
    /// Returns [`MediaPressureError`] if `contract` fails validation.
    pub fn reference_for_contract(
        policy_generation_id: impl Into<String>,
        contract: &MediaKernelContract,
    ) -> Result<Self, MediaPressureError> {
        contract
            .validate()
            .map_err(|_| MediaPressureError::IncompatibleContract {
                field: "kernel_contract",
            })?;
        let mut invalidated = BTreeSet::new();
        invalidated.insert("absence_of_scene_event".to_owned());
        invalidated.insert("complete_analysis_coverage".to_owned());
        let policy = Self {
            policy_version: 1,
            policy_generation_id: policy_generation_id.into(),
            kernel: contract.kernel,
            kernel_contract_digest: contract.digest(),
            escalation_bps: [5_500, 6_500, 7_500, 8_250, 9_000, 9_500],
            hysteresis_bps: 500,
            min_dwell_steps_before_recovery: 2,
            max_telemetry_age_ns: 2_000_000_000,
            stale_fail_closed_age_ns: 10_000_000_000,
            degrade_on_missing_accelerator: true,
            policy_floor: AnalysisPolicyFloor::reference_default(),
            max_evaluations_per_lease: 10_000,
            invalidated_negative_claims_at_rung6: invalidated,
        };
        policy.validate(contract)?;
        Ok(policy)
    }

    /// Validates all policy invariants, strict monotonicity, hysteresis safety, and non-lab digests.
    ///
    /// # Errors
    /// Returns typed [`MediaPressureError`] on any invalid field, lab digest, or custody violation.
    pub fn validate(&self, contract: &MediaKernelContract) -> Result<(), MediaPressureError> {
        if self.kernel_contract_digest.is_laboratory() {
            return Err(MediaPressureError::LaboratoryDigestRefused);
        }
        contract
            .validate()
            .map_err(|_| MediaPressureError::IncompatibleContract {
                field: "kernel_contract",
            })?;
        if self.kernel != contract.kernel || self.kernel_contract_digest != contract.digest() {
            return Err(MediaPressureError::IncompatibleContract {
                field: "kernel_contract_digest",
            });
        }
        if self.policy_version == 0 {
            return Err(MediaPressureError::InvalidPolicy {
                field: "policy_version",
            });
        }
        validate_identifier(&self.policy_generation_id, "policy_generation_id")?;
        if self
            .policy_generation_id
            .split(|c: char| {
                matches!(c, ':' | '/' | '-' | '_' | '.' | '@' | '+') || c.is_whitespace()
            })
            .any(|token| token.eq_ignore_ascii_case("latest"))
        {
            return Err(MediaPressureError::InvalidPolicy {
                field: "policy_generation_id",
            });
        }
        if self.hysteresis_bps == 0 || self.hysteresis_bps >= self.escalation_bps[0] {
            return Err(MediaPressureError::InvalidPolicy {
                field: "hysteresis_bps",
            });
        }
        let mut prev = 0u32;
        for &thr in &self.escalation_bps {
            if thr == 0 || thr > MEDIA_PRESSURE_BPS_DENOMINATOR || thr <= prev {
                return Err(MediaPressureError::InvalidPolicy {
                    field: "escalation_bps",
                });
            }
            if thr.saturating_sub(self.hysteresis_bps) < prev.saturating_sub(self.hysteresis_bps) {
                return Err(MediaPressureError::InvalidPolicy {
                    field: "hysteresis_bps",
                });
            }
            prev = thr;
        }
        if self.min_dwell_steps_before_recovery == 0 || self.min_dwell_steps_before_recovery > 1_000
        {
            return Err(MediaPressureError::InvalidPolicy {
                field: "min_dwell_steps_before_recovery",
            });
        }
        if self.max_telemetry_age_ns == 0
            || self.stale_fail_closed_age_ns <= self.max_telemetry_age_ns
        {
            return Err(MediaPressureError::InvalidPolicy {
                field: "stale_fail_closed_age_ns",
            });
        }
        if self.max_evaluations_per_lease == 0
            || self.max_evaluations_per_lease > MAX_EVALUATIONS_PER_LEASE
        {
            return Err(MediaPressureError::InvalidPolicy {
                field: "max_evaluations_per_lease",
            });
        }
        if self.invalidated_negative_claims_at_rung6.is_empty() {
            return Err(MediaPressureError::InvalidPolicy {
                field: "invalidated_negative_claims_at_rung6",
            });
        }
        for claim in &self.invalidated_negative_claims_at_rung6 {
            validate_identifier(claim, "invalidated_negative_claims_at_rung6")?;
        }
        self.policy_floor.validate()?;
        Ok(())
    }

    /// Returns the de-escalation threshold in basis points for leaving `rung` downward.
    #[must_use]
    pub const fn deescalation_threshold_bps(&self, rung: MediaDegradationRung) -> u32 {
        let lvl = rung.level();
        if lvl == 0 {
            0
        } else {
            self.escalation_bps[(lvl - 1) as usize].saturating_sub(self.hysteresis_bps)
        }
    }

    /// Computes the canonical domain-separated SHA-256 digest of this ladder policy.
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(MEDIA_PRESSURE_LADDER_POLICY_DOMAIN);
        enc.u32(self.policy_version);
        enc.text(&self.policy_generation_id);
        enc.text(self.kernel.as_str());
        enc.digest(self.kernel_contract_digest);
        for &thr in &self.escalation_bps {
            enc.u32(thr);
        }
        enc.u32(self.hysteresis_bps);
        enc.u32(self.min_dwell_steps_before_recovery);
        enc.u64(self.max_telemetry_age_ns);
        enc.u64(self.stale_fail_closed_age_ns);
        enc.bool(self.degrade_on_missing_accelerator);
        enc.u32(self.policy_floor.min_analysis_sample_bps);
        enc.u32(self.policy_floor.min_analysis_resolution_bps);
        enc.u32(self.policy_floor.degraded_ui_refresh_bps);
        enc.u32(self.policy_floor.min_incident_reserved_slots);
        enc.bool(self.policy_floor.preserve_local_spool_always);
        enc.bool(self.policy_floor.forbid_dropping_protected_classes);
        enc.u64(self.max_evaluations_per_lease);
        enc.u64(self.invalidated_negative_claims_at_rung6.len() as u64);
        for claim in &self.invalidated_negative_claims_at_rung6 {
            enc.text(claim);
        }
        ContentDigest::sha256(&enc.finish())
    }
}

/// Explicit authority context required for every evaluation, drain, or quarantine call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MediaPressureAuthority {
    /// Acting principal identity.
    pub principal: String,
    /// Scoped capability identity (must equal `"cap.media.pressure.evaluate"` or `"cap.media.pressure.admin"`).
    pub capability: String,
    /// Exact pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Observed active generation at call time.
    pub current_generation: Generation,
    /// Explicit authorization flag (false models revoked/denied capability).
    pub granted: bool,
}

impl MediaPressureAuthority {
    /// Standard evaluation capability string.
    pub const CAP_EVALUATE: &'static str = "cap.media.pressure.evaluate";
    /// Administrative quarantine/reconciliation capability string.
    pub const CAP_ADMIN: &'static str = "cap.media.pressure.admin";

    /// Validates non-lab digest, valid capability spelling, and granted flag.
    ///
    /// # Errors
    /// Returns [`MediaPressureError::LaboratoryDigestRefused`] or
    /// [`MediaPressureError::Unauthorized`].
    pub fn validate(&self, require_admin: bool) -> Result<(), MediaPressureError> {
        if self.contract_basis_digest.is_laboratory() {
            return Err(MediaPressureError::LaboratoryDigestRefused);
        }
        if !self.granted
            || self.principal.is_empty()
            || self.principal.len() > MAX_PRESSURE_ID_BYTES
            || self.principal.bytes().any(|b| b < 0x20 || b == 0x7f)
            || self.contract_basis_digest.algorithm() != DigestAlgorithm::Sha256
            || self.contract_basis_digest.bytes() == [0u8; 32]
            || self.current_generation.get() == 0
        {
            return Err(MediaPressureError::Unauthorized);
        }
        let allowed = if require_admin {
            self.capability == Self::CAP_ADMIN
        } else {
            self.capability == Self::CAP_EVALUATE || self.capability == Self::CAP_ADMIN
        };
        if !allowed {
            return Err(MediaPressureError::Unauthorized);
        }
        Ok(())
    }
}

/// Multidimensional integer basis-point pressure reading submitted to the ladder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MediaPressureTelemetry {
    /// Strictly increasing per-lease evaluation sequence (`1, 2, 3, ...`).
    pub sequence: u64,
    /// Monotonic caller evaluation clock timestamp (`ns`).
    pub evaluation_ns: TimestampNs,
    /// Timestamp when the underlying hardware/pool metrics were sampled (`ns`).
    pub sample_timestamp_ns: TimestampNs,
    /// Decoded frame and tensor buffer pool utilization (`0..=10_000` bps, from `FSS-058`).
    pub memory_buffer_bps: u32,
    /// Bounded decode work/unit queue utilization (`0..=10_000` bps, from `FSS-054`).
    pub decode_queue_bps: u32,
    /// Host CPU compute utilization (`0..=10_000` bps).
    pub cpu_compute_bps: u32,
    /// Host thermal headroom utilization (`0..=10_000` bps).
    pub thermal_bps: u32,
    /// Local source spool utilization (`0..=10_000` bps).
    pub local_spool_bps: u32,
    /// Remote non-urgent archive replication backlog pressure (`0..=10_000` bps).
    pub archive_backlog_bps: u32,
    /// Optional accelerator pressure (`None` signals explicit unavailability per `DEP-INV-009`).
    pub accelerator_bps: Option<u32>,
    /// Optional content digest of the underlying telemetry snapshot (lab digests refused!).
    pub source_snapshot_digest: Option<ContentDigest>,
}

impl MediaPressureTelemetry {
    /// Validates all integer basis-point bounds, non-zero sequence, clock ordering, and digest class.
    ///
    /// # Errors
    /// Returns [`MediaPressureError::LaboratoryDigestRefused`] or
    /// [`MediaPressureError::MalformedTelemetry`].
    pub fn validate(&self) -> Result<(), MediaPressureError> {
        if let Some(d) = self.source_snapshot_digest {
            if d.is_laboratory() {
                return Err(MediaPressureError::LaboratoryDigestRefused);
            }
            if d.algorithm() != DigestAlgorithm::Sha256 || d.bytes() == [0u8; 32] {
                return Err(MediaPressureError::MalformedTelemetry {
                    field: "source_snapshot_digest",
                });
            }
        }
        if self.sequence == 0 {
            return Err(MediaPressureError::MalformedTelemetry { field: "sequence" });
        }
        if self.evaluation_ns.0 < 0 || self.sample_timestamp_ns.0 < 0 {
            return Err(MediaPressureError::MalformedTelemetry {
                field: "sample_timestamp_ns",
            });
        }
        if self.sample_timestamp_ns > self.evaluation_ns {
            return Err(MediaPressureError::MalformedTelemetry {
                field: "sample_timestamp_ns",
            });
        }
        for (field, val) in [
            ("memory_buffer_bps", self.memory_buffer_bps),
            ("decode_queue_bps", self.decode_queue_bps),
            ("cpu_compute_bps", self.cpu_compute_bps),
            ("thermal_bps", self.thermal_bps),
            ("local_spool_bps", self.local_spool_bps),
            ("archive_backlog_bps", self.archive_backlog_bps),
        ] {
            if val > MEDIA_PRESSURE_BPS_DENOMINATOR {
                return Err(MediaPressureError::MalformedTelemetry { field });
            }
        }
        if let Some(acc) = self.accelerator_bps
            && acc > MEDIA_PRESSURE_BPS_DENOMINATOR
        {
            return Err(MediaPressureError::MalformedTelemetry {
                field: "accelerator_bps",
            });
        }
        Ok(())
    }

    /// Exact integer telemetry sample age (`evaluation_ns - sample_timestamp_ns`).
    #[must_use]
    pub const fn sample_age_ns(&self) -> u64 {
        let diff = self
            .evaluation_ns
            .0
            .saturating_sub(self.sample_timestamp_ns.0);
        if diff <= 0 {
            0
        } else if diff > u64::MAX as i128 {
            u64::MAX
        } else {
            diff as u64
        }
    }

    /// Computes peak observed pressure in basis points across all present dimensions, plus the
    /// canonically ordered set of dimensions at or above `threshold_bps`.
    #[must_use]
    pub fn peak_pressure_bps(&self) -> u32 {
        let mut peak = self.memory_buffer_bps;
        peak = peak.max(self.decode_queue_bps);
        peak = peak.max(self.cpu_compute_bps);
        peak = peak.max(self.thermal_bps);
        peak = peak.max(self.local_spool_bps);
        peak = peak.max(self.archive_backlog_bps);
        if let Some(acc) = self.accelerator_bps {
            peak = peak.max(acc);
        }
        peak
    }

    /// Returns every dimension whose reading meets or exceeds `threshold_bps`.
    #[must_use]
    pub fn dimensions_at_or_above(&self, threshold_bps: u32) -> BTreeSet<MediaPressureDimension> {
        let mut out = BTreeSet::new();
        if self.memory_buffer_bps >= threshold_bps {
            out.insert(MediaPressureDimension::MemoryBufferPool);
        }
        if self.decode_queue_bps >= threshold_bps {
            out.insert(MediaPressureDimension::DecodeQueue);
        }
        if self.cpu_compute_bps >= threshold_bps {
            out.insert(MediaPressureDimension::CpuCompute);
        }
        if self.thermal_bps >= threshold_bps {
            out.insert(MediaPressureDimension::ThermalEnvelope);
        }
        if self.local_spool_bps >= threshold_bps {
            out.insert(MediaPressureDimension::LocalSpoolCapacity);
        }
        if self.archive_backlog_bps >= threshold_bps {
            out.insert(MediaPressureDimension::ArchiveBacklog);
        }
        if let Some(acc) = self.accelerator_bps
            && acc >= threshold_bps
        {
            out.insert(MediaPressureDimension::AcceleratorAvailability);
        }
        out
    }

    /// Deterministic SHA-256 digest of all telemetry fields (used for exact idempotency matching).
    #[must_use]
    pub fn canonical_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.u64(self.sequence);
        enc.bytes(&self.evaluation_ns.0.to_be_bytes());
        enc.bytes(&self.sample_timestamp_ns.0.to_be_bytes());
        enc.u32(self.memory_buffer_bps);
        enc.u32(self.decode_queue_bps);
        enc.u32(self.cpu_compute_bps);
        enc.u32(self.thermal_bps);
        enc.u32(self.local_spool_bps);
        enc.u32(self.archive_backlog_bps);
        match self.accelerator_bps {
            Some(v) => {
                enc.bool(true);
                enc.u32(v);
            }
            None => enc.bool(false),
        }
        match self.source_snapshot_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        ContentDigest::sha256(&enc.finish())
    }
}

/// Explicit non-absence-certifying observability degradation witness emitted at Rung 6 (`INV-005`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservabilityDegradationWitness {
    /// Timestamp when Rung 6 observability degradation began for the current episode.
    pub degraded_since_ns: TimestampNs,
    /// Evaluation timestamp of this witness.
    pub observed_at_ns: TimestampNs,
    /// Active rung (always `Rung6MarkObservabilityDegraded`).
    pub active_rung: MediaDegradationRung,
    /// Triggering dimensions responsible for observability degradation.
    pub triggering_dimensions: BTreeSet<MediaPressureDimension>,
    /// Negative absence claims explicitly invalidated during this degraded window.
    pub invalidated_negative_claims: BTreeSet<String>,
}

impl ObservabilityDegradationWitness {
    /// INV-005: an observability-degraded window NEVER certifies physical absence.
    #[must_use]
    pub const fn certifies_physical_absence(&self) -> bool {
        false
    }
}

/// Pure stateless reference oracle computing the target rung for a single reading (`FSS-121`).
///
/// Serves as the simple deterministic oracle against which the stateful hysteresis engine and
/// metamorphic/differential suites are checked.
#[must_use]
pub fn reference_instantaneous_rung(
    policy: &MediaPressureLadderPolicy,
    telemetry: &MediaPressureTelemetry,
) -> (MediaDegradationRung, BTreeSet<MediaPressureDimension>, bool) {
    let age_ns = telemetry.sample_age_ns();
    let stale_warning = age_ns > policy.max_telemetry_age_ns;
    let stale_critical = age_ns >= policy.stale_fail_closed_age_ns;

    let peak = telemetry.peak_pressure_bps();
    let mut rung = MediaDegradationRung::Rung0Nominal;
    for idx in (0..6).rev() {
        if peak >= policy.escalation_bps[idx] {
            rung = MediaDegradationRung::from_level((idx + 1) as u8)
                .unwrap_or(MediaDegradationRung::Rung6MarkObservabilityDegraded);
            break;
        }
    }

    let mut triggers = if rung.level() > 0 {
        telemetry.dimensions_at_or_above(policy.escalation_bps[(rung.level() - 1) as usize])
    } else {
        BTreeSet::new()
    };

    // DEP-INV-009: absent optional accelerator must degrade explicitly rather than masquerading as nominal.
    if telemetry.accelerator_bps.is_none() && policy.degrade_on_missing_accelerator {
        triggers.insert(MediaPressureDimension::AcceleratorAvailability);
        if rung < MediaDegradationRung::Rung2ReduceSemanticRefinement {
            rung = MediaDegradationRung::Rung2ReduceSemanticRefinement;
        }
    }

    // Fail-closed staleness: prolonged telemetry loss forces Rung 6 observability degradation.
    if stale_warning {
        triggers.insert(MediaPressureDimension::TelemetryFreshness);
    }
    if stale_critical {
        rung = MediaDegradationRung::Rung6MarkObservabilityDegraded;
    }

    (rung, triggers, stale_warning)
}

/// Pure deterministic admission oracle mapping `(policy, active_rung, lane, work_class)` to
/// [`WorkAdmissionDecision`].
#[must_use]
pub fn evaluate_work_admission(
    policy: &MediaPressureLadderPolicy,
    active_rung: MediaDegradationRung,
    lane: MediaSchedulingLane,
    work: MediaWorkClass,
) -> WorkAdmissionDecision {
    // INV-003 & INV-040: Protected custody classes are unconditionally admitted at EVERY rung.
    if let MediaWorkClass::Protected(protected_class) = work {
        return WorkAdmissionDecision::MustAdmitProtected {
            class: protected_class,
        };
    }

    // CriticalCapture lane is never starved by derived media pressure.
    if lane == MediaSchedulingLane::CriticalCapture {
        return WorkAdmissionDecision::AdmitFullFidelity;
    }

    let level = active_rung.level();
    match work {
        MediaWorkClass::Protected(class) => WorkAdmissionDecision::MustAdmitProtected { class },
        MediaWorkClass::OptionalUiThumbnail => {
            if level == 0 {
                WorkAdmissionDecision::AdmitFullFidelity
            } else if level < 5 {
                WorkAdmissionDecision::AdmitDegraded {
                    governing_rung: active_rung,
                    effective_rate_bps: policy.policy_floor.degraded_ui_refresh_bps,
                    effective_resolution_bps: policy.policy_floor.min_analysis_resolution_bps,
                }
            } else {
                WorkAdmissionDecision::RejectUnderPressure {
                    governing_rung: active_rung,
                    guidance: MediaPressureRecoveryGuidance::WaitForPressureRecovery,
                }
            }
        }
        MediaWorkClass::ExpensiveSemanticRefinement => {
            if level < 2 {
                WorkAdmissionDecision::AdmitFullFidelity
            } else if level < 5 {
                WorkAdmissionDecision::AdmitDegraded {
                    governing_rung: active_rung,
                    effective_rate_bps: policy.policy_floor.min_analysis_sample_bps,
                    effective_resolution_bps: policy.policy_floor.min_analysis_resolution_bps,
                }
            } else {
                WorkAdmissionDecision::RejectUnderPressure {
                    governing_rung: active_rung,
                    guidance: MediaPressureRecoveryGuidance::WaitForPressureRecovery,
                }
            }
        }
        MediaWorkClass::RoutineAnalysisSampling => {
            if level < 3 {
                WorkAdmissionDecision::AdmitFullFidelity
            } else {
                // Strictly honors owner-declared policy floor even at Rung 6!
                WorkAdmissionDecision::AdmitDegraded {
                    governing_rung: active_rung,
                    effective_rate_bps: policy.policy_floor.min_analysis_sample_bps,
                    effective_resolution_bps: policy.policy_floor.min_analysis_resolution_bps,
                }
            }
        }
        MediaWorkClass::ActiveIncidentVerification => {
            // Incident lane preempts background; only reduces optional resolution floor at Rung 6.
            if level < 6 {
                WorkAdmissionDecision::AdmitFullFidelity
            } else {
                WorkAdmissionDecision::AdmitDegraded {
                    governing_rung: active_rung,
                    effective_rate_bps: MEDIA_PRESSURE_BPS_DENOMINATOR,
                    effective_resolution_bps: policy.policy_floor.min_analysis_resolution_bps,
                }
            }
        }
        MediaWorkClass::NonUrgentArchiveReplication => {
            if level < 4 {
                WorkAdmissionDecision::AdmitFullFidelity
            } else {
                WorkAdmissionDecision::DeferPreservingLocalSpool {
                    governing_rung: active_rung,
                }
            }
        }
        MediaWorkClass::NewOptionalWork => {
            if lane == MediaSchedulingLane::Background && level >= 2 {
                if level >= 5 {
                    WorkAdmissionDecision::RejectUnderPressure {
                        governing_rung: active_rung,
                        guidance: MediaPressureRecoveryGuidance::WaitForPressureRecovery,
                    }
                } else {
                    WorkAdmissionDecision::DeferPreservingLocalSpool {
                        governing_rung: active_rung,
                    }
                }
            } else if level >= 5 {
                WorkAdmissionDecision::RejectUnderPressure {
                    governing_rung: active_rung,
                    guidance: MediaPressureRecoveryGuidance::WaitForPressureRecovery,
                }
            } else {
                WorkAdmissionDecision::AdmitFullFidelity
            }
        }
        MediaWorkClass::QualificationWork => {
            if level >= 5 {
                WorkAdmissionDecision::RejectUnderPressure {
                    governing_rung: active_rung,
                    guidance: MediaPressureRecoveryGuidance::WaitForPressureRecovery,
                }
            } else {
                WorkAdmissionDecision::AdmitFullFidelity
            }
        }
    }
}

/// Sealed, derived-only decision receipt emitted for every admitted telemetry evaluation (`FSS-121`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MediaPressureDecisionReceipt {
    /// Positive per-lease evaluation sequence number.
    pub sequence: u64,
    /// Caller stream identifier bound to the engine lease.
    pub stream_id: u64,
    /// Immutable generation pinned by the engine lease.
    pub leased_generation: Generation,
    /// Acting principal recorded for auditability.
    pub principal: String,
    /// Exact pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Exact pinned `MediaPressureLadderPolicy::policy_digest()`.
    pub policy_digest: ContentDigest,
    /// Exact pinned `MediaKernelContract::digest()`.
    pub kernel_contract_digest: ContentDigest,
    /// Evaluation timestamp (`ns`).
    pub evaluation_ns: TimestampNs,
    /// Canonical digest of the triggering telemetry sample.
    pub telemetry_digest: ContentDigest,
    /// Peak observed pressure in basis points across all present dimensions.
    pub peak_pressure_bps: u32,
    /// Rung active immediately prior to this evaluation.
    pub previous_rung: MediaDegradationRung,
    /// Target instantaneous rung from the stateless reference oracle.
    pub instantaneous_rung: MediaDegradationRung,
    /// Active rung committed after hysteresis/dwell and staleness fail-closed rules.
    pub active_rung: MediaDegradationRung,
    /// Ordered rungs newly engaged during an upward transition (empty if steady or stepping down).
    pub newly_engaged_rungs: Vec<MediaDegradationRung>,
    /// Cumulative active degradation measures (`1..=active_rung.level()`).
    pub cumulative_active_measures: Vec<MediaDegradationRung>,
    /// Canonical `ResourcePressure` class (`FSS-022`).
    pub resource_pressure: ResourcePressure,
    /// Orthogonal `KnowledgeState` (never flattened!).
    pub knowledge_state: KnowledgeState,
    /// Orthogonal `ProvenanceClass` (always `Derived`).
    pub provenance_class: ProvenanceClass,
    /// Orthogonal `Completeness` classification.
    pub completeness: Completeness,
    /// Triggering dimensions at or above the active threshold (plus staleness/absent accelerator).
    pub triggering_dimensions: BTreeSet<MediaPressureDimension>,
    /// Consecutive recovery dwell counter after this evaluation.
    pub recovery_dwell_count: u32,
    /// Whether this receipt was returned via exact idempotent replay.
    pub replayed_idempotent: bool,
    /// Mandatory explicit observability degradation witness when `active_rung == Rung6`.
    pub observability_witness: Option<ObservabilityDegradationWitness>,
}

impl MediaPressureDecisionReceipt {
    /// INV-010: pressure ladder receipts are derived control state, NEVER source evidence.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// INV-010: pressure ladder receipts NEVER grant effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// INV-005: pressure ladder receipts NEVER certify physical absence.
    #[must_use]
    pub const fn certifies_physical_absence(&self) -> bool {
        false
    }

    /// INV-040: protected custody classes are NEVER dropped by any decision receipt.
    #[must_use]
    pub const fn may_drop_protected_class(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this decision receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(MEDIA_PRESSURE_DECISION_RECEIPT_DOMAIN);
        enc.u64(self.sequence);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.get());
        enc.text(&self.principal);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.policy_digest);
        enc.digest(self.kernel_contract_digest);
        enc.bytes(&self.evaluation_ns.0.to_be_bytes());
        enc.digest(self.telemetry_digest);
        enc.u32(self.peak_pressure_bps);
        enc.u8(self.previous_rung.level());
        enc.u8(self.instantaneous_rung.level());
        enc.u8(self.active_rung.level());
        enc.u64(self.newly_engaged_rungs.len() as u64);
        for rung in &self.newly_engaged_rungs {
            enc.u8(rung.level());
        }
        enc.u64(self.cumulative_active_measures.len() as u64);
        for rung in &self.cumulative_active_measures {
            enc.u8(rung.level());
        }
        enc.text(self.resource_pressure.as_str());
        enc.text(self.knowledge_state.as_str());
        enc.text(self.provenance_class.as_str());
        enc.text(self.completeness.as_str());
        enc.u64(self.triggering_dimensions.len() as u64);
        for dim in &self.triggering_dimensions {
            enc.u8(dim.tag());
        }
        enc.u32(self.recovery_dwell_count);
        enc.bool(self.replayed_idempotent);
        match &self.observability_witness {
            Some(w) => {
                enc.bool(true);
                enc.bytes(&w.degraded_since_ns.0.to_be_bytes());
                enc.bytes(&w.observed_at_ns.0.to_be_bytes());
                enc.u8(w.active_rung.level());
                enc.u64(w.triggering_dimensions.len() as u64);
                for dim in &w.triggering_dimensions {
                    enc.u8(dim.tag());
                }
                enc.u64(w.invalidated_negative_claims.len() as u64);
                for claim in &w.invalidated_negative_claims {
                    enc.text(claim);
                }
                enc.bool(w.certifies_physical_absence());
            }
            None => enc.bool(false),
        }
        enc.bool(self.may_claim_source_evidence());
        enc.bool(self.grants_effect_authority());
        enc.bool(self.certifies_physical_absence());
        enc.bool(self.may_drop_protected_class());
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free single-line JSONL record for structured E2E and audit transcripts.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro: &str) -> String {
        let triggers: Vec<String> = self
            .triggering_dimensions
            .iter()
            .map(|d| json_escape(d.as_str()))
            .collect();
        let active: Vec<String> = self
            .cumulative_active_measures
            .iter()
            .map(|r| json_escape(r.as_str()))
            .collect();
        format!(
            "{{\"schema\":\"{}\",\"scenario\":{},\"sequence\":{},\"streamId\":{},\"leasedGeneration\":{},\"principal\":{},\"contractBasisDigest\":\"{}\",\"policyDigest\":\"{}\",\"evaluationNs\":{},\"peakPressureBps\":{},\"previousRung\":\"{}\",\"instantaneousRung\":\"{}\",\"activeRung\":\"{}\",\"cumulativeActiveMeasures\":[{}],\"resourcePressure\":\"{}\",\"knowledgeState\":\"{}\",\"provenanceClass\":\"{}\",\"completeness\":\"{}\",\"triggeringDimensions\":[{}],\"recoveryDwellCount\":{},\"replayedIdempotent\":{},\"observabilityDegraded\":{},\"mayClaimSourceEvidence\":false,\"grantsEffectAuthority\":false,\"certifiesPhysicalAbsence\":false,\"mayDropProtectedClass\":false,\"receiptDigest\":\"{}\",\"repro\":{}}}",
            MEDIA_PRESSURE_DECISION_RECEIPT_DOMAIN,
            json_escape(scenario),
            self.sequence,
            self.stream_id,
            self.leased_generation.get(),
            json_escape(&self.principal),
            self.contract_basis_digest.to_text(),
            self.policy_digest.to_text(),
            self.evaluation_ns.0,
            self.peak_pressure_bps,
            self.previous_rung.as_str(),
            self.instantaneous_rung.as_str(),
            self.active_rung.as_str(),
            active.join(","),
            self.resource_pressure.as_str(),
            self.knowledge_state.as_str(),
            self.provenance_class.as_str(),
            self.completeness.as_str(),
            triggers.join(","),
            self.recovery_dwell_count,
            self.replayed_idempotent,
            self.observability_witness.is_some(),
            self.receipt_digest().to_text(),
            json_escape(repro),
        )
    }
}

/// Bounded transition audit entry recorded whenever `active_rung` changes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MediaPressureTransition {
    /// Evaluation sequence that caused this transition.
    pub sequence: u64,
    /// Evaluation timestamp (`ns`).
    pub evaluation_ns: TimestampNs,
    /// Rung before transition.
    pub from_rung: MediaDegradationRung,
    /// Rung after transition.
    pub to_rung: MediaDegradationRung,
    /// Triggering pressure dimensions.
    pub triggering_dimensions: BTreeSet<MediaPressureDimension>,
    /// Receipt digest of the evaluation that committed this transition.
    pub decision_receipt_digest: ContentDigest,
}

/// Sealed terminal drain / audit summary for one media pressure ladder session (`FSS-121`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MediaPressureTransitionAudit {
    /// Caller stream identifier.
    pub stream_id: u64,
    /// Pinned generation.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned contract basis digest.
    pub contract_basis_digest: ContentDigest,
    /// Terminal engine state (`Drained`, `Cancelled`, `Quarantined`, or `Indeterminate`).
    pub terminal_state: MediaPressureEngineState,
    /// Final active rung observed before drain.
    pub final_rung: MediaDegradationRung,
    /// Peak rung reached across the entire lease lifetime.
    pub max_rung_reached: MediaDegradationRung,
    /// Total non-duplicate evaluations committed.
    pub evaluations_committed: u64,
    /// Total idempotent duplicate replays served.
    pub idempotent_replays: u64,
    /// Total upward escalations committed.
    pub escalation_transitions: u64,
    /// Total downward hysteresis recoveries committed.
    pub recovery_transitions: u64,
    /// Total protected custody admission checks verified (`INV-040`).
    pub protected_admissions_preserved: u64,
    /// Number of transitions retained in bounded history ring.
    pub retained_transitions: u64,
    /// Whether transition history ring dropped older entries due to hard capacity cap.
    pub history_truncated: bool,
    /// Last committed evaluation sequence (`0` if none).
    pub last_sequence: u64,
    /// Last committed receipt digest (`None` if no evaluation committed).
    pub last_receipt_digest: Option<ContentDigest>,
}

impl MediaPressureTransitionAudit {
    /// INV-010: transition audits never claim source evidence or grant effect authority.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// INV-010: transition audits never grant effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this audit summary.
    #[must_use]
    pub fn audit_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(MEDIA_PRESSURE_TRANSITION_AUDIT_DOMAIN);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.get());
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u8(self.terminal_state.tag());
        enc.u8(self.final_rung.level());
        enc.u8(self.max_rung_reached.level());
        enc.u64(self.evaluations_committed);
        enc.u64(self.idempotent_replays);
        enc.u64(self.escalation_transitions);
        enc.u64(self.recovery_transitions);
        enc.u64(self.protected_admissions_preserved);
        enc.u64(self.retained_transitions);
        enc.bool(self.history_truncated);
        enc.u64(self.last_sequence);
        match self.last_receipt_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.bool(self.may_claim_source_evidence());
        enc.bool(self.grants_effect_authority());
        ContentDigest::sha256(&enc.finish())
    }
}

/// Deterministic serializable checkpoint enabling crash/restart recovery without state loss.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MediaPressureCheckpoint {
    /// Bound stream identifier.
    pub stream_id: u64,
    /// Pinned lease generation.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned contract basis digest.
    pub contract_basis_digest: ContentDigest,
    /// Engine lifecycle state at checkpoint time.
    pub state: MediaPressureEngineState,
    /// Current active rung.
    pub active_rung: MediaDegradationRung,
    /// Peak rung reached so far.
    pub max_rung_reached: MediaDegradationRung,
    /// Consecutive recovery dwell counter.
    pub recovery_dwell_count: u32,
    /// Timestamp when Rung 6 observability degradation began (if active).
    pub rung6_degraded_since_ns: Option<TimestampNs>,
    /// Last committed evaluation sequence.
    pub last_sequence: u64,
    /// Last committed evaluation timestamp.
    pub last_evaluation_ns: Option<TimestampNs>,
    /// Total committed evaluations.
    pub evaluations_committed: u64,
    /// Total idempotent replays served.
    pub idempotent_replays: u64,
    /// Total escalations.
    pub escalation_transitions: u64,
    /// Total recoveries.
    pub recovery_transitions: u64,
    /// Total protected custody admissions preserved.
    pub protected_admissions_preserved: u64,
    /// Last committed decision receipt digest.
    pub last_receipt_digest: Option<ContentDigest>,
    /// Self-authenticating integrity digest over all checkpoint fields.
    pub integrity_digest: ContentDigest,
}

impl MediaPressureCheckpoint {
    fn compute_integrity_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(MEDIA_PRESSURE_TRANSITION_AUDIT_DOMAIN);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.get());
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u8(self.state.tag());
        enc.u8(self.active_rung.level());
        enc.u8(self.max_rung_reached.level());
        enc.u32(self.recovery_dwell_count);
        match self.rung6_degraded_since_ns {
            Some(ts) => {
                enc.bool(true);
                enc.bytes(&ts.0.to_be_bytes());
            }
            None => enc.bool(false),
        }
        enc.u64(self.last_sequence);
        match self.last_evaluation_ns {
            Some(ts) => {
                enc.bool(true);
                enc.bytes(&ts.0.to_be_bytes());
            }
            None => enc.bool(false),
        }
        enc.u64(self.evaluations_committed);
        enc.u64(self.idempotent_replays);
        enc.u64(self.escalation_transitions);
        enc.u64(self.recovery_transitions);
        enc.u64(self.protected_admissions_preserved);
        match self.last_receipt_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        ContentDigest::sha256(&enc.finish())
    }
}

/// Stateful, generation-leased, deterministic reference engine for the registered media pressure
/// degradation ladder (`FSS-121`, `INV-040`).
#[derive(Clone, Debug)]
pub struct MediaPressureLadderEngine {
    policy: MediaPressureLadderPolicy,
    policy_digest: ContentDigest,
    stream_id: u64,
    leased_generation: Generation,
    contract_basis_digest: ContentDigest,
    state: MediaPressureEngineState,
    active_rung: MediaDegradationRung,
    max_rung_reached: MediaDegradationRung,
    recovery_dwell_count: u32,
    rung6_degraded_since_ns: Option<TimestampNs>,
    last_sequence: u64,
    last_evaluation_ns: Option<TimestampNs>,
    evaluations_committed: u64,
    idempotent_replays: u64,
    escalation_transitions: u64,
    recovery_transitions: u64,
    protected_admissions_preserved: u64,
    last_receipt_digest: Option<ContentDigest>,
    transitions: VecDeque<MediaPressureTransition>,
    history_truncated: bool,
    idempotency_cache: BTreeMap<u64, (ContentDigest, MediaPressureDecisionReceipt)>,
    idempotency_order: VecDeque<u64>,
}

impl MediaPressureLadderEngine {
    /// Creates a new generation-fenced ladder engine bound to `policy`, `contract`, and `authority`.
    ///
    /// # Errors
    /// Fails closed on invalid policy, unauthorized caller, lab digest, or zero stream ID.
    pub fn new(
        policy: MediaPressureLadderPolicy,
        contract: &MediaKernelContract,
        stream_id: u64,
        authority: &MediaPressureAuthority,
    ) -> Result<Self, MediaPressureError> {
        policy.validate(contract)?;
        authority.validate(false)?;
        if stream_id == 0 {
            return Err(MediaPressureError::InvalidPolicy { field: "stream_id" });
        }
        let policy_digest = policy.policy_digest();
        Ok(Self {
            policy,
            policy_digest,
            stream_id,
            leased_generation: authority.current_generation,
            contract_basis_digest: authority.contract_basis_digest,
            state: MediaPressureEngineState::Active,
            active_rung: MediaDegradationRung::Rung0Nominal,
            max_rung_reached: MediaDegradationRung::Rung0Nominal,
            recovery_dwell_count: 0,
            rung6_degraded_since_ns: None,
            last_sequence: 0,
            last_evaluation_ns: None,
            evaluations_committed: 0,
            idempotent_replays: 0,
            escalation_transitions: 0,
            recovery_transitions: 0,
            protected_admissions_preserved: 0,
            last_receipt_digest: None,
            transitions: VecDeque::new(),
            history_truncated: false,
            idempotency_cache: BTreeMap::new(),
            idempotency_order: VecDeque::new(),
        })
    }

    /// Restores a ladder engine deterministically from a verified [`MediaPressureCheckpoint`].
    ///
    /// # Errors
    /// Fails closed on corrupt checkpoint digest, policy/contract/generation mismatch, or
    /// unauthorized caller.
    pub fn restore_from_checkpoint(
        policy: MediaPressureLadderPolicy,
        contract: &MediaKernelContract,
        authority: &MediaPressureAuthority,
        checkpoint: &MediaPressureCheckpoint,
    ) -> Result<Self, MediaPressureError> {
        policy.validate(contract)?;
        authority.validate(false)?;
        let expected_policy_digest = policy.policy_digest();
        if checkpoint.integrity_digest != checkpoint.compute_integrity_digest() {
            return Err(MediaPressureError::CorruptCheckpoint);
        }
        if checkpoint.policy_digest != expected_policy_digest {
            return Err(MediaPressureError::IncompatibleContract {
                field: "policy_digest",
            });
        }
        if checkpoint.contract_basis_digest != authority.contract_basis_digest {
            return Err(MediaPressureError::IncompatibleContract {
                field: "contract_basis_digest",
            });
        }
        if checkpoint.leased_generation != authority.current_generation {
            return Err(MediaPressureError::StaleGeneration {
                leased: checkpoint.leased_generation,
                current: authority.current_generation,
            });
        }
        if checkpoint.stream_id == 0 {
            return Err(MediaPressureError::CorruptCheckpoint);
        }
        Ok(Self {
            policy,
            policy_digest: expected_policy_digest,
            stream_id: checkpoint.stream_id,
            leased_generation: checkpoint.leased_generation,
            contract_basis_digest: checkpoint.contract_basis_digest,
            state: checkpoint.state,
            active_rung: checkpoint.active_rung,
            max_rung_reached: checkpoint.max_rung_reached,
            recovery_dwell_count: checkpoint.recovery_dwell_count,
            rung6_degraded_since_ns: checkpoint.rung6_degraded_since_ns,
            last_sequence: checkpoint.last_sequence,
            last_evaluation_ns: checkpoint.last_evaluation_ns,
            evaluations_committed: checkpoint.evaluations_committed,
            idempotent_replays: checkpoint.idempotent_replays,
            escalation_transitions: checkpoint.escalation_transitions,
            recovery_transitions: checkpoint.recovery_transitions,
            protected_admissions_preserved: checkpoint.protected_admissions_preserved,
            last_receipt_digest: checkpoint.last_receipt_digest,
            transitions: VecDeque::new(),
            history_truncated: false,
            idempotency_cache: BTreeMap::new(),
            idempotency_order: VecDeque::new(),
        })
    }

    /// Exports a self-authenticating checkpoint for crash/restart recovery.
    #[must_use]
    pub fn export_checkpoint(&self) -> MediaPressureCheckpoint {
        let mut cp = MediaPressureCheckpoint {
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.contract_basis_digest,
            state: self.state,
            active_rung: self.active_rung,
            max_rung_reached: self.max_rung_reached,
            recovery_dwell_count: self.recovery_dwell_count,
            rung6_degraded_since_ns: self.rung6_degraded_since_ns,
            last_sequence: self.last_sequence,
            last_evaluation_ns: self.last_evaluation_ns,
            evaluations_committed: self.evaluations_committed,
            idempotent_replays: self.idempotent_replays,
            escalation_transitions: self.escalation_transitions,
            recovery_transitions: self.recovery_transitions,
            protected_admissions_preserved: self.protected_admissions_preserved,
            last_receipt_digest: self.last_receipt_digest,
            integrity_digest: ContentDigest::sha256(b""),
        };
        cp.integrity_digest = cp.compute_integrity_digest();
        cp
    }

    /// Current engine lifecycle state.
    #[must_use]
    pub const fn state(&self) -> MediaPressureEngineState {
        self.state
    }

    /// Current active degradation rung.
    #[must_use]
    pub const fn active_rung(&self) -> MediaDegradationRung {
        self.active_rung
    }

    /// Current canonical [`ResourcePressure`] derived from `active_rung()`.
    #[must_use]
    pub const fn resource_pressure(&self) -> ResourcePressure {
        self.active_rung.resource_pressure()
    }

    /// Pinned policy digest.
    #[must_use]
    pub const fn policy_digest(&self) -> ContentDigest {
        self.policy_digest
    }

    /// Pinned lease generation.
    #[must_use]
    pub const fn leased_generation(&self) -> Generation {
        self.leased_generation
    }

    /// Bounded transition history recorded during this lease.
    #[must_use]
    pub fn transitions(&self) -> &VecDeque<MediaPressureTransition> {
        &self.transitions
    }

    fn verify_call_gates(
        &self,
        authority: &MediaPressureAuthority,
        require_admin: bool,
        allow_non_active_drain: bool,
    ) -> Result<(), MediaPressureError> {
        authority.validate(require_admin)?;
        if authority.contract_basis_digest != self.contract_basis_digest {
            return Err(MediaPressureError::IncompatibleContract {
                field: "contract_basis_digest",
            });
        }
        if authority.current_generation != self.leased_generation {
            return Err(MediaPressureError::StaleGeneration {
                leased: self.leased_generation,
                current: authority.current_generation,
            });
        }
        match self.state {
            MediaPressureEngineState::Active => Ok(()),
            MediaPressureEngineState::Cancelled if allow_non_active_drain => Ok(()),
            MediaPressureEngineState::Cancelled => Err(MediaPressureError::Cancelled),
            MediaPressureEngineState::Drained => Err(MediaPressureError::AlreadyDrained),
            MediaPressureEngineState::Quarantined => Err(MediaPressureError::Quarantined),
            MediaPressureEngineState::Indeterminate => Err(MediaPressureError::Indeterminate),
        }
    }

    /// Evaluates one bounded multidimensional telemetry reading through the registered ladder.
    ///
    /// - Cooperative cancellation is checked before mutating state.
    /// - Exact duplicate `(sequence, telemetry_digest)` is replayed idempotently.
    /// - Conflicting duplicate sequence fails closed (`IdempotencyConflict`).
    /// - Upward escalation engages all intermediate rungs in exact registered order (`1..=R`).
    /// - Downward recovery steps down strictly one rung at a time after hysteresis + dwell.
    /// - Stale telemetry never relaxes pressure and fails closed to Rung 6 at `stale_fail_closed_age_ns`.
    ///
    /// # Errors
    /// Returns typed [`MediaPressureError`] without mutating committed ladder state on refusal.
    pub fn evaluate_telemetry(
        &mut self,
        authority: &MediaPressureAuthority,
        telemetry: &MediaPressureTelemetry,
        is_cancelled: impl FnOnce() -> bool,
    ) -> Result<MediaPressureDecisionReceipt, MediaPressureError> {
        self.verify_call_gates(authority, false, false)?;
        if is_cancelled() {
            self.state = MediaPressureEngineState::Cancelled;
            return Err(MediaPressureError::Cancelled);
        }
        telemetry.validate()?;

        let telemetry_digest = telemetry.canonical_digest();

        // Exact idempotent replay vs conflict detection.
        if let Some((cached_digest, cached_receipt)) =
            self.idempotency_cache.get(&telemetry.sequence)
        {
            if *cached_digest == telemetry_digest {
                self.idempotent_replays = self.idempotent_replays.saturating_add(1);
                let mut replayed = cached_receipt.clone();
                replayed.replayed_idempotent = true;
                return Ok(replayed);
            }
            return Err(MediaPressureError::IdempotencyConflict {
                sequence: telemetry.sequence,
            });
        }

        // Strict sequence continuity and monotonic evaluation clock.
        let expected_seq = self.last_sequence.saturating_add(1);
        if telemetry.sequence != expected_seq {
            return Err(MediaPressureError::OutOfOrderSequence {
                expected: expected_seq,
                observed: telemetry.sequence,
            });
        }
        if let Some(prev_ts) = self.last_evaluation_ns
            && telemetry.evaluation_ns < prev_ts
        {
            return Err(MediaPressureError::ClockRegression {
                previous: prev_ts,
                observed: telemetry.evaluation_ns,
            });
        }

        if self.evaluations_committed >= self.policy.max_evaluations_per_lease {
            return Err(MediaPressureError::BudgetExhausted {
                max_evaluations: self.policy.max_evaluations_per_lease,
            });
        }

        let previous_rung = self.active_rung;
        let (instantaneous_rung, mut triggers, stale_warning) =
            reference_instantaneous_rung(&self.policy, telemetry);
        let peak_pressure_bps = telemetry.peak_pressure_bps();

        let next_rung = if instantaneous_rung > previous_rung {
            // Immediate upward escalation; reset recovery dwell.
            self.recovery_dwell_count = 0;
            instantaneous_rung
        } else if instantaneous_rung == previous_rung {
            // Same rung: still under pressure, reset recovery dwell.
            self.recovery_dwell_count = 0;
            previous_rung
        } else if stale_warning {
            // Stale telemetry NEVER relaxes an active degradation rung!
            self.recovery_dwell_count = 0;
            previous_rung
        } else {
            // Candidate recovery below active rung: require peak < deescalation_threshold_bps AND dwell.
            let deesc_thr = self.policy.deescalation_threshold_bps(previous_rung);
            let missing_acc_blocks_below_rung2 = telemetry.accelerator_bps.is_none()
                && self.policy.degrade_on_missing_accelerator
                && previous_rung <= MediaDegradationRung::Rung2ReduceSemanticRefinement;

            if peak_pressure_bps <= deesc_thr && !missing_acc_blocks_below_rung2 {
                self.recovery_dwell_count = self.recovery_dwell_count.saturating_add(1);
                if self.recovery_dwell_count >= self.policy.min_dwell_steps_before_recovery {
                    self.recovery_dwell_count = 0;
                    previous_rung.step_down_one()
                } else {
                    previous_rung
                }
            } else {
                self.recovery_dwell_count = 0;
                previous_rung
            }
        };

        // Ensure triggering dimensions explain why we remained degraded during hysteresis hold.
        if next_rung.level() > 0 && triggers.is_empty() {
            let hold_thr = self.policy.deescalation_threshold_bps(next_rung);
            triggers = telemetry.dimensions_at_or_above(hold_thr);
            if triggers.is_empty() && stale_warning {
                triggers.insert(MediaPressureDimension::TelemetryFreshness);
            }
        }

        let mut newly_engaged_rungs = Vec::new();
        if next_rung > previous_rung {
            for lvl in (previous_rung.level() + 1)..=next_rung.level() {
                if let Some(r) = MediaDegradationRung::from_level(lvl) {
                    newly_engaged_rungs.push(r);
                }
            }
            self.escalation_transitions = self.escalation_transitions.saturating_add(1);
        } else if next_rung < previous_rung {
            self.recovery_transitions = self.recovery_transitions.saturating_add(1);
        }

        self.active_rung = next_rung;
        if next_rung > self.max_rung_reached {
            self.max_rung_reached = next_rung;
        }
        self.last_sequence = telemetry.sequence;
        self.last_evaluation_ns = Some(telemetry.evaluation_ns);
        self.evaluations_committed = self.evaluations_committed.saturating_add(1);

        let observability_witness =
            if next_rung == MediaDegradationRung::Rung6MarkObservabilityDegraded {
                let since = match self.rung6_degraded_since_ns {
                    Some(ts) => ts,
                    None => {
                        self.rung6_degraded_since_ns = Some(telemetry.evaluation_ns);
                        telemetry.evaluation_ns
                    }
                };
                Some(ObservabilityDegradationWitness {
                    degraded_since_ns: since,
                    observed_at_ns: telemetry.evaluation_ns,
                    active_rung: next_rung,
                    triggering_dimensions: triggers.clone(),
                    invalidated_negative_claims: self
                        .policy
                        .invalidated_negative_claims_at_rung6
                        .clone(),
                })
            } else {
                self.rung6_degraded_since_ns = None;
                None
            };

        let (knowledge_state, completeness) = match next_rung {
            MediaDegradationRung::Rung6MarkObservabilityDegraded => {
                if stale_warning {
                    (KnowledgeState::Stale, Completeness::Partial)
                } else {
                    (KnowledgeState::NotObservable, Completeness::Partial)
                }
            }
            MediaDegradationRung::Rung3ReduceAnalysisSampling
            | MediaDegradationRung::Rung4DelayNonUrgentArchive
            | MediaDegradationRung::Rung5RejectNewOptionalWork => {
                if stale_warning {
                    (KnowledgeState::Stale, Completeness::Partial)
                } else {
                    (KnowledgeState::Estimated, Completeness::Partial)
                }
            }
            MediaDegradationRung::Rung1ReduceUiThumbnails
            | MediaDegradationRung::Rung2ReduceSemanticRefinement => {
                if stale_warning {
                    (KnowledgeState::Stale, Completeness::Complete)
                } else {
                    (KnowledgeState::Estimated, Completeness::Complete)
                }
            }
            MediaDegradationRung::Rung0Nominal => {
                if stale_warning {
                    (KnowledgeState::Stale, Completeness::Complete)
                } else {
                    (KnowledgeState::Known, Completeness::Complete)
                }
            }
        };

        let receipt = MediaPressureDecisionReceipt {
            sequence: telemetry.sequence,
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            principal: authority.principal.clone(),
            contract_basis_digest: self.contract_basis_digest,
            policy_digest: self.policy_digest,
            kernel_contract_digest: self.policy.kernel_contract_digest,
            evaluation_ns: telemetry.evaluation_ns,
            telemetry_digest,
            peak_pressure_bps,
            previous_rung,
            instantaneous_rung,
            active_rung: next_rung,
            newly_engaged_rungs,
            cumulative_active_measures: next_rung.cumulative_active_measures(),
            resource_pressure: next_rung.resource_pressure(),
            knowledge_state,
            provenance_class: ProvenanceClass::Derived,
            completeness,
            triggering_dimensions: triggers.clone(),
            recovery_dwell_count: self.recovery_dwell_count,
            replayed_idempotent: false,
            observability_witness,
        };

        let digest = receipt.receipt_digest();
        self.last_receipt_digest = Some(digest);

        if next_rung != previous_rung {
            if self.transitions.len() >= MAX_TRANSITION_AUDIT_HISTORY {
                self.transitions.pop_front();
                self.history_truncated = true;
            }
            self.transitions.push_back(MediaPressureTransition {
                sequence: telemetry.sequence,
                evaluation_ns: telemetry.evaluation_ns,
                from_rung: previous_rung,
                to_rung: next_rung,
                triggering_dimensions: triggers,
                decision_receipt_digest: digest,
            });
        }

        if self.idempotency_cache.len() >= MAX_IDEMPOTENCY_CACHE_ENTRIES
            && let Some(oldest) = self.idempotency_order.pop_front()
        {
            self.idempotency_cache.remove(&oldest);
        }
        self.idempotency_order.push_back(telemetry.sequence);
        self.idempotency_cache
            .insert(telemetry.sequence, (telemetry_digest, receipt.clone()));

        Ok(receipt)
    }

    /// Evaluates whether a concrete media/analysis work unit may proceed under the current rung.
    ///
    /// Protected custody classes (`INV-040`) are ALWAYS admitted and counted in
    /// `protected_admissions_preserved`.
    ///
    /// # Errors
    /// Returns typed [`MediaPressureError`] if the caller is unauthorized, stale, cancelled,
    /// quarantined, indeterminate, or drained.
    pub fn admit_work(
        &mut self,
        authority: &MediaPressureAuthority,
        lane: MediaSchedulingLane,
        work: MediaWorkClass,
    ) -> Result<WorkAdmissionDecision, MediaPressureError> {
        self.verify_call_gates(authority, false, false)?;
        let decision = evaluate_work_admission(&self.policy, self.active_rung, lane, work);
        if matches!(decision, WorkAdmissionDecision::MustAdmitProtected { .. }) {
            self.protected_admissions_preserved =
                self.protected_admissions_preserved.saturating_add(1);
        }
        Ok(decision)
    }

    /// Marks the engine cooperatively cancelled; caller may subsequently call [`Self::drain`].
    ///
    /// # Errors
    /// Returns [`MediaPressureError`] if authority/generation is invalid or state is already terminal.
    pub fn request_cancel(
        &mut self,
        authority: &MediaPressureAuthority,
    ) -> Result<(), MediaPressureError> {
        self.verify_call_gates(authority, false, false)?;
        self.state = MediaPressureEngineState::Cancelled;
        Ok(())
    }

    /// Permanently fences the engine fail-closed (`Quarantined`). Requires admin capability.
    ///
    /// # Errors
    /// Returns [`MediaPressureError::Unauthorized`] or generation/contract errors.
    pub fn quarantine(
        &mut self,
        authority: &MediaPressureAuthority,
    ) -> Result<(), MediaPressureError> {
        authority.validate(true)?;
        if authority.contract_basis_digest != self.contract_basis_digest {
            return Err(MediaPressureError::IncompatibleContract {
                field: "contract_basis_digest",
            });
        }
        if authority.current_generation != self.leased_generation {
            return Err(MediaPressureError::StaleGeneration {
                leased: self.leased_generation,
                current: authority.current_generation,
            });
        }
        self.state = MediaPressureEngineState::Quarantined;
        Ok(())
    }

    /// Marks the engine [`MediaPressureEngineState::Indeterminate`] after an ambiguous handoff.
    ///
    /// # Errors
    /// Returns [`MediaPressureError::Unauthorized`] or generation/contract errors.
    pub fn mark_indeterminate(
        &mut self,
        authority: &MediaPressureAuthority,
    ) -> Result<(), MediaPressureError> {
        authority.validate(true)?;
        if authority.contract_basis_digest != self.contract_basis_digest {
            return Err(MediaPressureError::IncompatibleContract {
                field: "contract_basis_digest",
            });
        }
        if authority.current_generation != self.leased_generation {
            return Err(MediaPressureError::StaleGeneration {
                leased: self.leased_generation,
                current: authority.current_generation,
            });
        }
        if self.state == MediaPressureEngineState::Quarantined {
            return Err(MediaPressureError::Quarantined);
        }
        self.state = MediaPressureEngineState::Indeterminate;
        Ok(())
    }

    /// Cleanly drains the ladder session and emits a sealed [`MediaPressureTransitionAudit`].
    ///
    /// Preserves `Cancelled` terminal classification when draining after cancellation.
    ///
    /// # Errors
    /// Refuses if already drained, quarantined, indeterminate, unauthorized, or stale.
    pub fn drain(
        &mut self,
        authority: &MediaPressureAuthority,
    ) -> Result<MediaPressureTransitionAudit, MediaPressureError> {
        self.verify_call_gates(authority, false, true)?;
        let terminal_state = match self.state {
            MediaPressureEngineState::Cancelled => MediaPressureEngineState::Cancelled,
            _ => MediaPressureEngineState::Drained,
        };
        self.state = MediaPressureEngineState::Drained;
        Ok(MediaPressureTransitionAudit {
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.contract_basis_digest,
            terminal_state,
            final_rung: self.active_rung,
            max_rung_reached: self.max_rung_reached,
            evaluations_committed: self.evaluations_committed,
            idempotent_replays: self.idempotent_replays,
            escalation_transitions: self.escalation_transitions,
            recovery_transitions: self.recovery_transitions,
            protected_admissions_preserved: self.protected_admissions_preserved,
            retained_transitions: self.transitions.len() as u64,
            history_truncated: self.history_truncated,
            last_sequence: self.last_sequence,
            last_receipt_digest: self.last_receipt_digest,
        })
    }
}

fn validate_identifier(value: &str, field: &'static str) -> Result<(), MediaPressureError> {
    if value.is_empty()
        || value.len() > MAX_PRESSURE_ID_BYTES
        || value.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(MediaPressureError::InvalidPolicy { field });
    }
    Ok(())
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let code = u32::from(c);
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media_kernel::H264_CONTRACT;

    fn test_authority(gen_val: u64, admin: bool) -> MediaPressureAuthority {
        MediaPressureAuthority {
            principal: "operator.media.controller".to_owned(),
            capability: if admin {
                MediaPressureAuthority::CAP_ADMIN.to_owned()
            } else {
                MediaPressureAuthority::CAP_EVALUATE.to_owned()
            },
            contract_basis_digest: ContentDigest::sha256(b"contract-basis-v1"),
            current_generation: Generation(gen_val),
            granted: true,
        }
    }

    fn nominal_reading(seq: u64, ts_ns: i128) -> MediaPressureTelemetry {
        MediaPressureTelemetry {
            sequence: seq,
            evaluation_ns: TimestampNs(ts_ns),
            sample_timestamp_ns: TimestampNs(ts_ns.saturating_sub(100_000_000)),
            memory_buffer_bps: 2_000,
            decode_queue_bps: 1_500,
            cpu_compute_bps: 2_200,
            thermal_bps: 3_000,
            local_spool_bps: 1_000,
            archive_backlog_bps: 500,
            accelerator_bps: Some(1_000),
            source_snapshot_digest: Some(ContentDigest::sha256(b"telemetry-snap")),
        }
    }

    #[test]
    fn reference_policy_validates_and_rejects_unpinned_or_custody_dropping_policies()
    -> Result<(), Box<dyn std::error::Error>> {
        let policy =
            MediaPressureLadderPolicy::reference_for_contract("policy-gen-1", &H264_CONTRACT)?;
        assert_eq!(policy.policy_digest(), policy.policy_digest());

        let mut latest = policy.clone();
        latest.policy_generation_id = "latest".to_owned();
        assert_eq!(
            latest.validate(&H264_CONTRACT),
            Err(MediaPressureError::InvalidPolicy {
                field: "policy_generation_id"
            })
        );

        let mut drop_spool = policy.clone();
        drop_spool.policy_floor.preserve_local_spool_always = false;
        assert_eq!(
            drop_spool.validate(&H264_CONTRACT),
            Err(MediaPressureError::ProtectedClassShedForbidden {
                class: ProtectedCustodyClass::SourceEvidenceCustody
            })
        );

        let mut drop_protected = policy.clone();
        drop_protected
            .policy_floor
            .forbid_dropping_protected_classes = false;
        assert_eq!(
            drop_protected.validate(&H264_CONTRACT),
            Err(MediaPressureError::ProtectedClassShedForbidden {
                class: ProtectedCustodyClass::ContinuityRecord
            })
        );
        Ok(())
    }

    #[test]
    fn ordered_escalation_hysteresis_recovery_and_protected_custody_hold()
    -> Result<(), Box<dyn std::error::Error>> {
        let policy =
            MediaPressureLadderPolicy::reference_for_contract("policy-gen-1", &H264_CONTRACT)?;
        let auth = test_authority(7, false);
        let mut engine = MediaPressureLadderEngine::new(policy, &H264_CONTRACT, 42, &auth)?;

        // Escalate straight from Rung 0 to Rung 6 under memory pressure: all rungs 1..=6 engage in order.
        let mut high = nominal_reading(1, 10_000_000_000);
        high.memory_buffer_bps = 9_600;
        let r1 = engine.evaluate_telemetry(&auth, &high, || false)?;
        assert_eq!(
            r1.active_rung,
            MediaDegradationRung::Rung6MarkObservabilityDegraded
        );
        assert_eq!(r1.newly_engaged_rungs.len(), 6);
        assert_eq!(r1.cumulative_active_measures.len(), 6);
        assert_eq!(r1.resource_pressure, ResourcePressure::Critical);
        assert_eq!(r1.knowledge_state, KnowledgeState::NotObservable);
        assert_eq!(r1.completeness, Completeness::Partial);
        let witness = r1
            .observability_witness
            .as_ref()
            .ok_or("rung 6 witness missing")?;
        assert!(!witness.certifies_physical_absence());
        assert!(!r1.may_claim_source_evidence());
        assert!(!r1.grants_effect_authority());

        // INV-040: all five protected classes remain unconditionally admitted at Rung 6!
        for protected in ProtectedCustodyClass::ALL {
            let decision = engine.admit_work(
                &auth,
                MediaSchedulingLane::Background,
                MediaWorkClass::Protected(protected),
            )?;
            assert_eq!(
                decision,
                WorkAdmissionDecision::MustAdmitProtected { class: protected }
            );
        }

        // First nominal sample increments dwell=1, stays at Rung 6 (no flapping!).
        let r2 = engine.evaluate_telemetry(&auth, &nominal_reading(2, 11_000_000_000), || false)?;
        assert_eq!(
            r2.active_rung,
            MediaDegradationRung::Rung6MarkObservabilityDegraded
        );
        assert_eq!(r2.recovery_dwell_count, 1);

        // Second consecutive nominal sample reaches dwell=2 -> steps down strictly ONE rung (6 -> 5)!
        let r3 = engine.evaluate_telemetry(&auth, &nominal_reading(3, 12_000_000_000), || false)?;
        assert_eq!(
            r3.active_rung,
            MediaDegradationRung::Rung5RejectNewOptionalWork
        );
        assert_eq!(r3.recovery_dwell_count, 0);
        assert!(r3.observability_witness.is_none());
        Ok(())
    }
}
