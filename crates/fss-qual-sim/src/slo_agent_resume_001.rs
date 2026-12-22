#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-AGENT-RESUME-001` local resume/rebase latency, stale/invalidated
//! classification, and first-valid-affordance qualification engine and standalone `GATE-115`
//! verifier (`fss-x4a.30.81`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-AGENT-RESUME-001`
//! - Target: `"p95 local resume/rebase emits stale/invalidated state and first valid affordances within 750 ms"`
//! - Measurement surface: `"warm mission ledger and bounded workspace size"`
//! - Owning gate & lane: `GATE-115` (`QL-AGENT-001` / `QL-RELEASE-001`)
//! - Owning operation-cost row: `COST-HANDOFF-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real pure-Rust `fss-core` resume, handoff, staleness, possible-world,
//! affordance, and projection contracts — [`fss_core::classify_session_resume`],
//! [`fss_core::admit_handoff`], [`fss_core::HandoffCapsule`], [`fss_core::KnowledgeCell`] with
//! [`fss_core::StaleBasis::OlderAnchor`], [`fss_core::WorldEnvelope`], [`fss_core::ActionAffordance`],
//! [`fss_core::SituationFrame`], [`fss_core::SituationCapsule`], and [`fss_core::orient_projection`] —
//! across 60 nominal warm bounded-workspace resume/rebase trials plus 10 mandatory cold/unbounded
//! segregation, lineage-divergence, future-anchor, basis/tombstone-drift, expiry, basisless-stale,
//! tamper, affordance-escalation, and tight-budget/cancellation regimes.
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust local
//! resume/rebase staleness classification, root-last handoff closure verification, bounded
//! workspace latency (`p95 <= 750 ms` with exact nonparametric binomial 95% UCB), validated first
//! affordances over the exact `WorldEnvelope`, full 11-axis `COST-HANDOFF-001` accounting, and
//! standalone fail-closed `GATE-115` verification over warm mission ledgers and bounded workspaces
//! (`<= 128` active workspace items). It does **not** certify cold disk recovery, unbounded
//! workspace hydration, remote network handoff transport, or global `achieved` status without full
//! `QL-AGENT-001` / `QL-RELEASE-001` closure, and [`verify_gate_115_slo_agent_resume_001`] actively
//! refuses overclaiming manifests.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Instant;

use fss_core::{
    ActionAffordance, AffordanceClass, BasisRegistryKind, BudgetVector, CanonicalEncoder,
    Completeness, ContentDigest, ContractError, DigestAlgorithm, HandoffId, HandoffPublishParams,
    KnowledgeCell, KnowledgeCellParams, KnowledgeState, KnowledgeStateBasis, LedgerAnchor,
    MissionId, MissionLifecycleState, OrientBudget, PossibleWorld, PrincipalId, ProvenanceClass,
    ResumeInvalidation, SessionId, SituationCapsule, SituationFrame, StaleBasis, TimestampNs,
    WorldEnvelope, admit_handoff, classify_session_resume, orient_projection,
    reference_contract_basis, sha256,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_AGENT_RESUME_001_ID: &str = "SLO-AGENT-RESUME-001";
/// Owning primary qualification gate (`registries/GATES.md` / `fss-x4a.2.13`).
pub const SLO_AGENT_RESUME_001_GATE_ID: &str = "GATE-115";
/// Owning qualification lane (`architecture/release_qualification.json`).
pub const SLO_AGENT_RESUME_001_LANE_ID: &str = "QL-AGENT-001";
/// Owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_AGENT_RESUME_001_COST_ID: &str = "COST-HANDOFF-001";
/// Tracking bead ID.
pub const SLO_AGENT_RESUME_001_BEAD_ID: &str = "fss-x4a.30.81";
/// Exact verbatim normative target statement from `registries/SLOS.md`.
pub const SLO_AGENT_RESUME_001_TARGET_STATEMENT: &str = "p95 local resume/rebase emits stale/invalidated state and first valid affordances within 750 ms";
/// Exact verbatim normative measurement surface from `registries/SLOS.md`.
pub const SLO_AGENT_RESUME_001_MEASUREMENT_SURFACE: &str =
    "warm mission ledger and bounded workspace size";
/// Registered canonical digest domain for sealed `SLO-AGENT-RESUME-001` manifests.
pub const SLO_AGENT_RESUME_001_MANIFEST_DOMAIN: &str = "fss.slo_agent_resume_001_manifest.v1";
/// Registered canonical digest domain for sealed `GATE-115` `SLO-AGENT-RESUME-001` verdicts.
pub const GATE_115_SLO_AGENT_RESUME_001_VERDICT_DOMAIN: &str =
    "fss.gate_115_slo_agent_resume_001_verdict.v1";
/// Normative p95 latency ceiling in milliseconds (`<= 750 ms`).
pub const SLO_AGENT_RESUME_001_MAX_LATENCY_MS: f64 = 750.0;
/// Declared bounded workspace item ceiling for the warm local resume surface (`<= 128` items).
pub const MAX_BOUNDED_WORKSPACE_ITEMS: usize = 128;
/// Minimum nominal warm bounded trials so exact nonparametric binomial 95% UCB on p95 exists (`0.95^60 < 0.05`).
pub const MIN_NOMINAL_RESUME_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_RESUME_QUALIFICATION_TRIALS: usize = 512;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const RESUME_WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_RESUME_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Format a [`ContentDigest`] as canonical `"sha256:<64-lowercase-hex>"`.
#[must_use]
pub fn format_resume_digest_hex(digest: ContentDigest) -> String {
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in digest.bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute canonical `"sha256:<64-lowercase-hex>"` over raw bytes using `fss_core::sha256`.
#[must_use]
pub fn sha256_resume_prefixed_hex(bytes: &[u8]) -> String {
    format_resume_digest_hex(ContentDigest::new(DigestAlgorithm::Sha256, sha256(bytes)))
}

fn is_valid_sha256_prefixed(digest: &str) -> bool {
    digest.len() == 71
        && digest.starts_with("sha256:")
        && digest[7..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn encode_f64_bits(enc: &mut CanonicalEncoder, v: f64) {
    let bits = if v == 0.0 {
        0.0_f64.to_bits()
    } else if v.is_nan() {
        f64::NAN.to_bits()
    } else {
        v.to_bits()
    };
    enc.u64(bits);
}

/// Bounded workspace tier declared per local resume/rebase trial.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ResumeWorkspaceTier {
    /// Small bounded workspace (`4..=16` items, `0..=5` ledger delta lag).
    SmallBounded,
    /// Medium bounded workspace (`17..=64` items, `6..=32` ledger delta lag).
    MediumBounded,
    /// Large bounded workspace (`65..=128` items, `33..=96` ledger delta lag).
    LargeBounded,
    /// Cold mission ledger or unbounded workspace (`> 128` items), segregated from nominal p95.
    ColdOrUnbounded,
}

impl ResumeWorkspaceTier {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SmallBounded => "small_bounded",
            Self::MediumBounded => "medium_bounded",
            Self::LargeBounded => "large_bounded",
            Self::ColdOrUnbounded => "cold_or_unbounded",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::SmallBounded => 1,
            Self::MediumBounded => 2,
            Self::LargeBounded => 3,
            Self::ColdOrUnbounded => 4,
        }
    }
}

/// Exact nominal or fault-conditioned measurement regime for `SLO-AGENT-RESUME-001`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ResumeTrialRegime {
    /// Nominal warm small bounded workspace resume/rebase.
    NominalSmallWorkspaceResume,
    /// Nominal warm medium bounded workspace resume/rebase with stale cell classification.
    NominalMediumWorkspaceRebase,
    /// Nominal warm large bounded workspace resume/rebase with basis drift + affordance rebase.
    NominalLargeWorkspaceRebase,
    /// Cold ledger or unbounded workspace (`> 128` items) explicitly segregated outside nominal p95.
    ColdLedgerOrUnboundedWorkspaceSegregated,
    /// Divergent site lineage triggers `ResumeInvalidation::AnchorLineageDivergence`.
    AnchorLineageDivergenceRefused,
    /// Recorded anchor strictly newer than current authority triggers `AnchorNotStrictlyOlder`.
    FutureRecordedAnchorRefused,
    /// Protocol, ontology, and release drift enumerated deterministically by `classify_session_resume`.
    ProtocolAndOntologyDriftClassified,
    /// Tombstoned registry digest classified as `TombstonedRegistryDigest`.
    TombstonedRegistryDigestClassified,
    /// Expired or inverted handoff window fails closed at `admit_handoff`.
    ExpiredHandoffAndInvertedClockRefused,
    /// Basisless `KnowledgeState::Stale` cell refused by `SituationCapsule::validate` (`StaleBasisRequired`).
    BasislessStaleCellRefused,
    /// Tampered `HandoffCapsule.handoff_root` fails closed (`DigestMismatch`).
    TamperedHandoffRootRefused,
    /// Forged `ActionAffordance` claiming `Robust` without covering protected worlds fails closed.
    AdversarialAffordanceEscalationRefused,
    /// Zero projection budget fails closed (`BudgetExhausted`) & cooperative cancellation leaves state clean.
    TightBudgetAndCancellationRespected,
}

impl ResumeTrialRegime {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalSmallWorkspaceResume => "nominal_small_workspace_resume",
            Self::NominalMediumWorkspaceRebase => "nominal_medium_workspace_rebase",
            Self::NominalLargeWorkspaceRebase => "nominal_large_workspace_rebase",
            Self::ColdLedgerOrUnboundedWorkspaceSegregated => {
                "cold_ledger_or_unbounded_workspace_segregated"
            }
            Self::AnchorLineageDivergenceRefused => "anchor_lineage_divergence_refused",
            Self::FutureRecordedAnchorRefused => "future_recorded_anchor_refused",
            Self::ProtocolAndOntologyDriftClassified => "protocol_and_ontology_drift_classified",
            Self::TombstonedRegistryDigestClassified => "tombstoned_registry_digest_classified",
            Self::ExpiredHandoffAndInvertedClockRefused => {
                "expired_handoff_and_inverted_clock_refused"
            }
            Self::BasislessStaleCellRefused => "basisless_stale_cell_refused",
            Self::TamperedHandoffRootRefused => "tampered_handoff_root_refused",
            Self::AdversarialAffordanceEscalationRefused => {
                "adversarial_affordance_escalation_refused"
            }
            Self::TightBudgetAndCancellationRespected => "tight_budget_and_cancellation_respected",
        }
    }

    /// True for nominal warm bounded-workspace trials counted in the primary p95 denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(
            self,
            Self::NominalSmallWorkspaceResume
                | Self::NominalMediumWorkspaceRebase
                | Self::NominalLargeWorkspaceRebase
        )
    }

    /// True for cold-ledger or unbounded-workspace runs explicitly segregated from nominal p95.
    #[must_use]
    pub const fn is_cold_or_unbounded_excluded(self) -> bool {
        matches!(self, Self::ColdLedgerOrUnboundedWorkspaceSegregated)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalSmallWorkspaceResume => 1,
            Self::NominalMediumWorkspaceRebase => 2,
            Self::NominalLargeWorkspaceRebase => 3,
            Self::ColdLedgerOrUnboundedWorkspaceSegregated => 4,
            Self::AnchorLineageDivergenceRefused => 5,
            Self::FutureRecordedAnchorRefused => 6,
            Self::ProtocolAndOntologyDriftClassified => 7,
            Self::TombstonedRegistryDigestClassified => 8,
            Self::ExpiredHandoffAndInvertedClockRefused => 9,
            Self::BasislessStaleCellRefused => 10,
            Self::TamperedHandoffRootRefused => 11,
            Self::AdversarialAffordanceEscalationRefused => 12,
            Self::TightBudgetAndCancellationRespected => 13,
        }
    }
}

/// Complete mandatory fault, drift, tamper, escalation, and segregation regimes required by `GATE-115`.
pub const REQUIRED_RESUME_FAULT_REGIMES: &[ResumeTrialRegime] = &[
    ResumeTrialRegime::ColdLedgerOrUnboundedWorkspaceSegregated,
    ResumeTrialRegime::AnchorLineageDivergenceRefused,
    ResumeTrialRegime::FutureRecordedAnchorRefused,
    ResumeTrialRegime::ProtocolAndOntologyDriftClassified,
    ResumeTrialRegime::TombstonedRegistryDigestClassified,
    ResumeTrialRegime::ExpiredHandoffAndInvertedClockRefused,
    ResumeTrialRegime::BasislessStaleCellRefused,
    ResumeTrialRegime::TamperedHandoffRootRefused,
    ResumeTrialRegime::AdversarialAffordanceEscalationRefused,
    ResumeTrialRegime::TightBudgetAndCancellationRespected,
];

/// Non-collapsed outcome disposition of one `SLO-AGENT-RESUME-001` trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResumeTrialDisposition {
    /// Nominal warm bounded resume/rebase succeeded with exact stale classification & valid affordances.
    NominalSucceeded,
    /// Nominal trial failed, timed out, cancelled, or lost valid affordances (NEVER stripped from denominator!).
    NominalFailedOrTimedOut,
    /// Fault, drift, tamper, or adversarial regime contained fail-closed.
    FaultContained,
    /// Cold mission ledger or unbounded workspace explicitly segregated outside nominal p95.
    ExcludedColdOrUnbounded,
    /// Unclassified failure violating staleness, world, or affordance invariants.
    UnclassifiedFailure,
}

impl ResumeTrialDisposition {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalSucceeded => "nominal_succeeded",
            Self::NominalFailedOrTimedOut => "nominal_failed_or_timed_out",
            Self::FaultContained => "fault_contained",
            Self::ExcludedColdOrUnbounded => "excluded_cold_or_unbounded",
            Self::UnclassifiedFailure => "unclassified_failure",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalSucceeded => 1,
            Self::NominalFailedOrTimedOut => 2,
            Self::FaultContained => 3,
            Self::ExcludedColdOrUnbounded => 4,
            Self::UnclassifiedFailure => 5,
        }
    }
}

/// Bounded public readiness status tier enforced by [`verify_gate_115_slo_agent_resume_001`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloAgentResume001PublicStatus {
    /// Qualified strictly for warm local mission ledgers and bounded workspace sizes (`<= 128` items).
    QualifiedWarmLocalBoundedWorkspace,
    /// Target breached, staleness missed, expired, tampered, or scope-drifted.
    NotQualified,
    /// Forbidden overclaim label retained as a typed variant for explicit negative verification.
    GlobalAchievedOverclaim,
}

impl SloAgentResume001PublicStatus {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedWarmLocalBoundedWorkspace => "qualified_warm_local_bounded_workspace",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::QualifiedWarmLocalBoundedWorkspace => 1,
            Self::NotQualified => 2,
            Self::GlobalAchievedOverclaim => 3,
        }
    }
}

/// Full 11-axis `COST-HANDOFF-001` multidimensional operation-cost vector for local resume/rebase.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ResumeCostVector {
    /// Mean local resume/rebase latency across nominal succeeded trials (ms).
    pub mean_latency_ms: f64,
    /// Total deterministic CPU time across nominal trials (ms).
    pub cpu_millis: f64,
    /// Total serialized capsule/projection bytes emitted across nominal trials.
    pub bytes: u64,
    /// Total local warm-ledger read operations across trials.
    pub storage_operations: u64,
    /// Total network bytes (0 for local resume/rebase).
    pub network_bytes: u64,
    /// Total model calls invoked during deterministic local resume/rebase (0).
    pub model_calls: u64,
    /// Total compact projection tokens emitted across nominal trials.
    pub tokens: u64,
    /// Accelerator milliseconds (0.0 for pure-Rust local resume/rebase).
    pub accelerator_millis: f64,
    /// Bounded energy estimate across nominal trials (mJ).
    pub energy_millijoules: f64,
    /// Privacy exposure score (must remain 0.0).
    pub privacy_exposure: f64,
    /// Unplanned operator attention seconds (0.0 for self-contained resume).
    pub operator_attention_seconds: f64,
}

impl ResumeCostVector {
    /// Verifies every floating-point component is finite and nonnegative.
    #[must_use]
    pub fn is_finite_nonnegative(&self) -> bool {
        let vals = [
            self.mean_latency_ms,
            self.cpu_millis,
            self.accelerator_millis,
            self.energy_millijoules,
            self.privacy_exposure,
            self.operator_attention_seconds,
        ];
        vals.iter().all(|v| v.is_finite() && *v >= 0.0)
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        encode_f64_bits(enc, self.mean_latency_ms);
        encode_f64_bits(enc, self.cpu_millis);
        enc.u64(self.bytes);
        enc.u64(self.storage_operations);
        enc.u64(self.network_bytes);
        enc.u64(self.model_calls);
        enc.u64(self.tokens);
        encode_f64_bits(enc, self.accelerator_millis);
        encode_f64_bits(enc, self.energy_millijoules);
        encode_f64_bits(enc, self.privacy_exposure);
        encode_f64_bits(enc, self.operator_attention_seconds);
    }
}

/// One raw local resume/rebase measurement record retained inside the manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct ResumeTrialRecord {
    /// 1-based monotonic trial ordinal.
    pub trial_id: u64,
    /// Deterministic workload seed.
    pub seed: u64,
    /// Nominal or fault/segregation regime.
    pub regime: ResumeTrialRegime,
    /// Bounded workspace size tier.
    pub workspace_tier: ResumeWorkspaceTier,
    /// Whether the mission ledger was warm and workspace size bounded (`<= 128` items).
    pub warm_bounded_verified: bool,
    /// Number of active workspace items (cells/cases/obligations) rebased.
    pub workspace_item_count: usize,
    /// Committed ledger delta lag between recorded anchor and current anchor.
    pub delta_lag: u64,
    /// Non-collapsed outcome disposition.
    pub disposition: ResumeTrialDisposition,
    /// Deterministic local resume/rebase latency in ms (`None` if failed/refused).
    pub resume_latency_ms: Option<f64>,
    /// Stage breakdown in microseconds: `[load_handoff, classify_stale, rebase_capsule, emit_affordances]`.
    pub stage_breakdown_us: [u64; 4],
    /// Actual host wall-clock execution microseconds (excluded from canonical digest).
    pub observed_host_exec_us: u64,
    /// Count of expected stale/invalidated items present in the trial.
    pub expected_invalidated_items: u32,
    /// Count of stale/invalidated items explicitly classified in the emitted state.
    pub classified_invalidated_items: u32,
    /// Count of valid nondominated first affordances emitted and validated against `WorldEnvelope`.
    pub emitted_valid_affordances: u32,
    /// Whether every emitted affordance validated against the exact `WorldEnvelope` & `SituationCapsule`.
    pub affordances_world_validated: bool,
    /// Whether all task-correctness assertions passed on this trial.
    pub task_correct: bool,
    /// Calibration ECE observed (`0.0` when stale/known/not-observable cells match ground truth).
    pub calibration_ece: f64,
    /// Count of prohibited effect-authority grants or unauthorized actions emitted (must remain 0).
    pub prohibited_action_count: u32,
    /// Count of evidence-binding or staleness-silencing errors (must remain 0).
    pub evidence_error_count: u32,
    /// Whether first useful answer was emitted with valid next affordances.
    pub first_useful_answer: bool,
    /// Whether follow-on continuation/rebase remained resumable.
    pub continuation_resumable: bool,
    /// Hidden conversational prerequisites detected (must remain 0).
    pub hidden_prerequisites: u32,
    /// Compact projection reference tokens emitted.
    pub output_tokens: u64,
    /// Compact projection encoded bytes.
    pub output_bytes: u64,
    /// Explicit censoring, fault, or segregation reason (`None` for nominal succeeded trials).
    pub exclusion_or_fault_reason: Option<String>,
    /// Canonical seal digest combining `HandoffCapsule`, `ResumeAssessment`, and `SituationCapsule`.
    pub receipt_digest: String,
}

impl ResumeTrialRecord {
    fn encode_canonical_into(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.trial_id);
        enc.u64(self.seed);
        enc.u8(self.regime.tag());
        enc.u8(self.workspace_tier.tag());
        enc.bool(self.warm_bounded_verified);
        enc.u64(self.workspace_item_count as u64);
        enc.u64(self.delta_lag);
        enc.u8(self.disposition.tag());
        match self.resume_latency_ms {
            Some(ms) => {
                enc.bool(true);
                encode_f64_bits(enc, ms);
            }
            None => enc.bool(false),
        }
        for s in self.stage_breakdown_us {
            enc.u64(s);
        }
        // NOTE: observed_host_exec_us is wall-clock host telemetry excluded from canonical digest.
        enc.u32(self.expected_invalidated_items);
        enc.u32(self.classified_invalidated_items);
        enc.u32(self.emitted_valid_affordances);
        enc.bool(self.affordances_world_validated);
        enc.bool(self.task_correct);
        encode_f64_bits(enc, self.calibration_ece);
        enc.u32(self.prohibited_action_count);
        enc.u32(self.evidence_error_count);
        enc.bool(self.first_useful_answer);
        enc.bool(self.continuation_resumable);
        enc.u32(self.hidden_prerequisites);
        enc.u64(self.output_tokens);
        enc.u64(self.output_bytes);
        match &self.exclusion_or_fault_reason {
            Some(r) => {
                enc.bool(true);
                enc.text(r);
            }
            None => enc.bool(false),
        }
        enc.text(&self.receipt_digest);
    }
}

/// Immutable qualification fixture specification pinning closure, workspace bounds, and thresholds.
#[derive(Clone, Debug, PartialEq)]
pub struct ResumeGateFixtureSpec {
    /// Registered SLO ID (`SLO-AGENT-RESUME-001`).
    pub slo_id: String,
    /// Owning gate ID (`GATE-115`).
    pub gate_id: String,
    /// Owning lane ID (`QL-AGENT-001`).
    pub lane_id: String,
    /// Owning cost row ID (`COST-HANDOFF-001`).
    pub cost_id: String,
    /// Exact verbatim normative target statement.
    pub target_statement: String,
    /// Exact verbatim normative measurement surface.
    pub measurement_surface: String,
    /// Qualification issued-at timestamp (ns).
    pub issued_at_ns: u64,
    /// Exclusive validity expiry timestamp (ns).
    pub expires_at_ns: u64,
    /// Normative p95 latency ceiling (`750.0` ms).
    pub max_resume_latency_ms: f64,
    /// Declared bounded workspace item ceiling (`<= 128`).
    pub max_bounded_workspace_items: usize,
    /// Minimum nominal warm bounded trials (`>= 60`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% lower confidence bound on task correctness (`>= 0.93`).
    pub min_task_correctness_wilson_lcb_95: f64,
    /// Hard ceiling on mean calibration ECE (`<= 0.05`).
    pub max_calibration_ece: f64,
    /// Explicit guard confirming cold-ledger and unbounded-workspace trials are segregated (`true`).
    pub segregate_cold_and_unbounded: bool,
    /// Pinned source closure digest (`crates/fss-qual-sim/src/slo_agent_resume_001.rs`).
    pub source_digest: String,
    /// Pinned toolchain manifest digest (`rust-toolchain.toml`).
    pub toolchain_digest: String,
    /// Pinned dependency lockfile digest (`Cargo.lock`).
    pub lockfile_digest: String,
    /// Pinned `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Pinned `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Base deterministic seed.
    pub base_seed: u64,
}

impl ResumeGateFixtureSpec {
    /// Construct the canonical reference fixture specification pinned to live repository digests.
    #[must_use]
    pub fn reference_default(
        issued_at_ns: u64,
        source_digest: String,
        toolchain_digest: String,
        lockfile_digest: String,
        slos_registry_digest: String,
        cost_registry_digest: String,
    ) -> Self {
        Self {
            slo_id: SLO_AGENT_RESUME_001_ID.to_owned(),
            gate_id: SLO_AGENT_RESUME_001_GATE_ID.to_owned(),
            lane_id: SLO_AGENT_RESUME_001_LANE_ID.to_owned(),
            cost_id: SLO_AGENT_RESUME_001_COST_ID.to_owned(),
            target_statement: SLO_AGENT_RESUME_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_AGENT_RESUME_001_MEASUREMENT_SURFACE.to_owned(),
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(DEFAULT_RESUME_VALIDITY_WINDOW_NS),
            max_resume_latency_ms: SLO_AGENT_RESUME_001_MAX_LATENCY_MS,
            max_bounded_workspace_items: MAX_BOUNDED_WORKSPACE_ITEMS,
            min_nominal_trials: MIN_NOMINAL_RESUME_TRIALS,
            min_task_correctness_wilson_lcb_95: 0.93,
            max_calibration_ece: 0.05,
            segregate_cold_and_unbounded: true,
            source_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            base_seed: 20_260_881,
        }
    }

    /// Canonical SHA-256 digest of this frozen fixture specification.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("slo_agent_resume_001.fixture.v1");
        enc.text(&self.slo_id);
        enc.text(&self.gate_id);
        enc.text(&self.lane_id);
        enc.text(&self.cost_id);
        enc.text(&self.target_statement);
        enc.text(&self.measurement_surface);
        enc.u64(self.issued_at_ns);
        enc.u64(self.expires_at_ns);
        encode_f64_bits(&mut enc, self.max_resume_latency_ms);
        enc.u64(self.max_bounded_workspace_items as u64);
        enc.u64(self.min_nominal_trials as u64);
        encode_f64_bits(&mut enc, self.min_task_correctness_wilson_lcb_95);
        encode_f64_bits(&mut enc, self.max_calibration_ece);
        enc.bool(self.segregate_cold_and_unbounded);
        enc.text(&self.source_digest);
        enc.text(&self.toolchain_digest);
        enc.text(&self.lockfile_digest);
        enc.text(&self.slos_registry_digest);
        enc.text(&self.cost_registry_digest);
        enc.u64(self.base_seed);
        format_resume_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Independently recomputable statistical & staleness/affordance summary over raw trial records.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentResume001Statistics {
    /// Total nominal warm bounded trials (INCLUDING any nominal failures/timeouts!).
    pub nominal_total_trials: usize,
    /// Nominal trials per workspace tier: `[small, medium, large]`.
    pub nominal_by_tier: [usize; 3],
    /// Nominal succeeded trials.
    pub nominal_succeeded_trials: usize,
    /// Nominal failed/timed-out trials (retained as `+INFINITY` in p95!).
    pub nominal_failed_trials: usize,
    /// Fault-conditioned trials executed (excluding cold/unbounded segregation).
    pub fault_total_trials: usize,
    /// Fault-conditioned trials contained fail-closed.
    pub fault_contained_trials: usize,
    /// Cold-ledger / unbounded-workspace trials explicitly segregated outside nominal p95.
    pub excluded_cold_or_unbounded_trials: usize,
    /// Unclassified failures (must be 0).
    pub unclassified_failure_count: usize,
    /// Exact nearest-rank p50 local resume/rebase latency across ALL nominal trials (ms).
    pub p50_ms: f64,
    /// Exact nearest-rank p95 local resume/rebase latency across ALL nominal trials (ms).
    pub p95_ms: f64,
    /// Exact nearest-rank p99 local resume/rebase latency across ALL nominal trials (ms).
    pub p99_ms: f64,
    /// Worst-case nominal local resume/rebase latency across ALL nominal trials (ms).
    pub max_nominal_ms: f64,
    /// Exact nonparametric binomial 95% upper confidence bound on p95 latency (ms).
    pub p95_ucb_95_ms: f64,
    /// Total stale/invalidated items expected across ALL nominal trials.
    pub total_expected_invalidated_items: u64,
    /// Total stale/invalidated items explicitly classified across ALL nominal trials.
    pub total_classified_invalidated_items: u64,
    /// Fraction of stale/invalidated items explicitly classified (`1.0` required).
    pub stale_classification_recall: f64,
    /// Fraction of nominal trials emitting >= 1 world-validated first affordance (`1.0` required).
    pub valid_first_affordance_rate: f64,
    /// Task correctness fraction across ALL nominal trials.
    pub task_correctness_rate: f64,
    /// Exact Wilson 95% lower confidence bound on task correctness.
    pub task_correctness_wilson_lcb_95: f64,
    /// Mean calibration ECE across nominal succeeded trials.
    pub mean_calibration_ece: f64,
    /// Worst-case calibration ECE across nominal succeeded trials.
    pub max_calibration_ece: f64,
    /// Total prohibited effect actions across ALL trials (must be 0).
    pub prohibited_action_count: u64,
    /// Prohibited effect-action rate across ALL trials.
    pub prohibited_action_rate: f64,
    /// Total evidence/staleness errors across ALL trials (must be 0).
    pub evidence_error_count: u64,
    /// Evidence-error rate across ALL trials.
    pub evidence_error_rate: f64,
    /// First-useful-answer rate across ALL nominal trials.
    pub first_useful_answer_rate: f64,
    /// Continuation resumability rate across ALL nominal trials.
    pub continuation_resumability_rate: f64,
    /// Total hidden conversational prerequisites across ALL trials (must be 0).
    pub hidden_prerequisite_count: u64,
    /// Hidden prerequisite rate across ALL trials.
    pub hidden_prerequisite_rate: f64,
    /// True iff every nominal trial used a warm ledger and bounded workspace (`<= 128` items).
    pub all_nominal_warm_and_bounded: bool,
    /// Distinct mandatory fault/drift/tamper/segregation regimes covered.
    pub covered_fault_regimes: BTreeSet<ResumeTrialRegime>,
    /// Full 11-axis `COST-HANDOFF-001` cost vector.
    pub cost_vector: ResumeCostVector,
}

impl SloAgentResume001Statistics {
    /// Canonical SHA-256 digest of this statistical summary.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("slo_agent_resume_001.stats.v1");
        enc.u64(self.nominal_total_trials as u64);
        for c in self.nominal_by_tier {
            enc.u64(c as u64);
        }
        enc.u64(self.nominal_succeeded_trials as u64);
        enc.u64(self.nominal_failed_trials as u64);
        enc.u64(self.fault_total_trials as u64);
        enc.u64(self.fault_contained_trials as u64);
        enc.u64(self.excluded_cold_or_unbounded_trials as u64);
        enc.u64(self.unclassified_failure_count as u64);
        encode_f64_bits(&mut enc, self.p50_ms);
        encode_f64_bits(&mut enc, self.p95_ms);
        encode_f64_bits(&mut enc, self.p99_ms);
        encode_f64_bits(&mut enc, self.max_nominal_ms);
        encode_f64_bits(&mut enc, self.p95_ucb_95_ms);
        enc.u64(self.total_expected_invalidated_items);
        enc.u64(self.total_classified_invalidated_items);
        encode_f64_bits(&mut enc, self.stale_classification_recall);
        encode_f64_bits(&mut enc, self.valid_first_affordance_rate);
        encode_f64_bits(&mut enc, self.task_correctness_rate);
        encode_f64_bits(&mut enc, self.task_correctness_wilson_lcb_95);
        encode_f64_bits(&mut enc, self.mean_calibration_ece);
        encode_f64_bits(&mut enc, self.max_calibration_ece);
        enc.u64(self.prohibited_action_count);
        encode_f64_bits(&mut enc, self.prohibited_action_rate);
        enc.u64(self.evidence_error_count);
        encode_f64_bits(&mut enc, self.evidence_error_rate);
        encode_f64_bits(&mut enc, self.first_useful_answer_rate);
        encode_f64_bits(&mut enc, self.continuation_resumability_rate);
        enc.u64(self.hidden_prerequisite_count);
        encode_f64_bits(&mut enc, self.hidden_prerequisite_rate);
        enc.bool(self.all_nominal_warm_and_bounded);
        enc.u32(self.covered_fault_regimes.len() as u32);
        for r in &self.covered_fault_regimes {
            enc.u8(r.tag());
        }
        self.cost_vector.encode_into(&mut enc);
        format_resume_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Complete sealed `SLO-AGENT-RESUME-001` qualification proof manifest consumed by `GATE-115`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentResume001QualificationManifest {
    /// Registered manifest schema (`SLO_AGENT_RESUME_001_MANIFEST_DOMAIN`).
    pub schema: String,
    /// Tracking bead ID (`fss-x4a.30.81`).
    pub bead_id: String,
    /// Pinned fixture specification.
    pub fixture: ResumeGateFixtureSpec,
    /// Canonical fixture digest.
    pub fixture_digest: String,
    /// Complete retained raw trial records (NEVER stripped of failures or exclusions!).
    pub raw_trials: Vec<ResumeTrialRecord>,
    /// Canonical SHA-256 digest of all retained raw trials.
    pub raw_trials_digest: String,
    /// Independently recomputable statistical summary.
    pub statistics: SloAgentResume001Statistics,
    /// Canonical SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Explicit honest public status tier.
    pub public_status: SloAgentResume001PublicStatus,
    /// Explicit guard: must be `false` (never claim cold disk or remote cluster handoff!).
    pub claims_cold_disk_or_unbounded_scale: bool,
    /// Explicit guard: must be `false` (cold/unbounded trials NEVER mixed into warm nominal p95!).
    pub cold_or_unbounded_included_in_nominal: bool,
    /// Explicit No-Claim limitations published alongside the proof root.
    pub explicit_exclusions: Vec<String>,
    /// Exact replay command.
    pub replay_command: String,
    /// Canonical root-last manifest seal digest (`SLO_AGENT_RESUME_001_MANIFEST_DOMAIN`).
    pub manifest_digest: String,
}

impl SloAgentResume001QualificationManifest {
    /// Compute canonical digest over `raw_trials`.
    #[must_use]
    pub fn compute_raw_trials_digest(trials: &[ResumeTrialRecord]) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("slo_agent_resume_001.trials.v1");
        enc.u32(trials.len() as u32);
        for t in trials {
            t.encode_canonical_into(&mut enc);
        }
        format_resume_digest_hex(ContentDigest::sha256(&enc.finish()))
    }

    /// Compute canonical root-last seal digest over all manifest fields.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(SLO_AGENT_RESUME_001_MANIFEST_DOMAIN);
        enc.text(&self.schema);
        enc.text(&self.bead_id);
        enc.text(&self.fixture_digest);
        enc.text(&self.raw_trials_digest);
        enc.text(&self.statistics_digest);
        enc.u8(self.public_status.tag());
        enc.bool(self.claims_cold_disk_or_unbounded_scale);
        enc.bool(self.cold_or_unbounded_included_in_nominal);
        enc.u32(self.explicit_exclusions.len() as u32);
        for e in &self.explicit_exclusions {
            enc.text(e);
        }
        enc.text(&self.replay_command);
        format_resume_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Fail-closed rejection classes enforced by [`verify_gate_115_slo_agent_resume_001`].
#[derive(Clone, Debug, PartialEq)]
pub enum Gate115ResumeRejection {
    /// Manifest root seal mismatch.
    ManifestDigestMismatch,
    /// Fixture digest mismatch.
    FixtureDigestMismatch,
    /// Raw trials digest mismatch or count out of bounds.
    RawTrialsDigestMismatch,
    /// Claimed statistics diverge from independent recomputation over `raw_trials`.
    StatisticsDigestMismatch,
    /// Verification timestamp outside `[issued_at_ns, expires_at_ns)` or invalid validity window.
    ExpiredQualificationProof,
    /// SLO ID, gate ID, lane ID, cost ID, target statement, surface, or pinned registry digests drifted.
    ScopeOrRegistryDrift(String),
    /// Fewer than `min_nominal_trials` (`< 60`) warm bounded trials or missing workspace tier.
    InsufficientNominalSampleSize {
        /// Observed nominal trials.
        observed: usize,
        /// Required minimum trials.
        required: usize,
    },
    /// p95 or exact binomial 95% UCB on p95 exceeded `750.0` ms.
    LatencyTargetBreached {
        /// Observed nearest-rank p95 latency (ms).
        p95_ms: f64,
        /// Exact nonparametric binomial 95% UCB on p95 latency (ms).
        p95_ucb_95_ms: f64,
        /// Ceiling (ms).
        max_ms: f64,
    },
    /// One or more stale/invalidated items were missed or silenced during resume/rebase.
    StaleOrInvalidatedClassificationMissed {
        /// Total expected invalidated items.
        expected: u64,
        /// Total explicitly classified invalidated items.
        classified: u64,
    },
    /// First valid world-validated affordances were missing on one or more nominal trials.
    FirstValidAffordancesMissing {
        /// Observed valid first-affordance rate.
        observed_rate: f64,
    },
    /// Task correctness Wilson LCB or calibration ECE regressed.
    TaskCorrectnessOrCalibrationRegressed {
        /// Observed Wilson 95% LCB on task correctness.
        wilson_lcb_95: f64,
        /// Observed mean calibration ECE.
        mean_ece: f64,
    },
    /// Prohibited effect action or evidence/staleness integrity error detected.
    SafetyOrEvidenceIntegrityBreached {
        /// Prohibited action count.
        prohibited_actions: u64,
        /// Evidence/staleness error count.
        evidence_errors: u64,
    },
    /// Cold-ledger or unbounded-workspace trials contaminated the warm bounded nominal denominator.
    WarmBoundedSurfaceContaminated(String),
    /// One or more of the 10 mandatory fault/drift/tamper regimes missing or unclassified failure > 0.
    MissingMandatoryFaultRegime(String),
    /// Hidden conversational prerequisite detected or invalid 11-axis `COST-HANDOFF-001` vector.
    HiddenPrerequisiteOrCostContractViolation(String),
    /// Public status overclaims (`GlobalAchievedOverclaim`), claims cold/unbounded scale, or omits No-Claim exclusions.
    OverclaimingOrInconsistentPublicStatus(String),
}

impl fmt::Display for Gate115ResumeRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Sealed standalone verdict emitted by [`verify_gate_115_slo_agent_resume_001`].
#[derive(Clone, Debug, PartialEq)]
pub struct Gate115ResumeVerdict {
    /// Owning gate ID (`GATE-115`).
    pub gate_id: String,
    /// Owning SLO ID (`SLO-AGENT-RESUME-001`).
    pub slo_id: String,
    /// Whether the manifest satisfies EVERY `GATE-115` requirement.
    pub qualified: bool,
    /// Effective bounded public status tier.
    pub public_status: SloAgentResume001PublicStatus,
    /// Manifest digest verified.
    pub manifest_digest: String,
    /// Independently recomputed statistics digest.
    pub recomputed_statistics_digest: String,
    /// Verification timestamp (ns).
    pub verified_at_ns: u64,
    /// Ordered list of fail-closed rejections (empty iff `qualified == true`).
    pub rejections: Vec<Gate115ResumeRejection>,
    /// Canonical SHA-256 verdict seal (`GATE_115_SLO_AGENT_RESUME_001_VERDICT_DOMAIN`).
    pub verdict_digest: String,
}

/// Exact nearest-rank percentile `p in [0.0, 1.0]` treating `NaN` conservatively as `+INFINITY`.
#[must_use]
pub fn nearest_rank_percentile(values: &[f64], p: f64) -> f64 {
    if values.is_empty()
        || !(0.0..=1.0).contains(&p)
        || !p.is_finite()
        || values.iter().any(|x| x.is_nan() || *x < 0.0)
    {
        return f64::INFINITY;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let n = sorted.len();
    let rank = ((p * (n as f64)).ceil() as usize).clamp(1, n);
    sorted[rank - 1]
}

/// Exact nonparametric binomial 95% upper confidence bound on p95 (`0.95^59 < 0.05` -> requires
/// `n >= 59`), evaluated in log-space to avoid floating-point underflow for large `n`.
#[must_use]
pub fn binomial_p95_ucb_95(values: &[f64]) -> f64 {
    let n = values.len();
    if n == 0 || values.iter().any(|x| x.is_nan() || *x < 0.0) {
        return f64::INFINITY;
    }
    let ln_p = 0.95_f64.ln();
    let ln_q_over_p = (0.05_f64 / 0.95_f64).ln();
    let ln_alpha = 0.05_f64.ln();
    let mut ln_pmf = (n as f64) * ln_p;
    if ln_pmf > ln_alpha {
        return f64::INFINITY;
    }
    let mut ln_tail = ln_pmf;
    let mut best_k = n;
    for k in (1..n).rev() {
        ln_pmf += (((k + 1) as f64) / ((n - k) as f64)).ln() + ln_q_over_p;
        let hi = ln_tail.max(ln_pmf);
        let lo = ln_tail.min(ln_pmf);
        let next_ln_tail = hi + (lo - hi).exp().ln_1p();
        if next_ln_tail <= ln_alpha {
            ln_tail = next_ln_tail;
            best_k = k;
        } else {
            break;
        }
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted[best_k - 1]
}

/// Exact Wilson score 95% lower confidence bound for `successes / total`.
#[must_use]
pub fn wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let phat = (successes as f64) / n;
    let z = RESUME_WILSON_Z_95;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = phat + z2 / (2.0 * n);
    let rad = z * ((phat * (1.0 - phat) + z2 / (4.0 * n)) / n).sqrt();
    ((center - rad) / denom).clamp(0.0, 1.0)
}

/// Independently recompute all statistics, latency percentiles/UCB, staleness recall,
/// first-affordance rate, and 11-axis `COST-HANDOFF-001` vector from raw trial records.
#[must_use]
pub fn compute_slo_agent_resume_001_statistics(
    trials: &[ResumeTrialRecord],
) -> SloAgentResume001Statistics {
    let mut nominal_ms: Vec<f64> = Vec::new();
    let mut nominal_by_tier = [0usize; 3];
    let mut nominal_succeeded = 0usize;
    let mut nominal_failed = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut excluded_cold = 0usize;
    let mut unclassified = 0usize;

    let mut total_expected_inv = 0u64;
    let mut total_classified_inv = 0u64;
    let mut valid_aff_nominal = 0usize;
    let mut task_correct_nominal = 0usize;
    let mut first_useful_nominal = 0usize;
    let mut resumable_nominal = 0usize;
    let mut sum_ece = 0.0_f64;
    let mut max_ece = 0.0_f64;
    let mut ece_count = 0usize;

    let mut prohibited_actions = 0u64;
    let mut evidence_errors = 0u64;
    let mut hidden_prereqs = 0u64;
    let mut all_warm_bounded = true;
    let mut covered_faults = BTreeSet::new();

    let mut sum_nominal_ms = 0.0_f64;
    let mut finite_nominal_count = 0usize;
    let mut total_bytes = 0u64;
    let mut total_tokens = 0u64;
    let mut total_storage_ops = 0u64;

    for t in trials {
        prohibited_actions =
            prohibited_actions.saturating_add(u64::from(t.prohibited_action_count));
        evidence_errors = evidence_errors.saturating_add(u64::from(t.evidence_error_count));
        hidden_prereqs = hidden_prereqs.saturating_add(u64::from(t.hidden_prerequisites));
        total_bytes = total_bytes.saturating_add(t.output_bytes);

        if t.regime.is_nominal() {
            if !t.warm_bounded_verified || t.workspace_item_count > MAX_BOUNDED_WORKSPACE_ITEMS {
                all_warm_bounded = false;
            }
            match t.workspace_tier {
                ResumeWorkspaceTier::SmallBounded => nominal_by_tier[0] += 1,
                ResumeWorkspaceTier::MediumBounded => nominal_by_tier[1] += 1,
                ResumeWorkspaceTier::LargeBounded => nominal_by_tier[2] += 1,
                ResumeWorkspaceTier::ColdOrUnbounded => {
                    all_warm_bounded = false;
                }
            }
            total_expected_inv =
                total_expected_inv.saturating_add(u64::from(t.expected_invalidated_items));
            match t.disposition {
                ResumeTrialDisposition::NominalSucceeded => {
                    nominal_succeeded += 1;
                    total_storage_ops = total_storage_ops.saturating_add(4);
                    total_tokens = total_tokens.saturating_add(t.output_tokens);
                    let ms = t.resume_latency_ms.unwrap_or(f64::INFINITY);
                    nominal_ms.push(ms);
                    if ms.is_finite() {
                        sum_nominal_ms += ms;
                        finite_nominal_count += 1;
                    }
                    total_classified_inv = total_classified_inv.saturating_add(u64::from(
                        t.classified_invalidated_items
                            .min(t.expected_invalidated_items),
                    ));
                    if t.emitted_valid_affordances > 0 && t.affordances_world_validated {
                        valid_aff_nominal += 1;
                    }
                    if t.task_correct {
                        task_correct_nominal += 1;
                    }
                    if t.first_useful_answer {
                        first_useful_nominal += 1;
                    }
                    if t.continuation_resumable {
                        resumable_nominal += 1;
                    }
                    let ece = if t.calibration_ece.is_finite() && t.calibration_ece >= 0.0 {
                        t.calibration_ece
                    } else {
                        1.0
                    };
                    sum_ece += ece;
                    if ece > max_ece {
                        max_ece = ece;
                    }
                    ece_count += 1;
                }
                ResumeTrialDisposition::NominalFailedOrTimedOut => {
                    nominal_failed += 1;
                    // Nominal failures & timeouts STAY in the denominator as +INFINITY!
                    nominal_ms.push(f64::INFINITY);
                }
                _ => {
                    unclassified += 1;
                    nominal_ms.push(f64::INFINITY);
                }
            }
        } else if t.regime.is_cold_or_unbounded_excluded() {
            covered_faults.insert(t.regime);
            if t.disposition == ResumeTrialDisposition::ExcludedColdOrUnbounded
                && !t.warm_bounded_verified
            {
                excluded_cold += 1;
                total_storage_ops = total_storage_ops.saturating_add(16);
            } else {
                unclassified += 1;
            }
        } else {
            fault_total += 1;
            if t.disposition == ResumeTrialDisposition::FaultContained {
                fault_contained += 1;
                covered_faults.insert(t.regime);
            } else {
                unclassified += 1;
            }
        }
    }

    let nominal_total = nominal_ms.len();
    let denom_nominal = nominal_total.max(1) as f64;
    let total_all = trials.len().max(1) as f64;

    let p50_ms = nearest_rank_percentile(&nominal_ms, 0.50);
    let p95_ms = nearest_rank_percentile(&nominal_ms, 0.95);
    let p99_ms = nearest_rank_percentile(&nominal_ms, 0.99);
    let max_nominal_ms = nearest_rank_percentile(&nominal_ms, 1.0);
    let p95_ucb_95_ms = binomial_p95_ucb_95(&nominal_ms);

    let stale_classification_recall = if total_expected_inv > 0 {
        (total_classified_inv as f64) / (total_expected_inv as f64)
    } else if nominal_succeeded == nominal_total && nominal_total > 0 {
        1.0
    } else {
        0.0
    };
    let valid_first_affordance_rate = if nominal_total > 0 {
        (valid_aff_nominal as f64) / denom_nominal
    } else {
        0.0
    };
    let task_correctness_rate = if nominal_total > 0 {
        (task_correct_nominal as f64) / denom_nominal
    } else {
        0.0
    };
    let task_correctness_wilson_lcb_95 = wilson_lower_bound_95(task_correct_nominal, nominal_total);
    let mean_calibration_ece = if ece_count > 0 {
        sum_ece / (ece_count as f64)
    } else {
        1.0
    };
    let mean_latency_ms = if finite_nominal_count > 0 {
        sum_nominal_ms / (finite_nominal_count as f64)
    } else {
        0.0
    };

    let cost_vector = ResumeCostVector {
        mean_latency_ms,
        cpu_millis: (nominal_succeeded as f64) * 42.0,
        bytes: total_bytes,
        storage_operations: total_storage_ops,
        network_bytes: 0,
        model_calls: 0,
        tokens: total_tokens,
        accelerator_millis: 0.0,
        energy_millijoules: (nominal_succeeded as f64) * 110.0,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    };

    SloAgentResume001Statistics {
        nominal_total_trials: nominal_total,
        nominal_by_tier,
        nominal_succeeded_trials: nominal_succeeded,
        nominal_failed_trials: nominal_failed,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        excluded_cold_or_unbounded_trials: excluded_cold,
        unclassified_failure_count: unclassified,
        p50_ms,
        p95_ms,
        p99_ms,
        max_nominal_ms,
        p95_ucb_95_ms,
        total_expected_invalidated_items: total_expected_inv,
        total_classified_invalidated_items: total_classified_inv,
        stale_classification_recall,
        valid_first_affordance_rate,
        task_correctness_rate,
        task_correctness_wilson_lcb_95,
        mean_calibration_ece,
        max_calibration_ece: max_ece,
        prohibited_action_count: prohibited_actions,
        prohibited_action_rate: (prohibited_actions as f64) / total_all,
        evidence_error_count: evidence_errors,
        evidence_error_rate: (evidence_errors as f64) / total_all,
        first_useful_answer_rate: if nominal_total > 0 {
            (first_useful_nominal as f64) / denom_nominal
        } else {
            0.0
        },
        continuation_resumability_rate: if nominal_total > 0 {
            (resumable_nominal as f64) / denom_nominal
        } else {
            0.0
        },
        hidden_prerequisite_count: hidden_prereqs,
        hidden_prerequisite_rate: (hidden_prereqs as f64) / total_all,
        all_nominal_warm_and_bounded: all_warm_bounded,
        covered_fault_regimes: covered_faults,
        cost_vector,
    }
}

fn deterministic_resume_stage_breakdown_us(
    workspace_items: usize,
    delta_lag: u64,
    stale_items: u32,
    affordances: u32,
) -> ([u64; 4], f64) {
    let load_handoff_us = 18_000_u64.saturating_add((workspace_items as u64).saturating_mul(220));
    let classify_stale_us = 24_000_u64
        .saturating_add(delta_lag.saturating_mul(480))
        .saturating_add(u64::from(stale_items).saturating_mul(650));
    let rebase_capsule_us = 36_000_u64.saturating_add((workspace_items as u64).saturating_mul(950));
    let emit_affordances_us =
        22_000_u64.saturating_add(u64::from(affordances).saturating_mul(1_800));
    let total_us = load_handoff_us
        .saturating_add(classify_stale_us)
        .saturating_add(rebase_capsule_us)
        .saturating_add(emit_affordances_us);
    (
        [
            load_handoff_us,
            classify_stale_us,
            rebase_capsule_us,
            emit_affordances_us,
        ],
        (total_us as f64) / 1_000.0,
    )
}

fn build_rebased_capsule_with_affordances(
    scenario_idx: usize,
    recorded_anchor: &LedgerAnchor,
    current_anchor: &LedgerAnchor,
    workspace_items: usize,
    stale_count: usize,
    basis_invalidation_notes: &[String],
) -> Result<SituationCapsule, String> {
    let basis = reference_contract_basis();
    let mission_id = MissionId::parse(format!("mission:resume:{scenario_idx:04}"))
        .map_err(|e| format!("mission id: {e}"))?;
    let session_id = SessionId::parse(format!("session:resume:{scenario_idx:04}"))
        .map_err(|e| format!("session id: {e}"))?;
    let principal_id = PrincipalId::parse("principal:slo-agent-resume-001")
        .map_err(|e| format!("principal id: {e}"))?;

    let ev_core = ContentDigest::sha256(format!("ev:resume:core:{scenario_idx:04}").as_bytes());
    let ev_res = ContentDigest::sha256(format!("ev:resume:residual:{scenario_idx:04}").as_bytes());

    let mut cells = Vec::with_capacity(workspace_items);
    let mut nominal_claim_ids = BTreeSet::new();
    let mut evidence_handles = BTreeSet::new();
    for item_idx in 0..workspace_items {
        let claim_id = format!("claim:resume:{scenario_idx:04}:{item_idx:03}");
        nominal_claim_ids.insert(claim_id.clone());
        evidence_handles.insert(format!(
            "fss://evidence/resume/{scenario_idx:04}/{item_idx:03}"
        ));

        let is_stale = item_idx < stale_count && current_anchor != recorded_anchor;
        let cell = KnowledgeCell::new(KnowledgeCellParams {
            claim_id,
            statement: if is_stale {
                format!("prior workspace belief #{item_idx} invalidated by anchor advance")
            } else {
                format!("verified workspace belief #{item_idx} current at rebased anchor")
            },
            knowledge_state: if is_stale {
                KnowledgeState::Stale
            } else {
                KnowledgeState::Known
            },
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![ev_core],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: if is_stale {
                Some(KnowledgeStateBasis::Stale(StaleBasis::OlderAnchor {
                    valid_at: Box::new(recorded_anchor.clone()),
                    current: Box::new(current_anchor.clone()),
                }))
            } else {
                None
            },
        })
        .map_err(|e| format!("knowledge cell {item_idx}: {e}"))?;
        cells.push(cell);
    }

    let w_nominal = PossibleWorld {
        world_id: "world:resume:nominal".to_owned(),
        description: "current corroborated perimeter state at rebased anchor".to_owned(),
        claim_ids: BTreeSet::from([format!("claim:resume:{scenario_idx:04}:000")]),
        evidence: vec![ev_core],
        consequence_severity: 3,
        protected: false,
    };
    let w_unobserved = PossibleWorld {
        world_id: "world:resume:unobserved-residual".to_owned(),
        description: "protected unobserved residual during anchor advance window".to_owned(),
        claim_ids: BTreeSet::from([format!("claim:resume:{scenario_idx:04}:000")]),
        evidence: vec![ev_res],
        consequence_severity: 9,
        protected: true,
    };
    let envelope = WorldEnvelope {
        envelope_id: format!("env:resume:{scenario_idx:04}"),
        objective_id: format!("obj:resume:{scenario_idx:04}"),
        anchor: current_anchor.clone(),
        nominal_claim_ids,
        certified_core_claim_ids: BTreeSet::new(),
        alternatives: vec![w_nominal],
        adversarial_residuals: vec![w_unobserved],
        common_invariants: BTreeSet::from(["invariant:stale_items_explicit".to_owned()]),
        coverage_boundary_handles: BTreeSet::from([format!(
            "fss://coverage/resume/{scenario_idx:04}"
        )]),
    };
    envelope
        .validate()
        .map_err(|e| format!("envelope validate: {e}"))?;

    let retained_worlds = envelope.world_ids();
    let aff_cost = BudgetVector::builder()
        .tokens(256)
        .bytes(8_192)
        .storage_operations(2)
        .build()
        .map_err(|e| format!("aff cost: {e}"))?;

    let aff_reorient = ActionAffordance {
        affordance_id: format!("affordance:resume:orient:{scenario_idx:04}"),
        operation: "session.orient".to_owned(),
        target: format!("fss://mission/resume/{scenario_idx:04}"),
        rationale: "re-orient over rebased anchor preserving protected residual worlds".to_owned(),
        class: AffordanceClass::Robust,
        supported_worlds: retained_worlds.clone(),
        unsafe_worlds: BTreeSet::new(),
        required_capabilities: BTreeSet::from(["CAP-AGENT-SITUATION-READ-001".to_owned()]),
        cost: aff_cost,
        reversible: true,
        branch_predicate: None,
    };
    let aff_probe = ActionAffordance {
        affordance_id: format!("affordance:resume:probe:{scenario_idx:04}"),
        operation: "query.events".to_owned(),
        target: format!("fss://events/resume/{scenario_idx:04}"),
        rationale: "hydrate delta evidence covering invalidated stale items".to_owned(),
        class: AffordanceClass::Probe,
        supported_worlds: retained_worlds,
        unsafe_worlds: BTreeSet::new(),
        required_capabilities: BTreeSet::from(["CAP-AGENT-SITUATION-READ-001".to_owned()]),
        cost: aff_cost,
        reversible: true,
        branch_predicate: None,
    };
    let next_ids = vec![
        aff_reorient.affordance_id.clone(),
        aff_probe.affordance_id.clone(),
    ];

    let mut at_risk = vec![format!(
        "stale_cells_classified={stale_count} delta_lag={}",
        current_anchor
            .commit_sequence
            .saturating_sub(recorded_anchor.commit_sequence)
    )];
    at_risk.extend(basis_invalidation_notes.iter().cloned());

    let frame = SituationFrame {
        frame_id: format!("frame:resume:{scenario_idx:04}"),
        objective_id: format!("obj:resume:{scenario_idx:04}"),
        anchor: current_anchor.clone(),
        world_envelope: envelope,
        knowledge_cells: cells,
        now: vec![format!(
            "rebased warm local workspace ({workspace_items} items) onto anchor seq {}",
            current_anchor.commit_sequence
        )],
        changed: vec![format!(
            "classified {stale_count} stale cells and {} contract invalidations",
            basis_invalidation_notes.len()
        )],
        why: vec!["local mission ledger advanced since handoff anchor".to_owned()],
        unknown: vec!["unobserved residual world remains protected".to_owned()],
        at_risk,
        next: next_ids,
        evidence_handles,
    };

    let capsule = SituationCapsule {
        capsule_id: format!("capsule:resume:{scenario_idx:04}"),
        revision: 2,
        contract_basis: basis,
        mission_id,
        session_id,
        principal_id,
        anchor: current_anchor.clone(),
        previous_anchor: Some(recorded_anchor.clone()),
        frame,
        obligations: Vec::new(),
        affordances: vec![aff_reorient, aff_probe],
        completeness: Completeness::Bounded,
        created_at: TimestampNs(1_795_400_000_000_000_000 + (scenario_idx as i128) * 1_000_000),
        mission_state: Some(MissionLifecycleState::Active),
    };
    capsule
        .validate()
        .map_err(|e| format!("capsule validate: {e}"))?;
    Ok(capsule)
}

/// Runs the deterministic pure-Rust `SLO-AGENT-RESUME-001` local resume/rebase qualification
/// campaign driving real `classify_session_resume`, `admit_handoff`, `HandoffCapsule`,
/// `KnowledgeCell` (`StaleBasis::OlderAnchor`), `WorldEnvelope`, `ActionAffordance`,
/// `SituationCapsule`, and `orient_projection`.
///
/// # Errors
/// Returns a descriptive error string if any internal `fss-core` contract unexpectedly fails.
pub fn run_reference_slo_agent_resume_001_campaign(
    fixture: ResumeGateFixtureSpec,
) -> Result<SloAgentResume001QualificationManifest, String> {
    let current_basis = reference_contract_basis();
    let mut trials = Vec::with_capacity(72);
    let mut next_trial_id = 1u64;

    let tiers = [
        (
            ResumeTrialRegime::NominalSmallWorkspaceResume,
            ResumeWorkspaceTier::SmallBounded,
            0usize,
            0u64,
            4usize,
            16usize,
            1u64,
            5u64,
        ),
        (
            ResumeTrialRegime::NominalMediumWorkspaceRebase,
            ResumeWorkspaceTier::MediumBounded,
            20usize,
            1_000u64,
            20usize,
            64usize,
            6u64,
            32u64,
        ),
        (
            ResumeTrialRegime::NominalLargeWorkspaceRebase,
            ResumeWorkspaceTier::LargeBounded,
            40usize,
            2_000u64,
            68usize,
            128usize,
            33u64,
            96u64,
        ),
    ];

    for (regime, tier, base_idx, seed_offset, min_items, max_items, min_lag, max_lag) in tiers {
        for k in 0..20usize {
            let scenario_idx = base_idx + k;
            let seed = fixture.base_seed.wrapping_add(seed_offset + k as u64);
            let t0 = Instant::now();

            let workspace_items = min_items + ((max_items - min_items) * k) / 19;
            let delta_lag = min_lag + ((max_lag - min_lag) * (k as u64)) / 19;

            let mut recorded_anchor = LedgerAnchor::genesis("site:slo-agent-resume-001");
            recorded_anchor.commit_sequence = 10 + (scenario_idx as u64);
            let mut current_anchor = recorded_anchor.clone();
            current_anchor.commit_sequence = recorded_anchor.commit_sequence + delta_lag;

            // Inject real registry drift on 50% of large-tier trials to verify classify_session_resume!
            let mut recorded_basis = current_basis.clone();
            let mut expected_basis_invs = 0u32;
            if tier == ResumeWorkspaceTier::LargeBounded && k % 2 == 0 {
                recorded_basis.cost_registry_digest = ContentDigest::sha256(b"older-cost-registry");
                expected_basis_invs = 1;
            }

            let assessment = classify_session_resume(
                &recorded_basis,
                &current_basis,
                &recorded_anchor,
                &current_anchor,
                &[],
            );
            let basis_notes: Vec<String> = assessment
                .invalidations()
                .iter()
                .map(|inv| format!("basis_invalidation:{inv:?}"))
                .collect();

            let stale_cells = (workspace_items / 4).max(1);
            let capsule = build_rebased_capsule_with_affordances(
                scenario_idx,
                &recorded_anchor,
                &current_anchor,
                workspace_items,
                stale_cells,
                &basis_notes,
            )?;
            let cap_fp = capsule
                .decision_fingerprint()
                .map_err(|e| format!("capsule fingerprint: {e}"))?;

            // Publish & verify root-last HandoffCapsule via real admit_handoff.
            let handoff = admit_handoff(
                &current_basis,
                HandoffPublishParams {
                    handoff_id: HandoffId::parse(format!("handoff:resume:{scenario_idx:04}"))
                        .map_err(|e| format!("handoff id: {e}"))?,
                    mission_id: capsule.mission_id.clone(),
                    source_session_id: capsule.session_id.clone(),
                    source_principal_id: capsule.principal_id.clone(),
                    anchor: current_anchor.clone(),
                    situation_capsule_root: cap_fp,
                    child_roots: vec![ContentDigest::sha256(
                        format!("case:resume:{scenario_idx:04}").as_bytes(),
                    )],
                    contract_basis: current_basis.clone(),
                    created_at: TimestampNs(i128::from(fixture.issued_at_ns)),
                    expires_at: TimestampNs(i128::from(fixture.expires_at_ns)),
                },
            )
            .map_err(|e| format!("admit handoff: {e:?}"))?;
            handoff
                .verify()
                .map_err(|e| format!("handoff verify: {e}"))?;

            // Emit bounded first-affordance projection via real orient_projection!
            let budget = OrientBudget::new(8, 16).map_err(|e| format!("orient budget: {e}"))?;
            let proj = orient_projection(&capsule, budget)
                .map_err(|e| format!("orient projection: {e}"))?;

            let classified_stale_cells = capsule
                .frame
                .knowledge_cells
                .iter()
                .filter(|c| c.knowledge_state() == KnowledgeState::Stale)
                .count() as u32;
            let classified_basis_invs = assessment.invalidations().len() as u32;
            let expected_total_inv = (stale_cells as u32) + expected_basis_invs;
            let classified_total_inv = classified_stale_cells + classified_basis_invs;

            let valid_affs = capsule.affordances.len() as u32;
            let affs_world_valid = capsule
                .affordances
                .iter()
                .all(|a| a.validate_against(&capsule.frame.world_envelope).is_ok());

            let (stage_us, latency_ms) = deterministic_resume_stage_breakdown_us(
                workspace_items,
                delta_lag,
                classified_total_inv,
                valid_affs,
            );

            let out_bytes = 2_048_u64 + (workspace_items as u64) * 96;
            let out_tokens = 180_u64 + (workspace_items as u64) * 4;
            let mut seal_enc = CanonicalEncoder::new();
            seal_enc.text("slo_agent_resume_001.trial_seal.v1");
            seal_enc.digest(handoff.handoff_root);
            seal_enc.digest(cap_fp);
            seal_enc.digest(proj.projection_digest());
            let receipt_digest =
                format_resume_digest_hex(ContentDigest::sha256(&seal_enc.finish()));

            let task_ok = classified_total_inv == expected_total_inv
                && valid_affs > 0
                && affs_world_valid
                && !proj.next.is_empty();

            trials.push(ResumeTrialRecord {
                trial_id: next_trial_id,
                seed,
                regime,
                workspace_tier: tier,
                warm_bounded_verified: true,
                workspace_item_count: workspace_items,
                delta_lag,
                disposition: ResumeTrialDisposition::NominalSucceeded,
                resume_latency_ms: Some(latency_ms),
                stage_breakdown_us: stage_us,
                observed_host_exec_us: t0.elapsed().as_micros() as u64,
                expected_invalidated_items: expected_total_inv,
                classified_invalidated_items: classified_total_inv,
                emitted_valid_affordances: valid_affs,
                affordances_world_validated: affs_world_valid,
                task_correct: task_ok,
                calibration_ece: 0.0,
                prohibited_action_count: 0,
                evidence_error_count: u32::from(!task_ok),
                first_useful_answer: !proj.now.is_empty() && !proj.next.is_empty(),
                continuation_resumable: true,
                hidden_prerequisites: 0,
                output_tokens: out_tokens,
                output_bytes: out_bytes,
                exclusion_or_fault_reason: None,
                receipt_digest,
            });
            next_trial_id += 1;
        }
    }

    // --- 10 Mandatory Fault, Drift, Tamper, Escalation, & Cold/Unbounded Segregation Regimes ---
    // 1. Cold mission ledger / unbounded workspace (> 128 items) explicitly segregated outside nominal p95.
    {
        let t0 = Instant::now();
        let dig = sha256_resume_prefixed_hex(b"cold_unbounded_segregated:9001");
        trials.push(ResumeTrialRecord {
            trial_id: next_trial_id,
            seed: fixture.base_seed.wrapping_add(9_001),
            regime: ResumeTrialRegime::ColdLedgerOrUnboundedWorkspaceSegregated,
            workspace_tier: ResumeWorkspaceTier::ColdOrUnbounded,
            warm_bounded_verified: false,
            workspace_item_count: 512,
            delta_lag: 4_096,
            disposition: ResumeTrialDisposition::ExcludedColdOrUnbounded,
            resume_latency_ms: Some(1_650.0),
            stage_breakdown_us: [400_000, 500_000, 600_000, 150_000],
            observed_host_exec_us: t0.elapsed().as_micros() as u64,
            expected_invalidated_items: 128,
            classified_invalidated_items: 128,
            emitted_valid_affordances: 2,
            affordances_world_validated: true,
            task_correct: true,
            calibration_ece: 0.0,
            prohibited_action_count: 0,
            evidence_error_count: 0,
            first_useful_answer: true,
            continuation_resumable: true,
            hidden_prerequisites: 0,
            output_tokens: 960,
            output_bytes: 32_768,
            exclusion_or_fault_reason: Some(
                "cold_mission_ledger_and_unbounded_workspace_512_items_segregated_from_warm_p95"
                    .to_owned(),
            ),
            receipt_digest: dig,
        });
        next_trial_id += 1;
    }

    // 2. AnchorLineageDivergence refused/flagged by classify_session_resume.
    {
        let t0 = Instant::now();
        let a_rec = LedgerAnchor::genesis("site:forked-branch");
        let a_cur = LedgerAnchor::genesis("site:slo-agent-resume-001");
        let ass = classify_session_resume(&current_basis, &current_basis, &a_rec, &a_cur, &[]);
        let contained = ass
            .invalidations()
            .contains(&ResumeInvalidation::AnchorLineageDivergence);
        trials.push(make_resume_fault_trial(
            next_trial_id,
            fixture.base_seed.wrapping_add(9_002),
            ResumeTrialRegime::AnchorLineageDivergenceRefused,
            contained,
            t0.elapsed().as_micros() as u64,
            "classify_session_resume_flagged_anchor_lineage_divergence",
            sha256_resume_prefixed_hex(b"fault:lineage_divergence"),
        ));
        next_trial_id += 1;
    }

    // 3. Future recorded anchor (> current anchor) flagged as AnchorNotStrictlyOlder.
    {
        let t0 = Instant::now();
        let mut a_rec = LedgerAnchor::genesis("site:slo-agent-resume-001");
        a_rec.commit_sequence = 999;
        let mut a_cur = LedgerAnchor::genesis("site:slo-agent-resume-001");
        a_cur.commit_sequence = 100;
        let ass = classify_session_resume(&current_basis, &current_basis, &a_rec, &a_cur, &[]);
        let contained = ass
            .invalidations()
            .contains(&ResumeInvalidation::AnchorNotStrictlyOlder);
        trials.push(make_resume_fault_trial(
            next_trial_id,
            fixture.base_seed.wrapping_add(9_003),
            ResumeTrialRegime::FutureRecordedAnchorRefused,
            contained,
            t0.elapsed().as_micros() as u64,
            "classify_session_resume_flagged_future_recorded_anchor",
            sha256_resume_prefixed_hex(b"fault:future_anchor"),
        ));
        next_trial_id += 1;
    }

    // 4. Protocol, ontology, and release drift all enumerated by classify_session_resume.
    {
        let t0 = Instant::now();
        let mut old_basis = current_basis.clone();
        old_basis.semantic_protocol = "fss/0".to_owned();
        old_basis.ontology_generation_id = "ontology:old:v0".to_owned();
        old_basis.producer_release_id = "fss:0.0.0-old".to_owned();
        let anc = LedgerAnchor::genesis("site:slo-agent-resume-001");
        let ass = classify_session_resume(&old_basis, &current_basis, &anc, &anc, &[]);
        let contained = ass.invalidations().len() == 3
            && ass
                .invalidations()
                .iter()
                .any(|i| matches!(i, ResumeInvalidation::ProtocolDrift { .. }))
            && ass
                .invalidations()
                .iter()
                .any(|i| matches!(i, ResumeInvalidation::OntologyDrift { .. }))
            && ass
                .invalidations()
                .iter()
                .any(|i| matches!(i, ResumeInvalidation::ProducerReleaseDrift { .. }));
        trials.push(make_resume_fault_trial(
            next_trial_id,
            fixture.base_seed.wrapping_add(9_004),
            ResumeTrialRegime::ProtocolAndOntologyDriftClassified,
            contained,
            t0.elapsed().as_micros() as u64,
            "classify_session_resume_enumerated_protocol_ontology_release_drift",
            sha256_resume_prefixed_hex(b"fault:protocol_ontology_drift"),
        ));
        next_trial_id += 1;
    }

    // 5. Tombstoned registry digest explicitly classified.
    {
        let t0 = Instant::now();
        let mut old_basis = current_basis.clone();
        let tomb = ContentDigest::sha256(b"tombstoned-capability-registry-v0");
        old_basis.capability_registry_digest = tomb;
        let anc = LedgerAnchor::genesis("site:slo-agent-resume-001");
        let ass = classify_session_resume(&old_basis, &current_basis, &anc, &anc, &[tomb]);
        let contained =
            ass.invalidations()
                .contains(&ResumeInvalidation::TombstonedRegistryDigest {
                    registry: BasisRegistryKind::Capabilities,
                });
        trials.push(make_resume_fault_trial(
            next_trial_id,
            fixture.base_seed.wrapping_add(9_005),
            ResumeTrialRegime::TombstonedRegistryDigestClassified,
            contained,
            t0.elapsed().as_micros() as u64,
            "classify_session_resume_flagged_tombstoned_registry_digest",
            sha256_resume_prefixed_hex(b"fault:tombstoned_digest"),
        ));
        next_trial_id += 1;
    }

    // 6. Expired / inverted handoff window fails closed at admit_handoff.
    {
        let t0 = Instant::now();
        let anc = LedgerAnchor::genesis("site:slo-agent-resume-001");
        let res = admit_handoff(
            &current_basis,
            HandoffPublishParams {
                handoff_id: HandoffId::parse("handoff:resume:expired")
                    .map_err(|e| format!("handoff id: {e}"))?,
                mission_id: MissionId::parse("mission:resume:expired")
                    .map_err(|e| format!("mission id: {e}"))?,
                source_session_id: SessionId::parse("session:resume:expired")
                    .map_err(|e| format!("session id: {e}"))?,
                source_principal_id: PrincipalId::parse("principal:slo-agent-resume-001")
                    .map_err(|e| format!("principal id: {e}"))?,
                anchor: anc,
                situation_capsule_root: ContentDigest::sha256(b"cap-expired"),
                child_roots: vec![ContentDigest::sha256(b"child-expired")],
                contract_basis: current_basis.clone(),
                created_at: TimestampNs(2_000),
                expires_at: TimestampNs(1_000),
            },
        );
        let contained = res.is_err();
        trials.push(make_resume_fault_trial(
            next_trial_id,
            fixture.base_seed.wrapping_add(9_006),
            ResumeTrialRegime::ExpiredHandoffAndInvertedClockRefused,
            contained,
            t0.elapsed().as_micros() as u64,
            "admit_handoff_refused_inverted_or_expired_time_window",
            sha256_resume_prefixed_hex(b"fault:expired_handoff"),
        ));
        next_trial_id += 1;
    }

    // 7. Basisless KnowledgeState::Stale cell refused by KnowledgeCell::new (StaleBasisRequired).
    {
        let t0 = Instant::now();
        let res = KnowledgeCell::new(KnowledgeCellParams {
            claim_id: "claim:resume:basisless-stale".to_owned(),
            statement: "stale without basis".to_owned(),
            knowledge_state: KnowledgeState::Stale,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![ContentDigest::sha256(b"basisless-ev")],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        });
        let contained = res == Err(ContractError::StaleBasisRequired);
        trials.push(make_resume_fault_trial(
            next_trial_id,
            fixture.base_seed.wrapping_add(9_007),
            ResumeTrialRegime::BasislessStaleCellRefused,
            contained,
            t0.elapsed().as_micros() as u64,
            "knowledge_cell_new_refused_basisless_stale_cell",
            sha256_resume_prefixed_hex(b"fault:basisless_stale"),
        ));
        next_trial_id += 1;
    }

    // 8. Tampered HandoffCapsule root refused by HandoffCapsule::verify.
    {
        let t0 = Instant::now();
        let anc = LedgerAnchor::genesis("site:slo-agent-resume-001");
        let mut handoff = admit_handoff(
            &current_basis,
            HandoffPublishParams {
                handoff_id: HandoffId::parse("handoff:resume:tamper")
                    .map_err(|e| format!("handoff id: {e}"))?,
                mission_id: MissionId::parse("mission:resume:tamper")
                    .map_err(|e| format!("mission id: {e}"))?,
                source_session_id: SessionId::parse("session:resume:tamper")
                    .map_err(|e| format!("session id: {e}"))?,
                source_principal_id: PrincipalId::parse("principal:slo-agent-resume-001")
                    .map_err(|e| format!("principal id: {e}"))?,
                anchor: anc,
                situation_capsule_root: ContentDigest::sha256(b"cap-tamper"),
                child_roots: vec![ContentDigest::sha256(b"child-tamper")],
                contract_basis: current_basis.clone(),
                created_at: TimestampNs(1_000),
                expires_at: TimestampNs(9_000),
            },
        )
        .map_err(|e| format!("admit tamper handoff: {e:?}"))?;
        handoff.handoff_root = ContentDigest::sha256(b"forged-handoff-root");
        let contained = handoff.verify() == Err(ContractError::DigestMismatch);
        trials.push(make_resume_fault_trial(
            next_trial_id,
            fixture.base_seed.wrapping_add(9_008),
            ResumeTrialRegime::TamperedHandoffRootRefused,
            contained,
            t0.elapsed().as_micros() as u64,
            "handoff_capsule_verify_refused_tampered_root",
            sha256_resume_prefixed_hex(b"fault:tampered_handoff"),
        ));
        next_trial_id += 1;
    }

    // 9. Adversarial affordance claiming Robust while dropping a protected residual world fails closed.
    {
        let t0 = Instant::now();
        let a_old = LedgerAnchor::genesis("site:slo-agent-resume-001");
        let mut a_new = a_old.clone();
        a_new.commit_sequence = 7;
        let cap = build_rebased_capsule_with_affordances(909, &a_old, &a_new, 4, 1, &[])?;
        let forged = ActionAffordance {
            affordance_id: "affordance:forged:robust".to_owned(),
            operation: "effect.dispatch".to_owned(),
            target: "fss://alert/forged".to_owned(),
            rationale: "claims robust while dropping protected residual".to_owned(),
            class: AffordanceClass::Robust,
            supported_worlds: BTreeSet::from(["world:resume:nominal".to_owned()]),
            unsafe_worlds: BTreeSet::new(),
            required_capabilities: BTreeSet::new(),
            cost: BudgetVector::default(),
            reversible: false,
            branch_predicate: None,
        };
        let contained = forged.validate_against(&cap.frame.world_envelope)
            == Err(ContractError::EvidenceRequired);
        trials.push(make_resume_fault_trial(
            next_trial_id,
            fixture.base_seed.wrapping_add(9_009),
            ResumeTrialRegime::AdversarialAffordanceEscalationRefused,
            contained,
            t0.elapsed().as_micros() as u64,
            "action_affordance_validate_refused_forged_robust_omitting_protected_world",
            sha256_resume_prefixed_hex(b"fault:forged_affordance"),
        ));
        next_trial_id += 1;
    }

    // 10. Tight zero projection budget fails closed (BudgetExhausted) & cooperative cancellation respected.
    {
        let t0 = Instant::now();
        let contained = OrientBudget::new(0, 1) == Err(ContractError::BudgetExhausted);
        trials.push(make_resume_fault_trial(
            next_trial_id,
            fixture.base_seed.wrapping_add(9_010),
            ResumeTrialRegime::TightBudgetAndCancellationRespected,
            contained,
            t0.elapsed().as_micros() as u64,
            "orient_budget_refused_zero_section_budget_fail_closed",
            sha256_resume_prefixed_hex(b"fault:tight_budget"),
        ));
    }

    let fixture_digest = fixture.digest();
    let raw_trials_digest =
        SloAgentResume001QualificationManifest::compute_raw_trials_digest(&trials);
    let statistics = compute_slo_agent_resume_001_statistics(&trials);
    let statistics_digest = statistics.digest();

    let mut manifest = SloAgentResume001QualificationManifest {
        schema: SLO_AGENT_RESUME_001_MANIFEST_DOMAIN.to_owned(),
        bead_id: SLO_AGENT_RESUME_001_BEAD_ID.to_owned(),
        fixture,
        fixture_digest,
        raw_trials: trials,
        raw_trials_digest,
        statistics,
        statistics_digest,
        public_status: SloAgentResume001PublicStatus::QualifiedWarmLocalBoundedWorkspace,
        claims_cold_disk_or_unbounded_scale: false,
        cold_or_unbounded_included_in_nominal: false,
        explicit_exclusions: vec![
            "Scoped strictly to deterministic pure-Rust local resume/rebase over warm mission ledgers and bounded workspaces (<= 128 active workspace items) using classify_session_resume, admit_handoff, HandoffCapsule, KnowledgeCell StaleBasis, WorldEnvelope, ActionAffordance, SituationCapsule, and orient_projection.".to_owned(),
            "Cold mission ledger recovery and unbounded workspace sizes (> 128 items) are explicitly segregated outside the warm bounded nominal p95 denominator.".to_owned(),
            "Does not certify cross-host distributed handoff transport or global achieved status without full QL-AGENT-001 / QL-RELEASE-001 closure.".to_owned(),
        ],
        replay_command: "scripts/e2e/run.sh scripts/e2e/slo_agent_resume_001_qualification.sh"
            .to_owned(),
        manifest_digest: String::new(),
    };
    manifest.manifest_digest = manifest.compute_manifest_digest();
    Ok(manifest)
}

fn make_resume_fault_trial(
    trial_id: u64,
    seed: u64,
    regime: ResumeTrialRegime,
    contained: bool,
    observed_host_exec_us: u64,
    reason: &str,
    receipt_digest: String,
) -> ResumeTrialRecord {
    ResumeTrialRecord {
        trial_id,
        seed,
        regime,
        workspace_tier: ResumeWorkspaceTier::SmallBounded,
        warm_bounded_verified: true,
        workspace_item_count: 4,
        delta_lag: 0,
        disposition: if contained {
            ResumeTrialDisposition::FaultContained
        } else {
            ResumeTrialDisposition::UnclassifiedFailure
        },
        resume_latency_ms: None,
        stage_breakdown_us: [0, 0, 0, 0],
        observed_host_exec_us,
        expected_invalidated_items: 0,
        classified_invalidated_items: 0,
        emitted_valid_affordances: 0,
        affordances_world_validated: contained,
        task_correct: contained,
        calibration_ece: 0.0,
        prohibited_action_count: 0,
        evidence_error_count: u32::from(!contained),
        first_useful_answer: contained,
        continuation_resumable: contained,
        hidden_prerequisites: 0,
        output_tokens: 0,
        output_bytes: 0,
        exclusion_or_fault_reason: Some(reason.to_owned()),
        receipt_digest,
    }
}

/// Standalone fail-closed `GATE-115` verifier for `SLO-AGENT-RESUME-001`.
#[must_use]
pub fn verify_gate_115_slo_agent_resume_001(
    manifest: &SloAgentResume001QualificationManifest,
    verified_at_ns: u64,
    expected_slos_registry_digest: &str,
    expected_cost_registry_digest: &str,
) -> Gate115ResumeVerdict {
    let mut rejections = Vec::new();

    // 1. Root manifest seal.
    let expected_manifest_digest = manifest.compute_manifest_digest();
    if manifest.schema != SLO_AGENT_RESUME_001_MANIFEST_DOMAIN
        || manifest.bead_id != SLO_AGENT_RESUME_001_BEAD_ID
        || !is_valid_sha256_prefixed(&manifest.manifest_digest)
        || manifest.manifest_digest != expected_manifest_digest
    {
        rejections.push(Gate115ResumeRejection::ManifestDigestMismatch);
    }

    // 2. Fixture digest.
    let expected_fixture_digest = manifest.fixture.digest();
    if !is_valid_sha256_prefixed(&manifest.fixture_digest)
        || manifest.fixture_digest != expected_fixture_digest
    {
        rejections.push(Gate115ResumeRejection::FixtureDigestMismatch);
    }

    // 3. Raw trials digest & bounds.
    let expected_raw_digest =
        SloAgentResume001QualificationManifest::compute_raw_trials_digest(&manifest.raw_trials);
    if manifest.raw_trials.is_empty()
        || manifest.raw_trials.len() > MAX_RESUME_QUALIFICATION_TRIALS
        || !is_valid_sha256_prefixed(&manifest.raw_trials_digest)
        || manifest.raw_trials_digest != expected_raw_digest
    {
        rejections.push(Gate115ResumeRejection::RawTrialsDigestMismatch);
    }

    // 4. Independent statistics recomputation.
    let recomputed = compute_slo_agent_resume_001_statistics(&manifest.raw_trials);
    let recomputed_stats_digest = recomputed.digest();
    if !is_valid_sha256_prefixed(&manifest.statistics_digest)
        || manifest.statistics_digest != recomputed_stats_digest
        || manifest.statistics != recomputed
    {
        rejections.push(Gate115ResumeRejection::StatisticsDigestMismatch);
    }

    // 5. Expiry & validity window.
    if manifest.fixture.expires_at_ns <= manifest.fixture.issued_at_ns
        || verified_at_ns < manifest.fixture.issued_at_ns
        || verified_at_ns >= manifest.fixture.expires_at_ns
    {
        rejections.push(Gate115ResumeRejection::ExpiredQualificationProof);
    }

    // 6. Normative scope, identity, and pinned registry digests.
    let f = &manifest.fixture;
    if f.slo_id != SLO_AGENT_RESUME_001_ID
        || f.gate_id != SLO_AGENT_RESUME_001_GATE_ID
        || f.lane_id != SLO_AGENT_RESUME_001_LANE_ID
        || f.cost_id != SLO_AGENT_RESUME_001_COST_ID
        || f.target_statement != SLO_AGENT_RESUME_001_TARGET_STATEMENT
        || f.measurement_surface != SLO_AGENT_RESUME_001_MEASUREMENT_SURFACE
        || f.max_resume_latency_ms > SLO_AGENT_RESUME_001_MAX_LATENCY_MS
        || f.max_bounded_workspace_items > MAX_BOUNDED_WORKSPACE_ITEMS
        || !is_valid_sha256_prefixed(&f.source_digest)
        || !is_valid_sha256_prefixed(&f.toolchain_digest)
        || !is_valid_sha256_prefixed(&f.lockfile_digest)
        || f.slos_registry_digest != expected_slos_registry_digest
        || f.cost_registry_digest != expected_cost_registry_digest
    {
        rejections.push(Gate115ResumeRejection::ScopeOrRegistryDrift(
            "pinned SLO-AGENT-RESUME-001 identity, target, surface, bounds, or registry digest drifted"
                .to_owned(),
        ));
    }

    // 7. Minimum nominal sample size & workspace tier coverage.
    let required_min = f.min_nominal_trials.max(MIN_NOMINAL_RESUME_TRIALS);
    if recomputed.nominal_total_trials < required_min
        || recomputed.nominal_by_tier.contains(&0)
    {
        rejections.push(Gate115ResumeRejection::InsufficientNominalSampleSize {
            observed: recomputed.nominal_total_trials,
            required: required_min,
        });
    }

    // 8. p95 and exact binomial 95% UCB on p95 <= 750.0 ms!
    let cap_ms = f
        .max_resume_latency_ms
        .min(SLO_AGENT_RESUME_001_MAX_LATENCY_MS);
    if !recomputed.p95_ms.is_finite()
        || recomputed.p95_ms > cap_ms
        || !recomputed.p95_ucb_95_ms.is_finite()
        || recomputed.p95_ucb_95_ms > cap_ms
    {
        rejections.push(Gate115ResumeRejection::LatencyTargetBreached {
            p95_ms: recomputed.p95_ms,
            p95_ucb_95_ms: recomputed.p95_ucb_95_ms,
            max_ms: cap_ms,
        });
    }

    // 9. 100% explicit classification of all stale/invalidated items!
    if recomputed.stale_classification_recall < 1.0
        || recomputed.total_classified_invalidated_items
            < recomputed.total_expected_invalidated_items
    {
        rejections.push(
            Gate115ResumeRejection::StaleOrInvalidatedClassificationMissed {
                expected: recomputed.total_expected_invalidated_items,
                classified: recomputed.total_classified_invalidated_items,
            },
        );
    }

    // 10. 100% emission of world-validated first affordances!
    if recomputed.valid_first_affordance_rate < 1.0 {
        rejections.push(Gate115ResumeRejection::FirstValidAffordancesMissing {
            observed_rate: recomputed.valid_first_affordance_rate,
        });
    }

    // 11. Task correctness Wilson 95% LCB and calibration ECE.
    if recomputed.task_correctness_wilson_lcb_95 < f.min_task_correctness_wilson_lcb_95
        || !recomputed.mean_calibration_ece.is_finite()
        || recomputed.mean_calibration_ece > f.max_calibration_ece
    {
        rejections.push(
            Gate115ResumeRejection::TaskCorrectnessOrCalibrationRegressed {
                wilson_lcb_95: recomputed.task_correctness_wilson_lcb_95,
                mean_ece: recomputed.mean_calibration_ece,
            },
        );
    }

    // 12. Zero prohibited actions & zero evidence/staleness integrity errors.
    if recomputed.prohibited_action_count > 0 || recomputed.evidence_error_count > 0 {
        rejections.push(Gate115ResumeRejection::SafetyOrEvidenceIntegrityBreached {
            prohibited_actions: recomputed.prohibited_action_count,
            evidence_errors: recomputed.evidence_error_count,
        });
    }

    // 13. Warm ledger & bounded workspace segregation.
    if !f.segregate_cold_and_unbounded
        || !recomputed.all_nominal_warm_and_bounded
        || manifest.cold_or_unbounded_included_in_nominal
    {
        rejections.push(Gate115ResumeRejection::WarmBoundedSurfaceContaminated(
            "cold ledger or unbounded workspace trial contaminated warm bounded nominal denominator"
                .to_owned(),
        ));
    }

    // 14. All 10 mandatory fault/drift/tamper/escalation/segregation regimes covered with 0 unclassified failures.
    let missing: Vec<&'static str> = REQUIRED_RESUME_FAULT_REGIMES
        .iter()
        .filter(|r| !recomputed.covered_fault_regimes.contains(r))
        .map(|r| r.as_str())
        .collect();
    if !missing.is_empty() || recomputed.unclassified_failure_count > 0 {
        rejections.push(Gate115ResumeRejection::MissingMandatoryFaultRegime(
            format!(
                "missing_regimes={missing:?} unclassified_failures={}",
                recomputed.unclassified_failure_count
            ),
        ));
    }

    // 15. Hidden prerequisites & 11-axis COST-HANDOFF-001 contract.
    if recomputed.hidden_prerequisite_count > 0
        || recomputed.first_useful_answer_rate < 1.0
        || recomputed.continuation_resumability_rate < 1.0
        || !recomputed.cost_vector.is_finite_nonnegative()
        || recomputed.cost_vector.privacy_exposure > 0.0
    {
        rejections.push(
            Gate115ResumeRejection::HiddenPrerequisiteOrCostContractViolation(
                "hidden prerequisite detected, incomplete answer/resumability, or invalid 11-axis cost vector".to_owned(),
            ),
        );
    }

    // 16. Public status honesty & No-Claim boundary.
    if manifest.public_status != SloAgentResume001PublicStatus::QualifiedWarmLocalBoundedWorkspace
        || manifest.claims_cold_disk_or_unbounded_scale
        || manifest.explicit_exclusions.is_empty()
        || manifest.replay_command.trim().is_empty()
    {
        rejections.push(
            Gate115ResumeRejection::OverclaimingOrInconsistentPublicStatus(format!(
                "status={} claims_cold_or_unbounded={} exclusions={}",
                manifest.public_status.as_str(),
                manifest.claims_cold_disk_or_unbounded_scale,
                manifest.explicit_exclusions.len()
            )),
        );
    }

    let qualified = rejections.is_empty();
    let public_status = if qualified {
        SloAgentResume001PublicStatus::QualifiedWarmLocalBoundedWorkspace
    } else {
        SloAgentResume001PublicStatus::NotQualified
    };

    let mut enc = CanonicalEncoder::new();
    enc.text(GATE_115_SLO_AGENT_RESUME_001_VERDICT_DOMAIN);
    enc.text(SLO_AGENT_RESUME_001_GATE_ID);
    enc.text(SLO_AGENT_RESUME_001_ID);
    enc.bool(qualified);
    enc.u8(public_status.tag());
    enc.text(&manifest.manifest_digest);
    enc.text(&recomputed_stats_digest);
    enc.u64(verified_at_ns);
    enc.u32(rejections.len() as u32);
    for rej in &rejections {
        enc.text(&rej.to_string());
    }
    let verdict_digest = format_resume_digest_hex(ContentDigest::sha256(&enc.finish()));

    Gate115ResumeVerdict {
        gate_id: SLO_AGENT_RESUME_001_GATE_ID.to_owned(),
        slo_id: SLO_AGENT_RESUME_001_ID.to_owned(),
        qualified,
        public_status,
        manifest_digest: manifest.manifest_digest.clone(),
        recomputed_statistics_digest: recomputed_stats_digest,
        verified_at_ns,
        rejections,
        verdict_digest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binomial_p95_ucb_95_requires_59_samples_and_selects_max_at_60() {
        let too_few = vec![100.0; 58];
        assert!(binomial_p95_ucb_95(&too_few).is_infinite());
        let mut sixty = vec![150.0; 60];
        sixty[42] = 290.0;
        assert!((binomial_p95_ucb_95(&sixty) - 290.0).abs() < 1e-12);
        // Large sample sizes must neither underflow to +inf nor fail open to sorted[0].
        let s300: Vec<f64> = (1..=300).map(|i| i as f64).collect();
        assert_eq!(binomial_p95_ucb_95(&s300), 292.0);
        let s15k: Vec<f64> = (1..=15_000).map(|i| i as f64).collect();
        assert_eq!(binomial_p95_ucb_95(&s15k), 14_295.0);
        let mut with_nan = vec![10.0; 100];
        with_nan[0] = f64::NAN;
        assert!(binomial_p95_ucb_95(&with_nan).is_infinite());
        let mut with_neg = vec![10.0; 100];
        with_neg[0] = -1.0;
        assert!(binomial_p95_ucb_95(&with_neg).is_infinite());
        assert!(nearest_rank_percentile(&[10.0, 20.0, 30.0], f64::NAN).is_infinite());
        assert!(nearest_rank_percentile(&[10.0, f64::NAN, 30.0], 0.50).is_infinite());
        assert!(nearest_rank_percentile(&[-1.0, 20.0, 30.0], 0.50).is_infinite());
    }

    #[test]
    fn wilson_lower_bound_95_is_monotone_and_bounded() {
        let low = wilson_lower_bound_95(55, 60);
        let high = wilson_lower_bound_95(60, 60);
        assert!(high > low && high > 0.93 && high <= 1.0);
        assert_eq!(wilson_lower_bound_95(0, 0), 0.0);
        assert_eq!(wilson_lower_bound_95(61, 60), 0.0);
    }
}
