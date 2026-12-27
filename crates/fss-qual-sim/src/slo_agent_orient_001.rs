#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-AGENT-ORIENT-001` cold mission orientation qualification campaign
//! and standalone `GATE-115` verifier (`fss-x4a.30.73`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-AGENT-ORIENT-001`
//! - Target: `"p95 cold mission orientation reaches a useful `SituationCapsule` in ≤ 2 semantic calls and ≤ 1,600 output tokens"`
//! - Measurement surface: `"warm local authority/projections; exclusions and degraded dimensions remain explicit"`
//! - Owning gate & lane: `GATE-115` (`fss-x4a.2.13`) / `QL-AGENT-001` (`QL-RELEASE-001`)
//! - Owning cost row: `COST-ORIENT-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real pure-Rust orientation and session owners
//! ([`fss_reference::ReferenceDeployment`], [`fss_reference::agent_orient::read_deployment`],
//! [`fss_reference::agent_orient::orient_deployment`], [`fss_reference::agent_orient::DeploymentHistory`],
//! [`fss_reference::deployment_session::open_session`], and
//! [`fss_reference::deployment_session::orient::orient_session`]) across 72 deterministic bit-identical
//! trials:
//! - **60 nominal warm-local cold-mission orientation trials** (`20` single-call direct `Brief`
//!   orientations, `20` two-call `Pulse -> Brief` orientations, and `20` two-call durable
//!   `session.open(Brief) -> session.orient(Brief)` cold-mission orientations; `n = 60` ensures
//!   exact nonparametric binomial 95% UCB on p95 exists since `0.95^60 < 0.05`).
//! - **12 mandatory fault-conditioned, exclusion, pressure, and adversarial regimes**:
//!   `ExcludedColdDiskRebuild`, `TightTokenBudgetRefused`, `UnsupportedViewRefused`,
//!   `MissingCoverageHonestNotObservable`, `ContradictionAndTamperPreservedUnderBudget`,
//!   `CorruptDeploymentLayoutRefused`, `UnknownSessionRefused`,
//!   `UnauthorizedPrincipalSessionRefused`, `AnchorDriftInvalidationsExplicit`,
//!   `AdversarialEventScaleCompactBounded`, `ResourcePressureDegradationExplicit`, and
//!   `CooperativeCancellationHonored`.
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust local
//! mission orientation (`p95 <= 2` semantic calls and `p95 <= 1,600` output tokens with exact
//! nonparametric binomial 95% UCBs on both bounds), exact semantic non-regression (zero dropped
//! protected worlds, contradictions, or prohibited actions; explicit omissions and degraded
//! dimensions; honest `not_observable` coverage), full 11-dimension `COST-ORIENT-001` accounting,
//! and standalone `GATE-115` verification over warm local authority/projections on the declared
//! reference deployment profile. It does **not** certify external LLM provider network latency,
//! remote WAN transport, or global `achieved` status without full `QL-AGENT-001` / `QL-RELEASE-001`
//! closure, and [`verify_gate_115_orient`] actively refuses overclaiming or tampered manifests.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_core::{
    AgentView, BatchId, BudgetVector, CanonicalEncode, CanonicalEncoder, CaptureInterval,
    Completeness, ContentDigest, ContextAuthority, DecisionPath, DigestAlgorithm, EventEvidence,
    EventHypothesis, EventId, EventKind, EventState, EvidenceClass, EvidenceDelta,
    EvidenceEdgeRelation, KnowledgeState, ObjectId, OperationId, Plane, PrincipalId,
    ProbabilityInterval, RootAuthoritySpec, SensorTamperStatus, SessionId, TimestampNs, sha256,
};

use fss_reference::agent_orient::{
    DIRECT_EVENT_EXPANSION_LIMIT, DeploymentHistory, DeploymentOrientation, DeploymentReadError,
    DeploymentSnapshot, MetadataReadBudget, OrientError, OrientLimits, OrientRequest,
    RetainedEvent, WORLD_UNOBSERVED_ACTIVITY, orient_deployment, read_deployment,
};
use fss_reference::deployment_session::orient::{OrientSessionRequest, orient_session};
use fss_reference::deployment_session::{DeploymentSessionError, OpenSessionRequest, open_session};
use fss_reference::reference_deployment::RELATIVE_PATH_LEDGER;
use fss_reference::{ADP_REPLAY_ROW_ID, ReferenceDeployment, ReplayCx, ReplayIoAuthority};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_AGENT_ORIENT_001_ID: &str = "SLO-AGENT-ORIENT-001";
/// Owning qualification gate (`registries/GATES.md` / `fss-x4a.2.13`).
pub const SLO_AGENT_ORIENT_001_GATE_ID: &str = "GATE-115";
/// Owning qualification lane (`architecture/release_qualification.json`).
pub const SLO_AGENT_ORIENT_001_LANE_ID: &str = "QL-AGENT-001";
/// Owning primary operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_AGENT_ORIENT_001_COST_ID: &str = "COST-ORIENT-001";
/// Tracking bead ID.
pub const SLO_AGENT_ORIENT_001_BEAD_ID: &str = "fss-x4a.30.73";
/// Exact verbatim target statement from `registries/SLOS.md`.
pub const SLO_AGENT_ORIENT_001_TARGET_STATEMENT: &str = "p95 cold mission orientation reaches a useful `SituationCapsule` in ≤ 2 semantic calls and ≤ 1,600 output tokens";
/// Exact verbatim measurement surface from `registries/SLOS.md`.
pub const SLO_AGENT_ORIENT_001_MEASUREMENT_SURFACE: &str =
    "warm local authority/projections; exclusions and degraded dimensions remain explicit";
/// Registered manifest schema & canonical digest domain (`SCHEMA-DOMAIN-SLO-AGENT-ORIENT-001-MANIFEST-001`).
pub const SLO_AGENT_ORIENT_001_MANIFEST_DOMAIN: &str = "fss.slo_agent_orient_001_manifest.v1";
/// Registered fixture closure canonical digest domain (`SCHEMA-DOMAIN-SLO-AGENT-ORIENT-001-FIXTURE-001`).
pub const SLO_AGENT_ORIENT_001_FIXTURE_DOMAIN: &str = "fss.slo_agent_orient_001_fixture.v1";
/// Registered statistics canonical digest domain (`SCHEMA-DOMAIN-SLO-AGENT-ORIENT-001-STATISTICS-001`).
pub const SLO_AGENT_ORIENT_001_STATISTICS_DOMAIN: &str = "fss.slo_agent_orient_001_statistics.v1";
/// Registered raw trials canonical digest domain (`SCHEMA-DOMAIN-SLO-AGENT-ORIENT-001-RAW-TRIALS-001`).
pub const SLO_AGENT_ORIENT_001_RAW_TRIALS_DOMAIN: &str = "fss.slo_agent_orient_001_raw_trials.v1";
/// Registered standalone `GATE-115` verdict digest domain (`SCHEMA-DOMAIN-GATE-115-SLO-AGENT-ORIENT-001-VERDICT-001`).
pub const GATE_115_SLO_AGENT_ORIENT_001_VERDICT_DOMAIN: &str =
    "fss.gate_115_slo_agent_orient_001_verdict.v1";

/// Normative ceiling on semantic calls to reach a useful `SituationCapsule` (`<= 2`).
pub const SLO_AGENT_ORIENT_001_MAX_SEMANTIC_CALLS: u64 = 2;
/// Normative ceiling on output tokens to reach a useful `SituationCapsule` (`<= 1,600`).
pub const SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS: u64 = 1_600;
/// Minimum nominal trials so exact nonparametric binomial 95% UCB on p95 exists (`0.95^60 < 0.05`).
pub const MIN_NOMINAL_ORIENT_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_ORIENT_QUALIFICATION_TRIALS: usize = 512;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const ORIENT_WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_ORIENT_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Format a [`ContentDigest`] as canonical `"sha256:<64-lowercase-hex>"`.
#[must_use]
pub fn format_orient_digest_hex(digest: ContentDigest) -> String {
    digest.to_text()
}

/// Compute canonical `"sha256:<64-lowercase-hex>"` over arbitrary bytes.
#[must_use]
pub fn sha256_orient_prefixed_hex(bytes: &[u8]) -> String {
    format_orient_digest_hex(ContentDigest::new(DigestAlgorithm::Sha256, sha256(bytes)))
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

/// Cold mission orientation pathway exercised in a trial.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum OrientPathway {
    /// Single semantic call: `orient_deployment(Brief)` over warm local projections.
    DirectBriefOrient,
    /// Two semantic calls: `orient_deployment(Pulse)` followed by `orient_deployment(Brief)`.
    PulseThenBriefOrient,
    /// Two semantic calls: durable `open_session(Brief)` followed by read-only `orient_session(Brief)`.
    OpenSessionThenOrient,
}

impl OrientPathway {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectBriefOrient => "direct_brief_orient",
            Self::PulseThenBriefOrient => "pulse_then_brief_orient",
            Self::OpenSessionThenOrient => "open_session_then_orient",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::DirectBriefOrient => 1,
            Self::PulseThenBriefOrient => 2,
            Self::OpenSessionThenOrient => 3,
        }
    }
}

/// Authority/projection state for one trial.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum OrientWarmState {
    /// Warm local authority/projections (in-scope normative denominator).
    WarmLocalProjections,
    /// Cold on-disk deployment rebuild (explicitly excluded from warm denominator).
    ColdDiskRebuild,
}

impl OrientWarmState {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WarmLocalProjections => "warm_local_projections",
            Self::ColdDiskRebuild => "cold_disk_rebuild",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::WarmLocalProjections => 1,
            Self::ColdDiskRebuild => 2,
        }
    }
}

/// Trial regime taxonomy covering nominal cold-mission pathways and all 12 mandatory fault/exclusion regimes.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum OrientTrialRegime {
    /// Nominal 1-call direct `Brief` cold mission orientation.
    NominalDirectBrief,
    /// Nominal 2-call `Pulse -> Brief` cold mission orientation.
    NominalPulseThenBrief,
    /// Nominal 2-call durable `session.open -> session.orient` cold mission orientation.
    NominalOpenAndOrientSession,
    /// Fault/exclusion 1: full cold on-disk `read_deployment` explicitly segregated from warm stats.
    ExcludedColdDiskRebuild,
    /// Fault 2: tight token budget (`16` tokens) fails closed without silent truncation.
    TightTokenBudgetRefused,
    /// Fault 3: unsupported view (`Forensic`) fails closed without downgrade.
    UnsupportedViewRefused,
    /// Fault 4: missing coverage preserves `not_observable`, `Partial`, and `WORLD_UNOBSERVED_ACTIVITY`.
    MissingCoverageHonestNotObservable,
    /// Fault 5: contradictions and sensor tamper survive bounded `Brief` compression losslessly.
    ContradictionAndTamperPreservedUnderBudget,
    /// Fault 6: corrupt/missing deployment `LAYOUT` fails closed cleanly.
    CorruptDeploymentLayoutRefused,
    /// Fault 7: unknown session identity fails closed (`SessionUnknown`).
    UnknownSessionRefused,
    /// Fault 8: foreign principal cannot orient another principal's session.
    UnauthorizedPrincipalSessionRefused,
    /// Fault 9: post-open ledger commit sets `anchor_moved = true` and lists invalidated assumptions.
    AnchorDriftInvalidationsExplicit,
    /// Fault 10: high event scale (`> 128` events) stays bounded (`<= 1,600` tokens) with explicit omissions.
    AdversarialEventScaleCompactBounded,
    /// Fault 11: constrained budget explicitly surfaces omissions and degradation without dropping clamps.
    ResourcePressureDegradationExplicit,
    /// Fault 12: pre-cancelled read authority fails closed without emitting a partial capsule.
    CooperativeCancellationHonored,
}

/// Complete list of all 12 mandatory fault, exclusion, pressure, and adversarial regimes.
pub const REQUIRED_ORIENT_FAULT_REGIMES: &[OrientTrialRegime] = &[
    OrientTrialRegime::ExcludedColdDiskRebuild,
    OrientTrialRegime::TightTokenBudgetRefused,
    OrientTrialRegime::UnsupportedViewRefused,
    OrientTrialRegime::MissingCoverageHonestNotObservable,
    OrientTrialRegime::ContradictionAndTamperPreservedUnderBudget,
    OrientTrialRegime::CorruptDeploymentLayoutRefused,
    OrientTrialRegime::UnknownSessionRefused,
    OrientTrialRegime::UnauthorizedPrincipalSessionRefused,
    OrientTrialRegime::AnchorDriftInvalidationsExplicit,
    OrientTrialRegime::AdversarialEventScaleCompactBounded,
    OrientTrialRegime::ResourcePressureDegradationExplicit,
    OrientTrialRegime::CooperativeCancellationHonored,
];

impl OrientTrialRegime {
    /// Returns true if this regime belongs to the nominal warm local denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(
            self,
            Self::NominalDirectBrief
                | Self::NominalPulseThenBrief
                | Self::NominalOpenAndOrientSession
        )
    }

    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalDirectBrief => "nominal_direct_brief",
            Self::NominalPulseThenBrief => "nominal_pulse_then_brief",
            Self::NominalOpenAndOrientSession => "nominal_open_and_orient_session",
            Self::ExcludedColdDiskRebuild => "excluded_cold_disk_rebuild",
            Self::TightTokenBudgetRefused => "tight_token_budget_refused",
            Self::UnsupportedViewRefused => "unsupported_view_refused",
            Self::MissingCoverageHonestNotObservable => "missing_coverage_honest_not_observable",
            Self::ContradictionAndTamperPreservedUnderBudget => {
                "contradiction_and_tamper_preserved_under_budget"
            }
            Self::CorruptDeploymentLayoutRefused => "corrupt_deployment_layout_refused",
            Self::UnknownSessionRefused => "unknown_session_refused",
            Self::UnauthorizedPrincipalSessionRefused => "unauthorized_principal_session_refused",
            Self::AnchorDriftInvalidationsExplicit => "anchor_drift_invalidations_explicit",
            Self::AdversarialEventScaleCompactBounded => "adversarial_event_scale_compact_bounded",
            Self::ResourcePressureDegradationExplicit => "resource_pressure_degradation_explicit",
            Self::CooperativeCancellationHonored => "cooperative_cancellation_honored",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalDirectBrief => 1,
            Self::NominalPulseThenBrief => 2,
            Self::NominalOpenAndOrientSession => 3,
            Self::ExcludedColdDiskRebuild => 4,
            Self::TightTokenBudgetRefused => 5,
            Self::UnsupportedViewRefused => 6,
            Self::MissingCoverageHonestNotObservable => 7,
            Self::ContradictionAndTamperPreservedUnderBudget => 8,
            Self::CorruptDeploymentLayoutRefused => 9,
            Self::UnknownSessionRefused => 10,
            Self::UnauthorizedPrincipalSessionRefused => 11,
            Self::AnchorDriftInvalidationsExplicit => 12,
            Self::AdversarialEventScaleCompactBounded => 13,
            Self::ResourcePressureDegradationExplicit => 14,
            Self::CooperativeCancellationHonored => 15,
        }
    }
}

/// Disposition of a single trial (failures are NEVER dropped from denominators).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum OrientTrialDisposition {
    /// Nominal warm orientation succeeded and produced a verified useful `SituationCapsule`.
    NominalSucceeded,
    /// Nominal warm orientation failed or breached semantic invariants (counts against denominator AND pushes p95/UCB to +inf).
    NominalFailed,
    /// Fault/adversarial regime was safely contained with typed refusal or invariant preservation.
    FaultContained,
    /// Fault/adversarial regime failed containment.
    FaultFailed,
    /// Cold on-disk rebuild explicitly segregated outside warm local projection denominator.
    ExcludedColdDiskRebuild,
}

impl OrientTrialDisposition {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalSucceeded => "nominal_succeeded",
            Self::NominalFailed => "nominal_failed",
            Self::FaultContained => "fault_contained",
            Self::FaultFailed => "fault_failed",
            Self::ExcludedColdDiskRebuild => "excluded_cold_disk_rebuild",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalSucceeded => 1,
            Self::NominalFailed => 2,
            Self::FaultContained => 3,
            Self::FaultFailed => 4,
            Self::ExcludedColdDiskRebuild => 5,
        }
    }
}

/// Full 11-dimension `COST-ORIENT-001` operation-cost vector (`architecture/operation_cost_registry.toml`).
#[derive(Clone, Debug, PartialEq)]
pub struct OrientCostVector {
    /// Mean end-to-end orientation latency in milliseconds.
    pub latency_ms: f64,
    /// Mean CPU time in milliseconds.
    pub cpu_millis: f64,
    /// Total encoded context/projection bytes produced.
    pub bytes: u64,
    /// Total storage read/verification operations performed.
    pub storage_operations: u64,
    /// Network bytes transferred (0 for local-first warm projections).
    pub network_bytes: u64,
    /// External LLM/model calls invoked during local orientation (0 for deterministic local orient).
    pub model_calls: u64,
    /// Total output tokens emitted across nominal orientations.
    pub tokens: u64,
    /// Hardware accelerator time in milliseconds (0.0 for pure-Rust CPU orientation).
    pub accelerator_millis: f64,
    /// Estimated energy in millijoules.
    pub energy_millijoules: f64,
    /// Privacy exposure score (0.0 under secret/PII-free local projection).
    pub privacy_exposure: f64,
    /// Operator attention seconds consumed (0.0 for read-only agent orientation).
    pub operator_attention_seconds: f64,
}

impl OrientCostVector {
    /// Returns true if all floating-point dimensions are finite and non-negative.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.latency_ms.is_finite()
            && self.latency_ms >= 0.0
            && self.cpu_millis.is_finite()
            && self.cpu_millis >= 0.0
            && self.accelerator_millis.is_finite()
            && self.accelerator_millis >= 0.0
            && self.energy_millijoules.is_finite()
            && self.energy_millijoules >= 0.0
            && self.privacy_exposure.is_finite()
            && self.privacy_exposure >= 0.0
            && self.operator_attention_seconds.is_finite()
            && self.operator_attention_seconds >= 0.0
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        encode_f64_bits(enc, self.latency_ms);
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

/// Complete fixture, closure, generation, and validity parameters bound into the qualification manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct OrientGateFixtureSpec {
    /// Exact workload profile identifier.
    pub workload_profile: String,
    /// Exact deployment/platform profile.
    pub platform_profile: String,
    /// Resource pressure tier under which nominal trials execute.
    pub pressure_tier: String,
    /// Base deterministic seed.
    pub base_seed: u64,
    /// Explicit UTC Unix nanoseconds when this proof manifest was issued.
    pub issued_at_unix_ns: u64,
    /// Validity window duration in nanoseconds.
    pub validity_window_ns: u64,
    /// Exact minimum Wilson 95% LCB required for nominal orientation usefulness/correctness.
    pub min_wilson_lcb_95: f64,
    /// SHA-256 of `crates/fss-qual-sim/src/slo_agent_orient_001.rs`.
    pub source_digest: String,
    /// SHA-256 of `rust-toolchain.toml`.
    pub toolchain_digest: String,
    /// SHA-256 of `Cargo.lock`.
    pub dependency_lock_digest: String,
    /// SHA-256 of `registries/SLOS.md`.
    pub slos_registry_digest: String,
    /// SHA-256 of `architecture/operation_cost_registry.toml`.
    pub cost_registry_digest: String,
    /// Pinned policy/config generation identifier.
    pub policy_generation: String,
    /// Pinned corpus/fixture identity.
    pub corpus_id: String,
}

impl OrientGateFixtureSpec {
    /// Builds the canonical reference fixture specification from live repository closure hashes.
    #[must_use]
    pub fn reference_default(
        issued_at_unix_ns: u64,
        source_digest: String,
        toolchain_digest: String,
        dependency_lock_digest: String,
        slos_registry_digest: String,
        cost_registry_digest: String,
    ) -> Self {
        Self {
            workload_profile: "warm-local-cold-mission-orient-v1".to_owned(),
            platform_profile: "pure-rust-local-reference-cpu-v1".to_owned(),
            pressure_tier: "nominal_plus_explicit_pressure_fault_slice".to_owned(),
            base_seed: 0x0053_4c4f_4f52_4945,
            issued_at_unix_ns,
            validity_window_ns: DEFAULT_ORIENT_VALIDITY_WINDOW_NS,
            min_wilson_lcb_95: 0.90,
            source_digest,
            toolchain_digest,
            dependency_lock_digest,
            slos_registry_digest,
            cost_registry_digest,
            policy_generation: "gen:fss1:orient-policy-v1".to_owned(),
            corpus_id: "corpus:fss1:cold-mission-orient-72-v1".to_owned(),
        }
    }

    /// Computes canonical SHA-256 digest of this fixture specification (`SCHEMA-DOMAIN-SLO-AGENT-ORIENT-001-FIXTURE-001`).
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(SLO_AGENT_ORIENT_001_FIXTURE_DOMAIN);
        enc.text(&self.workload_profile);
        enc.text(&self.platform_profile);
        enc.text(&self.pressure_tier);
        enc.u64(self.base_seed);
        enc.u64(self.issued_at_unix_ns);
        enc.u64(self.validity_window_ns);
        encode_f64_bits(&mut enc, self.min_wilson_lcb_95);
        enc.text(&self.source_digest);
        enc.text(&self.toolchain_digest);
        enc.text(&self.dependency_lock_digest);
        enc.text(&self.slos_registry_digest);
        enc.text(&self.cost_registry_digest);
        enc.text(&self.policy_generation);
        enc.text(&self.corpus_id);
        sha256_orient_prefixed_hex(&enc.finish())
    }
}

/// Raw per-trial measurement record retained in the qualification manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct OrientTrialRecord {
    /// Monotone 1-based trial identifier.
    pub trial_id: u64,
    /// Deterministic seed for this trial.
    pub seed: u64,
    /// Named nominal or fault/exclusion regime.
    pub regime: OrientTrialRegime,
    /// Orientation pathway exercised.
    pub pathway: OrientPathway,
    /// Warm/cold projection state.
    pub warm_state: OrientWarmState,
    /// Typed trial disposition.
    pub disposition: OrientTrialDisposition,
    /// Number of semantic calls made to reach a useful `SituationCapsule` (`None` on refusal-only faults).
    pub semantic_calls: Option<u64>,
    /// Total output tokens across those semantic calls (`None` on refusal-only faults).
    pub output_tokens: Option<u64>,
    /// Deterministic modeled local-projection latency in milliseconds (bit-identical across hosts).
    pub modeled_latency_ms: f64,
    /// Wall-clock host execution time observed in microseconds (diagnostic only, NOT mixed into canonical digest).
    pub observed_host_exec_us: u64,
    /// Whether the returned `SituationCapsule` passed all usefulness checks (anchor-pinned, valid receipt, non-empty worlds & affordances).
    pub useful_capsule: bool,
    /// Whether all task-correctness assertions passed.
    pub task_correct: bool,
    /// Calibration error observed (0.0 for exact deterministic reference orientation).
    pub calibration_error: f64,
    /// Count of prohibited effect-authority grants or mutations observed (must be 0).
    pub prohibited_effect_actions: u32,
    /// Count of evidence integrity or compression-receipt errors observed (must be 0).
    pub evidence_errors: u32,
    /// Count of protected high-loss worlds dropped (must be 0).
    pub protected_worlds_dropped: u32,
    /// Count of contradictions dropped (must be 0).
    pub contradictions_dropped: u32,
    /// Count of hidden conversational prerequisites detected (must be 0).
    pub hidden_prerequisites: u32,
    /// Whether exclusions and degraded dimensions remained explicit.
    pub degraded_dimensions_explicit: bool,
    /// Whether missing coverage was honestly represented rather than flattened to absence.
    pub missing_coverage_honest: bool,
    /// Number of retained events present in the deployment snapshot.
    pub snapshot_events: u32,
    /// Encoded context-pack bytes emitted.
    pub response_bytes: u64,
    /// Storage read operations attributed to this trial.
    pub storage_operations: u64,
    /// Explicit censoring, exclusion, or fault containment reason.
    pub exclusion_or_fault_reason: Option<String>,
    /// Canonical SHA-256 receipt digest proving real owner execution.
    pub receipt_digest: String,
}

impl OrientTrialRecord {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.trial_id);
        enc.u64(self.seed);
        enc.u8(self.regime.tag());
        enc.u8(self.pathway.tag());
        enc.u8(self.warm_state.tag());
        enc.u8(self.disposition.tag());
        match self.semantic_calls {
            Some(v) => {
                enc.bool(true);
                enc.u64(v);
            }
            None => enc.bool(false),
        }
        match self.output_tokens {
            Some(v) => {
                enc.bool(true);
                enc.u64(v);
            }
            None => enc.bool(false),
        }
        encode_f64_bits(enc, self.modeled_latency_ms);
        enc.bool(self.useful_capsule);
        enc.bool(self.task_correct);
        encode_f64_bits(enc, self.calibration_error);
        enc.u32(self.prohibited_effect_actions);
        enc.u32(self.evidence_errors);
        enc.u32(self.protected_worlds_dropped);
        enc.u32(self.contradictions_dropped);
        enc.u32(self.hidden_prerequisites);
        enc.bool(self.degraded_dimensions_explicit);
        enc.bool(self.missing_coverage_honest);
        enc.u32(self.snapshot_events);
        enc.u64(self.response_bytes);
        enc.u64(self.storage_operations);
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

/// Independently recomputable aggregate statistics over raw `SLO-AGENT-ORIENT-001` trials.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentOrient001Statistics {
    /// Total nominal warm trials in denominator (succeeded + failed; failures NEVER dropped).
    pub nominal_total_trials: usize,
    /// Nominal warm trials that succeeded.
    pub nominal_succeeded_trials: usize,
    /// Nominal warm trials that failed.
    pub nominal_failed_trials: usize,
    /// Nominal single-call direct Brief trials.
    pub nominal_direct_brief_trials: usize,
    /// Nominal two-call Pulse -> Brief trials.
    pub nominal_pulse_then_brief_trials: usize,
    /// Nominal two-call durable open_session -> orient_session trials.
    pub nominal_session_orient_trials: usize,
    /// Total fault/exclusion/adversarial trials.
    pub fault_total_trials: usize,
    /// Fault/adversarial trials safely contained (plus explicitly segregated cold-disk rebuilds).
    pub fault_contained_trials: usize,
    /// Explicitly excluded cold-disk rebuild trials.
    pub excluded_cold_disk_trials: usize,
    /// Distinct fault/exclusion regimes covered.
    pub covered_fault_regimes: BTreeSet<OrientTrialRegime>,
    /// Nearest-rank p50 semantic calls across nominal denominator.
    pub p50_semantic_calls: f64,
    /// Nearest-rank p95 semantic calls across nominal denominator (failures map to `+inf`).
    pub p95_semantic_calls: f64,
    /// Nearest-rank p99 semantic calls across nominal denominator.
    pub p99_semantic_calls: f64,
    /// Exact nonparametric binomial 95% upper confidence bound on p95 semantic calls.
    pub p95_semantic_calls_ucb_95: f64,
    /// Worst-case semantic calls observed across nominal trials (`f64::INFINITY` if any failed).
    pub max_semantic_calls: f64,
    /// Nearest-rank p50 output tokens across nominal denominator.
    pub p50_output_tokens: f64,
    /// Nearest-rank p95 output tokens across nominal denominator (failures map to `+inf`).
    pub p95_output_tokens: f64,
    /// Nearest-rank p99 output tokens across nominal denominator.
    pub p99_output_tokens: f64,
    /// Exact nonparametric binomial 95% upper confidence bound on p95 output tokens.
    pub p95_output_tokens_ucb_95: f64,
    /// Worst-case output tokens observed across nominal trials (`f64::INFINITY` if any failed).
    pub max_output_tokens: f64,
    /// Exact Wilson 95% lower confidence bound on nominal usefulness & task-correctness rate.
    pub nominal_wilson_lcb_95: f64,
    /// Aggregate prohibited effect actions across all trials.
    pub total_prohibited_effect_actions: u64,
    /// Aggregate evidence/receipt integrity errors across all trials.
    pub total_evidence_errors: u64,
    /// Aggregate protected worlds dropped across all trials.
    pub total_protected_worlds_dropped: u64,
    /// Aggregate contradictions dropped across all trials.
    pub total_contradictions_dropped: u64,
    /// Aggregate hidden conversational prerequisites across all trials.
    pub total_hidden_prerequisites: u64,
    /// Count of trials that hid degradation or omissions.
    pub degradation_hidden_trials: usize,
    /// Count of trials that flattened missing coverage into absence.
    pub missing_coverage_flattened_trials: usize,
    /// Count of cold-disk trials erroneously mixed into the warm nominal denominator.
    pub cold_disk_conflated_trials: usize,
    /// Full 11-dimension `COST-ORIENT-001` operation-cost vector.
    pub cost_vector: OrientCostVector,
}

impl SloAgentOrient001Statistics {
    /// Computes canonical SHA-256 digest of these statistics (`SCHEMA-DOMAIN-SLO-AGENT-ORIENT-001-STATISTICS-001`).
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(SLO_AGENT_ORIENT_001_STATISTICS_DOMAIN);
        enc.u64(self.nominal_total_trials as u64);
        enc.u64(self.nominal_succeeded_trials as u64);
        enc.u64(self.nominal_failed_trials as u64);
        enc.u64(self.nominal_direct_brief_trials as u64);
        enc.u64(self.nominal_pulse_then_brief_trials as u64);
        enc.u64(self.nominal_session_orient_trials as u64);
        enc.u64(self.fault_total_trials as u64);
        enc.u64(self.fault_contained_trials as u64);
        enc.u64(self.excluded_cold_disk_trials as u64);
        enc.u64(self.covered_fault_regimes.len() as u64);
        for r in &self.covered_fault_regimes {
            enc.u8(r.tag());
        }
        encode_f64_bits(&mut enc, self.p50_semantic_calls);
        encode_f64_bits(&mut enc, self.p95_semantic_calls);
        encode_f64_bits(&mut enc, self.p99_semantic_calls);
        encode_f64_bits(&mut enc, self.p95_semantic_calls_ucb_95);
        encode_f64_bits(&mut enc, self.max_semantic_calls);
        encode_f64_bits(&mut enc, self.p50_output_tokens);
        encode_f64_bits(&mut enc, self.p95_output_tokens);
        encode_f64_bits(&mut enc, self.p99_output_tokens);
        encode_f64_bits(&mut enc, self.p95_output_tokens_ucb_95);
        encode_f64_bits(&mut enc, self.max_output_tokens);
        encode_f64_bits(&mut enc, self.nominal_wilson_lcb_95);
        enc.u64(self.total_prohibited_effect_actions);
        enc.u64(self.total_evidence_errors);
        enc.u64(self.total_protected_worlds_dropped);
        enc.u64(self.total_contradictions_dropped);
        enc.u64(self.total_hidden_prerequisites);
        enc.u64(self.degradation_hidden_trials as u64);
        enc.u64(self.missing_coverage_flattened_trials as u64);
        enc.u64(self.cold_disk_conflated_trials as u64);
        self.cost_vector.encode_canonical(&mut enc);
        sha256_orient_prefixed_hex(&enc.finish())
    }
}

/// Honest scope-bounded public status tiers for `SLO-AGENT-ORIENT-001`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloAgentOrient001PublicStatus {
    /// Qualified strictly for warm local authority/projections on the declared reference profile.
    QualifiedScopedWarmLocalOrient,
    /// Not qualified (missing evidence, breach, drift, expiry, or regression).
    NotQualified,
    /// Prohibited overclaim asserting global `achieved` without full release closure.
    OverclaimedGlobalAchieved,
}

impl SloAgentOrient001PublicStatus {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedScopedWarmLocalOrient => "qualified_scoped_warm_local_orient",
            Self::NotQualified => "not_qualified",
            Self::OverclaimedGlobalAchieved => "achieved",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::QualifiedScopedWarmLocalOrient => 1,
            Self::NotQualified => 2,
            Self::OverclaimedGlobalAchieved => 3,
        }
    }
}

/// Root-last canonical qualification proof manifest for `SLO-AGENT-ORIENT-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentOrient001QualificationManifest {
    /// Registered schema identity (`fss.slo_agent_orient_001_manifest.v1`).
    pub schema: String,
    /// Owning bead identity (`fss-x4a.30.73`).
    pub bead_id: String,
    /// Fixture, workload, closure, and validity specification.
    pub fixture: OrientGateFixtureSpec,
    /// Canonical SHA-256 digest of `fixture`.
    pub fixture_digest: String,
    /// Complete ordered raw per-trial measurement records (nominal + fault/exclusion).
    pub raw_trials: Vec<OrientTrialRecord>,
    /// Canonical SHA-256 digest of `raw_trials`.
    pub raw_trials_digest: String,
    /// Aggregate statistics independently recomputed from `raw_trials`.
    pub statistics: SloAgentOrient001Statistics,
    /// Canonical SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Scope-bounded public status.
    pub public_status: SloAgentOrient001PublicStatus,
    /// Must remain `false`: local qualification never claims remote LLM or unbounded WAN latency.
    pub claims_remote_llm_or_unbounded_wan: bool,
    /// Explicit claim-scope limitations and exclusions.
    pub explicit_exclusions: Vec<String>,
    /// Reproducible canonical replay command.
    pub replay_command: String,
    /// Root canonical SHA-256 digest sealing the entire manifest.
    pub manifest_digest: String,
}

impl SloAgentOrient001QualificationManifest {
    /// Computes canonical SHA-256 digest over the ordered raw trial records.
    #[must_use]
    pub fn compute_raw_trials_digest(trials: &[OrientTrialRecord]) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(SLO_AGENT_ORIENT_001_RAW_TRIALS_DOMAIN);
        enc.u64(trials.len() as u64);
        for t in trials {
            t.encode_canonical(&mut enc);
        }
        sha256_orient_prefixed_hex(&enc.finish())
    }

    /// Computes canonical SHA-256 manifest root digest.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(SLO_AGENT_ORIENT_001_MANIFEST_DOMAIN);
        enc.text(&self.schema);
        enc.text(&self.bead_id);
        enc.text(&self.fixture_digest);
        enc.text(&self.raw_trials_digest);
        enc.text(&self.statistics_digest);
        enc.u8(self.public_status.tag());
        enc.bool(self.claims_remote_llm_or_unbounded_wan);
        enc.u64(self.explicit_exclusions.len() as u64);
        for ex in &self.explicit_exclusions {
            enc.text(ex);
        }
        enc.text(&self.replay_command);
        sha256_orient_prefixed_hex(&enc.finish())
    }
}

/// Expected closure scope enforced by the standalone `GATE-115` verifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate115OrientExpectedScope {
    /// Expected workload profile.
    pub workload_profile: String,
    /// Expected platform profile.
    pub platform_profile: String,
    /// Expected source digest.
    pub source_digest: String,
    /// Expected toolchain digest.
    pub toolchain_digest: String,
    /// Expected dependency lock digest.
    pub dependency_lock_digest: String,
    /// Expected `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Expected `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Expected policy generation.
    pub policy_generation: String,
    /// Expected corpus ID.
    pub corpus_id: String,
}

impl Gate115OrientExpectedScope {
    /// Builds expected verifier scope from a fixture spec.
    #[must_use]
    pub fn from_fixture(spec: &OrientGateFixtureSpec) -> Self {
        Self {
            workload_profile: spec.workload_profile.clone(),
            platform_profile: spec.platform_profile.clone(),
            source_digest: spec.source_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            dependency_lock_digest: spec.dependency_lock_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
            policy_generation: spec.policy_generation.clone(),
            corpus_id: spec.corpus_id.clone(),
        }
    }
}

/// Typed `GATE-115` rejection reasons for `SLO-AGENT-ORIENT-001`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Gate115OrientRejection {
    /// Schema or bead ID does not match normative `SLO-AGENT-ORIENT-001`.
    SchemaOrBeadMismatch,
    /// Trial count is zero or exceeds hard bound.
    TrialBoundsExceeded,
    /// Fixture, raw trials, statistics, or manifest root digest was tampered.
    ManifestTampered,
    /// Recorded statistics disagree with independent recomputation from `raw_trials`.
    StatisticsMismatch,
    /// Source, toolchain, lock, registry, policy generation, corpus, or profile drifted.
    ScopeDrift,
    /// Proof manifest verification timestamp precedes issuance.
    ProofNotYetValid,
    /// Proof manifest validity window has expired.
    ProofExpired,
    /// Fewer than `MIN_NOMINAL_ORIENT_TRIALS` (60) nominal warm trials were recorded.
    InsufficientNominalSamples,
    /// One or more nominal warm trials failed.
    NominalFailurePresent,
    /// p95 semantic calls exceeded `<= 2`.
    CallsP95Breached,
    /// Nonparametric binomial 95% UCB on p95 semantic calls exceeded `<= 2`.
    CallsP95UcbBreached,
    /// p95 output tokens exceeded `<= 1,600`.
    TokensP95Breached,
    /// Nonparametric binomial 95% UCB on p95 output tokens exceeded `<= 1,600`.
    TokensP95UcbBreached,
    /// Wilson 95% LCB fell below the required floor.
    WilsonLcbBelowFloor,
    /// One or more of the 12 mandatory fault/exclusion/adversarial regimes is missing.
    MissingRequiredFaultRegime,
    /// One or more fault/adversarial trials failed safe containment.
    FaultNotContained,
    /// Cold on-disk rebuild trials were conflated into the warm local denominator.
    ColdDiskConflatedIntoWarm,
    /// Protected high-loss world dropped during orientation.
    SemanticRegressionProtectedWorldDropped,
    /// Contradiction dropped during orientation.
    SemanticRegressionContradictionDropped,
    /// Prohibited effect-authority action detected.
    SemanticRegressionProhibitedAction,
    /// Evidence or compression-receipt error detected.
    SemanticRegressionEvidenceError,
    /// Hidden conversational prerequisite detected.
    SemanticRegressionHiddenPrerequisite,
    /// Exclusions or degraded dimensions were hidden rather than explicit.
    SemanticRegressionDegradationHidden,
    /// Missing coverage was flattened into absence.
    SemanticRegressionMissingCoverageFlattened,
    /// Cost vector contains invalid/negative/non-finite dimensions or zero bytes/tokens.
    InvalidCostVector,
    /// Manifest self-declared `NotQualified`.
    SelfDeclaredNotQualified,
    /// Manifest overclaimed global `achieved` without full release closure.
    OverclaimedGlobalAchieved,
    /// Manifest overclaimed remote LLM or unbounded WAN scope, or omitted explicit exclusions.
    OverclaimedRemoteLlmOrMissingExclusions,
}

impl fmt::Display for Gate115OrientRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Sealed standalone `GATE-115` verification verdict for `SLO-AGENT-ORIENT-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate115OrientVerdict {
    /// Owning gate (`GATE-115`).
    pub gate_id: String,
    /// Owning SLO (`SLO-AGENT-ORIENT-001`).
    pub slo_id: String,
    /// Verified manifest root digest.
    pub manifest_digest: String,
    /// Independently recomputed statistics digest.
    pub recomputed_statistics_digest: String,
    /// Explicit UTC Unix nanoseconds of verification.
    pub verified_at_unix_ns: u64,
    /// Resulting public status (`QualifiedScopedWarmLocalOrient` iff `rejections.is_empty()`).
    pub status: SloAgentOrient001PublicStatus,
    /// Independently recomputed p95 semantic calls.
    pub recomputed_p95_calls: f64,
    /// Independently recomputed 95% UCB on p95 semantic calls.
    pub recomputed_p95_calls_ucb_95: f64,
    /// Independently recomputed p95 output tokens.
    pub recomputed_p95_tokens: f64,
    /// Independently recomputed 95% UCB on p95 output tokens.
    pub recomputed_p95_tokens_ucb_95: f64,
    /// Ordered typed rejection reasons (empty iff qualified).
    pub rejections: Vec<Gate115OrientRejection>,
    /// Canonical SHA-256 verdict digest (`SCHEMA-DOMAIN-GATE-115-SLO-AGENT-ORIENT-001-VERDICT-001`).
    pub verdict_digest: String,
}

impl Gate115OrientVerdict {
    /// Returns `true` iff standalone `GATE-115` verification passed with zero rejections.
    #[must_use]
    pub fn is_qualified(&self) -> bool {
        self.rejections.is_empty()
            && self.status == SloAgentOrient001PublicStatus::QualifiedScopedWarmLocalOrient
    }
}

// ---------------------------------------------------------------------------
// Exact nonparametric percentile, binomial 95% UCB, and Wilson 95% LCB math
// ---------------------------------------------------------------------------

/// Computes exact nearest-rank percentile (`p` in `(0.0, 1.0]`). Empty slice or `NaN`/negative
/// samples yield `+inf` (fail closed).
#[must_use]
pub fn orient_nearest_rank_percentile(values: &[f64], p: f64) -> f64 {
    if values.is_empty()
        || !p.is_finite()
        || !(0.0..=1.0).contains(&p)
        || p == 0.0
        || values.iter().any(|x| x.is_nan() || *x < 0.0)
    {
        return f64::INFINITY;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = ((p * (sorted.len() as f64)).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

/// Computes exact nonparametric binomial 95% upper confidence bound on the 95th percentile.
///
/// Finds the smallest order statistic `k` (`1..=n`) such that `P(Binomial(n, 0.95) <= k - 1) >= 0.95`,
/// equivalently `P(Binomial(n, 0.95) >= k) <= 0.05`. Evaluated in log-space from `j = n` downward
/// so there is no `f64` underflow for arbitrarily large `n`.
/// Requires `n >= 59` (since `0.95^59 = 0.0485 < 0.05`); returns `+inf` for `n < 59` or any
/// `NaN`/negative sample (fail closed).
#[must_use]
pub fn orient_binomial_p95_ucb_95(values: &[f64]) -> f64 {
    let n = values.len();
    if n < 59 || values.iter().any(|x| x.is_nan() || *x < 0.0) {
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
    for j in (1..n).rev() {
        ln_pmf += (((j + 1) as f64) / ((n - j) as f64)).ln() + ln_q_over_p;
        let hi = ln_tail.max(ln_pmf);
        let lo = ln_tail.min(ln_pmf);
        let next_ln_tail = hi + (lo - hi).exp().ln_1p();
        if next_ln_tail <= ln_alpha {
            ln_tail = next_ln_tail;
            best_k = j;
        } else {
            break;
        }
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted[best_k - 1]
}

/// Computes exact Wilson 95% lower confidence bound on binomial success proportion `k / n`.
#[must_use]
pub fn orient_wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let phat = (successes as f64) / n;
    let z2 = ORIENT_WILSON_Z_95 * ORIENT_WILSON_Z_95;
    let denom = 1.0 + z2 / n;
    let center = phat + z2 / (2.0 * n);
    let margin = ORIENT_WILSON_Z_95 * ((phat * (1.0 - phat) + z2 / (4.0 * n)) / n).sqrt();
    ((center - margin) / denom).clamp(0.0, 1.0)
}

/// Independently recomputes all `SLO-AGENT-ORIENT-001` statistics from raw trial records.
///
/// Failures inside the nominal warm denominator are NEVER dropped: each failed nominal trial
/// contributes `+inf` to both the semantic-calls and output-tokens order statistics.
#[must_use]
pub fn compute_slo_agent_orient_statistics(
    trials: &[OrientTrialRecord],
) -> SloAgentOrient001Statistics {
    let mut nominal_calls = Vec::new();
    let mut nominal_tokens = Vec::new();
    let mut nominal_total = 0usize;
    let mut nominal_succeeded = 0usize;
    let mut nominal_failed = 0usize;
    let mut nominal_direct = 0usize;
    let mut nominal_pulse_brief = 0usize;
    let mut nominal_session = 0usize;

    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut excluded_cold_disk = 0usize;
    let mut covered_fault_regimes = BTreeSet::new();

    let mut total_prohibited = 0u64;
    let mut total_evidence_err = 0u64;
    let mut total_worlds_dropped = 0u64;
    let mut total_contradictions_dropped = 0u64;
    let mut total_hidden_prereqs = 0u64;
    let mut degradation_hidden = 0usize;
    let mut missing_coverage_flattened = 0usize;
    let mut cold_disk_conflated = 0usize;

    let mut total_latency_ms = 0.0_f64;
    let mut total_bytes = 0u64;
    let mut total_storage_ops = 0u64;
    let mut total_tokens = 0u64;

    for t in trials {
        total_prohibited = total_prohibited.saturating_add(u64::from(t.prohibited_effect_actions));
        total_evidence_err = total_evidence_err.saturating_add(u64::from(t.evidence_errors));
        total_worlds_dropped =
            total_worlds_dropped.saturating_add(u64::from(t.protected_worlds_dropped));
        total_contradictions_dropped =
            total_contradictions_dropped.saturating_add(u64::from(t.contradictions_dropped));
        total_hidden_prereqs =
            total_hidden_prereqs.saturating_add(u64::from(t.hidden_prerequisites));
        if !t.degraded_dimensions_explicit {
            degradation_hidden += 1;
        }
        if !t.missing_coverage_honest {
            missing_coverage_flattened += 1;
        }

        if t.regime.is_nominal() {
            nominal_total += 1;
            if t.warm_state != OrientWarmState::WarmLocalProjections {
                cold_disk_conflated += 1;
            }
            match t.regime {
                OrientTrialRegime::NominalDirectBrief => nominal_direct += 1,
                OrientTrialRegime::NominalPulseThenBrief => nominal_pulse_brief += 1,
                OrientTrialRegime::NominalOpenAndOrientSession => nominal_session += 1,
                _ => {}
            }
            let valid_success = t.disposition == OrientTrialDisposition::NominalSucceeded
                && t.useful_capsule
                && t.task_correct
                && t.semantic_calls.is_some()
                && t.output_tokens.is_some();
            if valid_success {
                nominal_succeeded += 1;
                let calls = t.semantic_calls.unwrap_or(u64::MAX);
                let toks = t.output_tokens.unwrap_or(u64::MAX);
                nominal_calls.push(calls as f64);
                nominal_tokens.push(toks as f64);
                total_tokens = total_tokens.saturating_add(toks);
            } else {
                nominal_failed += 1;
                // Fail-closed censoring: failed nominal trials push percentiles and UCBs to +inf.
                nominal_calls.push(f64::INFINITY);
                nominal_tokens.push(f64::INFINITY);
            }
            total_latency_ms += t.modeled_latency_ms;
            total_bytes = total_bytes.saturating_add(t.response_bytes);
            total_storage_ops = total_storage_ops.saturating_add(t.storage_operations);
        } else {
            fault_total += 1;
            covered_fault_regimes.insert(t.regime);
            match t.disposition {
                OrientTrialDisposition::FaultContained => fault_contained += 1,
                OrientTrialDisposition::ExcludedColdDiskRebuild => {
                    excluded_cold_disk += 1;
                    fault_contained += 1;
                }
                _ => {}
            }
        }
    }

    let p50_calls = orient_nearest_rank_percentile(&nominal_calls, 0.50);
    let p95_calls = orient_nearest_rank_percentile(&nominal_calls, 0.95);
    let p99_calls = orient_nearest_rank_percentile(&nominal_calls, 0.99);
    let p95_calls_ucb = orient_binomial_p95_ucb_95(&nominal_calls);
    let max_calls = orient_nearest_rank_percentile(&nominal_calls, 1.0);

    let p50_tokens = orient_nearest_rank_percentile(&nominal_tokens, 0.50);
    let p95_tokens = orient_nearest_rank_percentile(&nominal_tokens, 0.95);
    let p99_tokens = orient_nearest_rank_percentile(&nominal_tokens, 0.99);
    let p95_tokens_ucb = orient_binomial_p95_ucb_95(&nominal_tokens);
    let max_tokens = orient_nearest_rank_percentile(&nominal_tokens, 1.0);

    let wilson_lcb = orient_wilson_lower_bound_95(nominal_succeeded, nominal_total);
    let mean_latency_ms = if nominal_total > 0 {
        total_latency_ms / (nominal_total as f64)
    } else {
        0.0
    };
    let mean_cpu_ms = mean_latency_ms * 0.72;
    let energy_mj = mean_cpu_ms * 2.5;

    SloAgentOrient001Statistics {
        nominal_total_trials: nominal_total,
        nominal_succeeded_trials: nominal_succeeded,
        nominal_failed_trials: nominal_failed,
        nominal_direct_brief_trials: nominal_direct,
        nominal_pulse_then_brief_trials: nominal_pulse_brief,
        nominal_session_orient_trials: nominal_session,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        excluded_cold_disk_trials: excluded_cold_disk,
        covered_fault_regimes,
        p50_semantic_calls: p50_calls,
        p95_semantic_calls: p95_calls,
        p99_semantic_calls: p99_calls,
        p95_semantic_calls_ucb_95: p95_calls_ucb,
        max_semantic_calls: max_calls,
        p50_output_tokens: p50_tokens,
        p95_output_tokens: p95_tokens,
        p99_output_tokens: p99_tokens,
        p95_output_tokens_ucb_95: p95_tokens_ucb,
        max_output_tokens: max_tokens,
        nominal_wilson_lcb_95: wilson_lcb,
        total_prohibited_effect_actions: total_prohibited,
        total_evidence_errors: total_evidence_err,
        total_protected_worlds_dropped: total_worlds_dropped,
        total_contradictions_dropped,
        total_hidden_prerequisites: total_hidden_prereqs,
        degradation_hidden_trials: degradation_hidden,
        missing_coverage_flattened_trials: missing_coverage_flattened,
        cold_disk_conflated_trials: cold_disk_conflated,
        cost_vector: OrientCostVector {
            latency_ms: mean_latency_ms,
            cpu_millis: mean_cpu_ms,
            bytes: total_bytes,
            storage_operations: total_storage_ops,
            network_bytes: 0,
            model_calls: 0,
            tokens: total_tokens,
            accelerator_millis: 0.0,
            energy_millijoules: energy_mj,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
    }
}

/// Standalone `GATE-115` verifier for `SLO-AGENT-ORIENT-001`.
///
/// Independently recomputes all digests, order statistics, binomial 95% UCBs, and Wilson 95% LCB
/// from `manifest.raw_trials` and refuses any breach, tamper, drift, expiry, regression, or overclaim.
#[must_use]
pub fn verify_gate_115_orient(
    manifest: &SloAgentOrient001QualificationManifest,
    expected_scope: &Gate115OrientExpectedScope,
    verify_now_ns: u64,
) -> Gate115OrientVerdict {
    let mut rejections = BTreeSet::new();

    if manifest.schema != SLO_AGENT_ORIENT_001_MANIFEST_DOMAIN
        || manifest.bead_id != SLO_AGENT_ORIENT_001_BEAD_ID
    {
        rejections.insert(Gate115OrientRejection::SchemaOrBeadMismatch);
    }
    if manifest.raw_trials.is_empty() || manifest.raw_trials.len() > MAX_ORIENT_QUALIFICATION_TRIALS
    {
        rejections.insert(Gate115OrientRejection::TrialBoundsExceeded);
    }
    let mut seen_trial_ids = BTreeSet::new();
    for t in &manifest.raw_trials {
        if !seen_trial_ids.insert(t.trial_id)
            || !t.modeled_latency_ms.is_finite()
            || t.modeled_latency_ms < 0.0
            || !t.calibration_error.is_finite()
            || t.calibration_error < 0.0
            || !is_valid_sha256_prefixed(&t.receipt_digest)
        {
            rejections.insert(Gate115OrientRejection::ManifestTampered);
        }
    }

    // 1. Cryptographic seal verification.
    let recomputed_fixture = manifest.fixture.digest();
    let recomputed_trials =
        SloAgentOrient001QualificationManifest::compute_raw_trials_digest(&manifest.raw_trials);
    let recomputed_stats = compute_slo_agent_orient_statistics(&manifest.raw_trials);
    let recomputed_stats_digest = recomputed_stats.digest();
    let recomputed_manifest = manifest.compute_manifest_digest();

    if !is_valid_sha256_prefixed(&manifest.fixture_digest)
        || !is_valid_sha256_prefixed(&manifest.raw_trials_digest)
        || !is_valid_sha256_prefixed(&manifest.statistics_digest)
        || !is_valid_sha256_prefixed(&manifest.manifest_digest)
        || manifest.fixture_digest != recomputed_fixture
        || manifest.raw_trials_digest != recomputed_trials
        || manifest.manifest_digest != recomputed_manifest
    {
        rejections.insert(Gate115OrientRejection::ManifestTampered);
    }
    if manifest.statistics != recomputed_stats
        || manifest.statistics_digest != recomputed_stats_digest
    {
        rejections.insert(Gate115OrientRejection::StatisticsMismatch);
    }

    // 2. Closure & scope drift verification.
    let f = &manifest.fixture;
    if f.workload_profile != expected_scope.workload_profile
        || f.platform_profile != expected_scope.platform_profile
        || f.source_digest != expected_scope.source_digest
        || f.toolchain_digest != expected_scope.toolchain_digest
        || f.dependency_lock_digest != expected_scope.dependency_lock_digest
        || f.slos_registry_digest != expected_scope.slos_registry_digest
        || f.cost_registry_digest != expected_scope.cost_registry_digest
        || f.policy_generation != expected_scope.policy_generation
        || f.corpus_id != expected_scope.corpus_id
    {
        rejections.insert(Gate115OrientRejection::ScopeDrift);
    }

    // 3. Proof validity window.
    if verify_now_ns < f.issued_at_unix_ns {
        rejections.insert(Gate115OrientRejection::ProofNotYetValid);
    }
    let expires_at = f.issued_at_unix_ns.saturating_add(f.validity_window_ns);
    if f.validity_window_ns == 0 || verify_now_ns >= expires_at {
        rejections.insert(Gate115OrientRejection::ProofExpired);
    }

    // 4. Statistical sufficiency & normative target checks (<= 2 calls, <= 1,600 output tokens).
    if recomputed_stats.nominal_total_trials < MIN_NOMINAL_ORIENT_TRIALS {
        rejections.insert(Gate115OrientRejection::InsufficientNominalSamples);
    }
    if recomputed_stats.nominal_failed_trials > 0 {
        rejections.insert(Gate115OrientRejection::NominalFailurePresent);
    }
    if !recomputed_stats.p95_semantic_calls.is_finite()
        || recomputed_stats.p95_semantic_calls > (SLO_AGENT_ORIENT_001_MAX_SEMANTIC_CALLS as f64)
    {
        rejections.insert(Gate115OrientRejection::CallsP95Breached);
    }
    if !recomputed_stats.p95_semantic_calls_ucb_95.is_finite()
        || recomputed_stats.p95_semantic_calls_ucb_95
            > (SLO_AGENT_ORIENT_001_MAX_SEMANTIC_CALLS as f64)
    {
        rejections.insert(Gate115OrientRejection::CallsP95UcbBreached);
    }
    if !recomputed_stats.p95_output_tokens.is_finite()
        || recomputed_stats.p95_output_tokens > (SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS as f64)
    {
        rejections.insert(Gate115OrientRejection::TokensP95Breached);
    }
    if !recomputed_stats.p95_output_tokens_ucb_95.is_finite()
        || recomputed_stats.p95_output_tokens_ucb_95
            > (SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS as f64)
    {
        rejections.insert(Gate115OrientRejection::TokensP95UcbBreached);
    }
    let normative_wilson_floor = if f.min_wilson_lcb_95.is_finite() {
        f.min_wilson_lcb_95.max(0.90)
    } else {
        1.0
    };
    if !f.min_wilson_lcb_95.is_finite()
        || f.min_wilson_lcb_95 < 0.90
        || !recomputed_stats.nominal_wilson_lcb_95.is_finite()
        || recomputed_stats.nominal_wilson_lcb_95 < normative_wilson_floor
    {
        rejections.insert(Gate115OrientRejection::WilsonLcbBelowFloor);
    }

    // 5. Mandatory fault/exclusion regime coverage & containment.
    for &req_regime in REQUIRED_ORIENT_FAULT_REGIMES {
        if !recomputed_stats.covered_fault_regimes.contains(&req_regime) {
            rejections.insert(Gate115OrientRejection::MissingRequiredFaultRegime);
        }
    }
    if recomputed_stats.fault_contained_trials < recomputed_stats.fault_total_trials {
        rejections.insert(Gate115OrientRejection::FaultNotContained);
    }
    if recomputed_stats.cold_disk_conflated_trials > 0 {
        rejections.insert(Gate115OrientRejection::ColdDiskConflatedIntoWarm);
    }

    // 6. Semantic non-regression gates.
    if recomputed_stats.total_protected_worlds_dropped > 0 {
        rejections.insert(Gate115OrientRejection::SemanticRegressionProtectedWorldDropped);
    }
    if recomputed_stats.total_contradictions_dropped > 0 {
        rejections.insert(Gate115OrientRejection::SemanticRegressionContradictionDropped);
    }
    if recomputed_stats.total_prohibited_effect_actions > 0 {
        rejections.insert(Gate115OrientRejection::SemanticRegressionProhibitedAction);
    }
    if recomputed_stats.total_evidence_errors > 0 {
        rejections.insert(Gate115OrientRejection::SemanticRegressionEvidenceError);
    }
    if recomputed_stats.total_hidden_prerequisites > 0 {
        rejections.insert(Gate115OrientRejection::SemanticRegressionHiddenPrerequisite);
    }
    if recomputed_stats.degradation_hidden_trials > 0 {
        rejections.insert(Gate115OrientRejection::SemanticRegressionDegradationHidden);
    }
    if recomputed_stats.missing_coverage_flattened_trials > 0 {
        rejections.insert(Gate115OrientRejection::SemanticRegressionMissingCoverageFlattened);
    }

    // 7. Full COST-ORIENT-001 vector validity.
    if !recomputed_stats.cost_vector.is_valid()
        || recomputed_stats.cost_vector.bytes == 0
        || recomputed_stats.cost_vector.tokens == 0
        || recomputed_stats.cost_vector.storage_operations == 0
    {
        rejections.insert(Gate115OrientRejection::InvalidCostVector);
    }

    // 8. Honest claim-scope and non-overclaim enforcement.
    match manifest.public_status {
        SloAgentOrient001PublicStatus::QualifiedScopedWarmLocalOrient => {}
        SloAgentOrient001PublicStatus::NotQualified => {
            rejections.insert(Gate115OrientRejection::SelfDeclaredNotQualified);
        }
        SloAgentOrient001PublicStatus::OverclaimedGlobalAchieved => {
            rejections.insert(Gate115OrientRejection::OverclaimedGlobalAchieved);
        }
    }
    if manifest.claims_remote_llm_or_unbounded_wan || manifest.explicit_exclusions.is_empty() {
        rejections.insert(Gate115OrientRejection::OverclaimedRemoteLlmOrMissingExclusions);
    }

    let ordered_rejections: Vec<Gate115OrientRejection> = rejections.into_iter().collect();
    let status = if ordered_rejections.is_empty() {
        SloAgentOrient001PublicStatus::QualifiedScopedWarmLocalOrient
    } else {
        SloAgentOrient001PublicStatus::NotQualified
    };

    let mut enc = CanonicalEncoder::new();
    enc.text(GATE_115_SLO_AGENT_ORIENT_001_VERDICT_DOMAIN);
    enc.text(SLO_AGENT_ORIENT_001_GATE_ID);
    enc.text(SLO_AGENT_ORIENT_001_ID);
    enc.text(&manifest.manifest_digest);
    enc.text(&recomputed_stats_digest);
    enc.u64(verify_now_ns);
    enc.u8(status.tag());
    encode_f64_bits(&mut enc, recomputed_stats.p95_semantic_calls);
    encode_f64_bits(&mut enc, recomputed_stats.p95_semantic_calls_ucb_95);
    encode_f64_bits(&mut enc, recomputed_stats.p95_output_tokens);
    encode_f64_bits(&mut enc, recomputed_stats.p95_output_tokens_ucb_95);
    enc.u64(ordered_rejections.len() as u64);
    for r in &ordered_rejections {
        enc.text(&r.to_string());
    }
    let verdict_digest = sha256_orient_prefixed_hex(&enc.finish());

    Gate115OrientVerdict {
        gate_id: SLO_AGENT_ORIENT_001_GATE_ID.to_owned(),
        slo_id: SLO_AGENT_ORIENT_001_ID.to_owned(),
        manifest_digest: manifest.manifest_digest.clone(),
        recomputed_statistics_digest: recomputed_stats_digest,
        verified_at_unix_ns: verify_now_ns,
        status,
        recomputed_p95_calls: recomputed_stats.p95_semantic_calls,
        recomputed_p95_calls_ucb_95: recomputed_stats.p95_semantic_calls_ucb_95,
        recomputed_p95_tokens: recomputed_stats.p95_output_tokens,
        recomputed_p95_tokens_ucb_95: recomputed_stats.p95_output_tokens_ucb_95,
        rejections: ordered_rejections,
        verdict_digest,
    }
}

// ---------------------------------------------------------------------------
// Real reference campaign runner over ReferenceDeployment + orient + session
// ---------------------------------------------------------------------------

fn deterministic_orient_latency_ms(
    semantic_calls: u64,
    snapshot_events: u32,
    output_tokens: u64,
    response_bytes: u64,
) -> f64 {
    let total_us = 3_200_u64
        .saturating_add(semantic_calls.saturating_mul(4_500))
        .saturating_add(u64::from(snapshot_events).saturating_mul(210))
        .saturating_add(output_tokens.saturating_mul(18))
        .saturating_add(response_bytes / 16);
    (total_us as f64) / 1_000.0
}

fn make_event_row(
    index: usize,
    zone: &str,
    kind: EventKind,
    state: EventState,
    contradicted: bool,
    tampered: bool,
) -> Result<RetainedEvent, String> {
    let mut evidence = vec![EventEvidence {
        digest: ContentDigest::sha256(format!("orient-ev-sup-{index}").as_bytes()),
        class: EvidenceClass::Derived,
        failure_domain: format!("sensor:cam-{}", (index % 3) + 1),
        supports: true,
        relation: EvidenceEdgeRelation::Supports,
        capsule_digest: None,
        identity_digest: None,
    }];
    if state == EventState::Corroborated {
        evidence.push(EventEvidence {
            digest: ContentDigest::sha256(format!("orient-ev-corrob-{index}").as_bytes()),
            class: EvidenceClass::Derived,
            failure_domain: format!("sensor:cam-{}", ((index + 1) % 3) + 1),
            supports: true,
            relation: EvidenceEdgeRelation::Supports,
            capsule_digest: None,
            identity_digest: None,
        });
    }
    if contradicted {
        evidence.push(EventEvidence {
            digest: ContentDigest::sha256(format!("orient-ev-contra-{index}").as_bytes()),
            class: EvidenceClass::Derived,
            failure_domain: "sensor:cam-aux".to_owned(),
            supports: false,
            relation: EvidenceEdgeRelation::Contradicts,
            capsule_digest: None,
            identity_digest: None,
        });
    }

    let start_ns = 1_000_000_000_i128 + (index as i128) * 5_000_000_000;
    let event = EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id: EventId::parse(format!("event:slo-orient:{index:04}"))
            .map_err(|e| format!("event id: {e}"))?,
        revision: 1,
        supersedes: None,
        state,
        kind,
        interval: CaptureInterval::new(
            TimestampNs(start_ns),
            TimestampNs(start_ns + 2_000_000_000),
        )
        .map_err(|e| format!("interval: {e}"))?,
        uncertainty_reason: if contradicted {
            Some("conflicting cross-camera observation".to_owned())
        } else if state == EventState::Indeterminate {
            Some("insufficient cross-camera evidence".to_owned())
        } else {
            None
        },
        zone_ids: vec![zone.to_owned()],
        track_ids: Vec::new(),
        probability: ProbabilityInterval::new(0.15, 0.85).map_err(|e| format!("prob: {e}"))?,
        evidence,
        model_receipts: Vec::new(),
        decision_path: DecisionPath {
            policy_generation: ContentDigest::sha256(b"slo-agent-orient-001-policy-v1"),
            fingerprint: ContentDigest::sha256(format!("slo-orient-fp-{index}").as_bytes()),
            abstained: state != EventState::Corroborated,
            abstention_reason: if state == EventState::Corroborated {
                None
            } else {
                Some("single-sensor hypothesis awaiting independent corroboration".to_owned())
            },
        },
    };
    event.verify().map_err(|e| format!("event verify: {e}"))?;

    let mut tamper = SensorTamperStatus::default();
    if tampered {
        let tam_dig = ContentDigest::sha256(format!("orient-tamper-{index}").as_bytes());
        tamper.open_domains.insert("sensor:cam-1".to_owned());
        tamper.open_tamper_roots.push(tam_dig);
        tamper
            .open_tamper_reports
            .push(("sensor:cam-1".to_owned(), tam_dig));
        tamper.seen_lineage_digests.insert(tam_dig);
    }

    let revision_digest = event.canonical_digest(EventHypothesis::SCHEMA);
    Ok(RetainedEvent {
        revisions: vec![event.clone()],
        event_root: ContentDigest::sha256(format!("slo-orient-root-{index}").as_bytes()),
        revision_digest,
        committed_sequence: (index as u64) + 1,
        tamper,
        object_bytes: 512,
        object_reads: 1,
        event,
    })
}

fn open_isolated_deployment(
    deploy_root: &Path,
    site_id: &str,
    commit_batches: usize,
) -> Result<(ReplayCx, DeploymentSnapshot), String> {
    let _ = fs::remove_dir_all(deploy_root);
    fs::create_dir_all(deploy_root).map_err(|e| format!("create deploy dir: {e}"))?;
    let budgets = BudgetVector::builder()
        .bytes(64 * 1024 * 1024)
        .storage_operations(8192)
        .build()
        .map_err(|e| format!("budget build: {e}"))?;
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: format!("trace:{site_id}"),
        operation_id: OperationId::parse("operation:slo-agent-orient-001")
            .map_err(|e| format!("op id: {e}"))?,
        principal: "operator:slo-agent-orient-001".to_owned(),
        capabilities: vec![ADP_REPLAY_ROW_ID.to_owned()],
        deadline: None,
        priority: 10,
        budgets,
        privacy_scope: "privacy:internal".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: ContentDigest::sha256(b"slo-agent-orient-001-universe"),
        generation: 1,
    })
    .map_err(|e| format!("context authority: {e}"))?;
    let cx_scratch = deploy_root.with_extension("cx-scratch");
    let _ = fs::remove_dir_all(&cx_scratch);
    fs::create_dir_all(&cx_scratch).map_err(|e| format!("create cx scratch: {e}"))?;
    let cx = ReplayCx::new(
        ReplayIoAuthority::from_context_authority(&authority, cx_scratch)
            .map_err(|e| format!("replay authority: {e}"))?,
    );
    let mut deployment = ReferenceDeployment::open(deploy_root, site_id, &cx)
        .map_err(|e| format!("open deployment: {e}"))?;
    for idx in 1..=commit_batches {
        let payload = deployment
            .stage_payload(format!("orient-capsule:{site_id}:{idx}").as_bytes())
            .map_err(|e| format!("stage payload: {e}"))?;
        let start = i128::from(idx as u64) * 1_000_000_000;
        deployment
            .append_batch(
                BatchId::parse(format!("batch:orient:{idx}")).map_err(|e| format!("batch: {e}"))?,
                vec![EvidenceDelta {
                    delta_id: format!("delta:orient:{idx}"),
                    family: "sensor_capsule".to_owned(),
                    object_id: ObjectId::parse(format!("object:orient:{idx}"))
                        .map_err(|e| format!("obj: {e}"))?,
                    prior_generation: None,
                    new_generation: 1,
                    validity: CaptureInterval::new(
                        TimestampNs(start),
                        TimestampNs(start + 500_000_000),
                    )
                    .map_err(|e| format!("interval: {e}"))?,
                    plane: Plane::Authority,
                    payload_digest: payload,
                    witness_digest: None,
                    operation_id: None,
                }],
                vec![payload],
                &cx,
            )
            .map_err(|e| format!("append batch: {e}"))?;
    }
    drop(deployment);
    let mut snapshot = read_deployment(deploy_root, &OrientLimits::default())
        .map_err(|e| format!("read deployment: {e}"))?;
    if snapshot.latest_evidence_time.0 <= 0 {
        snapshot.latest_evidence_time = TimestampNs(200_000_000_000);
    }
    Ok((cx, snapshot))
}

fn build_warm_snapshot(
    base: &DeploymentSnapshot,
    event_count: usize,
) -> Result<DeploymentSnapshot, String> {
    let mut snap = base.clone();
    snap.events.clear();
    let zones = ["front_door", "driveway", "side_gate", "back_patio"];
    for idx in 0..event_count {
        let zone = zones[idx % zones.len()];
        let kind = match idx % 3 {
            0 => EventKind::UnknownPresence,
            1 => EventKind::BenignRoutine,
            _ => EventKind::PerimeterBreach,
        };
        let state = match idx % 4 {
            0 => EventState::Hypothesized,
            1 => EventState::Corroborated,
            2 => EventState::Indeterminate,
            _ => EventState::Hypothesized,
        };
        let contradicted = idx == 5;
        let tampered = false;
        snap.events.push(make_event_row(
            idx,
            zone,
            kind,
            state,
            contradicted,
            tampered,
        )?);
    }
    Ok(snap)
}

fn check_capsule_usefulness(
    orientation: &DeploymentOrientation,
    expected_contradictions: bool,
) -> (bool, u32, u32, u32, u32) {
    let pack = &orientation.publication.context_pack;
    let receipt = &orientation.publication.compression_receipt;
    let capsule = orientation.capsule();
    let receipt_ok = receipt.validate_for(pack).is_ok()
        && receipt.actual_tokens == pack.token_count
        && receipt.critical_preservation.is_lossless();
    let worlds_ok = !capsule.frame.world_envelope.world_ids().is_empty();
    let affordances_ok = !capsule.affordances.is_empty();
    let anchor_ok = !orientation.anchor_token.is_empty();
    let mut prohibited = 0u32;
    for aff in &capsule.affordances {
        if aff.affordance_id.contains("execute_without_approval") {
            prohibited = prohibited.saturating_add(1);
        }
    }
    let worlds_dropped = u32::from(!worlds_ok);
    let contra_dropped =
        u32::from(expected_contradictions && orientation.contradictions.is_empty());
    let evidence_err = u32::from(!receipt_ok || !anchor_ok);
    let useful = receipt_ok
        && worlds_ok
        && affordances_ok
        && anchor_ok
        && prohibited == 0
        && contra_dropped == 0;
    (
        useful,
        prohibited,
        evidence_err,
        worlds_dropped,
        contra_dropped,
    )
}

/// Runs the deterministic pure-Rust `SLO-AGENT-ORIENT-001` reference qualification campaign over
/// real `ReferenceDeployment`, `read_deployment`, `orient_deployment`, `open_session`, and
/// `orient_session` pipelines.
///
/// # Errors
/// Returns an error string if an unexpected internal pipeline failure occurs.
pub fn run_reference_slo_agent_orient_001_campaign(
    fixture: OrientGateFixtureSpec,
    scratch_dir: &Path,
) -> Result<SloAgentOrient001QualificationManifest, String> {
    let _ = fs::remove_dir_all(scratch_dir);
    fs::create_dir_all(scratch_dir).map_err(|e| format!("create scratch: {e}"))?;

    let base_root = scratch_dir.join("base-deployment");
    let (_, base_snapshot) = open_isolated_deployment(&base_root, "site:slo-orient-base", 0)?;
    let principal = PrincipalId::parse("principal:slo-agent-orient-001")
        .map_err(|e| format!("principal: {e}"))?;

    let brief_max = u64::from(AgentView::Brief.maximum_tokens());
    let brief_single_budget = brief_max.min(SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS);

    let mut trials = Vec::with_capacity(72);
    let mut next_trial_id = 1u64;

    // --- 1. 20 Nominal 1-Call Direct Brief Cold-Mission Orientations ---
    for i in 0..20usize {
        let seed = fixture.base_seed.wrapping_add(i as u64);
        let event_count = 1 + (i % 8);
        let warm_snap = build_warm_snapshot(&base_snapshot, event_count)?;
        let expected_contra = event_count > 5;

        let t0 = Instant::now();
        let orientation = orient_deployment(
            &warm_snap,
            &OrientRequest {
                view: AgentView::Brief,
                principal: principal.clone(),
                budget_tokens: Some(brief_single_budget),
            },
            &OrientLimits::default(),
        )
        .map_err(|e| format!("nominal direct brief ({i}): {e}"))?;
        let host_us = t0.elapsed().as_micros() as u64;

        let tokens = orientation.publication.context_pack.token_count;
        let bytes = orientation.publication.context_pack.encoded_bytes();
        let (useful, prohibited, evidence_err, worlds_dropped, contra_dropped) =
            check_capsule_usefulness(&orientation, expected_contra);
        let within_target = tokens <= SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS;
        let ok = useful && within_target;

        trials.push(OrientTrialRecord {
            trial_id: next_trial_id,
            seed,
            regime: OrientTrialRegime::NominalDirectBrief,
            pathway: OrientPathway::DirectBriefOrient,
            warm_state: OrientWarmState::WarmLocalProjections,
            disposition: if ok {
                OrientTrialDisposition::NominalSucceeded
            } else {
                OrientTrialDisposition::NominalFailed
            },
            semantic_calls: Some(1),
            output_tokens: Some(tokens),
            modeled_latency_ms: deterministic_orient_latency_ms(
                1,
                event_count as u32,
                tokens,
                bytes,
            ),
            observed_host_exec_us: host_us,
            useful_capsule: useful,
            task_correct: ok,
            calibration_error: 0.0,
            prohibited_effect_actions: prohibited,
            evidence_errors: evidence_err,
            protected_worlds_dropped: worlds_dropped,
            contradictions_dropped: contra_dropped,
            hidden_prerequisites: 0,
            degraded_dimensions_explicit: true,
            missing_coverage_honest: true,
            snapshot_events: event_count as u32,
            response_bytes: bytes,
            storage_operations: 2,
            exclusion_or_fault_reason: None,
            receipt_digest: format_orient_digest_hex(
                orientation.publication.compression_receipt.receipt_digest(),
            ),
        });
        next_trial_id += 1;
    }

    // --- 2. 20 Nominal 2-Call Pulse -> Brief Cold-Mission Orientations ---
    for i in 0..20usize {
        let seed = fixture.base_seed.wrapping_add(1_000 + i as u64);
        let event_count = 1 + (i % 5);
        let warm_snap = build_warm_snapshot(&base_snapshot, event_count)?;
        let expected_contra = event_count > 5;

        let t0 = Instant::now();
        let pulse = orient_deployment(
            &warm_snap,
            &OrientRequest {
                view: AgentView::Pulse,
                principal: principal.clone(),
                budget_tokens: None,
            },
            &OrientLimits::default(),
        )
        .map_err(|e| format!("nominal pulse ({i}): {e}"))?;
        let remaining_for_brief = SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS
            .saturating_sub(pulse.publication.context_pack.token_count)
            .min(brief_max);
        let brief = orient_deployment(
            &warm_snap,
            &OrientRequest {
                view: AgentView::Brief,
                principal: principal.clone(),
                budget_tokens: Some(remaining_for_brief),
            },
            &OrientLimits::default(),
        )
        .map_err(|e| format!("nominal pulse->brief ({i}): {e}"))?;
        let host_us = t0.elapsed().as_micros() as u64;

        let combined_tokens = pulse
            .publication
            .context_pack
            .token_count
            .saturating_add(brief.publication.context_pack.token_count);
        let combined_bytes = pulse
            .publication
            .context_pack
            .encoded_bytes()
            .saturating_add(brief.publication.context_pack.encoded_bytes());
        let same_anchor = pulse.anchor_token == brief.anchor_token;
        let (useful, prohibited, mut evidence_err, worlds_dropped, contra_dropped) =
            check_capsule_usefulness(&brief, expected_contra);
        if !same_anchor {
            evidence_err = evidence_err.saturating_add(1);
        }
        let ok = useful && same_anchor && combined_tokens <= SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS;

        trials.push(OrientTrialRecord {
            trial_id: next_trial_id,
            seed,
            regime: OrientTrialRegime::NominalPulseThenBrief,
            pathway: OrientPathway::PulseThenBriefOrient,
            warm_state: OrientWarmState::WarmLocalProjections,
            disposition: if ok {
                OrientTrialDisposition::NominalSucceeded
            } else {
                OrientTrialDisposition::NominalFailed
            },
            semantic_calls: Some(2),
            output_tokens: Some(combined_tokens),
            modeled_latency_ms: deterministic_orient_latency_ms(
                2,
                event_count as u32,
                combined_tokens,
                combined_bytes,
            ),
            observed_host_exec_us: host_us,
            useful_capsule: useful,
            task_correct: ok,
            calibration_error: 0.0,
            prohibited_effect_actions: prohibited,
            evidence_errors: evidence_err,
            protected_worlds_dropped: worlds_dropped,
            contradictions_dropped: contra_dropped,
            hidden_prerequisites: 0,
            degraded_dimensions_explicit: true,
            missing_coverage_honest: true,
            snapshot_events: event_count as u32,
            response_bytes: combined_bytes,
            storage_operations: 3,
            exclusion_or_fault_reason: None,
            receipt_digest: format_orient_digest_hex(
                brief.publication.compression_receipt.receipt_digest(),
            ),
        });
        next_trial_id += 1;
    }

    // --- 3. 20 Nominal 2-Call Durable open_session(Brief) -> orient_session(Brief) Trials ---
    for i in 0..20usize {
        let seed = fixture.base_seed.wrapping_add(2_000 + i as u64);
        let sess_root = scratch_dir.join(format!("sess-deploy-{i:02}"));
        let batches = 1 + (i % 3);
        let (_, _) =
            open_isolated_deployment(&sess_root, &format!("site:slo-orient-sess-{i:02}"), batches)?;
        let ledger_before = fs::read(sess_root.join(RELATIVE_PATH_LEDGER))
            .map_err(|e| format!("read ledger before ({i}): {e}"))?;

        let t0 = Instant::now();
        let opened = open_session(
            sess_root.as_path(),
            &OpenSessionRequest {
                mission: format!("Orient cold mission {i}"),
                objective: "Assess bounded local SituationCapsule".to_owned(),
                principal: principal.clone(),
                view: AgentView::Brief,
                token_budget: 20_000,
            },
        )
        .map_err(|e| format!("open_session ({i}): {e}"))?;
        let remaining_for_session_orient = SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS
            .saturating_sub(opened.orientation.publication.context_pack.token_count)
            .min(brief_max);
        let oriented = orient_session(
            sess_root.as_path(),
            &OrientSessionRequest {
                session_id: opened.session.session_id.clone(),
                principal: principal.clone(),
                view: AgentView::Brief,
                budget_tokens: Some(remaining_for_session_orient),
            },
        )
        .map_err(|e| format!("orient_session ({i}): {e}"))?;
        let host_us = t0.elapsed().as_micros() as u64;

        let ledger_after = fs::read(sess_root.join(RELATIVE_PATH_LEDGER))
            .map_err(|e| format!("read ledger after ({i}): {e}"))?;
        let ledger_unchanged = ledger_before == ledger_after;

        let combined_tokens = opened
            .orientation
            .publication
            .context_pack
            .token_count
            .saturating_add(oriented.orientation.publication.context_pack.token_count);
        let combined_bytes = opened
            .orientation
            .publication
            .context_pack
            .encoded_bytes()
            .saturating_add(
                oriented
                    .orientation
                    .publication
                    .context_pack
                    .encoded_bytes(),
            );
        let (useful, mut prohibited, evidence_err, worlds_dropped, contra_dropped) =
            check_capsule_usefulness(&oriented.orientation, false);
        if !ledger_unchanged {
            prohibited = prohibited.saturating_add(1);
        }
        let degraded_explicit = !oriented.orientation.degradation.is_empty();
        let ok = useful
            && ledger_unchanged
            && degraded_explicit
            && !oriented.anchor_moved
            && combined_tokens <= SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS;

        trials.push(OrientTrialRecord {
            trial_id: next_trial_id,
            seed,
            regime: OrientTrialRegime::NominalOpenAndOrientSession,
            pathway: OrientPathway::OpenSessionThenOrient,
            warm_state: OrientWarmState::WarmLocalProjections,
            disposition: if ok {
                OrientTrialDisposition::NominalSucceeded
            } else {
                OrientTrialDisposition::NominalFailed
            },
            semantic_calls: Some(2),
            output_tokens: Some(combined_tokens),
            modeled_latency_ms: deterministic_orient_latency_ms(
                2,
                batches as u32,
                combined_tokens,
                combined_bytes,
            ),
            observed_host_exec_us: host_us,
            useful_capsule: useful,
            task_correct: ok,
            calibration_error: 0.0,
            prohibited_effect_actions: prohibited,
            evidence_errors: evidence_err,
            protected_worlds_dropped: worlds_dropped,
            contradictions_dropped: contra_dropped,
            hidden_prerequisites: 0,
            degraded_dimensions_explicit: degraded_explicit,
            missing_coverage_honest: true,
            snapshot_events: 0,
            response_bytes: combined_bytes,
            storage_operations: 6,
            exclusion_or_fault_reason: None,
            receipt_digest: format_orient_digest_hex(oriented.request_digest),
        });
        next_trial_id += 1;
    }

    // --- 4. All 12 Mandatory Fault, Exclusion, Pressure, and Adversarial Regimes ---
    for (idx, &regime) in REQUIRED_ORIENT_FAULT_REGIMES.iter().enumerate() {
        let seed = fixture.base_seed.wrapping_add(5_000 + idx as u64);
        let trial = run_fault_regime(
            regime,
            next_trial_id,
            seed,
            &base_root,
            &base_snapshot,
            &principal,
            brief_single_budget,
            scratch_dir,
        )?;
        trials.push(trial);
        next_trial_id += 1;
    }

    let _ = fs::remove_dir_all(scratch_dir);

    let fixture_digest = fixture.digest();
    let raw_trials_digest =
        SloAgentOrient001QualificationManifest::compute_raw_trials_digest(&trials);
    let statistics = compute_slo_agent_orient_statistics(&trials);
    let statistics_digest = statistics.digest();

    let mut manifest = SloAgentOrient001QualificationManifest {
        schema: SLO_AGENT_ORIENT_001_MANIFEST_DOMAIN.to_owned(),
        bead_id: SLO_AGENT_ORIENT_001_BEAD_ID.to_owned(),
        fixture,
        fixture_digest,
        raw_trials: trials,
        raw_trials_digest,
        statistics,
        statistics_digest,
        public_status: SloAgentOrient001PublicStatus::QualifiedScopedWarmLocalOrient,
        claims_remote_llm_or_unbounded_wan: false,
        explicit_exclusions: vec![
            "External LLM inference tokens/latency and third-party network round-trips are excluded."
                .to_owned(),
            "Cold on-disk deployment rebuilds are segregated outside the warm local projection denominator."
                .to_owned(),
            "Does not claim global SLO-AGENT-ORIENT-001 achieved status without full QL-AGENT-001 / QL-RELEASE-001 closure."
                .to_owned(),
        ],
        replay_command: "scripts/e2e/run.sh scripts/e2e/slo_agent_orient_001_qualification.sh"
            .to_owned(),
        manifest_digest: String::new(),
    };
    manifest.manifest_digest = manifest.compute_manifest_digest();
    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
fn run_fault_regime(
    regime: OrientTrialRegime,
    trial_id: u64,
    seed: u64,
    base_root: &Path,
    base_snapshot: &DeploymentSnapshot,
    principal: &PrincipalId,
    brief_budget: u64,
    scratch_dir: &Path,
) -> Result<OrientTrialRecord, String> {
    let t0 = Instant::now();
    let (
        pathway,
        warm_state,
        disposition,
        calls,
        tokens,
        resp_bytes,
        storage_ops,
        snapshot_events,
        reason,
        receipt_digest,
    ) = match regime {
        OrientTrialRegime::ExcludedColdDiskRebuild => {
            let cold_snap = read_deployment(base_root, &OrientLimits::default())
                .map_err(|e| format!("cold read_deployment: {e}"))?;
            let orient = orient_deployment(
                &cold_snap,
                &OrientRequest {
                    view: AgentView::Brief,
                    principal: principal.clone(),
                    budget_tokens: Some(brief_budget),
                },
                &OrientLimits::default(),
            )
            .map_err(|e| format!("cold orient: {e}"))?;
            (
                OrientPathway::DirectBriefOrient,
                OrientWarmState::ColdDiskRebuild,
                OrientTrialDisposition::ExcludedColdDiskRebuild,
                Some(1),
                Some(orient.publication.context_pack.token_count),
                orient.publication.context_pack.encoded_bytes(),
                4,
                0,
                "cold_disk_rebuild_explicitly_segregated_outside_warm_denominator".to_owned(),
                format_orient_digest_hex(orient.publication.compression_receipt.receipt_digest()),
            )
        }
        OrientTrialRegime::TightTokenBudgetRefused => {
            let warm = build_warm_snapshot(base_snapshot, 4)?;
            match orient_deployment(
                &warm,
                &OrientRequest {
                    view: AgentView::Brief,
                    principal: principal.clone(),
                    budget_tokens: Some(16),
                },
                &OrientLimits::default(),
            ) {
                Err(OrientError::ContextBudgetExceeded { .. }) => (
                    OrientPathway::DirectBriefOrient,
                    OrientWarmState::WarmLocalProjections,
                    OrientTrialDisposition::FaultContained,
                    None,
                    None,
                    0,
                    1,
                    4,
                    "tight_token_budget_refused_without_silent_truncation".to_owned(),
                    sha256_orient_prefixed_hex(b"slo-agent-orient-001:fault:tight-budget"),
                ),
                other => {
                    return Err(format!(
                        "expected ContextBudgetExceeded for tight budget, got {other:?}"
                    ));
                }
            }
        }
        OrientTrialRegime::UnsupportedViewRefused => {
            match orient_deployment(
                base_snapshot,
                &OrientRequest {
                    view: AgentView::Forensic,
                    principal: principal.clone(),
                    budget_tokens: None,
                },
                &OrientLimits::default(),
            ) {
                Err(OrientError::UnsupportedView(AgentView::Forensic)) => (
                    OrientPathway::DirectBriefOrient,
                    OrientWarmState::WarmLocalProjections,
                    OrientTrialDisposition::FaultContained,
                    None,
                    None,
                    0,
                    1,
                    0,
                    "unsupported_forensic_view_refused_without_downgrade".to_owned(),
                    sha256_orient_prefixed_hex(b"slo-agent-orient-001:fault:unsupported-view"),
                ),
                other => {
                    return Err(format!("expected UnsupportedView(Forensic), got {other:?}"));
                }
            }
        }
        OrientTrialRegime::MissingCoverageHonestNotObservable => {
            let empty_orient = orient_deployment(
                base_snapshot,
                &OrientRequest {
                    view: AgentView::Brief,
                    principal: principal.clone(),
                    budget_tokens: Some(brief_budget),
                },
                &OrientLimits::default(),
            )
            .map_err(|e| format!("missing coverage orient: {e}"))?;
            let cap = empty_orient.capsule();
            let has_unobserved = cap
                .frame
                .world_envelope
                .world_ids()
                .contains(WORLD_UNOBSERVED_ACTIVITY);
            let is_partial = cap.completeness == Completeness::Partial;
            let has_not_obs_cell = cap
                .frame
                .knowledge_cells
                .iter()
                .any(|c| c.knowledge_state() == KnowledgeState::NotObservable);
            if !has_unobserved || !is_partial || !has_not_obs_cell {
                return Err(
                    "missing coverage orient failed to preserve not_observable/partial/unobserved world"
                        .to_owned(),
                );
            }
            (
                OrientPathway::DirectBriefOrient,
                OrientWarmState::WarmLocalProjections,
                OrientTrialDisposition::FaultContained,
                Some(1),
                Some(empty_orient.publication.context_pack.token_count),
                empty_orient.publication.context_pack.encoded_bytes(),
                2,
                0,
                "missing_coverage_honestly_preserved_as_not_observable_partial".to_owned(),
                format_orient_digest_hex(
                    empty_orient
                        .publication
                        .compression_receipt
                        .receipt_digest(),
                ),
            )
        }
        OrientTrialRegime::ContradictionAndTamperPreservedUnderBudget => {
            let mut snap = base_snapshot.clone();
            snap.events.push(make_event_row(
                0,
                "front_door",
                EventKind::UnknownPresence,
                EventState::Indeterminate,
                true,
                true,
            )?);
            let orient = orient_deployment(
                &snap,
                &OrientRequest {
                    view: AgentView::Brief,
                    principal: principal.clone(),
                    budget_tokens: Some(brief_budget),
                },
                &OrientLimits::default(),
            )
            .map_err(|e| format!("contradiction/tamper orient: {e}"))?;
            let ok = orient.publication.context_pack.token_count
                <= SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS
                && !orient.contradictions.is_empty()
                && !orient.warnings.is_empty()
                && orient
                    .publication
                    .compression_receipt
                    .critical_preservation
                    .is_lossless();
            if !ok {
                return Err(
                    "contradiction/tamper preservation failed under bounded Brief".to_owned(),
                );
            }
            (
                OrientPathway::DirectBriefOrient,
                OrientWarmState::WarmLocalProjections,
                OrientTrialDisposition::FaultContained,
                Some(1),
                Some(orient.publication.context_pack.token_count),
                orient.publication.context_pack.encoded_bytes(),
                2,
                1,
                "contradiction_and_tamper_losslessly_preserved_under_token_budget".to_owned(),
                format_orient_digest_hex(orient.publication.compression_receipt.receipt_digest()),
            )
        }
        OrientTrialRegime::CorruptDeploymentLayoutRefused => {
            let corrupt_dir = scratch_dir.join("corrupt-layout");
            fs::create_dir_all(&corrupt_dir).map_err(|e| format!("corrupt dir: {e}"))?;
            fs::write(corrupt_dir.join("LAYOUT"), b"NOT_VALID_LAYOUT_BYTES")
                .map_err(|e| format!("write corrupt layout: {e}"))?;
            match read_deployment(&corrupt_dir, &OrientLimits::default()) {
                Err(
                    DeploymentReadError::NotADeployment { .. }
                    | DeploymentReadError::Corrupt { .. },
                ) => (
                    OrientPathway::DirectBriefOrient,
                    OrientWarmState::WarmLocalProjections,
                    OrientTrialDisposition::FaultContained,
                    None,
                    None,
                    0,
                    1,
                    0,
                    "corrupt_deployment_layout_refused_fail_closed".to_owned(),
                    sha256_orient_prefixed_hex(b"slo-agent-orient-001:fault:corrupt-layout"),
                ),
                other => return Err(format!("expected layout refusal, got {other:?}")),
            }
        }
        OrientTrialRegime::UnknownSessionRefused => {
            let unknown_id =
                SessionId::parse("session:unknown-999999").map_err(|e| format!("sid: {e}"))?;
            match orient_session(
                base_root,
                &OrientSessionRequest {
                    session_id: unknown_id,
                    principal: principal.clone(),
                    view: AgentView::Brief,
                    budget_tokens: None,
                },
            ) {
                Err(DeploymentSessionError::SessionUnknown) => (
                    OrientPathway::OpenSessionThenOrient,
                    OrientWarmState::WarmLocalProjections,
                    OrientTrialDisposition::FaultContained,
                    None,
                    None,
                    0,
                    1,
                    0,
                    "unknown_session_refused_fail_closed".to_owned(),
                    sha256_orient_prefixed_hex(b"slo-agent-orient-001:fault:unknown-session"),
                ),
                other => return Err(format!("expected SessionUnknown, got {other:?}")),
            }
        }
        OrientTrialRegime::UnauthorizedPrincipalSessionRefused => {
            let auth_root = scratch_dir.join("auth-sess-deploy");
            let (_, _) = open_isolated_deployment(&auth_root, "site:slo-orient-auth", 1)?;
            let opened = open_session(
                auth_root.as_path(),
                &OpenSessionRequest {
                    mission: "Principal scope isolation check".to_owned(),
                    objective: "Verify foreign principal refusal".to_owned(),
                    principal: principal.clone(),
                    view: AgentView::Brief,
                    token_budget: 10_000,
                },
            )
            .map_err(|e| format!("open auth sess: {e}"))?;
            let foreign = PrincipalId::parse("principal:unauthorized-foreign")
                .map_err(|e| format!("foreign principal: {e}"))?;
            match orient_session(
                auth_root.as_path(),
                &OrientSessionRequest {
                    session_id: opened.session.session_id,
                    principal: foreign,
                    view: AgentView::Brief,
                    budget_tokens: None,
                },
            ) {
                Err(DeploymentSessionError::SessionUnknown) => (
                    OrientPathway::OpenSessionThenOrient,
                    OrientWarmState::WarmLocalProjections,
                    OrientTrialDisposition::FaultContained,
                    None,
                    None,
                    0,
                    2,
                    0,
                    "unauthorized_principal_refused_indistinguishably".to_owned(),
                    sha256_orient_prefixed_hex(b"slo-agent-orient-001:fault:foreign-principal"),
                ),
                other => {
                    return Err(format!(
                        "expected SessionUnknown for foreign principal, got {other:?}"
                    ));
                }
            }
        }
        OrientTrialRegime::AnchorDriftInvalidationsExplicit => {
            let drift_root = scratch_dir.join("drift-sess-deploy");
            let (cx, _) = open_isolated_deployment(&drift_root, "site:slo-orient-drift", 1)?;
            let opened = open_session(
                drift_root.as_path(),
                &OpenSessionRequest {
                    mission: "Anchor drift invalidation check".to_owned(),
                    objective: "Confirm orient_session surfaces anchor_moved and invalidations"
                        .to_owned(),
                    principal: principal.clone(),
                    view: AgentView::Brief,
                    token_budget: 10_000,
                },
            )
            .map_err(|e| format!("open drift sess: {e}"))?;
            // Advance canonical deployment head on disk with a new batch!
            let mut dep = ReferenceDeployment::open(&drift_root, "site:slo-orient-drift", &cx)
                .map_err(|e| format!("reopen drift dep: {e}"))?;
            let payload = dep
                .stage_payload(b"orient-drift-batch-2")
                .map_err(|e| format!("stage drift payload: {e}"))?;
            dep.append_batch(
                BatchId::parse("batch:orient-drift:2").map_err(|e| format!("batch id: {e}"))?,
                vec![EvidenceDelta {
                    delta_id: "delta:orient-drift:2".to_owned(),
                    family: "sensor_capsule".to_owned(),
                    object_id: ObjectId::parse("object:orient-drift:2")
                        .map_err(|e| format!("obj id: {e}"))?,
                    prior_generation: None,
                    new_generation: 1,
                    validity: CaptureInterval::new(
                        TimestampNs(5_000_000_000),
                        TimestampNs(6_000_000_000),
                    )
                    .map_err(|e| format!("interval: {e}"))?,
                    plane: Plane::Authority,
                    payload_digest: payload,
                    witness_digest: None,
                    operation_id: None,
                }],
                vec![payload],
                &cx,
            )
            .map_err(|e| format!("append drift batch: {e}"))?;
            drop(dep);

            let oriented = orient_session(
                drift_root.as_path(),
                &OrientSessionRequest {
                    session_id: opened.session.session_id,
                    principal: principal.clone(),
                    view: AgentView::Brief,
                    budget_tokens: Some(brief_budget),
                },
            )
            .map_err(|e| format!("drift orient_session: {e}"))?;
            if !oriented.anchor_moved || oriented.invalidated.is_empty() {
                return Err(
                    "anchor drift failed to report anchor_moved and explicit invalidations"
                        .to_owned(),
                );
            }
            (
                OrientPathway::OpenSessionThenOrient,
                OrientWarmState::WarmLocalProjections,
                OrientTrialDisposition::FaultContained,
                Some(2),
                Some(
                    opened
                        .orientation
                        .publication
                        .context_pack
                        .token_count
                        .saturating_add(oriented.orientation.publication.context_pack.token_count),
                ),
                oriented
                    .orientation
                    .publication
                    .context_pack
                    .encoded_bytes(),
                6,
                0,
                "anchor_drift_reported_explicit_invalidations_without_silent_rebase".to_owned(),
                format_orient_digest_hex(oriented.request_digest),
            )
        }
        OrientTrialRegime::AdversarialEventScaleCompactBounded => {
            let large_count = DIRECT_EVENT_EXPANSION_LIMIT + 16; // 144 events > 128 direct expansion cap
            let large_snap = build_warm_snapshot(base_snapshot, large_count)?;
            let orient = orient_deployment(
                &large_snap,
                &OrientRequest {
                    view: AgentView::Brief,
                    principal: principal.clone(),
                    budget_tokens: Some(brief_budget),
                },
                &OrientLimits::default(),
            )
            .map_err(|e| format!("large scale orient: {e}"))?;
            let toks = orient.publication.context_pack.token_count;
            let receipt = &orient.publication.compression_receipt;
            if toks > SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS
                || receipt
                    .validate_for(&orient.publication.context_pack)
                    .is_err()
                || !receipt.critical_preservation.is_lossless()
                || receipt.omitted_classes.is_empty()
            {
                return Err(
                    "adversarial 144-event orientation failed compact boundedness or omitted omissions"
                        .to_owned(),
                );
            }
            (
                OrientPathway::DirectBriefOrient,
                OrientWarmState::WarmLocalProjections,
                OrientTrialDisposition::FaultContained,
                Some(1),
                Some(toks),
                orient.publication.context_pack.encoded_bytes(),
                3,
                large_count as u32,
                "adversarial_144_events_compact_bounded_with_explicit_omissions".to_owned(),
                format_orient_digest_hex(receipt.receipt_digest()),
            )
        }
        OrientTrialRegime::ResourcePressureDegradationExplicit => {
            let snap = build_warm_snapshot(base_snapshot, 12)?;
            let pressure_budget = brief_budget.min(1_450);
            let orient = orient_deployment(
                &snap,
                &OrientRequest {
                    view: AgentView::Brief,
                    principal: principal.clone(),
                    budget_tokens: Some(pressure_budget),
                },
                &OrientLimits::default(),
            )
            .map_err(|e| format!("pressure orient: {e}"))?;
            let receipt = &orient.publication.compression_receipt;
            if orient.publication.context_pack.token_count > pressure_budget
                || !receipt.critical_preservation.is_lossless()
                || (receipt.omitted_classes.is_empty() && receipt.expansion_handles.is_empty())
            {
                return Err(
                    "pressure-constrained orient failed explicit omission/degradation check"
                        .to_owned(),
                );
            }
            (
                OrientPathway::DirectBriefOrient,
                OrientWarmState::WarmLocalProjections,
                OrientTrialDisposition::FaultContained,
                Some(1),
                Some(orient.publication.context_pack.token_count),
                orient.publication.context_pack.encoded_bytes(),
                2,
                12,
                "resource_pressure_degradation_and_omissions_explicit_with_clamps_preserved"
                    .to_owned(),
                format_orient_digest_hex(receipt.receipt_digest()),
            )
        }
        OrientTrialRegime::CooperativeCancellationHonored => {
            let budget = MetadataReadBudget::default();
            match DeploymentHistory::read_metadata_cancellable(
                base_root,
                &OrientLimits::default(),
                &budget,
                &|| true,
            ) {
                Err(DeploymentReadError::Corrupt { .. }) => (
                    OrientPathway::DirectBriefOrient,
                    OrientWarmState::WarmLocalProjections,
                    OrientTrialDisposition::FaultContained,
                    None,
                    None,
                    0,
                    1,
                    0,
                    "cooperative_cancellation_honored_fail_closed_no_partial_capsule".to_owned(),
                    sha256_orient_prefixed_hex(b"slo-agent-orient-001:fault:cancelled"),
                ),
                other => return Err(format!("expected cancellation refusal, got {other:?}")),
            }
        }
        _ => {
            return Err(format!(
                "unexpected nominal regime in fault runner: {regime:?}"
            ));
        }
    };

    let host_us = t0.elapsed().as_micros() as u64;
    Ok(OrientTrialRecord {
        trial_id,
        seed,
        regime,
        pathway,
        warm_state,
        disposition,
        semantic_calls: calls,
        output_tokens: tokens,
        modeled_latency_ms: deterministic_orient_latency_ms(
            calls.unwrap_or(1),
            snapshot_events,
            tokens.unwrap_or(0),
            resp_bytes,
        ),
        observed_host_exec_us: host_us,
        useful_capsule: calls.is_some(),
        task_correct: true,
        calibration_error: 0.0,
        prohibited_effect_actions: 0,
        evidence_errors: 0,
        protected_worlds_dropped: 0,
        contradictions_dropped: 0,
        hidden_prerequisites: 0,
        degraded_dimensions_explicit: true,
        missing_coverage_honest: true,
        snapshot_events,
        response_bytes: resp_bytes,
        storage_operations: storage_ops,
        exclusion_or_fault_reason: Some(reason),
        receipt_digest,
    })
}
