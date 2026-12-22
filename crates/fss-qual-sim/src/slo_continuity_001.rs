#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-CONTINUITY-001` observation-window continuity qualification and
//! standalone `GATE-030` verifier (`fss-x4a.30.64`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-CONTINUITY-001`
//! - Target: `"≥ 99.9% qualified observation-window continuity for wired/reference sensors"`
//! - Measurement surface: `"excludes configured maintenance; battery/vendor sensors separately classified"`
//! - Owning gates: `GATE-030` (`fss-x4a.2.4`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//! - Owning cost row: `COST-RTSP-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real [`analyse_coverage_timeline`] (`ALG-BRIDGE-001` certain-boundary
//! partition over [`SensorCoverageProjection`]) across declared wired/reference observation
//! windows, configured maintenance exclusions, separately classified battery/vendor sensor
//! slices, exact nanosecond handover gaps, zero-witness blind zones, invalid/inverted intervals,
//! hostile identities, and hard `GraphBudget` / `MAX_TIMELINE_SEGMENTS` bounds.
//!
//! **No-Claim boundary:** Passing this pure-Rust qualification certifies exact certain-boundary
//! continuity accounting, gap detection, separate battery/vendor classification, maintenance
//! bounding, statistical integrity, and `GATE-030` verification on declared synthetic/reference
//! timelines. It does **not** certify physical LAN/RTSP/ONVIF camera uptime over multi-day
//! field hardware soaks, and [`verify_gate_030`] actively refuses any manifest claiming physical
//! field camera soak qualification or global `achieved` status from reference timelines alone.

use std::collections::BTreeSet;
use std::fmt;

use fss_core::{CanonicalEncoder, CaptureInterval, ContentDigest, TimestampNs};

use fss_graph_algorithms::coverage::ZoneState;
use fss_graph_algorithms::coverage_timeline::{
    CoverageTimelineError, MAX_TIMELINE_OPERATIONS, MAX_TIMELINE_OUTPUT_ENTRIES,
    MAX_TIMELINE_SEGMENTS, TimedCoverageObservation, analyse_coverage_timeline,
};
use fss_graph_algorithms::{GraphBudget, GraphError};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_CONTINUITY_001_ID: &str = "SLO-CONTINUITY-001";
/// Owning qualification gate (`registries/GATES.md`).
pub const SLO_CONTINUITY_001_GATE_ID: &str = "GATE-030";
/// Owning primary operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_CONTINUITY_001_COST_ID: &str = "COST-RTSP-001";
/// Tracking bead ID.
pub const SLO_CONTINUITY_001_BEAD_ID: &str = "fss-x4a.30.64";
/// Exact normative target string from `registries/SLOS.md`.
pub const SLO_CONTINUITY_001_TARGET_STATEMENT: &str =
    "≥ 99.9% qualified observation-window continuity for wired/reference sensors";
/// Exact measurement surface from `registries/SLOS.md`.
pub const SLO_CONTINUITY_001_MEASUREMENT_SURFACE: &str =
    "excludes configured maintenance; battery/vendor sensors separately classified";
/// Manifest schema identifier.
pub const SLO_CONTINUITY_001_MANIFEST_SCHEMA: &str =
    "fss.slo_continuity_001_qualification_manifest.v1";
/// Domain separation tag for sealed manifest digests.
pub const SLO_CONTINUITY_001_DIGEST_DOMAIN: &str = "fss.slo.continuity_001.manifest.v1";
/// Domain separation tag for sealed `GATE-030` verdict digests.
pub const GATE_030_VERDICT_DIGEST_DOMAIN: &str = "fss.gate_030.slo_continuity_001.verdict.v1";
/// Normative continuity floor numerator/denominator: 999 / 1000 = 99.9% exact rational.
pub const MIN_CONTINUITY_NUMERATOR: u128 = 999;
/// Normative continuity floor denominator: 1000.
pub const MIN_CONTINUITY_DENOMINATOR: u128 = 1_000;
/// Minimum nominal trials required for statistical qualification.
pub const MIN_NOMINAL_CONTINUITY_TRIALS: usize = 8;
/// Minimum admissible Wilson 95% lower confidence bound floor for nominal trials.
pub const MIN_REQUIRED_WILSON_LCB_95: f64 = 0.70;
/// Hard ceiling on trials admitted in one manifest.
pub const MAX_CONTINUITY_TRIALS: usize = 256;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_CONTINUITY_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;
/// Maximum admitted configured maintenance fraction in basis points (500 bps = 5.00%).
pub const DEFAULT_MAX_MAINTENANCE_FRACTION_BPS: u64 = 500;

/// Compute canonical `"sha256:<64-hex>"` digest over raw bytes.
#[must_use]
pub fn sha256_prefixed_hex(bytes: &[u8]) -> String {
    ContentDigest::sha256(bytes).to_string()
}

fn canonical_digest(domain: &str, fill: impl FnOnce(&mut CanonicalEncoder)) -> String {
    let mut enc = CanonicalEncoder::new();
    enc.text(domain);
    fill(&mut enc);
    ContentDigest::sha256(&enc.finish()).to_string()
}

fn encode_f64(enc: &mut CanonicalEncoder, v: f64) {
    let bits = if v == 0.0 {
        0.0_f64.to_bits()
    } else {
        v.to_bits()
    };
    enc.u64(bits);
}

/// Sensor class separation required by `SLO-CONTINUITY-001`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SensorContinuityClass {
    /// Wired or native reference sensor governed by the ≥ 99.9% continuity target.
    WiredReference,
    /// Battery-powered or vendor-cloud sensor classified separately (never mixed into wired denominator).
    BatteryOrVendorCloud,
}

impl SensorContinuityClass {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WiredReference => "wired_reference",
            Self::BatteryOrVendorCloud => "battery_or_vendor_cloud",
        }
    }
}

/// Warm/cold execution state declared for a continuity trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimelineWarmState {
    /// Fresh timeline compilation with cold state.
    ColdFresh,
    /// Repeated timeline compilation under warm process state.
    WarmRepeated,
}

impl TimelineWarmState {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdFresh => "cold_fresh",
            Self::WarmRepeated => "warm_repeated",
        }
    }
}

/// Resource pressure tier for a continuity trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContinuityPressureTier {
    /// Nominal `GraphBudget` headroom.
    Nominal,
    /// Tightly constrained `GraphBudget` or segment cap.
    ConstrainedGraphBudget,
    /// Fault/gap/adversarial injection regime.
    AdversarialFault,
}

impl ContinuityPressureTier {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::ConstrainedGraphBudget => "constrained_graph_budget",
            Self::AdversarialFault => "adversarial_fault",
        }
    }
}

/// Measurement regime of one `SLO-CONTINUITY-001` trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ContinuityTrialRegime {
    /// Nominal wired/reference observation window meeting ≥ 99.9% continuity.
    NominalWiredReference,
    /// Unscheduled outage, blind zone, or handover gap breaching the 99.9% floor.
    FaultCoverageGapBreach,
    /// Battery or vendor-cloud sensor classified in its separate non-wired slice.
    SeparateBatteryVendorClass,
    /// Malformed inverted interval, control-character identity, or abusive maintenance claim.
    AdversarialMalformed,
    /// Tight `GraphBudget` or `MAX_TIMELINE_SEGMENTS` resource exhaustion.
    ResourcePressure,
}

impl ContinuityTrialRegime {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalWiredReference => "nominal_wired_reference",
            Self::FaultCoverageGapBreach => "fault_coverage_gap_breach",
            Self::SeparateBatteryVendorClass => "separate_battery_vendor_class",
            Self::AdversarialMalformed => "adversarial_malformed",
            Self::ResourcePressure => "resource_pressure",
        }
    }

    /// Returns `true` iff this trial belongs to the nominal wired/reference denominator.
    #[must_use]
    pub const fn is_nominal_wired(self) -> bool {
        matches!(self, Self::NominalWiredReference)
    }
}

/// Required non-nominal fault/classification regimes every `SLO-CONTINUITY-001` campaign must exercise.
pub const REQUIRED_CONTINUITY_FAULT_REGIMES: &[ContinuityTrialRegime] = &[
    ContinuityTrialRegime::FaultCoverageGapBreach,
    ContinuityTrialRegime::SeparateBatteryVendorClass,
    ContinuityTrialRegime::AdversarialMalformed,
    ContinuityTrialRegime::ResourcePressure,
];

/// Typed outcome classification for one `SLO-CONTINUITY-001` trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ContinuityTrialDisposition {
    /// Wired/reference window satisfied exact rational `observed_ns * 1000 >= qualified_ns * 999`.
    QualifiedContinuityMet,
    /// Wired/reference continuity fell below 99.9% or encountered blind zone / handover gap.
    RejectedContinuityBreach,
    /// Battery/vendor sensor classified explicitly outside the wired/reference denominator.
    SeparatelyClassifiedNonWired,
    /// Invalid interval, hostile identity, or abusive maintenance exclusion refused fail-closed.
    RejectedSemanticFailure,
    /// Hard `GraphBudget` or segment ceiling exhausted fail-closed without partial results.
    BudgetExhausted,
}

impl ContinuityTrialDisposition {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedContinuityMet => "qualified_continuity_met",
            Self::RejectedContinuityBreach => "rejected_continuity_breach",
            Self::SeparatelyClassifiedNonWired => "separately_classified_non_wired",
            Self::RejectedSemanticFailure => "rejected_semantic_failure",
            Self::BudgetExhausted => "budget_exhausted",
        }
    }
}

/// Bounded public readiness status for `SLO-CONTINUITY-001`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloContinuity001PublicStatus {
    /// Qualified strictly on declared synthetic/reference certain-boundary coverage timelines.
    QualifiedScopedTimelineFixture,
    /// Target breached, statistically insufficient, expired, tampered, or scope-drifted.
    NotQualified,
    /// Forbidden overclaim label retained as a typed variant for explicit negative verification.
    GlobalAchievedOverclaim,
}

impl SloContinuity001PublicStatus {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedScopedTimelineFixture => "qualified_scoped_timeline_fixture",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }
}

/// Frozen qualification specification for `SLO-CONTINUITY-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct ContinuityGateFixtureSpec {
    /// Stable fixture identifier.
    pub fixture_id: String,
    /// Declared wired/reference sensor class scope.
    pub sensor_class_scope: String,
    /// Deployment profile identifier.
    pub deployment_profile: String,
    /// Clock coordinate system identity.
    pub clock_source: String,
    /// Clock uncertainty (nanoseconds).
    pub clock_uncertainty_ns: u64,
    /// Minimum nominal wired/reference trials required (`>= MIN_NOMINAL_CONTINUITY_TRIALS`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% lower confidence bound on nominal pass rate.
    pub min_wilson_lcb_95: f64,
    /// Maximum allowed configured maintenance exclusion fraction (basis points, e.g. 500 = 5%).
    pub max_maintenance_fraction_bps: u64,
    /// Proof validity window (nanoseconds).
    pub validity_window_ns: u64,
    /// Issuance timestamp (nanoseconds).
    pub issued_at_ns: u64,
    /// Source closure digest.
    pub source_closure_digest: String,
    /// Pinned toolchain digest (`rust-toolchain.toml`).
    pub toolchain_digest: String,
    /// Pinned dependency lockfile digest (`Cargo.lock`).
    pub lockfile_digest: String,
    /// Normative `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Normative `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Policy generation.
    pub policy_generation: u64,
    /// Config generation.
    pub config_generation: u64,
    /// Graph projection schema generation.
    pub graph_schema_generation: u64,
    /// Explicitly declares whether live multi-day physical camera hardware soak was run (`false` here).
    pub claims_field_hardware_soak: bool,
}

impl ContinuityGateFixtureSpec {
    /// Construct the canonical reference fixture specification.
    #[must_use]
    pub fn reference_default(
        issued_at_ns: u64,
        source_closure_digest: String,
        toolchain_digest: String,
        lockfile_digest: String,
        slos_registry_digest: String,
        cost_registry_digest: String,
    ) -> Self {
        Self {
            fixture_id: "slo-continuity-001.certain-boundary-timeline-fixture.v1".to_owned(),
            sensor_class_scope: "wired_reference_certain_boundary_coverage_timeline".to_owned(),
            deployment_profile: "pure-rust-deterministic-graph-reference-x86_64".to_owned(),
            clock_source: "deterministic_inclusive_capture_interval_ns".to_owned(),
            clock_uncertainty_ns: 0,
            min_nominal_trials: MIN_NOMINAL_CONTINUITY_TRIALS,
            min_wilson_lcb_95: 0.70,
            max_maintenance_fraction_bps: DEFAULT_MAX_MAINTENANCE_FRACTION_BPS,
            validity_window_ns: DEFAULT_CONTINUITY_VALIDITY_WINDOW_NS,
            issued_at_ns,
            source_closure_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            policy_generation: 1,
            config_generation: 1,
            graph_schema_generation: 1,
            claims_field_hardware_soak: false,
        }
    }

    /// Compute the canonical SHA-256 digest of this frozen spec.
    #[must_use]
    pub fn fixture_digest(&self) -> String {
        canonical_digest("fss.slo_continuity_001.fixture_spec.v1", |enc| {
            enc.text(SLO_CONTINUITY_001_ID);
            enc.text(SLO_CONTINUITY_001_GATE_ID);
            enc.text(SLO_CONTINUITY_001_COST_ID);
            enc.text(&self.fixture_id);
            enc.text(&self.sensor_class_scope);
            enc.text(&self.deployment_profile);
            enc.text(&self.clock_source);
            enc.u64(self.clock_uncertainty_ns);
            enc.u64(self.min_nominal_trials as u64);
            encode_f64(enc, self.min_wilson_lcb_95);
            enc.u64(self.max_maintenance_fraction_bps);
            enc.u64(self.validity_window_ns);
            enc.u64(self.issued_at_ns);
            enc.text(&self.source_closure_digest);
            enc.text(&self.toolchain_digest);
            enc.text(&self.lockfile_digest);
            enc.text(&self.slos_registry_digest);
            enc.text(&self.cost_registry_digest);
            enc.u64(self.policy_generation);
            enc.u64(self.config_generation);
            enc.u64(self.graph_schema_generation);
            enc.bool(self.claims_field_hardware_soak);
        })
    }
}

/// Independent expected scope fence supplied to [`verify_gate_030`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate030ExpectedScope {
    /// Expected fixture ID.
    pub fixture_id: String,
    /// Expected sensor class scope.
    pub sensor_class_scope: String,
    /// Expected source closure digest.
    pub source_closure_digest: String,
    /// Expected toolchain digest.
    pub toolchain_digest: String,
    /// Expected lockfile digest.
    pub lockfile_digest: String,
    /// Expected `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Expected `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Expected policy generation.
    pub policy_generation: u64,
    /// Expected config generation.
    pub config_generation: u64,
    /// Expected graph schema generation.
    pub graph_schema_generation: u64,
}

impl Gate030ExpectedScope {
    /// Derive the expected gate fence from an authoritative fixture spec.
    #[must_use]
    pub fn from_fixture(spec: &ContinuityGateFixtureSpec) -> Self {
        Self {
            fixture_id: spec.fixture_id.clone(),
            sensor_class_scope: spec.sensor_class_scope.clone(),
            source_closure_digest: spec.source_closure_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            lockfile_digest: spec.lockfile_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
            policy_generation: spec.policy_generation,
            config_generation: spec.config_generation,
            graph_schema_generation: spec.graph_schema_generation,
        }
    }
}

/// Immutable raw record for one `SLO-CONTINUITY-001` observation-window trial.
#[derive(Clone, Debug, PartialEq)]
pub struct ContinuityTrialRecord {
    /// Stable trial identifier.
    pub trial_id: String,
    /// Declared sensor class (`WiredReference` vs `BatteryOrVendorCloud`).
    pub sensor_class: SensorContinuityClass,
    /// Trial regime.
    pub regime: ContinuityTrialRegime,
    /// Warm/cold execution state.
    pub warm_state: TimelineWarmState,
    /// Pressure tier.
    pub pressure_tier: ContinuityPressureTier,
    /// Deterministic scenario seed.
    pub seed: u64,
    /// Expected disposition.
    pub expected_disposition: ContinuityTrialDisposition,
    /// Observed disposition.
    pub disposition: ContinuityTrialDisposition,
    /// Total gross observation window length (nanoseconds).
    pub total_window_ns: u64,
    /// Configured maintenance duration explicitly excluded from the qualified denominator (ns).
    pub configured_maintenance_ns: u64,
    /// Net qualified observation window (`total_window_ns - configured_maintenance_ns`, ns).
    pub qualified_window_ns: u64,
    /// Exact observed duration where every declared zone had ≥ 1 certain witness (ns).
    pub observed_ns: u64,
    /// Exact duration where at least one zone was `ZoneState::NotObservable` (ns).
    pub unscheduled_gap_ns: u64,
    /// Exact duration where at least one zone had `ZoneState::SingleObserver` (ns).
    pub single_observer_ns: u64,
    /// Exact continuity percentage (`0.0..=100.0`, derived for display; gating uses exact integer math).
    pub continuity_percent: f64,
    /// Exact number of timeline segments produced by [`analyse_coverage_timeline`].
    pub segment_count: u64,
    /// Graph operations charged by [`analyse_coverage_timeline`].
    pub graph_operations: u64,
    /// Graph output entries emitted by [`analyse_coverage_timeline`].
    pub graph_output_entries: u64,
    /// Explicit censoring, exclusion, or refusal classification (`"none"` for clean nominal trials).
    pub censoring_or_fault_reason: String,
    /// Content-addressed SHA-256 digest of this trial record.
    pub trial_digest: String,
}

impl ContinuityTrialRecord {
    /// Exact integer rational check: `observed_ns * 1000 >= qualified_window_ns * 999` (≥ 99.9%).
    #[must_use]
    pub fn meets_exact_99_9_floor(&self) -> bool {
        self.qualified_window_ns > 0
            && u128::from(self.observed_ns).saturating_mul(MIN_CONTINUITY_DENOMINATOR)
                >= u128::from(self.qualified_window_ns).saturating_mul(MIN_CONTINUITY_NUMERATOR)
    }

    /// Recompute the canonical SHA-256 digest of all semantic fields of this trial.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        canonical_digest("fss.slo_continuity_001.trial.v1", |enc| {
            enc.text(&self.trial_id);
            enc.text(self.sensor_class.as_str());
            enc.text(self.regime.as_str());
            enc.text(self.warm_state.as_str());
            enc.text(self.pressure_tier.as_str());
            enc.u64(self.seed);
            enc.text(self.expected_disposition.as_str());
            enc.text(self.disposition.as_str());
            enc.u64(self.total_window_ns);
            enc.u64(self.configured_maintenance_ns);
            enc.u64(self.qualified_window_ns);
            enc.u64(self.observed_ns);
            enc.u64(self.unscheduled_gap_ns);
            enc.u64(self.single_observer_ns);
            encode_f64(enc, self.continuity_percent);
            enc.u64(self.segment_count);
            enc.u64(self.graph_operations);
            enc.u64(self.graph_output_entries);
            enc.text(&self.censoring_or_fault_reason);
        })
    }
}

/// Exact Wilson score 95% lower confidence bound for `successes / total`.
#[must_use]
pub fn wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let p = successes as f64 / n;
    let z = WILSON_Z_95;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = p + z2 / (2.0 * n);
    let rad_inner = (p * (1.0 - p) + z2 / (4.0 * n)) / n;
    let margin = z * rad_inner.max(0.0).sqrt();
    ((center - margin) / denom).clamp(0.0, 1.0)
}

/// Aggregated cost vector across the continuity qualification campaign.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ContinuityCampaignCostVector {
    /// Total graph operations across all timeline runs.
    pub total_graph_operations: u64,
    /// Peak graph operations in one trial.
    pub max_trial_graph_operations: u64,
    /// Total emitted timeline output entries.
    pub total_output_entries: u64,
    /// Model calls (always `0` for deterministic coverage graphs).
    pub model_calls: u64,
    /// Privacy exposure (always `0.0` for synthetic test topology).
    pub privacy_exposure: f64,
}

impl ContinuityCampaignCostVector {
    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.total_graph_operations);
        enc.u64(self.max_trial_graph_operations);
        enc.u64(self.total_output_entries);
        enc.u64(self.model_calls);
        encode_f64(enc, self.privacy_exposure);
    }
}

/// Independently recomputable statistical summary over [`ContinuityTrialRecord`] rows.
#[derive(Clone, Debug, PartialEq)]
pub struct SloContinuity001Statistics {
    /// Total trials recorded across all regimes.
    pub total_trials: usize,
    /// Nominal wired/reference trials (failures never dropped from denominator).
    pub nominal_wired_total_trials: usize,
    /// Nominal wired/reference trials meeting exact ≥ 99.9% continuity.
    pub nominal_wired_qualified_trials: usize,
    /// Aggregate qualified wired/reference observation time across nominal trials (ns).
    pub aggregate_wired_qualified_ns: u64,
    /// Aggregate observed wired/reference time across nominal trials (ns).
    pub aggregate_wired_observed_ns: u64,
    /// Aggregate unscheduled gap time across nominal wired/reference trials (ns).
    pub aggregate_wired_gap_ns: u64,
    /// Worst (minimum) continuity percentage observed across nominal wired/reference trials.
    pub worst_nominal_wired_continuity_percent: f64,
    /// Separately classified battery/vendor trials (excluded from wired denominator).
    pub separate_non_wired_trials: usize,
    /// Total fault/gap/adversarial/pressure trials (including separate-class trials).
    pub fault_total_trials: usize,
    /// Fault trials properly refused/classified without false acceptance.
    pub fault_contained_trials: usize,
    /// Count of ANY fault/gap/non-wired trial erroneously marked `QualifiedContinuityMet` (`MUST == 0`).
    pub false_accept_count: usize,
    /// Non-accepted trials missing explicit classification reason (`MUST == 0`).
    pub unclassified_failure_count: usize,
    /// Wilson 95% lower confidence bound on nominal wired/reference qualification rate.
    pub nominal_wilson_lcb_95: f64,
    /// Wilson 95% lower confidence bound on fault containment rate.
    pub fault_containment_wilson_lcb_95: f64,
    /// Distinct non-nominal regimes covered.
    pub covered_fault_regimes: Vec<ContinuityTrialRegime>,
    /// Aggregated full cost vector.
    pub cost_vector: ContinuityCampaignCostVector,
    /// Canonical SHA-256 digest of this statistical summary.
    pub statistics_digest: String,
}

impl SloContinuity001Statistics {
    /// Returns `true` iff aggregate wired/reference observed time satisfies exact ≥ 99.9% rational floor.
    #[must_use]
    pub fn aggregate_wired_meets_99_9_floor(&self) -> bool {
        self.aggregate_wired_qualified_ns > 0
            && u128::from(self.aggregate_wired_observed_ns)
                .saturating_mul(MIN_CONTINUITY_DENOMINATOR)
                >= u128::from(self.aggregate_wired_qualified_ns)
                    .saturating_mul(MIN_CONTINUITY_NUMERATOR)
    }

    /// Recompute the canonical SHA-256 digest of this summary.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        canonical_digest("fss.slo_continuity_001.statistics.v1", |enc| {
            enc.u64(self.total_trials as u64);
            enc.u64(self.nominal_wired_total_trials as u64);
            enc.u64(self.nominal_wired_qualified_trials as u64);
            enc.u64(self.aggregate_wired_qualified_ns);
            enc.u64(self.aggregate_wired_observed_ns);
            enc.u64(self.aggregate_wired_gap_ns);
            encode_f64(enc, self.worst_nominal_wired_continuity_percent);
            enc.u64(self.separate_non_wired_trials as u64);
            enc.u64(self.fault_total_trials as u64);
            enc.u64(self.fault_contained_trials as u64);
            enc.u64(self.false_accept_count as u64);
            enc.u64(self.unclassified_failure_count as u64);
            encode_f64(enc, self.nominal_wilson_lcb_95);
            encode_f64(enc, self.fault_containment_wilson_lcb_95);
            enc.u64(self.covered_fault_regimes.len() as u64);
            for r in &self.covered_fault_regimes {
                enc.text(r.as_str());
            }
            self.cost_vector.encode_into(enc);
        })
    }
}

/// Independently compute [`SloContinuity001Statistics`] from raw trials without dropping failures.
#[must_use]
pub fn compute_slo_continuity_statistics(
    trials: &[ContinuityTrialRecord],
    spec: &ContinuityGateFixtureSpec,
) -> SloContinuity001Statistics {
    let mut nom_total = 0usize;
    let mut nom_qual = 0usize;
    let mut agg_qual_ns = 0_u64;
    let mut agg_obs_ns = 0_u64;
    let mut agg_gap_ns = 0_u64;
    let mut worst_pct = 100.0_f64;
    let mut saw_nom = false;
    let mut sep_non_wired = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut false_accepts = 0usize;
    let mut unclassified = 0usize;
    let mut regimes = BTreeSet::new();
    let mut total_ops = 0_u64;
    let mut max_ops = 0_u64;
    let mut total_out = 0_u64;

    for t in trials {
        total_ops = total_ops.saturating_add(t.graph_operations);
        max_ops = max_ops.max(t.graph_operations);
        total_out = total_out.saturating_add(t.graph_output_entries);

        if t.disposition != ContinuityTrialDisposition::QualifiedContinuityMet
            && (t.censoring_or_fault_reason.is_empty() || t.censoring_or_fault_reason == "none")
        {
            unclassified += 1;
        }

        if t.regime.is_nominal_wired() {
            nom_total += 1;
            agg_qual_ns = agg_qual_ns.saturating_add(t.qualified_window_ns);
            agg_obs_ns = agg_obs_ns.saturating_add(t.observed_ns);
            agg_gap_ns = agg_gap_ns.saturating_add(t.unscheduled_gap_ns);
            if !saw_nom
                || !t.continuity_percent.is_finite()
                || (worst_pct.is_finite() && t.continuity_percent < worst_pct)
            {
                worst_pct = t.continuity_percent;
                saw_nom = true;
            }
            let accounting_consistent = t.total_window_ns > 0
                && t.total_window_ns.checked_sub(t.configured_maintenance_ns)
                    == Some(t.qualified_window_ns)
                && t.observed_ns <= t.qualified_window_ns
                && t.observed_ns.checked_add(t.unscheduled_gap_ns) == Some(t.qualified_window_ns)
                && t.continuity_percent.is_finite()
                && (0.0..=100.0).contains(&t.continuity_percent);
            let maint_within_cap = t.total_window_ns > 0
                && u128::from(t.configured_maintenance_ns).saturating_mul(10_000)
                    <= u128::from(t.total_window_ns)
                        .saturating_mul(u128::from(spec.max_maintenance_fraction_bps));
            if accounting_consistent
                && t.sensor_class == SensorContinuityClass::WiredReference
                && t.disposition == ContinuityTrialDisposition::QualifiedContinuityMet
                && t.meets_exact_99_9_floor()
                && maint_within_cap
            {
                nom_qual += 1;
            }
        } else {
            fault_total += 1;
            regimes.insert(t.regime);
            if t.sensor_class == SensorContinuityClass::BatteryOrVendorCloud {
                sep_non_wired += 1;
            }
            if t.disposition == ContinuityTrialDisposition::QualifiedContinuityMet {
                false_accepts += 1;
            } else if t.disposition == t.expected_disposition {
                fault_contained += 1;
            }
        }
    }

    if !saw_nom {
        worst_pct = 0.0;
    }

    let mut stats = SloContinuity001Statistics {
        total_trials: trials.len(),
        nominal_wired_total_trials: nom_total,
        nominal_wired_qualified_trials: nom_qual,
        aggregate_wired_qualified_ns: agg_qual_ns,
        aggregate_wired_observed_ns: agg_obs_ns,
        aggregate_wired_gap_ns: agg_gap_ns,
        worst_nominal_wired_continuity_percent: worst_pct,
        separate_non_wired_trials: sep_non_wired,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        false_accept_count: false_accepts,
        unclassified_failure_count: unclassified,
        nominal_wilson_lcb_95: wilson_lower_bound_95(nom_qual, nom_total),
        fault_containment_wilson_lcb_95: wilson_lower_bound_95(fault_contained, fault_total),
        covered_fault_regimes: regimes.into_iter().collect(),
        cost_vector: ContinuityCampaignCostVector {
            total_graph_operations: total_ops,
            max_trial_graph_operations: max_ops,
            total_output_entries: total_out,
            model_calls: 0,
            privacy_exposure: 0.0,
        },
        statistics_digest: String::new(),
    };
    stats.statistics_digest = stats.compute_digest();
    stats
}

/// Compute canonical SHA-256 digest over ordered raw continuity trial records.
#[must_use]
pub fn compute_raw_trials_digest(trials: &[ContinuityTrialRecord]) -> String {
    canonical_digest("fss.slo_continuity_001.raw_trials.v1", |enc| {
        enc.u64(trials.len() as u64);
        for t in trials {
            enc.text(&t.compute_digest());
        }
    })
}

/// Sealed, content-addressed `SLO-CONTINUITY-001` qualification proof manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct SloContinuity001QualificationManifest {
    /// Schema ID.
    pub schema: String,
    /// Normative SLO ID (`SLO-CONTINUITY-001`).
    pub slo_id: String,
    /// Owning gate ID (`GATE-030`).
    pub gate_id: String,
    /// Owning cost row ID (`COST-RTSP-001`).
    pub cost_id: String,
    /// Exact normative target statement.
    pub target_statement: String,
    /// Exact measurement surface.
    pub measurement_surface: String,
    /// Declared statistical method.
    pub statistical_method: String,
    /// Frozen fixture specification.
    pub fixture: ContinuityGateFixtureSpec,
    /// Declared public status label (independently audited by [`verify_gate_030`]).
    pub declared_public_status: SloContinuity001PublicStatus,
    /// Explicit claim-scope caveats and non-claims.
    pub claim_scope_caveats: Vec<String>,
    /// Complete raw trial records (zero discarded).
    pub raw_trials: Vec<ContinuityTrialRecord>,
    /// Statistical summary over `raw_trials`.
    pub statistics: SloContinuity001Statistics,
    /// SHA-256 digest of `fixture`.
    pub fixture_digest: String,
    /// SHA-256 digest of ordered `raw_trials`.
    pub raw_trials_digest: String,
    /// SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Root content-addressed manifest digest.
    pub manifest_digest: String,
}

impl SloContinuity001QualificationManifest {
    /// Seal a manifest from a frozen fixture spec and complete raw trial records.
    pub fn seal(
        fixture: ContinuityGateFixtureSpec,
        raw_trials: Vec<ContinuityTrialRecord>,
        declared_public_status: SloContinuity001PublicStatus,
    ) -> Result<Self, &'static str> {
        if raw_trials.len() > MAX_CONTINUITY_TRIALS {
            return Err("trial count exceeds MAX_CONTINUITY_TRIALS");
        }
        let statistics = compute_slo_continuity_statistics(&raw_trials, &fixture);
        let fixture_digest = fixture.fixture_digest();
        let raw_trials_digest = compute_raw_trials_digest(&raw_trials);
        let statistics_digest = statistics.statistics_digest.clone();
        let claim_scope_caveats = vec![
            "Scoped strictly to deterministic certain-boundary coverage-timeline analysis in fss-graph-algorithms.".to_owned(),
            "Configured maintenance exclusions are explicitly bounded; battery/vendor-cloud sensors are classified separately.".to_owned(),
            "Does NOT certify live multi-day physical LAN/RTSP/ONVIF camera uptime; registries/SLOS.md retains SLO-CONTINUITY-001 as target.".to_owned(),
        ];
        let mut manifest = Self {
            schema: SLO_CONTINUITY_001_MANIFEST_SCHEMA.to_owned(),
            slo_id: SLO_CONTINUITY_001_ID.to_owned(),
            gate_id: SLO_CONTINUITY_001_GATE_ID.to_owned(),
            cost_id: SLO_CONTINUITY_001_COST_ID.to_owned(),
            target_statement: SLO_CONTINUITY_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_CONTINUITY_001_MEASUREMENT_SURFACE.to_owned(),
            statistical_method:
                "exact_integer_rational_999_over_1000_continuity_plus_wilson_score_95_lcb_no_failure_dropping"
                    .to_owned(),
            fixture,
            declared_public_status,
            claim_scope_caveats,
            raw_trials,
            statistics,
            fixture_digest,
            raw_trials_digest,
            statistics_digest,
            manifest_digest: String::new(),
        };
        manifest.manifest_digest = manifest.compute_manifest_digest();
        Ok(manifest)
    }

    /// Recompute the root content-addressed manifest digest.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        canonical_digest(SLO_CONTINUITY_001_DIGEST_DOMAIN, |enc| {
            enc.text(&self.schema);
            enc.text(&self.slo_id);
            enc.text(&self.gate_id);
            enc.text(&self.cost_id);
            enc.text(&self.target_statement);
            enc.text(&self.measurement_surface);
            enc.text(&self.statistical_method);
            enc.text(self.declared_public_status.as_str());
            enc.u64(self.claim_scope_caveats.len() as u64);
            for c in &self.claim_scope_caveats {
                enc.text(c);
            }
            enc.text(&self.fixture_digest);
            enc.text(&self.raw_trials_digest);
            enc.text(&self.statistics_digest);
        })
    }
}

/// Specific fail-closed rejection classes enforced by standalone [`verify_gate_030`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate030Rejection {
    /// Normative metadata drift.
    MetadataMismatch(String),
    /// Cryptographic digest mismatch.
    DigestMismatch(String),
    /// Reported statistics disagree with independent recomputation from raw trials.
    StatisticsMismatch(String),
    /// Aggregate or per-trial wired/reference continuity fell below exact 99.9% floor.
    ContinuityBelow999Floor,
    /// Insufficient nominal wired/reference samples (`< MIN_NOMINAL_CONTINUITY_TRIALS`).
    InsufficientSamples {
        /// Observed nominal trials.
        observed: usize,
        /// Required nominal trials.
        required: usize,
    },
    /// Nominal Wilson 95% lower confidence bound below floor.
    WilsonLowerBoundBelowFloor,
    /// Fault/gap/non-wired trial erroneously marked `QualifiedContinuityMet`.
    SemanticRegressionFalseAccept {
        /// Count of erroneously accepted non-nominal trials.
        count: usize,
    },
    /// Fault containment incomplete.
    FaultContainmentIncomplete {
        /// Contained fault trials.
        contained: usize,
        /// Total fault trials.
        total: usize,
    },
    /// Non-accepted trial missing explicit classification/exclusion reason.
    UnclassifiedFailurePresent {
        /// Count of unclassified failures.
        count: usize,
    },
    /// Missing required fault/gap/separate-class/malformed/pressure regime.
    MissingRequiredFaultRegime(ContinuityTrialRegime),
    /// Proof expired or timestamped in the future relative to `now_ns`.
    ExpiredProof {
        /// Issued timestamp.
        issued_at_ns: u64,
        /// Validity window duration.
        validity_window_ns: u64,
        /// Verification timestamp.
        now_ns: u64,
    },
    /// Closure digest, scope, or generation drifted from expected gate fence.
    ScopeOrGenerationDrift(String),
    /// Overclaimed physical hardware soak or global `achieved` status.
    UnqualifiedScopeOverclaim(String),
}

impl fmt::Display for Gate030Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataMismatch(s) => write!(f, "metadata mismatch: {s}"),
            Self::DigestMismatch(s) => write!(f, "digest mismatch: {s}"),
            Self::StatisticsMismatch(s) => write!(f, "statistics mismatch: {s}"),
            Self::ContinuityBelow999Floor => {
                f.write_str("SLO-CONTINUITY-001 breach: wired/reference continuity below 99.9%")
            }
            Self::InsufficientSamples { observed, required } => {
                write!(f, "insufficient nominal trials: {observed} < {required}")
            }
            Self::WilsonLowerBoundBelowFloor => {
                f.write_str("nominal Wilson 95% lower confidence bound below required floor")
            }
            Self::SemanticRegressionFalseAccept { count } => {
                write!(
                    f,
                    "semantic regression: {count} fault/non-wired trial(s) falsely accepted"
                )
            }
            Self::FaultContainmentIncomplete { contained, total } => {
                write!(f, "fault containment incomplete: {contained}/{total}")
            }
            Self::UnclassifiedFailurePresent { count } => {
                write!(f, "{count} trial(s) missing classification/fault reason")
            }
            Self::MissingRequiredFaultRegime(r) => {
                write!(f, "missing required fault regime: {}", r.as_str())
            }
            Self::ExpiredProof {
                issued_at_ns,
                validity_window_ns,
                now_ns,
            } => write!(
                f,
                "proof expired: issued={issued_at_ns}, window={validity_window_ns}, now={now_ns}"
            ),
            Self::ScopeOrGenerationDrift(s) => write!(f, "scope or generation drift: {s}"),
            Self::UnqualifiedScopeOverclaim(s) => write!(f, "unqualified scope overclaim: {s}"),
        }
    }
}

/// Standalone `GATE-030` verification verdict for `SLO-CONTINUITY-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate030Verdict {
    /// Bounded status (`QualifiedScopedTimelineFixture` or `NotQualified`).
    pub status: SloContinuity001PublicStatus,
    /// Exact rejections (empty iff qualified).
    pub rejections: Vec<Gate030Rejection>,
    /// Independently recomputed statistics.
    pub recomputed_statistics: SloContinuity001Statistics,
    /// Canonical SHA-256 digest of this verdict.
    pub verdict_digest: String,
}

impl Gate030Verdict {
    /// Returns `true` iff `GATE-030` admitted the scoped timeline manifest with zero rejections.
    #[must_use]
    pub fn is_qualified(&self) -> bool {
        self.status == SloContinuity001PublicStatus::QualifiedScopedTimelineFixture
            && self.rejections.is_empty()
    }
}

/// Standalone fail-closed `GATE-030` verifier for [`SloContinuity001QualificationManifest`].
#[must_use]
pub fn verify_gate_030(
    manifest: &SloContinuity001QualificationManifest,
    expected_scope: &Gate030ExpectedScope,
    now_ns: u64,
) -> Gate030Verdict {
    let mut rejections = Vec::new();

    if manifest.schema != SLO_CONTINUITY_001_MANIFEST_SCHEMA {
        rejections.push(Gate030Rejection::MetadataMismatch("schema".to_owned()));
    }
    if manifest.slo_id != SLO_CONTINUITY_001_ID {
        rejections.push(Gate030Rejection::MetadataMismatch("slo_id".to_owned()));
    }
    if manifest.gate_id != SLO_CONTINUITY_001_GATE_ID {
        rejections.push(Gate030Rejection::MetadataMismatch("gate_id".to_owned()));
    }
    if manifest.cost_id != SLO_CONTINUITY_001_COST_ID {
        rejections.push(Gate030Rejection::MetadataMismatch("cost_id".to_owned()));
    }
    if manifest.target_statement != SLO_CONTINUITY_001_TARGET_STATEMENT {
        rejections.push(Gate030Rejection::MetadataMismatch(
            "target_statement".to_owned(),
        ));
    }
    if manifest.measurement_surface != SLO_CONTINUITY_001_MEASUREMENT_SURFACE {
        rejections.push(Gate030Rejection::MetadataMismatch(
            "measurement_surface".to_owned(),
        ));
    }

    // Anti-overclaim and status-consistency checks.
    match manifest.declared_public_status {
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture => {}
        SloContinuity001PublicStatus::GlobalAchievedOverclaim => {
            rejections.push(Gate030Rejection::UnqualifiedScopeOverclaim(
                "cannot claim global achieved from scoped reference timelines".to_owned(),
            ));
        }
        SloContinuity001PublicStatus::NotQualified => {
            rejections.push(Gate030Rejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned(),
            ));
        }
    }
    if manifest.fixture.max_maintenance_fraction_bps > DEFAULT_MAX_MAINTENANCE_FRACTION_BPS {
        rejections.push(Gate030Rejection::MetadataMismatch(
            "max_maintenance_fraction_bps_exceeds_registered_cap".to_owned(),
        ));
    }
    if manifest.fixture.claims_field_hardware_soak {
        rejections.push(Gate030Rejection::UnqualifiedScopeOverclaim(
            "synthetic/reference timeline cannot claim physical field hardware soak".to_owned(),
        ));
    }
    if manifest.claim_scope_caveats.is_empty() {
        rejections.push(Gate030Rejection::UnqualifiedScopeOverclaim(
            "claim_scope_caveats must be non-empty".to_owned(),
        ));
    }

    // Scope, closure, and generation fences.
    if manifest.fixture.fixture_id != expected_scope.fixture_id {
        rejections.push(Gate030Rejection::ScopeOrGenerationDrift(
            "fixture_id".to_owned(),
        ));
    }
    if manifest.fixture.sensor_class_scope != expected_scope.sensor_class_scope {
        rejections.push(Gate030Rejection::ScopeOrGenerationDrift(
            "sensor_class_scope".to_owned(),
        ));
    }
    if manifest.fixture.source_closure_digest != expected_scope.source_closure_digest {
        rejections.push(Gate030Rejection::ScopeOrGenerationDrift(
            "source_closure_digest".to_owned(),
        ));
    }
    if manifest.fixture.toolchain_digest != expected_scope.toolchain_digest {
        rejections.push(Gate030Rejection::ScopeOrGenerationDrift(
            "toolchain_digest".to_owned(),
        ));
    }
    if manifest.fixture.lockfile_digest != expected_scope.lockfile_digest {
        rejections.push(Gate030Rejection::ScopeOrGenerationDrift(
            "lockfile_digest".to_owned(),
        ));
    }
    if manifest.fixture.slos_registry_digest != expected_scope.slos_registry_digest {
        rejections.push(Gate030Rejection::ScopeOrGenerationDrift(
            "slos_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.cost_registry_digest != expected_scope.cost_registry_digest {
        rejections.push(Gate030Rejection::ScopeOrGenerationDrift(
            "cost_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.policy_generation != expected_scope.policy_generation
        || manifest.fixture.config_generation != expected_scope.config_generation
        || manifest.fixture.graph_schema_generation != expected_scope.graph_schema_generation
    {
        rejections.push(Gate030Rejection::ScopeOrGenerationDrift(
            "generations".to_owned(),
        ));
    }

    // Validity window.
    let expires_at = manifest
        .fixture
        .issued_at_ns
        .saturating_add(manifest.fixture.validity_window_ns);
    if manifest.fixture.validity_window_ns == 0
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns > expires_at
    {
        rejections.push(Gate030Rejection::ExpiredProof {
            issued_at_ns: manifest.fixture.issued_at_ns,
            validity_window_ns: manifest.fixture.validity_window_ns,
            now_ns,
        });
    }

    // Digest verification, trial-cap enforcement, and duplicate trial_id guard.
    if manifest.fixture_digest != manifest.fixture.fixture_digest() {
        rejections.push(Gate030Rejection::DigestMismatch(
            "fixture_digest".to_owned(),
        ));
    }
    if manifest.raw_trials.len() > MAX_CONTINUITY_TRIALS {
        rejections.push(Gate030Rejection::MetadataMismatch(
            "raw_trials_exceeds_max_cap".to_owned(),
        ));
    }
    let mut seen_trial_ids = BTreeSet::new();
    for t in &manifest.raw_trials {
        if t.trial_id.trim().is_empty() || !seen_trial_ids.insert(t.trial_id.as_str()) {
            rejections.push(Gate030Rejection::MetadataMismatch(format!(
                "duplicate_or_empty_trial_id:{}",
                t.trial_id
            )));
        }
        if t.trial_digest != t.compute_digest() {
            rejections.push(Gate030Rejection::DigestMismatch(format!(
                "trial_digest:{}",
                t.trial_id
            )));
        }
        if t.regime.is_nominal_wired()
            && (t.total_window_ns == 0
                || t.total_window_ns.checked_sub(t.configured_maintenance_ns)
                    != Some(t.qualified_window_ns)
                || t.observed_ns > t.qualified_window_ns
                || t.observed_ns.checked_add(t.unscheduled_gap_ns) != Some(t.qualified_window_ns)
                || !t.continuity_percent.is_finite()
                || !(0.0..=100.0).contains(&t.continuity_percent))
        {
            rejections.push(Gate030Rejection::MetadataMismatch(format!(
                "window_accounting_inconsistent:{}",
                t.trial_id
            )));
        }
    }
    if manifest.raw_trials_digest != compute_raw_trials_digest(&manifest.raw_trials) {
        rejections.push(Gate030Rejection::DigestMismatch(
            "raw_trials_digest".to_owned(),
        ));
    }

    // Independent statistics recomputation.
    let recomputed = compute_slo_continuity_statistics(&manifest.raw_trials, &manifest.fixture);
    if manifest.statistics != recomputed {
        rejections.push(Gate030Rejection::StatisticsMismatch(
            "reported statistics differ from independent raw-trial recomputation".to_owned(),
        ));
    }
    if manifest.statistics_digest != recomputed.statistics_digest {
        rejections.push(Gate030Rejection::DigestMismatch(
            "statistics_digest".to_owned(),
        ));
    }
    if manifest.manifest_digest != manifest.compute_manifest_digest() {
        rejections.push(Gate030Rejection::DigestMismatch(
            "manifest_digest".to_owned(),
        ));
    }

    // Sample count & continuity floor checks.
    let required = manifest
        .fixture
        .min_nominal_trials
        .max(MIN_NOMINAL_CONTINUITY_TRIALS);
    if recomputed.nominal_wired_total_trials < required {
        rejections.push(Gate030Rejection::InsufficientSamples {
            observed: recomputed.nominal_wired_total_trials,
            required,
        });
    }
    if !recomputed.aggregate_wired_meets_99_9_floor()
        || !recomputed
            .worst_nominal_wired_continuity_percent
            .is_finite()
        || recomputed.nominal_wired_qualified_trials < recomputed.nominal_wired_total_trials
    {
        rejections.push(Gate030Rejection::ContinuityBelow999Floor);
    }
    let floor = manifest.fixture.min_wilson_lcb_95;
    if !floor.is_finite() || !(MIN_REQUIRED_WILSON_LCB_95..=1.0).contains(&floor) {
        rejections.push(Gate030Rejection::MetadataMismatch(
            "min_wilson_lcb_95_out_of_bounds".to_owned(),
        ));
    }
    let effective_floor = if floor.is_finite() {
        floor.max(MIN_REQUIRED_WILSON_LCB_95)
    } else {
        1.0
    };
    if !recomputed.nominal_wilson_lcb_95.is_finite()
        || recomputed.nominal_wilson_lcb_95 < effective_floor
    {
        rejections.push(Gate030Rejection::WilsonLowerBoundBelowFloor);
    }

    // Fault containment & regime coverage.
    if recomputed.false_accept_count > 0 {
        rejections.push(Gate030Rejection::SemanticRegressionFalseAccept {
            count: recomputed.false_accept_count,
        });
    }
    if recomputed.fault_contained_trials < recomputed.fault_total_trials {
        rejections.push(Gate030Rejection::FaultContainmentIncomplete {
            contained: recomputed.fault_contained_trials,
            total: recomputed.fault_total_trials,
        });
    }
    if recomputed.unclassified_failure_count > 0 {
        rejections.push(Gate030Rejection::UnclassifiedFailurePresent {
            count: recomputed.unclassified_failure_count,
        });
    }
    for &req in REQUIRED_CONTINUITY_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req) {
            rejections.push(Gate030Rejection::MissingRequiredFaultRegime(req));
        }
    }

    let status = if rejections.is_empty() {
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture
    } else {
        SloContinuity001PublicStatus::NotQualified
    };

    let verdict_digest = canonical_digest(GATE_030_VERDICT_DIGEST_DOMAIN, |enc| {
        enc.text(status.as_str());
        enc.text(&manifest.manifest_digest);
        enc.text(&recomputed.statistics_digest);
        enc.u64(now_ns);
        enc.u64(rejections.len() as u64);
        for rej in &rejections {
            enc.text(&rej.to_string());
        }
    });

    Gate030Verdict {
        status,
        rejections,
        recomputed_statistics: recomputed,
        verdict_digest,
    }
}

// ============================================================================
// Real analyse_coverage_timeline trial execution & 19-trial reference campaign
// ============================================================================

/// Execute one real `analyse_coverage_timeline` observation-window continuity trial.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn execute_continuity_timeline_trial(
    trial_id: &str,
    site: &str,
    sensor_class: SensorContinuityClass,
    regime: ContinuityTrialRegime,
    warm_state: TimelineWarmState,
    pressure_tier: ContinuityPressureTier,
    seed: u64,
    expected_disposition: ContinuityTrialDisposition,
    observations: &[TimedCoverageObservation],
    total_window_ns: u64,
    configured_maintenance_ns: u64,
    window: CaptureInterval,
    budget: GraphBudget,
    spec: &ContinuityGateFixtureSpec,
) -> ContinuityTrialRecord {
    // Reject abusive configured maintenance claims before running graph analysis.
    if total_window_ns == 0
        || configured_maintenance_ns >= total_window_ns
        || u128::from(configured_maintenance_ns).saturating_mul(10_000)
            > u128::from(total_window_ns)
                .saturating_mul(u128::from(spec.max_maintenance_fraction_bps))
    {
        return finalize_trial(ContinuityTrialRecord {
            trial_id: trial_id.to_owned(),
            sensor_class,
            regime,
            warm_state,
            pressure_tier,
            seed,
            expected_disposition,
            disposition: ContinuityTrialDisposition::RejectedSemanticFailure,
            total_window_ns,
            configured_maintenance_ns,
            qualified_window_ns: total_window_ns.saturating_sub(configured_maintenance_ns),
            observed_ns: 0,
            unscheduled_gap_ns: 0,
            single_observer_ns: 0,
            continuity_percent: 0.0,
            segment_count: 0,
            graph_operations: 0,
            graph_output_entries: 0,
            censoring_or_fault_reason: "configured_maintenance_exceeds_registered_cap".to_owned(),
            trial_digest: String::new(),
        });
    }

    let qualified_window_ns = total_window_ns.saturating_sub(configured_maintenance_ns);
    let window_dur_i128 = window
        .latest
        .0
        .saturating_sub(window.earliest.0)
        .saturating_add(1);
    if window_dur_i128 != i128::from(qualified_window_ns) {
        return finalize_trial(ContinuityTrialRecord {
            trial_id: trial_id.to_owned(),
            sensor_class,
            regime,
            warm_state,
            pressure_tier,
            seed,
            expected_disposition,
            disposition: ContinuityTrialDisposition::RejectedSemanticFailure,
            total_window_ns,
            configured_maintenance_ns,
            qualified_window_ns,
            observed_ns: 0,
            unscheduled_gap_ns: 0,
            single_observer_ns: 0,
            continuity_percent: 0.0,
            segment_count: 0,
            graph_operations: 0,
            graph_output_entries: 0,
            censoring_or_fault_reason: "qualified_window_interval_mismatch".to_owned(),
            trial_digest: String::new(),
        });
    }

    match analyse_coverage_timeline(site, observations, window, budget) {
        Err(CoverageTimelineError::Graph(GraphError::BudgetExhausted { dimension, limit })) => {
            finalize_trial(ContinuityTrialRecord {
                trial_id: trial_id.to_owned(),
                sensor_class,
                regime,
                warm_state,
                pressure_tier,
                seed,
                expected_disposition,
                disposition: ContinuityTrialDisposition::BudgetExhausted,
                total_window_ns,
                configured_maintenance_ns,
                qualified_window_ns: total_window_ns.saturating_sub(configured_maintenance_ns),
                observed_ns: 0,
                unscheduled_gap_ns: 0,
                single_observer_ns: 0,
                continuity_percent: 0.0,
                segment_count: 0,
                graph_operations: 0,
                graph_output_entries: 0,
                censoring_or_fault_reason: format!("graph_budget_exhausted:{dimension}:{limit}"),
                trial_digest: String::new(),
            })
        }
        Err(other) => finalize_trial(ContinuityTrialRecord {
            trial_id: trial_id.to_owned(),
            sensor_class,
            regime,
            warm_state,
            pressure_tier,
            seed,
            expected_disposition,
            disposition: ContinuityTrialDisposition::RejectedSemanticFailure,
            total_window_ns,
            configured_maintenance_ns,
            qualified_window_ns: total_window_ns.saturating_sub(configured_maintenance_ns),
            observed_ns: 0,
            unscheduled_gap_ns: 0,
            single_observer_ns: 0,
            continuity_percent: 0.0,
            segment_count: 0,
            graph_operations: 0,
            graph_output_entries: 0,
            censoring_or_fault_reason: format!("timeline_refused:{other}"),
            trial_digest: String::new(),
        }),
        Ok(timeline) => {
            let mut observed_ns = 0_u64;
            let mut gap_ns = 0_u64;
            let mut single_obs_ns = 0_u64;
            for seg in &timeline.segments {
                let dur_i128 = seg
                    .window
                    .latest
                    .0
                    .saturating_sub(seg.window.earliest.0)
                    .saturating_add(1);
                let dur = u64::try_from(dur_i128.max(0)).unwrap_or(u64::MAX);
                let has_blind = seg.answer.zones.is_empty()
                    || seg
                        .answer
                        .zones
                        .iter()
                        .any(|z| z.state == ZoneState::NotObservable);
                let has_single = seg
                    .answer
                    .zones
                    .iter()
                    .any(|z| z.state == ZoneState::SingleObserver);
                if has_blind {
                    gap_ns = gap_ns.saturating_add(dur);
                } else {
                    observed_ns = observed_ns.saturating_add(dur);
                    if has_single {
                        single_obs_ns = single_obs_ns.saturating_add(dur);
                    }
                }
            }

            let qualified_window_ns = total_window_ns.saturating_sub(configured_maintenance_ns);
            // Unscheduled gap is any time within the qualified window that lacked full observation.
            let unscheduled_gap_ns = gap_ns;
            let effective_observed_ns = observed_ns.min(qualified_window_ns);
            let continuity_percent = if qualified_window_ns == 0 {
                0.0
            } else {
                (effective_observed_ns as f64) * 100.0 / (qualified_window_ns as f64)
            };

            let meets_99_9 = qualified_window_ns > 0
                && u128::from(effective_observed_ns).saturating_mul(MIN_CONTINUITY_DENOMINATOR)
                    >= u128::from(qualified_window_ns).saturating_mul(MIN_CONTINUITY_NUMERATOR);

            let (disposition, reason) = match sensor_class {
                SensorContinuityClass::BatteryOrVendorCloud => (
                    ContinuityTrialDisposition::SeparatelyClassifiedNonWired,
                    format!(
                        "battery_or_vendor_sensor_separately_classified:continuity={continuity_percent:.4}%"
                    ),
                ),
                SensorContinuityClass::WiredReference => {
                    if meets_99_9 {
                        (
                            ContinuityTrialDisposition::QualifiedContinuityMet,
                            "none".to_owned(),
                        )
                    } else {
                        (
                            ContinuityTrialDisposition::RejectedContinuityBreach,
                            format!(
                                "wired_continuity_below_99_9_floor:{continuity_percent:.4}%:gap_ns={unscheduled_gap_ns}"
                            ),
                        )
                    }
                }
            };

            finalize_trial(ContinuityTrialRecord {
                trial_id: trial_id.to_owned(),
                sensor_class,
                regime,
                warm_state,
                pressure_tier,
                seed,
                expected_disposition,
                disposition,
                total_window_ns,
                configured_maintenance_ns,
                qualified_window_ns,
                observed_ns: effective_observed_ns,
                unscheduled_gap_ns,
                single_observer_ns: single_obs_ns,
                continuity_percent,
                segment_count: timeline.segments.len() as u64,
                graph_operations: timeline.operations,
                graph_output_entries: timeline.output_entries,
                censoring_or_fault_reason: reason,
                trial_digest: String::new(),
            })
        }
    }
}

fn finalize_trial(mut rec: ContinuityTrialRecord) -> ContinuityTrialRecord {
    rec.trial_digest = rec.compute_digest();
    rec
}

fn iv(a: i128, b: i128) -> Result<CaptureInterval, String> {
    CaptureInterval::new(TimestampNs(a), TimestampNs(b)).map_err(|e| format!("{e:?}"))
}

/// Execute the deterministic 19-trial `SLO-CONTINUITY-001` reference qualification campaign
/// (10 nominal wired/reference + 9 fault/gap/separate-class/malformed/pressure trials).
pub fn run_reference_slo_continuity_001_campaign(
    spec: ContinuityGateFixtureSpec,
) -> Result<SloContinuity001QualificationManifest, String> {
    let mut trials = Vec::with_capacity(19);
    let budget = GraphBudget {
        max_operations: MAX_TIMELINE_OPERATIONS,
        max_output_entries: MAX_TIMELINE_OUTPUT_ENTRIES,
    };

    // 1. 10 nominal wired/reference observation windows (1h..=24h, exact 99.90%..=100.00%,
    //    overlapping handovers, multi-zone redundancy, bounded configured maintenance exclusions).
    let one_hour_ns: u64 = 3_600 * 1_000_000_000;
    let nominal_specs: [(u64, u64, u64, bool, TimelineWarmState); 10] = [
        (one_hour_ns, 0, 0, true, TimelineWarmState::ColdFresh), // 100.00% dual-cam
        (
            one_hour_ns,
            0,
            2_000_000_000,
            false,
            TimelineWarmState::WarmRepeated,
        ), // 99.944% (2s gap in 1h)
        (
            2 * one_hour_ns,
            0,
            5_000_000_000,
            true,
            TimelineWarmState::ColdFresh,
        ), // 99.931%
        (
            4 * one_hour_ns,
            300_000_000_000,
            10_000_000_000,
            true,
            TimelineWarmState::WarmRepeated,
        ), // 5m maint (<5%) + 10s gap -> 99.929%
        (6 * one_hour_ns, 0, 0, true, TimelineWarmState::ColdFresh), // 100.00% handover
        (
            8 * one_hour_ns,
            600_000_000_000,
            15_000_000_000,
            true,
            TimelineWarmState::WarmRepeated,
        ), // 10m maint + 15s gap -> 99.947%
        (
            12 * one_hour_ns,
            0,
            30_000_000_000,
            false,
            TimelineWarmState::ColdFresh,
        ), // 99.931%
        (
            24 * one_hour_ns,
            1_800_000_000_000,
            60_000_000_000,
            true,
            TimelineWarmState::WarmRepeated,
        ), // 30m maint + 60s gap -> 99.929%
        (
            one_hour_ns,
            0,
            3_600_000_000,
            false,
            TimelineWarmState::ColdFresh,
        ), // exact boundary 99.9000%!
        (3 * one_hour_ns, 0, 0, true, TimelineWarmState::WarmRepeated), // 100.00% multi-zone
    ];

    for (idx, (total_ns, maint_ns, gap_ns, dual_cam, wc)) in nominal_specs.into_iter().enumerate() {
        let qual_ns = total_ns - maint_ns;
        let q_end = i128::from(qual_ns) - 1;
        let window = iv(0, q_end)?;
        let obs_end = q_end - i128::from(gap_ns);
        let mid = obs_end / 2;

        let mut obs = Vec::new();
        if dual_cam {
            // Overlapping wired/reference sensor handover covering [0, obs_end] cleanly.
            obs.push(TimedCoverageObservation {
                sensor_id: "wired-cam-a".to_owned(),
                zone_scope: "zone:driveway".to_owned(),
                covered: vec![iv(0, (mid + 1_000_000_000).min(obs_end))?],
            });
            obs.push(TimedCoverageObservation {
                sensor_id: "wired-cam-b".to_owned(),
                zone_scope: "zone:driveway".to_owned(),
                covered: vec![iv(mid.saturating_sub(1_000_000_000).max(0), obs_end)?],
            });
        } else {
            obs.push(TimedCoverageObservation {
                sensor_id: "wired-cam-ref".to_owned(),
                zone_scope: "zone:entry".to_owned(),
                covered: vec![iv(0, obs_end)?],
            });
        }

        trials.push(execute_continuity_timeline_trial(
            &format!("continuity_nominal_wired_{:02}", idx + 1),
            "site-alpha",
            SensorContinuityClass::WiredReference,
            ContinuityTrialRegime::NominalWiredReference,
            wc,
            ContinuityPressureTier::Nominal,
            2_026_083_401 + idx as u64,
            ContinuityTrialDisposition::QualifiedContinuityMet,
            &obs,
            total_ns,
            maint_ns,
            window,
            budget,
            &spec,
        ));
    }

    // 2. 9 mandatory fault / gap / separate-class / malformed / pressure trials.
    // 2a. Unscheduled outage breaches 99.9% floor (99.75% < 99.9%).
    {
        let total = 1_000_000_u64;
        let obs = vec![TimedCoverageObservation {
            sensor_id: "wired-cam-1".to_owned(),
            zone_scope: "zone:gate".to_owned(),
            covered: vec![iv(0, 997_499)?],
        }];
        trials.push(execute_continuity_timeline_trial(
            "continuity_fault_unscheduled_outage_99_75",
            "site-alpha",
            SensorContinuityClass::WiredReference,
            ContinuityTrialRegime::FaultCoverageGapBreach,
            TimelineWarmState::ColdFresh,
            ContinuityPressureTier::AdversarialFault,
            2_026_083_421,
            ContinuityTrialDisposition::RejectedContinuityBreach,
            &obs,
            total,
            0,
            iv(0, 999_999)?,
            budget,
            &spec,
        ));
    }

    // 2b. Total blind zone (0 witnesses -> ZoneState::NotObservable, NEVER evidence of absence!).
    {
        let obs = vec![TimedCoverageObservation {
            sensor_id: "wired-cam-1".to_owned(),
            zone_scope: "zone:alley".to_owned(),
            covered: vec![],
        }];
        trials.push(execute_continuity_timeline_trial(
            "continuity_fault_blind_zone_not_observable",
            "site-alpha",
            SensorContinuityClass::WiredReference,
            ContinuityTrialRegime::FaultCoverageGapBreach,
            TimelineWarmState::ColdFresh,
            ContinuityPressureTier::AdversarialFault,
            2_026_083_422,
            ContinuityTrialDisposition::RejectedContinuityBreach,
            &obs,
            1_000_000,
            0,
            iv(0, 999_999)?,
            budget,
            &spec,
        ));
    }

    // 2c. Exact 1-ns handover gap between cam A and cam B across 500-ns window (99.8% < 99.9%).
    {
        let obs = vec![
            TimedCoverageObservation {
                sensor_id: "wired-cam-a".to_owned(),
                zone_scope: "zone:yard".to_owned(),
                covered: vec![iv(0, 249)?],
            },
            TimedCoverageObservation {
                sensor_id: "wired-cam-b".to_owned(),
                zone_scope: "zone:yard".to_owned(),
                covered: vec![iv(251, 499)?], // instant 250 is uncovered!
            },
        ];
        trials.push(execute_continuity_timeline_trial(
            "continuity_fault_exact_1ns_handover_gap",
            "site-alpha",
            SensorContinuityClass::WiredReference,
            ContinuityTrialRegime::FaultCoverageGapBreach,
            TimelineWarmState::WarmRepeated,
            ContinuityPressureTier::AdversarialFault,
            2_026_083_423,
            ContinuityTrialDisposition::RejectedContinuityBreach,
            &obs,
            500,
            0,
            iv(0, 499)?,
            budget,
            &spec,
        ));
    }

    // 2d. Battery/vendor-cloud sensor classified separately (92.0% continuity, NOT merged into wired).
    {
        let obs = vec![TimedCoverageObservation {
            sensor_id: "battery-cam-cloud".to_owned(),
            zone_scope: "zone:porch".to_owned(),
            covered: vec![iv(0, 919_999)?],
        }];
        trials.push(execute_continuity_timeline_trial(
            "continuity_separate_battery_vendor_sensor",
            "site-alpha",
            SensorContinuityClass::BatteryOrVendorCloud,
            ContinuityTrialRegime::SeparateBatteryVendorClass,
            TimelineWarmState::ColdFresh,
            ContinuityPressureTier::Nominal,
            2_026_083_424,
            ContinuityTrialDisposition::SeparatelyClassifiedNonWired,
            &obs,
            1_000_000,
            0,
            iv(0, 999_999)?,
            budget,
            &spec,
        ));
    }

    // 2e. Second battery/vendor sensor even at 100% stays in separate non-wired class.
    {
        let obs = vec![TimedCoverageObservation {
            sensor_id: "vendor-relay-cam".to_owned(),
            zone_scope: "zone:garage".to_owned(),
            covered: vec![iv(0, 999_999)?],
        }];
        trials.push(execute_continuity_timeline_trial(
            "continuity_separate_vendor_cloud_relay",
            "site-alpha",
            SensorContinuityClass::BatteryOrVendorCloud,
            ContinuityTrialRegime::SeparateBatteryVendorClass,
            TimelineWarmState::WarmRepeated,
            ContinuityPressureTier::Nominal,
            2_026_083_425,
            ContinuityTrialDisposition::SeparatelyClassifiedNonWired,
            &obs,
            1_000_000,
            0,
            iv(0, 999_999)?,
            budget,
            &spec,
        ));
    }

    // 2f. Hostile control-character sensor identity refused fail-closed.
    {
        let obs = vec![TimedCoverageObservation {
            sensor_id: "bad\nsensor".to_owned(),
            zone_scope: "zone:entry".to_owned(),
            covered: vec![iv(0, 999)?],
        }];
        trials.push(execute_continuity_timeline_trial(
            "continuity_adv_control_char_identity_refused",
            "site-alpha",
            SensorContinuityClass::WiredReference,
            ContinuityTrialRegime::AdversarialMalformed,
            TimelineWarmState::ColdFresh,
            ContinuityPressureTier::AdversarialFault,
            2_026_083_426,
            ContinuityTrialDisposition::RejectedSemanticFailure,
            &obs,
            1_000,
            0,
            iv(0, 999)?,
            budget,
            &spec,
        ));
    }

    // 2g. Abusive maintenance exclusion (20% > 5% cap) refused fail-closed.
    {
        let obs = vec![TimedCoverageObservation {
            sensor_id: "wired-cam-1".to_owned(),
            zone_scope: "zone:entry".to_owned(),
            covered: vec![iv(0, 799_999)?],
        }];
        trials.push(execute_continuity_timeline_trial(
            "continuity_adv_abusive_maintenance_exclusion",
            "site-alpha",
            SensorContinuityClass::WiredReference,
            ContinuityTrialRegime::AdversarialMalformed,
            TimelineWarmState::ColdFresh,
            ContinuityPressureTier::AdversarialFault,
            2_026_083_427,
            ContinuityTrialDisposition::RejectedSemanticFailure,
            &obs,
            1_000_000,
            200_000,
            iv(0, 799_999)?,
            budget,
            &spec,
        ));
    }

    // 2h. Tight GraphBudget resource pressure exhaustion fails closed without partial timeline.
    {
        let obs = vec![TimedCoverageObservation {
            sensor_id: "wired-cam-1".to_owned(),
            zone_scope: "zone:entry".to_owned(),
            covered: vec![iv(0, 999)?],
        }];
        let tight = GraphBudget {
            max_operations: 1,
            max_output_entries: 1,
        };
        trials.push(execute_continuity_timeline_trial(
            "continuity_pressure_tight_graph_budget",
            "site-alpha",
            SensorContinuityClass::WiredReference,
            ContinuityTrialRegime::ResourcePressure,
            TimelineWarmState::ColdFresh,
            ContinuityPressureTier::ConstrainedGraphBudget,
            2_026_083_428,
            ContinuityTrialDisposition::BudgetExhausted,
            &obs,
            1_000,
            0,
            iv(0, 999)?,
            tight,
            &spec,
        ));
    }

    // 2i. Excessive fragmented segments exceeding MAX_TIMELINE_SEGMENTS refused fail-closed.
    {
        let mut frags = Vec::with_capacity(MAX_TIMELINE_SEGMENTS + 5);
        for k in 0..(MAX_TIMELINE_SEGMENTS + 5) {
            let s = (k as i128) * 4;
            frags.push(iv(s, s + 1)?);
        }
        let obs = vec![TimedCoverageObservation {
            sensor_id: "wired-cam-frag".to_owned(),
            zone_scope: "zone:entry".to_owned(),
            covered: frags,
        }];
        let end = ((MAX_TIMELINE_SEGMENTS + 5) as i128) * 4;
        trials.push(execute_continuity_timeline_trial(
            "continuity_pressure_segment_cap_exceeded",
            "site-alpha",
            SensorContinuityClass::WiredReference,
            ContinuityTrialRegime::ResourcePressure,
            TimelineWarmState::WarmRepeated,
            ContinuityPressureTier::ConstrainedGraphBudget,
            2_026_083_429,
            ContinuityTrialDisposition::BudgetExhausted,
            &obs,
            (end + 1) as u64,
            0,
            iv(0, end)?,
            budget,
            &spec,
        ));
    }

    SloContinuity001QualificationManifest::seal(
        spec,
        trials,
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
    )
    .map_err(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continuity_campaign_is_deterministic_and_passes_gate_030() -> Result<(), String> {
        let spec = ContinuityGateFixtureSpec::reference_default(
            1_795_400_000_000_000_000,
            sha256_prefixed_hex(b"src"),
            sha256_prefixed_hex(b"tc"),
            sha256_prefixed_hex(b"lock"),
            sha256_prefixed_hex(b"slos"),
            sha256_prefixed_hex(b"costs"),
        );
        let expected = Gate030ExpectedScope::from_fixture(&spec);
        let a = run_reference_slo_continuity_001_campaign(spec.clone())?;
        let b = run_reference_slo_continuity_001_campaign(spec)?;
        assert_eq!(a.manifest_digest, b.manifest_digest);
        assert_eq!(a.raw_trials.len(), 19);
        assert_eq!(a.statistics.nominal_wired_total_trials, 10);
        assert_eq!(a.statistics.nominal_wired_qualified_trials, 10);
        assert_eq!(a.statistics.separate_non_wired_trials, 2);
        assert_eq!(a.statistics.fault_total_trials, 9);
        assert_eq!(a.statistics.fault_contained_trials, 9);
        assert_eq!(a.statistics.false_accept_count, 0);
        assert!(a.statistics.aggregate_wired_meets_99_9_floor());
        let v = verify_gate_030(&a, &expected, 1_795_400_000_000_000_000 + 1_000);
        assert!(v.is_qualified(), "rejections: {:?}", v.rejections);

        // Regression: inconsistent window/gap accounting on a nominal trial must be rejected.
        let mut bad_acct_trials = a.raw_trials.clone();
        if let Some(t) = bad_acct_trials
            .iter_mut()
            .find(|t| t.regime.is_nominal_wired())
        {
            t.total_window_ns = 1_000_000;
            t.configured_maintenance_ns = 0;
            t.qualified_window_ns = 1;
            t.observed_ns = 1;
            t.unscheduled_gap_ns = 999_999;
            t.trial_digest = t.compute_digest();
        }
        let bad_acct = SloContinuity001QualificationManifest::seal(
            a.fixture.clone(),
            bad_acct_trials,
            SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
        )?;
        let v_acct = verify_gate_030(&bad_acct, &expected, 1_795_400_000_000_000_000 + 1_000);
        assert!(!v_acct.is_qualified());
        assert!(v_acct.rejections.iter().any(|r| matches!(
            r,
            Gate030Rejection::MetadataMismatch(msg) if msg.starts_with("window_accounting_inconsistent:")
        )));

        // Regression: NaN continuity_percent on a non-first nominal trial must not be masked.
        let mut nan_trials = a.raw_trials.clone();
        let mut nom_seen = 0usize;
        for t in &mut nan_trials {
            if t.regime.is_nominal_wired() {
                nom_seen += 1;
                if nom_seen == 2 {
                    t.continuity_percent = f64::NAN;
                    t.trial_digest = t.compute_digest();
                    break;
                }
            }
        }
        let nan_manifest = SloContinuity001QualificationManifest::seal(
            a.fixture.clone(),
            nan_trials,
            SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
        )?;
        let v_nan = verify_gate_030(&nan_manifest, &expected, 1_795_400_000_000_000_000 + 1_000);
        assert!(!v_nan.is_qualified());
        assert!(v_nan.rejections.iter().any(|r| {
            matches!(
                r,
                Gate030Rejection::ContinuityBelow999Floor
                    | Gate030Rejection::StatisticsMismatch(_)
                    | Gate030Rejection::MetadataMismatch(_)
            )
        }));
        Ok(())
    }
}
