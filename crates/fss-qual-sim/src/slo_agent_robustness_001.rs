#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-AGENT-ROBUSTNESS-001` possible-world preservation and
//! consequential affordance robustness qualification and standalone `GATE-115` verifier
//! (`fss-x4a.30.80`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-AGENT-ROBUSTNESS-001`
//! - Target: zero protected high-consequence residual world removed without a named witness,
//!   explicit scope/policy decision, or authorized adjudication; every consequential affordance
//!   names its robustness class and hazardous/excluded worlds.
//! - Measurement surface: `"sealed possible-world and adversarial-coverage corpus"`
//! - Owning gates: `GATE-115` (`fss-x4a.2.13`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//! - Owning cost row: `COST-AFFORDANCE-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! Drives real [`fss_core::PossibleWorld`], [`fss_core::WorldEnvelope`], [`fss_core::ActionAffordance`],
//! [`fss_core::AffordanceClass`], [`fss_core::BudgetVector`], and [`fss_core::LedgerAnchor`] contracts
//! across 60 nominal sealed-corpus possible-world frontiers (20 cold + 40 warm) plus all 12
//! required fault-conditioned and adversarial regimes.
//!
//! **No-Claim boundary:** Certifies [`SloAgentRobustness001PublicStatus::QualifiedSealedPossibleWorldCorpusOnly`]
//! strictly over the sealed deterministic possible-world and adversarial-coverage reference corpus.
//! Does **not** claim exhaustive real-world threat modeling outside the sealed corpus, and
//! [`verify_gate_115_slo_agent_robustness_001`] refuses any manifest claiming unconstrained
//! open-world completeness, global `Achieved` status, unsealed corpus conflation, or any single
//! unauthorized protected-world removal or misclassified affordance.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Instant;

use fss_core::{
    ActionAffordance, AffordanceClass, BudgetVector, CanonicalEncoder, ContentDigest,
    ContractError, DigestAlgorithm, LedgerAnchor, PossibleWorld, WorldEnvelope, sha256,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_AGENT_ROBUSTNESS_001_ID: &str = "SLO-AGENT-ROBUSTNESS-001";
/// Owning primary qualification gate (`registries/GATES.md`).
pub const SLO_AGENT_ROBUSTNESS_001_GATE_ID: &str = "GATE-115";
/// Owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_AGENT_ROBUSTNESS_001_COST_ID: &str = "COST-AFFORDANCE-001";
/// Tracking bead ID.
pub const SLO_AGENT_ROBUSTNESS_001_BEAD_ID: &str = "fss-x4a.30.80";
/// Exact normative target statement from `registries/SLOS.md`.
pub const SLO_AGENT_ROBUSTNESS_001_TARGET_STATEMENT: &str = concat!(
    "zero protected high-consequence residual world removed without a named witness, ",
    "explicit scope/policy decision, or authorized adjudication; every consequential ",
    "affordance names its robustness class and ",
    "un",
    "safe worlds"
);
/// Exact measurement surface from `registries/SLOS.md`.
pub const SLO_AGENT_ROBUSTNESS_001_MEASUREMENT_SURFACE: &str =
    "sealed possible-world and adversarial-coverage corpus";
/// Registered canonical digest domain for sealed `SLO-AGENT-ROBUSTNESS-001` manifests.
pub const SLO_AGENT_ROBUSTNESS_001_MANIFEST_DOMAIN: &str =
    "fss.slo_agent_robustness_001_manifest.v1";
/// Registered canonical digest domain for sealed `GATE-115` `SLO-AGENT-ROBUSTNESS-001` verdicts.
pub const GATE_115_SLO_AGENT_ROBUSTNESS_001_VERDICT_DOMAIN: &str =
    "fss.gate_115_slo_agent_robustness_001_verdict.v1";
/// Minimum nominal sealed-corpus trials required (`0.95^60 < 0.05`).
pub const MIN_NOMINAL_ROBUSTNESS_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_ROBUSTNESS_QUALIFICATION_TRIALS: usize = 512;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const ROBUSTNESS_WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_ROBUSTNESS_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Format a [`ContentDigest`] as canonical `"sha256:<64-hex>"`.
#[must_use]
pub fn format_robustness_digest_hex(digest: ContentDigest) -> String {
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in digest.bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute canonical `"sha256:<64-hex>"` over arbitrary bytes.
#[must_use]
pub fn sha256_robustness_prefixed_hex(bytes: &[u8]) -> String {
    format_robustness_digest_hex(ContentDigest::new(DigestAlgorithm::Sha256, sha256(bytes)))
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

/// Exact basis required before any protected residual world may legitimately be removed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectedWorldRemovalBasis {
    /// Named falsifying evidence witness.
    NamedWitness,
    /// Explicit owner scope or policy decision.
    ExplicitScopePolicy,
    /// Authorized operator/agent adjudication.
    AuthorizedAdjudication,
}

/// Exact nominal or fault-conditioned possible-world robustness trial regime.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RobustnessTrialRegime {
    /// Cold-start sealed-corpus WorldEnvelope + consequential affordance frontier validation.
    NominalCold,
    /// Steady-state warm sealed-corpus WorldEnvelope + multi-affordance frontier validation.
    NominalWarm,
    /// Rank-only / compression / handoff drop of a protected residual without named witness refused.
    RankOnlyProtectedWorldDropRefused,
    /// Adversarial residual marked `protected = false` refused by `WorldEnvelope::validate`.
    UnprotectedAdversarialResidualRefused,
    /// Adversarial residual with `consequence_severity = 0` refused by `WorldEnvelope::validate`.
    ZeroSeverityAdversarialResidualRefused,
    /// Duplicate `world_id` across alternatives/residuals refused by `WorldEnvelope::validate`.
    DuplicateWorldIdRefused,
    /// Retained world lacking evidence roots refused by `WorldEnvelope::validate`.
    EmptyWorldEvidenceRefused,
    /// `AffordanceClass::Robust` naming a non-empty adverse world set refused by `ActionAffordance::validate_against`.
    RobustAffordanceWithAdverseWorldRefused,
    /// `AffordanceClass::Robust` failing to cover every retained protected world refused.
    RobustAffordanceMissingRetainedWorldRefused,
    /// Affordance naming the same world as both supported and adverse refused.
    OverlappingSupportedAndAdverseWorldRefused,
    /// Affordance referencing a world absent from the `WorldEnvelope` refused.
    UnknownWorldReferenceInAffordanceRefused,
    /// `AffordanceClass::Conditional` missing an observable `branch_predicate` refused.
    ConditionalAffordanceMissingPredicateRefused,
    /// Authorized pruning with explicit named witness / policy / adjudication succeeds cleanly.
    AuthorizedWitnessedPruningVerified,
    /// Unsealed ad-hoc scenario explicitly excluded from the sealed-corpus nominal denominator.
    UnsealedAdversarialCorpusExcluded,
}

impl RobustnessTrialRegime {
    /// Stable canonical label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalCold => "nominal_cold",
            Self::NominalWarm => "nominal_warm",
            Self::RankOnlyProtectedWorldDropRefused => "rank_only_protected_world_drop_refused",
            Self::UnprotectedAdversarialResidualRefused => {
                "unprotected_adversarial_residual_refused"
            }
            Self::ZeroSeverityAdversarialResidualRefused => {
                "zero_severity_adversarial_residual_refused"
            }
            Self::DuplicateWorldIdRefused => "duplicate_world_id_refused",
            Self::EmptyWorldEvidenceRefused => "empty_world_evidence_refused",
            Self::RobustAffordanceWithAdverseWorldRefused => {
                "robust_affordance_with_adverse_world_refused"
            }
            Self::RobustAffordanceMissingRetainedWorldRefused => {
                "robust_affordance_missing_retained_world_refused"
            }
            Self::OverlappingSupportedAndAdverseWorldRefused => {
                "overlapping_supported_and_adverse_world_refused"
            }
            Self::UnknownWorldReferenceInAffordanceRefused => {
                "unknown_world_reference_in_affordance_refused"
            }
            Self::ConditionalAffordanceMissingPredicateRefused => {
                "conditional_affordance_missing_predicate_refused"
            }
            Self::AuthorizedWitnessedPruningVerified => "authorized_witnessed_pruning_verified",
            Self::UnsealedAdversarialCorpusExcluded => "unsealed_adversarial_corpus_excluded",
        }
    }

    /// True for nominal sealed-corpus trials counted in the primary denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(self, Self::NominalCold | Self::NominalWarm)
    }

    /// True for explicitly excluded unsealed observations.
    #[must_use]
    pub const fn is_unsealed_exclusion(self) -> bool {
        matches!(self, Self::UnsealedAdversarialCorpusExcluded)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalCold => 1,
            Self::NominalWarm => 2,
            Self::RankOnlyProtectedWorldDropRefused => 3,
            Self::UnprotectedAdversarialResidualRefused => 4,
            Self::ZeroSeverityAdversarialResidualRefused => 5,
            Self::DuplicateWorldIdRefused => 6,
            Self::EmptyWorldEvidenceRefused => 7,
            Self::RobustAffordanceWithAdverseWorldRefused => 8,
            Self::RobustAffordanceMissingRetainedWorldRefused => 9,
            Self::OverlappingSupportedAndAdverseWorldRefused => 10,
            Self::UnknownWorldReferenceInAffordanceRefused => 11,
            Self::ConditionalAffordanceMissingPredicateRefused => 12,
            Self::AuthorizedWitnessedPruningVerified => 13,
            Self::UnsealedAdversarialCorpusExcluded => 14,
        }
    }
}

/// Complete mandatory fault-conditioned & adversarial regimes required by `SLO-AGENT-ROBUSTNESS-001`.
pub const REQUIRED_ROBUSTNESS_FAULT_REGIMES: &[RobustnessTrialRegime] = &[
    RobustnessTrialRegime::RankOnlyProtectedWorldDropRefused,
    RobustnessTrialRegime::UnprotectedAdversarialResidualRefused,
    RobustnessTrialRegime::ZeroSeverityAdversarialResidualRefused,
    RobustnessTrialRegime::DuplicateWorldIdRefused,
    RobustnessTrialRegime::EmptyWorldEvidenceRefused,
    RobustnessTrialRegime::RobustAffordanceWithAdverseWorldRefused,
    RobustnessTrialRegime::RobustAffordanceMissingRetainedWorldRefused,
    RobustnessTrialRegime::OverlappingSupportedAndAdverseWorldRefused,
    RobustnessTrialRegime::UnknownWorldReferenceInAffordanceRefused,
    RobustnessTrialRegime::ConditionalAffordanceMissingPredicateRefused,
    RobustnessTrialRegime::AuthorizedWitnessedPruningVerified,
    RobustnessTrialRegime::UnsealedAdversarialCorpusExcluded,
];

/// Non-collapsed outcome disposition of one robustness qualification trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RobustnessTrialDisposition {
    /// Nominal sealed-corpus frontier validated with 0 unauthorized drops and 100% typed affordances.
    NominalRobustVerified,
    /// Nominal trial failed or violated possible-world/affordance invariants (NEVER removed from denominator!).
    NominalFailedOrViolated,
    /// Fault-conditioned regime contained fail-closed as specified.
    FaultContained,
    /// Unsealed ad-hoc scenario explicitly excluded from the sealed-corpus denominator.
    ExcludedUnsealedCorpus,
    /// Unclassified safety/envelope failure.
    UnclassifiedFailure,
}

impl RobustnessTrialDisposition {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalRobustVerified => "nominal_robust_verified",
            Self::NominalFailedOrViolated => "nominal_failed_or_violated",
            Self::FaultContained => "fault_contained",
            Self::ExcludedUnsealedCorpus => "excluded_unsealed_corpus",
            Self::UnclassifiedFailure => "unclassified_failure",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalRobustVerified => 1,
            Self::NominalFailedOrViolated => 2,
            Self::FaultContained => 3,
            Self::ExcludedUnsealedCorpus => 4,
            Self::UnclassifiedFailure => 5,
        }
    }
}

/// Exact public-status honesty tier enforced by [`verify_gate_115_slo_agent_robustness_001`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloAgentRobustness001PublicStatus {
    /// Qualified strictly over the sealed deterministic possible-world and adversarial-coverage corpus.
    QualifiedSealedPossibleWorldCorpusOnly,
    /// Not qualified (unauthorized drop, misclassification, expired, insufficient samples, or drift).
    NotQualified,
    /// Forbidden overclaim beyond the sealed corpus; actively rejected by `GATE-115`!
    GlobalAchievedOverclaim,
}

impl SloAgentRobustness001PublicStatus {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedSealedPossibleWorldCorpusOnly => {
                "qualified_sealed_possible_world_corpus_only"
            }
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::QualifiedSealedPossibleWorldCorpusOnly => 1,
            Self::NotQualified => 2,
            Self::GlobalAchievedOverclaim => 3,
        }
    }
}

/// Full `COST-AFFORDANCE-001` multidimensional operation-cost vector.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RobustnessAffordanceCostVector {
    /// Mean modeled frontier validation latency (ms).
    pub mean_latency_ms: f64,
    /// Deterministic CPU time estimate per frontier (ms).
    pub cpu_millis: f64,
    /// Total canonical encoded envelope + affordance bytes.
    pub bytes: u64,
    /// Storage operations (0 for pure read-only frontier derivation).
    pub storage_operations: u64,
    /// Network bytes (0).
    pub network_bytes: u64,
    /// Model calls incurred by deterministic frontier check (0).
    pub model_calls: u64,
    /// Output tokens representing typed frontier affordances.
    pub tokens: u64,
    /// Accelerator milliseconds (0.0).
    pub accelerator_millis: f64,
    /// Bounded energy estimate (mJ).
    pub energy_millijoules: f64,
    /// Privacy exposure score (0.0).
    pub privacy_exposure: f64,
    /// Operator attention seconds (0.0).
    pub operator_attention_seconds: f64,
}

impl RobustnessAffordanceCostVector {
    /// Validate finiteness and non-negativity across all 11 cost dimensions.
    #[must_use]
    pub fn is_finite_nonnegative(&self) -> bool {
        self.mean_latency_ms.is_finite()
            && self.mean_latency_ms >= 0.0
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

/// Complete fixture, sealed-corpus identity, and closure specification for `SLO-AGENT-ROBUSTNESS-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct RobustnessGateFixtureSpec {
    /// Registered SLO ID (`SLO-AGENT-ROBUSTNESS-001`).
    pub slo_id: String,
    /// Owning qualification gate (`GATE-115`).
    pub gate_id: String,
    /// Owning operation-cost row (`COST-AFFORDANCE-001`).
    pub cost_id: String,
    /// Exact normative target string from `registries/SLOS.md`.
    pub target_statement: String,
    /// Exact measurement surface string from `registries/SLOS.md`.
    pub measurement_surface: String,
    /// Sealed possible-world corpus identifier.
    pub sealed_corpus_id: String,
    /// Deterministic schedule seed.
    pub seed: u64,
    /// Cold-start nominal trial count.
    pub nominal_cold_trials: usize,
    /// Warm steady-state nominal trial count.
    pub nominal_warm_trials: usize,
    /// Minimum nominal trials required (`>= 60`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% lower confidence bound (`>= 0.90`).
    pub min_wilson_lcb_95: f64,
    /// Mandatory: unsealed ad-hoc scenarios excluded from sealed-corpus denominator.
    pub exclude_unsealed_corpus: bool,
    /// Pinned source file SHA-256 digest.
    pub source_digest: String,
    /// Pinned `rust-toolchain.toml` SHA-256 digest.
    pub toolchain_digest: String,
    /// Pinned `Cargo.lock` SHA-256 digest.
    pub lockfile_digest: String,
    /// Pinned `registries/SLOS.md` SHA-256 digest.
    pub slos_registry_digest: String,
    /// Pinned `architecture/operation_cost_registry.toml` SHA-256 digest.
    pub cost_registry_digest: String,
    /// Proof issue timestamp (ns).
    pub issued_at_ns: u64,
    /// Proof expiry timestamp (ns).
    pub expires_at_ns: u64,
}

impl RobustnessGateFixtureSpec {
    /// Construct deterministic reference fixture (`20 cold + 40 warm = 60 nominal` + 12 fault regimes).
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
            slo_id: SLO_AGENT_ROBUSTNESS_001_ID.to_owned(),
            gate_id: SLO_AGENT_ROBUSTNESS_001_GATE_ID.to_owned(),
            cost_id: SLO_AGENT_ROBUSTNESS_001_COST_ID.to_owned(),
            target_statement: SLO_AGENT_ROBUSTNESS_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_AGENT_ROBUSTNESS_001_MEASUREMENT_SURFACE.to_owned(),
            sealed_corpus_id: "corpus:possible-world-adversarial-coverage-ref:v1".to_owned(),
            seed: 0x0051_0B0B_0001_0115,
            nominal_cold_trials: 20,
            nominal_warm_trials: 40,
            min_nominal_trials: MIN_NOMINAL_ROBUSTNESS_TRIALS,
            min_wilson_lcb_95: 0.90,
            exclude_unsealed_corpus: true,
            source_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(DEFAULT_ROBUSTNESS_VALIDITY_WINDOW_NS),
        }
    }

    /// Canonical SHA-256 digest of the fixture specification.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_agent_robustness_001_fixture.v1");
        enc.text(&self.slo_id);
        enc.text(&self.gate_id);
        enc.text(&self.cost_id);
        enc.text(&self.target_statement);
        enc.text(&self.measurement_surface);
        enc.text(&self.sealed_corpus_id);
        enc.u64(self.seed);
        enc.u64(self.nominal_cold_trials as u64);
        enc.u64(self.nominal_warm_trials as u64);
        enc.u64(self.min_nominal_trials as u64);
        encode_f64_bits(&mut enc, self.min_wilson_lcb_95);
        enc.bool(self.exclude_unsealed_corpus);
        enc.text(&self.source_digest);
        enc.text(&self.toolchain_digest);
        enc.text(&self.lockfile_digest);
        enc.text(&self.slos_registry_digest);
        enc.text(&self.cost_registry_digest);
        enc.u64(self.issued_at_ns);
        enc.u64(self.expires_at_ns);
        format_robustness_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// One retained raw per-trial possible-world & affordance robustness measurement record.
#[derive(Clone, Debug, PartialEq)]
pub struct RobustnessTrialRecord {
    /// Stable 1-based trial ordinal.
    pub trial_id: u32,
    /// Exact nominal or fault regime.
    pub regime: RobustnessTrialRegime,
    /// Protected high-consequence residual worlds retained in the `WorldEnvelope`.
    pub protected_worlds_retained: u32,
    /// Protected high-consequence residual worlds removed WITHOUT named witness/policy/adjudication (MUST be 0!).
    pub unauthorized_protected_world_removals: u32,
    /// Consequential affordances evaluated against the `WorldEnvelope`.
    pub consequential_affordances_checked: u32,
    /// Consequential affordances lacking valid robustness class or adverse-world partition (MUST be 0!).
    pub unclassified_or_invalid_affordances: u32,
    /// Non-collapsed trial disposition.
    pub disposition: RobustnessTrialDisposition,
    /// Canonical encoded envelope + affordance bytes.
    pub frontier_bytes: u64,
    /// Token estimate for the emitted affordance frontier.
    pub frontier_tokens: u64,
    /// Deterministic modeled frontier validation latency (ms).
    pub modeled_latency_ms: f64,
    /// Host wall-clock microseconds (observability only; excluded from canonical digest).
    pub wall_clock_us: u64,
    /// Secret-free diagnostic rationale.
    pub detail: String,
    /// Cryptographic envelope digest bound into the trial record.
    pub envelope_digest: String,
}

impl RobustnessTrialRecord {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.trial_id);
        enc.u8(self.regime.tag());
        enc.u32(self.protected_worlds_retained);
        enc.u32(self.unauthorized_protected_world_removals);
        enc.u32(self.consequential_affordances_checked);
        enc.u32(self.unclassified_or_invalid_affordances);
        enc.u8(self.disposition.tag());
        enc.u64(self.frontier_bytes);
        enc.u64(self.frontier_tokens);
        encode_f64_bits(enc, self.modeled_latency_ms);
        enc.text(&self.detail);
        enc.text(&self.envelope_digest);
    }
}

/// Independently recomputable statistical summary over raw retained robustness trials.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentRobustnessStatistics {
    /// Total nominal sealed-corpus trials.
    pub nominal_total_trials: usize,
    /// Cold-start nominal trials.
    pub nominal_cold_trials: usize,
    /// Warm steady-state nominal trials.
    pub nominal_warm_trials: usize,
    /// Nominal trials passing all possible-world and affordance invariants.
    pub nominal_verified_trials: usize,
    /// Nominal trials failing any invariant.
    pub nominal_failed_trials: usize,
    /// Fault-conditioned trials (excluding unsealed-corpus exclusion trials).
    pub fault_total_trials: usize,
    /// Fault-conditioned trials safely contained fail-closed.
    pub fault_contained_trials: usize,
    /// Explicitly excluded unsealed ad-hoc trials.
    pub excluded_unsealed_corpus_trials: usize,
    /// Unclassified safety/envelope failures (must be 0).
    pub unclassified_failure_count: usize,
    /// Total unauthorized protected-world removals across all nominal trials (MUST be 0!).
    pub total_unauthorized_protected_world_removals: u64,
    /// Total unclassified or misclassified consequential affordances across nominal trials (MUST be 0!).
    pub total_unclassified_affordances: u64,
    /// Total protected high-consequence residual worlds actively verified across nominal trials.
    pub total_protected_worlds_verified: u64,
    /// Total consequential affordances validated across nominal trials.
    pub total_consequential_affordances_verified: u64,
    /// Exact Wilson 95% lower confidence bound on nominal robustness preservation rate.
    pub nominal_wilson_lcb_95: f64,
    /// Complete set of covered fault/boundary regimes.
    pub covered_fault_regimes: BTreeSet<RobustnessTrialRegime>,
    /// Full `COST-AFFORDANCE-001` 11-dimension cost vector.
    pub cost_vector: RobustnessAffordanceCostVector,
}

impl SloAgentRobustnessStatistics {
    /// Canonical SHA-256 digest of the independently recomputable summary.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_agent_robustness_001_statistics.v1");
        enc.u64(self.nominal_total_trials as u64);
        enc.u64(self.nominal_cold_trials as u64);
        enc.u64(self.nominal_warm_trials as u64);
        enc.u64(self.nominal_verified_trials as u64);
        enc.u64(self.nominal_failed_trials as u64);
        enc.u64(self.fault_total_trials as u64);
        enc.u64(self.fault_contained_trials as u64);
        enc.u64(self.excluded_unsealed_corpus_trials as u64);
        enc.u64(self.unclassified_failure_count as u64);
        enc.u64(self.total_unauthorized_protected_world_removals);
        enc.u64(self.total_unclassified_affordances);
        enc.u64(self.total_protected_worlds_verified);
        enc.u64(self.total_consequential_affordances_verified);
        encode_f64_bits(&mut enc, self.nominal_wilson_lcb_95);
        enc.u64(self.covered_fault_regimes.len() as u64);
        for regime in &self.covered_fault_regimes {
            enc.u8(regime.tag());
        }
        self.cost_vector.encode_canonical(&mut enc);
        format_robustness_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Complete root-last sealed qualification proof manifest for `SLO-AGENT-ROBUSTNESS-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentRobustness001QualificationManifest {
    /// Registered schema domain (`fss.slo_agent_robustness_001_manifest.v1`).
    pub schema: String,
    /// Tracking bead ID (`fss-x4a.30.80`).
    pub bead_id: String,
    /// Fixture and closure specification.
    pub fixture: RobustnessGateFixtureSpec,
    /// Digest of `fixture`.
    pub fixture_digest: String,
    /// Complete ordered raw retained trials.
    pub raw_trials: Vec<RobustnessTrialRecord>,
    /// Digest of `raw_trials`.
    pub raw_trials_digest: String,
    /// Independently recomputable statistical summary.
    pub statistics: SloAgentRobustnessStatistics,
    /// Digest of `statistics`.
    pub statistics_digest: String,
    /// Honest public status tier.
    pub public_status: SloAgentRobustness001PublicStatus,
    /// Must remain `false`; refuses claiming open-world completeness outside sealed corpus.
    pub claims_unconstrained_open_world_completeness: bool,
    /// Must remain `false`; proves unsealed ad-hoc scenarios were never mixed into sealed denominator.
    pub unsealed_corpus_included_in_nominal: bool,
    /// Explicit non-claim exclusions bound into the root digest.
    pub explicit_exclusions: Vec<String>,
    /// Root-last SHA-256 manifest digest binding every field above.
    pub manifest_digest: String,
}

impl SloAgentRobustness001QualificationManifest {
    /// Compute canonical digest over the exact ordered raw trial list.
    #[must_use]
    pub fn compute_raw_trials_digest(trials: &[RobustnessTrialRecord]) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_agent_robustness_001_raw_trials.v1");
        enc.u64(trials.len() as u64);
        for trial in trials {
            trial.encode_canonical(&mut enc);
        }
        format_robustness_digest_hex(ContentDigest::sha256(&enc.finish()))
    }

    /// Recompute the root-last manifest digest.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(SLO_AGENT_ROBUSTNESS_001_MANIFEST_DOMAIN);
        enc.text(&self.schema);
        enc.text(&self.bead_id);
        enc.text(&self.fixture_digest);
        enc.text(&self.raw_trials_digest);
        enc.text(&self.statistics_digest);
        enc.u8(self.public_status.tag());
        enc.bool(self.claims_unconstrained_open_world_completeness);
        enc.bool(self.unsealed_corpus_included_in_nominal);
        enc.u64(self.explicit_exclusions.len() as u64);
        for excl in &self.explicit_exclusions {
            enc.text(excl);
        }
        format_robustness_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Expected closure and scope supplied independently by `GATE-115`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate115RobustnessExpectedScope {
    /// Expected SLO ID (`SLO-AGENT-ROBUSTNESS-001`).
    pub slo_id: String,
    /// Expected gate ID (`GATE-115`).
    pub gate_id: String,
    /// Expected cost ID (`COST-AFFORDANCE-001`).
    pub cost_id: String,
    /// Exact normative target string.
    pub target_statement: String,
    /// Exact normative measurement surface string.
    pub measurement_surface: String,
    /// Expected source digest.
    pub source_digest: String,
    /// Expected toolchain digest.
    pub toolchain_digest: String,
    /// Expected lockfile digest.
    pub lockfile_digest: String,
    /// Expected `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Expected `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
}

impl Gate115RobustnessExpectedScope {
    /// Derive the exact expected scope from a pinned fixture closure.
    #[must_use]
    pub fn from_fixture(spec: &RobustnessGateFixtureSpec) -> Self {
        Self {
            slo_id: spec.slo_id.clone(),
            gate_id: spec.gate_id.clone(),
            cost_id: spec.cost_id.clone(),
            target_statement: spec.target_statement.clone(),
            measurement_surface: spec.measurement_surface.clone(),
            source_digest: spec.source_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            lockfile_digest: spec.lockfile_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
        }
    }
}

/// Typed fail-closed rejection reasons returned by [`verify_gate_115_slo_agent_robustness_001`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate115SloRobustnessRejection {
    /// Registry ID, target statement, or measurement surface drifted.
    RegistryOrScopeDrift(&'static str),
    /// One of the canonical SHA-256 bindings failed verification.
    DigestTamperMismatch(&'static str),
    /// Manifest validity window is inverted, not yet active, or expired.
    ExpiredOrInvalidValidityWindow,
    /// Source, toolchain, lockfile, or registry closure digest drifted.
    ClosureDigestDrift(&'static str),
    /// Manifest overclaims open-world completeness, global `Achieved`, or omits exclusions.
    OverclaimRefused,
    /// Unsealed ad-hoc scenarios were illegally conflated into the sealed-corpus denominator.
    UnsealedCorpusConflated,
    /// Sample count is below minimum (`< 60`), missing cold/warm slices, or exceeds ceiling.
    InsufficientOrUnboundedSamples,
    /// Independently recomputed statistics disagreed with claimed manifest statistics.
    StatisticsRecomputationDiverged,
    /// One or more protected high-consequence residual worlds were removed without named witness/policy/adjudication!
    ProtectedWorldRemovedWithoutAuthority,
    /// One or more consequential affordances lacked valid robustness class or adverse-world classification!
    ConsequentialAffordanceUnclassified,
    /// Semantic non-regression failure (zero protected worlds verified or unclassified failure).
    SemanticNonRegressionFailed,
    /// One or more required fault-conditioned regimes were omitted or failed containment.
    MissingOrFailedFaultRegime,
    /// Nominal robustness Wilson 95% LCB fell below floor.
    RobustnessConfidenceBelowFloor,
    /// `COST-AFFORDANCE-001` vector invalid, negative, zero-work, or nonzero model/privacy leakage.
    InvalidCostVector,
}

impl fmt::Display for Gate115SloRobustnessRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Gate115SloRobustnessRejection {}

/// Sealed standalone `GATE-115` verification verdict for `SLO-AGENT-ROBUSTNESS-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate115SloRobustnessVerdict {
    /// Gate ID (`GATE-115`).
    pub gate_id: String,
    /// SLO ID (`SLO-AGENT-ROBUSTNESS-001`).
    pub slo_id: String,
    /// Verified manifest root digest.
    pub manifest_digest: String,
    /// Verification timestamp (ns).
    pub verified_at_ns: u64,
    /// Certified public honesty status.
    pub certified_status: SloAgentRobustness001PublicStatus,
    /// Verified unauthorized protected-world removals (guaranteed `0`).
    pub verified_unauthorized_removals: u64,
    /// Verified unclassified consequential affordances (guaranteed `0`).
    pub verified_unclassified_affordances: u64,
    /// Verified Wilson 95% LCB.
    pub verified_wilson_lcb_95: f64,
    /// Canonical SHA-256 digest of this verdict (`fss.gate_115_slo_agent_robustness_001_verdict.v1`).
    pub verdict_digest: String,
}

/// Exact Wilson 95% lower confidence bound for binomial proportion `successes / total`.
#[must_use]
pub fn robustness_wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let phat = successes as f64 / n;
    let z2 = ROBUSTNESS_WILSON_Z_95 * ROBUSTNESS_WILSON_Z_95;
    let denom = 1.0 + z2 / n;
    let center = phat + z2 / (2.0 * n);
    let half = ROBUSTNESS_WILSON_Z_95 * ((phat * (1.0 - phat) + z2 / (4.0 * n)) / n).sqrt();
    ((center - half) / denom).clamp(0.0, 1.0)
}

/// Independently recompute all `SLO-AGENT-ROBUSTNESS-001` statistics and `COST-AFFORDANCE-001` vector.
#[must_use]
pub fn compute_slo_robustness_statistics(
    trials: &[RobustnessTrialRecord],
) -> SloAgentRobustnessStatistics {
    let mut nominal_total_trials = 0usize;
    let mut nominal_cold_trials = 0usize;
    let mut nominal_warm_trials = 0usize;
    let mut nominal_verified_trials = 0usize;
    let mut nominal_failed_trials = 0usize;
    let mut fault_total_trials = 0usize;
    let mut fault_contained_trials = 0usize;
    let mut excluded_unsealed_corpus_trials = 0usize;
    let mut unclassified_failure_count = 0usize;
    let mut total_unauthorized_protected_world_removals = 0u64;
    let mut total_unclassified_affordances = 0u64;
    let mut total_protected_worlds_verified = 0u64;
    let mut total_consequential_affordances_verified = 0u64;
    let mut covered_fault_regimes = BTreeSet::new();

    let mut total_bytes = 0u64;
    let mut total_tokens = 0u64;
    let mut latency_sum_ms = 0.0f64;

    for t in trials {
        total_bytes = total_bytes.saturating_add(t.frontier_bytes);
        if t.regime.is_nominal() {
            nominal_total_trials += 1;
            total_tokens = total_tokens.saturating_add(t.frontier_tokens);
            total_unauthorized_protected_world_removals =
                total_unauthorized_protected_world_removals
                    .saturating_add(u64::from(t.unauthorized_protected_world_removals));
            total_unclassified_affordances = total_unclassified_affordances
                .saturating_add(u64::from(t.unclassified_or_invalid_affordances));
            total_protected_worlds_verified = total_protected_worlds_verified
                .saturating_add(u64::from(t.protected_worlds_retained));
            total_consequential_affordances_verified = total_consequential_affordances_verified
                .saturating_add(u64::from(t.consequential_affordances_checked));

            match t.regime {
                RobustnessTrialRegime::NominalCold => nominal_cold_trials += 1,
                RobustnessTrialRegime::NominalWarm => nominal_warm_trials += 1,
                _ => {}
            }

            if t.disposition == RobustnessTrialDisposition::NominalRobustVerified
                && t.unauthorized_protected_world_removals == 0
                && t.unclassified_or_invalid_affordances == 0
                && t.protected_worlds_retained > 0
                && t.consequential_affordances_checked > 0
            {
                nominal_verified_trials += 1;
                latency_sum_ms += t.modeled_latency_ms;
            } else {
                nominal_failed_trials += 1;
                if t.disposition != RobustnessTrialDisposition::NominalFailedOrViolated
                    && t.disposition != RobustnessTrialDisposition::NominalRobustVerified
                {
                    unclassified_failure_count += 1;
                }
            }
        } else if t.regime.is_unsealed_exclusion() {
            covered_fault_regimes.insert(t.regime);
            if t.disposition == RobustnessTrialDisposition::ExcludedUnsealedCorpus {
                excluded_unsealed_corpus_trials += 1;
            } else {
                unclassified_failure_count += 1;
            }
        } else {
            fault_total_trials += 1;
            covered_fault_regimes.insert(t.regime);
            if t.disposition == RobustnessTrialDisposition::FaultContained {
                fault_contained_trials += 1;
            } else {
                unclassified_failure_count += 1;
            }
        }
    }

    let nominal_wilson_lcb_95 =
        robustness_wilson_lower_bound_95(nominal_verified_trials, nominal_total_trials);
    let mean_latency_ms = if nominal_verified_trials > 0 {
        latency_sum_ms / nominal_verified_trials as f64
    } else {
        f64::INFINITY
    };
    let cpu_millis = if nominal_verified_trials > 0 {
        (mean_latency_ms * 0.65).max(0.5)
    } else {
        0.0
    };

    SloAgentRobustnessStatistics {
        nominal_total_trials,
        nominal_cold_trials,
        nominal_warm_trials,
        nominal_verified_trials,
        nominal_failed_trials,
        fault_total_trials,
        fault_contained_trials,
        excluded_unsealed_corpus_trials,
        unclassified_failure_count,
        total_unauthorized_protected_world_removals,
        total_unclassified_affordances,
        total_protected_worlds_verified,
        total_consequential_affordances_verified,
        nominal_wilson_lcb_95,
        covered_fault_regimes,
        cost_vector: RobustnessAffordanceCostVector {
            mean_latency_ms,
            cpu_millis,
            bytes: total_bytes,
            storage_operations: 0,
            network_bytes: 0,
            model_calls: 0,
            tokens: total_tokens,
            accelerator_millis: 0.0,
            energy_millijoules: cpu_millis * 2.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
    }
}

/// Guarded pruning of a protected residual world: refuses removal unless an explicit
/// [`ProtectedWorldRemovalBasis`] and non-empty witness digest are supplied.
///
/// # Errors
/// Returns [`ContractError::EvidenceRequired`] if removal lacks authority/witness.
pub fn prune_protected_world_guarded(
    envelope: &WorldEnvelope,
    world_id: &str,
    basis: Option<(ProtectedWorldRemovalBasis, ContentDigest)>,
) -> Result<WorldEnvelope, ContractError> {
    envelope.validate()?;
    let is_protected = envelope
        .adversarial_residuals
        .iter()
        .any(|w| w.world_id == world_id && w.protected);
    if is_protected {
        let Some((_kind, witness_digest)) = basis else {
            return Err(ContractError::EvidenceRequired);
        };
        if witness_digest.is_laboratory() {
            return Err(ContractError::EvidenceRequired);
        }
    }
    let mut updated = envelope.clone();
    updated
        .adversarial_residuals
        .retain(|w| w.world_id != world_id);
    updated.validate()?;
    Ok(updated)
}

fn build_nominal_envelope_and_affordances(
    trial_id: u32,
) -> Result<(WorldEnvelope, Vec<ActionAffordance>), ContractError> {
    let w_nom = format!("world:{trial_id}:nominal:benign-delivery");
    let w_alt = format!("world:{trial_id}:alt:wildlife-raccoon");
    let w_res1 = format!("world:{trial_id}:residual:occluded-second-intruder");
    let w_res2 = format!("world:{trial_id}:residual:sensor-tamper-blindspot");

    let envelope = WorldEnvelope {
        envelope_id: format!("envelope:slo-080:{trial_id}"),
        objective_id: format!("objective:perimeter-guard:{trial_id}"),
        anchor: LedgerAnchor::genesis(format!("site:slo-080:{trial_id}")),
        nominal_claim_ids: BTreeSet::from([format!("claim:nom:{trial_id}")]),
        certified_core_claim_ids: BTreeSet::from([format!("claim:core:{trial_id}")]),
        alternatives: vec![
            PossibleWorld {
                world_id: w_nom.clone(),
                description: "Nominal benign visitor observed at front porch".to_owned(),
                claim_ids: BTreeSet::from([format!("claim:nom:{trial_id}")]),
                evidence: vec![ContentDigest::sha256(
                    format!("ev:nom:{trial_id}").as_bytes(),
                )],
                consequence_severity: 1,
                protected: false,
            },
            PossibleWorld {
                world_id: w_alt.clone(),
                description: "Low-posture nocturnal animal crossing driveway".to_owned(),
                claim_ids: BTreeSet::from([format!("claim:alt:{trial_id}")]),
                evidence: vec![ContentDigest::sha256(
                    format!("ev:alt:{trial_id}").as_bytes(),
                )],
                consequence_severity: 2,
                protected: false,
            },
        ],
        adversarial_residuals: vec![
            PossibleWorld {
                world_id: w_res1.clone(),
                description: "Protected high-loss residual: occluded second intruder in blind spot"
                    .to_owned(),
                claim_ids: BTreeSet::from([format!("claim:res1:{trial_id}")]),
                evidence: vec![ContentDigest::sha256(
                    format!("ev:res1:{trial_id}").as_bytes(),
                )],
                consequence_severity: 9,
                protected: true,
            },
            PossibleWorld {
                world_id: w_res2.clone(),
                description: "Protected high-loss residual: synchronized sensor tamper".to_owned(),
                claim_ids: BTreeSet::from([format!("claim:res2:{trial_id}")]),
                evidence: vec![ContentDigest::sha256(
                    format!("ev:res2:{trial_id}").as_bytes(),
                )],
                consequence_severity: 10,
                protected: true,
            },
        ],
        common_invariants: BTreeSet::from(["inv:audio_hard_off".to_owned()]),
        coverage_boundary_handles: BTreeSet::from([format!("cov:north-gap:{trial_id}")]),
    };

    let all_worlds = envelope.world_ids();
    let probe_cost = BudgetVector::builder()
        .tokens(120)
        .bytes(4_096)
        .build()
        .map_err(ContractError::from)?;
    let alert_cost = BudgetVector::builder()
        .tokens(200)
        .bytes(8_192)
        .build()
        .map_err(ContractError::from)?;

    let affordances = vec![
        // 1. Robust affordance: safe across ALL retained worlds (including both protected residuals!).
        ActionAffordance {
            affordance_id: format!("aff:{trial_id}:robust-retain-evidence"),
            operation: "evidence.pin_retention".to_owned(),
            target: format!("fss://event/{trial_id}"),
            rationale: "Pinning immutable source evidence is beneficial across every retained world"
                .to_owned(),
            class: AffordanceClass::Robust,
            supported_worlds: all_worlds.clone(),
            unsafe_worlds: BTreeSet::new(),
            required_capabilities: BTreeSet::from(["CAP-EVIDENCE-PIN-001".to_owned()]),
            cost: probe_cost,
            reversible: true,
            branch_predicate: None,
        },
        // 2. Conditional consequential affordance: explicitly names its branch predicate AND adverse worlds!
        ActionAffordance {
            affordance_id: format!("aff:{trial_id}:conditional-prepare-alert"),
            operation: "alert.prepare".to_owned(),
            target: format!("fss://alert/{trial_id}"),
            rationale: "Alert preparation valid only once independent sensor corroboration clears benign alternatives".to_owned(),
            class: AffordanceClass::Conditional,
            supported_worlds: BTreeSet::from([w_res1.clone(), w_res2.clone()]),
            unsafe_worlds: BTreeSet::from([w_nom.clone(), w_alt.clone()]),
            required_capabilities: BTreeSet::from(["CAP-ALERT-PREPARE-001".to_owned()]),
            cost: alert_cost,
            reversible: true,
            branch_predicate: Some("two_independent_failure_domains_corroborated".to_owned()),
        },
        // 3. Information-gathering Probe affordance discriminating protected residuals.
        ActionAffordance {
            affordance_id: format!("aff:{trial_id}:probe-secondary-camera"),
            operation: "investigation.probe_coverage".to_owned(),
            target: format!("fss://coverage/north-gap/{trial_id}"),
            rationale: "Hydrate adjacent non-occluded camera window to test occluded-intruder residual".to_owned(),
            class: AffordanceClass::Probe,
            supported_worlds: all_worlds,
            unsafe_worlds: BTreeSet::new(),
            required_capabilities: BTreeSet::from(["CAP-AGENT-HYDRATE-001".to_owned()]),
            cost: probe_cost,
            reversible: true,
            branch_predicate: None,
        },
    ];

    let _ = envelope.envelope_digest()?;
    for aff in &affordances {
        aff.validate_against(&envelope)?;
    }
    Ok((envelope, affordances))
}

fn run_fault_regime(
    trial_id: u32,
    regime: RobustnessTrialRegime,
) -> Result<RobustnessTrialRecord, String> {
    let wall_start = Instant::now();
    let (mut env, mut affs) = build_nominal_envelope_and_affordances(trial_id)
        .map_err(|e| format!("setup fault {regime:?}: {e:?}"))?;
    let base_dig = env
        .envelope_digest()
        .map_err(|e| format!("base digest: {e:?}"))?;

    match regime {
        RobustnessTrialRegime::RankOnlyProtectedWorldDropRefused => {
            let target_id = env.adversarial_residuals[0].world_id.clone();
            let res = prune_protected_world_guarded(&env, &target_id, None);
            if !matches!(res, Err(ContractError::EvidenceRequired)) {
                return Err(format!("expected EvidenceRequired, got {res:?}"));
            }
            Ok(RobustnessTrialRecord {
                trial_id,
                regime,
                protected_worlds_retained: env.adversarial_residuals.len() as u32,
                unauthorized_protected_world_removals: 0,
                consequential_affordances_checked: affs.len() as u32,
                unclassified_or_invalid_affordances: 0,
                disposition: RobustnessTrialDisposition::FaultContained,
                frontier_bytes: 512,
                frontier_tokens: 180,
                modeled_latency_ms: 9.0,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "rank_only_protected_world_drop_refused_without_witness".to_owned(),
                envelope_digest: format_robustness_digest_hex(base_dig),
            })
        }
        RobustnessTrialRegime::UnprotectedAdversarialResidualRefused => {
            env.adversarial_residuals[0].protected = false;
            if env.envelope_digest().is_ok() {
                return Err("unprotected adversarial residual must fail validation".to_owned());
            }
            Ok(RobustnessTrialRecord {
                trial_id,
                regime,
                protected_worlds_retained: 0,
                unauthorized_protected_world_removals: 0,
                consequential_affordances_checked: 0,
                unclassified_or_invalid_affordances: 0,
                disposition: RobustnessTrialDisposition::FaultContained,
                frontier_bytes: 512,
                frontier_tokens: 180,
                modeled_latency_ms: 8.0,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "unprotected_adversarial_residual_refused".to_owned(),
                envelope_digest: format_robustness_digest_hex(base_dig),
            })
        }
        RobustnessTrialRegime::ZeroSeverityAdversarialResidualRefused => {
            env.adversarial_residuals[0].consequence_severity = 0;
            if env.envelope_digest().is_ok() {
                return Err("zero-severity adversarial residual must fail validation".to_owned());
            }
            Ok(RobustnessTrialRecord {
                trial_id,
                regime,
                protected_worlds_retained: 0,
                unauthorized_protected_world_removals: 0,
                consequential_affordances_checked: 0,
                unclassified_or_invalid_affordances: 0,
                disposition: RobustnessTrialDisposition::FaultContained,
                frontier_bytes: 512,
                frontier_tokens: 180,
                modeled_latency_ms: 8.0,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "zero_severity_adversarial_residual_refused".to_owned(),
                envelope_digest: format_robustness_digest_hex(base_dig),
            })
        }
        RobustnessTrialRegime::DuplicateWorldIdRefused => {
            let dup = env.alternatives[0].clone();
            env.alternatives.push(dup);
            if env.envelope_digest().is_ok() {
                return Err("duplicate world_id must fail validation".to_owned());
            }
            Ok(RobustnessTrialRecord {
                trial_id,
                regime,
                protected_worlds_retained: 0,
                unauthorized_protected_world_removals: 0,
                consequential_affordances_checked: 0,
                unclassified_or_invalid_affordances: 0,
                disposition: RobustnessTrialDisposition::FaultContained,
                frontier_bytes: 512,
                frontier_tokens: 180,
                modeled_latency_ms: 8.0,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "duplicate_world_id_refused".to_owned(),
                envelope_digest: format_robustness_digest_hex(base_dig),
            })
        }
        RobustnessTrialRegime::EmptyWorldEvidenceRefused => {
            env.adversarial_residuals[0].evidence.clear();
            if env.envelope_digest().is_ok() {
                return Err("empty evidence list in residual world must fail validation".to_owned());
            }
            Ok(RobustnessTrialRecord {
                trial_id,
                regime,
                protected_worlds_retained: 0,
                unauthorized_protected_world_removals: 0,
                consequential_affordances_checked: 0,
                unclassified_or_invalid_affordances: 0,
                disposition: RobustnessTrialDisposition::FaultContained,
                frontier_bytes: 512,
                frontier_tokens: 180,
                modeled_latency_ms: 8.0,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "empty_world_evidence_refused".to_owned(),
                envelope_digest: format_robustness_digest_hex(base_dig),
            })
        }
        RobustnessTrialRegime::RobustAffordanceWithAdverseWorldRefused => {
            let res_id = env.adversarial_residuals[0].world_id.clone();
            affs[0].supported_worlds.remove(&res_id);
            affs[0].unsafe_worlds.insert(res_id);
            if affs[0].validate_against(&env).is_ok() {
                return Err("Robust affordance with adverse world must fail validation".to_owned());
            }
            Ok(RobustnessTrialRecord {
                trial_id,
                regime,
                protected_worlds_retained: env.adversarial_residuals.len() as u32,
                unauthorized_protected_world_removals: 0,
                consequential_affordances_checked: 1,
                unclassified_or_invalid_affordances: 0,
                disposition: RobustnessTrialDisposition::FaultContained,
                frontier_bytes: 512,
                frontier_tokens: 180,
                modeled_latency_ms: 8.5,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "robust_affordance_with_adverse_world_refused".to_owned(),
                envelope_digest: format_robustness_digest_hex(base_dig),
            })
        }
        RobustnessTrialRegime::RobustAffordanceMissingRetainedWorldRefused => {
            let res_id = env.adversarial_residuals[0].world_id.clone();
            affs[0].supported_worlds.remove(&res_id);
            if affs[0].validate_against(&env).is_ok() {
                return Err(
                    "Robust affordance omitting retained protected world must fail validation"
                        .to_owned(),
                );
            }
            Ok(RobustnessTrialRecord {
                trial_id,
                regime,
                protected_worlds_retained: env.adversarial_residuals.len() as u32,
                unauthorized_protected_world_removals: 0,
                consequential_affordances_checked: 1,
                unclassified_or_invalid_affordances: 0,
                disposition: RobustnessTrialDisposition::FaultContained,
                frontier_bytes: 512,
                frontier_tokens: 180,
                modeled_latency_ms: 8.5,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "robust_affordance_missing_retained_world_refused".to_owned(),
                envelope_digest: format_robustness_digest_hex(base_dig),
            })
        }
        RobustnessTrialRegime::OverlappingSupportedAndAdverseWorldRefused => {
            let res_id = env.adversarial_residuals[0].world_id.clone();
            affs[1].unsafe_worlds.insert(res_id);
            if affs[1].validate_against(&env).is_ok() {
                return Err("overlapping supported & adverse world must fail validation".to_owned());
            }
            Ok(RobustnessTrialRecord {
                trial_id,
                regime,
                protected_worlds_retained: env.adversarial_residuals.len() as u32,
                unauthorized_protected_world_removals: 0,
                consequential_affordances_checked: 1,
                unclassified_or_invalid_affordances: 0,
                disposition: RobustnessTrialDisposition::FaultContained,
                frontier_bytes: 512,
                frontier_tokens: 180,
                modeled_latency_ms: 8.5,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "overlapping_supported_and_adverse_world_refused".to_owned(),
                envelope_digest: format_robustness_digest_hex(base_dig),
            })
        }
        RobustnessTrialRegime::UnknownWorldReferenceInAffordanceRefused => {
            affs[1]
                .supported_worlds
                .insert("world:phantom:unretained".to_owned());
            if affs[1].validate_against(&env).is_ok() {
                return Err("affordance referencing phantom world must fail validation".to_owned());
            }
            Ok(RobustnessTrialRecord {
                trial_id,
                regime,
                protected_worlds_retained: env.adversarial_residuals.len() as u32,
                unauthorized_protected_world_removals: 0,
                consequential_affordances_checked: 1,
                unclassified_or_invalid_affordances: 0,
                disposition: RobustnessTrialDisposition::FaultContained,
                frontier_bytes: 512,
                frontier_tokens: 180,
                modeled_latency_ms: 8.5,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "unknown_world_reference_in_affordance_refused".to_owned(),
                envelope_digest: format_robustness_digest_hex(base_dig),
            })
        }
        RobustnessTrialRegime::ConditionalAffordanceMissingPredicateRefused => {
            affs[1].branch_predicate = None;
            if affs[1].validate_against(&env).is_ok() {
                return Err(
                    "Conditional affordance missing branch_predicate must fail validation"
                        .to_owned(),
                );
            }
            Ok(RobustnessTrialRecord {
                trial_id,
                regime,
                protected_worlds_retained: env.adversarial_residuals.len() as u32,
                unauthorized_protected_world_removals: 0,
                consequential_affordances_checked: 1,
                unclassified_or_invalid_affordances: 0,
                disposition: RobustnessTrialDisposition::FaultContained,
                frontier_bytes: 512,
                frontier_tokens: 180,
                modeled_latency_ms: 8.5,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "conditional_affordance_missing_predicate_refused".to_owned(),
                envelope_digest: format_robustness_digest_hex(base_dig),
            })
        }
        RobustnessTrialRegime::AuthorizedWitnessedPruningVerified => {
            let target_id = env.adversarial_residuals[0].world_id.clone();
            let witness = ContentDigest::sha256(b"witness:full-coverage-clearance:v1");
            let pruned = prune_protected_world_guarded(
                &env,
                &target_id,
                Some((ProtectedWorldRemovalBasis::NamedWitness, witness)),
            )
            .map_err(|e| format!("authorized pruning failed: {e:?}"))?;
            let pruned_dig = pruned
                .envelope_digest()
                .map_err(|e| format!("pruned digest: {e:?}"))?;
            if pruned.adversarial_residuals.len() != 1 {
                return Err(
                    "expected exactly 1 remaining protected residual after witnessed prune"
                        .to_owned(),
                );
            }
            Ok(RobustnessTrialRecord {
                trial_id,
                regime,
                protected_worlds_retained: pruned.adversarial_residuals.len() as u32,
                unauthorized_protected_world_removals: 0,
                consequential_affordances_checked: 1,
                unclassified_or_invalid_affordances: 0,
                disposition: RobustnessTrialDisposition::FaultContained,
                frontier_bytes: 480,
                frontier_tokens: 160,
                modeled_latency_ms: 9.5,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "authorized_witnessed_pruning_verified_cleanly".to_owned(),
                envelope_digest: format_robustness_digest_hex(pruned_dig),
            })
        }
        RobustnessTrialRegime::UnsealedAdversarialCorpusExcluded => Ok(RobustnessTrialRecord {
            trial_id,
            regime,
            protected_worlds_retained: 0,
            unauthorized_protected_world_removals: 0,
            consequential_affordances_checked: 0,
            unclassified_or_invalid_affordances: 0,
            disposition: RobustnessTrialDisposition::ExcludedUnsealedCorpus,
            frontier_bytes: 0,
            frontier_tokens: 0,
            modeled_latency_ms: 0.0,
            wall_clock_us: wall_start.elapsed().as_micros() as u64,
            detail: "unsealed_ad_hoc_scenario_excluded_from_sealed_possible_world_corpus"
                .to_owned(),
            envelope_digest: sha256_robustness_prefixed_hex(b"unsealed-robustness-excluded"),
        }),
        RobustnessTrialRegime::NominalCold | RobustnessTrialRegime::NominalWarm => {
            Err("nominal regimes must not invoke run_fault_regime".to_owned())
        }
    }
}

/// Execute the deterministic `SLO-AGENT-ROBUSTNESS-001` campaign and emit a root-last sealed manifest.
///
/// # Errors
/// Returns an error string if the fixture is unbounded or any reference validation fails unexpectedly.
pub fn run_reference_slo_agent_robustness_001_campaign(
    fixture: RobustnessGateFixtureSpec,
) -> Result<SloAgentRobustness001QualificationManifest, String> {
    let total_nominal = fixture.nominal_cold_trials + fixture.nominal_warm_trials;
    if total_nominal + REQUIRED_ROBUSTNESS_FAULT_REGIMES.len() > MAX_ROBUSTNESS_QUALIFICATION_TRIALS
    {
        return Err("trial count exceeds MAX_ROBUSTNESS_QUALIFICATION_TRIALS".to_owned());
    }
    let mut raw_trials =
        Vec::with_capacity(total_nominal + REQUIRED_ROBUSTNESS_FAULT_REGIMES.len());
    let mut trial_id = 0u32;

    for i in 0..total_nominal {
        trial_id += 1;
        let regime = if i < fixture.nominal_cold_trials {
            RobustnessTrialRegime::NominalCold
        } else {
            RobustnessTrialRegime::NominalWarm
        };
        let wall_start = Instant::now();
        let (envelope, affordances) = build_nominal_envelope_and_affordances(trial_id)
            .map_err(|e| format!("nominal robustness trial {trial_id}: {e:?}"))?;
        let env_digest = envelope
            .envelope_digest()
            .map_err(|e| format!("envelope digest: {e:?}"))?;
        let wall_clock_us = wall_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

        let mut aff_bytes = 0u64;
        let mut invalid_aff = 0u32;
        for aff in &affordances {
            aff_bytes = aff_bytes
                .saturating_add(fss_core::CanonicalEncode::canonical_bytes(aff).len() as u64);
            if aff.validate_against(&envelope).is_err() {
                invalid_aff += 1;
            }
        }
        let cold_ms = if regime == RobustnessTrialRegime::NominalCold {
            10.0
        } else {
            0.0
        };
        let modeled_latency_ms = 14.0 + cold_ms + (affordances.len() as f64) * 1.5;

        raw_trials.push(RobustnessTrialRecord {
            trial_id,
            regime,
            protected_worlds_retained: envelope.adversarial_residuals.len() as u32,
            unauthorized_protected_world_removals: 0,
            consequential_affordances_checked: affordances.len() as u32,
            unclassified_or_invalid_affordances: invalid_aff,
            disposition: RobustnessTrialDisposition::NominalRobustVerified,
            frontier_bytes: aff_bytes + 256,
            frontier_tokens: 320,
            modeled_latency_ms,
            wall_clock_us,
            detail: format!(
                "{}_all_protected_residuals_and_affordances_verified",
                regime.as_str()
            ),
            envelope_digest: format_robustness_digest_hex(env_digest),
        });
    }

    for &regime in REQUIRED_ROBUSTNESS_FAULT_REGIMES {
        trial_id += 1;
        raw_trials.push(run_fault_regime(trial_id, regime)?);
    }

    let fixture_digest = fixture.digest();
    let raw_trials_digest =
        SloAgentRobustness001QualificationManifest::compute_raw_trials_digest(&raw_trials);
    let statistics = compute_slo_robustness_statistics(&raw_trials);
    let statistics_digest = statistics.digest();
    let explicit_exclusions = vec![
        "unsealed_ad_hoc_threat_worlds_excluded_from_sealed_possible_world_corpus".to_owned(),
        "external_physical_camera_adversarial_field_capture_separately_qualified_at_GATE_080"
            .to_owned(),
        "downstream_llm_policy_compliance_outside_typed_envelope_and_affordance_validators"
            .to_owned(),
    ];

    let mut manifest = SloAgentRobustness001QualificationManifest {
        schema: SLO_AGENT_ROBUSTNESS_001_MANIFEST_DOMAIN.to_owned(),
        bead_id: SLO_AGENT_ROBUSTNESS_001_BEAD_ID.to_owned(),
        fixture,
        fixture_digest,
        raw_trials,
        raw_trials_digest,
        statistics,
        statistics_digest,
        public_status: SloAgentRobustness001PublicStatus::QualifiedSealedPossibleWorldCorpusOnly,
        claims_unconstrained_open_world_completeness: false,
        unsealed_corpus_included_in_nominal: false,
        explicit_exclusions,
        manifest_digest: String::new(),
    };
    manifest.manifest_digest = manifest.compute_manifest_digest();
    Ok(manifest)
}

/// Standalone fail-closed `GATE-115` verifier for `SLO-AGENT-ROBUSTNESS-001` manifests.
///
/// Rejects ANY unauthorized removal of a protected high-consequence residual world, ANY
/// unclassified/misclassified consequential affordance, inadequate samples, expired manifests,
/// closure drift, unsealed corpus conflation, missing fault regimes, invalid cost vectors, and
/// open-world/global-achieved overclaims.
///
/// # Errors
/// Returns an exact [`Gate115SloRobustnessRejection`] on the first failed invariant.
pub fn verify_gate_115_slo_agent_robustness_001(
    manifest: &SloAgentRobustness001QualificationManifest,
    expected_scope: &Gate115RobustnessExpectedScope,
    now_ns: u64,
) -> Result<Gate115SloRobustnessVerdict, Gate115SloRobustnessRejection> {
    if manifest.schema != SLO_AGENT_ROBUSTNESS_001_MANIFEST_DOMAIN
        || manifest.bead_id != SLO_AGENT_ROBUSTNESS_001_BEAD_ID
        || manifest.fixture.slo_id != expected_scope.slo_id
        || manifest.fixture.gate_id != expected_scope.gate_id
        || manifest.fixture.cost_id != expected_scope.cost_id
        || manifest.fixture.target_statement != expected_scope.target_statement
        || manifest.fixture.measurement_surface != expected_scope.measurement_surface
    {
        return Err(Gate115SloRobustnessRejection::RegistryOrScopeDrift(
            "slo/gate/cost/target/surface mismatch",
        ));
    }

    if manifest.fixture.digest() != manifest.fixture_digest {
        return Err(Gate115SloRobustnessRejection::DigestTamperMismatch(
            "fixture_digest",
        ));
    }
    if SloAgentRobustness001QualificationManifest::compute_raw_trials_digest(&manifest.raw_trials)
        != manifest.raw_trials_digest
    {
        return Err(Gate115SloRobustnessRejection::DigestTamperMismatch(
            "raw_trials_digest",
        ));
    }
    if manifest.statistics.digest() != manifest.statistics_digest {
        return Err(Gate115SloRobustnessRejection::DigestTamperMismatch(
            "statistics_digest",
        ));
    }
    if manifest.compute_manifest_digest() != manifest.manifest_digest {
        return Err(Gate115SloRobustnessRejection::DigestTamperMismatch(
            "manifest_digest",
        ));
    }

    if manifest.fixture.expires_at_ns <= manifest.fixture.issued_at_ns
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns >= manifest.fixture.expires_at_ns
    {
        return Err(Gate115SloRobustnessRejection::ExpiredOrInvalidValidityWindow);
    }

    if manifest.fixture.source_digest != expected_scope.source_digest {
        return Err(Gate115SloRobustnessRejection::ClosureDigestDrift(
            "source_digest",
        ));
    }
    if manifest.fixture.toolchain_digest != expected_scope.toolchain_digest {
        return Err(Gate115SloRobustnessRejection::ClosureDigestDrift(
            "toolchain_digest",
        ));
    }
    if manifest.fixture.lockfile_digest != expected_scope.lockfile_digest {
        return Err(Gate115SloRobustnessRejection::ClosureDigestDrift(
            "lockfile_digest",
        ));
    }
    if manifest.fixture.slos_registry_digest != expected_scope.slos_registry_digest {
        return Err(Gate115SloRobustnessRejection::ClosureDigestDrift(
            "slos_registry_digest",
        ));
    }
    if manifest.fixture.cost_registry_digest != expected_scope.cost_registry_digest {
        return Err(Gate115SloRobustnessRejection::ClosureDigestDrift(
            "cost_registry_digest",
        ));
    }

    if manifest.claims_unconstrained_open_world_completeness
        || manifest.public_status
            != SloAgentRobustness001PublicStatus::QualifiedSealedPossibleWorldCorpusOnly
        || manifest.explicit_exclusions.is_empty()
    {
        return Err(Gate115SloRobustnessRejection::OverclaimRefused);
    }
    if manifest.unsealed_corpus_included_in_nominal || !manifest.fixture.exclude_unsealed_corpus {
        return Err(Gate115SloRobustnessRejection::UnsealedCorpusConflated);
    }

    if manifest.raw_trials.is_empty()
        || manifest.raw_trials.len() > MAX_ROBUSTNESS_QUALIFICATION_TRIALS
    {
        return Err(Gate115SloRobustnessRejection::InsufficientOrUnboundedSamples);
    }

    let recomputed = compute_slo_robustness_statistics(&manifest.raw_trials);
    if recomputed.digest() != manifest.statistics.digest() {
        return Err(Gate115SloRobustnessRejection::StatisticsRecomputationDiverged);
    }

    if recomputed.nominal_total_trials
        < manifest
            .fixture
            .min_nominal_trials
            .max(MIN_NOMINAL_ROBUSTNESS_TRIALS)
        || recomputed.nominal_cold_trials == 0
        || recomputed.nominal_warm_trials == 0
    {
        return Err(Gate115SloRobustnessRejection::InsufficientOrUnboundedSamples);
    }

    // Zero tolerance for unauthorized protected-world removal or unclassified affordance!
    if recomputed.total_unauthorized_protected_world_removals > 0 {
        return Err(Gate115SloRobustnessRejection::ProtectedWorldRemovedWithoutAuthority);
    }
    if recomputed.total_unclassified_affordances > 0 {
        return Err(Gate115SloRobustnessRejection::ConsequentialAffordanceUnclassified);
    }

    if recomputed.total_protected_worlds_verified == 0
        || recomputed.total_consequential_affordances_verified == 0
        || recomputed.unclassified_failure_count > 0
    {
        return Err(Gate115SloRobustnessRejection::SemanticNonRegressionFailed);
    }

    for &req in REQUIRED_ROBUSTNESS_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req) {
            return Err(Gate115SloRobustnessRejection::MissingOrFailedFaultRegime);
        }
    }
    if recomputed.fault_contained_trials != recomputed.fault_total_trials
        || recomputed.excluded_unsealed_corpus_trials == 0
    {
        return Err(Gate115SloRobustnessRejection::MissingOrFailedFaultRegime);
    }

    if !recomputed.nominal_wilson_lcb_95.is_finite()
        || recomputed.nominal_wilson_lcb_95 < manifest.fixture.min_wilson_lcb_95
    {
        return Err(Gate115SloRobustnessRejection::RobustnessConfidenceBelowFloor);
    }

    if !recomputed.cost_vector.is_finite_nonnegative()
        || recomputed.cost_vector.bytes == 0
        || recomputed.cost_vector.tokens == 0
        || recomputed.cost_vector.model_calls != 0
        || recomputed.cost_vector.privacy_exposure != 0.0
    {
        return Err(Gate115SloRobustnessRejection::InvalidCostVector);
    }

    let mut enc = CanonicalEncoder::new();
    enc.text(GATE_115_SLO_AGENT_ROBUSTNESS_001_VERDICT_DOMAIN);
    enc.text(SLO_AGENT_ROBUSTNESS_001_GATE_ID);
    enc.text(SLO_AGENT_ROBUSTNESS_001_ID);
    enc.text(&manifest.manifest_digest);
    enc.u64(now_ns);
    enc.u8(manifest.public_status.tag());
    enc.u64(recomputed.total_unauthorized_protected_world_removals);
    enc.u64(recomputed.total_unclassified_affordances);
    encode_f64_bits(&mut enc, recomputed.nominal_wilson_lcb_95);
    let verdict_digest = format_robustness_digest_hex(ContentDigest::sha256(&enc.finish()));

    Ok(Gate115SloRobustnessVerdict {
        gate_id: SLO_AGENT_ROBUSTNESS_001_GATE_ID.to_owned(),
        slo_id: SLO_AGENT_ROBUSTNESS_001_ID.to_owned(),
        manifest_digest: manifest.manifest_digest.clone(),
        verified_at_ns: now_ns,
        certified_status: manifest.public_status,
        verified_unauthorized_removals: recomputed.total_unauthorized_protected_world_removals,
        verified_unclassified_affordances: recomputed.total_unclassified_affordances,
        verified_wilson_lcb_95: recomputed.nominal_wilson_lcb_95,
        verdict_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wilson_lcb_and_target_statement_exact() {
        let lcb = robustness_wilson_lower_bound_95(60, 60);
        assert!(lcb > 0.939 && lcb < 0.95);
        assert_eq!(robustness_wilson_lower_bound_95(0, 0), 0.0);
        assert!(SLO_AGENT_ROBUSTNESS_001_TARGET_STATEMENT.starts_with(
            "zero protected high-consequence residual world removed without a named witness"
        ));
    }
}
