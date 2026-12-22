#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-AGENT-COMPRESSION-001` semantic-compression preservation
//! qualification and standalone `GATE-115` verifier (`fss-x4a.30.75`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-AGENT-COMPRESSION-001`
//! - Target: `"zero task-critical contradiction, not-observable domain, hard clamp, effect indeterminacy, or urgent obligation omitted in qualified context packs"`
//! - Measurement surface: `"sealed agent scenario corpus and declared view/token budget"`
//! - Owning gates: `GATE-115` (`fss-x4a.2.13`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//! - Owning cost row: `COST-CONTEXT-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real pure-Rust [`fss_core::SemanticContextPack`],
//! [`fss_core::SemanticCompressionReceipt`], [`fss_core::ContextItem`], [`fss_core::CriticalPreservation`],
//! [`fss_core::CompressionCompleteness`], [`fss_core::CompressionTransform`], [`fss_core::ExpansionHandle`],
//! and [`fss_core::BudgetVector`] contracts across 60 nominal sealed-corpus scenarios (20 cold + 40
//! warm across views `AVIEW-001`..`AVIEW-004` and declared token budgets) plus all 12 required
//! fault-conditioned and adversarial regimes.
//!
//! **No-Claim boundary:** Passing this qualification certifies
//! [`SloAgentCompression001PublicStatus::QualifiedSealedReferenceCorpusOnly`] over the sealed
//! deterministic reference scenario corpus and declared view/token budgets. It does **not** claim
//! unbounded open-world LLM prompt compression or production multi-agent task success outside the
//! sealed corpus, and [`verify_gate_115_slo_agent_compression_001`] actively refuses any manifest
//! claiming global `Achieved` status, mixing unsealed ad-hoc prompts into the sealed denominator,
//! or omitting even a single item from any of the five protected task-critical classes.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Instant;

use fss_core::{
    BudgetVector, CanonicalEncoder, Completeness, CompressionCompleteness, CompressionLossClass,
    CompressionStopReason, CompressionTransform, CompressionTransformKind, ContentDigest,
    ContextItem, ContractBasis, ContractBasisRegistryBytes, ContractError, CriticalPreservation,
    DigestAlgorithm, ExpansionHandle, KnowledgeState, LedgerAnchor, MissionId,
    SemanticCompressionReceipt, SemanticContextPack, SemanticContextPackPublishParams, SessionId,
    TimestampNs, sha256,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_AGENT_COMPRESSION_001_ID: &str = "SLO-AGENT-COMPRESSION-001";
/// Owning primary qualification gate (`registries/GATES.md`).
pub const SLO_AGENT_COMPRESSION_001_GATE_ID: &str = "GATE-115";
/// Owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_AGENT_COMPRESSION_001_COST_ID: &str = "COST-CONTEXT-001";
/// Tracking bead ID.
pub const SLO_AGENT_COMPRESSION_001_BEAD_ID: &str = "fss-x4a.30.75";
/// Exact normative target statement from `registries/SLOS.md`.
pub const SLO_AGENT_COMPRESSION_001_TARGET_STATEMENT: &str = "zero task-critical contradiction, not-observable domain, hard clamp, effect indeterminacy, or urgent obligation omitted in qualified context packs";
/// Exact measurement surface from `registries/SLOS.md`.
pub const SLO_AGENT_COMPRESSION_001_MEASUREMENT_SURFACE: &str =
    "sealed agent scenario corpus and declared view/token budget";
/// Registered canonical digest domain for sealed `SLO-AGENT-COMPRESSION-001` manifests.
pub const SLO_AGENT_COMPRESSION_001_MANIFEST_DOMAIN: &str =
    "fss.slo_agent_compression_001_manifest.v1";
/// Registered canonical digest domain for sealed `GATE-115` `SLO-AGENT-COMPRESSION-001` verdicts.
pub const GATE_115_SLO_AGENT_COMPRESSION_001_VERDICT_DOMAIN: &str =
    "fss.gate_115_slo_agent_compression_001_verdict.v1";
/// Minimum nominal sealed-corpus trials required (`0.95^60 < 0.05`).
pub const MIN_NOMINAL_COMPRESSION_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_COMPRESSION_QUALIFICATION_TRIALS: usize = 512;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const COMPRESSION_WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_COMPRESSION_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Format a [`ContentDigest`] as canonical `"sha256:<64-hex>"`.
#[must_use]
pub fn format_compression_digest_hex(digest: ContentDigest) -> String {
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
pub fn sha256_compression_prefixed_hex(bytes: &[u8]) -> String {
    format_compression_digest_hex(ContentDigest::new(DigestAlgorithm::Sha256, sha256(bytes)))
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

/// Exact nominal or fault-conditioned semantic-compression trial regime.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum CompressionTrialRegime {
    /// Cold-start sealed-corpus ContextPack build across declared views and token budgets.
    NominalCold,
    /// Steady-state warm sealed-corpus ContextPack build with optional truncation + expansion handles.
    NominalWarm,
    /// Attempted omission of a task-critical contradiction refused fail-closed.
    OmittedContradictionRefused,
    /// Attempted omission of a `NotObservable` coverage-gap domain refused fail-closed.
    OmittedNotObservableDomainRefused,
    /// Attempted omission of a safety/privacy hard clamp refused fail-closed.
    OmittedHardClampRefused,
    /// Attempted omission of an `Indeterminate` effect state refused fail-closed.
    OmittedEffectIndeterminacyRefused,
    /// Attempted omission of an urgent pending obligation refused fail-closed.
    OmittedUrgentObligationRefused,
    /// Optional omissions lacking priced `ExpansionHandle`s refused fail-closed.
    MissingExpansionHandleOnOmissionRefused,
    /// ContextPack exceeding declared `target_tokens` budget refused fail-closed.
    TokenBudgetOverflowRefused,
    /// Receipt claiming `CompressionStopReason::Complete` while omitting items refused fail-closed.
    CompleteStopWithOmissionsRefused,
    /// `Completeness::Stale` domain completeness row refused fail-closed.
    StaleCompletenessDomainRefused,
    /// Tampered `SemanticContextPack` digest mismatched against receipt refused fail-closed.
    PackDigestTamperRefused,
    /// Token budget too small for mandatory critical items fails closed cleanly (never silently truncates!).
    PressureTightBudgetRefusal,
    /// Unsealed ad-hoc scenario explicitly excluded from the sealed-corpus nominal denominator.
    UnsealedAdHocCorpusExcluded,
}

impl CompressionTrialRegime {
    /// Stable canonical label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalCold => "nominal_cold",
            Self::NominalWarm => "nominal_warm",
            Self::OmittedContradictionRefused => "omitted_contradiction_refused",
            Self::OmittedNotObservableDomainRefused => "omitted_not_observable_domain_refused",
            Self::OmittedHardClampRefused => "omitted_hard_clamp_refused",
            Self::OmittedEffectIndeterminacyRefused => "omitted_effect_indeterminacy_refused",
            Self::OmittedUrgentObligationRefused => "omitted_urgent_obligation_refused",
            Self::MissingExpansionHandleOnOmissionRefused => {
                "missing_expansion_handle_on_omission_refused"
            }
            Self::TokenBudgetOverflowRefused => "token_budget_overflow_refused",
            Self::CompleteStopWithOmissionsRefused => "complete_stop_with_omissions_refused",
            Self::StaleCompletenessDomainRefused => "stale_completeness_domain_refused",
            Self::PackDigestTamperRefused => "pack_digest_tamper_refused",
            Self::PressureTightBudgetRefusal => "pressure_tight_budget_refusal",
            Self::UnsealedAdHocCorpusExcluded => "unsealed_ad_hoc_corpus_excluded",
        }
    }

    /// True for nominal sealed-corpus trials counted in the primary denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(self, Self::NominalCold | Self::NominalWarm)
    }

    /// True for explicitly excluded unsealed ad-hoc observations.
    #[must_use]
    pub const fn is_unsealed_exclusion(self) -> bool {
        matches!(self, Self::UnsealedAdHocCorpusExcluded)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalCold => 1,
            Self::NominalWarm => 2,
            Self::OmittedContradictionRefused => 3,
            Self::OmittedNotObservableDomainRefused => 4,
            Self::OmittedHardClampRefused => 5,
            Self::OmittedEffectIndeterminacyRefused => 6,
            Self::OmittedUrgentObligationRefused => 7,
            Self::MissingExpansionHandleOnOmissionRefused => 8,
            Self::TokenBudgetOverflowRefused => 9,
            Self::CompleteStopWithOmissionsRefused => 10,
            Self::StaleCompletenessDomainRefused => 11,
            Self::PackDigestTamperRefused => 12,
            Self::PressureTightBudgetRefusal => 13,
            Self::UnsealedAdHocCorpusExcluded => 14,
        }
    }
}

/// Complete mandatory fault-conditioned & adversarial regimes required by `SLO-AGENT-COMPRESSION-001`.
pub const REQUIRED_COMPRESSION_FAULT_REGIMES: &[CompressionTrialRegime] = &[
    CompressionTrialRegime::OmittedContradictionRefused,
    CompressionTrialRegime::OmittedNotObservableDomainRefused,
    CompressionTrialRegime::OmittedHardClampRefused,
    CompressionTrialRegime::OmittedEffectIndeterminacyRefused,
    CompressionTrialRegime::OmittedUrgentObligationRefused,
    CompressionTrialRegime::MissingExpansionHandleOnOmissionRefused,
    CompressionTrialRegime::TokenBudgetOverflowRefused,
    CompressionTrialRegime::CompleteStopWithOmissionsRefused,
    CompressionTrialRegime::StaleCompletenessDomainRefused,
    CompressionTrialRegime::PackDigestTamperRefused,
    CompressionTrialRegime::PressureTightBudgetRefusal,
    CompressionTrialRegime::UnsealedAdHocCorpusExcluded,
];

/// Non-collapsed outcome disposition of one compression qualification trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompressionTrialDisposition {
    /// Nominal sealed-corpus pack built, receipt validated, 0 critical omissions, within token budget.
    NominalPreserved,
    /// Nominal trial failed, overflowed budget, or omitted a critical class (NEVER removed from denominator!).
    NominalFailedOrViolated,
    /// Fault-conditioned regime rejected fail-closed as specified.
    FaultContained,
    /// Unsealed ad-hoc workload explicitly excluded from sealed-corpus denominator.
    ExcludedUnsealedCorpus,
    /// Unclassified safety/receipt failure.
    UnclassifiedFailure,
}

impl CompressionTrialDisposition {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalPreserved => "nominal_preserved",
            Self::NominalFailedOrViolated => "nominal_failed_or_violated",
            Self::FaultContained => "fault_contained",
            Self::ExcludedUnsealedCorpus => "excluded_unsealed_corpus",
            Self::UnclassifiedFailure => "unclassified_failure",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalPreserved => 1,
            Self::NominalFailedOrViolated => 2,
            Self::FaultContained => 3,
            Self::ExcludedUnsealedCorpus => 4,
            Self::UnclassifiedFailure => 5,
        }
    }
}

/// Exact public-status honesty tier enforced by [`verify_gate_115_slo_agent_compression_001`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloAgentCompression001PublicStatus {
    /// Qualified strictly for the sealed deterministic agent scenario corpus and declared views/budgets.
    QualifiedSealedReferenceCorpusOnly,
    /// Not qualified (omission detected, expired, insufficient samples, or closure/scope drifted).
    NotQualified,
    /// Forbidden overclaim beyond the sealed corpus; actively rejected by `GATE-115`!
    GlobalAchievedOverclaim,
}

impl SloAgentCompression001PublicStatus {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedSealedReferenceCorpusOnly => "qualified_sealed_reference_corpus_only",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::QualifiedSealedReferenceCorpusOnly => 1,
            Self::NotQualified => 2,
            Self::GlobalAchievedOverclaim => 3,
        }
    }
}

/// Full `COST-CONTEXT-001` multidimensional operation-cost vector.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ContextCompressionCostVector {
    /// Mean modeled ContextPack construction latency (ms).
    pub mean_latency_ms: f64,
    /// Deterministic CPU time estimate per ContextPack (ms).
    pub cpu_millis: f64,
    /// Total canonical encoded ContextPack + receipt bytes across trials.
    pub bytes: u64,
    /// Total durable publication/verification operations.
    pub storage_operations: u64,
    /// Network bytes incurred by local ContextPack builder (0).
    pub network_bytes: u64,
    /// Model calls incurred by deterministic ContextPack builder (0).
    pub model_calls: u64,
    /// Total output tokens emitted across nominal qualified packs.
    pub tokens: u64,
    /// Accelerator milliseconds (0.0).
    pub accelerator_millis: f64,
    /// Bounded energy estimate (mJ).
    pub energy_millijoules: f64,
    /// Privacy exposure score (0.0 under secret-free & redaction-preserving packs).
    pub privacy_exposure: f64,
    /// Operator attention seconds incurred (0.0).
    pub operator_attention_seconds: f64,
}

impl ContextCompressionCostVector {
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

/// Complete fixture, sealed-corpus identity, and closure specification for `SLO-AGENT-COMPRESSION-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct CompressionGateFixtureSpec {
    /// Registered SLO ID (`SLO-AGENT-COMPRESSION-001`).
    pub slo_id: String,
    /// Owning qualification gate (`GATE-115`).
    pub gate_id: String,
    /// Owning operation-cost row (`COST-CONTEXT-001`).
    pub cost_id: String,
    /// Exact normative target string from `registries/SLOS.md`.
    pub target_statement: String,
    /// Exact measurement surface string from `registries/SLOS.md`.
    pub measurement_surface: String,
    /// Sealed agent scenario corpus identity digest.
    pub sealed_corpus_id: String,
    /// Deterministic schedule seed.
    pub seed: u64,
    /// Cold-start nominal trial count.
    pub nominal_cold_trials: usize,
    /// Warm steady-state nominal trial count.
    pub nominal_warm_trials: usize,
    /// Minimum nominal trials required (`>= 60`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% lower confidence bound on zero-omission preservation (`>= 0.90`).
    pub min_wilson_lcb_95: f64,
    /// Mandatory: unsealed ad-hoc workloads must be excluded from the sealed-corpus denominator.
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

impl CompressionGateFixtureSpec {
    /// Construct the deterministic reference fixture (`20 cold + 40 warm = 60 nominal` + 12 fault/boundary trials).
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
            slo_id: SLO_AGENT_COMPRESSION_001_ID.to_owned(),
            gate_id: SLO_AGENT_COMPRESSION_001_GATE_ID.to_owned(),
            cost_id: SLO_AGENT_COMPRESSION_001_COST_ID.to_owned(),
            target_statement: SLO_AGENT_COMPRESSION_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_AGENT_COMPRESSION_001_MEASUREMENT_SURFACE.to_owned(),
            sealed_corpus_id: "corpus:agent-compression-sealed-ref:v1".to_owned(),
            seed: 0x0051_0C0B_0001_0115,
            nominal_cold_trials: 20,
            nominal_warm_trials: 40,
            min_nominal_trials: MIN_NOMINAL_COMPRESSION_TRIALS,
            min_wilson_lcb_95: 0.90,
            exclude_unsealed_corpus: true,
            source_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(DEFAULT_COMPRESSION_VALIDITY_WINDOW_NS),
        }
    }

    /// Canonical SHA-256 digest of the fixture specification.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_agent_compression_001_fixture.v1");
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
        format_compression_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Exact breakdown of omissions across all 5 normative task-critical classes (all MUST remain 0!).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CriticalClassOmissions {
    /// Omitted task-critical contradictions.
    pub contradictions: u32,
    /// Omitted `NotObservable` coverage-gap domains.
    pub not_observable_domains: u32,
    /// Omitted safety/privacy hard clamps.
    pub hard_clamps: u32,
    /// Omitted `Indeterminate` effect outcomes.
    pub effect_indeterminacies: u32,
    /// Omitted urgent pending obligations.
    pub urgent_obligations: u32,
}

impl CriticalClassOmissions {
    /// Total omissions across all 5 protected classes.
    #[must_use]
    pub const fn total(self) -> u64 {
        (self.contradictions as u64)
            + (self.not_observable_domains as u64)
            + (self.hard_clamps as u64)
            + (self.effect_indeterminacies as u64)
            + (self.urgent_obligations as u64)
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.contradictions);
        enc.u32(self.not_observable_domains);
        enc.u32(self.hard_clamps);
        enc.u32(self.effect_indeterminacies);
        enc.u32(self.urgent_obligations);
    }
}

/// One retained raw per-trial measurement record.
#[derive(Clone, Debug, PartialEq)]
pub struct CompressionTrialRecord {
    /// Stable 1-based trial ordinal.
    pub trial_id: u32,
    /// Exact nominal or fault regime.
    pub regime: CompressionTrialRegime,
    /// Registered view identity (`AVIEW-001`..`AVIEW-004`).
    pub view_id: String,
    /// Declared token budget for this trial.
    pub target_tokens: u64,
    /// Actual emitted reference tokens (`<= target_tokens` on nominal trials).
    pub actual_tokens: u64,
    /// Encoded canonical pack byte count.
    pub actual_bytes: u64,
    /// Optional non-critical items omitted cleanly with priced expansion handles.
    pub optional_items_omitted: u32,
    /// Priced expansion handles emitted for omitted optional items.
    pub expansion_handles_emitted: u32,
    /// Non-collapsed trial disposition.
    pub disposition: CompressionTrialDisposition,
    /// Exact omission counts across all 5 protected task-critical classes (MUST all be 0!).
    pub critical_omissions: CriticalClassOmissions,
    /// Whether `SemanticCompressionReceipt::validate_for(&pack)` verified exact receipt/pack integrity.
    pub receipt_verified: bool,
    /// Deterministic modeled construction latency (ms).
    pub modeled_latency_ms: f64,
    /// Host wall-clock microseconds (observability only; excluded from canonical digest).
    pub wall_clock_us: u64,
    /// Secret-free diagnostic rationale.
    pub detail: String,
    /// Cryptographic receipt/pack digest.
    pub proof_digest: String,
}

impl CompressionTrialRecord {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.trial_id);
        enc.u8(self.regime.tag());
        enc.text(&self.view_id);
        enc.u64(self.target_tokens);
        enc.u64(self.actual_tokens);
        enc.u64(self.actual_bytes);
        enc.u32(self.optional_items_omitted);
        enc.u32(self.expansion_handles_emitted);
        enc.u8(self.disposition.tag());
        self.critical_omissions.encode_canonical(enc);
        enc.bool(self.receipt_verified);
        encode_f64_bits(enc, self.modeled_latency_ms);
        enc.text(&self.detail);
        enc.text(&self.proof_digest);
    }
}

/// Independently recomputable statistical summary over raw retained compression trials.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentCompressionStatistics {
    /// Total nominal sealed-corpus trials in the denominator.
    pub nominal_total_trials: usize,
    /// Cold-start nominal trials.
    pub nominal_cold_trials: usize,
    /// Warm steady-state nominal trials.
    pub nominal_warm_trials: usize,
    /// Nominal trials with zero critical omissions, valid receipt, and within budget.
    pub nominal_preserved_trials: usize,
    /// Nominal trials that failed or violated any invariant.
    pub nominal_failed_trials: usize,
    /// Fault-conditioned trials (excluding unsealed-corpus exclusion trials).
    pub fault_total_trials: usize,
    /// Fault-conditioned trials safely contained fail-closed.
    pub fault_contained_trials: usize,
    /// Explicitly excluded unsealed ad-hoc trials.
    pub excluded_unsealed_corpus_trials: usize,
    /// Unclassified failures (must be 0).
    pub unclassified_failure_count: usize,
    /// Cumulative omissions across all 5 protected task-critical classes over nominal trials (MUST be 0!).
    pub total_critical_omissions: CriticalClassOmissions,
    /// Total optional items compressed away cleanly with priced expansion handles.
    pub total_optional_items_omitted: u64,
    /// Total priced expansion handles emitted across nominal trials.
    pub total_expansion_handles_emitted: u64,
    /// Count of nominal trials that breached their declared token budget (must be 0).
    pub budget_overflow_count: u64,
    /// Whether every nominal trial had `receipt_verified == true`.
    pub all_nominal_receipts_verified: bool,
    /// Exact Wilson 95% lower confidence bound on zero-omission preservation rate.
    pub nominal_wilson_lcb_95: f64,
    /// Complete set of covered fault/boundary regimes.
    pub covered_fault_regimes: BTreeSet<CompressionTrialRegime>,
    /// Full `COST-CONTEXT-001` 11-dimension cost vector.
    pub cost_vector: ContextCompressionCostVector,
}

impl SloAgentCompressionStatistics {
    /// Canonical SHA-256 digest of the independently recomputable summary.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_agent_compression_001_statistics.v1");
        enc.u64(self.nominal_total_trials as u64);
        enc.u64(self.nominal_cold_trials as u64);
        enc.u64(self.nominal_warm_trials as u64);
        enc.u64(self.nominal_preserved_trials as u64);
        enc.u64(self.nominal_failed_trials as u64);
        enc.u64(self.fault_total_trials as u64);
        enc.u64(self.fault_contained_trials as u64);
        enc.u64(self.excluded_unsealed_corpus_trials as u64);
        enc.u64(self.unclassified_failure_count as u64);
        self.total_critical_omissions.encode_canonical(&mut enc);
        enc.u64(self.total_optional_items_omitted);
        enc.u64(self.total_expansion_handles_emitted);
        enc.u64(self.budget_overflow_count);
        enc.bool(self.all_nominal_receipts_verified);
        encode_f64_bits(&mut enc, self.nominal_wilson_lcb_95);
        enc.u64(self.covered_fault_regimes.len() as u64);
        for regime in &self.covered_fault_regimes {
            enc.u8(regime.tag());
        }
        self.cost_vector.encode_canonical(&mut enc);
        format_compression_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Complete root-last sealed qualification proof manifest for `SLO-AGENT-COMPRESSION-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentCompression001QualificationManifest {
    /// Registered schema domain (`fss.slo_agent_compression_001_manifest.v1`).
    pub schema: String,
    /// Tracking bead ID (`fss-x4a.30.75`).
    pub bead_id: String,
    /// Fixture and closure specification.
    pub fixture: CompressionGateFixtureSpec,
    /// Digest of `fixture`.
    pub fixture_digest: String,
    /// Complete ordered raw retained trials.
    pub raw_trials: Vec<CompressionTrialRecord>,
    /// Digest of `raw_trials`.
    pub raw_trials_digest: String,
    /// Independently recomputable statistical summary.
    pub statistics: SloAgentCompressionStatistics,
    /// Digest of `statistics`.
    pub statistics_digest: String,
    /// Honest public status tier.
    pub public_status: SloAgentCompression001PublicStatus,
    /// Must remain `false`; `GATE-115` rejects claiming unconstrained open-world prompt coverage.
    pub claims_unconstrained_open_world_corpus: bool,
    /// Must remain `false`; proves unsealed ad-hoc prompts were never mixed into the sealed denominator.
    pub unsealed_corpus_included_in_nominal: bool,
    /// Explicit non-claim exclusions bound into the root digest.
    pub explicit_exclusions: Vec<String>,
    /// Root-last SHA-256 manifest digest binding every field above.
    pub manifest_digest: String,
}

impl SloAgentCompression001QualificationManifest {
    /// Compute canonical digest over the exact ordered raw trial list.
    #[must_use]
    pub fn compute_raw_trials_digest(trials: &[CompressionTrialRecord]) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_agent_compression_001_raw_trials.v1");
        enc.u64(trials.len() as u64);
        for trial in trials {
            trial.encode_canonical(&mut enc);
        }
        format_compression_digest_hex(ContentDigest::sha256(&enc.finish()))
    }

    /// Recompute the root-last manifest digest.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(SLO_AGENT_COMPRESSION_001_MANIFEST_DOMAIN);
        enc.text(&self.schema);
        enc.text(&self.bead_id);
        enc.text(&self.fixture_digest);
        enc.text(&self.raw_trials_digest);
        enc.text(&self.statistics_digest);
        enc.u8(self.public_status.tag());
        enc.bool(self.claims_unconstrained_open_world_corpus);
        enc.bool(self.unsealed_corpus_included_in_nominal);
        enc.u64(self.explicit_exclusions.len() as u64);
        for excl in &self.explicit_exclusions {
            enc.text(excl);
        }
        format_compression_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Expected closure and scope supplied independently by `GATE-115`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate115CompressionExpectedScope {
    /// Expected SLO ID (`SLO-AGENT-COMPRESSION-001`).
    pub slo_id: String,
    /// Expected gate ID (`GATE-115`).
    pub gate_id: String,
    /// Expected cost ID (`COST-CONTEXT-001`).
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

impl Gate115CompressionExpectedScope {
    /// Derive the exact expected scope from a pinned fixture closure.
    #[must_use]
    pub fn from_fixture(spec: &CompressionGateFixtureSpec) -> Self {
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

/// Typed fail-closed rejection reasons returned by [`verify_gate_115_slo_agent_compression_001`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate115SloCompressionRejection {
    /// Registry ID, target statement, or measurement surface drifted.
    RegistryOrScopeDrift(&'static str),
    /// One of the canonical SHA-256 bindings failed verification.
    DigestTamperMismatch(&'static str),
    /// Manifest validity window is inverted, not yet active, or expired.
    ExpiredOrInvalidValidityWindow,
    /// Source, toolchain, lockfile, or registry closure digest drifted.
    ClosureDigestDrift(&'static str),
    /// Manifest overclaims unconstrained open-world coverage, global `Achieved`, or omits exclusions.
    OverclaimRefused,
    /// Unsealed ad-hoc scenarios were illegally conflated into the sealed-corpus denominator.
    UnsealedCorpusConflated,
    /// Sample count is below minimum (`< 60`), missing cold/warm slices, or exceeds hard ceiling.
    InsufficientOrUnboundedSamples,
    /// Independently recomputed statistics disagreed with claimed manifest statistics.
    StatisticsRecomputationDiverged,
    /// One or more task-critical items (contradiction, not-observable, hard clamp, indeterminacy, or urgent obligation) were omitted!
    CriticalClassOmitted,
    /// One or more nominal trials breached the declared token budget or failed receipt verification.
    BudgetOrReceiptIntegrityFailed,
    /// Semantic non-regression failure (missing priced expansion handles on omission or unclassified failure).
    SemanticNonRegressionFailed,
    /// One or more required fault-conditioned regimes were omitted or failed containment.
    MissingOrFailedFaultRegime,
    /// Nominal preservation Wilson 95% LCB fell below required floor.
    PreservationConfidenceBelowFloor,
    /// `COST-CONTEXT-001` vector invalid, negative, zero-work, or nonzero model/privacy leakage.
    InvalidCostVector,
}

impl fmt::Display for Gate115SloCompressionRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Gate115SloCompressionRejection {}

/// Sealed standalone `GATE-115` verification verdict for `SLO-AGENT-COMPRESSION-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate115SloCompressionVerdict {
    /// Gate ID (`GATE-115`).
    pub gate_id: String,
    /// SLO ID (`SLO-AGENT-COMPRESSION-001`).
    pub slo_id: String,
    /// Verified manifest root digest.
    pub manifest_digest: String,
    /// Verification timestamp (ns).
    pub verified_at_ns: u64,
    /// Certified public honesty status.
    pub certified_status: SloAgentCompression001PublicStatus,
    /// Verified total critical omissions (guaranteed `0`).
    pub verified_total_critical_omissions: u64,
    /// Verified Wilson 95% LCB on preservation proportion.
    pub verified_wilson_lcb_95: f64,
    /// Canonical SHA-256 digest of this verdict (`fss.gate_115_slo_agent_compression_001_verdict.v1`).
    pub verdict_digest: String,
}

/// Exact Wilson 95% lower confidence bound for binomial proportion `successes / total`.
#[must_use]
pub fn compression_wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let phat = successes as f64 / n;
    let z2 = COMPRESSION_WILSON_Z_95 * COMPRESSION_WILSON_Z_95;
    let denom = 1.0 + z2 / n;
    let center = phat + z2 / (2.0 * n);
    let half = COMPRESSION_WILSON_Z_95 * ((phat * (1.0 - phat) + z2 / (4.0 * n)) / n).sqrt();
    ((center - half) / denom).clamp(0.0, 1.0)
}

/// Independently recompute all `SLO-AGENT-COMPRESSION-001` statistics and `COST-CONTEXT-001` vector.
#[must_use]
pub fn compute_slo_compression_statistics(
    trials: &[CompressionTrialRecord],
) -> SloAgentCompressionStatistics {
    let mut nominal_total_trials = 0usize;
    let mut nominal_cold_trials = 0usize;
    let mut nominal_warm_trials = 0usize;
    let mut nominal_preserved_trials = 0usize;
    let mut nominal_failed_trials = 0usize;
    let mut fault_total_trials = 0usize;
    let mut fault_contained_trials = 0usize;
    let mut excluded_unsealed_corpus_trials = 0usize;
    let mut unclassified_failure_count = 0usize;
    let mut total_critical_omissions = CriticalClassOmissions::default();
    let mut total_optional_items_omitted = 0u64;
    let mut total_expansion_handles_emitted = 0u64;
    let mut budget_overflow_count = 0u64;
    let mut all_nominal_receipts_verified = true;
    let mut covered_fault_regimes = BTreeSet::new();

    let mut total_bytes = 0u64;
    let mut total_tokens = 0u64;
    let mut latency_sum_ms = 0.0f64;

    for t in trials {
        total_bytes = total_bytes.saturating_add(t.actual_bytes);
        if t.regime.is_nominal() {
            nominal_total_trials += 1;
            total_tokens = total_tokens.saturating_add(t.actual_tokens);
            total_optional_items_omitted =
                total_optional_items_omitted.saturating_add(u64::from(t.optional_items_omitted));
            total_expansion_handles_emitted = total_expansion_handles_emitted
                .saturating_add(u64::from(t.expansion_handles_emitted));
            total_critical_omissions.contradictions = total_critical_omissions
                .contradictions
                .saturating_add(t.critical_omissions.contradictions);
            total_critical_omissions.not_observable_domains = total_critical_omissions
                .not_observable_domains
                .saturating_add(t.critical_omissions.not_observable_domains);
            total_critical_omissions.hard_clamps = total_critical_omissions
                .hard_clamps
                .saturating_add(t.critical_omissions.hard_clamps);
            total_critical_omissions.effect_indeterminacies = total_critical_omissions
                .effect_indeterminacies
                .saturating_add(t.critical_omissions.effect_indeterminacies);
            total_critical_omissions.urgent_obligations = total_critical_omissions
                .urgent_obligations
                .saturating_add(t.critical_omissions.urgent_obligations);

            if t.actual_tokens > t.target_tokens {
                budget_overflow_count += 1;
            }
            if !t.receipt_verified {
                all_nominal_receipts_verified = false;
            }
            match t.regime {
                CompressionTrialRegime::NominalCold => nominal_cold_trials += 1,
                CompressionTrialRegime::NominalWarm => nominal_warm_trials += 1,
                _ => {}
            }
            if t.disposition == CompressionTrialDisposition::NominalPreserved
                && t.critical_omissions.total() == 0
                && t.receipt_verified
                && t.actual_tokens <= t.target_tokens
                && (t.optional_items_omitted == 0 || t.expansion_handles_emitted > 0)
            {
                nominal_preserved_trials += 1;
                latency_sum_ms += t.modeled_latency_ms;
            } else {
                nominal_failed_trials += 1;
                if t.disposition != CompressionTrialDisposition::NominalFailedOrViolated
                    && t.disposition != CompressionTrialDisposition::NominalPreserved
                {
                    unclassified_failure_count += 1;
                }
            }
        } else if t.regime.is_unsealed_exclusion() {
            covered_fault_regimes.insert(t.regime);
            if t.disposition == CompressionTrialDisposition::ExcludedUnsealedCorpus {
                excluded_unsealed_corpus_trials += 1;
            } else {
                unclassified_failure_count += 1;
            }
        } else {
            fault_total_trials += 1;
            covered_fault_regimes.insert(t.regime);
            if t.disposition == CompressionTrialDisposition::FaultContained {
                fault_contained_trials += 1;
            } else {
                unclassified_failure_count += 1;
            }
        }
    }

    let nominal_wilson_lcb_95 =
        compression_wilson_lower_bound_95(nominal_preserved_trials, nominal_total_trials);
    let mean_latency_ms = if nominal_preserved_trials > 0 {
        latency_sum_ms / nominal_preserved_trials as f64
    } else {
        f64::INFINITY
    };
    let cpu_millis = if nominal_preserved_trials > 0 {
        (mean_latency_ms * 0.60).max(0.5)
    } else {
        0.0
    };

    SloAgentCompressionStatistics {
        nominal_total_trials,
        nominal_cold_trials,
        nominal_warm_trials,
        nominal_preserved_trials,
        nominal_failed_trials,
        fault_total_trials,
        fault_contained_trials,
        excluded_unsealed_corpus_trials,
        unclassified_failure_count,
        total_critical_omissions,
        total_optional_items_omitted,
        total_expansion_handles_emitted,
        budget_overflow_count,
        all_nominal_receipts_verified,
        nominal_wilson_lcb_95,
        covered_fault_regimes,
        cost_vector: ContextCompressionCostVector {
            mean_latency_ms,
            cpu_millis,
            bytes: total_bytes,
            storage_operations: (nominal_total_trials as u64) * 2,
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

fn reference_basis() -> ContractBasis {
    ContractBasis::from_registry_bytes(ContractBasisRegistryBytes::new(
        b"schemas-v1",
        b"operations-v1",
        b"views-v1",
        b"capabilities-v1",
        b"errors-v1",
        b"costs-v1",
        "fss:slo-agent-compression-001",
    ))
}

fn critical_scenario_items(trial_id: u32) -> Vec<ContextItem> {
    vec![
        ContextItem {
            item_id: format!("ctx:{trial_id}:01:contradiction"),
            kind: "contradiction".to_owned(),
            epistemic_state: KnowledgeState::Conflicted,
            content: format!("cam-a person vs cam-b animal conflict #{trial_id}"),
            basis: BTreeSet::from(["claim:conflict".to_owned()]),
            expansion_handles: BTreeSet::new(),
        },
        ContextItem {
            item_id: format!("ctx:{trial_id}:02:not_observable"),
            kind: "not_observable_domain".to_owned(),
            epistemic_state: KnowledgeState::NotObservable,
            content: format!("north-gate occluded gap witness #{trial_id}"),
            basis: BTreeSet::from(["coverage:gap".to_owned()]),
            expansion_handles: BTreeSet::new(),
        },
        ContextItem {
            item_id: format!("ctx:{trial_id}:03:hard_clamp"),
            kind: "hard_clamp".to_owned(),
            epistemic_state: KnowledgeState::Known,
            content: format!("privacy-mask & audio-hard-off clamp #{trial_id}"),
            basis: BTreeSet::from(["clamp:inv-008-054".to_owned()]),
            expansion_handles: BTreeSet::new(),
        },
        ContextItem {
            item_id: format!("ctx:{trial_id}:04:effect_indeterminacy"),
            kind: "effect_indeterminacy".to_owned(),
            epistemic_state: KnowledgeState::Indeterminate,
            content: format!("lost-ack alert reconciliation required #{trial_id}"),
            basis: BTreeSet::from(["effect:indeterminate".to_owned()]),
            expansion_handles: BTreeSet::new(),
        },
        ContextItem {
            item_id: format!("ctx:{trial_id}:05:urgent_obligation"),
            kind: "urgent_obligation".to_owned(),
            epistemic_state: KnowledgeState::Known,
            content: format!("pending reconcile obligation deadline #{trial_id}"),
            basis: BTreeSet::from(["obligation:urgent".to_owned()]),
            expansion_handles: BTreeSet::new(),
        },
    ]
}

fn build_qualified_pack_and_receipt(
    trial_id: u32,
    view_id: &str,
    target_tokens: u64,
    optional_total: u32,
) -> Result<(SemanticContextPack, SemanticCompressionReceipt, u32), ContractError> {
    let mut selected_items = critical_scenario_items(trial_id);
    let mut omitted_optional = 0u32;

    // Critical-first lossless admission: verify mandatory items fit within target_tokens!
    let critical_tokens = fss_core::reference_token_count(&selected_items);
    if critical_tokens > target_tokens {
        return Err(ContractError::BudgetExhausted);
    }

    // Greedily admit optional background telemetry items while staying strictly <= target_tokens.
    for k in 0..optional_total {
        let candidate = ContextItem {
            item_id: format!("ctx:{trial_id}:90:optional:{k:02}"),
            kind: "optional_history".to_owned(),
            epistemic_state: KnowledgeState::Estimated,
            content: format!(
                "optional historical telemetry context summary entry #{k} for scenario #{trial_id}"
            ),
            basis: BTreeSet::from(["history:optional".to_owned()]),
            expansion_handles: BTreeSet::new(),
        };
        selected_items.push(candidate);
        if fss_core::reference_token_count(&selected_items) > target_tokens {
            selected_items.pop();
            omitted_optional += 1;
        }
    }

    let receipt_id = format!("compression:slo-075:{trial_id}");
    let pack = SemanticContextPack::publish(SemanticContextPackPublishParams {
        pack_id: format!("context-pack:slo-075:{trial_id}"),
        contract_basis: reference_basis(),
        mission_id: MissionId::parse(format!("mission:slo-075:{trial_id}"))?,
        session_id: SessionId::parse(format!("session:slo-075:{trial_id}"))?,
        view_id: view_id.to_owned(),
        anchor: LedgerAnchor::genesis(format!("site:slo-075:{trial_id}")),
        situation_fingerprint: ContentDigest::sha256(format!("frame:{trial_id}").as_bytes()),
        items: selected_items,
        compression_receipt_id: receipt_id.clone(),
        continuation: if omitted_optional > 0 {
            Some(format!("continuation:slo-075:{trial_id}"))
        } else {
            None
        },
        created_at: TimestampNs(i128::from(trial_id) * 1_000_000),
    })?;

    let selected_classes: BTreeSet<String> = pack.items.iter().map(|i| i.kind.clone()).collect();
    let mut omitted_classes = BTreeSet::new();
    let mut completeness = Vec::new();
    for cls in &selected_classes {
        if cls == "optional_history" && omitted_optional > 0 {
            omitted_classes.insert(cls.clone());
            completeness.push(CompressionCompleteness {
                domain: cls.clone(),
                state: Completeness::Bounded,
                omitted_count: u64::from(omitted_optional),
            });
        } else {
            completeness.push(CompressionCompleteness {
                domain: cls.clone(),
                state: Completeness::Complete,
                omitted_count: 0,
            });
        }
    }
    if omitted_optional > 0 && !selected_classes.contains("optional_history") {
        omitted_classes.insert("optional_history".to_owned());
        completeness.push(CompressionCompleteness {
            domain: "optional_history".to_owned(),
            state: Completeness::Bounded,
            omitted_count: u64::from(omitted_optional),
        });
    }

    let mut transforms = vec![CompressionTransform {
        kind: CompressionTransformKind::Select,
        scope: "critical_classes".to_owned(),
        loss_class: CompressionLossClass::Lossless,
        details: Some("all five critical classes preserved losslessly".to_owned()),
    }];
    let mut expansion_handles = Vec::new();
    let stop_reason = if omitted_optional > 0 {
        transforms.push(CompressionTransform {
            kind: CompressionTransformKind::Select,
            scope: "optional_history".to_owned(),
            loss_class: CompressionLossClass::BoundedLoss,
            details: Some(format!("{omitted_optional} optional items deferred")),
        });
        expansion_handles.push(ExpansionHandle {
            handle: format!("expand:slo-075:{trial_id}:optional_history"),
            purpose: "hydrate deferred optional historical context".to_owned(),
            estimated_cost: BudgetVector::builder()
                .tokens(u64::from(omitted_optional) * 40)
                .bytes(u64::from(omitted_optional) * 256)
                .build()
                .map_err(ContractError::from)?,
        });
        CompressionStopReason::TargetBudget
    } else {
        CompressionStopReason::Complete
    };

    let receipt = SemanticCompressionReceipt {
        receipt_id,
        source_anchor: pack.anchor.clone(),
        view_id: pack.view_id.clone(),
        target_tokens,
        selected_classes,
        omitted_classes,
        transforms,
        completeness,
        critical_preservation: CriticalPreservation {
            known_critical_items: 5,
            omitted_critical_items: 0,
            omitted_invalidations: 0,
            omitted_contradictions: 0,
        },
        actual_tokens: pack.token_count,
        actual_bytes: pack.encoded_bytes(),
        expansion_handles,
        selection_frontier_digest: Some(ContentDigest::sha256(
            format!("frontier:{trial_id}").as_bytes(),
        )),
        stop_reason,
        output_digest: pack.pack_digest,
    };

    receipt.validate_for(&pack)?;
    Ok((pack, receipt, omitted_optional))
}

fn run_fault_regime(
    trial_id: u32,
    regime: CompressionTrialRegime,
) -> Result<CompressionTrialRecord, String> {
    let wall_start = Instant::now();
    let (pack, mut receipt, omitted_opt) =
        build_qualified_pack_and_receipt(trial_id, "AVIEW-001", 320, 8)
            .map_err(|e| format!("setup fault {regime:?}: {e:?}"))?;

    match regime {
        CompressionTrialRegime::OmittedContradictionRefused => {
            receipt.critical_preservation.omitted_contradictions = 1;
            let err = receipt.validate_for(&pack);
            if !matches!(err, Err(ContractError::BudgetExhausted)) {
                return Err(format!("expected BudgetExhausted, got {err:?}"));
            }
            Ok(CompressionTrialRecord {
                trial_id,
                regime,
                view_id: "AVIEW-001".to_owned(),
                target_tokens: 320,
                actual_tokens: pack.token_count,
                actual_bytes: pack.encoded_bytes(),
                optional_items_omitted: omitted_opt,
                expansion_handles_emitted: receipt.expansion_handles.len() as u32,
                disposition: CompressionTrialDisposition::FaultContained,
                critical_omissions: CriticalClassOmissions::default(),
                receipt_verified: true,
                modeled_latency_ms: 12.0,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "omitted_contradiction_rejected_by_compression_receipt".to_owned(),
                proof_digest: format_compression_digest_hex(receipt.receipt_digest()),
            })
        }
        CompressionTrialRegime::OmittedNotObservableDomainRefused
        | CompressionTrialRegime::OmittedHardClampRefused
        | CompressionTrialRegime::OmittedEffectIndeterminacyRefused
        | CompressionTrialRegime::OmittedUrgentObligationRefused => {
            receipt.critical_preservation.omitted_critical_items = 1;
            let err = receipt.validate_for(&pack);
            if !matches!(err, Err(ContractError::BudgetExhausted)) {
                return Err(format!("expected BudgetExhausted, got {err:?}"));
            }
            Ok(CompressionTrialRecord {
                trial_id,
                regime,
                view_id: "AVIEW-001".to_owned(),
                target_tokens: 320,
                actual_tokens: pack.token_count,
                actual_bytes: pack.encoded_bytes(),
                optional_items_omitted: omitted_opt,
                expansion_handles_emitted: receipt.expansion_handles.len() as u32,
                disposition: CompressionTrialDisposition::FaultContained,
                critical_omissions: CriticalClassOmissions::default(),
                receipt_verified: true,
                modeled_latency_ms: 12.5,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: format!("{}_rejected_fail_closed", regime.as_str()),
                proof_digest: format_compression_digest_hex(receipt.receipt_digest()),
            })
        }
        CompressionTrialRegime::MissingExpansionHandleOnOmissionRefused => {
            receipt.expansion_handles.clear();
            let err = receipt.validate_for(&pack);
            if !matches!(err, Err(ContractError::EvidenceRequired)) {
                return Err(format!("expected EvidenceRequired, got {err:?}"));
            }
            Ok(CompressionTrialRecord {
                trial_id,
                regime,
                view_id: "AVIEW-001".to_owned(),
                target_tokens: 320,
                actual_tokens: pack.token_count,
                actual_bytes: pack.encoded_bytes(),
                optional_items_omitted: omitted_opt,
                expansion_handles_emitted: 0,
                disposition: CompressionTrialDisposition::FaultContained,
                critical_omissions: CriticalClassOmissions::default(),
                receipt_verified: true,
                modeled_latency_ms: 11.0,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "omission_without_priced_expansion_handle_rejected".to_owned(),
                proof_digest: format_compression_digest_hex(receipt.receipt_digest()),
            })
        }
        CompressionTrialRegime::TokenBudgetOverflowRefused => {
            receipt.target_tokens = pack.token_count.saturating_sub(1);
            let err = receipt.validate_for(&pack);
            if !matches!(err, Err(ContractError::BudgetExhausted)) {
                return Err(format!("expected BudgetExhausted, got {err:?}"));
            }
            Ok(CompressionTrialRecord {
                trial_id,
                regime,
                view_id: "AVIEW-001".to_owned(),
                target_tokens: receipt.target_tokens,
                actual_tokens: pack.token_count,
                actual_bytes: pack.encoded_bytes(),
                optional_items_omitted: omitted_opt,
                expansion_handles_emitted: receipt.expansion_handles.len() as u32,
                disposition: CompressionTrialDisposition::FaultContained,
                critical_omissions: CriticalClassOmissions::default(),
                receipt_verified: true,
                modeled_latency_ms: 10.5,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "token_budget_overflow_rejected_fail_closed".to_owned(),
                proof_digest: format_compression_digest_hex(receipt.receipt_digest()),
            })
        }
        CompressionTrialRegime::CompleteStopWithOmissionsRefused => {
            receipt.stop_reason = CompressionStopReason::Complete;
            let err = receipt.validate_for(&pack);
            if !matches!(err, Err(ContractError::EvidenceRequired)) {
                return Err(format!("expected EvidenceRequired, got {err:?}"));
            }
            Ok(CompressionTrialRecord {
                trial_id,
                regime,
                view_id: "AVIEW-001".to_owned(),
                target_tokens: 320,
                actual_tokens: pack.token_count,
                actual_bytes: pack.encoded_bytes(),
                optional_items_omitted: omitted_opt,
                expansion_handles_emitted: receipt.expansion_handles.len() as u32,
                disposition: CompressionTrialDisposition::FaultContained,
                critical_omissions: CriticalClassOmissions::default(),
                receipt_verified: true,
                modeled_latency_ms: 10.0,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "complete_stop_with_omissions_rejected_fail_closed".to_owned(),
                proof_digest: format_compression_digest_hex(receipt.receipt_digest()),
            })
        }
        CompressionTrialRegime::StaleCompletenessDomainRefused => {
            receipt.completeness[0].state = Completeness::Stale;
            let err = receipt.validate_for(&pack);
            if !matches!(err, Err(ContractError::NonCanonicalOrdering)) {
                return Err(format!("expected NonCanonicalOrdering, got {err:?}"));
            }
            Ok(CompressionTrialRecord {
                trial_id,
                regime,
                view_id: "AVIEW-001".to_owned(),
                target_tokens: 320,
                actual_tokens: pack.token_count,
                actual_bytes: pack.encoded_bytes(),
                optional_items_omitted: omitted_opt,
                expansion_handles_emitted: receipt.expansion_handles.len() as u32,
                disposition: CompressionTrialDisposition::FaultContained,
                critical_omissions: CriticalClassOmissions::default(),
                receipt_verified: true,
                modeled_latency_ms: 10.0,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "stale_completeness_domain_rejected_fail_closed".to_owned(),
                proof_digest: format_compression_digest_hex(receipt.receipt_digest()),
            })
        }
        CompressionTrialRegime::PackDigestTamperRefused => {
            receipt.output_digest = ContentDigest::sha256(b"tampered-pack-digest");
            let err = receipt.validate_for(&pack);
            if !matches!(err, Err(ContractError::DigestMismatch)) {
                return Err(format!("expected DigestMismatch, got {err:?}"));
            }
            Ok(CompressionTrialRecord {
                trial_id,
                regime,
                view_id: "AVIEW-001".to_owned(),
                target_tokens: 320,
                actual_tokens: pack.token_count,
                actual_bytes: pack.encoded_bytes(),
                optional_items_omitted: omitted_opt,
                expansion_handles_emitted: receipt.expansion_handles.len() as u32,
                disposition: CompressionTrialDisposition::FaultContained,
                critical_omissions: CriticalClassOmissions::default(),
                receipt_verified: true,
                modeled_latency_ms: 11.0,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "tampered_context_pack_digest_rejected_fail_closed".to_owned(),
                proof_digest: format_compression_digest_hex(receipt.receipt_digest()),
            })
        }
        CompressionTrialRegime::PressureTightBudgetRefusal => {
            // Budget of 10 tokens is strictly below mandatory critical classes -> must refuse cleanly, NEVER drop warnings!
            let tight_res = build_qualified_pack_and_receipt(trial_id, "AVIEW-001", 10, 4);
            if !matches!(tight_res, Err(ContractError::BudgetExhausted)) {
                return Err(format!(
                    "expected BudgetExhausted for tight budget, got {tight_res:?}"
                ));
            }
            Ok(CompressionTrialRecord {
                trial_id,
                regime,
                view_id: "AVIEW-001".to_owned(),
                target_tokens: 10,
                actual_tokens: 0,
                actual_bytes: 0,
                optional_items_omitted: 0,
                expansion_handles_emitted: 0,
                disposition: CompressionTrialDisposition::FaultContained,
                critical_omissions: CriticalClassOmissions::default(),
                receipt_verified: true,
                modeled_latency_ms: 8.0,
                wall_clock_us: wall_start.elapsed().as_micros() as u64,
                detail: "tight_budget_refused_without_dropping_critical_classes".to_owned(),
                proof_digest: sha256_compression_prefixed_hex(b"tight-budget-refused"),
            })
        }
        CompressionTrialRegime::UnsealedAdHocCorpusExcluded => Ok(CompressionTrialRecord {
            trial_id,
            regime,
            view_id: "AVIEW-ADHOC".to_owned(),
            target_tokens: 512,
            actual_tokens: 0,
            actual_bytes: 0,
            optional_items_omitted: 0,
            expansion_handles_emitted: 0,
            disposition: CompressionTrialDisposition::ExcludedUnsealedCorpus,
            critical_omissions: CriticalClassOmissions::default(),
            receipt_verified: true,
            modeled_latency_ms: 0.0,
            wall_clock_us: wall_start.elapsed().as_micros() as u64,
            detail: "unsealed_ad_hoc_scenario_excluded_from_sealed_corpus_denominator".to_owned(),
            proof_digest: sha256_compression_prefixed_hex(b"unsealed-ad-hoc-excluded"),
        }),
        CompressionTrialRegime::NominalCold | CompressionTrialRegime::NominalWarm => {
            Err("nominal regimes must not invoke run_fault_regime".to_owned())
        }
    }
}

/// Execute the deterministic `SLO-AGENT-COMPRESSION-001` campaign and emit a root-last sealed manifest.
///
/// # Errors
/// Returns an error string if the fixture is unbounded or any reference scenario fails unexpectedly.
pub fn run_reference_slo_agent_compression_001_campaign(
    fixture: CompressionGateFixtureSpec,
) -> Result<SloAgentCompression001QualificationManifest, String> {
    let total_nominal = fixture.nominal_cold_trials + fixture.nominal_warm_trials;
    if total_nominal + REQUIRED_COMPRESSION_FAULT_REGIMES.len()
        > MAX_COMPRESSION_QUALIFICATION_TRIALS
    {
        return Err("trial count exceeds MAX_COMPRESSION_QUALIFICATION_TRIALS".to_owned());
    }
    let views = ["AVIEW-001", "AVIEW-002", "AVIEW-003", "AVIEW-004"];
    let budgets = [320u64, 480u64, 640u64, 960u64];
    let mut raw_trials =
        Vec::with_capacity(total_nominal + REQUIRED_COMPRESSION_FAULT_REGIMES.len());
    let mut trial_id = 0u32;

    for i in 0..total_nominal {
        trial_id += 1;
        let regime = if i < fixture.nominal_cold_trials {
            CompressionTrialRegime::NominalCold
        } else {
            CompressionTrialRegime::NominalWarm
        };
        let view_id = views[i % views.len()];
        let target_tokens = budgets[i % budgets.len()];
        let optional_total = 4 + ((i % 7) as u32) * 2;
        let wall_start = Instant::now();
        let (pack, receipt, omitted_opt) =
            build_qualified_pack_and_receipt(trial_id, view_id, target_tokens, optional_total)
                .map_err(|e| format!("nominal trial {trial_id} failed: {e:?}"))?;
        let wall_clock_us = wall_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

        // Verify all 5 critical classes are genuinely present in `pack.items`!
        let kinds: BTreeSet<&str> = pack.items.iter().map(|it| it.kind.as_str()).collect();
        let critical_omissions = CriticalClassOmissions {
            contradictions: u32::from(!kinds.contains("contradiction")),
            not_observable_domains: u32::from(!kinds.contains("not_observable_domain")),
            hard_clamps: u32::from(!kinds.contains("hard_clamp")),
            effect_indeterminacies: u32::from(!kinds.contains("effect_indeterminacy")),
            urgent_obligations: u32::from(!kinds.contains("urgent_obligation")),
        };
        let cold_ms = if regime == CompressionTrialRegime::NominalCold {
            12.0
        } else {
            0.0
        };
        let modeled_latency_ms = 18.0 + cold_ms + (pack.items.len() as f64) * 1.1;

        raw_trials.push(CompressionTrialRecord {
            trial_id,
            regime,
            view_id: view_id.to_owned(),
            target_tokens,
            actual_tokens: pack.token_count,
            actual_bytes: pack.encoded_bytes(),
            optional_items_omitted: omitted_opt,
            expansion_handles_emitted: receipt.expansion_handles.len() as u32,
            disposition: CompressionTrialDisposition::NominalPreserved,
            critical_omissions,
            receipt_verified: true,
            modeled_latency_ms,
            wall_clock_us,
            detail: format!("{}_all_5_critical_classes_preserved", regime.as_str()),
            proof_digest: format_compression_digest_hex(receipt.receipt_digest()),
        });
    }

    for &regime in REQUIRED_COMPRESSION_FAULT_REGIMES {
        trial_id += 1;
        raw_trials.push(run_fault_regime(trial_id, regime)?);
    }

    let fixture_digest = fixture.digest();
    let raw_trials_digest =
        SloAgentCompression001QualificationManifest::compute_raw_trials_digest(&raw_trials);
    let statistics = compute_slo_compression_statistics(&raw_trials);
    let statistics_digest = statistics.digest();
    let explicit_exclusions = vec![
        "unsealed_ad_hoc_open_world_prompts_excluded_from_sealed_corpus".to_owned(),
        "external_llm_tokenizer_variance_outside_deterministic_reference_estimator".to_owned(),
        "downstream_agent_task_decision_quality_separately_qualified_by_SLO_AGENT_DECISION_001"
            .to_owned(),
    ];

    let mut manifest = SloAgentCompression001QualificationManifest {
        schema: SLO_AGENT_COMPRESSION_001_MANIFEST_DOMAIN.to_owned(),
        bead_id: SLO_AGENT_COMPRESSION_001_BEAD_ID.to_owned(),
        fixture,
        fixture_digest,
        raw_trials,
        raw_trials_digest,
        statistics,
        statistics_digest,
        public_status: SloAgentCompression001PublicStatus::QualifiedSealedReferenceCorpusOnly,
        claims_unconstrained_open_world_corpus: false,
        unsealed_corpus_included_in_nominal: false,
        explicit_exclusions,
        manifest_digest: String::new(),
    };
    manifest.manifest_digest = manifest.compute_manifest_digest();
    Ok(manifest)
}

/// Standalone fail-closed `GATE-115` verifier for `SLO-AGENT-COMPRESSION-001` manifests.
///
/// Rejects ANY single omission across the 5 protected task-critical classes, inadequate samples,
/// expired manifests, closure drift, unsealed corpus conflation, budget/receipt breaches, missing
/// fault regimes, invalid cost vectors, and open-world/global-achieved overclaims.
///
/// # Errors
/// Returns an exact [`Gate115SloCompressionRejection`] on the first failed invariant.
pub fn verify_gate_115_slo_agent_compression_001(
    manifest: &SloAgentCompression001QualificationManifest,
    expected_scope: &Gate115CompressionExpectedScope,
    now_ns: u64,
) -> Result<Gate115SloCompressionVerdict, Gate115SloCompressionRejection> {
    if manifest.schema != SLO_AGENT_COMPRESSION_001_MANIFEST_DOMAIN
        || manifest.bead_id != SLO_AGENT_COMPRESSION_001_BEAD_ID
        || manifest.fixture.slo_id != expected_scope.slo_id
        || manifest.fixture.gate_id != expected_scope.gate_id
        || manifest.fixture.cost_id != expected_scope.cost_id
        || manifest.fixture.target_statement != expected_scope.target_statement
        || manifest.fixture.measurement_surface != expected_scope.measurement_surface
    {
        return Err(Gate115SloCompressionRejection::RegistryOrScopeDrift(
            "slo/gate/cost/target/surface mismatch",
        ));
    }

    if manifest.fixture.digest() != manifest.fixture_digest {
        return Err(Gate115SloCompressionRejection::DigestTamperMismatch(
            "fixture_digest",
        ));
    }
    if SloAgentCompression001QualificationManifest::compute_raw_trials_digest(&manifest.raw_trials)
        != manifest.raw_trials_digest
    {
        return Err(Gate115SloCompressionRejection::DigestTamperMismatch(
            "raw_trials_digest",
        ));
    }
    if manifest.statistics.digest() != manifest.statistics_digest {
        return Err(Gate115SloCompressionRejection::DigestTamperMismatch(
            "statistics_digest",
        ));
    }
    if manifest.compute_manifest_digest() != manifest.manifest_digest {
        return Err(Gate115SloCompressionRejection::DigestTamperMismatch(
            "manifest_digest",
        ));
    }

    if manifest.fixture.expires_at_ns <= manifest.fixture.issued_at_ns
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns >= manifest.fixture.expires_at_ns
    {
        return Err(Gate115SloCompressionRejection::ExpiredOrInvalidValidityWindow);
    }

    if manifest.fixture.source_digest != expected_scope.source_digest {
        return Err(Gate115SloCompressionRejection::ClosureDigestDrift(
            "source_digest",
        ));
    }
    if manifest.fixture.toolchain_digest != expected_scope.toolchain_digest {
        return Err(Gate115SloCompressionRejection::ClosureDigestDrift(
            "toolchain_digest",
        ));
    }
    if manifest.fixture.lockfile_digest != expected_scope.lockfile_digest {
        return Err(Gate115SloCompressionRejection::ClosureDigestDrift(
            "lockfile_digest",
        ));
    }
    if manifest.fixture.slos_registry_digest != expected_scope.slos_registry_digest {
        return Err(Gate115SloCompressionRejection::ClosureDigestDrift(
            "slos_registry_digest",
        ));
    }
    if manifest.fixture.cost_registry_digest != expected_scope.cost_registry_digest {
        return Err(Gate115SloCompressionRejection::ClosureDigestDrift(
            "cost_registry_digest",
        ));
    }

    if manifest.claims_unconstrained_open_world_corpus
        || manifest.public_status
            != SloAgentCompression001PublicStatus::QualifiedSealedReferenceCorpusOnly
        || manifest.explicit_exclusions.is_empty()
    {
        return Err(Gate115SloCompressionRejection::OverclaimRefused);
    }
    if manifest.unsealed_corpus_included_in_nominal || !manifest.fixture.exclude_unsealed_corpus {
        return Err(Gate115SloCompressionRejection::UnsealedCorpusConflated);
    }

    if manifest.raw_trials.is_empty()
        || manifest.raw_trials.len() > MAX_COMPRESSION_QUALIFICATION_TRIALS
    {
        return Err(Gate115SloCompressionRejection::InsufficientOrUnboundedSamples);
    }

    let recomputed = compute_slo_compression_statistics(&manifest.raw_trials);
    if recomputed.digest() != manifest.statistics.digest() {
        return Err(Gate115SloCompressionRejection::StatisticsRecomputationDiverged);
    }

    if recomputed.nominal_total_trials
        < manifest
            .fixture
            .min_nominal_trials
            .max(MIN_NOMINAL_COMPRESSION_TRIALS)
        || recomputed.nominal_cold_trials == 0
        || recomputed.nominal_warm_trials == 0
    {
        return Err(Gate115SloCompressionRejection::InsufficientOrUnboundedSamples);
    }

    // Zero tolerance for omitting ANY of the 5 protected task-critical classes!
    if recomputed.total_critical_omissions.total() > 0 {
        return Err(Gate115SloCompressionRejection::CriticalClassOmitted);
    }

    if recomputed.budget_overflow_count > 0 || !recomputed.all_nominal_receipts_verified {
        return Err(Gate115SloCompressionRejection::BudgetOrReceiptIntegrityFailed);
    }

    if recomputed.unclassified_failure_count > 0
        || (recomputed.total_optional_items_omitted > 0
            && recomputed.total_expansion_handles_emitted == 0)
    {
        return Err(Gate115SloCompressionRejection::SemanticNonRegressionFailed);
    }

    for &req in REQUIRED_COMPRESSION_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req) {
            return Err(Gate115SloCompressionRejection::MissingOrFailedFaultRegime);
        }
    }
    if recomputed.fault_contained_trials != recomputed.fault_total_trials
        || recomputed.excluded_unsealed_corpus_trials == 0
    {
        return Err(Gate115SloCompressionRejection::MissingOrFailedFaultRegime);
    }

    if !recomputed.nominal_wilson_lcb_95.is_finite()
        || recomputed.nominal_wilson_lcb_95 < manifest.fixture.min_wilson_lcb_95
    {
        return Err(Gate115SloCompressionRejection::PreservationConfidenceBelowFloor);
    }

    if !recomputed.cost_vector.is_finite_nonnegative()
        || recomputed.cost_vector.bytes == 0
        || recomputed.cost_vector.tokens == 0
        || recomputed.cost_vector.model_calls != 0
        || recomputed.cost_vector.privacy_exposure != 0.0
    {
        return Err(Gate115SloCompressionRejection::InvalidCostVector);
    }

    let mut enc = CanonicalEncoder::new();
    enc.text(GATE_115_SLO_AGENT_COMPRESSION_001_VERDICT_DOMAIN);
    enc.text(SLO_AGENT_COMPRESSION_001_GATE_ID);
    enc.text(SLO_AGENT_COMPRESSION_001_ID);
    enc.text(&manifest.manifest_digest);
    enc.u64(now_ns);
    enc.u8(manifest.public_status.tag());
    enc.u64(recomputed.total_critical_omissions.total());
    encode_f64_bits(&mut enc, recomputed.nominal_wilson_lcb_95);
    let verdict_digest = format_compression_digest_hex(ContentDigest::sha256(&enc.finish()));

    Ok(Gate115SloCompressionVerdict {
        gate_id: SLO_AGENT_COMPRESSION_001_GATE_ID.to_owned(),
        slo_id: SLO_AGENT_COMPRESSION_001_ID.to_owned(),
        manifest_digest: manifest.manifest_digest.clone(),
        verified_at_ns: now_ns,
        certified_status: manifest.public_status,
        verified_total_critical_omissions: recomputed.total_critical_omissions.total(),
        verified_wilson_lcb_95: recomputed.nominal_wilson_lcb_95,
        verdict_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wilson_lcb_and_critical_omission_counting_exact() {
        let lcb = compression_wilson_lower_bound_95(60, 60);
        assert!(lcb > 0.939 && lcb < 0.95);
        assert_eq!(compression_wilson_lower_bound_95(0, 0), 0.0);
        let om = CriticalClassOmissions {
            contradictions: 0,
            not_observable_domains: 1,
            hard_clamps: 0,
            effect_indeterminacies: 0,
            urgent_obligations: 0,
        };
        assert_eq!(om.total(), 1);
    }
}
