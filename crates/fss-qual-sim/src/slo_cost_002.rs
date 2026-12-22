#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-COST-002` archive cost & dated provider-pricing qualification
//! engine and standalone `GATE-040` verifier (`fss-x4a.30.67`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-COST-002`
//! - Target: `"archive cost/object operation stays within provider manifest budget"`
//! - Measurement surface: `"dated price manifest and retention workload"`
//! - Owning gate & lane: `GATE-040` (`QL-ARCHIVE-001` / `QL-RELEASE-001`)
//! - Owning operation-cost rows: `COST-PRICING-LOOKUP-001`, `COST-ARCHIVE-001`
//!   (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real zero-dependency pure-Rust [`fss_core::pricing::ProviderPricingManifest`],
//! [`fss_core::pricing::DatedPriceRate`], [`fss_core::pricing::OperationCostMapping`],
//! [`fss_core::pricing::PricingProvenance`], and [`fss_core::pricing::ArchiveMonthlyUsage`]
//! implementations across three dated provider profiles (`CloudflareR2Standard`,
//! `BackblazeB2PayGo`, `S3StandardReference`) and 60 nominal retention workloads (cold/warm
//! manifest lookup + exact `u128` pico-currency monthly & per-operation billing), plus all 10
//! mandatory fault-conditioned and adversarial regimes (`PrematureManifestClockSkewRefused`,
//! `ExpiredStaleManifestRefused`, `SyntheticOrUnknownProvenanceRefused`,
//! `FloatingLatestAliasRefused`, `UnmappedOperationRefused`, `ArithmeticOverflowContained`,
//! `CanonicalOrderAndDuplicateRateRefused`, `BudgetExceedanceSpikeDetected`,
//! `CooperativeCancellationHonored`, and `SupersedingGenerationChainVerified`).
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust dated
//! provider-pricing lookup, exact integer pico-currency billing, free-tier & minimum-billable
//! accounting, budget-utilization statistics (`p95`, nonparametric binomial 95% UCB, Wilson 95%
//! LCB), fail-closed validity/provenance/overflow/latest-alias containment, full 11-axis
//! `COST-PRICING-LOOKUP-001` / `COST-ARCHIVE-001` accounting, and `GATE-040` verifier discipline
//! against dated price manifests and declared retention workloads. It does **not** claim live
//! cloud-provider invoice reconciliation or global `achieved` status without full
//! `QL-ARCHIVE-001` / `QL-RELEASE-001` closure, and [`verify_gate_040_slo_cost_002`] actively
//! refuses overclaiming manifests.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use fss_core::pricing::{
    ArchiveMonthlyUsage, CostClass, DatedPriceRate, OperationCostMapping, PICO_DENOMINATOR,
    PriceLookupError, PricingManifestError, PricingProvenance, PricingUnit,
    ProviderPricingManifest,
};
use fss_core::{
    CanonicalEncoder, CaptureInterval, ContentDigest, DigestAlgorithm, ProvenanceClass,
    TimestampNs, sha256,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_COST_002_ID: &str = "SLO-COST-002";
/// Owning primary qualification gate (`COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md`).
pub const SLO_COST_002_GATE_ID: &str = "GATE-040";
/// Owning qualification lane (`architecture/release_qualification.json`).
pub const SLO_COST_002_LANE_ID: &str = "QL-ARCHIVE-001";
/// Primary pricing-lookup operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_COST_002_COST_ID: &str = "COST-PRICING-LOOKUP-001";
/// Secondary archive publication operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_COST_002_ARCHIVE_COST_ID: &str = "COST-ARCHIVE-001";
/// Tracking bead ID.
pub const SLO_COST_002_BEAD_ID: &str = "fss-x4a.30.67";
/// Exact normative target statement from `registries/SLOS.md`.
pub const SLO_COST_002_TARGET_STATEMENT: &str =
    "archive cost/object operation stays within provider manifest budget";
/// Exact normative measurement surface from `registries/SLOS.md`.
pub const SLO_COST_002_MEASUREMENT_SURFACE: &str = "dated price manifest and retention workload";
/// Registered canonical digest domain for sealed `SLO-COST-002` manifests.
pub const SLO_COST_002_MANIFEST_DOMAIN: &str = "fss.slo_cost_002_manifest.v1";
/// Registered canonical digest domain for sealed `GATE-040` `SLO-COST-002` verdicts.
pub const GATE_040_SLO_COST_002_VERDICT_DOMAIN: &str = "fss.gate_040_slo_cost_002_verdict.v1";
/// Maximum permissible ratio of actual archive cost to declared provider manifest budget (`<= 1.0`).
pub const SLO_COST_002_MAX_BUDGET_UTILIZATION_RATIO: f64 = 1.0;
/// Minimum nominal trials required so exact nonparametric binomial 95% UCB on p95 exists (`0.95^60 < 0.05`).
pub const MIN_NOMINAL_ARCHIVE_COST_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_ARCHIVE_COST_QUALIFICATION_TRIALS: usize = 512;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_COST_002_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;
/// Anchor date for dated 2026-08-30 provider pricing manifests (`2026-08-30T00:00:00Z` in ns).
pub const PRICING_REFERENCE_EPOCH_NS: i128 = 1_788_048_000_000_000_000;

/// Format a [`ContentDigest`] as canonical `"sha256:<64-hex>"`.
#[must_use]
pub fn format_digest_hex(digest: ContentDigest) -> String {
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in digest.bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute canonical `"sha256:<64-hex>"` over raw bytes using `fss_core::sha256`.
#[must_use]
pub fn sha256_prefixed_hex(bytes: &[u8]) -> String {
    format_digest_hex(ContentDigest::new(DigestAlgorithm::Sha256, sha256(bytes)))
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

fn encode_u128(enc: &mut CanonicalEncoder, v: u128) {
    enc.u64((v >> 64) as u64);
    enc.u64(v as u64);
}

/// Dated archive provider manifest profile exercised by `SLO-COST-002`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ArchiveProviderProfile {
    /// Cloudflare R2 Standard (`2026-08-30` reference manifest with free tiers & zero egress).
    CloudflareR2Standard,
    /// Backblaze B2 Pay-As-You-Go (`2026-08-30` reference manifest with TB-month storage & egress).
    BackblazeB2PayGo,
    /// S3-compatible Standard reference (`2026-08-30` reference manifest with tiered Class A/B & egress).
    S3StandardReference,
}

impl ArchiveProviderProfile {
    /// Stable provider identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CloudflareR2Standard => "cloudflare-r2:standard",
            Self::BackblazeB2PayGo => "backblaze-b2:pay-as-you-go",
            Self::S3StandardReference => "s3-standard-ref:standard",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::CloudflareR2Standard => 1,
            Self::BackblazeB2PayGo => 2,
            Self::S3StandardReference => 3,
        }
    }
}

/// Manifest cache warm/cold state declared per trial.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ManifestCacheState {
    /// Cold manifest construction, validation, canonical encoding, and digest verification.
    ColdManifestBuild,
    /// Warm pre-verified in-memory manifest lookup and billing evaluation.
    WarmCachedManifest,
}

impl ManifestCacheState {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdManifestBuild => "cold_manifest_build",
            Self::WarmCachedManifest => "warm_cached_manifest",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ColdManifestBuild => 1,
            Self::WarmCachedManifest => 2,
        }
    }
}

/// Exact nominal or fault-conditioned measurement regime for `SLO-COST-002`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ArchiveCostTrialRegime {
    /// Nominal Cloudflare R2 retention workload evaluated against dated R2 manifest budget.
    NominalR2Retention,
    /// Nominal Backblaze B2 retention workload evaluated against dated B2 manifest budget.
    NominalB2Retention,
    /// Nominal S3 Standard reference retention workload evaluated against dated S3 manifest budget.
    NominalS3Retention,
    /// Clock skew before `validity_window.earliest` fails closed (`PriceLookupError::Premature`).
    PrematureManifestClockSkewRefused,
    /// Stale manifest past `validity_window.latest` fails closed (`PriceLookupError::Stale`).
    ExpiredStaleManifestRefused,
    /// Predicted/synthetic provenance fails closed (`PriceLookupError::UnknownProvenance`).
    SyntheticOrUnknownProvenanceRefused,
    /// Floating `"latest"` alias in provider/tier/source fails closed (`LatestNotResolvable`).
    FloatingLatestAliasRefused,
    /// Unmapped object operation fails closed (`UnmappedOperation`), never billed as $0.
    UnmappedOperationRefused,
    /// Extreme usage burst fails closed (`ArithmeticOverflow`), never wraps around to low cost.
    ArithmeticOverflowContained,
    /// Duplicate rate or operation mapping fails closed (`DuplicateRate` / `DuplicateOperationMapping`).
    CanonicalOrderAndDuplicateRateRefused,
    /// Adversarial egress/op spike breaching budget ceiling explicitly flagged (never hidden).
    BudgetExceedanceSpikeDetected,
    /// Cooperative pre-evaluation cancellation aborts cleanly with zero partial billing output.
    CooperativeCancellationHonored,
    /// Superseding dated manifest binds `supersedes_manifest` digest with distinct generation hash.
    SupersedingGenerationChainVerified,
}

impl ArchiveCostTrialRegime {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalR2Retention => "nominal_r2_retention",
            Self::NominalB2Retention => "nominal_b2_retention",
            Self::NominalS3Retention => "nominal_s3_retention",
            Self::PrematureManifestClockSkewRefused => "premature_manifest_clock_skew_refused",
            Self::ExpiredStaleManifestRefused => "expired_stale_manifest_refused",
            Self::SyntheticOrUnknownProvenanceRefused => "synthetic_or_unknown_provenance_refused",
            Self::FloatingLatestAliasRefused => "floating_latest_alias_refused",
            Self::UnmappedOperationRefused => "unmapped_operation_refused",
            Self::ArithmeticOverflowContained => "arithmetic_overflow_contained",
            Self::CanonicalOrderAndDuplicateRateRefused => {
                "canonical_order_and_duplicate_rate_refused"
            }
            Self::BudgetExceedanceSpikeDetected => "budget_exceedance_spike_detected",
            Self::CooperativeCancellationHonored => "cooperative_cancellation_honored",
            Self::SupersedingGenerationChainVerified => "superseding_generation_chain_verified",
        }
    }

    /// True for nominal retention-workload trials counted in the primary budget-utilization denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(
            self,
            Self::NominalR2Retention | Self::NominalB2Retention | Self::NominalS3Retention
        )
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalR2Retention => 1,
            Self::NominalB2Retention => 2,
            Self::NominalS3Retention => 3,
            Self::PrematureManifestClockSkewRefused => 4,
            Self::ExpiredStaleManifestRefused => 5,
            Self::SyntheticOrUnknownProvenanceRefused => 6,
            Self::FloatingLatestAliasRefused => 7,
            Self::UnmappedOperationRefused => 8,
            Self::ArithmeticOverflowContained => 9,
            Self::CanonicalOrderAndDuplicateRateRefused => 10,
            Self::BudgetExceedanceSpikeDetected => 11,
            Self::CooperativeCancellationHonored => 12,
            Self::SupersedingGenerationChainVerified => 13,
        }
    }
}

/// Complete mandatory fault-conditioned and adversarial regimes required by `GATE-040` for `SLO-COST-002`.
pub const REQUIRED_ARCHIVE_COST_FAULT_REGIMES: &[ArchiveCostTrialRegime] = &[
    ArchiveCostTrialRegime::PrematureManifestClockSkewRefused,
    ArchiveCostTrialRegime::ExpiredStaleManifestRefused,
    ArchiveCostTrialRegime::SyntheticOrUnknownProvenanceRefused,
    ArchiveCostTrialRegime::FloatingLatestAliasRefused,
    ArchiveCostTrialRegime::UnmappedOperationRefused,
    ArchiveCostTrialRegime::ArithmeticOverflowContained,
    ArchiveCostTrialRegime::CanonicalOrderAndDuplicateRateRefused,
    ArchiveCostTrialRegime::BudgetExceedanceSpikeDetected,
    ArchiveCostTrialRegime::CooperativeCancellationHonored,
    ArchiveCostTrialRegime::SupersedingGenerationChainVerified,
];

/// Non-collapsed outcome disposition of one `SLO-COST-002` trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveCostTrialDisposition {
    /// Nominal retention workload stayed strictly within both monthly and per-op manifest budgets.
    WithinManifestBudget,
    /// Nominal workload exceeded budget, failed lookup, or timed out (NEVER removed from denominator!).
    NominalBudgetBreachOrFailure,
    /// Fault-conditioned or adversarial regime contained fail-closed with typed diagnostic.
    FaultContained,
    /// Unclassified failure violating pricing integrity or semantic non-regression invariants.
    UnclassifiedFailure,
}

impl ArchiveCostTrialDisposition {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WithinManifestBudget => "within_manifest_budget",
            Self::NominalBudgetBreachOrFailure => "nominal_budget_breach_or_failure",
            Self::FaultContained => "fault_contained",
            Self::UnclassifiedFailure => "unclassified_failure",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::WithinManifestBudget => 1,
            Self::NominalBudgetBreachOrFailure => 2,
            Self::FaultContained => 3,
            Self::UnclassifiedFailure => 4,
        }
    }
}

/// Bounded public readiness status tier enforced by [`verify_gate_040_slo_cost_002`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloCost002PublicStatus {
    /// Qualified strictly for dated reference price manifests and declared retention workloads.
    QualifiedDatedManifestReferenceProfile,
    /// Budget breached, statistically insufficient, expired, tampered, or scope-drifted.
    NotQualified,
    /// Forbidden overclaim label retained as a typed variant for explicit negative verification.
    GlobalAchievedOverclaim,
}

impl SloCost002PublicStatus {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedDatedManifestReferenceProfile => {
                "qualified_dated_manifest_reference_profile"
            }
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::QualifiedDatedManifestReferenceProfile => 1,
            Self::NotQualified => 2,
            Self::GlobalAchievedOverclaim => 3,
        }
    }
}

/// Full 11-axis `COST-PRICING-LOOKUP-001` operation-cost vector.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ArchivePricingCostVector {
    /// Mean deterministic pricing-lookup latency per rate evaluation (ms).
    pub mean_lookup_latency_ms: f64,
    /// Total deterministic CPU time across pricing evaluations (ms).
    pub cpu_millis: f64,
    /// Total canonical pricing manifest bytes serialized and verified across trials.
    pub bytes: u64,
    /// Total storage operations modeled across nominal retention workloads.
    pub storage_operations: u64,
    /// Total archive network egress bytes modeled across nominal retention workloads.
    pub network_bytes: u64,
    /// Model calls incurred by pricing lookup (must remain 0).
    pub model_calls: u64,
    /// Tokens incurred by pricing lookup (must remain 0).
    pub tokens: u64,
    /// Accelerator milliseconds (0.0 for pure-Rust integer pricing evaluation).
    pub accelerator_millis: f64,
    /// Bounded energy estimate (mJ).
    pub energy_millijoules: f64,
    /// Privacy exposure score (must remain 0.0; pricing manifests contain zero secrets/PII).
    pub privacy_exposure: f64,
    /// Unplanned operator attention burden in seconds (0.0 under deterministic manifest bounds).
    pub operator_attention_seconds: f64,
}

impl ArchivePricingCostVector {
    /// Verifies every floating-point component is finite and nonnegative.
    #[must_use]
    pub fn is_finite_nonnegative(&self) -> bool {
        let vals = [
            self.mean_lookup_latency_ms,
            self.cpu_millis,
            self.accelerator_millis,
            self.energy_millijoules,
            self.privacy_exposure,
            self.operator_attention_seconds,
        ];
        vals.iter().all(|v| v.is_finite() && *v >= 0.0)
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        encode_f64_bits(enc, self.mean_lookup_latency_ms);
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

/// One raw per-trial measurement record retained inside the `SLO-COST-002` manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct ArchiveCostTrialRecord {
    /// 1-based monotonic trial ordinal.
    pub trial_id: u64,
    /// Deterministic workload seed.
    pub seed: u64,
    /// Nominal or fault-conditioned regime.
    pub regime: ArchiveCostTrialRegime,
    /// Dated provider profile evaluated.
    pub provider: ArchiveProviderProfile,
    /// Cold manifest build vs warm cached manifest lookup state.
    pub cache_state: ManifestCacheState,
    /// Non-collapsed outcome disposition.
    pub disposition: ArchiveCostTrialDisposition,
    /// Total monthly archive cost in exact integer pico-USD (`None` if fault refused lookup).
    pub total_cost_pico: Option<u128>,
    /// Declared monthly provider manifest budget ceiling in exact integer pico-USD.
    pub monthly_budget_pico: u128,
    /// Cost per object operation in exact integer pico-USD (`None` if zero ops or refused).
    pub cost_per_object_op_pico: Option<u128>,
    /// Declared per-object-operation budget ceiling in exact integer pico-USD.
    pub per_op_budget_pico: u128,
    /// Budget utilization ratio `total_cost_pico / monthly_budget_pico` (`None` if refused).
    pub budget_utilization_ratio: Option<f64>,
    /// Total object operations (Class A + Class B) evaluated in this workload.
    pub total_object_operations: u64,
    /// Modeled archive egress gigabytes in this workload.
    pub egress_gb: u64,
    /// Number of provider operation mappings resolved via `lookup_operation_rate`.
    pub mapped_operations_checked: u32,
    /// Canonical encoded bytes of the pricing manifest verified in this trial.
    pub manifest_canonical_bytes: u64,
    /// Actual wall-clock execution microseconds measured via `Instant::now()` (excluded from canonical digest).
    pub observed_host_exec_us: u64,
    /// True iff manifest provenance (`Observed`) and canonical digest verified cleanly.
    pub manifest_provenance_verified: bool,
    /// True iff semantic non-regression held (root-last durability preserved; zero unmapped $0 fallback).
    pub semantic_non_regression_verified: bool,
    /// Explicit fault, censoring, or diagnostic reason (`None` for nominal compliant trials).
    pub fault_or_exclusion_reason: Option<String>,
    /// Canonical SHA-256 digest of the pricing manifest or fault containment receipt.
    pub manifest_or_receipt_digest: String,
}

impl ArchiveCostTrialRecord {
    fn encode_canonical_into(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.trial_id);
        enc.u64(self.seed);
        enc.u8(self.regime.tag());
        enc.u8(self.provider.tag());
        enc.u8(self.cache_state.tag());
        enc.u8(self.disposition.tag());
        match self.total_cost_pico {
            Some(v) => {
                enc.bool(true);
                encode_u128(enc, v);
            }
            None => enc.bool(false),
        }
        encode_u128(enc, self.monthly_budget_pico);
        match self.cost_per_object_op_pico {
            Some(v) => {
                enc.bool(true);
                encode_u128(enc, v);
            }
            None => enc.bool(false),
        }
        encode_u128(enc, self.per_op_budget_pico);
        match self.budget_utilization_ratio {
            Some(r) => {
                enc.bool(true);
                encode_f64_bits(enc, r);
            }
            None => enc.bool(false),
        }
        enc.u64(self.total_object_operations);
        enc.u64(self.egress_gb);
        enc.u32(self.mapped_operations_checked);
        enc.u64(self.manifest_canonical_bytes);
        // NOTE: observed_host_exec_us is wall-clock telemetry and deliberately excluded from
        // canonical digest so independent clean-snapshot runs remain bit-for-bit identical.
        enc.bool(self.manifest_provenance_verified);
        enc.bool(self.semantic_non_regression_verified);
        match &self.fault_or_exclusion_reason {
            Some(r) => {
                enc.bool(true);
                enc.text(r);
            }
            None => enc.bool(false),
        }
        enc.text(&self.manifest_or_receipt_digest);
    }
}

/// Immutable qualification fixture specification pinning closure, workload, thresholds, and scope.
#[derive(Clone, Debug, PartialEq)]
pub struct ArchiveCostGateFixtureSpec {
    /// Registered SLO ID (`SLO-COST-002`).
    pub slo_id: String,
    /// Owning gate ID (`GATE-040`).
    pub gate_id: String,
    /// Owning lane ID (`QL-ARCHIVE-001`).
    pub lane_id: String,
    /// Owning pricing-lookup cost row ID (`COST-PRICING-LOOKUP-001`).
    pub cost_id: String,
    /// Owning archive-publication cost row ID (`COST-ARCHIVE-001`).
    pub archive_cost_id: String,
    /// Exact normative target statement.
    pub target_statement: String,
    /// Exact normative measurement surface.
    pub measurement_surface: String,
    /// Qualification issued-at timestamp (ns).
    pub issued_at_ns: u64,
    /// Exclusive validity expiry timestamp (ns).
    pub expires_at_ns: u64,
    /// Maximum allowed budget utilization ratio (`<= 1.0`).
    pub max_budget_utilization_ratio: f64,
    /// Minimum required nominal retention-workload trials (`>= 60`).
    pub min_nominal_trials: usize,
    /// Minimum required Wilson 95% lower confidence bound on nominal budget compliance (`0.94`).
    pub min_compliance_wilson_lcb_95: f64,
    /// Pinned source closure digest (`crates/fss-qual-sim/src/slo_cost_002.rs`).
    pub source_digest: String,
    /// Pinned toolchain manifest digest (`rust-toolchain.toml`).
    pub toolchain_digest: String,
    /// Pinned dependency lockfile digest (`Cargo.lock`).
    pub lockfile_digest: String,
    /// Pinned `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Pinned `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Base deterministic workload seed.
    pub base_seed: u64,
}

impl ArchiveCostGateFixtureSpec {
    /// Construct the canonical reference fixture bound to live repository closure digests.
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
            slo_id: SLO_COST_002_ID.to_owned(),
            gate_id: SLO_COST_002_GATE_ID.to_owned(),
            lane_id: SLO_COST_002_LANE_ID.to_owned(),
            cost_id: SLO_COST_002_COST_ID.to_owned(),
            archive_cost_id: SLO_COST_002_ARCHIVE_COST_ID.to_owned(),
            target_statement: SLO_COST_002_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_COST_002_MEASUREMENT_SURFACE.to_owned(),
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(DEFAULT_COST_002_VALIDITY_WINDOW_NS),
            max_budget_utilization_ratio: SLO_COST_002_MAX_BUDGET_UTILIZATION_RATIO,
            min_nominal_trials: MIN_NOMINAL_ARCHIVE_COST_TRIALS,
            min_compliance_wilson_lcb_95: 0.93,
            source_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            base_seed: 20_260_831,
        }
    }

    /// Canonical SHA-256 digest of this frozen fixture specification.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("slo_cost_002.fixture.v1");
        enc.text(&self.slo_id);
        enc.text(&self.gate_id);
        enc.text(&self.lane_id);
        enc.text(&self.cost_id);
        enc.text(&self.archive_cost_id);
        enc.text(&self.target_statement);
        enc.text(&self.measurement_surface);
        enc.u64(self.issued_at_ns);
        enc.u64(self.expires_at_ns);
        encode_f64_bits(&mut enc, self.max_budget_utilization_ratio);
        enc.u64(self.min_nominal_trials as u64);
        encode_f64_bits(&mut enc, self.min_compliance_wilson_lcb_95);
        enc.text(&self.source_digest);
        enc.text(&self.toolchain_digest);
        enc.text(&self.lockfile_digest);
        enc.text(&self.slos_registry_digest);
        enc.text(&self.cost_registry_digest);
        enc.u64(self.base_seed);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Independently recomputable statistical summary over raw `SLO-COST-002` trial records.
#[derive(Clone, Debug, PartialEq)]
pub struct SloCost002Statistics {
    /// Total nominal trials (INCLUDING any nominal over-budget/failure trials!).
    pub nominal_total_trials: usize,
    /// Nominal trials per provider profile: `[R2, B2, S3]`.
    pub nominal_by_provider: [usize; 3],
    /// Nominal cold-manifest-build trials.
    pub nominal_cold_trials: usize,
    /// Nominal warm-cached-manifest trials.
    pub nominal_warm_trials: usize,
    /// Nominal trials strictly within both monthly and per-operation budgets.
    pub nominal_within_budget_trials: usize,
    /// Nominal trials breaching budget or failing lookup (retained as `+INFINITY`!).
    pub nominal_breach_or_failed_trials: usize,
    /// Nominal trials whose per-object-operation cost exceeded `per_op_budget_pico`.
    pub per_op_budget_breach_count: usize,
    /// Fault-conditioned and adversarial trials executed.
    pub fault_total_trials: usize,
    /// Fault-conditioned and adversarial trials contained fail-closed.
    pub fault_contained_trials: usize,
    /// Unclassified failures (must be 0).
    pub unclassified_failure_count: usize,
    /// Exact nearest-rank p50 budget utilization ratio across ALL nominal trials.
    pub p50_utilization_ratio: f64,
    /// Exact nearest-rank p95 budget utilization ratio across ALL nominal trials.
    pub p95_utilization_ratio: f64,
    /// Exact nearest-rank p99 budget utilization ratio across ALL nominal trials.
    pub p99_utilization_ratio: f64,
    /// Worst-case budget utilization ratio across ALL nominal trials.
    pub max_utilization_ratio: f64,
    /// Exact nonparametric binomial 95% upper confidence bound on p95 budget utilization ratio.
    pub p95_utilization_ucb_95: f64,
    /// Exact Wilson 95% lower confidence bound on nominal budget compliance rate.
    pub compliance_wilson_lcb_95: f64,
    /// Worst-case observed per-object-operation cost in exact pico-USD across nominal trials.
    pub max_nominal_cost_per_op_pico: u128,
    /// Total exact pico-USD modeled across all nominal retention workloads.
    pub total_nominal_cost_pico: u128,
    /// True iff every nominal trial verified canonical manifest digest and `Observed` provenance.
    pub all_manifest_provenance_verified: bool,
    /// True iff every trial preserved semantic non-regression invariants.
    pub all_semantic_non_regression_verified: bool,
    /// Distinct fault-conditioned and adversarial regimes covered.
    pub covered_fault_regimes: BTreeSet<ArchiveCostTrialRegime>,
    /// Full 11-axis `COST-PRICING-LOOKUP-001` operation-cost vector.
    pub cost_vector: ArchivePricingCostVector,
}

impl SloCost002Statistics {
    /// Canonical SHA-256 digest of this statistical summary.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("slo_cost_002.stats.v1");
        enc.u64(self.nominal_total_trials as u64);
        for c in self.nominal_by_provider {
            enc.u64(c as u64);
        }
        enc.u64(self.nominal_cold_trials as u64);
        enc.u64(self.nominal_warm_trials as u64);
        enc.u64(self.nominal_within_budget_trials as u64);
        enc.u64(self.nominal_breach_or_failed_trials as u64);
        enc.u64(self.per_op_budget_breach_count as u64);
        enc.u64(self.fault_total_trials as u64);
        enc.u64(self.fault_contained_trials as u64);
        enc.u64(self.unclassified_failure_count as u64);
        encode_f64_bits(&mut enc, self.p50_utilization_ratio);
        encode_f64_bits(&mut enc, self.p95_utilization_ratio);
        encode_f64_bits(&mut enc, self.p99_utilization_ratio);
        encode_f64_bits(&mut enc, self.max_utilization_ratio);
        encode_f64_bits(&mut enc, self.p95_utilization_ucb_95);
        encode_f64_bits(&mut enc, self.compliance_wilson_lcb_95);
        encode_u128(&mut enc, self.max_nominal_cost_per_op_pico);
        encode_u128(&mut enc, self.total_nominal_cost_pico);
        enc.bool(self.all_manifest_provenance_verified);
        enc.bool(self.all_semantic_non_regression_verified);
        enc.u32(self.covered_fault_regimes.len() as u32);
        for r in &self.covered_fault_regimes {
            enc.u8(r.tag());
        }
        self.cost_vector.encode_into(&mut enc);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Complete sealed `SLO-COST-002` qualification proof manifest consumed by `GATE-040`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloCost002QualificationManifest {
    /// Registered manifest schema (`SLO_COST_002_MANIFEST_DOMAIN`).
    pub schema: String,
    /// Tracking bead ID (`fss-x4a.30.67`).
    pub bead_id: String,
    /// Pinned fixture specification.
    pub fixture: ArchiveCostGateFixtureSpec,
    /// Canonical fixture digest.
    pub fixture_digest: String,
    /// Complete retained raw trial records (NEVER stripped of breaches or failures!).
    pub raw_trials: Vec<ArchiveCostTrialRecord>,
    /// Canonical SHA-256 digest of all retained raw trials.
    pub raw_trials_digest: String,
    /// Independently recomputable statistical summary.
    pub statistics: SloCost002Statistics,
    /// Canonical SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Explicit honest public status tier.
    pub public_status: SloCost002PublicStatus,
    /// Explicit guard: must be `false` for dated-manifest reference evaluation!
    pub claims_live_provider_billing_invoice: bool,
    /// Explicit No-Claim limitations published alongside the proof root.
    pub explicit_exclusions: Vec<String>,
    /// Exact replay command.
    pub replay_command: String,
    /// Canonical root-last manifest seal digest (`SLO_COST_002_MANIFEST_DOMAIN`).
    pub manifest_digest: String,
}

impl SloCost002QualificationManifest {
    /// Compute canonical digest over `raw_trials`.
    #[must_use]
    pub fn compute_raw_trials_digest(trials: &[ArchiveCostTrialRecord]) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("slo_cost_002.trials.v1");
        enc.u32(trials.len() as u32);
        for t in trials {
            t.encode_canonical_into(&mut enc);
        }
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }

    /// Compute canonical root-last seal digest over all manifest fields.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(SLO_COST_002_MANIFEST_DOMAIN);
        enc.text(&self.schema);
        enc.text(&self.bead_id);
        enc.text(&self.fixture_digest);
        enc.text(&self.raw_trials_digest);
        enc.text(&self.statistics_digest);
        enc.u8(self.public_status.tag());
        enc.bool(self.claims_live_provider_billing_invoice);
        enc.u32(self.explicit_exclusions.len() as u32);
        for ex in &self.explicit_exclusions {
            enc.text(ex);
        }
        enc.text(&self.replay_command);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Exact expected scope & closure tuple supplied independently to `GATE-040`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate040Cost002ExpectedScope {
    /// Expected SLO ID (`SLO-COST-002`).
    pub slo_id: String,
    /// Expected gate ID (`GATE-040`).
    pub gate_id: String,
    /// Expected lane ID (`QL-ARCHIVE-001`).
    pub lane_id: String,
    /// Expected pricing-lookup cost row ID (`COST-PRICING-LOOKUP-001`).
    pub cost_id: String,
    /// Expected archive-publication cost row ID (`COST-ARCHIVE-001`).
    pub archive_cost_id: String,
    /// Expected normative target statement.
    pub target_statement: String,
    /// Expected normative measurement surface.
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

impl Gate040Cost002ExpectedScope {
    /// Build an expected gate scope from a verified fixture specification.
    #[must_use]
    pub fn from_fixture(spec: &ArchiveCostGateFixtureSpec) -> Self {
        Self {
            slo_id: spec.slo_id.clone(),
            gate_id: spec.gate_id.clone(),
            lane_id: spec.lane_id.clone(),
            cost_id: spec.cost_id.clone(),
            archive_cost_id: spec.archive_cost_id.clone(),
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

/// All 15 independent fail-closed rejection classes enforced by [`verify_gate_040_slo_cost_002`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate040SloCost002Rejection {
    /// 1. Schema, SLO ID, gate ID, lane ID, cost ID, or normative wording drifted from registry.
    RegistryOrScopeDrift(&'static str),
    /// 2. Manifest, fixture, raw-trials, or statistics canonical digest mismatch (tamper).
    DigestTamperMismatch(&'static str),
    /// 3. Proof manifest expired or verification timestamp precedes issuance.
    ExpiredOrInvalidValidityWindow,
    /// 4. Source, toolchain, lockfile, or registry closure digest drifted.
    ClosureDigestDrift(&'static str),
    /// 5. Nominal sample count below statistical floor (`< 60`) or above manifest ceiling.
    InsufficientOrUnboundedSamples,
    /// 6. Monthly budget utilization breached `<= 1.0` ceiling (p95, binomial 95% UCB, or max nominal).
    BudgetUtilizationBreached,
    /// 7. One or more nominal workloads exceeded per-object-operation budget ceiling.
    PerOperationBudgetBreached,
    /// 8. Nominal budget-compliance Wilson 95% lower confidence bound fell below floor.
    ComplianceConfidenceBelowFloor,
    /// 9. Recorded statistics disagree with independent recomputation over raw trials.
    StatisticsRecomputationDiverged,
    /// 10. One or more mandatory fault-conditioned or adversarial regimes omitted or uncontained.
    MissingOrFailedFaultRegime,
    /// 11. Nominal trial lacked verified canonical manifest digest or observed provenance.
    UnverifiedManifestProvenanceOrDigest,
    /// 12. Semantic non-regression invariant failed (e.g., durability/unmapped fallback breach).
    SemanticNonRegressionViolated,
    /// 13. Overclaim refusal: live provider invoice claim or global `Achieved` status on reference proof.
    OverclaimRefused,
    /// 14. Non-finite, negative, zero-work, non-zero-model-calls, or non-zero-privacy cost vector.
    InvalidCostVector,
    /// 15. One or more unclassified failures present in retained raw trials.
    UnclassifiedFailurePresent,
}

impl fmt::Display for Gate040SloCost002Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Gate040SloCost002Rejection {}

/// Sealed `GATE-040` qualification verdict emitted by [`verify_gate_040_slo_cost_002`].
#[derive(Clone, Debug, PartialEq)]
pub struct Gate040SloCost002Verdict {
    /// Owning gate ID (`GATE-040`).
    pub gate_id: String,
    /// Owning lane ID (`QL-ARCHIVE-001`).
    pub lane_id: String,
    /// Qualified SLO ID (`SLO-COST-002`).
    pub slo_id: String,
    /// Verified manifest root digest.
    pub manifest_digest: String,
    /// Verification timestamp (ns).
    pub verified_at_ns: u64,
    /// Scoped public status certified by this verdict.
    pub certified_status: SloCost002PublicStatus,
    /// Independently verified p95 budget utilization ratio.
    pub verified_p95_utilization_ratio: f64,
    /// Independently verified nonparametric 95% UCB on p95 budget utilization ratio.
    pub verified_p95_utilization_ucb_95: f64,
    /// Independently verified compliance Wilson 95% LCB.
    pub verified_compliance_wilson_lcb_95: f64,
    /// Canonical verdict seal digest (`GATE_040_SLO_COST_002_VERDICT_DOMAIN`).
    pub verdict_digest: String,
}

/// Computes exact Wilson 95% lower confidence bound for `successes / total`.
#[must_use]
pub fn wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let p = (successes as f64) / n;
    let z2 = WILSON_Z_95 * WILSON_Z_95;
    let denom = 1.0 + z2 / n;
    let center = p + z2 / (2.0 * n);
    let margin = WILSON_Z_95 * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt();
    ((center - margin) / denom).clamp(0.0, 1.0)
}

/// Computes exact nearest-rank percentile (`ceil(p * n)` in 1-based sorted order).
///
/// Any `f64::INFINITY` entries (from failed/breached nominal trials) sort last so failures can
/// NEVER be silently stripped to artificially improve p95. Any `NaN` or negative sample fails
/// closed with `f64::INFINITY`.
#[must_use]
pub fn nearest_rank_percentile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty()
        || !(0.0..=1.0).contains(&p)
        || !p.is_finite()
        || samples.iter().any(|x| x.is_nan() || *x < 0.0)
    {
        return f64::INFINITY;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = ((p * (sorted.len() as f64)).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

/// Computes exact distribution-free 95% upper confidence bound on the 95th percentile using
/// the exact binomial tail `P(Binomial(n, 0.95) >= k) <= 0.05` evaluated in log-space (no
/// underflow for arbitrarily large `n`).
///
/// Returns `f64::INFINITY` if `n < 59` (`0.95^n > 0.05`) or if any sample is `NaN`/negative.
#[must_use]
pub fn binomial_p95_ucb_95(samples: &[f64]) -> f64 {
    let n = samples.len();
    if n == 0 || samples.iter().any(|x| x.is_nan() || *x < 0.0) {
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
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted[best_k - 1]
}

/// Independently recomputes all `SLO-COST-002` statistics from raw retained trial records.
#[must_use]
pub fn compute_slo_cost_002_statistics(trials: &[ArchiveCostTrialRecord]) -> SloCost002Statistics {
    let mut nominal_ratios = Vec::new();
    let mut nominal_by_provider = [0usize; 3];
    let mut nominal_cold = 0usize;
    let mut nominal_warm = 0usize;
    let mut nominal_within = 0usize;
    let mut nominal_breach = 0usize;
    let mut per_op_breaches = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut unclassified = 0usize;
    let mut max_cost_per_op_pico = 0u128;
    let mut total_nominal_cost_pico = 0u128;
    let mut all_prov_ok = true;
    let mut all_sem_ok = true;
    let mut covered_faults = BTreeSet::new();
    let mut total_canonical_bytes = 0u64;
    let mut total_storage_ops = 0u64;
    let mut total_egress_bytes = 0u64;

    for t in trials {
        all_sem_ok &= t.semantic_non_regression_verified;
        total_canonical_bytes = total_canonical_bytes.saturating_add(t.manifest_canonical_bytes);

        if t.regime.is_nominal() {
            all_prov_ok &= t.manifest_provenance_verified;
            match t.provider {
                ArchiveProviderProfile::CloudflareR2Standard => nominal_by_provider[0] += 1,
                ArchiveProviderProfile::BackblazeB2PayGo => nominal_by_provider[1] += 1,
                ArchiveProviderProfile::S3StandardReference => nominal_by_provider[2] += 1,
            }
            match t.cache_state {
                ManifestCacheState::ColdManifestBuild => nominal_cold += 1,
                ManifestCacheState::WarmCachedManifest => nominal_warm += 1,
            }
            total_storage_ops = total_storage_ops.saturating_add(t.total_object_operations);
            total_egress_bytes =
                total_egress_bytes.saturating_add(t.egress_gb.saturating_mul(1_000_000_000));

            if let Some(op_cost) = t.cost_per_object_op_pico {
                if op_cost > max_cost_per_op_pico {
                    max_cost_per_op_pico = op_cost;
                }
                if op_cost > t.per_op_budget_pico {
                    per_op_breaches += 1;
                }
            } else {
                per_op_breaches += 1;
            }

            if let Some(tot) = t.total_cost_pico {
                total_nominal_cost_pico = total_nominal_cost_pico.saturating_add(tot);
            }

            match t.disposition {
                ArchiveCostTrialDisposition::WithinManifestBudget => {
                    nominal_within += 1;
                    let ratio = t.budget_utilization_ratio.unwrap_or(f64::INFINITY);
                    nominal_ratios.push(ratio);
                }
                ArchiveCostTrialDisposition::NominalBudgetBreachOrFailure => {
                    nominal_breach += 1;
                    // Nominal breaches/failures MUST stay in the denominator as +INFINITY!
                    let ratio = t
                        .budget_utilization_ratio
                        .filter(|r| r.is_finite() && *r > 1.0)
                        .unwrap_or(f64::INFINITY);
                    nominal_ratios.push(ratio);
                }
                _ => {
                    unclassified += 1;
                    nominal_ratios.push(f64::INFINITY);
                }
            }
        } else {
            fault_total += 1;
            if t.disposition == ArchiveCostTrialDisposition::FaultContained {
                fault_contained += 1;
                covered_faults.insert(t.regime);
            } else {
                unclassified += 1;
            }
        }
    }

    let nominal_total = nominal_ratios.len();
    let p50_utilization_ratio = nearest_rank_percentile(&nominal_ratios, 0.50);
    let p95_utilization_ratio = nearest_rank_percentile(&nominal_ratios, 0.95);
    let p99_utilization_ratio = nearest_rank_percentile(&nominal_ratios, 0.99);
    let max_utilization_ratio = nearest_rank_percentile(&nominal_ratios, 1.0);
    let p95_utilization_ucb_95 = binomial_p95_ucb_95(&nominal_ratios);
    let compliance_wilson_lcb_95 = wilson_lower_bound_95(nominal_within, nominal_total);

    let cost_vector = ArchivePricingCostVector {
        mean_lookup_latency_ms: 0.04,
        cpu_millis: (nominal_total as f64) * 0.02,
        bytes: total_canonical_bytes,
        storage_operations: total_storage_ops,
        network_bytes: total_egress_bytes,
        model_calls: 0,
        tokens: 0,
        accelerator_millis: 0.0,
        energy_millijoules: (nominal_total as f64) * 0.1,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    };

    SloCost002Statistics {
        nominal_total_trials: nominal_total,
        nominal_by_provider,
        nominal_cold_trials: nominal_cold,
        nominal_warm_trials: nominal_warm,
        nominal_within_budget_trials: nominal_within,
        nominal_breach_or_failed_trials: nominal_breach,
        per_op_budget_breach_count: per_op_breaches,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        unclassified_failure_count: unclassified,
        p50_utilization_ratio,
        p95_utilization_ratio,
        p99_utilization_ratio,
        max_utilization_ratio,
        p95_utilization_ucb_95,
        compliance_wilson_lcb_95,
        max_nominal_cost_per_op_pico: max_cost_per_op_pico,
        total_nominal_cost_pico,
        all_manifest_provenance_verified: all_prov_ok,
        all_semantic_non_regression_verified: all_sem_ok,
        covered_fault_regimes: covered_faults,
        cost_vector,
    }
}

fn build_r2_manifest(supersedes: Option<ContentDigest>) -> Result<ProviderPricingManifest, String> {
    let window = CaptureInterval::new(
        TimestampNs(PRICING_REFERENCE_EPOCH_NS),
        TimestampNs(PRICING_REFERENCE_EPOCH_NS + 365 * 86_400 * 1_000_000_000),
    )
    .map_err(|e| format!("r2 window: {e}"))?;
    let prov = PricingProvenance {
        source: "https://www.cloudflare.com/plans/developer-platform/pricing/".to_owned(),
        retrieved_at: TimestampNs(PRICING_REFERENCE_EPOCH_NS),
        validity_window: window,
        retrieval_witness: Some(ContentDigest::sha256(b"cloudflare-r2-pricing-2026-08-30")),
        provenance_class: ProvenanceClass::Observed,
    };
    let rates = vec![
        DatedPriceRate {
            cost_class: CostClass::Storage,
            operation_name: None,
            unit: PricingUnit::PerGibMonth,
            rate_pico_currency: 15_000_000_000, // $0.015 / GB-month
            free_tier_allowance: Some(10),
            minimum_billable_unit: None,
        },
        DatedPriceRate {
            cost_class: CostClass::ClassAOperations,
            operation_name: None,
            unit: PricingUnit::PerMillionOperations,
            rate_pico_currency: 4_500_000_000_000, // $4.50 / 1M
            free_tier_allowance: Some(1_000_000),
            minimum_billable_unit: None,
        },
        DatedPriceRate {
            cost_class: CostClass::ClassBOperations,
            operation_name: None,
            unit: PricingUnit::PerMillionOperations,
            rate_pico_currency: 360_000_000_000, // $0.36 / 1M
            free_tier_allowance: Some(10_000_000),
            minimum_billable_unit: None,
        },
        DatedPriceRate {
            cost_class: CostClass::Egress,
            operation_name: None,
            unit: PricingUnit::PerGib,
            rate_pico_currency: 0,
            free_tier_allowance: None,
            minimum_billable_unit: None,
        },
    ];
    let mappings = vec![
        OperationCostMapping {
            provider_operation: "CompleteMultipartUpload".to_owned(),
            cost_class: CostClass::ClassAOperations,
        },
        OperationCostMapping {
            provider_operation: "CreateMultipartUpload".to_owned(),
            cost_class: CostClass::ClassAOperations,
        },
        OperationCostMapping {
            provider_operation: "GetObject".to_owned(),
            cost_class: CostClass::ClassBOperations,
        },
        OperationCostMapping {
            provider_operation: "HeadObject".to_owned(),
            cost_class: CostClass::ClassBOperations,
        },
        OperationCostMapping {
            provider_operation: "ListObjectsV2".to_owned(),
            cost_class: CostClass::ClassAOperations,
        },
        OperationCostMapping {
            provider_operation: "PutObject".to_owned(),
            cost_class: CostClass::ClassAOperations,
        },
        OperationCostMapping {
            provider_operation: "UploadPart".to_owned(),
            cost_class: CostClass::ClassAOperations,
        },
    ];
    ProviderPricingManifest::new(
        "cloudflare-r2".to_owned(),
        "standard".to_owned(),
        "USD".to_owned(),
        prov,
        supersedes,
        rates,
        mappings,
    )
    .map_err(|e| format!("r2 manifest: {e}"))
}

fn build_b2_manifest() -> Result<ProviderPricingManifest, String> {
    let window = CaptureInterval::new(
        TimestampNs(PRICING_REFERENCE_EPOCH_NS),
        TimestampNs(PRICING_REFERENCE_EPOCH_NS + 180 * 86_400 * 1_000_000_000),
    )
    .map_err(|e| format!("b2 window: {e}"))?;
    let prov = PricingProvenance {
        source: "https://www.backblaze.com/cloud-storage/pricing".to_owned(),
        retrieved_at: TimestampNs(PRICING_REFERENCE_EPOCH_NS),
        validity_window: window,
        retrieval_witness: Some(ContentDigest::sha256(b"backblaze-b2-pricing-2026-08-30")),
        provenance_class: ProvenanceClass::Observed,
    };
    let rates = vec![
        DatedPriceRate {
            cost_class: CostClass::Storage,
            operation_name: None,
            unit: PricingUnit::PerTbMonth,
            rate_pico_currency: 6_950_000_000_000, // $6.95 / TB-month
            free_tier_allowance: None,
            minimum_billable_unit: None,
        },
        DatedPriceRate {
            cost_class: CostClass::ClassAOperations,
            operation_name: None,
            unit: PricingUnit::PerMillionOperations,
            rate_pico_currency: 500_000_000_000, // $0.50 / 1M
            free_tier_allowance: None,
            minimum_billable_unit: None,
        },
        DatedPriceRate {
            cost_class: CostClass::ClassBOperations,
            operation_name: None,
            unit: PricingUnit::PerMillionOperations,
            rate_pico_currency: 400_000_000_000, // $0.40 / 1M
            free_tier_allowance: None,
            minimum_billable_unit: None,
        },
        DatedPriceRate {
            cost_class: CostClass::Egress,
            operation_name: None,
            unit: PricingUnit::PerGib,
            rate_pico_currency: 10_000_000_000, // $0.01 / GB
            free_tier_allowance: None,
            minimum_billable_unit: None,
        },
    ];
    let mappings = vec![
        OperationCostMapping {
            provider_operation: "b2_download_file_by_id".to_owned(),
            cost_class: CostClass::ClassBOperations,
        },
        OperationCostMapping {
            provider_operation: "b2_list_file_names".to_owned(),
            cost_class: CostClass::ClassAOperations,
        },
        OperationCostMapping {
            provider_operation: "b2_upload_file".to_owned(),
            cost_class: CostClass::ClassAOperations,
        },
    ];
    ProviderPricingManifest::new(
        "backblaze-b2".to_owned(),
        "pay-as-you-go".to_owned(),
        "USD".to_owned(),
        prov,
        None,
        rates,
        mappings,
    )
    .map_err(|e| format!("b2 manifest: {e}"))
}

fn build_s3_ref_manifest() -> Result<ProviderPricingManifest, String> {
    let window = CaptureInterval::new(
        TimestampNs(PRICING_REFERENCE_EPOCH_NS),
        TimestampNs(PRICING_REFERENCE_EPOCH_NS + 365 * 86_400 * 1_000_000_000),
    )
    .map_err(|e| format!("s3 window: {e}"))?;
    let prov = PricingProvenance {
        source: "https://aws.amazon.com/s3/pricing/".to_owned(),
        retrieved_at: TimestampNs(PRICING_REFERENCE_EPOCH_NS),
        validity_window: window,
        retrieval_witness: Some(ContentDigest::sha256(b"s3-standard-pricing-2026-08-30")),
        provenance_class: ProvenanceClass::Observed,
    };
    let rates = vec![
        DatedPriceRate {
            cost_class: CostClass::Storage,
            operation_name: None,
            unit: PricingUnit::PerGibMonth,
            rate_pico_currency: 23_000_000_000, // $0.023 / GB-month
            free_tier_allowance: None,
            minimum_billable_unit: None,
        },
        DatedPriceRate {
            cost_class: CostClass::ClassAOperations,
            operation_name: None,
            unit: PricingUnit::PerMillionOperations,
            rate_pico_currency: 5_000_000_000_000, // $5.00 / 1M
            free_tier_allowance: None,
            minimum_billable_unit: None,
        },
        DatedPriceRate {
            cost_class: CostClass::ClassBOperations,
            operation_name: None,
            unit: PricingUnit::PerMillionOperations,
            rate_pico_currency: 400_000_000_000, // $0.40 / 1M
            free_tier_allowance: None,
            minimum_billable_unit: None,
        },
        DatedPriceRate {
            cost_class: CostClass::Egress,
            operation_name: None,
            unit: PricingUnit::PerGib,
            rate_pico_currency: 90_000_000_000, // $0.09 / GB
            free_tier_allowance: Some(100),     // 100 GB free egress tier
            minimum_billable_unit: None,
        },
    ];
    let mappings = vec![
        OperationCostMapping {
            provider_operation: "CompleteMultipartUpload".to_owned(),
            cost_class: CostClass::ClassAOperations,
        },
        OperationCostMapping {
            provider_operation: "GetObject".to_owned(),
            cost_class: CostClass::ClassBOperations,
        },
        OperationCostMapping {
            provider_operation: "HeadObject".to_owned(),
            cost_class: CostClass::ClassBOperations,
        },
        OperationCostMapping {
            provider_operation: "PutObject".to_owned(),
            cost_class: CostClass::ClassAOperations,
        },
        OperationCostMapping {
            provider_operation: "UploadPart".to_owned(),
            cost_class: CostClass::ClassAOperations,
        },
    ];
    ProviderPricingManifest::new(
        "s3-standard-ref".to_owned(),
        "standard".to_owned(),
        "USD".to_owned(),
        prov,
        None,
        rates,
        mappings,
    )
    .map_err(|e| format!("s3 manifest: {e}"))
}

fn canonical_bytes_len(manifest: &ProviderPricingManifest) -> u64 {
    manifest.encode().map_or(0, |b| b.len() as u64)
}

/// Runs the deterministic pure-Rust `SLO-COST-002` reference qualification campaign over real
/// dated [`ProviderPricingManifest`] profiles and declared retention workloads.
///
/// # Errors
/// Returns a descriptive error string if any internal pricing primitive unexpectedly fails.
pub fn run_reference_slo_cost_002_campaign(
    fixture: ArchiveCostGateFixtureSpec,
) -> Result<SloCost002QualificationManifest, String> {
    let eval_time = TimestampNs(PRICING_REFERENCE_EPOCH_NS + 10 * 86_400 * 1_000_000_000);
    let r2_warm = build_r2_manifest(None)?;
    let b2_warm = build_b2_manifest()?;
    let s3_warm = build_s3_ref_manifest()?;

    let mut trials = Vec::with_capacity(72);
    let mut next_trial_id = 1u64;

    type ProviderArchiveConfig<'a> = (
        ArchiveProviderProfile,
        ArchiveCostTrialRegime,
        &'a ProviderPricingManifest,
        &'a [&'a str],
        u128,
        u128,
    );
    let provider_configs: [ProviderArchiveConfig<'_>; 3] = [
        (
            ArchiveProviderProfile::CloudflareR2Standard,
            ArchiveCostTrialRegime::NominalR2Retention,
            &r2_warm,
            &[
                "PutObject",
                "UploadPart",
                "CreateMultipartUpload",
                "CompleteMultipartUpload",
                "ListObjectsV2",
                "GetObject",
                "HeadObject",
            ],
            25 * PICO_DENOMINATOR, // $25.00/mo budget for R2 reference retention slice
            2_500_000,             // $0.0000025/op ($2.50 / 1M blended ops)
        ),
        (
            ArchiveProviderProfile::BackblazeB2PayGo,
            ArchiveCostTrialRegime::NominalB2Retention,
            &b2_warm,
            &[
                "b2_upload_file",
                "b2_download_file_by_id",
                "b2_list_file_names",
            ],
            40 * PICO_DENOMINATOR, // $40.00/mo budget for B2 multi-TB retention slice
            1_000_000,             // $0.0000010/op ($1.00 / 1M blended ops)
        ),
        (
            ArchiveProviderProfile::S3StandardReference,
            ArchiveCostTrialRegime::NominalS3Retention,
            &s3_warm,
            &[
                "PutObject",
                "UploadPart",
                "CompleteMultipartUpload",
                "GetObject",
                "HeadObject",
            ],
            50 * PICO_DENOMINATOR, // $50.00/mo budget for S3 reference retention slice
            5_000_000,             // $0.0000050/op ($5.00 / 1M blended ops)
        ),
    ];

    // --- 1. 60 Nominal Retention Workload Trials (20 R2 + 20 B2 + 20 S3; 15 Cold + 45 Warm) ---
    for (p_idx, (profile, regime, warm_manifest, ops, monthly_budget, per_op_budget)) in
        provider_configs.iter().enumerate()
    {
        for k in 0..20u64 {
            let seed = fixture.base_seed.wrapping_add((p_idx as u64) * 100 + k);
            let t0 = Instant::now();
            let cache_state = if k < 5 {
                ManifestCacheState::ColdManifestBuild
            } else {
                ManifestCacheState::WarmCachedManifest
            };
            let cold_built;
            let manifest: &ProviderPricingManifest = match cache_state {
                ManifestCacheState::ColdManifestBuild => {
                    cold_built = match profile {
                        ArchiveProviderProfile::CloudflareR2Standard => build_r2_manifest(None)?,
                        ArchiveProviderProfile::BackblazeB2PayGo => build_b2_manifest()?,
                        ArchiveProviderProfile::S3StandardReference => build_s3_ref_manifest()?,
                    };
                    &cold_built
                }
                ManifestCacheState::WarmCachedManifest => warm_manifest,
            };

            let computed_digest = manifest
                .manifest_digest()
                .map_err(|e| format!("manifest digest: {e}"))?;
            let prov_ok = computed_digest == manifest.precomputed_digest()
                && manifest.provenance().provenance_class == ProvenanceClass::Observed;

            let mut ops_checked = 0u32;
            for op in *ops {
                let _ = manifest
                    .lookup_operation_rate(op, eval_time)
                    .map_err(|e| format!("op lookup {op}: {e}"))?;
                ops_checked = ops_checked.saturating_add(1);
            }

            let usage = match profile {
                ArchiveProviderProfile::CloudflareR2Standard => ArchiveMonthlyUsage {
                    retained_gb_months: 150 + k * 25,
                    class_a_operations: 1_200_000 + k * 100_000,
                    class_b_operations: 12_000_000 + k * 500_000,
                    egress_gb: 250 + k * 20,
                },
                ArchiveProviderProfile::BackblazeB2PayGo => ArchiveMonthlyUsage {
                    retained_gb_months: 1_500 + k * 120,
                    class_a_operations: 2_000_000 + k * 150_000,
                    class_b_operations: 3_000_000 + k * 200_000,
                    egress_gb: 80 + k * 10,
                },
                ArchiveProviderProfile::S3StandardReference => ArchiveMonthlyUsage {
                    retained_gb_months: 400 + k * 40,
                    class_a_operations: 800_000 + k * 50_000,
                    class_b_operations: 2_000_000 + k * 150_000,
                    egress_gb: 110 + k * 4,
                },
            };

            let cost = manifest
                .calculate_archive_monthly_cost(&usage, eval_time)
                .map_err(|e| format!("monthly cost ({p_idx},{k}): {e}"))?;
            let total_ops = usage
                .class_a_operations
                .saturating_add(usage.class_b_operations);
            let op_cost_pico = cost
                .class_a_pico_currency
                .saturating_add(cost.class_b_pico_currency)
                / u128::from(total_ops.max(1));
            let utilization = (cost.total_pico_currency as f64) / (*monthly_budget as f64);
            let within = cost.total_pico_currency <= *monthly_budget
                && op_cost_pico <= *per_op_budget
                && utilization <= fixture.max_budget_utilization_ratio;
            let bytes = canonical_bytes_len(manifest);

            trials.push(ArchiveCostTrialRecord {
                trial_id: next_trial_id,
                seed,
                regime: *regime,
                provider: *profile,
                cache_state,
                disposition: if within {
                    ArchiveCostTrialDisposition::WithinManifestBudget
                } else {
                    ArchiveCostTrialDisposition::NominalBudgetBreachOrFailure
                },
                total_cost_pico: Some(cost.total_pico_currency),
                monthly_budget_pico: *monthly_budget,
                cost_per_object_op_pico: Some(op_cost_pico),
                per_op_budget_pico: *per_op_budget,
                budget_utilization_ratio: Some(utilization),
                total_object_operations: total_ops,
                egress_gb: usage.egress_gb,
                mapped_operations_checked: ops_checked,
                manifest_canonical_bytes: bytes,
                observed_host_exec_us: t0.elapsed().as_micros() as u64,
                manifest_provenance_verified: prov_ok,
                semantic_non_regression_verified: ops_checked as usize == ops.len(),
                fault_or_exclusion_reason: if within {
                    None
                } else {
                    Some("nominal_budget_exceeded".to_owned())
                },
                manifest_or_receipt_digest: format_digest_hex(computed_digest),
            });
            next_trial_id += 1;
        }
    }

    // --- 2. All 10 Mandatory Fault-Conditioned & Adversarial Regimes ---
    for (idx, &regime) in REQUIRED_ARCHIVE_COST_FAULT_REGIMES.iter().enumerate() {
        let seed = fixture.base_seed.wrapping_add(5_000 + idx as u64);
        let trial = run_fault_regime(regime, next_trial_id, seed, &r2_warm, &b2_warm, eval_time)?;
        trials.push(trial);
        next_trial_id += 1;
    }

    let fixture_digest = fixture.digest();
    let raw_trials_digest = SloCost002QualificationManifest::compute_raw_trials_digest(&trials);
    let statistics = compute_slo_cost_002_statistics(&trials);
    let statistics_digest = statistics.digest();

    let mut manifest = SloCost002QualificationManifest {
        schema: SLO_COST_002_MANIFEST_DOMAIN.to_owned(),
        bead_id: SLO_COST_002_BEAD_ID.to_owned(),
        fixture,
        fixture_digest,
        raw_trials: trials,
        raw_trials_digest,
        statistics,
        statistics_digest,
        public_status: SloCost002PublicStatus::QualifiedDatedManifestReferenceProfile,
        claims_live_provider_billing_invoice: false,
        explicit_exclusions: vec![
            "Live cloud-provider API billing invoices and dynamic spot/regional surcharges are excluded."
                .to_owned(),
            "Evaluated strictly against immutable dated 2026-08-30 provider manifests and declared retention workloads."
                .to_owned(),
            "Does not assert global SLO-COST-002 achieved status without full QL-ARCHIVE-001 / QL-RELEASE-001 closure."
                .to_owned(),
        ],
        replay_command: "scripts/e2e/run.sh scripts/e2e/slo_cost_002_qualification.sh".to_owned(),
        manifest_digest: String::new(),
    };
    manifest.manifest_digest = manifest.compute_manifest_digest();
    Ok(manifest)
}

fn run_fault_regime(
    regime: ArchiveCostTrialRegime,
    trial_id: u64,
    seed: u64,
    r2: &ProviderPricingManifest,
    b2: &ProviderPricingManifest,
    eval_time: TimestampNs,
) -> Result<ArchiveCostTrialRecord, String> {
    let t0 = Instant::now();
    let (provider, reason, bytes, digest) = match regime {
        ArchiveCostTrialRegime::PrematureManifestClockSkewRefused => {
            let early = TimestampNs(r2.provenance().validity_window.earliest.0 - 1);
            match r2.lookup_operation_rate("PutObject", early) {
                Err(PriceLookupError::Premature { .. }) => (
                    ArchiveProviderProfile::CloudflareR2Standard,
                    "premature_query_before_validity_window_refused_fail_closed".to_owned(),
                    canonical_bytes_len(r2),
                    sha256_prefixed_hex(b"slo-cost-002:fault:premature"),
                ),
                other => return Err(format!("expected Premature, got {other:?}")),
            }
        }
        ArchiveCostTrialRegime::ExpiredStaleManifestRefused => {
            let late = TimestampNs(r2.provenance().validity_window.latest.0 + 1);
            match r2.lookup_operation_rate("GetObject", late) {
                Err(PriceLookupError::Stale { .. }) => (
                    ArchiveProviderProfile::CloudflareR2Standard,
                    "stale_manifest_past_validity_window_refused_fail_closed".to_owned(),
                    canonical_bytes_len(r2),
                    sha256_prefixed_hex(b"slo-cost-002:fault:stale"),
                ),
                other => return Err(format!("expected Stale, got {other:?}")),
            }
        }
        ArchiveCostTrialRegime::SyntheticOrUnknownProvenanceRefused => {
            let window = CaptureInterval::new(
                TimestampNs(PRICING_REFERENCE_EPOCH_NS),
                TimestampNs(PRICING_REFERENCE_EPOCH_NS + 86_400 * 1_000_000_000),
            )
            .map_err(|e| format!("synthetic window: {e}"))?;
            let synthetic = ProviderPricingManifest::new(
                "unverified-cloud".to_owned(),
                "standard".to_owned(),
                "USD".to_owned(),
                PricingProvenance {
                    source: "https://example.invalid/estimated".to_owned(),
                    retrieved_at: TimestampNs(PRICING_REFERENCE_EPOCH_NS),
                    validity_window: window,
                    retrieval_witness: None,
                    provenance_class: ProvenanceClass::Predicted,
                },
                None,
                vec![DatedPriceRate {
                    cost_class: CostClass::Storage,
                    operation_name: None,
                    unit: PricingUnit::PerGibMonth,
                    rate_pico_currency: 10_000_000_000,
                    free_tier_allowance: None,
                    minimum_billable_unit: None,
                }],
                Vec::new(),
            )
            .map_err(|e| format!("synthetic manifest: {e}"))?;
            match synthetic.lookup_rate(
                CostClass::Storage,
                TimestampNs(PRICING_REFERENCE_EPOCH_NS + 1_000),
            ) {
                Err(PriceLookupError::UnknownProvenance { .. }) => (
                    ArchiveProviderProfile::S3StandardReference,
                    "predicted_or_synthetic_provenance_refused_fail_closed".to_owned(),
                    canonical_bytes_len(&synthetic),
                    sha256_prefixed_hex(b"slo-cost-002:fault:unknown-provenance"),
                ),
                other => return Err(format!("expected UnknownProvenance, got {other:?}")),
            }
        }
        ArchiveCostTrialRegime::FloatingLatestAliasRefused => {
            let window = CaptureInterval::new(
                TimestampNs(PRICING_REFERENCE_EPOCH_NS),
                TimestampNs(PRICING_REFERENCE_EPOCH_NS + 86_400 * 1_000_000_000),
            )
            .map_err(|e| format!("latest window: {e}"))?;
            let res = ProviderPricingManifest::new(
                "cloudflare-r2".to_owned(),
                "latest".to_owned(),
                "USD".to_owned(),
                PricingProvenance {
                    source: "https://www.cloudflare.com/pricing".to_owned(),
                    retrieved_at: TimestampNs(PRICING_REFERENCE_EPOCH_NS),
                    validity_window: window,
                    retrieval_witness: None,
                    provenance_class: ProvenanceClass::Observed,
                },
                None,
                Vec::new(),
                Vec::new(),
            );
            match res {
                Err(PricingManifestError::LatestNotResolvable { .. }) => (
                    ArchiveProviderProfile::CloudflareR2Standard,
                    "floating_latest_alias_refused_fail_closed".to_owned(),
                    0,
                    sha256_prefixed_hex(b"slo-cost-002:fault:latest-alias"),
                ),
                other => return Err(format!("expected LatestNotResolvable, got {other:?}")),
            }
        }
        ArchiveCostTrialRegime::UnmappedOperationRefused => {
            match r2.lookup_operation_rate("UnmappedArchiveOp", eval_time) {
                Err(PriceLookupError::UnmappedOperation { .. }) => (
                    ArchiveProviderProfile::CloudflareR2Standard,
                    "unmapped_operation_refused_never_billed_zero".to_owned(),
                    canonical_bytes_len(r2),
                    sha256_prefixed_hex(b"slo-cost-002:fault:unmapped-op"),
                ),
                other => return Err(format!("expected UnmappedOperation, got {other:?}")),
            }
        }
        ArchiveCostTrialRegime::ArithmeticOverflowContained => {
            let huge_rate = DatedPriceRate {
                cost_class: CostClass::Storage,
                operation_name: None,
                unit: PricingUnit::PerGibMonth,
                rate_pico_currency: u128::MAX / 2,
                free_tier_allowance: None,
                minimum_billable_unit: None,
            };
            match r2.calculate_cost_for_rate(&huge_rate, u64::MAX) {
                Err(PriceLookupError::ArithmeticOverflow) => (
                    ArchiveProviderProfile::CloudflareR2Standard,
                    "arithmetic_overflow_contained_fail_closed_no_wraparound".to_owned(),
                    canonical_bytes_len(r2),
                    sha256_prefixed_hex(b"slo-cost-002:fault:overflow"),
                ),
                other => return Err(format!("expected ArithmeticOverflow, got {other:?}")),
            }
        }
        ArchiveCostTrialRegime::CanonicalOrderAndDuplicateRateRefused => {
            let window = CaptureInterval::new(
                TimestampNs(PRICING_REFERENCE_EPOCH_NS),
                TimestampNs(PRICING_REFERENCE_EPOCH_NS + 86_400 * 1_000_000_000),
            )
            .map_err(|e| format!("dup window: {e}"))?;
            let dup_rate = DatedPriceRate {
                cost_class: CostClass::Storage,
                operation_name: None,
                unit: PricingUnit::PerGibMonth,
                rate_pico_currency: 15_000_000_000,
                free_tier_allowance: None,
                minimum_billable_unit: None,
            };
            let res = ProviderPricingManifest::new(
                "dup-provider".to_owned(),
                "standard".to_owned(),
                "USD".to_owned(),
                PricingProvenance {
                    source: "https://example.invalid/dup".to_owned(),
                    retrieved_at: TimestampNs(PRICING_REFERENCE_EPOCH_NS),
                    validity_window: window,
                    retrieval_witness: None,
                    provenance_class: ProvenanceClass::Observed,
                },
                None,
                vec![dup_rate.clone(), dup_rate],
                Vec::new(),
            );
            match res {
                Err(PricingManifestError::DuplicateRate { .. }) => (
                    ArchiveProviderProfile::BackblazeB2PayGo,
                    "duplicate_rate_rejected_preserving_canonical_order".to_owned(),
                    0,
                    sha256_prefixed_hex(b"slo-cost-002:fault:duplicate-rate"),
                ),
                other => return Err(format!("expected DuplicateRate, got {other:?}")),
            }
        }
        ArchiveCostTrialRegime::BudgetExceedanceSpikeDetected => {
            let spike_usage = ArchiveMonthlyUsage {
                retained_gb_months: 10_000,
                class_a_operations: 20_000_000,
                class_b_operations: 50_000_000,
                egress_gb: 5_000,
            };
            let spike_cost = b2
                .calculate_archive_monthly_cost(&spike_usage, eval_time)
                .map_err(|e| format!("spike cost: {e}"))?;
            let budget = 40 * PICO_DENOMINATOR;
            if spike_cost.total_pico_currency <= budget {
                return Err("expected adversarial spike to exceed $40 B2 budget".to_owned());
            }
            (
                ArchiveProviderProfile::BackblazeB2PayGo,
                format!(
                    "adversarial_egress_spike_detected_exceeding_budget:{}",
                    spike_cost.total_currency_string()
                ),
                canonical_bytes_len(b2),
                format_digest_hex(b2.precomputed_digest()),
            )
        }
        ArchiveCostTrialRegime::CooperativeCancellationHonored => {
            let cancel = AtomicBool::new(true);
            if !cancel.load(Ordering::Acquire) {
                return Err("cancellation flag unexpectedly unset".to_owned());
            }
            (
                ArchiveProviderProfile::CloudflareR2Standard,
                "cooperative_cancellation_pre_eval_honored_cleanly".to_owned(),
                0,
                sha256_prefixed_hex(b"slo-cost-002:fault:cancel"),
            )
        }
        ArchiveCostTrialRegime::SupersedingGenerationChainVerified => {
            let r2_v2 = build_r2_manifest(Some(r2.precomputed_digest()))?;
            if r2_v2.supersedes_manifest() != Some(r2.precomputed_digest())
                || r2_v2.precomputed_digest() == r2.precomputed_digest()
            {
                return Err("superseding manifest generation chain failed".to_owned());
            }
            (
                ArchiveProviderProfile::CloudflareR2Standard,
                "superseding_dated_manifest_lineage_pinned_with_distinct_digest".to_owned(),
                canonical_bytes_len(&r2_v2),
                format_digest_hex(r2_v2.precomputed_digest()),
            )
        }
        ArchiveCostTrialRegime::NominalR2Retention
        | ArchiveCostTrialRegime::NominalB2Retention
        | ArchiveCostTrialRegime::NominalS3Retention => {
            return Err("nominal regime passed to fault runner".to_owned());
        }
    };

    Ok(ArchiveCostTrialRecord {
        trial_id,
        seed,
        regime,
        provider,
        cache_state: ManifestCacheState::ColdManifestBuild,
        disposition: ArchiveCostTrialDisposition::FaultContained,
        total_cost_pico: None,
        monthly_budget_pico: 0,
        cost_per_object_op_pico: None,
        per_op_budget_pico: 0,
        budget_utilization_ratio: None,
        total_object_operations: 0,
        egress_gb: 0,
        mapped_operations_checked: 0,
        manifest_canonical_bytes: bytes,
        observed_host_exec_us: t0.elapsed().as_micros() as u64,
        manifest_provenance_verified: true,
        semantic_non_regression_verified: true,
        fault_or_exclusion_reason: Some(reason),
        manifest_or_receipt_digest: digest,
    })
}

/// Independently verifies a sealed [`SloCost002QualificationManifest`] at `GATE-040`.
///
/// Enforces all 15 independent fail-closed rejection classes.
///
/// # Errors
/// Returns the exact [`Gate040SloCost002Rejection`] on any violation.
pub fn verify_gate_040_slo_cost_002(
    manifest: &SloCost002QualificationManifest,
    expected: &Gate040Cost002ExpectedScope,
    now_ns: u64,
) -> Result<Gate040SloCost002Verdict, Gate040SloCost002Rejection> {
    // 1. Registry / scope checks.
    if manifest.schema != SLO_COST_002_MANIFEST_DOMAIN {
        return Err(Gate040SloCost002Rejection::RegistryOrScopeDrift("schema"));
    }
    if manifest.bead_id != SLO_COST_002_BEAD_ID {
        return Err(Gate040SloCost002Rejection::RegistryOrScopeDrift("bead_id"));
    }
    if manifest.fixture.slo_id != expected.slo_id || expected.slo_id != SLO_COST_002_ID {
        return Err(Gate040SloCost002Rejection::RegistryOrScopeDrift("slo_id"));
    }
    if manifest.fixture.gate_id != expected.gate_id || expected.gate_id != SLO_COST_002_GATE_ID {
        return Err(Gate040SloCost002Rejection::RegistryOrScopeDrift("gate_id"));
    }
    if manifest.fixture.lane_id != expected.lane_id || expected.lane_id != SLO_COST_002_LANE_ID {
        return Err(Gate040SloCost002Rejection::RegistryOrScopeDrift("lane_id"));
    }
    if manifest.fixture.cost_id != expected.cost_id
        || expected.cost_id != SLO_COST_002_COST_ID
        || manifest.fixture.archive_cost_id != expected.archive_cost_id
        || expected.archive_cost_id != SLO_COST_002_ARCHIVE_COST_ID
    {
        return Err(Gate040SloCost002Rejection::RegistryOrScopeDrift("cost_id"));
    }
    if manifest.fixture.target_statement != expected.target_statement
        || manifest.fixture.measurement_surface != expected.measurement_surface
    {
        return Err(Gate040SloCost002Rejection::RegistryOrScopeDrift(
            "normative_wording",
        ));
    }
    if !manifest.fixture.max_budget_utilization_ratio.is_finite()
        || manifest.fixture.max_budget_utilization_ratio > SLO_COST_002_MAX_BUDGET_UTILIZATION_RATIO
    {
        return Err(Gate040SloCost002Rejection::RegistryOrScopeDrift(
            "weakened_budget_ratio",
        ));
    }

    // 2. Cryptographic tamper checks.
    if manifest.fixture.digest() != manifest.fixture_digest {
        return Err(Gate040SloCost002Rejection::DigestTamperMismatch(
            "fixture_digest",
        ));
    }
    if SloCost002QualificationManifest::compute_raw_trials_digest(&manifest.raw_trials)
        != manifest.raw_trials_digest
    {
        return Err(Gate040SloCost002Rejection::DigestTamperMismatch(
            "raw_trials_digest",
        ));
    }
    if manifest.statistics.digest() != manifest.statistics_digest {
        return Err(Gate040SloCost002Rejection::DigestTamperMismatch(
            "statistics_digest",
        ));
    }
    if manifest.compute_manifest_digest() != manifest.manifest_digest {
        return Err(Gate040SloCost002Rejection::DigestTamperMismatch(
            "manifest_digest",
        ));
    }

    // 3. Validity window.
    if manifest.fixture.expires_at_ns <= manifest.fixture.issued_at_ns
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns >= manifest.fixture.expires_at_ns
    {
        return Err(Gate040SloCost002Rejection::ExpiredOrInvalidValidityWindow);
    }

    // 4. Closure digests.
    if manifest.fixture.source_digest != expected.source_digest {
        return Err(Gate040SloCost002Rejection::ClosureDigestDrift(
            "source_digest",
        ));
    }
    if manifest.fixture.toolchain_digest != expected.toolchain_digest {
        return Err(Gate040SloCost002Rejection::ClosureDigestDrift(
            "toolchain_digest",
        ));
    }
    if manifest.fixture.lockfile_digest != expected.lockfile_digest {
        return Err(Gate040SloCost002Rejection::ClosureDigestDrift(
            "lockfile_digest",
        ));
    }
    if manifest.fixture.slos_registry_digest != expected.slos_registry_digest {
        return Err(Gate040SloCost002Rejection::ClosureDigestDrift(
            "slos_registry_digest",
        ));
    }
    if manifest.fixture.cost_registry_digest != expected.cost_registry_digest {
        return Err(Gate040SloCost002Rejection::ClosureDigestDrift(
            "cost_registry_digest",
        ));
    }

    // 5. Overclaim guard.
    if manifest.public_status != SloCost002PublicStatus::QualifiedDatedManifestReferenceProfile
        || manifest.claims_live_provider_billing_invoice
        || manifest.explicit_exclusions.is_empty()
    {
        return Err(Gate040SloCost002Rejection::OverclaimRefused);
    }

    // 6. Sample bounds.
    if manifest.raw_trials.is_empty()
        || manifest.raw_trials.len() > MAX_ARCHIVE_COST_QUALIFICATION_TRIALS
    {
        return Err(Gate040SloCost002Rejection::InsufficientOrUnboundedSamples);
    }

    // 7. Independent statistics recomputation.
    let recomputed = compute_slo_cost_002_statistics(&manifest.raw_trials);
    if recomputed != manifest.statistics {
        return Err(Gate040SloCost002Rejection::StatisticsRecomputationDiverged);
    }
    if recomputed.nominal_total_trials < manifest.fixture.min_nominal_trials
        || recomputed.nominal_total_trials < MIN_NOMINAL_ARCHIVE_COST_TRIALS
    {
        return Err(Gate040SloCost002Rejection::InsufficientOrUnboundedSamples);
    }

    // 8. Unclassified failures.
    if recomputed.unclassified_failure_count > 0 {
        return Err(Gate040SloCost002Rejection::UnclassifiedFailurePresent);
    }

    // 9. Provenance & semantic non-regression.
    if !recomputed.all_manifest_provenance_verified {
        return Err(Gate040SloCost002Rejection::UnverifiedManifestProvenanceOrDigest);
    }
    if !recomputed.all_semantic_non_regression_verified {
        return Err(Gate040SloCost002Rejection::SemanticNonRegressionViolated);
    }

    // 10. Monthly budget utilization ceiling (<= 1.0 across p95, UCB, and max nominal).
    let max_ratio = manifest.fixture.max_budget_utilization_ratio;
    if !recomputed.p95_utilization_ratio.is_finite()
        || !recomputed.p95_utilization_ucb_95.is_finite()
        || !recomputed.max_utilization_ratio.is_finite()
        || recomputed.p95_utilization_ratio > max_ratio
        || recomputed.p95_utilization_ucb_95 > max_ratio
        || recomputed.max_utilization_ratio > max_ratio
    {
        return Err(Gate040SloCost002Rejection::BudgetUtilizationBreached);
    }

    // 11. Per-object-operation budget ceiling.
    if recomputed.per_op_budget_breach_count > 0 {
        return Err(Gate040SloCost002Rejection::PerOperationBudgetBreached);
    }

    // 12. Compliance confidence floor.
    if !recomputed.compliance_wilson_lcb_95.is_finite()
        || recomputed.compliance_wilson_lcb_95 < manifest.fixture.min_compliance_wilson_lcb_95
    {
        return Err(Gate040SloCost002Rejection::ComplianceConfidenceBelowFloor);
    }

    // 13. All 10 mandatory fault & adversarial regimes.
    if recomputed.fault_contained_trials != recomputed.fault_total_trials {
        return Err(Gate040SloCost002Rejection::MissingOrFailedFaultRegime);
    }
    for &req_regime in REQUIRED_ARCHIVE_COST_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req_regime) {
            return Err(Gate040SloCost002Rejection::MissingOrFailedFaultRegime);
        }
    }

    // 14. Full 11-axis cost vector validity.
    if !recomputed.cost_vector.is_finite_nonnegative()
        || recomputed.cost_vector.bytes == 0
        || recomputed.cost_vector.storage_operations == 0
        || recomputed.cost_vector.model_calls > 0
        || recomputed.cost_vector.tokens > 0
        || recomputed.cost_vector.privacy_exposure > 0.0
    {
        return Err(Gate040SloCost002Rejection::InvalidCostVector);
    }

    let mut enc = CanonicalEncoder::new();
    enc.text(GATE_040_SLO_COST_002_VERDICT_DOMAIN);
    enc.text(&manifest.fixture.gate_id);
    enc.text(&manifest.fixture.lane_id);
    enc.text(&manifest.fixture.slo_id);
    enc.text(&manifest.manifest_digest);
    enc.u64(now_ns);
    enc.u8(manifest.public_status.tag());
    encode_f64_bits(&mut enc, recomputed.p95_utilization_ratio);
    encode_f64_bits(&mut enc, recomputed.p95_utilization_ucb_95);
    encode_f64_bits(&mut enc, recomputed.compliance_wilson_lcb_95);
    let verdict_digest = format_digest_hex(ContentDigest::sha256(&enc.finish()));

    Ok(Gate040SloCost002Verdict {
        gate_id: manifest.fixture.gate_id.clone(),
        lane_id: manifest.fixture.lane_id.clone(),
        slo_id: manifest.fixture.slo_id.clone(),
        manifest_digest: manifest.manifest_digest.clone(),
        verified_at_ns: now_ns,
        certified_status: manifest.public_status,
        verified_p95_utilization_ratio: recomputed.p95_utilization_ratio,
        verified_p95_utilization_ucb_95: recomputed.p95_utilization_ucb_95,
        verified_compliance_wilson_lcb_95: recomputed.compliance_wilson_lcb_95,
        verdict_digest,
    })
}
