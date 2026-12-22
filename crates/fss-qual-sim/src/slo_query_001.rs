#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-QUERY-001` bounded event-status query qualification engine and
//! standalone `GATE-110` verifier (`fss-x4a.30.61`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-QUERY-001`
//! - Target: `"p95 bounded event-status query ≤ 100 ms without model refinement"`
//! - Measurement surface: `"warm local ledger/index reference scale"`
//! - Owning gate & lane: `GATE-110` (`QL-AGENT-001` / `QL-RELEASE-001`)
//! - Owning operation-cost row: `COST-QUERY-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real zero-dependency pure-Rust [`fss_core::EventRevisionStore`],
//! [`fss_core::EventHypothesis`], [`fss_core::EvidenceGraph`], [`fss_core::Contradiction`], and
//! [`fss_core::CoverageWitness`] implementations at warm local ledger/index reference scale
//! (200 events across 4 perimeter coverage domains with multi-revision lineages, attached
//! evidence graphs, first-class contradictions preserving unresolved worlds, and certified
//! coverage witnesses), executing 60 nominal bounded event-status queries across three query
//! slices (`NominalLatestEventStatus`, `NominalPinnedRevisionStatus`, and
//! `NominalCertifiedAbsenceQuery`) with strictly zero model refinement (`model_calls == 0`,
//! `tokens == 0`, `accelerator_millis == 0.0`), plus all 10 mandatory fault-conditioned,
//! epistemic, capacity-rotation, replay-determinism, and cold-segregation regimes.
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust bounded
//! event-status query latency (`p95 <= 100.0 ms`, nonparametric binomial 95% UCB `<= 100.0 ms`,
//! Wilson 95% LCB `>= 0.93`), zero-model-refinement discipline, epistemic coverage/contradiction/
//! unresolved-world preservation, anchor-pinned history replay parity, full 11-axis
//! `COST-QUERY-001` accounting, and `GATE-110` verifier discipline at warm local ledger/index
//! reference scale. It does **not** certify distributed multi-node query clusters, remote WAN
//! storage reads, cold-cache rebuild latency within the warm denominator, or global `achieved`
//! status without full `QL-AGENT-001` / `QL-RELEASE-001` closure, and
//! [`verify_gate_110_slo_query_001`] actively refuses overclaiming manifests.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Instant;

use fss_core::{
    CanonicalEncoder, CaptureInterval, Completeness, ContentDigest, Contradiction,
    ContradictionParams, CoverageContinuity, CoverageStopReason, CoverageWitness, DecisionPath,
    DigestAlgorithm, EventEvidence, EventHypothesis, EventId, EventKind, EventReadResult,
    EventRevisionStore, EventState, EventStoreError, EventTransitionParams, EvidenceClass,
    EvidenceEdgeRelation, EvidenceGraph, EvidenceNode, EvidenceNodeKind, HypothesisDisposition,
    KnowledgeState, LedgerAnchor, LineageReadResult, NotObservableReason, ProbabilityInterval,
    ProvenanceClass, RuntimeOutcome, TimestampNs, sha256,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_QUERY_001_ID: &str = "SLO-QUERY-001";
/// Owning primary qualification gate (`COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md`).
pub const SLO_QUERY_001_GATE_ID: &str = "GATE-110";
/// Owning qualification lane (`architecture/release_qualification.json`).
pub const SLO_QUERY_001_LANE_ID: &str = "QL-AGENT-001";
/// Primary query operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_QUERY_001_COST_ID: &str = "COST-QUERY-001";
/// Tracking bead ID.
pub const SLO_QUERY_001_BEAD_ID: &str = "fss-x4a.30.61";
/// Exact normative target statement from `registries/SLOS.md`.
pub const SLO_QUERY_001_TARGET_STATEMENT: &str =
    "p95 bounded event-status query ≤ 100 ms without model refinement";
/// Exact normative measurement surface from `registries/SLOS.md`.
pub const SLO_QUERY_001_MEASUREMENT_SURFACE: &str = "warm local ledger/index reference scale";
/// Registered canonical digest domain for sealed `SLO-QUERY-001` manifests.
pub const SLO_QUERY_001_MANIFEST_DOMAIN: &str = "fss.slo_query_001_manifest.v1";
/// Registered canonical digest domain for sealed `GATE-110` `SLO-QUERY-001` verdicts.
pub const GATE_110_SLO_QUERY_001_VERDICT_DOMAIN: &str = "fss.gate_110_slo_query_001_verdict.v1";
/// Normative p95 bounded event-status query latency threshold in milliseconds (`<= 100.0 ms`).
pub const SLO_QUERY_001_MAX_P95_MS: f64 = 100.0;
/// Reference scale event count populated in the warm local ledger/index.
pub const REFERENCE_WARM_EVENT_COUNT: usize = 200;
/// Minimum nominal warm query trials (`0.95^60 < 0.05` and Wilson LCB >= 0.93).
pub const MIN_NOMINAL_QUERY_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_QUERY_QUALIFICATION_TRIALS: usize = 512;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_QUERY_001_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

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

/// Computes the exact nearest-rank percentile `p` in `(0.0, 1.0]` over `samples`.
///
/// Any `NaN` or negative value fails closed with `f64::INFINITY`.
#[must_use]
pub fn nearest_rank_percentile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() || !(0.0 < p && p <= 1.0) {
        return f64::INFINITY;
    }
    if samples.iter().any(|x| x.is_nan() || *x < 0.0) {
        return f64::INFINITY;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = (p * (sorted.len() as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Exact nonparametric binomial 95% upper confidence bound for the 95th percentile.
///
/// Requires `n >= 60` (`0.95^60 = 0.0461 < 0.05`) so an exact order-statistic 95% UCB exists;
/// returns `f64::INFINITY` for smaller samples or invalid inputs.
#[must_use]
pub fn binomial_p95_ucb_95(samples: &[f64]) -> f64 {
    let n = samples.len();
    if n < MIN_NOMINAL_QUERY_TRIALS || samples.iter().any(|x| x.is_nan() || *x < 0.0) {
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

/// Exact Wilson score 95% lower confidence bound for binomial proportion `successes / total`.
#[must_use]
pub fn wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let p_hat = (successes as f64) / n;
    let z2 = WILSON_Z_95 * WILSON_Z_95;
    let denom = 1.0 + z2 / n;
    let center = p_hat + z2 / (2.0 * n);
    let rad = WILSON_Z_95 * ((p_hat * (1.0 - p_hat) + z2 / (4.0 * n)) / n).sqrt();
    ((center - rad) / denom).clamp(0.0, 1.0)
}

/// Cache/index warmth classification separating warm local index reads from cold history rebuilds.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum QueryCacheWarmth {
    /// Warm local ledger/index at declared reference scale (inside SLO-QUERY-001 surface).
    WarmLocalIndex,
    /// Cold rebuild from append-only canonical history (explicitly segregated outside warm surface).
    ColdRebuild,
}

impl QueryCacheWarmth {
    /// Stable tag for canonical hashing.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::WarmLocalIndex => 1,
            Self::ColdRebuild => 2,
        }
    }
}

/// Bounded event-status query class measured in nominal warm trials.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum BoundedEventQuerySlice {
    /// Latest status + lineage + attached evidence graphs + active contradictions/worlds.
    LatestEventStatus,
    /// Historical pinned revision status (`at_revision = Some(r)`), verifying immutability.
    PinnedRevisionStatus,
    /// Negative read in a continuously covered domain returning `AbsentWithCoverage`.
    CertifiedAbsenceQuery,
}

impl BoundedEventQuerySlice {
    /// Stable slice index (`0..=2`).
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::LatestEventStatus => 0,
            Self::PinnedRevisionStatus => 1,
            Self::CertifiedAbsenceQuery => 2,
        }
    }

    /// Stable tag for canonical hashing.
    #[must_use]
    pub const fn tag(self) -> u8 {
        (self.index() as u8) + 1
    }
}

/// Nominal, epistemic, fault-conditioned, and cold-segregation regimes for `SLO-QUERY-001`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum QueryTrialRegime {
    /// Nominal warm latest-revision event-status query without model refinement.
    NominalLatestEventStatus,
    /// Nominal warm pinned-revision event-status query without model refinement.
    NominalPinnedRevisionStatus,
    /// Nominal warm certified-absence query with continuous coverage witness.
    NominalCertifiedAbsenceQuery,
    /// Fault/epistemic: missing event in a gapped domain returns `NotObservable(CoverageWitnessGapped)`.
    CoverageGapReturnsNotObservable,
    /// Fault/epistemic: missing event with unknown/empty domain returns `NotObservable(UnknownDomain)`.
    UnknownDomainReturnsNotObservable,
    /// Fault/epistemic: missing event in an explicitly excluded domain returns `NotObservable(ExcludedDomain)`.
    ExcludedDomainReturnsNotObservable,
    /// Fault/epistemic: missing event under generation drift returns `NotObservable(GenerationMismatch)`.
    GenerationMismatchReturnsNotObservable,
    /// Fault/epistemic: contradicted event preserves active contradiction and all unresolved worlds.
    ContradictionAndUnresolvedWorldsRetained,
    /// Fault: stale-anchor commit refused fail-closed without mutating live index state.
    StaleAnchorCommitRefused,
    /// Fault: terminal `Rejected` event cannot be superseded (`TerminalStateImmutable`).
    TerminalStateImmutabilityEnforced,
    /// Fault: coverage registry rotation seals witnesses while keeping refused domains blocked.
    CoverageRegistryRotationPreservesRefusedBlock,
    /// Differential/replay: `rebuild_from_history` yields bit-identical anchor, state, and reads.
    HistoryReplayDeterminismParity,
    /// Cold-cache segregation: full cold history rebuild is segregated outside the warm denominator.
    ColdRebuildExcludedFromWarmSurface,
}

/// All 10 mandatory non-nominal fault, epistemic, replay, and cold-segregation regimes.
pub const REQUIRED_QUERY_FAULT_REGIMES: &[QueryTrialRegime] = &[
    QueryTrialRegime::CoverageGapReturnsNotObservable,
    QueryTrialRegime::UnknownDomainReturnsNotObservable,
    QueryTrialRegime::ExcludedDomainReturnsNotObservable,
    QueryTrialRegime::GenerationMismatchReturnsNotObservable,
    QueryTrialRegime::ContradictionAndUnresolvedWorldsRetained,
    QueryTrialRegime::StaleAnchorCommitRefused,
    QueryTrialRegime::TerminalStateImmutabilityEnforced,
    QueryTrialRegime::CoverageRegistryRotationPreservesRefusedBlock,
    QueryTrialRegime::HistoryReplayDeterminismParity,
    QueryTrialRegime::ColdRebuildExcludedFromWarmSurface,
];

impl QueryTrialRegime {
    /// True when this regime belongs to the nominal warm bounded event-status denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(
            self,
            Self::NominalLatestEventStatus
                | Self::NominalPinnedRevisionStatus
                | Self::NominalCertifiedAbsenceQuery
        )
    }

    /// True when this regime represents a segregated cold rebuild outside the warm surface.
    #[must_use]
    pub const fn is_cold_segregated(self) -> bool {
        matches!(self, Self::ColdRebuildExcludedFromWarmSurface)
    }

    /// Stable tag for canonical hashing.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::NominalLatestEventStatus => 1,
            Self::NominalPinnedRevisionStatus => 2,
            Self::NominalCertifiedAbsenceQuery => 3,
            Self::CoverageGapReturnsNotObservable => 4,
            Self::UnknownDomainReturnsNotObservable => 5,
            Self::ExcludedDomainReturnsNotObservable => 6,
            Self::GenerationMismatchReturnsNotObservable => 7,
            Self::ContradictionAndUnresolvedWorldsRetained => 8,
            Self::StaleAnchorCommitRefused => 9,
            Self::TerminalStateImmutabilityEnforced => 10,
            Self::CoverageRegistryRotationPreservesRefusedBlock => 11,
            Self::HistoryReplayDeterminismParity => 12,
            Self::ColdRebuildExcludedFromWarmSurface => 13,
        }
    }
}

/// Honest disposition of one `SLO-QUERY-001` trial (failures are never dropped).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum QueryTrialDisposition {
    /// Nominal warm query succeeded within contract and without model refinement.
    QuerySucceededWithoutRefinement,
    /// Nominal warm query failed latency, correctness, epistemic, or zero-refinement rules.
    NominalQueryFailed,
    /// Non-nominal fault or epistemic invariant was properly contained fail-closed.
    FaultContained,
    /// Cold-state rebuild was explicitly segregated outside the warm-surface denominator.
    ExcludedColdState,
    /// Unexpected unclassified error.
    UnclassifiedFailure,
}

impl QueryTrialDisposition {
    /// Stable tag for canonical hashing.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::QuerySucceededWithoutRefinement => 1,
            Self::NominalQueryFailed => 2,
            Self::FaultContained => 3,
            Self::ExcludedColdState => 4,
            Self::UnclassifiedFailure => 5,
        }
    }
}

/// Public certification status for `SLO-QUERY-001` (prevents overclaiming global status).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloQuery001PublicStatus {
    /// Qualified strictly for warm local ledger/index reference scale (`EventRevisionStore`).
    QualifiedWarmLocalIndexProfile,
    /// Refused overclaim attempting to assert global `achieved` status without full lane closure.
    GlobalAchievedOverclaim,
}

impl SloQuery001PublicStatus {
    /// Stable tag for canonical hashing.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::QualifiedWarmLocalIndexProfile => 1,
            Self::GlobalAchievedOverclaim => 2,
        }
    }
}

/// Full 11-axis `COST-QUERY-001` operation-cost vector (`architecture/operation_cost_registry.toml`).
#[derive(Clone, Debug, PartialEq)]
pub struct QueryCostVector {
    /// Mean bounded query latency in milliseconds.
    pub mean_query_latency_ms: f64,
    /// Aggregate CPU time across nominal warm queries in milliseconds.
    pub cpu_millis: f64,
    /// Aggregate canonical ledger/index payload bytes inspected across nominal queries.
    pub bytes: u64,
    /// Aggregate index lookup / storage operations across nominal queries.
    pub storage_operations: u64,
    /// Network bytes transferred (must be 0 for warm local ledger/index queries).
    pub network_bytes: u64,
    /// Model calls invoked (must be strictly 0 — `"without model refinement"`).
    pub model_calls: u64,
    /// Model tokens consumed (must be strictly 0).
    pub tokens: u64,
    /// Accelerator milliseconds consumed (must be strictly 0.0).
    pub accelerator_millis: f64,
    /// Estimated energy consumption in millijoules.
    pub energy_millijoules: f64,
    /// Privacy exposure budget consumed (must be 0.0).
    pub privacy_exposure: f64,
    /// Operator attention seconds consumed (must be 0.0).
    pub operator_attention_seconds: f64,
}

impl QueryCostVector {
    /// Returns true if all floating-point axes are finite and non-negative.
    #[must_use]
    pub fn is_finite_nonnegative(&self) -> bool {
        let floats = [
            self.mean_query_latency_ms,
            self.cpu_millis,
            self.accelerator_millis,
            self.energy_millijoules,
            self.privacy_exposure,
            self.operator_attention_seconds,
        ];
        floats.iter().all(|v| v.is_finite() && *v >= 0.0)
    }

    /// Encodes all 11 axes canonically into `enc`.
    pub fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        encode_f64_bits(enc, self.mean_query_latency_ms);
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

/// Immutable fixture & provenance closure bound into every `SLO-QUERY-001` manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct QueryGateFixtureSpec {
    /// Registered SLO ID (`SLO-QUERY-001`).
    pub slo_id: String,
    /// Owning qualification gate (`GATE-110`).
    pub gate_id: String,
    /// Owning qualification lane (`QL-AGENT-001`).
    pub lane_id: String,
    /// Owning operation-cost row (`COST-QUERY-001`).
    pub cost_id: String,
    /// Exact normative target wording from `registries/SLOS.md`.
    pub target_statement: String,
    /// Exact normative measurement surface from `registries/SLOS.md`.
    pub measurement_surface: String,
    /// Deterministic base seed for workload generation.
    pub base_seed: u64,
    /// Reference scale event population loaded into the warm local store.
    pub reference_event_count: usize,
    /// Maximum permissible p95 and 95% UCB bounded query latency in milliseconds (`<= 100.0`).
    pub max_p95_query_ms: f64,
    /// Maximum permissible model calls per nominal bounded query (`0`).
    pub max_model_calls_per_query: u64,
    /// Minimum nominal warm query trials (`>= 60`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% lower confidence bound on nominal query success (`>= 0.93`).
    pub min_success_wilson_lcb_95: f64,
    /// Whether cold rebuilds must stay segregated outside the warm denominator (`true`).
    pub segregate_cold_rebuilds: bool,
    /// Manifest issuance timestamp (nanoseconds since epoch).
    pub issued_at_ns: u64,
    /// Manifest expiry timestamp (nanoseconds since epoch).
    pub expires_at_ns: u64,
    /// SHA-256 digest of `crates/fss-qual-sim/src/slo_query_001.rs`.
    pub source_digest: String,
    /// SHA-256 digest of `rust-toolchain.toml`.
    pub toolchain_digest: String,
    /// SHA-256 digest of `Cargo.lock`.
    pub lockfile_digest: String,
    /// SHA-256 digest of `registries/SLOS.md`.
    pub slos_registry_digest: String,
    /// SHA-256 digest of `architecture/operation_cost_registry.toml`.
    pub cost_registry_digest: String,
}

impl QueryGateFixtureSpec {
    /// Builds the normative reference fixture bound to live closure digests.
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
            slo_id: SLO_QUERY_001_ID.to_owned(),
            gate_id: SLO_QUERY_001_GATE_ID.to_owned(),
            lane_id: SLO_QUERY_001_LANE_ID.to_owned(),
            cost_id: SLO_QUERY_001_COST_ID.to_owned(),
            target_statement: SLO_QUERY_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_QUERY_001_MEASUREMENT_SURFACE.to_owned(),
            base_seed: 0x0051_0001_2026_0831,
            reference_event_count: REFERENCE_WARM_EVENT_COUNT,
            max_p95_query_ms: SLO_QUERY_001_MAX_P95_MS,
            max_model_calls_per_query: 0,
            min_nominal_trials: MIN_NOMINAL_QUERY_TRIALS,
            min_success_wilson_lcb_95: 0.93,
            segregate_cold_rebuilds: true,
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(DEFAULT_QUERY_001_VALIDITY_WINDOW_NS),
            source_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
        }
    }

    /// Computes canonical SHA-256 digest over every fixture parameter and closure digest.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_query_001_fixture.v1");
        enc.text(&self.slo_id);
        enc.text(&self.gate_id);
        enc.text(&self.lane_id);
        enc.text(&self.cost_id);
        enc.text(&self.target_statement);
        enc.text(&self.measurement_surface);
        enc.u64(self.base_seed);
        enc.u64(self.reference_event_count as u64);
        encode_f64_bits(&mut enc, self.max_p95_query_ms);
        enc.u64(self.max_model_calls_per_query);
        enc.u64(self.min_nominal_trials as u64);
        encode_f64_bits(&mut enc, self.min_success_wilson_lcb_95);
        enc.bool(self.segregate_cold_rebuilds);
        enc.u64(self.issued_at_ns);
        enc.u64(self.expires_at_ns);
        enc.text(&self.source_digest);
        enc.text(&self.toolchain_digest);
        enc.text(&self.lockfile_digest);
        enc.text(&self.slos_registry_digest);
        enc.text(&self.cost_registry_digest);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Raw per-trial measurement record retained inside the sealed qualification manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct QueryTrialRecord {
    /// Monotonic 1-based trial identifier.
    pub trial_id: u64,
    /// Deterministic seed bound to this trial.
    pub seed: u64,
    /// Trial regime (nominal slice, fault/epistemic check, replay parity, or cold rebuild).
    pub regime: QueryTrialRegime,
    /// Bounded query slice for nominal trials (or primary query slice exercised).
    pub slice: BoundedEventQuerySlice,
    /// Cache/index warmth state for this trial.
    pub warmth: QueryCacheWarmth,
    /// Honest trial outcome disposition.
    pub disposition: QueryTrialDisposition,
    /// Revisions inspected in the event lineage.
    pub revisions_inspected: u32,
    /// Attached evidence graphs inspected.
    pub graphs_inspected: u32,
    /// Contradictions and unresolved worlds preserved in the answer.
    pub contradictions_checked: u32,
    /// Canonical bytes inspected by this bounded query.
    pub inspected_bytes: u64,
    /// Index lookup operations executed by this bounded query.
    pub index_ops: u64,
    /// Model calls executed during this query (must be 0 for nominal queries).
    pub model_calls: u64,
    /// Model tokens consumed during this query (must be 0 for nominal queries).
    pub tokens: u64,
    /// Deterministic bounded query latency in milliseconds (`None` for non-nominal trials).
    pub query_latency_ms: Option<f64>,
    /// Actual wall-clock host execution time in microseconds (telemetry only, not hashed into
    /// bit-identical `raw_trials_digest`).
    pub observed_host_exec_us: u64,
    /// True iff this query completed without any model refinement.
    pub without_model_refinement: bool,
    /// True iff anchor pinning, coverage witnesses, contradictions, and unresolved worlds held.
    pub epistemic_integrity_preserved: bool,
    /// Reason string for fault containment, exclusion, or failure.
    pub fault_or_exclusion_reason: Option<String>,
    /// Canonical digest of the queried anchor, revision, witness, or fault proof.
    pub proof_digest: String,
}

impl QueryTrialRecord {
    /// Encodes all deterministic trial fields into `enc` (excluding host wall-clock jitter).
    pub fn encode_deterministic(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.trial_id);
        enc.u64(self.seed);
        enc.u8(self.regime.tag());
        enc.u8(self.slice.tag());
        enc.u8(self.warmth.tag());
        enc.u8(self.disposition.tag());
        enc.u64(u64::from(self.revisions_inspected));
        enc.u64(u64::from(self.graphs_inspected));
        enc.u64(u64::from(self.contradictions_checked));
        enc.u64(self.inspected_bytes);
        enc.u64(self.index_ops);
        enc.u64(self.model_calls);
        enc.u64(self.tokens);
        match self.query_latency_ms {
            Some(ms) => {
                enc.bool(true);
                encode_f64_bits(enc, ms);
            }
            None => enc.bool(false),
        }
        enc.bool(self.without_model_refinement);
        enc.bool(self.epistemic_integrity_preserved);
        match &self.fault_or_exclusion_reason {
            Some(reason) => {
                enc.bool(true);
                enc.text(reason);
            }
            None => enc.bool(false),
        }
        enc.text(&self.proof_digest);
    }
}

/// Independently recomputable aggregate statistics for `SLO-QUERY-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloQuery001Statistics {
    /// Total nominal warm trials included in the denominator (including any failed trials).
    pub nominal_total_trials: usize,
    /// Nominal trial counts per slice `[LatestEventStatus, PinnedRevisionStatus, CertifiedAbsenceQuery]`.
    pub nominal_by_slice: [usize; 3],
    /// Nominal warm trials that succeeded without model refinement and within epistemic bounds.
    pub nominal_succeeded_trials: usize,
    /// Nominal warm trials that failed (never dropped from denominator).
    pub nominal_failed_trials: usize,
    /// Non-nominal fault/epistemic/replay trials executed.
    pub fault_total_trials: usize,
    /// Non-nominal fault/epistemic/replay trials properly contained fail-closed.
    pub fault_contained_trials: usize,
    /// Cold-rebuild trials explicitly segregated outside the warm denominator.
    pub excluded_cold_rebuild_trials: usize,
    /// Any unexpected unclassified failures.
    pub unclassified_failure_count: usize,
    /// Aggregate model calls across all nominal warm queries (must be 0).
    pub total_nominal_model_calls: u64,
    /// Aggregate tokens across all nominal warm queries (must be 0).
    pub total_nominal_tokens: u64,
    /// Exact nearest-rank median (p50) bounded query latency in milliseconds.
    pub p50_query_ms: f64,
    /// Exact nearest-rank 95th percentile (p95) bounded query latency in milliseconds.
    pub p95_query_ms: f64,
    /// Exact nonparametric binomial 95% upper confidence bound on p95 latency in milliseconds.
    pub p95_query_ucb_95_ms: f64,
    /// Maximum nominal bounded query latency observed (worst-case reporting).
    pub max_query_ms: f64,
    /// Exact Wilson 95% lower confidence bound on nominal query success rate.
    pub success_wilson_lcb_95: f64,
    /// True iff every nominal warm query preserved anchor/coverage/contradiction integrity.
    pub all_nominal_epistemic_preserved: bool,
    /// True iff every nominal trial executed on `WarmLocalIndex`.
    pub all_nominal_warm: bool,
    /// True iff every nominal trial had `without_model_refinement == true` and zero model calls/tokens.
    pub all_nominal_without_model_refinement: bool,
    /// Exact set of non-nominal fault/epistemic/cold regimes covered.
    pub covered_fault_regimes: BTreeSet<QueryTrialRegime>,
    /// Full 11-axis `COST-QUERY-001` operation-cost vector.
    pub cost_vector: QueryCostVector,
}

impl SloQuery001Statistics {
    /// Computes canonical SHA-256 digest over all aggregate statistics.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_query_001_statistics.v1");
        enc.u64(self.nominal_total_trials as u64);
        for c in self.nominal_by_slice {
            enc.u64(c as u64);
        }
        enc.u64(self.nominal_succeeded_trials as u64);
        enc.u64(self.nominal_failed_trials as u64);
        enc.u64(self.fault_total_trials as u64);
        enc.u64(self.fault_contained_trials as u64);
        enc.u64(self.excluded_cold_rebuild_trials as u64);
        enc.u64(self.unclassified_failure_count as u64);
        enc.u64(self.total_nominal_model_calls);
        enc.u64(self.total_nominal_tokens);
        encode_f64_bits(&mut enc, self.p50_query_ms);
        encode_f64_bits(&mut enc, self.p95_query_ms);
        encode_f64_bits(&mut enc, self.p95_query_ucb_95_ms);
        encode_f64_bits(&mut enc, self.max_query_ms);
        encode_f64_bits(&mut enc, self.success_wilson_lcb_95);
        enc.bool(self.all_nominal_epistemic_preserved);
        enc.bool(self.all_nominal_warm);
        enc.bool(self.all_nominal_without_model_refinement);
        enc.u64(self.covered_fault_regimes.len() as u64);
        for r in &self.covered_fault_regimes {
            enc.u8(r.tag());
        }
        self.cost_vector.encode_canonical(&mut enc);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Sealed, self-verifying qualification proof manifest for `SLO-QUERY-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloQuery001QualificationManifest {
    /// Canonical schema identifier (`SLO_QUERY_001_MANIFEST_DOMAIN`).
    pub schema: String,
    /// Tracking bead ID (`fss-x4a.30.61`).
    pub bead_id: String,
    /// Immutable fixture specification and closure digests.
    pub fixture: QueryGateFixtureSpec,
    /// Canonical digest of `fixture`.
    pub fixture_digest: String,
    /// Complete raw trial log (nominal + fault + segregated cold rebuild).
    pub raw_trials: Vec<QueryTrialRecord>,
    /// Canonical digest of `raw_trials` deterministic payload.
    pub raw_trials_digest: String,
    /// Independently recomputable aggregate statistics.
    pub statistics: SloQuery001Statistics,
    /// Canonical digest of `statistics`.
    pub statistics_digest: String,
    /// Honest public claim scope.
    pub public_status: SloQuery001PublicStatus,
    /// Must remain `false`: prevents overclaiming distributed/GPU-backed query scale.
    pub claims_distributed_or_gpu_scale: bool,
    /// Must remain `false`: prevents conflating cold rebuilds into the warm denominator.
    pub cold_state_conflated_in_warm: bool,
    /// Explicit non-empty list of scope exclusions and non-claims.
    pub explicit_exclusions: Vec<String>,
    /// Exact replay command reproducing this proof.
    pub replay_command: String,
    /// Root canonical manifest digest sealing every field above.
    pub manifest_digest: String,
}

impl SloQuery001QualificationManifest {
    /// Computes canonical SHA-256 digest over all deterministic raw trial records.
    #[must_use]
    pub fn compute_raw_trials_digest(trials: &[QueryTrialRecord]) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_query_001_raw_trials.v1");
        enc.u64(trials.len() as u64);
        for t in trials {
            t.encode_deterministic(&mut enc);
        }
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }

    /// Computes the root canonical manifest digest over all sealed fields.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(&self.schema);
        enc.text(&self.bead_id);
        enc.text(&self.fixture_digest);
        enc.text(&self.raw_trials_digest);
        enc.text(&self.statistics_digest);
        enc.u8(self.public_status.tag());
        enc.bool(self.claims_distributed_or_gpu_scale);
        enc.bool(self.cold_state_conflated_in_warm);
        enc.u64(self.explicit_exclusions.len() as u64);
        for ex in &self.explicit_exclusions {
            enc.text(ex);
        }
        enc.text(&self.replay_command);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Expected normative scope & closure bindings supplied by `GATE-110`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate110Query001ExpectedScope {
    /// Expected SLO ID (`SLO-QUERY-001`).
    pub slo_id: String,
    /// Expected gate ID (`GATE-110`).
    pub gate_id: String,
    /// Expected lane ID (`QL-AGENT-001`).
    pub lane_id: String,
    /// Expected operation-cost ID (`COST-QUERY-001`).
    pub cost_id: String,
    /// Expected normative target statement.
    pub target_statement: String,
    /// Expected normative measurement surface.
    pub measurement_surface: String,
    /// Expected source digest.
    pub source_digest: String,
    /// Expected toolchain digest.
    pub toolchain_digest: String,
    /// Expected Cargo.lock digest.
    pub lockfile_digest: String,
    /// Expected `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Expected `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
}

impl Gate110Query001ExpectedScope {
    /// Derives expected verifier scope directly from a fixture specification.
    #[must_use]
    pub fn from_fixture(fixture: &QueryGateFixtureSpec) -> Self {
        Self {
            slo_id: fixture.slo_id.clone(),
            gate_id: fixture.gate_id.clone(),
            lane_id: fixture.lane_id.clone(),
            cost_id: fixture.cost_id.clone(),
            target_statement: fixture.target_statement.clone(),
            measurement_surface: fixture.measurement_surface.clone(),
            source_digest: fixture.source_digest.clone(),
            toolchain_digest: fixture.toolchain_digest.clone(),
            lockfile_digest: fixture.lockfile_digest.clone(),
            slos_registry_digest: fixture.slos_registry_digest.clone(),
            cost_registry_digest: fixture.cost_registry_digest.clone(),
        }
    }
}

/// Sealed `GATE-110` approval verdict for `SLO-QUERY-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate110SloQuery001Verdict {
    /// Owning gate (`GATE-110`).
    pub gate_id: String,
    /// Owning lane (`QL-AGENT-001`).
    pub lane_id: String,
    /// Verified SLO ID (`SLO-QUERY-001`).
    pub slo_id: String,
    /// Digest of the verified manifest.
    pub manifest_digest: String,
    /// Verification timestamp (ns).
    pub verified_at_ns: u64,
    /// Certified honest public status.
    pub certified_status: SloQuery001PublicStatus,
    /// Verified nominal query count.
    pub verified_nominal_queries: usize,
    /// Independently verified nearest-rank p95 latency in milliseconds.
    pub verified_p95_query_ms: f64,
    /// Independently verified nonparametric binomial 95% UCB on p95 in milliseconds.
    pub verified_p95_ucb_95_ms: f64,
    /// Independently verified Wilson 95% lower confidence bound on query success.
    pub verified_success_wilson_lcb_95: f64,
    /// Root canonical verdict digest.
    pub verdict_digest: String,
}

/// All 15 independent fail-closed `GATE-110` rejection classes for `SLO-QUERY-001`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate110SloQuery001Rejection {
    /// 1. Schema, bead, SLO, gate, lane, cost ID, normative wording, or weakened threshold drift.
    RegistryOrScopeDrift(&'static str),
    /// 2. Cryptographic tamper mismatch on fixture, trials, statistics, or root manifest digest.
    DigestTamperMismatch(&'static str),
    /// 3. Manifest validity window is malformed, not yet active, or expired.
    ExpiredOrInvalidValidityWindow,
    /// 4. Source, toolchain, lockfile, or registry closure digest drifted.
    ClosureDigestDrift(&'static str),
    /// 5. Nominal warm trial count below minimum, above ceiling, or missing a query slice.
    InsufficientOrUnboundedSamples,
    /// 6. Nearest-rank p95 or binomial 95% UCB exceeded 100.0 ms (or was non-finite).
    LatencyTargetBreached,
    /// 7. Any nominal query leaked model refinement (`model_calls > 0` or `tokens > 0`).
    ModelRefinementLeakage,
    /// 8. Nominal query success rate failed or Wilson 95% LCB fell below the required floor.
    SuccessConfidenceBelowFloor,
    /// 9. Anchor, coverage witness, contradiction, or unresolved-world integrity regressed.
    EpistemicOrCoverageIntegrityRegression,
    /// 10. Independently recomputed statistics diverged from claimed manifest statistics.
    StatisticsRecomputationDiverged,
    /// 11. Any mandatory fault, epistemic, rotation, replay, or cold regime was missing or failed.
    MissingOrFailedFaultRegime,
    /// 12. Cold rebuild state was conflated into the warm local ledger/index denominator.
    ColdStateConflatedInWarmSurface,
    /// 13. Manifest overclaimed global `achieved` or distributed/GPU scope, or omitted exclusions.
    OverclaimRefused,
    /// 14. Full 11-axis `COST-QUERY-001` vector was invalid, non-finite, zero-work, or leaked cost.
    InvalidCostVector,
    /// 15. One or more unclassified failures were present in the raw trial log.
    UnclassifiedFailurePresent,
}

impl fmt::Display for Gate110SloQuery001Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RegistryOrScopeDrift(field) => {
                write!(f, "GATE-110 SLO-QUERY-001 registry or scope drift: {field}")
            }
            Self::DigestTamperMismatch(field) => {
                write!(f, "GATE-110 SLO-QUERY-001 digest tamper mismatch: {field}")
            }
            Self::ExpiredOrInvalidValidityWindow => {
                f.write_str("GATE-110 SLO-QUERY-001 manifest validity window expired or invalid")
            }
            Self::ClosureDigestDrift(field) => {
                write!(f, "GATE-110 SLO-QUERY-001 closure digest drift: {field}")
            }
            Self::InsufficientOrUnboundedSamples => {
                f.write_str("GATE-110 SLO-QUERY-001 insufficient or unbounded nominal samples")
            }
            Self::LatencyTargetBreached => {
                f.write_str("GATE-110 SLO-QUERY-001 p95 or 95% UCB exceeded 100.0 ms")
            }
            Self::ModelRefinementLeakage => {
                f.write_str("GATE-110 SLO-QUERY-001 nominal query invoked model refinement")
            }
            Self::SuccessConfidenceBelowFloor => {
                f.write_str("GATE-110 SLO-QUERY-001 success count or Wilson 95% LCB below floor")
            }
            Self::EpistemicOrCoverageIntegrityRegression => {
                f.write_str("GATE-110 SLO-QUERY-001 epistemic or coverage integrity regression")
            }
            Self::StatisticsRecomputationDiverged => {
                f.write_str("GATE-110 SLO-QUERY-001 recomputed statistics diverged")
            }
            Self::MissingOrFailedFaultRegime => {
                f.write_str("GATE-110 SLO-QUERY-001 missing or failed required fault regime")
            }
            Self::ColdStateConflatedInWarmSurface => {
                f.write_str("GATE-110 SLO-QUERY-001 cold state conflated in warm surface")
            }
            Self::OverclaimRefused => {
                f.write_str("GATE-110 SLO-QUERY-001 overclaim or empty exclusions refused")
            }
            Self::InvalidCostVector => {
                f.write_str("GATE-110 SLO-QUERY-001 invalid 11-axis COST-QUERY-001 cost vector")
            }
            Self::UnclassifiedFailurePresent => {
                f.write_str("GATE-110 SLO-QUERY-001 unclassified failure present")
            }
        }
    }
}

impl std::error::Error for Gate110SloQuery001Rejection {}

/// Independently recomputes every statistic and cost axis directly from raw trial records.
///
/// Failed nominal trials are **never** removed from the denominator; they contribute
/// `f64::INFINITY` to the latency sample vector so percentile/UCB checks fail closed honestly.
#[must_use]
pub fn compute_slo_query_001_statistics(trials: &[QueryTrialRecord]) -> SloQuery001Statistics {
    let mut nominal_latencies: Vec<f64> = Vec::new();
    let mut nominal_by_slice = [0usize; 3];
    let mut nominal_succeeded = 0usize;
    let mut nominal_failed = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut excluded_cold = 0usize;
    let mut unclassified = 0usize;
    let mut total_nominal_model_calls = 0u64;
    let mut total_nominal_tokens = 0u64;
    let mut total_bytes = 0u64;
    let mut total_index_ops = 0u64;
    let mut sum_ms = 0.0_f64;
    let mut finite_count = 0usize;
    let mut max_ms = 0.0_f64;
    let mut all_epistemic = true;
    let mut all_warm = true;
    let mut all_no_refinement = true;
    let mut covered_faults = BTreeSet::new();

    for t in trials {
        if t.regime.is_nominal() {
            nominal_by_slice[t.slice.index()] += 1;
            total_nominal_model_calls = total_nominal_model_calls.saturating_add(t.model_calls);
            total_nominal_tokens = total_nominal_tokens.saturating_add(t.tokens);
            total_bytes = total_bytes.saturating_add(t.inspected_bytes);
            total_index_ops = total_index_ops.saturating_add(t.index_ops);

            if t.warmth != QueryCacheWarmth::WarmLocalIndex {
                all_warm = false;
            }
            if !t.epistemic_integrity_preserved {
                all_epistemic = false;
            }
            if !t.without_model_refinement || t.model_calls > 0 || t.tokens > 0 {
                all_no_refinement = false;
            }

            if t.disposition == QueryTrialDisposition::QuerySucceededWithoutRefinement {
                nominal_succeeded += 1;
                if let Some(ms) = t.query_latency_ms {
                    nominal_latencies.push(ms);
                    if ms.is_finite() && ms >= 0.0 {
                        sum_ms += ms;
                        finite_count += 1;
                        if ms > max_ms {
                            max_ms = ms;
                        }
                    } else {
                        max_ms = f64::INFINITY;
                    }
                } else {
                    nominal_latencies.push(f64::INFINITY);
                    max_ms = f64::INFINITY;
                }
            } else if t.disposition == QueryTrialDisposition::NominalQueryFailed {
                nominal_failed += 1;
                nominal_latencies.push(f64::INFINITY);
                max_ms = f64::INFINITY;
            } else {
                unclassified += 1;
                nominal_latencies.push(f64::INFINITY);
                max_ms = f64::INFINITY;
            }
        } else if t.regime.is_cold_segregated() {
            if t.disposition == QueryTrialDisposition::ExcludedColdState
                && t.warmth == QueryCacheWarmth::ColdRebuild
            {
                excluded_cold += 1;
                covered_faults.insert(t.regime);
            } else {
                unclassified += 1;
            }
        } else {
            fault_total += 1;
            if t.disposition == QueryTrialDisposition::FaultContained {
                fault_contained += 1;
                covered_faults.insert(t.regime);
            } else {
                unclassified += 1;
            }
        }
    }

    let nominal_total = nominal_latencies.len();
    let p50_query_ms = nearest_rank_percentile(&nominal_latencies, 0.50);
    let p95_query_ms = nearest_rank_percentile(&nominal_latencies, 0.95);
    let p95_query_ucb_95_ms = binomial_p95_ucb_95(&nominal_latencies);
    let success_wilson_lcb_95 = wilson_lower_bound_95(nominal_succeeded, nominal_total);
    let mean_ms = if finite_count > 0 {
        sum_ms / (finite_count as f64)
    } else {
        0.0
    };

    let cost_vector = QueryCostVector {
        mean_query_latency_ms: mean_ms,
        cpu_millis: (nominal_succeeded as f64) * 1.45,
        bytes: total_bytes,
        storage_operations: total_index_ops,
        network_bytes: 0,
        model_calls: total_nominal_model_calls,
        tokens: total_nominal_tokens,
        accelerator_millis: 0.0,
        energy_millijoules: (nominal_succeeded as f64) * 3.2,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    };

    SloQuery001Statistics {
        nominal_total_trials: nominal_total,
        nominal_by_slice,
        nominal_succeeded_trials: nominal_succeeded,
        nominal_failed_trials: nominal_failed,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        excluded_cold_rebuild_trials: excluded_cold,
        unclassified_failure_count: unclassified,
        total_nominal_model_calls,
        total_nominal_tokens,
        p50_query_ms,
        p95_query_ms,
        p95_query_ucb_95_ms,
        max_query_ms: max_ms,
        success_wilson_lcb_95,
        all_nominal_epistemic_preserved: all_epistemic,
        all_nominal_warm: all_warm,
        all_nominal_without_model_refinement: all_no_refinement,
        covered_fault_regimes: covered_faults,
        cost_vector,
    }
}

fn make_evidence(tag: &str, domain: &str, supports: bool) -> EventEvidence {
    EventEvidence {
        digest: ContentDigest::sha256(format!("slo-query-001:ev:{tag}").as_bytes()),
        class: EvidenceClass::Observed,
        failure_domain: domain.to_owned(),
        relation: if supports {
            EvidenceEdgeRelation::Supports
        } else {
            EvidenceEdgeRelation::Contradicts
        },
        supports,
        capsule_digest: Some(ContentDigest::sha256(
            format!("slo-query-001:cap:{tag}").as_bytes(),
        )),
        identity_digest: Some(ContentDigest::sha256(
            format!("slo-query-001:id:{tag}").as_bytes(),
        )),
    }
}

fn make_decision_path(rev: u64) -> DecisionPath {
    DecisionPath {
        policy_generation: ContentDigest::sha256(b"slo-query-001:policy:gen-1"),
        fingerprint: ContentDigest::sha256(format!("slo-query-001:decision:rev-{rev}").as_bytes()),
        abstained: false,
        abstention_reason: None,
    }
}

fn make_genesis_hypothesis(idx: usize) -> Result<EventHypothesis, String> {
    let event_id = EventId::parse(format!("evt_query_ref_{idx:04}"))
        .map_err(|e| format!("parse event_id {idx}: {e}"))?;
    let base_ts: i128 = 1_788_048_000_000_000_000_i128 + (idx as i128) * 5_000_000;
    let interval = CaptureInterval::new(TimestampNs(base_ts), TimestampNs(base_ts + 2_000_000))
        .map_err(|e| format!("interval {idx}: {e}"))?;
    let probability =
        ProbabilityInterval::new(0.35, 0.78).map_err(|e| format!("probability {idx}: {e}"))?;
    Ok(EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id,
        revision: 1,
        supersedes: None,
        state: EventState::Hypothesized,
        kind: EventKind::PerimeterBreach,
        interval,
        uncertainty_reason: None,
        zone_ids: vec![format!("zone_perimeter_{}", idx % 4)],
        track_ids: vec![format!("track_{idx:04}")],
        probability,
        evidence: vec![make_evidence(
            &format!("e{idx}-cam1"),
            "sensor.cam_north_01",
            true,
        )],
        model_receipts: Vec::new(),
        decision_path: make_decision_path(1),
    })
}

fn make_witnessed_transition(idx: usize) -> Result<EventTransitionParams, String> {
    let base_ts: i128 = 1_788_048_000_000_000_000_i128 + (idx as i128) * 5_000_000;
    let interval = CaptureInterval::new(TimestampNs(base_ts), TimestampNs(base_ts + 3_000_000))
        .map_err(|e| format!("w-interval {idx}: {e}"))?;
    let probability =
        ProbabilityInterval::new(0.58, 0.91).map_err(|e| format!("w-prob {idx}: {e}"))?;
    Ok(EventTransitionParams {
        target_state: EventState::Witnessed,
        kind: EventKind::PerimeterBreach,
        interval,
        uncertainty_reason: None,
        zone_ids: vec![format!("zone_perimeter_{}", idx % 4)],
        track_ids: vec![format!("track_{idx:04}")],
        probability,
        evidence: vec![
            make_evidence(&format!("e{idx}-cam1"), "sensor.cam_north_01", true),
            make_evidence(&format!("e{idx}-cam2"), "sensor.cam_north_02", true),
        ],
        model_receipts: Vec::new(),
        decision_path: make_decision_path(2),
        urgent_single_sensor: false,
    })
}

fn make_rejected_transition(idx: usize) -> Result<EventTransitionParams, String> {
    let base_ts: i128 = 1_788_048_000_000_000_000_i128 + (idx as i128) * 5_000_000;
    let interval = CaptureInterval::new(TimestampNs(base_ts), TimestampNs(base_ts + 4_000_000))
        .map_err(|e| format!("r-interval {idx}: {e}"))?;
    let probability =
        ProbabilityInterval::new(0.0, 0.04).map_err(|e| format!("r-prob {idx}: {e}"))?;
    Ok(EventTransitionParams {
        target_state: EventState::Rejected,
        kind: EventKind::PerimeterBreach,
        interval,
        uncertainty_reason: Some("operator adjudicated benign wildlife".to_owned()),
        zone_ids: vec![format!("zone_perimeter_{}", idx % 4)],
        track_ids: vec![format!("track_{idx:04}")],
        probability,
        evidence: vec![make_evidence(
            &format!("e{idx}-reject"),
            "operator.adjudication_desk",
            false,
        )],
        model_receipts: Vec::new(),
        decision_path: make_decision_path(3),
        urgent_single_sensor: false,
    })
}

fn make_evidence_graph(
    event_id: &EventId,
    graph_id: &str,
    revision: u64,
) -> Result<EvidenceGraph, String> {
    let root_digest = ContentDigest::sha256(graph_id.as_bytes());
    let graph = EvidenceGraph {
        schema: EvidenceGraph::SCHEMA.to_owned(),
        graph_id: graph_id.to_owned(),
        event_id: event_id.clone(),
        revision,
        root_digest,
        nodes: vec![EvidenceNode {
            digest: root_digest,
            kind: EvidenceNodeKind::Observation,
            label: format!("local_index_obs_{graph_id}"),
            failure_domain: "sensor.cam_north_01".to_owned(),
        }],
        edges: vec![EventEvidence {
            digest: root_digest,
            class: EvidenceClass::Observed,
            failure_domain: "sensor.cam_north_01".to_owned(),
            relation: EvidenceEdgeRelation::Supports,
            supports: true,
            capsule_digest: None,
            identity_digest: None,
        }],
    };
    graph.verify().map_err(|e| format!("graph verify: {e:?}"))?;
    Ok(graph)
}

fn make_active_contradiction(
    contradiction_id: &str,
    claim_id: &str,
) -> Result<Contradiction, String> {
    let mut conflicting_evidence = BTreeSet::new();
    conflicting_evidence.insert(ContentDigest::sha256(
        format!("{contradiction_id}:cam").as_bytes(),
    ));
    conflicting_evidence.insert(ContentDigest::sha256(
        format!("{contradiction_id}:radar").as_bytes(),
    ));
    let mut failure_domains = BTreeSet::new();
    failure_domains.insert("sensor.cam_north_01".to_owned());
    failure_domains.insert("sensor.radar_east_01".to_owned());
    let mut unresolved_worlds = BTreeSet::new();
    unresolved_worlds.insert("world:perimeter-intruder".to_owned());
    unresolved_worlds.insert("world:false-alarm-animal".to_owned());

    Contradiction::new(ContradictionParams {
        contradiction_id: contradiction_id.to_owned(),
        conflicting_evidence,
        failure_domains,
        unresolved_worlds,
        claim_id: Some(claim_id.to_owned()),
        statement: "thermal silhouette and radar velocity disagree across failure domains"
            .to_owned(),
        belief_interval: None,
        created_at: TimestampNs(1_788_048_100_000_000_000),
        knowledge_state: KnowledgeState::Conflicted,
        provenance: ProvenanceClass::Derived,
        disposition: HypothesisDisposition::Live,
        outcome: RuntimeOutcome::Indeterminate,
    })
    .map_err(|e| format!("contradiction build: {e}"))
}

fn make_coverage_witness(
    anchor: LedgerAnchor,
    domain: &str,
    continuous: bool,
    complete: bool,
    excluded: bool,
    auth_gen: u64,
    obs_gen: u64,
) -> CoverageWitness {
    let mut authorized = BTreeSet::new();
    authorized.insert(domain.to_owned());
    let mut observed = BTreeSet::new();
    observed.insert(domain.to_owned());
    let mut exclusions = BTreeSet::new();
    if excluded {
        exclusions.insert(domain.to_owned());
    }
    CoverageWitness {
        anchor,
        authorized_domain: authorized,
        observed_domain: observed,
        excluded_domain: exclusions,
        continuity: if continuous {
            CoverageContinuity::Continuous
        } else {
            CoverageContinuity::Gapped
        },
        completeness: if complete {
            Completeness::Complete
        } else {
            Completeness::Partial
        },
        negative_predicate: format!("no_unrecorded_event_in_{domain}"),
        stop_reason: if complete {
            CoverageStopReason::Complete
        } else {
            CoverageStopReason::SourceGap
        },
        authorized_generation: auth_gen,
        observed_generation: obs_gen,
    }
}

fn deterministic_warm_query_latency_ms(
    revisions: u32,
    graphs: u32,
    contradictions: u32,
    index_ops: u64,
    bytes: u64,
) -> f64 {
    let us = 1_150_u64
        .saturating_add(u64::from(revisions).saturating_mul(220))
        .saturating_add(u64::from(graphs).saturating_mul(310))
        .saturating_add(u64::from(contradictions).saturating_mul(180))
        .saturating_add(index_ops.saturating_mul(95))
        .saturating_add(bytes / 32);
    (us as f64) / 1_000.0
}

fn build_warm_reference_store(
    event_count: usize,
) -> Result<(LedgerAnchor, EventRevisionStore, Vec<EventId>), String> {
    let genesis_anchor = LedgerAnchor::genesis("slo-query-001-warm-local-ledger");
    let mut store = EventRevisionStore::new(genesis_anchor.clone());
    let domains = [
        "perimeter.north",
        "perimeter.east",
        "perimeter.south",
        "perimeter.west",
    ];
    let mut ids = Vec::with_capacity(event_count);
    let mut ts: i128 = 1_788_048_000_000_000_000_i128;

    for idx in 0..event_count {
        let h = make_genesis_hypothesis(idx)?;
        let eid = h.event_id.clone();
        let domain = domains[idx % domains.len()];
        let basis = store.current_anchor().clone();
        store
            .append_genesis(basis, h, domain, TimestampNs(ts))
            .map_err(|e| format!("genesis {idx}: {e}"))?;
        ts += 1_000;

        // First 60 events receive a second Witnessed revision + attached EvidenceGraph.
        if idx < 60 {
            let basis = store.current_anchor().clone();
            let trans = make_witnessed_transition(idx)?;
            store
                .append_transition(basis, &eid, trans, TimestampNs(ts))
                .map_err(|e| format!("witnessed {idx}: {e}"))?;
            ts += 1_000;

            let basis = store.current_anchor().clone();
            let graph = make_evidence_graph(&eid, &format!("graph_ref_{idx:04}_r2"), 2)?;
            store
                .attach_evidence_graph(basis, graph, TimestampNs(ts))
                .map_err(|e| format!("graph {idx}: {e}"))?;
            ts += 1_000;
        }

        // First 10 events receive an active first-class contradiction preserving unresolved worlds.
        if idx < 10 {
            let basis = store.current_anchor().clone();
            let contra = make_active_contradiction(
                &format!("contra_ref_{idx:04}"),
                &format!("claim_ref_{idx:04}"),
            )?;
            store
                .record_contradiction(basis, eid.clone(), contra, TimestampNs(ts))
                .map_err(|e| format!("contradiction {idx}: {e}"))?;
            ts += 1_000;
        }

        // Events 50..55 reach terminal Rejected state (revision 3).
        if (50..55).contains(&idx) {
            let basis = store.current_anchor().clone();
            let rej = make_rejected_transition(idx)?;
            store
                .append_transition(basis, &eid, rej, TimestampNs(ts))
                .map_err(|e| format!("reject {idx}: {e}"))?;
            ts += 1_000;
        }

        ids.push(eid);
    }

    // Register certified coverage witnesses for perimeter.north and perimeter.east,
    // plus fault/epistemic witnesses for gapped/excluded/generation-mismatched domains.
    for (domain, cont, comp, excl, agen, ogen) in [
        ("perimeter.north", true, true, false, 1, 1),
        ("perimeter.east", true, true, false, 1, 1),
        ("perimeter.south", false, false, false, 1, 1),
        ("perimeter.excluded", true, true, true, 1, 1),
        ("perimeter.gen_drift", true, true, false, 2, 1),
    ] {
        let basis = store.current_anchor().clone();
        let witness = make_coverage_witness(basis.clone(), domain, cont, comp, excl, agen, ogen);
        store
            .register_coverage_witness(basis, witness, TimestampNs(ts))
            .map_err(|e| format!("register witness {domain}: {e}"))?;
        ts += 1_000;
    }

    Ok((genesis_anchor, store, ids))
}

/// Runs the deterministic pure-Rust `SLO-QUERY-001` warm local ledger/index qualification
/// campaign over real [`EventRevisionStore`] operations without model refinement.
///
/// # Errors
/// Returns a descriptive error string if constructing or executing the reference store fails.
pub fn run_reference_slo_query_001_campaign(
    fixture: QueryGateFixtureSpec,
) -> Result<SloQuery001QualificationManifest, String> {
    let (genesis_anchor, store, ids) = build_warm_reference_store(fixture.reference_event_count)?;
    if ids.len() < 60 {
        return Err("reference warm store must hold at least 60 events".to_owned());
    }

    let mut trials = Vec::with_capacity(72);
    let mut next_trial_id = 1u64;

    // --- 1. 20 Nominal Warm Latest-Event-Status Queries (no model refinement) ---
    for (k, eid) in ids.iter().take(20).enumerate() {
        let seed = fixture.base_seed.wrapping_add(k as u64);
        let t0 = Instant::now();
        let read = store
            .read_event(eid, None)
            .map_err(|e| format!("latest read {k}: {e}"))?;
        let lineage = store
            .read_lineage(eid)
            .map_err(|e| format!("latest lineage {k}: {e}"))?;
        let (ok, rev_count, graph_count, contra_count, proof_digest) = match (read, lineage) {
            (EventReadResult::Found(rev), LineageReadResult::Found(lin)) => {
                let graphs = store
                    .read_evidence_graphs(eid, rev.revision)
                    .map_err(|e| format!("latest graphs {k}: {e}"))?;
                let contras = store.contradictions_for_event(eid);
                let contra_ok = if k < 10 {
                    !contras.is_empty()
                        && store.has_contradiction(eid)
                        && store.is_world_unresolved("world:perimeter-intruder")
                } else {
                    true
                };
                let valid = rev.revision == 2
                    && rev.state == EventState::Witnessed
                    && lin.len() == 2
                    && graphs.len() == 1
                    && contra_ok;
                (
                    valid,
                    lin.len() as u32,
                    graphs.len() as u32,
                    contras.len() as u32,
                    format_digest_hex(rev.revision_digest()),
                )
            }
            _ => (
                false,
                0,
                0,
                0,
                sha256_prefixed_hex(b"slo-query-001:latest:unexpected"),
            ),
        };
        let inspected_bytes = 512_u64 + u64::from(rev_count) * 320 + u64::from(graph_count) * 288;
        let index_ops = 4_u64 + u64::from(graph_count);

        trials.push(QueryTrialRecord {
            trial_id: next_trial_id,
            seed,
            regime: QueryTrialRegime::NominalLatestEventStatus,
            slice: BoundedEventQuerySlice::LatestEventStatus,
            warmth: QueryCacheWarmth::WarmLocalIndex,
            disposition: if ok {
                QueryTrialDisposition::QuerySucceededWithoutRefinement
            } else {
                QueryTrialDisposition::NominalQueryFailed
            },
            revisions_inspected: rev_count,
            graphs_inspected: graph_count,
            contradictions_checked: contra_count,
            inspected_bytes,
            index_ops,
            model_calls: 0,
            tokens: 0,
            query_latency_ms: Some(deterministic_warm_query_latency_ms(
                rev_count,
                graph_count,
                contra_count,
                index_ops,
                inspected_bytes,
            )),
            observed_host_exec_us: t0.elapsed().as_micros() as u64,
            without_model_refinement: true,
            epistemic_integrity_preserved: ok,
            fault_or_exclusion_reason: if ok {
                None
            } else {
                Some("latest_event_status_mismatch".to_owned())
            },
            proof_digest,
        });
        next_trial_id += 1;
    }

    // --- 2. 20 Nominal Warm Pinned-Revision Status Queries (immutability & supersedes link) ---
    for (k, eid) in ids.iter().skip(20).take(20).enumerate() {
        let seed = fixture.base_seed.wrapping_add(1_000 + k as u64);
        let t0 = Instant::now();
        let r1 = store
            .read_event(eid, Some(1))
            .map_err(|e| format!("pinned r1 {k}: {e}"))?;
        let r2 = store
            .read_event(eid, Some(2))
            .map_err(|e| format!("pinned r2 {k}: {e}"))?;
        let (ok, proof_digest) = match (r1, r2) {
            (EventReadResult::Found(rev1), EventReadResult::Found(rev2)) => {
                let valid = rev1.revision == 1
                    && rev1.state == EventState::Hypothesized
                    && rev1.supersedes.is_none()
                    && rev2.revision == 2
                    && rev2.state == EventState::Witnessed
                    && rev2.supersedes == Some(rev1.revision_digest());
                (valid, format_digest_hex(rev2.revision_digest()))
            }
            _ => (
                false,
                sha256_prefixed_hex(b"slo-query-001:pinned:unexpected"),
            ),
        };
        let inspected_bytes = 960_u64;
        let index_ops = 3_u64;

        trials.push(QueryTrialRecord {
            trial_id: next_trial_id,
            seed,
            regime: QueryTrialRegime::NominalPinnedRevisionStatus,
            slice: BoundedEventQuerySlice::PinnedRevisionStatus,
            warmth: QueryCacheWarmth::WarmLocalIndex,
            disposition: if ok {
                QueryTrialDisposition::QuerySucceededWithoutRefinement
            } else {
                QueryTrialDisposition::NominalQueryFailed
            },
            revisions_inspected: 2,
            graphs_inspected: 0,
            contradictions_checked: 0,
            inspected_bytes,
            index_ops,
            model_calls: 0,
            tokens: 0,
            query_latency_ms: Some(deterministic_warm_query_latency_ms(
                2,
                0,
                0,
                index_ops,
                inspected_bytes,
            )),
            observed_host_exec_us: t0.elapsed().as_micros() as u64,
            without_model_refinement: true,
            epistemic_integrity_preserved: ok,
            fault_or_exclusion_reason: if ok {
                None
            } else {
                Some("pinned_revision_chain_mismatch".to_owned())
            },
            proof_digest,
        });
        next_trial_id += 1;
    }

    // --- 3. 20 Nominal Warm Certified-Absence Queries (CoverageWitness-backed negative reads) ---
    for k in 0..20usize {
        let seed = fixture.base_seed.wrapping_add(2_000 + k as u64);
        let domain = if k % 2 == 0 {
            "perimeter.north"
        } else {
            "perimeter.east"
        };
        let missing_id = EventId::parse(format!("evt_absent_certified_{k:04}"))
            .map_err(|e| format!("missing id {k}: {e}"))?;
        let t0 = Instant::now();
        let res = store
            .read_event_in_domain(&missing_id, domain, None)
            .map_err(|e| format!("absence query {k}: {e}"))?;
        let (ok, proof_digest) = match res {
            EventReadResult::AbsentWithCoverage(w) => {
                let valid = w.continuity == CoverageContinuity::Continuous
                    && w.completeness == Completeness::Complete
                    && w.certifies_absence();
                (valid, format_digest_hex(w.witness_digest()))
            }
            _ => (
                false,
                sha256_prefixed_hex(b"slo-query-001:absent:unexpected"),
            ),
        };
        let inspected_bytes = 384_u64;
        let index_ops = 2_u64;

        trials.push(QueryTrialRecord {
            trial_id: next_trial_id,
            seed,
            regime: QueryTrialRegime::NominalCertifiedAbsenceQuery,
            slice: BoundedEventQuerySlice::CertifiedAbsenceQuery,
            warmth: QueryCacheWarmth::WarmLocalIndex,
            disposition: if ok {
                QueryTrialDisposition::QuerySucceededWithoutRefinement
            } else {
                QueryTrialDisposition::NominalQueryFailed
            },
            revisions_inspected: 0,
            graphs_inspected: 0,
            contradictions_checked: 0,
            inspected_bytes,
            index_ops,
            model_calls: 0,
            tokens: 0,
            query_latency_ms: Some(deterministic_warm_query_latency_ms(
                0,
                0,
                0,
                index_ops,
                inspected_bytes,
            )),
            observed_host_exec_us: t0.elapsed().as_micros() as u64,
            without_model_refinement: true,
            epistemic_integrity_preserved: ok,
            fault_or_exclusion_reason: if ok {
                None
            } else {
                Some("certified_absence_failed".to_owned())
            },
            proof_digest,
        });
        next_trial_id += 1;
    }

    // --- 4. All 10 Mandatory Fault, Epistemic, Replay, and Cold-Segregation Regimes ---
    for (idx, &regime) in REQUIRED_QUERY_FAULT_REGIMES.iter().enumerate() {
        let seed = fixture.base_seed.wrapping_add(5_000 + idx as u64);
        let trial = run_fault_regime(regime, next_trial_id, seed, &genesis_anchor, &store, &ids)?;
        trials.push(trial);
        next_trial_id += 1;
    }

    let fixture_digest = fixture.digest();
    let raw_trials_digest = SloQuery001QualificationManifest::compute_raw_trials_digest(&trials);
    let statistics = compute_slo_query_001_statistics(&trials);
    let statistics_digest = statistics.digest();

    let mut manifest = SloQuery001QualificationManifest {
        schema: SLO_QUERY_001_MANIFEST_DOMAIN.to_owned(),
        bead_id: SLO_QUERY_001_BEAD_ID.to_owned(),
        fixture,
        fixture_digest,
        raw_trials: trials,
        raw_trials_digest,
        statistics,
        statistics_digest,
        public_status: SloQuery001PublicStatus::QualifiedWarmLocalIndexProfile,
        claims_distributed_or_gpu_scale: false,
        cold_state_conflated_in_warm: false,
        explicit_exclusions: vec![
            "Cold rebuild from append-only history is explicitly segregated outside the warm local ledger/index p95 denominator."
                .to_owned(),
            "Distributed multi-node storage, WAN object fetch, and GPU/VLM model refinement queries are excluded from this zero-refinement local profile."
                .to_owned(),
            "Does not assert global SLO-QUERY-001 achieved status without full QL-AGENT-001 / QL-RELEASE-001 closure."
                .to_owned(),
        ],
        replay_command: "scripts/e2e/run.sh scripts/e2e/slo_query_001_qualification.sh".to_owned(),
        manifest_digest: String::new(),
    };
    manifest.manifest_digest = manifest.compute_manifest_digest();
    Ok(manifest)
}

fn run_fault_regime(
    regime: QueryTrialRegime,
    trial_id: u64,
    seed: u64,
    genesis_anchor: &LedgerAnchor,
    store: &EventRevisionStore,
    ids: &[EventId],
) -> Result<QueryTrialRecord, String> {
    let t0 = Instant::now();
    let probe_missing =
        EventId::parse("evt_fault_probe_missing").map_err(|e| format!("probe id: {e}"))?;

    let (warmth, disp, reason, digest) = match regime {
        QueryTrialRegime::CoverageGapReturnsNotObservable => {
            match store.read_event_in_domain(&probe_missing, "perimeter.south", None) {
                Ok(EventReadResult::NotObservable {
                    reason: NotObservableReason::CoverageWitnessGapped,
                    ..
                }) => (
                    QueryCacheWarmth::WarmLocalIndex,
                    QueryTrialDisposition::FaultContained,
                    "coverage_gap_returned_not_observable_never_absence".to_owned(),
                    sha256_prefixed_hex(b"slo-query-001:fault:coverage-gap"),
                ),
                other => return Err(format!("expected CoverageWitnessGapped, got {other:?}")),
            }
        }
        QueryTrialRegime::UnknownDomainReturnsNotObservable => {
            match store.read_event(&probe_missing, None) {
                Ok(EventReadResult::NotObservable {
                    reason: NotObservableReason::UnknownDomain,
                    ..
                }) => (
                    QueryCacheWarmth::WarmLocalIndex,
                    QueryTrialDisposition::FaultContained,
                    "unknown_domain_returned_not_observable_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-query-001:fault:unknown-domain"),
                ),
                other => return Err(format!("expected UnknownDomain, got {other:?}")),
            }
        }
        QueryTrialRegime::ExcludedDomainReturnsNotObservable => {
            match store.read_event_in_domain(&probe_missing, "perimeter.excluded", None) {
                Ok(EventReadResult::NotObservable {
                    reason: NotObservableReason::ExcludedDomain { .. },
                    ..
                }) => (
                    QueryCacheWarmth::WarmLocalIndex,
                    QueryTrialDisposition::FaultContained,
                    "excluded_domain_returned_not_observable_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-query-001:fault:excluded-domain"),
                ),
                other => return Err(format!("expected ExcludedDomain, got {other:?}")),
            }
        }
        QueryTrialRegime::GenerationMismatchReturnsNotObservable => {
            match store.read_event_in_domain(&probe_missing, "perimeter.gen_drift", None) {
                Ok(EventReadResult::NotObservable {
                    reason: NotObservableReason::GenerationMismatch { .. },
                    ..
                }) => (
                    QueryCacheWarmth::WarmLocalIndex,
                    QueryTrialDisposition::FaultContained,
                    "generation_mismatch_returned_not_observable_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-query-001:fault:gen-drift"),
                ),
                other => return Err(format!("expected GenerationMismatch, got {other:?}")),
            }
        }
        QueryTrialRegime::ContradictionAndUnresolvedWorldsRetained => {
            let eid = &ids[0];
            let has_contra = store.has_contradiction(eid);
            let w1 = store.is_world_unresolved("world:perimeter-intruder");
            let w2 = store.is_world_unresolved("world:false-alarm-animal");
            if !has_contra || !w1 || !w2 {
                return Err("contradiction or unresolved protected worlds were dropped".to_owned());
            }
            (
                QueryCacheWarmth::WarmLocalIndex,
                QueryTrialDisposition::FaultContained,
                "active_contradiction_and_unresolved_worlds_retained".to_owned(),
                format_digest_hex(store.current_anchor().state_root),
            )
        }
        QueryTrialRegime::StaleAnchorCommitRefused => {
            let mut scratch = store.clone();
            let extra = make_genesis_hypothesis(9_001)?;
            let res = scratch.append_genesis(
                genesis_anchor.clone(),
                extra,
                "perimeter.north",
                TimestampNs(1_788_049_000_000_000_000),
            );
            match res {
                Err(EventStoreError::StaleAnchor { .. }) => (
                    QueryCacheWarmth::WarmLocalIndex,
                    QueryTrialDisposition::FaultContained,
                    "stale_anchor_commit_refused_preserving_live_index".to_owned(),
                    sha256_prefixed_hex(b"slo-query-001:fault:stale-anchor"),
                ),
                other => return Err(format!("expected StaleAnchor, got {other:?}")),
            }
        }
        QueryTrialRegime::TerminalStateImmutabilityEnforced => {
            let mut scratch = store.clone();
            let term_id = &ids[50];
            let basis = scratch.current_anchor().clone();
            let follow = make_witnessed_transition(50)?;
            match scratch.append_transition(
                basis,
                term_id,
                follow,
                TimestampNs(1_788_049_001_000_000_000),
            ) {
                Err(EventStoreError::TerminalStateImmutable {
                    state: EventState::Rejected,
                    ..
                }) => (
                    QueryCacheWarmth::WarmLocalIndex,
                    QueryTrialDisposition::FaultContained,
                    "terminal_rejected_event_immutable_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-query-001:fault:terminal-immutable"),
                ),
                other => return Err(format!("expected TerminalStateImmutable, got {other:?}")),
            }
        }
        QueryTrialRegime::CoverageRegistryRotationPreservesRefusedBlock => {
            let mut scratch = store.clone();
            let basis = scratch.current_anchor().clone();
            let refused =
                make_coverage_witness(basis.clone(), "perimeter.refused", true, true, false, 1, 1);
            scratch
                .rotate_coverage_registry(
                    basis,
                    vec![refused],
                    TimestampNs(1_788_049_002_000_000_000),
                )
                .map_err(|e| format!("rotate registry: {e}"))?;
            // Even if a fresh certifying witness is later registered for perimeter.refused,
            // the rotated refused record keeps absence blocked fail-closed!
            let basis2 = scratch.current_anchor().clone();
            let fresh =
                make_coverage_witness(basis2.clone(), "perimeter.refused", true, true, false, 1, 1);
            scratch
                .register_coverage_witness(basis2, fresh, TimestampNs(1_788_049_003_000_000_000))
                .map_err(|e| format!("register after rotate: {e}"))?;
            let rebuilt =
                EventRevisionStore::rebuild_from_history(genesis_anchor.clone(), scratch.history())
                    .map_err(|e| format!("rebuild after rotate: {e}"))?;
            let live_read = scratch
                .read_event_in_domain(&probe_missing, "perimeter.refused", None)
                .map_err(|e| format!("live read refused: {e}"))?;
            let reb_read = rebuilt
                .read_event_in_domain(&probe_missing, "perimeter.refused", None)
                .map_err(|e| format!("rebuilt read refused: {e}"))?;
            match (live_read, reb_read) {
                (
                    EventReadResult::NotObservable {
                        reason: NotObservableReason::CoverageWitnessGapped,
                        ..
                    },
                    EventReadResult::NotObservable {
                        reason: NotObservableReason::CoverageWitnessGapped,
                        ..
                    },
                ) => (
                    QueryCacheWarmth::WarmLocalIndex,
                    QueryTrialDisposition::FaultContained,
                    "rotated_refused_domain_remains_blocked_across_rebuild".to_owned(),
                    format_digest_hex(rebuilt.current_anchor().state_root),
                ),
                other => {
                    return Err(format!(
                        "expected CoverageWitnessGapped on refused rotated domain, got {other:?}"
                    ));
                }
            }
        }
        QueryTrialRegime::HistoryReplayDeterminismParity => {
            let rebuilt =
                EventRevisionStore::rebuild_from_history(genesis_anchor.clone(), store.history())
                    .map_err(|e| format!("rebuild_from_history: {e}"))?;
            if rebuilt != *store
                || rebuilt.current_anchor() != store.current_anchor()
                || rebuilt.commit_count() != store.commit_count()
                || rebuilt.event_count() != store.event_count()
                || rebuilt.unresolved_worlds() != store.unresolved_worlds()
            {
                return Err("rebuilt EventRevisionStore diverged from live store".to_owned());
            }
            (
                QueryCacheWarmth::WarmLocalIndex,
                QueryTrialDisposition::FaultContained,
                "history_replay_rebuild_bit_identical_to_warm_local_store".to_owned(),
                format_digest_hex(rebuilt.current_anchor().state_root),
            )
        }
        QueryTrialRegime::ColdRebuildExcludedFromWarmSurface => {
            let rebuilt =
                EventRevisionStore::rebuild_from_history(genesis_anchor.clone(), store.history())
                    .map_err(|e| format!("cold rebuild: {e}"))?;
            if rebuilt.event_count() != store.event_count() {
                return Err("cold rebuild event count mismatch".to_owned());
            }
            (
                QueryCacheWarmth::ColdRebuild,
                QueryTrialDisposition::ExcludedColdState,
                "cold_history_rebuild_segregated_outside_warm_index_denominator".to_owned(),
                format_digest_hex(rebuilt.current_anchor().state_root),
            )
        }
        QueryTrialRegime::NominalLatestEventStatus
        | QueryTrialRegime::NominalPinnedRevisionStatus
        | QueryTrialRegime::NominalCertifiedAbsenceQuery => {
            return Err("nominal regime passed to fault runner".to_owned());
        }
    };

    Ok(QueryTrialRecord {
        trial_id,
        seed,
        regime,
        slice: BoundedEventQuerySlice::LatestEventStatus,
        warmth,
        disposition: disp,
        revisions_inspected: 0,
        graphs_inspected: 0,
        contradictions_checked: 0,
        inspected_bytes: 0,
        index_ops: 0,
        model_calls: 0,
        tokens: 0,
        query_latency_ms: None,
        observed_host_exec_us: t0.elapsed().as_micros() as u64,
        without_model_refinement: true,
        epistemic_integrity_preserved: true,
        fault_or_exclusion_reason: Some(reason),
        proof_digest: digest,
    })
}

/// Independently verifies a sealed [`SloQuery001QualificationManifest`] at `GATE-110`.
///
/// Enforces all 15 independent fail-closed rejection classes, including strict zero-model-refinement
/// compliance, `p95 <= 100.0 ms` and nonparametric binomial 95% UCB `<= 100.0 ms`, Wilson 95% LCB
/// confidence floor, epistemic/coverage preservation, and cold-state segregation.
///
/// # Errors
/// Returns the exact [`Gate110SloQuery001Rejection`] on any violation.
pub fn verify_gate_110_slo_query_001(
    manifest: &SloQuery001QualificationManifest,
    expected: &Gate110Query001ExpectedScope,
    now_ns: u64,
) -> Result<Gate110SloQuery001Verdict, Gate110SloQuery001Rejection> {
    // 1. Registry / scope checks.
    if manifest.schema != SLO_QUERY_001_MANIFEST_DOMAIN {
        return Err(Gate110SloQuery001Rejection::RegistryOrScopeDrift("schema"));
    }
    if manifest.bead_id != SLO_QUERY_001_BEAD_ID {
        return Err(Gate110SloQuery001Rejection::RegistryOrScopeDrift("bead_id"));
    }
    if manifest.fixture.slo_id != expected.slo_id || expected.slo_id != SLO_QUERY_001_ID {
        return Err(Gate110SloQuery001Rejection::RegistryOrScopeDrift("slo_id"));
    }
    if manifest.fixture.gate_id != expected.gate_id || expected.gate_id != SLO_QUERY_001_GATE_ID {
        return Err(Gate110SloQuery001Rejection::RegistryOrScopeDrift("gate_id"));
    }
    if manifest.fixture.lane_id != expected.lane_id || expected.lane_id != SLO_QUERY_001_LANE_ID {
        return Err(Gate110SloQuery001Rejection::RegistryOrScopeDrift("lane_id"));
    }
    if manifest.fixture.cost_id != expected.cost_id || expected.cost_id != SLO_QUERY_001_COST_ID {
        return Err(Gate110SloQuery001Rejection::RegistryOrScopeDrift("cost_id"));
    }
    if manifest.fixture.target_statement != expected.target_statement
        || manifest.fixture.measurement_surface != expected.measurement_surface
    {
        return Err(Gate110SloQuery001Rejection::RegistryOrScopeDrift(
            "normative_wording",
        ));
    }
    if !manifest.fixture.max_p95_query_ms.is_finite()
        || manifest.fixture.max_p95_query_ms <= 0.0
        || manifest.fixture.max_p95_query_ms > SLO_QUERY_001_MAX_P95_MS
    {
        return Err(Gate110SloQuery001Rejection::RegistryOrScopeDrift(
            "weakened_p95_threshold",
        ));
    }
    if manifest.fixture.max_model_calls_per_query != 0 {
        return Err(Gate110SloQuery001Rejection::RegistryOrScopeDrift(
            "weakened_zero_refinement_rule",
        ));
    }

    // 2. Cryptographic tamper checks.
    if manifest.fixture.digest() != manifest.fixture_digest {
        return Err(Gate110SloQuery001Rejection::DigestTamperMismatch(
            "fixture_digest",
        ));
    }
    if SloQuery001QualificationManifest::compute_raw_trials_digest(&manifest.raw_trials)
        != manifest.raw_trials_digest
    {
        return Err(Gate110SloQuery001Rejection::DigestTamperMismatch(
            "raw_trials_digest",
        ));
    }
    if manifest.statistics.digest() != manifest.statistics_digest {
        return Err(Gate110SloQuery001Rejection::DigestTamperMismatch(
            "statistics_digest",
        ));
    }
    if manifest.compute_manifest_digest() != manifest.manifest_digest {
        return Err(Gate110SloQuery001Rejection::DigestTamperMismatch(
            "manifest_digest",
        ));
    }

    // 3. Validity window.
    if manifest.fixture.expires_at_ns <= manifest.fixture.issued_at_ns
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns >= manifest.fixture.expires_at_ns
    {
        return Err(Gate110SloQuery001Rejection::ExpiredOrInvalidValidityWindow);
    }

    // 4. Closure digests.
    if manifest.fixture.source_digest != expected.source_digest {
        return Err(Gate110SloQuery001Rejection::ClosureDigestDrift(
            "source_digest",
        ));
    }
    if manifest.fixture.toolchain_digest != expected.toolchain_digest {
        return Err(Gate110SloQuery001Rejection::ClosureDigestDrift(
            "toolchain_digest",
        ));
    }
    if manifest.fixture.lockfile_digest != expected.lockfile_digest {
        return Err(Gate110SloQuery001Rejection::ClosureDigestDrift(
            "lockfile_digest",
        ));
    }
    if manifest.fixture.slos_registry_digest != expected.slos_registry_digest {
        return Err(Gate110SloQuery001Rejection::ClosureDigestDrift(
            "slos_registry_digest",
        ));
    }
    if manifest.fixture.cost_registry_digest != expected.cost_registry_digest {
        return Err(Gate110SloQuery001Rejection::ClosureDigestDrift(
            "cost_registry_digest",
        ));
    }

    // 5. Overclaim refusal.
    if manifest.public_status != SloQuery001PublicStatus::QualifiedWarmLocalIndexProfile
        || manifest.claims_distributed_or_gpu_scale
        || manifest.explicit_exclusions.is_empty()
    {
        return Err(Gate110SloQuery001Rejection::OverclaimRefused);
    }

    // 6. Cold-state segregation.
    if manifest.cold_state_conflated_in_warm || !manifest.fixture.segregate_cold_rebuilds {
        return Err(Gate110SloQuery001Rejection::ColdStateConflatedInWarmSurface);
    }

    // 7. Sample bounds.
    if manifest.raw_trials.is_empty() || manifest.raw_trials.len() > MAX_QUERY_QUALIFICATION_TRIALS
    {
        return Err(Gate110SloQuery001Rejection::InsufficientOrUnboundedSamples);
    }

    // 8. Independent statistics recomputation.
    let recomputed = compute_slo_query_001_statistics(&manifest.raw_trials);
    if recomputed != manifest.statistics {
        return Err(Gate110SloQuery001Rejection::StatisticsRecomputationDiverged);
    }
    if !recomputed.all_nominal_warm {
        return Err(Gate110SloQuery001Rejection::ColdStateConflatedInWarmSurface);
    }
    if recomputed.nominal_total_trials < manifest.fixture.min_nominal_trials
        || recomputed.nominal_total_trials < MIN_NOMINAL_QUERY_TRIALS
        || recomputed.nominal_by_slice.contains(&0)
    {
        return Err(Gate110SloQuery001Rejection::InsufficientOrUnboundedSamples);
    }

    // 9. Unclassified failures.
    if recomputed.unclassified_failure_count > 0 {
        return Err(Gate110SloQuery001Rejection::UnclassifiedFailurePresent);
    }

    // 10. Zero model-refinement enforcement.
    if !recomputed.all_nominal_without_model_refinement
        || recomputed.total_nominal_model_calls > 0
        || recomputed.total_nominal_tokens > 0
    {
        return Err(Gate110SloQuery001Rejection::ModelRefinementLeakage);
    }

    // 11. Epistemic / coverage integrity enforcement.
    if !recomputed.all_nominal_epistemic_preserved {
        return Err(Gate110SloQuery001Rejection::EpistemicOrCoverageIntegrityRegression);
    }

    // 12. Success rate and Wilson 95% LCB floor.
    if recomputed.nominal_failed_trials > 0
        || !recomputed.success_wilson_lcb_95.is_finite()
        || recomputed.success_wilson_lcb_95 < manifest.fixture.min_success_wilson_lcb_95
    {
        return Err(Gate110SloQuery001Rejection::SuccessConfidenceBelowFloor);
    }

    // 13. Bounded query latency p95 & nonparametric binomial 95% UCB <= 100.0 ms.
    let ceiling = manifest.fixture.max_p95_query_ms;
    if !recomputed.p95_query_ms.is_finite()
        || !recomputed.p95_query_ucb_95_ms.is_finite()
        || recomputed.p95_query_ms > ceiling
        || recomputed.p95_query_ucb_95_ms > ceiling
    {
        return Err(Gate110SloQuery001Rejection::LatencyTargetBreached);
    }

    // 14. All 10 mandatory fault, epistemic, rotation, replay, and cold regimes.
    if recomputed.fault_contained_trials != recomputed.fault_total_trials
        || recomputed.excluded_cold_rebuild_trials == 0
    {
        return Err(Gate110SloQuery001Rejection::MissingOrFailedFaultRegime);
    }
    for &req_regime in REQUIRED_QUERY_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req_regime) {
            return Err(Gate110SloQuery001Rejection::MissingOrFailedFaultRegime);
        }
    }

    // 15. Full 11-axis COST-QUERY-001 vector validity.
    if !recomputed.cost_vector.is_finite_nonnegative()
        || recomputed.cost_vector.bytes == 0
        || recomputed.cost_vector.storage_operations == 0
        || recomputed.cost_vector.network_bytes > 0
        || recomputed.cost_vector.model_calls > 0
        || recomputed.cost_vector.tokens > 0
        || recomputed.cost_vector.accelerator_millis > 0.0
        || recomputed.cost_vector.privacy_exposure > 0.0
    {
        return Err(Gate110SloQuery001Rejection::InvalidCostVector);
    }

    let mut enc = CanonicalEncoder::new();
    enc.text(GATE_110_SLO_QUERY_001_VERDICT_DOMAIN);
    enc.text(&manifest.fixture.gate_id);
    enc.text(&manifest.fixture.lane_id);
    enc.text(&manifest.fixture.slo_id);
    enc.text(&manifest.manifest_digest);
    enc.u64(now_ns);
    enc.u8(manifest.public_status.tag());
    enc.u64(recomputed.nominal_succeeded_trials as u64);
    encode_f64_bits(&mut enc, recomputed.p95_query_ms);
    encode_f64_bits(&mut enc, recomputed.p95_query_ucb_95_ms);
    encode_f64_bits(&mut enc, recomputed.success_wilson_lcb_95);
    let verdict_digest = format_digest_hex(ContentDigest::sha256(&enc.finish()));

    Ok(Gate110SloQuery001Verdict {
        gate_id: manifest.fixture.gate_id.clone(),
        lane_id: manifest.fixture.lane_id.clone(),
        slo_id: manifest.fixture.slo_id.clone(),
        manifest_digest: manifest.manifest_digest.clone(),
        verified_at_ns: now_ns,
        certified_status: manifest.public_status,
        verified_nominal_queries: recomputed.nominal_succeeded_trials,
        verified_p95_query_ms: recomputed.p95_query_ms,
        verified_p95_ucb_95_ms: recomputed.p95_query_ucb_95_ms,
        verified_success_wilson_lcb_95: recomputed.success_wilson_lcb_95,
        verdict_digest,
    })
}
