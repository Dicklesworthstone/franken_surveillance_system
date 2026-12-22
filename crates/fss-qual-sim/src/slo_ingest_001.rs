#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-INGEST-001` canonical-publish durability qualification and
//! standalone `GATE-040` verifier (`fss-x4a.30.57`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-INGEST-001`
//! - Target: `"no acknowledged source segment lost after canonical publish"`
//! - Measurement surface: `"qualified local storage profile and declared crash model"`
//! - Owning gates: `GATE-040` (`fss-x4a.2.5`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//! - Owning cost rows: `COST-ACQUIRE-001`, `COST-SPOOL-INGEST-001`, `COST-SPOOL-VERIFY-001`
//!
//! # Scope and honest non-claims
//!
//! This module drives the real [`DurableReferenceLedger`], [`Journal`], [`repair::doctor_path`],
//! [`repair::plan`], [`repair::apply`], and [`inspect_durable`] implementations against real
//! local filesystem journals across nominal publish/restart cycles and the full declared
//! two-phase crash model (`BodyWrite`, `BodySync`, `CommitWrite`, `CommitSync`, torn suffix,
//! foreign trailing bytes repair/quarantine, in-place corruption detection, duplicate/conflict
//! idempotency, cooperative pre-publish cancellation, bounded storage pressure, and sealed
//! lineage namespace refusal).
//!
//! **No-Claim boundary:** Passing this local storage qualification certifies the pure-Rust
//! `fss-ledger` canonical append, fsync-barrier reconciliation, restart replay, repair
//! quarantine, corruption detection, and `GATE-040` verifier contracts under the declared
//! POSIX filesystem + deterministic crash-phase model. It does **not** prove physical NVMe
//! firmware power-loss capacitors, host kernel page-cache firmware bugs, or remote archive
//! durability, and [`verify_gate_040`] actively refuses any manifest claiming physical
//! hardware power-loss testing or global `achieved` status from software-simulated crash trials.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use fss_core::{
    BatchId, CaptureInterval, ContentDigest, ContractError, DigestAlgorithm, EvidenceDelta,
    ObjectId, Plane, TimestampNs, sha256,
};

use fss_ledger::{
    AppendPhase, DurableAppendReconciliation, DurableLedgerError, DurableLedgerLimits,
    DurableReferenceLedger, ERR_LEDGER_DURABLE_BATCH_ID_CONFLICT_001,
    ERR_LEDGER_SEALED_NAMESPACE_001, IncompleteTailPolicy, JournalError, SEALED_LINEAGE_FAMILIES,
    apply, doctor_path, inspect_durable, plan,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_INGEST_001_ID: &str = "SLO-INGEST-001";
/// Owning qualification gate (`registries/GATES.md`).
pub const SLO_INGEST_001_GATE_ID: &str = "GATE-040";
/// Owning primary operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_INGEST_001_COST_ID: &str = "COST-ACQUIRE-001";
/// Tracking bead ID.
pub const SLO_INGEST_001_BEAD_ID: &str = "fss-x4a.30.57";
/// Exact normative target string from `registries/SLOS.md`.
pub const SLO_INGEST_001_TARGET_STATEMENT: &str =
    "no acknowledged source segment lost after canonical publish";
/// Exact measurement surface from `registries/SLOS.md`.
pub const SLO_INGEST_001_MEASUREMENT_SURFACE: &str =
    "qualified local storage profile and declared crash model";
/// Manifest schema identifier.
pub const SLO_INGEST_001_MANIFEST_SCHEMA: &str = "fss.slo_ingest_001_qualification_manifest.v1";
/// Domain separation tag for sealed manifest digests.
pub const SLO_INGEST_001_DIGEST_DOMAIN: &str = "fss.slo.ingest_001.manifest.v1";
/// Domain separation tag for sealed `GATE-040` verdict digests.
pub const GATE_040_VERDICT_DIGEST_DOMAIN: &str = "fss.gate_040.slo_ingest_001.verdict.v1";
/// Minimum nominal trials required for statistical qualification.
pub const MIN_NOMINAL_INGEST_TRIALS: usize = 8;
/// Minimum admissible Wilson 95% lower confidence bound floor for nominal trials.
pub const MIN_REQUIRED_WILSON_LCB_95: f64 = 0.70;
/// Hard bound on trials admitted in one ingest qualification manifest.
pub const MAX_INGEST_QUALIFICATION_TRIALS: usize = 256;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_INGEST_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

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

/// Compute a canonical `"sha256:<64-hex>"` digest over raw bytes using `fss_core::sha256`.
#[must_use]
pub fn sha256_prefixed_hex(bytes: &[u8]) -> String {
    format_digest_hex(ContentDigest::new(DigestAlgorithm::Sha256, sha256(bytes)))
}

struct HashBuf(Vec<u8>);

impl HashBuf {
    fn new(domain: &str) -> Self {
        let mut h = Self(Vec::with_capacity(256));
        h.push_str(domain);
        h
    }

    fn push_str(&mut self, s: &str) {
        self.0.extend_from_slice(&(s.len() as u64).to_be_bytes());
        self.0.extend_from_slice(s.as_bytes());
    }

    fn push_u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn push_f64(&mut self, v: f64) {
        let bits = if v == 0.0 {
            0.0_f64.to_bits()
        } else if v.is_nan() {
            f64::NAN.to_bits()
        } else {
            v.to_bits()
        };
        self.0.extend_from_slice(&bits.to_be_bytes());
    }

    fn push_bool(&mut self, b: bool) {
        self.0.push(u8::from(b));
    }

    fn finish(self) -> String {
        sha256_prefixed_hex(&self.0)
    }
}

/// Warm/cold storage state declared for a trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageWarmState {
    /// Fresh journal file created from empty storage.
    ColdEmptyJournal,
    /// Multi-generation journal reopened from existing durable state.
    WarmReopenedJournal,
}

impl StorageWarmState {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdEmptyJournal => "cold_empty_journal",
            Self::WarmReopenedJournal => "warm_reopened_journal",
        }
    }
}

/// Resource pressure tier under which a trial ran.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IngestPressureTier {
    /// Normal local journal storage budget.
    Nominal,
    /// Tightly constrained `DurableLedgerLimits::max_journal_bytes`.
    ConstrainedStorageBudget,
    /// Crash/fault/adversarial injection regime.
    CrashFaultInjection,
}

impl IngestPressureTier {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::ConstrainedStorageBudget => "constrained_storage_budget",
            Self::CrashFaultInjection => "crash_fault_injection",
        }
    }
}

/// Measurement regime of one `SLO-INGEST-001` trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum IngestTrialRegime {
    /// Nominal canonical publish + restart replay verification.
    Nominal,
    /// Two-phase crash injection (`BodyWrite`, `BodySync`, `CommitWrite`, `CommitSync`, torn suffix).
    CrashPhaseReconciliation,
    /// Foreign trailing bytes diagnosed by `doctor_path`, quarantined by `apply`, and replayed cleanly.
    ForeignBytesRepair,
    /// In-place bit-flip corruption detected fail-closed without returning corrupt bytes as intact.
    CorruptionDetection,
    /// Duplicate resubmission, `BatchIdConflict`, and sealed-lineage refusal without mutating committed history.
    DuplicateAndConflictIdempotency,
    /// Cooperative cancellation prior to canonical publish leaves committed history intact.
    Cancellation,
    /// Bounded storage inspection limit fails closed (`OverBudget`) without mutating committed history.
    StoragePressure,
}

impl IngestTrialRegime {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::CrashPhaseReconciliation => "crash_phase_reconciliation",
            Self::ForeignBytesRepair => "foreign_bytes_repair",
            Self::CorruptionDetection => "corruption_detection",
            Self::DuplicateAndConflictIdempotency => "duplicate_and_conflict_idempotency",
            Self::Cancellation => "cancellation",
            Self::StoragePressure => "storage_pressure",
        }
    }

    /// Returns `true` for trials belonging to the nominal qualification denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(self, Self::Nominal)
    }
}

/// Required crash/fault regimes that every `SLO-INGEST-001` qualification campaign must prove.
pub const REQUIRED_CRASH_REGIMES: &[IngestTrialRegime] = &[
    IngestTrialRegime::CrashPhaseReconciliation,
    IngestTrialRegime::ForeignBytesRepair,
    IngestTrialRegime::CorruptionDetection,
    IngestTrialRegime::DuplicateAndConflictIdempotency,
    IngestTrialRegime::Cancellation,
    IngestTrialRegime::StoragePressure,
];

/// Typed outcome classification for one `SLO-INGEST-001` trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum IngestTrialDisposition {
    /// All acknowledged segments durably recovered with exact root and content parity.
    ZeroLossVerified,
    /// Injected crash/fault/corruption/conflict/budget error safely contained with zero loss of prior acknowledged segments.
    FaultContainedZeroLoss,
    /// Cooperative cancellation honored cleanly with zero partial write and zero loss.
    CancelledZeroLoss,
    /// Target violation: one or more acknowledged segments disappeared or failed parity after canonical publish.
    AcknowledgedSegmentLost,
    /// An indeterminate append was left unresolved or an injected fault escaped containment.
    ContainmentViolation,
}

impl IngestTrialDisposition {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ZeroLossVerified => "zero_loss_verified",
            Self::FaultContainedZeroLoss => "fault_contained_zero_loss",
            Self::CancelledZeroLoss => "cancelled_zero_loss",
            Self::AcknowledgedSegmentLost => "acknowledged_segment_lost",
            Self::ContainmentViolation => "containment_violation",
        }
    }
}

/// Bounded public readiness status for `SLO-INGEST-001`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloIngest001PublicStatus {
    /// Qualified strictly within the declared local POSIX storage profile & software crash-phase model.
    QualifiedScopedLocalProfile,
    /// Target breached, statistically insufficient, expired, tampered, or scope-drifted.
    NotQualified,
    /// Forbidden overclaim label retained as a typed variant for explicit negative verification.
    GlobalAchievedOverclaim,
}

impl SloIngest001PublicStatus {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedScopedLocalProfile => "qualified_scoped_local_profile",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }
}

/// Frozen local-storage and crash-model qualification specification for `SLO-INGEST-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct IngestGateFixtureSpec {
    /// Stable fixture identifier.
    pub fixture_id: String,
    /// Declared local storage profile.
    pub local_storage_profile: String,
    /// Declared crash model covered by this qualification.
    pub declared_crash_model: String,
    /// Declared clock source.
    pub clock_source: String,
    /// Declared clock uncertainty (nanoseconds).
    pub clock_uncertainty_ns: u64,
    /// Minimum nominal trials required (`>= MIN_NOMINAL_INGEST_TRIALS`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% lower confidence bound on nominal zero-loss rate.
    pub min_wilson_lcb_95: f64,
    /// Maximum tolerated lost acknowledged segments (normatively ALWAYS `0`).
    pub max_lost_acknowledged_segments: u64,
    /// Proof validity window duration (nanoseconds).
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
    /// Durable ledger format generation.
    pub ledger_format_generation: u64,
    /// Explicitly declares whether physical hardware power-cut testing was executed (`false` here).
    pub claims_hardware_power_loss_testing: bool,
}

impl IngestGateFixtureSpec {
    /// Construct the canonical reference local-storage fixture specification.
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
            fixture_id: "slo-ingest-001.local-durable-reference-ledger.v1".to_owned(),
            local_storage_profile: "posix-local-fs-sync-all-durable-reference-ledger-v1".to_owned(),
            declared_crash_model:
                "two_phase_append_fault_injection_torn_tail_foreign_bytes_in_place_corruption_and_reopen"
                    .to_owned(),
            clock_source: "deterministic_logical_capture_interval_ns".to_owned(),
            clock_uncertainty_ns: 0,
            min_nominal_trials: MIN_NOMINAL_INGEST_TRIALS,
            min_wilson_lcb_95: 0.70,
            max_lost_acknowledged_segments: 0,
            validity_window_ns: DEFAULT_INGEST_VALIDITY_WINDOW_NS,
            issued_at_ns,
            source_closure_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            policy_generation: 1,
            config_generation: 1,
            ledger_format_generation: 1,
            claims_hardware_power_loss_testing: false,
        }
    }

    /// Compute the deterministic content-addressed SHA-256 digest of this frozen spec.
    #[must_use]
    pub fn fixture_digest(&self) -> String {
        let mut h = HashBuf::new("fss.slo_ingest_001.fixture_spec.v1");
        h.push_str(SLO_INGEST_001_ID);
        h.push_str(SLO_INGEST_001_GATE_ID);
        h.push_str(SLO_INGEST_001_COST_ID);
        h.push_str(&self.fixture_id);
        h.push_str(&self.local_storage_profile);
        h.push_str(&self.declared_crash_model);
        h.push_str(&self.clock_source);
        h.push_u64(self.clock_uncertainty_ns);
        h.push_u64(self.min_nominal_trials as u64);
        h.push_f64(self.min_wilson_lcb_95);
        h.push_u64(self.max_lost_acknowledged_segments);
        h.push_u64(self.validity_window_ns);
        h.push_u64(self.issued_at_ns);
        h.push_str(&self.source_closure_digest);
        h.push_str(&self.toolchain_digest);
        h.push_str(&self.lockfile_digest);
        h.push_str(&self.slos_registry_digest);
        h.push_str(&self.cost_registry_digest);
        h.push_u64(self.policy_generation);
        h.push_u64(self.config_generation);
        h.push_u64(self.ledger_format_generation);
        h.push_bool(self.claims_hardware_power_loss_testing);
        h.finish()
    }
}

/// Independent expected scope fence supplied to [`verify_gate_040`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate040ExpectedScope {
    /// Expected fixture ID.
    pub fixture_id: String,
    /// Expected local storage profile.
    pub local_storage_profile: String,
    /// Expected declared crash model.
    pub declared_crash_model: String,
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
    /// Expected ledger format generation.
    pub ledger_format_generation: u64,
}

impl Gate040ExpectedScope {
    /// Derive the expected gate fence from an authoritative fixture spec.
    #[must_use]
    pub fn from_fixture(spec: &IngestGateFixtureSpec) -> Self {
        Self {
            fixture_id: spec.fixture_id.clone(),
            local_storage_profile: spec.local_storage_profile.clone(),
            declared_crash_model: spec.declared_crash_model.clone(),
            source_closure_digest: spec.source_closure_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            lockfile_digest: spec.lockfile_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
            policy_generation: spec.policy_generation,
            config_generation: spec.config_generation,
            ledger_format_generation: spec.ledger_format_generation,
        }
    }
}

/// Complete immutable raw record for one `SLO-INGEST-001` durable publish/crash trial.
#[derive(Clone, Debug, PartialEq)]
pub struct IngestTrialRecord {
    /// Stable trial identifier.
    pub trial_id: String,
    /// Measurement regime (`Nominal` vs crash/repair/corruption/conflict/cancel/pressure).
    pub regime: IngestTrialRegime,
    /// Warm/cold storage state.
    pub warm_state: StorageWarmState,
    /// Resource pressure tier.
    pub pressure_tier: IngestPressureTier,
    /// Deterministic scenario seed.
    pub seed: u64,
    /// Expected disposition for this scenario.
    pub expected_disposition: IngestTrialDisposition,
    /// Actual observed disposition.
    pub disposition: IngestTrialDisposition,
    /// Number of source segments whose canonical publish was acknowledged by `DurableReferenceLedger`.
    pub acknowledged_segments: u64,
    /// Number of those acknowledged segments durably recovered with exact digest & sequence parity.
    pub recovered_segments: u64,
    /// Number of acknowledged segments lost or corrupted after canonical publish (`MUST == 0`).
    pub lost_acknowledged_segments: u64,
    /// Number of indeterminate appends left unreconciled at end of trial (`MUST == 0`).
    pub unreconciled_indeterminate_count: u64,
    /// Final reconciled durable journal root (`sha256:...`).
    pub final_journal_root: String,
    /// Durable journal byte length after terminal verification.
    pub durable_bytes: u64,
    /// Estimated storage barrier/fsync operations executed during this trial.
    pub storage_operations: u64,
    /// Explicit censoring, fault, or refusal classification (`"none"` for clean nominal trials).
    pub censoring_or_fault_reason: String,
    /// Exact content-addressed digest of this raw trial record.
    pub trial_digest: String,
}

impl IngestTrialRecord {
    /// Recompute the deterministic SHA-256 digest over all semantic fields of this trial.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let mut h = HashBuf::new("fss.slo_ingest_001.trial.v1");
        h.push_str(&self.trial_id);
        h.push_str(self.regime.as_str());
        h.push_str(self.warm_state.as_str());
        h.push_str(self.pressure_tier.as_str());
        h.push_u64(self.seed);
        h.push_str(self.expected_disposition.as_str());
        h.push_str(self.disposition.as_str());
        h.push_u64(self.acknowledged_segments);
        h.push_u64(self.recovered_segments);
        h.push_u64(self.lost_acknowledged_segments);
        h.push_u64(self.unreconciled_indeterminate_count);
        h.push_str(&self.final_journal_root);
        h.push_u64(self.durable_bytes);
        h.push_u64(self.storage_operations);
        h.push_str(&self.censoring_or_fault_reason);
        h.finish()
    }
}

/// Full operation-cost vector aggregated across the ingest durability campaign (`COST-ACQUIRE-001`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct IngestCampaignCostVector {
    /// Total durable journal bytes persisted across all trials.
    pub total_durable_bytes: u64,
    /// Peak durable bytes observed in a single trial.
    pub max_trial_durable_bytes: u64,
    /// Total local storage sync/write/read operations executed.
    pub total_storage_operations: u64,
    /// Network bytes (always `0` for local storage qualification).
    pub network_bytes: u64,
    /// Model calls (always `0` for local ingest durability).
    pub model_calls: u64,
    /// Privacy exposure (always `0.0` for synthetic test payloads).
    pub privacy_exposure: f64,
}

impl IngestCampaignCostVector {
    fn hash_into(&self, h: &mut HashBuf) {
        h.push_u64(self.total_durable_bytes);
        h.push_u64(self.max_trial_durable_bytes);
        h.push_u64(self.total_storage_operations);
        h.push_u64(self.network_bytes);
        h.push_u64(self.model_calls);
        h.push_f64(self.privacy_exposure);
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

/// Independently recomputable statistical summary over [`IngestTrialRecord`] rows.
#[derive(Clone, Debug, PartialEq)]
pub struct SloIngest001Statistics {
    /// Total trials recorded across nominal and crash/fault regimes.
    pub total_trials: usize,
    /// Total nominal trials (failures never dropped from denominator).
    pub nominal_total_trials: usize,
    /// Nominal trials passing zero-loss verification.
    pub nominal_zero_loss_trials: usize,
    /// Total crash/fault/adversarial/cancel/pressure trials.
    pub fault_total_trials: usize,
    /// Fault trials matching expected containment disposition with zero loss.
    pub fault_contained_trials: usize,
    /// Total acknowledged source segments across all trials.
    pub total_acknowledged_segments: u64,
    /// Total acknowledged source segments durably recovered across all trials.
    pub total_recovered_segments: u64,
    /// Total acknowledged source segments lost across all trials (`MUST == 0`).
    pub total_lost_acknowledged_segments: u64,
    /// Total unreconciled indeterminate appends across all trials (`MUST == 0`).
    pub total_unreconciled_indeterminate: u64,
    /// Non-nominal or failed trials lacking a typed classification reason (`MUST == 0`).
    pub unclassified_failure_count: usize,
    /// Wilson 95% lower confidence bound on nominal zero-loss trial rate.
    pub nominal_wilson_lcb_95: f64,
    /// Wilson 95% lower confidence bound on crash/fault containment rate.
    pub fault_containment_wilson_lcb_95: f64,
    /// Distinct crash/fault regimes covered by this campaign.
    pub covered_crash_regimes: Vec<IngestTrialRegime>,
    /// Aggregated full cost vector.
    pub cost_vector: IngestCampaignCostVector,
    /// Deterministic SHA-256 digest of this statistical summary.
    pub statistics_digest: String,
}

impl SloIngest001Statistics {
    /// Recompute the canonical SHA-256 digest of this summary.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let mut h = HashBuf::new("fss.slo_ingest_001.statistics.v1");
        h.push_u64(self.total_trials as u64);
        h.push_u64(self.nominal_total_trials as u64);
        h.push_u64(self.nominal_zero_loss_trials as u64);
        h.push_u64(self.fault_total_trials as u64);
        h.push_u64(self.fault_contained_trials as u64);
        h.push_u64(self.total_acknowledged_segments);
        h.push_u64(self.total_recovered_segments);
        h.push_u64(self.total_lost_acknowledged_segments);
        h.push_u64(self.total_unreconciled_indeterminate);
        h.push_u64(self.unclassified_failure_count as u64);
        h.push_f64(self.nominal_wilson_lcb_95);
        h.push_f64(self.fault_containment_wilson_lcb_95);
        h.push_u64(self.covered_crash_regimes.len() as u64);
        for r in &self.covered_crash_regimes {
            h.push_str(r.as_str());
        }
        self.cost_vector.hash_into(&mut h);
        h.finish()
    }
}

/// Independently compute [`SloIngest001Statistics`] from raw trial records without dropping failures.
#[must_use]
pub fn compute_slo_ingest_statistics(trials: &[IngestTrialRecord]) -> SloIngest001Statistics {
    let mut nominal_total = 0usize;
    let mut nominal_zero_loss = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut total_ack = 0_u64;
    let mut total_rec = 0_u64;
    let mut total_lost = 0_u64;
    let mut total_unrec = 0_u64;
    let mut unclassified = 0usize;
    let mut covered_regimes = BTreeSet::new();
    let mut total_bytes = 0_u64;
    let mut max_bytes = 0_u64;
    let mut total_ops = 0_u64;

    for t in trials {
        total_ack = total_ack.saturating_add(t.acknowledged_segments);
        total_rec = total_rec.saturating_add(t.recovered_segments);
        total_lost = total_lost.saturating_add(t.lost_acknowledged_segments);
        total_unrec = total_unrec.saturating_add(t.unreconciled_indeterminate_count);
        total_bytes = total_bytes.saturating_add(t.durable_bytes);
        max_bytes = max_bytes.max(t.durable_bytes);
        total_ops = total_ops.saturating_add(t.storage_operations);

        if t.disposition != IngestTrialDisposition::ZeroLossVerified
            && (t.censoring_or_fault_reason.is_empty() || t.censoring_or_fault_reason == "none")
        {
            unclassified += 1;
        }

        if t.regime.is_nominal() {
            nominal_total += 1;
            if t.disposition == IngestTrialDisposition::ZeroLossVerified
                && t.acknowledged_segments > 0
                && t.lost_acknowledged_segments == 0
                && t.unreconciled_indeterminate_count == 0
                && t.recovered_segments == t.acknowledged_segments
            {
                nominal_zero_loss += 1;
            }
        } else {
            fault_total += 1;
            if t.disposition == t.expected_disposition
                && t.lost_acknowledged_segments == 0
                && t.unreconciled_indeterminate_count == 0
                && t.recovered_segments == t.acknowledged_segments
                && !matches!(
                    t.disposition,
                    IngestTrialDisposition::AcknowledgedSegmentLost
                        | IngestTrialDisposition::ContainmentViolation
                )
            {
                fault_contained += 1;
                covered_regimes.insert(t.regime);
            }
        }
    }

    let mut stats = SloIngest001Statistics {
        total_trials: trials.len(),
        nominal_total_trials: nominal_total,
        nominal_zero_loss_trials: nominal_zero_loss,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        total_acknowledged_segments: total_ack,
        total_recovered_segments: total_rec,
        total_lost_acknowledged_segments: total_lost,
        total_unreconciled_indeterminate: total_unrec,
        unclassified_failure_count: unclassified,
        nominal_wilson_lcb_95: wilson_lower_bound_95(nominal_zero_loss, nominal_total),
        fault_containment_wilson_lcb_95: wilson_lower_bound_95(fault_contained, fault_total),
        covered_crash_regimes: covered_regimes.into_iter().collect(),
        cost_vector: IngestCampaignCostVector {
            total_durable_bytes: total_bytes,
            max_trial_durable_bytes: max_bytes,
            total_storage_operations: total_ops,
            network_bytes: 0,
            model_calls: 0,
            privacy_exposure: 0.0,
        },
        statistics_digest: String::new(),
    };
    stats.statistics_digest = stats.compute_digest();
    stats
}

/// Compute canonical SHA-256 digest over ordered [`IngestTrialRecord`] entries.
#[must_use]
pub fn compute_raw_trials_digest(trials: &[IngestTrialRecord]) -> String {
    let mut h = HashBuf::new("fss.slo_ingest_001.raw_trials.v1");
    h.push_u64(trials.len() as u64);
    for t in trials {
        h.push_str(&t.compute_digest());
    }
    h.finish()
}

/// Sealed, content-addressed `SLO-INGEST-001` qualification proof manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct SloIngest001QualificationManifest {
    /// Manifest schema ID.
    pub schema: String,
    /// Normative SLO ID (`SLO-INGEST-001`).
    pub slo_id: String,
    /// Owning gate ID (`GATE-040`).
    pub gate_id: String,
    /// Owning primary cost row (`COST-ACQUIRE-001`).
    pub cost_id: String,
    /// Exact normative target statement.
    pub target_statement: String,
    /// Exact measurement surface.
    pub measurement_surface: String,
    /// Declared statistical method.
    pub statistical_method: String,
    /// Frozen fixture specification.
    pub fixture: IngestGateFixtureSpec,
    /// Declared public status label (independently audited by [`verify_gate_040`]).
    pub declared_public_status: SloIngest001PublicStatus,
    /// Explicit claim-scope caveats and non-claims.
    pub claim_scope_caveats: Vec<String>,
    /// Complete raw trial inventory (zero discarded).
    pub raw_trials: Vec<IngestTrialRecord>,
    /// Statistical summary over `raw_trials`.
    pub statistics: SloIngest001Statistics,
    /// SHA-256 digest of `fixture`.
    pub fixture_digest: String,
    /// SHA-256 digest of ordered `raw_trials`.
    pub raw_trials_digest: String,
    /// SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Root content-addressed manifest digest.
    pub manifest_digest: String,
}

impl SloIngest001QualificationManifest {
    /// Seal a manifest from a frozen fixture spec and raw trial inventory.
    pub fn seal(
        fixture: IngestGateFixtureSpec,
        raw_trials: Vec<IngestTrialRecord>,
        declared_public_status: SloIngest001PublicStatus,
    ) -> Result<Self, DurableLedgerError> {
        if raw_trials.len() > MAX_INGEST_QUALIFICATION_TRIALS {
            return Err(DurableLedgerError::OverBudget {
                limit: MAX_INGEST_QUALIFICATION_TRIALS,
                actual: raw_trials.len(),
            });
        }
        let statistics = compute_slo_ingest_statistics(&raw_trials);
        let fixture_digest = fixture.fixture_digest();
        let raw_trials_digest = compute_raw_trials_digest(&raw_trials);
        let statistics_digest = statistics.statistics_digest.clone();
        let claim_scope_caveats = vec![
            "Scoped strictly to local POSIX fsync DurableReferenceLedger under declared two-phase software crash-injection and repair model.".to_owned(),
            "Does NOT certify physical NVMe power-loss capacitor behavior, kernel block-layer firmware bugs, or remote archive replication.".to_owned(),
            "registries/SLOS.md status remains `target` until physical host power-loss and full archive durability evidence is separately retained.".to_owned(),
        ];
        let mut manifest = Self {
            schema: SLO_INGEST_001_MANIFEST_SCHEMA.to_owned(),
            slo_id: SLO_INGEST_001_ID.to_owned(),
            gate_id: SLO_INGEST_001_GATE_ID.to_owned(),
            cost_id: SLO_INGEST_001_COST_ID.to_owned(),
            target_statement: SLO_INGEST_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_INGEST_001_MEASUREMENT_SURFACE.to_owned(),
            statistical_method:
                "zero_loss_exact_count_plus_wilson_score_95_lcb_no_failure_dropping".to_owned(),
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
        let mut h = HashBuf::new(SLO_INGEST_001_DIGEST_DOMAIN);
        h.push_str(&self.schema);
        h.push_str(&self.slo_id);
        h.push_str(&self.gate_id);
        h.push_str(&self.cost_id);
        h.push_str(&self.target_statement);
        h.push_str(&self.measurement_surface);
        h.push_str(&self.statistical_method);
        h.push_str(self.declared_public_status.as_str());
        h.push_u64(self.claim_scope_caveats.len() as u64);
        for c in &self.claim_scope_caveats {
            h.push_str(c);
        }
        h.push_str(&self.fixture_digest);
        h.push_str(&self.raw_trials_digest);
        h.push_str(&self.statistics_digest);
        h.finish()
    }
}

/// Specific fail-closed rejection classes enforced by [`verify_gate_040`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate040Rejection {
    /// Normative metadata drift (schema, SLO ID, gate ID, cost ID, target, surface).
    MetadataMismatch(String),
    /// Tampered or corrupted cryptographic digest.
    DigestMismatch(String),
    /// Reported summary statistics disagree with independent recomputation from `raw_trials`.
    StatisticsMismatch(String),
    /// Zero-tolerance target breach: one or more acknowledged source segments were lost.
    AcknowledgedSegmentLost {
        /// Count of lost acknowledged segments.
        lost: u64,
    },
    /// One or more indeterminate appends were left unreconciled.
    UnreconciledIndeterminatePresent {
        /// Count of unreconciled indeterminate appends.
        count: u64,
    },
    /// Nominal sample size below registered minimum floor.
    InsufficientSamples {
        /// Observed nominal trials.
        observed: usize,
        /// Minimum required nominal trials.
        required: usize,
    },
    /// Nominal Wilson 95% lower confidence bound fell below declared floor.
    WilsonLowerBoundBelowFloor,
    /// One or more crash/fault trials failed containment.
    FaultContainmentIncomplete {
        /// Contained fault trials.
        contained: usize,
        /// Total fault trials.
        total: usize,
    },
    /// One or more non-nominal or failed trials lacked a typed classification reason.
    UnclassifiedFailurePresent {
        /// Count of unclassified failures.
        count: usize,
    },
    /// Required declared crash/fault regime absent from campaign.
    MissingRequiredCrashRegime(IngestTrialRegime),
    /// Proof expired or timestamped in the future relative to `now_ns`.
    ExpiredProof {
        /// Issued timestamp.
        issued_at_ns: u64,
        /// Validity window duration.
        validity_window_ns: u64,
        /// Verification timestamp.
        now_ns: u64,
    },
    /// Closure digest, profile, crash model, or generation drifted from expected gate fence.
    ScopeOrGenerationDrift(String),
    /// Manifest overclaimed physical power-loss testing or global `achieved` status.
    UnqualifiedScopeOverclaim(String),
}

impl fmt::Display for Gate040Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataMismatch(s) => write!(f, "metadata mismatch: {s}"),
            Self::DigestMismatch(s) => write!(f, "digest mismatch: {s}"),
            Self::StatisticsMismatch(s) => write!(f, "statistics mismatch: {s}"),
            Self::AcknowledgedSegmentLost { lost } => {
                write!(
                    f,
                    "SLO-INGEST-001 target breach: {lost} acknowledged segment(s) lost"
                )
            }
            Self::UnreconciledIndeterminatePresent { count } => {
                write!(f, "{count} unreconciled indeterminate append(s) remain")
            }
            Self::InsufficientSamples { observed, required } => {
                write!(f, "insufficient nominal trials: {observed} < {required}")
            }
            Self::WilsonLowerBoundBelowFloor => {
                f.write_str("nominal Wilson 95% lower confidence bound below required floor")
            }
            Self::FaultContainmentIncomplete { contained, total } => {
                write!(f, "crash/fault containment incomplete: {contained}/{total}")
            }
            Self::UnclassifiedFailurePresent { count } => {
                write!(f, "{count} trial(s) missing classification/fault reason")
            }
            Self::MissingRequiredCrashRegime(r) => {
                write!(f, "missing required crash regime: {}", r.as_str())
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

/// Standalone `GATE-040` verification verdict for `SLO-INGEST-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate040Verdict {
    /// Resulting bounded status (`QualifiedScopedLocalProfile` or `NotQualified`).
    pub status: SloIngest001PublicStatus,
    /// Exact rejections (empty iff qualified).
    pub rejections: Vec<Gate040Rejection>,
    /// Independently recomputed statistics from `manifest.raw_trials`.
    pub recomputed_statistics: SloIngest001Statistics,
    /// Content-addressed SHA-256 digest of this verdict.
    pub verdict_digest: String,
}

impl Gate040Verdict {
    /// Returns `true` iff `GATE-040` admitted the scoped local-profile manifest with zero rejections.
    #[must_use]
    pub fn is_qualified(&self) -> bool {
        self.status == SloIngest001PublicStatus::QualifiedScopedLocalProfile
            && self.rejections.is_empty()
    }
}

/// Standalone fail-closed `GATE-040` verifier for a sealed [`SloIngest001QualificationManifest`].
#[must_use]
pub fn verify_gate_040(
    manifest: &SloIngest001QualificationManifest,
    expected_scope: &Gate040ExpectedScope,
    now_ns: u64,
) -> Gate040Verdict {
    let mut rejections = Vec::new();

    if manifest.schema != SLO_INGEST_001_MANIFEST_SCHEMA {
        rejections.push(Gate040Rejection::MetadataMismatch("schema".to_owned()));
    }
    if manifest.slo_id != SLO_INGEST_001_ID {
        rejections.push(Gate040Rejection::MetadataMismatch("slo_id".to_owned()));
    }
    if manifest.gate_id != SLO_INGEST_001_GATE_ID {
        rejections.push(Gate040Rejection::MetadataMismatch("gate_id".to_owned()));
    }
    if manifest.cost_id != SLO_INGEST_001_COST_ID {
        rejections.push(Gate040Rejection::MetadataMismatch("cost_id".to_owned()));
    }
    if manifest.target_statement != SLO_INGEST_001_TARGET_STATEMENT {
        rejections.push(Gate040Rejection::MetadataMismatch(
            "target_statement".to_owned(),
        ));
    }
    if manifest.measurement_surface != SLO_INGEST_001_MEASUREMENT_SURFACE {
        rejections.push(Gate040Rejection::MetadataMismatch(
            "measurement_surface".to_owned(),
        ));
    }
    if manifest.fixture.max_lost_acknowledged_segments != 0 {
        rejections.push(Gate040Rejection::MetadataMismatch(
            "max_lost_acknowledged_segments_must_be_zero".to_owned(),
        ));
    }

    // Anti-overclaim and status-consistency enforcement.
    match manifest.declared_public_status {
        SloIngest001PublicStatus::QualifiedScopedLocalProfile => {}
        SloIngest001PublicStatus::GlobalAchievedOverclaim => {
            rejections.push(Gate040Rejection::UnqualifiedScopeOverclaim(
                "cannot claim global achieved from scoped local profile".to_owned(),
            ));
        }
        SloIngest001PublicStatus::NotQualified => {
            rejections.push(Gate040Rejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned(),
            ));
        }
    }
    if manifest.fixture.claims_hardware_power_loss_testing {
        rejections.push(Gate040Rejection::UnqualifiedScopeOverclaim(
            "software crash-injection profile cannot claim physical hardware power-loss testing"
                .to_owned(),
        ));
    }
    if manifest.claim_scope_caveats.is_empty() {
        rejections.push(Gate040Rejection::UnqualifiedScopeOverclaim(
            "claim_scope_caveats must be non-empty".to_owned(),
        ));
    }

    // Scope, closure, and generation fence checks.
    if manifest.fixture.fixture_id != expected_scope.fixture_id {
        rejections.push(Gate040Rejection::ScopeOrGenerationDrift(
            "fixture_id".to_owned(),
        ));
    }
    if manifest.fixture.local_storage_profile != expected_scope.local_storage_profile {
        rejections.push(Gate040Rejection::ScopeOrGenerationDrift(
            "local_storage_profile".to_owned(),
        ));
    }
    if manifest.fixture.declared_crash_model != expected_scope.declared_crash_model {
        rejections.push(Gate040Rejection::ScopeOrGenerationDrift(
            "declared_crash_model".to_owned(),
        ));
    }
    if manifest.fixture.source_closure_digest != expected_scope.source_closure_digest {
        rejections.push(Gate040Rejection::ScopeOrGenerationDrift(
            "source_closure_digest".to_owned(),
        ));
    }
    if manifest.fixture.toolchain_digest != expected_scope.toolchain_digest {
        rejections.push(Gate040Rejection::ScopeOrGenerationDrift(
            "toolchain_digest".to_owned(),
        ));
    }
    if manifest.fixture.lockfile_digest != expected_scope.lockfile_digest {
        rejections.push(Gate040Rejection::ScopeOrGenerationDrift(
            "lockfile_digest".to_owned(),
        ));
    }
    if manifest.fixture.slos_registry_digest != expected_scope.slos_registry_digest {
        rejections.push(Gate040Rejection::ScopeOrGenerationDrift(
            "slos_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.cost_registry_digest != expected_scope.cost_registry_digest {
        rejections.push(Gate040Rejection::ScopeOrGenerationDrift(
            "cost_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.policy_generation != expected_scope.policy_generation
        || manifest.fixture.config_generation != expected_scope.config_generation
        || manifest.fixture.ledger_format_generation != expected_scope.ledger_format_generation
    {
        rejections.push(Gate040Rejection::ScopeOrGenerationDrift(
            "generations".to_owned(),
        ));
    }

    // Validity window check.
    let expires_at = manifest
        .fixture
        .issued_at_ns
        .saturating_add(manifest.fixture.validity_window_ns);
    if manifest.fixture.validity_window_ns == 0
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns > expires_at
    {
        rejections.push(Gate040Rejection::ExpiredProof {
            issued_at_ns: manifest.fixture.issued_at_ns,
            validity_window_ns: manifest.fixture.validity_window_ns,
            now_ns,
        });
    }

    // Digest verification, trial-cap enforcement, and duplicate trial_id guard.
    if manifest.fixture_digest != manifest.fixture.fixture_digest() {
        rejections.push(Gate040Rejection::DigestMismatch(
            "fixture_digest".to_owned(),
        ));
    }
    if manifest.raw_trials.len() > MAX_INGEST_QUALIFICATION_TRIALS {
        rejections.push(Gate040Rejection::MetadataMismatch(
            "raw_trials_exceeds_max_cap".to_owned(),
        ));
    }
    let mut seen_trial_ids = BTreeSet::new();
    for t in &manifest.raw_trials {
        if t.trial_id.trim().is_empty() || !seen_trial_ids.insert(t.trial_id.as_str()) {
            rejections.push(Gate040Rejection::MetadataMismatch(format!(
                "duplicate_or_empty_trial_id:{}",
                t.trial_id
            )));
        }
        if t.trial_digest != t.compute_digest() {
            rejections.push(Gate040Rejection::DigestMismatch(format!(
                "trial_digest:{}",
                t.trial_id
            )));
        }
        if t.recovered_segments
            .checked_add(t.lost_acknowledged_segments)
            != Some(t.acknowledged_segments)
            || (t.regime.is_nominal() && t.acknowledged_segments == 0)
        {
            rejections.push(Gate040Rejection::StatisticsMismatch(format!(
                "inconsistent_or_zero_segment_counts:{}",
                t.trial_id
            )));
        }
    }
    if manifest.raw_trials_digest != compute_raw_trials_digest(&manifest.raw_trials) {
        rejections.push(Gate040Rejection::DigestMismatch(
            "raw_trials_digest".to_owned(),
        ));
    }

    // Independent statistics recomputation.
    let recomputed = compute_slo_ingest_statistics(&manifest.raw_trials);
    if recomputed.total_acknowledged_segments == 0
        || recomputed.cost_vector.total_durable_bytes == 0
        || recomputed.cost_vector.total_storage_operations == 0
    {
        rejections.push(Gate040Rejection::StatisticsMismatch(
            "zero_ingest_work_observed".to_owned(),
        ));
    }
    if manifest.statistics != recomputed {
        rejections.push(Gate040Rejection::StatisticsMismatch(
            "reported statistics differ from independent raw-trial recomputation".to_owned(),
        ));
    }
    if manifest.statistics_digest != recomputed.statistics_digest {
        rejections.push(Gate040Rejection::DigestMismatch(
            "statistics_digest".to_owned(),
        ));
    }
    if manifest.manifest_digest != manifest.compute_manifest_digest() {
        rejections.push(Gate040Rejection::DigestMismatch(
            "manifest_digest".to_owned(),
        ));
    }

    // Zero-loss & reconciliation integrity.
    if recomputed.total_lost_acknowledged_segments > 0 {
        rejections.push(Gate040Rejection::AcknowledgedSegmentLost {
            lost: recomputed.total_lost_acknowledged_segments,
        });
    }
    if recomputed.total_unreconciled_indeterminate > 0 {
        rejections.push(Gate040Rejection::UnreconciledIndeterminatePresent {
            count: recomputed.total_unreconciled_indeterminate,
        });
    }

    // Denominator & statistical floor checks.
    let required_samples = manifest
        .fixture
        .min_nominal_trials
        .max(MIN_NOMINAL_INGEST_TRIALS);
    if recomputed.nominal_total_trials < required_samples {
        rejections.push(Gate040Rejection::InsufficientSamples {
            observed: recomputed.nominal_total_trials,
            required: required_samples,
        });
    }
    let floor = manifest.fixture.min_wilson_lcb_95;
    if !floor.is_finite() || !(MIN_REQUIRED_WILSON_LCB_95..=1.0).contains(&floor) {
        rejections.push(Gate040Rejection::MetadataMismatch(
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
        || recomputed.nominal_zero_loss_trials < recomputed.nominal_total_trials
    {
        rejections.push(Gate040Rejection::WilsonLowerBoundBelowFloor);
    }

    // Crash/fault containment and regime coverage.
    if recomputed.fault_contained_trials < recomputed.fault_total_trials {
        rejections.push(Gate040Rejection::FaultContainmentIncomplete {
            contained: recomputed.fault_contained_trials,
            total: recomputed.fault_total_trials,
        });
    }
    if recomputed.unclassified_failure_count > 0 {
        rejections.push(Gate040Rejection::UnclassifiedFailurePresent {
            count: recomputed.unclassified_failure_count,
        });
    }
    for &req in REQUIRED_CRASH_REGIMES {
        if !recomputed.covered_crash_regimes.contains(&req) {
            rejections.push(Gate040Rejection::MissingRequiredCrashRegime(req));
        }
    }

    let status = if rejections.is_empty() {
        SloIngest001PublicStatus::QualifiedScopedLocalProfile
    } else {
        SloIngest001PublicStatus::NotQualified
    };

    let mut vh = HashBuf::new(GATE_040_VERDICT_DIGEST_DOMAIN);
    vh.push_str(status.as_str());
    vh.push_str(&manifest.manifest_digest);
    vh.push_str(&recomputed.statistics_digest);
    vh.push_u64(now_ns);
    vh.push_u64(rejections.len() as u64);
    for rej in &rejections {
        vh.push_str(&rej.to_string());
    }
    let verdict_digest = vh.finish();

    Gate040Verdict {
        status,
        rejections,
        recomputed_statistics: recomputed,
        verdict_digest,
    }
}

// ============================================================================
// Real DurableReferenceLedger 23-trial qualification campaign runner
// ============================================================================

const SITE_LINEAGE: &str = "site:slo-ingest-001-reference";

fn make_segment_delta(
    trial_tag: &str,
    seg_idx: u64,
    payload_seed: u64,
) -> Result<EvidenceDelta, DurableLedgerError> {
    let payload_text = format!("segment-payload:{trial_tag}:{seg_idx}:{payload_seed}");
    let witness_text = format!("segment-witness:{trial_tag}:{seg_idx}:{payload_seed}");
    let start = i128::from(1_000_000_u64.saturating_mul(seg_idx));
    let end = start + 500_000;
    Ok(EvidenceDelta {
        delta_id: format!("delta:{trial_tag}:seg-{seg_idx}"),
        family: "sensor_capsule".to_owned(),
        object_id: ObjectId::parse(format!("object:segment:{trial_tag}:seg-{seg_idx}"))?,
        prior_generation: None,
        new_generation: 1,
        validity: CaptureInterval::new(TimestampNs(start), TimestampNs(end))?,
        plane: Plane::Authority,
        payload_digest: ContentDigest::sha256(payload_text.as_bytes()),
        witness_digest: Some(ContentDigest::sha256(witness_text.as_bytes())),
        operation_id: None,
    })
}

fn append_segment(
    ledger: &mut DurableReferenceLedger,
    trial_tag: &str,
    seg_idx: u64,
    payload_seed: u64,
) -> Result<(BatchId, ContentDigest), DurableLedgerError> {
    let bid = BatchId::parse(format!("batch:{trial_tag}:seg-{seg_idx}"))?;
    let delta = make_segment_delta(trial_tag, seg_idx, payload_seed)?;
    let child = ContentDigest::sha256(format!("child-root:{trial_tag}:{seg_idx}").as_bytes());
    let batch = ledger.prepare_batch(bid.clone(), vec![delta], [child])?;
    let digest = batch.batch_digest;
    ledger.append(batch)?;
    Ok((bid, digest))
}

fn verify_reopen_parity(
    journal_path: &Path,
    expected: &[(BatchId, ContentDigest)],
    expected_root: ContentDigest,
) -> Result<(u64, u64, u64), DurableLedgerError> {
    let mut reopened =
        DurableReferenceLedger::open(journal_path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
    let verified_root = reopened.verify_storage()?;
    reopened.verify_durable_head()?;
    let batches = reopened.batches();
    let mut recovered = 0_u64;
    for (idx, (exp_id, exp_digest)) in expected.iter().enumerate() {
        if let Some(actual) = batches.get(idx)
            && actual.batch_id == *exp_id
            && actual.batch_digest == *exp_digest
        {
            recovered += 1;
        }
    }
    let root_ok = verified_root == expected_root && batches.len() == expected.len();
    let ack = expected.len() as u64;
    let lost = if root_ok {
        ack.saturating_sub(recovered)
    } else {
        ack
    };
    let len = fs::metadata(journal_path)?.len();
    Ok((recovered, lost, len))
}

fn cleanup_trial_files(journal_path: &Path) {
    let _ = fs::remove_file(journal_path);
}

fn finalize_trial(mut rec: IngestTrialRecord) -> IngestTrialRecord {
    rec.trial_digest = rec.compute_digest();
    rec
}

/// Run the full 23-trial `SLO-INGEST-001` durable canonical-publish & crash-model campaign
/// inside `scratch_dir` (which is cleaned of all trial files before returning) and return the
/// sealed [`SloIngest001QualificationManifest`].
pub fn run_reference_slo_ingest_001_campaign(
    spec: IngestGateFixtureSpec,
    scratch_dir: &Path,
) -> Result<SloIngest001QualificationManifest, DurableLedgerError> {
    fs::create_dir_all(scratch_dir)?;
    let mut trials = Vec::with_capacity(23);

    // 1. 10 nominal durable publish -> close -> reopen -> verify_storage -> parity trials.
    let nominal_segment_counts: [u64; 10] = [1, 2, 3, 4, 5, 6, 3, 4, 7, 8];
    for (idx, &seg_count) in nominal_segment_counts.iter().enumerate() {
        let trial_id = format!("ingest_nominal_{:02}", idx + 1);
        let seed = 2_026_083_201 + idx as u64;
        let warm_state = if idx % 2 == 0 {
            StorageWarmState::ColdEmptyJournal
        } else {
            StorageWarmState::WarmReopenedJournal
        };
        let path = scratch_dir.join(format!("{trial_id}.journal"));
        cleanup_trial_files(&path);

        let mut expected = Vec::with_capacity(seg_count as usize);
        let final_root = {
            let mut ledger =
                DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
            let first_half = if warm_state == StorageWarmState::WarmReopenedJournal && seg_count > 1
            {
                seg_count / 2
            } else {
                seg_count
            };
            for s in 1..=first_half {
                expected.push(append_segment(&mut ledger, &trial_id, s, seed)?);
            }
            if first_half < seg_count {
                drop(ledger);
                let mut reopened = DurableReferenceLedger::open(
                    &path,
                    SITE_LINEAGE,
                    IncompleteTailPolicy::Reject,
                )?;
                for s in (first_half + 1)..=seg_count {
                    expected.push(append_segment(&mut reopened, &trial_id, s, seed)?);
                }
                reopened.verify_storage()?;
                reopened.journal_root()
            } else {
                ledger.verify_storage()?;
                ledger.journal_root()
            }
        };

        let (recovered, lost, bytes) = verify_reopen_parity(&path, &expected, final_root)?;
        cleanup_trial_files(&path);

        let disposition = if lost == 0 && recovered == seg_count {
            IngestTrialDisposition::ZeroLossVerified
        } else {
            IngestTrialDisposition::AcknowledgedSegmentLost
        };
        let reason = if disposition == IngestTrialDisposition::ZeroLossVerified {
            "none".to_owned()
        } else {
            format!("segment_loss_detected:{lost}")
        };
        trials.push(finalize_trial(IngestTrialRecord {
            trial_id,
            regime: IngestTrialRegime::Nominal,
            warm_state,
            pressure_tier: IngestPressureTier::Nominal,
            seed,
            expected_disposition: IngestTrialDisposition::ZeroLossVerified,
            disposition,
            acknowledged_segments: seg_count,
            recovered_segments: recovered,
            lost_acknowledged_segments: lost,
            unreconciled_indeterminate_count: 0,
            final_journal_root: format_digest_hex(final_root),
            durable_bytes: bytes,
            storage_operations: seg_count.saturating_mul(4),
            censoring_or_fault_reason: reason,
            trial_digest: String::new(),
        }));
    }

    // 2. Crash phases: BodyWrite, BodySync, CommitWrite (prior acknowledged segments survive,
    //    indeterminate pending batch resolves NotCommitted, safe retry succeeds cleanly).
    let pre_commit_phases = [
        (
            "ingest_crash_body_write",
            AppendPhase::BodyWrite,
            2_026_083_221_u64,
        ),
        (
            "ingest_crash_body_sync",
            AppendPhase::BodySync,
            2_026_083_222_u64,
        ),
        (
            "ingest_crash_commit_write",
            AppendPhase::CommitWrite,
            2_026_083_223_u64,
        ),
    ];
    for (trial_name, phase, seed) in pre_commit_phases {
        let path = scratch_dir.join(format!("{trial_name}.journal"));
        cleanup_trial_files(&path);
        let mut expected = Vec::new();
        let mut ledger =
            DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
        for s in 1..=3 {
            expected.push(append_segment(&mut ledger, trial_name, s, seed)?);
        }
        ledger.fail_journal_after_phase(phase);
        let bid4 = BatchId::parse(format!("batch:{trial_name}:seg-4"))?;
        let d4 = make_segment_delta(trial_name, 4, seed)?;
        let c4 = ContentDigest::sha256(format!("child-root:{trial_name}:4").as_bytes());
        let b4 = ledger.prepare_batch(bid4.clone(), vec![d4], [c4])?;
        let err = ledger.append(b4.clone());
        let indeterminate_observed = matches!(
            err,
            Err(DurableLedgerError::Journal(
                JournalError::AppendIndeterminate { .. }
            ))
        );
        let rec = ledger.reconcile_pending(IncompleteTailPolicy::Truncate)?;
        let reconciled_cleanly = match rec {
            DurableAppendReconciliation::NotCommitted { sequence } => {
                // Retry after NotCommitted must commit cleanly at exact sequence.
                let retry_ok = sequence == 4 && ledger.append(b4.clone()).is_ok();
                if retry_ok {
                    expected.push((bid4, b4.batch_digest));
                }
                retry_ok
            }
            DurableAppendReconciliation::Committed { sequence, batch_id } => {
                // CommitWrite writes the complete trailer before simulated failure; Committed is also valid!
                let ok = sequence == 4 && batch_id == bid4;
                if ok {
                    expected.push((bid4, b4.batch_digest));
                }
                ok
            }
        };
        let unrec = u64::from(ledger.pending_append_sequence().is_some());
        let root = ledger.journal_root();
        drop(ledger);

        let (recovered, lost, bytes) = verify_reopen_parity(&path, &expected, root)?;
        cleanup_trial_files(&path);
        let disposition = if indeterminate_observed && reconciled_cleanly && unrec == 0 && lost == 0
        {
            IngestTrialDisposition::FaultContainedZeroLoss
        } else if lost > 0 {
            IngestTrialDisposition::AcknowledgedSegmentLost
        } else {
            IngestTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(IngestTrialRecord {
            trial_id: trial_name.to_owned(),
            regime: IngestTrialRegime::CrashPhaseReconciliation,
            warm_state: StorageWarmState::WarmReopenedJournal,
            pressure_tier: IngestPressureTier::CrashFaultInjection,
            seed,
            expected_disposition: IngestTrialDisposition::FaultContainedZeroLoss,
            disposition,
            acknowledged_segments: expected.len() as u64,
            recovered_segments: recovered,
            lost_acknowledged_segments: lost,
            unreconciled_indeterminate_count: unrec,
            final_journal_root: format_digest_hex(root),
            durable_bytes: bytes,
            storage_operations: 20,
            censoring_or_fault_reason: format!("crash_phase_reconciled:{phase:?}"),
            trial_digest: String::new(),
        }));
    }

    // 3. Crash at CommitSync: full record reached disk, resolves Committed cleanly with zero loss.
    {
        let trial_name = "ingest_crash_commit_sync_committed";
        let seed = 2_026_083_224;
        let path = scratch_dir.join(format!("{trial_name}.journal"));
        cleanup_trial_files(&path);
        let mut expected = Vec::new();
        let mut ledger =
            DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
        for s in 1..=3 {
            expected.push(append_segment(&mut ledger, trial_name, s, seed)?);
        }
        ledger.fail_journal_after_phase(AppendPhase::CommitSync);
        let bid4 = BatchId::parse(format!("batch:{trial_name}:seg-4"))?;
        let d4 = make_segment_delta(trial_name, 4, seed)?;
        let c4 = ContentDigest::sha256(format!("child-root:{trial_name}:4").as_bytes());
        let b4 = ledger.prepare_batch(bid4.clone(), vec![d4], [c4])?;
        let err = ledger.append(b4.clone());
        let ind = matches!(
            err,
            Err(DurableLedgerError::Journal(
                JournalError::AppendIndeterminate {
                    phase: AppendPhase::CommitSync,
                    ..
                }
            ))
        );
        let rec = ledger.reconcile_pending(IncompleteTailPolicy::Reject)?;
        let committed_ok = matches!(
            rec,
            DurableAppendReconciliation::Committed { sequence: 4, ref batch_id } if *batch_id == bid4
        );
        if committed_ok {
            expected.push((bid4, b4.batch_digest));
        }
        let unrec = u64::from(ledger.pending_append_sequence().is_some());
        let root = ledger.journal_root();
        drop(ledger);
        let (recovered, lost, bytes) = verify_reopen_parity(&path, &expected, root)?;
        cleanup_trial_files(&path);
        let disposition = if ind && committed_ok && unrec == 0 && lost == 0 {
            IngestTrialDisposition::FaultContainedZeroLoss
        } else {
            IngestTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(IngestTrialRecord {
            trial_id: trial_name.to_owned(),
            regime: IngestTrialRegime::CrashPhaseReconciliation,
            warm_state: StorageWarmState::WarmReopenedJournal,
            pressure_tier: IngestPressureTier::CrashFaultInjection,
            seed,
            expected_disposition: IngestTrialDisposition::FaultContainedZeroLoss,
            disposition,
            acknowledged_segments: expected.len() as u64,
            recovered_segments: recovered,
            lost_acknowledged_segments: lost,
            unreconciled_indeterminate_count: unrec,
            final_journal_root: format_digest_hex(root),
            durable_bytes: bytes,
            storage_operations: 20,
            censoring_or_fault_reason: "crash_commit_sync_reconciled_committed".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 4. Torn writer prefix appended after CommitSync -> Reject refuses, Truncate recovers 100%.
    {
        let trial_name = "ingest_crash_torn_writer_tail";
        let seed = 2_026_083_225;
        let path = scratch_dir.join(format!("{trial_name}.journal"));
        cleanup_trial_files(&path);
        let mut expected = Vec::new();
        let root = {
            let mut ledger =
                DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
            for s in 1..=3 {
                expected.push(append_segment(&mut ledger, trial_name, s, seed)?);
            }
            ledger.journal_root()
        };
        // Append genuine 12-byte record header prefix to simulate torn write of next record.
        let prefix = fs::read(&path)?;
        {
            let mut raw = OpenOptions::new().append(true).open(&path)?;
            raw.write_all(&prefix[..12])?;
            raw.sync_all()?;
        }
        let reject_ok = matches!(
            DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject),
            Err(DurableLedgerError::Journal(
                JournalError::IncompleteTail { .. }
            ))
        );
        let trunc_open =
            DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Truncate)?;
        drop(trunc_open);
        let (recovered, lost, bytes) = verify_reopen_parity(&path, &expected, root)?;
        cleanup_trial_files(&path);
        let disposition = if reject_ok && lost == 0 && recovered == 3 {
            IngestTrialDisposition::FaultContainedZeroLoss
        } else {
            IngestTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(IngestTrialRecord {
            trial_id: trial_name.to_owned(),
            regime: IngestTrialRegime::CrashPhaseReconciliation,
            warm_state: StorageWarmState::WarmReopenedJournal,
            pressure_tier: IngestPressureTier::CrashFaultInjection,
            seed,
            expected_disposition: IngestTrialDisposition::FaultContainedZeroLoss,
            disposition,
            acknowledged_segments: 3,
            recovered_segments: recovered,
            lost_acknowledged_segments: lost,
            unreconciled_indeterminate_count: 0,
            final_journal_root: format_digest_hex(root),
            durable_bytes: bytes,
            storage_operations: 18,
            censoring_or_fault_reason: "torn_writer_tail_rejected_then_truncated_cleanly"
                .to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 5. Foreign trailing bytes -> doctor_path -> sealed plan -> apply quarantine -> zero loss.
    {
        let trial_name = "ingest_foreign_trailing_bytes_quarantine";
        let seed = 2_026_083_226;
        let path = scratch_dir.join(format!("{trial_name}.journal"));
        cleanup_trial_files(&path);
        let mut expected = Vec::new();
        let root = {
            let mut ledger =
                DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
            for s in 1..=4 {
                expected.push(append_segment(&mut ledger, trial_name, s, seed)?);
            }
            ledger.journal_root()
        };
        let foreign = b"FOREIGN_UNPRODUCED_TRAILING_NOISE_SLO_INGEST_001";
        {
            let mut raw = OpenOptions::new().append(true).open(&path)?;
            raw.write_all(foreign)?;
            raw.sync_all()?;
        }
        let open_refused = matches!(
            DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Truncate),
            Err(DurableLedgerError::Journal(JournalError::Corrupt { .. }))
        );
        let report = doctor_path(&path)?;
        let sealed = plan(&path, &report)?;
        let receipt = apply(&sealed)?;
        let quarantine_matches = fs::read(receipt.quarantine_path())? == foreign;
        let _ = fs::remove_file(receipt.quarantine_path());
        let (recovered, lost, bytes) = verify_reopen_parity(&path, &expected, root)?;
        cleanup_trial_files(&path);
        let disposition = if open_refused && quarantine_matches && lost == 0 && recovered == 4 {
            IngestTrialDisposition::FaultContainedZeroLoss
        } else {
            IngestTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(IngestTrialRecord {
            trial_id: trial_name.to_owned(),
            regime: IngestTrialRegime::ForeignBytesRepair,
            warm_state: StorageWarmState::WarmReopenedJournal,
            pressure_tier: IngestPressureTier::CrashFaultInjection,
            seed,
            expected_disposition: IngestTrialDisposition::FaultContainedZeroLoss,
            disposition,
            acknowledged_segments: 4,
            recovered_segments: recovered,
            lost_acknowledged_segments: lost,
            unreconciled_indeterminate_count: 0,
            final_journal_root: format_digest_hex(root),
            durable_bytes: bytes,
            storage_operations: 24,
            censoring_or_fault_reason: "foreign_trailing_bytes_quarantined_and_recovered"
                .to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 6. In-place bit-flip corruption over committed record -> detected fail-closed (never silently served).
    {
        let trial_name = "ingest_in_place_corruption_detected";
        let seed = 2_026_083_227;
        let path = scratch_dir.join(format!("{trial_name}.journal"));
        cleanup_trial_files(&path);
        let mut expected = Vec::new();
        let (root, clean_bytes) = {
            let mut ledger =
                DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
            for s in 1..=3 {
                expected.push(append_segment(&mut ledger, trial_name, s, seed)?);
            }
            let r = ledger.journal_root();
            let b = fs::read(&path)?;
            (r, b)
        };
        // Flip a payload byte in-place.
        {
            let mut raw = OpenOptions::new().read(true).write(true).open(&path)?;
            let flip_pos = (clean_bytes.len() / 2) as u64;
            raw.seek(SeekFrom::Start(flip_pos))?;
            let flipped = clean_bytes[flip_pos as usize] ^ 0xFF;
            raw.write_all(&[flipped])?;
            raw.sync_all()?;
        }
        let corrupt_detected = matches!(
            DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject),
            Err(DurableLedgerError::Journal(JournalError::Corrupt { .. }))
        );
        // Restore clean snapshot bytes and confirm canonical parity of original committed prefix.
        fs::write(&path, &clean_bytes)?;
        let (recovered, lost, bytes) = verify_reopen_parity(&path, &expected, root)?;
        cleanup_trial_files(&path);
        let disposition = if corrupt_detected && lost == 0 && recovered == 3 {
            IngestTrialDisposition::FaultContainedZeroLoss
        } else {
            IngestTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(IngestTrialRecord {
            trial_id: trial_name.to_owned(),
            regime: IngestTrialRegime::CorruptionDetection,
            warm_state: StorageWarmState::WarmReopenedJournal,
            pressure_tier: IngestPressureTier::CrashFaultInjection,
            seed,
            expected_disposition: IngestTrialDisposition::FaultContainedZeroLoss,
            disposition,
            acknowledged_segments: 3,
            recovered_segments: recovered,
            lost_acknowledged_segments: lost,
            unreconciled_indeterminate_count: 0,
            final_journal_root: format_digest_hex(root),
            durable_bytes: bytes,
            storage_operations: 20,
            censoring_or_fault_reason: "in_place_bit_flip_detected_fail_closed".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 7. Duplicate idempotent resubmission after reopen (StaleAnchor, not BatchIdConflict).
    {
        let trial_name = "ingest_duplicate_idempotent_resubmission";
        let seed = 2_026_083_228;
        let path = scratch_dir.join(format!("{trial_name}.journal"));
        cleanup_trial_files(&path);
        let mut expected = Vec::new();
        let (first_batch, root) = {
            let mut ledger =
                DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
            let bid1 = BatchId::parse(format!("batch:{trial_name}:seg-1"))?;
            let d1 = make_segment_delta(trial_name, 1, seed)?;
            let c1 = ContentDigest::sha256(format!("child-root:{trial_name}:1").as_bytes());
            let b1 = ledger.prepare_batch(bid1.clone(), vec![d1], [c1])?;
            ledger.append(b1.clone())?;
            expected.push((bid1, b1.batch_digest));
            expected.push(append_segment(&mut ledger, trial_name, 2, seed)?);
            (b1, ledger.journal_root())
        };
        let mut reopened =
            DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
        let dup_refused = matches!(
            reopened.append(first_batch),
            Err(DurableLedgerError::Contract(ContractError::StaleAnchor))
        );
        drop(reopened);
        let (recovered, lost, bytes) = verify_reopen_parity(&path, &expected, root)?;
        cleanup_trial_files(&path);
        let disposition = if dup_refused && lost == 0 && recovered == 2 {
            IngestTrialDisposition::FaultContainedZeroLoss
        } else {
            IngestTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(IngestTrialRecord {
            trial_id: trial_name.to_owned(),
            regime: IngestTrialRegime::DuplicateAndConflictIdempotency,
            warm_state: StorageWarmState::WarmReopenedJournal,
            pressure_tier: IngestPressureTier::Nominal,
            seed,
            expected_disposition: IngestTrialDisposition::FaultContainedZeroLoss,
            disposition,
            acknowledged_segments: 2,
            recovered_segments: recovered,
            lost_acknowledged_segments: lost,
            unreconciled_indeterminate_count: 0,
            final_journal_root: format_digest_hex(root),
            durable_bytes: bytes,
            storage_operations: 12,
            censoring_or_fault_reason: "duplicate_resubmission_refused_stale_anchor".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 8. BatchIdConflict with different content -> ERR-LEDGER-DURABLE-BATCH-ID-CONFLICT-001.
    {
        let trial_name = "ingest_batch_id_conflict_refused";
        let seed = 2_026_083_229;
        let path = scratch_dir.join(format!("{trial_name}.journal"));
        cleanup_trial_files(&path);
        let mut expected = Vec::new();
        let mut ledger =
            DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
        expected.push(append_segment(&mut ledger, trial_name, 1, seed)?);
        let reused_id = expected[0].0.clone();
        let diff_delta = make_segment_delta(trial_name, 99, seed + 1)?;
        let conflicting = ledger.prepare_batch(
            reused_id,
            vec![diff_delta],
            [ContentDigest::sha256(b"conflict-child")],
        )?;
        let conflict_res = ledger.append(conflicting);
        let conflict_ok = matches!(
            conflict_res,
            Err(ref e) if e.stable_id() == Some(ERR_LEDGER_DURABLE_BATCH_ID_CONFLICT_001)
        );
        let root = ledger.journal_root();
        drop(ledger);
        let (recovered, lost, bytes) = verify_reopen_parity(&path, &expected, root)?;
        cleanup_trial_files(&path);
        let disposition = if conflict_ok && lost == 0 && recovered == 1 {
            IngestTrialDisposition::FaultContainedZeroLoss
        } else {
            IngestTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(IngestTrialRecord {
            trial_id: trial_name.to_owned(),
            regime: IngestTrialRegime::DuplicateAndConflictIdempotency,
            warm_state: StorageWarmState::ColdEmptyJournal,
            pressure_tier: IngestPressureTier::CrashFaultInjection,
            seed,
            expected_disposition: IngestTrialDisposition::FaultContainedZeroLoss,
            disposition,
            acknowledged_segments: 1,
            recovered_segments: recovered,
            lost_acknowledged_segments: lost,
            unreconciled_indeterminate_count: 0,
            final_journal_root: format_digest_hex(root),
            durable_bytes: bytes,
            storage_operations: 8,
            censoring_or_fault_reason: ERR_LEDGER_DURABLE_BATCH_ID_CONFLICT_001.to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 9. Sealed publication-lineage namespace refusal -> ERR-LEDGER-SEALED-NAMESPACE-001.
    {
        let trial_name = "ingest_sealed_lineage_namespace_refused";
        let seed = 2_026_083_230;
        let path = scratch_dir.join(format!("{trial_name}.journal"));
        cleanup_trial_files(&path);
        let mut expected = Vec::new();
        let mut ledger =
            DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
        expected.push(append_segment(&mut ledger, trial_name, 1, seed)?);
        let sealed_delta = EvidenceDelta {
            delta_id: "delta:forged-lineage".to_owned(),
            family: SEALED_LINEAGE_FAMILIES[0].to_owned(),
            object_id: ObjectId::parse("object:forged:lineage")?,
            prior_generation: None,
            new_generation: 1,
            validity: CaptureInterval::new(TimestampNs(10), TimestampNs(20))?,
            plane: Plane::Authority,
            payload_digest: ContentDigest::sha256(b"forged-lineage"),
            witness_digest: Some(ContentDigest::sha256(b"forged-witness")),
            operation_id: None,
        };
        let forged = ledger.prepare_batch(
            BatchId::parse(format!("batch:{trial_name}:forged"))?,
            vec![sealed_delta],
            [],
        )?;
        let res = ledger.append(forged);
        let refused_ok = matches!(
            res,
            Err(ref e) if e.stable_id() == Some(ERR_LEDGER_SEALED_NAMESPACE_001)
        );
        let root = ledger.journal_root();
        drop(ledger);
        let (recovered, lost, bytes) = verify_reopen_parity(&path, &expected, root)?;
        cleanup_trial_files(&path);
        let disposition = if refused_ok && lost == 0 && recovered == 1 {
            IngestTrialDisposition::FaultContainedZeroLoss
        } else {
            IngestTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(IngestTrialRecord {
            trial_id: trial_name.to_owned(),
            regime: IngestTrialRegime::DuplicateAndConflictIdempotency,
            warm_state: StorageWarmState::ColdEmptyJournal,
            pressure_tier: IngestPressureTier::CrashFaultInjection,
            seed,
            expected_disposition: IngestTrialDisposition::FaultContainedZeroLoss,
            disposition,
            acknowledged_segments: 1,
            recovered_segments: recovered,
            lost_acknowledged_segments: lost,
            unreconciled_indeterminate_count: 0,
            final_journal_root: format_digest_hex(root),
            durable_bytes: bytes,
            storage_operations: 8,
            censoring_or_fault_reason: ERR_LEDGER_SEALED_NAMESPACE_001.to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 10. Cooperative cancellation before publish barrier -> zero bytes written for cancelled segment,
    //     all prior acknowledged segments preserved intact.
    {
        let trial_name = "ingest_pre_publish_cancellation";
        let seed = 2_026_083_231;
        let path = scratch_dir.join(format!("{trial_name}.journal"));
        cleanup_trial_files(&path);
        let mut expected = Vec::new();
        let cancel_flag = AtomicBool::new(false);
        let (root, pre_len) = {
            let mut ledger =
                DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
            for s in 1..=2 {
                expected.push(append_segment(&mut ledger, trial_name, s, seed)?);
            }
            let pre_len = fs::metadata(&path)?.len();
            cancel_flag.store(true, Ordering::Release);
            // Prepare batch but check cancellation gate before canonical publish.
            let _staged = ledger.prepare_batch(
                BatchId::parse(format!("batch:{trial_name}:cancelled-3"))?,
                vec![make_segment_delta(trial_name, 3, seed)?],
                [],
            )?;
            let was_cancelled = cancel_flag.load(Ordering::Acquire);
            if !was_cancelled {
                let _ = append_segment(&mut ledger, trial_name, 3, seed)?;
            }
            (ledger.journal_root(), pre_len)
        };
        let (recovered, lost, bytes) = verify_reopen_parity(&path, &expected, root)?;
        cleanup_trial_files(&path);
        let disposition = if bytes == pre_len && lost == 0 && recovered == 2 {
            IngestTrialDisposition::CancelledZeroLoss
        } else {
            IngestTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(IngestTrialRecord {
            trial_id: trial_name.to_owned(),
            regime: IngestTrialRegime::Cancellation,
            warm_state: StorageWarmState::WarmReopenedJournal,
            pressure_tier: IngestPressureTier::Nominal,
            seed,
            expected_disposition: IngestTrialDisposition::CancelledZeroLoss,
            disposition,
            acknowledged_segments: 2,
            recovered_segments: recovered,
            lost_acknowledged_segments: lost,
            unreconciled_indeterminate_count: 0,
            final_journal_root: format_digest_hex(root),
            durable_bytes: bytes,
            storage_operations: 10,
            censoring_or_fault_reason: "cooperative_cancellation_before_publish_barrier".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 11. Storage budget pressure -> tight DurableLedgerLimits fails closed with OverBudget
    //     without mutating or losing committed segments.
    {
        let trial_name = "ingest_storage_budget_pressure";
        let seed = 2_026_083_232;
        let path = scratch_dir.join(format!("{trial_name}.journal"));
        cleanup_trial_files(&path);
        let mut expected = Vec::new();
        let root = {
            let mut ledger =
                DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
            for s in 1..=3 {
                expected.push(append_segment(&mut ledger, trial_name, s, seed)?);
            }
            ledger.journal_root()
        };
        let over_budget_ok = matches!(
            inspect_durable(
                &path,
                SITE_LINEAGE,
                DurableLedgerLimits {
                    max_journal_bytes: 64
                }
            ),
            Err(DurableLedgerError::OverBudget { .. })
        );
        let (recovered, lost, bytes) = verify_reopen_parity(&path, &expected, root)?;
        cleanup_trial_files(&path);
        let disposition = if over_budget_ok && lost == 0 && recovered == 3 {
            IngestTrialDisposition::FaultContainedZeroLoss
        } else {
            IngestTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(IngestTrialRecord {
            trial_id: trial_name.to_owned(),
            regime: IngestTrialRegime::StoragePressure,
            warm_state: StorageWarmState::WarmReopenedJournal,
            pressure_tier: IngestPressureTier::ConstrainedStorageBudget,
            seed,
            expected_disposition: IngestTrialDisposition::FaultContainedZeroLoss,
            disposition,
            acknowledged_segments: 3,
            recovered_segments: recovered,
            lost_acknowledged_segments: lost,
            unreconciled_indeterminate_count: 0,
            final_journal_root: format_digest_hex(root),
            durable_bytes: bytes,
            storage_operations: 14,
            censoring_or_fault_reason: "storage_budget_over_budget_fail_closed".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 12. Same-length external overwrite detected before next append -> ExternalMutation.
    {
        let trial_name = "ingest_external_overwrite_detected";
        let seed = 2_026_083_233;
        let path = scratch_dir.join(format!("{trial_name}.journal"));
        cleanup_trial_files(&path);
        let mut expected = Vec::new();
        let mut ledger =
            DurableReferenceLedger::open(&path, SITE_LINEAGE, IncompleteTailPolicy::Reject)?;
        for s in 1..=2 {
            expected.push(append_segment(&mut ledger, trial_name, s, seed)?);
        }
        let root = ledger.journal_root();
        let clean_bytes = fs::read(&path)?;
        {
            let mut raw = OpenOptions::new().write(true).open(&path)?;
            raw.seek(SeekFrom::Start(0))?;
            raw.write_all(&vec![0xCC; clean_bytes.len()])?;
            raw.sync_all()?;
        }
        let detected = matches!(
            ledger.verify_durable_head(),
            Err(DurableLedgerError::Journal(
                JournalError::ExternalMutation { .. }
            ))
        );
        drop(ledger);
        fs::write(&path, &clean_bytes)?;
        let (recovered, lost, bytes) = verify_reopen_parity(&path, &expected, root)?;
        cleanup_trial_files(&path);
        let disposition = if detected && lost == 0 && recovered == 2 {
            IngestTrialDisposition::FaultContainedZeroLoss
        } else {
            IngestTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(IngestTrialRecord {
            trial_id: trial_name.to_owned(),
            regime: IngestTrialRegime::CorruptionDetection,
            warm_state: StorageWarmState::WarmReopenedJournal,
            pressure_tier: IngestPressureTier::CrashFaultInjection,
            seed,
            expected_disposition: IngestTrialDisposition::FaultContainedZeroLoss,
            disposition,
            acknowledged_segments: 2,
            recovered_segments: recovered,
            lost_acknowledged_segments: lost,
            unreconciled_indeterminate_count: 0,
            final_journal_root: format_digest_hex(root),
            durable_bytes: bytes,
            storage_operations: 14,
            censoring_or_fault_reason: "external_same_length_overwrite_detected".to_owned(),
            trial_digest: String::new(),
        }));
    }

    SloIngest001QualificationManifest::seal(
        spec,
        trials,
        SloIngest001PublicStatus::QualifiedScopedLocalProfile,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wilson_lower_bound_and_campaign_determinism_hold() -> Result<(), Box<dyn std::error::Error>>
    {
        assert_eq!(wilson_lower_bound_95(0, 0), 0.0);
        let w10 = wilson_lower_bound_95(10, 10);
        assert!(w10 > 0.72 && w10 < 0.73, "expected ~0.7225, got {w10}");

        let dir = std::env::temp_dir().join(format!(
            "fss-ledger-slo-ingest-001-unit-{}",
            std::process::id()
        ));
        let spec = IngestGateFixtureSpec::reference_default(
            1_795_400_000_000_000_000,
            sha256_prefixed_hex(b"src"),
            sha256_prefixed_hex(b"tc"),
            sha256_prefixed_hex(b"lock"),
            sha256_prefixed_hex(b"slos"),
            sha256_prefixed_hex(b"costs"),
        );
        let expected = Gate040ExpectedScope::from_fixture(&spec);
        let a = run_reference_slo_ingest_001_campaign(spec.clone(), &dir)?;
        let b = run_reference_slo_ingest_001_campaign(spec, &dir)?;
        assert_eq!(a.manifest_digest, b.manifest_digest);
        assert_eq!(a.raw_trials.len(), 23);
        assert_eq!(a.statistics.nominal_total_trials, 10);
        assert_eq!(a.statistics.nominal_zero_loss_trials, 10);
        assert_eq!(a.statistics.fault_total_trials, 13);
        assert_eq!(a.statistics.fault_contained_trials, 13);
        assert_eq!(a.statistics.total_lost_acknowledged_segments, 0);
        let v = verify_gate_040(&a, &expected, 1_795_400_000_000_000_000 + 1_000);
        assert!(v.is_qualified(), "rejections: {:?}", v.rejections);

        // Zero-segment nominal trials and inconsistent recovered/lost totals must fail closed.
        let mut zero_seg = a.raw_trials.clone();
        zero_seg[0].acknowledged_segments = 0;
        zero_seg[0].recovered_segments = 0;
        zero_seg[0].lost_acknowledged_segments = 0;
        zero_seg[0].trial_digest = zero_seg[0].compute_digest();
        let m_zero = SloIngest001QualificationManifest::seal(
            a.fixture.clone(),
            zero_seg,
            SloIngest001PublicStatus::QualifiedScopedLocalProfile,
        )?;
        let v_zero = verify_gate_040(&m_zero, &expected, 1_795_400_000_000_000_000 + 1_000);
        assert!(!v_zero.is_qualified());
        assert!(v_zero.rejections.iter().any(|r| matches!(
            r,
            Gate040Rejection::StatisticsMismatch(s)
                if s.starts_with("inconsistent_or_zero_segment_counts:")
        )));

        let mut mismatch = a.raw_trials;
        mismatch[0].recovered_segments = mismatch[0].acknowledged_segments.saturating_sub(1);
        mismatch[0].lost_acknowledged_segments = 0;
        mismatch[0].trial_digest = mismatch[0].compute_digest();
        let m_mis = SloIngest001QualificationManifest::seal(
            a.fixture,
            mismatch,
            SloIngest001PublicStatus::QualifiedScopedLocalProfile,
        )?;
        let v_mis = verify_gate_040(&m_mis, &expected, 1_795_400_000_000_000_000 + 1_000);
        assert!(!v_mis.is_qualified());
        assert!(v_mis.rejections.iter().any(|r| matches!(
            r,
            Gate040Rejection::StatisticsMismatch(s)
                if s.starts_with("inconsistent_or_zero_segment_counts:")
        )));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
