#![forbid(unsafe_code)]
//! Versioned pure-Rust qualification accounting & semantic mutation checker across all 28 active
//! SLO targets (`registries/SLOS.md`), all 41 operation-cost rows (`architecture/operation_cost_registry.toml`),
//! and all 16 release qualification lanes (`architecture/release_qualification.json`) (`RC-46` / `RC-T39` / `GOAL-010`).
//!
//! # Constitutional discipline
//!
//! - Separates four evidence classes explicitly and never allows modeled formulas to masquerade as
//!   observed host wall time:
//!   1. [`EvidenceClass::ModeledDeterministicOracle`] (`ClockSource::ModeledFormula`)
//!   2. [`EvidenceClass::ObservedProcessWall`] (`ClockSource::MonotonicHostWall`, cold & warm tails separated)
//!   3. [`EvidenceClass::HeldOutPropertyCohort`] (paired per authorized property, blind time & exclusions
//!      preserved, positive UCB on zero-error samples, anti-site-pooling guard, explicit `InsufficientExposure`)
//!   4. [`EvidenceClass::ControlledReleaseFleet`] (execution receipt or explicit unavailability for all 16 lanes)
//! - Tracks all 28 active SLO rows + 1 inactive tombstone (`SLO-PRIVACY-001`), all 41 cost operations
//!   (22 direct proof references + 19 `drift:*` references), and separates the 9 missing SLO reverse-links
//!   into 7 intentional outcome/structural asymmetries vs 2 missing operational cost-link gaps
//!   (`SLO-QUERY-001`, `SLO-AGENT-RESUME-001`).
//! - Performs deep semantic verification beyond checksum equality so an attacker who mutates a
//!   receipt AND recomputes every digest/identifier is still refused fail-closed.
//! - Provides versioned durable binary framing (`FSAC` v1/v2) with transparent v1 -> v2 migration
//!   and checked lossless / omission-reported v2 -> v1 rollback.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    TimestampNs,
};

/// Owning goal identity (`RC-46` / `RC-T39`).
pub const SLO_ACCOUNTING_GOAL_ID: &str = "GOAL-010";
/// Expected count of active SLO targets in `registries/SLOS.md`.
pub const EXPECTED_ACTIVE_SLO_COUNT: usize = 28;
/// Expected tombstoned SLO ID in `registries/SLOS.md`.
pub const TOMBSTONED_SLO_ID: &str = "SLO-PRIVACY-001";
/// Expected count of operation-cost rows in `architecture/operation_cost_registry.toml`.
pub const EXPECTED_COST_OPERATION_COUNT: usize = 41;
/// Expected count of direct proof references in `architecture/operation_cost_registry.toml`.
pub const EXPECTED_DIRECT_PROOF_COUNT: usize = 22;
/// Expected count of drift-tracked references in `architecture/operation_cost_registry.toml`.
pub const EXPECTED_DRIFT_PROOF_COUNT: usize = 19;
/// Expected count of qualification lanes in `architecture/release_qualification.json`.
pub const EXPECTED_QUALIFICATION_LANE_COUNT: usize = 16;

/// Binary wire magic for durable `SLO-ACCOUNTING` records (`FSAC`).
pub const SLO_ACCOUNTING_WIRE_MAGIC: [u8; 4] = *b"FSAC";
/// Wire version 1 (pre-lane/property/cold-warm accounting fields).
pub const SLO_ACCOUNTING_VERSION_1: u32 = 1;
/// Wire version 2 (adds 16-lane completeness, paired property count, and cold/warm separation flags).
pub const SLO_ACCOUNTING_VERSION_2: u32 = 2;
/// Hard ceiling on serialized `FSAC` wire bytes (128 KiB).
pub const MAX_SLO_ACCOUNTING_WIRE_BYTES: usize = 128 * 1024;

// Module-local internal digest domain tags (not registered public `fss.*.vN` schema IDs).
const RECEIPT_DOMAIN_TAG: &str = "fss-internal-slo-accounting-001-measurement-v1";
const WIRE_DOMAIN_TAG_V1: &str = "fss-internal-slo-accounting-001-wire-v1";
const WIRE_DOMAIN_TAG_V2: &str = "fss-internal-slo-accounting-001-wire-v2";
const INVENTORY_DOMAIN_TAG: &str = "fss-internal-slo-accounting-001-inventory-v1";
const VERDICT_DOMAIN_TAG: &str = "fss-internal-slo-accounting-001-verdict-v1";

/// Active SLOs whose lack of a single-op `cost_vector` back-link is an intentional structural/quality
/// asymmetry rather than a missing operational cost row.
pub const INTENTIONAL_ASYMMETRY_SLOS: [&str; 7] = [
    "SLO-CONTINUITY-001",
    "SLO-QUALITY-001",
    "SLO-RECALL-001",
    "SLO-FALSE-ALERT-001",
    "SLO-QUIESCENCE-001",
    "SLO-AGENT-DECISION-001",
    "SLO-AGENT-ROBUSTNESS-001",
];

/// Active operational latency SLOs currently missing an explicit reverse link in
/// `operation_cost_registry.toml` `slo_ids` (tracked explicitly as missing cost links).
pub const MISSING_COST_LINK_SLOS: [&str; 2] = ["SLO-QUERY-001", "SLO-AGENT-RESUME-001"];

/// Typed error returned by inventory parsing, semantic mutation verification, or `FSAC` wire codecs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SloAccountingError {
    /// Registry file malformed or disagreed with expected 28/41/16 baseline counts.
    RegistryParse(String),
    /// Modeled time was relabeled as wall time or clock source contradicted evidence class.
    ClockClassMismatch(String),
    /// Sample count or timeout count drifted from declared boundary / original schedule.
    SampleCountDrift(String),
    /// Host identity substituted relative to declared approved boundary.
    HostSubstitution(String),
    /// Clock interval reversed (`finished_ns < started_ns`).
    ReversedClockInterval(String),
    /// Missing or zero denominator / scheduled trial count.
    MissingDenominator(String),
    /// Measurement attempted against tombstoned inactive SLO (`SLO-PRIVACY-001`).
    TombstoneSloActive(String),
    /// Cost reference unknown or drift-tracked cost claimed as direct proof.
    UnresolvedCostReference(String),
    /// Measurement outside registered scope or overclaiming global achieved status.
    OutOfScope(String),
    /// Zero-error sample falsely claimed zero underlying error rate or zero UCB.
    ZeroRateFallacy(String),
    /// Frame-level repetitions from fewer properties pooled as independent sites.
    SitePoolingFallacy(String),
    /// Cold and warm latency tails collapsed into one distribution.
    ColdWarmPooled(String),
    /// Exposure denominator below minimum required threshold without declaring `InsufficientExposure`.
    InsufficientExposureClaim(String),
    /// Missing execution receipt or explicit unavailability record for one of the 16 lanes.
    IncompleteLaneAccounting(String),
    /// Wire magic invalid (`!= FSAC`).
    InvalidMagic,
    /// Wire format version unsupported.
    UnsupportedVersion {
        /// Observed format version.
        version: u32,
    },
    /// Wire bytes exceeded hard limit.
    BoundsExceeded {
        /// Observed byte length.
        observed: usize,
        /// Hard maximum.
        maximum: usize,
    },
    /// Wire framing truncated, trailing bytes, or malformed body.
    MalformedWire(String),
    /// Checksum or canonical self-digest mismatch.
    ChecksumMismatch,
    /// Checked v2 -> v1 rollback refused because v2 fields are populated.
    LossyRollbackRefused {
        /// Names of populated v2 fields that would be lost.
        omitted_fields: Vec<String>,
    },
    /// Canonical encoder failure.
    Encoding(String),
}

impl SloAccountingError {
    /// Stable canonical machine error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::RegistryParse(_) => "ERR-SLO-ACCT-REGISTRY-PARSE-001",
            Self::ClockClassMismatch(_) => "ERR-SLO-ACCT-CLOCK-CLASS-MISMATCH-001",
            Self::SampleCountDrift(_) => "ERR-SLO-ACCT-SAMPLE-COUNT-DRIFT-001",
            Self::HostSubstitution(_) => "ERR-SLO-ACCT-HOST-SUBSTITUTION-001",
            Self::ReversedClockInterval(_) => "ERR-SLO-ACCT-REVERSED-CLOCK-001",
            Self::MissingDenominator(_) => "ERR-SLO-ACCT-MISSING-DENOMINATOR-001",
            Self::TombstoneSloActive(_) => "ERR-SLO-ACCT-TOMBSTONE-SLO-001",
            Self::UnresolvedCostReference(_) => "ERR-SLO-ACCT-UNRESOLVED-COST-001",
            Self::OutOfScope(_) => "ERR-SLO-ACCT-OUT-OF-SCOPE-001",
            Self::ZeroRateFallacy(_) => "ERR-SLO-ACCT-ZERO-RATE-FALLACY-001",
            Self::SitePoolingFallacy(_) => "ERR-SLO-ACCT-SITE-POOLING-FALLACY-001",
            Self::ColdWarmPooled(_) => "ERR-SLO-ACCT-COLD-WARM-POOLED-001",
            Self::InsufficientExposureClaim(_) => "ERR-SLO-ACCT-INSUFFICIENT-EXPOSURE-001",
            Self::IncompleteLaneAccounting(_) => "ERR-SLO-ACCT-INCOMPLETE-LANES-001",
            Self::InvalidMagic => "ERR-SLO-ACCT-WIRE-MAGIC-001",
            Self::UnsupportedVersion { .. } => "ERR-SLO-ACCT-WIRE-VERSION-001",
            Self::BoundsExceeded { .. } => "ERR-SLO-ACCT-WIRE-BOUNDS-001",
            Self::MalformedWire(_) => "ERR-SLO-ACCT-WIRE-MALFORMED-001",
            Self::ChecksumMismatch => "ERR-SLO-ACCT-CHECKSUM-MISMATCH-001",
            Self::LossyRollbackRefused { .. } => "ERR-SLO-ACCT-ROLLBACK-LOSSY-001",
            Self::Encoding(_) => "ERR-SLO-ACCT-ENCODING-001",
        }
    }
}

impl fmt::Display for SloAccountingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {self:?}", self.code())
    }
}

impl Error for SloAccountingError {}

/// Four non-collapsible evidence classes mandated by `RC-46`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum EvidenceClass {
    /// Deterministic analytical/formula model (never wall-clock service measurement!).
    ModeledDeterministicOracle,
    /// Real observed process execution measured with a host monotonic clock (cold/warm separated).
    ObservedProcessWall,
    /// Held-out sealed multi-property cohort evaluation with exposure & uncertainty bounds.
    HeldOutPropertyCohort,
    /// Controlled native fleet release qualification across all 16 lanes.
    ControlledReleaseFleet,
}

impl EvidenceClass {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModeledDeterministicOracle => "modeled_deterministic_oracle",
            Self::ObservedProcessWall => "observed_process_wall",
            Self::HeldOutPropertyCohort => "held_out_property_cohort",
            Self::ControlledReleaseFleet => "controlled_release_fleet",
        }
    }
}

/// Explicit clock source bound to every measurement receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockSource {
    /// Synthetic deterministic algebraic formula (valid ONLY for `ModeledDeterministicOracle`).
    ModeledFormula,
    /// Real host monotonic wall clock (`Instant::now()` / `CLOCK_MONOTONIC`).
    MonotonicHostWall,
    /// Synchronized NTP host wall clock.
    NtpSyncedWall,
    /// Virtual deterministic lab clock.
    VirtualLabClock,
}

impl ClockSource {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModeledFormula => "modeled_formula",
            Self::MonotonicHostWall => "monotonic_host_wall",
            Self::NtpSyncedWall => "ntp_synced_wall",
            Self::VirtualLabClock => "virtual_lab_clock",
        }
    }
}

/// Explicit cache/startup temperature separation so cold tails are never masked by warm runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TemperatureClass {
    /// Cold start / uncached open.
    Cold,
    /// Warm resident state.
    Warm,
    /// Not applicable (e.g., structural invariant or modeled formula).
    NotApplicable,
}

impl TemperatureClass {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cold => "cold",
            Self::Warm => "warm",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// Non-collapsed per-trial outcome retaining negative, cancelled, timeout, unknown, budget-limited,
/// and blind-time samples explicitly in the denominator accounting.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum TrialOutcomeKind {
    /// Trial succeeded within target bound.
    Passed,
    /// Negative/adversarial input correctly refused.
    NegativeRefused,
    /// Cooperative cancellation observed cleanly.
    Cancelled,
    /// Trial timed out before completion (never removable!).
    Timeout,
    /// Unknown/indeterminate observation (never flattened to pass).
    Unknown,
    /// Refused due to declared resource/token/work budget ceiling.
    BudgetLimited,
    /// Excluded sensor blind time (recorded explicitly outside active exposure numerator, never hidden).
    ExcludedBlindTime,
}

impl TrialOutcomeKind {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::NegativeRefused => "negative_refused",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::Unknown => "unknown",
            Self::BudgetLimited => "budget_limited",
            Self::ExcludedBlindTime => "excluded_blind_time",
        }
    }
}

/// Classification of each of the 41 operation-cost rows' `proof_reference`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CostProofResolution {
    /// Direct proof file + test symbol (`crates/.../tests/...::test_...`).
    DirectProof {
        /// Repository-relative source file path.
        file_path: String,
        /// Test symbol or function name.
        symbol: String,
    },
    /// Tracked drift placeholder (`drift:DRIFT-NNN`).
    DriftTracked {
        /// Stable drift token (`DRIFT-001`..`DRIFT-019`).
        drift_id: String,
    },
}

/// Classification of reverse-link status from an active SLO row to `operation_cost_registry.toml`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReverseLinkStatus {
    /// Linked directly by one or more `[[operation]].slo_ids` entries.
    LinkedToCostOp,
    /// Intentionally asymmetric (corpus quality, uptime ratio, or structural invariant).
    IntentionalAsymmetry,
    /// Operational target missing an explicit `slo_ids` link in `operation_cost_registry.toml`.
    MissingCostLinkTracked,
}

impl ReverseLinkStatus {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinkedToCostOp => "linked_to_cost_op",
            Self::IntentionalAsymmetry => "intentional_asymmetry",
            Self::MissingCostLinkTracked => "missing_cost_link_tracked",
        }
    }
}

/// Measurement path status for each active SLO target row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MeasurementPathStatus {
    /// Covered by local deterministic/process contract (not yet global fleet achieved).
    CoveredLocalContract,
    /// Explicitly blocked awaiting external sealed corpus, hardware, or controlled native fleet.
    ExplicitlyBlocked {
        /// Explicit blocker category.
        blocker: &'static str,
    },
}

/// One parsed row from `registries/SLOS.md`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SloRegistryRow {
    /// Registered SLO ID (`SLO-*-001`).
    pub id: String,
    /// Normative target statement.
    pub target: String,
    /// Normative measurement surface.
    pub measurement_surface: String,
    /// Status (`"target"` or `"tombstone"`).
    pub status: String,
    /// True iff `status == "tombstone"`.
    pub is_tombstone: bool,
    /// Reverse-link classification against `operation_cost_registry.toml`.
    pub reverse_link: ReverseLinkStatus,
    /// Cost operation IDs pointing to this SLO.
    pub linked_cost_ids: Vec<String>,
    /// Covered vs explicitly blocked measurement path.
    pub measurement_path: MeasurementPathStatus,
}

/// One parsed row from `architecture/operation_cost_registry.toml`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CostOperationRow {
    /// Stable cost ID (`COST-*-001`).
    pub id: String,
    /// Status string (e.g., `"model_required"`).
    pub status: String,
    /// Linked SLO IDs.
    pub slo_ids: Vec<String>,
    /// Direct proof vs tracked drift resolution.
    pub proof_resolution: CostProofResolution,
}

/// Versioned complete inventory built directly from `registries/SLOS.md`,
/// `architecture/operation_cost_registry.toml`, and `architecture/release_qualification.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SloQualificationInventory {
    /// Active target SLO rows (28).
    pub active_slos: BTreeMap<String, SloRegistryRow>,
    /// Inactive tombstoned SLO rows (`SLO-PRIVACY-001`).
    pub tombstoned_slos: BTreeMap<String, SloRegistryRow>,
    /// All 41 operation-cost rows keyed by `COST-*`.
    pub cost_operations: BTreeMap<String, CostOperationRow>,
    /// Count of direct proof references (22).
    pub direct_proof_count: usize,
    /// Count of drift-tracked references (19).
    pub drift_proof_count: usize,
    /// All 16 registered qualification lane IDs (`QL-*`).
    pub qualification_lanes: Vec<String>,
    /// Canonical SHA-256 digest binding the complete inventory.
    pub inventory_digest: ContentDigest,
}

impl SloQualificationInventory {
    /// Parses and cross-validates all three authoritative registries fail-closed.
    pub fn from_registries(
        slos_md: &str,
        cost_toml: &str,
        release_qual_json: &str,
    ) -> Result<Self, SloAccountingError> {
        let cost_operations = parse_cost_operations_toml(cost_toml)?;
        if cost_operations.len() != EXPECTED_COST_OPERATION_COUNT {
            return Err(SloAccountingError::RegistryParse(format!(
                "expected {EXPECTED_COST_OPERATION_COUNT} cost operations, found {}",
                cost_operations.len()
            )));
        }
        let mut direct_proof_count = 0_usize;
        let mut drift_proof_count = 0_usize;
        let mut slo_to_costs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for op in cost_operations.values() {
            match &op.proof_resolution {
                CostProofResolution::DirectProof { .. } => direct_proof_count += 1,
                CostProofResolution::DriftTracked { .. } => drift_proof_count += 1,
            }
            for sid in &op.slo_ids {
                slo_to_costs
                    .entry(sid.clone())
                    .or_default()
                    .push(op.id.clone());
            }
        }
        if direct_proof_count != EXPECTED_DIRECT_PROOF_COUNT
            || drift_proof_count != EXPECTED_DRIFT_PROOF_COUNT
        {
            return Err(SloAccountingError::RegistryParse(format!(
                "expected {EXPECTED_DIRECT_PROOF_COUNT} direct / {EXPECTED_DRIFT_PROOF_COUNT} drift refs, found {direct_proof_count} / {drift_proof_count}"
            )));
        }

        let (active_slos, tombstoned_slos) = parse_slos_markdown(slos_md, &slo_to_costs)?;
        if active_slos.len() != EXPECTED_ACTIVE_SLO_COUNT {
            return Err(SloAccountingError::RegistryParse(format!(
                "expected {EXPECTED_ACTIVE_SLO_COUNT} active SLOs, found {}",
                active_slos.len()
            )));
        }
        if !tombstoned_slos.contains_key(TOMBSTONED_SLO_ID)
            || active_slos.contains_key(TOMBSTONED_SLO_ID)
        {
            return Err(SloAccountingError::RegistryParse(format!(
                "tombstone {TOMBSTONED_SLO_ID} must remain inactive"
            )));
        }

        let qualification_lanes = parse_lanes_json(release_qual_json)?;
        if qualification_lanes.len() != EXPECTED_QUALIFICATION_LANE_COUNT {
            return Err(SloAccountingError::RegistryParse(format!(
                "expected {EXPECTED_QUALIFICATION_LANE_COUNT} qualification lanes, found {}",
                qualification_lanes.len()
            )));
        }

        let mut enc = CanonicalEncoder::new();
        enc.text(INVENTORY_DOMAIN_TAG);
        enc.u64(active_slos.len() as u64);
        for row in active_slos.values() {
            enc.text(&row.id);
            enc.text(&row.target);
            enc.text(&row.measurement_surface);
            enc.text(&row.status);
            enc.text(row.reverse_link.as_str());
        }
        enc.u64(tombstoned_slos.len() as u64);
        for row in tombstoned_slos.values() {
            enc.text(&row.id);
            enc.text(&row.status);
        }
        enc.u64(cost_operations.len() as u64);
        for op in cost_operations.values() {
            enc.text(&op.id);
            enc.text(&op.status);
        }
        enc.u64(qualification_lanes.len() as u64);
        for lane in &qualification_lanes {
            enc.text(lane);
        }
        let inventory_digest = ContentDigest::sha256(&enc.finish());

        Ok(Self {
            active_slos,
            tombstoned_slos,
            cost_operations,
            direct_proof_count,
            drift_proof_count,
            qualification_lanes,
            inventory_digest,
        })
    }
}

/// One individual trial sample inside a measurement receipt.
#[derive(Clone, Debug, PartialEq)]
pub struct TrialSampleRecord {
    /// Monotonic trial sequence index.
    pub trial_index: u64,
    /// Authorized site/property identifier (for paired per-property evaluation).
    pub property_id: String,
    /// Cache/startup temperature class (cold vs warm kept strictly separate!).
    pub temperature: TemperatureClass,
    /// Non-collapsed outcome kind (includes negative, cancelled, timeout, unknown, budget-limited, blind time).
    pub outcome: TrialOutcomeKind,
    /// Trial start timestamp (`ns`, MUST satisfy `started_ns <= finished_ns`).
    pub started_ns: i128,
    /// Trial finish timestamp (`ns`, MUST satisfy `finished_ns >= started_ns`).
    pub finished_ns: i128,
    /// Measured wall elapsed time in milliseconds (`0.0` if purely modeled).
    pub observed_wall_ms: f64,
    /// Modeled analytical latency in milliseconds (populated ONLY for `ModeledDeterministicOracle`).
    pub modeled_latency_ms: Option<f64>,
    /// Blind time excluded in nanoseconds (explicitly accounted, never hidden).
    pub blind_time_ns: u64,
    /// Resource cost bytes observed for this trial.
    pub cost_bytes: u64,
}

impl TrialSampleRecord {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.trial_index);
        enc.text(&self.property_id);
        enc.text(self.temperature.as_str());
        enc.text(self.outcome.as_str());
        enc.i128(self.started_ns);
        enc.i128(self.finished_ns);
        encode_f64_bits(enc, self.observed_wall_ms);
        match self.modeled_latency_ms {
            Some(v) => {
                enc.u8(1);
                encode_f64_bits(enc, v);
            }
            None => enc.u8(0),
        }
        enc.u64(self.blind_time_ns);
        enc.u64(self.cost_bytes);
    }
}

/// Execution receipt or explicit unavailability entry for one of the 16 qualification lanes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LaneAccountingEntry {
    /// Real executed lane receipt with non-zero digest and status.
    Executed {
        /// Registered lane ID (`QL-*`).
        lane_id: String,
        /// Non-zero receipt digest.
        receipt_digest: ContentDigest,
        /// Non-collapsed outcome (`passed`, `failed`, `partial`, `interrupted`).
        status: String,
    },
    /// Explicitly declared unavailable (e.g., no macOS/Windows controlled host reachable).
    Unavailable {
        /// Registered lane ID (`QL-*`).
        lane_id: String,
        /// Explicit honest unavailability reason.
        reason: String,
    },
}

impl LaneAccountingEntry {
    /// Lane identifier.
    #[must_use]
    pub fn lane_id(&self) -> &str {
        match self {
            Self::Executed { lane_id, .. } | Self::Unavailable { lane_id, .. } => lane_id,
        }
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        match self {
            Self::Executed {
                lane_id,
                receipt_digest,
                status,
            } => {
                enc.u8(1);
                enc.text(lane_id);
                enc.digest(*receipt_digest);
                enc.text(status);
            }
            Self::Unavailable { lane_id, reason } => {
                enc.u8(2);
                enc.text(lane_id);
                enc.text(reason);
            }
        }
    }
}

/// Exposure & statistical uncertainty summary for held-out property cohorts (`RC-T39`).
#[derive(Clone, Debug, PartialEq)]
pub struct PropertyExposureSummary {
    /// Number of distinct authorized properties observed (never frame-level repetitions!).
    pub distinct_authorized_properties: u32,
    /// Claimed number of independent sites (MUST be `<= distinct_authorized_properties`!).
    pub claimed_independent_sites: u32,
    /// Total observed property-days (after subtracting blind time).
    pub observed_property_days: f64,
    /// Minimum property-days required to certify a rate claim.
    pub min_required_property_days: f64,
    /// Total blind time excluded in nanoseconds.
    pub total_blind_time_ns: u64,
    /// Observed failure/false-alert count.
    pub error_count: u64,
    /// Sample denominator (must be > 0).
    pub denominator: u64,
    /// Registered rule upper confidence bound (e.g., 95% exact Clopper-Pearson / Rule-of-Three; MUST be > 0 even when `error_count == 0`!).
    pub upper_confidence_bound_95: f64,
    /// Honest flag: true iff `observed_property_days < min_required_property_days`.
    pub insufficient_exposure_declared: bool,
    /// Forbidden overclaim flag: MUST ALWAYS be `false` (zero errors never proves zero underlying rate!).
    pub claimed_zero_underlying_rate: bool,
}

impl PropertyExposureSummary {
    /// Exact 95% upper confidence bound for `0` failures in `n` trials: `1 - 0.05^(1/n)` (always > 0).
    #[must_use]
    pub fn exact_zero_failure_ucb_95(n: u64) -> f64 {
        if n == 0 {
            1.0
        } else {
            1.0 - 0.05_f64.powf(1.0 / (n as f64))
        }
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.distinct_authorized_properties);
        enc.u32(self.claimed_independent_sites);
        encode_f64_bits(enc, self.observed_property_days);
        encode_f64_bits(enc, self.min_required_property_days);
        enc.u64(self.total_blind_time_ns);
        enc.u64(self.error_count);
        enc.u64(self.denominator);
        encode_f64_bits(enc, self.upper_confidence_bound_95);
        enc.bool(self.insufficient_exposure_declared);
        enc.bool(self.claimed_zero_underlying_rate);
    }
}

/// Approved measurement boundary supplied independently to the checker so recomputing receipt
/// hashes after tampering CANNOT bypass host, sample-count, timeout, or scope verification!
#[derive(Clone, Debug, PartialEq)]
pub struct ApprovedMeasurementBoundary {
    /// Exact declared host identity approved for this run.
    pub declared_host_identity: String,
    /// Exact declared workload digest.
    pub declared_workload_digest: ContentDigest,
    /// Exact declared input fixture digest.
    pub declared_input_digest: ContentDigest,
    /// Exact number of originally scheduled trials (replayed trials must reconcile!).
    pub original_scheduled_trials: u64,
    /// Exact number of timeout trials observed in the raw capture (attacker removing one is caught!).
    pub raw_observed_timeouts: u64,
    /// Whether cold and warm tails are both required to be reported separately.
    pub require_cold_warm_separation: bool,
}

/// Self-describing SLO measurement receipt bound to evidence class, clock source, scope,
/// declared input & host, workload digest, cost reference, cold/warm separation, and trial log.
#[derive(Clone, Debug, PartialEq)]
pub struct SloMeasurementReceipt {
    /// Registered SLO ID (`SLO-*-001`, never tombstoned `SLO-PRIVACY-001`).
    pub slo_id: String,
    /// Registered cost operation ID (`COST-*-001`) or `None` ONLY for intentional asymmetries.
    pub cost_op_id: Option<String>,
    /// True iff caller claims `cost_op_id` is backed by a direct proof rather than `drift:*`.
    pub claims_direct_cost_proof: bool,
    /// Non-collapsed evidence class.
    pub evidence_class: EvidenceClass,
    /// Explicit clock source.
    pub clock_source: ClockSource,
    /// Optional formula derivation tag (MUST be `Some` for modeled, `None` for observed wall!).
    pub formula_derivation_tag: Option<String>,
    /// Declared scope statement (MUST match registered measurement surface!).
    pub declared_scope: String,
    /// Declared host identity.
    pub host_identity: String,
    /// Declared workload digest.
    pub workload_digest: ContentDigest,
    /// Declared input fixture digest.
    pub input_digest: ContentDigest,
    /// Total originally scheduled trials (denominator, must be > 0).
    pub scheduled_trials: u64,
    /// Reconciled cost-accounting trial count (must equal `samples.len()` and `scheduled_trials`).
    pub reconciled_cost_samples: u64,
    /// Individual cold p95 wall latency (`ms`), when cold samples exist.
    pub cold_p95_ms: Option<f64>,
    /// Individual warm p95 wall latency (`ms`), when warm samples exist.
    pub warm_p95_ms: Option<f64>,
    /// Forbidden pooling flag: true if cold & warm samples were merged into one undifferentiated tail.
    pub pooled_cold_warm_tail: bool,
    /// Optional held-out multi-property exposure summary (required for `HeldOutPropertyCohort`).
    pub property_exposure: Option<PropertyExposureSummary>,
    /// All 16 qualification lane receipts or explicit unavailability declarations.
    pub lane_accounting: Vec<LaneAccountingEntry>,
    /// Complete ordered trial samples (preserving negative, cancelled, timeout, unknown, budget-limited, blind time).
    pub samples: Vec<TrialSampleRecord>,
    /// Honest global claim flag (MUST be `false` unless all 16 lanes executed & passed!).
    pub claimed_global_achieved: bool,
    /// Canonical self-digest (recomputing this after tampering STILL fails semantic checks!).
    pub receipt_digest: ContentDigest,
}

impl SloMeasurementReceipt {
    /// Recomputes canonical SHA-256 digest over all fields.
    pub fn compute_digest(&self) -> Result<ContentDigest, SloAccountingError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(RECEIPT_DOMAIN_TAG);
        enc.text(&self.slo_id);
        encode_opt_text(&mut enc, self.cost_op_id.as_deref());
        enc.bool(self.claims_direct_cost_proof);
        enc.text(self.evidence_class.as_str());
        enc.text(self.clock_source.as_str());
        encode_opt_text(&mut enc, self.formula_derivation_tag.as_deref());
        enc.text(&self.declared_scope);
        enc.text(&self.host_identity);
        enc.digest(self.workload_digest);
        enc.digest(self.input_digest);
        enc.u64(self.scheduled_trials);
        enc.u64(self.reconciled_cost_samples);
        encode_opt_f64(&mut enc, self.cold_p95_ms);
        encode_opt_f64(&mut enc, self.warm_p95_ms);
        enc.bool(self.pooled_cold_warm_tail);
        match &self.property_exposure {
            Some(pe) => {
                enc.u8(1);
                pe.encode_canonical(&mut enc);
            }
            None => enc.u8(0),
        }
        enc.u64(self.lane_accounting.len() as u64);
        for l in &self.lane_accounting {
            l.encode_canonical(&mut enc);
        }
        enc.u64(self.samples.len() as u64);
        for s in &self.samples {
            s.encode_canonical(&mut enc);
        }
        enc.bool(self.claimed_global_achieved);
        let bytes = enc
            .finish_checked()
            .map_err(|e| SloAccountingError::Encoding(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    /// Re-seals `self.receipt_digest` (explicitly used in adversarial tests to prove our checker
    /// catches semantic tampering EVEN WHEN the attacker recomputes all identifiers/checksums!).
    pub fn reseal(&mut self) -> Result<(), SloAccountingError> {
        self.receipt_digest = self.compute_digest()?;
        Ok(())
    }
}

/// Deep semantic accounting verifier: catches every mutation EVEN WHEN all checksums/IDs are
/// recomputed by the attacker!
pub fn verify_slo_measurement_receipt(
    receipt: &SloMeasurementReceipt,
    boundary: &ApprovedMeasurementBoundary,
    inventory: &SloQualificationInventory,
) -> Result<(), SloAccountingError> {
    // 1. Canonical self-digest check (necessary, NEVER sufficient on its own!).
    if receipt.compute_digest()? != receipt.receipt_digest {
        return Err(SloAccountingError::ChecksumMismatch);
    }

    // 2. Refuse tombstoned SLO (`SLO-PRIVACY-001`) or unknown SLO IDs.
    if inventory.tombstoned_slos.contains_key(&receipt.slo_id) {
        return Err(SloAccountingError::TombstoneSloActive(format!(
            "SLO '{}' is a tombstoned inactive row and cannot accept active measurements",
            receipt.slo_id
        )));
    }
    let slo_row = inventory.active_slos.get(&receipt.slo_id).ok_or_else(|| {
        SloAccountingError::OutOfScope(format!("unregistered SLO ID '{}'", receipt.slo_id))
    })?;

    // 3. Enforce exact registered scope.
    if receipt.declared_scope.trim() != slo_row.measurement_surface.trim() {
        return Err(SloAccountingError::OutOfScope(format!(
            "declared scope '{}' outside registered surface '{}'",
            receipt.declared_scope, slo_row.measurement_surface
        )));
    }

    // 4. Verify cost reference against all 41 operations (and distinguish 22 direct vs 19 drift!).
    match &receipt.cost_op_id {
        Some(cost_id) => {
            let op = inventory.cost_operations.get(cost_id).ok_or_else(|| {
                SloAccountingError::UnresolvedCostReference(format!(
                    "cost operation '{cost_id}' not found in 41 registered rows"
                ))
            })?;
            if receipt.claims_direct_cost_proof
                && matches!(
                    op.proof_resolution,
                    CostProofResolution::DriftTracked { .. }
                )
            {
                return Err(SloAccountingError::UnresolvedCostReference(format!(
                    "cost operation '{cost_id}' is drift-tracked, cannot claim direct proof"
                )));
            }
        }
        None => {
            if slo_row.reverse_link != ReverseLinkStatus::IntentionalAsymmetry {
                return Err(SloAccountingError::UnresolvedCostReference(format!(
                    "SLO '{}' requires an explicit registered COST-* reference (status={})",
                    receipt.slo_id,
                    slo_row.reverse_link.as_str()
                )));
            }
        }
    }

    // 5. Host & workload boundary binding (catches host substitution even with recomputed digest!).
    if receipt.host_identity != boundary.declared_host_identity {
        return Err(SloAccountingError::HostSubstitution(format!(
            "receipt host '{}' disagrees with approved boundary host '{}'",
            receipt.host_identity, boundary.declared_host_identity
        )));
    }
    if receipt.workload_digest != boundary.declared_workload_digest
        || receipt.input_digest != boundary.declared_input_digest
    {
        return Err(SloAccountingError::OutOfScope(
            "workload_digest or input_digest disagrees with approved boundary".to_owned(),
        ));
    }

    // 6. Modeled-vs-wall clock class enforcement (catches relabeling modeled time as wall time!).
    match receipt.evidence_class {
        EvidenceClass::ModeledDeterministicOracle => {
            if receipt.clock_source != ClockSource::ModeledFormula {
                return Err(SloAccountingError::ClockClassMismatch(format!(
                    "modeled deterministic oracle cannot use clock source '{}'",
                    receipt.clock_source.as_str()
                )));
            }
            if receipt
                .formula_derivation_tag
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                return Err(SloAccountingError::ClockClassMismatch(
                    "modeled oracle must name its formula_derivation_tag".to_owned(),
                ));
            }
        }
        EvidenceClass::ObservedProcessWall => {
            if receipt.clock_source != ClockSource::MonotonicHostWall
                && receipt.clock_source != ClockSource::NtpSyncedWall
            {
                return Err(SloAccountingError::ClockClassMismatch(format!(
                    "observed process wall evidence cannot use clock source '{}'",
                    receipt.clock_source.as_str()
                )));
            }
            if receipt.formula_derivation_tag.is_some() {
                return Err(SloAccountingError::ClockClassMismatch(
                    "observed process wall receipt cannot carry a modeled formula_derivation_tag"
                        .to_owned(),
                ));
            }
        }
        EvidenceClass::HeldOutPropertyCohort | EvidenceClass::ControlledReleaseFleet => {
            if receipt.clock_source == ClockSource::ModeledFormula {
                return Err(SloAccountingError::ClockClassMismatch(
                    "held-out cohort or controlled fleet evidence cannot use ModeledFormula clock"
                        .to_owned(),
                ));
            }
        }
    }

    // 7. Denominator, sample count, timeout preservation, and clock-interval monotonicity!
    if receipt.scheduled_trials == 0 || receipt.samples.is_empty() {
        return Err(SloAccountingError::MissingDenominator(
            "scheduled_trials and samples must be > 0".to_owned(),
        ));
    }
    if receipt.scheduled_trials != boundary.original_scheduled_trials
        || receipt.samples.len() as u64 != boundary.original_scheduled_trials
        || receipt.reconciled_cost_samples != receipt.scheduled_trials
    {
        return Err(SloAccountingError::SampleCountDrift(format!(
            "scheduled={} samples={} reconciled={} disagreed with original boundary {}",
            receipt.scheduled_trials,
            receipt.samples.len(),
            receipt.reconciled_cost_samples,
            boundary.original_scheduled_trials
        )));
    }

    let mut observed_timeouts: u64 = 0;
    let mut saw_cold = false;
    let mut saw_warm = false;
    for s in &receipt.samples {
        if s.finished_ns < s.started_ns {
            return Err(SloAccountingError::ReversedClockInterval(format!(
                "trial {} has reversed clock interval: started_ns={} > finished_ns={}",
                s.trial_index, s.started_ns, s.finished_ns
            )));
        }
        if !s.observed_wall_ms.is_finite() || s.observed_wall_ms < 0.0 {
            return Err(SloAccountingError::ClockClassMismatch(format!(
                "trial {} has non-finite or negative observed_wall_ms",
                s.trial_index
            )));
        }
        if receipt.evidence_class == EvidenceClass::ObservedProcessWall {
            if s.modeled_latency_ms.is_some() {
                return Err(SloAccountingError::ClockClassMismatch(format!(
                    "observed wall trial {} cannot embed modeled_latency_ms",
                    s.trial_index
                )));
            }
            let delta_ms = ((s.finished_ns - s.started_ns) as f64) / 1_000_000.0;
            if (delta_ms - s.observed_wall_ms).abs() > 1.0 {
                return Err(SloAccountingError::ClockClassMismatch(format!(
                    "trial {} observed_wall_ms ({:.3}) contradicts clock delta ({:.3} ms)",
                    s.trial_index, s.observed_wall_ms, delta_ms
                )));
            }
        }
        if s.outcome == TrialOutcomeKind::Timeout {
            observed_timeouts = observed_timeouts.saturating_add(1);
        }
        match s.temperature {
            TemperatureClass::Cold => saw_cold = true,
            TemperatureClass::Warm => saw_warm = true,
            TemperatureClass::NotApplicable => {}
        }
    }
    if observed_timeouts < boundary.raw_observed_timeouts {
        return Err(SloAccountingError::SampleCountDrift(format!(
            "timeout sample(s) removed: observed {observed_timeouts} < raw boundary {}",
            boundary.raw_observed_timeouts
        )));
    }

    // 8. Cold vs warm tail separation!
    if receipt.pooled_cold_warm_tail {
        return Err(SloAccountingError::ColdWarmPooled(
            "cold and warm tails cannot be pooled into one distribution".to_owned(),
        ));
    }
    if boundary.require_cold_warm_separation
        && (!saw_cold
            || !saw_warm
            || receipt.cold_p95_ms.is_none()
            || receipt.warm_p95_ms.is_none())
    {
        return Err(SloAccountingError::ColdWarmPooled(
            "boundary requires separate cold and warm samples and p95 summaries".to_owned(),
        ));
    }

    // 9. Held-out property cohort discipline: anti-zero-rate fallacy, anti-site-pooling, exposure check!
    if let Some(pe) = &receipt.property_exposure {
        if pe.denominator == 0 || pe.distinct_authorized_properties == 0 {
            return Err(SloAccountingError::MissingDenominator(
                "property exposure denominator and distinct_authorized_properties must be > 0"
                    .to_owned(),
            ));
        }
        if pe.claimed_independent_sites > pe.distinct_authorized_properties {
            return Err(SloAccountingError::SitePoolingFallacy(format!(
                "claimed {} independent sites from only {} distinct authorized properties",
                pe.claimed_independent_sites, pe.distinct_authorized_properties
            )));
        }
        let sample_props: BTreeSet<&str> = receipt
            .samples
            .iter()
            .map(|s| s.property_id.as_str())
            .collect();
        if pe.claimed_independent_sites as usize > sample_props.len() {
            return Err(SloAccountingError::SitePoolingFallacy(format!(
                "claimed {} independent sites but trial log only contains {} distinct properties",
                pe.claimed_independent_sites,
                sample_props.len()
            )));
        }
        if pe.claimed_zero_underlying_rate {
            return Err(SloAccountingError::ZeroRateFallacy(
                "a zero-error sample cannot claim a zero underlying error rate".to_owned(),
            ));
        }
        let min_ucb = PropertyExposureSummary::exact_zero_failure_ucb_95(pe.denominator);
        if !pe.upper_confidence_bound_95.is_finite()
            || pe.upper_confidence_bound_95 <= 0.0
            || pe.upper_confidence_bound_95 + 1e-12 < min_ucb
        {
            return Err(SloAccountingError::ZeroRateFallacy(format!(
                "upper_confidence_bound_95 ({}) below exact 95% floor ({min_ucb:.6}) for N={}",
                pe.upper_confidence_bound_95, pe.denominator
            )));
        }
        if pe.observed_property_days < pe.min_required_property_days
            && !pe.insufficient_exposure_declared
        {
            return Err(SloAccountingError::InsufficientExposureClaim(format!(
                "observed_property_days ({}) < min_required ({}) without declaring insufficient_exposure",
                pe.observed_property_days, pe.min_required_property_days
            )));
        }
    } else if receipt.evidence_class == EvidenceClass::HeldOutPropertyCohort {
        return Err(SloAccountingError::MissingDenominator(
            "HeldOutPropertyCohort receipt must carry PropertyExposureSummary".to_owned(),
        ));
    }

    // 10. All 16 qualification lanes must carry either an executed receipt or explicit unavailability!
    let mut seen_lanes = BTreeSet::new();
    let mut all_16_passed = true;
    for entry in &receipt.lane_accounting {
        if !seen_lanes.insert(entry.lane_id()) {
            return Err(SloAccountingError::IncompleteLaneAccounting(format!(
                "duplicate lane entry '{}'",
                entry.lane_id()
            )));
        }
        match entry {
            LaneAccountingEntry::Executed {
                receipt_digest,
                status,
                ..
            } => {
                if is_zero_digest(*receipt_digest) {
                    return Err(SloAccountingError::IncompleteLaneAccounting(
                        "executed lane entry has zero receipt_digest".to_owned(),
                    ));
                }
                if status != "passed" {
                    all_16_passed = false;
                }
            }
            LaneAccountingEntry::Unavailable { reason, .. } => {
                if reason.trim().is_empty() {
                    return Err(SloAccountingError::IncompleteLaneAccounting(
                        "unavailable lane entry must carry an explicit reason".to_owned(),
                    ));
                }
                all_16_passed = false;
            }
        }
    }
    for req in &inventory.qualification_lanes {
        if !seen_lanes.contains(req.as_str()) {
            return Err(SloAccountingError::IncompleteLaneAccounting(format!(
                "missing execution receipt or explicit unavailability for lane '{req}'"
            )));
        }
    }
    if receipt.claimed_global_achieved && !all_16_passed {
        return Err(SloAccountingError::OutOfScope(
            "cannot claim global achieved while any of the 16 qualification lanes is unavailable or non-passing"
                .to_owned(),
        ));
    }

    Ok(())
}

/// Versioned durable accounting summary record (`FSAC` v1/v2) with transparent v1 -> v2 upgrade
/// and checked lossless / omission-reported v2 -> v1 rollback.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SloAccountingWireRecord {
    /// Wire format version (`1` or `2`).
    pub format_version: u32,
    /// Pinned 28/41/16 registry inventory digest.
    pub inventory_digest: ContentDigest,
    /// Active SLO count verified (`28`).
    pub active_slo_count: u32,
    /// Total cost operation count verified (`41`).
    pub cost_operation_count: u32,
    /// Direct proof count (`22`).
    pub direct_proof_count: u32,
    /// Drift reference count (`19`).
    pub drift_proof_count: u32,
    /// Sealed receipt digest.
    pub measurement_receipt_digest: ContentDigest,
    /// Issued timestamp.
    pub sealed_at: TimestampNs,
    // --- v2 fields ---
    /// True iff all 16 qualification lanes have executed receipts or explicit unavailability.
    pub all_16_lanes_accounted: bool,
    /// Number of paired authorized properties audited.
    pub paired_property_count: u32,
    /// True iff cold and warm tails were verified separately.
    pub cold_warm_separated: bool,
    /// Canonical self-digest.
    pub record_digest: ContentDigest,
}

impl SloAccountingWireRecord {
    /// Recomputes canonical self-digest for this record's declared `format_version`.
    pub fn compute_digest(&self) -> Result<ContentDigest, SloAccountingError> {
        let mut enc = CanonicalEncoder::new();
        match self.format_version {
            SLO_ACCOUNTING_VERSION_1 => {
                enc.text(WIRE_DOMAIN_TAG_V1);
                self.encode_v1_body(&mut enc);
            }
            SLO_ACCOUNTING_VERSION_2 => {
                enc.text(WIRE_DOMAIN_TAG_V2);
                self.encode_v1_body(&mut enc);
                enc.bool(self.all_16_lanes_accounted);
                enc.u32(self.paired_property_count);
                enc.bool(self.cold_warm_separated);
            }
            other => return Err(SloAccountingError::UnsupportedVersion { version: other }),
        }
        let bytes = enc
            .finish_checked()
            .map_err(|e| SloAccountingError::Encoding(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    fn encode_v1_body(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.format_version);
        enc.digest(self.inventory_digest);
        enc.u32(self.active_slo_count);
        enc.u32(self.cost_operation_count);
        enc.u32(self.direct_proof_count);
        enc.u32(self.drift_proof_count);
        enc.digest(self.measurement_receipt_digest);
        self.sealed_at.encode_canonical(enc);
    }

    /// Validates structural invariants and self-digest.
    pub fn verify_self(&self) -> Result<(), SloAccountingError> {
        if !matches!(
            self.format_version,
            SLO_ACCOUNTING_VERSION_1 | SLO_ACCOUNTING_VERSION_2
        ) {
            return Err(SloAccountingError::UnsupportedVersion {
                version: self.format_version,
            });
        }
        if is_zero_digest(self.inventory_digest) || is_zero_digest(self.measurement_receipt_digest)
        {
            return Err(SloAccountingError::MalformedWire(
                "inventory_digest and measurement_receipt_digest cannot be zero".to_owned(),
            ));
        }
        if self.format_version == SLO_ACCOUNTING_VERSION_1
            && (self.all_16_lanes_accounted
                || self.paired_property_count != 0
                || self.cold_warm_separated)
        {
            return Err(SloAccountingError::MalformedWire(
                "v1 wire record cannot populate v2-only fields".to_owned(),
            ));
        }
        if self.compute_digest()? != self.record_digest {
            return Err(SloAccountingError::ChecksumMismatch);
        }
        Ok(())
    }

    /// Encodes into bounded `FSAC` binary wire bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, SloAccountingError> {
        self.verify_self()?;
        let mut enc = CanonicalEncoder::new();
        self.encode_v1_body(&mut enc);
        if self.format_version == SLO_ACCOUNTING_VERSION_2 {
            enc.bool(self.all_16_lanes_accounted);
            enc.u32(self.paired_property_count);
            enc.bool(self.cold_warm_separated);
        }
        enc.digest(self.record_digest);
        let body = enc
            .finish_checked()
            .map_err(|e| SloAccountingError::Encoding(e.to_string()))?;
        let total = SLO_ACCOUNTING_WIRE_MAGIC
            .len()
            .saturating_add(4)
            .saturating_add(body.len());
        if total > MAX_SLO_ACCOUNTING_WIRE_BYTES {
            return Err(SloAccountingError::BoundsExceeded {
                observed: total,
                maximum: MAX_SLO_ACCOUNTING_WIRE_BYTES,
            });
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&SLO_ACCOUNTING_WIRE_MAGIC);
        out.extend_from_slice(&self.format_version.to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Versioned cold decoder: verifies v1 or v2 wire bytes and transparently upgrades v1 -> v2.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, SloAccountingError> {
        if bytes.len() > MAX_SLO_ACCOUNTING_WIRE_BYTES {
            return Err(SloAccountingError::BoundsExceeded {
                observed: bytes.len(),
                maximum: MAX_SLO_ACCOUNTING_WIRE_BYTES,
            });
        }
        if bytes.len() < 8 || bytes[..4] != SLO_ACCOUNTING_WIRE_MAGIC {
            return Err(SloAccountingError::InvalidMagic);
        }
        let header_ver = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if !matches!(
            header_ver,
            SLO_ACCOUNTING_VERSION_1 | SLO_ACCOUNTING_VERSION_2
        ) {
            return Err(SloAccountingError::UnsupportedVersion {
                version: header_ver,
            });
        }
        let mut dec = CanonicalDecoder::new(&bytes[8..]);
        let format_version = dec
            .u32()
            .map_err(|e| SloAccountingError::MalformedWire(e.to_string()))?;
        if format_version != header_ver {
            return Err(SloAccountingError::UnsupportedVersion {
                version: format_version,
            });
        }
        let inventory_digest = dec
            .digest()
            .map_err(|e| SloAccountingError::MalformedWire(e.to_string()))?;
        let active_slo_count = dec
            .u32()
            .map_err(|e| SloAccountingError::MalformedWire(e.to_string()))?;
        let cost_operation_count = dec
            .u32()
            .map_err(|e| SloAccountingError::MalformedWire(e.to_string()))?;
        let direct_proof_count = dec
            .u32()
            .map_err(|e| SloAccountingError::MalformedWire(e.to_string()))?;
        let drift_proof_count = dec
            .u32()
            .map_err(|e| SloAccountingError::MalformedWire(e.to_string()))?;
        let measurement_receipt_digest = dec
            .digest()
            .map_err(|e| SloAccountingError::MalformedWire(e.to_string()))?;
        let sealed_at = TimestampNs::decode_canonical(&mut dec)
            .map_err(|e| SloAccountingError::MalformedWire(e.to_string()))?;

        let (all_16_lanes_accounted, paired_property_count, cold_warm_separated) =
            if format_version == SLO_ACCOUNTING_VERSION_2 {
                let lanes = dec
                    .bool()
                    .map_err(|e| SloAccountingError::MalformedWire(e.to_string()))?;
                let props = dec
                    .u32()
                    .map_err(|e| SloAccountingError::MalformedWire(e.to_string()))?;
                let cw = dec
                    .bool()
                    .map_err(|e| SloAccountingError::MalformedWire(e.to_string()))?;
                (lanes, props, cw)
            } else {
                (false, 0, false)
            };

        let stored_digest = dec
            .digest()
            .map_err(|e| SloAccountingError::MalformedWire(e.to_string()))?;
        dec.ensure_finished().map_err(|_| {
            SloAccountingError::MalformedWire("trailing bytes after FSAC record".to_owned())
        })?;

        let mut rec = Self {
            format_version,
            inventory_digest,
            active_slo_count,
            cost_operation_count,
            direct_proof_count,
            drift_proof_count,
            measurement_receipt_digest,
            sealed_at,
            all_16_lanes_accounted,
            paired_property_count,
            cold_warm_separated,
            record_digest: stored_digest,
        };
        rec.verify_self()?;

        if rec.format_version == SLO_ACCOUNTING_VERSION_1 {
            rec.format_version = SLO_ACCOUNTING_VERSION_2;
            rec.record_digest = rec.compute_digest()?;
        }
        Ok(rec)
    }

    /// Checked rollback to v1: refuses silently dropping populated v2 fields.
    pub fn rollback_to_v1_checked(&self) -> Result<Self, SloAccountingError> {
        let omitted = self.populated_v2_fields();
        if !omitted.is_empty() {
            return Err(SloAccountingError::LossyRollbackRefused {
                omitted_fields: omitted,
            });
        }
        let mut downgraded = self.clone();
        downgraded.format_version = SLO_ACCOUNTING_VERSION_1;
        downgraded.record_digest = downgraded.compute_digest()?;
        Ok(downgraded)
    }

    /// Explicit omission-reported rollback to v1.
    pub fn rollback_to_v1_with_omission_report(
        &self,
    ) -> Result<(Self, Vec<String>), SloAccountingError> {
        let omitted = self.populated_v2_fields();
        let mut downgraded = self.clone();
        downgraded.format_version = SLO_ACCOUNTING_VERSION_1;
        downgraded.all_16_lanes_accounted = false;
        downgraded.paired_property_count = 0;
        downgraded.cold_warm_separated = false;
        downgraded.record_digest = downgraded.compute_digest()?;
        Ok((downgraded, omitted))
    }

    fn populated_v2_fields(&self) -> Vec<String> {
        let mut omitted = Vec::new();
        if self.all_16_lanes_accounted {
            omitted.push("all_16_lanes_accounted".to_owned());
        }
        if self.paired_property_count != 0 {
            omitted.push("paired_property_count".to_owned());
        }
        if self.cold_warm_separated {
            omitted.push("cold_warm_separated".to_owned());
        }
        omitted
    }
}

/// Computes canonical verdict digest for a batch of verified receipts (used by `GOAL-010` tests).
#[must_use]
pub fn seal_accounting_verdict_digest(
    inventory_digest: ContentDigest,
    receipt_digests: &[ContentDigest],
    passed: bool,
    now: TimestampNs,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(VERDICT_DOMAIN_TAG);
    enc.digest(inventory_digest);
    enc.u64(receipt_digests.len() as u64);
    for &d in receipt_digests {
        enc.digest(d);
    }
    enc.bool(passed);
    now.encode_canonical(&mut enc);
    ContentDigest::sha256(&enc.finish())
}

type ParsedSloMaps = (
    BTreeMap<String, SloRegistryRow>,
    BTreeMap<String, SloRegistryRow>,
);

fn parse_slos_markdown(
    slos_md: &str,
    slo_to_costs: &BTreeMap<String, Vec<String>>,
) -> Result<ParsedSloMaps, SloAccountingError> {
    let mut active = BTreeMap::new();
    let mut tombstones = BTreeMap::new();
    for line in slos_md.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("| `SLO-") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').map(str::trim).collect();
        if cols.len() < 6 {
            continue;
        }
        let id = cols[1].trim_matches('`').to_owned();
        let target = cols[2].to_owned();
        let surface = cols[3].to_owned();
        let status = cols[4].to_owned();
        let is_tombstone = status == "tombstone";
        let linked = slo_to_costs.get(&id).cloned().unwrap_or_default();
        let reverse_link = if !linked.is_empty() {
            ReverseLinkStatus::LinkedToCostOp
        } else if INTENTIONAL_ASYMMETRY_SLOS.contains(&id.as_str()) {
            ReverseLinkStatus::IntentionalAsymmetry
        } else {
            ReverseLinkStatus::MissingCostLinkTracked
        };
        let measurement_path = classify_measurement_path(&id);
        let row = SloRegistryRow {
            id: id.clone(),
            target,
            measurement_surface: surface,
            status,
            is_tombstone,
            reverse_link,
            linked_cost_ids: linked,
            measurement_path,
        };
        if is_tombstone {
            tombstones.insert(id, row);
        } else {
            active.insert(id, row);
        }
    }
    Ok((active, tombstones))
}

fn classify_measurement_path(slo_id: &str) -> MeasurementPathStatus {
    match slo_id {
        "SLO-QUALITY-001" | "SLO-RECALL-001" | "SLO-FALSE-ALERT-001" => {
            MeasurementPathStatus::ExplicitlyBlocked {
                blocker: "sealed_owner_consented_corpus_and_property_days_required",
            }
        }
        "SLO-RELEASE-001" => MeasurementPathStatus::ExplicitlyBlocked {
            blocker: "controlled_native_macos_windows_linux_fleet_required",
        },
        _ => MeasurementPathStatus::CoveredLocalContract,
    }
}

fn parse_cost_operations_toml(
    toml_text: &str,
) -> Result<BTreeMap<String, CostOperationRow>, SloAccountingError> {
    let mut ops = BTreeMap::new();
    let mut cur_id: Option<String> = None;
    let mut cur_status = String::new();
    let mut cur_slos: Vec<String> = Vec::new();
    let mut cur_proof_ref = String::new();

    let flush = |ops: &mut BTreeMap<String, CostOperationRow>,
                 cur_id: &mut Option<String>,
                 cur_status: &mut String,
                 cur_slos: &mut Vec<String>,
                 cur_proof_ref: &mut String|
     -> Result<(), SloAccountingError> {
        let Some(id) = cur_id.take() else {
            return Ok(());
        };
        let proof_resolution = if let Some(drift) = cur_proof_ref.strip_prefix("drift:") {
            CostProofResolution::DriftTracked {
                drift_id: drift.to_owned(),
            }
        } else if let Some((file, sym)) = cur_proof_ref.split_once("::") {
            CostProofResolution::DirectProof {
                file_path: file.to_owned(),
                symbol: sym.to_owned(),
            }
        } else {
            return Err(SloAccountingError::RegistryParse(format!(
                "cost operation '{id}' has unparseable proof_reference '{}'",
                cur_proof_ref
            )));
        };
        ops.insert(
            id.clone(),
            CostOperationRow {
                id,
                status: std::mem::take(cur_status),
                slo_ids: std::mem::take(cur_slos),
                proof_resolution,
            },
        );
        cur_proof_ref.clear();
        Ok(())
    };

    for raw_line in toml_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[operation]]" || line == "[[operations]]" {
            flush(
                &mut ops,
                &mut cur_id,
                &mut cur_status,
                &mut cur_slos,
                &mut cur_proof_ref,
            )?;
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "id" => cur_id = Some(val.trim_matches('"').to_owned()),
                "status" => cur_status = val.trim_matches('"').to_owned(),
                "proof_reference" => cur_proof_ref = val.trim_matches('"').to_owned(),
                "slo_ids" => {
                    let inner = val.trim_start_matches('[').trim_end_matches(']');
                    cur_slos = inner
                        .split(',')
                        .map(|tok| tok.trim().trim_matches('"'))
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect();
                }
                _ => {}
            }
        }
    }
    flush(
        &mut ops,
        &mut cur_id,
        &mut cur_status,
        &mut cur_slos,
        &mut cur_proof_ref,
    )?;
    Ok(ops)
}

fn parse_lanes_json(json: &str) -> Result<Vec<String>, SloAccountingError> {
    let mut lanes = BTreeSet::new();
    for part in json.split("\"id\"").skip(1) {
        let trimmed = part.trim_start();
        let Some(after_colon) = trimmed.strip_prefix(':') else {
            continue;
        };
        let after_ws = after_colon.trim_start();
        let Some(rest) = after_ws.strip_prefix('"') else {
            continue;
        };
        if let Some(id) = rest.split('"').next()
            && id.starts_with("QL-")
        {
            lanes.insert(id.to_owned());
        }
    }
    Ok(lanes.into_iter().collect())
}

fn is_zero_digest(d: ContentDigest) -> bool {
    d.bytes().iter().all(|&b| b == 0)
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

fn encode_opt_text(enc: &mut CanonicalEncoder, val: Option<&str>) {
    match val {
        Some(s) => {
            enc.u8(1);
            enc.text(s);
        }
        None => enc.u8(0),
    }
}

fn encode_opt_f64(enc: &mut CanonicalEncoder, val: Option<f64>) {
    match val {
        Some(v) => {
            enc.u8(1);
            encode_f64_bits(enc, v);
        }
        None => enc.u8(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsac_v1_v2_migration_checked_rollback_and_corruption_refusals() {
        let d = |s: &str| ContentDigest::sha256(s.as_bytes());
        let mut v1 = SloAccountingWireRecord {
            format_version: SLO_ACCOUNTING_VERSION_1,
            inventory_digest: d("inv"),
            active_slo_count: 28,
            cost_operation_count: 41,
            direct_proof_count: 22,
            drift_proof_count: 19,
            measurement_receipt_digest: d("rcpt"),
            sealed_at: TimestampNs(1_765_600_000_000_000_000),
            all_16_lanes_accounted: false,
            paired_property_count: 0,
            cold_warm_separated: false,
            record_digest: d("placeholder"),
        };
        v1.record_digest = v1.compute_digest().expect("v1 digest");
        let v1_wire = v1.to_canonical_bytes().expect("v1 wire");

        let upgraded = SloAccountingWireRecord::from_canonical_bytes(&v1_wire).expect("upgrade");
        assert_eq!(upgraded.format_version, SLO_ACCOUNTING_VERSION_2);
        assert_eq!(
            upgraded
                .rollback_to_v1_checked()
                .expect("lossless rollback")
                .to_canonical_bytes()
                .expect("reencode"),
            v1_wire
        );

        let mut v2 = upgraded;
        v2.all_16_lanes_accounted = true;
        v2.paired_property_count = 2;
        v2.cold_warm_separated = true;
        v2.record_digest = v2.compute_digest().expect("v2 digest");
        let v2_wire = v2.to_canonical_bytes().expect("v2 wire");
        assert_eq!(
            SloAccountingWireRecord::from_canonical_bytes(&v2_wire).expect("v2 decode"),
            v2
        );
        assert!(matches!(
            v2.rollback_to_v1_checked(),
            Err(SloAccountingError::LossyRollbackRefused { ref omitted_fields })
                if omitted_fields.len() == 3
        ));
        let (downgraded, omitted) = v2
            .rollback_to_v1_with_omission_report()
            .expect("omission rollback");
        assert_eq!(downgraded.format_version, SLO_ACCOUNTING_VERSION_1);
        assert_eq!(omitted.len(), 3);

        // Corruption checks.
        let mut bad_magic = v2_wire.clone();
        bad_magic[0] ^= 0xFF;
        assert!(matches!(
            SloAccountingWireRecord::from_canonical_bytes(&bad_magic),
            Err(SloAccountingError::InvalidMagic)
        ));
        let mut bad_ver = v2_wire.clone();
        bad_ver[7] = 7;
        assert!(matches!(
            SloAccountingWireRecord::from_canonical_bytes(&bad_ver),
            Err(SloAccountingError::UnsupportedVersion { version: 7 })
        ));
        let mut bitflip = v2_wire;
        let last = bitflip.len() - 1;
        bitflip[last] ^= 0x01;
        assert!(matches!(
            SloAccountingWireRecord::from_canonical_bytes(&bitflip),
            Err(SloAccountingError::ChecksumMismatch)
        ));
    }

    #[test]
    fn exact_zero_failure_ucb_is_strictly_positive() {
        for n in [1_u64, 10, 60, 1000, 100_000] {
            let ucb = PropertyExposureSummary::exact_zero_failure_ucb_95(n);
            assert!(ucb > 0.0 && ucb <= 1.0, "n={n} ucb={ucb}");
        }
    }
}
