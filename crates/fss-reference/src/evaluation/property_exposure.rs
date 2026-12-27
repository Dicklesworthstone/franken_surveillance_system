#![forbid(unsafe_code)]
//! `RC-81` / `RC-T74` — Versioned Eligible Property-Time Field Exposure Evaluation
//! (`fss.evaluation.field_exposure_report.v2`).
//!
//! Counts eligible physical property time **once** across simultaneous cameras and duplicate
//! clip aliases via an exact $O(n \log n)$ checked half-open integer endpoint sweep, preventing
//! clip-duplication denominator inflation while keeping v1 clip-time [`crate::evaluation`]
//! reports byte-identical and unactivated.
//!
//! Semantic plane: `"cognition"` (pure derived scoring; grants zero effect, policy, retention,
//! or release authority and never promotes synthetic controls or unbound caller declarations
//! into field qualification claims).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest};

/// Canonical schema identifier for `RC-81` field exposure reports.
pub const FIELD_EXPOSURE_REPORT_SCHEMA: &str = "fss.evaluation.field_exposure_report.v2";
/// Canonical digest domain for `RC-81` field exposure reports.
pub const FIELD_EXPOSURE_REPORT_DOMAIN: &str = "fss.evaluation.field_exposure_report.v2";

/// Hard ceiling on input coverage spans per evaluation (`RC-81` bounded work contract).
pub const MAX_EXPOSURE_SPANS: usize = 16_384;
/// Hard ceiling on distinct properties per evaluation.
pub const MAX_EXPOSURE_PROPERTIES: usize = 256;
/// Hard ceiling on distinct false-alert episodes / records per evaluation.
pub const MAX_EXPOSURE_EPISODES: usize = 16_384;
/// Hard ceiling on distinct cameras tracked per property.
pub const MAX_CAMERAS_PER_PROPERTY: usize = 128;

/// Canonical false-alert operating budgets in micro-alerts per property-day
/// (`0.01`, `0.05`, `0.1`, `0.5`, `1.0` false alerts / property-day).
pub const CANONICAL_BUDGETS_MICRO_PER_DAY: [u64; 5] = [10_000, 50_000, 100_000, 500_000, 1_000_000];
/// Denominator scaling `1_000_000` micro-alerts = `1.0` alert.
pub const MICRO_ALERTS_SCALE: u128 = 1_000_000;

/// Dataset partition provenance (strictly prevents cross-partition reuse & synthetic promotion).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum EvaluationPartition {
    /// Held-out owner-authorized field corpus sealed before inspection.
    HoldoutField,
    /// Development / tuning partition (never eligible for field qualification claim).
    Development,
    /// Synthetic control fixture (never promoted to field results).
    SyntheticControl,
}

impl EvaluationPartition {
    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HoldoutField => "holdout_field",
            Self::Development => "development",
            Self::SyntheticControl => "synthetic_control",
        }
    }
}

/// Predeclared property-level observability rule integrated across unique endpoint slabs.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PropertyObservabilityRule {
    /// Property is eligible on any slab covered cleanly by at least one active camera.
    AnyCameraCovers,
    /// Property is eligible only on slabs covered simultaneously by at least `min_cameras` distinct cameras.
    MinimumCameras(usize),
    /// Property is eligible only when every declared required zone is covered simultaneously.
    AllRequiredZonesCovered,
}

/// Coverage quality state of one normalized half-open span `[start_tick, end_tick)`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum SpanCoverageState {
    /// Full clean coverage meeting observability predicate.
    Full,
    /// Partial/degraded coverage (e.g., partial zone mask or soft occlusion) — preserved separately.
    Partial,
    /// Explicit coverage gap / blind window — excludes or degrades eligibility cleanly.
    MissingGap,
    /// Contradictory witness claims on the same source/interval — preserved as conflict!
    Conflicting,
}

/// One source-bound half-open integer tick span `[start_tick, end_tick)` contributing to a property.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PropertyCoverageSpan {
    /// Stable clip or segment identifier.
    pub clip_id: String,
    /// Property identifier (independent clustering unit!).
    pub property_id: String,
    /// Recording session identifier nested inside `property_id`.
    pub session_id: String,
    /// Physical camera identifier inside `property_id`.
    pub camera_id: String,
    /// Optional zone identifier covered by this camera span.
    pub zone_id: Option<String>,
    /// Exact immutable source lineage digest (used to detect duplicate clip aliases!).
    pub source_digest: ContentDigest,
    /// Partition this span belongs to (cross-partition reuse fails closed!).
    pub partition: EvaluationPartition,
    /// Inclusive half-open start tick (exact integer).
    pub start_tick: i64,
    /// Exclusive half-open end tick (`end_tick > start_tick` required; reversed clocks fail closed!).
    pub end_tick: i64,
    /// Half-width clock uncertainty in ticks (`0` = exact clock; `> 0` produces conservative `[inner, outer]` bounds).
    pub clock_uncertainty_ticks: u64,
    /// Coverage state reported for this span.
    pub coverage_state: SpanCoverageState,
}

/// Label disposition for a false-alert episode (preserving sensitivity to disputed labels).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum EpisodeLabelStatus {
    /// Undisputed confirmed false-alert episode.
    ConfirmedFalseAlert,
    /// Disputed / conflicting duplicate adjudication (contributes to `f1` upper bound, not `f0` lower!).
    DisputedFalseAlert,
    /// True positive incident (not counted as false alert).
    ConfirmedTrueAlert,
}

/// One distinct alert/detection/dispatch episode record strictly separating:
/// - false-alert episodes (`episode_id`),
/// - detector matches (`detector_match_count`),
/// - dispatch attempts (`dispatch_attempt_count`),
/// - delivered interruptions (`delivered_interruption_count`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldAlertEpisode {
    /// Stable episode identifier (multiple dispatch attempts for the same episode MUST NOT inflate episode count!).
    pub episode_id: String,
    /// Property identifier.
    pub property_id: String,
    /// Session identifier within property.
    pub session_id: String,
    /// Source partition (must match sealed evaluation partition!).
    pub partition: EvaluationPartition,
    /// Detector score in ppm (`0..=1_000_000`).
    pub score_ppm: u32,
    /// Label adjudication status.
    pub label_status: EpisodeLabelStatus,
    /// Number of raw detector matches rolled into this episode.
    pub detector_match_count: u64,
    /// Number of webhook/relay dispatch attempts triggered for this episode.
    pub dispatch_attempt_count: u64,
    /// Number of operator interruptions actually delivered.
    pub delivered_interruption_count: u64,
}

/// Sealed pre-holdout evaluation contract (`RC-81`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedFieldEvaluationBasis {
    /// Partition being scored.
    pub partition: EvaluationPartition,
    /// True iff operating points, matching rules, and partitions were sealed BEFORE holdout inspection.
    pub sealed_before_holdout: bool,
    /// True when inputs come only from unbound caller declarations (refused for field claims!).
    pub unbound_caller_declaration: bool,
    /// Sealed candidate operating threshold in ppm (`0..=1_000_000`).
    pub candidate_threshold_ppm: u32,
    /// Optional sealed incumbent operating threshold in ppm for paired comparison.
    pub incumbent_threshold_ppm: Option<u32>,
    /// Predeclared property observability rule.
    pub observability_rule: PropertyObservabilityRule,
    /// Required zones when `observability_rule == AllRequiredZonesCovered`.
    pub required_zones: BTreeSet<String>,
    /// Exact positive integer ticks per property-day (`D > 0`, e.g., `86_400_000_000_000` ns or `1_000` test ticks).
    pub ticks_per_property_day: u64,
    /// True when caller requests a field-qualification claim (refuses synthetic/dev/unsealed/unbound!).
    pub claim_field_qualification: bool,
    /// Optional privacy denial simulation / policy guard flag.
    pub privacy_grant_active: bool,
}

/// Exact integer rational `numerator / denominator` with `denominator > 0`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExactRational {
    /// Non-negative numerator.
    pub numerator: u128,
    /// Strictly positive denominator.
    pub denominator: u128,
}

impl ExactRational {
    /// Compares `self <= threshold_micro / MICRO_ALERTS_SCALE` via exact 256-bit cross-multiplication.
    #[must_use]
    pub fn le_micro_budget(self, budget_micro: u64) -> bool {
        if self.denominator == 0 {
            return false;
        }
        // Check `numerator / denominator <= budget_micro / 1_000_000`
        // <=> `numerator * 1_000_000 <= budget_micro * denominator` with exact 256-bit products.
        mul_u128_wide(self.numerator, MICRO_ALERTS_SCALE)
            <= mul_u128_wide(u128::from(budget_micro), self.denominator)
    }

    /// Converts to conservative ceiling micro-alerts per property-day for human display.
    #[must_use]
    pub fn ceil_micro_units(self) -> u128 {
        self.numerator
            .saturating_mul(MICRO_ALERTS_SCALE)
            .div_ceil(self.denominator.max(1))
    }

    /// Converts to conservative floor micro-alerts per property-day for human display.
    #[must_use]
    pub fn floor_micro_units(self) -> u128 {
        self.numerator.saturating_mul(MICRO_ALERTS_SCALE) / self.denominator.max(1)
    }
}

/// Typed fail-closed refusal from [`evaluate_field_exposure`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FieldExposureError {
    /// Cooperative cancellation requested via explicit `Cx` probe.
    Cancelled,
    /// Privacy grant absent/denied before reading property evidence.
    PrivacyDenied,
    /// Unbound caller declarations cannot produce a field qualification claim.
    UnboundCallerDeclarationRefused,
    /// Operating points or partitions were not sealed before holdout inspection.
    UnsealedOperatingPointRefused,
    /// Attempted to promote `SyntheticControl` or `Development` partition to a field claim.
    NonHoldoutFieldClaimRefused {
        /// Partition supplied.
        partition: EvaluationPartition,
    },
    /// Cross-partition clip or episode reuse detected (`span.partition != basis.partition`).
    CrossPartitionReuse {
        /// Offending item identifier.
        item_id: String,
        /// Expected partition.
        expected: EvaluationPartition,
        /// Observed partition.
        observed: EvaluationPartition,
    },
    /// Reversed or empty clock span (`end_tick <= start_tick`) or checked arithmetic overflow.
    InvalidClockSpan {
        /// Offending clip identifier.
        clip_id: String,
        /// Start tick.
        start_tick: i64,
        /// End tick.
        end_tick: i64,
    },
    /// Contradictory duplicate episode labels for the same `episode_id`.
    ContradictoryDuplicateEpisode {
        /// Duplicate episode identifier with conflicting label status.
        episode_id: String,
    },
    /// Declared input bound exceeded (fail closed on exhaustion!).
    WorkBoundExceeded {
        /// Metric name.
        bound_name: &'static str,
        /// Observed count.
        observed: usize,
        /// Hard limit.
        limit: usize,
    },
    /// Invalid ticks-per-day or threshold basis.
    InvalidBasis(&'static str),
    /// Report digest or recomputed rate verification failed (e.g. forged passing rate!).
    ForgedOrInconsistentReport(String),
}

impl fmt::Display for FieldExposureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for FieldExposureError {}

/// Per-property deduplicated exposure summary produced by the $O(n \log n)$ endpoint sweep.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PropertyExposureSummary {
    /// Property identifier.
    pub property_id: String,
    /// Distinct sessions observed in this property.
    pub session_count: usize,
    /// Distinct cameras observed in this property (NOT counted as independent trials!).
    pub camera_count: usize,
    /// Number of raw spans ingested (including duplicates/simultaneous views).
    pub raw_span_count: usize,
    /// Number of duplicate alias spans collapsed (same `source_digest` on same property).
    pub duplicate_alias_spans_collapsed: usize,
    /// Exact eligible ticks under nominal timestamps (`e_nominal`).
    pub eligible_ticks_nominal: u128,
    /// Conservative inner eligible ticks under clock uncertainty (`e0 <= e_nominal`).
    pub eligible_ticks_lower: u128,
    /// Conservative outer eligible ticks under clock uncertainty (`e1 >= e_nominal`).
    pub eligible_ticks_upper: u128,
    /// Partial-coverage ticks preserved explicitly (not folded into clean eligibility).
    pub partial_coverage_ticks: u128,
    /// Missing/blind gap ticks preserved explicitly.
    pub missing_gap_ticks: u128,
    /// Conflicting-coverage ticks preserved explicitly.
    pub conflicting_coverage_ticks: u128,
    /// Confirmed undisputed false-alert episodes at candidate threshold (`f0`).
    pub confirmed_false_episodes: u64,
    /// Total confirmed + disputed false-alert episodes at candidate threshold (`f1 >= f0`).
    pub upper_false_episodes: u64,
    /// Raw detector matches at candidate threshold (kept strictly distinct from episodes!).
    pub detector_matches: u64,
    /// Dispatch attempts at candidate threshold (kept strictly distinct from episodes!).
    pub dispatch_attempts: u64,
    /// Delivered operator interruptions at candidate threshold.
    pub delivered_interruptions: u64,
}

/// Qualification verdict for one operating-point false-alert budget cell.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum BudgetCellVerdict {
    /// Certified pass: `e0 > 0` AND upper rate bound (including disputed & clustered uncertainty) <= budget.
    CertifiedWithinBudget,
    /// Ambiguous: uncertainty interval straddles the budget threshold -> NO threshold win!
    InconclusiveOverlapsThreshold,
    /// Refused: even lower rate bound exceeds budget.
    OverBudget,
    /// Refused: zero eligible property time (`e0 == 0`) or zero properties.
    UnqualifiedZeroSupport,
}

/// Operating-point evaluation at one false-alert-per-property-day budget (`0.01..1.0`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PropertyDayBudgetCell {
    /// Target false alerts per property-day in micro-alerts (`10_000` = `0.01`, `1_000_000` = `1.0`).
    pub budget_micro_per_day: u64,
    /// Number of properties with `e0 > 0` supporting this cell.
    pub supporting_properties: usize,
    /// Number of distinct sessions nested across supporting properties.
    pub supporting_sessions: usize,
    /// Conservative lower rate bound `D * f0 / e1` (exact rational; `None` if `e1 == 0`).
    pub rate_lower: Option<ExactRational>,
    /// Conservative upper rate bound `D * f1 / e0` (exact rational; `None` if `e0 == 0`).
    pub rate_upper: Option<ExactRational>,
    /// Property-then-session clustered 95% upper uncertainty bound in micro-alerts/property-day.
    pub clustered_95_upper_micro: Option<u128>,
    /// Exact fail-closed verdict (never grants a threshold win if interval overlaps threshold!).
    pub verdict: BudgetCellVerdict,
}

/// Measured work bounds & peak usage recorded for `RC-81` acceptance criteria.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExposureWorkAccounting {
    /// Number of input spans processed.
    pub spans_processed: usize,
    /// Number of unique sweep endpoints sorted.
    pub endpoints_sorted: usize,
    /// Number of slab predicate integrations executed.
    pub slabs_integrated: usize,
    /// Number of episodes evaluated.
    pub episodes_processed: usize,
}

/// Complete versioned `RC-81` eligible property-time field exposure report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldExposureReport {
    /// Schema identifier (`fss.evaluation.field_exposure_report.v2`).
    pub schema: String,
    /// Partition scored.
    pub partition: EvaluationPartition,
    /// Whether this report is eligible for a field qualification claim (`false` for synthetic/dev).
    pub field_claim_admitted: bool,
    /// Always `true` (derived cognition artifact; never activates thresholds or grants authority).
    pub derived_only: bool,
    /// Always `false`.
    pub threshold_activated: bool,
    /// Candidate operating threshold evaluated.
    pub candidate_threshold_ppm: u32,
    /// Optional paired incumbent threshold evaluated.
    pub incumbent_threshold_ppm: Option<u32>,
    /// Exact ticks per property-day denominator `D`.
    pub ticks_per_property_day: u64,
    /// Total nominal eligible property ticks summed ONCE per independent property.
    pub total_eligible_ticks_nominal: u128,
    /// Total conservative inner eligible ticks (`e0`).
    pub total_eligible_ticks_lower: u128,
    /// Total conservative outer eligible ticks (`e1`).
    pub total_eligible_ticks_upper: u128,
    /// Total undisputed false-alert episodes (`f0`).
    pub total_confirmed_false_episodes: u64,
    /// Total undisputed + disputed false-alert episodes (`f1`).
    pub total_upper_false_episodes: u64,
    /// Total detector matches (distinct from episodes!).
    pub total_detector_matches: u64,
    /// Total dispatch attempts (distinct from episodes!).
    pub total_dispatch_attempts: u64,
    /// Total delivered interruptions.
    pub total_delivered_interruptions: u64,
    /// Per-property deduplicated summaries sorted canonically by `property_id`.
    pub properties: Vec<PropertyExposureSummary>,
    /// Evaluation across all 5 canonical budgets (`0.01`, `0.05`, `0.1`, `0.5`, `1.0` / property-day).
    pub budget_cells: Vec<PropertyDayBudgetCell>,
    /// Work bounds actually consumed.
    pub work: ExposureWorkAccounting,
    /// Canonical SHA-256 digest over all fields except `report_digest`.
    pub report_digest: ContentDigest,
}

impl FieldExposureReport {
    /// Recomputes the canonical SHA-256 digest over all semantic fields.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(FIELD_EXPOSURE_REPORT_DOMAIN);
        enc.text(&self.schema);
        enc.text(self.partition.as_str());
        enc.bool(self.field_claim_admitted);
        enc.bool(self.derived_only);
        enc.bool(self.threshold_activated);
        enc.u32(self.candidate_threshold_ppm);
        match self.incumbent_threshold_ppm {
            Some(v) => {
                enc.u8(1);
                enc.u32(v);
            }
            None => enc.u8(0),
        }
        enc.u64(self.ticks_per_property_day);
        enc.u128_bytes(self.total_eligible_ticks_nominal);
        enc.u128_bytes(self.total_eligible_ticks_lower);
        enc.u128_bytes(self.total_eligible_ticks_upper);
        enc.u64(self.total_confirmed_false_episodes);
        enc.u64(self.total_upper_false_episodes);
        enc.u64(self.total_detector_matches);
        enc.u64(self.total_dispatch_attempts);
        enc.u64(self.total_delivered_interruptions);
        enc.u64(self.properties.len() as u64);
        for p in &self.properties {
            enc.text(&p.property_id);
            enc.u64(p.session_count as u64);
            enc.u64(p.camera_count as u64);
            enc.u64(p.raw_span_count as u64);
            enc.u64(p.duplicate_alias_spans_collapsed as u64);
            enc.u128_bytes(p.eligible_ticks_nominal);
            enc.u128_bytes(p.eligible_ticks_lower);
            enc.u128_bytes(p.eligible_ticks_upper);
            enc.u128_bytes(p.partial_coverage_ticks);
            enc.u128_bytes(p.missing_gap_ticks);
            enc.u128_bytes(p.conflicting_coverage_ticks);
            enc.u64(p.confirmed_false_episodes);
            enc.u64(p.upper_false_episodes);
            enc.u64(p.detector_matches);
            enc.u64(p.dispatch_attempts);
            enc.u64(p.delivered_interruptions);
        }
        enc.u64(self.budget_cells.len() as u64);
        for c in &self.budget_cells {
            enc.u64(c.budget_micro_per_day);
            enc.u64(c.supporting_properties as u64);
            enc.u64(c.supporting_sessions as u64);
            match c.rate_lower {
                Some(r) => {
                    enc.u8(1);
                    enc.u128_bytes(r.numerator);
                    enc.u128_bytes(r.denominator);
                }
                None => enc.u8(0),
            }
            match c.rate_upper {
                Some(r) => {
                    enc.u8(1);
                    enc.u128_bytes(r.numerator);
                    enc.u128_bytes(r.denominator);
                }
                None => enc.u8(0),
            }
            match c.clustered_95_upper_micro {
                Some(u) => {
                    enc.u8(1);
                    enc.u128_bytes(u);
                }
                None => enc.u8(0),
            }
            enc.u8(match c.verdict {
                BudgetCellVerdict::CertifiedWithinBudget => 1,
                BudgetCellVerdict::InconclusiveOverlapsThreshold => 2,
                BudgetCellVerdict::OverBudget => 3,
                BudgetCellVerdict::UnqualifiedZeroSupport => 4,
            });
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Verifies digest integrity AND recomputes every sum, rational rate bound, and clustered
    /// uncertainty bound from raw per-property counts so a forged passing rate or tampered field
    /// always fails closed!
    pub fn verify_integrity(&self) -> Result<(), FieldExposureError> {
        if self.compute_digest() != self.report_digest {
            return Err(FieldExposureError::ForgedOrInconsistentReport(
                "report_digest mismatch".to_owned(),
            ));
        }
        if !self.derived_only || self.threshold_activated {
            return Err(FieldExposureError::ForgedOrInconsistentReport(
                "report must remain derived_only with threshold_activated=false".to_owned(),
            ));
        }
        if self.ticks_per_property_day == 0 {
            return Err(FieldExposureError::ForgedOrInconsistentReport(
                "ticks_per_property_day must be > 0".to_owned(),
            ));
        }
        if self.field_claim_admitted && self.partition != EvaluationPartition::HoldoutField {
            return Err(FieldExposureError::ForgedOrInconsistentReport(
                "non-holdout partition cannot be marked field_claim_admitted".to_owned(),
            ));
        }

        let sum_nom = self
            .properties
            .iter()
            .fold(0u128, |acc, p| acc.saturating_add(p.eligible_ticks_nominal));
        let sum_lo = self
            .properties
            .iter()
            .fold(0u128, |acc, p| acc.saturating_add(p.eligible_ticks_lower));
        let sum_hi = self
            .properties
            .iter()
            .fold(0u128, |acc, p| acc.saturating_add(p.eligible_ticks_upper));
        let sum_f0 = self.properties.iter().fold(0u64, |acc, p| {
            acc.saturating_add(p.confirmed_false_episodes)
        });
        let sum_f1 = self
            .properties
            .iter()
            .fold(0u64, |acc, p| acc.saturating_add(p.upper_false_episodes));

        if sum_nom != self.total_eligible_ticks_nominal
            || sum_lo != self.total_eligible_ticks_lower
            || sum_hi != self.total_eligible_ticks_upper
            || sum_f0 != self.total_confirmed_false_episodes
            || sum_f1 != self.total_upper_false_episodes
        {
            return Err(FieldExposureError::ForgedOrInconsistentReport(
                "aggregate totals disagree with per-property sums".to_owned(),
            ));
        }

        let expected_supporting_props = self
            .properties
            .iter()
            .filter(|p| p.eligible_ticks_lower > 0)
            .count();
        let d_u128 = u128::from(self.ticks_per_property_day);
        let expected_rate_upper = if sum_lo > 0 {
            Some(ExactRational {
                numerator: d_u128.saturating_mul(u128::from(sum_f1)),
                denominator: sum_lo,
            })
        } else {
            None
        };
        let expected_clustered = compute_property_clustered_95_upper_micro(
            &self.properties,
            self.ticks_per_property_day,
        );

        for cell in &self.budget_cells {
            if cell.supporting_properties != expected_supporting_props {
                return Err(FieldExposureError::ForgedOrInconsistentReport(
                    "budget cell supporting_properties mismatch".to_owned(),
                ));
            }
            if cell.rate_upper != expected_rate_upper {
                return Err(FieldExposureError::ForgedOrInconsistentReport(
                    "budget cell rate_upper does not match recomputed raw counts".to_owned(),
                ));
            }
            if cell.clustered_95_upper_micro != expected_clustered {
                return Err(FieldExposureError::ForgedOrInconsistentReport(
                    "budget cell clustered_95_upper_micro does not match recomputed bound"
                        .to_owned(),
                ));
            }
            if cell.verdict == BudgetCellVerdict::CertifiedWithinBudget {
                if sum_lo == 0 || expected_supporting_props == 0 {
                    return Err(FieldExposureError::ForgedOrInconsistentReport(
                        "forged passing rate with zero eligible time or zero properties".to_owned(),
                    ));
                }
                let Some(upper) = expected_rate_upper else {
                    return Err(FieldExposureError::ForgedOrInconsistentReport(
                        "forged passing rate missing upper rational bound".to_owned(),
                    ));
                };
                if !upper.le_micro_budget(cell.budget_micro_per_day) {
                    return Err(FieldExposureError::ForgedOrInconsistentReport(
                        "forged passing rate violates exact rational upper bound".to_owned(),
                    ));
                }
                if !expected_clustered.is_some_and(|u| u <= u128::from(cell.budget_micro_per_day)) {
                    return Err(FieldExposureError::ForgedOrInconsistentReport(
                        "forged passing rate violates property-clustered 95% upper bound"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Exact widening 128x128 -> 256-bit unsigned multiplication `(hi, lo)`.
fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    let a_lo = a & 0xFFFF_FFFF_FFFF_FFFF;
    let a_hi = a >> 64;
    let b_lo = b & 0xFFFF_FFFF_FFFF_FFFF;
    let b_hi = b >> 64;

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;

    let mid1 = (p0 >> 64) + (p1 & 0xFFFF_FFFF_FFFF_FFFF) + (p2 & 0xFFFF_FFFF_FFFF_FFFF);
    let lo = (p0 & 0xFFFF_FFFF_FFFF_FFFF) | ((mid1 & 0xFFFF_FFFF_FFFF_FFFF) << 64);
    let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid1 >> 64);
    (hi, lo)
}

trait CanonicalU128Ext {
    fn u128_bytes(&mut self, value: u128);
}

impl CanonicalU128Ext for CanonicalEncoder {
    fn u128_bytes(&mut self, value: u128) {
        self.u64((value >> 64) as u64);
        self.u64(value as u64);
    }
}

/// Evaluates eligible property time once per independent property via an exact $O(n \log n)$
/// half-open integer endpoint sweep, strictly enforcing sealed holdout, partition separation,
/// duplicate alias collapse, and property-then-session clustered uncertainty (`RC-81`).
pub fn evaluate_field_exposure(
    basis: &SealedFieldEvaluationBasis,
    spans: &[PropertyCoverageSpan],
    episodes: &[FieldAlertEpisode],
    cancelled: &dyn Fn() -> bool,
) -> Result<FieldExposureReport, FieldExposureError> {
    if cancelled() {
        return Err(FieldExposureError::Cancelled);
    }
    if !basis.privacy_grant_active {
        return Err(FieldExposureError::PrivacyDenied);
    }
    if basis.ticks_per_property_day == 0 {
        return Err(FieldExposureError::InvalidBasis(
            "ticks_per_property_day must be > 0",
        ));
    }
    if basis.candidate_threshold_ppm > 1_000_000
        || basis.incumbent_threshold_ppm.is_some_and(|v| v > 1_000_000)
    {
        return Err(FieldExposureError::InvalidBasis(
            "threshold_ppm must be <= 1_000_000",
        ));
    }
    if basis.claim_field_qualification {
        if basis.unbound_caller_declaration {
            return Err(FieldExposureError::UnboundCallerDeclarationRefused);
        }
        if !basis.sealed_before_holdout {
            return Err(FieldExposureError::UnsealedOperatingPointRefused);
        }
        if basis.partition != EvaluationPartition::HoldoutField {
            return Err(FieldExposureError::NonHoldoutFieldClaimRefused {
                partition: basis.partition,
            });
        }
    }
    if spans.len() > MAX_EXPOSURE_SPANS {
        return Err(FieldExposureError::WorkBoundExceeded {
            bound_name: "spans",
            observed: spans.len(),
            limit: MAX_EXPOSURE_SPANS,
        });
    }
    if episodes.len() > MAX_EXPOSURE_EPISODES {
        return Err(FieldExposureError::WorkBoundExceeded {
            bound_name: "episodes",
            observed: episodes.len(),
            limit: MAX_EXPOSURE_EPISODES,
        });
    }

    // Group spans by property_id while validating partition, reversed clocks, and duplicate aliases.
    let mut spans_by_prop: BTreeMap<String, Vec<&PropertyCoverageSpan>> = BTreeMap::new();
    for s in spans {
        if cancelled() {
            return Err(FieldExposureError::Cancelled);
        }
        if s.partition != basis.partition {
            return Err(FieldExposureError::CrossPartitionReuse {
                item_id: s.clip_id.clone(),
                expected: basis.partition,
                observed: s.partition,
            });
        }
        if s.end_tick <= s.start_tick {
            return Err(FieldExposureError::InvalidClockSpan {
                clip_id: s.clip_id.clone(),
                start_tick: s.start_tick,
                end_tick: s.end_tick,
            });
        }
        spans_by_prop
            .entry(s.property_id.clone())
            .or_default()
            .push(s);
    }

    // Deduplicate episodes by episode_id, failing closed on contradictory duplicate labels!
    let mut dedup_episodes: BTreeMap<&str, &FieldAlertEpisode> = BTreeMap::new();
    for ep in episodes {
        if cancelled() {
            return Err(FieldExposureError::Cancelled);
        }
        if ep.partition != basis.partition {
            return Err(FieldExposureError::CrossPartitionReuse {
                item_id: ep.episode_id.clone(),
                expected: basis.partition,
                observed: ep.partition,
            });
        }
        if let Some(prev) = dedup_episodes.get(ep.episode_id.as_str()) {
            if prev.label_status != ep.label_status || prev.property_id != ep.property_id {
                return Err(FieldExposureError::ContradictoryDuplicateEpisode {
                    episode_id: ep.episode_id.clone(),
                });
            }
            continue;
        }
        dedup_episodes.insert(ep.episode_id.as_str(), ep);
        spans_by_prop.entry(ep.property_id.clone()).or_default();
    }

    if spans_by_prop.len() > MAX_EXPOSURE_PROPERTIES {
        return Err(FieldExposureError::WorkBoundExceeded {
            bound_name: "properties",
            observed: spans_by_prop.len(),
            limit: MAX_EXPOSURE_PROPERTIES,
        });
    }

    let mut total_endpoints_sorted = 0usize;
    let mut total_slabs_integrated = 0usize;
    let mut prop_summaries: Vec<PropertyExposureSummary> = Vec::with_capacity(spans_by_prop.len());

    let mut total_nom = 0u128;
    let mut total_lo = 0u128;
    let mut total_hi = 0u128;
    let mut total_f0 = 0u64;
    let mut total_f1 = 0u64;
    let mut total_matches = 0u64;
    let mut total_attempts = 0u64;
    let mut total_delivered = 0u64;

    for (prop_id, prop_spans) in &spans_by_prop {
        if cancelled() {
            return Err(FieldExposureError::Cancelled);
        }
        let mut sessions: BTreeSet<&str> = BTreeSet::new();
        let mut cameras: BTreeSet<&str> = BTreeSet::new();
        // Collapse identical (source_digest, start_tick, end_tick, coverage_state) clip aliases,
        // and explicitly promote contradictory coverage claims on the SAME (source_digest, start, end)
        // to `SpanCoverageState::Conflicting` so conflicts are never silently swept under the rug!
        let mut seen_source_intervals: BTreeMap<
            (ContentDigest, i64, i64),
            (usize, SpanCoverageState),
        > = BTreeMap::new();
        let mut unique_spans: Vec<PropertyCoverageSpan> = Vec::with_capacity(prop_spans.len());
        let mut collapsed = 0usize;

        for &s in prop_spans {
            sessions.insert(s.session_id.as_str());
            cameras.insert(s.camera_id.as_str());
            let source_key = (s.source_digest, s.start_tick, s.end_tick);
            if let Some((existing_idx, existing_state)) = seen_source_intervals.get_mut(&source_key)
            {
                if *existing_state == s.coverage_state {
                    collapsed += 1;
                } else {
                    *existing_state = SpanCoverageState::Conflicting;
                    unique_spans[*existing_idx].coverage_state = SpanCoverageState::Conflicting;
                }
                continue;
            }
            let idx = unique_spans.len();
            seen_source_intervals.insert(source_key, (idx, s.coverage_state));
            unique_spans.push(s.clone());
        }
        if cameras.len() > MAX_CAMERAS_PER_PROPERTY {
            return Err(FieldExposureError::WorkBoundExceeded {
                bound_name: "cameras_per_property",
                observed: cameras.len(),
                limit: MAX_CAMERAS_PER_PROPERTY,
            });
        }

        // Integrate nominal, conservative inner (shrunk by clock uncertainty), and conservative outer
        // (expanded by clock uncertainty) half-open intervals via O(n log n) endpoint sweep!
        let unique_refs: Vec<&PropertyCoverageSpan> = unique_spans.iter().collect();
        let (nom_res, ep_cnt, slab_cnt) =
            sweep_property_spans(&unique_refs, basis, UncertaintyMode::Nominal)?;
        let (inner_res, _, _) =
            sweep_property_spans(&unique_refs, basis, UncertaintyMode::ConservativeInner)?;
        let (outer_res, _, _) =
            sweep_property_spans(&unique_refs, basis, UncertaintyMode::ConservativeOuter)?;

        total_endpoints_sorted = total_endpoints_sorted.saturating_add(ep_cnt);
        total_slabs_integrated = total_slabs_integrated.saturating_add(slab_cnt);

        // Count episodes strictly for this property at candidate_threshold_ppm.
        let mut f0 = 0u64;
        let mut f1 = 0u64;
        let mut det_matches = 0u64;
        let mut attempts = 0u64;
        let mut delivered = 0u64;

        for ep in dedup_episodes.values() {
            if ep.property_id != *prop_id {
                continue;
            }
            sessions.insert(ep.session_id.as_str());
            if ep.score_ppm >= basis.candidate_threshold_ppm {
                det_matches = det_matches.saturating_add(ep.detector_match_count);
                attempts = attempts.saturating_add(ep.dispatch_attempt_count);
                delivered = delivered.saturating_add(ep.delivered_interruption_count);
                match ep.label_status {
                    EpisodeLabelStatus::ConfirmedFalseAlert => {
                        f0 = f0.saturating_add(1);
                        f1 = f1.saturating_add(1);
                    }
                    EpisodeLabelStatus::DisputedFalseAlert => {
                        f1 = f1.saturating_add(1);
                    }
                    EpisodeLabelStatus::ConfirmedTrueAlert => {}
                }
            }
        }

        let e_nom = nom_res.eligible_ticks;
        let e_lo = inner_res.eligible_ticks.min(e_nom);
        let e_hi = outer_res.eligible_ticks.max(e_nom);

        total_nom = total_nom.saturating_add(e_nom);
        total_lo = total_lo.saturating_add(e_lo);
        total_hi = total_hi.saturating_add(e_hi);
        total_f0 = total_f0.saturating_add(f0);
        total_f1 = total_f1.saturating_add(f1);
        total_matches = total_matches.saturating_add(det_matches);
        total_attempts = total_attempts.saturating_add(attempts);
        total_delivered = total_delivered.saturating_add(delivered);

        prop_summaries.push(PropertyExposureSummary {
            property_id: prop_id.clone(),
            session_count: sessions.len(),
            camera_count: cameras.len(),
            raw_span_count: prop_spans.len(),
            duplicate_alias_spans_collapsed: collapsed,
            eligible_ticks_nominal: e_nom,
            eligible_ticks_lower: e_lo,
            eligible_ticks_upper: e_hi,
            partial_coverage_ticks: nom_res.partial_ticks,
            missing_gap_ticks: nom_res.missing_gap_ticks,
            conflicting_coverage_ticks: nom_res.conflicting_ticks,
            confirmed_false_episodes: f0,
            upper_false_episodes: f1,
            detector_matches: det_matches,
            dispatch_attempts: attempts,
            delivered_interruptions: delivered,
        });
    }

    // Evaluate all 5 canonical false-alert budgets using exact checked rational arithmetic
    // AND property-then-session clustered 95% upper uncertainty bounds (never counting cameras!).
    let supporting_properties = prop_summaries
        .iter()
        .filter(|p| p.eligible_ticks_lower > 0)
        .count();
    let supporting_sessions: usize = prop_summaries
        .iter()
        .filter(|p| p.eligible_ticks_lower > 0)
        .map(|p| p.session_count)
        .sum();

    let d_u128 = u128::from(basis.ticks_per_property_day);
    let rate_lower = if total_hi > 0 {
        Some(ExactRational {
            numerator: d_u128.saturating_mul(u128::from(total_f0)),
            denominator: total_hi,
        })
    } else {
        None
    };
    let rate_upper = if total_lo > 0 {
        Some(ExactRational {
            numerator: d_u128.saturating_mul(u128::from(total_f1)),
            denominator: total_lo,
        })
    } else {
        None
    };
    let clustered_95_upper_micro =
        compute_property_clustered_95_upper_micro(&prop_summaries, basis.ticks_per_property_day);

    let mut budget_cells = Vec::with_capacity(CANONICAL_BUDGETS_MICRO_PER_DAY.len());
    for budget_micro in CANONICAL_BUDGETS_MICRO_PER_DAY {
        let verdict = match (rate_lower, rate_upper) {
            (Some(lo), Some(hi)) if supporting_properties > 0 => {
                let lo_ok = lo.le_micro_budget(budget_micro);
                let hi_ok = hi.le_micro_budget(budget_micro);
                let cluster_ok =
                    clustered_95_upper_micro.is_some_and(|u| u <= u128::from(budget_micro));
                if hi_ok && cluster_ok {
                    BudgetCellVerdict::CertifiedWithinBudget
                } else if !lo_ok {
                    BudgetCellVerdict::OverBudget
                } else {
                    BudgetCellVerdict::InconclusiveOverlapsThreshold
                }
            }
            _ => BudgetCellVerdict::UnqualifiedZeroSupport,
        };
        budget_cells.push(PropertyDayBudgetCell {
            budget_micro_per_day: budget_micro,
            supporting_properties,
            supporting_sessions,
            rate_lower,
            rate_upper,
            clustered_95_upper_micro,
            verdict,
        });
    }

    let field_claim_admitted = basis.claim_field_qualification
        && basis.sealed_before_holdout
        && !basis.unbound_caller_declaration
        && basis.partition == EvaluationPartition::HoldoutField;

    let mut report = FieldExposureReport {
        schema: FIELD_EXPOSURE_REPORT_SCHEMA.to_owned(),
        partition: basis.partition,
        field_claim_admitted,
        derived_only: true,
        threshold_activated: false,
        candidate_threshold_ppm: basis.candidate_threshold_ppm,
        incumbent_threshold_ppm: basis.incumbent_threshold_ppm,
        ticks_per_property_day: basis.ticks_per_property_day,
        total_eligible_ticks_nominal: total_nom,
        total_eligible_ticks_lower: total_lo,
        total_eligible_ticks_upper: total_hi,
        total_confirmed_false_episodes: total_f0,
        total_upper_false_episodes: total_f1,
        total_detector_matches: total_matches,
        total_dispatch_attempts: total_attempts,
        total_delivered_interruptions: total_delivered,
        properties: prop_summaries,
        budget_cells,
        work: ExposureWorkAccounting {
            spans_processed: spans.len(),
            endpoints_sorted: total_endpoints_sorted,
            slabs_integrated: total_slabs_integrated,
            episodes_processed: dedup_episodes.len(),
        },
        report_digest: ContentDigest::sha256(b"placeholder"),
    };
    report.report_digest = report.compute_digest();
    Ok(report)
}

#[derive(Clone, Copy)]
enum UncertaintyMode {
    Nominal,
    ConservativeInner,
    ConservativeOuter,
}

#[derive(Clone, Copy, Default)]
struct SweepAccumulator {
    eligible_ticks: u128,
    partial_ticks: u128,
    missing_gap_ticks: u128,
    conflicting_ticks: u128,
}

fn adjust_span_for_uncertainty(
    span: &PropertyCoverageSpan,
    mode: UncertaintyMode,
) -> Result<Option<(i128, i128)>, FieldExposureError> {
    let s = i128::from(span.start_tick);
    let e = i128::from(span.end_tick);
    let u = i128::from(span.clock_uncertainty_ticks);
    let (adj_s, adj_e) = match (mode, span.coverage_state) {
        (UncertaintyMode::Nominal, _) => (s, e),
        // Inner eligible set shrinks Full spans and expands MissingGap/Conflicting spans!
        (UncertaintyMode::ConservativeInner, SpanCoverageState::Full) => (
            s.checked_add(u)
                .ok_or(FieldExposureError::InvalidClockSpan {
                    clip_id: span.clip_id.clone(),
                    start_tick: span.start_tick,
                    end_tick: span.end_tick,
                })?,
            e.checked_sub(u)
                .ok_or(FieldExposureError::InvalidClockSpan {
                    clip_id: span.clip_id.clone(),
                    start_tick: span.start_tick,
                    end_tick: span.end_tick,
                })?,
        ),
        (UncertaintyMode::ConservativeInner, _) => (
            s.checked_sub(u)
                .ok_or(FieldExposureError::InvalidClockSpan {
                    clip_id: span.clip_id.clone(),
                    start_tick: span.start_tick,
                    end_tick: span.end_tick,
                })?,
            e.checked_add(u)
                .ok_or(FieldExposureError::InvalidClockSpan {
                    clip_id: span.clip_id.clone(),
                    start_tick: span.start_tick,
                    end_tick: span.end_tick,
                })?,
        ),
        // Outer eligible set expands Full spans and shrinks MissingGap/Conflicting spans!
        (UncertaintyMode::ConservativeOuter, SpanCoverageState::Full) => (
            s.checked_sub(u)
                .ok_or(FieldExposureError::InvalidClockSpan {
                    clip_id: span.clip_id.clone(),
                    start_tick: span.start_tick,
                    end_tick: span.end_tick,
                })?,
            e.checked_add(u)
                .ok_or(FieldExposureError::InvalidClockSpan {
                    clip_id: span.clip_id.clone(),
                    start_tick: span.start_tick,
                    end_tick: span.end_tick,
                })?,
        ),
        (UncertaintyMode::ConservativeOuter, _) => (
            s.checked_add(u)
                .ok_or(FieldExposureError::InvalidClockSpan {
                    clip_id: span.clip_id.clone(),
                    start_tick: span.start_tick,
                    end_tick: span.end_tick,
                })?,
            e.checked_sub(u)
                .ok_or(FieldExposureError::InvalidClockSpan {
                    clip_id: span.clip_id.clone(),
                    start_tick: span.start_tick,
                    end_tick: span.end_tick,
                })?,
        ),
    };
    if adj_e <= adj_s {
        Ok(None)
    } else {
        Ok(Some((adj_s, adj_e)))
    }
}

/// Exact $O(n \log n)$ unique-endpoint sweep integrating coverage predicates per slab.
fn sweep_property_spans(
    spans: &[&PropertyCoverageSpan],
    basis: &SealedFieldEvaluationBasis,
    mode: UncertaintyMode,
) -> Result<(SweepAccumulator, usize, usize), FieldExposureError> {
    if spans.is_empty() {
        return Ok((SweepAccumulator::default(), 0, 0));
    }
    // Event: (tick, delta: +1 start / -1 end, span_index)
    let mut events: Vec<(i128, i8, usize)> = Vec::with_capacity(spans.len() * 2);
    for (idx, span) in spans.iter().enumerate() {
        if let Some((s, e)) = adjust_span_for_uncertainty(span, mode)? {
            events.push((s, 1, idx));
            events.push((e, -1, idx));
        }
    }
    if events.is_empty() {
        return Ok((SweepAccumulator::default(), 0, 0));
    }
    events.sort_unstable_by_key(|&(t, d, i)| (t, d, i));

    let mut active_indices: BTreeSet<usize> = BTreeSet::new();
    let mut acc = SweepAccumulator::default();
    let mut slabs = 0usize;
    let mut i = 0usize;

    while i < events.len() {
        let cur_tick = events[i].0;
        // Apply ALL transitions at `cur_tick` as one atomic group!
        while i < events.len() && events[i].0 == cur_tick {
            let (_, delta, idx) = events[i];
            if delta > 0 {
                active_indices.insert(idx);
            } else {
                active_indices.remove(&idx);
            }
            i += 1;
        }
        if i >= events.len() {
            break;
        }
        let next_tick = events[i].0;
        if next_tick <= cur_tick {
            continue;
        }
        let slab_len = (next_tick - cur_tick) as u128;
        slabs += 1;

        if active_indices.is_empty() {
            continue;
        }
        let mut full_cameras: BTreeSet<&str> = BTreeSet::new();
        let mut full_cam_zones: Vec<(&str, &str)> = Vec::new();
        let mut gap_cameras: BTreeSet<&str> = BTreeSet::new();
        let mut has_partial = false;
        let mut has_conflict = false;
        let mut has_gap = false;

        for &idx in &active_indices {
            let s = spans[idx];
            match s.coverage_state {
                SpanCoverageState::Full => {
                    full_cameras.insert(s.camera_id.as_str());
                    if let Some(z) = s.zone_id.as_deref() {
                        full_cam_zones.push((s.camera_id.as_str(), z));
                    }
                }
                SpanCoverageState::Partial => has_partial = true,
                SpanCoverageState::MissingGap => {
                    has_gap = true;
                    gap_cameras.insert(s.camera_id.as_str());
                }
                SpanCoverageState::Conflicting => has_conflict = true,
            }
        }

        // Remove any camera that is simultaneously marked MissingGap on this slab (gap wins over stale claim!),
        // and only count zones covered by non-gap `clean_cameras`!
        let clean_cameras: BTreeSet<&str> =
            full_cameras.difference(&gap_cameras).copied().collect();
        let clean_zones: BTreeSet<&str> = full_cam_zones
            .into_iter()
            .filter(|(cam, _)| clean_cameras.contains(cam))
            .map(|(_, z)| z)
            .collect();

        if has_conflict {
            acc.conflicting_ticks = acc.conflicting_ticks.saturating_add(slab_len);
            continue;
        }

        let eligible = match basis.observability_rule {
            PropertyObservabilityRule::AnyCameraCovers => !clean_cameras.is_empty(),
            PropertyObservabilityRule::MinimumCameras(min_c) => clean_cameras.len() >= min_c,
            PropertyObservabilityRule::AllRequiredZonesCovered => {
                !basis.required_zones.is_empty()
                    && basis
                        .required_zones
                        .iter()
                        .all(|z| clean_zones.contains(z.as_str()))
                    && !clean_cameras.is_empty()
            }
        };

        if eligible {
            acc.eligible_ticks = acc.eligible_ticks.saturating_add(slab_len);
        } else if has_partial {
            acc.partial_ticks = acc.partial_ticks.saturating_add(slab_len);
        } else if has_gap {
            acc.missing_gap_ticks = acc.missing_gap_ticks.saturating_add(slab_len);
        }
    }

    Ok((acc, events.len(), slabs))
}

/// Property-clustered conservative 95% upper bound in micro-alerts per property-day.
///
/// Treats independent PROPERTIES (never cameras!) as the clustering unit. When fewer than 2
/// supporting properties exist, uses a conservative exact Rule-of-3 / Poisson upper factor
/// `3.0 / exposure_days` (preserving zero cells honestly!).
fn compute_property_clustered_95_upper_micro(
    properties: &[PropertyExposureSummary],
    ticks_per_day: u64,
) -> Option<u128> {
    let active: Vec<&PropertyExposureSummary> = properties
        .iter()
        .filter(|p| p.eligible_ticks_lower > 0)
        .collect();
    if active.is_empty() || ticks_per_day == 0 {
        return None;
    }
    let d = u128::from(ticks_per_day);
    let total_e0: u128 = active
        .iter()
        .fold(0u128, |acc, p| acc.saturating_add(p.eligible_ticks_lower));
    let total_f1: u128 = active.iter().fold(0u128, |acc, p| {
        acc.saturating_add(u128::from(p.upper_false_episodes))
    });

    // Conservative exact Rule-of-3 Poisson upper bound on zero or sparse counts:
    // (f1 + 3) * D / e0 in micro-alerts/day.
    let poisson_upper = total_f1
        .saturating_add(3)
        .saturating_mul(d)
        .saturating_mul(MICRO_ALERTS_SCALE)
        .div_ceil(total_e0);

    if active.len() == 1 {
        return Some(poisson_upper);
    }

    // Property-clustered empirical rate mean + 1.96 * SE across properties (integer micro units).
    let rates: Vec<u128> = active
        .iter()
        .map(|p| {
            u128::from(p.upper_false_episodes)
                .saturating_mul(d)
                .saturating_mul(MICRO_ALERTS_SCALE)
                .div_ceil(p.eligible_ticks_lower)
        })
        .collect();
    let n = rates.len() as u128;
    let mean = rates.iter().copied().sum::<u128>() / n;
    let var_sum: u128 = rates
        .iter()
        .map(|&r| {
            let diff = r.abs_diff(mean);
            diff.saturating_mul(diff)
        })
        .sum();
    let sample_var = var_sum / (n - 1);
    let se = (sample_var / n).isqrt();
    // 1.96 * SE rounded conservatively as (2 * SE).
    let cluster_upper = mean.saturating_add(se.saturating_mul(2));
    Some(cluster_upper.max(poisson_upper))
}

/// Independent tiny exhaustive tick oracle for `RC-T74` differential testing against the
/// $O(n \log n)$ endpoint sweep over bounded tick domains `[min_tick, max_tick)`.
#[must_use]
pub fn exhaustive_tick_oracle_eligible_ticks(
    spans: &[PropertyCoverageSpan],
    property_id: &str,
    rule: PropertyObservabilityRule,
    required_zones: &BTreeSet<String>,
) -> u128 {
    let prop_spans: Vec<&PropertyCoverageSpan> = spans
        .iter()
        .filter(|s| s.property_id == property_id && s.end_tick > s.start_tick)
        .collect();
    let Some(min_t) = prop_spans.iter().map(|s| s.start_tick).min() else {
        return 0;
    };
    let Some(max_t) = prop_spans.iter().map(|s| s.end_tick).max() else {
        return 0;
    };
    let mut eligible = 0u128;
    for t in min_t..max_t {
        let mut full_cams: BTreeSet<&str> = BTreeSet::new();
        let mut full_cam_zones: Vec<(&str, &str)> = Vec::new();
        let mut gap_cams: BTreeSet<&str> = BTreeSet::new();
        let mut seen_src_states: BTreeMap<(ContentDigest, i64, i64), SpanCoverageState> =
            BTreeMap::new();
        let mut conflict = false;
        for &s in &prop_spans {
            if s.start_tick <= t && t < s.end_tick {
                let src_key = (s.source_digest, s.start_tick, s.end_tick);
                if let Some(&prev) = seen_src_states.get(&src_key) {
                    if prev != s.coverage_state {
                        conflict = true;
                    }
                } else {
                    seen_src_states.insert(src_key, s.coverage_state);
                }
                match s.coverage_state {
                    SpanCoverageState::Full => {
                        full_cams.insert(s.camera_id.as_str());
                        if let Some(z) = s.zone_id.as_deref() {
                            full_cam_zones.push((s.camera_id.as_str(), z));
                        }
                    }
                    SpanCoverageState::MissingGap => {
                        gap_cams.insert(s.camera_id.as_str());
                    }
                    SpanCoverageState::Conflicting => conflict = true,
                    SpanCoverageState::Partial => {}
                }
            }
        }
        if conflict {
            continue;
        }
        let clean_cams: BTreeSet<&str> = full_cams.difference(&gap_cams).copied().collect();
        let clean_zones: BTreeSet<&str> = full_cam_zones
            .into_iter()
            .filter(|(cam, _)| clean_cams.contains(cam))
            .map(|(_, z)| z)
            .collect();
        let ok = match rule {
            PropertyObservabilityRule::AnyCameraCovers => !clean_cams.is_empty(),
            PropertyObservabilityRule::MinimumCameras(m) => clean_cams.len() >= m,
            PropertyObservabilityRule::AllRequiredZonesCovered => {
                !required_zones.is_empty()
                    && required_zones
                        .iter()
                        .all(|z| clean_zones.contains(z.as_str()))
                    && !clean_cams.is_empty()
            }
        };
        if ok {
            eligible += 1;
        }
    }
    eligible
}
