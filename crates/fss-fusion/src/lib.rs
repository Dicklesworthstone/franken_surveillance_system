#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Deterministic calibrated sequential evidence fusion (`fss-fusion`, plan §16.10, §17.5–17.8).
//!
//! The reference fusion layer answers one question about one event hypothesis — what should
//! happen next given the evidence so far — without ever turning an uncalibrated score, a
//! duplicated observation, or a coverage gap into belief:
//!
//! * **Exact belief.** Every calibrated observation carries a log-likelihood-ratio *interval* in
//!   integer millibans (thousandths of a ban, `log10` odds) from its calibration generation; the
//!   prior is an interval too. Posterior log-odds are exact integer interval sums. No float,
//!   transcendental function or rounding ever reaches a decision; the probability interval
//!   attached for display is outward-rounded from literal tables ([`probability`]).
//! * **No double counting (common cause).** Observations that share *any* declared failure
//!   domain — sensor, clock, model family, preprocessing, network, power, annotator — form one
//!   dependency cluster, whose likelihood interval is the hull of its members': redundant copies
//!   count once and, because the hull's lower bound never exceeds any member's, dependent evidence
//!   can never raise the robust lower bound. Two sizes of one model on one camera are one cluster.
//!   The producing sensor is always added as a common cause, even when the caller omits its
//!   domain label. Other common causes still require complete caller declarations; disjoint
//!   names alone are not measured qualification of verifier independence.
//! * **Missing data is not evidence.** Not-observable, redacted and stale observations and
//!   uncalibrated scores are listed with their reasons and contribute nothing. A coverage gap
//!   never lets a low posterior become a rejection. Rejection also requires at least one usable
//!   calibrated cluster and no missing or uncalibrated observations.
//! * **Sequential decision.** The decision is one of the plan's seven outcomes (alert, alert
//!   with degraded coverage, single-domain unconfirmed alert under a registered urgent
//!   exception, bounded wait for imminent independent corroboration, request a better
//!   observation, ask the operator, retain silently, reject) or an explicit indeterminate hold.
//!   Every wait has a deadline and a value bound; the alert threshold rises with the number of
//!   looks at the same hypothesis (optional-stopping correction).
//! * **Score calibration.** [`calibration`] turns labelled outcomes (an event-level
//!   evaluation's true and false positives) into per-score-bin likelihood intervals with exact
//!   integer Wilson bounds, so a detector score reaches fusion only through a measured,
//!   digest-bound calibration generation.
//! * **Counterfactual explanation.** The answer recomputes the decision with each dependency
//!   cluster removed and states the exact additional independent support that would alert and
//!   the reduction that would retain.
//!
//! Nothing here reads a clock, the filesystem or the network; the caller supplies `now`. A
//! decision is derived cognition: it grants no effect authority.

pub mod ablation;
/// Underflow-safe log-space betting e-processes, BOCPD shift guard, and `INV-055` cascade honesty (`RC-95`).
pub mod betting_eprocess;
pub mod calibration;
pub mod conformal;
pub mod eprocess;
pub mod independence;
pub mod mondrian;
pub mod observer_bridge;
pub mod off_policy;
pub mod probability;
/// Tropical Min-Plus network calculus latency algebra and `SLO-DETECT-001` burst guard (`A9`, `RC-95`).
pub mod tropical_latency;
pub mod unique_source;

mod decide;
mod log_table;
mod model;

pub use ablation::{
    AblationTarget, AblationWork, FUSION_ABLATION_DOMAIN, FUSION_ABLATION_IMPLEMENTATION,
    FUSION_ABLATION_SCHEMA, FusionAblation, MAX_ABLATION_TARGETS, ablate,
};
pub use calibration::{ScoreBin, ScoreCalibration};
pub use conformal::{
    ConformalPValue, ConformalVerdict, MAX_CONFORMAL_SAMPLES, PPM_SCALE, SPLIT_CONFORMAL_DOMAIN,
    SplitConformalCalibrator, confidence_to_nonconformity_ppm, minimum_calibration_samples,
};
pub use decide::fuse;
pub use eprocess::{
    EPROCESS_RESET_DOMAIN, EPROCESS_STATE_DOMAIN, EPROCESS_STEP_DOMAIN, EPROCESS_SUPPORT_DOMAIN,
    EPROCESS_TRANSCRIPT_DOMAIN, EPROCESS_TRANSCRIPT_SCHEMA, EProcessConfig, EProcessStepInput,
    EProcessStepOutcome, EProcessTranscript, RegimeResetReason, SequentialEProcess,
    ville_false_alarm_bound_ppm,
};
pub use independence::{
    INDEPENDENCE_PPM_SCALE, IndependenceClass, IndependenceError, IndependencePolicy,
    MAX_INDEPENDENCE_SLICES, MAX_INVALIDATORS, SealedJointErrorEvidence, SliceEvaluationSummary,
    SliceFailureRecord, VerifierIndependenceAssessment, VerifierLineage,
    assess_verifier_independence,
};
pub use model::{
    Calibration, Cluster, ClusterDirection, Counterfactual, Coverage, Decision, EvidenceItem,
    FusionError, FusionOutcome, FusionPolicy, FusionQuery, LlrInterval, MAX_ABS_LLR,
    MAX_DOMAINS_PER_ITEM, MAX_EVIDENCE, MAX_OPPORTUNITIES, MAX_PROBES, Observability, Opportunity,
    Probe, Reason, Severity,
};
pub use mondrian::{
    AFF_RECALIBRATE_SLICE, CalibrationFoldSource, ERR_CROSS_GENERATION_MIXING,
    ERR_EVAL_LEAKAGE_DETECTED, HeldoutIdentityManifest, IlluminationRegime,
    LabeledCalibrationSample, MONDRIAN_CONFORMAL_TAG, MondrianConformalCalibrator,
    MondrianConformalVerdict, MondrianError, MondrianSliceKey, RegimeShiftSignal,
    SliceCoverageReport, WeatherRegime,
};
pub use off_policy::{
    ActivatedPolicyToken, ERR_CONFORMAL_REGIME_FROZEN, ERR_INV074_SILENT_PROMOTION_REFUSED,
    HumanApprovalSignature, LoggedDecisionRecord, OffPolicyError, OffPolicyShadowEstimate,
    PolicyPromotionGate, StreamingThreatEProcess, evaluate_off_policy_shadow,
};
pub use unique_source::{
    MAX_UNIQUE_SOURCE_CHECKPOINT_BYTES, MAX_UNIQUE_SOURCES, SourceAdmission, SourceDisposition,
    UNIQUE_SOURCE_CHECKPOINT_MAGIC, UNIQUE_SOURCE_CHECKPOINT_VERSION,
    UNIQUE_SOURCE_INVENTORY_DOMAIN, UNIQUE_SOURCE_ITEM_DOMAIN, UNIQUE_SOURCE_STEP_DOMAIN,
    UNIQUE_SOURCE_STEP_SCHEMA, UniqueSourceCheckpoint, UniqueSourceCheckpointError,
    UniqueSourceEProcess, UniqueSourceError, UniqueSourceStepOutcome,
};

/// Fusion query digest domain (`SCHEMA-DOMAIN-FUSION-QUERY-001`).
pub const FUSION_QUERY_DOMAIN: &str = "fss.fusion.query.v1";
/// Fusion decision digest domain (`SCHEMA-DOMAIN-FUSION-DECISION-001`).
pub const FUSION_DECISION_DOMAIN: &str = "fss.fusion.decision.v1";
/// Implementation generation of the reference fusion rule.
pub const IMPLEMENTATION_ID: &str = "fss-fusion:reference:hull-cluster-interval-sum:sequential-v2";
