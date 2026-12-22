#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Verifier independence qualification and shared model failure-domain decomposition
//! (`MODEL-INDEPENDENCE-001`, `fss-x4a.16.10`).
//!
//! Disjoint verifier names alone never establish independent corroboration. Two sizes or prompts
//! of one model family, two cameras sharing one PoE switch or clock, an unmeasured pair, a
//! regime-drifted calibration, or a verifier with missing lineage all fail closed into shared
//! dependency domains when projected into [`crate::fuse`].
//!
//! Every assessment is pure derived cognition (`grants_effect_authority == false`) with exact
//! integer parts-per-million (`ppm`) accounting — zero floats, zero I/O, zero unsafe code.

use std::collections::BTreeSet;
use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest};

use crate::model::{MAX_TEXT, valid_text};

/// Parts-per-million denominator (`1_000_000 == 100%`).
pub const INDEPENDENCE_PPM_SCALE: u64 = 1_000_000;
/// Maximum sealed evaluation slices admitted in one independence measurement.
pub const MAX_INDEPENDENCE_SLICES: usize = 64;
/// Maximum invalidator records emitted per assessment.
pub const MAX_INVALIDATORS: usize = 32;

/// Typed refusal emitted when verifier lineage, policy, or slice measurements violate contract.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IndependenceError {
    /// A text field, count, or invariant violated its bounded contract.
    InvalidInput(String),
    /// Evaluation budget or slice count ceiling exceeded.
    LimitExceeded(&'static str),
    /// Cooperative cancellation flag was observed before completing assessment.
    Cancelled,
}

impl IndependenceError {
    /// Stable registered error identity.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR-FUSION-INPUT-INVALID-001",
            Self::LimitExceeded(_) => "ERR-FUSION-NUMERIC-OVERFLOW-001",
            Self::Cancelled => "ERR-FUSION-INPUT-INVALID-001",
        }
    }
}

impl fmt::Display for IndependenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid independence input: {msg}"),
            Self::LimitExceeded(what) => write!(f, "independence limit exceeded: {what}"),
            Self::Cancelled => write!(f, "verifier independence assessment cancelled"),
        }
    }
}

impl std::error::Error for IndependenceError {}

fn check_opt_text(value: &Option<String>, field: &str) -> Result<(), IndependenceError> {
    if let Some(s) = value
        && !valid_text(s)
    {
        return Err(IndependenceError::InvalidInput(format!(
            "{field} must be non-empty, <= {MAX_TEXT} bytes, and control-free"
        )));
    }
    Ok(())
}

/// Complete causal failure-domain lineage declared for one candidate verifier or modality.
///
/// Any `None` axis is treated fail-closed as missing lineage (`UnknownLineageUnconfirmed`) and
/// cannot contribute independent corroboration weight.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifierLineage {
    /// Stable verifier identifier (e.g., `verifier:yolox-nano:v1`, `verifier:geom-triangulate:v1`).
    pub verifier_id: String,
    /// Training dataset / corpus lineage (None for missing provenance; `"deterministic-physics"` for pure geometry).
    pub training_data_lineage: Option<String>,
    /// Checkpoint / model family root (two sizes or prompts of one VLM share this identifier).
    pub checkpoint_family: Option<String>,
    /// Model architecture or algorithmic family (e.g., `cspdarknet`, `depthwise-separable`, `epipolar-geometry`).
    pub architecture_family: Option<String>,
    /// Exact preprocessing program identity (`MODEL-INV-002`).
    pub preprocessing_program: Option<String>,
    /// Physical or derived modality (e.g., `rgb-vision`, `geometry-3d`, `contact-sensor`, `thermal-ir`).
    pub modality: Option<String>,
    /// Producing sensor identity.
    pub sensor_id: Option<String>,
    /// Shared infrastructure domain (PoE switch, LAN segment, NTP clock source).
    pub clock_network_domain: Option<String>,
    /// Calibration certificate generation governing the verifier's LLR intervals.
    pub calibration_generation: Option<String>,
    /// Deployment regime generation under which this verifier was calibrated.
    pub regime_generation: Option<String>,
}

impl VerifierLineage {
    /// Validates every present text field against control-character and byte-length bounds.
    ///
    /// # Errors
    ///
    /// Returns [`IndependenceError::InvalidInput`] if `verifier_id` or any `Some(_)` axis is invalid.
    pub fn validate(&self) -> Result<(), IndependenceError> {
        if !valid_text(&self.verifier_id) {
            return Err(IndependenceError::InvalidInput(
                "verifier_id must be non-empty, bounded, and control-free".to_owned(),
            ));
        }
        check_opt_text(&self.training_data_lineage, "training_data_lineage")?;
        check_opt_text(&self.checkpoint_family, "checkpoint_family")?;
        check_opt_text(&self.architecture_family, "architecture_family")?;
        check_opt_text(&self.preprocessing_program, "preprocessing_program")?;
        check_opt_text(&self.modality, "modality")?;
        check_opt_text(&self.sensor_id, "sensor_id")?;
        check_opt_text(&self.clock_network_domain, "clock_network_domain")?;
        check_opt_text(&self.calibration_generation, "calibration_generation")?;
        check_opt_text(&self.regime_generation, "regime_generation")?;
        Ok(())
    }

    /// Lists every lineage axis that is absent (`None`).
    #[must_use]
    pub fn missing_axes(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.training_data_lineage.is_none() {
            missing.push("training_data_lineage");
        }
        if self.checkpoint_family.is_none() {
            missing.push("checkpoint_family");
        }
        if self.architecture_family.is_none() {
            missing.push("architecture_family");
        }
        if self.preprocessing_program.is_none() {
            missing.push("preprocessing_program");
        }
        if self.modality.is_none() {
            missing.push("modality");
        }
        if self.sensor_id.is_none() {
            missing.push("sensor_id");
        }
        if self.clock_network_domain.is_none() {
            missing.push("clock_network_domain");
        }
        if self.calibration_generation.is_none() {
            missing.push("calibration_generation");
        }
        if self.regime_generation.is_none() {
            missing.push("regime_generation");
        }
        missing
    }

    fn encode(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.verifier_id);
        for opt in [
            &self.training_data_lineage,
            &self.checkpoint_family,
            &self.architecture_family,
            &self.preprocessing_program,
            &self.modality,
            &self.sensor_id,
            &self.clock_network_domain,
            &self.calibration_generation,
            &self.regime_generation,
        ] {
            enc.bool(opt.is_some());
            if let Some(s) = opt {
                enc.text(s);
            }
        }
    }
}

/// One sealed evaluation slice recording marginal and joint error counts for a pair of verifiers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SliceFailureRecord {
    /// Adversarial or operational tactic (e.g., `night_glare`, `camouflage_slow`, `occlusion_partial`).
    pub tactic: String,
    /// Observability slice (e.g., `day_clear`, `night_ir`, `rain_low_snr`).
    pub observability_slice: String,
    /// Total labelled evaluation trials in this slice (must be `>= 1`).
    pub total_trials: u64,
    /// Marginal errors committed by verifier A (`<= total_trials`).
    pub verifier_a_errors: u64,
    /// Marginal errors committed by verifier B (`<= total_trials`).
    pub verifier_b_errors: u64,
    /// Joint errors committed simultaneously by BOTH A and B (`<= min(a_errors, b_errors)`).
    pub joint_errors: u64,
}

impl SliceFailureRecord {
    /// Validates counts and text fields.
    ///
    /// # Errors
    ///
    /// Returns [`IndependenceError::InvalidInput`] on empty text, zero trials, or impossible counts.
    pub fn validate(&self) -> Result<(), IndependenceError> {
        if !valid_text(&self.tactic) || !valid_text(&self.observability_slice) {
            return Err(IndependenceError::InvalidInput(
                "tactic and observability_slice must be non-empty and bounded".to_owned(),
            ));
        }
        if self.total_trials == 0 {
            return Err(IndependenceError::InvalidInput(
                "total_trials must be >= 1".to_owned(),
            ));
        }
        if self.verifier_a_errors > self.total_trials || self.verifier_b_errors > self.total_trials
        {
            return Err(IndependenceError::InvalidInput(
                "marginal error count exceeds total_trials".to_owned(),
            ));
        }
        if self.joint_errors > self.verifier_a_errors.min(self.verifier_b_errors) {
            return Err(IndependenceError::InvalidInput(
                "joint_errors cannot exceed min(verifier_a_errors, verifier_b_errors)".to_owned(),
            ));
        }
        Ok(())
    }

    /// Exact integer marginal error rate for verifier A in parts-per-million (rounded up conservatively).
    #[must_use]
    pub fn marginal_a_ppm(&self) -> u64 {
        ceil_ppm(self.verifier_a_errors, self.total_trials)
    }

    /// Exact integer marginal error rate for verifier B in parts-per-million (rounded up conservatively).
    #[must_use]
    pub fn marginal_b_ppm(&self) -> u64 {
        ceil_ppm(self.verifier_b_errors, self.total_trials)
    }

    /// Exact integer observed joint error rate in parts-per-million (rounded up conservatively).
    #[must_use]
    pub fn observed_joint_ppm(&self) -> u64 {
        ceil_ppm(self.joint_errors, self.total_trials)
    }

    /// Expected independent joint error rate `floor((p_a * p_b) / 1_000_000)` in ppm.
    #[must_use]
    pub fn expected_independent_joint_ppm(&self) -> u64 {
        let prod = u128::from(self.marginal_a_ppm()) * u128::from(self.marginal_b_ppm());
        u64::try_from(prod / u128::from(INDEPENDENCE_PPM_SCALE)).unwrap_or(INDEPENDENCE_PPM_SCALE)
    }

    /// Excess joint error above the independent product (`observed_joint_ppm.saturating_sub(expected)`).
    #[must_use]
    pub fn excess_correlation_ppm(&self) -> u64 {
        self.observed_joint_ppm()
            .saturating_sub(self.expected_independent_joint_ppm())
    }
}

fn ceil_ppm(numerator: u64, denominator: u64) -> u64 {
    if denominator == 0 {
        return INDEPENDENCE_PPM_SCALE;
    }
    let num = u128::from(numerator) * u128::from(INDEPENDENCE_PPM_SCALE);
    let den = u128::from(denominator);
    let q = num.div_ceil(den);
    u64::try_from(q).unwrap_or(INDEPENDENCE_PPM_SCALE)
}

/// Sealed evaluation evidence measuring marginal and joint failures across tactics & slices.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedJointErrorEvidence {
    /// Digest pinning the sealed evaluation corpus and ground-truth labels.
    pub corpus_digest: ContentDigest,
    /// Deployment regime generation under which the evaluation was executed.
    pub regime_generation: String,
    /// Per-tactic and per-observability-slice marginal/joint counts.
    pub slices: Vec<SliceFailureRecord>,
}

/// Policy thresholds governing when a pair of verifiers qualifies as `MeasuredIndependent`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndependencePolicy {
    /// Policy generation identity.
    pub policy_generation: String,
    /// Active deployment regime generation; mismatch triggers regime-drift invalidation.
    pub active_regime_generation: String,
    /// Minimum total trials required across each evaluated slice.
    pub min_trials_per_slice: u64,
    /// Maximum allowed excess joint error above independent product (`ppm`) in any slice.
    pub max_excess_correlation_ppm: u64,
    /// Maximum allowed absolute observed joint error rate (`ppm`) in any slice.
    pub max_observed_joint_error_ppm: u64,
}

impl IndependencePolicy {
    /// Validates policy bounds.
    ///
    /// # Errors
    ///
    /// Returns [`IndependenceError::InvalidInput`] on invalid text or zero trial floor.
    pub fn validate(&self) -> Result<(), IndependenceError> {
        if !valid_text(&self.policy_generation) || !valid_text(&self.active_regime_generation) {
            return Err(IndependenceError::InvalidInput(
                "policy_generation and active_regime_generation must be non-empty and bounded"
                    .to_owned(),
            ));
        }
        if self.min_trials_per_slice == 0 {
            return Err(IndependenceError::InvalidInput(
                "min_trials_per_slice must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Policy-registered verifier independence class (`MODEL-INDEPENDENCE-001`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndependenceClass {
    /// Disjoint across all declared causal axes AND backed by sealed marginal/joint error
    /// measurements within policy correlation bounds for the active regime.
    MeasuredIndependent,
    /// Disjoint across declared causal axes, but lacking sufficient sealed joint-error proof
    /// (disjoint names alone are NEVER treated as measured independence).
    DisjointUnmeasured,
    /// Verifiers share model family, training data, architecture, or preprocessing lineage
    /// (e.g., two sizes or prompts of the same VLM or detector).
    CorrelatedModelOrPreprocess,
    /// Verifiers share physical sensor, clock, or network failure domain
    /// (e.g., two cameras on one PoE switch or NTP source).
    SharedSensorOrInfrastructure,
    /// Sealed measurement revealed excess joint failure correlation above policy bounds.
    EmpiricallyCorrelated,
    /// One or more required lineage axes are missing or calibration/evaluation regime drifted.
    UnknownLineageOrRegimeDrift,
}

impl IndependenceClass {
    /// Returns `true` ONLY for [`Self::MeasuredIndependent`].
    #[must_use]
    pub const fn admits_independent_corroboration(self) -> bool {
        matches!(self, Self::MeasuredIndependent)
    }

    /// Stable machine-readable class token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MeasuredIndependent => "measured_independent",
            Self::DisjointUnmeasured => "disjoint_unmeasured",
            Self::CorrelatedModelOrPreprocess => "correlated_model_or_preprocess",
            Self::SharedSensorOrInfrastructure => "shared_sensor_or_infrastructure",
            Self::EmpiricallyCorrelated => "empirically_correlated",
            Self::UnknownLineageOrRegimeDrift => "unknown_lineage_or_regime_drift",
        }
    }
}

/// Summary of one evaluated slice inside a [`VerifierIndependenceAssessment`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SliceEvaluationSummary {
    /// Tactic identifier.
    pub tactic: String,
    /// Observability slice identifier.
    pub observability_slice: String,
    /// Trial count.
    pub total_trials: u64,
    /// Marginal error rate of verifier A (ppm).
    pub marginal_a_ppm: u64,
    /// Marginal error rate of verifier B (ppm).
    pub marginal_b_ppm: u64,
    /// Observed joint error rate (ppm).
    pub observed_joint_ppm: u64,
    /// Expected independent joint error rate (ppm).
    pub expected_independent_joint_ppm: u64,
    /// Excess correlation above independent product (ppm).
    pub excess_correlation_ppm: u64,
    /// Whether this slice met all policy sample-size and correlation bounds.
    pub slice_passed: bool,
}

/// Immutable assessment proving why two verifiers are independent or share failure domains.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifierIndependenceAssessment {
    /// Verifier A identifier.
    pub verifier_a: String,
    /// Verifier B identifier.
    pub verifier_b: String,
    /// Policy generation applied.
    pub policy_generation: String,
    /// Active deployment regime checked.
    pub active_regime_generation: String,
    /// Resulting independence class.
    pub class: IndependenceClass,
    /// Shared failure domains detected across A and B (empty only when disjoint + complete).
    pub shared_domains: BTreeSet<String>,
    /// Failure domains injected into BOTH verifiers when projecting into [`crate::fuse`]
    /// so correlated, unmeasured, or unknown-lineage pairs collapse into one cluster.
    pub coupling_domains_for_fusion: BTreeSet<String>,
    /// Conditional-independence assumptions that must continue to hold.
    pub assumptions: Vec<String>,
    /// Concrete invalidators that downgrade or revoke independence.
    pub invalidators: Vec<String>,
    /// Per-slice marginal/joint evaluation measurements (empty when unmeasured).
    pub slice_summaries: Vec<SliceEvaluationSummary>,
    /// Derived cognition invariant: verifier independence NEVER grants effect authority.
    pub grants_effect_authority: bool,
    /// Canonical SHA-256 digest over the complete assessment.
    pub assessment_digest: ContentDigest,
}

/// Evaluates verifier independence for a pair `(a, b)` under `policy` and optional sealed
/// `measurement`, checking cooperative `cancelled` at entry and per-slice boundaries.
///
/// # Errors
///
/// Returns [`IndependenceError`] on malformed inputs, slice limit overflow, or cancellation.
pub fn assess_verifier_independence(
    a: &VerifierLineage,
    b: &VerifierLineage,
    policy: &IndependencePolicy,
    measurement: Option<&SealedJointErrorEvidence>,
    cancelled: &dyn Fn() -> bool,
) -> Result<VerifierIndependenceAssessment, IndependenceError> {
    if cancelled() {
        return Err(IndependenceError::Cancelled);
    }
    a.validate()?;
    b.validate()?;
    policy.validate()?;

    let mut shared_domains = BTreeSet::new();
    let mut invalidators = Vec::new();
    let mut missing_or_drift = false;
    let mut shared_model_or_preprocess = false;
    let mut shared_infra = false;

    // 1. Fail-closed missing lineage check.
    for axis in a.missing_axes() {
        missing_or_drift = true;
        shared_domains.insert(format!("unknown_lineage:{axis}"));
        push_bounded(
            &mut invalidators,
            format!("missing_lineage:{}:{axis}", a.verifier_id),
        );
    }
    for axis in b.missing_axes() {
        missing_or_drift = true;
        shared_domains.insert(format!("unknown_lineage:{axis}"));
        push_bounded(
            &mut invalidators,
            format!("missing_lineage:{}:{axis}", b.verifier_id),
        );
    }

    // 2. Active deployment regime drift check.
    if a.regime_generation.as_deref() != Some(policy.active_regime_generation.as_str()) {
        missing_or_drift = true;
        shared_domains.insert(format!("regime_drift:{}", policy.active_regime_generation));
        push_bounded(
            &mut invalidators,
            format!("regime_drift:{}", a.verifier_id),
        );
    }
    if b.regime_generation.as_deref() != Some(policy.active_regime_generation.as_str()) {
        missing_or_drift = true;
        shared_domains.insert(format!("regime_drift:{}", policy.active_regime_generation));
        push_bounded(
            &mut invalidators,
            format!("regime_drift:{}", b.verifier_id),
        );
    }

    // 3. Shared model / training / architecture / preprocessing axes.
    if let (Some(x), Some(y)) = (&a.checkpoint_family, &b.checkpoint_family)
        && x == y
    {
        shared_model_or_preprocess = true;
        shared_domains.insert(format!("checkpoint_family:{x}"));
        push_bounded(&mut invalidators, format!("shared_checkpoint_family:{x}"));
    }
    if let (Some(x), Some(y)) = (&a.training_data_lineage, &b.training_data_lineage)
        && x == y
    {
        shared_model_or_preprocess = true;
        shared_domains.insert(format!("training_data:{x}"));
        push_bounded(&mut invalidators, format!("shared_training_data:{x}"));
    }
    if let (Some(x), Some(y)) = (&a.architecture_family, &b.architecture_family)
        && x == y
    {
        shared_model_or_preprocess = true;
        shared_domains.insert(format!("architecture:{x}"));
        push_bounded(&mut invalidators, format!("shared_architecture:{x}"));
    }
    if let (Some(x), Some(y)) = (&a.preprocessing_program, &b.preprocessing_program)
        && x == y
    {
        shared_model_or_preprocess = true;
        shared_domains.insert(format!("preprocess:{x}"));
        push_bounded(&mut invalidators, format!("shared_preprocess:{x}"));
    }

    // 4. Shared physical sensor or network/clock infrastructure.
    if let (Some(x), Some(y)) = (&a.sensor_id, &b.sensor_id)
        && x == y
    {
        shared_infra = true;
        shared_domains.insert(format!("sensor:{x}"));
        push_bounded(&mut invalidators, format!("shared_sensor:{x}"));
    }
    if let (Some(x), Some(y)) = (&a.clock_network_domain, &b.clock_network_domain)
        && x == y
    {
        shared_infra = true;
        shared_domains.insert(format!("clock_network:{x}"));
        push_bounded(&mut invalidators, format!("shared_clock_network:{x}"));
    }

    // 5. Evaluate sealed marginal/joint failure-rate evidence across tactics & slices.
    let mut slice_summaries = Vec::new();
    let mut empirically_correlated = false;
    let mut measurement_sufficient = false;
    if let Some(ev) = measurement {
        if !valid_text(&ev.regime_generation) {
            return Err(IndependenceError::InvalidInput(
                "measurement.regime_generation must be non-empty and bounded".to_owned(),
            ));
        }
        if ev.slices.len() > MAX_INDEPENDENCE_SLICES {
            return Err(IndependenceError::LimitExceeded("MAX_INDEPENDENCE_SLICES"));
        }
        if ev.regime_generation != policy.active_regime_generation {
            missing_or_drift = true;
            shared_domains.insert(format!(
                "measurement_regime_drift:{}",
                policy.active_regime_generation
            ));
            push_bounded(
                &mut invalidators,
                format!("measurement_regime_mismatch:{}", ev.regime_generation),
            );
        }
        if !ev.slices.is_empty() {
            let mut all_slices_ok = true;
            for slice in &ev.slices {
                if cancelled() {
                    return Err(IndependenceError::Cancelled);
                }
                slice.validate()?;
                let marginal_a_ppm = slice.marginal_a_ppm();
                let marginal_b_ppm = slice.marginal_b_ppm();
                let observed_joint_ppm = slice.observed_joint_ppm();
                let expected_independent_joint_ppm = slice.expected_independent_joint_ppm();
                let excess_correlation_ppm = slice.excess_correlation_ppm();

                let enough_trials = slice.total_trials >= policy.min_trials_per_slice;
                let within_excess = excess_correlation_ppm <= policy.max_excess_correlation_ppm;
                let within_joint = observed_joint_ppm <= policy.max_observed_joint_error_ppm;
                let slice_passed = enough_trials && within_excess && within_joint;
                if !enough_trials {
                    all_slices_ok = false;
                    push_bounded(
                        &mut invalidators,
                        format!(
                            "insufficient_trials:{}:{}",
                            slice.tactic, slice.observability_slice
                        ),
                    );
                }
                if !within_excess || !within_joint {
                    all_slices_ok = false;
                    empirically_correlated = true;
                    shared_domains.insert(format!(
                        "empirical_joint_failure:{}:{}",
                        slice.tactic, slice.observability_slice
                    ));
                    push_bounded(
                        &mut invalidators,
                        format!(
                            "excess_joint_correlation:{}:{}:excess_ppm={excess_correlation_ppm}",
                            slice.tactic, slice.observability_slice
                        ),
                    );
                }
                slice_summaries.push(SliceEvaluationSummary {
                    tactic: slice.tactic.clone(),
                    observability_slice: slice.observability_slice.clone(),
                    total_trials: slice.total_trials,
                    marginal_a_ppm,
                    marginal_b_ppm,
                    observed_joint_ppm,
                    expected_independent_joint_ppm,
                    excess_correlation_ppm,
                    slice_passed,
                });
            }
            measurement_sufficient = all_slices_ok;
        }
    }

    // 6. Strict fail-closed independence classification (precedence order).
    let class = if missing_or_drift {
        IndependenceClass::UnknownLineageOrRegimeDrift
    } else if shared_model_or_preprocess {
        IndependenceClass::CorrelatedModelOrPreprocess
    } else if shared_infra {
        IndependenceClass::SharedSensorOrInfrastructure
    } else if empirically_correlated {
        IndependenceClass::EmpiricallyCorrelated
    } else if measurement_sufficient {
        IndependenceClass::MeasuredIndependent
    } else {
        IndependenceClass::DisjointUnmeasured
    };

    // 7. Project coupling failure domains into `fss_fusion::fuse()`.
    // Any class other than `MeasuredIndependent` injects at least one explicit coupling domain
    // so `fuse()` collapses the pair into ONE dependency cluster (preventing false corroboration).
    let mut coupling_domains_for_fusion = shared_domains.clone();
    if !class.admits_independent_corroboration() && coupling_domains_for_fusion.is_empty() {
        let pair_tag = canonical_pair_tag(&a.verifier_id, &b.verifier_id);
        coupling_domains_for_fusion.insert(format!("unqualified_pair:{}:{pair_tag}", class.as_str()));
        push_bounded(
            &mut invalidators,
            format!("missing_sealed_joint_measurement:{pair_tag}"),
        );
    }

    let assumptions = vec![
        format!("active_regime={}", policy.active_regime_generation),
        "conditional_independence_requires_disjoint_lineage_and_sealed_slice_bounds".to_owned(),
        "corroboration_never_grants_effect_authority".to_owned(),
    ];

    let mut enc = CanonicalEncoder::new();
    enc.text("MODEL-INDEPENDENCE-001");
    a.encode(&mut enc);
    b.encode(&mut enc);
    enc.text(&policy.policy_generation);
    enc.text(&policy.active_regime_generation);
    enc.text(class.as_str());
    enc.u64(coupling_domains_for_fusion.len() as u64);
    for d in &coupling_domains_for_fusion {
        enc.text(d);
    }
    enc.u64(slice_summaries.len() as u64);
    for s in &slice_summaries {
        enc.text(&s.tactic);
        enc.text(&s.observability_slice);
        enc.u64(s.total_trials);
        enc.u64(s.observed_joint_ppm);
        enc.u64(s.excess_correlation_ppm);
        enc.bool(s.slice_passed);
    }
    let assessment_digest = ContentDigest::sha256(&enc.finish());

    Ok(VerifierIndependenceAssessment {
        verifier_a: a.verifier_id.clone(),
        verifier_b: b.verifier_id.clone(),
        policy_generation: policy.policy_generation.clone(),
        active_regime_generation: policy.active_regime_generation.clone(),
        class,
        shared_domains,
        coupling_domains_for_fusion,
        assumptions,
        invalidators,
        slice_summaries,
        grants_effect_authority: false,
        assessment_digest,
    })
}

fn canonical_pair_tag(a: &str, b: &str) -> String {
    if a <= b {
        format!("{a}+{b}")
    } else {
        format!("{b}+{a}")
    }
}

fn push_bounded(target: &mut Vec<String>, item: String) {
    if target.len() < MAX_INVALIDATORS {
        target.push(item);
    }
}
