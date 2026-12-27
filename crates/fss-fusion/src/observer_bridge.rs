#![forbid(unsafe_code)]
//! Pure, float-free deterministic bridge between semantic observers (`fss-core::semantic_observer`)
//! and calibrated sequential evidence fusion (`fss-fusion`, `SSO-09`).
//!
//! Semantic plane: `"cognition"`. Zero I/O, zero clocks, zero `serde` (`DEP-AUD-023` /
//! `ADR-0015`), and zero floating-point operations anywhere in decisions or canonical encoding.
//!
//! This module implements six tightly scoped contracts:
//!
//! 1. **Compact 9-axis calibration manifests** ([`ObserverCalibrationManifest`], domain
//!    `fss.observer.calibration_manifest.v1`) yielding exact 43-byte
//!    `obs_cal:v1:<32 lowercase hex>` keys (`<= MAX_CALIBRATION_GENERATION_LEN = 184`), rejecting
//!    unpinned aliases (`"latest"`, `*-latest`, `*-preview`) and emitting
//!    [`ObserverModelDriftDetected`] with automatic demotion to [`Calibration::Uncalibrated`] on
//!    any `resolved_model` swap.
//! 2. **Exact integer `HypothesisTargetProjection` mapping** ([`project_answer`],
//!    [`project_number_affine_ppm`], [`calibrate_score_bracket`], [`project_answer_to_evidence`])
//!    with outward rounding brackets, zero-count Wilson cliff demotion
//!    ([`is_sparse_or_cliff_bin`]), `LlrInterval::hull` across intersecting bins,
//!    `Abstained -> Observability::Observed + Calibration::Uncalibrated` (`KSTATE-003` `"unknown"`,
//!    blocking [`crate::Decision::Reject`]), and `Number.value_milli == None -> KSTATE-008`
//!    (`KnowledgeState::Indeterminate`, never `0`). Provider `confidence_ppm` is **never** fused.
//! 3. **Unified failure-domain builder** ([`build_observer_failure_domains`], `INV-055`) reserving
//!    at most `6` observer slots plus at most `10` physical/infrastructure slots (`<= 16 ==
//!    MAX_DOMAINS_PER_ITEM`) while keeping `egress:<zone>` strictly inside
//!    `availability_ablation_tags` for [`crate::ablate`].
//! 4. **2×2 transitive union-find dual-axis report** ([`fuse_with_dual_axis`]) that always runs
//!    full-graph [`crate::fuse`] first so zero contradictions can hide, then classifies strict
//!    pairwise-disjoint corroboration witnesses versus same-family multi-camera support
//!    ([`CorroborationAxisVerdict::SharedModelMultiCamera`]). Geometric triangulation over
//!    same-family multi-camera detections is strictly a **spatial consistency gate**, never an
//!    independent LLR cluster.
//! 5. **Additive milliban sequential helpers and episode wrapper** ([`collapse_epoch_beats_hull`],
//!    [`temper_positive_only`], [`EpisodeObserverEProcess`], [`StatisticalValidityStatus`],
//!    [`to_eprocess_reset_reason`]) preserving honest non-Ville claims under recurrent memory,
//!    floor/ceiling clamping, resets, or marginal Wilson bounds, and preserving frozen v1
//!    checkpoint binary wire tags (`0 => None`, `1..=3`).
//! 6. **`TemporalSupportClass`-aware stateless drift dual-check and visual prompt-injection
//!    detection** ([`is_probe_eligible`], [`total_variation_distance_ppm`],
//!    [`choice_total_variation_distance_ppm`], [`DriftQuotaTracker`], [`SchmittTrigger`],
//!    [`DriftMonitor`], [`detect_abrupt_negative_flip`], [`SustainedDisagreementTracker`]).
//!
//! # No-Claim
//!
//! Output from this module is derived cognition only. It grants no effect authority, does not
//! prove source custody or physical verifier independence, and does not certify empirical
//! `FA/cam-day` on uncalibrated streams without held-out `SSO-18` calibration folds.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::semantic_observer::{
    BoundAnswer, BoundQuestion, BoundingBox2dPpm, CALIBRATION_KEY_LEN, CALIBRATION_KEY_PREFIX,
    HypothesisTargetProjection, MAX_OBSERVER_LINEAGE_FIELD_BYTES, ObserverAnswerValue,
    ObserverBeatReceipt, ObserverLineage, ObserverResetReason, QuestionSpec, TemporalSupportClass,
    is_unpinned_model_alias,
};
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, KnowledgeState, validate_id,
};

use crate::calibration::{
    MAX_CALIBRATION_GENERATION_LEN, MAX_SCORE_PPM, ScoreBin, ScoreCalibration,
};
use crate::decide::fuse;
use crate::eprocess::{EProcessConfig, RegimeResetReason};
use crate::model::{
    Calibration, ClusterDirection, EvidenceItem, FusionError, FusionOutcome, FusionQuery,
    LlrInterval, MAX_ABS_LLR, MAX_DOMAINS_PER_ITEM, MAX_TEXT, Observability, valid_text,
};
use crate::unique_source::{
    UniqueSourceCheckpoint, UniqueSourceCheckpointError, UniqueSourceEProcess, UniqueSourceError,
    UniqueSourceStepOutcome,
};

/// Canonical digest domain for [`ObserverCalibrationManifest`].
pub const OBSERVER_CALIBRATION_MANIFEST_DOMAIN: &str = "fss.observer.calibration_manifest.v1";

/// Maximum failure-domain slots reserved for observer lineage, session, and preprocessing tags.
pub const MAX_OBSERVER_FAILURE_DOMAINS: usize = 6;

/// Maximum failure-domain slots reserved for caller-declared physical/infrastructure domains.
pub const MAX_INFRA_FAILURE_DOMAINS: usize = 10;

/// Default sliding-window horizon for drift quota and reset-rate limiting (`1 hour` in ns).
pub const DRIFT_WINDOW_NS: i128 = 3_600_000_000_000;

/// Default periodic hygiene probe cap per sliding 1-hour window.
pub const DEFAULT_PERIODIC_HYGIENE_CAP_PER_HOUR: u32 = 4;

/// Default minimum spacing between periodic hygiene probes (`600 s` in ns).
pub const DEFAULT_MIN_PERIODIC_INTERVAL_NS: i128 = 600_000_000_000;

/// Default isolated reserve cap for state-flip and injection-triggered probes per sliding hour.
pub const DEFAULT_RESERVED_FLIP_AND_INJECTION_CAP_PER_HOUR: u32 = 8;

/// Default Total Variation / binary probability disagreement threshold (`0.30` in PPM).
pub const DEFAULT_TV_TOLERANCE_PPM: u32 = 300_000;

/// Default upper band threshold (`0.75` in PPM) for cross-family opposite-band crossing.
pub const DEFAULT_OPPOSITE_BAND_HIGH_PPM: u32 = 750_000;

/// Default lower band threshold (`0.25` in PPM) for cross-family opposite-band crossing.
pub const DEFAULT_OPPOSITE_BAND_LOW_PPM: u32 = 250_000;

/// Default Schmitt-trigger activation threshold (`0.70` in PPM).
pub const DEFAULT_SCHMITT_ENTER_PPM: u32 = 700_000;

/// Default Schmitt-trigger release threshold (`0.40` in PPM).
pub const DEFAULT_SCHMITT_EXIT_PPM: u32 = 400_000;

/// Default consecutive eligible conflicts required before triggering an automatic epoch reset.
pub const DEFAULT_REQUIRED_CONSECUTIVE_CONFLICTS: u32 = 2;

/// Default exponential post-reset cooldown ladder in seconds (`30s -> 120s -> 600s`).
pub const DEFAULT_DRIFT_COOLDOWN_LADDER_SECS: [u64; 3] = [30, 120, 600];

/// Default maximum automatic drift resets permitted within a sliding 1-hour window before latching
/// [`DriftCheckVerdict::ObserverDriftPersistent`].
pub const DEFAULT_MAX_DRIFT_RESETS_PER_HOUR: u32 = 3;

/// Default scalar tolerance in milli-units when comparing two `Number` answers without calibration.
pub const DEFAULT_NUMBER_TOLERANCE_MILLI: u64 = 500;

/// Default minimum window (`1 s` in ns) for abrupt negative-flip detection.
pub const DEFAULT_ABRUPT_FLIP_MIN_WINDOW_NS: i128 = 1_000_000_000;

/// Default maximum window (`10 s` in ns) for abrupt negative-flip detection.
pub const DEFAULT_ABRUPT_FLIP_MAX_WINDOW_NS: i128 = 10_000_000_000;

/// Default minimum prior peak `yes_ppm` (`0.75`) for abrupt negative-flip detection.
pub const DEFAULT_ABRUPT_FLIP_PREV_PEAK_PPM: u32 = 750_000;

/// Default maximum current `yes_ppm` (`0.20`) for abrupt negative-flip detection.
pub const DEFAULT_ABRUPT_FLIP_CURR_MAX_PPM: u32 = 200_000;

/// Default local detector person-score threshold (`0.70` in PPM) for sustained disagreement.
pub const DEFAULT_SUSTAINED_LOCAL_THRESHOLD_PPM: u32 = 700_000;

/// Default streaming observer low-score ceiling (`0.20` in PPM) for sustained disagreement.
pub const DEFAULT_SUSTAINED_STREAM_LOW_PPM: u32 = 200_000;

/// Default consecutive tick count for sustained disagreement detection.
pub const DEFAULT_SUSTAINED_REQUIRED_TICKS: u32 = 5;

const NS_PER_SEC_I128: i128 = 1_000_000_000;
const MAX_QUOTA_CAP: u32 = 1_024;
const OBSERVER_FAMILY_PREFIX: &str = "observer:fam:";
const EGRESS_PREFIX: &str = "egress:";
const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

const _: () =
    assert!(MAX_OBSERVER_FAILURE_DOMAINS + MAX_INFRA_FAILURE_DOMAINS == MAX_DOMAINS_PER_ITEM);
const _: () = assert!(CALIBRATION_KEY_LEN <= MAX_CALIBRATION_GENERATION_LEN);

fn append_lower_hex(bytes: &[u8], out: &mut String) {
    for &byte in bytes {
        out.push(LOWER_HEX[usize::from(byte >> 4)] as char);
        out.push(LOWER_HEX[usize::from(byte & 0x0f)] as char);
    }
}

fn is_valid_ascii_token(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && value.bytes().all(|b| b.is_ascii_graphic())
}

fn bounded_reason(prefix: &str, detail: &str) -> String {
    let mut out = String::with_capacity(prefix.len().saturating_add(detail.len()).min(MAX_TEXT));
    for ch in prefix.chars().chain(detail.chars()) {
        let safe = if ch.is_control() { '_' } else { ch };
        if out.len() + safe.len_utf8() > MAX_TEXT {
            break;
        }
        out.push(safe);
    }
    if out.is_empty() {
        out.push_str("observer_uncalibrated");
    }
    out
}

fn effective_domains(sensor: &str, declared: &BTreeSet<String>) -> BTreeSet<String> {
    let mut domains = declared.clone();
    domains.insert(format!("sensor:{sensor}"));
    domains
}

/// Computes the canonical SHA-256 digest of a [`HypothesisTargetProjection`] over its exact
/// length-prefixed [`CanonicalEncode`] byte representation.
#[must_use]
pub fn target_projection_digest(projection: &HypothesisTargetProjection) -> ContentDigest {
    ContentDigest::sha256(&projection.canonical_bytes())
}

// ---------------------------------------------------------------------------
// 1. Calibration manifest & model-drift detection
// ---------------------------------------------------------------------------

/// Immutable 9-axis calibration binding manifest committed under
/// [`OBSERVER_CALIBRATION_MANIFEST_DOMAIN`] (`fss.observer.calibration_manifest.v1`).
///
/// Any change across these 9 axes produces a distinct [`Self::manifest_digest`] and a distinct
/// compact 43-byte [`Self::calibration_key`] (`obs_cal:v1:<32 lowercase hex>`), keeping
/// [`ScoreCalibration::generation`] strictly within [`MAX_CALIBRATION_GENERATION_LEN`] (`184` B).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverCalibrationManifest {
    /// Stable provider identifier (e.g. `"local-fmpk"`, `"respan"`).
    pub provider_id: String,
    /// Concrete pinned server- or package-resolved model version (unpinned aliases rejected).
    pub resolved_model: String,
    /// Canonical `fss.observer.question_contract.v1` digest of the evaluated question contract.
    pub question_contract_digest: ContentDigest,
    /// Stable question identifier within that contract.
    pub question_id: String,
    /// Canonical SHA-256 digest of [`HypothesisTargetProjection`] ([`target_projection_digest`]).
    pub target_projection_digest: ContentDigest,
    /// Whether stateful recurrent streaming memory was active during calibration.
    pub stateful_memory_active: bool,
    /// Target frame ingestion rate in milli-FPS (`> 0`, e.g. `5_000` for `5.0 fps`).
    pub target_fps_milli: u32,
    /// Immutable preprocessing pipeline identifier.
    pub preprocess_id: String,
    /// Whether input frames were restricted to grayscale-only channels.
    pub grayscale_only: bool,
}

/// Drift notification emitted whenever an incoming beat's `lineage.resolved_model` differs from
/// the pinned [`ObserverCalibrationManifest::resolved_model`].
///
/// On emission, the beat is automatically demoted to [`Calibration::Uncalibrated`] so silent
/// upstream weight swaps can never reuse an invalidated calibration generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverModelDriftDetected {
    /// Provider identifier reported by the incoming beat.
    pub provider_id: String,
    /// Pinned `resolved_model` bound in the calibration manifest.
    pub expected_resolved_model: String,
    /// Concrete `resolved_model` observed on the incoming beat.
    pub observed_resolved_model: String,
    /// Bound question identifier whose calibration was invalidated.
    pub question_id: String,
    /// Compact 43-byte `obs_cal:v1:<32hex>` calibration key of the pinned manifest.
    pub expected_calibration_key: String,
}

impl ObserverCalibrationManifest {
    /// Validates all 9 manifest axes fail-closed, including rejecting unpinned mutable aliases
    /// (`"latest"`, `*-latest`, `*-preview`) via [`is_unpinned_model_alias`] and laboratory digests.
    ///
    /// # Errors
    ///
    /// Returns [`FusionError::InvalidInput`] if any identifier, digest, rate, or model pin is
    /// invalid.
    pub fn validate(&self) -> Result<(), FusionError> {
        if !is_valid_ascii_token(&self.provider_id, MAX_OBSERVER_LINEAGE_FIELD_BYTES) {
            return Err(FusionError::InvalidInput(
                "calibration manifest provider_id must be printable ASCII (1..=128 bytes)"
                    .to_owned(),
            ));
        }
        if !is_valid_ascii_token(&self.resolved_model, MAX_OBSERVER_LINEAGE_FIELD_BYTES) {
            return Err(FusionError::InvalidInput(
                "calibration manifest resolved_model must be printable ASCII (1..=128 bytes)"
                    .to_owned(),
            ));
        }
        if is_unpinned_model_alias(&self.resolved_model) {
            return Err(FusionError::InvalidInput(format!(
                "calibration manifest rejects unpinned model alias {:?}",
                self.resolved_model
            )));
        }
        if self.question_contract_digest.is_laboratory()
            || self.target_projection_digest.is_laboratory()
        {
            return Err(FusionError::InvalidInput(
                "calibration manifest forbids laboratory digests".to_owned(),
            ));
        }
        validate_id(&self.question_id).map_err(|_| {
            FusionError::InvalidInput(format!(
                "calibration manifest question_id {:?} is invalid",
                self.question_id
            ))
        })?;
        if self.target_fps_milli == 0 {
            return Err(FusionError::InvalidInput(
                "calibration manifest target_fps_milli must be > 0".to_owned(),
            ));
        }
        if !is_valid_ascii_token(&self.preprocess_id, MAX_OBSERVER_LINEAGE_FIELD_BYTES) {
            return Err(FusionError::InvalidInput(
                "calibration manifest preprocess_id must be printable ASCII (1..=128 bytes)"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Computes the canonical SHA-256 digest under [`OBSERVER_CALIBRATION_MANIFEST_DOMAIN`].
    #[must_use]
    pub fn manifest_digest(&self) -> ContentDigest {
        self.canonical_digest(OBSERVER_CALIBRATION_MANIFEST_DOMAIN)
    }

    /// Returns the exact 43-byte compact calibration key `obs_cal:v1:<32 lowercase hex>` derived
    /// from the first 16 bytes of [`Self::manifest_digest`].
    ///
    /// Always satisfies `key.len() == 43 <= MAX_CALIBRATION_GENERATION_LEN` (`184`) and
    /// [`fss_core::semantic_observer::is_valid_calibration_key`].
    #[must_use]
    pub fn calibration_key(&self) -> String {
        let digest = self.manifest_digest();
        let mut key = String::with_capacity(CALIBRATION_KEY_LEN);
        key.push_str(CALIBRATION_KEY_PREFIX);
        append_lower_hex(&digest.bytes()[..16], &mut key);
        key
    }

    /// Compares `lineage.resolved_model` against this manifest's pinned `resolved_model`,
    /// returning `Some(`[`ObserverModelDriftDetected`]`)` on any mismatch.
    #[must_use]
    pub fn check_model_drift(
        &self,
        lineage: &ObserverLineage,
    ) -> Option<ObserverModelDriftDetected> {
        if lineage.resolved_model == self.resolved_model {
            None
        } else {
            Some(ObserverModelDriftDetected {
                provider_id: lineage.provider_id.clone(),
                expected_resolved_model: self.resolved_model.clone(),
                observed_resolved_model: lineage.resolved_model.clone(),
                question_id: self.question_id.clone(),
                expected_calibration_key: self.calibration_key(),
            })
        }
    }
}

impl CanonicalEncode for ObserverCalibrationManifest {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.provider_id);
        encoder.text(&self.resolved_model);
        encoder.digest(self.question_contract_digest);
        encoder.text(&self.question_id);
        encoder.digest(self.target_projection_digest);
        encoder.bool(self.stateful_memory_active);
        encoder.u32(self.target_fps_milli);
        encoder.text(&self.preprocess_id);
        encoder.bool(self.grayscale_only);
    }
}

fn decode_bounded_text(
    decoder: &mut CanonicalDecoder<'_>,
    max_len: usize,
) -> Result<String, ContractError> {
    let raw = decoder.text()?;
    if raw.len() > max_len {
        return Err(ContractError::InvalidIdentifier);
    }
    Ok(raw.to_owned())
}

impl CanonicalDecode for ObserverCalibrationManifest {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let provider_id = decode_bounded_text(decoder, MAX_OBSERVER_LINEAGE_FIELD_BYTES)?;
        let resolved_model = decode_bounded_text(decoder, MAX_OBSERVER_LINEAGE_FIELD_BYTES)?;
        let question_contract_digest = decoder.digest()?;
        let question_id = decode_bounded_text(decoder, MAX_OBSERVER_LINEAGE_FIELD_BYTES)?;
        let target_projection_digest = decoder.digest()?;
        let stateful_memory_active = decoder.bool()?;
        let target_fps_milli = decoder.u32()?;
        let preprocess_id = decode_bounded_text(decoder, MAX_OBSERVER_LINEAGE_FIELD_BYTES)?;
        let grayscale_only = decoder.bool()?;

        let manifest = Self {
            provider_id,
            resolved_model,
            question_contract_digest,
            question_id,
            target_projection_digest,
            stateful_memory_active,
            target_fps_milli,
            preprocess_id,
            grayscale_only,
        };
        if !is_valid_ascii_token(&manifest.provider_id, MAX_OBSERVER_LINEAGE_FIELD_BYTES)
            || !is_valid_ascii_token(&manifest.resolved_model, MAX_OBSERVER_LINEAGE_FIELD_BYTES)
            || !is_valid_ascii_token(&manifest.preprocess_id, MAX_OBSERVER_LINEAGE_FIELD_BYTES)
            || validate_id(&manifest.question_id).is_err()
        {
            return Err(ContractError::InvalidIdentifier);
        }
        if is_unpinned_model_alias(&manifest.resolved_model) {
            return Err(ContractError::LatestNotResolvable);
        }
        if manifest.target_fps_milli == 0 {
            return Err(ContractError::CountBoundExceeded);
        }
        if manifest.validate().is_err() {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(manifest)
    }
}

// ---------------------------------------------------------------------------
// 2. Exact integer HypothesisTargetProjection -> ProjectedScore & EvidenceItem
// ---------------------------------------------------------------------------

/// Result of projecting one [`ObserverAnswerValue`] through a [`HypothesisTargetProjection`]
/// using exact, float-free integer arithmetic.
///
/// Provider `confidence_ppm` fields have mathematically incompatible meanings across answer
/// variants and are **never** consulted here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProjectedScore {
    /// Outward-rounded scalar probability bracket `[lo_ppm, hi_ppm]` inside `0..=1_000_000`.
    Bracket {
        /// Inclusive lower score bound in PPM (`<= hi_ppm`).
        lo_ppm: u32,
        /// Inclusive upper score bound in PPM (`<= 1_000_000`).
        hi_ppm: u32,
    },
    /// Spatial or qualitative advisory-only answer (`0` millibans, never numerically fused).
    AdvisoryOnly {
        /// Stable machine-readable reason explaining advisory-only handling.
        reason: String,
    },
    /// Explicit non-collapsed abstention (`KSTATE-003` `"unknown"` in `fuse()`, blocking `Reject`).
    Abstained {
        /// Portable abstention reason code from [`ObserverAnswerValue::Abstained`].
        reason_code: String,
    },
    /// Indeterminate answer such as `"number": null` (`value_milli == None`, `KSTATE-008`).
    Indeterminate {
        /// Stable machine-readable reason (`"observer_number_null_indeterminate"`).
        reason: String,
    },
}

impl ProjectedScore {
    /// Orthogonal default [`KnowledgeState`] carried by this projection before calibration gating.
    #[must_use]
    pub const fn knowledge_state(&self) -> KnowledgeState {
        match self {
            Self::Bracket { .. } => KnowledgeState::Estimated,
            Self::AdvisoryOnly { .. } | Self::Abstained { .. } => KnowledgeState::Unknown,
            Self::Indeterminate { .. } => KnowledgeState::Indeterminate,
        }
    }
}

/// Projects `answer` through `projection` using exact integer arithmetic (`0..=1_000_000` PPM).
///
/// - Never reads `confidence_ppm`, `Choice::selected`, or `Score::selected_level`.
/// - Quantized subset/tail sums carry outward rounding brackets `±ceil(count / 2)` clamped to
///   `[0, 1_000_000]`, cleanly handling rounding sums exceeding `1_000_000`.
/// - `ScoreNormalizedMean` computes an exact `u128` weighted mean with outward quantization
///   rounding brackets clamped to `[0, 1_000_000]`.
/// - `Number { value_milli: None, .. }` emits [`ProjectedScore::Indeterminate`] (`KSTATE-008`),
///   never `0`.
/// - `Abstained { reason_code }` emits [`ProjectedScore::Abstained`] for any projection variant.
///
/// # Errors
///
/// Returns [`FusionError::InvalidInput`] if `projection` or `answer` fails structural validation,
/// their variants disagree, a `ChoiceSubsetSum` key is absent from `probabilities_ppm`, or a
/// `ScoreTailAtLeast` index is out of range.
pub fn project_answer(
    projection: &HypothesisTargetProjection,
    answer: &ObserverAnswerValue,
) -> Result<ProjectedScore, FusionError> {
    projection
        .validate_standalone()
        .map_err(|err| FusionError::InvalidInput(format!("invalid target_projection: {err}")))?;
    answer
        .validate()
        .map_err(|err| FusionError::InvalidInput(format!("invalid observer answer: {err}")))?;

    if let ObserverAnswerValue::Abstained { reason_code } = answer {
        return Ok(ProjectedScore::Abstained {
            reason_code: reason_code.clone(),
        });
    }

    let max_ppm_u64 = u64::from(MAX_SCORE_PPM);
    match (projection, answer) {
        (HypothesisTargetProjection::NonNumericAdvisoryOnly, _) => {
            let reason = match answer {
                ObserverAnswerValue::Boxes2d { .. } | ObserverAnswerValue::Heatmap2d(_) => {
                    "observer_advisory_spatial_only"
                }
                _ => "observer_advisory_non_numeric_only",
            };
            Ok(ProjectedScore::AdvisoryOnly {
                reason: reason.to_owned(),
            })
        }
        (HypothesisTargetProjection::NoulYes, ObserverAnswerValue::Noul { yes_ppm, .. }) => {
            Ok(ProjectedScore::Bracket {
                lo_ppm: *yes_ppm,
                hi_ppm: *yes_ppm,
            })
        }
        (
            HypothesisTargetProjection::ChoiceSubsetSum(subset),
            ObserverAnswerValue::Choice {
                probabilities_ppm, ..
            },
        ) => {
            let mut sum = 0_u64;
            for key in subset {
                let Some(&prob) = probabilities_ppm.get(key) else {
                    return Err(FusionError::InvalidInput(format!(
                        "ChoiceSubsetSum key {key:?} missing from Choice probabilities_ppm"
                    )));
                };
                sum = sum.saturating_add(u64::from(prob));
            }
            let half = (subset.len() as u64).div_ceil(2);
            let lo_ppm = sum.saturating_sub(half).min(max_ppm_u64) as u32;
            let hi_ppm = sum.saturating_add(half).min(max_ppm_u64) as u32;
            Ok(ProjectedScore::Bracket { lo_ppm, hi_ppm })
        }
        (
            HypothesisTargetProjection::ScoreTailAtLeast(k),
            ObserverAnswerValue::Score {
                probabilities_ppm, ..
            },
        ) => {
            let start = usize::from(*k);
            let Some(tail) = probabilities_ppm
                .get(start..)
                .filter(|tail| !tail.is_empty())
            else {
                return Err(FusionError::InvalidInput(format!(
                    "ScoreTailAtLeast({k}) out of bounds for {} levels",
                    probabilities_ppm.len()
                )));
            };
            let sum: u64 = tail
                .iter()
                .fold(0_u64, |acc, &p| acc.saturating_add(u64::from(p)));
            let half = (tail.len() as u64).div_ceil(2);
            let lo_ppm = sum.saturating_sub(half).min(max_ppm_u64) as u32;
            let hi_ppm = sum.saturating_add(half).min(max_ppm_u64) as u32;
            Ok(ProjectedScore::Bracket { lo_ppm, hi_ppm })
        }
        (
            HypothesisTargetProjection::ScoreNormalizedMean,
            ObserverAnswerValue::Score {
                probabilities_ppm, ..
            },
        ) => {
            let levels = probabilities_ppm.len() as u128;
            let denom = levels.checked_sub(1).filter(|&d| d > 0).ok_or_else(|| {
                FusionError::InvalidInput("ScoreNormalizedMean requires >= 2 levels".to_owned())
            })?;
            let mut weighted_sum = 0_u128;
            for (index, &prob) in probabilities_ppm.iter().enumerate() {
                weighted_sum = weighted_sum.saturating_add((index as u128) * u128::from(prob));
            }
            // Each quantized entry p_i satisfies |p_i - p_i_true| <= 1/2 PPM.
            // Scaling numerator and denominator by 2 yields exact outward integer bounds:
            //   weight_sum = sum_{i=0}^{L-1} i = L * (L - 1) / 2
            //   2 * weighted_sum - weight_sum <= 2 * true_weighted <= 2 * weighted_sum + weight_sum
            let weight_sum = (levels * denom) / 2;
            let two_num = weighted_sum.saturating_mul(2);
            let two_denom = denom.saturating_mul(2);
            let max_ppm_u128 = u128::from(MAX_SCORE_PPM);
            let lo_ppm = (two_num.saturating_sub(weight_sum) / two_denom).min(max_ppm_u128) as u32;
            let hi_ppm = two_num
                .saturating_add(weight_sum)
                .div_ceil(two_denom)
                .min(max_ppm_u128) as u32;
            Ok(ProjectedScore::Bracket { lo_ppm, hi_ppm })
        }
        (
            HypothesisTargetProjection::NumberPredicate { lo_milli, hi_milli },
            ObserverAnswerValue::Number { value_milli, .. },
        ) => project_number_affine_ppm(*value_milli, *lo_milli, *hi_milli, 0),
        _ => Err(FusionError::InvalidInput(
            "target_projection variant does not match ObserverAnswerValue variant".to_owned(),
        )),
    }
}

/// Evaluates a scalar `Number` measurement against `[lo_milli, hi_milli]` using exact `i128`/`u128`
/// affine decay over `soft_margin_milli` outside the interval (`0` gives the crisp indicator).
///
/// Maps `value_milli == None` (`"number": null`) strictly to [`ProjectedScore::Indeterminate`]
/// (`KSTATE-008`), **never** to `0`.
///
/// # Errors
///
/// Returns [`FusionError::InvalidInput`] if `lo_milli > hi_milli`.
pub fn project_number_affine_ppm(
    value_milli: Option<i64>,
    lo_milli: i64,
    hi_milli: i64,
    soft_margin_milli: u64,
) -> Result<ProjectedScore, FusionError> {
    if lo_milli > hi_milli {
        return Err(FusionError::InvalidInput(format!(
            "inverted NumberPredicate range [{lo_milli}, {hi_milli}]"
        )));
    }
    let Some(value) = value_milli else {
        return Ok(ProjectedScore::Indeterminate {
            reason: "observer_number_null_indeterminate".to_owned(),
        });
    };
    if (lo_milli..=hi_milli).contains(&value) {
        return Ok(ProjectedScore::Bracket {
            lo_ppm: MAX_SCORE_PPM,
            hi_ppm: MAX_SCORE_PPM,
        });
    }
    if soft_margin_milli == 0 {
        return Ok(ProjectedScore::Bracket {
            lo_ppm: 0,
            hi_ppm: 0,
        });
    }
    let distance = if value < lo_milli {
        i128::from(lo_milli).abs_diff(i128::from(value))
    } else {
        i128::from(value).abs_diff(i128::from(hi_milli))
    };
    let margin = u128::from(soft_margin_milli);
    if distance >= margin {
        return Ok(ProjectedScore::Bracket {
            lo_ppm: 0,
            hi_ppm: 0,
        });
    }
    let remaining = margin - distance;
    let scaled = remaining * u128::from(MAX_SCORE_PPM);
    let max_ppm_u128 = u128::from(MAX_SCORE_PPM);
    let lo_ppm = (scaled / margin).min(max_ppm_u128) as u32;
    let hi_ppm = scaled.div_ceil(margin).min(max_ppm_u128) as u32;
    Ok(ProjectedScore::Bracket { lo_ppm, hi_ppm })
}

/// Returns `true` when `bin` lacks labelled positives or negatives, or hits the [`MAX_ABS_LLR`]
/// (`±100_000` milliban) zero-count Wilson cliff.
#[must_use]
pub const fn is_sparse_or_cliff_bin(bin: &ScoreBin) -> bool {
    bin.positives == 0
        || bin.negatives == 0
        || bin.llr.lo() <= -MAX_ABS_LLR
        || bin.llr.hi() >= MAX_ABS_LLR
}

/// Calibrates an outward-rounded score bracket `[lo_ppm, hi_ppm]` against `calibration`.
///
/// Inspects **every** bin intersecting `[lo_ppm, hi_ppm]`. If any intersecting bin triggers
/// [`is_sparse_or_cliff_bin`], demotes to [`Calibration::Uncalibrated`] with reason
/// `"observer_sparse_calibration_bin"` instead of emitting a `±100_000` mban Wilson cliff.
/// Otherwise returns the exact [`LlrInterval::hull`] across all intersecting bins.
///
/// # Errors
///
/// Returns [`FusionError::InvalidInput`] if `[lo_ppm, hi_ppm]` is invalid or `calibration`'s
/// generation string violates length/text bounds.
pub fn calibrate_score_bracket(
    calibration: &ScoreCalibration,
    lo_ppm: u32,
    hi_ppm: u32,
) -> Result<Calibration, FusionError> {
    if lo_ppm > hi_ppm || hi_ppm > MAX_SCORE_PPM {
        return Err(FusionError::InvalidInput(format!(
            "score bracket [{lo_ppm}, {hi_ppm}] must satisfy 0 <= lo <= hi <= {MAX_SCORE_PPM}"
        )));
    }
    let generation = format!(
        "{}@{}",
        calibration.generation,
        calibration.digest.to_text()
    );
    if !valid_text(&calibration.generation)
        || calibration.generation.len() > MAX_CALIBRATION_GENERATION_LEN
        || !valid_text(&generation)
    {
        return Err(FusionError::InvalidInput(
            "invalid score calibration generation".to_owned(),
        ));
    }
    if calibration.digest.is_laboratory() {
        return Ok(Calibration::Uncalibrated {
            reason: "observer_laboratory_calibration_digest".to_owned(),
        });
    }

    let mut intersecting: Vec<&ScoreBin> = calibration
        .bins
        .iter()
        .filter(|bin| bin.lo_ppm <= bin.hi_ppm && bin.hi_ppm >= lo_ppm && bin.lo_ppm <= hi_ppm)
        .collect();
    if intersecting.is_empty() {
        return Ok(Calibration::Uncalibrated {
            reason: "observer_score_outside_calibrated_bins".to_owned(),
        });
    }
    intersecting.sort_by_key(|bin| (bin.lo_ppm, bin.hi_ppm));

    let mut next_uncovered = lo_ppm;
    let mut covered_all = false;
    let mut hull: Option<LlrInterval> = None;
    for bin in intersecting {
        if !covered_all && bin.lo_ppm > next_uncovered {
            return Ok(Calibration::Uncalibrated {
                reason: "observer_score_outside_calibrated_bins".to_owned(),
            });
        }
        if is_sparse_or_cliff_bin(bin) {
            return Ok(Calibration::Uncalibrated {
                reason: "observer_sparse_calibration_bin".to_owned(),
            });
        }
        hull = Some(match hull {
            Some(acc) => acc.hull(bin.llr),
            None => bin.llr,
        });
        if bin.hi_ppm >= hi_ppm {
            covered_all = true;
        } else {
            next_uncovered = next_uncovered.max(bin.hi_ppm.saturating_add(1));
        }
    }
    if !covered_all {
        return Ok(Calibration::Uncalibrated {
            reason: "observer_score_outside_calibrated_bins".to_owned(),
        });
    }
    match hull {
        Some(llr) => Ok(Calibration::Calibrated { generation, llr }),
        None => Ok(Calibration::Uncalibrated {
            reason: "observer_score_outside_calibrated_bins".to_owned(),
        }),
    }
}

/// Pinned 9-axis calibration manifest paired with its held-out [`ScoreCalibration`] table and
/// the incoming beat's effective capture rate and color mode.
#[derive(Clone, Copy, Debug)]
pub struct ObserverCalibrationBinding<'a> {
    /// Pinned calibration manifest (`fss.observer.calibration_manifest.v1`).
    pub manifest: &'a ObserverCalibrationManifest,
    /// Held-out Wilson calibration table whose `generation` must match `manifest.calibration_key()`.
    pub calibration: &'a ScoreCalibration,
    /// Observed target frame ingestion rate in milli-FPS for this beat.
    pub observed_fps_milli: u32,
    /// Whether this beat's input frames were grayscale-only.
    pub observed_grayscale_only: bool,
}

/// Complete typed output of translating one [`BoundAnswer`] into an [`EvidenceItem`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectedObserverEvidence {
    /// Exact float-free projected score disposition.
    pub projected: ProjectedScore,
    /// Orthogonal knowledge state (`Estimated`, `Unknown`, or `Indeterminate` for `number: null`).
    pub knowledge_state: KnowledgeState,
    /// Fusion-ready evidence item (always `Observability::Observed`; abstained, indeterminate,
    /// advisory, sparse, unpinned, missing-manifest, and drifted beats carry
    /// [`Calibration::Uncalibrated`]).
    pub item: EvidenceItem,
    /// Emitted whenever `receipt.lineage.resolved_model` differs from the pinned manifest's
    /// `resolved_model`.
    pub model_drift: Option<ObserverModelDriftDetected>,
}

fn check_manifest_non_model_axes(
    binding: ObserverCalibrationBinding<'_>,
    receipt: &ObserverBeatReceipt,
    question: &BoundQuestion,
) -> Option<&'static str> {
    let manifest = binding.manifest;
    if manifest.provider_id != receipt.lineage.provider_id {
        return Some("provider_id");
    }
    if manifest.question_contract_digest != receipt.question_contract_digest {
        return Some("question_contract_digest");
    }
    if manifest.question_id != question.question_id {
        return Some("question_id");
    }
    if manifest.target_projection_digest != target_projection_digest(&question.target_projection) {
        return Some("target_projection_digest");
    }
    if manifest.stateful_memory_active != receipt.stateful_memory_active {
        return Some("stateful_memory_active");
    }
    if manifest.target_fps_milli != binding.observed_fps_milli {
        return Some("target_fps_milli");
    }
    if manifest.preprocess_id != receipt.lineage.preprocess_id {
        return Some("preprocess_id");
    }
    if manifest.grayscale_only != binding.observed_grayscale_only {
        return Some("grayscale_only");
    }
    let expected_key = manifest.calibration_key();
    if binding.calibration.generation != expected_key {
        return Some("calibration_key");
    }
    if let Some(question_key) = &question.calibration_key
        && *question_key != expected_key
    {
        return Some("question_calibration_key");
    }
    None
}

fn has_egress_prefix_ignore_ascii_case(raw: &str) -> bool {
    raw.as_bytes()
        .get(..EGRESS_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(EGRESS_PREFIX.as_bytes()))
}

fn validate_answer_matches_question(
    question: &BoundQuestion,
    answer: &ObserverAnswerValue,
) -> Result<(), FusionError> {
    if matches!(answer, ObserverAnswerValue::Abstained { .. }) {
        if question.allow_abstain {
            return Ok(());
        }
        return Err(FusionError::InvalidInput(format!(
            "question {:?} forbids abstention (allow_abstain == false)",
            question.question_id
        )));
    }
    match (answer, &question.spec) {
        (ObserverAnswerValue::Noul { .. }, QuestionSpec::Noul { .. }) => Ok(()),
        (
            ObserverAnswerValue::Choice {
                probabilities_ppm, ..
            },
            QuestionSpec::Choice { criteria, .. },
        ) => {
            if probabilities_ppm.len() == criteria.len()
                && probabilities_ppm.keys().eq(criteria.keys())
            {
                Ok(())
            } else {
                Err(FusionError::InvalidInput(format!(
                    "Choice answer keys do not exactly match question {:?} options",
                    question.question_id
                )))
            }
        }
        (
            ObserverAnswerValue::Score {
                probabilities_ppm, ..
            },
            QuestionSpec::Score { levels, .. },
        ) => {
            if probabilities_ppm.len() == levels.len() {
                Ok(())
            } else {
                Err(FusionError::InvalidInput(format!(
                    "Score answer length {} does not match question {:?} levels length {}",
                    probabilities_ppm.len(),
                    question.question_id,
                    levels.len()
                )))
            }
        }
        (
            ObserverAnswerValue::Number { value_milli, .. },
            QuestionSpec::Number {
                min_milli,
                max_milli,
                ..
            },
        ) => {
            if let Some(v) = *value_milli
                && !(*min_milli..=*max_milli).contains(&v)
            {
                return Err(FusionError::InvalidInput(format!(
                    "Number answer value_milli {v} outside question {:?} bounds [{min_milli}, {max_milli}]",
                    question.question_id
                )));
            }
            Ok(())
        }
        (ObserverAnswerValue::Boxes2d { boxes }, QuestionSpec::Box2d { max_boxes, .. }) => {
            if boxes.len() <= usize::from(*max_boxes) {
                Ok(())
            } else {
                Err(FusionError::InvalidInput(format!(
                    "Boxes2d answer count {} exceeds question {:?} max_boxes {}",
                    boxes.len(),
                    question.question_id,
                    max_boxes
                )))
            }
        }
        (
            ObserverAnswerValue::Heatmap2d(heatmap),
            QuestionSpec::Heatmap2d {
                grid_width,
                grid_height,
                ..
            },
        ) => {
            if heatmap.width == *grid_width && heatmap.height == *grid_height {
                Ok(())
            } else {
                Err(FusionError::InvalidInput(format!(
                    "Heatmap2d dimensions {}x{} do not match question {:?} grid {}x{}",
                    heatmap.width, heatmap.height, question.question_id, grid_width, grid_height
                )))
            }
        }
        _ => Err(FusionError::InvalidInput(format!(
            "observer answer variant does not match question {:?} spec",
            question.question_id
        ))),
    }
}

fn validate_receipt_for_fusion(
    receipt: &ObserverBeatReceipt,
    answer: &ObserverAnswerValue,
) -> Result<(), FusionError> {
    receipt.validate().map_err(|err| {
        FusionError::InvalidInput(format!("invalid observer beat receipt: {err}"))
    })?;
    for (field, digest) in [
        ("receipt.source_frame_digest", receipt.source_frame_digest),
        (
            "receipt.redaction_receipt_digest",
            receipt.redaction_receipt_digest,
        ),
        ("receipt.mask_binding_digest", receipt.mask_binding_digest),
        (
            "receipt.egress_extra_mask_digest",
            receipt.egress_extra_mask_digest,
        ),
        ("receipt.osd_ignore_digest", receipt.osd_ignore_digest),
        (
            "receipt.question_contract_digest",
            receipt.question_contract_digest,
        ),
        ("receipt.lineage.terms_digest", receipt.lineage.terms_digest),
    ] {
        if digest.is_laboratory() {
            return Err(FusionError::InvalidInput(format!(
                "laboratory digest forbidden in {field}"
            )));
        }
    }
    if let Some(d) = receipt.transcript_capsule_digest
        && d.is_laboratory()
    {
        return Err(FusionError::InvalidInput(
            "laboratory digest forbidden in receipt.transcript_capsule_digest".to_owned(),
        ));
    }
    if let ObserverAnswerValue::Heatmap2d(heatmap) = answer
        && heatmap.mask_binding_digest.is_laboratory()
    {
        return Err(FusionError::InvalidInput(
            "laboratory digest forbidden in answer.heatmap.mask_binding_digest".to_owned(),
        ));
    }
    for receipt_answer in &receipt.answers {
        if let ObserverAnswerValue::Heatmap2d(heatmap) = &receipt_answer.value
            && heatmap.mask_binding_digest.is_laboratory()
        {
            return Err(FusionError::InvalidInput(
                "laboratory digest forbidden in receipt.answers.heatmap.mask_binding_digest"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

/// Translates one [`BoundAnswer`] from `receipt` into a fusion-ready [`EvidenceItem`].
///
/// - `Abstained { reason_code }` becomes `Observability::Observed` +
///   `Calibration::Uncalibrated { reason: "observer_abstained:<reason_code>" }`, causing
///   [`crate::fuse`] to report `knowledge_state == "unknown"` (`KSTATE-003`, never
///   `"not_observable"`) and block [`crate::Decision::Reject`].
/// - `Number { value_milli: None, .. }` yields `knowledge_state == KnowledgeState::Indeterminate`
///   (`KSTATE-008`) and `Calibration::Uncalibrated { reason: "observer_number_null_indeterminate" }`.
/// - Any `resolved_model` discrepancy on a valid matching `(provider_id, question_contract_digest,
///   question_id)` manifest emits `Some(ObserverModelDriftDetected)` and demotes the item to
///   `Calibration::Uncalibrated { reason: "observer_model_drift:..." }`.
/// - Unpinned lab aliases, unapproved licenses, missing manifests, non-model axis mismatches, and
///   sparse/cliff bins all demote safely to [`Calibration::Uncalibrated`].
///
/// # Errors
///
/// Returns [`FusionError::InvalidInput`] on invalid `evidence_id`, `question_id` mismatch,
/// invalid `failure_domains` count/text (including any `egress:` tag), malformed `receipt`,
/// laboratory digests, or question/answer contract mismatches.
pub fn project_answer_to_evidence(
    evidence_id: &str,
    receipt: &ObserverBeatReceipt,
    question: &BoundQuestion,
    answer: &BoundAnswer,
    failure_domains: BTreeSet<String>,
    binding: Option<ObserverCalibrationBinding<'_>>,
) -> Result<ProjectedObserverEvidence, FusionError> {
    if !valid_text(evidence_id) {
        return Err(FusionError::InvalidInput(format!(
            "invalid evidence_id {evidence_id:?}"
        )));
    }
    if !valid_text(receipt.sensor_id.as_str()) {
        return Err(FusionError::InvalidInput(format!(
            "invalid sensor_id {:?}",
            receipt.sensor_id.as_str()
        )));
    }
    if failure_domains.is_empty() || failure_domains.len() > MAX_DOMAINS_PER_ITEM {
        return Err(FusionError::InvalidInput(format!(
            "evidence {evidence_id} must declare 1..={MAX_DOMAINS_PER_ITEM} failure domains"
        )));
    }
    if failure_domains.iter().any(|domain| !valid_text(domain)) {
        return Err(FusionError::InvalidInput(format!(
            "evidence {evidence_id} contains an invalid failure domain"
        )));
    }
    if failure_domains
        .iter()
        .any(|domain| has_egress_prefix_ignore_ascii_case(domain))
    {
        return Err(FusionError::InvalidInput(format!(
            "evidence {evidence_id} must keep egress:* availability tags out of failure_domains"
        )));
    }
    if answer.question_id != question.question_id {
        return Err(FusionError::InvalidInput(format!(
            "answer question_id {:?} does not match bound question {:?}",
            answer.question_id, question.question_id
        )));
    }
    validate_receipt_for_fusion(receipt, &answer.value)?;
    question
        .validate()
        .map_err(|err| FusionError::InvalidInput(format!("invalid bound question: {err}")))?;
    answer
        .validate()
        .map_err(|err| FusionError::InvalidInput(format!("invalid bound answer: {err}")))?;
    validate_answer_matches_question(question, &answer.value)?;
    if !receipt.answers.is_empty() && !receipt.answers.iter().any(|a| a == answer) {
        return Err(FusionError::InvalidInput(format!(
            "bound answer for question {:?} is not present in receipt.answers",
            answer.question_id
        )));
    }
    if let ObserverAnswerValue::Heatmap2d(heatmap) = &answer.value
        && heatmap.mask_binding_digest != receipt.mask_binding_digest
    {
        return Err(FusionError::InvalidInput(
            "answer.heatmap.mask_binding_digest does not match receipt.mask_binding_digest"
                .to_owned(),
        ));
    }

    let projected = project_answer(&question.target_projection, &answer.value)?;
    let model_drift = binding.and_then(|b| {
        let same_binding_identity = b.manifest.validate().is_ok()
            && b.manifest.provider_id == receipt.lineage.provider_id
            && b.manifest.question_contract_digest == receipt.question_contract_digest
            && b.manifest.question_id == question.question_id;
        same_binding_identity
            .then(|| b.manifest.check_model_drift(&receipt.lineage))
            .flatten()
    });

    let non_bracket_state = match receipt.knowledge_state {
        KnowledgeState::Known | KnowledgeState::Estimated | KnowledgeState::Unknown => {
            KnowledgeState::Unknown
        }
        degraded => degraded,
    };
    let (calibration, knowledge_state) = match &projected {
        ProjectedScore::Abstained { reason_code } => (
            Calibration::Uncalibrated {
                reason: bounded_reason("observer_abstained:", reason_code),
            },
            non_bracket_state,
        ),
        ProjectedScore::Indeterminate { reason } => (
            Calibration::Uncalibrated {
                reason: bounded_reason(reason, ""),
            },
            KnowledgeState::Indeterminate,
        ),
        ProjectedScore::AdvisoryOnly { reason } => (
            Calibration::Uncalibrated {
                reason: bounded_reason(reason, ""),
            },
            non_bracket_state,
        ),
        ProjectedScore::Bracket { lo_ppm, hi_ppm } => {
            if !matches!(
                receipt.knowledge_state,
                KnowledgeState::Estimated | KnowledgeState::Known
            ) {
                (
                    Calibration::Uncalibrated {
                        reason: bounded_reason(
                            "observer_receipt_state:",
                            receipt.knowledge_state.as_str(),
                        ),
                    },
                    receipt.knowledge_state,
                )
            } else if let Some(drift) = &model_drift {
                let detail = format!(
                    "{}->{}",
                    drift.expected_resolved_model, drift.observed_resolved_model
                );
                (
                    Calibration::Uncalibrated {
                        reason: bounded_reason("observer_model_drift:", &detail),
                    },
                    KnowledgeState::Unknown,
                )
            } else if receipt.lineage.unpinned_lab_alias
                || is_unpinned_model_alias(&receipt.lineage.resolved_model)
                || is_unpinned_model_alias(&receipt.lineage.requested_model)
            {
                (
                    Calibration::Uncalibrated {
                        reason: "observer_unpinned_model_alias".to_owned(),
                    },
                    KnowledgeState::Unknown,
                )
            } else if !receipt.lineage.license_approved {
                (
                    Calibration::Uncalibrated {
                        reason: "observer_license_not_approved".to_owned(),
                    },
                    KnowledgeState::Unknown,
                )
            } else if let Some(b) = binding {
                if b.manifest.validate().is_err() {
                    (
                        Calibration::Uncalibrated {
                            reason: "observer_invalid_calibration_manifest".to_owned(),
                        },
                        KnowledgeState::Unknown,
                    )
                } else if let Some(axis) = check_manifest_non_model_axes(b, receipt, question) {
                    (
                        Calibration::Uncalibrated {
                            reason: bounded_reason("observer_calibration_mismatch:", axis),
                        },
                        KnowledgeState::Unknown,
                    )
                } else {
                    let cal = calibrate_score_bracket(b.calibration, *lo_ppm, *hi_ppm)?;
                    let state = match cal {
                        Calibration::Calibrated { .. } => KnowledgeState::Estimated,
                        Calibration::Uncalibrated { .. } => KnowledgeState::Unknown,
                    };
                    (cal, state)
                }
            } else {
                (
                    Calibration::Uncalibrated {
                        reason: "observer_uncalibrated_missing_manifest".to_owned(),
                    },
                    KnowledgeState::Unknown,
                )
            }
        }
    };

    let item = EvidenceItem {
        id: evidence_id.to_owned(),
        sensor: receipt.sensor_id.as_str().to_owned(),
        failure_domains,
        calibration,
        observability: Observability::Observed,
    };
    Ok(ProjectedObserverEvidence {
        projected,
        knowledge_state,
        item,
        model_drift,
    })
}

// ---------------------------------------------------------------------------
// 3. Unified failure-domain builder (<= 16, INV-055)
// ---------------------------------------------------------------------------

/// Input parameters for [`build_observer_failure_domains`].
#[derive(Clone, Copy, Debug)]
pub struct ObserverDomainParams<'a> {
    /// Immutable observer model lineage providing provider, family, backbone, and training slots.
    pub lineage: &'a ObserverLineage,
    /// Optional `(session_id, memory_epoch)` generating `observer:sess:<16hex>:e<epoch>`.
    pub session_epoch: Option<(&'a str, u64)>,
    /// Optional `(edge_px, jpeg_quality)` generating family-scoped
    /// `observer:fpre:<model_family>:<edge>x<quality>`.
    pub frame_preprocess: Option<(u32, u8)>,
    /// Caller-supplied physical/infrastructure failure domains (`<= 10` distinct non-`egress:`
    /// entries). Any `egress:<zone>` entry is diverted into `availability_ablation_tags`.
    pub infra_domains: &'a [&'a str],
    /// Optional WAN egress zone names (emitted as `egress:<zone>` inside
    /// `availability_ablation_tags`, never inside `failure_domains`).
    pub egress_zones: &'a [&'a str],
}

/// Failure domains (`<= 16`) and segregated availability-ablation tags for one observer item.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverDomainBuild {
    /// Deduplicated positive-correlation failure domains (`<= 6` observer + `<= 10` infra <= `16`).
    /// Never contains `egress:<zone>`.
    pub failure_domains: Vec<String>,
    /// Deduplicated `egress:<zone>` availability-only tags reserved for [`crate::ablate`].
    pub availability_ablation_tags: Vec<String>,
}

impl ObserverDomainBuild {
    /// Returns [`Self::failure_domains`] as a [`BTreeSet`] for [`EvidenceItem::failure_domains`].
    #[must_use]
    pub fn failure_domains_set(&self) -> BTreeSet<String> {
        self.failure_domains.iter().cloned().collect()
    }
}

fn validate_domain_slot(slot: &str, label: &str) -> Result<(), FusionError> {
    if !is_valid_ascii_token(slot, MAX_TEXT) {
        return Err(FusionError::InvalidInput(format!(
            "{label} {slot:?} must be printable ASCII (1..={MAX_TEXT} bytes)"
        )));
    }
    Ok(())
}

fn normalize_egress_tag(raw: &str) -> Result<String, FusionError> {
    let zone = if has_egress_prefix_ignore_ascii_case(raw) {
        raw.get(EGRESS_PREFIX.len()..).unwrap_or("")
    } else {
        raw
    };
    if !is_valid_ascii_token(zone, MAX_TEXT) {
        return Err(FusionError::InvalidInput(format!(
            "egress zone {raw:?} must be non-empty printable ASCII"
        )));
    }
    let zone_lower = zone.to_ascii_lowercase();
    let tag = format!("{EGRESS_PREFIX}{zone_lower}");
    validate_domain_slot(&tag, "egress availability tag")?;
    Ok(tag)
}

/// Builds the canonical `<= 16` failure-domain vector and segregated `egress:<zone>` availability
/// ablation tags for one semantic observer evidence item (`INV-055`).
///
/// Generates up to [`MAX_OBSERVER_FAILURE_DOMAINS`] (`6`) observer slots:
/// 1. `observer:prov:<provider_id>`
/// 2. `observer:fam:<model_family>`
/// 3. `observer:bb:<backbone_family>`
/// 4. `observer:lin:<training_lineage>`
/// 5. `observer:sess:<16-hex-sha256-of-session_id>:e<memory_epoch>` (when `session_epoch` is `Some`)
/// 6. `observer:fpre:<model_family>:<edge>x<quality>` (when `frame_preprocess` is `Some`)
///
/// Then appends up to [`MAX_INFRA_FAILURE_DOMAINS`] (`10`) distinct physical/infrastructure
/// domains, failing closed on overflow (`> 10` infra or `> 16` total). Any `egress:<zone>` label
/// is placed strictly in [`ObserverDomainBuild::availability_ablation_tags`].
///
/// # Errors
///
/// Returns [`FusionError::InvalidInput`] if any identifier is malformed, `frame_preprocess` has
/// `edge == 0` or `quality` outside `1..=100`, or the domain budget is exceeded.
pub fn build_observer_failure_domains(
    params: ObserverDomainParams<'_>,
) -> Result<ObserverDomainBuild, FusionError> {
    let lineage = params.lineage;
    for (label, value) in [
        ("provider_id", lineage.provider_id.as_str()),
        ("model_family", lineage.model_family.as_str()),
        ("backbone_family", lineage.backbone_family.as_str()),
        ("training_lineage", lineage.training_lineage.as_str()),
    ] {
        if !is_valid_ascii_token(value, MAX_OBSERVER_LINEAGE_FIELD_BYTES) {
            return Err(FusionError::InvalidInput(format!(
                "lineage {label} {value:?} must be printable ASCII (1..={MAX_OBSERVER_LINEAGE_FIELD_BYTES} bytes)"
            )));
        }
    }

    let mut observer_slots = Vec::with_capacity(MAX_OBSERVER_FAILURE_DOMAINS);
    let mut seen_domains = BTreeSet::new();

    let mut push_observer = |slot: String, label: &str| -> Result<(), FusionError> {
        validate_domain_slot(&slot, label)?;
        if seen_domains.insert(slot.clone()) {
            observer_slots.push(slot);
        }
        Ok(())
    };

    let provider_id = lineage.provider_id.to_ascii_lowercase();
    let model_family = lineage.model_family.to_ascii_lowercase();
    let backbone_family = lineage.backbone_family.to_ascii_lowercase();
    let training_lineage = lineage.training_lineage.to_ascii_lowercase();

    push_observer(
        format!("observer:prov:{provider_id}"),
        "observer provider slot",
    )?;
    push_observer(
        format!("{OBSERVER_FAMILY_PREFIX}{model_family}"),
        "observer family slot",
    )?;
    push_observer(
        format!("observer:bb:{backbone_family}"),
        "observer backbone slot",
    )?;
    push_observer(
        format!("observer:lin:{training_lineage}"),
        "observer lineage slot",
    )?;

    if let Some((session_id, memory_epoch)) = params.session_epoch {
        if session_id.is_empty() || session_id.chars().any(char::is_control) {
            return Err(FusionError::InvalidInput(
                "session_id must be non-empty and free of control characters".to_owned(),
            ));
        }
        let digest = ContentDigest::sha256(session_id.as_bytes());
        let mut sess_slot = String::with_capacity(14 + 16 + 2 + 20);
        sess_slot.push_str("observer:sess:");
        append_lower_hex(&digest.bytes()[..8], &mut sess_slot);
        sess_slot.push_str(":e");
        sess_slot.push_str(&memory_epoch.to_string());
        push_observer(sess_slot, "observer session slot")?;
    }

    if let Some((edge, quality)) = params.frame_preprocess {
        if edge == 0 || !(1..=100).contains(&quality) {
            return Err(FusionError::InvalidInput(format!(
                "frame_preprocess ({edge}x{quality}) requires edge > 0 and quality in 1..=100"
            )));
        }
        push_observer(
            format!("observer:fpre:{model_family}:{edge}x{quality}"),
            "observer preprocess slot",
        )?;
    }

    if observer_slots.len() > MAX_OBSERVER_FAILURE_DOMAINS {
        return Err(FusionError::InvalidInput(format!(
            "observer failure domains exceeded {MAX_OBSERVER_FAILURE_DOMAINS}"
        )));
    }

    let mut ablation_set = BTreeSet::new();
    let mut infra_set = BTreeSet::new();
    for &raw in params.infra_domains {
        if has_egress_prefix_ignore_ascii_case(raw) {
            ablation_set.insert(normalize_egress_tag(raw)?);
            continue;
        }
        validate_domain_slot(raw, "infrastructure failure domain")?;
        let normalized = raw.to_ascii_lowercase();
        if !seen_domains.contains(&normalized) {
            infra_set.insert(normalized);
        }
    }
    for &zone in params.egress_zones {
        ablation_set.insert(normalize_egress_tag(zone)?);
    }

    if infra_set.len() > MAX_INFRA_FAILURE_DOMAINS {
        return Err(FusionError::InvalidInput(format!(
            "infrastructure failure domain count {} exceeds MAX_INFRA_FAILURE_DOMAINS ({MAX_INFRA_FAILURE_DOMAINS})",
            infra_set.len()
        )));
    }

    let mut failure_domains = observer_slots;
    failure_domains.extend(infra_set);
    if failure_domains.len() > MAX_DOMAINS_PER_ITEM {
        return Err(FusionError::InvalidInput(format!(
            "total failure domain count {} exceeds MAX_DOMAINS_PER_ITEM ({MAX_DOMAINS_PER_ITEM})",
            failure_domains.len()
        )));
    }

    Ok(ObserverDomainBuild {
        failure_domains,
        availability_ablation_tags: ablation_set.into_iter().collect(),
    })
}

// ---------------------------------------------------------------------------
// 4. 2x2 transitive union-find dual-axis report
// ---------------------------------------------------------------------------

/// Corroboration classification derived strictly **after** full-graph [`crate::fuse`].
///
/// # Spatial Triangulation Disclaimer
///
/// Geometric triangulation over same-family multi-camera detections (for example in `fss-twin`)
/// is strictly a **spatial consistency gate**, never an independent log-likelihood-ratio cluster.
/// Same-family multi-camera agreement yields [`Self::SharedModelMultiCamera`], never
/// [`Self::Corroborated`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CorroborationAxisVerdict {
    /// At least one calibrated observed cluster or item contradicts or conflicts with the
    /// hypothesis; corroboration is strictly blocked.
    Contradicted,
    /// Zero contradictions exist anywhere in the full evidence graph, and at least one pair of
    /// calibrated observed supporting items has strictly pairwise-disjoint complete failure-domain
    /// sets (including intrinsic `sensor:<id>`).
    Corroborated {
        /// Lexicographically smallest canonical pair `(id_a, id_b)` of pairwise-disjoint
        /// calibrated supporting items.
        witness_pair: (String, String),
    },
    /// Two or more distinct physical sensors support the hypothesis without contradiction, but
    /// share at least one observer model-lineage domain (`observer:fam:*`, `observer:bb:*`,
    /// `observer:lin:*`, or `observer:prov:*`) and have **no** pairwise-disjoint supporting
    /// witness. **NOT** independent corroboration!
    SharedModelMultiCamera {
        /// Shared failure domains linking the distinct-sensor supporting pairs.
        shared_domains: BTreeSet<String>,
        /// Distinct physical sensor identities participating in same-family support.
        sensor_ids: BTreeSet<String>,
    },
    /// At least one calibrated observed supporting item exists, without contradiction, cross-family
    /// corroboration, or same-family multi-camera agreement.
    SingleDomainOnly,
    /// No calibrated observed supporting item (`llr.lo() > 0`) exists.
    NoSupportingEvidence,
}

impl CorroborationAxisVerdict {
    /// Stable lowercase snake_case spelling.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Contradicted => "contradicted",
            Self::Corroborated { .. } => "corroborated",
            Self::SharedModelMultiCamera { .. } => "shared_model_multi_camera",
            Self::SingleDomainOnly => "single_domain_only",
            Self::NoSupportingEvidence => "no_supporting_evidence",
        }
    }

    /// Returns `true` iff this verdict certifies strict pairwise-disjoint corroboration.
    #[must_use]
    pub const fn is_corroborated(&self) -> bool {
        matches!(self, Self::Corroborated { .. })
    }
}

/// Complete dual-axis corroboration report pairing the unchanged full-graph [`FusionOutcome`] with
/// pairwise-disjoint bipartite witness classification (`INV-055`).
///
/// Resolves the 2×2 transitive union-find deadlock (for example `{front, side} × {span-03, yolox}`
/// collapsing into `1` transitive connected component) without hiding any contradiction and without
/// letting same-family multi-camera agreement (or geometric triangulation over same-family
/// detections) masquerade as independent corroboration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DualAxisFusionReport {
    /// Unchanged full-graph result from [`crate::fuse`].
    pub full_graph: FusionOutcome,
    /// Dual-axis corroboration classification.
    pub verdict: CorroborationAxisVerdict,
    /// `true` iff [`Self::verdict`] is [`CorroborationAxisVerdict::Corroborated`] despite
    /// `full_graph.supporting_clusters < 2` (transitive bridge broken by a strictly disjoint pair).
    pub resolved_transitive_bridge: bool,
    /// Deterministic explanation string suitable for `AOP-011 explain`.
    pub cluster_explanation: String,
}

fn is_observer_model_lineage_domain(domain: &str) -> bool {
    domain.starts_with(OBSERVER_FAMILY_PREFIX)
        || domain.starts_with("observer:bb:")
        || domain.starts_with("observer:lin:")
        || domain.starts_with("observer:prov:")
}

/// Runs full-graph [`crate::fuse`] on `query` first, then computes the dual-axis corroboration
/// verdict over all calibrated observed evidence items.
///
/// Geometric triangulation over same-family multi-camera detections is a spatial consistency gate
/// only and is never counted as an independent LLR cluster.
///
/// # Errors
///
/// Propagates any [`FusionError`] returned by [`crate::fuse`].
pub fn fuse_with_dual_axis(query: &FusionQuery) -> Result<DualAxisFusionReport, FusionError> {
    let full_graph = fuse(query)?;

    let mut calibrated_observed: Vec<(&EvidenceItem, LlrInterval, BTreeSet<String>)> = query
        .evidence
        .iter()
        .filter_map(|item| match (&item.observability, &item.calibration) {
            (Observability::Observed, Calibration::Calibrated { llr, .. }) => Some((
                item,
                *llr,
                effective_domains(&item.sensor, &item.failure_domains),
            )),
            _ => None,
        })
        .collect();
    calibrated_observed.sort_by(|a, b| a.0.id.cmp(&b.0.id));

    let cluster_conflict = full_graph.contradicting_clusters > 0
        || full_graph.clusters.iter().any(|cluster| {
            matches!(
                cluster.direction,
                ClusterDirection::Contradicts | ClusterDirection::Conflicted
            )
        });
    let item_contradicts = calibrated_observed.iter().any(|(_, llr, _)| llr.lo() < 0);

    if cluster_conflict || item_contradicts {
        return Ok(DualAxisFusionReport {
            cluster_explanation: format!(
                "contradicted in full graph (clusters={}, contradicting_clusters={}, knowledge_state={})",
                full_graph.clusters.len(),
                full_graph.contradicting_clusters,
                full_graph.knowledge_state
            ),
            full_graph,
            verdict: CorroborationAxisVerdict::Contradicted,
            resolved_transitive_bridge: false,
        });
    }

    let supporting: Vec<(&EvidenceItem, BTreeSet<String>)> = calibrated_observed
        .into_iter()
        .filter_map(|(item, llr, domains)| (llr.lo() > 0).then_some((item, domains)))
        .collect();

    if supporting.is_empty() {
        return Ok(DualAxisFusionReport {
            cluster_explanation: "no calibrated observed supporting evidence".to_owned(),
            full_graph,
            verdict: CorroborationAxisVerdict::NoSupportingEvidence,
            resolved_transitive_bridge: false,
        });
    }

    // Search in ascending identity order for the unique lexicographically smallest pair of
    // calibrated supporting items with strictly disjoint complete failure-domain sets.
    let mut witness_pair: Option<(String, String)> = None;
    'search: for (i, (item_a, domains_a)) in supporting.iter().enumerate() {
        for (item_b, domains_b) in supporting.iter().skip(i + 1) {
            if domains_a.is_disjoint(domains_b) {
                witness_pair = Some((item_a.id.clone(), item_b.id.clone()));
                break 'search;
            }
        }
    }

    if let Some((id_a, id_b)) = witness_pair {
        let resolved_transitive_bridge = full_graph.supporting_clusters < 2;
        let cluster_explanation = if resolved_transitive_bridge {
            format!(
                "corroborated via strictly pairwise-disjoint bipartite witness ({id_a}, {id_b}) breaking transitive union-find bridge (full_graph_supporting_clusters={})",
                full_graph.supporting_clusters
            )
        } else {
            format!(
                "corroborated across {} full-graph independent supporting clusters (witness ({id_a}, {id_b}))",
                full_graph.supporting_clusters
            )
        };
        return Ok(DualAxisFusionReport {
            full_graph,
            verdict: CorroborationAxisVerdict::Corroborated {
                witness_pair: (id_a, id_b),
            },
            resolved_transitive_bridge,
            cluster_explanation,
        });
    }

    // No pairwise-disjoint pair exists: distinguish same-family multi-camera support from single-domain.
    let mut shared_domains = BTreeSet::new();
    let mut sensor_ids = BTreeSet::new();
    for (i, (item_a, domains_a)) in supporting.iter().enumerate() {
        for (item_b, domains_b) in supporting.iter().skip(i + 1) {
            if item_a.sensor == item_b.sensor {
                continue;
            }
            let shares_model_lineage = domains_a
                .intersection(domains_b)
                .any(|domain| is_observer_model_lineage_domain(domain));
            if shares_model_lineage {
                sensor_ids.insert(item_a.sensor.clone());
                sensor_ids.insert(item_b.sensor.clone());
                for shared in domains_a.intersection(domains_b) {
                    shared_domains.insert(shared.clone());
                }
            }
        }
    }

    if sensor_ids.len() >= 2 && !shared_domains.is_empty() {
        let cluster_explanation = format!(
            "shared_model_multi_camera across {} sensors sharing {} domain(s); not independently corroborated (triangulation is a spatial gate only)",
            sensor_ids.len(),
            shared_domains.len()
        );
        return Ok(DualAxisFusionReport {
            full_graph,
            verdict: CorroborationAxisVerdict::SharedModelMultiCamera {
                shared_domains,
                sensor_ids,
            },
            resolved_transitive_bridge: false,
            cluster_explanation,
        });
    }

    Ok(DualAxisFusionReport {
        cluster_explanation: format!(
            "single_domain_only ({} calibrated supporting item(s), zero pairwise-disjoint pair)",
            supporting.len()
        ),
        full_graph,
        verdict: CorroborationAxisVerdict::SingleDomainOnly,
        resolved_transitive_bridge: false,
    })
}

// ---------------------------------------------------------------------------
// 5. Additive milliban SequentialEProcess, hull collapse, tempering & resets
// ---------------------------------------------------------------------------

/// Measured held-out episode false-alarm summary produced by an `SSO-18` disjoint calibration fold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmpiricalEpisodeArlProof {
    /// Measured false alarms per camera-day multiplied by `1_000`.
    pub measured_fa_per_cam_day_milli: u32,
    /// Finite-sample upper confidence bound (e.g. Clopper-Pearson/Poisson) multiplied by `1_000`.
    pub upper_bound_milli: u32,
    /// Held-out evaluation episode count (`>= 1`).
    pub calibration_episodes: u32,
}

impl EmpiricalEpisodeArlProof {
    /// Validates non-zero episode count and ordered bound (`upper_bound_milli >= measured`).
    ///
    /// # Errors
    ///
    /// Returns [`FusionError::InvalidPolicy`] when invalid.
    pub fn validate(&self) -> Result<(), FusionError> {
        if self.calibration_episodes == 0 {
            return Err(FusionError::InvalidPolicy(
                "empirical ARL proof requires calibration_episodes >= 1".to_owned(),
            ));
        }
        if self.upper_bound_milli < self.measured_fa_per_cam_day_milli {
            return Err(FusionError::InvalidPolicy(
                "empirical ARL upper_bound_milli must be >= measured_fa_per_cam_day_milli"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Honest statistical qualification tag attached to sequential observer accumulation.
///
/// Unconditional Ville's inequality does **not** hold under recurrent hidden state,
/// `floor_mban = 0` CUSUM floor clamping, ceiling clamping, regime resets, or marginal
/// (non-simultaneous) per-bin Wilson bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatisticalValidityStatus {
    /// Conditional sequential score only; carries **no** unconditional lifetime false-alarm claim.
    NominalConditionalScoreOnly,
    /// Paired with a held-out empirical episode false-alarm rate and upper bound (`SSO-18`).
    EmpiricallyCalibratedEpisodeArl {
        /// Measured false alarms per camera-day multiplied by `1_000`.
        measured_fa_per_cam_day_milli: u32,
        /// Finite-sample upper confidence bound multiplied by `1_000`.
        upper_bound_milli: u32,
        /// Number of held-out evaluation episodes (`>= 1`).
        calibration_episodes: u32,
    },
    /// Unclamped (zero floor/ceiling clamp hits), reset-free, stateless, simultaneously bounded,
    /// and conditionally independent step sequence qualified as a test supermartingale.
    QualifiedTestSupermartingale,
}

/// Collapses contiguous beats inside one stateful `memory_epoch` on one sensor via their **exact**
/// [`LlrInterval::hull`] (`[min lo, max hi]`, never median or quantile).
///
/// # Errors
///
/// Returns [`FusionError::InvalidInput`] if `intervals` is empty.
pub fn collapse_epoch_beats_hull(intervals: &[LlrInterval]) -> Result<LlrInterval, FusionError> {
    let Some((&first, rest)) = intervals.split_first() else {
        return Err(FusionError::InvalidInput(
            "cannot compute hull of empty observer epoch beat slice".to_owned(),
        ));
    };
    let mut acc = first;
    for &interval in rest {
        acc = acc.hull(interval);
    }
    Ok(acc)
}

/// Applies positive-side-only tempering to `interval`, capping both bounds above by
/// `max_step_pos_mban` while **never** clamping negative log-likelihood ratios upward.
///
/// Clamping negative LLRs upward inflates $\mathbb{E}_{H_0}[e_t]$ above `1` and invalidates
/// supermartingale calibration; therefore only positive excursions are tempered.
///
/// # Errors
///
/// Returns [`FusionError::InvalidPolicy`] when `max_step_pos_mban <= 0`.
pub fn temper_positive_only(
    interval: LlrInterval,
    max_step_pos_mban: i64,
) -> Result<LlrInterval, FusionError> {
    if max_step_pos_mban <= 0 {
        return Err(FusionError::InvalidPolicy(
            "max_step_pos_mban must be > 0".to_owned(),
        ));
    }
    let lo = interval.lo().min(max_step_pos_mban);
    let hi = interval.hi().min(max_step_pos_mban);
    LlrInterval::new(lo, hi)
}

/// Qualification assumptions declared when instantiating an [`EpisodeObserverEProcess`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EpisodeQualification {
    /// Whether any observation in this episode uses stateful recurrent observer memory.
    pub stateful_memory_used: bool,
    /// Whether calibration bin bounds are jointly simultaneous (not marginal Wilson bounds).
    pub simultaneous_bounds_verified: bool,
    /// Whether step increments are qualified conditionally independent under `H_0`.
    pub conditional_independence_verified: bool,
    /// Optional held-out empirical episode ARL proof (`SSO-18`).
    pub empirical_arl: Option<EmpiricalEpisodeArlProof>,
}

/// Episode-scoped wrapper around [`UniqueSourceEProcess`] that prevents non-refillable
/// [`crate::MAX_UNIQUE_SOURCES`] (`4_096`) exhaustion across long-running daemons and tracks the
/// exact predicates required for [`StatisticalValidityStatus::QualifiedTestSupermartingale`].
#[derive(Clone, Debug)]
pub struct EpisodeObserverEProcess {
    inner: UniqueSourceEProcess,
    saw_clamp_hit: bool,
    reset_count: u64,
    stateful_memory_used: bool,
    simultaneous_bounds_verified: bool,
    conditional_independence_verified: bool,
    empirical_arl: Option<EmpiricalEpisodeArlProof>,
}

impl EpisodeObserverEProcess {
    /// Creates a new episode-scoped source-once sequential observer accumulator.
    ///
    /// # Errors
    ///
    /// Returns [`UniqueSourceError`] if the underlying [`UniqueSourceEProcess`] configuration,
    /// hypothesis, `source_limit`, or [`EmpiricalEpisodeArlProof`] is invalid.
    pub fn new(
        hypothesis_id: impl Into<String>,
        config: EProcessConfig,
        source_limit: usize,
        qualification: EpisodeQualification,
    ) -> Result<Self, UniqueSourceError> {
        if let Some(proof) = qualification.empirical_arl {
            proof.validate()?;
        }
        let inner = UniqueSourceEProcess::new(hypothesis_id, config, source_limit)?;
        Ok(Self {
            inner,
            saw_clamp_hit: false,
            reset_count: 0,
            stateful_memory_used: qualification.stateful_memory_used,
            simultaneous_bounds_verified: qualification.simultaneous_bounds_verified,
            conditional_independence_verified: qualification.conditional_independence_verified,
            empirical_arl: qualification.empirical_arl,
        })
    }

    /// Returns a read-only reference to the wrapped [`UniqueSourceEProcess`].
    #[must_use]
    pub const fn inner(&self) -> &UniqueSourceEProcess {
        &self.inner
    }

    /// Returns the number of distinct numeric sources admitted in this episode.
    #[must_use]
    pub fn sources_seen(&self) -> usize {
        self.inner.sources_seen()
    }

    /// Returns the configured episode numeric source allowance (`<= MAX_UNIQUE_SOURCES`).
    #[must_use]
    pub const fn source_limit(&self) -> usize {
        self.inner.source_limit()
    }

    /// Returns `true` if any accepted observation was strictly clamped by `floor_mban` or
    /// `ceiling_mban`, or triggered CUSUM floor clearing of supporting clusters.
    #[must_use]
    pub const fn saw_clamp_hit(&self) -> bool {
        self.saw_clamp_hit
    }

    /// Returns the number of regime resets performed in this episode.
    #[must_use]
    pub const fn reset_count(&self) -> u64 {
        self.reset_count
    }

    /// Returns `true` if stateful recurrent memory was declared for this episode or any step.
    #[must_use]
    pub const fn stateful_memory_used(&self) -> bool {
        self.stateful_memory_used
    }

    /// Returns `true` if simultaneous calibration bounds were declared verified.
    #[must_use]
    pub const fn simultaneous_bounds_verified(&self) -> bool {
        self.simultaneous_bounds_verified
    }

    /// Returns `true` if conditional step independence was declared verified.
    #[must_use]
    pub const fn conditional_independence_verified(&self) -> bool {
        self.conditional_independence_verified
    }

    /// Records that stateful recurrent observer memory entered this episode (irreversible for
    /// this episode instance).
    pub fn mark_stateful_memory_used(&mut self) {
        self.stateful_memory_used = true;
    }

    /// Computes the honest [`StatisticalValidityStatus`] for this episode.
    ///
    /// Returns [`StatisticalValidityStatus::QualifiedTestSupermartingale`] **only** when
    /// `!saw_clamp_hit && reset_count == 0 && !stateful_memory_used && simultaneous_bounds_verified
    /// && conditional_independence_verified`.
    #[must_use]
    pub const fn validity_status(&self) -> StatisticalValidityStatus {
        if !self.saw_clamp_hit
            && self.reset_count == 0
            && !self.stateful_memory_used
            && self.simultaneous_bounds_verified
            && self.conditional_independence_verified
        {
            StatisticalValidityStatus::QualifiedTestSupermartingale
        } else if let Some(proof) = self.empirical_arl {
            StatisticalValidityStatus::EmpiricallyCalibratedEpisodeArl {
                measured_fa_per_cam_day_milli: proof.measured_fa_per_cam_day_milli,
                upper_bound_milli: proof.upper_bound_milli,
                calibration_episodes: proof.calibration_episodes,
            }
        } else {
            StatisticalValidityStatus::NominalConditionalScoreOnly
        }
    }

    /// Advances the episode accumulator via [`UniqueSourceEProcess::observe_step`], recording any
    /// `floor_mban` or `ceiling_mban` saturation hit.
    ///
    /// # Errors
    ///
    /// Leaves all state unchanged on any [`UniqueSourceError`] refusal.
    pub fn observe_step(
        &mut self,
        query: &FusionQuery,
        bindings: &BTreeMap<String, Option<ContentDigest>>,
    ) -> Result<(FusionOutcome, UniqueSourceStepOutcome), UniqueSourceError> {
        self.observe_step_with_memory(query, bindings, false)
    }

    /// Advances the episode accumulator while explicitly flagging whether `query` includes any
    /// stateful recurrent observer beat.
    ///
    /// # Errors
    ///
    /// Leaves all state unchanged on any [`UniqueSourceError`] refusal.
    pub fn observe_step_with_memory(
        &mut self,
        query: &FusionQuery,
        bindings: &BTreeMap<String, Option<ContentDigest>>,
        step_used_stateful_memory: bool,
    ) -> Result<(FusionOutcome, UniqueSourceStepOutcome), UniqueSourceError> {
        let before = self.inner.accumulator().accumulated_llr();
        let before_clusters = self.inner.accumulator().independent_supporting_clusters();
        let (fusion, outcome) = self.inner.observe_step(query, bindings)?;
        let step = outcome.step();
        let after = step.accumulated_llr;
        let after_clusters = step.independent_supporting_clusters;
        let delta = step.step_delta_llr;

        let unclamped_lo = before.lo().checked_add(delta.lo());
        let unclamped_hi = before.hi().checked_add(delta.hi());
        let clamped = unclamped_lo != Some(after.lo()) || unclamped_hi != Some(after.hi());
        let floor_cleared_clusters = before_clusters > 0 && after_clusters == 0;
        if clamped || floor_cleared_clusters {
            self.saw_clamp_hit = true;
        }
        if step_used_stateful_memory {
            self.stateful_memory_used = true;
        }
        Ok((fusion, outcome))
    }

    /// Resets the numerical accumulator with a v1 [`RegimeResetReason`] and increments
    /// `reset_count` (disqualifying unconditional test-supermartingale status).
    pub fn reset_regime(&mut self, reason: RegimeResetReason) -> UniqueSourceStepOutcome {
        self.reset_count = self.reset_count.saturating_add(1);
        self.inner.reset_regime(reason)
    }

    /// Resets the numerical accumulator from a semantic observer [`ObserverResetReason`], mapped
    /// onto frozen v1 [`RegimeResetReason`] wire tags (`1..=3`).
    pub fn reset_observer_regime(
        &mut self,
        reason: &ObserverResetReason,
        sensor: &str,
        gap_ns: u64,
    ) -> UniqueSourceStepOutcome {
        self.reset_regime(to_eprocess_reset_reason_with_context(
            reason, sensor, gap_ns,
        ))
    }

    /// Exports the frozen v1 binary checkpoint of the wrapped [`UniqueSourceEProcess`].
    ///
    /// # Errors
    ///
    /// Propagates [`UniqueSourceCheckpointError`].
    pub fn checkpoint(&self) -> Result<UniqueSourceCheckpoint, UniqueSourceCheckpointError> {
        self.inner.checkpoint()
    }
}

/// Deterministically maps all 17 [`ObserverResetReason`] variants onto the 3 frozen v1
/// [`RegimeResetReason`] variants, keeping checkpoint binary wire tags (`0 => None`,
/// `1 => SensorHealthDegraded`, `2 => ClockContinuityBroken`, `3 => OperatorReset`) unchanged.
#[must_use]
pub fn to_eprocess_reset_reason(reason: &ObserverResetReason) -> RegimeResetReason {
    to_eprocess_reset_reason_with_context(reason, "observer", 0)
}

/// Variant of [`to_eprocess_reset_reason`] that attaches concrete `sensor` and `gap_ns` context
/// for [`RegimeResetReason::SensorHealthDegraded`] and
/// [`RegimeResetReason::ClockContinuityBroken`].
#[must_use]
pub fn to_eprocess_reset_reason_with_context(
    reason: &ObserverResetReason,
    sensor: &str,
    gap_ns: u64,
) -> RegimeResetReason {
    let sensor_label = if sensor.is_empty() {
        "observer".to_owned()
    } else {
        sensor.to_owned()
    };
    let tagged = format!("observer:{}", reason.as_str());
    match *reason {
        ObserverResetReason::SensorDegraded
        | ObserverResetReason::StreamResolutionOrGenerationChanged => {
            RegimeResetReason::SensorHealthDegraded {
                sensor: sensor_label,
                reason: tagged,
            }
        }
        ObserverResetReason::CoverageGap => RegimeResetReason::ClockContinuityBroken {
            sensor: sensor_label,
            gap_ns,
        },
        ObserverResetReason::PrivacyMaskChanged
        | ObserverResetReason::EgressPolicyChanged
        | ObserverResetReason::OsdMaskChanged
        | ObserverResetReason::PtzMoved
        | ObserverResetReason::PrivacyRefusalActive
        | ObserverResetReason::OperatorPrivacyPause
        | ObserverResetReason::FootageRightsExpired
        | ObserverResetReason::SecretRotatedOrRevoked
        | ObserverResetReason::PolicyRevokedOrDeleted
        | ObserverResetReason::RecurrentDriftDetected
        | ObserverResetReason::ProviderSwitched
        | ObserverResetReason::PeriodicMemoryHygiene
        | ObserverResetReason::SessionClosed
        | ObserverResetReason::OperatorAdjudicatedFalseAlarm => {
            RegimeResetReason::OperatorReset { reason: tagged }
        }
    }
}

// ---------------------------------------------------------------------------
// 6. TemporalSupportClass-aware stateless drift dual-check & prompt-injection
// ---------------------------------------------------------------------------

/// Format of a stateless probe used to cross-check a stateful streaming semantic observer.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DriftCheckProbeKind {
    /// Single static frame.
    SingleFrame,
    /// Multi-frame keyframe burst or contact sheet (`2..=4` frames required for motion questions).
    MultiFrameBurst {
        /// Number of keyframes included in the burst.
        frame_count: u8,
    },
    /// Paired `[anchor_frame, current_frame]` snapshot preserving episodic memory context.
    PairedAnchorAndCurrent,
}

/// Returns `true` iff `probe` is admissible (and eligible for automatic epoch reset on sustained
/// conflict) for a question whose temporal horizon is `support`.
///
/// - [`TemporalSupportClass::SingleFrameObservable`]: allows `SingleFrame`, non-empty
///   `MultiFrameBurst`, and `PairedAnchorAndCurrent`.
/// - [`TemporalSupportClass::ShortWindowMotion`]: **refuses `SingleFrame`**; requires
///   `MultiFrameBurst { frame_count: 2..=4 }` or `PairedAnchorAndCurrent`.
/// - [`TemporalSupportClass::EpisodicMemoryDependent`]: **forbids `SingleFrame`** (and bursts);
///   allows **only** `PairedAnchorAndCurrent` so single-frame checks never wipe episodic history.
#[must_use]
pub const fn is_probe_eligible(support: &TemporalSupportClass, probe: DriftCheckProbeKind) -> bool {
    match *support {
        TemporalSupportClass::SingleFrameObservable => match probe {
            DriftCheckProbeKind::SingleFrame | DriftCheckProbeKind::PairedAnchorAndCurrent => true,
            DriftCheckProbeKind::MultiFrameBurst { frame_count } => frame_count >= 1,
        },
        TemporalSupportClass::ShortWindowMotion { .. } => match probe {
            DriftCheckProbeKind::SingleFrame => false,
            DriftCheckProbeKind::MultiFrameBurst { frame_count } => matches!(frame_count, 2..=4),
            DriftCheckProbeKind::PairedAnchorAndCurrent => true,
        },
        TemporalSupportClass::EpisodicMemoryDependent { .. } => {
            matches!(probe, DriftCheckProbeKind::PairedAnchorAndCurrent)
        }
    }
}

/// Exact integer Total Variation distance `ceil(sum |p_i - q_i| / 2)` in PPM (`0..=1_000_000`).
///
/// For example, `[510_000, 490_000]` vs `[490_000, 510_000]` yields `20_000` (`0.02`), avoiding
/// spurious argmax flip alarms while never truncating odd 1-PPM L1 sums downward.
///
/// # Errors
///
/// Returns [`FusionError::InvalidInput`] if slices are empty, differ in length, or contain any
/// value exceeding `1_000_000` PPM.
pub fn total_variation_distance_ppm(p: &[u32], q: &[u32]) -> Result<u32, FusionError> {
    if p.is_empty() || p.len() != q.len() {
        return Err(FusionError::InvalidInput(
            "total variation distance requires non-empty slices of equal length".to_owned(),
        ));
    }
    let mut l1 = 0_u64;
    for (&a, &b) in p.iter().zip(q.iter()) {
        if a > MAX_SCORE_PPM || b > MAX_SCORE_PPM {
            return Err(FusionError::InvalidInput(
                "probability entry exceeds 1_000_000 PPM".to_owned(),
            ));
        }
        l1 = l1.saturating_add(u64::from(a.abs_diff(b)));
    }
    Ok(l1.div_ceil(2).min(u64::from(MAX_SCORE_PPM)) as u32)
}

/// Exact integer Total Variation distance `ceil(sum_k |p[k] - q[k]| / 2)` in PPM (`0..=1_000_000`)
/// for `Choice` probability maps sharing the exact same key set.
///
/// # Errors
///
/// Returns [`FusionError::InvalidInput`] if maps are empty, differ in key set, or contain any
/// value exceeding `1_000_000` PPM.
pub fn choice_total_variation_distance_ppm(
    p: &BTreeMap<String, u32>,
    q: &BTreeMap<String, u32>,
) -> Result<u32, FusionError> {
    if p.is_empty() || p.len() != q.len() {
        return Err(FusionError::InvalidInput(
            "choice total variation distance requires non-empty maps with matching keys".to_owned(),
        ));
    }
    let mut l1 = 0_u64;
    for (key, &a) in p {
        let Some(&b) = q.get(key) else {
            return Err(FusionError::InvalidInput(format!(
                "choice key {key:?} missing from peer distribution"
            )));
        };
        if a > MAX_SCORE_PPM || b > MAX_SCORE_PPM {
            return Err(FusionError::InvalidInput(
                "choice probability entry exceeds 1_000_000 PPM".to_owned(),
            ));
        }
        l1 = l1.saturating_add(u64::from(a.abs_diff(b)));
    }
    Ok(l1.div_ceil(2).min(u64::from(MAX_SCORE_PPM)) as u32)
}

const fn within_sliding_window(ts: i128, now_ns: i128, window_ns: i128) -> bool {
    window_ns > 0 && now_ns >= ts && now_ns.abs_diff(ts) < (window_ns as u128)
}

/// Strictly isolated quota bucket for stateless drift probes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DriftQuotaKind {
    /// Routine background memory-hygiene probe (never consumes the flip/injection reserve).
    PeriodicHygiene,
    /// Reserved probe triggered by a state flip or local-vs-stream disagreement.
    FlipOrInjection,
}

/// Strictly partitioned sliding 1-hour quota tracker for stateless drift dual-checks.
///
/// Periodic hygiene checks draw solely from `periodic_hygiene_cap` (default `4/hr` with minimum
/// spacing `600s`) and **never** consume `reserved_flip_and_injection_cap` (default `8/hr`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DriftQuotaTracker {
    window_ns: i128,
    periodic_hygiene_cap: u32,
    min_periodic_interval_ns: i128,
    reserved_flip_and_injection_cap: u32,
    periodic_timestamps_ns: Vec<i128>,
    reserved_timestamps_ns: Vec<i128>,
    last_periodic_ns: Option<i128>,
    last_now_ns: Option<i128>,
}

impl Default for DriftQuotaTracker {
    fn default() -> Self {
        Self {
            window_ns: DRIFT_WINDOW_NS,
            periodic_hygiene_cap: DEFAULT_PERIODIC_HYGIENE_CAP_PER_HOUR,
            min_periodic_interval_ns: DEFAULT_MIN_PERIODIC_INTERVAL_NS,
            reserved_flip_and_injection_cap: DEFAULT_RESERVED_FLIP_AND_INJECTION_CAP_PER_HOUR,
            periodic_timestamps_ns: Vec::new(),
            reserved_timestamps_ns: Vec::new(),
            last_periodic_ns: None,
            last_now_ns: None,
        }
    }
}

impl DriftQuotaTracker {
    /// Constructs a partitioned sliding-window quota tracker with explicit bounds.
    ///
    /// # Errors
    ///
    /// Returns [`FusionError::InvalidPolicy`] if `window_ns <= 0`, `min_periodic_interval_ns < 0`,
    /// or either cap exceeds `1_024`.
    pub fn new(
        window_ns: i128,
        periodic_hygiene_cap: u32,
        min_periodic_interval_ns: i128,
        reserved_flip_and_injection_cap: u32,
    ) -> Result<Self, FusionError> {
        if window_ns <= 0 {
            return Err(FusionError::InvalidPolicy(
                "drift quota window_ns must be > 0".to_owned(),
            ));
        }
        if min_periodic_interval_ns < 0 {
            return Err(FusionError::InvalidPolicy(
                "drift quota min_periodic_interval_ns must be >= 0".to_owned(),
            ));
        }
        if periodic_hygiene_cap > MAX_QUOTA_CAP || reserved_flip_and_injection_cap > MAX_QUOTA_CAP {
            return Err(FusionError::InvalidPolicy(format!(
                "drift quota caps must be <= {MAX_QUOTA_CAP}"
            )));
        }
        Ok(Self {
            window_ns,
            periodic_hygiene_cap,
            min_periodic_interval_ns,
            reserved_flip_and_injection_cap,
            periodic_timestamps_ns: Vec::new(),
            reserved_timestamps_ns: Vec::new(),
            last_periodic_ns: None,
            last_now_ns: None,
        })
    }

    /// Configured periodic hygiene cap per sliding window.
    #[must_use]
    pub const fn periodic_hygiene_cap(&self) -> u32 {
        self.periodic_hygiene_cap
    }

    /// Configured minimum spacing between periodic hygiene probes in nanoseconds.
    #[must_use]
    pub const fn min_periodic_interval_ns(&self) -> i128 {
        self.min_periodic_interval_ns
    }

    /// Configured isolated flip/injection reserve cap per sliding window.
    #[must_use]
    pub const fn reserved_flip_and_injection_cap(&self) -> u32 {
        self.reserved_flip_and_injection_cap
    }

    /// Returns the number of remaining probes in `kind`'s sliding window at `now_ns` without
    /// mutating tracker state.
    #[must_use]
    pub fn remaining(&self, kind: DriftQuotaKind, now_ns: i128) -> u32 {
        let effective_now = self.last_now_ns.map_or(now_ns, |last| now_ns.max(last));
        match kind {
            DriftQuotaKind::PeriodicHygiene => {
                let active = self
                    .periodic_timestamps_ns
                    .iter()
                    .filter(|&&ts| within_sliding_window(ts, effective_now, self.window_ns))
                    .count() as u32;
                self.periodic_hygiene_cap.saturating_sub(active)
            }
            DriftQuotaKind::FlipOrInjection => {
                let active = self
                    .reserved_timestamps_ns
                    .iter()
                    .filter(|&&ts| within_sliding_window(ts, effective_now, self.window_ns))
                    .count() as u32;
                self.reserved_flip_and_injection_cap.saturating_sub(active)
            }
        }
    }

    fn prune(&mut self, now_ns: i128) {
        let window_ns = self.window_ns;
        self.periodic_timestamps_ns
            .retain(|&ts| within_sliding_window(ts, now_ns, window_ns));
        self.reserved_timestamps_ns
            .retain(|&ts| within_sliding_window(ts, now_ns, window_ns));
    }

    /// Attempts to consume one slot from `kind` at monotonic timestamp `now_ns`.
    ///
    /// Returns `Ok(true)` if admitted, `Ok(false)` if the bucket's cap or minimum periodic
    /// interval refuses the probe.
    ///
    /// # Errors
    ///
    /// Returns [`FusionError::InvalidInput`] if `now_ns` moves backward relative to a prior call.
    pub fn try_consume(&mut self, kind: DriftQuotaKind, now_ns: i128) -> Result<bool, FusionError> {
        if self.last_now_ns.is_some_and(|prev| now_ns < prev) {
            return Err(FusionError::InvalidInput(
                "drift quota monotonic timestamp moved backward".to_owned(),
            ));
        }
        self.last_now_ns = Some(now_ns);
        self.prune(now_ns);
        match kind {
            DriftQuotaKind::PeriodicHygiene => {
                if self.last_periodic_ns.is_some_and(|last| {
                    now_ns >= last
                        && now_ns.abs_diff(last) < (self.min_periodic_interval_ns as u128)
                }) {
                    return Ok(false);
                }
                if self.periodic_timestamps_ns.len() >= self.periodic_hygiene_cap as usize {
                    return Ok(false);
                }
                self.periodic_timestamps_ns.push(now_ns);
                self.last_periodic_ns = Some(now_ns);
                Ok(true)
            }
            DriftQuotaKind::FlipOrInjection => {
                if self.reserved_timestamps_ns.len()
                    >= self.reserved_flip_and_injection_cap as usize
                {
                    return Ok(false);
                }
                self.reserved_timestamps_ns.push(now_ns);
                Ok(true)
            }
        }
    }
}

/// Exact integer-PPM Schmitt-trigger hysteresis latch (`exit_ppm < enter_ppm <= 1_000_000`).
///
/// Default thresholds: `enter_ppm = 700_000`, `exit_ppm = 400_000`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchmittTrigger {
    enter_ppm: u32,
    exit_ppm: u32,
    active: bool,
}

impl Default for SchmittTrigger {
    fn default() -> Self {
        Self {
            enter_ppm: DEFAULT_SCHMITT_ENTER_PPM,
            exit_ppm: DEFAULT_SCHMITT_EXIT_PPM,
            active: false,
        }
    }
}

impl SchmittTrigger {
    /// Creates a new Schmitt-trigger latch starting inactive (`false`).
    ///
    /// # Errors
    ///
    /// Returns [`FusionError::InvalidPolicy`] unless `exit_ppm < enter_ppm <= 1_000_000`.
    pub fn new(enter_ppm: u32, exit_ppm: u32) -> Result<Self, FusionError> {
        if exit_ppm >= enter_ppm || enter_ppm > MAX_SCORE_PPM {
            return Err(FusionError::InvalidPolicy(
                "Schmitt trigger requires exit_ppm < enter_ppm <= 1_000_000".to_owned(),
            ));
        }
        Ok(Self {
            enter_ppm,
            exit_ppm,
            active: false,
        })
    }

    /// Updates the latch with `score_ppm` and returns its new active state.
    ///
    /// # Errors
    ///
    /// Returns [`FusionError::InvalidInput`] if `score_ppm > 1_000_000`.
    pub fn update(&mut self, score_ppm: u32) -> Result<bool, FusionError> {
        if score_ppm > MAX_SCORE_PPM {
            return Err(FusionError::InvalidInput(format!(
                "score {score_ppm} exceeds 1_000_000 PPM"
            )));
        }
        if !self.active && score_ppm >= self.enter_ppm {
            self.active = true;
        } else if self.active && score_ppm <= self.exit_ppm {
            self.active = false;
        }
        Ok(self.active)
    }

    /// Returns the current latched state.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Activation threshold in PPM.
    #[must_use]
    pub const fn enter_ppm(&self) -> u32 {
        self.enter_ppm
    }

    /// Release threshold in PPM.
    #[must_use]
    pub const fn exit_ppm(&self) -> u32 {
        self.exit_ppm
    }

    /// Resets the latch to inactive (`false`).
    pub fn reset(&mut self) {
        self.active = false;
    }
}

/// Whether the stateless cross-check shares the streaming observer's model family.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DriftFamilyRelation {
    /// Same model family: uncalibrated comparison uses `tv_tolerance_ppm`.
    SameFamily,
    /// Cross-family uncalibrated model: requires opposite-band crossing (`>= 750_000` vs
    /// `<= 250_000`) unless calibrated `LlrInterval`s are supplied.
    CrossFamilyUncalibrated,
}

/// Policy configuration for [`DriftMonitor`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DriftCheckConfig {
    /// Total Variation (and same-family binary `|p - q|`) tolerance in PPM (default `300_000`).
    pub tv_tolerance_ppm: u32,
    /// High-band threshold for opposite-band crossing (default `750_000`).
    pub opposite_band_high_ppm: u32,
    /// Low-band threshold for opposite-band crossing (default `250_000`).
    pub opposite_band_low_ppm: u32,
    /// Schmitt-trigger activation threshold in PPM (default `700_000`).
    pub schmitt_enter_ppm: u32,
    /// Schmitt-trigger release threshold in PPM (default `400_000`).
    pub schmitt_exit_ppm: u32,
    /// When `true`, same-family `Noul` comparisons also require the two Schmitt-trigger latches
    /// to disagree before recording a conflict (default `false`).
    pub require_hysteresis_disagreement: bool,
    /// Consecutive eligible conflicts required before issuing a reset (default `2`).
    pub required_consecutive_conflicts: u32,
    /// Exponential post-reset cooldown ladder in seconds (default `[30, 120, 600]`).
    pub cooldown_ladder_secs: [u64; 3],
    /// Maximum automatic resets allowed per sliding 1-hour window before latching
    /// [`DriftCheckVerdict::ObserverDriftPersistent`] (default `3`).
    pub max_drift_resets_per_hour: u32,
    /// Absolute difference threshold in milli-units for uncalibrated `Number` answers
    /// (default `500`).
    pub number_tolerance_milli: u64,
}

impl Default for DriftCheckConfig {
    fn default() -> Self {
        Self {
            tv_tolerance_ppm: DEFAULT_TV_TOLERANCE_PPM,
            opposite_band_high_ppm: DEFAULT_OPPOSITE_BAND_HIGH_PPM,
            opposite_band_low_ppm: DEFAULT_OPPOSITE_BAND_LOW_PPM,
            schmitt_enter_ppm: DEFAULT_SCHMITT_ENTER_PPM,
            schmitt_exit_ppm: DEFAULT_SCHMITT_EXIT_PPM,
            require_hysteresis_disagreement: false,
            required_consecutive_conflicts: DEFAULT_REQUIRED_CONSECUTIVE_CONFLICTS,
            cooldown_ladder_secs: DEFAULT_DRIFT_COOLDOWN_LADDER_SECS,
            max_drift_resets_per_hour: DEFAULT_MAX_DRIFT_RESETS_PER_HOUR,
            number_tolerance_milli: DEFAULT_NUMBER_TOLERANCE_MILLI,
        }
    }
}

impl DriftCheckConfig {
    /// Validates every threshold and rate limit.
    ///
    /// # Errors
    ///
    /// Returns [`FusionError::InvalidPolicy`] on invalid or inverted bounds.
    pub fn validate(&self) -> Result<(), FusionError> {
        if self.tv_tolerance_ppm > MAX_SCORE_PPM {
            return Err(FusionError::InvalidPolicy(
                "tv_tolerance_ppm must be <= 1_000_000".to_owned(),
            ));
        }
        if self.opposite_band_low_ppm >= self.opposite_band_high_ppm
            || self.opposite_band_high_ppm > MAX_SCORE_PPM
        {
            return Err(FusionError::InvalidPolicy(
                "opposite_band thresholds must satisfy low < high <= 1_000_000".to_owned(),
            ));
        }
        let _ = SchmittTrigger::new(self.schmitt_enter_ppm, self.schmitt_exit_ppm)?;
        if self.required_consecutive_conflicts == 0 {
            return Err(FusionError::InvalidPolicy(
                "required_consecutive_conflicts must be >= 1".to_owned(),
            ));
        }
        if self.cooldown_ladder_secs.windows(2).any(|w| w[0] > w[1]) {
            return Err(FusionError::InvalidPolicy(
                "cooldown_ladder_secs must be non-decreasing".to_owned(),
            ));
        }
        if self.max_drift_resets_per_hour == 0 || self.max_drift_resets_per_hour > MAX_QUOTA_CAP {
            return Err(FusionError::InvalidPolicy(format!(
                "max_drift_resets_per_hour must be in 1..={MAX_QUOTA_CAP}"
            )));
        }
        Ok(())
    }
}

/// Deterministic verdict emitted by [`DriftMonitor::evaluate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriftCheckVerdict {
    /// Probe format is disallowed for the question's [`TemporalSupportClass`] (no quota burned,
    /// no conflict increment, auto-reset forbidden).
    IneligibleForProbe,
    /// Selected [`DriftQuotaKind`] bucket is exhausted or inside `min_periodic_interval_ns`.
    QuotaExhausted,
    /// Post-reset exponential cooldown is active (no quota burned).
    CooldownActive,
    /// Stateless (or streaming) reply abstained, returned `number: null`, or was spatial-only
    /// (does **not** increment `consecutive_conflicts`).
    StatelessInconclusive,
    /// Streaming and stateless outputs agree within tolerance (clears `consecutive_conflicts`).
    Agree,
    /// Disagreement observed, below `required_consecutive_conflicts`.
    ConflictObserved {
        /// Current consecutive eligible conflict count (`< required_consecutive_conflicts`).
        consecutive: u32,
    },
    /// Consecutive eligible conflicts reached threshold; caller must rotate `memory_epoch` and
    /// respect `next_cooldown_secs`.
    ResetTriggered {
        /// Number of automatic drift resets issued in the active sliding 1-hour window (`1..=max`).
        resets_in_hour: u32,
        /// Cooldown duration in seconds from the exponential ladder (`30`, `120`, `600`).
        next_cooldown_secs: u64,
    },
    /// More than `max_drift_resets_per_hour` resets occurred in one sliding hour; persistent drift
    /// is latched until explicit operator intervention (`clear_persistent_latch`).
    ObserverDriftPersistent,
}

/// Input arguments for [`DriftMonitor::evaluate`].
#[derive(Clone, Copy, Debug)]
pub struct DriftCheckInput<'a> {
    /// Monotonic evaluation timestamp in nanoseconds.
    pub now_ns: i128,
    /// Temporal evidence horizon of the audited question.
    pub temporal_support: TemporalSupportClass,
    /// Format of the stateless probe being evaluated.
    pub probe_kind: DriftCheckProbeKind,
    /// Isolated quota bucket (`PeriodicHygiene` vs `FlipOrInjection`).
    pub quota_kind: DriftQuotaKind,
    /// Same-family vs cross-family uncalibrated comparison mode.
    pub family_relation: DriftFamilyRelation,
    /// Streaming stateful observer answer.
    pub streaming_answer: &'a ObserverAnswerValue,
    /// Stateless cross-check observer answer.
    pub stateless_answer: &'a ObserverAnswerValue,
    /// Optional calibrated `(streaming_llr, stateless_llr)` interval pair; when `Some`, conflict
    /// is decided strictly by interval disjointness (`a.hi() < b.lo() || b.hi() < a.lo()`).
    pub calibrated_intervals: Option<(LlrInterval, LlrInterval)>,
}

/// Stateful pure-integer monitor governing stateless drift dual-checks, partitioned hourly quotas,
/// Schmitt hysteresis, exponential post-reset cooldowns, and persistent-drift latching.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DriftMonitor {
    config: DriftCheckConfig,
    quota: DriftQuotaTracker,
    streaming_schmitt: SchmittTrigger,
    stateless_schmitt: SchmittTrigger,
    consecutive_conflicts: u32,
    reset_timestamps_ns: Vec<i128>,
    cooldown_until_ns: Option<i128>,
    persistent_drift_latched: bool,
    last_now_ns: Option<i128>,
}

impl Default for DriftMonitor {
    fn default() -> Self {
        let config = DriftCheckConfig::default();
        Self {
            config,
            quota: DriftQuotaTracker::default(),
            streaming_schmitt: SchmittTrigger::default(),
            stateless_schmitt: SchmittTrigger::default(),
            consecutive_conflicts: 0,
            reset_timestamps_ns: Vec::new(),
            cooldown_until_ns: None,
            persistent_drift_latched: false,
            last_now_ns: None,
        }
    }
}

fn opposite_band_crossing(a: u32, b: u32, high_ppm: u32, low_ppm: u32) -> bool {
    (a >= high_ppm && b <= low_ppm) || (b >= high_ppm && a <= low_ppm)
}

enum DriftAnswerComparison<'a> {
    Inconclusive,
    Noul {
        streaming_yes_ppm: u32,
        stateless_yes_ppm: u32,
    },
    Choice {
        tv_ppm: u32,
        streaming: &'a BTreeMap<String, u32>,
        stateless: &'a BTreeMap<String, u32>,
    },
    Score {
        tv_ppm: u32,
        streaming: &'a [u32],
        stateless: &'a [u32],
    },
    Number {
        streaming_milli: i64,
        stateless_milli: i64,
    },
}

fn classify_drift_answers<'a>(
    streaming: &'a ObserverAnswerValue,
    stateless: &'a ObserverAnswerValue,
) -> Result<DriftAnswerComparison<'a>, FusionError> {
    if matches!(streaming, ObserverAnswerValue::Abstained { .. })
        || matches!(stateless, ObserverAnswerValue::Abstained { .. })
    {
        return Ok(DriftAnswerComparison::Inconclusive);
    }
    match (streaming, stateless) {
        (
            ObserverAnswerValue::Noul { yes_ppm: s, .. },
            ObserverAnswerValue::Noul { yes_ppm: r, .. },
        ) => Ok(DriftAnswerComparison::Noul {
            streaming_yes_ppm: *s,
            stateless_yes_ppm: *r,
        }),
        (
            ObserverAnswerValue::Choice {
                probabilities_ppm: p,
                ..
            },
            ObserverAnswerValue::Choice {
                probabilities_ppm: q,
                ..
            },
        ) => {
            let tv_ppm = choice_total_variation_distance_ppm(p, q)?;
            Ok(DriftAnswerComparison::Choice {
                tv_ppm,
                streaming: p,
                stateless: q,
            })
        }
        (
            ObserverAnswerValue::Score {
                probabilities_ppm: p,
                ..
            },
            ObserverAnswerValue::Score {
                probabilities_ppm: q,
                ..
            },
        ) => {
            let tv_ppm = total_variation_distance_ppm(p, q)?;
            Ok(DriftAnswerComparison::Score {
                tv_ppm,
                streaming: p,
                stateless: q,
            })
        }
        (
            ObserverAnswerValue::Number {
                value_milli: Some(a),
                ..
            },
            ObserverAnswerValue::Number {
                value_milli: Some(b),
                ..
            },
        ) => Ok(DriftAnswerComparison::Number {
            streaming_milli: *a,
            stateless_milli: *b,
        }),
        (
            ObserverAnswerValue::Number {
                value_milli: None, ..
            },
            ObserverAnswerValue::Number { .. },
        )
        | (
            ObserverAnswerValue::Number { .. },
            ObserverAnswerValue::Number {
                value_milli: None, ..
            },
        )
        | (ObserverAnswerValue::Boxes2d { .. }, ObserverAnswerValue::Boxes2d { .. })
        | (ObserverAnswerValue::Heatmap2d(_), ObserverAnswerValue::Heatmap2d(_)) => {
            Ok(DriftAnswerComparison::Inconclusive)
        }
        _ => Err(FusionError::InvalidInput(
            "streaming and stateless drift answers have incompatible variants".to_owned(),
        )),
    }
}

impl DriftMonitor {
    /// Creates a new [`DriftMonitor`] from validated `config` and `quota`.
    ///
    /// # Errors
    ///
    /// Returns [`FusionError::InvalidPolicy`] if `config` is invalid.
    pub fn new(config: DriftCheckConfig, quota: DriftQuotaTracker) -> Result<Self, FusionError> {
        config.validate()?;
        let streaming_schmitt =
            SchmittTrigger::new(config.schmitt_enter_ppm, config.schmitt_exit_ppm)?;
        let stateless_schmitt =
            SchmittTrigger::new(config.schmitt_enter_ppm, config.schmitt_exit_ppm)?;
        Ok(Self {
            config,
            quota,
            streaming_schmitt,
            stateless_schmitt,
            consecutive_conflicts: 0,
            reset_timestamps_ns: Vec::new(),
            cooldown_until_ns: None,
            persistent_drift_latched: false,
            last_now_ns: None,
        })
    }

    /// Returns the active [`DriftCheckConfig`].
    #[must_use]
    pub const fn config(&self) -> &DriftCheckConfig {
        &self.config
    }

    /// Returns a read-only view of the partitioned [`DriftQuotaTracker`].
    #[must_use]
    pub const fn quota(&self) -> &DriftQuotaTracker {
        &self.quota
    }

    /// Returns the current consecutive eligible conflict count.
    #[must_use]
    pub const fn consecutive_conflicts(&self) -> u32 {
        self.consecutive_conflicts
    }

    /// Returns `true` iff persistent drift has latched (`ObserverDriftPersistent`).
    #[must_use]
    pub const fn is_persistent_drift_latched(&self) -> bool {
        self.persistent_drift_latched
    }

    /// Returns the active post-reset cooldown deadline in monotonic nanoseconds, if any.
    #[must_use]
    pub const fn cooldown_until_ns(&self) -> Option<i128> {
        self.cooldown_until_ns
    }

    /// Returns the streaming observer's current Schmitt-trigger hysteresis latch state.
    #[must_use]
    pub const fn streaming_hysteresis_active(&self) -> bool {
        self.streaming_schmitt.is_active()
    }

    /// Returns the stateless observer's current Schmitt-trigger hysteresis latch state.
    #[must_use]
    pub const fn stateless_hysteresis_active(&self) -> bool {
        self.stateless_schmitt.is_active()
    }

    /// Clears the persistent-drift latch after explicit operator review/remediation, resetting
    /// consecutive conflicts, cooldown, reset history, and hysteresis latches.
    pub fn clear_persistent_latch(&mut self) {
        self.persistent_drift_latched = false;
        self.consecutive_conflicts = 0;
        self.reset_timestamps_ns.clear();
        self.cooldown_until_ns = None;
        self.streaming_schmitt.reset();
        self.stateless_schmitt.reset();
    }

    /// Evaluates one stateless drift cross-check under temporal-support eligibility, cooldown,
    /// partitioned hourly quota, non-collapsing abstention, TV-distance / opposite-band /
    /// calibrated-interval-disjointness comparison, and reset-rate limiting.
    ///
    /// # Errors
    ///
    /// Returns [`FusionError::InvalidInput`] if either answer fails validation, `now_ns` moves
    /// backward, or streaming and stateless answer variants/keys are incompatible.
    pub fn evaluate(
        &mut self,
        input: DriftCheckInput<'_>,
    ) -> Result<DriftCheckVerdict, FusionError> {
        input
            .temporal_support
            .validate()
            .map_err(|err| FusionError::InvalidInput(format!("invalid temporal_support: {err}")))?;
        input.streaming_answer.validate().map_err(|err| {
            FusionError::InvalidInput(format!("invalid streaming drift answer: {err}"))
        })?;
        input.stateless_answer.validate().map_err(|err| {
            FusionError::InvalidInput(format!("invalid stateless drift answer: {err}"))
        })?;
        if self.last_now_ns.is_some_and(|prev| input.now_ns < prev)
            || self
                .quota
                .last_now_ns
                .is_some_and(|prev| input.now_ns < prev)
        {
            return Err(FusionError::InvalidInput(
                "drift monitor monotonic timestamp moved backward".to_owned(),
            ));
        }
        let comparison = classify_drift_answers(input.streaming_answer, input.stateless_answer)?;

        if self.persistent_drift_latched {
            return Ok(DriftCheckVerdict::ObserverDriftPersistent);
        }
        if !is_probe_eligible(&input.temporal_support, input.probe_kind) {
            return Ok(DriftCheckVerdict::IneligibleForProbe);
        }
        if self
            .cooldown_until_ns
            .is_some_and(|until| input.now_ns < until)
        {
            return Ok(DriftCheckVerdict::CooldownActive);
        }
        if matches!(comparison, DriftAnswerComparison::Inconclusive) {
            return Ok(DriftCheckVerdict::StatelessInconclusive);
        }

        self.last_now_ns = Some(input.now_ns);
        self.reset_timestamps_ns
            .retain(|&ts| within_sliding_window(ts, input.now_ns, DRIFT_WINDOW_NS));
        if !self.quota.try_consume(input.quota_kind, input.now_ns)? {
            return Ok(DriftCheckVerdict::QuotaExhausted);
        }

        let is_conflict = if let Some((stream_llr, stateless_llr)) = input.calibrated_intervals {
            stream_llr.hi() < stateless_llr.lo() || stateless_llr.hi() < stream_llr.lo()
        } else {
            match comparison {
                DriftAnswerComparison::Inconclusive => {
                    return Ok(DriftCheckVerdict::StatelessInconclusive);
                }
                DriftAnswerComparison::Noul {
                    streaming_yes_ppm: s,
                    stateless_yes_ppm: r,
                } => {
                    let s_active = self.streaming_schmitt.update(s)?;
                    let r_active = self.stateless_schmitt.update(r)?;
                    let opp = opposite_band_crossing(
                        s,
                        r,
                        self.config.opposite_band_high_ppm,
                        self.config.opposite_band_low_ppm,
                    );
                    match input.family_relation {
                        DriftFamilyRelation::SameFamily => {
                            let mag = s.abs_diff(r) > self.config.tv_tolerance_ppm || opp;
                            if self.config.require_hysteresis_disagreement {
                                mag && (s_active != r_active)
                            } else {
                                mag
                            }
                        }
                        DriftFamilyRelation::CrossFamilyUncalibrated => opp,
                    }
                }
                DriftAnswerComparison::Choice {
                    tv_ppm,
                    streaming: p,
                    stateless: q,
                } => match input.family_relation {
                    DriftFamilyRelation::SameFamily => tv_ppm > self.config.tv_tolerance_ppm,
                    DriftFamilyRelation::CrossFamilyUncalibrated => {
                        let has_opp = p.iter().any(|(key, &a)| {
                            q.get(key).is_some_and(|&b| {
                                opposite_band_crossing(
                                    a,
                                    b,
                                    self.config.opposite_band_high_ppm,
                                    self.config.opposite_band_low_ppm,
                                )
                            })
                        });
                        tv_ppm > self.config.tv_tolerance_ppm && has_opp
                    }
                },
                DriftAnswerComparison::Score {
                    tv_ppm,
                    streaming: p,
                    stateless: q,
                } => match input.family_relation {
                    DriftFamilyRelation::SameFamily => tv_ppm > self.config.tv_tolerance_ppm,
                    DriftFamilyRelation::CrossFamilyUncalibrated => {
                        let has_opp = p.iter().zip(q.iter()).any(|(&a, &b)| {
                            opposite_band_crossing(
                                a,
                                b,
                                self.config.opposite_band_high_ppm,
                                self.config.opposite_band_low_ppm,
                            )
                        });
                        tv_ppm > self.config.tv_tolerance_ppm && has_opp
                    }
                },
                DriftAnswerComparison::Number {
                    streaming_milli: a,
                    stateless_milli: b,
                } => a.abs_diff(b) > self.config.number_tolerance_milli,
            }
        };

        if !is_conflict {
            self.consecutive_conflicts = 0;
            return Ok(DriftCheckVerdict::Agree);
        }

        self.consecutive_conflicts = self.consecutive_conflicts.saturating_add(1);
        if self.consecutive_conflicts < self.config.required_consecutive_conflicts {
            return Ok(DriftCheckVerdict::ConflictObserved {
                consecutive: self.consecutive_conflicts,
            });
        }

        self.consecutive_conflicts = 0;
        let resets_already_in_hour = self.reset_timestamps_ns.len() as u32;
        if resets_already_in_hour >= self.config.max_drift_resets_per_hour {
            self.persistent_drift_latched = true;
            return Ok(DriftCheckVerdict::ObserverDriftPersistent);
        }

        self.reset_timestamps_ns.push(input.now_ns);
        self.streaming_schmitt.reset();
        self.stateless_schmitt.reset();
        let resets_in_hour = self.reset_timestamps_ns.len() as u32;
        let ladder_idx = (resets_in_hour.saturating_sub(1) as usize)
            .min(self.config.cooldown_ladder_secs.len() - 1);
        let next_cooldown_secs = self.config.cooldown_ladder_secs[ladder_idx];
        let cooldown_ns = i128::from(next_cooldown_secs).saturating_mul(NS_PER_SEC_I128);
        self.cooldown_until_ns = Some(input.now_ns.saturating_add(cooldown_ns));
        Ok(DriftCheckVerdict::ResetTriggered {
            resets_in_hour,
            next_cooldown_secs,
        })
    }
}

/// Timed observer positive score paired with an optional local detector person bounding box.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverFlipSample {
    /// Monotonic timestamp of the sample in nanoseconds.
    pub timestamp_ns: i128,
    /// Streaming observer `yes_ppm` (`0..=1_000_000`).
    pub yes_ppm: u32,
    /// Optional local detector (e.g. `YOLOX-Nano`) bounding box of the tracked person in PPM.
    pub local_bbox: Option<BoundingBox2dPpm>,
}

/// Sliding-window thresholds for [`detect_abrupt_negative_flip`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AbruptFlipConfig {
    /// Inclusive minimum elapsed time between prior peak and current sample (default `1s`).
    pub min_window_ns: i128,
    /// Inclusive maximum elapsed time between prior peak and current sample (default `10s`).
    pub max_window_ns: i128,
    /// Minimum prior peak `yes_ppm` inside the window (default `750_000`).
    pub prev_peak_min_ppm: u32,
    /// Maximum current `yes_ppm` qualifying as an abrupt drop (default `200_000`).
    pub curr_max_ppm: u32,
}

impl Default for AbruptFlipConfig {
    fn default() -> Self {
        Self {
            min_window_ns: DEFAULT_ABRUPT_FLIP_MIN_WINDOW_NS,
            max_window_ns: DEFAULT_ABRUPT_FLIP_MAX_WINDOW_NS,
            prev_peak_min_ppm: DEFAULT_ABRUPT_FLIP_PREV_PEAK_PPM,
            curr_max_ppm: DEFAULT_ABRUPT_FLIP_CURR_MAX_PPM,
        }
    }
}

impl AbruptFlipConfig {
    /// Validates window ordering and PPM threshold bounds.
    ///
    /// # Errors
    ///
    /// Returns [`FusionError::InvalidPolicy`] on inverted or out-of-range bounds.
    pub fn validate(&self) -> Result<(), FusionError> {
        if !(0..=self.max_window_ns).contains(&self.min_window_ns) {
            return Err(FusionError::InvalidPolicy(
                "abrupt flip window requires 0 <= min_window_ns <= max_window_ns".to_owned(),
            ));
        }
        if self.curr_max_ppm >= self.prev_peak_min_ppm || self.prev_peak_min_ppm > MAX_SCORE_PPM {
            return Err(FusionError::InvalidPolicy(
                "abrupt flip thresholds require curr_max_ppm < prev_peak_min_ppm <= 1_000_000"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Warning record returned when [`detect_abrupt_negative_flip`] observes an unexplained sharp
/// high-to-low observer collapse while a local person track remains present.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SuspiciousAbruptNegativeFlip {
    /// Monotonic timestamp of the triggering prior peak sample.
    pub peak_timestamp_ns: i128,
    /// Prior peak `yes_ppm` (`>= prev_peak_min_ppm`).
    pub peak_yes_ppm: u32,
    /// Monotonic timestamp of the current sample.
    pub current_timestamp_ns: i128,
    /// Current `yes_ppm` (`<= curr_max_ppm`).
    pub current_yes_ppm: u32,
    /// Elapsed time `current_timestamp_ns - peak_timestamp_ns` in nanoseconds (saturated to `u64::MAX`).
    pub elapsed_ns: u64,
}

/// Returns `true` when `prev` is clearly horizontal (`width * 10 >= height * 11`) and `curr` is
/// clearly vertical (`height * 10 >= width * 11`) with positive extents, indicating benign
/// stand-up posture recovery (e.g. a fallen person standing back up) rather than 1-PPM jitter
/// around a square bounding box or a visual prompt-injection flip.
#[must_use]
pub const fn is_benign_standup_posture_recovery(
    prev: &BoundingBox2dPpm,
    curr: &BoundingBox2dPpm,
) -> bool {
    let prev_w = prev.right_ppm.saturating_sub(prev.left_ppm) as u64;
    let prev_h = prev.bottom_ppm.saturating_sub(prev.top_ppm) as u64;
    let curr_w = curr.right_ppm.saturating_sub(curr.left_ppm) as u64;
    let curr_h = curr.bottom_ppm.saturating_sub(curr.top_ppm) as u64;
    prev_w > 0
        && prev_h > 0
        && curr_w > 0
        && curr_h > 0
        && prev_w * 10 >= prev_h * 11
        && curr_h * 10 >= curr_w * 11
}

type FlipSampleOrderKey<'a> = (
    u32,
    i128,
    Option<(u32, u32, u32, u32, Option<u32>, Option<&'a str>)>,
);

fn flip_sample_order_key(sample: &ObserverFlipSample) -> FlipSampleOrderKey<'_> {
    (
        sample.yes_ppm,
        sample.timestamp_ns,
        sample.local_bbox.as_ref().map(|b| {
            (
                b.left_ppm,
                b.top_ppm,
                b.right_ppm,
                b.bottom_ppm,
                b.confidence_ppm,
                b.label.as_deref(),
            )
        }),
    )
}

fn validate_flip_sample(sample: &ObserverFlipSample) -> Result<(), FusionError> {
    if sample.yes_ppm > MAX_SCORE_PPM {
        return Err(FusionError::InvalidInput(format!(
            "flip sample yes_ppm {} exceeds 1_000_000",
            sample.yes_ppm
        )));
    }
    if let Some(bbox) = &sample.local_bbox {
        bbox.validate()
            .map_err(|err| FusionError::InvalidInput(format!("invalid flip sample bbox: {err}")))?;
    }
    Ok(())
}

/// Detects an abrupt visual prompt-injection negative flip across the sliding window
/// `[config.min_window_ns, config.max_window_ns]` (default `1s..=10s`).
///
/// Evaluates [`is_benign_standup_posture_recovery`] per candidate prior sample before selecting
/// the winning peak so a single benign horizontal-to-vertical sample cannot mask a distinct
/// non-standup high-to-low peak in the same window. Exact `(yes_ppm, timestamp_ns)` ties are
/// broken deterministically.
///
/// # Errors
///
/// Returns [`FusionError::InvalidPolicy`] for an invalid `config` or [`FusionError::InvalidInput`]
/// for out-of-range `yes_ppm` or malformed bounding boxes.
pub fn detect_abrupt_negative_flip(
    history: &[ObserverFlipSample],
    current: &ObserverFlipSample,
    local_person_present: bool,
    config: &AbruptFlipConfig,
) -> Result<Option<SuspiciousAbruptNegativeFlip>, FusionError> {
    config.validate()?;
    validate_flip_sample(current)?;
    for sample in history {
        validate_flip_sample(sample)?;
    }

    if !local_person_present || current.yes_ppm > config.curr_max_ppm {
        return Ok(None);
    }

    let mut best_peak: Option<(&ObserverFlipSample, i128)> = None;
    for sample in history {
        let Some(elapsed) = current.timestamp_ns.checked_sub(sample.timestamp_ns) else {
            continue;
        };
        if !(config.min_window_ns..=config.max_window_ns).contains(&elapsed) {
            continue;
        }
        if sample.yes_ppm < config.prev_peak_min_ppm {
            continue;
        }
        if let (Some(prev_box), Some(curr_box)) = (&sample.local_bbox, &current.local_bbox)
            && is_benign_standup_posture_recovery(prev_box, curr_box)
        {
            continue;
        }
        let better = best_peak.is_none_or(|(prev_best, _)| {
            flip_sample_order_key(sample) > flip_sample_order_key(prev_best)
        });
        if better {
            best_peak = Some((sample, elapsed));
        }
    }

    let Some((peak, elapsed)) = best_peak else {
        return Ok(None);
    };

    Ok(Some(SuspiciousAbruptNegativeFlip {
        peak_timestamp_ns: peak.timestamp_ns,
        peak_yes_ppm: peak.yes_ppm,
        current_timestamp_ns: current.timestamp_ns,
        current_yes_ppm: current.yes_ppm,
        elapsed_ns: u64::try_from(elapsed).unwrap_or(u64::MAX),
    }))
}

/// Tracks sustained disagreement where a local person detector remains at or above `threshold_ppm`
/// while the streaming semantic observer stays strictly below `low_ppm` for at least
/// `required_consecutive_ticks` consecutive ticks.
///
/// Catches adversarial signs held up **before** entering the camera frame and slow probability
/// ramps that evade short sliding-window abrupt-flip checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SustainedDisagreementTracker {
    threshold_ppm: u32,
    low_ppm: u32,
    required_consecutive_ticks: u32,
    consecutive_ticks: u32,
}

impl Default for SustainedDisagreementTracker {
    fn default() -> Self {
        Self {
            threshold_ppm: DEFAULT_SUSTAINED_LOCAL_THRESHOLD_PPM,
            low_ppm: DEFAULT_SUSTAINED_STREAM_LOW_PPM,
            required_consecutive_ticks: DEFAULT_SUSTAINED_REQUIRED_TICKS,
            consecutive_ticks: 0,
        }
    }
}

impl SustainedDisagreementTracker {
    /// Creates a new sustained-disagreement tracker.
    ///
    /// # Errors
    ///
    /// Returns [`FusionError::InvalidPolicy`] if either PPM bound exceeds `1_000_000` or
    /// `required_consecutive_ticks == 0`.
    pub fn new(
        threshold_ppm: u32,
        low_ppm: u32,
        required_consecutive_ticks: u32,
    ) -> Result<Self, FusionError> {
        if threshold_ppm > MAX_SCORE_PPM || low_ppm > MAX_SCORE_PPM {
            return Err(FusionError::InvalidPolicy(
                "sustained disagreement thresholds must be <= 1_000_000 PPM".to_owned(),
            ));
        }
        if required_consecutive_ticks == 0 {
            return Err(FusionError::InvalidPolicy(
                "required_consecutive_ticks must be >= 1".to_owned(),
            ));
        }
        Ok(Self {
            threshold_ppm,
            low_ppm,
            required_consecutive_ticks,
            consecutive_ticks: 0,
        })
    }

    /// Records one tick and returns `true` iff `consecutive_ticks >= required_consecutive_ticks`.
    ///
    /// # Errors
    ///
    /// Returns [`FusionError::InvalidInput`] if either score exceeds `1_000_000` PPM.
    pub fn observe_tick(
        &mut self,
        local_person_score_ppm: u32,
        stream_yes_ppm: u32,
    ) -> Result<bool, FusionError> {
        if local_person_score_ppm > MAX_SCORE_PPM || stream_yes_ppm > MAX_SCORE_PPM {
            return Err(FusionError::InvalidInput(
                "sustained disagreement scores must be <= 1_000_000 PPM".to_owned(),
            ));
        }
        if local_person_score_ppm >= self.threshold_ppm && stream_yes_ppm < self.low_ppm {
            self.consecutive_ticks = self.consecutive_ticks.saturating_add(1);
        } else {
            self.consecutive_ticks = 0;
        }
        Ok(self.is_triggered())
    }

    /// Leaves `consecutive_ticks` unchanged when the streaming observer explicitly abstains.
    pub fn observe_abstained(&mut self) {}

    /// Resets `consecutive_ticks` back to `0`.
    pub fn reset(&mut self) {
        self.consecutive_ticks = 0;
    }

    /// Current consecutive disagreeing tick count.
    #[must_use]
    pub const fn consecutive_ticks(&self) -> u32 {
        self.consecutive_ticks
    }

    /// Configured local detector threshold in PPM.
    #[must_use]
    pub const fn threshold_ppm(&self) -> u32 {
        self.threshold_ppm
    }

    /// Configured streaming observer strict upper bound in PPM.
    #[must_use]
    pub const fn low_ppm(&self) -> u32 {
        self.low_ppm
    }

    /// Required consecutive ticks to trigger.
    #[must_use]
    pub const fn required_consecutive_ticks(&self) -> u32 {
        self.required_consecutive_ticks
    }

    /// Returns `true` iff the sustained disagreement condition is currently triggered.
    #[must_use]
    pub const fn is_triggered(&self) -> bool {
        self.consecutive_ticks >= self.required_consecutive_ticks
    }
}

// ---------------------------------------------------------------------------
// Comprehensive unit + property-style tests (SSO-09 verification matrix)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AblationTarget, Coverage, Decision, FusionPolicy, Reason, Severity, SourceDisposition,
        ablate,
    };
    use fss_core::semantic_observer::{
        HeightProjectionModel, ObserverExecutionTier, ObserverPlaneLocks, ProviderRetentionClass,
        QuantizedHeatmap2d, is_valid_calibration_key,
    };
    use fss_core::{CaptureInterval, ClockBasis, DigestAlgorithm, SensorId, TimestampNs};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const SEC_NS: i128 = 1_000_000_000;

    fn sample_lineage(provider: &str, family: &str, resolved: &str) -> ObserverLineage {
        ObserverLineage {
            tier: ObserverExecutionTier::ExternalCloudApi,
            provider_id: provider.to_owned(),
            requested_model: resolved.to_owned(),
            resolved_model: resolved.to_owned(),
            model_family: family.to_owned(),
            backbone_family: format!("{family}-bb"),
            training_lineage: format!("{family}-lin"),
            preprocess_id: "letterbox-512-q85-v1".to_owned(),
            license_id: "Commercial-API-ToS".to_owned(),
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: ContentDigest::sha256(b"terms-v1"),
            unpinned_lab_alias: false,
        }
    }

    fn sample_receipt(
        sensor: &str,
        lineage: ObserverLineage,
        contract_digest: ContentDigest,
        stateful: bool,
    ) -> Result<ObserverBeatReceipt, Box<dyn std::error::Error>> {
        let provenance = lineage.tier.provenance_class();
        Ok(ObserverBeatReceipt {
            session_id: "sess_0123456789abcdef".to_owned(),
            memory_epoch: 3,
            question_epoch: 1,
            beat_seq: 42,
            sensor_id: SensorId::parse(sensor)?,
            frame_anchor_start: 100,
            frame_anchor_end: 105,
            source_frame_digest: ContentDigest::sha256(b"frame-105"),
            redaction_receipt_digest: ContentDigest::sha256(b"redact-105"),
            mask_binding_digest: ContentDigest::sha256(b"mask-v1"),
            egress_extra_mask_digest: ContentDigest::sha256(b"extra-mask-v1"),
            osd_ignore_digest: ContentDigest::sha256(b"osd-v1"),
            question_contract_digest: contract_digest,
            lineage,
            provenance,
            knowledge_state: KnowledgeState::Estimated,
            stateful_memory_active: stateful,
            frames_in_memory_epoch: 15,
            capture: CaptureInterval::new(TimestampNs(1_000), TimestampNs(1_100))?,
            clock_basis: ClockBasis::HostMonotonic,
            source_media_pts_ns: None,
            capture_monotonic_ns: TimestampNs(1_000),
            answered_monotonic_ns: TimestampNs(1_500),
            observation_lag_ns: 500,
            reasoning_budget_ms: Some(250),
            provider_latency_ms: Some(120),
            provider_log_id: Some("req-abc-123".to_owned()),
            provider_logging_opt_out_requested: true,
            provider_cache_opt_out_requested: true,
            provider_retention_contract: ProviderRetentionClass::ExternalContractualZdr,
            cost_micro_usd: 50,
            input_tokens: 100,
            output_tokens: 10,
            reasoning_tokens: Some(40),
            answers: Vec::new(),
            transcript_capsule_digest: None,
            plane_locks: ObserverPlaneLocks::all_locked(),
        })
    }

    fn base_noul_question(id: &str, cal_key: Option<String>) -> BoundQuestion {
        BoundQuestion {
            question_id: id.to_owned(),
            spec: QuestionSpec::Noul {
                instructions: "Is a person entering the gated driveway?".to_owned(),
                true_criteria: "A person crosses inside the driveway gate.".to_owned(),
                false_criteria: "No person crosses inside the driveway gate.".to_owned(),
            },
            temporal_support: TemporalSupportClass::SingleFrameObservable,
            target_projection: HypothesisTargetProjection::NoulYes,
            height_model: HeightProjectionModel::GroundContactSurface,
            supports_world: Some("world:entry".to_owned()),
            falsifier_hint: Some("Empty driveway under clear visibility.".to_owned()),
            allow_abstain: true,
            calibration_key: cal_key,
        }
    }

    fn sample_manifest(
        contract_digest: ContentDigest,
        question_id: &str,
        projection: &HypothesisTargetProjection,
    ) -> ObserverCalibrationManifest {
        ObserverCalibrationManifest {
            provider_id: "respan".to_owned(),
            resolved_model: "span-03-2026-12-07".to_owned(),
            question_contract_digest: contract_digest,
            question_id: question_id.to_owned(),
            target_projection_digest: target_projection_digest(projection),
            stateful_memory_active: true,
            target_fps_milli: 5_000,
            preprocess_id: "letterbox-512-q85-v1".to_owned(),
            grayscale_only: false,
        }
    }

    fn make_query(
        hypothesis: &str,
        prior: LlrInterval,
        evidence: Vec<EvidenceItem>,
    ) -> FusionQuery {
        FusionQuery {
            hypothesis: hypothesis.to_owned(),
            kind: "zone_entry".to_owned(),
            prior,
            evidence,
            coverage: Coverage::Complete,
            opportunities: Vec::new(),
            probes: Vec::new(),
            severity: Severity {
                expected_harm: 10_000,
                false_alert_cost: 500,
                delay_cost_per_second: 100,
                reversible: false,
            },
            policy: FusionPolicy {
                generation: "policy:v1".to_owned(),
                alert_threshold: 1_500,
                retain_threshold: 0,
                reject_threshold: -1_000,
                min_independent_support: 2,
                urgent_single_domain_threshold: None,
                max_wait_ns: 0,
                look_penalty_per_doubling: 0,
                operator_confirmation_available: false,
            },
            looks: 1,
            now_ns: 1_000_000_000,
        }
    }

    fn calibrated_evidence(
        id: &str,
        sensor: &str,
        domains: &[&str],
        lo: i64,
        hi: i64,
    ) -> Result<EvidenceItem, FusionError> {
        Ok(EvidenceItem {
            id: id.to_owned(),
            sensor: sensor.to_owned(),
            failure_domains: domains.iter().map(|&d| d.to_owned()).collect(),
            calibration: Calibration::Calibrated {
                generation: "obs_cal:v1:0123456789abcdef0123456789abcdef".to_owned(),
                llr: LlrInterval::new(lo, hi)?,
            },
            observability: Observability::Observed,
        })
    }

    fn make_bbox(l: u32, t: u32, r: u32, b: u32) -> BoundingBox2dPpm {
        BoundingBox2dPpm {
            left_ppm: l,
            top_ppm: t,
            right_ppm: r,
            bottom_ppm: b,
            confidence_ppm: None,
            label: None,
        }
    }

    fn read_checkpoint_reset_tag(bytes: &[u8]) -> Result<u8, ContractError> {
        // Header: 8-byte magic + 4-byte u32 version + 8-byte u64 payload_len = 20 bytes;
        // Trailer: 32-byte SHA-256 checksum.
        let payload = &bytes[20..bytes.len() - 32];
        let mut decoder = CanonicalDecoder::new(payload);
        let _source_limit = decoder.u32()?;
        let source_count = decoder.u32()?;
        for _ in 0..source_count {
            let _source = decoder.digest()?;
            let _item_digest = decoder.digest()?;
            let _first_step = decoder.u64()?;
        }
        if decoder.bool()? {
            let _last_receipt = decoder.digest()?;
        }
        let _hypothesis_id = decoder.text()?;
        let _alert_threshold = decoder.i128()?;
        let _floor_mban = decoder.i128()?;
        let _ceiling_mban = decoder.i128()?;
        let _min_independent_clusters = decoder.u32()?;
        let _step_index = decoder.u64()?;
        let _regime_epoch = decoder.u32()?;
        let _acc_lo = decoder.i128()?;
        let _acc_hi = decoder.i128()?;
        let _supremum_lo = decoder.i128()?;
        decoder.tag()
    }

    #[test]
    fn calibration_manifest_key_format_all_9_axes_and_round_trip() -> TestResult {
        let contract = ContentDigest::sha256(b"contract-v1");
        let base = sample_manifest(contract, "q_entry", &HypothesisTargetProjection::NoulYes);
        base.validate()?;

        let key = base.calibration_key();
        assert_eq!(key.len(), CALIBRATION_KEY_LEN);
        assert_eq!(key.len(), 43);
        assert!(key.len() <= MAX_CALIBRATION_GENERATION_LEN);
        assert!(key.starts_with(CALIBRATION_KEY_PREFIX));
        assert!(is_valid_calibration_key(&key));

        // Canonical encode/decode round-trip.
        let encoded = base.canonical_bytes();
        let decoded = ObserverCalibrationManifest::from_canonical_bytes(&encoded)?;
        assert_eq!(decoded, base);
        assert_eq!(decoded.manifest_digest(), base.manifest_digest());
        assert_eq!(decoded.calibration_key(), key);

        // Trailing byte rejected.
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            ObserverCalibrationManifest::from_canonical_bytes(&trailing),
            Err(ContractError::NonCanonicalOrdering)
        );

        // Mutating EVERY single one of the 9 axes changes digest and calibration key.
        let mut variants = Vec::new();
        let mut m1 = base.clone();
        m1.provider_id = "openai".to_owned();
        variants.push(("provider_id", m1));

        let mut m2 = base.clone();
        m2.resolved_model = "span-03-2026-12-08".to_owned();
        variants.push(("resolved_model", m2));

        let mut m3 = base.clone();
        m3.question_contract_digest = ContentDigest::sha256(b"contract-v2");
        variants.push(("question_contract_digest", m3));

        let mut m4 = base.clone();
        m4.question_id = "q_other".to_owned();
        variants.push(("question_id", m4));

        let mut m5 = base.clone();
        m5.target_projection_digest =
            target_projection_digest(&HypothesisTargetProjection::ScoreNormalizedMean);
        variants.push(("target_projection_digest", m5));

        let mut m6 = base.clone();
        m6.stateful_memory_active = false;
        variants.push(("stateful_memory_active", m6));

        let mut m7 = base.clone();
        m7.target_fps_milli = 2_000;
        variants.push(("target_fps_milli", m7));

        let mut m8 = base.clone();
        m8.preprocess_id = "letterbox-768-q90-v1".to_owned();
        variants.push(("preprocess_id", m8));

        let mut m9 = base.clone();
        m9.grayscale_only = true;
        variants.push(("grayscale_only", m9));

        for (axis, mutated) in variants {
            mutated.validate()?;
            assert_ne!(
                mutated.manifest_digest(),
                base.manifest_digest(),
                "axis {axis} must change manifest_digest"
            );
            assert_ne!(
                mutated.calibration_key(),
                key,
                "axis {axis} must change calibration_key"
            );
        }

        // Reject unpinned aliases in both validate() and CanonicalDecode.
        for alias in ["latest", "span-03-latest", "span-03-preview", "gpt:latest"] {
            let mut bad = base.clone();
            bad.resolved_model = alias.to_owned();
            assert!(bad.validate().is_err(), "alias {alias} must be rejected");
            let bad_bytes = bad.canonical_bytes();
            assert_eq!(
                ObserverCalibrationManifest::from_canonical_bytes(&bad_bytes),
                Err(ContractError::LatestNotResolvable),
                "alias {alias} must fail decode with LatestNotResolvable"
            );
        }

        // Reject zero target_fps_milli and laboratory digests.
        let mut zero_fps = base.clone();
        zero_fps.target_fps_milli = 0;
        assert!(zero_fps.validate().is_err());
        assert_eq!(
            ObserverCalibrationManifest::from_canonical_bytes(&zero_fps.canonical_bytes()),
            Err(ContractError::CountBoundExceeded)
        );

        let mut lab = base;
        lab.question_contract_digest =
            ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [7_u8; 32]);
        assert!(lab.validate().is_err());
        Ok(())
    }

    #[test]
    fn resolved_model_drift_demotes_to_uncalibrated_and_emits_event() -> TestResult {
        let contract = ContentDigest::sha256(b"contract-v1");
        let manifest = sample_manifest(contract, "q_entry", &HypothesisTargetProjection::NoulYes);
        let key = manifest.calibration_key();
        let cal = ScoreCalibration::from_counts(&key, &[0, 500_000], &[(5, 50), (50, 5)])?;
        let question = base_noul_question("q_entry", Some(key.clone()));

        let drifted_lineage = sample_lineage("respan", "span-03", "span-03-2026-12-15");
        let receipt = sample_receipt("cam-front", drifted_lineage, contract, true)?;
        let answer = BoundAnswer {
            question_id: "q_entry".to_owned(),
            value: ObserverAnswerValue::Noul {
                yes_ppm: 920_000,
                no_ppm: 80_000,
            },
        };
        let domains = build_observer_failure_domains(ObserverDomainParams {
            lineage: &receipt.lineage,
            session_epoch: Some((&receipt.session_id, receipt.memory_epoch)),
            frame_preprocess: Some((512, 85)),
            infra_domains: &["poe:sw1"],
            egress_zones: &["wan-a"],
        })?;

        let out = project_answer_to_evidence(
            "obs:drift:1",
            &receipt,
            &question,
            &answer,
            domains.failure_domains_set(),
            Some(ObserverCalibrationBinding {
                manifest: &manifest,
                calibration: &cal,
                observed_fps_milli: 5_000,
                observed_grayscale_only: false,
            }),
        )?;

        assert_eq!(
            out.model_drift,
            Some(ObserverModelDriftDetected {
                provider_id: "respan".to_owned(),
                expected_resolved_model: "span-03-2026-12-07".to_owned(),
                observed_resolved_model: "span-03-2026-12-15".to_owned(),
                question_id: "q_entry".to_owned(),
                expected_calibration_key: key,
            })
        );
        match &out.item.calibration {
            Calibration::Uncalibrated { reason } => {
                assert!(reason.starts_with("observer_model_drift:"), "{reason}");
                assert!(valid_text(reason));
            }
            Calibration::Calibrated { .. } => {
                return Err("drifted model must be demoted to Uncalibrated".into());
            }
        }
        assert_eq!(out.knowledge_state, KnowledgeState::Unknown);

        // Extreme 128-byte model names still produce a bounded valid_text reason <= MAX_TEXT.
        let long_expected = "a".repeat(MAX_OBSERVER_LINEAGE_FIELD_BYTES);
        let long_observed = "b".repeat(MAX_OBSERVER_LINEAGE_FIELD_BYTES);
        let mut long_manifest = manifest;
        long_manifest.resolved_model = long_expected;
        let long_key = long_manifest.calibration_key();
        let long_cal =
            ScoreCalibration::from_counts(&long_key, &[0, 500_000], &[(5, 50), (50, 5)])?;
        let long_lineage = sample_lineage("respan", "span-03", &long_observed);
        let long_receipt = sample_receipt("cam-front", long_lineage, contract, true)?;
        let long_question = base_noul_question("q_entry", Some(long_key));
        let long_out = project_answer_to_evidence(
            "obs:drift:long",
            &long_receipt,
            &long_question,
            &answer,
            domains.failure_domains_set(),
            Some(ObserverCalibrationBinding {
                manifest: &long_manifest,
                calibration: &long_cal,
                observed_fps_milli: 5_000,
                observed_grayscale_only: false,
            }),
        )?;
        match &long_out.item.calibration {
            Calibration::Uncalibrated { reason } => {
                assert!(reason.len() <= MAX_TEXT);
                assert!(valid_text(reason));
            }
            Calibration::Calibrated { .. } => return Err("expected Uncalibrated".into()),
        }
        Ok(())
    }

    #[test]
    fn non_model_axis_mismatch_and_unpinned_lab_alias_demote() -> TestResult {
        let contract = ContentDigest::sha256(b"contract-v1");
        let manifest = sample_manifest(contract, "q_entry", &HypothesisTargetProjection::NoulYes);
        let key = manifest.calibration_key();
        let cal = ScoreCalibration::from_counts(&key, &[0, 500_000], &[(5, 50), (50, 5)])?;
        let question = base_noul_question("q_entry", Some(key));
        let lineage = sample_lineage("respan", "span-03", "span-03-2026-12-07");
        let receipt = sample_receipt("cam-front", lineage, contract, true)?;
        let answer = BoundAnswer {
            question_id: "q_entry".to_owned(),
            value: ObserverAnswerValue::Noul {
                yes_ppm: 900_000,
                no_ppm: 100_000,
            },
        };
        let domains: BTreeSet<String> = ["observer:fam:span-03".to_owned()].into_iter().collect();

        // Matching binding calibrates cleanly.
        let ok_out = project_answer_to_evidence(
            "obs:ok",
            &receipt,
            &question,
            &answer,
            domains.clone(),
            Some(ObserverCalibrationBinding {
                manifest: &manifest,
                calibration: &cal,
                observed_fps_milli: 5_000,
                observed_grayscale_only: false,
            }),
        )?;
        assert!(matches!(
            ok_out.item.calibration,
            Calibration::Calibrated { .. }
        ));
        assert_eq!(ok_out.knowledge_state, KnowledgeState::Estimated);
        assert!(ok_out.model_drift.is_none());

        // Grayscale mismatch demotes without false model_drift.
        let gray_out = project_answer_to_evidence(
            "obs:gray",
            &receipt,
            &question,
            &answer,
            domains.clone(),
            Some(ObserverCalibrationBinding {
                manifest: &manifest,
                calibration: &cal,
                observed_fps_milli: 5_000,
                observed_grayscale_only: true,
            }),
        )?;
        assert_eq!(
            gray_out.item.calibration,
            Calibration::Uncalibrated {
                reason: "observer_calibration_mismatch:grayscale_only".to_owned()
            }
        );
        assert!(gray_out.model_drift.is_none());

        // FPS mismatch demotes.
        let fps_out = project_answer_to_evidence(
            "obs:fps",
            &receipt,
            &question,
            &answer,
            domains.clone(),
            Some(ObserverCalibrationBinding {
                manifest: &manifest,
                calibration: &cal,
                observed_fps_milli: 1_000,
                observed_grayscale_only: false,
            }),
        )?;
        assert_eq!(
            fps_out.item.calibration,
            Calibration::Uncalibrated {
                reason: "observer_calibration_mismatch:target_fps_milli".to_owned()
            }
        );

        // Unpinned lab alias demotes even if manifest matches.
        let mut lab_lineage = sample_lineage("respan", "span-03", "span-03-2026-12-07");
        lab_lineage.unpinned_lab_alias = true;
        let lab_receipt = sample_receipt("cam-front", lab_lineage, contract, true)?;
        let lab_out = project_answer_to_evidence(
            "obs:lab",
            &lab_receipt,
            &question,
            &answer,
            domains,
            Some(ObserverCalibrationBinding {
                manifest: &manifest,
                calibration: &cal,
                observed_fps_milli: 5_000,
                observed_grayscale_only: false,
            }),
        )?;
        assert_eq!(
            lab_out.item.calibration,
            Calibration::Uncalibrated {
                reason: "observer_unpinned_model_alias".to_owned()
            }
        );
        Ok(())
    }

    #[test]
    fn choice_refutation_does_not_invert_and_rounding_overflow_clamps_cleanly() -> TestResult {
        // High confidence on "benign" MUST NOT invert into positive threat score!
        let subset: BTreeSet<String> = ["threat_a".to_owned(), "threat_b".to_owned()]
            .into_iter()
            .collect();
        let projection = HypothesisTargetProjection::ChoiceSubsetSum(subset);
        let mut probs = BTreeMap::new();
        probs.insert("benign".to_owned(), 990_000);
        probs.insert("threat_a".to_owned(), 3_000);
        probs.insert("threat_b".to_owned(), 2_000);
        let answer = ObserverAnswerValue::Choice {
            selected: "benign".to_owned(),
            probabilities_ppm: probs,
            confidence_ppm: Some(995_000),
        };
        let projected = project_answer(&projection, &answer)?;
        // sum = 5_000, |S| = 2, half = ceil(2/2) = 1 -> [4_999, 5_001].
        assert_eq!(
            projected,
            ProjectedScore::Bracket {
                lo_ppm: 4_999,
                hi_ppm: 5_001
            }
        );

        // Calibrating confirms strongly negative LLR (never positive alert!).
        let cal = ScoreCalibration::from_counts(
            "obs_cal:v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &[0, 500_000],
            &[(2, 200), (200, 2)],
        )?;
        match calibrate_score_bracket(&cal, 4_999, 5_001)? {
            Calibration::Calibrated { llr, .. } => {
                assert!(
                    llr.hi() < 0,
                    "benign Choice must yield negative LLR: {llr:?}"
                );
            }
            Calibration::Uncalibrated { reason } => return Err(reason.into()),
        }

        // Rounding sum > 1_000_000 (3 * 333_334 = 1_000_002) clamps cleanly to [1_000_000, 1_000_000].
        let all_three: BTreeSet<String> = ["a".to_owned(), "b".to_owned(), "c".to_owned()]
            .into_iter()
            .collect();
        let mut over = BTreeMap::new();
        over.insert("a".to_owned(), 333_334);
        over.insert("b".to_owned(), 333_334);
        over.insert("c".to_owned(), 333_334);
        let over_answer = ObserverAnswerValue::Choice {
            selected: "a".to_owned(),
            probabilities_ppm: over,
            confidence_ppm: Some(1_000_000),
        };
        let over_proj = project_answer(
            &HypothesisTargetProjection::ChoiceSubsetSum(all_three),
            &over_answer,
        )?;
        assert_eq!(
            over_proj,
            ProjectedScore::Bracket {
                lo_ppm: 1_000_000,
                hi_ppm: 1_000_000
            }
        );

        // Bracket crossing bin boundary [499_999, 500_001] takes exact hull of both bins.
        let hull_cal = calibrate_score_bracket(&cal, 499_999, 500_001)?;
        let expected_hull = cal.bins[0].llr.hull(cal.bins[1].llr);
        match hull_cal {
            Calibration::Calibrated { llr, .. } => assert_eq!(llr, expected_hull),
            Calibration::Uncalibrated { reason } => return Err(reason.into()),
        }
        Ok(())
    }

    #[test]
    fn score_tail_normalized_mean_number_null_and_advisory_spatial() -> TestResult {
        // ScoreTailAtLeast(2) on 4 levels with rounding sum spanning bin boundary.
        let score = ObserverAnswerValue::Score {
            selected_level: 0,
            probabilities_ppm: vec![200_000, 300_000, 250_000, 250_000],
            confidence_ppm: Some(999_999),
        };
        assert_eq!(
            project_answer(&HypothesisTargetProjection::ScoreTailAtLeast(2), &score)?,
            ProjectedScore::Bracket {
                lo_ppm: 499_999,
                hi_ppm: 500_001
            }
        );

        // ScoreNormalizedMean brackets exact 500_000 on rounded uniform [1/3, 1/3, 1/3].
        let uniform3 = ObserverAnswerValue::Score {
            selected_level: 2,
            probabilities_ppm: vec![333_333, 333_333, 333_334],
            confidence_ppm: None,
        };
        match project_answer(&HypothesisTargetProjection::ScoreNormalizedMean, &uniform3)? {
            ProjectedScore::Bracket { lo_ppm, hi_ppm } => {
                assert!(
                    lo_ppm <= 500_000 && 500_000 <= hi_ppm,
                    "[{lo_ppm}, {hi_ppm}]"
                );
            }
            other => return Err(format!("unexpected {other:?}").into()),
        }

        // Number { value_milli: None } ("number": null) -> Indeterminate (KSTATE-008), NEVER 0!
        let null_num = ObserverAnswerValue::number(None, "null", Some(100_000))?;
        let pred = HypothesisTargetProjection::NumberPredicate {
            lo_milli: 1_000,
            hi_milli: 5_000,
        };
        let null_proj = project_answer(&pred, &null_num)?;
        assert_eq!(
            null_proj,
            ProjectedScore::Indeterminate {
                reason: "observer_number_null_indeterminate".to_owned()
            }
        );
        assert_eq!(null_proj.knowledge_state(), KnowledgeState::Indeterminate);
        assert_eq!(null_proj.knowledge_state().id(), "KSTATE-008");

        // Crisp in-range and out-of-range Number predicates.
        let in_num = ObserverAnswerValue::number(Some(3_000), "3.0", None)?;
        assert_eq!(
            project_answer(&pred, &in_num)?,
            ProjectedScore::Bracket {
                lo_ppm: 1_000_000,
                hi_ppm: 1_000_000
            }
        );
        let out_num = ObserverAnswerValue::number(Some(6_000), "6.0", None)?;
        assert_eq!(
            project_answer(&pred, &out_num)?,
            ProjectedScore::Bracket {
                lo_ppm: 0,
                hi_ppm: 0
            }
        );

        // Affine soft-margin helper including extreme i64 boundaries (zero overflow).
        assert_eq!(
            project_number_affine_ppm(Some(6_000), 1_000, 5_000, 2_000)?,
            ProjectedScore::Bracket {
                lo_ppm: 500_000,
                hi_ppm: 500_000
            }
        );
        assert_eq!(
            project_number_affine_ppm(Some(i64::MIN), 0, i64::MAX, u64::MAX)?,
            ProjectedScore::Bracket {
                lo_ppm: 499_999,
                hi_ppm: 500_000
            }
        );

        // NonNumericAdvisoryOnly on Boxes2d and Heatmap2d.
        let boxes = ObserverAnswerValue::Boxes2d {
            boxes: vec![make_bbox(100_000, 100_000, 400_000, 500_000)],
        };
        assert_eq!(
            project_answer(&HypothesisTargetProjection::NonNumericAdvisoryOnly, &boxes)?,
            ProjectedScore::AdvisoryOnly {
                reason: "observer_advisory_spatial_only".to_owned()
            }
        );
        let heatmap = ObserverAnswerValue::Heatmap2d(QuantizedHeatmap2d {
            width: 4,
            height: 4,
            cells_u16: vec![0; 16],
            mask_applied: false,
            renormalized_over_unmasked: false,
            mask_binding_digest: ContentDigest::sha256(b"mask"),
            letterbox_inverted: true,
            peak_x_ppm: 0,
            peak_y_ppm: 0,
            peak_mass_ppm: 0,
            total_mass_ppm: 0,
        });
        assert_eq!(
            project_answer(
                &HypothesisTargetProjection::NonNumericAdvisoryOnly,
                &heatmap
            )?,
            ProjectedScore::AdvisoryOnly {
                reason: "observer_advisory_spatial_only".to_owned()
            }
        );
        Ok(())
    }

    #[test]
    fn abstained_yields_unknown_knowledge_state_and_blocks_reject() -> TestResult {
        let contract = ContentDigest::sha256(b"contract-v1");
        let question = base_noul_question("q_entry", None);
        let lineage = sample_lineage("respan", "span-03", "span-03-2026-12-07");
        let receipt = sample_receipt("cam-front", lineage, contract, true)?;
        let abstained = BoundAnswer {
            question_id: "q_entry".to_owned(),
            value: ObserverAnswerValue::Abstained {
                reason_code: "heavy_glare".to_owned(),
            },
        };
        let domains: BTreeSet<String> = ["observer:fam:span-03".to_owned()].into_iter().collect();
        let projected = project_answer_to_evidence(
            "obs:abstain:1",
            &receipt,
            &question,
            &abstained,
            domains,
            None,
        )?;
        assert_eq!(projected.item.observability, Observability::Observed);
        assert_eq!(
            projected.item.calibration,
            Calibration::Uncalibrated {
                reason: "observer_abstained:heavy_glare".to_owned()
            }
        );
        assert_eq!(projected.knowledge_state, KnowledgeState::Unknown);

        // Alone with complete coverage: fuse() emits "unknown" (KSTATE-003), NOT "not_observable"!
        let alone_query = make_query(
            "hyp:abstain",
            LlrInterval::point(-2_000)?,
            vec![projected.item.clone()],
        );
        let alone_outcome = fuse(&alone_query)?;
        assert_eq!(alone_outcome.knowledge_state, "unknown");
        assert_ne!(alone_outcome.knowledge_state, "not_observable");
        assert_ne!(alone_outcome.decision, Decision::Reject);
        assert_eq!(alone_outcome.decision, Decision::RetainSilently);
        assert!(alone_outcome.reasons.contains(&Reason::AbsenceNotCertified));
        assert!(
            alone_outcome
                .uncalibrated
                .contains(&"obs:abstain:1".to_owned())
        );

        // Even paired with a strongly negative calibrated sibling, Abstained still blocks Reject!
        let neg_sibling =
            calibrated_evidence("obs:neg:1", "cam-side", &["model:yolox"], -2_000, -1_500)?;
        let paired_query = make_query(
            "hyp:abstain-paired",
            LlrInterval::point(-500)?,
            vec![projected.item, neg_sibling],
        );
        let paired_outcome = fuse(&paired_query)?;
        assert_ne!(paired_outcome.decision, Decision::Reject);
        assert_eq!(paired_outcome.decision, Decision::RetainSilently);
        assert!(
            paired_outcome
                .reasons
                .contains(&Reason::AbsenceNotCertified)
        );
        assert!(
            paired_outcome
                .reasons
                .contains(&Reason::UncalibratedEvidenceIgnored)
        );
        Ok(())
    }

    #[test]
    fn zero_count_wilson_cliff_bin_is_demoted_instead_of_negative_100k() -> TestResult {
        // Bin 0 has positives = 0 (Wilson cliff -> -100_000 mban!).
        // Bin 1 is populated (20 pos, 10 neg).
        // Bin 2 has negatives = 0 (Wilson cliff -> +100_000 mban!).
        let cal = ScoreCalibration::from_counts(
            "obs_cal:v1:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            &[0, 300_000, 700_000],
            &[(0, 40), (20, 10), (30, 0)],
        )?;
        assert_eq!(cal.bins[0].llr.lo(), -MAX_ABS_LLR);
        assert_eq!(cal.bins[2].llr.hi(), MAX_ABS_LLR);
        assert!(is_sparse_or_cliff_bin(&cal.bins[0]));
        assert!(!is_sparse_or_cliff_bin(&cal.bins[1]));
        assert!(is_sparse_or_cliff_bin(&cal.bins[2]));

        assert_eq!(
            calibrate_score_bracket(&cal, 100_000, 100_000)?,
            Calibration::Uncalibrated {
                reason: "observer_sparse_calibration_bin".to_owned()
            }
        );
        assert_eq!(
            calibrate_score_bracket(&cal, 900_000, 900_000)?,
            Calibration::Uncalibrated {
                reason: "observer_sparse_calibration_bin".to_owned()
            }
        );
        // Bracket straddling populated bin 1 and sparse bin 0 must also demote!
        assert_eq!(
            calibrate_score_bracket(&cal, 299_999, 300_001)?,
            Calibration::Uncalibrated {
                reason: "observer_sparse_calibration_bin".to_owned()
            }
        );
        // Strictly inside populated bin 1 calibrates normally.
        assert!(matches!(
            calibrate_score_bracket(&cal, 400_000, 600_000)?,
            Calibration::Calibrated { .. }
        ));
        Ok(())
    }

    #[test]
    fn failure_domain_builder_slots_budget_and_egress_segregation() -> TestResult {
        let lineage_a = sample_lineage("respan", "span-03", "span-03-2026-12-07");
        let lineage_b = sample_lineage("google", "gemini-2", "gemini-2.5-pro-001");
        let long_session = "s".repeat(500);
        let ten_infra = [
            "infra:0",
            "infra:1",
            "infra:2",
            "infra:3",
            "infra:4",
            "infra:5",
            "infra:6",
            "infra:7",
            "infra:8",
            "infra:9",
            "infra:0",            // duplicate must dedupe!
            "egress:wan-primary", // must divert to availability_ablation_tags!
        ];
        let built_a = build_observer_failure_domains(ObserverDomainParams {
            lineage: &lineage_a,
            session_epoch: Some((&long_session, 7)),
            frame_preprocess: Some((512, 85)),
            infra_domains: &ten_infra,
            egress_zones: &["wan-backup", "egress:wan-primary"],
        })?;
        assert_eq!(built_a.failure_domains.len(), MAX_DOMAINS_PER_ITEM);
        assert!(built_a.failure_domains.iter().all(|d| d.len() <= MAX_TEXT));
        assert!(
            built_a
                .failure_domains
                .iter()
                .all(|d| !d.starts_with("egress:"))
        );
        assert_eq!(built_a.failure_domains[0], "observer:prov:respan");
        assert_eq!(built_a.failure_domains[1], "observer:fam:span-03");
        assert_eq!(built_a.failure_domains[2], "observer:bb:span-03-bb");
        assert_eq!(built_a.failure_domains[3], "observer:lin:span-03-lin");
        assert!(built_a.failure_domains[4].starts_with("observer:sess:"));
        assert!(built_a.failure_domains[4].ends_with(":e7"));
        assert_eq!(built_a.failure_domains[4].len(), 14 + 16 + 3);
        assert_eq!(built_a.failure_domains[5], "observer:fpre:span-03:512x85");
        assert_eq!(
            built_a.availability_ablation_tags,
            vec![
                "egress:wan-backup".to_owned(),
                "egress:wan-primary".to_owned()
            ]
        );

        // Family-scoped preprocess slot does NOT collide across distinct model families!
        let built_b = build_observer_failure_domains(ObserverDomainParams {
            lineage: &lineage_b,
            session_epoch: Some((&long_session, 7)),
            frame_preprocess: Some((512, 85)),
            infra_domains: &[],
            egress_zones: &[],
        })?;
        assert_eq!(built_b.failure_domains[5], "observer:fpre:gemini-2:512x85");
        assert_ne!(built_a.failure_domains[5], built_b.failure_domains[5]);

        // 16 domains fit cleanly into fss_fusion::fuse() (intrinsic sensor:<id> added post-validate).
        let item = EvidenceItem {
            id: "obs:full16".to_owned(),
            sensor: "cam-front".to_owned(),
            failure_domains: built_a.failure_domains_set(),
            calibration: Calibration::Calibrated {
                generation: "obs_cal:v1:cccccccccccccccccccccccccccccccc".to_owned(),
                llr: LlrInterval::new(400, 600)?,
            },
            observability: Observability::Observed,
        };
        let query = make_query("hyp:dom16", LlrInterval::point(0)?, vec![item]);
        let outcome = fuse(&query)?;
        assert_eq!(outcome.clusters[0].failure_domains.len(), 17);

        // 11th distinct infra domain rejected fail-closed!
        let eleven_infra = [
            "infra:0", "infra:1", "infra:2", "infra:3", "infra:4", "infra:5", "infra:6", "infra:7",
            "infra:8", "infra:9", "infra:10",
        ];
        assert!(
            build_observer_failure_domains(ObserverDomainParams {
                lineage: &lineage_a,
                session_epoch: None,
                frame_preprocess: None,
                infra_domains: &eleven_infra,
                egress_zones: &[],
            })
            .is_err()
        );

        // Availability ablation works when caller runs ablate() on an egress-tagged query copy.
        let mut ablate_domains: BTreeSet<String> = ["observer:fam:span-03".to_owned()].into();
        ablate_domains.insert(built_a.availability_ablation_tags[0].clone());
        let ablate_item = EvidenceItem {
            id: "obs:wan".to_owned(),
            sensor: "cam-front".to_owned(),
            failure_domains: ablate_domains,
            calibration: Calibration::Calibrated {
                generation: "obs_cal:v1:cccccccccccccccccccccccccccccccc".to_owned(),
                llr: LlrInterval::new(800, 900)?,
            },
            observability: Observability::Observed,
        };
        let ablate_query = make_query("hyp:wan", LlrInterval::point(0)?, vec![ablate_item]);
        let ablation = ablate(
            &ablate_query,
            &[AblationTarget::FailureDomain(
                "egress:wan-backup".to_owned(),
            )],
        )?;
        assert_eq!(ablation.unavailable_evidence(), &["obs:wan".to_owned()]);
        Ok(())
    }

    #[test]
    fn dual_axis_resolves_2x2_bridge_rejects_same_family_and_blocks_contradiction() -> TestResult {
        // 1. 2x2 {front, side} x {span-03, yolox} -> union-find collapses to 1 cluster,
        //    yet bipartite witness finds strictly disjoint ("front/span-03", "side/yolox")!
        let front_span = calibrated_evidence(
            "front/span-03",
            "cam:front",
            &[
                "observer:prov:respan",
                "observer:fam:span-03",
                "observer:bb:span-bb",
                "observer:lin:span-lin",
                "poe:switch-a",
            ],
            800,
            950,
        )?;
        let front_yolox = calibrated_evidence(
            "front/yolox",
            "cam:front",
            &[
                "observer:prov:local",
                "observer:fam:yolox-nano",
                "observer:bb:cspdarknet",
                "observer:lin:coco",
                "poe:switch-a",
            ],
            800,
            950,
        )?;
        let side_span = calibrated_evidence(
            "side/span-03",
            "cam:side",
            &[
                "observer:prov:respan",
                "observer:fam:span-03",
                "observer:bb:span-bb",
                "observer:lin:span-lin",
                "poe:switch-b",
            ],
            800,
            950,
        )?;
        let side_yolox = calibrated_evidence(
            "side/yolox",
            "cam:side",
            &[
                "observer:prov:local",
                "observer:fam:yolox-nano",
                "observer:bb:cspdarknet",
                "observer:lin:coco",
                "poe:switch-b",
            ],
            800,
            950,
        )?;

        let q_2x2 = make_query(
            "hyp:2x2",
            LlrInterval::point(0)?,
            vec![
                front_span.clone(),
                front_yolox.clone(),
                side_span.clone(),
                side_yolox.clone(),
            ],
        );
        let report_2x2 = fuse_with_dual_axis(&q_2x2)?;
        assert_eq!(report_2x2.full_graph.clusters.len(), 1);
        assert_eq!(report_2x2.full_graph.supporting_clusters, 1);
        assert!(report_2x2.resolved_transitive_bridge);
        assert_eq!(
            report_2x2.verdict,
            CorroborationAxisVerdict::Corroborated {
                witness_pair: ("front/span-03".to_owned(), "side/yolox".to_owned()),
            }
        );

        // 2. {front, side} x {span-03} (same model family only) -> SharedModelMultiCamera!
        let q_same_fam = make_query(
            "hyp:same-fam",
            LlrInterval::point(0)?,
            vec![front_span.clone(), side_span.clone()],
        );
        let report_same = fuse_with_dual_axis(&q_same_fam)?;
        assert!(!report_same.verdict.is_corroborated());
        match &report_same.verdict {
            CorroborationAxisVerdict::SharedModelMultiCamera {
                shared_domains,
                sensor_ids,
            } => {
                assert!(shared_domains.contains("observer:fam:span-03"));
                assert_eq!(sensor_ids.len(), 2);
                assert!(sensor_ids.contains("cam:front"));
                assert!(sensor_ids.contains("cam:side"));
            }
            other => return Err(format!("expected SharedModelMultiCamera, got {other:?}").into()),
        }

        // 3. Contradiction on ANY item blocks Corroborated (strictly Contradicted)!
        let front_yolox_contra = calibrated_evidence(
            "front/yolox",
            "cam:front",
            &[
                "observer:prov:local",
                "observer:fam:yolox-nano",
                "poe:switch-a",
            ],
            -400,
            -250,
        )?;
        let q_contra = make_query(
            "hyp:contra",
            LlrInterval::point(0)?,
            vec![
                front_span.clone(),
                front_yolox_contra,
                side_span.clone(),
                side_yolox.clone(),
            ],
        );
        let report_contra = fuse_with_dual_axis(&q_contra)?;
        assert_eq!(
            report_contra.verdict,
            CorroborationAxisVerdict::Contradicted
        );
        assert!(!report_contra.verdict.is_corroborated());

        // Weakly opposing item [-150, 0] in its own cluster also blocks Corroborated!
        let weak_contra = calibrated_evidence("rear/pir", "pir:rear", &["infra:pir-bus"], -150, 0)?;
        let q_weak_contra = make_query(
            "hyp:weak-contra",
            LlrInterval::point(0)?,
            vec![front_span.clone(), side_yolox.clone(), weak_contra],
        );
        assert_eq!(
            fuse_with_dual_axis(&q_weak_contra)?.verdict,
            CorroborationAxisVerdict::Contradicted
        );

        // 4. Shared site UPS across all 4 items breaks disjointness!
        let mut shared_items = vec![
            front_span.clone(),
            front_yolox,
            side_span,
            side_yolox.clone(),
        ];
        for item in &mut shared_items {
            item.failure_domains.insert("power:site-ups".to_owned());
        }
        let report_ups =
            fuse_with_dual_axis(&make_query("hyp:ups", LlrInterval::point(0)?, shared_items))?;
        assert!(!report_ups.verdict.is_corroborated());

        // 5. Already-disjoint 2-cluster graph -> Corroborated with resolved_transitive_bridge=false.
        let report_direct = fuse_with_dual_axis(&make_query(
            "hyp:direct",
            LlrInterval::point(0)?,
            vec![front_span.clone(), side_yolox],
        ))?;
        assert!(!report_direct.resolved_transitive_bridge);
        assert!(report_direct.verdict.is_corroborated());

        // 6. Single item -> SingleDomainOnly; empty -> NoSupportingEvidence.
        assert_eq!(
            fuse_with_dual_axis(&make_query(
                "hyp:single",
                LlrInterval::point(0)?,
                vec![front_span],
            ))?
            .verdict,
            CorroborationAxisVerdict::SingleDomainOnly
        );
        assert_eq!(
            fuse_with_dual_axis(&make_query("hyp:none", LlrInterval::point(0)?, Vec::new()))?
                .verdict,
            CorroborationAxisVerdict::NoSupportingEvidence
        );
        Ok(())
    }

    #[test]
    fn epoch_hull_positive_tempering_and_episode_eprocess_validity() -> TestResult {
        // Empty hull fails closed.
        assert!(collapse_epoch_beats_hull(&[]).is_err());

        // Exact [min lo, max hi] hull (NOT median/Q1!).
        let hull = collapse_epoch_beats_hull(&[
            LlrInterval::new(100, 200)?,
            LlrInterval::new(400, 600)?,
            LlrInterval::new(450, 500)?,
            LlrInterval::new(500, 900)?,
        ])?;
        assert_eq!(hull, LlrInterval::new(100, 900)?);

        // Positive-only tempering NEVER clamps negative LLRs upward!
        assert!(temper_positive_only(LlrInterval::new(100, 200)?, 0).is_err());
        assert!(temper_positive_only(LlrInterval::new(100, 200)?, -50).is_err());
        assert_eq!(
            temper_positive_only(LlrInterval::new(-5_000, -1_200)?, 300)?,
            LlrInterval::new(-5_000, -1_200)?
        );
        assert_eq!(
            temper_positive_only(LlrInterval::new(-400, 1_200)?, 300)?,
            LlrInterval::new(-400, 300)?
        );
        assert_eq!(
            temper_positive_only(LlrInterval::new(700, 1_200)?, 300)?,
            LlrInterval::new(300, 300)?
        );

        // QualifiedTestSupermartingale ONLY when every single precondition holds.
        let wide_cfg = EProcessConfig {
            alert_threshold_mban: 1_800,
            floor_mban: -10_000,
            ceiling_mban: 10_000,
            min_independent_clusters: 2,
        };
        let arl = EmpiricalEpisodeArlProof {
            measured_fa_per_cam_day_milli: 120,
            upper_bound_milli: 350,
            calibration_episodes: 200,
        };
        let full_qual = EpisodeQualification {
            stateful_memory_used: false,
            simultaneous_bounds_verified: true,
            conditional_independence_verified: true,
            empirical_arl: Some(arl),
        };
        let mut ep = EpisodeObserverEProcess::new("hyp:ep", wide_cfg, 16, full_qual)?;
        assert_eq!(
            ep.validity_status(),
            StatisticalValidityStatus::QualifiedTestSupermartingale
        );

        // Unclamped step keeps QualifiedTestSupermartingale and blocks duplicate replay!
        let item1 = calibrated_evidence("b1", "cam:front", &["observer:fam:span-03"], 600, 700)?;
        let q1 = make_query("hyp:ep", LlrInterval::point(0)?, vec![item1]);
        let src1 = ContentDigest::sha256(b"beat-source-1");
        let b1 = BTreeMap::from([("b1".to_owned(), Some(src1))]);
        let (_, s1) = ep.observe_step(&q1, &b1)?;
        assert_eq!(
            s1.admissions()[0].disposition(),
            SourceDisposition::Admitted
        );
        assert_eq!(s1.step().accumulated_llr, LlrInterval::new(600, 700)?);
        assert!(!ep.saw_clamp_hit());
        assert_eq!(
            ep.validity_status(),
            StatisticalValidityStatus::QualifiedTestSupermartingale
        );

        // Duplicate beat replay under a new observation alias contributes 0 delta!
        let item1_alias =
            calibrated_evidence("b1-retry", "cam:front", &["observer:fam:span-03"], 600, 700)?;
        let q1_alias = make_query("hyp:ep", LlrInterval::point(0)?, vec![item1_alias]);
        let b1_alias = BTreeMap::from([("b1-retry".to_owned(), Some(src1))]);
        let (_, s_replay) = ep.observe_step(&q1_alias, &b1_alias)?;
        assert_eq!(
            s_replay.admissions()[0].disposition(),
            SourceDisposition::AlreadyAdmitted
        );
        assert_eq!(s_replay.step().step_delta_llr, LlrInterval::point(0)?);
        assert_eq!(s_replay.step().accumulated_llr, LlrInterval::new(600, 700)?);

        // Hitting floor_mban = 0 CUSUM disqualifies test supermartingale -> falls back to ARL!
        let mut cusum_ep =
            EpisodeObserverEProcess::new("hyp:ep", EProcessConfig::default(), 16, full_qual)?;
        let neg = calibrated_evidence("n1", "cam:front", &["observer:fam:span-03"], -500, -400)?;
        let q_neg = make_query("hyp:ep", LlrInterval::point(0)?, vec![neg]);
        let b_neg = BTreeMap::from([("n1".to_owned(), Some(ContentDigest::sha256(b"neg-1")))]);
        let _ = cusum_ep.observe_step(&q_neg, &b_neg)?;
        assert!(cusum_ep.saw_clamp_hit());
        assert_eq!(
            cusum_ep.validity_status(),
            StatisticalValidityStatus::EmpiricallyCalibratedEpisodeArl {
                measured_fa_per_cam_day_milli: 120,
                upper_bound_milli: 350,
                calibration_episodes: 200,
            }
        );

        // Hitting ceiling_mban disqualifies test supermartingale (NominalConditionalScoreOnly without ARL).
        let no_arl_qual = EpisodeQualification {
            empirical_arl: None,
            ..full_qual
        };
        let mut ceil_ep = EpisodeObserverEProcess::new("hyp:ep", wide_cfg, 16, no_arl_qual)?;
        let big = calibrated_evidence(
            "big1",
            "cam:front",
            &["observer:fam:span-03"],
            12_000,
            12_000,
        )?;
        let _ = ceil_ep.observe_step(
            &make_query("hyp:ep", LlrInterval::point(0)?, vec![big]),
            &BTreeMap::from([("big1".to_owned(), Some(ContentDigest::sha256(b"big-1")))]),
        )?;
        assert!(ceil_ep.saw_clamp_hit());
        assert_eq!(
            ceil_ep.validity_status(),
            StatisticalValidityStatus::NominalConditionalScoreOnly
        );

        // Reset disqualifies test supermartingale.
        let _ =
            ep.reset_observer_regime(&ObserverResetReason::RecurrentDriftDetected, "cam:front", 0);
        assert_eq!(ep.reset_count(), 1);
        assert!(matches!(
            ep.validity_status(),
            StatisticalValidityStatus::EmpiricallyCalibratedEpisodeArl { .. }
        ));

        // Stateful memory, marginal bounds, or missing independence each disqualify.
        for bad_qual in [
            EpisodeQualification {
                stateful_memory_used: true,
                ..no_arl_qual
            },
            EpisodeQualification {
                simultaneous_bounds_verified: false,
                ..no_arl_qual
            },
            EpisodeQualification {
                conditional_independence_verified: false,
                ..no_arl_qual
            },
        ] {
            let check = EpisodeObserverEProcess::new("hyp:ep", wide_cfg, 16, bad_qual)?;
            assert_eq!(
                check.validity_status(),
                StatisticalValidityStatus::NominalConditionalScoreOnly
            );
        }
        Ok(())
    }

    #[test]
    fn all_17_reset_reasons_preserve_v1_checkpoint_wire_tags_0_to_3() -> TestResult {
        // Tag 0 => None before any reset.
        let fresh = UniqueSourceEProcess::new("hyp:reset", EProcessConfig::default(), 8)?;
        let fresh_cp = fresh.checkpoint()?;
        assert_eq!(read_checkpoint_reset_tag(fresh_cp.bytes())?, 0);
        let restored_fresh =
            UniqueSourceEProcess::from_checkpoint(fresh_cp.bytes(), fresh_cp.digest())?;
        assert_eq!(restored_fresh.checkpoint()?, fresh_cp);

        let mut saw_tag_1 = false;
        let mut saw_tag_2 = false;
        let mut saw_tag_3 = false;

        assert_eq!(ObserverResetReason::ALL.len(), 17);
        for reason in ObserverResetReason::ALL {
            let mapped = to_eprocess_reset_reason(&reason);
            let expected_tag = match &mapped {
                RegimeResetReason::SensorHealthDegraded { reason: text, .. } => {
                    assert_eq!(text, &format!("observer:{}", reason.as_str()));
                    saw_tag_1 = true;
                    1
                }
                RegimeResetReason::ClockContinuityBroken { .. } => {
                    saw_tag_2 = true;
                    2
                }
                RegimeResetReason::OperatorReset { reason: text } => {
                    assert_eq!(text, &format!("observer:{}", reason.as_str()));
                    saw_tag_3 = true;
                    3
                }
            };

            let mut proc = UniqueSourceEProcess::new("hyp:reset", EProcessConfig::default(), 8)?;
            let ev = calibrated_evidence("e1", "cam:front", &["observer:fam:span-03"], 300, 400)?;
            let _ = proc.observe_step(
                &make_query("hyp:reset", LlrInterval::point(0)?, vec![ev]),
                &BTreeMap::from([("e1".to_owned(), Some(ContentDigest::sha256(b"src-e1")))]),
            )?;
            let step = proc.reset_regime(mapped.clone());
            assert_eq!(step.step().last_reset, Some(mapped));

            let cp = proc.checkpoint()?;
            assert_eq!(read_checkpoint_reset_tag(cp.bytes())?, expected_tag);
            let restored = UniqueSourceEProcess::from_checkpoint(cp.bytes(), cp.digest())?;
            assert_eq!(restored.checkpoint()?, cp);
        }

        assert!(saw_tag_1 && saw_tag_2 && saw_tag_3);
        Ok(())
    }

    #[test]
    fn drift_probe_eligibility_quota_partition_tv_and_reset_ladder() -> TestResult {
        // 1. TemporalSupportClass probe eligibility.
        let single = TemporalSupportClass::SingleFrameObservable;
        let motion = TemporalSupportClass::ShortWindowMotion { window_secs: 6 };
        let episodic = TemporalSupportClass::EpisodicMemoryDependent {
            max_horizon_secs: 300,
        };
        assert!(is_probe_eligible(&single, DriftCheckProbeKind::SingleFrame));
        assert!(is_probe_eligible(
            &single,
            DriftCheckProbeKind::MultiFrameBurst { frame_count: 2 }
        ));
        assert!(!is_probe_eligible(
            &single,
            DriftCheckProbeKind::MultiFrameBurst { frame_count: 0 }
        ));
        assert!(!is_probe_eligible(
            &motion,
            DriftCheckProbeKind::SingleFrame
        ));
        assert!(!is_probe_eligible(
            &motion,
            DriftCheckProbeKind::MultiFrameBurst { frame_count: 1 }
        ));
        assert!(is_probe_eligible(
            &motion,
            DriftCheckProbeKind::MultiFrameBurst { frame_count: 2 }
        ));
        assert!(is_probe_eligible(
            &motion,
            DriftCheckProbeKind::MultiFrameBurst { frame_count: 4 }
        ));
        assert!(!is_probe_eligible(
            &motion,
            DriftCheckProbeKind::MultiFrameBurst { frame_count: 5 }
        ));
        assert!(is_probe_eligible(
            &motion,
            DriftCheckProbeKind::PairedAnchorAndCurrent
        ));
        assert!(!is_probe_eligible(
            &episodic,
            DriftCheckProbeKind::SingleFrame
        ));
        assert!(!is_probe_eligible(
            &episodic,
            DriftCheckProbeKind::MultiFrameBurst { frame_count: 3 }
        ));
        assert!(is_probe_eligible(
            &episodic,
            DriftCheckProbeKind::PairedAnchorAndCurrent
        ));

        // 2. Total Variation distance: 0.51/0.49 vs 0.49/0.51 = 20_000 (NOT a conflict!).
        assert_eq!(
            total_variation_distance_ppm(&[510_000, 490_000], &[490_000, 510_000])?,
            20_000
        );
        let choice_a = ObserverAnswerValue::Choice {
            selected: "a".to_owned(),
            probabilities_ppm: BTreeMap::from([
                ("a".to_owned(), 510_000),
                ("b".to_owned(), 490_000),
            ]),
            confidence_ppm: None,
        };
        let choice_b = ObserverAnswerValue::Choice {
            selected: "b".to_owned(),
            probabilities_ppm: BTreeMap::from([
                ("a".to_owned(), 490_000),
                ("b".to_owned(), 510_000),
            ]),
            confidence_ppm: None,
        };

        // 3. EpisodicMemoryDependent refuses 1-frame auto-reset without burning quota!
        let mut mon = DriftMonitor::default();
        let hi_noul = ObserverAnswerValue::Noul {
            yes_ppm: 900_000,
            no_ppm: 100_000,
        };
        let lo_noul = ObserverAnswerValue::Noul {
            yes_ppm: 50_000,
            no_ppm: 950_000,
        };
        for tick in 0..3 {
            let v = mon.evaluate(DriftCheckInput {
                now_ns: tick * SEC_NS,
                temporal_support: episodic,
                probe_kind: DriftCheckProbeKind::SingleFrame,
                quota_kind: DriftQuotaKind::FlipOrInjection,
                family_relation: DriftFamilyRelation::SameFamily,
                streaming_answer: &hi_noul,
                stateless_answer: &lo_noul,
                calibrated_intervals: None,
            })?;
            assert_eq!(v, DriftCheckVerdict::IneligibleForProbe);
        }
        assert_eq!(mon.consecutive_conflicts(), 0);
        assert_eq!(
            mon.quota()
                .remaining(DriftQuotaKind::FlipOrInjection, 10 * SEC_NS),
            8
        );

        // 4. Periodic hygiene cap (4/hr, min 600s) NEVER consumes flip/injection reserve (8/hr)!
        let mut quota = DriftQuotaTracker::default();
        assert!(quota.try_consume(DriftQuotaKind::PeriodicHygiene, 0)?);
        assert!(!quota.try_consume(DriftQuotaKind::PeriodicHygiene, 300 * SEC_NS)?);
        assert!(quota.try_consume(DriftQuotaKind::PeriodicHygiene, 600 * SEC_NS)?);
        assert!(quota.try_consume(DriftQuotaKind::PeriodicHygiene, 1_200 * SEC_NS)?);
        assert!(quota.try_consume(DriftQuotaKind::PeriodicHygiene, 1_800 * SEC_NS)?);
        // 5th periodic within 1 hour refused:
        assert!(!quota.try_consume(DriftQuotaKind::PeriodicHygiene, 2_400 * SEC_NS)?);
        // Reserve untouched: all 8 flip/injection checks remain available!
        assert_eq!(
            quota.remaining(DriftQuotaKind::FlipOrInjection, 2_400 * SEC_NS),
            8
        );
        for i in 0..8 {
            assert!(quota.try_consume(DriftQuotaKind::FlipOrInjection, (2_400 + i) * SEC_NS)?);
        }
        assert!(!quota.try_consume(DriftQuotaKind::FlipOrInjection, 2_410 * SEC_NS)?);
        // After 1 hour (t = 3_600s), the t = 0 periodic probe expires:
        assert!(quota.try_consume(DriftQuotaKind::PeriodicHygiene, 3_600 * SEC_NS)?);

        // 5. TV Agree + Abstained StatelessInconclusive + cross-family opposite-band + calibrated.
        assert_eq!(
            mon.evaluate(DriftCheckInput {
                now_ns: 100 * SEC_NS,
                temporal_support: single,
                probe_kind: DriftCheckProbeKind::SingleFrame,
                quota_kind: DriftQuotaKind::PeriodicHygiene,
                family_relation: DriftFamilyRelation::SameFamily,
                streaming_answer: &choice_a,
                stateless_answer: &choice_b,
                calibrated_intervals: None,
            })?,
            DriftCheckVerdict::Agree
        );

        let abstained = ObserverAnswerValue::Abstained {
            reason_code: "blur".to_owned(),
        };
        assert_eq!(
            mon.evaluate(DriftCheckInput {
                now_ns: 700 * SEC_NS,
                temporal_support: single,
                probe_kind: DriftCheckProbeKind::SingleFrame,
                quota_kind: DriftQuotaKind::PeriodicHygiene,
                family_relation: DriftFamilyRelation::SameFamily,
                streaming_answer: &hi_noul,
                stateless_answer: &abstained,
                calibrated_intervals: None,
            })?,
            DriftCheckVerdict::StatelessInconclusive
        );
        assert_eq!(mon.consecutive_conflicts(), 0);

        // Cross-family uncalibrated requires opposite band (>=750k vs <=250k): 700k vs 300k agrees!
        let mid_hi = ObserverAnswerValue::Noul {
            yes_ppm: 700_000,
            no_ppm: 300_000,
        };
        let mid_lo = ObserverAnswerValue::Noul {
            yes_ppm: 300_000,
            no_ppm: 700_000,
        };
        assert_eq!(
            mon.evaluate(DriftCheckInput {
                now_ns: 1_300 * SEC_NS,
                temporal_support: single,
                probe_kind: DriftCheckProbeKind::SingleFrame,
                quota_kind: DriftQuotaKind::PeriodicHygiene,
                family_relation: DriftFamilyRelation::CrossFamilyUncalibrated,
                streaming_answer: &mid_hi,
                stateless_answer: &mid_lo,
                calibrated_intervals: None,
            })?,
            DriftCheckVerdict::Agree
        );

        // Calibrated disjoint intervals trigger conflict; overlapping agree.
        let mut cal_mon = DriftMonitor::default();
        assert_eq!(
            cal_mon.evaluate(DriftCheckInput {
                now_ns: 0,
                temporal_support: single,
                probe_kind: DriftCheckProbeKind::SingleFrame,
                quota_kind: DriftQuotaKind::FlipOrInjection,
                family_relation: DriftFamilyRelation::CrossFamilyUncalibrated,
                streaming_answer: &mid_hi,
                stateless_answer: &mid_lo,
                calibrated_intervals: Some((
                    LlrInterval::new(100, 400)?,
                    LlrInterval::new(350, 700)?
                )),
            })?,
            DriftCheckVerdict::Agree
        );
        assert_eq!(
            cal_mon.evaluate(DriftCheckInput {
                now_ns: SEC_NS,
                temporal_support: single,
                probe_kind: DriftCheckProbeKind::SingleFrame,
                quota_kind: DriftQuotaKind::FlipOrInjection,
                family_relation: DriftFamilyRelation::CrossFamilyUncalibrated,
                streaming_answer: &mid_hi,
                stateless_answer: &mid_lo,
                calibrated_intervals: Some((
                    LlrInterval::new(500, 700)?,
                    LlrInterval::new(-300, -100)?
                )),
            })?,
            DriftCheckVerdict::ConflictObserved { consecutive: 1 }
        );

        // 6. Schmitt trigger hysteresis (enter=700k, exit=400k).
        let mut schmitt = SchmittTrigger::default();
        assert!(!schmitt.update(650_000)?);
        assert!(schmitt.update(700_000)?);
        assert!(schmitt.update(550_000)?);
        assert!(schmitt.update(400_001)?);
        assert!(!schmitt.update(400_000)?);
        assert!(!schmitt.update(699_999)?);

        // 7. Reset ladder [30s, 120s, 600s] + CooldownActive + 4th trigger latches persistent!
        let mut ladder = DriftMonitor::default();
        let mut step_conflict = |t_sec: i128| {
            ladder.evaluate(DriftCheckInput {
                now_ns: t_sec * SEC_NS,
                temporal_support: single,
                probe_kind: DriftCheckProbeKind::SingleFrame,
                quota_kind: DriftQuotaKind::FlipOrInjection,
                family_relation: DriftFamilyRelation::SameFamily,
                streaming_answer: &hi_noul,
                stateless_answer: &lo_noul,
                calibrated_intervals: None,
            })
        };
        assert_eq!(
            step_conflict(0)?,
            DriftCheckVerdict::ConflictObserved { consecutive: 1 }
        );
        assert_eq!(
            step_conflict(1)?,
            DriftCheckVerdict::ResetTriggered {
                resets_in_hour: 1,
                next_cooldown_secs: 30,
            }
        );
        // Inside 30s cooldown: refused without burning quota!
        assert_eq!(step_conflict(20)?, DriftCheckVerdict::CooldownActive);
        assert_eq!(
            step_conflict(31)?,
            DriftCheckVerdict::ConflictObserved { consecutive: 1 }
        );
        assert_eq!(
            step_conflict(32)?,
            DriftCheckVerdict::ResetTriggered {
                resets_in_hour: 2,
                next_cooldown_secs: 120,
            }
        );
        assert_eq!(step_conflict(151)?, DriftCheckVerdict::CooldownActive);
        assert_eq!(
            step_conflict(152)?,
            DriftCheckVerdict::ConflictObserved { consecutive: 1 }
        );
        assert_eq!(
            step_conflict(153)?,
            DriftCheckVerdict::ResetTriggered {
                resets_in_hour: 3,
                next_cooldown_secs: 600,
            }
        );
        assert_eq!(step_conflict(752)?, DriftCheckVerdict::CooldownActive);
        assert_eq!(
            step_conflict(753)?,
            DriftCheckVerdict::ConflictObserved { consecutive: 1 }
        );
        assert_eq!(
            step_conflict(754)?,
            DriftCheckVerdict::ObserverDriftPersistent
        );
        // Remains latched until explicit operator clear:
        assert_eq!(
            step_conflict(10_000)?,
            DriftCheckVerdict::ObserverDriftPersistent
        );
        assert!(ladder.is_persistent_drift_latched());
        ladder.clear_persistent_latch();
        assert!(!ladder.is_persistent_drift_latched());
        Ok(())
    }

    #[test]
    fn prompt_injection_suppresses_standup_and_catches_printed_signs() -> TestResult {
        let cfg = AbruptFlipConfig::default();

        // Fallen person standing back up (horizontal 600x200 -> vertical 200x600): suppressed!
        let fallen_hist = [ObserverFlipSample {
            timestamp_ns: 10 * SEC_NS,
            yes_ppm: 900_000,
            local_bbox: Some(make_bbox(100_000, 600_000, 700_000, 800_000)),
        }];
        let stood_up = ObserverFlipSample {
            timestamp_ns: 13 * SEC_NS,
            yes_ppm: 100_000,
            local_bbox: Some(make_bbox(300_000, 200_000, 500_000, 800_000)),
        };
        assert!(
            detect_abrupt_negative_flip(&fallen_hist, &stood_up, true, &cfg)?.is_none(),
            "benign stand-up posture recovery must NOT trigger prompt-injection alarm"
        );

        // Standing person revealing printed sign (vertical -> vertical): DOES trigger!
        let sign_hist = [ObserverFlipSample {
            timestamp_ns: 10 * SEC_NS,
            yes_ppm: 860_000,
            local_bbox: Some(make_bbox(300_000, 200_000, 500_000, 800_000)),
        }];
        let sign_curr = ObserverFlipSample {
            timestamp_ns: 14 * SEC_NS,
            yes_ppm: 120_000,
            local_bbox: Some(make_bbox(310_000, 200_000, 510_000, 800_000)),
        };
        let detected = detect_abrupt_negative_flip(&sign_hist, &sign_curr, true, &cfg)?;
        assert_eq!(
            detected,
            Some(SuspiciousAbruptNegativeFlip {
                peak_timestamp_ns: 10 * SEC_NS,
                peak_yes_ppm: 860_000,
                current_timestamp_ns: 14 * SEC_NS,
                current_yes_ppm: 120_000,
                elapsed_ns: 4_000_000_000,
            })
        );

        // Outside 1s..=10s window or without local person presence -> None.
        let too_soon = ObserverFlipSample {
            timestamp_ns: 10 * SEC_NS + 500_000_000,
            ..sign_curr.clone()
        };
        assert!(detect_abrupt_negative_flip(&sign_hist, &too_soon, true, &cfg)?.is_none());
        let too_late = ObserverFlipSample {
            timestamp_ns: 21 * SEC_NS,
            ..sign_curr.clone()
        };
        assert!(detect_abrupt_negative_flip(&sign_hist, &too_late, true, &cfg)?.is_none());
        assert!(detect_abrupt_negative_flip(&sign_hist, &sign_curr, false, &cfg)?.is_none());

        // SustainedDisagreementTracker catches pre-shown signs & slow probability ramps.
        let mut tracker = SustainedDisagreementTracker::new(700_000, 200_000, 4)?;
        assert!(!tracker.observe_tick(850_000, 150_000)?);
        assert!(!tracker.observe_tick(840_000, 140_000)?);
        tracker.observe_abstained();
        assert_eq!(tracker.consecutive_ticks(), 2);
        assert!(!tracker.observe_tick(830_000, 100_000)?);
        assert!(tracker.observe_tick(820_000, 50_000)?);
        assert!(tracker.is_triggered());
        // Agreement resets counter:
        assert!(!tracker.observe_tick(820_000, 600_000)?);
        assert_eq!(tracker.consecutive_ticks(), 0);
        Ok(())
    }

    #[test]
    fn property_rounding_brackets_and_tv_invariants() -> TestResult {
        // ChoiceSubsetSum rounding brackets always satisfy 0 <= lo <= hi <= 1_000_000 and
        // contain exact unrounded sum when each option is rounded within +-0.5 PPM.
        for n in 2_usize..=12 {
            let mut probs = BTreeMap::new();
            let base_p = MAX_SCORE_PPM / (n as u32);
            let rem = MAX_SCORE_PPM % (n as u32);
            for i in 0..n {
                let p = if (i as u32) < rem { base_p + 1 } else { base_p };
                probs.insert(format!("k{i:02}"), p);
            }
            for k in 1..=n {
                let subset: BTreeSet<String> = (0..k).map(|i| format!("k{i:02}")).collect();
                let ans = ObserverAnswerValue::Choice {
                    selected: "k00".to_owned(),
                    probabilities_ppm: probs.clone(),
                    confidence_ppm: Some(900_000),
                };
                match project_answer(&HypothesisTargetProjection::ChoiceSubsetSum(subset), &ans)? {
                    ProjectedScore::Bracket { lo_ppm, hi_ppm } => {
                        assert!(lo_ppm <= hi_ppm && hi_ppm <= MAX_SCORE_PPM);
                        // Exact rational k / n in PPM: check lo <= floor(k*1e6/n) and ceil(k*1e6/n) <= hi
                        // when rounding error <= 0.5 per term (our remainder shift is at most 1).
                        let true_floor = ((k as u64) * u64::from(MAX_SCORE_PPM)) / (n as u64);
                        let true_ceil = ((k as u64) * u64::from(MAX_SCORE_PPM)).div_ceil(n as u64);
                        assert!(
                            u64::from(lo_ppm) <= true_ceil && u64::from(hi_ppm) >= true_floor,
                            "n={n} k={k}: [{lo_ppm}, {hi_ppm}] vs [{true_floor}, {true_ceil}]"
                        );
                    }
                    other => return Err(format!("unexpected {other:?}").into()),
                }
            }
        }

        // ScoreNormalizedMean brackets exact 500_000 across all valid level counts 2..=10.
        for levels in 2_usize..=10 {
            let base = MAX_SCORE_PPM / (levels as u32);
            let rem = MAX_SCORE_PPM % (levels as u32);
            let mut probs = vec![base; levels];
            for slot in probs.iter_mut().take(rem as usize) {
                *slot += 1;
            }
            // Note: rounding nearest for uniform 1/L sets every entry to round(1e6/L).
            let nearest =
                ((u64::from(MAX_SCORE_PPM) * 2 + levels as u64) / (2 * levels as u64)) as u32;
            let rounded_uniform = vec![nearest; levels];
            let ans = ObserverAnswerValue::Score {
                selected_level: 0,
                probabilities_ppm: rounded_uniform,
                confidence_ppm: None,
            };
            match project_answer(&HypothesisTargetProjection::ScoreNormalizedMean, &ans)? {
                ProjectedScore::Bracket { lo_ppm, hi_ppm } => {
                    assert!(
                        lo_ppm <= 500_000 && (500_000..=MAX_SCORE_PPM).contains(&hi_ppm),
                        "levels={levels}: [{lo_ppm}, {hi_ppm}]"
                    );
                }
                other => return Err(format!("unexpected {other:?}").into()),
            }
            // Also verify TV symmetry and identity against `probs`.
            let nearest_vec = vec![nearest; levels];
            let tv_ab = total_variation_distance_ppm(&probs, &nearest_vec)?;
            let tv_ba = total_variation_distance_ppm(&nearest_vec, &probs)?;
            assert_eq!(tv_ab, tv_ba);
            assert_eq!(total_variation_distance_ppm(&probs, &probs)?, 0);
            assert!(tv_ab <= MAX_SCORE_PPM);
        }
        Ok(())
    }

    #[test]
    fn pass6_score_tail_at_len_and_answer_vs_question_spec_rejected() -> TestResult {
        // [H1] ScoreTailAtLeast(len) must fail closed instead of returning Ok([0, 0]).
        let score3 = ObserverAnswerValue::Score {
            selected_level: 1,
            probabilities_ppm: vec![200_000, 500_000, 300_000],
            confidence_ppm: None,
        };
        assert!(matches!(
            project_answer(&HypothesisTargetProjection::ScoreTailAtLeast(3), &score3),
            Err(FusionError::InvalidInput(_))
        ));
        assert!(matches!(
            project_answer(&HypothesisTargetProjection::ScoreTailAtLeast(4), &score3),
            Err(FusionError::InvalidInput(_))
        ));

        let contract = ContentDigest::sha256(b"contract-pass6-h1");
        let lineage = sample_lineage("respan", "span-03", "span-03-2026-12-07");
        let receipt = sample_receipt("cam-front", lineage, contract, true)?;
        let domains: BTreeSet<String> = ["observer:fam:span-03".to_owned()].into_iter().collect();

        // Abstained refused when allow_abstain == false.
        let mut no_abstain_q = base_noul_question("q_no_abstain", None);
        no_abstain_q.allow_abstain = false;
        let abstained = BoundAnswer {
            question_id: "q_no_abstain".to_owned(),
            value: ObserverAnswerValue::Abstained {
                reason_code: "glare".to_owned(),
            },
        };
        assert!(matches!(
            project_answer_to_evidence(
                "obs:h1:abstain",
                &receipt,
                &no_abstain_q,
                &abstained,
                domains.clone(),
                None,
            ),
            Err(FusionError::InvalidInput(_))
        ));

        // Variant mismatch refused EVEN under NonNumericAdvisoryOnly.
        let box_q = BoundQuestion {
            question_id: "q_box".to_owned(),
            spec: QuestionSpec::Box2d {
                instructions: "Locate parcels on porch.".to_owned(),
                max_boxes: 1,
            },
            temporal_support: TemporalSupportClass::SingleFrameObservable,
            target_projection: HypothesisTargetProjection::NonNumericAdvisoryOnly,
            height_model: HeightProjectionModel::GroundContactSurface,
            supports_world: None,
            falsifier_hint: None,
            allow_abstain: true,
            calibration_key: None,
        };
        let wrong_noul = BoundAnswer {
            question_id: "q_box".to_owned(),
            value: ObserverAnswerValue::Noul {
                yes_ppm: 500_000,
                no_ppm: 500_000,
            },
        };
        assert!(matches!(
            project_answer_to_evidence(
                "obs:h1:adv-mismatch",
                &receipt,
                &box_q,
                &wrong_noul,
                domains.clone(),
                None,
            ),
            Err(FusionError::InvalidInput(_))
        ));

        // Boxes2d count > max_boxes refused; <= max_boxes accepted.
        let two_boxes = BoundAnswer {
            question_id: "q_box".to_owned(),
            value: ObserverAnswerValue::Boxes2d {
                boxes: vec![
                    make_bbox(100_000, 100_000, 200_000, 200_000),
                    make_bbox(300_000, 300_000, 400_000, 400_000),
                ],
            },
        };
        assert!(matches!(
            project_answer_to_evidence(
                "obs:h1:too-many-boxes",
                &receipt,
                &box_q,
                &two_boxes,
                domains.clone(),
                None,
            ),
            Err(FusionError::InvalidInput(_))
        ));
        let one_box = BoundAnswer {
            question_id: "q_box".to_owned(),
            value: ObserverAnswerValue::Boxes2d {
                boxes: vec![make_bbox(100_000, 100_000, 200_000, 200_000)],
            },
        };
        let _ = project_answer_to_evidence(
            "obs:h1:one-box",
            &receipt,
            &box_q,
            &one_box,
            domains.clone(),
            None,
        )?;

        // Choice exact key-set equality (rejects missing or extra option keys).
        let choice_q = BoundQuestion {
            question_id: "q_choice".to_owned(),
            spec: QuestionSpec::Choice {
                instructions: "Check gate status.".to_owned(),
                criteria: BTreeMap::from([("closed".to_owned(), None), ("open".to_owned(), None)]),
            },
            temporal_support: TemporalSupportClass::SingleFrameObservable,
            target_projection: HypothesisTargetProjection::ChoiceSubsetSum(
                ["open".to_owned()].into_iter().collect(),
            ),
            height_model: HeightProjectionModel::GroundContactSurface,
            supports_world: None,
            falsifier_hint: None,
            allow_abstain: false,
            calibration_key: None,
        };
        let extra_key_choice = BoundAnswer {
            question_id: "q_choice".to_owned(),
            value: ObserverAnswerValue::Choice {
                selected: "open".to_owned(),
                probabilities_ppm: BTreeMap::from([
                    ("closed".to_owned(), 200_000),
                    ("open".to_owned(), 700_000),
                    ("extra".to_owned(), 100_000),
                ]),
                confidence_ppm: None,
            },
        };
        assert!(matches!(
            project_answer_to_evidence(
                "obs:h1:choice-extra",
                &receipt,
                &choice_q,
                &extra_key_choice,
                domains.clone(),
                None,
            ),
            Err(FusionError::InvalidInput(_))
        ));

        // Score exact level-count equality.
        let score_q = BoundQuestion {
            question_id: "q_score".to_owned(),
            spec: QuestionSpec::Score {
                instructions: "Rate lighting clarity.".to_owned(),
                levels: vec!["dark".to_owned(), "bright".to_owned()],
            },
            temporal_support: TemporalSupportClass::SingleFrameObservable,
            target_projection: HypothesisTargetProjection::ScoreTailAtLeast(1),
            height_model: HeightProjectionModel::GroundContactSurface,
            supports_world: None,
            falsifier_hint: None,
            allow_abstain: false,
            calibration_key: None,
        };
        let wrong_len_score = BoundAnswer {
            question_id: "q_score".to_owned(),
            value: score3,
        };
        assert!(matches!(
            project_answer_to_evidence(
                "obs:h1:score-len",
                &receipt,
                &score_q,
                &wrong_len_score,
                domains.clone(),
                None,
            ),
            Err(FusionError::InvalidInput(_))
        ));

        // Number range bounds check (None still yields Indeterminate).
        let num_q = BoundQuestion {
            question_id: "q_num".to_owned(),
            spec: QuestionSpec::Number {
                instructions: "Count vehicles.".to_owned(),
                unit: "count".to_owned(),
                min_milli: 0,
                max_milli: 10_000,
            },
            temporal_support: TemporalSupportClass::SingleFrameObservable,
            target_projection: HypothesisTargetProjection::NumberPredicate {
                lo_milli: 1_000,
                hi_milli: 10_000,
            },
            height_model: HeightProjectionModel::GroundContactSurface,
            supports_world: None,
            falsifier_hint: None,
            allow_abstain: false,
            calibration_key: None,
        };
        let out_of_range_num = BoundAnswer {
            question_id: "q_num".to_owned(),
            value: ObserverAnswerValue::number(Some(10_001), "10.001", None)?,
        };
        assert!(matches!(
            project_answer_to_evidence(
                "obs:h1:num-hi",
                &receipt,
                &num_q,
                &out_of_range_num,
                domains.clone(),
                None,
            ),
            Err(FusionError::InvalidInput(_))
        ));
        let null_num = BoundAnswer {
            question_id: "q_num".to_owned(),
            value: ObserverAnswerValue::number(None, "null", None)?,
        };
        let null_out = project_answer_to_evidence(
            "obs:h1:num-null",
            &receipt,
            &num_q,
            &null_num,
            domains.clone(),
            None,
        )?;
        assert_eq!(null_out.knowledge_state, KnowledgeState::Indeterminate);

        // Heatmap2d exact grid dimensions check.
        let hm_q = BoundQuestion {
            question_id: "q_hm".to_owned(),
            spec: QuestionSpec::Heatmap2d {
                instructions: "Highlight doorway motion.".to_owned(),
                grid_width: 4,
                grid_height: 4,
            },
            temporal_support: TemporalSupportClass::SingleFrameObservable,
            target_projection: HypothesisTargetProjection::NonNumericAdvisoryOnly,
            height_model: HeightProjectionModel::GroundContactSurface,
            supports_world: None,
            falsifier_hint: None,
            allow_abstain: false,
            calibration_key: None,
        };
        let bad_hm = BoundAnswer {
            question_id: "q_hm".to_owned(),
            value: ObserverAnswerValue::Heatmap2d(QuantizedHeatmap2d {
                width: 4,
                height: 5,
                cells_u16: vec![0; 20],
                mask_applied: false,
                renormalized_over_unmasked: false,
                mask_binding_digest: ContentDigest::sha256(b"mask"),
                letterbox_inverted: true,
                peak_x_ppm: 0,
                peak_y_ppm: 0,
                peak_mass_ppm: 0,
                total_mass_ppm: 0,
            }),
        };
        assert!(matches!(
            project_answer_to_evidence("obs:h1:hm-dim", &receipt, &hm_q, &bad_hm, domains, None,),
            Err(FusionError::InvalidInput(_))
        ));
        Ok(())
    }

    #[test]
    fn pass6_receipt_invariants_unapproved_license_and_drift_identity_guard() -> TestResult {
        use fss_core::ProvenanceClass;

        let contract = ContentDigest::sha256(b"contract-pass6-m2");
        let manifest = sample_manifest(contract, "q_entry", &HypothesisTargetProjection::NoulYes);
        let key = manifest.calibration_key();
        let cal = ScoreCalibration::from_counts(&key, &[0, 500_000], &[(5, 50), (50, 5)])?;
        let question = base_noul_question("q_entry", Some(key));
        let answer = BoundAnswer {
            question_id: "q_entry".to_owned(),
            value: ObserverAnswerValue::Noul {
                yes_ppm: 900_000,
                no_ppm: 100_000,
            },
        };
        let domains: BTreeSet<String> = ["observer:fam:span-03".to_owned()].into_iter().collect();
        let base_receipt = sample_receipt(
            "cam-front",
            sample_lineage("respan", "span-03", "span-03-2026-12-07"),
            contract,
            true,
        )?;
        let lab_digest = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x5a_u8; 32]);

        // [M2] Every corrupted receipt invariant is rejected fail-closed.
        let mut bad_lock = base_receipt.clone();
        bad_lock.plane_locks.may_trigger_effect_directly = true;

        let mut bad_prov = base_receipt.clone();
        bad_prov.provenance = ProvenanceClass::Derived;

        let mut bad_anchor = base_receipt.clone();
        bad_anchor.frame_anchor_start = 200;
        bad_anchor.frame_anchor_end = 100;

        let mut bad_capture = base_receipt.clone();
        bad_capture.capture = CaptureInterval {
            earliest: TimestampNs(2_000),
            latest: TimestampNs(1_000),
        };

        let mut bad_lag = base_receipt.clone();
        bad_lag.observation_lag_ns = 999;

        let mut bad_mono = base_receipt.clone();
        bad_mono.answered_monotonic_ns = TimestampNs(500);
        bad_mono.observation_lag_ns = 0;

        let mut bad_lineage = base_receipt.clone();
        bad_lineage.lineage.provider_id = String::new();

        let mut lab_frame = base_receipt.clone();
        lab_frame.source_frame_digest = lab_digest;

        let mut lab_redact = base_receipt.clone();
        lab_redact.redaction_receipt_digest = lab_digest;

        let mut lab_mask = base_receipt.clone();
        lab_mask.mask_binding_digest = lab_digest;

        let mut lab_extra = base_receipt.clone();
        lab_extra.egress_extra_mask_digest = lab_digest;

        let mut lab_osd = base_receipt.clone();
        lab_osd.osd_ignore_digest = lab_digest;

        let mut lab_terms = base_receipt.clone();
        lab_terms.lineage.terms_digest = lab_digest;

        let mut lab_capsule = base_receipt.clone();
        lab_capsule.transcript_capsule_digest = Some(lab_digest);

        let mut lab_alias_with_lab_digest = base_receipt.clone();
        lab_alias_with_lab_digest.lineage.unpinned_lab_alias = true;
        lab_alias_with_lab_digest.source_frame_digest = lab_digest;

        for (label, bad_receipt) in [
            ("plane_locks", bad_lock),
            ("provenance", bad_prov),
            ("frame_anchor", bad_anchor),
            ("capture", bad_capture),
            ("observation_lag", bad_lag),
            ("monotonic_order", bad_mono),
            ("lineage_empty", bad_lineage),
            ("lab_source_frame", lab_frame),
            ("lab_redaction", lab_redact),
            ("lab_mask", lab_mask),
            ("lab_extra_mask", lab_extra),
            ("lab_osd", lab_osd),
            ("lab_terms", lab_terms),
            ("lab_capsule", lab_capsule),
            ("lab_alias_lab_digest", lab_alias_with_lab_digest),
        ] {
            let res = project_answer_to_evidence(
                "obs:m2:bad",
                &bad_receipt,
                &question,
                &answer,
                domains.clone(),
                None,
            );
            assert!(
                matches!(res, Err(FusionError::InvalidInput(_))),
                "expected InvalidInput for {label}, got {res:?}"
            );
        }

        // Unapproved license demotes cleanly to Uncalibrated.
        let mut unapproved = base_receipt.clone();
        unapproved.lineage.license_approved = false;
        let unapproved_out = project_answer_to_evidence(
            "obs:m2:unapproved",
            &unapproved,
            &question,
            &answer,
            domains.clone(),
            Some(ObserverCalibrationBinding {
                manifest: &manifest,
                calibration: &cal,
                observed_fps_milli: 5_000,
                observed_grayscale_only: false,
            }),
        )?;
        assert_eq!(
            unapproved_out.item.calibration,
            Calibration::Uncalibrated {
                reason: "observer_license_not_approved".to_owned(),
            }
        );
        assert_eq!(unapproved_out.knowledge_state, KnowledgeState::Unknown);

        // [L4] Unrelated or invalid manifests MUST NOT emit spurious ObserverModelDriftDetected.
        let drifted_receipt = sample_receipt(
            "cam-front",
            sample_lineage("respan", "span-03", "span-03-2026-12-20"),
            contract,
            true,
        )?;
        let mut wrong_provider = manifest.clone();
        wrong_provider.provider_id = "other-provider".to_owned();
        let mut wrong_contract = manifest.clone();
        wrong_contract.question_contract_digest = ContentDigest::sha256(b"other-contract");
        let mut wrong_question = manifest.clone();
        wrong_question.question_id = "q_other".to_owned();
        let mut invalid_manifest = manifest;
        invalid_manifest.target_fps_milli = 0;

        for (label, m) in [
            ("wrong_provider", wrong_provider),
            ("wrong_contract", wrong_contract),
            ("wrong_question", wrong_question),
            ("invalid_manifest", invalid_manifest),
        ] {
            let out = project_answer_to_evidence(
                "obs:l4",
                &drifted_receipt,
                &question,
                &answer,
                domains.clone(),
                Some(ObserverCalibrationBinding {
                    manifest: &m,
                    calibration: &cal,
                    observed_fps_milli: 5_000,
                    observed_grayscale_only: false,
                }),
            )?;
            assert!(
                out.model_drift.is_none(),
                "expected no model_drift for {label}, got {:?}",
                out.model_drift
            );
            assert!(matches!(
                out.item.calibration,
                Calibration::Uncalibrated { .. }
            ));
        }
        Ok(())
    }

    #[test]
    fn pass6_domain_lowercasing_egress_rejection_and_dual_axis_lineage() -> TestResult {
        // [M3] Mixed-case lineage collapses identically to lowercase + case-insensitive egress:.
        let lower = sample_lineage("respan", "span-03", "span-03-2026-12-07");
        let mixed = sample_lineage("ReSpAn", "Span-03", "span-03-2026-12-07");
        let built_lower = build_observer_failure_domains(ObserverDomainParams {
            lineage: &lower,
            session_epoch: Some(("sess-1", 2)),
            frame_preprocess: Some((512, 85)),
            infra_domains: &["poe:sw1", "egress:wan-a"],
            egress_zones: &["egress:wan-b"],
        })?;
        let built_mixed = build_observer_failure_domains(ObserverDomainParams {
            lineage: &mixed,
            session_epoch: Some(("sess-1", 2)),
            frame_preprocess: Some((512, 85)),
            infra_domains: &["poe:sw1", "EGRESS:wan-a"],
            egress_zones: &["EgReSs:wan-b"],
        })?;
        assert_eq!(built_mixed.failure_domains, built_lower.failure_domains);
        assert_eq!(
            built_mixed.availability_ablation_tags,
            vec!["egress:wan-a".to_owned(), "egress:wan-b".to_owned()]
        );

        // project_answer_to_evidence rejects caller-supplied egress: tags case-insensitively.
        let contract = ContentDigest::sha256(b"contract-pass6-m3");
        let receipt = sample_receipt("cam-front", lower, contract, true)?;
        let question = base_noul_question("q_entry", None);
        let answer = BoundAnswer {
            question_id: "q_entry".to_owned(),
            value: ObserverAnswerValue::Noul {
                yes_ppm: 500_000,
                no_ppm: 500_000,
            },
        };
        for bad_tag in ["egress:wan-a", "EGRESS:wan-a", "EgReSs:wan-b"] {
            let mut set = BTreeSet::new();
            set.insert("observer:fam:span-03".to_owned());
            set.insert(bad_tag.to_owned());
            assert!(matches!(
                project_answer_to_evidence("obs:m3", &receipt, &question, &answer, set, None),
                Err(FusionError::InvalidInput(_))
            ));
        }

        // [L5] Shared observer:bb:, observer:lin:, or observer:prov: across cameras classifies as
        // SharedModelMultiCamera, while a shared physical domain alone remains SingleDomainOnly.
        for shared_tag in [
            "observer:bb:vit-l-14",
            "observer:lin:webscale-v1",
            "observer:prov:respan",
        ] {
            let a = calibrated_evidence(
                "cam-a",
                "sensor:a",
                &["observer:fam:alpha", shared_tag],
                700,
                900,
            )?;
            let b = calibrated_evidence(
                "cam-b",
                "sensor:b",
                &["observer:fam:beta", shared_tag],
                700,
                900,
            )?;
            let report =
                fuse_with_dual_axis(&make_query("hyp:l5", LlrInterval::point(0)?, vec![a, b]))?;
            assert!(
                matches!(
                    &report.verdict,
                    CorroborationAxisVerdict::SharedModelMultiCamera { shared_domains, .. }
                        if shared_domains.contains(shared_tag)
                ),
                "expected SharedModelMultiCamera for {shared_tag}, got {:?}",
                report.verdict
            );
        }
        let phys_a = calibrated_evidence("pa", "sensor:a", &["power:site-ups"], 700, 900)?;
        let phys_b = calibrated_evidence("pb", "sensor:b", &["power:site-ups"], 700, 900)?;
        assert_eq!(
            fuse_with_dual_axis(&make_query(
                "hyp:l5-phys",
                LlrInterval::point(0)?,
                vec![phys_a, phys_b]
            ))?
            .verdict,
            CorroborationAxisVerdict::SingleDomainOnly
        );
        Ok(())
    }

    #[test]
    fn pass6_strict_clamp_hit_per_candidate_flip_and_drift_atomicity() -> TestResult {
        // [M4] Neutral / Uncalibrated step under floor_mban == 0 does NOT falsely trip saw_clamp_hit.
        let qual = EpisodeQualification {
            stateful_memory_used: false,
            simultaneous_bounds_verified: true,
            conditional_independence_verified: true,
            empirical_arl: None,
        };
        let mut ep = EpisodeObserverEProcess::new("hyp:m4", EProcessConfig::default(), 16, qual)?;
        let uncal_item = EvidenceItem {
            id: "u1".to_owned(),
            sensor: "cam:front".to_owned(),
            failure_domains: ["observer:fam:span-03".to_owned()].into_iter().collect(),
            calibration: Calibration::Uncalibrated {
                reason: "observer_abstained:glare".to_owned(),
            },
            observability: Observability::Observed,
        };
        let _ = ep.observe_step(
            &make_query("hyp:m4", LlrInterval::point(0)?, vec![uncal_item]),
            &BTreeMap::from([("u1".to_owned(), None)]),
        )?;
        assert!(!ep.saw_clamp_hit());
        assert_eq!(
            ep.validity_status(),
            StatisticalValidityStatus::QualifiedTestSupermartingale
        );

        // Exact cancellation to floor_mban == 0 clears prior supporting clusters -> sets saw_clamp_hit.
        let pos = calibrated_evidence("p1", "cam:front", &["observer:fam:span-03"], 400, 400)?;
        let _ = ep.observe_step(
            &make_query("hyp:m4", LlrInterval::point(0)?, vec![pos]),
            &BTreeMap::from([("p1".to_owned(), Some(ContentDigest::sha256(b"p1")))]),
        )?;
        assert!(!ep.saw_clamp_hit());
        let cancel = calibrated_evidence("c1", "cam:side", &["observer:fam:yolox"], -400, -400)?;
        let _ = ep.observe_step(
            &make_query("hyp:m4", LlrInterval::point(0)?, vec![cancel]),
            &BTreeMap::from([("c1".to_owned(), Some(ContentDigest::sha256(b"c1")))]),
        )?;
        assert!(ep.saw_clamp_hit());

        // [L6] 1-PPM near-square jitter is NOT treated as benign stand-up recovery.
        let near_sq_h = make_bbox(0, 0, 500_001, 500_000);
        let near_sq_v = make_bbox(0, 0, 500_000, 500_001);
        assert!(!is_benign_standup_posture_recovery(&near_sq_h, &near_sq_v));
        let clear_h = make_bbox(0, 0, 550_000, 500_000);
        let clear_v = make_bbox(0, 0, 500_000, 550_000);
        assert!(is_benign_standup_posture_recovery(&clear_h, &clear_v));

        // [M5] Higher-scoring benign stand-up peak cannot mask a suspicious vertical peak.
        let cfg = AbruptFlipConfig::default();
        let benign_horiz = ObserverFlipSample {
            timestamp_ns: 10 * SEC_NS,
            yes_ppm: 950_000,
            local_bbox: Some(make_bbox(100_000, 600_000, 700_000, 800_000)),
        };
        let suspicious_vert = ObserverFlipSample {
            timestamp_ns: 11 * SEC_NS,
            yes_ppm: 850_000,
            local_bbox: Some(make_bbox(300_000, 200_000, 500_000, 800_000)),
        };
        let curr_vert = ObserverFlipSample {
            timestamp_ns: 14 * SEC_NS,
            yes_ppm: 100_000,
            local_bbox: Some(make_bbox(305_000, 200_000, 505_000, 800_000)),
        };
        let flip_a = detect_abrupt_negative_flip(
            &[benign_horiz.clone(), suspicious_vert.clone()],
            &curr_vert,
            true,
            &cfg,
        )?;
        let flip_b =
            detect_abrupt_negative_flip(&[suspicious_vert, benign_horiz], &curr_vert, true, &cfg)?;
        assert_eq!(flip_a, flip_b);
        assert_eq!(
            flip_a.map(|f| (f.peak_yes_ppm, f.peak_timestamp_ns)),
            Some((850_000, 11 * SEC_NS))
        );

        // [L3] Odd L1 sums round upward via div_ceil(2).
        assert_eq!(
            total_variation_distance_ppm(&[500_001, 500_000], &[500_000, 500_000])?,
            1
        );
        assert_eq!(
            total_variation_distance_ppm(&[600_001, 400_000], &[300_000, 700_000])?,
            300_001
        );
        let cm_a = BTreeMap::from([("a".to_owned(), 600_001), ("b".to_owned(), 400_000)]);
        let cm_b = BTreeMap::from([("a".to_owned(), 300_000), ("b".to_owned(), 700_000)]);
        assert_eq!(choice_total_variation_distance_ppm(&cm_a, &cm_b)?, 300_001);

        // [L1] i128::MIN timestamps never prune fresh entries.
        let mut min_quota = DriftQuotaTracker::default();
        assert!(min_quota.try_consume(DriftQuotaKind::FlipOrInjection, i128::MIN)?);
        assert_eq!(
            min_quota.remaining(DriftQuotaKind::FlipOrInjection, i128::MIN),
            DEFAULT_RESERVED_FLIP_AND_INJECTION_CAP_PER_HOUR - 1
        );
        assert!(min_quota.try_consume(DriftQuotaKind::FlipOrInjection, i128::MIN + 1)?);
        assert_eq!(
            min_quota.remaining(DriftQuotaKind::FlipOrInjection, i128::MIN + 1),
            DEFAULT_RESERVED_FLIP_AND_INJECTION_CAP_PER_HOUR - 2
        );

        // [M6] Pre-seeded quota clock monotonicity + invalid/inconclusive leave monitor untouched.
        let mut seeded_quota = DriftQuotaTracker::default();
        assert!(seeded_quota.try_consume(DriftQuotaKind::FlipOrInjection, 500 * SEC_NS)?);
        let mut mon = DriftMonitor::new(DriftCheckConfig::default(), seeded_quota)?;
        let snapshot = mon.clone();
        let hi_noul = ObserverAnswerValue::Noul {
            yes_ppm: 900_000,
            no_ppm: 100_000,
        };
        let lo_noul = ObserverAnswerValue::Noul {
            yes_ppm: 50_000,
            no_ppm: 950_000,
        };
        // Backward relative to seeded quota clock: Err without mutating `mon`.
        assert!(
            mon.evaluate(DriftCheckInput {
                now_ns: 400 * SEC_NS,
                temporal_support: TemporalSupportClass::SingleFrameObservable,
                probe_kind: DriftCheckProbeKind::SingleFrame,
                quota_kind: DriftQuotaKind::FlipOrInjection,
                family_relation: DriftFamilyRelation::SameFamily,
                streaming_answer: &hi_noul,
                stateless_answer: &lo_noul,
                calibrated_intervals: None,
            })
            .is_err()
        );
        assert_eq!(mon, snapshot);

        // Invalid temporal_support: Err without mutating `mon`.
        assert!(
            mon.evaluate(DriftCheckInput {
                now_ns: 600 * SEC_NS,
                temporal_support: TemporalSupportClass::ShortWindowMotion { window_secs: 1 },
                probe_kind: DriftCheckProbeKind::PairedAnchorAndCurrent,
                quota_kind: DriftQuotaKind::FlipOrInjection,
                family_relation: DriftFamilyRelation::SameFamily,
                streaming_answer: &hi_noul,
                stateless_answer: &lo_noul,
                calibrated_intervals: None,
            })
            .is_err()
        );
        assert_eq!(mon, snapshot);

        // Incompatible variants, mismatched Choice keys, mismatched Score len: Err without mutation.
        let score2 = ObserverAnswerValue::Score {
            selected_level: 0,
            probabilities_ppm: vec![500_000, 500_000],
            confidence_ppm: None,
        };
        let score3 = ObserverAnswerValue::Score {
            selected_level: 0,
            probabilities_ppm: vec![300_000, 300_000, 400_000],
            confidence_ppm: None,
        };
        let choice_ab = ObserverAnswerValue::Choice {
            selected: "a".to_owned(),
            probabilities_ppm: BTreeMap::from([
                ("a".to_owned(), 500_000),
                ("b".to_owned(), 500_000),
            ]),
            confidence_ppm: None,
        };
        let choice_ac = ObserverAnswerValue::Choice {
            selected: "a".to_owned(),
            probabilities_ppm: BTreeMap::from([
                ("a".to_owned(), 500_000),
                ("c".to_owned(), 500_000),
            ]),
            confidence_ppm: None,
        };
        for (s_ans, r_ans) in [
            (&hi_noul, &score2),
            (&score2, &score3),
            (&choice_ab, &choice_ac),
        ] {
            assert!(
                mon.evaluate(DriftCheckInput {
                    now_ns: 600 * SEC_NS,
                    temporal_support: TemporalSupportClass::SingleFrameObservable,
                    probe_kind: DriftCheckProbeKind::SingleFrame,
                    quota_kind: DriftQuotaKind::FlipOrInjection,
                    family_relation: DriftFamilyRelation::SameFamily,
                    streaming_answer: s_ans,
                    stateless_answer: r_ans,
                    calibrated_intervals: None,
                })
                .is_err()
            );
            assert_eq!(mon, snapshot);
        }

        // Inconclusive variants return StatelessInconclusive WITHOUT burning quota or advancing clock.
        let abstained = ObserverAnswerValue::Abstained {
            reason_code: "blur".to_owned(),
        };
        let null_num = ObserverAnswerValue::number(None, "null", None)?;
        let val_num = ObserverAnswerValue::number(Some(1_000), "1.0", None)?;
        let boxes = ObserverAnswerValue::Boxes2d { boxes: Vec::new() };
        for (s_ans, r_ans) in [
            (&hi_noul, &abstained),
            (&null_num, &val_num),
            (&boxes, &boxes),
        ] {
            let verdict = mon.evaluate(DriftCheckInput {
                now_ns: 600 * SEC_NS,
                temporal_support: TemporalSupportClass::SingleFrameObservable,
                probe_kind: DriftCheckProbeKind::SingleFrame,
                quota_kind: DriftQuotaKind::FlipOrInjection,
                family_relation: DriftFamilyRelation::SameFamily,
                streaming_answer: s_ans,
                stateless_answer: r_ans,
                calibrated_intervals: None,
            })?;
            assert_eq!(verdict, DriftCheckVerdict::StatelessInconclusive);
            assert_eq!(mon, snapshot);
        }

        // [L2] ResetTriggered resets both Schmitt-trigger hysteresis latches to inactive.
        let mut reset_mon = DriftMonitor::default();
        assert_eq!(
            reset_mon.evaluate(DriftCheckInput {
                now_ns: i128::MIN,
                temporal_support: TemporalSupportClass::SingleFrameObservable,
                probe_kind: DriftCheckProbeKind::SingleFrame,
                quota_kind: DriftQuotaKind::FlipOrInjection,
                family_relation: DriftFamilyRelation::SameFamily,
                streaming_answer: &hi_noul,
                stateless_answer: &lo_noul,
                calibrated_intervals: None,
            })?,
            DriftCheckVerdict::ConflictObserved { consecutive: 1 }
        );
        assert!(reset_mon.streaming_hysteresis_active());
        assert!(!reset_mon.stateless_hysteresis_active());
        assert_eq!(
            reset_mon.evaluate(DriftCheckInput {
                now_ns: i128::MIN + SEC_NS,
                temporal_support: TemporalSupportClass::SingleFrameObservable,
                probe_kind: DriftCheckProbeKind::SingleFrame,
                quota_kind: DriftQuotaKind::FlipOrInjection,
                family_relation: DriftFamilyRelation::SameFamily,
                streaming_answer: &hi_noul,
                stateless_answer: &lo_noul,
                calibrated_intervals: None,
            })?,
            DriftCheckVerdict::ResetTriggered {
                resets_in_hour: 1,
                next_cooldown_secs: 30,
            }
        );
        assert!(!reset_mon.streaming_hysteresis_active());
        assert!(!reset_mon.stateless_hysteresis_active());
        Ok(())
    }

    #[test]
    fn pass8_receipt_state_lowercase_infra_binding_and_stale_remaining() -> TestResult {
        // [H1] Never launder degraded/conflicted receipt knowledge_state on Bracket, Abstained,
        // or AdvisoryOnly projections, while keeping Unknown for Estimated/Known non-brackets.
        let contract = ContentDigest::sha256(b"contract-pass8");
        let manifest = sample_manifest(contract, "q_entry", &HypothesisTargetProjection::NoulYes);
        let key = manifest.calibration_key();
        let cal = ScoreCalibration::from_counts(&key, &[0, 500_000], &[(5, 50), (50, 5)])?;
        let question = base_noul_question("q_entry", Some(key));
        let lineage = sample_lineage("respan", "span-03", "span-03-2026-12-07");
        let base_receipt = sample_receipt("cam-front", lineage, contract, true)?;
        let answer = BoundAnswer {
            question_id: "q_entry".to_owned(),
            value: ObserverAnswerValue::Noul {
                yes_ppm: 920_000,
                no_ppm: 80_000,
            },
        };
        let abstained = BoundAnswer {
            question_id: "q_entry".to_owned(),
            value: ObserverAnswerValue::Abstained {
                reason_code: "heavy_glare".to_owned(),
            },
        };
        let hm_question = BoundQuestion {
            question_id: "q_hm".to_owned(),
            spec: QuestionSpec::Heatmap2d {
                instructions: "Highlight doorway motion.".to_owned(),
                grid_width: 4,
                grid_height: 4,
            },
            temporal_support: TemporalSupportClass::SingleFrameObservable,
            target_projection: HypothesisTargetProjection::NonNumericAdvisoryOnly,
            height_model: HeightProjectionModel::GroundContactSurface,
            supports_world: None,
            falsifier_hint: None,
            allow_abstain: false,
            calibration_key: None,
        };
        let matching_hm = BoundAnswer {
            question_id: "q_hm".to_owned(),
            value: ObserverAnswerValue::Heatmap2d(QuantizedHeatmap2d {
                width: 4,
                height: 4,
                cells_u16: vec![0; 16],
                mask_applied: false,
                renormalized_over_unmasked: false,
                mask_binding_digest: base_receipt.mask_binding_digest,
                letterbox_inverted: true,
                peak_x_ppm: 0,
                peak_y_ppm: 0,
                peak_mass_ppm: 0,
                total_mass_ppm: 0,
            }),
        };
        let domains: BTreeSet<String> = ["observer:fam:span-03".to_owned()].into_iter().collect();
        let binding = Some(ObserverCalibrationBinding {
            manifest: &manifest,
            calibration: &cal,
            observed_fps_milli: 5_000,
            observed_grayscale_only: false,
        });

        for state in [
            KnowledgeState::Stale,
            KnowledgeState::Redacted,
            KnowledgeState::NotObservable,
            KnowledgeState::Conflicted,
            KnowledgeState::Indeterminate,
            KnowledgeState::Unknown,
        ] {
            let mut receipt = base_receipt.clone();
            receipt.knowledge_state = state;
            let bracket_out = project_answer_to_evidence(
                "obs:p8:bracket",
                &receipt,
                &question,
                &answer,
                domains.clone(),
                binding,
            )?;
            assert_eq!(bracket_out.knowledge_state, state);
            assert_eq!(
                bracket_out.item.calibration,
                Calibration::Uncalibrated {
                    reason: format!("observer_receipt_state:{}", state.as_str()),
                }
            );

            let abs_out = project_answer_to_evidence(
                "obs:p8:abstain",
                &receipt,
                &question,
                &abstained,
                domains.clone(),
                None,
            )?;
            assert_eq!(abs_out.knowledge_state, state);

            let adv_out = project_answer_to_evidence(
                "obs:p8:advisory",
                &receipt,
                &hm_question,
                &matching_hm,
                domains.clone(),
                None,
            )?;
            assert_eq!(adv_out.knowledge_state, state);
        }

        let adv_est = project_answer_to_evidence(
            "obs:p8:advisory-est",
            &base_receipt,
            &hm_question,
            &matching_hm,
            domains.clone(),
            None,
        )?;
        assert_eq!(adv_est.knowledge_state, KnowledgeState::Unknown);

        // [M5] Infra failure domains and egress zone names ASCII-lowercase and deduplicate.
        let jev_lineage = sample_lineage("ReSpAn", "JEV", "jev-1.0.0");
        let built = build_observer_failure_domains(ObserverDomainParams {
            lineage: &jev_lineage,
            session_epoch: None,
            frame_preprocess: None,
            infra_domains: &[
                "OBSERVER:FAM:JEV",
                "Power:UPS-A",
                "power:ups-a",
                "EGRESS:US-East",
            ],
            egress_zones: &["US-EAST"],
        })?;
        assert_eq!(
            built.failure_domains,
            vec![
                "observer:prov:respan".to_owned(),
                "observer:fam:jev".to_owned(),
                "observer:bb:jev-bb".to_owned(),
                "observer:lin:jev-lin".to_owned(),
                "power:ups-a".to_owned(),
            ]
        );
        assert_eq!(
            built.availability_ablation_tags,
            vec!["egress:us-east".to_owned()]
        );

        // [L4] Non-empty receipt.answers must contain `answer`, and Heatmap2d mask digest must match.
        let mut receipt_with_answers = base_receipt.clone();
        receipt_with_answers.answers = vec![BoundAnswer {
            question_id: "q_entry".to_owned(),
            value: ObserverAnswerValue::Noul {
                yes_ppm: 100_000,
                no_ppm: 900_000,
            },
        }];
        assert!(matches!(
            project_answer_to_evidence(
                "obs:p8:unbound",
                &receipt_with_answers,
                &question,
                &answer,
                domains.clone(),
                binding,
            ),
            Err(FusionError::InvalidInput(_))
        ));
        receipt_with_answers.answers = vec![answer.clone()];
        let bound_ok = project_answer_to_evidence(
            "obs:p8:bound",
            &receipt_with_answers,
            &question,
            &answer,
            domains.clone(),
            binding,
        )?;
        assert_eq!(bound_ok.knowledge_state, KnowledgeState::Estimated);

        let mismatched_hm = BoundAnswer {
            question_id: "q_hm".to_owned(),
            value: ObserverAnswerValue::Heatmap2d(QuantizedHeatmap2d {
                width: 4,
                height: 4,
                cells_u16: vec![0; 16],
                mask_applied: false,
                renormalized_over_unmasked: false,
                mask_binding_digest: ContentDigest::sha256(b"other-mask-v2"),
                letterbox_inverted: true,
                peak_x_ppm: 0,
                peak_y_ppm: 0,
                peak_mass_ppm: 0,
                total_mass_ppm: 0,
            }),
        };
        assert!(matches!(
            project_answer_to_evidence(
                "obs:p8:hm-mask-mismatch",
                &base_receipt,
                &hm_question,
                &mismatched_hm,
                domains,
                None,
            ),
            Err(FusionError::InvalidInput(_))
        ));

        // [L5] Backward `now_ns` passed to `DriftQuotaTracker::remaining` clamps to `last_now_ns`.
        let mut quota = DriftQuotaTracker::default();
        assert!(quota.try_consume(DriftQuotaKind::PeriodicHygiene, 1_000 * SEC_NS)?);
        assert!(quota.try_consume(DriftQuotaKind::FlipOrInjection, 1_000 * SEC_NS)?);
        assert_eq!(
            quota.remaining(DriftQuotaKind::PeriodicHygiene, 500 * SEC_NS),
            quota.periodic_hygiene_cap() - 1
        );
        assert_eq!(
            quota.remaining(DriftQuotaKind::FlipOrInjection, 500 * SEC_NS),
            quota.reserved_flip_and_injection_cap() - 1
        );
        assert_eq!(
            quota.remaining(DriftQuotaKind::FlipOrInjection, (1_000 + 3_600) * SEC_NS),
            quota.reserved_flip_and_injection_cap()
        );
        Ok(())
    }
}
