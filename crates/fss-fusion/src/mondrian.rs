#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Mondrian group-conditional split conformal prediction (`cal:conformal:v1`) with strict
//! calibration/holdout leakage guards, unseen-slice conservative fallback, generation-pinned
//! per-slice milliban LLR tables (`INV-055`), and BOCPD regime-shift promotion freeze (`RC-09`).
//!
//! Semantic plane: `"cognition"` (pure deterministic calibration & uncertainty projection;
//! never activates thresholds, never mixes model generations, and grants zero effect authority).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest};

use crate::calibration::{MAX_SCORE_PPM, ScoreCalibration};
use crate::conformal::{
    ConformalPValue, ConformalVerdict, PPM_SCALE, SplitConformalCalibrator,
    minimum_calibration_samples,
};
use crate::model::{FusionError, valid_text};

/// Stable error code for any calibration/holdout leakage or forbidden sampling fold violation.
pub const ERR_EVAL_LEAKAGE_DETECTED: &str = "ERR-EVAL-LEAKAGE-DETECTED";
/// Stable error code for cross-generation score or calibration mixing (`INV-055`).
pub const ERR_CROSS_GENERATION_MIXING: &str = "ERR-INV055-CROSS-GENERATION-MIXING";
/// Actionable recalibration affordance emitted whenever a slice lacks support or BOCPD shifts.
pub const AFF_RECALIBRATE_SLICE: &str = "AFF-RECALIBRATE-SLICE-001";
/// Domain tag for Mondrian conformal calibrator digests (never an unregistered `fss.*.vN` schema).
pub const MONDRIAN_CONFORMAL_TAG: &str = "cal:conformal:v1";

/// Illumination regime axis for Mondrian group-conditional calibration.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum IlluminationRegime {
    /// Daylight / normal ambient illumination.
    Day,
    /// Dawn/dusk low-angle lighting transition.
    Twilight,
    /// Nighttime infrared / low-light imaging.
    NightIr,
    /// High-contrast oncoming headlights or lens glare.
    HeadlightsGlare,
}

impl IlluminationRegime {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Twilight => "twilight",
            Self::NightIr => "night_ir",
            Self::HeadlightsGlare => "headlights_glare",
        }
    }
}

/// Weather / nuisance-motion regime axis for Mondrian group-conditional calibration.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum WeatherRegime {
    /// Clear visibility with low environmental nuisance motion.
    Clear,
    /// Active rain droplets, streaks, or wet-surface specular reflections.
    Rain,
    /// Snowfall or blowing snow backscatter (especially under IR).
    Snow,
    /// High wind causing moving foliage / shadow clutter.
    WindFoliage,
    /// Dense fog / mist reducing contrast and edge sharpness.
    Fog,
}

impl WeatherRegime {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::Rain => "rain",
            Self::Snow => "snow",
            Self::WindFoliage => "wind_foliage",
            Self::Fog => "fog",
        }
    }
}

/// Conditioning key `(camera_id, illumination_regime, weather_regime, scene_zone)` for Mondrian
/// group-conditional split conformal prediction.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct MondrianSliceKey {
    /// Stable producing camera / sensor identifier.
    pub camera_id: String,
    /// Illumination regime of the episode.
    pub illumination: IlluminationRegime,
    /// Weather / environmental nuisance regime of the episode.
    pub weather: WeatherRegime,
    /// Spatial scene zone identifier (e.g. `"driveway"`, `"porch"`, `"perimeter_north"`).
    pub scene_zone: String,
}

impl MondrianSliceKey {
    /// Constructs a validated Mondrian slice key.
    ///
    /// # Errors
    ///
    /// Returns [`MondrianError::InvalidInput`] if `camera_id` or `scene_zone` is empty or invalid.
    pub fn new(
        camera_id: impl Into<String>,
        illumination: IlluminationRegime,
        weather: WeatherRegime,
        scene_zone: impl Into<String>,
    ) -> Result<Self, MondrianError> {
        let camera_id = camera_id.into();
        let scene_zone = scene_zone.into();
        if !valid_text(&camera_id) || !valid_text(&scene_zone) {
            return Err(MondrianError::InvalidInput(
                "camera_id and scene_zone must be valid non-empty identifiers".to_owned(),
            ));
        }
        Ok(Self {
            camera_id,
            illumination,
            weather,
            scene_zone,
        })
    }

    /// Canonical tuple string (`camera|illumination|weather|zone`).
    #[must_use]
    pub fn canonical_label(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.camera_id,
            self.illumination.as_str(),
            self.weather.as_str(),
            self.scene_zone
        )
    }

    fn encode(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.camera_id);
        encoder.text(self.illumination.as_str());
        encoder.text(self.weather.as_str());
        encoder.text(&self.scene_zone);
    }
}

/// Sampling origin of a labelled evaluation episode.
///
/// ONLY [`CalibrationFoldSource::CalibrationUniform`] is admissible for split conformal
/// calibration; disagreement-sampled, training, and heldout-test folds MUST fail closed with
/// [`ERR_EVAL_LEAKAGE_DETECTED`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CalibrationFoldSource {
    /// Disjoint uniformly sampled calibration fold (the ONLY admissible source).
    CalibrationUniform,
    /// Active-learning / disagreement-sampled clips (violates exchangeability -> refused!).
    DisagreementSampled,
    /// Held-out test partition (leakage -> refused!).
    HeldoutTest,
    /// Model training partition (leakage -> refused!).
    Training,
}

impl CalibrationFoldSource {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CalibrationUniform => "calibration_uniform",
            Self::DisagreementSampled => "disagreement_sampled",
            Self::HeldoutTest => "heldout_test",
            Self::Training => "training",
        }
    }
}

/// One labelled episode / candidate sample offered for Mondrian calibration or held-out audit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LabeledCalibrationSample {
    /// Unique episode identifier.
    pub episode_id: String,
    /// Actor or recording session identifier (must never cross calibration/holdout boundary).
    pub actor_session_id: String,
    /// Exact immutable source media content digest.
    pub source_digest: ContentDigest,
    /// Declared sampling fold origin.
    pub fold_source: CalibrationFoldSource,
    /// Exact Mondrian conditioning slice.
    pub slice: MondrianSliceKey,
    /// Immutable `.fmpk` model generation identifier (e.g. `"yolox_nano@sha256:..."`).
    pub model_generation: String,
    /// Detector score in `0..=1_000_000` ppm (higher = stronger threat score).
    pub score_ppm: u32,
    /// Nonconformity score in `0..=1_000_000` ppm (lower = more conforming to the calibrated class).
    pub nonconformity_ppm: u32,
    /// Ground-truth event indicator (`true` = real event, `false` = quiet / hard negative).
    pub is_true_event: bool,
}

/// Manifest of held-out test identities that MUST remain strictly disjoint from calibration.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HeldoutIdentityManifest {
    /// Episode IDs reserved for `heldout_test`.
    pub episode_ids: BTreeSet<String>,
    /// Actor or recording session IDs reserved for `heldout_test`.
    pub actor_session_ids: BTreeSet<String>,
    /// Immutable recording digests reserved for `heldout_test`.
    pub source_digests: BTreeSet<ContentDigest>,
}

impl HeldoutIdentityManifest {
    /// Builds a held-out identity manifest from held-out test samples.
    #[must_use]
    pub fn from_samples(samples: &[LabeledCalibrationSample]) -> Self {
        let mut out = Self::default();
        for s in samples {
            out.episode_ids.insert(s.episode_id.clone());
            out.actor_session_ids.insert(s.actor_session_id.clone());
            out.source_digests.insert(s.source_digest);
        }
        out
    }
}

/// Live BOCPD regime-shift status supplied by `fss_runtime::bocpd_regime`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegimeShiftSignal {
    /// True when BOCPD flagged an active distribution shift on this camera/slice.
    pub shifted: bool,
    /// Posterior change-point probability in basis points (`0..=10_000`).
    pub change_prob_bps: u32,
    /// Current MAP run length after the change-point.
    pub map_run_length: u64,
    /// Human-readable reason / fault category (e.g. `"blackout"`, `"illumination_shift"`).
    pub reason: String,
}

impl RegimeShiftSignal {
    /// Nominal unshifted regime signal.
    #[must_use]
    pub fn nominal() -> Self {
        Self {
            shifted: false,
            change_prob_bps: 0,
            map_run_length: 100,
            reason: "nominal".to_owned(),
        }
    }
}

/// Typed fail-closed error emitted by Mondrian calibration, leakage guards, and evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MondrianError {
    /// Calibration/holdout leakage or non-uniform fold contamination (`ERR-EVAL-LEAKAGE-DETECTED`).
    LeakageDetected {
        /// Stable machine-readable error code (`ERR-EVAL-LEAKAGE-DETECTED`).
        error_code: &'static str,
        /// Specific leakage violation detail.
        detail: String,
    },
    /// Attempt to mix scores or lookup tables across distinct `.fmpk` model generations (`INV-055`).
    CrossGenerationMixing {
        /// Expected immutable model generation.
        expected: String,
        /// Offered conflicting model generation.
        found: String,
    },
    /// Invalid calibration parameter or underlying fusion error.
    InvalidInput(String),
}

impl MondrianError {
    /// Returns the stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::LeakageDetected { error_code, .. } => error_code,
            Self::CrossGenerationMixing { .. } => ERR_CROSS_GENERATION_MIXING,
            Self::InvalidInput(_) => "ERR-MONDRIAN-INVALID-INPUT",
        }
    }
}

impl fmt::Display for MondrianError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LeakageDetected { error_code, detail } => write!(f, "{error_code}: {detail}"),
            Self::CrossGenerationMixing { expected, found } => write!(
                f,
                "{ERR_CROSS_GENERATION_MIXING}: expected model generation '{expected}', got '{found}'"
            ),
            Self::InvalidInput(msg) => write!(f, "mondrian invalid input: {msg}"),
        }
    }
}

impl std::error::Error for MondrianError {}

impl From<FusionError> for MondrianError {
    fn from(value: FusionError) -> Self {
        Self::InvalidInput(value.to_string())
    }
}

/// Outcome of evaluating one candidate score against a [`MondrianConformalCalibrator`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MondrianConformalVerdict {
    /// Candidate lies inside the slice-specific `1 - alpha` conformal set.
    Admitted {
        /// Exact matched Mondrian slice.
        slice: MondrianSliceKey,
        /// Finite-sample conformal nonconformity threshold `q_hat` in ppm.
        threshold_ppm: u32,
        /// Exact rational conformal p-value.
        p_value: ConformalPValue,
        /// Calibration sample count `n` for this slice.
        slice_samples: u64,
    },
    /// Candidate falls outside the slice-specific `1 - alpha` conformal set.
    Excluded {
        /// Exact matched Mondrian slice.
        slice: MondrianSliceKey,
        /// Finite-sample conformal nonconformity threshold `q_hat` in ppm.
        threshold_ppm: u32,
        /// Exact rational conformal p-value.
        p_value: ConformalPValue,
        /// Calibration sample count `n` for this slice.
        slice_samples: u64,
    },
    /// Novel unseen slice (`n = 0`) OR sparse slice (`n < min_slice_samples`): fails closed to a
    /// conservative `Indeterminate` posture with an actionable recalibration affordance.
    UncalibratedSliceFallback {
        /// Requested Mondrian slice lacking sufficient calibration support.
        slice: MondrianSliceKey,
        /// Observed calibration samples in this slice.
        have_samples: u64,
        /// Minimum calibration samples required before emitting a conformal bound.
        required_samples: u64,
        /// Explicit conservative decision posture (`"indeterminate_uncalibrated_slice"`).
        conservative_posture: &'static str,
        /// Actionable recalibration affordance identifier.
        recalibration_affordance_id: &'static str,
    },
    /// Live BOCPD regime shift flagged distribution drift: conformal promotion is frozen until
    /// recalibrated on the new regime.
    RegimeShiftFrozen {
        /// Affected Mondrian slice.
        slice: MondrianSliceKey,
        /// BOCPD change-point probability in basis points.
        change_prob_bps: u32,
        /// Regime-shift diagnostic reason.
        reason: String,
        /// Explicit conservative decision posture (`"indeterminate_bocpd_regime_freeze"`).
        conservative_posture: &'static str,
        /// Actionable recalibration affordance identifier.
        recalibration_affordance_id: &'static str,
    },
}

impl MondrianConformalVerdict {
    /// Returns `true` when the verdict certifies finite-sample coverage (admitted or excluded on a
    /// calibrated, unshifted slice).
    #[must_use]
    pub const fn is_calibrated_decision(&self) -> bool {
        matches!(self, Self::Admitted { .. } | Self::Excluded { .. })
    }

    /// Returns `true` when the candidate is retained in the conformal set (including fail-closed
    /// conservative fallback / regime freeze postures so threats are NEVER silently dropped).
    #[must_use]
    pub const fn is_retained_conservatively(&self) -> bool {
        !matches!(self, Self::Excluded { .. })
    }
}

/// Per-slice empirical coverage measurement on a disjoint held-out test fold.
#[derive(Clone, Debug, PartialEq)]
pub struct SliceCoverageReport {
    /// Evaluated Mondrian slice.
    pub slice: MondrianSliceKey,
    /// Calibration fold sample count for this slice.
    pub calibration_n: u64,
    /// Held-out test sample count for this slice.
    pub test_n: u64,
    /// Number of held-out test samples admitted by the conformal set.
    pub covered_n: u64,
    /// Empirical coverage fraction `covered_n / test_n`.
    pub empirical_coverage: f64,
    /// Target coverage `1 - alpha`.
    pub target_coverage: f64,
    /// Two-sided binomial finite-sample tolerance `z * sqrt(p*(1-p)/n) + 1/(2n)` (at `z = 3.0`).
    pub binomial_tolerance: f64,
    /// True iff `empirical_coverage + binomial_tolerance >= target_coverage` (finite-sample check).
    pub within_finite_sample_tolerance: bool,
}

/// Content-addressed, generation-pinned Mondrian group-conditional split conformal calibrator
/// (`cal:conformal:v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MondrianConformalCalibrator {
    calibration_generation: String,
    model_generation: String,
    alpha_ppm: u32,
    min_slice_samples: u64,
    slices: BTreeMap<MondrianSliceKey, SplitConformalCalibrator>,
    slice_sample_counts: BTreeMap<MondrianSliceKey, u64>,
    calibration_episodes: BTreeSet<String>,
    digest: ContentDigest,
}

impl MondrianConformalCalibrator {
    /// Builds a leakage-checked, generation-pinned Mondrian calibrator from strictly uniform
    /// calibration samples disjoint from `heldout_manifest`.
    ///
    /// # Errors
    ///
    /// * Returns [`MondrianError::LeakageDetected`] (`ERR-EVAL-LEAKAGE-DETECTED`) if ANY sample
    ///   comes from a non-uniform fold (`DisagreementSampled`, `HeldoutTest`, `Training`), has a
    ///   duplicate `episode_id`, or overlaps `heldout_manifest` on `episode_id`,
    ///   `actor_session_id`, or `source_digest`.
    /// * Returns [`MondrianError::CrossGenerationMixing`] (`INV-055`) if ANY sample's
    ///   `model_generation` differs from `model_generation`.
    pub fn build_checked(
        calibration_generation: &str,
        model_generation: &str,
        alpha_ppm: u32,
        min_slice_samples: u64,
        samples: &[LabeledCalibrationSample],
        heldout_manifest: &HeldoutIdentityManifest,
    ) -> Result<Self, MondrianError> {
        if !valid_text(calibration_generation) || !valid_text(model_generation) {
            return Err(MondrianError::InvalidInput(
                "calibration_generation and model_generation must be valid non-empty identifiers"
                    .to_owned(),
            ));
        }
        if alpha_ppm == 0 || alpha_ppm >= PPM_SCALE {
            return Err(MondrianError::InvalidInput(format!(
                "alpha_ppm {alpha_ppm} must lie in 1..={}",
                PPM_SCALE - 1
            )));
        }
        if samples.is_empty() {
            return Err(MondrianError::InvalidInput(
                "mondrian calibration requires at least one sample".to_owned(),
            ));
        }

        let effective_min = min_slice_samples.max(minimum_calibration_samples(alpha_ppm));
        let mut calibration_episodes = BTreeSet::new();
        let mut grouped_scores: BTreeMap<MondrianSliceKey, Vec<u32>> = BTreeMap::new();

        for sample in samples {
            // 1. Strict uniform-fold requirement (refuse disagreement-sampled / test / train!).
            if sample.fold_source != CalibrationFoldSource::CalibrationUniform {
                return Err(MondrianError::LeakageDetected {
                    error_code: ERR_EVAL_LEAKAGE_DETECTED,
                    detail: format!(
                        "episode '{}' has forbidden fold_source '{}' (only calibration_uniform is admissible)",
                        sample.episode_id,
                        sample.fold_source.as_str()
                    ),
                });
            }
            // 2. Strict disjointness against heldout_test on episode_id, actor_session_id, source_digest.
            if heldout_manifest.episode_ids.contains(&sample.episode_id) {
                return Err(MondrianError::LeakageDetected {
                    error_code: ERR_EVAL_LEAKAGE_DETECTED,
                    detail: format!(
                        "episode_id '{}' overlaps heldout_test partition",
                        sample.episode_id
                    ),
                });
            }
            if heldout_manifest
                .actor_session_ids
                .contains(&sample.actor_session_id)
            {
                return Err(MondrianError::LeakageDetected {
                    error_code: ERR_EVAL_LEAKAGE_DETECTED,
                    detail: format!(
                        "actor_session_id '{}' on episode '{}' overlaps heldout_test partition",
                        sample.actor_session_id, sample.episode_id
                    ),
                });
            }
            if heldout_manifest
                .source_digests
                .contains(&sample.source_digest)
            {
                return Err(MondrianError::LeakageDetected {
                    error_code: ERR_EVAL_LEAKAGE_DETECTED,
                    detail: format!(
                        "source_digest '{}' on episode '{}' overlaps heldout_test partition",
                        sample.source_digest.to_text(),
                        sample.episode_id
                    ),
                });
            }
            // 3. Reject duplicate calibration episodes (prevents silent weighting inflation).
            if !calibration_episodes.insert(sample.episode_id.clone()) {
                return Err(MondrianError::LeakageDetected {
                    error_code: ERR_EVAL_LEAKAGE_DETECTED,
                    detail: format!(
                        "duplicate calibration episode_id '{}' refused",
                        sample.episode_id
                    ),
                });
            }
            // 4. Strict INV-055 model generation pinning (zero cross-generation mixing).
            if sample.model_generation != model_generation {
                return Err(MondrianError::CrossGenerationMixing {
                    expected: model_generation.to_owned(),
                    found: sample.model_generation.clone(),
                });
            }
            if sample.score_ppm > MAX_SCORE_PPM || sample.nonconformity_ppm > MAX_SCORE_PPM {
                return Err(MondrianError::InvalidInput(format!(
                    "score_ppm/nonconformity_ppm exceeds {MAX_SCORE_PPM} on episode '{}'",
                    sample.episode_id
                )));
            }
            grouped_scores
                .entry(sample.slice.clone())
                .or_default()
                .push(sample.nonconformity_ppm);
        }

        let mut slices = BTreeMap::new();
        let mut slice_sample_counts = BTreeMap::new();
        let mut encoder = CanonicalEncoder::new();
        encoder.text(MONDRIAN_CONFORMAL_TAG);
        encoder.text(calibration_generation);
        encoder.text(model_generation);
        encoder.u32(alpha_ppm);
        encoder.u64(effective_min);
        encoder.u64(grouped_scores.len() as u64);

        for (slice_key, scores) in grouped_scores {
            let count = scores.len() as u64;
            slice_sample_counts.insert(slice_key.clone(), count);
            let slice_gen = format!(
                "{calibration_generation}@{}@{}",
                model_generation,
                slice_key.canonical_label()
            );
            // Keep slice generation bounded for SplitConformalCalibrator text limit.
            let bounded_gen = if slice_gen.len() <= 240 {
                slice_gen
            } else {
                let slice_hash = ContentDigest::sha256(slice_gen.as_bytes()).to_text();
                format!("{calibration_generation}@{slice_hash}")
            };
            let cal = SplitConformalCalibrator::build(&bounded_gen, alpha_ppm, &scores)?;
            slice_key.encode(&mut encoder);
            encoder.u64(count);
            encoder.digest(cal.digest());
            slices.insert(slice_key, cal);
        }

        let digest = ContentDigest::sha256(&encoder.finish());
        Ok(Self {
            calibration_generation: calibration_generation.to_owned(),
            model_generation: model_generation.to_owned(),
            alpha_ppm,
            min_slice_samples: effective_min,
            slices,
            slice_sample_counts,
            calibration_episodes,
            digest,
        })
    }

    /// Returns the canonical content digest binding all slices, `alpha_ppm`, and model generation.
    #[must_use]
    pub const fn digest(&self) -> ContentDigest {
        self.digest
    }

    /// Returns the pinned immutable `.fmpk` model generation identifier.
    #[must_use]
    pub fn model_generation(&self) -> &str {
        &self.model_generation
    }

    /// Returns the calibration generation identifier.
    #[must_use]
    pub fn calibration_generation(&self) -> &str {
        &self.calibration_generation
    }

    /// Returns the target miscoverage level `alpha` in parts per million.
    #[must_use]
    pub const fn alpha_ppm(&self) -> u32 {
        self.alpha_ppm
    }

    /// Returns the effective minimum slice calibration sample count `n_min`.
    #[must_use]
    pub const fn min_slice_samples(&self) -> u64 {
        self.min_slice_samples
    }

    /// Returns the number of calibrated slices stored in this calibrator.
    #[must_use]
    pub fn slice_count(&self) -> usize {
        self.slices.len()
    }

    /// Returns the exact calibration sample count for `slice` (`0` if unseen).
    #[must_use]
    pub fn slice_sample_count(&self, slice: &MondrianSliceKey) -> u64 {
        self.slice_sample_counts.get(slice).copied().unwrap_or(0)
    }

    /// Evaluates one candidate nonconformity score under a specific Mondrian slice, enforcing
    /// model-generation pinning (`INV-055`), BOCPD regime-shift freeze, and unseen/sparse-slice
    /// conservative fallback.
    ///
    /// # Errors
    ///
    /// Returns [`MondrianError::CrossGenerationMixing`] if `model_generation` does not match this
    /// calibrator's pinned model generation, or [`MondrianError::InvalidInput`] if
    /// `nonconformity_ppm > 1_000_000`.
    pub fn evaluate_slice(
        &self,
        slice: &MondrianSliceKey,
        model_generation: &str,
        nonconformity_ppm: u32,
        regime_shift: Option<&RegimeShiftSignal>,
    ) -> Result<MondrianConformalVerdict, MondrianError> {
        if model_generation != self.model_generation {
            return Err(MondrianError::CrossGenerationMixing {
                expected: self.model_generation.clone(),
                found: model_generation.to_owned(),
            });
        }
        if nonconformity_ppm > MAX_SCORE_PPM {
            return Err(MondrianError::InvalidInput(format!(
                "nonconformity_ppm {nonconformity_ppm} exceeds {MAX_SCORE_PPM}"
            )));
        }

        // 1. BOCPD distribution-shift freeze overrides conformal promotion immediately!
        if let Some(shift) = regime_shift
            && shift.shifted
        {
            return Ok(MondrianConformalVerdict::RegimeShiftFrozen {
                slice: slice.clone(),
                change_prob_bps: shift.change_prob_bps,
                reason: shift.reason.clone(),
                conservative_posture: "indeterminate_bocpd_regime_freeze",
                recalibration_affordance_id: AFF_RECALIBRATE_SLICE,
            });
        }

        // 2. Unseen (`n = 0`) or sparse (`n < min_slice_samples`) slice -> conservative fallback!
        let Some(cal) = self.slices.get(slice) else {
            return Ok(MondrianConformalVerdict::UncalibratedSliceFallback {
                slice: slice.clone(),
                have_samples: 0,
                required_samples: self.min_slice_samples,
                conservative_posture: "indeterminate_uncalibrated_slice",
                recalibration_affordance_id: AFF_RECALIBRATE_SLICE,
            });
        };
        let have_samples = self.slice_sample_count(slice);
        if have_samples < self.min_slice_samples || cal.quantile_ppm().is_none() {
            return Ok(MondrianConformalVerdict::UncalibratedSliceFallback {
                slice: slice.clone(),
                have_samples,
                required_samples: self.min_slice_samples,
                conservative_posture: "indeterminate_uncalibrated_slice",
                recalibration_affordance_id: AFF_RECALIBRATE_SLICE,
            });
        }

        match cal.evaluate(nonconformity_ppm)? {
            ConformalVerdict::Admitted {
                threshold_ppm,
                p_value,
            } => Ok(MondrianConformalVerdict::Admitted {
                slice: slice.clone(),
                threshold_ppm,
                p_value,
                slice_samples: have_samples,
            }),
            ConformalVerdict::Excluded {
                threshold_ppm,
                p_value,
            } => Ok(MondrianConformalVerdict::Excluded {
                slice: slice.clone(),
                threshold_ppm,
                p_value,
                slice_samples: have_samples,
            }),
            ConformalVerdict::AbstainedInsufficientCalibration {
                required_samples,
                have_samples,
                ..
            } => Ok(MondrianConformalVerdict::UncalibratedSliceFallback {
                slice: slice.clone(),
                have_samples,
                required_samples: required_samples.max(self.min_slice_samples),
                conservative_posture: "indeterminate_uncalibrated_slice",
                recalibration_affordance_id: AFF_RECALIBRATE_SLICE,
            }),
        }
    }

    /// Evaluates per-slice empirical coverage on a disjoint held-out test set, refusing any
    /// episode that was present in the calibration fold (`ERR-EVAL-LEAKAGE-DETECTED`).
    ///
    /// # Errors
    ///
    /// Returns [`MondrianError::LeakageDetected`] if any test episode overlaps calibration, or
    /// [`MondrianError::CrossGenerationMixing`] if any test sample has a mismatched generation.
    pub fn evaluate_heldout_coverage(
        &self,
        test_samples: &[LabeledCalibrationSample],
    ) -> Result<Vec<SliceCoverageReport>, MondrianError> {
        let mut counts: BTreeMap<MondrianSliceKey, (u64, u64)> = BTreeMap::new();
        for sample in test_samples {
            if self.calibration_episodes.contains(&sample.episode_id) {
                return Err(MondrianError::LeakageDetected {
                    error_code: ERR_EVAL_LEAKAGE_DETECTED,
                    detail: format!(
                        "heldout evaluation episode '{}' was already used in calibration",
                        sample.episode_id
                    ),
                });
            }
            let verdict = self.evaluate_slice(
                &sample.slice,
                &sample.model_generation,
                sample.nonconformity_ppm,
                None,
            )?;
            let entry = counts.entry(sample.slice.clone()).or_insert((0, 0));
            entry.0 += 1;
            if verdict.is_retained_conservatively() {
                entry.1 += 1;
            }
        }

        let target_coverage = 1.0 - (f64::from(self.alpha_ppm) / f64::from(PPM_SCALE));
        let mut reports = Vec::with_capacity(counts.len());
        for (slice, (test_n, covered_n)) in counts {
            let calibration_n = self.slice_sample_count(&slice);
            let empirical_coverage = if test_n == 0 {
                0.0
            } else {
                (covered_n as f64) / (test_n as f64)
            };
            // Conservative 3-sigma finite-sample binomial tolerance + 1/(2n) continuity correction.
            let n_f = (test_n.max(1)) as f64;
            let se = (target_coverage * (1.0 - target_coverage) / n_f).sqrt();
            let binomial_tolerance = 3.0 * se + (0.5 / n_f);
            let within = empirical_coverage + binomial_tolerance >= target_coverage;
            reports.push(SliceCoverageReport {
                slice,
                calibration_n,
                test_n,
                covered_n,
                empirical_coverage,
                target_coverage,
                binomial_tolerance,
                within_finite_sample_tolerance: within,
            });
        }
        Ok(reports)
    }

    /// Builds content-addressed, generation-pinned exact milliban [`ScoreCalibration`] LLR lookup
    /// tables per Mondrian slice from the same leakage-checked uniform calibration fold (`INV-055`).
    ///
    /// # Errors
    ///
    /// Returns [`MondrianError`] if leakage, cross-generation mixing, or invalid bin edges occur.
    pub fn build_per_slice_llr_tables(
        calibration_generation: &str,
        model_generation: &str,
        bin_edges_ppm: &[u32],
        samples: &[LabeledCalibrationSample],
        heldout_manifest: &HeldoutIdentityManifest,
    ) -> Result<BTreeMap<MondrianSliceKey, ScoreCalibration>, MondrianError> {
        let mut by_slice: BTreeMap<MondrianSliceKey, Vec<(u32, bool)>> = BTreeMap::new();
        for sample in samples {
            if sample.fold_source != CalibrationFoldSource::CalibrationUniform {
                return Err(MondrianError::LeakageDetected {
                    error_code: ERR_EVAL_LEAKAGE_DETECTED,
                    detail: format!(
                        "episode '{}' has forbidden fold_source '{}' for LLR calibration",
                        sample.episode_id,
                        sample.fold_source.as_str()
                    ),
                });
            }
            if heldout_manifest.episode_ids.contains(&sample.episode_id)
                || heldout_manifest
                    .actor_session_ids
                    .contains(&sample.actor_session_id)
                || heldout_manifest
                    .source_digests
                    .contains(&sample.source_digest)
            {
                return Err(MondrianError::LeakageDetected {
                    error_code: ERR_EVAL_LEAKAGE_DETECTED,
                    detail: format!(
                        "episode '{}' overlaps heldout_test during LLR table construction",
                        sample.episode_id
                    ),
                });
            }
            if sample.model_generation != model_generation {
                return Err(MondrianError::CrossGenerationMixing {
                    expected: model_generation.to_owned(),
                    found: sample.model_generation.clone(),
                });
            }
            by_slice
                .entry(sample.slice.clone())
                .or_default()
                .push((sample.score_ppm, sample.is_true_event));
        }

        let mut tables = BTreeMap::new();
        for (slice, outcomes) in by_slice {
            let has_pos = outcomes.iter().any(|(_, is_pos)| *is_pos);
            let has_neg = outcomes.iter().any(|(_, is_pos)| !*is_pos);
            if !has_pos || !has_neg {
                continue;
            }
            let raw_gen = format!(
                "{calibration_generation}:{}:{}",
                model_generation,
                slice.canonical_label()
            );
            let bounded_gen = if raw_gen.len() <= 160 {
                raw_gen
            } else {
                let h = ContentDigest::sha256(raw_gen.as_bytes()).to_text();
                format!("{calibration_generation}:{}", &h[..24])
            };
            let table = ScoreCalibration::build(&bounded_gen, bin_edges_ppm, &outcomes)?;
            tables.insert(slice, table);
        }
        Ok(tables)
    }
}
