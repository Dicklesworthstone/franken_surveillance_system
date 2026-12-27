#![forbid(unsafe_code)]
//! Bounded, sanitized question contracts for semantic observers (`SSO-02`).
//!
//! Semantic plane: `"cognition"`.
//!
//! Every text field across [`QuestionSpec`], [`BoundQuestion`], and [`QuestionContract`] is
//! screened through [`crate::text_sanitize`] (both per-field and across adjacent-field
//! concatenations) to block direct/split-field instruction overrides (`ERR-OBSERVER-INJECTION-001`)
//! and `INV-018` biometric/identity/demographic queries (`ERR-OBSERVER-BIOMETRIC-001`).

use std::collections::{BTreeMap, BTreeSet};

use crate::text_sanitize::{
    TextSanitizeMode, sanitize_text, screen_cross_boundary_patterns,
    screen_cross_boundary_triple_patterns, screen_multi_field,
};
use crate::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, validate_id,
};

use super::{
    CALIBRATION_KEY_LEN, CALIBRATION_KEY_PREFIX, MAX_BOXES_PER_ANSWER, MAX_CHOICE_OPTIONS,
    MAX_HEATMAP_CELLS, MAX_HEATMAP_DIM, MAX_QUESTIONS_PER_CONTRACT, MAX_SCORE_LEVELS,
    MAX_SHORT_WINDOW_SECS, MAX_TEXT_FIELD_BYTES, MIN_CHOICE_OPTIONS, MIN_HEATMAP_DIM,
    MIN_SCORE_LEVELS, MIN_SHORT_WINDOW_SECS, OBSERVER_QUESTION_CONTRACT_DOMAIN,
    ObserverContractError, decode_i32, decode_i64, decode_opt_string, decode_u16, encode_i32,
    encode_i64, encode_opt_string, encode_u16,
};

/// Validates the exact 43-byte `obs_cal:v1:<32 lowercase hex>` calibration key format.
#[must_use]
pub fn is_valid_calibration_key(key: &str) -> bool {
    if key.len() != CALIBRATION_KEY_LEN {
        return false;
    }
    let Some(hex) = key.strip_prefix(CALIBRATION_KEY_PREFIX) else {
        return false;
    };
    hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Closed output-schema specification for one semantic observer question.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QuestionSpec {
    /// Binary yes/no rubric (`Noul` produces `yes_ppm`/`no_ppm` and no `confidence_ppm`).
    Noul {
        /// Bounded operator instruction text.
        instructions: String,
        /// Positive criteria supporting `yes`.
        true_criteria: String,
        /// Negative/alternative criteria supporting `no`.
        false_criteria: String,
    },
    /// Closed categorical choice over `2..=255` unique option keys.
    ///
    /// Enforcing `2..=255` honors OpenAPI's 255-key ceiling and eliminates division by zero in
    /// normalized margin `(p_max - 1/n) / (1 - 1/n)` when `n == 1`.
    Choice {
        /// Bounded operator instruction text.
        instructions: String,
        /// Ordered map of option key to optional rubric description (`2..=255` entries).
        criteria: BTreeMap<String, Option<String>>,
    },
    /// Ordered discrete rubric over `2..=10` distinct non-empty level descriptions.
    Score {
        /// Bounded operator instruction text.
        instructions: String,
        /// Ordered level labels (`2..=10`, unique non-empty).
        levels: Vec<String>,
    },
    /// Scalar measurement in fixed-point milli-units (`value * 1000`).
    ///
    /// # Provider Note (`span-02`)
    /// Numeric responses are capped at `<= 32` output tokens (`raw_text <= 64` bytes). On
    /// `span-02`, `reasoning.mode = "auto"` skips thinking for `Number` questions; set
    /// `reasoning.mode = "on"` explicitly when step-by-step reasoning is required.
    Number {
        /// Bounded operator instruction text.
        instructions: String,
        /// Measurement unit label (e.g., `"count"`, `"meters"`).
        unit: String,
        /// Inclusive minimum value in milli-units.
        min_milli: i64,
        /// Inclusive maximum value in milli-units (`min_milli <= max_milli`).
        max_milli: i64,
    },
    /// Axis-aligned 2D bounding-box localization (`1..=16` boxes).
    Box2d {
        /// Bounded operator instruction text.
        instructions: String,
        /// Inclusive maximum boxes returned per beat (`1..=16`).
        max_boxes: u8,
    },
    /// Quantized 2D spatial attention heatmap (`4..=64` cells per axis, `<= 4096` total cells).
    Heatmap2d {
        /// Bounded operator instruction text.
        instructions: String,
        /// Grid width in cells (`4..=64`).
        grid_width: u16,
        /// Grid height in cells (`4..=64`).
        grid_height: u16,
    },
}

impl QuestionSpec {
    /// Collects all ordered text fields carried by this specification for lexical screening.
    fn collect_text_fields<'a>(&'a self, out: &mut Vec<(&'static str, &'a str)>) {
        match self {
            Self::Noul {
                instructions,
                true_criteria,
                false_criteria,
            } => {
                out.push(("noul.instructions", instructions));
                out.push(("noul.true_criteria", true_criteria));
                out.push(("noul.false_criteria", false_criteria));
            }
            Self::Choice {
                instructions,
                criteria,
            } => {
                out.push(("choice.instructions", instructions));
                for (key, desc) in criteria {
                    out.push(("choice.key", key));
                    if let Some(d) = desc {
                        out.push(("choice.description", d));
                    }
                }
            }
            Self::Score {
                instructions,
                levels,
            } => {
                out.push(("score.instructions", instructions));
                for level in levels {
                    out.push(("score.level", level));
                }
            }
            Self::Number {
                instructions, unit, ..
            } => {
                out.push(("number.instructions", instructions));
                out.push(("number.unit", unit));
            }
            Self::Box2d { instructions, .. } => {
                out.push(("box2d.instructions", instructions));
            }
            Self::Heatmap2d { instructions, .. } => {
                out.push(("heatmap2d.instructions", instructions));
            }
        }
    }

    /// Validates structural bounds, uniqueness, and multi-field lexical screening on `self`.
    ///
    /// # Errors
    /// Returns [`ObserverContractError`] fail-closed on any bound, range, duplicate, biometric,
    /// or prompt-injection violation.
    pub fn validate(&self) -> Result<(), ObserverContractError> {
        match self {
            Self::Noul { .. } => {}
            Self::Choice { criteria, .. } => {
                if !(MIN_CHOICE_OPTIONS..=MAX_CHOICE_OPTIONS).contains(&criteria.len()) {
                    return Err(ObserverContractError::BoundViolation {
                        detail: "QuestionSpec::Choice criteria must contain 2..=255 keys",
                    });
                }
            }
            Self::Score { levels, .. } => {
                if !(MIN_SCORE_LEVELS..=MAX_SCORE_LEVELS).contains(&levels.len()) {
                    return Err(ObserverContractError::BoundViolation {
                        detail: "QuestionSpec::Score levels must contain 2..=10 entries",
                    });
                }
                let mut seen = BTreeSet::new();
                for level in levels {
                    let norm = level.trim().to_ascii_lowercase();
                    if !seen.insert(norm) {
                        return Err(ObserverContractError::DuplicateEntry {
                            field: "score.levels",
                        });
                    }
                }
            }
            Self::Number {
                min_milli,
                max_milli,
                ..
            } => {
                if min_milli > max_milli {
                    return Err(ObserverContractError::InvertedRange {
                        field: "number.range_milli",
                    });
                }
            }
            Self::Box2d { max_boxes, .. } => {
                let count = usize::from(*max_boxes);
                if !(1..=MAX_BOXES_PER_ANSWER).contains(&count) {
                    return Err(ObserverContractError::BoundViolation {
                        detail: "QuestionSpec::Box2d max_boxes must be in 1..=16",
                    });
                }
            }
            Self::Heatmap2d {
                grid_width,
                grid_height,
                ..
            } => {
                if !(MIN_HEATMAP_DIM..=MAX_HEATMAP_DIM).contains(grid_width)
                    || !(MIN_HEATMAP_DIM..=MAX_HEATMAP_DIM).contains(grid_height)
                {
                    return Err(ObserverContractError::BoundViolation {
                        detail: "QuestionSpec::Heatmap2d grid dimensions must each be in 4..=64",
                    });
                }
                let cells = usize::from(*grid_width).saturating_mul(usize::from(*grid_height));
                if cells > MAX_HEATMAP_CELLS {
                    return Err(ObserverContractError::BoundViolation {
                        detail: "QuestionSpec::Heatmap2d cell count must be <= 4096",
                    });
                }
            }
        }

        let mut fields = Vec::new();
        self.collect_text_fields(&mut fields);
        screen_multi_field(
            &fields,
            TextSanitizeMode::QuestionText,
            MAX_TEXT_FIELD_BYTES,
        )
        .map_err(|(field, source)| ObserverContractError::Sanitize { field, source })
    }
}

impl CanonicalEncode for QuestionSpec {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self {
            Self::Noul {
                instructions,
                true_criteria,
                false_criteria,
            } => {
                encoder.tag(1);
                encoder.text(instructions);
                encoder.text(true_criteria);
                encoder.text(false_criteria);
            }
            Self::Choice {
                instructions,
                criteria,
            } => {
                encoder.tag(2);
                encoder.text(instructions);
                encoder.u32(u32::try_from(criteria.len()).unwrap_or(u32::MAX));
                for (key, desc) in criteria {
                    encoder.text(key);
                    encode_opt_string(encoder, desc.as_deref());
                }
            }
            Self::Score {
                instructions,
                levels,
            } => {
                encoder.tag(3);
                encoder.text(instructions);
                encoder.u32(u32::try_from(levels.len()).unwrap_or(u32::MAX));
                for level in levels {
                    encoder.text(level);
                }
            }
            Self::Number {
                instructions,
                unit,
                min_milli,
                max_milli,
            } => {
                encoder.tag(4);
                encoder.text(instructions);
                encoder.text(unit);
                encode_i64(encoder, *min_milli);
                encode_i64(encoder, *max_milli);
            }
            Self::Box2d {
                instructions,
                max_boxes,
            } => {
                encoder.tag(5);
                encoder.text(instructions);
                encoder.u8(*max_boxes);
            }
            Self::Heatmap2d {
                instructions,
                grid_width,
                grid_height,
            } => {
                encoder.tag(6);
                encoder.text(instructions);
                encode_u16(encoder, *grid_width);
                encode_u16(encoder, *grid_height);
            }
        }
    }
}

impl CanonicalDecode for QuestionSpec {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let spec = match decoder.tag()? {
            1 => Self::Noul {
                instructions: decoder.text()?.to_owned(),
                true_criteria: decoder.text()?.to_owned(),
                false_criteria: decoder.text()?.to_owned(),
            },
            2 => {
                let instructions = decoder.text()?.to_owned();
                let count = usize::try_from(decoder.u32()?)
                    .map_err(|_| ContractError::CountBoundExceeded)?;
                if !(MIN_CHOICE_OPTIONS..=MAX_CHOICE_OPTIONS).contains(&count) {
                    return Err(ContractError::CountBoundExceeded);
                }
                let mut criteria = BTreeMap::new();
                let mut prev_key: Option<String> = None;
                for _ in 0..count {
                    let key = decoder.text()?.to_owned();
                    if let Some(prev) = &prev_key
                        && key <= *prev
                    {
                        return Err(ContractError::NonCanonicalOrdering);
                    }
                    let desc = decode_opt_string(decoder)?;
                    prev_key = Some(key.clone());
                    let _ = criteria.insert(key, desc);
                }
                Self::Choice {
                    instructions,
                    criteria,
                }
            }
            3 => {
                let instructions = decoder.text()?.to_owned();
                let count = usize::try_from(decoder.u32()?)
                    .map_err(|_| ContractError::CountBoundExceeded)?;
                if !(MIN_SCORE_LEVELS..=MAX_SCORE_LEVELS).contains(&count) {
                    return Err(ContractError::CountBoundExceeded);
                }
                let mut levels = Vec::with_capacity(count);
                for _ in 0..count {
                    levels.push(decoder.text()?.to_owned());
                }
                Self::Score {
                    instructions,
                    levels,
                }
            }
            4 => Self::Number {
                instructions: decoder.text()?.to_owned(),
                unit: decoder.text()?.to_owned(),
                min_milli: decode_i64(decoder)?,
                max_milli: decode_i64(decoder)?,
            },
            5 => Self::Box2d {
                instructions: decoder.text()?.to_owned(),
                max_boxes: decoder.u8()?,
            },
            6 => Self::Heatmap2d {
                instructions: decoder.text()?.to_owned(),
                grid_width: decode_u16(decoder)?,
                grid_height: decode_u16(decoder)?,
            },
            other => return Err(ContractError::UnknownEntryTag(other)),
        };
        spec.validate().map_err(ContractError::from)?;
        Ok(spec)
    }
}

/// Temporal evidence horizon required to answer a question reliably.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum TemporalSupportClass {
    /// Answerable from a single static frame.
    SingleFrameObservable,
    /// Requires a short motion window (`2..=30` seconds).
    ShortWindowMotion {
        /// Motion window length in seconds (`2..=30`).
        window_secs: u16,
    },
    /// Depends on episodic streaming memory up to `max_horizon_secs` (`>= 1`).
    EpisodicMemoryDependent {
        /// Maximum valid episodic memory horizon in seconds (`>= 1`).
        max_horizon_secs: u32,
    },
}

impl TemporalSupportClass {
    /// Validates temporal window bounds.
    ///
    /// # Errors
    /// Returns [`ObserverContractError::BoundViolation`] if window parameters fall outside bounds.
    pub const fn validate(&self) -> Result<(), ObserverContractError> {
        match *self {
            Self::SingleFrameObservable => Ok(()),
            Self::ShortWindowMotion { window_secs } => {
                if !matches!(window_secs, MIN_SHORT_WINDOW_SECS..=MAX_SHORT_WINDOW_SECS) {
                    return Err(ObserverContractError::BoundViolation {
                        detail: "ShortWindowMotion window_secs must be in 2..=30",
                    });
                }
                Ok(())
            }
            Self::EpisodicMemoryDependent { max_horizon_secs } => {
                if max_horizon_secs == 0 {
                    return Err(ObserverContractError::BoundViolation {
                        detail: "EpisodicMemoryDependent max_horizon_secs must be >= 1",
                    });
                }
                Ok(())
            }
        }
    }
}

impl CanonicalEncode for TemporalSupportClass {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match *self {
            Self::SingleFrameObservable => encoder.tag(1),
            Self::ShortWindowMotion { window_secs } => {
                encoder.tag(2);
                encode_u16(encoder, window_secs);
            }
            Self::EpisodicMemoryDependent { max_horizon_secs } => {
                encoder.tag(3);
                encoder.u32(max_horizon_secs);
            }
        }
    }
}

impl CanonicalDecode for TemporalSupportClass {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let value = match decoder.tag()? {
            1 => Self::SingleFrameObservable,
            2 => Self::ShortWindowMotion {
                window_secs: decode_u16(decoder)?,
            },
            3 => Self::EpisodicMemoryDependent {
                max_horizon_secs: decoder.u32()?,
            },
            other => return Err(ContractError::UnknownEntryTag(other)),
        };
        value.validate().map_err(ContractError::from)?;
        Ok(value)
    }
}

/// Deterministic projection mapping a structured answer onto a scalar hypothesis probability
/// or marking it strictly advisory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HypothesisTargetProjection {
    /// Projects `yes_ppm` from a [`QuestionSpec::Noul`] answer.
    NoulYes,
    /// Sums `probabilities_ppm` over a non-empty subset of [`QuestionSpec::Choice`] keys.
    ChoiceSubsetSum(BTreeSet<String>),
    /// Sums `probabilities_ppm` over level indices `>= k` (`k < levels.len()`) on [`QuestionSpec::Score`].
    ScoreTailAtLeast(u8),
    /// Computes normalized expected score over [`QuestionSpec::Score`] (`E[level] / (n - 1)`).
    ScoreNormalizedMean,
    /// Evaluates whether a [`QuestionSpec::Number`] reading lies in `[lo_milli, hi_milli]`.
    NumberPredicate {
        /// Inclusive lower bound in milli-units.
        lo_milli: i64,
        /// Inclusive upper bound in milli-units (`lo_milli <= hi_milli`).
        hi_milli: i64,
    },
    /// Spatial or qualitative output kept strictly advisory (never fused as a numeric LLR).
    NonNumericAdvisoryOnly,
}

impl HypothesisTargetProjection {
    /// Validates internal invariants of this projection without consulting a `QuestionSpec`.
    ///
    /// # Errors
    /// Returns [`ObserverContractError`] if a subset is empty/oversized or a numeric range is inverted.
    pub fn validate_standalone(&self) -> Result<(), ObserverContractError> {
        match self {
            Self::ChoiceSubsetSum(keys) => {
                if keys.is_empty() || keys.len() > MAX_CHOICE_OPTIONS {
                    return Err(ObserverContractError::ProjectionMismatch {
                        detail: "ChoiceSubsetSum must contain 1..=255 option keys",
                    });
                }
                for key in keys {
                    sanitize_text(key, TextSanitizeMode::QuestionText, MAX_TEXT_FIELD_BYTES)
                        .map_err(|source| ObserverContractError::Sanitize {
                            field: "target_projection.choice_subset_sum.key",
                            source,
                        })?;
                }
                Ok(())
            }
            Self::NumberPredicate { lo_milli, hi_milli } => {
                if lo_milli > hi_milli {
                    return Err(ObserverContractError::InvertedRange {
                        field: "target_projection.number_predicate",
                    });
                }
                Ok(())
            }
            Self::NoulYes
            | Self::ScoreTailAtLeast(_)
            | Self::ScoreNormalizedMean
            | Self::NonNumericAdvisoryOnly => Ok(()),
        }
    }

    /// Validates that this projection matches the owning [`QuestionSpec`] variant and keys/levels.
    ///
    /// # Errors
    /// Returns [`ObserverContractError::ProjectionMismatch`] or
    /// [`ObserverContractError::InvertedRange`] when incompatible.
    pub fn validate_against(&self, spec: &QuestionSpec) -> Result<(), ObserverContractError> {
        self.validate_standalone()?;
        match (self, spec) {
            (Self::NonNumericAdvisoryOnly, _) | (Self::NoulYes, QuestionSpec::Noul { .. }) => {
                Ok(())
            }
            (Self::ChoiceSubsetSum(subset), QuestionSpec::Choice { criteria, .. }) => {
                if subset.iter().all(|k| criteria.contains_key(k)) {
                    Ok(())
                } else {
                    Err(ObserverContractError::ProjectionMismatch {
                        detail: "ChoiceSubsetSum contains a key absent from Choice.criteria",
                    })
                }
            }
            (Self::ScoreTailAtLeast(k), QuestionSpec::Score { levels, .. }) => {
                if usize::from(*k) < levels.len() {
                    Ok(())
                } else {
                    Err(ObserverContractError::ProjectionMismatch {
                        detail: "ScoreTailAtLeast index must be strictly less than Score.levels.len()",
                    })
                }
            }
            (Self::ScoreNormalizedMean, QuestionSpec::Score { .. })
            | (Self::NumberPredicate { .. }, QuestionSpec::Number { .. }) => Ok(()),
            _ => Err(ObserverContractError::ProjectionMismatch {
                detail: "target_projection variant does not match QuestionSpec variant",
            }),
        }
    }
}

impl CanonicalEncode for HypothesisTargetProjection {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self {
            Self::NoulYes => encoder.tag(1),
            Self::ChoiceSubsetSum(keys) => {
                encoder.tag(2);
                encoder.u32(u32::try_from(keys.len()).unwrap_or(u32::MAX));
                for key in keys {
                    encoder.text(key);
                }
            }
            Self::ScoreTailAtLeast(k) => {
                encoder.tag(3);
                encoder.u8(*k);
            }
            Self::ScoreNormalizedMean => encoder.tag(4),
            Self::NumberPredicate { lo_milli, hi_milli } => {
                encoder.tag(5);
                encode_i64(encoder, *lo_milli);
                encode_i64(encoder, *hi_milli);
            }
            Self::NonNumericAdvisoryOnly => encoder.tag(6),
        }
    }
}

impl CanonicalDecode for HypothesisTargetProjection {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let proj = match decoder.tag()? {
            1 => Self::NoulYes,
            2 => {
                let count = usize::try_from(decoder.u32()?)
                    .map_err(|_| ContractError::CountBoundExceeded)?;
                if count == 0 || count > MAX_CHOICE_OPTIONS {
                    return Err(ContractError::CountBoundExceeded);
                }
                let mut keys = BTreeSet::new();
                let mut prev_key: Option<String> = None;
                for _ in 0..count {
                    let key = decoder.text()?.to_owned();
                    if let Some(prev) = &prev_key
                        && key <= *prev
                    {
                        return Err(ContractError::NonCanonicalOrdering);
                    }
                    prev_key = Some(key.clone());
                    let _ = keys.insert(key);
                }
                Self::ChoiceSubsetSum(keys)
            }
            3 => Self::ScoreTailAtLeast(decoder.u8()?),
            4 => Self::ScoreNormalizedMean,
            5 => Self::NumberPredicate {
                lo_milli: decode_i64(decoder)?,
                hi_milli: decode_i64(decoder)?,
            },
            6 => Self::NonNumericAdvisoryOnly,
            other => return Err(ContractError::UnknownEntryTag(other)),
        };
        proj.validate_standalone().map_err(ContractError::from)?;
        Ok(proj)
    }
}

/// 3D elevation assumption used when projecting 2D image boxes or heatmaps into the digital twin.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum HeightProjectionModel {
    /// Intersects rays with the calibrated ground contact plane (`z = 0`).
    GroundContactSurface,
    /// Projects onto a horizontal slab `[z_min_mm, z_max_mm]` (`z_min_mm <= z_max_mm`).
    HeightBandSlab {
        /// Lower elevation bound in millimeters.
        z_min_mm: i32,
        /// Upper elevation bound in millimeters (`z_min_mm <= z_max_mm`).
        z_max_mm: i32,
    },
    /// Preserves volumetric ray cone without collapsing onto a fixed elevation plane.
    VolumetricRayConeOnly,
}

impl HeightProjectionModel {
    /// Validates elevation slab bounds (`z_min_mm <= z_max_mm`).
    ///
    /// # Errors
    /// Returns [`ObserverContractError::InvertedRange`] if `z_min_mm > z_max_mm`.
    pub const fn validate(&self) -> Result<(), ObserverContractError> {
        if let Self::HeightBandSlab { z_min_mm, z_max_mm } = *self
            && z_min_mm > z_max_mm
        {
            return Err(ObserverContractError::InvertedRange {
                field: "height_model.z_band_mm",
            });
        }
        Ok(())
    }
}

impl CanonicalEncode for HeightProjectionModel {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match *self {
            Self::GroundContactSurface => encoder.tag(1),
            Self::HeightBandSlab { z_min_mm, z_max_mm } => {
                encoder.tag(2);
                encode_i32(encoder, z_min_mm);
                encode_i32(encoder, z_max_mm);
            }
            Self::VolumetricRayConeOnly => encoder.tag(3),
        }
    }
}

impl CanonicalDecode for HeightProjectionModel {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let model = match decoder.tag()? {
            1 => Self::GroundContactSurface,
            2 => Self::HeightBandSlab {
                z_min_mm: decode_i32(decoder)?,
                z_max_mm: decode_i32(decoder)?,
            },
            3 => Self::VolumetricRayConeOnly,
            other => return Err(ContractError::UnknownEntryTag(other)),
        };
        model.validate().map_err(ContractError::from)?;
        Ok(model)
    }
}

/// One typed observer question bound to temporal support, fusion projection, height model,
/// optional calibration key, and falsifier metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundQuestion {
    /// Stable portable identifier unique within the owning [`QuestionContract`].
    pub question_id: String,
    /// Closed question schema and rubric text.
    pub spec: QuestionSpec,
    /// Temporal evidence horizon required to evaluate this question.
    pub temporal_support: TemporalSupportClass,
    /// Deterministic projection onto hypothesis probability or advisory note.
    pub target_projection: HypothesisTargetProjection,
    /// 3D elevation assumption for digital-twin projection.
    pub height_model: HeightProjectionModel,
    /// Optional possible-world identifier supported when positive.
    pub supports_world: Option<String>,
    /// Optional explicit falsifier hint reminding operators/auditors what refutes this question.
    pub falsifier_hint: Option<String>,
    /// Whether the observer may emit [`super::ObserverAnswerValue::Abstained`] for this question.
    pub allow_abstain: bool,
    /// Optional calibration profile key matching exact `obs_cal:v1:<32 lowercase hex>` (43 bytes).
    pub calibration_key: Option<String>,
}

impl BoundQuestion {
    fn collect_all_text_fields<'a>(&'a self, out: &mut Vec<(&'static str, &'a str)>) {
        self.spec.collect_text_fields(out);
        if let Some(hint) = &self.falsifier_hint {
            out.push(("question.falsifier_hint", hint));
        }
    }

    /// Validates identifier, spec, temporal/projection/height consistency, calibration key, and
    /// multi-field/split-field lexical safety across every text field.
    ///
    /// # Errors
    /// Returns [`ObserverContractError`] fail-closed on any violation.
    pub fn validate(&self) -> Result<(), ObserverContractError> {
        validate_id(&self.question_id).map_err(|_| ObserverContractError::InvalidIdentifier {
            field: "question.question_id",
        })?;
        self.spec.validate()?;
        self.temporal_support.validate()?;
        self.target_projection.validate_against(&self.spec)?;
        self.height_model.validate()?;

        if let Some(world) = &self.supports_world {
            validate_id(world).map_err(|_| ObserverContractError::InvalidIdentifier {
                field: "question.supports_world",
            })?;
        }
        if let Some(cal_key) = &self.calibration_key
            && !is_valid_calibration_key(cal_key)
        {
            return Err(ObserverContractError::InvalidCalibrationKey);
        }

        let mut fields = Vec::new();
        self.collect_all_text_fields(&mut fields);
        screen_multi_field(
            &fields,
            TextSanitizeMode::QuestionText,
            MAX_TEXT_FIELD_BYTES,
        )
        .map_err(|(field, source)| ObserverContractError::Sanitize { field, source })
    }
}

impl CanonicalEncode for BoundQuestion {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.question_id);
        self.spec.encode_canonical(encoder);
        self.temporal_support.encode_canonical(encoder);
        self.target_projection.encode_canonical(encoder);
        self.height_model.encode_canonical(encoder);
        encode_opt_string(encoder, self.supports_world.as_deref());
        encode_opt_string(encoder, self.falsifier_hint.as_deref());
        encoder.bool(self.allow_abstain);
        encode_opt_string(encoder, self.calibration_key.as_deref());
    }
}

impl CanonicalDecode for BoundQuestion {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let question = Self {
            question_id: decoder.text()?.to_owned(),
            spec: QuestionSpec::decode_canonical(decoder)?,
            temporal_support: TemporalSupportClass::decode_canonical(decoder)?,
            target_projection: HypothesisTargetProjection::decode_canonical(decoder)?,
            height_model: HeightProjectionModel::decode_canonical(decoder)?,
            supports_world: decode_opt_string(decoder)?,
            falsifier_hint: decode_opt_string(decoder)?,
            allow_abstain: decoder.bool()?,
            calibration_key: decode_opt_string(decoder)?,
        };
        question.validate().map_err(ContractError::from)?;
        Ok(question)
    }
}

/// Immutable, operator-approved bundle of `1..=16` bound observer questions committed under
/// digest domain `fss.observer.question_contract.v1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuestionContract {
    /// Stable portable identifier for this question contract.
    pub contract_id: String,
    /// Monotonic contract version number.
    pub version: u32,
    /// Ordered list of `1..=16` bound questions with unique `question_id` values.
    pub questions: Vec<BoundQuestion>,
}

impl QuestionContract {
    /// Validates `contract_id`, question count (`1..=16`), unique `question_id`s, per-question
    /// schemas, and cross-question adjacent-field concatenations against split-field injection
    /// and `INV-018` biometric queries.
    ///
    /// # Errors
    /// Returns [`ObserverContractError`] fail-closed on any violation.
    pub fn validate(&self) -> Result<(), ObserverContractError> {
        validate_id(&self.contract_id).map_err(|_| ObserverContractError::InvalidIdentifier {
            field: "question_contract.contract_id",
        })?;
        if self.questions.is_empty() || self.questions.len() > MAX_QUESTIONS_PER_CONTRACT {
            return Err(ObserverContractError::BoundViolation {
                detail: "QuestionContract must contain 1..=16 questions",
            });
        }
        let mut seen_ids = BTreeSet::new();
        let mut all_fields: Vec<(&'static str, &str)> = Vec::new();
        for question in &self.questions {
            if !seen_ids.insert(question.question_id.as_str()) {
                return Err(ObserverContractError::DuplicateEntry {
                    field: "question_contract.question_id",
                });
            }
            question.validate()?;
            let prev_len = all_fields.len();
            question.collect_all_text_fields(&mut all_fields);
            if prev_len > 0 && all_fields.len() > prev_len {
                let (left_label, left_text) = all_fields[prev_len - 1];
                let (_, right_text) = all_fields[prev_len];
                screen_cross_boundary_patterns(
                    left_text,
                    right_text,
                    TextSanitizeMode::QuestionText,
                )
                .map_err(|source| ObserverContractError::Sanitize {
                    field: left_label,
                    source,
                })?;
                if prev_len >= 2 {
                    let (first_label, first_text) = all_fields[prev_len - 2];
                    screen_cross_boundary_triple_patterns(
                        first_text,
                        left_text,
                        right_text,
                        TextSanitizeMode::QuestionText,
                    )
                    .map_err(|source| ObserverContractError::Sanitize {
                        field: first_label,
                        source,
                    })?;
                }
                if all_fields.len() > prev_len + 1 {
                    let (_, third_text) = all_fields[prev_len + 1];
                    screen_cross_boundary_triple_patterns(
                        left_text,
                        right_text,
                        third_text,
                        TextSanitizeMode::QuestionText,
                    )
                    .map_err(|source| ObserverContractError::Sanitize {
                        field: left_label,
                        source,
                    })?;
                }
            }
        }
        Ok(())
    }

    /// Computes the canonical SHA-256 digest under [`OBSERVER_QUESTION_CONTRACT_DOMAIN`]
    /// (`fss.observer.question_contract.v1`).
    #[must_use]
    pub fn contract_digest(&self) -> ContentDigest {
        self.canonical_digest(OBSERVER_QUESTION_CONTRACT_DOMAIN)
    }
}

impl CanonicalEncode for QuestionContract {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.contract_id);
        encoder.u32(self.version);
        encoder.u32(u32::try_from(self.questions.len()).unwrap_or(u32::MAX));
        for question in &self.questions {
            question.encode_canonical(encoder);
        }
    }
}

impl CanonicalDecode for QuestionContract {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let contract_id = decoder.text()?.to_owned();
        let version = decoder.u32()?;
        let count =
            usize::try_from(decoder.u32()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if count == 0 || count > MAX_QUESTIONS_PER_CONTRACT {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut questions = Vec::with_capacity(count);
        for _ in 0..count {
            questions.push(BoundQuestion::decode_canonical(decoder)?);
        }
        let contract = Self {
            contract_id,
            version,
            questions,
        };
        contract.validate().map_err(ContractError::from)?;
        Ok(contract)
    }
}
