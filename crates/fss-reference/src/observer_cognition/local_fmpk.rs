#![forbid(unsafe_code)]
//! Tier-0 local in-process pure-Rust `.fmpk` stateless semantic observer (`SSO-08`, `ADR-0001`,
//! `ADR-0004`, `DEP-AUD-023`).
//!
//! Semantic plane: `"cognition"`. Executes a digest-pinned RGB object detector archive (such as
//! `models/yolox-nano/yolox_nano.fmpk`) resident inside [`ResidentModelPool`] strictly over
//! already-redacted [`crate::observer_net::RedactedEgressFrame`] JPEGs decoded through
//! [`fss_codec_mjpeg::color::decode_rgb_v1`].
//!
//! # Structural Guarantees
//! - Zero outbound network egress, zero raw unmasked pixel inputs, zero Serde, zero floats
//!   (IEEE-754 binary32 detection score bit patterns are decoded to exact integer PPM using pure
//!   `u32`/`u128` round-to-nearest-ties-to-even arithmetic).
//! - Every emitted [`ObserverBeatReceipt`] binds `ProvenanceClass::Derived` (`PROV-002`),
//!   `ProviderRetentionClass::LocalInProcessNone`, `cost_micro_usd = 0`, zero token counts,
//!   and all-false [`ObserverPlaneLocks`].
//! - Open-vocabulary, safety, posture, intent, relational, and unsupported question variants
//!   abstain honestly with [`UNSUPPORTED_OPEN_VOCAB_REASON`] (`"unsupported_open_vocab_concept"`)
//!   and never fabricate probabilities; if `question.allow_abstain == false`, evaluation refuses
//!   fail-closed with [`ObserverTransportError::CapabilityUnsupported`].

use core::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::Arc;

use fss_codec_mjpeg::color::{RgbDecodeLimits, decode_rgb_v1};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeLimits};
use fss_core::semantic_observer::{
    BoundAnswer, BoundQuestion, BoundingBox2dPpm, MAX_OBSERVER_LINEAGE_FIELD_BYTES,
    OBSERVER_PPM_SCALE, ObserverAnswerValue, ObserverBeatReceipt, ObserverExecutionTier,
    ObserverLineage, ObserverPlaneLocks, ProviderRetentionClass, QuestionSpec,
    compute_observation_lag_ns,
};
use fss_core::{ContentDigest, DigestAlgorithm, KnowledgeState, ProvenanceClass, TimestampNs};

use crate::ingest::model_pool::ModelPoolError;
use crate::ingest::model_pool::receipt::ModelDetectionSummary;
use crate::ingest::model_pool::registry::{ResidentModelPool, VerifiedResidentModel};
use crate::ingest::rgb_inference::RgbRunLimits;
use crate::observer_net::{
    HARD_MAX_EGRESS_EDGE_PX, ObserverBeatRequest, ObserverTransportError, ProviderCapabilities,
    StatelessSemanticObserver,
};
use crate::{ExecBudget, KernelBackend, ReplayCx, ScalarExecCx};

/// Stable versioned driver identifier for the Tier-0 local pure-Rust `.fmpk` observer.
pub const LOCAL_FMPK_DRIVER_ID: &str = "local.fmpk.v1";

/// Machine-readable abstention reason emitted whenever a question falls outside the verified
/// detector's closed label vocabulary or supported output schema.
pub const UNSUPPORTED_OPEN_VOCAB_REASON: &str = "unsupported_open_vocab_concept";

/// Machine-readable abstention reason emitted when a detected integer count lies outside the
/// question contract's declared `[min_milli, max_milli]` range.
pub const COUNT_OUT_OF_RANGE_REASON: &str = "count_out_of_contract_range";

/// Stable provider identifier recorded in [`ObserverLineage`] for local resident `.fmpk` models.
pub const DEFAULT_LOCAL_FMPK_PROVIDER_ID: &str = "local-fmpk";

/// Default package import logical work budget matching `yolox_nano.fmpk`.
pub const DEFAULT_FMPK_IMPORT_WORK: u64 = 1 << 36;

/// Default detection post-processing work-unit budget matching `PackageDetectLimits`.
pub const DEFAULT_FMPK_DETECTION_WORK_UNITS: u64 = 2_000_000_000;

/// Maximum JPEG marker count admitted when decoding an already-redacted egress frame.
const MAX_REDACTED_JPEG_MARKERS: usize = 64;

/// Words indicating open-vocabulary safety, posture, activity, intent, or scene-state semantics
/// that a closed-vocabulary object detector must never silently collapse into class presence.
const OPEN_VOCAB_DISQUALIFIERS: &[&str] = &[
    "danger",
    "dangerous",
    "safe",
    "unsafe",
    "emergency",
    "threat",
    "harm",
    "hurt",
    "injured",
    "injury",
    "fall",
    "fallen",
    "falling",
    "floor",
    "ground",
    "lying",
    "collapsed",
    "unconscious",
    "weapon",
    "fighting",
    "fight",
    "suspicious",
    "intruder",
    "trespass",
    "trespassing",
    "steal",
    "stealing",
    "broken",
    "damage",
    "damaged",
    "smoke",
    "flood",
    "leak",
    "open",
    "closed",
    "latched",
    "unlocked",
    "locked",
    "wearing",
    "holding",
    "carrying",
    "running",
    "walking",
    "sitting",
    "standing",
    "sleeping",
    "angry",
    "distress",
    "afraid",
    "scared",
    "help",
    "why",
    "doing",
    "happening",
    "wrong",
    "unusual",
    "abnormal",
    "package",
    "delivery",
    "mail",
    "motion",
    "moving",
    "stopped",
    "parked",
    "abandoned",
    "tamper",
];

/// Conservative question prefixes introducing a single closed-vocabulary detector concept.
const SINGLE_CONCEPT_PREFIXES: &[&str] = &[
    "is there any ",
    "is there an ",
    "is there a ",
    "are there any ",
    "is any ",
    "is an ",
    "is a ",
    "how many ",
    "detect all ",
    "detect any ",
    "detect a ",
    "detect an ",
    "detect ",
    "locate all ",
    "locate any ",
    "locate a ",
    "locate an ",
    "locate ",
    "find all ",
    "find any ",
    "find a ",
    "find an ",
    "find ",
    "count all ",
    "count the ",
    "count ",
];

/// Conservative trailing framing clauses that do not alter single-concept presence/count meaning.
const SINGLE_CONCEPT_SUFFIXES: &[&str] = &[
    " in the camera view",
    " in the frame",
    " in the image",
    " in the scene",
    " in frame",
    " in view",
    " are visible",
    " are present",
    " are there",
    " is visible",
    " is present",
    " presence",
    " visible",
    " present",
];

/// Minimal closed-class presence/absence tokens permitted alongside the resolved detector label
/// inside `QuestionSpec::Noul` criteria when no explicit `config.concept_map` override applies.
const NOUL_PRESENCE_VOCAB: &[&str] = &[
    "a",
    "above",
    "absent",
    "an",
    "any",
    "appear",
    "appears",
    "are",
    "at",
    "camera",
    "confidence",
    "detected",
    "found",
    "frame",
    "image",
    "in",
    "is",
    "least",
    "more",
    "no",
    "none",
    "not",
    "one",
    "or",
    "present",
    "scene",
    "seen",
    "the",
    "there",
    "threshold",
    "view",
    "visible",
    "with",
    "zero",
];

/// Negation tokens permitted inside `QuestionSpec::Noul::false_criteria` but disallowed inside
/// `true_criteria`, preventing inverted absence criteria from mapping directly to `yes_ppm`.
const NOUL_NEGATION_TOKENS: &[&str] = &["absent", "no", "none", "not", "zero"];

/// Returns the declared [`ProviderCapabilities`] for [`LocalFmpkObserver`].
#[must_use]
pub const fn local_fmpk_default_capabilities() -> ProviderCapabilities {
    ProviderCapabilities {
        supports_noul: true,
        supports_choice: false,
        supports_score: false,
        supports_number: true,
        supports_box2d: true,
        supports_heatmap2d: false,
        supports_images: true,
        supports_number_with_assets: true,
        supports_streaming_ws: false,
        supports_binary_ws_frames: false,
        supports_reasoning_budget_ms: false,
        supports_disable_log_header: false,
        supports_token_logprobs: false,
        min_image_edge_px: 1,
        max_image_edge_px: HARD_MAX_EGRESS_EDGE_PX,
        max_images_per_request: 1,
    }
}

/// Returns conservative deterministic [`RgbRunLimits`] matching `PackageDetectLimits`.
#[must_use]
pub fn default_local_rgb_run_limits() -> RgbRunLimits {
    RgbRunLimits {
        decode: RgbDecodeLimits::default(),
        preprocess: ExecBudget::new(2_000_000_000, 256 * 1024 * 1024),
        execution: ExecBudget::new(8_000_000_000, 256 * 1024 * 1024),
        maximum_output_bytes: 16 * 1024 * 1024,
    }
}

/// Configuration binding a digest-pinned `.fmpk` RGB detector package into [`LocalFmpkObserver`].
#[derive(Clone, Debug)]
pub struct LocalFmpkObserverConfig {
    /// Independently pinned whole-archive SHA-256 digest of the `.fmpk` artifact.
    pub expected_package_digest: ContentDigest,
    /// Pure-Rust kernel execution backend selected within [`ResidentModelPool`].
    pub backend: KernelBackend,
    /// Optional explicit detector minimum confidence threshold override in PPM (`0..=1_000_000`).
    pub minimum_score_ppm: Option<u32>,
    /// Logical work budget granted while verifying and importing the `.fmpk` archive.
    pub import_work: u64,
    /// Deterministic preprocess, graph execution, and output byte ceilings per frame.
    pub rgb_run_limits: RgbRunLimits,
    /// Deterministic detection-head projection work-unit budget per frame.
    pub detection_work_units: u64,
    /// Model architecture family recorded in [`ObserverLineage`].
    pub model_family: String,
    /// Vision backbone family recorded in [`ObserverLineage`].
    pub backbone_family: String,
    /// Training dataset/checkpoint lineage recorded in [`ObserverLineage`].
    pub training_lineage: String,
    /// Immutable preprocessing pipeline identifier recorded in [`ObserverLineage`].
    pub preprocess_id: String,
    /// Approved SPDX license identifier recorded in [`ObserverLineage`].
    pub license_id: String,
    /// Non-laboratory SHA-256 digest of the pinned package license text.
    pub terms_digest: ContentDigest,
    /// Explicit `question_id -> package class label` bindings overriding phrase matching.
    pub concept_map: BTreeMap<String, String>,
    /// Optional explicit monotonic completion timestamp (defaults to `req.capture_monotonic_ns`
    /// yielding `observation_lag_ns == 0` for bit-identical deterministic replay).
    pub answered_monotonic_ns: Option<TimestampNs>,
}

impl LocalFmpkObserverConfig {
    /// Constructs default metadata for the committed `models/yolox-nano/yolox_nano.fmpk` package
    /// (`Apache-2.0`, COCO-80, `416x416`).
    #[must_use]
    pub fn for_yolox_nano(
        expected_package_digest: ContentDigest,
        terms_digest: ContentDigest,
    ) -> Self {
        Self {
            expected_package_digest,
            backend: KernelBackend::OptimizedCpuV1,
            minimum_score_ppm: None,
            import_work: DEFAULT_FMPK_IMPORT_WORK,
            rgb_run_limits: default_local_rgb_run_limits(),
            detection_work_units: DEFAULT_FMPK_DETECTION_WORK_UNITS,
            model_family: "yolox".to_owned(),
            backbone_family: "cspdarknet-nano".to_owned(),
            training_lineage: "coco80-onnx-0.1.1rc0".to_owned(),
            preprocess_id: "preproc:local-fmpk-416".to_owned(),
            license_id: "Apache-2.0".to_owned(),
            terms_digest,
            concept_map: BTreeMap::new(),
            answered_monotonic_ns: None,
        }
    }
}

/// Deterministic Tier-0 local semantic observer backed by a verified resident `.fmpk` RGB detector
/// inside [`ResidentModelPool`].
#[derive(Clone, Debug)]
pub struct LocalFmpkObserver {
    pool: Arc<ResidentModelPool>,
    model: Arc<VerifiedResidentModel>,
    labels: Vec<String>,
    labels_lower: Vec<String>,
    lineage: ObserverLineage,
    capabilities: ProviderCapabilities,
    rgb_run_limits: RgbRunLimits,
    detection_work_units: u64,
    concept_map: BTreeMap<String, String>,
    answered_monotonic_ns: Option<TimestampNs>,
}

impl LocalFmpkObserver {
    /// Verifies `package_bytes` against `config.expected_package_digest`, loads (or reuses) the
    /// immutable RGB detector model in `pool`, validates explicit `concept_map` targets against
    /// the package's frozen label vocabulary, and seals [`ObserverLineage`].
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] fail-closed on digest mismatch, invalid config/lineage,
    /// unknown `concept_map` target class, or model-pool failure.
    pub fn load(
        pool: Arc<ResidentModelPool>,
        package_bytes: &[u8],
        config: LocalFmpkObserverConfig,
        replay_cx: &ReplayCx,
        scalar_cx: &ScalarExecCx,
    ) -> Result<Self, ObserverTransportError> {
        if config.expected_package_digest.algorithm() != DigestAlgorithm::Sha256
            || config.expected_package_digest.is_laboratory()
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "local fmpk expected_package_digest must be a non-laboratory SHA-256 digest"
                    .to_owned(),
            });
        }
        if ContentDigest::sha256(package_bytes) != config.expected_package_digest {
            return Err(ObserverTransportError::ProtocolError {
                detail: "local fmpk archive bytes failed SHA-256 digest verification".to_owned(),
            });
        }

        let model = pool
            .load_or_get_rgb_detector(
                package_bytes,
                config.expected_package_digest,
                config.import_work,
                config.backend,
                config.minimum_score_ppm,
                replay_cx,
                scalar_cx,
            )
            .map_err(map_model_pool_error)?;
        Self::build_from_resident(pool, model, config, DEFAULT_LOCAL_FMPK_PROVIDER_ID)
    }

    /// Reuses an already verified RGB detector from the active perception pool without
    /// reparsing its archive, copying weights, or changing its detection contract.
    ///
    /// The package must be admitted for surveillance and commercial use, with pinned legal
    /// terms. Missing or unsupported metadata is refused rather than filled with model claims.
    pub fn from_verified_resident(
        pool: Arc<ResidentModelPool>,
        model: Arc<VerifiedResidentModel>,
        provider_id: &str,
    ) -> Result<Self, ObserverTransportError> {
        let resident = pool.inspect(model.key()).map_err(map_model_pool_error)?;
        if !Arc::ptr_eq(&resident, &model)
            || !model.is_rgb_detector()
            || model.key().package_digest.algorithm() != DigestAlgorithm::Sha256
            || model.key().package_digest.is_laboratory()
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "local observer requires the verified RGB model resident in this pool"
                    .to_owned(),
            });
        }
        let manifest = model.manifest();
        for profile in [
            fss_object::ModelUseProfile::SurveillanceMonitoring,
            fss_object::ModelUseProfile::CommercialProduction,
        ] {
            let mut policy = fss_object::ModelLicensePolicy::default_for_profile(profile);
            policy.set_require_text_digest(true);
            policy.check_manifest(manifest).map_err(|_| {
                ObserverTransportError::InvalidInput {
                    detail: "resident model license does not admit local observer deployment"
                        .to_owned(),
                }
            })?;
        }
        let terms_digest = manifest.license().text_digest().ok_or_else(|| {
            ObserverTransportError::InvalidInput {
                detail: "resident model license has no pinned terms digest".to_owned(),
            }
        })?;
        let config = LocalFmpkObserverConfig {
            expected_package_digest: model.key().package_digest,
            backend: model.backend(),
            minimum_score_ppm: None,
            import_work: 0,
            rgb_run_limits: default_local_rgb_run_limits(),
            detection_work_units: DEFAULT_FMPK_DETECTION_WORK_UNITS,
            model_family: "unspecified-by-package".to_owned(),
            backbone_family: "unspecified-by-package".to_owned(),
            training_lineage: "unspecified-by-package".to_owned(),
            preprocess_id: model.key().execution_profile_digest.to_string(),
            license_id: manifest.license().spdx_or_identity().to_owned(),
            terms_digest,
            concept_map: BTreeMap::new(),
            answered_monotonic_ns: None,
        };
        Self::build_from_resident(pool, model, config, provider_id)
    }

    fn build_from_resident(
        pool: Arc<ResidentModelPool>,
        model: Arc<VerifiedResidentModel>,
        config: LocalFmpkObserverConfig,
        provider_id: &str,
    ) -> Result<Self, ObserverTransportError> {
        let contract =
            model
                .rgb_detection_contract()
                .ok_or_else(|| ObserverTransportError::InvalidInput {
                    detail: "resident fmpk model lacks an RGB detection contract".to_owned(),
                })?;
        let labels = contract.spec().labels.clone();
        let labels_lower: Vec<String> = labels.iter().map(|s| s.to_ascii_lowercase()).collect();

        let mut canonical_map = BTreeMap::new();
        for (qid, target) in config.concept_map {
            let needle = target.trim().to_ascii_lowercase();
            let Some(pos) = labels_lower.iter().position(|lbl| lbl == &needle) else {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "local fmpk concept_map references class absent from package vocabulary"
                        .to_owned(),
                });
            };
            let _ = canonical_map.insert(qid, labels[pos].clone());
        }

        let key = model.key();
        let digest_str = key.package_digest.to_string();
        let pinned_resolved = format!("{}@{}", key.model_id, digest_str);
        let resolved_model = if pinned_resolved.len() <= MAX_OBSERVER_LINEAGE_FIELD_BYTES {
            pinned_resolved
        } else {
            digest_str
        };
        let requested_model = if key.model_generation.len() <= MAX_OBSERVER_LINEAGE_FIELD_BYTES {
            key.model_generation.clone()
        } else {
            key.model_id.clone()
        };
        let lineage = ObserverLineage {
            tier: ObserverExecutionTier::LocalPureRustFmpk,
            provider_id: provider_id.to_owned(),
            requested_model,
            resolved_model,
            model_family: config.model_family,
            backbone_family: config.backbone_family,
            training_lineage: config.training_lineage,
            preprocess_id: config.preprocess_id,
            license_id: config.license_id,
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: config.terms_digest,
            unpinned_lab_alias: false,
        };
        lineage.validate()?;

        Ok(Self {
            pool,
            model,
            labels,
            labels_lower,
            lineage,
            capabilities: local_fmpk_default_capabilities(),
            rgb_run_limits: config.rgb_run_limits,
            detection_work_units: config.detection_work_units,
            concept_map: canonical_map,
            answered_monotonic_ns: config.answered_monotonic_ns,
        })
    }

    /// Returns the immutable validated [`ObserverLineage`] pinned to the loaded `.fmpk` archive.
    #[must_use]
    pub const fn lineage(&self) -> &ObserverLineage {
        &self.lineage
    }

    /// Borrows the frozen closed-vocabulary class labels embedded in the loaded `.fmpk` contract.
    #[must_use]
    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// Borrows the verified resident model handle pinned in [`ResidentModelPool`].
    #[must_use]
    pub fn resident_model(&self) -> &VerifiedResidentModel {
        &self.model
    }

    /// Borrows the backing [`ResidentModelPool`].
    #[must_use]
    pub fn pool(&self) -> &ResidentModelPool {
        &self.pool
    }

    fn resolve_target_label(&self, question: &BoundQuestion) -> Option<&str> {
        if let Some(mapped) = self.concept_map.get(&question.question_id) {
            return Some(mapped.as_str());
        }
        let instructions = question_instructions(&question.spec);
        if contains_non_ascii_alphanumeric(instructions) {
            return None;
        }
        let normalized = normalize_ascii_words(instructions);
        if contains_open_vocab_disqualifier(&normalized) {
            return None;
        }
        let label = self.match_instruction_template(&normalized)?;
        if let QuestionSpec::Noul {
            true_criteria,
            false_criteria,
            ..
        } = &question.spec
            && !(self.is_valid_noul_criterion(true_criteria, label, true)
                && self.is_valid_noul_criterion(false_criteria, label, false))
        {
            return None;
        }
        Some(label)
    }

    fn is_valid_noul_criterion(
        &self,
        text: &str,
        resolved_label: &str,
        is_true_criteria: bool,
    ) -> bool {
        if text.trim().is_empty() {
            return true;
        }
        if contains_non_ascii_alphanumeric(text) {
            return false;
        }
        let normalized = normalize_ascii_words(text);
        if contains_open_vocab_disqualifier(&normalized) {
            return false;
        }
        let words: Vec<&str> = normalized.split_whitespace().collect();
        if words.is_empty() {
            return false;
        }
        let label_norm = normalize_ascii_words(resolved_label);
        let label_word_len = label_norm.split_whitespace().count();
        if label_word_len == 0 {
            return false;
        }
        let mut idx = 0_usize;
        let mut saw_label = false;
        while idx < words.len() {
            if words.len().saturating_sub(idx) >= label_word_len {
                let end = idx + label_word_len;
                let matched = if label_word_len == 1 {
                    self.lookup_single_label(words[idx])
                } else {
                    let candidate = words[idx..end].join(" ");
                    self.lookup_single_label(&candidate)
                };
                if matched.is_some_and(|m| m.eq_ignore_ascii_case(resolved_label)) {
                    saw_label = true;
                    idx = end;
                    continue;
                }
            }
            let word = words[idx];
            if is_true_criteria && NOUL_NEGATION_TOKENS.contains(&word) {
                return false;
            }
            if !NOUL_PRESENCE_VOCAB.contains(&word) {
                return false;
            }
            idx += 1;
        }
        !is_true_criteria || saw_label
    }

    fn match_instruction_template(&self, normalized: &str) -> Option<&str> {
        let mut core = normalized;
        for prefix in SINGLE_CONCEPT_PREFIXES {
            if let Some(rest) = core.strip_prefix(prefix) {
                core = rest.trim();
                break;
            }
        }
        loop {
            let mut stripped = false;
            for suffix in SINGLE_CONCEPT_SUFFIXES {
                if let Some(rest) = core.strip_suffix(suffix) {
                    core = rest.trim();
                    stripped = true;
                    break;
                }
            }
            if !stripped {
                break;
            }
        }
        self.lookup_single_label(core)
    }

    fn lookup_single_label(&self, candidate: &str) -> Option<&str> {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            return None;
        }
        let alias = match trimmed {
            "people" | "persons" => "person",
            "busses" => "bus",
            "knives" => "knife",
            "mice" => "mouse",
            "skis" => "skis",
            other => other,
        };
        if let Some(idx) = self.labels_lower.iter().position(|lbl| lbl == alias) {
            return Some(self.labels[idx].as_str());
        }
        let singular_candidates = [alias.strip_suffix("es"), alias.strip_suffix('s')];
        let mut matched_idx: Option<usize> = None;
        for stem in singular_candidates.into_iter().flatten() {
            if stem.len() < 2 {
                continue;
            }
            if let Some(idx) = self.labels_lower.iter().position(|lbl| lbl == stem) {
                if matched_idx.is_some_and(|prev| prev != idx) {
                    return None;
                }
                matched_idx = Some(idx);
            }
        }
        matched_idx.map(|idx| self.labels[idx].as_str())
    }
}

impl StatelessSemanticObserver for LocalFmpkObserver {
    fn driver_id(&self) -> &str {
        LOCAL_FMPK_DRIVER_ID
    }

    fn capabilities(&self) -> &ProviderCapabilities {
        &self.capabilities
    }

    fn evaluate(
        &mut self,
        req: &ObserverBeatRequest,
        cancel: &dyn Fn() -> bool,
    ) -> Result<ObserverBeatReceipt, ObserverTransportError> {
        check_cancelled(cancel, "before request validation")?;
        req.validate()?;
        if req.frames.len() != 1 {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: "local.fmpk.v1 requires exactly 1 redacted egress frame per request"
                    .to_owned(),
            });
        }
        if req.reasoning_budget_ms.is_some() {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: "local.fmpk.v1 does not support reasoning_budget_ms".to_owned(),
            });
        }
        let frame = &req.frames[0];
        let max_edge = frame.width().max(frame.height());
        if frame.width() == 0 || frame.height() == 0 || max_edge > HARD_MAX_EGRESS_EDGE_PX {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: "redacted frame dimensions outside local.fmpk.v1 edge bounds".to_owned(),
            });
        }

        check_cancelled(cancel, "before redacted JPEG decode")?;
        let jpeg_bytes = frame.encoded_jpeg_bytes();
        let pixel_count = (frame.width() as usize)
            .checked_mul(frame.height() as usize)
            .ok_or_else(|| ObserverTransportError::InvalidInput {
                detail: "redacted frame pixel count overflow".to_owned(),
            })?;
        let decode_limits = RgbDecodeLimits {
            frame: DecodeLimits {
                maximum_bytes: jpeg_bytes.len().max(1),
                maximum_dimension: HARD_MAX_EGRESS_EDGE_PX,
                maximum_pixels: pixel_count.max(1),
                maximum_markers: MAX_REDACTED_JPEG_MARKERS,
            },
            maximum_output_bytes: pixel_count.saturating_mul(3).max(3),
        };
        let mut decode_budget = DecodeBudget::new(decode_limits.baseline_rgb_work_bound());
        let interp = if frame.receipt().grayscale_only {
            ComponentInterpretation::Grayscale
        } else {
            ComponentInterpretation::YCbCr
        };
        let decoded = decode_rgb_v1(
            jpeg_bytes,
            frame.receipt().egress_payload_digest.bytes(),
            interp,
            decode_limits,
            &mut decode_budget,
        )
        .map_err(|_| ObserverTransportError::ProtocolError {
            detail: "failed to decode redacted egress JPEG for local.fmpk.v1".to_owned(),
        })?;
        let dims = decoded.dimensions();
        if dims != [frame.width(), frame.height()] {
            return Err(ObserverTransportError::ProtocolError {
                detail: "decoded JPEG dimensions mismatch redacted frame receipt".to_owned(),
            });
        }

        check_cancelled(cancel, "before resident model inference")?;
        let scalar_cx = ScalarExecCx::new();
        let output = self
            .model
            .infer_rgb_detector(
                decoded.pixels(),
                dims,
                frame.receipt().egress_payload_digest,
                &req.sensor_id,
                req.capture,
                self.rgb_run_limits,
                self.detection_work_units,
                &scalar_cx,
            )
            .map_err(map_model_pool_error)?;
        scalar_cx.drain_and_finalize();
        self.pool.record_inference();
        check_cancelled(cancel, "after resident model inference")?;

        let scored = normalize_detections(&output.detections, dims[0], dims[1])?;
        let mut answers = Vec::with_capacity(req.question_contract.questions.len());
        let mut any_answered = false;
        for question in &req.question_contract.questions {
            let value = answer_question(question, self.resolve_target_label(question), &scored)?;
            if !matches!(value, ObserverAnswerValue::Abstained { .. }) {
                any_answered = true;
            }
            answers.push(BoundAnswer {
                question_id: question.question_id.clone(),
                value,
            });
        }

        let answered_monotonic_ns = self
            .answered_monotonic_ns
            .unwrap_or(req.capture_monotonic_ns);
        let observation_lag_ns =
            compute_observation_lag_ns(req.capture_monotonic_ns, answered_monotonic_ns).map_err(
                |_| ObserverTransportError::InvalidInput {
                    detail: "answered_monotonic_ns precedes capture_monotonic_ns".to_owned(),
                },
            )?;
        let knowledge_state = if any_answered {
            KnowledgeState::Estimated
        } else {
            KnowledgeState::Unknown
        };
        let r = frame.receipt();
        let receipt = ObserverBeatReceipt {
            session_id: req.session_id.clone(),
            memory_epoch: req.memory_epoch,
            question_epoch: req.question_epoch,
            beat_seq: req.beat_seq,
            sensor_id: req.sensor_id.clone(),
            frame_anchor_start: req.beat_seq,
            frame_anchor_end: req.beat_seq,
            source_frame_digest: r.source_frame_digest,
            redaction_receipt_digest: r.receipt_digest(),
            mask_binding_digest: r.mask_binding_digest,
            egress_extra_mask_digest: r.egress_extra_mask_digest,
            osd_ignore_digest: r.osd_ignore_digest,
            question_contract_digest: req.question_contract.contract_digest(),
            lineage: self.lineage.clone(),
            provenance: ProvenanceClass::Derived,
            knowledge_state,
            stateful_memory_active: false,
            frames_in_memory_epoch: 1,
            capture: req.capture,
            clock_basis: req.clock_basis,
            source_media_pts_ns: req.source_media_pts_ns,
            capture_monotonic_ns: req.capture_monotonic_ns,
            answered_monotonic_ns,
            observation_lag_ns,
            reasoning_budget_ms: None,
            provider_latency_ms: None,
            provider_log_id: None,
            provider_logging_opt_out_requested: false,
            provider_cache_opt_out_requested: false,
            provider_retention_contract: ProviderRetentionClass::LocalInProcessNone,
            cost_micro_usd: 0,
            input_tokens: 0,
            output_tokens: 0,
            reasoning_tokens: None,
            answers,
            transcript_capsule_digest: None,
            plane_locks: ObserverPlaneLocks::all_locked(),
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

struct NormalizedDetection {
    label: String,
    score_ppm: u32,
    box_ppm: Option<BoundingBox2dPpm>,
}

fn normalize_detections(
    detections: &[ModelDetectionSummary],
    width: u32,
    height: u32,
) -> Result<Vec<NormalizedDetection>, ObserverTransportError> {
    let max_x = u128::from(width).saturating_mul(256);
    let max_y = u128::from(height).saturating_mul(256);
    let mut out = Vec::with_capacity(detections.len());
    for det in detections {
        let score_ppm = f32_prob_bits_to_ppm(det.score_bits)?;
        let box_ppm = bounds_subpx_to_ppm(det.bounds, max_x, max_y, score_ppm, &det.label);
        out.push(NormalizedDetection {
            label: det.label.clone(),
            score_ppm,
            box_ppm,
        });
    }
    Ok(out)
}

fn answer_question(
    question: &BoundQuestion,
    target_label: Option<&str>,
    detections: &[NormalizedDetection],
) -> Result<ObserverAnswerValue, ObserverTransportError> {
    let Some(label) = target_label else {
        return abstain_or_refuse(
            question,
            UNSUPPORTED_OPEN_VOCAB_REASON,
            "open-vocabulary question unsupported by local closed-class .fmpk detector",
        );
    };
    let matched: Vec<&NormalizedDetection> = detections
        .iter()
        .filter(|det| det.label.eq_ignore_ascii_case(label))
        .collect();
    match &question.spec {
        QuestionSpec::Noul { .. } => {
            let yes_ppm = matched.iter().map(|d| d.score_ppm).max().unwrap_or(0);
            let no_ppm = OBSERVER_PPM_SCALE.saturating_sub(yes_ppm);
            Ok(ObserverAnswerValue::Noul { yes_ppm, no_ppm })
        }
        QuestionSpec::Number {
            min_milli,
            max_milli,
            ..
        } => {
            let count = i64::try_from(matched.len()).map_err(|_| {
                ObserverTransportError::ProtocolError {
                    detail: "matched detection count exceeds i64 range".to_owned(),
                }
            })?;
            let value_milli = count.checked_mul(1_000).ok_or_else(|| {
                ObserverTransportError::ProtocolError {
                    detail: "matched detection count_milli overflow".to_owned(),
                }
            })?;
            if value_milli < *min_milli || value_milli > *max_milli {
                return abstain_or_refuse(
                    question,
                    COUNT_OUT_OF_RANGE_REASON,
                    "detected class count falls outside question contract min_milli..=max_milli",
                );
            }
            Ok(ObserverAnswerValue::number(
                Some(value_milli),
                count.to_string(),
                None,
            )?)
        }
        QuestionSpec::Box2d { max_boxes, .. } => {
            let mut boxes: Vec<BoundingBox2dPpm> =
                matched.iter().filter_map(|d| d.box_ppm.clone()).collect();
            boxes.sort_by_key(|b| {
                (
                    Reverse(b.confidence_ppm.unwrap_or(0)),
                    b.left_ppm,
                    b.top_ppm,
                    b.right_ppm,
                    b.bottom_ppm,
                )
            });
            boxes.truncate(usize::from(*max_boxes));
            Ok(ObserverAnswerValue::Boxes2d { boxes })
        }
        QuestionSpec::Choice { .. }
        | QuestionSpec::Score { .. }
        | QuestionSpec::Heatmap2d { .. } => abstain_or_refuse(
            question,
            UNSUPPORTED_OPEN_VOCAB_REASON,
            "question output schema unsupported by local.fmpk.v1 object detector",
        ),
    }
}

fn abstain_or_refuse(
    question: &BoundQuestion,
    reason_code: &'static str,
    detail: &'static str,
) -> Result<ObserverAnswerValue, ObserverTransportError> {
    if question.allow_abstain {
        Ok(ObserverAnswerValue::Abstained {
            reason_code: reason_code.to_owned(),
        })
    } else {
        Err(ObserverTransportError::CapabilityUnsupported {
            detail: detail.to_owned(),
        })
    }
}

/// Converts an IEEE-754 binary32 probability bit pattern in `[0.0, 1.0]` to exact integer PPM
/// (`0..=1_000_000`) via round-to-nearest-ties-to-even using pure integer arithmetic.
///
/// Rejects `NaN`, infinities, strictly negative values, and values strictly greater than `1.0`.
///
/// # Errors
/// Returns [`ObserverTransportError::ProtocolError`] for non-finite or out-of-range bit patterns.
pub fn f32_prob_bits_to_ppm(bits: u32) -> Result<u32, ObserverTransportError> {
    let sign = bits >> 31;
    let exp_bits = (bits >> 23) & 0xff;
    let frac = bits & 0x007f_ffff;
    if exp_bits == 0xff {
        return Err(ObserverTransportError::ProtocolError {
            detail: "resident detector produced non-finite score bits".to_owned(),
        });
    }
    if exp_bits == 0 && frac == 0 {
        return Ok(0);
    }
    if sign != 0 || exp_bits > 127 || (exp_bits == 127 && frac != 0) {
        return Err(ObserverTransportError::ProtocolError {
            detail: "resident detector produced score outside [0, 1]".to_owned(),
        });
    }
    if exp_bits == 127 {
        return Ok(OBSERVER_PPM_SCALE);
    }
    if exp_bits == 0 {
        return Ok(0);
    }
    let shift = 150_u32.saturating_sub(exp_bits);
    if shift > 100 {
        return Ok(0);
    }
    let mantissa = u128::from(0x0080_0000_u32 | frac);
    let num = mantissa.saturating_mul(u128::from(OBSERVER_PPM_SCALE));
    let mask = (1_u128 << shift) - 1;
    let half = 1_u128 << (shift - 1);
    let q = num >> shift;
    let rem = num & mask;
    let rounded = if rem > half || (rem == half && (q & 1) == 1) {
        q.saturating_add(1)
    } else {
        q
    };
    Ok(u32::try_from(rounded)
        .unwrap_or(OBSERVER_PPM_SCALE)
        .min(OBSERVER_PPM_SCALE))
}

fn bounds_subpx_to_ppm(
    bounds: [u32; 4],
    max_x: u128,
    max_y: u128,
    score_ppm: u32,
    label: &str,
) -> Option<BoundingBox2dPpm> {
    if max_x == 0 || max_y == 0 {
        return None;
    }
    let scale = u128::from(OBSERVER_PPM_SCALE);
    let left_ppm = div_round_ties_even_ppm(u128::from(bounds[0]).min(max_x) * scale, max_x);
    let top_ppm = div_round_ties_even_ppm(u128::from(bounds[1]).min(max_y) * scale, max_y);
    let right_ppm = div_round_ties_even_ppm(u128::from(bounds[2]).min(max_x) * scale, max_x);
    let bottom_ppm = div_round_ties_even_ppm(u128::from(bounds[3]).min(max_y) * scale, max_y);
    if left_ppm >= right_ppm || top_ppm >= bottom_ppm {
        return None;
    }
    let candidate = BoundingBox2dPpm {
        left_ppm,
        top_ppm,
        right_ppm,
        bottom_ppm,
        confidence_ppm: Some(score_ppm),
        label: Some(label.to_owned()),
    };
    candidate.validate().ok().map(|()| candidate)
}

fn div_round_ties_even_ppm(num: u128, den: u128) -> u32 {
    let q = num / den;
    let r = num % den;
    let twice_r = r.saturating_mul(2);
    let rounded = if twice_r > den || (twice_r == den && (q & 1) == 1) {
        q.saturating_add(1)
    } else {
        q
    };
    u32::try_from(rounded)
        .unwrap_or(OBSERVER_PPM_SCALE)
        .min(OBSERVER_PPM_SCALE)
}

fn question_instructions(spec: &QuestionSpec) -> &str {
    match spec {
        QuestionSpec::Noul { instructions, .. }
        | QuestionSpec::Choice { instructions, .. }
        | QuestionSpec::Score { instructions, .. }
        | QuestionSpec::Number { instructions, .. }
        | QuestionSpec::Box2d { instructions, .. }
        | QuestionSpec::Heatmap2d { instructions, .. } => instructions.as_str(),
    }
}

fn contains_non_ascii_alphanumeric(text: &str) -> bool {
    text.chars().any(|ch| !ch.is_ascii() && ch.is_alphanumeric())
}

fn normalize_ascii_words(text: &str) -> String {
    let mut out = String::new();
    let mut prev_space = true;
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    if out.ends_with(' ') {
        let _ = out.pop();
    }
    out
}

fn contains_open_vocab_disqualifier(normalized: &str) -> bool {
    let words: Vec<&str> = normalized.split_whitespace().collect();
    for (idx, &word) in words.iter().enumerate() {
        if word == "how" && words.get(idx + 1).copied() != Some("many") {
            return true;
        }
        if word == "fire" && words.get(idx + 1).copied() != Some("hydrant") {
            return true;
        }
        if OPEN_VOCAB_DISQUALIFIERS.contains(&word) {
            return true;
        }
    }
    false
}

fn check_cancelled(
    cancel: &dyn Fn() -> bool,
    stage: &'static str,
) -> Result<(), ObserverTransportError> {
    if cancel() {
        return Err(ObserverTransportError::Cancelled {
            detail: format!("local.fmpk.v1 evaluation cancelled {stage}"),
        });
    }
    Ok(())
}

fn map_model_pool_error(err: ModelPoolError) -> ObserverTransportError {
    match err {
        ModelPoolError::Cancelled => ObserverTransportError::Cancelled {
            detail: "local.fmpk.v1 cancelled inside resident model pool".to_owned(),
        },
        ModelPoolError::DigestMismatch => ObserverTransportError::ProtocolError {
            detail: "local.fmpk.v1 package digest mismatch".to_owned(),
        },
        ModelPoolError::InvalidConfig(msg) | ModelPoolError::InvalidInput(msg) => {
            ObserverTransportError::InvalidInput {
                detail: msg.to_owned(),
            }
        }
        other => ObserverTransportError::ProtocolError {
            detail: format!("local.fmpk.v1 resident model pool error: {other}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    use fss_core::semantic_observer::{
        HeightProjectionModel, HypothesisTargetProjection, QuestionContract, TemporalSupportClass,
    };
    use fss_core::{BudgetVector, CaptureInterval, ClockBasis, OperationId, SensorId};

    use crate::ingest::privacy_mask::{MaskBinding, PrivacyMaskPolicy, RetainedMaskPolicy};
    use crate::observer_net::{
        EgressCoverageGate, EgressFirewallPolicy, EgressMediaGate, RedactedEgressFrame,
    };

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const YOLOX_NANO_SHA256: &str =
        "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74";
    const YOLOX_LICENSE_SHA256: &str =
        "sha256:577c03d505ec80f667ebf68ebd0cc4f6825c817ca1088ee348c48aaabd51bd92";

    fn test_replay_cx() -> TestResult<ReplayCx> {
        let authority =
            fss_core::region::ContextAuthority::new_root(fss_core::region::RootAuthoritySpec {
            trace_id: "trace:local-fmpk-unit".to_owned(),
            operation_id: OperationId::parse("op:local-fmpk-unit")?,
            principal: "principal:local-fmpk-unit".to_owned(),
            capabilities: vec!["ADP-REPLAY-001".to_owned()],
            deadline: None,
            priority: 1,
            budgets: BudgetVector::builder()
                .bytes(64 * 1024 * 1024)
                .model_calls(1024)
                .build()?,
            privacy_scope: "privacy:test".to_owned(),
            retention_scope: "retention:test".to_owned(),
            anchor_universe: ContentDigest::sha256(b"local-fmpk-unit-universe"),
            generation: 1,
        })?;
        Ok(ReplayCx::from_context_authority(
            &authority,
            std::env::temp_dir(),
        )?)
    }

    fn load_real_yolox_observer_with_concept_map(
        concept_map: BTreeMap<String, String>,
    ) -> TestResult<LocalFmpkObserver> {
        let pkg_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../models/yolox-nano/yolox_nano.fmpk");
        let pkg_bytes = std::fs::read(&pkg_path)?;
        let replay_cx = test_replay_cx()?;
        let scalar_cx = ScalarExecCx::new();
        let pool = Arc::new(ResidentModelPool::default_bounded());
        let mut cfg = LocalFmpkObserverConfig::for_yolox_nano(
            ContentDigest::parse(YOLOX_NANO_SHA256)?,
            ContentDigest::parse(YOLOX_LICENSE_SHA256)?,
        );
        cfg.concept_map = concept_map;
        let observer = LocalFmpkObserver::load(pool, &pkg_bytes, cfg, &replay_cx, &scalar_cx)?;
        scalar_cx.drain_and_finalize();
        Ok(observer)
    }

    fn load_real_yolox_observer() -> TestResult<LocalFmpkObserver> {
        load_real_yolox_observer_with_concept_map(BTreeMap::new())
    }

    fn noul_question(
        question_id: &str,
        instructions: &str,
        true_criteria: &str,
        false_criteria: &str,
    ) -> BoundQuestion {
        BoundQuestion {
            question_id: question_id.to_owned(),
            spec: QuestionSpec::Noul {
                instructions: instructions.to_owned(),
                true_criteria: true_criteria.to_owned(),
                false_criteria: false_criteria.to_owned(),
            },
            temporal_support: TemporalSupportClass::SingleFrameObservable,
            target_projection: HypothesisTargetProjection::NoulYes,
            height_model: HeightProjectionModel::GroundContactSurface,
            supports_world: None,
            falsifier_hint: None,
            allow_abstain: true,
            calibration_key: None,
        }
    }

    fn sample_redacted_frame(sensor: &SensorId) -> TestResult<RedactedEgressFrame> {
        let (w, h) = (64_u32, 64_u32);
        let mut rgb = vec![0_u8; (w as usize) * (h as usize) * 3];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) as usize) * 3;
                rgb[idx] = (x.wrapping_mul(3) & 0xff) as u8;
                rgb[idx + 1] = (y.wrapping_mul(4) & 0xff) as u8;
                rgb[idx + 2] = 96;
            }
        }
        let src_digest = ContentDigest::sha256(&rgb);
        let mask_policy = PrivacyMaskPolicy::new(sensor.clone(), [w, h], &[[0, 0, 16, 16]])?;
        let mask_digest = mask_policy.digest();
        let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            policy: mask_policy,
            digest: mask_digest,
            generation: 1,
        }));
        Ok(EgressMediaGate::prepare(
            sensor.clone(),
            &rgb,
            w,
            h,
            src_digest,
            EgressCoverageGate::PrivacyMasked,
            &binding,
            1,
            &EgressFirewallPolicy::default(),
        )?)
    }

    fn make_request(
        sensor: SensorId,
        frame: RedactedEgressFrame,
        contract: QuestionContract,
    ) -> TestResult<ObserverBeatRequest> {
        Ok(ObserverBeatRequest {
            sensor_id: sensor,
            question_contract: contract,
            frames: vec![frame],
            structured_state_json: None,
            capture: CaptureInterval::new(TimestampNs(1_000), TimestampNs(2_000))?,
            clock_basis: ClockBasis::HostMonotonic,
            source_media_pts_ns: None,
            capture_monotonic_ns: TimestampNs(2_000),
            reasoning_mode: None,
            reasoning_budget_ms: None,
            session_id: "local:sess-001".to_owned(),
            memory_epoch: 1,
            question_epoch: 1,
            beat_seq: 1,
        })
    }

    #[test]
    fn f32_prob_bits_to_ppm_matches_ieee754_ties_to_even_and_rejects_invalid() -> TestResult {
        assert_eq!(f32_prob_bits_to_ppm(0x0000_0000)?, 0);
        assert_eq!(f32_prob_bits_to_ppm(0x8000_0000)?, 0);
        assert_eq!(f32_prob_bits_to_ppm(0x0000_0001)?, 0);
        assert_eq!(f32_prob_bits_to_ppm(0x3e80_0000)?, 250_000);
        assert_eq!(f32_prob_bits_to_ppm(0x3f00_0000)?, 500_000);
        assert_eq!(f32_prob_bits_to_ppm(0x3f7f_ffff)?, 1_000_000);
        assert_eq!(f32_prob_bits_to_ppm(0x3f80_0000)?, 1_000_000);
        assert!(f32_prob_bits_to_ppm(0xbf00_0000).is_err());
        assert!(f32_prob_bits_to_ppm(0x3fc0_0000).is_err());
        assert!(f32_prob_bits_to_ppm(0x7f80_0000).is_err());
        assert!(f32_prob_bits_to_ppm(0x7fc0_0000).is_err());
        Ok(())
    }

    #[test]
    fn real_yolox_nano_is_bit_deterministic_and_abstains_on_open_vocab() -> TestResult {
        let mut observer = load_real_yolox_observer()?;
        assert_eq!(observer.driver_id(), LOCAL_FMPK_DRIVER_ID);
        assert_eq!(observer.labels().len(), 80);
        assert!(observer.lineage().resolved_model.contains("5b6568750faa"));

        let sensor = SensorId::parse("sensor:front-door")?;
        let frame = sample_redacted_frame(&sensor)?;
        let coco_contract = QuestionContract {
            contract_id: "qc:local-person:v1".to_owned(),
            version: 1,
            questions: vec![
                BoundQuestion {
                    question_id: "q_person_present".to_owned(),
                    spec: QuestionSpec::Noul {
                        instructions: "Is there a person visible?".to_owned(),
                        true_criteria: "A person appears in frame.".to_owned(),
                        false_criteria: "No person appears in frame.".to_owned(),
                    },
                    temporal_support: TemporalSupportClass::SingleFrameObservable,
                    target_projection: HypothesisTargetProjection::NoulYes,
                    height_model: HeightProjectionModel::GroundContactSurface,
                    supports_world: None,
                    falsifier_hint: None,
                    allow_abstain: true,
                    calibration_key: None,
                },
                BoundQuestion {
                    question_id: "q_person_count".to_owned(),
                    spec: QuestionSpec::Number {
                        instructions: "How many people are visible?".to_owned(),
                        unit: "count".to_owned(),
                        min_milli: 0,
                        max_milli: 100_000,
                    },
                    temporal_support: TemporalSupportClass::SingleFrameObservable,
                    target_projection: HypothesisTargetProjection::NonNumericAdvisoryOnly,
                    height_model: HeightProjectionModel::GroundContactSurface,
                    supports_world: None,
                    falsifier_hint: None,
                    allow_abstain: true,
                    calibration_key: None,
                },
                BoundQuestion {
                    question_id: "q_person_boxes".to_owned(),
                    spec: QuestionSpec::Box2d {
                        instructions: "Locate all people in the frame.".to_owned(),
                        max_boxes: 4,
                    },
                    temporal_support: TemporalSupportClass::SingleFrameObservable,
                    target_projection: HypothesisTargetProjection::NonNumericAdvisoryOnly,
                    height_model: HeightProjectionModel::GroundContactSurface,
                    supports_world: None,
                    falsifier_hint: None,
                    allow_abstain: true,
                    calibration_key: None,
                },
            ],
        };
        let req = make_request(sensor.clone(), frame.clone(), coco_contract)?;
        let r1 = observer.evaluate(&req, &|| false)?;
        let r2 = observer.evaluate(&req, &|| false)?;
        assert_eq!(r1.receipt_digest(), r2.receipt_digest());
        assert_eq!(r1.provenance, ProvenanceClass::Derived);
        assert_eq!(r1.cost_micro_usd, 0);
        assert_eq!(r1.input_tokens, 0);
        assert_eq!(r1.output_tokens, 0);
        assert_eq!(r1.reasoning_tokens, None);
        assert_eq!(
            r1.provider_retention_contract,
            ProviderRetentionClass::LocalInProcessNone
        );
        assert!(r1.plane_locks.validate().is_ok());
        assert!(matches!(r1.answers[0].value, ObserverAnswerValue::Noul { .. }));
        assert!(matches!(
            r1.answers[1].value,
            ObserverAnswerValue::Number { tainted: false, .. }
        ));
        assert!(matches!(
            r1.answers[2].value,
            ObserverAnswerValue::Boxes2d { .. }
        ));

        let open_question = |allow_abstain: bool| QuestionContract {
            contract_id: "qc:open-danger:v1".to_owned(),
            version: 1,
            questions: vec![BoundQuestion {
                question_id: "q_danger".to_owned(),
                spec: QuestionSpec::Noul {
                    instructions: "Is anyone in danger?".to_owned(),
                    true_criteria: "An immediate hazard is occurring.".to_owned(),
                    false_criteria: "Scene appears ordinary.".to_owned(),
                },
                temporal_support: TemporalSupportClass::SingleFrameObservable,
                target_projection: HypothesisTargetProjection::NoulYes,
                height_model: HeightProjectionModel::GroundContactSurface,
                supports_world: None,
                falsifier_hint: None,
                allow_abstain,
                calibration_key: None,
            }],
        };

        let abstain_req = make_request(sensor.clone(), frame.clone(), open_question(true))?;
        let abstain_receipt = observer.evaluate(&abstain_req, &|| false)?;
        assert_eq!(abstain_receipt.knowledge_state, KnowledgeState::Unknown);
        assert_eq!(
            abstain_receipt.answers[0].value,
            ObserverAnswerValue::Abstained {
                reason_code: UNSUPPORTED_OPEN_VOCAB_REASON.to_owned(),
            }
        );

        let strict_req = make_request(sensor, frame, open_question(false))?;
        assert!(matches!(
            observer.evaluate(&strict_req, &|| false),
            Err(ObserverTransportError::CapabilityUnsupported { .. })
        ));
        Ok(())
    }

    #[test]
    fn open_vocab_prompts_criteria_and_non_ascii_abstain_unless_concept_mapped() -> TestResult {
        let concept_map = BTreeMap::from([("q_custom_entryway".to_owned(), "person".to_owned())]);
        let mut observer = load_real_yolox_observer_with_concept_map(concept_map)?;
        let sensor = SensorId::parse("sensor:front-door")?;
        let frame = sample_redacted_frame(&sensor)?;
        let expected_abstain = ObserverAnswerValue::Abstained {
            reason_code: UNSUPPORTED_OPEN_VOCAB_REASON.to_owned(),
        };

        let open_cases = [
            (
                "qc:open-armed:v1",
                "q_person",
                "Is a person armed with a gun?",
                "A person appears in frame.",
                "No person appears in frame.",
            ),
            (
                "qc:open-fence:v1",
                "q_person",
                "Is a person climbing over the fence?",
                "A person appears in frame.",
                "No person appears in frame.",
            ),
            (
                "qc:open-entryway:v1",
                "q_person",
                "Is a person visible near the entryway?",
                "A person appears in frame.",
                "No person appears in frame.",
            ),
            (
                "qc:open-criteria:v1",
                "q_person_present",
                "Is there a person visible?",
                "A person is armed or collapsed on the floor.",
                "No person appears in frame.",
            ),
        ];
        for (contract_id, qid, instructions, true_criteria, false_criteria) in open_cases {
            let q = noul_question(qid, instructions, true_criteria, false_criteria);
            assert_eq!(observer.resolve_target_label(&q), None);
            let contract = QuestionContract {
                contract_id: contract_id.to_owned(),
                version: 1,
                questions: vec![q],
            };
            let req = make_request(sensor.clone(), frame.clone(), contract)?;
            let receipt = observer.evaluate(&req, &|| false)?;
            assert_eq!(receipt.knowledge_state, KnowledgeState::Unknown);
            assert_eq!(receipt.answers[0].value, expected_abstain);
        }

        // Reject arbitrary non-blocklisted predicates, cross-class label reuse, and inverted polarity.
        let extra_rejected = [
            noul_question(
                "q_person_color",
                "Is there a person visible?",
                "A person is red.",
                "No person appears in frame.",
            ),
            noul_question(
                "q_person_false_pred",
                "Is there a person visible?",
                "A person appears in frame.",
                "No person near the porch.",
            ),
            noul_question(
                "q_car_people_criteria",
                "Is there a car visible?",
                "People appear in frame.",
                "No car appears in frame.",
            ),
            noul_question(
                "q_person_inverted",
                "Is there a person visible?",
                "No person appears in frame.",
                "A person appears in frame.",
            ),
        ];
        for q in &extra_rejected {
            assert_eq!(observer.resolve_target_label(q), None);
        }

        // Non-ASCII prompts and criteria never collapse to ASCII substrings via stripping.
        let non_ascii_prompt = noul_question(
            "q_person",
            "Is a person 受伤?",
            "A person appears in frame.",
            "No person appears in frame.",
        );
        let non_ascii_label = observer.resolve_target_label(&non_ascii_prompt);
        assert_eq!(non_ascii_label, None);
        assert_eq!(
            answer_question(&non_ascii_prompt, non_ascii_label, &[])?,
            expected_abstain
        );
        let non_ascii_true = noul_question(
            "q_person_present",
            "Is there a person visible?",
            "A person is 受伤.",
            "No person appears in frame.",
        );
        assert_eq!(observer.resolve_target_label(&non_ascii_true), None);
        let non_ascii_false = noul_question(
            "q_person_present",
            "Is there a person visible?",
            "A person appears in frame.",
            "No person 受伤.",
        );
        assert_eq!(observer.resolve_target_label(&non_ascii_false), None);

        // Explicit operator-configured concept_map entries still resolve cleanly.
        let mapped_q = noul_question(
            "q_custom_entryway",
            "Report subject activity near the entryway.",
            "Subject appears near the entryway.",
            "No subject near the entryway.",
        );
        assert_eq!(observer.resolve_target_label(&mapped_q), Some("person"));
        let mapped_contract = QuestionContract {
            contract_id: "qc:concept-map-person:v1".to_owned(),
            version: 1,
            questions: vec![mapped_q],
        };
        let mapped_req = make_request(sensor, frame, mapped_contract)?;
        let mapped_receipt = observer.evaluate(&mapped_req, &|| false)?;
        assert!(matches!(
            mapped_receipt.answers[0].value,
            ObserverAnswerValue::Noul { .. }
        ));
        Ok(())
    }
    #[test]
    fn verified_resident_registration_reuses_weights_and_binds_provider() -> TestResult {
        let existing = load_real_yolox_observer()?;
        let before = existing.pool.metrics_snapshot();
        let observer = LocalFmpkObserver::from_verified_resident(
            Arc::clone(&existing.pool),
            Arc::clone(&existing.model),
            "local-front",
        )?;
        assert!(Arc::ptr_eq(&existing.pool, &observer.pool));
        assert!(Arc::ptr_eq(&existing.model, &observer.model));
        assert_eq!(observer.pool.metrics_snapshot(), before);
        assert_eq!(observer.lineage.provider_id, "local-front");
        assert_eq!(
            observer.model.rgb_detection_contract().map(|contract| contract.digest()),
            existing.model.rgb_detection_contract().map(|contract| contract.digest()),
        );
        assert_eq!(observer.lineage.license_id, existing.model.manifest().license().spdx_or_identity());
        assert_eq!(observer.lineage.model_family, "unspecified-by-package");
        assert_eq!(observer.lineage.terms_digest, existing.lineage.terms_digest);
        assert!(LocalFmpkObserver::from_verified_resident(
            Arc::new(ResidentModelPool::default_bounded()),
            Arc::clone(&existing.model),
            "wrong-pool",
        ).is_err());
        Ok(())
    }

    #[test]
    fn activity_model_cannot_be_registered_as_an_rgb_observer() -> TestResult {
        let pool = Arc::new(ResidentModelPool::default_bounded());
        let scalar = ScalarExecCx::new();
        let activity = pool.load_or_get_activity_committed(KernelBackend::ScalarReference, &scalar)?;
        assert!(LocalFmpkObserver::from_verified_resident(
            Arc::clone(&pool), activity, "local-activity",
        ).is_err());
        scalar.drain_and_finalize();
        Ok(())
    }

}
