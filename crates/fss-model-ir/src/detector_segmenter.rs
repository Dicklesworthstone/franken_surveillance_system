#![forbid(unsafe_code)]
//! First pure-Rust detector/segmenter candidate integration contract (`FSS-076` / `fss-x4a.15.1`, `WP-090`).
//!
//! Integrates immutable, digest-pinned pure-Rust detector and instance-segmenter candidates
//! (e.g., `MOD-YOLOXNANO-001` box detector and `MOD-RFDETR-001` box+mask segmenter) into the
//! progressive perception cascade under `#![forbid(unsafe_code)]` with zero foreign-runtime
//! fallback:
//!
//! 1. **Exact multi-axis generation binding (`INV-044`, `INV-045`, `MODEL-INV-006`):**
//!    Binds non-`"latest"` `model_generation`, `package_root`, validated `ModelIrGraph` digest,
//!    `preprocess_generation`, `numeric_generation`, `kernel_generation`, `memory_plan_digest`,
//!    optional `calibration_generation` (`None` explicitly marks scores uncalibrated), license,
//!    and `offline_only_verified == true`. Refuses cross-generation score comparisons via
//!    [`assert_comparable_detection_score_space`].
//! 2. **Real pure-Rust dense-head decoding, prototype mask composition, privacy screening, and
//!    canonical class-aware NMS:**
//!    Consumes typed `fss_tensor::Tensor` dense detection heads (`[N, 5 + C]` `F32`) and optional
//!    prototype mask tensors (`[P, MH, MW]` + `[N, P]` `F32`), fails closed and quarantines on any
//!    non-finite (`NaN`/`Inf`) output, screens detections against the pre-inference privacy mask
//!    (`INV-054`) before emission, and performs deterministic canonical class-aware NMS with hard
//!    output bounds (never silent truncation).
//! 3. **`FSS-121` pressure degradation with incident preservation (`INV-003`, `INV-040`):**
//!    Under `Rung2..=Rung4`, non-incident box+mask candidates degrade cleanly to box-only
//!    (`DegradedBoxOnlyMaskShed`, `Completeness::Partial`); under `Rung5`/`Rung6`, non-incident
//!    candidates emit `PressureShedAbstained` (`KnowledgeState::NotObservable`,
//!    `certifies_object_absence == false`) while `is_incident_critical == true` continues running.
//! 4. **Strict plane separation & anti-absence-laundering (`INV-002`, `INV-010`, `INV-013`, `INV-016`):**
//!    Every receipt carries `may_claim_source_evidence == false`, `grants_effect_authority == false`,
//!    `certifies_object_absence == false`, `establishes_person_identity == false`, and
//!    `production_pure_rust_only == true`. Zero detections or abstentions never certify absence.

use core::fmt;
use std::collections::BTreeMap;
use std::error::Error;

use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{
    CanonicalDecoder, CanonicalEncoder, Completeness, ContentDigest, DigestAlgorithm, Generation,
    KnowledgeState, ProvenanceClass, ResourcePressure, TimestampNs,
};
use fss_tensor::{DType, Tensor};

use crate::canonical::compute_model_ir_digest;
use crate::graph::ModelIrGraph;

/// Canonical digest domain for detector/segmenter candidate policies (`FSS-076`).
pub const DETECTOR_CANDIDATE_POLICY_DOMAIN: &str = "fss.detector_segmenter_candidate_policy.v1";

/// Canonical digest domain for per-frame detector/segmenter candidate receipts (`FSS-076`).
pub const DETECTOR_CANDIDATE_RECEIPT_DOMAIN: &str = "fss.detector_segmenter_candidate_receipt.v1";

/// Canonical digest domain for terminal detector/segmenter drain audits (`FSS-076`).
pub const DETECTOR_CANDIDATE_AUDIT_DOMAIN: &str = "fss.detector_segmenter_candidate_audit.v1";

/// Immutable integration kernel generation label (`FSS-076`).
pub const DETECTOR_INTEGRATION_GENERATION: &str = "fss-model-ir:detector-segmenter-candidate:v1";

/// Binary checkpoint wire magic (`FSS-076`).
pub const DETECTOR_CHECKPOINT_MAGIC: [u8; 4] = *b"DETC";

/// Supported checkpoint wire version.
pub const DETECTOR_CHECKPOINT_VERSION: u16 = 1;

/// Exact parts-per-million denominator (`1.0 == 1_000_000 ppm`).
pub const SCORE_PPM_SCALE: u32 = 1_000_000;

/// Maximum UTF-8 bytes allowed for bounded identifiers and labels.
pub const MAX_DETECTOR_ID_BYTES: usize = 128;

/// Maximum admitted classes in one detector taxonomy.
pub const MAX_DETECTOR_CLASSES: usize = 256;

/// Maximum raw dense head rows accepted in one frame evaluation.
pub const MAX_HEAD_PROPOSALS: usize = 32_768;

/// Maximum retained post-NMS detections per frame.
pub const MAX_RETAINED_DETECTIONS: usize = 512;

/// Maximum prototype channels supported for instance segmentation masks.
pub const MAX_MASK_PROTOTYPES: usize = 64;

/// Maximum prototype spatial dimension (`MH` or `MW`).
pub const MAX_MASK_DIM: usize = 256;

/// Maximum idempotency entries cached per session.
pub const MAX_DETECTOR_IDEMPOTENCY_ENTRIES: usize = 512;

/// Capability mode advertised by a pure-Rust detector/segmenter candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CandidateCapabilityKind {
    /// Axis-aligned bounding boxes + class scores only (e.g., `MOD-YOLOXNANO-001`).
    BoxDetector = 1,
    /// Bounding boxes + class scores + prototype instance-segmentation masks (e.g., `MOD-RFDETR-001`).
    DetectorWithInstanceMasks = 2,
}

impl CandidateCapabilityKind {
    /// Numeric tag for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BoxDetector => "box_detector",
            Self::DetectorWithInstanceMasks => "detector_with_instance_masks",
        }
    }
}

/// Complete immutable identity of one pure-Rust detector/segmenter candidate (`INV-044`, `INV-045`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectorSegmenterCandidate {
    /// Registered model identity (e.g., `"MOD-YOLOXNANO-001"`).
    pub model_id: String,
    /// Immutable generation tag (floating `"latest"` aliases are unconditionally refused!).
    pub model_generation: String,
    /// Capability kind (box-only vs box + instance masks).
    pub capability: CandidateCapabilityKind,
    /// Non-lab SHA-256 digest of the offline `.fmpk` model package root.
    pub package_root: ContentDigest,
    /// Canonical SHA-256 digest of the validated `ModelIrGraph`.
    pub ir_digest: ContentDigest,
    /// Immutable preprocess pipeline generation tag.
    pub preprocess_generation: String,
    /// Immutable numeric precision / quantization generation tag (e.g., `"f32-scalar-ref-v1"`).
    pub numeric_generation: String,
    /// Immutable pure-Rust kernel generation tag (e.g., `"fss-scalar-ref:v1"`).
    pub kernel_generation: String,
    /// Non-lab SHA-256 digest of the bound `MemoryPlan` / `ArenaSlotPlan`.
    pub memory_plan_digest: ContentDigest,
    /// Optional calibration table generation (`None` => scores explicitly marked uncalibrated!).
    pub calibration_generation: Option<String>,
    /// Approved SPDX license identifier (e.g., `"Apache-2.0"`).
    pub license_id: String,
    /// Must be `true`: verified offline-only artifact with zero runtime downloads (`MODEL-INV-007`).
    pub offline_only_verified: bool,
    /// Must be `true`: approved production license.
    pub license_approved: bool,
    /// Must be `true`: pure-Rust execution with zero foreign model runtime fallback.
    pub production_pure_rust_only: bool,
    /// Ordered class labels (`0..class_labels.len()`).
    pub class_labels: Vec<String>,
}

impl DetectorSegmenterCandidate {
    /// Validates candidate immutability, non-`"latest"`, non-lab digests, license, and IR binding.
    ///
    /// # Errors
    /// Returns [`DetectorError::InvalidCandidate`] or [`DetectorError::LabDigestRefused`].
    pub fn validate(&self, ir_graph: Option<&ModelIrGraph>) -> Result<(), DetectorError> {
        if self.package_root.is_laboratory()
            || self.ir_digest.is_laboratory()
            || self.memory_plan_digest.is_laboratory()
        {
            return Err(DetectorError::LabDigestRefused);
        }
        if !self.offline_only_verified || !self.license_approved || !self.production_pure_rust_only
        {
            return Err(DetectorError::InvalidCandidate(
                "candidate must satisfy offline_only_verified, license_approved, and production_pure_rust_only",
            ));
        }
        for label in [
            self.model_id.as_str(),
            self.model_generation.as_str(),
            self.preprocess_generation.as_str(),
            self.numeric_generation.as_str(),
            self.kernel_generation.as_str(),
            self.license_id.as_str(),
        ] {
            if label.trim().is_empty() || label.len() > MAX_DETECTOR_ID_BYTES {
                return Err(DetectorError::InvalidCandidate(
                    "candidate identity strings must be non-empty and bounded",
                ));
            }
            if contains_latest_alias(label) {
                return Err(DetectorError::InvalidCandidate(
                    "floating 'latest' generation alias is prohibited (INV-044 / MODEL-INV-007)",
                ));
            }
        }
        if let Some(cal) = &self.calibration_generation
            && (cal.trim().is_empty()
                || cal.len() > MAX_DETECTOR_ID_BYTES
                || contains_latest_alias(cal))
        {
            return Err(DetectorError::InvalidCandidate(
                "calibration_generation must be non-empty, bounded, and never 'latest'",
            ));
        }
        if self.class_labels.is_empty() || self.class_labels.len() > MAX_DETECTOR_CLASSES {
            return Err(DetectorError::InvalidCandidate(
                "class_labels must contain 1..=MAX_DETECTOR_CLASSES entries",
            ));
        }
        for cls in &self.class_labels {
            if cls.trim().is_empty() || cls.len() > MAX_DETECTOR_ID_BYTES {
                return Err(DetectorError::InvalidCandidate(
                    "each class label must be non-empty and bounded",
                ));
            }
        }
        if let Some(graph) = ir_graph {
            let computed = compute_model_ir_digest(graph).map_err(|_| {
                DetectorError::InvalidCandidate("failed to compute ModelIrGraph digest")
            })?;
            if computed != self.ir_digest {
                return Err(DetectorError::InvalidCandidate(
                    "candidate ir_digest does not match supplied ModelIrGraph",
                ));
            }
        }
        Ok(())
    }

    /// Exact score-space fingerprint (`MODEL-INV-006`): two detections may ONLY be directly
    /// compared when their `score_space_digest()` matches identically.
    #[must_use]
    pub fn score_space_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.detector_score_space.v1");
        enc.text(&self.model_id);
        enc.text(&self.model_generation);
        enc.digest(self.package_root);
        enc.digest(self.ir_digest);
        enc.text(&self.preprocess_generation);
        enc.text(&self.numeric_generation);
        enc.text(&self.kernel_generation);
        match &self.calibration_generation {
            Some(c) => {
                enc.bool(true);
                enc.text(c);
            }
            None => enc.bool(false),
        }
        ContentDigest::sha256(&enc.finish())
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.model_id);
        enc.text(&self.model_generation);
        enc.u8(self.capability.code());
        enc.digest(self.package_root);
        enc.digest(self.ir_digest);
        enc.text(&self.preprocess_generation);
        enc.text(&self.numeric_generation);
        enc.text(&self.kernel_generation);
        enc.digest(self.memory_plan_digest);
        match &self.calibration_generation {
            Some(c) => {
                enc.bool(true);
                enc.text(c);
            }
            None => enc.bool(false),
        }
        enc.text(&self.license_id);
        enc.bool(self.offline_only_verified);
        enc.bool(self.license_approved);
        enc.bool(self.production_pure_rust_only);
        enc.u32(self.class_labels.len() as u32);
        for cls in &self.class_labels {
            enc.text(cls);
        }
    }
}

/// Complete, digest-pinned execution policy for one detector/segmenter candidate (`FSS-076`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectorCandidatePolicy {
    /// Bound immutable candidate descriptor.
    pub candidate: DetectorSegmenterCandidate,
    /// Minimum score threshold in parts-per-million (`1..=1_000_000`).
    pub score_threshold_ppm: u32,
    /// Class-aware NMS IoU suppression threshold in parts-per-million (`1..=1_000_000`).
    pub nms_iou_threshold_ppm: u32,
    /// Instance-mask foreground threshold in parts-per-million (`1..=1_000_000`).
    pub mask_threshold_ppm: u32,
    /// Maximum post-NMS detections retained per frame (`1..=MAX_RETAINED_DETECTIONS`).
    pub max_detections_per_frame: usize,
    /// If `true`, excess post-NMS detections are truncated with explicit `Completeness::Bounded`
    /// and `overflow_truncated_count > 0`; if `false`, overflow fails closed (`OutputLimitExceeded`).
    pub allow_explicit_bounded_truncation: bool,
    /// Maximum per-frame work units allowed across head decode + mask composition + NMS.
    pub per_frame_work_budget: u64,
    /// Scheduling lane for `FSS-121` pressure integration.
    pub scheduling_lane: MediaSchedulingLane,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest (`INV-054`).
    pub privacy_policy_digest: ContentDigest,
    /// Maximum tolerated backward clock skew (nanoseconds).
    pub max_clock_skew_ns: i128,
}

impl DetectorCandidatePolicy {
    /// Validates candidate, thresholds, ceilings, and non-laboratory digests.
    ///
    /// # Errors
    /// Returns [`DetectorError::InvalidPolicy`], [`DetectorError::InvalidCandidate`], or
    /// [`DetectorError::LabDigestRefused`].
    pub fn validate(&self, ir_graph: Option<&ModelIrGraph>) -> Result<(), DetectorError> {
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(DetectorError::LabDigestRefused);
        }
        self.candidate.validate(ir_graph)?;
        if self.score_threshold_ppm == 0 || self.score_threshold_ppm > SCORE_PPM_SCALE {
            return Err(DetectorError::InvalidPolicy(
                "score_threshold_ppm must lie in 1..=1_000_000",
            ));
        }
        if self.nms_iou_threshold_ppm == 0 || self.nms_iou_threshold_ppm > SCORE_PPM_SCALE {
            return Err(DetectorError::InvalidPolicy(
                "nms_iou_threshold_ppm must lie in 1..=1_000_000",
            ));
        }
        if self.mask_threshold_ppm == 0 || self.mask_threshold_ppm > SCORE_PPM_SCALE {
            return Err(DetectorError::InvalidPolicy(
                "mask_threshold_ppm must lie in 1..=1_000_000",
            ));
        }
        if self.max_detections_per_frame == 0
            || self.max_detections_per_frame > MAX_RETAINED_DETECTIONS
        {
            return Err(DetectorError::InvalidPolicy(
                "max_detections_per_frame must lie in 1..=MAX_RETAINED_DETECTIONS",
            ));
        }
        if self.per_frame_work_budget == 0 {
            return Err(DetectorError::InvalidPolicy(
                "per_frame_work_budget must be positive",
            ));
        }
        if self.max_clock_skew_ns < 0 {
            return Err(DetectorError::InvalidPolicy(
                "max_clock_skew_ns must be non-negative",
            ));
        }
        Ok(())
    }

    /// Canonical SHA-256 policy digest (`SCHEMA-DOMAIN-DETECTOR-CANDIDATE-POLICY-001`).
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(DETECTOR_CANDIDATE_POLICY_DOMAIN);
        enc.text(DETECTOR_INTEGRATION_GENERATION);
        self.candidate.encode_into(&mut enc);
        enc.u32(self.score_threshold_ppm);
        enc.u32(self.nms_iou_threshold_ppm);
        enc.u32(self.mask_threshold_ppm);
        enc.u32(self.max_detections_per_frame as u32);
        enc.bool(self.allow_explicit_bounded_truncation);
        enc.u64(self.per_frame_work_budget);
        enc.text(self.scheduling_lane.as_str());
        enc.digest(self.contract_basis_digest);
        enc.digest(self.privacy_policy_digest);
        enc.bytes(&self.max_clock_skew_ns.to_be_bytes());
        // Mandatory non-authority / non-absence / non-identity locks.
        enc.bool(false); // grants_effect_authority
        enc.bool(false); // certifies_object_absence
        enc.bool(false); // establishes_person_identity
        ContentDigest::sha256(&enc.finish())
    }
}

/// Explicit per-call capability & pre-inference privacy mask authority (`INV-054`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectorAuthority {
    /// Explicit inference authorization bit.
    pub authorized: bool,
    /// Non-empty bounded principal identity.
    pub principal: String,
    /// Must be `true`: spatial privacy mask was applied before image entered the detector.
    pub privacy_mask_applied_before_inference: bool,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
}

impl DetectorAuthority {
    /// Validates explicit authority, pre-inference privacy mask, and pinned digests.
    ///
    /// # Errors
    /// Returns [`DetectorError::Unauthorized`], [`DetectorError::PrivacyMaskNotApplied`],
    /// [`DetectorError::ContractBasisMismatch`], or [`DetectorError::LabDigestRefused`].
    pub fn validate_against(&self, policy: &DetectorCandidatePolicy) -> Result<(), DetectorError> {
        if !self.authorized
            || self.principal.trim().is_empty()
            || self.principal.len() > MAX_DETECTOR_ID_BYTES
        {
            return Err(DetectorError::Unauthorized);
        }
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(DetectorError::LabDigestRefused);
        }
        if self.contract_basis_digest != policy.contract_basis_digest {
            return Err(DetectorError::ContractBasisMismatch);
        }
        if !self.privacy_mask_applied_before_inference
            || self.privacy_policy_digest != policy.privacy_policy_digest
        {
            return Err(DetectorError::PrivacyMaskNotApplied);
        }
        Ok(())
    }
}

/// Lifecycle state of [`DetectorSegmenterRunner`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetectorRunnerState {
    /// Accepting bounded frames under active generation lease.
    Active = 1,
    /// Cooperatively cancelled; awaiting terminal drain.
    Cancelled = 2,
    /// Cleanly drained and terminal.
    Drained = 3,
    /// Permanently quarantined fail-closed (e.g., after non-finite model output).
    Quarantined = 4,
    /// Ambiguous handoff state; explicit reconciliation required.
    Indeterminate = 5,
}

impl DetectorRunnerState {
    /// Numeric tag for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Cancelled => "cancelled",
            Self::Drained => "drained",
            Self::Quarantined => "quarantined",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// One deterministic, privacy-screened bounding box (+ optional instance mask) candidate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectorCandidateBox {
    /// Zero-based class index into `candidate.class_labels`.
    pub class_id: u32,
    /// Inclusive integer pixel left coordinate (`0..image_width`).
    pub x1: u32,
    /// Inclusive integer pixel top coordinate (`0..image_height`).
    pub y1: u32,
    /// Exclusive integer pixel right coordinate (`x1 < x2 <= image_width`).
    pub x2: u32,
    /// Exclusive integer pixel bottom coordinate (`y1 < y2 <= image_height`).
    pub y2: u32,
    /// Exact integer score in parts-per-million (`1..=1_000_000`), bound to `score_space_digest`.
    pub score_ppm: u32,
    /// Source proposal row index for deterministic canonical tie-breaking.
    pub proposal_index: u32,
    /// Optional deterministic instance segmentation mask summary (present when mask head ran).
    pub mask_summary: Option<InstanceMaskSummary>,
}

/// Deterministic instance-segmentation mask commitment derived from prototype masks (`FSS-076`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstanceMaskSummary {
    /// Prototype mask width.
    pub mask_width: u32,
    /// Prototype mask height.
    pub mask_height: u32,
    /// Count of permitted foreground mask cells above `mask_threshold_ppm` inside bounding box.
    pub foreground_cells: u32,
    /// Canonical SHA-256 digest over the packed 0/1 privacy-screened binary mask bytes.
    pub binary_mask_digest: ContentDigest,
}

/// Non-collapsed execution outcome of one frame through [`DetectorSegmenterRunner`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetectorExecutionOutcome {
    /// Full candidate inference completed (boxes, and masks if `DetectorWithInstanceMasks`).
    Completed,
    /// Non-incident box+mask candidate shed optional mask head under `FSS-121` pressure while
    /// preserving box detection (`Completeness::Partial`).
    DegradedBoxOnlyMaskShed {
        /// Active degradation rung.
        rung: MediaDegradationRung,
    },
    /// Non-incident optional detector execution abstained under `FSS-121` critical pressure
    /// (`KnowledgeState::NotObservable`, `certifies_object_absence == false`).
    PressureShedAbstained {
        /// Active degradation rung.
        rung: MediaDegradationRung,
    },
    /// Exact duplicate frame replayed idempotently without re-running inference.
    IdempotentReplay,
}

impl DetectorExecutionOutcome {
    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::DegradedBoxOnlyMaskShed { .. } => "degraded_box_only_mask_shed",
            Self::PressureShedAbstained { .. } => "pressure_shed_abstained",
            Self::IdempotentReplay => "idempotent_replay",
        }
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(self.as_str());
        match self {
            Self::DegradedBoxOnlyMaskShed { rung } | Self::PressureShedAbstained { rung } => {
                enc.u8(rung.level());
            }
            Self::Completed | Self::IdempotentReplay => {}
        }
    }
}

/// Optional prototype mask tensors supplied alongside dense detection head (`DetectorWithInstanceMasks`).
#[derive(Clone, Debug)]
pub struct InstanceMaskTensors<'a> {
    /// Prototype masks tensor of shape `[P, MH, MW]` (`F32`).
    pub prototypes: &'a Tensor,
    /// Per-proposal mask coefficients tensor of shape `[N, P]` (`F32`).
    pub coefficients: &'a Tensor,
}

/// One bounded frame inference request submitted to [`DetectorSegmenterRunner`].
#[derive(Clone, Debug)]
pub struct DetectorFrameRequest<'a> {
    /// Strictly increasing per-session frame sequence (1-based).
    pub sequence: u64,
    /// Caller idempotency key.
    pub idempotency_key: u64,
    /// Monotonic capture/ingest timestamp in nanoseconds (`>= 0`).
    pub observed_at_ns: TimestampNs,
    /// Non-lab SHA-256 digest of the source media custody root.
    pub source_custody_root: ContentDigest,
    /// Non-lab SHA-256 digest of the preprocessed input tensor.
    pub input_tensor_digest: ContentDigest,
    /// Image width in pixels (`1..=16_384`).
    pub image_width: u32,
    /// Image height in pixels (`1..=16_384`).
    pub image_height: u32,
    /// Privacy permission mask (`image_width * image_height` bytes, `0` = denied, `1` = permitted).
    pub privacy_allowed_mask: &'a [u8],
    /// Raw dense detection head tensor of shape `[N, 5 + C]` (`F32`).
    /// Row layout: `[cx, cy, w, h, objectness, class_0, ..., class_{C-1}]` in pixel coordinates
    /// and `[0.0, 1.0]` probability/confidence space (non-finite values fail closed + quarantine!).
    pub dense_head: &'a Tensor,
    /// Optional instance segmentation mask tensors (required for `DetectorWithInstanceMasks`
    /// unless shed by pressure).
    pub mask_tensors: Option<InstanceMaskTensors<'a>>,
    /// Active `FSS-121` media pressure rung.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure signal.
    pub resource_pressure: ResourcePressure,
    /// Whether this frame belongs to an incident-critical path (`INV-003`/`INV-040`).
    pub is_incident_critical: bool,
}

/// Sealed canonical receipt emitted for every detector/segmenter candidate invocation (`FSS-076`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectorCandidateReceipt {
    /// Monotonic sequence number.
    pub sequence: u64,
    /// Caller idempotency key.
    pub idempotency_key: u64,
    /// Bound stream identity.
    pub stream_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Authorized principal identity.
    pub principal: String,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned [`DetectorCandidatePolicy`] digest.
    pub policy_digest: ContentDigest,
    /// Pinned privacy policy digest (`INV-054`).
    pub privacy_policy_digest: ContentDigest,
    /// Exact `MODEL-INV-006` score-space digest preventing cross-generation score mixing.
    pub score_space_digest: ContentDigest,
    /// Verified source custody root.
    pub source_custody_root: ContentDigest,
    /// Preprocessed input tensor digest.
    pub input_tensor_digest: ContentDigest,
    /// SHA-256 digest of the privacy permission mask enforced at output screening.
    pub privacy_mask_digest: ContentDigest,
    /// Observed timestamp in nanoseconds.
    pub observed_at_ns: TimestampNs,
    /// Non-collapsed execution outcome.
    pub outcome: DetectorExecutionOutcome,
    /// Retained canonical post-NMS detections (sorted deterministically).
    pub detections: Vec<DetectorCandidateBox>,
    /// Number of raw proposals screened out because they overlapped denied privacy pixels.
    pub privacy_suppressed_candidates: u32,
    /// Number of post-NMS detections omitted by explicit bounded truncation (`0` when complete).
    pub overflow_truncated_count: u32,
    /// Deterministic work units charged for this frame.
    pub work_units_charged: u64,
    /// Active `FSS-121` pressure rung.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure signal.
    pub resource_pressure: ResourcePressure,
    /// Whether this candidate carries an explicit calibration generation (`false` => uncalibrated!).
    pub is_calibrated: bool,
    /// Orthogonal knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (always [`ProvenanceClass::Derived`]).
    pub provenance_class: ProvenanceClass,
    /// Orthogonal completeness indicator.
    pub completeness: Completeness,
    /// INV-010 lock: model outputs NEVER claim source-evidence custody (`false`).
    pub may_claim_source_evidence: bool,
    /// Plane-separation lock: detector outputs NEVER grant effect authority (`false`).
    pub grants_effect_authority: bool,
    /// Non-absence lock: zero detections or abstentions NEVER certify object absence (`false`).
    pub certifies_object_absence: bool,
    /// Privacy/identity lock: detector labels NEVER establish person identity (`false`).
    pub establishes_person_identity: bool,
    /// Pure-Rust production closure lock (`true`).
    pub production_pure_rust_only: bool,
}

impl DetectorCandidateReceipt {
    /// Canonical SHA-256 receipt digest (`SCHEMA-DOMAIN-DETECTOR-CANDIDATE-RECEIPT-001`).
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(DETECTOR_CANDIDATE_RECEIPT_DOMAIN);
        enc.text(DETECTOR_INTEGRATION_GENERATION);
        enc.u64(self.sequence);
        enc.u64(self.idempotency_key);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.text(&self.principal);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.policy_digest);
        enc.digest(self.privacy_policy_digest);
        enc.digest(self.score_space_digest);
        enc.digest(self.source_custody_root);
        enc.digest(self.input_tensor_digest);
        enc.digest(self.privacy_mask_digest);
        enc.bytes(&self.observed_at_ns.0.to_be_bytes());
        self.outcome.encode_into(&mut enc);
        enc.u32(self.detections.len() as u32);
        for det in &self.detections {
            enc.u32(det.class_id);
            enc.u32(det.x1);
            enc.u32(det.y1);
            enc.u32(det.x2);
            enc.u32(det.y2);
            enc.u32(det.score_ppm);
            enc.u32(det.proposal_index);
            match &det.mask_summary {
                Some(m) => {
                    enc.bool(true);
                    enc.u32(m.mask_width);
                    enc.u32(m.mask_height);
                    enc.u32(m.foreground_cells);
                    enc.digest(m.binary_mask_digest);
                }
                None => enc.bool(false),
            }
        }
        enc.u32(self.privacy_suppressed_candidates);
        enc.u32(self.overflow_truncated_count);
        enc.u64(self.work_units_charged);
        enc.u8(self.pressure_rung.level());
        enc.text(self.resource_pressure.as_str());
        enc.bool(self.is_calibrated);
        enc.text(self.knowledge_state.as_str());
        enc.text(self.provenance_class.as_str());
        enc.text(self.completeness.as_str());
        enc.bool(self.may_claim_source_evidence);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_object_absence);
        enc.bool(self.establishes_person_identity);
        enc.bool(self.production_pure_rust_only);
        ContentDigest::sha256(&enc.finish())
    }

    /// Bounded, secret-free and raw-media-free structured JSONL log line (`FSS-076`).
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro_cmd: &str) -> String {
        format!(
            concat!(
                "{{\"schema_version\":\"1.0\",",
                "\"requirement\":\"FSS-076\",",
                "\"scenario\":\"{}\",",
                "\"sequence\":{},",
                "\"stream_id\":{},",
                "\"generation\":{},",
                "\"outcome\":\"{}\",",
                "\"detections\":{},",
                "\"privacy_suppressed\":{},",
                "\"overflow_truncated\":{},",
                "\"work_units_charged\":{},",
                "\"pressure_rung\":\"{}\",",
                "\"is_calibrated\":{},",
                "\"knowledge_state\":\"{}\",",
                "\"provenance_class\":\"{}\",",
                "\"completeness\":\"{}\",",
                "\"may_claim_source_evidence\":{},",
                "\"grants_effect_authority\":{},",
                "\"certifies_object_absence\":{},",
                "\"establishes_person_identity\":{},",
                "\"production_pure_rust_only\":{},",
                "\"score_space_digest\":\"{}\",",
                "\"policy_digest\":\"{}\",",
                "\"receipt_digest\":\"{}\",",
                "\"repro\":\"{}\"}}"
            ),
            escape_json(scenario),
            self.sequence,
            self.stream_id,
            self.leased_generation.0,
            self.outcome.as_str(),
            self.detections.len(),
            self.privacy_suppressed_candidates,
            self.overflow_truncated_count,
            self.work_units_charged,
            self.pressure_rung.as_str(),
            self.is_calibrated,
            self.knowledge_state.as_str(),
            self.provenance_class.as_str(),
            self.completeness.as_str(),
            self.may_claim_source_evidence,
            self.grants_effect_authority,
            self.certifies_object_absence,
            self.establishes_person_identity,
            self.production_pure_rust_only,
            self.score_space_digest.to_text(),
            self.policy_digest.to_text(),
            self.receipt_digest().to_text(),
            escape_json(repro_cmd),
        )
    }
}

/// Terminal drain/cancel/quarantine audit receipt (`SCHEMA-DOMAIN-DETECTOR-CANDIDATE-AUDIT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectorCandidateDrainAudit {
    /// Bound stream identity.
    pub stream_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Bound score-space digest (`MODEL-INV-006`).
    pub score_space_digest: ContentDigest,
    /// Terminal lifecycle state.
    pub terminal_state: DetectorRunnerState,
    /// Frames completed cleanly.
    pub frames_completed: u64,
    /// Frames degraded to box-only under pressure.
    pub frames_mask_shed: u64,
    /// Frames abstained under critical pressure.
    pub frames_pressure_abstained: u64,
    /// Idempotent replays served.
    pub frames_replayed: u64,
    /// Total post-NMS detections emitted.
    pub total_detections_emitted: u64,
    /// Total candidates suppressed by privacy mask screening.
    pub total_privacy_suppressed: u64,
    /// Cumulative work units charged.
    pub total_work_units: u64,
    /// Last accepted sequence number.
    pub last_sequence: u64,
    /// Final receipt digest.
    pub last_receipt_digest: ContentDigest,
    /// Mandatory plane-separation & pure-Rust locks.
    pub may_claim_source_evidence: bool,
    /// Always `false`.
    pub grants_effect_authority: bool,
    /// Always `false`.
    pub certifies_object_absence: bool,
    /// Always `true`.
    pub production_pure_rust_only: bool,
}

impl DetectorCandidateDrainAudit {
    /// Canonical SHA-256 audit digest (`SCHEMA-DOMAIN-DETECTOR-CANDIDATE-AUDIT-001`).
    #[must_use]
    pub fn audit_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(DETECTOR_CANDIDATE_AUDIT_DOMAIN);
        enc.text(DETECTOR_INTEGRATION_GENERATION);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.score_space_digest);
        enc.u8(self.terminal_state.code());
        enc.u64(self.frames_completed);
        enc.u64(self.frames_mask_shed);
        enc.u64(self.frames_pressure_abstained);
        enc.u64(self.frames_replayed);
        enc.u64(self.total_detections_emitted);
        enc.u64(self.total_privacy_suppressed);
        enc.u64(self.total_work_units);
        enc.u64(self.last_sequence);
        enc.digest(self.last_receipt_digest);
        enc.bool(self.may_claim_source_evidence);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_object_absence);
        enc.bool(self.production_pure_rust_only);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Canonical SHA-256-sealed crash/restart checkpoint (`FSS-076`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectorCandidateCheckpoint {
    /// Wire format version (`DETECTOR_CHECKPOINT_VERSION`).
    pub version: u16,
    /// Bound stream identity.
    pub stream_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Last accepted sequence number.
    pub last_sequence: u64,
    /// Last accepted timestamp (nanoseconds).
    pub last_observed_at_ns: TimestampNs,
    /// Counters preserved across restart.
    pub frames_completed: u64,
    /// Mask-shed count before checkpoint.
    pub frames_mask_shed: u64,
    /// Pressure-abstained count before checkpoint.
    pub frames_pressure_abstained: u64,
    /// Replayed count before checkpoint.
    pub frames_replayed: u64,
    /// Total detections before checkpoint.
    pub total_detections_emitted: u64,
    /// Total privacy-suppressed count before checkpoint.
    pub total_privacy_suppressed: u64,
    /// Total work units before checkpoint.
    pub total_work_units: u64,
    /// Last receipt digest.
    pub last_receipt_digest: ContentDigest,
    /// Bounded idempotency table: `(idempotency_key, input_tensor_digest, receipt_digest)`.
    pub idempotency_entries: Vec<(u64, ContentDigest, ContentDigest)>,
}

impl DetectorCandidateCheckpoint {
    /// Canonical SHA-256 integrity seal.
    #[must_use]
    pub fn integrity_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.bytes(&DETECTOR_CHECKPOINT_MAGIC);
        enc.u32(u32::from(self.version));
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u64(self.last_sequence);
        enc.bytes(&self.last_observed_at_ns.0.to_be_bytes());
        enc.u64(self.frames_completed);
        enc.u64(self.frames_mask_shed);
        enc.u64(self.frames_pressure_abstained);
        enc.u64(self.frames_replayed);
        enc.u64(self.total_detections_emitted);
        enc.u64(self.total_privacy_suppressed);
        enc.u64(self.total_work_units);
        enc.digest(self.last_receipt_digest);
        enc.u32(self.idempotency_entries.len() as u32);
        for &(key, inp, rcpt) in &self.idempotency_entries {
            enc.u64(key);
            enc.digest(inp);
            enc.digest(rcpt);
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Serializes checkpoint with trailing integrity digest.
    #[must_use]
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        enc.bytes(&DETECTOR_CHECKPOINT_MAGIC);
        enc.u32(u32::from(self.version));
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u64(self.last_sequence);
        enc.bytes(&self.last_observed_at_ns.0.to_be_bytes());
        enc.u64(self.frames_completed);
        enc.u64(self.frames_mask_shed);
        enc.u64(self.frames_pressure_abstained);
        enc.u64(self.frames_replayed);
        enc.u64(self.total_detections_emitted);
        enc.u64(self.total_privacy_suppressed);
        enc.u64(self.total_work_units);
        enc.digest(self.last_receipt_digest);
        enc.u32(self.idempotency_entries.len() as u32);
        for &(key, inp, rcpt) in &self.idempotency_entries {
            enc.u64(key);
            enc.digest(inp);
            enc.digest(rcpt);
        }
        enc.digest(self.integrity_digest());
        enc.finish()
    }

    /// Decodes and verifies a canonical checkpoint byte slice.
    ///
    /// # Errors
    /// Returns [`DetectorError::IncompatibleCheckpointVersion`] or [`DetectorError::CorruptCheckpoint`].
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, DetectorError> {
        let mut dec = CanonicalDecoder::new(bytes);
        let magic = dec.bytes().map_err(|_| DetectorError::CorruptCheckpoint)?;
        if magic != DETECTOR_CHECKPOINT_MAGIC {
            return Err(DetectorError::CorruptCheckpoint);
        }
        let ver_u32 = dec.u32().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let version = u16::try_from(ver_u32).map_err(|_| DetectorError::CorruptCheckpoint)?;
        if version != DETECTOR_CHECKPOINT_VERSION {
            return Err(DetectorError::IncompatibleCheckpointVersion {
                found: version,
                expected: DETECTOR_CHECKPOINT_VERSION,
            });
        }
        let stream_id = dec.u64().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let leased_generation =
            Generation(dec.u64().map_err(|_| DetectorError::CorruptCheckpoint)?);
        let policy_digest = dec.digest().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let contract_basis_digest = dec.digest().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let last_sequence = dec.u64().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let ts_bytes = dec.bytes().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let ts_arr: [u8; 16] = ts_bytes
            .try_into()
            .map_err(|_| DetectorError::CorruptCheckpoint)?;
        let last_observed_at_ns = TimestampNs(i128::from_be_bytes(ts_arr));
        let frames_completed = dec.u64().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let frames_mask_shed = dec.u64().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let frames_pressure_abstained = dec.u64().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let frames_replayed = dec.u64().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let total_detections_emitted = dec.u64().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let total_privacy_suppressed = dec.u64().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let total_work_units = dec.u64().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let last_receipt_digest = dec.digest().map_err(|_| DetectorError::CorruptCheckpoint)?;
        let count = dec.u32().map_err(|_| DetectorError::CorruptCheckpoint)? as usize;
        // Each encoded idempotency entry is u64 (8) + 2 * digest (1 tag + 32 bytes each) = 74 bytes.
        const IDEMPOTENCY_ENTRY_WIRE_BYTES: usize = 8 + 33 + 33;
        if count > MAX_DETECTOR_IDEMPOTENCY_ENTRIES
            || count > dec.remaining() / IDEMPOTENCY_ENTRY_WIRE_BYTES
        {
            return Err(DetectorError::CorruptCheckpoint);
        }
        let mut idempotency_entries = Vec::with_capacity(count);
        let mut prev_key: Option<u64> = None;
        for _ in 0..count {
            let key = dec.u64().map_err(|_| DetectorError::CorruptCheckpoint)?;
            if prev_key.is_some_and(|p| p >= key) {
                return Err(DetectorError::CorruptCheckpoint);
            }
            prev_key = Some(key);
            let inp = dec.digest().map_err(|_| DetectorError::CorruptCheckpoint)?;
            let rcpt = dec.digest().map_err(|_| DetectorError::CorruptCheckpoint)?;
            if inp.is_laboratory() || rcpt.is_laboratory() {
                return Err(DetectorError::CorruptCheckpoint);
            }
            idempotency_entries.push((key, inp, rcpt));
        }
        let stored_seal = dec.digest().map_err(|_| DetectorError::CorruptCheckpoint)?;
        dec.ensure_finished()
            .map_err(|_| DetectorError::CorruptCheckpoint)?;
        if leased_generation.get() == 0
            || last_observed_at_ns.0 < 0
            || policy_digest.is_laboratory()
            || contract_basis_digest.is_laboratory()
            || last_receipt_digest.is_laboratory()
            || stored_seal.is_laboratory()
        {
            return Err(DetectorError::CorruptCheckpoint);
        }
        let cp = Self {
            version,
            stream_id,
            leased_generation,
            policy_digest,
            contract_basis_digest,
            last_sequence,
            last_observed_at_ns,
            frames_completed,
            frames_mask_shed,
            frames_pressure_abstained,
            frames_replayed,
            total_detections_emitted,
            total_privacy_suppressed,
            total_work_units,
            last_receipt_digest,
            idempotency_entries,
        };
        if cp.integrity_digest() != stored_seal {
            return Err(DetectorError::CorruptCheckpoint);
        }
        Ok(cp)
    }
}

/// Safe caller remediation guidance for [`DetectorError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetectorRecoveryGuidance {
    /// Reauthorize or apply spatial privacy mask before retrying.
    ReauthorizeOrMaskFirst,
    /// Rebase to current generation lease or ContractBasis.
    RebaseGeneration,
    /// Inspect quarantine cause (e.g., non-finite model output) before constructing a fresh runner.
    InspectQuarantine,
    /// Reconcile downstream state explicitly; never assume completion.
    ReconcileIndeterminate,
    /// Narrow input/proposal bounds or expand explicit work/output budgets.
    NarrowOrRebudget,
    /// Structural/permanent refusal; do not retry unchanged.
    PermanentRefusal,
}

/// Typed structured errors for [`DetectorSegmenterRunner`] (`FSS-076`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DetectorError {
    /// Candidate descriptor violated immutability, offline, license, or IR binding invariants.
    InvalidCandidate(&'static str),
    /// Policy thresholds or bounds were invalid.
    InvalidPolicy(&'static str),
    /// Caller was not explicitly authorized.
    Unauthorized,
    /// Spatial privacy mask was not applied prior to inference (`INV-054`).
    PrivacyMaskNotApplied,
    /// Caller `ContractBasis` digest mismatched session policy.
    ContractBasisMismatch,
    /// INV-032: laboratory placeholder digest refused on production detector path.
    LabDigestRefused,
    /// Dense head, prototype mask, or privacy mask shape/dtype/dimensions were malformed.
    MalformedTensorOrMask(&'static str),
    /// Model head or mask tensor contained `NaN` or `Inf`; runner permanently quarantined!
    NonFiniteModelOutputQuarantined,
    /// Post-NMS detections exceeded `max_detections_per_frame` while explicit truncation was off.
    OutputLimitExceeded {
        /// Post-NMS count observed.
        observed: usize,
        /// Hard ceiling configured.
        max_allowed: usize,
    },
    /// Deterministic per-frame work budget exhausted.
    WorkBudgetExhausted {
        /// Requested units.
        requested: u64,
        /// Configured budget ceiling.
        budget: u64,
    },
    /// MODEL-INV-006: attempted to compare scores from two distinct model/calibration generations.
    MixedScoreSpaceRefused,
    /// Sequence did not strictly increase.
    OutOfOrderSequence {
        /// Last accepted sequence.
        last_sequence: u64,
        /// Rejected sequence.
        received_sequence: u64,
    },
    /// Same idempotency key reused with a different `input_tensor_digest`.
    DuplicateIdempotencyConflict {
        /// Conflicting idempotency key.
        idempotency_key: u64,
    },
    /// Monotonic timestamp was negative or regressed beyond `max_clock_skew_ns`.
    ClockSkewExceeded,
    /// Generation lease rotated away from leased generation.
    StaleGeneration {
        /// Leased generation.
        leased: Generation,
        /// Observed generation.
        current: Generation,
    },
    /// Cooperative cancellation observed.
    Cancelled,
    /// Runner already drained terminally.
    AlreadyDrained,
    /// Runner permanently quarantined fail-closed.
    Quarantined,
    /// Runner fenced in indeterminate state awaiting reconciliation.
    Indeterminate,
    /// Checkpoint version incompatible.
    IncompatibleCheckpointVersion {
        /// Found wire version.
        found: u16,
        /// Supported wire version.
        expected: u16,
    },
    /// Checkpoint failed canonical decoding, integrity seal, or policy/stream binding.
    CorruptCheckpoint,
}

impl DetectorError {
    /// Stable canonical error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidCandidate(_) => "ERR-DETECTOR-CANDIDATE-001",
            Self::InvalidPolicy(_) => "ERR-DETECTOR-POLICY-001",
            Self::Unauthorized => "ERR-DETECTOR-AUTH-001",
            Self::PrivacyMaskNotApplied => "ERR-DETECTOR-PRIVACY-MASK-001",
            Self::ContractBasisMismatch => "ERR-DETECTOR-BASIS-001",
            Self::LabDigestRefused => "ERR-DETECTOR-LAB-DIGEST-001",
            Self::MalformedTensorOrMask(_) => "ERR-DETECTOR-MALFORMED-001",
            Self::NonFiniteModelOutputQuarantined => "ERR-DETECTOR-NONFINITE-QUARANTINE-001",
            Self::OutputLimitExceeded { .. } => "ERR-DETECTOR-OUTPUT-LIMIT-001",
            Self::WorkBudgetExhausted { .. } => "ERR-DETECTOR-WORK-BUDGET-001",
            Self::MixedScoreSpaceRefused => "ERR-DETECTOR-MIXED-SCORE-SPACE-001",
            Self::OutOfOrderSequence { .. } => "ERR-DETECTOR-SEQUENCE-001",
            Self::DuplicateIdempotencyConflict { .. } => "ERR-DETECTOR-IDEMPOTENCY-001",
            Self::ClockSkewExceeded => "ERR-DETECTOR-CLOCK-001",
            Self::StaleGeneration { .. } => "ERR-DETECTOR-STALE-GEN-001",
            Self::Cancelled => "ERR-DETECTOR-CANCELLED-001",
            Self::AlreadyDrained => "ERR-DETECTOR-DRAINED-001",
            Self::Quarantined => "ERR-DETECTOR-QUARANTINED-001",
            Self::Indeterminate => "ERR-DETECTOR-INDETERMINATE-001",
            Self::IncompatibleCheckpointVersion { .. } => "ERR-DETECTOR-CHECKPOINT-VER-001",
            Self::CorruptCheckpoint => "ERR-DETECTOR-CHECKPOINT-CORRUPT-001",
        }
    }

    /// Actionable safe remediation guidance.
    #[must_use]
    pub const fn recovery_guidance(&self) -> DetectorRecoveryGuidance {
        match self {
            Self::Unauthorized | Self::PrivacyMaskNotApplied => {
                DetectorRecoveryGuidance::ReauthorizeOrMaskFirst
            }
            Self::ContractBasisMismatch
            | Self::OutOfOrderSequence { .. }
            | Self::ClockSkewExceeded
            | Self::StaleGeneration { .. } => DetectorRecoveryGuidance::RebaseGeneration,
            Self::NonFiniteModelOutputQuarantined | Self::Quarantined => {
                DetectorRecoveryGuidance::InspectQuarantine
            }
            Self::Indeterminate => DetectorRecoveryGuidance::ReconcileIndeterminate,
            Self::OutputLimitExceeded { .. } | Self::WorkBudgetExhausted { .. } => {
                DetectorRecoveryGuidance::NarrowOrRebudget
            }
            Self::InvalidCandidate(_)
            | Self::InvalidPolicy(_)
            | Self::LabDigestRefused
            | Self::MalformedTensorOrMask(_)
            | Self::MixedScoreSpaceRefused
            | Self::DuplicateIdempotencyConflict { .. }
            | Self::Cancelled
            | Self::AlreadyDrained
            | Self::IncompatibleCheckpointVersion { .. }
            | Self::CorruptCheckpoint => DetectorRecoveryGuidance::PermanentRefusal,
        }
    }
}

impl fmt::Display for DetectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl Error for DetectorError {}

/// Enforces `MODEL-INV-006`: refuses comparing scores from receipts produced by distinct model,
/// preprocess, numeric, kernel, or calibration generations.
///
/// # Errors
/// Returns [`DetectorError::MixedScoreSpaceRefused`] when `score_space_digest` differs.
pub fn assert_comparable_detection_score_space(
    a: &DetectorCandidateReceipt,
    b: &DetectorCandidateReceipt,
) -> Result<(), DetectorError> {
    if a.score_space_digest != b.score_space_digest {
        return Err(DetectorError::MixedScoreSpaceRefused);
    }
    Ok(())
}

/// Complete vertical pure-Rust detector/segmenter candidate runner (`FSS-076`).
#[derive(Debug)]
pub struct DetectorSegmenterRunner {
    policy: DetectorCandidatePolicy,
    policy_digest: ContentDigest,
    score_space_digest: ContentDigest,
    stream_id: u64,
    leased_generation: Generation,
    state: DetectorRunnerState,
    last_sequence: u64,
    last_observed_at_ns: Option<TimestampNs>,
    frames_completed: u64,
    frames_mask_shed: u64,
    frames_pressure_abstained: u64,
    frames_replayed: u64,
    total_detections_emitted: u64,
    total_privacy_suppressed: u64,
    total_work_units: u64,
    last_receipt_digest: ContentDigest,
    idempotency_cache: BTreeMap<u64, (ContentDigest, DetectorCandidateReceipt)>,
    resumed_idempotency: BTreeMap<u64, (ContentDigest, ContentDigest)>,
}

impl DetectorSegmenterRunner {
    /// Creates a new detector/segmenter runner after validating candidate, optional `ModelIrGraph`
    /// digest parity, policy ceilings, and caller authority.
    ///
    /// # Errors
    /// Returns [`DetectorError`] if validation fails.
    pub fn new(
        authority: &DetectorAuthority,
        stream_id: u64,
        leased_generation: Generation,
        policy: DetectorCandidatePolicy,
        ir_graph: Option<&ModelIrGraph>,
    ) -> Result<Self, DetectorError> {
        if leased_generation.get() == 0 {
            return Err(DetectorError::StaleGeneration {
                leased: leased_generation,
                current: leased_generation,
            });
        }
        policy.validate(ir_graph)?;
        authority.validate_against(&policy)?;
        let policy_digest = policy.policy_digest();
        let score_space_digest = policy.candidate.score_space_digest();
        Ok(Self {
            policy,
            policy_digest,
            score_space_digest,
            stream_id,
            leased_generation,
            state: DetectorRunnerState::Active,
            last_sequence: 0,
            last_observed_at_ns: None,
            frames_completed: 0,
            frames_mask_shed: 0,
            frames_pressure_abstained: 0,
            frames_replayed: 0,
            total_detections_emitted: 0,
            total_privacy_suppressed: 0,
            total_work_units: 0,
            last_receipt_digest: ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]),
            idempotency_cache: BTreeMap::new(),
            resumed_idempotency: BTreeMap::new(),
        })
    }

    /// Resumes a detector/segmenter runner from a verified canonical checkpoint.
    ///
    /// # Errors
    /// Returns [`DetectorError::CorruptCheckpoint`] or version mismatch on divergence.
    pub fn resume_from_checkpoint(
        authority: &DetectorAuthority,
        policy: DetectorCandidatePolicy,
        ir_graph: Option<&ModelIrGraph>,
        checkpoint: &DetectorCandidateCheckpoint,
    ) -> Result<Self, DetectorError> {
        policy.validate(ir_graph)?;
        authority.validate_against(&policy)?;
        if checkpoint.version != DETECTOR_CHECKPOINT_VERSION {
            return Err(DetectorError::IncompatibleCheckpointVersion {
                found: checkpoint.version,
                expected: DETECTOR_CHECKPOINT_VERSION,
            });
        }
        let expected_digest = policy.policy_digest();
        if checkpoint.policy_digest != expected_digest
            || checkpoint.contract_basis_digest != policy.contract_basis_digest
            || checkpoint.last_observed_at_ns.0 < 0
            || checkpoint.last_receipt_digest.is_laboratory()
            || checkpoint.idempotency_entries.len() > MAX_DETECTOR_IDEMPOTENCY_ENTRIES
            || checkpoint
                .idempotency_entries
                .iter()
                .any(|(_, inp, rcpt)| inp.is_laboratory() || rcpt.is_laboratory())
        {
            return Err(DetectorError::CorruptCheckpoint);
        }
        let mut runner = Self::new(
            authority,
            checkpoint.stream_id,
            checkpoint.leased_generation,
            policy,
            ir_graph,
        )?;
        runner.last_sequence = checkpoint.last_sequence;
        if checkpoint.last_sequence > 0 {
            runner.last_observed_at_ns = Some(checkpoint.last_observed_at_ns);
        }
        runner.frames_completed = checkpoint.frames_completed;
        runner.frames_mask_shed = checkpoint.frames_mask_shed;
        runner.frames_pressure_abstained = checkpoint.frames_pressure_abstained;
        runner.frames_replayed = checkpoint.frames_replayed;
        runner.total_detections_emitted = checkpoint.total_detections_emitted;
        runner.total_privacy_suppressed = checkpoint.total_privacy_suppressed;
        runner.total_work_units = checkpoint.total_work_units;
        runner.last_receipt_digest = checkpoint.last_receipt_digest;
        for &(key, inp, rcpt) in &checkpoint.idempotency_entries {
            runner.resumed_idempotency.insert(key, (inp, rcpt));
        }
        Ok(runner)
    }

    /// Current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> DetectorRunnerState {
        self.state
    }

    /// Pinned policy digest.
    #[must_use]
    pub const fn policy_digest(&self) -> ContentDigest {
        self.policy_digest
    }

    /// Bound `MODEL-INV-006` score-space digest.
    #[must_use]
    pub const fn score_space_digest(&self) -> ContentDigest {
        self.score_space_digest
    }

    /// Permanently quarantines the runner fail-closed.
    pub fn quarantine(&mut self) {
        self.state = DetectorRunnerState::Quarantined;
    }

    /// Fences the runner in `Indeterminate` state until reconciled.
    pub fn mark_indeterminate(&mut self) {
        if self.state == DetectorRunnerState::Active {
            self.state = DetectorRunnerState::Indeterminate;
        }
    }

    /// Captures a canonical SHA-256-sealed crash/restart checkpoint.
    #[must_use]
    pub fn checkpoint(&self) -> DetectorCandidateCheckpoint {
        let mut entries = Vec::new();
        for (&key, &(inp, rcpt)) in &self.resumed_idempotency {
            entries.push((key, inp, rcpt));
        }
        for (&key, (inp, rcpt)) in &self.idempotency_cache {
            if !self.resumed_idempotency.contains_key(&key) {
                entries.push((key, *inp, rcpt.receipt_digest()));
            }
        }
        entries.sort_by_key(|&(key, _, _)| key);
        if entries.len() > MAX_DETECTOR_IDEMPOTENCY_ENTRIES {
            let drain = entries.len() - MAX_DETECTOR_IDEMPOTENCY_ENTRIES;
            entries.drain(..drain);
        }
        DetectorCandidateCheckpoint {
            version: DETECTOR_CHECKPOINT_VERSION,
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            last_sequence: self.last_sequence,
            last_observed_at_ns: self.last_observed_at_ns.unwrap_or(TimestampNs(0)),
            frames_completed: self.frames_completed,
            frames_mask_shed: self.frames_mask_shed,
            frames_pressure_abstained: self.frames_pressure_abstained,
            frames_replayed: self.frames_replayed,
            total_detections_emitted: self.total_detections_emitted,
            total_privacy_suppressed: self.total_privacy_suppressed,
            total_work_units: self.total_work_units,
            last_receipt_digest: self.last_receipt_digest,
            idempotency_entries: entries,
        }
    }

    /// Executes deterministic pure-Rust dense-head decode, privacy-mask screening, optional
    /// prototype mask composition, and canonical class-aware NMS for one frame (`FSS-076`).
    ///
    /// # Errors
    /// Returns [`DetectorError`]; non-finite tensor outputs permanently quarantine the runner.
    pub fn execute_frame(
        &mut self,
        authority: &DetectorAuthority,
        request: &DetectorFrameRequest<'_>,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<DetectorCandidateReceipt, DetectorError> {
        self.ensure_active()?;
        authority.validate_against(&self.policy)?;

        // INV-032: refuse laboratory digests on all inputs.
        if request.source_custody_root.is_laboratory()
            || request.input_tensor_digest.is_laboratory()
        {
            return Err(DetectorError::LabDigestRefused);
        }
        if request.observed_at_ns.0 < 0 {
            return Err(DetectorError::ClockSkewExceeded);
        }

        // Pre-work generation lease & cancellation checks.
        let obs_gen = current_generation();
        if obs_gen != self.leased_generation {
            return Err(DetectorError::StaleGeneration {
                leased: self.leased_generation,
                current: obs_gen,
            });
        }
        if is_cancelled() {
            self.state = DetectorRunnerState::Cancelled;
            return Err(DetectorError::Cancelled);
        }

        // Validate frame dimensions and privacy mask bytes (0/1 only) BEFORE idempotent replay.
        if request.image_width == 0
            || request.image_height == 0
            || request.image_width > 16_384
            || request.image_height > 16_384
        {
            return Err(DetectorError::MalformedTensorOrMask(
                "image dimensions out of 1..=16384 bounds",
            ));
        }
        let expected_mask_len = (request.image_width as usize)
            .checked_mul(request.image_height as usize)
            .ok_or(DetectorError::MalformedTensorOrMask("image area overflow"))?;
        if request.privacy_allowed_mask.len() != expected_mask_len
            || request.privacy_allowed_mask.iter().any(|&b| b > 1)
        {
            return Err(DetectorError::MalformedTensorOrMask(
                "privacy_allowed_mask length or 0/1 byte invariant violated",
            ));
        }
        let privacy_mask_digest = ContentDigest::sha256(request.privacy_allowed_mask);

        // Idempotency replay & conflict check before sequence validation.
        if let Some((orig_inp, cached)) = self.idempotency_cache.get(&request.idempotency_key) {
            if *orig_inp != request.input_tensor_digest {
                return Err(DetectorError::DuplicateIdempotencyConflict {
                    idempotency_key: request.idempotency_key,
                });
            }
            self.frames_replayed = self.frames_replayed.saturating_add(1);
            let mut replay = cached.clone();
            replay.outcome = DetectorExecutionOutcome::IdempotentReplay;
            replay.work_units_charged = 0;
            self.last_receipt_digest = replay.receipt_digest();
            return Ok(replay);
        }
        if let Some(&(orig_inp, _)) = self.resumed_idempotency.get(&request.idempotency_key) {
            if orig_inp != request.input_tensor_digest {
                return Err(DetectorError::DuplicateIdempotencyConflict {
                    idempotency_key: request.idempotency_key,
                });
            }
            self.frames_replayed = self.frames_replayed.saturating_add(1);
            let receipt = self.build_receipt(
                authority,
                request,
                privacy_mask_digest,
                DetectorExecutionOutcome::IdempotentReplay,
                Vec::new(),
                0,
                0,
                0,
                KnowledgeState::Estimated,
                Completeness::Partial,
            );
            self.last_receipt_digest = receipt.receipt_digest();
            return Ok(receipt);
        }

        // Strict sequence monotonicity & bounded clock skew.
        if request.sequence <= self.last_sequence {
            return Err(DetectorError::OutOfOrderSequence {
                last_sequence: self.last_sequence,
                received_sequence: request.sequence,
            });
        }
        if let Some(prev_ts) = self.last_observed_at_ns
            && request.observed_at_ns.0 < prev_ts.0
            && (prev_ts.0 - request.observed_at_ns.0) > self.policy.max_clock_skew_ns
        {
            return Err(DetectorError::ClockSkewExceeded);
        }

        // FSS-121 critical pressure shedding: non-incident frames abstain explicitly at Rung5/Rung6
        // (`certifies_object_absence == false`); incident-critical frames continue executing!
        let shed_whole_frame = !request.is_incident_critical
            && matches!(
                request.pressure_rung,
                MediaDegradationRung::Rung5RejectNewOptionalWork
                    | MediaDegradationRung::Rung6MarkObservabilityDegraded
            );
        if shed_whole_frame {
            self.last_sequence = request.sequence;
            self.last_observed_at_ns = Some(
                self.last_observed_at_ns
                    .map_or(request.observed_at_ns, |prev| {
                        prev.max(request.observed_at_ns)
                    }),
            );
            self.frames_pressure_abstained = self.frames_pressure_abstained.saturating_add(1);
            let receipt = self.build_receipt(
                authority,
                request,
                privacy_mask_digest,
                DetectorExecutionOutcome::PressureShedAbstained {
                    rung: request.pressure_rung,
                },
                Vec::new(),
                0,
                0,
                0,
                KnowledgeState::NotObservable,
                Completeness::Partial,
            );
            self.record_idempotency(request, receipt.clone());
            return Ok(receipt);
        }

        // Validate dense head tensor shape `[N, 5 + C]` and dtype `F32`.
        let num_classes = self.policy.candidate.class_labels.len();
        let row_width = 5 + num_classes;
        if request.dense_head.dtype() != DType::F32 {
            return Err(DetectorError::MalformedTensorOrMask(
                "dense_head tensor must have DType::F32",
            ));
        }
        let head_dims = request.dense_head.shape().dims();
        if head_dims.len() != 2 || head_dims[1] != row_width || head_dims[0] > MAX_HEAD_PROPOSALS {
            return Err(DetectorError::MalformedTensorOrMask(
                "dense_head must have shape [N, 5 + C] within MAX_HEAD_PROPOSALS",
            ));
        }
        let num_proposals = head_dims[0];

        // Deterministic work charge check before processing proposals.
        let mut work_units = (num_proposals as u64)
            .checked_mul(row_width as u64)
            .and_then(|v| v.checked_add(1))
            .ok_or(DetectorError::WorkBudgetExhausted {
                requested: u64::MAX,
                budget: self.policy.per_frame_work_budget,
            })?;
        if work_units > self.policy.per_frame_work_budget {
            return Err(DetectorError::WorkBudgetExhausted {
                requested: work_units,
                budget: self.policy.per_frame_work_budget,
            });
        }

        let head_vals = request
            .dense_head
            .to_vec::<f32>()
            .map_err(|_| DetectorError::MalformedTensorOrMask("failed to read dense_head F32"))?;
        if head_vals.iter().any(|v| !v.is_finite()) {
            self.state = DetectorRunnerState::Quarantined;
            return Err(DetectorError::NonFiniteModelOutputQuarantined);
        }

        // Decode proposals, apply threshold, clip to image, and screen against privacy mask (INV-054).
        let mut candidates = Vec::new();
        let mut privacy_suppressed = 0u32;
        let iw = request.image_width;
        let ih = request.image_height;

        for prop_idx in 0..num_proposals {
            if prop_idx % 64 == 0 && is_cancelled() {
                self.state = DetectorRunnerState::Cancelled;
                return Err(DetectorError::Cancelled);
            }
            let row = &head_vals[prop_idx * row_width..(prop_idx + 1) * row_width];
            let cx = row[0];
            let cy = row[1];
            let bw = row[2];
            let bh = row[3];
            let obj = row[4];
            if bw <= 0.0 || bh <= 0.0 || obj <= 0.0 {
                continue;
            }
            let obj_clamped = obj.clamp(0.0, 1.0);

            // Best class for this proposal row (deterministic smallest-index tie-break).
            let mut best_cls = 0usize;
            let mut best_cls_score = -1.0f32;
            for (c_idx, &c_val) in row[5..].iter().enumerate() {
                if c_val > best_cls_score {
                    best_cls_score = c_val;
                    best_cls = c_idx;
                }
            }
            if best_cls_score <= 0.0 {
                continue;
            }
            let combined = (obj_clamped * best_cls_score.clamp(0.0, 1.0)).clamp(0.0, 1.0);
            let score_ppm = (combined * (SCORE_PPM_SCALE as f32)).round() as u32;
            if score_ppm < self.policy.score_threshold_ppm {
                continue;
            }

            let half_w = bw * 0.5;
            let half_h = bh * 0.5;
            let raw_x1 = (cx - half_w).floor();
            let raw_y1 = (cy - half_h).floor();
            let raw_x2 = (cx + half_w).ceil();
            let raw_y2 = (cy + half_h).ceil();
            if !raw_x1.is_finite()
                || !raw_y1.is_finite()
                || !raw_x2.is_finite()
                || !raw_y2.is_finite()
            {
                self.state = DetectorRunnerState::Quarantined;
                return Err(DetectorError::NonFiniteModelOutputQuarantined);
            }
            if raw_x2 <= 0.0 || raw_x1 >= iw as f32 || raw_y2 <= 0.0 || raw_y1 >= ih as f32 {
                continue;
            }
            let x1 = raw_x1.clamp(0.0, (iw - 1) as f32) as u32;
            let y1 = raw_y1.clamp(0.0, (ih - 1) as f32) as u32;
            let x2 = raw_x2.clamp(0.0, iw as f32) as u32;
            let y2 = raw_y2.clamp(0.0, ih as f32) as u32;
            if x2 <= x1 || y2 <= y1 {
                continue;
            }

            // INV-054 privacy-mask screening before leaving detector boundary:
            // if the box contains ANY denied pixel (0), suppress the candidate before emission!
            if box_touches_denied_privacy(request.privacy_allowed_mask, iw, x1, y1, x2, y2) {
                privacy_suppressed = privacy_suppressed.saturating_add(1);
                continue;
            }

            candidates.push(DetectorCandidateBox {
                class_id: best_cls as u32,
                x1,
                y1,
                x2,
                y2,
                score_ppm,
                proposal_index: prop_idx as u32,
                mask_summary: None,
            });
        }

        // Canonical class-aware NMS: exact deterministic total order.
        let mut kept = canonical_class_aware_nms(candidates, self.policy.nms_iou_threshold_ppm);

        // Hard output bound check: explicit truncation vs fail-closed refusal (NEVER silent!).
        let mut overflow_truncated = 0u32;
        if kept.len() > self.policy.max_detections_per_frame {
            if self.policy.allow_explicit_bounded_truncation {
                overflow_truncated = (kept.len() - self.policy.max_detections_per_frame) as u32;
                kept.truncate(self.policy.max_detections_per_frame);
            } else {
                return Err(DetectorError::OutputLimitExceeded {
                    observed: kept.len(),
                    max_allowed: self.policy.max_detections_per_frame,
                });
            }
        }

        // Optional instance-segmentation mask composition (with FSS-121 pressure mask-shedding!).
        let mask_shed_by_pressure = self.policy.candidate.capability
            == CandidateCapabilityKind::DetectorWithInstanceMasks
            && !request.is_incident_critical
            && request.pressure_rung >= MediaDegradationRung::Rung2ReduceSemanticRefinement;

        if self.policy.candidate.capability == CandidateCapabilityKind::DetectorWithInstanceMasks
            && !mask_shed_by_pressure
        {
            let Some(masks) = &request.mask_tensors else {
                return Err(DetectorError::MalformedTensorOrMask(
                    "DetectorWithInstanceMasks requires mask_tensors when not pressure-shed",
                ));
            };
            let mask_work = compose_instance_masks(
                &mut kept,
                masks,
                iw,
                ih,
                request.privacy_allowed_mask,
                self.policy.mask_threshold_ppm,
                self.policy.per_frame_work_budget.saturating_sub(work_units),
                &mut self.state,
            )?;
            work_units = work_units.saturating_add(mask_work);
        }

        // Post-compute generation fence & cancellation check before publishing receipt.
        let post_gen = current_generation();
        if post_gen != self.leased_generation {
            return Err(DetectorError::StaleGeneration {
                leased: self.leased_generation,
                current: post_gen,
            });
        }
        if is_cancelled() {
            self.state = DetectorRunnerState::Cancelled;
            return Err(DetectorError::Cancelled);
        }

        self.last_sequence = request.sequence;
        self.last_observed_at_ns = Some(
            self.last_observed_at_ns
                .map_or(request.observed_at_ns, |prev| {
                    prev.max(request.observed_at_ns)
                }),
        );
        self.total_detections_emitted = self
            .total_detections_emitted
            .saturating_add(kept.len() as u64);
        self.total_privacy_suppressed = self
            .total_privacy_suppressed
            .saturating_add(u64::from(privacy_suppressed));
        self.total_work_units = self.total_work_units.saturating_add(work_units);

        let (outcome, completeness) = if mask_shed_by_pressure {
            self.frames_mask_shed = self.frames_mask_shed.saturating_add(1);
            (
                DetectorExecutionOutcome::DegradedBoxOnlyMaskShed {
                    rung: request.pressure_rung,
                },
                Completeness::Partial,
            )
        } else {
            self.frames_completed = self.frames_completed.saturating_add(1);
            let comp = if overflow_truncated > 0 {
                Completeness::Bounded
            } else {
                Completeness::Complete
            };
            (DetectorExecutionOutcome::Completed, comp)
        };

        let ks = if self.policy.candidate.calibration_generation.is_some() {
            KnowledgeState::Estimated
        } else {
            // Uncalibrated model detections remain explicitly Estimated/derived, never Known ground truth!
            KnowledgeState::Estimated
        };

        let receipt = self.build_receipt(
            authority,
            request,
            privacy_mask_digest,
            outcome,
            kept,
            privacy_suppressed,
            overflow_truncated,
            work_units,
            ks,
            completeness,
        );
        self.record_idempotency(request, receipt.clone());
        Ok(receipt)
    }

    /// Cleanly drains the runner and emits a sealed [`DetectorCandidateDrainAudit`].
    ///
    /// # Errors
    /// Returns [`DetectorError`] if already drained, quarantined, or indeterminate.
    pub fn finish(&mut self) -> Result<DetectorCandidateDrainAudit, DetectorError> {
        match self.state {
            DetectorRunnerState::Active | DetectorRunnerState::Cancelled => {}
            DetectorRunnerState::Drained => return Err(DetectorError::AlreadyDrained),
            DetectorRunnerState::Quarantined => return Err(DetectorError::Quarantined),
            DetectorRunnerState::Indeterminate => return Err(DetectorError::Indeterminate),
        }
        let terminal = if self.state == DetectorRunnerState::Cancelled {
            DetectorRunnerState::Cancelled
        } else {
            DetectorRunnerState::Drained
        };
        self.state = DetectorRunnerState::Drained;
        Ok(DetectorCandidateDrainAudit {
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            score_space_digest: self.score_space_digest,
            terminal_state: terminal,
            frames_completed: self.frames_completed,
            frames_mask_shed: self.frames_mask_shed,
            frames_pressure_abstained: self.frames_pressure_abstained,
            frames_replayed: self.frames_replayed,
            total_detections_emitted: self.total_detections_emitted,
            total_privacy_suppressed: self.total_privacy_suppressed,
            total_work_units: self.total_work_units,
            last_sequence: self.last_sequence,
            last_receipt_digest: self.last_receipt_digest,
            may_claim_source_evidence: false,
            grants_effect_authority: false,
            certifies_object_absence: false,
            production_pure_rust_only: true,
        })
    }

    fn ensure_active(&self) -> Result<(), DetectorError> {
        match self.state {
            DetectorRunnerState::Active => Ok(()),
            DetectorRunnerState::Cancelled => Err(DetectorError::Cancelled),
            DetectorRunnerState::Drained => Err(DetectorError::AlreadyDrained),
            DetectorRunnerState::Quarantined => Err(DetectorError::Quarantined),
            DetectorRunnerState::Indeterminate => Err(DetectorError::Indeterminate),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_receipt(
        &self,
        authority: &DetectorAuthority,
        request: &DetectorFrameRequest<'_>,
        privacy_mask_digest: ContentDigest,
        outcome: DetectorExecutionOutcome,
        detections: Vec<DetectorCandidateBox>,
        privacy_suppressed_candidates: u32,
        overflow_truncated_count: u32,
        work_units_charged: u64,
        knowledge_state: KnowledgeState,
        completeness: Completeness,
    ) -> DetectorCandidateReceipt {
        DetectorCandidateReceipt {
            sequence: request.sequence,
            idempotency_key: request.idempotency_key,
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            principal: authority.principal.clone(),
            contract_basis_digest: self.policy.contract_basis_digest,
            policy_digest: self.policy_digest,
            privacy_policy_digest: self.policy.privacy_policy_digest,
            score_space_digest: self.score_space_digest,
            source_custody_root: request.source_custody_root,
            input_tensor_digest: request.input_tensor_digest,
            privacy_mask_digest,
            observed_at_ns: request.observed_at_ns,
            outcome,
            detections,
            privacy_suppressed_candidates,
            overflow_truncated_count,
            work_units_charged,
            pressure_rung: request.pressure_rung,
            resource_pressure: request.resource_pressure,
            is_calibrated: self.policy.candidate.calibration_generation.is_some(),
            knowledge_state,
            provenance_class: ProvenanceClass::Derived,
            completeness,
            may_claim_source_evidence: false,
            grants_effect_authority: false,
            certifies_object_absence: false,
            establishes_person_identity: false,
            production_pure_rust_only: true,
        }
    }

    fn record_idempotency(
        &mut self,
        request: &DetectorFrameRequest<'_>,
        receipt: DetectorCandidateReceipt,
    ) {
        self.last_receipt_digest = receipt.receipt_digest();
        if self.idempotency_cache.len() >= MAX_DETECTOR_IDEMPOTENCY_ENTRIES
            && let Some(oldest) = self.idempotency_cache.keys().next().copied()
        {
            self.idempotency_cache.remove(&oldest);
        }
        self.idempotency_cache.insert(
            request.idempotency_key,
            (request.input_tensor_digest, receipt),
        );
    }
}

/// Deterministic canonical class-aware NMS with exact integer IoU comparison.
#[must_use]
pub fn canonical_class_aware_nms(
    mut boxes: Vec<DetectorCandidateBox>,
    iou_threshold_ppm: u32,
) -> Vec<DetectorCandidateBox> {
    boxes.sort_by(|a, b| {
        b.score_ppm
            .cmp(&a.score_ppm)
            .then_with(|| a.class_id.cmp(&b.class_id))
            .then_with(|| a.x1.cmp(&b.x1))
            .then_with(|| a.y1.cmp(&b.y1))
            .then_with(|| a.x2.cmp(&b.x2))
            .then_with(|| a.y2.cmp(&b.y2))
            .then_with(|| a.proposal_index.cmp(&b.proposal_index))
    });
    let mut kept: Vec<DetectorCandidateBox> = Vec::new();
    for cand in boxes {
        let suppressed = kept
            .iter()
            .any(|k| k.class_id == cand.class_id && box_iou_ppm(k, &cand) >= iou_threshold_ppm);
        if !suppressed {
            kept.push(cand);
        }
    }
    kept
}

/// Exact integer IoU in parts-per-million (`0..=1_000_000`) between two axis-aligned boxes.
#[must_use]
pub fn box_iou_ppm(a: &DetectorCandidateBox, b: &DetectorCandidateBox) -> u32 {
    let ix1 = a.x1.max(b.x1);
    let iy1 = a.y1.max(b.y1);
    let ix2 = a.x2.min(b.x2);
    let iy2 = a.y2.min(b.y2);
    if ix2 <= ix1 || iy2 <= iy1 {
        return 0;
    }
    let inter = u128::from(ix2 - ix1) * u128::from(iy2 - iy1);
    let area_a = u128::from(a.x2 - a.x1) * u128::from(a.y2 - a.y1);
    let area_b = u128::from(b.x2 - b.x1) * u128::from(b.y2 - b.y1);
    let union = area_a + area_b - inter;
    if union == 0 {
        return 0;
    }
    ((inter * u128::from(SCORE_PPM_SCALE)) / union) as u32
}

fn box_touches_denied_privacy(
    allowed_mask: &[u8],
    image_width: u32,
    x1: u32,
    y1: u32,
    x2: u32,
    y2: u32,
) -> bool {
    let w = image_width as usize;
    for y in (y1 as usize)..(y2 as usize) {
        let row_start = y * w;
        for x in (x1 as usize)..(x2 as usize) {
            if allowed_mask[row_start + x] == 0 {
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn compose_instance_masks(
    kept: &mut [DetectorCandidateBox],
    masks: &InstanceMaskTensors<'_>,
    image_width: u32,
    image_height: u32,
    allowed_mask: &[u8],
    mask_threshold_ppm: u32,
    remaining_budget: u64,
    runner_state: &mut DetectorRunnerState,
) -> Result<u64, DetectorError> {
    if masks.prototypes.dtype() != DType::F32 || masks.coefficients.dtype() != DType::F32 {
        return Err(DetectorError::MalformedTensorOrMask(
            "mask prototype and coefficient tensors must have DType::F32",
        ));
    }
    let p_dims = masks.prototypes.shape().dims();
    let c_dims = masks.coefficients.shape().dims();
    if p_dims.len() != 3
        || c_dims.len() != 2
        || p_dims[0] == 0
        || p_dims[0] > MAX_MASK_PROTOTYPES
        || p_dims[1] == 0
        || p_dims[1] > MAX_MASK_DIM
        || p_dims[2] == 0
        || p_dims[2] > MAX_MASK_DIM
        || c_dims[0] > MAX_HEAD_PROPOSALS
        || c_dims[1] != p_dims[0]
    {
        return Err(DetectorError::MalformedTensorOrMask(
            "invalid prototype [P, MH, MW] or coefficient [N, P] shape",
        ));
    }
    let (p_cnt, mh, mw) = (p_dims[0], p_dims[1], p_dims[2]);
    let compose_work = (kept.len() as u64)
        .checked_mul((p_cnt * mh * mw) as u64)
        .ok_or(DetectorError::WorkBudgetExhausted {
            requested: u64::MAX,
            budget: remaining_budget,
        })?;
    let load_work = ((p_cnt * mh * mw) as u64)
        .checked_add((c_dims[0] * p_cnt) as u64)
        .ok_or(DetectorError::WorkBudgetExhausted {
            requested: u64::MAX,
            budget: remaining_budget,
        })?;
    let work_needed = compose_work.max(load_work);
    if work_needed > remaining_budget {
        return Err(DetectorError::WorkBudgetExhausted {
            requested: work_needed,
            budget: remaining_budget,
        });
    }

    let protos = masks
        .prototypes
        .to_vec::<f32>()
        .map_err(|_| DetectorError::MalformedTensorOrMask("failed to read prototype tensor"))?;
    let coeffs = masks
        .coefficients
        .to_vec::<f32>()
        .map_err(|_| DetectorError::MalformedTensorOrMask("failed to read coefficient tensor"))?;
    if protos.iter().any(|v| !v.is_finite()) || coeffs.iter().any(|v| !v.is_finite()) {
        *runner_state = DetectorRunnerState::Quarantined;
        return Err(DetectorError::NonFiniteModelOutputQuarantined);
    }

    let thresh_f = (mask_threshold_ppm as f32) / (SCORE_PPM_SCALE as f32);
    for det in kept.iter_mut() {
        let row_idx = det.proposal_index as usize;
        if row_idx >= c_dims[0] {
            return Err(DetectorError::MalformedTensorOrMask(
                "proposal_index out of mask coefficient bounds",
            ));
        }
        let coeff_row = &coeffs[row_idx * p_cnt..(row_idx + 1) * p_cnt];
        let mut binary = vec![0u8; mh * mw];
        let mut fg_cells = 0u32;

        for my in 0..mh {
            let img_y = ((my as u64 * u64::from(image_height)) / (mh as u64)) as u32;
            for mx in 0..mw {
                let img_x = ((mx as u64 * u64::from(image_width)) / (mw as u64)) as u32;
                let inside_box =
                    img_x >= det.x1 && img_x < det.x2 && img_y >= det.y1 && img_y < det.y2;
                let allowed = allowed_mask[(img_y * image_width + img_x) as usize] == 1;
                if !inside_box || !allowed {
                    continue;
                }
                let mut acc = 0.0f32;
                for (p, &c) in coeff_row.iter().enumerate() {
                    acc += c * protos[p * mh * mw + my * mw + mx];
                }
                if !acc.is_finite() {
                    *runner_state = DetectorRunnerState::Quarantined;
                    return Err(DetectorError::NonFiniteModelOutputQuarantined);
                }
                let prob = 1.0f32 / (1.0f32 + (-acc).exp());
                if prob >= thresh_f {
                    binary[my * mw + mx] = 1;
                    fg_cells = fg_cells.saturating_add(1);
                }
            }
        }
        det.mask_summary = Some(InstanceMaskSummary {
            mask_width: mw as u32,
            mask_height: mh as u32,
            foreground_cells: fg_cells,
            binary_mask_digest: ContentDigest::sha256(&binary),
        });
    }
    Ok(work_needed)
}

fn contains_latest_alias(value: &str) -> bool {
    value
        .trim()
        .to_ascii_lowercase()
        .split(|c: char| matches!(c, ':' | '/' | '-' | '_' | '.' | '@' | '+') || c.is_whitespace())
        .any(|tok| tok == "latest")
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fss_tensor::{Shape, Tensor};

    fn unit_policy() -> DetectorCandidatePolicy {
        DetectorCandidatePolicy {
            candidate: DetectorSegmenterCandidate {
                model_id: "MOD-DET-UNIT-001".to_owned(),
                model_generation: "yolox-unit-v1.0.0".to_owned(),
                capability: CandidateCapabilityKind::BoxDetector,
                package_root: ContentDigest::sha256(b"det-unit-pkg"),
                ir_digest: ContentDigest::sha256(b"det-unit-ir"),
                preprocess_generation: "prep:rgb-64-v1".to_owned(),
                numeric_generation: "f32-ref-v1".to_owned(),
                kernel_generation: "fss-det-ref:v1".to_owned(),
                memory_plan_digest: ContentDigest::sha256(b"det-unit-mem"),
                calibration_generation: None,
                license_id: "Apache-2.0".to_owned(),
                offline_only_verified: true,
                license_approved: true,
                production_pure_rust_only: true,
                class_labels: vec!["person".to_owned()],
            },
            score_threshold_ppm: 500_000,
            nms_iou_threshold_ppm: 450_000,
            mask_threshold_ppm: 500_000,
            max_detections_per_frame: 16,
            allow_explicit_bounded_truncation: true,
            per_frame_work_budget: 10_000,
            scheduling_lane: MediaSchedulingLane::Interactive,
            contract_basis_digest: ContentDigest::sha256(b"det-unit-basis"),
            privacy_policy_digest: ContentDigest::sha256(b"det-unit-privacy"),
            max_clock_skew_ns: 5_000_000,
        }
    }

    fn unit_auth(policy: &DetectorCandidatePolicy) -> DetectorAuthority {
        DetectorAuthority {
            authorized: true,
            principal: "principal:det-unit".to_owned(),
            privacy_mask_applied_before_inference: true,
            contract_basis_digest: policy.contract_basis_digest,
            privacy_policy_digest: policy.privacy_policy_digest,
        }
    }

    #[test]
    fn finite_box_overflow_quarantines_and_checkpoint_merges_keys_sorted()
    -> Result<(), Box<dyn std::error::Error>> {
        let policy = unit_policy();
        let auth = unit_auth(&policy);
        let mask = vec![1u8; 16 * 16];

        // 1. Finite cx/bw whose sum overflows f32 to +Inf must quarantine instead of clamping.
        let mut runner =
            DetectorSegmenterRunner::new(&auth, 7, Generation(1), policy.clone(), None)?;
        let overflow_head = Tensor::from_values(
            Shape::new(vec![1, 6])?,
            &[f32::MAX, 8.0, f32::MAX, 4.0, 0.95, 0.95],
            Generation::GENESIS,
        )?;
        let overflow_req = DetectorFrameRequest {
            sequence: 1,
            idempotency_key: 100,
            observed_at_ns: TimestampNs(1_000_000),
            source_custody_root: ContentDigest::sha256(b"src:ovf"),
            input_tensor_digest: ContentDigest::sha256(b"in:ovf"),
            image_width: 16,
            image_height: 16,
            privacy_allowed_mask: &mask,
            dense_head: &overflow_head,
            mask_tensors: None,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        };
        assert_eq!(
            runner.execute_frame(&auth, &overflow_req, || Generation(1), || false),
            Err(DetectorError::NonFiniteModelOutputQuarantined)
        );
        assert_eq!(runner.state(), DetectorRunnerState::Quarantined);

        // 2. Resuming with high idempotency key (200) and then executing a lower key (50) must
        // emit canonically sorted entries that round-trip through decode_canonical().
        let mut r1 = DetectorSegmenterRunner::new(&auth, 8, Generation(1), policy.clone(), None)?;
        let ok_head = Tensor::from_values(
            Shape::new(vec![1, 6])?,
            &[8.0_f32, 8.0, 4.0, 4.0, 0.9, 0.9],
            Generation::GENESIS,
        )?;
        let req_high = DetectorFrameRequest {
            sequence: 1,
            idempotency_key: 200,
            observed_at_ns: TimestampNs(1_000_000),
            source_custody_root: ContentDigest::sha256(b"src:1"),
            input_tensor_digest: ContentDigest::sha256(b"in:1"),
            image_width: 16,
            image_height: 16,
            privacy_allowed_mask: &mask,
            dense_head: &ok_head,
            mask_tensors: None,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        };
        let _ = r1.execute_frame(&auth, &req_high, || Generation(1), || false)?;
        let cp1 =
            DetectorCandidateCheckpoint::decode_canonical(&r1.checkpoint().encode_canonical())?;
        let mut r2 = DetectorSegmenterRunner::resume_from_checkpoint(&auth, policy, None, &cp1)?;
        let mut req_low = req_high;
        req_low.sequence = 2;
        req_low.idempotency_key = 50;
        req_low.observed_at_ns = TimestampNs(2_000_000);
        let _ = r2.execute_frame(&auth, &req_low, || Generation(1), || false)?;
        let cp2 = r2.checkpoint();
        assert_eq!(cp2.idempotency_entries.len(), 2);
        assert_eq!(cp2.idempotency_entries[0].0, 50);
        assert_eq!(cp2.idempotency_entries[1].0, 200);
        let decoded2 = DetectorCandidateCheckpoint::decode_canonical(&cp2.encode_canonical())?;
        assert_eq!(decoded2, cp2);

        // 3. Truncated wire with oversized count must be rejected before pre-allocation.
        let mut raw = cp2.encode_canonical();
        // Truncate midway so count cannot be satisfied by remaining wire bytes.
        raw.truncate(raw.len() - 40);
        assert_eq!(
            DetectorCandidateCheckpoint::decode_canonical(&raw),
            Err(DetectorError::CorruptCheckpoint)
        );
        Ok(())
    }
}
