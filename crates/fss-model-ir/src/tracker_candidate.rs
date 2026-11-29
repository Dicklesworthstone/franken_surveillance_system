#![forbid(unsafe_code)]
//! First pure-Rust multi-object tracker candidate integration contract (`FSS-077` / `fss-x4a.15.2`, `WP-090`).
//!
//! Composes directly with [`crate::detector_segmenter`] (`FSS-076`) and implements the registered
//! `COST-TRACK-001` semantic steps (`predict`, `gate`, `assign`, `update`, `retire`, `publish_delta`)
//! in deterministic, overflow-checked integer pure Rust (`#![forbid(unsafe_code)]`, zero
//! foreign-runtime fallback):
//!
//! 1. **Exact multi-axis generation & score-space pinning (`INV-044`, `INV-045`, `MODEL-INV-006`):**
//!    Binds immutable non-`"latest"` `tracker_generation`, upstream `DetectorCandidatePolicy` digest,
//!    exact `MODEL-INV-006` `score_space_digest`, `preprocess_generation`, `numeric_generation`,
//!    `kernel_generation`, optional `calibration_generation`, license, and `offline_only_verified`.
//!    Cross-generation or mismatched detector receipts fail closed unconditionally.
//! 2. **Deterministic two-stage motion-predicted IoU association (ByteTrack-style reference):**
//!    Uses exact quarter-pixel integer constant-velocity prediction (bit-identical across every CPU),
//!    overflow-safe `u128` IoU parts-per-million gating (`0..=1_000_000`), two-stage high/low
//!    confidence matching with CGSE canonical tie-breaking, and non-renumbered monotonic track IDs.
//! 3. **Honest coverage-gap, occlusion, and `FSS-121` pressure handling (`INV-002`, `INV-005`, `INV-016`):**
//!    When upstream `FSS-076` abstained (`PressureShedAbstained` / `KnowledgeState::NotObservable`)
//!    or tracking itself sheds under `Rung5..=Rung6` for non-incident streams, active tracks are
//!    preserved as `OccludedOrLost` (`KnowledgeState::NotObservable`) without prematurely retiring
//!    them or claiming the tracked object departed (`certifies_object_absence == false`).
//! 4. **Strict plane separation & identity non-overclaiming (`INV-010`, `INV-013`, `INV-028`, `INV-029`):**
//!    Every receipt and audit enforces `may_claim_source_evidence == false`,
//!    `grants_effect_authority == false`, `certifies_object_absence == false`,
//!    `establishes_person_identity == false`, and `production_pure_rust_only == true`. Within-camera
//!    track IDs are local continuity hypotheses, never verified person identities.

use core::fmt;
use std::collections::BTreeMap;
use std::error::Error;

use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{
    CanonicalDecoder, CanonicalEncoder, Completeness, ContentDigest, Generation, KnowledgeState,
    ProvenanceClass, ResourcePressure, TimestampNs,
};

use crate::detector_segmenter::{
    DetectorCandidateBox, DetectorCandidateReceipt, DetectorExecutionOutcome, SCORE_PPM_SCALE,
};

/// Canonical digest domain for tracker candidate policies (`FSS-077`).
pub const TRACKER_CANDIDATE_POLICY_DOMAIN: &str = "fss.tracker_candidate_policy.v1";

/// Canonical digest domain for per-frame tracker candidate receipts (`FSS-077`).
pub const TRACKER_CANDIDATE_RECEIPT_DOMAIN: &str = "fss.tracker_candidate_receipt.v1";

/// Canonical digest domain for terminal tracker drain audits (`FSS-077`).
pub const TRACKER_CANDIDATE_AUDIT_DOMAIN: &str = "fss.tracker_candidate_audit.v1";

/// Immutable integration kernel generation label (`FSS-077`).
pub const TRACKER_INTEGRATION_GENERATION: &str = "fss-model-ir:tracker-candidate-ref:v1";

/// Binary checkpoint wire magic (`FSS-077`).
pub const TRACKER_CHECKPOINT_MAGIC: [u8; 4] = *b"TRKC";

/// Supported checkpoint wire version.
pub const TRACKER_CHECKPOINT_VERSION: u16 = 1;

/// Maximum UTF-8 bytes allowed for bounded identifiers and labels.
pub const MAX_TRACKER_ID_BYTES: usize = 128;

/// Maximum concurrent active tracks permitted in one within-camera tracker session.
pub const MAX_ACTIVE_TRACKS: usize = 512;

/// Maximum idempotency entries retained in one tracker session.
pub const MAX_TRACKER_IDEMPOTENCY_ENTRIES: usize = 512;

/// Fixed-point subpixel multiplier (quarter-pixel units for exact integer velocity math).
pub const SUBPIXEL_SCALE: i64 = 4;

/// Complete immutable identity of one pure-Rust tracker candidate (`INV-044`, `INV-045`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackerCandidateDescriptor {
    /// Registered tracker identity (e.g., `"MOD-BYTETRACK-REF-001"`).
    pub tracker_id: String,
    /// Immutable generation tag (floating `"latest"` aliases are unconditionally refused!).
    pub tracker_generation: String,
    /// Pinned upstream `FSS-076` [`crate::detector_segmenter::DetectorCandidatePolicy`] digest.
    pub bound_detector_policy_digest: ContentDigest,
    /// Pinned upstream `MODEL-INV-006` detector `score_space_digest`.
    pub bound_score_space_digest: ContentDigest,
    /// Immutable preprocess generation tag.
    pub preprocess_generation: String,
    /// Immutable numeric arithmetic generation tag (e.g., `"i64-qpixel-u128-iou-v1"`).
    pub numeric_generation: String,
    /// Immutable pure-Rust kernel generation tag.
    pub kernel_generation: String,
    /// Optional calibration table generation (`None` => tracks explicitly marked uncalibrated!).
    pub calibration_generation: Option<String>,
    /// Approved SPDX license identifier.
    pub license_id: String,
    /// Must be `true`: verified offline-only artifact (`MODEL-INV-007`).
    pub offline_only_verified: bool,
    /// Must be `true`: approved production license.
    pub license_approved: bool,
    /// Must be `true`: pure-Rust production execution with zero foreign runtime fallback.
    pub production_pure_rust_only: bool,
}

fn is_valid_non_latest_id(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || s.len() > MAX_TRACKER_ID_BYTES || s.chars().any(char::is_control) {
        return false;
    }
    !trimmed
        .split(|c: char| matches!(c, ':' | '/' | '-' | '_' | '.' | '@' | '+') || c.is_whitespace())
        .any(|token| token.eq_ignore_ascii_case("latest"))
}

impl TrackerCandidateDescriptor {
    /// Validates immutability, non-`"latest"`, non-lab digests, and pure-Rust closure locks.
    ///
    /// # Errors
    /// Returns [`TrackerError::InvalidCandidate`] or [`TrackerError::LabDigestRefused`].
    pub fn validate(&self) -> Result<(), TrackerError> {
        if self.bound_detector_policy_digest.is_laboratory()
            || self.bound_score_space_digest.is_laboratory()
        {
            return Err(TrackerError::LabDigestRefused);
        }
        if !is_valid_non_latest_id(&self.tracker_id)
            || !is_valid_non_latest_id(&self.tracker_generation)
            || !is_valid_non_latest_id(&self.preprocess_generation)
            || !is_valid_non_latest_id(&self.numeric_generation)
            || !is_valid_non_latest_id(&self.kernel_generation)
            || !is_valid_non_latest_id(&self.license_id)
        {
            return Err(TrackerError::InvalidCandidate(
                "tracker identifiers/generations must be non-empty, bounded, and never 'latest'",
            ));
        }
        if let Some(cal) = &self.calibration_generation
            && !is_valid_non_latest_id(cal)
        {
            return Err(TrackerError::InvalidCandidate(
                "calibration_generation must be non-empty, bounded, and never 'latest'",
            ));
        }
        if !self.offline_only_verified {
            return Err(TrackerError::InvalidCandidate(
                "offline_only_verified must be true (MODEL-INV-007)",
            ));
        }
        if !self.license_approved {
            return Err(TrackerError::InvalidCandidate(
                "license_approved must be true",
            ));
        }
        if !self.production_pure_rust_only {
            return Err(TrackerError::InvalidCandidate(
                "production_pure_rust_only must be true",
            ));
        }
        Ok(())
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.tracker_id);
        enc.text(&self.tracker_generation);
        enc.digest(self.bound_detector_policy_digest);
        enc.digest(self.bound_score_space_digest);
        enc.text(&self.preprocess_generation);
        enc.text(&self.numeric_generation);
        enc.text(&self.kernel_generation);
        match &self.calibration_generation {
            Some(cal) => {
                enc.bool(true);
                enc.text(cal);
            }
            None => enc.bool(false),
        }
        enc.text(&self.license_id);
        enc.bool(self.offline_only_verified);
        enc.bool(self.license_approved);
        enc.bool(self.production_pure_rust_only);
    }
}

/// Complete digest-pinned policy for one pure-Rust within-camera tracker candidate (`FSS-077`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackerCandidatePolicy {
    /// Bound immutable tracker candidate descriptor.
    pub candidate: TrackerCandidateDescriptor,
    /// Stage-1 high-confidence detection score threshold (`1..=1_000_000` ppm).
    pub high_score_threshold_ppm: u32,
    /// Stage-2 low-confidence recovery detection threshold (`1..high_score_threshold_ppm` ppm).
    pub low_score_threshold_ppm: u32,
    /// Minimum IoU (`1..=1_000_000` ppm) required for Stage-1 high-confidence matching.
    pub first_stage_min_iou_ppm: u32,
    /// Minimum IoU (`1..=1_000_000` ppm) required for Stage-2 low-confidence recovery matching.
    pub second_stage_min_iou_ppm: u32,
    /// Minimum detection score (`>= high_score_threshold_ppm`) required to spawn a new `Tentative` track.
    pub new_track_min_score_ppm: u32,
    /// Consecutive matched frames required to promote `Tentative -> Confirmed` (`1..=64`).
    pub confirm_hits: u32,
    /// Consecutive missed frames permitted in `OccludedOrLost` before `Retired` (`1..=256`).
    pub max_missed_frames: u32,
    /// Whether matching requires identical `class_id` (prevents silent cross-class identity drift).
    pub require_same_class_match: bool,
    /// Hard ceiling on simultaneous active tracks (`1..=MAX_ACTIVE_TRACKS`).
    pub max_active_tracks: usize,
    /// Hard per-frame work budget (`COST-TRACK-001` predict + gate + assign + update + retire).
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

impl TrackerCandidatePolicy {
    /// Validates candidate, thresholds, bounds, and non-laboratory digests.
    ///
    /// # Errors
    /// Returns [`TrackerError::InvalidPolicy`], [`TrackerError::InvalidCandidate`], or
    /// [`TrackerError::LabDigestRefused`].
    pub fn validate(&self) -> Result<(), TrackerError> {
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(TrackerError::LabDigestRefused);
        }
        self.candidate.validate()?;
        if self.low_score_threshold_ppm == 0
            || self.high_score_threshold_ppm <= self.low_score_threshold_ppm
            || self.high_score_threshold_ppm > SCORE_PPM_SCALE
        {
            return Err(TrackerError::InvalidPolicy(
                "require 0 < low_score_threshold_ppm < high_score_threshold_ppm <= 1_000_000",
            ));
        }
        if self.new_track_min_score_ppm < self.high_score_threshold_ppm
            || self.new_track_min_score_ppm > SCORE_PPM_SCALE
        {
            return Err(TrackerError::InvalidPolicy(
                "new_track_min_score_ppm must lie in high_score_threshold_ppm..=1_000_000",
            ));
        }
        if self.first_stage_min_iou_ppm == 0
            || self.first_stage_min_iou_ppm > SCORE_PPM_SCALE
            || self.second_stage_min_iou_ppm == 0
            || self.second_stage_min_iou_ppm > SCORE_PPM_SCALE
        {
            return Err(TrackerError::InvalidPolicy(
                "IoU thresholds must lie in 1..=1_000_000",
            ));
        }
        if self.confirm_hits == 0 || self.confirm_hits > 64 {
            return Err(TrackerError::InvalidPolicy(
                "confirm_hits must lie in 1..=64",
            ));
        }
        if self.max_missed_frames == 0 || self.max_missed_frames > 256 {
            return Err(TrackerError::InvalidPolicy(
                "max_missed_frames must lie in 1..=256",
            ));
        }
        if self.max_active_tracks == 0 || self.max_active_tracks > MAX_ACTIVE_TRACKS {
            return Err(TrackerError::InvalidPolicy(
                "max_active_tracks must lie in 1..=MAX_ACTIVE_TRACKS",
            ));
        }
        if self.per_frame_work_budget == 0 {
            return Err(TrackerError::InvalidPolicy(
                "per_frame_work_budget must be positive",
            ));
        }
        if self.max_clock_skew_ns < 0 {
            return Err(TrackerError::InvalidPolicy(
                "max_clock_skew_ns must be non-negative",
            ));
        }
        Ok(())
    }

    /// Canonical SHA-256 policy digest (`SCHEMA-DOMAIN-TRACKER-CANDIDATE-POLICY-001`).
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(TRACKER_CANDIDATE_POLICY_DOMAIN);
        enc.text(TRACKER_INTEGRATION_GENERATION);
        self.candidate.encode_into(&mut enc);
        enc.u32(self.high_score_threshold_ppm);
        enc.u32(self.low_score_threshold_ppm);
        enc.u32(self.first_stage_min_iou_ppm);
        enc.u32(self.second_stage_min_iou_ppm);
        enc.u32(self.new_track_min_score_ppm);
        enc.u32(self.confirm_hits);
        enc.u32(self.max_missed_frames);
        enc.bool(self.require_same_class_match);
        enc.u32(self.max_active_tracks as u32);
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

/// Explicit per-call capability & privacy-projection authority (`INV-054`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackerAuthority {
    /// Explicit tracking authorization bit.
    pub authorized: bool,
    /// Non-empty bounded principal identity.
    pub principal: String,
    /// Must be `true`: upstream detections already passed pre-inference privacy masking.
    pub privacy_projection_verified: bool,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
}

impl TrackerAuthority {
    /// Validates explicit authority and pinned digests against policy.
    ///
    /// # Errors
    /// Returns [`TrackerError::Unauthorized`], [`TrackerError::PrivacyProjectionMissing`],
    /// [`TrackerError::ContractBasisMismatch`], or [`TrackerError::LabDigestRefused`].
    pub fn validate_against(&self, policy: &TrackerCandidatePolicy) -> Result<(), TrackerError> {
        if !self.authorized
            || self.principal.trim().is_empty()
            || self.principal.len() > MAX_TRACKER_ID_BYTES
        {
            return Err(TrackerError::Unauthorized);
        }
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(TrackerError::LabDigestRefused);
        }
        if self.contract_basis_digest != policy.contract_basis_digest {
            return Err(TrackerError::ContractBasisMismatch);
        }
        if !self.privacy_projection_verified
            || self.privacy_policy_digest != policy.privacy_policy_digest
        {
            return Err(TrackerError::PrivacyProjectionMissing);
        }
        Ok(())
    }
}

/// Lifecycle state of [`TrackerCandidateRunner`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrackerRunnerState {
    /// Accepting bounded detector receipts under active generation lease.
    Active = 1,
    /// Cooperatively cancelled; awaiting terminal drain.
    Cancelled = 2,
    /// Cleanly drained and terminal.
    Drained = 3,
    /// Permanently quarantined fail-closed.
    Quarantined = 4,
    /// Ambiguous handoff state requiring explicit reconciliation.
    Indeterminate = 5,
}

impl TrackerRunnerState {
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

/// Lifecycle state of an individual within-camera track hypothesis.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrackLifecycleState {
    /// Newly spawned track below `confirm_hits` (provisional only).
    Tentative = 1,
    /// Track confirmed by `>= confirm_hits` matched observations.
    Confirmed = 2,
    /// Track currently unobserved (occluded or upstream coverage gap; `KnowledgeState::NotObservable`).
    OccludedOrLost = 3,
    /// Track retired after exceeding `max_missed_frames` under observable frames.
    Retired = 4,
}

impl TrackLifecycleState {
    /// Numeric tag for canonical encoding.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tentative => "tentative",
            Self::Confirmed => "confirmed",
            Self::OccludedOrLost => "occluded_or_lost",
            Self::Retired => "retired",
        }
    }
}

/// Axis-aligned integer bounding box.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrackBoundingBox {
    /// Inclusive left coordinate.
    pub x1: u32,
    /// Inclusive top coordinate.
    pub y1: u32,
    /// Exclusive right coordinate (`x1 < x2`).
    pub x2: u32,
    /// Exclusive bottom coordinate (`y1 < y2`).
    pub y2: u32,
}

impl TrackBoundingBox {
    /// Construct a validated bounding box (`x1 < x2 && y1 < y2`).
    #[must_use]
    pub fn from_det(det: &DetectorCandidateBox) -> Option<Self> {
        if det.x1 < det.x2 && det.y1 < det.y2 {
            Some(Self {
                x1: det.x1,
                y1: det.y1,
                x2: det.x2,
                y2: det.y2,
            })
        } else {
            None
        }
    }

    /// Quarter-pixel center `(cx_q, cy_q)` and dimensions `(w, h)`.
    #[must_use]
    pub const fn center_qpixel(&self) -> (i64, i64, u32, u32) {
        let w = self.x2 - self.x1;
        let h = self.y2 - self.y1;
        let cx_q = (self.x1 as i64) * SUBPIXEL_SCALE + (w as i64) * (SUBPIXEL_SCALE / 2);
        let cy_q = (self.y1 as i64) * SUBPIXEL_SCALE + (h as i64) * (SUBPIXEL_SCALE / 2);
        (cx_q, cy_q, w, h)
    }

    /// Reconstruct clamped integer box from quarter-pixel center and dimensions.
    #[must_use]
    pub fn from_center_qpixel(
        cx_q: i64,
        cy_q: i64,
        w: u32,
        h: u32,
        img_w: u32,
        img_h: u32,
    ) -> Self {
        let w_clamped = w.clamp(1, img_w.max(1));
        let h_clamped = h.clamp(1, img_h.max(1));
        let half_w_q = (w_clamped as i64) * (SUBPIXEL_SCALE / 2);
        let half_h_q = (h_clamped as i64) * (SUBPIXEL_SCALE / 2);
        let max_x1 = img_w.saturating_sub(w_clamped) as i64;
        let max_y1 = img_h.saturating_sub(h_clamped) as i64;
        let x1 = ((cx_q - half_w_q) / SUBPIXEL_SCALE).clamp(0, max_x1) as u32;
        let y1 = ((cy_q - half_h_q) / SUBPIXEL_SCALE).clamp(0, max_y1) as u32;
        Self {
            x1,
            y1,
            x2: x1.saturating_add(w_clamped).min(img_w.max(1)),
            y2: y1.saturating_add(h_clamped).min(img_h.max(1)),
        }
    }
}

/// Exact overflow-safe integer Intersection-over-Union in parts-per-million (`0..=1_000_000`).
#[must_use]
pub fn box_iou_ppm(a: TrackBoundingBox, b: TrackBoundingBox) -> u32 {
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
    ((inter * u128::from(SCORE_PPM_SCALE)) / union).min(u128::from(SCORE_PPM_SCALE)) as u32
}

/// One deterministic within-camera track state record (stable non-renumbered `track_id`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackStateRecord {
    /// Monotonically assigned stable local track ID (never renumbered, never a person identity!).
    pub track_id: u64,
    /// Bound detector class ID.
    pub class_id: u32,
    /// Current lifecycle state (`Tentative`, `Confirmed`, `OccludedOrLost`, `Retired`).
    pub state: TrackLifecycleState,
    /// Latest estimated bounding box.
    pub bbox: TrackBoundingBox,
    /// Quarter-pixel X velocity per frame.
    pub vx_qpixel: i64,
    /// Quarter-pixel Y velocity per frame.
    pub vy_qpixel: i64,
    /// Total matched observations over track lifetime.
    pub total_hits: u32,
    /// Current consecutive matched frame streak.
    pub hit_streak: u32,
    /// Current consecutive missed observable frames (`0` when matched or held across coverage gap).
    pub missed_frames: u32,
    /// Frame sequence at which this track was born.
    pub first_sequence: u64,
    /// Frame sequence at which this track was most recently matched.
    pub last_matched_sequence: u64,
    /// Latest matched detection score in ppm (`MODEL-INV-006` score-space bound).
    pub last_score_ppm: u32,
    /// Optional binary mask commitment digest carried from matched `FSS-076` instance mask.
    pub last_mask_digest: Option<ContentDigest>,
    /// Orthogonal knowledge state (`Known` when matched this frame, `NotObservable` when occluded/gap).
    pub knowledge_state: KnowledgeState,
}

impl TrackStateRecord {
    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.track_id);
        enc.u32(self.class_id);
        enc.u8(self.state.code());
        enc.u32(self.bbox.x1);
        enc.u32(self.bbox.y1);
        enc.u32(self.bbox.x2);
        enc.u32(self.bbox.y2);
        enc.bytes(&self.vx_qpixel.to_be_bytes());
        enc.bytes(&self.vy_qpixel.to_be_bytes());
        enc.u32(self.total_hits);
        enc.u32(self.hit_streak);
        enc.u32(self.missed_frames);
        enc.u64(self.first_sequence);
        enc.u64(self.last_matched_sequence);
        enc.u32(self.last_score_ppm);
        match self.last_mask_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.text(self.knowledge_state.as_str());
    }

    fn decode_from(dec: &mut CanonicalDecoder<'_>) -> Result<Self, TrackerError> {
        let track_id = dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let class_id = dec.u32().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let state = match dec.u8().map_err(|_| TrackerError::CorruptCheckpoint)? {
            1 => TrackLifecycleState::Tentative,
            2 => TrackLifecycleState::Confirmed,
            3 => TrackLifecycleState::OccludedOrLost,
            4 => TrackLifecycleState::Retired,
            _ => return Err(TrackerError::CorruptCheckpoint),
        };
        let x1 = dec.u32().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let y1 = dec.u32().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let x2 = dec.u32().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let y2 = dec.u32().map_err(|_| TrackerError::CorruptCheckpoint)?;
        if x1 >= x2 || y1 >= y2 {
            return Err(TrackerError::CorruptCheckpoint);
        }
        let vx_bytes = dec.bytes().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let vx_arr: [u8; 8] = vx_bytes
            .try_into()
            .map_err(|_| TrackerError::CorruptCheckpoint)?;
        let vy_bytes = dec.bytes().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let vy_arr: [u8; 8] = vy_bytes
            .try_into()
            .map_err(|_| TrackerError::CorruptCheckpoint)?;
        let total_hits = dec.u32().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let hit_streak = dec.u32().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let missed_frames = dec.u32().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let first_sequence = dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let last_matched_sequence = dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let last_score_ppm = dec.u32().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let has_mask = dec.bool().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let last_mask_digest = if has_mask {
            Some(dec.digest().map_err(|_| TrackerError::CorruptCheckpoint)?)
        } else {
            None
        };
        let ks_str = dec.text().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let knowledge_state = match ks_str {
            "known" => KnowledgeState::Known,
            "estimated" => KnowledgeState::Estimated,
            "unknown" => KnowledgeState::Unknown,
            "not_observable" => KnowledgeState::NotObservable,
            "conflicted" => KnowledgeState::Conflicted,
            "stale" => KnowledgeState::Stale,
            "redacted" => KnowledgeState::Redacted,
            "indeterminate" => KnowledgeState::Indeterminate,
            _ => return Err(TrackerError::CorruptCheckpoint),
        };
        Ok(Self {
            track_id,
            class_id,
            state,
            bbox: TrackBoundingBox { x1, y1, x2, y2 },
            vx_qpixel: i64::from_be_bytes(vx_arr),
            vy_qpixel: i64::from_be_bytes(vy_arr),
            total_hits,
            hit_streak,
            missed_frames,
            first_sequence,
            last_matched_sequence,
            last_score_ppm,
            last_mask_digest,
            knowledge_state,
        })
    }
}

/// Non-collapsed outcome of one frame step through [`TrackerCandidateRunner`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrackerStepOutcome {
    /// Full two-stage predict/gate/assign/update/retire cycle completed.
    Completed,
    /// Non-incident stream shed Stage-2 low-confidence recovery under `FSS-121` pressure (`Completeness::Partial`).
    DegradedPrimaryStageOnly {
        /// Active degradation rung.
        rung: MediaDegradationRung,
    },
    /// Upstream `FSS-076` detector abstained (`NotObservable` gap); tracks preserved without retiring!
    DetectorGapPreservedNotObservable,
    /// Non-incident tracking abstained under `FSS-121` critical pressure (`KnowledgeState::NotObservable`).
    PressureShedNotObservable {
        /// Active degradation rung.
        rung: MediaDegradationRung,
    },
    /// Exact duplicate frame step replayed idempotently without mutating track state.
    IdempotentReplay,
}

impl TrackerStepOutcome {
    /// Stable canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::DegradedPrimaryStageOnly { .. } => "degraded_primary_stage_only",
            Self::DetectorGapPreservedNotObservable => "detector_gap_preserved_not_observable",
            Self::PressureShedNotObservable { .. } => "pressure_shed_not_observable",
            Self::IdempotentReplay => "idempotent_replay",
        }
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(self.as_str());
        match self {
            Self::DegradedPrimaryStageOnly { rung } | Self::PressureShedNotObservable { rung } => {
                enc.u8(rung.level());
            }
            Self::Completed | Self::DetectorGapPreservedNotObservable | Self::IdempotentReplay => {}
        }
    }
}

/// One frame tracking step input referencing an exact `FSS-076` [`DetectorCandidateReceipt`].
#[derive(Clone, Debug)]
pub struct TrackerFrameInput<'a> {
    /// Exact upstream detector/segmenter receipt for this frame.
    pub detector_receipt: &'a DetectorCandidateReceipt,
    /// Image width in pixels (`1..=16_384`).
    pub image_width: u32,
    /// Image height in pixels (`1..=16_384`).
    pub image_height: u32,
    /// Active `FSS-121` pressure rung.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure signal.
    pub resource_pressure: ResourcePressure,
    /// Whether this frame belongs to an incident-critical path (`INV-003`/`INV-040`).
    pub is_incident_critical: bool,
}

/// Sealed canonical per-frame tracker receipt (`SCHEMA-DOMAIN-TRACKER-CANDIDATE-RECEIPT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackerCandidateReceipt {
    /// Monotonic frame sequence.
    pub sequence: u64,
    /// Caller idempotency key inherited from the detector receipt.
    pub idempotency_key: u64,
    /// Bound stream identity.
    pub stream_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Authorized principal identity.
    pub principal: String,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned [`TrackerCandidatePolicy`] digest.
    pub policy_digest: ContentDigest,
    /// Pinned privacy policy digest (`INV-054`).
    pub privacy_policy_digest: ContentDigest,
    /// Bound upstream `MODEL-INV-006` score-space digest.
    pub bound_score_space_digest: ContentDigest,
    /// Exact upstream `FSS-076` receipt digest consumed.
    pub upstream_detector_receipt_digest: ContentDigest,
    /// Verified source custody root (referenced only; never claimed).
    pub source_custody_root: ContentDigest,
    /// Observed timestamp in nanoseconds.
    pub observed_at_ns: TimestampNs,
    /// Non-collapsed tracker step outcome.
    pub outcome: TrackerStepOutcome,
    /// Sorted active tracks after this step (`Tentative`, `Confirmed`, `OccludedOrLost`).
    pub active_tracks: Vec<TrackStateRecord>,
    /// Tracks retired on this step (ordered by `track_id`).
    pub retired_tracks: Vec<TrackStateRecord>,
    /// Count of Stage-1 high-confidence matches performed this frame.
    pub stage1_matches: u32,
    /// Count of Stage-2 low-confidence recovery matches performed this frame.
    pub stage2_matches: u32,
    /// Count of newly spawned `Tentative` tracks this frame.
    pub tracks_born: u32,
    /// Count of births suppressed because `max_active_tracks` ceiling was reached.
    pub overflow_births_suppressed: u32,
    /// Deterministic `COST-TRACK-001` work units charged this frame.
    pub work_units_charged: u64,
    /// Active `FSS-121` pressure rung.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure signal.
    pub resource_pressure: ResourcePressure,
    /// Whether this tracker candidate carries an explicit calibration generation.
    pub is_calibrated: bool,
    /// Orthogonal knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (always [`ProvenanceClass::Derived`]).
    pub provenance_class: ProvenanceClass,
    /// Orthogonal completeness indicator.
    pub completeness: Completeness,
    /// INV-010 lock: tracker outputs NEVER claim source-evidence custody (`false`).
    pub may_claim_source_evidence: bool,
    /// Plane-separation lock: tracker outputs NEVER grant effect authority (`false`).
    pub grants_effect_authority: bool,
    /// Non-absence lock: retired/missing tracks NEVER certify physical object absence (`false`).
    pub certifies_object_absence: bool,
    /// Privacy/identity lock: local track IDs NEVER establish person identity (`false`).
    pub establishes_person_identity: bool,
    /// Pure-Rust production closure lock (`true`).
    pub production_pure_rust_only: bool,
}

impl TrackerCandidateReceipt {
    /// Canonical SHA-256 receipt digest (`SCHEMA-DOMAIN-TRACKER-CANDIDATE-RECEIPT-001`).
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(TRACKER_CANDIDATE_RECEIPT_DOMAIN);
        enc.text(TRACKER_INTEGRATION_GENERATION);
        enc.u64(self.sequence);
        enc.u64(self.idempotency_key);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.text(&self.principal);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.policy_digest);
        enc.digest(self.privacy_policy_digest);
        enc.digest(self.bound_score_space_digest);
        enc.digest(self.upstream_detector_receipt_digest);
        enc.digest(self.source_custody_root);
        enc.bytes(&self.observed_at_ns.0.to_be_bytes());
        self.outcome.encode_into(&mut enc);
        enc.u32(self.active_tracks.len() as u32);
        for tr in &self.active_tracks {
            tr.encode_into(&mut enc);
        }
        enc.u32(self.retired_tracks.len() as u32);
        for tr in &self.retired_tracks {
            tr.encode_into(&mut enc);
        }
        enc.u32(self.stage1_matches);
        enc.u32(self.stage2_matches);
        enc.u32(self.tracks_born);
        enc.u32(self.overflow_births_suppressed);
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
}

/// Terminal drain/cancel/quarantine audit receipt (`SCHEMA-DOMAIN-TRACKER-CANDIDATE-AUDIT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackerCandidateDrainAudit {
    /// Bound stream identity.
    pub stream_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Bound upstream score-space digest.
    pub bound_score_space_digest: ContentDigest,
    /// Terminal lifecycle state.
    pub terminal_state: TrackerRunnerState,
    /// Frames completed in full two-stage mode.
    pub frames_completed: u64,
    /// Frames degraded to primary Stage-1 only under pressure.
    pub frames_primary_only: u64,
    /// Frames held across upstream detector gap (`NotObservable`).
    pub frames_detector_gap_preserved: u64,
    /// Frames abstained under critical pressure.
    pub frames_pressure_abstained: u64,
    /// Idempotent replays served.
    pub frames_replayed: u64,
    /// Total monotonic tracks created across session lifetime.
    pub total_tracks_created: u64,
    /// Total tracks retired cleanly.
    pub total_tracks_retired: u64,
    /// Active tracks still open at drain/cancel boundary.
    pub active_tracks_at_drain: u32,
    /// Cumulative `COST-TRACK-001` work units charged.
    pub total_work_units: u64,
    /// Last accepted frame sequence.
    pub last_sequence: u64,
    /// Final receipt digest.
    pub last_receipt_digest: ContentDigest,
    /// Mandatory plane-separation & pure-Rust locks.
    pub may_claim_source_evidence: bool,
    /// Always `false`.
    pub grants_effect_authority: bool,
    /// Always `false`.
    pub certifies_object_absence: bool,
    /// Always `false`.
    pub establishes_person_identity: bool,
    /// Always `true`.
    pub production_pure_rust_only: bool,
}

impl TrackerCandidateDrainAudit {
    /// Canonical SHA-256 audit digest (`SCHEMA-DOMAIN-TRACKER-CANDIDATE-AUDIT-001`).
    #[must_use]
    pub fn audit_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(TRACKER_CANDIDATE_AUDIT_DOMAIN);
        enc.text(TRACKER_INTEGRATION_GENERATION);
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.bound_score_space_digest);
        enc.u8(self.terminal_state.code());
        enc.u64(self.frames_completed);
        enc.u64(self.frames_primary_only);
        enc.u64(self.frames_detector_gap_preserved);
        enc.u64(self.frames_pressure_abstained);
        enc.u64(self.frames_replayed);
        enc.u64(self.total_tracks_created);
        enc.u64(self.total_tracks_retired);
        enc.u32(self.active_tracks_at_drain);
        enc.u64(self.total_work_units);
        enc.u64(self.last_sequence);
        enc.digest(self.last_receipt_digest);
        enc.bool(self.may_claim_source_evidence);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_object_absence);
        enc.bool(self.establishes_person_identity);
        enc.bool(self.production_pure_rust_only);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Canonical SHA-256-sealed crash/restart checkpoint (`FSS-077`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackerCandidateCheckpoint {
    /// Wire format version (`TRACKER_CHECKPOINT_VERSION`).
    pub version: u16,
    /// Bound stream identity.
    pub stream_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Next monotonic track ID to allocate (never renumbered!).
    pub next_track_id: u64,
    /// Last accepted frame sequence.
    pub last_sequence: u64,
    /// Last accepted timestamp.
    pub last_observed_at_ns: TimestampNs,
    /// Active tracks preserved across crash/restart.
    pub active_tracks: Vec<TrackStateRecord>,
    /// Counters preserved across crash/restart.
    pub frames_completed: u64,
    /// Primary-only degraded frame count.
    pub frames_primary_only: u64,
    /// Upstream detector-gap preserved frame count.
    pub frames_detector_gap_preserved: u64,
    /// Pressure-abstained frame count.
    pub frames_pressure_abstained: u64,
    /// Idempotent replay count.
    pub frames_replayed: u64,
    /// Total tracks retired before checkpoint.
    pub total_tracks_retired: u64,
    /// Total work units before checkpoint.
    pub total_work_units: u64,
    /// Last receipt digest.
    pub last_receipt_digest: ContentDigest,
    /// Bounded idempotency cache `(idempotency_key, upstream_receipt_digest, tracker_receipt_digest)`.
    pub idempotency_entries: Vec<(u64, ContentDigest, ContentDigest)>,
}

impl TrackerCandidateCheckpoint {
    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.bytes(&TRACKER_CHECKPOINT_MAGIC);
        enc.u32(u32::from(self.version));
        enc.u64(self.stream_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u64(self.next_track_id);
        enc.u64(self.last_sequence);
        enc.bytes(&self.last_observed_at_ns.0.to_be_bytes());
        enc.u32(self.active_tracks.len() as u32);
        for tr in &self.active_tracks {
            tr.encode_into(enc);
        }
        enc.u64(self.frames_completed);
        enc.u64(self.frames_primary_only);
        enc.u64(self.frames_detector_gap_preserved);
        enc.u64(self.frames_pressure_abstained);
        enc.u64(self.frames_replayed);
        enc.u64(self.total_tracks_retired);
        enc.u64(self.total_work_units);
        enc.digest(self.last_receipt_digest);
        enc.u32(self.idempotency_entries.len() as u32);
        for &(k, up, rcpt) in &self.idempotency_entries {
            enc.u64(k);
            enc.digest(up);
            enc.digest(rcpt);
        }
    }

    /// Canonical SHA-256 integrity seal.
    #[must_use]
    pub fn integrity_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    /// Serialize checkpoint with trailing integrity digest.
    #[must_use]
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        enc.digest(self.integrity_digest());
        enc.finish()
    }

    /// Decode and verify canonical checkpoint bytes fail-closed.
    ///
    /// # Errors
    /// Returns [`TrackerError::IncompatibleCheckpointVersion`] or [`TrackerError::CorruptCheckpoint`].
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, TrackerError> {
        let mut dec = CanonicalDecoder::new(bytes);
        let magic = dec.bytes().map_err(|_| TrackerError::CorruptCheckpoint)?;
        if magic != TRACKER_CHECKPOINT_MAGIC {
            return Err(TrackerError::CorruptCheckpoint);
        }
        let ver_u32 = dec.u32().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let version = u16::try_from(ver_u32).map_err(|_| TrackerError::CorruptCheckpoint)?;
        if version != TRACKER_CHECKPOINT_VERSION {
            return Err(TrackerError::IncompatibleCheckpointVersion {
                found: version,
                expected: TRACKER_CHECKPOINT_VERSION,
            });
        }
        let stream_id = dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let leased_generation = Generation(dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?);
        let policy_digest = dec.digest().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let contract_basis_digest = dec.digest().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let next_track_id = dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let last_sequence = dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let ts_bytes = dec.bytes().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let ts_arr: [u8; 16] = ts_bytes
            .try_into()
            .map_err(|_| TrackerError::CorruptCheckpoint)?;
        let last_observed_at_ns = TimestampNs(i128::from_be_bytes(ts_arr));
        let track_count = dec.u32().map_err(|_| TrackerError::CorruptCheckpoint)? as usize;
        // Minimum wire size of TrackStateRecord (excluding optional mask digest) is 107 bytes.
        const MIN_TRACK_STATE_WIRE_BYTES: usize = 107;
        if track_count > MAX_ACTIVE_TRACKS
            || track_count > dec.remaining() / MIN_TRACK_STATE_WIRE_BYTES
        {
            return Err(TrackerError::CorruptCheckpoint);
        }
        let mut active_tracks = Vec::with_capacity(track_count);
        let mut seen_track_ids = std::collections::BTreeSet::new();
        for _ in 0..track_count {
            let tr = TrackStateRecord::decode_from(&mut dec)?;
            if tr.track_id == 0
                || tr.track_id >= next_track_id
                || tr.state == TrackLifecycleState::Retired
                || tr.last_score_ppm > SCORE_PPM_SCALE
                || tr.bbox.x1 >= tr.bbox.x2
                || tr.bbox.y1 >= tr.bbox.y2
                || tr
                    .last_mask_digest
                    .is_some_and(ContentDigest::is_laboratory)
                || !seen_track_ids.insert(tr.track_id)
            {
                return Err(TrackerError::CorruptCheckpoint);
            }
            active_tracks.push(tr);
        }
        let frames_completed = dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let frames_primary_only = dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let frames_detector_gap_preserved =
            dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let frames_pressure_abstained = dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let frames_replayed = dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let total_tracks_retired = dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let total_work_units = dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let last_receipt_digest = dec.digest().map_err(|_| TrackerError::CorruptCheckpoint)?;
        let idem_count = dec.u32().map_err(|_| TrackerError::CorruptCheckpoint)? as usize;
        // Each idempotency entry is u64 (8) + 2 * digest (1 tag + 32 bytes each) = 74 bytes.
        const IDEMPOTENCY_ENTRY_WIRE_BYTES: usize = 8 + 33 + 33;
        if idem_count > MAX_TRACKER_IDEMPOTENCY_ENTRIES
            || idem_count > dec.remaining() / IDEMPOTENCY_ENTRY_WIRE_BYTES
        {
            return Err(TrackerError::CorruptCheckpoint);
        }
        let mut idempotency_entries = Vec::with_capacity(idem_count);
        let mut prev_key: Option<u64> = None;
        for _ in 0..idem_count {
            let k = dec.u64().map_err(|_| TrackerError::CorruptCheckpoint)?;
            if prev_key.is_some_and(|p| p >= k) {
                return Err(TrackerError::CorruptCheckpoint);
            }
            prev_key = Some(k);
            let up = dec.digest().map_err(|_| TrackerError::CorruptCheckpoint)?;
            let rcpt = dec.digest().map_err(|_| TrackerError::CorruptCheckpoint)?;
            if up.is_laboratory() || rcpt.is_laboratory() {
                return Err(TrackerError::CorruptCheckpoint);
            }
            idempotency_entries.push((k, up, rcpt));
        }
        let expected_seal = dec.digest().map_err(|_| TrackerError::CorruptCheckpoint)?;
        dec.ensure_finished()
            .map_err(|_| TrackerError::CorruptCheckpoint)?;
        if leased_generation.get() == 0
            || next_track_id == 0
            || last_observed_at_ns.0 < 0
            || policy_digest.is_laboratory()
            || contract_basis_digest.is_laboratory()
            || last_receipt_digest.is_laboratory()
            || expected_seal.is_laboratory()
        {
            return Err(TrackerError::CorruptCheckpoint);
        }

        let cp = Self {
            version,
            stream_id,
            leased_generation,
            policy_digest,
            contract_basis_digest,
            next_track_id,
            last_sequence,
            last_observed_at_ns,
            active_tracks,
            frames_completed,
            frames_primary_only,
            frames_detector_gap_preserved,
            frames_pressure_abstained,
            frames_replayed,
            total_tracks_retired,
            total_work_units,
            last_receipt_digest,
            idempotency_entries,
        };
        if cp.integrity_digest() != expected_seal {
            return Err(TrackerError::CorruptCheckpoint);
        }
        Ok(cp)
    }
}

/// Typed fail-closed errors returned by [`TrackerCandidateRunner`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrackerError {
    /// Invalid immutable tracker descriptor.
    InvalidCandidate(&'static str),
    /// Invalid policy threshold or bound.
    InvalidPolicy(&'static str),
    /// Laboratory digest refused in production tracker contract.
    LabDigestRefused,
    /// Caller lacks explicit tracking authorization.
    Unauthorized,
    /// Upstream privacy projection missing or mismatched (`INV-054`).
    PrivacyProjectionMissing,
    /// `ContractBasis` digest mismatch.
    ContractBasisMismatch,
    /// Upstream detector policy digest does not match bound tracker policy.
    DetectorPolicyMismatch,
    /// Upstream `MODEL-INV-006` detector score-space digest does not match bound tracker score space.
    ScoreSpaceMismatch,
    /// Stream identity or generation lease mismatch (`INV-041`).
    StaleGeneration,
    /// Malformed frame dimensions or degenerate bounding box coordinates.
    MalformedInput(&'static str),
    /// Sequence did not advance monotonically.
    OutOfOrderSequence {
        /// Last accepted sequence.
        last: u64,
        /// Supplied sequence.
        found: u64,
    },
    /// Timestamp regressed past `max_clock_skew_ns`.
    ClockRegression {
        /// Last accepted timestamp.
        last_ns: i128,
        /// Supplied timestamp.
        found_ns: i128,
    },
    /// Same idempotency key submitted with a different upstream detector receipt.
    IdempotencyConflict {
        /// Conflicting idempotency key.
        idempotency_key: u64,
    },
    /// Frame association exceeded `per_frame_work_budget` (`COST-TRACK-001`).
    WorkBudgetExceeded {
        /// Required work units.
        required: u64,
        /// Configured budget.
        budget: u64,
    },
    /// Operation refused because runner is not `Active`.
    InvalidLifecycleState(TrackerRunnerState),
    /// Checkpoint wire version incompatible with this build.
    IncompatibleCheckpointVersion {
        /// Found wire version.
        found: u16,
        /// Supported wire version.
        expected: u16,
    },
    /// Corrupt, truncated, or tampered checkpoint bytes.
    CorruptCheckpoint,
    /// Checkpoint stream, generation, policy, or contract basis does not match target runner.
    CheckpointMismatch,
}

impl fmt::Display for TrackerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl Error for TrackerError {}

/// Canonical greedy bipartite matcher over `(track_idx, det_idx, iou_ppm)` with deterministic
/// CGSE tie-break `(Reverse(iou_ppm), track_id, det_idx)`.
///
/// Exported so unit/differential tests can cross-check against [`exact_bipartite_oracle_match`].
#[must_use]
pub fn greedy_canonical_match(
    track_ids: &[u64],
    iou_matrix: &[Vec<u32>],
    min_iou_ppm: u32,
) -> Vec<(usize, usize, u32)> {
    let mut candidates = Vec::new();
    for (ti, row) in iou_matrix.iter().enumerate().take(track_ids.len()) {
        for (di, &iou) in row.iter().enumerate() {
            if iou >= min_iou_ppm {
                candidates.push((ti, di, iou));
            }
        }
    }
    candidates.sort_by(|&(t1, d1, i1), &(t2, d2, i2)| {
        i2.cmp(&i1)
            .then_with(|| track_ids[t1].cmp(&track_ids[t2]))
            .then_with(|| d1.cmp(&d2))
    });
    let mut used_t = vec![false; track_ids.len()];
    let max_d = iou_matrix.iter().map(Vec::len).max().unwrap_or(0);
    let mut used_d = vec![false; max_d];
    let mut matched = Vec::new();
    for (ti, di, iou) in candidates {
        if !used_t[ti] && !used_d[di] {
            used_t[ti] = true;
            used_d[di] = true;
            matched.push((ti, di, iou));
        }
    }
    matched
}

/// Exact brute-force maximum-weight bipartite matching oracle for small track/detection graphs
/// (`tracks <= 8 && dets <= 8`), used to prove optimality & differential parity.
#[must_use]
pub fn exact_bipartite_oracle_match(
    iou_matrix: &[Vec<u32>],
    min_iou_ppm: u32,
) -> (u64, Vec<(usize, usize, u32)>) {
    struct Search<'a> {
        iou_matrix: &'a [Vec<u32>],
        min_iou_ppm: u32,
        used_d: Vec<bool>,
        cur_pairs: Vec<(usize, usize, u32)>,
        best_sum: u64,
        best_pairs: Vec<(usize, usize, u32)>,
    }

    impl Search<'_> {
        fn dfs(&mut self, ti: usize, cur_sum: u64) {
            if ti == self.iou_matrix.len() {
                if cur_sum > self.best_sum
                    || (cur_sum == self.best_sum && self.cur_pairs.len() > self.best_pairs.len())
                {
                    self.best_sum = cur_sum;
                    self.best_pairs = self.cur_pairs.clone();
                }
                return;
            }
            // Option 1: leave track unmatched.
            self.dfs(ti + 1, cur_sum);
            // Option 2: match track `ti` to any eligible unused detection `di`.
            for (di, &iou) in self.iou_matrix[ti].iter().enumerate() {
                if iou >= self.min_iou_ppm && !self.used_d[di] {
                    self.used_d[di] = true;
                    self.cur_pairs.push((ti, di, iou));
                    self.dfs(ti + 1, cur_sum + u64::from(iou));
                    self.cur_pairs.pop();
                    self.used_d[di] = false;
                }
            }
        }
    }

    let max_d = iou_matrix.iter().map(Vec::len).max().unwrap_or(0);
    let mut search = Search {
        iou_matrix,
        min_iou_ppm,
        used_d: vec![false; max_d],
        cur_pairs: Vec::new(),
        best_sum: 0,
        best_pairs: Vec::new(),
    };
    search.dfs(0, 0);
    (search.best_sum, search.best_pairs)
}

/// Deterministic, bounded, generation-pinned pure-Rust within-camera tracker runner (`FSS-077`).
#[derive(Clone, Debug)]
pub struct TrackerCandidateRunner {
    stream_id: u64,
    leased_generation: Generation,
    policy: TrackerCandidatePolicy,
    policy_digest: ContentDigest,
    state: TrackerRunnerState,
    next_track_id: u64,
    last_sequence: u64,
    last_observed_at_ns: TimestampNs,
    active_tracks: BTreeMap<u64, TrackStateRecord>,
    frames_completed: u64,
    frames_primary_only: u64,
    frames_detector_gap_preserved: u64,
    frames_pressure_abstained: u64,
    frames_replayed: u64,
    total_tracks_retired: u64,
    total_work_units: u64,
    last_receipt_digest: ContentDigest,
    idempotency: BTreeMap<u64, (ContentDigest, TrackerCandidateReceipt)>,
    resumed_idempotency: BTreeMap<u64, (ContentDigest, ContentDigest)>,
    idempotency_order: Vec<u64>,
}

impl TrackerCandidateRunner {
    /// Creates a new active tracker runner pinned to exact stream, generation, and policy.
    ///
    /// # Errors
    /// Returns [`TrackerError`] if policy or authority validation fails.
    pub fn new(
        stream_id: u64,
        leased_generation: Generation,
        policy: TrackerCandidatePolicy,
        authority: &TrackerAuthority,
    ) -> Result<Self, TrackerError> {
        if leased_generation.get() == 0 {
            return Err(TrackerError::StaleGeneration);
        }
        policy.validate()?;
        authority.validate_against(&policy)?;
        let policy_digest = policy.policy_digest();
        Ok(Self {
            stream_id,
            leased_generation,
            policy,
            policy_digest,
            state: TrackerRunnerState::Active,
            next_track_id: 1,
            last_sequence: 0,
            last_observed_at_ns: TimestampNs(0),
            active_tracks: BTreeMap::new(),
            frames_completed: 0,
            frames_primary_only: 0,
            frames_detector_gap_preserved: 0,
            frames_pressure_abstained: 0,
            frames_replayed: 0,
            total_tracks_retired: 0,
            total_work_units: 0,
            last_receipt_digest: ContentDigest::sha256(b"fss.tracker_candidate.genesis.v1"),
            idempotency: BTreeMap::new(),
            resumed_idempotency: BTreeMap::new(),
            idempotency_order: Vec::new(),
        })
    }

    /// Current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> TrackerRunnerState {
        self.state
    }

    /// Pinned policy digest.
    #[must_use]
    pub const fn policy_digest(&self) -> ContentDigest {
        self.policy_digest
    }

    /// Active tracks snapshot sorted by stable `track_id`.
    #[must_use]
    pub fn active_tracks(&self) -> Vec<TrackStateRecord> {
        self.active_tracks.values().cloned().collect()
    }

    /// Process one upstream `FSS-076` [`DetectorCandidateReceipt`] through the 6 `COST-TRACK-001`
    /// semantic steps (`predict`, `gate`, `assign`, `update`, `retire`, `publish_delta`).
    ///
    /// # Errors
    /// Returns [`TrackerError`] fail-closed on any authority, score-space, policy, generation,
    /// sequence, clock, idempotency, malformed-input, budget, or lifecycle violation.
    pub fn step_frame(
        &mut self,
        input: &TrackerFrameInput<'_>,
        authority: &TrackerAuthority,
    ) -> Result<TrackerCandidateReceipt, TrackerError> {
        if self.state != TrackerRunnerState::Active {
            return Err(TrackerError::InvalidLifecycleState(self.state));
        }
        authority.validate_against(&self.policy)?;

        let det_rcpt = input.detector_receipt;
        if det_rcpt.stream_id != self.stream_id
            || det_rcpt.leased_generation != self.leased_generation
        {
            return Err(TrackerError::StaleGeneration);
        }
        if det_rcpt.policy_digest != self.policy.candidate.bound_detector_policy_digest {
            return Err(TrackerError::DetectorPolicyMismatch);
        }
        if det_rcpt.score_space_digest != self.policy.candidate.bound_score_space_digest {
            return Err(TrackerError::ScoreSpaceMismatch);
        }
        if det_rcpt.contract_basis_digest != self.policy.contract_basis_digest {
            return Err(TrackerError::ContractBasisMismatch);
        }
        if det_rcpt.privacy_policy_digest != self.policy.privacy_policy_digest {
            return Err(TrackerError::PrivacyProjectionMissing);
        }
        if det_rcpt.source_custody_root.is_laboratory() {
            return Err(TrackerError::LabDigestRefused);
        }
        if input.image_width == 0
            || input.image_width > 16_384
            || input.image_height == 0
            || input.image_height > 16_384
        {
            return Err(TrackerError::MalformedInput(
                "image dimensions must lie in 1..=16_384",
            ));
        }

        let upstream_digest = det_rcpt.receipt_digest();
        // Idempotent replay check before sequence/state mutation.
        if let Some((prev_up, prev_rcpt)) = self.idempotency.get(&det_rcpt.idempotency_key) {
            if *prev_up == upstream_digest {
                self.frames_replayed = self.frames_replayed.saturating_add(1);
                let mut replayed = prev_rcpt.clone();
                replayed.outcome = TrackerStepOutcome::IdempotentReplay;
                return Ok(replayed);
            }
            return Err(TrackerError::IdempotencyConflict {
                idempotency_key: det_rcpt.idempotency_key,
            });
        }
        if let Some(&(prev_up, _)) = self.resumed_idempotency.get(&det_rcpt.idempotency_key) {
            if prev_up == upstream_digest {
                self.frames_replayed = self.frames_replayed.saturating_add(1);
                let replayed = self.build_receipt(
                    det_rcpt,
                    upstream_digest,
                    authority,
                    TrackerStepOutcome::IdempotentReplay,
                    Vec::new(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    input.pressure_rung,
                    input.resource_pressure,
                    KnowledgeState::Estimated,
                    Completeness::Partial,
                );
                return Ok(replayed);
            }
            return Err(TrackerError::IdempotencyConflict {
                idempotency_key: det_rcpt.idempotency_key,
            });
        }

        if det_rcpt.sequence == 0 || det_rcpt.sequence <= self.last_sequence {
            return Err(TrackerError::OutOfOrderSequence {
                last: self.last_sequence,
                found: det_rcpt.sequence,
            });
        }
        if det_rcpt.observed_at_ns.0 < 0 {
            return Err(TrackerError::ClockRegression {
                last_ns: self.last_observed_at_ns.0,
                found_ns: det_rcpt.observed_at_ns.0,
            });
        }
        if self.last_sequence > 0
            && det_rcpt.observed_at_ns.0
                < self
                    .last_observed_at_ns
                    .0
                    .saturating_sub(self.policy.max_clock_skew_ns)
        {
            return Err(TrackerError::ClockRegression {
                last_ns: self.last_observed_at_ns.0,
                found_ns: det_rcpt.observed_at_ns.0,
            });
        }

        // Validate every detection bounding box upfront so malformed detections never half-mutate state.
        let mut parsed_dets = Vec::with_capacity(det_rcpt.detections.len());
        for d in &det_rcpt.detections {
            let Some(bbox) = TrackBoundingBox::from_det(d) else {
                return Err(TrackerError::MalformedInput(
                    "degenerate detection box x1>=x2 or y1>=y2",
                ));
            };
            if bbox.x2 > input.image_width || bbox.y2 > input.image_height {
                return Err(TrackerError::MalformedInput(
                    "detection box exceeds declared image bounds",
                ));
            }
            if d.score_ppm > SCORE_PPM_SCALE {
                return Err(TrackerError::MalformedInput(
                    "detection score_ppm exceeds 1_000_000",
                ));
            }
            parsed_dets.push((d, bbox));
        }

        // Case A: Upstream detector abstained (coverage gap / pressure shed -> NotObservable).
        // Preserve active tracks as OccludedOrLost/NotObservable WITHOUT retiring them!
        if matches!(
            det_rcpt.outcome,
            DetectorExecutionOutcome::PressureShedAbstained { .. }
        ) || det_rcpt.knowledge_state == KnowledgeState::NotObservable
        {
            let work = (self.active_tracks.len() as u64).max(1);
            if work > self.policy.per_frame_work_budget {
                return Err(TrackerError::WorkBudgetExceeded {
                    required: work,
                    budget: self.policy.per_frame_work_budget,
                });
            }
            for tr in self.active_tracks.values_mut() {
                if tr.state == TrackLifecycleState::Confirmed {
                    tr.state = TrackLifecycleState::OccludedOrLost;
                }
                tr.knowledge_state = KnowledgeState::NotObservable;
            }
            self.last_sequence = det_rcpt.sequence;
            self.last_observed_at_ns = self.last_observed_at_ns.max(det_rcpt.observed_at_ns);
            self.frames_detector_gap_preserved =
                self.frames_detector_gap_preserved.saturating_add(1);
            self.total_work_units = self.total_work_units.saturating_add(work);

            let rcpt = self.build_receipt(
                det_rcpt,
                upstream_digest,
                authority,
                TrackerStepOutcome::DetectorGapPreservedNotObservable,
                Vec::new(),
                0,
                0,
                0,
                0,
                work,
                input.pressure_rung,
                input.resource_pressure,
                KnowledgeState::NotObservable,
                Completeness::Partial,
            );
            self.record_idempotency(det_rcpt.idempotency_key, upstream_digest, rcpt.clone());
            return Ok(rcpt);
        }

        // Case B: Critical FSS-121 pressure on non-incident stream -> abstain honestly without retiring!
        let critical_shed = !input.is_incident_critical
            && matches!(
                input.pressure_rung,
                MediaDegradationRung::Rung5RejectNewOptionalWork
                    | MediaDegradationRung::Rung6MarkObservabilityDegraded
            );
        if critical_shed {
            for tr in self.active_tracks.values_mut() {
                if tr.state == TrackLifecycleState::Confirmed {
                    tr.state = TrackLifecycleState::OccludedOrLost;
                }
                tr.knowledge_state = KnowledgeState::NotObservable;
            }
            self.last_sequence = det_rcpt.sequence;
            self.last_observed_at_ns = self.last_observed_at_ns.max(det_rcpt.observed_at_ns);
            self.frames_pressure_abstained = self.frames_pressure_abstained.saturating_add(1);
            let work = 1;
            self.total_work_units = self.total_work_units.saturating_add(work);
            let rcpt = self.build_receipt(
                det_rcpt,
                upstream_digest,
                authority,
                TrackerStepOutcome::PressureShedNotObservable {
                    rung: input.pressure_rung,
                },
                Vec::new(),
                0,
                0,
                0,
                0,
                work,
                input.pressure_rung,
                input.resource_pressure,
                KnowledgeState::NotObservable,
                Completeness::Partial,
            );
            self.record_idempotency(det_rcpt.idempotency_key, upstream_digest, rcpt.clone());
            return Ok(rcpt);
        }

        // Determine if Stage-2 low-confidence recovery is shed under moderate FSS-121 pressure.
        let primary_only = !input.is_incident_critical
            && matches!(
                input.pressure_rung,
                MediaDegradationRung::Rung3ReduceAnalysisSampling
                    | MediaDegradationRung::Rung4DelayNonUrgentArchive
            );

        // Estimate deterministic COST-TRACK-001 work before mutating state so budget failures are atomic.
        let active_count = self.active_tracks.len() as u64;
        let det_count = parsed_dets.len() as u64;
        let work_required = active_count
            .saturating_mul(det_count.max(1))
            .saturating_add(active_count)
            .saturating_add(det_count)
            .max(1);
        if work_required > self.policy.per_frame_work_budget {
            return Err(TrackerError::WorkBudgetExceeded {
                required: work_required,
                budget: self.policy.per_frame_work_budget,
            });
        }

        // Step 1 (predict): Compute predicted box for each active track using constant integer velocity.
        let track_ids: Vec<u64> = self.active_tracks.keys().copied().collect();
        let mut predicted_boxes: Vec<TrackBoundingBox> = Vec::with_capacity(track_ids.len());
        for &tid in &track_ids {
            let tr = &self.active_tracks[&tid];
            let (cx_q, cy_q, w, h) = tr.bbox.center_qpixel();
            let pred = TrackBoundingBox::from_center_qpixel(
                cx_q.saturating_add(tr.vx_qpixel),
                cy_q.saturating_add(tr.vy_qpixel),
                w,
                h,
                input.image_width,
                input.image_height,
            );
            predicted_boxes.push(pred);
        }

        // Partition detections into high-confidence and low-confidence sets.
        let mut high_det_indices = Vec::new();
        let mut low_det_indices = Vec::new();
        for (idx, (det, _)) in parsed_dets.iter().enumerate() {
            if det.score_ppm >= self.policy.high_score_threshold_ppm {
                high_det_indices.push(idx);
            } else if !primary_only && det.score_ppm >= self.policy.low_score_threshold_ppm {
                low_det_indices.push(idx);
            }
        }

        let mut track_matched: Vec<Option<usize>> = vec![None; track_ids.len()];
        let mut det_matched = vec![false; parsed_dets.len()];

        // Step 2 & 3 (gate + assign): Stage 1A — Confirmed/OccludedOrLost tracks vs high-conf detections.
        let stage1_tracks: Vec<usize> = track_ids
            .iter()
            .enumerate()
            .filter(|(_, tid)| {
                matches!(
                    self.active_tracks[tid].state,
                    TrackLifecycleState::Confirmed | TrackLifecycleState::OccludedOrLost
                )
            })
            .map(|(i, _)| i)
            .collect();
        let stage1a_matches = self.match_subset(
            &track_ids,
            &predicted_boxes,
            &stage1_tracks,
            &high_det_indices,
            &parsed_dets,
            self.policy.first_stage_min_iou_ppm,
        );
        let mut stage1_match_count = 0u32;
        for (ti, di) in stage1a_matches {
            track_matched[ti] = Some(di);
            det_matched[di] = true;
            stage1_match_count += 1;
        }

        // Stage 1B — Remaining unmatched high-confidence detections vs Tentative tracks.
        let tentative_tracks: Vec<usize> = track_ids
            .iter()
            .enumerate()
            .filter(|(i, tid)| {
                track_matched[*i].is_none()
                    && self.active_tracks[tid].state == TrackLifecycleState::Tentative
            })
            .map(|(i, _)| i)
            .collect();
        let rem_high_dets: Vec<usize> = high_det_indices
            .iter()
            .copied()
            .filter(|&di| !det_matched[di])
            .collect();
        let stage1b_matches = self.match_subset(
            &track_ids,
            &predicted_boxes,
            &tentative_tracks,
            &rem_high_dets,
            &parsed_dets,
            self.policy.first_stage_min_iou_ppm,
        );
        for (ti, di) in stage1b_matches {
            track_matched[ti] = Some(di);
            det_matched[di] = true;
            stage1_match_count += 1;
        }

        // Stage 2 — Unmatched Confirmed tracks vs low-confidence detections (ByteTrack occlusion recovery).
        let mut stage2_match_count = 0u32;
        if !primary_only && !low_det_indices.is_empty() {
            let rem_confirmed: Vec<usize> = track_ids
                .iter()
                .enumerate()
                .filter(|(i, tid)| {
                    track_matched[*i].is_none()
                        && self.active_tracks[tid].state == TrackLifecycleState::Confirmed
                })
                .map(|(i, _)| i)
                .collect();
            let stage2_matches = self.match_subset(
                &track_ids,
                &predicted_boxes,
                &rem_confirmed,
                &low_det_indices,
                &parsed_dets,
                self.policy.second_stage_min_iou_ppm,
            );
            for (ti, di) in stage2_matches {
                track_matched[ti] = Some(di);
                det_matched[di] = true;
                stage2_match_count += 1;
            }
        }

        // Step 4 & 5 (update + retire): Update matched tracks; age/retire unmatched tracks.
        let mut retired_tracks = Vec::new();
        let mut to_remove = Vec::new();
        for (ti, &tid) in track_ids.iter().enumerate() {
            let Some(tr) = self.active_tracks.get_mut(&tid) else {
                continue;
            };
            if let Some(di) = track_matched[ti] {
                let (det, new_bbox) = parsed_dets[di];
                let (old_cx, old_cy, _, _) = tr.bbox.center_qpixel();
                let (new_cx, new_cy, _, _) = new_bbox.center_qpixel();
                let dx = new_cx.saturating_sub(old_cx);
                let dy = new_cy.saturating_sub(old_cy);
                tr.vx_qpixel = if tr.total_hits == 1 {
                    dx
                } else {
                    tr.vx_qpixel.saturating_add(dx) / 2
                };
                tr.vy_qpixel = if tr.total_hits == 1 {
                    dy
                } else {
                    tr.vy_qpixel.saturating_add(dy) / 2
                };
                tr.bbox = new_bbox;
                tr.total_hits = tr.total_hits.saturating_add(1);
                tr.hit_streak = tr.hit_streak.saturating_add(1);
                tr.missed_frames = 0;
                tr.last_matched_sequence = det_rcpt.sequence;
                tr.last_score_ppm = det.score_ppm;
                tr.last_mask_digest = det.mask_summary.as_ref().map(|m| m.binary_mask_digest);
                tr.knowledge_state = KnowledgeState::Known;
                if tr.state == TrackLifecycleState::OccludedOrLost
                    || (tr.state == TrackLifecycleState::Tentative
                        && tr.hit_streak >= self.policy.confirm_hits)
                {
                    tr.state = TrackLifecycleState::Confirmed;
                }
            } else {
                let pred = predicted_boxes[ti];
                tr.bbox = pred;
                tr.hit_streak = 0;
                tr.missed_frames = tr.missed_frames.saturating_add(1);
                tr.knowledge_state = KnowledgeState::NotObservable;
                if tr.missed_frames > self.policy.max_missed_frames {
                    tr.state = TrackLifecycleState::Retired;
                    retired_tracks.push(tr.clone());
                    to_remove.push(tid);
                } else if tr.state == TrackLifecycleState::Confirmed {
                    tr.state = TrackLifecycleState::OccludedOrLost;
                }
            }
        }
        for tid in to_remove {
            self.active_tracks.remove(&tid);
            self.total_tracks_retired = self.total_tracks_retired.saturating_add(1);
        }

        // Birth new Tentative tracks for unmatched detections meeting `new_track_min_score_ppm`.
        let mut tracks_born = 0u32;
        let mut overflow_births_suppressed = 0u32;
        for (di, (det, bbox)) in parsed_dets.iter().enumerate() {
            if det_matched[di] || det.score_ppm < self.policy.new_track_min_score_ppm {
                continue;
            }
            if self.active_tracks.len() >= self.policy.max_active_tracks {
                overflow_births_suppressed += 1;
                continue;
            }
            let tid = self.next_track_id;
            self.next_track_id = self.next_track_id.saturating_add(1);
            let initial_state = if self.policy.confirm_hits <= 1 {
                TrackLifecycleState::Confirmed
            } else {
                TrackLifecycleState::Tentative
            };
            self.active_tracks.insert(
                tid,
                TrackStateRecord {
                    track_id: tid,
                    class_id: det.class_id,
                    state: initial_state,
                    bbox: *bbox,
                    vx_qpixel: 0,
                    vy_qpixel: 0,
                    total_hits: 1,
                    hit_streak: 1,
                    missed_frames: 0,
                    first_sequence: det_rcpt.sequence,
                    last_matched_sequence: det_rcpt.sequence,
                    last_score_ppm: det.score_ppm,
                    last_mask_digest: det.mask_summary.as_ref().map(|m| m.binary_mask_digest),
                    knowledge_state: KnowledgeState::Known,
                },
            );
            tracks_born += 1;
        }

        self.last_sequence = det_rcpt.sequence;
        self.last_observed_at_ns = self.last_observed_at_ns.max(det_rcpt.observed_at_ns);
        self.total_work_units = self.total_work_units.saturating_add(work_required);

        let (outcome, completeness) = if primary_only {
            self.frames_primary_only = self.frames_primary_only.saturating_add(1);
            (
                TrackerStepOutcome::DegradedPrimaryStageOnly {
                    rung: input.pressure_rung,
                },
                Completeness::Partial,
            )
        } else {
            self.frames_completed = self.frames_completed.saturating_add(1);
            let comp = if overflow_births_suppressed > 0
                || det_rcpt.completeness == Completeness::Bounded
            {
                Completeness::Bounded
            } else if det_rcpt.completeness == Completeness::Partial {
                Completeness::Partial
            } else {
                Completeness::Complete
            };
            (TrackerStepOutcome::Completed, comp)
        };

        let ks = if self.policy.candidate.calibration_generation.is_some()
            && det_rcpt.is_calibrated
            && !primary_only
        {
            KnowledgeState::Known
        } else {
            KnowledgeState::Estimated
        };

        // Step 6 (publish_delta): Seal canonical receipt.
        let rcpt = self.build_receipt(
            det_rcpt,
            upstream_digest,
            authority,
            outcome,
            retired_tracks,
            stage1_match_count,
            stage2_match_count,
            tracks_born,
            overflow_births_suppressed,
            work_required,
            input.pressure_rung,
            input.resource_pressure,
            ks,
            completeness,
        );
        self.record_idempotency(det_rcpt.idempotency_key, upstream_digest, rcpt.clone());
        Ok(rcpt)
    }

    fn match_subset(
        &self,
        track_ids: &[u64],
        predicted_boxes: &[TrackBoundingBox],
        sub_tracks: &[usize],
        sub_dets: &[usize],
        parsed_dets: &[(&DetectorCandidateBox, TrackBoundingBox)],
        min_iou_ppm: u32,
    ) -> Vec<(usize, usize)> {
        if sub_tracks.is_empty() || sub_dets.is_empty() {
            return Vec::new();
        }
        let sub_tids: Vec<u64> = sub_tracks.iter().map(|&ti| track_ids[ti]).collect();
        let mut matrix = vec![vec![0u32; sub_dets.len()]; sub_tracks.len()];
        for (ri, &ti) in sub_tracks.iter().enumerate() {
            let tr = &self.active_tracks[&track_ids[ti]];
            let pred = predicted_boxes[ti];
            for (ci, &di) in sub_dets.iter().enumerate() {
                let (det, det_box) = parsed_dets[di];
                if self.policy.require_same_class_match && det.class_id != tr.class_id {
                    continue;
                }
                matrix[ri][ci] = box_iou_ppm(pred, det_box);
            }
        }
        greedy_canonical_match(&sub_tids, &matrix, min_iou_ppm)
            .into_iter()
            .map(|(ri, ci, _)| (sub_tracks[ri], sub_dets[ci]))
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn build_receipt(
        &mut self,
        det_rcpt: &DetectorCandidateReceipt,
        upstream_digest: ContentDigest,
        authority: &TrackerAuthority,
        outcome: TrackerStepOutcome,
        retired_tracks: Vec<TrackStateRecord>,
        stage1_matches: u32,
        stage2_matches: u32,
        tracks_born: u32,
        overflow_births_suppressed: u32,
        work_units_charged: u64,
        pressure_rung: MediaDegradationRung,
        resource_pressure: ResourcePressure,
        knowledge_state: KnowledgeState,
        completeness: Completeness,
    ) -> TrackerCandidateReceipt {
        let rcpt = TrackerCandidateReceipt {
            sequence: det_rcpt.sequence,
            idempotency_key: det_rcpt.idempotency_key,
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            principal: authority.principal.clone(),
            contract_basis_digest: self.policy.contract_basis_digest,
            policy_digest: self.policy_digest,
            privacy_policy_digest: self.policy.privacy_policy_digest,
            bound_score_space_digest: self.policy.candidate.bound_score_space_digest,
            upstream_detector_receipt_digest: upstream_digest,
            source_custody_root: det_rcpt.source_custody_root,
            observed_at_ns: det_rcpt.observed_at_ns,
            outcome,
            active_tracks: self.active_tracks.values().cloned().collect(),
            retired_tracks,
            stage1_matches,
            stage2_matches,
            tracks_born,
            overflow_births_suppressed,
            work_units_charged,
            pressure_rung,
            resource_pressure,
            is_calibrated: self.policy.candidate.calibration_generation.is_some()
                && det_rcpt.is_calibrated,
            knowledge_state,
            provenance_class: ProvenanceClass::Derived,
            completeness,
            may_claim_source_evidence: false,
            grants_effect_authority: false,
            certifies_object_absence: false,
            establishes_person_identity: false,
            production_pure_rust_only: true,
        };
        self.last_receipt_digest = rcpt.receipt_digest();
        rcpt
    }

    fn record_idempotency(
        &mut self,
        key: u64,
        upstream_digest: ContentDigest,
        rcpt: TrackerCandidateReceipt,
    ) {
        if self.idempotency_order.len() >= MAX_TRACKER_IDEMPOTENCY_ENTRIES {
            let oldest = self.idempotency_order.remove(0);
            self.idempotency.remove(&oldest);
        }
        self.idempotency.insert(key, (upstream_digest, rcpt));
        self.idempotency_order.push(key);
    }

    /// Cooperative cancellation (`request -> drain -> finalize`).
    ///
    /// # Errors
    /// Returns [`TrackerError`] if authority fails or runner is already terminal.
    pub fn request_cancel(&mut self, authority: &TrackerAuthority) -> Result<(), TrackerError> {
        authority.validate_against(&self.policy)?;
        match self.state {
            TrackerRunnerState::Active => {
                self.state = TrackerRunnerState::Cancelled;
                Ok(())
            }
            TrackerRunnerState::Cancelled => Ok(()),
            other => Err(TrackerError::InvalidLifecycleState(other)),
        }
    }

    /// Permanently quarantine fail-closed (e.g., on upstream corruption/panic boundary).
    ///
    /// # Errors
    /// Returns [`TrackerError`] if authority validation fails.
    pub fn quarantine(
        &mut self,
        authority: &TrackerAuthority,
    ) -> Result<TrackerCandidateDrainAudit, TrackerError> {
        authority.validate_against(&self.policy)?;
        self.state = TrackerRunnerState::Quarantined;
        Ok(self.build_audit(TrackerRunnerState::Quarantined))
    }

    /// Cleanly drain and seal terminal [`TrackerCandidateDrainAudit`].
    ///
    /// # Errors
    /// Returns [`TrackerError`] if authority validation fails or runner is quarantined.
    pub fn drain(
        &mut self,
        authority: &TrackerAuthority,
    ) -> Result<TrackerCandidateDrainAudit, TrackerError> {
        authority.validate_against(&self.policy)?;
        match self.state {
            TrackerRunnerState::Active | TrackerRunnerState::Cancelled => {
                self.state = TrackerRunnerState::Drained;
                Ok(self.build_audit(TrackerRunnerState::Drained))
            }
            TrackerRunnerState::Drained => Ok(self.build_audit(TrackerRunnerState::Drained)),
            other => Err(TrackerError::InvalidLifecycleState(other)),
        }
    }

    fn build_audit(&self, terminal_state: TrackerRunnerState) -> TrackerCandidateDrainAudit {
        TrackerCandidateDrainAudit {
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            bound_score_space_digest: self.policy.candidate.bound_score_space_digest,
            terminal_state,
            frames_completed: self.frames_completed,
            frames_primary_only: self.frames_primary_only,
            frames_detector_gap_preserved: self.frames_detector_gap_preserved,
            frames_pressure_abstained: self.frames_pressure_abstained,
            frames_replayed: self.frames_replayed,
            total_tracks_created: self.next_track_id.saturating_sub(1),
            total_tracks_retired: self.total_tracks_retired,
            active_tracks_at_drain: self.active_tracks.len() as u32,
            total_work_units: self.total_work_units,
            last_sequence: self.last_sequence,
            last_receipt_digest: self.last_receipt_digest,
            may_claim_source_evidence: false,
            grants_effect_authority: false,
            certifies_object_absence: false,
            establishes_person_identity: false,
            production_pure_rust_only: true,
        }
    }

    /// Export a sealed canonical crash/restart checkpoint.
    #[must_use]
    pub fn export_checkpoint(&self) -> TrackerCandidateCheckpoint {
        let mut merged: BTreeMap<u64, (ContentDigest, ContentDigest)> =
            self.resumed_idempotency.clone();
        for (&k, (up, rcpt)) in &self.idempotency {
            merged.insert(k, (*up, rcpt.receipt_digest()));
        }
        let mut idempotency_entries: Vec<(u64, ContentDigest, ContentDigest)> = merged
            .into_iter()
            .map(|(k, (up, rcpt))| (k, up, rcpt))
            .collect();
        if idempotency_entries.len() > MAX_TRACKER_IDEMPOTENCY_ENTRIES {
            let drain_count = idempotency_entries.len() - MAX_TRACKER_IDEMPOTENCY_ENTRIES;
            idempotency_entries.drain(..drain_count);
        }
        TrackerCandidateCheckpoint {
            version: TRACKER_CHECKPOINT_VERSION,
            stream_id: self.stream_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            next_track_id: self.next_track_id,
            last_sequence: self.last_sequence,
            last_observed_at_ns: self.last_observed_at_ns,
            active_tracks: self.active_tracks.values().cloned().collect(),
            frames_completed: self.frames_completed,
            frames_primary_only: self.frames_primary_only,
            frames_detector_gap_preserved: self.frames_detector_gap_preserved,
            frames_pressure_abstained: self.frames_pressure_abstained,
            frames_replayed: self.frames_replayed,
            total_tracks_retired: self.total_tracks_retired,
            total_work_units: self.total_work_units,
            last_receipt_digest: self.last_receipt_digest,
            idempotency_entries,
        }
    }

    /// Restore an active tracker runner from a verified canonical checkpoint.
    ///
    /// # Errors
    /// Returns [`TrackerError`] if policy/authority fails or checkpoint pins disagree.
    pub fn restore_from_checkpoint(
        stream_id: u64,
        leased_generation: Generation,
        policy: TrackerCandidatePolicy,
        authority: &TrackerAuthority,
        checkpoint: &TrackerCandidateCheckpoint,
    ) -> Result<Self, TrackerError> {
        let mut runner = Self::new(stream_id, leased_generation, policy, authority)?;
        if checkpoint.version != TRACKER_CHECKPOINT_VERSION
            || checkpoint.stream_id != stream_id
            || checkpoint.leased_generation != leased_generation
            || checkpoint.policy_digest != runner.policy_digest
            || checkpoint.contract_basis_digest != runner.policy.contract_basis_digest
            || checkpoint.last_observed_at_ns.0 < 0
            || checkpoint.last_receipt_digest.is_laboratory()
            || checkpoint.next_track_id == 0
            || checkpoint.active_tracks.len() > runner.policy.max_active_tracks
            || checkpoint.idempotency_entries.len() > MAX_TRACKER_IDEMPOTENCY_ENTRIES
        {
            return Err(TrackerError::CheckpointMismatch);
        }
        runner.next_track_id = checkpoint.next_track_id;
        runner.last_sequence = checkpoint.last_sequence;
        runner.last_observed_at_ns = checkpoint.last_observed_at_ns;
        runner.active_tracks.clear();
        for tr in &checkpoint.active_tracks {
            if tr.track_id == 0
                || tr.track_id >= checkpoint.next_track_id
                || tr.state == TrackLifecycleState::Retired
                || tr.last_score_ppm > SCORE_PPM_SCALE
                || tr.bbox.x1 >= tr.bbox.x2
                || tr.bbox.y1 >= tr.bbox.y2
                || tr
                    .last_mask_digest
                    .is_some_and(ContentDigest::is_laboratory)
                || runner
                    .active_tracks
                    .insert(tr.track_id, tr.clone())
                    .is_some()
            {
                return Err(TrackerError::CheckpointMismatch);
            }
        }
        runner.resumed_idempotency.clear();
        for &(key, up, rcpt) in &checkpoint.idempotency_entries {
            if up.is_laboratory()
                || rcpt.is_laboratory()
                || runner.resumed_idempotency.insert(key, (up, rcpt)).is_some()
            {
                return Err(TrackerError::CheckpointMismatch);
            }
        }
        runner.frames_completed = checkpoint.frames_completed;
        runner.frames_primary_only = checkpoint.frames_primary_only;
        runner.frames_detector_gap_preserved = checkpoint.frames_detector_gap_preserved;
        runner.frames_pressure_abstained = checkpoint.frames_pressure_abstained;
        runner.frames_replayed = checkpoint.frames_replayed;
        runner.total_tracks_retired = checkpoint.total_tracks_retired;
        runner.total_work_units = checkpoint.total_work_units;
        runner.last_receipt_digest = checkpoint.last_receipt_digest;
        Ok(runner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn box_iou_ppm_exact_geometry_properties() {
        let a = TrackBoundingBox {
            x1: 10,
            y1: 10,
            x2: 50,
            y2: 50,
        };
        let b = TrackBoundingBox {
            x1: 30,
            y1: 10,
            x2: 70,
            y2: 50,
        };
        let c = TrackBoundingBox {
            x1: 100,
            y1: 100,
            x2: 120,
            y2: 120,
        };
        assert_eq!(box_iou_ppm(a, a), SCORE_PPM_SCALE);
        assert_eq!(box_iou_ppm(a, b), box_iou_ppm(b, a));
        // Overlap = 20*40 = 800, Union = 1600+1600-800 = 2400 -> 800/2400 = 333_333 ppm.
        assert_eq!(box_iou_ppm(a, b), 333_333);
        assert_eq!(box_iou_ppm(a, c), 0);
    }

    #[test]
    fn greedy_matcher_matches_exact_bipartite_oracle_on_well_separated_tracks() {
        let track_ids = vec![1, 2, 3];
        let iou_matrix = vec![
            vec![850_000, 50_000, 0],
            vec![40_000, 900_000, 10_000],
            vec![0, 20_000, 780_000],
        ];
        let greedy = greedy_canonical_match(&track_ids, &iou_matrix, 200_000);
        let (oracle_sum, oracle_pairs) = exact_bipartite_oracle_match(&iou_matrix, 200_000);
        let greedy_sum: u64 = greedy.iter().map(|&(_, _, iou)| u64::from(iou)).sum();
        assert_eq!(greedy_sum, oracle_sum);
        assert_eq!(greedy.len(), oracle_pairs.len());

        // Regression: iou_matrix with more rows than track_ids must not panic OOB.
        let truncated = greedy_canonical_match(&[10, 20], &iou_matrix, 200_000);
        assert_eq!(truncated.len(), 2);
    }

    #[test]
    fn tracker_rejects_negative_ts_chained_skew_and_truncated_checkpoint_counts()
    -> Result<(), Box<dyn std::error::Error>> {
        let basis = ContentDigest::sha256(b"trk-unit-basis");
        let privacy = ContentDigest::sha256(b"trk-unit-privacy");
        let det_pol = ContentDigest::sha256(b"trk-unit-det-pol");
        let score_space = ContentDigest::sha256(b"trk-unit-score-space");
        let policy = TrackerCandidatePolicy {
            candidate: TrackerCandidateDescriptor {
                tracker_id: "MOD-TRK-UNIT-001".to_owned(),
                tracker_generation: "bytetrack-unit-v1.0.0".to_owned(),
                bound_detector_policy_digest: det_pol,
                bound_score_space_digest: score_space,
                preprocess_generation: "prep:rgb-v1".to_owned(),
                numeric_generation: "i64-qpixel-v1".to_owned(),
                kernel_generation: "fss-tracker-ref:v1".to_owned(),
                calibration_generation: None,
                license_id: "Apache-2.0".to_owned(),
                offline_only_verified: true,
                license_approved: true,
                production_pure_rust_only: true,
            },
            high_score_threshold_ppm: 600_000,
            low_score_threshold_ppm: 250_000,
            first_stage_min_iou_ppm: 300_000,
            second_stage_min_iou_ppm: 200_000,
            new_track_min_score_ppm: 650_000,
            confirm_hits: 2,
            max_missed_frames: 5,
            require_same_class_match: true,
            max_active_tracks: 16,
            per_frame_work_budget: 10_000,
            scheduling_lane: MediaSchedulingLane::Interactive,
            contract_basis_digest: basis,
            privacy_policy_digest: privacy,
            max_clock_skew_ns: 5_000_000,
        };
        let auth = TrackerAuthority {
            authorized: true,
            principal: "principal:trk-unit".to_owned(),
            privacy_projection_verified: true,
            contract_basis_digest: basis,
            privacy_policy_digest: privacy,
        };
        let mut runner = TrackerCandidateRunner::new(1, Generation(1), policy, &auth)?;
        let make_det = |seq: u64, key: u64, ts: i128| DetectorCandidateReceipt {
            sequence: seq,
            idempotency_key: key,
            stream_id: 1,
            leased_generation: Generation(1),
            principal: "principal:det-unit".to_owned(),
            contract_basis_digest: basis,
            policy_digest: det_pol,
            privacy_policy_digest: privacy,
            score_space_digest: score_space,
            source_custody_root: ContentDigest::sha256(b"src:trk"),
            input_tensor_digest: ContentDigest::sha256(b"in:trk"),
            privacy_mask_digest: ContentDigest::sha256(b"mask:trk"),
            observed_at_ns: TimestampNs(ts),
            outcome: DetectorExecutionOutcome::Completed,
            detections: Vec::new(),
            privacy_suppressed_candidates: 0,
            overflow_truncated_count: 0,
            work_units_charged: 1,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_calibrated: false,
            knowledge_state: KnowledgeState::Estimated,
            provenance_class: ProvenanceClass::Derived,
            completeness: Completeness::Complete,
            may_claim_source_evidence: false,
            grants_effect_authority: false,
            certifies_object_absence: false,
            establishes_person_identity: false,
            production_pure_rust_only: true,
        };
        fn make_in(det: &DetectorCandidateReceipt) -> TrackerFrameInput<'_> {
            TrackerFrameInput {
                detector_receipt: det,
                image_width: 64,
                image_height: 64,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            }
        }

        // Negative timestamp on sequence 1 must be refused immediately.
        let neg = make_det(1, 1, -1);
        assert!(matches!(
            runner.step_frame(&make_in(&neg), &auth),
            Err(TrackerError::ClockRegression { .. })
        ));
        // Sequence 1 at 20ms sets high-water mark; sequence 2 at 16ms (-4ms) succeeds;
        // sequence 3 at 12ms (-8ms behind high-water 20ms) must be refused!
        let f1 = make_det(1, 2, 20_000_000);
        let f2 = make_det(2, 3, 16_000_000);
        let f3 = make_det(3, 4, 12_000_000);
        let _ = runner.step_frame(&make_in(&f1), &auth)?;
        let _ = runner.step_frame(&make_in(&f2), &auth)?;
        assert!(matches!(
            runner.step_frame(&make_in(&f3), &auth),
            Err(TrackerError::ClockRegression { .. })
        ));

        // Truncated wire claiming MAX_ACTIVE_TRACKS entries must fail before allocating.
        let mut enc = CanonicalEncoder::new();
        enc.bytes(&TRACKER_CHECKPOINT_MAGIC);
        enc.u32(u32::from(TRACKER_CHECKPOINT_VERSION));
        enc.u64(1);
        enc.u64(1);
        enc.digest(ContentDigest::sha256(b"p"));
        enc.digest(basis);
        enc.u64(1);
        enc.u64(1);
        enc.bytes(&0_i128.to_be_bytes());
        enc.u32(MAX_ACTIVE_TRACKS as u32);
        assert_eq!(
            TrackerCandidateCheckpoint::decode_canonical(&enc.finish()),
            Err(TrackerError::CorruptCheckpoint)
        );
        Ok(())
    }
}
