#![forbid(unsafe_code)]
//! Geometry- and time-gated cross-camera tracklet association (`FSS-099` / `fss-x4a.19.1`, `WP-130`).
//!
//! Performs deterministic, interval-faithful, privacy-preserving cross-camera tracklet association
//! in pure Rust (`#![forbid(unsafe_code)]`, zero foreign runtime, zero biometric re-identification)
//! under governing invariants `INV-013`, `INV-016`, `INV-037`, `INV-055`, `INV-056`, `INV-069`,
//! `MODEL-INV-006`, and `TIME-OPERATION-TOLERANCE-001`:
//!
//! 1. **Conservative Capture/Transit Interval Gating (`TIME-OPERATION-TOLERANCE-001`):**
//!    Evaluates feasibility using full `[earliest, latest]` capture intervals and explicit declared
//!    clock-offset uncertainty. If timing uncertainty exceeds `max_time_uncertainty_ns`, edges are
//!    classified as `IndeterminateTimeUncertainty` — never widened silently to manufacture matches.
//! 2. **Calibration- & Geometry-Gated Metric Feasibility (`INV-016`, `INV-056`):**
//!    Binds exact `PropertyTwin` digest, `GeometryBasis`, metric `ScaleEvidence`, and per-camera
//!    `CalibrationDisposition`. Cameras with `Invalidate` or `Indeterminate` calibration are
//!    excluded explicitly; relative-only twins refuse metric speed gating fail-closed.
//! 3. **Exact K-Best Competing Hypotheses & Contradiction Preservation (`INV-069`):**
//!    Retains up to `k_best_hypotheses` distinct competing global assignment hypotheses with
//!    deterministic CGSE tie-breaking plus explicit physical contradictions (simultaneous presence
//!    at incompatible locations, superluminal transit speed). Never greedily collapses ambiguous
//!    alternatives into one fabricated identity!
//! 4. **Failure-Domain & Feature-Space Honesty (`INV-013`, `INV-055`, `MODEL-INV-006`):**
//!    Refuses cross-generation appearance feature comparisons fail-closed and distinguishes
//!    associations bridging independent camera failure domains from shared-domain camera pairs.
//! 5. **Strict Anti-Biometric & Plane Separation Locks (`INV-037`, `RISK-005`):**
//!    Zero raw appearance embeddings are emitted in receipts or logs; every receipt and drain
//!    audit seals `establishes_biometric_identity == false`, `grants_effect_authority == false`,
//!    `may_claim_source_evidence == false`, `certifies_physical_absence == false`,
//!    `greedily_collapsed_alternatives == false`, and `production_pure_rust_only == true`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{
    CanonicalDecoder, CanonicalEncoder, CaptureIntervalWithBasis, ClockBasis, Completeness,
    ContentDigest, Generation, KnowledgeState, ProvenanceClass, ResourcePressure, TimestampNs,
};
use fss_geometry::GeometryBasis;

use crate::ScaleEvidence;
use crate::calibration_monitor::CalibrationDisposition;

/// Canonical digest domain for cross-camera association policies (`FSS-099`).
pub const CROSS_CAMERA_ASSOC_POLICY_DOMAIN: &str = "fss.cross_camera_assoc_policy.v1";

/// Canonical digest domain for per-window cross-camera association receipts (`FSS-099`).
pub const CROSS_CAMERA_ASSOC_RECEIPT_DOMAIN: &str = "fss.cross_camera_assoc_receipt.v1";

/// Canonical digest domain for terminal cross-camera association drain audits (`FSS-099`).
pub const CROSS_CAMERA_ASSOC_AUDIT_DOMAIN: &str = "fss.cross_camera_assoc_audit.v1";

/// Immutable integration kernel generation label (`FSS-099`).
pub const CROSS_CAMERA_ASSOC_GENERATION: &str = "fss-twin:cross-camera-assoc-ref:v1";

/// Binary checkpoint wire magic (`FSS-099`).
pub const CROSS_CAMERA_ASSOC_CHECKPOINT_MAGIC: [u8; 4] = *b"CCAC";

/// Supported checkpoint wire version.
pub const CROSS_CAMERA_ASSOC_CHECKPOINT_VERSION: u16 = 1;

/// Fixed-point parts-per-million scale (`1.0 == 1_000_000`).
pub const ASSOC_PPM_SCALE: u32 = 1_000_000;

/// Maximum UTF-8 bytes allowed for bounded identifiers.
pub const MAX_ASSOC_ID_BYTES: usize = 128;

/// Maximum tracklets admitted in one bounded cross-camera association window.
pub const MAX_WINDOW_TRACKLETS: usize = 32;

/// Maximum competing global assignment hypotheses retained (`k-best`).
pub const MAX_K_BEST_HYPOTHESES: usize = 8;

/// Maximum non-biometric appearance embedding dimensionality (`1..=128`).
pub const MAX_ASSOC_EMBEDDING_DIM: usize = 128;

/// Maximum idempotency entries retained in one association session.
pub const MAX_ASSOC_IDEMPOTENCY_ENTRIES: usize = 512;

fn is_valid_non_latest_id(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || s.len() > MAX_ASSOC_ID_BYTES || s.chars().any(char::is_control) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    !(lower == "latest" || lower.ends_with(":latest") || lower.ends_with("/latest"))
}

/// Exact integer square root for `u128` (Newton-Raphson, deterministic across all CPUs).
#[must_use]
fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(2));
    loop {
        let y = (x + n / x) >> 1;
        if y >= x {
            return x;
        }
        x = y;
    }
}

/// Exact fixed-point integer cosine similarity in `0..=1_000_000` ppm (`max(0, cos_sim)`).
///
/// # Errors
/// Returns [`AssocError::MalformedInput`] on length mismatch or zero-norm vectors.
pub fn exact_feature_similarity_ppm(a: &[i32], b: &[i32]) -> Result<u32, AssocError> {
    if a.is_empty() || a.len() != b.len() || a.len() > MAX_ASSOC_EMBEDDING_DIM {
        return Err(AssocError::MalformedInput(
            "feature vectors must be non-empty, equal-length, and within MAX_ASSOC_EMBEDDING_DIM",
        ));
    }
    let mut dot: i128 = 0;
    let mut na: u128 = 0;
    let mut nb: u128 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let xi = i128::from(x);
        let yi = i128::from(y);
        dot = dot
            .checked_add(xi * yi)
            .ok_or(AssocError::MalformedInput("feature dot overflow"))?;
        na = na
            .checked_add(u128::from(x.unsigned_abs()) * u128::from(x.unsigned_abs()))
            .ok_or(AssocError::MalformedInput("feature norm overflow"))?;
        nb = nb
            .checked_add(u128::from(y.unsigned_abs()) * u128::from(y.unsigned_abs()))
            .ok_or(AssocError::MalformedInput("feature norm overflow"))?;
    }
    if na == 0 || nb == 0 {
        return Err(AssocError::MalformedInput("zero-norm feature vector"));
    }
    if dot <= 0 {
        return Ok(0);
    }
    let prod = na
        .checked_mul(nb)
        .ok_or(AssocError::MalformedInput("feature norm product overflow"))?;
    let denom = isqrt_u128(prod).max(1);
    let sim = (u128::try_from(dot)
        .unwrap_or(0)
        .saturating_mul(u128::from(ASSOC_PPM_SCALE)))
        / denom;
    Ok(u32::try_from(sim.min(u128::from(ASSOC_PPM_SCALE))).unwrap_or(ASSOC_PPM_SCALE))
}

/// Exact integer 3D Euclidean distance in millimetres between two millimetre world points.
#[must_use]
pub fn world_distance_mm(a: [i64; 3], b: [i64; 3]) -> u64 {
    let dx = i128::from(a[0]) - i128::from(b[0]);
    let dy = i128::from(a[1]) - i128::from(b[1]);
    let dz = i128::from(a[2]) - i128::from(b[2]);
    let sum_sq = (dx * dx) as u128 + (dy * dy) as u128 + (dz * dz) as u128;
    u64::try_from(isqrt_u128(sum_sq)).unwrap_or(u64::MAX)
}

/// Immutable policy governing cross-camera tracklet association (`SCHEMA-DOMAIN-CROSS-CAMERA-ASSOC-POLICY-001`).
#[derive(Clone, Debug, PartialEq)]
pub struct CrossCameraAssocPolicy {
    /// Immutable association algorithm generation (never `"latest"`).
    pub assoc_generation: String,
    /// Pinned `PropertyTwin` package digest (`INV-016`).
    pub twin_package_digest: ContentDigest,
    /// Exact geometry coordinate basis (`INV-016`).
    pub geometry_basis: GeometryBasis,
    /// Scale evidence (must be metric `Estimated` or `MeasuredAnchor`; `Relative` refused!).
    pub scale_evidence: ScaleEvidence,
    /// Pinned non-biometric appearance feature space digest (`MODEL-INV-006`, `INV-055`).
    pub feature_space_digest: ContentDigest,
    /// Expected appearance embedding dimensionality (`1..=MAX_ASSOC_EMBEDDING_DIM`).
    pub feature_dim: u16,
    /// `TIME-OPERATION-TOLERANCE-001`: hard upper bound on combined time uncertainty (ns).
    /// Edges exceeding this tolerance become `IndeterminateTimeUncertainty`, NEVER widened!
    pub max_time_uncertainty_ns: u64,
    /// Maximum physically plausible target transit speed (mm/s, e.g., `12_000` == 12.0 m/s).
    pub max_transit_speed_mm_per_s: u32,
    /// Maximum tolerated cross-camera transit gap (ns, e.g., `30_000_000_000` == 30 s).
    pub max_transit_gap_ns: u64,
    /// Minimum separation (mm) beyond which simultaneous observations on distinct cameras are
    /// physically contradictory (`SimultaneousDistinctLocations`).
    pub simultaneous_contradiction_distance_mm: u32,
    /// Minimum non-biometric feature similarity (ppm `0..=1_000_000`) when features are supplied.
    pub min_feature_similarity_ppm: u32,
    /// Score margin (ppm) below which top-2 competing hypotheses remain explicitly `AmbiguousCompetingHypotheses`.
    pub ambiguity_margin_ppm: u32,
    /// Number of k-best competing global assignment hypotheses retained (`1..=MAX_K_BEST_HYPOTHESES`).
    pub k_best_hypotheses: u8,
    /// Maximum tracklets per association window (`2..=MAX_WINDOW_TRACKLETS`).
    pub max_tracklets_per_window: u16,
    /// Per-window deterministic work budget (`COST-ASSOC-001`).
    pub per_window_work_budget: u64,
    /// Active `FSS-121` scheduling lane.
    pub scheduling_lane: MediaSchedulingLane,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest (`INV-054`, `INV-037`).
    pub privacy_policy_digest: ContentDigest,
    /// Must be `true`: explicitly prohibits biometric/face re-identification (`RISK-005`).
    pub forbid_biometric_reid: bool,
    /// Must be `true`: pure-Rust production closure with zero foreign runtime fallback.
    pub production_pure_rust_only: bool,
}

impl CrossCameraAssocPolicy {
    /// Validates immutability, metric scale lock, bounds, non-lab digests, and anti-biometric lock.
    ///
    /// # Errors
    /// Returns [`AssocError`].
    pub fn validate(&self) -> Result<(), AssocError> {
        if !is_valid_non_latest_id(&self.assoc_generation) {
            return Err(AssocError::InvalidPolicy(
                "assoc_generation must be non-empty, bounded, and never 'latest'",
            ));
        }
        if self.twin_package_digest.is_laboratory()
            || self.feature_space_digest.is_laboratory()
            || self.contract_basis_digest.is_laboratory()
            || self.privacy_policy_digest.is_laboratory()
        {
            return Err(AssocError::LabDigestRefused);
        }
        match self.scale_evidence {
            ScaleEvidence::Relative => {
                return Err(AssocError::MetricScaleRequired);
            }
            ScaleEvidence::Estimated {
                metres_per_unit, ..
            }
            | ScaleEvidence::MeasuredAnchor {
                metres_per_unit, ..
            } => {
                if !metres_per_unit.is_finite() || metres_per_unit <= 0.0 {
                    return Err(AssocError::InvalidPolicy(
                        "metric scale metres_per_unit must be finite and > 0",
                    ));
                }
            }
        }
        if self.feature_dim == 0 || usize::from(self.feature_dim) > MAX_ASSOC_EMBEDDING_DIM {
            return Err(AssocError::InvalidPolicy(
                "feature_dim must be in 1..=MAX_ASSOC_EMBEDDING_DIM",
            ));
        }
        if self.max_time_uncertainty_ns == 0
            || self.max_transit_speed_mm_per_s == 0
            || self.max_transit_gap_ns == 0
            || self.per_window_work_budget == 0
        {
            return Err(AssocError::InvalidPolicy(
                "timing, speed, gap, and work bounds must be > 0",
            ));
        }
        if self.min_feature_similarity_ppm > ASSOC_PPM_SCALE
            || self.ambiguity_margin_ppm > ASSOC_PPM_SCALE
        {
            return Err(AssocError::InvalidPolicy(
                "ppm thresholds must be <= 1_000_000",
            ));
        }
        if self.k_best_hypotheses == 0
            || usize::from(self.k_best_hypotheses) > MAX_K_BEST_HYPOTHESES
        {
            return Err(AssocError::InvalidPolicy(
                "k_best_hypotheses must be in 1..=MAX_K_BEST_HYPOTHESES",
            ));
        }
        if self.max_tracklets_per_window < 2
            || usize::from(self.max_tracklets_per_window) > MAX_WINDOW_TRACKLETS
        {
            return Err(AssocError::InvalidPolicy(
                "max_tracklets_per_window must be in 2..=MAX_WINDOW_TRACKLETS",
            ));
        }
        if !self.forbid_biometric_reid {
            return Err(AssocError::InvalidPolicy(
                "forbid_biometric_reid must be true (INV-037 / RISK-005)",
            ));
        }
        if !self.production_pure_rust_only {
            return Err(AssocError::InvalidPolicy(
                "production_pure_rust_only must be true",
            ));
        }
        Ok(())
    }

    /// Canonical SHA-256 policy digest (`SCHEMA-DOMAIN-CROSS-CAMERA-ASSOC-POLICY-001`).
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(CROSS_CAMERA_ASSOC_POLICY_DOMAIN);
        enc.text(CROSS_CAMERA_ASSOC_GENERATION);
        enc.text(&self.assoc_generation);
        enc.digest(self.twin_package_digest);
        enc.text(&format!("{:?}", self.geometry_basis));
        enc.digest(self.feature_space_digest);
        enc.u32(u32::from(self.feature_dim));
        enc.u64(self.max_time_uncertainty_ns);
        enc.u32(self.max_transit_speed_mm_per_s);
        enc.u64(self.max_transit_gap_ns);
        enc.u32(self.simultaneous_contradiction_distance_mm);
        enc.u32(self.min_feature_similarity_ppm);
        enc.u32(self.ambiguity_margin_ppm);
        enc.u8(self.k_best_hypotheses);
        enc.u32(u32::from(self.max_tracklets_per_window));
        enc.u64(self.per_window_work_budget);
        enc.u8(self.scheduling_lane as u8);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.privacy_policy_digest);
        enc.bool(self.forbid_biometric_reid);
        enc.bool(self.production_pure_rust_only);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Explicit caller authority for cross-camera association (`Cx`-projected, cognition only).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrossCameraAssocAuthority {
    /// Caller holds explicit association cognition authorization.
    pub authorized: bool,
    /// Acting principal identity.
    pub principal: String,
    /// `INV-054`/`INV-037` privacy projection verified.
    pub privacy_projection_verified: bool,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
}

impl CrossCameraAssocAuthority {
    fn validate_against(&self, policy: &CrossCameraAssocPolicy) -> Result<(), AssocError> {
        if !self.authorized
            || self.principal.trim().is_empty()
            || self.principal.len() > MAX_ASSOC_ID_BYTES
        {
            return Err(AssocError::Unauthorized);
        }
        if !self.privacy_projection_verified {
            return Err(AssocError::PrivacyProjectionMissing);
        }
        if self.contract_basis_digest.is_laboratory() || self.privacy_policy_digest.is_laboratory()
        {
            return Err(AssocError::LabDigestRefused);
        }
        if self.contract_basis_digest != policy.contract_basis_digest
            || self.privacy_policy_digest != policy.privacy_policy_digest
        {
            return Err(AssocError::ContractBasisMismatch);
        }
        Ok(())
    }
}

/// One within-camera tracklet node submitted to cross-camera association.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CameraTrackletNode {
    /// Stable local tracklet identity (e.g., `"cam-north:trk-42"`).
    pub tracklet_id: String,
    /// Originating sensor ID (e.g., `"cam-north"`).
    pub sensor_id: String,
    /// Failure domain of the originating camera (`INV-013`, e.g., `"poe-switch-a"`).
    pub failure_domain: String,
    /// Current calibration disposition of this camera (`INV-056`).
    pub calibration_disposition: CalibrationDisposition,
    /// Coarse object class ID (must match across linked tracklets).
    pub class_id: u32,
    /// Conservative entry/exit capture interval with declared `ClockBasis`.
    pub capture_interval: CaptureIntervalWithBasis,
    /// Additional declared clock-offset uncertainty for this camera (ns, from `FSS-088`).
    pub clock_offset_uncertainty_ns: u64,
    /// World contact position at tracklet exit/midpoint in millimetres (`[x, y, z]`).
    pub world_position_mm: [i64; 3],
    /// Conservative 3D spatial position uncertainty radius (mm).
    pub position_uncertainty_mm: u32,
    /// Verified source media custody root.
    pub source_custody_root: ContentDigest,
    /// Upstream `FSS-077` tracker receipt digest.
    pub tracker_receipt_digest: ContentDigest,
    /// Pinned `MODEL-INV-006` non-biometric appearance feature space digest.
    pub feature_space_digest: ContentDigest,
    /// Optional non-biometric coarse appearance vector (NEVER emitted in receipts/logs!).
    pub appearance_embedding: Option<Vec<i32>>,
    /// Must be `true`: verified outside all `INV-054` spatial privacy masks.
    pub privacy_zone_cleared: bool,
}

/// Pairwise cross-camera feasibility classification between two tracklets.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum PairwiseEdgeStatus {
    /// Geometrically, temporally, and feature-wise feasible transition.
    Feasible = 1,
    /// Physically contradictory: simultaneous presence at incompatible locations.
    ContradictionSimultaneousDistinctLocations = 2,
    /// Physically contradictory: required transit speed exceeds `max_transit_speed_mm_per_s`.
    ContradictionInfeasibleTransitSpeed = 3,
    /// Outside `max_transit_gap_ns` or different coarse class or feature similarity below floor.
    InfeasibleGateRejected = 4,
    /// Combined timing uncertainty exceeded `TIME-OPERATION-TOLERANCE-001` ceiling (`NotObservable`/`Indeterminate`).
    IndeterminateTimeUncertainty = 5,
    /// One or both cameras lacked valid calibration (`INV-056`).
    ExcludedCalibrationInvalid = 6,
    /// Clock basis mismatch without synchronized basis (`ClockBasis` incompatible).
    IncompatibleClockBasis = 7,
}

impl PairwiseEdgeStatus {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Feasible => "feasible",
            Self::ContradictionSimultaneousDistinctLocations => {
                "contradiction_simultaneous_distinct_locations"
            }
            Self::ContradictionInfeasibleTransitSpeed => "contradiction_infeasible_transit_speed",
            Self::InfeasibleGateRejected => "infeasible_gate_rejected",
            Self::IndeterminateTimeUncertainty => "indeterminate_time_uncertainty",
            Self::ExcludedCalibrationInvalid => "excluded_calibration_invalid",
            Self::IncompatibleClockBasis => "incompatible_clock_basis",
        }
    }
}

/// One evaluated pairwise link between tracklets on two distinct cameras.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairwiseAssociationEdge {
    /// Earlier (or lex-first) tracklet ID.
    pub from_tracklet_id: String,
    /// Later (or lex-second) tracklet ID.
    pub to_tracklet_id: String,
    /// Originating sensor of `from_tracklet_id`.
    pub from_sensor_id: String,
    /// Originating sensor of `to_tracklet_id`.
    pub to_sensor_id: String,
    /// Feasibility / contradiction status.
    pub status: PairwiseEdgeStatus,
    /// Conservative minimum distance between world positions (mm).
    pub min_distance_mm: u64,
    /// Combined time uncertainty across both intervals and clock-offset bounds (ns).
    pub combined_time_uncertainty_ns: u64,
    /// Optional non-biometric appearance similarity (ppm `0..=1_000_000`; zero raw embeddings!).
    pub feature_similarity_ppm: Option<u32>,
    /// Composite compatibility score (`0..=1_000_000` ppm, `0` when infeasible/contradicted).
    pub compatibility_score_ppm: u32,
    /// True iff `from` and `to` cameras belong to distinct failure domains (`INV-013`).
    pub bridges_independent_failure_domains: bool,
}

/// One competing global assignment hypothesis retained in the k-best frontier (`INV-069`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssociationHypothesis {
    /// 1-based canonical rank (`1` is best).
    pub rank: u8,
    /// Accepted cross-camera tracklet pairs `(from_tracklet_id, to_tracklet_id)` sorted canonically.
    pub linked_pairs: Vec<(String, String)>,
    /// Tracklet IDs left unlinked (singleton entities) in this hypothesis.
    pub singleton_tracklets: Vec<String>,
    /// Aggregate integer score (`sum` of linked pair compatibility ppm).
    pub total_score_ppm: u64,
    /// Distinct camera failure domains bridged by at least one independent link in this hypothesis.
    pub independent_failure_domains_bridged: u32,
    /// True iff EVERY linked pair in this hypothesis bridges independent failure domains.
    pub all_links_independent_domains: bool,
}

/// Non-collapsed outcome of one cross-camera association window (`FSS-099`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum AssocWindowOutcome {
    /// Top hypothesis clearly dominates runner-up by `>= ambiguity_margin_ppm`.
    ResolvedDistinctBest = 1,
    /// Top-2 competing hypotheses fall within `ambiguity_margin_ppm` — ALL retained, NEVER merged!
    AmbiguousCompetingHypotheses = 2,
    /// No feasible cross-camera pairs exist (all tracklets remain distinct singletons).
    NoFeasibleCrossCameraLinks = 3,
    /// Window had degraded timing/calibration preventing confident linkage (`Indeterminate`).
    DegradedTimingOrCalibration = 4,
    /// Non-incident association shed under `FSS-121` pressure (`KnowledgeState::NotObservable`).
    PressureShedNotObservable = 5,
    /// Exact duplicate window replayed idempotently.
    IdempotentReplay = 6,
}

impl AssocWindowOutcome {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ResolvedDistinctBest => "resolved_distinct_best",
            Self::AmbiguousCompetingHypotheses => "ambiguous_competing_hypotheses",
            Self::NoFeasibleCrossCameraLinks => "no_feasible_cross_camera_links",
            Self::DegradedTimingOrCalibration => "degraded_timing_or_calibration",
            Self::PressureShedNotObservable => "pressure_shed_not_observable",
            Self::IdempotentReplay => "idempotent_replay",
        }
    }
}

/// One bounded cross-camera association window request.
#[derive(Clone, Debug)]
pub struct AssocWindowRequest<'a> {
    /// Strictly increasing per-session window sequence (1-based).
    pub sequence: u64,
    /// Caller idempotency key.
    pub idempotency_key: u64,
    /// Monotonic window evaluation timestamp (ns).
    pub evaluated_at_ns: TimestampNs,
    /// Tracklet nodes observed across cameras in this window.
    pub tracklets: &'a [CameraTrackletNode],
    /// Active `FSS-121` media pressure rung.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure signal.
    pub resource_pressure: ResourcePressure,
    /// Whether this window belongs to an incident-critical path (`INV-003`/`INV-040`).
    pub is_incident_critical: bool,
}

/// Sealed canonical cross-camera association receipt (`SCHEMA-DOMAIN-CROSS-CAMERA-ASSOC-RECEIPT-001`).
///
/// Emits ZERO raw appearance embeddings and NEVER greedily collapses competing hypotheses!
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrossCameraAssocReceipt {
    /// Monotonic window sequence.
    pub sequence: u64,
    /// Caller idempotency key.
    pub idempotency_key: u64,
    /// Bound session ID.
    pub session_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Acting principal identity.
    pub principal: String,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
    /// Pinned `PropertyTwin` package digest.
    pub twin_package_digest: ContentDigest,
    /// Pinned `MODEL-INV-006` feature space digest.
    pub feature_space_digest: ContentDigest,
    /// Window evaluation timestamp (ns).
    pub evaluated_at_ns: TimestampNs,
    /// Non-collapsed window outcome.
    pub outcome: AssocWindowOutcome,
    /// Complete ordered pairwise evaluations (including explicit contradictions & indeterminate timing!).
    pub pairwise_edges: Vec<PairwiseAssociationEdge>,
    /// Retained k-best competing global assignment hypotheses (`INV-069`).
    pub k_best_hypotheses: Vec<AssociationHypothesis>,
    /// Margin between top-1 and top-2 hypothesis scores (ppm, `None` if `< 2` hypotheses).
    pub top2_margin_ppm: Option<u64>,
    /// Count of explicit physical contradictions recorded.
    pub contradiction_count: u32,
    /// Count of edges marked `IndeterminateTimeUncertainty` (`TIME-OPERATION-TOLERANCE-001`).
    pub time_uncertainty_indeterminate_count: u32,
    /// Count of tracklets excluded due to invalid/indeterminate calibration (`INV-056`).
    pub calibration_excluded_tracklets: u32,
    /// Deterministic `COST-ASSOC-001` work units charged.
    pub work_units_charged: u64,
    /// Active `FSS-121` pressure rung.
    pub pressure_rung: MediaDegradationRung,
    /// Coarse resource pressure signal.
    pub resource_pressure: ResourcePressure,
    /// Orthogonal knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Always `ProvenanceClass::Derived`.
    pub provenance_class: ProvenanceClass,
    /// Orthogonal completeness indicator.
    pub completeness: Completeness,
    /// Mandatory plane & privacy locks:
    /// Always `false`: cross-camera association NEVER establishes biometric identity (`RISK-005`).
    pub establishes_biometric_identity: bool,
    /// Always `false`: derived association NEVER grants effect authority.
    pub grants_effect_authority: bool,
    /// Always `false`: derived association NEVER claims raw source custody.
    pub may_claim_source_evidence: bool,
    /// Always `false`: unlinked/abstained window NEVER certifies physical absence.
    pub certifies_physical_absence: bool,
    /// Always `false`: competing alternatives are NEVER greedily collapsed (`INV-069`).
    pub greedily_collapsed_alternatives: bool,
    /// Always `true`: pure-Rust production closure.
    pub production_pure_rust_only: bool,
}

impl CrossCameraAssocReceipt {
    /// Canonical SHA-256 receipt digest (`SCHEMA-DOMAIN-CROSS-CAMERA-ASSOC-RECEIPT-001`).
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(CROSS_CAMERA_ASSOC_RECEIPT_DOMAIN);
        enc.u64(self.sequence);
        enc.u64(self.idempotency_key);
        enc.u64(self.session_id);
        enc.u64(self.leased_generation.0);
        enc.text(&self.principal);
        enc.digest(self.contract_basis_digest);
        enc.digest(self.policy_digest);
        enc.digest(self.privacy_policy_digest);
        enc.digest(self.twin_package_digest);
        enc.digest(self.feature_space_digest);
        enc.bytes(&self.evaluated_at_ns.0.to_be_bytes());
        enc.u8(self.outcome as u8);
        enc.u32(u32::try_from(self.pairwise_edges.len()).unwrap_or(u32::MAX));
        for e in &self.pairwise_edges {
            enc.text(&e.from_tracklet_id);
            enc.text(&e.to_tracklet_id);
            enc.text(&e.from_sensor_id);
            enc.text(&e.to_sensor_id);
            enc.u8(e.status as u8);
            enc.u64(e.min_distance_mm);
            enc.u64(e.combined_time_uncertainty_ns);
            match e.feature_similarity_ppm {
                Some(s) => {
                    enc.bool(true);
                    enc.u32(s);
                }
                None => enc.bool(false),
            }
            enc.u32(e.compatibility_score_ppm);
            enc.bool(e.bridges_independent_failure_domains);
        }
        enc.u32(u32::try_from(self.k_best_hypotheses.len()).unwrap_or(u32::MAX));
        for h in &self.k_best_hypotheses {
            enc.u8(h.rank);
            enc.u32(u32::try_from(h.linked_pairs.len()).unwrap_or(u32::MAX));
            for (a, b) in &h.linked_pairs {
                enc.text(a);
                enc.text(b);
            }
            enc.u32(u32::try_from(h.singleton_tracklets.len()).unwrap_or(u32::MAX));
            for s in &h.singleton_tracklets {
                enc.text(s);
            }
            enc.u64(h.total_score_ppm);
            enc.u32(h.independent_failure_domains_bridged);
            enc.bool(h.all_links_independent_domains);
        }
        match self.top2_margin_ppm {
            Some(m) => {
                enc.bool(true);
                enc.u64(m);
            }
            None => enc.bool(false),
        }
        enc.u32(self.contradiction_count);
        enc.u32(self.time_uncertainty_indeterminate_count);
        enc.u32(self.calibration_excluded_tracklets);
        enc.u64(self.work_units_charged);
        enc.u8(self.pressure_rung.level());
        enc.text(self.resource_pressure.as_str());
        enc.text(self.knowledge_state.as_str());
        enc.text(self.provenance_class.as_str());
        enc.text(self.completeness.as_str());
        enc.bool(self.establishes_biometric_identity);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.may_claim_source_evidence);
        enc.bool(self.certifies_physical_absence);
        enc.bool(self.greedily_collapsed_alternatives);
        enc.bool(self.production_pure_rust_only);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Lifecycle state of [`CrossCameraAssociator`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssocRunnerState {
    /// Active and accepting cross-camera association windows.
    Active,
    /// Cooperative cancel requested.
    CancelRequested,
    /// Terminally drained.
    Drained,
}

impl AssocRunnerState {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::CancelRequested => "cancel_requested",
            Self::Drained => "drained",
        }
    }
}

/// Terminal drain audit (`SCHEMA-DOMAIN-CROSS-CAMERA-ASSOC-AUDIT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrossCameraAssocDrainAudit {
    /// Bound session ID.
    pub session_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Terminal lifecycle state.
    pub terminal_state: AssocRunnerState,
    /// Count of resolved distinct-best windows.
    pub resolved_windows: u64,
    /// Count of ambiguous competing-hypothesis windows preserved.
    pub ambiguous_windows: u64,
    /// Count of degraded timing/calibration windows.
    pub degraded_windows: u64,
    /// Count of pressure-shed windows.
    pub pressure_shed_windows: u64,
    /// Count of idempotent replays.
    pub replayed_windows: u64,
    /// Total physical contradictions recorded.
    pub total_contradictions: u64,
    /// Total `COST-ASSOC-001` work units charged.
    pub total_work_units: u64,
    /// Last accepted sequence.
    pub last_sequence: u64,
    /// Optional last receipt digest.
    pub last_receipt_digest: Option<ContentDigest>,
    /// Mandatory plane locks.
    pub establishes_biometric_identity: bool,
    /// Always `false`.
    pub grants_effect_authority: bool,
    /// Always `false`.
    pub certifies_physical_absence: bool,
    /// Always `true`.
    pub production_pure_rust_only: bool,
}

impl CrossCameraAssocDrainAudit {
    /// Canonical SHA-256 audit digest (`SCHEMA-DOMAIN-CROSS-CAMERA-ASSOC-AUDIT-001`).
    #[must_use]
    pub fn audit_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(CROSS_CAMERA_ASSOC_AUDIT_DOMAIN);
        enc.u64(self.session_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.text(self.terminal_state.as_str());
        enc.u64(self.resolved_windows);
        enc.u64(self.ambiguous_windows);
        enc.u64(self.degraded_windows);
        enc.u64(self.pressure_shed_windows);
        enc.u64(self.replayed_windows);
        enc.u64(self.total_contradictions);
        enc.u64(self.total_work_units);
        enc.u64(self.last_sequence);
        match self.last_receipt_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.bool(self.establishes_biometric_identity);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.certifies_physical_absence);
        enc.bool(self.production_pure_rust_only);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Canonical crash/restart checkpoint (`CCAC` wire format).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrossCameraAssocCheckpoint {
    /// Wire version (`CROSS_CAMERA_ASSOC_CHECKPOINT_VERSION`).
    pub version: u16,
    /// Bound session ID.
    pub session_id: u64,
    /// Bound generation lease.
    pub leased_generation: Generation,
    /// Pinned policy digest.
    pub policy_digest: ContentDigest,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Last accepted sequence.
    pub last_sequence: u64,
    /// Last evaluated timestamp.
    pub last_evaluated_at_ns: Option<TimestampNs>,
    /// Last emitted receipt digest.
    pub last_receipt_digest: Option<ContentDigest>,
    /// Cumulative counters.
    pub resolved_windows: u64,
    /// Ambiguous windows counter.
    pub ambiguous_windows: u64,
    /// Degraded windows counter.
    pub degraded_windows: u64,
    /// Pressure shed windows counter.
    pub pressure_shed_windows: u64,
    /// Replayed windows counter.
    pub replayed_windows: u64,
    /// Total contradictions counter.
    pub total_contradictions: u64,
    /// Total work units charged.
    pub total_work_units: u64,
}

impl CrossCameraAssocCheckpoint {
    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.bytes(&CROSS_CAMERA_ASSOC_CHECKPOINT_MAGIC);
        enc.u32(u32::from(self.version));
        enc.u64(self.session_id);
        enc.u64(self.leased_generation.0);
        enc.digest(self.policy_digest);
        enc.digest(self.contract_basis_digest);
        enc.u64(self.last_sequence);
        match self.last_evaluated_at_ns {
            Some(ts) => {
                enc.bool(true);
                enc.bytes(&ts.0.to_be_bytes());
            }
            None => enc.bool(false),
        }
        match self.last_receipt_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.u64(self.resolved_windows);
        enc.u64(self.ambiguous_windows);
        enc.u64(self.degraded_windows);
        enc.u64(self.pressure_shed_windows);
        enc.u64(self.replayed_windows);
        enc.u64(self.total_contradictions);
        enc.u64(self.total_work_units);
    }

    fn integrity_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    /// Encodes checkpoint with trailing SHA-256 seal.
    #[must_use]
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        enc.digest(self.integrity_digest());
        enc.finish()
    }

    /// Decodes and verifies canonical `CCAC` checkpoint bytes fail-closed.
    ///
    /// # Errors
    /// Returns [`AssocError::CorruptCheckpoint`] or [`AssocError::IncompatibleCheckpointVersion`].
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, AssocError> {
        let mut dec = CanonicalDecoder::new(bytes);
        let magic = dec.bytes().map_err(|_| AssocError::CorruptCheckpoint)?;
        if magic != CROSS_CAMERA_ASSOC_CHECKPOINT_MAGIC {
            return Err(AssocError::CorruptCheckpoint);
        }
        let ver_u32 = dec.u32().map_err(|_| AssocError::CorruptCheckpoint)?;
        let version = u16::try_from(ver_u32).map_err(|_| AssocError::CorruptCheckpoint)?;
        if version != CROSS_CAMERA_ASSOC_CHECKPOINT_VERSION {
            return Err(AssocError::IncompatibleCheckpointVersion {
                found: version,
                expected: CROSS_CAMERA_ASSOC_CHECKPOINT_VERSION,
            });
        }
        let session_id = dec.u64().map_err(|_| AssocError::CorruptCheckpoint)?;
        let leased_generation = Generation(dec.u64().map_err(|_| AssocError::CorruptCheckpoint)?);
        let policy_digest = dec.digest().map_err(|_| AssocError::CorruptCheckpoint)?;
        let contract_basis_digest = dec.digest().map_err(|_| AssocError::CorruptCheckpoint)?;
        let last_sequence = dec.u64().map_err(|_| AssocError::CorruptCheckpoint)?;
        let has_ts = dec.bool().map_err(|_| AssocError::CorruptCheckpoint)?;
        let last_evaluated_at_ns = if has_ts {
            let ts_bytes = dec.bytes().map_err(|_| AssocError::CorruptCheckpoint)?;
            let ts_arr: [u8; 16] = ts_bytes
                .try_into()
                .map_err(|_| AssocError::CorruptCheckpoint)?;
            Some(TimestampNs(i128::from_be_bytes(ts_arr)))
        } else {
            None
        };
        let has_rcpt = dec.bool().map_err(|_| AssocError::CorruptCheckpoint)?;
        let last_receipt_digest = if has_rcpt {
            Some(dec.digest().map_err(|_| AssocError::CorruptCheckpoint)?)
        } else {
            None
        };
        let resolved_windows = dec.u64().map_err(|_| AssocError::CorruptCheckpoint)?;
        let ambiguous_windows = dec.u64().map_err(|_| AssocError::CorruptCheckpoint)?;
        let degraded_windows = dec.u64().map_err(|_| AssocError::CorruptCheckpoint)?;
        let pressure_shed_windows = dec.u64().map_err(|_| AssocError::CorruptCheckpoint)?;
        let replayed_windows = dec.u64().map_err(|_| AssocError::CorruptCheckpoint)?;
        let total_contradictions = dec.u64().map_err(|_| AssocError::CorruptCheckpoint)?;
        let total_work_units = dec.u64().map_err(|_| AssocError::CorruptCheckpoint)?;
        let expected_seal = dec.digest().map_err(|_| AssocError::CorruptCheckpoint)?;
        dec.ensure_finished()
            .map_err(|_| AssocError::CorruptCheckpoint)?;
        let cp = Self {
            version,
            session_id,
            leased_generation,
            policy_digest,
            contract_basis_digest,
            last_sequence,
            last_evaluated_at_ns,
            last_receipt_digest,
            resolved_windows,
            ambiguous_windows,
            degraded_windows,
            pressure_shed_windows,
            replayed_windows,
            total_contradictions,
            total_work_units,
        };
        if cp.integrity_digest() != expected_seal {
            return Err(AssocError::CorruptCheckpoint);
        }
        Ok(cp)
    }
}

/// Fail-closed typed errors for `FSS-099` cross-camera association.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AssocError {
    /// Policy invalid or uses floating `"latest"` generation.
    InvalidPolicy(&'static str),
    /// Relative-only twin cannot support metric transit-speed association (`INV-016`).
    MetricScaleRequired,
    /// Laboratory digest refused (`INV-032`).
    LabDigestRefused,
    /// Caller unauthorized.
    Unauthorized,
    /// `INV-054`/`INV-037` privacy projection missing.
    PrivacyProjectionMissing,
    /// `ContractBasis` or privacy policy mismatch.
    ContractBasisMismatch,
    /// Tracklet violated `INV-054` spatial privacy clearance.
    TrackletPrivacyDenied,
    /// `MODEL-INV-006` / `INV-055`: tracklet feature space mismatched policy generation.
    FeatureSpaceMismatch,
    /// Malformed tracklet list, duplicate tracklet ID, or over-limit window.
    MalformedInput(&'static str),
    /// Sequence did not strictly increase.
    OutOfOrderSequence {
        /// Last accepted sequence.
        last_sequence: u64,
        /// Received sequence.
        received_sequence: u64,
    },
    /// Same idempotency key reused with conflicting window inputs.
    DuplicateIdempotencyConflict {
        /// Conflicting idempotency key.
        idempotency_key: u64,
    },
    /// Deterministic `COST-ASSOC-001` work budget exhausted.
    WorkBudgetExhausted {
        /// Requested units.
        requested: u64,
        /// Budget ceiling.
        budget: u64,
    },
    /// Associator not in `Active` state.
    InvalidLifecycleState(AssocRunnerState),
    /// Corrupt checkpoint bytes or seal mismatch.
    CorruptCheckpoint,
    /// Incompatible checkpoint wire version.
    IncompatibleCheckpointVersion {
        /// Found wire version.
        found: u16,
        /// Expected wire version.
        expected: u16,
    },
    /// Checkpoint session/generation/policy pins disagree.
    CheckpointMismatch,
}

impl fmt::Display for AssocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(m) => write!(f, "invalid cross-camera assoc policy: {m}"),
            Self::MetricScaleRequired => {
                write!(
                    f,
                    "metric ScaleEvidence required for geometric transit gating"
                )
            }
            Self::LabDigestRefused => write!(f, "laboratory digest refused (INV-032)"),
            Self::Unauthorized => write!(f, "unauthorized cross-camera association caller"),
            Self::PrivacyProjectionMissing => write!(f, "privacy projection missing (INV-054)"),
            Self::ContractBasisMismatch => write!(f, "ContractBasis or privacy policy mismatch"),
            Self::TrackletPrivacyDenied => {
                write!(f, "tracklet lacks spatial privacy clearance (INV-054)")
            }
            Self::FeatureSpaceMismatch => {
                write!(
                    f,
                    "tracklet appearance feature space mismatch (MODEL-INV-006)"
                )
            }
            Self::MalformedInput(m) => write!(f, "malformed association input: {m}"),
            Self::OutOfOrderSequence {
                last_sequence,
                received_sequence,
            } => write!(
                f,
                "out-of-order sequence: last={last_sequence}, received={received_sequence}"
            ),
            Self::DuplicateIdempotencyConflict { idempotency_key } => {
                write!(
                    f,
                    "duplicate idempotency conflict for key {idempotency_key}"
                )
            }
            Self::WorkBudgetExhausted { requested, budget } => {
                write!(
                    f,
                    "work budget exhausted: requested={requested} > budget={budget}"
                )
            }
            Self::InvalidLifecycleState(s) => write!(f, "invalid lifecycle state: {}", s.as_str()),
            Self::CorruptCheckpoint => write!(f, "corrupt cross-camera assoc checkpoint"),
            Self::IncompatibleCheckpointVersion { found, expected } => {
                write!(
                    f,
                    "incompatible checkpoint version: found={found}, expected={expected}"
                )
            }
            Self::CheckpointMismatch => write!(f, "checkpoint session/policy pins mismatch"),
        }
    }
}

impl Error for AssocError {}

/// Evaluates exact conservative interval/geometry/feature feasibility for one cross-camera pair.
fn evaluate_pair(
    policy: &CrossCameraAssocPolicy,
    a: &CameraTrackletNode,
    b: &CameraTrackletNode,
) -> Result<PairwiseAssociationEdge, AssocError> {
    // Order pair chronologically by earliest capture bound, breaking ties by tracklet_id.
    let (first, second) = if a.capture_interval.interval.earliest
        < b.capture_interval.interval.earliest
        || (a.capture_interval.interval.earliest == b.capture_interval.interval.earliest
            && a.tracklet_id <= b.tracklet_id)
    {
        (a, b)
    } else {
        (b, a)
    };

    let raw_dist = world_distance_mm(first.world_position_mm, second.world_position_mm);
    let pos_margin = u64::from(first.position_uncertainty_mm)
        .saturating_add(u64::from(second.position_uncertainty_mm));
    let min_dist_mm = raw_dist.saturating_sub(pos_margin);
    let independent_domains = first.failure_domain != second.failure_domain;

    let combined_time_unc_ns = u64::try_from(
        first
            .capture_interval
            .interval
            .uncertainty_ns()
            .saturating_add(second.capture_interval.interval.uncertainty_ns())
            .saturating_add(u128::from(first.clock_offset_uncertainty_ns))
            .saturating_add(u128::from(second.clock_offset_uncertainty_ns)),
    )
    .unwrap_or(u64::MAX);

    // 1. Calibration gate (INV-056): invalidated/indeterminate calibration excludes metric links.
    if first.calibration_disposition != CalibrationDisposition::ValidUnderPolicy
        || second.calibration_disposition != CalibrationDisposition::ValidUnderPolicy
    {
        return Ok(PairwiseAssociationEdge {
            from_tracklet_id: first.tracklet_id.clone(),
            to_tracklet_id: second.tracklet_id.clone(),
            from_sensor_id: first.sensor_id.clone(),
            to_sensor_id: second.sensor_id.clone(),
            status: PairwiseEdgeStatus::ExcludedCalibrationInvalid,
            min_distance_mm: min_dist_mm,
            combined_time_uncertainty_ns: combined_time_unc_ns,
            feature_similarity_ppm: None,
            compatibility_score_ppm: 0,
            bridges_independent_failure_domains: independent_domains,
        });
    }

    // 2. Clock basis compatibility gate.
    if first.capture_interval.basis != second.capture_interval.basis
        || matches!(first.capture_interval.basis, ClockBasis::DeviceMonotonic)
    {
        return Ok(PairwiseAssociationEdge {
            from_tracklet_id: first.tracklet_id.clone(),
            to_tracklet_id: second.tracklet_id.clone(),
            from_sensor_id: first.sensor_id.clone(),
            to_sensor_id: second.sensor_id.clone(),
            status: PairwiseEdgeStatus::IncompatibleClockBasis,
            min_distance_mm: min_dist_mm,
            combined_time_uncertainty_ns: combined_time_unc_ns,
            feature_similarity_ppm: None,
            compatibility_score_ppm: 0,
            bridges_independent_failure_domains: independent_domains,
        });
    }

    // 3. TIME-OPERATION-TOLERANCE-001: combined uncertainty above ceiling -> Indeterminate!
    if combined_time_unc_ns > policy.max_time_uncertainty_ns {
        return Ok(PairwiseAssociationEdge {
            from_tracklet_id: first.tracklet_id.clone(),
            to_tracklet_id: second.tracklet_id.clone(),
            from_sensor_id: first.sensor_id.clone(),
            to_sensor_id: second.sensor_id.clone(),
            status: PairwiseEdgeStatus::IndeterminateTimeUncertainty,
            min_distance_mm: min_dist_mm,
            combined_time_uncertainty_ns: combined_time_unc_ns,
            feature_similarity_ppm: None,
            compatibility_score_ppm: 0,
            bridges_independent_failure_domains: independent_domains,
        });
    }

    // 4. Coarse object class match gate.
    if first.class_id != second.class_id {
        return Ok(PairwiseAssociationEdge {
            from_tracklet_id: first.tracklet_id.clone(),
            to_tracklet_id: second.tracklet_id.clone(),
            from_sensor_id: first.sensor_id.clone(),
            to_sensor_id: second.sensor_id.clone(),
            status: PairwiseEdgeStatus::InfeasibleGateRejected,
            min_distance_mm: min_dist_mm,
            combined_time_uncertainty_ns: combined_time_unc_ns,
            feature_similarity_ppm: None,
            compatibility_score_ppm: 0,
            bridges_independent_failure_domains: independent_domains,
        });
    }

    // 5. Conservative temporal overlap / transit interval check.
    let offset_pad = i128::from(first.clock_offset_uncertainty_ns)
        + i128::from(second.clock_offset_uncertainty_ns);
    let max_dt_ns_i128 = second
        .capture_interval
        .interval
        .latest
        .0
        .saturating_sub(first.capture_interval.interval.earliest.0)
        .saturating_add(offset_pad);
    let min_gap_ns_i128 = second
        .capture_interval
        .interval
        .earliest
        .0
        .saturating_sub(first.capture_interval.interval.latest.0)
        .saturating_sub(offset_pad);

    // Definite simultaneous presence: intervals strictly overlap even after offset uncertainty!
    let definitely_simultaneous = first.capture_interval.interval.earliest.0 + offset_pad
        < second.capture_interval.interval.latest.0
        && second.capture_interval.interval.earliest.0 + offset_pad
            < first.capture_interval.interval.latest.0;

    if definitely_simultaneous
        && min_dist_mm > u64::from(policy.simultaneous_contradiction_distance_mm)
    {
        return Ok(PairwiseAssociationEdge {
            from_tracklet_id: first.tracklet_id.clone(),
            to_tracklet_id: second.tracklet_id.clone(),
            from_sensor_id: first.sensor_id.clone(),
            to_sensor_id: second.sensor_id.clone(),
            status: PairwiseEdgeStatus::ContradictionSimultaneousDistinctLocations,
            min_distance_mm: min_dist_mm,
            combined_time_uncertainty_ns: combined_time_unc_ns,
            feature_similarity_ppm: None,
            compatibility_score_ppm: 0,
            bridges_independent_failure_domains: independent_domains,
        });
    }

    if min_gap_ns_i128 > i128::from(policy.max_transit_gap_ns) {
        return Ok(PairwiseAssociationEdge {
            from_tracklet_id: first.tracklet_id.clone(),
            to_tracklet_id: second.tracklet_id.clone(),
            from_sensor_id: first.sensor_id.clone(),
            to_sensor_id: second.sensor_id.clone(),
            status: PairwiseEdgeStatus::InfeasibleGateRejected,
            min_distance_mm: min_dist_mm,
            combined_time_uncertainty_ns: combined_time_unc_ns,
            feature_similarity_ppm: None,
            compatibility_score_ppm: 0,
            bridges_independent_failure_domains: independent_domains,
        });
    }

    // Physical speed feasibility: min_dist_mm * 1_000_000_000 <= max_speed_mm_per_s * max_dt_ns
    let max_dt_u128 = u128::try_from(max_dt_ns_i128.max(0)).unwrap_or(0);
    let max_reachable_mm =
        (u128::from(policy.max_transit_speed_mm_per_s).saturating_mul(max_dt_u128)) / 1_000_000_000;
    if u128::from(min_dist_mm) > max_reachable_mm {
        return Ok(PairwiseAssociationEdge {
            from_tracklet_id: first.tracklet_id.clone(),
            to_tracklet_id: second.tracklet_id.clone(),
            from_sensor_id: first.sensor_id.clone(),
            to_sensor_id: second.sensor_id.clone(),
            status: PairwiseEdgeStatus::ContradictionInfeasibleTransitSpeed,
            min_distance_mm: min_dist_mm,
            combined_time_uncertainty_ns: combined_time_unc_ns,
            feature_similarity_ppm: None,
            compatibility_score_ppm: 0,
            bridges_independent_failure_domains: independent_domains,
        });
    }

    // 6. Optional compatible non-biometric appearance feature similarity gate.
    let feat_sim = match (&first.appearance_embedding, &second.appearance_embedding) {
        (Some(ea), Some(eb)) => {
            let s = exact_feature_similarity_ppm(ea, eb)?;
            if s < policy.min_feature_similarity_ppm {
                return Ok(PairwiseAssociationEdge {
                    from_tracklet_id: first.tracklet_id.clone(),
                    to_tracklet_id: second.tracklet_id.clone(),
                    from_sensor_id: first.sensor_id.clone(),
                    to_sensor_id: second.sensor_id.clone(),
                    status: PairwiseEdgeStatus::InfeasibleGateRejected,
                    min_distance_mm: min_dist_mm,
                    combined_time_uncertainty_ns: combined_time_unc_ns,
                    feature_similarity_ppm: Some(s),
                    compatibility_score_ppm: 0,
                    bridges_independent_failure_domains: independent_domains,
                });
            }
            Some(s)
        }
        _ => None,
    };

    // Deterministic integer compatibility score combining kinematic headroom (40%) and appearance (60%).
    let kinematic_ppm: u32 = if max_reachable_mm == 0 {
        ASSOC_PPM_SCALE
    } else {
        let ratio = (u128::from(min_dist_mm).saturating_mul(u128::from(ASSOC_PPM_SCALE)))
            / max_reachable_mm.max(1);
        ASSOC_PPM_SCALE.saturating_sub(
            u32::try_from(ratio.min(u128::from(ASSOC_PPM_SCALE))).unwrap_or(ASSOC_PPM_SCALE),
        )
    };
    let compat_ppm = match feat_sim {
        Some(f) => ((u64::from(kinematic_ppm) * 40 + u64::from(f) * 60) / 100) as u32,
        None => kinematic_ppm,
    };

    Ok(PairwiseAssociationEdge {
        from_tracklet_id: first.tracklet_id.clone(),
        to_tracklet_id: second.tracklet_id.clone(),
        from_sensor_id: first.sensor_id.clone(),
        to_sensor_id: second.sensor_id.clone(),
        status: PairwiseEdgeStatus::Feasible,
        min_distance_mm: min_dist_mm,
        combined_time_uncertainty_ns: combined_time_unc_ns,
        feature_similarity_ppm: feat_sim,
        compatibility_score_ppm: compat_ppm.max(1),
        bridges_independent_failure_domains: independent_domains,
    })
}

/// Exact bounded backtracking enumeration of top-K vertex-disjoint cross-camera matchings (`INV-069`).
fn enumerate_k_best_hypotheses(
    tracklet_ids: &[String],
    feasible_edges: &[(usize, usize, u32, bool)],
    k: usize,
    work_budget: u64,
    work_used: &mut u64,
) -> Result<Vec<AssociationHypothesis>, AssocError> {
    let n = tracklet_ids.len();
    let mut used = vec![false; n];
    let mut chosen: Vec<(usize, usize, bool)> = Vec::new();
    let mut results: Vec<(u64, Vec<(String, String)>, Vec<String>, u32, bool)> = Vec::new();

    fn dfs(
        edge_idx: usize,
        edges: &[(usize, usize, u32, bool)],
        tracklet_ids: &[String],
        used: &mut [bool],
        chosen: &mut Vec<(usize, usize, bool)>,
        score: u64,
        results: &mut Vec<(u64, Vec<(String, String)>, Vec<String>, u32, bool)>,
        k: usize,
        work_budget: u64,
        work_used: &mut u64,
    ) -> Result<(), AssocError> {
        *work_used = work_used.saturating_add(1);
        if *work_used > work_budget {
            return Err(AssocError::WorkBudgetExhausted {
                requested: *work_used,
                budget: work_budget,
            });
        }
        if edge_idx == edges.len() {
            if chosen.is_empty() {
                return Ok(());
            }
            let mut pairs: Vec<(String, String)> = chosen
                .iter()
                .map(|&(u, v, _)| (tracklet_ids[u].clone(), tracklet_ids[v].clone()))
                .collect();
            pairs.sort();
            let mut singletons = Vec::new();
            for (idx, &is_used) in used.iter().enumerate() {
                if !is_used {
                    singletons.push(tracklet_ids[idx].clone());
                }
            }
            singletons.sort();
            let indep_count = u32::try_from(chosen.iter().filter(|e| e.2).count()).unwrap_or(0);
            let all_indep = chosen.iter().all(|e| e.2);
            results.push((score, pairs, singletons, indep_count, all_indep));
            // Canonical CGSE ordering: score desc, pairs lex asc.
            results.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            if results.len() > k {
                results.truncate(k);
            }
            return Ok(());
        }

        let (u, v, w, indep) = edges[edge_idx];
        // Branch 1: take edge (u, v) if both endpoints free.
        if !used[u] && !used[v] {
            used[u] = true;
            used[v] = true;
            chosen.push((u, v, indep));
            dfs(
                edge_idx + 1,
                edges,
                tracklet_ids,
                used,
                chosen,
                score.saturating_add(u64::from(w)),
                results,
                k,
                work_budget,
                work_used,
            )?;
            chosen.pop();
            used[u] = false;
            used[v] = false;
        }
        // Branch 2: skip edge (u, v).
        dfs(
            edge_idx + 1,
            edges,
            tracklet_ids,
            used,
            chosen,
            score,
            results,
            k,
            work_budget,
            work_used,
        )
    }

    dfs(
        0,
        feasible_edges,
        tracklet_ids,
        &mut used,
        &mut chosen,
        0,
        &mut results,
        k,
        work_budget,
        work_used,
    )?;

    Ok(results
        .into_iter()
        .enumerate()
        .map(
            |(i, (score, pairs, singletons, indep_count, all_indep))| AssociationHypothesis {
                rank: u8::try_from(i + 1).unwrap_or(u8::MAX),
                linked_pairs: pairs,
                singleton_tracklets: singletons,
                total_score_ppm: score,
                independent_failure_domains_bridged: indep_count,
                all_links_independent_domains: all_indep,
            },
        )
        .collect())
}

#[derive(Clone, Debug)]
struct CachedAssocWindow {
    fingerprint: ContentDigest,
    receipt: CrossCameraAssocReceipt,
}

/// Deterministic, bounded, pure-Rust cross-camera tracklet associator (`FSS-099`).
#[derive(Clone, Debug)]
pub struct CrossCameraAssociator {
    session_id: u64,
    leased_generation: Generation,
    policy: CrossCameraAssocPolicy,
    policy_digest: ContentDigest,
    state: AssocRunnerState,
    last_sequence: u64,
    last_evaluated_at_ns: Option<TimestampNs>,
    last_receipt_digest: Option<ContentDigest>,
    resolved_windows: u64,
    ambiguous_windows: u64,
    degraded_windows: u64,
    pressure_shed_windows: u64,
    replayed_windows: u64,
    total_contradictions: u64,
    total_work_units: u64,
    idempotency_cache: BTreeMap<u64, CachedAssocWindow>,
}

impl CrossCameraAssociator {
    /// Creates a new bounded cross-camera association session.
    ///
    /// # Errors
    /// Returns [`AssocError`] if policy or authority validation fails.
    pub fn new(
        session_id: u64,
        leased_generation: Generation,
        policy: CrossCameraAssocPolicy,
        authority: &CrossCameraAssocAuthority,
    ) -> Result<Self, AssocError> {
        policy.validate()?;
        authority.validate_against(&policy)?;
        let policy_digest = policy.policy_digest();
        Ok(Self {
            session_id,
            leased_generation,
            policy,
            policy_digest,
            state: AssocRunnerState::Active,
            last_sequence: 0,
            last_evaluated_at_ns: None,
            last_receipt_digest: None,
            resolved_windows: 0,
            ambiguous_windows: 0,
            degraded_windows: 0,
            pressure_shed_windows: 0,
            replayed_windows: 0,
            total_contradictions: 0,
            total_work_units: 0,
            idempotency_cache: BTreeMap::new(),
        })
    }

    /// Returns current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> AssocRunnerState {
        self.state
    }

    /// Returns canonical policy digest.
    #[must_use]
    pub const fn policy_digest(&self) -> ContentDigest {
        self.policy_digest
    }

    /// Evaluates one bounded cross-camera association window (`FSS-099`).
    ///
    /// # Errors
    /// Fails closed on authority, privacy, lab-digest, feature-space, sequence, idempotency, or
    /// work-budget violations.
    pub fn associate_window(
        &mut self,
        req: &AssocWindowRequest<'_>,
        authority: &CrossCameraAssocAuthority,
    ) -> Result<CrossCameraAssocReceipt, AssocError> {
        authority.validate_against(&self.policy)?;
        if self.state != AssocRunnerState::Active {
            return Err(AssocError::InvalidLifecycleState(self.state));
        }
        if req.tracklets.len() > usize::from(self.policy.max_tracklets_per_window) {
            return Err(AssocError::MalformedInput(
                "window tracklet count exceeds max_tracklets_per_window",
            ));
        }

        // Validate every tracklet node before computation.
        let mut seen_ids = BTreeSet::new();
        for t in req.tracklets {
            if t.tracklet_id.trim().is_empty()
                || t.tracklet_id.len() > MAX_ASSOC_ID_BYTES
                || t.sensor_id.trim().is_empty()
                || t.sensor_id.len() > MAX_ASSOC_ID_BYTES
                || t.failure_domain.trim().is_empty()
                || t.failure_domain.len() > MAX_ASSOC_ID_BYTES
            {
                return Err(AssocError::MalformedInput(
                    "tracklet/sensor/failure_domain identifiers must be non-empty and bounded",
                ));
            }
            if !seen_ids.insert(t.tracklet_id.as_str()) {
                return Err(AssocError::MalformedInput(
                    "duplicate tracklet_id in window",
                ));
            }
            if t.source_custody_root.is_laboratory()
                || t.tracker_receipt_digest.is_laboratory()
                || t.feature_space_digest.is_laboratory()
            {
                return Err(AssocError::LabDigestRefused);
            }
            if !t.privacy_zone_cleared {
                return Err(AssocError::TrackletPrivacyDenied);
            }
            if t.feature_space_digest != self.policy.feature_space_digest {
                return Err(AssocError::FeatureSpaceMismatch);
            }
            if let Some(emb) = &t.appearance_embedding
                && emb.len() != usize::from(self.policy.feature_dim)
            {
                return Err(AssocError::MalformedInput(
                    "appearance_embedding length disagrees with policy.feature_dim",
                ));
            }
        }

        // Canonical order-independent idempotency check.
        let mut fp_nodes: Vec<&CameraTrackletNode> = req.tracklets.iter().collect();
        fp_nodes.sort_by(|a, b| a.tracklet_id.cmp(&b.tracklet_id));
        let mut fp_enc = CanonicalEncoder::new();
        fp_enc.text(CROSS_CAMERA_ASSOC_RECEIPT_DOMAIN);
        fp_enc.text("window_fp");
        fp_enc.u64(req.idempotency_key);
        fp_enc.u32(u32::try_from(fp_nodes.len()).unwrap_or(u32::MAX));
        for t in &fp_nodes {
            fp_enc.text(&t.tracklet_id);
            fp_enc.digest(t.tracker_receipt_digest);
        }
        let fp = ContentDigest::sha256(&fp_enc.finish());
        if let Some(cached) = self.idempotency_cache.get(&req.idempotency_key) {
            if cached.fingerprint != fp {
                return Err(AssocError::DuplicateIdempotencyConflict {
                    idempotency_key: req.idempotency_key,
                });
            }
            self.replayed_windows += 1;
            let mut replay = cached.receipt.clone();
            replay.outcome = AssocWindowOutcome::IdempotentReplay;
            return Ok(replay);
        }

        if req.sequence == 0 || req.sequence <= self.last_sequence {
            return Err(AssocError::OutOfOrderSequence {
                last_sequence: self.last_sequence,
                received_sequence: req.sequence,
            });
        }

        // FSS-121 pressure shedding for non-incident cross-camera association at Rung5..=Rung6.
        if !req.is_incident_critical
            && req.pressure_rung.level() >= MediaDegradationRung::Rung5RejectNewOptionalWork.level()
        {
            self.pressure_shed_windows += 1;
            let receipt = CrossCameraAssocReceipt {
                sequence: req.sequence,
                idempotency_key: req.idempotency_key,
                session_id: self.session_id,
                leased_generation: self.leased_generation,
                principal: authority.principal.clone(),
                contract_basis_digest: self.policy.contract_basis_digest,
                policy_digest: self.policy_digest,
                privacy_policy_digest: self.policy.privacy_policy_digest,
                twin_package_digest: self.policy.twin_package_digest,
                feature_space_digest: self.policy.feature_space_digest,
                evaluated_at_ns: req.evaluated_at_ns,
                outcome: AssocWindowOutcome::PressureShedNotObservable,
                pairwise_edges: Vec::new(),
                k_best_hypotheses: Vec::new(),
                top2_margin_ppm: None,
                contradiction_count: 0,
                time_uncertainty_indeterminate_count: 0,
                calibration_excluded_tracklets: 0,
                work_units_charged: 8,
                pressure_rung: req.pressure_rung,
                resource_pressure: req.resource_pressure,
                knowledge_state: KnowledgeState::NotObservable,
                provenance_class: ProvenanceClass::Derived,
                completeness: Completeness::Partial,
                establishes_biometric_identity: false,
                grants_effect_authority: false,
                may_claim_source_evidence: false,
                certifies_physical_absence: false,
                greedily_collapsed_alternatives: false,
                production_pure_rust_only: true,
            };
            self.last_sequence = req.sequence;
            self.last_evaluated_at_ns = Some(req.evaluated_at_ns);
            self.last_receipt_digest = Some(receipt.receipt_digest());
            self.total_work_units = self.total_work_units.saturating_add(8);
            self.insert_idempotency(req.idempotency_key, fp, receipt.clone());
            return Ok(receipt);
        }

        // Canonical sort of tracklets by tracklet_id so output is order-independent.
        let mut nodes: Vec<&CameraTrackletNode> = req.tracklets.iter().collect();
        nodes.sort_by(|a, b| a.tracklet_id.cmp(&b.tracklet_id));
        let tracklet_ids: Vec<String> = nodes.iter().map(|n| n.tracklet_id.clone()).collect();
        let cal_excluded = u32::try_from(
            nodes
                .iter()
                .filter(|n| n.calibration_disposition != CalibrationDisposition::ValidUnderPolicy)
                .count(),
        )
        .unwrap_or(0);

        let mut work_used: u64 = 16;
        let mut pairwise_edges = Vec::new();
        let mut feasible_graph_edges: Vec<(usize, usize, u32, bool)> = Vec::new();
        let mut contradictions = 0u32;
        let mut time_indeterminate = 0u32;

        for i in 0..nodes.len() {
            for j in (i + 1)..nodes.len() {
                // Only link tracklets from DISTINCT cameras!
                if nodes[i].sensor_id == nodes[j].sensor_id {
                    continue;
                }
                work_used = work_used.saturating_add(10);
                if work_used > self.policy.per_window_work_budget {
                    return Err(AssocError::WorkBudgetExhausted {
                        requested: work_used,
                        budget: self.policy.per_window_work_budget,
                    });
                }
                let edge = evaluate_pair(&self.policy, nodes[i], nodes[j])?;
                match edge.status {
                    PairwiseEdgeStatus::Feasible => {
                        feasible_graph_edges.push((
                            i,
                            j,
                            edge.compatibility_score_ppm,
                            edge.bridges_independent_failure_domains,
                        ));
                    }
                    PairwiseEdgeStatus::ContradictionSimultaneousDistinctLocations
                    | PairwiseEdgeStatus::ContradictionInfeasibleTransitSpeed => {
                        contradictions += 1;
                    }
                    PairwiseEdgeStatus::IndeterminateTimeUncertainty => {
                        time_indeterminate += 1;
                    }
                    PairwiseEdgeStatus::InfeasibleGateRejected
                    | PairwiseEdgeStatus::ExcludedCalibrationInvalid
                    | PairwiseEdgeStatus::IncompatibleClockBasis => {}
                }
                pairwise_edges.push(edge);
            }
        }

        // Canonical sort of pairwise_edges.
        pairwise_edges.sort_by(|a, b| {
            a.from_tracklet_id
                .cmp(&b.from_tracklet_id)
                .then_with(|| a.to_tracklet_id.cmp(&b.to_tracklet_id))
        });

        let hypotheses = enumerate_k_best_hypotheses(
            &tracklet_ids,
            &feasible_graph_edges,
            usize::from(self.policy.k_best_hypotheses),
            self.policy.per_window_work_budget,
            &mut work_used,
        )?;

        let top2_margin = if hypotheses.len() >= 2 {
            Some(
                hypotheses[0]
                    .total_score_ppm
                    .saturating_sub(hypotheses[1].total_score_ppm),
            )
        } else {
            None
        };

        let (outcome, ks, completeness) = if hypotheses.is_empty() {
            if time_indeterminate > 0 || cal_excluded > 0 {
                self.degraded_windows += 1;
                (
                    AssocWindowOutcome::DegradedTimingOrCalibration,
                    KnowledgeState::Indeterminate,
                    Completeness::Partial,
                )
            } else {
                self.resolved_windows += 1;
                (
                    AssocWindowOutcome::NoFeasibleCrossCameraLinks,
                    KnowledgeState::Known,
                    Completeness::Complete,
                )
            }
        } else if let Some(margin) = top2_margin
            && margin < u64::from(self.policy.ambiguity_margin_ppm)
        {
            self.ambiguous_windows += 1;
            (
                AssocWindowOutcome::AmbiguousCompetingHypotheses,
                KnowledgeState::Estimated,
                if time_indeterminate > 0 || cal_excluded > 0 {
                    Completeness::Partial
                } else {
                    Completeness::Complete
                },
            )
        } else {
            self.resolved_windows += 1;
            (
                AssocWindowOutcome::ResolvedDistinctBest,
                if time_indeterminate > 0 || cal_excluded > 0 {
                    KnowledgeState::Estimated
                } else {
                    KnowledgeState::Known
                },
                if time_indeterminate > 0 || cal_excluded > 0 {
                    Completeness::Partial
                } else {
                    Completeness::Complete
                },
            )
        };

        let receipt = CrossCameraAssocReceipt {
            sequence: req.sequence,
            idempotency_key: req.idempotency_key,
            session_id: self.session_id,
            leased_generation: self.leased_generation,
            principal: authority.principal.clone(),
            contract_basis_digest: self.policy.contract_basis_digest,
            policy_digest: self.policy_digest,
            privacy_policy_digest: self.policy.privacy_policy_digest,
            twin_package_digest: self.policy.twin_package_digest,
            feature_space_digest: self.policy.feature_space_digest,
            evaluated_at_ns: req.evaluated_at_ns,
            outcome,
            pairwise_edges,
            k_best_hypotheses: hypotheses,
            top2_margin_ppm: top2_margin,
            contradiction_count: contradictions,
            time_uncertainty_indeterminate_count: time_indeterminate,
            calibration_excluded_tracklets: cal_excluded,
            work_units_charged: work_used,
            pressure_rung: req.pressure_rung,
            resource_pressure: req.resource_pressure,
            knowledge_state: ks,
            provenance_class: ProvenanceClass::Derived,
            completeness,
            establishes_biometric_identity: false,
            grants_effect_authority: false,
            may_claim_source_evidence: false,
            certifies_physical_absence: false,
            greedily_collapsed_alternatives: false,
            production_pure_rust_only: true,
        };

        self.last_sequence = req.sequence;
        self.last_evaluated_at_ns = Some(req.evaluated_at_ns);
        self.last_receipt_digest = Some(receipt.receipt_digest());
        self.total_contradictions = self
            .total_contradictions
            .saturating_add(u64::from(contradictions));
        self.total_work_units = self.total_work_units.saturating_add(work_used);
        self.insert_idempotency(req.idempotency_key, fp, receipt.clone());
        Ok(receipt)
    }

    fn insert_idempotency(
        &mut self,
        key: u64,
        fingerprint: ContentDigest,
        receipt: CrossCameraAssocReceipt,
    ) {
        if self.idempotency_cache.len() >= MAX_ASSOC_IDEMPOTENCY_ENTRIES
            && let Some(&oldest) = self.idempotency_cache.keys().next()
        {
            self.idempotency_cache.remove(&oldest);
        }
        self.idempotency_cache.insert(
            key,
            CachedAssocWindow {
                fingerprint,
                receipt,
            },
        );
    }

    /// Cooperative cancellation (`request -> drain -> finalize`).
    pub fn request_cancel(&mut self) {
        if self.state == AssocRunnerState::Active {
            self.state = AssocRunnerState::CancelRequested;
        }
    }

    /// Terminally drains the associator and emits a sealed [`CrossCameraAssocDrainAudit`].
    pub fn drain_and_finalize(&mut self) -> CrossCameraAssocDrainAudit {
        self.state = AssocRunnerState::Drained;
        CrossCameraAssocDrainAudit {
            session_id: self.session_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            terminal_state: self.state,
            resolved_windows: self.resolved_windows,
            ambiguous_windows: self.ambiguous_windows,
            degraded_windows: self.degraded_windows,
            pressure_shed_windows: self.pressure_shed_windows,
            replayed_windows: self.replayed_windows,
            total_contradictions: self.total_contradictions,
            total_work_units: self.total_work_units,
            last_sequence: self.last_sequence,
            last_receipt_digest: self.last_receipt_digest,
            establishes_biometric_identity: false,
            grants_effect_authority: false,
            certifies_physical_absence: false,
            production_pure_rust_only: true,
        }
    }

    /// Exports canonical crash/restart checkpoint.
    #[must_use]
    pub fn export_checkpoint(&self) -> CrossCameraAssocCheckpoint {
        CrossCameraAssocCheckpoint {
            version: CROSS_CAMERA_ASSOC_CHECKPOINT_VERSION,
            session_id: self.session_id,
            leased_generation: self.leased_generation,
            policy_digest: self.policy_digest,
            contract_basis_digest: self.policy.contract_basis_digest,
            last_sequence: self.last_sequence,
            last_evaluated_at_ns: self.last_evaluated_at_ns,
            last_receipt_digest: self.last_receipt_digest,
            resolved_windows: self.resolved_windows,
            ambiguous_windows: self.ambiguous_windows,
            degraded_windows: self.degraded_windows,
            pressure_shed_windows: self.pressure_shed_windows,
            replayed_windows: self.replayed_windows,
            total_contradictions: self.total_contradictions,
            total_work_units: self.total_work_units,
        }
    }

    /// Restores an associator from a verified canonical checkpoint.
    ///
    /// # Errors
    /// Returns [`AssocError`] if policy, authority, or checkpoint pins disagree.
    pub fn restore_from_checkpoint(
        session_id: u64,
        leased_generation: Generation,
        policy: CrossCameraAssocPolicy,
        authority: &CrossCameraAssocAuthority,
        checkpoint: &CrossCameraAssocCheckpoint,
    ) -> Result<Self, AssocError> {
        let mut runner = Self::new(session_id, leased_generation, policy, authority)?;
        if checkpoint.session_id != session_id
            || checkpoint.leased_generation != leased_generation
            || checkpoint.policy_digest != runner.policy_digest
            || checkpoint.contract_basis_digest != runner.policy.contract_basis_digest
        {
            return Err(AssocError::CheckpointMismatch);
        }
        runner.last_sequence = checkpoint.last_sequence;
        runner.last_evaluated_at_ns = checkpoint.last_evaluated_at_ns;
        runner.last_receipt_digest = checkpoint.last_receipt_digest;
        runner.resolved_windows = checkpoint.resolved_windows;
        runner.ambiguous_windows = checkpoint.ambiguous_windows;
        runner.degraded_windows = checkpoint.degraded_windows;
        runner.pressure_shed_windows = checkpoint.pressure_shed_windows;
        runner.replayed_windows = checkpoint.replayed_windows;
        runner.total_contradictions = checkpoint.total_contradictions;
        runner.total_work_units = checkpoint.total_work_units;
        Ok(runner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_distance_and_feature_similarity_are_exact() {
        assert_eq!(world_distance_mm([0, 0, 0], [3000, 4000, 0]), 5000);
        assert_eq!(
            exact_feature_similarity_ppm(&[1000, 0, 0, 0], &[1000, 0, 0, 0]),
            Ok(1_000_000)
        );
        assert_eq!(
            exact_feature_similarity_ppm(&[1000, 0, 0, 0], &[0, 1000, 0, 0]),
            Ok(0)
        );
    }
}
