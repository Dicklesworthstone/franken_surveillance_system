#![forbid(unsafe_code)]
//! Retained coverage witnesses of the model-free recorded pipelines.
//!
//! A [`CoverageRecord`] is what one `fss-event watch` run (or one camera of an
//! `fss-event corroborate` run) can honestly say about where its detector was able to see: one
//! [`CoverageWitness`] per (sensor, zone, maximal contiguous interval) in which
//!
//! * the frames were decoded continuously: no source gap, missing (for example skipped RASL)
//!   segment, or decode refusal inside the interval (by default a decode refusal refuses the whole
//!   run, so nothing is retained at all; a tolerant run names it `decode_refused`, see below);
//! * an image zone lies inside the decoded frame; a ground zone with geometric visibility is at
//!   or above its visibility threshold (see below);
//! * the background model is past its warm-up ([`BACKGROUND_WARMUP_FRAMES`]) and the tracker could
//!   still confirm a track before the run ended or a declared source gap began (the last
//!   `confirmation_hits - 1` frames of a run are confirmation latency);
//! * no zone entry was emitted (an entry frame is recorded as its own interval, naming the
//!   candidate and the event it would publish);
//! * capture time is an operator assumption bound to the import (`operator_assumption`) and no
//!   source gap precedes the frame in the import: after a gap the frame index no longer predicts
//!   capture time, so the time is treated as unknown. Unknown capture time yields no witness.
//!
//! Everything else is an explicit [`UncoveredInterval`] with a typed [`UncoveredReason`]; nothing
//! is dropped. The witness binds the exact pipeline generation (detector policy and thresholds,
//! decoder label, tracker configuration, warm-up, and zone geometry), the sensor, the zone, and
//! its certain capture bounds: from the latest possible capture of its first frame to the earliest
//! possible capture of its last frame. A run whose bounds invert has no witness.
//!
//! Retention is authority-plane evidence and follows the recorded-event approval discipline: the
//! analysis only proposes a record and its exact approval digest; [`retain_coverage`] writes the
//! record (spool object, then one `coverage_witness` ledger batch) only when the operator presents
//! that digest, and a rerun of a retained analysis writes nothing. The witness never certifies
//! anything beyond its declared predicate, domain, and pipeline generation.
//!
//! Two opt-in extensions ([`build_coverage_with`], fss-2h5zq.53 and the fss-fnrgr follow-up)
//! never change a record built without them:
//!
//! * a ground zone may carry a geometric [`ZoneVisibility`] (see [`super::ground_visibility`]):
//!   below its registered threshold the zone is not observable (`occluded` or
//!   `outside_frustum`); above it every witness predicate states the visible fraction, the
//!   sampling policy and the occlusion model, and a frustum-only claim (`occlusion_unknown`) says
//!   so. Such a record is version 2 (the visibility block per zone); every other record keeps the
//!   exact version-1 bytes;
//! * a tolerant decode ([`super::tolerant_decode`]) names its refused segments as `decode_refused`
//!   intervals with the registered error id, and each restart of tracking after a gap ends an
//!   analysis epoch: the confirmation latency before every restart is uncovered, so no witness
//!   claims a gap or a frame whose entry could not have been confirmed.
//!
//! A sensor's retained privacy mask (fss-bgqkd, [`super::privacy_mask::coverage`]) makes every
//! zone with a masked pixel not observable: it carries no witness and its frames are
//! `privacy_masked`. A ground zone's geometric visibility then also counts, once per sample, the
//! in-view samples that fall on a masked pixel; a record with such a count is version 3.
//!
//! A corroborate camera whose ground visibility used a pinhole pose may carry its
//! [`PoseProvenance`] (fss-x8j0v follow-up): the owner-typed `--pose` argument, or a site
//! calibration named by its digest with the camera's `CameraGeneration` and its currency: owner
//! asserted on the command line, unasserted, or `adopted_current` with the receipt of the
//! deployment's retained owner adoption ([`super::calibration_adoption`]; the value is encoded as
//! its spelling followed by the receipt digest, and the two earlier values keep their exact bytes).
//! Every currency is owner authority, never a physical observation. Such a record is version 4: the
//! version-3 layout with an explicit masked-samples flag and the provenance block after the
//! domain; the provenance digest (`fss.coverage_pose_provenance.v1`) is bound into the analysis
//! identity, so records of different provenance never share a ledger object. Records without a
//! provenance keep their exact version 1/2/3 bytes; a version 2/3 record with a calibrated pose
//! predates provenance binding and its pose source is unrecorded.
//!
//! A record that binds a provenance may also bind its [`PoseUncertainty`] (fss-x8j0v covariance
//! propagation), which makes it version 5: the version-4 layout with the uncertainty block after
//! the provenance. An owner `--pose` has no covariance and is `uncertainty_not_provided`: its
//! witnesses stand on the nominal pose and say so in their predicate. A site-calibration pose is
//! assessed under the registered sigma-point perturbations of its 6-DoF covariance block
//! ([`super::ground_visibility::pose_sensitivity`]) and every zone then carries a
//! [`PoseRobustness`] block after its visibility block: `robust` when every perturbation keeps
//! the nominal class, `pose_sensitive` otherwise. A zone observable under the nominal pose but
//! pose-sensitive is **not** observable for coverage: it carries no witness (so no absence is
//! certified over it and no silence rests on it), and its frames are `pose_sensitive`. The
//! uncertainty digest (`fss.coverage_pose_uncertainty.v1`) is bound into the analysis identity.
//! Records without a bound uncertainty keep their exact version 1/2/3/4 bytes. Sigma-point
//! robustness is a local linear approximation, not a guarantee.
//!
//! Version 6 extends sigma-point records with a full-camera guard receipt. It binds
//! the screened calibration, sensor, current privacy generation, exact zones and
//! nominal analysis. Rejected zones retain former witness ranges as explicit
//! `calibration_uncertainty` intervals; safe zones keep their original ranges with
//! guard-bound predicates. Version 1..5 bytes and historical reads are unchanged.
//!
//! **Reason precedence.** One segment of one zone carries exactly one reason. When several apply
//! the first of this order wins, deterministically:
//!
//! 1. `decode_refused` (and `segment_not_decoded`): the segment produced no pixels at all, so
//!    no other statement about it is possible; never rewritten;
//! 2. `zone_entry`, where the builder named one: an emitted entry is an observation. The builder
//!    names entries only on a zone that is geometrically observable with a known capture time
//!    (unchanged from before masks); on a ground zone whose own samples are masked the entry
//!    frame is `privacy_masked`;
//! 3. `privacy_masked`: the owner's mask hides part of the zone;
//! 4. the pre-mask reasons, in the order [`build_coverage_with`] tests them:
//!    `capture_time_unknown`, then `occluded` / `outside_frustum` (the zone's geometric
//!    visibility cause), then `zone_outside_frame`, `capture_time_unreliable_after_gap`, a named
//!    `zone_entry`, `pose_sensitive` (a nominally observable zone whose class changes under a
//!    sigma-point pose perturbation), `background_warmup`, `confirmation_latency` and finally
//!    `interval_too_short`.

mod currency;

use std::fmt;

use super::calibration_coverage::CalibrationCoverageReceipt;

use fss_core::{
    BatchId, CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, CaptureInterval,
    Completeness, ContentDigest, ContractError, CoverageContinuity, CoverageStopReason,
    CoverageWitness, EvidenceDelta, LedgerAnchor, ObjectId, Plane, TimestampNs,
};

use super::ground_visibility::{
    CameraModel, NotVisibleCause, POSE_SENSITIVITY_POLICY, PoseCovariance, PoseRobustness,
    PoseRobustnessClass, ZoneVisibility,
};
use super::recorded_health::{RecordedHealthCoverageReceipt, RecordedHealthSummary};
use super::tolerant_decode::DecodeRefusal;
use crate::reference_deployment::FAMILY_COVERAGE_WITNESS;
use crate::{ReferenceDeployment, ReferenceError, ReplayCx, RetainedSource};

/// Decoded frames the running-variance background model needs before its foreground output is
/// counted as coverage: the first frame only initializes the mean, and the next three establish
/// the variance term. Bound into every pipeline generation.
pub const BACKGROUND_WARMUP_FRAMES: usize = 4;
/// Generation of this coverage producer (`authorized_generation` of every witness it retains).
pub const COVERAGE_PRODUCER_GENERATION: u64 = 1;
/// Maximum zones in one record.
pub const MAX_COVERAGE_ZONES: usize = 16;
/// Maximum witnesses or uncovered intervals per zone.
pub const MAX_COVERAGE_INTERVALS: usize = 512;
/// Maximum bytes of one retained record.
pub const MAX_COVERAGE_RECORD_BYTES: usize = 4 * 1024 * 1024;
/// Time label of an import whose capture times are operator hints.
pub const OPERATOR_TIME_LABEL: &str = "operator_assumption";

const RECORD_MAGIC: &[u8] = b"FSSCOV01";
const RECORD_VERSION: u32 = 1;
/// Version of a record in which at least one zone carries a geometric visibility block.
const RECORD_VERSION_VISIBILITY: u32 = 2;
/// Version of a record in which at least one zone's visibility counts privacy-masked samples:
/// every visibility block then carries that count (fss-bgqkd over fss-2h5zq.53).
const RECORD_VERSION_MASKED_VISIBILITY: u32 = 3;
/// Version of a corroborate record that binds its camera's [`PoseProvenance`]: the masked-samples
/// flag is explicit and the provenance block follows the domain (fss-x8j0v follow-up).
const RECORD_VERSION_POSE_PROVENANCE: u32 = 4;
/// Pose-provenance digest domain (bound into the corroborate camera analysis identity).
pub const POSE_PROVENANCE_DOMAIN: &str = "fss.coverage_pose_provenance.v1";
/// Version of a corroborate record that also binds its camera's [`PoseUncertainty`]: the
/// version-4 layout with the uncertainty block after the provenance and, under sigma points, a
/// [`PoseRobustness`] block after every zone's visibility block (fss-x8j0v covariance
/// propagation).
const RECORD_VERSION_POSE_UNCERTAINTY: u32 = 5;
/// Version 6 embeds a full-camera guard receipt and lossless per-zone abstentions.
const RECORD_VERSION_CALIBRATION_GUARD: u32 = 6;
/// Version 7 embeds bounded visual health receipts with optional pose fields.
const RECORD_VERSION_SENSOR_HEALTH: u32 = 7;
const RECORD_VERSION_CONTAINER_PRESENTATION: u32 = 8;
const RECORD_VERSION_PRESENTATION_CONFIRMATION: u32 = 9;
/// Pose-uncertainty digest domain (bound into the corroborate camera analysis identity).
pub const POSE_UNCERTAINTY_DOMAIN: &str = "fss.coverage_pose_uncertainty.v1";
/// Canonical record domain.
pub const RECORD_DOMAIN: &str = "fss.recorded_watch_coverage.v1";
/// Pipeline-generation digest domain.
pub const PIPELINE_DOMAIN: &str = "fss.recorded_watch_pipeline_generation.v1";
/// Analysis-identity digest domain (anchor independent).
pub const IDENTITY_DOMAIN: &str = "fss.recorded_watch_coverage_identity.v1";
/// Exact approval digest domain.
pub const APPROVAL_DOMAIN: &str = "fss.recorded_watch_coverage_approval.v1";

fn hex(digest: ContentDigest) -> String {
    digest.bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// Which pipeline produced a record.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CoverageSource {
    /// `fss-event watch`: image zones.
    Watch,
    /// One camera of `fss-event corroborate`: ground zones.
    Corroborate,
}

impl CoverageSource {
    /// Stable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Watch => "watch",
            Self::Corroborate => "corroborate",
        }
    }

    /// Scope prefix of this source's zones (`zone:` or `ground-zone:`).
    #[must_use]
    pub const fn scope_prefix(self) -> &'static str {
        match self {
            Self::Watch => "zone:",
            Self::Corroborate => "ground-zone:",
        }
    }

    fn parse(value: &str) -> Result<Self, ContractError> {
        match value {
            "watch" => Ok(Self::Watch),
            "corroborate" => Ok(Self::Corroborate),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Whether the camera generation a calibrated pose depends on is current. At most the owner
/// asserts it on the command line (`--camera-generation`, which matched the calibration's
/// generation exactly or the run was refused), or the deployment retains the owner's
/// approval-gated adoption of exactly this calibration and generation for the camera
/// (`fss-event calibration adopt`, [`super::calibration_adoption`]). Neither is a physical
/// observation of the camera.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum GenerationCurrency {
    /// Nobody asserted the generation current: it may be stale (camera moved, cropped, zoomed).
    Unasserted,
    /// The owner asserted exactly this generation current; an assertion, not an observation.
    OwnerAsserted,
    /// The deployment's current retained adoption of the camera names exactly this calibration
    /// and generation. Retained owner authority, still not a physical measurement.
    AdoptedCurrent {
        /// Digest of the camera's current adoption receipt (`fss.twin_localization_receipt.v1`).
        receipt: ContentDigest,
    },
}

impl GenerationCurrency {
    /// Stable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unasserted => "unasserted_unknown",
            Self::OwnerAsserted => "owner_asserted_not_observed",
            Self::AdoptedCurrent { .. } => "adopted_current",
        }
    }

    /// The adoption receipt behind `adopted_current`, if any.
    #[must_use]
    pub const fn adoption_receipt(self) -> Option<ContentDigest> {
        match self {
            Self::AdoptedCurrent { receipt } => Some(receipt),
            Self::Unasserted | Self::OwnerAsserted => None,
        }
    }

    /// Canonical encoding: the spelling, then for `adopted_current` the receipt digest. The two
    /// earlier values keep their exact version-4 bytes.
    fn encode(self, e: &mut CanonicalEncoder) {
        e.text(self.as_str());
        if let Self::AdoptedCurrent { receipt } = self {
            e.digest(receipt);
        }
    }

    fn decode(d: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match d.text()? {
            "unasserted_unknown" => Ok(Self::Unasserted),
            "owner_asserted_not_observed" => Ok(Self::OwnerAsserted),
            "adopted_current" => {
                let receipt = d.digest()?;
                if receipt.algorithm() != fss_core::DigestAlgorithm::Sha256 {
                    return Err(ContractError::UnsupportedDigestAlgorithm);
                }
                Ok(Self::AdoptedCurrent { receipt })
            }
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Where one corroborate camera's pinhole pose came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PoseProvenance {
    /// An owner-typed `--pose` argument: no calibration and no camera generation is bound.
    OwnerPoseArgument,
    /// The refined pose of an `fss-event calibrate` site calibration.
    SiteCalibration {
        /// Identity of the exact calibration (`fss.site_calibration.v1`/`v2`).
        calibration_digest: ContentDigest,
        /// Property-local camera handle of the calibrated camera.
        camera_handle: u64,
        /// Intrinsics generation the calibrated pose depends on.
        intrinsics_generation: u64,
        /// Extrinsics generation the calibrated pose depends on.
        extrinsics_generation: u64,
        /// Whether that generation was asserted current.
        currency: GenerationCurrency,
    },
}

impl PoseProvenance {
    /// Stable spelling of the pose source.
    #[must_use]
    pub const fn source(&self) -> &'static str {
        match self {
            Self::OwnerPoseArgument => "owner_pose_argument",
            Self::SiteCalibration { .. } => "site_calibration",
        }
    }

    /// Stable claim: neither source is a calibration certificate.
    #[must_use]
    pub const fn claim(&self) -> &'static str {
        match self {
            Self::OwnerPoseArgument => "owner_asserted_pose_not_a_certificate",
            Self::SiteCalibration { .. } => "candidate_calibration_not_a_certificate",
        }
    }

    fn encode(&self, e: &mut CanonicalEncoder) {
        e.text(self.source());
        if let Self::SiteCalibration {
            calibration_digest,
            camera_handle,
            intrinsics_generation,
            extrinsics_generation,
            currency,
        } = self
        {
            e.digest(*calibration_digest);
            e.u64(*camera_handle);
            e.u64(*intrinsics_generation);
            e.u64(*extrinsics_generation);
            currency.encode(e);
        }
    }

    fn decode(d: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match d.text()? {
            "owner_pose_argument" => Ok(Self::OwnerPoseArgument),
            "site_calibration" => Ok(Self::SiteCalibration {
                calibration_digest: d.digest()?,
                camera_handle: d.u64()?,
                intrinsics_generation: d.u64()?,
                extrinsics_generation: d.u64()?,
                currency: GenerationCurrency::decode(d)?,
            }),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }

    /// Domain-separated digest (`fss.coverage_pose_provenance.v1`) bound into the analysis.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text(POSE_PROVENANCE_DOMAIN);
        self.encode(&mut e);
        ContentDigest::sha256(&e.finish())
    }

    /// Camera handles and generations are nonzero (`CameraGeneration`).
    pub fn validate(&self) -> Result<(), ContractError> {
        match self {
            Self::SiteCalibration {
                camera_handle,
                intrinsics_generation,
                extrinsics_generation,
                ..
            } if *camera_handle == 0
                || *intrinsics_generation == 0
                || *extrinsics_generation == 0 =>
            {
                Err(ContractError::InvalidIdentifier)
            }
            _ => Ok(()),
        }
    }

    /// One-line human summary for orientation cells.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::OwnerPoseArgument => {
                "owner --pose argument (owner-asserted pose, not a calibration certificate)"
                    .to_owned()
            }
            Self::SiteCalibration {
                calibration_digest,
                camera_handle,
                intrinsics_generation,
                extrinsics_generation,
                currency,
            } => format!(
                "site calibration {calibration_digest} camera {camera_handle} intrinsics \
                 generation {intrinsics_generation} extrinsics generation \
                 {extrinsics_generation}, generation currency {}{} (candidate calibration, not a \
                 certificate)",
                currency.as_str(),
                // The receipt digest stays in the record and `calibration show`; the cell only
                // names the source, keeping the brief view inside its token budget.
                if currency.adoption_receipt().is_some() {
                    " (retained owner adoption, not observed)"
                } else {
                    ""
                }
            ),
        }
    }
}

/// Whether (and how) a posed corroborate camera's pose uncertainty was propagated into its
/// ground-zone visibility.
// One value per record (never stored in bulk), and `Copy` like the provenance it extends: the
// covariance and the bounded version-6 receipt stay inline rather than boxed.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PoseUncertainty {
    /// No covariance accompanies the pose (an owner `--pose` argument, or a caller that bound no
    /// covariance): the visibility rests on the nominal pose alone. Never `robust`.
    NotProvided,
    /// Every zone was assessed under the registered sigma-point perturbations of this 6-DoF pose
    /// covariance ([`POSE_SENSITIVITY_POLICY`]).
    SigmaPoints {
        /// The calibration's pose block the perturbations were drawn from.
        covariance: PoseCovariance,
    },
    /// Pose sigma points plus a full-camera (pose/lens correlation) screen. The
    /// receipt is embedded in version 6; it can only remove nominal witnesses.
    SigmaPointsGuarded {
        /// The same pose marginal used by the nominal sigma-point assessment.
        covariance: PoseCovariance,
        /// Exact source, privacy, calibration and per-zone screening evidence.
        receipt: CalibrationCoverageReceipt,
    },
}

impl PoseUncertainty {
    /// Stable spelling of the explicit nominal, pose-only or full-camera mode.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::NotProvided => "uncertainty_not_provided",
            Self::SigmaPoints { .. } => "sigma_points",
            Self::SigmaPointsGuarded { .. } => "sigma_points_with_full_camera_guard",
        }
    }

    fn encode(&self, e: &mut CanonicalEncoder) {
        e.text(self.as_str());
        if let Some(covariance) = self.pose_covariance() {
            e.text(POSE_SENSITIVITY_POLICY);
            covariance.encode(e);
        }
        if let Some(receipt) = self.guard_receipt() {
            receipt.encode(e);
        }
    }

    /// Pose marginal, when sigma-point assessments are bound.
    pub const fn pose_covariance(&self) -> Option<&PoseCovariance> {
        match self {
            Self::NotProvided => None,
            Self::SigmaPoints { covariance } | Self::SigmaPointsGuarded { covariance, .. } => {
                Some(covariance)
            }
        }
    }

    /// Embedded full-camera screening evidence, only in version 6 records.
    pub const fn guard_receipt(&self) -> Option<&CalibrationCoverageReceipt> {
        match self {
            Self::SigmaPointsGuarded { receipt, .. } => Some(receipt),
            _ => None,
        }
    }

    fn decode(d: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match d.text()? {
            "uncertainty_not_provided" => Ok(Self::NotProvided),
            "sigma_points" => {
                if d.text()? != POSE_SENSITIVITY_POLICY {
                    return Err(ContractError::InvalidIdentifier);
                }
                Ok(Self::SigmaPoints {
                    covariance: PoseCovariance::decode(d)?,
                })
            }
            "sigma_points_with_full_camera_guard" => {
                if d.text()? != POSE_SENSITIVITY_POLICY {
                    return Err(ContractError::InvalidIdentifier);
                }
                Ok(Self::SigmaPointsGuarded {
                    covariance: PoseCovariance::decode(d)?,
                    receipt: CalibrationCoverageReceipt::decode(d)?,
                })
            }
            _ => Err(ContractError::InvalidIdentifier),
        }
    }

    /// Domain-separated digest (`fss.coverage_pose_uncertainty.v1`) bound into the analysis.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text(POSE_UNCERTAINTY_DOMAIN);
        self.encode(&mut e);
        ContentDigest::sha256(&e.finish())
    }
}

/// Clause a posed zone's witness predicate carries about its pose uncertainty: nothing for a
/// record that binds none, `uncertainty_not_provided`, or robustness under the sigma points.
#[must_use]
pub fn pose_predicate_clause(
    uncertainty: Option<&PoseUncertainty>,
    robustness: Option<&PoseRobustness>,
) -> String {
    match (uncertainty, robustness) {
        (
            Some(PoseUncertainty::SigmaPointsGuarded {
                covariance,
                receipt,
            }),
            _,
        ) => {
            format!(
                "{}; full-camera conditional linearized screen {} (not physical observability or a probability)",
                pose_predicate_clause(
                    Some(&PoseUncertainty::SigmaPoints {
                        covariance: *covariance
                    }),
                    robustness
                ),
                receipt.digest()
            )
        }
        (Some(PoseUncertainty::NotProvided), _) => {
            "; pose uncertainty_not_provided: the visibility rests on the nominal pose alone and \
             its robustness to pose error was not assessed"
                .to_owned()
        }
        (Some(PoseUncertainty::SigmaPoints { .. }), Some(robustness)) => format!(
            "; pose {}: {} of {} sigma-point perturbations of the calibration pose covariance \
             keep the nominal class (local linear approximation, not a guarantee)",
            robustness.state(),
            robustness.agreeing(),
            robustness.perturbations
        ),
        _ => String::new(),
    }
}

/// Why an interval carries no witness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UncoveredReason {
    /// Background model warm-up frames.
    BackgroundWarmup,
    /// Trailing frames in which a new track could not be confirmed before the run ended.
    ConfirmationLatency,
    /// A confirmed track entered the zone in this frame.
    ZoneEntry {
        /// Candidate (watch) or ground-entry record (corroborate) identity.
        candidate: ContentDigest,
        /// Event that publishing the candidate records, when one exists.
        event_id: Option<String>,
    },
    /// Segments inside the range yielded no decoded frame (for example skipped RASL pictures).
    SegmentNotDecoded,
    /// The retained presentations on either side do not establish a continuous interval.
    PresentationContinuityUnproven,
    /// The import's capture time is unknown.
    CaptureTimeUnknown,
    /// A source gap precedes the frame in the import, so its index no longer predicts capture.
    CaptureTimeUnreliableAfterGap,
    /// The zone is not entirely inside the decoded frame.
    ZoneOutsideFrame,
    /// Too few frames (or overlapping capture bounds) to bound a certain interval.
    IntervalTooShort,
    /// The retained segments were refused by the decoder (tolerant analysis only).
    DecodeRefused {
        /// Registered stable identity of the refusal.
        error_id: String,
    },
    /// The ground zone is below its visibility threshold, mostly hidden by opaque scene-mesh
    /// geometry.
    Occluded,
    /// The ground zone is below its visibility threshold, mostly behind the camera or outside
    /// the image.
    OutsideFrustum,
    /// The sensor's retained privacy mask covers part or all of the zone: masked pixels are
    /// never absence evidence (`ingest::privacy_mask::coverage`).
    PrivacyMasked,
    /// The ground zone is observable under the nominal pose but not under every sigma-point
    /// perturbation of the calibration pose covariance: its silence is not absence evidence.
    PoseSensitive,
    /// A former nominal witness was removed by the embedded full-camera guard.
    /// Other uncovered reasons, observed entries and exact segment bounds survive.
    CalibrationUncertainty,
    /// A bounded visual health screen suspects degradation in this complete qualifying run.
    /// The record retains its measurements; this is not a diagnosis of tampering.
    SensorHealthDegraded,
    /// A discarded track touched degraded frames; its entire observed span stays uncovered.
    SensorHealthDependentTrack,
    /// Display order differs from retained source indices used by operator capture hints.
    CaptureOrderUncertain,
}

impl UncoveredReason {
    /// Stable spelling.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::BackgroundWarmup => "background_warmup",
            Self::ConfirmationLatency => "confirmation_latency",
            Self::ZoneEntry { .. } => "zone_entry",
            Self::SegmentNotDecoded => "segment_not_decoded",
            Self::PresentationContinuityUnproven => "presentation_continuity_unproven",
            Self::CaptureTimeUnknown => "capture_time_unknown",
            Self::CaptureTimeUnreliableAfterGap => "capture_time_unreliable_after_gap",
            Self::ZoneOutsideFrame => "zone_outside_frame",
            Self::IntervalTooShort => "interval_too_short",
            Self::DecodeRefused { .. } => "decode_refused",
            Self::Occluded => "occluded",
            Self::OutsideFrustum => "outside_frustum",
            Self::PrivacyMasked => "privacy_masked",
            Self::PoseSensitive => "pose_sensitive",
            Self::CalibrationUncertainty => "calibration_uncertainty",
            Self::SensorHealthDegraded => "sensor_health_degraded",
            Self::SensorHealthDependentTrack => "sensor_health_dependent_track",
            Self::CaptureOrderUncertain => "capture_order_uncertain",
        }
    }
}

/// One explicit interval without a witness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UncoveredInterval {
    /// First retained segment of the interval.
    pub first_segment: u64,
    /// Last retained segment of the interval.
    pub last_segment: u64,
    /// Conservative capture hull, when the interval has decoded neighbours to bound it.
    pub capture: Option<CaptureInterval>,
    /// Why no witness covers it.
    pub reason: UncoveredReason,
}

/// One retained witness with the segment range and bounds it was built from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZoneWitness {
    /// First decoded segment.
    pub first_segment: u64,
    /// Last decoded segment.
    pub last_segment: u64,
    /// Decoded frames in the interval.
    pub frames: u64,
    /// Hull of the frames' capture intervals.
    pub outer: CaptureInterval,
    /// Certain bounds: latest capture of the first frame to earliest capture of the last.
    pub covered: CaptureInterval,
    /// The fss-core witness.
    pub witness: CoverageWitness,
}

/// Coverage of one zone in one record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZoneCoverage {
    /// Scope (`zone:<id>` or `ground-zone:<id>`).
    pub scope: String,
    /// Zone identifier.
    pub zone_id: String,
    /// Owner geometry text (decoded pixels or ground-unit bits).
    pub geometry: String,
    /// Exact pipeline generation.
    pub pipeline_generation: ContentDigest,
    /// Witnesses in segment order.
    pub witnesses: Vec<ZoneWitness>,
    /// Uncovered intervals in segment order.
    pub uncovered: Vec<UncoveredInterval>,
    /// Geometric visibility of a ground zone, when geometry was supplied.
    pub visibility: Option<ZoneVisibility>,
    /// Behaviour of the zone's visibility class under the sigma-point pose perturbations
    /// (version 5 records under [`PoseUncertainty::SigmaPoints`] only).
    pub pose_robustness: Option<PoseRobustness>,
}

impl ZoneCoverage {
    // Both lists are serialized in source segment order. Merge their spans without expanding
    // a long missing run; a witness can never share a position with an explicit coverage gap.
    // A presentation-continuity boundary marks the cut between two adjacent segments that
    // already carry their own verdicts, so it overlaps its neighbours by design and is not
    // part of the partition. `CoverageRecord::validate` checks its exact shape separately.
    fn validate_partition(&self, first: u64, last: u64) -> Result<(), ContractError> {
        if self.witnesses.len() > MAX_COVERAGE_INTERVALS
            || self.uncovered.len() > MAX_COVERAGE_INTERVALS
        {
            return Err(ContractError::BudgetExhausted);
        }
        let mut witnesses = self.witnesses.iter().peekable();
        let mut gaps = self
            .uncovered
            .iter()
            .filter(|gap| gap.reason != UncoveredReason::PresentationContinuityUnproven)
            .peekable();
        // u128 lets the exclusive end represent even the last possible u64 segment.
        let mut next = u128::from(first);
        while witnesses.peek().is_some() || gaps.peek().is_some() {
            let take_witness = witnesses.peek().is_some_and(|w| {
                gaps.peek()
                    .is_none_or(|gap| w.first_segment <= gap.first_segment)
            });
            let (start, end) = if take_witness {
                let w = witnesses.next().ok_or(ContractError::CoverageUncertified)?;
                if w.last_segment
                    .checked_sub(w.first_segment)
                    .and_then(|span| span.checked_add(1))
                    != Some(w.frames)
                {
                    return Err(ContractError::CoverageUncertified);
                }
                (w.first_segment, w.last_segment)
            } else {
                let gap = gaps.next().ok_or(ContractError::CoverageUncertified)?;
                (gap.first_segment, gap.last_segment)
            };
            if u128::from(start) != next || end < start || end > last {
                return Err(ContractError::CoverageUncertified);
            }
            next = u128::from(end) + 1;
        }
        if next != u128::from(last) + 1 {
            return Err(ContractError::CoverageUncertified);
        }
        Ok(())
    }
}

/// Everything one analysed recording retains about coverage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoverageRecord {
    /// The producer checked container sample continuity before constructing its negative domains.
    /// Versions 1 through 7 do not attest to this check.
    pub presentation_timing_checked: bool,
    /// Confirmation for a movie witness was bounded by the same continuous presentation run.
    /// Version 8 checked adjacency but could use later frames to confirm across an uncertain cut.
    pub presentation_confirmation_checked: bool,
    /// Producing pipeline.
    pub source: CoverageSource,
    /// Exact import.
    pub import_identity: ContentDigest,
    /// Retained import root.
    pub import_root: ContentDigest,
    /// Recording sensor.
    pub sensor_id: String,
    /// Analysis identity (watch analysis digest; corroborate plan and camera analysis).
    pub analysis_digest: ContentDigest,
    /// Authority anchor the analysis read (every witness carries it).
    pub basis: LedgerAnchor,
    /// Import time label (`operator_assumption` or `unknown`).
    pub capture_time_label: String,
    /// First analysed segment.
    pub first_segment: u64,
    /// Last analysed segment.
    pub last_segment: u64,
    /// Hull of every decoded frame's capture interval.
    pub analysed: CaptureInterval,
    /// Per-zone coverage in plan order.
    pub zones: Vec<ZoneCoverage>,
    /// Source of the camera's pinhole pose, when the record binds it (version 4).
    pub pose_provenance: Option<PoseProvenance>,
    /// Whether the pose's uncertainty was propagated, when the record binds it (version 5).
    pub pose_uncertainty: Option<PoseUncertainty>,
    /// Source- and generation-bound visual health receipts and withdrawn segments (version 7).
    pub sensor_health: Option<RecordedHealthCoverageReceipt>,
}

/// One decoded frame as coverage sees it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoverageFrame {
    /// Retained segment.
    pub segment: usize,
    /// Conservative capture interval of its capsule.
    pub capture: CaptureInterval,
}

/// One emitted zone entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoverageEntry {
    /// Segment of the entry frame.
    pub segment: usize,
    /// Candidate or entry-record identity.
    pub candidate: ContentDigest,
    /// Event its publication records, when one exists.
    pub event_id: Option<String>,
}

/// One zone to assess.
#[derive(Clone, Debug)]
pub struct CoverageZoneInput {
    /// Zone identifier.
    pub zone_id: String,
    /// Owner geometry text.
    pub geometry: String,
    /// Whether the zone lies entirely inside the decoded frame.
    pub inside_frame: bool,
    /// Pipeline generation for this zone.
    pub pipeline_generation: ContentDigest,
    /// Entries emitted into this zone.
    pub entries: Vec<CoverageEntry>,
}

/// Inputs of [`build_coverage`].
#[derive(Clone, Debug)]
pub struct CoverageInput<'a> {
    /// Producing pipeline.
    pub source: CoverageSource,
    /// Exact import.
    pub import_identity: ContentDigest,
    /// Retained import root.
    pub import_root: ContentDigest,
    /// Recording sensor.
    pub sensor_id: &'a str,
    /// Analysis identity.
    pub analysis_digest: ContentDigest,
    /// Authority anchor the analysis read.
    pub basis: LedgerAnchor,
    /// Import time label.
    pub capture_time_label: &'a str,
    /// `gap_before` of every segment of the import, in segment order.
    pub segment_gaps: &'a [bool],
    /// First planned segment.
    pub first_segment: usize,
    /// Last planned segment.
    pub last_segment: usize,
    /// Decoded frames in order.
    pub frames: &'a [CoverageFrame],
    /// Tracker confirmation hits.
    pub confirmation_hits: u32,
    /// Zones in plan order.
    pub zones: Vec<CoverageZoneInput>,
}

/// Optional inputs of [`build_coverage_with`]; the default is exactly [`build_coverage`].
#[derive(Clone, Debug, Default)]
pub struct CoverageExtras {
    /// Operator-timed container with the retained sample timing check applied.
    pub presentation_timing_checked: bool,
    /// Incoming segment indices at which authenticated media timing cannot support a bridge.
    pub presentation_breaks: Vec<usize>,
    /// Geometric visibility per zone, in [`CoverageInput::zones`] order (empty: none).
    pub visibility: Vec<Option<ZoneVisibility>>,
    /// Refused segment runs of a tolerant decode, in segment order.
    pub refusals: Vec<DecodeRefusal>,
    /// Segments of the first decoded frame after each tracking restart, in order.
    pub restarts: Vec<usize>,
    /// Source of the camera's pinhole pose (corroborate with a pose only; none: not bound).
    pub pose_provenance: Option<PoseProvenance>,
    /// Pose-uncertainty status (requires a provenance; none: not bound, version 4 or earlier).
    pub pose_uncertainty: Option<PoseUncertainty>,
    /// Pose robustness per zone, in [`CoverageInput::zones`] order (empty: none); present for
    /// every zone exactly under [`PoseUncertainty::SigmaPoints`].
    pub pose_robustness: Vec<Option<PoseRobustness>>,
    /// One bounded health measurement per decoded frame; qualifying runs carry no witness.
    pub sensor_health: Option<RecordedHealthSummary>,
}

/// Pipeline-generation digest for one zone: fixed policy digest, pipeline label (decoder and
/// composition), detector and tracker parameters, warm-up, and the zone's exact geometry.
#[must_use]
pub fn pipeline_generation(
    source: CoverageSource,
    policy: ContentDigest,
    decoder_label: &str,
    parameters: &[u64],
    zone_id: &str,
    geometry: &str,
) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(PIPELINE_DOMAIN);
    e.text(source.as_str());
    e.digest(policy);
    e.text(decoder_label);
    e.u64(parameters.len() as u64);
    for value in parameters {
        e.u64(*value);
    }
    e.u64(BACKGROUND_WARMUP_FRAMES as u64);
    e.text(zone_id);
    e.text(geometry);
    ContentDigest::sha256(&e.finish())
}

fn sensor_label(sensor: &str) -> String {
    hex(ContentDigest::sha256(sensor.as_bytes()))
        .chars()
        .take(32)
        .collect()
}

/// Exact witness domain of one (sensor, scope, certain interval).
#[must_use]
pub fn witness_domain(
    source: CoverageSource,
    sensor: &str,
    scope: &str,
    covered: CaptureInterval,
) -> String {
    format!(
        "{}:{}:{scope}:{}..{}",
        source.as_str(),
        sensor_label(sensor),
        covered.earliest.0,
        covered.latest.0
    )
}

/// Exact negative predicate of one witness.
#[must_use]
pub fn witness_predicate(
    source: CoverageSource,
    sensor: &str,
    scope: &str,
    generation: ContentDigest,
    covered: CaptureInterval,
) -> String {
    format!(
        "no confirmed foreground-track entry into {scope} of sensor {sensor} emitted by the {} \
         pipeline generation {generation} over capture [{}, {}] ns (coverage producer v{})",
        source.as_str(),
        covered.earliest.0,
        covered.latest.0,
        COVERAGE_PRODUCER_GENERATION
    )
}

/// [`witness_predicate`] followed by the zone's geometric visibility clause, if any.
#[must_use]
pub fn zone_witness_predicate(
    source: CoverageSource,
    sensor: &str,
    scope: &str,
    generation: ContentDigest,
    covered: CaptureInterval,
    visibility: Option<&ZoneVisibility>,
) -> String {
    let mut predicate = witness_predicate(source, sensor, scope, generation, covered);
    if let Some(visibility) = visibility {
        predicate.push_str(&visibility.predicate_clause());
    }
    predicate
}

fn hull(a: CaptureInterval, b: CaptureInterval) -> Result<CaptureInterval, ContractError> {
    CaptureInterval::new(a.earliest.min(b.earliest), a.latest.max(b.latest))
}

/// One step of the per-zone walk: a decoded frame or a run of undecoded segments.
enum Unit {
    Frame(CoverageFrame, Option<UncoveredReason>),
    PresentationBreak(CoverageFrame, CoverageFrame),
    Missing {
        first: usize,
        last: usize,
        capture: Option<CaptureInterval>,
    },
}

struct ZoneBuilder<'a> {
    input: &'a CoverageInput<'a>,
    scope: String,
    generation: ContentDigest,
    visibility: Option<ZoneVisibility>,
    pose_clause: String,
    health_clause: String,
    witnesses: Vec<ZoneWitness>,
    uncovered: Vec<UncoveredInterval>,
    run: Vec<CoverageFrame>,
}

impl ZoneBuilder<'_> {
    fn push_uncovered(
        &mut self,
        first: usize,
        last: usize,
        capture: Option<CaptureInterval>,
        reason: UncoveredReason,
    ) -> Result<(), ContractError> {
        if let Some(previous) = self.uncovered.last_mut()
            && previous.reason == reason
            && previous.last_segment + 1 == first as u64
            && !matches!(
                reason,
                UncoveredReason::ZoneEntry { .. } | UncoveredReason::PresentationContinuityUnproven
            )
        {
            previous.last_segment = last as u64;
            previous.capture = match (previous.capture, capture) {
                (Some(a), Some(b)) => Some(hull(a, b)?),
                _ => None,
            };
            return Ok(());
        }
        if self.uncovered.len() == MAX_COVERAGE_INTERVALS {
            return Err(ContractError::BudgetExhausted);
        }
        self.uncovered.push(UncoveredInterval {
            first_segment: first as u64,
            last_segment: last as u64,
            capture,
            reason,
        });
        Ok(())
    }

    fn close_run(&mut self) -> Result<(), ContractError> {
        let run = std::mem::take(&mut self.run);
        let (Some(first), Some(last)) = (run.first().copied(), run.last().copied()) else {
            return Ok(());
        };
        let mut outer = first.capture;
        for frame in &run {
            outer = hull(outer, frame.capture)?;
        }
        let covered = (run.len() >= 2)
            .then(|| CaptureInterval::new(first.capture.latest, last.capture.earliest).ok())
            .flatten();
        let Some(covered) = covered else {
            return self.push_uncovered(
                first.segment,
                last.segment,
                Some(outer),
                UncoveredReason::IntervalTooShort,
            );
        };
        if self.witnesses.len() == MAX_COVERAGE_INTERVALS {
            return Err(ContractError::BudgetExhausted);
        }
        let source = self.input.source;
        let sensor = self.input.sensor_id;
        let domain = witness_domain(source, sensor, &self.scope, covered);
        let witness = CoverageWitness {
            anchor: self.input.basis.clone(),
            authorized_domain: [domain.clone()].into(),
            observed_domain: [domain].into(),
            excluded_domain: std::collections::BTreeSet::new(),
            continuity: CoverageContinuity::Continuous,
            completeness: Completeness::Complete,
            negative_predicate: format!(
                "{}{}{}",
                zone_witness_predicate(
                    source,
                    sensor,
                    &self.scope,
                    self.generation,
                    covered,
                    self.visibility.as_ref(),
                ),
                self.pose_clause,
                self.health_clause
            ),
            stop_reason: CoverageStopReason::Complete,
            authorized_generation: COVERAGE_PRODUCER_GENERATION,
            observed_generation: COVERAGE_PRODUCER_GENERATION,
        };
        witness.require_certified_absence()?;
        self.witnesses.push(ZoneWitness {
            first_segment: first.segment as u64,
            last_segment: last.segment as u64,
            frames: run.len() as u64,
            outer,
            covered,
            witness,
        });
        Ok(())
    }
}

/// Builds the coverage record of one analysed recording. Pure: reads and writes nothing.
pub fn build_coverage(input: &CoverageInput<'_>) -> Result<CoverageRecord, ContractError> {
    build_coverage_with(input, &CoverageExtras::default())
}

/// Segment `segment`'s refusal, if a refused run contains it.
fn refused(extras: &CoverageExtras, segment: usize) -> Option<&DecodeRefusal> {
    extras
        .refusals
        .iter()
        .find(|run| run.first_segment <= segment && segment <= run.last_segment)
}

/// [`build_coverage`] with geometric visibility and tolerant-decode gaps. With default extras
/// the record is byte-identical to [`build_coverage`].
pub fn build_coverage_with(
    input: &CoverageInput<'_>,
    extras: &CoverageExtras,
) -> Result<CoverageRecord, ContractError> {
    let (record, fenced) = build_coverage_once(input, extras)?;
    if !fenced {
        return Ok(record);
    }

    // Preserve existing approvals when the declared restart already fenced the gap.
    // A changed result needs a new retention identity, including in its health receipt.
    let mut key = CanonicalEncoder::new();
    key.text("fss.recorded_coverage.source_gap_confirmation.v1");
    key.digest(input.analysis_digest);
    let corrected = CoverageInput {
        analysis_digest: ContentDigest::sha256(&key.finish()),
        ..input.clone()
    };
    build_coverage_once(&corrected, extras).map(|(record, _)| record)
}

fn build_coverage_once(
    input: &CoverageInput<'_>,
    extras: &CoverageExtras,
) -> Result<(CoverageRecord, bool), ContractError> {
    if (!extras.visibility.is_empty() && extras.visibility.len() != input.zones.len())
        || (!extras.pose_robustness.is_empty() && extras.pose_robustness.len() != input.zones.len())
        || extras
            .refusals
            .iter()
            .any(|run| run.first_segment > run.last_segment || run.error_id.is_empty())
    {
        return Err(ContractError::InvalidIdentifier);
    }
    if input.zones.len() > MAX_COVERAGE_ZONES
        || extras.presentation_breaks.len() > MAX_COVERAGE_INTERVALS
        || input.frames.is_empty()
        || input.first_segment > input.last_segment
    {
        return Err(ContractError::InvalidIdentifier);
    }
    let timed_input;
    if !extras.presentation_timing_checked && !extras.presentation_breaks.is_empty() {
        return Err(ContractError::InvalidIdentifier);
    }
    let input = if !extras.presentation_timing_checked {
        input
    } else {
        if extras.presentation_breaks.windows(2).any(|w| w[0] >= w[1])
            || extras
                .presentation_breaks
                .iter()
                .any(|&s| s <= input.first_segment || s > input.last_segment)
        {
            return Err(ContractError::InvalidIdentifier);
        }
        // A corrected record must not reuse the retention slot of a historical bridged record.
        let mut key = CanonicalEncoder::new();
        key.text("fss.recorded_coverage.presentation_breaks.v2");
        key.digest(input.analysis_digest);
        key.u64(extras.presentation_breaks.len() as u64);
        for &segment in &extras.presentation_breaks {
            key.u64(segment as u64);
        }
        timed_input = CoverageInput {
            analysis_digest: ContentDigest::sha256(&key.finish()),
            ..input.clone()
        };
        &timed_input
    };
    if let Some(summary) = &extras.sensor_health {
        summary.validate()?;
        if summary.observations().len() != input.frames.len()
            || summary
                .observations()
                .iter()
                .zip(input.frames)
                .any(|(observation, frame)| {
                    observation.segment != frame.segment as u64
                        || observation.capture != frame.capture
                })
        {
            return Err(ContractError::InvalidIdentifier);
        }
    }
    let sensor_health = extras
        .sensor_health
        .as_ref()
        .map(|summary| RecordedHealthCoverageReceipt::for_input(input, summary, &extras.restarts))
        .transpose()?;
    let reordered = sensor_health
        .as_ref()
        .is_some_and(RecordedHealthCoverageReceipt::capture_order_uncertain);
    // Source indices partition retained custody; they are not a display-order clock.
    // Preserve the actual measurement sequence, but publish no interval witness when reordered.
    let ordered_frames;
    let ordered_input;
    let input = if reordered {
        ordered_frames = {
            let mut frames = input.frames.to_vec();
            frames.sort_by_key(|frame| frame.segment);
            frames
        };
        ordered_input = CoverageInput {
            frames: &ordered_frames,
            ..input.clone()
        };
        &ordered_input
    } else {
        input
    };
    let mut analysed = input.frames[0].capture;
    for frame in input.frames {
        analysed = hull(analysed, frame.capture)?;
    }
    // Capture time is trustworthy only for operator-hinted imports, and only up to the first
    // source gap after segment 0: a gap means frames were lost, so later indices no longer
    // predict capture time.
    let time_known = input.capture_time_label == OPERATOR_TIME_LABEL;
    let first_gap = input
        .segment_gaps
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, gap)| **gap)
        .map(|(index, _)| index);
    let latency = (input.confirmation_hits.max(1) - 1) as usize;
    let count = input.frames.len();
    let mut source_gap_changed_coverage = false;
    let mut zones = Vec::with_capacity(input.zones.len());
    for (zone_index, zone) in input.zones.iter().enumerate() {
        let scope = format!("{}{}", input.source.scope_prefix(), zone.zone_id);
        let visibility = extras.visibility.get(zone_index).cloned().flatten();
        let not_visible = visibility.as_ref().and_then(ZoneVisibility::cause);
        let pose_robustness = extras.pose_robustness.get(zone_index).copied().flatten();
        let pose_sensitive =
            pose_robustness.is_some_and(|robustness| robustness.observable_but_sensitive());
        let generation = match &sensor_health {
            Some(receipt) => receipt.pipeline_generation(zone)?,
            None => zone.pipeline_generation,
        };
        let mut builder = ZoneBuilder {
            input,
            scope: scope.clone(),
            generation,
            visibility: visibility.clone(),
            pose_clause: pose_predicate_clause(
                extras.pose_uncertainty.as_ref(),
                pose_robustness.as_ref(),
            ),
            health_clause: sensor_health
                .as_ref()
                .map_or_else(String::new, RecordedHealthCoverageReceipt::predicate_clause),
            witnesses: Vec::new(),
            uncovered: Vec::new(),
            run: Vec::new(),
        };
        let mut units = Vec::with_capacity(count + 2);
        let mut expected = input.first_segment;
        let mut previous: Option<CoverageFrame> = None;
        let mut epoch_start = 0;
        let screened = extras.sensor_health.as_ref();
        let reset_warmup = screened.is_some() || !extras.presentation_breaks.is_empty();
        for (position, frame) in input.frames.iter().enumerate() {
            if frame.segment < expected {
                return Err(ContractError::NonCanonicalOrdering);
            }
            if let Some(before) = previous
                && frame.segment == expected
                && extras
                    .presentation_breaks
                    .binary_search(&frame.segment)
                    .is_ok()
            {
                units.push(Unit::PresentationBreak(before, *frame));
            }
            if frame.segment > expected {
                let capture = match previous {
                    Some(before) => Some(hull(before.capture, frame.capture)?),
                    None => None,
                };
                units.push(Unit::Missing {
                    first: expected,
                    last: frame.segment - 1,
                    capture,
                });
            }
            expected = frame
                .segment
                .checked_add(1)
                .ok_or(ContractError::InvalidIdentifier)?;
            previous = Some(*frame);
            let entry = zone.entries.iter().find(|e| e.segment == frame.segment);
            if reset_warmup && extras.restarts.contains(&frame.segment) {
                epoch_start = position;
            }
            let confirmation_end = position.saturating_add(latency);
            let crosses_presentation_cut = || {
                if !extras.presentation_timing_checked || latency == 0 {
                    return false;
                }
                let end_segment = input.frames[confirmation_end].segment;
                let next_break = extras
                    .presentation_breaks
                    .partition_point(|&segment| segment <= frame.segment);
                end_segment.checked_sub(frame.segment) != Some(latency)
                    || extras
                        .presentation_breaks
                        .get(next_break)
                        .is_some_and(|&segment| segment <= end_segment)
            };
            let reason = if screened.is_some_and(|summary| summary.affects(frame.segment)) {
                Some(UncoveredReason::SensorHealthDegraded)
            } else if screened.is_some_and(|summary| summary.excludes_coverage(frame.segment)) {
                Some(UncoveredReason::SensorHealthDependentTrack)
            } else if reordered {
                Some(UncoveredReason::CaptureOrderUncertain)
            } else if !time_known {
                Some(UncoveredReason::CaptureTimeUnknown)
            } else if let Some(cause) = not_visible {
                Some(match cause {
                    NotVisibleCause::Occluded => UncoveredReason::Occluded,
                    NotVisibleCause::OutsideFrustum => UncoveredReason::OutsideFrustum,
                    NotVisibleCause::PrivacyMasked => UncoveredReason::PrivacyMasked,
                })
            } else if !zone.inside_frame {
                Some(UncoveredReason::ZoneOutsideFrame)
            } else if first_gap.is_some_and(|gap| frame.segment >= gap) {
                Some(UncoveredReason::CaptureTimeUnreliableAfterGap)
            } else if let Some(entry) = entry {
                // An emitted entry is named even inside warm-up or latency: it is observed.
                Some(UncoveredReason::ZoneEntry {
                    candidate: entry.candidate,
                    event_id: entry.event_id.clone(),
                })
            } else if pose_sensitive {
                // Observable under the nominal pose only: never a witness frame.
                Some(UncoveredReason::PoseSensitive)
            } else if position - epoch_start < BACKGROUND_WARMUP_FRAMES {
                Some(UncoveredReason::BackgroundWarmup)
            } else if confirmation_end >= count
                || crosses_presentation_cut()
                || input.frames[position + 1..=confirmation_end]
                    .iter()
                    .any(|next| {
                        extras.restarts.contains(&next.segment)
                            || screened
                                .is_some_and(|summary| summary.excludes_coverage(next.segment))
                    })
            {
                Some(UncoveredReason::ConfirmationLatency)
            } else if first_gap.is_some_and(|gap| input.frames[confirmation_end].segment >= gap) {
                // The current frame has known capture time, but its track would need a
                // confirmation at or beyond the first gap.
                source_gap_changed_coverage = true;
                Some(UncoveredReason::ConfirmationLatency)
            } else {
                None
            };
            units.push(Unit::Frame(*frame, reason));
        }
        if expected <= input.last_segment {
            units.push(Unit::Missing {
                first: expected,
                last: input.last_segment,
                capture: None,
            });
        }
        for unit in units {
            match unit {
                Unit::PresentationBreak(before, after) => {
                    builder.close_run()?;
                    builder.push_uncovered(
                        before.segment,
                        after.segment,
                        Some(hull(before.capture, after.capture)?),
                        UncoveredReason::PresentationContinuityUnproven,
                    )?;
                }
                Unit::Frame(frame, None) => builder.run.push(frame),
                Unit::Frame(frame, Some(reason)) => {
                    builder.close_run()?;
                    builder.push_uncovered(
                        frame.segment,
                        frame.segment,
                        Some(frame.capture),
                        reason,
                    )?;
                }
                Unit::Missing {
                    first,
                    last,
                    capture,
                } => {
                    builder.close_run()?;
                    if extras.refusals.is_empty() {
                        builder.push_uncovered(
                            first,
                            last,
                            capture,
                            UncoveredReason::SegmentNotDecoded,
                        )?;
                    } else {
                        for segment in first..=last {
                            let reason = match refused(extras, segment) {
                                Some(run) => UncoveredReason::DecodeRefused {
                                    error_id: run.error_id.clone(),
                                },
                                None => UncoveredReason::SegmentNotDecoded,
                            };
                            builder.push_uncovered(segment, segment, capture, reason)?;
                        }
                    }
                }
            }
        }
        builder.close_run()?;
        zones.push(ZoneCoverage {
            scope,
            zone_id: zone.zone_id.clone(),
            geometry: zone.geometry.clone(),
            pipeline_generation: generation,
            witnesses: builder.witnesses,
            uncovered: builder.uncovered,
            visibility,
            pose_robustness,
        });
    }
    let record = CoverageRecord {
        presentation_timing_checked: extras.presentation_timing_checked,
        presentation_confirmation_checked: extras.presentation_timing_checked,
        source: input.source,
        import_identity: input.import_identity,
        import_root: input.import_root,
        sensor_id: input.sensor_id.to_owned(),
        analysis_digest: sensor_health.as_ref().map_or(
            input.analysis_digest,
            RecordedHealthCoverageReceipt::analysis_digest,
        ),
        basis: input.basis.clone(),
        capture_time_label: input.capture_time_label.to_owned(),
        first_segment: input.first_segment as u64,
        last_segment: input.last_segment as u64,
        analysed,
        zones,
        pose_provenance: extras.pose_provenance,
        pose_uncertainty: extras.pose_uncertainty,
        sensor_health,
    };
    record.validate()?;
    Ok((record, source_gap_changed_coverage))
}

impl CoverageRecord {
    /// Whether a historical movie receipt could have relied on confirmation beyond a cut.
    #[must_use]
    pub fn legacy_movie_confirmation_unproven(&self) -> bool {
        self.presentation_timing_checked
            && !self.presentation_confirmation_checked
            && self.zones.iter().any(|zone| {
                !zone.witnesses.is_empty()
                    && zone.uncovered.iter().any(|gap| {
                        matches!(
                            gap.reason,
                            UncoveredReason::PresentationContinuityUnproven
                                | UncoveredReason::SegmentNotDecoded
                                | UncoveredReason::DecodeRefused { .. }
                        )
                    })
            })
    }

    /// Anchor-independent analysis identity: equal analyses of equal retained source share it.
    #[must_use]
    pub fn identity(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text(IDENTITY_DOMAIN);
        e.text(self.source.as_str());
        e.digest(self.import_identity);
        e.digest(self.analysis_digest);
        ContentDigest::sha256(&e.finish())
    }

    /// Ledger object of this analysis's coverage.
    pub fn object_id(&self) -> Result<ObjectId, ContractError> {
        ObjectId::parse(format!("object:coverage:{}", hex(self.identity())))
    }

    /// Whether any zone's visibility counts privacy-masked samples (a version-3 record).
    fn masked_samples(&self) -> bool {
        self.zones.iter().any(|zone| {
            zone.visibility
                .as_ref()
                .is_some_and(|visibility| visibility.privacy_masked > 0)
        })
    }

    /// Exact record bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = CanonicalEncoder::new();
        let versioned = self.sensor_health.is_some()
            || self.pose_provenance.is_some()
            || self.zones.iter().any(|zone| zone.visibility.is_some());
        let masked_samples = self.masked_samples();
        e.bytes(RECORD_MAGIC);
        if self.presentation_confirmation_checked {
            e.u32(RECORD_VERSION_PRESENTATION_CONFIRMATION);
        } else if self.presentation_timing_checked {
            e.u32(RECORD_VERSION_CONTAINER_PRESENTATION);
        }
        e.u32(if self.sensor_health.is_some() {
            RECORD_VERSION_SENSOR_HEALTH
        } else if self
            .pose_uncertainty
            .as_ref()
            .and_then(PoseUncertainty::guard_receipt)
            .is_some()
        {
            RECORD_VERSION_CALIBRATION_GUARD
        } else if self.pose_uncertainty.is_some() {
            RECORD_VERSION_POSE_UNCERTAINTY
        } else if self.pose_provenance.is_some() {
            RECORD_VERSION_POSE_PROVENANCE
        } else if masked_samples {
            RECORD_VERSION_MASKED_VISIBILITY
        } else if versioned {
            RECORD_VERSION_VISIBILITY
        } else {
            RECORD_VERSION
        });
        e.text(RECORD_DOMAIN);
        if let Some(summary) = &self.sensor_health {
            // Version 7 is compositional: health-only watch records need no synthetic pose.
            e.bool(masked_samples);
            e.bool(self.pose_provenance.is_some());
            if let Some(provenance) = &self.pose_provenance {
                provenance.encode(&mut e);
            }
            e.bool(self.pose_uncertainty.is_some());
            if let Some(uncertainty) = &self.pose_uncertainty {
                uncertainty.encode(&mut e);
            }
            e.bytes(&summary.to_bytes());
        } else if let Some(provenance) = &self.pose_provenance {
            e.bool(masked_samples);
            provenance.encode(&mut e);
            if let Some(uncertainty) = &self.pose_uncertainty {
                uncertainty.encode(&mut e);
            }
        }
        e.text(self.source.as_str());
        e.digest(self.import_identity);
        e.digest(self.import_root);
        e.text(&self.sensor_id);
        e.digest(self.analysis_digest);
        self.basis.encode_canonical(&mut e);
        e.text(&self.capture_time_label);
        e.u64(self.first_segment);
        e.u64(self.last_segment);
        self.analysed.encode_canonical(&mut e);
        e.u64(self.zones.len() as u64);
        for zone in &self.zones {
            e.text(&zone.scope);
            e.text(&zone.zone_id);
            e.text(&zone.geometry);
            e.digest(zone.pipeline_generation);
            if versioned {
                match &zone.visibility {
                    Some(visibility) => {
                        e.bool(true);
                        visibility.encode_versioned(&mut e, masked_samples);
                        if let Some(robustness) = &zone.pose_robustness {
                            robustness.encode(&mut e);
                        }
                    }
                    None => e.bool(false),
                }
            }
            e.u64(zone.witnesses.len() as u64);
            for witness in &zone.witnesses {
                e.u64(witness.first_segment);
                e.u64(witness.last_segment);
                e.u64(witness.frames);
                witness.outer.encode_canonical(&mut e);
                witness.covered.encode_canonical(&mut e);
                witness.witness.encode_canonical(&mut e);
            }
            e.u64(zone.uncovered.len() as u64);
            for interval in &zone.uncovered {
                e.u64(interval.first_segment);
                e.u64(interval.last_segment);
                match interval.capture {
                    Some(capture) => {
                        e.bool(true);
                        capture.encode_canonical(&mut e);
                    }
                    None => e.bool(false),
                }
                e.text(interval.reason.as_str());
                if let UncoveredReason::DecodeRefused { error_id } = &interval.reason {
                    e.text(error_id);
                }
                if let UncoveredReason::ZoneEntry {
                    candidate,
                    event_id,
                } = &interval.reason
                {
                    e.digest(*candidate);
                    match event_id {
                        Some(id) => {
                            e.bool(true);
                            e.text(id);
                        }
                        None => e.bool(false),
                    }
                }
            }
        }
        e.finish()
    }

    /// Digest of the exact record bytes (the ledger payload).
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        ContentDigest::sha256(&self.to_bytes())
    }

    /// Decodes and validates exact retained bytes against their authority digest.
    pub fn from_bytes(bytes: &[u8], expected: ContentDigest) -> Result<Self, ContractError> {
        if bytes.len() > MAX_COVERAGE_RECORD_BYTES {
            return Err(ContractError::BudgetExhausted);
        }
        if ContentDigest::sha256(bytes) != expected {
            return Err(ContractError::DigestMismatch);
        }
        let mut d = CanonicalDecoder::new(bytes);
        if d.bytes()? != RECORD_MAGIC {
            return Err(ContractError::InvalidIdentifier);
        }
        let header = d.u32()?;
        let presentation_confirmation_checked = header == RECORD_VERSION_PRESENTATION_CONFIRMATION;
        let presentation_timing_checked =
            header == RECORD_VERSION_CONTAINER_PRESENTATION || presentation_confirmation_checked;
        let version = if presentation_timing_checked {
            d.u32()?
        } else {
            header
        };
        let (versioned, mut masked_samples) = match version {
            RECORD_VERSION => (false, false),
            RECORD_VERSION_VISIBILITY
            | RECORD_VERSION_POSE_PROVENANCE
            | RECORD_VERSION_POSE_UNCERTAINTY
            | RECORD_VERSION_CALIBRATION_GUARD
            | RECORD_VERSION_SENSOR_HEALTH => (true, false),
            RECORD_VERSION_MASKED_VISIBILITY => (true, true),
            _ => return Err(ContractError::InvalidIdentifier),
        };
        if d.text()? != RECORD_DOMAIN {
            return Err(ContractError::InvalidIdentifier);
        }
        let (pose_provenance, pose_uncertainty, sensor_health) =
            if version == RECORD_VERSION_SENSOR_HEALTH {
                masked_samples = d.bool()?;
                let provenance = if d.bool()? {
                    Some(PoseProvenance::decode(&mut d)?)
                } else {
                    None
                };
                let uncertainty = if d.bool()? {
                    Some(PoseUncertainty::decode(&mut d)?)
                } else {
                    None
                };
                let summary = RecordedHealthCoverageReceipt::from_bytes(d.bytes()?)?;
                (provenance, uncertainty, Some(summary))
            } else {
                let provenance = if version >= RECORD_VERSION_POSE_PROVENANCE {
                    masked_samples = d.bool()?;
                    Some(PoseProvenance::decode(&mut d)?)
                } else {
                    None
                };
                let uncertainty = if version >= RECORD_VERSION_POSE_UNCERTAINTY {
                    Some(PoseUncertainty::decode(&mut d)?)
                } else {
                    None
                };
                (provenance, uncertainty, None)
            };
        let sigma_points = pose_uncertainty
            .as_ref()
            .and_then(PoseUncertainty::pose_covariance)
            .is_some();
        let source = CoverageSource::parse(d.text()?)?;
        let import_identity = d.digest()?;
        let import_root = d.digest()?;
        let sensor_id = d.text()?.to_owned();
        let analysis_digest = d.digest()?;
        let basis = LedgerAnchor::decode_canonical(&mut d)?;
        let capture_time_label = d.text()?.to_owned();
        let first_segment = d.u64()?;
        let last_segment = d.u64()?;
        let analysed = CaptureInterval::decode_canonical(&mut d)?;
        let bounded = |value: u64, maximum: usize| -> Result<usize, ContractError> {
            usize::try_from(value)
                .ok()
                .filter(|count| *count <= maximum)
                .ok_or(ContractError::BudgetExhausted)
        };
        let zone_count = bounded(d.u64()?, MAX_COVERAGE_ZONES)?;
        let mut zones = Vec::with_capacity(zone_count);
        for _ in 0..zone_count {
            let scope = d.text()?.to_owned();
            let zone_id = d.text()?.to_owned();
            let geometry = d.text()?.to_owned();
            let pipeline_generation = d.digest()?;
            let visibility = if versioned && d.bool()? {
                Some(ZoneVisibility::decode_versioned(&mut d, masked_samples)?)
            } else {
                None
            };
            let pose_robustness = match (&visibility, sigma_points) {
                (Some(visibility), true) => Some(PoseRobustness::decode(&mut d, visibility)?),
                (None, true) => return Err(ContractError::InvalidIdentifier),
                (_, false) => None,
            };
            let witness_count = bounded(d.u64()?, MAX_COVERAGE_INTERVALS)?;
            let mut witnesses = Vec::with_capacity(witness_count);
            for _ in 0..witness_count {
                witnesses.push(ZoneWitness {
                    first_segment: d.u64()?,
                    last_segment: d.u64()?,
                    frames: d.u64()?,
                    outer: CaptureInterval::decode_canonical(&mut d)?,
                    covered: CaptureInterval::decode_canonical(&mut d)?,
                    witness: CoverageWitness::decode_canonical(&mut d)?,
                });
            }
            let uncovered_count = bounded(d.u64()?, MAX_COVERAGE_INTERVALS)?;
            let mut uncovered = Vec::with_capacity(uncovered_count);
            for _ in 0..uncovered_count {
                let first_segment = d.u64()?;
                let last_segment = d.u64()?;
                let capture = if d.bool()? {
                    Some(CaptureInterval::decode_canonical(&mut d)?)
                } else {
                    None
                };
                let reason = match d.text()? {
                    "background_warmup" => UncoveredReason::BackgroundWarmup,
                    "confirmation_latency" => UncoveredReason::ConfirmationLatency,
                    "zone_entry" => {
                        let candidate = d.digest()?;
                        let event_id = if d.bool()? {
                            Some(d.text()?.to_owned())
                        } else {
                            None
                        };
                        UncoveredReason::ZoneEntry {
                            candidate,
                            event_id,
                        }
                    }
                    "segment_not_decoded" => UncoveredReason::SegmentNotDecoded,
                    "presentation_continuity_unproven" => {
                        UncoveredReason::PresentationContinuityUnproven
                    }
                    "capture_time_unknown" => UncoveredReason::CaptureTimeUnknown,
                    "capture_time_unreliable_after_gap" => {
                        UncoveredReason::CaptureTimeUnreliableAfterGap
                    }
                    "zone_outside_frame" => UncoveredReason::ZoneOutsideFrame,
                    "interval_too_short" => UncoveredReason::IntervalTooShort,
                    "decode_refused" => UncoveredReason::DecodeRefused {
                        error_id: d.text()?.to_owned(),
                    },
                    "occluded" => UncoveredReason::Occluded,
                    "outside_frustum" => UncoveredReason::OutsideFrustum,
                    "privacy_masked" => UncoveredReason::PrivacyMasked,
                    "pose_sensitive" => UncoveredReason::PoseSensitive,
                    "calibration_uncertainty" if version >= RECORD_VERSION_CALIBRATION_GUARD => {
                        UncoveredReason::CalibrationUncertainty
                    }
                    "sensor_health_degraded" if version == RECORD_VERSION_SENSOR_HEALTH => {
                        UncoveredReason::SensorHealthDegraded
                    }
                    "sensor_health_dependent_track" if version == RECORD_VERSION_SENSOR_HEALTH => {
                        UncoveredReason::SensorHealthDependentTrack
                    }
                    "capture_order_uncertain" if version == RECORD_VERSION_SENSOR_HEALTH => {
                        UncoveredReason::CaptureOrderUncertain
                    }
                    _ => return Err(ContractError::InvalidIdentifier),
                };
                uncovered.push(UncoveredInterval {
                    first_segment,
                    last_segment,
                    capture,
                    reason,
                });
            }
            zones.push(ZoneCoverage {
                scope,
                zone_id,
                geometry,
                pipeline_generation,
                witnesses,
                uncovered,
                visibility,
                pose_robustness,
            });
        }
        d.ensure_finished()?;
        let record = Self {
            presentation_timing_checked,
            presentation_confirmation_checked,
            source,
            import_identity,
            import_root,
            sensor_id,
            analysis_digest,
            basis,
            capture_time_label,
            first_segment,
            last_segment,
            analysed,
            zones,
            pose_provenance,
            pose_uncertainty,
            sensor_health,
        };
        record.validate()?;
        if record.to_bytes() != bytes {
            return Err(ContractError::NonCanonicalOrdering);
        }
        Ok(record)
    }

    /// Checks every witness against the record: exact domain and predicate recomputed from the
    /// record's sensor, scope, generation and certain bounds; certified absence; the record's
    /// anchor; certain bounds inside the outer hull; and a known capture time.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.sensor_id.is_empty()
            || (self.presentation_confirmation_checked && !self.presentation_timing_checked)
            || (self.presentation_timing_checked && self.capture_time_label != OPERATOR_TIME_LABEL)
            || self.first_segment > self.last_segment
            || self.zones.len() > MAX_COVERAGE_ZONES
        {
            return Err(ContractError::InvalidIdentifier);
        }
        let health_summary = self
            .sensor_health
            .as_ref()
            .map(RecordedHealthCoverageReceipt::summary);
        if let Some(receipt) = &self.sensor_health {
            receipt.validate_for(self)?;
            let summary = receipt.summary();
            let mut observations = summary.observations().iter();
            let first = observations
                .next()
                .ok_or(ContractError::InvalidIdentifier)?;
            let mut observed = first.capture;
            if first.segment < self.first_segment || first.segment > self.last_segment {
                return Err(ContractError::InvalidIdentifier);
            }
            for observation in observations {
                if observation.segment < self.first_segment
                    || observation.segment > self.last_segment
                {
                    return Err(ContractError::InvalidIdentifier);
                }
                observed = hull(observed, observation.capture)?;
            }
            if observed != self.analysed {
                return Err(ContractError::InvalidIdentifier);
            }
        }
        // A pose provenance names the source of a corroborate camera's pinhole pose: every zone
        // of its record was assessed through that pose.
        if let Some(provenance) = &self.pose_provenance {
            provenance.validate()?;
            if self.source != CoverageSource::Corroborate
                || self.zones.iter().any(|zone| {
                    zone.visibility.as_ref().is_none_or(|visibility| {
                        visibility.camera_model != CameraModel::CalibratedPose
                    })
                })
            {
                return Err(ContractError::InvalidIdentifier);
            }
        }
        // A pose uncertainty extends a bound provenance: an owner `--pose` has no covariance, and
        // exactly the sigma-point records carry a robustness block on every zone.
        let sigma_points = match (&self.pose_uncertainty, &self.pose_provenance) {
            (None, _) | (Some(PoseUncertainty::NotProvided), Some(_)) => false,
            (
                Some(
                    PoseUncertainty::SigmaPoints { .. }
                    | PoseUncertainty::SigmaPointsGuarded { .. },
                ),
                Some(PoseProvenance::SiteCalibration { .. }),
            ) => true,
            (Some(_), None)
            | (
                Some(
                    PoseUncertainty::SigmaPoints { .. }
                    | PoseUncertainty::SigmaPointsGuarded { .. },
                ),
                Some(PoseProvenance::OwnerPoseArgument),
            ) => {
                return Err(ContractError::InvalidIdentifier);
            }
        };
        let guard = self
            .pose_uncertainty
            .as_ref()
            .and_then(PoseUncertainty::guard_receipt);
        if let Some(receipt) = guard {
            receipt.validate_for(self)?;
        }
        for zone in &self.zones {
            zone.validate_partition(self.first_segment, self.last_segment)?;
            for interval in &zone.uncovered {
                if interval.reason == UncoveredReason::SensorHealthDegraded
                    && health_summary.is_none_or(|summary| {
                        interval.first_segment > interval.last_segment
                            || interval.last_segment - interval.first_segment
                                >= summary.observations().len() as u64
                            || (interval.first_segment..=interval.last_segment).any(|segment| {
                                usize::try_from(segment)
                                    .ok()
                                    .is_none_or(|segment| !summary.affects(segment))
                            })
                    })
                {
                    return Err(ContractError::CoverageUncertified);
                }
            }
            for interval in &zone.uncovered {
                if interval.reason == UncoveredReason::PresentationContinuityUnproven
                    && (!self.presentation_timing_checked
                        || interval.first_segment.checked_add(1) != Some(interval.last_segment)
                        || interval.first_segment < self.first_segment
                        || interval.last_segment > self.last_segment
                        || interval.capture.is_none_or(|span| {
                            span.earliest < self.analysed.earliest
                                || span.latest > self.analysed.latest
                        })
                        || zone.witnesses.iter().any(|w| {
                            w.first_segment <= interval.first_segment
                                && interval.last_segment <= w.last_segment
                        }))
                {
                    return Err(ContractError::CoverageUncertified);
                }
                if interval.reason == UncoveredReason::SensorHealthDependentTrack
                    && health_summary.is_none_or(|summary| {
                        interval.first_segment > interval.last_segment
                            || interval.last_segment - interval.first_segment
                                >= summary.observations().len() as u64
                            || (interval.first_segment..=interval.last_segment).any(|segment| {
                                !summary.withdrawn_track_segments().contains(&segment)
                            })
                    })
                {
                    return Err(ContractError::CoverageUncertified);
                }
                if interval.reason == UncoveredReason::CaptureOrderUncertain
                    && self
                        .sensor_health
                        .as_ref()
                        .is_none_or(|receipt| !receipt.capture_order_uncertain())
                {
                    return Err(ContractError::CoverageUncertified);
                }
            }
            if guard.is_none()
                && zone
                    .uncovered
                    .iter()
                    .any(|interval| interval.reason == UncoveredReason::CalibrationUncertainty)
            {
                return Err(ContractError::CoverageUncertified);
            }
            if zone.scope != format!("{}{}", self.source.scope_prefix(), zone.zone_id)
                || zone.zone_id.is_empty()
            {
                return Err(ContractError::InvalidIdentifier);
            }
            match (&zone.pose_robustness, &zone.visibility) {
                (None, _) if !sigma_points => {}
                (Some(robustness), Some(visibility)) if sigma_points => {
                    robustness.validate()?;
                    if robustness.nominal != PoseRobustnessClass::of(visibility) {
                        return Err(ContractError::InvalidIdentifier);
                    }
                    // Observable under the nominal pose only: never an absence witness.
                    if robustness.observable_but_sensitive() && !zone.witnesses.is_empty() {
                        return Err(ContractError::CoverageUncertified);
                    }
                }
                _ => return Err(ContractError::InvalidIdentifier),
            }
            if let Some(visibility) = &zone.visibility {
                visibility.validate()?;
                // A zone below its visibility threshold never carries a witness.
                if !visibility.observable() && !zone.witnesses.is_empty() {
                    return Err(ContractError::CoverageUncertified);
                }
            }
            for witness in &zone.witnesses {
                if let Some(summary) = health_summary {
                    let frames: Vec<_> = summary
                        .observations()
                        .iter()
                        .filter(|observation| {
                            observation.segment >= witness.first_segment
                                && observation.segment <= witness.last_segment
                        })
                        .collect();
                    let (Some(first), Some(last)) = (frames.first(), frames.last()) else {
                        return Err(ContractError::CoverageUncertified);
                    };
                    let mut outer = first.capture;
                    for observation in &frames {
                        outer = hull(outer, observation.capture)?;
                    }
                    if frames.len() as u64 != witness.frames
                        || first.segment != witness.first_segment
                        || last.segment != witness.last_segment
                        || frames
                            .windows(2)
                            .any(|pair| pair[0].segment.checked_add(1) != Some(pair[1].segment))
                        || frames.iter().any(|frame| {
                            summary.affected_segments().contains(&frame.segment)
                                || summary.withdrawn_track_segments().contains(&frame.segment)
                        })
                        || witness.outer != outer
                        || witness.covered
                            != CaptureInterval::new(first.capture.latest, last.capture.earliest)?
                    {
                        return Err(ContractError::CoverageUncertified);
                    }
                }
                // Unknown capture time never yields a witness.
                if self.capture_time_label != OPERATOR_TIME_LABEL {
                    return Err(ContractError::CoverageUncertified);
                }
                let domain =
                    witness_domain(self.source, &self.sensor_id, &zone.scope, witness.covered);
                let predicate = format!(
                    "{}{}{}",
                    zone_witness_predicate(
                        self.source,
                        &self.sensor_id,
                        &zone.scope,
                        zone.pipeline_generation,
                        witness.covered,
                        zone.visibility.as_ref(),
                    ),
                    pose_predicate_clause(
                        self.pose_uncertainty.as_ref(),
                        zone.pose_robustness.as_ref()
                    ),
                    self.sensor_health
                        .as_ref()
                        .map_or_else(String::new, RecordedHealthCoverageReceipt::predicate_clause)
                );
                let inner = &witness.witness;
                inner.require_certified_absence()?;
                if inner.anchor != self.basis
                    || inner.authorized_domain.len() != 1
                    || !inner.authorized_domain.contains(&domain)
                    || inner.negative_predicate != predicate
                    || inner.authorized_generation != COVERAGE_PRODUCER_GENERATION
                    || witness.frames < 2
                    || witness.first_segment >= witness.last_segment
                    || witness.first_segment < self.first_segment
                    || witness.last_segment > self.last_segment
                    || witness.covered.earliest < witness.outer.earliest
                    || witness.covered.latest > witness.outer.latest
                {
                    return Err(ContractError::CoverageUncertified);
                }
            }
        }
        Ok(())
    }

    /// Every witness of the record.
    pub fn witnesses(&self) -> impl Iterator<Item = (&ZoneCoverage, &ZoneWitness)> {
        self.zones
            .iter()
            .flat_map(|zone| zone.witnesses.iter().map(move |witness| (zone, witness)))
    }
}

/// Exact approval digest of a set of records (one per camera, in order).
#[must_use]
pub fn approval_digest(records: &[&CoverageRecord]) -> ContentDigest {
    let digests: Vec<ContentDigest> = records.iter().map(|record| record.digest()).collect();
    approval_over(&digests)
}

fn approval_over(digests: &[ContentDigest]) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(APPROVAL_DOMAIN);
    e.u64(digests.len() as u64);
    for digest in digests {
        e.digest(*digest);
    }
    ContentDigest::sha256(&e.finish())
}

/// Retention state of a coverage proposal in this deployment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoverageStatus {
    /// Proposed only: nothing is retained.
    Proposed,
    /// Retained by this call.
    Retained,
    /// This analysis's coverage was already retained; nothing was written.
    AlreadyRetained,
}

impl CoverageStatus {
    /// Stable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Retained => "retained",
            Self::AlreadyRetained => "already_retained",
        }
    }
}

/// Typed refusal of coverage retention.
#[derive(Debug)]
pub enum CoverageError {
    /// The approval matches neither this analysis's proposal nor its retained records.
    StaleApproval(ContentDigest),
    /// A version-6 screening receipt no longer matches current privacy/calibration authority.
    Currency {
        /// Sensor whose screened coverage was refused.
        sensor: String,
        /// Exact required reanalysis, without leaking mask coordinates or secrets.
        reason: &'static str,
    },
    /// Record construction or validation failed.
    Contract(ContractError),
    /// Spool or ledger refusal.
    Reference(Box<ReferenceError>),
}

impl CoverageError {
    /// Registered stable identity (registries/ERRORS.md).
    #[must_use]
    pub fn stable_id(&self) -> &'static str {
        match self {
            Self::StaleApproval(_) => "ERR-COVERAGE-APPROVAL-STALE-001",
            Self::Contract(_) | Self::Reference(_) | Self::Currency { .. } => "ERR-COVERAGE-001",
        }
    }
}

impl fmt::Display for CoverageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleApproval(digest) => write!(
                f,
                "coverage approval {digest} matches neither this analysis's proposal nor its \
                 retained coverage"
            ),
            Self::Currency { sensor, reason } => {
                write!(f, "coverage for {sensor} cannot be retained: {reason}")
            }
            Self::Contract(error) => write!(f, "coverage record: {error}"),
            Self::Reference(error) => write!(f, "coverage retention: {error}"),
        }
    }
}

impl std::error::Error for CoverageError {}

impl From<ContractError> for CoverageError {
    fn from(error: ContractError) -> Self {
        Self::Contract(error)
    }
}

impl From<ReferenceError> for CoverageError {
    fn from(error: ReferenceError) -> Self {
        Self::Reference(Box::new(error))
    }
}

/// Payload digest of the committed coverage delta of `record`'s analysis, if any.
pub fn committed_record(
    deployment: &dyn RetainedSource,
    record: &CoverageRecord,
) -> Result<Option<ContentDigest>, ContractError> {
    let object = record.object_id()?;
    Ok(deployment
        .ledger()
        .batches()
        .iter()
        .flat_map(|batch| batch.deltas.iter())
        .find(|delta| delta.family == FAMILY_COVERAGE_WITNESS && delta.object_id == object)
        .map(|delta| delta.payload_digest))
}

/// Current retention state of `records` (all retained, or proposed).
pub fn coverage_status(
    deployment: &dyn RetainedSource,
    records: &[&CoverageRecord],
) -> Result<CoverageStatus, ContractError> {
    for record in records {
        if committed_record(deployment, record)?.is_none() {
            return Ok(CoverageStatus::Proposed);
        }
    }
    Ok(CoverageStatus::AlreadyRetained)
}

/// Checks, without writing, that `approval` is [`approval_digest`] of `records` or the approval
/// of the records already retained for these analyses; returns each record's committed payload.
/// Version-6 full-camera receipts additionally require the exact current sensor mask digest and
/// generation, camera/sensor adoption and provenance receipt. Revalidation precedes staging and
/// the idempotent return; historical decoding and version-1..5 approval semantics are unchanged.
pub fn check_approval(
    deployment: &ReferenceDeployment,
    records: &[&CoverageRecord],
    approval: ContentDigest,
) -> Result<Vec<Option<ContentDigest>>, CoverageError> {
    let mut committed = Vec::with_capacity(records.len());
    for record in records {
        record.validate()?;
        // Check every guarded member before any staging or an already-retained fast path.
        currency::check_guard_current(deployment, record)?;
        committed.push(committed_record(deployment, record)?);
    }
    let retained: Option<Vec<ContentDigest>> = committed.iter().copied().collect();
    let rerun = retained
        .as_ref()
        .is_some_and(|digests| approval_over(digests) == approval);
    if approval != approval_digest(records) && !rerun {
        return Err(CoverageError::StaleApproval(approval));
    }
    Ok(committed)
}

/// Retains exactly the approved coverage records: the approval must equal
/// [`approval_digest`] of `records`, or the approval of the records already retained for these
/// analyses (an exact rerun). Checked before any write. Records already retained are never
/// rewritten; the rest are staged in the spool and committed in one `coverage_witness` batch.
pub fn retain_coverage(
    deployment: &mut ReferenceDeployment,
    records: &[&CoverageRecord],
    approval: ContentDigest,
    cx: &ReplayCx,
) -> Result<CoverageStatus, CoverageError> {
    let committed = check_approval(deployment, records, approval)?;
    if committed.iter().all(Option::is_some) {
        return Ok(CoverageStatus::AlreadyRetained);
    }
    let mut deltas = Vec::new();
    let mut children = Vec::new();
    let mut identity = CanonicalEncoder::new();
    identity.text(APPROVAL_DOMAIN);
    for (record, existing) in records.iter().zip(&committed) {
        if existing.is_some() {
            continue;
        }
        let bytes = record.to_bytes();
        let digest = deployment.stage_payload(&bytes)?;
        identity.digest(digest);
        deltas.push(EvidenceDelta {
            delta_id: format!("delta:coverage:{}", hex(record.identity())),
            family: FAMILY_COVERAGE_WITNESS.to_owned(),
            object_id: record.object_id()?,
            prior_generation: None,
            new_generation: 1,
            validity: record.analysed,
            plane: Plane::Authority,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        });
        children.push(digest);
        children.push(record.import_root);
    }
    let batch = BatchId::parse(format!(
        "batch:coverage:{}",
        hex(ContentDigest::sha256(&identity.finish()))
    ))?;
    deployment.append_batch(batch, deltas, children, cx)?;
    Ok(CoverageStatus::Retained)
}

/// Latest capture instant a record analysed (its analysed hull's latest bound).
#[must_use]
pub fn analysed_through(record: &CoverageRecord) -> TimestampNs {
    record.analysed.latest
}

#[cfg(test)]
mod tests;
