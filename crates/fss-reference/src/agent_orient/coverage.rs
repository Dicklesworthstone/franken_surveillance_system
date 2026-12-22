#![forbid(unsafe_code)]
//! Per-zone coverage of an orientation from retained `coverage_witness` records.
//!
//! Every (sensor, zone scope) named by a retained record, and every zone a published event names,
//! is assessed at the snapshot:
//!
//! * `stale`: no record of the zone's current pipeline generation (the generation of its most
//!   recently committed record) analysed the sensor's newest retained evidence, or the sensor's
//!   newest evidence could not be attributed within the read bound. Records of another pipeline
//!   generation are never reused and are named.
//! * `not_observable`: the freshest current record has no witness for the zone (unknown capture
//!   time, zone outside the frame, capture unreliable after a source gap, too short, ...), or the
//!   current witnesses leave a hole between the first witness and the freshest one that is not
//!   exactly a zone-entry frame whose event is published. A zone named only by an event has no
//!   coverage at all.
//! * `covered`: the current witnesses form one contiguous window (overlapping bounds, or holes
//!   that are exactly zone-entry frames of published events) ending with the freshest record.
//!
//! The declared window of a covered zone is the witnesses' certain hull; everything outside it
//! (warm-up, confirmation latency, earlier gaps) is named, never folded in. Completeness is
//! complete only when every assessed zone is covered.
//!
//! A ground zone with geometric visibility (fss-2h5zq.53) carries it into the assessment: an
//! `occluded` or `outside_frustum` zone is not observable with that reason and its sample counts,
//! and a covered zone whose occlusion was never tested is declared frustum-only
//! (`occlusion_unknown`) in its domain, its cell statement and its named gaps. Tolerant-decode
//! gaps are named `decode_refused` with their error id; a witness never spans one.
//!
//! A zone assessed through a calibrated pose names the pose's source from its most recent record
//! (fss-x8j0v follow-up): the owner `--pose` argument, or the site calibration digest with the
//! camera generation and whether its currency was owner-asserted (never observed); a posed record
//! that predates provenance binding is named as unrecorded.
//!
//! A verified calibration withdrawal at the requested committed prefix removes every witness
//! using the withdrawn camera, sensor, calibration and generation. The original record stays
//! readable as history; a later replacement generation cannot reactivate its old witnesses.
//!
//! A zone whose most recent record binds its pose uncertainty (fss-x8j0v covariance propagation)
//! also names it: `uncertainty_not_provided` for an owner `--pose`, or its robustness under the
//! sigma-point perturbations of the calibration pose covariance. A zone observable only under the
//! nominal pose (`pose_sensitive`) carries no witness, so it is `not_observable` here with a named
//! `pose_sensitive` gap, never covered, and no silence rests on it.
//!
//! Every retained record is produced by analysing a file import's retained bytes, so every
//! coverage claim an orientation makes (a covered zone, a complete site) carries the
//! [`RECORDED_COVERAGE_PROVENANCE`] marker in its statement (fss-dt3qf): it certifies what the
//! retained pipeline observed over the recorded capture interval, not live source continuity.
//! A retained source coverage record of live or virtual sources (fss-tch7u,
//! [`crate::ingest::source_coverage`]) contributes one zone per authorized failure domain
//! (`source-domain:<domain>`) from the most recently committed record naming it: `covered` over the
//! record's interval only when the shared stored-witness rule accepts it at the snapshot,
//! `stale` against the witness basis when a coverage-relevant commit or epoch change followed the
//! basis, and `not_observable` otherwise (a domain that did not deliver continuously, a gapped or
//! partial witness, or any other refusal, named).
//!
//! Independently retained visual-health findings withhold only witnesses over the exact same
//! import, custody root, sensor and historical privacy binding. The whole finite diagnostic
//! scan range is conservative: threshold latency and decoder reordering prevent its compact
//! header from identifying every suspect predecessor. This is not a physical outage interval.
//! Unaffected independent witnesses still participate in the interval union; no-findings never
//! cancels an older finding. Historical-prefix reads see only diagnostics committed by that prefix.
/// Provenance every orientation coverage claim states (fss-dt3qf owner decision): retained
/// coverage is certified over a recorded file's capture interval and says nothing about live
/// continuity of the source.
pub const RECORDED_COVERAGE_PROVENANCE: &str = "recorded file source; no live continuity";
/// Provenance of a zone certified by a retained source coverage record of live or virtual
/// sources (fss-tch7u): the shared stored-witness rule accepted the record at the snapshot.
pub const SOURCE_COVERAGE_PROVENANCE: &str =
    "retained live/virtual source delivery record; stored-witness rule verified";

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{CaptureInterval, ContentDigest, ContractError, LedgerAnchor, TimestampNs};

use crate::ingest::calibration_adoption::RetainedAdoption;
use crate::ingest::ground_visibility::PoseRobustness;
use crate::ingest::ground_visibility::{CameraModel, ZoneVisibility};
use crate::ingest::recorded_coverage::{
    CoverageRecord, PoseProvenance, PoseUncertainty, UncoveredReason, ZoneCoverage, ZoneWitness,
};
use crate::ingest::source_coverage::{
    RetainedAbsence, RetainedCoverageRefusal, SourceCoverageRecord,
};

mod health;
pub use health::CoverageHealthConflict;
pub(super) use health::privacy_at_basis;
pub(crate) use health::{HealthWithdrawals, WitnessSelection};

/// Sensor-capsule payloads read to attribute the newest evidence of each covered sensor; more is
/// reported as unattributed (every zone stale), never skipped.
pub const MAX_COVERAGE_CAPSULE_READS: usize = 4096;

/// Most recent excluded health interval in this retained sensor and zone lineage.
/// Successive records can describe one hold. Never sum their durations or infer
/// an outage between separate holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeHealthExclusion {
    /// Number of affected revisions, including overlapping and superseded ones.
    pub record_count: u64,
    /// Bounds of the last excluded revision, including any recovery warm-up.
    pub window: CaptureInterval,
    /// Exact retained coverage payload of that revision.
    pub payload_digest: ContentDigest,
    /// Position of the excluded revision within the requested prefix.
    pub committed_sequence: u64,
    /// Prior conflict establishing the meaning of a legacy release advisory.
    pub prior_hold: Option<ContentDigest>,
}

/// Last committed daemon transport and health sample for a sensor/zone.
/// This cannot certify the absence of an event, even for a covered sample.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeCoverage {
    /// Exact historical status, active gaps, conflicts and window.
    pub record: fss_projection_store::CoverageWitnessPayload,
    /// Digest verified by the native reader.
    pub payload_digest: ContentDigest,
    /// Position of this sample within the requested prefix.
    pub committed_sequence: u64,
    /// Historical exclusion survives recovery. It grants no negative-read authority.
    pub last_health_exclusion: Option<NativeHealthExclusion>,
}

impl NativeCoverage {
    pub(super) fn advance(
        prior: Option<Self>,
        record: fss_projection_store::CoverageWitnessPayload,
        payload_digest: ContentDigest,
        committed_sequence: u64,
        witnessed: bool,
    ) -> Self {
        let prior_hold = prior.as_ref().and_then(|sample| {
            crate::retained_source::native::extends_health_hold(&sample.record, &record, witnessed)
                .then_some(sample.payload_digest)
        });
        let mut last_health_exclusion = prior.and_then(|sample| sample.last_health_exclusion);
        if record.health_conflicts > 0 || prior_hold.is_some() {
            last_health_exclusion = Some(NativeHealthExclusion {
                record_count: last_health_exclusion.map_or(1, |previous| previous.record_count + 1),
                window: record.window,
                payload_digest,
                committed_sequence,
                prior_hold,
            });
        }
        Self {
            record,
            payload_digest,
            committed_sequence,
            last_health_exclusion,
        }
    }

    /// Do not interpolate arbitrary archived zone text into agent instructions.
    #[must_use]
    pub fn zone_label(&self) -> String {
        if fss_core::validate_id(&self.record.zone_id).is_ok() {
            self.record.zone_id.clone()
        } else {
            ContentDigest::sha256(self.record.zone_id.as_bytes()).to_text()
        }
    }
}

/// One committed coverage record read back from the spool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetainedCoverage {
    /// Decoded, validated record.
    pub record: CoverageRecord,
    /// Committed payload digest.
    pub payload_digest: ContentDigest,
    /// Commit sequence that retained it.
    pub committed_sequence: u64,
    /// Sensor's privacy policy at the record's exact analysis anchor, reconstructed from the
    /// committed policy history. `None` is the explicit no-policy generation, never the latest
    /// policy at orientation time. This is read metadata, not a new durable coverage format.
    pub privacy_policy_digest: Option<ContentDigest>,
    /// Exact ledger generation of that historical policy. Reissuing identical mask geometry
    /// after another policy does not make the generations interchangeable.
    pub privacy_generation: Option<u64>,
    /// Verified owner withdrawal of this record's exact calibration basis at the requested
    /// committed prefix. Historical record bytes and provenance remain unchanged.
    pub calibration_invalidation: Option<ContentDigest>,
    /// This legacy interval lacks a movie timing or confirmation check, or has uncertain origin.
    pub movie_timing_unverified: bool,
}

impl RetainedCoverage {
    /// Whether a positive witness from this record can enter a decision-bearing projection.
    #[must_use]
    pub const fn supports_coverage_decisions(&self) -> bool {
        self.calibration_invalidation.is_none() && !self.movie_timing_unverified
    }
}

/// Bound legacy records to authenticated file metadata at their analysis basis. Cache only
/// the classification. Source packets, movie sample tables and original file bytes stay sealed.
#[derive(Default)]
pub(super) struct LegacyImportTiming<'a> {
    completions: BTreeMap<&'a str, &'a fss_core::EvidenceDeltaBatch>,
    movies: BTreeMap<ContentDigest, bool>,
}

impl<'a> LegacyImportTiming<'a> {
    pub(super) fn index(&mut self, batch: &'a fss_core::EvidenceDeltaBatch) {
        self.completions.insert(batch.batch_id.as_str(), batch);
    }

    pub(super) fn unverified(
        &mut self,
        record: &CoverageRecord,
        deletions: &crate::deletion::DeletionIndex,
        mut read_metadata: impl FnMut(ContentDigest) -> Result<Vec<u8>, super::DeploymentReadError>,
    ) -> Result<bool, super::DeploymentReadError> {
        use crate::ingest::retained::{
            MAX_RETAINED_PAYLOAD_BYTES, RetainedReadLimits, completion_digests,
        };
        if record.legacy_movie_confirmation_unproven() {
            return Ok(true);
        }
        if record.presentation_timing_checked
            || record.zones.iter().all(|zone| zone.witnesses.is_empty())
        {
            return Ok(false);
        }
        let identity = record.import_identity.to_text();
        let Some(hex) = identity.strip_prefix("sha256:") else {
            return Ok(true);
        };
        let id = format!("batch:file-import:{hex}:manifest");
        let Some(batch) = self.completions.get(id.as_str()) else {
            return Ok(true);
        };
        if batch.new_anchor.commit_sequence > record.basis.commit_sequence
            || deletions.import(record.import_identity).is_some()
        {
            return Ok(true);
        }
        let (root, metadata) = completion_digests(batch, hex)
            .map_err(|e| super::corrupt(format!("coverage import {identity} completion: {e}")))?;
        if root != record.import_root
            || deletions.object(root).is_some()
            || deletions.object(metadata).is_some()
        {
            return Ok(true);
        }
        if let Some(movie) = self.movies.get(&metadata) {
            return Ok(*movie);
        }
        let manifest = crate::ingest::FileImportManifest::decode_metadata(
            &read_metadata(metadata)?,
            metadata,
            RetainedReadLimits {
                max_source_bytes: u64::MAX,
                max_chunk_bytes: MAX_RETAINED_PAYLOAD_BYTES,
                max_segment_bytes: MAX_RETAINED_PAYLOAD_BYTES,
            },
        )
        .map_err(|e| super::corrupt(format!("coverage import {identity} metadata: {e}")))?;
        // Only the admitted elementary streams and JPEG have no movie presentation clock.
        let requires_check = !matches!(manifest.format.as_str(), "annexb" | "hevc" | "mjpeg");
        self.movies.insert(metadata, requires_check);
        Ok(requires_check)
    }
}

/// Index every withdrawn historical generation, including ones followed by a new adoption.
/// Matching the full basis also withdraws earlier owner-asserted coverage of that same basis.
pub(super) struct InvalidatedCalibrations(
    BTreeMap<(u64, u64, u64, ContentDigest, String), ContentDigest>,
);

impl InvalidatedCalibrations {
    pub(super) fn from_adoptions(adoptions: BTreeMap<u64, Vec<RetainedAdoption>>) -> Self {
        let mut invalidated = BTreeMap::new();
        for adoption in adoptions.into_values().flatten() {
            if let Some(invalidation) = adoption.invalidation {
                let receipt = adoption.receipt;
                invalidated.insert(
                    (
                        receipt.camera_handle,
                        receipt.intrinsics_generation,
                        receipt.extrinsics_generation,
                        receipt.calibration_digest,
                        receipt.sensor_id.as_str().to_owned(),
                    ),
                    invalidation.digest,
                );
            }
        }
        Self(invalidated)
    }

    pub(super) fn for_record(&self, record: &CoverageRecord) -> Option<ContentDigest> {
        let PoseProvenance::SiteCalibration {
            calibration_digest,
            camera_handle,
            intrinsics_generation,
            extrinsics_generation,
            ..
        } = record.pose_provenance?
        else {
            return None;
        };
        self.0
            .get(&(
                camera_handle,
                intrinsics_generation,
                extrinsics_generation,
                calibration_digest,
                record.sensor_id.clone(),
            ))
            .copied()
    }
}

/// One committed source coverage record read back from the spool, with its verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetainedSourceCoverage {
    /// Decoded, validated record.
    pub record: SourceCoverageRecord,
    /// Committed payload digest.
    pub payload_digest: ContentDigest,
    /// Commit sequence that retained it.
    pub committed_sequence: u64,
    /// The stored-witness rule at the snapshot (with the rejected event citing it, if any).
    pub verdict: Result<RetainedAbsence, RetainedCoverageRefusal>,
}

/// Coverage state of one zone at the snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZoneCoverageState {
    /// One contiguous window of current witnesses through the newest analysed evidence.
    Covered,
    /// No usable witness, or a hole in the window.
    NotObservable,
    /// Newer evidence than any current record analysed, or only another pipeline generation.
    Stale,
}

impl ZoneCoverageState {
    /// Stable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Covered => "covered",
            Self::NotObservable => "not_observable",
            Self::Stale => "stale",
        }
    }
}

/// Assessment of one zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneAssessment {
    /// Sensor, or `None` for a zone named only by a published event.
    pub sensor_id: Option<String>,
    /// Zone scope, including a distinct `daemon-zone:<digest>` for historical transport.
    pub scope: String,
    /// Historical daemon sample digest, kept separate from negative-read witnesses.
    pub native_sample: Option<ContentDigest>,
    /// Last withheld health revision for this exact native lineage.
    pub native_exclusion: Option<NativeHealthExclusion>,
    /// Zone identifier.
    pub zone_id: String,
    /// State.
    pub state: ZoneCoverageState,
    /// Certain covered window (covered zones only).
    pub window: Option<CaptureInterval>,
    /// Current pipeline generation.
    pub pipeline_generation: Option<ContentDigest>,
    /// Witness digests the window rests on (covered zones only), in window order.
    pub witnesses: Vec<ContentDigest>,
    /// Source-exact witnesses withheld by independently retained heuristic diagnostics.
    /// Remaining independent witnesses can still establish the declared coverage window.
    pub health_conflicts: Vec<CoverageHealthConflict>,
    /// Verified calibration-withdrawal receipts excluding witnesses from this zone.
    pub calibration_invalidations: Vec<ContentDigest>,
    /// Basis anchor of the zone's most recent record (the stale basis).
    pub basis: Option<LedgerAnchor>,
    /// Named gaps and exclusions.
    pub gaps: Vec<String>,
    /// Geometric visibility of a ground zone in its most recent record, when geometry was used.
    pub visibility: Option<ZoneVisibility>,
    /// Pose source bound by the zone's most recent record (version 4 records only).
    pub pose_provenance: Option<PoseProvenance>,
    /// Pose-uncertainty status bound by the zone's most recent record (version 5 only).
    pub pose_uncertainty: Option<PoseUncertainty>,
    /// The zone's robustness under the sigma-point pose perturbations in that record.
    pub pose_robustness: Option<PoseRobustness>,
}

impl ZoneAssessment {
    /// Stable claim identity of the zone's coverage cell.
    #[must_use]
    pub fn claim_id(&self) -> String {
        let sensor = self.sensor_id.as_deref().map_or_else(
            || "unattributed".to_owned(),
            |sensor| {
                ContentDigest::sha256(sensor.as_bytes())
                    .to_text()
                    .split_once(':')
                    .map_or_else(String::new, |(_, hex)| hex.chars().take(16).collect())
            },
        );
        format!("claim:coverage:{sensor}:{}", self.scope)
    }

    /// Whether a covered claim over this zone is frustum-only (occlusion never tested).
    #[must_use]
    pub fn frustum_only(&self) -> bool {
        self.visibility
            .as_ref()
            .is_some_and(ZoneVisibility::frustum_only)
    }

    /// Clause naming where the zone's pinhole pose came from, when a pose was used: the bound
    /// provenance, or `unrecorded` for a posed record that predates provenance binding.
    #[must_use]
    pub fn pose_clause(&self) -> Option<String> {
        match (&self.pose_provenance, &self.visibility) {
            (Some(provenance), _) => Some(format!(
                " {}: {}.{}",
                if self.state != ZoneCoverageState::Covered
                    && !self.calibration_invalidations.is_empty()
                {
                    "Historical pose source (withdrawn calibration)"
                } else {
                    "Pose source"
                },
                provenance.summary(),
                match (&self.pose_uncertainty, &self.pose_robustness) {
                    (Some(PoseUncertainty::NotProvided), _) => {
                        " Pose uncertainty_not_provided.".to_owned()
                    }
                    (
                        Some(
                            PoseUncertainty::SigmaPoints { .. }
                            | PoseUncertainty::SigmaPointsGuarded { .. },
                        ),
                        Some(robustness),
                    ) => format!(
                        " Pose {} {}/{}.",
                        robustness.state(),
                        robustness.agreeing(),
                        robustness.perturbations
                    ),
                    _ => String::new(),
                }
            )),
            (None, Some(visibility)) if visibility.camera_model == CameraModel::CalibratedPose => {
                Some(
                    " Pose source: unrecorded (the record predates pose-provenance binding)."
                        .to_owned(),
                )
            }
            _ => None,
        }
    }

    /// Human label `sensor scope`.
    #[must_use]
    pub fn label(&self) -> String {
        match &self.sensor_id {
            Some(sensor) => format!("{sensor} {}", self.scope),
            None => self.scope.clone(),
        }
    }

    /// Provenance stated by this zone's coverage claim: source coverage records of live or
    /// virtual sources, or analysis of a recorded file import.
    #[must_use]
    pub fn provenance(&self) -> &'static str {
        if self.scope.starts_with("daemon-zone:") {
            "historical daemon sample, no current observation or physical absence proof"
        } else if self.scope.starts_with("source-domain:") {
            SOURCE_COVERAGE_PROVENANCE
        } else {
            RECORDED_COVERAGE_PROVENANCE
        }
    }
}

/// Coverage of every objective zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverageAssessment {
    /// Zones in (sensor, scope) order; event-only zones last.
    pub zones: Vec<ZoneAssessment>,
    /// Retained records read.
    pub record_count: usize,
}

impl CoverageAssessment {
    /// Whether every assessed zone is covered (and at least one exists).
    #[must_use]
    pub fn complete(&self) -> bool {
        !self.zones.is_empty()
            && self
                .zones
                .iter()
                .all(|zone| zone.state == ZoneCoverageState::Covered)
    }

    /// Every witness digest the covered windows rest on.
    #[must_use]
    pub fn witness_digests(&self) -> Vec<ContentDigest> {
        let set: BTreeSet<ContentDigest> = self
            .zones
            .iter()
            .flat_map(|zone| zone.witnesses.iter().copied())
            .collect();
        set.into_iter().collect()
    }

    /// Exact historical diagnostic roots that prevent the currently requested absence claim.
    /// A separate independent witness can preserve coverage without inheriting this conflict.
    #[must_use]
    pub fn health_contradictions(&self) -> Vec<ContentDigest> {
        self.zones
            .iter()
            .filter(|zone| zone.state != ZoneCoverageState::Covered)
            .flat_map(|zone| {
                zone.health_conflicts
                    .iter()
                    .map(|conflict| conflict.diagnostic)
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Calibration withdrawals that prevent a requested negative claim. A covered zone can
    /// still rest on independently valid replacement-generation witnesses.
    #[must_use]
    pub fn calibration_contradictions(&self) -> Vec<ContentDigest> {
        self.zones
            .iter()
            .filter(|zone| zone.state != ZoneCoverageState::Covered)
            .flat_map(|zone| zone.calibration_invalidations.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Declared domains of the covered zones (`sensor scope [a, b] ns`).
    #[must_use]
    pub fn declared_domains(&self) -> Vec<String> {
        self.zones
            .iter()
            .filter_map(|zone| {
                zone.window.map(|window| {
                    format!(
                        "{} [{}, {}] ns{}",
                        zone.label(),
                        window.earliest.0,
                        window.latest.0,
                        if zone.frustum_only() {
                            " (frustum-only: occlusion_unknown)"
                        } else {
                            ""
                        }
                    )
                })
            })
            .collect()
    }

    /// Every named gap.
    #[must_use]
    pub fn gaps(&self) -> Vec<String> {
        self.zones
            .iter()
            .flat_map(|zone| zone.gaps.iter().cloned())
            .collect()
    }
}

fn short(digest: ContentDigest) -> String {
    let text = digest.to_text();
    text.split_once(':')
        .map_or(text.clone(), |(_, hex)| hex.chars().take(16).collect())
}

/// One named gap per uncovered interval of `zone` in `record`.
fn describe(
    label: &str,
    record: &CoverageRecord,
    zone: &ZoneCoverage,
    published: &BTreeSet<String>,
) -> Vec<String> {
    zone.uncovered
        .iter()
        .map(|gap| {
            let capture = gap.capture.map_or_else(
                || "capture unbounded".to_owned(),
                |capture| format!("[{}, {}] ns", capture.earliest.0, capture.latest.0),
            );
            let reason = match &gap.reason {
                UncoveredReason::ZoneEntry {
                    candidate,
                    event_id,
                } => match event_id {
                    Some(event) if published.contains(event) => {
                        format!(
                            "zone_entry of {} (event {event} published)",
                            short(*candidate)
                        )
                    }
                    Some(event) => format!(
                        "zone_entry of {} (event {event} not published)",
                        short(*candidate)
                    ),
                    None => format!("zone_entry of {} (no event)", short(*candidate)),
                },
                UncoveredReason::DecodeRefused { error_id } => format!("decode_refused {error_id}"),
                UncoveredReason::PoseSensitive => match &zone.pose_robustness {
                    Some(robustness) => robustness.summary(),
                    None => gap.reason.as_str().to_owned(),
                },
                UncoveredReason::Occluded
                | UncoveredReason::OutsideFrustum
                | UncoveredReason::PrivacyMasked => match &zone.visibility {
                    Some(visibility) => {
                        format!("{}: {}", gap.reason.as_str(), visibility.summary())
                    }
                    None => gap.reason.as_str().to_owned(),
                },
                other => other.as_str().to_owned(),
            };
            format!(
                "{label}, import {}, segments {}..{} {capture}: not covered ({reason}).",
                short(record.import_identity),
                gap.first_segment,
                gap.last_segment
            )
        })
        .collect()
}

/// Whether every segment strictly between `before` and `after` of one record's zone is a
/// zone-entry frame whose event is published (the hole is an observed, published event).
fn accounted_hole(
    zone: &ZoneCoverage,
    before: &ZoneWitness,
    after: &ZoneWitness,
    published: &BTreeSet<String>,
) -> bool {
    let first = before.last_segment + 1;
    let last = match after.first_segment.checked_sub(1) {
        Some(last) if last >= first => last,
        _ => return false,
    };
    (first..=last).all(|segment| {
        zone.uncovered.iter().any(|gap| {
            gap.first_segment <= segment
                && segment <= gap.last_segment
                && matches!(
                    &gap.reason,
                    UncoveredReason::ZoneEntry { event_id: Some(event), .. }
                        if published.contains(event)
                )
        })
    })
}

/// Assesses every objective zone; `None` when no coverage record is retained.
pub(super) fn assess(
    records: &[RetainedCoverage],
    source_records: &[RetainedSourceCoverage],
    newest_evidence: &BTreeMap<String, TimestampNs>,
    evidence_unattributed: bool,
    event_zones: &BTreeSet<String>,
    published: &BTreeSet<String>,
    historical_health: &[super::RetainedHistoricalHealth],
) -> Result<Option<CoverageAssessment>, ContractError> {
    if records.is_empty() && source_records.is_empty() {
        return Ok(None);
    }
    let mut health = health::HealthGuard::new(historical_health)?;
    // (sensor, scope) -> indices of records naming it, in commit order.
    let mut scopes: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (index, retained) in records.iter().enumerate() {
        for zone in &retained.record.zones {
            scopes
                .entry((retained.record.sensor_id.clone(), zone.scope.clone()))
                .or_default()
                .push(index);
        }
    }
    let zone_of = |index: usize, scope: &str| -> Option<&ZoneCoverage> {
        records
            .get(index)?
            .record
            .zones
            .iter()
            .find(|zone| zone.scope == scope)
    };
    let mut zones = Vec::new();
    for ((sensor, scope), mut indices) in scopes {
        indices.sort_by_key(|index| (records[*index].committed_sequence, *index));
        let Some(latest) = indices.last().copied() else {
            continue;
        };
        let Some(latest_zone) = zone_of(latest, &scope) else {
            continue;
        };
        let generation = latest_zone.pipeline_generation;
        let zone_id = latest_zone.zone_id.clone();
        let label = format!("{sensor} {scope}");
        let mut gaps = Vec::new();
        let current: Vec<usize> = indices
            .iter()
            .copied()
            .filter(|index| {
                zone_of(*index, &scope).is_some_and(|zone| zone.pipeline_generation == generation)
            })
            .collect();
        let other = indices.len() - current.len();
        if other > 0 {
            gaps.push(format!(
                "{label}: {other} retained record(s) of another pipeline generation are stale \
                 and not reused (current generation {generation})."
            ));
        }
        let mut calibration_invalidations = BTreeSet::new();
        for index in &current {
            if records[*index].movie_timing_unverified {
                gaps.push(format!("{label}: coverage record {} lacks verified movie presentation timing or confirmation across a cut. Reanalyse the retained source before using this interval.", records[*index].payload_digest));
            }
            if let Some(invalidation) = records[*index].calibration_invalidation {
                calibration_invalidations.insert(invalidation);
                gaps.push(format!(
                    "{label}: coverage record {} is withheld by calibration invalidation \
                     {invalidation}; its historical camera calibration cannot support coverage \
                     or absence at this committed prefix. Reanalyse with an adopted replacement \
                     generation.",
                    records[*index].payload_digest,
                ));
            }
        }
        let basis = Some(records[latest].record.basis.clone());
        let newest = newest_evidence.get(&sensor).copied();
        let fresh: Vec<usize> = current
            .iter()
            .copied()
            .filter(|index| {
                records[*index].supports_coverage_decisions()
                    && !evidence_unattributed
                    && newest.is_none_or(|newest| records[*index].record.analysed.latest >= newest)
            })
            .collect();
        let mut assessment = ZoneAssessment {
            sensor_id: Some(sensor.clone()),
            scope: scope.clone(),
            native_sample: None,
            native_exclusion: None,
            zone_id,
            state: ZoneCoverageState::Stale,
            window: None,
            pipeline_generation: Some(generation),
            witnesses: Vec::new(),
            health_conflicts: Vec::new(),
            calibration_invalidations: calibration_invalidations.into_iter().collect(),
            basis,
            gaps,
            visibility: latest_zone.visibility.clone(),
            pose_provenance: records[latest].record.pose_provenance,
            pose_uncertainty: records[latest].record.pose_uncertainty,
            pose_robustness: latest_zone.pose_robustness,
        };
        let Some(freshest) = fresh.last().copied() else {
            let analysed = current
                .iter()
                .filter(|index| records[**index].supports_coverage_decisions())
                .map(|index| records[*index].record.analysed.latest.0)
                .max()
                .unwrap_or_default();
            assessment.gaps.push(if current
                .iter()
                .all(|index| records[*index].calibration_invalidation.is_some())
            {
                format!(
                    "{label}: stale: every retained coverage record of this pipeline generation \
                     uses an invalidated calibration."
                )
            } else if current.iter().all(|index| !records[*index].supports_coverage_decisions()) {
                assessment.state = ZoneCoverageState::NotObservable;
                format!("{label}: not observable: no eligible witness establishes this interval.")
            } else if evidence_unattributed {
                format!(
                    "{label}: stale: newer retained evidence could not be attributed to sensors \
                     within {MAX_COVERAGE_CAPSULE_READS} capsule reads."
                )
            } else {
                format!(
                    "{label}: stale: retained evidence captured through {} ns is newer than any \
                     current coverage analysis (analysed through {analysed} ns).",
                    newest.map_or(0, |newest| newest.0)
                )
            });
            zones.push(assessment);
            continue;
        };
        for index in &current {
            if let Some(zone) = zone_of(*index, &scope) {
                assessment
                    .gaps
                    .extend(describe(&label, &records[*index].record, zone, published));
            }
        }
        let freshest_zone = zone_of(freshest, &scope);
        if !records[latest].supports_coverage_decisions() {
            assessment.basis = Some(records[freshest].record.basis.clone());
            // When an independent valid record preserves this window, describe that record's
            // geometry, never the withdrawn record's formerly current pose.
            assessment.pose_provenance = records[freshest].record.pose_provenance;
            assessment.pose_uncertainty = records[freshest].record.pose_uncertainty;
            assessment.visibility = freshest_zone.and_then(|zone| zone.visibility.clone());
            assessment.pose_robustness = freshest_zone.and_then(|zone| zone.pose_robustness);
        }
        let Some(last_witness) = freshest_zone.and_then(|zone| zone.witnesses.last()) else {
            assessment.state = ZoneCoverageState::NotObservable;
            assessment.gaps.push(format!(
                "{label}: not observable: the freshest coverage analysis (import {}) retains no \
                 witness for this zone.",
                short(records[freshest].record.import_identity)
            ));
            zones.push(assessment);
            continue;
        };
        // Every current witness, ordered by its certain window.
        let mut witnesses: Vec<(usize, &ZoneCoverage, &ZoneWitness)> = Vec::new();
        for index in &current {
            if !records[*index].supports_coverage_decisions() {
                continue;
            }
            if let Some(zone) = zone_of(*index, &scope) {
                for witness in &zone.witnesses {
                    let conflicts = health.conflicts(&records[*index], witness)?;
                    if conflicts.is_empty() {
                        witnesses.push((*index, zone, witness));
                    } else {
                        for conflict in &conflicts {
                            assessment.gaps.push(conflict.describe(&label));
                        }
                        assessment.health_conflicts.extend(conflicts);
                    }
                }
            }
        }
        witnesses.sort_by_key(|(index, _, witness)| {
            (
                witness.covered.earliest,
                witness.covered.latest,
                records[*index].committed_sequence,
                witness.first_segment,
            )
        });
        let mut windows: Vec<(CaptureInterval, Vec<ContentDigest>)> = Vec::new();
        let mut previous: Option<(usize, &ZoneCoverage, &ZoneWitness)> = None;
        for (index, zone, witness) in witnesses {
            let digest = witness.witness.witness_digest();
            let joins = match (windows.last(), previous) {
                (Some((window, _)), Some((before_index, before_zone, before))) => {
                    witness.covered.earliest <= window.latest
                        || (before_index == index
                            && accounted_hole(before_zone, before, witness, published))
                }
                _ => false,
            };
            match windows.last_mut() {
                Some((window, digests)) if joins => {
                    window.latest = window.latest.max(witness.covered.latest);
                    digests.push(digest);
                }
                _ => windows.push((witness.covered, vec![digest])),
            }
            previous = Some((index, zone, witness));
        }
        let ends_fresh = windows
            .last()
            .is_some_and(|(window, _)| window.latest >= last_witness.covered.latest);
        if windows.len() == 1 && ends_fresh {
            if let Some((window, digests)) = windows.pop() {
                assessment.state = ZoneCoverageState::Covered;
                assessment.window = Some(window);
                assessment.witnesses = digests;
                if let Some(visibility) = assessment
                    .visibility
                    .as_ref()
                    .filter(|visibility| visibility.frustum_only())
                {
                    assessment.gaps.push(format!(
                        "{label}: covered frustum-only: occlusion_unknown ({}); an occluder in \
                         view could hide an entry.",
                        visibility.summary()
                    ));
                }
            }
        } else {
            assessment.state = ZoneCoverageState::NotObservable;
            for pair in windows.windows(2) {
                assessment.gaps.push(format!(
                    "{label}: not observable between {} ns and {} ns: no current witness covers \
                     the interval.",
                    pair[0].0.latest.0, pair[1].0.earliest.0
                ));
            }
        }
        zones.push(assessment);
    }
    zones.extend(assess_source_domains(source_records));
    let covered_ids: BTreeSet<String> = zones.iter().map(|zone| zone.zone_id.clone()).collect();
    for zone_id in event_zones.difference(&covered_ids) {
        zones.push(ZoneAssessment {
            sensor_id: None,
            scope: format!("event-zone:{zone_id}"),
            native_sample: None,
            native_exclusion: None,
            zone_id: zone_id.clone(),
            state: ZoneCoverageState::NotObservable,
            window: None,
            pipeline_generation: None,
            witnesses: Vec::new(),
            health_conflicts: Vec::new(),
            calibration_invalidations: Vec::new(),
            basis: None,
            gaps: vec![format!(
                "event-zone:{zone_id}: not observable: a published event names this zone but no \
                 coverage record covers it."
            )],
            visibility: None,
            pose_provenance: None,
            pose_uncertainty: None,
            pose_robustness: None,
        });
    }
    Ok(Some(CoverageAssessment {
        zones,
        record_count: records.len() + source_records.len(),
    }))
}

/// One zone per authorized failure domain of the retained source records, each from the most
/// recently committed record naming it.
fn assess_source_domains(source_records: &[RetainedSourceCoverage]) -> Vec<ZoneAssessment> {
    let mut latest: BTreeMap<&str, &RetainedSourceCoverage> = BTreeMap::new();
    for retained in source_records {
        for domain in &retained.record.witness.authorized_domain {
            let entry = latest.entry(domain.as_str()).or_insert(retained);
            if retained.committed_sequence >= entry.committed_sequence {
                *entry = retained;
            }
        }
    }
    latest
        .into_iter()
        .map(|(domain, retained)| {
            let witness = &retained.record.witness;
            let scope = format!("source-domain:{domain}");
            let label = format!(
                "{scope} (record {}, commit {})",
                short(retained.payload_digest),
                retained.committed_sequence
            );
            let interval = retained.record.interval;
            let mut assessment = ZoneAssessment {
                sensor_id: None,
                scope,
                native_sample: None,
                native_exclusion: None,
                zone_id: domain.to_owned(),
                state: ZoneCoverageState::NotObservable,
                window: None,
                pipeline_generation: None,
                witnesses: Vec::new(),
                health_conflicts: Vec::new(),
                calibration_invalidations: Vec::new(),
                basis: Some(witness.anchor.clone()),
                gaps: Vec::new(),
                visibility: None,
                pose_provenance: None,
                pose_uncertainty: None,
                pose_robustness: None,
            };
            match &retained.verdict {
                Ok(_) => {
                    assessment.state = ZoneCoverageState::Covered;
                    assessment.window = Some(interval);
                    assessment.witnesses = vec![witness.witness_digest()];
                }
                Err(refusal) if !witness.observed_domain.contains(domain) => {
                    assessment.gaps.push(format!(
                        "{label}: not observable over [{}, {}] ns: the domain did not deliver \
                         continuously ({refusal}).",
                        interval.earliest.0, interval.latest.0
                    ));
                }
                Err(refusal) if refusal.invalidated() => {
                    assessment.state = ZoneCoverageState::Stale;
                    assessment.gaps.push(format!(
                        "{label}: stale: {refusal}; the witness no longer certifies the current \
                         anchor."
                    ));
                }
                Err(refusal) => {
                    assessment
                        .gaps
                        .push(format!("{label}: not observable: {refusal}."));
                }
            }
            assessment
        })
        .collect()
}
