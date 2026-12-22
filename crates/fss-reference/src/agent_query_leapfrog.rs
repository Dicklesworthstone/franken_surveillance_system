#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Conjunctive multi-camera query routing via pure-Rust Leapfrog Triejoin (`ALG-LEAPFROG-001`, `RC-100`).
//!
//! Routes cross-camera spatio-temporal conjunctive queries over one anchor-pinned
//! [`DeploymentSnapshot`] through [`MultiCameraJoinView`] with an explicit toggle between
//! worst-case optimal Leapfrog Triejoin and the independent canonical sort-merge reference oracle.
//! Preserves exact [`CoverageGapWitness`] anti-laundering semantics and emits a registered
//! [`GraphAlgorithmWitness`] pinned to the snapshot's [`fss_core::LedgerAnchor`].

use std::collections::BTreeMap;

use fss_core::{ContentDigest, ContractError, GraphAlgorithmWitness};
use fss_graph_algorithms::graph::GraphError;
use fss_graph_algorithms::leapfrog_join::{
    AgmTransparencyCard, CoverageGapRecord, CoverageGapWitness, LeapfrogBudget, LeapfrogJoinWitness,
};
use fss_projection_store::ProjectionAnchor;
use fss_projection_store::leapfrog_view::{
    DEFAULT_TIME_BUCKET_NS, DecodedMultiCameraTuple, MultiCameraJoinMode, MultiCameraJoinView,
    MultiCameraObservation,
};

use crate::agent_orient::DeploymentSnapshot;

/// Stable projection identity carried by [`GraphAlgorithmWitness`] for multi-camera Leapfrog queries.
pub const MULTI_CAMERA_PROJECTION_ID: &str = "proj:multi-camera-spatio-temporal-leapfrog:v1";

/// Request for a bounded conjunctive multi-camera association query over a verified snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConjunctiveMultiCameraQuery {
    /// Optional allow-list of sensor IDs to intersect via Roaring Bitmap masks.
    pub sensors: Vec<String>,
    /// Optional allow-list of spatial zones to intersect via Roaring Bitmap masks.
    pub zones: Vec<String>,
    /// Optional inclusive `(from_ns, through_ns)` capture window quantized into `bucket_ns` buckets.
    pub time_window_ns: Option<(i128, i128)>,
    /// Time bucket width in nanoseconds (defaults to [`DEFAULT_TIME_BUCKET_NS`]).
    pub bucket_ns: i128,
    /// Optional sensor -> shared failure domain mapping (defaults to `"domain:unassigned"`).
    pub sensor_failure_domains: BTreeMap<String, String>,
    /// Optional additional cross-camera tracklet observations pinned to this query.
    pub extra_observations: Vec<MultiCameraObservation>,
    /// Execution engine selector (`LeapfrogWcoj` vs `CanonicalSortMergeOracle`).
    pub mode: MultiCameraJoinMode,
    /// Explicit resource caps and fallback policy.
    pub budget: LeapfrogBudget,
}

impl Default for ConjunctiveMultiCameraQuery {
    fn default() -> Self {
        Self {
            sensors: Vec::new(),
            zones: Vec::new(),
            time_window_ns: None,
            bucket_ns: DEFAULT_TIME_BUCKET_NS,
            sensor_failure_domains: BTreeMap::new(),
            extra_observations: Vec::new(),
            mode: MultiCameraJoinMode::LeapfrogWcoj,
            budget: LeapfrogBudget::default(),
        }
    }
}

/// Typed error from conjunctive multi-camera Leapfrog query execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConjunctiveQueryError {
    /// Graph/join execution failure (validation, budget exhaustion, cancellation, overflow).
    Graph(GraphError),
    /// Registered `GraphAlgorithmWitness` construction failed.
    Witness(ContractError),
}

impl std::fmt::Display for ConjunctiveQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Graph(err) => write!(f, "conjunctive leapfrog query failed: {err}"),
            Self::Witness(err) => write!(f, "conjunctive leapfrog witness failed: {err}"),
        }
    }
}

impl std::error::Error for ConjunctiveQueryError {}

impl From<GraphError> for ConjunctiveQueryError {
    fn from(err: GraphError) -> Self {
        Self::Graph(err)
    }
}

impl From<ContractError> for ConjunctiveQueryError {
    fn from(err: ContractError) -> Self {
        Self::Witness(err)
    }
}

/// Complete certified output of [`execute_conjunctive_multi_camera_query`].
#[derive(Clone, Debug, PartialEq)]
pub struct ConjunctiveQueryOutcome {
    /// Decoded canonical tuples in exact CGSE lexicographic order.
    pub tuples: Vec<DecodedMultiCameraTuple>,
    /// Detailed Leapfrog/AGM/Roaring witness.
    pub leapfrog_witness: LeapfrogJoinWitness,
    /// Registered [`GraphAlgorithmWitness`] pinned to `snapshot.anchor`.
    pub graph_witness: GraphAlgorithmWitness,
}

impl ConjunctiveQueryOutcome {
    /// Convenience accessor for the Galaxy-Brain AGM Transparency Card.
    #[must_use]
    pub fn transparency_card(&self) -> &AgmTransparencyCard {
        &self.leapfrog_witness.transparency_card
    }

    /// Convenience accessor for the epistemic coverage-gap anti-laundering witness.
    #[must_use]
    pub fn coverage_witness(&self) -> &CoverageGapWitness {
        &self.leapfrog_witness.coverage_witness
    }
}

/// Routes a conjunctive multi-camera query over `snapshot` through pure-Rust Leapfrog Triejoin
/// (or the independent canonical sort-merge oracle when toggled), preserving anchor pinning,
/// cooperative `Cx` cancellation, and coverage-gap honesty.
pub fn execute_conjunctive_multi_camera_query(
    snapshot: &DeploymentSnapshot,
    query: &ConjunctiveMultiCameraQuery,
    cancelled: &dyn Fn() -> bool,
) -> Result<ConjunctiveQueryOutcome, ConjunctiveQueryError> {
    if cancelled() {
        return Err(ConjunctiveQueryError::Graph(GraphError::Cancelled));
    }
    let bucket_ns = query.bucket_ns.max(1);
    let mut observations = query.extra_observations.clone();

    // Project committed retained events from the verified DeploymentSnapshot.
    for retained in &snapshot.events {
        let bucket =
            MultiCameraJoinView::quantize_time_bucket(retained.event.interval.earliest.0, bucket_ns);
        let tracklet_ids: Vec<String> = if retained.event.track_ids.is_empty() {
            vec![retained.event.event_id.as_str().to_owned()]
        } else {
            retained.event.track_ids.clone()
        };
        if retained.event.evidence.is_empty() {
            for tracklet_id in &tracklet_ids {
                for zone in &retained.event.zone_ids {
                    observations.push(MultiCameraObservation {
                        sensor_id: "sensor:unattributed".to_owned(),
                        time_bucket: bucket,
                        tracklet_id: tracklet_id.clone(),
                        spatial_zone: zone.clone(),
                        failure_domain: "domain:unassigned".to_owned(),
                        weight: 1,
                    });
                }
            }
        } else {
            for edge in &retained.event.evidence {
                let sensor_str = edge
                    .identity_digest
                    .map(|d| d.to_text())
                    .unwrap_or_else(|| format!("sensor:{}", edge.failure_domain));
                let domain = query
                    .sensor_failure_domains
                    .get(&sensor_str)
                    .cloned()
                    .unwrap_or_else(|| {
                        if edge.failure_domain.is_empty() {
                            "domain:unassigned".to_owned()
                        } else {
                            edge.failure_domain.clone()
                        }
                    });
                let weight = if edge.supports { 1_i64 } else { -1_i64 };
                for tracklet_id in &tracklet_ids {
                    for zone in &retained.event.zone_ids {
                        observations.push(MultiCameraObservation {
                            sensor_id: sensor_str.clone(),
                            time_bucket: bucket,
                            tracklet_id: tracklet_id.clone(),
                            spatial_zone: zone.clone(),
                            failure_domain: domain.clone(),
                            weight,
                        });
                    }
                }
            }
        }
    }

    // Extract retained coverage gaps from the snapshot so an empty join can NEVER launder gaps.
    let mut coverage_gaps = Vec::new();
    let mut coverage_verified = false;

    for native in &snapshot.native_coverage {
        coverage_verified = true;
        if native.record.status != fss_projection_store::CoverageStatus::Covered
            || native.record.active_gaps > 0
            || native.record.health_conflicts > 0
            || native.last_health_exclusion.is_some()
        {
            let start_b = MultiCameraJoinView::quantize_time_bucket(
                native.record.window.earliest.0,
                bucket_ns,
            );
            let end_b = MultiCameraJoinView::quantize_time_bucket(
                native.record.window.latest.0,
                bucket_ns,
            );
            coverage_gaps.push(CoverageGapRecord {
                sensor_id: native.record.sensor_id.as_str().to_owned(),
                zone_id: native.record.zone_id.clone(),
                time_bucket_start: start_b,
                time_bucket_end: end_b.max(start_b),
                witness_digest: native.payload_digest,
                reason: native.record.status.as_str().to_owned(),
            });
        }
    }

    for src in &snapshot.source_coverage {
        coverage_verified = true;
        if let Err(refusal) = &src.verdict {
            let start_b = MultiCameraJoinView::quantize_time_bucket(
                src.record.interval.earliest.0,
                bucket_ns,
            );
            let end_b =
                MultiCameraJoinView::quantize_time_bucket(src.record.interval.latest.0, bucket_ns);
            let sensor_id = src
                .record
                .frames
                .first()
                .map_or_else(|| "sensor:source-coverage".to_owned(), |f| f.sensor_id.as_str().to_owned());
            coverage_gaps.push(CoverageGapRecord {
                sensor_id,
                zone_id: "source-coverage".to_owned(),
                time_bucket_start: start_b,
                time_bucket_end: end_b.max(start_b),
                witness_digest: src.payload_digest,
                reason: format!("{refusal:?}"),
            });
        }
    }

    let proj_anchor = ProjectionAnchor {
        commit_sequence: snapshot.anchor.commit_sequence,
        authority_root: snapshot.anchor.state_root,
        history_root: snapshot.ledger_root,
        high_water_digest: snapshot
            .evidence_ledger_root
            .unwrap_or_else(|| ContentDigest::sha256(b"empty-evidence-root")),
    };

    let view = MultiCameraJoinView::from_observations(
        proj_anchor,
        &observations,
        coverage_verified,
        coverage_gaps,
        bucket_ns,
    )?;

    let sensor_refs: Vec<&str> = query.sensors.iter().map(String::as_str).collect();
    let zone_refs: Vec<&str> = query.zones.iter().map(String::as_str).collect();
    let time_range = match query.time_window_ns {
        Some((from_ns, through_ns)) => {
            if from_ns > through_ns {
                return Err(ConjunctiveQueryError::Graph(
                    GraphError::PreconditionFailed("inverted time_window_ns".to_owned()),
                ));
            }
            Some((
                MultiCameraJoinView::quantize_time_bucket(from_ns, bucket_ns),
                MultiCameraJoinView::quantize_time_bucket(through_ns, bucket_ns),
            ))
        }
        None => None,
    };

    let outcome = view.execute_join(
        if sensor_refs.is_empty() {
            None
        } else {
            Some(&sensor_refs)
        },
        if zone_refs.is_empty() {
            None
        } else {
            Some(&zone_refs)
        },
        time_range,
        query.mode,
        query.budget,
        cancelled,
    )?;

    let graph_witness = outcome.witness.to_graph_algorithm_witness(
        MULTI_CAMERA_PROJECTION_ID,
        snapshot.anchor.clone(),
        outcome.tuples.len() as u64,
    )?;

    Ok(ConjunctiveQueryOutcome {
        tuples: outcome.tuples,
        leapfrog_witness: outcome.witness,
        graph_witness,
    })
}
