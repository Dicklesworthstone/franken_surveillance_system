#![forbid(unsafe_code)]
//! Pure replay of the exact event-named inputs; storage authority is deliberately external.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{
    CanonicalEncoder, ContentDigest, EventEvidence, EventHypothesis, EventKind, EventState,
    EvidenceClass, EvidenceEdgeRelation, ProbabilityInterval,
};
use fss_fusion::{Calibration, Decision, FusionOutcome, FusionQuery, Observability, fuse};

use crate::policy::{ReferencePolicyAction, zone_entry_decision_path};

use super::super::{
    ClockOffsetReceipt, LiveCorroborateError, LiveObservation, MatchDisposition, MatchMechanism,
    SiteTopologyRegistry, SpatialRelation, intervals_compatible, transit_compatible,
};
use super::{
    LIVE_EXPLANATION_FAILURE_DOMAIN, LiveExplanationProof, VerifiedLiveExplanation, check_objects,
    codec, invalid,
};

/// Reconstructs a complete historical explanation for its exact producing event revision.
///
/// Every dependency must be present exactly once and SHA-256 checked under the shared aggregate
/// ceiling. Count tables are rebuilt and their original identities and score-to-LLR mappings are
/// checked before query replay. This proves historical mathematics, not empirical qualification
/// or present activation of a calibration. Callers must check current source custody,
/// logical deletion and privacy before disclosing any returned metadata or coordinates.
pub fn verify_live_explanation(
    event: &EventHypothesis,
    explanation_digest: ContentDigest,
    objects: &[(ContentDigest, Vec<u8>)],
) -> Result<VerifiedLiveExplanation, LiveCorroborateError> {
    event.verify()?;
    check_objects(objects)?;
    let objects: BTreeMap<_, _> = objects
        .iter()
        .map(|(digest, bytes)| (*digest, bytes.as_slice()))
        .collect();
    let get = |digest: ContentDigest| -> Result<&[u8], LiveCorroborateError> {
        objects.get(&digest).copied().ok_or_else(invalid)
    };
    let proof =
        LiveExplanationProof::decode_verified(get(explanation_digest)?, explanation_digest)?;
    if proof.event_id != event.event_id
        || proof.event_revision != event.revision
        || proof.supersedes != event.supersedes
    {
        return Err(invalid());
    }
    let mut required = proof.dependencies();
    required.push(explanation_digest);
    required.sort();
    if required != objects.keys().copied().collect::<Vec<_>>() {
        return Err(invalid());
    }
    let observations = proof
        .observation_digests
        .iter()
        .map(|digest| LiveObservation::decode_verified(get(*digest)?, *digest))
        .collect::<Result<Vec<_>, _>>()?;
    if observations[0].sensor_id == observations[1].sensor_id {
        return Err(invalid());
    }
    let clock_receipts = proof
        .clock_receipt_digests
        .iter()
        .map(|digest| ClockOffsetReceipt::decode_verified(get(*digest)?, *digest))
        .collect::<Result<Vec<_>, _>>()?;
    for pair in clock_receipts.windows(2) {
        if pair[0].sensor_id >= pair[1].sensor_id {
            return Err(invalid());
        }
    }
    for receipt in &clock_receipts {
        let Some(observation) = observations
            .iter()
            .find(|o| o.sensor_id == receipt.sensor_id)
        else {
            return Err(invalid());
        };
        if receipt.clock_basis != observation.bounded_capture.clock_basis {
            return Err(invalid());
        }
    }
    let topology =
        SiteTopologyRegistry::decode_verified(get(proof.topology_digest)?, proof.topology_digest)?;
    verify_match(&proof, &observations, &topology)?;
    let fusion_query =
        codec::decode_query(get(proof.fusion_query_digest)?, proof.fusion_query_digest)?;
    verify_query(event, &proof, &observations, &topology, &fusion_query)?;
    let fusion_outcome = fuse(&fusion_query)?;
    if fusion_outcome.decision_digest != proof.fusion_decision_digest
        || fusion_outcome.canonical_bytes() != get(proof.fusion_decision_digest)?
    {
        return Err(invalid());
    }
    verify_event(
        event,
        explanation_digest,
        &proof,
        &observations,
        &topology,
        &fusion_query,
        &fusion_outcome,
    )?;
    Ok(VerifiedLiveExplanation {
        proof,
        observations,
        clock_receipts,
        topology,
        fusion_query,
        fusion_outcome,
    })
}

fn verify_match(
    proof: &LiveExplanationProof,
    observations: &[LiveObservation],
    topology: &SiteTopologyRegistry,
) -> Result<(), LiveCorroborateError> {
    let [a, b] = observations else {
        return Err(invalid());
    };
    if !proof.allow_class_mismatch
        && a.class_label != b.class_label
        && a.class_label != "unclassified"
        && b.class_label != "unclassified"
    {
        return Err(invalid());
    }
    let spatial = topology.evaluate_pair_geometry(
        &a.sensor_id,
        &a.zone_id,
        a.foot_px,
        &b.sensor_id,
        &b.zone_id,
        b.foot_px,
    );
    let expected = match spatial {
        SpatialRelation::GroundProximity {
            distance,
            distance_gate,
            ground_a,
            ground_b,
            time_gate_ns,
            zone_id,
        } => {
            let MatchDisposition::Compatible {
                max_separation_ns, ..
            } = intervals_compatible(
                a.bounded_capture,
                b.bounded_capture,
                time_gate_ns,
                proof.max_clock_uncertainty_ns,
            )
            else {
                return Err(invalid());
            };
            MatchMechanism::GroundHomography {
                zone_id,
                distance,
                distance_gate,
                ground_a,
                ground_b,
                max_separation_ns,
            }
        }
        SpatialRelation::SharedZone {
            zone_id,
            max_separation_ns,
        } => {
            let MatchDisposition::Compatible {
                max_separation_ns, ..
            } = intervals_compatible(
                a.bounded_capture,
                b.bounded_capture,
                max_separation_ns,
                proof.max_clock_uncertainty_ns,
            )
            else {
                return Err(invalid());
            };
            MatchMechanism::SharedZone {
                zone_id,
                max_separation_ns,
            }
        }
        SpatialRelation::TransitCorridor {
            corridor_id,
            from_camera,
            from_zone,
            to_camera,
            to_zone,
            min_transit_ns,
            max_transit_ns,
            direction_a_to_b,
        } => {
            // The producer passes its already directed pair to the fusion owner.
            if !direction_a_to_b || from_camera != a.sensor_id || to_camera != b.sensor_id {
                return Err(invalid());
            }
            let MatchDisposition::TransitCompatible {
                min_elapsed_ns,
                max_elapsed_ns,
            } = transit_compatible(
                a.bounded_capture,
                b.bounded_capture,
                min_transit_ns,
                max_transit_ns,
                proof.max_clock_uncertainty_ns,
            )
            else {
                return Err(invalid());
            };
            if min_elapsed_ns == 0
                && max_elapsed_ns == 0
                && topology
                    .transit_corridors
                    .iter()
                    .any(|c| c.corridor_id == corridor_id && c.bidirectional)
            {
                return Err(invalid());
            }
            MatchMechanism::TransitCorridor {
                corridor_id,
                from_camera,
                from_zone,
                to_camera,
                to_zone,
                min_elapsed_ns,
                max_elapsed_ns,
            }
        }
        SpatialRelation::HorizonRefused { .. } | SpatialRelation::NoOverlap => {
            return Err(invalid());
        }
    };
    let mut expected_bytes = CanonicalEncoder::new();
    expected.encode_canonical(&mut expected_bytes);
    let mut supplied_bytes = CanonicalEncoder::new();
    proof.match_mechanism.encode_canonical(&mut supplied_bytes);
    if expected_bytes.finish_checked()? != supplied_bytes.finish_checked()? {
        return Err(invalid());
    }
    Ok(())
}

fn query_domains(
    observation: &LiveObservation,
    observations: &[LiveObservation],
    topology: &SiteTopologyRegistry,
) -> Result<(String, BTreeSet<String>), LiveCorroborateError> {
    let entry = topology
        .cameras
        .get(&observation.sensor_id)
        .ok_or_else(invalid)?;
    let cluster = topology
        .cluster_for_camera(&observation.sensor_id)
        .ok_or_else(invalid)?;
    let cluster_id =
        if observations[0].source_capsule_digest == observations[1].source_capsule_digest {
            format!("source:{}", observation.source_capsule_digest)
        } else {
            cluster.cluster_id
        };
    let mut domains = entry.failure_domains.clone();
    domains.insert(cluster_id.clone());
    Ok((cluster_id, domains))
}

fn verify_query(
    event: &EventHypothesis,
    proof: &LiveExplanationProof,
    observations: &[LiveObservation],
    topology: &SiteTopologyRegistry,
    query: &FusionQuery,
) -> Result<(), LiveCorroborateError> {
    let latest = observations
        .iter()
        .map(|o| o.bounded_capture.latest_ns)
        .max()
        .ok_or_else(invalid)?;
    let kind = if observations.iter().all(|o| o.class_label == "person") {
        EventKind::UnknownPresence
    } else {
        EventKind::Unclassified
    };
    if query.hypothesis != event.event_id.as_str()
        || query.kind != kind.as_str()
        || query.now_ns != u64::try_from(latest.max(0)).unwrap_or(u64::MAX)
        || query.policy.min_independent_support < 2
        || query.evidence.len() != 2
    {
        return Err(invalid());
    }
    for (index, observation) in observations.iter().enumerate() {
        let digest = observation.observation_digest().to_text();
        let Some(item) = query.evidence.iter().find(|item| item.id == digest) else {
            return Err(invalid());
        };
        let (_, expected_domains) = query_domains(observation, observations, topology)?;
        let expected_calibration = match &proof.score_calibrations[index] {
            Some(table) => table.calibrate(observation.score_ppm),
            None => Calibration::Uncalibrated {
                reason: format!("no_calibration_for_class:{}", observation.class_label),
            },
        };
        if item.sensor != observation.sensor_id
            || item.failure_domains != expected_domains
            || item.calibration != expected_calibration
            || item.observability != Observability::Observed
        {
            return Err(invalid());
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_event(
    event: &EventHypothesis,
    explanation_digest: ContentDigest,
    proof: &LiveExplanationProof,
    observations: &[LiveObservation],
    topology: &SiteTopologyRegistry,
    query: &FusionQuery,
    outcome: &FusionOutcome,
) -> Result<(), LiveCorroborateError> {
    let mut ordered: Vec<_> = observations.iter().collect();
    ordered.sort_by(|a, b| {
        a.sensor_id
            .cmp(&b.sensor_id)
            .then_with(|| a.observation_digest().cmp(&b.observation_digest()))
    });
    let kind = if ordered.iter().all(|o| o.class_label == "person") {
        EventKind::UnknownPresence
    } else {
        EventKind::Unclassified
    };
    let earliest = ordered
        .iter()
        .map(|o| o.bounded_capture.earliest_ns)
        .min()
        .ok_or_else(invalid)?;
    let latest = ordered
        .iter()
        .map(|o| o.bounded_capture.latest_ns)
        .max()
        .ok_or_else(invalid)?;
    let zones = ordered
        .iter()
        .map(|o| o.zone_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let tracks = ordered
        .iter()
        .map(|o| super::super::fusion::format_bounded_track_id(&o.sensor_id, o.track_id))
        .collect::<Vec<_>>();
    let models = ordered
        .iter()
        .flat_map(|o| [o.model_receipt_digest, o.cascade_receipt_digest])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(fss_core::event::MAX_MODEL_RECEIPTS_COUNT)
        .collect::<Vec<_>>();
    let probability = if outcome.clusters.is_empty() {
        ProbabilityInterval::new(0.0, 1.0)?
    } else {
        ProbabilityInterval::with_calibration(
            f64::from(outcome.probability_ppm.0) / f64::from(fss_fusion::probability::PPM),
            f64::from(outcome.probability_ppm.1) / f64::from(fss_fusion::probability::PPM),
            outcome.decision_digest,
        )?
    };
    if event.kind != kind
        || event.interval.earliest.0 != earliest
        || event.interval.latest.0 != latest
        || event.zone_ids != zones
        || event.track_ids != tracks
        || event.model_receipts != models
        || event.probability != probability
    {
        return Err(invalid());
    }

    let mut expected_edges = Vec::new();
    let mut clusters = BTreeSet::new();
    for observation in &ordered {
        let (cluster, _) = query_domains(observation, observations, topology)?;
        clusters.insert(cluster.clone());
        expected_edges.push(EventEvidence {
            digest: observation.observation_digest(),
            class: EvidenceClass::Derived,
            failure_domain: cluster,
            supports: true,
            relation: EvidenceEdgeRelation::Supports,
            capsule_digest: Some(observation.source_capsule_digest),
            identity_digest: Some(ContentDigest::sha256(observation.sensor_id.as_bytes())),
        });
    }
    expected_edges.push(EventEvidence {
        digest: outcome.decision_digest,
        class: EvidenceClass::Derived,
        failure_domain: "live-corroborate:fss-fusion".to_owned(),
        supports: false,
        relation: EvidenceEdgeRelation::DerivedFrom,
        capsule_digest: None,
        identity_digest: None,
    });
    expected_edges.push(EventEvidence {
        digest: explanation_digest,
        class: EvidenceClass::Derived,
        failure_domain: LIVE_EXPLANATION_FAILURE_DOMAIN.to_owned(),
        supports: false,
        relation: EvidenceEdgeRelation::DerivedFrom,
        capsule_digest: None,
        identity_digest: None,
    });
    for expected in &expected_edges {
        if event
            .evidence
            .iter()
            .filter(|edge| *edge == expected)
            .count()
            != 1
        {
            return Err(invalid());
        }
    }
    let extras = event
        .evidence
        .iter()
        .filter(|edge| !expected_edges.contains(edge))
        .collect::<Vec<_>>();
    if extras.len() > 1
        || extras.iter().any(|edge| {
            edge.failure_domain != "live-corroborate:previous-segment"
                || edge.class != EvidenceClass::Derived
                || edge.supports
                || edge.relation != EvidenceEdgeRelation::DerivedFrom
                || edge.capsule_digest.is_some()
                || edge.identity_digest.is_some()
        })
    {
        return Err(invalid());
    }

    let mut shared = topology.shared_domains_between(&ordered[0].sensor_id, &ordered[1].sensor_id);
    if ordered[0].source_capsule_digest == ordered[1].source_capsule_digest {
        shared.insert(format!("source:{}", ordered[0].source_capsule_digest));
    }
    let collapsed = clusters.len() < 2 || !shared.is_empty();
    let corroborated = !collapsed
        && outcome.supporting_clusters >= query.policy.min_independent_support
        && outcome.supporting_clusters >= 2
        && matches!(
            outcome.decision,
            Decision::Alert | Decision::AlertDegradedCoverage
        );
    let (state, action, reason) = if corroborated {
        (
            EventState::Corroborated,
            ReferencePolicyAction::PrepareAlert,
            format!(
                "live_corroborated:{} clusters={} posterior=[{},{}]mb",
                proof.match_mechanism.as_str(),
                outcome.supporting_clusters,
                outcome.posterior.lo(),
                outcome.posterior.hi(),
            ),
        )
    } else if collapsed {
        (
            EventState::Indeterminate,
            ReferencePolicyAction::Hold,
            format!(
                "Cameras {} and {} collapsed into {} supporting failure-domain cluster (required {}) due to shared domains [{}]; operator confirmation required.",
                ordered[0].sensor_id,
                ordered[1].sensor_id,
                outcome.supporting_clusters,
                query.policy.min_independent_support,
                shared
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        )
    } else {
        (
            EventState::Indeterminate,
            ReferencePolicyAction::Hold,
            format!(
                "Independent observations held by fss-fusion ({}): supporting_clusters={}, posterior=[{},{}]mb, uncalibrated={}.",
                outcome.decision.as_str(),
                outcome.supporting_clusters,
                outcome.posterior.lo(),
                outcome.posterior.hi(),
                outcome.uncalibrated.len(),
            ),
        )
    };
    if event.state != state
        || event.uncertainty_reason.as_deref()
            != Some(
                super::super::fusion::truncate_utf8(
                    &reason,
                    fss_core::event::MAX_UNCERTAINTY_REASON_LEN,
                )
                .as_str(),
            )
        || event.decision_path
            != zone_entry_decision_path(&event.event_id, &event.evidence, state, action)
    {
        return Err(invalid());
    }
    Ok(())
}
