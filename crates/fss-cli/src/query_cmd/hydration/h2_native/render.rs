#![forbid(unsafe_code)]
//! Versioned native payload: complete verified inputs, current disposition and real fusion.

use fss_core::ContentDigest;

use super::H2NativeExplanation;
use super::evidence::{clock_json, mechanism_json, observation_json};
use super::fusion::{outcome_json, query_json};
use crate::json_output::{array, object, string, strings};
use crate::query_cmd::hydration::h2::{H2GraphNeighborhoodSummary, H2HydrationAnswer};

pub(in crate::query_cmd::hydration) fn render_answer(
    answer: &H2HydrationAnswer,
    native: &H2NativeExplanation,
) -> String {
    let source = &native.source;
    let verified = &source.explanation;
    let proof = &verified.proof;
    let observations = verified
        .observations
        .iter()
        .enumerate()
        .map(|(index, observation)| {
            observation_json(
                observation,
                proof.score_calibrations.get(index).and_then(Option::as_ref),
            )
        })
        .collect::<Vec<_>>();
    let clocks = verified
        .clock_receipts
        .iter()
        .map(clock_json)
        .collect::<Vec<_>>();
    let privacy = source
        .privacy_bindings
        .iter()
        .map(|binding| {
            object(&[
                ("sensorId", string(binding.sensor_id.as_str())),
                ("policyDigest", digest_option(binding.policy_digest)),
                (
                    "policyGeneration",
                    binding
                        .policy_generation
                        .map_or_else(|| "null".to_owned(), |value| value.to_string()),
                ),
                ("bindingDigest", string(&binding.binding_digest.to_text())),
            ])
        })
        .collect::<Vec<_>>();
    let explanation = object(&[
        (
            "currentRevisionDigest",
            string(&source.current_revision.to_text()),
        ),
        (
            "currentEventState",
            string(native.current_event_state.as_str()),
        ),
        (
            "producingRevisionDigest",
            string(&source.producer_revision.to_text()),
        ),
        ("producingEventId", string(proof.event_id.as_str())),
        ("producingEventRevision", proof.event_revision.to_string()),
        ("producingSupersedes", digest_option(proof.supersedes)),
        (
            "explanationDigest",
            string(&source.explanation_digest.to_text()),
        ),
        (
            "projectionDigest",
            string(&source.projection_digest.to_text()),
        ),
        ("sequence", proof.sequence.to_string()),
        ("topologyDigest", string(&proof.topology_digest.to_text())),
        (
            "matchingPolicy",
            object(&[
                (
                    "maxClockUncertaintyNs",
                    proof.max_clock_uncertainty_ns.to_string(),
                ),
                ("allowClassMismatch", proof.allow_class_mismatch.to_string()),
            ]),
        ),
        ("matchMechanism", mechanism_json(&proof.match_mechanism)),
        ("observations", array(&observations)),
        ("clockReceipts", array(&clocks)),
        (
            "clockReceiptScope",
            string("latest_sensor_estimator_state_at_match"),
        ),
        ("observationClockReplayCertified", "false".to_owned()),
        ("fusionQuery", query_json(&verified.fusion_query)),
        ("fusionOutcome", outcome_json(&verified.fusion_outcome)),
        ("currentPrivacyBindings", array(&privacy)),
        ("calibrationScope", string("historical_score_table_replay")),
        ("currentCalibrationActivationCertified", "false".to_owned()),
        ("trackIdentityScope", string("camera_and_stream_local")),
        ("globalPhysicalIdentityEstablished", "false".to_owned()),
        ("rawSourceCustodyVerified", "false".to_owned()),
    ]);
    let receipt = &answer.receipt;
    object(&[
        ("schema", string(answer.payload_schema())),
        ("level", string("H2")),
        ("anchorToken", string(&answer.anchor_token)),
        ("target", string(&answer.target_label)),
        ("zoneIds", strings(answer.zone_ids.iter())),
        (
            "declaredTrackIds",
            strings(answer.declared_track_ids.iter()),
        ),
        (
            "independentSupportingClusters",
            answer.independent_supporting_clusters.to_string(),
        ),
        (
            "corroborationSatisfied",
            answer.corroboration_satisfied.to_string(),
        ),
        ("calibrated", receipt.calibrated.to_string()),
        (
            "graphNeighborhood",
            answer
                .graph_neighborhood
                .as_ref()
                .map_or_else(|| "null".to_owned(), graph_json),
        ),
        ("nativeExplanation", explanation),
        (
            "receipt",
            object(&[
                ("schema", string(receipt.domain())),
                ("receiptDigest", string(&receipt.receipt_digest.to_text())),
                (
                    "projectionDigest",
                    string(&receipt.projection_digest.to_text()),
                ),
                (
                    "nativeProjectionDigest",
                    digest_option(receipt.native_projection_digest),
                ),
                ("subgraphDigest", digest_option(receipt.subgraph_digest)),
                ("trackCount", receipt.track_count.to_string()),
                ("observationCount", receipt.observation_count.to_string()),
                ("modelReceiptCount", receipt.model_receipt_count.to_string()),
                (
                    "failureDomainCount",
                    receipt.failure_domain_count.to_string(),
                ),
                ("calibrated", receipt.calibrated.to_string()),
                ("capability", string(receipt.capability)),
            ]),
        ),
        ("budget", answer.budget.to_json()),
        ("rawMediaDisclosed", "false".to_owned()),
        ("effectAuthority", "false".to_owned()),
    ])
}

fn digest_option(digest: Option<ContentDigest>) -> String {
    digest.map_or_else(|| "null".to_owned(), |value| string(&value.to_text()))
}

fn graph_json(graph: &H2GraphNeighborhoodSummary) -> String {
    object(&[
        ("centerEntityId", string(&graph.center_entity_id)),
        ("radiusHops", graph.radius_hops.to_string()),
        ("nodeCount", graph.node_count.to_string()),
        ("edgeCount", graph.edge_count.to_string()),
        ("subgraphDigest", string(&graph.subgraph_digest.to_text())),
        ("artifactDigest", string(&graph.artifact_digest.to_text())),
        ("maskedAttributes", strings(graph.masked_attributes.iter())),
    ])
}
