#![forbid(unsafe_code)]
//! Native H2 joins current event authority to the immutable live decision that produced it.
//! Every coordinate comes from the native reader's current privacy/lineage admission.

use std::collections::BTreeSet;

use fss_core::{CanonicalEncode, CanonicalEncoder, ContentDigest, EventState};
use fss_fusion::{Calibration, Decision};
use fss_reference::agent_orient::RetainedEvent;
use fss_reference::ingest::recorded_decode::RecordedDecodeError;
use fss_reference::retained_source::ImmutableRetainedSource;
use fss_reference::retained_source::native::NativeEventExplanation;

use super::h2::{
    H2GraphNeighborhoodSummary, H2HydrationAnswer, H2HydrationReceipt, zero_h2_budget,
};
use super::{
    CAP_AGENT_HYDRATE_H2, HydrationError, NATIVE_H2_PAYLOAD_SCHEMA, NATIVE_H2_RECEIPT_DOMAIN,
};

mod evidence;
mod fusion;
mod render;
pub(super) use render::render_answer;

/// The original verified live fusion result, separate from the current lifecycle state.
#[derive(Clone, Debug, PartialEq)]
pub struct H2NativeExplanation {
    /// Lifecycle state at the exact current event revision requested by the caller.
    pub current_event_state: EventState,
    /// Retained producer, replayed fusion and current privacy proof.
    pub source: NativeEventExplanation,
}

pub(super) fn map_native_error(error: RecordedDecodeError) -> HydrationError {
    match error {
        RecordedDecodeError::Limit => {
            HydrationError::BoundsExceeded("native H2 proof exceeds its read/history bound".into())
        }
        RecordedDecodeError::Cancelled => HydrationError::Cancelled,
        RecordedDecodeError::Source(source)
            if matches!(
                *source,
                fss_reference::ingest::FileIngestError::CancellationRequested { .. }
            ) =>
        {
            HydrationError::Cancelled
        }
        RecordedDecodeError::PrivacyMask(error) => HydrationError::PrivacyRefused {
            error_id: error.stable_id(),
            detail: error.to_string(),
        },
        error if error.stable_id() == "ERR-EVIDENCE-DELETED-001" => {
            HydrationError::EvidenceDeleted("native H2 proof references deleted evidence".into())
        }
        error => HydrationError::CustodyFailure(format!(
            "native H2 explanation could not be verified: {error}"
        )),
    }
}

pub(super) fn build_native_h2(
    owner: &ImmutableRetainedSource<'_>,
    retained: &RetainedEvent,
    anchor_token: &str,
    graph: H2GraphNeighborhoodSummary,
    graph_proofs: impl IntoIterator<Item = ContentDigest>,
    native: NativeEventExplanation,
) -> Result<H2HydrationAnswer, HydrationError> {
    let snapshot = owner.snapshot();
    let verified = &native.explanation;
    let query = &verified.fusion_query;
    let outcome = &verified.fusion_outcome;
    let calibrated = query
        .evidence
        .iter()
        .any(|item| matches!(&item.calibration, Calibration::Calibrated { .. }));
    let track_count = verified
        .observations
        .iter()
        .map(|observation| {
            (
                observation.sensor_id.as_str(),
                observation.stream_id.as_str(),
                observation.track_id,
            )
        })
        .collect::<BTreeSet<_>>()
        .len();
    let model_receipt_count = verified
        .observations
        .iter()
        .map(|observation| observation.model_receipt_digest)
        .collect::<BTreeSet<_>>()
        .len();
    let independent_supporting_clusters = outcome.supporting_clusters as usize;
    let corroboration_satisfied = outcome.supporting_clusters
        >= query.policy.min_independent_support
        && outcome.supporting_clusters >= 2
        && matches!(
            outcome.decision,
            Decision::Alert | Decision::AlertDegradedCoverage
        );

    // The reader's digest covers all admitted preimages and current privacy. The CLI
    // projection adds its exact anchor, current disposition and complete graph summary.
    let mut projection = CanonicalEncoder::new();
    projection.text(NATIVE_H2_PAYLOAD_SCHEMA);
    snapshot.anchor.encode_canonical(&mut projection);
    projection.text(retained.event.event_id.as_str());
    projection.digest(native.current_revision);
    projection.digest(native.producer_revision);
    projection.digest(native.explanation_digest);
    projection.digest(native.projection_digest);
    projection.text(retained.event.state.as_str());
    projection.text(&graph.center_entity_id);
    projection.u32(graph.radius_hops);
    projection.u32(graph.node_count);
    projection.u32(graph.edge_count);
    projection.digest(graph.subgraph_digest);
    projection.digest(graph.artifact_digest);
    projection.u64(graph.masked_attributes.len() as u64);
    for attribute in &graph.masked_attributes {
        projection.text(attribute);
    }
    projection.u64(track_count as u64);
    projection.u64(verified.observations.len() as u64);
    projection.u64(model_receipt_count as u64);
    projection.u64(outcome.clusters.len() as u64);
    projection.bool(calibrated);
    projection.bool(corroboration_satisfied);
    let projection_digest = ContentDigest::sha256(&projection.finish());
    let mut receipt = CanonicalEncoder::new();
    receipt.text(NATIVE_H2_RECEIPT_DOMAIN);
    snapshot.anchor.encode_canonical(&mut receipt);
    receipt.digest(native.current_revision);
    receipt.digest(projection_digest);
    receipt.digest(native.projection_digest);
    receipt.text(CAP_AGENT_HYDRATE_H2);
    let receipt = H2HydrationReceipt {
        receipt_digest: ContentDigest::sha256(&receipt.finish()),
        projection_digest,
        native_projection_digest: Some(native.projection_digest),
        subgraph_digest: Some(graph.subgraph_digest),
        track_count,
        observation_count: verified.observations.len(),
        model_receipt_count,
        failure_domain_count: outcome.clusters.len(),
        calibrated,
        capability: CAP_AGENT_HYDRATE_H2,
    };
    let mut proof_pointers: Vec<String> = native
        .proof_pointers
        .iter()
        .copied()
        .chain(graph_proofs)
        .chain([receipt.receipt_digest, projection_digest])
        .map(ContentDigest::to_text)
        .collect();
    proof_pointers.sort();
    proof_pointers.dedup();

    Ok(H2HydrationAnswer {
        anchor: snapshot.anchor.clone(),
        anchor_token: anchor_token.to_owned(),
        observed_at_ns: snapshot.latest_evidence_time.0,
        target_label: format!(
            "event:{}:{}",
            retained.event.event_id.as_str(),
            retained.revision_digest.to_text()
        ),
        zone_ids: retained.event.zone_ids.clone(),
        declared_track_ids: retained.event.track_ids.clone(),
        // Native evidence has frame identities and camera-local tracks, not file imports
        // or SensorCapsules. Its typed v2 projection is rendered separately below.
        trajectories: Vec::new(),
        model_receipts: Vec::new(),
        failure_domains: Vec::new(),
        independent_supporting_clusters,
        corroboration_satisfied,
        graph_neighborhood: Some(graph),
        native_explanation: Some(H2NativeExplanation {
            current_event_state: retained.event.state,
            source: native,
        }),
        import_privacy_binding: None,
        receipt,
        budget: zero_h2_budget()?,
        proof_pointers,
        warnings: vec![
            "Native H2 replays the retained producing decision; the current event lifecycle state is reported separately.".to_owned(),
            "Camera/stream-local track IDs and geometric matches do not establish global physical identity.".to_owned(),
            "Historical score calibration tables verify the recorded score-to-LLR calculation; this does not certify current calibration activation or field quality.".to_owned(),
            "Clock receipts describe the latest sensor estimator state at match time; the retained observation bounds do not certify replay of individual timing samples.".to_owned(),
            "Current privacy and evidence deletion are revalidated before release; no raw media is decoded and no effect authority is granted.".to_owned(),
        ],
    })
}
