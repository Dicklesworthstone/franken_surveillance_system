#![forbid(unsafe_code)]
//! Native H2 reconstructs the original live decision from immutable metadata. No media,
//! decoder, capsule fabrication or new retention pin is needed. The enclosing read owner
//! must pass final revalidation before the returned coordinates or proof are released.

mod history;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{
    CanonicalEncode, CanonicalEncoder, ContentDigest, DigestAlgorithm, EventEvidence, EventId,
    EvidenceClass, EvidenceEdgeRelation, LedgerAnchor, SensorId,
};
use fss_pack::PACK_KIND_METADATA;

use crate::ingest::live_corroborate::{
    LIVE_EXPLANATION_FAILURE_DOMAIN, LiveExplanationProof, MAX_LIVE_EXPLANATION_BYTES,
    MAX_LIVE_EXPLANATION_OBJECTS, VerifiedLiveExplanation, verify_live_explanation,
};
use crate::ingest::privacy_mask::{MaskBinding, PrivacyMaskError};

use super::{
    ImmutableRetainedSource, RecordedDecodeError, RetainedSource, authority, corrupt, event,
    verify_observation_privacy,
};

const PROJECTION_DOMAIN: &str = "fss.native.event_explanation_projection.v1";

/// One sensor's exact current native privacy authority at the explanation's read cut.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeExplanationPrivacyBinding {
    /// Camera-local source identity; this is not a global track or person identity.
    pub sensor_id: SensorId,
    /// Retained policy payload, or explicit absence of a policy at this cut.
    pub policy_digest: Option<ContentDigest>,
    /// Native declaration generation for the retained policy.
    pub policy_generation: Option<u64>,
    /// Complete binding digest, including the explicit no-policy marker.
    pub binding_digest: ContentDigest,
}

/// Verified historical live decision and the current event revision that requested it.
///
/// Later operator revisions retain their own current state and decision path. This value
/// reports the original producer's checked fusion result separately; it does not relabel
/// an operator-reviewed event as the model's original state.
#[derive(Clone, Debug, PartialEq)]
pub struct NativeEventExplanation {
    /// Exact current canonical EventHypothesis revision requested by the caller.
    pub current_revision: ContentDigest,
    /// Exact immutable event revision that originally named this live explanation.
    pub producer_revision: ContentDigest,
    /// Canonical live explanation header named by the producer and current event.
    pub explanation_digest: ContentDigest,
    /// Exact observations, topology, clocks, count-table calibration and replayed fusion.
    pub explanation: VerifiedLiveExplanation,
    /// Sorted current native privacy bindings for every contributing sensor.
    pub privacy_bindings: Vec<NativeExplanationPrivacyBinding>,
    /// Binds the full checked proof bytes, both event revisions, read cut and privacy.
    pub projection_digest: ContentDigest,
    /// Sorted unique event, explanation, source and privacy proof references.
    pub proof_pointers: Vec<ContentDigest>,
}

/// Resolve native event H2 at an exact current revision under one immutable read owner.
///
/// None means no native declaration exists, so a legacy file explanation may be considered.
/// A declared native event without a retained explanation, producer history, original proof
/// or current privacy authority is an explicit refusal. Missing proof never becomes an empty
/// answer. Source retention expiry alone does not erase retained metadata explanations, but
/// logical or permanent deletion of any source/model/privacy reference still vetoes them.
pub fn event_explanation(
    owner: &ImmutableRetainedSource<'_>,
    event_id: &EventId,
    exact_revision: ContentDigest,
) -> Result<Option<NativeEventExplanation>, RecordedDecodeError> {
    let Some(admitted) = event::admit_native_event(owner, event_id, exact_revision)? else {
        return Ok(None);
    };
    let explanation_digest = explanation_marker(&admitted.retained.event.evidence)?;
    let header_bytes = owner.read_native_object(
        explanation_digest,
        PACK_KIND_METADATA,
        MAX_LIVE_EXPLANATION_BYTES,
    )?;
    let header = LiveExplanationProof::decode_verified(&header_bytes, explanation_digest)
        .map_err(|_| corrupt("native explanation header failed exact verification"))?;
    let (producer, mut pointers) =
        history::producer(owner, &admitted, &header, explanation_digest)?;
    let objects = read_proof_closure(
        explanation_digest,
        header_bytes,
        &header,
        |digest, maximum| {
            owner.admit()?;
            owner
                .read_native_object(digest, PACK_KIND_METADATA, maximum)
                .map_err(Into::into)
        },
    )?;
    owner.admit()?;
    let explanation = verify_live_explanation(&producer.event, explanation_digest, &objects)
        .map_err(|_| corrupt("native explanation does not replay its exact producer"))?;
    owner.admit()?;
    let observed_sensors: BTreeSet<_> = explanation
        .observations
        .iter()
        .map(|observation| SensorId::parse(&observation.sensor_id))
        .collect::<Result<_, _>>()?;
    if observed_sensors != producer.sensors.iter().cloned().collect() || observed_sensors.is_empty()
    {
        return Err(corrupt("native explanation sensors differ from its declaration").into());
    }

    let mut masks = BTreeMap::<SensorId, MaskBinding>::new();
    for sensor in observed_sensors {
        let mask = authority::current_mask_from_projection(owner, &sensor, &admitted.authority)?;
        if matches!(mask, MaskBinding::NoPolicy)
            && admitted
                .authority
                .privacy_declared_at_or_before(&sensor, producer.committed_sequence)
        {
            // A policy tombstone is not permission to reinterpret original masked model
            // wrappers as bare receipts whose underlying deletion references are unknown.
            return Err(PrivacyMaskError::UnmaskedAccessRefused.into());
        }
        masks.insert(sensor, mask);
    }
    for observation in &explanation.observations {
        owner.admit()?;
        let sensor = SensorId::parse(&observation.sensor_id)?;
        let binding = masks
            .get(&sensor)
            .ok_or(RecordedDecodeError::InvalidReceipt)?;
        let mut source_error = None;
        let verified = verify_observation_privacy(observation, binding, |digest, maximum| {
            owner
                .read_native_object(digest, PACK_KIND_METADATA, maximum)
                .map_err(|error| {
                    source_error = Some(error);
                    PrivacyMaskError::InvalidRecord
                })
        });
        if let Some(error) = source_error {
            return Err(error.into());
        }
        let verified = verified?;
        // The proof stores image and ground geometry. Withholding only the rendered
        // footpoint would still expose it through the public typed proof, so refuse all.
        if !verified.spatial_visible {
            return Err(PrivacyMaskError::UnmaskedAccessRefused.into());
        }
        for digest in verified.referenced_digests {
            owner.check_native_digest_available(digest, true)?;
            pointers.insert(digest);
        }
        pointers.extend(verified.proof_digests);
    }
    let privacy_bindings: Vec<_> = masks
        .into_iter()
        .map(|(sensor_id, binding)| NativeExplanationPrivacyBinding {
            sensor_id,
            policy_digest: binding.policy_digest(),
            policy_generation: binding.generation(),
            binding_digest: binding.digest(),
        })
        .collect();
    pointers.extend(objects.iter().map(|(digest, _)| *digest));
    pointers.extend([
        exact_revision,
        producer.event.revision_digest(),
        explanation_digest,
    ]);
    let proof_pointers: Vec<_> = pointers.into_iter().collect();
    let producer_revision = producer.event.revision_digest();
    let projection_digest = seal_projection(
        owner.current_anchor(),
        exact_revision,
        producer_revision,
        explanation_digest,
        &objects,
        &privacy_bindings,
        &proof_pointers,
    )?;
    owner.admit()?;
    Ok(Some(NativeEventExplanation {
        current_revision: exact_revision,
        producer_revision,
        explanation_digest,
        explanation,
        privacy_bindings,
        projection_digest,
        proof_pointers,
    }))
}

fn valid_digest(digest: ContentDigest) -> bool {
    digest.algorithm() == DigestAlgorithm::Sha256
        && digest.bytes() != [0; 32]
        && !digest.is_laboratory()
}

fn explanation_marker(edges: &[EventEvidence]) -> Result<ContentDigest, RecordedDecodeError> {
    let mut matches = edges
        .iter()
        .filter(|edge| edge.failure_domain == LIVE_EXPLANATION_FAILURE_DOMAIN);
    let edge = matches
        .next()
        .ok_or_else(|| corrupt("native event has no retained live explanation"))?;
    if matches.next().is_some()
        || edge.class != EvidenceClass::Derived
        || edge.relation != EvidenceEdgeRelation::DerivedFrom
        || edge.supports
        || edge.capsule_digest.is_some()
        || edge.identity_digest.is_some()
        || !valid_digest(edge.digest)
    {
        return Err(corrupt("native event has an ambiguous or invalid explanation edge").into());
    }
    Ok(edge.digest)
}

fn read_proof_closure(
    header_digest: ContentDigest,
    header_bytes: Vec<u8>,
    header: &LiveExplanationProof,
    mut read: impl FnMut(ContentDigest, usize) -> Result<Vec<u8>, RecordedDecodeError>,
) -> Result<Vec<(ContentDigest, Vec<u8>)>, RecordedDecodeError> {
    read_dependencies(
        header_digest,
        header_bytes,
        &header.dependencies(),
        &mut read,
    )
}

fn read_dependencies(
    header_digest: ContentDigest,
    header_bytes: Vec<u8>,
    dependencies: &[ContentDigest],
    read: &mut impl FnMut(ContentDigest, usize) -> Result<Vec<u8>, RecordedDecodeError>,
) -> Result<Vec<(ContentDigest, Vec<u8>)>, RecordedDecodeError> {
    let unique: BTreeSet<_> = dependencies.iter().copied().collect();
    if !valid_digest(header_digest)
        || ContentDigest::sha256(&header_bytes) != header_digest
        || unique.len() != dependencies.len()
        || unique.contains(&header_digest)
        || !unique.iter().copied().all(valid_digest)
    {
        return Err(corrupt("native explanation dependency closure is invalid").into());
    }
    if unique.len() >= MAX_LIVE_EXPLANATION_OBJECTS
        || header_bytes.len() > MAX_LIVE_EXPLANATION_BYTES
    {
        return Err(RecordedDecodeError::Limit);
    }
    let mut remaining = MAX_LIVE_EXPLANATION_BYTES - header_bytes.len();
    let mut objects = vec![(header_digest, header_bytes)];
    for digest in unique {
        if remaining == 0 {
            return Err(RecordedDecodeError::Limit);
        }
        let bytes = read(digest, remaining)?;
        remaining = remaining
            .checked_sub(bytes.len())
            .ok_or(RecordedDecodeError::Limit)?;
        if ContentDigest::sha256(&bytes) != digest {
            return Err(corrupt("native explanation dependency bytes changed").into());
        }
        objects.push((digest, bytes));
    }
    Ok(objects)
}

fn seal_projection(
    anchor: &LedgerAnchor,
    current_revision: ContentDigest,
    producer_revision: ContentDigest,
    explanation_digest: ContentDigest,
    objects: &[(ContentDigest, Vec<u8>)],
    privacy: &[NativeExplanationPrivacyBinding],
    pointers: &[ContentDigest],
) -> Result<ContentDigest, RecordedDecodeError> {
    let mut e = CanonicalEncoder::new();
    e.text("fss.canonical.v1");
    e.text(PROJECTION_DOMAIN);
    anchor.encode_canonical(&mut e);
    e.digest(current_revision);
    e.digest(producer_revision);
    e.digest(explanation_digest);
    // Hash all canonical preimages, not counts or a generic calibrated Boolean. The exact
    // verifier already binds these bytes to the typed observations and fusion projection.
    let objects: BTreeMap<_, _> = objects
        .iter()
        .map(|(digest, bytes)| (*digest, bytes))
        .collect();
    e.u64(objects.len() as u64);
    for (digest, bytes) in objects {
        e.digest(digest);
        e.bytes(bytes);
    }
    e.u64(privacy.len() as u64);
    for binding in privacy {
        e.text(binding.sensor_id.as_str());
        e.bool(binding.policy_digest.is_some());
        if let Some(digest) = binding.policy_digest {
            e.digest(digest);
        }
        e.bool(binding.policy_generation.is_some());
        if let Some(generation) = binding.policy_generation {
            e.u64(generation);
        }
        e.digest(binding.binding_digest);
    }
    e.u64(pointers.len() as u64);
    for digest in pointers {
        e.digest(*digest);
    }
    Ok(ContentDigest::sha256(&e.finish_checked()?))
}
