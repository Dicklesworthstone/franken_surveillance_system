#![forbid(unsafe_code)]
//! Shared verification of retained daemon privacy lineage. Callers own bounded custody reads
//! and deletion checks; this decoder never reconstructs missing proof bytes.

use std::collections::BTreeSet;

use fss_core::{
    CanonicalDecoder, CanonicalEncoder, ContentDigest, DigestAlgorithm, SensorId, StreamId,
};

use crate::ingest::live_corroborate::LiveObservation;
use crate::ingest::privacy_mask::{MaskBinding, PrivacyMaskError, lineage_bytes};

const MAX_LINEAGE_BYTES: usize = 1_024;
const MAX_FRAME_PROOF_BYTES: usize = 4_096;
const FRAME_DOMAIN: &str = "fss.daemon.privacy_frame.v1";

/// Exact current privacy binding established for one retained native observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedObservationPrivacy {
    /// Current canonical mask binding, including the explicit no-policy marker.
    pub binding_digest: ContentDigest,
    /// Current policy payload identity, when a policy exists.
    pub policy_digest: Option<ContentDigest>,
    /// Current native policy declaration generation.
    pub policy_generation: Option<u64>,
    /// Original retained daemon privacy-frame proof, when masking was required.
    pub frame_receipt_digest: Option<ContentDigest>,
    /// Sorted unique proof objects actually opened by this verifier.
    pub proof_digests: Vec<ContentDigest>,
    /// All source, model and privacy references whose deletion authority callers must check.
    pub referenced_digests: Vec<ContentDigest>,
    /// Whether image-space coordinates may be exposed at this current binding.
    pub spatial_visible: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FrameProof {
    sensor_id: SensorId,
    stream_id: StreamId,
    stream_generation: u64,
    frame_sequence: u64,
    source_digest: ContentDigest,
    dimensions: [u32; 2],
    channels: u8,
    policy_digest: ContentDigest,
    policy_generation: u64,
    mask_binding_digest: ContentDigest,
    masked_pixels_digest: ContentDigest,
}

impl FrameProof {
    fn decode(bytes: &[u8]) -> Result<Self, PrivacyMaskError> {
        let mut d = CanonicalDecoder::new(bytes);
        if d.text()? != "fss.canonical.v1" || d.text()? != FRAME_DOMAIN {
            return Err(PrivacyMaskError::InvalidRecord);
        }
        let proof = Self {
            sensor_id: SensorId::parse(d.text()?)?,
            stream_id: StreamId::parse(d.text()?)?,
            stream_generation: d.u64()?,
            frame_sequence: d.u64()?,
            source_digest: d.digest()?,
            dimensions: [d.u32()?, d.u32()?],
            channels: d.u8()?,
            policy_digest: d.digest()?,
            policy_generation: d.u64()?,
            mask_binding_digest: d.digest()?,
            masked_pixels_digest: d.digest()?,
        };
        d.ensure_finished()?;
        if proof.stream_generation == 0
            || proof.frame_sequence == 0
            || proof.policy_generation == 0
            || proof.dimensions.contains(&0)
            || !matches!(proof.channels, 1 | 3)
            || ![
                proof.source_digest,
                proof.policy_digest,
                proof.mask_binding_digest,
                proof.masked_pixels_digest,
            ]
            .into_iter()
            .all(valid_digest)
            || proof.encode() != bytes
        {
            return Err(PrivacyMaskError::InvalidRecord);
        }
        Ok(proof)
    }

    fn encode(&self) -> Vec<u8> {
        let mut e = CanonicalEncoder::new();
        e.text("fss.canonical.v1");
        e.text(FRAME_DOMAIN);
        e.text(self.sensor_id.as_str());
        e.text(self.stream_id.as_str());
        e.u64(self.stream_generation);
        e.u64(self.frame_sequence);
        e.digest(self.source_digest);
        e.u32(self.dimensions[0]);
        e.u32(self.dimensions[1]);
        e.u8(self.channels);
        e.digest(self.policy_digest);
        e.u64(self.policy_generation);
        e.digest(self.mask_binding_digest);
        e.digest(self.masked_pixels_digest);
        e.finish()
    }
}

fn valid_digest(digest: ContentDigest) -> bool {
    digest.algorithm() == DigestAlgorithm::Sha256
        && digest.bytes() != [0; 32]
        && !digest.is_laboratory()
}

fn checked_read(
    read: &mut impl FnMut(ContentDigest, usize) -> Result<Vec<u8>, PrivacyMaskError>,
    digest: ContentDigest,
    maximum: usize,
) -> Result<Vec<u8>, PrivacyMaskError> {
    if !valid_digest(digest) {
        return Err(PrivacyMaskError::InvalidRecord);
    }
    let bytes = read(digest, maximum)?;
    if bytes.len() > maximum || ContentDigest::sha256(&bytes) != digest {
        return Err(PrivacyMaskError::InvalidRecord);
    }
    Ok(bytes)
}

fn lineage(
    bytes: &[u8],
    expected_label: &str,
) -> Result<(ContentDigest, ContentDigest), PrivacyMaskError> {
    let mut d = CanonicalDecoder::new(bytes);
    let _domain = d.text()?;
    let label = d.text()?;
    let base = d.digest()?;
    let frame = d.digest()?;
    d.ensure_finished()?;
    if label != expected_label
        || !valid_digest(base)
        || !valid_digest(frame)
        || lineage_bytes(expected_label, base, frame) != bytes
    {
        return Err(PrivacyMaskError::InvalidRecord);
    }
    Ok((base, frame))
}

/// Verifies the original model and cascade privacy lineage against the current native mask.
///
/// The reader callback must open existing metadata under its own non-refillable allowance.
/// Each lineage is bounded to 1,024 bytes and the shared frame proof to 4,096 bytes before
/// interpretation. Both wrapped receipts must name the same exact sensor, stream, source,
/// policy payload, policy generation and masked frame. NoPolicy requires no fabricated base
/// model preimages. Callers must check permanent deletion for every referenced_digests entry
/// and revalidate their current privacy/custody authority before publishing or returning data.
///
/// A false spatial_visible retains the validated lineage but does not authorize exposing
/// image or derived ground coordinates. Native H2 refuses that complete spatial projection.
pub fn verify_observation_privacy(
    observation: &LiveObservation,
    binding: &MaskBinding,
    mut read: impl FnMut(ContentDigest, usize) -> Result<Vec<u8>, PrivacyMaskError>,
) -> Result<VerifiedObservationPrivacy, PrivacyMaskError> {
    observation
        .validate()
        .map_err(|_| PrivacyMaskError::InvalidRecord)?;
    let mut referenced = BTreeSet::from([
        observation.source_capsule_digest,
        observation.model_receipt_digest,
        observation.cascade_receipt_digest,
    ]);
    if !referenced.iter().copied().all(valid_digest) {
        return Err(PrivacyMaskError::InvalidRecord);
    }
    let mut result = VerifiedObservationPrivacy {
        binding_digest: binding.digest(),
        policy_digest: binding.policy_digest(),
        policy_generation: binding.generation(),
        frame_receipt_digest: None,
        proof_digests: Vec::new(),
        referenced_digests: Vec::new(),
        spatial_visible: true,
    };
    let MaskBinding::Policy(current) = binding else {
        result.referenced_digests = referenced.into_iter().collect();
        return Ok(result);
    };
    if current.generation == 0
        || current.policy.digest() != current.digest
        || current.policy.sensor_id().as_str() != observation.sensor_id
    {
        return Err(PrivacyMaskError::InvalidRecord);
    }

    let model = checked_read(
        &mut read,
        observation.model_receipt_digest,
        MAX_LINEAGE_BYTES,
    )?;
    let cascade = checked_read(
        &mut read,
        observation.cascade_receipt_digest,
        MAX_LINEAGE_BYTES,
    )?;
    let (model_base, frame_digest) = lineage(&model, "daemon_model_receipt")?;
    let (cascade_base, cascade_frame) = lineage(&cascade, "daemon_cascade_receipt")?;
    if frame_digest != cascade_frame {
        return Err(PrivacyMaskError::InvalidRecord);
    }
    let bytes = checked_read(&mut read, frame_digest, MAX_FRAME_PROOF_BYTES)?;
    let frame = FrameProof::decode(&bytes)?;
    if frame.sensor_id.as_str() != observation.sensor_id
        || frame.stream_id.as_str() != observation.stream_id
        || frame.source_digest != observation.source_capsule_digest
        || frame.dimensions != current.policy.resolution()
        || frame.policy_digest != current.digest
        || frame.policy_generation != current.generation
        || frame.mask_binding_digest != binding.digest()
    {
        return Err(PrivacyMaskError::InvalidRecord);
    }
    result.spatial_visible = observation.foot_px.is_none_or(|[u, v]| {
        u >= 0.0
            && v >= 0.0
            && u <= f64::from(frame.dimensions[0])
            && v <= f64::from(frame.dimensions[1])
            && !current.policy.regions().iter().any(|region| {
                u >= f64::from(region.x())
                    && u < f64::from(region.x() + region.width())
                    && v >= f64::from(region.y())
                    && v < f64::from(region.y() + region.height())
            })
    });
    result.frame_receipt_digest = Some(frame_digest);
    result.proof_digests = BTreeSet::from([
        observation.model_receipt_digest,
        observation.cascade_receipt_digest,
        frame_digest,
    ])
    .into_iter()
    .collect();
    referenced.extend([
        model_base,
        cascade_base,
        frame_digest,
        current.digest,
        frame.mask_binding_digest,
        frame.masked_pixels_digest,
    ]);
    result.referenced_digests = referenced.into_iter().collect();
    Ok(result)
}

#[cfg(test)]
mod tests;
