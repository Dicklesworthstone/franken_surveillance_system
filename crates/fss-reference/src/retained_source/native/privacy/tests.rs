#![forbid(unsafe_code)]
//! Exact existing daemon privacy bytes, current policy checks and shared reader bounds.

use std::collections::BTreeMap;

use super::*;
use crate::ingest::live_corroborate::{BoundedCaptureInterval, ClockBasis};
use crate::ingest::privacy_mask::{PrivacyMaskPolicy, RetainedMaskPolicy};

type Test = Result<(), Box<dyn std::error::Error>>;

struct Fixture {
    observation: LiveObservation,
    binding: MaskBinding,
    frame: FrameProof,
    model_base: ContentDigest,
    cascade_base: ContentDigest,
    objects: BTreeMap<ContentDigest, Vec<u8>>,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let policy = PrivacyMaskPolicy::new(
            SensorId::parse("sensor:privacy-reader")?,
            [100, 100],
            &[[0, 0, 40, 100]],
        )?;
        let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            digest: policy.digest(),
            policy,
            generation: 7,
        }));
        let model_base = ContentDigest::sha256(b"exact base model receipt");
        let cascade_base = ContentDigest::sha256(b"exact base cascade receipt");
        let observation = LiveObservation {
            sensor_id: "sensor:privacy-reader".to_owned(),
            stream_id: "stream:privacy-reader".to_owned(),
            zone_id: "driveway".to_owned(),
            track_id: 3,
            foot_px: Some([70.0, 80.0]),
            class_label: "person".to_owned(),
            score_ppm: 700_000,
            bounded_capture: BoundedCaptureInterval::new(
                100,
                110,
                ClockBasis::BoundedReceiveEnvelope,
            )?,
            source_capsule_digest: ContentDigest::sha256(b"original encoded frame"),
            model_receipt_digest: model_base,
            cascade_receipt_digest: cascade_base,
        };
        let frame = FrameProof {
            sensor_id: SensorId::parse(&observation.sensor_id)?,
            stream_id: StreamId::parse(&observation.stream_id)?,
            stream_generation: 1,
            frame_sequence: 4,
            source_digest: observation.source_capsule_digest,
            dimensions: [100, 100],
            channels: 3,
            policy_digest: binding.policy_digest().ok_or("missing policy")?,
            policy_generation: 7,
            mask_binding_digest: binding.digest(),
            masked_pixels_digest: ContentDigest::sha256(b"privacy projected model input"),
        };
        let mut fixture = Self {
            observation,
            binding,
            frame,
            model_base,
            cascade_base,
            objects: BTreeMap::new(),
        };
        fixture.bind_frame(fixture.frame.encode());
        Ok(fixture)
    }

    fn bind_frame(&mut self, bytes: Vec<u8>) {
        let frame = ContentDigest::sha256(&bytes);
        let model = lineage_bytes("daemon_model_receipt", self.model_base, frame);
        let cascade = lineage_bytes("daemon_cascade_receipt", self.cascade_base, frame);
        self.observation.model_receipt_digest = ContentDigest::sha256(&model);
        self.observation.cascade_receipt_digest = ContentDigest::sha256(&cascade);
        self.objects = BTreeMap::from([
            (frame, bytes),
            (self.observation.model_receipt_digest, model),
            (self.observation.cascade_receipt_digest, cascade),
        ]);
    }

    fn verify(&self) -> Result<VerifiedObservationPrivacy, PrivacyMaskError> {
        verify_observation_privacy(&self.observation, &self.binding, |digest, maximum| {
            let bytes = self
                .objects
                .get(&digest)
                .ok_or(PrivacyMaskError::InvalidRecord)?;
            assert!(bytes.len() <= maximum);
            Ok(bytes.clone())
        })
    }
}

#[test]
fn existing_daemon_lineage_binds_current_policy_and_exposes_all_deletion_references() -> Test {
    let fixture = Fixture::new()?;
    let result = fixture.verify()?;
    assert_eq!(result.binding_digest, fixture.binding.digest());
    assert_eq!(result.policy_digest, fixture.binding.policy_digest());
    assert_eq!(result.policy_generation, Some(7));
    assert_eq!(
        result.frame_receipt_digest,
        Some(ContentDigest::sha256(&fixture.frame.encode()))
    );
    assert_eq!(result.proof_digests.len(), 3);
    assert!(result.spatial_visible);
    for digest in [
        fixture.observation.source_capsule_digest,
        fixture.observation.model_receipt_digest,
        fixture.observation.cascade_receipt_digest,
        fixture.model_base,
        fixture.cascade_base,
        fixture.frame.masked_pixels_digest,
    ] {
        assert!(result.referenced_digests.contains(&digest));
    }
    assert!(
        result
            .proof_digests
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        result
            .referenced_digests
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    Ok(())
}

#[test]
fn no_policy_preserves_logical_references_without_inventing_model_preimages() -> Test {
    let mut fixture = Fixture::new()?;
    fixture.observation.model_receipt_digest = fixture.model_base;
    fixture.observation.cascade_receipt_digest = fixture.cascade_base;
    let result =
        verify_observation_privacy(&fixture.observation, &MaskBinding::NoPolicy, |_, _| {
            Err(PrivacyMaskError::InvalidRecord)
        })?;
    assert!(result.proof_digests.is_empty());
    assert_eq!(result.frame_receipt_digest, None);
    assert_eq!(result.policy_generation, None);
    assert_eq!(result.referenced_digests.len(), 3);
    assert!(result.spatial_visible);
    Ok(())
}

#[test]
fn source_stream_policy_generation_and_dimensions_cannot_be_rebound() -> Test {
    for fault in 0..10 {
        let mut fixture = Fixture::new()?;
        match fault {
            0 => fixture.frame.sensor_id = SensorId::parse("sensor:other")?,
            1 => fixture.frame.stream_id = StreamId::parse("stream:other")?,
            2 => fixture.frame.source_digest = ContentDigest::sha256(b"other source"),
            3 => fixture.frame.policy_generation += 1,
            4 => fixture.frame.policy_digest = ContentDigest::sha256(b"other policy"),
            5 => fixture.frame.mask_binding_digest = MaskBinding::NoPolicy.digest(),
            6 => fixture.frame.dimensions = [101, 100],
            7 => fixture.frame.channels = 2,
            8 => fixture.frame.stream_generation = 0,
            _ => fixture.frame.frame_sequence = 0,
        }
        fixture.bind_frame(fixture.frame.encode());
        assert!(fixture.verify().is_err(), "privacy lineage fault {fault}");
    }
    Ok(())
}

#[test]
fn model_and_cascade_require_original_matching_privacy_frame_preimages() -> Test {
    let mut fixture = Fixture::new()?;
    let mut changed = fixture.frame.clone();
    changed.frame_sequence += 1;
    let other_bytes = changed.encode();
    let other_frame = ContentDigest::sha256(&other_bytes);
    let cascade = lineage_bytes("daemon_cascade_receipt", fixture.cascade_base, other_frame);
    fixture.observation.cascade_receipt_digest = ContentDigest::sha256(&cascade);
    fixture.objects.insert(other_frame, other_bytes);
    fixture
        .objects
        .insert(fixture.observation.cascade_receipt_digest, cascade);
    assert!(
        fixture.verify().is_err(),
        "two different masked frames cannot share one observation"
    );

    let mut fixture = Fixture::new()?;
    let frame = ContentDigest::sha256(&fixture.frame.encode());
    fixture.objects.remove(&frame);
    assert!(
        fixture.verify().is_err(),
        "missing frame proof must not be reconstructed"
    );
    let mut fixture = Fixture::new()?;
    let wrong = lineage_bytes("daemon_cascade_receipt", fixture.model_base, frame);
    fixture.observation.model_receipt_digest = ContentDigest::sha256(&wrong);
    fixture
        .objects
        .insert(fixture.observation.model_receipt_digest, wrong);
    assert!(
        fixture.verify().is_err(),
        "lineage labels are distinct proof roles"
    );
    Ok(())
}

#[test]
fn spatial_projection_is_withheld_for_current_masked_or_outside_coordinates() -> Test {
    for (point, visible) in [
        ([30.0, 80.0], false),
        ([40.0, 80.0], true),
        ([70.0, 80.0], true),
        ([-1.0, 80.0], false),
        ([70.0, 101.0], false),
    ] {
        let mut fixture = Fixture::new()?;
        fixture.observation.foot_px = Some(point);
        assert_eq!(fixture.verify()?.spatial_visible, visible);
    }
    let mut fixture = Fixture::new()?;
    if let MaskBinding::Policy(policy) = &mut fixture.binding {
        policy.generation += 1;
    }
    assert!(
        fixture.verify().is_err(),
        "a newer policy epoch cannot inherit old visibility"
    );
    Ok(())
}

#[test]
fn privacy_proof_reads_are_bounded_and_corruption_or_trailing_bytes_refuse() -> Test {
    let fixture = Fixture::new()?;
    let mut limits = Vec::new();
    let result =
        verify_observation_privacy(&fixture.observation, &fixture.binding, |digest, maximum| {
            limits.push(maximum);
            fixture
                .objects
                .get(&digest)
                .cloned()
                .ok_or(PrivacyMaskError::InvalidRecord)
        })?;
    assert!(result.spatial_visible);
    assert_eq!(
        limits,
        vec![MAX_LINEAGE_BYTES, MAX_LINEAGE_BYTES, MAX_FRAME_PROOF_BYTES]
    );
    assert!(
        verify_observation_privacy(&fixture.observation, &fixture.binding, |_, maximum| {
            Ok(vec![0; maximum + 1])
        })
        .is_err()
    );
    assert!(
        verify_observation_privacy(&fixture.observation, &fixture.binding, |digest, _| {
            let mut bytes = fixture
                .objects
                .get(&digest)
                .cloned()
                .ok_or(PrivacyMaskError::InvalidRecord)?;
            if let Some(byte) = bytes.last_mut() {
                *byte ^= 1;
            }
            Ok(bytes)
        })
        .is_err()
    );
    let mut fixture = Fixture::new()?;
    let mut bytes = fixture.frame.encode();
    bytes.push(0);
    fixture.bind_frame(bytes);
    assert!(
        fixture.verify().is_err(),
        "canonical frame parser must consume all bytes"
    );
    Ok(())
}
