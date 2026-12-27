#![forbid(unsafe_code)]
//! Applies the native authority snapshot before either stage of live perception.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fss_core::{CanonicalEncoder, ContentDigest, ContractError, SensorId, StreamId};
use fss_reference::ingest::live_corroborate::LiveObservation;
use fss_reference::ingest::model_pool::{FramePixelInput, ModelDetectionSummary, ModelPoolError};
use fss_reference::ingest::privacy_mask::{
    ColorimetrySpec, MaskBinding, MaskedFrameView, PrivacyMaskError, SealedRawFrame, lineage_bytes,
    lineage_digest,
};

use super::{PerceptionEngine, PerceptionTickOutcome, tracking_error};
use crate::calibration::calibrated_epoch_bytes;
use crate::{CameraFrame, DaemonError};

/// Canonical frame derivative proof, including the exact retained policy generation.
pub const PRIVACY_FRAME_DOMAIN: &str = "fss.daemon.privacy_frame.v1";
/// Canonical binding of an unchanged C5 batch to all its frame derivative proofs.
pub const PRIVACY_PERCEPTION_DOMAIN: &str = "fss.daemon.privacy_perception.v1";

// Native polling admits at most 128 frames from each of 64 registered cameras. Bound
// proof metadata as well as pixels before allocating or performing privacy work.
const MAX_PRIVACY_FRAMES_PER_EPOCH: usize = 8_192;

/// A privacy derivative consumed by the cascade, never a replacement source capsule.
/// Its canonical bytes are sufficient to reconstruct its digest without source pixels.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerceptionPrivacyReceipt {
    /// Originating camera whose authority was resolved.
    pub sensor_id: SensorId,
    /// Original stream identity.
    pub stream_id: StreamId,
    /// Original reconnect generation.
    pub stream_generation: u64,
    /// Original sequence within that generation.
    pub frame_sequence: u64,
    /// Original immutable encoded source digest.
    pub source_digest: ContentDigest,
    /// Actual decoded dimensions used for mask enforcement.
    pub dimensions: [u32; 2],
    /// Packed input channel count: one luma or three RGB channels.
    pub channels: u8,
    /// Exact retained canonical policy payload digest.
    pub policy_digest: ContentDigest,
    /// Exact ledger generation of the sensor's privacy policy.
    pub policy_generation: u64,
    /// Existing canonical MaskBinding identity.
    pub mask_binding_digest: ContentDigest,
    /// Digest of the masked bytes supplied to both stages and stored as the baseline.
    pub masked_pixels_digest: ContentDigest,
    /// SHA-256 of [Self::to_bytes], excluding this self-digest field.
    pub receipt_digest: ContentDigest,
}

impl PerceptionPrivacyReceipt {
    fn encode(&self) -> Result<Vec<u8>, DaemonError> {
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.canonical.v1");
        encoder.text(PRIVACY_FRAME_DOMAIN);
        encoder.text(self.sensor_id.as_str());
        encoder.text(self.stream_id.as_str());
        encoder.u64(self.stream_generation);
        encoder.u64(self.frame_sequence);
        encoder.digest(self.source_digest);
        encoder.u32(self.dimensions[0]);
        encoder.u32(self.dimensions[1]);
        encoder.u8(self.channels);
        encoder.digest(self.policy_digest);
        encoder.u64(self.policy_generation);
        encoder.digest(self.mask_binding_digest);
        encoder.digest(self.masked_pixels_digest);
        Ok(encoder.finish_checked()?)
    }

    /// Checked canonical proof bytes whose SHA-256 is [Self::receipt_digest].
    pub fn to_bytes(&self) -> Result<Vec<u8>, DaemonError> {
        let bytes = self.encode()?;
        if ContentDigest::sha256(&bytes) != self.receipt_digest {
            return Err(PrivacyMaskError::InvalidRecord.into());
        }
        Ok(bytes)
    }

    pub(super) fn bind_observation(&self, observation: &mut LiveObservation) {
        observation.model_receipt_digest = lineage_digest(
            "daemon_model_receipt",
            observation.model_receipt_digest,
            self.receipt_digest,
        );
        observation.cascade_receipt_digest = lineage_digest(
            "daemon_cascade_receipt",
            observation.cascade_receipt_digest,
            self.receipt_digest,
        );
    }
}

impl PerceptionTickOutcome {
    /// Canonical epoch proof to retain alongside events or an explicit operator probe.
    /// No-policy epochs return None; sampling/calibration wrappers are verified separately.
    pub fn privacy_receipt_bytes(&self) -> Result<Option<Vec<u8>>, DaemonError> {
        let bytes = epoch_bytes(self.batch_receipt.batch_digest, &self.privacy_receipts)?;
        let base = bytes
            .as_ref()
            .map_or(self.batch_receipt.batch_digest, |bytes| {
                ContentDigest::sha256(bytes)
            });
        let base = match &self.sampling_receipt {
            Some(receipt) if receipt.verifies(base) => receipt.receipt_digest,
            Some(_) => return Err(PrivacyMaskError::InvalidRecord.into()),
            None => base,
        };
        let expected = match &self.detector_calibration {
            Some(profile) => ContentDigest::sha256(&calibrated_epoch_bytes(
                base,
                profile.digest(),
                self.detector_calibration_active,
            )),
            None if !self.detector_calibration_active => base,
            None => return Err(PrivacyMaskError::InvalidRecord.into()),
        };
        if expected != self.receipt_digest {
            return Err(PrivacyMaskError::InvalidRecord.into());
        }
        Ok(bytes)
    }

    /// Content-addressed metadata required to resolve emitted privacy, sampling and calibration
    /// identities: epoch/frame proofs, model/cascade lineage, and the declared profile.
    /// Sorted and deduplicated by digest. Legacy no-policy epochs retain no extra objects.
    pub fn retained_privacy_objects(&self) -> Result<Vec<(ContentDigest, Vec<u8>)>, DaemonError> {
        let epoch = self.privacy_receipt_bytes()?;
        let mut objects = BTreeMap::new();
        let privacy_base = epoch
            .as_ref()
            .map_or(self.batch_receipt.batch_digest, |bytes| {
                ContentDigest::sha256(bytes)
            });
        let base = if let Some(receipt) = &self.sampling_receipt {
            objects.insert(receipt.receipt_digest, receipt.to_bytes());
            receipt.receipt_digest
        } else {
            privacy_base
        };
        if let Some(profile) = &self.detector_calibration {
            objects.insert(profile.digest(), profile.to_bytes());
            objects.insert(
                self.receipt_digest,
                calibrated_epoch_bytes(base, profile.digest(), self.detector_calibration_active),
            );
        }
        let Some(epoch) = epoch else {
            return Ok(objects.into_iter().collect());
        };
        objects.insert(privacy_base, epoch);
        if self.batch_receipt.frames.len() > MAX_PRIVACY_FRAMES_PER_EPOCH {
            return Err(PrivacyMaskError::InvalidRecord.into());
        }
        let mut frames = BTreeMap::new();
        for receipt in &self.batch_receipt.frames {
            if frames
                .insert((&receipt.sensor_id, receipt.frame_sequence), receipt)
                .is_some()
            {
                return Err(PrivacyMaskError::InvalidRecord.into());
            }
        }
        for privacy in &self.privacy_receipts {
            objects.insert(privacy.receipt_digest, privacy.to_bytes()?);
            let receipt = frames
                .get(&(&privacy.sensor_id, privacy.frame_sequence))
                .filter(|receipt| receipt.source_digest == privacy.source_digest)
                .ok_or(PrivacyMaskError::InvalidRecord)?;
            for (label, base) in [
                (
                    "daemon_model_receipt",
                    receipt
                        .inference_output_digest
                        .unwrap_or(receipt.receipt_digest),
                ),
                ("daemon_cascade_receipt", receipt.receipt_digest),
            ] {
                let bytes = lineage_bytes(label, base, privacy.receipt_digest);
                let digest = lineage_digest(label, base, privacy.receipt_digest);
                if ContentDigest::sha256(&bytes) != digest {
                    return Err(PrivacyMaskError::InvalidRecord.into());
                }
                objects.insert(digest, bytes);
            }
        }
        Ok(objects.into_iter().collect())
    }
}

fn epoch_bytes(
    batch: ContentDigest,
    receipts: &[PerceptionPrivacyReceipt],
) -> Result<Option<Vec<u8>>, DaemonError> {
    if receipts.is_empty() {
        return Ok(None);
    }
    if receipts.len() > MAX_PRIVACY_FRAMES_PER_EPOCH
        || receipts.windows(2).any(|pair| {
            (&pair[0].sensor_id, pair[0].frame_sequence)
                >= (&pair[1].sensor_id, pair[1].frame_sequence)
        })
    {
        return Err(PrivacyMaskError::InvalidRecord.into());
    }
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.canonical.v1");
    encoder.text(PRIVACY_PERCEPTION_DOMAIN);
    encoder.digest(batch);
    encoder.u64(receipts.len() as u64);
    for receipt in receipts {
        encoder.bytes(&receipt.to_bytes()?);
    }
    Ok(Some(encoder.finish_checked()?))
}

pub(super) fn batch_digest(
    batch: ContentDigest,
    receipts: &[PerceptionPrivacyReceipt],
) -> Result<ContentDigest, DaemonError> {
    Ok(epoch_bytes(batch, receipts)?
        .as_ref()
        .map_or(batch, |bytes| ContentDigest::sha256(bytes)))
}

impl PerceptionEngine {
    /// Installs one complete, verified native authority snapshot. Every registered camera,
    /// including cameras absent from this epoch, needs an explicit binding. A changed policy
    /// or generation discards that camera's baseline and cross-camera observations.
    /// Construction and manifest reload require a new synchronization before inference.
    pub fn synchronize_privacy(
        &mut self,
        bindings: &BTreeMap<SensorId, MaskBinding>,
    ) -> Result<(), DaemonError> {
        if let Err(error) = self.validate_privacy_bindings(bindings) {
            self.invalidate_privacy()?;
            return Err(error);
        }
        let changed: Vec<_> = self
            .stream_registrations
            .iter()
            .filter(|registration| {
                self.privacy_bindings.get(&registration.sensor_id)
                    != bindings.get(&registration.sensor_id)
            })
            .cloned()
            .collect();
        // An interrupted reset must never leave the previous authority usable.
        self.privacy_bindings.clear();
        for registration in changed {
            self.corroborator
                .invalidate_observations(registration.sensor_id.as_str())?;
            self.tracking
                .invalidate_sensor(&registration.sensor_id)
                .map_err(tracking_error)?;
            self.model_engine
                .cascade_mut()
                .register_stream(registration)?;
        }
        self.refresh_detector_calibration(bindings)?;
        self.privacy_bindings = bindings.clone();
        Ok(())
    }

    /// Fails closed after a resolver or publication revalidation refusal. No later frame
    /// can reuse the invalidated authority, motion reference, or matching window.
    /// Clock evidence is retained when calibration applicability is unchanged. An applicability
    /// change starts fresh conservative clock models along with the new matching scope.
    pub fn invalidate_privacy(&mut self) -> Result<(), DaemonError> {
        self.privacy_bindings.clear();
        self.refresh_detector_calibration(&BTreeMap::new())?;
        for registration in &self.stream_registrations {
            self.corroborator
                .invalidate_observations(registration.sensor_id.as_str())?;
            self.tracking
                .invalidate_sensor(&registration.sensor_id)
                .map_err(tracking_error)?;
            self.model_engine
                .cascade_mut()
                .register_stream(registration.clone())?;
        }
        Ok(())
    }

    fn validate_privacy_bindings(
        &self,
        bindings: &BTreeMap<SensorId, MaskBinding>,
    ) -> Result<(), DaemonError> {
        if bindings.len() != self.stream_registrations.len() {
            return Err(PrivacyMaskError::InvalidRecord.into());
        }
        for registration in &self.stream_registrations {
            let sensor = &registration.sensor_id;
            let binding = bindings
                .get(sensor)
                .ok_or(PrivacyMaskError::InvalidRecord)?;
            if let MaskBinding::Policy(retained) = binding {
                if retained.generation == 0
                    || retained.policy.sensor_id() != sensor
                    || retained.policy.digest() != retained.digest
                {
                    return Err(PrivacyMaskError::InvalidRecord.into());
                }
                if retained.policy.resolution() != registration.dimensions {
                    return Err(PrivacyMaskError::ResolutionMismatch {
                        declared: retained.policy.resolution(),
                        decoded: registration.dimensions,
                    }
                    .into());
                }
            }
        }
        Ok(())
    }

    pub(super) fn preflight_privacy(&self, frames: &[Arc<CameraFrame>]) -> Result<(), DaemonError> {
        self.validate_privacy_bindings(&self.privacy_bindings)?;
        if frames.len() > MAX_PRIVACY_FRAMES_PER_EPOCH {
            return Err(PrivacyMaskError::Contract(ContractError::BudgetExhausted).into());
        }
        let budget = self.model_engine.scheduler().config();
        let mut input_bytes = 0_u64;
        let mut privacy_work = 0_u64;
        let mut seen = BTreeSet::new();
        for frame in frames {
            self.scalar_cx
                .checkpoint("daemon_privacy_preflight")
                .map_err(ModelPoolError::from)?;
            let binding = self
                .privacy_bindings
                .get(&frame.sensor_id)
                .ok_or(PrivacyMaskError::InvalidRecord)?;
            frame.pixels.validate(frame.dimensions)?;
            if !seen.insert((&frame.sensor_id, frame.sequence)) {
                return Err(ModelPoolError::DuplicateFrame {
                    sensor_id: frame.sensor_id.as_str().to_owned(),
                    frame_sequence: frame.sequence,
                }
                .into());
            }
            input_bytes = input_bytes
                .checked_add(frame.pixels.as_bytes().len() as u64)
                .ok_or(PrivacyMaskError::Contract(ContractError::BudgetExhausted))?;
            if let Some(policy) = binding.policy() {
                if policy.resolution() != frame.dimensions {
                    return Err(PrivacyMaskError::ResolutionMismatch {
                        declared: policy.resolution(),
                        decoded: frame.dimensions,
                    }
                    .into());
                }
                // One clone plus one digest pass and every region write (including
                // overlap) are bounded before any derivative is allocated.
                let writes: u64 = policy
                    .regions()
                    .iter()
                    .map(|region| u64::from(region.width()) * u64::from(region.height()))
                    .sum();
                let work = (frame.pixels.as_bytes().len() as u64) * 2
                    + writes * frame.pixels.channels() as u64;
                privacy_work = privacy_work
                    .checked_add(work)
                    .ok_or(PrivacyMaskError::Contract(ContractError::BudgetExhausted))?;
            }
            if input_bytes > budget.max_memory_bytes as u64
                || input_bytes > budget.budget_vector.bytes
                || privacy_work > budget.max_work_units_per_epoch
            {
                return Err(PrivacyMaskError::Contract(ContractError::BudgetExhausted).into());
            }
        }
        Ok(())
    }

    /// Seals a decoded [`CameraFrame`] through the authoritative privacy mask into a zero-copy
    /// [`Arc<MaskedFrameView>`] (`RC-21`, `INV-017`), returning the canonical derivative proof
    /// whenever a retained privacy mask policy applies.
    pub fn mask_frame_view(
        &self,
        frame: &CameraFrame,
        mask_epoch: u64,
    ) -> Result<(Arc<MaskedFrameView>, Option<PerceptionPrivacyReceipt>), DaemonError> {
        self.scalar_cx
            .checkpoint("daemon_privacy_mask")
            .map_err(ModelPoolError::from)?;
        let binding = self
            .privacy_bindings
            .get(&frame.sensor_id)
            .ok_or(PrivacyMaskError::InvalidRecord)?;
        let (sealed, channels) = match &frame.pixels {
            FramePixelInput::Luma { pixels } => (
                SealedRawFrame::from_luma(
                    frame.sensor_id.clone(),
                    frame.source_digest,
                    1,
                    ColorimetrySpec::Bt709Limited,
                    frame.dimensions,
                    frame.sequence,
                    frame.host_receive_ns,
                    pixels.clone(),
                )?,
                1_u8,
            ),
            FramePixelInput::Rgb { pixels } => (
                SealedRawFrame::from_rgb(
                    frame.sensor_id.clone(),
                    frame.source_digest,
                    1,
                    ColorimetrySpec::Bt709Full,
                    frame.dimensions,
                    frame.sequence,
                    frame.host_receive_ns,
                    pixels.clone(),
                )?,
                3_u8,
            ),
        };
        let view = sealed.seal_for_stream(
            binding,
            mask_epoch,
            frame.stream_generation,
            frame.media_pts_ns,
        )?;
        let MaskBinding::Policy(retained) = binding else {
            return Ok((view, None));
        };
        self.scalar_cx
            .checkpoint("daemon_privacy_digest")
            .map_err(ModelPoolError::from)?;
        let masked_pixels_digest = if channels == 1 {
            view.masked_luma_digest()
        } else {
            view.masked_rgb_digest()
        };
        let mut receipt = PerceptionPrivacyReceipt {
            sensor_id: frame.sensor_id.clone(),
            stream_id: frame.stream_id.clone(),
            stream_generation: frame.stream_generation,
            frame_sequence: frame.sequence,
            source_digest: frame.source_digest,
            dimensions: frame.dimensions,
            channels,
            policy_digest: retained.digest,
            policy_generation: retained.generation,
            mask_binding_digest: binding.digest(),
            masked_pixels_digest,
            receipt_digest: masked_pixels_digest,
        };
        receipt.receipt_digest = ContentDigest::sha256(&receipt.encode()?);
        Ok((view, Some(receipt)))
    }

    #[cfg(test)]
    pub(super) fn mask_frame(
        &self,
        frame: &CameraFrame,
    ) -> Result<(FramePixelInput, Option<PerceptionPrivacyReceipt>), DaemonError> {
        let (pixels, _view, receipt) = self.mask_frame_with_epoch(frame, None)?;
        Ok((pixels, receipt))
    }

    pub(super) fn mask_frame_with_epoch(
        &self,
        frame: &CameraFrame,
        epoch_override: Option<u64>,
    ) -> Result<
        (
            FramePixelInput,
            Arc<MaskedFrameView>,
            Option<PerceptionPrivacyReceipt>,
        ),
        DaemonError,
    > {
        let mask_epoch = epoch_override.unwrap_or_else(|| {
            self.privacy_bindings
                .get(&frame.sensor_id)
                .map(|binding| match binding {
                    MaskBinding::NoPolicy => 0,
                    MaskBinding::Policy(retained) => retained.generation,
                })
                .unwrap_or(0)
        });
        let (view, receipt) = self.mask_frame_view(frame, mask_epoch)?;
        let pixels = match &frame.pixels {
            FramePixelInput::Luma { .. } => FramePixelInput::Luma {
                pixels: view.masked_luma().to_vec(),
            },
            FramePixelInput::Rgb { .. } => FramePixelInput::Rgb {
                pixels: view.masked_rgb().to_vec(),
            },
        };
        Ok((pixels, view, receipt))
    }

    pub(super) fn validate_frame_privacy_receipt(
        &self,
        frame: &CameraFrame,
        receipt: Option<&PerceptionPrivacyReceipt>,
    ) -> Result<(), DaemonError> {
        let binding = self
            .privacy_bindings
            .get(&frame.sensor_id)
            .ok_or(PrivacyMaskError::InvalidRecord)?;
        match (binding, receipt) {
            (MaskBinding::NoPolicy, None) => Ok(()),
            (MaskBinding::Policy(retained), Some(receipt))
                if receipt.sensor_id == frame.sensor_id
                    && receipt.stream_id == frame.stream_id
                    && receipt.stream_generation == frame.stream_generation
                    && receipt.frame_sequence == frame.sequence
                    && receipt.source_digest == frame.source_digest
                    && receipt.dimensions == frame.dimensions
                    && receipt.channels as usize == frame.pixels.channels()
                    && receipt.policy_digest == retained.digest
                    && receipt.policy_generation == retained.generation
                    && receipt.mask_binding_digest == binding.digest() =>
            {
                receipt.to_bytes()?;
                Ok(())
            }
            _ => Err(PrivacyMaskError::InvalidRecord.into()),
        }
    }

    pub(super) fn detection_is_visible(
        &self,
        frame: &CameraFrame,
        detection: &ModelDetectionSummary,
    ) -> Result<bool, DaemonError> {
        let binding = self
            .privacy_bindings
            .get(&frame.sensor_id)
            .ok_or(PrivacyMaskError::InvalidRecord)?;
        let Some(policy) = binding.policy() else {
            return Ok(true);
        };
        let [left, top, right, bottom] = detection.bounds;
        if left >= right
            || top >= bottom
            || u64::from(right) > u64::from(frame.dimensions[0]) * 256
            || u64::from(bottom) > u64::from(frame.dimensions[1]) * 256
        {
            return Ok(false);
        }
        // Round outward: a subpixel box touching any hidden sample cannot be used
        // as evidence of a person/object inside that private region.
        let [x, y] = [left / 256, top / 256];
        let [right, bottom] = [right.div_ceil(256), bottom.div_ceil(256)];
        Ok(!policy.regions().iter().any(|region| {
            x < region.x() + region.width()
                && region.x() < right
                && y < region.y() + region.height()
                && region.y() < bottom
        }))
    }
}
