#![forbid(unsafe_code)]
//! Calibration invalidators, cascading extrinsics withdrawal, and two-phase
//! authorized calibration rollback (FSS-091 / `fss-x4a.17.4`, WP-110).
//!
//! Composes directly with FSS-089 ([`IntrinsicsCertificate`]) and FSS-090
//! ([`ExtrinsicsCertificate`]) while honoring the FSS constitution:
//!
//! - **Immutable calibration generations (`INV-004`, `INV-054`):** every staged
//!   calibration generation binds an immutable [`CalibrationGeneration`]
//!   (rejecting floating `"latest"` aliases at both `fss-core` and local guards),
//!   monotonic `sequence_order`, exact physical `DeviceId`, `DeviceGeneration`,
//!   `FirmwareGeneration`, sensor resolution/crop, validity [`CaptureInterval`],
//!   and optional bound [`ExtrinsicsCertificate`] digests.
//! - **Fail-closed invalidators (`RISK-015`, `INV-016`):** runtime probes check
//!   device ID, device generation, firmware generation, image resolution/crop,
//!   time validity, reprojection residual contradictions (via
//!   [`IntrinsicsCertificate::verify_not_contradicted`]), and mount/extrinsics
//!   drift. Any trigger immediately invalidates the active generation, cascades
//!   invalidation to all bound extrinsics, clears [`Self::reader_snapshot`]
//!   (blocking privacy-mask reprojection and metric geometry fail-closed), and
//!   never silently auto-activates a substitute.
//! - **Type-distinct authority and two-phase rollback (`INV-002`, `INV-013`):**
//!   activation, rollback, revocation, and retirement require explicit
//!   [`EffectAuthority`] carrying the required capability and monotonic lease
//!   fence. Rollback remains admissible under `ResourcePressure::Critical`
//!   while refusing incompatible hardware/firmware/resolution targets, revoked
//!   tombstones, and generations below the anti-rollback floor.
//! - **Deterministic crash/restart recovery:** every state mutation appends a
//!   hash-chained [`CalibrationJournalEntry`] replayable byte-identically via
//!   [`CalibrationRollbackManager::replay_journal`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use fss_core::effect::EffectAuthority;
use fss_core::{
    CalibrationGeneration, CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder,
    CaptureInterval, ContentDigest, ContractError, DeviceGeneration, DeviceId, DigestAlgorithm,
    FirmwareGeneration, OperationId, ResourcePressure, TimestampNs,
};

use crate::calibration::{
    CalibrationSample, IntrinsicsCertificate, MAX_IMAGE_DIMENSION_PX,
    MAX_REPROJECTION_TOLERANCE_UPX,
};
use crate::extrinsics::{ExtrinsicsCertificate, MAX_EXTRINSICS_REPROJECTION_TOLERANCE_UPX};

/// Hard upper bound on calibration generations tracked by one manager.
pub const MAX_CALIBRATION_GENERATIONS: usize = 256;
/// Hard upper bound on retained rollback stack depth.
pub const MAX_ROLLBACK_DEPTH: usize = 32;
/// Hard upper bound on bound extrinsics certificates per calibration generation.
pub const MAX_BOUND_EXTRINSICS: usize = 32;
/// Hard upper bound on canonical journal entries retained in memory.
pub const MAX_JOURNAL_ENTRIES: usize = 16_384;
/// Maximum UTF-8 byte length for capability/principal labels.
pub const MAX_LABEL_BYTES: usize = 128;
/// Maximum UTF-8 byte length for reason strings.
pub const MAX_REASON_BYTES: usize = 512;

/// Explicit sensor crop rectangle `[x, y, width, height]` in pixels.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SensorCropRect {
    /// Horizontal origin in pixels.
    pub x: u32,
    /// Vertical origin in pixels.
    pub y: u32,
    /// Crop width in pixels (must be > 0).
    pub width: u32,
    /// Crop height in pixels (must be > 0).
    pub height: u32,
}

impl SensorCropRect {
    /// Validates crop bounds against the sensor's full width and height.
    pub fn validate_within(
        &self,
        sensor_w: u32,
        sensor_h: u32,
    ) -> Result<(), CalibrationRollbackError> {
        if self.width == 0 || self.height == 0 {
            return Err(CalibrationRollbackError::InvalidInput {
                field: "crop",
                detail: "crop width and height must be strictly positive".to_owned(),
            });
        }
        let right = self.x.checked_add(self.width).ok_or_else(|| {
            CalibrationRollbackError::InvalidInput {
                field: "crop",
                detail: "crop x + width overflow".to_owned(),
            }
        })?;
        let bottom = self.y.checked_add(self.height).ok_or_else(|| {
            CalibrationRollbackError::InvalidInput {
                field: "crop",
                detail: "crop y + height overflow".to_owned(),
            }
        })?;
        if right > sensor_w || bottom > sensor_h {
            return Err(CalibrationRollbackError::InvalidInput {
                field: "crop",
                detail: format!(
                    "crop ({}, {}, {}, {}) exceeds sensor bounds {}x{}",
                    self.x, self.y, self.width, self.height, sensor_w, sensor_h
                ),
            });
        }
        Ok(())
    }
}

impl CanonicalEncode for SensorCropRect {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u32(self.x);
        encoder.u32(self.y);
        encoder.u32(self.width);
        encoder.u32(self.height);
    }
}

impl CanonicalDecode for SensorCropRect {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Ok(Self {
            x: decoder.u32()?,
            y: decoder.u32()?,
            width: decoder.u32()?,
            height: decoder.u32()?,
        })
    }
}

/// Immutable binding summary for one extrinsics certificate dependent on an
/// intrinsics generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundExtrinsicsRef {
    /// Extrinsics calibration generation identifier.
    pub extrinsics_generation: CalibrationGeneration,
    /// Cryptographic seal digest of the bound [`ExtrinsicsCertificate`].
    pub extrinsics_digest: ContentDigest,
    /// Peer camera device ID bound by this cross-camera extrinsics certificate.
    pub peer_device_id: DeviceId,
}

impl BoundExtrinsicsRef {
    /// Extracts a verified reference from a live FSS-090 [`ExtrinsicsCertificate`],
    /// checking that it binds `intrinsics` as either source or target camera.
    pub fn from_certificate(
        intrinsics: &IntrinsicsCertificate,
        extrinsics: &ExtrinsicsCertificate,
    ) -> Result<Self, CalibrationRollbackError> {
        let peer_device_id = if extrinsics.source_camera == intrinsics.device_id {
            if extrinsics.source_intrinsics_digest != intrinsics.certificate_digest
                || extrinsics.source_calibration_generation != intrinsics.calibration_generation
                || extrinsics.source_device_generation != intrinsics.device_generation
                || extrinsics.source_firmware_generation != intrinsics.firmware_generation
            {
                return Err(CalibrationRollbackError::ExtrinsicsBindingMismatch {
                    extrinsics_generation: extrinsics.calibration_generation.clone(),
                    detail: "source intrinsics/device/firmware binding mismatch".to_owned(),
                });
            }
            extrinsics.target_camera.clone()
        } else if extrinsics.target_camera == intrinsics.device_id {
            if extrinsics.target_intrinsics_digest != intrinsics.certificate_digest
                || extrinsics.target_calibration_generation != intrinsics.calibration_generation
                || extrinsics.target_device_generation != intrinsics.device_generation
                || extrinsics.target_firmware_generation != intrinsics.firmware_generation
            {
                return Err(CalibrationRollbackError::ExtrinsicsBindingMismatch {
                    extrinsics_generation: extrinsics.calibration_generation.clone(),
                    detail: "target intrinsics/device/firmware binding mismatch".to_owned(),
                });
            }
            extrinsics.source_camera.clone()
        } else {
            return Err(CalibrationRollbackError::ExtrinsicsBindingMismatch {
                extrinsics_generation: extrinsics.calibration_generation.clone(),
                detail: "extrinsics certificate does not reference this intrinsics device"
                    .to_owned(),
            });
        };
        validate_digest("extrinsics_digest", extrinsics.certificate_digest)?;
        Ok(Self {
            extrinsics_generation: extrinsics.calibration_generation.clone(),
            extrinsics_digest: extrinsics.certificate_digest,
            peer_device_id,
        })
    }
}

impl CanonicalEncode for BoundExtrinsicsRef {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.extrinsics_generation.encode_canonical(encoder);
        encoder.digest(self.extrinsics_digest);
        encoder.text(self.peer_device_id.as_str());
    }
}

impl CanonicalDecode for BoundExtrinsicsRef {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let extrinsics_generation = CalibrationGeneration::decode_canonical(decoder)?;
        let extrinsics_digest = decoder.digest()?;
        let peer_device_id = DeviceId::parse(decoder.text()?)?;
        Ok(Self {
            extrinsics_generation,
            extrinsics_digest,
            peer_device_id,
        })
    }
}

/// Immutable, canonical metadata committing one calibration generation
/// (intrinsics + hardware/firmware/resolution/crop + bound extrinsics).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CalibrationGenerationSpec {
    /// Immutable metric calibration generation identifier (never `"latest"`).
    pub calibration_generation: CalibrationGeneration,
    /// Strictly positive monotonic version order (`>= 1`) for anti-rollback floors.
    pub sequence_order: u64,
    /// Physical camera device identifier.
    pub device_id: DeviceId,
    /// Hardware device generation bound to this calibration.
    pub device_generation: DeviceGeneration,
    /// Firmware generation bound to this calibration.
    pub firmware_generation: FirmwareGeneration,
    /// Certified sensor width in pixels.
    pub width_px: u32,
    /// Certified sensor height in pixels.
    pub height_px: u32,
    /// Optional active ROI/crop rectangle bound to this calibration.
    pub expected_crop: Option<SensorCropRect>,
    /// Certified validity interval.
    pub validity: CaptureInterval,
    /// Cryptographic digest of the FSS-089 [`IntrinsicsCertificate`].
    pub intrinsics_digest: ContentDigest,
    /// Bound cross-camera extrinsics that depend on this intrinsics generation.
    pub bound_extrinsics: Vec<BoundExtrinsicsRef>,
}

impl CalibrationGenerationSpec {
    /// Builds a validated spec directly from a sealed FSS-089
    /// [`IntrinsicsCertificate`] and optional FSS-090 [`ExtrinsicsCertificate`]s.
    pub fn from_certificates(
        sequence_order: u64,
        intrinsics: &IntrinsicsCertificate,
        expected_crop: Option<SensorCropRect>,
        extrinsics: &[&ExtrinsicsCertificate],
    ) -> Result<Self, CalibrationRollbackError> {
        if extrinsics.len() > MAX_BOUND_EXTRINSICS {
            return Err(CalibrationRollbackError::CapacityExceeded {
                bound: "MAX_BOUND_EXTRINSICS",
                limit: MAX_BOUND_EXTRINSICS,
            });
        }
        let mut bound_extrinsics = Vec::with_capacity(extrinsics.len());
        for ext in extrinsics {
            bound_extrinsics.push(BoundExtrinsicsRef::from_certificate(intrinsics, ext)?);
        }
        let spec = Self {
            calibration_generation: intrinsics.calibration_generation.clone(),
            sequence_order,
            device_id: intrinsics.device_id.clone(),
            device_generation: intrinsics.device_generation.clone(),
            firmware_generation: intrinsics.firmware_generation.clone(),
            width_px: intrinsics.intrinsics.width_px,
            height_px: intrinsics.intrinsics.height_px,
            expected_crop,
            validity: intrinsics.validity,
            intrinsics_digest: intrinsics.certificate_digest,
            bound_extrinsics,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Validates all bounds, digests, resolution, and crop invariants.
    pub fn validate(&self) -> Result<(), CalibrationRollbackError> {
        if self.sequence_order == 0 {
            return Err(CalibrationRollbackError::InvalidInput {
                field: "sequence_order",
                detail: "must be >= 1".to_owned(),
            });
        }
        if self.width_px == 0
            || self.height_px == 0
            || self.width_px > MAX_IMAGE_DIMENSION_PX
            || self.height_px > MAX_IMAGE_DIMENSION_PX
        {
            return Err(CalibrationRollbackError::InvalidInput {
                field: "resolution",
                detail: format!("dimensions must be in 1..={MAX_IMAGE_DIMENSION_PX}"),
            });
        }
        if let Some(crop) = self.expected_crop {
            crop.validate_within(self.width_px, self.height_px)?;
        }
        validate_digest("intrinsics_digest", self.intrinsics_digest)?;
        if self.bound_extrinsics.len() > MAX_BOUND_EXTRINSICS {
            return Err(CalibrationRollbackError::CapacityExceeded {
                bound: "MAX_BOUND_EXTRINSICS",
                limit: MAX_BOUND_EXTRINSICS,
            });
        }
        for ext in &self.bound_extrinsics {
            validate_digest("extrinsics_digest", ext.extrinsics_digest)?;
        }
        Ok(())
    }

    /// Canonical digest committing every field of this specification.
    #[must_use]
    pub fn spec_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.calibration_generation_spec.v1");
        self.encode_canonical(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }
}

impl CanonicalEncode for CalibrationGenerationSpec {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.calibration_generation.encode_canonical(encoder);
        encoder.u64(self.sequence_order);
        encoder.text(self.device_id.as_str());
        self.device_generation.encode_canonical(encoder);
        self.firmware_generation.encode_canonical(encoder);
        encoder.u32(self.width_px);
        encoder.u32(self.height_px);
        match self.expected_crop {
            Some(crop) => {
                encoder.bool(true);
                crop.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        encoder.i128(self.validity.earliest.0);
        encoder.i128(self.validity.latest.0);
        encoder.digest(self.intrinsics_digest);
        encoder.u64(self.bound_extrinsics.len() as u64);
        for ext in &self.bound_extrinsics {
            ext.encode_canonical(encoder);
        }
    }
}

impl CanonicalDecode for CalibrationGenerationSpec {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let calibration_generation = CalibrationGeneration::decode_canonical(decoder)?;
        let sequence_order = decoder.u64()?;
        let device_id = DeviceId::parse(decoder.text()?)?;
        let device_generation = DeviceGeneration::decode_canonical(decoder)?;
        let firmware_generation = FirmwareGeneration::decode_canonical(decoder)?;
        let width_px = decoder.u32()?;
        let height_px = decoder.u32()?;
        let expected_crop = if decoder.bool()? {
            Some(SensorCropRect::decode_canonical(decoder)?)
        } else {
            None
        };
        let earliest = TimestampNs(decoder.i128()?);
        let latest = TimestampNs(decoder.i128()?);
        let validity = CaptureInterval::new(earliest, latest)?;
        let intrinsics_digest = decoder.digest()?;
        let ext_len =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::InvalidIdentifier)?;
        if ext_len > MAX_BOUND_EXTRINSICS {
            return Err(ContractError::InvalidIdentifier);
        }
        // Each BoundExtrinsicsRef encodes generation text (>=8) + digest (33) + device text (>=8) >= 49 bytes.
        let mut bound_extrinsics = Vec::with_capacity(ext_len.min(decoder.remaining() / 49));
        for _ in 0..ext_len {
            bound_extrinsics.push(BoundExtrinsicsRef::decode_canonical(decoder)?);
        }
        let spec = Self {
            calibration_generation,
            sequence_order,
            device_id,
            device_generation,
            firmware_generation,
            width_px,
            height_px,
            expected_crop,
            validity,
            intrinsics_digest,
            bound_extrinsics,
        };
        spec.validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(spec)
    }
}

/// Lifecycle stage of one immutable calibration generation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CalibrationGenStage {
    /// Registered and verified, not yet serving geometry or privacy masks.
    Staged,
    /// Currently serving production geometry and privacy-mask reprojection.
    Active,
    /// Previously active generation retained as a candidate rollback target.
    RetainedRollback,
    /// Automatically or manually invalidated; cannot serve until superseded.
    Invalidated,
    /// Terminally revoked tombstone (security/corrupt calibration).
    Revoked,
    /// Terminally retired tombstone after rollback retention floor satisfied.
    Retired,
}

impl CalibrationGenStage {
    /// Stable lowercase spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Active => "active",
            Self::RetainedRollback => "retained_rollback",
            Self::Invalidated => "invalidated",
            Self::Revoked => "revoked",
            Self::Retired => "retired",
        }
    }

    /// True iff this stage is a permanent tombstone.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Revoked | Self::Retired)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Staged => 1,
            Self::Active => 2,
            Self::RetainedRollback => 3,
            Self::Invalidated => 4,
            Self::Revoked => 5,
            Self::Retired => 6,
        }
    }
}

/// Machine-readable cause that invalidated an active calibration generation
/// (`FSS-091`, `INV-054`, `RISK-015`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InvalidationTrigger {
    /// Observed physical device ID did not match the certified device ID.
    DeviceIdMismatch {
        /// Certified device ID.
        expected: DeviceId,
        /// Observed device ID.
        observed: DeviceId,
    },
    /// Hardware generation changed (camera swap or board revision change).
    DeviceGenerationChanged {
        /// Certified device generation.
        expected: DeviceGeneration,
        /// Observed device generation.
        observed: DeviceGeneration,
    },
    /// Camera firmware changed (ISP, distortion table, or FOV may have shifted).
    FirmwareGenerationChanged {
        /// Certified firmware generation.
        expected: FirmwareGeneration,
        /// Observed firmware generation.
        observed: FirmwareGeneration,
    },
    /// Stream resolution or active crop/ROI changed from certified intrinsics.
    ResolutionOrCropChanged {
        /// Certified width x height.
        expected_size: (u32, u32),
        /// Observed width x height.
        observed_size: (u32, u32),
        /// Certified crop, if any.
        expected_crop: Option<SensorCropRect>,
        /// Observed crop, if any.
        observed_crop: Option<SensorCropRect>,
    },
    /// Observation timestamp fell outside the certificate's validity interval.
    ValidityExpired {
        /// Observed timestamp.
        observed_at: TimestampNs,
        /// Certified latest validity bound.
        valid_until: TimestampNs,
    },
    /// Live calibration landmark contradicted intrinsics beyond tolerance.
    ReprojectionContradiction {
        /// Contradicting landmark ID.
        point_id: u64,
        /// Observed error in micro-pixels.
        observed_error_upx: u64,
        /// Policy maximum tolerance in micro-pixels.
        tolerance_upx: u64,
    },
    /// Mount bump or cross-camera extrinsics residual exceeded policy threshold.
    MountOrExtrinsicsDrift {
        /// Observed cross-camera error in micro-pixels.
        observed_error_upx: u64,
        /// Policy maximum tolerance in micro-pixels.
        tolerance_upx: u64,
    },
    /// Explicit owner/operator manual withdrawal.
    ManualWithdrawal {
        /// Recorded non-empty withdrawal reason.
        reason: String,
    },
}

impl CanonicalEncode for InvalidationTrigger {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self {
            Self::DeviceIdMismatch { expected, observed } => {
                encoder.u8(1);
                encoder.text(expected.as_str());
                encoder.text(observed.as_str());
            }
            Self::DeviceGenerationChanged { expected, observed } => {
                encoder.u8(2);
                expected.encode_canonical(encoder);
                observed.encode_canonical(encoder);
            }
            Self::FirmwareGenerationChanged { expected, observed } => {
                encoder.u8(3);
                expected.encode_canonical(encoder);
                observed.encode_canonical(encoder);
            }
            Self::ResolutionOrCropChanged {
                expected_size,
                observed_size,
                expected_crop,
                observed_crop,
            } => {
                encoder.u8(4);
                encoder.u32(expected_size.0);
                encoder.u32(expected_size.1);
                encoder.u32(observed_size.0);
                encoder.u32(observed_size.1);
                match expected_crop {
                    Some(c) => {
                        encoder.bool(true);
                        c.encode_canonical(encoder);
                    }
                    None => encoder.bool(false),
                }
                match observed_crop {
                    Some(c) => {
                        encoder.bool(true);
                        c.encode_canonical(encoder);
                    }
                    None => encoder.bool(false),
                }
            }
            Self::ValidityExpired {
                observed_at,
                valid_until,
            } => {
                encoder.u8(5);
                encoder.i128(observed_at.0);
                encoder.i128(valid_until.0);
            }
            Self::ReprojectionContradiction {
                point_id,
                observed_error_upx,
                tolerance_upx,
            } => {
                encoder.u8(6);
                encoder.u64(*point_id);
                encoder.u64(*observed_error_upx);
                encoder.u64(*tolerance_upx);
            }
            Self::MountOrExtrinsicsDrift {
                observed_error_upx,
                tolerance_upx,
            } => {
                encoder.u8(7);
                encoder.u64(*observed_error_upx);
                encoder.u64(*tolerance_upx);
            }
            Self::ManualWithdrawal { reason } => {
                encoder.u8(8);
                encoder.text(reason);
            }
        }
    }
}

impl CanonicalDecode for InvalidationTrigger {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match decoder.u8()? {
            1 => Ok(Self::DeviceIdMismatch {
                expected: DeviceId::parse(decoder.text()?)?,
                observed: DeviceId::parse(decoder.text()?)?,
            }),
            2 => Ok(Self::DeviceGenerationChanged {
                expected: DeviceGeneration::decode_canonical(decoder)?,
                observed: DeviceGeneration::decode_canonical(decoder)?,
            }),
            3 => Ok(Self::FirmwareGenerationChanged {
                expected: FirmwareGeneration::decode_canonical(decoder)?,
                observed: FirmwareGeneration::decode_canonical(decoder)?,
            }),
            4 => {
                let ew = decoder.u32()?;
                let eh = decoder.u32()?;
                let ow = decoder.u32()?;
                let oh = decoder.u32()?;
                let expected_crop = if decoder.bool()? {
                    Some(SensorCropRect::decode_canonical(decoder)?)
                } else {
                    None
                };
                let observed_crop = if decoder.bool()? {
                    Some(SensorCropRect::decode_canonical(decoder)?)
                } else {
                    None
                };
                Ok(Self::ResolutionOrCropChanged {
                    expected_size: (ew, eh),
                    observed_size: (ow, oh),
                    expected_crop,
                    observed_crop,
                })
            }
            5 => Ok(Self::ValidityExpired {
                observed_at: TimestampNs(decoder.i128()?),
                valid_until: TimestampNs(decoder.i128()?),
            }),
            6 => Ok(Self::ReprojectionContradiction {
                point_id: decoder.u64()?,
                observed_error_upx: decoder.u64()?,
                tolerance_upx: decoder.u64()?,
            }),
            7 => Ok(Self::MountOrExtrinsicsDrift {
                observed_error_upx: decoder.u64()?,
                tolerance_upx: decoder.u64()?,
            }),
            8 => Ok(Self::ManualWithdrawal {
                reason: decoder.text()?.to_owned(),
            }),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Live runtime observation offered to calibration invalidators.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeSensorProbe {
    /// Observed physical camera device ID.
    pub device_id: DeviceId,
    /// Observed hardware device generation.
    pub device_generation: DeviceGeneration,
    /// Observed active firmware generation.
    pub firmware_generation: FirmwareGeneration,
    /// Observed frame width in pixels.
    pub observed_width_px: u32,
    /// Observed frame height in pixels.
    pub observed_height_px: u32,
    /// Observed active sensor crop/ROI rectangle, if any.
    pub observed_crop: Option<SensorCropRect>,
    /// Optional live calibration landmark observation for reprojection verification.
    pub observed_sample: Option<CalibrationSample>,
    /// Optional live cross-camera / mount residual error in micro-pixels.
    pub observed_extrinsics_error_upx: Option<u64>,
    /// Digest of the retaining probe evidence artifact (capsule/telemetry).
    pub evidence_digest: ContentDigest,
    /// Caller timestamp of this probe.
    pub observed_at: TimestampNs,
}

/// Immutable invalidation record emitted whenever an invalidator fires,
/// including every cascaded extrinsics generation invalidated alongside it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvalidationRecord {
    /// Calibration generation that was invalidated.
    pub generation: CalibrationGeneration,
    /// Trigger cause.
    pub trigger: InvalidationTrigger,
    /// Bound extrinsics generations cascaded into invalidation (`RISK-015`).
    pub cascaded_extrinsics: Vec<CalibrationGeneration>,
    /// Evidence digest backing the trigger.
    pub evidence_digest: ContentDigest,
    /// Timestamp when invalidated.
    pub invalidated_at: TimestampNs,
    /// Canonical digest over this record.
    pub record_digest: ContentDigest,
}

impl InvalidationRecord {
    fn compute_digest(
        generation: &CalibrationGeneration,
        trigger: &InvalidationTrigger,
        cascaded_extrinsics: &[CalibrationGeneration],
        evidence_digest: ContentDigest,
        invalidated_at: TimestampNs,
    ) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.calibration_invalidation_record.v1");
        generation.encode_canonical(&mut enc);
        trigger.encode_canonical(&mut enc);
        enc.u64(cascaded_extrinsics.len() as u64);
        for ext in cascaded_extrinsics {
            ext.encode_canonical(&mut enc);
        }
        encoder_digest(&mut enc, evidence_digest);
        enc.i128(invalidated_at.0);
        ContentDigest::sha256(&enc.finish())
    }
}

fn encoder_digest(enc: &mut CanonicalEncoder, d: ContentDigest) {
    enc.digest(d);
}

/// Result of running calibration invalidators on one [`RuntimeSensorProbe`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum InvalidatorVerdict {
    /// Active calibration remains valid against all checked invalidators.
    Valid {
        /// Active calibration generation verified.
        generation: CalibrationGeneration,
        /// Active epoch verified.
        activation_epoch: u64,
    },
    /// No active calibration exists (system is already fail-closed).
    NoActiveCalibration,
    /// An invalidator fired: active calibration was cleared fail-closed and all
    /// bound extrinsics were cascaded. Privacy-mask reprojection is blocked until
    /// an authorized rollback or replacement calibration commits.
    Invalidated {
        /// Immutable invalidation record.
        record: InvalidationRecord,
        /// Best hardware-compatible retained rollback target, if any (never auto-activated).
        recommended_rollback_target: Option<CalibrationGeneration>,
        /// Always true: privacy-mask reprojection must fail closed on invalidation.
        privacy_mask_reprojection_blocked: bool,
    },
}

/// Governance policy for [`CalibrationRollbackManager`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CalibrationRollbackPolicy {
    /// Capability required to activate a calibration generation.
    pub required_activate_capability: String,
    /// Capability required to roll back to a prior calibration generation.
    pub required_rollback_capability: String,
    /// Capability required to revoke a calibration generation.
    pub required_revoke_capability: String,
    /// Capability required to retire a calibration generation.
    pub required_retire_capability: String,
    /// Maximum permissible reprojection error for live landmark checks (micro-pixels).
    pub reprojection_tolerance_upx: u64,
    /// Maximum permissible cross-camera / mount residual error (micro-pixels).
    pub max_extrinsics_error_upx: u64,
    /// Minimum number of retained rollback generations preserved before retirement.
    pub rollback_retention_floor: usize,
    /// Maximum retained rollback depth (`1..=MAX_ROLLBACK_DEPTH`).
    pub max_rollback_depth: usize,
    /// Highest resource pressure admitted for new activations (rollbacks bypass pressure).
    pub max_activation_pressure: ResourcePressure,
    /// Enforce monotonic anti-rollback sequence floor.
    pub enforce_anti_rollback_floor: bool,
}

impl Default for CalibrationRollbackPolicy {
    fn default() -> Self {
        Self {
            required_activate_capability: "calibration:activate".to_owned(),
            required_rollback_capability: "calibration:rollback".to_owned(),
            required_revoke_capability: "calibration:revoke".to_owned(),
            required_retire_capability: "calibration:retire".to_owned(),
            reprojection_tolerance_upx: 2_000_000, // 2.0 px
            max_extrinsics_error_upx: 3_000_000,   // 3.0 px
            rollback_retention_floor: 1,
            max_rollback_depth: 8,
            max_activation_pressure: ResourcePressure::Elevated,
            enforce_anti_rollback_floor: true,
        }
    }
}

impl CalibrationRollbackPolicy {
    /// Validates policy bounds and capability strings.
    pub fn validate(&self) -> Result<(), CalibrationRollbackError> {
        for (field, val) in [
            (
                "required_activate_capability",
                self.required_activate_capability.as_str(),
            ),
            (
                "required_rollback_capability",
                self.required_rollback_capability.as_str(),
            ),
            (
                "required_revoke_capability",
                self.required_revoke_capability.as_str(),
            ),
            (
                "required_retire_capability",
                self.required_retire_capability.as_str(),
            ),
        ] {
            validate_label(field, val)?;
        }
        if self.reprojection_tolerance_upx == 0
            || self.reprojection_tolerance_upx > MAX_REPROJECTION_TOLERANCE_UPX
        {
            return Err(CalibrationRollbackError::InvalidInput {
                field: "reprojection_tolerance_upx",
                detail: format!("must be in 1..={MAX_REPROJECTION_TOLERANCE_UPX}"),
            });
        }
        if self.max_extrinsics_error_upx == 0
            || self.max_extrinsics_error_upx > MAX_EXTRINSICS_REPROJECTION_TOLERANCE_UPX
        {
            return Err(CalibrationRollbackError::InvalidInput {
                field: "max_extrinsics_error_upx",
                detail: format!("must be in 1..={MAX_EXTRINSICS_REPROJECTION_TOLERANCE_UPX}"),
            });
        }
        if self.max_rollback_depth == 0 || self.max_rollback_depth > MAX_ROLLBACK_DEPTH {
            return Err(CalibrationRollbackError::InvalidInput {
                field: "max_rollback_depth",
                detail: format!("must be in 1..={MAX_ROLLBACK_DEPTH}"),
            });
        }
        if self.rollback_retention_floor > self.max_rollback_depth {
            return Err(CalibrationRollbackError::InvalidInput {
                field: "rollback_retention_floor",
                detail: "cannot exceed max_rollback_depth".to_owned(),
            });
        }
        Ok(())
    }
}

/// Immutable point-in-time reader snapshot of the active calibration generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveCalibrationSnapshot {
    /// Strictly monotonic activation epoch (`>= 1`).
    pub activation_epoch: u64,
    /// Active immutable calibration specification.
    pub active: CalibrationGenerationSpec,
    /// Top eligible retained rollback generation at this epoch, if any.
    pub rollback_target: Option<CalibrationGeneration>,
    /// Timestamp when committed.
    pub activated_at: TimestampNs,
    /// Governing `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Principal that authorized this epoch.
    pub authority_principal: String,
    /// Canonical digest over every field of this snapshot.
    pub snapshot_digest: ContentDigest,
}

impl ActiveCalibrationSnapshot {
    fn compute_digest(
        activation_epoch: u64,
        active: &CalibrationGenerationSpec,
        rollback_target: Option<&CalibrationGeneration>,
        activated_at: TimestampNs,
        contract_basis_digest: ContentDigest,
        authority_principal: &str,
    ) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.active_calibration_snapshot.v1");
        enc.u64(activation_epoch);
        active.encode_canonical(&mut enc);
        match rollback_target {
            Some(rb) => {
                enc.bool(true);
                rb.encode_canonical(&mut enc);
            }
            None => enc.bool(false),
        }
        enc.i128(activated_at.0);
        enc.digest(contract_basis_digest);
        enc.text(authority_principal);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Kind of authority-bearing calibration transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CalibrationTransitionKind {
    /// Activate a staged calibration generation.
    Activate,
    /// Roll back to a retained, hardware-compatible prior generation.
    Rollback,
}

impl CalibrationTransitionKind {
    const fn tag(self) -> u8 {
        match self {
            Self::Activate => 1,
            Self::Rollback => 2,
        }
    }

    const fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::Activate),
            2 => Ok(Self::Rollback),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

impl CanonicalEncode for CalibrationTransitionKind {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(self.tag());
    }
}

impl CanonicalDecode for CalibrationTransitionKind {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::from_tag(decoder.u8()?)
    }
}

/// State of an in-flight prepared calibration transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PendingCalibrationState {
    /// Prepared and validated; awaiting explicit `commit` or `cancel`.
    Prepared,
    /// Commit outcome is uncertain (crash / lost ACK at commit boundary);
    /// blocks new transitions until explicitly reconciled.
    Indeterminate {
        /// Recorded non-empty reason.
        reason: String,
        /// Timestamp when marked indeterminate.
        recorded_at: TimestampNs,
    },
}

/// Prepared, digest-bound calibration activation or rollback plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedCalibrationTransition {
    /// Owner operation ID.
    pub operation_id: OperationId,
    /// Activate or Rollback.
    pub kind: CalibrationTransitionKind,
    /// Target calibration generation.
    pub target_generation: CalibrationGeneration,
    /// Previously active generation observed at prepare time, if any.
    pub previous_active: Option<CalibrationGeneration>,
    /// Head epoch observed at prepare time (`0` before first activation).
    pub expected_epoch: u64,
    /// Governing `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Authorizing effect authority.
    pub authority: EffectAuthority,
    /// Timestamp when prepared.
    pub prepared_at: TimestampNs,
    /// Current state (`Prepared` or `Indeterminate`).
    pub state: PendingCalibrationState,
    /// Canonical digest binding every field of this plan.
    pub plan_digest: ContentDigest,
}

impl PreparedCalibrationTransition {
    #[allow(clippy::too_many_arguments)]
    fn compute_plan_digest(
        operation_id: &OperationId,
        kind: CalibrationTransitionKind,
        target_generation: &CalibrationGeneration,
        previous_active: Option<&CalibrationGeneration>,
        expected_epoch: u64,
        contract_basis_digest: ContentDigest,
        authority: &EffectAuthority,
        prepared_at: TimestampNs,
    ) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.calibration_prepared_transition.v1");
        enc.text(operation_id.as_str());
        kind.encode_canonical(&mut enc);
        target_generation.encode_canonical(&mut enc);
        match previous_active {
            Some(prev) => {
                enc.bool(true);
                prev.encode_canonical(&mut enc);
            }
            None => enc.bool(false),
        }
        enc.u64(expected_epoch);
        enc.digest(contract_basis_digest);
        authority.encode_canonical(&mut enc);
        enc.i128(prepared_at.0);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Receipt proving a calibration activation or rollback committed atomically.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CalibrationTransitionReceipt {
    /// Bound operation ID.
    pub operation_id: OperationId,
    /// Activate or Rollback.
    pub kind: CalibrationTransitionKind,
    /// Bound plan digest.
    pub plan_digest: ContentDigest,
    /// Newly published immutable reader snapshot.
    pub snapshot: ActiveCalibrationSnapshot,
    /// Displaced active generation, if any.
    pub previous_active: Option<CalibrationGeneration>,
    /// Timestamp when committed.
    pub committed_at: TimestampNs,
    /// Canonical receipt digest.
    pub receipt_digest: ContentDigest,
}

/// Conclusive external evidence reconciling an `Indeterminate` transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CalibrationReconciliation {
    /// Confirmed the prepared transition took effect.
    ConfirmedCommitted {
        /// Non-zero digest of the confirming evidence artifact.
        evidence_digest: ContentDigest,
    },
    /// Confirmed the prepared transition did not take effect.
    ConfirmedNotCommitted {
        /// Non-zero digest of the confirming evidence artifact.
        evidence_digest: ContentDigest,
    },
}

/// Stored record for one registered calibration generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CalibrationGenerationRecord {
    /// Immutable calibration specification.
    pub spec: CalibrationGenerationSpec,
    /// Current lifecycle stage.
    pub stage: CalibrationGenStage,
    /// Timestamp when staged.
    pub staged_at: TimestampNs,
    /// Last invalidation record, if invalidated.
    pub invalidation: Option<InvalidationRecord>,
    /// Last revocation reason, if revoked.
    pub revocation_reason: Option<String>,
}

/// Bounded operation-cost metrics for calibration lifecycle and invalidators.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CalibrationRollbackMetrics {
    /// Generations staged.
    pub staged: u64,
    /// Activations committed.
    pub activations: u64,
    /// Rollbacks committed.
    pub rollbacks: u64,
    /// Invalidator probes evaluated.
    pub probes_evaluated: u64,
    /// Invalidations triggered.
    pub invalidations: u64,
    /// Cascaded extrinsics invalidations emitted.
    pub cascaded_extrinsics_invalidated: u64,
    /// Clean cancellations recorded.
    pub cancellations: u64,
    /// Indeterminate transitions recorded.
    pub indeterminates: u64,
    /// Revocations recorded.
    pub revocations: u64,
    /// Retirements recorded.
    pub retirements: u64,
    /// Typed refusals emitted.
    pub refusals: u64,
}

/// Canonical event recorded in the hash-chained calibration lifecycle journal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CalibrationJournalEvent {
    /// Calibration generation registered in `Staged`.
    Staged {
        /// Immutable calibration specification.
        spec: CalibrationGenerationSpec,
    },
    /// Activation or rollback prepared (phase 1).
    TransitionPrepared {
        /// Owner operation ID.
        operation_id: OperationId,
        /// Activate or Rollback.
        kind: CalibrationTransitionKind,
        /// Target generation.
        target_generation: CalibrationGeneration,
        /// Previous active generation, if any.
        previous_active: Option<CalibrationGeneration>,
        /// Head epoch at prepare time.
        expected_epoch: u64,
        /// Governing contract basis digest.
        contract_basis_digest: ContentDigest,
        /// Effect authority.
        authority: EffectAuthority,
        /// Prepared plan digest.
        plan_digest: ContentDigest,
    },
    /// Prepared transition cancelled cleanly.
    TransitionCancelled {
        /// Cancelled plan digest.
        plan_digest: ContentDigest,
    },
    /// Prepared transition entered `Indeterminate`.
    TransitionIndeterminate {
        /// Ambiguous plan digest.
        plan_digest: ContentDigest,
        /// Reason.
        reason: String,
    },
    /// Transition committed atomically.
    TransitionCommitted {
        /// Committed plan digest.
        plan_digest: ContentDigest,
        /// New activation epoch.
        new_epoch: u64,
    },
    /// Indeterminate transition confirmed not committed.
    TransitionReconciledNotCommitted {
        /// Cleared plan digest.
        plan_digest: ContentDigest,
        /// Confirming evidence digest.
        evidence_digest: ContentDigest,
    },
    /// Generation invalidated fail-closed with cascaded extrinsics list.
    Invalidated {
        /// Invalidated calibration generation.
        generation: CalibrationGeneration,
        /// Trigger cause.
        trigger: InvalidationTrigger,
        /// Cascaded extrinsics generations.
        cascaded_extrinsics: Vec<CalibrationGeneration>,
        /// Evidence digest.
        evidence_digest: ContentDigest,
    },
    /// Generation terminally revoked with optional anti-rollback floor bump.
    Revoked {
        /// Revoked calibration generation.
        generation: CalibrationGeneration,
        /// Effect authority.
        authority: EffectAuthority,
        /// Revocation reason.
        reason: String,
        /// Updated minimum allowed sequence order.
        new_min_sequence_order: u64,
    },
    /// Generation terminally retired.
    Retired {
        /// Retired calibration generation.
        generation: CalibrationGeneration,
        /// Effect authority.
        authority: EffectAuthority,
    },
}

impl CanonicalEncode for CalibrationJournalEvent {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self {
            Self::Staged { spec } => {
                encoder.u8(1);
                spec.encode_canonical(encoder);
            }
            Self::TransitionPrepared {
                operation_id,
                kind,
                target_generation,
                previous_active,
                expected_epoch,
                contract_basis_digest,
                authority,
                plan_digest,
            } => {
                encoder.u8(2);
                encoder.text(operation_id.as_str());
                kind.encode_canonical(encoder);
                target_generation.encode_canonical(encoder);
                match previous_active {
                    Some(prev) => {
                        encoder.bool(true);
                        prev.encode_canonical(encoder);
                    }
                    None => encoder.bool(false),
                }
                encoder.u64(*expected_epoch);
                encoder.digest(*contract_basis_digest);
                authority.encode_canonical(encoder);
                encoder.digest(*plan_digest);
            }
            Self::TransitionCancelled { plan_digest } => {
                encoder.u8(3);
                encoder.digest(*plan_digest);
            }
            Self::TransitionIndeterminate {
                plan_digest,
                reason,
            } => {
                encoder.u8(4);
                encoder.digest(*plan_digest);
                encoder.text(reason);
            }
            Self::TransitionCommitted {
                plan_digest,
                new_epoch,
            } => {
                encoder.u8(5);
                encoder.digest(*plan_digest);
                encoder.u64(*new_epoch);
            }
            Self::TransitionReconciledNotCommitted {
                plan_digest,
                evidence_digest,
            } => {
                encoder.u8(6);
                encoder.digest(*plan_digest);
                encoder.digest(*evidence_digest);
            }
            Self::Invalidated {
                generation,
                trigger,
                cascaded_extrinsics,
                evidence_digest,
            } => {
                encoder.u8(7);
                generation.encode_canonical(encoder);
                trigger.encode_canonical(encoder);
                encoder.u64(cascaded_extrinsics.len() as u64);
                for ext in cascaded_extrinsics {
                    ext.encode_canonical(encoder);
                }
                encoder.digest(*evidence_digest);
            }
            Self::Revoked {
                generation,
                authority,
                reason,
                new_min_sequence_order,
            } => {
                encoder.u8(8);
                generation.encode_canonical(encoder);
                authority.encode_canonical(encoder);
                encoder.text(reason);
                encoder.u64(*new_min_sequence_order);
            }
            Self::Retired {
                generation,
                authority,
            } => {
                encoder.u8(9);
                generation.encode_canonical(encoder);
                authority.encode_canonical(encoder);
            }
        }
    }
}

impl CanonicalDecode for CalibrationJournalEvent {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match decoder.u8()? {
            1 => Ok(Self::Staged {
                spec: CalibrationGenerationSpec::decode_canonical(decoder)?,
            }),
            2 => {
                let operation_id = OperationId::parse(decoder.text()?)?;
                let kind = CalibrationTransitionKind::decode_canonical(decoder)?;
                let target_generation = CalibrationGeneration::decode_canonical(decoder)?;
                let previous_active = if decoder.bool()? {
                    Some(CalibrationGeneration::decode_canonical(decoder)?)
                } else {
                    None
                };
                let expected_epoch = decoder.u64()?;
                let contract_basis_digest = decoder.digest()?;
                let authority = EffectAuthority::decode_canonical(decoder)?;
                let plan_digest = decoder.digest()?;
                Ok(Self::TransitionPrepared {
                    operation_id,
                    kind,
                    target_generation,
                    previous_active,
                    expected_epoch,
                    contract_basis_digest,
                    authority,
                    plan_digest,
                })
            }
            3 => Ok(Self::TransitionCancelled {
                plan_digest: decoder.digest()?,
            }),
            4 => Ok(Self::TransitionIndeterminate {
                plan_digest: decoder.digest()?,
                reason: decoder.text()?.to_owned(),
            }),
            5 => Ok(Self::TransitionCommitted {
                plan_digest: decoder.digest()?,
                new_epoch: decoder.u64()?,
            }),
            6 => Ok(Self::TransitionReconciledNotCommitted {
                plan_digest: decoder.digest()?,
                evidence_digest: decoder.digest()?,
            }),
            7 => {
                let generation = CalibrationGeneration::decode_canonical(decoder)?;
                let trigger = InvalidationTrigger::decode_canonical(decoder)?;
                let n = usize::try_from(decoder.u64()?)
                    .map_err(|_| ContractError::InvalidIdentifier)?;
                if n > MAX_BOUND_EXTRINSICS {
                    return Err(ContractError::InvalidIdentifier);
                }
                // Each CalibrationGeneration encodes canonical text (>= 8 bytes).
                let mut cascaded_extrinsics = Vec::with_capacity(n.min(decoder.remaining() / 8));
                for _ in 0..n {
                    cascaded_extrinsics.push(CalibrationGeneration::decode_canonical(decoder)?);
                }
                let evidence_digest = decoder.digest()?;
                Ok(Self::Invalidated {
                    generation,
                    trigger,
                    cascaded_extrinsics,
                    evidence_digest,
                })
            }
            8 => Ok(Self::Revoked {
                generation: CalibrationGeneration::decode_canonical(decoder)?,
                authority: EffectAuthority::decode_canonical(decoder)?,
                reason: decoder.text()?.to_owned(),
                new_min_sequence_order: decoder.u64()?,
            }),
            9 => Ok(Self::Retired {
                generation: CalibrationGeneration::decode_canonical(decoder)?,
                authority: EffectAuthority::decode_canonical(decoder)?,
            }),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// One hash-chained canonical journal entry for calibration lifecycle replay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CalibrationJournalEntry {
    /// One-based strictly monotonic sequence number.
    pub sequence: u64,
    /// Digest of preceding entry (zero digest for sequence 1).
    pub prev_digest: ContentDigest,
    /// Caller timestamp.
    pub recorded_at: TimestampNs,
    /// Event payload.
    pub event: CalibrationJournalEvent,
    /// Canonical hash over `(sequence, prev_digest, recorded_at, event)`.
    pub entry_digest: ContentDigest,
}

impl CalibrationJournalEntry {
    fn compute_digest(
        sequence: u64,
        prev_digest: ContentDigest,
        recorded_at: TimestampNs,
        event: &CalibrationJournalEvent,
    ) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.calibration_journal_entry.v1");
        enc.u64(sequence);
        enc.digest(prev_digest);
        enc.i128(recorded_at.0);
        event.encode_canonical(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    /// Encodes this entry to canonical binary bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CalibrationRollbackError> {
        let mut enc = CanonicalEncoder::new();
        enc.u64(self.sequence);
        enc.digest(self.prev_digest);
        enc.i128(self.recorded_at.0);
        self.event.encode_canonical(&mut enc);
        enc.digest(self.entry_digest);
        enc.finish_checked()
            .map_err(|e| CalibrationRollbackError::JournalCorrupt {
                detail: format!("canonical encode failed: {e}"),
            })
    }

    /// Decodes and verifies the entry digest from canonical binary bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CalibrationRollbackError> {
        let mut dec = CanonicalDecoder::new(bytes);
        let sequence = dec.u64().map_err(journal_dec_err)?;
        let prev_digest = dec.digest().map_err(journal_dec_err)?;
        let recorded_at = TimestampNs(dec.i128().map_err(journal_dec_err)?);
        let event = CalibrationJournalEvent::decode_canonical(&mut dec).map_err(journal_dec_err)?;
        let entry_digest = dec.digest().map_err(journal_dec_err)?;
        dec.ensure_finished().map_err(journal_dec_err)?;
        let recomputed = Self::compute_digest(sequence, prev_digest, recorded_at, &event);
        if recomputed != entry_digest {
            return Err(CalibrationRollbackError::JournalCorrupt {
                detail: format!(
                    "entry {sequence} digest mismatch: expected {entry_digest}, observed {recomputed}"
                ),
            });
        }
        Ok(Self {
            sequence,
            prev_digest,
            recorded_at,
            event,
            entry_digest,
        })
    }
}

fn journal_dec_err(err: ContractError) -> CalibrationRollbackError {
    CalibrationRollbackError::JournalCorrupt {
        detail: format!("canonical decode failed: {err}"),
    }
}

/// Typed, machine-actionable refusal for FSS-091 invalidators and rollback.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CalibrationRollbackError {
    /// Invalid field value or bound violation.
    InvalidInput {
        /// Field name.
        field: &'static str,
        /// Detail.
        detail: String,
    },
    /// Extrinsics certificate did not match its bound intrinsics certificate.
    ExtrinsicsBindingMismatch {
        /// Extrinsics generation.
        extrinsics_generation: CalibrationGeneration,
        /// Detail.
        detail: String,
    },
    /// Caller timestamp regressed below previous observed timestamp.
    ClockRegression {
        /// Previous timestamp.
        previous: TimestampNs,
        /// Observed timestamp.
        observed: TimestampNs,
    },
    /// Generation identifier already registered with conflicting spec or terminal tombstone.
    GenerationConflict {
        /// Conflicting generation.
        generation: CalibrationGeneration,
    },
    /// Referenced generation is unknown.
    UnknownGeneration {
        /// Missing generation.
        generation: CalibrationGeneration,
    },
    /// Generation stage prohibits the requested action.
    InvalidStage {
        /// Target generation.
        generation: CalibrationGeneration,
        /// Current stage.
        current: CalibrationGenStage,
        /// Action name.
        action: &'static str,
    },
    /// Effect authority invalid, wrong capability, or regressed lease fence.
    AuthorityRefused {
        /// Refusal detail.
        detail: String,
    },
    /// Resource pressure refused new activation (rollback bypasses pressure).
    PressureRefused {
        /// Target generation.
        generation: CalibrationGeneration,
        /// Observed pressure.
        pressure: ResourcePressure,
    },
    /// Anti-rollback floor refused activating or rolling back to an older generation.
    AntiRollbackRefused {
        /// Target generation.
        generation: CalibrationGeneration,
        /// Candidate order.
        candidate_order: u64,
        /// Enforced floor.
        minimum_order: u64,
    },
    /// Candidate rollback target does not match current camera hardware/firmware/resolution/validity.
    IncompatibleRollbackTarget {
        /// Target generation.
        generation: CalibrationGeneration,
        /// Exact mismatch trigger.
        reason: String,
    },
    /// No eligible retained rollback target is available.
    NoRollbackTarget {
        /// Detail.
        detail: String,
    },
    /// Operation cancelled cleanly at checkpoint.
    Cancelled {
        /// Cancelled action.
        action: &'static str,
    },
    /// An active `Prepared` or `Indeterminate` transition blocks conflicting work.
    PendingTransitionActive {
        /// Pending plan digest.
        plan_digest: ContentDigest,
        /// True if indeterminate and reconciliation is required.
        indeterminate: bool,
    },
    /// Commit/cancel/reconcile plan digest or epoch mismatch.
    TransitionMismatch {
        /// Detail.
        detail: String,
    },
    /// Retirement blocked because generation is active, pending, or needed for rollback retention floor.
    RetirementBlocked {
        /// Target generation.
        generation: CalibrationGeneration,
        /// Reason.
        reason: String,
    },
    /// Capacity bound reached.
    CapacityExceeded {
        /// Bound name.
        bound: &'static str,
        /// Configured limit.
        limit: usize,
    },
    /// Journal replay detected corruption, sequence gap, or illegal transition.
    JournalCorrupt {
        /// Detail.
        detail: String,
    },
}

impl fmt::Display for CalibrationRollbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput { field, detail } => write!(f, "invalid {field}: {detail}"),
            Self::ExtrinsicsBindingMismatch {
                extrinsics_generation,
                detail,
            } => write!(
                f,
                "extrinsics '{extrinsics_generation}' binding mismatch: {detail}"
            ),
            Self::ClockRegression { previous, observed } => {
                write!(f, "clock regression: {} < {}", observed.0, previous.0)
            }
            Self::GenerationConflict { generation } => {
                write!(
                    f,
                    "conflicting immutable calibration generation '{generation}'"
                )
            }
            Self::UnknownGeneration { generation } => {
                write!(f, "unknown calibration generation '{generation}'")
            }
            Self::InvalidStage {
                generation,
                current,
                action,
            } => write!(
                f,
                "calibration generation '{generation}' in stage '{}' cannot perform '{action}'",
                current.as_str()
            ),
            Self::AuthorityRefused { detail } => write!(f, "authority refused: {detail}"),
            Self::PressureRefused {
                generation,
                pressure,
            } => write!(
                f,
                "resource pressure '{}' refused calibration activation of '{generation}'",
                pressure.as_str()
            ),
            Self::AntiRollbackRefused {
                generation,
                candidate_order,
                minimum_order,
            } => write!(
                f,
                "anti-rollback floor refused '{generation}' (order {candidate_order} < min {minimum_order})"
            ),
            Self::IncompatibleRollbackTarget { generation, reason } => write!(
                f,
                "rollback target '{generation}' incompatible with current hardware: {reason}"
            ),
            Self::NoRollbackTarget { detail } => write!(f, "no rollback target: {detail}"),
            Self::Cancelled { action } => {
                write!(f, "calibration action '{action}' cancelled cleanly")
            }
            Self::PendingTransitionActive {
                plan_digest,
                indeterminate,
            } => write!(
                f,
                "pending calibration transition {plan_digest} blocks mutation (indeterminate={indeterminate})"
            ),
            Self::TransitionMismatch { detail } => write!(f, "transition mismatch: {detail}"),
            Self::RetirementBlocked { generation, reason } => {
                write!(f, "retirement blocked for '{generation}': {reason}")
            }
            Self::CapacityExceeded { bound, limit } => {
                write!(f, "bound '{bound}' exceeded (max {limit})")
            }
            Self::JournalCorrupt { detail } => {
                write!(f, "calibration journal corrupt: {detail}")
            }
        }
    }
}

impl Error for CalibrationRollbackError {}

/// Deterministic, replayable state machine owning calibration generation
/// invalidators, cascading extrinsics invalidation, atomic reader snapshots,
/// and two-phase authorized activation/rollback (FSS-091).
#[derive(Clone, Debug)]
pub struct CalibrationRollbackManager {
    policy: CalibrationRollbackPolicy,
    generations: BTreeMap<CalibrationGeneration, CalibrationGenerationRecord>,
    active_snapshot: Option<ActiveCalibrationSnapshot>,
    activation_epoch: u64,
    rollback_stack: Vec<CalibrationGeneration>,
    pending_transition: Option<PreparedCalibrationTransition>,
    min_allowed_sequence_order: u64,
    highest_lease_fence: u64,
    last_timestamp: Option<TimestampNs>,
    journal: Vec<CalibrationJournalEntry>,
    metrics: CalibrationRollbackMetrics,
}

impl CalibrationRollbackManager {
    /// Creates an empty calibration lifecycle manager enforcing `policy`.
    pub fn new(policy: CalibrationRollbackPolicy) -> Result<Self, CalibrationRollbackError> {
        policy.validate()?;
        Ok(Self {
            policy,
            generations: BTreeMap::new(),
            active_snapshot: None,
            activation_epoch: 0,
            rollback_stack: Vec::new(),
            pending_transition: None,
            min_allowed_sequence_order: 1,
            highest_lease_fence: 0,
            last_timestamp: None,
            journal: Vec::new(),
            metrics: CalibrationRollbackMetrics::default(),
        })
    }

    /// Governing policy.
    #[must_use]
    pub const fn policy(&self) -> &CalibrationRollbackPolicy {
        &self.policy
    }

    /// Bounded metrics.
    #[must_use]
    pub const fn metrics(&self) -> CalibrationRollbackMetrics {
        self.metrics
    }

    /// Monotonic activation epoch (`0` before first activation).
    #[must_use]
    pub const fn activation_epoch(&self) -> u64 {
        self.activation_epoch
    }

    /// Current anti-rollback minimum sequence order floor.
    #[must_use]
    pub const fn min_allowed_sequence_order(&self) -> u64 {
        self.min_allowed_sequence_order
    }

    /// Immutable atomic reader snapshot of the active calibration generation,
    /// or `None` when uncalibrated or fail-closed after invalidation/revocation.
    #[must_use]
    pub fn reader_snapshot(&self) -> Option<ActiveCalibrationSnapshot> {
        self.active_snapshot.clone()
    }

    /// True iff `snapshot` still matches the manager's current head epoch and digest.
    #[must_use]
    pub fn is_snapshot_current(&self, snapshot: &ActiveCalibrationSnapshot) -> bool {
        self.active_snapshot.as_ref().is_some_and(|head| {
            head.activation_epoch == snapshot.activation_epoch
                && head.snapshot_digest == snapshot.snapshot_digest
        })
    }

    /// True iff privacy-mask reprojection is blocked because no valid active
    /// calibration generation currently exists (`RISK-015`).
    #[must_use]
    pub const fn is_privacy_mask_reprojection_blocked(&self) -> bool {
        self.active_snapshot.is_none()
    }

    /// Current pending or indeterminate transition, if any.
    #[must_use]
    pub fn pending_transition(&self) -> Option<&PreparedCalibrationTransition> {
        self.pending_transition.as_ref()
    }

    /// Ordered retained rollback stack (most recently displaced active generation last).
    #[must_use]
    pub fn rollback_stack(&self) -> &[CalibrationGeneration] {
        &self.rollback_stack
    }

    /// Looks up one registered calibration generation record.
    #[must_use]
    pub fn record(
        &self,
        generation: &CalibrationGeneration,
    ) -> Option<&CalibrationGenerationRecord> {
        self.generations.get(generation)
    }

    /// Append-only canonical journal.
    #[must_use]
    pub fn journal(&self) -> &[CalibrationJournalEntry] {
        &self.journal
    }

    /// Canonical digest committing the full deterministic manager state.
    #[must_use]
    pub fn state_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.calibration_rollback_state.v1");
        enc.u64(self.activation_epoch);
        enc.u64(self.min_allowed_sequence_order);
        enc.u64(self.highest_lease_fence);
        match &self.active_snapshot {
            Some(snap) => {
                enc.bool(true);
                enc.digest(snap.snapshot_digest);
            }
            None => enc.bool(false),
        }
        enc.u64(self.rollback_stack.len() as u64);
        for rb in &self.rollback_stack {
            rb.encode_canonical(&mut enc);
        }
        match &self.pending_transition {
            Some(p) => {
                enc.bool(true);
                enc.digest(p.plan_digest);
                match &p.state {
                    PendingCalibrationState::Prepared => enc.u8(1),
                    PendingCalibrationState::Indeterminate {
                        reason,
                        recorded_at,
                    } => {
                        enc.u8(2);
                        enc.text(reason);
                        enc.i128(recorded_at.0);
                    }
                }
            }
            None => enc.bool(false),
        }
        enc.u64(self.generations.len() as u64);
        for (gen_id, rec) in &self.generations {
            gen_id.encode_canonical(&mut enc);
            enc.digest(rec.spec.spec_digest());
            enc.u8(rec.stage.tag());
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Registers an immutable calibration generation in `Staged`.
    /// Idempotent when the identical spec is re-staged while non-terminal;
    /// refuses conflicting digests and refuses reusing terminal tombstones.
    pub fn stage_generation(
        &mut self,
        spec: CalibrationGenerationSpec,
        now: TimestampNs,
    ) -> Result<ContentDigest, CalibrationRollbackError> {
        self.check_clock_counted(now)?;
        spec.validate().inspect_err(|_| self.bump_refusal())?;
        if let Some(existing) = self.generations.get(&spec.calibration_generation) {
            if existing.spec == spec && !existing.stage.is_terminal() {
                return Ok(existing.spec.spec_digest());
            }
            self.bump_refusal();
            return Err(CalibrationRollbackError::GenerationConflict {
                generation: spec.calibration_generation,
            });
        }
        if self.generations.len() >= MAX_CALIBRATION_GENERATIONS {
            self.bump_refusal();
            return Err(CalibrationRollbackError::CapacityExceeded {
                bound: "MAX_CALIBRATION_GENERATIONS",
                limit: MAX_CALIBRATION_GENERATIONS,
            });
        }
        let digest = spec.spec_digest();
        self.append_and_apply(CalibrationJournalEvent::Staged { spec }, now)?;
        Ok(digest)
    }

    /// Evaluates every calibration invalidator against `probe` (and optional live
    /// FSS-089 `IntrinsicsCertificate` when a [`CalibrationSample`] is supplied).
    ///
    /// If ANY invalidator fires, transitions the active generation to `Invalidated`,
    /// cascades invalidation to every bound extrinsics generation, clears the
    /// active snapshot fail-closed (`privacy_mask_reprojection_blocked = true`),
    /// and returns a recommended hardware-compatible rollback target if one exists.
    pub fn evaluate_invalidators(
        &mut self,
        probe: &RuntimeSensorProbe,
        active_intrinsics_cert: Option<&IntrinsicsCertificate>,
    ) -> Result<InvalidatorVerdict, CalibrationRollbackError> {
        self.check_clock_counted(probe.observed_at)?;
        validate_digest("evidence_digest", probe.evidence_digest)
            .inspect_err(|_| self.bump_refusal())?;
        self.metrics.probes_evaluated = self.metrics.probes_evaluated.saturating_add(1);

        let Some(snap) = self.active_snapshot.clone() else {
            return Ok(InvalidatorVerdict::NoActiveCalibration);
        };

        let trigger = check_probe_against_spec(
            &snap.active,
            probe,
            active_intrinsics_cert,
            self.policy.reprojection_tolerance_upx,
            self.policy.max_extrinsics_error_upx,
        )?;

        let Some(trigger) = trigger else {
            return Ok(InvalidatorVerdict::Valid {
                generation: snap.active.calibration_generation,
                activation_epoch: snap.activation_epoch,
            });
        };

        let cascaded_extrinsics: Vec<CalibrationGeneration> = snap
            .active
            .bound_extrinsics
            .iter()
            .map(|e| e.extrinsics_generation.clone())
            .collect();
        let gen_id = snap.active.calibration_generation;
        self.append_and_apply(
            CalibrationJournalEvent::Invalidated {
                generation: gen_id.clone(),
                trigger: trigger.clone(),
                cascaded_extrinsics: cascaded_extrinsics.clone(),
                evidence_digest: probe.evidence_digest,
            },
            probe.observed_at,
        )?;

        let record_digest = InvalidationRecord::compute_digest(
            &gen_id,
            &trigger,
            &cascaded_extrinsics,
            probe.evidence_digest,
            probe.observed_at,
        );
        let record = InvalidationRecord {
            generation: gen_id,
            trigger,
            cascaded_extrinsics,
            evidence_digest: probe.evidence_digest,
            invalidated_at: probe.observed_at,
            record_digest,
        };
        let recommended = self.latest_compatible_rollback_target(Some(probe));
        Ok(InvalidatorVerdict::Invalidated {
            record,
            recommended_rollback_target: recommended,
            privacy_mask_reprojection_blocked: true,
        })
    }

    /// Explicit owner/operator manual withdrawal of the active calibration
    /// generation (fail-closed, cascading to all bound extrinsics).
    pub fn manually_invalidate_active(
        &mut self,
        reason: &str,
        evidence_digest: ContentDigest,
        now: TimestampNs,
    ) -> Result<InvalidationRecord, CalibrationRollbackError> {
        self.check_clock_counted(now)?;
        validate_reason(reason).inspect_err(|_| self.bump_refusal())?;
        validate_digest("evidence_digest", evidence_digest).inspect_err(|_| self.bump_refusal())?;
        let Some(snap) = self.active_snapshot.clone() else {
            self.bump_refusal();
            return Err(CalibrationRollbackError::TransitionMismatch {
                detail: "no active calibration generation to invalidate".to_owned(),
            });
        };
        let gen_id = snap.active.calibration_generation;
        let cascaded_extrinsics: Vec<CalibrationGeneration> = snap
            .active
            .bound_extrinsics
            .iter()
            .map(|e| e.extrinsics_generation.clone())
            .collect();
        let trigger = InvalidationTrigger::ManualWithdrawal {
            reason: reason.to_owned(),
        };
        self.append_and_apply(
            CalibrationJournalEvent::Invalidated {
                generation: gen_id.clone(),
                trigger: trigger.clone(),
                cascaded_extrinsics: cascaded_extrinsics.clone(),
                evidence_digest,
            },
            now,
        )?;
        let record_digest = InvalidationRecord::compute_digest(
            &gen_id,
            &trigger,
            &cascaded_extrinsics,
            evidence_digest,
            now,
        );
        Ok(InvalidationRecord {
            generation: gen_id,
            trigger,
            cascaded_extrinsics,
            evidence_digest,
            invalidated_at: now,
            record_digest,
        })
    }

    /// Phase 1 of activation: validates authority, lease fence, cancellation,
    /// resource pressure, anti-rollback floor, and validity window at `now`.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_activation(
        &mut self,
        operation_id: OperationId,
        target_generation: CalibrationGeneration,
        contract_basis_digest: ContentDigest,
        authority: EffectAuthority,
        pressure: ResourcePressure,
        cancelled: bool,
        now: TimestampNs,
    ) -> Result<PreparedCalibrationTransition, CalibrationRollbackError> {
        self.check_clock_counted(now)?;
        self.ensure_no_pending_transition()?;
        validate_digest("contract_basis_digest", contract_basis_digest)
            .inspect_err(|_| self.bump_refusal())?;
        if let Err(err) =
            self.check_authority(&authority, &self.policy.required_activate_capability)
        {
            self.bump_refusal();
            return Err(err);
        }
        if cancelled {
            self.metrics.cancellations = self.metrics.cancellations.saturating_add(1);
            return Err(CalibrationRollbackError::Cancelled {
                action: "prepare_activation",
            });
        }
        if pressure_rank(pressure) > pressure_rank(self.policy.max_activation_pressure) {
            self.bump_refusal();
            return Err(CalibrationRollbackError::PressureRefused {
                generation: target_generation,
                pressure,
            });
        }

        let (stage, order, validity) = {
            let Some(rec) = self.generations.get(&target_generation) else {
                self.bump_refusal();
                return Err(CalibrationRollbackError::UnknownGeneration {
                    generation: target_generation,
                });
            };
            (rec.stage, rec.spec.sequence_order, rec.spec.validity)
        };
        if stage != CalibrationGenStage::Staged {
            self.bump_refusal();
            return Err(CalibrationRollbackError::InvalidStage {
                generation: target_generation,
                current: stage,
                action: "prepare_activation",
            });
        }
        if self.policy.enforce_anti_rollback_floor && order < self.min_allowed_sequence_order {
            self.bump_refusal();
            return Err(CalibrationRollbackError::AntiRollbackRefused {
                generation: target_generation,
                candidate_order: order,
                minimum_order: self.min_allowed_sequence_order,
            });
        }
        if now.0 < validity.earliest.0 || now.0 > validity.latest.0 {
            self.bump_refusal();
            return Err(CalibrationRollbackError::InvalidInput {
                field: "validity",
                detail: format!(
                    "target calibration '{target_generation}' is outside its validity window at {}",
                    now.0
                ),
            });
        }

        self.record_prepared(
            operation_id,
            CalibrationTransitionKind::Activate,
            target_generation,
            contract_basis_digest,
            authority,
            now,
        )
    }

    /// Phase 1 of rollback: validates authority, lease fence, cancellation,
    /// anti-rollback floor, and hardware/firmware/resolution compatibility against
    /// `current_probe` (when supplied). Remains admissible under
    /// `ResourcePressure::Critical` because rollback is an emergency safety control.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_rollback(
        &mut self,
        operation_id: OperationId,
        target_generation: Option<CalibrationGeneration>,
        current_probe: Option<&RuntimeSensorProbe>,
        contract_basis_digest: ContentDigest,
        authority: EffectAuthority,
        cancelled: bool,
        now: TimestampNs,
    ) -> Result<PreparedCalibrationTransition, CalibrationRollbackError> {
        self.check_clock_counted(now)?;
        self.ensure_no_pending_transition()?;
        validate_digest("contract_basis_digest", contract_basis_digest)
            .inspect_err(|_| self.bump_refusal())?;
        if let Err(err) =
            self.check_authority(&authority, &self.policy.required_rollback_capability)
        {
            self.bump_refusal();
            return Err(err);
        }
        if cancelled {
            self.metrics.cancellations = self.metrics.cancellations.saturating_add(1);
            return Err(CalibrationRollbackError::Cancelled {
                action: "prepare_rollback",
            });
        }

        let target = match target_generation {
            Some(explicit) => explicit,
            None => self
                .latest_compatible_rollback_target(current_probe)
                .ok_or_else(|| {
                    self.bump_refusal();
                    CalibrationRollbackError::NoRollbackTarget {
                        detail: "no retained calibration generation satisfies safety, anti-rollback, and hardware compatibility rules"
                            .to_owned(),
                    }
                })?,
        };

        let (stage, order, spec) = {
            let Some(rec) = self.generations.get(&target) else {
                self.bump_refusal();
                return Err(CalibrationRollbackError::UnknownGeneration { generation: target });
            };
            (rec.stage, rec.spec.sequence_order, rec.spec.clone())
        };
        if stage != CalibrationGenStage::RetainedRollback {
            self.bump_refusal();
            return Err(CalibrationRollbackError::InvalidStage {
                generation: target,
                current: stage,
                action: "prepare_rollback",
            });
        }
        if self.policy.enforce_anti_rollback_floor && order < self.min_allowed_sequence_order {
            self.bump_refusal();
            return Err(CalibrationRollbackError::AntiRollbackRefused {
                generation: target,
                candidate_order: order,
                minimum_order: self.min_allowed_sequence_order,
            });
        }
        if let Some(probe) = current_probe
            && let Some(reason) = hardware_compatibility_mismatch(&spec, probe)
        {
            self.bump_refusal();
            return Err(CalibrationRollbackError::IncompatibleRollbackTarget {
                generation: target,
                reason,
            });
        }

        self.record_prepared(
            operation_id,
            CalibrationTransitionKind::Rollback,
            target,
            contract_basis_digest,
            authority,
            now,
        )
    }

    /// Cleanly cancels a `Prepared` transition before commit (`request -> drain -> finalize`).
    /// Refuses cancelling an `Indeterminate` transition (reconciliation required).
    pub fn cancel_prepared_transition(
        &mut self,
        plan_digest: ContentDigest,
        now: TimestampNs,
    ) -> Result<(), CalibrationRollbackError> {
        self.check_clock_counted(now)?;
        let (pending_digest, is_indeterminate) = {
            let Some(pending) = self.pending_transition.as_ref() else {
                self.bump_refusal();
                return Err(CalibrationRollbackError::TransitionMismatch {
                    detail: "no pending transition to cancel".to_owned(),
                });
            };
            (
                pending.plan_digest,
                matches!(pending.state, PendingCalibrationState::Indeterminate { .. }),
            )
        };
        if pending_digest != plan_digest {
            self.bump_refusal();
            return Err(CalibrationRollbackError::TransitionMismatch {
                detail: format!(
                    "plan digest mismatch: pending {pending_digest}, requested {plan_digest}"
                ),
            });
        }
        if is_indeterminate {
            self.bump_refusal();
            return Err(CalibrationRollbackError::PendingTransitionActive {
                plan_digest,
                indeterminate: true,
            });
        }
        self.append_and_apply(
            CalibrationJournalEvent::TransitionCancelled { plan_digest },
            now,
        )
    }

    /// Phase 2 of activation or rollback: revalidates bound plan digest, epoch,
    /// target stage/floor, and cancellation, then atomically publishes the new
    /// [`ActiveCalibrationSnapshot`].
    pub fn commit_transition(
        &mut self,
        plan_digest: ContentDigest,
        expected_epoch: u64,
        cancelled: bool,
        now: TimestampNs,
    ) -> Result<CalibrationTransitionReceipt, CalibrationRollbackError> {
        self.check_clock_counted(now)?;
        let Some(pending) = self.pending_transition.clone() else {
            self.bump_refusal();
            return Err(CalibrationRollbackError::TransitionMismatch {
                detail: "no pending transition to commit".to_owned(),
            });
        };
        if pending.plan_digest != plan_digest {
            self.bump_refusal();
            return Err(CalibrationRollbackError::TransitionMismatch {
                detail: format!(
                    "plan digest mismatch: pending {}, requested {plan_digest}",
                    pending.plan_digest
                ),
            });
        }
        if matches!(pending.state, PendingCalibrationState::Indeterminate { .. }) {
            self.bump_refusal();
            return Err(CalibrationRollbackError::PendingTransitionActive {
                plan_digest,
                indeterminate: true,
            });
        }
        if cancelled {
            self.append_and_apply(
                CalibrationJournalEvent::TransitionCancelled { plan_digest },
                now,
            )?;
            return Err(CalibrationRollbackError::Cancelled {
                action: "commit_transition",
            });
        }
        if expected_epoch != self.activation_epoch
            || pending.expected_epoch != self.activation_epoch
        {
            self.bump_refusal();
            return Err(CalibrationRollbackError::TransitionMismatch {
                detail: format!(
                    "stale activation epoch: expected {expected_epoch}, current {}",
                    self.activation_epoch
                ),
            });
        }
        self.revalidate_pending_target(&pending)?;

        let new_epoch = self.activation_epoch.saturating_add(1);
        self.append_and_apply(
            CalibrationJournalEvent::TransitionCommitted {
                plan_digest,
                new_epoch,
            },
            now,
        )?;
        self.build_transition_receipt(&pending, now)
    }

    /// Marks an in-flight prepared transition `Indeterminate` after an ambiguous
    /// commit boundary (crash / lost ACK). Blocks conflicting work until reconciled.
    pub fn mark_transition_indeterminate(
        &mut self,
        plan_digest: ContentDigest,
        reason: &str,
        now: TimestampNs,
    ) -> Result<(), CalibrationRollbackError> {
        self.check_clock_counted(now)?;
        validate_reason(reason).inspect_err(|_| self.bump_refusal())?;
        let (pending_digest, already_indeterminate) = {
            let Some(pending) = self.pending_transition.as_ref() else {
                self.bump_refusal();
                return Err(CalibrationRollbackError::TransitionMismatch {
                    detail: "no pending transition to mark indeterminate".to_owned(),
                });
            };
            (
                pending.plan_digest,
                matches!(pending.state, PendingCalibrationState::Indeterminate { .. }),
            )
        };
        if pending_digest != plan_digest {
            self.bump_refusal();
            return Err(CalibrationRollbackError::TransitionMismatch {
                detail: format!(
                    "plan digest mismatch: pending {pending_digest}, requested {plan_digest}"
                ),
            });
        }
        if already_indeterminate {
            return Ok(());
        }
        self.append_and_apply(
            CalibrationJournalEvent::TransitionIndeterminate {
                plan_digest,
                reason: reason.to_owned(),
            },
            now,
        )
    }

    /// Conclusively reconciles an `Indeterminate` transition using verified
    /// external/durable evidence.
    pub fn reconcile_indeterminate(
        &mut self,
        plan_digest: ContentDigest,
        reconciliation: CalibrationReconciliation,
        now: TimestampNs,
    ) -> Result<Option<CalibrationTransitionReceipt>, CalibrationRollbackError> {
        self.check_clock_counted(now)?;
        let Some(pending) = self.pending_transition.clone() else {
            self.bump_refusal();
            return Err(CalibrationRollbackError::TransitionMismatch {
                detail: "no indeterminate transition to reconcile".to_owned(),
            });
        };
        if pending.plan_digest != plan_digest {
            self.bump_refusal();
            return Err(CalibrationRollbackError::TransitionMismatch {
                detail: format!(
                    "plan digest mismatch: pending {}, requested {plan_digest}",
                    pending.plan_digest
                ),
            });
        }
        if !matches!(pending.state, PendingCalibrationState::Indeterminate { .. }) {
            self.bump_refusal();
            return Err(CalibrationRollbackError::TransitionMismatch {
                detail: "pending transition is Prepared, not Indeterminate".to_owned(),
            });
        }
        match reconciliation {
            CalibrationReconciliation::ConfirmedCommitted { evidence_digest } => {
                validate_digest("evidence_digest", evidence_digest)
                    .inspect_err(|_| self.bump_refusal())?;
                self.revalidate_pending_target(&pending)?;
                let new_epoch = self.activation_epoch.saturating_add(1);
                self.append_and_apply(
                    CalibrationJournalEvent::TransitionCommitted {
                        plan_digest,
                        new_epoch,
                    },
                    now,
                )?;
                Ok(Some(self.build_transition_receipt(&pending, now)?))
            }
            CalibrationReconciliation::ConfirmedNotCommitted { evidence_digest } => {
                validate_digest("evidence_digest", evidence_digest)
                    .inspect_err(|_| self.bump_refusal())?;
                self.append_and_apply(
                    CalibrationJournalEvent::TransitionReconciledNotCommitted {
                        plan_digest,
                        evidence_digest,
                    },
                    now,
                )?;
                Ok(None)
            }
        }
    }

    /// Terminally revokes a calibration generation and optionally raises the
    /// anti-rollback floor above its `sequence_order`.
    pub fn revoke_generation(
        &mut self,
        generation: &CalibrationGeneration,
        authority: EffectAuthority,
        reason: &str,
        advance_anti_rollback_floor: bool,
        now: TimestampNs,
    ) -> Result<u64, CalibrationRollbackError> {
        self.check_clock_counted(now)?;
        validate_reason(reason).inspect_err(|_| self.bump_refusal())?;
        if let Err(err) = self.check_authority(&authority, &self.policy.required_revoke_capability)
        {
            self.bump_refusal();
            return Err(err);
        }
        let (stage, order) = {
            let Some(rec) = self.generations.get(generation) else {
                self.bump_refusal();
                return Err(CalibrationRollbackError::UnknownGeneration {
                    generation: generation.clone(),
                });
            };
            (rec.stage, rec.spec.sequence_order)
        };
        if stage == CalibrationGenStage::Revoked {
            return Ok(self.min_allowed_sequence_order);
        }
        let new_min = if advance_anti_rollback_floor {
            self.min_allowed_sequence_order.max(order.saturating_add(1))
        } else {
            self.min_allowed_sequence_order
        };
        self.append_and_apply(
            CalibrationJournalEvent::Revoked {
                generation: generation.clone(),
                authority,
                reason: reason.to_owned(),
                new_min_sequence_order: new_min,
            },
            now,
        )?;
        Ok(self.min_allowed_sequence_order)
    }

    /// Terminally retires an inactive calibration generation while respecting
    /// `rollback_retention_floor` and pending-transition locks.
    pub fn retire_generation(
        &mut self,
        generation: &CalibrationGeneration,
        authority: EffectAuthority,
        now: TimestampNs,
    ) -> Result<(), CalibrationRollbackError> {
        self.check_clock_counted(now)?;
        if let Err(err) = self.check_authority(&authority, &self.policy.required_retire_capability)
        {
            self.bump_refusal();
            return Err(err);
        }
        let Some(stage) = self.generations.get(generation).map(|r| r.stage) else {
            self.bump_refusal();
            return Err(CalibrationRollbackError::UnknownGeneration {
                generation: generation.clone(),
            });
        };
        if stage == CalibrationGenStage::Active {
            self.bump_refusal();
            return Err(CalibrationRollbackError::RetirementBlocked {
                generation: generation.clone(),
                reason: "cannot retire the active calibration generation".to_owned(),
            });
        }
        if stage.is_terminal() {
            self.bump_refusal();
            return Err(CalibrationRollbackError::InvalidStage {
                generation: generation.clone(),
                current: stage,
                action: "retire_generation",
            });
        }
        if self
            .pending_transition
            .as_ref()
            .is_some_and(|p| p.target_generation == *generation)
        {
            self.bump_refusal();
            return Err(CalibrationRollbackError::RetirementBlocked {
                generation: generation.clone(),
                reason: "generation is bound to a pending transition".to_owned(),
            });
        }
        if stage == CalibrationGenStage::RetainedRollback {
            let eligible = self
                .rollback_stack
                .iter()
                .filter(|g| {
                    self.generations
                        .get(*g)
                        .is_some_and(|r| r.stage == CalibrationGenStage::RetainedRollback)
                })
                .count();
            if eligible <= self.policy.rollback_retention_floor {
                self.bump_refusal();
                return Err(CalibrationRollbackError::RetirementBlocked {
                    generation: generation.clone(),
                    reason: format!(
                        "retaining {eligible} rollback target(s) required by rollback_retention_floor={}",
                        self.policy.rollback_retention_floor
                    ),
                });
            }
        }
        self.append_and_apply(
            CalibrationJournalEvent::Retired {
                generation: generation.clone(),
                authority,
            },
            now,
        )
    }

    /// Deterministically reconstructs an exact [`CalibrationRollbackManager`]
    /// from a verified hash-chained canonical journal (crash/restart proof).
    pub fn replay_journal(
        policy: CalibrationRollbackPolicy,
        entries: &[CalibrationJournalEntry],
    ) -> Result<Self, CalibrationRollbackError> {
        let mut mgr = Self::new(policy)?;
        let mut expected_prev = zero_digest();
        for (idx, entry) in entries.iter().enumerate() {
            let expected_seq = (idx as u64).saturating_add(1);
            if entry.sequence != expected_seq {
                return Err(CalibrationRollbackError::JournalCorrupt {
                    detail: format!(
                        "sequence gap or reorder: expected {expected_seq}, observed {}",
                        entry.sequence
                    ),
                });
            }
            if entry.prev_digest != expected_prev {
                return Err(CalibrationRollbackError::JournalCorrupt {
                    detail: format!("hash chain break at sequence {}", entry.sequence),
                });
            }
            let recomputed = CalibrationJournalEntry::compute_digest(
                entry.sequence,
                entry.prev_digest,
                entry.recorded_at,
                &entry.event,
            );
            if recomputed != entry.entry_digest {
                return Err(CalibrationRollbackError::JournalCorrupt {
                    detail: format!("entry digest mismatch at sequence {}", entry.sequence),
                });
            }
            if let Some(prev_ts) = mgr.last_timestamp
                && entry.recorded_at < prev_ts
            {
                return Err(CalibrationRollbackError::JournalCorrupt {
                    detail: format!(
                        "timestamp regression at sequence {}: {} < {}",
                        entry.sequence, entry.recorded_at.0, prev_ts.0
                    ),
                });
            }
            mgr.apply_event(entry.event.clone(), entry.recorded_at)?;
            mgr.last_timestamp = Some(entry.recorded_at);
            mgr.journal.push(entry.clone());
            expected_prev = entry.entry_digest;
        }
        Ok(mgr)
    }

    // ---- Internal helpers ----------------------------------------------------

    fn bump_refusal(&mut self) {
        self.metrics.refusals = self.metrics.refusals.saturating_add(1);
    }

    fn check_clock_counted(&mut self, now: TimestampNs) -> Result<(), CalibrationRollbackError> {
        if let Some(prev) = self.last_timestamp
            && now < prev
        {
            self.bump_refusal();
            return Err(CalibrationRollbackError::ClockRegression {
                previous: prev,
                observed: now,
            });
        }
        Ok(())
    }

    fn ensure_no_pending_transition(&mut self) -> Result<(), CalibrationRollbackError> {
        if let Some(pending) = &self.pending_transition {
            let plan_digest = pending.plan_digest;
            let indeterminate =
                matches!(pending.state, PendingCalibrationState::Indeterminate { .. });
            self.bump_refusal();
            return Err(CalibrationRollbackError::PendingTransitionActive {
                plan_digest,
                indeterminate,
            });
        }
        Ok(())
    }

    fn check_authority(
        &self,
        authority: &EffectAuthority,
        required_capability: &str,
    ) -> Result<(), CalibrationRollbackError> {
        if authority.principal.trim().is_empty()
            || authority.principal.len() > MAX_LABEL_BYTES
            || authority.principal.chars().any(char::is_control)
        {
            return Err(CalibrationRollbackError::AuthorityRefused {
                detail: "invalid effect authority principal".to_owned(),
            });
        }
        if authority.capability != required_capability {
            return Err(CalibrationRollbackError::AuthorityRefused {
                detail: format!(
                    "capability mismatch: required '{required_capability}', supplied '{}'",
                    authority.capability
                ),
            });
        }
        if let Some(fence) = authority.lease_fence
            && fence < self.highest_lease_fence
        {
            return Err(CalibrationRollbackError::AuthorityRefused {
                detail: format!(
                    "stale lease fence {fence} < highest committed {}",
                    self.highest_lease_fence
                ),
            });
        }
        Ok(())
    }

    fn latest_compatible_rollback_target(
        &self,
        probe: Option<&RuntimeSensorProbe>,
    ) -> Option<CalibrationGeneration> {
        self.rollback_stack
            .iter()
            .rev()
            .find(|gen_id| {
                self.generations.get(*gen_id).is_some_and(|rec| {
                    rec.stage == CalibrationGenStage::RetainedRollback
                        && (!self.policy.enforce_anti_rollback_floor
                            || rec.spec.sequence_order >= self.min_allowed_sequence_order)
                        && probe
                            .is_none_or(|p| hardware_compatibility_mismatch(&rec.spec, p).is_none())
                })
            })
            .cloned()
    }

    fn record_prepared(
        &mut self,
        operation_id: OperationId,
        kind: CalibrationTransitionKind,
        target_generation: CalibrationGeneration,
        contract_basis_digest: ContentDigest,
        authority: EffectAuthority,
        now: TimestampNs,
    ) -> Result<PreparedCalibrationTransition, CalibrationRollbackError> {
        let previous_active = self
            .active_snapshot
            .as_ref()
            .map(|s| s.active.calibration_generation.clone());
        let expected_epoch = self.activation_epoch;
        let plan_digest = PreparedCalibrationTransition::compute_plan_digest(
            &operation_id,
            kind,
            &target_generation,
            previous_active.as_ref(),
            expected_epoch,
            contract_basis_digest,
            &authority,
            now,
        );
        self.append_and_apply(
            CalibrationJournalEvent::TransitionPrepared {
                operation_id,
                kind,
                target_generation,
                previous_active,
                expected_epoch,
                contract_basis_digest,
                authority,
                plan_digest,
            },
            now,
        )?;
        self.pending_transition
            .clone()
            .ok_or_else(|| CalibrationRollbackError::JournalCorrupt {
                detail: "prepared calibration transition missing after apply".to_owned(),
            })
    }

    fn revalidate_pending_target(
        &mut self,
        pending: &PreparedCalibrationTransition,
    ) -> Result<(), CalibrationRollbackError> {
        let (stage, order) = {
            let Some(rec) = self.generations.get(&pending.target_generation) else {
                self.bump_refusal();
                return Err(CalibrationRollbackError::UnknownGeneration {
                    generation: pending.target_generation.clone(),
                });
            };
            (rec.stage, rec.spec.sequence_order)
        };
        if self.policy.enforce_anti_rollback_floor && order < self.min_allowed_sequence_order {
            self.bump_refusal();
            return Err(CalibrationRollbackError::AntiRollbackRefused {
                generation: pending.target_generation.clone(),
                candidate_order: order,
                minimum_order: self.min_allowed_sequence_order,
            });
        }
        let expected_stage = match pending.kind {
            CalibrationTransitionKind::Activate => CalibrationGenStage::Staged,
            CalibrationTransitionKind::Rollback => CalibrationGenStage::RetainedRollback,
        };
        if stage != expected_stage {
            self.bump_refusal();
            return Err(CalibrationRollbackError::InvalidStage {
                generation: pending.target_generation.clone(),
                current: stage,
                action: "commit_transition",
            });
        }
        Ok(())
    }

    fn build_transition_receipt(
        &self,
        pending: &PreparedCalibrationTransition,
        committed_at: TimestampNs,
    ) -> Result<CalibrationTransitionReceipt, CalibrationRollbackError> {
        let snapshot = self.active_snapshot.clone().ok_or_else(|| {
            CalibrationRollbackError::JournalCorrupt {
                detail: "active calibration snapshot missing immediately after commit".to_owned(),
            }
        })?;
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.calibration_transition_receipt.v1");
        enc.text(pending.operation_id.as_str());
        pending.kind.encode_canonical(&mut enc);
        enc.digest(pending.plan_digest);
        enc.digest(snapshot.snapshot_digest);
        match &pending.previous_active {
            Some(prev) => {
                enc.bool(true);
                prev.encode_canonical(&mut enc);
            }
            None => enc.bool(false),
        }
        enc.i128(committed_at.0);
        let receipt_digest = ContentDigest::sha256(&enc.finish());
        Ok(CalibrationTransitionReceipt {
            operation_id: pending.operation_id.clone(),
            kind: pending.kind,
            plan_digest: pending.plan_digest,
            snapshot,
            previous_active: pending.previous_active.clone(),
            committed_at,
            receipt_digest,
        })
    }

    fn append_and_apply(
        &mut self,
        event: CalibrationJournalEvent,
        now: TimestampNs,
    ) -> Result<(), CalibrationRollbackError> {
        if self.journal.len() >= MAX_JOURNAL_ENTRIES {
            self.bump_refusal();
            return Err(CalibrationRollbackError::CapacityExceeded {
                bound: "MAX_JOURNAL_ENTRIES",
                limit: MAX_JOURNAL_ENTRIES,
            });
        }
        let sequence = (self.journal.len() as u64).saturating_add(1);
        let prev_digest = self
            .journal
            .last()
            .map_or_else(zero_digest, |e| e.entry_digest);
        let entry_digest =
            CalibrationJournalEntry::compute_digest(sequence, prev_digest, now, &event);
        self.apply_event(event.clone(), now)?;
        self.last_timestamp = Some(now);
        self.journal.push(CalibrationJournalEntry {
            sequence,
            prev_digest,
            recorded_at: now,
            event,
            entry_digest,
        });
        Ok(())
    }

    fn apply_event(
        &mut self,
        event: CalibrationJournalEvent,
        now: TimestampNs,
    ) -> Result<(), CalibrationRollbackError> {
        match event {
            CalibrationJournalEvent::Staged { spec } => {
                spec.validate()?;
                let gen_id = spec.calibration_generation.clone();
                if self.generations.contains_key(&gen_id) {
                    return Err(CalibrationRollbackError::JournalCorrupt {
                        detail: format!("duplicate staged calibration '{gen_id}'"),
                    });
                }
                self.generations.insert(
                    gen_id,
                    CalibrationGenerationRecord {
                        spec,
                        stage: CalibrationGenStage::Staged,
                        staged_at: now,
                        invalidation: None,
                        revocation_reason: None,
                    },
                );
                self.metrics.staged = self.metrics.staged.saturating_add(1);
            }
            CalibrationJournalEvent::TransitionPrepared {
                operation_id,
                kind,
                target_generation,
                previous_active,
                expected_epoch,
                contract_basis_digest,
                authority,
                plan_digest,
            } => {
                if self.pending_transition.is_some() {
                    return Err(CalibrationRollbackError::JournalCorrupt {
                        detail: "overlapping prepared calibration transition in journal".to_owned(),
                    });
                }
                let recomputed = PreparedCalibrationTransition::compute_plan_digest(
                    &operation_id,
                    kind,
                    &target_generation,
                    previous_active.as_ref(),
                    expected_epoch,
                    contract_basis_digest,
                    &authority,
                    now,
                );
                if recomputed != plan_digest {
                    return Err(CalibrationRollbackError::JournalCorrupt {
                        detail: "prepared calibration transition plan_digest mismatch".to_owned(),
                    });
                }
                if let Some(fence) = authority.lease_fence {
                    self.highest_lease_fence = self.highest_lease_fence.max(fence);
                }
                self.pending_transition = Some(PreparedCalibrationTransition {
                    operation_id,
                    kind,
                    target_generation,
                    previous_active,
                    expected_epoch,
                    contract_basis_digest,
                    authority,
                    prepared_at: now,
                    state: PendingCalibrationState::Prepared,
                    plan_digest,
                });
            }
            CalibrationJournalEvent::TransitionCancelled { plan_digest } => {
                let Some(pending) = &self.pending_transition else {
                    return Err(CalibrationRollbackError::JournalCorrupt {
                        detail: "cancelled transition without pending plan".to_owned(),
                    });
                };
                if pending.plan_digest != plan_digest {
                    return Err(CalibrationRollbackError::JournalCorrupt {
                        detail: "cancelled transition plan_digest mismatch".to_owned(),
                    });
                }
                self.pending_transition = None;
                self.metrics.cancellations = self.metrics.cancellations.saturating_add(1);
            }
            CalibrationJournalEvent::TransitionIndeterminate {
                plan_digest,
                reason,
            } => {
                let Some(pending) = &mut self.pending_transition else {
                    return Err(CalibrationRollbackError::JournalCorrupt {
                        detail: "indeterminate transition without pending plan".to_owned(),
                    });
                };
                if pending.plan_digest != plan_digest {
                    return Err(CalibrationRollbackError::JournalCorrupt {
                        detail: "indeterminate transition plan_digest mismatch".to_owned(),
                    });
                }
                pending.state = PendingCalibrationState::Indeterminate {
                    reason,
                    recorded_at: now,
                };
                self.metrics.indeterminates = self.metrics.indeterminates.saturating_add(1);
            }
            CalibrationJournalEvent::TransitionCommitted {
                plan_digest,
                new_epoch,
            } => {
                let pending = self.pending_transition.take().ok_or_else(|| {
                    CalibrationRollbackError::JournalCorrupt {
                        detail: "committed transition without pending plan".to_owned(),
                    }
                })?;
                if pending.plan_digest != plan_digest {
                    return Err(CalibrationRollbackError::JournalCorrupt {
                        detail: "committed transition plan_digest mismatch".to_owned(),
                    });
                }
                if new_epoch != self.activation_epoch.saturating_add(1) {
                    return Err(CalibrationRollbackError::JournalCorrupt {
                        detail: format!(
                            "non-monotonic calibration epoch: expected {}, observed {new_epoch}",
                            self.activation_epoch.saturating_add(1)
                        ),
                    });
                }

                // Displace previous active into RetainedRollback if still healthy.
                if let Some(prev_snap) = self.active_snapshot.take() {
                    let prev_id = prev_snap.active.calibration_generation;
                    if prev_id != pending.target_generation
                        && let Some(prev_rec) = self.generations.get_mut(&prev_id)
                        && prev_rec.stage == CalibrationGenStage::Active
                    {
                        prev_rec.stage = CalibrationGenStage::RetainedRollback;
                        self.rollback_stack.retain(|g| g != &prev_id);
                        self.rollback_stack.push(prev_id);
                        while self.rollback_stack.len() > self.policy.max_rollback_depth {
                            self.rollback_stack.remove(0);
                        }
                    }
                }

                self.rollback_stack
                    .retain(|g| g != &pending.target_generation);
                let target_spec = {
                    let target_rec = self
                        .generations
                        .get_mut(&pending.target_generation)
                        .ok_or_else(|| CalibrationRollbackError::JournalCorrupt {
                            detail: format!(
                                "commit target '{}' missing from registry",
                                pending.target_generation
                            ),
                        })?;
                    target_rec.stage = CalibrationGenStage::Active;
                    target_rec.spec.clone()
                };

                self.activation_epoch = new_epoch;
                let rollback_target = self.latest_compatible_rollback_target(None);
                let snapshot_digest = ActiveCalibrationSnapshot::compute_digest(
                    new_epoch,
                    &target_spec,
                    rollback_target.as_ref(),
                    now,
                    pending.contract_basis_digest,
                    &pending.authority.principal,
                );
                self.active_snapshot = Some(ActiveCalibrationSnapshot {
                    activation_epoch: new_epoch,
                    active: target_spec,
                    rollback_target,
                    activated_at: now,
                    contract_basis_digest: pending.contract_basis_digest,
                    authority_principal: pending.authority.principal,
                    snapshot_digest,
                });
                match pending.kind {
                    CalibrationTransitionKind::Activate => {
                        self.metrics.activations = self.metrics.activations.saturating_add(1);
                    }
                    CalibrationTransitionKind::Rollback => {
                        self.metrics.rollbacks = self.metrics.rollbacks.saturating_add(1);
                    }
                }
            }
            CalibrationJournalEvent::TransitionReconciledNotCommitted { plan_digest, .. } => {
                let Some(pending) = &self.pending_transition else {
                    return Err(CalibrationRollbackError::JournalCorrupt {
                        detail: "reconciled-not-committed without pending plan".to_owned(),
                    });
                };
                if pending.plan_digest != plan_digest {
                    return Err(CalibrationRollbackError::JournalCorrupt {
                        detail: "reconciled-not-committed plan_digest mismatch".to_owned(),
                    });
                }
                self.pending_transition = None;
            }
            CalibrationJournalEvent::Invalidated {
                generation,
                trigger,
                cascaded_extrinsics,
                evidence_digest,
            } => {
                let rec = self.generations.get_mut(&generation).ok_or_else(|| {
                    CalibrationRollbackError::JournalCorrupt {
                        detail: format!("invalidated unknown generation '{generation}'"),
                    }
                })?;
                let record_digest = InvalidationRecord::compute_digest(
                    &generation,
                    &trigger,
                    &cascaded_extrinsics,
                    evidence_digest,
                    now,
                );
                let cascaded_count = cascaded_extrinsics.len() as u64;
                rec.stage = CalibrationGenStage::Invalidated;
                rec.invalidation = Some(InvalidationRecord {
                    generation: generation.clone(),
                    trigger,
                    cascaded_extrinsics,
                    evidence_digest,
                    invalidated_at: now,
                    record_digest,
                });
                self.rollback_stack.retain(|g| g != &generation);
                if self
                    .active_snapshot
                    .as_ref()
                    .is_some_and(|s| s.active.calibration_generation == generation)
                {
                    self.active_snapshot = None;
                }
                if self.pending_transition.as_ref().is_some_and(|p| {
                    p.target_generation == generation
                        && matches!(p.state, PendingCalibrationState::Prepared)
                }) {
                    self.pending_transition = None;
                }
                self.metrics.invalidations = self.metrics.invalidations.saturating_add(1);
                self.metrics.cascaded_extrinsics_invalidated = self
                    .metrics
                    .cascaded_extrinsics_invalidated
                    .saturating_add(cascaded_count);
            }
            CalibrationJournalEvent::Revoked {
                generation,
                authority,
                reason,
                new_min_sequence_order,
            } => {
                let rec = self.generations.get_mut(&generation).ok_or_else(|| {
                    CalibrationRollbackError::JournalCorrupt {
                        detail: format!("revoked unknown generation '{generation}'"),
                    }
                })?;
                rec.stage = CalibrationGenStage::Revoked;
                rec.revocation_reason = Some(reason);
                if let Some(fence) = authority.lease_fence {
                    self.highest_lease_fence = self.highest_lease_fence.max(fence);
                }
                self.min_allowed_sequence_order =
                    self.min_allowed_sequence_order.max(new_min_sequence_order);
                self.rollback_stack.retain(|g| g != &generation);
                if self
                    .active_snapshot
                    .as_ref()
                    .is_some_and(|s| s.active.calibration_generation == generation)
                {
                    self.active_snapshot = None;
                }
                if self.pending_transition.as_ref().is_some_and(|p| {
                    p.target_generation == generation
                        && matches!(p.state, PendingCalibrationState::Prepared)
                }) {
                    self.pending_transition = None;
                }
                self.metrics.revocations = self.metrics.revocations.saturating_add(1);
            }
            CalibrationJournalEvent::Retired {
                generation,
                authority,
            } => {
                let rec = self.generations.get_mut(&generation).ok_or_else(|| {
                    CalibrationRollbackError::JournalCorrupt {
                        detail: format!("retired unknown generation '{generation}'"),
                    }
                })?;
                rec.stage = CalibrationGenStage::Retired;
                if let Some(fence) = authority.lease_fence {
                    self.highest_lease_fence = self.highest_lease_fence.max(fence);
                }
                self.rollback_stack.retain(|g| g != &generation);
                self.metrics.retirements = self.metrics.retirements.saturating_add(1);
            }
        }
        Ok(())
    }
}

fn check_probe_against_spec(
    spec: &CalibrationGenerationSpec,
    probe: &RuntimeSensorProbe,
    active_intrinsics_cert: Option<&IntrinsicsCertificate>,
    reprojection_tolerance_upx: u64,
    max_extrinsics_error_upx: u64,
) -> Result<Option<InvalidationTrigger>, CalibrationRollbackError> {
    if probe.device_id != spec.device_id {
        return Ok(Some(InvalidationTrigger::DeviceIdMismatch {
            expected: spec.device_id.clone(),
            observed: probe.device_id.clone(),
        }));
    }
    if probe.device_generation != spec.device_generation {
        return Ok(Some(InvalidationTrigger::DeviceGenerationChanged {
            expected: spec.device_generation.clone(),
            observed: probe.device_generation.clone(),
        }));
    }
    if probe.firmware_generation != spec.firmware_generation {
        return Ok(Some(InvalidationTrigger::FirmwareGenerationChanged {
            expected: spec.firmware_generation.clone(),
            observed: probe.firmware_generation.clone(),
        }));
    }
    if probe.observed_width_px != spec.width_px
        || probe.observed_height_px != spec.height_px
        || probe.observed_crop != spec.expected_crop
    {
        return Ok(Some(InvalidationTrigger::ResolutionOrCropChanged {
            expected_size: (spec.width_px, spec.height_px),
            observed_size: (probe.observed_width_px, probe.observed_height_px),
            expected_crop: spec.expected_crop,
            observed_crop: probe.observed_crop,
        }));
    }
    if probe.observed_at.0 < spec.validity.earliest.0
        || probe.observed_at.0 > spec.validity.latest.0
    {
        return Ok(Some(InvalidationTrigger::ValidityExpired {
            observed_at: probe.observed_at,
            valid_until: spec.validity.latest,
        }));
    }
    if let Some(sample) = &probe.observed_sample {
        let cert =
            active_intrinsics_cert.ok_or_else(|| CalibrationRollbackError::InvalidInput {
                field: "active_intrinsics_cert",
                detail: "intrinsics certificate required to evaluate live reprojection sample"
                    .to_owned(),
            })?;
        if cert.certificate_digest != spec.intrinsics_digest {
            return Err(CalibrationRollbackError::InvalidInput {
                field: "active_intrinsics_cert",
                detail: "supplied intrinsics certificate digest does not match active generation"
                    .to_owned(),
            });
        }
        let observed_error_upx = cert.evaluate_sample_error(sample).map_err(|e| {
            CalibrationRollbackError::InvalidInput {
                field: "observed_sample",
                detail: format!("reprojection evaluation failed: {e}"),
            }
        })?;
        if observed_error_upx > reprojection_tolerance_upx {
            return Ok(Some(InvalidationTrigger::ReprojectionContradiction {
                point_id: sample.point_id,
                observed_error_upx,
                tolerance_upx: reprojection_tolerance_upx,
            }));
        }
    }
    if let Some(ext_err) = probe.observed_extrinsics_error_upx
        && ext_err > max_extrinsics_error_upx
    {
        return Ok(Some(InvalidationTrigger::MountOrExtrinsicsDrift {
            observed_error_upx: ext_err,
            tolerance_upx: max_extrinsics_error_upx,
        }));
    }
    Ok(None)
}

fn hardware_compatibility_mismatch(
    spec: &CalibrationGenerationSpec,
    probe: &RuntimeSensorProbe,
) -> Option<String> {
    if probe.device_id != spec.device_id {
        return Some(format!(
            "device_id mismatch: target '{}', current '{}'",
            spec.device_id, probe.device_id
        ));
    }
    if probe.device_generation != spec.device_generation {
        return Some(format!(
            "device_generation mismatch: target '{}', current '{}'",
            spec.device_generation, probe.device_generation
        ));
    }
    if probe.firmware_generation != spec.firmware_generation {
        return Some(format!(
            "firmware_generation mismatch: target '{}', current '{}'",
            spec.firmware_generation, probe.firmware_generation
        ));
    }
    if probe.observed_width_px != spec.width_px
        || probe.observed_height_px != spec.height_px
        || probe.observed_crop != spec.expected_crop
    {
        return Some(format!(
            "resolution/crop mismatch: target {}x{} ({:?}), current {}x{} ({:?})",
            spec.width_px,
            spec.height_px,
            spec.expected_crop,
            probe.observed_width_px,
            probe.observed_height_px,
            probe.observed_crop
        ));
    }
    if probe.observed_at.0 < spec.validity.earliest.0
        || probe.observed_at.0 > spec.validity.latest.0
    {
        return Some(format!(
            "validity window expired: observed {} outside [{}..={}]",
            probe.observed_at.0, spec.validity.earliest.0, spec.validity.latest.0
        ));
    }
    None
}

const fn pressure_rank(p: ResourcePressure) -> u8 {
    match p {
        ResourcePressure::Nominal => 0,
        ResourcePressure::Elevated => 1,
        ResourcePressure::Constrained => 2,
        ResourcePressure::Critical => 3,
    }
}

fn validate_label(field: &'static str, value: &str) -> Result<(), CalibrationRollbackError> {
    if value.trim().is_empty()
        || value.len() > MAX_LABEL_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(CalibrationRollbackError::InvalidInput {
            field,
            detail: format!("must be 1..={MAX_LABEL_BYTES} non-control bytes"),
        });
    }
    Ok(())
}

fn validate_reason(reason: &str) -> Result<(), CalibrationRollbackError> {
    if reason.trim().is_empty()
        || reason.len() > MAX_REASON_BYTES
        || reason.chars().any(char::is_control)
    {
        return Err(CalibrationRollbackError::InvalidInput {
            field: "reason",
            detail: format!("must be 1..={MAX_REASON_BYTES} non-control bytes"),
        });
    }
    Ok(())
}

fn validate_digest(
    field: &'static str,
    digest: ContentDigest,
) -> Result<(), CalibrationRollbackError> {
    if digest.algorithm() != DigestAlgorithm::Sha256 || digest.bytes() == [0; 32] {
        return Err(CalibrationRollbackError::InvalidInput {
            field,
            detail: "must be a non-zero SHA-256 digest".to_owned(),
        });
    }
    Ok(())
}

fn zero_digest() -> ContentDigest {
    ContentDigest::new(DigestAlgorithm::Sha256, [0; 32])
}
