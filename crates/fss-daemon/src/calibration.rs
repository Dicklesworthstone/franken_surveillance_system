#![forbid(unsafe_code)]
//! Exact deployment and model bindings for operator-supplied measured score calibration.
//! Counts and corpus identity are declarations, not field-qualification claims. All numeric
//! intervals are reconstructed by the existing fusion reference; JSON supplies no likelihoods.

use crate::perception::{MotionSamplingPolicy, PerceptionConfig};
use crate::{DaemonError, SiteManifest};
use fss_core::json_input::Value;
use fss_core::{
    CanonicalDecoder, CanonicalEncoder, ContentDigest, DigestAlgorithm, MAX_SENSOR_REGIONS,
    SensorId,
};
use fss_fusion::ScoreCalibration;
use fss_fusion::calibration::MAX_BINS;
use fss_reference::ingest::model_pool::VerifiedResidentModel;
use fss_reference::ingest::privacy_mask::MaskBinding;
use std::collections::{BTreeMap, BTreeSet};

/// Optional inline calibration profile schema in site.json.
pub const DETECTOR_CALIBRATION_SCHEMA: &str = "fss.daemon.detector_calibration.v1";
/// Canonical identity of deployment, model recipe, privacy, corpus and measured counts.
pub const DETECTOR_CALIBRATION_DOMAIN: &str = "fss.daemon.detector_calibration.v1";
/// Nonlegacy sampling extension; historical keyframe profile bytes keep their original domain.
pub const DETECTOR_CALIBRATION_SAMPLING_DOMAIN: &str = "fss.daemon.detector_calibration.v2";
/// Epoch binding of the inference/privacy receipt and calibration applicability.
pub const CALIBRATED_PERCEPTION_DOMAIN: &str = "fss.daemon.calibrated_perception.v1";
const MAX_CLASSES: usize = 256;
const MAX_TOTAL_BINS: usize = 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
struct ClassCounts {
    label: String,
    edges: Vec<u32>,
    counts: Vec<(u64, u64)>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct PrivacyScope {
    binding_digest: ContentDigest,
    generation: Option<u64>,
}

/// Immutable declaration of measured detector score bins scoped to an exact deployment.
/// Unlisted classes stay uncalibrated. Privacy drift disables the profile, not recording.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectorCalibrationProfile {
    manifest_basis_digest: ContentDigest,
    package_digest: ContentDigest,
    execution_profile_digest: ContentDigest,
    detector_contract_digest: ContentDigest,
    corpus_digest: ContentDigest,
    sentinel_interval_frames: u64,
    min_foreground_pixels_trigger: u64,
    motion_sampling_policy: MotionSamplingPolicy,
    masks: BTreeMap<SensorId, PrivacyScope>,
    classes: BTreeMap<u32, ClassCounts>,
}

impl DetectorCalibrationProfile {
    /// Parses a bounded strict control object. Unknown fields and duplicate declarations refuse
    /// the entire profile; the enclosing native JSON parser rejects duplicate object keys.
    pub fn from_value(value: &Value) -> Result<Self, DaemonError> {
        let root = object(
            value,
            &[
                "schema",
                "manifest_basis_digest",
                "package_digest",
                "execution_profile_digest",
                "detector_contract_digest",
                "corpus_digest",
                "sentinel_interval_frames",
                "min_foreground_pixels_trigger",
                "motion_sampling_policy",
                "masks",
                "classes",
            ],
        )?;
        if text(root, "schema")? != DETECTOR_CALIBRATION_SCHEMA {
            return Err(invalid("unsupported detector calibration schema"));
        }
        let raw_masks = array(root, "masks")?;
        if raw_masks.is_empty() || raw_masks.len() > MAX_SENSOR_REGIONS {
            return Err(invalid(
                "calibration requires a bounded complete camera privacy scope",
            ));
        }
        let mut masks = BTreeMap::new();
        for raw in raw_masks {
            let mask = object(raw, &["sensor_id", "binding_digest", "generation"])?;
            let sensor = SensorId::parse(text(mask, "sensor_id")?)
                .map_err(|_| invalid("invalid calibration sensor identity"))?;
            let generation = match mask.get("generation") {
                Some(Value::Null) => None,
                Some(_) => {
                    let generation = number(mask, "generation")?;
                    if generation == 0 {
                        return Err(invalid(
                            "calibration policy generation must be nonzero or null",
                        ));
                    }
                    Some(generation)
                }
                None => {
                    return Err(invalid(
                        "calibration requires explicit mask generation or null",
                    ));
                }
            };
            let binding_digest = digest(mask, "binding_digest")?;
            if generation.is_none() && binding_digest != MaskBinding::NoPolicy.digest() {
                return Err(invalid(
                    "null calibration generation requires the no-policy binding",
                ));
            }
            if masks
                .insert(
                    sensor,
                    PrivacyScope {
                        binding_digest,
                        generation,
                    },
                )
                .is_some()
            {
                return Err(invalid("duplicate calibration sensor"));
            }
        }
        let raw_classes = array(root, "classes")?;
        if raw_classes.is_empty() || raw_classes.len() > MAX_CLASSES {
            return Err(invalid(
                "calibration classes exceed the nonempty class bound",
            ));
        }
        let mut classes = BTreeMap::new();
        let mut labels = BTreeSet::new();
        let mut total_bins = 0_usize;
        for raw in raw_classes {
            let class = object(raw, &["class_index", "label", "bins"])?;
            let index = u32::try_from(number(class, "class_index")?)
                .map_err(|_| invalid("calibration class index out of range"))?;
            if index as usize >= MAX_CLASSES {
                return Err(invalid("calibration class index out of range"));
            }
            let label = text(class, "label")?;
            if label.is_empty()
                || label.len() > 128
                || label.chars().any(char::is_control)
                || !labels.insert(label.to_owned())
            {
                return Err(invalid("invalid or duplicate calibration class label"));
            }
            let raw_bins = array(class, "bins")?;
            total_bins = total_bins
                .checked_add(raw_bins.len())
                .ok_or_else(|| invalid("calibration bin count overflow"))?;
            if raw_bins.is_empty() || raw_bins.len() > MAX_BINS || total_bins > MAX_TOTAL_BINS {
                return Err(invalid("calibration bin count exceeds bounds"));
            }
            let mut edges = Vec::with_capacity(raw_bins.len());
            let mut counts = Vec::with_capacity(raw_bins.len());
            for raw_bin in raw_bins {
                let bin = object(raw_bin, &["lo_ppm", "positives", "negatives"])?;
                edges.push(
                    u32::try_from(number(bin, "lo_ppm")?)
                        .map_err(|_| invalid("calibration score out of range"))?,
                );
                counts.push((number(bin, "positives")?, number(bin, "negatives")?));
            }
            ScoreCalibration::from_counts("daemon:calibration-validation", &edges, &counts)
                .map_err(|_| invalid("invalid measured calibration bins or counts"))?;
            if classes
                .insert(
                    index,
                    ClassCounts {
                        label: label.to_owned(),
                        edges,
                        counts,
                    },
                )
                .is_some()
            {
                return Err(invalid("duplicate calibration class index"));
            }
        }
        let sentinel_interval_frames = number(root, "sentinel_interval_frames")?;
        let min_foreground_pixels_trigger = number(root, "min_foreground_pixels_trigger")?;
        if sentinel_interval_frames == 0 || min_foreground_pixels_trigger == 0 {
            return Err(invalid("calibration sampling bounds must be positive"));
        }
        let motion_sampling_policy = match root.get("motion_sampling_policy") {
            None => MotionSamplingPolicy::KeyframeV1,
            Some(Value::Text(value)) => MotionSamplingPolicy::parse(value)
                .map_err(|_| invalid("unknown calibration motion sampling policy"))?,
            Some(_) => return Err(invalid("calibration motion sampling policy must be text")),
        };
        Ok(Self {
            manifest_basis_digest: digest(root, "manifest_basis_digest")?,
            package_digest: digest(root, "package_digest")?,
            execution_profile_digest: digest(root, "execution_profile_digest")?,
            detector_contract_digest: digest(root, "detector_contract_digest")?,
            corpus_digest: digest(root, "corpus_digest")?,
            sentinel_interval_frames,
            min_foreground_pixels_trigger,
            motion_sampling_policy,
            masks,
            classes,
        })
    }

    /// Canonical bytes, independent of JSON order/whitespace, retained with perception evidence.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = CanonicalEncoder::new();
        e.text("fss.canonical.v1");
        e.text(match self.motion_sampling_policy {
            MotionSamplingPolicy::KeyframeV1 => DETECTOR_CALIBRATION_DOMAIN,
            MotionSamplingPolicy::ContinuousV1 => DETECTOR_CALIBRATION_SAMPLING_DOMAIN,
        });
        for digest in [
            self.manifest_basis_digest,
            self.package_digest,
            self.execution_profile_digest,
            self.detector_contract_digest,
            self.corpus_digest,
        ] {
            e.digest(digest);
        }
        e.u64(self.sentinel_interval_frames);
        e.u64(self.min_foreground_pixels_trigger);
        if self.motion_sampling_policy != MotionSamplingPolicy::KeyframeV1 {
            e.text(self.motion_sampling_policy.as_str());
        }
        e.u64(self.masks.len() as u64);
        for (sensor, mask) in &self.masks {
            e.text(sensor.as_str());
            e.digest(mask.binding_digest);
            e.bool(mask.generation.is_some());
            if let Some(generation) = mask.generation {
                e.u64(generation);
            }
        }
        e.u64(self.classes.len() as u64);
        for (index, class) in &self.classes {
            e.u32(*index);
            e.text(&class.label);
            e.u64(class.edges.len() as u64);
            for (edge, (positives, negatives)) in class.edges.iter().zip(&class.counts) {
                e.u32(*edge);
                e.u64(*positives);
                e.u64(*negatives);
            }
        }
        e.finish()
    }

    /// Complete canonical profile identity.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        ContentDigest::sha256(&self.to_bytes())
    }

    /// Reconstructs a retained profile with the same semantic and allocation bounds as JSON.
    /// Noncanonical ordering, trailing bytes and invalid measured counts refuse.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DaemonError> {
        if bytes.len() > 256 * 1024 {
            return Err(invalid(
                "retained calibration profile exceeds its byte bound",
            ));
        }
        let mut d = CanonicalDecoder::new(bytes);
        if d.text()? != "fss.canonical.v1" {
            return Err(invalid("invalid retained calibration profile domain"));
        }
        let sampling_extension = match d.text()? {
            DETECTOR_CALIBRATION_DOMAIN => false,
            DETECTOR_CALIBRATION_SAMPLING_DOMAIN => true,
            _ => return Err(invalid("invalid retained calibration profile domain")),
        };
        let mut root = BTreeMap::from([(
            "schema".to_owned(),
            Value::Text(DETECTOR_CALIBRATION_SCHEMA.to_owned()),
        )]);
        for key in [
            "manifest_basis_digest",
            "package_digest",
            "execution_profile_digest",
            "detector_contract_digest",
            "corpus_digest",
        ] {
            root.insert(key.to_owned(), Value::Text(d.digest()?.to_text()));
        }
        for key in ["sentinel_interval_frames", "min_foreground_pixels_trigger"] {
            root.insert(key.to_owned(), Value::Number(d.u64()?.to_string()));
        }
        if sampling_extension {
            root.insert(
                "motion_sampling_policy".to_owned(),
                Value::Text(d.text()?.to_owned()),
            );
        }
        let mask_count = d.u64()?;
        if mask_count == 0 || mask_count > MAX_SENSOR_REGIONS as u64 {
            return Err(invalid("retained calibration camera count exceeds bounds"));
        }
        let mut masks = Vec::new();
        for _ in 0..mask_count {
            let sensor = Value::Text(d.text()?.to_owned());
            let binding = Value::Text(d.digest()?.to_text());
            let generation = if d.bool()? {
                Value::Number(d.u64()?.to_string())
            } else {
                Value::Null
            };
            masks.push(Value::Object(BTreeMap::from([
                ("sensor_id".to_owned(), sensor),
                ("binding_digest".to_owned(), binding),
                ("generation".to_owned(), generation),
            ])));
        }
        root.insert("masks".to_owned(), Value::Array(masks));
        let class_count = d.u64()?;
        if class_count == 0 || class_count > MAX_CLASSES as u64 {
            return Err(invalid("retained calibration class count exceeds bounds"));
        }
        let mut classes = Vec::new();
        let mut total_bins = 0;
        for _ in 0..class_count {
            let index = Value::Number(d.u32()?.to_string());
            let label = Value::Text(d.text()?.to_owned());
            let bin_count = d.u64()?;
            if bin_count == 0
                || bin_count > MAX_BINS as u64
                || total_bins + bin_count > MAX_TOTAL_BINS as u64
            {
                return Err(invalid("retained calibration bin count exceeds bounds"));
            }
            total_bins += bin_count;
            let mut bins = Vec::new();
            for _ in 0..bin_count {
                bins.push(Value::Object(BTreeMap::from([
                    ("lo_ppm".to_owned(), Value::Number(d.u32()?.to_string())),
                    ("positives".to_owned(), Value::Number(d.u64()?.to_string())),
                    ("negatives".to_owned(), Value::Number(d.u64()?.to_string())),
                ])));
            }
            classes.push(Value::Object(BTreeMap::from([
                ("class_index".to_owned(), index),
                ("label".to_owned(), label),
                ("bins".to_owned(), Value::Array(bins)),
            ])));
        }
        root.insert("classes".to_owned(), Value::Array(classes));
        d.ensure_finished()?;
        let profile = Self::from_value(&Value::Object(root))?;
        if profile.to_bytes() != bytes {
            return Err(invalid("retained calibration profile is not canonical"));
        }
        Ok(profile)
    }

    pub(crate) fn validate_manifest(&self, manifest: &SiteManifest) -> Result<(), DaemonError> {
        if manifest.detector_package_digest != Some(self.package_digest)
            || manifest.detector_package_path.is_none()
            || manifest.calibration_basis_digest() != self.manifest_basis_digest
        {
            return Err(invalid(
                "detector calibration does not match the exact manifest/package basis",
            ));
        }
        if self.masks.len() != manifest.cameras.len()
            || manifest
                .cameras
                .iter()
                .any(|camera| !self.masks.contains_key(&camera.sensor_id))
        {
            return Err(invalid(
                "detector calibration must bind the complete camera inventory",
            ));
        }
        Ok(())
    }

    pub(crate) fn admit(
        &self,
        manifest: &SiteManifest,
        config: &PerceptionConfig,
        resident: &VerifiedResidentModel,
    ) -> Result<(), DaemonError> {
        self.validate_manifest(manifest)?;
        if config.default_calibration.is_some() || !config.class_calibrations.is_empty() {
            return Err(invalid(
                "deployment calibration cannot mix with programmatic overrides",
            ));
        }
        if config.sentinel_interval_frames != self.sentinel_interval_frames
            || config.min_foreground_pixels_trigger as u64 != self.min_foreground_pixels_trigger
            || config.motion_sampling_policy != self.motion_sampling_policy
            || resident.key().package_digest != self.package_digest
            || resident.key().execution_profile_digest != self.execution_profile_digest
        {
            return Err(invalid(
                "detector calibration does not match the effective sampling/model recipe",
            ));
        }
        let contract = resident
            .rgb_detection_contract()
            .ok_or_else(|| invalid("detector calibration requires a verified RGB detector"))?;
        if contract.digest() != self.detector_contract_digest {
            return Err(invalid(
                "detector calibration differs from the loaded detector contract",
            ));
        }
        for (index, class) in &self.classes {
            if contract.spec().labels.get(*index as usize) != Some(&class.label) {
                return Err(invalid(
                    "detector calibration class differs from the loaded vocabulary",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn matches_privacy(&self, bindings: &BTreeMap<SensorId, MaskBinding>) -> bool {
        self.masks.len() == bindings.len()
            && self.masks.iter().all(|(sensor, expected)| {
                bindings.get(sensor).is_some_and(|binding| {
                    binding.digest() == expected.binding_digest
                        && binding.generation() == expected.generation
                })
            })
    }

    pub(crate) fn tables(&self) -> Result<BTreeMap<String, ScoreCalibration>, DaemonError> {
        let digest = self.digest();
        self.classes
            .iter()
            .map(|(index, class)| {
                let generation = format!("daemon:{digest}:class:{index}");
                let calibration =
                    ScoreCalibration::from_counts(&generation, &class.edges, &class.counts)
                        .map_err(|_| invalid("detector calibration reconstruction failed"))?;
                Ok((class.label.clone(), calibration))
            })
            .collect()
    }
}

pub(crate) fn calibrated_epoch_bytes(
    inference_privacy_digest: ContentDigest,
    profile: ContentDigest,
    active: bool,
) -> Vec<u8> {
    let mut e = CanonicalEncoder::new();
    e.text("fss.canonical.v1");
    e.text(CALIBRATED_PERCEPTION_DOMAIN);
    e.digest(inference_privacy_digest);
    e.digest(profile);
    e.bool(active);
    e.finish()
}
fn invalid(detail: &str) -> DaemonError {
    DaemonError::InvalidManifest {
        detail: detail.to_owned(),
    }
}
fn object<'a>(
    value: &'a Value,
    allowed: &[&str],
) -> Result<&'a BTreeMap<String, Value>, DaemonError> {
    let fields = value
        .object()
        .ok_or_else(|| invalid("calibration entry must be an object"))?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(invalid("unknown detector calibration field"));
    }
    Ok(fields)
}
fn text<'a>(fields: &'a BTreeMap<String, Value>, key: &str) -> Result<&'a str, DaemonError> {
    fields
        .get(key)
        .and_then(Value::text)
        .ok_or_else(|| invalid("missing calibration text field"))
}
fn array<'a>(fields: &'a BTreeMap<String, Value>, key: &str) -> Result<&'a [Value], DaemonError> {
    fields
        .get(key)
        .and_then(Value::array)
        .ok_or_else(|| invalid("missing calibration array field"))
}
fn number(fields: &BTreeMap<String, Value>, key: &str) -> Result<u64, DaemonError> {
    let Some(value @ Value::Number(_)) = fields.get(key) else {
        return Err(invalid(
            "calibration counts and bounds must be JSON integers",
        ));
    };
    value
        .integer()
        .and_then(|n| u64::try_from(n).ok())
        .ok_or_else(|| invalid("calibration integer out of range"))
}
fn digest(fields: &BTreeMap<String, Value>, key: &str) -> Result<ContentDigest, DaemonError> {
    let raw = text(fields, key)?;
    let value = ContentDigest::parse(raw).map_err(|_| invalid("invalid calibration digest"))?;
    if value.algorithm() != DigestAlgorithm::Sha256 || value.to_text() != raw {
        return Err(invalid("calibration requires canonical SHA-256 identities"));
    }
    Ok(value)
}
