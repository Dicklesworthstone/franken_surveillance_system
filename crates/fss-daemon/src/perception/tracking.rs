#![forbid(unsafe_code)]
//! Bounded camera-local association using the native tracker's exact input witnesses.
//!
//! A prepared frame is a transaction: no motion state, source watermark, or public identity
//! changes until its caller has admitted all corresponding observations. Predictions never
//! become observations. Public identities name local associations, not physical persons.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{ContentDigest, MAX_SENSOR_REGIONS, SensorId, StreamId};
use fss_reference::ingest::tracker::{
    Detection, MAX_CHECKED_TRACKS, MultiObjectTracker, TrackerConfig, TrackerLimits,
    TrackerStepError,
};

/// Aggregate per-camera ceiling, across all classes, not a separate allowance for each label.
pub(super) const MAX_CAMERA_TRACKS: usize = MAX_CHECKED_TRACKS;
/// A long interval without a source frame cannot preserve a constant-cadence motion estimate.
const MAX_TRACK_IDLE_NS: i128 = 2_000_000_000;

#[derive(Clone, Copy, Debug)]
pub(super) struct TrackingModel<'a> {
    pub model_id: &'a str,
    pub package_digest: ContentDigest,
    pub generation: &'a str,
    pub execution_profile_digest: ContentDigest,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct TrackingFrame<'a> {
    pub sensor_id: &'a SensorId,
    pub stream_id: &'a str,
    pub stream_generation: u64,
    pub sequence: u64,
    pub source_digest: ContentDigest,
    pub dimensions: [u32; 2],
    pub zone_id: &'a str,
    pub media_pts_ns: i128,
    pub host_receive_ns: i128,
    pub discontinuity_before: bool,
    pub clock_step_threshold_ns: u64,
    pub inference_ran: bool,
    pub model: TrackingModel<'a>,
}

/// Borrows the original detector row. Association never substitutes a nearby or higher-score
/// row for the one actually selected by the native global assignment.
#[derive(Clone, Copy, Debug)]
pub(super) struct TrackingDetection<'a> {
    pub class_index: usize,
    pub label: &'a str,
    pub score_bits: u32,
    pub bounds: [u32; 4],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ObservedTrack {
    pub detection_index: usize,
    pub track_id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TrackingError {
    InvalidFrame,
    InvalidDetection,
    UnknownSensor,
    Limit,
    CounterExhausted,
    Tracker(TrackerStepError),
}

impl std::fmt::Display for TrackingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidFrame => "invalid live tracking source identity or timing",
            Self::InvalidDetection => "invalid live tracking detection or class binding",
            Self::UnknownSensor => "unregistered live tracking sensor",
            Self::Limit => "live tracking frame exceeds per-camera bounds",
            Self::CounterExhausted => "live tracking identity exhausted",
            Self::Tracker(_) => "native checked tracking step refused",
        })
    }
}

impl std::error::Error for TrackingError {}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ModelIdentity {
    model_id: String,
    package_digest: ContentDigest,
    generation: String,
    execution_profile_digest: ContentDigest,
}

impl From<TrackingModel<'_>> for ModelIdentity {
    fn from(model: TrackingModel<'_>) -> Self {
        Self {
            model_id: model.model_id.to_owned(),
            package_digest: model.package_digest,
            generation: model.generation.to_owned(),
            execution_profile_digest: model.execution_profile_digest,
        }
    }
}

#[derive(Clone, Debug)]
struct SourceFrame {
    stream_id: String,
    stream_generation: u64,
    sequence: u64,
    source_digest: ContentDigest,
    dimensions: [u32; 2],
    zone_id: String,
    media_pts_ns: i128,
    host_receive_ns: i128,
    model: ModelIdentity,
}

impl From<TrackingFrame<'_>> for SourceFrame {
    fn from(frame: TrackingFrame<'_>) -> Self {
        Self {
            stream_id: frame.stream_id.to_owned(),
            stream_generation: frame.stream_generation,
            sequence: frame.sequence,
            source_digest: frame.source_digest,
            dimensions: frame.dimensions,
            zone_id: frame.zone_id.to_owned(),
            media_pts_ns: frame.media_pts_ns,
            host_receive_ns: frame.host_receive_ns,
            model: frame.model.into(),
        }
    }
}

#[derive(Clone)]
struct ClassTracker {
    label: String,
    tracker: MultiObjectTracker,
    /// Only active local tracker IDs are retained. Removed associations cannot be resurrected.
    public_ids: BTreeMap<u64, u64>,
}

impl ClassTracker {
    fn new(label: &str) -> Result<Self, TrackingError> {
        let tracker = MultiObjectTracker::new(TrackerConfig {
            min_hits: 2,
            max_misses: 3,
            iou_threshold: 0.1,
            process_noise: 1.0,
            measurement_noise: 1.0,
        })
        .map_err(|_| TrackingError::InvalidFrame)?;
        Ok(Self {
            label: label.to_owned(),
            tracker,
            public_ids: BTreeMap::new(),
        })
    }
}

#[derive(Clone, Default)]
struct SourceTracking {
    last: Option<SourceFrame>,
    classes: BTreeMap<usize, ClassTracker>,
    reset_pending: bool,
}

/// Candidate state for one source. Constructed and committed only by the perception owner.
pub(super) struct PreparedTrackingFrame {
    sensor_id: SensorId,
    source: SourceTracking,
    pub assignments: Vec<ObservedTrack>,
    pub next_track_id: u64,
    pub reset_observations: bool,
    pub reset_clock: bool,
}

pub(super) struct LiveTracking {
    sources: BTreeMap<SensorId, SourceTracking>,
}

impl LiveTracking {
    pub fn new(sensors: impl Iterator<Item = SensorId>) -> Result<Self, TrackingError> {
        let mut sources = BTreeMap::new();
        for sensor in sensors {
            if sources.len() == MAX_SENSOR_REGIONS
                || sources.insert(sensor, SourceTracking::default()).is_some()
            {
                return Err(TrackingError::Limit);
            }
        }
        if sources.is_empty() {
            return Err(TrackingError::Limit);
        }
        Ok(Self { sources })
    }

    /// Shared admission before live Stage-1 work and before association. Retained probes use
    /// a separate cascade and do not call this gate. A conflicting reuse is never a replay.
    pub fn source_is_stale(
        &self,
        sensor: &SensorId,
        stream_id: &str,
        generation: u64,
        sequence: u64,
        digest: ContentDigest,
    ) -> Result<bool, TrackingError> {
        if generation == 0 || sequence == 0 || StreamId::parse(stream_id).is_err() {
            return Err(TrackingError::InvalidFrame);
        }
        let source = self
            .sources
            .get(sensor)
            .ok_or(TrackingError::UnknownSensor)?;
        let Some(last) = &source.last else {
            return Ok(false);
        };
        if generation < last.stream_generation {
            return Ok(true);
        }
        if generation == last.stream_generation {
            if stream_id != last.stream_id
                || (sequence == last.sequence && digest != last.source_digest)
            {
                return Err(TrackingError::InvalidFrame);
            }
            return Ok(sequence <= last.sequence);
        }
        Ok(false)
    }

    /// Clear motion after health/source exclusion without forgetting the source high-water
    /// mark: buffered old-generation frames still cannot re-enter live perception.
    pub fn invalidate_sensor(&mut self, sensor: &SensorId) -> Result<(), TrackingError> {
        let source = self
            .sources
            .get_mut(sensor)
            .ok_or(TrackingError::UnknownSensor)?;
        source.classes.clear();
        source.reset_pending = true;
        Ok(())
    }

    /// Admit a new topology atomically. Existing sensors retain only stale-frame watermarks;
    /// no association crosses topology/model activation. Public IDs live in the owner.
    pub fn reconfigured(
        &self,
        sensors: impl Iterator<Item = SensorId>,
    ) -> Result<Self, TrackingError> {
        let mut next = Self::new(sensors)?;
        for (sensor, source) in &mut next.sources {
            source.last = self.sources.get(sensor).and_then(|old| old.last.clone());
            source.reset_pending = true;
        }
        Ok(next)
    }

    /// Returns `None` for a stale/repeated source frame without advancing any state. Bounds
    /// and input admission precede copying the source's at-most-128 active tracks. A refused
    /// class or aggregate transaction consumes no identities or motion steps.
    pub fn prepare(
        &self,
        frame: TrackingFrame<'_>,
        detections: &[TrackingDetection<'_>],
        mut next_track_id: u64,
    ) -> Result<Option<PreparedTrackingFrame>, TrackingError> {
        validate_frame(frame, detections)?;
        if next_track_id == 0 {
            return Err(TrackingError::CounterExhausted);
        }
        let old = self
            .sources
            .get(frame.sensor_id)
            .ok_or(TrackingError::UnknownSensor)?;
        if self.source_is_stale(
            frame.sensor_id,
            frame.stream_id,
            frame.stream_generation,
            frame.sequence,
            frame.source_digest,
        )? {
            return Ok(None);
        }
        let model: ModelIdentity = frame.model.into();
        let mut reset = old.reset_pending || frame.discontinuity_before;
        let mut reset_clock = false;
        if let Some(last) = &old.last {
            if frame.stream_generation == last.stream_generation {
                let offset = frame
                    .host_receive_ns
                    .checked_sub(frame.media_pts_ns)
                    .ok_or(TrackingError::InvalidFrame)?;
                let previous_offset = last
                    .host_receive_ns
                    .checked_sub(last.media_pts_ns)
                    .ok_or(TrackingError::InvalidFrame)?;
                reset |= last.sequence.checked_add(1) != Some(frame.sequence)
                    || frame.media_pts_ns <= last.media_pts_ns
                    || frame.host_receive_ns < last.host_receive_ns
                    || frame.host_receive_ns.saturating_sub(last.host_receive_ns)
                        > MAX_TRACK_IDLE_NS
                    || frame.media_pts_ns.saturating_sub(last.media_pts_ns) > MAX_TRACK_IDLE_NS
                    || offset.abs_diff(previous_offset) > u128::from(frame.clock_step_threshold_ns);
            } else {
                reset = true;
                reset_clock = true;
            }
            reset |= frame.dimensions != last.dimensions
                || frame.zone_id != last.zone_id
                || model != last.model;
        }
        let mut source = if reset {
            SourceTracking::default()
        } else {
            old.clone()
        };
        let mut classes: BTreeMap<usize, Vec<(usize, &TrackingDetection<'_>)>> = BTreeMap::new();
        for (index, detection) in detections.iter().enumerate() {
            classes
                .entry(detection.class_index)
                .or_default()
                .push((index, detection));
            if let Some(class) = source.classes.get(&detection.class_index) {
                if class.label != detection.label {
                    return Err(TrackingError::InvalidDetection);
                }
            } else {
                source
                    .classes
                    .insert(detection.class_index, ClassTracker::new(detection.label)?);
            }
        }
        let mut assignments = Vec::with_capacity(detections.len());
        let mut active_total = 0_usize;
        for (class_index, class) in &mut source.classes {
            let rows = classes.get(class_index).map_or(&[][..], Vec::as_slice);
            let boxes: Vec<_> = rows
                .iter()
                .map(|(_, row)| Detection {
                    box_x: f64::from(row.bounds[0]) / 256.0,
                    box_y: f64::from(row.bounds[1]) / 256.0,
                    box_w: f64::from(row.bounds[2] - row.bounds[0]) / 256.0,
                    box_h: f64::from(row.bounds[3] - row.bounds[1]) / 256.0,
                })
                .collect();
            // An unsampled/skipped frame advances only prediction/miss ageing. It supplies
            // no detection or absence evidence. A forced probe never enters this API.
            let result = class
                .tracker
                .try_step_assigned(&boxes, TrackerLimits::default())
                .map_err(TrackingError::Tracker)?;
            active_total = active_total
                .checked_add(result.output.tracks.len())
                .filter(|count| *count <= MAX_CAMERA_TRACKS)
                .ok_or(TrackingError::Limit)?;
            let live: BTreeSet<_> = result.output.tracks.iter().map(|track| track.id).collect();
            class.public_ids.retain(|id, _| live.contains(id));
            for assignment in result.assignments {
                let (input_index, _) = rows
                    .get(assignment.detection_index)
                    .ok_or(TrackingError::InvalidDetection)?;
                let public_id = match class.public_ids.get(&assignment.track_id) {
                    Some(id) => *id,
                    None => {
                        let id = next_track_id;
                        next_track_id = next_track_id
                            .checked_add(1)
                            .ok_or(TrackingError::CounterExhausted)?;
                        class.public_ids.insert(assignment.track_id, id);
                        id
                    }
                };
                assignments.push(ObservedTrack {
                    detection_index: *input_index,
                    track_id: public_id,
                });
            }
        }
        source
            .classes
            .retain(|_, class| !class.public_ids.is_empty());
        assignments.sort_unstable_by_key(|assignment| assignment.detection_index);
        if assignments.len() != detections.len()
            || assignments
                .iter()
                .enumerate()
                .any(|(index, assignment)| assignment.detection_index != index)
        {
            return Err(TrackingError::InvalidDetection);
        }
        source.last = Some(frame.into());
        source.reset_pending = false;
        Ok(Some(PreparedTrackingFrame {
            sensor_id: frame.sensor_id.clone(),
            source,
            assignments,
            next_track_id,
            reset_observations: reset,
            reset_clock,
        }))
    }

    pub fn commit(&mut self, prepared: PreparedTrackingFrame) {
        self.sources.insert(prepared.sensor_id, prepared.source);
    }
}

fn valid_text(value: &str, limit: usize) -> bool {
    !value.is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
}

fn validate_frame(
    frame: TrackingFrame<'_>,
    detections: &[TrackingDetection<'_>],
) -> Result<(), TrackingError> {
    if frame.stream_generation == 0
        || frame.sequence == 0
        || frame.dimensions.contains(&0)
        || StreamId::parse(frame.stream_id).is_err()
        || !valid_text(frame.zone_id, 64)
        || !valid_text(frame.model.model_id, 256)
        || !valid_text(frame.model.generation, 256)
        || (!frame.inference_ran && !detections.is_empty())
    {
        return Err(TrackingError::InvalidFrame);
    }
    if detections.len() > MAX_CAMERA_TRACKS {
        return Err(TrackingError::Limit);
    }
    let mut labels = BTreeMap::new();
    for detection in detections {
        let [left, top, right, bottom] = detection.bounds;
        let score = f32::from_bits(detection.score_bits);
        if !valid_text(detection.label, 64)
            || !score.is_finite()
            || !(0.0..=1.0).contains(&score)
            || left >= right
            || top >= bottom
            || u64::from(right) > u64::from(frame.dimensions[0]) * 256
            || u64::from(bottom) > u64::from(frame.dimensions[1]) * 256
            || labels
                .insert(detection.class_index, detection.label)
                .is_some_and(|label| label != detection.label)
        {
            return Err(TrackingError::InvalidDetection);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "tracking_tests.rs"]
mod tests;
