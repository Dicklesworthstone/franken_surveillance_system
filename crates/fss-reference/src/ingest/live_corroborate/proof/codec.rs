#![forbid(unsafe_code)]
//! Strict bounded decoders of the original canonical preimages.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{
    CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest, EventId, SensorId,
};
use fss_fusion::{
    Calibration, Coverage, EvidenceItem, FusionPolicy, FusionQuery, LlrInterval, Observability,
    ScoreCalibration, Severity,
};

use super::super::{
    BoundedCaptureInterval, CameraHomography, CameraTopologyEntry, ClockAnomaly, ClockBasis,
    ClockOffsetReceipt, LIVE_CORROBORATE_CLOCK_RECEIPT_DOMAIN, LIVE_CORROBORATE_OBSERVATION_DOMAIN,
    LIVE_CORROBORATE_TOPOLOGY_DOMAIN, LiveCorroborateError, LiveObservation, MAX_CLOCK_ANOMALIES,
    MAX_CLOCK_WINDOW_SIZE, MAX_DECLARED_DOMAINS_PER_CAMERA, MAX_SHARED_ZONES, MAX_TOPOLOGY_CAMERAS,
    MAX_TRANSIT_CORRIDORS, MatchMechanism, SharedZoneOverlap, SiteTopologyRegistry,
    TransitCorridor,
};
use super::{LIVE_EXPLANATION_DOMAIN, LiveExplanationProof, MAX_LIVE_EXPLANATION_BYTES, invalid};

const MAX_TEXT: usize = 256;
// The topology contract permits per-camera zone inventories. Bound a retained inventory
// independently of its aggregate byte limit before allocating its set.
const MAX_CAMERA_ZONES: usize = 4096;

pub(super) fn validate_topology_bound(
    topology: &SiteTopologyRegistry,
) -> Result<(), LiveCorroborateError> {
    let mut total = 256_usize;
    let mut add = |n: usize| -> Result<(), LiveCorroborateError> {
        total = total.checked_add(n).ok_or_else(invalid)?;
        if total > MAX_LIVE_EXPLANATION_BYTES {
            return Err(invalid());
        }
        Ok(())
    };
    for camera in topology.cameras.values() {
        if camera.zones.len() > MAX_CAMERA_ZONES {
            return Err(invalid());
        }
        add(camera.sensor_id.len() + 128)?;
        for text in camera.failure_domains.iter().chain(camera.zones.iter()) {
            add(text.len() + 8)?;
        }
    }
    for zone in &topology.shared_zones {
        add(zone.zone_id.len() + 32)?;
        for camera in &zone.cameras {
            add(camera.len() + 8)?;
        }
    }
    for corridor in &topology.transit_corridors {
        add(corridor.corridor_id.len()
            + corridor.from_camera.len()
            + corridor.from_zone.len()
            + corridor.to_camera.len()
            + corridor.to_zone.len()
            + 64)?;
    }
    Ok(())
}

pub(super) fn checked<'a>(
    bytes: &'a [u8],
    expected: ContentDigest,
    domain: &str,
) -> Result<CanonicalDecoder<'a>, LiveCorroborateError> {
    if bytes.is_empty()
        || bytes.len() > MAX_LIVE_EXPLANATION_BYTES
        || ContentDigest::sha256(bytes) != expected
    {
        return Err(invalid());
    }
    let mut d = CanonicalDecoder::new(bytes);
    if d.text()? != domain {
        return Err(invalid());
    }
    Ok(d)
}

pub(super) fn text(
    d: &mut CanonicalDecoder<'_>,
    max: usize,
) -> Result<String, LiveCorroborateError> {
    let value = d.text()?;
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok(value.to_owned())
}

pub(super) fn count(
    d: &mut CanonicalDecoder<'_>,
    max: usize,
) -> Result<usize, LiveCorroborateError> {
    let value = usize::try_from(d.u64()?).map_err(|_| invalid())?;
    if value > max {
        return Err(invalid());
    }
    Ok(value)
}

fn set(
    d: &mut CanonicalDecoder<'_>,
    max: usize,
    text_max: usize,
) -> Result<BTreeSet<String>, LiveCorroborateError> {
    let n = count(d, max)?;
    let mut out = BTreeSet::new();
    for _ in 0..n {
        if !out.insert(text(d, text_max)?) {
            return Err(invalid());
        }
    }
    Ok(out)
}

pub(super) fn u128_value(d: &mut CanonicalDecoder<'_>) -> Result<u128, LiveCorroborateError> {
    Ok((u128::from(d.u64()?) << 64) | u128::from(d.u64()?))
}

fn encode_u128(e: &mut CanonicalEncoder, value: u128) {
    e.u64((value >> 64) as u64);
    e.u64(value as u64);
}

fn basis(d: &mut CanonicalDecoder<'_>) -> Result<ClockBasis, LiveCorroborateError> {
    let result = match d.u8()? {
        1 => ClockBasis::BoundedReceiveEnvelope,
        2 => ClockBasis::AuthenticatedNtp,
        3 => ClockBasis::CalibrationShuttleSync,
        _ => return Err(invalid()),
    };
    if d.text()? != result.as_str() {
        return Err(invalid());
    }
    Ok(result)
}

fn finite(d: &mut CanonicalDecoder<'_>) -> Result<f64, LiveCorroborateError> {
    let value = f64::from_bits(d.u64()?);
    if !value.is_finite() {
        return Err(invalid());
    }
    Ok(value)
}

impl LiveObservation {
    /// Decodes only the exact original observation preimage under its expected identity.
    pub fn decode_verified(
        bytes: &[u8],
        expected: ContentDigest,
    ) -> Result<Self, LiveCorroborateError> {
        let mut d = checked(bytes, expected, LIVE_CORROBORATE_OBSERVATION_DOMAIN)?;
        let sensor_id = text(&mut d, MAX_TEXT)?;
        let stream_id = text(&mut d, MAX_TEXT)?;
        let zone_id = text(&mut d, 64)?;
        let track_id = d.u64()?;
        let foot_px = if d.bool()? {
            Some([finite(&mut d)?, finite(&mut d)?])
        } else {
            None
        };
        let class_label = text(&mut d, 64)?;
        let score_ppm = d.u32()?;
        let bounded_capture = BoundedCaptureInterval {
            earliest_ns: d.i128()?,
            latest_ns: d.i128()?,
            clock_basis: basis(&mut d)?,
            offset_uncertainty_ns: u128_value(&mut d)?,
        };
        let result = Self {
            sensor_id,
            stream_id,
            zone_id,
            track_id,
            foot_px,
            class_label,
            score_ppm,
            bounded_capture,
            source_capsule_digest: d.digest()?,
            model_receipt_digest: d.digest()?,
            cascade_receipt_digest: d.digest()?,
        };
        d.ensure_finished()?;
        result.validate()?;
        if result.canonical_bytes() != bytes {
            return Err(invalid());
        }
        Ok(result)
    }
}

impl ClockOffsetReceipt {
    /// Exact checked preimage of the existing clock receipt identity.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, LiveCorroborateError> {
        SensorId::parse(self.sensor_id.clone())?;
        if self.sample_count == 0
            || self.sample_count > MAX_CLOCK_WINDOW_SIZE
            || self.min_offset_ns > self.max_offset_ns
            || self.offset_uncertainty_ns != self.max_offset_ns.abs_diff(self.min_offset_ns)
            || self.anomalies.len() > MAX_CLOCK_ANOMALIES
        {
            return Err(invalid());
        }
        let mut e = CanonicalEncoder::new();
        e.text(LIVE_CORROBORATE_CLOCK_RECEIPT_DOMAIN);
        e.text(&self.sensor_id);
        self.clock_basis.encode_canonical(&mut e);
        e.u64(self.sample_count as u64);
        e.i128(self.min_offset_ns);
        e.i128(self.max_offset_ns);
        encode_u128(&mut e, self.offset_uncertainty_ns);
        e.u64(self.anomalies.len() as u64);
        for anomaly in &self.anomalies {
            match *anomaly {
                ClockAnomaly::ClockStepJump {
                    previous_offset_ns,
                    observed_offset_ns,
                    jump_magnitude_ns,
                } if jump_magnitude_ns != previous_offset_ns.abs_diff(observed_offset_ns) => {
                    return Err(invalid());
                }
                ClockAnomaly::NonMonotonicMediaPts {
                    previous_pts_ns,
                    observed_pts_ns,
                } if observed_pts_ns > previous_pts_ns => return Err(invalid()),
                ClockAnomaly::NonMonotonicHostReceive {
                    previous_host_ns,
                    observed_host_ns,
                } if observed_host_ns >= previous_host_ns => return Err(invalid()),
                _ => {}
            }
            anomaly.encode_canonical(&mut e);
        }
        let bytes = e.finish_checked()?;
        if ContentDigest::sha256(&bytes) != self.receipt_digest {
            return Err(invalid());
        }
        Ok(bytes)
    }

    /// Decodes and verifies an original clock receipt, including bounded anomaly history.
    pub fn decode_verified(
        bytes: &[u8],
        expected: ContentDigest,
    ) -> Result<Self, LiveCorroborateError> {
        let mut d = checked(bytes, expected, LIVE_CORROBORATE_CLOCK_RECEIPT_DOMAIN)?;
        let sensor_id = text(&mut d, MAX_TEXT)?;
        let clock_basis = basis(&mut d)?;
        let sample_count = count(&mut d, MAX_CLOCK_WINDOW_SIZE)?;
        let min_offset_ns = d.i128()?;
        let max_offset_ns = d.i128()?;
        let offset_uncertainty_ns = u128_value(&mut d)?;
        let n = count(&mut d, MAX_CLOCK_ANOMALIES)?;
        let mut anomalies = Vec::with_capacity(n);
        for _ in 0..n {
            let name = d.text()?;
            let anomaly = match (name, d.u8()?) {
                ("clock_step_jump", 1) => ClockAnomaly::ClockStepJump {
                    previous_offset_ns: d.i128()?,
                    observed_offset_ns: d.i128()?,
                    jump_magnitude_ns: u128_value(&mut d)?,
                },
                ("non_monotonic_media_pts", 2) => ClockAnomaly::NonMonotonicMediaPts {
                    previous_pts_ns: d.i128()?,
                    observed_pts_ns: d.i128()?,
                },
                ("non_monotonic_host_receive", 3) => ClockAnomaly::NonMonotonicHostReceive {
                    previous_host_ns: d.i128()?,
                    observed_host_ns: d.i128()?,
                },
                _ => return Err(invalid()),
            };
            anomalies.push(anomaly);
        }
        d.ensure_finished()?;
        let result = Self {
            sensor_id,
            clock_basis,
            sample_count,
            min_offset_ns,
            max_offset_ns,
            offset_uncertainty_ns,
            anomalies,
            receipt_digest: expected,
        };
        if result.canonical_bytes()? != bytes {
            return Err(invalid());
        }
        Ok(result)
    }
}

impl SiteTopologyRegistry {
    /// Decodes a bounded complete historical topology and checks its original canonical identity.
    pub fn decode_verified(
        bytes: &[u8],
        expected: ContentDigest,
    ) -> Result<Self, LiveCorroborateError> {
        let mut d = checked(bytes, expected, LIVE_CORROBORATE_TOPOLOGY_DOMAIN)?;
        let site_id = text(&mut d, 64)?;
        let default_homography_time_gate_ns = d.u64()?;
        let n = count(&mut d, MAX_TOPOLOGY_CAMERAS)?;
        let mut cameras = BTreeMap::new();
        for _ in 0..n {
            let sensor_id = text(&mut d, MAX_TEXT)?;
            let failure_domains = set(&mut d, MAX_DECLARED_DOMAINS_PER_CAMERA, 120)?;
            let homography = if d.bool()? {
                let mut matrix = [0.0; 9];
                for x in &mut matrix {
                    *x = finite(&mut d)?;
                }
                Some(CameraHomography {
                    matrix,
                    distance_gate: finite(&mut d)?,
                })
            } else {
                None
            };
            let zones = set(&mut d, MAX_CAMERA_ZONES, 64)?;
            let camera = CameraTopologyEntry {
                sensor_id: sensor_id.clone(),
                failure_domains,
                homography,
                zones,
            };
            if cameras.insert(sensor_id, camera).is_some() {
                return Err(invalid());
            }
        }
        let n = count(&mut d, MAX_SHARED_ZONES)?;
        let mut shared_zones = Vec::with_capacity(n);
        for _ in 0..n {
            shared_zones.push(SharedZoneOverlap {
                zone_id: text(&mut d, 64)?,
                cameras: set(&mut d, MAX_TOPOLOGY_CAMERAS, MAX_TEXT)?,
                max_separation_ns: d.u64()?,
            });
        }
        let n = count(&mut d, MAX_TRANSIT_CORRIDORS)?;
        let mut transit_corridors = Vec::with_capacity(n);
        for _ in 0..n {
            transit_corridors.push(TransitCorridor {
                corridor_id: text(&mut d, 64)?,
                from_camera: text(&mut d, MAX_TEXT)?,
                from_zone: text(&mut d, 64)?,
                to_camera: text(&mut d, MAX_TEXT)?,
                to_zone: text(&mut d, 64)?,
                min_transit_ns: d.u64()?,
                max_transit_ns: d.u64()?,
                bidirectional: d.bool()?,
            });
        }
        d.ensure_finished()?;
        let result = Self {
            site_id,
            default_homography_time_gate_ns,
            cameras,
            shared_zones,
            transit_corridors,
        };
        result.validate()?;
        if result.canonical_bytes() != bytes {
            return Err(invalid());
        }
        Ok(result)
    }
}

pub(super) fn decode_header(
    bytes: &[u8],
    expected: ContentDigest,
) -> Result<LiveExplanationProof, LiveCorroborateError> {
    let mut d = checked(bytes, expected, LIVE_EXPLANATION_DOMAIN)?;
    let event_id = EventId::parse(text(&mut d, MAX_TEXT)?)?;
    let event_revision = d.u64()?;
    let supersedes = if d.bool()? { Some(d.digest()?) } else { None };
    let sequence = d.u64()?;
    let topology_digest = d.digest()?;
    let n = count(&mut d, 2)?;
    let mut observation_digests = Vec::with_capacity(n);
    for _ in 0..n {
        observation_digests.push(d.digest()?);
    }
    let n = count(&mut d, 2)?;
    let mut clock_receipt_digests = Vec::with_capacity(n);
    for _ in 0..n {
        clock_receipt_digests.push(d.digest()?);
    }
    let match_mechanism = decode_mechanism(&mut d)?;
    let max_clock_uncertainty_ns = d.u64()?;
    let allow_class_mismatch = d.bool()?;
    if count(&mut d, 2)? != 2 {
        return Err(invalid());
    }
    let mut score_calibrations = Vec::with_capacity(2);
    for _ in 0..2 {
        score_calibrations.push(if d.bool()? {
            Some(decode_calibration(&mut d)?)
        } else {
            None
        });
    }
    let fusion_query_digest = d.digest()?;
    let fusion_decision_digest = d.digest()?;
    d.ensure_finished()?;
    let result = LiveExplanationProof {
        event_id,
        event_revision,
        supersedes,
        sequence,
        topology_digest,
        observation_digests,
        clock_receipt_digests,
        match_mechanism,
        max_clock_uncertainty_ns,
        allow_class_mismatch,
        score_calibrations,
        fusion_query_digest,
        fusion_decision_digest,
    };
    if result.canonical_bytes()? != bytes {
        return Err(invalid());
    }
    Ok(result)
}

pub(super) fn decode_mechanism(
    d: &mut CanonicalDecoder<'_>,
) -> Result<MatchMechanism, LiveCorroborateError> {
    let name = d.text()?;
    let result = match (name, d.u8()?) {
        ("ground_homography", 1) => MatchMechanism::GroundHomography {
            zone_id: text(d, 64)?,
            distance: finite(d)?,
            distance_gate: finite(d)?,
            ground_a: [finite(d)?, finite(d)?],
            ground_b: [finite(d)?, finite(d)?],
            max_separation_ns: u128_value(d)?,
        },
        ("shared_zone", 2) => MatchMechanism::SharedZone {
            zone_id: text(d, 64)?,
            max_separation_ns: u128_value(d)?,
        },
        ("transit_corridor", 3) => MatchMechanism::TransitCorridor {
            corridor_id: text(d, 64)?,
            from_camera: text(d, MAX_TEXT)?,
            from_zone: text(d, 64)?,
            to_camera: text(d, MAX_TEXT)?,
            to_zone: text(d, 64)?,
            min_elapsed_ns: d.i128()?,
            max_elapsed_ns: d.i128()?,
        },
        _ => return Err(invalid()),
    };
    validate_mechanism(&result)?;
    Ok(result)
}

pub(super) fn validate_mechanism(mechanism: &MatchMechanism) -> Result<(), LiveCorroborateError> {
    let valid = |text: &str, max: usize| {
        !text.is_empty() && text.len() <= max && !text.chars().any(char::is_control)
    };
    match mechanism {
        MatchMechanism::GroundHomography {
            zone_id,
            distance,
            distance_gate,
            ground_a,
            ground_b,
            ..
        } => {
            if !valid(zone_id, 64)
                || !distance.is_finite()
                || *distance < 0.0
                || !distance_gate.is_finite()
                || *distance_gate <= 0.0
                || distance > distance_gate
                || !ground_a
                    .iter()
                    .chain(ground_b.iter())
                    .all(|v| v.is_finite())
            {
                return Err(invalid());
            }
        }
        MatchMechanism::SharedZone { zone_id, .. } => {
            if !valid(zone_id, 64) {
                return Err(invalid());
            }
        }
        MatchMechanism::TransitCorridor {
            corridor_id,
            from_camera,
            from_zone,
            to_camera,
            to_zone,
            min_elapsed_ns,
            max_elapsed_ns,
        } => {
            SensorId::parse(from_camera.clone())?;
            SensorId::parse(to_camera.clone())?;
            if from_camera == to_camera
                || !valid(corridor_id, 64)
                || !valid(from_zone, 64)
                || !valid(to_zone, 64)
                || *min_elapsed_ns < 0
                || min_elapsed_ns > max_elapsed_ns
            {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

fn llr(d: &mut CanonicalDecoder<'_>) -> Result<LlrInterval, LiveCorroborateError> {
    let lo = i64::try_from(d.i128()?).map_err(|_| invalid())?;
    let hi = i64::try_from(d.i128()?).map_err(|_| invalid())?;
    Ok(LlrInterval::new(lo, hi)?)
}

fn i64_value(d: &mut CanonicalDecoder<'_>) -> Result<i64, LiveCorroborateError> {
    i64::try_from(d.i128()?).map_err(|_| invalid())
}

/// This profile intentionally admits the native matched-pair query only, not arbitrary agents'
/// opportunities/probes or a different historical fusion implementation.
pub(super) fn decode_query(
    bytes: &[u8],
    expected: ContentDigest,
) -> Result<FusionQuery, LiveCorroborateError> {
    let mut d = checked(bytes, expected, fss_fusion::FUSION_QUERY_DOMAIN)?;
    if d.text()? != fss_fusion::IMPLEMENTATION_ID {
        return Err(invalid());
    }
    let hypothesis = text(&mut d, MAX_TEXT)?;
    let kind = text(&mut d, MAX_TEXT)?;
    let prior = llr(&mut d)?;
    if count(&mut d, 2)? != 2 {
        return Err(invalid());
    }
    let mut evidence = Vec::with_capacity(2);
    for _ in 0..2 {
        let id = text(&mut d, MAX_TEXT)?;
        let sensor = text(&mut d, MAX_TEXT)?;
        let failure_domains = set(&mut d, fss_fusion::MAX_DOMAINS_PER_ITEM, MAX_TEXT)?;
        let calibration = match d.u8()? {
            0 => Calibration::Calibrated {
                generation: text(&mut d, MAX_TEXT)?,
                llr: llr(&mut d)?,
            },
            1 => Calibration::Uncalibrated {
                reason: text(&mut d, MAX_TEXT)?,
            },
            _ => return Err(invalid()),
        };
        let observability = match d.u8()? {
            0 => Observability::Observed,
            1 => Observability::NotObservable {
                reason: text(&mut d, MAX_TEXT)?,
            },
            2 => Observability::Redacted,
            3 => Observability::Stale,
            _ => return Err(invalid()),
        };
        evidence.push(EvidenceItem {
            id,
            sensor,
            failure_domains,
            calibration,
            observability,
        });
    }
    let coverage = match d.u8()? {
        0 => Coverage::Complete,
        1 => Coverage::Degraded {
            reason: text(&mut d, MAX_TEXT)?,
        },
        2 => Coverage::Gap {
            reason: text(&mut d, MAX_TEXT)?,
        },
        _ => return Err(invalid()),
    };
    if count(&mut d, 0)? != 0 || count(&mut d, 0)? != 0 {
        return Err(invalid());
    }
    let severity = Severity {
        expected_harm: d.u64()?,
        false_alert_cost: d.u64()?,
        delay_cost_per_second: d.u64()?,
        reversible: d.bool()?,
    };
    let policy = FusionPolicy {
        generation: text(&mut d, MAX_TEXT)?,
        alert_threshold: i64_value(&mut d)?,
        retain_threshold: i64_value(&mut d)?,
        reject_threshold: i64_value(&mut d)?,
        min_independent_support: d.u32()?,
        urgent_single_domain_threshold: match d.u8()? {
            0 => None,
            1 => Some(i64_value(&mut d)?),
            _ => return Err(invalid()),
        },
        max_wait_ns: d.u64()?,
        look_penalty_per_doubling: i64_value(&mut d)?,
        operator_confirmation_available: d.bool()?,
    };
    let looks = d.u32()?;
    let now_ns = d.u64()?;
    d.ensure_finished()?;
    let result = FusionQuery {
        hypothesis,
        kind,
        prior,
        evidence,
        coverage,
        opportunities: Vec::new(),
        probes: Vec::new(),
        severity,
        policy,
        looks,
        now_ns,
    };
    if result.canonical_bytes() != bytes {
        return Err(invalid());
    }
    Ok(result)
}

pub(super) fn encode_calibration(
    e: &mut CanonicalEncoder,
    table: &ScoreCalibration,
) -> Result<(), LiveCorroborateError> {
    if table.bins.is_empty()
        || table.bins.len() > fss_fusion::calibration::MAX_BINS
        || table.generation.is_empty()
        || table.generation.len() > MAX_TEXT
        || table.generation.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    let edges = table.bins.iter().map(|bin| bin.lo_ppm).collect::<Vec<_>>();
    let counts = table
        .bins
        .iter()
        .map(|bin| (bin.positives, bin.negatives))
        .collect::<Vec<_>>();
    let rebuilt = ScoreCalibration::from_counts(&table.generation, &edges, &counts)?;
    if rebuilt != *table {
        return Err(invalid());
    }
    e.text(&table.generation);
    e.digest(table.digest);
    e.u64(table.bins.len() as u64);
    for bin in &table.bins {
        e.u32(bin.lo_ppm);
        e.u64(bin.positives);
        e.u64(bin.negatives);
    }
    Ok(())
}

fn decode_calibration(
    d: &mut CanonicalDecoder<'_>,
) -> Result<ScoreCalibration, LiveCorroborateError> {
    let generation = text(d, MAX_TEXT)?;
    let expected = d.digest()?;
    let n = count(d, fss_fusion::calibration::MAX_BINS)?;
    let mut edges = Vec::with_capacity(n);
    let mut counts = Vec::with_capacity(n);
    for _ in 0..n {
        edges.push(d.u32()?);
        counts.push((d.u64()?, d.u64()?));
    }
    let table = ScoreCalibration::from_counts(&generation, &edges, &counts)?;
    if table.digest != expected {
        return Err(invalid());
    }
    Ok(table)
}
