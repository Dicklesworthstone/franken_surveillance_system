#![forbid(unsafe_code)]
//! Exact observation, geometry, clock and historical calibration projection.

use fss_fusion::ScoreCalibration;
use fss_reference::ingest::live_corroborate::{
    ClockAnomaly, ClockOffsetReceipt, LiveObservation, MatchMechanism,
};

use super::fusion::{calibration_json, llr_json};
use crate::json_output::{array, object, string};

pub(super) fn observation_json(
    observation: &LiveObservation,
    table: Option<&ScoreCalibration>,
) -> String {
    let capture = &observation.bounded_capture;
    object(&[
        (
            "observationDigest",
            string(&observation.observation_digest().to_text()),
        ),
        ("sensorId", string(&observation.sensor_id)),
        ("streamId", string(&observation.stream_id)),
        ("cameraLocalTrackId", observation.track_id.to_string()),
        ("zoneId", string(&observation.zone_id)),
        ("classLabel", string(&observation.class_label)),
        ("uncalibratedScorePpm", observation.score_ppm.to_string()),
        (
            "footpointPixels",
            observation
                .foot_px
                .map_or_else(|| "null".to_owned(), point_json),
        ),
        // The legacy field name in LiveObservation also carries native frame hashes.
        // Native hydration never represents that value as a retained SensorCapsule.
        (
            "sourceFrameDigest",
            string(&observation.source_capsule_digest.to_text()),
        ),
        (
            "modelReceiptDigest",
            string(&observation.model_receipt_digest.to_text()),
        ),
        (
            "cascadeReceiptDigest",
            string(&observation.cascade_receipt_digest.to_text()),
        ),
        (
            "boundedCapture",
            object(&[
                ("earliestNs", capture.earliest_ns.to_string()),
                ("latestNs", capture.latest_ns.to_string()),
                ("clockBasis", string(capture.clock_basis.as_str())),
                (
                    "offsetUncertaintyNs",
                    capture.offset_uncertainty_ns.to_string(),
                ),
            ]),
        ),
        (
            "historicalScoreCalibration",
            table.map_or_else(
                || {
                    object(&[
                        ("status", string("uncalibrated")),
                        ("reason", string("no_historical_score_calibration_table")),
                    ])
                },
                |table| calibration_table_json(table, observation.score_ppm),
            ),
        ),
    ])
}

fn calibration_table_json(table: &ScoreCalibration, score_ppm: u32) -> String {
    let bins = table
        .bins
        .iter()
        .map(|bin| {
            object(&[
                ("lowerScorePpm", bin.lo_ppm.to_string()),
                ("upperScorePpm", bin.hi_ppm.to_string()),
                ("positives", bin.positives.to_string()),
                ("negatives", bin.negatives.to_string()),
                ("llrMillibans", llr_json(bin.llr)),
            ])
        })
        .collect::<Vec<_>>();
    object(&[
        ("status", string("verified_historical_counts")),
        ("generation", string(&table.generation)),
        ("tableDigest", string(&table.digest.to_text())),
        ("positives", table.positives.to_string()),
        ("negatives", table.negatives.to_string()),
        ("priorMillibans", llr_json(table.prior)),
        ("bins", array(&bins)),
        (
            "appliedCalibration",
            calibration_json(&table.calibrate(score_ppm)),
        ),
    ])
}

fn point_json(point: [f64; 2]) -> String {
    format!("[{},{}]", point[0], point[1])
}

pub(super) fn mechanism_json(mechanism: &MatchMechanism) -> String {
    let mut fields = vec![("kind", string(mechanism.as_str()))];
    match mechanism {
        MatchMechanism::GroundHomography {
            zone_id,
            distance,
            distance_gate,
            ground_a,
            ground_b,
            max_separation_ns,
        } => {
            fields.extend([
                ("zoneId", string(zone_id)),
                ("distance", distance.to_string()),
                ("distanceGate", distance_gate.to_string()),
                ("groundA", point_json(*ground_a)),
                ("groundB", point_json(*ground_b)),
                ("maxSeparationNs", max_separation_ns.to_string()),
            ]);
        }
        MatchMechanism::SharedZone {
            zone_id,
            max_separation_ns,
        } => {
            fields.extend([
                ("zoneId", string(zone_id)),
                ("maxSeparationNs", max_separation_ns.to_string()),
            ]);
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
            fields.extend([
                ("corridorId", string(corridor_id)),
                ("fromCamera", string(from_camera)),
                ("fromZone", string(from_zone)),
                ("toCamera", string(to_camera)),
                ("toZone", string(to_zone)),
                ("minElapsedNs", min_elapsed_ns.to_string()),
                ("maxElapsedNs", max_elapsed_ns.to_string()),
            ]);
        }
    }
    object(&fields)
}

pub(super) fn clock_json(receipt: &ClockOffsetReceipt) -> String {
    let anomalies = receipt
        .anomalies
        .iter()
        .map(|anomaly| {
            let mut fields = vec![("kind", string(anomaly.as_str()))];
            match anomaly {
                ClockAnomaly::ClockStepJump {
                    previous_offset_ns,
                    observed_offset_ns,
                    jump_magnitude_ns,
                } => fields.extend([
                    ("previousOffsetNs", previous_offset_ns.to_string()),
                    ("observedOffsetNs", observed_offset_ns.to_string()),
                    ("jumpMagnitudeNs", jump_magnitude_ns.to_string()),
                ]),
                ClockAnomaly::NonMonotonicMediaPts {
                    previous_pts_ns,
                    observed_pts_ns,
                } => {
                    fields.extend([
                        ("previousPtsNs", previous_pts_ns.to_string()),
                        ("observedPtsNs", observed_pts_ns.to_string()),
                    ]);
                }
                ClockAnomaly::NonMonotonicHostReceive {
                    previous_host_ns,
                    observed_host_ns,
                } => {
                    fields.extend([
                        ("previousHostNs", previous_host_ns.to_string()),
                        ("observedHostNs", observed_host_ns.to_string()),
                    ]);
                }
            }
            object(&fields)
        })
        .collect::<Vec<_>>();
    object(&[
        ("receiptDigest", string(&receipt.receipt_digest.to_text())),
        ("sensorId", string(&receipt.sensor_id)),
        ("clockBasis", string(receipt.clock_basis.as_str())),
        ("sampleCount", receipt.sample_count.to_string()),
        ("minOffsetNs", receipt.min_offset_ns.to_string()),
        ("maxOffsetNs", receipt.max_offset_ns.to_string()),
        (
            "offsetUncertaintyNs",
            receipt.offset_uncertainty_ns.to_string(),
        ),
        ("anomalies", array(&anomalies)),
    ])
}
