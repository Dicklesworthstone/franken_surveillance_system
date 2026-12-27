#![forbid(unsafe_code)]
//! Pure source predicates and bounded deterministic selection; no custody is inferred here.

use std::collections::BTreeSet;

use fss_core::{CaptureInterval, ContentDigest, EventHypothesis, SensorId, TimestampNs};

use super::RecordedDecodeError;

const MAX_EVENT_FRAMES: usize = 4;

pub(super) fn validate_selection(
    maximum: usize,
    indices: &[usize],
) -> Result<(), RecordedDecodeError> {
    if maximum == 0 || maximum > MAX_EVENT_FRAMES || indices.len() > maximum {
        return Err(RecordedDecodeError::Limit);
    }
    if indices.iter().copied().collect::<BTreeSet<_>>().len() != indices.len() {
        return Err(RecordedDecodeError::InvalidReceipt);
    }
    Ok(())
}

pub(super) fn cited_for_sensor(
    event: &EventHypothesis,
    sensor: &SensorId,
) -> BTreeSet<ContentDigest> {
    let sensor_digest = ContentDigest::sha256(sensor.as_str().as_bytes());
    event
        .evidence
        .iter()
        .filter(|edge| {
            edge.identity_digest
                .is_none_or(|identity| identity == sensor_digest)
        })
        .filter_map(|edge| edge.capsule_digest)
        .collect()
}

pub(super) fn matches_cited_frame(
    cited: &BTreeSet<ContentDigest>,
    import: ContentDigest,
    interval: CaptureInterval,
    timestamp: TimestampNs,
    frame_digest: ContentDigest,
) -> bool {
    interval.earliest <= timestamp
        && timestamp <= interval.latest
        && (cited.contains(&import) || cited.contains(&frame_digest))
}

/// Choose round-robin across verified source imports within the visual frame limit.
/// Explicit positions are meaningful only with one matching import and must be cited.
pub fn select_frames(
    candidates: &[Vec<usize>],
    maximum: usize,
    explicit: &[usize],
) -> Result<Vec<Vec<usize>>, RecordedDecodeError> {
    validate_selection(maximum, explicit)?;
    let mut selected = vec![Vec::new(); candidates.len()];
    if !explicit.is_empty() {
        // A segment index has meaning only inside one exact import. Do not reinterpret
        // it in whichever camera or GOP happens to contain a matching numeric position.
        let mut matching = candidates
            .iter()
            .enumerate()
            .filter(|(_, frames)| !frames.is_empty());
        let Some((index, frames)) = matching.next() else {
            return Err(RecordedDecodeError::Unavailable);
        };
        if matching.next().is_some() || explicit.iter().any(|frame| !frames.contains(frame)) {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        selected[index] = explicit.to_vec();
        return Ok(selected);
    }
    let mut count = 0;
    for round in 0..maximum {
        for (index, frames) in candidates.iter().enumerate() {
            if let Some(frame) = frames.get(round) {
                selected[index].push(*frame);
                count += 1;
                if count == maximum {
                    return Ok(selected);
                }
            }
        }
    }
    if count == 0 {
        return Err(RecordedDecodeError::Unavailable);
    }
    Ok(selected)
}

#[cfg(test)]
mod tests;
