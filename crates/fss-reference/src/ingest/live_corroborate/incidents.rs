#![forbid(unsafe_code)]
//! Bounded, camera-local track continuity for live event revisions.
//!
//! A continuity digest is supplied only by an owner that has verified stream, model,
//! and tracker generations. Neither a zone nor a class label establishes identity.

use std::collections::BTreeMap;

use fss_core::event::MAX_LINEAGE_DEPTH;
use fss_core::{CanonicalEncoder, ContentDigest, EventHypothesis, EventId};

use super::{LiveCorroborateError, LiveObservation, MatchMechanism};

/// Maximum active two-camera incident segments retained for continuation.
pub const MAX_RETAINED_INCIDENTS: usize = 64;

#[derive(Clone, Debug, Default)]
pub(super) struct IncidentBook {
    scopes: BTreeMap<String, ContentDigest>,
    active: BTreeMap<ContentDigest, Incident>,
}

#[derive(Clone, Debug)]
struct Incident {
    sensors: [String; 2],
    latest_ns: i128,
    latest_by_camera: [i128; 2],
    looks: u32,
    chain: Vec<EventHypothesis>,
}

pub(super) enum ContinuationPlan {
    Untracked,
    Suppressed,
    Tracked(Continuation),
}

pub(super) struct Continuation {
    pub key: ContentDigest,
    pub event_id: EventId,
    pub chain: Vec<EventHypothesis>,
    pub previous_segment: Option<ContentDigest>,
    pub looks: u32,
}

impl IncidentBook {
    pub fn scope(&self, sensor: &str) -> Option<ContentDigest> {
        self.scopes.get(sensor).copied()
    }

    pub fn set_scope(&mut self, sensor: &str, scope: ContentDigest) {
        self.scopes.insert(sensor.to_owned(), scope);
    }

    pub fn invalidate_camera(&mut self, sensor: &str) {
        self.scopes.remove(sensor);
        self.active
            .retain(|_, incident| !incident.sensors.iter().any(|s| s == sensor));
    }

    pub fn expire(&mut self, cutoff_ns: i128) {
        self.active
            .retain(|_, incident| incident.latest_ns >= cutoff_ns);
    }

    pub fn continuation(
        &self,
        topology_digest: ContentDigest,
        mut pair: [&LiveObservation; 2],
        mechanism: &MatchMechanism,
    ) -> Result<ContinuationPlan, LiveCorroborateError> {
        pair.sort_by(|a, b| a.sensor_id.cmp(&b.sensor_id));
        let Some(scope_a) = self.scope(&pair[0].sensor_id) else {
            return Ok(ContinuationPlan::Untracked);
        };
        let Some(scope_b) = self.scope(&pair[1].sensor_id) else {
            return Ok(ContinuationPlan::Untracked);
        };
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.live_corroborate.continuity.v1");
        enc.digest(topology_digest);
        for (observation, scope) in pair.into_iter().zip([scope_a, scope_b]) {
            enc.text(&observation.sensor_id);
            enc.text(&observation.stream_id);
            enc.text(&observation.zone_id);
            enc.text(&observation.class_label);
            enc.u64(observation.track_id);
            enc.digest(scope);
        }
        // Physical relation identity is stable; measured positions and elapsed time
        // remain witnesses of each revision, never part of the continuing identity.
        enc.text(mechanism.as_str());
        match mechanism {
            MatchMechanism::GroundHomography { zone_id, .. }
            | MatchMechanism::SharedZone { zone_id, .. } => enc.text(zone_id),
            MatchMechanism::TransitCorridor {
                corridor_id,
                from_camera,
                from_zone,
                to_camera,
                to_zone,
                ..
            } => {
                enc.text(corridor_id);
                enc.text(from_camera);
                enc.text(from_zone);
                enc.text(to_camera);
                enc.text(to_zone);
            }
        }
        let key = ContentDigest::sha256(&enc.finish());
        let existing = self.active.get(&key);
        let looks = existing
            .map_or(Some(1), |incident| incident.looks.checked_add(1))
            .ok_or(LiveCorroborateError::ArithmeticOverflow)?;
        if let Some(incident) = existing {
            let latest = pair.map(|o| o.bounded_capture.latest_ns);
            if latest
                .iter()
                .zip(incident.latest_by_camera)
                .any(|(new, old)| *new < old)
                || latest == incident.latest_by_camera
            {
                return Ok(ContinuationPlan::Suppressed);
            }
        }
        if let Some(incident) = existing
            && incident.chain.len() < MAX_LINEAGE_DEPTH
        {
            return Ok(ContinuationPlan::Tracked(Continuation {
                key,
                event_id: incident.chain[0].event_id.clone(),
                chain: incident.chain.clone(),
                previous_segment: None,
                looks,
            }));
        }
        let previous_segment = existing
            .and_then(|i| i.chain.last())
            .map(EventHypothesis::revision_digest);
        // Seed each segment with its first actual evidence. Reused process-local
        // track numbers after restart cannot append to an unrelated old event.
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.live_corroborate.incident.v1");
        enc.digest(key);
        for observation in pair {
            enc.digest(observation.observation_digest());
        }
        if let Some(previous) = previous_segment {
            enc.digest(previous);
        }
        let digest = ContentDigest::sha256(&enc.finish());
        let suffix: String = digest
            .bytes()
            .iter()
            .take(16)
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(ContinuationPlan::Tracked(Continuation {
            key,
            event_id: EventId::parse(format!("event:live:{suffix}"))?,
            chain: Vec::new(),
            previous_segment,
            looks,
        }))
    }

    pub fn remember(
        &mut self,
        continuation: Continuation,
        mut pair: [&LiveObservation; 2],
        event: EventHypothesis,
    ) {
        pair.sort_by(|a, b| a.sensor_id.cmp(&b.sensor_id));
        let mut chain = continuation.chain;
        chain.push(event);
        self.active.insert(
            continuation.key,
            Incident {
                sensors: [pair[0].sensor_id.clone(), pair[1].sensor_id.clone()],
                latest_ns: pair
                    .iter()
                    .map(|o| o.bounded_capture.latest_ns)
                    .max()
                    .unwrap_or(i128::MIN),
                latest_by_camera: pair.map(|o| o.bounded_capture.latest_ns),
                looks: continuation.looks,
                chain,
            },
        );
        while self.active.len() > MAX_RETAINED_INCIDENTS {
            let oldest = self
                .active
                .iter()
                .min_by_key(|(key, incident)| (incident.latest_ns, **key))
                .map(|(key, _)| *key);
            if let Some(key) = oldest {
                self.active.remove(&key);
            }
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.active.len()
    }
}
