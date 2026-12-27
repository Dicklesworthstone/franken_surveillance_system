#![forbid(unsafe_code)]
//! Bounded immutable preimages for the exact live decisions admitted by one daemon epoch.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{ContentDigest, EventHypothesis, SensorId};
use fss_reference::ingest::live_corroborate::{
    LiveCorroborateError, LiveCorroborationDecision, LiveObservation, MAX_LIVE_EXPLANATION_BYTES,
    MAX_LIVE_EXPLANATION_OBJECTS, verify_live_explanation,
};

use super::PerceptionTickOutcome;
use crate::error::DaemonError;

/// One epoch admits at most this many matched decisions, including exact retries.
pub(crate) const MAX_PERCEPTION_DECISIONS: usize = 8_192;
/// Shared ceiling for privacy/calibration objects and all matched explanation inputs.
/// Charge repeated input objects before deduplication so shared topology cannot amplify work.
pub(crate) const MAX_PERCEPTION_EVIDENCE_BYTES: usize = 16 * 1024 * 1024;
/// Existing frame-lineage objects plus the bounded explanation closure for every decision.
const MAX_PERCEPTION_EVIDENCE_OBJECTS: usize =
    3 + 3 * 8_192 + MAX_PERCEPTION_DECISIONS * MAX_LIVE_EXPLANATION_OBJECTS;

/// Bound retained proof ownership while cognition is still building an epoch. Final
/// publication admission also accounts privacy objects and replays the complete closure.
#[derive(Default)]
pub(crate) struct DecisionAccumulator {
    decisions: Vec<LiveCorroborationDecision>,
    proof_bytes: usize,
}

impl DecisionAccumulator {
    /// Admit the complete incoming frame/observation result before extending retained state.
    /// Each producer result is independently bounded, so refusal has a bounded temporary.
    pub(crate) fn append(
        &mut self,
        mut incoming: Vec<LiveCorroborationDecision>,
    ) -> Result<(), DaemonError> {
        self.decisions
            .len()
            .checked_add(incoming.len())
            .filter(|count| *count <= MAX_PERCEPTION_DECISIONS)
            .ok_or(DaemonError::EventHistoryBudgetExhausted)?;
        let mut admitted_bytes = self.proof_bytes;
        for decision in &incoming {
            if let Some(proof) = decision.retained_proof() {
                if proof.objects().len() > MAX_LIVE_EXPLANATION_OBJECTS {
                    return Err(DaemonError::EventHistoryBudgetExhausted);
                }
                let proof_bytes = proof
                    .objects()
                    .iter()
                    .try_fold(0_usize, |total, (_, bytes)| total.checked_add(bytes.len()))
                    .filter(|bytes| *bytes <= MAX_LIVE_EXPLANATION_BYTES)
                    .ok_or(DaemonError::EventHistoryBudgetExhausted)?;
                admitted_bytes = admitted_bytes
                    .checked_add(proof_bytes)
                    .filter(|bytes| *bytes <= MAX_PERCEPTION_EVIDENCE_BYTES)
                    .ok_or(DaemonError::EventHistoryBudgetExhausted)?;
            }
        }
        self.proof_bytes = admitted_bytes;
        self.decisions.append(&mut incoming);
        Ok(())
    }

    pub(crate) fn into_decisions(self) -> Vec<LiveCorroborationDecision> {
        self.decisions
    }
}

/// Private construction binds verified immutable proof bytes to the exact events to publish.
/// This is prepared cognition, not publication or custody authority.
pub(crate) struct PreparedPerceptionEvidence {
    objects: Vec<(ContentDigest, Vec<u8>)>,
    events: BTreeMap<ContentDigest, EventProofBinding>,
    observations: Vec<LiveObservation>,
    references: BTreeSet<ContentDigest>,
}

struct EventProofBinding {
    explanation: ContentDigest,
    sensors: BTreeSet<SensorId>,
}

impl PerceptionTickOutcome {
    /// Collects complete matched-pair proofs, including an observation from an older window
    /// epoch. Unmatched observations stay bounded in memory; their privacy lineage remains
    /// retained by the existing epoch path. No write occurs until every input is admitted.
    pub(crate) fn prepare_retained_evidence(
        &self,
        check: &dyn Fn() -> Result<(), DaemonError>,
    ) -> Result<PreparedPerceptionEvidence, DaemonError> {
        check()?;
        if self.decisions.len() > MAX_PERCEPTION_DECISIONS {
            return Err(DaemonError::EventHistoryBudgetExhausted);
        }
        let privacy = self.retained_privacy_objects()?;
        let mut count = 0_usize;
        let mut total = 0_usize;
        admit_inputs(&privacy, &mut count, &mut total, check)?;
        // Admit the complete epoch before replaying any proof or cloning its payloads.
        for decision in &self.decisions {
            check()?;
            match (decision.outcome.event(), decision.retained_proof()) {
                (None, None) => continue,
                (Some(_), Some(proof)) => {
                    if proof.objects().len() > MAX_LIVE_EXPLANATION_OBJECTS
                        || proof
                            .objects()
                            .iter()
                            .try_fold(0_usize, |sum, (_, bytes)| sum.checked_add(bytes.len()))
                            .is_none_or(|sum| sum > MAX_LIVE_EXPLANATION_BYTES)
                    {
                        return Err(DaemonError::EventHistoryBudgetExhausted);
                    }
                    admit_inputs(proof.objects(), &mut count, &mut total, check)?;
                }
                _ => return Err(invalid("live event and explanation proof disagree")),
            }
        }

        let mut objects = BTreeMap::new();
        let mut references = BTreeSet::new();
        for (digest, bytes) in privacy {
            check()?;
            insert_object(&mut objects, digest, bytes)?;
            references.insert(digest);
        }
        let mut events = BTreeMap::new();
        let mut observations = BTreeMap::new();
        for decision in &self.decisions {
            check()?;
            let Some(event) = decision.outcome.event() else {
                continue;
            };
            let proof = decision
                .retained_proof()
                .ok_or_else(|| invalid("live event has no complete explanation"))?;
            let verified =
                verify_live_explanation(event, proof.explanation_digest(), proof.objects())?;
            let mut observed: Vec<_> = verified.observations.iter().collect();
            // Live decisions seal observations in sensor order, whereas the proof
            // preserves mechanism-pair order. Digest-only sorting changes that contract.
            observed.sort_by(|left, right| {
                (&left.sensor_id, left.observation_digest())
                    .cmp(&(&right.sensor_id, right.observation_digest()))
            });
            let observed: Vec<_> = observed
                .into_iter()
                .map(LiveObservation::observation_digest)
                .collect();
            if observed != decision.observation_digests
                || verified.proof.sequence != decision.sequence
                || verified.proof.topology_digest != decision.topology_digest
                || Some(&verified.proof.match_mechanism) != decision.match_mechanism.as_ref()
                || verified.clock_receipts != decision.clock_receipts
            {
                return Err(invalid(
                    "live decision differs from its verified explanation",
                ));
            }
            let sensors = verified
                .observations
                .iter()
                .map(|observation| SensorId::parse(&observation.sensor_id))
                .collect::<Result<BTreeSet<_>, _>>()?;
            let binding = EventProofBinding {
                explanation: proof.explanation_digest(),
                sensors,
            };
            if let Some(previous) = events.insert(event.revision_digest(), binding) {
                let current = events
                    .get(&event.revision_digest())
                    .ok_or_else(|| invalid("live event proof binding disappeared"))?;
                if previous.explanation != current.explanation
                    || previous.sensors != current.sensors
                {
                    return Err(invalid("live event has conflicting explanation closures"));
                }
            }
            for observation in verified.observations {
                let digest = observation.observation_digest();
                references.extend([
                    digest,
                    observation.source_capsule_digest,
                    observation.model_receipt_digest,
                    observation.cascade_receipt_digest,
                ]);
                if let Some(previous) = observations.insert(digest, observation.clone())
                    && previous != observation
                {
                    return Err(invalid("live observation identity has different preimages"));
                }
            }
            for evidence in &event.evidence {
                references.insert(evidence.digest);
                references.extend(evidence.capsule_digest);
            }
            references.extend(event.model_receipts.iter().copied());
            for (digest, bytes) in proof.objects() {
                check()?;
                insert_object(&mut objects, *digest, bytes.clone())?;
                references.insert(*digest);
            }
        }
        check()?;
        Ok(PreparedPerceptionEvidence {
            objects: objects.into_iter().collect(),
            events,
            observations: observations.into_values().collect(),
            references,
        })
    }
}

impl PreparedPerceptionEvidence {
    pub(crate) fn has_events(&self) -> bool {
        !self.events.is_empty()
    }

    pub(crate) fn objects(&self) -> &[(ContentDigest, Vec<u8>)] {
        &self.objects
    }

    pub(crate) fn observations(&self) -> &[LiveObservation] {
        &self.observations
    }

    pub(crate) fn references(&self) -> &BTreeSet<ContentDigest> {
        &self.references
    }

    pub(crate) fn event_sensors(
        &self,
        event: &EventHypothesis,
    ) -> Result<Vec<SensorId>, DaemonError> {
        let binding = self
            .events
            .get(&event.revision_digest())
            .ok_or_else(|| invalid("event has no prepared observation sensor scope"))?;
        Ok(binding.sensors.iter().cloned().collect())
    }

    /// The proof batch cannot authorize a substituted event, sensor set or subset of an epoch.
    pub(crate) fn require_events(
        &self,
        events: &[(&EventHypothesis, Vec<SensorId>)],
    ) -> Result<(), DaemonError> {
        if events.len() > MAX_PERCEPTION_DECISIONS {
            return Err(DaemonError::EventHistoryBudgetExhausted);
        }
        let mut seen = BTreeSet::new();
        for (event, sensors) in events {
            let revision = event.revision_digest();
            let expected = self
                .events
                .get(&revision)
                .ok_or_else(|| invalid("event publication has no prepared explanation"))?;
            if sensors.iter().cloned().collect::<BTreeSet<_>>() != expected.sensors {
                return Err(invalid(
                    "event publication changed its explanation sensor scope",
                ));
            }
            seen.insert(revision);
        }
        if seen.len() != self.events.len() {
            return Err(invalid("event publication omitted a prepared explanation"));
        }
        Ok(())
    }
}

fn admit_inputs(
    objects: &[(ContentDigest, Vec<u8>)],
    count: &mut usize,
    total: &mut usize,
    check: &dyn Fn() -> Result<(), DaemonError>,
) -> Result<(), DaemonError> {
    *count = count
        .checked_add(objects.len())
        .filter(|value| *value <= MAX_PERCEPTION_EVIDENCE_OBJECTS)
        .ok_or(DaemonError::EventHistoryBudgetExhausted)?;
    for (_, bytes) in objects {
        check()?;
        *total = total
            .checked_add(bytes.len())
            .filter(|value| *value <= MAX_PERCEPTION_EVIDENCE_BYTES)
            .ok_or(DaemonError::EventHistoryBudgetExhausted)?;
        if bytes.is_empty() {
            return Err(invalid("live explanation has an empty immutable preimage"));
        }
    }
    Ok(())
}

fn insert_object(
    objects: &mut BTreeMap<ContentDigest, Vec<u8>>,
    digest: ContentDigest,
    bytes: Vec<u8>,
) -> Result<(), DaemonError> {
    if ContentDigest::sha256(&bytes) != digest {
        return Err(invalid(
            "live explanation preimage does not match its digest",
        ));
    }
    if let Some(previous) = objects.get(&digest) {
        if previous != &bytes {
            return Err(invalid(
                "live explanation digest has different immutable bytes",
            ));
        }
    } else {
        objects.insert(digest, bytes);
    }
    Ok(())
}

fn invalid(reason: &'static str) -> DaemonError {
    LiveCorroborateError::InvalidObservation(reason).into()
}
