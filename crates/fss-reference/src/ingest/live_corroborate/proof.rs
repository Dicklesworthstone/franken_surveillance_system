#![forbid(unsafe_code)]
//! Bounded historical inputs for native live-event explanations.
//!
//! The event names the explanation before it is sealed. The explanation names only inputs,
//! so no digest cycle or separate mutable event-to-proof index is introduced. These objects
//! are derived cognition; current source custody and privacy remain the storage owner's duty.

use std::collections::BTreeMap;

use fss_core::{CanonicalEncoder, ContentDigest, EventId};
use fss_fusion::{FusionOutcome, FusionQuery, ScoreCalibration};

use super::{
    ClockOffsetReceipt, LiveCorroborateError, LiveObservation, MatchMechanism, SiteTopologyRegistry,
};

mod codec;
mod legacy;
#[cfg(test)]
mod tests;
mod verify;

pub use legacy::{LiveDecisionOutcomeProof, LiveDecisionProof};
pub use verify::verify_live_explanation;

/// Domain of the acyclic input proof named by a newly emitted live event.
pub const LIVE_EXPLANATION_DOMAIN: &str = "fss.live_corroborate.explanation.v1";
/// Exact derived-from edge marker identifying an explanation, never an independent supporter.
pub const LIVE_EXPLANATION_FAILURE_DOMAIN: &str = "live-corroborate:explanation";
/// Header, two observations, up to two clocks, topology, query, and fusion outcome.
pub const MAX_LIVE_EXPLANATION_OBJECTS: usize = 8;
/// Aggregate canonical metadata ceiling for one complete explanation, before allocation or I/O.
pub const MAX_LIVE_EXPLANATION_BYTES: usize = 512 * 1024;

/// Immutable pre-event references sufficient to replay one historical pair decision.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveExplanationProof {
    /// Exact producing event identity, known before its canonical bytes are sealed.
    pub event_id: EventId,
    /// Producing numeric revision; later operator revisions retain their separate identity.
    pub event_revision: u64,
    /// Exact predecessor of the producing event, if any.
    pub supersedes: Option<ContentDigest>,
    /// Original engine evaluation number.
    pub sequence: u64,
    /// Complete historical site topology, including transitive common-cause declarations.
    pub topology_digest: ContentDigest,
    /// Exactly two observations in match-mechanism order (ground_a, then ground_b).
    pub observation_digests: Vec<ContentDigest>,
    /// Available estimator receipts in sensor-ID order; absence is explicit.
    pub clock_receipt_digests: Vec<ContentDigest>,
    /// Original spatial/directed-transit mechanism.
    pub match_mechanism: MatchMechanism,
    /// Historical temporal uncertainty admission ceiling.
    pub max_clock_uncertainty_ns: u64,
    /// Original class compatibility admission policy.
    pub allow_class_mismatch: bool,
    /// Actual historical measured count tables in observation order; absent means uncalibrated.
    /// Mathematical replay does not establish empirical qualification or present activation.
    pub score_calibrations: Vec<Option<ScoreCalibration>>,
    /// Exact calibrated/uncalibrated fusion inputs, policy, coverage, and look count.
    pub fusion_query_digest: ContentDigest,
    /// Complete original fusion output including exclusions and counterfactuals.
    pub fusion_decision_digest: ContentDigest,
}

impl LiveExplanationProof {
    /// Complete digest-sorted object dependencies. No source pixels or final event are included.
    #[must_use]
    pub fn dependencies(&self) -> Vec<ContentDigest> {
        let mut digests = vec![
            self.topology_digest,
            self.fusion_query_digest,
            self.fusion_decision_digest,
        ];
        digests.extend(self.observation_digests.iter().copied());
        digests.extend(self.clock_receipt_digests.iter().copied());
        digests.sort();
        digests.dedup();
        digests
    }

    /// Checked canonical header bytes under the versioned explanation domain.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, LiveCorroborateError> {
        self.validate()?;
        let mut e = CanonicalEncoder::new();
        e.text(LIVE_EXPLANATION_DOMAIN);
        e.text(self.event_id.as_str());
        e.u64(self.event_revision);
        e.bool(self.supersedes.is_some());
        if let Some(digest) = self.supersedes {
            e.digest(digest);
        }
        e.u64(self.sequence);
        e.digest(self.topology_digest);
        e.u64(self.observation_digests.len() as u64);
        for digest in &self.observation_digests {
            e.digest(*digest);
        }
        e.u64(self.clock_receipt_digests.len() as u64);
        for digest in &self.clock_receipt_digests {
            e.digest(*digest);
        }
        self.match_mechanism.encode_canonical(&mut e);
        e.u64(self.max_clock_uncertainty_ns);
        e.bool(self.allow_class_mismatch);
        e.u64(self.score_calibrations.len() as u64);
        for table in &self.score_calibrations {
            e.bool(table.is_some());
            if let Some(table) = table {
                codec::encode_calibration(&mut e, table)?;
            }
        }
        e.digest(self.fusion_query_digest);
        e.digest(self.fusion_decision_digest);
        Ok(e.finish_checked()?)
    }

    /// Checked canonical identity of this immutable input proof.
    pub fn digest(&self) -> Result<ContentDigest, LiveCorroborateError> {
        Ok(ContentDigest::sha256(&self.canonical_bytes()?))
    }

    /// Verifies the expected digest, bounds, canonical spelling, and complete header.
    pub fn decode_verified(
        bytes: &[u8],
        expected: ContentDigest,
    ) -> Result<Self, LiveCorroborateError> {
        codec::decode_header(bytes, expected)
    }

    fn validate(&self) -> Result<(), LiveCorroborateError> {
        if self.event_revision == 0
            || (self.event_revision == 1) != self.supersedes.is_none()
            || self.sequence == 0
            || self.observation_digests.len() != 2
            || self.observation_digests[0] == self.observation_digests[1]
            || self.clock_receipt_digests.len() > 2
            || self.score_calibrations.len() != 2
            || self.max_clock_uncertainty_ns == 0
            || self.max_clock_uncertainty_ns > super::MAX_CLOCK_UNCERTAINTY_CEILING_NS
            || self.dependencies().len() != 5 + self.clock_receipt_digests.len()
        {
            return Err(invalid());
        }
        codec::validate_mechanism(&self.match_mechanism)
    }
}

/// Checked immutable bytes carried with an event-producing live decision until publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveDecisionArtifacts {
    explanation_digest: ContentDigest,
    objects: Vec<(ContentDigest, Vec<u8>)>,
}

impl LiveDecisionArtifacts {
    /// Digest named by the event's derived explanation edge.
    #[must_use]
    pub const fn explanation_digest(&self) -> ContentDigest {
        self.explanation_digest
    }

    /// Complete digest-sorted metadata closure. The publication owner must retain it first.
    #[must_use]
    pub fn objects(&self) -> &[(ContentDigest, Vec<u8>)] {
        &self.objects
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare(
        event_id: EventId,
        event_revision: u64,
        supersedes: Option<ContentDigest>,
        sequence: u64,
        topology: &SiteTopologyRegistry,
        observations: [&LiveObservation; 2],
        clocks: &[ClockOffsetReceipt],
        mechanism: MatchMechanism,
        max_clock_uncertainty_ns: u64,
        allow_class_mismatch: bool,
        score_calibrations: Vec<Option<ScoreCalibration>>,
        query: &FusionQuery,
        outcome: &FusionOutcome,
    ) -> Result<Self, LiveCorroborateError> {
        codec::validate_topology_bound(topology)?;
        topology.validate()?;
        let mut clocks = clocks.to_vec();
        clocks.sort_by(|a, b| a.sensor_id.cmp(&b.sensor_id));
        if clocks.len() > 2 {
            return Err(invalid());
        }
        let mut objects = BTreeMap::new();
        for observation in observations {
            observation.validate()?;
            insert(
                &mut objects,
                observation.observation_digest(),
                observation.canonical_bytes(),
            )?;
        }
        for clock in &clocks {
            insert(&mut objects, clock.receipt_digest, clock.canonical_bytes()?)?;
        }
        insert(&mut objects, topology.digest(), topology.canonical_bytes())?;
        insert(&mut objects, query.digest(), query.canonical_bytes())?;
        insert(
            &mut objects,
            outcome.decision_digest,
            outcome.canonical_bytes(),
        )?;
        let proof = LiveExplanationProof {
            event_id,
            event_revision,
            supersedes,
            sequence,
            topology_digest: topology.digest(),
            observation_digests: observations
                .iter()
                .map(|o| o.observation_digest())
                .collect(),
            clock_receipt_digests: clocks.iter().map(|c| c.receipt_digest).collect(),
            match_mechanism: mechanism,
            max_clock_uncertainty_ns,
            allow_class_mismatch,
            score_calibrations,
            fusion_query_digest: query.digest(),
            fusion_decision_digest: outcome.decision_digest,
        };
        let bytes = proof.canonical_bytes()?;
        let explanation_digest = ContentDigest::sha256(&bytes);
        insert(&mut objects, explanation_digest, bytes)?;
        let objects = objects.into_iter().collect::<Vec<_>>();
        check_objects(&objects)?;
        Ok(Self {
            explanation_digest,
            objects,
        })
    }
}

/// Pure, fully linked historical explanation. It grants no current visibility or effect authority.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedLiveExplanation {
    /// Exact event-named input proof.
    pub proof: LiveExplanationProof,
    /// Original observation pair in mechanism order; camera-local IDs are never global identities.
    pub observations: Vec<LiveObservation>,
    /// Historical estimator receipts; an empty collection is not synchronized-clock evidence.
    pub clock_receipts: Vec<ClockOffsetReceipt>,
    /// Historical declared geometry and common causes, not a new qualification of the site.
    pub topology: SiteTopologyRegistry,
    /// Historical calibrated inputs and versioned policy.
    pub fusion_query: FusionQuery,
    /// Recomputed and byte-verified original outcome, including counterfactuals.
    pub fusion_outcome: FusionOutcome,
}

fn insert(
    objects: &mut BTreeMap<ContentDigest, Vec<u8>>,
    digest: ContentDigest,
    bytes: Vec<u8>,
) -> Result<(), LiveCorroborateError> {
    if bytes.is_empty()
        || bytes.len() > MAX_LIVE_EXPLANATION_BYTES
        || ContentDigest::sha256(&bytes) != digest
    {
        return Err(invalid());
    }
    if let Some(previous) = objects.insert(digest, bytes.clone())
        && previous != bytes
    {
        return Err(invalid());
    }
    Ok(())
}

fn check_objects(objects: &[(ContentDigest, Vec<u8>)]) -> Result<(), LiveCorroborateError> {
    if objects.is_empty() || objects.len() > MAX_LIVE_EXPLANATION_OBJECTS {
        return Err(invalid());
    }
    let mut total = 0_usize;
    let mut identities = std::collections::BTreeSet::new();
    for (digest, bytes) in objects {
        total = total.checked_add(bytes.len()).ok_or_else(invalid)?;
        if bytes.is_empty()
            || total > MAX_LIVE_EXPLANATION_BYTES
            || !identities.insert(*digest)
            || ContentDigest::sha256(bytes) != *digest
        {
            return Err(invalid());
        }
    }
    Ok(())
}

fn invalid() -> LiveCorroborateError {
    LiveCorroborateError::InvalidObservation("invalid retained live explanation")
}
