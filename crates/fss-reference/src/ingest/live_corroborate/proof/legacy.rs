#![forbid(unsafe_code)]
//! The existing sealed live-decision preimage, without inventing fields it never contained.

use fss_core::{CanonicalEncoder, ContentDigest};

use super::super::{
    CorroborationOutcome, LIVE_CORROBORATE_DECISION_DOMAIN, LiveCorroborateError,
    LiveCorroborationDecision, MatchMechanism,
};
use super::{codec, invalid};

/// Exact outcome fields committed by the original live decision domain.
/// Posterior, policy prose, and counterfactuals must be read from their linked proofs.
#[derive(Clone, Debug, PartialEq)]
pub enum LiveDecisionOutcomeProof {
    /// Independent corroboration, linked to the fusion and event identities.
    Corroborated {
        /// Count of independent failure-domain clusters supporting the event.
        supporting_clusters: u32,
        /// Digest of the sealed fusion calculation.
        fusion_digest: ContentDigest,
        /// Digest of the committed event revision.
        event_digest: ContentDigest,
        /// Whether policy permitted alert eligibility for this corroborated decision.
        alert_eligible: bool,
    },
    /// Common causes held the event.
    SharedFailureDomainHeld {
        /// Count of independent failure-domain clusters observed.
        supporting_clusters: u32,
        /// Shared failure-domain identifiers that prevented corroboration.
        shared_domains: Vec<String>,
        /// Digest of the sealed fusion calculation.
        fusion_digest: ContentDigest,
        /// Digest of the held event revision.
        event_digest: ContentDigest,
    },
    /// Temporal uncertainty prevented an event.
    ClockUncertaintyAbstained {
        /// Observed inter-sensor clock uncertainty bound in nanoseconds.
        uncertainty_ns: u128,
        /// Maximum permitted clock uncertainty threshold in nanoseconds.
        max_allowed_ns: u64,
        /// Participating sensor identifiers in canonical order.
        sensor_ids: Vec<String>,
    },
    /// Fusion held the event.
    InsufficientEvidenceHeld {
        /// Count of supporting clusters observed.
        supporting_clusters: u32,
        /// Digest of the sealed fusion calculation.
        fusion_digest: ContentDigest,
        /// Digest of the held event revision.
        event_digest: ContentDigest,
    },
}

/// Typed original live-decision digest preimage, usable without the in-memory engine.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveDecisionProof {
    /// Original engine evaluation sequence.
    pub sequence: u64,
    /// Original topology identity.
    pub topology_digest: ContentDigest,
    /// Sensor-ordered original clock receipt identities.
    pub clock_receipt_digests: Vec<ContentDigest>,
    /// Original observation identities in the decision's canonical order.
    pub observation_digests: Vec<ContentDigest>,
    /// The original matching mechanism, absent on temporal abstention.
    pub match_mechanism: Option<MatchMechanism>,
    /// Exactly the fields contained in the original outcome commitment.
    pub outcome: LiveDecisionOutcomeProof,
}

impl LiveDecisionProof {
    /// The exact preimage under the unchanged legacy live-decision domain.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, LiveCorroborateError> {
        if self.sequence == 0
            || self.clock_receipt_digests.len() > 2
            || self.observation_digests.len() != 2
        {
            return Err(invalid());
        }
        let mut e = CanonicalEncoder::new();
        e.text(LIVE_CORROBORATE_DECISION_DOMAIN);
        e.u64(self.sequence);
        e.digest(self.topology_digest);
        e.u64(self.clock_receipt_digests.len() as u64);
        for digest in &self.clock_receipt_digests {
            e.digest(*digest);
        }
        e.u64(self.observation_digests.len() as u64);
        for digest in &self.observation_digests {
            e.digest(*digest);
        }
        e.bool(self.match_mechanism.is_some());
        if let Some(mechanism) = &self.match_mechanism {
            codec::validate_mechanism(mechanism)?;
            mechanism.encode_canonical(&mut e);
        }
        match &self.outcome {
            LiveDecisionOutcomeProof::Corroborated {
                supporting_clusters,
                fusion_digest,
                event_digest,
                alert_eligible,
            } => {
                e.text("corroborated");
                e.u32(*supporting_clusters);
                e.digest(*fusion_digest);
                e.digest(*event_digest);
                e.bool(*alert_eligible);
            }
            LiveDecisionOutcomeProof::SharedFailureDomainHeld {
                supporting_clusters,
                shared_domains,
                fusion_digest,
                event_digest,
            } => {
                if shared_domains.len() > 1024
                    || shared_domains.windows(2).any(|p| p[0] >= p[1])
                    || shared_domains
                        .iter()
                        .any(|s| s.is_empty() || s.len() > 256 || s.chars().any(char::is_control))
                {
                    return Err(invalid());
                }
                e.text("shared_failure_domain_held");
                e.u32(*supporting_clusters);
                e.u64(shared_domains.len() as u64);
                for domain in shared_domains {
                    e.text(domain);
                }
                e.digest(*fusion_digest);
                e.digest(*event_digest);
            }
            LiveDecisionOutcomeProof::ClockUncertaintyAbstained {
                uncertainty_ns,
                max_allowed_ns,
                sensor_ids,
            } => {
                if sensor_ids.len() != 2 || self.match_mechanism.is_some() {
                    return Err(invalid());
                }
                for sensor in sensor_ids {
                    fss_core::SensorId::parse(sensor.clone())?;
                }
                e.text("clock_uncertainty_abstained");
                e.u64((uncertainty_ns >> 64) as u64);
                e.u64(*uncertainty_ns as u64);
                e.u64(*max_allowed_ns);
                e.u64(sensor_ids.len() as u64);
                for sensor in sensor_ids {
                    e.text(sensor);
                }
            }
            LiveDecisionOutcomeProof::InsufficientEvidenceHeld {
                supporting_clusters,
                fusion_digest,
                event_digest,
            } => {
                e.text("insufficient_evidence_held");
                e.u32(*supporting_clusters);
                e.digest(*fusion_digest);
                e.digest(*event_digest);
            }
        }
        if !matches!(
            self.outcome,
            LiveDecisionOutcomeProof::ClockUncertaintyAbstained { .. }
        ) && self.match_mechanism.is_none()
        {
            return Err(invalid());
        }
        Ok(e.finish_checked()?)
    }

    /// Decodes the complete original bytes with no inferred omitted outcome fields.
    pub fn decode_verified(
        bytes: &[u8],
        expected: ContentDigest,
    ) -> Result<Self, LiveCorroborateError> {
        let mut d = codec::checked(bytes, expected, LIVE_CORROBORATE_DECISION_DOMAIN)?;
        let sequence = d.u64()?;
        let topology_digest = d.digest()?;
        let n = codec::count(&mut d, 2)?;
        let mut clock_receipt_digests = Vec::with_capacity(n);
        for _ in 0..n {
            clock_receipt_digests.push(d.digest()?);
        }
        let n = codec::count(&mut d, 2)?;
        let mut observation_digests = Vec::with_capacity(n);
        for _ in 0..n {
            observation_digests.push(d.digest()?);
        }
        let match_mechanism = if d.bool()? {
            Some(codec::decode_mechanism(&mut d)?)
        } else {
            None
        };
        let outcome = match d.text()? {
            "corroborated" => LiveDecisionOutcomeProof::Corroborated {
                supporting_clusters: d.u32()?,
                fusion_digest: d.digest()?,
                event_digest: d.digest()?,
                alert_eligible: d.bool()?,
            },
            "shared_failure_domain_held" => {
                let supporting_clusters = d.u32()?;
                let n = codec::count(&mut d, 1024)?;
                let mut shared_domains = Vec::with_capacity(n);
                for _ in 0..n {
                    shared_domains.push(codec::text(&mut d, 256)?);
                }
                LiveDecisionOutcomeProof::SharedFailureDomainHeld {
                    supporting_clusters,
                    shared_domains,
                    fusion_digest: d.digest()?,
                    event_digest: d.digest()?,
                }
            }
            "clock_uncertainty_abstained" => {
                let uncertainty_ns = codec::u128_value(&mut d)?;
                let max_allowed_ns = d.u64()?;
                let n = codec::count(&mut d, 2)?;
                let mut sensor_ids = Vec::with_capacity(n);
                for _ in 0..n {
                    sensor_ids.push(codec::text(&mut d, 256)?);
                }
                LiveDecisionOutcomeProof::ClockUncertaintyAbstained {
                    uncertainty_ns,
                    max_allowed_ns,
                    sensor_ids,
                }
            }
            "insufficient_evidence_held" => LiveDecisionOutcomeProof::InsufficientEvidenceHeld {
                supporting_clusters: d.u32()?,
                fusion_digest: d.digest()?,
                event_digest: d.digest()?,
            },
            _ => return Err(invalid()),
        };
        d.ensure_finished()?;
        let result = Self {
            sequence,
            topology_digest,
            clock_receipt_digests,
            observation_digests,
            match_mechanism,
            outcome,
        };
        if result.canonical_bytes()? != bytes {
            return Err(invalid());
        }
        Ok(result)
    }
}

impl LiveCorroborationDecision {
    /// Exact existing decision identity preimage, excluding the new publication artifact carrier.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, LiveCorroborateError> {
        let outcome = match &self.outcome {
            CorroborationOutcome::Corroborated {
                supporting_clusters,
                fusion_decision_digest,
                event,
                alert_eligible,
                ..
            } => LiveDecisionOutcomeProof::Corroborated {
                supporting_clusters: *supporting_clusters,
                fusion_digest: *fusion_decision_digest,
                event_digest: event.revision_digest(),
                alert_eligible: *alert_eligible,
            },
            CorroborationOutcome::SharedFailureDomainHeld {
                supporting_clusters,
                shared_domains,
                fusion_decision_digest,
                event,
                ..
            } => LiveDecisionOutcomeProof::SharedFailureDomainHeld {
                supporting_clusters: *supporting_clusters,
                shared_domains: shared_domains.iter().cloned().collect(),
                fusion_digest: *fusion_decision_digest,
                event_digest: event.revision_digest(),
            },
            CorroborationOutcome::ClockUncertaintyAbstained {
                uncertainty_ns,
                max_allowed_ns,
                sensor_ids,
                ..
            } => LiveDecisionOutcomeProof::ClockUncertaintyAbstained {
                uncertainty_ns: *uncertainty_ns,
                max_allowed_ns: *max_allowed_ns,
                sensor_ids: sensor_ids.clone(),
            },
            CorroborationOutcome::InsufficientEvidenceHeld {
                supporting_clusters,
                fusion_decision_digest,
                event,
                ..
            } => LiveDecisionOutcomeProof::InsufficientEvidenceHeld {
                supporting_clusters: *supporting_clusters,
                fusion_digest: *fusion_decision_digest,
                event_digest: event.revision_digest(),
            },
        };
        let bytes = LiveDecisionProof {
            sequence: self.sequence,
            topology_digest: self.topology_digest,
            clock_receipt_digests: self
                .clock_receipts
                .iter()
                .map(|r| r.receipt_digest)
                .collect(),
            observation_digests: self.observation_digests.clone(),
            match_mechanism: self.match_mechanism.clone(),
            outcome,
        }
        .canonical_bytes()?;
        if ContentDigest::sha256(&bytes) != self.decision_digest {
            return Err(invalid());
        }
        Ok(bytes)
    }
}
