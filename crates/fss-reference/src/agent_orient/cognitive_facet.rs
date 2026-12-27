#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Constitutional internal composition ABI (`CognitiveFacet`, `CognitiveFacetComposer`, and
//! `OmissionCounterfactual`) for anchor-pinned `SituationCapsule` composition (`FSS-206`,
//! `FSS-207`, `FSS-211`, `TEST-AGENT-SITUATION-001`).
//!
//! Every lower semantic owner projects its facts through one typed [`CognitiveFacet`] carrying all
//! 13 coordinates frozen by `architecture/agent_contracts.json` (`subsystemProjectionContract`):
//! 1. `facet_identity`
//! 2. `semantic_owner`
//! 3. `basis_anchor` + `derived_high_water` + `contract_basis_digest`
//! 4. `scope_and_validity` (`principal_id`, `site_lineage`, `capability_projection`, `privacy_epoch`, `valid_until`, `grants_effect_authority == false`)
//! 5. `knowledge_cells`
//! 6. `coverage_and_health`
//! 7. `contradictions_and_unknowns` (`contradictions`, `unknowns`, `at_risk`)
//! 8. `evidence_handles` (+ priced `expansion_handles`)
//! 9. `open_obligations` & `indeterminate_effects`
//! 10. `resource_cost`
//! 11. `affordance_seeds`
//! 12. `invalidators`, `degradation`, `warnings`, `source_omissions`
//! 13. `proof_roots`, `continuation`, canonical `facet_digest()`
//!
//! [`CognitiveFacetComposer::compose`] enforces fail-closed mutual compatibility across one exact
//! anchor and version universe, forbids effect authority in facets, prevents cross-facet evidence
//! laundering, rejects conflicting claims on the same `claim_id`, guarantees order-invariant CGSE
//! composition digests, and verifies epistemic non-strengthening.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::{
    ActionAffordance, BudgetVector, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, ExpansionHandle, KnowledgeCell, KnowledgeState, LedgerAnchor, ObligationId,
    OperationId, PrincipalId, TimestampNs,
};

use super::types::severity_rank;
use crate::situation_sections::{
    ReferenceSituationPublication, SourceOmission, required_context_item_ids,
};

/// Internal canonical digest domain for one validated [`CognitiveFacet`].
const COGNITIVE_FACET_DIGEST_DOMAIN: &str = "agent_orient.cognitive_facet.v1";
/// Internal canonical digest domain for a composed [`ComposedFacetSet`].
const COMPOSED_FACET_SET_DIGEST_DOMAIN: &str = "agent_orient.composed_facet_set.v1";
/// Internal canonical digest domain for an [`OmissionCounterfactualReport`].
const OMISSION_COUNTERFACTUAL_DIGEST_DOMAIN: &str = "agent_orient.omission_counterfactual.v1";

/// Maximum facets accepted in a single composition call.
pub const MAX_COMPOSED_FACETS: usize = 64;

/// Registered semantic owner of a [`CognitiveFacet`].
///
/// The compositor never overrides or redefines an owner's epistemic semantics.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum FacetSemanticOwner {
    /// Canonical ordered authority ledger head and retained imports.
    AuthorityLedger,
    /// Immutable source evidence custody and deletion tombstones.
    SourceEvidence,
    /// Retained `CoverageWitness` and zone-level observability boundaries.
    Coverage,
    /// Derived event hypotheses, corroboration, and tamper lineage.
    DerivedEvents,
    /// Historical heuristic health diagnostics (read-only metadata).
    HistoricalHealth,
    /// Retained network/sensor liveness sweeps.
    SensorLiveness,
    /// Immutable mission request and execution-objective revisions.
    MissionContract,
    /// Session-scoped camera/worker supervision inventory.
    Supervision,
    /// Principal-projected operational memory and trauma-guard advisories (zero authority).
    OperationalMemory,
    /// Captured learning candidates and counterexamples (zero silent activation).
    CapturedLearning,
    /// Zero-effect semantic observer outcomes and crash-gap transitions.
    SemanticObserver,
    /// Durable effect journal, open obligations, and indeterminate operations.
    EffectJournal,
}

impl FacetSemanticOwner {
    /// Canonical lowercase identifier for encoding and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthorityLedger => "authority_ledger",
            Self::SourceEvidence => "source_evidence",
            Self::Coverage => "coverage",
            Self::DerivedEvents => "derived_events",
            Self::HistoricalHealth => "historical_health",
            Self::SensorLiveness => "sensor_liveness",
            Self::MissionContract => "mission_contract",
            Self::Supervision => "supervision",
            Self::OperationalMemory => "operational_memory",
            Self::CapturedLearning => "captured_learning",
            Self::SemanticObserver => "semantic_observer",
            Self::EffectJournal => "effect_journal",
        }
    }
}

/// Coverage and health coordinate carried by a [`CognitiveFacet`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FacetCoverageHealth {
    /// Coverage classification label (`complete_for_declared_domain`, `bounded_partial`,
    /// `not_observable`, `uncertified`, or `not_applicable`).
    pub status: String,
    /// Declared domains observed or bounded by this facet.
    pub declared_domains: BTreeSet<String>,
    /// Retained coverage witness digests backing negative-read boundaries.
    pub witness_digests: BTreeSet<ContentDigest>,
    /// True when the owning subsystem could not verify full health or ran degraded.
    pub degraded_or_unverified: bool,
}

impl FacetCoverageHealth {
    /// Creates an explicit non-applicable coverage coordinate for facets that do not certify
    /// physical coverage (e.g. mission request or operational memory advisories).
    #[must_use]
    pub fn not_applicable(degraded_or_unverified: bool) -> Self {
        Self {
            status: "not_applicable".to_owned(),
            declared_domains: BTreeSet::new(),
            witness_digests: BTreeSet::new(),
            degraded_or_unverified,
        }
    }

    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.status);
        encoder.u64(self.declared_domains.len() as u64);
        for domain in &self.declared_domains {
            encoder.text(domain);
        }
        encoder.u64(self.witness_digests.len() as u64);
        for digest in &self.witness_digests {
            encoder.digest(*digest);
        }
        encoder.bool(self.degraded_or_unverified);
    }
}

/// One typed narrow-waist projection produced by a lower semantic owner (`CognitiveFacet`).
#[derive(Clone, Debug, PartialEq)]
pub struct CognitiveFacet {
    /// Coordinate 1: unique stable facet identity within a composition batch.
    pub facet_identity: String,
    /// Coordinate 2: semantic owner whose domain semantics cannot be redefined by composition.
    pub semantic_owner: FacetSemanticOwner,
    /// Coordinate 3a: exact committed authority anchor this facet was derived at.
    pub basis_anchor: LedgerAnchor,
    /// Coordinate 3b: highest ledger commit sequence consumed by derived state (`<= anchor.commit_sequence`).
    pub derived_high_water: u64,
    /// Coordinate 3c: exact `ContractBasis` digest pinning the version universe.
    pub contract_basis_digest: ContentDigest,
    /// Coordinate 4a: principal for whom capability/privacy projection already ran.
    pub principal_id: PrincipalId,
    /// Coordinate 4b: site lineage scope (must match `basis_anchor.site_lineage`).
    pub site_lineage: String,
    /// Coordinate 4c: capability projection admitted for this facet.
    pub capability_projection: BTreeSet<String>,
    /// Coordinate 4d: privacy policy epoch (must match `basis_anchor.privacy_epoch`).
    pub privacy_epoch: u64,
    /// Coordinate 4e: anchor-bound validity instant.
    pub valid_until: TimestampNs,
    /// Coordinate 4f: constitutional non-authority bit; MUST always be `false`.
    pub grants_effect_authority: bool,
    /// Coordinate 5: typed knowledge cells preserving state, provenance, and basis orthogonally.
    pub knowledge_cells: Vec<KnowledgeCell>,
    /// Coordinate 6: coverage and subsystem health summary.
    pub coverage_and_health: FacetCoverageHealth,
    /// Coordinate 7a: explicit claim-level contradictions.
    pub contradictions: Vec<String>,
    /// Coordinate 7b: explicit unknowns and epistemic boundaries.
    pub unknowns: Vec<String>,
    /// Coordinate 7c: critical risks and hazards that compression may never drop.
    pub at_risk: Vec<String>,
    /// Coordinate 8a: addressable evidence handles.
    pub evidence_handles: BTreeSet<String>,
    /// Coordinate 8b: priced expansion handles for summarized or omitted optional detail.
    pub expansion_handles: Vec<ExpansionHandle>,
    /// Coordinate 9a: open effect obligations visible to this facet.
    pub open_obligations: Vec<ObligationId>,
    /// Coordinate 9b: indeterminate operations requiring reconciliation before resend.
    pub indeterminate_effects: Vec<OperationId>,
    /// Coordinate 10: work spent or attributed to compiling this facet.
    pub resource_cost: BudgetVector,
    /// Coordinate 11: typed affordance seeds (listed only; never directly executed).
    pub affordance_seeds: Vec<ActionAffordance>,
    /// Coordinate 12a: explicit conditions that invalidate this facet.
    pub invalidators: Vec<String>,
    /// Coordinate 12b: explicit degradation notices.
    pub degradation: Vec<String>,
    /// Coordinate 12c: explicit non-droppable warnings.
    pub warnings: Vec<String>,
    /// Coordinate 12d: explicit source omissions accounted by this facet.
    pub source_omissions: Vec<SourceOmission>,
    /// Coordinate 13a: content-addressed proof roots grounding this facet.
    pub proof_roots: BTreeSet<ContentDigest>,
    /// Coordinate 13b: optional deterministic continuation token.
    pub continuation: Option<String>,
}

/// Fail-closed refusal reasons emitted by [`CognitiveFacet::validate`] and
/// [`CognitiveFacetComposer::compose`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FacetCompositionError {
    /// No facets were supplied to compose.
    EmptyFacetSet,
    /// More than [`MAX_COMPOSED_FACETS`] facets were supplied.
    FacetBoundExceeded {
        /// Number of supplied facets.
        count: usize,
    },
    /// A facet had an empty or control-character-tainted identity or coverage status.
    InvalidFacetIdentity {
        /// Offending facet identity.
        facet_identity: String,
    },
    /// Two facets shared the same `facet_identity`.
    DuplicateFacetIdentity {
        /// Repeated identity.
        facet_identity: String,
    },
    /// A facet attempted to claim direct effect authority (`grants_effect_authority == true`).
    EffectAuthorityForbidden {
        /// Offending facet identity.
        facet_identity: String,
    },
    /// A facet supplied a laboratory/zero contract basis digest or invalid scope binding.
    InvalidContractBasis {
        /// Offending facet identity.
        facet_identity: String,
    },
    /// A facet's derived high-water exceeded its committed authority anchor sequence.
    FutureHighWater {
        /// Offending facet identity.
        facet_identity: String,
        /// Claimed derived high-water.
        derived_high_water: u64,
        /// Authority anchor commit sequence.
        anchor_commit_sequence: u64,
    },
    /// Two facets did not agree on the exact committed [`LedgerAnchor`].
    AnchorMismatch {
        /// First facet identity.
        expected_facet: String,
        /// Mismatched facet identity.
        actual_facet: String,
    },
    /// Two facets did not agree on the exact `ContractBasis` digest.
    ContractBasisMismatch {
        /// First facet identity.
        expected_facet: String,
        /// Mismatched facet identity.
        actual_facet: String,
    },
    /// Two facets disagreed on `principal_id`, `site_lineage`, or `privacy_epoch`, or a facet
    /// disagreed with its own `basis_anchor`.
    ScopeMismatch {
        /// Offending facet identity.
        facet_identity: String,
        /// Deterministic secret-free explanation.
        detail: String,
    },
    /// An affordance seed carried no required capability (would bypass capability gating).
    UncapabilityGatedAffordance {
        /// Offending facet identity.
        facet_identity: String,
        /// Offending affordance identity.
        affordance_id: String,
    },
    /// Two facets emitted conflicting statements/states/provenance under the same `claim_id`.
    ConflictingFacetClaim {
        /// Conflicting claim identity.
        claim_id: String,
        /// First facet identity.
        first_facet: String,
        /// Second facet identity.
        second_facet: String,
    },
    /// Cross-facet evidence laundering was detected (`KnowledgeCell::verify_no_evidence_laundering`).
    EvidenceLaundering {
        /// Source facet identity.
        source_facet: String,
        /// Target facet identity.
        target_facet: String,
        /// Claim carrying laundered evidence.
        claim_id: String,
    },
    /// Composition or compression attempted to strengthen an uncertain/boundary knowledge state.
    EpistemicStrengtheningDetected {
        /// Claim whose epistemic state was unlawfully upgraded.
        claim_id: String,
        /// Original knowledge state.
        before: KnowledgeState,
        /// Strengthened knowledge state.
        after: KnowledgeState,
    },
    /// Underlying `fss_core` contract validation refused a cell or budget.
    Contract(ContractError),
}

impl fmt::Display for FacetCompositionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyFacetSet => {
                f.write_str("cognitive facet composition requires at least one facet")
            }
            Self::FacetBoundExceeded { count } => {
                write!(f, "facet count {count} exceeds bound {MAX_COMPOSED_FACETS}")
            }
            Self::InvalidFacetIdentity { facet_identity } => {
                write!(f, "invalid cognitive facet identity: {facet_identity}")
            }
            Self::DuplicateFacetIdentity { facet_identity } => {
                write!(f, "duplicate cognitive facet identity: {facet_identity}")
            }
            Self::EffectAuthorityForbidden { facet_identity } => {
                write!(
                    f,
                    "cognitive facet {facet_identity} cannot grant effect authority"
                )
            }
            Self::InvalidContractBasis { facet_identity } => {
                write!(
                    f,
                    "cognitive facet {facet_identity} carries an invalid contract basis digest"
                )
            }
            Self::FutureHighWater {
                facet_identity,
                derived_high_water,
                anchor_commit_sequence,
            } => write!(
                f,
                "cognitive facet {facet_identity} high-water {derived_high_water} exceeds anchor commit {anchor_commit_sequence}"
            ),
            Self::AnchorMismatch {
                expected_facet,
                actual_facet,
            } => write!(
                f,
                "cognitive facet anchor mismatch between {expected_facet} and {actual_facet}"
            ),
            Self::ContractBasisMismatch {
                expected_facet,
                actual_facet,
            } => write!(
                f,
                "cognitive facet contract basis mismatch between {expected_facet} and {actual_facet}"
            ),
            Self::ScopeMismatch {
                facet_identity,
                detail,
            } => write!(
                f,
                "cognitive facet {facet_identity} scope mismatch: {detail}"
            ),
            Self::UncapabilityGatedAffordance {
                facet_identity,
                affordance_id,
            } => write!(
                f,
                "cognitive facet {facet_identity} affordance {affordance_id} lacks required_capabilities"
            ),
            Self::ConflictingFacetClaim {
                claim_id,
                first_facet,
                second_facet,
            } => write!(
                f,
                "conflicting claim {claim_id} across facets {first_facet} and {second_facet}"
            ),
            Self::EvidenceLaundering {
                source_facet,
                target_facet,
                claim_id,
            } => write!(
                f,
                "evidence laundering detected on {claim_id} between facets {source_facet} and {target_facet}"
            ),
            Self::EpistemicStrengtheningDetected {
                claim_id,
                before,
                after,
            } => write!(
                f,
                "epistemic strengthening forbidden on {claim_id}: {} -> {}",
                before.as_str(),
                after.as_str()
            ),
            Self::Contract(err) => write!(f, "cognitive facet contract refusal: {err}"),
        }
    }
}

impl std::error::Error for FacetCompositionError {}

impl From<ContractError> for FacetCompositionError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

impl From<FacetCompositionError> for ContractError {
    fn from(value: FacetCompositionError) -> Self {
        match value {
            FacetCompositionError::EffectAuthorityForbidden { .. } => {
                Self::DerivedLayerAuthorityForbidden
            }
            FacetCompositionError::AnchorMismatch { .. }
            | FacetCompositionError::FutureHighWater { .. } => Self::StaleAnchor,
            FacetCompositionError::ContractBasisMismatch { .. }
            | FacetCompositionError::InvalidContractBasis { .. } => Self::DigestMismatch,
            FacetCompositionError::UncapabilityGatedAffordance { affordance_id, .. } => {
                Self::UnboundCapabilityGrant(affordance_id)
            }
            FacetCompositionError::ScopeMismatch { .. } => Self::EvidenceRequired,
            FacetCompositionError::EvidenceLaundering { .. } => Self::EvidenceLaunderingDetected,
            FacetCompositionError::DuplicateFacetIdentity { .. } => Self::NonCanonicalOrdering,
            FacetCompositionError::FacetBoundExceeded { .. } => Self::BudgetExhausted,
            FacetCompositionError::InvalidFacetIdentity { .. } => Self::InvalidIdentifier,
            FacetCompositionError::EmptyFacetSet
            | FacetCompositionError::ConflictingFacetClaim { .. }
            | FacetCompositionError::EpistemicStrengtheningDetected { .. } => {
                Self::EvidenceRequired
            }
            FacetCompositionError::Contract(err) => err,
        }
    }
}

fn is_clean_label(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= max_bytes
        && !value.bytes().any(|b| b.is_ascii_control())
}

fn encode_budget_fields(budget: BudgetVector, encoder: &mut CanonicalEncoder) {
    budget.encode_to_canonical(encoder);
}

impl CognitiveFacet {
    /// Validates all 13 constitutional coordinates of this facet fail-closed.
    pub fn validate(&self) -> Result<(), FacetCompositionError> {
        if !is_clean_label(&self.facet_identity, 256)
            || !is_clean_label(&self.coverage_and_health.status, 128)
        {
            return Err(FacetCompositionError::InvalidFacetIdentity {
                facet_identity: self.facet_identity.clone(),
            });
        }
        if self.grants_effect_authority {
            return Err(FacetCompositionError::EffectAuthorityForbidden {
                facet_identity: self.facet_identity.clone(),
            });
        }
        if self.contract_basis_digest.is_laboratory()
            || self.contract_basis_digest.bytes() == [0_u8; 32]
        {
            return Err(FacetCompositionError::InvalidContractBasis {
                facet_identity: self.facet_identity.clone(),
            });
        }
        if self.derived_high_water > self.basis_anchor.commit_sequence {
            return Err(FacetCompositionError::FutureHighWater {
                facet_identity: self.facet_identity.clone(),
                derived_high_water: self.derived_high_water,
                anchor_commit_sequence: self.basis_anchor.commit_sequence,
            });
        }
        if self.site_lineage != self.basis_anchor.site_lineage {
            return Err(FacetCompositionError::ScopeMismatch {
                facet_identity: self.facet_identity.clone(),
                detail: "site_lineage does not match basis_anchor.site_lineage".to_owned(),
            });
        }
        if self.privacy_epoch != self.basis_anchor.privacy_epoch {
            return Err(FacetCompositionError::ScopeMismatch {
                facet_identity: self.facet_identity.clone(),
                detail: "privacy_epoch does not match basis_anchor.privacy_epoch".to_owned(),
            });
        }
        for cell in &self.knowledge_cells {
            cell.validate()?;
        }
        for seed in &self.affordance_seeds {
            if seed.required_capabilities.is_empty() {
                return Err(FacetCompositionError::UncapabilityGatedAffordance {
                    facet_identity: self.facet_identity.clone(),
                    affordance_id: seed.affordance_id.clone(),
                });
            }
        }
        Ok(())
    }

    /// Computes the validated canonical SHA-256 identity of this facet.
    pub fn facet_digest(&self) -> Result<ContentDigest, FacetCompositionError> {
        self.validate()?;
        let mut encoder = CanonicalEncoder::new();
        encoder.text(COGNITIVE_FACET_DIGEST_DOMAIN);
        encoder.text(&self.facet_identity);
        encoder.text(self.semantic_owner.as_str());
        self.basis_anchor.encode_canonical(&mut encoder);
        encoder.u64(self.derived_high_water);
        encoder.digest(self.contract_basis_digest);
        self.principal_id.encode_canonical(&mut encoder);
        encoder.text(&self.site_lineage);
        encoder.u64(self.capability_projection.len() as u64);
        for cap in &self.capability_projection {
            encoder.text(cap);
        }
        encoder.u64(self.privacy_epoch);
        encoder.i128(self.valid_until.0);
        encoder.bool(self.grants_effect_authority);
        let mut cell_digests: Vec<(String, ContentDigest)> = self
            .knowledge_cells
            .iter()
            .map(|c| (c.claim_id().to_owned(), c.cell_digest()))
            .collect();
        cell_digests.sort();
        encoder.u64(cell_digests.len() as u64);
        for (claim_id, digest) in cell_digests {
            encoder.text(&claim_id);
            encoder.digest(digest);
        }
        self.coverage_and_health.encode_canonical(&mut encoder);
        for list in [
            &self.contradictions,
            &self.unknowns,
            &self.at_risk,
            &self.invalidators,
            &self.degradation,
            &self.warnings,
        ] {
            let mut sorted = list.clone();
            sorted.sort();
            encoder.u64(sorted.len() as u64);
            for item in &sorted {
                encoder.text(item);
            }
        }
        encoder.u64(self.evidence_handles.len() as u64);
        for handle in &self.evidence_handles {
            encoder.text(handle);
        }
        let mut obligations = self.open_obligations.clone();
        obligations.sort();
        encoder.u64(obligations.len() as u64);
        for obligation in &obligations {
            obligation.encode_canonical(&mut encoder);
        }
        let mut indet = self.indeterminate_effects.clone();
        indet.sort();
        encoder.u64(indet.len() as u64);
        for op in &indet {
            op.encode_canonical(&mut encoder);
        }
        encode_budget_fields(self.resource_cost, &mut encoder);
        let mut seeds = self.affordance_seeds.clone();
        seeds.sort_by(|a, b| a.affordance_id.cmp(&b.affordance_id));
        encoder.u64(seeds.len() as u64);
        for seed in &seeds {
            seed.encode_canonical(&mut encoder);
        }
        encoder.u64(self.proof_roots.len() as u64);
        for root in &self.proof_roots {
            encoder.digest(*root);
        }
        encoder.bool(self.continuation.is_some());
        if let Some(cont) = &self.continuation {
            encoder.text(cont);
        }
        Ok(ContentDigest::sha256(&encoder.finish()))
    }
}

/// Verified, order-invariant composition of mutually compatible [`CognitiveFacet`] projections.
#[derive(Clone, Debug, PartialEq)]
pub struct ComposedFacetSet {
    /// Exact shared authority anchor across all composed facets.
    pub basis_anchor: LedgerAnchor,
    /// Exact shared contract basis digest.
    pub contract_basis_digest: ContentDigest,
    /// Maximum derived high-water observed across the composed facets (`<= anchor.commit_sequence`).
    pub max_derived_high_water: u64,
    /// Shared principal scope.
    pub principal_id: PrincipalId,
    /// Canonical per-facet digest map (`facet_identity -> facet_digest`).
    pub facet_digests: BTreeMap<String, ContentDigest>,
    /// Canonical order-invariant digest covering the entire composed facet set.
    pub manifest_digest: ContentDigest,
    /// Merged, validated knowledge cells in deterministic `(owner, facet_id, claim_id)` order.
    pub knowledge_cells: Vec<KnowledgeCell>,
    /// Merged sorted contradictions.
    pub contradictions: Vec<String>,
    /// Merged sorted unknowns.
    pub unknowns: Vec<String>,
    /// Merged sorted at-risk notices.
    pub at_risk: Vec<String>,
    /// Merged proof roots.
    pub proof_roots: BTreeSet<ContentDigest>,
    /// Merged evidence handles.
    pub evidence_handles: BTreeSet<String>,
    /// Merged open obligations.
    pub open_obligations: BTreeSet<ObligationId>,
    /// Merged indeterminate effects.
    pub indeterminate_effects: BTreeSet<OperationId>,
    /// Merged degradation notices.
    pub degradation: Vec<String>,
    /// Merged warnings.
    pub warnings: Vec<String>,
    /// True iff any composed facet reported degraded or unverified health.
    pub any_degraded_or_unverified: bool,
}

/// Pure deterministic narrow-waist facet compositor (`FSS-206`, `TEST-AGENT-SITUATION-001`).
pub struct CognitiveFacetComposer;

impl CognitiveFacetComposer {
    /// Composes `facets` fail-closed after verifying mutual anchor/basis/principal/privacy
    /// compatibility, non-authority, unique identities, non-conflicting claims, and absence of
    /// cross-facet evidence laundering.
    ///
    /// Permuting `facets` produces a bit-identical [`ComposedFacetSet`].
    pub fn compose(facets: &[CognitiveFacet]) -> Result<ComposedFacetSet, FacetCompositionError> {
        if facets.is_empty() {
            return Err(FacetCompositionError::EmptyFacetSet);
        }
        if facets.len() > MAX_COMPOSED_FACETS {
            return Err(FacetCompositionError::FacetBoundExceeded {
                count: facets.len(),
            });
        }

        // Canonical CGSE sort by (semantic_owner, facet_identity) for permutation invariance.
        let mut ordered: Vec<&CognitiveFacet> = facets.iter().collect();
        ordered.sort_by(|left, right| {
            left.semantic_owner
                .cmp(&right.semantic_owner)
                .then_with(|| left.facet_identity.cmp(&right.facet_identity))
        });

        let mut seen_identities: BTreeSet<&str> = BTreeSet::new();
        let mut facet_digests: BTreeMap<String, ContentDigest> = BTreeMap::new();
        let first = ordered[0];
        let mut max_high_water = 0_u64;

        for facet in &ordered {
            let digest = facet.facet_digest()?;
            if !seen_identities.insert(facet.facet_identity.as_str()) {
                return Err(FacetCompositionError::DuplicateFacetIdentity {
                    facet_identity: facet.facet_identity.clone(),
                });
            }
            if facet.basis_anchor != first.basis_anchor {
                return Err(FacetCompositionError::AnchorMismatch {
                    expected_facet: first.facet_identity.clone(),
                    actual_facet: facet.facet_identity.clone(),
                });
            }
            if facet.contract_basis_digest != first.contract_basis_digest {
                return Err(FacetCompositionError::ContractBasisMismatch {
                    expected_facet: first.facet_identity.clone(),
                    actual_facet: facet.facet_identity.clone(),
                });
            }
            if facet.principal_id != first.principal_id {
                return Err(FacetCompositionError::ScopeMismatch {
                    facet_identity: facet.facet_identity.clone(),
                    detail: "principal_id disagrees across facets".to_owned(),
                });
            }
            if facet.site_lineage != first.site_lineage
                || facet.privacy_epoch != first.privacy_epoch
            {
                return Err(FacetCompositionError::ScopeMismatch {
                    facet_identity: facet.facet_identity.clone(),
                    detail: "site_lineage or privacy_epoch disagrees across facets".to_owned(),
                });
            }
            max_high_water = max_high_water.max(facet.derived_high_water);
            facet_digests.insert(facet.facet_identity.clone(), digest);
        }

        // Verify claim consistency and cross-facet evidence non-laundering across all cells.
        let mut cells_by_claim: BTreeMap<String, (&str, &KnowledgeCell)> = BTreeMap::new();
        let mut all_attributed: Vec<(&str, &KnowledgeCell)> = Vec::new();
        let mut knowledge_cells = Vec::new();
        for facet in &ordered {
            let mut facet_cells: Vec<&KnowledgeCell> = facet.knowledge_cells.iter().collect();
            facet_cells.sort_by(|a, b| a.claim_id().cmp(b.claim_id()));
            for cell in facet_cells {
                if let Some((prev_facet, prev_cell)) = cells_by_claim.get(cell.claim_id()) {
                    if prev_cell.cell_digest() != cell.cell_digest() {
                        return Err(FacetCompositionError::ConflictingFacetClaim {
                            claim_id: cell.claim_id().to_owned(),
                            first_facet: (*prev_facet).to_owned(),
                            second_facet: facet.facet_identity.clone(),
                        });
                    }
                    continue;
                }
                for (other_facet, other_cell) in &all_attributed {
                    if *other_facet == facet.facet_identity.as_str() {
                        continue;
                    }
                    if cell.verify_no_evidence_laundering(other_cell).is_err() {
                        return Err(FacetCompositionError::EvidenceLaundering {
                            source_facet: (*other_facet).to_owned(),
                            target_facet: facet.facet_identity.clone(),
                            claim_id: cell.claim_id().to_owned(),
                        });
                    }
                    if other_cell.verify_no_evidence_laundering(cell).is_err() {
                        return Err(FacetCompositionError::EvidenceLaundering {
                            source_facet: facet.facet_identity.clone(),
                            target_facet: (*other_facet).to_owned(),
                            claim_id: other_cell.claim_id().to_owned(),
                        });
                    }
                }
                cells_by_claim.insert(
                    cell.claim_id().to_owned(),
                    (facet.facet_identity.as_str(), cell),
                );
                all_attributed.push((facet.facet_identity.as_str(), cell));
                knowledge_cells.push(cell.clone());
            }
        }

        let mut contradictions: BTreeSet<String> = BTreeSet::new();
        let mut unknowns: BTreeSet<String> = BTreeSet::new();
        let mut at_risk: BTreeSet<String> = BTreeSet::new();
        let mut proof_roots: BTreeSet<ContentDigest> = BTreeSet::new();
        let mut evidence_handles: BTreeSet<String> = BTreeSet::new();
        let mut open_obligations: BTreeSet<ObligationId> = BTreeSet::new();
        let mut indeterminate_effects: BTreeSet<OperationId> = BTreeSet::new();
        let mut degradation: BTreeSet<String> = BTreeSet::new();
        let mut warnings: BTreeSet<String> = BTreeSet::new();
        let mut any_degraded_or_unverified = false;

        for facet in &ordered {
            contradictions.extend(facet.contradictions.iter().cloned());
            unknowns.extend(facet.unknowns.iter().cloned());
            at_risk.extend(facet.at_risk.iter().cloned());
            proof_roots.extend(facet.proof_roots.iter().copied());
            evidence_handles.extend(facet.evidence_handles.iter().cloned());
            open_obligations.extend(facet.open_obligations.iter().cloned());
            indeterminate_effects.extend(facet.indeterminate_effects.iter().cloned());
            degradation.extend(facet.degradation.iter().cloned());
            warnings.extend(facet.warnings.iter().cloned());
            any_degraded_or_unverified |= facet.coverage_and_health.degraded_or_unverified;
        }

        let mut encoder = CanonicalEncoder::new();
        encoder.text(COMPOSED_FACET_SET_DIGEST_DOMAIN);
        first.basis_anchor.encode_canonical(&mut encoder);
        encoder.digest(first.contract_basis_digest);
        encoder.u64(max_high_water);
        first.principal_id.encode_canonical(&mut encoder);
        encoder.u64(facet_digests.len() as u64);
        for (id, digest) in &facet_digests {
            encoder.text(id);
            encoder.digest(*digest);
        }
        let manifest_digest = ContentDigest::sha256(&encoder.finish());

        Ok(ComposedFacetSet {
            basis_anchor: first.basis_anchor.clone(),
            contract_basis_digest: first.contract_basis_digest,
            max_derived_high_water: max_high_water,
            principal_id: first.principal_id.clone(),
            facet_digests,
            manifest_digest,
            knowledge_cells,
            contradictions: contradictions.into_iter().collect(),
            unknowns: unknowns.into_iter().collect(),
            at_risk: at_risk.into_iter().collect(),
            proof_roots,
            evidence_handles,
            open_obligations,
            indeterminate_effects,
            degradation: degradation.into_iter().collect(),
            warnings: warnings.into_iter().collect(),
            any_degraded_or_unverified,
        })
    }

    /// Proves that a downstream composed/compressed cell list never strengthened any epistemic
    /// boundary state (`Conflicted`, `Indeterminate`, `NotObservable`, `Unknown`, `Stale`,
    /// `Redacted`) relative to the facet owner's source cells.
    pub fn verify_epistemic_non_strengthening(
        owner_cells: &[KnowledgeCell],
        composed_cells: &[KnowledgeCell],
    ) -> Result<(), FacetCompositionError> {
        let composed_map: BTreeMap<&str, KnowledgeState> = composed_cells
            .iter()
            .map(|c| (c.claim_id(), c.knowledge_state()))
            .collect();
        for owner_cell in owner_cells {
            if let Some(&after) = composed_map.get(owner_cell.claim_id()) {
                let before = owner_cell.knowledge_state();
                if severity_rank(after) < severity_rank(before) {
                    return Err(FacetCompositionError::EpistemicStrengtheningDetected {
                        claim_id: owner_cell.claim_id().to_owned(),
                        before,
                        after,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Deterministic proof report emitted by [`verify_omission_counterfactual`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OmissionCounterfactualReport {
    /// Total critical items required by the capsule and verified lossless.
    pub critical_item_count: usize,
    /// Number of single-item adversarial omission mutants tested.
    pub mutants_tested: usize,
    /// Number of single-item adversarial omission mutants fail-closed rejected by `verify()`.
    pub mutants_rejected: usize,
    /// Number of omitted optional classes backed by explicit priced expansion handles.
    pub omitted_optional_classes_priced: usize,
    /// Canonical SHA-256 report digest pinning the publication and counterfactual check.
    pub report_digest: ContentDigest,
}

/// Failure modes for [`verify_omission_counterfactual`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OmissionCounterfactualError {
    /// The baseline publication itself failed verification.
    InvalidBaselinePublication(String),
    /// An adversarial mutant that omitted a critical item was NOT rejected by `verify()`!
    SilentCriticalOmissionAdmitted {
        /// Critical item identity whose removal went undetected.
        omitted_item_id: String,
    },
    /// An omitted optional class lacked an explicit completeness row or priced expansion handle.
    UnpricedOptionalOmission {
        /// Omitted class name.
        class_name: String,
    },
}

impl fmt::Display for OmissionCounterfactualError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBaselinePublication(msg) => {
                write!(f, "baseline publication failed verification: {msg}")
            }
            Self::SilentCriticalOmissionAdmitted { omitted_item_id } => write!(
                f,
                "omission counterfactual failed: dropping critical item {omitted_item_id} was not rejected"
            ),
            Self::UnpricedOptionalOmission { class_name } => write!(
                f,
                "omitted optional class {class_name} lacks priced expansion handle or completeness row"
            ),
        }
    }
}

impl std::error::Error for OmissionCounterfactualError {}

/// Executes an active adversarial omission-counterfactual verification over `publication`
/// (`FSS-206`, `FSS-207`, `FSS-211`, `TEST-AGENT-SITUATION-001`).
///
/// For EVERY required critical context item in `publication.context_pack` (contradictions,
/// unknown/not-observable/stale/redacted/indeterminate cells, protected possible worlds, hard
/// clamps / blocked / conditional affordances, open obligations, indeterminate effects, at-risk
/// notices), this constructs an adversarial tampered publication that drops THAT EXACT item while
/// re-forging `pack_digest`, `receipt.output_digest`, `receipt.actual_tokens`, and
/// `publication_digest`, and proves `tampered.verify()` STILL rejects it fail-closed.
pub fn verify_omission_counterfactual(
    publication: &ReferenceSituationPublication,
) -> Result<OmissionCounterfactualReport, OmissionCounterfactualError> {
    publication
        .verify()
        .map_err(|e| OmissionCounterfactualError::InvalidBaselinePublication(e.to_string()))?;

    let required_ids = required_context_item_ids(&publication.situation)
        .map_err(|e| OmissionCounterfactualError::InvalidBaselinePublication(e.to_string()))?;

    let mut mutants_tested = 0_usize;
    let mut mutants_rejected = 0_usize;

    for critical_id in &required_ids {
        mutants_tested += 1;
        let mut tampered = publication.clone();
        tampered
            .context_pack
            .items
            .retain(|item| &item.item_id != critical_id);
        tampered.context_pack.token_count =
            fss_core::reference_token_count(&tampered.context_pack.items);
        let forged_pack_digest = tampered.context_pack.computed_digest();
        tampered.context_pack.pack_digest = forged_pack_digest;
        tampered.compression_receipt.output_digest = forged_pack_digest;
        tampered.compression_receipt.actual_tokens = tampered.context_pack.token_count;
        tampered.compression_receipt.actual_bytes = tampered.context_pack.encoded_bytes();
        if let Ok(forged_pub_digest) = tampered.computed_digest() {
            tampered.publication_digest = forged_pub_digest;
        }
        if tampered.verify().is_ok() {
            return Err(
                OmissionCounterfactualError::SilentCriticalOmissionAdmitted {
                    omitted_item_id: critical_id.clone(),
                },
            );
        }
        mutants_rejected += 1;
    }

    let mut omitted_optional_classes_priced = 0_usize;
    for omitted_class in &publication.compression_receipt.omitted_classes {
        let has_completeness_row = publication
            .compression_receipt
            .completeness
            .iter()
            .any(|row| &row.domain == omitted_class && row.omitted_count > 0);
        if !has_completeness_row || publication.compression_receipt.expansion_handles.is_empty() {
            return Err(OmissionCounterfactualError::UnpricedOptionalOmission {
                class_name: omitted_class.clone(),
            });
        }
        omitted_optional_classes_priced += 1;
    }

    let mut encoder = CanonicalEncoder::new();
    encoder.text(OMISSION_COUNTERFACTUAL_DIGEST_DOMAIN);
    encoder.digest(publication.publication_digest);
    encoder.u64(required_ids.len() as u64);
    encoder.u64(mutants_tested as u64);
    encoder.u64(mutants_rejected as u64);
    encoder.u64(omitted_optional_classes_priced as u64);
    let report_digest = ContentDigest::sha256(&encoder.finish());

    Ok(OmissionCounterfactualReport {
        critical_item_count: required_ids.len(),
        mutants_tested,
        mutants_rejected,
        omitted_optional_classes_priced,
        report_digest,
    })
}
