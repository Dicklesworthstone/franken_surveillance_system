#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Deterministic reference `WorldEnvelope` builder, shared-failure-domain analyzer, action
//! classifier, transition verifier, and durable codec (`FSS-243`, `TEST-AGENT-WORLD-ENVELOPE-001`).
//!
//! Builds a validated [`WorldEnvelope`] over an exact [`LedgerAnchor`], objective, typed
//! [`KnowledgeCell`]s, optional verified [`CoverageWitness`]es, candidate [`PossibleWorld`]s, and
//! [`ActionAffordance`]s.
//!
//! Constitutional guarantees:
//! - Protected high-loss adversarial residuals (`protected == true`, `consequence_severity > 0`)
//!   can NEVER disappear through ranking, truncation, or material-alternative cardinality bounds.
//! - Absence claims are certified ONLY when backed by an intact, complete, anchor-aligned
//!   [`CoverageWitness`]; otherwise an explicit unobserved-activity protected residual and
//!   unresolved coverage dimension are retained.
//! - Shared-failure-domain false corroboration is explicitly detected and flagged when multiple
//!   claims depend on the same physical/network/power failure domain.
//! - Action classification (`Robust`, `Conditional`, `Probe`, `Wait`, `Blocked`, `Unavailable`)
//!   is validated against the exact `WorldEnvelope` and bound to its `envelope_digest()`.
//! - Evidence-driven transitions (`Shrink`, `Split`, `Expand`, `Unchanged`) emit explicit witnesses
//!   and fail-closed plan revalidation when the bound `expected_envelope_digest` drifts.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::certified_absence::{AbsenceCompleteness, CertifiedAbsenceObject};
use fss_core::durable::{DurableError, DurableFormat};
use fss_core::{
    ActionAffordance, AffordanceClass, CanonicalDecode, CanonicalDecoder, CanonicalEncode,
    CanonicalEncoder, ContentDigest, ContractError, CoverageWitness, KnowledgeCell, KnowledgeState,
    LedgerAnchor, PossibleWorld, WorldEnvelope,
};

/// Durable format magic for serialized [`BuiltWorldEnvelope`] snapshots (`FSS-109`).
pub const WORLD_ENVELOPE_WIRE_MAGIC: [u8; 8] = *b"FSSWENV1";
/// Wire format version for [`WORLD_ENVELOPE_WIRE_MAGIC`].
pub const WORLD_ENVELOPE_WIRE_VERSION: u32 = 1;
/// Hard ceiling on serialized wire bytes for one [`WorldEnvelope`] + witness envelope.
pub const MAX_WORLD_ENVELOPE_WIRE_BYTES: usize = 2 * 1024 * 1024;
/// Hard ceiling on protected adversarial residuals admitted without refusing budget.
pub const MAX_PROTECTED_RESIDUALS: usize = 64;
/// Hard ceiling on material alternatives admitted in one envelope.
pub const MAX_MATERIAL_ALTERNATIVES: usize = 64;

/// Internal canonical digest domain for `WorldEnvelopeBuilder` identity derivation.
const WORLD_ENVELOPE_BUILDER_DOMAIN: &str = "world_envelope_builder.v1";
/// Internal canonical digest domain for selection witness hashing.
const WORLD_SELECTION_WITNESS_DOMAIN: &str = "world_envelope_builder.selection_witness.v1";
/// Internal canonical digest domain for transition witness hashing.
const WORLD_TRANSITION_WITNESS_DOMAIN: &str = "world_envelope_builder.transition_witness.v1";

/// Built-in world identity retained whenever physical absence is not certified by a complete
/// [`CoverageWitness`].
pub const UNCERTIFIED_ABSENCE_RESIDUAL_ID: &str = "world:residual:uncertified-absence";

/// Candidate possible world supplied to [`WorldEnvelopeBuilder`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorldCandidate {
    /// Typed possible world payload.
    pub world: PossibleWorld,
    /// True if this world belongs in `adversarial_residuals` (high-loss residual).
    pub is_adversarial_residual: bool,
    /// Shared failure domains (camera power, PoE switch, NVR, ISP, calibration generation) on
    /// which this world's supporting evidence depends.
    pub shared_failure_domains: BTreeSet<String>,
    /// Explicit material-ranking score in basis points (`0..=10_000`) used ONLY for ordering
    /// non-protected alternatives; protected residuals are NEVER pruned by score.
    pub plausibility_bps: u16,
}

/// Absence certification verdict for one declared domain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbsenceCertification {
    /// Declared spatial/temporal domain label.
    pub domain: String,
    /// True iff a complete, authorized, anchor-compatible [`CoverageWitness`] certified absence.
    pub certified: bool,
    /// Backing witness digest when certified.
    pub witness_digest: Option<ContentDigest>,
    /// Explicit refusal reason when `certified == false`.
    pub uncertified_reason: Option<String>,
}

/// Shared-failure-domain warning raised when distinct claims or worlds collapse onto one common
/// failure mode (preventing false corroboration).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedFailureDomainAlert {
    /// Failure domain identifier (e.g. `poe-switch:north-wing`).
    pub failure_domain: String,
    /// World identities coupled through this shared failure domain.
    pub coupled_world_ids: BTreeSet<String>,
    /// Claim identities coupled through this shared failure domain.
    pub coupled_claim_ids: BTreeSet<String>,
}

/// Deterministic witness recording exactly how candidate worlds were selected and bounded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorldEnvelopeSelectionWitness {
    /// Total candidate worlds evaluated before non-protected dominance/cardinality pruning.
    pub candidate_world_count: usize,
    /// Worlds retained in `alternatives.len() + adversarial_residuals.len()`.
    pub retained_world_count: usize,
    /// Non-protected candidate worlds omitted due to `max_material_alternatives`.
    pub dominated_world_count: usize,
    /// Protected high-loss residuals retained (guaranteed equal to input protected count).
    pub protected_residual_count: usize,
    /// Explicit deterministic stop reason (`complete` or `bounded_non_protected_alternatives`).
    pub stop_reason: String,
    /// Exact validated `WorldEnvelope::envelope_digest()`.
    pub envelope_digest: ContentDigest,
    /// Canonical SHA-256 witness digest.
    pub witness_digest: ContentDigest,
}

/// Complete built envelope with certified absences, shared-failure alerts, discriminators,
/// categorized affordances, and selection witness.
#[derive(Clone, Debug, PartialEq)]
pub struct BuiltWorldEnvelope {
    /// Validated canonical [`WorldEnvelope`].
    pub envelope: WorldEnvelope,
    /// Exact validated `envelope.envelope_digest()`.
    pub envelope_digest: ContentDigest,
    /// Per-domain absence certification status.
    pub absence_certifications: Vec<AbsenceCertification>,
    /// Typed FSS-244 certified-absence objects bound to this exact anchor (order-invariant).
    pub certified_absences: Vec<CertifiedAbsenceObject>,
    /// Explicit unresolved epistemic dimensions (unknown/conflicted/not-observable/stale/redacted/indeterminate).
    pub unresolved_dimensions: Vec<String>,
    /// Probe/discriminator affordance identities that separate retained worlds.
    pub discriminator_affordance_ids: Vec<String>,
    /// Shared-failure-domain alerts flagging single-mode corroboration risks.
    pub shared_failure_alerts: Vec<SharedFailureDomainAlert>,
    /// Classified affordances validated against `envelope`.
    pub classified_affordances: BTreeMap<AffordanceClass, Vec<String>>,
    /// Exact selection witness proving zero protected residuals were dropped.
    pub selection_witness: WorldEnvelopeSelectionWitness,
}

/// Evidence-driven transition kind between two consecutive [`WorldEnvelope`]s.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum WorldEnvelopeTransitionKind {
    /// Identical retained world sets and envelope digest.
    Unchanged,
    /// New evidence eliminated one or more worlds without adding any new worlds.
    Shrink,
    /// New evidence refined one or more worlds into multiple distinct worlds (replacement/split).
    Split,
    /// New evidence or coverage loss introduced new possible worlds.
    Expand,
}

impl WorldEnvelopeTransitionKind {
    /// Stable lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Shrink => "shrink",
            Self::Split => "split",
            Self::Expand => "expand",
        }
    }
}

/// Deterministic comparison witness between a prior and next [`WorldEnvelope`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorldEnvelopeTransitionWitness {
    /// Prior validated envelope digest.
    pub prior_digest: ContentDigest,
    /// Next validated envelope digest.
    pub next_digest: ContentDigest,
    /// Transition classification.
    pub kind: WorldEnvelopeTransitionKind,
    /// World identities present in prior but absent in next.
    pub eliminated_worlds: BTreeSet<String>,
    /// World identities absent in prior but added in next.
    pub added_worlds: BTreeSet<String>,
    /// Protected residuals removed between prior and next (must require explicit justification).
    pub removed_protected_worlds: BTreeSet<String>,
    /// Canonical SHA-256 transition witness digest.
    pub transition_digest: ContentDigest,
}

/// Fail-closed errors returned by [`WorldEnvelopeBuilder`] and verification helpers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WorldEnvelopeBuilderError {
    /// Objective identity or site lineage is empty/invalid.
    InvalidIdentifier(String),
    /// Two candidates carried the same `world_id`.
    DuplicateWorldId(String),
    /// A world marked adversarial residual lacked `protected == true` or `consequence_severity > 0`.
    UnprotectedAdversarialResidual(String),
    /// Protected high-loss residuals exceeded [`MAX_PROTECTED_RESIDUALS`]; refuses instead of dropping.
    ProtectedResidualBudgetExceeded {
        /// Number of protected residuals required.
        count: usize,
        /// Hard maximum allowed.
        maximum: usize,
    },
    /// A supplied `CoverageWitness` did not match the builder's exact `LedgerAnchor`.
    CoverageWitnessAnchorMismatch {
        /// Offending witness digest.
        witness_digest: ContentDigest,
    },
    /// A plan or action bound to `expected_envelope_digest` is stale against `current_envelope_digest`.
    EnvelopeDigestStale {
        /// Digest bound by the plan/action.
        expected: ContentDigest,
        /// Current validated envelope digest.
        current: ContentDigest,
    },
    /// A consequential action is unsafe in one or more currently retained worlds.
    ActionUnsafeInRetainedWorlds {
        /// Affordance identity.
        affordance_id: String,
        /// Retained worlds in which the action is unsafe.
        unsafe_retained_worlds: BTreeSet<String>,
    },
    /// Underlying `fss_core` contract validation refused an input cell, world, or affordance.
    Contract(ContractError),
    /// Durable wire encoding/decoding error (`FSS-109`).
    Durable(String),
}

impl fmt::Display for WorldEnvelopeBuilderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier(id) => write!(f, "invalid world-envelope identifier: {id}"),
            Self::DuplicateWorldId(id) => write!(f, "duplicate candidate world_id: {id}"),
            Self::UnprotectedAdversarialResidual(id) => {
                write!(
                    f,
                    "adversarial residual {id} must be protected with severity > 0"
                )
            }
            Self::ProtectedResidualBudgetExceeded { count, maximum } => write!(
                f,
                "{count} protected high-loss residuals exceed bound {maximum}; refusing rather than dropping"
            ),
            Self::CoverageWitnessAnchorMismatch { witness_digest } => write!(
                f,
                "coverage witness {witness_digest} anchor disagrees with WorldEnvelope anchor"
            ),
            Self::EnvelopeDigestStale { expected, current } => write!(
                f,
                "bound WorldEnvelope digest {expected} is stale; current digest is {current}"
            ),
            Self::ActionUnsafeInRetainedWorlds {
                affordance_id,
                unsafe_retained_worlds,
            } => write!(
                f,
                "affordance {affordance_id} is unsafe in retained worlds: {:?}",
                unsafe_retained_worlds
            ),
            Self::Contract(err) => write!(f, "world-envelope contract error: {err}"),
            Self::Durable(msg) => write!(f, "world-envelope durable codec error: {msg}"),
        }
    }
}

impl std::error::Error for WorldEnvelopeBuilderError {}

impl From<ContractError> for WorldEnvelopeBuilderError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

impl From<DurableError> for WorldEnvelopeBuilderError {
    fn from(value: DurableError) -> Self {
        Self::Durable(value.to_string())
    }
}

/// Deterministic scalar/reference builder for [`WorldEnvelope`] (`FSS-243`).
#[derive(Clone, Debug)]
pub struct WorldEnvelopeBuilder {
    objective_id: String,
    anchor: LedgerAnchor,
    max_material_alternatives: usize,
    cells: Vec<KnowledgeCell>,
    coverage_witnesses: Vec<CoverageWitness>,
    certified_absences: Vec<CertifiedAbsenceObject>,
    declared_absence_domains: BTreeSet<String>,
    candidates: Vec<WorldCandidate>,
    affordances: Vec<ActionAffordance>,
    common_invariants: BTreeSet<String>,
    coverage_boundary_handles: BTreeSet<String>,
}

impl WorldEnvelopeBuilder {
    /// Starts a new deterministic builder pinned to one `objective_id` and exact `anchor`.
    pub fn new(
        objective_id: impl Into<String>,
        anchor: LedgerAnchor,
    ) -> Result<Self, WorldEnvelopeBuilderError> {
        let objective_id = objective_id.into();
        if objective_id.trim().is_empty()
            || objective_id.len() > 256
            || objective_id.bytes().any(|b| b.is_ascii_control())
        {
            return Err(WorldEnvelopeBuilderError::InvalidIdentifier(objective_id));
        }
        if anchor.site_lineage.trim().is_empty() {
            return Err(WorldEnvelopeBuilderError::InvalidIdentifier(
                "anchor.site_lineage".to_owned(),
            ));
        }
        Ok(Self {
            objective_id,
            anchor,
            max_material_alternatives: MAX_MATERIAL_ALTERNATIVES,
            cells: Vec::new(),
            coverage_witnesses: Vec::new(),
            certified_absences: Vec::new(),
            declared_absence_domains: BTreeSet::new(),
            candidates: Vec::new(),
            affordances: Vec::new(),
            common_invariants: BTreeSet::from([
                "invariant:evidence-provenance-retained".to_owned(),
                "invariant:protected-residuals-never-pruned".to_owned(),
            ]),
            coverage_boundary_handles: BTreeSet::new(),
        })
    }

    /// Sets the maximum number of non-protected material alternatives retained.
    ///
    /// Protected high-loss residuals are NEVER pruned by this limit.
    #[must_use]
    pub fn with_max_material_alternatives(mut self, max_alternatives: usize) -> Self {
        self.max_material_alternatives = max_alternatives.min(MAX_MATERIAL_ALTERNATIVES);
        self
    }

    /// Adds typed knowledge cells (validated during [`Self::build`]).
    #[must_use]
    pub fn with_knowledge_cells(mut self, cells: impl IntoIterator<Item = KnowledgeCell>) -> Self {
        self.cells.extend(cells);
        self
    }

    /// Adds retained [`CoverageWitness`]es for absence certification.
    #[must_use]
    pub fn with_coverage_witnesses(
        mut self,
        witnesses: impl IntoIterator<Item = CoverageWitness>,
    ) -> Self {
        self.coverage_witnesses.extend(witnesses);
        self
    }

    /// Adds typed FSS-244 [`CertifiedAbsenceObject`]s evaluated at this anchor.
    ///
    /// Any `Uncertified` or invalidated object forces retention of
    /// [`UNCERTIFIED_ABSENCE_RESIDUAL_ID`] so uncertified absence can never disappear.
    #[must_use]
    pub fn with_certified_absences(
        mut self,
        absences: impl IntoIterator<Item = CertifiedAbsenceObject>,
    ) -> Self {
        self.certified_absences.extend(absences);
        self
    }

    /// Registers declared domains for which absence certification should be evaluated.
    #[must_use]
    pub fn with_declared_absence_domains(
        mut self,
        domains: impl IntoIterator<Item = String>,
    ) -> Self {
        self.declared_absence_domains.extend(domains);
        self
    }

    /// Adds candidate possible worlds (material alternatives and/or protected adversarial residuals).
    #[must_use]
    pub fn with_world_candidates(
        mut self,
        candidates: impl IntoIterator<Item = WorldCandidate>,
    ) -> Self {
        self.candidates.extend(candidates);
        self
    }

    /// Adds candidate affordances to classify and check for world discriminators.
    #[must_use]
    pub fn with_affordances(
        mut self,
        affordances: impl IntoIterator<Item = ActionAffordance>,
    ) -> Self {
        self.affordances.extend(affordances);
        self
    }

    /// Adds explicit common invariants holding across all retained worlds.
    #[must_use]
    pub fn with_common_invariants(mut self, invariants: impl IntoIterator<Item = String>) -> Self {
        self.common_invariants.extend(invariants);
        self
    }

    /// Adds explicit coverage boundary handles.
    #[must_use]
    pub fn with_coverage_boundary_handles(
        mut self,
        handles: impl IntoIterator<Item = String>,
    ) -> Self {
        self.coverage_boundary_handles.extend(handles);
        self
    }

    /// Compiles and validates the deterministic [`BuiltWorldEnvelope`].
    ///
    /// Order-invariant: permuting input `cells`, `coverage_witnesses`, `candidates`, or
    /// `affordances` produces a bit-identical [`WorldEnvelope`] and `envelope_digest`.
    pub fn build(self) -> Result<BuiltWorldEnvelope, WorldEnvelopeBuilderError> {
        let mut cells = self.cells;
        cells.sort_by(|a, b| a.claim_id().cmp(b.claim_id()));
        for cell in &cells {
            cell.validate()?;
        }

        // Validate coverage witnesses at this exact anchor.
        let mut witnesses_by_domain: BTreeMap<String, Vec<&CoverageWitness>> = BTreeMap::new();
        let mut coverage_handles = self.coverage_boundary_handles;
        for witness in &self.coverage_witnesses {
            if witness.anchor != self.anchor {
                return Err(WorldEnvelopeBuilderError::CoverageWitnessAnchorMismatch {
                    witness_digest: witness.witness_digest(),
                });
            }
            coverage_handles.insert(format!("fss://coverage/{}", witness.witness_digest()));
            for domain in witness
                .authorized_domain
                .iter()
                .chain(witness.observed_domain.iter())
            {
                witnesses_by_domain
                    .entry(domain.clone())
                    .or_default()
                    .push(witness);
            }
        }

        // Validate typed FSS-244 certified-absence objects at this exact anchor.
        let mut certified_absences = self.certified_absences;
        certified_absences.sort_by(|a, b| {
            a.domain_spec
                .absence_id
                .cmp(&b.domain_spec.absence_id)
                .then_with(|| a.absence_digest.cmp(&b.absence_digest))
        });
        let mut certified_absence_domains: BTreeSet<String> = BTreeSet::new();
        let mut absence_extra_unresolved: Vec<String> = Vec::new();
        for abs in &certified_absences {
            if abs.anchor != self.anchor {
                return Err(WorldEnvelopeBuilderError::CoverageWitnessAnchorMismatch {
                    witness_digest: abs.absence_digest,
                });
            }
            if abs.recompute_digest() != abs.absence_digest {
                return Err(WorldEnvelopeBuilderError::Durable(format!(
                    "certified_absence digest mismatch for {}",
                    abs.domain_spec.absence_id
                )));
            }
            coverage_handles.insert(format!("fss://absence/{}", abs.absence_digest));
            for wid in &abs.coverage_witness_ids {
                coverage_handles.insert(format!("fss://coverage/{wid}"));
            }
            certified_absence_domains.insert(abs.domain_spec.domain.clone());
        }

        // Evaluate absence certifications across all declared domains.
        let mut all_domains = self.declared_absence_domains;
        for domain in witnesses_by_domain.keys() {
            all_domains.insert(domain.clone());
        }
        if all_domains.is_empty() && certified_absences.is_empty() {
            all_domains.insert(self.anchor.site_lineage.clone());
        }
        let mut absence_certifications = Vec::new();
        let mut any_uncertified_absence = false;
        for abs in &certified_absences {
            match abs.completeness {
                AbsenceCompleteness::CertifiedComplete => {
                    absence_certifications.push(AbsenceCertification {
                        domain: abs.domain_spec.domain.clone(),
                        certified: true,
                        witness_digest: Some(abs.absence_digest),
                        uncertified_reason: None,
                    });
                }
                AbsenceCompleteness::BoundedComplete => {
                    absence_certifications.push(AbsenceCertification {
                        domain: abs.domain_spec.domain.clone(),
                        certified: true,
                        witness_digest: Some(abs.absence_digest),
                        uncertified_reason: None,
                    });
                    absence_extra_unresolved.push(format!(
                        "bounded_absence:{}:exclusions={}",
                        abs.domain_spec.absence_id,
                        abs.exclusions.len()
                    ));
                }
                AbsenceCompleteness::Uncertified => {
                    any_uncertified_absence = true;
                    let reason = if abs.refusal_reasons.is_empty() {
                        "uncertified_absence".to_owned()
                    } else {
                        abs.refusal_reasons.join(",")
                    };
                    absence_extra_unresolved.push(format!(
                        "uncertified_absence:{}:{reason}",
                        abs.domain_spec.absence_id
                    ));
                    absence_certifications.push(AbsenceCertification {
                        domain: abs.domain_spec.domain.clone(),
                        certified: false,
                        witness_digest: Some(abs.absence_digest),
                        uncertified_reason: Some(reason),
                    });
                }
            }
        }
        for domain in &all_domains {
            if certified_absence_domains.contains(domain) {
                continue;
            }
            let mut certified_witness: Option<ContentDigest> = None;
            let mut refusal_reason: Option<String> = None;
            if let Some(domain_witnesses) = witnesses_by_domain.get(domain) {
                let mut sorted_digests: Vec<(ContentDigest, &CoverageWitness)> = domain_witnesses
                    .iter()
                    .map(|w| (w.witness_digest(), *w))
                    .collect();
                sorted_digests.sort_by_key(|(d, _)| *d);
                for (digest, witness) in sorted_digests {
                    if witness.certifies_absence() && witness.observed_domain.contains(domain) {
                        certified_witness = Some(digest);
                        break;
                    }
                    refusal_reason = Some(format!(
                        "coverage witness {digest} cannot certify absence (continuity={:?}, completeness={:?}, stop={:?}, excluded={})",
                        witness.continuity,
                        witness.completeness,
                        witness.stop_reason,
                        witness.excluded_domain.len(),
                    ));
                }
            } else {
                refusal_reason = Some(format!(
                    "no CoverageWitness retained for declared domain {domain}"
                ));
            }
            if let Some(digest) = certified_witness {
                absence_certifications.push(AbsenceCertification {
                    domain: domain.clone(),
                    certified: true,
                    witness_digest: Some(digest),
                    uncertified_reason: None,
                });
            } else {
                any_uncertified_absence = true;
                absence_certifications.push(AbsenceCertification {
                    domain: domain.clone(),
                    certified: false,
                    witness_digest: None,
                    uncertified_reason: refusal_reason,
                });
            }
        }

        // Partition knowledge cells into certified core, nominal claims, and unresolved dimensions.
        let mut certified_core_claim_ids: BTreeSet<String> = BTreeSet::new();
        let mut nominal_claim_ids: BTreeSet<String> = BTreeSet::new();
        let mut unresolved_dimensions: Vec<String> = Vec::new();
        for cell in &cells {
            match cell.knowledge_state() {
                KnowledgeState::Known if cell.contradictions().is_empty() => {
                    certified_core_claim_ids.insert(cell.claim_id().to_owned());
                    nominal_claim_ids.insert(cell.claim_id().to_owned());
                }
                KnowledgeState::Estimated if cell.contradictions().is_empty() => {
                    nominal_claim_ids.insert(cell.claim_id().to_owned());
                    unresolved_dimensions.push(format!("estimated:{}", cell.claim_id()));
                }
                other => {
                    unresolved_dimensions.push(format!("{}:{}", other.as_str(), cell.claim_id()));
                }
            }
        }
        if any_uncertified_absence {
            unresolved_dimensions.push("not_observable:uncertified-absence-domain".to_owned());
        }
        unresolved_dimensions.extend(absence_extra_unresolved);
        unresolved_dimensions.sort();
        unresolved_dimensions.dedup();

        // Validate candidates, detect duplicates, partition protected residuals vs alternatives.
        let mut seen_world_ids: BTreeSet<String> = BTreeSet::new();
        let mut protected_residuals: Vec<WorldCandidate> = Vec::new();
        let mut protected_alternatives: Vec<WorldCandidate> = Vec::new();
        let mut non_protected_alternatives: Vec<WorldCandidate> = Vec::new();

        for candidate in self.candidates {
            if !seen_world_ids.insert(candidate.world.world_id.clone()) {
                return Err(WorldEnvelopeBuilderError::DuplicateWorldId(
                    candidate.world.world_id,
                ));
            }
            if candidate.is_adversarial_residual {
                if !candidate.world.protected || candidate.world.consequence_severity == 0 {
                    return Err(WorldEnvelopeBuilderError::UnprotectedAdversarialResidual(
                        candidate.world.world_id,
                    ));
                }
                protected_residuals.push(candidate);
            } else if candidate.world.protected {
                protected_alternatives.push(candidate);
            } else {
                non_protected_alternatives.push(candidate);
            }
        }

        // If any absence domain is uncertified and no residual already covers it, insert the
        // mandatory protected unobserved-activity residual so absence is NEVER laundered.
        // Callers such as `agent_orient` that already carry an explicit protected unobserved
        // residual (`WORLD_UNOBSERVED_ACTIVITY` or `WORLD_PROTECTED_SUMMARY`) satisfy this
        // invariant without duplicating a second uncertified-absence residual.
        let already_has_unobserved_residual = seen_world_ids
            .contains(UNCERTIFIED_ABSENCE_RESIDUAL_ID)
            || protected_residuals.iter().any(|cand| {
                cand.world.protected
                    && cand.world.consequence_severity > 0
                    && (cand.world.world_id == crate::agent_orient::WORLD_UNOBSERVED_ACTIVITY
                        || cand.world.world_id == crate::agent_orient::WORLD_PROTECTED_SUMMARY)
            });
        if any_uncertified_absence && !already_has_unobserved_residual {
            let mut claim_ids = BTreeSet::new();
            claim_ids.insert("claim:coverage:uncertified-absence".to_owned());
            protected_residuals.push(WorldCandidate {
                world: PossibleWorld {
                    world_id: UNCERTIFIED_ABSENCE_RESIDUAL_ID.to_owned(),
                    description: "Activity outside certified coverage witnesses remains possible."
                        .to_owned(),
                    claim_ids,
                    evidence: vec![self.anchor.state_root],
                    consequence_severity: 4,
                    protected: true,
                },
                is_adversarial_residual: true,
                shared_failure_domains: BTreeSet::new(),
                plausibility_bps: 10_000,
            });
            seen_world_ids.insert(UNCERTIFIED_ABSENCE_RESIDUAL_ID.to_owned());
        }

        if protected_residuals.len() > MAX_PROTECTED_RESIDUALS {
            return Err(WorldEnvelopeBuilderError::ProtectedResidualBudgetExceeded {
                count: protected_residuals.len(),
                maximum: MAX_PROTECTED_RESIDUALS,
            });
        }
        if protected_alternatives.len() > self.max_material_alternatives {
            return Err(WorldEnvelopeBuilderError::ProtectedResidualBudgetExceeded {
                count: protected_alternatives.len(),
                maximum: self.max_material_alternatives,
            });
        }

        let candidate_world_count = protected_residuals.len()
            + protected_alternatives.len()
            + non_protected_alternatives.len();

        // Canonical CGSE ordering:
        // - Protected residuals: sorted by (desc severity, world_id). NEVER pruned.
        // - Protected alternatives: sorted by (desc severity, world_id). NEVER pruned.
        // - Non-protected alternatives: sorted by (desc severity, desc plausibility_bps, world_id),
        //   then truncated ONLY to remaining material-alternative budget.
        protected_residuals.sort_by(|a, b| {
            b.world
                .consequence_severity
                .cmp(&a.world.consequence_severity)
                .then_with(|| a.world.world_id.cmp(&b.world.world_id))
        });
        protected_alternatives.sort_by(|a, b| {
            b.world
                .consequence_severity
                .cmp(&a.world.consequence_severity)
                .then_with(|| a.world.world_id.cmp(&b.world.world_id))
        });
        non_protected_alternatives.sort_by(|a, b| {
            b.world
                .consequence_severity
                .cmp(&a.world.consequence_severity)
                .then_with(|| b.plausibility_bps.cmp(&a.plausibility_bps))
                .then_with(|| a.world.world_id.cmp(&b.world.world_id))
        });

        let remaining_alt_slots = self
            .max_material_alternatives
            .saturating_sub(protected_alternatives.len());
        let dominated_world_count = non_protected_alternatives
            .len()
            .saturating_sub(remaining_alt_slots);
        non_protected_alternatives.truncate(remaining_alt_slots);

        let mut retained_candidates: Vec<WorldCandidate> = Vec::with_capacity(
            protected_residuals.len()
                + protected_alternatives.len()
                + non_protected_alternatives.len(),
        );
        retained_candidates.extend(protected_alternatives.iter().cloned());
        retained_candidates.extend(non_protected_alternatives.iter().cloned());
        retained_candidates.extend(protected_residuals.iter().cloned());

        // Shared-failure-domain accounting: flag any domain coupling >= 2 worlds or >= 2 claims.
        let mut by_domain_worlds: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut by_domain_claims: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for cand in &retained_candidates {
            for fd in &cand.shared_failure_domains {
                by_domain_worlds
                    .entry(fd.clone())
                    .or_default()
                    .insert(cand.world.world_id.clone());
                for cid in &cand.world.claim_ids {
                    by_domain_claims
                        .entry(fd.clone())
                        .or_default()
                        .insert(cid.clone());
                }
            }
        }
        let mut shared_failure_alerts = Vec::new();
        for (domain, worlds) in by_domain_worlds {
            let claims = by_domain_claims.remove(&domain).unwrap_or_default();
            if worlds.len() >= 2 || claims.len() >= 2 {
                shared_failure_alerts.push(SharedFailureDomainAlert {
                    failure_domain: domain,
                    coupled_world_ids: worlds,
                    coupled_claim_ids: claims,
                });
            }
        }

        let alternatives: Vec<PossibleWorld> = protected_alternatives
            .into_iter()
            .chain(non_protected_alternatives)
            .map(|c| c.world)
            .collect();
        let adversarial_residuals: Vec<PossibleWorld> =
            protected_residuals.into_iter().map(|c| c.world).collect();
        let protected_residual_count = adversarial_residuals.len();
        let retained_world_count = alternatives.len() + adversarial_residuals.len();

        // Derive canonical envelope_id deterministically from exact inputs.
        let mut id_enc = CanonicalEncoder::new();
        id_enc.text(WORLD_ENVELOPE_BUILDER_DOMAIN);
        id_enc.text(&self.objective_id);
        self.anchor.encode_canonical(&mut id_enc);
        id_enc.u64(alternatives.len() as u64);
        for w in &alternatives {
            w.encode_canonical(&mut id_enc);
        }
        id_enc.u64(adversarial_residuals.len() as u64);
        for w in &adversarial_residuals {
            w.encode_canonical(&mut id_enc);
        }
        let id_digest = ContentDigest::sha256(&id_enc.finish());
        let id_hex = id_digest.to_text();
        let short_hex: String = id_hex
            .split_once(':')
            .map_or(id_hex.as_str(), |(_, h)| h)
            .chars()
            .take(32)
            .collect();

        let envelope = WorldEnvelope {
            envelope_id: format!("worlds:{short_hex}"),
            objective_id: self.objective_id,
            anchor: self.anchor,
            nominal_claim_ids,
            certified_core_claim_ids,
            alternatives,
            adversarial_residuals,
            common_invariants: self.common_invariants,
            coverage_boundary_handles: coverage_handles,
        };
        let envelope_digest = envelope.envelope_digest()?;

        // Validate and classify all affordances against this exact WorldEnvelope.
        let mut affordances = self.affordances;
        affordances.sort_by(|a, b| a.affordance_id.cmp(&b.affordance_id));
        let mut classified_affordances: BTreeMap<AffordanceClass, Vec<String>> = BTreeMap::new();
        let mut discriminator_affordance_ids: BTreeSet<String> = BTreeSet::new();
        for aff in &affordances {
            aff.validate_against(&envelope)?;
            classified_affordances
                .entry(aff.class)
                .or_default()
                .push(aff.affordance_id.clone());
            if aff.class == AffordanceClass::Probe
                && (!aff.supported_worlds.is_empty() || !aff.unsafe_worlds.is_empty())
            {
                discriminator_affordance_ids.insert(aff.affordance_id.clone());
            }
        }

        let stop_reason = if dominated_world_count == 0 {
            "complete".to_owned()
        } else {
            "bounded_non_protected_alternatives".to_owned()
        };
        let mut wit_enc = CanonicalEncoder::new();
        wit_enc.text(WORLD_SELECTION_WITNESS_DOMAIN);
        wit_enc.u64(candidate_world_count as u64);
        wit_enc.u64(retained_world_count as u64);
        wit_enc.u64(dominated_world_count as u64);
        wit_enc.u64(protected_residual_count as u64);
        wit_enc.text(&stop_reason);
        wit_enc.digest(envelope_digest);
        let witness_digest = ContentDigest::sha256(&wit_enc.finish());

        let selection_witness = WorldEnvelopeSelectionWitness {
            candidate_world_count,
            retained_world_count,
            dominated_world_count,
            protected_residual_count,
            stop_reason,
            envelope_digest,
            witness_digest,
        };

        Ok(BuiltWorldEnvelope {
            envelope,
            envelope_digest,
            absence_certifications,
            certified_absences,
            unresolved_dimensions,
            discriminator_affordance_ids: discriminator_affordance_ids.into_iter().collect(),
            shared_failure_alerts,
            classified_affordances,
            selection_witness,
        })
    }
}

/// Compares two validated [`WorldEnvelope`]s and classifies the evidence-driven transition
/// (`Unchanged`, `Shrink`, `Split`, `Expand`).
pub fn classify_world_envelope_transition(
    prior: &WorldEnvelope,
    next: &WorldEnvelope,
) -> Result<WorldEnvelopeTransitionWitness, WorldEnvelopeBuilderError> {
    let prior_digest = prior.envelope_digest()?;
    let next_digest = next.envelope_digest()?;
    let prior_ids = prior.world_ids();
    let next_ids = next.world_ids();
    let eliminated_worlds: BTreeSet<String> = prior_ids.difference(&next_ids).cloned().collect();
    let added_worlds: BTreeSet<String> = next_ids.difference(&prior_ids).cloned().collect();

    let prior_protected: BTreeSet<String> = prior
        .alternatives
        .iter()
        .chain(prior.adversarial_residuals.iter())
        .filter(|w| w.protected)
        .map(|w| w.world_id.clone())
        .collect();
    let next_protected: BTreeSet<String> = next
        .alternatives
        .iter()
        .chain(next.adversarial_residuals.iter())
        .filter(|w| w.protected)
        .map(|w| w.world_id.clone())
        .collect();
    let removed_protected_worlds: BTreeSet<String> = prior_protected
        .difference(&next_protected)
        .cloned()
        .collect();

    let kind = if prior_digest == next_digest {
        WorldEnvelopeTransitionKind::Unchanged
    } else if !eliminated_worlds.is_empty() && added_worlds.is_empty() {
        WorldEnvelopeTransitionKind::Shrink
    } else if !eliminated_worlds.is_empty() && !added_worlds.is_empty() {
        WorldEnvelopeTransitionKind::Split
    } else if eliminated_worlds.is_empty() && !added_worlds.is_empty() {
        WorldEnvelopeTransitionKind::Expand
    } else {
        // Same world IDs, updated core/evidence/invariants.
        WorldEnvelopeTransitionKind::Split
    };

    let mut enc = CanonicalEncoder::new();
    enc.text(WORLD_TRANSITION_WITNESS_DOMAIN);
    enc.digest(prior_digest);
    enc.digest(next_digest);
    enc.text(kind.as_str());
    enc.u64(eliminated_worlds.len() as u64);
    for id in &eliminated_worlds {
        enc.text(id);
    }
    enc.u64(added_worlds.len() as u64);
    for id in &added_worlds {
        enc.text(id);
    }
    enc.u64(removed_protected_worlds.len() as u64);
    for id in &removed_protected_worlds {
        enc.text(id);
    }
    let transition_digest = ContentDigest::sha256(&enc.finish());

    Ok(WorldEnvelopeTransitionWitness {
        prior_digest,
        next_digest,
        kind,
        eliminated_worlds,
        added_worlds,
        removed_protected_worlds,
        transition_digest,
    })
}

/// Fail-closed plan/affordance revalidation against the exact current [`WorldEnvelope`].
///
/// Refuses when:
/// - `expected_envelope_digest != current.envelope_digest()`, or
/// - `affordance.validate_against(current)` fails, or
/// - `affordance.class == AffordanceClass::Robust` while any `unsafe_worlds` intersect retained worlds, or
/// - `affordance` has an `unsafe_worlds` entry that is still retained without an explicit
///   `Conditional` branch predicate (or `Probe`/`Wait`/`Blocked`/`Unavailable` classification).
pub fn revalidate_affordance_against_envelope(
    expected_envelope_digest: ContentDigest,
    current: &WorldEnvelope,
    affordance: &ActionAffordance,
) -> Result<(), WorldEnvelopeBuilderError> {
    let current_digest = current.envelope_digest()?;
    if expected_envelope_digest != current_digest {
        return Err(WorldEnvelopeBuilderError::EnvelopeDigestStale {
            expected: expected_envelope_digest,
            current: current_digest,
        });
    }
    // Robust actions with an explicitly unsafe retained world fail the general
    // evidence check too. Preserve the specific refusal after verifying the digest.
    let retained = current.world_ids();
    let active_unsafe: BTreeSet<String> = affordance
        .unsafe_worlds
        .intersection(&retained)
        .cloned()
        .collect();
    if !active_unsafe.is_empty() && affordance.class == AffordanceClass::Robust {
        return Err(WorldEnvelopeBuilderError::ActionUnsafeInRetainedWorlds {
            affordance_id: affordance.affordance_id.clone(),
            unsafe_retained_worlds: active_unsafe,
        });
    }
    affordance.validate_against(current)?;
    Ok(())
}

/// Durable format helper (`FSS-109`, `FSSWENV1` v1) for persisting a verified [`WorldEnvelope`]
/// and its [`WorldEnvelopeSelectionWitness`].
fn durable_world_envelope_format() -> DurableFormat {
    DurableFormat::canonical(
        &WORLD_ENVELOPE_WIRE_MAGIC,
        WORLD_ENVELOPE_WIRE_VERSION,
        MAX_WORLD_ENVELOPE_WIRE_BYTES,
    )
}

fn decode_string_set(
    decoder: &mut CanonicalDecoder<'_>,
) -> Result<BTreeSet<String>, ContractError> {
    let count = decoder.u64()? as usize;
    let mut out = BTreeSet::new();
    for _ in 0..count {
        out.insert(decoder.text()?.to_owned());
    }
    Ok(out)
}

fn encode_string_set(set: &BTreeSet<String>, encoder: &mut CanonicalEncoder) {
    encoder.u64(set.len() as u64);
    for item in set {
        encoder.text(item);
    }
}

fn decode_possible_world(
    decoder: &mut CanonicalDecoder<'_>,
) -> Result<PossibleWorld, ContractError> {
    let world_id = decoder.text()?.to_owned();
    let description = decoder.text()?.to_owned();
    let claim_ids = decode_string_set(decoder)?;
    let ev_count = decoder.u64()? as usize;
    let mut evidence = Vec::with_capacity(ev_count.min(256));
    for _ in 0..ev_count {
        evidence.push(decoder.digest()?);
    }
    let consequence_severity = decoder.u8()?;
    let protected = decoder.bool()?;
    Ok(PossibleWorld {
        world_id,
        description,
        claim_ids,
        evidence,
        consequence_severity,
        protected,
    })
}

/// Encodes a validated [`WorldEnvelope`] and its [`WorldEnvelopeSelectionWitness`] into a
/// checksummed `FSS-109` durable wire envelope (`FSSWENV1` v1).
pub fn encode_world_envelope_wire(
    envelope: &WorldEnvelope,
    witness: &WorldEnvelopeSelectionWitness,
) -> Result<Vec<u8>, WorldEnvelopeBuilderError> {
    let expected_digest = envelope.envelope_digest()?;
    if witness.envelope_digest != expected_digest {
        return Err(WorldEnvelopeBuilderError::EnvelopeDigestStale {
            expected: witness.envelope_digest,
            current: expected_digest,
        });
    }
    let mut enc = CanonicalEncoder::new();
    enc.text(&envelope.envelope_id);
    enc.text(&envelope.objective_id);
    envelope.anchor.encode_canonical(&mut enc);
    encode_string_set(&envelope.nominal_claim_ids, &mut enc);
    encode_string_set(&envelope.certified_core_claim_ids, &mut enc);
    enc.u64(envelope.alternatives.len() as u64);
    for w in &envelope.alternatives {
        w.encode_canonical(&mut enc);
    }
    enc.u64(envelope.adversarial_residuals.len() as u64);
    for w in &envelope.adversarial_residuals {
        w.encode_canonical(&mut enc);
    }
    encode_string_set(&envelope.common_invariants, &mut enc);
    encode_string_set(&envelope.coverage_boundary_handles, &mut enc);
    enc.u64(witness.candidate_world_count as u64);
    enc.u64(witness.retained_world_count as u64);
    enc.u64(witness.dominated_world_count as u64);
    enc.u64(witness.protected_residual_count as u64);
    enc.text(&witness.stop_reason);
    enc.digest(witness.envelope_digest);
    enc.digest(witness.witness_digest);
    Ok(durable_world_envelope_format().encode(&enc.finish())?)
}

/// Decodes and re-validates a [`WorldEnvelope`] and [`WorldEnvelopeSelectionWitness`] from
/// `FSSWENV1` v1 bytes, failing closed on corruption, trailing bytes, or tampered digests.
pub fn decode_world_envelope_wire(
    bytes: &[u8],
) -> Result<(WorldEnvelope, WorldEnvelopeSelectionWitness), WorldEnvelopeBuilderError> {
    let frame = durable_world_envelope_format().decode(bytes)?;
    let mut dec = CanonicalDecoder::new(frame.payload());
    let envelope_id = dec.text()?.to_owned();
    let objective_id = dec.text()?.to_owned();
    let anchor = LedgerAnchor::decode_canonical(&mut dec)?;
    let nominal_claim_ids = decode_string_set(&mut dec)?;
    let certified_core_claim_ids = decode_string_set(&mut dec)?;
    let alt_count = dec.u64()? as usize;
    let mut alternatives = Vec::with_capacity(alt_count.min(MAX_MATERIAL_ALTERNATIVES));
    for _ in 0..alt_count {
        alternatives.push(decode_possible_world(&mut dec)?);
    }
    let res_count = dec.u64()? as usize;
    let mut adversarial_residuals = Vec::with_capacity(res_count.min(MAX_PROTECTED_RESIDUALS));
    for _ in 0..res_count {
        adversarial_residuals.push(decode_possible_world(&mut dec)?);
    }
    let common_invariants = decode_string_set(&mut dec)?;
    let coverage_boundary_handles = decode_string_set(&mut dec)?;
    let candidate_world_count = dec.u64()? as usize;
    let retained_world_count = dec.u64()? as usize;
    let dominated_world_count = dec.u64()? as usize;
    let protected_residual_count = dec.u64()? as usize;
    let stop_reason = dec.text()?.to_owned();
    let envelope_digest = dec.digest()?;
    let witness_digest = dec.digest()?;
    dec.ensure_finished()?;

    let envelope = WorldEnvelope {
        envelope_id,
        objective_id,
        anchor,
        nominal_claim_ids,
        certified_core_claim_ids,
        alternatives,
        adversarial_residuals,
        common_invariants,
        coverage_boundary_handles,
    };
    let recomputed = envelope.envelope_digest()?;
    if recomputed != envelope_digest {
        return Err(WorldEnvelopeBuilderError::EnvelopeDigestStale {
            expected: envelope_digest,
            current: recomputed,
        });
    }
    let mut wit_enc = CanonicalEncoder::new();
    wit_enc.text(WORLD_SELECTION_WITNESS_DOMAIN);
    wit_enc.u64(candidate_world_count as u64);
    wit_enc.u64(retained_world_count as u64);
    wit_enc.u64(dominated_world_count as u64);
    wit_enc.u64(protected_residual_count as u64);
    wit_enc.text(&stop_reason);
    wit_enc.digest(envelope_digest);
    let recomputed_wit = ContentDigest::sha256(&wit_enc.finish());
    if recomputed_wit != witness_digest {
        return Err(WorldEnvelopeBuilderError::Durable(
            "selection witness digest mismatch".to_owned(),
        ));
    }

    let witness = WorldEnvelopeSelectionWitness {
        candidate_world_count,
        retained_world_count,
        dominated_world_count,
        protected_residual_count,
        stop_reason,
        envelope_digest,
        witness_digest,
    };
    Ok((envelope, witness))
}
