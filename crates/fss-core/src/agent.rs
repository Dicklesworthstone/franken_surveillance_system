#![forbid(unsafe_code)]
//! Agent-facing situation, possible-world, affordance, and handoff contracts.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::{
    BudgetVector, CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder,
    Completeness, ContentDigest, ContractError, Generation, HandoffId, HypothesisDisposition,
    KnowledgeState, LedgerAnchor, MissionId, ObligationId, PrincipalId, PrivacyGeneration,
    ProvenanceClass, SessionId, TimestampNs,
};

/// Exact semantic universe used to interpret an agent request or response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContractBasis {
    /// Semantic protocol version.
    pub semantic_protocol: String,
    /// Digest of the JSON Schema catalog.
    pub schema_catalog_digest: ContentDigest,
    /// Ontology generation.
    pub ontology_generation_id: String,
    /// Public operation registry digest.
    pub operation_registry_digest: ContentDigest,
    /// View registry digest.
    pub view_registry_digest: ContentDigest,
    /// Capability registry digest.
    pub capability_registry_digest: ContentDigest,
    /// Error registry digest.
    pub error_registry_digest: ContentDigest,
    /// Cost registry digest.
    pub cost_registry_digest: ContentDigest,
    /// Producer release identity.
    pub producer_release_id: String,
    /// Accepted dated nightly identity.
    pub accepted_nightly: Option<String>,
}

/// Exact registry bytes and release identities used to build a contract basis.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContractBasisRegistryBytes<'a> {
    /// Exact raw schema catalog bytes.
    pub schema_catalog: &'a [u8],
    /// Exact raw operation registry bytes.
    pub operations: &'a [u8],
    /// Exact raw view registry bytes.
    pub views: &'a [u8],
    /// Exact raw capability registry bytes.
    pub capabilities: &'a [u8],
    /// Exact raw error registry bytes.
    pub errors: &'a [u8],
    /// Exact raw cost registry bytes.
    pub costs: &'a [u8],
    /// Producer release identity.
    pub producer_release_id: &'a str,
    /// Accepted dated nightly identity.
    pub accepted_nightly: Option<&'a str>,
}

impl<'a> ContractBasisRegistryBytes<'a> {
    /// Builds a parameter struct with no accepted nightly specified.
    #[must_use]
    pub const fn new(
        schema_catalog: &'a [u8],
        operations: &'a [u8],
        views: &'a [u8],
        capabilities: &'a [u8],
        errors: &'a [u8],
        costs: &'a [u8],
        producer_release_id: &'a str,
    ) -> Self {
        Self {
            schema_catalog,
            operations,
            views,
            capabilities,
            errors,
            costs,
            producer_release_id,
            accepted_nightly: None,
        }
    }

    /// Sets the accepted nightly identifier.
    #[must_use]
    pub const fn with_accepted_nightly(mut self, accepted_nightly: &'a str) -> Self {
        self.accepted_nightly = Some(accepted_nightly);
        self
    }

    /// Validates that required identity invariants are satisfied.
    pub fn validate(&self) -> Result<(), ContractError> {
        if !crate::contract_basis::is_valid_basis_identifier(self.producer_release_id) {
            return Err(ContractError::InvalidIdentifier);
        }
        if let Some(nightly) = self.accepted_nightly
            && !crate::contract_basis::valid_accepted_nightly(nightly)
        {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(())
    }
}

impl ContractBasis {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-AGENT-CONTRACT-BASIS-001`).
    pub const SCHEMA: &'static str = "fss.agent_contract_basis.v1";

    /// A contract basis pins semantic compatibility only and never grants effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Builds a deterministic reference basis from exact registry bytes.
    #[must_use]
    pub fn from_registry_bytes(spec: ContractBasisRegistryBytes<'_>) -> Self {
        Self {
            semantic_protocol: "fss/1".to_owned(),
            schema_catalog_digest: ContentDigest::sha256(spec.schema_catalog),
            ontology_generation_id: "ontology:reference:v1".to_owned(),
            operation_registry_digest: ContentDigest::sha256(spec.operations),
            view_registry_digest: ContentDigest::sha256(spec.views),
            capability_registry_digest: ContentDigest::sha256(spec.capabilities),
            error_registry_digest: ContentDigest::sha256(spec.errors),
            cost_registry_digest: ContentDigest::sha256(spec.costs),
            producer_release_id: spec.producer_release_id.to_owned(),
            accepted_nightly: spec.accepted_nightly.map(ToOwned::to_owned),
        }
    }

    /// Validates that required identity invariants are satisfied.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.semantic_protocol != crate::contract_basis::CANONICAL_SEMANTIC_PROTOCOL
            || !crate::contract_basis::valid_basis_identifier(&self.producer_release_id)
            || !crate::contract_basis::valid_basis_identifier(&self.ontology_generation_id)
            || self
                .accepted_nightly
                .as_deref()
                .is_some_and(|nightly| !crate::contract_basis::valid_accepted_nightly(nightly))
        {
            return Err(ContractError::InvalidIdentifier);
        }
        for digest in [
            self.schema_catalog_digest,
            self.operation_registry_digest,
            self.view_registry_digest,
            self.capability_registry_digest,
            self.error_registry_digest,
            self.cost_registry_digest,
        ] {
            crate::contract_basis::validate_registry_digest(digest)?;
        }
        Ok(())
    }

    /// Returns the canonical basis digest.
    #[must_use]
    pub fn basis_digest(&self) -> ContentDigest {
        self.canonical_digest(Self::SCHEMA)
    }
}

impl CanonicalEncode for ContractBasis {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        for digest in [
            self.schema_catalog_digest,
            self.operation_registry_digest,
            self.view_registry_digest,
            self.capability_registry_digest,
            self.error_registry_digest,
            self.cost_registry_digest,
        ] {
            if digest.is_laboratory() {
                encoder.fail(ContractError::InvalidDigest);
                return;
            }
        }
        encoder.text(&self.semantic_protocol);
        encoder.digest(self.schema_catalog_digest);
        encoder.text(&self.ontology_generation_id);
        encoder.digest(self.operation_registry_digest);
        encoder.digest(self.view_registry_digest);
        encoder.digest(self.capability_registry_digest);
        encoder.digest(self.error_registry_digest);
        encoder.digest(self.cost_registry_digest);
        encoder.text(&self.producer_release_id);
        match &self.accepted_nightly {
            Some(value) => {
                encoder.bool(true);
                encoder.text(value);
            }
            None => encoder.bool(false),
        }
    }
}

/// Marker printed and hashed in place of a withheld `redacted` statement.
///
/// A redacted cell never exposes its statement through `Debug` or through its canonical
/// encoding, so neither diagnostics nor digests can serve as a dictionary oracle for the
/// withheld proposition.
pub const REDACTED_STATEMENT_MARKER: &str = "<redacted:statement-withheld>";

/// Marker indicating that a proposition or its evidence originates from a quarantined laboratory expansion (H4).
///
/// Propositions carrying this marker may NEVER claim the `Known` knowledge state or serve as an
/// irreversible-effect premise (DEP-CLASS-F4, INV-022).
pub const LABORATORY_PROVENANCE_MARKER: &str = "<provenance:laboratory-quarantine>";

/// Which projection withholds a `redacted` proposition (KSTATE-007).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RedactionReason {
    /// Withheld by the current privacy projection.
    PrivacyProjection,
    /// Withheld by the current capability projection.
    CapabilityProjection,
}

impl RedactionReason {
    /// Returns the stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrivacyProjection => "privacy_projection",
            Self::CapabilityProjection => "capability_projection",
        }
    }

    /// Parses a redaction reason from its stable schema spelling.
    pub fn from_name(name: &str) -> Result<Self, ContractError> {
        match name {
            "privacy_projection" => Ok(Self::PrivacyProjection),
            "capability_projection" => Ok(Self::CapabilityProjection),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Explicit typed marker naming the projection that withholds a `redacted` proposition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RedactionMarker {
    /// Projection that withholds the proposition or its evidence.
    pub reason: RedactionReason,
    /// Exact privacy projection generation that applied the redaction.
    pub privacy_generation: PrivacyGeneration,
}

impl CanonicalEncode for RedactionMarker {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.reason.as_str());
        encoder.text(self.privacy_generation.as_str());
    }
}

impl CanonicalDecode for RedactionMarker {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let reason = RedactionReason::from_name(decoder.text()?)?;
        let privacy_generation = PrivacyGeneration::parse(decoder.text()?.to_owned())?;
        Ok(Self {
            reason,
            privacy_generation,
        })
    }
}

/// Older anchor or generation at which a `stale` proposition was last valid (KSTATE-005).
///
/// Each variant names both the older point and the current point it is older than, so a
/// stale basis can never describe the current anchor or generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StaleBasis {
    /// The proposition was valid only at an older ledger anchor.
    OlderAnchor {
        /// Anchor at which the proposition was last valid.
        valid_at: Box<LedgerAnchor>,
        /// Current anchor the proposition has not been revalidated against.
        current: Box<LedgerAnchor>,
    },
    /// The proposition was valid only at an older generation.
    OlderGeneration {
        /// Generation at which the proposition was last valid.
        valid_at: Generation,
        /// Current generation the proposition has not been revalidated against.
        current: Generation,
    },
}

impl StaleBasis {
    /// Refuses a basis that is not strictly older than the current anchor or generation.
    ///
    /// Anchors from different site lineages are not comparable and are refused.
    pub fn validate(&self) -> Result<(), ContractError> {
        let strictly_older = match self {
            Self::OlderAnchor { valid_at, current } => {
                valid_at.site_lineage == current.site_lineage
                    && (valid_at.ledger_epoch, valid_at.commit_sequence)
                        < (current.ledger_epoch, current.commit_sequence)
            }
            Self::OlderGeneration { valid_at, current } => valid_at < current,
        };
        if strictly_older {
            Ok(())
        } else {
            Err(ContractError::StaleBasisNotOlder)
        }
    }
}

impl CanonicalEncode for StaleBasis {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self {
            Self::OlderAnchor { valid_at, current } => {
                encoder.u8(1);
                valid_at.encode_canonical(encoder);
                current.encode_canonical(encoder);
            }
            Self::OlderGeneration { valid_at, current } => {
                encoder.u8(2);
                encoder.u64(valid_at.0);
                encoder.u64(current.0);
            }
        }
    }
}

impl CanonicalDecode for StaleBasis {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let basis = match decoder.u8()? {
            1 => {
                let valid_at = Box::new(LedgerAnchor::decode_canonical(decoder)?);
                let current = Box::new(LedgerAnchor::decode_canonical(decoder)?);
                Self::OlderAnchor { valid_at, current }
            }
            2 => {
                let valid_at = Generation(decoder.u64()?);
                let current = Generation(decoder.u64()?);
                Self::OlderGeneration { valid_at, current }
            }
            tag => return Err(ContractError::UnknownEntryTag(tag)),
        };
        basis.validate()?;
        Ok(basis)
    }
}

/// One outcome branch kept open while a consequential external outcome is unresolved.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ReconciliationBranch {
    /// The consequential external outcome occurred.
    Occurred,
    /// The consequential external outcome did not occur.
    NotOccurred,
    /// The consequential external outcome occurred only in part.
    PartiallyOccurred,
}

impl ReconciliationBranch {
    /// Returns the stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Occurred => "occurred",
            Self::NotOccurred => "not_occurred",
            Self::PartiallyOccurred => "partially_occurred",
        }
    }

    /// Parses a reconciliation branch from its stable schema spelling.
    pub fn from_name(name: &str) -> Result<Self, ContractError> {
        match name {
            "occurred" => Ok(Self::Occurred),
            "not_occurred" => Ok(Self::NotOccurred),
            "partially_occurred" => Ok(Self::PartiallyOccurred),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Typed reconciliation basis for an `indeterminate` proposition (KSTATE-008).
///
/// Names the attempt or revision whose consequential external outcome is unresolved and the
/// branches that planning must keep open until that outcome is proved or safely negated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconciliationBasis {
    /// Root of the attempt receipt or event revision whose outcome is unresolved.
    pub unresolved_outcome_root: ContentDigest,
    /// Reconciliation branches kept open until the outcome is proved or safely negated.
    pub branches: BTreeSet<ReconciliationBranch>,
}

impl ReconciliationBasis {
    /// Keeps both the occurred and the not-occurred branch open for `unresolved_outcome_root`.
    #[must_use]
    pub fn occurred_or_not(unresolved_outcome_root: ContentDigest) -> Self {
        Self {
            unresolved_outcome_root,
            branches: BTreeSet::from([
                ReconciliationBranch::Occurred,
                ReconciliationBranch::NotOccurred,
            ]),
        }
    }

    /// Refuses a basis that dropped the occurred or the not-occurred branch.
    ///
    /// An outcome that is neither proved nor safely negated keeps both branches open.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.branches.contains(&ReconciliationBranch::Occurred)
            && self.branches.contains(&ReconciliationBranch::NotOccurred)
        {
            Ok(())
        } else {
            Err(ContractError::ReconciliationBranchesIncomplete)
        }
    }
}

impl CanonicalEncode for ReconciliationBasis {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.digest(self.unresolved_outcome_root);
        encoder.u64(self.branches.len() as u64);
        for branch in &self.branches {
            encoder.text(branch.as_str());
        }
    }
}

impl CanonicalDecode for ReconciliationBasis {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let unresolved_outcome_root = decoder.digest()?;
        let raw_count = decoder.u64()?;
        let count = usize::try_from(raw_count).map_err(|_| ContractError::CountBoundExceeded)?;
        if !(2..=3).contains(&count) {
            return Err(ContractError::ReconciliationBranchesIncomplete);
        }
        let mut branches = BTreeSet::new();
        let mut prev: Option<ReconciliationBranch> = None;
        for _ in 0..count {
            let branch = ReconciliationBranch::from_name(decoder.text()?)?;
            if prev.is_some_and(|p| p >= branch) {
                return Err(ContractError::NonCanonicalOrdering);
            }
            prev = Some(branch);
            branches.insert(branch);
        }
        let basis = Self {
            unresolved_outcome_root,
            branches,
        };
        basis.validate()?;
        Ok(basis)
    }
}

/// Typed reason an `unknown` proposition (KSTATE-003) is unknown.
///
/// Optional on an `unknown` cell; when present it names why the authorized evidence acquired so
/// far does not establish the proposition, so the reason is a typed field and never free text
/// appended to the statement.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum UnknownReason {
    /// The source capsule declares a continuity gap before it (`gap_before`), so custody of the
    /// preceding interval is unbroken for nothing and the proposition is not established.
    ContinuityGapBeforeCapsule,
    /// A stale trigger applies (stale completeness, a stale contradiction, or an anchor older than
    /// its synopsis), but no strictly newer current anchor was observed to name as the `current`
    /// side of a stale basis. The proposition is not established, and no basis is made up.
    StaleWithoutObservedBasis,
    /// The fact is withheld (its statement is exactly the withheld-cell marker), but the caller
    /// supplied no privacy projection and generation to name. It is not established here, and no
    /// redaction marker is made up.
    RedactionContextNotSupplied,
}

impl UnknownReason {
    /// Stable wire code for this reason.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::ContinuityGapBeforeCapsule => 1,
            Self::StaleWithoutObservedBasis => 2,
            Self::RedactionContextNotSupplied => 3,
        }
    }

    /// Stable snake_case name for this reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContinuityGapBeforeCapsule => "continuity_gap_before_capsule",
            Self::StaleWithoutObservedBasis => "stale_without_observed_basis",
            Self::RedactionContextNotSupplied => "redaction_context_not_supplied",
        }
    }

    /// Parses an unknown reason from its stable wire code.
    pub fn from_code(code: u8) -> Result<Self, ContractError> {
        match code {
            1 => Ok(Self::ContinuityGapBeforeCapsule),
            2 => Ok(Self::StaleWithoutObservedBasis),
            3 => Ok(Self::RedactionContextNotSupplied),
            other => Err(ContractError::UnknownEntryTag(other)),
        }
    }

    /// Parses an unknown reason from its stable schema spelling.
    pub fn from_name(name: &str) -> Result<Self, ContractError> {
        match name {
            "continuity_gap_before_capsule" => Ok(Self::ContinuityGapBeforeCapsule),
            "stale_without_observed_basis" => Ok(Self::StaleWithoutObservedBasis),
            "redaction_context_not_supplied" => Ok(Self::RedactionContextNotSupplied),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Typed state-specific basis that a knowledge cell must carry when its state names one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KnowledgeStateBasis {
    /// Redaction marker required by `redacted` (KSTATE-007).
    Redaction(RedactionMarker),
    /// Older anchor or generation required by `stale` (KSTATE-005).
    Stale(StaleBasis),
    /// Reconciliation basis and branches required by `indeterminate` (KSTATE-008).
    Reconciliation(ReconciliationBasis),
    /// Optional typed reason carried by `unknown` (KSTATE-003).
    Unknown(UnknownReason),
}

impl KnowledgeStateBasis {
    /// Returns the only knowledge state this basis may accompany.
    #[must_use]
    pub const fn knowledge_state(&self) -> KnowledgeState {
        match self {
            Self::Redaction(_) => KnowledgeState::Redacted,
            Self::Stale(_) => KnowledgeState::Stale,
            Self::Reconciliation(_) => KnowledgeState::Indeterminate,
            Self::Unknown(_) => KnowledgeState::Unknown,
        }
    }

    /// Validates the basis payload itself.
    pub fn validate(&self) -> Result<(), ContractError> {
        match self {
            Self::Redaction(_) | Self::Unknown(_) => Ok(()),
            Self::Stale(basis) => basis.validate(),
            Self::Reconciliation(basis) => basis.validate(),
        }
    }
}

impl CanonicalEncode for KnowledgeStateBasis {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self {
            Self::Redaction(marker) => {
                encoder.u8(1);
                marker.encode_canonical(encoder);
            }
            Self::Stale(basis) => {
                encoder.u8(2);
                basis.encode_canonical(encoder);
            }
            Self::Reconciliation(basis) => {
                encoder.u8(3);
                basis.encode_canonical(encoder);
            }
            Self::Unknown(reason) => {
                encoder.u8(4);
                encoder.u8(reason.code());
            }
        }
    }
}

impl CanonicalDecode for KnowledgeStateBasis {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let basis = match decoder.u8()? {
            1 => Self::Redaction(RedactionMarker::decode_canonical(decoder)?),
            2 => Self::Stale(StaleBasis::decode_canonical(decoder)?),
            3 => Self::Reconciliation(ReconciliationBasis::decode_canonical(decoder)?),
            4 => Self::Unknown(UnknownReason::from_code(decoder.u8()?)?),
            tag => return Err(ContractError::UnknownEntryTag(tag)),
        };
        basis.validate()?;
        Ok(basis)
    }
}

/// Returns the typed refusal for a state whose registry meaning requires a basis.
const fn required_basis_error(state: KnowledgeState) -> Option<ContractError> {
    match state {
        KnowledgeState::Redacted => Some(ContractError::RedactionMarkerRequired),
        KnowledgeState::Stale => Some(ContractError::StaleBasisRequired),
        KnowledgeState::Indeterminate => Some(ContractError::ReconciliationBasisRequired),
        KnowledgeState::Known
        | KnowledgeState::Estimated
        | KnowledgeState::Unknown
        | KnowledgeState::Conflicted
        | KnowledgeState::NotObservable
        | KnowledgeState::NotApplicable => None,
    }
}

/// Returns whether a knowledge state's registry meaning asserts present support for the
/// proposition, so an evidence-bearing provenance class must name that support.
///
/// `known` (KSTATE-001, "established ... by admissible evidence"), `estimated` (KSTATE-002,
/// "supported by a declared derivation or model"), and `conflicted` (KSTATE-004, "material
/// admissible evidence supports incompatible propositions") each name present evidence. Every
/// other state reports that support is absent, withheld, outdated, unresolved, or meaningless.
const fn asserts_present_support(state: KnowledgeState) -> bool {
    match state {
        KnowledgeState::Known | KnowledgeState::Estimated | KnowledgeState::Conflicted => true,
        KnowledgeState::Unknown
        | KnowledgeState::Stale
        | KnowledgeState::NotObservable
        | KnowledgeState::Redacted
        | KnowledgeState::Indeterminate
        | KnowledgeState::NotApplicable => false,
    }
}

/// Parameters for constructing a validated [`KnowledgeCell`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnowledgeCellParams {
    /// Stable proposition identity.
    pub claim_id: String,
    /// Compact human-readable statement.
    pub statement: String,
    /// Epistemic state.
    pub knowledge_state: KnowledgeState,
    /// Provenance class.
    pub provenance: ProvenanceClass,
    /// Hypothesis disposition, when applicable.
    pub hypothesis: Option<HypothesisDisposition>,
    /// Evidence roots supporting the proposition.
    pub evidence: Vec<ContentDigest>,
    /// Contradicting evidence roots.
    pub contradictions: Vec<ContentDigest>,
    /// Validity end, when bounded.
    pub valid_until: Option<TimestampNs>,
    /// Typed basis required by states whose registry meaning names one; `None` otherwise.
    pub state_basis: Option<KnowledgeStateBasis>,
}

/// Epistemic origin of one evidence digest, recorded with the reference that cites it (fss-gefi6).
///
/// The origin is the class of the process that PRODUCED the digest, sourced from the producing
/// artifact — never self-declared by a consumer. `Laboratory` marks digests produced inside a
/// sealed laboratory expansion, artifact, intermediate, or oracle (H4); such digests are refused
/// as irreversible-effect premises however they are re-parsed or rebuilt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum EvidenceOrigin {
    /// Produced under a registered provenance class.
    Produced(ProvenanceClass),
    /// Produced inside a sealed laboratory boundary (H4); never authorizes an effect.
    Laboratory,
}

impl EvidenceOrigin {
    /// Returns whether evidence with this origin may support an irreversible-effect premise.
    ///
    /// Predicted, Remembered, and VendorClaimed origins never authorize (PROV-003/004/006 and
    /// the mayLaunderEvidenceInto table). Laboratory origins never authorize (H4). Derived
    /// origins stay admissible on a cell whose own provenance authorizes: model outputs are
    /// instrumentation for observed operations (the deir9 receipt pattern), pending the
    /// producer-side origin registry stage of fss-gefi6.
    #[must_use]
    pub const fn authorizes_effect_premise(self) -> bool {
        match self {
            Self::Produced(class) => !matches!(
                class,
                ProvenanceClass::Predicted
                    | ProvenanceClass::Remembered
                    | ProvenanceClass::VendorClaimed
            ),
            Self::Laboratory => false,
        }
    }

    /// Returns the produced provenance class, when this origin is not laboratory.
    #[must_use]
    pub const fn produced_class(self) -> Option<ProvenanceClass> {
        match self {
            Self::Produced(class) => Some(class),
            Self::Laboratory => None,
        }
    }

    /// Encodes this origin into its canonical byte tag.
    #[must_use]
    pub const fn to_code(self) -> u8 {
        match self {
            Self::Produced(class) => class.to_code(),
            Self::Laboratory => 0,
        }
    }

    /// Decodes an origin from its canonical byte tag.
    pub fn from_code(code: u8) -> Result<Self, ContractError> {
        if code == 0 {
            return Ok(Self::Laboratory);
        }
        ProvenanceClass::from_code(code).map(Self::Produced)
    }
}

impl CanonicalEncode for EvidenceOrigin {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(self.to_code());
    }
}

/// One typed evidence reference: the digest plus the epistemic origin that produced it (fss-gefi6).
///
/// The origin travels WITH the digest, so a lone relabelled cell — a digest produced under one
/// class cited as support by a cell claiming another — is detectable at the reference itself,
/// and the registered mayLaunderEvidenceInto pairs are enforced wherever the producing cell is
/// known.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct EvidenceReference {
    /// Evidence digest.
    pub digest: ContentDigest,
    /// Origin that produced the digest.
    pub origin: EvidenceOrigin,
}

impl EvidenceReference {
    /// Builds a reference for a digest produced under `origin`.
    #[must_use]
    pub const fn new(digest: ContentDigest, origin: EvidenceOrigin) -> Self {
        Self { digest, origin }
    }

    /// Builds a reference produced under the registered provenance class `class`.
    #[must_use]
    pub const fn produced(digest: ContentDigest, class: ProvenanceClass) -> Self {
        Self {
            digest,
            origin: EvidenceOrigin::Produced(class),
        }
    }

    /// Builds a reference for a digest produced inside a sealed laboratory boundary (H4).
    #[must_use]
    pub const fn laboratory(digest: ContentDigest) -> Self {
        Self {
            digest,
            origin: EvidenceOrigin::Laboratory,
        }
    }
}

impl CanonicalEncode for EvidenceReference {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.digest(self.digest);
        encoder.u8(self.origin.to_code());
    }
}

impl CanonicalDecode for EvidenceReference {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let digest = decoder.digest()?;
        let origin = EvidenceOrigin::from_code(decoder.u8()?)?;
        Ok(Self { digest, origin })
    }
}

/// One proposition with orthogonal epistemic, provenance, and hypothesis states.
///
/// `Debug` is implemented by hand so that a `redacted` cell never prints its statement.
///
/// All fields are private; callers construct cells via [`KnowledgeCell::new`] and inspect them
/// via accessor methods. Direct field reassignment after construction is prevented:
///
/// ```compile_fail,E0616
/// use fss_core::{KnowledgeCell, KnowledgeCellParams, KnowledgeState, ProvenanceClass};
///
/// let mut cell = KnowledgeCell::new(KnowledgeCellParams {
///     claim_id: "claim:test:private".to_string(),
///     statement: "Testing private fields".to_string(),
///     knowledge_state: KnowledgeState::Estimated,
///     provenance: ProvenanceClass::Derived,
///     hypothesis: None,
///     evidence: vec![],
///     contradictions: vec![],
///     valid_until: None,
///     state_basis: None,
/// }).unwrap();
/// cell.provenance = ProvenanceClass::Observed;
/// ```
#[derive(Clone, Eq, PartialEq)]
pub struct KnowledgeCell {
    /// Stable proposition identity.
    claim_id: String,
    /// Compact human-readable statement.
    statement: String,
    /// Epistemic state.
    knowledge_state: KnowledgeState,
    /// Provenance class.
    provenance: ProvenanceClass,
    /// Hypothesis disposition, when applicable.
    hypothesis: Option<HypothesisDisposition>,
    /// Typed evidence references supporting the proposition (fss-gefi6).
    evidence: Vec<EvidenceReference>,
    /// Contradicting evidence roots.
    contradictions: Vec<ContentDigest>,
    /// Validity end, when bounded.
    valid_until: Option<TimestampNs>,
    /// Typed basis required by states whose registry meaning names one; `None` otherwise.
    state_basis: Option<KnowledgeStateBasis>,
}

impl KnowledgeCell {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-AGENT-CELL-001`).
    pub const SCHEMA: &'static str = "fss.agent_knowledge_cell.v1";

    /// Constructs a new [`KnowledgeCell`] after validating all invariants.
    pub fn new(params: KnowledgeCellParams) -> Result<Self, ContractError> {
        let cell = Self {
            claim_id: params.claim_id,
            statement: params.statement,
            knowledge_state: params.knowledge_state,
            provenance: params.provenance,
            hypothesis: params.hypothesis,
            evidence: params
                .evidence
                .into_iter()
                .map(|digest| EvidenceReference::produced(digest, params.provenance))
                .collect(),
            contradictions: params.contradictions,
            valid_until: params.valid_until,
            state_basis: params.state_basis,
        };
        cell.validate()?;
        Ok(cell)
    }

    /// Re-stamps every evidence reference's origin and re-validates the cell (fss-gefi6).
    ///
    /// Producers that know better than the default stamp — a sealed laboratory expansion (H4) or
    /// a producing artifact whose class differs from the citing cell — record origins here. The
    /// slice is position-aligned with the cell's evidence order; a length mismatch is refused.
    pub fn with_evidence_origins(
        mut self,
        origins: &[EvidenceOrigin],
    ) -> Result<Self, ContractError> {
        if origins.len() != self.evidence.len() {
            return Err(ContractError::InvalidIdentifier);
        }
        for (reference, origin) in self.evidence.iter_mut().zip(origins) {
            reference.origin = *origin;
        }
        self.validate()?;
        Ok(self)
    }

    /// Constructs an unvalidated [`KnowledgeCell`] for crate-internal unit tests only.
    ///
    /// No production path may build a cell without [`Self::validate`]: a cell that fails
    /// validation is refused with its typed error at every construction boundary.
    #[cfg(test)]
    pub(crate) fn new_unvalidated(params: KnowledgeCellParams) -> Self {
        Self {
            claim_id: params.claim_id,
            statement: params.statement,
            knowledge_state: params.knowledge_state,
            provenance: params.provenance,
            hypothesis: params.hypothesis,
            evidence: params
                .evidence
                .into_iter()
                .map(|digest| EvidenceReference::produced(digest, params.provenance))
                .collect(),
            contradictions: params.contradictions,
            valid_until: params.valid_until,
            state_basis: params.state_basis,
        }
    }

    /// Converts this cell back into its constituent parameters.
    #[must_use]
    pub fn to_params(&self) -> KnowledgeCellParams {
        KnowledgeCellParams {
            claim_id: self.claim_id.clone(),
            statement: self.statement.clone(),
            knowledge_state: self.knowledge_state,
            provenance: self.provenance,
            hypothesis: self.hypothesis,
            evidence: self.evidence_digests(),
            contradictions: self.contradictions.clone(),
            valid_until: self.valid_until,
            state_basis: self.state_basis.clone(),
        }
    }

    /// Returns the stable claim identifier.
    #[must_use]
    pub fn claim_id(&self) -> &str {
        &self.claim_id
    }

    /// Returns the statement text.
    #[must_use]
    pub fn statement(&self) -> &str {
        &self.statement
    }

    /// Returns the epistemic knowledge state.
    #[must_use]
    pub const fn knowledge_state(&self) -> KnowledgeState {
        self.knowledge_state
    }

    /// Returns the provenance class.
    #[must_use]
    pub const fn provenance(&self) -> ProvenanceClass {
        self.provenance
    }

    /// Returns the hypothesis disposition, when present.
    #[must_use]
    pub const fn hypothesis(&self) -> Option<HypothesisDisposition> {
        self.hypothesis
    }

    /// Returns the typed supporting evidence references (fss-gefi6).
    #[must_use]
    pub fn evidence(&self) -> &[EvidenceReference] {
        &self.evidence
    }

    /// Returns the supporting evidence digests, in reference order.
    #[must_use]
    pub fn evidence_digests(&self) -> Vec<ContentDigest> {
        self.evidence
            .iter()
            .map(|reference| reference.digest)
            .collect()
    }

    /// Returns the contradicting evidence roots.
    #[must_use]
    pub fn contradictions(&self) -> &[ContentDigest] {
        &self.contradictions
    }

    /// Returns the validity boundary timestamp, when set.
    #[must_use]
    pub const fn valid_until(&self) -> Option<TimestampNs> {
        self.valid_until
    }

    /// Returns the typed state basis, when present.
    #[must_use]
    pub fn state_basis(&self) -> Option<&KnowledgeStateBasis> {
        self.state_basis.as_ref()
    }

    /// Returns whether this cell may be used as an irreversible-effect premise.
    ///
    /// CONSTITUTIONAL HARD GATES:
    /// 1. Only `Known` (KSTATE-001) may authorize irreversible effects.
    /// 2. Only `Observed`, `OperatorAsserted`, and `Policy` provenance may authorize effects.
    ///    Per AGT-LAYER-004 and INV-069, derived beliefs belong to the Cognition plane,
    ///    never the Authority plane, and can NEVER authorize irreversible physical effects.
    ///    Predictions (`Predicted`), operational memory (`Remembered`), and vendor assertions
    ///    (`VendorClaimed`) are also strictly non-authorizing.
    /// 3. The cell must pass full [`Self::validate`] checks.
    /// 4. Admissible supporting evidence must be present (`!self.evidence.is_empty()`).
    /// 5. No contradicting evidence may exist (`self.contradictions.is_empty()`).
    /// 6. The cell's validity interval must not be expired relative to `now`.
    #[must_use]
    pub fn is_irreversible_effect_premise(&self, now: TimestampNs) -> bool {
        self.knowledge_state.may_authorize_irreversible_effect()
            && self.provenance.may_authorize_irreversible_effect()
            && !self.is_laboratory_tainted()
            && self.validate().is_ok()
            && !self.evidence.is_empty()
            // fss-gefi6: every supporting reference's origin must authorize. Predicted,
            // Remembered, VendorClaimed, and Laboratory origins never support an irreversible
            // effect however the citing cell labels itself.
            && self.evidence.iter().all(|reference| {
                reference.origin.authorizes_effect_premise() && !reference.digest.is_laboratory()
            })
            && self.contradictions.is_empty()
            && self.valid_until.is_none_or(|limit| now <= limit)
    }

    /// Returns whether this proposition is marked with quarantined laboratory provenance or taint.
    #[must_use]
    pub fn is_laboratory_tainted(&self) -> bool {
        self.statement.contains(LABORATORY_PROVENANCE_MARKER)
            || self.claim_id.starts_with("laboratory:")
    }

    /// Validates that the typed state basis matches the knowledge state.
    ///
    /// A state whose registry meaning names a basis is refused without it, and a basis is
    /// refused on any state it does not belong to.
    ///
    /// Per KSTATE-001, `known` requires non-empty evidence roots; admissibility is tracked by
    /// fss-gefi6, and every `known` cell must bind non-empty evidence roots regardless of provenance.
    ///
    /// An `observed` (PROV-001) or `derived` (PROV-002) cell whose knowledge state asserts
    /// present support for its proposition (`known`, `estimated`, `conflicted`) must bind
    /// source evidence or named input anchors.
    ///
    /// Non-observed/derived propositions without evidence (such as unproved vendor claims or
    /// operator assertions) are valid as `estimated` or `unknown`, preserving their provenance.
    ///
    /// States that assert no present support (`unknown`, `stale`, `not_observable`, `redacted`,
    /// `indeterminate`, `not_applicable`) stay valid without evidence, so an honest unknown is
    /// never refused for lacking the support it reports it does not have.
    ///
    /// Quarantined laboratory outputs may NEVER claim authority or the `known` knowledge state.
    /// Every disclosed field must also fit its canonical encoding. A withheld statement is
    /// represented only by its fixed redaction marker, so its private length is not inspected.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.knowledge_state == KnowledgeState::Known && self.is_laboratory_tainted() {
            return Err(ContractError::DerivedLayerAuthorityForbidden);
        }
        if self.provenance == ProvenanceClass::Predicted
            && self.knowledge_state == KnowledgeState::Known
        {
            return Err(ContractError::PredictedKnownForbidden);
        }
        let evidence_required = self.knowledge_state == KnowledgeState::Known
            || (matches!(
                self.provenance,
                ProvenanceClass::Observed | ProvenanceClass::Derived
            ) && asserts_present_support(self.knowledge_state));
        if evidence_required && self.evidence.is_empty() {
            return Err(ContractError::EvidenceRequired);
        }
        match (
            &self.state_basis,
            required_basis_error(self.knowledge_state),
        ) {
            (None, None) => Ok(()),
            (None, Some(error)) => Err(error),
            (Some(basis), _) if basis.knowledge_state() == self.knowledge_state => basis.validate(),
            (Some(_), Some(error)) => Err(error),
            (Some(_), None) => Err(ContractError::KnowledgeStateBasisMismatch),
        }?;
        if self.claim_id.len() > crate::MAX_CANONICAL_TEXT_BYTES
            || self.disclosable_statement().len() > crate::MAX_CANONICAL_TEXT_BYTES
        {
            return Err(ContractError::InvalidIdentifier);
        }
        // State bases can carry nested text, notably the site lineage of older anchors.
        // Validate their actual encoding without allocating or sorting the evidence inventory.
        if let Some(basis) = &self.state_basis {
            basis.try_canonical_bytes().map(|_| ())?;
        }
        Ok(())
    }

    /// Verifies that evidence from `prior` is not being laundered into `self`
    /// across incompatible provenance classes without fresh live observation (AGENTS.md, Constitution §8.3).
    ///
    /// This is the public API point of the PROV refusal. It is enforced on the production
    /// meaningful-delta classification path: `classify_reference_meaningful_delta` (shared by
    /// `classify_reference_meaningful_delta_in_lineage`) calls it for every result cell whose
    /// basis frame carries the claim's previous version, and
    /// `scripts/provenance_registry_checker.py` (`ERR-PROV-LAUUNDERING-UNWIRED-001`) fails if
    /// the refusal loses its non-test caller (fss-2nwxm).
    pub fn verify_no_evidence_laundering(
        &self,
        prior: &KnowledgeCell,
    ) -> Result<(), ContractError> {
        // Attribute every recorded origin of the same canonical content identity. The legacy
        // digest laboratory flag is not encoded, so toggling it must not hide content reuse.
        // Sets also make duplicate copies and reference order immaterial, as in cell_digest.
        let origins_by_content = |references: &[EvidenceReference]| {
            let mut origins: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
            for reference in references {
                origins
                    .entry((reference.digest.algorithm(), reference.digest.bytes()))
                    .or_default()
                    .insert(reference.origin);
            }
            origins
        };
        let prior_origins = origins_by_content(&prior.evidence);
        for (content, current_origins) in origins_by_content(&self.evidence) {
            let Some(recorded_origins) = prior_origins.get(&content) else {
                continue;
            };
            // Cell-class restrictions apply to shared bytes even when the caller also changes
            // the reference's origin label. Full EvidenceReference equality would miss that.
            if prior.provenance.may_launder_evidence_into(self.provenance) {
                return Err(ContractError::EvidenceLaunderingDetected);
            }
            if recorded_origins == &current_origins {
                // An unchanged mixed-origin set preserves its restrictions; it is not a relabel.
                continue;
            }
            // fss-gefi6: no first matching reference can conceal another restrictive origin.
            // Compare every known origin when the set changes, without guessing a producer.
            for source in recorded_origins {
                for target in &current_origins {
                    let laundered = match (*source, *target) {
                        (EvidenceOrigin::Produced(source), EvidenceOrigin::Produced(target)) => {
                            source.may_launder_evidence_into(target)
                        }
                        (EvidenceOrigin::Laboratory, EvidenceOrigin::Laboratory) => false,
                        (EvidenceOrigin::Laboratory, _) | (_, EvidenceOrigin::Laboratory) => true,
                    };
                    if laundered {
                        return Err(ContractError::EvidenceLaunderingDetected);
                    }
                }
            }
        }
        Ok(())
    }

    /// Consumes and returns the cell only when [`Self::validate`] accepts it.
    pub fn validated(self) -> Result<Self, ContractError> {
        self.validate()?;
        Ok(self)
    }

    /// Returns whether the statement is withheld from `Debug` output and canonical encoding.
    #[must_use]
    pub fn withholds_statement(&self) -> bool {
        self.knowledge_state == KnowledgeState::Redacted
            || matches!(self.state_basis, Some(KnowledgeStateBasis::Redaction(_)))
    }

    /// Returns the statement as it may be disclosed: [`REDACTED_STATEMENT_MARKER`] when withheld.
    #[must_use]
    pub fn disclosable_statement(&self) -> &str {
        if self.withholds_statement() {
            REDACTED_STATEMENT_MARKER
        } else {
            &self.statement
        }
    }

    /// Returns whether this knowledge cell has observed provenance (PROV-001).
    #[must_use]
    pub fn is_observed(&self) -> bool {
        self.provenance == ProvenanceClass::Observed
    }

    /// Returns whether this knowledge cell has derived provenance (PROV-002).
    #[must_use]
    pub fn is_derived(&self) -> bool {
        self.provenance == ProvenanceClass::Derived
    }

    /// Returns whether this knowledge cell has predicted provenance (PROV-003).
    #[must_use]
    pub fn is_predicted(&self) -> bool {
        self.provenance == ProvenanceClass::Predicted
    }

    /// Returns whether this knowledge cell has remembered provenance (PROV-004).
    #[must_use]
    pub fn is_remembered(&self) -> bool {
        self.provenance == ProvenanceClass::Remembered
    }

    /// Returns whether this knowledge cell has operator_asserted provenance (PROV-005).
    #[must_use]
    pub fn is_operator_asserted(&self) -> bool {
        self.provenance == ProvenanceClass::OperatorAsserted
    }

    /// Returns whether this knowledge cell has vendor_claimed provenance (PROV-006).
    #[must_use]
    pub fn is_vendor_claimed(&self) -> bool {
        self.provenance == ProvenanceClass::VendorClaimed
    }

    /// Returns whether this knowledge cell is an estimated proposition.
    #[must_use]
    pub fn is_estimated(&self) -> bool {
        self.knowledge_state == KnowledgeState::Estimated
    }

    /// Returns whether this knowledge cell is an unknown proposition.
    #[must_use]
    pub fn is_unknown(&self) -> bool {
        self.knowledge_state == KnowledgeState::Unknown
    }

    /// Returns whether this knowledge cell is a conflicted proposition.
    #[must_use]
    pub fn is_conflicted(&self) -> bool {
        self.knowledge_state == KnowledgeState::Conflicted
    }

    /// Returns whether this knowledge cell is a stale proposition.
    #[must_use]
    pub fn is_stale(&self) -> bool {
        self.knowledge_state == KnowledgeState::Stale
    }

    /// Returns whether this knowledge cell is a not_observable proposition.
    #[must_use]
    pub fn is_not_observable(&self) -> bool {
        self.knowledge_state == KnowledgeState::NotObservable
    }

    /// Returns whether this knowledge cell is a redacted proposition.
    #[must_use]
    pub fn is_redacted(&self) -> bool {
        self.knowledge_state == KnowledgeState::Redacted
    }

    /// Returns whether this knowledge cell is an indeterminate proposition.
    #[must_use]
    pub fn is_indeterminate(&self) -> bool {
        self.knowledge_state == KnowledgeState::Indeterminate
    }

    /// Returns whether this knowledge cell is a not_applicable proposition.
    #[must_use]
    pub fn is_not_applicable(&self) -> bool {
        self.knowledge_state == KnowledgeState::NotApplicable
    }

    /// Returns whether this cell requires explicit assumptions to be used in planning.
    #[must_use]
    pub fn requires_explicit_assumptions(&self) -> bool {
        self.knowledge_state.explicit_assumptions_required()
    }

    /// Returns whether this cell may support planning.
    #[must_use]
    pub fn may_support_planning(&self) -> bool {
        self.knowledge_state.may_support_planning()
    }

    /// Returns the component digest of this cell's canonical encoding.
    ///
    /// Unlike [`SituationFrame::frame_digest`] and [`SituationCapsule::decision_fingerprint`],
    /// this digest is computed without [`Self::validate`]. It is a component hash that is
    /// deliberately defined for a cell that validation refuses, so refusal reporting and change
    /// comparison can still name such a cell. It never binds a withheld statement (the encoding
    /// substitutes [`REDACTED_STATEMENT_MARKER`]), so it is not a statement oracle.
    ///
    /// A digest from this method is therefore not evidence that the cell is valid: a frame or
    /// capsule carrying a refused cell has no frame digest and no decision fingerprint.
    #[must_use]
    pub fn cell_digest(&self) -> ContentDigest {
        self.canonical_digest("fss.agent_knowledge_cell.v2")
    }
}

impl fmt::Debug for KnowledgeCell {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("KnowledgeCell");
        debug.field("claim_id", &self.claim_id);
        if self.withholds_statement() {
            debug.field("statement", &format_args!("{REDACTED_STATEMENT_MARKER}"));
        } else {
            debug.field("statement", &self.statement);
        }
        debug
            .field("knowledge_state", &self.knowledge_state)
            .field("provenance", &self.provenance)
            .field("hypothesis", &self.hypothesis)
            .field("evidence", &self.evidence)
            .field("contradictions", &self.contradictions)
            .field("valid_until", &self.valid_until)
            .field("state_basis", &self.state_basis)
            .finish()
    }
}

impl CanonicalEncode for KnowledgeCell {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.claim_id);
        if self.withholds_statement() {
            encoder.text(REDACTED_STATEMENT_MARKER);
        } else {
            encoder.text(&self.statement);
        }
        encoder.text(self.knowledge_state.as_str());
        encoder.u8(provenance_code(self.provenance));
        match self.hypothesis {
            Some(value) => {
                encoder.bool(true);
                encoder.u8(hypothesis_code(value));
            }
            None => encoder.bool(false),
        }
        encode_sorted_references(&self.evidence, encoder);
        encode_sorted_digests(&self.contradictions, encoder);
        match self.valid_until {
            Some(value) => {
                encoder.bool(true);
                value.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        match &self.state_basis {
            Some(basis) => {
                encoder.bool(true);
                basis.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
    }
}

impl CanonicalDecode for KnowledgeCell {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        const MAX_CELL_LIST: usize = 4096;
        const MAX_CELL_ID_BYTES: usize = 256;
        const MAX_CELL_STATEMENT_BYTES: usize = 4096;
        let claim_id = decoder.text()?.to_owned();
        if claim_id.len() > MAX_CELL_ID_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let statement = decoder.text()?.to_owned();
        if statement.len() > MAX_CELL_STATEMENT_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let knowledge_state = KnowledgeState::from_name(decoder.text()?)?;
        let provenance = ProvenanceClass::from_code(decoder.u8()?)?;
        let hypothesis = if decoder.bool()? {
            Some(hypothesis_from_code(decoder.u8()?)?)
        } else {
            None
        };
        let ev_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if ev_count > MAX_CELL_LIST || ev_count.saturating_mul(33) > decoder.remaining() {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut evidence = Vec::with_capacity(ev_count);
        for _ in 0..ev_count {
            let reference = EvidenceReference::decode_canonical(decoder)?;
            if evidence
                .last()
                .is_some_and(|prev: &EvidenceReference| *prev >= reference)
            {
                return Err(ContractError::NonCanonicalOrdering);
            }
            evidence.push(reference);
        }
        let con_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if con_count > MAX_CELL_LIST || con_count.saturating_mul(32) > decoder.remaining() {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut contradictions = Vec::with_capacity(con_count);
        for _ in 0..con_count {
            let digest = decoder.digest()?;
            if contradictions
                .last()
                .is_some_and(|prev: &ContentDigest| *prev >= digest)
            {
                return Err(ContractError::NonCanonicalOrdering);
            }
            contradictions.push(digest);
        }
        let valid_until = if decoder.bool()? {
            Some(TimestampNs::decode_canonical(decoder)?)
        } else {
            None
        };
        let state_basis = if decoder.bool()? {
            Some(KnowledgeStateBasis::decode_canonical(decoder)?)
        } else {
            None
        };
        let cell = Self {
            claim_id,
            statement,
            knowledge_state,
            provenance,
            hypothesis,
            evidence,
            contradictions,
            valid_until,
            state_basis,
        };
        if cell.withholds_statement() && cell.statement != REDACTED_STATEMENT_MARKER {
            return Err(ContractError::NonCanonicalOrdering);
        }
        cell.validate()?;
        Ok(cell)
    }
}

/// One factorized possible world retained for decision robustness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PossibleWorld {
    /// Stable world identity.
    pub world_id: String,
    /// Short description.
    pub description: String,
    /// Claims that define this world.
    pub claim_ids: BTreeSet<String>,
    /// Evidence roots keeping this world live.
    pub evidence: Vec<ContentDigest>,
    /// Consequence severity if ignored.
    pub consequence_severity: u8,
    /// Whether policy protects this world from rank-only pruning.
    pub protected: bool,
}

impl CanonicalEncode for PossibleWorld {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.world_id);
        encoder.text(&self.description);
        encoder.u64(self.claim_ids.len() as u64);
        for claim in &self.claim_ids {
            encoder.text(claim);
        }
        encode_sorted_digests(&self.evidence, encoder);
        encoder.u8(self.consequence_severity);
        encoder.bool(self.protected);
    }
}

/// Evidence, possibility, and invariant frontier for one decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorldEnvelope {
    /// Stable envelope identity.
    pub envelope_id: String,
    /// Objective identity.
    pub objective_id: String,
    /// Exact evidence anchor.
    pub anchor: LedgerAnchor,
    /// Nominal interpretation claim identities.
    pub nominal_claim_ids: BTreeSet<String>,
    /// Claims certified across all retained worlds.
    pub certified_core_claim_ids: BTreeSet<String>,
    /// Material alternative worlds.
    pub alternatives: Vec<PossibleWorld>,
    /// Protected high-loss residual worlds.
    pub adversarial_residuals: Vec<PossibleWorld>,
    /// Invariants shared by every retained world.
    pub common_invariants: BTreeSet<String>,
    /// Evidence handles that bound observability.
    pub coverage_boundary_handles: BTreeSet<String>,
}

impl WorldEnvelope {
    /// Validates that every protected residual remains represented.
    pub fn validate(&self) -> Result<(), ContractError> {
        let mut seen = BTreeSet::new();
        for world in self
            .alternatives
            .iter()
            .chain(self.adversarial_residuals.iter())
        {
            if world.world_id.is_empty()
                || world.claim_ids.is_empty()
                || world.evidence.is_empty()
                || !seen.insert(world.world_id.as_str())
            {
                return Err(ContractError::EvidenceRequired);
            }
        }
        if self
            .adversarial_residuals
            .iter()
            .any(|world| !world.protected || world.consequence_severity == 0)
        {
            return Err(ContractError::EvidenceRequired);
        }
        Ok(())
    }

    /// Returns the envelope digest bound into plans, control envelopes, and situation frames.
    ///
    /// The envelope is validated first: an envelope refused by [`Self::validate`] (for example
    /// one whose adversarial residual is unprotected, or whose retained worlds repeat an
    /// identity) has no digest. `WorldEnvelope` deliberately does not implement
    /// [`CanonicalEncode`], so this is the only public way to hash an envelope, and a digest from
    /// it is evidence that the envelope validated.
    pub fn envelope_digest(&self) -> Result<ContentDigest, ContractError> {
        self.validate()?;
        domain_separated_digest("fss.agent_world_envelope.v1", |encoder| {
            self.encode_fields(encoder)
        })
    }

    /// Returns all retained world identities in deterministic order.
    #[must_use]
    pub fn world_ids(&self) -> BTreeSet<String> {
        self.alternatives
            .iter()
            .chain(self.adversarial_residuals.iter())
            .map(|world| world.world_id.clone())
            .collect()
    }

    /// Appends the envelope's canonical representation. Callers validate first.
    fn encode_fields(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.envelope_id);
        encoder.text(&self.objective_id);
        self.anchor.encode_canonical(encoder);
        encode_sorted_text(&self.nominal_claim_ids, encoder);
        encode_sorted_text(&self.certified_core_claim_ids, encoder);
        let mut alternatives = self.alternatives.clone();
        alternatives.sort_by(|left, right| left.world_id.cmp(&right.world_id));
        encoder.u64(alternatives.len() as u64);
        for world in &alternatives {
            world.encode_canonical(encoder);
        }
        let mut residuals = self.adversarial_residuals.clone();
        residuals.sort_by(|left, right| left.world_id.cmp(&right.world_id));
        encoder.u64(residuals.len() as u64);
        for world in &residuals {
            world.encode_canonical(encoder);
        }
        encode_sorted_text(&self.common_invariants, encoder);
        encode_sorted_text(&self.coverage_boundary_handles, encoder);
    }
}

/// How an action relates to the retained possible-world frontier.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AffordanceClass {
    /// Safe and useful in every protected world.
    Robust,
    /// Safe only after a named observable branch predicate.
    Conditional,
    /// Primarily gathers information.
    Probe,
    /// Waits for a named wake predicate.
    Wait,
    /// Preconditions or authority currently block it.
    Blocked,
    /// No implementation or capability exists.
    Unavailable,
}

impl AffordanceClass {
    /// Returns the stable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Robust => "robust",
            Self::Conditional => "conditional",
            Self::Probe => "probe",
            Self::Wait => "wait",
            Self::Blocked => "blocked",
            Self::Unavailable => "unavailable",
        }
    }
}

/// A capability-valid next action with explicit cost and world support.
#[derive(Clone, Debug, PartialEq)]
pub struct ActionAffordance {
    /// Stable affordance identity.
    pub affordance_id: String,
    /// Public operation name.
    pub operation: String,
    /// Target semantic URI.
    pub target: String,
    /// Why the action is available or blocked.
    pub rationale: String,
    /// Classification against the possible-world frontier.
    pub class: AffordanceClass,
    /// Worlds in which this action is supported.
    pub supported_worlds: BTreeSet<String>,
    /// Worlds in which this action is harmful or invalid.
    pub unsafe_worlds: BTreeSet<String>,
    /// Required capability identities.
    pub required_capabilities: BTreeSet<String>,
    /// Expected resource cost.
    pub cost: BudgetVector,
    /// Whether the action can be safely compensated.
    pub reversible: bool,
    /// Optional observable branch predicate.
    pub branch_predicate: Option<String>,
}

impl ActionAffordance {
    /// Schema identity implemented by this type.
    pub const SCHEMA: &str = "fss.agent_affordance.v1";

    /// Validates the classification against a world envelope.
    pub fn validate_against(&self, envelope: &WorldEnvelope) -> Result<(), ContractError> {
        envelope.validate()?;
        self.validate_retained(&envelope.world_ids())
    }

    /// For callers that have already validated the envelope and indexed its worlds once.
    pub(crate) fn validate_retained(
        &self,
        retained: &BTreeSet<String>,
    ) -> Result<(), ContractError> {
        if self.affordance_id.trim().is_empty() {
            return Err(ContractError::NonCanonicalOrdering);
        }
        if self.supported_worlds.iter().any(|w| w.trim().is_empty())
            || self.unsafe_worlds.iter().any(|w| w.trim().is_empty())
            || !self.supported_worlds.is_subset(retained)
            || !self.unsafe_worlds.is_subset(retained)
        {
            return Err(ContractError::EvidenceRequired);
        }
        if !self.supported_worlds.is_disjoint(&self.unsafe_worlds) {
            return Err(ContractError::EvidenceRequired);
        }
        if self.class == AffordanceClass::Robust
            && (retained.is_empty()
                || !self.unsafe_worlds.is_empty()
                || &self.supported_worlds != retained)
        {
            return Err(ContractError::EvidenceRequired);
        }
        if self.class == AffordanceClass::Conditional {
            let predicate = self
                .branch_predicate
                .as_deref()
                .ok_or(ContractError::EvidenceRequired)?;
            crate::BranchCondition::validate_scope(predicate, &self.supported_worlds)?;
            if !self.unsafe_worlds.is_empty() {
                crate::BranchCondition::validate_scope(predicate, &self.unsafe_worlds)?;
            }
        }
        Ok(())
    }
}

impl CanonicalEncode for ActionAffordance {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.affordance_id);
        encoder.text(&self.operation);
        encoder.text(&self.target);
        encoder.text(&self.rationale);
        encoder.text(self.class.as_str());
        encode_sorted_text(&self.supported_worlds, encoder);
        encode_sorted_text(&self.unsafe_worlds, encoder);
        encode_sorted_text(&self.required_capabilities, encoder);
        encode_budget(self.cost, encoder);
        encoder.bool(self.reversible);
        match &self.branch_predicate {
            Some(value) => {
                encoder.bool(true);
                encoder.text(value);
            }
            None => encoder.bool(false),
        }
    }
}

/// Compact driver-facing frame answering NOW, CHANGED, WHY, UNKNOWN, AT RISK, and NEXT.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SituationFrame {
    /// Stable frame identity.
    pub frame_id: String,
    /// Objective identity.
    pub objective_id: String,
    /// Exact evidence anchor.
    pub anchor: LedgerAnchor,
    /// Possible-world frontier.
    pub world_envelope: WorldEnvelope,
    /// Selected knowledge cells.
    pub knowledge_cells: Vec<KnowledgeCell>,
    /// Current situation statements.
    pub now: Vec<String>,
    /// Meaningful changes.
    pub changed: Vec<String>,
    /// Causal or evidentiary explanation.
    pub why: Vec<String>,
    /// Material unknowns and contradictions.
    pub unknown: Vec<String>,
    /// Risks, invalidators, and urgent obligations.
    pub at_risk: Vec<String>,
    /// Nondominated next affordance identities.
    pub next: Vec<String>,
    /// Stable evidence handles.
    pub evidence_handles: BTreeSet<String>,
}

impl SituationFrame {
    /// Validates the frame's own invariants.
    ///
    /// The frame anchor and objective must match its world envelope, every knowledge cell must
    /// pass [`KnowledgeCell::validate`], and the world envelope must validate. Checks that need
    /// the enclosing capsule (its anchor and affordance frontier) live in
    /// [`SituationCapsule::validate`].
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.anchor != self.world_envelope.anchor
            || self.objective_id != self.world_envelope.objective_id
        {
            return Err(ContractError::StaleAnchor);
        }
        self.world_envelope.validate()?;
        for cell in &self.knowledge_cells {
            cell.validate()?;
        }
        Ok(())
    }

    /// Returns the frame fingerprint.
    ///
    /// The frame is validated first: a frame refused by [`Self::validate`] (for example one
    /// carrying a basisless stale cell) has no fingerprint. `SituationFrame` deliberately does
    /// not implement [`CanonicalEncode`], so this is the only public way to hash a frame.
    pub fn frame_digest(&self) -> Result<ContentDigest, ContractError> {
        self.validate()?;
        domain_separated_digest("fss.agent_situation_frame.v1", |encoder| {
            self.encode_fields(encoder)
        })
    }

    /// Appends the frame's canonical representation. Callers validate first.
    fn encode_fields(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.frame_id);
        encoder.text(&self.objective_id);
        self.anchor.encode_canonical(encoder);
        self.world_envelope.encode_fields(encoder);
        let mut cells = self.knowledge_cells.clone();
        cells.sort_by(|left, right| left.claim_id.cmp(&right.claim_id));
        encoder.u64(cells.len() as u64);
        for cell in &cells {
            cell.encode_canonical(encoder);
        }
        encode_text_vec(&self.now, encoder);
        encode_text_vec(&self.changed, encoder);
        encode_text_vec(&self.why, encoder);
        encode_text_vec(&self.unknown, encoder);
        encode_text_vec(&self.at_risk, encoder);
        encode_text_vec(&self.next, encoder);
        encode_sorted_text(&self.evidence_handles, encoder);
    }
}

/// Mission lifecycle state conforming to AGENT_OPERATING_MODEL.md §3.1.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MissionLifecycleState {
    /// Initial drafting state.
    Draft,
    /// Actively executing mission.
    Active,
    /// Temporarily paused.
    Paused,
    /// Awaiting required evidence.
    AwaitingEvidence,
    /// Awaiting explicit human or operator approval.
    AwaitingApproval,
    /// Executing approved plans.
    Executing,
    /// Reconciling external effect outcomes.
    Reconciling,
    /// Terminal: mission goals resolved.
    Resolved,
    /// Terminal: mission failed.
    Failed,
    /// Terminal: mission cancelled before completion.
    Cancelled,
    /// Indeterminate external outcome.
    Indeterminate,
    /// Terminal: mission concluded and closed.
    Closed,
}

impl MissionLifecycleState {
    /// Returns the stable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Active => "active",
            Self::Paused => "paused",
            Self::AwaitingEvidence => "awaiting_evidence",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Executing => "executing",
            Self::Reconciling => "reconciling",
            Self::Resolved => "resolved",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Indeterminate => "indeterminate",
            Self::Closed => "closed",
        }
    }

    /// Returns true if this state is terminal (no further operational progress transitions).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Resolved | Self::Failed | Self::Cancelled | Self::Closed
        )
    }
}

impl CanonicalEncode for MissionLifecycleState {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

/// One mission-oriented situation publication.
#[derive(Clone, Debug, PartialEq)]
pub struct SituationCapsule {
    /// Capsule identity.
    pub capsule_id: String,
    /// Monotone capsule revision.
    pub revision: u64,
    /// Contract basis.
    pub contract_basis: ContractBasis,
    /// Mission identity.
    pub mission_id: MissionId,
    /// Session identity.
    pub session_id: SessionId,
    /// Principal identity.
    pub principal_id: PrincipalId,
    /// Exact current anchor.
    pub anchor: LedgerAnchor,
    /// Prior anchor when this is a delta-oriented publication.
    pub previous_anchor: Option<LedgerAnchor>,
    /// Driver-facing frame.
    pub frame: SituationFrame,
    /// Effect obligations.
    pub obligations: Vec<ObligationId>,
    /// Current affordance frontier.
    pub affordances: Vec<ActionAffordance>,
    /// Completeness of the capsule for its mission and view.
    pub completeness: Completeness,
    /// Creation time.
    pub created_at: TimestampNs,
    /// Optional mission lifecycle state.
    pub mission_state: Option<MissionLifecycleState>,
}

impl SituationCapsule {
    /// Validates the capsule, including every knowledge cell in its frame.
    ///
    /// A cell refused by [`KnowledgeCell::validate`] refuses the whole capsule with that cell's
    /// typed error, so it can never reach the decision fingerprint or a context pack.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.anchor != self.frame.anchor {
            return Err(ContractError::StaleAnchor);
        }
        // Every carried cell must hold the typed basis its state names (KSTATE-005/007/008);
        // a capsule is never a way around the per-cell refusal. The frame check also refuses an
        // envelope anchor or objective that diverges from the frame, before any cell check.
        self.frame.validate()?;
        let retained = self.frame.world_envelope.world_ids();
        let mut classes = BTreeMap::new();
        for affordance in &self.affordances {
            affordance.validate_retained(&retained)?;
            if classes
                .insert(affordance.affordance_id.as_str(), affordance.class)
                .is_some()
            {
                return Err(ContractError::NonCanonicalOrdering);
            }
        }
        // A blocked action is useful context, but cannot be recommended as a next step.
        let mut seen = BTreeSet::new();
        for next in &self.frame.next {
            if !seen.insert(next.as_str()) {
                return Err(ContractError::NonCanonicalOrdering);
            }
            match classes.get(next.as_str()).ok_or(ContractError::NotFound)? {
                AffordanceClass::Blocked | AffordanceClass::Unavailable => {
                    return Err(ContractError::InvalidEffectTransition);
                }
                AffordanceClass::Robust
                | AffordanceClass::Conditional
                | AffordanceClass::Probe
                | AffordanceClass::Wait => {}
            }
        }
        Ok(())
    }

    /// Returns the decision fingerprint used for replay comparison.
    ///
    /// The capsule is validated first: a capsule refused by [`Self::validate`] has no
    /// fingerprint. `SituationCapsule` deliberately does not implement [`CanonicalEncode`], so
    /// `canonical_bytes`, `try_canonical_bytes`, and `canonical_digest` are unavailable for it;
    /// this method and [`Self::validated_digest`] are the only public ways to hash a capsule,
    /// and both validate. An invalid capsule (for example one whose frame carries a basisless
    /// stale cell) therefore can never be hashed into a replay, projection, or handoff root.
    pub fn decision_fingerprint(&self) -> Result<ContentDigest, ContractError> {
        self.validated_digest("fss.situation_capsule.v1")
    }

    /// Returns a domain-separated digest of the capsule's canonical encoding, validating first.
    ///
    /// This is the only way to derive an identity other than the decision fingerprint from a
    /// capsule: a capsule refused by [`Self::validate`] has no digest under any domain.
    pub fn validated_digest(&self, domain: &str) -> Result<ContentDigest, ContractError> {
        self.validate()?;
        domain_separated_digest(domain, |encoder| {
            self.encode_fields(encoder);
        })
    }

    /// Appends the capsule's canonical representation. Callers validate first.
    fn encode_fields(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.capsule_id);
        encoder.u64(self.revision);
        self.contract_basis.encode_canonical(encoder);
        self.mission_id.encode_canonical(encoder);
        self.session_id.encode_canonical(encoder);
        self.principal_id.encode_canonical(encoder);
        self.anchor.encode_canonical(encoder);
        match &self.previous_anchor {
            Some(value) => {
                encoder.bool(true);
                value.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        self.frame.encode_fields(encoder);
        let mut obligations = self.obligations.clone();
        obligations.sort();
        encoder.u64(obligations.len() as u64);
        for obligation in &obligations {
            obligation.encode_canonical(encoder);
        }
        let mut affordances = self.affordances.clone();
        affordances.sort_by(|left, right| left.affordance_id.cmp(&right.affordance_id));
        encoder.u64(affordances.len() as u64);
        for affordance in &affordances {
            affordance.encode_canonical(encoder);
        }
        encoder.u8(completeness_code(self.completeness));
        self.created_at.encode_canonical(encoder);
        match self.mission_state {
            Some(state) => {
                encoder.bool(true);
                state.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
    }
}

/// Root-last handoff publication for resuming without hidden conversational state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandoffCapsule {
    /// Handoff identity.
    pub handoff_id: HandoffId,
    /// Mission identity.
    pub mission_id: MissionId,
    /// Source session.
    pub source_session_id: SessionId,
    /// Source principal.
    pub source_principal_id: PrincipalId,
    /// Evidence anchor.
    pub anchor: LedgerAnchor,
    /// Situation capsule root.
    pub situation_capsule_root: ContentDigest,
    /// Complete child-root set.
    pub child_roots: BTreeSet<ContentDigest>,
    /// Root of the handoff manifest and children.
    pub handoff_root: ContentDigest,
    /// Contract basis.
    pub contract_basis: ContractBasis,
    /// Creation time.
    pub created_at: TimestampNs,
    /// Expiry time.
    pub expires_at: TimestampNs,
}

/// Parameters for publishing a root-last `HandoffCapsule`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandoffPublishParams<I = Vec<ContentDigest>> {
    /// Stable handoff identifier.
    pub handoff_id: HandoffId,
    /// Owning mission identity.
    pub mission_id: MissionId,
    /// Producing session identity.
    pub source_session_id: SessionId,
    /// Producing principal identity.
    pub source_principal_id: PrincipalId,
    /// Authority anchor under which this handoff is sealed.
    pub anchor: LedgerAnchor,
    /// Root digest of the referenced situation capsule.
    pub situation_capsule_root: ContentDigest,
    /// Child proof roots that must be durable before this handoff is sealed.
    pub child_roots: I,
    /// Exact contract basis governing the handoff.
    pub contract_basis: ContractBasis,
    /// Creation time.
    pub created_at: TimestampNs,
    /// Expiry time.
    pub expires_at: TimestampNs,
}

impl HandoffCapsule {
    /// Schema identity implemented by this type.
    pub const SCHEMA: &str = "fss.agent_handoff_capsule.v1";

    // schemas/agent_handoff_capsule.v1.json includes the situation in childRoots.
    const MAX_CHILD_ROOTS: usize = 4096;

    /// Materializes and seals a complete root-last handoff capsule.
    /// Bounds both the input stream and the final set including the situation root.
    pub fn publish<I>(params: HandoffPublishParams<I>) -> Result<Self, ContractError>
    where
        I: IntoIterator<Item = ContentDigest>,
    {
        Self::validate_header(&params.contract_basis, params.created_at, params.expires_at)?;
        let mut children = BTreeSet::new();
        for (index, child) in params.child_roots.into_iter().enumerate() {
            if index >= Self::MAX_CHILD_ROOTS {
                return Err(ContractError::CountBoundExceeded);
            }
            children.insert(child);
        }
        if children.is_empty() {
            return Err(ContractError::IncompletePublicationGraph);
        }
        children.insert(params.situation_capsule_root);
        let mut capsule = Self {
            handoff_id: params.handoff_id,
            mission_id: params.mission_id,
            source_session_id: params.source_session_id,
            source_principal_id: params.source_principal_id,
            anchor: params.anchor,
            situation_capsule_root: params.situation_capsule_root,
            child_roots: children,
            handoff_root: ContentDigest::sha256(b"unpublished"),
            contract_basis: params.contract_basis,
            created_at: params.created_at,
            expires_at: params.expires_at,
        };
        capsule.handoff_root = capsule.computed_root()?;
        Ok(capsule)
    }

    /// Recomputes and verifies root and graph closure.
    pub fn verify(&self) -> Result<(), ContractError> {
        Self::validate_header(&self.contract_basis, self.created_at, self.expires_at)?;
        if self.computed_root()? != self.handoff_root {
            return Err(ContractError::DigestMismatch);
        }
        Ok(())
    }

    fn validate_header(
        basis: &ContractBasis,
        created_at: TimestampNs,
        expires_at: TimestampNs,
    ) -> Result<(), ContractError> {
        if created_at.0 < 0 || expires_at <= created_at {
            return Err(ContractError::InvertedTimeInterval);
        }
        basis.validate()
    }

    fn computed_root(&self) -> Result<ContentDigest, ContractError> {
        if self.child_roots.len() > Self::MAX_CHILD_ROOTS {
            return Err(ContractError::CountBoundExceeded);
        }
        if !self.child_roots.contains(&self.situation_capsule_root) {
            return Err(ContractError::IncompletePublicationGraph);
        }
        // The canonical digest encoding carries no laboratory marker. Reject
        // quarantined inputs before that distinction would be lost.
        if self.anchor.state_root.is_laboratory()
            || self.child_roots.iter().any(|child| child.is_laboratory())
        {
            return Err(ContractError::InvalidDigest);
        }
        let mut encoder = CanonicalEncoder::new();
        self.handoff_id.encode_canonical(&mut encoder);
        self.mission_id.encode_canonical(&mut encoder);
        self.source_session_id.encode_canonical(&mut encoder);
        self.source_principal_id.encode_canonical(&mut encoder);
        self.anchor.encode_canonical(&mut encoder);
        encoder.digest(self.situation_capsule_root);
        encoder.u64(self.child_roots.len() as u64);
        for child in &self.child_roots {
            encoder.digest(*child);
        }
        self.contract_basis.encode_canonical(&mut encoder);
        self.created_at.encode_canonical(&mut encoder);
        self.expires_at.encode_canonical(&mut encoder);
        Ok(ContentDigest::sha256(&encoder.finish_checked()?))
    }
}

fn encode_sorted_digests(values: &[ContentDigest], encoder: &mut CanonicalEncoder) {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    encoder.u64(sorted.len() as u64);
    for value in sorted {
        encoder.digest(value);
    }
}

fn encode_sorted_references(values: &[EvidenceReference], encoder: &mut CanonicalEncoder) {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    encoder.u64(sorted.len() as u64);
    for value in sorted {
        value.encode_canonical(encoder);
    }
}

fn encode_sorted_text(values: &BTreeSet<String>, encoder: &mut CanonicalEncoder) {
    encoder.u64(values.len() as u64);
    for value in values {
        encoder.text(value);
    }
}

fn encode_text_vec(values: &[String], encoder: &mut CanonicalEncoder) {
    encoder.u64(values.len() as u64);
    for value in values {
        encoder.text(value);
    }
}

fn encode_budget(value: BudgetVector, encoder: &mut CanonicalEncoder) {
    value.encode_to_canonical(encoder);
}

fn provenance_code(value: ProvenanceClass) -> u8 {
    match value {
        ProvenanceClass::Observed => 1,
        ProvenanceClass::Derived => 2,
        ProvenanceClass::Predicted => 3,
        ProvenanceClass::Remembered => 4,
        ProvenanceClass::OperatorAsserted => 5,
        ProvenanceClass::VendorClaimed => 6,
        ProvenanceClass::Policy => 7,
    }
}

fn hypothesis_code(value: HypothesisDisposition) -> u8 {
    match value {
        HypothesisDisposition::Live => 1,
        HypothesisDisposition::Supported => 2,
        HypothesisDisposition::Disfavored => 3,
        HypothesisDisposition::Refuted => 4,
        HypothesisDisposition::Resolved => 5,
        HypothesisDisposition::Superseded => 6,
    }
}

fn hypothesis_from_code(code: u8) -> Result<HypothesisDisposition, ContractError> {
    match code {
        1 => Ok(HypothesisDisposition::Live),
        2 => Ok(HypothesisDisposition::Supported),
        3 => Ok(HypothesisDisposition::Disfavored),
        4 => Ok(HypothesisDisposition::Refuted),
        5 => Ok(HypothesisDisposition::Resolved),
        6 => Ok(HypothesisDisposition::Superseded),
        other => Err(ContractError::UnknownEntryTag(other)),
    }
}

fn completeness_code(value: Completeness) -> u8 {
    match value {
        Completeness::Complete => 1,
        Completeness::Bounded => 2,
        Completeness::Partial => 3,
        Completeness::Unknown => 4,
        Completeness::NotObservable => 5,
        Completeness::Unauthorized => 6,
        Completeness::Stale => 7,
    }
}

/// Computes the same domain-separated digest as [`CanonicalEncode::canonical_digest`] for a
/// value whose canonical encoding is private because it must be validated before hashing.
/// Encoding refusal must propagate: hashing the legacy empty-vector fallback would give
/// unrelated worlds, frames and capsules the same successful decision identity.
fn domain_separated_digest(
    domain: &str,
    encode: impl FnOnce(&mut CanonicalEncoder),
) -> Result<ContentDigest, ContractError> {
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.canonical.v1");
    encoder.text(domain);
    encode(&mut encoder);
    Ok(ContentDigest::sha256(&encoder.finish_checked()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basis() -> ContractBasis {
        ContractBasis::from_registry_bytes(
            ContractBasisRegistryBytes::new(
                b"schemas",
                b"operations",
                b"views",
                b"capabilities",
                b"errors",
                b"costs",
                "fss:0.0.1",
            )
            .with_accepted_nightly("nightly-2026-08-31"),
        )
    }

    #[test]
    fn handoff_requires_and_verifies_situation_root() -> Result<(), ContractError> {
        let situation_root = ContentDigest::sha256(b"situation");
        let capsule = HandoffCapsule::publish(HandoffPublishParams {
            handoff_id: HandoffId::parse("handoff:one")?,
            mission_id: MissionId::parse("mission:one")?,
            source_session_id: SessionId::parse("session:one")?,
            source_principal_id: PrincipalId::parse("principal:one")?,
            anchor: LedgerAnchor::genesis("site:one"),
            situation_capsule_root: situation_root,
            child_roots: [ContentDigest::sha256(b"case")],
            contract_basis: basis(),
            created_at: TimestampNs(10),
            expires_at: TimestampNs(20),
        })?;
        assert!(capsule.child_roots.contains(&situation_root));
        capsule.verify()
    }

    fn known_cell() -> Result<KnowledgeCell, ContractError> {
        KnowledgeCell::new(KnowledgeCellParams {
            claim_id: "claim:door".to_owned(),
            statement: "The door is closed.".to_owned(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![ContentDigest::sha256(b"door-evidence")],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })
    }

    /// A stale cell with no typed stale basis: refused with `StaleBasisRequired`.
    fn basisless_stale_cell() -> KnowledgeCell {
        KnowledgeCell::new_unvalidated(KnowledgeCellParams {
            claim_id: "claim:gate".to_owned(),
            statement: "The gate was closed at the last observation.".to_owned(),
            knowledge_state: KnowledgeState::Stale,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![ContentDigest::sha256(b"gate-evidence")],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })
    }

    fn capsule() -> Result<SituationCapsule, ContractError> {
        let anchor = LedgerAnchor::genesis("site:one");
        let world_envelope = WorldEnvelope {
            envelope_id: "world-envelope:one".to_owned(),
            objective_id: "objective:one".to_owned(),
            anchor: anchor.clone(),
            nominal_claim_ids: BTreeSet::from(["claim:door".to_owned()]),
            certified_core_claim_ids: BTreeSet::new(),
            alternatives: Vec::new(),
            adversarial_residuals: Vec::new(),
            common_invariants: BTreeSet::new(),
            coverage_boundary_handles: BTreeSet::new(),
        };
        let frame = SituationFrame {
            frame_id: "frame:one".to_owned(),
            objective_id: "objective:one".to_owned(),
            anchor: anchor.clone(),
            world_envelope,
            knowledge_cells: vec![known_cell()?],
            now: vec!["The door is closed.".to_owned()],
            changed: Vec::new(),
            why: Vec::new(),
            unknown: Vec::new(),
            at_risk: Vec::new(),
            next: Vec::new(),
            evidence_handles: BTreeSet::new(),
        };
        let capsule = SituationCapsule {
            capsule_id: "situation:one".to_owned(),
            revision: 1,
            contract_basis: basis(),
            mission_id: MissionId::parse("mission:one")?,
            session_id: SessionId::parse("session:one")?,
            principal_id: PrincipalId::parse("principal:one")?,
            anchor,
            previous_anchor: None,
            frame,
            obligations: Vec::new(),
            affordances: Vec::new(),
            completeness: Completeness::Partial,
            created_at: TimestampNs(10),
            mission_state: None,
        };
        capsule.validate()?;
        Ok(capsule)
    }

    #[test]
    fn canonical_identity_refuses_unencodable_cells() -> Result<(), ContractError> {
        let overlong = "x".repeat(crate::MAX_CANONICAL_TEXT_BYTES + 1);
        for claim in [false, true] {
            let mut params = known_cell()?.to_params();
            if claim {
                params.claim_id = overlong.clone();
            } else {
                params.statement = overlong.clone();
            }
            assert_eq!(
                KnowledgeCell::new(params).err(),
                Some(ContractError::InvalidIdentifier)
            );
        }

        // The limit is UTF-8 bytes, not a count of displayed characters.
        let mut params = known_cell()?.to_params();
        params.statement = "é".repeat(crate::MAX_CANONICAL_TEXT_BYTES / 2 + 1);
        assert_eq!(
            KnowledgeCell::new(params).err(),
            Some(ContractError::InvalidIdentifier)
        );

        // Nested stale anchors are encoded too. Structural age alone cannot make their
        // unrepresentable lineage a usable component identity.
        let older = LedgerAnchor::genesis(&overlong);
        let mut newer = older.clone();
        newer.commit_sequence += 1;
        let mut params = known_cell()?.to_params();
        params.knowledge_state = KnowledgeState::Stale;
        params.state_basis = Some(KnowledgeStateBasis::Stale(StaleBasis::OlderAnchor {
            valid_at: Box::new(older),
            current: Box::new(newer),
        }));
        assert_eq!(
            KnowledgeCell::new(params).err(),
            Some(ContractError::InvalidIdentifier)
        );
        Ok(())
    }

    #[test]
    fn canonical_identity_keeps_exact_boundaries_and_redaction() -> Result<(), ContractError> {
        let mut params = known_cell()?.to_params();
        params.claim_id = "c".repeat(crate::MAX_CANONICAL_TEXT_BYTES);
        params.statement = "a".repeat(crate::MAX_CANONICAL_TEXT_BYTES);
        let first = KnowledgeCell::new(params.clone())?;
        params.statement = "b".repeat(crate::MAX_CANONICAL_TEXT_BYTES);
        let second = KnowledgeCell::new(params.clone())?;
        assert_ne!(first.cell_digest(), second.cell_digest());
        assert_ne!(first.cell_digest(), ContentDigest::sha256(b""));

        params.knowledge_state = KnowledgeState::Redacted;
        params.state_basis = Some(KnowledgeStateBasis::Redaction(RedactionMarker {
            reason: RedactionReason::PrivacyProjection,
            privacy_generation: PrivacyGeneration::parse("privacy:hidden:v1")?,
        }));
        params.statement = "first private text".repeat(crate::MAX_CANONICAL_TEXT_BYTES);
        let hidden = KnowledgeCell::new(params.clone())?;
        params.statement = "other private text".repeat(crate::MAX_CANONICAL_TEXT_BYTES + 1);
        let other_hidden = KnowledgeCell::new(params)?;
        assert_eq!(hidden.cell_digest(), other_hidden.cell_digest());
        assert_eq!(hidden.disclosable_statement(), REDACTED_STATEMENT_MARKER);
        assert!(!hidden.is_irreversible_effect_premise(TimestampNs(1)));
        Ok(())
    }

    #[test]
    fn canonical_identity_refuses_unencodable_worlds_frames_and_capsules()
    -> Result<(), ContractError> {
        let overlong = "x".repeat(crate::MAX_CANONICAL_TEXT_BYTES + 1);
        let mut worlds = capsule()?.frame.world_envelope;
        worlds.adversarial_residuals.push(PossibleWorld {
            world_id: "world:critical".to_owned(),
            description: overlong.clone(),
            claim_ids: BTreeSet::from(["claim:critical".to_owned()]),
            evidence: vec![ContentDigest::sha256(b"critical-evidence")],
            consequence_severity: 9,
            protected: true,
        });
        assert_eq!(
            worlds.envelope_digest(),
            Err(ContractError::InvalidIdentifier)
        );
        assert_eq!(
            crate::ControlEnvelope::from_affordances(&worlds, &[]).err(),
            Some(ContractError::InvalidIdentifier),
        );

        let mut frame = capsule()?.frame;
        frame.why.push(overlong.clone());
        assert_eq!(frame.frame_digest(), Err(ContractError::InvalidIdentifier));
        let mut framed = capsule()?;
        framed.frame = frame;
        assert_eq!(
            framed.decision_fingerprint(),
            Err(ContractError::InvalidIdentifier)
        );

        let mut named = capsule()?;
        named.capsule_id = overlong.clone();
        assert_eq!(
            named.decision_fingerprint(),
            Err(ContractError::InvalidIdentifier)
        );
        assert_eq!(
            named.validated_digest("fss.other_identity.v1"),
            Err(ContractError::InvalidIdentifier)
        );
        let mut basis = capsule()?;
        basis.contract_basis.accepted_nightly = Some(overlong.clone());
        assert_eq!(
            basis.decision_fingerprint(),
            Err(ContractError::InvalidIdentifier)
        );
        assert_eq!(
            capsule()?.validated_digest(&overlong),
            Err(ContractError::InvalidIdentifier)
        );
        Ok(())
    }

    #[test]
    fn canonical_identity_large_valid_aggregates_do_not_collapse() -> Result<(), ContractError> {
        let mut frame = capsule()?.frame;
        let count = crate::MAX_CANONICAL_BYTES_LEN / crate::MAX_CANONICAL_TEXT_BYTES + 1;
        frame.knowledge_cells.clear();
        for index in 0..count {
            let mut params = known_cell()?.to_params();
            params.claim_id = format!("claim:large:{index}");
            params.statement = "a".repeat(crate::MAX_CANONICAL_TEXT_BYTES);
            frame.knowledge_cells.push(KnowledgeCell::new(params)?);
        }
        // The encoder's byte-slice ceiling is not a total-document ceiling. A complete
        // aggregate of individually encodable fields must still bind every cell.
        let before = frame.frame_digest()?;
        let mut changed = frame.knowledge_cells[0].to_params();
        changed.statement = "b".repeat(crate::MAX_CANONICAL_TEXT_BYTES);
        frame.knowledge_cells[0] = KnowledgeCell::new(changed)?;
        assert_ne!(before, frame.frame_digest()?);
        assert_ne!(before, ContentDigest::sha256(b""));
        Ok(())
    }

    #[test]
    fn decision_fingerprint_refuses_capsule_with_basisless_stale_cell() -> Result<(), ContractError>
    {
        let valid = capsule()?;
        let fingerprint = valid.decision_fingerprint()?;

        let mut invalid = valid.clone();
        invalid.frame.knowledge_cells.push(basisless_stale_cell());
        assert_eq!(invalid.validate(), Err(ContractError::StaleBasisRequired));
        assert_eq!(
            invalid.decision_fingerprint(),
            Err(ContractError::StaleBasisRequired)
        );
        // No other domain is a way around the refusal.
        assert_eq!(
            invalid.validated_digest("fss.test_other_identity.v1"),
            Err(ContractError::StaleBasisRequired)
        );

        // The refusal is not a side effect of the fixture: the valid capsule still fingerprints
        // to the same root.
        assert_eq!(valid.decision_fingerprint(), Ok(fingerprint));
        Ok(())
    }

    #[test]
    fn frame_digest_refuses_invalid_frame() -> Result<(), ContractError> {
        let valid = capsule()?.frame;
        let digest = valid.frame_digest()?;

        let mut basisless = valid.clone();
        basisless.knowledge_cells.push(basisless_stale_cell());
        assert_eq!(basisless.validate(), Err(ContractError::StaleBasisRequired));
        assert_eq!(
            basisless.frame_digest(),
            Err(ContractError::StaleBasisRequired)
        );

        let mut drifted = valid.clone();
        drifted.world_envelope.objective_id = "objective:other".to_owned();
        assert_eq!(drifted.frame_digest(), Err(ContractError::StaleAnchor));

        assert_eq!(valid.frame_digest(), Ok(digest));
        Ok(())
    }

    /// Pins the documented `cell_digest` exemption: the component digest is defined for a cell
    /// that validation refuses, binds its refused state, and withholds a redacted statement,
    /// while every frame or capsule carrying that cell refuses to hash.
    #[test]
    fn cell_digest_is_an_unvalidated_component_digest() -> Result<(), ContractError> {
        let refused = basisless_stale_cell();
        assert_eq!(refused.validate(), Err(ContractError::StaleBasisRequired));
        assert_eq!(
            refused.cell_digest(),
            refused.canonical_digest("fss.agent_knowledge_cell.v2")
        );

        let mut relabelled = refused.clone();
        relabelled.knowledge_state = KnowledgeState::Known;
        relabelled.validate()?;
        assert_ne!(refused.cell_digest(), relabelled.cell_digest());

        let mut withheld = refused.clone();
        withheld.knowledge_state = KnowledgeState::Redacted;
        let mut other_statement = withheld.clone();
        other_statement.statement = "A different withheld statement.".to_owned();
        assert_eq!(withheld.cell_digest(), other_statement.cell_digest());

        let mut carrying = capsule()?;
        carrying.frame.knowledge_cells.push(refused);
        assert_eq!(
            carrying.frame.frame_digest(),
            Err(ContractError::StaleBasisRequired)
        );
        assert_eq!(
            carrying.decision_fingerprint(),
            Err(ContractError::StaleBasisRequired)
        );
        Ok(())
    }

    /// Compiles only while neither `SituationCapsule` nor `SituationFrame` implements
    /// [`CanonicalEncode`]: with an implementation, both marker impls apply and the `_` below
    /// is ambiguous. That keeps `canonical_digest`, `canonical_bytes`, and
    /// `try_canonical_bytes` from hashing an unvalidated capsule or frame.
    #[test]
    fn situation_capsule_and_frame_have_no_unvalidated_canonical_encoding() {
        trait AmbiguousIfCanonical<Marker> {
            fn probe() {}
        }
        impl<T: ?Sized> AmbiguousIfCanonical<()> for T {}
        impl<T: ?Sized + CanonicalEncode> AmbiguousIfCanonical<u8> for T {}
        <SituationCapsule as AmbiguousIfCanonical<_>>::probe();
        <SituationFrame as AmbiguousIfCanonical<_>>::probe();
    }

    fn residual_world(world_id: &str) -> PossibleWorld {
        PossibleWorld {
            world_id: world_id.to_owned(),
            description: "An intruder is present behind the door.".to_owned(),
            claim_ids: BTreeSet::from(["claim:intruder".to_owned()]),
            evidence: vec![ContentDigest::sha256(b"residual-evidence")],
            consequence_severity: 9,
            protected: true,
        }
    }

    #[test]
    fn envelope_digest_refuses_invalid_envelope() -> Result<(), ContractError> {
        let mut valid = capsule()?.frame.world_envelope;
        valid
            .adversarial_residuals
            .push(residual_world("world:intruder"));
        valid.validate()?;
        let digest = valid.envelope_digest()?;

        let mut unprotected = valid.clone();
        for world in &mut unprotected.adversarial_residuals {
            world.protected = false;
        }
        assert_eq!(unprotected.validate(), Err(ContractError::EvidenceRequired));
        assert_eq!(
            unprotected.envelope_digest(),
            Err(ContractError::EvidenceRequired)
        );

        let mut duplicated = valid.clone();
        duplicated
            .alternatives
            .push(residual_world("world:intruder"));
        assert_eq!(
            duplicated.envelope_digest(),
            Err(ContractError::EvidenceRequired)
        );

        let mut evidenceless = valid.clone();
        for world in &mut evidenceless.adversarial_residuals {
            world.evidence.clear();
        }
        assert_eq!(
            evidenceless.envelope_digest(),
            Err(ContractError::EvidenceRequired)
        );

        // The refusal is not a side effect of the fixture, and the digest still binds the
        // residual: dropping it changes the digest.
        assert_eq!(valid.envelope_digest(), Ok(digest));
        let mut without_residual = valid.clone();
        without_residual.adversarial_residuals.clear();
        assert_ne!(without_residual.envelope_digest()?, digest);
        Ok(())
    }

    /// Compiles only while `WorldEnvelope` does not implement [`CanonicalEncode`]: with an
    /// implementation, both marker impls apply and the `_` below is ambiguous. That keeps
    /// `canonical_digest`, `canonical_bytes`, and `try_canonical_bytes` from hashing an
    /// unvalidated envelope around [`WorldEnvelope::envelope_digest`].
    #[test]
    fn world_envelope_has_no_unvalidated_canonical_encoding() {
        trait AmbiguousIfCanonical<Marker> {
            fn probe() {}
        }
        impl<T: ?Sized> AmbiguousIfCanonical<()> for T {}
        impl<T: ?Sized + CanonicalEncode> AmbiguousIfCanonical<u8> for T {}
        <WorldEnvelope as AmbiguousIfCanonical<_>>::probe();
        <SituationFrame as AmbiguousIfCanonical<_>>::probe();
    }

    #[test]
    fn knowledge_cell_constructor_and_getters_enforce_validation() -> Result<(), ContractError> {
        let digest = ContentDigest::sha256(b"door-evidence");
        let params = KnowledgeCellParams {
            claim_id: "claim:door".to_owned(),
            statement: "The door is closed.".to_owned(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![digest],
            contradictions: Vec::new(),
            valid_until: Some(TimestampNs(100)),
            state_basis: None,
        };

        let cell = KnowledgeCell::new(params)?;
        assert_eq!(cell.claim_id(), "claim:door");
        assert_eq!(cell.statement(), "The door is closed.");
        assert_eq!(cell.knowledge_state(), KnowledgeState::Known);
        assert_eq!(cell.provenance(), ProvenanceClass::Observed);
        assert_eq!(cell.hypothesis(), None);
        assert_eq!(
            cell.evidence(),
            &[EvidenceReference::produced(
                digest,
                ProvenanceClass::Observed
            )]
        );
        assert_eq!(cell.contradictions(), &[]);
        assert_eq!(cell.valid_until(), Some(TimestampNs(100)));
        assert_eq!(cell.state_basis(), None);

        // Constructor enforces validation: Predicted + Known is refused
        let invalid_params = KnowledgeCellParams {
            claim_id: "claim:prediction".to_owned(),
            statement: "Prediction.".to_owned(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Predicted,
            hypothesis: None,
            evidence: vec![digest],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        };
        assert_eq!(
            KnowledgeCell::new(invalid_params),
            Err(ContractError::PredictedKnownForbidden)
        );

        // Derived + Known constructor succeeds, but can NEVER be an irreversible effect premise
        let derived_known_params = KnowledgeCellParams {
            claim_id: "claim:derived:breach".to_owned(),
            statement: "Perimeter breach derived.".to_owned(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Derived,
            hypothesis: None,
            evidence: vec![digest],
            contradictions: Vec::new(),
            valid_until: Some(TimestampNs(100)),
            state_basis: None,
        };
        let derived_cell = KnowledgeCell::new(derived_known_params)?;
        assert_eq!(derived_cell.knowledge_state(), KnowledgeState::Known);
        assert_eq!(derived_cell.provenance(), ProvenanceClass::Derived);
        assert!(
            !derived_cell
                .provenance()
                .may_authorize_irreversible_effect()
        );
        assert!(!derived_cell.is_irreversible_effect_premise(TimestampNs(50)));

        Ok(())
    }

    fn test_capsule_with_cell(cell: KnowledgeCell) -> Result<SituationCapsule, ContractError> {
        let anchor = LedgerAnchor::genesis("site:agent_test");
        let envelope = WorldEnvelope {
            envelope_id: "env:test".to_string(),
            objective_id: "obj:test".to_string(),
            anchor: anchor.clone(),
            nominal_claim_ids: BTreeSet::new(),
            certified_core_claim_ids: BTreeSet::new(),
            alternatives: vec![],
            adversarial_residuals: vec![],
            common_invariants: BTreeSet::new(),
            coverage_boundary_handles: BTreeSet::new(),
        };
        let frame = SituationFrame {
            frame_id: "frame:test".to_string(),
            objective_id: "obj:test".to_string(),
            anchor: anchor.clone(),
            world_envelope: envelope,
            knowledge_cells: vec![cell],
            now: vec![],
            changed: vec![],
            why: vec![],
            unknown: vec![],
            at_risk: vec![],
            next: vec![],
            evidence_handles: BTreeSet::new(),
        };
        Ok(SituationCapsule {
            capsule_id: "cap:test".to_string(),
            revision: 1,
            contract_basis: basis(),
            mission_id: MissionId::parse("site:agent_test:mission:test")?,
            session_id: SessionId::parse("site:agent_test:session:test")?,
            principal_id: PrincipalId::parse("principal:test")?,
            anchor,
            previous_anchor: None,
            frame,
            obligations: vec![],
            affordances: vec![],
            completeness: Completeness::Partial,
            created_at: TimestampNs(100),
            mission_state: None,
        })
    }

    #[test]
    fn invalid_unvalidated_cells_refused_at_cell_and_capsule_level()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = TimestampNs(100);
        let digest = ContentDigest::sha256(b"invalid_test_evidence");

        // 1. Predicted + Known
        let pred_known = KnowledgeCell::new_unvalidated(KnowledgeCellParams {
            claim_id: "claim:pred:known".to_string(),
            statement: "Predicted proposition claiming known".to_string(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Predicted,
            hypothesis: None,
            evidence: vec![digest],
            contradictions: vec![],
            valid_until: None,
            state_basis: None,
        });
        assert_eq!(
            pred_known.validate(),
            Err(ContractError::PredictedKnownForbidden)
        );
        assert!(!pred_known.is_irreversible_effect_premise(now));
        let cap_pred_known = test_capsule_with_cell(pred_known)?;
        assert_eq!(
            cap_pred_known.validate(),
            Err(ContractError::PredictedKnownForbidden)
        );
        assert_eq!(
            cap_pred_known.decision_fingerprint(),
            Err(ContractError::PredictedKnownForbidden)
        );

        // 2. Basisless indeterminate
        let basisless_indeterminate = KnowledgeCell::new_unvalidated(KnowledgeCellParams {
            claim_id: "claim:basisless:indeterminate".to_string(),
            statement: "Indeterminate proposition without basis".to_string(),
            knowledge_state: KnowledgeState::Indeterminate,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![digest],
            contradictions: vec![],
            valid_until: None,
            state_basis: None,
        });
        assert_eq!(
            basisless_indeterminate.validate(),
            Err(ContractError::ReconciliationBasisRequired)
        );
        assert!(!basisless_indeterminate.is_irreversible_effect_premise(now));
        let cap_indet = test_capsule_with_cell(basisless_indeterminate)?;
        assert_eq!(
            cap_indet.validate(),
            Err(ContractError::ReconciliationBasisRequired)
        );
        assert_eq!(
            cap_indet.decision_fingerprint(),
            Err(ContractError::ReconciliationBasisRequired)
        );

        // 3. Basisless stale
        let basisless_stale = KnowledgeCell::new_unvalidated(KnowledgeCellParams {
            claim_id: "claim:basisless:stale".to_string(),
            statement: "Stale proposition without basis".to_string(),
            knowledge_state: KnowledgeState::Stale,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![digest],
            contradictions: vec![],
            valid_until: None,
            state_basis: None,
        });
        assert_eq!(
            basisless_stale.validate(),
            Err(ContractError::StaleBasisRequired)
        );
        assert!(!basisless_stale.is_irreversible_effect_premise(now));
        let cap_stale = test_capsule_with_cell(basisless_stale)?;
        assert_eq!(cap_stale.validate(), Err(ContractError::StaleBasisRequired));
        assert_eq!(
            cap_stale.decision_fingerprint(),
            Err(ContractError::StaleBasisRequired)
        );

        // 4. Basisless redacted
        let secret = "SECRET-do-not-leak";
        let basisless_redacted = KnowledgeCell::new_unvalidated(KnowledgeCellParams {
            claim_id: "claim:basisless:redacted".to_string(),
            statement: secret.to_string(),
            knowledge_state: KnowledgeState::Redacted,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![digest],
            contradictions: vec![],
            valid_until: None,
            state_basis: None,
        });
        assert_eq!(
            basisless_redacted.validate(),
            Err(ContractError::RedactionMarkerRequired)
        );
        assert!(!basisless_redacted.is_irreversible_effect_premise(now));
        assert!(basisless_redacted.withholds_statement());
        assert!(!format!("{basisless_redacted:?}").contains(secret));
        let cap_redacted = test_capsule_with_cell(basisless_redacted)?;
        assert_eq!(
            cap_redacted.validate(),
            Err(ContractError::RedactionMarkerRequired)
        );
        assert_eq!(
            cap_redacted.decision_fingerprint(),
            Err(ContractError::RedactionMarkerRequired)
        );

        // 5. Misattached redaction on Known
        let secret_misattached = "SECRET-misattached-redaction";
        let marker = RedactionMarker {
            reason: RedactionReason::PrivacyProjection,
            privacy_generation: PrivacyGeneration::canonical_v1(),
        };
        let misattached_known = KnowledgeCell::new_unvalidated(KnowledgeCellParams {
            claim_id: "claim:misattached:known".to_string(),
            statement: secret_misattached.to_string(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![digest],
            contradictions: vec![],
            valid_until: None,
            state_basis: Some(KnowledgeStateBasis::Redaction(marker.clone())),
        });
        assert_eq!(
            misattached_known.validate(),
            Err(ContractError::KnowledgeStateBasisMismatch)
        );
        assert!(misattached_known.withholds_statement());
        // Relocated premise check: a known cell carrying a redaction basis is never a premise,
        // although its state, provenance, evidence, and validity would otherwise admit it.
        assert!(!misattached_known.is_irreversible_effect_premise(now));
        assert_eq!(
            misattached_known.disclosable_statement(),
            REDACTED_STATEMENT_MARKER
        );
        assert!(!format!("{misattached_known:?}").contains(secret_misattached));
        assert!(!format!("{misattached_known:#?}").contains(secret_misattached));
        let cap_misattached_known = test_capsule_with_cell(misattached_known.clone())?;
        assert_eq!(
            cap_misattached_known.validate(),
            Err(ContractError::KnowledgeStateBasisMismatch)
        );
        assert_eq!(
            cap_misattached_known.decision_fingerprint(),
            Err(ContractError::KnowledgeStateBasisMismatch)
        );

        // 6. Misattached redaction on Stale
        let misattached_stale = KnowledgeCell::new_unvalidated(KnowledgeCellParams {
            claim_id: "claim:misattached:stale".to_string(),
            statement: secret_misattached.to_string(),
            knowledge_state: KnowledgeState::Stale,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![digest],
            contradictions: vec![],
            valid_until: None,
            state_basis: Some(KnowledgeStateBasis::Redaction(marker.clone())),
        });
        assert_eq!(
            misattached_stale.validate(),
            Err(ContractError::StaleBasisRequired)
        );
        assert!(misattached_stale.withholds_statement());
        assert!(!misattached_stale.is_irreversible_effect_premise(now));
        assert_eq!(
            misattached_stale.disclosable_statement(),
            REDACTED_STATEMENT_MARKER
        );
        assert!(!format!("{misattached_stale:?}").contains(secret_misattached));
        assert!(!format!("{misattached_stale:#?}").contains(secret_misattached));
        let cap_misattached_stale = test_capsule_with_cell(misattached_stale)?;
        assert_eq!(
            cap_misattached_stale.validate(),
            Err(ContractError::StaleBasisRequired)
        );
        assert_eq!(
            cap_misattached_stale.decision_fingerprint(),
            Err(ContractError::StaleBasisRequired)
        );

        // 7. Statement variation on misattached redaction does not change digest
        let other_misattached = KnowledgeCell::new_unvalidated(KnowledgeCellParams {
            claim_id: "claim:misattached:known".to_string(),
            statement: "SECRET-a-different-withheld-statement".to_string(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![digest],
            contradictions: vec![],
            valid_until: None,
            state_basis: Some(KnowledgeStateBasis::Redaction(marker)),
        });
        assert_eq!(
            misattached_known.cell_digest(),
            other_misattached.cell_digest()
        );

        Ok(())
    }

    /// Relocated from `knowledge_state_contract.rs` (`test_stale_cell_cannot_pass_as_current`):
    /// a valid stale cell relabelled `known` while keeping its stale basis is refused and is never
    /// an irreversible-effect premise. The relabel is unrepresentable outside this crate, where
    /// every cell comes from the validating constructor.
    #[test]
    fn stale_basis_relabelled_to_known_is_never_a_premise() -> Result<(), ContractError> {
        let now = TimestampNs(2_000_000_000);
        let mut valid_at = LedgerAnchor::genesis("site:agent_test");
        valid_at.commit_sequence = 7;
        let mut current = valid_at.clone();
        current.commit_sequence = 9;
        let params = KnowledgeCellParams {
            claim_id: "claim:perimeter:clear:002".to_string(),
            statement: "Perimeter clear at an older anchor".to_string(),
            knowledge_state: KnowledgeState::Stale,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![ContentDigest::sha256(b"historical_perimeter_clear")],
            contradictions: vec![],
            valid_until: Some(TimestampNs(3_000_000_000)),
            state_basis: Some(KnowledgeStateBasis::Stale(StaleBasis::OlderAnchor {
                valid_at: Box::new(valid_at),
                current: Box::new(current),
            })),
        };
        let stale = KnowledgeCell::new(params.clone())?;
        assert!(!stale.is_irreversible_effect_premise(now));

        let relabelled = KnowledgeCell::new_unvalidated(KnowledgeCellParams {
            knowledge_state: KnowledgeState::Known,
            ..params
        });
        assert_eq!(
            relabelled.validate(),
            Err(ContractError::KnowledgeStateBasisMismatch)
        );
        // Known, observed, evidenced, unexpired: only the refused basis blocks the premise.
        assert!(!relabelled.is_irreversible_effect_premise(now));
        assert_eq!(
            KnowledgeCell::new(relabelled.to_params()),
            Err(ContractError::KnowledgeStateBasisMismatch)
        );
        Ok(())
    }

    #[test]
    fn laboratory_evidence_digest_blocks_irreversible_effects_even_with_observed_origin()
    -> Result<(), ContractError> {
        let now = TimestampNs(2_000_000_000);
        let lab_digest = ContentDigest::sha256(b"lab-derived").with_laboratory(true);
        let cell = KnowledgeCell::new(KnowledgeCellParams {
            claim_id: "claim:lab-digest:1".to_owned(),
            statement: "Laboratory digest must not authorize effects.".to_owned(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![lab_digest],
            contradictions: Vec::new(),
            valid_until: Some(TimestampNs(3_000_000_000)),
            state_basis: None,
        })?;
        assert!(!cell.is_irreversible_effect_premise(now));

        // Even after explicit origin re-stamping, a laboratory-marked digest stays refused.
        let restamped =
            cell.with_evidence_origins(&[EvidenceOrigin::Produced(ProvenanceClass::Observed)])?;
        assert!(!restamped.is_irreversible_effect_premise(now));
        Ok(())
    }
}
